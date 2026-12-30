//! Non-git scratch (`WorktreeMode::None`) and isolated (`WorktreeMode::Isolated`) workspace
//! provisioning, dirty checks, salvage, and fail-closed removal.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{WorktreeEnvError, WorktreeEnvResult};
use crate::types::{
    DirtyStatus, SalvageReport, WorkspaceHandle, WorktreeMode, validate_relative_path,
};

const MAX_SCOPE_SLUG_LEN: usize = 128;

fn is_valid_scope_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SCOPE_SLUG_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if raw.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

fn validate_scope_slug(raw: &str) -> Result<String, String> {
    if !is_valid_scope_slug(raw) {
        return Err(format!(
            "invalid scope id '{raw}': must be 1..={MAX_SCOPE_SLUG_LEN} lowercase ASCII characters matching ^[a-z0-9][a-z0-9._-]*$ without '..'"
        ));
    }
    Ok(raw.to_owned())
}

/// Subdirectory under the temp root holding `WorktreeMode::None` scratch directories.
pub const SCRATCH_ROOT_DIR_NAME: &str = "epsilon-scratch";

/// Subdirectory under `<home>` holding `WorktreeMode::Isolated` scope state directories.
pub const SCOPES_DIR_NAME: &str = "scopes";

/// Subdirectory under `<home>/scopes/<scope_id>` holding the isolated non-git workspace.
pub const ISOLATED_WORKSPACE_DIR_NAME: &str = "workspace";

/// Durable plain-Markdown memory directory inside an isolated workspace (`memory/MEMORY.md`).
pub const MEMORY_DIR_NAME: &str = "memory";

/// Backend identifier recorded on `WorkspaceHandle` for `WorktreeMode::None` / `Isolated`.
pub const NON_GIT_BACKEND_NAME: &str = "non-git";

static NON_GIT_SEQ: AtomicU64 = AtomicU64::new(1);

async fn reject_symlink_dir(path: &Path) -> WorktreeEnvResult<bool> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(WorktreeEnvError::Workspace(format!(
                    "refusing to follow symlink at '{}'",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(WorktreeEnvError::Workspace(format!(
                    "expected directory at '{}', found non-directory",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(WorktreeEnvError::Io(format!(
            "symlink_metadata '{}': {err}",
            path.display()
        ))),
    }
}

async fn create_private_dir_0700(path: &Path) -> WorktreeEnvResult<()> {
    let exists = reject_symlink_dir(path).await?;
    if !exists {
        let path_owned = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), std::io::Error> {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path_owned) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
                Err(err) => Err(err),
            }
        })
        .await
        .map_err(|err| WorktreeEnvError::Io(format!("join dir creation task: {err}")))?
        .map_err(|err| {
            WorktreeEnvError::Io(format!("create directory '{}': {err}", path.display()))
        })?;
    }

    // Re-check against symlink races and enforce strict `0700` permissions + `O_NOFOLLOW`.
    let _ = reject_symlink_dir(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .await
            .map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "set 0700 permissions on '{}': {err}",
                    path.display()
                ))
            })?;

        let path_owned = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), std::io::Error> {
            use std::os::unix::fs::OpenOptionsExt;
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).custom_flags(libc::O_NOFOLLOW);
            let file = opts.open(&path_owned)?;
            let meta = file.metadata()?;
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "path is not a directory",
                ));
            }
            Ok(())
        })
        .await
        .map_err(|err| WorktreeEnvError::Io(format!("join O_NOFOLLOW verify task: {err}")))?
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "O_NOFOLLOW verification failed for '{}': {err}",
                path.display()
            ))
        })?;
    }

    Ok(())
}

fn path_to_utf8_string(path: &Path) -> WorktreeEnvResult<String> {
    path.to_str().map(ToOwned::to_owned).ok_or_else(|| {
        WorktreeEnvError::Workspace(format!(
            "workspace path '{}' is not valid UTF-8",
            path.display()
        ))
    })
}

/// Provision a clean non-git scratch directory for `WorktreeMode::None` (`OPP-03`, ADR 0021).
///
/// Performs zero git mutations and creates zero files inside any repository checkout.
pub async fn provision_scratch_workspace(
    base_dir: Option<&Path>,
    name: &str,
    backend_name: &str,
) -> WorktreeEnvResult<WorkspaceHandle> {
    let scope_id = validate_scope_slug(name).map_err(WorktreeEnvError::Workspace)?;
    let root_parent = base_dir
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    if !root_parent.exists() {
        tokio::fs::create_dir_all(&root_parent)
            .await
            .map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "create scratch parent '{}': {err}",
                    root_parent.display()
                ))
            })?;
    }
    let scratch_root = root_parent.join(SCRATCH_ROOT_DIR_NAME);
    create_private_dir_0700(&scratch_root).await?;

    let seq = NON_GIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf_name = format!("{}-{}-{seq}", scope_id.as_str(), std::process::id());
    let target = scratch_root.join(&leaf_name);
    create_private_dir_0700(&target).await?;

    let canonical_root = tokio::fs::canonicalize(&scratch_root)
        .await
        .map_err(|err| {
            WorktreeEnvError::Io(format!("canonicalize '{}': {err}", scratch_root.display()))
        })?;
    let canonical_target = tokio::fs::canonicalize(&target).await.map_err(|err| {
        WorktreeEnvError::Io(format!("canonicalize '{}': {err}", target.display()))
    })?;
    if canonical_target.parent() != Some(canonical_root.as_path()) {
        return Err(WorktreeEnvError::Workspace(format!(
            "scratch workspace '{}' escaped scratch root '{}'",
            canonical_target.display(),
            canonical_root.display()
        )));
    }

    Ok(WorkspaceHandle {
        name: scope_id,
        path: path_to_utf8_string(&canonical_target)?,
        branch: None,
        mode: WorktreeMode::None,
        backend: backend_name.to_owned(),
    })
}

/// Provision a private `0700` non-git state directory at `<home>/scopes/<scope_id>/workspace/`
/// holding durable `memory/` (`memory/MEMORY.md`) for `WorktreeMode::Isolated` (`OPP-03`,
/// `PR-08`, ADR 0021).
///
/// Validates `scope_id` strictly via [`is_valid_scope_slug`], rejects symlinks with `O_NOFOLLOW`
/// verification on every segment under `<home>`, and verifies canonical path containment.
pub async fn provision_isolated_workspace(
    home_dir: &Path,
    scope_id: &str,
    backend_name: &str,
) -> WorktreeEnvResult<WorkspaceHandle> {
    if home_dir.as_os_str().is_empty() {
        return Err(WorktreeEnvError::Workspace(
            "isolated workspace requires a non-empty home directory".to_owned(),
        ));
    }
    let validated_scope = validate_scope_slug(scope_id).map_err(WorktreeEnvError::Workspace)?;

    if !reject_symlink_dir(home_dir).await? {
        tokio::fs::create_dir_all(home_dir).await.map_err(|err| {
            WorktreeEnvError::Io(format!(
                "create home directory '{}': {err}",
                home_dir.display()
            ))
        })?;
        let _ = reject_symlink_dir(home_dir).await?;
    }

    let scopes_dir = home_dir.join(SCOPES_DIR_NAME);
    create_private_dir_0700(&scopes_dir).await?;

    let scope_dir = scopes_dir.join(validated_scope.as_str());
    create_private_dir_0700(&scope_dir).await?;

    let workspace_dir = scope_dir.join(ISOLATED_WORKSPACE_DIR_NAME);
    create_private_dir_0700(&workspace_dir).await?;

    let memory_dir = workspace_dir.join(MEMORY_DIR_NAME);
    create_private_dir_0700(&memory_dir).await?;

    let canonical_home = tokio::fs::canonicalize(home_dir).await.map_err(|err| {
        WorktreeEnvError::Io(format!("canonicalize '{}': {err}", home_dir.display()))
    })?;
    let canonical_ws = tokio::fs::canonicalize(&workspace_dir)
        .await
        .map_err(|err| {
            WorktreeEnvError::Io(format!("canonicalize '{}': {err}", workspace_dir.display()))
        })?;
    let expected_ws = canonical_home
        .join(SCOPES_DIR_NAME)
        .join(validated_scope.as_str())
        .join(ISOLATED_WORKSPACE_DIR_NAME);
    if canonical_ws != expected_ws {
        return Err(WorktreeEnvError::Workspace(format!(
            "isolated workspace '{}' failed canonical containment check (expected '{}')",
            canonical_ws.display(),
            expected_ws.display()
        )));
    }
    if tokio::fs::symlink_metadata(canonical_ws.join(".git"))
        .await
        .is_ok()
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "isolated workspace '{}' must not be a git repository",
            canonical_ws.display()
        )));
    }

    Ok(WorkspaceHandle {
        name: validated_scope,
        path: path_to_utf8_string(&canonical_ws)?,
        branch: None,
        mode: WorktreeMode::Isolated,
        backend: backend_name.to_owned(),
    })
}

fn validate_scratch_handle_path(handle: &WorkspaceHandle) -> WorktreeEnvResult<PathBuf> {
    if handle.mode != WorktreeMode::None {
        return Err(WorktreeEnvError::InvalidState(format!(
            "expected WorktreeMode::None, got {:?}",
            handle.mode
        )));
    }
    let path = PathBuf::from(&handle.path);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "unsafe scratch workspace path '{}'",
            handle.path
        )));
    }
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    if parent_name != Some(SCRATCH_ROOT_DIR_NAME) {
        return Err(WorktreeEnvError::Workspace(format!(
            "refusing to manage non-scratch path '{}' (parent must be '{SCRATCH_ROOT_DIR_NAME}')",
            handle.path
        )));
    }
    Ok(path)
}

fn validate_isolated_handle_path(handle: &WorkspaceHandle) -> WorktreeEnvResult<PathBuf> {
    if handle.mode != WorktreeMode::Isolated {
        return Err(WorktreeEnvError::InvalidState(format!(
            "expected WorktreeMode::Isolated, got {:?}",
            handle.mode
        )));
    }
    let path = PathBuf::from(&handle.path);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "unsafe isolated workspace path '{}'",
            handle.path
        )));
    }
    let ws_name = path.file_name().and_then(|n| n.to_str());
    let scope_dir = path.parent();
    let scope_name = scope_dir
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    let scopes_name = scope_dir
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    if ws_name != Some(ISOLATED_WORKSPACE_DIR_NAME)
        || scopes_name != Some(SCOPES_DIR_NAME)
        || !scope_name.is_some_and(is_valid_scope_slug)
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "refusing to manage path '{}' outside '<home>/{SCOPES_DIR_NAME}/<scope_id>/{ISOLATED_WORKSPACE_DIR_NAME}'",
            handle.path
        )));
    }
    Ok(path)
}

fn collect_non_git_files(root: &Path) -> WorktreeEnvResult<Vec<String>> {
    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel_prefix)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|err| WorktreeEnvError::Io(format!("read_dir '{}': {err}", dir.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                WorktreeEnvError::Io(format!("read_dir entry '{}': {err}", dir.display()))
            })?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let entry_path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = std::fs::symlink_metadata(&entry_path).map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "symlink_metadata '{}': {err}",
                    entry_path.display()
                ))
            })?;
            if meta.file_type().is_symlink() {
                files.push(rel);
            } else if meta.file_type().is_dir() {
                stack.push((entry_path, rel));
            } else {
                files.push(rel);
            }
        }
    }

    files.sort();
    Ok(files)
}

/// Inspect dirty state for a `WorktreeMode::None` or `WorktreeMode::Isolated` handle (`PR-09`).
///
/// - `WorktreeMode::None`: always clean (ephemeral scratch directory, zero git).
/// - `WorktreeMode::Isolated`: reports dirty whenever any file (such as durable `memory/MEMORY.md`)
///   exists inside `<home>/scopes/<scope_id>/workspace/` so non-force teardown never silently
///   destroys durable memory!
pub async fn non_git_dirty_status(handle: &WorkspaceHandle) -> WorktreeEnvResult<DirtyStatus> {
    match handle.mode {
        WorktreeMode::None => Ok(DirtyStatus::default()),
        WorktreeMode::Isolated => {
            let path = validate_isolated_handle_path(handle)?;
            if !reject_symlink_dir(&path).await? {
                return Ok(DirtyStatus::default());
            }
            let path_clone = path.clone();
            let files = tokio::task::spawn_blocking(move || collect_non_git_files(&path_clone))
                .await
                .map_err(|err| {
                    WorktreeEnvError::Io(format!("join isolated dirty scan: {err}"))
                })??;
            Ok(DirtyStatus {
                is_dirty: !files.is_empty(),
                uncommitted_files: files,
                unmerged_commits: 0,
            })
        }
        other => Err(WorktreeEnvError::InvalidState(format!(
            "non_git_dirty_status called with git mode '{other:?}'"
        ))),
    }
}

/// Safely remove a `WorktreeMode::None` or `WorktreeMode::Isolated` workspace (`PR-08`, `PR-09`).
///
/// Never removes repositories (rejects any path containing `.git`), rejects symlinks and forged
/// paths outside `epsilon-scratch` / `scopes/<scope_id>/workspace`, and enforces the `PR-09`
/// dirty guard on `WorktreeMode::Isolated` so `memory/MEMORY.md` is never silently destroyed
/// when `force == false`.
pub async fn remove_non_git_workspace(
    handle: &WorkspaceHandle,
    force: bool,
) -> WorktreeEnvResult<()> {
    let path = match handle.mode {
        WorktreeMode::None => validate_scratch_handle_path(handle)?,
        WorktreeMode::Isolated => {
            let path = validate_isolated_handle_path(handle)?;
            if let Some(scope_dir) = path.parent() {
                let _ = reject_symlink_dir(scope_dir).await?;
                if let Some(scopes_dir) = scope_dir.parent() {
                    let _ = reject_symlink_dir(scopes_dir).await?;
                }
            }
            path
        }
        other => {
            return Err(WorktreeEnvError::InvalidState(format!(
                "remove_non_git_workspace called with git mode '{other:?}'"
            )));
        }
    };

    if !reject_symlink_dir(&path).await? {
        return Ok(());
    }
    if tokio::fs::symlink_metadata(path.join(".git")).await.is_ok() {
        return Err(WorktreeEnvError::Workspace(format!(
            "refusing to remove '{}': directory contains '.git'",
            path.display()
        )));
    }

    if handle.mode == WorktreeMode::Isolated && !force {
        let status = non_git_dirty_status(handle).await?;
        if status.has_uncommitted_work() {
            return Err(WorktreeEnvError::DirtyWorkspace {
                path: handle.path.clone(),
                reason: format!(
                    "isolated workspace contains durable state ({}); pass force=true or salvage first",
                    status.uncommitted_files.join(", ")
                ),
            });
        }
    }

    tokio::fs::remove_dir_all(&path).await.map_err(|err| {
        WorktreeEnvError::Io(format!("remove workspace '{}': {err}", path.display()))
    })?;
    Ok(())
}

/// Preserve files (including `memory/MEMORY.md`) from a non-git workspace into a private `0700`
/// salvage directory without mutating the source workspace (`PR-09`).
pub async fn salvage_non_git_workspace(
    handle: &WorkspaceHandle,
) -> WorktreeEnvResult<SalvageReport> {
    let path = match handle.mode {
        WorktreeMode::None => validate_scratch_handle_path(handle)?,
        WorktreeMode::Isolated => validate_isolated_handle_path(handle)?,
        other => {
            return Err(WorktreeEnvError::InvalidState(format!(
                "salvage_non_git_workspace called with git mode '{other:?}'"
            )));
        }
    };
    if !reject_symlink_dir(&path).await? {
        return Err(WorktreeEnvError::NotFound(format!(
            "workspace '{}' does not exist",
            handle.path
        )));
    }

    let path_for_scan = path.clone();
    let files = tokio::task::spawn_blocking(move || collect_non_git_files(&path_for_scan))
        .await
        .map_err(|err| WorktreeEnvError::Io(format!("join salvage scan: {err}")))??;
    if files.is_empty() {
        return Ok(SalvageReport {
            patch_path: None,
            preserved_files: Vec::new(),
            notes: "no files to salvage in non-git workspace".to_owned(),
        });
    }

    let safe_name = validate_scope_slug(&handle.name).map_err(|msg| {
        WorktreeEnvError::Workspace(format!(
            "invalid non-git workspace name '{}' for salvage: {msg}",
            handle.name
        ))
    })?;
    let salvage_root = std::env::temp_dir().join("epsilon-salvage");
    create_private_dir_0700(&salvage_root).await?;
    let canonical_salvage_root = tokio::fs::canonicalize(&salvage_root)
        .await
        .map_err(|err| {
            WorktreeEnvError::Io(format!(
                "canonicalize salvage root '{}': {err}",
                salvage_root.display()
            ))
        })?;
    let seq = NON_GIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let dest = canonical_salvage_root.join(format!(
        "{}-{}-{seq}",
        safe_name.as_str(),
        std::process::id()
    ));
    create_private_dir_0700(&dest).await?;
    let canonical_dest = tokio::fs::canonicalize(&dest).await.map_err(|err| {
        WorktreeEnvError::Io(format!(
            "canonicalize salvage dest '{}': {err}",
            dest.display()
        ))
    })?;
    if canonical_dest.parent() != Some(canonical_salvage_root.as_path()) {
        return Err(WorktreeEnvError::Workspace(format!(
            "salvage destination '{}' escaped salvage root '{}'",
            canonical_dest.display(),
            canonical_salvage_root.display()
        )));
    }

    let mut preserved = Vec::new();
    for rel in files {
        validate_relative_path(&rel)?;
        let src = path.join(&rel);
        let meta = tokio::fs::symlink_metadata(&src).await.map_err(|err| {
            WorktreeEnvError::Io(format!("symlink_metadata '{}': {err}", src.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let dst = dest.join(&rel);
        if let Some(parent) = dst.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                WorktreeEnvError::Io(format!("create salvage dir '{}': {err}", parent.display()))
            })?;
        }
        tokio::fs::copy(&src, &dst).await.map_err(|err| {
            WorktreeEnvError::Io(format!(
                "copy '{}' -> '{}': {err}",
                src.display(),
                dst.display()
            ))
        })?;
        preserved.push(rel);
    }

    Ok(SalvageReport {
        patch_path: Some(path_to_utf8_string(&dest)?),
        preserved_files: preserved,
        notes: format!("salvaged non-git workspace files to '{}'", dest.display()),
    })
}
