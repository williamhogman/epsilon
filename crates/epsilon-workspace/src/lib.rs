//! Workspace backend implementations (`HyperrepoBackend`, `GitWorktreeBackend`, and
//! `CompositeWorkspaceBackend`, ADR 0008, ADR 0020 `[D76]`).

pub mod git;
pub mod hydrate;
pub mod hyperrepo;

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::{ScopeId, WorkspaceMode};

pub use git::{GitWorktreeBackend, WorktreeRoot};
pub use hydrate::{
    HydrationReport, NON_COW_DIR_COPY_CAP_BYTES, SETUP_COMMAND_TIMEOUT_SECS, WORKTREE_INCLUDE_FILE,
    WORKTREE_JSON_REL_PATH, WORKTREE_TOML_REL_PATH, WorktreeHydrationConfig, hydrate_worktree,
    parse_worktree_toml, validate_hydration_rel_path,
};
pub use hyperrepo::{
    HrDoctorFinding, HrDoctorReport, HrErrorEnvelope, HrHealthReply, HrHelloReply, HrRemoveReply,
    HrSalvageReply, HrSeverity, HrStatusReport, HrTier, HrWorktreeInfo, HyperrepoBackend,
    HyperrepoHealth,
};

const MAX_WORKER_NAME_LEN: usize = 64;
const MAX_BASE_REF_LEN: usize = 256;

/// Subdirectory under the temp root holding `WorkspaceMode::None` scratch directories.
pub const SCRATCH_ROOT_DIR_NAME: &str = "epsilon-scratch";

/// Subdirectory under `<home>` holding `WorkspaceMode::Isolated` scope state directories.
pub const SCOPES_DIR_NAME: &str = "scopes";

/// Subdirectory under `<home>/scopes/<scope_id>` holding the isolated non-git workspace.
pub const ISOLATED_WORKSPACE_DIR_NAME: &str = "workspace";

/// Durable plain-Markdown memory directory inside an isolated workspace (`memory/MEMORY.md`).
pub const MEMORY_DIR_NAME: &str = "memory";

/// Backend identifier recorded on `WorkspaceHandle` for `WorkspaceMode::None` / `Isolated`.
pub const NON_GIT_BACKEND_NAME: &str = "non-git";

static NON_GIT_SEQ: AtomicU64 = AtomicU64::new(1);

async fn reject_symlink_dir(path: &Path) -> CoreResult<bool> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Workspace(format!(
                    "refusing to follow symlink at '{}'",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(CoreError::Workspace(format!(
                    "expected directory at '{}', found non-directory",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CoreError::Io(format!(
            "symlink_metadata '{}': {err}",
            path.display()
        ))),
    }
}

async fn create_private_dir_0700(path: &Path) -> CoreResult<()> {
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
        .map_err(|err| CoreError::Io(format!("join dir creation task: {err}")))?
        .map_err(|err| CoreError::Io(format!("create directory '{}': {err}", path.display())))?;
    }

    // Re-check against symlink races and enforce strict `0700` permissions + `O_NOFOLLOW`.
    let _ = reject_symlink_dir(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .await
            .map_err(|err| {
                CoreError::Io(format!(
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
        .map_err(|err| CoreError::Io(format!("join O_NOFOLLOW verify task: {err}")))?
        .map_err(|err| {
            CoreError::Workspace(format!(
                "O_NOFOLLOW verification failed for '{}': {err}",
                path.display()
            ))
        })?;
    }

    Ok(())
}

fn path_to_utf8_string(path: &Path) -> CoreResult<String> {
    path.to_str().map(ToOwned::to_owned).ok_or_else(|| {
        CoreError::Workspace(format!(
            "workspace path '{}' is not valid UTF-8",
            path.display()
        ))
    })
}

/// Provision a clean non-git scratch directory for `WorkspaceMode::None` (`OPP-03`, ADR 0021).
///
/// Performs zero git mutations and creates zero files inside any repository checkout.
pub async fn provision_scratch_workspace(
    base_dir: Option<&Path>,
    name: &str,
    backend_name: &str,
) -> CoreResult<WorkspaceHandle> {
    let scope_id = ScopeId::new(name).map_err(CoreError::Workspace)?;
    let root_parent = base_dir
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    if !root_parent.exists() {
        tokio::fs::create_dir_all(&root_parent)
            .await
            .map_err(|err| {
                CoreError::Io(format!(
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
            CoreError::Io(format!("canonicalize '{}': {err}", scratch_root.display()))
        })?;
    let canonical_target = tokio::fs::canonicalize(&target)
        .await
        .map_err(|err| CoreError::Io(format!("canonicalize '{}': {err}", target.display())))?;
    if canonical_target.parent() != Some(canonical_root.as_path()) {
        return Err(CoreError::Workspace(format!(
            "scratch workspace '{}' escaped scratch root '{}'",
            canonical_target.display(),
            canonical_root.display()
        )));
    }

    Ok(WorkspaceHandle {
        name: scope_id.0,
        path: path_to_utf8_string(&canonical_target)?,
        branch: None,
        mode: WorkspaceMode::None,
        backend: backend_name.to_owned(),
    })
}

/// Provision a private `0700` non-git state directory at `<home>/scopes/<scope_id>/workspace/`
/// holding durable `memory/` (`memory/MEMORY.md`) for `WorkspaceMode::Isolated` (`OPP-03`,
/// `PR-08`, ADR 0021).
///
/// Validates `scope_id` strictly via [`ScopeId::is_valid`], rejects symlinks with `O_NOFOLLOW`
/// verification on every segment under `<home>`, and verifies canonical path containment.
pub async fn provision_isolated_workspace(
    home_dir: &Path,
    scope_id: &str,
    backend_name: &str,
) -> CoreResult<WorkspaceHandle> {
    if home_dir.as_os_str().is_empty() {
        return Err(CoreError::Workspace(
            "isolated workspace requires a non-empty home directory".to_owned(),
        ));
    }
    let validated_scope = ScopeId::new(scope_id).map_err(CoreError::Workspace)?;

    if !reject_symlink_dir(home_dir).await? {
        tokio::fs::create_dir_all(home_dir).await.map_err(|err| {
            CoreError::Io(format!(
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

    let canonical_home = tokio::fs::canonicalize(home_dir)
        .await
        .map_err(|err| CoreError::Io(format!("canonicalize '{}': {err}", home_dir.display())))?;
    let canonical_ws = tokio::fs::canonicalize(&workspace_dir)
        .await
        .map_err(|err| {
            CoreError::Io(format!("canonicalize '{}': {err}", workspace_dir.display()))
        })?;
    let expected_ws = canonical_home
        .join(SCOPES_DIR_NAME)
        .join(validated_scope.as_str())
        .join(ISOLATED_WORKSPACE_DIR_NAME);
    if canonical_ws != expected_ws {
        return Err(CoreError::Workspace(format!(
            "isolated workspace '{}' failed canonical containment check (expected '{}')",
            canonical_ws.display(),
            expected_ws.display()
        )));
    }
    if tokio::fs::symlink_metadata(canonical_ws.join(".git"))
        .await
        .is_ok()
    {
        return Err(CoreError::Workspace(format!(
            "isolated workspace '{}' must not be a git repository",
            canonical_ws.display()
        )));
    }

    Ok(WorkspaceHandle {
        name: validated_scope.0,
        path: path_to_utf8_string(&canonical_ws)?,
        branch: None,
        mode: WorkspaceMode::Isolated,
        backend: backend_name.to_owned(),
    })
}

fn validate_scratch_handle_path(handle: &WorkspaceHandle) -> CoreResult<PathBuf> {
    if handle.mode != WorkspaceMode::None {
        return Err(CoreError::InvalidState(format!(
            "expected WorkspaceMode::None, got {:?}",
            handle.mode
        )));
    }
    let path = PathBuf::from(&handle.path);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(CoreError::Workspace(format!(
            "unsafe scratch workspace path '{}'",
            handle.path
        )));
    }
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    if parent_name != Some(SCRATCH_ROOT_DIR_NAME) {
        return Err(CoreError::Workspace(format!(
            "refusing to manage non-scratch path '{}' (parent must be '{SCRATCH_ROOT_DIR_NAME}')",
            handle.path
        )));
    }
    Ok(path)
}

fn validate_isolated_handle_path(handle: &WorkspaceHandle) -> CoreResult<PathBuf> {
    if handle.mode != WorkspaceMode::Isolated {
        return Err(CoreError::InvalidState(format!(
            "expected WorkspaceMode::Isolated, got {:?}",
            handle.mode
        )));
    }
    let path = PathBuf::from(&handle.path);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(CoreError::Workspace(format!(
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
        || !scope_name.is_some_and(ScopeId::is_valid)
    {
        return Err(CoreError::Workspace(format!(
            "refusing to manage path '{}' outside '<home>/{SCOPES_DIR_NAME}/<scope_id>/{ISOLATED_WORKSPACE_DIR_NAME}'",
            handle.path
        )));
    }
    Ok(path)
}

fn collect_non_git_files(root: &Path) -> CoreResult<Vec<String>> {
    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel_prefix)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|err| CoreError::Io(format!("read_dir '{}': {err}", dir.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| CoreError::Io(format!("read_dir entry '{}': {err}", dir.display())))?;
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
                CoreError::Io(format!(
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

/// Inspect dirty state for a `WorkspaceMode::None` or `WorkspaceMode::Isolated` handle (`PR-09`).
///
/// - `WorkspaceMode::None`: always clean (ephemeral scratch directory, zero git).
/// - `WorkspaceMode::Isolated`: reports dirty whenever any file (such as durable `memory/MEMORY.md`)
///   exists inside `<home>/scopes/<scope_id>/workspace/` so non-force teardown never silently
///   destroys durable memory!
pub async fn non_git_dirty_status(handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
    match handle.mode {
        WorkspaceMode::None => Ok(DirtyStatus::default()),
        WorkspaceMode::Isolated => {
            let path = validate_isolated_handle_path(handle)?;
            if !reject_symlink_dir(&path).await? {
                return Ok(DirtyStatus::default());
            }
            let path_clone = path.clone();
            let files = tokio::task::spawn_blocking(move || collect_non_git_files(&path_clone))
                .await
                .map_err(|err| CoreError::Io(format!("join isolated dirty scan: {err}")))??;
            Ok(DirtyStatus {
                is_dirty: !files.is_empty(),
                uncommitted_files: files,
                unmerged_commits: 0,
            })
        }
        other => Err(CoreError::InvalidState(format!(
            "non_git_dirty_status called with git mode '{other:?}'"
        ))),
    }
}

/// Safely remove a `WorkspaceMode::None` or `WorkspaceMode::Isolated` workspace (`PR-08`, `PR-09`).
///
/// Never removes repositories (rejects any path containing `.git`), rejects symlinks and forged
/// paths outside `epsilon-scratch` / `scopes/<scope_id>/workspace`, and enforces the `PR-09`
/// dirty guard on `WorkspaceMode::Isolated` so `memory/MEMORY.md` is never silently destroyed
/// when `force == false`.
pub async fn remove_non_git_workspace(handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
    let path = match handle.mode {
        WorkspaceMode::None => validate_scratch_handle_path(handle)?,
        WorkspaceMode::Isolated => {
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
            return Err(CoreError::InvalidState(format!(
                "remove_non_git_workspace called with git mode '{other:?}'"
            )));
        }
    };

    if !reject_symlink_dir(&path).await? {
        return Ok(());
    }
    if tokio::fs::symlink_metadata(path.join(".git")).await.is_ok() {
        return Err(CoreError::Workspace(format!(
            "refusing to remove '{}': directory contains '.git'",
            path.display()
        )));
    }

    if handle.mode == WorkspaceMode::Isolated && !force {
        let status = non_git_dirty_status(handle).await?;
        if status.has_uncommitted_work() {
            return Err(CoreError::DirtyWorkspace {
                path: handle.path.clone(),
                reason: format!(
                    "isolated workspace contains durable state ({}); pass force=true or salvage first",
                    status.uncommitted_files.join(", ")
                ),
            });
        }
    }

    tokio::fs::remove_dir_all(&path)
        .await
        .map_err(|err| CoreError::Io(format!("remove workspace '{}': {err}", path.display())))?;
    Ok(())
}

/// Preserve files (including `memory/MEMORY.md`) from a non-git workspace into a private `0700`
/// salvage directory without mutating the source workspace (`PR-09`).
pub async fn salvage_non_git_workspace(handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
    let path = match handle.mode {
        WorkspaceMode::None => validate_scratch_handle_path(handle)?,
        WorkspaceMode::Isolated => validate_isolated_handle_path(handle)?,
        other => {
            return Err(CoreError::InvalidState(format!(
                "salvage_non_git_workspace called with git mode '{other:?}'"
            )));
        }
    };
    if !reject_symlink_dir(&path).await? {
        return Err(CoreError::NotFound(format!(
            "workspace '{}' does not exist",
            handle.path
        )));
    }

    let path_for_scan = path.clone();
    let files = tokio::task::spawn_blocking(move || collect_non_git_files(&path_for_scan))
        .await
        .map_err(|err| CoreError::Io(format!("join salvage scan: {err}")))??;
    if files.is_empty() {
        return Ok(SalvageReport {
            patch_path: None,
            preserved_files: Vec::new(),
            notes: "no files to salvage in non-git workspace".to_owned(),
        });
    }

    let safe_name = ScopeId::new(&handle.name).map_err(|msg| {
        CoreError::Workspace(format!(
            "invalid non-git workspace name '{}' for salvage: {msg}",
            handle.name
        ))
    })?;
    let salvage_root = std::env::temp_dir().join("epsilon-salvage");
    create_private_dir_0700(&salvage_root).await?;
    let canonical_salvage_root = tokio::fs::canonicalize(&salvage_root)
        .await
        .map_err(|err| {
            CoreError::Io(format!(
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
        CoreError::Io(format!(
            "canonicalize salvage dest '{}': {err}",
            dest.display()
        ))
    })?;
    if canonical_dest.parent() != Some(canonical_salvage_root.as_path()) {
        return Err(CoreError::Workspace(format!(
            "salvage destination '{}' escaped salvage root '{}'",
            canonical_dest.display(),
            canonical_salvage_root.display()
        )));
    }

    let mut preserved = Vec::new();
    for rel in files {
        validate_relative_path(&rel)?;
        let src = path.join(&rel);
        let meta = tokio::fs::symlink_metadata(&src)
            .await
            .map_err(|err| CoreError::Io(format!("symlink_metadata '{}': {err}", src.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let dst = dest.join(&rel);
        if let Some(parent) = dst.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                CoreError::Io(format!("create salvage dir '{}': {err}", parent.display()))
            })?;
        }
        tokio::fs::copy(&src, &dst).await.map_err(|err| {
            CoreError::Io(format!(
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

/// Strictly validate a swarm worker slug (`^[a-z0-9][a-z0-9_-]{0,63}$`, `PR-08`).
///
/// Rejects empty strings, uppercase letters, whitespace, leading `-` or `_`, path separators
/// (`/` or `\`), `..` traversal sequences, and names longer than 64 bytes.
pub fn validate_worker_name(name: &str) -> CoreResult<()> {
    if name.is_empty() || name.len() > MAX_WORKER_NAME_LEN {
        return Err(CoreError::Workspace(format!(
            "invalid worker name '{name}': length must be between 1 and {MAX_WORKER_NAME_LEN} characters"
        )));
    }

    if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(CoreError::Workspace(format!(
            "invalid worker name '{name}': path traversal or separator characters are forbidden"
        )));
    }

    let bytes = name.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(CoreError::Workspace(format!(
            "invalid worker name '{name}': must start with a lowercase ASCII letter or digit"
        )));
    }

    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(CoreError::Workspace(format!(
                "invalid worker name '{name}': must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
            )));
        }
    }

    Ok(())
}

/// Strictly validate a git ref, branch name, or commit SHA passed to CLI tools (`PR-08`).
///
/// Rejects empty or oversized refs, leading `-` (flag injection), leading/trailing `/` or `.`,
/// `..` ranges, `@{` reflog syntax, `.lock` suffixes, whitespace, ASCII control bytes, and
/// shell/git metacharacters.
pub fn validate_base_ref(base_ref: &str) -> CoreResult<()> {
    if base_ref.is_empty() || base_ref.len() > MAX_BASE_REF_LEN {
        return Err(CoreError::Workspace(format!(
            "invalid base ref '{base_ref}': length must be between 1 and {MAX_BASE_REF_LEN} characters"
        )));
    }

    if base_ref.starts_with('-')
        || base_ref.starts_with('/')
        || base_ref.ends_with('/')
        || base_ref.starts_with('.')
        || base_ref.ends_with('.')
        || base_ref.ends_with(".lock")
        || base_ref.contains("..")
        || base_ref.contains("//")
        || base_ref.contains("/.")
        || base_ref.contains(".lock/")
        || base_ref.contains("@{")
    {
        return Err(CoreError::Workspace(format!(
            "invalid base ref '{base_ref}': forbidden prefix, suffix, or traversal sequence"
        )));
    }

    for ch in base_ref.chars() {
        if ch.is_ascii_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '\0' | '~' | '^' | ':' | '?' | '*' | '[' | '\\' | ';' | '"' | '\'' | '`' | '$'
            )
        {
            return Err(CoreError::Workspace(format!(
                "invalid base ref '{base_ref}': forbidden character '{ch}'"
            )));
        }
    }

    Ok(())
}

/// Validate a relative path emitted by `git` before joining it to a worktree or salvage root (`PR-08`).
pub(crate) fn validate_relative_path(rel: &str) -> CoreResult<()> {
    if rel.is_empty() || rel.contains('\0') || !git::is_safe_relative_path(Path::new(rel)) {
        return Err(CoreError::Workspace(format!(
            "unsafe relative path '{rel}' rejected"
        )));
    }
    Ok(())
}

/// Create the default auto-selecting workspace backend (`HyperrepoBackend` with
/// `GitWorktreeBackend` fallback, ADR 0008, ADR 0020 `[D76]`).
pub fn create_workspace_backend() -> CompositeWorkspaceBackend {
    CompositeWorkspaceBackend::new()
}

/// Detect which concrete workspace backend (`"hyperrepo"` or `"git-worktree"`) is available
/// and healthy for `repo_path` (ADR 0008, ADR 0020 `[D76]`).
pub async fn detect_workspace_backend(repo_path: &str) -> CoreResult<&'static str> {
    CompositeWorkspaceBackend::new()
        .select_backend_name(repo_path)
        .await
}

/// Alias for [`detect_workspace_backend`] returning the selected backend name for `repo_path`.
pub async fn detect_available_backend(repo_path: &str) -> CoreResult<&'static str> {
    detect_workspace_backend(repo_path).await
}

/// Auto-selecting workspace backend that prefers `HyperrepoBackend` when available and falls back
/// to `GitWorktreeBackend` (ADR 0008).
#[derive(Debug, Clone, Default)]
pub struct CompositeWorkspaceBackend {
    hyperrepo: HyperrepoBackend,
    git: GitWorktreeBackend,
}

impl CompositeWorkspaceBackend {
    /// Create a `CompositeWorkspaceBackend` with default `HyperrepoBackend` and `GitWorktreeBackend`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `CompositeWorkspaceBackend` with explicitly configured backends.
    pub fn with_backends(hyperrepo: HyperrepoBackend, git: GitWorktreeBackend) -> Self {
        Self { hyperrepo, git }
    }

    /// Inspect the underlying `HyperrepoBackend`.
    pub fn hyperrepo(&self) -> &HyperrepoBackend {
        &self.hyperrepo
    }

    /// Inspect the underlying `GitWorktreeBackend`.
    pub fn git(&self) -> &GitWorktreeBackend {
        &self.git
    }

    /// Return the backend name that will be selected for `repo_path`.
    pub async fn select_backend_name(&self, repo_path: &str) -> CoreResult<&'static str> {
        if self.hyperrepo.detect(repo_path).await? {
            return Ok(self.hyperrepo.name());
        }
        if self.git.detect(repo_path).await? {
            return Ok(self.git.name());
        }
        Err(CoreError::Workspace(format!(
            "no supported workspace backend detected for '{repo_path}'"
        )))
    }
}

#[async_trait]
impl WorkspaceBackend for CompositeWorkspaceBackend {
    fn name(&self) -> &'static str {
        "composite"
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        if self.hyperrepo.detect(repo_path).await? {
            return Ok(true);
        }
        self.git.detect(repo_path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        match mode {
            WorkspaceMode::None => {
                return provision_scratch_workspace(None, name, NON_GIT_BACKEND_NAME).await;
            }
            WorkspaceMode::Isolated => {
                return provision_isolated_workspace(
                    Path::new(repo_path),
                    name,
                    NON_GIT_BACKEND_NAME,
                )
                .await;
            }
            WorkspaceMode::Inherit | WorkspaceMode::Worktree | WorkspaceMode::Fork => {}
        }
        validate_worker_name(name)?;
        if self.hyperrepo.detect(repo_path).await? {
            self.hyperrepo.create(repo_path, name, mode).await
        } else {
            self.git.create(repo_path, name, mode).await
        }
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        if matches!(source.mode, WorkspaceMode::None | WorkspaceMode::Isolated)
            || source.backend == NON_GIT_BACKEND_NAME
        {
            return Err(CoreError::InvalidState(format!(
                "cannot git-fork non-git workspace '{}' (mode '{:?}')",
                source.name, source.mode
            )));
        }
        validate_worker_name(new_name)?;
        match source.backend.as_str() {
            "hyperrepo" => self.hyperrepo.fork(source, new_name).await,
            "git-worktree" => self.git.fork(source, new_name).await,
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on source handle '{}'",
                source.name
            ))),
        }
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.is_dirty_with_merged_refs(handle, &[]).await
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        if matches!(handle.mode, WorkspaceMode::None | WorkspaceMode::Isolated)
            || handle.backend == NON_GIT_BACKEND_NAME
        {
            return non_git_dirty_status(handle).await;
        }
        match handle.backend.as_str() {
            "hyperrepo" => {
                self.hyperrepo
                    .is_dirty_with_merged_refs(handle, extra_merged_refs)
                    .await
            }
            "git-worktree" => {
                self.git
                    .is_dirty_with_merged_refs(handle, extra_merged_refs)
                    .await
            }
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.remove_with_merged_refs(handle, force, &[]).await
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        if matches!(handle.mode, WorkspaceMode::None | WorkspaceMode::Isolated)
            || handle.backend == NON_GIT_BACKEND_NAME
        {
            return remove_non_git_workspace(handle, force).await;
        }
        match handle.backend.as_str() {
            "hyperrepo" => {
                self.hyperrepo
                    .remove_with_merged_refs(handle, force, extra_merged_refs)
                    .await
            }
            "git-worktree" => {
                self.git
                    .remove_with_merged_refs(handle, force, extra_merged_refs)
                    .await
            }
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        if matches!(handle.mode, WorkspaceMode::None | WorkspaceMode::Isolated)
            || handle.backend == NON_GIT_BACKEND_NAME
        {
            return salvage_non_git_workspace(handle).await;
        }
        match handle.backend.as_str() {
            "hyperrepo" => self.hyperrepo.salvage(handle).await,
            "git-worktree" => self.git.salvage(handle).await,
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_name_validation_accepts_valid_slugs() {
        let max_len = "a".repeat(64);
        for valid in ["a", "0", "worker-1", "worker_2", "a0-b_c", max_len.as_str()] {
            validate_worker_name(valid)
                .unwrap_or_else(|err| panic!("expected '{valid}' to be valid, got {err}"));
        }
    }

    #[test]
    fn worker_name_validation_rejects_traversal_and_invalid_slugs() {
        let too_long = "a".repeat(65);
        for invalid in [
            "",
            "../escape",
            "foo/bar",
            "foo\\bar",
            ".",
            "..",
            "-flag",
            "--force",
            "_leading",
            "UpperCase",
            "has space",
            "worker.dot",
            "worker\0null",
            too_long.as_str(),
        ] {
            assert!(
                validate_worker_name(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn base_ref_validation_accepts_valid_refs_and_commits() {
        for valid in [
            "HEAD",
            "main",
            "refs/heads/main",
            "refs/heads/epsilon/worker-1",
            "refs/tags/v0.1.0",
            "deadbeef00000000000000000000000000000001",
            "feature/fix_login-2",
        ] {
            validate_base_ref(valid)
                .unwrap_or_else(|err| panic!("expected '{valid}' to be valid, got {err}"));
        }
    }

    #[test]
    fn base_ref_validation_rejects_flag_injection_and_unsafe_refs() {
        let too_long = "a".repeat(257);
        for invalid in [
            "",
            "-b",
            "--force",
            "--base=main",
            "/leading",
            "trailing/",
            ".hidden",
            "trailing.",
            "branch.lock",
            "a..b",
            "a//b",
            "a/.hidden",
            "HEAD@{0}",
            "HEAD~1",
            "HEAD^",
            "a:b",
            "has space",
            "has\nnewline",
            "has\0null",
            "a\\b",
            "a*b",
            "a?b",
            "a[0]",
            "$(whoami)",
            "`id`",
            too_long.as_str(),
        ] {
            assert!(
                validate_base_ref(invalid).is_err(),
                "expected base ref '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn relative_path_validation_rejects_traversal_and_absolute_paths() {
        assert!(validate_relative_path("src/lib.rs").is_ok());
        assert!(validate_relative_path("nested/dir/file.txt").is_ok());
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path("../escape.txt").is_err());
        assert!(validate_relative_path("a/../b.txt").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("./dot.txt").is_err());
    }

    #[tokio::test]
    async fn isolated_workspace_rejects_invalid_scope_ids_and_symlinks_and_salvages_memory() {
        let seq = NON_GIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "epsilon-ws-isolated-sec-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        std::fs::create_dir_all(&home).expect("create home");

        // Reject invalid / traversal ScopeIds fail-closed.
        for bad in ["../escape", "Upper", "a/b", ".hidden", "a..b", ""] {
            assert!(
                provision_isolated_workspace(&home, bad, NON_GIT_BACKEND_NAME)
                    .await
                    .is_err(),
                "expected invalid scope_id '{bad}' to be rejected"
            );
        }

        // Reject symlink planted at <home>/scopes/symlinked-scope (`O_NOFOLLOW` / symlink_metadata).
        #[cfg(unix)]
        {
            let outside = root.join("outside");
            std::fs::create_dir_all(&outside).expect("create outside");
            std::fs::create_dir_all(home.join("scopes")).expect("create scopes");
            std::os::unix::fs::symlink(&outside, home.join("scopes/symlinked-scope"))
                .expect("plant symlink");
            let err = provision_isolated_workspace(&home, "symlinked-scope", NON_GIT_BACKEND_NAME)
                .await
                .expect_err("symlink scope dir must fail closed");
            assert!(err.to_string().contains("symlink"), "err={err}");
        }

        // CompositeWorkspaceBackend provisions Isolated workspace, salvages MEMORY.md, and protects it.
        let composite = CompositeWorkspaceBackend::new();
        let home_str = home.to_str().expect("utf8 home");
        let handle = composite
            .create(home_str, "cos-mesh", WorkspaceMode::Isolated)
            .await
            .expect("composite isolated create");
        assert_eq!(handle.backend, NON_GIT_BACKEND_NAME);
        assert!(composite.fork(&handle, "forked").await.is_err());

        std::fs::write(
            Path::new(&handle.path).join("memory/MEMORY.md"),
            "# Notes\n- keep me\n",
        )
        .expect("write MEMORY.md");

        let report = composite.salvage(&handle).await.expect("salvage isolated");
        assert!(
            report
                .preserved_files
                .contains(&"memory/MEMORY.md".to_owned())
        );
        if let Some(ref patch_dir) = report.patch_path {
            let salvaged = std::fs::read_to_string(Path::new(patch_dir).join("memory/MEMORY.md"))
                .expect("read salvaged MEMORY.md");
            assert!(salvaged.contains("keep me"));
            let _ = std::fs::remove_dir_all(patch_dir);
        }

        assert!(matches!(
            composite.remove(&handle, false).await,
            Err(CoreError::DirtyWorkspace { .. })
        ));
        composite
            .remove(&handle, true)
            .await
            .expect("force remove isolated");
        assert!(!Path::new(&handle.path).exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn salvage_non_git_workspace_rejects_path_traversal_handle_name() {
        let root = std::env::temp_dir().join(format!(
            "epsilon-salvage-traversal-{}-{}",
            std::process::id(),
            NON_GIT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let handle = provision_isolated_workspace(&root, "agent.safe", NON_GIT_BACKEND_NAME)
            .await
            .expect("provision isolated");
        std::fs::write(
            Path::new(&handle.path).join("memory/MEMORY.md"),
            "# Secret note
",
        )
        .expect("write MEMORY.md");

        for hostile in ["../escape", "../../tmp/pwn", "a/b", "..", "", "BadUpper"] {
            let mut poisoned = handle.clone();
            poisoned.name = hostile.to_owned();
            let err = salvage_non_git_workspace(&poisoned)
                .await
                .expect_err(&format!("hostile handle.name '{hostile}' must fail closed"));
            assert!(
                matches!(err, CoreError::Workspace(ref msg) if msg.contains("invalid non-git workspace name")),
                "unexpected error for '{hostile}': {err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
