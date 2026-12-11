//! `hyperrepo` (`hr` CLI) workspace backend implementation (ADR 0008 `[D33]`).

use std::path::{Path, PathBuf};
use std::process::Stdio;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::WorkspaceMode;
use tokio::process::Command;
use tracing::{debug, warn};

use crate::git::{
    default_salvage_dir, format_dirty_reason, git_dirty_status, is_inside_work_tree,
    path_to_string, read_base_ref, record_base_ref, resolve_commit_sha, resolve_main_repo_root,
    run_git_readonly, salvage_worktree_to, validate_and_absolutize_dir,
};
use crate::validate_worker_name;

/// Workspace backend delegating to the `hr` (`hyperrepo`) CLI (ADR 0008 `[D33]`).
#[derive(Debug, Clone)]
pub struct HyperrepoBackend {
    hr_bin: PathBuf,
    git_bin: PathBuf,
    salvage_root: Option<PathBuf>,
}

impl Default for HyperrepoBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperrepoBackend {
    /// Create a `HyperrepoBackend` using `"hr"` and `"git"` from `PATH`.
    pub fn new() -> Self {
        Self {
            hr_bin: PathBuf::from("hr"),
            git_bin: PathBuf::from("git"),
            salvage_root: None,
        }
    }

    /// Override the `hr` CLI binary path (useful for custom installs and tests).
    pub fn with_hr_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.hr_bin = path.into();
        self
    }

    /// Override the `git` CLI binary path used alongside `hr`.
    pub fn with_git_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.git_bin = path.into();
        self
    }

    /// Configure an explicit salvage output directory.
    pub fn with_salvage_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.salvage_root = Some(dir.into());
        self
    }

    /// Return the configured `hr` binary path.
    pub fn hr_bin(&self) -> &Path {
        &self.hr_bin
    }

    /// Salvage uncommitted worker state into an explicit `dest` directory via `hr salvage`
    /// with a git/file-copy fallback.
    pub async fn salvage_to(
        &self,
        handle: &WorkspaceHandle,
        dest: &Path,
    ) -> CoreResult<SalvageReport> {
        validate_worker_name(&handle.name)?;
        let wt_path = Path::new(&handle.path);
        if !wt_path.is_dir() {
            return Err(CoreError::NotFound(format!(
                "workspace path '{}' does not exist",
                handle.path
            )));
        }

        let abs_dest = validate_and_absolutize_dir(dest, "salvage destination")?;

        tokio::fs::create_dir_all(&abs_dest).await.map_err(|err| {
            CoreError::Io(format!(
                "failed to create salvage directory '{}': {err}",
                abs_dest.display()
            ))
        })?;

        let dest_str = path_to_string(&abs_dest)?;
        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, wt_path).await;

        match run_hr(
            &self.hr_bin,
            &hr_cwd,
            &["salvage", "--", &handle.name, &dest_str],
        )
        .await
        {
            Ok(stdout) => {
                let parsed = parse_hr_salvage_output(&stdout);
                let has_artifacts =
                    parsed.patch_path.is_some() || !parsed.preserved_files.is_empty();
                if has_artifacts {
                    return Ok(parsed);
                }

                // If hr salvage succeeded without reporting explicit rescued files, verify whether
                // dirty git work remains and run the file-copy/diff fallback so nothing is lost.
                if is_inside_work_tree(&self.git_bin, wt_path).await? {
                    let dirty = git_dirty_status(&self.git_bin, wt_path, None).await?;
                    if !dirty.uncommitted_files.is_empty() {
                        return salvage_worktree_to(&self.git_bin, handle, &abs_dest).await;
                    }
                }
                Ok(parsed)
            }
            Err(err) => {
                warn!(
                    worker = %handle.name,
                    error = %err,
                    "hr salvage unavailable or failed; falling back to git/file salvage"
                );
                salvage_worktree_to(&self.git_bin, handle, &abs_dest).await
            }
        }
    }
}

#[async_trait]
impl WorkspaceBackend for HyperrepoBackend {
    fn name(&self) -> &'static str {
        "hyperrepo"
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        let root = Path::new(repo_path);
        if !root.is_dir() {
            return Ok(false);
        }

        if !is_executable_available(&self.hr_bin) {
            return Ok(false);
        }

        if root.join(".hyperrepo").exists() {
            return Ok(true);
        }

        // Fall back to probing `hr status` in repo_path when no `.hyperrepo` marker is present.
        let status = Command::new(&self.hr_bin)
            .arg("status")
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;

        match status {
            Ok(exit) => Ok(exit.success()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(CoreError::Workspace(format!(
                "failed to probe '{}' status in '{}': {err}",
                self.hr_bin.display(),
                root.display()
            ))),
        }
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        validate_worker_name(name)?;

        let root = Path::new(repo_path);
        if !root.is_dir() {
            return Err(CoreError::NotFound(format!(
                "repository path '{repo_path}' does not exist or is not a directory"
            )));
        }

        if mode == WorkspaceMode::Inherit {
            let canonical = tokio::fs::canonicalize(root)
                .await
                .unwrap_or_else(|_| root.to_path_buf());
            return Ok(WorkspaceHandle {
                name: name.to_owned(),
                path: path_to_string(&canonical)?,
                branch: None,
                mode: WorkspaceMode::Inherit,
                backend: self.name().to_owned(),
            });
        }

        let base_sha = if is_inside_work_tree(&self.git_bin, root).await? {
            Some(resolve_commit_sha(&self.git_bin, root, "HEAD").await?)
        } else {
            None
        };

        debug!(worker = name, repo = %root.display(), "creating hyperrepo worktree via hr create");
        let stdout = run_hr(&self.hr_bin, root, &["create", name]).await?;
        let parsed = parse_hr_workspace_output(&stdout, root, name)?;

        let wt_path = PathBuf::from(&parsed.path);
        if let Some(sha) = base_sha.as_deref()
            && is_inside_work_tree(&self.git_bin, &wt_path).await?
        {
            record_base_ref(&self.git_bin, &wt_path, sha).await?;
        }

        let branch = match parsed.branch {
            Some(branch) => Some(branch),
            None => detect_git_branch(&self.git_bin, &wt_path).await,
        };

        Ok(WorkspaceHandle {
            name: name.to_owned(),
            path: parsed.path,
            branch,
            mode,
            backend: self.name().to_owned(),
        })
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        validate_worker_name(&source.name)?;
        validate_worker_name(new_name)?;

        let source_path = Path::new(&source.path);
        if !source_path.is_dir() {
            return Err(CoreError::NotFound(format!(
                "source workspace path '{}' does not exist",
                source.path
            )));
        }

        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, source_path).await;
        // Inherit source's recorded base ref when present so unmerged commits stay protected
        // under PR-09; fall back to source's HEAD only if no base ref marker exists.
        let base_sha = if is_inside_work_tree(&self.git_bin, source_path).await? {
            match read_base_ref(&self.git_bin, source_path).await? {
                Some(recorded) => Some(recorded),
                None => Some(resolve_commit_sha(&self.git_bin, source_path, "HEAD").await?),
            }
        } else {
            None
        };

        debug!(
            source = %source.name,
            new_worker = new_name,
            cwd = %hr_cwd.display(),
            "forking hyperrepo worktree via hr fork"
        );
        let stdout = run_hr(&self.hr_bin, &hr_cwd, &["fork", &source.name, new_name]).await?;
        let parsed = parse_hr_workspace_output(&stdout, &hr_cwd, new_name)?;

        let wt_path = PathBuf::from(&parsed.path);
        if let Some(sha) = base_sha.as_deref()
            && is_inside_work_tree(&self.git_bin, &wt_path).await?
        {
            record_base_ref(&self.git_bin, &wt_path, sha).await?;
        }

        let branch = match parsed.branch {
            Some(branch) => Some(branch),
            None => detect_git_branch(&self.git_bin, &wt_path).await,
        };

        Ok(WorkspaceHandle {
            name: new_name.to_owned(),
            path: parsed.path,
            branch,
            mode: WorkspaceMode::Fork,
            backend: self.name().to_owned(),
        })
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        validate_worker_name(&handle.name)?;
        let wt_path = Path::new(&handle.path);
        if !wt_path.is_dir() {
            return Err(CoreError::NotFound(format!(
                "workspace path '{}' does not exist",
                handle.path
            )));
        }

        let mut status = git_dirty_status(&self.git_bin, wt_path, None).await?;

        // Also consult `hr status <worker>` and combine conservatively (fail closed on error).
        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, wt_path).await;
        let hr_stdout = run_hr(&self.hr_bin, &hr_cwd, &["status", &handle.name]).await?;
        if parse_hr_dirty_hint(&hr_stdout) {
            status.is_dirty = true;
        } else {
            status.is_dirty = status.has_uncommitted_work();
        }

        Ok(status)
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        if handle.mode == WorkspaceMode::Inherit {
            return Ok(());
        }

        validate_worker_name(&handle.name)?;

        // PR-09: ALWAYS enforce dirty teardown guard before invoking `hr remove`.
        let status = self.is_dirty(handle).await?;
        if status.has_uncommitted_work() && !force {
            return Err(CoreError::DirtyWorkspace {
                path: handle.path.clone(),
                reason: format_dirty_reason(&status),
            });
        }

        let wt_path = Path::new(&handle.path);
        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, wt_path).await;

        let args: Vec<&str> = if force {
            vec!["remove", "--force", &handle.name]
        } else {
            vec!["remove", &handle.name]
        };

        debug!(
            worker = %handle.name,
            force = force,
            cwd = %hr_cwd.display(),
            "removing hyperrepo worktree via hr remove"
        );
        run_hr(&self.hr_bin, &hr_cwd, &args).await?;
        Ok(())
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        let wt_path = Path::new(&handle.path);
        let dest = default_salvage_dir(
            &self.git_bin,
            wt_path,
            &handle.name,
            self.salvage_root.as_deref(),
        )
        .await?;
        self.salvage_to(handle, &dest).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHrWorkspace {
    path: String,
    branch: Option<String>,
}

async fn run_hr(hr_bin: &Path, cwd: &Path, args: &[&str]) -> CoreResult<String> {
    let output = Command::new(hr_bin)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            CoreError::Workspace(format!(
                "failed to spawn '{}' {} in '{}': {err}",
                hr_bin.display(),
                args.join(" "),
                cwd.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(CoreError::Workspace(format!(
            "hr {} failed in '{}' (status {}): {}",
            args.join(" "),
            cwd.display(),
            output.status,
            detail
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn resolve_hr_command_cwd(git_bin: &Path, wt_path: &Path) -> PathBuf {
    if let Ok(main_root) = resolve_main_repo_root(git_bin, wt_path).await {
        return main_root;
    }
    wt_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| wt_path.to_path_buf())
}

async fn detect_git_branch(git_bin: &Path, wt_path: &Path) -> Option<String> {
    if !wt_path.is_dir() {
        return None;
    }
    let out = run_git_readonly(git_bin, wt_path, &["rev-parse", "--abbrev-ref", "HEAD"])
        .await
        .ok()?;
    let branch = String::from_utf8_lossy(&out).trim().to_owned();
    if branch.is_empty() || branch == "HEAD" {
        None
    } else {
        Some(branch)
    }
}

fn parse_hr_workspace_output(
    stdout: &str,
    base_dir: &Path,
    worker_name: &str,
) -> CoreResult<ParsedHrWorkspace> {
    let mut path: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut non_empty_lines = Vec::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        non_empty_lines.push(line);

        if let Some(val) = line
            .strip_prefix("path=")
            .or_else(|| line.strip_prefix("worktree="))
            .or_else(|| line.strip_prefix("path:"))
            .or_else(|| line.strip_prefix("worktree:"))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                path = Some(trimmed.to_owned());
            }
        } else if let Some(val) = line
            .strip_prefix("branch=")
            .or_else(|| line.strip_prefix("branch:"))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                branch = Some(trimmed.to_owned());
            }
        }
    }

    if path.is_none()
        && let Some(&last) = non_empty_lines.last()
    {
        path = Some(last.to_owned());
    }

    let raw_path = path.ok_or_else(|| {
        CoreError::Workspace(format!(
            "hr did not report a workspace path for worker '{worker_name}'"
        ))
    })?;

    let candidate = PathBuf::from(&raw_path);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        base_dir.join(candidate)
    };

    if !resolved.is_dir() {
        return Err(CoreError::Workspace(format!(
            "hr reported workspace path '{}' for worker '{worker_name}', which does not exist",
            resolved.display()
        )));
    }

    let canonical = std::fs::canonicalize(&resolved).unwrap_or(resolved);
    Ok(ParsedHrWorkspace {
        path: path_to_string(&canonical)?,
        branch,
    })
}

fn parse_hr_dirty_hint(stdout: &str) -> bool {
    for line in stdout.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower == "dirty"
            || lower.contains("dirty=true")
            || lower.contains("dirty: true")
            || lower.contains("state=dirty")
            || lower.contains("status=dirty")
            || lower.contains("\"dirty\":true")
            || lower.contains("\"dirty\": true")
        {
            return true;
        }
    }
    false
}

fn parse_hr_salvage_output(stdout: &str) -> SalvageReport {
    let mut patch_path = None;
    let mut preserved_files = Vec::new();
    let mut note_lines = Vec::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line
            .strip_prefix("patch=")
            .or_else(|| line.strip_prefix("patch:"))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                patch_path = Some(trimmed.to_owned());
            }
        } else if let Some(val) = line
            .strip_prefix("file=")
            .or_else(|| line.strip_prefix("file:"))
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                preserved_files.push(trimmed.to_owned());
            }
        } else {
            note_lines.push(line.to_owned());
        }
    }

    preserved_files.sort();
    let notes = if note_lines.is_empty() {
        "salvaged via hr salvage".to_owned()
    } else {
        note_lines.join("; ")
    };

    SalvageReport {
        patch_path,
        preserved_files,
        notes,
    }
}

fn is_executable_available(bin: &Path) -> bool {
    if bin.as_os_str().is_empty() {
        return false;
    }

    if bin.components().count() > 1 || bin.is_absolute() {
        return is_executable_file(bin);
    }

    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if is_executable_file(&dir.join(bin)) {
            return true;
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hr_dirty_hint_detects_dirty_markers() {
        assert!(parse_hr_dirty_hint("dirty=true\n"));
        assert!(parse_hr_dirty_hint("worker-1: status=dirty\n"));
        assert!(parse_hr_dirty_hint("{\"dirty\": true}\n"));
        assert!(!parse_hr_dirty_hint("dirty=false\nstatus=clean\n"));
        assert!(!parse_hr_dirty_hint("clean\n"));
    }

    #[test]
    fn parse_hr_salvage_output_extracts_patch_and_files() {
        let report =
            parse_hr_salvage_output("patch=/tmp/changes.patch\nfile=b.rs\nfile=a.rs\nrescued ok\n");
        assert_eq!(report.patch_path.as_deref(), Some("/tmp/changes.patch"));
        assert_eq!(report.preserved_files, vec!["a.rs", "b.rs"]);
        assert_eq!(report.notes, "rescued ok");
    }
}
