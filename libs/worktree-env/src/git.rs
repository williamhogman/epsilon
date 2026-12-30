//! Portable stock `git worktree` backend implementation (ADR 0008).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{debug, warn};

use crate::error::{WorktreeEnvError, WorktreeEnvResult};
pub use crate::types::is_safe_relative_path;
use crate::types::{
    DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle, WorktreeConfigPaths,
    WorktreeMode, validate_relative_path, validate_single_path_component, validate_worker_name,
};

const BASE_REF_FILENAME: &str = "epsilon-base-ref";
#[cfg(test)]
const DEFAULT_SIBLING_ROOT_DIRNAME: &str = ".epsilon-worktrees";
const DEFAULT_SALVAGE_DIR_PREFIX: &str = "epsilon-salvage";

static SALVAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Controls where `GitWorktreeBackend` places linked worktrees.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WorktreeRoot {
    /// Sibling directory `<repo_parent>/.epsilon-worktrees/<repo_name>/<worker_name>`.
    #[default]
    Sibling,
    /// Explicit root directory `<dir>/<worker_name>`.
    Directory(PathBuf),
}

/// Portable workspace backend using stock `git worktree` (ADR 0008).
#[derive(Debug, Clone)]
pub struct GitWorktreeBackend {
    git_bin: PathBuf,
    worktree_root: WorktreeRoot,
    base_ref: Option<String>,
    salvage_root: Option<PathBuf>,
    config_paths: WorktreeConfigPaths,
}

impl Default for GitWorktreeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl GitWorktreeBackend {
    /// Create a `GitWorktreeBackend` using `git` from `PATH` and sibling worktree directories.
    pub fn new() -> Self {
        Self {
            git_bin: PathBuf::from("git"),
            worktree_root: WorktreeRoot::Sibling,
            base_ref: None,
            salvage_root: None,
            config_paths: WorktreeConfigPaths::default(),
        }
    }

    /// Override the `git` executable path.
    pub fn with_git_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.git_bin = path.into();
        self
    }

    /// Configure where linked worktrees are created.
    pub fn with_worktree_root(mut self, root: WorktreeRoot) -> Self {
        self.worktree_root = root;
        self
    }

    /// Configure an explicit default base ref (e.g. `"main"` or commit SHA) for new worktrees.
    pub fn with_base_ref(mut self, base_ref: impl Into<String>) -> Self {
        self.base_ref = Some(base_ref.into());
        self
    }

    /// Configure an explicit root directory where `salvage` writes rescued patches and files.
    pub fn with_salvage_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.salvage_root = Some(dir.into());
        self
    }

    /// Configure parameterized hydration/config paths and naming prefixes.
    pub fn with_config_paths(mut self, config_paths: WorktreeConfigPaths) -> Self {
        self.config_paths = config_paths;
        self
    }

    /// Create an isolated linked worktree at an optional explicit `base_ref` and `WorktreeRoot`.
    pub async fn create_worktree(
        &self,
        repo_path: &str,
        worker_name: &str,
        base_ref: Option<&str>,
        worktree_root: Option<&WorktreeRoot>,
    ) -> WorktreeEnvResult<WorkspaceHandle> {
        self.create_worktree_with_mode(
            repo_path,
            worker_name,
            WorktreeMode::Worktree,
            base_ref,
            worktree_root,
        )
        .await
    }

    /// Salvage uncommitted tracked diffs and dirty/untracked files from `handle` into `dest`.
    pub async fn salvage_to(
        &self,
        handle: &WorkspaceHandle,
        dest: &Path,
    ) -> WorktreeEnvResult<SalvageReport> {
        salvage_worktree_to_with_config_paths(&self.git_bin, handle, dest, &self.config_paths).await
    }

    async fn create_worktree_with_mode(
        &self,
        repo_path: &str,
        worker_name: &str,
        mode: WorktreeMode,
        base_ref: Option<&str>,
        worktree_root: Option<&WorktreeRoot>,
    ) -> WorktreeEnvResult<WorkspaceHandle> {
        match mode {
            WorktreeMode::None => {
                return crate::provision_scratch_workspace(None, worker_name, self.name()).await;
            }
            WorktreeMode::Isolated => {
                return crate::provision_isolated_workspace(
                    Path::new(repo_path),
                    worker_name,
                    self.name(),
                )
                .await;
            }
            WorktreeMode::Inherit => {
                validate_worker_name(worker_name)?;
                let repo_root = resolve_repo_toplevel(&self.git_bin, Path::new(repo_path)).await?;
                return Ok(WorkspaceHandle {
                    name: worker_name.to_owned(),
                    path: path_to_string(&repo_root)?,
                    branch: None,
                    mode: WorktreeMode::Inherit,
                    backend: self.name().to_owned(),
                });
            }
            WorktreeMode::Worktree | WorktreeMode::Fork => {
                validate_worker_name(worker_name)?;
            }
        }

        let repo_root = resolve_repo_toplevel(&self.git_bin, Path::new(repo_path)).await?;

        let effective_base = base_ref.or(self.base_ref.as_deref()).unwrap_or("HEAD");
        validate_git_ref(effective_base)?;

        let base_sha = resolve_commit_sha(&self.git_bin, &repo_root, effective_base).await?;
        let branch = build_worker_branch(&self.config_paths.branch_prefix, worker_name)?;

        if branch_exists(&self.git_bin, &repo_root, &branch).await? {
            return Err(WorktreeEnvError::Workspace(format!(
                "branch '{branch}' already exists in repository '{}'",
                repo_root.display()
            )));
        }

        let root_cfg = worktree_root.unwrap_or(&self.worktree_root);
        let target_path = resolve_worktree_path(
            &repo_root,
            worker_name,
            root_cfg,
            &self.config_paths.sibling_root_dirname,
        )?;
        ensure_target_path_available(&target_path).await?;

        debug!(
            worker = worker_name,
            branch = %branch,
            path = %target_path.display(),
            base = %base_sha,
            "creating git worktree"
        );

        let target_str = path_to_string(&target_path)?;
        run_git_write(
            &self.git_bin,
            &repo_root,
            &[
                "worktree",
                "add",
                "-b",
                &branch,
                "--",
                &target_str,
                &base_sha,
            ],
        )
        .await?;

        let main_repo_root = resolve_main_repo_root(&self.git_bin, &repo_root)
            .await
            .unwrap_or_else(|_| repo_root.clone());
        let post_create_result: WorktreeEnvResult<()> = async {
            record_base_ref_with_file(
                &self.git_bin,
                &target_path,
                &base_sha,
                &self.config_paths.base_ref_filename,
            )
            .await?;
            crate::hydrate::hydrate_worktree_with_config_paths(
                &self.git_bin,
                &main_repo_root,
                &target_path,
                worker_name,
                &self.config_paths,
            )
            .await?;
            Ok(())
        }
        .await;
        if let Err(err) = post_create_result {
            let _ = cleanup_failed_worktree(
                &self.git_bin,
                &repo_root,
                &target_path,
                &branch,
                &self.config_paths.branch_prefix,
            )
            .await;
            return Err(err);
        }

        let canonical_target = tokio::fs::canonicalize(&target_path)
            .await
            .unwrap_or(target_path);

        Ok(WorkspaceHandle {
            name: worker_name.to_owned(),
            path: path_to_string(&canonical_target)?,
            branch: Some(branch),
            mode,
            backend: self.name().to_owned(),
        })
    }
}

#[async_trait]
impl WorkspaceBackend for GitWorktreeBackend {
    fn name(&self) -> &'static str {
        "git-worktree"
    }

    async fn detect(&self, repo_path: &str) -> WorktreeEnvResult<bool> {
        let path = Path::new(repo_path);
        if !path.is_dir() {
            return Ok(false);
        }
        is_inside_work_tree(&self.git_bin, path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorktreeMode,
    ) -> WorktreeEnvResult<WorkspaceHandle> {
        self.create_worktree_with_mode(repo_path, name, mode, None, None)
            .await
    }

    async fn fork(
        &self,
        source: &WorkspaceHandle,
        new_name: &str,
    ) -> WorktreeEnvResult<WorkspaceHandle> {
        if matches!(source.mode, WorktreeMode::None | WorktreeMode::Isolated) {
            return Err(WorktreeEnvError::InvalidState(format!(
                "cannot git-fork non-git workspace '{}' (mode '{:?}')",
                source.name, source.mode
            )));
        }
        validate_worker_name(new_name)?;

        let source_path = Path::new(&source.path);
        if !source_path.is_dir() {
            return Err(WorktreeEnvError::NotFound(format!(
                "source workspace path '{}' does not exist",
                source.path
            )));
        }

        let source_root = resolve_repo_toplevel(&self.git_bin, source_path).await?;
        let main_repo_root = resolve_main_repo_root(&self.git_bin, &source_root).await?;
        let source_head = resolve_commit_sha(&self.git_bin, &source_root, "HEAD").await?;

        // Inherit source's base ref when tracked so unmerged commits stay protected under PR-09.
        let inherited_base = read_base_ref_with_file(
            &self.git_bin,
            &source_root,
            &self.config_paths.base_ref_filename,
        )
        .await?
        .unwrap_or_else(|| source_head.clone());

        let branch = build_worker_branch(&self.config_paths.branch_prefix, new_name)?;
        if branch_exists(&self.git_bin, &main_repo_root, &branch).await? {
            return Err(WorktreeEnvError::Workspace(format!(
                "branch '{branch}' already exists in repository '{}'",
                main_repo_root.display()
            )));
        }

        let target_path = resolve_worktree_path(
            &main_repo_root,
            new_name,
            &self.worktree_root,
            &self.config_paths.sibling_root_dirname,
        )?;
        ensure_target_path_available(&target_path).await?;

        let target_str = path_to_string(&target_path)?;
        run_git_write(
            &self.git_bin,
            &main_repo_root,
            &[
                "worktree",
                "add",
                "-b",
                &branch,
                "--",
                &target_str,
                &source_head,
            ],
        )
        .await?;

        // Copy tracked diffs and untracked non-ignored files without mutating the source worktree.
        let fork_result: WorktreeEnvResult<()> = async {
            record_base_ref_with_file(
                &self.git_bin,
                &target_path,
                &inherited_base,
                &self.config_paths.base_ref_filename,
            )
            .await?;
            copy_uncommitted_state(&self.git_bin, &source_root, &target_path).await?;
            crate::hydrate::hydrate_worktree_with_config_paths(
                &self.git_bin,
                &main_repo_root,
                &target_path,
                new_name,
                &self.config_paths,
            )
            .await?;
            Ok(())
        }
        .await;

        if let Err(err) = fork_result {
            let _ = cleanup_failed_worktree(
                &self.git_bin,
                &main_repo_root,
                &target_path,
                &branch,
                &self.config_paths.branch_prefix,
            )
            .await;
            return Err(err);
        }

        let canonical_target = tokio::fs::canonicalize(&target_path)
            .await
            .unwrap_or(target_path);

        Ok(WorkspaceHandle {
            name: new_name.to_owned(),
            path: path_to_string(&canonical_target)?,
            branch: Some(branch),
            mode: WorktreeMode::Fork,
            backend: self.name().to_owned(),
        })
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> WorktreeEnvResult<DirtyStatus> {
        self.is_dirty_with_merged_refs(handle, &[]).await
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> WorktreeEnvResult<DirtyStatus> {
        if matches!(handle.mode, WorktreeMode::None | WorktreeMode::Isolated) {
            return crate::non_git_dirty_status(handle).await;
        }
        git_dirty_status_with_config_paths(
            &self.git_bin,
            Path::new(&handle.path),
            self.base_ref.as_deref(),
            handle.branch.as_deref(),
            extra_merged_refs,
            &self.config_paths,
        )
        .await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> WorktreeEnvResult<()> {
        self.remove_with_merged_refs(handle, force, &[]).await
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> WorktreeEnvResult<()> {
        match handle.mode {
            WorktreeMode::Inherit => return Ok(()),
            WorktreeMode::None | WorktreeMode::Isolated => {
                return crate::remove_non_git_workspace(handle, force).await;
            }
            WorktreeMode::Worktree | WorktreeMode::Fork => {}
        }

        // PR-09: ALWAYS inspect dirty status before removing anything.
        let status = self
            .is_dirty_with_merged_refs(handle, extra_merged_refs)
            .await?;
        if status.has_uncommitted_work() && !force {
            return Err(WorktreeEnvError::DirtyWorkspace {
                path: handle.path.clone(),
                reason: format_dirty_reason(&status),
            });
        }

        let wt_path = Path::new(&handle.path);
        if !is_linked_worktree(&self.git_bin, wt_path).await? {
            return Err(WorktreeEnvError::Workspace(format!(
                "refusing to remove '{}': path is not a linked git worktree",
                handle.path
            )));
        }

        let main_repo_root = resolve_main_repo_root(&self.git_bin, wt_path).await?;
        let abs_wt_path = tokio::fs::canonicalize(wt_path)
            .await
            .unwrap_or_else(|_| wt_path.to_path_buf());
        let wt_str = path_to_string(&abs_wt_path)?;

        // PR-09 has already verified the worktree is clean (or `force` was explicitly passed).
        // Unlink any recorded live hydrated symlinks first so `git worktree remove` succeeds
        // cleanly without `--force` and without ever touching main repo targets or `.git/info/exclude`.
        crate::hydrate::unlink_recorded_hydrated_symlinks_with_file(
            &self.git_bin,
            wt_path,
            &self.config_paths.hydrated_symlinks_metadata_file,
        )
        .await?;

        let mut args = vec!["worktree", "remove"];
        if force {
            args.push("--force");
        }
        args.push("--");
        args.push(&wt_str);

        run_git_write(&self.git_bin, &main_repo_root, &args).await?;

        // Clean up the dedicated `<branch_prefix><worker>` branch if present.
        let branch_prefix = self.config_paths.branch_prefix.as_str();
        if !branch_prefix.is_empty()
            && let Some(branch) = handle.branch.as_deref()
            && branch.starts_with(branch_prefix)
            && branch_exists(&self.git_bin, &main_repo_root, branch).await?
        {
            let flag = if force { "-D" } else { "-d" };
            if let Err(err) = run_git_write(
                &self.git_bin,
                &main_repo_root,
                &["branch", flag, "--", branch],
            )
            .await
            {
                // `git branch -d` checks ancestry only against `main_repo_root`'s HEAD.
                // When commits were verified merged into a spawning parent branch in
                // `extra_merged_refs`, re-verify branch tip ancestry against those refs
                // before deleting with `-D` so nested worktree cleanup leaves no stale branch.
                let mut deleted_via_parent_merge = false;
                if !force
                    && !extra_merged_refs.is_empty()
                    && let Ok(Some(branch_sha)) =
                        try_resolve_commit_sha(&self.git_bin, &main_repo_root, branch).await
                {
                    for extra_ref in extra_merged_refs {
                        if is_own_branch_ref(extra_ref, Some(branch)) {
                            continue;
                        }
                        if let Ok(Some(extra_sha)) =
                            try_resolve_commit_sha(&self.git_bin, &main_repo_root, extra_ref).await
                            && matches!(
                                is_commit_ancestor(
                                    &self.git_bin,
                                    &main_repo_root,
                                    &branch_sha,
                                    &extra_sha,
                                )
                                .await,
                                Ok(true)
                            )
                        {
                            if let Err(del_err) = run_git_write(
                                &self.git_bin,
                                &main_repo_root,
                                &["branch", "-D", "--", branch],
                            )
                            .await
                            {
                                warn!(
                                    branch = branch,
                                    parent_ref = extra_ref.as_str(),
                                    error = %del_err,
                                    "failed to delete parent-merged worker branch after worktree removal"
                                );
                            }
                            deleted_via_parent_merge = true;
                            break;
                        }
                    }
                }
                if !deleted_via_parent_merge {
                    warn!(
                        branch = branch,
                        error = %err,
                        "failed to delete worker branch after worktree removal"
                    );
                }
            }
        }

        Ok(())
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> WorktreeEnvResult<SalvageReport> {
        if matches!(handle.mode, WorktreeMode::None | WorktreeMode::Isolated) {
            return crate::salvage_non_git_workspace(handle).await;
        }
        let wt_path = Path::new(&handle.path);
        let dest = default_salvage_dir_with_prefix(
            &self.git_bin,
            wt_path,
            &handle.name,
            self.salvage_root.as_deref(),
            &self.config_paths.salvage_dir_prefix,
        )
        .await?;
        self.salvage_to(handle, &dest).await
    }
}

/// Format a human-readable reason string for `WorktreeEnvError::DirtyWorkspace` (`PR-09`).
pub fn format_dirty_reason(status: &DirtyStatus) -> String {
    format!(
        "{} uncommitted file(s), {} unmerged commit(s)",
        status.uncommitted_files.len(),
        status.unmerged_commits
    )
}

/// Execute a read-only `git` probe with `GIT_OPTIONAL_LOCKS=0`.
pub async fn run_git_readonly(
    git_bin: &Path,
    cwd: &Path,
    args: &[&str],
) -> WorktreeEnvResult<Vec<u8>> {
    let output = Command::new(git_bin)
        .arg("-C")
        .arg(cwd)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to spawn '{}' in '{}': {err}",
                git_bin.display(),
                cwd.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(WorktreeEnvError::Workspace(format!(
            "git {} failed in '{}' (status {}): {}",
            args.join(" "),
            cwd.display(),
            output.status,
            stderr
        )));
    }
    Ok(output.stdout)
}

/// Execute a mutating `git` command with standard locking.
pub async fn run_git_write(
    git_bin: &Path,
    cwd: &Path,
    args: &[&str],
) -> WorktreeEnvResult<Vec<u8>> {
    let output = Command::new(git_bin)
        .arg("-C")
        .arg(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to spawn '{}' in '{}': {err}",
                git_bin.display(),
                cwd.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(WorktreeEnvError::Workspace(format!(
            "git {} failed in '{}' (status {}): {}",
            args.join(" "),
            cwd.display(),
            output.status,
            stderr
        )));
    }
    Ok(output.stdout)
}

/// Check if `path` is inside a git working tree using `GIT_OPTIONAL_LOCKS=0`.
pub async fn is_inside_work_tree(git_bin: &Path, path: &Path) -> WorktreeEnvResult<bool> {
    let output = Command::new(git_bin)
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--is-inside-work-tree"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => {
            Ok(String::from_utf8_lossy(&out.stdout).trim() == "true")
        }
        Ok(_) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(WorktreeEnvError::Workspace(format!(
            "failed to probe git repository '{}': {err}",
            path.display()
        ))),
    }
}

/// Resolve the top-level working tree directory for `path`.
pub async fn resolve_repo_toplevel(git_bin: &Path, path: &Path) -> WorktreeEnvResult<PathBuf> {
    if !path.is_dir() {
        return Err(WorktreeEnvError::NotFound(format!(
            "repository path '{}' does not exist or is not a directory",
            path.display()
        )));
    }
    let out = run_git_readonly(git_bin, path, &["rev-parse", "--show-toplevel"]).await?;
    let trimmed = String::from_utf8_lossy(&out).trim().to_owned();
    if trimmed.is_empty() {
        return Err(WorktreeEnvError::Workspace(format!(
            "git rev-parse --show-toplevel returned empty output for '{}'",
            path.display()
        )));
    }
    Ok(PathBuf::from(trimmed))
}

/// Resolve the worktree's own gitdir (`--git-dir`) as an absolute path.
pub async fn resolve_git_dir(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<PathBuf> {
    let out = run_git_readonly(git_bin, wt_path, &["rev-parse", "--absolute-git-dir"]).await?;
    let trimmed = String::from_utf8_lossy(&out).trim().to_owned();
    if trimmed.is_empty() {
        return Err(WorktreeEnvError::Workspace(format!(
            "git rev-parse --absolute-git-dir returned empty output for '{}'",
            wt_path.display()
        )));
    }
    Ok(PathBuf::from(trimmed))
}

/// Resolve the shared common gitdir (`--git-common-dir`) as an absolute path.
pub async fn resolve_git_common_dir(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<PathBuf> {
    let out = run_git_readonly(git_bin, wt_path, &["rev-parse", "--git-common-dir"]).await?;
    let trimmed = String::from_utf8_lossy(&out).trim().to_owned();
    if trimmed.is_empty() {
        return Err(WorktreeEnvError::Workspace(format!(
            "git rev-parse --git-common-dir returned empty output for '{}'",
            wt_path.display()
        )));
    }
    let candidate = PathBuf::from(trimmed);
    let abs = if candidate.is_absolute() {
        candidate
    } else {
        wt_path.join(candidate)
    };
    Ok(tokio::fs::canonicalize(&abs).await.unwrap_or(abs))
}

/// Resolve the main repository working tree root for either the main repo or a linked worktree.
pub async fn resolve_main_repo_root(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<PathBuf> {
    let common_dir = resolve_git_common_dir(git_bin, wt_path).await?;
    if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
        && let Some(parent) = common_dir.parent()
    {
        return Ok(parent.to_path_buf());
    }
    resolve_repo_toplevel(git_bin, wt_path).await
}

/// Return true if `wt_path` is a linked worktree rather than the primary repository checkout.
pub async fn is_linked_worktree(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<bool> {
    let git_dir = resolve_git_dir(git_bin, wt_path).await?;
    let common_dir = resolve_git_common_dir(git_bin, wt_path).await?;
    let canon_git_dir = tokio::fs::canonicalize(&git_dir).await.unwrap_or(git_dir);
    let canon_common_dir = tokio::fs::canonicalize(&common_dir)
        .await
        .unwrap_or(common_dir);
    Ok(canon_git_dir != canon_common_dir)
}

/// Resolve a git ref to its full commit SHA.
pub async fn resolve_commit_sha(
    git_bin: &Path,
    repo_root: &Path,
    rev: &str,
) -> WorktreeEnvResult<String> {
    let spec = format!("{rev}^{{commit}}");
    let out = run_git_readonly(git_bin, repo_root, &["rev-parse", "--verify", &spec]).await?;
    let sha = String::from_utf8_lossy(&out).trim().to_owned();
    if sha.is_empty() {
        return Err(WorktreeEnvError::Workspace(format!(
            "failed to resolve commit SHA for ref '{rev}'"
        )));
    }
    Ok(sha)
}

/// Record the worktree's base commit SHA inside its private gitdir for `PR-09` unmerged checks.
pub async fn record_base_ref(
    git_bin: &Path,
    wt_path: &Path,
    base_sha: &str,
) -> WorktreeEnvResult<()> {
    record_base_ref_with_file(git_bin, wt_path, base_sha, BASE_REF_FILENAME).await
}

/// Record the worktree's base commit SHA inside its private gitdir using a custom marker filename.
pub async fn record_base_ref_with_file(
    git_bin: &Path,
    wt_path: &Path,
    base_sha: &str,
    base_ref_filename: &str,
) -> WorktreeEnvResult<()> {
    validate_single_path_component(base_ref_filename, "base_ref_filename")?;
    let git_dir = resolve_git_dir(git_bin, wt_path).await?;
    let marker = git_dir.join(base_ref_filename);
    tokio::fs::write(&marker, format!("{base_sha}\n"))
        .await
        .map_err(|err| {
            WorktreeEnvError::Io(format!(
                "failed to record base ref at '{}': {err}",
                marker.display()
            ))
        })
}

/// Read the recorded base commit SHA for a worktree, if one was written.
pub async fn read_base_ref(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<Option<String>> {
    read_base_ref_with_file(git_bin, wt_path, BASE_REF_FILENAME).await
}

/// Read the recorded base commit SHA for a worktree using a custom marker filename.
pub async fn read_base_ref_with_file(
    git_bin: &Path,
    wt_path: &Path,
    base_ref_filename: &str,
) -> WorktreeEnvResult<Option<String>> {
    validate_single_path_component(base_ref_filename, "base_ref_filename")?;
    let git_dir = resolve_git_dir(git_bin, wt_path).await?;
    let marker = git_dir.join(base_ref_filename);
    match tokio::fs::read_to_string(&marker).await {
        Ok(content) => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorktreeEnvError::Io(format!(
            "failed to read base ref marker '{}': {err}",
            marker.display()
        ))),
    }
}

/// Resolve the main repository's current `HEAD` commit SHA via the shared common gitdir.
///
/// Uses `--git-dir <common_dir>` with `GIT_DIR`, `GIT_WORK_TREE`, and `GIT_COMMON_DIR` cleared so
/// linked worktrees always read `<common_dir>/HEAD` (the main repository's `HEAD`) rather than the
/// linked worktree's own `HEAD`. Fails closed if the main repository `HEAD` is unborn, missing, or
/// invalid (`PR-09`).
async fn resolve_main_repo_head(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<String> {
    let common_dir = resolve_git_common_dir(git_bin, wt_path).await?;
    let output = Command::new(git_bin)
        .arg("--git-dir")
        .arg(&common_dir)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to spawn '{}' to resolve main repository HEAD in '{}': {err}",
                git_bin.display(),
                common_dir.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(WorktreeEnvError::Workspace(format!(
            "failed to resolve main repository HEAD in '{}' (status {}): {}",
            common_dir.display(),
            output.status,
            stderr
        )));
    }

    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.is_empty() {
        return Err(WorktreeEnvError::Workspace(format!(
            "empty main repository HEAD commit SHA in '{}'",
            common_dir.display()
        )));
    }
    validate_git_ref(&sha)?;
    Ok(sha)
}

/// Count commits reachable from `head` that are not reachable from `base` (`{base}..{head}`).
async fn count_commits_in_range(
    git_bin: &Path,
    wt_path: &Path,
    base: &str,
    head: &str,
) -> WorktreeEnvResult<usize> {
    validate_git_ref(base)?;
    validate_git_ref(head)?;
    let range = format!("{base}..{head}");
    let out = run_git_readonly(git_bin, wt_path, &["rev-list", "--count", &range, "--"]).await?;
    let text = String::from_utf8_lossy(&out).trim().to_owned();
    text.parse::<usize>().map_err(|err| {
        WorktreeEnvError::Workspace(format!(
            "invalid commit count '{text}' from git rev-list --count {range}: {err}"
        ))
    })
}

/// Return `Ok(true)` if `ancestor_sha` is an ancestor of (or equal to) `descendant_sha` (exit 0),
/// `Ok(false)` if it is not (exit 1), and fail closed (`Err`) on any git error (exit > 1 or signal).
async fn is_commit_ancestor(
    git_bin: &Path,
    wt_path: &Path,
    ancestor_sha: &str,
    descendant_sha: &str,
) -> WorktreeEnvResult<bool> {
    validate_git_ref(ancestor_sha)?;
    validate_git_ref(descendant_sha)?;

    let output = Command::new(git_bin)
        .arg("-C")
        .arg(wt_path)
        .args([
            "merge-base",
            "--is-ancestor",
            "--",
            ancestor_sha,
            descendant_sha,
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to spawn '{}' merge-base --is-ancestor in '{}': {err}",
                git_bin.display(),
                wt_path.display()
            ))
        })?;

    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(WorktreeEnvError::Workspace(format!(
                "git merge-base --is-ancestor {} {} failed in '{}' (status {}): {}",
                ancestor_sha,
                descendant_sha,
                wt_path.display(),
                output.status,
                stderr
            )))
        }
    }
}

fn is_own_branch_ref(extra_ref: &str, own_branch: Option<&str>) -> bool {
    let Some(branch) = own_branch else {
        return false;
    };
    extra_ref == branch || extra_ref.strip_prefix("refs/heads/") == Some(branch)
}

/// Resolve a git ref to its full commit SHA, returning `Ok(None)` if the ref does not exist
/// (exit 1) and failing closed (`Err`) on invalid syntax or git errors (`PR-08`, `PR-09`).
async fn try_resolve_commit_sha(
    git_bin: &Path,
    repo_root: &Path,
    rev: &str,
) -> WorktreeEnvResult<Option<String>> {
    validate_git_ref(rev)?;
    if rev == "HEAD" {
        return Err(WorktreeEnvError::Workspace(
            "extra_merged_refs must name an explicit branch or commit ref, not 'HEAD'".to_owned(),
        ));
    }
    let spec = format!("{rev}^{{commit}}");
    let output = Command::new(git_bin)
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", "--quiet", &spec])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to spawn '{}' rev-parse for ref '{}' in '{}': {err}",
                git_bin.display(),
                rev,
                repo_root.display()
            ))
        })?;

    match output.status.code() {
        Some(0) => {
            let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if sha.is_empty() {
                return Err(WorktreeEnvError::Workspace(format!(
                    "empty commit SHA resolved for ref '{rev}'"
                )));
            }
            validate_git_ref(&sha)?;
            Ok(Some(sha))
        }
        Some(1) => Ok(None),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(WorktreeEnvError::Workspace(format!(
                "git rev-parse --verify '{}' failed in '{}' (status {}): {}",
                spec,
                repo_root.display(),
                output.status,
                stderr
            )))
        }
    }
}

/// Inspect a git worktree for uncommitted files and unmerged commits (`PR-09`).
pub async fn git_dirty_status(
    git_bin: &Path,
    wt_path: &Path,
    fallback_base_ref: Option<&str>,
) -> WorktreeEnvResult<DirtyStatus> {
    git_dirty_status_with_extra_refs(git_bin, wt_path, fallback_base_ref, None, &[]).await
}

/// Inspect a git worktree for uncommitted files and unmerged commits (`PR-09`), treating commits
/// reachable from either the main repository's HEAD or any valid ref in `extra_merged_refs` (such
/// as a spawning parent Director's branch HEAD) as merged (Card #166).
pub async fn git_dirty_status_with_extra_refs(
    git_bin: &Path,
    wt_path: &Path,
    fallback_base_ref: Option<&str>,
    own_branch: Option<&str>,
    extra_merged_refs: &[String],
) -> WorktreeEnvResult<DirtyStatus> {
    git_dirty_status_with_config_paths(
        git_bin,
        wt_path,
        fallback_base_ref,
        own_branch,
        extra_merged_refs,
        &WorktreeConfigPaths::default(),
    )
    .await
}

/// Inspect a git worktree for uncommitted files and unmerged commits (`PR-09`) using parameterized
/// [`WorktreeConfigPaths`] (`hydrated_symlinks_metadata_file` and `base_ref_filename`).
pub async fn git_dirty_status_with_config_paths(
    git_bin: &Path,
    wt_path: &Path,
    fallback_base_ref: Option<&str>,
    own_branch: Option<&str>,
    extra_merged_refs: &[String],
    config_paths: &WorktreeConfigPaths,
) -> WorktreeEnvResult<DirtyStatus> {
    if !wt_path.is_dir() {
        return Err(WorktreeEnvError::NotFound(format!(
            "workspace path '{}' does not exist",
            wt_path.display()
        )));
    }

    // Fail closed immediately on any malformed extra merged ref (`PR-08`).
    for extra_ref in extra_merged_refs {
        validate_git_ref(extra_ref)?;
        if extra_ref == "HEAD" {
            return Err(WorktreeEnvError::Workspace(
                "extra_merged_refs must name an explicit branch or commit ref, not 'HEAD'"
                    .to_owned(),
            ));
        }
    }

    let status_bytes = run_git_readonly(
        git_bin,
        wt_path,
        &["status", "--porcelain=v1", "-uall", "-z"],
    )
    .await?;
    let parsed_entries = parse_porcelain_v1_z_with_kind(&status_bytes)?;
    let hydrated_symlinks = crate::hydrate::read_hydrated_symlinks_with_file(
        git_bin,
        wt_path,
        &config_paths.hydrated_symlinks_metadata_file,
    )
    .await;
    let uncommitted_files: Vec<String> = parsed_entries
        .into_iter()
        .filter(|(path, is_untracked)| {
            !(*is_untracked
                && crate::hydrate::is_recorded_live_hydrated_symlink(
                    wt_path,
                    path,
                    &hydrated_symlinks,
                ))
        })
        .map(|(path, _)| path)
        .collect();

    let linked = is_linked_worktree(git_bin, wt_path).await?;
    let recorded_base =
        read_base_ref_with_file(git_bin, wt_path, &config_paths.base_ref_filename).await?;
    let mut base_is_main_head = false;

    let effective_base: Option<String> = match recorded_base {
        Some(base) => Some(base),
        None => match fallback_base_ref {
            Some(fallback) => Some(fallback.to_owned()),
            None => {
                // Fail closed on linked worktrees without an epsilon-base-ref marker by
                // resolving the main repository's HEAD as the comparison base so unmerged
                // commits can never silently evaluate to 0 (PR-09).
                if linked {
                    base_is_main_head = true;
                    Some(resolve_main_repo_head(git_bin, wt_path).await?)
                } else {
                    None
                }
            }
        },
    };

    let unmerged_commits = if let Some(base) = effective_base.as_deref() {
        let wt_head = resolve_commit_sha(git_bin, wt_path, "HEAD").await?;
        let base_unmerged = count_commits_in_range(git_bin, wt_path, base, &wt_head).await?;

        if base_unmerged > 0 && linked {
            // A linked worktree whose commits were subsequently merged into the main repository's
            // HEAD (or its spawning parent branch in `extra_merged_refs`) still has
            // `recorded_base..HEAD > 0`. Verify commit ancestry against `main_head` and any
            // `extra_merged_refs` so already-merged branches allow clean removal without
            // `--force`, while genuinely unmerged commits remain fail-closed (PR-09, Card #166).
            let mut min_unmerged = if !base_is_main_head {
                let main_head = resolve_main_repo_head(git_bin, wt_path).await?;
                if is_commit_ancestor(git_bin, wt_path, &wt_head, &main_head).await? {
                    0
                } else {
                    let main_unmerged =
                        count_commits_in_range(git_bin, wt_path, &main_head, &wt_head).await?;
                    if main_unmerged == 0 {
                        return Err(WorktreeEnvError::Workspace(format!(
                            "inconsistent git ancestry state: '{wt_head}' is not an ancestor of '{main_head}' yet rev-list count was 0"
                        )));
                    }
                    main_unmerged
                }
            } else {
                base_unmerged
            };

            if min_unmerged > 0 && !extra_merged_refs.is_empty() {
                for extra_ref in extra_merged_refs {
                    if is_own_branch_ref(extra_ref, own_branch) {
                        continue;
                    }
                    if let Some(extra_sha) =
                        try_resolve_commit_sha(git_bin, wt_path, extra_ref).await?
                    {
                        if is_commit_ancestor(git_bin, wt_path, &wt_head, &extra_sha).await? {
                            min_unmerged = 0;
                            break;
                        }
                        let extra_unmerged =
                            count_commits_in_range(git_bin, wt_path, &extra_sha, &wt_head).await?;
                        if extra_unmerged == 0 {
                            return Err(WorktreeEnvError::Workspace(format!(
                                "inconsistent git ancestry state: '{wt_head}' is not an ancestor of '{extra_sha}' yet rev-list count was 0"
                            )));
                        }
                        min_unmerged = min_unmerged.min(extra_unmerged);
                    }
                }
            }

            min_unmerged
        } else {
            base_unmerged
        }
    } else {
        0
    };

    let mut status = DirtyStatus {
        is_dirty: false,
        uncommitted_files,
        unmerged_commits,
    };
    status.is_dirty = status.has_uncommitted_work();
    Ok(status)
}

/// Compute the default salvage directory under `salvage_root` or `<git-common-dir>/epsilon-salvage`.
pub async fn default_salvage_dir(
    git_bin: &Path,
    wt_path: &Path,
    worker_name: &str,
    salvage_root: Option<&Path>,
) -> WorktreeEnvResult<PathBuf> {
    default_salvage_dir_with_prefix(
        git_bin,
        wt_path,
        worker_name,
        salvage_root,
        DEFAULT_SALVAGE_DIR_PREFIX,
    )
    .await
}

/// Compute the default salvage directory under `salvage_root` or
/// `<git-common-dir>/<salvage_dir_prefix>`.
pub async fn default_salvage_dir_with_prefix(
    git_bin: &Path,
    wt_path: &Path,
    worker_name: &str,
    salvage_root: Option<&Path>,
    salvage_dir_prefix: &str,
) -> WorktreeEnvResult<PathBuf> {
    validate_worker_name(worker_name)?;
    let seq = SALVAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let leaf = format!("{worker_name}-{pid}-{seq}");

    let root = match salvage_root {
        Some(dir) => dir.to_path_buf(),
        None => {
            validate_single_path_component(salvage_dir_prefix, "salvage_dir_prefix")?;
            let common = resolve_git_common_dir(git_bin, wt_path).await?;
            common.join(salvage_dir_prefix)
        }
    };
    Ok(root.join(leaf))
}

/// Salvage tracked working-tree diffs (`changes.patch`), staged index diffs (`staged.patch` +
/// `staged/<path>`), and dirty/untracked files (`files/<path>`) from `handle` into `dest`.
pub async fn salvage_worktree_to(
    git_bin: &Path,
    handle: &WorkspaceHandle,
    dest: &Path,
) -> WorktreeEnvResult<SalvageReport> {
    salvage_worktree_to_with_config_paths(git_bin, handle, dest, &WorktreeConfigPaths::default())
        .await
}

/// Salvage tracked working-tree diffs, staged index diffs, and dirty/untracked files from `handle`
/// into `dest` using parameterized [`WorktreeConfigPaths`].
pub async fn salvage_worktree_to_with_config_paths(
    git_bin: &Path,
    handle: &WorkspaceHandle,
    dest: &Path,
    config_paths: &WorktreeConfigPaths,
) -> WorktreeEnvResult<SalvageReport> {
    let wt_path = Path::new(&handle.path);
    let status = git_dirty_status_with_config_paths(
        git_bin,
        wt_path,
        None,
        handle.branch.as_deref(),
        &[],
        config_paths,
    )
    .await?;
    let porcelain_bytes = run_git_readonly(
        git_bin,
        wt_path,
        &["status", "--porcelain=v1", "-uall", "-z"],
    )
    .await?;
    let (has_staged, has_unmerged) = parse_porcelain_v1_z_index_flags(&porcelain_bytes)?;
    if has_unmerged {
        return Err(WorktreeEnvError::Workspace(format!(
            "cannot salvage worktree '{}': unmerged git conflict entries exist in the index; resolve conflicts or force-remove explicitly",
            handle.path
        )));
    }

    tokio::fs::create_dir_all(dest).await.map_err(|err| {
        WorktreeEnvError::Io(format!(
            "failed to create salvage directory '{}': {err}",
            dest.display()
        ))
    })?;

    // Capture BOTH tracked diffs against HEAD, isolated from user git diff config overrides:
    // 1. `changes.patch`: HEAD -> working tree (captures unstaged/working-copy edits)
    // 2. `staged.patch`: HEAD -> index (captures staged edits even when the working copy was
    //    restored to HEAD or edited differently, e.g. `MM` / `AD` states; PR-09 / [D35]).
    let diff_bytes = git_tracked_diff_head(git_bin, wt_path).await?;
    let changes_patch_path = if !diff_bytes.is_empty() {
        let patch_file = dest.join("changes.patch");
        tokio::fs::write(&patch_file, &diff_bytes)
            .await
            .map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to write salvage patch '{}': {err}",
                    patch_file.display()
                ))
            })?;
        Some(path_to_string(&patch_file)?)
    } else {
        None
    };

    let staged_diff_bytes = git_staged_diff_head(git_bin, wt_path).await?;
    let staged_patch_path = if !staged_diff_bytes.is_empty() {
        let patch_file = dest.join("staged.patch");
        tokio::fs::write(&patch_file, &staged_diff_bytes)
            .await
            .map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to write staged salvage patch '{}': {err}",
                    patch_file.display()
                ))
            })?;
        Some(path_to_string(&patch_file)?)
    } else {
        None
    };

    if has_staged && staged_patch_path.is_none() {
        return Err(WorktreeEnvError::Workspace(format!(
            "failed to capture staged index diff while salvaging worktree '{}'",
            handle.path
        )));
    }

    // Also persist exact indexed bytes for staged regular files under `dest/staged/<rel>` so
    // staged edits are directly recoverable as files in addition to `staged.patch`.
    let staged_dir = dest.join("staged");
    let staged_entries = git_staged_blob_entries(git_bin, wt_path).await?;
    let mut staged_files_preserved = 0usize;
    for (rel, oid) in staged_entries {
        validate_relative_path(&rel)?;
        let blob_bytes = run_git_readonly(git_bin, wt_path, &["cat-file", "blob", &oid]).await?;
        let dst = staged_dir.join(&rel);
        if let Some(parent) = dst.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to create staged salvage directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        tokio::fs::write(&dst, &blob_bytes).await.map_err(|err| {
            WorktreeEnvError::Io(format!(
                "failed to write staged salvage file '{}': {err}",
                dst.display()
            ))
        })?;
        staged_files_preserved += 1;
    }

    let files_dir = dest.join("files");
    let mut preserved_files = Vec::new();
    for rel in &status.uncommitted_files {
        validate_relative_path(rel)?;
        let trimmed_rel = rel.trim_end_matches('/');
        let src = wt_path.join(trimmed_rel);
        // Deleted tracked files no longer exist on disk; their deletion is captured in changes.patch / staged.patch.
        if tokio::fs::symlink_metadata(&src).await.is_ok() {
            let dst = files_dir.join(trimmed_rel);
            copy_entry_safely(&src, &dst).await?;
            preserved_files.push(rel.clone());
        }
    }
    preserved_files.sort();

    // Fail closed if git reported uncommitted files yet salvage captured no patches or files.
    if !status.uncommitted_files.is_empty()
        && changes_patch_path.is_none()
        && staged_patch_path.is_none()
        && preserved_files.is_empty()
        && staged_files_preserved == 0
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "salvage of dirty worktree '{}' captured no files or patches; refusing to mark salvage successful",
            handle.path
        )));
    }

    let patch_path = changes_patch_path
        .clone()
        .or_else(|| staged_patch_path.clone());

    let notes = match (&changes_patch_path, &staged_patch_path) {
        (Some(_), Some(_)) => format!(
            "salvaged {} file(s), {} staged file(s), changes.patch, and staged.patch from '{}' into '{}'",
            preserved_files.len(),
            staged_files_preserved,
            handle.path,
            dest.display()
        ),
        (None, Some(_)) => format!(
            "salvaged {} file(s), {} staged file(s), and staged.patch from '{}' into '{}'",
            preserved_files.len(),
            staged_files_preserved,
            handle.path,
            dest.display()
        ),
        _ => format!(
            "salvaged {} file(s) and {} patch from '{}' into '{}'",
            preserved_files.len(),
            if patch_path.is_some() { "1" } else { "no" },
            handle.path,
            dest.display()
        ),
    };

    Ok(SalvageReport {
        patch_path,
        preserved_files,
        notes,
    })
}

/// Inspect `git status --porcelain=v1 -uall -z` for staged index entries and unmerged conflicts.
fn parse_porcelain_v1_z_index_flags(bytes: &[u8]) -> WorktreeEnvResult<(bool, bool)> {
    let mut has_staged = false;
    let mut has_unmerged = false;
    let records: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut idx = 0;

    while idx < records.len() {
        let rec = records[idx];
        idx += 1;
        if rec.is_empty() {
            continue;
        }
        if rec.len() < 4 || rec[2] != b' ' {
            return Err(WorktreeEnvError::Workspace(format!(
                "malformed git status porcelain record: '{}'",
                String::from_utf8_lossy(rec)
            )));
        }

        let x = rec[0];
        let y = rec[1];
        if matches!((x, y), (b'U', _) | (_, b'U') | (b'A', b'A') | (b'D', b'D')) {
            has_unmerged = true;
        } else if !matches!(x, b' ' | b'?' | b'!') {
            has_staged = true;
        }

        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            if idx >= records.len() || records[idx].is_empty() {
                return Err(WorktreeEnvError::Workspace(
                    "truncated rename/copy record in git status output".to_owned(),
                ));
            }
            idx += 1;
        }
    }

    Ok((has_staged, has_unmerged))
}

/// Return `(relative_path, blob_oid)` for every regular-file entry staged differently from `HEAD`.
async fn git_staged_blob_entries(
    git_bin: &Path,
    wt_path: &Path,
) -> WorktreeEnvResult<Vec<(String, String)>> {
    let raw = run_git_readonly(
        git_bin,
        wt_path,
        &[
            "-c",
            "diff.renames=false",
            "diff",
            "--cached",
            "--raw",
            "--no-abbrev",
            "--no-ext-diff",
            "--no-relative",
            "--no-color",
            "-z",
            "HEAD",
            "--",
        ],
    )
    .await?;

    let mut entries = Vec::new();
    let records: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    let mut idx = 0;
    while idx < records.len() {
        let meta_rec = records[idx];
        idx += 1;
        if meta_rec.is_empty() {
            continue;
        }
        let meta_str = std::str::from_utf8(meta_rec).map_err(|err| {
            WorktreeEnvError::Workspace(format!("non-UTF-8 raw diff record in git output: {err}"))
        })?;
        let Some(rest) = meta_str.strip_prefix(':') else {
            return Err(WorktreeEnvError::Workspace(format!(
                "malformed raw git diff record: '{meta_str}'"
            )));
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 5 {
            return Err(WorktreeEnvError::Workspace(format!(
                "truncated raw git diff record: '{meta_str}'"
            )));
        }
        let new_mode = parts[1];
        let new_oid = parts[3];
        if idx >= records.len() || records[idx].is_empty() {
            return Err(WorktreeEnvError::Workspace(
                "truncated path in raw git diff output".to_owned(),
            ));
        }
        let path_str = std::str::from_utf8(records[idx]).map_err(|err| {
            WorktreeEnvError::Workspace(format!("non-UTF-8 staged path in git output: {err}"))
        })?;
        idx += 1;

        if matches!(new_mode, "100644" | "100755") && !new_oid.bytes().all(|b| b == b'0') {
            entries.push((path_str.to_owned(), new_oid.to_owned()));
        }
    }
    Ok(entries)
}

/// Parse `git status --porcelain=v1 -uall -z` output into sorted, unique relative paths.
#[cfg(test)]
pub fn parse_porcelain_v1_z(bytes: &[u8]) -> WorktreeEnvResult<Vec<String>> {
    Ok(parse_porcelain_v1_z_with_kind(bytes)?
        .into_iter()
        .map(|(path, _)| path)
        .collect())
}

fn parse_porcelain_v1_z_with_kind(bytes: &[u8]) -> WorktreeEnvResult<Vec<(String, bool)>> {
    let mut paths: BTreeMap<String, bool> = BTreeMap::new();
    let records: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut idx = 0;

    while idx < records.len() {
        let rec = records[idx];
        idx += 1;
        if rec.is_empty() {
            continue;
        }
        if rec.len() < 4 || rec[2] != b' ' {
            return Err(WorktreeEnvError::Workspace(format!(
                "malformed git status porcelain record: '{}'",
                String::from_utf8_lossy(rec)
            )));
        }

        let x = rec[0];
        let y = rec[1];
        let is_untracked = x == b'?' && y == b'?';
        let path_str = std::str::from_utf8(&rec[3..]).map_err(|err| {
            WorktreeEnvError::Workspace(format!("non-UTF-8 path in git status output: {err}"))
        })?;
        // If a path appears both tracked/staged and untracked, treat as NOT purely untracked.
        paths
            .entry(path_str.to_owned())
            .and_modify(|prev| *prev &= is_untracked)
            .or_insert(is_untracked);

        // In porcelain v1 -z, renames ('R') and copies ('C') are followed by an extra NUL-terminated orig path.
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            if idx >= records.len() || records[idx].is_empty() {
                return Err(WorktreeEnvError::Workspace(
                    "truncated rename/copy record in git status output".to_owned(),
                ));
            }
            std::str::from_utf8(records[idx]).map_err(|err| {
                WorktreeEnvError::Workspace(format!(
                    "non-UTF-8 orig path in git status output: {err}"
                ))
            })?;
            idx += 1;
        }
    }

    Ok(paths.into_iter().collect())
}

/// Run `git diff --binary` isolated from user git diff config overrides.
async fn run_git_canonical_diff(
    git_bin: &Path,
    wt_path: &Path,
    extra_args: &[&str],
) -> WorktreeEnvResult<Vec<u8>> {
    let mut args = vec![
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.relative=false",
        "diff",
        "--binary",
        "--no-ext-diff",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--no-relative",
        "--no-color",
    ];
    args.extend_from_slice(extra_args);
    run_git_readonly(git_bin, wt_path, &args).await
}

/// Capture a canonical binary tracked diff from `HEAD` to the working tree.
async fn git_tracked_diff_head(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<Vec<u8>> {
    run_git_canonical_diff(git_bin, wt_path, &["HEAD", "--"]).await
}

/// Capture a canonical binary staged diff from `HEAD` to the index (`--cached`).
async fn git_staged_diff_head(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<Vec<u8>> {
    run_git_canonical_diff(git_bin, wt_path, &["--cached", "HEAD", "--"]).await
}

/// Capture a canonical binary unstaged diff from the index to the working tree.
async fn git_worktree_diff_index(git_bin: &Path, wt_path: &Path) -> WorktreeEnvResult<Vec<u8>> {
    run_git_canonical_diff(git_bin, wt_path, &["--"]).await
}

/// Copy tracked diffs (preserving staged index state and unstaged working-tree edits separately)
/// and untracked non-ignored files from `source` to `dest` without mutating `source`.
async fn copy_uncommitted_state(
    git_bin: &Path,
    source: &Path,
    dest: &Path,
) -> WorktreeEnvResult<()> {
    let porcelain_bytes = run_git_readonly(
        git_bin,
        source,
        &["status", "--porcelain=v1", "-uall", "-z"],
    )
    .await?;
    let (_, has_unmerged) = parse_porcelain_v1_z_index_flags(&porcelain_bytes)?;
    if has_unmerged {
        return Err(WorktreeEnvError::Workspace(format!(
            "cannot fork worktree '{}': unmerged git conflict entries exist in the index",
            source.display()
        )));
    }

    // 1. Apply staged diff (HEAD -> index) with `--index` so both `dest`'s index and working tree
    //    match `source`'s staged state (handles `MM`, `AD`, `AM`, renames, modes, and binaries).
    let staged_diff = git_staged_diff_head(git_bin, source).await?;
    if !staged_diff.is_empty() {
        apply_patch_with_args(
            git_bin,
            dest,
            &staged_diff,
            &["apply", "--index", "--allow-empty", "--whitespace=nowarn"],
        )
        .await?;
    }

    // 2. Apply unstaged diff (index -> working tree) onto `dest`'s working tree only.
    let worktree_diff = git_worktree_diff_index(git_bin, source).await?;
    if !worktree_diff.is_empty() {
        apply_patch(git_bin, dest, &worktree_diff).await?;
    }

    // 3. Copy untracked, non-ignored files and directories (e.g. nested repos) verbatim.
    let untracked_bytes = run_git_readonly(
        git_bin,
        source,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )
    .await?;

    for raw in untracked_bytes.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(raw).map_err(|err| {
            WorktreeEnvError::Workspace(format!("non-UTF-8 untracked path in git output: {err}"))
        })?;
        validate_relative_path(rel)?;
        let trimmed_rel = rel.trim_end_matches('/');
        let src = source.join(trimmed_rel);
        let dst = dest.join(trimmed_rel);
        copy_entry_safely(&src, &dst).await?;
    }

    Ok(())
}

async fn apply_patch(git_bin: &Path, dest: &Path, patch: &[u8]) -> WorktreeEnvResult<()> {
    apply_patch_with_args(
        git_bin,
        dest,
        patch,
        &["apply", "--allow-empty", "--whitespace=nowarn"],
    )
    .await
}

async fn apply_patch_with_args(
    git_bin: &Path,
    dest: &Path,
    patch: &[u8],
    args: &[&str],
) -> WorktreeEnvResult<()> {
    let mut child = Command::new(git_bin)
        .arg("-C")
        .arg(dest)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to spawn '{}' apply in '{}': {err}",
                git_bin.display(),
                dest.display()
            ))
        })?;

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(WorktreeEnvError::Workspace(
            "failed to open stdin pipe for git apply".to_owned(),
        ));
    };

    // Drive stdin writes concurrently with stdout/stderr draining and child reaping so large
    // patches or verbose stderr can never deadlock, and BrokenPipe still reaps child + stderr.
    let write_fut = async move {
        let write_res = stdin.write_all(patch).await;
        let _ = stdin.shutdown().await;
        drop(stdin);
        write_res
    };

    let (write_res, output_res) = tokio::join!(write_fut, child.wait_with_output());

    let output = output_res.map_err(|err| {
        WorktreeEnvError::Workspace(format!("failed waiting for git apply process: {err}"))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if let Err(err) = write_res {
            format!("stdin write error: {err}")
        } else {
            "no stderr output".to_owned()
        };
        return Err(WorktreeEnvError::Workspace(format!(
            "git apply failed in '{}' (status {}): {}",
            dest.display(),
            output.status,
            detail
        )));
    }

    if let Err(err) = write_res {
        return Err(WorktreeEnvError::Io(format!(
            "failed to write diff patch to git apply: {err}"
        )));
    }

    Ok(())
}

async fn copy_entry_safely(src: &Path, dst: &Path) -> WorktreeEnvResult<()> {
    // Normalize any trailing slash (e.g. `subrepo/` from git status/ls-files) so symlink_metadata
    // inspects the entry itself rather than dereferencing a symlink.
    let normalized_src: PathBuf = src.components().collect();
    let normalized_dst: PathBuf = dst.components().collect();
    let mut stack = vec![(normalized_src, normalized_dst)];

    while let Some((cur_src, cur_dst)) = stack.pop() {
        let meta = tokio::fs::symlink_metadata(&cur_src).await.map_err(|err| {
            WorktreeEnvError::Io(format!(
                "failed to stat source entry '{}': {err}",
                cur_src.display()
            ))
        })?;

        if meta.file_type().is_symlink() {
            if let Some(parent) = cur_dst.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|err| {
                    WorktreeEnvError::Io(format!(
                        "failed to create parent directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
            let target = tokio::fs::read_link(&cur_src).await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to read symlink '{}': {err}",
                    cur_src.display()
                ))
            })?;
            // Remove existing destination entry if present before recreating symlink.
            if let Ok(existing) = tokio::fs::symlink_metadata(&cur_dst).await {
                if existing.is_dir() && !existing.file_type().is_symlink() {
                    tokio::fs::remove_dir_all(&cur_dst).await.map_err(|err| {
                        WorktreeEnvError::Io(format!(
                            "failed to replace existing directory '{}' with symlink: {err}",
                            cur_dst.display()
                        ))
                    })?;
                } else {
                    tokio::fs::remove_file(&cur_dst).await.map_err(|err| {
                        WorktreeEnvError::Io(format!(
                            "failed to replace existing entry '{}' with symlink: {err}",
                            cur_dst.display()
                        ))
                    })?;
                }
            }
            #[cfg(unix)]
            {
                tokio::fs::symlink(&target, &cur_dst).await.map_err(|err| {
                    WorktreeEnvError::Io(format!(
                        "failed to create symlink '{}' -> '{}': {err}",
                        cur_dst.display(),
                        target.display()
                    ))
                })?;
            }
            #[cfg(not(unix))]
            {
                tokio::fs::copy(&cur_src, &cur_dst).await.map_err(|err| {
                    WorktreeEnvError::Io(format!(
                        "failed to copy '{}' to '{}': {err}",
                        cur_src.display(),
                        cur_dst.display()
                    ))
                })?;
            }
            continue;
        }

        if meta.is_dir() {
            tokio::fs::create_dir_all(&cur_dst).await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to create directory '{}': {err}",
                    cur_dst.display()
                ))
            })?;

            let mut dir_entries = tokio::fs::read_dir(&cur_src).await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to read directory '{}': {err}",
                    cur_src.display()
                ))
            })?;

            let mut children = Vec::new();
            while let Some(entry) = dir_entries.next_entry().await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to iterate directory '{}': {err}",
                    cur_src.display()
                ))
            })? {
                let child_src = entry.path();
                let child_dst = cur_dst.join(entry.file_name());
                children.push((child_src, child_dst));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in children.into_iter().rev() {
                stack.push(pair);
            }
            continue;
        }

        if !meta.is_file() {
            return Err(WorktreeEnvError::Io(format!(
                "refusing to copy non-regular filesystem entry '{}'",
                cur_src.display()
            )));
        }

        if let Some(parent) = cur_dst.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "failed to create parent directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        tokio::fs::copy(&cur_src, &cur_dst).await.map_err(|err| {
            WorktreeEnvError::Io(format!(
                "failed to copy '{}' to '{}': {err}",
                cur_src.display(),
                cur_dst.display()
            ))
        })?;
    }

    Ok(())
}

async fn branch_exists(git_bin: &Path, repo_root: &Path, branch: &str) -> WorktreeEnvResult<bool> {
    let ref_name = format!("refs/heads/{branch}");
    let output = Command::new(git_bin)
        .arg("-C")
        .arg(repo_root)
        .args(["show-ref", "--verify", "--quiet", "--", &ref_name])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "failed to probe branch '{branch}' in '{}': {err}",
                repo_root.display()
            ))
        })?;
    Ok(output.success())
}

fn build_worker_branch(branch_prefix: &str, worker_name: &str) -> WorktreeEnvResult<String> {
    if branch_prefix.is_empty() {
        return Err(WorktreeEnvError::Workspace(
            "configured branch_prefix must not be empty".to_owned(),
        ));
    }
    let branch = format!("{branch_prefix}{worker_name}");
    validate_git_ref(&branch)?;
    Ok(branch)
}

async fn cleanup_failed_worktree(
    git_bin: &Path,
    repo_root: &Path,
    wt_path: &Path,
    branch: &str,
    branch_prefix: &str,
) -> WorktreeEnvResult<()> {
    if let Ok(wt_str) = path_to_string(wt_path) {
        let _ = run_git_write(
            git_bin,
            repo_root,
            &["worktree", "remove", "--force", "--", &wt_str],
        )
        .await;
    }
    if !branch_prefix.is_empty() && branch.starts_with(branch_prefix) {
        let _ = run_git_write(git_bin, repo_root, &["branch", "-D", "--", branch]).await;
    }
    Ok(())
}

/// Validate and absolutize a configured directory path (`PR-08`).
///
/// Rejects empty paths, NUL bytes, and parent-directory traversal (`..`), absolutizes relative
/// paths against the current working directory, and strips redundant `.` segments.
pub fn validate_and_absolutize_dir(dir: &Path, label: &str) -> WorktreeEnvResult<PathBuf> {
    if dir.as_os_str().is_empty() {
        return Err(WorktreeEnvError::Workspace(format!(
            "configured {label} must not be empty"
        )));
    }

    let raw = path_to_string(dir)?;
    if raw.contains('\0') {
        return Err(WorktreeEnvError::Workspace(format!(
            "configured {label} must not contain NUL bytes"
        )));
    }

    for comp in dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(WorktreeEnvError::Workspace(format!(
                "configured {label} '{}' must not contain parent traversal ('..')",
                dir.display()
            )));
        }
    }

    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|err| {
            WorktreeEnvError::Io(format!(
                "failed to resolve current working directory for {label} '{}': {err}",
                dir.display()
            ))
        })?;
        cwd.join(dir)
    };

    let mut clean = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(WorktreeEnvError::Workspace(format!(
                    "configured {label} '{}' resolved with parent traversal ('..')",
                    dir.display()
                )));
            }
            other => clean.push(other.as_os_str()),
        }
    }

    if !clean.is_absolute() {
        return Err(WorktreeEnvError::Workspace(format!(
            "configured {label} '{}' could not be resolved to an absolute path",
            dir.display()
        )));
    }

    Ok(clean)
}

fn resolve_worktree_path(
    repo_root: &Path,
    worker_name: &str,
    root_cfg: &WorktreeRoot,
    sibling_root_dirname: &str,
) -> WorktreeEnvResult<PathBuf> {
    let base_dir = match root_cfg {
        WorktreeRoot::Sibling => {
            validate_single_path_component(sibling_root_dirname, "sibling_root_dirname")?;
            let parent = repo_root.parent().ok_or_else(|| {
                WorktreeEnvError::Workspace(format!(
                    "repository root '{}' has no parent directory for sibling worktrees",
                    repo_root.display()
                ))
            })?;
            let repo_name = repo_root
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .ok_or_else(|| {
                    WorktreeEnvError::Workspace(format!(
                        "repository root '{}' has invalid directory name",
                        repo_root.display()
                    ))
                })?;
            parent.join(sibling_root_dirname).join(repo_name)
        }
        WorktreeRoot::Directory(dir) => {
            validate_and_absolutize_dir(dir, "WorktreeRoot::Directory")?
        }
    };

    let target = base_dir.join(worker_name);
    // Defense-in-depth: confirm target is a strict child of base_dir.
    if target.parent() != Some(base_dir.as_path())
        || target.file_name().and_then(|n| n.to_str()) != Some(worker_name)
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "worktree path '{}' escaped base directory '{}'",
            target.display(),
            base_dir.display()
        )));
    }
    Ok(target)
}

async fn ensure_target_path_available(target: &Path) -> WorktreeEnvResult<()> {
    if tokio::fs::symlink_metadata(target).await.is_ok() {
        return Err(WorktreeEnvError::Workspace(format!(
            "target worktree path '{}' already exists",
            target.display()
        )));
    }
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|err| {
            WorktreeEnvError::Io(format!(
                "failed to create worktree parent directory '{}': {err}",
                parent.display()
            ))
        })?;
    }
    Ok(())
}

fn validate_git_ref(git_ref: &str) -> WorktreeEnvResult<()> {
    if git_ref.is_empty()
        || git_ref.starts_with('-')
        || git_ref.contains('\0')
        || git_ref.contains("..")
        || git_ref.contains("@{")
        || git_ref.chars().any(char::is_whitespace)
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid git ref '{git_ref}'"
        )));
    }
    Ok(())
}

pub fn path_to_string(path: &Path) -> WorktreeEnvResult<String> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| WorktreeEnvError::Workspace(format!("non-UTF-8 path '{}'", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn porcelain_v1_z_parses_modified_untracked_and_renamed_entries() {
        let raw =
            b" M src/lib.rs\0?? untracked file.txt\0R  new name.rs\0old name.rs\0D  removed.rs\0";
        let files = parse_porcelain_v1_z(raw).expect("parse porcelain");
        assert_eq!(
            files,
            vec![
                "new name.rs",
                "removed.rs",
                "src/lib.rs",
                "untracked file.txt",
            ]
        );
    }

    #[test]
    fn porcelain_v1_z_fails_closed_on_malformed_record() {
        assert!(parse_porcelain_v1_z(b"bad\0").is_err());
        assert!(parse_porcelain_v1_z(b"R  only_one.rs").is_err());
        assert!(parse_porcelain_v1_z(b"R  only_one.rs\0").is_err());
        assert!(parse_porcelain_v1_z(b"C  only_one.rs\0").is_err());
        assert!(parse_porcelain_v1_z(b" R only_one.rs\0").is_err());
        assert!(parse_porcelain_v1_z(b"R  only_one.rs\0\0 M other.rs\0").is_err());
    }

    #[test]
    fn worktree_root_directory_is_validated_and_absolutized() {
        let repo = Path::new("/tmp/sample-repo");
        assert!(
            resolve_worktree_path(
                repo,
                "worker-1",
                &WorktreeRoot::Directory(PathBuf::from("")),
                DEFAULT_SIBLING_ROOT_DIRNAME,
            )
            .is_err()
        );
        assert!(
            resolve_worktree_path(
                repo,
                "worker-1",
                &WorktreeRoot::Directory(PathBuf::from("../escape")),
                DEFAULT_SIBLING_ROOT_DIRNAME,
            )
            .is_err()
        );
        assert!(
            resolve_worktree_path(
                repo,
                "worker-1",
                &WorktreeRoot::Directory(PathBuf::from("/tmp/a/../b")),
                DEFAULT_SIBLING_ROOT_DIRNAME,
            )
            .is_err()
        );

        let rel_resolved = resolve_worktree_path(
            repo,
            "worker-1",
            &WorktreeRoot::Directory(PathBuf::from("./relative-wt")),
            DEFAULT_SIBLING_ROOT_DIRNAME,
        )
        .expect("relative WorktreeRoot::Directory should absolutize cleanly");
        assert!(rel_resolved.is_absolute());
        assert!(rel_resolved.ends_with(Path::new("relative-wt/worker-1")));

        let dash_resolved = resolve_worktree_path(
            repo,
            "worker-1",
            &WorktreeRoot::Directory(PathBuf::from("-dash-wt")),
            DEFAULT_SIBLING_ROOT_DIRNAME,
        )
        .expect("dash-prefixed WorktreeRoot::Directory should absolutize cleanly");
        assert!(dash_resolved.is_absolute());
        assert!(dash_resolved.ends_with(Path::new("-dash-wt/worker-1")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_patch_preserves_stderr_on_broken_pipe_and_avoids_pipe_deadlock() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SALVAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "epsilon-apply-patch-test-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");

        // Case 1: Fake git exits immediately with stderr diagnostic without reading stdin
        // while apply_patch feeds a large (>512 KiB) patch, triggering BrokenPipe.
        let fail_script = dir.join("fake-git-fail");
        std::fs::write(
            &fail_script,
            "#!/usr/bin/env bash\necho 'FATAL_APPLY_DIAGNOSTIC: corrupt patch' >&2\nexit 1\n",
        )
        .expect("write fail script");
        let mut perms = std::fs::metadata(&fail_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fail_script, perms).unwrap();

        let big_patch = vec![b'x'; 512 * 1024];
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            apply_patch(&fail_script, &dir, &big_patch),
        )
        .await
        .expect("apply_patch should not deadlock on early exit")
        .expect_err("apply_patch should fail closed on non-zero exit");
        let msg = err.to_string();
        assert!(
            msg.contains("FATAL_APPLY_DIAGNOSTIC: corrupt patch"),
            "expected stderr diagnostic to be preserved on BrokenPipe, got: {msg}"
        );

        // Case 2: Fake git writes 256 KiB to stderr BEFORE draining stdin (512 KiB),
        // which would deadlock if stdin and stderr were not driven concurrently.
        let noisy_script = dir.join("fake-git-noisy");
        std::fs::write(
            &noisy_script,
            "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%262144s' '' >&2\ncat >/dev/null\n",
        )
        .expect("write noisy script");
        let mut perms = std::fs::metadata(&noisy_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&noisy_script, perms).unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            apply_patch(&noisy_script, &dir, &big_patch),
        )
        .await
        .expect("apply_patch should not deadlock with large stderr + large stdin")
        .expect("apply_patch should succeed when noisy child exits 0");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_git_ref_rejects_flag_injection_and_ranges() {
        assert!(validate_git_ref("HEAD").is_ok());
        assert!(validate_git_ref("main").is_ok());
        assert!(validate_git_ref("refs/heads/epsilon/worker-1").is_ok());
        assert!(validate_git_ref("--force").is_err());
        assert!(validate_git_ref("").is_err());
        assert!(validate_git_ref("a..b").is_err());
        assert!(validate_git_ref("HEAD@{0}").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn is_commit_ancestor_fails_closed_on_git_error_exit_codes() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SALVAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "epsilon-ancestor-test-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");

        let err_script = dir.join("fake-git-err");
        std::fs::write(
            &err_script,
            "#!/usr/bin/env bash\necho 'fatal: bad object' >&2\nexit 128\n",
        )
        .expect("write err script");
        let mut perms = std::fs::metadata(&err_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&err_script, perms).unwrap();

        let err = is_commit_ancestor(
            &err_script,
            &dir,
            "1111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222",
        )
        .await
        .expect_err(
            "exit code 128 must fail closed rather than reporting ancestor or non-ancestor",
        );
        assert!(
            err.to_string().contains("fatal: bad object"),
            "expected stderr preserved in error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn git_backend_provisions_none_and_isolated_without_spawning_git_and_protects_memory() {
        let seq = SALVAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "epsilon-git-mode-non-git-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let repo_marker = dir.join("keep.txt");
        std::fs::write(&repo_marker, b"untouched").expect("write marker");

        // Non-existent git binary proves None/Isolated never spawn git.
        let backend = GitWorktreeBackend::new().with_git_bin(dir.join("nonexistent-git-bin"));
        let home_dir = dir.join("home");
        let home_str = home_dir.to_str().expect("utf8 home path");
        let repo_str = dir.to_str().expect("utf8 repo path");

        // 1. WorktreeMode::None creates clean scratch dir without touching repo.
        let scratch = backend
            .create(repo_str, "analyst-1", WorktreeMode::None)
            .await
            .expect("provision scratch workspace");
        assert_eq!(scratch.mode, WorktreeMode::None);
        assert!(Path::new(&scratch.path).is_dir());
        assert!(!Path::new(&scratch.path).join(".git").exists());
        assert!(
            !backend
                .is_dirty(&scratch)
                .await
                .expect("scratch dirty")
                .has_uncommitted_work()
        );
        backend
            .remove(&scratch, false)
            .await
            .expect("remove scratch");
        assert!(!Path::new(&scratch.path).exists());

        // 2. WorktreeMode::Isolated creates 0700 <home>/scopes/<scope_id>/workspace/ with PR-09 guard.
        let iso = backend
            .create(home_str, "agent.cos-1", WorktreeMode::Isolated)
            .await
            .expect("provision isolated workspace");
        assert_eq!(iso.mode, WorktreeMode::Isolated);
        assert!(iso.path.ends_with("/scopes/agent.cos-1/workspace"));
        assert!(Path::new(&iso.path).join("memory").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&iso.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        assert!(
            !backend
                .is_dirty(&iso)
                .await
                .expect("empty isolated clean")
                .has_uncommitted_work()
        );

        // Writing memory/MEMORY.md marks isolated workspace dirty and blocks non-force teardown (PR-09).
        std::fs::write(
            Path::new(&iso.path).join("memory/MEMORY.md"),
            "# Chief of Staff Memory\n- Project alpha ships Friday\n",
        )
        .expect("write MEMORY.md");
        let dirty = backend.is_dirty(&iso).await.expect("dirty with MEMORY.md");
        assert!(dirty.has_uncommitted_work());
        assert!(
            dirty
                .uncommitted_files
                .contains(&"memory/MEMORY.md".to_owned())
        );
        let err = backend
            .remove(&iso, false)
            .await
            .expect_err("non-force teardown must protect MEMORY.md");
        assert!(matches!(err, WorktreeEnvError::DirtyWorkspace { .. }));
        assert!(Path::new(&iso.path).join("memory/MEMORY.md").exists());

        // Force teardown removes isolated workspace cleanly.
        backend
            .remove(&iso, true)
            .await
            .expect("force remove isolated");
        assert!(!Path::new(&iso.path).exists());

        // Forged handle pointing to arbitrary directory fails closed without touching it.
        let forged = WorkspaceHandle {
            name: "worker-a".to_owned(),
            path: repo_str.to_owned(),
            branch: None,
            mode: WorktreeMode::None,
            backend: backend.name().to_owned(),
        };
        assert!(backend.remove(&forged, true).await.is_err());
        assert_eq!(
            std::fs::read(&repo_marker).expect("marker intact"),
            b"untouched"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custom_config_paths_end_to_end_hydrated_symlinks_is_dirty_remove_and_salvage() {
        let seq = SALVAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "worktree-env-custom-paths-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let repo = base.join("demo-repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");

        let git_bin = Path::new("git");
        run_git_write(git_bin, &repo, &["init"])
            .await
            .expect("git init");
        run_git_write(git_bin, &repo, &["config", "user.name", "Test User"])
            .await
            .expect("git config user.name");
        run_git_write(
            git_bin,
            &repo,
            &["config", "user.email", "test@example.com"],
        )
        .await
        .expect("git config user.email");

        // Trailing-slash directory ignore (`node_modules/`): git ignores the real directory in
        // `repo`, while a hydrated symlink `node_modules` in the linked worktree shows up as
        // `?? node_modules` in `git status --porcelain` and MUST be recognized as clean via
        // `WorktreeConfigPaths::hydrated_symlinks_metadata_file`.
        std::fs::write(repo.join(".gitignore"), "node_modules/\n").expect("write .gitignore");
        std::fs::create_dir_all(repo.join(".custom")).expect("mkdir .custom");
        std::fs::write(
            repo.join(".custom/worktree.toml"),
            "symlink = [\"node_modules\"]\n",
        )
        .expect("write custom worktree.toml");
        std::fs::write(repo.join("README.md"), "hello\n").expect("write README.md");
        run_git_write(git_bin, &repo, &["add", "."])
            .await
            .expect("git add");
        run_git_write(git_bin, &repo, &["commit", "-m", "initial"])
            .await
            .expect("git commit");

        // Create the gitignored directory in the main repo that hydration will symlink.
        std::fs::create_dir_all(repo.join("node_modules")).expect("mkdir node_modules");
        std::fs::write(repo.join("node_modules/pkg.txt"), "dep-v1")
            .expect("write node_modules/pkg.txt");

        let custom_paths = WorktreeConfigPaths {
            toml_rel_path: ".custom/worktree.toml".to_owned(),
            hydrated_symlinks_metadata_file: "custom-hydrated-symlinks".to_owned(),
            branch_prefix: "custom/".to_owned(),
            base_ref_filename: "custom-base-ref".to_owned(),
            sibling_root_dirname: ".custom-worktrees".to_owned(),
            salvage_dir_prefix: "custom-salvage".to_owned(),
            env_prefix: "CUSTOM".to_owned(),
            ..WorktreeConfigPaths::default()
        };
        let backend = GitWorktreeBackend::new().with_config_paths(custom_paths);
        let repo_str = repo.to_str().expect("utf8 repo path");

        let handle = backend
            .create(repo_str, "worker-custom", WorktreeMode::Worktree)
            .await
            .expect("create worktree with custom config paths");
        let wt_path = Path::new(&handle.path);

        // 1. Custom branch prefix and sibling root directory are honored.
        assert_eq!(handle.branch.as_deref(), Some("custom/worker-custom"));
        assert!(
            wt_path.ends_with(Path::new(".custom-worktrees/demo-repo/worker-custom")),
            "expected custom sibling worktree path, got {}",
            wt_path.display()
        );

        // 2. Custom base-ref and hydrated-symlinks metadata files are written inside worktree gitdir.
        let wt_git_dir = resolve_git_dir(git_bin, wt_path)
            .await
            .expect("resolve worktree git dir");
        assert!(wt_git_dir.join("custom-base-ref").is_file());
        assert!(!wt_git_dir.join("epsilon-base-ref").exists());
        assert!(wt_git_dir.join("custom-hydrated-symlinks").is_file());
        assert!(!wt_git_dir.join("epsilon-hydrated-symlinks").exists());
        assert!(
            std::fs::symlink_metadata(wt_path.join("node_modules"))
                .expect("symlink metadata")
                .file_type()
                .is_symlink()
        );

        // Confirm raw `git status` reports the hydrated symlink as untracked so the test genuinely
        // exercises custom `hydrated_symlinks_metadata_file` filtering in `is_dirty()`.
        let raw_status = run_git_readonly(
            git_bin,
            wt_path,
            &["status", "--porcelain=v1", "-uall", "-z"],
        )
        .await
        .expect("raw git status");
        let raw_entries = parse_porcelain_v1_z_with_kind(&raw_status).expect("parse porcelain");
        assert!(
            raw_entries
                .iter()
                .any(|(p, untracked)| p == "node_modules" && *untracked),
            "expected raw git status to report untracked symlink `node_modules`, got {raw_entries:?}"
        );

        // 3. `is_dirty()` with custom config paths treats the hydrated symlink as clean, whereas a
        // default-configured backend (reading `epsilon-hydrated-symlinks`) flags it as dirty.
        let custom_dirty = backend.is_dirty(&handle).await.expect("custom is_dirty");
        assert!(
            !custom_dirty.has_uncommitted_work(),
            "custom backend must treat hydrated symlink as clean, got {custom_dirty:?}"
        );
        let default_dirty = GitWorktreeBackend::new()
            .is_dirty(&handle)
            .await
            .expect("default is_dirty");
        assert!(
            default_dirty
                .uncommitted_files
                .contains(&"node_modules".to_owned()),
            "default backend must not read custom metadata file, got {default_dirty:?}"
        );

        // 4. `salvage()` uses custom `salvage_dir_prefix` under `<git-common-dir>`.
        std::fs::write(wt_path.join("scratch.txt"), "rescue me\n").expect("write scratch.txt");
        assert!(
            backend
                .is_dirty(&handle)
                .await
                .expect("dirty with scratch.txt")
                .has_uncommitted_work()
        );
        let salvage_report = backend
            .salvage(&handle)
            .await
            .expect("salvage with custom prefix");
        assert_eq!(
            salvage_report.preserved_files,
            vec!["scratch.txt".to_owned()],
            "expected only scratch.txt salvaged (not hydrated symlink node_modules)"
        );
        assert!(
            salvage_report.notes.contains("/custom-salvage/"),
            "expected salvage under custom-salvage dir, got notes: {}",
            salvage_report.notes
        );
        let common_dir = resolve_git_common_dir(git_bin, wt_path)
            .await
            .expect("resolve git common dir");
        assert!(common_dir.join("custom-salvage").is_dir());
        assert!(!common_dir.join("epsilon-salvage").exists());
        std::fs::remove_file(wt_path.join("scratch.txt")).expect("remove scratch.txt");

        // 5. Non-force `remove(..., false)` succeeds, unlinks hydrated symlink without harming
        // main repo's `node_modules`, and deletes the `custom/worker-custom` branch.
        backend
            .remove(&handle, false)
            .await
            .expect("non-force remove must succeed with custom hydrated symlink");
        assert!(!wt_path.exists());
        assert!(
            !branch_exists(git_bin, &repo, "custom/worker-custom")
                .await
                .expect("check branch deleted")
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("node_modules/pkg.txt"))
                .expect("main repo node_modules intact"),
            "dep-v1"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
