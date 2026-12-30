//! Portable stock `git worktree` backend implementation (ADR 0008).
//!
//! Thin backwards-compatible adapter over [`worktree_env::git`].

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use epsilon_core::{CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle};
use epsilon_proto::WorkspaceMode;
use worktree_env::{WorkspaceBackend as LibWorkspaceBackend, WorktreeMode};

pub use worktree_env::git::{WorktreeRoot, is_safe_relative_path};

use crate::hydrate::{epsilon_worktree_config_paths, map_err};

fn to_lib_mode(mode: WorkspaceMode) -> WorktreeMode {
    match mode {
        WorkspaceMode::Inherit => WorktreeMode::Inherit,
        WorkspaceMode::Worktree => WorktreeMode::Worktree,
        WorkspaceMode::Fork => WorktreeMode::Fork,
        WorkspaceMode::None => WorktreeMode::None,
        WorkspaceMode::Isolated => WorktreeMode::Isolated,
    }
}

fn from_lib_mode(mode: WorktreeMode) -> WorkspaceMode {
    match mode {
        WorktreeMode::Inherit => WorkspaceMode::Inherit,
        WorktreeMode::Worktree => WorkspaceMode::Worktree,
        WorktreeMode::Fork => WorkspaceMode::Fork,
        WorktreeMode::None => WorkspaceMode::None,
        WorktreeMode::Isolated => WorkspaceMode::Isolated,
    }
}

fn to_lib_handle(handle: &WorkspaceHandle) -> worktree_env::WorkspaceHandle {
    worktree_env::WorkspaceHandle {
        name: handle.name.clone(),
        path: handle.path.clone(),
        branch: handle.branch.clone(),
        mode: to_lib_mode(handle.mode),
        backend: handle.backend.clone(),
    }
}

fn from_lib_handle(handle: worktree_env::WorkspaceHandle) -> WorkspaceHandle {
    WorkspaceHandle {
        name: handle.name,
        path: handle.path,
        branch: handle.branch,
        mode: from_lib_mode(handle.mode),
        backend: handle.backend,
    }
}

fn to_lib_dirty(status: &DirtyStatus) -> worktree_env::DirtyStatus {
    worktree_env::DirtyStatus {
        is_dirty: status.is_dirty,
        uncommitted_files: status.uncommitted_files.clone(),
        unmerged_commits: status.unmerged_commits,
    }
}

fn from_lib_dirty(status: worktree_env::DirtyStatus) -> DirtyStatus {
    DirtyStatus {
        is_dirty: status.is_dirty,
        uncommitted_files: status.uncommitted_files,
        unmerged_commits: status.unmerged_commits,
    }
}

fn from_lib_salvage(report: worktree_env::SalvageReport) -> SalvageReport {
    SalvageReport {
        patch_path: report.patch_path,
        preserved_files: report.preserved_files,
        notes: report.notes,
    }
}

/// Portable workspace backend using stock `git worktree` (ADR 0008).
#[derive(Debug, Clone)]
pub struct GitWorktreeBackend {
    inner: worktree_env::GitWorktreeBackend,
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
            inner: worktree_env::GitWorktreeBackend::new()
                .with_config_paths(epsilon_worktree_config_paths()),
        }
    }

    /// Override the `git` executable path.
    pub fn with_git_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.inner = self.inner.with_git_bin(path);
        self
    }

    /// Configure where linked worktrees are created.
    pub fn with_worktree_root(mut self, root: WorktreeRoot) -> Self {
        self.inner = self.inner.with_worktree_root(root);
        self
    }

    /// Configure an explicit default base ref (e.g. `"main"` or commit SHA) for new worktrees.
    pub fn with_base_ref(mut self, base_ref: impl Into<String>) -> Self {
        self.inner = self.inner.with_base_ref(base_ref);
        self
    }

    /// Configure an explicit root directory where `salvage` writes rescued patches and files.
    pub fn with_salvage_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.inner = self.inner.with_salvage_root(dir);
        self
    }

    /// Create an isolated linked worktree at an optional explicit `base_ref` and `WorktreeRoot`.
    pub async fn create_worktree(
        &self,
        repo_path: &str,
        worker_name: &str,
        base_ref: Option<&str>,
        worktree_root: Option<&WorktreeRoot>,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner
            .create_worktree(repo_path, worker_name, base_ref, worktree_root)
            .await
            .map(from_lib_handle)
            .map_err(map_err)
    }

    /// Salvage uncommitted tracked diffs and dirty/untracked files from `handle` into `dest`.
    pub async fn salvage_to(
        &self,
        handle: &WorkspaceHandle,
        dest: &Path,
    ) -> CoreResult<SalvageReport> {
        let h = to_lib_handle(handle);
        self.inner
            .salvage_to(&h, dest)
            .await
            .map(from_lib_salvage)
            .map_err(map_err)
    }
}

#[async_trait]
impl WorkspaceBackend for GitWorktreeBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        self.inner.detect(repo_path).await.map_err(map_err)
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner
            .create(repo_path, name, to_lib_mode(mode))
            .await
            .map(from_lib_handle)
            .map_err(map_err)
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        let src = to_lib_handle(source);
        self.inner
            .fork(&src, new_name)
            .await
            .map(from_lib_handle)
            .map_err(map_err)
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        let h = to_lib_handle(handle);
        self.inner
            .is_dirty(&h)
            .await
            .map(from_lib_dirty)
            .map_err(map_err)
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        let h = to_lib_handle(handle);
        self.inner
            .is_dirty_with_merged_refs(&h, extra_merged_refs)
            .await
            .map(from_lib_dirty)
            .map_err(map_err)
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        let h = to_lib_handle(handle);
        self.inner.remove(&h, force).await.map_err(map_err)
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        let h = to_lib_handle(handle);
        self.inner
            .remove_with_merged_refs(&h, force, extra_merged_refs)
            .await
            .map_err(map_err)
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        let h = to_lib_handle(handle);
        self.inner
            .salvage(&h)
            .await
            .map(from_lib_salvage)
            .map_err(map_err)
    }
}

pub(crate) fn format_dirty_reason(status: &DirtyStatus) -> String {
    worktree_env::git::format_dirty_reason(&to_lib_dirty(status))
}

pub(crate) async fn run_git_readonly(
    git_bin: &Path,
    cwd: &Path,
    args: &[&str],
) -> CoreResult<Vec<u8>> {
    worktree_env::git::run_git_readonly(git_bin, cwd, args)
        .await
        .map_err(map_err)
}

pub(crate) async fn is_inside_work_tree(git_bin: &Path, path: &Path) -> CoreResult<bool> {
    worktree_env::git::is_inside_work_tree(git_bin, path)
        .await
        .map_err(map_err)
}

pub(crate) async fn resolve_git_dir(git_bin: &Path, wt_path: &Path) -> CoreResult<PathBuf> {
    worktree_env::git::resolve_git_dir(git_bin, wt_path)
        .await
        .map_err(map_err)
}

pub(crate) async fn resolve_main_repo_root(git_bin: &Path, wt_path: &Path) -> CoreResult<PathBuf> {
    worktree_env::git::resolve_main_repo_root(git_bin, wt_path)
        .await
        .map_err(map_err)
}

pub(crate) async fn resolve_commit_sha(
    git_bin: &Path,
    repo_root: &Path,
    git_ref: &str,
) -> CoreResult<String> {
    worktree_env::git::resolve_commit_sha(git_bin, repo_root, git_ref)
        .await
        .map_err(map_err)
}

pub(crate) async fn record_base_ref(
    git_bin: &Path,
    wt_path: &Path,
    base_sha: &str,
) -> CoreResult<()> {
    worktree_env::git::record_base_ref(git_bin, wt_path, base_sha)
        .await
        .map_err(map_err)
}

pub(crate) async fn read_base_ref(git_bin: &Path, wt_path: &Path) -> CoreResult<Option<String>> {
    worktree_env::git::read_base_ref(git_bin, wt_path)
        .await
        .map_err(map_err)
}

pub(crate) async fn git_dirty_status(
    git_bin: &Path,
    wt_path: &Path,
    fallback_base_ref: Option<&str>,
) -> CoreResult<DirtyStatus> {
    worktree_env::git::git_dirty_status(git_bin, wt_path, fallback_base_ref)
        .await
        .map(from_lib_dirty)
        .map_err(map_err)
}

pub(crate) async fn git_dirty_status_with_extra_refs(
    git_bin: &Path,
    wt_path: &Path,
    fallback_base_ref: Option<&str>,
    own_branch: Option<&str>,
    extra_merged_refs: &[String],
) -> CoreResult<DirtyStatus> {
    worktree_env::git::git_dirty_status_with_extra_refs(
        git_bin,
        wt_path,
        fallback_base_ref,
        own_branch,
        extra_merged_refs,
    )
    .await
    .map(from_lib_dirty)
    .map_err(map_err)
}

pub(crate) async fn default_salvage_dir(
    git_bin: &Path,
    wt_path: &Path,
    worker_name: &str,
    salvage_root: Option<&Path>,
) -> CoreResult<PathBuf> {
    worktree_env::git::default_salvage_dir(git_bin, wt_path, worker_name, salvage_root)
        .await
        .map_err(map_err)
}

pub(crate) async fn salvage_worktree_to(
    git_bin: &Path,
    handle: &WorkspaceHandle,
    dest: &Path,
) -> CoreResult<SalvageReport> {
    let lib_handle = to_lib_handle(handle);
    worktree_env::git::salvage_worktree_to(git_bin, &lib_handle, dest)
        .await
        .map(from_lib_salvage)
        .map_err(map_err)
}

pub(crate) fn validate_and_absolutize_dir(dir: &Path, label: &str) -> CoreResult<PathBuf> {
    worktree_env::git::validate_and_absolutize_dir(dir, label).map_err(map_err)
}

pub(crate) fn path_to_string(path: &Path) -> CoreResult<String> {
    worktree_env::git::path_to_string(path).map_err(map_err)
}
