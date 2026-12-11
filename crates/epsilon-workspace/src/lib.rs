//! Workspace backend implementations (`HyperrepoBackend` and `GitWorktreeBackend`, ADR 0008).

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::WorkspaceMode;

/// Workspace backend delegating to the `hr` (`hyperrepo`) CLI (ADR 0008).
#[derive(Debug, Default)]
pub struct HyperrepoBackend;

#[async_trait]
impl WorkspaceBackend for HyperrepoBackend {
    fn name(&self) -> &'static str {
        "hyperrepo"
    }

    async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
        Ok(false)
    }

    async fn create(
        &self,
        _repo_path: &str,
        _name: &str,
        _mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        Err(CoreError::Workspace(
            "HyperrepoBackend::create is not yet implemented".to_owned(),
        ))
    }

    async fn fork(
        &self,
        _source: &WorkspaceHandle,
        _new_name: &str,
    ) -> CoreResult<WorkspaceHandle> {
        Err(CoreError::Workspace(
            "HyperrepoBackend::fork is not yet implemented".to_owned(),
        ))
    }

    async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        Err(CoreError::Workspace(
            "HyperrepoBackend::is_dirty is not yet implemented".to_owned(),
        ))
    }

    async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
        Err(CoreError::Workspace(
            "HyperrepoBackend::remove is not yet implemented".to_owned(),
        ))
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Err(CoreError::Workspace(
            "HyperrepoBackend::salvage is not yet implemented".to_owned(),
        ))
    }
}

/// Portable workspace backend using stock `git worktree` (ADR 0008).
#[derive(Debug, Default)]
pub struct GitWorktreeBackend;

#[async_trait]
impl WorkspaceBackend for GitWorktreeBackend {
    fn name(&self) -> &'static str {
        "git-worktree"
    }

    async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
        Ok(false)
    }

    async fn create(
        &self,
        _repo_path: &str,
        _name: &str,
        _mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        Err(CoreError::Workspace(
            "GitWorktreeBackend::create is not yet implemented".to_owned(),
        ))
    }

    async fn fork(
        &self,
        _source: &WorkspaceHandle,
        _new_name: &str,
    ) -> CoreResult<WorkspaceHandle> {
        Err(CoreError::Workspace(
            "GitWorktreeBackend::fork is not yet implemented".to_owned(),
        ))
    }

    async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        Err(CoreError::Workspace(
            "GitWorktreeBackend::is_dirty is not yet implemented".to_owned(),
        ))
    }

    async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
        Err(CoreError::Workspace(
            "GitWorktreeBackend::remove is not yet implemented".to_owned(),
        ))
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Err(CoreError::Workspace(
            "GitWorktreeBackend::salvage is not yet implemented".to_owned(),
        ))
    }
}
