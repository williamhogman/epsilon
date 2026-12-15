use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::WorkspaceMode;

#[derive(Debug, Clone)]
struct FakeWorkspaceRecord {
    handle: WorkspaceHandle,
    dirty: DirtyStatus,
}

#[derive(Debug, Default)]
struct FakeWorkspaceState {
    workspaces: BTreeMap<String, FakeWorkspaceRecord>,
}

/// Deterministic in-memory `WorkspaceBackend` enforcing `PR-06` and `PR-09`.
#[derive(Debug, Default)]
pub struct FakeWorkspaceBackend {
    state: Mutex<FakeWorkspaceState>,
}

impl FakeWorkspaceBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a simulated workspace as dirty or clean for testing `PR-09`.
    pub fn set_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()> {
        let mut guard = self.lock();
        let record = guard
            .workspaces
            .get_mut(name)
            .ok_or_else(|| CoreError::NotFound(format!("workspace '{name}'")))?;
        record.dirty = status;
        Ok(())
    }

    /// Return currently tracked workspace names in deterministic sorted order.
    pub fn list_names(&self) -> Vec<String> {
        self.lock().workspaces.keys().cloned().collect()
    }

    /// Look up a tracked workspace handle by name.
    pub fn get(&self, name: &str) -> Option<WorkspaceHandle> {
        self.lock()
            .workspaces
            .get(name)
            .map(|record| record.handle.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeWorkspaceState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl WorkspaceBackend for FakeWorkspaceBackend {
    fn name(&self) -> &'static str {
        "fake-workspace"
    }

    async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
        Ok(true)
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        let mut guard = self.lock();
        if guard.workspaces.contains_key(name) {
            return Err(CoreError::Workspace(format!(
                "workspace '{name}' already exists"
            )));
        }
        let path = match mode {
            WorkspaceMode::Inherit => repo_path.to_owned(),
            WorkspaceMode::Worktree | WorkspaceMode::Fork => {
                format!("{repo_path}/.fake-worktrees/{name}")
            }
            WorkspaceMode::Isolated => format!("{repo_path}/.fake-isolated/{name}"),
            WorkspaceMode::None => String::new(),
        };
        let branch = match mode {
            WorkspaceMode::Inherit | WorkspaceMode::Isolated | WorkspaceMode::None => None,
            WorkspaceMode::Worktree | WorkspaceMode::Fork => Some(format!("swarm/{name}")),
        };
        let handle = WorkspaceHandle {
            name: name.to_owned(),
            path,
            branch,
            mode,
            backend: self.name().to_owned(),
        };
        guard.workspaces.insert(
            name.to_owned(),
            FakeWorkspaceRecord {
                handle: handle.clone(),
                dirty: DirtyStatus::default(),
            },
        );
        Ok(handle)
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        let mut guard = self.lock();
        let src = guard
            .workspaces
            .get(&source.name)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("workspace '{}'", source.name)))?;
        if guard.workspaces.contains_key(new_name) {
            return Err(CoreError::Workspace(format!(
                "workspace '{new_name}' already exists"
            )));
        }
        let handle = WorkspaceHandle {
            name: new_name.to_owned(),
            path: format!("{}-fork-{new_name}", source.path),
            branch: Some(format!("swarm/{new_name}")),
            mode: WorkspaceMode::Fork,
            backend: self.name().to_owned(),
        };
        guard.workspaces.insert(
            new_name.to_owned(),
            FakeWorkspaceRecord {
                handle: handle.clone(),
                dirty: src.dirty,
            },
        );
        Ok(handle)
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.lock()
            .workspaces
            .get(&handle.name)
            .map(|record| record.dirty.clone())
            .ok_or_else(|| CoreError::NotFound(format!("workspace '{}'", handle.name)))
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        let mut guard = self.lock();
        let record = guard
            .workspaces
            .get(&handle.name)
            .ok_or_else(|| CoreError::NotFound(format!("workspace '{}'", handle.name)))?;
        if record.dirty.has_uncommitted_work() && !force {
            return Err(CoreError::DirtyWorkspace {
                path: handle.path.clone(),
                reason: format!(
                    "{} uncommitted file(s), {} unmerged commit(s)",
                    record.dirty.uncommitted_files.len(),
                    record.dirty.unmerged_commits
                ),
            });
        }
        guard.workspaces.remove(&handle.name);
        Ok(())
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        let guard = self.lock();
        let record = guard
            .workspaces
            .get(&handle.name)
            .ok_or_else(|| CoreError::NotFound(format!("workspace '{}'", handle.name)))?;
        Ok(SalvageReport {
            patch_path: Some(format!("/tmp/salvage-{}.patch", handle.name)),
            preserved_files: record.dirty.uncommitted_files.clone(),
            notes: "simulated salvage snapshot".to_owned(),
        })
    }
}
