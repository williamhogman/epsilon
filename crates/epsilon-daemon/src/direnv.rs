//! First-class, fail-closed `direnv` environment resolution with pure-FS verified linked git
//! worktree trust inheritance, subprocess isolation, and two-tier bounded in-memory caching with
//! per-key single-flight deduplication (`PR-08`).
//!
//! Thin backwards-compatible adapter over [`worktree_env::direnv`] that bridges
//! [`epsilon_core::Clock`] and [`crate::os_seams::terminate_process_group`].

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{Clock, CoreError, CoreResult};
use epsilon_proto::DirenvMode;
use worktree_env::{EnvClock, ProcessGroupTerminator, WorktreeEnvError};

pub use worktree_env::direnv::{
    DEFAULT_DIRENV_EXPORT_TIMEOUT, DEFAULT_DIRENV_MAX_ENTRIES,
    DEFAULT_DIRENV_MISSING_BINARY_TTL_MS, DEFAULT_DIRENV_SOFT_TTL_MS,
    DEFAULT_DIRENV_STATUS_TIMEOUT, DirenvConfig, DirenvDelta, DirenvResolution, VerifiedWorktree,
    detect_verified_linked_worktree, find_direnv_in_path, is_direnv_on_path, strip_ansi_escapes,
};

struct ClockAdapter(Arc<dyn Clock>);

impl EnvClock for ClockAdapter {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
}

struct DaemonProcessGroupTerminator;

#[async_trait]
impl ProcessGroupTerminator for DaemonProcessGroupTerminator {
    async fn terminate_process_group(&self, pgid: i32, grace_ms: u64) {
        crate::os_seams::terminate_process_group(pgid, grace_ms).await;
    }
}

fn map_err(err: WorktreeEnvError) -> CoreError {
    match err {
        WorktreeEnvError::InvalidState(msg) => CoreError::InvalidState(msg),
        WorktreeEnvError::Workspace(msg) => CoreError::Workspace(msg),
        WorktreeEnvError::DirtyWorkspace { path, reason } => {
            CoreError::DirtyWorkspace { path, reason }
        }
        WorktreeEnvError::NotFound(msg) => CoreError::NotFound(msg),
        WorktreeEnvError::Io(msg) => CoreError::Io(msg),
        WorktreeEnvError::Process(msg) => CoreError::Process(msg),
    }
}

/// Fail-closed, caching, single-flight `direnv` resolver for [`crate::os_seams::OsProcessRunner`].
#[derive(Debug)]
pub struct OsDirenvResolver {
    inner: worktree_env::OsDirenvResolver,
}

impl OsDirenvResolver {
    pub fn new(config: DirenvConfig, clock: Arc<dyn Clock>) -> Self {
        let inner = worktree_env::OsDirenvResolver::new(config, Arc::new(ClockAdapter(clock)))
            .with_process_group_terminator(Arc::new(DaemonProcessGroupTerminator));
        Self { inner }
    }

    pub fn config(&self) -> &DirenvConfig {
        self.inner.config()
    }

    /// Return `true` iff a usable `direnv` executable is currently available.
    pub fn is_available(&self) -> bool {
        self.inner.is_available()
    }

    /// Resolve `direnv` environment delta for a `bash` invocation in `cwd` under `mode`.
    pub async fn resolve(&self, cwd: &Path, mode: DirenvMode) -> CoreResult<DirenvResolution> {
        self.inner.resolve(cwd, mode).await.map_err(map_err)
    }
}
