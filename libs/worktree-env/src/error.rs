//! Error types for [`crate`] worktree management, hydration, and `direnv` resolution.

use thiserror::Error;

/// Fail-closed error returned by `worktree-env` operations.
#[derive(Debug, Error)]
pub enum WorktreeEnvError {
    #[error("invalid state: {0}")]
    InvalidState(String),
    #[error("workspace error: {0}")]
    Workspace(String),
    #[error("refusing to remove dirty workspace '{path}' without --force: {reason}")]
    DirtyWorkspace { path: String, reason: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("process error: {0}")]
    Process(String),
}

/// Convenience result alias for `worktree-env` operations.
pub type WorktreeEnvResult<T> = Result<T, WorktreeEnvError>;
