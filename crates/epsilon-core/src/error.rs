use epsilon_proto::{CoreTool, EntryId};
use thiserror::Error;

/// Canonical error type for core state machines and I/O seams.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unknown tool '{0}'; only built-in tools 'bash' and 'view_image' are allowed")]
    UnknownTool(String),

    #[error("invalid arguments for tool '{tool}': {message}")]
    InvalidToolArguments { tool: CoreTool, message: String },

    #[error("invalid session entry: {0}")]
    InvalidEntry(String),

    #[error("session entry not found: {0}")]
    EntryNotFound(EntryId),

    #[error("duplicate session entry id: {0}")]
    DuplicateEntry(EntryId),

    #[error("corrupt session JSONL at line {line}: {message}")]
    CorruptSessionLog { line: usize, message: String },

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("filesystem error: {0}")]
    Io(String),

    #[error("process execution error: {0}")]
    Process(String),

    #[error("model client error: {0}")]
    Model(String),

    #[error("workspace backend error: {0}")]
    Workspace(String),

    #[error("refusing to remove dirty workspace '{path}' without --force: {reason}")]
    DirtyWorkspace { path: String, reason: String },

    #[error("MCP bridge error: {0}")]
    Mcp(String),

    #[error("invalid state transition: {0}")]
    InvalidState(String),

    #[error("compute provider unavailable: {0}")]
    ComputeProviderUnavailable(String),

    #[error("compute provider authentication required: {0}")]
    AuthRequired(String),

    #[error("operation cancelled")]
    Cancelled,
}

/// Convenience result alias used across `epsilon-core` and seam implementations.
pub type CoreResult<T> = Result<T, CoreError>;

impl From<epsilon_crypto::CryptoError> for CoreError {
    fn from(err: epsilon_crypto::CryptoError) -> Self {
        match err {
            epsilon_crypto::CryptoError::Crypto(msg)
            | epsilon_crypto::CryptoError::InvalidInput(msg)
            | epsilon_crypto::CryptoError::InvalidEntry(msg)
            | epsilon_crypto::CryptoError::Unauthorized(msg) => CoreError::InvalidEntry(msg),
            epsilon_crypto::CryptoError::InvalidState(msg)
            | epsilon_crypto::CryptoError::LimitExceeded(msg) => CoreError::InvalidState(msg),
            epsilon_crypto::CryptoError::NotFound(msg) => CoreError::NotFound(msg),
            epsilon_crypto::CryptoError::Io(msg) | epsilon_crypto::CryptoError::Transport(msg) => {
                CoreError::Io(msg)
            }
        }
    }
}

impl From<proc_liveness::LivenessError> for CoreError {
    fn from(err: proc_liveness::LivenessError) -> Self {
        match err {
            proc_liveness::LivenessError::Process(msg) => CoreError::Process(msg),
            proc_liveness::LivenessError::Io(msg) => CoreError::Io(msg),
        }
    }
}
