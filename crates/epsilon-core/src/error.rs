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

    #[error("operation cancelled")]
    Cancelled,
}

/// Convenience result alias used across `epsilon-core` and seam implementations.
pub type CoreResult<T> = Result<T, CoreError>;
