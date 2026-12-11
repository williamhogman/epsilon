//! Pure core state machines, strict two-tool registry, and I/O trait seams for `epsilon`.
//!
//! This crate performs zero ambient OS or network I/O and avoids `HashMap` to
//! preserve deterministic replay (`PR-01`).

pub mod error;
pub mod seams;
pub mod session_tree;
pub mod tools;

pub use error::{CoreError, CoreResult};
pub use seams::{
    BashOutputEvent, BashRunRequest, BashRunResult, Clock, DirtyStatus, McpClient, ModelClient,
    ModelEventStream, ModelMessage, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    ProcessRunner, RngSource, SalvageReport, WorkspaceBackend, WorkspaceFs, WorkspaceHandle,
};
pub use session_tree::SessionTree;
pub use tools::ToolRegistry;
