//! Daemon-managed persistent MCP server pool implementing `epsilon_core::McpClient` (ADR 0006).

pub mod config;
pub mod http;
pub mod pool;
mod protocol;
pub mod stdio;
mod transport;

pub use config::{
    DEFAULT_INITIALIZE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, McpConfig, McpServerSpec, McpTransportSpec,
};
pub use pool::{McpPool, filter_tools};
pub use protocol::{MCP_PROTOCOL_VERSION, SUPPORTED_MCP_PROTOCOL_VERSIONS};
