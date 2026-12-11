use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported transport kinds for daemon-managed MCP servers (ADR 0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransportKind {
    Stdio,
    StreamableHttp,
}

/// Health status reported by the persistent MCP connection pool (ADR 0006, PR-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum McpServerHealth {
    Healthy,
    Unhealthy { reason: String },
    Stopped,
}

/// Summary metadata for a configured MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub name: String,
    pub description: String,
    pub transport: McpTransportKind,
    pub health: McpServerHealth,
}

/// Metadata for a single tool discovered on an MCP server via `epsilon mcp tools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub server: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Structured result returned by `epsilon mcp call` (PR-04).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallResult {
    pub server: String,
    pub tool: String,
    pub content: Value,
    #[serde(default)]
    pub is_error: bool,
}
