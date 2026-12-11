//! Daemon-managed persistent MCP server pool implementing `epsilon_core::McpClient` (ADR 0006).

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, McpClient};
use epsilon_proto::{McpCallResult, McpServerInfo, McpToolInfo};
use serde_json::Value;

/// Persistent MCP pool stub (full stdio + Streamable HTTP/SSE implementation lands in Phase C).
#[derive(Debug, Default)]
pub struct McpPool;

impl McpPool {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl McpClient for McpPool {
    async fn list_servers(&self) -> CoreResult<Vec<McpServerInfo>> {
        Ok(Vec::new())
    }

    async fn list_tools(
        &self,
        server: &str,
        _filter: Option<&str>,
    ) -> CoreResult<Vec<McpToolInfo>> {
        Err(CoreError::Mcp(format!(
            "MCP server '{server}' is not configured"
        )))
    }

    async fn call_tool(
        &self,
        server: &str,
        tool: &str,
        _arguments: Value,
    ) -> CoreResult<McpCallResult> {
        Err(CoreError::Mcp(format!(
            "MCP call '{server}/{tool}' is not yet implemented"
        )))
    }

    async fn restart_server(&self, server: &str) -> CoreResult<McpServerInfo> {
        Err(CoreError::Mcp(format!(
            "MCP server '{server}' is not configured"
        )))
    }
}
