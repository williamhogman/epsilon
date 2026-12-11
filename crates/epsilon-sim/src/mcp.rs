use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, McpClient};
use epsilon_proto::{McpCallResult, McpServerHealth, McpServerInfo, McpToolInfo};
use serde_json::Value;

#[derive(Debug, Default)]
struct FakeMcpState {
    servers: BTreeMap<String, McpServerInfo>,
    tools: BTreeMap<String, Vec<McpToolInfo>>,
    call_results: BTreeMap<(String, String), CoreResult<McpCallResult>>,
}

/// Deterministic in-memory `McpClient` for fault-isolation testing (`PR-04`).
#[derive(Debug, Default)]
pub struct FakeMcpClient {
    state: Mutex<FakeMcpState>,
}

impl FakeMcpClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_server(&self, info: McpServerInfo, tools: Vec<McpToolInfo>) {
        let mut guard = self.lock();
        guard.tools.insert(info.name.clone(), tools);
        guard.servers.insert(info.name.clone(), info);
    }

    pub fn set_call_result(&self, server: &str, tool: &str, result: CoreResult<McpCallResult>) {
        self.lock()
            .call_results
            .insert((server.to_owned(), tool.to_owned()), result);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeMcpState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl McpClient for FakeMcpClient {
    async fn list_servers(&self) -> CoreResult<Vec<McpServerInfo>> {
        Ok(self.lock().servers.values().cloned().collect())
    }

    async fn list_tools(&self, server: &str, filter: Option<&str>) -> CoreResult<Vec<McpToolInfo>> {
        let guard = self.lock();
        let tools = guard
            .tools
            .get(server)
            .ok_or_else(|| CoreError::NotFound(format!("MCP server '{server}'")))?;
        let filtered = match filter {
            Some(pat) => tools
                .iter()
                .filter(|t| t.name.contains(pat) || t.description.contains(pat))
                .cloned()
                .collect(),
            None => tools.clone(),
        };
        Ok(filtered)
    }

    async fn call_tool(
        &self,
        server: &str,
        tool: &str,
        _arguments: Value,
    ) -> CoreResult<McpCallResult> {
        let guard = self.lock();
        if !guard.servers.contains_key(server) {
            return Err(CoreError::Mcp(format!("unknown MCP server '{server}'")));
        }
        match guard
            .call_results
            .get(&(server.to_owned(), tool.to_owned()))
        {
            Some(Ok(res)) => Ok(res.clone()),
            Some(Err(err)) => Err(CoreError::Mcp(err.to_string())),
            None => Err(CoreError::Mcp(format!(
                "no scripted MCP result for '{server}/{tool}'"
            ))),
        }
    }

    async fn restart_server(&self, server: &str) -> CoreResult<McpServerInfo> {
        let mut guard = self.lock();
        let info = guard
            .servers
            .get_mut(server)
            .ok_or_else(|| CoreError::NotFound(format!("MCP server '{server}'")))?;
        info.health = McpServerHealth::Healthy;
        Ok(info.clone())
    }
}
