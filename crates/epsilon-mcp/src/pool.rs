//! Fault-isolated persistent MCP connection pool implementing `epsilon_core::McpClient` (`PR-04`, ADR 0006).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, McpClient};
use epsilon_proto::{McpCallResult, McpServerHealth, McpServerInfo, McpToolInfo};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::config::{McpConfig, McpServerSpec, McpTransportSpec};
use crate::http::HttpTransport;
use crate::protocol::{
    MAX_TOOLS_LIST_PAGES, TransportError, normalize_call_arguments, parse_tools_call_result,
    parse_tools_list_page,
};
use crate::stdio::StdioTransport;
use crate::transport::{McpTransport, perform_handshake};

struct ServerState {
    health: McpServerHealth,
    transport: Option<Arc<dyn McpTransport>>,
}

struct ServerEntry {
    spec: McpServerSpec,
    connect_gate: Mutex<()>,
    state: Mutex<ServerState>,
}

impl ServerEntry {
    fn new(spec: McpServerSpec) -> Self {
        Self {
            spec,
            connect_gate: Mutex::new(()),
            state: Mutex::new(ServerState {
                health: McpServerHealth::Stopped,
                transport: None,
            }),
        }
    }

    async fn info(&self) -> McpServerInfo {
        let (health, dead_transport) = {
            let mut state = self.state.lock().await;
            let fault_reason = state.transport.as_ref().and_then(|t| t.fault());
            if let Some(reason) = fault_reason {
                let dead = state.transport.take();
                state.health = McpServerHealth::Unhealthy { reason };
                (state.health.clone(), dead)
            } else {
                (state.health.clone(), None)
            }
        };
        if let Some(dead) = dead_transport {
            dead.close().await;
        }
        McpServerInfo {
            name: self.spec.name.clone(),
            description: self.spec.description.clone(),
            transport: self.spec.transport_kind(),
            health,
        }
    }

    async fn shutdown(&self) {
        let _gate = self.connect_gate.lock().await;
        let old = {
            let mut state = self.state.lock().await;
            state.health = McpServerHealth::Stopped;
            state.transport.take()
        };
        if let Some(transport) = old {
            transport.close().await;
        }
    }
}

/// Filter discovered MCP tools for `epsilon mcp tools <server> [filter]`.
///
/// Matches case-insensitively against tool `name` or `description`.
pub fn filter_tools(tools: Vec<McpToolInfo>, filter: Option<&str>) -> Vec<McpToolInfo> {
    let Some(raw) = filter else {
        return tools;
    };
    let needle = raw.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return tools;
    }
    tools
        .into_iter()
        .filter(|tool| {
            tool.name.to_ascii_lowercase().contains(&needle)
                || tool.description.to_ascii_lowercase().contains(&needle)
        })
        .collect()
}

/// Daemon-managed persistent MCP server connection pool (ADR 0006, `PR-04`).
pub struct McpPool {
    config: McpConfig,
    workspace_root: Option<PathBuf>,
    entries: BTreeMap<String, Arc<ServerEntry>>,
}

impl fmt::Debug for McpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpPool")
            .field("workspace_root", &self.workspace_root)
            .field("servers", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for McpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl McpPool {
    /// Create an empty MCP pool with no configured servers.
    pub fn new() -> Self {
        Self::from_config(McpConfig::new())
    }

    /// Create a persistent MCP pool from a validated `McpConfig`.
    pub fn from_config(config: McpConfig) -> Self {
        let entries = config
            .servers
            .iter()
            .map(|(name, spec)| (name.clone(), Arc::new(ServerEntry::new(spec.clone()))))
            .collect();
        Self {
            config,
            workspace_root: None,
            entries,
        }
    }

    /// Create a persistent MCP pool bound to a specific workspace directory.
    ///
    /// Stdio servers spawned by this pool run with `workspace_root` as their working directory.
    pub fn from_config_for_workspace(
        config: McpConfig,
        workspace_root: impl Into<PathBuf>,
    ) -> Self {
        let entries = config
            .servers
            .iter()
            .map(|(name, spec)| (name.clone(), Arc::new(ServerEntry::new(spec.clone()))))
            .collect();
        Self {
            config,
            workspace_root: Some(workspace_root.into()),
            entries,
        }
    }

    /// Load merged global + project MCP configuration for `workspace_root` and build a pool.
    pub fn load_for_workspace(workspace_root: impl AsRef<Path>) -> CoreResult<Self> {
        let root = workspace_root.as_ref().to_path_buf();
        let config = McpConfig::load_for_workspace(&root)?;
        Ok(Self::from_config_for_workspace(config, root))
    }

    /// Inspect the underlying validated MCP configuration.
    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    /// Return the workspace directory bound to this pool, if any.
    pub fn workspace_root(&self) -> Option<&Path> {
        self.workspace_root.as_deref()
    }

    /// Eagerly connect a single configured server if not already connected.
    pub async fn connect_server(&self, server: &str) -> CoreResult<McpServerInfo> {
        let entry = self.get_entry(server)?;
        let _ = self.ensure_connected(&entry).await?;
        Ok(entry.info().await)
    }

    /// Eagerly connect all configured servers with per-server fault isolation.
    ///
    /// A failing server is marked `McpServerHealth::Unhealthy` without blocking other servers.
    pub async fn connect_all(&self) -> Vec<McpServerInfo> {
        let mut infos = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            let _ = self.ensure_connected(entry).await;
            infos.push(entry.info().await);
        }
        infos
    }

    /// Rebuild this pool from an updated [`McpConfig`], preserving live server entries whose
    /// specification is unchanged (unless explicitly forced via `force_replace_server`), and
    /// cleanly shutting down every removed or replaced server entry.
    pub async fn rebuild_with_config(
        &self,
        new_config: McpConfig,
        force_replace_server: Option<&str>,
    ) -> Self {
        let mut entries = BTreeMap::new();
        let mut retired = Vec::new();

        for (name, new_spec) in &new_config.servers {
            let preserve = self.entries.get(name).filter(|old_entry| {
                old_entry.spec == *new_spec && force_replace_server != Some(name.as_str())
            });
            if let Some(old_entry) = preserve {
                entries.insert(name.clone(), Arc::clone(old_entry));
            } else {
                if let Some(old_entry) = self.entries.get(name) {
                    retired.push(Arc::clone(old_entry));
                }
                entries.insert(name.clone(), Arc::new(ServerEntry::new(new_spec.clone())));
            }
        }

        for (name, old_entry) in &self.entries {
            if !new_config.servers.contains_key(name) {
                retired.push(Arc::clone(old_entry));
            }
        }

        for entry in retired {
            entry.shutdown().await;
        }

        Self {
            config: new_config,
            workspace_root: self.workspace_root.clone(),
            entries,
        }
    }

    /// Cleanly shut down all active MCP transports and mark servers `Stopped`.
    pub async fn shutdown(&self) {
        for entry in self.entries.values() {
            entry.shutdown().await;
        }
    }

    fn get_entry(&self, server: &str) -> CoreResult<Arc<ServerEntry>> {
        self.entries
            .get(server)
            .cloned()
            .ok_or_else(|| CoreError::Mcp(format!("MCP server '{server}' is not configured")))
    }

    async fn ensure_connected(&self, entry: &ServerEntry) -> CoreResult<Arc<dyn McpTransport>> {
        if let Some(existing) = entry.state.lock().await.transport.clone()
            && existing.fault().is_none()
        {
            return Ok(existing);
        }

        let _gate = entry.connect_gate.lock().await;
        let dead = {
            let mut state = entry.state.lock().await;
            if let Some(existing) = state.transport.as_ref() {
                if let Some(reason) = existing.fault() {
                    let dead = state.transport.take();
                    state.health = McpServerHealth::Unhealthy { reason };
                    dead
                } else {
                    return Ok(Arc::clone(existing));
                }
            } else {
                None
            }
        };
        if let Some(dead) = dead {
            dead.close().await;
        }

        self.spawn_and_handshake(entry).await
    }

    async fn spawn_and_handshake(&self, entry: &ServerEntry) -> CoreResult<Arc<dyn McpTransport>> {
        let transport: Arc<dyn McpTransport> = match &entry.spec.transport {
            McpTransportSpec::Stdio { command, args, env } => {
                match StdioTransport::spawn(command, args, env, self.workspace_root.as_deref()) {
                    Ok(t) => Arc::new(t),
                    Err(err) => {
                        let reason = format_transport_error(&err);
                        let mut state = entry.state.lock().await;
                        state.transport = None;
                        state.health = McpServerHealth::Unhealthy {
                            reason: reason.clone(),
                        };
                        return Err(err.into_core_error(&entry.spec.name));
                    }
                }
            }
            McpTransportSpec::StreamableHttp { url, headers } => {
                match HttpTransport::new(url.clone(), headers) {
                    Ok(t) => Arc::new(t),
                    Err(err) => {
                        let reason = format_transport_error(&err);
                        let mut state = entry.state.lock().await;
                        state.transport = None;
                        state.health = McpServerHealth::Unhealthy {
                            reason: reason.clone(),
                        };
                        return Err(err.into_core_error(&entry.spec.name));
                    }
                }
            }
        };

        match perform_handshake(transport.as_ref(), entry.spec.initialize_timeout()).await {
            Ok(_init) => {
                let mut state = entry.state.lock().await;
                state.transport = Some(Arc::clone(&transport));
                state.health = McpServerHealth::Healthy;
                Ok(transport)
            }
            Err(err) => {
                transport.close().await;
                let reason = format_transport_error(&err);
                let mut state = entry.state.lock().await;
                state.transport = None;
                state.health = McpServerHealth::Unhealthy {
                    reason: reason.clone(),
                };
                Err(err.into_core_error(&entry.spec.name))
            }
        }
    }

    async fn handle_call_error(
        &self,
        entry: &ServerEntry,
        failed_transport: &Arc<dyn McpTransport>,
        err: TransportError,
    ) -> CoreError {
        if let TransportError::Fault(ref reason) = err {
            let should_close = {
                let mut state = entry.state.lock().await;
                let is_current = state
                    .transport
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, failed_transport));
                if is_current {
                    state.transport = None;
                    state.health = McpServerHealth::Unhealthy {
                        reason: reason.clone(),
                    };
                    true
                } else {
                    false
                }
            };
            if should_close {
                failed_transport.close().await;
            }
        }
        err.into_core_error(&entry.spec.name)
    }
}

fn format_transport_error(err: &TransportError) -> String {
    match err {
        TransportError::Fault(reason) => reason.clone(),
        TransportError::Rpc { code, message } => format!("RPC error {code}: {message}"),
    }
}

#[async_trait]
impl McpClient for McpPool {
    async fn list_servers(&self) -> CoreResult<Vec<McpServerInfo>> {
        let mut servers = Vec::with_capacity(self.entries.len());
        for entry in self.entries.values() {
            servers.push(entry.info().await);
        }
        Ok(servers)
    }

    async fn list_tools(&self, server: &str, filter: Option<&str>) -> CoreResult<Vec<McpToolInfo>> {
        let entry = self.get_entry(server)?;
        let transport = self.ensure_connected(&entry).await?;
        let timeout = entry.spec.timeout();

        let mut all_tools = Vec::new();
        let mut cursor: Option<String> = None;

        for _page in 0..MAX_TOOLS_LIST_PAGES {
            let params = match &cursor {
                Some(c) => Some(json!({ "cursor": c })),
                None => Some(json!({})),
            };
            let raw = match transport.request("tools/list", params, timeout).await {
                Ok(val) => val,
                Err(err) => {
                    return Err(self.handle_call_error(&entry, &transport, err).await);
                }
            };
            let (mut page_tools, next_cursor) = match parse_tools_list_page(server, raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return Err(self.handle_call_error(&entry, &transport, err).await);
                }
            };
            all_tools.append(&mut page_tools);
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => {
                    all_tools.sort_by(|a, b| a.name.cmp(&b.name));
                    return Ok(filter_tools(all_tools, filter));
                }
            }
        }

        let err = TransportError::Fault(format!(
            "MCP tools/list pagination exceeded {MAX_TOOLS_LIST_PAGES} pages"
        ));
        Err(self.handle_call_error(&entry, &transport, err).await)
    }

    async fn call_tool(
        &self,
        server: &str,
        tool: &str,
        arguments: Value,
    ) -> CoreResult<McpCallResult> {
        if tool.trim().is_empty() {
            return Err(CoreError::Mcp(format!(
                "MCP tool name for server '{server}' must not be empty"
            )));
        }
        let normalized_args = normalize_call_arguments(arguments)?;
        let entry = self.get_entry(server)?;
        let transport = self.ensure_connected(&entry).await?;

        let params = json!({
            "name": tool,
            "arguments": normalized_args,
        });
        let raw = match transport
            .request("tools/call", Some(params), entry.spec.timeout())
            .await
        {
            Ok(val) => val,
            Err(err) => {
                return Err(self.handle_call_error(&entry, &transport, err).await);
            }
        };

        match parse_tools_call_result(server, tool, raw) {
            Ok(result) => Ok(result),
            Err(err) => Err(self.handle_call_error(&entry, &transport, err).await),
        }
    }

    async fn restart_server(&self, server: &str) -> CoreResult<McpServerInfo> {
        let entry = self.get_entry(server)?;
        let _gate = entry.connect_gate.lock().await;

        let previous = {
            let mut state = entry.state.lock().await;
            state.health = McpServerHealth::Stopped;
            state.transport.take()
        };
        if let Some(old) = previous {
            old.close().await;
        }

        let _ = self.spawn_and_handshake(&entry).await?;
        Ok(entry.info().await)
    }
}
