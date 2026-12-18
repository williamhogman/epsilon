//! Fail-closed MCP configuration loader and global/project merger (`PR-08`, ADR 0006).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::McpTransportKind;
use reqwest::Url;
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};

/// Proposed default per-request timeout in milliseconds (north-star timeout is `"TBD, measure first"`).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Proposed default floor for MCP process startup + `initialize` handshake timeout in milliseconds.
pub const DEFAULT_INITIALIZE_TIMEOUT_MS: u64 = 30_000;

/// Validated transport specification for a single MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum McpTransportSpec {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    StreamableHttp {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

/// Validated configuration for one MCP server entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub name: String,
    pub description: String,
    pub timeout_ms: u64,
    /// Optional explicit startup/`initialize` handshake timeout in milliseconds.
    /// When omitted (`None`), defaults to `timeout_ms.max(DEFAULT_INITIALIZE_TIMEOUT_MS)` so
    /// short per-tool-call timeouts do not starve cold process spawn + MCP handshake under load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initialize_timeout_ms: Option<u64>,
    pub transport: McpTransportSpec,
}

impl McpServerSpec {
    /// Transport kind reported in `McpServerInfo`.
    pub fn transport_kind(&self) -> McpTransportKind {
        match self.transport {
            McpTransportSpec::Stdio { .. } => McpTransportKind::Stdio,
            McpTransportSpec::StreamableHttp { .. } => McpTransportKind::StreamableHttp,
        }
    }

    /// Per-call timeout duration for this server.
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }

    /// Startup / MCP `initialize` handshake timeout duration for this server.
    pub fn initialize_timeout(&self) -> Duration {
        let ms = self
            .initialize_timeout_ms
            .unwrap_or_else(|| self.timeout_ms.max(DEFAULT_INITIALIZE_TIMEOUT_MS));
        Duration::from_millis(ms)
    }
}

/// Deterministic set of configured MCP servers keyed by server name (`BTreeMap`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfig {
    pub servers: BTreeMap<String, McpServerSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMcpConfig {
    #[serde(rename = "mcpServers")]
    mcp_servers: BTreeMap<String, RawMcpServerSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMcpServerSpec {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    initialize_timeout_ms: Option<u64>,
}

impl McpConfig {
    /// Create an empty MCP configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve the default user-global configuration path (`~/.config/epsilon/mcp.json`).
    pub fn default_global_path() -> Option<PathBuf> {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("epsilon")
                .join("mcp.json")
        })
    }

    /// Resolve the project-scoped configuration path (`<workspace>/.epsilon/mcp.json`).
    pub fn project_path(workspace_root: impl AsRef<Path>) -> PathBuf {
        workspace_root.as_ref().join(".epsilon").join("mcp.json")
    }

    /// Parse and validate an `mcp.json` document, failing closed on any schema or transport error (`PR-08`).
    pub fn from_json_str(raw: &str) -> CoreResult<Self> {
        let parsed: RawMcpConfig = serde_json::from_str(raw)
            .map_err(|err| CoreError::Mcp(format!("malformed mcp.json: {err}")))?;

        let mut servers = BTreeMap::new();
        for (name, raw_spec) in parsed.mcp_servers {
            let spec = validate_server_spec(&name, raw_spec)?;
            servers.insert(name, spec);
        }

        Ok(Self { servers })
    }

    /// Load and validate an `mcp.json` file that must exist.
    pub fn from_file(path: impl AsRef<Path>) -> CoreResult<Self> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|err| {
            CoreError::Mcp(format!(
                "failed to read MCP config '{}': {err}",
                path.display()
            ))
        })?;
        Self::from_json_str(&raw).map_err(|err| {
            CoreError::Mcp(format!("invalid MCP config '{}': {err}", path.display()))
        })
    }

    /// Load an optional `mcp.json` file. Returns `Ok(None)` only when the file does not exist;
    /// existing unreadable or malformed files fail closed (`PR-08`).
    pub fn load_optional_file(path: impl AsRef<Path>) -> CoreResult<Option<Self>> {
        let path = path.as_ref();
        match std::fs::read_to_string(path) {
            Ok(raw) => Self::from_json_str(&raw).map(Some).map_err(|err| {
                CoreError::Mcp(format!("invalid MCP config '{}': {err}", path.display()))
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(CoreError::Mcp(format!(
                "failed to read MCP config '{}': {err}",
                path.display()
            ))),
        }
    }

    /// Deterministically merge `overlay` onto `self`; overlay entries replace base entries by server name.
    pub fn merge(&mut self, overlay: McpConfig) {
        for (name, spec) in overlay.servers {
            self.servers.insert(name, spec);
        }
    }

    /// Return a deterministically merged configuration where `project` overrides `global` by server name.
    pub fn merged(mut global: McpConfig, project: McpConfig) -> McpConfig {
        global.merge(project);
        global
    }

    /// Async variant of `from_file` that runs disk reads off Tokio async worker threads.
    pub async fn from_file_async(path: impl AsRef<Path>) -> CoreResult<Self> {
        let path = path.as_ref();
        let raw = tokio::fs::read_to_string(path).await.map_err(|err| {
            CoreError::Mcp(format!(
                "failed to read MCP config '{}': {err}",
                path.display()
            ))
        })?;
        Self::from_json_str(&raw).map_err(|err| {
            CoreError::Mcp(format!("invalid MCP config '{}': {err}", path.display()))
        })
    }

    /// Async variant of `load_optional_file` that runs disk reads off Tokio async worker threads.
    pub async fn load_optional_file_async(path: impl AsRef<Path>) -> CoreResult<Option<Self>> {
        let path = path.as_ref();
        match tokio::fs::read_to_string(path).await {
            Ok(raw) => Self::from_json_str(&raw).map(Some).map_err(|err| {
                CoreError::Mcp(format!("invalid MCP config '{}': {err}", path.display()))
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(CoreError::Mcp(format!(
                "failed to read MCP config '{}': {err}",
                path.display()
            ))),
        }
    }

    /// Load and merge optional global and project `mcp.json` paths (project overrides global).
    pub fn load_merged(
        global_path: Option<&Path>,
        project_path: Option<&Path>,
    ) -> CoreResult<Self> {
        let mut config = McpConfig::new();
        if let Some(path) = global_path
            && let Some(global) = Self::load_optional_file(path)?
        {
            config.merge(global);
        }
        if let Some(path) = project_path
            && let Some(project) = Self::load_optional_file(path)?
        {
            config.merge(project);
        }
        Ok(config)
    }

    /// Async variant of `load_merged` that runs disk reads off Tokio async worker threads.
    pub async fn load_merged_async(
        global_path: Option<&Path>,
        project_path: Option<&Path>,
    ) -> CoreResult<Self> {
        let mut config = McpConfig::new();
        if let Some(path) = global_path
            && let Some(global) = Self::load_optional_file_async(path).await?
        {
            config.merge(global);
        }
        if let Some(path) = project_path
            && let Some(project) = Self::load_optional_file_async(path).await?
        {
            config.merge(project);
        }
        Ok(config)
    }

    /// Load and merge `~/.config/epsilon/mcp.json` and `<workspace>/.epsilon/mcp.json`.
    pub fn load_for_workspace(workspace_root: impl AsRef<Path>) -> CoreResult<Self> {
        let global_path = Self::default_global_path();
        let project_path = Self::project_path(workspace_root);
        Self::load_merged(global_path.as_deref(), Some(project_path.as_path()))
    }
}

fn validate_server_spec(name: &str, raw: RawMcpServerSpec) -> CoreResult<McpServerSpec> {
    if name.trim().is_empty() {
        return Err(CoreError::Mcp(
            "MCP server name must not be empty or whitespace".to_string(),
        ));
    }
    if name != name.trim() || name.chars().any(char::is_control) {
        return Err(CoreError::Mcp(format!(
            "MCP server name '{name}' must not contain leading/trailing whitespace or control characters"
        )));
    }

    let timeout_ms = match raw.timeout_ms {
        Some(0) => {
            return Err(CoreError::Mcp(format!(
                "MCP server '{name}' has invalid timeout_ms=0 (must be > 0)"
            )));
        }
        Some(ms) => ms,
        None => DEFAULT_TIMEOUT_MS,
    };

    let initialize_timeout_ms = match raw.initialize_timeout_ms {
        Some(0) => {
            return Err(CoreError::Mcp(format!(
                "MCP server '{name}' has invalid initialize_timeout_ms=0 (must be > 0)"
            )));
        }
        other => other,
    };

    let description = raw.description.unwrap_or_default();

    let transport = match (raw.command, raw.url) {
        (Some(_), Some(_)) => {
            return Err(CoreError::Mcp(format!(
                "MCP server '{name}' specifies both 'command' and 'url'; choose exactly one transport"
            )));
        }
        (None, None) => {
            return Err(CoreError::Mcp(format!(
                "MCP server '{name}' must specify either 'command' (stdio) or 'url' (streamable_http)"
            )));
        }
        (Some(command), None) => {
            if command.trim().is_empty() {
                return Err(CoreError::Mcp(format!(
                    "MCP server '{name}' stdio 'command' must not be empty"
                )));
            }
            if raw.headers.as_ref().is_some_and(|h| !h.is_empty()) {
                return Err(CoreError::Mcp(format!(
                    "MCP server '{name}' uses stdio transport and must not specify HTTP 'headers'"
                )));
            }
            McpTransportSpec::Stdio {
                command,
                args: raw.args.unwrap_or_default(),
                env: raw.env.unwrap_or_default(),
            }
        }
        (None, Some(url)) => {
            if url.trim().is_empty() {
                return Err(CoreError::Mcp(format!(
                    "MCP server '{name}' streamable_http 'url' must not be empty"
                )));
            }
            let parsed_url = Url::parse(&url).map_err(|err| {
                CoreError::Mcp(format!(
                    "MCP server '{name}' has invalid url '{url}': {err}"
                ))
            })?;
            match parsed_url.scheme() {
                "http" | "https" => {}
                scheme => {
                    return Err(CoreError::Mcp(format!(
                        "MCP server '{name}' url scheme '{scheme}' is not supported (expected http or https)"
                    )));
                }
            }
            if parsed_url.host_str().is_none() {
                return Err(CoreError::Mcp(format!(
                    "MCP server '{name}' url '{url}' is missing a host"
                )));
            }
            if raw.args.as_ref().is_some_and(|a| !a.is_empty()) {
                return Err(CoreError::Mcp(format!(
                    "MCP server '{name}' uses streamable_http transport and must not specify stdio 'args'"
                )));
            }
            if raw.env.as_ref().is_some_and(|e| !e.is_empty()) {
                return Err(CoreError::Mcp(format!(
                    "MCP server '{name}' uses streamable_http transport and must not specify stdio 'env'"
                )));
            }
            let headers = raw.headers.unwrap_or_default();
            for (k, v) in &headers {
                HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                    CoreError::Mcp(format!(
                        "MCP server '{name}' has invalid HTTP header name '{k}': {err}"
                    ))
                })?;
                HeaderValue::from_str(v).map_err(|err| {
                    CoreError::Mcp(format!(
                        "MCP server '{name}' has invalid HTTP header value for '{k}': {err}"
                    ))
                })?;
            }
            McpTransportSpec::StreamableHttp { url, headers }
        }
    };

    Ok(McpServerSpec {
        name: name.to_string(),
        description,
        timeout_ms,
        initialize_timeout_ms,
        transport,
    })
}
