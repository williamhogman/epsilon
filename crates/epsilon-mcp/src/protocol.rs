//! JSON-RPC 2.0 and MCP wire protocol framing helpers (`PR-04`, `PR-08`).

use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::{McpCallResult, McpToolInfo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// MCP protocol versions supported by this client during `initialize` negotiation.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// JSON-RPC version string required on every frame.
pub const JSONRPC_VERSION: &str = "2.0";

/// Upper bound on pagination pages for `tools/list` to guard against broken infinite cursors.
pub const MAX_TOOLS_LIST_PAGES: usize = 100;

/// Internal distinction between connection/framing faults and clean JSON-RPC application errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransportError {
    /// Connection died, timed out, or returned malformed framing; transport must be dropped and marked Unhealthy.
    Fault(String),
    /// Server returned a valid JSON-RPC error object; transport itself remains intact.
    Rpc { code: i64, message: String },
}

impl TransportError {
    pub(crate) fn into_core_error(self, server: &str) -> CoreError {
        match self {
            Self::Fault(reason) => CoreError::Mcp(format!("MCP server '{server}': {reason}")),
            Self::Rpc { code, message } => {
                CoreError::Mcp(format!("MCP server '{server}' RPC error {code}: {message}"))
            }
        }
    }
}

/// Outbound JSON-RPC 2.0 request frame.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct JsonRpcRequest<'a> {
    pub jsonrpc: &'static str,
    pub id: u64,
    pub method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl<'a> JsonRpcRequest<'a> {
    pub(crate) fn new(id: u64, method: &'a str, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            method,
            params,
        }
    }
}

/// Outbound JSON-RPC 2.0 notification frame (no `id`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct JsonRpcNotification<'a> {
    pub jsonrpc: &'static str,
    pub method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl<'a> JsonRpcNotification<'a> {
    pub(crate) fn new(method: &'a str, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            method,
            params,
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub data: Option<Value>,
}

/// Parsed inbound JSON-RPC 2.0 frame.
#[derive(Debug)]
pub(crate) enum IncomingFrame {
    Response {
        id: u64,
        outcome: Result<Value, TransportError>,
    },
    Notification {
        method: String,
    },
    ServerRequest {
        id: Value,
        method: String,
    },
    NullIdError {
        code: i64,
        message: String,
    },
}

/// Parse and strictly validate an inbound JSON-RPC 2.0 message (`PR-08`).
pub(crate) fn parse_incoming_frame(raw: &str) -> Result<IncomingFrame, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|err| format!("malformed JSON-RPC frame: {err}"))?;

    let obj = value
        .as_object()
        .ok_or_else(|| "malformed JSON-RPC frame: expected JSON object".to_string())?;

    match obj.get("jsonrpc").and_then(Value::as_str) {
        Some(JSONRPC_VERSION) => {}
        other => {
            return Err(format!(
                "malformed JSON-RPC frame: invalid jsonrpc version {other:?}"
            ));
        }
    }

    let has_method = obj.contains_key("method");
    let has_id = obj.contains_key("id");
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");

    if has_method {
        let method = obj
            .get("method")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty())
            .ok_or_else(|| {
                "malformed JSON-RPC message: 'method' must be a non-empty string".to_string()
            })?
            .to_string();
        if has_id {
            let id = obj.get("id").cloned().unwrap_or(Value::Null);
            return Ok(IncomingFrame::ServerRequest { id, method });
        }
        return Ok(IncomingFrame::Notification { method });
    }

    if !has_id {
        return Err("malformed JSON-RPC response: missing 'id' field".to_string());
    }

    if has_result == has_error {
        return Err(
            "malformed JSON-RPC response: must contain exactly one of 'result' or 'error'"
                .to_string(),
        );
    }

    let id_val = obj.get("id").expect("checked has_id");
    if id_val.is_null() {
        if has_error {
            let err_obj: JsonRpcErrorObject =
                serde_json::from_value(obj.get("error").cloned().unwrap_or(Value::Null))
                    .map_err(|err| format!("malformed JSON-RPC error object: {err}"))?;
            return Ok(IncomingFrame::NullIdError {
                code: err_obj.code,
                message: err_obj.message,
            });
        }
        return Err("malformed JSON-RPC response: null 'id' with non-error result".to_string());
    }

    let id = id_val
        .as_u64()
        .ok_or_else(|| format!("malformed JSON-RPC response: unsupported id {id_val}"))?;

    if has_error {
        let err_obj: JsonRpcErrorObject =
            serde_json::from_value(obj.get("error").cloned().unwrap_or(Value::Null))
                .map_err(|err| format!("malformed JSON-RPC error object: {err}"))?;
        Ok(IncomingFrame::Response {
            id,
            outcome: Err(TransportError::Rpc {
                code: err_obj.code,
                message: err_obj.message,
            }),
        })
    } else {
        let result = obj.get("result").cloned().unwrap_or(Value::Null);
        Ok(IncomingFrame::Response {
            id,
            outcome: Ok(result),
        })
    }
}

/// Build params for MCP `initialize`.
pub(crate) fn initialize_params() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {
            "name": "epsilon",
            "version": env!("CARGO_PKG_VERSION"),
        }
    })
}

/// Validated `InitializeResult` returned by an MCP server.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct InitializeResult {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub capabilities: Value,
    #[serde(default, rename = "serverInfo")]
    #[allow(dead_code)]
    pub server_info: Option<Value>,
}

/// Validate `InitializeResult` from raw JSON-RPC `result`.
pub(crate) fn parse_initialize_result(result: Value) -> Result<InitializeResult, TransportError> {
    let parsed: InitializeResult = serde_json::from_value(result)
        .map_err(|err| TransportError::Fault(format!("malformed MCP initialize result: {err}")))?;
    if parsed.protocol_version.trim().is_empty() {
        return Err(TransportError::Fault(
            "malformed MCP initialize result: empty protocolVersion".to_string(),
        ));
    }
    if !SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&parsed.protocol_version.as_str()) {
        return Err(TransportError::Fault(format!(
            "unsupported MCP protocolVersion '{}'; supported versions: {}",
            parsed.protocol_version,
            SUPPORTED_MCP_PROTOCOL_VERSIONS.join(", ")
        )));
    }
    Ok(parsed)
}

#[derive(Debug, Deserialize)]
struct RawToolDescriptor {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default, rename = "inputSchema")]
    input_schema: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct RawToolsListResult {
    tools: Vec<RawToolDescriptor>,
    #[serde(default, rename = "nextCursor")]
    next_cursor: Option<String>,
}

/// Parse one page of MCP `tools/list` results.
pub(crate) fn parse_tools_list_page(
    server: &str,
    result: Value,
) -> Result<(Vec<McpToolInfo>, Option<String>), TransportError> {
    let page: RawToolsListResult = serde_json::from_value(result)
        .map_err(|err| TransportError::Fault(format!("malformed MCP tools/list result: {err}")))?;

    let mut tools = Vec::with_capacity(page.tools.len());
    for raw in page.tools {
        if raw.name.trim().is_empty() {
            return Err(TransportError::Fault(
                "malformed MCP tools/list result: tool with empty name".to_string(),
            ));
        }
        tools.push(McpToolInfo {
            server: server.to_string(),
            name: raw.name,
            description: raw.description,
            input_schema: raw.input_schema.unwrap_or_else(|| json!({})),
        });
    }

    let next_cursor = page.next_cursor.filter(|c| !c.is_empty());
    Ok((tools, next_cursor))
}

/// Validate and normalize arguments for MCP `tools/call`.
pub(crate) fn normalize_call_arguments(arguments: Value) -> CoreResult<Value> {
    match arguments {
        Value::Object(_) => Ok(arguments),
        Value::Null => Ok(json!({})),
        other => Err(CoreError::Mcp(format!(
            "MCP tool arguments must be a JSON object, got {other}"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct RawToolsCallResult {
    content: Vec<Value>,
    #[serde(default, rename = "isError")]
    is_error: bool,
}

/// Parse MCP `tools/call` result into `McpCallResult`.
pub(crate) fn parse_tools_call_result(
    server: &str,
    tool: &str,
    result: Value,
) -> Result<McpCallResult, TransportError> {
    let parsed: RawToolsCallResult = serde_json::from_value(result)
        .map_err(|err| TransportError::Fault(format!("malformed MCP tools/call result: {err}")))?;

    if !parsed.content.iter().all(Value::is_object) {
        return Err(TransportError::Fault(
            "malformed MCP tools/call result: content item must be a JSON object".to_string(),
        ));
    }

    Ok(McpCallResult {
        server: server.to_string(),
        tool: tool.to_string(),
        content: Value::Array(parsed.content),
        is_error: parsed.is_error,
    })
}
