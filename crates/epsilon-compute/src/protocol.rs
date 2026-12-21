//! NDJSON JSON-RPC 2.0 wire framing and fail-closed error mapping for `epsilon-compute-v1`.

use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::{
    SANDBOX_ERR_AUTH_REQUIRED, SANDBOX_ERR_BUSY_OR_QUOTA, SANDBOX_ERR_DIRTY_WORKSPACE,
    SANDBOX_ERR_EXEC_TIMEOUT, SANDBOX_ERR_NOT_FOUND, SANDBOX_ERR_PATH_OUTSIDE_WORKSPACE,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum accepted NDJSON line length (16 MiB, RFC §4.3).
pub const MAX_FRAME_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted JSON nesting depth before deserialization (`PR-08`).
pub const MAX_JSON_DEPTH: usize = 64;

/// Outgoing JSON-RPC 2.0 request sent to an external compute provider subprocess.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderRpcRequest<'a> {
    pub jsonrpc: &'static str,
    pub id: u64,
    pub method: &'a str,
    pub params: Value,
}

impl<'a> ProviderRpcRequest<'a> {
    pub fn new(id: u64, method: &'a str, params: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            method,
            params,
        }
    }
}

/// JSON-RPC 2.0 error object returned by an external compute provider.
#[derive(Debug, Clone, Deserialize)]
pub struct ProviderRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default)]
    pub data: Option<Value>,
}

/// Parsed incoming JSON-RPC 2.0 frame from an external compute provider's `stdout`.
#[derive(Debug, Clone)]
pub enum IncomingProviderFrame {
    Response {
        id: u64,
        result: Value,
    },
    Error {
        id: Option<u64>,
        error: ProviderRpcError,
    },
    Notification {
        method: String,
        params: Value,
    },
}

/// Verify JSON container nesting depth does not exceed `max_depth` (`PR-08`).
pub fn check_json_depth(raw: &str, max_depth: usize) -> CoreResult<()> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for b in raw.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(CoreError::InvalidEntry(format!(
                        "JSON nesting depth exceeds maximum of {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse one UTF-8 NDJSON line from an external compute provider (`PR-08`, ADR 0024).
pub fn parse_incoming_frame(line: &str) -> CoreResult<IncomingProviderFrame> {
    if line.len() > MAX_FRAME_LINE_BYTES {
        return Err(CoreError::InvalidEntry(format!(
            "compute provider frame exceeds {MAX_FRAME_LINE_BYTES} bytes"
        )));
    }
    check_json_depth(line, MAX_JSON_DEPTH)?;
    let value: Value = serde_json::from_str(line)
        .map_err(|err| CoreError::InvalidEntry(format!("invalid provider JSON frame: {err}")))?;
    let obj = value.as_object().ok_or_else(|| {
        CoreError::InvalidEntry("compute provider frame must be a JSON object".to_owned())
    })?;

    if let Some(version) = obj.get("jsonrpc").and_then(Value::as_str)
        && version != "2.0"
    {
        return Err(CoreError::InvalidEntry(format!(
            "unsupported jsonrpc version '{version}'"
        )));
    }

    // Notification: has `method`, no `id`.
    if !obj.contains_key("id") {
        if let Some(method) = obj.get("method").and_then(Value::as_str) {
            let params = obj.get("params").cloned().unwrap_or(Value::Null);
            return Ok(IncomingProviderFrame::Notification {
                method: method.to_owned(),
                params,
            });
        }
        if let Some(err_val) = obj.get("error") {
            let error: ProviderRpcError = serde_json::from_value(err_val.clone()).map_err(|e| {
                CoreError::InvalidEntry(format!("malformed provider error frame: {e}"))
            })?;
            return Ok(IncomingProviderFrame::Error { id: None, error });
        }
        return Err(CoreError::InvalidEntry(
            "compute provider frame missing both 'id' and 'method'".to_owned(),
        ));
    }

    let id = obj
        .get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| CoreError::InvalidEntry("compute provider frame 'id' must be u64".into()))?;

    let has_result = obj.contains_key("result");
    let has_error = obj.get("error").is_some_and(|v| !v.is_null());

    if has_result && has_error {
        return Err(CoreError::InvalidEntry(
            "compute provider response cannot contain both 'result' and 'error'".to_owned(),
        ));
    }
    if has_error {
        let error: ProviderRpcError =
            serde_json::from_value(obj["error"].clone()).map_err(|e| {
                CoreError::InvalidEntry(format!("malformed provider error object: {e}"))
            })?;
        return Ok(IncomingProviderFrame::Error {
            id: Some(id),
            error,
        });
    }
    if has_result {
        return Ok(IncomingProviderFrame::Response {
            id,
            result: obj["result"].clone(),
        });
    }

    Err(CoreError::InvalidEntry(
        "compute provider response missing both 'result' and 'error'".to_owned(),
    ))
}

/// Deterministically map `epsilon-compute-v1` JSON-RPC error codes into [`CoreError`].
pub fn map_provider_rpc_error(
    provider_name: &str,
    err: &ProviderRpcError,
    path_hint: Option<&str>,
) -> CoreError {
    match err.code {
        SANDBOX_ERR_NOT_FOUND => CoreError::NotFound(format!("{provider_name}: {}", err.message)),
        SANDBOX_ERR_BUSY_OR_QUOTA => {
            CoreError::InvalidState(format!("{provider_name}: {}", err.message))
        }
        SANDBOX_ERR_AUTH_REQUIRED => {
            CoreError::AuthRequired(format!("{provider_name}: {}", err.message))
        }
        SANDBOX_ERR_DIRTY_WORKSPACE => CoreError::DirtyWorkspace {
            path: path_hint.unwrap_or("<sandbox>").to_owned(),
            reason: err.message.clone(),
        },
        SANDBOX_ERR_EXEC_TIMEOUT => {
            CoreError::Process(format!("{provider_name} exec timeout: {}", err.message))
        }
        SANDBOX_ERR_PATH_OUTSIDE_WORKSPACE => {
            CoreError::InvalidEntry(format!("{provider_name} path denied: {}", err.message))
        }
        -32601 => CoreError::InvalidState(format!(
            "{provider_name} unsupported method: {}",
            err.message
        )),
        -32602 => {
            CoreError::InvalidEntry(format!("{provider_name} invalid params: {}", err.message))
        }
        code => CoreError::Process(format!(
            "{provider_name} RPC error ({code}): {}",
            err.message
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_frame_and_error_mapping_enforce_depth_and_codes() {
        let resp = parse_incoming_frame(r#"{"jsonrpc":"2.0","id":7,"result":{"ok":true}}"#)
            .expect("parse response");
        assert!(matches!(
            resp,
            IncomingProviderFrame::Response { id: 7, .. }
        ));

        let notif = parse_incoming_frame(
            r#"{"jsonrpc":"2.0","method":"sandbox.exec.output","params":{"exec_id":"e1"}}"#,
        )
        .expect("parse notification");
        assert!(matches!(
            notif,
            IncomingProviderFrame::Notification { ref method, .. } if method == "sandbox.exec.output"
        ));

        let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(parse_incoming_frame(&deep).is_err());

        let dirty = map_provider_rpc_error(
            "docker",
            &ProviderRpcError {
                code: SANDBOX_ERR_DIRTY_WORKSPACE,
                message: "2 modified files".to_owned(),
                data: None,
            },
            Some("/workspace"),
        );
        assert!(matches!(dirty, CoreError::DirtyWorkspace { .. }));

        let auth = map_provider_rpc_error(
            "remote",
            &ProviderRpcError {
                code: SANDBOX_ERR_AUTH_REQUIRED,
                message: "token expired".to_owned(),
                data: None,
            },
            None,
        );
        assert!(matches!(auth, CoreError::AuthRequired(_)));
    }
}
