//! Streamable HTTP / SSE MCP transport (`PR-04`, `PR-08`, ADR 0006).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Response};
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::protocol::{
    IncomingFrame, JsonRpcNotification, JsonRpcRequest, TransportError, parse_incoming_frame,
};
use crate::transport::McpTransport;

const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
const MAX_ERROR_BODY_BYTES: usize = 512;

/// Persistent Streamable HTTP / SSE MCP client transport supporting `Mcp-Session-Id` persistence.
pub(crate) struct HttpTransport {
    client: Client,
    url: String,
    headers: HeaderMap,
    session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl HttpTransport {
    /// Construct a validated Streamable HTTP transport.
    pub(crate) fn new(
        url: String,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, TransportError> {
        let mut header_map = HeaderMap::new();
        for (k, v) in headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                TransportError::Fault(format!("invalid HTTP header name '{k}': {err}"))
            })?;
            let value = HeaderValue::from_str(v).map_err(|err| {
                TransportError::Fault(format!("invalid HTTP header value for '{k}': {err}"))
            })?;
            header_map.insert(name, value);
        }

        let client = Client::builder().build().map_err(|err| {
            TransportError::Fault(format!("failed to initialize MCP HTTP client: {err}"))
        })?;

        Ok(Self {
            client,
            url,
            headers: header_map,
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
        })
    }

    async fn build_post(&self, body: String, timeout: Duration) -> reqwest::RequestBuilder {
        let mut builder = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .timeout(timeout)
            .body(body);

        if let Some(session_id) = self.session_id.lock().await.clone() {
            builder = builder.header(MCP_SESSION_ID_HEADER, session_id);
        }
        builder
    }

    async fn capture_session_id(&self, headers: &HeaderMap) {
        if let Some(raw) = headers.get(MCP_SESSION_ID_HEADER)
            && let Ok(text) = raw.to_str()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                *self.session_id.lock().await = Some(trimmed.to_string());
            }
        }
    }
}

#[async_trait]
impl McpTransport for HttpTransport {
    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, TransportError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = JsonRpcRequest::new(id, method, params);
        let body = serde_json::to_string(&frame).map_err(|err| {
            TransportError::Fault(format!("failed to serialize JSON-RPC request: {err}"))
        })?;

        let deadline = Instant::now() + timeout;
        let request_builder = self.build_post(body, timeout).await;

        let response = match tokio::time::timeout(timeout, request_builder.send()).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) if err.is_timeout() => {
                return Err(TransportError::Fault(format!(
                    "MCP HTTP request '{method}' timed out after {}ms",
                    timeout.as_millis()
                )));
            }
            Ok(Err(err)) => {
                return Err(TransportError::Fault(format!(
                    "MCP HTTP request '{method}' failed: {err}"
                )));
            }
            Err(_) => {
                return Err(TransportError::Fault(format!(
                    "MCP HTTP request '{method}' timed out after {}ms",
                    timeout.as_millis()
                )));
            }
        };

        self.capture_session_id(response.headers()).await;

        let status = response.status();
        if !status.is_success() {
            let snippet = read_error_snippet(response, deadline).await;
            return Err(TransportError::Fault(format!(
                "MCP HTTP request '{method}' failed with HTTP {status}{snippet}"
            )));
        }

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(media_type_lower)
            .unwrap_or_default();

        if content_type == "application/json" {
            read_json_response(response, id, method, deadline).await
        } else if content_type == "text/event-stream" {
            read_sse_response(response, id, method, deadline).await
        } else {
            Err(TransportError::Fault(format!(
                "MCP HTTP server returned unsupported Content-Type '{content_type}'"
            )))
        }
    }

    async fn notify(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let frame = JsonRpcNotification::new(method, params);
        let body = serde_json::to_string(&frame).map_err(|err| {
            TransportError::Fault(format!("failed to serialize JSON-RPC notification: {err}"))
        })?;

        let deadline = Instant::now() + timeout;
        let request_builder = self.build_post(body, timeout).await;

        let response = match tokio::time::timeout(timeout, request_builder.send()).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) if err.is_timeout() => {
                return Err(TransportError::Fault(format!(
                    "MCP HTTP notification '{method}' timed out after {}ms",
                    timeout.as_millis()
                )));
            }
            Ok(Err(err)) => {
                return Err(TransportError::Fault(format!(
                    "MCP HTTP notification '{method}' failed: {err}"
                )));
            }
            Err(_) => {
                return Err(TransportError::Fault(format!(
                    "MCP HTTP notification '{method}' timed out after {}ms",
                    timeout.as_millis()
                )));
            }
        };

        self.capture_session_id(response.headers()).await;

        let status = response.status();
        if !status.is_success() {
            let snippet = read_error_snippet(response, deadline).await;
            return Err(TransportError::Fault(format!(
                "MCP HTTP notification '{method}' failed with HTTP {status}{snippet}"
            )));
        }

        Ok(())
    }

    fn fault(&self) -> Option<String> {
        None
    }

    async fn close(&self) {
        *self.session_id.lock().await = None;
    }
}

fn media_type_lower(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

async fn read_error_snippet(response: Response, deadline: Instant) -> String {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::ZERO);
    if remaining.is_zero() {
        return String::new();
    }
    match tokio::time::timeout(remaining, response.bytes()).await {
        Ok(Ok(bytes)) if !bytes.is_empty() => {
            let capped = &bytes[..bytes.len().min(MAX_ERROR_BODY_BYTES)];
            let text = String::from_utf8_lossy(capped).trim().to_string();
            if text.is_empty() {
                String::new()
            } else {
                format!(": {text}")
            }
        }
        _ => String::new(),
    }
}

async fn read_json_response(
    response: Response,
    expected_id: u64,
    method: &str,
    deadline: Instant,
) -> Result<Value, TransportError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| {
            TransportError::Fault(format!("MCP HTTP response for '{method}' timed out"))
        })?;

    let bytes = match tokio::time::timeout(remaining, response.bytes()).await {
        Ok(Ok(b)) => b,
        Ok(Err(err)) if err.is_timeout() => {
            return Err(TransportError::Fault(format!(
                "timed out reading MCP HTTP JSON body for '{method}'"
            )));
        }
        Ok(Err(err)) => {
            return Err(TransportError::Fault(format!(
                "failed to read MCP HTTP JSON body for '{method}': {err}"
            )));
        }
        Err(_) => {
            return Err(TransportError::Fault(format!(
                "timed out reading MCP HTTP JSON body for '{method}'"
            )));
        }
    };

    let text = std::str::from_utf8(&bytes).map_err(|err| {
        TransportError::Fault(format!("MCP HTTP JSON body is not valid UTF-8: {err}"))
    })?;

    match parse_incoming_frame(text.trim()) {
        Ok(IncomingFrame::Response { id, outcome }) if id == expected_id => outcome,
        Ok(IncomingFrame::Response { id, .. }) => Err(TransportError::Fault(format!(
            "MCP HTTP JSON-RPC response id mismatch: expected {expected_id}, got {id}"
        ))),
        Ok(IncomingFrame::NullIdError { code, message }) => Err(TransportError::Fault(format!(
            "MCP HTTP server returned null-id JSON-RPC error {code}: {message}"
        ))),
        Ok(IncomingFrame::Notification { .. } | IncomingFrame::ServerRequest { .. }) => {
            Err(TransportError::Fault(
                "MCP HTTP JSON response contained a method call/notification instead of a response"
                    .to_string(),
            ))
        }
        Err(err) => Err(TransportError::Fault(err)),
    }
}

async fn read_sse_response(
    mut response: Response,
    expected_id: u64,
    method: &str,
    deadline: Instant,
) -> Result<Value, TransportError> {
    let mut byte_buf: Vec<u8> = Vec::new();
    let mut data_lines: Vec<String> = Vec::new();

    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                TransportError::Fault(format!("MCP HTTP SSE stream for '{method}' timed out"))
            })?;

        let chunk = match tokio::time::timeout(remaining, response.chunk()).await {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => break,
            Ok(Err(err)) if err.is_timeout() => {
                return Err(TransportError::Fault(format!(
                    "timed out reading MCP HTTP SSE stream for '{method}'"
                )));
            }
            Ok(Err(err)) => {
                return Err(TransportError::Fault(format!(
                    "failed reading MCP HTTP SSE stream for '{method}': {err}"
                )));
            }
            Err(_) => {
                return Err(TransportError::Fault(format!(
                    "timed out reading MCP HTTP SSE stream for '{method}'"
                )));
            }
        };

        byte_buf.extend_from_slice(&chunk);

        while let Some(pos) = byte_buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = byte_buf.drain(..=pos).collect();
            line_bytes.pop(); // strip '\n'
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop(); // strip '\r'
            }
            let line = std::str::from_utf8(&line_bytes).map_err(|err| {
                TransportError::Fault(format!("MCP HTTP SSE line is not valid UTF-8: {err}"))
            })?;

            if let Some(outcome) = process_sse_line(line, &mut data_lines, expected_id)? {
                return outcome;
            }
        }
    }

    // Flush any final line/event if the server closed EOF without a trailing blank line.
    if !byte_buf.is_empty() {
        if byte_buf.last() == Some(&b'\r') {
            byte_buf.pop();
        }
        let line = std::str::from_utf8(&byte_buf).map_err(|err| {
            TransportError::Fault(format!(
                "MCP HTTP SSE trailing line is not valid UTF-8: {err}"
            ))
        })?;
        if let Some(outcome) = process_sse_line(line, &mut data_lines, expected_id)? {
            return outcome;
        }
    }
    if let Some(outcome) = dispatch_sse_event(&mut data_lines, expected_id)? {
        return outcome;
    }

    Err(TransportError::Fault(format!(
        "MCP HTTP SSE stream for '{method}' ended without a matching JSON-RPC response (id={expected_id})"
    )))
}

fn process_sse_line(
    line: &str,
    data_lines: &mut Vec<String>,
    expected_id: u64,
) -> Result<Option<Result<Value, TransportError>>, TransportError> {
    if line.is_empty() {
        return dispatch_sse_event(data_lines, expected_id);
    }
    if line.starts_with(':') {
        // SSE comment line.
        return Ok(None);
    }

    let (field, value) = match line.split_once(':') {
        Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
        None => (line, ""),
    };

    if field == "data" {
        data_lines.push(value.to_string());
    }
    Ok(None)
}

fn dispatch_sse_event(
    data_lines: &mut Vec<String>,
    expected_id: u64,
) -> Result<Option<Result<Value, TransportError>>, TransportError> {
    if data_lines.is_empty() {
        return Ok(None);
    }
    let payload = data_lines.join("\n");
    data_lines.clear();

    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    match parse_incoming_frame(trimmed) {
        Ok(IncomingFrame::Response { id, outcome }) if id == expected_id => Ok(Some(outcome)),
        Ok(IncomingFrame::Response { id, .. }) => Err(TransportError::Fault(format!(
            "MCP HTTP SSE JSON-RPC response id mismatch: expected {expected_id}, got {id}"
        ))),
        Ok(IncomingFrame::Notification { method }) => {
            tracing::debug!(method, "ignoring MCP HTTP SSE server notification");
            Ok(None)
        }
        Ok(IncomingFrame::ServerRequest { id, method }) => {
            tracing::debug!(
                ?id,
                method,
                "ignoring unsupported MCP HTTP SSE server request"
            );
            Ok(None)
        }
        Ok(IncomingFrame::NullIdError { code, message }) => Err(TransportError::Fault(format!(
            "MCP HTTP SSE server returned null-id JSON-RPC error {code}: {message}"
        ))),
        Err(err) => Err(TransportError::Fault(err)),
    }
}
