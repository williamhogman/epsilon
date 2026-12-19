//! Authenticated binary artifact/file streaming and two-tier sandboxed HTML preview
//! HTTP endpoints for `epsilon-web` (`GAP-4`, `GAP-6`, ADR 0020, ADR 0021).

use std::collections::BTreeMap;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use epsilon_proto::{
    ArtifactGetParams, ArtifactReadParams, ArtifactReadResponse, ArtifactReadSlice, FileReadParams,
    FileReadResponse, FileRef, FileRootRef, LiveFileSnapshotHint, LiveFileStatus,
    MAX_NODE_LABEL_LEN, MAX_PRESENTATION_CHUNK_BYTES, MAX_PRESENTED_FILES_PER_CARD, PeerId,
    ProjectSlug, ScopeId, SessionId, Sha256Digest, SwarmId, is_valid_git_oid, validate_media_type,
    validate_presentation_rel_path,
};
use http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use rand::RngCore;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tracing::{debug, warn};

use crate::auth::{HostError, validate_preview_host_header, verify_request_token};
use crate::bridge::{BoundedLineReader, BridgeError};
use crate::config::{BoxedDaemonStream, WebServerConfig};

/// Safe upper bound for a single HTTP artifact/file response body (32 MiB).
pub const MAX_HTTP_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
/// Overall timeout for a daemon NDJSON RPC call.
pub const DAEMON_RPC_TIMEOUT: Duration = Duration::from_secs(15);
/// Single-use preview ticket TTL (60s).
pub const PREVIEW_TICKET_TTL: Duration = Duration::from_secs(60);
/// Maximum concurrent active preview tickets stored in memory.
pub const MAX_ACTIVE_PREVIEW_TICKETS: usize = 256;

pub(crate) const PERMISSIONS_POLICY_HEADER: HeaderName =
    HeaderName::from_static("permissions-policy");
pub(crate) const COOP_HEADER: HeaderName = HeaderName::from_static("cross-origin-opener-policy");
pub(crate) const CORP_HEADER: HeaderName = HeaderName::from_static("cross-origin-resource-policy");

pub(crate) const PERMISSIONS_POLICY_MAIN: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), display-capture=()";
pub(crate) const PERMISSIONS_POLICY_PREVIEW: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), display-capture=(), clipboard-read=(), clipboard-write=(), fullscreen=()";

/// Sandboxed HTML preview execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewMode {
    Static,
    Interactive,
}

impl PreviewMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Interactive => "interactive",
        }
    }
}

/// Strictly parse `?mode=static|interactive` (defaulting to `Static` when omitted).
pub fn parse_preview_mode(raw: Option<&str>) -> Result<PreviewMode, String> {
    match raw {
        None => Ok(PreviewMode::Static),
        Some("static") => Ok(PreviewMode::Static),
        Some("interactive") => Ok(PreviewMode::Interactive),
        Some(other) => Err(format!(
            "invalid preview mode '{other}': expected 'static' or 'interactive'"
        )),
    }
}

/// Strictly validate an artifact `card_id` URL slug (`[A-Za-z0-9._-]`, `1..=128`, no `..`, no leading `-`).
pub fn validate_card_id_slug(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > 128 {
        return Err("card_id must be 1..=128 ASCII characters".to_owned());
    }
    if raw.starts_with('-') || raw.contains("..") {
        return Err("card_id must not start with '-' or contain '..'".to_owned());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("card_id contains disallowed characters".to_owned());
    }
    Ok(raw)
}

/// Strictly parse a 1-based bundle item index (`1..=32`, no leading zero).
pub fn parse_item_idx(raw: &str) -> Result<u32, String> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid item index '{raw}'"));
    }
    let idx: u32 = raw
        .parse()
        .map_err(|_| format!("invalid item index '{raw}'"))?;
    if idx == 0 || idx > MAX_PRESENTED_FILES_PER_CARD as u32 {
        return Err(format!(
            "item index {idx} out of range 1..={MAX_PRESENTED_FILES_PER_CARD}"
        ));
    }
    Ok(idx)
}

/// Strict RFC 4648 standard base64 decoder (fail-closed on whitespace, invalid chars,
/// malformed padding, or non-zero trailing pad bits).
pub fn decode_strict_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("base64 length must be a multiple of 4".to_owned());
    }

    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let a = decode_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = decode_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("malformed base64 padding".to_owned());
            }
            if (b & 0x0f) != 0 {
                return Err("non-zero base64 trailing pad bits".to_owned());
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = decode_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_owned())?;
            if chunk[3] == b'=' {
                if !is_last {
                    return Err("malformed base64 padding".to_owned());
                }
                if (c & 0x03) != 0 {
                    return Err("non-zero base64 trailing pad bits".to_owned());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d =
                    decode_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_owned())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

/// Sanitize an untrusted filename for use inside `Content-Disposition: attachment; filename="..."`.
///
/// Retains strictly ASCII `[A-Za-z0-9._-]` (max 128 chars), stripping directory prefixes,
/// quotes, CR/LF, NUL, control characters, BiDi overrides, and non-ASCII bytes. Never returns
/// empty, `.`, `..`, or all-dot strings (falls back to `"artifact.bin"`).
pub fn sanitize_content_disposition_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut sanitized = String::with_capacity(base.len().min(128));
    for c in base.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            sanitized.push(c);
            if sanitized.len() >= 128 {
                break;
            }
        }
    }
    if sanitized.is_empty()
        || sanitized == "."
        || sanitized == ".."
        || sanitized.bytes().all(|b| b == b'.')
    {
        "artifact.bin".to_owned()
    } else {
        sanitized
    }
}

/// Metadata associated with a minted single-use 256-bit preview ticket.
#[derive(Debug, Clone)]
pub(crate) struct PreviewTicketEntry {
    pub card_id: String,
    pub item_idx: Option<u32>,
    pub scope_id: Option<String>,
    pub project: Option<String>,
    pub origin_peer: Option<String>,
    pub mode: PreviewMode,
    expires_at: Instant,
}

/// Bounded, thread-safe, single-use 256-bit preview ticket store (60s TTL, max 256 active).
pub(crate) struct PreviewTicketStore {
    tickets: StdMutex<BTreeMap<String, PreviewTicketEntry>>,
    ttl: Duration,
    max_entries: usize,
}

impl Default for PreviewTicketStore {
    fn default() -> Self {
        Self::new(PREVIEW_TICKET_TTL, MAX_ACTIVE_PREVIEW_TICKETS)
    }
}

impl PreviewTicketStore {
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            tickets: StdMutex::new(BTreeMap::new()),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    pub(crate) fn mint(
        &self,
        card_id: String,
        item_idx: Option<u32>,
        scope_id: Option<String>,
        project: Option<String>,
        origin_peer: Option<String>,
        mode: PreviewMode,
    ) -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let mut ticket = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(ticket, "{b:02x}");
        }

        let now = Instant::now();
        let expires_at = now + self.ttl;
        let entry = PreviewTicketEntry {
            card_id,
            item_idx,
            scope_id,
            project,
            origin_peer,
            mode,
            expires_at,
        };

        let mut map = self.tickets.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, v| v.expires_at > now);
        while map.len() >= self.max_entries {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            } else {
                break;
            }
        }
        map.insert(ticket.clone(), entry);
        ticket
    }

    /// Atomically consume a ticket. Returns `None` if malformed, missing, expired, or already used.
    pub(crate) fn consume(&self, ticket: &str) -> Option<PreviewTicketEntry> {
        if ticket.len() != 64
            || !ticket
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let now = Instant::now();
        let mut map = self.tickets.lock().unwrap_or_else(|p| p.into_inner());
        let entry = map.remove(ticket)?;
        if entry.expires_at > now {
            Some(entry)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Daemon NDJSON JSON-RPC 2.0 Client Helper
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
enum DaemonRpcCallError {
    #[error("daemon connect failed: {0}")]
    Connect(String),
    #[error("daemon RPC timed out")]
    Timeout,
    #[error("daemon I/O failed: {0}")]
    Io(String),
    #[error("daemon frame exceeded max_frame_bytes")]
    FrameTooLarge,
    #[error("malformed daemon response: {0}")]
    MalformedResponse(String),
    #[error("artifact exceeds HTTP size limit")]
    PayloadTooLarge,
    #[error("artifact not found: {0}")]
    NotFound(String),
    #[error("daemon RPC error ({code}): {message}")]
    Rpc { code: i32, message: String },
}

enum DaemonIo {
    Unix {
        reader: BufReader<OwnedReadHalf>,
        writer: OwnedWriteHalf,
    },
    Boxed {
        reader: BufReader<Box<dyn tokio::io::AsyncRead + Unpin + Send>>,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
        _guard: Option<Box<dyn Send + Sync>>,
    },
}

struct DaemonRpcConn {
    io: DaemonIo,
    reader_state: BoundedLineReader,
    max_frame_bytes: usize,
    next_id: u64,
}

impl DaemonRpcConn {
    async fn connect(config: &WebServerConfig) -> Result<Self, DaemonRpcCallError> {
        let io = tokio::time::timeout(DAEMON_RPC_TIMEOUT, async {
            if let Some(connector) = &config.stream_connector {
                let BoxedDaemonStream {
                    reader,
                    writer,
                    _guard,
                } = connector
                    .open_stream()
                    .await
                    .map_err(|e| DaemonRpcCallError::Connect(e.to_string()))?;
                Ok(DaemonIo::Boxed {
                    reader: BufReader::new(reader),
                    writer,
                    _guard,
                })
            } else {
                let stream = UnixStream::connect(&config.daemon_socket_path)
                    .await
                    .map_err(|e| DaemonRpcCallError::Connect(e.to_string()))?;
                let (rd, wr) = stream.into_split();
                Ok(DaemonIo::Unix {
                    reader: BufReader::new(rd),
                    writer: wr,
                })
            }
        })
        .await
        .map_err(|_| DaemonRpcCallError::Timeout)??;

        Ok(Self {
            io,
            reader_state: BoundedLineReader::new(config.max_frame_bytes),
            max_frame_bytes: config.max_frame_bytes,
            next_id: 1,
        })
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, DaemonRpcCallError> {
        let req_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&payload)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;
        line.push('\n');

        if line.len() > self.max_frame_bytes {
            return Err(DaemonRpcCallError::FrameTooLarge);
        }

        tokio::time::timeout(DAEMON_RPC_TIMEOUT, async {
            match &mut self.io {
                DaemonIo::Unix { reader, writer } => {
                    send_and_recv_rpc(reader, writer, &mut self.reader_state, req_id, &line).await
                }
                DaemonIo::Boxed { reader, writer, .. } => {
                    send_and_recv_rpc(reader, writer, &mut self.reader_state, req_id, &line).await
                }
            }
        })
        .await
        .map_err(|_| DaemonRpcCallError::Timeout)?
    }
}

async fn send_and_recv_rpc<R, W>(
    reader: &mut R,
    writer: &mut W,
    line_reader: &mut BoundedLineReader,
    expected_id: u64,
    encoded_line: &str,
) -> Result<Value, DaemonRpcCallError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(encoded_line.as_bytes())
        .await
        .map_err(|e| DaemonRpcCallError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| DaemonRpcCallError::Io(e.to_string()))?;

    loop {
        let maybe_line = line_reader
            .next_line(reader)
            .await
            .map_err(|err| match err {
                BridgeError::FrameTooLarge { .. } => DaemonRpcCallError::FrameTooLarge,
                BridgeError::Io(io_err) => DaemonRpcCallError::Io(io_err.to_string()),
            })?;
        let Some(resp_bytes) = maybe_line else {
            return Err(DaemonRpcCallError::Io(
                "daemon closed stream before sending JSON-RPC response".to_owned(),
            ));
        };
        let resp_line = std::str::from_utf8(&resp_bytes).map_err(|_| {
            DaemonRpcCallError::MalformedResponse("non-UTF8 daemon response".to_owned())
        })?;
        let trimmed = resp_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;
        let id_matches = val.get("id").and_then(Value::as_u64) == Some(expected_id);
        if !id_matches {
            // Skip unrelated notification frames (e.g. event envelopes without matching id).
            if val.get("id").is_none() {
                continue;
            }
            return Err(DaemonRpcCallError::MalformedResponse(
                "mismatched JSON-RPC response id".to_owned(),
            ));
        }
        if let Some(err_obj) = val.get("error") {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(-32000) as i32;
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("daemon RPC error")
                .to_owned();
            return Err(DaemonRpcCallError::Rpc { code, message });
        }
        if let Some(result) = val.get("result") {
            return Ok(result.clone());
        }
        return Err(DaemonRpcCallError::MalformedResponse(
            "JSON-RPC response missing both result and error".to_owned(),
        ));
    }
}

async fn call_with_reconnect(
    config: &WebServerConfig,
    conn: &mut Option<DaemonRpcConn>,
    method: &str,
    params: Value,
) -> Result<Value, DaemonRpcCallError> {
    if conn.is_none() {
        *conn = Some(DaemonRpcConn::connect(config).await?);
    }
    let first = conn
        .as_mut()
        .expect("conn populated")
        .call(method, params.clone())
        .await;
    match first {
        Err(DaemonRpcCallError::Io(_)) => {
            // Reconnect once in case the daemon closed the stream after the previous response.
            let mut fresh = DaemonRpcConn::connect(config).await?;
            let res = fresh.call(method, params).await;
            *conn = Some(fresh);
            res
        }
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Artifact & Live File Fetching
// ---------------------------------------------------------------------------

struct FetchedPayload {
    bytes: Vec<u8>,
    media_type: String,
    filename: String,
    etag: String,
    not_modified: bool,
}

fn fnv1a_etag(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("\"{h:016x}-{}\"", bytes.len())
}

fn normalized_media_type(candidate: Option<&str>) -> String {
    if let Some(raw) = candidate {
        let trimmed = raw.trim();
        let base = trimmed.split(';').next().unwrap_or("").trim();
        if !base.is_empty() && validate_media_type(base).is_ok() {
            return base.to_owned();
        }
    }
    "application/octet-stream".to_owned()
}

fn format_etag(raw_etag: Option<&str>, sha256: Option<&str>, bytes: &[u8]) -> String {
    if let Some(etag) = raw_etag.map(str::trim).filter(|s| !s.is_empty()) {
        if etag.starts_with('"') && etag.ends_with('"') && etag.len() >= 2 {
            return etag.to_owned();
        }
        return format!("\"{etag}\"");
    }
    if let Some(sha) = sha256.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("\"sha256:{sha}\"");
    }
    fnv1a_etag(bytes)
}

async fn fetch_artifact_bytes(
    config: &WebServerConfig,
    card_id: &str,
    item_idx: Option<u32>,
    scope_id: Option<&str>,
    project: Option<&str>,
    origin_peer: Option<&str>,
) -> Result<FetchedPayload, DaemonRpcCallError> {
    let mut conn: Option<DaemonRpcConn> = None;

    let scope_typed =
        scope_id
            .map(ScopeId::new)
            .transpose()
            .map_err(|msg| DaemonRpcCallError::Rpc {
                code: -32602,
                message: msg,
            })?;
    let project_typed =
        project
            .map(ProjectSlug::parse)
            .transpose()
            .map_err(|msg| DaemonRpcCallError::Rpc {
                code: -32602,
                message: msg,
            })?;
    let origin_peer_typed = origin_peer.map(PeerId::from);

    // Primary path: `artifact.get` chunked streaming loop.
    let mut offset: u64 = 0;
    let mut out = Vec::new();
    let mut filename = String::new();
    let mut media_type: Option<String> = None;
    let mut sha256: Option<String> = None;
    let mut fallback_to_card_show = false;

    loop {
        let params = ArtifactGetParams {
            sha256: None,
            card_id: Some(card_id.to_owned()),
            item_idx,
            scope_id: scope_typed.clone(),
            project: project_typed.clone(),
            origin_peer: origin_peer_typed.clone(),
            slice: Some(ArtifactReadSlice::Bytes {
                offset,
                max_bytes: MAX_PRESENTATION_CHUNK_BYTES,
            }),
        };
        let params_val = serde_json::to_value(&params)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;

        match call_with_reconnect(config, &mut conn, "artifact.get", params_val).await {
            Ok(result) => {
                // If daemon returned a card-metadata-only payload (missing `data_b64`),
                // cleanly fall back to card.show -> artifact.read / file.read.
                if offset == 0 && result.get("data_b64").is_none() {
                    fallback_to_card_show = true;
                    break;
                }
                let resp: ArtifactReadResponse = serde_json::from_value(result)
                    .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;
                let chunk = decode_strict_base64(&resp.data_b64)
                    .map_err(DaemonRpcCallError::MalformedResponse)?;
                if out.len().saturating_add(chunk.len()) > MAX_HTTP_ARTIFACT_BYTES {
                    return Err(DaemonRpcCallError::PayloadTooLarge);
                }
                if offset == 0 {
                    filename = resp.meta.filename.clone();
                    media_type = if !resp.meta.detected_media_type.trim().is_empty() {
                        Some(resp.meta.detected_media_type.clone())
                    } else if !resp.meta.declared_media_type.trim().is_empty() {
                        Some(resp.meta.declared_media_type.clone())
                    } else {
                        None
                    };
                    sha256 = Some(resp.sha256.as_str().to_owned());
                }
                let chunk_len = chunk.len() as u64;
                out.extend_from_slice(&chunk);
                offset = offset.saturating_add(chunk_len);
                if resp.eof {
                    break;
                }
                if chunk_len == 0 {
                    return Err(DaemonRpcCallError::MalformedResponse(
                        "artifact.get returned empty chunk with eof=false".to_owned(),
                    ));
                }
            }
            Err(DaemonRpcCallError::Rpc { code: -32601, .. }) if offset == 0 => {
                fallback_to_card_show = true;
                break;
            }
            Err(err) => return Err(err),
        }
    }

    if !fallback_to_card_show {
        let etag = format_etag(None, sha256.as_deref(), &out);
        return Ok(FetchedPayload {
            bytes: out,
            media_type: normalized_media_type(media_type.as_deref()),
            filename: if filename.is_empty() {
                format!("{card_id}.bin")
            } else {
                filename
            },
            etag,
            not_modified: false,
        });
    }

    // Fallback path: `card.show` -> extract `sha256` / `FileRef` / inline preview.
    fetch_artifact_via_card_show(
        config,
        &mut conn,
        card_id,
        item_idx,
        scope_typed,
        project_typed,
        origin_peer_typed,
    )
    .await
}

async fn fetch_artifact_via_card_show(
    config: &WebServerConfig,
    conn: &mut Option<DaemonRpcConn>,
    card_id: &str,
    item_idx: Option<u32>,
    scope_id: Option<ScopeId>,
    project: Option<ProjectSlug>,
    origin_peer: Option<PeerId>,
) -> Result<FetchedPayload, DaemonRpcCallError> {
    let mut show_params = json!({ "card_id": card_id });
    if let Some(ref scope) = scope_id
        && let Some(obj) = show_params.as_object_mut()
    {
        obj.insert(
            "scope_id".to_owned(),
            Value::String(scope.as_str().to_owned()),
        );
    }

    let show_result = match call_with_reconnect(config, conn, "card.show", show_params).await {
        Ok(val) => val,
        Err(DaemonRpcCallError::Rpc { code: -32602, .. }) if scope_id.is_some() => {
            // Legacy daemon `CardShowParams` uses `swarm_id` with `deny_unknown_fields`.
            let legacy_params = json!({
                "card_id": card_id,
                "swarm_id": scope_id.as_ref().map(ScopeId::as_str),
            });
            call_with_reconnect(config, conn, "card.show", legacy_params).await?
        }
        Err(err) => return Err(err),
    };

    let card = show_result.get("card").unwrap_or(&show_result);
    let kind = card.get("kind").unwrap_or(card);
    let card_kind_tag = kind
        .get("card_kind")
        .or_else(|| kind.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !card_kind_tag.eq_ignore_ascii_case("artifact") {
        return Err(DaemonRpcCallError::NotFound(format!(
            "card '{card_id}' is not an artifact card"
        )));
    }

    let top_media = kind
        .get("media_type")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let top_path = kind.get("path").and_then(Value::as_str).map(str::to_owned);
    let top_title = kind
        .get("title")
        .or_else(|| card.get("title"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let top_preview = kind
        .get("preview")
        .and_then(Value::as_str)
        .map(str::to_owned);

    // Select the referenced target: bundle `files[item_idx - 1]` or primary `reference`.
    let selected_ref: Option<&Value> = if let Some(files) =
        kind.get("files").and_then(Value::as_array)
        && !files.is_empty()
    {
        let zero_idx = item_idx.unwrap_or(1).saturating_sub(1) as usize;
        let entry = files.get(zero_idx).ok_or_else(|| {
            DaemonRpcCallError::NotFound(format!(
                "artifact '{card_id}' item index {} out of range",
                zero_idx + 1
            ))
        })?;
        entry.get("reference").or(Some(entry))
    } else if item_idx.is_some_and(|i| i > 1) {
        return Err(DaemonRpcCallError::NotFound(format!(
            "artifact '{card_id}' item index {} not found",
            item_idx.unwrap_or(1)
        )));
    } else {
        kind.get("reference")
    };

    if let Some(ref_val) = selected_ref {
        if let Some((sha, ref_filename, ref_media)) = extract_artifact_ref_from_json(ref_val) {
            return read_artifact_by_sha(
                config,
                conn,
                sha,
                ref_filename.or(top_path).or(top_title),
                ref_media.or(top_media),
                scope_id,
                project,
                origin_peer,
            )
            .await;
        }
        if let Some(file_ref) = extract_file_ref_from_json(ref_val) {
            return fetch_live_file_bytes(config, conn, file_ref, None, true).await;
        }
    }

    // Legacy v1 inline preview card fallback.
    if let Some(preview) = top_preview {
        let bytes = preview.into_bytes();
        let etag = fnv1a_etag(&bytes);
        let fallback_name = top_path
            .or(top_title)
            .unwrap_or_else(|| format!("{card_id}.txt"));
        return Ok(FetchedPayload {
            bytes,
            media_type: normalized_media_type(top_media.as_deref().or(Some("text/plain"))),
            filename: fallback_name,
            etag,
            not_modified: false,
        });
    }

    Err(DaemonRpcCallError::NotFound(format!(
        "artifact '{card_id}' has no readable blob or file reference"
    )))
}

fn extract_artifact_ref_from_json(
    val: &Value,
) -> Option<(Sha256Digest, Option<String>, Option<String>)> {
    let ref_kind = val.get("ref_kind").and_then(Value::as_str).unwrap_or("");
    let candidate = match ref_kind {
        "hybrid" => val.get("snapshot").or_else(|| val.get("artifact"))?,
        "artifact" | "snapshot" => val.get("artifact").unwrap_or(val),
        _ => val.get("artifact").unwrap_or(val),
    };
    let sha_str = candidate.get("sha256").and_then(Value::as_str)?;
    let sha = Sha256Digest::parse(sha_str).ok()?;
    let filename = candidate
        .get("filename")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let media_type = candidate
        .get("media_type")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some((sha, filename, media_type))
}

fn extract_file_ref_from_json(val: &Value) -> Option<FileRef> {
    let ref_kind = val.get("ref_kind").and_then(Value::as_str).unwrap_or("");
    let candidate = match ref_kind {
        "hybrid" => val.get("live").or_else(|| val.get("file"))?,
        "live" => val.get("file").unwrap_or(val),
        _ => val.get("file").unwrap_or(val),
    };
    let file_ref: FileRef = serde_json::from_value(candidate.clone()).ok()?;
    file_ref.validate().ok()?;
    Some(file_ref)
}

#[allow(clippy::too_many_arguments)]
async fn read_artifact_by_sha(
    config: &WebServerConfig,
    conn: &mut Option<DaemonRpcConn>,
    sha256: Sha256Digest,
    fallback_filename: Option<String>,
    fallback_media_type: Option<String>,
    scope_id: Option<ScopeId>,
    project: Option<ProjectSlug>,
    origin_peer: Option<PeerId>,
) -> Result<FetchedPayload, DaemonRpcCallError> {
    let mut offset: u64 = 0;
    let mut out = Vec::new();
    let mut filename = fallback_filename.unwrap_or_default();
    let mut media_type = fallback_media_type;

    loop {
        let params = ArtifactReadParams {
            sha256: sha256.clone(),
            slice: ArtifactReadSlice::Bytes {
                offset,
                max_bytes: MAX_PRESENTATION_CHUNK_BYTES,
            },
            scope_id: scope_id.clone(),
            project: project.clone(),
            origin_peer: origin_peer.clone(),
        };
        let params_val = serde_json::to_value(&params)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;
        let result = call_with_reconnect(config, conn, "artifact.read", params_val).await?;
        let resp: ArtifactReadResponse = serde_json::from_value(result)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;
        let chunk =
            decode_strict_base64(&resp.data_b64).map_err(DaemonRpcCallError::MalformedResponse)?;
        if out.len().saturating_add(chunk.len()) > MAX_HTTP_ARTIFACT_BYTES {
            return Err(DaemonRpcCallError::PayloadTooLarge);
        }
        if offset == 0 {
            if !resp.meta.filename.is_empty() {
                filename = resp.meta.filename.clone();
            }
            if !resp.meta.detected_media_type.trim().is_empty() {
                media_type = Some(resp.meta.detected_media_type.clone());
            } else if !resp.meta.declared_media_type.trim().is_empty() {
                media_type = Some(resp.meta.declared_media_type.clone());
            }
        }
        let chunk_len = chunk.len() as u64;
        out.extend_from_slice(&chunk);
        offset = offset.saturating_add(chunk_len);
        if resp.eof {
            break;
        }
        if chunk_len == 0 {
            return Err(DaemonRpcCallError::MalformedResponse(
                "artifact.read returned empty chunk with eof=false".to_owned(),
            ));
        }
    }

    let etag = format_etag(None, Some(sha256.as_str()), &out);
    Ok(FetchedPayload {
        bytes: out,
        media_type: normalized_media_type(media_type.as_deref()),
        filename: if filename.is_empty() {
            "artifact.bin".to_owned()
        } else {
            filename
        },
        etag,
        not_modified: false,
    })
}

async fn fetch_live_file_bytes(
    config: &WebServerConfig,
    conn: &mut Option<DaemonRpcConn>,
    file: FileRef,
    if_none_match: Option<String>,
    allow_git_fallback: bool,
) -> Result<FetchedPayload, DaemonRpcCallError> {
    let mut offset: u64 = 0;
    let mut out = Vec::new();
    let mut media_type: Option<String> = None;
    let mut etag_raw: Option<String> = None;
    let mut sha256: Option<String> = None;
    let filename = file.rel_path.clone();

    loop {
        let params = FileReadParams {
            file: file.clone(),
            slice: ArtifactReadSlice::Bytes {
                offset,
                max_bytes: MAX_PRESENTATION_CHUNK_BYTES,
            },
            if_none_match: if offset == 0 {
                if_none_match.clone()
            } else {
                None
            },
            allow_git_fallback,
        };
        let params_val = serde_json::to_value(&params)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;
        let result = call_with_reconnect(config, conn, "file.read", params_val).await?;
        let resp: FileReadResponse = serde_json::from_value(result)
            .map_err(|e| DaemonRpcCallError::MalformedResponse(e.to_string()))?;

        if resp.status == LiveFileStatus::Missing {
            return Err(DaemonRpcCallError::NotFound(format!(
                "file '{}' not found",
                file.rel_path
            )));
        }

        if offset == 0 {
            media_type = resp.media_type.clone();
            etag_raw = resp.etag.clone();
            sha256 = resp.sha256.as_ref().map(|s| s.as_str().to_owned());
            if resp.not_modified {
                let etag = format_etag(etag_raw.as_deref(), sha256.as_deref(), &[]);
                return Ok(FetchedPayload {
                    bytes: Vec::new(),
                    media_type: normalized_media_type(media_type.as_deref()),
                    filename,
                    etag,
                    not_modified: true,
                });
            }
        }

        let chunk =
            decode_strict_base64(&resp.data_b64).map_err(DaemonRpcCallError::MalformedResponse)?;
        if out.len().saturating_add(chunk.len()) > MAX_HTTP_ARTIFACT_BYTES {
            return Err(DaemonRpcCallError::PayloadTooLarge);
        }
        let chunk_len = chunk.len() as u64;
        out.extend_from_slice(&chunk);
        offset = offset.saturating_add(chunk_len);
        if resp.eof {
            break;
        }
        if chunk_len == 0 {
            return Err(DaemonRpcCallError::MalformedResponse(
                "file.read returned empty chunk with eof=false".to_owned(),
            ));
        }
    }

    let etag = format_etag(etag_raw.as_deref(), sha256.as_deref(), &out);
    Ok(FetchedPayload {
        bytes: out,
        media_type: normalized_media_type(media_type.as_deref()),
        filename,
        etag,
        not_modified: false,
    })
}

// ---------------------------------------------------------------------------
// Query Parsing & Header Builders
// ---------------------------------------------------------------------------

fn parse_query_map(uri: &Uri) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    if let Some(query) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let key = k.into_owned();
            if key == "token" {
                continue;
            }
            if map.contains_key(&key) {
                return Err(format!("duplicate query parameter '{key}'"));
            }
            map.insert(key, v.into_owned());
        }
    }
    Ok(map)
}

fn if_none_match_matches(req_headers: &HeaderMap, etag: &str) -> bool {
    req_headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*" || candidate == etag || candidate.strip_prefix("W/") == Some(etag)
        })
}

fn apply_download_security_headers(headers: &mut HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(COOP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(
        PERMISSIONS_POLICY_HEADER,
        HeaderValue::from_static(PERMISSIONS_POLICY_MAIN),
    );
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
}

fn build_preview_csp(mode: PreviewMode, main_port: u16, include_self_ancestor: bool) -> String {
    let ancestors = if include_self_ancestor {
        format!("'self' http://127.0.0.1:{main_port} http://localhost:{main_port}")
    } else {
        format!("http://127.0.0.1:{main_port} http://localhost:{main_port}")
    };
    match mode {
        PreviewMode::Static => format!(
            "default-src 'none'; sandbox; script-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors {ancestors}"
        ),
        PreviewMode::Interactive => format!(
            "default-src 'none'; sandbox allow-scripts; script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; worker-src blob:; connect-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors {ancestors}"
        ),
    }
}

fn build_preview_response(
    payload: FetchedPayload,
    mode: PreviewMode,
    main_port: u16,
    is_dedicated_preview_origin: bool,
) -> Response<Full<Bytes>> {
    let content_type =
        if payload.media_type == "text/html" || payload.media_type == "application/octet-stream" {
            "text/html; charset=utf-8".to_owned()
        } else {
            payload.media_type
        };
    let mut resp = Response::new(Full::new(Bytes::from(payload.bytes)));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        headers.insert(CONTENT_TYPE, ct);
    } else {
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    headers.insert(CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(COOP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(
        CORP_HEADER,
        HeaderValue::from_static(if is_dedicated_preview_origin {
            "same-site"
        } else {
            "same-origin"
        }),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        PERMISSIONS_POLICY_HEADER,
        HeaderValue::from_static(PERMISSIONS_POLICY_PREVIEW),
    );
    // Explicitly omit X-Frame-Options so frame-ancestors governs framing cleanly.
    let csp = build_preview_csp(mode, main_port, !is_dedicated_preview_origin);
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(CONTENT_SECURITY_POLICY, val);
    }
    resp
}

fn build_download_response(
    req_headers: &HeaderMap,
    payload: FetchedPayload,
) -> Response<Full<Bytes>> {
    let not_modified = payload.not_modified || if_none_match_matches(req_headers, &payload.etag);
    if not_modified {
        let mut resp = Response::new(Full::new(Bytes::new()));
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        let headers = resp.headers_mut();
        apply_download_security_headers(headers);
        if let Ok(etag_val) = HeaderValue::from_str(&payload.etag) {
            headers.insert(ETAG, etag_val);
        }
        return resp;
    }

    let safe_name = sanitize_content_disposition_filename(&payload.filename);
    let disposition = format!("attachment; filename=\"{safe_name}\"");

    let mut resp = Response::new(Full::new(Bytes::from(payload.bytes)));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(&payload.media_type) {
        headers.insert(CONTENT_TYPE, ct);
    } else {
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if let Ok(cd) = HeaderValue::from_str(&disposition) {
        headers.insert(CONTENT_DISPOSITION, cd);
    }
    if let Ok(etag_val) = HeaderValue::from_str(&payload.etag) {
        headers.insert(ETAG, etag_val);
    }
    apply_download_security_headers(headers);
    resp
}

fn map_daemon_error(
    err: DaemonRpcCallError,
    is_dedicated_preview_origin: bool,
) -> Response<Full<Bytes>> {
    let (status, msg) = match err {
        DaemonRpcCallError::NotFound(_) => (StatusCode::NOT_FOUND, "not found"),
        DaemonRpcCallError::PayloadTooLarge => {
            (StatusCode::PAYLOAD_TOO_LARGE, "artifact exceeds size limit")
        }
        DaemonRpcCallError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "daemon RPC timed out"),
        DaemonRpcCallError::Connect(_)
        | DaemonRpcCallError::Io(_)
        | DaemonRpcCallError::FrameTooLarge
        | DaemonRpcCallError::MalformedResponse(_) => {
            (StatusCode::BAD_GATEWAY, "epsilon daemon unavailable")
        }
        DaemonRpcCallError::Rpc { code, message } => {
            let lower = message.to_ascii_lowercase();
            if code == -32004 || lower.contains("not found") || lower.contains("missing") {
                (StatusCode::NOT_FOUND, "not found")
            } else if code == -32602 {
                (StatusCode::BAD_REQUEST, "invalid request parameters")
            } else if code == -32001
                || code == -32003
                || lower.contains("denied")
                || lower.contains("forbidden")
            {
                (StatusCode::FORBIDDEN, "access denied")
            } else {
                (StatusCode::BAD_GATEWAY, "daemon RPC error")
            }
        }
    };
    error_response(status, msg, is_dedicated_preview_origin)
}

fn error_response(
    status: StatusCode,
    body: &'static str,
    is_dedicated_preview_origin: bool,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(COOP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(
        CORP_HEADER,
        HeaderValue::from_static(if is_dedicated_preview_origin {
            "same-site"
        } else {
            "same-origin"
        }),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        PERMISSIONS_POLICY_HEADER,
        HeaderValue::from_static(PERMISSIONS_POLICY_MAIN),
    );
    if !is_dedicated_preview_origin {
        headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    resp
}

// ---------------------------------------------------------------------------
// HTTP Route Handlers
// ---------------------------------------------------------------------------

/// Handle `GET /api/artifacts/{card_id}`, `GET /api/artifacts/{card_id}/{idx}`,
/// `GET /api/artifacts/{card_id}/preview`, and `GET /api/artifacts/{card_id}/{idx}/preview`.
pub(crate) async fn handle_artifacts_api_route(
    req: &Request<Incoming>,
    config: &WebServerConfig,
    main_port: u16,
) -> Response<Full<Bytes>> {
    if let Err(err) = verify_request_token(req.headers(), req.uri(), &config.token) {
        debug!(error = %err, "rejected unauthenticated /api/artifacts request");
        let mut resp = error_response(StatusCode::UNAUTHORIZED, "unauthorized", false);
        resp.headers_mut().insert(
            http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer"),
        );
        return resp;
    }

    let suffix = match req.uri().path().strip_prefix("/api/artifacts/") {
        Some(rest) if !rest.is_empty() => rest,
        _ => return error_response(StatusCode::BAD_REQUEST, "invalid artifact path", false),
    };
    let segments: Vec<&str> = suffix.split('/').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return error_response(StatusCode::BAD_REQUEST, "invalid artifact path", false);
    }

    let (card_id, item_idx, is_preview) = match segments.as_slice() {
        [cid] => (*cid, None, false),
        [cid, "preview"] => (*cid, None, true),
        [cid, idx_str] => match parse_item_idx(idx_str) {
            Ok(idx) => (*cid, Some(idx), false),
            Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid item index", false),
        },
        [cid, idx_str, "preview"] => match parse_item_idx(idx_str) {
            Ok(idx) => (*cid, Some(idx), true),
            Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid item index", false),
        },
        _ => return error_response(StatusCode::NOT_FOUND, "not found", false),
    };

    if validate_card_id_slug(card_id).is_err() {
        return error_response(StatusCode::BAD_REQUEST, "invalid card_id", false);
    }

    let query = match parse_query_map(req.uri()) {
        Ok(q) => q,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "malformed query string", false),
    };

    let scope_id = query
        .get("scope")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let project = query
        .get("project")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let origin_peer = query
        .get("origin_peer")
        .map(String::as_str)
        .filter(|s| !s.is_empty());

    let preview_mode = if is_preview {
        match parse_preview_mode(query.get("mode").map(String::as_str)) {
            Ok(m) => Some(m),
            Err(_) => {
                return error_response(StatusCode::BAD_REQUEST, "invalid preview mode", false);
            }
        }
    } else {
        None
    };

    let payload =
        match fetch_artifact_bytes(config, card_id, item_idx, scope_id, project, origin_peer).await
        {
            Ok(p) => p,
            Err(err) => {
                warn!(card_id, error = %err, "failed to fetch artifact via daemon");
                return map_daemon_error(err, false);
            }
        };

    if let Some(mode) = preview_mode {
        build_preview_response(payload, mode, main_port, false)
    } else {
        build_download_response(req.headers(), payload)
    }
}

/// Handle `GET /api/files?root_kind=...&...&path=...`.
pub(crate) async fn handle_files_api_route(
    req: &Request<Incoming>,
    config: &WebServerConfig,
) -> Response<Full<Bytes>> {
    if let Err(err) = verify_request_token(req.headers(), req.uri(), &config.token) {
        debug!(error = %err, "rejected unauthenticated /api/files request");
        let mut resp = error_response(StatusCode::UNAUTHORIZED, "unauthorized", false);
        resp.headers_mut().insert(
            http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer"),
        );
        return resp;
    }

    let query = match parse_query_map(req.uri()) {
        Ok(q) => q,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "malformed query string", false),
    };

    let Some(root_kind) = query.get("root_kind").map(String::as_str) else {
        return error_response(StatusCode::BAD_REQUEST, "missing root_kind", false);
    };

    let root = match root_kind {
        "project" => {
            let Some(slug_raw) = query
                .get("slug")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return error_response(StatusCode::BAD_REQUEST, "missing project slug", false);
            };
            let Ok(slug) = ProjectSlug::parse(slug_raw) else {
                return error_response(StatusCode::BAD_REQUEST, "invalid project slug", false);
            };
            FileRootRef::Project { slug }
        }
        "swarm_worktree" => {
            let Some(swarm_raw) = query
                .get("swarm_id")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return error_response(StatusCode::BAD_REQUEST, "missing swarm_id", false);
            };
            let Some(member_raw) = query
                .get("member")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return error_response(StatusCode::BAD_REQUEST, "missing member", false);
            };
            FileRootRef::SwarmWorktree {
                swarm_id: SwarmId::from(swarm_raw),
                member: member_raw.to_owned(),
            }
        }
        "session_workspace" => {
            let Some(session_raw) = query
                .get("session_id")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return error_response(StatusCode::BAD_REQUEST, "missing session_id", false);
            };
            FileRootRef::SessionWorkspace {
                session_id: SessionId::from(session_raw),
            }
        }
        _ => return error_response(StatusCode::BAD_REQUEST, "unknown root_kind", false),
    };

    let Some(rel_path) = query.get("path").map(String::as_str) else {
        return error_response(StatusCode::BAD_REQUEST, "missing path", false);
    };
    if validate_presentation_rel_path(rel_path).is_err() {
        return error_response(StatusCode::BAD_REQUEST, "invalid file path", false);
    }

    let rev = match query.get("rev").map(String::as_str) {
        Some(r) => {
            if !is_valid_git_oid(r) {
                return error_response(StatusCode::BAD_REQUEST, "invalid git rev", false);
            }
            Some(r.to_owned())
        }
        None => None,
    };

    let origin_peer = query
        .get("origin_peer")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PeerId::from);
    let node_label = match query.get("node_label").map(String::as_str) {
        Some(l) if !l.trim().is_empty() => {
            if l.len() > MAX_NODE_LABEL_LEN {
                return error_response(StatusCode::BAD_REQUEST, "invalid node_label", false);
            }
            Some(l.to_owned())
        }
        _ => None,
    };

    let snapshot_hint = rev.as_ref().map(|r| LiveFileSnapshotHint {
        git_rev: Some(r.clone()),
        ..Default::default()
    });
    let file_ref = FileRef {
        origin_peer,
        node_label,
        root,
        rel_path: rel_path.to_owned(),
        anchor: None,
        snapshot_hint,
    };
    if file_ref.validate().is_err() {
        return error_response(StatusCode::BAD_REQUEST, "invalid file reference", false);
    }

    let if_none_match = req
        .headers()
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut conn: Option<DaemonRpcConn> = None;
    let payload = match fetch_live_file_bytes(
        config,
        &mut conn,
        file_ref,
        if_none_match,
        rev.is_some(),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            warn!(rel_path, error = %err, "failed to fetch live file via daemon");
            return map_daemon_error(err, false);
        }
    };

    build_download_response(req.headers(), payload)
}

/// Handle `GET /api/preview-ticket?card_id=<id>&idx=<idx>&mode=static|interactive`.
pub(crate) fn handle_preview_ticket_route(
    req: &Request<Incoming>,
    config: &WebServerConfig,
    tickets: &PreviewTicketStore,
    preview_port: u16,
    apply_main_headers: impl FnOnce(&mut HeaderMap),
) -> Response<Full<Bytes>> {
    if let Err(err) = verify_request_token(req.headers(), req.uri(), &config.token) {
        debug!(error = %err, "rejected unauthenticated /api/preview-ticket request");
        let mut resp = error_response(StatusCode::UNAUTHORIZED, "unauthorized", false);
        resp.headers_mut().insert(
            http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer"),
        );
        return resp;
    }

    let query = match parse_query_map(req.uri()) {
        Ok(q) => q,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "malformed query string", false),
    };

    let Some(card_id) = query.get("card_id").map(String::as_str) else {
        return error_response(StatusCode::BAD_REQUEST, "missing card_id", false);
    };
    if validate_card_id_slug(card_id).is_err() {
        return error_response(StatusCode::BAD_REQUEST, "invalid card_id", false);
    }

    let item_idx = match query.get("idx").map(String::as_str) {
        Some(raw) => match parse_item_idx(raw) {
            Ok(i) => Some(i),
            Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid item index", false),
        },
        None => None,
    };

    let mode = match parse_preview_mode(query.get("mode").map(String::as_str)) {
        Ok(m) => m,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid preview mode", false),
    };

    let scope_id = query.get("scope").filter(|s| !s.is_empty()).cloned();
    let project = query.get("project").filter(|s| !s.is_empty()).cloned();
    let origin_peer = query.get("origin_peer").filter(|s| !s.is_empty()).cloned();

    let ticket = tickets.mint(
        card_id.to_owned(),
        item_idx,
        scope_id,
        project,
        origin_peer,
        mode,
    );
    let url = format!("http://preview.localhost:{preview_port}/preview/{ticket}");
    let body = serde_json::to_vec(&json!({
        "ticket": ticket,
        "url": url,
        "mode": mode.as_str(),
    }))
    .unwrap_or_default();

    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    apply_main_headers(headers);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Handle `GET /preview/<one_time_ticket>` on the isolated `preview.localhost` loopback listener.
///
/// Enforces strict `Host: preview.localhost:<preview_port>`, completely ignores `Cookie` and
/// `Authorization` headers, atomically consumes the single-use 256-bit ticket, and emits
/// strict Tier-B sandbox headers without `allow-same-origin`.
pub(crate) async fn handle_preview_listener_request(
    req: Request<Incoming>,
    config: &WebServerConfig,
    tickets: &PreviewTicketStore,
    main_port: u16,
    preview_port: u16,
) -> Response<Full<Bytes>> {
    if let Err(err) = validate_preview_host_header(req.headers(), preview_port) {
        warn!(error = %err, "rejected preview listener request due to Host allowlist");
        return match err {
            HostError::MissingHost | HostError::MalformedHost => {
                error_response(StatusCode::BAD_REQUEST, "invalid host header", true)
            }
            HostError::HostNotAllowed(_) => {
                error_response(StatusCode::FORBIDDEN, "forbidden host", true)
            }
        };
    }

    if req.method() != Method::GET {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", true);
    }

    // Intentionally ignore Cookie and Authorization headers on the isolated preview origin.
    let Some(ticket) = req.uri().path().strip_prefix("/preview/") else {
        return error_response(StatusCode::NOT_FOUND, "not found", true);
    };
    if ticket.is_empty() || ticket.contains('/') {
        return error_response(StatusCode::NOT_FOUND, "not found", true);
    }

    let Some(entry) = tickets.consume(ticket) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "preview ticket expired or invalid",
            true,
        );
    };

    let payload = match fetch_artifact_bytes(
        config,
        &entry.card_id,
        entry.item_idx,
        entry.scope_id.as_deref(),
        entry.project.as_deref(),
        entry.origin_peer.as_deref(),
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            warn!(card_id = %entry.card_id, error = %err, "failed to fetch preview artifact");
            return map_daemon_error(err, true);
        }
    };

    build_preview_response(payload, entry.mode, main_port, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_strict_base64_accepts_valid_and_rejects_malformed() {
        assert_eq!(decode_strict_base64("").unwrap(), b"");
        assert_eq!(decode_strict_base64("Zg==").unwrap(), b"f");
        assert_eq!(decode_strict_base64("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_strict_base64("Zm9v").unwrap(), b"foo");
        assert_eq!(
            decode_strict_base64("SGVsbG8sIHdvcmxkIQ==").unwrap(),
            b"Hello, world!"
        );

        // Bad lengths, whitespace, non-base64 chars, misplaced padding, non-zero pad bits
        for bad in [
            "a", "ab", "abc", "Zm 9v", "Zm9v\n", "Zm9!", "====", "Z===", "Zm=v", "Zg==Zm9v",
            "Zh==", // non-zero trailing pad bits (0x01)
            "Zm9=", // non-zero trailing pad bits (0x01)
        ] {
            assert!(
                decode_strict_base64(bad).is_err(),
                "expected base64 error for {bad:?}"
            );
        }
    }

    #[test]
    fn sanitize_content_disposition_filename_strips_injection_and_bidi() {
        assert_eq!(
            sanitize_content_disposition_filename("report.md"),
            "report.md"
        );
        assert_eq!(
            sanitize_content_disposition_filename("crates/epsilon-web/src/server.rs"),
            "server.rs"
        );
        assert_eq!(
            sanitize_content_disposition_filename("evil\"\r\nSet-Cookie: a=b.txt"),
            "evilSet-Cookieab.txt"
        );
        assert_eq!(
            sanitize_content_disposition_filename("\u{202E}fdp.exe"),
            "fdp.exe"
        );
        assert_eq!(sanitize_content_disposition_filename(""), "artifact.bin");
        assert_eq!(sanitize_content_disposition_filename("."), "artifact.bin");
        assert_eq!(sanitize_content_disposition_filename(".."), "artifact.bin");
        assert_eq!(
            sanitize_content_disposition_filename("../../.."),
            "artifact.bin"
        );
        assert_eq!(sanitize_content_disposition_filename("..."), "artifact.bin");
        let long = format!("{}.txt", "a".repeat(200));
        assert_eq!(sanitize_content_disposition_filename(&long).len(), 128);
    }

    #[test]
    fn card_id_and_item_idx_validation_fail_closed() {
        assert!(validate_card_id_slug("art_7f3a9c21").is_ok());
        assert!(validate_card_id_slug("card.1-2_3").is_ok());
        for bad in ["", "-lead", "a..b", "a/b", "a b", &"x".repeat(129)] {
            assert!(
                validate_card_id_slug(bad).is_err(),
                "expected err for {bad:?}"
            );
        }

        assert_eq!(parse_item_idx("1").unwrap(), 1);
        assert_eq!(parse_item_idx("32").unwrap(), 32);
        for bad in ["", "0", "01", "33", "-1", "abc"] {
            assert!(parse_item_idx(bad).is_err(), "expected err for {bad:?}");
        }
    }

    #[test]
    fn preview_ticket_store_enforces_single_use_ttl_and_capacity() {
        let store = PreviewTicketStore::new(Duration::from_secs(60), 2);
        let t1 = store.mint(
            "art_1".to_owned(),
            Some(1),
            None,
            None,
            None,
            PreviewMode::Static,
        );
        assert_eq!(t1.len(), 64);
        assert!(store.consume(&t1).is_some());
        // Replay fails closed.
        assert!(store.consume(&t1).is_none());

        // Bounded capacity (evicts oldest when exceeding max_entries=2).
        let a = store.mint(
            "art_a".to_owned(),
            None,
            None,
            None,
            None,
            PreviewMode::Static,
        );
        let b = store.mint(
            "art_b".to_owned(),
            None,
            None,
            None,
            None,
            PreviewMode::Interactive,
        );
        let c = store.mint(
            "art_c".to_owned(),
            None,
            None,
            None,
            None,
            PreviewMode::Static,
        );
        assert!(store.consume(&a).is_none());
        assert!(store.consume(&b).is_some());
        assert!(store.consume(&c).is_some());

        // Zero TTL expires immediately.
        let expired_store = PreviewTicketStore::new(Duration::ZERO, 4);
        let exp = expired_store.mint(
            "art_e".to_owned(),
            None,
            None,
            None,
            None,
            PreviewMode::Static,
        );
        assert!(expired_store.consume(&exp).is_none());
    }
}
