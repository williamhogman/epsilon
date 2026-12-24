//! Configuration and WASM asset resolution for `epsilon-web` (`[D55]`).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use crate::auth::CapabilityToken;

/// Boxed bidirectional daemon NDJSON byte stream returned by [`DaemonStreamConnector`] (ADR 0024).
///
/// `_guard` (when present) is kept alive for the full lifetime of the bridged WebSocket
/// session so transport-owned handles (e.g. an iroh tunnel handle or SSH child process)
/// are cleanly torn down on disconnect.
pub struct BoxedDaemonStream {
    pub reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    pub writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    pub _guard: Option<Box<dyn Send + Sync>>,
}

/// Zero-extra-dependency transport connector seam decoupling `epsilon-web` from local
/// Unix sockets so `epsilon --node <label> web` and `epsilon --ssh <host> web` can inject
/// arbitrary full-duplex NDJSON daemon streams (ADR 0024).
pub trait DaemonStreamConnector: Send + Sync + 'static {
    fn open_stream(
        &self,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedDaemonStream>> + Send + '_>>;
}

/// Maximum JSON-RPC / WebSocket frame size in bytes (16 MiB, `PR-08` parity with `epsilon-daemon`).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// WASM binary magic header (`\0asm`) verified before serving `/epsilon_web_ui.wasm`.
pub const WASM_MAGIC: [u8; 4] = *b"\0asm";

/// Source from which `epsilon-web` serves `/epsilon_web_ui.wasm`.
#[derive(Debug, Clone, Default)]
pub enum WasmAssetSource {
    /// Serve pre-loaded WASM bytes from memory (e.g. tests or bundled binary).
    Embedded(Vec<u8>),
    /// Read WASM bytes from a local filesystem path on demand.
    FilePath(PathBuf),
    /// No WASM asset configured; server returns fail-closed HTTP `503 Service Unavailable`.
    #[default]
    Unavailable,
}

/// Fail-closed server configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum WebServerError {
    #[error("refusing to bind non-loopback address {0} without explicit unsafe opt-in")]
    NonLoopbackBindForbidden(SocketAddr),
    #[error("max_frame_bytes must be greater than zero")]
    InvalidMaxFrameBytes,
    #[error(
        "invalid relay origin '{0}' (expected strict https:// or wss:// origin without path, whitespace, or semicolons)"
    )]
    InvalidRelayOrigin(String),
    #[error("failed to bind TCP listener on {addr}: {source}")]
    BindFailed {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

/// Configuration for the fail-closed local HTTP + WebSocket RPC bridge (`[D55]`, ADR 0024).
#[derive(Clone)]
pub struct WebServerConfig {
    /// Listening address; strictly `127.0.0.1:<port>` by default.
    pub bind_addr: SocketAddr,
    /// Explicit opt-in required to bind any non-loopback IP (default: `false`).
    pub allow_non_loopback_unsafe: bool,
    /// Path to `epsilon-daemon`'s Unix domain socket (`~/.epsilon/daemon.sock`).
    pub daemon_socket_path: PathBuf,
    /// Optional transport-agnostic stream connector (iroh QUIC `/epsilon/rpc/1`, SSH stdio,
    /// or test duplex stream). When `None`, falls back to `daemon_socket_path`.
    pub stream_connector: Option<Arc<dyn DaemonStreamConnector>>,
    /// Optional initial target mesh node selector (e.g. from `epsilon --node <label> web`).
    pub initial_target_node: Option<String>,
    /// Per-launch 256-bit capability token (redacted in `Debug`).
    pub token: CapabilityToken,
    /// Source for `/epsilon_web_ui.wasm`.
    pub wasm_source: WasmAssetSource,
    /// Maximum allowed WebSocket / daemon JSON-RPC frame size (`PR-08`).
    pub max_frame_bytes: usize,
    /// Additional explicitly allowed `https://` or `wss://` relay origins emitted in CSP
    /// `connect-src` (enables local `epsilon web` in Blind-Relay-Only mode).
    pub allow_relays: Vec<String>,
    /// Opt-in flag emitting `wss:` in CSP `connect-src` for Blind-Relay-Only hosts.
    pub allow_any_wss: bool,
}

impl fmt::Debug for WebServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("allow_non_loopback_unsafe", &self.allow_non_loopback_unsafe)
            .field("daemon_socket_path", &self.daemon_socket_path)
            .field(
                "stream_connector",
                &self.stream_connector.as_ref().map(|_| "<connector>"),
            )
            .field("initial_target_node", &self.initial_target_node)
            .field("token", &self.token)
            .field("wasm_source", &self.wasm_source)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("allow_relays", &self.allow_relays)
            .field("allow_any_wss", &self.allow_any_wss)
            .finish()
    }
}

impl WebServerConfig {
    /// Construct a secure loopback-only configuration bound to `127.0.0.1:<port>`
    /// with a freshly generated 256-bit capability token.
    pub fn loopback(port: u16, daemon_socket_path: impl Into<PathBuf>) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            allow_non_loopback_unsafe: false,
            daemon_socket_path: daemon_socket_path.into(),
            stream_connector: None,
            initial_target_node: None,
            token: CapabilityToken::generate(),
            wasm_source: resolve_default_wasm_source(),
            max_frame_bytes: MAX_FRAME_BYTES,
            allow_relays: Vec::new(),
            allow_any_wss: false,
        }
    }

    /// Add explicitly allowed `https://` or `wss://` relay origins to CSP `connect-src`.
    pub fn with_allow_relays(mut self, relays: Vec<String>) -> Self {
        self.allow_relays = relays;
        self
    }

    /// Allow arbitrary `wss:` destinations in CSP `connect-src` for Blind-Relay-Only usage.
    pub fn with_allow_any_wss(mut self, allow: bool) -> Self {
        self.allow_any_wss = allow;
        self
    }

    /// Supply a custom transport-agnostic [`DaemonStreamConnector`] (e.g. iroh QUIC tunnel
    /// or SSH stdio bridge) used instead of connecting directly to `daemon_socket_path`.
    pub fn with_stream_connector(mut self, connector: Arc<dyn DaemonStreamConnector>) -> Self {
        self.stream_connector = Some(connector);
        self
    }

    /// Record the initial target mesh node selector (e.g. from `epsilon --node <label> web`).
    pub fn with_initial_target_node(mut self, node: impl Into<String>) -> Self {
        self.initial_target_node = Some(node.into());
        self
    }

    /// Override the bind address (still validated fail-closed on `WebServer::bind`).
    pub fn with_bind_addr(mut self, bind_addr: SocketAddr) -> Self {
        self.bind_addr = bind_addr;
        self
    }

    /// Supply embedded WASM bytes directly.
    pub fn with_wasm_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.wasm_source = WasmAssetSource::Embedded(bytes);
        self
    }

    /// Supply a filesystem path to `epsilon_web_ui.wasm`.
    pub fn with_wasm_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.wasm_source = WasmAssetSource::FilePath(path.into());
        self
    }

    /// Explicitly mark the WASM asset unavailable (useful for fail-closed 503 tests).
    pub fn without_wasm(mut self) -> Self {
        self.wasm_source = WasmAssetSource::Unavailable;
        self
    }

    /// Override the capability token (useful for deterministic tests).
    pub fn with_token(mut self, token: CapabilityToken) -> Self {
        self.token = token;
        self
    }

    /// Override the maximum frame size bound (`PR-08`).
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes;
        self
    }

    /// Validate all fail-closed configuration invariants before opening any socket.
    pub fn validate(&self) -> Result<(), WebServerError> {
        if !self.bind_addr.ip().is_loopback() && !self.allow_non_loopback_unsafe {
            return Err(WebServerError::NonLoopbackBindForbidden(self.bind_addr));
        }
        if self.max_frame_bytes == 0 {
            return Err(WebServerError::InvalidMaxFrameBytes);
        }
        for raw in &self.allow_relays {
            validate_relay_origin(raw)?;
        }
        Ok(())
    }
}

fn is_valid_relay_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn contains_forbidden_csp_chars(s: &str) -> bool {
    s.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b',' | b'"' | b'\'' | b'\\' | b'?' | b'#' | b'%' | b'*'
            )
    })
}

/// Validate a `--allow-relay <ORIGIN>` value fail-closed (strict `https://` or `wss://` origin
/// with valid IPv4/IPv6/RFC-1123 ASCII domain host, zero whitespace, `%`, `*`, semicolons,
/// commas, quotes, control chars, userinfo, path, query, or fragment).
pub fn validate_relay_origin(raw: &str) -> Result<String, WebServerError> {
    if raw.is_empty() || raw.ends_with('/') || contains_forbidden_csp_chars(raw) {
        return Err(WebServerError::InvalidRelayOrigin(raw.to_owned()));
    }
    let parsed =
        url::Url::parse(raw).map_err(|_| WebServerError::InvalidRelayOrigin(raw.to_owned()))?;
    let scheme = parsed.scheme();
    if (scheme != "https" && scheme != "wss")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
    {
        return Err(WebServerError::InvalidRelayOrigin(raw.to_owned()));
    }
    match parsed.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => {}
        Some(url::Host::Domain(domain)) if is_valid_relay_domain(domain) => {}
        _ => return Err(WebServerError::InvalidRelayOrigin(raw.to_owned())),
    }
    let Some(host) = parsed.host_str() else {
        return Err(WebServerError::InvalidRelayOrigin(raw.to_owned()));
    };
    let canonical = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    if contains_forbidden_csp_chars(&canonical) {
        return Err(WebServerError::InvalidRelayOrigin(raw.to_owned()));
    }
    Ok(canonical)
}

/// Attempt to locate a pre-built `epsilon_web_ui.wasm` next to the running binary.
pub fn resolve_default_wasm_source() -> WasmAssetSource {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("epsilon_web_ui.wasm");
        if sibling.is_file() {
            return WasmAssetSource::FilePath(sibling);
        }
    }
    WasmAssetSource::Unavailable
}
