//! Configuration and WASM asset resolution for `epsilon-web` (`[D55]`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use crate::auth::CapabilityToken;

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
    #[error("failed to bind TCP listener on {addr}: {source}")]
    BindFailed {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

/// Configuration for the fail-closed local HTTP + WebSocket RPC bridge (`[D55]`).
#[derive(Debug, Clone)]
pub struct WebServerConfig {
    /// Listening address; strictly `127.0.0.1:<port>` by default.
    pub bind_addr: SocketAddr,
    /// Explicit opt-in required to bind any non-loopback IP (default: `false`).
    pub allow_non_loopback_unsafe: bool,
    /// Path to `epsilon-daemon`'s Unix domain socket (`~/.epsilon/daemon.sock`).
    pub daemon_socket_path: PathBuf,
    /// Per-launch 256-bit capability token (redacted in `Debug`).
    pub token: CapabilityToken,
    /// Source for `/epsilon_web_ui.wasm`.
    pub wasm_source: WasmAssetSource,
    /// Maximum allowed WebSocket / daemon JSON-RPC frame size (`PR-08`).
    pub max_frame_bytes: usize,
}

impl WebServerConfig {
    /// Construct a secure loopback-only configuration bound to `127.0.0.1:<port>`
    /// with a freshly generated 256-bit capability token.
    pub fn loopback(port: u16, daemon_socket_path: impl Into<PathBuf>) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            allow_non_loopback_unsafe: false,
            daemon_socket_path: daemon_socket_path.into(),
            token: CapabilityToken::generate(),
            wasm_source: resolve_default_wasm_source(),
            max_frame_bytes: MAX_FRAME_BYTES,
        }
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
        Ok(())
    }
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
