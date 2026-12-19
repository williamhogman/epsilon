//! Fail-closed local HTTP + WebSocket RPC bridge for the `epsilon` WebUI (`[D55]`).
//!
//! Security invariants:
//! - Binds strictly `127.0.0.1:<port>` by default (non-loopback fails closed).
//! - Per-launch 256-bit cryptographically random capability token verified in
//!   constant time (`subtle::ConstantTimeEq`) and redacted in `Debug`.
//! - Strict `Origin` validation on WebSocket upgrades (`http://127.0.0.1:<port>`
//!   or `http://localhost:<port>` only; CSWSH protection).
//! - Bounded frame sizes (`MAX_FRAME_BYTES = 16 MiB`, `PR-08`) in both directions.
//! - Clean teardown of daemon Unix domain socket streams on WebSocket disconnect.

pub mod artifacts_http;
pub mod auth;
pub mod bridge;
pub mod config;
pub mod server;

pub use artifacts_http::{
    PreviewMode, decode_strict_base64, parse_item_idx, parse_preview_mode,
    sanitize_content_disposition_filename, validate_card_id_slug,
};
pub use auth::{
    AuthError, CapabilityToken, HostError, OriginError, validate_host_header,
    validate_preview_host_header, validate_ws_origin, verify_request_token,
};
pub use bridge::{BoundedLineReader, BridgeError, bridge_ws_to_daemon, bridge_ws_to_daemon_io};
pub use config::{
    BoxedDaemonStream, DaemonStreamConnector, MAX_FRAME_BYTES, WASM_MAGIC, WasmAssetSource,
    WebServerConfig, WebServerError, resolve_default_wasm_source,
};
pub use server::{WebServer, WebServerHandle};
