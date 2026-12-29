//! Fail-closed HTTP transport hardening adapter for `CoordClient` and bare-domain discovery
//! (`PR-08`, ADR 0027).
//!
//! Delegates SSRF IP classification, DNS-rebinding TOCTOU prevention, URL validation, hardened
//! `reqwest::Client` / WebSocket TCP+TLS helpers, and bounded streaming body reads to the
//! standalone [`ssrf_http`] crate while mapping [`ssrf_http::SsrfError`] into [`CoordError`].

#[cfg(feature = "client")]
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use crate::error::{CoordError, CoordResult};

pub use ssrf_http::{
    DnsLookupFn, SafeDnsResolver, is_explicit_loopback_literal_url, is_forbidden_ssrf_ip,
};

/// Maximum response body bytes permitted for discovery (`/.well-known/epsilon.json`) and `/v1/info`.
pub const DISCOVERY_MAX_BODY_BYTES: usize = 16 * 1024;

/// Maximum request timeout permitted for discovery and `/v1/info`.
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-request timeout for `CoordClient` HTTP operations.
pub const COORD_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum response body bytes permitted for authenticated JSON `CoordClient` responses (2 MiB).
pub const COORD_JSON_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

fn map_ssrf_err(err: ssrf_http::SsrfError) -> CoordError {
    match err {
        ssrf_http::SsrfError::InvalidUrl(msg) | ssrf_http::SsrfError::SsrfBlocked(msg) => {
            CoordError::InvalidInput(msg)
        }
        ssrf_http::SsrfError::BodyTooLarge { .. } => CoordError::PayloadTooLarge,
        ssrf_http::SsrfError::DnsFailed(msg)
        | ssrf_http::SsrfError::Timeout(msg)
        | ssrf_http::SsrfError::Transport(msg) => CoordError::Transport(msg),
    }
}

/// Validate an outbound HTTP(S) target URL fail-closed BEFORE sending any request or headers.
pub fn validate_http_target_url(
    raw_url: &str,
    allow_http_loopback_literal: bool,
    allow_loopback: bool,
) -> CoordResult<Url> {
    ssrf_http::validate_http_target_url(raw_url, allow_http_loopback_literal, allow_loopback)
        .map_err(map_ssrf_err)
}

/// Validate an outbound WebSocket target URL (`wss://` or explicitly authorized loopback `ws://`)
/// fail-closed BEFORE DNS lookup or TCP connect.
pub fn validate_ws_target_url(
    raw_url: &str,
    allow_loopback_ws: bool,
    allow_loopback: bool,
) -> CoordResult<(Url, String, u16)> {
    ssrf_http::validate_ws_target_url(raw_url, allow_loopback_ws, allow_loopback)
        .map_err(map_ssrf_err)
}

/// Resolve and connect a TCP stream for a WebSocket URL while preventing DNS-rebinding TOCTOU.
pub async fn connect_hardened_ws_tcp(
    raw_url: &str,
    allow_loopback_ws: bool,
    allow_loopback: bool,
    timeout: Duration,
    dns_override: Option<&DnsLookupFn>,
) -> CoordResult<tokio::net::TcpStream> {
    ssrf_http::connect_hardened_ws_tcp(
        raw_url,
        allow_loopback_ws,
        allow_loopback,
        timeout,
        dns_override,
    )
    .await
    .map_err(map_ssrf_err)
}

/// Build a production `rustls::ClientConfig` backed by `webpki-roots` and the `ring` crypto
/// provider for outbound `wss://` WebSocket connections.
#[cfg(feature = "client")]
pub fn build_ws_rustls_config() -> CoordResult<Arc<rustls::ClientConfig>> {
    ssrf_http::build_ws_rustls_config().map_err(map_ssrf_err)
}

/// Build a hardened `reqwest::Client` with zero redirects, [`SafeDnsResolver`], `.no_proxy()`,
/// and an explicit request timeout.
#[cfg(feature = "client")]
pub fn build_hardened_http_client(
    timeout: Duration,
    allow_loopback: bool,
    dns_resolver: Option<Arc<SafeDnsResolver>>,
) -> CoordResult<reqwest::Client> {
    ssrf_http::build_hardened_http_client(timeout, allow_loopback, dns_resolver)
        .map_err(map_ssrf_err)
}

/// Read an HTTP response body strictly bounded to `max_bytes` via streaming `chunk().await`.
#[cfg(feature = "client")]
pub async fn read_bounded_response_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> CoordResult<Vec<u8>> {
    ssrf_http::read_bounded_response_body(resp, max_bytes)
        .await
        .map_err(map_ssrf_err)
}
