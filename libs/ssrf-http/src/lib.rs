//! Fail-closed SSRF-hardened HTTP and WebSocket transport helpers.
//!
//! Enforces:
//! - Zero HTTP redirect following (`reqwest::redirect::Policy::none()`) so authentication headers
//!   can never leak cross-host and 3xx responses fail closed.
//! - SSRF protection on BOTH literal IP URLs AND DNS resolution (`SafeDnsResolver`) to prevent
//!   DNS-rebinding TOCTOU against RFC 1918, CGNAT, link-local / cloud metadata (`169.254.169.254`),
//!   IPv6 ULA / link-local / IPv4-mapped / NAT64, and non-permitted loopback targets.
//! - Strict `https://` / `wss://`-only policy outside explicit loopback IP literals (`127.0.0.1` /
//!   `[::1]`) in authorized test/dev modes.
//! - Strict streaming response body size caps and bounded request/connect timeouts.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use thiserror::Error;
use url::{Host, Url};

/// Maximum effective timeout applied to WebSocket DNS lookup and TCP connect.
pub const MAX_WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Result alias for hardened HTTP / WebSocket transport operations.
pub type SsrfResult<T> = Result<T, SsrfError>;

/// Fail-closed error taxonomy for SSRF-hardened HTTP and WebSocket operations.
#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("SSRF blocked: {0}")]
    SsrfBlocked(String),

    #[error("DNS lookup failed: {0}")]
    DnsFailed(String),

    #[error("response body exceeds maximum allowed size ({max_bytes} bytes)")]
    BodyTooLarge { max_bytes: usize },

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("transport error: {0}")]
    Transport(String),
}

/// Returns `true` if `ip` belongs to a non-public / SSRF-forbidden range.
///
/// Loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, `64:ff9b::127.0.0.0/104`) is blocked
/// whenever `allow_loopback` is `false`.
pub fn is_forbidden_ssrf_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ssrf_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_forbidden_ssrf_ipv6(v6, allow_loopback),
    }
}

fn is_forbidden_ssrf_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
    if a == 100 && (b & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return !allow_loopback;
    }
    // 169.254.0.0/16 (RFC 3927 link-local + cloud metadata 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if a == 172 && (b & 0b1111_0000) == 16 {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1 documentation)
    if a == 192 && b == 0 && c == 2 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b & 0b1111_1110) == 18 {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2 documentation)
    if a == 198 && b == 51 && c == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3 documentation)
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
    if a >= 224 {
        return true;
    }
    false
}

fn is_forbidden_ssrf_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    // Unwrap IPv4-mapped `::ffff:0:0/96` and apply strict IPv4 SSRF rules.
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ssrf_ipv4(mapped, allow_loopback);
    }

    let seg = ip.segments();

    // Unwrap NAT64 well-known prefix `64:ff9b::/96` (RFC 6052) and apply IPv4 SSRF rules.
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_forbidden_ssrf_ipv4(v4, allow_loopback);
    }

    // `::` (unspecified)
    if ip.is_unspecified() {
        return true;
    }
    // `::1` (loopback)
    if ip.is_loopback() {
        return !allow_loopback;
    }
    // Deprecated IPv4-compatible `::/96` (everything other than `::` and `::1`).
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return true;
    }
    // `fc00::/7` (RFC 4193 Unique Local Address)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // `fe80::/10` (link-local unicast)
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // `ff00::/8` (multicast)
    if (seg[0] & 0xff00) == 0xff00 {
        return true;
    }
    // `2001:db8::/32` (RFC 3849 documentation)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    // `100::/64` (RFC 6666 discard-only)
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return true;
    }
    false
}

/// Optional deterministic DNS lookup override used in tests to exercise DNS-rebinding TOCTOU
/// protection without external network access.
pub type DnsLookupFn = Arc<dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync>;

/// Custom `reqwest::dns::Resolve` implementation that validates EVERY resolved IP address against
/// [`is_forbidden_ssrf_ip`] at connect time, rejecting the entire resolution if ANY returned IP is
/// forbidden or if zero IPs resolve (prevents DNS-rebinding TOCTOU).
#[derive(Clone)]
pub struct SafeDnsResolver {
    allow_loopback: bool,
    override_lookup: Option<DnsLookupFn>,
}

impl fmt::Debug for SafeDnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeDnsResolver")
            .field("allow_loopback", &self.allow_loopback)
            .field("has_override", &self.override_lookup.is_some())
            .finish()
    }
}

impl SafeDnsResolver {
    pub fn new(allow_loopback: bool) -> Self {
        Self {
            allow_loopback,
            override_lookup: None,
        }
    }

    /// Construct a `SafeDnsResolver` backed by a deterministic lookup closure (for offline tests).
    pub fn with_override(allow_loopback: bool, lookup: DnsLookupFn) -> Self {
        Self {
            allow_loopback,
            override_lookup: Some(lookup),
        }
    }

    pub fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }

    /// Return the configured deterministic DNS lookup override, if any.
    pub fn override_lookup(&self) -> Option<DnsLookupFn> {
        self.override_lookup.clone()
    }
}

fn validate_resolved_ips(
    host: &str,
    ips: Vec<IpAddr>,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, io::Error> {
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("DNS resolution for '{host}' returned zero IP addresses (fail-closed)"),
        ));
    }
    let mut addrs = Vec::with_capacity(ips.len());
    for ip in ips {
        if is_forbidden_ssrf_ip(ip, allow_loopback) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("DNS resolution for '{host}' yielded forbidden SSRF IP '{ip}' (blocked)"),
            ));
        }
        addrs.push(SocketAddr::new(ip, 0));
    }
    Ok(addrs)
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let allow_loopback = self.allow_loopback;
        let override_lookup = self.override_lookup.clone();

        Box::pin(async move {
            let ips: Vec<IpAddr> = if let Some(lookup) = override_lookup {
                lookup(&host)?
            } else {
                let resolved = tokio::net::lookup_host((host.as_str(), 0)).await?;
                resolved.map(|sa| sa.ip()).collect()
            };

            let valid = validate_resolved_ips(&host, ips, allow_loopback)?;
            let iter: Addrs = Box::new(valid.into_iter());
            Ok(iter)
        })
    }
}

/// Returns `true` iff `raw_url` parses as a URL whose host is an explicit loopback IP literal
/// (`127.0.0.1` / `127.x.y.z` or `[::1]`) without userinfo.
pub fn is_explicit_loopback_literal_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    matches!(
        parsed.host(),
        Some(Host::Ipv4(v4)) if v4.is_loopback()
    ) || matches!(
        parsed.host(),
        Some(Host::Ipv6(v6)) if v6.is_loopback()
    )
}

fn is_localhost_domain(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost" || d.ends_with(".localhost")
}

/// Validate an outbound HTTP(S) target URL fail-closed BEFORE sending any request or headers.
///
/// - Rejects userinfo (`user:pass@`), missing hosts, and schemes other than `https` (plus `http`
///   ONLY when `allow_http_loopback_literal == true` AND the host is an explicit loopback IP
///   literal `127.x.y.z` or `[::1]`).
/// - Rejects literal IP hosts failing [`is_forbidden_ssrf_ip`] and rejects `localhost` /
///   `*.localhost` domains whenever `allow_loopback == false`.
pub fn validate_http_target_url(
    raw_url: &str,
    allow_http_loopback_literal: bool,
    allow_loopback: bool,
) -> SsrfResult<Url> {
    let parsed = Url::parse(raw_url)
        .map_err(|e| SsrfError::InvalidUrl(format!("invalid URL '{raw_url}': {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SsrfError::InvalidUrl(format!(
            "URL '{raw_url}' must not include userinfo"
        )));
    }
    let host = parsed
        .host()
        .ok_or_else(|| SsrfError::InvalidUrl(format!("URL '{raw_url}' is missing a host")))?;

    let is_loopback_literal = match host {
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => v6.is_loopback(),
        Host::Domain(_) => false,
    };

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !(allow_http_loopback_literal && allow_loopback && is_loopback_literal) {
                return Err(SsrfError::InvalidUrl(format!(
                    "URL '{raw_url}' uses insecure http:// scheme (https:// is required for non-loopback targets)"
                )));
            }
        }
        other => {
            return Err(SsrfError::InvalidUrl(format!(
                "URL '{raw_url}' uses disallowed scheme '{other}'"
            )));
        }
    }

    match host {
        Host::Ipv4(v4) => {
            if is_forbidden_ssrf_ip(IpAddr::V4(v4), allow_loopback) {
                return Err(SsrfError::SsrfBlocked(format!(
                    "URL '{raw_url}' targets forbidden SSRF IPv4 address '{v4}'"
                )));
            }
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ssrf_ip(IpAddr::V6(v6), allow_loopback) {
                return Err(SsrfError::SsrfBlocked(format!(
                    "URL '{raw_url}' targets forbidden SSRF IPv6 address '{v6}'"
                )));
            }
        }
        Host::Domain(domain) => {
            if !allow_loopback && is_localhost_domain(domain) {
                return Err(SsrfError::SsrfBlocked(format!(
                    "URL '{raw_url}' targets forbidden localhost domain '{domain}'"
                )));
            }
        }
    }

    Ok(parsed)
}

/// Validate an outbound WebSocket target URL (`wss://` or explicitly authorized loopback `ws://`)
/// fail-closed BEFORE DNS lookup or TCP connect.
///
/// - Rejects empty/whitespace/control chars, userinfo, missing hosts, and port `0`.
/// - Permits `wss://` always (subject to SSRF IP/domain checks).
/// - Permits `ws://` ONLY when `allow_loopback_ws && allow_loopback` AND the host is an explicit
///   loopback IP literal (`127.x.y.z` or `[::1]`).
/// - Rejects literal SSRF IPs via [`is_forbidden_ssrf_ip`] and `localhost` / `*.localhost` when
///   `allow_loopback == false`.
pub fn validate_ws_target_url(
    raw_url: &str,
    allow_loopback_ws: bool,
    allow_loopback: bool,
) -> SsrfResult<(Url, String, u16)> {
    if raw_url.is_empty()
        || raw_url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SsrfError::InvalidUrl(format!(
            "WebSocket URL '{raw_url}' is empty or contains whitespace/control characters"
        )));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|e| SsrfError::InvalidUrl(format!("invalid WebSocket URL '{raw_url}': {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SsrfError::InvalidUrl(format!(
            "WebSocket URL '{raw_url}' must not include userinfo"
        )));
    }
    if parsed.port() == Some(0) {
        return Err(SsrfError::InvalidUrl(format!(
            "WebSocket URL '{raw_url}' has invalid port 0"
        )));
    }
    let host = parsed.host().ok_or_else(|| {
        SsrfError::InvalidUrl(format!("WebSocket URL '{raw_url}' is missing a host"))
    })?;

    let is_loopback_literal = match host {
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => v6.is_loopback(),
        Host::Domain(_) => false,
    };

    let default_port = match parsed.scheme() {
        "wss" => 443u16,
        "ws" => {
            if !(allow_loopback_ws && allow_loopback && is_loopback_literal) {
                return Err(SsrfError::InvalidUrl(format!(
                    "WebSocket URL '{raw_url}' uses insecure ws:// scheme (wss:// is required for non-loopback targets)"
                )));
            }
            80u16
        }
        other => {
            return Err(SsrfError::InvalidUrl(format!(
                "WebSocket URL '{raw_url}' uses disallowed scheme '{other}'"
            )));
        }
    };

    let lookup_host = match host {
        Host::Ipv4(v4) => {
            if is_forbidden_ssrf_ip(IpAddr::V4(v4), allow_loopback) {
                return Err(SsrfError::SsrfBlocked(format!(
                    "WebSocket URL '{raw_url}' targets forbidden SSRF IPv4 address '{v4}'"
                )));
            }
            v4.to_string()
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ssrf_ip(IpAddr::V6(v6), allow_loopback) {
                return Err(SsrfError::SsrfBlocked(format!(
                    "WebSocket URL '{raw_url}' targets forbidden SSRF IPv6 address '{v6}'"
                )));
            }
            v6.to_string()
        }
        Host::Domain(domain) => {
            if !allow_loopback && is_localhost_domain(domain) {
                return Err(SsrfError::SsrfBlocked(format!(
                    "WebSocket URL '{raw_url}' targets forbidden localhost domain '{domain}'"
                )));
            }
            domain.to_owned()
        }
    };

    let port = parsed.port().unwrap_or(default_port);
    Ok((parsed, lookup_host, port))
}

/// Resolve and connect a TCP stream for a WebSocket URL while preventing DNS-rebinding TOCTOU:
///
/// 1. Validates URL scheme, userinfo, port, and literal IP via [`validate_ws_target_url`].
/// 2. Resolves `(host, port)` ONCE under `timeout`.
/// 3. Validates EVERY resolved IP via [`is_forbidden_ssrf_ip`] — fails closed on 0 IPs or if ANY
///    resolved IP is forbidden.
/// 4. Connects directly to the validated `SocketAddr` under the same bounded `timeout`.
///
/// Callers then pass the already-connected `TcpStream` to
/// `tokio_tungstenite::client_async_tls_with_config(req, tcp_stream, ws_config, connector)`,
/// keeping the original hostname in `req` for TLS SNI, certificate hostname verification, and
/// HTTP `Host` header.
pub async fn connect_hardened_ws_tcp(
    raw_url: &str,
    allow_loopback_ws: bool,
    allow_loopback: bool,
    timeout: Duration,
    dns_override: Option<&DnsLookupFn>,
) -> SsrfResult<tokio::net::TcpStream> {
    let (parsed, lookup_host, port) =
        validate_ws_target_url(raw_url, allow_loopback_ws, allow_loopback)?;

    let effective_timeout = timeout
        .min(MAX_WS_CONNECT_TIMEOUT)
        .max(Duration::from_millis(50));

    let ips: Vec<IpAddr> = if let Some(lookup) = dns_override {
        lookup(&lookup_host).map_err(|e| {
            SsrfError::DnsFailed(format!("DNS lookup for '{lookup_host}' failed: {e}"))
        })?
    } else {
        match parsed.host() {
            Some(Host::Ipv4(v4)) => vec![IpAddr::V4(v4)],
            Some(Host::Ipv6(v6)) => vec![IpAddr::V6(v6)],
            _ => tokio::time::timeout(
                effective_timeout,
                tokio::net::lookup_host((lookup_host.as_str(), port)),
            )
            .await
            .map_err(|_| {
                SsrfError::Timeout(format!(
                    "DNS lookup for '{lookup_host}:{port}' timed out after {}ms",
                    effective_timeout.as_millis()
                ))
            })?
            .map_err(|e| {
                SsrfError::DnsFailed(format!("DNS lookup for '{lookup_host}:{port}' failed: {e}"))
            })?
            .map(|sa| sa.ip())
            .collect(),
        }
    };

    let validated_addrs: Vec<SocketAddr> = validate_resolved_ips(&lookup_host, ips, allow_loopback)
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => SsrfError::SsrfBlocked(e.to_string()),
            _ => SsrfError::DnsFailed(e.to_string()),
        })?
        .into_iter()
        .map(|sa| SocketAddr::new(sa.ip(), port))
        .collect();

    let mut last_err: Option<(bool, String)> = None;
    for addr in validated_addrs {
        match tokio::time::timeout(effective_timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some((false, err.to_string())),
            Err(_) => {
                last_err = Some((
                    true,
                    format!(
                        "TCP connect to '{addr}' timed out after {}ms",
                        effective_timeout.as_millis()
                    ),
                ));
            }
        }
    }

    match last_err {
        Some((true, msg)) => Err(SsrfError::Timeout(format!(
            "WebSocket TCP connect for '{raw_url}' failed: {msg}"
        ))),
        Some((false, msg)) => Err(SsrfError::Transport(format!(
            "WebSocket TCP connect for '{raw_url}' failed: {msg}"
        ))),
        None => Err(SsrfError::Transport(format!(
            "WebSocket TCP connect for '{raw_url}' failed: no validated addresses"
        ))),
    }
}

/// Build a production `rustls::ClientConfig` backed by `webpki-roots` and the `ring` crypto
/// provider for outbound `wss://` WebSocket connections.
#[allow(deprecated)]
pub fn build_ws_rustls_config() -> SsrfResult<Arc<rustls::ClientConfig>> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SsrfError::Transport(format!("rustls protocol config: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Build a hardened `reqwest::Client` with:
/// - `reqwest::redirect::Policy::none()` (NEVER follow redirects),
/// - `SafeDnsResolver` (blocks SSRF IPs on every DNS lookup),
/// - `.no_proxy()` (prevents ambient proxy env vars from bypassing `SafeDnsResolver`),
/// - explicit request timeout.
pub fn build_hardened_http_client(
    timeout: Duration,
    allow_loopback: bool,
    dns_resolver: Option<Arc<SafeDnsResolver>>,
) -> SsrfResult<reqwest::Client> {
    let resolver = dns_resolver.unwrap_or_else(|| Arc::new(SafeDnsResolver::new(allow_loopback)));
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .no_proxy()
        .dns_resolver(resolver)
        .build()
        .map_err(|e| SsrfError::Transport(format!("failed to build hardened HTTP client: {e}")))
}

/// Read an HTTP response body strictly bounded to `max_bytes` via streaming `chunk().await` (plus
/// upfront `Content-Length` check) so chunked transfer encoding cannot bypass memory caps.
pub async fn read_bounded_response_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> SsrfResult<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(SsrfError::BodyTooLarge { max_bytes });
    }

    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(max_bytes))
            .unwrap_or(0)
            .min(64 * 1024),
    );

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SsrfError::Transport(format!("failed reading HTTP response body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SsrfError::BodyTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_ip_classifier_blocks_all_required_v4_and_v6_ranges() {
        let always_blocked: &[&str] = &[
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "169.254.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "192.168.1.100",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::ffff",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b::192.168.1.1",
        ];
        for raw in always_blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_forbidden_ssrf_ip(ip, false),
                "{raw} must be blocked when allow_loopback=false"
            );
            assert!(
                is_forbidden_ssrf_ip(ip, true),
                "{raw} must be blocked even when allow_loopback=true"
            );
        }

        // Loopback addresses are blocked unless allow_loopback=true.
        for raw in &[
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::127.0.0.1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_forbidden_ssrf_ip(ip, false),
                "loopback {raw} must be blocked when allow_loopback=false"
            );
            assert!(
                !is_forbidden_ssrf_ip(ip, true),
                "loopback {raw} must be allowed when allow_loopback=true"
            );
        }

        // Public routable IPs are allowed.
        for raw in &[
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "64:ff9b::1.1.1.1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !is_forbidden_ssrf_ip(ip, false),
                "public IP {raw} must be allowed"
            );
        }
    }

    #[test]
    fn url_validation_enforces_https_and_ssrf_rules() {
        assert!(validate_http_target_url("https://coord.example.com/v1/info", true, false).is_ok());
        assert!(validate_http_target_url("http://127.0.0.1:7777/v1/info", true, true).is_ok());
        assert!(validate_http_target_url("http://[::1]:7777/v1/info", true, true).is_ok());

        // Non-loopback http:// rejected even when allow_http_loopback_literal=true.
        for bad in &[
            "http://example.com/v1/info",
            "http://localhost:7777/v1/info",
            "http://10.0.0.1/v1/info",
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:7777/v1/info", // tested below with allow_loopback=false
            "https://169.254.169.254/v1/info",
            "https://[::ffff:169.254.169.254]/v1/info",
            "https://[fc00::1]/v1/info",
            "https://user:pass@coord.example.com/v1/info",
            "ftp://coord.example.com/v1/info",
        ] {
            assert!(
                validate_http_target_url(bad, false, false).is_err(),
                "must reject {bad} with default strict policy"
            );
        }
        assert!(matches!(
            validate_http_target_url("http://example.com/v1/info", true, true),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_http_target_url("http://localhost:7777/v1/info", true, true),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_http_target_url("http://10.0.0.1/v1/info", true, true),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_http_target_url("https://localhost/v1/info", false, false),
            Err(SsrfError::SsrfBlocked(_))
        ));
        assert!(matches!(
            validate_http_target_url("https://169.254.169.254/v1/info", false, false),
            Err(SsrfError::SsrfBlocked(_))
        ));
    }

    #[tokio::test]
    async fn ws_connect_blocks_dns_rebinding_and_empty_dns() {
        let rebind: DnsLookupFn =
            Arc::new(|_host| Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]));
        let err = connect_hardened_ws_tcp(
            "wss://rebind.example.com/ws",
            false,
            false,
            Duration::from_secs(1),
            Some(&rebind),
        )
        .await
        .expect_err("DNS rebinding to metadata IP must fail closed");
        assert!(matches!(err, SsrfError::SsrfBlocked(_)));

        let empty: DnsLookupFn = Arc::new(|_host| Ok(Vec::new()));
        let err = connect_hardened_ws_tcp(
            "wss://empty.example.com/ws",
            false,
            false,
            Duration::from_secs(1),
            Some(&empty),
        )
        .await
        .expect_err("empty DNS response must fail closed");
        assert!(matches!(err, SsrfError::DnsFailed(_)));
    }
}
