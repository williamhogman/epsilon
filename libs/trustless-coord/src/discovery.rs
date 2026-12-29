//! Bare-domain coordinator discovery resolver (`PR-08`, ADR 0027).
//!
//! Security & simplicity invariants:
//! - Discovers ONLY infrastructure hints (`coords`, live `/v1/info`, `pwa_url` display hint).
//!   NEVER carries or trusts cryptographic identities (`mesh_ca_public_key_hex`,
//!   `release_pubkey_hex`, `tunnel_x25519_pubkey_hex`, `slot_claim_token`, `peer_id`).
//! - Strict non-recursive waterfall:
//!   1. `GET https://<domain>/v1/info`
//!   2. ONLY on HTTP `404`: `GET https://<domain>/.well-known/epsilon.json`
//!   3. ONLY on HTTP `404`: ONE DNS TXT lookup on `_epsilon.<domain>` (`v=eps1 coord=https://...`)
//!   4. Probe live `GET <coord>/v1/info` on each discovered coordinator (`1..=2`), ZERO chaining.
//! - Uses hardened HTTP transport (`Policy::none()`, `SafeDnsResolver`, `https://`-only default,
//!   `<= 16 KiB` streaming body cap, `<= 5s` timeout).

use std::collections::BTreeSet;
#[cfg(feature = "client")]
use std::sync::Arc;
#[cfg(feature = "client")]
use std::time::Duration;

#[cfg(feature = "client")]
use futures::future::BoxFuture;
#[cfg(feature = "client")]
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
#[cfg(feature = "client")]
use url::{Host, Url};

use crate::brand::CoordBrandConfig;
use crate::config::CoordServerInfo;
use crate::error::{CoordError, CoordResult};
use crate::http_hardening::{DISCOVERY_MAX_BODY_BYTES, validate_http_target_url};
#[cfg(feature = "client")]
use crate::http_hardening::{
    DISCOVERY_TIMEOUT, SafeDnsResolver, build_hardened_http_client, read_bounded_response_body,
};
use crate::ui_static::validate_relay_origin;

/// Default well-known discovery document path.
pub const WELL_KNOWN_EPSILON_PATH: &str = CoordBrandConfig::EPSILON_DEFAULT.well_known_path;

/// Schema version for `/.well-known/epsilon.json`.
pub const WELL_KNOWN_EPSILON_VERSION: u32 = 1;

/// Maximum number of coordinator origins accepted from discovery (`[primary, failover]`).
pub const MAX_DISCOVERED_COORDS: usize = 2;

/// Maximum byte size accepted for a single TXT record string.
const MAX_TXT_RECORD_BYTES: usize = 4 * 1024;

/// Maximum total TXT records processed per lookup.
const MAX_TXT_RECORDS: usize = 16;

/// Strict schema for `GET /.well-known/epsilon.json`.
///
/// `#[serde(deny_unknown_fields)]` guarantees that ANY extra key (especially trust keys such as
/// `mesh_ca_public_key_hex`, `release_pubkey_hex`, `tunnel_x25519_pubkey_hex`, `slot_claim_token`,
/// `relay_slot_id`, `peer_id`, `bound_origin`, or `rp_id`) fails closed immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WellKnownEpsilonDoc {
    pub v: u32,
    pub coords: Vec<String>,
}

/// Discovery source that resolved the coordinator origin list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    DirectV1Info,
    WellKnownJson,
    DnsTxt,
}

/// Live coordinator probe result for one discovered coordinator origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCoord {
    pub origin: String,
    pub info: CoordServerInfo,
}

/// Result of [`discover_domain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub domain: String,
    pub source: DiscoverySource,
    pub coords: Vec<String>,
    pub coord_infos: Vec<DiscoveredCoord>,
    pub primary_info: CoordServerInfo,
    /// Human-inspected CLI display hint: `Some(coords[0])` iff primary `/v1/info` advertises
    /// `ui_hosted == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pwa_url: Option<String>,
}

/// Injectable async DNS TXT lookup seam so discovery tests run 100% deterministically offline.
#[cfg(feature = "client")]
pub trait TxtLookup: Send + Sync {
    fn lookup_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, CoordResult<Vec<String>>>;
}

/// Production DNS TXT resolver backed by `n0-dns-resolver` bounded by `<= 5s` timeout.
#[cfg(feature = "client")]
#[derive(Clone)]
pub struct N0DnsTxtLookup {
    resolver: Arc<n0_dns_resolver::DnsResolver>,
    timeout: Duration,
}

#[cfg(feature = "client")]
impl Default for N0DnsTxtLookup {
    fn default() -> Self {
        Self::new(DISCOVERY_TIMEOUT)
    }
}

#[cfg(feature = "client")]
impl N0DnsTxtLookup {
    pub fn new(timeout: Duration) -> Self {
        let clamped = timeout
            .min(DISCOVERY_TIMEOUT)
            .max(Duration::from_millis(100));
        Self {
            resolver: Arc::new(n0_dns_resolver::DnsResolver::system_with_fallback()),
            timeout: clamped,
        }
    }
}

#[cfg(feature = "client")]
impl TxtLookup for N0DnsTxtLookup {
    fn lookup_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, CoordResult<Vec<String>>> {
        let fqdn_owned = fqdn.to_owned();
        let resolver = Arc::clone(&self.resolver);
        let timeout = self.timeout;
        Box::pin(async move {
            let lookup_res = tokio::time::timeout(timeout, resolver.lookup_txt(fqdn_owned.clone()))
                .await
                .map_err(|_| {
                    CoordError::Transport(format!(
                        "DNS TXT lookup for '{fqdn_owned}' timed out after {}ms",
                        timeout.as_millis()
                    ))
                })?
                .map_err(|e| {
                    CoordError::Transport(format!("DNS TXT lookup for '{fqdn_owned}' failed: {e}"))
                })?;

            if lookup_res.len() > MAX_TXT_RECORDS {
                return Err(CoordError::PayloadTooLarge);
            }

            let mut out = Vec::with_capacity(lookup_res.len());
            for record in lookup_res {
                let mut combined = Vec::new();
                for part in record.iter() {
                    if combined.len().saturating_add(part.len()) > MAX_TXT_RECORD_BYTES {
                        return Err(CoordError::PayloadTooLarge);
                    }
                    combined.extend_from_slice(part);
                }
                let text = String::from_utf8(combined).map_err(|_| {
                    CoordError::InvalidInput(format!(
                        "DNS TXT record for '{fqdn_owned}' contains non-UTF-8 bytes"
                    ))
                })?;
                out.push(text);
            }
            Ok(out)
        })
    }
}

/// Configuration for [`discover_domain`].
///
/// [`DiscoveryConfig::default`] is strictly production-hardened: `https://`-only,
/// `allow_loopback = false`, timeout `<= 5s`, max body `<= 16 KiB`.
#[cfg(feature = "client")]
#[derive(Clone)]
pub struct DiscoveryConfig {
    pub allow_loopback: bool,
    pub allow_http_loopback: bool,
    pub timeout: Duration,
    pub max_body_bytes: usize,
    pub txt_lookup: Arc<dyn TxtLookup>,
    pub dns_resolver: Option<Arc<SafeDnsResolver>>,
    /// Optional explicit origin override (strictly loopback test mode) so tests can pass a bare
    /// domain like `example.test` while targeting a local loopback HTTP test server.
    pub loopback_domain_origin_override: Option<String>,
    /// Wire-level brand configuration (well-known path, DNS TXT label & version).
    pub brand: CoordBrandConfig,
}

#[cfg(feature = "client")]
impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            allow_loopback: false,
            allow_http_loopback: false,
            timeout: DISCOVERY_TIMEOUT,
            max_body_bytes: DISCOVERY_MAX_BODY_BYTES,
            txt_lookup: Arc::new(N0DnsTxtLookup::default()),
            dns_resolver: None,
            loopback_domain_origin_override: None,
            brand: CoordBrandConfig::EPSILON_DEFAULT,
        }
    }
}

#[cfg(feature = "client")]
impl DiscoveryConfig {
    /// Explicit test/dev constructor enabling loopback `http://127.0.0.1:<port>` or
    /// `http://[::1]:<port>` discovery with an injectable [`TxtLookup`] mock.
    pub fn for_loopback_tests(txt_lookup: Arc<dyn TxtLookup>) -> Self {
        Self {
            allow_loopback: true,
            allow_http_loopback: true,
            timeout: DISCOVERY_TIMEOUT,
            max_body_bytes: DISCOVERY_MAX_BODY_BYTES,
            txt_lookup,
            dns_resolver: None,
            loopback_domain_origin_override: None,
            brand: CoordBrandConfig::EPSILON_DEFAULT,
        }
    }

    /// Attach a loopback origin override (e.g. `http://127.0.0.1:<port>`) for testing bare-domain
    /// discovery against a local HTTP fixture without DNS or real TLS.
    pub fn with_loopback_domain_origin(mut self, origin: impl Into<String>) -> Self {
        self.loopback_domain_origin_override = Some(origin.into());
        self
    }

    /// Attach a custom [`SafeDnsResolver`] (e.g. with deterministic override for rebinding tests).
    pub fn with_dns_resolver(mut self, resolver: Arc<SafeDnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Configure a custom [`CoordBrandConfig`] for well-known path and DNS TXT discovery.
    pub fn with_brand(mut self, brand: CoordBrandConfig) -> Self {
        self.brand = brand;
        self
    }
}

/// Validate and canonicalize a bare DNS domain name (`coord.example.com`) fail-closed.
///
/// Strips at most one trailing dot, lowercases ASCII, enforces RFC 1123 label rules (`1..=63`
/// chars `[a-z0-9-]`, no leading/trailing `-`, total `<= 253` chars, at least 2 labels, TLD must
/// contain at least one ASCII letter so raw IPv4 literals like `127.0.0.1` are rejected), and
/// rejects schemes, ports, paths, queries, fragments, userinfo, whitespace, or control chars.
pub fn validate_bare_domain(raw: &str) -> CoordResult<String> {
    if raw.is_empty() {
        return Err(CoordError::InvalidInput(
            "domain must not be empty".to_owned(),
        ));
    }
    if raw.bytes().any(|b| {
        !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b'/' | b':' | b'?' | b'#' | b'@' | b'%' | b'*' | b'"' | b'\'' | b';' | b',' | b'\\'
            )
    }) {
        return Err(CoordError::InvalidInput(format!(
            "domain '{raw}' contains forbidden characters (expected bare DNS domain without scheme, port, or path)"
        )));
    }
    if raw.ends_with("..") {
        return Err(CoordError::InvalidInput(format!(
            "domain '{raw}' has multiple trailing dots"
        )));
    }
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() || stripped.len() > 253 {
        return Err(CoordError::InvalidInput(format!(
            "domain '{raw}' length out of range (1..=253)"
        )));
    }
    let lower = stripped.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(CoordError::InvalidInput(format!(
            "domain '{raw}' must be a multi-label DNS hostname"
        )));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(CoordError::InvalidInput(format!(
                "domain '{raw}' contains empty or oversized DNS label"
            )));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(CoordError::InvalidInput(format!(
                "domain '{raw}' label '{label}' cannot start or end with '-'"
            )));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(CoordError::InvalidInput(format!(
                "domain '{raw}' label '{label}' contains invalid DNS characters"
            )));
        }
    }
    let tld = labels[labels.len() - 1];
    if !tld.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(CoordError::InvalidInput(format!(
            "domain '{raw}' top-level label must contain at least one ASCII letter"
        )));
    }
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err(CoordError::InvalidInput(format!(
            "domain '{raw}' targets forbidden localhost domain"
        )));
    }
    Ok(lower)
}

/// Validate a coordinator origin advertised by discovery (`https://` strictly via
/// [`validate_relay_origin`], or explicit `http://127.0.0.1:<port>` / `http://[::1]:<port>`
/// strictly when `allow_http_loopback == true`).
pub fn validate_discovered_coord_origin(
    raw: &str,
    allow_http_loopback: bool,
) -> CoordResult<String> {
    if allow_http_loopback && raw.starts_with("http://") {
        if raw.ends_with('/') {
            return Err(CoordError::InvalidInput(format!(
                "coordinator origin '{raw}' must not have a trailing slash"
            )));
        }
        let parsed = validate_http_target_url(raw, true, true)?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(CoordError::InvalidInput(format!(
                "coordinator origin '{raw}' must not include query or fragment"
            )));
        }
        if parsed.path() != "" && parsed.path() != "/" {
            return Err(CoordError::InvalidInput(format!(
                "coordinator origin '{raw}' must not include a path"
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| CoordError::InvalidInput(format!("origin '{raw}' missing host")))?;
        return Ok(match parsed.port() {
            Some(port) => format!("http://{host}:{port}"),
            None => format!("http://{host}"),
        });
    }

    let canonical = validate_relay_origin(raw)?;
    if !canonical.starts_with("https://") {
        return Err(CoordError::InvalidInput(format!(
            "discovered coordinator origin '{raw}' must use https:// scheme"
        )));
    }
    validate_http_target_url(&canonical, false, allow_http_loopback)?;
    Ok(canonical)
}

fn dedup_and_validate_coords(
    raw_coords: &[String],
    allow_http_loopback: bool,
) -> CoordResult<Vec<String>> {
    if raw_coords.is_empty() {
        return Err(CoordError::InvalidInput(
            "discovery document must contain at least 1 coordinator origin".to_owned(),
        ));
    }
    if raw_coords.len() > MAX_DISCOVERED_COORDS {
        return Err(CoordError::InvalidInput(format!(
            "discovery document lists {} coordinators (maximum allowed is {MAX_DISCOVERED_COORDS})",
            raw_coords.len()
        )));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw_coords.len());
    for raw in raw_coords {
        let canonical = validate_discovered_coord_origin(raw, allow_http_loopback)?;
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    if out.is_empty() || out.len() > MAX_DISCOVERED_COORDS {
        return Err(CoordError::InvalidInput(format!(
            "discovered coordinator count must be 1..={MAX_DISCOVERED_COORDS}"
        )));
    }
    Ok(out)
}

/// Strictly parse `/.well-known/epsilon.json` bytes fail-closed.
pub fn parse_well_known_epsilon_json(
    bytes: &[u8],
    allow_http_loopback: bool,
) -> CoordResult<Vec<String>> {
    if bytes.len() > DISCOVERY_MAX_BODY_BYTES {
        return Err(CoordError::PayloadTooLarge);
    }
    let doc: WellKnownEpsilonDoc = serde_json::from_slice(bytes).map_err(|e| {
        CoordError::InvalidInput(format!("invalid /.well-known/epsilon.json document: {e}"))
    })?;
    if doc.v != WELL_KNOWN_EPSILON_VERSION {
        return Err(CoordError::InvalidInput(format!(
            "unsupported /.well-known/epsilon.json version {} (expected {WELL_KNOWN_EPSILON_VERSION})",
            doc.v
        )));
    }
    dedup_and_validate_coords(&doc.coords, allow_http_loopback)
}

/// Strictly parse DNS TXT record values (`"<brand.dns_txt_version> coord=https://..."`).
pub fn parse_txt_records_with_brand(
    records: &[String],
    brand: &CoordBrandConfig,
    allow_http_loopback: bool,
) -> CoordResult<Vec<String>> {
    if records.is_empty() {
        return Err(CoordError::NotFound);
    }
    if records.len() > MAX_TXT_RECORDS {
        return Err(CoordError::PayloadTooLarge);
    }

    let mut coords = Vec::new();
    for raw in records {
        if raw.len() > MAX_TXT_RECORD_BYTES {
            return Err(CoordError::PayloadTooLarge);
        }
        if raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(CoordError::InvalidInput(
                "DNS TXT record contains control characters".to_owned(),
            ));
        }
        let tokens: Vec<&str> = raw.split_ascii_whitespace().collect();
        if tokens.is_empty() {
            return Err(CoordError::InvalidInput(format!(
                "empty {} DNS TXT record",
                brand.dns_txt_label
            )));
        }
        if tokens[0] != brand.dns_txt_version {
            return Err(CoordError::InvalidInput(format!(
                "invalid {} DNS TXT record header '{}' (expected '{}')",
                brand.dns_txt_label, tokens[0], brand.dns_txt_version
            )));
        }
        if tokens.len() < 2 {
            return Err(CoordError::InvalidInput(format!(
                "{} DNS TXT record missing coord=<origin> entry",
                brand.dns_txt_label
            )));
        }
        for tok in &tokens[1..] {
            let Some(val) = tok.strip_prefix("coord=") else {
                return Err(CoordError::InvalidInput(format!(
                    "disallowed or unrecognized {} DNS TXT tag '{tok}' (only 'coord=<origin>' is permitted)",
                    brand.dns_txt_label
                )));
            };
            if val.is_empty() {
                return Err(CoordError::InvalidInput(format!(
                    "empty coord= value in {} DNS TXT record",
                    brand.dns_txt_label
                )));
            }
            coords.push(val.to_owned());
            if coords.len() > MAX_DISCOVERED_COORDS {
                return Err(CoordError::InvalidInput(format!(
                    "{} DNS TXT records specify more than {MAX_DISCOVERED_COORDS} coordinators",
                    brand.dns_txt_label
                )));
            }
        }
    }

    dedup_and_validate_coords(&coords, allow_http_loopback)
}

/// Strictly parse `_epsilon.<domain>` DNS TXT record values (`"v=eps1 coord=https://..."`).
///
/// Fails closed if:
/// - Any record contains unknown keys (e.g. `pk=`, `ca=`, `release_pubkey=`, etc.) or bad version,
/// - Zero coordinator origins or more than 2 coordinator origins are present,
/// - Any coordinator origin fails strict `https://` origin validation.
pub fn parse_epsilon_txt_records(
    records: &[String],
    allow_http_loopback: bool,
) -> CoordResult<Vec<String>> {
    parse_txt_records_with_brand(
        records,
        &CoordBrandConfig::EPSILON_DEFAULT,
        allow_http_loopback,
    )
}

#[cfg(feature = "client")]
async fn hardened_get(
    client: &reqwest::Client,
    url: &str,
    allow_http_loopback: bool,
    allow_loopback: bool,
    max_body_bytes: usize,
) -> CoordResult<(StatusCode, Vec<u8>)> {
    validate_http_target_url(url, allow_http_loopback, allow_loopback)?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| CoordError::Transport(format!("HTTP GET '{url}' failed: {e}")))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(CoordError::Transport(format!(
            "HTTP redirect ({status}) from '{url}' rejected (fail-closed)"
        )));
    }
    let bytes = read_bounded_response_body(resp, max_body_bytes).await?;
    Ok((status, bytes))
}

#[cfg(feature = "client")]
async fn probe_coord_v1_info(
    client: &reqwest::Client,
    origin: &str,
    allow_http_loopback: bool,
    allow_loopback: bool,
    max_body_bytes: usize,
) -> CoordResult<(StatusCode, Option<CoordServerInfo>)> {
    let url = format!("{origin}/v1/info");
    let (status, bytes) = hardened_get(
        client,
        &url,
        allow_http_loopback,
        allow_loopback,
        max_body_bytes,
    )
    .await?;
    if status == StatusCode::OK {
        let info: CoordServerInfo = serde_json::from_slice(&bytes).map_err(|e| {
            CoordError::Serialization(format!("invalid /v1/info JSON from '{origin}': {e}"))
        })?;
        return Ok((status, Some(info)));
    }
    Ok((status, None))
}

#[cfg(feature = "client")]
fn resolve_domain_and_origin(
    raw_domain: &str,
    cfg: &DiscoveryConfig,
) -> CoordResult<(String, String)> {
    // Explicit loopback host:port target (only when `allow_http_loopback == true` in test mode).
    if cfg.allow_http_loopback
        && cfg.loopback_domain_origin_override.is_none()
        && let Ok(parsed) = Url::parse(&format!("http://{raw_domain}"))
        && matches!(
            parsed.host(),
            Some(Host::Ipv4(v4)) if v4.is_loopback()
        )
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
    {
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let origin = match parsed.port() {
            Some(port) => format!("http://{host}:{port}"),
            None => format!("http://{host}"),
        };
        return Ok((raw_domain.to_owned(), origin));
    }

    let normalized = validate_bare_domain(raw_domain)?;
    if let Some(ref override_origin) = cfg.loopback_domain_origin_override {
        if !cfg.allow_http_loopback {
            return Err(CoordError::InvalidInput(
                "loopback_domain_origin_override requires allow_http_loopback".to_owned(),
            ));
        }
        let origin = validate_discovered_coord_origin(override_origin, true)?;
        return Ok((normalized, origin));
    }
    let origin = format!("https://{normalized}");
    Ok((normalized, origin))
}

/// Run the strict non-recursive bare-domain coordinator discovery waterfall (`PR-08`, ADR 0027):
///
/// 1. `GET https://<domain>/v1/info` -> on HTTP `200`, return `DirectV1Info`.
/// 2. ONLY on HTTP `404`: try `GET https://<domain>/.well-known/epsilon.json`.
///    - On HTTP `200`: parse strict `{ "v": 1, "coords": [...] }`.
///    - ONLY on HTTP `404`: perform ONE DNS TXT lookup on `_epsilon.<domain>`.
///    - Any other status (5xx, 3xx, 401/403, timeout, TLS, malformed): fail closed immediately.
/// 3. Probe live `GET <coord>/v1/info` on each discovered coordinator (`1..=2`) with ZERO
///    recursive delegation chaining. Requires at least the primary coordinator (`coords[0]`) to
///    return HTTP `200` with a valid [`CoordServerInfo`].
#[cfg(feature = "client")]
pub async fn discover_domain(domain: &str, cfg: &DiscoveryConfig) -> CoordResult<DiscoveryResult> {
    cfg.brand.validate()?;
    let timeout = cfg.timeout.min(DISCOVERY_TIMEOUT);
    let max_body = cfg.max_body_bytes.min(DISCOVERY_MAX_BODY_BYTES);
    if timeout.is_zero() || max_body == 0 {
        return Err(CoordError::InvalidInput(
            "discovery timeout and max_body_bytes must be > 0".to_owned(),
        ));
    }

    let (normalized_domain, domain_origin) = resolve_domain_and_origin(domain, cfg)?;
    let client = build_hardened_http_client(timeout, cfg.allow_loopback, cfg.dns_resolver.clone())?;

    // Step 1: Direct probe `GET <domain_origin>/v1/info`.
    let (step1_status, step1_info) = probe_coord_v1_info(
        &client,
        &domain_origin,
        cfg.allow_http_loopback,
        cfg.allow_loopback,
        max_body,
    )
    .await?;

    if let Some(info) = step1_info {
        let pwa_url = if info.ui_hosted {
            Some(domain_origin.clone())
        } else {
            None
        };
        return Ok(DiscoveryResult {
            domain: normalized_domain,
            source: DiscoverySource::DirectV1Info,
            coords: vec![domain_origin.clone()],
            coord_infos: vec![DiscoveredCoord {
                origin: domain_origin,
                info: info.clone(),
            }],
            primary_info: info,
            pwa_url,
        });
    }

    // ONLY HTTP 404 is permitted to fall through to Step 2.
    if step1_status != StatusCode::NOT_FOUND {
        return Err(CoordError::HttpStatus {
            status: step1_status.as_u16(),
            message: format!(
                "direct /v1/info probe for '{normalized_domain}' returned HTTP {step1_status} (fallback only allowed on 404)"
            ),
        });
    }

    // Step 2a: `GET <domain_origin><brand.well_known_path>`.
    let wk_url = format!("{domain_origin}{}", cfg.brand.well_known_path);
    let (wk_status, wk_bytes) = hardened_get(
        &client,
        &wk_url,
        cfg.allow_http_loopback,
        cfg.allow_loopback,
        max_body,
    )
    .await?;

    let (source, coords) = if wk_status == StatusCode::OK {
        let coords = parse_well_known_epsilon_json(&wk_bytes, cfg.allow_http_loopback)?;
        (DiscoverySource::WellKnownJson, coords)
    } else if wk_status == StatusCode::NOT_FOUND {
        // Step 2b: Perform ONE DNS TXT lookup on `<brand.dns_txt_label>.<domain>`.
        let txt_fqdn = format!("{}.{normalized_domain}", cfg.brand.dns_txt_label);
        let records = cfg.txt_lookup.lookup_txt(&txt_fqdn).await?;
        let coords = parse_txt_records_with_brand(&records, &cfg.brand, cfg.allow_http_loopback)?;
        (DiscoverySource::DnsTxt, coords)
    } else {
        return Err(CoordError::HttpStatus {
            status: wk_status.as_u16(),
            message: format!(
                "{} probe for '{normalized_domain}' returned HTTP {wk_status} (DNS TXT fallback only allowed on 404)",
                cfg.brand.well_known_path
            ),
        });
    };

    // Step 3: Live probe `GET <coord>/v1/info` on each discovered coordinator (<= 2), ZERO chaining.
    let mut coord_infos = Vec::with_capacity(coords.len());
    for (idx, coord_origin) in coords.iter().enumerate() {
        match probe_coord_v1_info(
            &client,
            coord_origin,
            cfg.allow_http_loopback,
            cfg.allow_loopback,
            max_body,
        )
        .await
        {
            Ok((StatusCode::OK, Some(info))) => {
                coord_infos.push(DiscoveredCoord {
                    origin: coord_origin.clone(),
                    info,
                });
            }
            Ok((status, _)) => {
                if idx == 0 {
                    return Err(CoordError::HttpStatus {
                        status: status.as_u16(),
                        message: format!(
                            "primary coordinator '{coord_origin}' /v1/info returned HTTP {status} (no recursive fallback permitted)"
                        ),
                    });
                }
            }
            Err(err) => {
                if idx == 0 {
                    return Err(err);
                }
            }
        }
    }

    let primary_info = coord_infos.first().map(|c| c.info.clone()).ok_or_else(|| {
        CoordError::Transport(format!(
            "primary coordinator '{}' failed /v1/info probe",
            coords[0]
        ))
    })?;
    let pwa_url = if primary_info.ui_hosted {
        Some(coords[0].clone())
    } else {
        None
    };

    Ok(DiscoveryResult {
        domain: normalized_domain,
        source,
        coords,
        coord_infos,
        primary_info,
        pwa_url,
    })
}
