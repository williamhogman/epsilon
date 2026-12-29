//! Fail-closed startup allowlist static UI pre-loader and HTTP responder for
//! `epsilon-coord --serve-ui <DIR>`.
//!
//! Security invariants:
//! - Strictly `#![forbid(unsafe_code)]`, zero runtime filesystem reads.
//! - Canonicalizes `<DIR>` and every allowlisted file at startup, asserting
//!   `canonical_file.starts_with(&canonical_root)`, `metadata.is_file()`, and bounded asset size
//!   (`<= MAX_STATIC_ASSET_BYTES`).
//! - Verifies `epsilon_web_ui.wasm` begins with the 4-byte WASM magic header `\0asm`.
//! - Computes strong SHA-256 `ETag` headers at startup and supports `If-None-Match` -> `304`
//!   and `HEAD`/`GET` while preserving every security header.
//! - Emits strict CSP + COOP/CORP/Permissions-Policy headers and NEVER emits
//!   `upgrade-insecure-requests`.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http::header::HeaderValue;
#[cfg(feature = "server")]
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HeaderName,
    IF_NONE_MATCH, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
#[cfg(feature = "server")]
use http::{HeaderMap, Method, Response, StatusCode};
#[cfg(feature = "server")]
use http_body_util::Full;
use mesh_crypto::sha256_hex;
use url::Url;

use crate::brand::CoordBrandConfig;
use crate::error::{CoordError, CoordResult};

/// Default loopback WebSocket base port permitted in hosted UI `connect-src` (`P`, `P+1`, `P+2`).
pub const DEFAULT_UI_LOOPBACK_PORT: u16 = 29471;

/// Maximum permitted byte size per preloaded static UI asset (32 MiB).
pub const MAX_STATIC_ASSET_BYTES: usize = 32 * 1024 * 1024;

/// Required 4-byte WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = *b"\0asm";

/// Canonical client blind-relay WebSocket path advertised via `GET /v1/info`.
pub const RELAY_CLIENT_WS_PATH: &str = "/v1/relay/client/ws";

#[cfg(feature = "server")]
const COOP_HEADER: HeaderName = HeaderName::from_static("cross-origin-opener-policy");
#[cfg(feature = "server")]
const CORP_HEADER: HeaderName = HeaderName::from_static("cross-origin-resource-policy");
#[cfg(feature = "server")]
const PERMISSIONS_POLICY_HEADER: HeaderName = HeaderName::from_static("permissions-policy");
#[cfg(feature = "server")]
const SERVICE_WORKER_ALLOWED_HEADER: HeaderName = HeaderName::from_static("service-worker-allowed");

/// Strict browser Permissions-Policy applied to all static UI responses.
pub const PERMISSIONS_POLICY_UI: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), display-capture=()";

/// Opaque sandbox CSP override for `/favicon.svg`.
pub const FAVICON_SVG_CSP: &str = "default-src 'none'; sandbox";

/// Static UI hosting configuration for `epsilon-coord --serve-ui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiServeConfig {
    /// Directory containing the static PWA bundle. `None` disables static UI hosting completely
    /// (zero bytes loaded, zero UI routes registered).
    pub dir: Option<PathBuf>,
    /// Loopback WebSocket base port permitted in `connect-src` (`P`, `P+1`, `P+2`).
    /// `0` omits loopback WebSocket origins from `connect-src`.
    pub loopback_port: u16,
    /// Additional explicitly allowed `https://` or `wss://` relay origins emitted in `connect-src`.
    pub allow_relays: Vec<String>,
    /// Opt-in flag emitting `wss:` in `connect-src` for universal launchers / Blind-Relay-Only hosts.
    pub allow_any_wss: bool,
}

impl Default for UiServeConfig {
    fn default() -> Self {
        Self {
            dir: None,
            loopback_port: DEFAULT_UI_LOOPBACK_PORT,
            allow_relays: Vec::new(),
            allow_any_wss: false,
        }
    }
}

impl UiServeConfig {
    /// Validate static UI hosting options fail-closed.
    pub fn validate(&self) -> CoordResult<()> {
        for raw in &self.allow_relays {
            validate_relay_origin(raw)?;
        }
        let _ = self.build_csp()?;
        Ok(())
    }

    /// Build the strict `Content-Security-Policy` header value for hosted UI assets.
    ///
    /// Hard invariant: NEVER emits `upgrade-insecure-requests`.
    pub fn build_csp(&self) -> CoordResult<String> {
        let mut connect_sources = Vec::with_capacity(4 + self.allow_relays.len());
        connect_sources.push("'self'".to_owned());

        if self.loopback_port > 0 {
            for offset in 0u16..=2 {
                if let Some(port) = self.loopback_port.checked_add(offset) {
                    connect_sources.push(format!("ws://127.0.0.1:{port}"));
                }
            }
        }

        for raw in &self.allow_relays {
            let origin = validate_relay_origin(raw)?;
            if !connect_sources.contains(&origin) {
                connect_sources.push(origin);
            }
        }

        if self.allow_any_wss {
            connect_sources.push("wss:".to_owned());
        }

        let connect_src = connect_sources.join(" ");
        let csp = format!(
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; worker-src 'self'; manifest-src 'self'; connect-src {connect_src}; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        );
        debug_assert!(
            !csp.to_ascii_lowercase()
                .contains("upgrade-insecure-requests"),
            "hosted UI CSP must never emit upgrade-insecure-requests"
        );
        Ok(csp)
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

/// Validate a `--ui-allow-relay <ORIGIN>` value fail-closed.
///
/// Accepts strictly `https://` or `wss://` origins with a valid IPv4, IPv6, or RFC-1123 ASCII
/// domain host, optional port, zero userinfo/path/query/fragment, and zero whitespace, `%`, `*`,
/// semicolons, commas, quotes, or control characters.
pub fn validate_relay_origin(raw: &str) -> CoordResult<String> {
    if raw.is_empty() {
        return Err(CoordError::InvalidInput(
            "relay origin must not be empty".to_owned(),
        ));
    }
    if contains_forbidden_csp_chars(raw) {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' contains forbidden whitespace, control, percent, wildcard, or delimiter characters"
        )));
    }
    let parsed = Url::parse(raw)
        .map_err(|e| CoordError::InvalidInput(format!("invalid relay origin '{raw}': {e}")))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "wss" {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' must use https:// or wss:// scheme"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' must not include userinfo"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' must not include query or fragment"
        )));
    }
    if parsed.path() != "" && parsed.path() != "/" {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' must be an origin without a path"
        )));
    }
    if raw.ends_with('/') {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' must not have a trailing slash"
        )));
    }
    match parsed.host() {
        Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => {}
        Some(url::Host::Domain(domain)) if is_valid_relay_domain(domain) => {}
        _ => {
            return Err(CoordError::InvalidInput(format!(
                "relay origin '{raw}' has an invalid or disallowed host"
            )));
        }
    }
    let Some(host) = parsed.host_str() else {
        return Err(CoordError::InvalidInput(format!(
            "relay origin '{raw}' missing host"
        )));
    };
    let canonical = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    if contains_forbidden_csp_chars(&canonical) {
        return Err(CoordError::InvalidInput(format!(
            "canonical relay origin '{canonical}' contains forbidden CSP characters"
        )));
    }
    Ok(canonical)
}

/// Preloaded immutable static UI asset held strictly in memory after startup verification.
#[derive(Debug, Clone)]
pub struct PreloadedAsset {
    pub bytes: Arc<Bytes>,
    pub etag: String,
    pub content_type: &'static str,
    pub cache_control: &'static str,
    pub csp_override: Option<&'static str>,
    pub service_worker_allowed: Option<&'static str>,
}

struct AllowlistedAssetSpec {
    route_path: &'static str,
    rel_path: &'static str,
    content_type: &'static str,
    cache_control: &'static str,
    csp_override: Option<&'static str>,
    service_worker_allowed: Option<&'static str>,
    required: bool,
    require_wasm_magic: bool,
}

const ALLOWLISTED_ASSETS: &[AllowlistedAssetSpec] = &[
    // Required core assets
    AllowlistedAssetSpec {
        route_path: "/index.html",
        rel_path: "index.html",
        content_type: "text/html; charset=utf-8",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: None,
        required: true,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/app.js",
        rel_path: "app.js",
        content_type: "application/javascript; charset=utf-8",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: None,
        required: true,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/style.css",
        rel_path: "style.css",
        content_type: "text/css; charset=utf-8",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: None,
        required: true,
        require_wasm_magic: false,
    },
    // Optional PWA / icon / manifest assets (the required WASM asset is added dynamically from
    // `CoordBrandConfig::wasm_asset_filename`).
    AllowlistedAssetSpec {
        route_path: "/favicon.ico",
        rel_path: "favicon.ico",
        content_type: "image/x-icon",
        cache_control: "public, max-age=86400",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/favicon.svg",
        rel_path: "favicon.svg",
        content_type: "image/svg+xml",
        cache_control: "public, max-age=86400",
        csp_override: Some(FAVICON_SVG_CSP),
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/manifest.webmanifest",
        rel_path: "manifest.webmanifest",
        content_type: "application/manifest+json; charset=utf-8",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/sw.js",
        rel_path: "sw.js",
        content_type: "application/javascript; charset=utf-8",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: Some("/"),
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/icons/icon-192.png",
        rel_path: "icons/icon-192.png",
        content_type: "image/png",
        cache_control: "public, max-age=86400",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/icons/icon-512.png",
        rel_path: "icons/icon-512.png",
        content_type: "image/png",
        cache_control: "public, max-age=86400",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/icons/apple-touch-icon.png",
        rel_path: "icons/apple-touch-icon.png",
        content_type: "image/png",
        cache_control: "public, max-age=86400",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/release-manifest.json",
        rel_path: "release-manifest.json",
        content_type: "application/json; charset=utf-8",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
    AllowlistedAssetSpec {
        route_path: "/release-manifest.json.sig",
        rel_path: "release-manifest.json.sig",
        content_type: "application/octet-stream",
        cache_control: "no-cache",
        csp_override: None,
        service_worker_allowed: None,
        required: false,
        require_wasm_magic: false,
    },
];

/// In-memory pre-verified static UI bundle served by `--serve-ui`.
#[derive(Debug, Clone)]
pub struct UiStaticBundle {
    assets: BTreeMap<String, PreloadedAsset>,
    main_csp: HeaderValue,
}

fn load_single_asset(
    canonical_root: &Path,
    spec: &AllowlistedAssetSpec,
) -> CoordResult<Option<PreloadedAsset>> {
    let rel_path = spec.rel_path;
    let candidate = canonical_root.join(rel_path);
    match fs::symlink_metadata(&candidate) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if spec.required {
                return Err(CoordError::InvalidInput(format!(
                    "missing required --serve-ui asset '{rel_path}'"
                )));
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(CoordError::InvalidInput(format!(
                "cannot inspect --serve-ui asset '{rel_path}': {err}"
            )));
        }
        Ok(_) => {}
    }

    // Canonicalize target and verify containment within canonical_root (blocks symlink escapes).
    let canonical_file = fs::canonicalize(&candidate).map_err(|e| {
        CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' cannot be canonicalized: {e}"
        ))
    })?;
    if !canonical_file.starts_with(canonical_root) {
        return Err(CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' escapes root directory via symlink"
        )));
    }

    let meta = fs::metadata(&canonical_file).map_err(|e| {
        CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' cannot be stat'd: {e}"
        ))
    })?;
    if !meta.is_file() {
        return Err(CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' is not a regular file"
        )));
    }
    if meta.len() > MAX_STATIC_ASSET_BYTES as u64 {
        return Err(CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' exceeds max size {} bytes ({} bytes)",
            MAX_STATIC_ASSET_BYTES,
            meta.len()
        )));
    }

    let raw_bytes = fs::read(&canonical_file).map_err(|e| {
        CoordError::InvalidInput(format!("failed to read --serve-ui asset '{rel_path}': {e}"))
    })?;
    if raw_bytes.len() > MAX_STATIC_ASSET_BYTES {
        return Err(CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' exceeds max size {} bytes",
            MAX_STATIC_ASSET_BYTES
        )));
    }
    if spec.require_wasm_magic && (raw_bytes.len() < 4 || raw_bytes[..4] != WASM_MAGIC) {
        return Err(CoordError::InvalidInput(format!(
            "--serve-ui asset '{rel_path}' has invalid WebAssembly magic header (expected \\0asm)"
        )));
    }

    let etag = format!("\"sha256-{}\"", sha256_hex(&raw_bytes));
    Ok(Some(PreloadedAsset {
        bytes: Arc::new(Bytes::from(raw_bytes)),
        etag,
        content_type: spec.content_type,
        cache_control: spec.cache_control,
        csp_override: spec.csp_override,
        service_worker_allowed: spec.service_worker_allowed,
    }))
}

impl UiStaticBundle {
    /// Load and strictly validate all allowlisted UI assets from `dir` at startup using
    /// [`CoordBrandConfig::EPSILON_DEFAULT`].
    pub fn load_from_dir(dir: &Path, cfg: &UiServeConfig) -> CoordResult<Self> {
        Self::load_from_dir_with_brand(dir, cfg, &CoordBrandConfig::EPSILON_DEFAULT)
    }

    /// Load and strictly validate all allowlisted UI assets from `dir` at startup using an
    /// explicit [`CoordBrandConfig`] (parameterizing the required WASM asset filename).
    pub fn load_from_dir_with_brand(
        dir: &Path,
        cfg: &UiServeConfig,
        brand: &CoordBrandConfig,
    ) -> CoordResult<Self> {
        brand.validate()?;
        let csp_str = cfg.build_csp()?;
        let main_csp = HeaderValue::from_str(&csp_str).map_err(|e| {
            CoordError::InvalidInput(format!("failed to encode hosted UI CSP header: {e}"))
        })?;

        let canonical_root = fs::canonicalize(dir).map_err(|e| {
            CoordError::InvalidInput(format!(
                "--serve-ui directory '{}' cannot be resolved: {e}",
                dir.display()
            ))
        })?;
        let root_meta = fs::metadata(&canonical_root).map_err(|e| {
            CoordError::InvalidInput(format!(
                "--serve-ui directory '{}' cannot be stat'd: {e}",
                canonical_root.display()
            ))
        })?;
        if !root_meta.is_dir() {
            return Err(CoordError::InvalidInput(format!(
                "--serve-ui path '{}' is not a directory",
                canonical_root.display()
            )));
        }

        let mut assets = BTreeMap::new();
        for spec in ALLOWLISTED_ASSETS {
            if let Some(asset) = load_single_asset(&canonical_root, spec)? {
                assets.insert(spec.route_path.to_owned(), asset);
            }
        }
        let wasm_spec = AllowlistedAssetSpec {
            route_path: "",
            rel_path: brand.wasm_asset_filename,
            content_type: "application/wasm",
            cache_control: "no-cache",
            csp_override: None,
            service_worker_allowed: None,
            required: true,
            require_wasm_magic: true,
        };
        if let Some(wasm_asset) = load_single_asset(&canonical_root, &wasm_spec)? {
            assets.insert(format!("/{}", brand.wasm_asset_filename), wasm_asset);
        }

        Ok(Self { assets, main_csp })
    }

    /// Borrow a preloaded asset by its exact route path (e.g. `"/index.html"`).
    pub fn get(&self, route_path: &str) -> Option<&PreloadedAsset> {
        self.assets.get(route_path)
    }

    /// Return the precomputed main `Content-Security-Policy` header string.
    pub fn main_csp_str(&self) -> &str {
        self.main_csp.to_str().unwrap_or("")
    }

    /// Serve an allowlisted static UI `GET` or `HEAD` request entirely from memory.
    ///
    /// Returns `None` for any path outside the strict allowlist or non-`GET`/`HEAD` methods.
    #[cfg(feature = "server")]
    pub fn serve_request(
        &self,
        method: &Method,
        path: &str,
        req_headers: &HeaderMap,
    ) -> Option<Response<Full<Bytes>>> {
        if *method != Method::GET && *method != Method::HEAD {
            return None;
        }
        let lookup_path = if path == "/" { "/index.html" } else { path };
        let asset = self.assets.get(lookup_path)?;

        let not_modified = if_none_match_matches(req_headers, &asset.etag);
        let mut resp = if not_modified {
            let mut r = Response::new(Full::new(Bytes::new()));
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            r
        } else if *method == Method::HEAD {
            let mut r = Response::new(Full::new(Bytes::new()));
            *r.status_mut() = StatusCode::OK;
            r.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
            if let Ok(len_val) = HeaderValue::from_str(&asset.bytes.len().to_string()) {
                r.headers_mut().insert(CONTENT_LENGTH, len_val);
            }
            r
        } else {
            let mut r = Response::new(Full::new(Bytes::clone(&asset.bytes)));
            *r.status_mut() = StatusCode::OK;
            r.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
            r
        };

        let headers = resp.headers_mut();
        apply_ui_security_headers(headers, &self.main_csp, asset.csp_override);
        headers.insert(CACHE_CONTROL, HeaderValue::from_static(asset.cache_control));
        if let Ok(etag_val) = HeaderValue::from_str(&asset.etag) {
            headers.insert(ETAG, etag_val);
        }
        if let Some(sw_scope) = asset.service_worker_allowed {
            headers.insert(
                SERVICE_WORKER_ALLOWED_HEADER,
                HeaderValue::from_static(sw_scope),
            );
        }
        Some(resp)
    }
}

#[cfg(feature = "server")]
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

#[cfg(feature = "server")]
fn apply_ui_security_headers(
    headers: &mut HeaderMap,
    main_csp: &HeaderValue,
    csp_override: Option<&'static str>,
) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(COOP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(
        PERMISSIONS_POLICY_HEADER,
        HeaderValue::from_static(PERMISSIONS_POLICY_UI),
    );
    let csp_val = match csp_override {
        Some(override_str) => HeaderValue::from_static(override_str),
        None => main_csp.clone(),
    };
    headers.insert(CONTENT_SECURITY_POLICY, csp_val);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_relay_origin_accepts_strict_origins_and_rejects_injections() {
        assert_eq!(
            validate_relay_origin("https://relay.example.com").unwrap(),
            "https://relay.example.com"
        );
        assert_eq!(
            validate_relay_origin("wss://relay.example.com:8443").unwrap(),
            "wss://relay.example.com:8443"
        );
        assert_eq!(
            validate_relay_origin("https://[2001:db8::1]:9443").unwrap(),
            "https://[2001:db8::1]:9443"
        );

        for bad in [
            "",
            "http://insecure.example.com",
            "ws://127.0.0.1:29471",
            "https://relay.example.com/",
            "https://relay.example.com/v1/relay",
            "https://relay.example.com; script-src 'unsafe-inline'",
            "https://relay.example.com\nX-Evil: 1",
            "https://user:pass@relay.example.com",
            "https://relay.example.com?a=1",
            "https://relay.example.com#frag",
            " https://relay.example.com",
        ] {
            assert!(
                validate_relay_origin(bad).is_err(),
                "origin '{bad}' MUST be rejected"
            );
        }
    }

    #[test]
    fn build_csp_never_emits_upgrade_insecure_requests() {
        let cfg = UiServeConfig {
            dir: None,
            loopback_port: DEFAULT_UI_LOOPBACK_PORT,
            allow_relays: vec!["wss://relay.example.com".to_owned()],
            allow_any_wss: true,
        };
        let csp = cfg.build_csp().expect("valid csp");
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("worker-src 'self'"));
        assert!(csp.contains("manifest-src 'self'"));
        assert!(csp.contains("ws://127.0.0.1:29471 ws://127.0.0.1:29472 ws://127.0.0.1:29473"));
        assert!(csp.contains("wss://relay.example.com"));
        assert!(csp.contains(" wss:;"));
        assert!(
            !csp.to_ascii_lowercase()
                .contains("upgrade-insecure-requests")
        );

        let no_loopback = UiServeConfig {
            dir: None,
            loopback_port: 0,
            allow_relays: Vec::new(),
            allow_any_wss: false,
        };
        let csp_no_lb = no_loopback.build_csp().expect("valid csp");
        assert!(csp_no_lb.contains("connect-src 'self';"));
        assert!(!csp_no_lb.contains("127.0.0.1"));
        assert!(!csp_no_lb.contains("upgrade-insecure-requests"));
    }
}
