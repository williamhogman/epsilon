//! Fail-closed local HTTP + WebSocket server for `epsilon web` (`[D55]`).

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HeaderName,
    IF_NONE_MATCH, REFERRER_POLICY, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    SET_COOKIE, UPGRADE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tracing::{debug, warn};

use crate::artifacts_http::{
    COOP_HEADER, CORP_HEADER, PERMISSIONS_POLICY_HEADER, PERMISSIONS_POLICY_MAIN,
    PreviewTicketStore, handle_artifacts_api_route, handle_files_api_route,
    handle_preview_listener_request, handle_preview_ticket_route,
};
use crate::auth::{
    CapabilityToken, HostError, session_set_cookie_value, validate_host_header, validate_ws_origin,
    verify_request_token,
};
use crate::bridge::{bridge_ws_to_daemon, bridge_ws_to_daemon_io};
use crate::config::{
    BoxedDaemonStream, WASM_MAGIC, WasmAssetSource, WebServerConfig, WebServerError,
    validate_relay_origin,
};

const SERVICE_WORKER_ALLOWED_HEADER: HeaderName = HeaderName::from_static("service-worker-allowed");

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
const MANIFEST_WEBMANIFEST: &str = include_str!("../assets/manifest.webmanifest");
const SW_JS: &str = include_str!("../assets/sw.js");
const ICON_192_PNG: &[u8] = include_bytes!("../assets/icons/icon-192.png");
const ICON_512_PNG: &[u8] = include_bytes!("../assets/icons/icon-512.png");
const APPLE_TOUCH_ICON_PNG: &[u8] = include_bytes!("../assets/icons/apple-touch-icon.png");
const STYLE_CSS: &str = concat!(
    include_str!("../assets/styles/tokens.css"),
    "\n",
    include_str!("../assets/styles/layout.css"),
    "\n",
    include_str!("../assets/styles/canvas.css"),
    "\n",
    include_str!("../assets/styles/swarm_inbox.css"),
    "\n",
    include_str!("../assets/styles/diagnostics.css"),
);

/// Minimal valid ICO container wrapping a 16x16 RGBA PNG epsilon mark (`WUI-P1-20`).
const FAVICON_ICO: &[u8] = &[
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x8c, 0x00,
    0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00,
    0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06,
    0x00, 0x00, 0x00, 0x1f, 0xf3, 0xff, 0x61, 0x00, 0x00, 0x00, 0x53, 0x49, 0x44, 0x41, 0x54, 0x78,
    0xda, 0x63, 0x60, 0x80, 0x02, 0x13, 0x6b, 0xaf, 0xff, 0xa4, 0x60, 0x06, 0x64, 0x00, 0x12, 0x10,
    0x14, 0x96, 0x20, 0x09, 0xc3, 0x0d, 0x21, 0x47, 0x33, 0x8a, 0x21, 0xb8, 0x0c, 0x78, 0xfa, 0xfc,
    0x35, 0x56, 0x4c, 0x94, 0x01, 0xb8, 0x34, 0xa3, 0x1b, 0x82, 0xd5, 0x00, 0x5c, 0xb6, 0x11, 0xed,
    0x05, 0x62, 0x35, 0x93, 0xe5, 0x05, 0xfa, 0x18, 0x40, 0xb1, 0x17, 0x28, 0x0e, 0x44, 0x8a, 0xa3,
    0x91, 0x2a, 0x09, 0x89, 0x2e, 0xf9, 0x01, 0x6b, 0x8e, 0x24, 0x27, 0x3b, 0x03, 0x00, 0x79, 0xf9,
    0xc1, 0xb6, 0x35, 0x81, 0x33, 0xc6, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42,
    0x60, 0x82,
];

/// Inline SVG epsilon favicon matching the boot mark in `index.html` (`WUI-P1-20`).
const FAVICON_SVG: &str = concat!(
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 20 20\" fill=\"none\" ",
    "stroke=\"#e5e7eb\" stroke-width=\"1.65\" stroke-linecap=\"round\" stroke-linejoin=\"round\">",
    "<rect x=\"2.2\" y=\"2.2\" width=\"15.6\" height=\"15.6\" rx=\"4.5\" fill=\"#111318\"/>",
    "<path d=\"M13.4 5.8H8.5a2.1 2.1 0 0 0 0 4.2h3.4M8.5 10a2.1 2.1 0 0 0 0 4.2h4.9\"/>",
    "</svg>"
);

const WASM_MISSING_DIAGNOSTIC: &str = concat!(
    "epsilon_web_ui.wasm is not available.\n",
    "Build it with: cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release\n",
    "and configure WebServerConfig::with_wasm_path(...) or place epsilon_web_ui.wasm next to the binary."
);

#[derive(Clone)]
struct CachedWasm {
    file_len: u64,
    modified_ns: u128,
    bytes: Bytes,
    etag: String,
}

struct SharedState {
    config: WebServerConfig,
    bound_addr: SocketAddr,
    preview_addr: SocketAddr,
    preview_tickets: PreviewTicketStore,
    active_connections: AtomicUsize,
    shutdown_tx: watch::Sender<bool>,
    wasm_cache: StdMutex<Option<CachedWasm>>,
    app_js_etag: String,
    style_css_etag: String,
    favicon_ico_etag: String,
    favicon_svg_etag: String,
    manifest_etag: String,
    sw_js_etag: String,
    icon_192_etag: String,
    icon_512_etag: String,
    apple_touch_icon_etag: String,
    csp_header: HeaderValue,
}

fn fnv1a_etag(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("\"{h:016x}-{}\"", bytes.len())
}

/// Handle to a running [`WebServer`] instance.
pub struct WebServerHandle {
    state: Arc<SharedState>,
    accept_task: Option<JoinHandle<()>>,
    preview_accept_task: Option<JoinHandle<()>>,
}

impl WebServerHandle {
    /// Actual bound loopback socket address (resolves port `0` to the OS-assigned port).
    pub fn addr(&self) -> SocketAddr {
        self.state.bound_addr
    }

    /// Actual bound TCP port.
    pub fn port(&self) -> u16 {
        self.state.bound_addr.port()
    }

    /// Bound TCP port for the isolated `preview.localhost` sandbox listener.
    pub fn preview_port(&self) -> u16 {
        self.state.preview_addr.port()
    }

    /// Isolated origin URL (`http://preview.localhost:<preview_port>`) for Tier-B HTML previews.
    pub fn preview_origin(&self) -> String {
        format!(
            "http://preview.localhost:{}",
            self.state.preview_addr.port()
        )
    }

    /// Reference to the server's per-launch 256-bit capability token.
    pub fn token(&self) -> &CapabilityToken {
        &self.state.config.token
    }

    /// Authenticated browser launch URL (`http://127.0.0.1:<port>/?token=<token>`).
    pub fn launch_url(&self) -> String {
        format!(
            "http://{}/?token={}",
            self.state.bound_addr,
            self.state.config.token.expose_secret()
        )
    }

    /// WebSocket endpoint URL without query token (`ws://127.0.0.1:<port>/ws`).
    pub fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.state.bound_addr)
    }

    /// Number of currently active WebSocket <-> daemon bridge connections.
    pub fn active_connections(&self) -> usize {
        self.state.active_connections.load(Ordering::SeqCst)
    }

    /// Signal graceful shutdown and await both accept loops exit.
    pub async fn shutdown(mut self) {
        let _ = self.state.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.preview_accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WebServerHandle {
    fn drop(&mut self) {
        let _ = self.state.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.preview_accept_task.take() {
            handle.abort();
        }
    }
}

/// Fail-closed local HTTP + WebSocket RPC bridge server (`[D55]`).
pub struct WebServer;

impl WebServer {
    /// Validate configuration, bind the loopback TCP listener, and spawn the HTTP/WS server.
    pub async fn bind(config: WebServerConfig) -> Result<WebServerHandle, WebServerError> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind_addr)
            .await
            .map_err(|source| WebServerError::BindFailed {
                addr: config.bind_addr,
                source,
            })?;
        let bound_addr = listener
            .local_addr()
            .map_err(|source| WebServerError::BindFailed {
                addr: config.bind_addr,
                source,
            })?;

        let preview_bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let preview_listener = TcpListener::bind(preview_bind_addr)
            .await
            .map_err(|source| WebServerError::BindFailed {
                addr: preview_bind_addr,
                source,
            })?;
        let preview_addr =
            preview_listener
                .local_addr()
                .map_err(|source| WebServerError::BindFailed {
                    addr: preview_bind_addr,
                    source,
                })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut preview_shutdown_rx = shutdown_tx.subscribe();
        let initial_wasm = match &config.wasm_source {
            WasmAssetSource::Embedded(b) if b.len() >= 4 && b[..4] == WASM_MAGIC => {
                let bytes = Bytes::copy_from_slice(b);
                let etag = fnv1a_etag(&bytes);
                Some(CachedWasm {
                    file_len: bytes.len() as u64,
                    modified_ns: 0,
                    bytes,
                    etag,
                })
            }
            _ => None,
        };
        let csp_str = build_web_csp(
            bound_addr.port(),
            Some(preview_addr.port()),
            &config.allow_relays,
            config.allow_any_wss,
        );
        let csp_header = HeaderValue::from_str(&csp_str).expect("valid web CSP header");
        let state = Arc::new(SharedState {
            config,
            bound_addr,
            preview_addr,
            preview_tickets: PreviewTicketStore::default(),
            active_connections: AtomicUsize::new(0),
            shutdown_tx,
            wasm_cache: StdMutex::new(initial_wasm),
            app_js_etag: fnv1a_etag(APP_JS.as_bytes()),
            style_css_etag: fnv1a_etag(STYLE_CSS.as_bytes()),
            favicon_ico_etag: fnv1a_etag(FAVICON_ICO),
            favicon_svg_etag: fnv1a_etag(FAVICON_SVG.as_bytes()),
            manifest_etag: fnv1a_etag(MANIFEST_WEBMANIFEST.as_bytes()),
            sw_js_etag: fnv1a_etag(SW_JS.as_bytes()),
            icon_192_etag: fnv1a_etag(ICON_192_PNG),
            icon_512_etag: fnv1a_etag(ICON_512_PNG),
            apple_touch_icon_etag: fnv1a_etag(APPLE_TOUCH_ICON_PNG),
            csp_header,
        });

        let task_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let conn_state = Arc::clone(&task_state);
                                tokio::spawn(async move {
                                    let io = TokioIo::new(stream);
                                    let service = service_fn(move |req| {
                                        let req_state = Arc::clone(&conn_state);
                                        async move {
                                            Ok::<_, Infallible>(handle_request(req, req_state).await)
                                        }
                                    });
                                    if let Err(err) = http1::Builder::new()
                                        .serve_connection(io, service)
                                        .with_upgrades()
                                        .await
                                    {
                                        debug!(error = %err, "HTTP connection ended");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "TCP accept error");
                            }
                        }
                    }
                }
            }
        });

        let preview_state = Arc::clone(&state);
        let preview_accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = preview_shutdown_rx.changed() => {
                        if changed.is_err() || *preview_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = preview_listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let conn_state = Arc::clone(&preview_state);
                                tokio::spawn(async move {
                                    let io = TokioIo::new(stream);
                                    let service = service_fn(move |req| {
                                        let req_state = Arc::clone(&conn_state);
                                        async move {
                                            Ok::<_, Infallible>(
                                                handle_preview_listener_request(
                                                    req,
                                                    &req_state.config,
                                                    &req_state.preview_tickets,
                                                    req_state.bound_addr.port(),
                                                    req_state.preview_addr.port(),
                                                )
                                                .await,
                                            )
                                        }
                                    });
                                    if let Err(err) = http1::Builder::new()
                                        .serve_connection(io, service)
                                        .await
                                    {
                                        debug!(error = %err, "preview HTTP connection ended");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "preview TCP accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(WebServerHandle {
            state,
            accept_task: Some(accept_task),
            preview_accept_task: Some(preview_accept_task),
        })
    }
}

async fn handle_request(req: Request<Incoming>, state: Arc<SharedState>) -> Response<Full<Bytes>> {
    let port = state.bound_addr.port();
    let csp = &state.csp_header;

    // Strict HTTP Host allowlist on ALL routes before dispatch (GAP-4 DNS rebinding defense).
    if let Err(err) = validate_host_header(req.headers(), port) {
        warn!(error = %err, "rejected HTTP request due to Host allowlist");
        return match err {
            HostError::MissingHost | HostError::MalformedHost => {
                text_response(StatusCode::BAD_REQUEST, "invalid host header", csp)
            }
            HostError::HostNotAllowed(_) => {
                text_response(StatusCode::FORBIDDEN, "forbidden host", csp)
            }
        };
    }

    if req.method() != Method::GET {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", csp);
    }

    match req.uri().path() {
        "/" => {
            if let Err(err) = verify_request_token(req.headers(), req.uri(), &state.config.token) {
                debug!(error = %err, "rejected unauthenticated GET /");
                return unauthorized_response(csp);
            }
            let is_https = request_is_https(&req);
            let mut resp = static_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                Bytes::from_static(INDEX_HTML.as_bytes()),
                csp,
            );
            let cookie = session_set_cookie_value(&state.config.token, is_https);
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(SET_COOKIE, val);
            }
            resp
        }
        "/favicon.ico" => cacheable_static_response(
            req.headers(),
            "image/x-icon",
            Bytes::from_static(FAVICON_ICO),
            &state.favicon_ico_etag,
            "public, max-age=86400",
            csp,
        ),
        "/favicon.svg" => {
            // GAP-6: override main WebUI CSP so SVG icon executes strictly inside an opaque sandbox.
            let mut resp = cacheable_static_response(
                req.headers(),
                "image/svg+xml",
                Bytes::from_static(FAVICON_SVG.as_bytes()),
                &state.favicon_svg_etag,
                "public, max-age=86400",
                csp,
            );
            resp.headers_mut().insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            );
            resp
        }
        "/manifest.webmanifest" => cacheable_static_response(
            req.headers(),
            "application/manifest+json; charset=utf-8",
            Bytes::from_static(MANIFEST_WEBMANIFEST.as_bytes()),
            &state.manifest_etag,
            "no-cache",
            csp,
        ),
        "/sw.js" => {
            let mut resp = cacheable_static_response(
                req.headers(),
                "application/javascript; charset=utf-8",
                Bytes::from_static(SW_JS.as_bytes()),
                &state.sw_js_etag,
                "no-cache",
                csp,
            );
            resp.headers_mut()
                .insert(SERVICE_WORKER_ALLOWED_HEADER, HeaderValue::from_static("/"));
            resp
        }
        "/icons/icon-192.png" => cacheable_static_response(
            req.headers(),
            "image/png",
            Bytes::from_static(ICON_192_PNG),
            &state.icon_192_etag,
            "public, max-age=86400",
            csp,
        ),
        "/icons/icon-512.png" => cacheable_static_response(
            req.headers(),
            "image/png",
            Bytes::from_static(ICON_512_PNG),
            &state.icon_512_etag,
            "public, max-age=86400",
            csp,
        ),
        "/icons/apple-touch-icon.png" => cacheable_static_response(
            req.headers(),
            "image/png",
            Bytes::from_static(APPLE_TOUCH_ICON_PNG),
            &state.apple_touch_icon_etag,
            "public, max-age=86400",
            csp,
        ),
        "/app.js" => cacheable_static_response(
            req.headers(),
            "application/javascript; charset=utf-8",
            Bytes::from_static(APP_JS.as_bytes()),
            &state.app_js_etag,
            "no-cache",
            csp,
        ),
        "/style.css" => cacheable_static_response(
            req.headers(),
            "text/css; charset=utf-8",
            Bytes::from_static(STYLE_CSS.as_bytes()),
            &state.style_css_etag,
            "no-cache",
            csp,
        ),
        "/epsilon_web_ui.wasm" => handle_wasm_asset(req.headers(), &state, csp).await,
        "/ws" => handle_ws_upgrade(req, state).await,
        "/api/files" => handle_files_api_route(&req, &state.config).await,
        "/api/preview-ticket" => handle_preview_ticket_route(
            &req,
            &state.config,
            &state.preview_tickets,
            state.preview_addr.port(),
            |headers| apply_security_headers(headers, csp),
        ),
        path if path.starts_with("/api/artifacts/") => {
            handle_artifacts_api_route(&req, &state.config, port).await
        }
        _ => text_response(StatusCode::NOT_FOUND, "not found", csp),
    }
}

fn request_is_https(req: &Request<Incoming>) -> bool {
    if req
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        return true;
    }
    req.headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

fn if_none_match_matches(req_headers: &http::HeaderMap, etag: &str) -> bool {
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

fn cacheable_static_response(
    req_headers: &http::HeaderMap,
    content_type: &'static str,
    body: Bytes,
    etag: &str,
    cache_control: &'static str,
    csp: &HeaderValue,
) -> Response<Full<Bytes>> {
    let not_modified = if_none_match_matches(req_headers, etag);
    let mut resp = if not_modified {
        let mut r = Response::new(Full::new(Bytes::new()));
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        r
    } else {
        let mut r = Response::new(Full::new(body));
        *r.status_mut() = StatusCode::OK;
        r.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        r
    };
    let headers = resp.headers_mut();
    apply_security_headers(headers, csp);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, val);
    }
    resp
}

async fn handle_wasm_asset(
    req_headers: &http::HeaderMap,
    state: &SharedState,
    csp: &HeaderValue,
) -> Response<Full<Bytes>> {
    let cached: Option<CachedWasm> = match &state.config.wasm_source {
        WasmAssetSource::Embedded(_) => state
            .wasm_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone(),
        WasmAssetSource::FilePath(path) => {
            let stat = tokio::fs::metadata(path).await.ok().map(|m| {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                (m.len(), mtime)
            });
            if let Some((file_len, modified_ns)) = stat {
                let hit = state
                    .wasm_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .filter(|c| c.file_len == file_len && c.modified_ns == modified_ns)
                    .cloned();
                if let Some(hit) = hit {
                    Some(hit)
                } else if let Ok(data) = tokio::fs::read(path).await
                    && data.len() >= 4
                    && data[..4] == WASM_MAGIC
                {
                    let bytes = Bytes::from(data);
                    let etag = fnv1a_etag(&bytes);
                    let entry = CachedWasm {
                        file_len,
                        modified_ns,
                        bytes,
                        etag,
                    };
                    *state.wasm_cache.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(entry.clone());
                    Some(entry)
                } else {
                    None
                }
            } else {
                None
            }
        }
        WasmAssetSource::Unavailable => None,
    };

    match cached {
        Some(entry) => cacheable_static_response(
            req_headers,
            "application/wasm",
            entry.bytes,
            &entry.etag,
            "no-cache",
            csp,
        ),
        None => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            WASM_MISSING_DIAGNOSTIC,
            csp,
        ),
    }
}

async fn handle_ws_upgrade(
    req: Request<Incoming>,
    state: Arc<SharedState>,
) -> Response<Full<Bytes>> {
    let port = state.bound_addr.port();
    let csp = &state.csp_header;

    // 1. Fail-closed capability token check (Bearer, ?token=, or HttpOnly session cookie)
    //    BEFORE upgrade or daemon connect!
    if let Err(err) = verify_request_token(req.headers(), req.uri(), &state.config.token) {
        debug!(error = %err, "rejected unauthenticated WS upgrade");
        return unauthorized_response(csp);
    }

    // 2. Strict CSWSH Origin validation BEFORE upgrade or daemon connect!
    //    Mandatory even when authenticated via `epsilon_session` cookie because browsers
    //    attach cookies automatically on WebSocket upgrades.
    if let Err(err) = validate_ws_origin(req.headers(), port) {
        warn!(error = %err, "rejected WebSocket upgrade due to Origin policy");
        return text_response(StatusCode::FORBIDDEN, "forbidden origin", csp);
    }

    // 3. Validate RFC 6455 WebSocket upgrade headers.
    let upgrade_ok = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection_ok = req
        .headers()
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
        });
    let version_ok = req
        .headers()
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|v| v.to_str().ok())
        == Some("13");
    let Some(ws_key) = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
    else {
        return text_response(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key", csp);
    };

    if !upgrade_ok || !connection_ok || !version_ok {
        return text_response(
            StatusCode::BAD_REQUEST,
            "invalid WebSocket upgrade headers",
            csp,
        );
    }

    // 4. Connect to daemon stream (via custom connector or local Unix socket) BEFORE 101 Switching Protocols.
    enum ConnectedDaemonStream {
        Unix(UnixStream),
        Boxed(BoxedDaemonStream),
    }

    let daemon_stream = if let Some(connector) = &state.config.stream_connector {
        match connector.open_stream().await {
            Ok(stream) => ConnectedDaemonStream::Boxed(stream),
            Err(err) => {
                warn!(
                    target_node = ?state.config.initial_target_node,
                    error = %err,
                    "failed to open daemon stream via custom connector for WebSocket bridge"
                );
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    "epsilon daemon stream unavailable",
                    csp,
                );
            }
        }
    } else {
        match UnixStream::connect(&state.config.daemon_socket_path).await {
            Ok(stream) => ConnectedDaemonStream::Unix(stream),
            Err(err) => {
                warn!(
                    socket = %state.config.daemon_socket_path.display(),
                    error = %err,
                    "failed to connect to daemon socket for WebSocket bridge"
                );
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    "epsilon daemon socket unavailable",
                    csp,
                );
            }
        }
    };

    // 5. Complete upgrade and spawn supervised bridge task.
    let accept_key = derive_accept_key(ws_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(req);
    let max_frame_bytes = state.config.max_frame_bytes;
    let shutdown_rx = state.shutdown_tx.subscribe();
    let bridge_state = Arc::clone(&state);

    tokio::spawn(async move {
        bridge_state
            .active_connections
            .fetch_add(1, Ordering::SeqCst);
        let _active_guard = ActiveConnGuard(Arc::clone(&bridge_state));
        match on_upgrade.await {
            Ok(upgraded) => match daemon_stream {
                ConnectedDaemonStream::Unix(unix) => {
                    bridge_ws_to_daemon(TokioIo::new(upgraded), unix, max_frame_bytes, shutdown_rx)
                        .await;
                }
                ConnectedDaemonStream::Boxed(BoxedDaemonStream {
                    reader,
                    writer,
                    _guard,
                }) => {
                    let _stream_guard = _guard;
                    bridge_ws_to_daemon_io(
                        TokioIo::new(upgraded),
                        reader,
                        writer,
                        max_frame_bytes,
                        shutdown_rx,
                    )
                    .await;
                }
            },
            Err(err) => {
                debug!(error = %err, "HTTP upgrade failed before bridge started");
            }
        }
    });

    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = resp.headers_mut();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(val) = HeaderValue::from_str(&accept_key) {
        headers.insert(SEC_WEBSOCKET_ACCEPT, val);
    }
    apply_security_headers(headers, csp);
    resp
}

struct ActiveConnGuard(Arc<SharedState>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

fn unauthorized_response(csp: &HeaderValue) -> Response<Full<Bytes>> {
    let mut resp = text_response(StatusCode::UNAUTHORIZED, "unauthorized", csp);
    resp.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

fn text_response(
    status: StatusCode,
    body: &'static str,
    csp: &HeaderValue,
) -> Response<Full<Bytes>> {
    static_response(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(body.as_bytes()),
        csp,
    )
}

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
    csp: &HeaderValue,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    apply_security_headers(headers, csp);
    resp
}

fn build_web_csp(
    port: u16,
    preview_port: Option<u16>,
    allow_relays: &[String],
    allow_any_wss: bool,
) -> String {
    let frame_src = match preview_port {
        Some(p) => format!("'self' http://preview.localhost:{p}"),
        None => "'self'".to_owned(),
    };
    let mut connect_sources = vec![
        "'self'".to_owned(),
        format!("ws://127.0.0.1:{port}"),
        format!("ws://localhost:{port}"),
    ];
    for raw in allow_relays {
        if let Ok(canonical) = validate_relay_origin(raw)
            && !connect_sources.contains(&canonical)
        {
            connect_sources.push(canonical);
        }
    }
    if allow_any_wss {
        connect_sources.push("wss:".to_owned());
    }
    let connect_src = connect_sources.join(" ");
    let csp = format!(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; worker-src 'self'; manifest-src 'self'; connect-src {connect_src}; frame-src {frame_src}; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    debug_assert!(
        !csp.to_ascii_lowercase()
            .contains("upgrade-insecure-requests"),
        "epsilon-web CSP MUST NEVER emit upgrade-insecure-requests"
    );
    csp
}

fn apply_security_headers(headers: &mut http::HeaderMap, csp: &HeaderValue) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(COOP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(
        PERMISSIONS_POLICY_HEADER,
        HeaderValue::from_static(PERMISSIONS_POLICY_MAIN),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(CONTENT_SECURITY_POLICY, csp.clone());
}
