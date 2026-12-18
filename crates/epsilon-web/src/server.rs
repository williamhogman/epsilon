//! Fail-closed local HTTP + WebSocket server for `epsilon web` (`[D55]`).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    REFERRER_POLICY, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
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

use crate::auth::{CapabilityToken, validate_ws_origin, verify_request_token};
use crate::bridge::{bridge_ws_to_daemon, bridge_ws_to_daemon_io};
use crate::config::{
    BoxedDaemonStream, WASM_MAGIC, WasmAssetSource, WebServerConfig, WebServerError,
};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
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
    active_connections: AtomicUsize,
    shutdown_tx: watch::Sender<bool>,
    wasm_cache: StdMutex<Option<CachedWasm>>,
    app_js_etag: String,
    style_css_etag: String,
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

    /// Signal graceful shutdown and await the accept loop exit.
    pub async fn shutdown(mut self) {
        let _ = self.state.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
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

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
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
        let state = Arc::new(SharedState {
            config,
            bound_addr,
            active_connections: AtomicUsize::new(0),
            shutdown_tx,
            wasm_cache: StdMutex::new(initial_wasm),
            app_js_etag: fnv1a_etag(APP_JS.as_bytes()),
            style_css_etag: fnv1a_etag(STYLE_CSS.as_bytes()),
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

        Ok(WebServerHandle {
            state,
            accept_task: Some(accept_task),
        })
    }
}

async fn handle_request(req: Request<Incoming>, state: Arc<SharedState>) -> Response<Full<Bytes>> {
    let port = state.bound_addr.port();
    if req.method() != Method::GET {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", port);
    }

    match req.uri().path() {
        "/" => {
            if let Err(err) = verify_request_token(req.headers(), req.uri(), &state.config.token) {
                debug!(error = %err, "rejected unauthenticated GET /");
                return unauthorized_response(port);
            }
            static_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                Bytes::from_static(INDEX_HTML.as_bytes()),
                port,
            )
        }
        "/app.js" => cacheable_static_response(
            req.headers(),
            "application/javascript; charset=utf-8",
            Bytes::from_static(APP_JS.as_bytes()),
            &state.app_js_etag,
            port,
        ),
        "/style.css" => cacheable_static_response(
            req.headers(),
            "text/css; charset=utf-8",
            Bytes::from_static(STYLE_CSS.as_bytes()),
            &state.style_css_etag,
            port,
        ),
        "/epsilon_web_ui.wasm" => handle_wasm_asset(req.headers(), &state, port).await,
        "/ws" => handle_ws_upgrade(req, state).await,
        _ => text_response(StatusCode::NOT_FOUND, "not found", port),
    }
}

fn cacheable_static_response(
    req_headers: &http::HeaderMap,
    content_type: &'static str,
    body: Bytes,
    etag: &str,
    port: u16,
) -> Response<Full<Bytes>> {
    let not_modified = req_headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == etag);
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
    apply_security_headers(headers, port);
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=0, must-revalidate"),
    );
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, val);
    }
    resp
}

async fn handle_wasm_asset(
    req_headers: &http::HeaderMap,
    state: &SharedState,
    port: u16,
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
            port,
        ),
        None => text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            WASM_MISSING_DIAGNOSTIC,
            port,
        ),
    }
}

async fn handle_ws_upgrade(
    req: Request<Incoming>,
    state: Arc<SharedState>,
) -> Response<Full<Bytes>> {
    let port = state.bound_addr.port();

    // 1. Fail-closed capability token check BEFORE origin/upgrade/daemon connect!
    if let Err(err) = verify_request_token(req.headers(), req.uri(), &state.config.token) {
        debug!(error = %err, "rejected unauthenticated WS upgrade");
        return unauthorized_response(port);
    }

    // 2. Strict CSWSH Origin validation BEFORE upgrade or daemon connect!
    if let Err(err) = validate_ws_origin(req.headers(), port) {
        warn!(error = %err, "rejected WebSocket upgrade due to Origin policy");
        return text_response(StatusCode::FORBIDDEN, "forbidden origin", port);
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
        return text_response(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key", port);
    };

    if !upgrade_ok || !connection_ok || !version_ok {
        return text_response(
            StatusCode::BAD_REQUEST,
            "invalid WebSocket upgrade headers",
            port,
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
                    port,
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
                    port,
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
    apply_security_headers(headers, port);
    resp
}

struct ActiveConnGuard(Arc<SharedState>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

fn unauthorized_response(port: u16) -> Response<Full<Bytes>> {
    let mut resp = text_response(StatusCode::UNAUTHORIZED, "unauthorized", port);
    resp.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

fn text_response(status: StatusCode, body: &'static str, port: u16) -> Response<Full<Bytes>> {
    static_response(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(body.as_bytes()),
        port,
    )
}

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
    port: u16,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    apply_security_headers(headers, port);
    resp
}

fn apply_security_headers(headers: &mut http::HeaderMap, port: u16) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let csp = format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}; object-src 'none'; frame-ancestors 'none'"
    );
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(CONTENT_SECURITY_POLICY, val);
    }
}
