//! Loopback-only (`127.0.0.1`) unified WebSocket listener for `Noise_IK` (`0x01`) and
//! un-hijackable local SPAKE2 web pairing (`0x02`) (`PR-08`, ADR 0024, ADR 0027).
//!
//! Hardened against CSWSH, DNS rebinding, and pre-auth socket exhaustion:
//! - Non-fatal port fallback across `[29471, 29472, 29473]` strictly on `127.0.0.1`.
//! - Strict `Host` (`127.0.0.1:<port>` | `localhost:<port>`) and single `Origin` validation.
//! - Paired-origin pre-upgrade fast-reject (`403` empty body) when no web pairing session is open.
//! - Split semaphores: `active_semaphore (32)`, `paired_preauth_semaphore (8)`,
//!   `general_preauth_semaphore (8)`, plus bounded per-origin pre-auth cap (`4` sockets/origin,
//!   max `256` tracked origins) with failure cooldown.
//! - Hard upgrade + Flight-1 read deadline (`2s` default), `MAX_FLIGHT1_BYTES (8192)` WS cap
//!   during handshake, binary-only framing (`Message::Text` -> `1008`, 0 bytes).

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use epsilon_core::{CoreResult, PeerStore};
use epsilon_crypto::{MAX_FLIGHT1_BYTES, WIRE_TAG_NOISE_IK, WIRE_TAG_PAIR_SPAKE2};
use futures::{SinkExt, StreamExt};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};

use crate::mesh_rpc::{MAX_MESH_JSON_BYTES, ensure_non_symlink_dir, read_private_json};
use crate::noise_tunnel::{BinaryFrameTransport, TunnelTransportError, serve_noise_ik_tunnel};
use crate::state::{DEFAULT_LOOPBACK_WS_PORTS, DaemonState};
use crate::web_pairing::serve_web_pairing_stream;

/// Maximum concurrent pre-HTTP TCP connections (before WS upgrade or HTTP rejection),
/// defending against Slowloris / unupgraded TCP socket floods.
pub const MAX_LOOPBACK_PRE_HTTP_CONNS: usize = 64;

/// Maximum concurrent post-authentication Noise_IK sessions on the loopback WS listener.
pub const MAX_LOOPBACK_ACTIVE_SESSIONS: usize = 32;

/// Dedicated pre-auth concurrency permits reserved exclusively for paired `bound_origin`s.
pub const MAX_LOOPBACK_PAIRED_PREAUTH: usize = 8;

/// Pre-auth concurrency permits for unpaired origins (used during active web pairing).
pub const MAX_LOOPBACK_GENERAL_PREAUTH: usize = 8;

/// Maximum tracked origins in the bounded pre-auth map.
pub const MAX_TRACKED_PREAUTH_ORIGINS: usize = 256;

/// Maximum concurrent pre-auth sockets allowed from any single `Origin`.
pub const MAX_PREAUTH_PER_ORIGIN: usize = 4;

/// Consecutive failures before an unpaired origin enters a brief cooldown window.
const ORIGIN_FAILURE_COOLDOWN_THRESHOLD: u32 = 8;

/// Brief cooldown duration (ms) applied after excessive consecutive failures from one origin.
const ORIGIN_FAILURE_COOLDOWN_MS: u64 = 1_000;

#[derive(Debug, Default)]
struct OriginPreAuthBucket {
    in_flight: usize,
    consecutive_failures: u32,
    cooldown_until_ms: u64,
    last_touched_ms: u64,
}

struct LoopbackWsState {
    daemon: Arc<DaemonState>,
    bound_port: u16,
    handshake_timeout: Duration,
    active_semaphore: Arc<Semaphore>,
    paired_preauth_semaphore: Arc<Semaphore>,
    general_preauth_semaphore: Arc<Semaphore>,
    origin_buckets: StdMutex<BTreeMap<String, OriginPreAuthBucket>>,
    shutdown_rx: watch::Receiver<bool>,
}

struct OriginPreAuthGuard {
    state: Arc<LoopbackWsState>,
    origin: String,
    released: bool,
}

impl OriginPreAuthGuard {
    fn release_success(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut map = self
            .state
            .origin_buckets
            .lock()
            .expect("origin_buckets lock poisoned");
        if let Some(bucket) = map.get_mut(&self.origin) {
            bucket.in_flight = bucket.in_flight.saturating_sub(1);
            bucket.consecutive_failures = 0;
            bucket.cooldown_until_ms = 0;
            bucket.last_touched_ms = self.state.daemon.clock().now_ms();
        }
    }

    fn release_failure(&mut self, apply_cooldown: bool) {
        if self.released {
            return;
        }
        self.released = true;
        let now_ms = self.state.daemon.clock().now_ms();
        let mut map = self
            .state
            .origin_buckets
            .lock()
            .expect("origin_buckets lock poisoned");
        if let Some(bucket) = map.get_mut(&self.origin) {
            bucket.in_flight = bucket.in_flight.saturating_sub(1);
            bucket.last_touched_ms = now_ms;
            if apply_cooldown {
                bucket.consecutive_failures = bucket.consecutive_failures.saturating_add(1);
                if bucket.consecutive_failures >= ORIGIN_FAILURE_COOLDOWN_THRESHOLD {
                    bucket.cooldown_until_ms = now_ms.saturating_add(ORIGIN_FAILURE_COOLDOWN_MS);
                }
            }
        }
    }
}

impl Drop for OriginPreAuthGuard {
    fn drop(&mut self) {
        if !self.released {
            self.release_failure(false);
        }
    }
}

impl LoopbackWsState {
    fn try_acquire_origin_slot(
        self: &Arc<Self>,
        origin: &str,
        is_paired: bool,
        now_ms: u64,
    ) -> Option<OriginPreAuthGuard> {
        let mut map = self
            .origin_buckets
            .lock()
            .expect("origin_buckets lock poisoned");

        if !map.contains_key(origin) && map.len() >= MAX_TRACKED_PREAUTH_ORIGINS {
            // Evict the oldest idle bucket (`in_flight == 0`) to keep memory strictly bounded.
            let evict_key = map
                .iter()
                .filter(|(_, b)| b.in_flight == 0)
                .min_by_key(|(_, b)| b.last_touched_ms)
                .map(|(k, _)| k.clone());
            let k = evict_key?;
            map.remove(&k);
        }

        let bucket = map.entry(origin.to_owned()).or_default();
        if !is_paired && now_ms < bucket.cooldown_until_ms {
            return None;
        }
        if bucket.in_flight >= MAX_PREAUTH_PER_ORIGIN {
            return None;
        }
        bucket.in_flight += 1;
        bucket.last_touched_ms = now_ms;
        Some(OriginPreAuthGuard {
            state: Arc::clone(self),
            origin: origin.to_owned(),
            released: false,
        })
    }
}

/// Running loopback WebSocket listener handle.
pub struct LoopbackWsHandle {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl LoopbackWsHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.addr.port())
    }

    pub fn into_task(self) -> JoinHandle<()> {
        self.task
    }

    /// Bind according to `DaemonConfig` (`loopback_ws_port`, `loopback_ws_strict`,
    /// `loopback_ws_handshake_timeout_ms`).
    pub async fn bind_from_config(
        daemon: Arc<DaemonState>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<Option<Self>> {
        let (enable, port, strict, timeout_ms) = {
            let cfg = daemon.config();
            (
                cfg.enable_loopback_ws,
                cfg.loopback_ws_port,
                cfg.loopback_ws_strict,
                cfg.loopback_ws_handshake_timeout_ms,
            )
        };
        if !enable {
            return Ok(None);
        }
        let candidates: Vec<u16> = match port {
            Some(p) => vec![p],
            None => DEFAULT_LOOPBACK_WS_PORTS.to_vec(),
        };
        let timeout = Duration::from_millis(timeout_ms);
        Self::bind_candidates(daemon, &candidates, strict, timeout, shutdown_rx).await
    }

    /// Bind the first available port from `candidates` strictly on `127.0.0.1`.
    ///
    /// If all candidate ports return `EADDRINUSE`:
    /// - When `strict == true`, returns `Err(AddrInUse)`.
    /// - When `strict == false`, logs a warning and returns `Ok(None)` so `daemon.sock` and
    ///   outbound relay tunnels NEVER break.
    pub async fn bind_candidates(
        daemon: Arc<DaemonState>,
        candidates: &[u16],
        strict: bool,
        handshake_timeout: Duration,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<Option<Self>> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut last_err: Option<io::Error> = None;
        let mut bound_listener: Option<TcpListener> = None;

        for &port in candidates {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            match TcpListener::bind(addr).await {
                Ok(listener) => {
                    let local = listener.local_addr()?;
                    if !local.ip().is_loopback() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing non-loopback bind address '{local}' for loopback WS listener"
                            ),
                        ));
                    }
                    bound_listener = Some(listener);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                    debug!(
                        port,
                        "loopback WS port already in use; trying next candidate"
                    );
                    last_err = Some(err);
                }
                Err(err) => {
                    if strict {
                        return Err(err);
                    }
                    warn!(port, error = %err, "loopback WS bind error (non-fatal)");
                    last_err = Some(err);
                }
            }
        }

        let Some(listener) = bound_listener else {
            if strict {
                return Err(last_err.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "all loopback WS candidate ports are unavailable",
                    )
                }));
            }
            warn!(
                ports = ?candidates,
                "all loopback WS candidate ports busy; continuing without loopback WS (daemon.sock and relay unaffected)"
            );
            return Ok(None);
        };

        let local_addr = listener.local_addr()?;
        let bound_port = local_addr.port();
        daemon.set_loopback_ws_port(Some(bound_port));
        info!(addr = %local_addr, "loopback WebSocket Noise_IK listener bound");

        let shared = Arc::new(LoopbackWsState {
            daemon: Arc::clone(&daemon),
            bound_port,
            handshake_timeout,
            active_semaphore: Arc::new(Semaphore::new(MAX_LOOPBACK_ACTIVE_SESSIONS)),
            paired_preauth_semaphore: Arc::new(Semaphore::new(MAX_LOOPBACK_PAIRED_PREAUTH)),
            general_preauth_semaphore: Arc::new(Semaphore::new(MAX_LOOPBACK_GENERAL_PREAUTH)),
            origin_buckets: StdMutex::new(BTreeMap::new()),
            shutdown_rx: shutdown_rx.clone(),
        });

        let pre_http_semaphore = Arc::new(Semaphore::new(MAX_LOOPBACK_PRE_HTTP_CONNS));
        let mut accept_shutdown = shutdown_rx;
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = accept_shutdown.changed() => {
                        if changed.is_err() || *accept_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (stream, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(error = %err, "loopback WS accept error");
                                continue;
                            }
                        };
                        if !peer_addr.ip().is_loopback() {
                            drop(stream);
                            continue;
                        }
                        let Ok(pre_http_permit) = Arc::clone(&pre_http_semaphore).try_acquire_owned() else {
                            debug!("loopback WS pre_http_semaphore exhausted; dropping TCP socket");
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&shared);
                        let mut conn_shutdown = shared.shutdown_rx.clone();
                        let http_timeout = shared.handshake_timeout;
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_http_upgrade(Arc::clone(&conn_state), req)
                            });
                            let conn = http1::Builder::new()
                                .keep_alive(false)
                                .serve_connection(io, svc)
                                .with_upgrades();
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = tokio::time::timeout(http_timeout, &mut conn) => {}
                                changed = conn_shutdown.changed() => {
                                    if changed.is_err() || *conn_shutdown.borrow() {
                                        conn.as_mut().graceful_shutdown();
                                    }
                                }
                            }
                            drop(pre_http_permit);
                        });
                    }
                }
            }
            daemon.set_loopback_ws_port(None);
        });

        Ok(Some(Self {
            addr: local_addr,
            task,
        }))
    }
}

/// Strictly validate `Host` header against `{127.0.0.1:<bound_port>, localhost:<bound_port>}`
/// (defends against DNS rebinding).
pub fn validate_loopback_host_header(headers: &HeaderMap, bound_port: u16) -> bool {
    let mut vals = headers.get_all(header::HOST).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let expected_ip = format!("127.0.0.1:{bound_port}");
    let expected_localhost = format!("localhost:{bound_port}");
    raw == expected_ip || raw.eq_ignore_ascii_case(&expected_localhost)
}

/// Strictly validate a single `Origin` header:
/// - Rejects missing, duplicate, `"null"`, `file://`, `data:`, `ws://`, non-loopback `http://`,
///   credentials, trailing slashes, paths, queries, or fragments.
/// - Permits `https://<valid-host>[:port]` OR `http://127.0.0.1[:port]` OR `http://localhost[:port]`
///   OR `http://[::1][:port]`.
pub fn validate_loopback_origin_header(headers: &HeaderMap) -> Option<String> {
    let mut vals = headers.get_all(header::ORIGIN).iter();
    let first = vals.next()?;
    if vals.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?;
    if raw.is_empty() || raw.len() > 512 || raw == "null" || raw.ends_with('/') {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    match parsed.scheme() {
        "https" => Some(raw.to_owned()),
        "http" => {
            if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]" {
                Some(raw.to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

async fn is_paired_bound_origin(daemon: &DaemonState, origin: &str) -> bool {
    let mesh_dir = daemon.mesh_dir();
    let peers_path = daemon.mesh_peers_path();
    let origin_owned = origin.to_owned();
    tokio::task::spawn_blocking(move || -> CoreResult<bool> {
        ensure_non_symlink_dir(&mesh_dir)?;
        let Some(store) =
            read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
        else {
            return Ok(false);
        };
        Ok(store.peers().values().any(|rec| {
            !rec.revoked
                && !store.is_peer_revoked(&rec.peer_id)
                && !store.is_cert_revoked(&rec.cert.claims.cert_id)
                && rec.bound_origin.as_deref() == Some(origin_owned.as_str())
        }))
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or(false)
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("valid HTTP response")
}

async fn handle_http_upgrade(
    state: Arc<LoopbackWsState>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    if req.method() != Method::GET {
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    // 1. Strict Host header check (DNS rebinding defense).
    if !validate_loopback_host_header(req.headers(), state.bound_port) {
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    // 2. Strict single Origin header check (CSWSH defense).
    let Some(origin) = validate_loopback_origin_header(req.headers()) else {
        return Ok(empty_response(StatusCode::FORBIDDEN));
    };

    // 3. Paired-origin pre-upgrade fast-reject when no web pairing session is active!
    let is_paired = is_paired_bound_origin(&state.daemon, &origin).await;
    let has_active_pairing = if is_paired {
        false
    } else {
        state.daemon.has_active_web_pairing().await
    };
    if !is_paired && !has_active_pairing {
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    // 4. Verify WebSocket upgrade header presence.
    let Some(ws_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return Ok(empty_response(StatusCode::BAD_REQUEST));
    };

    // 5. Split semaphore + bounded per-origin cap (pre-auth DoS isolation!).
    let now_ms = state.daemon.clock().now_ms();
    let preauth_permit = if is_paired {
        match Arc::clone(&state.paired_preauth_semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => return Ok(empty_response(StatusCode::SERVICE_UNAVAILABLE)),
        }
    } else {
        match Arc::clone(&state.general_preauth_semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => return Ok(empty_response(StatusCode::SERVICE_UNAVAILABLE)),
        }
    };

    let Some(origin_guard) = state.try_acquire_origin_slot(&origin, is_paired, now_ms) else {
        drop(preauth_permit);
        return Ok(empty_response(StatusCode::TOO_MANY_REQUESTS));
    };

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(req);

    tokio::spawn(async move {
        serve_upgraded_connection(
            state,
            on_upgrade,
            origin,
            is_paired,
            preauth_permit,
            origin_guard,
        )
        .await;
    });

    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
        .body(Full::new(Bytes::new()))
        .expect("valid 101 Switching Protocols response"))
}

struct LoopbackWsTransport {
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    active_semaphore: Arc<Semaphore>,
    preauth_permit: Option<OwnedSemaphorePermit>,
    origin_guard: Option<OriginPreAuthGuard>,
    active_permit: Option<OwnedSemaphorePermit>,
    is_paired: bool,
}

impl LoopbackWsTransport {
    async fn send_policy_close(&mut self) {
        let _ = self
            .ws
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Policy,
                reason: "".into(),
            })))
            .await;
        let _ = self.ws.close(None).await;
    }
}

#[async_trait]
impl BinaryFrameTransport for LoopbackWsTransport {
    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(bytes))) => return Ok(Some(bytes.to_vec())),
                Some(Ok(Message::Ping(data))) => {
                    if self.ws.send(Message::Pong(data)).await.is_err() {
                        return Ok(None);
                    }
                }
                Some(Ok(Message::Pong(_))) => continue,
                Some(Ok(Message::Text(_))) => {
                    return Err(TunnelTransportError::Protocol(
                        "text frames forbidden on binary Noise_IK / SPAKE2 WebSocket".to_owned(),
                    ));
                }
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => return Err(TunnelTransportError::Io(err.to_string())),
                Some(Ok(Message::Frame(_))) => continue,
            }
        }
    }

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TunnelTransportError> {
        self.ws
            .send(Message::Binary(data.into()))
            .await
            .map_err(|e| TunnelTransportError::Io(e.to_string()))
    }

    async fn on_handshake_authenticated(&mut self) -> Result<(), TunnelTransportError> {
        let permit = Arc::clone(&self.active_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                TunnelTransportError::AuthFailed(
                    "max active loopback WS sessions reached".to_owned(),
                )
            })?;
        self.active_permit = Some(permit);
        self.preauth_permit.take();
        if let Some(mut guard) = self.origin_guard.take() {
            guard.release_success();
        }
        Ok(())
    }

    async fn close_policy(&mut self) {
        if let Some(mut guard) = self.origin_guard.take() {
            guard.release_failure(!self.is_paired);
        }
        self.send_policy_close().await;
    }

    async fn close_normal(&mut self) {
        if let Some(mut guard) = self.origin_guard.take() {
            guard.release_success();
        }
        let _ = self.ws.close(None).await;
    }
}

async fn serve_upgraded_connection(
    state: Arc<LoopbackWsState>,
    on_upgrade: hyper::upgrade::OnUpgrade,
    origin: String,
    is_paired: bool,
    preauth_permit: OwnedSemaphorePermit,
    origin_guard: OriginPreAuthGuard,
) {
    let upgraded = match tokio::time::timeout(state.handshake_timeout, on_upgrade).await {
        Ok(Ok(u)) => u,
        _ => {
            drop(origin_guard);
            drop(preauth_permit);
            return;
        }
    };

    // Strict handshake WebSocketConfig capping max message/frame to MAX_FLIGHT1_BYTES (8192).
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_FLIGHT1_BYTES);
    ws_cfg.max_frame_size = Some(MAX_FLIGHT1_BYTES);

    let ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(ws_cfg)).await;

    let mut transport = LoopbackWsTransport {
        ws,
        active_semaphore: Arc::clone(&state.active_semaphore),
        preauth_permit: Some(preauth_permit),
        origin_guard: Some(origin_guard),
        active_permit: None,
        is_paired,
    };

    // Hard Flight-1 / Packet #1 read deadline (`2s` default).
    let first_frame =
        match tokio::time::timeout(state.handshake_timeout, transport.recv_binary()).await {
            Ok(Ok(Some(bytes))) => bytes,
            _ => {
                transport.close_policy().await;
                return;
            }
        };

    match first_frame.first().copied() {
        Some(WIRE_TAG_NOISE_IK) => {
            let _ = serve_noise_ik_tunnel(
                Arc::clone(&state.daemon),
                &mut transport,
                first_frame,
                Some(&origin),
                Some(state.shutdown_rx.clone()),
            )
            .await;
        }
        Some(WIRE_TAG_PAIR_SPAKE2) => {
            let _ = serve_web_pairing_stream(
                Arc::clone(&state.daemon),
                &mut transport,
                first_frame,
                Some(origin),
            )
            .await;
        }
        _ => {
            transport.close_policy().await;
        }
    }
}

/// Reusable client-side [`BinaryFrameTransport`] wrapping a `tokio_tungstenite` client stream
/// (for loopback WS integration tests and tooling).
pub struct WsClientBinaryTransport {
    ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
}

impl WsClientBinaryTransport {
    pub fn new(ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>) -> Self {
        Self { ws }
    }

    pub fn into_inner(self) -> WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>> {
        self.ws
    }
}

#[async_trait]
impl BinaryFrameTransport for WsClientBinaryTransport {
    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(bytes))) => return Ok(Some(bytes.to_vec())),
                Some(Ok(Message::Ping(data))) => {
                    if self.ws.send(Message::Pong(data)).await.is_err() {
                        return Ok(None);
                    }
                }
                Some(Ok(Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Ok(Message::Text(_))) => {
                    return Err(TunnelTransportError::Protocol(
                        "unexpected text frame from server".to_owned(),
                    ));
                }
                Some(Err(err)) => return Err(TunnelTransportError::Io(err.to_string())),
                Some(Ok(Message::Frame(_))) => continue,
            }
        }
    }

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TunnelTransportError> {
        self.ws
            .send(Message::Binary(data.into()))
            .await
            .map_err(|e| TunnelTransportError::Io(e.to_string()))
    }

    async fn close_policy(&mut self) {
        let _ = self
            .ws
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Policy,
                reason: "".into(),
            })))
            .await;
        let _ = self.ws.close(None).await;
    }

    async fn close_normal(&mut self) {
        let _ = self.ws.close(None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::HeaderValue;

    #[test]
    fn host_header_validation_defends_dns_rebinding() {
        let mut h = HeaderMap::new();
        assert!(!validate_loopback_host_header(&h, 29471));

        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:29471"));
        assert!(validate_loopback_host_header(&h, 29471));
        assert!(!validate_loopback_host_header(&h, 29472));

        h.insert(header::HOST, HeaderValue::from_static("localhost:29471"));
        assert!(validate_loopback_host_header(&h, 29471));

        h.insert(header::HOST, HeaderValue::from_static("LOCALHOST:29471"));
        assert!(validate_loopback_host_header(&h, 29471));

        h.insert(header::HOST, HeaderValue::from_static("evil.com:29471"));
        assert!(!validate_loopback_host_header(&h, 29471));

        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1"));
        assert!(!validate_loopback_host_header(&h, 29471));

        // Duplicate Host headers rejected fail-closed.
        h.clear();
        h.append(header::HOST, HeaderValue::from_static("127.0.0.1:29471"));
        h.append(header::HOST, HeaderValue::from_static("evil.com:29471"));
        assert!(!validate_loopback_host_header(&h, 29471));
    }

    #[test]
    fn origin_header_validation_rejects_evil_schemes() {
        for ok in [
            "https://app.epsilon.example",
            "https://app.epsilon.example:8443",
            "http://127.0.0.1",
            "http://127.0.0.1:5173",
            "http://localhost",
            "http://localhost:3000",
            "http://[::1]:8080",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::ORIGIN, HeaderValue::from_str(ok).unwrap());
            assert_eq!(
                validate_loopback_origin_header(&h).as_deref(),
                Some(ok),
                "expected origin '{ok}' to be accepted"
            );
        }

        for bad in [
            "null",
            "file://",
            "file:///tmp/x.html",
            "data:text/html,hi",
            "http://evil.com",
            "http://evil.com:8080",
            "ws://127.0.0.1:29471",
            "https://app.epsilon.example/",
            "https://app.epsilon.example/path",
            "https://user:pass@app.epsilon.example",
            "https://app.epsilon.example?q=1",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::ORIGIN, HeaderValue::from_str(bad).unwrap());
            assert_eq!(
                validate_loopback_origin_header(&h),
                None,
                "expected origin '{bad}' to be rejected"
            );
        }
    }
}
