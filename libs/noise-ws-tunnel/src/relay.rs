//! Outbound Blind-Relay WSS Tunnel (`RelayTunnelHandle`) with `Connector::Rustls`, plus reusable
//! [`RelayClient`] / [`RelayVirtualStream`] multiplexers.
//!
//! Uses `rustls 0.23` (`ring` provider explicitly configured via `builder_with_provider`) +
//! `webpki-roots 1.0` + `tokio_tungstenite::Connector::Rustls`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use mesh_crypto::{WIRE_TAG_NOISE_IK, WIRE_TAG_PAIR_SPAKE2};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};
use trustless_coord::{
    DEFAULT_MAX_RELAY_FRAME_BYTES, DEFAULT_RELAY_INITIAL_CREDITS, DEFAULT_RELAY_MAX_CREDITS,
    DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES, DISCOVERY_TIMEOUT, RELAY_HEADER_LEN, RelayAuthFrame,
    RelayErrorCode, RelayFrame, RelayGoodbyeReason, RelayOp, RelaySlotState,
};

use crate::tunnel::{
    BinaryFrameTransport, TunnelAuthorizer, TunnelSessionHandler, TunnelTransportError,
    serve_noise_ik_tunnel,
};
use crate::web_pairing::{WebPairingHost, serve_web_pairing_stream};

/// Host-injected seam for [`RelayTunnelHandle`], combining [`TunnelAuthorizer`],
/// [`TunnelSessionHandler`], [`WebPairingHost`], and origin-bound slot-claim derivation.
#[async_trait]
pub trait RelayHost<S = String>:
    TunnelAuthorizer<S> + TunnelSessionHandler<S> + WebPairingHost<S> + Send + Sync
{
    /// Canonicalize a relay URL into `<scheme>://<host>[:<port>]` for origin-bound slot claims.
    fn canonicalize_relay_origin(&self, raw_url: &str) -> Result<String, String>;

    /// Derive the daemon-only origin-bound HKDF `slot_claim_token` for `(slot_id, relay_origin)`.
    async fn derive_slot_claim_token(
        &self,
        slot_id: &str,
        relay_origin: &str,
    ) -> Result<String, String>;
}

/// Build a production `rustls::ClientConfig` with `webpki-roots` and an explicit `ring`
/// `CryptoProvider` so WSS connections work out of the box without panicking if no global default
/// crypto provider was installed.
pub fn build_rustls_client_config() -> Result<Arc<rustls::ClientConfig>, TunnelTransportError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TunnelTransportError::Io(format!("rustls protocol versions failed: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Connect a WebSocket client to a `wss://` URL using [`Connector::Rustls`] and the hardened
/// SSRF-checked TCP resolver (`allow_loopback = false`, strictly `wss://` in production).
pub async fn connect_ws_with_rustls(
    url: &str,
    extra_headers: &[(String, String)],
    ws_config: Option<WebSocketConfig>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, TunnelTransportError> {
    connect_ws_with_rustls_with_policy(url, extra_headers, ws_config, false).await
}

/// Connect a WebSocket client using [`Connector::Rustls`] and a single SSRF-validated TCP
/// connection (`ssrf_http::connect_hardened_ws_tcp`), preventing DNS-rebinding TOCTOU while
/// preserving the original hostname in `req` for TLS SNI, certificate verification, and `Host`.
pub async fn connect_ws_with_rustls_with_policy(
    url: &str,
    extra_headers: &[(String, String)],
    ws_config: Option<WebSocketConfig>,
    allow_loopback: bool,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, TunnelTransportError> {
    connect_ws_with_rustls_with_policy_and_timeout(
        url,
        extra_headers,
        ws_config,
        allow_loopback,
        DISCOVERY_TIMEOUT,
    )
    .await
}

/// Connect a WebSocket client using [`Connector::Rustls`] with an explicit bounded timeout
/// (capped `<= DISCOVERY_TIMEOUT` = 5s) covering DNS resolution, TCP connect, AND the TLS/WS
/// upgrade handshake so a TCP tarpit can never stall the supervisor indefinitely.
pub async fn connect_ws_with_rustls_with_policy_and_timeout(
    url: &str,
    extra_headers: &[(String, String)],
    ws_config: Option<WebSocketConfig>,
    allow_loopback: bool,
    timeout: Duration,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, TunnelTransportError> {
    let effective_timeout = timeout
        .min(DISCOVERY_TIMEOUT)
        .max(Duration::from_millis(50));
    let tls_cfg = build_rustls_client_config()?;
    let mut req = url
        .into_client_request()
        .map_err(|e| TunnelTransportError::Protocol(format!("invalid WS URL '{url}': {e}")))?;
    for (k, v) in extra_headers {
        let hname = http::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
            TunnelTransportError::Protocol(format!("invalid header name '{k}': {e}"))
        })?;
        let hval = http::header::HeaderValue::from_str(v).map_err(|e| {
            TunnelTransportError::Protocol(format!("invalid header value for '{k}': {e}"))
        })?;
        req.headers_mut().insert(hname, hval);
    }
    let tcp = ssrf_http::connect_hardened_ws_tcp(
        url,
        allow_loopback,
        allow_loopback,
        effective_timeout,
        None,
    )
    .await
    .map_err(|e| {
        TunnelTransportError::Io(format!("WebSocket SSRF/TCP connect '{url}' failed: {e}"))
    })?;
    let _ = tcp.set_nodelay(true);
    let (ws, _resp) = tokio::time::timeout(
        effective_timeout,
        tokio_tungstenite::client_async_tls_with_config(
            req,
            tcp,
            ws_config,
            Some(Connector::Rustls(tls_cfg)),
        ),
    )
    .await
    .map_err(|_| {
        TunnelTransportError::Io(format!(
            "WebSocket TLS/HTTP upgrade '{url}' timed out after {}ms",
            effective_timeout.as_millis()
        ))
    })?
    .map_err(|e| TunnelTransportError::Io(format!("WebSocket handshake '{url}' failed: {e}")))?;
    Ok(ws)
}

/// Configuration for the daemon's outbound blind-relay WSS supervisor.
#[derive(Debug, Clone)]
pub struct RelayTunnelConfig {
    /// Target daemon registration URL, e.g. `wss://coord.example/v1/relay/daemon/{slot}/ws`.
    pub relay_url: String,
    /// Optional first-frame `RelayOp::Auth` payload (required in `HostingMode::Private` unless
    /// `extra_headers` already carry HTTP auth headers).
    pub auth_frame: Option<RelayAuthFrame>,
    /// Optional extra HTTP upgrade headers (e.g. `Authorization: Bearer ...` for native daemons).
    pub extra_headers: Vec<(String, String)>,
    /// Permit connecting to explicit loopback IP literal `ws://127.0.0.1:<port>` / `[::1]`
    /// (strictly `false` in production!).
    pub allow_loopback: bool,
    pub max_concurrent_streams: usize,
    pub per_stream_queue_frames: usize,
    pub max_relay_frame_bytes: usize,
    pub initial_stream_credits: u32,
    pub max_stream_credits: u32,
    pub reconnect_base_backoff_ms: u64,
    pub reconnect_max_backoff_ms: u64,
}

impl RelayTunnelConfig {
    pub fn new(relay_url: impl Into<String>) -> Self {
        Self {
            relay_url: relay_url.into(),
            auth_frame: None,
            extra_headers: Vec::new(),
            allow_loopback: false,
            max_concurrent_streams: 64,
            per_stream_queue_frames: DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES,
            max_relay_frame_bytes: DEFAULT_MAX_RELAY_FRAME_BYTES,
            initial_stream_credits: DEFAULT_RELAY_INITIAL_CREDITS,
            max_stream_credits: DEFAULT_RELAY_MAX_CREDITS,
            reconnect_base_backoff_ms: 100,
            reconnect_max_backoff_ms: 5_000,
        }
    }

    pub fn with_auth_frame(mut self, auth: RelayAuthFrame) -> Self {
        self.auth_frame = Some(auth);
        self
    }

    pub fn with_extra_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.extra_headers = headers;
        self
    }

    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }
}

/// Handle to a running outbound daemon blind-relay supervisor task.
pub struct RelayTunnelHandle {
    connected_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
    goodbye_reason: Arc<StdMutex<RelayGoodbyeReason>>,
    task: Option<JoinHandle<()>>,
}

impl RelayTunnelHandle {
    /// Spawn the outbound blind-relay WSS supervisor bound to `host`.
    pub fn spawn<H, S>(host: Arc<H>, config: RelayTunnelConfig) -> Self
    where
        H: RelayHost<S> + 'static,
        S: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    {
        let (connected_tx, connected_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let goodbye_reason = Arc::new(StdMutex::new(RelayGoodbyeReason::Shutdown));
        let task = tokio::spawn(run_daemon_relay_supervisor(
            host,
            config,
            connected_tx,
            shutdown_rx,
            Arc::clone(&goodbye_reason),
        ));
        Self {
            connected_rx,
            shutdown_tx,
            goodbye_reason,
            task: Some(task),
        }
    }

    /// Return `true` iff the outbound daemon blind-relay WSS tunnel is currently connected.
    pub fn is_connected(&self) -> bool {
        *self.connected_rx.borrow()
    }

    /// Wait until the outbound daemon socket has connected and sent auth (bounded by `timeout`).
    pub async fn wait_connected(&mut self, timeout: Duration) -> bool {
        if *self.connected_rx.borrow() {
            return true;
        }
        let res = tokio::time::timeout(timeout, async {
            while self.connected_rx.changed().await.is_ok() {
                if *self.connected_rx.borrow() {
                    return true;
                }
            }
            false
        })
        .await;
        res.unwrap_or(false)
    }

    /// Shut down the outbound relay tunnel cleanly, emitting `RelayOp::Goodbye(reason)` before
    /// closing the WebSocket so watching clients immediately see `GracefulSleep` / `Upgrading` /
    /// `Offline` (ADR 0029).
    pub async fn shutdown_with_reason(mut self, reason: RelayGoodbyeReason) {
        if let Ok(mut guard) = self.goodbye_reason.lock() {
            *guard = reason;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Shut down the outbound relay tunnel cleanly with `RelayGoodbyeReason::Shutdown` and await
    /// task exit.
    pub async fn shutdown(self) {
        self.shutdown_with_reason(RelayGoodbyeReason::Shutdown)
            .await;
    }
}

impl Drop for RelayTunnelHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct DaemonStreamEntry {
    in_tx: mpsc::Sender<Vec<u8>>,
    outbound_credits: Arc<Semaphore>,
}

impl Drop for DaemonStreamEntry {
    fn drop(&mut self) {
        // Wake any task blocked on `outbound_credits.acquire().await` immediately on stream
        // close, error, overflow teardown, or relay disconnect!
        self.outbound_credits.close();
    }
}

async fn send_close_best_effort(out_tx: &mpsc::Sender<RelayFrame>, stream_id: u32) {
    let frame = RelayFrame::close(stream_id);
    if let Err(mpsc::error::TrySendError::Full(f)) = out_tx.try_send(frame) {
        let _ = tokio::time::timeout(Duration::from_millis(100), out_tx.send(f)).await;
    }
}

struct DaemonVirtualStream {
    stream_id: u32,
    in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<RelayFrame>,
    outbound_credits: Arc<Semaphore>,
    closed_sent: bool,
}

#[async_trait]
impl BinaryFrameTransport for DaemonVirtualStream {
    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError> {
        match self.in_rx.recv().await {
            Some(bytes) => {
                // Reliably replenish 1 flow-control credit to the peer after consuming a frame.
                let _ = self
                    .out_tx
                    .send(RelayFrame::credit(self.stream_id, 1))
                    .await;
                Ok(Some(bytes))
            }
            None => Ok(None),
        }
    }

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TunnelTransportError> {
        let permit = self
            .outbound_credits
            .acquire()
            .await
            .map_err(|_| TunnelTransportError::Closed)?;
        permit.forget();
        self.out_tx
            .send(RelayFrame::data(self.stream_id, data))
            .await
            .map_err(|_| TunnelTransportError::Closed)
    }

    async fn close_policy(&mut self) {
        if !self.closed_sent {
            self.closed_sent = true;
            send_close_best_effort(&self.out_tx, self.stream_id).await;
        }
        self.in_rx.close();
    }

    async fn close_normal(&mut self) {
        if !self.closed_sent {
            self.closed_sent = true;
            send_close_best_effort(&self.out_tx, self.stream_id).await;
        }
        self.in_rx.close();
    }
}

fn extract_slot_id_from_daemon_relay_url(relay_url: &str) -> Option<String> {
    let parsed = url::Url::parse(relay_url).ok()?;
    let rest = parsed.path().strip_prefix("/v1/relay/daemon/")?;
    let slot = rest.strip_suffix("/ws")?;
    if slot.is_empty() || slot.contains('/') {
        return None;
    }
    Some(slot.to_owned())
}

async fn run_daemon_relay_supervisor<H, S>(
    host: Arc<H>,
    config: RelayTunnelConfig,
    connected_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    goodbye_reason: Arc<StdMutex<RelayGoodbyeReason>>,
) where
    H: RelayHost<S> + 'static,
    S: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let relay_origin = match host.canonicalize_relay_origin(&config.relay_url) {
        Ok(origin) => origin,
        Err(err) => {
            warn!(
                url = %config.relay_url,
                error = %err,
                "refusing to connect blind-relay tunnel: invalid relay origin (fail-closed)"
            );
            let _ = connected_tx.send(false);
            return;
        }
    };
    // Fail-closed pre-flight validation of explicit `slot_claim_token` and daemon slot path BEFORE
    // opening any WebSocket so an unbound `RelayOp::Auth` can NEVER be transmitted.
    let explicit_claim_token = match config
        .auth_frame
        .as_ref()
        .and_then(|a| a.slot_claim_token.as_deref())
    {
        Some(tok) if tok.trim().is_empty() => {
            warn!(
                url = %config.relay_url,
                "refusing to connect blind-relay tunnel: empty slot_claim_token (fail-closed)"
            );
            let _ = connected_tx.send(false);
            return;
        }
        Some(tok) => Some(tok.to_owned()),
        None => None,
    };
    let parsed_slot_id = if explicit_claim_token.is_none() {
        match extract_slot_id_from_daemon_relay_url(&config.relay_url) {
            Some(slot) => Some(slot),
            None => {
                warn!(
                    url = %config.relay_url,
                    "refusing to connect blind-relay tunnel: URL missing /v1/relay/daemon/<slot>/ws path (fail-closed)"
                );
                let _ = connected_tx.send(false);
                return;
            }
        }
    } else {
        None
    };

    let mut backoff_ms = config.reconnect_base_backoff_ms.max(10);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let mut ws_cfg = WebSocketConfig::default();
        let max_wire = config
            .max_relay_frame_bytes
            .saturating_add(RELAY_HEADER_LEN);
        ws_cfg.max_message_size = Some(max_wire);
        ws_cfg.max_frame_size = Some(max_wire);

        let connect_res = tokio::select! {
            res = connect_ws_with_rustls_with_policy(
                &config.relay_url,
                &config.extra_headers,
                Some(ws_cfg),
                config.allow_loopback,
            ) => res,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let mut ws = match connect_res {
            Ok(stream) => {
                backoff_ms = config.reconnect_base_backoff_ms.max(10);
                stream
            }
            Err(err) => {
                debug!(url = %config.relay_url, error = %err, "relay daemon connect failed; backing off");
                let _ = connected_tx.send(false);
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                backoff_ms = backoff_ms
                    .saturating_mul(2)
                    .min(config.reconnect_max_backoff_ms.max(backoff_ms));
                continue;
            }
        };

        // Build mandatory first-frame `RelayOp::Auth` carrying the daemon-only origin-bound
        // HKDF-derived `slot_claim_token`. NEVER transmit an unbound `RelayOp::Auth` frame!
        let mut effective_auth = config.auth_frame.clone().unwrap_or_default();
        let resolved_claim = match explicit_claim_token.as_ref() {
            Some(tok) if !tok.trim().is_empty() => Ok(tok.clone()),
            Some(_) => Err("empty slot_claim_token".to_owned()),
            None => match parsed_slot_id.as_deref() {
                None => Err("missing daemon relay slot_id in URL".to_owned()),
                Some(slot_id) => host.derive_slot_claim_token(slot_id, &relay_origin).await,
            },
        };
        match resolved_claim {
            Ok(token) if !token.trim().is_empty() => {
                effective_auth.slot_claim_token = Some(token);
            }
            Ok(_) | Err(_) => {
                let err_msg = resolved_claim
                    .err()
                    .unwrap_or_else(|| "empty claim token".to_owned());
                warn!(
                    url = %config.relay_url,
                    error = %err_msg,
                    "closing blind-relay WebSocket without sending unbound RelayOp::Auth (fail-closed)"
                );
                let _ = ws.close(None).await;
                let _ = connected_tx.send(false);
                break;
            }
        }
        match RelayFrame::auth(&effective_auth).and_then(|f| f.encode(config.max_relay_frame_bytes))
        {
            Ok(bytes) => {
                if ws.send(Message::Binary(bytes.into())).await.is_err() {
                    continue;
                }
            }
            Err(err) => {
                warn!(error = %err, "failed to encode relay daemon Auth frame");
                break;
            }
        }

        info!(url = %config.relay_url, "outbound blind-relay WSS tunnel connected");
        let _ = connected_tx.send(true);

        run_daemon_relay_session(
            Arc::clone(&host),
            &config,
            &mut ws,
            &mut shutdown_rx,
            &goodbye_reason,
        )
        .await;

        let _ = connected_tx.send(false);
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
        backoff_ms = backoff_ms
            .saturating_mul(2)
            .min(config.reconnect_max_backoff_ms.max(backoff_ms));
    }
}

async fn run_daemon_relay_session<H, S>(
    host: Arc<H>,
    config: &RelayTunnelConfig,
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    goodbye_reason: &StdMutex<RelayGoodbyeReason>,
) where
    H: RelayHost<S> + 'static,
    S: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let out_cap = config
        .per_stream_queue_frames
        .saturating_mul(4)
        .clamp(64, 1024);
    let (out_tx, mut out_rx) = mpsc::channel::<RelayFrame>(out_cap);
    let streams: Arc<AsyncMutex<BTreeMap<u32, DaemonStreamEntry>>> =
        Arc::new(AsyncMutex::new(BTreeMap::new()));
    let mut stream_tasks: Vec<JoinHandle<()>> = Vec::new();
    let max_payload = config.max_relay_frame_bytes;

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    let reason = goodbye_reason
                        .lock()
                        .map(|g| *g)
                        .unwrap_or(RelayGoodbyeReason::Shutdown);
                    if let Ok(bytes) = RelayFrame::goodbye(reason).encode(max_payload) {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            ws.send(Message::Binary(bytes.into())),
                        )
                        .await;
                    }
                    let _ = tokio::time::timeout(Duration::from_millis(500), ws.close(None)).await;
                    // Complete the RFC 6455 close handshake (draining any in-flight frames such as
                    // `RelayOp::Close`) so dropping the TCP socket never emits TCP RST that could
                    // preempt delivery of the just-sent `RelayOp::Goodbye` frame on the server.
                    let _ = tokio::time::timeout(Duration::from_millis(500), async {
                        while let Some(msg) = ws.next().await {
                            if matches!(msg, Ok(Message::Close(_)) | Err(_)) {
                                break;
                            }
                        }
                    })
                    .await;
                    break;
                }
            }
            outbound = out_rx.recv() => {
                let Some(frame) = outbound else {
                    break;
                };
                match frame.encode(max_payload) {
                    Ok(bytes) => {
                        if ws.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "dropping oversized daemon relay outbound frame");
                    }
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = match RelayFrame::decode(&bytes, max_payload) {
                            Ok(f) => f,
                            Err(err) => {
                                debug!(error = %err, "malformed relay frame from coordinator; reconnecting");
                                break;
                            }
                        };
                        match frame.op {
                            RelayOp::Open => {
                                let mut map = streams.lock().await;
                                if map.len() >= config.max_concurrent_streams
                                    || map.contains_key(&frame.stream_id)
                                {
                                    drop(map);
                                    let _ = out_tx.try_send(RelayFrame::error(
                                        frame.stream_id,
                                        RelayErrorCode::StreamLimitExceeded,
                                        "daemon max_concurrent_streams reached",
                                    ));
                                    continue;
                                }
                                let (in_tx, in_rx) = mpsc::channel(config.per_stream_queue_frames);
                                let credits = Arc::new(Semaphore::new(config.initial_stream_credits as usize));
                                map.insert(
                                    frame.stream_id,
                                    DaemonStreamEntry {
                                        in_tx,
                                        outbound_credits: Arc::clone(&credits),
                                    },
                                );
                                drop(map);

                                let mut vstream = DaemonVirtualStream {
                                    stream_id: frame.stream_id,
                                    in_rx,
                                    out_tx: out_tx.clone(),
                                    outbound_credits: credits,
                                    closed_sent: false,
                                };
                                let h = Arc::clone(&host);
                                let streams_cleanup = Arc::clone(&streams);
                                let stream_id = frame.stream_id;
                                let first_payload = frame.payload;
                                let task_shutdown = shutdown_rx.clone();
                                stream_tasks.retain(|h| !h.is_finished());
                                stream_tasks.push(tokio::spawn(async move {
                                    match first_payload.first().copied() {
                                        Some(WIRE_TAG_NOISE_IK) => {
                                            let _ = serve_noise_ik_tunnel(
                                                Arc::clone(&h),
                                                h,
                                                &mut vstream,
                                                first_payload,
                                                None,
                                                Some(task_shutdown),
                                            )
                                            .await;
                                        }
                                        Some(WIRE_TAG_PAIR_SPAKE2) => {
                                            let _ = serve_web_pairing_stream(
                                                h,
                                                &mut vstream,
                                                first_payload,
                                                None,
                                            )
                                            .await;
                                        }
                                        _ => {
                                            vstream.close_policy().await;
                                        }
                                    }
                                    streams_cleanup.lock().await.remove(&stream_id);
                                }));
                            }
                            RelayOp::Data => {
                                let tx_opt = streams
                                    .lock()
                                    .await
                                    .get(&frame.stream_id)
                                    .map(|e| e.in_tx.clone());
                                if let Some(tx) = tx_opt
                                    && tx.try_send(frame.payload).is_err()
                                {
                                    streams.lock().await.remove(&frame.stream_id);
                                    let _ = out_tx.try_send(RelayFrame::error(
                                        frame.stream_id,
                                        RelayErrorCode::FlowControlExceeded,
                                        "daemon stream inbound queue full",
                                    ));
                                }
                            }
                            RelayOp::Credit => {
                                if let Ok(add) = RelayFrame::parse_credit(&frame.payload) {
                                    let sem_opt = streams
                                        .lock()
                                        .await
                                        .get(&frame.stream_id)
                                        .map(|e| Arc::clone(&e.outbound_credits));
                                    if let Some(sem) = sem_opt {
                                        let max_c = config.max_stream_credits as usize;
                                        let avail = sem.available_permits();
                                        let grant = (add as usize).min(max_c.saturating_sub(avail));
                                        if grant > 0 {
                                            sem.add_permits(grant);
                                        }
                                    }
                                }
                            }
                            RelayOp::Close | RelayOp::Error => {
                                streams.lock().await.remove(&frame.stream_id);
                            }
                            RelayOp::Auth
                            | RelayOp::WatchSlot
                            | RelayOp::SlotStatus
                            | RelayOp::Goodbye => {}
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if ws.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Ok(Message::Text(_))) | Some(Err(_)) | None => {
                        break;
                    }
                    Some(Ok(Message::Frame(_))) => {}
                }
            }
        }
    }

    streams.lock().await.clear();
    for h in stream_tasks {
        h.abort();
        let _ = h.await;
    }
}

// ============================================================================
// Reusable Multiplexed Relay Client (`RelayClient` + `RelayVirtualStream`)
// ============================================================================

struct ClientStreamEntry {
    in_tx: mpsc::Sender<Result<Vec<u8>, TunnelTransportError>>,
    outbound_credits: Arc<Semaphore>,
}

impl Drop for ClientStreamEntry {
    fn drop(&mut self) {
        self.outbound_credits.close();
    }
}

/// Reusable client multiplexer connecting to `/v1/relay/client/ws` (via `Connector::Rustls`) and
/// opening 1..N virtual E2EE streams targeting daemon `{slot}`s.
pub struct RelayClient {
    out_tx: mpsc::Sender<RelayFrame>,
    streams: Arc<AsyncMutex<BTreeMap<u32, ClientStreamEntry>>>,
    slot_status_tx: broadcast::Sender<(String, RelaySlotState, u64)>,
    next_stream_id: AtomicU32,
    initial_credits: u32,
    queue_frames: usize,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RelayClient {
    /// Connect to `wss://` `/v1/relay/client/ws` (strict production policy: `allow_loopback = false`),
    /// sending optional first-frame `Auth`.
    pub async fn connect(
        url: &str,
        auth_frame: Option<RelayAuthFrame>,
        extra_headers: &[(String, String)],
    ) -> Result<Self, TunnelTransportError> {
        Self::connect_with_policy(url, auth_frame, extra_headers, false).await
    }

    /// Connect to `/v1/relay/client/ws` with explicit loopback policy (`allow_loopback = true`
    /// permitted strictly in loopback integration tests).
    pub async fn connect_with_policy(
        url: &str,
        auth_frame: Option<RelayAuthFrame>,
        extra_headers: &[(String, String)],
        allow_loopback: bool,
    ) -> Result<Self, TunnelTransportError> {
        let max_payload = DEFAULT_MAX_RELAY_FRAME_BYTES;
        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(max_payload + RELAY_HEADER_LEN);
        ws_cfg.max_frame_size = Some(max_payload + RELAY_HEADER_LEN);

        let mut ws =
            connect_ws_with_rustls_with_policy(url, extra_headers, Some(ws_cfg), allow_loopback)
                .await?;
        if let Some(auth) = auth_frame {
            let encoded = RelayFrame::auth(&auth)
                .and_then(|f| f.encode(max_payload))
                .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
            ws.send(Message::Binary(encoded.into()))
                .await
                .map_err(|e| TunnelTransportError::Io(e.to_string()))?;
        }

        let (out_tx, mut out_rx) = mpsc::channel::<RelayFrame>(256);
        let out_tx_bg = out_tx.clone();
        let streams: Arc<AsyncMutex<BTreeMap<u32, ClientStreamEntry>>> =
            Arc::new(AsyncMutex::new(BTreeMap::new()));
        let streams_bg = Arc::clone(&streams);
        let (slot_status_tx, _) = broadcast::channel(64);
        let slot_status_tx_bg = slot_status_tx.clone();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            let _ = ws.close(None).await;
                            break;
                        }
                    }
                    outbound = out_rx.recv() => {
                        let Some(frame) = outbound else {
                            let _ = ws.close(None).await;
                            break;
                        };
                        if let Ok(bytes) = frame.encode(max_payload)
                            && ws.send(Message::Binary(bytes.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    incoming = ws.next() => {
                        match incoming {
                            Some(Ok(Message::Binary(bytes))) => {
                                let Ok(frame) = RelayFrame::decode(&bytes, max_payload) else {
                                    break;
                                };
                                match frame.op {
                                    RelayOp::Data => {
                                        let tx_opt = streams_bg
                                            .lock()
                                            .await
                                            .get(&frame.stream_id)
                                            .map(|e| e.in_tx.clone());
                                        if let Some(tx) = tx_opt
                                            && tx.try_send(Ok(frame.payload)).is_err()
                                        {
                                            // NEVER silently drop an encrypted ciphertext frame
                                            // (which would desync AEAD nonces): tear down the
                                            // stream fail-closed and notify the relay.
                                            streams_bg.lock().await.remove(&frame.stream_id);
                                            let _ = out_tx_bg.try_send(RelayFrame::close(frame.stream_id));
                                        }
                                    }
                                    RelayOp::Credit => {
                                        if let Ok(add) = RelayFrame::parse_credit(&frame.payload) {
                                            let sem_opt = streams_bg
                                                .lock()
                                                .await
                                                .get(&frame.stream_id)
                                                .map(|e| Arc::clone(&e.outbound_credits));
                                            if let Some(sem) = sem_opt {
                                                let max_c = DEFAULT_RELAY_MAX_CREDITS as usize;
                                                let avail = sem.available_permits();
                                                let grant = (add as usize).min(max_c.saturating_sub(avail));
                                                if grant > 0 {
                                                    sem.add_permits(grant);
                                                }
                                            }
                                        }
                                    }
                                    RelayOp::Error => {
                                        if let Some(entry) = streams_bg.lock().await.remove(&frame.stream_id) {
                                            let msg = RelayFrame::parse_error(&frame.payload)
                                                .map(|(c, m)| format!("{c:?}: {m}"))
                                                .unwrap_or_else(|_| "relay error".to_owned());
                                            let _ = entry.in_tx.try_send(Err(TunnelTransportError::Protocol(msg)));
                                        }
                                    }
                                    RelayOp::Close => {
                                        streams_bg.lock().await.remove(&frame.stream_id);
                                    }
                                    RelayOp::SlotStatus => {
                                        if let Ok(parsed) =
                                            RelayFrame::parse_slot_status(&frame.payload)
                                        {
                                            let _ = slot_status_tx_bg.send(parsed);
                                        }
                                    }
                                    RelayOp::Open
                                    | RelayOp::Auth
                                    | RelayOp::WatchSlot
                                    | RelayOp::Goodbye => {}
                                }
                            }
                            Some(Ok(Message::Ping(data))) => {
                                if ws.send(Message::Pong(data)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Pong(_))) => {}
                            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                            _ => break,
                        }
                    }
                }
            }
            streams_bg.lock().await.clear();
        });

        Ok(Self {
            out_tx,
            streams,
            slot_status_tx,
            next_stream_id: AtomicU32::new(1),
            initial_credits: DEFAULT_RELAY_INITIAL_CREDITS,
            queue_frames: DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES,
            shutdown_tx,
            task,
        })
    }

    /// Allocate a client-side virtual stream targeting `slot_id`.
    ///
    /// The first `send_binary` call on the returned [`RelayVirtualStream`] emits the 0-RTT
    /// `RelayOp::Open` frame carrying `[slot_len || slot_utf8 || first_frame]`; subsequent calls
    /// emit credit-gated `RelayOp::Data` frames.
    pub async fn prepare_stream(&self, slot_id: impl Into<String>) -> RelayVirtualStream {
        let mut sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        if sid == 0 {
            sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        }
        let (in_tx, in_rx) = mpsc::channel(self.queue_frames);
        let outbound_credits = Arc::new(Semaphore::new(self.initial_credits as usize));
        self.streams.lock().await.insert(
            sid,
            ClientStreamEntry {
                in_tx,
                outbound_credits: Arc::clone(&outbound_credits),
            },
        );
        RelayVirtualStream {
            stream_id: sid,
            pending_open_slot: Some(slot_id.into()),
            in_rx,
            out_tx: self.out_tx.clone(),
            outbound_credits,
            closed_sent: false,
        }
    }

    /// Subscribe to live [`RelayOp::SlotStatus`] notifications received by this [`RelayClient`].
    pub fn subscribe_slot_status(&self) -> broadcast::Receiver<(String, RelaySlotState, u64)> {
        self.slot_status_tx.subscribe()
    }

    /// Send a `RelayOp::WatchSlot` frame to observe live slot liveness transitions (`Online`,
    /// `GracefulSleep`, `Upgrading`, `Offline`) (ADR 0029).
    pub async fn watch_slots(&self, slots: &[&str]) -> Result<(), TunnelTransportError> {
        let frame = RelayFrame::watch_slots(slots)
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
        self.out_tx
            .send(frame)
            .await
            .map_err(|_| TunnelTransportError::Closed)
    }

    pub async fn close(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Client-side virtual stream implementing [`BinaryFrameTransport`] over a multiplexed
/// [`RelayClient`] socket.
pub struct RelayVirtualStream {
    stream_id: u32,
    pending_open_slot: Option<String>,
    in_rx: mpsc::Receiver<Result<Vec<u8>, TunnelTransportError>>,
    out_tx: mpsc::Sender<RelayFrame>,
    outbound_credits: Arc<Semaphore>,
    closed_sent: bool,
}

impl RelayVirtualStream {
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

#[async_trait]
impl BinaryFrameTransport for RelayVirtualStream {
    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError> {
        match self.in_rx.recv().await {
            Some(Ok(bytes)) => {
                let _ = self
                    .out_tx
                    .send(RelayFrame::credit(self.stream_id, 1))
                    .await;
                Ok(Some(bytes))
            }
            Some(Err(err)) => Err(err),
            None => Ok(None),
        }
    }

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TunnelTransportError> {
        if let Some(slot_id) = self.pending_open_slot.take() {
            let open = RelayFrame::open_client(self.stream_id, &slot_id, &data)
                .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
            return self
                .out_tx
                .send(open)
                .await
                .map_err(|_| TunnelTransportError::Closed);
        }
        let permit = self
            .outbound_credits
            .acquire()
            .await
            .map_err(|_| TunnelTransportError::Closed)?;
        permit.forget();
        self.out_tx
            .send(RelayFrame::data(self.stream_id, data))
            .await
            .map_err(|_| TunnelTransportError::Closed)
    }

    async fn close_policy(&mut self) {
        if !self.closed_sent {
            self.closed_sent = true;
            send_close_best_effort(&self.out_tx, self.stream_id).await;
        }
        self.in_rx.close();
    }

    async fn close_normal(&mut self) {
        if !self.closed_sent {
            self.closed_sent = true;
            send_close_best_effort(&self.out_tx, self.stream_id).await;
        }
        self.in_rx.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustls_client_config_with_webpki_roots_initializes_without_panic() {
        let cfg = build_rustls_client_config().expect("build rustls ClientConfig with ring+webpki");
        // Verify Connector::Rustls constructs cleanly from the config.
        let _connector = Connector::Rustls(cfg);
    }
}
