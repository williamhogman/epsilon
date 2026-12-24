//! Outbound Blind-Relay WSS Tunnel (`RelayTunnelHandle`) with `Connector::Rustls`, plus reusable
//! [`RelayClient`] / [`RelayVirtualStream`] multiplexers (`PR-08`, ADR 0027).
//!
//! Uses `rustls 0.23` (`ring` provider explicitly configured via `builder_with_provider`) +
//! `webpki-roots 1.0` + `tokio-rustls 0.26` + `tokio_tungstenite::Connector::Rustls` with ZERO
//! new external crates added to `Cargo.lock`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_coord::{
    DEFAULT_MAX_RELAY_FRAME_BYTES, DEFAULT_RELAY_INITIAL_CREDITS, DEFAULT_RELAY_MAX_CREDITS,
    DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES, RELAY_HEADER_LEN, RelayAuthFrame, RelayErrorCode,
    RelayFrame, RelayOp,
};
use epsilon_core::{CoreError, CoreResult};
use epsilon_crypto::{WIRE_TAG_NOISE_IK, WIRE_TAG_PAIR_SPAKE2};
use futures::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};

use crate::noise_tunnel::{BinaryFrameTransport, TunnelTransportError, serve_noise_ik_tunnel};
use crate::state::DaemonState;
use crate::web_pairing::serve_web_pairing_stream;

/// Build a production `rustls::ClientConfig` with `webpki-roots` and an explicit `ring`
/// `CryptoProvider` so WSS connections work out of the box without panicking if no global default
/// crypto provider was installed.
pub fn build_rustls_client_config() -> CoreResult<Arc<rustls::ClientConfig>> {
    // Workspace `Cargo.lock` locks `rustls 0.23` with the `ring` crypto provider (zero new crates).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| CoreError::InvalidState(format!("rustls protocol versions failed: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Connect a WebSocket client to a `ws://` or `wss://` URL using [`Connector::Rustls`].
pub async fn connect_ws_with_rustls(
    url: &str,
    extra_headers: &[(String, String)],
    ws_config: Option<WebSocketConfig>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, TunnelTransportError> {
    let tls_cfg =
        build_rustls_client_config().map_err(|e| TunnelTransportError::Io(e.to_string()))?;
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
    let (ws, _resp) = tokio_tungstenite::connect_async_tls_with_config(
        req,
        ws_config,
        true,
        Some(Connector::Rustls(tls_cfg)),
    )
    .await
    .map_err(|e| TunnelTransportError::Io(format!("WebSocket connect '{url}' failed: {e}")))?;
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
}

/// Handle to a running outbound daemon blind-relay supervisor task.
pub struct RelayTunnelHandle {
    connected_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RelayTunnelHandle {
    /// Spawn the outbound blind-relay WSS supervisor bound to `state`.
    pub fn spawn(state: Arc<DaemonState>, config: RelayTunnelConfig) -> Self {
        let (connected_tx, connected_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_daemon_relay_supervisor(
            state,
            config,
            connected_tx,
            shutdown_rx,
        ));
        Self {
            connected_rx,
            shutdown_tx,
            task,
        }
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

    /// Shut down the outbound relay tunnel cleanly and await task exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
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

async fn run_daemon_relay_supervisor(
    state: Arc<DaemonState>,
    config: RelayTunnelConfig,
    connected_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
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
            res = connect_ws_with_rustls(&config.relay_url, &config.extra_headers, Some(ws_cfg)) => res,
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

        // Build mandatory first-frame `RelayOp::Auth` carrying the daemon-only HKDF-derived
        // `slot_claim_token` (proving slot ownership to the blind relay without exposing PeerId or
        // static pubkey) merged with any configured Private/Open auth fields.
        let mut effective_auth = config.auth_frame.clone().unwrap_or_default();
        if effective_auth.slot_claim_token.is_none()
            && let Some(slot_id) = extract_slot_id_from_daemon_relay_url(&config.relay_url)
            && let Ok(tunnel_key) = state.load_or_generate_tunnel_x25519_key().await
        {
            let claim = crate::mesh_rpc::derive_daemon_relay_claim_token(&tunnel_key, &slot_id);
            effective_auth.slot_claim_token = Some((*claim).clone());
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

        run_daemon_relay_session(Arc::clone(&state), &config, &mut ws, &mut shutdown_rx).await;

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

async fn run_daemon_relay_session(
    state: Arc<DaemonState>,
    config: &RelayTunnelConfig,
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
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
                    let _ = ws.close(None).await;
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
                                let st = Arc::clone(&state);
                                let streams_cleanup = Arc::clone(&streams);
                                let stream_id = frame.stream_id;
                                let first_payload = frame.payload;
                                let task_shutdown = shutdown_rx.clone();
                                stream_tasks.retain(|h| !h.is_finished());
                                stream_tasks.push(tokio::spawn(async move {
                                    match first_payload.first().copied() {
                                        Some(WIRE_TAG_NOISE_IK) => {
                                            let _ = serve_noise_ik_tunnel(
                                                st,
                                                &mut vstream,
                                                first_payload,
                                                None,
                                                Some(task_shutdown),
                                            )
                                            .await;
                                        }
                                        Some(WIRE_TAG_PAIR_SPAKE2) => {
                                            let _ = serve_web_pairing_stream(
                                                st,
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
                            RelayOp::Auth => {}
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
    next_stream_id: AtomicU32,
    initial_credits: u32,
    queue_frames: usize,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RelayClient {
    /// Connect to `ws://` or `wss://` `/v1/relay/client/ws`, sending optional first-frame `Auth`.
    pub async fn connect(
        url: &str,
        auth_frame: Option<RelayAuthFrame>,
        extra_headers: &[(String, String)],
    ) -> Result<Self, TunnelTransportError> {
        let max_payload = DEFAULT_MAX_RELAY_FRAME_BYTES;
        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(max_payload + RELAY_HEADER_LEN);
        ws_cfg.max_frame_size = Some(max_payload + RELAY_HEADER_LEN);

        let mut ws = connect_ws_with_rustls(url, extra_headers, Some(ws_cfg)).await?;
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
                                    RelayOp::Open | RelayOp::Auth => {}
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
