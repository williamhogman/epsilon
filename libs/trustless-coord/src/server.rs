//! HTTP/1.1 + WebSocket server for `epsilon-coord` built over `hyper` 1 and `tokio-tungstenite`
//! (ADR 0027).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mesh_crypto::Clock;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tracing::warn;

use crate::auth::{
    CertVerifier, MeshCaCertVerifier, RateLimiter, SpentPowCache, authorize_request_with_pow_cache,
};
use crate::blobs::BlobStore;
use crate::config::OpenModeConfig;
use crate::config::{CoordServerConfig, CoordServerInfo, HostingMode, extract_client_ip};
use crate::directory::{
    BatchDirectoryRequest, DirectoryStore, NodeAnnouncement, SealedDirectoryRecord,
};
use crate::discovery::{WELL_KNOWN_EPSILON_VERSION, WellKnownEpsilonDoc};
use crate::error::{CoordError, CoordResult};
use crate::mailbox::{MailboxEnvelopeInput, MailboxStore, StoredMailboxItem, validate_mailbox_id};
use crate::pairing::{
    CreatePairSlotRequest, PairingBroker, SubmitPairAttemptRequest, SubmitPairConfirmRequest,
};
#[cfg(feature = "client")]
use crate::push::HttpPushDispatcher;
#[cfg(not(feature = "client"))]
use crate::push::NoopPushDispatcher;
use crate::push::{
    DispatchOutcome, PushDispatcher, PushStore, RegisterPushTopicRequest, TriggerPlan,
    TriggerPushRequest, TriggerPushResponse,
};
use crate::relay::{
    RelayAuthFrame, RelayFrame, RelayHub, RelayOp, check_relay_upgrade_headers,
    parse_claim_token_header, parse_named_claim_token_header, serve_relay_client_ws,
    serve_relay_daemon_ws, verify_relay_auth_frame,
};
use crate::snapshot::{SealedSnapshotRecord, SnapshotStore};
use crate::ui_static::{RELAY_CLIENT_WS_PATH, UiStaticBundle};

const MAX_LONG_POLL_WAIT_MS: u64 = 30_000;

struct SharedState {
    config: CoordServerConfig,
    cert_verifier: Arc<dyn CertVerifier>,
    clock: Arc<dyn Clock>,
    rate_limiter: Mutex<RateLimiter>,
    spent_pow: Arc<Mutex<SpentPowCache>>,
    directory: Mutex<DirectoryStore>,
    pairing: Mutex<PairingBroker>,
    mailbox: Mutex<MailboxStore>,
    snapshots: Mutex<SnapshotStore>,
    blobs: Mutex<BlobStore>,
    push: Mutex<PushStore>,
    push_dispatcher: Arc<dyn PushDispatcher>,
    relay_hub: Arc<RelayHub>,
    ui_bundle: Option<Arc<UiStaticBundle>>,
    well_known_json: Option<Bytes>,
    shutdown_tx: broadcast::Sender<()>,
}

/// Running handle for a `trustless-coord` server instance.
pub struct CoordServerHandle {
    addr: SocketAddr,
    relay_hub: Arc<RelayHub>,
    shutdown_tx: broadcast::Sender<()>,
    task: JoinHandle<()>,
}

impl CoordServerHandle {
    /// Bind and start a coordinator server on `config.bind_addr` using the default
    /// [`MeshCaCertVerifier`] configured with `config.brand.crypto_domain`.
    pub async fn bind(config: CoordServerConfig, clock: Arc<dyn Clock>) -> CoordResult<Self> {
        let cert_verifier: Arc<dyn CertVerifier> =
            Arc::new(MeshCaCertVerifier::with_domain(config.brand.crypto_domain));
        Self::bind_with_cert_verifier(config, clock, cert_verifier).await
    }

    /// Bind and start a coordinator server on `config.bind_addr` using a custom [`CertVerifier`].
    pub async fn bind_with_cert_verifier(
        config: CoordServerConfig,
        clock: Arc<dyn Clock>,
        cert_verifier: Arc<dyn CertVerifier>,
    ) -> CoordResult<Self> {
        let dispatcher = default_push_dispatcher(&config, Arc::clone(&clock))?;
        Self::bind_with_cert_verifier_and_push_dispatcher(config, clock, cert_verifier, dispatcher)
            .await
    }

    /// Bind and start a coordinator server with an explicit [`PushDispatcher`] implementation.
    pub async fn bind_with_push_dispatcher(
        config: CoordServerConfig,
        clock: Arc<dyn Clock>,
        push_dispatcher: Arc<dyn PushDispatcher>,
    ) -> CoordResult<Self> {
        let cert_verifier: Arc<dyn CertVerifier> =
            Arc::new(MeshCaCertVerifier::with_domain(config.brand.crypto_domain));
        Self::bind_with_cert_verifier_and_push_dispatcher(
            config,
            clock,
            cert_verifier,
            push_dispatcher,
        )
        .await
    }

    /// Bind and start a coordinator server with custom [`CertVerifier`] and [`PushDispatcher`].
    pub async fn bind_with_cert_verifier_and_push_dispatcher(
        config: CoordServerConfig,
        clock: Arc<dyn Clock>,
        cert_verifier: Arc<dyn CertVerifier>,
        push_dispatcher: Arc<dyn PushDispatcher>,
    ) -> CoordResult<Self> {
        config.validate()?;
        let well_known_coords = config.effective_well_known_coords()?;
        let well_known_json = if well_known_coords.is_empty() {
            None
        } else {
            let doc = WellKnownEpsilonDoc {
                v: WELL_KNOWN_EPSILON_VERSION,
                coords: well_known_coords,
            };
            let encoded =
                serde_json::to_vec(&doc).map_err(|e| CoordError::Serialization(e.to_string()))?;
            Some(Bytes::from(encoded))
        };
        let ui_bundle = match config.ui_serve.dir.as_deref() {
            Some(dir) => Some(Arc::new(UiStaticBundle::load_from_dir_with_brand(
                dir,
                &config.ui_serve,
                &config.brand,
            )?)),
            None => None,
        };
        let now_ms = clock.now_ms();
        let mailbox_store = MailboxStore::open(
            config.mailbox_limits.clone(),
            config.storage_path.clone(),
            now_ms,
        )?;
        let snapshot_store = SnapshotStore::open(
            config.snapshot_limits.clone(),
            config.snapshot_storage_dir.clone(),
            now_ms,
        )?;
        let blob_store = BlobStore::open(
            config.blob_limits.clone(),
            config.blob_storage_dir.clone(),
            now_ms,
        )?;
        let listener = TcpListener::bind(config.bind_addr).await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, _) = broadcast::channel(8);
        let max_connections = config.max_connections;
        let conn_semaphore = Arc::new(Semaphore::new(max_connections));

        let push_store = PushStore::new(config.push_limits.clone(), &config.push);
        let relay_hub = Arc::new(RelayHub::new(config.relay_limits.clone()));
        let state = Arc::new(SharedState {
            directory: Mutex::new(DirectoryStore::new(config.directory_limits.clone())),
            pairing: Mutex::new(PairingBroker::new(config.pairing_limits.clone())),
            mailbox: Mutex::new(mailbox_store),
            snapshots: Mutex::new(snapshot_store),
            blobs: Mutex::new(blob_store),
            push: Mutex::new(push_store),
            push_dispatcher,
            relay_hub: Arc::clone(&relay_hub),
            ui_bundle,
            well_known_json,
            rate_limiter: Mutex::new(RateLimiter::default()),
            spent_pow: Arc::new(Mutex::new(SpentPowCache::default())),
            config,
            cert_verifier,
            clock,
            shutdown_tx: shutdown_tx.clone(),
        });

        let mut accept_shutdown_rx = shutdown_tx.subscribe();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown_rx.recv() => {
                        break;
                    }
                    accepted = listener.accept() => {
                        let (stream, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(error = %err, "coord accept error");
                                continue;
                            }
                        };
                        let permit = match Arc::clone(&conn_semaphore).try_acquire_owned() {
                            Ok(permit) => Arc::new(permit),
                            Err(_) => {
                                warn!(
                                    peer = %peer_addr,
                                    max_connections,
                                    "coord max_connections reached; rejecting connection"
                                );
                                drop(stream);
                                continue;
                            }
                        };
                        let conn_state = Arc::clone(&state);
                        let mut conn_shutdown = state.shutdown_tx.subscribe();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc_permit = Arc::clone(&permit);
                            let svc = service_fn(move |req| {
                                handle_request(
                                    Arc::clone(&conn_state),
                                    peer_addr,
                                    Arc::clone(&svc_permit),
                                    req,
                                )
                            });
                            let conn = http1::Builder::new()
                                .serve_connection(io, svc)
                                .with_upgrades();
                            tokio::pin!(conn);
                            tokio::select! {
                                res = &mut conn => {
                                    if let Err(err) = res {
                                        tracing::debug!(error = %err, "coord HTTP connection ended");
                                    }
                                }
                                _ = conn_shutdown.recv() => {
                                    conn.as_mut().graceful_shutdown();
                                }
                            }
                            drop(permit);
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            relay_hub,
            shutdown_tx,
            task,
        })
    }

    /// Return the actual bound socket address (useful when binding `127.0.0.1:0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Return the number of currently active blind-relay streams in the hub.
    pub fn active_relay_streams(&self) -> usize {
        self.relay_hub.active_stream_count()
    }

    /// Return the `http://...` base URL of this server.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Return the `ws://...` URL for a given path (e.g. `/v1/relay/client/ws`).
    pub fn ws_url(&self, path: &str) -> String {
        format!("ws://{}{path}", self.addr)
    }

    /// Gracefully shut down the server and await its accept loop.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.task.await;
    }
}

type Resp = Response<Full<Bytes>>;

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Resp {
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(encoded)))
        .expect("valid HTTP response")
}

fn public_cors_options_response() -> Resp {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, HEAD, OPTIONS")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::new()))
        .expect("valid HTTP response")
}

fn public_info_json_response<T: Serialize>(body: &T, head_only: bool) -> Resp {
    let encoded = if head_only {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec())
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Full::new(Bytes::from(encoded)))
        .expect("valid HTTP response")
}

fn well_known_json_response(payload: &Bytes, head_only: bool) -> Resp {
    let body = if head_only {
        Bytes::new()
    } else {
        payload.clone()
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Full::new(body))
        .expect("valid HTTP response")
}

fn error_response(err: &CoordError) -> Resp {
    let status = match err {
        CoordError::InvalidInput(_)
        | CoordError::InvalidSignature(_)
        | CoordError::IdentityMismatch { .. }
        | CoordError::InvalidPakePoint
        | CoordError::InvalidPin(_)
        | CoordError::Serialization(_) => StatusCode::BAD_REQUEST,
        CoordError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        CoordError::InvalidPow(_) => StatusCode::FORBIDDEN,
        CoordError::NotFound | CoordError::SlotNotFound => StatusCode::NOT_FOUND,
        CoordError::EpochRollback { .. }
        | CoordError::CausalChainBroken(_)
        | CoordError::EquivocationDetected { .. } => StatusCode::CONFLICT,
        CoordError::SlotBurned | CoordError::SlotCompleted | CoordError::SlotExpired => {
            StatusCode::GONE
        }
        CoordError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        CoordError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        CoordError::QuotaExceeded(_) => StatusCode::INSUFFICIENT_STORAGE,
        CoordError::Expired { .. } => StatusCode::GONE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let payload = serde_json::json!({ "error": err.to_string() });
    json_response(status, &payload)
}

fn parse_query_str<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn parse_query_u64(query: Option<&str>, key: &str) -> Option<u64> {
    parse_query_str(query, key)?.parse::<u64>().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairPollExpect {
    AnyActivity,
    HostConfirm,
    JoinerConfirm,
    JoinerAttempt,
}

impl PairPollExpect {
    fn parse(raw: Option<&str>) -> CoordResult<Self> {
        match raw {
            None => Ok(Self::AnyActivity),
            Some("host_confirm") => Ok(Self::HostConfirm),
            Some("joiner_confirm") => Ok(Self::JoinerConfirm),
            Some("joiner_attempt") => Ok(Self::JoinerAttempt),
            Some(other) => Err(CoordError::InvalidInput(format!(
                "invalid pair poll expect '{other}' (expected host_confirm|joiner_confirm|joiner_attempt)"
            ))),
        }
    }

    fn is_satisfied(self, snap: &crate::pairing::PairSlotPollResponse) -> bool {
        if snap.status != crate::pairing::SlotStatus::Open {
            return true;
        }
        match self {
            Self::AnyActivity => {
                snap.joiner_p_b_b64.is_some()
                    || snap.host_confirm.is_some()
                    || snap.joiner_confirm.is_some()
            }
            Self::HostConfirm => snap.host_confirm.is_some(),
            Self::JoinerConfirm => snap.joiner_confirm.is_some(),
            Self::JoinerAttempt => snap.joiner_p_b_b64.is_some(),
        }
    }
}

async fn read_body_limited(req: Request<Incoming>, max_bytes: usize) -> CoordResult<Bytes> {
    let limited = Limited::new(req.into_body(), max_bytes);
    let collected = limited
        .collect()
        .await
        .map_err(|_| CoordError::PayloadTooLarge)?;
    Ok(collected.to_bytes())
}

fn default_push_dispatcher(
    config: &CoordServerConfig,
    clock: Arc<dyn Clock>,
) -> CoordResult<Arc<dyn PushDispatcher>> {
    #[cfg(feature = "client")]
    {
        Ok(Arc::new(HttpPushDispatcher::from_config(
            &config.push,
            clock,
        )?))
    }
    #[cfg(not(feature = "client"))]
    {
        let _ = (config, clock);
        Ok(Arc::new(NoopPushDispatcher))
    }
}

fn build_server_info(cfg: &CoordServerConfig) -> CoordServerInfo {
    let (
        pow_difficulty_bits,
        pow_ttl_ms,
        pow_large_body_threshold_bytes,
        pow_large_body_extra_bits,
    ) = match &cfg.hosting_mode {
        HostingMode::Open(o) => (
            Some(o.pow_difficulty_bits),
            Some(o.pow_ttl_ms),
            (o.pow_large_body_extra_bits > 0).then_some(o.pow_large_body_threshold_bytes),
            (o.pow_large_body_extra_bits > 0).then_some(o.pow_large_body_extra_bits),
        ),
        HostingMode::Private(_) => (None, None, None, None),
    };
    CoordServerInfo {
        protocol_version: cfg.brand.protocol_version.to_owned(),
        hosting_mode: cfg.hosting_mode.label().to_owned(),
        pow_difficulty_bits,
        pow_ttl_ms,
        pow_large_body_threshold_bytes,
        pow_large_body_extra_bits,
        relay: cfg.relay.clone(),
        max_envelope_bytes: cfg.mailbox_limits.max_envelope_bytes,
        max_mailbox_ttl_ms: cfg.mailbox_limits.max_ttl_ms,
        max_pair_attempts: cfg.pairing_limits.max_pin_attempts,
        ui_hosted: cfg.ui_serve.dir.is_some(),
        relay_ws_path: RELAY_CLIENT_WS_PATH.to_owned(),
        push_capabilities: PushStore::capabilities(&cfg.push).ok(),
    }
}

fn check_static_ui_rate_limit(
    state: &SharedState,
    peer_addr: SocketAddr,
    headers: &HeaderMap,
    now_ms: u64,
) -> CoordResult<()> {
    let (capacity, refill_per_sec) = match &state.config.hosting_mode {
        HostingMode::Open(open_cfg) => (
            open_cfg.rate_limit_capacity,
            open_cfg.rate_limit_refill_per_sec,
        ),
        HostingMode::Private(_) => {
            let defaults = OpenModeConfig::default();
            (
                defaults.rate_limit_capacity,
                defaults.rate_limit_refill_per_sec,
            )
        }
    };
    let client_key =
        extract_client_ip(peer_addr, headers, state.config.trust_forwarded_for).to_string();
    let mut limiter = state
        .rate_limiter
        .lock()
        .map_err(|_| CoordError::Transport("rate limiter lock poisoned".to_owned()))?;
    limiter.check(&client_key, capacity, refill_per_sec, now_ms)
}

fn check_auth(
    state: &SharedState,
    peer_addr: SocketAddr,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
    body: &[u8],
    now_ms: u64,
) -> CoordResult<String> {
    let client_key =
        extract_client_ip(peer_addr, headers, state.config.trust_forwarded_for).to_string();
    let mut limiter = state
        .rate_limiter
        .lock()
        .map_err(|_| CoordError::Transport("rate limiter lock poisoned".to_owned()))?;
    let mut spent_pow = state
        .spent_pow
        .lock()
        .map_err(|_| CoordError::Transport("spent PoW lock poisoned".to_owned()))?;
    authorize_request_with_pow_cache(
        &state.config.hosting_mode,
        &state.config.brand,
        state.cert_verifier.as_ref(),
        &mut limiter,
        Some(&mut spent_pow),
        &client_key,
        headers,
        method.as_str(),
        path,
        body,
        now_ms,
    )?;
    Ok(client_key)
}

async fn handle_request(
    state: Arc<SharedState>,
    peer_addr: SocketAddr,
    conn_permit: Arc<OwnedSemaphorePermit>,
    req: Request<Incoming>,
) -> Result<Resp, std::convert::Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let headers = req.headers().clone();
    let now_ms = state.clock.now_ms();

    // Public server capability advertisement: always accessible without auth so clients can
    // discover relay URLs, hosting mode, and PoW parameters. Wildcard CORS is strictly restricted
    // to unauthenticated read-only `/v1/info` and `/.well-known/epsilon.json`.
    if path == "/v1/info" {
        if method == Method::OPTIONS {
            return Ok(public_cors_options_response());
        }
        if method == Method::GET || method == Method::HEAD {
            let info = build_server_info(&state.config);
            return Ok(public_info_json_response(&info, method == Method::HEAD));
        }
    }

    // Static bare-domain discovery document (`GET /.well-known/epsilon.json`): serves strictly
    // `{"v":1,"coords":[...]}` when configured via `--public-domain` or `--well-known-coord`,
    // otherwise fail-closed `404`.
    if path == state.config.brand.well_known_path {
        if let Err(err) = check_static_ui_rate_limit(&state, peer_addr, &headers, now_ms) {
            return Ok(error_response(&err));
        }
        if let Some(ref payload) = state.well_known_json {
            if method == Method::OPTIONS {
                return Ok(public_cors_options_response());
            }
            if method == Method::GET || method == Method::HEAD {
                return Ok(well_known_json_response(payload, method == Method::HEAD));
            }
        }
        return Ok(error_response(&CoordError::NotFound));
    }

    // Non-`/v1/*` routes: fail-closed `404` when `--serve-ui` is disabled, or serve strictly
    // allowlisted pre-loaded static PWA assets when enabled. Static UI `GET`/`HEAD` routes
    // bypass Private-mode `X-Epsilon-*` request-header auth (browsers cannot attach custom
    // headers to page/script/WASM loads) while still enforcing `max_connections` + `RateLimiter`.
    if !path.starts_with("/v1/") {
        if let Err(err) = check_static_ui_rate_limit(&state, peer_addr, &headers, now_ms) {
            return Ok(error_response(&err));
        }
        if let Some(ref ui_bundle) = state.ui_bundle
            && let Some(resp) = ui_bundle.serve_request(&method, &path, &headers)
        {
            return Ok(resp);
        }
        return Ok(error_response(&CoordError::NotFound));
    }

    // WebSocket upgrade route: `GET /v1/mailbox/{mailbox_id}/ws?after_seq=<N>`
    // Supports BOTH native HTTP upgrade auth headers AND browser first-frame JSON `Auth` (ADR 0029).
    if method == Method::GET
        && let Some(rest) = path.strip_prefix("/v1/mailbox/")
        && let Some(mailbox_id) = rest.strip_suffix("/ws")
    {
        return Ok(handle_mailbox_ws_upgrade(
            state,
            peer_addr,
            req,
            mailbox_id.to_owned(),
            path,
            query.as_deref(),
            now_ms,
            conn_permit,
        ));
    }

    // Blind E2EE WSS Stream Relay routes:
    //   GET /v1/relay/daemon/{slot}/ws
    //   GET /v1/relay/client/ws
    if method == Method::GET
        && let Some(rest) = path.strip_prefix("/v1/relay/daemon/")
        && let Some(slot_id) = rest.strip_suffix("/ws")
    {
        return Ok(handle_relay_daemon_ws_upgrade(
            state,
            peer_addr,
            req,
            slot_id.to_owned(),
            path,
            now_ms,
            conn_permit,
        ));
    }
    if method == Method::GET && path == "/v1/relay/client/ws" {
        return Ok(handle_relay_client_ws_upgrade(
            state,
            peer_addr,
            req,
            path,
            now_ms,
            conn_permit,
        ));
    }

    // Read body (bounded) before Private mode auth so body SHA-256 can be verified.
    // `PUT /v1/blobs/*` carries raw encrypted STREAM chunks bounded by `blob_limits.max_chunk_bytes`.
    let max_body_limit = if method == Method::PUT && path.starts_with("/v1/blobs/") {
        state
            .config
            .max_body_bytes
            .max(state.config.blob_limits.max_chunk_bytes)
    } else {
        state.config.max_body_bytes
    };
    let body = match read_body_limited(req, max_body_limit).await {
        Ok(b) => b,
        Err(err) => return Ok(error_response(&err)),
    };

    let client_key = match check_auth(&state, peer_addr, &headers, &method, &path, &body, now_ms) {
        Ok(ck) => ck,
        Err(err) => return Ok(error_response(&err)),
    };

    let resp = match dispatch_authenticated(
        state,
        &client_key,
        &headers,
        &method,
        &path,
        query.as_deref(),
        &body,
        now_ms,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => error_response(&err),
    };
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_authenticated(
    state: Arc<SharedState>,
    client_key: &str,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    now_ms: u64,
) -> CoordResult<Resp> {
    // 1a. Sealed Directory v2 (ADR 0029):
    //     POST /v1/dir/v2/batch
    //     PUT  /v1/dir/v2/{blinded_key}
    //     GET  /v1/dir/v2/{blinded_key}
    if path == "/v1/dir/v2/batch" && method == Method::POST {
        let req: BatchDirectoryRequest =
            serde_json::from_slice(body).map_err(|e| CoordError::Serialization(e.to_string()))?;
        let mut dir = state
            .directory
            .lock()
            .map_err(|_| CoordError::Transport("directory lock poisoned".to_owned()))?;
        let resp = dir.batch_get_v2(&req.keys, now_ms)?;
        return Ok(json_response(StatusCode::OK, &resp));
    }
    if let Some(blinded_key) = path.strip_prefix("/v1/dir/v2/")
        && !blinded_key.contains('/')
    {
        if method == Method::PUT {
            let rec: SealedDirectoryRecord = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut dir = state
                .directory
                .lock()
                .map_err(|_| CoordError::Transport("directory lock poisoned".to_owned()))?;
            dir.put_v2(blinded_key, rec, now_ms)?;
            return Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "ok" }),
            ));
        }
        if method == Method::GET {
            let mut dir = state
                .directory
                .lock()
                .map_err(|_| CoordError::Transport("directory lock poisoned".to_owned()))?;
            let rec = dir.get_v2(blinded_key, now_ms)?;
            return Ok(json_response(StatusCode::OK, &rec));
        }
    }

    // 1b. Blinded Endpoint Directory v1: PUT/GET /v1/dir/{blinded_key}
    if let Some(blinded_key) = path.strip_prefix("/v1/dir/")
        && !blinded_key.contains('/')
    {
        if method == Method::PUT {
            let ann: NodeAnnouncement = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut dir = state
                .directory
                .lock()
                .map_err(|_| CoordError::Transport("directory lock poisoned".to_owned()))?;
            dir.put(blinded_key, ann, now_ms)?;
            return Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "ok" }),
            ));
        }
        if method == Method::GET {
            let mut dir = state
                .directory
                .lock()
                .map_err(|_| CoordError::Transport("directory lock poisoned".to_owned()))?;
            let ann = dir.get(blinded_key, now_ms)?;
            return Ok(json_response(StatusCode::OK, &ann));
        }
    }

    // 1c. Instant Cold-Open SnapshotSlot + DeltaTail (ADR 0029):
    //     PUT  /v1/state/{slot_id}/snapshot
    //     POST /v1/state/{slot_id}/delta
    //     GET  /v1/state/{slot_id}/head
    //     GET  /v1/state/{slot_id}?after_seq=<N>
    if let Some(rest) = path.strip_prefix("/v1/state/") {
        if let Some(slot_id) = rest.strip_suffix("/snapshot")
            && !slot_id.contains('/')
            && method == Method::PUT
        {
            let claim_hash =
                parse_named_claim_token_header(headers, state.config.brand.header_slot_claim)?
                    .ok_or_else(|| {
                        CoordError::Unauthorized(format!(
                            "missing required {} header",
                            state.config.brand.header_slot_claim
                        ))
                    })?;
            let rec: SealedSnapshotRecord = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut snaps = state
                .snapshots
                .lock()
                .map_err(|_| CoordError::Transport("snapshots lock poisoned".to_owned()))?;
            let resp = snaps.put_snapshot(slot_id, claim_hash, rec, now_ms)?;
            return Ok(json_response(StatusCode::OK, &resp));
        }

        if let Some(slot_id) = rest.strip_suffix("/delta")
            && !slot_id.contains('/')
            && method == Method::POST
        {
            let claim_hash =
                parse_named_claim_token_header(headers, state.config.brand.header_slot_claim)?
                    .ok_or_else(|| {
                        CoordError::Unauthorized(format!(
                            "missing required {} header",
                            state.config.brand.header_slot_claim
                        ))
                    })?;
            let rec: SealedSnapshotRecord = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut snaps = state
                .snapshots
                .lock()
                .map_err(|_| CoordError::Transport("snapshots lock poisoned".to_owned()))?;
            let resp = snaps.push_delta(slot_id, claim_hash, rec, now_ms)?;
            return Ok(json_response(StatusCode::CREATED, &resp));
        }

        if let Some(slot_id) = rest.strip_suffix("/head")
            && !slot_id.contains('/')
            && method == Method::GET
        {
            let mut snaps = state
                .snapshots
                .lock()
                .map_err(|_| CoordError::Transport("snapshots lock poisoned".to_owned()))?;
            let head = snaps.get_head(slot_id, now_ms)?;
            let etag = format!("\"{}\"", head.head_hash_hex);
            let encoded =
                serde_json::to_vec(&head).map_err(|e| CoordError::Serialization(e.to_string()))?;
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ETAG, etag)
                .body(Full::new(Bytes::from(encoded)))
                .expect("valid HTTP response"));
        }

        if !rest.contains('/') && method == Method::GET {
            let after_seq = parse_query_u64(query, "after_seq").unwrap_or(0);
            let if_none_match = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok());
            let mut snaps = state
                .snapshots
                .lock()
                .map_err(|_| CoordError::Transport("snapshots lock poisoned".to_owned()))?;
            match snaps.get_state(rest, after_seq, if_none_match, now_ms)? {
                None => {
                    let mut builder = Response::builder().status(StatusCode::NOT_MODIFIED);
                    if let Some(inm) = if_none_match {
                        builder = builder.header(header::ETAG, inm);
                    }
                    return Ok(builder
                        .body(Full::new(Bytes::new()))
                        .expect("valid 304 response"));
                }
                Some(resp) => {
                    let etag = format!("\"{}\"", resp.head.head_hash_hex);
                    let encoded = serde_json::to_vec(&resp)
                        .map_err(|e| CoordError::Serialization(e.to_string()))?;
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ETAG, etag)
                        .body(Full::new(Bytes::from(encoded)))
                        .expect("valid HTTP response"));
                }
            }
        }
    }

    // 1d. STREAM-Chunked E2EE Ephemeral Blob Staging (ADR 0029):
    //     PUT    /v1/blobs/{blob_slot_id}/chunks/{index}?total_chunks=<N>&expires_at_ms=<T>
    //     GET    /v1/blobs/{blob_slot_id}/chunks/{index}
    //     DELETE /v1/blobs/{blob_slot_id}
    if let Some(rest) = path.strip_prefix("/v1/blobs/") {
        if let Some((blob_slot_id, index_str)) = rest.split_once("/chunks/")
            && !blob_slot_id.contains('/')
            && !index_str.contains('/')
        {
            let index: u32 = index_str.parse().map_err(|_| {
                CoordError::InvalidInput(format!("invalid blob chunk index '{index_str}'"))
            })?;
            if method == Method::PUT {
                let claim_hash =
                    parse_named_claim_token_header(headers, state.config.brand.header_blob_claim)?
                        .ok_or_else(|| {
                            CoordError::Unauthorized(format!(
                                "missing required {} header",
                                state.config.brand.header_blob_claim
                            ))
                        })?;
                let total_chunks_u64 = parse_query_u64(query, "total_chunks")
                    .or_else(|| {
                        headers
                            .get("x-blob-total-chunks")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok())
                    })
                    .ok_or_else(|| {
                        CoordError::InvalidInput(
                            "missing required total_chunks parameter".to_owned(),
                        )
                    })?;
                let total_chunks = u32::try_from(total_chunks_u64).map_err(|_| {
                    CoordError::InvalidInput("total_chunks out of u32 range".to_owned())
                })?;
                let expires_at_ms = parse_query_u64(query, "expires_at_ms")
                    .or_else(|| {
                        headers
                            .get("x-blob-expires-at-ms")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok())
                    })
                    .ok_or_else(|| {
                        CoordError::InvalidInput(
                            "missing required expires_at_ms parameter".to_owned(),
                        )
                    })?;
                let mut blobs = state
                    .blobs
                    .lock()
                    .map_err(|_| CoordError::Transport("blobs lock poisoned".to_owned()))?;
                let resp = blobs.put_chunk(
                    client_key,
                    blob_slot_id,
                    index,
                    total_chunks,
                    expires_at_ms,
                    claim_hash,
                    body,
                    now_ms,
                )?;
                return Ok(json_response(StatusCode::OK, &resp));
            }
            if method == Method::GET {
                let mut blobs = state
                    .blobs
                    .lock()
                    .map_err(|_| CoordError::Transport("blobs lock poisoned".to_owned()))?;
                let chunk_bytes = blobs.get_chunk(blob_slot_id, index, now_ms)?;
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::CACHE_CONTROL, "private, max-age=3600")
                    .header("x-content-type-options", "nosniff")
                    .body(Full::new(Bytes::from(chunk_bytes)))
                    .expect("valid blob chunk response"));
            }
        }

        if !rest.contains('/') && method == Method::DELETE {
            let claim_hash =
                parse_named_claim_token_header(headers, state.config.brand.header_blob_claim)?
                    .ok_or_else(|| {
                        CoordError::Unauthorized(format!(
                            "missing required {} header",
                            state.config.brand.header_blob_claim
                        ))
                    })?;
            let mut blobs = state
                .blobs
                .lock()
                .map_err(|_| CoordError::Transport("blobs lock poisoned".to_owned()))?;
            let resp = blobs.delete_blob(rest, claim_hash, now_ms)?;
            return Ok(json_response(StatusCode::OK, &resp));
        }
    }

    // 2. PAKE + Mobile PIN Pairing Broker:
    //    POST /v1/pair/slots
    //    POST /v1/pair/slots/{slot_id}/attempt
    //    POST /v1/pair/slots/{slot_id}/confirm
    //    GET  /v1/pair/slots/{slot_id}/poll?wait_ms=<M>
    if path == "/v1/pair/slots" && method == Method::POST {
        let req: CreatePairSlotRequest =
            serde_json::from_slice(body).map_err(|e| CoordError::Serialization(e.to_string()))?;
        let mut pairing = state
            .pairing
            .lock()
            .map_err(|_| CoordError::Transport("pairing lock poisoned".to_owned()))?;
        let mut rng = OsRng.unwrap_err();
        let created = pairing.create_slot(req, now_ms, &mut rng)?;
        return Ok(json_response(StatusCode::CREATED, &created));
    }

    if let Some(rest) = path.strip_prefix("/v1/pair/slots/") {
        if let Some(slot_id) = rest.strip_suffix("/attempt")
            && method == Method::POST
        {
            let req: SubmitPairAttemptRequest = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut pairing = state
                .pairing
                .lock()
                .map_err(|_| CoordError::Transport("pairing lock poisoned".to_owned()))?;
            let resp = pairing.submit_attempt(slot_id, req, now_ms)?;
            return Ok(json_response(StatusCode::OK, &resp));
        }
        if let Some(slot_id) = rest.strip_suffix("/confirm")
            && method == Method::POST
        {
            let req: SubmitPairConfirmRequest = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut pairing = state
                .pairing
                .lock()
                .map_err(|_| CoordError::Transport("pairing lock poisoned".to_owned()))?;
            let resp = pairing.submit_confirm(slot_id, req, now_ms)?;
            return Ok(json_response(StatusCode::OK, &resp));
        }
        if let Some(slot_id) = rest.strip_suffix("/poll")
            && method == Method::GET
        {
            let wait_ms = parse_query_u64(query, "wait_ms")
                .unwrap_or(0)
                .min(MAX_LONG_POLL_WAIT_MS);
            let expect = PairPollExpect::parse(parse_query_str(query, "expect"))?;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
            loop {
                let (fut, remaining) = {
                    let pairing = state
                        .pairing
                        .lock()
                        .map_err(|_| CoordError::Transport("pairing lock poisoned".to_owned()))?;
                    let cur_now = state.clock.now_ms();
                    let (snap, notify) = pairing.poll_slot(slot_id, cur_now)?;
                    if wait_ms == 0 || expect.is_satisfied(&snap) {
                        return Ok(json_response(StatusCode::OK, &snap));
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Ok(json_response(StatusCode::OK, &snap));
                    }
                    let mut fut = Box::pin(notify.notified_owned());
                    fut.as_mut().enable();
                    (fut, remaining)
                };
                let _ = tokio::time::timeout(remaining, fut).await;
            }
        }
    }

    // 3. Blinded Encrypted Mailbox:
    //    POST /v1/mailbox/{mailbox_id}
    //    GET  /v1/mailbox/{mailbox_id}/poll?after_seq=<N>&wait_ms=<M>
    //    GET  /v1/mailbox/{mailbox_id}/head
    if let Some(rest) = path.strip_prefix("/v1/mailbox/") {
        if let Some(mailbox_id) = rest.strip_suffix("/poll")
            && method == Method::GET
        {
            let after_seq = parse_query_u64(query, "after_seq").unwrap_or(0);
            let wait_ms = parse_query_u64(query, "wait_ms")
                .unwrap_or(0)
                .min(MAX_LONG_POLL_WAIT_MS);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
            loop {
                let (fut, remaining) = {
                    let mut mbox = state
                        .mailbox
                        .lock()
                        .map_err(|_| CoordError::Transport("mailbox lock poisoned".to_owned()))?;
                    let cur_now = state.clock.now_ms();
                    let (resp, notify_opt) = mbox.poll_with_waiter_for_client(
                        mailbox_id,
                        after_seq,
                        cur_now,
                        wait_ms > 0,
                        Some(client_key),
                    )?;
                    if wait_ms == 0 || !resp.envelopes.is_empty() {
                        return Ok(json_response(StatusCode::OK, &resp));
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Ok(json_response(StatusCode::OK, &resp));
                    }
                    let notify = notify_opt.expect("waiter notify present when wait_ms > 0");
                    let mut fut = Box::pin(notify.notified_owned());
                    fut.as_mut().enable();
                    (fut, remaining)
                };
                let _ = tokio::time::timeout(remaining, fut).await;
            }
        }

        if let Some(mailbox_id) = rest.strip_suffix("/head")
            && method == Method::GET
        {
            let mut mbox = state
                .mailbox
                .lock()
                .map_err(|_| CoordError::Transport("mailbox lock poisoned".to_owned()))?;
            let heads = mbox.heads(mailbox_id, now_ms)?;
            return Ok(json_response(StatusCode::OK, &heads));
        }

        if !rest.contains('/') && method == Method::POST {
            let input: MailboxEnvelopeInput = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let write_claim_hash =
                parse_named_claim_token_header(headers, state.config.brand.header_write_claim)?;
            let mut mbox = state
                .mailbox
                .lock()
                .map_err(|_| CoordError::Transport("mailbox lock poisoned".to_owned()))?;
            let pushed = mbox.push_item_with_context(
                rest,
                input,
                now_ms,
                Some(client_key),
                write_claim_hash,
            )?;
            return Ok(json_response(StatusCode::CREATED, &pushed));
        }
    }

    // 4. Tier A Blind Push Registry (ADR 0029 `[D89]`):
    //    PUT    /v1/push/topics/{push_topic_id}
    //    DELETE /v1/push/topics/{push_topic_id}
    //    POST   /v1/push/topics/{push_topic_id}/trigger
    if let Some(rest) = path.strip_prefix("/v1/push/topics/") {
        if let Some(topic_id) = rest.strip_suffix("/trigger")
            && !topic_id.contains('/')
            && method == Method::POST
        {
            let trigger_secret = headers
                .get(state.config.brand.header_push_trigger)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    CoordError::Unauthorized(format!(
                        "missing {} header",
                        state.config.brand.header_push_trigger
                    ))
                })?;
            let req: TriggerPushRequest = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;

            let plan = {
                let mut push = state
                    .push
                    .lock()
                    .map_err(|_| CoordError::Transport("push lock poisoned".to_owned()))?;
                push.prepare_trigger(topic_id, trigger_secret, &req, now_ms)?
            };

            let resp = match plan {
                TriggerPlan::Coalesced { target_count } => TriggerPushResponse {
                    push_topic_id: topic_id.to_owned(),
                    dispatched: 0,
                    coalesced: target_count,
                    purged_gone: 0,
                    failed: 0,
                },
                TriggerPlan::Dispatch { targets } => {
                    let mut dispatched = 0usize;
                    let mut failed = 0usize;
                    let mut gone_targets = Vec::new();
                    for target in targets {
                        match state
                            .push_dispatcher
                            .dispatch(topic_id, &target, &req)
                            .await
                        {
                            DispatchOutcome::Delivered => dispatched += 1,
                            DispatchOutcome::Gone => gone_targets.push(target),
                            DispatchOutcome::TransientError(_) => failed += 1,
                        }
                    }
                    let purged_gone = if gone_targets.is_empty() {
                        0
                    } else {
                        let mut push = state
                            .push
                            .lock()
                            .map_err(|_| CoordError::Transport("push lock poisoned".to_owned()))?;
                        push.purge_gone_targets(topic_id, &gone_targets)
                    };
                    TriggerPushResponse {
                        push_topic_id: topic_id.to_owned(),
                        dispatched,
                        coalesced: 0,
                        purged_gone,
                        failed,
                    }
                }
            };
            return Ok(json_response(StatusCode::OK, &resp));
        }

        if !rest.contains('/') && method == Method::PUT {
            let claim_token = headers
                .get(state.config.brand.header_push_claim)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    CoordError::Unauthorized(format!(
                        "missing {} header",
                        state.config.brand.header_push_claim
                    ))
                })?;
            let req: RegisterPushTopicRequest = serde_json::from_slice(body)
                .map_err(|e| CoordError::Serialization(e.to_string()))?;
            let mut push = state
                .push
                .lock()
                .map_err(|_| CoordError::Transport("push lock poisoned".to_owned()))?;
            let registered = push.register(rest, claim_token, req, client_key, now_ms)?;
            return Ok(json_response(StatusCode::OK, &registered));
        }

        if !rest.contains('/') && method == Method::DELETE {
            let claim_token = headers
                .get(state.config.brand.header_push_claim)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    CoordError::Unauthorized(format!(
                        "missing {} header",
                        state.config.brand.header_push_claim
                    ))
                })?;
            let mut push = state
                .push
                .lock()
                .map_err(|_| CoordError::Transport("push lock poisoned".to_owned()))?;
            push.unregister(rest, claim_token, now_ms)?;
            return Ok(json_response(
                StatusCode::OK,
                &serde_json::json!({ "deleted": true }),
            ));
        }
    }

    Err(CoordError::NotFound)
}

#[allow(clippy::too_many_arguments)]
fn handle_mailbox_ws_upgrade(
    state: Arc<SharedState>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
    mailbox_id: String,
    path: String,
    query: Option<&str>,
    now_ms: u64,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Resp {
    if let Err(err) = validate_mailbox_id(&mailbox_id) {
        return error_response(&err);
    }
    if let Err(err) = check_relay_rate_limit(&state, peer_addr, req.headers(), now_ms) {
        return error_response(&err);
    }
    let already_authenticated = match check_relay_upgrade_headers(
        &state.config.hosting_mode,
        &state.config.brand,
        state.cert_verifier.as_ref(),
        Some(state.spent_pow.as_ref()),
        req.headers(),
        &path,
        now_ms,
    ) {
        Ok(flag) => flag,
        Err(err) => return error_response(&err),
    };
    let Some(ws_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return error_response(&CoordError::InvalidInput(
            "missing Sec-WebSocket-Key header".to_owned(),
        ));
    };

    let client_key =
        extract_client_ip(peer_addr, req.headers(), state.config.trust_forwarded_for).to_string();
    let after_seq = parse_query_u64(query, "after_seq").unwrap_or(0);
    // For native callers already authenticated via HTTP upgrade headers, subscribe eagerly so
    // quota errors (`507`) surface immediately before 101 Switching Protocols.
    let pre_subscribed = if already_authenticated {
        let sub_result = {
            let Ok(mut mbox) = state.mailbox.lock() else {
                return error_response(&CoordError::Transport("mailbox lock poisoned".to_owned()));
            };
            mbox.subscribe_ws_items_for_client(&mailbox_id, after_seq, now_ms, Some(&client_key))
        };
        match sub_result {
            Ok(pair) => Some(pair),
            Err(err) => return error_response(&err),
        }
    } else {
        None
    };

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(req);
    let shutdown_rx = state.shutdown_tx.subscribe();

    tokio::spawn(async move {
        let _permit = conn_permit;
        match on_upgrade.await {
            Ok(upgraded) => {
                serve_mailbox_ws(
                    upgraded,
                    state,
                    mailbox_id,
                    path,
                    after_seq,
                    client_key,
                    pre_subscribed,
                    shutdown_rx,
                )
                .await;
            }
            Err(err) => {
                warn!(error = %err, "mailbox WebSocket upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
        .body(Full::new(Bytes::new()))
        .expect("valid 101 Switching Protocols response")
}

fn check_relay_rate_limit(
    state: &SharedState,
    peer_addr: SocketAddr,
    headers: &HeaderMap,
    now_ms: u64,
) -> CoordResult<()> {
    if let HostingMode::Open(ref open_cfg) = state.config.hosting_mode {
        let client_key =
            extract_client_ip(peer_addr, headers, state.config.trust_forwarded_for).to_string();
        let mut limiter = state
            .rate_limiter
            .lock()
            .map_err(|_| CoordError::Transport("rate limiter lock poisoned".to_owned()))?;
        limiter.check(
            &client_key,
            open_cfg.rate_limit_capacity,
            open_cfg.rate_limit_refill_per_sec,
            now_ms,
        )?;
    }
    Ok(())
}

fn handle_relay_daemon_ws_upgrade(
    state: Arc<SharedState>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
    slot_id: String,
    path: String,
    now_ms: u64,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Resp {
    if let Err(err) = mesh_crypto::validate_slot_id(&slot_id) {
        return error_response(&CoordError::InvalidInput(err.to_string()));
    }
    if let Err(err) = check_relay_rate_limit(&state, peer_addr, req.headers(), now_ms) {
        return error_response(&err);
    }
    let already_authenticated = match check_relay_upgrade_headers(
        &state.config.hosting_mode,
        &state.config.brand,
        state.cert_verifier.as_ref(),
        Some(state.spent_pow.as_ref()),
        req.headers(),
        &path,
        now_ms,
    ) {
        Ok(flag) => flag,
        Err(err) => return error_response(&err),
    };
    let header_claim_hash = match parse_claim_token_header(req.headers(), &state.config.brand) {
        Ok(hash) => hash,
        Err(err) => return error_response(&err),
    };
    let Some(ws_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return error_response(&CoordError::InvalidInput(
            "missing Sec-WebSocket-Key header".to_owned(),
        ));
    };

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(req);
    let hub = Arc::clone(&state.relay_hub);
    let hosting_mode = state.config.hosting_mode.clone();
    let brand = state.config.brand;
    let cert_verifier = Arc::clone(&state.cert_verifier);
    let spent_pow = Arc::clone(&state.spent_pow);
    let clock = Arc::clone(&state.clock);
    let shutdown_rx = state.shutdown_tx.subscribe();

    tokio::spawn(async move {
        let _permit = conn_permit;
        match on_upgrade.await {
            Ok(upgraded) => {
                serve_relay_daemon_ws(
                    upgraded,
                    hub,
                    hosting_mode,
                    brand,
                    cert_verifier,
                    spent_pow,
                    clock,
                    slot_id,
                    path,
                    already_authenticated,
                    header_claim_hash,
                    shutdown_rx,
                )
                .await;
            }
            Err(err) => {
                warn!(error = %err, "relay daemon WebSocket upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
        .body(Full::new(Bytes::new()))
        .expect("valid 101 Switching Protocols response")
}

fn handle_relay_client_ws_upgrade(
    state: Arc<SharedState>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
    path: String,
    now_ms: u64,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Resp {
    if let Err(err) = check_relay_rate_limit(&state, peer_addr, req.headers(), now_ms) {
        return error_response(&err);
    }
    let already_authenticated = match check_relay_upgrade_headers(
        &state.config.hosting_mode,
        &state.config.brand,
        state.cert_verifier.as_ref(),
        Some(state.spent_pow.as_ref()),
        req.headers(),
        &path,
        now_ms,
    ) {
        Ok(flag) => flag,
        Err(err) => return error_response(&err),
    };
    let Some(ws_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return error_response(&CoordError::InvalidInput(
            "missing Sec-WebSocket-Key header".to_owned(),
        ));
    };

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let on_upgrade = hyper::upgrade::on(req);
    let hub = Arc::clone(&state.relay_hub);
    let hosting_mode = state.config.hosting_mode.clone();
    let brand = state.config.brand;
    let cert_verifier = Arc::clone(&state.cert_verifier);
    let spent_pow = Arc::clone(&state.spent_pow);
    let clock = Arc::clone(&state.clock);
    let shutdown_rx = state.shutdown_tx.subscribe();

    tokio::spawn(async move {
        let _permit = conn_permit;
        match on_upgrade.await {
            Ok(upgraded) => {
                serve_relay_client_ws(
                    upgraded,
                    hub,
                    hosting_mode,
                    brand,
                    cert_verifier,
                    spent_pow,
                    clock,
                    path,
                    already_authenticated,
                    shutdown_rx,
                )
                .await;
            }
            Err(err) => {
                warn!(error = %err, "relay client WebSocket upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
        .body(Full::new(Bytes::new()))
        .expect("valid 101 Switching Protocols response")
}

async fn close_mailbox_ws_policy(ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>) {
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    let _ = ws
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: "".into(),
        })))
        .await;
    let _ = ws.close(None).await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_mailbox_ws(
    upgraded: hyper::upgrade::Upgraded,
    state: Arc<SharedState>,
    mailbox_id: String,
    path: String,
    after_seq: u64,
    client_key: String,
    pre_subscribed: Option<(
        Vec<StoredMailboxItem>,
        broadcast::Receiver<StoredMailboxItem>,
    )>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    // Strictly bound pre-auth and post-auth WebSocket frame/message sizes (never default 64 MiB!).
    let max_ws_frame = state
        .config
        .max_body_bytes
        .min(state.config.relay_limits.max_relay_frame_bytes)
        .clamp(1024, 64 * 1024);
    let mut ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    ws_cfg.max_message_size = Some(max_ws_frame);
    ws_cfg.max_frame_size = Some(max_ws_frame);
    let mut ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(ws_cfg)).await;

    let (backlog, mut rx) = match pre_subscribed {
        Some(pair) => pair,
        None => {
            // Browser WebSocket first-frame JSON `Auth` within `auth_timeout_ms` (ADR 0029).
            let deadline = Duration::from_millis(state.config.relay_limits.auth_timeout_ms);
            let first = match tokio::time::timeout(deadline, ws.next()).await {
                Ok(Some(Ok(msg))) => msg,
                _ => {
                    close_mailbox_ws_policy(&mut ws).await;
                    return;
                }
            };
            let auth_frame: RelayAuthFrame = match first {
                Message::Text(text) => match serde_json::from_str(text.as_str()) {
                    Ok(a) => a,
                    Err(_) => {
                        close_mailbox_ws_policy(&mut ws).await;
                        return;
                    }
                },
                Message::Binary(bytes) => {
                    match RelayFrame::decode(
                        &bytes,
                        state.config.relay_limits.max_relay_frame_bytes,
                    )
                    .and_then(|f| {
                        if f.stream_id != 0 || f.op != RelayOp::Auth {
                            Err(CoordError::Unauthorized(
                                "expected first-frame Auth".to_owned(),
                            ))
                        } else {
                            RelayFrame::parse_auth(&f.payload)
                        }
                    }) {
                        Ok(a) => a,
                        Err(_) => {
                            close_mailbox_ws_policy(&mut ws).await;
                            return;
                        }
                    }
                }
                _ => {
                    close_mailbox_ws_policy(&mut ws).await;
                    return;
                }
            };
            let now_ms = state.clock.now_ms();
            if verify_relay_auth_frame(
                &state.config.hosting_mode,
                &state.config.brand,
                state.cert_verifier.as_ref(),
                Some(state.spent_pow.as_ref()),
                &auth_frame,
                &path,
                now_ms,
            )
            .is_err()
            {
                close_mailbox_ws_policy(&mut ws).await;
                return;
            }
            let sub = {
                let Ok(mut mbox) = state.mailbox.lock() else {
                    close_mailbox_ws_policy(&mut ws).await;
                    return;
                };
                mbox.subscribe_ws_items_for_client(
                    &mailbox_id,
                    after_seq,
                    now_ms,
                    Some(&client_key),
                )
            };
            match sub {
                Ok(pair) => pair,
                Err(_) => {
                    close_mailbox_ws_policy(&mut ws).await;
                    return;
                }
            }
        }
    };

    let mut last_sent_seq = 0u64;

    for item in backlog {
        last_sent_seq = last_sent_seq.max(item.server_seq());
        if let Ok(text) = serde_json::to_string(&item)
            && ws.send(Message::Text(text.into())).await.is_err()
        {
            return;
        }
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                let _ = ws.close(None).await;
                break;
            }
            recv = rx.recv() => {
                match recv {
                    Ok(item) => {
                        if item.server_seq() <= last_sent_seq {
                            continue;
                        }
                        last_sent_seq = item.server_seq();
                        if let Ok(text) = serde_json::to_string(&item)
                            && ws.send(Message::Text(text.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        let _ = ws.send(Message::Pong(data)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}
