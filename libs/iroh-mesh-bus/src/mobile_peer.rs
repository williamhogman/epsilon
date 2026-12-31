#![forbid(unsafe_code)]

//! Pure-Rust client-only `iroh 1.7` QUIC peer engine (`MobileIrohPeer`).
//!
//! Extracted from `epsilon-mobile-ffi` as a reusable Layer-2 client engine with zero C-ABI,
//! zero UI-model, and zero HTTP/Rendezvous dependencies:
//! - 3-stage dial fallback (direct + cached relay -> optional async ContactCard resolver hook ->
//!   pure relay fallback) with per-peer singleflight dial locking and warm healthy stream reuse.
//! - Mutual zero-trust `/epsilon/rpc/1` (or custom ALPN) QUIC stream handshake via
//!   [`perform_rpc_stream_client_handshake_with_validator`], binding remote `SignedNodeCert`
//!   strictly to TLS `conn.remote_id()` and enforcing a pluggable scope validator.
//! - Multiplexed newline-delimited JSON-RPC (`RpcRequest -> RpcResponse`) with bounded outbound
//!   writer queue, in-flight RPC tracking, and raw inbound non-response frame callback.
//! - Mobile suspend/resume/network-change lifecycle with bounded in-flight RPC drain and clean
//!   `iroh::Endpoint` teardown (zero UDP FD leaks).
//! - Live revocation terminal state (`MobilePeerConnectionStatus::Revoked`) halting reconnects.
//! - Zeroized secrets (`zeroize::Zeroize`, `#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{
    Connection, ConnectionError, NetReportConfig, PortmapperConfig, RecvStream, RelayMode,
    SendStream, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, PublicKey as IrohPublicKey, RelayUrl};
use mesh_crypto::{CryptoError as BusError, Ed25519KeyPair, MeshNodeAuthorizer};
use mesh_wire::{
    MAX_CONTACT_DIRECT_ADDRS, PeerId, RpcId, RpcRequest, RpcResponse, SignedNodeCert,
    TransportPath, is_strict_64_lower_hex,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, mpsc as tokio_mpsc, oneshot};
use tracing::warn;
use url::Url;
use zeroize::Zeroize;

use crate::{
    DEFAULT_NODE_CAPABILITIES, EPSILON_RPC_ALPN, Ed25519KeyPairExt, MAX_FRAME_BYTES,
    NegotiatedRpcStreamMeta, PeerConnectionTelemetry, RelayConfig, inspect_connection_telemetry,
    perform_rpc_stream_client_handshake_with_validator, validate_http_relay_url,
};

/// Bounded capacity of the per-peer outbound RPC writer queue.
const OUTBOUND_RPC_QUEUE_CAPACITY: usize = 64;

/// QUIC application close code for unauthorized / revoked peer (`ERR_UNAUTHORIZED`).
const IROH_ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(1);

/// Default timeouts (all bounded and configurable via [`MobilePeerConfig`]).
pub const DEFAULT_STAGE1_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_STAGE2_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_STAGE3_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_SUSPEND_DRAIN_TIMEOUT_MS: u64 = 1_500;
pub const MIN_DIAL_TIMEOUT_MS: u64 = 100;
pub const MAX_DIAL_TIMEOUT_MS: u64 = 30_000;
pub const MIN_DRAIN_TIMEOUT_MS: u64 = 50;
pub const MAX_DRAIN_TIMEOUT_MS: u64 = 10_000;

/// Error type returned by [`MobileIrohPeer`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MobilePeerError {
    InvalidInput(String),
    InvalidHex(String),
    CryptoError(String),
    VerificationFailed(String),
    InternalState(String),
    NotConfigured(String),
    NotConnected(String),
    Revoked(String),
    Timeout(String),
    TransportError(String),
}

impl fmt::Display for MobilePeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m)
            | Self::InvalidHex(m)
            | Self::CryptoError(m)
            | Self::VerificationFailed(m)
            | Self::InternalState(m)
            | Self::NotConfigured(m)
            | Self::NotConnected(m)
            | Self::Revoked(m)
            | Self::Timeout(m)
            | Self::TransportError(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for MobilePeerError {}

/// Connection lifecycle state for a paired remote peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobilePeerConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    OfflineNote,
    Revoked,
}

impl MobilePeerConnectionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::OfflineNote => "offline_note",
            Self::Revoked => "revoked",
        }
    }
}

/// Pure-Rust events emitted by [`MobileIrohPeer`] via [`MobilePeerEventCallback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MobilePeerEvent {
    ConnectionState {
        peer_id: PeerId,
        state: MobilePeerConnectionStatus,
        phase: Option<String>,
        transport_path: TransportPath,
        rtt_ms: Option<u64>,
        active_addr: Option<String>,
        cert_expires_at_ms: Option<u64>,
        error: Option<String>,
    },
    /// Raw newline-trimmed JSON bytes of any non-`RpcResponse` inbound frame (e.g., server-pushed
    /// events) received on the authenticated RPC stream.
    InboundFrame { peer_id: PeerId, raw_json: Vec<u8> },
    PeerEndpointsUpdated {
        peer_id: PeerId,
        direct_addrs: Vec<String>,
        relay_url: Option<String>,
        endpoint_epoch_ms: u64,
    },
}

/// Non-blocking callback invoked by [`MobileIrohPeer`] for connection transitions, endpoint
/// updates, and raw inbound non-response frames.
pub type MobilePeerEventCallback = Arc<dyn Fn(MobilePeerEvent) + Send + Sync>;

/// Custom certificate scope validator invoked on remote server certificates during mutual `/rpc`
/// QUIC stream handshakes (defaults to [`mesh_crypto::default_validate_scope`]).
pub type MobileScopeValidator<CertScope> = fn(&CertScope) -> Result<(), String>;

fn default_mobile_scope_validator<CertScope: AsRef<str>>(scope: &CertScope) -> Result<(), String> {
    mesh_crypto::default_validate_scope(scope.as_ref())
}

/// Verified endpoint update returned by an optional Stage-2 [`ContactCardResolver`] hook or
/// applied via [`MobileIrohPeer::apply_contact_card`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedContactCard {
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub endpoint_epoch_ms: u64,
}

/// Boxed future returned by a [`ContactCardResolver`] hook.
pub type ContactCardFuture =
    Pin<Box<dyn Future<Output = Result<ResolvedContactCard, String>> + Send>>;

/// Optional async hook invoked during Stage 2 of [`MobileIrohPeer::connect_peer`] to fetch fresh
/// endpoints (e.g. from a zero-knowledge Rendezvous server) when direct cached dialing fails.
///
/// Arguments: `(peer_id, cached_endpoint_epoch_ms)`.
pub type ContactCardResolver = Arc<dyn Fn(PeerId, u64) -> ContactCardFuture + Send + Sync>;

/// Bounded dial/handshake/suspend timeout configuration for [`MobileIrohPeer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobilePeerTimeouts {
    pub stage1: Duration,
    pub stage2: Duration,
    pub stage3: Duration,
    pub handshake: Duration,
    pub suspend_drain: Duration,
}

impl Default for MobilePeerTimeouts {
    fn default() -> Self {
        Self {
            stage1: Duration::from_millis(DEFAULT_STAGE1_TIMEOUT_MS),
            stage2: Duration::from_millis(DEFAULT_STAGE2_TIMEOUT_MS),
            stage3: Duration::from_millis(DEFAULT_STAGE3_TIMEOUT_MS),
            handshake: Duration::from_millis(DEFAULT_HANDSHAKE_TIMEOUT_MS),
            suspend_drain: Duration::from_millis(DEFAULT_SUSPEND_DRAIN_TIMEOUT_MS),
        }
    }
}

/// Configuration for constructing a [`MobileIrohPeer`].
///
/// Any optional `seed_hex` is zeroized on drop via `zeroize::Zeroize`.
pub struct MobilePeerConfig {
    pub seed_hex: Option<String>,
    pub relay_config: RelayConfig,
    pub timeouts: MobilePeerTimeouts,
    pub rpc_alpn: Vec<u8>,
    pub request_id_prefix: String,
}

impl Default for MobilePeerConfig {
    fn default() -> Self {
        Self {
            seed_hex: None,
            relay_config: RelayConfig::PublicDefault,
            timeouts: MobilePeerTimeouts::default(),
            rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
            request_id_prefix: "mob".to_owned(),
        }
    }
}

impl fmt::Debug for MobilePeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobilePeerConfig")
            .field("seed_hex", &self.seed_hex.as_ref().map(|_| "<redacted>"))
            .field("relay_config", &self.relay_config)
            .field("timeouts", &self.timeouts)
            .field("rpc_alpn", &String::from_utf8_lossy(&self.rpc_alpn))
            .field("request_id_prefix", &self.request_id_prefix)
            .finish()
    }
}

impl Drop for MobilePeerConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.seed_hex {
            s.zeroize();
        }
    }
}

/// Initial known-peer entry supplied to [`MobileIrohPeer::set_credentials`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilePeerEntry {
    pub peer_id: PeerId,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub endpoint_epoch_ms: u64,
    pub cert_expires_at_ms: u64,
}

/// Active local certificate, authorizer, and known peers supplied to
/// [`MobileIrohPeer::set_credentials`].
pub struct MobilePeerCredentials<CertScope = String> {
    pub local_cert: SignedNodeCert<CertScope>,
    pub local_cert_expires_at_ms: u64,
    pub authorizer: MeshNodeAuthorizer<CertScope>,
    pub peers: Vec<MobilePeerEntry>,
    pub contact_card_resolver: Option<ContactCardResolver>,
    /// When `true`, unreachable dial attempts transition the peer to
    /// [`MobilePeerConnectionStatus::OfflineNote`] instead of `Disconnected`.
    pub has_offline_fallback: bool,
}

/// Connection info returned by [`MobileIrohPeer::connect_peer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilePeerConnectionInfo {
    pub peer_id: PeerId,
    pub transport_path: TransportPath,
    pub rtt_ms: Option<u64>,
    pub active_addr: Option<String>,
    pub protocol_version: u32,
    pub daemon_version: String,
    pub cert_expires_at_ms: u64,
}

/// Live peer status and endpoint telemetry returned by [`MobileIrohPeer::peer_telemetry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilePeerTelemetry {
    pub peer_id: PeerId,
    pub status: MobilePeerConnectionStatus,
    pub transport_path: TransportPath,
    pub rtt_ms: Option<u64>,
    pub active_addr: Option<String>,
    pub endpoint_epoch_ms: u64,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub cert_expires_at_ms: u64,
}

struct PendingRpcMap {
    waiters: BTreeMap<String, oneshot::Sender<Result<RpcResponse, MobilePeerError>>>,
    closed_reason: Option<String>,
    closed_revoked: bool,
}

impl PendingRpcMap {
    fn new() -> Self {
        Self {
            waiters: BTreeMap::new(),
            closed_reason: None,
            closed_revoked: false,
        }
    }

    fn fail_all(&mut self, reason: String, revoked: bool) {
        if self.closed_reason.is_none() {
            self.closed_reason = Some(reason.clone());
        }
        self.closed_revoked |= revoked;
        let waiters = std::mem::take(&mut self.waiters);
        for (_, tx) in waiters {
            let err = if revoked {
                MobilePeerError::Revoked(reason.clone())
            } else {
                MobilePeerError::NotConnected(reason.clone())
            };
            let _ = tx.send(Err(err));
        }
    }
}

struct ActivePeerConnection<CertScope> {
    conn: Connection,
    meta: NegotiatedRpcStreamMeta<CertScope>,
    request_tx: tokio_mpsc::Sender<RpcRequest>,
    pending: Arc<StdMutex<PendingRpcMap>>,
    writer_handle: tokio::task::JoinHandle<()>,
    reader_handle: tokio::task::JoinHandle<()>,
    alive: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
}

impl<CertScope> ActivePeerConnection<CertScope> {
    fn is_healthy(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.conn.close_reason().is_none()
    }

    fn close_and_abort(self, code: VarInt, reason: &[u8], err_msg: &str, revoked: bool) {
        self.alive.store(false, Ordering::Release);
        self.conn.close(code, reason);
        self.writer_handle.abort();
        self.reader_handle.abort();
        if let Ok(mut pending) = self.pending.lock() {
            pending.fail_all(err_msg.to_owned(), revoked);
        }
    }
}

struct PeerState<CertScope> {
    direct_addrs: Vec<String>,
    relay_url: Option<String>,
    endpoint_epoch_ms: u64,
    cert_expires_at_ms: u64,
    status: MobilePeerConnectionStatus,
    active: Option<ActivePeerConnection<CertScope>>,
}

struct ActiveCredentials<CertScope> {
    local_cert: SignedNodeCert<CertScope>,
    local_cert_expires_at_ms: u64,
    authorizer: MeshNodeAuthorizer<CertScope>,
    contact_card_resolver: Option<ContactCardResolver>,
    has_offline_fallback: bool,
}

struct SharedState<CertScope> {
    credentials: Option<ActiveCredentials<CertScope>>,
    peers: BTreeMap<PeerId, PeerState<CertScope>>,
    endpoint: Option<Endpoint>,
    running: bool,
}

type PeerDialLockMap = BTreeMap<PeerId, Arc<AsyncMutex<()>>>;

struct MobilePeerInner<CertScope> {
    owner_key: Ed25519KeyPair,
    owner_peer_id: PeerId,
    relay_config: RelayConfig,
    timeouts: MobilePeerTimeouts,
    rpc_alpn: Vec<u8>,
    request_id_prefix: String,
    scope_validator: StdMutex<MobileScopeValidator<CertScope>>,
    state: StdMutex<SharedState<CertScope>>,
    dial_locks: StdMutex<PeerDialLockMap>,
    next_req_id: AtomicU64,
    event_cb: StdMutex<Option<MobilePeerEventCallback>>,
}

impl<CertScope> MobilePeerInner<CertScope> {
    fn scope_validator(&self) -> MobileScopeValidator<CertScope> {
        *self
            .scope_validator
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn emit_event(&self, event: MobilePeerEvent) {
        let cb = self
            .event_cb
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone));
        if let Some(cb) = cb {
            cb(event);
        }
    }

    fn dial_lock_for(&self, peer_id: &PeerId) -> Arc<AsyncMutex<()>> {
        let mut guard = self
            .dial_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            guard
                .entry(peer_id.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn next_request_id(&self) -> String {
        let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        format!("{}-{id}", self.request_id_prefix)
    }
}

/// Pure-Rust client-only `iroh 1.7` QUIC peer engine with 3-stage dial fallback, mutual zero-trust
/// RPC stream handshake, multiplexed JSON-RPC caller, mobile suspend/resume/network-change
/// lifecycle, live revocation terminal state, and zeroized credentials.
pub struct MobileIrohPeer<CertScope = String> {
    inner: Arc<MobilePeerInner<CertScope>>,
}

impl<CertScope> Clone for MobileIrohPeer<CertScope> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<CertScope> MobileIrohPeer<CertScope>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    /// Construct a new [`MobileIrohPeer`] with zeroized seed decoding (or fresh CSPRNG key
    /// generation when `config.seed_hex` is `None`).
    pub fn new(
        mut config: MobilePeerConfig,
        event_cb: Option<MobilePeerEventCallback>,
    ) -> Result<Self, MobilePeerError> {
        let owner_key = match config.seed_hex.take() {
            Some(mut hex_str) => {
                let res = decode_strict_64_lower_hex(&hex_str, "seed_hex");
                hex_str.zeroize();
                let mut seed = res?;
                let kp = Ed25519KeyPair::from_secret_bytes(&seed);
                seed.zeroize();
                kp
            }
            None => Ed25519KeyPair::try_generate().map_err(|err| {
                MobilePeerError::CryptoError(format!("failed to generate owner keypair: {err}"))
            })?,
        };

        let owner_peer_id = owner_key.peer_id();
        let timeouts = MobilePeerTimeouts {
            stage1: clamp_duration(
                config.timeouts.stage1,
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            ),
            stage2: clamp_duration(
                config.timeouts.stage2,
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            ),
            stage3: clamp_duration(
                config.timeouts.stage3,
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            ),
            handshake: clamp_duration(
                config.timeouts.handshake,
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            ),
            suspend_drain: clamp_duration(
                config.timeouts.suspend_drain,
                MIN_DRAIN_TIMEOUT_MS,
                MAX_DRAIN_TIMEOUT_MS,
            ),
        };
        let rpc_alpn = if config.rpc_alpn.is_empty() {
            EPSILON_RPC_ALPN.to_vec()
        } else {
            config.rpc_alpn.clone()
        };
        let request_id_prefix = if config.request_id_prefix.trim().is_empty() {
            "mob".to_owned()
        } else {
            config.request_id_prefix.clone()
        };

        let inner = Arc::new(MobilePeerInner {
            owner_key,
            owner_peer_id,
            relay_config: config.relay_config.clone(),
            timeouts,
            rpc_alpn,
            request_id_prefix,
            scope_validator: StdMutex::new(default_mobile_scope_validator::<CertScope>),
            state: StdMutex::new(SharedState {
                credentials: None,
                peers: BTreeMap::new(),
                endpoint: None,
                running: false,
            }),
            dial_locks: StdMutex::new(BTreeMap::new()),
            next_req_id: AtomicU64::new(1),
            event_cb: StdMutex::new(event_cb),
        });

        Ok(Self { inner })
    }

    /// Configure a custom certificate scope validator (e.g. `ProjectSlug::parse`) enforced on
    /// remote server certificates during mutual `/rpc` QUIC stream handshakes.
    pub fn with_scope_validator(self, validator: MobileScopeValidator<CertScope>) -> Self {
        self.set_scope_validator(validator);
        self
    }

    /// Install or replace the certificate scope validator enforced on remote server certificates
    /// during mutual `/rpc` QUIC stream handshakes.
    pub fn set_scope_validator(&self, validator: MobileScopeValidator<CertScope>) {
        let mut guard = self
            .inner
            .scope_validator
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = validator;
    }

    /// Install or replace the event callback (useful when constructing cyclic `Weak` adapters).
    pub fn set_event_callback(&self, event_cb: Option<MobilePeerEventCallback>) {
        if let Ok(mut guard) = self.inner.event_cb.lock() {
            *guard = event_cb;
        }
    }

    /// Return this peer's Ed25519 keypair.
    pub fn owner_key(&self) -> &Ed25519KeyPair {
        &self.inner.owner_key
    }

    /// Return this peer's Ed25519 `PeerId`.
    pub fn owner_peer_id(&self) -> &PeerId {
        &self.inner.owner_peer_id
    }

    /// Return this peer's lowercase hex Ed25519 public key.
    pub fn owner_public_key_hex(&self) -> String {
        self.inner.owner_key.public_key_hex()
    }

    /// Return this peer's configured [`RelayConfig`].
    pub fn relay_config(&self) -> &RelayConfig {
        &self.inner.relay_config
    }

    /// Return this peer's clamped [`MobilePeerTimeouts`].
    pub fn timeouts(&self) -> MobilePeerTimeouts {
        self.inner.timeouts
    }

    /// Return the currently running `iroh::Endpoint` if resumed.
    pub fn active_endpoint(&self) -> Option<Endpoint> {
        let state = self.inner.state.lock().ok()?;
        if state.running {
            state.endpoint.clone()
        } else {
            None
        }
    }

    /// Bind an ephemeral client-only `iroh::Endpoint` using this peer's keypair and relay config.
    pub async fn bind_ephemeral_endpoint(&self) -> Result<Endpoint, MobilePeerError> {
        bind_client_endpoint(&self.inner.owner_key, &self.inner.relay_config).await
    }

    /// Generate the next correlated RPC request ID string.
    pub fn next_request_id(&self) -> String {
        self.inner.next_request_id()
    }

    /// Activate (or rotate) local credentials, authorizer, and known peers, cleanly tearing down
    /// any previously active peer connections.
    pub fn set_credentials(
        &self,
        creds: MobilePeerCredentials<CertScope>,
    ) -> Result<(), MobilePeerError> {
        let active_creds = ActiveCredentials {
            local_cert: creds.local_cert,
            local_cert_expires_at_ms: creds.local_cert_expires_at_ms,
            authorizer: creds.authorizer,
            contact_card_resolver: creds.contact_card_resolver,
            has_offline_fallback: creds.has_offline_fallback,
        };

        let mut old_conns = Vec::new();
        {
            let mut state = self.inner.state.lock().map_err(|_| {
                MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
            })?;

            for (_, mut ps) in std::mem::take(&mut state.peers) {
                if let Some(conn) = ps.active.take() {
                    old_conns.push(conn);
                }
            }

            let mut new_peers = BTreeMap::new();
            for entry in creds.peers {
                new_peers.insert(
                    entry.peer_id,
                    PeerState {
                        direct_addrs: entry.direct_addrs,
                        relay_url: entry.relay_url,
                        endpoint_epoch_ms: entry.endpoint_epoch_ms,
                        cert_expires_at_ms: entry.cert_expires_at_ms,
                        status: MobilePeerConnectionStatus::Disconnected,
                        active: None,
                    },
                );
            }

            state.credentials = Some(active_creds);
            state.peers = new_peers;
        }

        for conn in old_conns {
            conn.close_and_abort(
                VarInt::from_u32(0),
                b"credentials rotated",
                "credentials rotated",
                false,
            );
        }

        Ok(())
    }

    /// Apply a freshly verified [`ResolvedContactCard`] to `peer_id` with strict monotonic
    /// anti-rollback checking (`card.endpoint_epoch_ms > peer.endpoint_epoch_ms`), bounded direct
    /// addresses (`MAX_CONTACT_DIRECT_ADDRS`), HTTP/HTTPS relay URL validation, and emit
    /// [`MobilePeerEvent::PeerEndpointsUpdated`].
    pub fn apply_contact_card(
        &self,
        peer_id: &PeerId,
        card: &ResolvedContactCard,
    ) -> Result<(), MobilePeerError> {
        apply_contact_card_inner(&self.inner, peer_id, card)
    }

    /// Idempotently bind a fresh client-only `iroh::Endpoint` (`PortmapperConfig::Disabled`) and
    /// mark the peer engine running.
    pub async fn resume(&self) -> Result<bool, MobilePeerError> {
        resume_inner(Arc::clone(&self.inner)).await
    }

    /// Gracefully suspend the peer engine:
    /// 1. Drain in-flight RPCs up to bounded `suspend_drain` timeout.
    /// 2. Close all QUIC connections & cancel reader/writer tasks while preserving terminal
    ///    `Revoked` states.
    /// 3. Cleanly close and drop the `iroh::Endpoint` within bounded 1.5s timeout.
    pub async fn suspend(&self) -> Result<bool, MobilePeerError> {
        suspend_inner(Arc::clone(&self.inner)).await
    }

    /// Inform the active `iroh::Endpoint` of a network interface change (e.g. Wi-Fi <-> Cellular).
    pub async fn notify_network_change(&self) -> Result<bool, MobilePeerError> {
        let ep = {
            let state = self.inner.state.lock().map_err(|_| {
                MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
            })?;
            state.endpoint.clone()
        };
        if let Some(endpoint) = ep {
            endpoint.network_change().await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Execute the 3-stage dial cascade for `peer_id` (warm reuse -> direct+cached relay ->
    /// optional ContactCard resolver hook -> pure relay fallback) and negotiate the mutual RPC
    /// stream handshake.
    pub async fn connect_peer(
        &self,
        peer_id: &PeerId,
    ) -> Result<MobilePeerConnectionInfo, MobilePeerError> {
        connect_peer_inner(Arc::clone(&self.inner), peer_id.clone()).await
    }

    /// Cleanly disconnect an active RPC stream to `peer_id`.
    pub fn disconnect_peer(&self, peer_id: &PeerId) -> Result<bool, MobilePeerError> {
        let (removed, cert_exp) = {
            let mut state = self.inner.state.lock().map_err(|_| {
                MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
            })?;
            let Some(peer) = state.peers.get_mut(peer_id) else {
                return Err(MobilePeerError::InvalidInput(format!(
                    "unknown peer_id '{peer_id}'"
                )));
            };
            let active = peer.active.take();
            if peer.status != MobilePeerConnectionStatus::Revoked {
                peer.status = MobilePeerConnectionStatus::Disconnected;
            }
            (active, peer.cert_expires_at_ms)
        };

        let disconnected = if let Some(conn) = removed {
            conn.close_and_abort(
                VarInt::from_u32(0),
                b"disconnected by client",
                "disconnected by client",
                false,
            );
            self.inner.emit_event(MobilePeerEvent::ConnectionState {
                peer_id: peer_id.clone(),
                state: MobilePeerConnectionStatus::Disconnected,
                phase: Some("disconnected".to_owned()),
                transport_path: TransportPath::Unreachable,
                rtt_ms: None,
                active_addr: None,
                cert_expires_at_ms: Some(cert_exp),
                error: None,
            });
            true
        } else {
            false
        };

        Ok(disconnected)
    }

    /// Send a pre-built [`RpcRequest`] over `peer_id`'s active multiplexed QUIC RPC stream and
    /// await its correlated [`RpcResponse`].
    pub async fn rpc_request(
        &self,
        peer_id: &PeerId,
        req: RpcRequest,
        timeout: Duration,
    ) -> Result<RpcResponse, MobilePeerError> {
        rpc_request_inner(Arc::clone(&self.inner), peer_id.clone(), req, timeout).await
    }

    /// Construct and execute a correlated JSON-RPC request (`method`, `params`) over `peer_id`'s
    /// active multiplexed QUIC RPC stream.
    pub async fn rpc_call(
        &self,
        peer_id: &PeerId,
        method: String,
        params: Value,
        timeout: Duration,
    ) -> Result<RpcResponse, MobilePeerError> {
        let req_id_str = self.inner.next_request_id();
        let req = RpcRequest::new(req_id_str, method, params);
        rpc_request_inner(Arc::clone(&self.inner), peer_id.clone(), req, timeout).await
    }

    /// Inspect live connection status and path telemetry for `peer_id`.
    pub fn peer_telemetry(&self, peer_id: &PeerId) -> Result<MobilePeerTelemetry, MobilePeerError> {
        let state = self.inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        let Some(peer) = state.peers.get(peer_id) else {
            return Err(MobilePeerError::InvalidInput(format!(
                "unknown peer_id '{peer_id}'"
            )));
        };
        let telemetry = peer
            .active
            .as_ref()
            .filter(|a| a.is_healthy())
            .map(|a| inspect_connection_telemetry(&a.conn))
            .unwrap_or(PeerConnectionTelemetry {
                transport_path: TransportPath::Unreachable,
                rtt_ms: None,
                active_addr: None,
            });
        Ok(MobilePeerTelemetry {
            peer_id: peer_id.clone(),
            status: peer.status,
            transport_path: telemetry.transport_path,
            rtt_ms: telemetry.rtt_ms,
            active_addr: telemetry.active_addr,
            endpoint_epoch_ms: peer.endpoint_epoch_ms,
            direct_addrs: peer.direct_addrs.clone(),
            relay_url: peer.relay_url.clone(),
            cert_expires_at_ms: peer.cert_expires_at_ms,
        })
    }

    /// Return the current [`MobilePeerConnectionStatus`] for `peer_id`.
    pub fn peer_status(
        &self,
        peer_id: &PeerId,
    ) -> Result<MobilePeerConnectionStatus, MobilePeerError> {
        let state = self.inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        let Some(peer) = state.peers.get(peer_id) else {
            return Err(MobilePeerError::InvalidInput(format!(
                "unknown peer_id '{peer_id}'"
            )));
        };
        Ok(peer.status)
    }

    /// Return `(peer_id, status)` for all currently configured peers.
    pub fn all_peer_statuses(&self) -> Vec<(PeerId, MobilePeerConnectionStatus)> {
        if let Ok(state) = self.inner.state.lock() {
            state
                .peers
                .iter()
                .map(|(pid, peer)| (pid.clone(), peer.status))
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Return `true` iff the peer engine currently has a running endpoint.
    pub fn is_running(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|s| s.running && s.endpoint.is_some())
            .unwrap_or(false)
    }
}

/// Bind a client-only `iroh::Endpoint` (`PortmapperConfig::Disabled`, zero inbound ALPNs).
pub async fn bind_client_endpoint(
    owner_key: &Ed25519KeyPair,
    relay_config: &RelayConfig,
) -> Result<Endpoint, MobilePeerError> {
    let iroh_secret = owner_key.to_iroh_secret_key();
    let endpoint = match relay_config {
        RelayConfig::DisabledLocalOnly => Endpoint::builder(presets::Minimal)
            .secret_key(iroh_secret)
            .alpns(vec![])
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| {
                MobilePeerError::TransportError(format!(
                    "failed to configure local bind addr: {err}"
                ))
            })?
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .map_err(|err| {
                MobilePeerError::TransportError(format!(
                    "failed to bind local iroh endpoint: {err}"
                ))
            })?,
        RelayConfig::Custom(url) => {
            let relay_url = RelayUrl::from(url.clone());
            Endpoint::builder(presets::Minimal)
                .secret_key(iroh_secret)
                .alpns(vec![])
                .relay_mode(RelayMode::custom([relay_url]))
                .portmapper_config(PortmapperConfig::Disabled)
                .bind()
                .await
                .map_err(|err| {
                    MobilePeerError::TransportError(format!(
                        "failed to bind custom-relay iroh endpoint: {err}"
                    ))
                })?
        }
        RelayConfig::PublicDefault => Endpoint::builder(presets::N0)
            .secret_key(iroh_secret)
            .alpns(vec![])
            .relay_mode(RelayMode::Default)
            .portmapper_config(PortmapperConfig::Disabled)
            .bind()
            .await
            .map_err(|err| {
                MobilePeerError::TransportError(format!(
                    "failed to bind public-relay iroh endpoint: {err}"
                ))
            })?,
    };
    Ok(endpoint)
}

async fn resume_inner<CertScope>(
    inner: Arc<MobilePeerInner<CertScope>>,
) -> Result<bool, MobilePeerError> {
    {
        let state = inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        if state.running && state.endpoint.is_some() {
            return Ok(true);
        }
    }

    let endpoint = bind_client_endpoint(&inner.owner_key, &inner.relay_config).await?;
    let mut displaced: Option<Endpoint> = None;
    {
        let mut state = inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        if state.running && state.endpoint.is_some() {
            displaced = Some(endpoint);
        } else {
            state.endpoint = Some(endpoint);
            state.running = true;
        }
    }
    if let Some(extra) = displaced {
        let _ = tokio::time::timeout(Duration::from_secs(1), extra.close()).await;
    }

    Ok(true)
}

async fn suspend_inner<CertScope>(
    inner: Arc<MobilePeerInner<CertScope>>,
) -> Result<bool, MobilePeerError> {
    // 1. Bounded drain for in-flight RPC calls.
    let drain_deadline = tokio::time::Instant::now() + inner.timeouts.suspend_drain;
    loop {
        let in_flight: usize = {
            let state = inner.state.lock().map_err(|_| {
                MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
            })?;
            state
                .peers
                .values()
                .filter_map(|p| p.active.as_ref())
                .map(|a| a.in_flight.load(Ordering::Acquire))
                .sum()
        };
        if in_flight == 0 || tokio::time::Instant::now() >= drain_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. Evict all active peer connections (preserving terminal `Revoked` states) and take the
    //    endpoint for clean shutdown.
    let mut conns_to_close = Vec::new();
    let mut events_to_emit = Vec::new();
    let endpoint_to_close = {
        let mut state = inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        state.running = false;
        for (pid, peer) in state.peers.iter_mut() {
            if let Some(active) = peer.active.take() {
                conns_to_close.push(active);
                if peer.status != MobilePeerConnectionStatus::Revoked {
                    peer.status = MobilePeerConnectionStatus::Disconnected;
                    events_to_emit.push(MobilePeerEvent::ConnectionState {
                        peer_id: pid.clone(),
                        state: MobilePeerConnectionStatus::Disconnected,
                        phase: Some("suspended".to_owned()),
                        transport_path: TransportPath::Unreachable,
                        rtt_ms: None,
                        active_addr: None,
                        cert_expires_at_ms: Some(peer.cert_expires_at_ms),
                        error: None,
                    });
                }
            }
        }
        state.endpoint.take()
    };

    for conn in conns_to_close {
        conn.close_and_abort(VarInt::from_u32(0), b"suspended", "client suspended", false);
    }
    for ev in events_to_emit {
        inner.emit_event(ev);
    }

    // 3. Close and drop the iroh::Endpoint within bounded 1.5s timeout so zero UDP FDs leak.
    if let Some(endpoint) = endpoint_to_close {
        let _ = tokio::time::timeout(Duration::from_millis(1_500), endpoint.close()).await;
        drop(endpoint);
    }

    Ok(false)
}

enum DialOutcome<CertScope> {
    Connected(Box<DialedStream<CertScope>>),
    Revoked(String),
    UntrustedServer(String),
    Failed(String),
}

struct DialedStream<CertScope> {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    meta: NegotiatedRpcStreamMeta<CertScope>,
}

/// Happy-Eyeballs stagger before launching the concurrent relay dial alongside direct UDP
/// (150ms: fast LAN direct connects win before relay fires; restrictive 5G NATs connect via
/// relay immediately without stalling through sequential multi-stage timeouts, ADR 0029).
pub const HAPPY_EYEBALLS_RELAY_STAGGER: Duration = Duration::from_millis(150);

/// Race a direct dial future against a relay dial future (staggered by `relay_stagger`).
///
/// - If direct succeeds first, cancels the relay branch and returns `Ok((val, false))`.
/// - If relay succeeds first (e.g. direct UDP black-holed on 5G NAT), cancels the direct branch
///   and returns `Ok((val, true))`.
/// - If one branch fails with a retryable error, waits for the other branch to finish.
/// - If either branch signals a terminal security error (`is_terminal(&err) == true`, such as
///   `Revoked` or `UntrustedServer`), fails closed immediately without waiting for the peer branch.
pub async fn happy_eyeballs_race<T, E, FD, FR, Term>(
    direct: FD,
    relay: FR,
    relay_stagger: Duration,
    is_terminal: Term,
) -> Result<(T, bool), E>
where
    FD: std::future::Future<Output = Result<T, E>>,
    FR: std::future::Future<Output = Result<T, E>>,
    Term: Fn(&E) -> bool,
{
    tokio::pin!(direct);
    let staggered_relay = async move {
        if !relay_stagger.is_zero() {
            tokio::time::sleep(relay_stagger).await;
        }
        relay.await
    };
    tokio::pin!(staggered_relay);

    let mut direct_done = false;
    let mut relay_done = false;
    let mut last_err: Option<E> = None;

    loop {
        if direct_done && relay_done {
            return Err(last_err.expect("at least one branch failed"));
        }
        tokio::select! {
            biased;
            res = &mut direct, if !direct_done => {
                direct_done = true;
                match res {
                    Ok(v) => return Ok((v, false)),
                    Err(e) => {
                        if is_terminal(&e) {
                            return Err(e);
                        }
                        last_err = Some(e);
                    }
                }
            }
            res = &mut staggered_relay, if !relay_done => {
                relay_done = true;
                match res {
                    Ok(v) => return Ok((v, true)),
                    Err(e) => {
                        if is_terminal(&e) {
                            return Err(e);
                        }
                        last_err = Some(e);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_happy_eyeballs<CertScope>(
    endpoint: &Endpoint,
    rpc_alpn: &[u8],
    iroh_pk: IrohPublicKey,
    direct_addrs: &[String],
    relay_url: Option<&str>,
    relay_allowed: bool,
    expected_peer_id: &PeerId,
    local_cert: &SignedNodeCert<CertScope>,
    authorizer: &MeshNodeAuthorizer<CertScope>,
    scope_validator: MobileScopeValidator<CertScope>,
    direct_timeout: Duration,
    relay_timeout: Duration,
    handshake_timeout: Duration,
) -> DialOutcome<CertScope>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned,
{
    let effective_relay = if relay_allowed { relay_url } else { None };
    match (!direct_addrs.is_empty(), effective_relay) {
        (true, Some(relay)) => {
            let direct_addr = build_endpoint_addr(iroh_pk, direct_addrs, None);
            let relay_addr = build_endpoint_addr(iroh_pk, &[], Some(relay));
            let map_outcome = |out: DialOutcome<CertScope>| -> Result<Box<DialedStream<CertScope>>, DialOutcome<CertScope>> {
                match out {
                    DialOutcome::Connected(d) => Ok(d),
                    other => Err(other),
                }
            };
            let direct_fut = async {
                map_outcome(
                    dial_and_handshake(
                        endpoint,
                        rpc_alpn,
                        direct_addr,
                        expected_peer_id,
                        local_cert,
                        authorizer,
                        scope_validator,
                        direct_timeout,
                        handshake_timeout,
                    )
                    .await,
                )
            };
            let relay_fut = async {
                map_outcome(
                    dial_and_handshake(
                        endpoint,
                        rpc_alpn,
                        relay_addr,
                        expected_peer_id,
                        local_cert,
                        authorizer,
                        scope_validator,
                        relay_timeout,
                        handshake_timeout,
                    )
                    .await,
                )
            };
            match happy_eyeballs_race(direct_fut, relay_fut, HAPPY_EYEBALLS_RELAY_STAGGER, |err| {
                matches!(
                    err,
                    DialOutcome::Revoked(_) | DialOutcome::UntrustedServer(_)
                )
            })
            .await
            {
                Ok((dialed, _via_relay)) => DialOutcome::Connected(dialed),
                Err(err_outcome) => err_outcome,
            }
        }
        (true, None) => {
            let addr = build_endpoint_addr(iroh_pk, direct_addrs, None);
            dial_and_handshake(
                endpoint,
                rpc_alpn,
                addr,
                expected_peer_id,
                local_cert,
                authorizer,
                scope_validator,
                direct_timeout,
                handshake_timeout,
            )
            .await
        }
        (false, Some(relay)) => {
            let addr = build_endpoint_addr(iroh_pk, &[], Some(relay));
            dial_and_handshake(
                endpoint,
                rpc_alpn,
                addr,
                expected_peer_id,
                local_cert,
                authorizer,
                scope_validator,
                relay_timeout,
                handshake_timeout,
            )
            .await
        }
        (false, None) => DialOutcome::Failed("no reachable endpoints for peer".to_owned()),
    }
}

async fn connect_peer_inner<CertScope>(
    inner: Arc<MobilePeerInner<CertScope>>,
    peer_id: PeerId,
) -> Result<MobilePeerConnectionInfo, MobilePeerError>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let dial_lock = inner.dial_lock_for(&peer_id);
    let _singleflight = dial_lock.lock().await;

    // Stage 0: Check preconditions, terminal Revoked state, and warm healthy stream reuse.
    let (
        endpoint,
        local_cert,
        authorizer,
        resolver,
        has_offline_fallback,
        cached_addrs,
        cached_relay,
        cached_epoch,
        cert_expires_at_ms,
        stale_conn,
        existing_relay_info,
    ) = {
        let mut state = inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;

        let Some(endpoint) = state.endpoint.clone().filter(|_| state.running) else {
            return Err(MobilePeerError::NotConnected(
                "mesh client is suspended; call resume() before connecting".to_owned(),
            ));
        };
        let Some(ref creds) = state.credentials else {
            return Err(MobilePeerError::NotConfigured(
                "mesh credentials not configured; call apply_credentials() first".to_owned(),
            ));
        };
        if current_unix_ms() >= creds.local_cert_expires_at_ms {
            return Err(MobilePeerError::VerificationFailed(
                "local owner_node_cert has expired; re-pairing or renewal required".to_owned(),
            ));
        }
        let local_cert = creds.local_cert.clone();
        let authorizer = creds.authorizer.clone();
        let resolver = creds.contact_card_resolver.clone();
        let has_offline_fallback = creds.has_offline_fallback;

        let Some(peer) = state.peers.get_mut(&peer_id) else {
            return Err(MobilePeerError::InvalidInput(format!(
                "unknown peer_id '{peer_id}'"
            )));
        };

        if peer.status == MobilePeerConnectionStatus::Revoked {
            return Err(MobilePeerError::Revoked(format!(
                "peer '{peer_id}' revoked this device; re-pairing required"
            )));
        }

        let existing_relay_info = if let Some(ref active) = peer.active
            && active.is_healthy()
        {
            let telemetry = inspect_connection_telemetry(&active.conn);
            let info = MobilePeerConnectionInfo {
                peer_id: peer_id.clone(),
                transport_path: telemetry.transport_path,
                rtt_ms: telemetry.rtt_ms,
                active_addr: telemetry.active_addr,
                protocol_version: active.meta.protocol_version,
                daemon_version: active.meta.daemon_version.clone(),
                cert_expires_at_ms: peer.cert_expires_at_ms,
            };
            // Already healthy on direct QUIC/local OR no direct endpoints to promote -> warm reuse!
            if telemetry.transport_path != TransportPath::Relay || peer.direct_addrs.is_empty() {
                return Ok(info);
            }
            // Healthy on Relay with direct endpoints available -> attempt make-before-break direct
            // promotion WITHOUT tearing down `peer.active` first (ADR 0029)!
            Some(info)
        } else {
            None
        };

        // Evict zombie/broken stream unconditionally; preserve healthy relay during make-before-break!
        let stale_conn = if existing_relay_info.is_none() {
            peer.status = MobilePeerConnectionStatus::Connecting;
            peer.active.take()
        } else {
            None
        };
        (
            endpoint,
            local_cert,
            authorizer,
            resolver,
            has_offline_fallback,
            peer.direct_addrs.clone(),
            peer.relay_url.clone(),
            peer.endpoint_epoch_ms,
            peer.cert_expires_at_ms,
            stale_conn,
            existing_relay_info,
        )
    };

    if let Some(stale) = stale_conn {
        stale.close_and_abort(
            VarInt::from_u32(0),
            b"evicting stale stream",
            "evicting stale stream",
            false,
        );
    }

    let relay_allowed = !matches!(inner.relay_config, RelayConfig::DisabledLocalOnly);
    let scope_validator = inner.scope_validator();
    let iroh_pk = peer_id_to_iroh_pk(&peer_id)?;

    // Make-before-break direct promotion path: we already have a healthy Relay stream, so probe
    // direct endpoints ONLY without disconnecting the live Relay stream first.
    if let Some(relay_info) = existing_relay_info {
        let direct_addr = build_endpoint_addr(iroh_pk, &cached_addrs, None);
        match dial_and_handshake(
            &endpoint,
            &inner.rpc_alpn,
            direct_addr,
            &peer_id,
            &local_cert,
            &authorizer,
            scope_validator,
            inner.timeouts.stage1,
            inner.timeouts.handshake,
        )
        .await
        {
            DialOutcome::Connected(dialed) => {
                return install_connected_stream(inner, peer_id, *dialed, cert_expires_at_ms);
            }
            DialOutcome::Revoked(msg) => {
                mark_peer_revoked(&inner, &peer_id, cert_expires_at_ms, &msg);
                return Err(MobilePeerError::Revoked(msg));
            }
            DialOutcome::UntrustedServer(msg) => {
                // Make-before-break safety: preserve the already-authenticated live Relay stream
                // instead of marking `peer.status = Disconnected` when an unauthenticated direct
                // probe fails verification (ADR 0029).
                warn!(
                    peer = %peer_id,
                    error = %msg,
                    "direct promotion probe rejected untrusted endpoint; preserving live relay stream"
                );
                return Ok(relay_info);
            }
            DialOutcome::Failed(_) => {
                // Direct promotion probe failed: keep existing healthy Relay stream untouched!
                return Ok(relay_info);
            }
        }
    }

    let mut last_error = String::from("no reachable endpoints for peer");
    let mut latest_relay = cached_relay.clone();

    // Stage 1: Happy-Eyeballs concurrent direct + cached relay race (ADR 0029).
    if !cached_addrs.is_empty() || (relay_allowed && cached_relay.is_some()) {
        inner.emit_event(MobilePeerEvent::ConnectionState {
            peer_id: peer_id.clone(),
            state: MobilePeerConnectionStatus::Connecting,
            phase: Some("happy_eyeballs_dial".to_owned()),
            transport_path: TransportPath::Unknown,
            rtt_ms: None,
            active_addr: None,
            cert_expires_at_ms: Some(cert_expires_at_ms),
            error: None,
        });

        match dial_happy_eyeballs(
            &endpoint,
            &inner.rpc_alpn,
            iroh_pk,
            &cached_addrs,
            cached_relay.as_deref(),
            relay_allowed,
            &peer_id,
            &local_cert,
            &authorizer,
            scope_validator,
            inner.timeouts.stage1,
            inner.timeouts.stage3.max(inner.timeouts.stage1),
            inner.timeouts.handshake,
        )
        .await
        {
            DialOutcome::Connected(dialed) => {
                return install_connected_stream(inner, peer_id, *dialed, cert_expires_at_ms);
            }
            DialOutcome::Revoked(msg) => {
                mark_peer_revoked(&inner, &peer_id, cert_expires_at_ms, &msg);
                return Err(MobilePeerError::Revoked(msg));
            }
            DialOutcome::UntrustedServer(msg) => {
                mark_peer_disconnected(&inner, &peer_id, cert_expires_at_ms, &msg);
                return Err(MobilePeerError::VerificationFailed(msg));
            }
            DialOutcome::Failed(msg) => {
                last_error = msg;
            }
        }
    }

    // Stage 2: Optional ContactCard resolver hook fallback -> immediate direct QUIC dial.
    if let Some(ref resolve_card) = resolver {
        inner.emit_event(MobilePeerEvent::ConnectionState {
            peer_id: peer_id.clone(),
            state: MobilePeerConnectionStatus::Connecting,
            phase: Some("fetching_contact_card".to_owned()),
            transport_path: TransportPath::Unknown,
            rtt_ms: None,
            active_addr: None,
            cert_expires_at_ms: Some(cert_expires_at_ms),
            error: None,
        });

        match resolve_card(peer_id.clone(), cached_epoch).await {
            Ok(card) => {
                // Apply monotonic anti-rollback and emit PeerEndpointsUpdated.
                let applied = apply_contact_card_inner(&inner, &peer_id, &card);
                match applied {
                    Ok(()) => {
                        latest_relay = card.relay_url.clone().or(latest_relay);
                        inner.emit_event(MobilePeerEvent::ConnectionState {
                            peer_id: peer_id.clone(),
                            state: MobilePeerConnectionStatus::Connecting,
                            phase: Some("direct_dial_after_card".to_owned()),
                            transport_path: TransportPath::Unknown,
                            rtt_ms: None,
                            active_addr: None,
                            cert_expires_at_ms: Some(cert_expires_at_ms),
                            error: None,
                        });

                        match dial_happy_eyeballs(
                            &endpoint,
                            &inner.rpc_alpn,
                            iroh_pk,
                            &card.direct_addrs,
                            card.relay_url.as_deref(),
                            relay_allowed,
                            &peer_id,
                            &local_cert,
                            &authorizer,
                            scope_validator,
                            inner.timeouts.stage2,
                            inner.timeouts.stage3.max(inner.timeouts.stage2),
                            inner.timeouts.handshake,
                        )
                        .await
                        {
                            DialOutcome::Connected(dialed) => {
                                return install_connected_stream(
                                    inner,
                                    peer_id,
                                    *dialed,
                                    cert_expires_at_ms,
                                );
                            }
                            DialOutcome::Revoked(msg) => {
                                mark_peer_revoked(&inner, &peer_id, cert_expires_at_ms, &msg);
                                return Err(MobilePeerError::Revoked(msg));
                            }
                            DialOutcome::UntrustedServer(msg) => {
                                mark_peer_disconnected(&inner, &peer_id, cert_expires_at_ms, &msg);
                                return Err(MobilePeerError::VerificationFailed(msg));
                            }
                            DialOutcome::Failed(msg) => {
                                last_error = msg;
                            }
                        }
                    }
                    Err(err) => {
                        last_error = format!("{last_error}; ContactCard fallback failed: {err}");
                    }
                }
            }
            Err(err) => {
                last_error = format!("{last_error}; ContactCard fallback failed: {err}");
            }
        }
    }

    // Stage 3: Pure relay fallback (if relay enabled and peer has a relay_url).
    if relay_allowed && let Some(ref relay_url) = latest_relay {
        inner.emit_event(MobilePeerEvent::ConnectionState {
            peer_id: peer_id.clone(),
            state: MobilePeerConnectionStatus::Connecting,
            phase: Some("relay_fallback".to_owned()),
            transport_path: TransportPath::Relay,
            rtt_ms: None,
            active_addr: Some(relay_url.clone()),
            cert_expires_at_ms: Some(cert_expires_at_ms),
            error: None,
        });

        let addr = build_endpoint_addr(iroh_pk, &[], Some(relay_url.as_str()));
        match dial_and_handshake(
            &endpoint,
            &inner.rpc_alpn,
            addr,
            &peer_id,
            &local_cert,
            &authorizer,
            scope_validator,
            inner.timeouts.stage3,
            inner.timeouts.handshake,
        )
        .await
        {
            DialOutcome::Connected(dialed) => {
                return install_connected_stream(inner, peer_id, *dialed, cert_expires_at_ms);
            }
            DialOutcome::Revoked(msg) => {
                mark_peer_revoked(&inner, &peer_id, cert_expires_at_ms, &msg);
                return Err(MobilePeerError::Revoked(msg));
            }
            DialOutcome::UntrustedServer(msg) => {
                mark_peer_disconnected(&inner, &peer_id, cert_expires_at_ms, &msg);
                return Err(MobilePeerError::VerificationFailed(msg));
            }
            DialOutcome::Failed(msg) => {
                last_error = msg;
            }
        }
    }

    // All stages failed: transition to OfflineNote (if offline fallback configured) or Disconnected.
    let final_status = if has_offline_fallback {
        MobilePeerConnectionStatus::OfflineNote
    } else {
        MobilePeerConnectionStatus::Disconnected
    };
    if let Ok(mut state) = inner.state.lock()
        && let Some(peer) = state.peers.get_mut(&peer_id)
        && peer.status != MobilePeerConnectionStatus::Revoked
    {
        peer.status = final_status;
    }
    inner.emit_event(MobilePeerEvent::ConnectionState {
        peer_id,
        state: final_status,
        phase: Some("unreachable".to_owned()),
        transport_path: TransportPath::Unreachable,
        rtt_ms: None,
        active_addr: None,
        cert_expires_at_ms: Some(cert_expires_at_ms),
        error: Some(last_error.clone()),
    });

    Err(MobilePeerError::TransportError(last_error))
}

fn sanitize_contact_direct_addrs(direct_addrs: &[String]) -> Vec<String> {
    direct_addrs
        .iter()
        .filter_map(|raw| {
            let sock = raw.parse::<SocketAddr>().ok()?;
            if sock.ip().is_unspecified() || sock.port() == 0 {
                return None;
            }
            Some(sock.to_string())
        })
        .take(MAX_CONTACT_DIRECT_ADDRS)
        .collect()
}

fn apply_contact_card_inner<CertScope>(
    inner: &Arc<MobilePeerInner<CertScope>>,
    peer_id: &PeerId,
    card: &ResolvedContactCard,
) -> Result<(), MobilePeerError> {
    if let Some(ref raw_relay) = card.relay_url {
        validate_http_relay_url(raw_relay).map_err(|err| {
            MobilePeerError::InvalidInput(format!("invalid ContactCard relay_url: {err}"))
        })?;
    }
    let sanitized_addrs = sanitize_contact_direct_addrs(&card.direct_addrs);
    {
        let mut state = inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        let Some(peer) = state.peers.get_mut(peer_id) else {
            return Err(MobilePeerError::InvalidInput(format!(
                "unknown peer_id '{peer_id}'"
            )));
        };
        if card.endpoint_epoch_ms <= peer.endpoint_epoch_ms {
            return Err(MobilePeerError::VerificationFailed(format!(
                "stale ContactCard rejected: ts_ms {} <= cached endpoint_epoch_ms {}",
                card.endpoint_epoch_ms, peer.endpoint_epoch_ms
            )));
        }
        peer.direct_addrs = sanitized_addrs.clone();
        peer.relay_url = card.relay_url.clone();
        peer.endpoint_epoch_ms = card.endpoint_epoch_ms;
    }

    inner.emit_event(MobilePeerEvent::PeerEndpointsUpdated {
        peer_id: peer_id.clone(),
        direct_addrs: sanitized_addrs,
        relay_url: card.relay_url.clone(),
        endpoint_epoch_ms: card.endpoint_epoch_ms,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dial_and_handshake<CertScope>(
    endpoint: &Endpoint,
    rpc_alpn: &[u8],
    addr: EndpointAddr,
    expected_peer_id: &PeerId,
    local_cert: &SignedNodeCert<CertScope>,
    authorizer: &MeshNodeAuthorizer<CertScope>,
    scope_validator: MobileScopeValidator<CertScope>,
    dial_timeout: Duration,
    handshake_timeout: Duration,
) -> DialOutcome<CertScope>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned,
{
    let conn = match tokio::time::timeout(dial_timeout, endpoint.connect(addr, rpc_alpn)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => return DialOutcome::Failed(format!("QUIC connect failed: {err}")),
        Err(_) => {
            return DialOutcome::Failed(format!(
                "QUIC connect timed out after {}ms",
                dial_timeout.as_millis()
            ));
        }
    };

    let (mut send, mut recv) = match tokio::time::timeout(handshake_timeout, conn.open_bi()).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            if is_revocation_close_reason(conn.close_reason()) {
                return DialOutcome::Revoked(format!("peer revoked this device: {err}"));
            }
            conn.close(VarInt::from_u32(0), b"open_bi failed");
            return DialOutcome::Failed(format!("open_bi failed: {err}"));
        }
        Err(_) => {
            conn.close(VarInt::from_u32(0), b"open_bi timeout");
            return DialOutcome::Failed("open_bi timed out".to_owned());
        }
    };

    let now_ms = current_unix_ms();
    let default_caps: Vec<String> = DEFAULT_NODE_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_owned())
        .collect();
    match perform_rpc_stream_client_handshake_with_validator(
        &conn,
        &mut send,
        &mut recv,
        local_cert,
        authorizer,
        &default_caps,
        vec![],
        None,
        now_ms,
        handshake_timeout,
        scope_validator,
    )
    .await
    {
        Ok(meta) => {
            if meta.remote_peer_id != *expected_peer_id {
                conn.close(IROH_ERR_UNAUTHORIZED, b"peer_id mismatch");
                return DialOutcome::UntrustedServer(format!(
                    "TLS remote peer '{}' does not match expected '{expected_peer_id}'",
                    meta.remote_peer_id
                ));
            }
            DialOutcome::Connected(Box::new(DialedStream {
                conn,
                send,
                recv,
                meta,
            }))
        }
        Err(BusError::Unauthorized(msg)) => {
            let lowered = msg.to_ascii_lowercase();
            let remote_rejected = (lowered.contains("rejected rpc stream handshake")
                || lowered.contains("rejected /epsilon/rpc/1 handshake"))
                && (lowered.contains("(revoked)") || lowered.contains("(unauthorized)"));
            let close_revoked = is_revocation_close_reason(conn.close_reason());
            conn.close(IROH_ERR_UNAUTHORIZED, b"handshake unauthorized");
            if remote_rejected || close_revoked {
                DialOutcome::Revoked(msg)
            } else {
                DialOutcome::UntrustedServer(msg)
            }
        }
        Err(err) => {
            let close_revoked = is_revocation_close_reason(conn.close_reason());
            conn.close(VarInt::from_u32(0), b"handshake failed");
            if close_revoked {
                DialOutcome::Revoked(format!("peer revoked this device during handshake: {err}"))
            } else {
                DialOutcome::Failed(format!("rpc handshake failed: {err}"))
            }
        }
    }
}

fn install_connected_stream<CertScope>(
    inner: Arc<MobilePeerInner<CertScope>>,
    peer_id: PeerId,
    dialed: DialedStream<CertScope>,
    cert_expires_at_ms: u64,
) -> Result<MobilePeerConnectionInfo, MobilePeerError>
where
    CertScope: Send + Sync + 'static,
{
    let DialedStream {
        conn,
        send,
        recv,
        meta,
    } = dialed;

    let telemetry = inspect_connection_telemetry(&conn);
    let conn_info = MobilePeerConnectionInfo {
        peer_id: peer_id.clone(),
        transport_path: telemetry.transport_path,
        rtt_ms: telemetry.rtt_ms,
        active_addr: telemetry.active_addr.clone(),
        protocol_version: meta.protocol_version,
        daemon_version: meta.daemon_version.clone(),
        cert_expires_at_ms,
    };

    // Sanitize post-auth advertised endpoints from the authenticated remote server.
    let valid_adv_addrs = sanitize_contact_direct_addrs(&meta.advertised_addrs);
    let valid_adv_relay = meta
        .advertised_relay_url
        .as_deref()
        .filter(|u| validate_http_relay_url(u).is_ok())
        .map(ToOwned::to_owned);

    let mut endpoints_event: Option<MobilePeerEvent> = None;
    let install_result: Result<Option<ActivePeerConnection<CertScope>>, MobilePeerError> = {
        let mut state = inner.state.lock().map_err(|_| {
            conn.close(VarInt::from_u32(0), b"state lock poisoned");
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        match state.peers.get_mut(&peer_id) {
            None => Err(MobilePeerError::InvalidInput(format!(
                "peer '{peer_id}' removed during connect"
            ))),
            Some(peer) if peer.status == MobilePeerConnectionStatus::Revoked => {
                // `SEC-07`: NEVER resurrect a peer that was revoked concurrently while dialing!
                Err(MobilePeerError::Revoked(format!(
                    "peer '{peer_id}' revoked this device; re-pairing required"
                )))
            }
            Some(peer) => {
                let (request_tx, request_rx) =
                    tokio_mpsc::channel::<RpcRequest>(OUTBOUND_RPC_QUEUE_CAPACITY);
                let pending = Arc::new(StdMutex::new(PendingRpcMap::new()));
                let alive = Arc::new(AtomicBool::new(true));
                let in_flight = Arc::new(AtomicUsize::new(0));

                let writer_alive = Arc::clone(&alive);
                let writer_conn = conn.clone();
                let writer_handle = tokio::spawn(async move {
                    run_rpc_writer(send, request_rx, writer_alive, writer_conn).await;
                });

                let reader_inner = Arc::clone(&inner);
                let reader_peer_id = peer_id.clone();
                let reader_conn = conn.clone();
                let reader_pending = Arc::clone(&pending);
                let reader_alive = Arc::clone(&alive);
                let reader_handle = tokio::spawn(async move {
                    run_rpc_reader(
                        reader_inner,
                        reader_peer_id,
                        recv,
                        reader_conn,
                        reader_pending,
                        reader_alive,
                        cert_expires_at_ms,
                    )
                    .await;
                });

                let mut updated = false;
                if !valid_adv_addrs.is_empty() && valid_adv_addrs != peer.direct_addrs {
                    peer.direct_addrs = valid_adv_addrs;
                    updated = true;
                }
                if valid_adv_relay.is_some() && valid_adv_relay != peer.relay_url {
                    peer.relay_url = valid_adv_relay;
                    updated = true;
                }
                if updated {
                    let now_ms = current_unix_ms();
                    peer.endpoint_epoch_ms = peer.endpoint_epoch_ms.max(now_ms);
                    endpoints_event = Some(MobilePeerEvent::PeerEndpointsUpdated {
                        peer_id: peer_id.clone(),
                        direct_addrs: peer.direct_addrs.clone(),
                        relay_url: peer.relay_url.clone(),
                        endpoint_epoch_ms: peer.endpoint_epoch_ms,
                    });
                }

                peer.status = MobilePeerConnectionStatus::Connected;
                Ok(peer.active.replace(ActivePeerConnection {
                    conn: conn.clone(),
                    meta,
                    request_tx,
                    pending,
                    writer_handle,
                    reader_handle,
                    alive,
                    in_flight,
                }))
            }
        }
    };

    let superseded_active = match install_result {
        Ok(superseded) => superseded,
        Err(err) => {
            // Immediately close un-installed conn without leaking reader/writer tasks.
            let close_code = if matches!(err, MobilePeerError::Revoked(_)) {
                IROH_ERR_UNAUTHORIZED
            } else {
                VarInt::from_u32(0)
            };
            conn.close(close_code, b"install aborted");
            return Err(err);
        }
    };

    // Make-before-break: retire any superseded route strictly AFTER the new stream is live,
    // draining any in-flight RPCs on the old stream up to a bounded timeout before closing!
    if let Some(old_active) = superseded_active {
        if old_active.in_flight.load(Ordering::Acquire) == 0 {
            old_active.close_and_abort(
                VarInt::from_u32(0),
                b"superseded by promoted route",
                "superseded by promoted route",
                false,
            );
        } else {
            let drain_timeout = inner.timeouts.suspend_drain.min(Duration::from_secs(2));
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + drain_timeout;
                while old_active.in_flight.load(Ordering::Acquire) > 0
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                old_active.close_and_abort(
                    VarInt::from_u32(0),
                    b"superseded by promoted route",
                    "superseded by promoted route",
                    false,
                );
            });
        }
    }

    if let Some(ev) = endpoints_event {
        inner.emit_event(ev);
    }
    inner.emit_event(MobilePeerEvent::ConnectionState {
        peer_id,
        state: MobilePeerConnectionStatus::Connected,
        phase: Some("connected".to_owned()),
        transport_path: conn_info.transport_path,
        rtt_ms: conn_info.rtt_ms,
        active_addr: conn_info.active_addr.clone(),
        cert_expires_at_ms: Some(cert_expires_at_ms),
        error: None,
    });

    Ok(conn_info)
}

async fn run_rpc_writer(
    mut send: SendStream,
    mut rx: tokio_mpsc::Receiver<RpcRequest>,
    alive: Arc<AtomicBool>,
    conn: Connection,
) {
    while let Some(req) = rx.recv().await {
        let mut line = match serde_json::to_string(&req) {
            Ok(s) => s,
            Err(err) => {
                warn!("failed to serialize RpcRequest: {err}");
                continue;
            }
        };
        line.push('\n');
        if line.len() > MAX_FRAME_BYTES {
            warn!(
                "dropping oversized outbound RpcRequest ({} bytes)",
                line.len()
            );
            continue;
        }
        if let Err(err) = send.write_all(line.as_bytes()).await {
            warn!("RPC stream write failed: {err}");
            break;
        }
    }
    alive.store(false, Ordering::Release);
    let _ = send.finish();
    if conn.close_reason().is_none() {
        conn.close(VarInt::from_u32(0), b"writer closed");
    }
}

/// Classify a trimmed NDJSON inbound line into either a correlated [`RpcResponse`] or a raw
/// non-response inbound frame (e.g., server-pushed event), failing closed on invalid JSON or
/// malformed response frames.
fn classify_inbound_ndjson(trimmed: &[u8]) -> Result<Option<RpcResponse>, String> {
    let value: Value =
        serde_json::from_slice(trimmed).map_err(|err| format!("invalid JSON frame: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err("inbound frame must be a JSON object".to_owned());
    };
    let is_response = match obj.get("frame").and_then(Value::as_str) {
        Some("response") => true,
        Some(_) => false,
        None => obj.contains_key("id") && (obj.contains_key("result") || obj.contains_key("error")),
    };
    if is_response {
        let resp: RpcResponse = serde_json::from_slice(trimmed)
            .map_err(|err| format!("malformed RpcResponse: {err}"))?;
        Ok(Some(resp))
    } else {
        Ok(None)
    }
}

async fn run_rpc_reader<CertScope>(
    inner: Arc<MobilePeerInner<CertScope>>,
    peer_id: PeerId,
    mut recv: RecvStream,
    conn: Connection,
    pending: Arc<StdMutex<PendingRpcMap>>,
    alive: Arc<AtomicBool>,
    cert_expires_at_ms: u64,
) {
    let mut read_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let disconnect_reason: String;

    'outer: loop {
        // Process all complete NDJSON lines already buffered.
        while let Some(nl_pos) = read_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = read_buf.drain(..=nl_pos).collect();
            let trimmed = trim_ndjson_line(&line_bytes);
            if trimmed.is_empty() {
                continue;
            }
            match classify_inbound_ndjson(trimmed) {
                Ok(Some(resp)) => {
                    let id_key = rpc_id_to_key(&resp.id);
                    let waiter = pending
                        .lock()
                        .ok()
                        .and_then(|mut map| map.waiters.remove(&id_key));
                    if let Some(tx) = waiter {
                        let _ = tx.send(Ok(resp));
                    }
                }
                Ok(None) => {
                    inner.emit_event(MobilePeerEvent::InboundFrame {
                        peer_id: peer_id.clone(),
                        raw_json: trimmed.to_vec(),
                    });
                }
                Err(err) => {
                    warn!("malformed inbound frame from peer '{peer_id}': {err}");
                    disconnect_reason = format!("malformed inbound frame: {err}");
                    break 'outer;
                }
            }
        }

        if read_buf.len() > MAX_FRAME_BYTES {
            disconnect_reason = format!(
                "peer '{peer_id}' exceeded MAX_FRAME_BYTES ({MAX_FRAME_BYTES}) without newline"
            );
            break 'outer;
        }

        match recv.read(&mut chunk).await {
            Ok(Some(n)) => {
                read_buf.extend_from_slice(&chunk[..n]);
                if read_buf.len() > MAX_FRAME_BYTES + 4096 {
                    disconnect_reason =
                        format!("peer '{peer_id}' exceeded MAX_FRAME_BYTES ({MAX_FRAME_BYTES})");
                    break 'outer;
                }
            }
            Ok(None) => {
                disconnect_reason = "peer closed /epsilon/rpc/1 stream".to_owned();
                break 'outer;
            }
            Err(err) => {
                disconnect_reason = format!("stream read error: {err}");
                break 'outer;
            }
        }
    }

    alive.store(false, Ordering::Release);

    // Briefly await connection close reason if the peer simultaneously closed the QUIC connection
    // (e.g. live revocation sending `ERR_UNAUTHORIZED` / `b"revoked"`).
    let close_reason = match conn.close_reason() {
        Some(r) => Some(r),
        None => tokio::time::timeout(Duration::from_millis(80), conn.closed())
            .await
            .ok(),
    };
    let revoked = is_revocation_close_reason(close_reason);

    if let Ok(mut map) = pending.lock() {
        map.fail_all(disconnect_reason.clone(), revoked);
    }

    if revoked {
        mark_peer_revoked(&inner, &peer_id, cert_expires_at_ms, &disconnect_reason);
    } else {
        // Only emit disconnect transition if this connection is still the peer's active connection
        // (avoids spurious transitions after explicit `suspend()` or `disconnect_peer()`).
        let was_active = {
            if let Ok(mut state) = inner.state.lock()
                && let Some(peer) = state.peers.get_mut(&peer_id)
            {
                let matches_this = peer
                    .active
                    .as_ref()
                    .is_some_and(|a| a.conn.stable_id() == conn.stable_id());
                if matches_this {
                    peer.active = None;
                    if peer.status != MobilePeerConnectionStatus::Revoked {
                        peer.status = MobilePeerConnectionStatus::Disconnected;
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if was_active {
            inner.emit_event(MobilePeerEvent::ConnectionState {
                peer_id,
                state: MobilePeerConnectionStatus::Disconnected,
                phase: Some("disconnected".to_owned()),
                transport_path: TransportPath::Unreachable,
                rtt_ms: None,
                active_addr: None,
                cert_expires_at_ms: Some(cert_expires_at_ms),
                error: Some(disconnect_reason),
            });
        }
    }
}

async fn rpc_request_inner<CertScope>(
    inner: Arc<MobilePeerInner<CertScope>>,
    peer_id: PeerId,
    req: RpcRequest,
    timeout: Duration,
) -> Result<RpcResponse, MobilePeerError> {
    let (request_tx, pending, in_flight) = {
        let state = inner.state.lock().map_err(|_| {
            MobilePeerError::InternalState("mesh client state lock poisoned".to_owned())
        })?;
        let Some(peer) = state.peers.get(&peer_id) else {
            return Err(MobilePeerError::InvalidInput(format!(
                "unknown peer_id '{peer_id}'"
            )));
        };
        if peer.status == MobilePeerConnectionStatus::Revoked {
            return Err(MobilePeerError::Revoked(format!(
                "peer '{peer_id}' revoked this device"
            )));
        }
        let Some(ref active) = peer.active else {
            return Err(MobilePeerError::NotConnected(format!(
                "not connected to peer '{peer_id}'"
            )));
        };
        if !active.is_healthy() {
            return Err(MobilePeerError::NotConnected(format!(
                "connection to peer '{peer_id}' is no longer active"
            )));
        }
        (
            active.request_tx.clone(),
            Arc::clone(&active.pending),
            Arc::clone(&active.in_flight),
        )
    };

    let req_id_key = rpc_id_to_key(&req.id);
    let (resp_tx, resp_rx) = oneshot::channel();

    {
        let mut map = pending.lock().map_err(|_| {
            MobilePeerError::InternalState("pending RPC map lock poisoned".to_owned())
        })?;
        if let Some(ref reason) = map.closed_reason {
            return if map.closed_revoked {
                Err(MobilePeerError::Revoked(reason.clone()))
            } else {
                Err(MobilePeerError::NotConnected(reason.clone()))
            };
        }
        map.waiters.insert(req_id_key.clone(), resp_tx);
    }

    in_flight.fetch_add(1, Ordering::AcqRel);
    struct InFlightGuard(Arc<AtomicUsize>);
    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _guard = InFlightGuard(in_flight);

    if request_tx.send(req).await.is_err() {
        if let Ok(mut map) = pending.lock() {
            map.waiters.remove(&req_id_key);
        }
        return Err(MobilePeerError::NotConnected(format!(
            "failed to enqueue RPC request on peer '{peer_id}'"
        )));
    }

    match tokio::time::timeout(timeout, resp_rx).await {
        Ok(Ok(Ok(resp))) => Ok(resp),
        Ok(Ok(Err(err))) => Err(err),
        Ok(Err(_)) => Err(MobilePeerError::NotConnected(format!(
            "RPC response channel closed for peer '{peer_id}'"
        ))),
        Err(_) => {
            if let Ok(mut map) = pending.lock() {
                map.waiters.remove(&req_id_key);
            }
            Err(MobilePeerError::Timeout(format!(
                "RPC call timed out after {}ms",
                timeout.as_millis()
            )))
        }
    }
}

fn mark_peer_revoked<CertScope>(
    inner: &Arc<MobilePeerInner<CertScope>>,
    peer_id: &PeerId,
    cert_exp: u64,
    reason: &str,
) {
    let old_conn = {
        if let Ok(mut state) = inner.state.lock()
            && let Some(peer) = state.peers.get_mut(peer_id)
        {
            peer.status = MobilePeerConnectionStatus::Revoked;
            peer.active.take()
        } else {
            None
        }
    };
    if let Some(conn) = old_conn {
        conn.close_and_abort(IROH_ERR_UNAUTHORIZED, b"revoked", reason, true);
    }
    inner.emit_event(MobilePeerEvent::ConnectionState {
        peer_id: peer_id.clone(),
        state: MobilePeerConnectionStatus::Revoked,
        phase: Some("revoked".to_owned()),
        transport_path: TransportPath::Unreachable,
        rtt_ms: None,
        active_addr: None,
        cert_expires_at_ms: Some(cert_exp),
        error: Some(reason.to_owned()),
    });
}

fn mark_peer_disconnected<CertScope>(
    inner: &Arc<MobilePeerInner<CertScope>>,
    peer_id: &PeerId,
    cert_exp: u64,
    reason: &str,
) {
    if let Ok(mut state) = inner.state.lock()
        && let Some(peer) = state.peers.get_mut(peer_id)
        && peer.status != MobilePeerConnectionStatus::Revoked
    {
        peer.status = MobilePeerConnectionStatus::Disconnected;
    }
    inner.emit_event(MobilePeerEvent::ConnectionState {
        peer_id: peer_id.clone(),
        state: MobilePeerConnectionStatus::Disconnected,
        phase: Some("disconnected".to_owned()),
        transport_path: TransportPath::Unreachable,
        rtt_ms: None,
        active_addr: None,
        cert_expires_at_ms: Some(cert_exp),
        error: Some(reason.to_owned()),
    });
}

fn is_revocation_close_reason(reason: Option<ConnectionError>) -> bool {
    match reason {
        Some(ConnectionError::ApplicationClosed(close)) => {
            if close.error_code == IROH_ERR_UNAUTHORIZED {
                return true;
            }
            if let Ok(text) = std::str::from_utf8(&close.reason) {
                let lower = text.to_ascii_lowercase();
                return lower.contains("revoked") || lower.contains("unauthorized");
            }
            false
        }
        _ => false,
    }
}

fn decode_strict_64_lower_hex(raw: &str, label: &str) -> Result<[u8; 32], MobilePeerError> {
    if !is_strict_64_lower_hex(raw) {
        return Err(MobilePeerError::InvalidHex(format!(
            "invalid {label}: expected exactly 64 lowercase hex characters"
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out).map_err(|_| {
        MobilePeerError::InvalidHex(format!(
            "invalid {label}: expected exactly 64 lowercase hex characters"
        ))
    })?;
    Ok(out)
}

fn peer_id_to_iroh_pk(peer_id: &PeerId) -> Result<IrohPublicKey, MobilePeerError> {
    let bytes = decode_strict_64_lower_hex(peer_id.as_str(), "peer_id")?;
    IrohPublicKey::from_bytes(&bytes).map_err(|err| {
        MobilePeerError::InvalidInput(format!("invalid Ed25519 peer_id public key: {err}"))
    })
}

fn build_endpoint_addr(
    iroh_pk: IrohPublicKey,
    direct_addrs: &[String],
    relay_url: Option<&str>,
) -> EndpointAddr {
    let mut addr = EndpointAddr::new(iroh_pk);
    for raw in direct_addrs.iter().take(MAX_CONTACT_DIRECT_ADDRS) {
        if let Ok(sock) = raw.parse::<SocketAddr>()
            && !sock.ip().is_unspecified()
            && sock.port() != 0
        {
            addr = addr.with_ip_addr(sock);
        }
    }
    if let Some(raw_relay) = relay_url
        && validate_http_relay_url(raw_relay).is_ok()
        && let Ok(url) = Url::parse(raw_relay)
    {
        addr = addr.with_relay_url(RelayUrl::from(url));
    }
    addr
}

fn rpc_id_to_key(id: &RpcId) -> String {
    match id {
        RpcId::String(s) => s.clone(),
        RpcId::Number(n) => n.to_string(),
    }
}

fn trim_ndjson_line(raw: &[u8]) -> &[u8] {
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
        end -= 1;
    }
    let mut start = 0;
    while start < end && matches!(raw[start], b' ' | b'\t') {
        start += 1;
    }
    &raw[start..end]
}

fn clamp_duration(val: Duration, min_ms: u64, max_ms: u64) -> Duration {
    let ms = (val.as_millis().min(u128::from(u64::MAX)) as u64).clamp(min_ms, max_ms);
    Duration::from_millis(ms)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use mesh_crypto::issue_root_node_cert;
    use mesh_wire::{NodeCertClaims, NodeTrustTier, RpcOutcome, RpcResponse};
    use serde_json::json;

    use super::*;
    use crate::{IrohBusConfig, IrohBusTransport, KeySource};

    #[test]
    fn classify_inbound_ndjson_routes_responses_and_events_and_fails_closed() {
        let tagged_resp = br#"{"frame":"response","id":"mob-1","result":{"ok":true}}"#;
        let parsed = classify_inbound_ndjson(tagged_resp)
            .expect("valid tagged response")
            .expect("classified as RpcResponse");
        assert_eq!(parsed.id, RpcId::from("mob-1"));
        assert_eq!(parsed.result(), Some(&json!({"ok": true})));

        let untagged_resp = br#"{"id":7,"result":null}"#;
        let parsed_untagged = classify_inbound_ndjson(untagged_resp)
            .expect("valid untagged response")
            .expect("classified as RpcResponse");
        assert_eq!(parsed_untagged.id, RpcId::from(7u64));
        assert_eq!(parsed_untagged.result(), Some(&Value::Null));

        let tagged_event = br#"{"frame":"event","seq":42,"event":{"type":"ping"}}"#;
        assert!(
            classify_inbound_ndjson(tagged_event)
                .expect("valid event frame")
                .is_none()
        );

        assert!(classify_inbound_ndjson(b"not-json").is_err());
        assert!(classify_inbound_ndjson(b"[1,2,3]").is_err());
        assert!(
            classify_inbound_ndjson(br#"{"frame":"response","id":"bad"}"#).is_err(),
            "response frame missing both result and error must fail closed"
        );
    }

    #[test]
    fn mobile_peer_rejects_invalid_seed_hex() {
        let mut cfg = MobilePeerConfig::default();
        cfg.seed_hex = Some("ABCD".to_owned());
        let err = MobileIrohPeer::<String>::new(cfg, None)
            .err()
            .expect("uppercase/short seed_hex must fail");
        assert!(matches!(err, MobilePeerError::InvalidHex(_)));
    }

    #[tokio::test]
    async fn loopback_dial_stage2_contact_card_rpc_inbound_frame_and_live_revocation() {
        let now_ms = current_unix_ms();
        let ca = Ed25519KeyPair::from_secret_bytes(&[11u8; 32]);
        let server_kp = Ed25519KeyPair::from_secret_bytes(&[22u8; 32]);
        let client_seed = [33u8; 32];
        let client_kp = Ed25519KeyPair::from_secret_bytes(&client_seed);

        let server_peer_id = server_kp.peer_id();
        let client_peer_id = client_kp.peer_id();

        let server_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-srv-1".to_owned(),
                peer_id: server_peer_id.clone(),
                label: "server".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue server cert");

        let client_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-cli-1".to_owned(),
                peer_id: client_peer_id.clone(),
                label: "mobile".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue client cert");

        let server_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        let server_transport = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_kp))
                .with_mesh_authorizer(server_authz)
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind server transport");

        let mut rpc_rx = server_transport
            .take_rpc_stream_rx()
            .await
            .expect("take server rpc stream rx");
        let server_addrs: Vec<String> = server_transport
            .local_endpoint_addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect();
        assert!(!server_addrs.is_empty());

        // Spawn a minimal server loop echoing RPC requests and pushing a raw event frame.
        let server_task = tokio::spawn(async move {
            if let Some(mut stream) = rpc_rx.recv().await {
                let mut buf = [0u8; 4096];
                if let Ok(Some(n)) = stream.recv.read(&mut buf).await {
                    let line = trim_ndjson_line(&buf[..n]);
                    let req: RpcRequest = serde_json::from_slice(line).expect("parse RpcRequest");
                    let event_line = b"{\"frame\":\"event\",\"seq\":1,\"payload\":\"hello-raw\"}\n";
                    stream
                        .send
                        .write_all(event_line)
                        .await
                        .expect("write raw event");
                    let resp = RpcResponse::ok(req.id, json!({"echo": req.method}));
                    let mut resp_line = serde_json::to_string(&resp).expect("serialize response");
                    resp_line.push('\n');
                    stream
                        .send
                        .write_all(resp_line.as_bytes())
                        .await
                        .expect("write response");
                }
                // Keep stream open until live revocation terminates the QUIC connection.
                let _ = stream.recv.read(&mut buf).await;
            }
        });

        let events: Arc<Mutex<Vec<MobilePeerEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let peer = MobileIrohPeer::<String>::new(
            MobilePeerConfig {
                seed_hex: Some(hex::encode(client_seed)),
                relay_config: RelayConfig::DisabledLocalOnly,
                timeouts: MobilePeerTimeouts {
                    stage1: Duration::from_millis(500),
                    stage2: Duration::from_secs(2),
                    stage3: Duration::from_millis(500),
                    handshake: Duration::from_secs(2),
                    suspend_drain: Duration::from_millis(200),
                },
                rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
                request_id_prefix: "test".to_owned(),
            },
            Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
        )
        .expect("construct MobileIrohPeer");

        // Configure peer with NO cached direct_addrs so Stage 2 ContactCardResolver supplies them!
        let resolved_addrs = server_addrs.clone();
        let resolver: ContactCardResolver = Arc::new(move |_pid, cached_epoch| {
            let addrs = resolved_addrs.clone();
            Box::pin(async move {
                Ok(ResolvedContactCard {
                    direct_addrs: addrs,
                    relay_url: None,
                    endpoint_epoch_ms: cached_epoch + 100,
                })
            })
        });

        let client_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        peer.set_credentials(MobilePeerCredentials {
            local_cert: client_cert,
            local_cert_expires_at_ms: now_ms + 3_600_000,
            authorizer: client_authz,
            peers: vec![MobilePeerEntry {
                peer_id: server_peer_id.clone(),
                direct_addrs: vec![],
                relay_url: None,
                endpoint_epoch_ms: 100,
                cert_expires_at_ms: now_ms + 3_600_000,
            }],
            contact_card_resolver: Some(resolver),
            has_offline_fallback: false,
        })
        .expect("set_credentials");

        assert!(peer.resume().await.expect("resume"));
        let conn_info = peer
            .connect_peer(&server_peer_id)
            .await
            .expect("connect_peer via Stage 2 ContactCardResolver");
        assert_eq!(conn_info.peer_id, server_peer_id);

        let resp = peer
            .rpc_call(
                &server_peer_id,
                "ping".to_owned(),
                json!({}),
                Duration::from_secs(2),
            )
            .await
            .expect("rpc_call");
        assert_eq!(resp.outcome, RpcOutcome::Ok(json!({"echo": "ping"})));

        // Trigger live revocation on the server transport and verify terminal Revoked state.
        server_transport
            .revoke_mesh_peer(client_peer_id.clone())
            .expect("revoke client peer");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if peer.peer_status(&server_peer_id).unwrap() == MobilePeerConnectionStatus::Revoked {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for live Revoked transition"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Terminal Revoked state must reject subsequent reconnects.
        let reconnect_err = peer
            .connect_peer(&server_peer_id)
            .await
            .expect_err("revoked peer must refuse reconnect");
        assert!(matches!(reconnect_err, MobilePeerError::Revoked(_)));

        // Verify raw InboundFrame event was delivered.
        {
            let recorded = events.lock().unwrap();
            assert!(recorded.iter().any(|ev| matches!(
                ev,
                MobilePeerEvent::InboundFrame { raw_json, .. }
                    if raw_json == br#"{"frame":"event","seq":1,"payload":"hello-raw"}"#
            )));
        }

        assert!(!peer.suspend().await.expect("suspend"));
        server_task.await.expect("server task");
        server_transport.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn post_revocation_dial_returns_revoked_and_halts_subsequent_dials() {
        let now_ms = current_unix_ms();
        let ca = Ed25519KeyPair::from_secret_bytes(&[41u8; 32]);
        let server_kp = Ed25519KeyPair::from_secret_bytes(&[42u8; 32]);
        let client_seed = [43u8; 32];
        let client_kp = Ed25519KeyPair::from_secret_bytes(&client_seed);

        let server_peer_id = server_kp.peer_id();
        let client_peer_id = client_kp.peer_id();

        let server_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-srv-rev-1".to_owned(),
                peer_id: server_peer_id.clone(),
                label: "server".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue server cert");

        let client_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-cli-rev-1".to_owned(),
                peer_id: client_peer_id.clone(),
                label: "mobile".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue client cert");

        let server_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        let server_transport = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_kp))
                .with_mesh_authorizer(server_authz)
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind server transport");

        // Revoke the mobile peer BEFORE it dials.
        server_transport
            .revoke_mesh_peer(client_peer_id.clone())
            .expect("revoke client peer prior to dial");

        let server_addrs: Vec<String> = server_transport
            .local_endpoint_addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect();
        assert!(!server_addrs.is_empty());

        let events: Arc<Mutex<Vec<MobilePeerEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let peer = MobileIrohPeer::<String>::new(
            MobilePeerConfig {
                seed_hex: Some(hex::encode(client_seed)),
                relay_config: RelayConfig::DisabledLocalOnly,
                timeouts: MobilePeerTimeouts {
                    stage1: Duration::from_secs(2),
                    stage2: Duration::from_millis(500),
                    stage3: Duration::from_millis(500),
                    handshake: Duration::from_secs(2),
                    suspend_drain: Duration::from_millis(200),
                },
                rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
                request_id_prefix: "rev-test".to_owned(),
            },
            Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
        )
        .expect("construct MobileIrohPeer");

        let client_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        peer.set_credentials(MobilePeerCredentials {
            local_cert: client_cert,
            local_cert_expires_at_ms: now_ms + 3_600_000,
            authorizer: client_authz,
            peers: vec![MobilePeerEntry {
                peer_id: server_peer_id.clone(),
                direct_addrs: server_addrs,
                relay_url: None,
                endpoint_epoch_ms: 100,
                cert_expires_at_ms: now_ms + 3_600_000,
            }],
            contact_card_resolver: None,
            has_offline_fallback: false,
        })
        .expect("set_credentials");

        assert!(peer.resume().await.expect("resume"));

        // Dialing an already-revoked peer MUST classify as MobilePeerError::Revoked and transition
        // to terminal MobilePeerConnectionStatus::Revoked.
        let err = peer
            .connect_peer(&server_peer_id)
            .await
            .expect_err("already-revoked peer must return MobilePeerError::Revoked");
        assert!(
            matches!(err, MobilePeerError::Revoked(_)),
            "expected MobilePeerError::Revoked, got: {err:?}"
        );
        assert_eq!(
            peer.peer_status(&server_peer_id).expect("peer_status"),
            MobilePeerConnectionStatus::Revoked
        );

        // Terminal Revoked state must halt all subsequent dial attempts immediately.
        let second_err = peer
            .connect_peer(&server_peer_id)
            .await
            .expect_err("terminal Revoked state must halt subsequent dial attempts");
        assert!(
            matches!(second_err, MobilePeerError::Revoked(_)),
            "expected MobilePeerError::Revoked on second dial, got: {second_err:?}"
        );

        {
            let recorded = events.lock().unwrap();
            assert!(recorded.iter().any(|ev| matches!(
                ev,
                MobilePeerEvent::ConnectionState {
                    state: MobilePeerConnectionStatus::Revoked,
                    ..
                }
            )));
        }

        assert!(!peer.suspend().await.expect("suspend"));
        server_transport.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn custom_scope_validator_rejects_disallowed_server_cert_scope() {
        let now_ms = current_unix_ms();
        let ca = Ed25519KeyPair::from_secret_bytes(&[51u8; 32]);
        let server_kp = Ed25519KeyPair::from_secret_bytes(&[52u8; 32]);
        let client_seed = [53u8; 32];
        let client_kp = Ed25519KeyPair::from_secret_bytes(&client_seed);

        let server_peer_id = server_kp.peer_id();
        let client_peer_id = client_kp.peer_id();

        // "BAD/SLUG" passes `default_validate_scope`, but fails a strict lowercase slug validator.
        let server_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-srv-scope-1".to_owned(),
                peer_id: server_peer_id.clone(),
                label: "server".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["BAD/SLUG".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue server cert");

        let client_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-cli-scope-1".to_owned(),
                peer_id: client_peer_id.clone(),
                label: "mobile".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue client cert");

        let server_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        let server_transport = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_kp))
                .with_mesh_authorizer(server_authz)
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind server transport");

        let server_addrs: Vec<String> = server_transport
            .local_endpoint_addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect();

        let peer = MobileIrohPeer::<String>::new(
            MobilePeerConfig {
                seed_hex: Some(hex::encode(client_seed)),
                relay_config: RelayConfig::DisabledLocalOnly,
                timeouts: MobilePeerTimeouts {
                    stage1: Duration::from_secs(2),
                    stage2: Duration::from_millis(500),
                    stage3: Duration::from_millis(500),
                    handshake: Duration::from_secs(2),
                    suspend_drain: Duration::from_millis(200),
                },
                rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
                request_id_prefix: "scope-test".to_owned(),
            },
            None,
        )
        .expect("construct MobileIrohPeer")
        .with_scope_validator(|slug: &String| {
            if !slug.is_empty()
                && slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                Ok(())
            } else {
                Err(format!("invalid lowercase slug '{slug}'"))
            }
        });

        let client_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        peer.set_credentials(MobilePeerCredentials {
            local_cert: client_cert,
            local_cert_expires_at_ms: now_ms + 3_600_000,
            authorizer: client_authz,
            peers: vec![MobilePeerEntry {
                peer_id: server_peer_id.clone(),
                direct_addrs: server_addrs,
                relay_url: None,
                endpoint_epoch_ms: 100,
                cert_expires_at_ms: now_ms + 3_600_000,
            }],
            contact_card_resolver: None,
            has_offline_fallback: false,
        })
        .expect("set_credentials");

        assert!(peer.resume().await.expect("resume"));

        let err = peer
            .connect_peer(&server_peer_id)
            .await
            .expect_err("custom scope validator must reject server cert with BAD/SLUG");
        assert!(
            err.to_string().contains("invalid lowercase slug"),
            "expected scope validation failure, got: {err}"
        );
        assert_ne!(
            peer.peer_status(&server_peer_id).expect("peer_status"),
            MobilePeerConnectionStatus::Connected
        );

        assert!(!peer.suspend().await.expect("suspend"));
        server_transport.shutdown().await.expect("shutdown server");
    }

    #[test]
    fn apply_contact_card_sanitizes_addrs_and_rejects_invalid_relay_url() {
        let now_ms = current_unix_ms();
        let ca = Ed25519KeyPair::from_secret_bytes(&[61u8; 32]);
        let server_kp = Ed25519KeyPair::from_secret_bytes(&[62u8; 32]);
        let client_seed = [63u8; 32];
        let client_kp = Ed25519KeyPair::from_secret_bytes(&client_seed);

        let server_peer_id = server_kp.peer_id();
        let client_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-cli-card-1".to_owned(),
                peer_id: client_kp.peer_id(),
                label: "mobile".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue client cert");

        let mut cfg = MobilePeerConfig::default();
        cfg.seed_hex = Some(hex::encode(client_seed));
        cfg.relay_config = RelayConfig::DisabledLocalOnly;
        let peer = MobileIrohPeer::<String>::new(cfg, None).expect("construct MobileIrohPeer");

        peer.set_credentials(MobilePeerCredentials {
            local_cert: client_cert,
            local_cert_expires_at_ms: now_ms + 3_600_000,
            authorizer: MeshNodeAuthorizer::<String>::new(ca.public_key_hex()),
            peers: vec![MobilePeerEntry {
                peer_id: server_peer_id.clone(),
                direct_addrs: vec![],
                relay_url: None,
                endpoint_epoch_ms: 100,
                cert_expires_at_ms: now_ms + 3_600_000,
            }],
            contact_card_resolver: None,
            has_offline_fallback: false,
        })
        .expect("set_credentials");

        let bad_relay = ResolvedContactCard {
            direct_addrs: vec!["127.0.0.1:4433".to_owned()],
            relay_url: Some("ftp://relay.example.com".to_owned()),
            endpoint_epoch_ms: 200,
        };
        let err = peer
            .apply_contact_card(&server_peer_id, &bad_relay)
            .expect_err("non-http relay URL must be rejected");
        assert!(matches!(err, MobilePeerError::InvalidInput(_)));

        let mut many_addrs = vec![
            "0.0.0.0:1234".to_owned(),
            "127.0.0.1:0".to_owned(),
            "not-an-addr".to_owned(),
        ];
        for port in 5000..(5000 + MAX_CONTACT_DIRECT_ADDRS + 8) {
            many_addrs.push(format!("127.0.0.1:{port}"));
        }
        let valid_card = ResolvedContactCard {
            direct_addrs: many_addrs,
            relay_url: Some("https://relay.example.com".to_owned()),
            endpoint_epoch_ms: 200,
        };
        peer.apply_contact_card(&server_peer_id, &valid_card)
            .expect("apply valid ContactCard");
        let telem = peer.peer_telemetry(&server_peer_id).expect("telemetry");
        assert_eq!(telem.direct_addrs.len(), MAX_CONTACT_DIRECT_ADDRS);
        assert_eq!(telem.direct_addrs[0], "127.0.0.1:5000");
        assert_eq!(
            telem.relay_url.as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_race_prefers_fast_direct_and_beats_blackholed_nat_via_relay() {
        // 1. Fast direct (10ms) beats staggered relay (150ms stagger + 10ms).
        let (winner, via_relay) = happy_eyeballs_race(
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok::<&str, &str>("direct")
            },
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok::<&str, &str>("relay")
            },
            Duration::from_millis(100),
            |_| false,
        )
        .await
        .expect("direct wins");
        assert_eq!(winner, "direct");
        assert!(!via_relay);

        // 2. Black-holed 5G NAT direct (3s timeout) loses immediately to fast relay!
        let start = std::time::Instant::now();
        let (winner, via_relay) = happy_eyeballs_race(
            async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Err::<&str, &str>("direct_timeout")
            },
            async {
                tokio::time::sleep(Duration::from_millis(15)).await;
                Ok::<&str, &str>("relay_fast")
            },
            Duration::from_millis(40),
            |_| false,
        )
        .await
        .expect("relay wins");
        assert_eq!(winner, "relay_fast");
        assert!(via_relay);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "Happy-Eyeballs must NOT wait for full 3s direct timeout"
        );

        // 3. Terminal revocation fails closed immediately without waiting for slow sibling.
        let start_rev = std::time::Instant::now();
        let err = happy_eyeballs_race(
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Err::<&str, &str>("revoked")
            },
            async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Ok::<&str, &str>("relay")
            },
            Duration::from_millis(10),
            |e| *e == "revoked",
        )
        .await
        .expect_err("revoked must fail closed immediately");
        assert_eq!(err, "revoked");
        assert!(start_rev.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn install_connected_stream_never_resurrects_revoked_peer_and_drains_inflight_rpc_on_promotion()
     {
        let now_ms = current_unix_ms();
        let ca = Ed25519KeyPair::from_secret_bytes(&[71u8; 32]);
        let server_kp = Ed25519KeyPair::from_secret_bytes(&[72u8; 32]);
        let client_seed = [73u8; 32];
        let client_kp = Ed25519KeyPair::from_secret_bytes(&client_seed);

        let server_peer_id = server_kp.peer_id();
        let client_peer_id = client_kp.peer_id();

        let server_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-srv-promo".to_owned(),
                peer_id: server_peer_id.clone(),
                label: "server".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue server cert");

        let client_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-cli-promo".to_owned(),
                peer_id: client_peer_id.clone(),
                label: "mobile".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["demo".to_owned()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 3_600_000,
            },
            &ca,
        )
        .expect("issue client cert");

        let server_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        let server_transport = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_kp))
                .with_mesh_authorizer(server_authz)
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind server transport");

        let mut rpc_rx = server_transport
            .take_rpc_stream_rx()
            .await
            .expect("take server rpc stream rx");
        let server_addrs: Vec<String> = server_transport
            .local_endpoint_addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect();

        let (slow_received_tx, slow_received_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_slow_tx, release_slow_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            // Stream 1 (superseded with an in-flight RPC).
            if let Some(mut s1) = rpc_rx.recv().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if let Ok(Some(n)) = s1.recv.read(&mut buf).await {
                        let line = trim_ndjson_line(&buf[..n]);
                        let req: RpcRequest = serde_json::from_slice(line).unwrap();
                        let _ = slow_received_tx.send(());
                        let _ = release_slow_rx.await;
                        let resp = RpcResponse::ok(req.id, json!({"stream": "superseded_drained"}));
                        let mut bytes = serde_json::to_vec(&resp).unwrap();
                        bytes.push(b'\n');
                        let _ = s1.send.write_all(&bytes).await;
                    }
                });
            }
            // Stream 2 (promoted stream).
            if let Some(mut s2) = rpc_rx.recv().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if let Ok(Some(n)) = s2.recv.read(&mut buf).await {
                        let line = trim_ndjson_line(&buf[..n]);
                        let req: RpcRequest = serde_json::from_slice(line).unwrap();
                        let resp = RpcResponse::ok(req.id, json!({"stream": "promoted_fast"}));
                        let mut bytes = serde_json::to_vec(&resp).unwrap();
                        bytes.push(b'\n');
                        let _ = s2.send.write_all(&bytes).await;
                    }
                });
            }
            // Stream 3 (dialed before concurrent revocation).
            let _s3 = rpc_rx.recv().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let client_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        let peer = MobileIrohPeer::<String>::new(
            MobilePeerConfig {
                seed_hex: Some(hex::encode(client_seed)),
                relay_config: RelayConfig::DisabledLocalOnly,
                timeouts: MobilePeerTimeouts {
                    stage1: Duration::from_secs(3),
                    stage2: Duration::from_secs(3),
                    stage3: Duration::from_secs(3),
                    handshake: Duration::from_secs(3),
                    suspend_drain: Duration::from_secs(2),
                },
                rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
                request_id_prefix: "promo-test".to_owned(),
            },
            None,
        )
        .expect("construct MobileIrohPeer");
        peer.set_credentials(MobilePeerCredentials {
            local_cert: client_cert.clone(),
            local_cert_expires_at_ms: client_cert.claims.expires_at_ms,
            authorizer: client_authz.clone(),
            peers: vec![MobilePeerEntry {
                peer_id: server_peer_id.clone(),
                direct_addrs: server_addrs.clone(),
                relay_url: None,
                endpoint_epoch_ms: now_ms,
                cert_expires_at_ms: client_cert.claims.expires_at_ms,
            }],
            contact_card_resolver: None,
            has_offline_fallback: false,
        })
        .expect("set_credentials");
        assert!(peer.resume().await.expect("resume"));

        // 1. Connect stream 1 and kick off a slow in-flight RPC.
        let _info1 = peer
            .connect_peer(&server_peer_id)
            .await
            .expect("connect stream 1");
        let slow_peer = peer.clone();
        let slow_target = server_peer_id.clone();
        let slow_rpc = tokio::spawn(async move {
            slow_peer
                .rpc_call(
                    &slow_target,
                    "slow.op".to_owned(),
                    json!({}),
                    Duration::from_secs(3),
                )
                .await
        });
        slow_received_rx
            .await
            .expect("server received slow RPC on stream 1");

        // 2. Dial stream 2 and install it while stream 1 still has `in_flight == 1`!
        let endpoint = peer
            .inner
            .state
            .lock()
            .unwrap()
            .endpoint
            .clone()
            .expect("endpoint");
        let iroh_pk = peer_id_to_iroh_pk(&server_peer_id).unwrap();
        let direct_addr = build_endpoint_addr(iroh_pk, &server_addrs, None);
        let DialOutcome::Connected(dialed2) = dial_and_handshake(
            &endpoint,
            &peer.inner.rpc_alpn,
            direct_addr.clone(),
            &server_peer_id,
            &client_cert,
            &client_authz,
            peer.inner.scope_validator(),
            Duration::from_secs(3),
            Duration::from_secs(3),
        )
        .await
        else {
            panic!("expected stream 2 Connected");
        };
        install_connected_stream(
            Arc::clone(&peer.inner),
            server_peer_id.clone(),
            *dialed2,
            client_cert.claims.expires_at_ms,
        )
        .expect("install promoted stream 2");

        // New RPC immediately uses promoted stream 2!
        let fast_resp = peer
            .rpc_call(
                &server_peer_id,
                "fast.op".to_owned(),
                json!({}),
                Duration::from_secs(3),
            )
            .await
            .expect("fast RPC on promoted stream 2");
        assert_eq!(
            fast_resp.outcome,
            RpcOutcome::Ok(json!({"stream": "promoted_fast"}))
        );

        // Release slow RPC on superseded stream 1 -> MUST drain cleanly without premature abort!
        let _ = release_slow_tx.send(());
        let slow_resp = slow_rpc
            .await
            .expect("join slow rpc")
            .expect("superseded in-flight RPC must drain cleanly");
        assert_eq!(
            slow_resp.outcome,
            RpcOutcome::Ok(json!({"stream": "superseded_drained"}))
        );

        // 3. `SEC-07`: Dial stream 3, concurrently revoke peer, then call `install_connected_stream`
        //    -> MUST return `Err(Revoked)` and NEVER resurrect `peer.status` or install `peer.active`!
        let DialOutcome::Connected(dialed3) = dial_and_handshake(
            &endpoint,
            &peer.inner.rpc_alpn,
            direct_addr,
            &server_peer_id,
            &client_cert,
            &client_authz,
            peer.inner.scope_validator(),
            Duration::from_secs(3),
            Duration::from_secs(3),
        )
        .await
        else {
            panic!("expected stream 3 Connected");
        };
        let dialed3_conn = dialed3.conn.clone();
        mark_peer_revoked(
            &peer.inner,
            &server_peer_id,
            client_cert.claims.expires_at_ms,
            "concurrent live revocation",
        );

        let install_err = install_connected_stream(
            Arc::clone(&peer.inner),
            server_peer_id.clone(),
            *dialed3,
            client_cert.claims.expires_at_ms,
        )
        .expect_err("revoked peer MUST reject late stream install");
        assert!(matches!(install_err, MobilePeerError::Revoked(_)));

        // Verify peer stayed Revoked with no active connection AND dialed3_conn was closed!
        {
            let state = peer.inner.state.lock().unwrap();
            let entry = state.peers.get(&server_peer_id).unwrap();
            assert_eq!(entry.status, MobilePeerConnectionStatus::Revoked);
            assert!(entry.active.is_none());
        }
        assert!(
            dialed3_conn.close_reason().is_some(),
            "rejected late connection must be closed immediately"
        );

        assert!(!peer.suspend().await.expect("suspend"));
        let _ = server_task.await;
        server_transport.shutdown().await.expect("shutdown server");
    }
}
