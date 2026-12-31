//! Pure-Rust, WASM-clean (`wasm32-unknown-unknown`) `Noise_IK_25519_ChaChaPoly_SHA256`
//! multi-peer transport & SPAKE2 web-pairing client state machine.
//!
//! Security & determinism invariants:
//! - `#![forbid(unsafe_code)]`, zero `HashMap`/`HashSet`, zero wall-clock or ambient RNG calls.
//! - Ephemeral X25519 & SPAKE2 entropy is explicitly pushed from caller CSPRNG (e.g. browser
//!   `crypto.getRandomValues`) into `Zeroizing<[u8; 32]>` slots and consumed once per handshake/pairing.
//! - Maintains separate `NoiseTransport` + NDJSON reassembly buffers per route during lossless
//!   `RelayWss -> LoopbackWs` promotion so draining relay RPCs never interleave with loopback frames.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use mesh_crypto::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, DEFAULT_FLIGHT1_SKEW_MS, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, MeshNodeAuthorizer, NoiseFlight1Payload, NoiseFlight2Payload,
    NoiseIkInitiator, NoiseLane, NoiseMuxFrame, NoiseTransport, PairConfirmFrame,
    PairIdentityProof, PairRole, Spake2DerivedKeys, Spake2Joiner, WIRE_TAG_NOISE_IK,
    WIRE_TAG_PAIR_SPAKE2, X25519_KEY_LEN, X25519KeyPair, Zeroize, Zeroizing, constant_time_eq,
    decode_base64, derive_pair_sas, encode_base64, format_sas_display, hkdf_sha256,
    open_pair_confirm_frame, seal_pair_confirm_frame_with_nonce, validate_slot_id,
};
use mesh_wire::{MuxUiState, NoiseRouteMux, PeerId, RouteKind, SignedNodeCert, TransportPath};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Maximum buffered 12-byte CSPRNG nonces held in [`QueuedNonceProvider`].
pub const MAX_NONCE_QUEUE_LEN: usize = 256;

/// Maximum recently-consumed nonces tracked to guarantee zero accidental reuse.
const MAX_USED_NONCE_HISTORY: usize = 1024;

/// Deterministic 12-byte AEAD nonce supplier (caller pushes CSPRNG entropy explicitly).
pub trait NonceProvider {
    fn next_nonce(&self) -> Result<[u8; CHACHA20_POLY1305_NONCE_LEN], String>;
}

impl<P: NonceProvider + ?Sized> NonceProvider for &P {
    fn next_nonce(&self) -> Result<[u8; CHACHA20_POLY1305_NONCE_LEN], String> {
        (**self).next_nonce()
    }
}

impl<P: NonceProvider + ?Sized> NonceProvider for Arc<P> {
    fn next_nonce(&self) -> Result<[u8; CHACHA20_POLY1305_NONCE_LEN], String> {
        (**self).next_nonce()
    }
}

#[derive(Default)]
struct NonceQueueInner {
    queue: VecDeque<[u8; CHACHA20_POLY1305_NONCE_LEN]>,
    used_history: BTreeSet<[u8; CHACHA20_POLY1305_NONCE_LEN]>,
    used_order: VecDeque<[u8; CHACHA20_POLY1305_NONCE_LEN]>,
}

/// Bounded FIFO queue of caller-supplied 12-byte CSPRNG nonces with zero-reuse defense.
#[derive(Default)]
pub struct QueuedNonceProvider {
    inner: Mutex<NonceQueueInner>,
}

impl fmt::Debug for QueuedNonceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .len();
        f.debug_struct("QueuedNonceProvider")
            .field("queued", &len)
            .finish()
    }
}

impl Drop for QueuedNonceProvider {
    fn drop(&mut self) {
        let inner = self.inner.get_mut().unwrap_or_else(|p| p.into_inner());
        for nonce in inner.queue.iter_mut() {
            nonce.zeroize();
        }
        inner.queue.clear();
        for nonce in inner.used_order.iter_mut() {
            nonce.zeroize();
        }
        inner.used_order.clear();
        inner.used_history.clear();
    }
}

impl QueuedNonceProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one fresh 12-byte CSPRNG nonce supplied by the host.
    ///
    /// Fails closed on all-zero nonce, duplicate nonce already queued or recently used,
    /// or full queue (`MAX_NONCE_QUEUE_LEN`).
    pub fn push_nonce(&self, nonce: [u8; CHACHA20_POLY1305_NONCE_LEN]) -> Result<(), String> {
        if nonce == [0u8; CHACHA20_POLY1305_NONCE_LEN] {
            return Err("refusing all-zero AEAD nonce".to_owned());
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.queue.len() >= MAX_NONCE_QUEUE_LEN {
            return Err("nonce queue full".to_owned());
        }
        if inner
            .queue
            .iter()
            .any(|existing| constant_time_eq(existing, &nonce))
            || inner.used_history.contains(&nonce)
        {
            return Err("refusing duplicate AEAD nonce (nonce reuse forbidden)".to_owned());
        }
        inner.queue.push_back(nonce);
        Ok(())
    }

    /// Number of unused fresh nonces currently queued.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .len()
    }

    /// Returns `true` iff no fresh nonces are queued.
    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .is_empty()
    }
}

impl NonceProvider for QueuedNonceProvider {
    fn next_nonce(&self) -> Result<[u8; CHACHA20_POLY1305_NONCE_LEN], String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(nonce) = inner.queue.pop_front() else {
            return Err(
                "no fresh CSPRNG AEAD nonce available; push entropy before sealing".to_owned(),
            );
        };
        if inner.used_history.len() >= MAX_USED_NONCE_HISTORY
            && let Some(oldest) = inner.used_order.pop_front()
        {
            inner.used_history.remove(&oldest);
        }
        inner.used_history.insert(nonce);
        inner.used_order.push_back(nonce);
        Ok(nonce)
    }
}

/// Application-level metadata extracted from a reassembled NDJSON line on
/// [`NoiseLane::RpcNdjson`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedFrame {
    /// A unary RPC response completed with numeric request ID `id` (used to drain
    /// in-flight `RelayWss` RPCs during lossless `RelayWss -> LoopbackWs` promotion).
    RpcResponseId(u64),
    /// A sequenced event arrived on `scope_key` with monotonic watermark `seq > 0`.
    EventWatermark { scope_key: String, seq: u64 },
}

/// Application hook for inspecting inbound `NoiseLane::RpcNdjson` lines to track
/// draining unary RPC IDs and monotonic per-scope `after_seq` event watermarks
/// without coupling `noise-ws-tunnel` to application-specific RPC/event schemas.
pub trait FrameWatermarkInspector {
    /// Extract a monotonic event sequence number from one NDJSON line (single-scope convenience).
    fn extract_event_seq(&self, _ndjson_line: &str) -> Option<u64> {
        None
    }

    /// Inspect one complete trimmed NDJSON line for unary RPC completion or scoped event watermark.
    fn inspect_line(&self, ndjson_line: &str) -> Option<InspectedFrame> {
        self.extract_event_seq(ndjson_line)
            .filter(|&seq| seq > 0)
            .map(|seq| InspectedFrame::EventWatermark {
                scope_key: "default".to_owned(),
                seq,
            })
    }
}

/// Default no-op inspector that performs no application-frame parsing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopWatermarkInspector;

impl FrameWatermarkInspector for NoopWatermarkInspector {}

/// Maximum number of queued 32-byte ephemeral CSPRNG seeds held in WASM memory.
pub const MAX_QUEUED_EPHEMERAL_SEEDS: usize = 64;

/// Maximum outbound NDJSON chunk size per encrypted Noise transport frame (matches daemon cap).
pub const MAX_OUTBOUND_RPC_CHUNK_BYTES: usize = 7680;

/// Maximum buffered incomplete NDJSON bytes per route before failing closed (16 MiB).
pub const MAX_NDJSON_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// Supported inner `Noise_IK` tunnel protocol version.
pub const NOISE_TUNNEL_PROTOCOL_VERSION: u32 = 1;

const WEB_PAIR_BUNDLE_AAD_DOMAIN: &[u8] = b"eps-web-pair-bundle-v1\0";

const NOISE_CTRL_PING: u8 = 0x01;
const NOISE_CTRL_PONG: u8 = 0x02;
const NOISE_CTRL_REKEY: u8 = 0x03;
const NOISE_CTRL_CLOSE: u8 = 0x04;

/// Route kind over which a per-peer `Noise_IK` binary stream is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRouteKind {
    LoopbackWs,
    RelayWss,
}

impl PeerRouteKind {
    pub fn transport_path(self) -> TransportPath {
        match self {
            Self::LoopbackWs => TransportPath::Local,
            Self::RelayWss => TransportPath::Relay,
        }
    }

    pub const fn to_route_kind(self) -> RouteKind {
        match self {
            Self::LoopbackWs => RouteKind::LocalLoopback,
            Self::RelayWss => RouteKind::RelayWss { coord_index: 0 },
        }
    }
}

/// Request payload for `noise_begin_handshake`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseBeginHandshakeRequest<Scope = String> {
    pub peer_id: PeerId,
    pub client_static_secret_hex: String,
    pub client_ed25519_secret_hex: String,
    pub client_cert: SignedNodeCert<Scope>,
    pub root_ca_pubkey_hex: String,
    pub daemon_static_pub_hex: String,
    #[serde(default)]
    pub relay_slot_id: String,
    pub route: PeerRouteKind,
    pub now_ms: u64,
    #[serde(default)]
    pub client_version: Option<String>,
}

/// Response payload from `noise_begin_handshake`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoiseBeginHandshakeResponse {
    pub peer_id: PeerId,
    pub route: PeerRouteKind,
    pub flight1_b64: String,
}

/// Request payload for `noise_finish_handshake`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseFinishHandshakeRequest {
    pub peer_id: PeerId,
    pub flight2_b64: String,
    pub now_ms: u64,
    #[serde(default)]
    pub route: Option<PeerRouteKind>,
}

/// Per-scope `after_seq` watermark returned on lossless `RelayWss -> LoopbackWs` promotion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromotionScopeWatermark {
    pub scope_key: String,
    pub after_seq: u64,
}

/// Response payload from `noise_finish_handshake`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoiseFinishHandshakeResponse {
    pub peer_id: PeerId,
    pub route: PeerRouteKind,
    pub transport_path: TransportPath,
    pub daemon_peer_id: PeerId,
    pub negotiated_protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    pub promoted_from_relay: bool,
    pub relay_stream_can_close: bool,
    pub pending_relay_rpcs: usize,
    pub resubscribe_scopes: Vec<PromotionScopeWatermark>,
}

/// Request payload for `noise_encrypt_rpc`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseEncryptRpcRequest {
    pub peer_id: PeerId,
    pub rpc_json: String,
    #[serde(default)]
    pub rpc_id: Option<u64>,
}

/// Response payload from `noise_encrypt_rpc`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoiseEncryptRpcResponse {
    pub peer_id: PeerId,
    pub route: PeerRouteKind,
    pub frames_b64: Vec<String>,
}

/// Request payload for `noise_decrypt_frame`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseDecryptFrameRequest {
    pub peer_id: PeerId,
    pub ciphertext_b64: String,
    #[serde(default)]
    pub from_route: Option<PeerRouteKind>,
}

/// Response payload from `noise_decrypt_frame`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoiseDecryptFrameResponse {
    pub peer_id: PeerId,
    pub route: PeerRouteKind,
    pub lane: u8,
    pub rpc_frames: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_chunk_b64: Option<String>,
    pub control_replies_b64: Vec<String>,
    pub relay_stream_can_close: bool,
    pub closed: bool,
}

/// Frame 1 (Browser -> Daemon): `[0x02 || JSON(WebPairClientHello)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebPairClientHello {
    slot_id: String,
    p_b_b64: String,
}

/// Frame 2 (Daemon -> Browser): `[0x02 || JSON(WebPairHostHello)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebPairHostHello {
    p_a_b64: String,
    host_confirm: PairConfirmFrame,
}

/// Frame 3 (Browser -> Daemon): `[0x02 || JSON(WebPairClientConfirm)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebPairClientConfirm {
    joiner_confirm: PairConfirmFrame,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

/// Frame 4 (Daemon -> Browser): `[0x02 || JSON(WebPairCompletion)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum WebPairCompletion {
    Approved {
        nonce_b64: String,
        ciphertext_b64: String,
    },
    Rejected {
        reason: String,
    },
}

/// Decrypted certificate bundle issued upon explicit local owner confirm during SPAKE2 web pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPairIssuedBundle<Scope = String> {
    pub issued_cert: SignedNodeCert<Scope>,
    pub host_peer_id: PeerId,
    pub host_label: String,
    pub host_cert: SignedNodeCert<Scope>,
    pub mesh_ca_public_key_hex: String,
    pub tunnel_x25519_pubkey_hex: String,
    pub relay_slot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_ws_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_origin: Option<String>,
}

/// Request payload for `spake2_begin_web_pair`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spake2BeginWebPairRequest {
    pub slot_id: String,
    pub pin: String,
    pub client_ed25519_secret_hex: String,
    pub client_x25519_secret_hex: String,
    #[serde(default)]
    pub label: Option<String>,
}

/// Response payload from `spake2_begin_web_pair`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Spake2BeginWebPairResponse {
    pub slot_id: String,
    pub frame1_b64: String,
}

/// Request payload for `spake2_finish_web_pair` (handles Frame 2 host-hello OR Frame 4 completion).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spake2FinishWebPairRequest {
    #[serde(default)]
    pub frame2_b64: Option<String>,
    #[serde(default)]
    pub frame4_b64: Option<String>,
}

/// Response payload from `spake2_finish_web_pair`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Spake2FinishWebPairResponse<Scope = String> {
    AwaitingOwnerConfirm {
        sas_code: String,
        sas_display: String,
        host_peer_id: PeerId,
        host_x25519_pubkey_hex: String,
        frame3_b64: String,
    },
    Completed {
        bundle: Box<WebPairIssuedBundle<Scope>>,
    },
}

/// Per-peer `Noise_IK` transport, route preference, and lossless promotion state.
pub struct NoisePeerTransportState<Scope = String> {
    pub peer_id: PeerId,
    client_static: X25519KeyPair,
    client_ed25519: Ed25519KeyPair,
    client_cert: SignedNodeCert<Scope>,
    root_ca_pubkey_hex: String,
    daemon_static_pub: [u8; X25519_KEY_LEN],
    pub relay_slot_id: String,
    pub active_route: PeerRouteKind,
    pub preferred_route: PeerRouteKind,
    pending_initiators: BTreeMap<PeerRouteKind, NoiseIkInitiator>,
    transport: Option<NoiseTransport>,
    promoted_transport: Option<NoiseTransport>,
    in_flight_relay_rpc_ids: BTreeSet<u64>,
    last_seen_seq: BTreeMap<String, u64>,
    pub route_mux: NoiseRouteMux,
    demotion_requested: bool,
    relay_ndjson_buf: Vec<u8>,
    loopback_ndjson_buf: Vec<u8>,
}

enum ActiveWebPairStage {
    AwaitingHostHello(Spake2Joiner),
    AwaitingCompletion(Spake2DerivedKeys),
}

struct ActiveWebPairJoiner {
    slot_id: String,
    client_ed25519: Ed25519KeyPair,
    client_x25519: X25519KeyPair,
    label: Option<String>,
    stage: ActiveWebPairStage,
}

/// Deterministic multi-peer WASM `Noise_IK` + SPAKE2 client manager (`BTreeMap`-backed).
pub struct NoiseClientManager<Scope = String> {
    ephemeral_seeds: VecDeque<Zeroizing<[u8; 32]>>,
    peers: BTreeMap<PeerId, NoisePeerTransportState<Scope>>,
    active_spake2: Option<ActiveWebPairJoiner>,
}

impl<Scope> Default for NoiseClientManager<Scope> {
    fn default() -> Self {
        Self {
            ephemeral_seeds: VecDeque::new(),
            peers: BTreeMap::new(),
            active_spake2: None,
        }
    }
}

impl<Scope> fmt::Debug for NoiseClientManager<Scope> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseClientManager")
            .field("queued_seeds", &self.ephemeral_seeds.len())
            .field("peer_count", &self.peers.len())
            .field("active_spake2", &self.active_spake2.is_some())
            .finish()
    }
}

impl<Scope> NoiseClientManager<Scope> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push one fresh 32-byte CSPRNG seed (from `window.crypto.getRandomValues`) into WASM memory.
    pub fn push_ephemeral_seed(&mut self, seed_bytes: &[u8]) -> Result<(), String> {
        let seed: [u8; 32] = seed_bytes
            .try_into()
            .map_err(|_| format!("expected 32-byte ephemeral seed, got {}", seed_bytes.len()))?;
        if self.ephemeral_seeds.len() >= MAX_QUEUED_EPHEMERAL_SEEDS {
            return Err("ephemeral seed queue full".to_owned());
        }
        self.ephemeral_seeds.push_back(Zeroizing::new(seed));
        Ok(())
    }

    fn take_ephemeral_seed(&mut self) -> Result<[u8; 32], String> {
        let z = self.ephemeral_seeds.pop_front().ok_or_else(|| {
            "no CSPRNG ephemeral seed queued (call push_ephemeral_seed)".to_owned()
        })?;
        Ok(*z)
    }

    /// Borrow a peer's transport state (useful for telemetry & tests).
    pub fn peer(&self, peer_id: &PeerId) -> Option<&NoisePeerTransportState<Scope>> {
        self.peers.get(peer_id)
    }

    /// Record a monotonic event watermark `seq` for `(peer_id, scope_key)`.
    pub fn record_scope_seq(&mut self, peer_id: &PeerId, scope_key: &str, seq: u64) {
        if let Some(peer) = self.peers.get_mut(peer_id) {
            let entry = peer.last_seen_seq.entry(scope_key.to_owned()).or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
            let _ = peer.route_mux.record_scope_watermark(scope_key, seq);
        }
    }

    /// Initiate silent make-before-break demotion (`LoopbackWs -> RelayWss`) so the subsequent
    /// `RelayWss` handshake promotes cleanly into the active route without flashing `Disconnected`.
    pub fn begin_demotion_to_relay(&mut self, peer_id: &PeerId, now_ms: u64) {
        if let Some(peer) = self.peers.get_mut(peer_id) {
            peer.demotion_requested = true;
            peer.route_mux
                .begin_candidate(PeerRouteKind::RelayWss.to_route_kind(), now_ms);
        }
    }

    /// Project the peer's UI connection state (`Connected`, `Migrating` within grace window, or
    /// `Disconnected`) from its embedded [`NoiseRouteMux`].
    pub fn peer_ui_state(&self, peer_id: &PeerId, now_ms: u64) -> MuxUiState {
        self.peers
            .get(peer_id)
            .map_or(MuxUiState::Disconnected, |p| p.route_mux.ui_state(now_ms))
    }

    /// Begin a `Noise_IK` initiator handshake to `req.peer_id` on `req.route` (`LoopbackWs` or `RelayWss`).
    ///
    /// Preserves any existing active `RelayWss` transport when initiating a background `LoopbackWs`
    /// promotion handshake so relay RPCs continue uninterrupted until cutover (`PR-05`).
    pub fn begin_handshake(
        &mut self,
        req: NoiseBeginHandshakeRequest<Scope>,
    ) -> Result<NoiseBeginHandshakeResponse, String>
    where
        Scope: Serialize + Clone,
    {
        let client_static_bytes = Zeroizing::new(decode_hex_32(&req.client_static_secret_hex)?);
        let client_ed_bytes = Zeroizing::new(decode_hex_32(&req.client_ed25519_secret_hex)?);
        let daemon_static_pub = decode_hex_32(&req.daemon_static_pub_hex)?;
        let ephemeral_seed = self.take_ephemeral_seed()?;

        let client_static = X25519KeyPair::from_secret_bytes(*client_static_bytes);
        let client_ed25519 = Ed25519KeyPair::from_secret_bytes(&client_ed_bytes);

        let mut initiator = NoiseIkInitiator::new(client_static.clone(), daemon_static_pub, &[]);
        let (flight1_raw, _h1) = initiator
            .write_message_1_with(ephemeral_seed, |h1| {
                let p1 = NoiseFlight1Payload::sign(
                    req.client_cert.clone(),
                    &client_ed25519,
                    h1,
                    &daemon_static_pub,
                    req.now_ms,
                    NOISE_TUNNEL_PROTOCOL_VERSION,
                    req.client_version.clone(),
                );
                serde_json::to_vec(&p1)
                    .map_err(|e| mesh_crypto::CryptoError::InvalidEntry(e.to_string()))
            })
            .map_err(|e| format!("Noise_IK Flight 1 failed: {e}"))?;

        let mut flight1_wire = Vec::with_capacity(1 + flight1_raw.len());
        flight1_wire.push(WIRE_TAG_NOISE_IK);
        flight1_wire.extend_from_slice(&flight1_raw);

        if let Some(existing) = self.peers.get_mut(&req.peer_id) {
            existing.client_static = client_static;
            existing.client_ed25519 = client_ed25519;
            existing.client_cert = req.client_cert;
            existing.root_ca_pubkey_hex = req.root_ca_pubkey_hex;
            existing.daemon_static_pub = daemon_static_pub;
            if !req.relay_slot_id.is_empty() {
                existing.relay_slot_id = req.relay_slot_id;
            }
            existing.pending_initiators.insert(req.route, initiator);
            existing
                .route_mux
                .begin_candidate(req.route.to_route_kind(), req.now_ms);
        } else {
            let mut pending_initiators = BTreeMap::new();
            pending_initiators.insert(req.route, initiator);
            let mut route_mux = NoiseRouteMux::new();
            route_mux.begin_candidate(req.route.to_route_kind(), req.now_ms);
            self.peers.insert(
                req.peer_id.clone(),
                NoisePeerTransportState {
                    peer_id: req.peer_id.clone(),
                    client_static,
                    client_ed25519,
                    client_cert: req.client_cert,
                    root_ca_pubkey_hex: req.root_ca_pubkey_hex,
                    daemon_static_pub,
                    relay_slot_id: req.relay_slot_id,
                    active_route: req.route,
                    preferred_route: req.route,
                    pending_initiators,
                    transport: None,
                    promoted_transport: None,
                    in_flight_relay_rpc_ids: BTreeSet::new(),
                    last_seen_seq: BTreeMap::new(),
                    route_mux,
                    demotion_requested: false,
                    relay_ndjson_buf: Vec::new(),
                    loopback_ndjson_buf: Vec::new(),
                },
            );
        }

        Ok(NoiseBeginHandshakeResponse {
            peer_id: req.peer_id,
            route: req.route,
            flight1_b64: encode_base64(&flight1_wire),
        })
    }

    /// Complete a `Noise_IK` handshake by verifying Flight 2, daemon `SignedNodeCert`, Ed25519
    /// signature, and pinned `daemon_static_pub`, handling lossless `RelayWss -> LoopbackWs` promotion.
    pub fn finish_handshake(
        &mut self,
        req: NoiseFinishHandshakeRequest,
    ) -> Result<NoiseFinishHandshakeResponse, String>
    where
        Scope: AsRef<str> + Clone + DeserializeOwned,
    {
        let peer = self
            .peers
            .get_mut(&req.peer_id)
            .ok_or_else(|| format!("unknown Noise peer '{}'", req.peer_id))?;
        let (route, initiator) = match req.route {
            Some(route) => {
                let initiator = peer.pending_initiators.remove(&route).ok_or_else(|| {
                    format!(
                        "no pending Noise_IK handshake for peer '{}' on route {:?}",
                        req.peer_id, route
                    )
                })?;
                (route, initiator)
            }
            None => {
                if peer.pending_initiators.len() == 1 {
                    peer.pending_initiators.pop_first().ok_or_else(|| {
                        format!("no pending Noise_IK handshake for peer '{}'", req.peer_id)
                    })?
                } else if peer.pending_initiators.is_empty() {
                    return Err(format!(
                        "no pending Noise_IK handshake for peer '{}'",
                        req.peer_id
                    ));
                } else {
                    return Err(format!(
                        "ambiguous Noise_IK handshake completion for peer '{}': multiple routes pending, explicit 'route' field is required",
                        req.peer_id
                    ));
                }
            }
        };

        let flight2_wire =
            decode_base64(&req.flight2_b64).map_err(|e| format!("invalid flight2_b64: {e}"))?;
        if flight2_wire.first() != Some(&WIRE_TAG_NOISE_IK) {
            return Err("invalid Flight 2 wire tag (expected 0x01)".to_owned());
        }

        let (payload2_bytes, h2, noise) = initiator
            .read_message_2(&flight2_wire[1..])
            .map_err(|e| format!("Noise_IK Flight 2 decrypt failed: {e}"))?;

        if noise.remote_static_pub() != &peer.daemon_static_pub {
            return Err("daemon static X25519 key mismatch".to_owned());
        }

        let server_payload: NoiseFlight2Payload<Scope> = serde_json::from_slice(&payload2_bytes)
            .map_err(|e| format!("invalid Flight 2 payload JSON: {e}"))?;
        server_payload
            .verify_signature(
                &h2,
                &peer.client_static.public_key_bytes(),
                req.now_ms,
                DEFAULT_FLIGHT1_SKEW_MS,
            )
            .map_err(|e| format!("Flight 2 signature verification failed: {e}"))?;

        // Cryptographically bind the responder cert strictly to the expected paired peer_id!
        if server_payload.server_cert.claims.peer_id != req.peer_id {
            return Err(format!(
                "daemon cert peer_id '{}' does not match expected paired peer '{}'",
                server_payload.server_cert.claims.peer_id, req.peer_id
            ));
        }

        let authz = MeshNodeAuthorizer::<Scope>::new(peer.root_ca_pubkey_hex.clone());
        authz
            .authorize(
                &server_payload.server_cert,
                &req.peer_id,
                req.now_ms,
                &Ed25519Verifier,
            )
            .map_err(|e| format!("daemon SignedNodeCert rejected: {e}"))?;

        let is_promotion_from_relay = route == PeerRouteKind::LoopbackWs
            && peer.active_route == PeerRouteKind::RelayWss
            && peer.transport.is_some();
        let is_demotion_to_relay = route == PeerRouteKind::RelayWss
            && peer.active_route == PeerRouteKind::LoopbackWs
            && peer.transport.is_some()
            && peer.demotion_requested;
        let is_superseded_late_relay = route == PeerRouteKind::RelayWss
            && peer.active_route == PeerRouteKind::LoopbackWs
            && peer.transport.is_some()
            && !peer.demotion_requested;

        let resubscribe_scopes: Vec<PromotionScopeWatermark> = peer
            .route_mux
            .all_scope_watermarks()
            .into_iter()
            .map(|w| PromotionScopeWatermark {
                scope_key: w.scope_key,
                after_seq: w.after_seq,
            })
            .collect();

        let (effective_route, relay_stream_can_close, pending_relay_rpcs) =
            if is_promotion_from_relay {
                peer.demotion_requested = false;
                peer.preferred_route = PeerRouteKind::LoopbackWs;
                peer.loopback_ndjson_buf.clear();
                let outcome = peer
                    .route_mux
                    .activate_route(PeerRouteKind::LoopbackWs.to_route_kind(), req.now_ms);
                let pending = peer
                    .in_flight_relay_rpc_ids
                    .len()
                    .max(outcome.pending_retiring_rpcs);
                if pending == 0 {
                    // Zero in-flight relay RPCs -> promote immediately and release old relay stream!
                    peer.transport = Some(noise);
                    peer.promoted_transport = None;
                    peer.active_route = PeerRouteKind::LoopbackWs;
                    peer.relay_ndjson_buf.clear();
                    (PeerRouteKind::LoopbackWs, true, 0)
                } else {
                    // Drain in-flight unary RPCs on old relay stream while sending new RPCs on loopback!
                    peer.promoted_transport = Some(noise);
                    (PeerRouteKind::LoopbackWs, false, pending)
                }
            } else if is_demotion_to_relay {
                // Silent make-before-break reverse demotion `LoopbackWs -> RelayWss` (ADR 0029).
                peer.demotion_requested = false;
                peer.transport = Some(noise);
                peer.promoted_transport = None;
                peer.active_route = PeerRouteKind::RelayWss;
                peer.preferred_route = PeerRouteKind::RelayWss;
                peer.loopback_ndjson_buf.clear();
                peer.relay_ndjson_buf.clear();
                peer.route_mux
                    .activate_route(PeerRouteKind::RelayWss.to_route_kind(), req.now_ms);
                (PeerRouteKind::RelayWss, false, 0)
            } else if is_superseded_late_relay {
                // LoopbackWs already won the concurrent dial race: keep the faster direct transport
                // active, report the effective active LoopbackWs/Local path so UiModel never
                // downgrades, and signal that the superseded relay virtual stream can close.
                peer.relay_ndjson_buf.clear();
                (PeerRouteKind::LoopbackWs, true, 0)
            } else {
                peer.demotion_requested = false;
                peer.transport = Some(noise);
                peer.promoted_transport = None;
                peer.active_route = route;
                peer.preferred_route = route;
                peer.in_flight_relay_rpc_ids.clear();
                match route {
                    PeerRouteKind::LoopbackWs => peer.loopback_ndjson_buf.clear(),
                    PeerRouteKind::RelayWss => peer.relay_ndjson_buf.clear(),
                }
                peer.route_mux
                    .activate_route(route.to_route_kind(), req.now_ms);
                (route, false, 0)
            };

        Ok(NoiseFinishHandshakeResponse {
            peer_id: req.peer_id,
            route: effective_route,
            transport_path: effective_route.transport_path(),
            daemon_peer_id: server_payload.server_cert.claims.peer_id,
            negotiated_protocol: server_payload.negotiated_protocol,
            daemon_version: server_payload.daemon_version,
            promoted_from_relay: is_promotion_from_relay,
            relay_stream_can_close,
            pending_relay_rpcs,
            resubscribe_scopes,
        })
    }

    /// Clear active/promoted transport state when a peer route disconnects or enters reconnecting,
    /// allowing clean fallback (e.g. `LoopbackWs` drop -> `RelayWss` reconnect).
    pub fn drop_route(&mut self, peer_id: &PeerId, route: Option<PeerRouteKind>) {
        self.drop_route_at(peer_id, route, 0);
    }

    /// Timestamp-aware route drop updating the embedded [`NoiseRouteMux`] so callers observe
    /// `MuxUiState::Migrating` during the grace window rather than flickering `Disconnected`.
    pub fn drop_route_at(&mut self, peer_id: &PeerId, route: Option<PeerRouteKind>, now_ms: u64) {
        let Some(peer) = self.peers.get_mut(peer_id) else {
            return;
        };
        match route {
            None => {
                peer.transport = None;
                peer.promoted_transport = None;
                peer.demotion_requested = false;
                peer.in_flight_relay_rpc_ids.clear();
                peer.relay_ndjson_buf.clear();
                peer.loopback_ndjson_buf.clear();
                let active_kind = peer.active_route.to_route_kind();
                peer.route_mux.on_route_lost(active_kind, now_ms);
            }
            Some(PeerRouteKind::LoopbackWs) => {
                peer.promoted_transport = None;
                peer.loopback_ndjson_buf.clear();
                if peer.active_route == PeerRouteKind::LoopbackWs {
                    peer.transport = None;
                }
                peer.route_mux
                    .on_route_lost(PeerRouteKind::LoopbackWs.to_route_kind(), now_ms);
            }
            Some(PeerRouteKind::RelayWss) => {
                peer.in_flight_relay_rpc_ids.clear();
                peer.relay_ndjson_buf.clear();
                if peer.active_route == PeerRouteKind::RelayWss {
                    if let Some(promoted) = peer.promoted_transport.take() {
                        peer.transport = Some(promoted);
                        peer.active_route = PeerRouteKind::LoopbackWs;
                        peer.preferred_route = PeerRouteKind::LoopbackWs;
                        peer.route_mux
                            .activate_route(PeerRouteKind::LoopbackWs.to_route_kind(), now_ms);
                    } else {
                        peer.transport = None;
                        peer.route_mux
                            .on_route_lost(PeerRouteKind::RelayWss.to_route_kind(), now_ms);
                    }
                } else {
                    peer.route_mux
                        .on_route_lost(PeerRouteKind::RelayWss.to_route_kind(), now_ms);
                }
            }
        }
    }

    /// Encrypt one outbound JSON-RPC line into chunked 3-lane `NoiseLane::RpcNdjson` AEAD frame(s).
    ///
    /// Automatically prefers `promoted_transport` (`LoopbackWs`) over a draining `RelayWss`
    /// stream so new requests immediately take the promoted direct path (`PR-05`).
    pub fn encrypt_rpc(
        &mut self,
        req: NoiseEncryptRpcRequest,
    ) -> Result<NoiseEncryptRpcResponse, String> {
        let peer = self
            .peers
            .get_mut(&req.peer_id)
            .ok_or_else(|| format!("unknown Noise peer '{}'", req.peer_id))?;

        let (route, transport) = if let Some(ref mut promoted) = peer.promoted_transport {
            (PeerRouteKind::LoopbackWs, promoted)
        } else if let Some(ref mut active) = peer.transport {
            (peer.active_route, active)
        } else {
            return Err(format!(
                "no established Noise_IK transport for peer '{}'",
                req.peer_id
            ));
        };

        let mut ndjson = req.rpc_json.into_bytes();
        if !ndjson.ends_with(b"\n") {
            ndjson.push(b'\n');
        }

        let mut frames_b64 = Vec::new();
        for chunk in ndjson.chunks(MAX_OUTBOUND_RPC_CHUNK_BYTES) {
            let mux = NoiseMuxFrame::new(NoiseLane::RpcNdjson, chunk.to_vec());
            let pt = mux
                .encode()
                .map_err(|e| format!("NoiseMuxFrame encode failed: {e}"))?;
            let ct = transport
                .encrypt_frame(&pt)
                .map_err(|e| format!("NoiseTransport encrypt failed: {e}"))?;
            frames_b64.push(encode_base64(&ct));
        }

        if let Some(rpc_id) = req.rpc_id {
            let _ = peer
                .route_mux
                .track_in_flight_rpc(rpc_id.to_string(), route.to_route_kind());
            if route == PeerRouteKind::RelayWss {
                peer.in_flight_relay_rpc_ids.insert(rpc_id);
            }
        }

        Ok(NoiseEncryptRpcResponse {
            peer_id: req.peer_id,
            route,
            frames_b64,
        })
    }

    /// Decrypt one inbound encrypted `NoiseTransport` binary frame from `req.peer_id` using the
    /// default [`NoopWatermarkInspector`].
    pub fn decrypt_frame(
        &mut self,
        req: NoiseDecryptFrameRequest,
    ) -> Result<NoiseDecryptFrameResponse, String> {
        self.decrypt_frame_with_inspector(req, &NoopWatermarkInspector)
    }

    /// Decrypt one inbound encrypted `NoiseTransport` binary frame from `req.peer_id`.
    ///
    /// Decodes 3-lane `NoiseMuxFrame`, responds to `Control::Ping`, applies `Control::Rekey`,
    /// reassembles complete NDJSON lines, invokes `inspector` to track draining relay RPC IDs
    /// and monotonic `after_seq` watermarks, and completes `RelayWss -> LoopbackWs` cutover as
    /// soon as draining relay RPCs finish.
    pub fn decrypt_frame_with_inspector(
        &mut self,
        req: NoiseDecryptFrameRequest,
        inspector: &dyn FrameWatermarkInspector,
    ) -> Result<NoiseDecryptFrameResponse, String> {
        let peer = self
            .peers
            .get_mut(&req.peer_id)
            .ok_or_else(|| format!("unknown Noise peer '{}'", req.peer_id))?;

        let ct = decode_base64(&req.ciphertext_b64)
            .map_err(|e| format!("invalid ciphertext_b64: {e}"))?;

        let route = req.from_route.unwrap_or_else(|| {
            if peer.promoted_transport.is_some() {
                PeerRouteKind::LoopbackWs
            } else {
                peer.active_route
            }
        });

        let is_promoted_loopback =
            route == PeerRouteKind::LoopbackWs && peer.promoted_transport.is_some();

        let transport = if is_promoted_loopback {
            peer.promoted_transport
                .as_mut()
                .ok_or_else(|| "missing promoted loopback transport".to_owned())?
        } else {
            peer.transport
                .as_mut()
                .ok_or_else(|| format!("no active Noise transport for peer '{}'", req.peer_id))?
        };

        let pt = transport
            .decrypt_frame(&ct)
            .map_err(|e| format!("NoiseTransport decrypt failed: {e}"))?;
        let mux =
            NoiseMuxFrame::decode(&pt).map_err(|e| format!("NoiseMuxFrame decode failed: {e}"))?;

        let mut rpc_frames = Vec::new();
        let mut binary_chunk_b64 = None;
        let mut control_replies_b64 = Vec::new();
        let mut closed = false;

        match mux.lane {
            NoiseLane::Control => {
                if let Some(&op) = mux.payload.first() {
                    match op {
                        NOISE_CTRL_PING => {
                            let mut pong_payload = Vec::with_capacity(mux.payload.len());
                            pong_payload.push(NOISE_CTRL_PONG);
                            pong_payload.extend_from_slice(&mux.payload[1..]);
                            let pong_mux = NoiseMuxFrame::new(NoiseLane::Control, pong_payload);
                            let pong_pt = pong_mux
                                .encode()
                                .map_err(|e| format!("pong encode failed: {e}"))?;
                            let pong_ct = transport
                                .encrypt_frame(&pong_pt)
                                .map_err(|e| format!("pong encrypt failed: {e}"))?;
                            control_replies_b64.push(encode_base64(&pong_ct));
                        }
                        NOISE_CTRL_PONG => {}
                        NOISE_CTRL_REKEY => {
                            transport
                                .rekey_recv()
                                .map_err(|e| format!("Noise rekey_recv failed: {e}"))?;
                        }
                        NOISE_CTRL_CLOSE => {
                            closed = true;
                        }
                        other => {
                            return Err(format!("unknown Noise control opcode 0x{other:02x}"));
                        }
                    }
                }
            }
            NoiseLane::RpcNdjson => {
                let buf = match route {
                    PeerRouteKind::LoopbackWs => &mut peer.loopback_ndjson_buf,
                    PeerRouteKind::RelayWss => &mut peer.relay_ndjson_buf,
                };
                if buf.len().saturating_add(mux.payload.len()) > MAX_NDJSON_REASSEMBLY_BYTES {
                    buf.clear();
                    return Err("inbound NDJSON buffer exceeded 16 MiB limit".to_owned());
                }
                buf.extend_from_slice(&mux.payload);

                let mut start = 0usize;
                while let Some(rel_nl) = buf[start..].iter().position(|&b| b == b'\n') {
                    let end = start + rel_nl;
                    let line_bytes = &buf[start..end];
                    start = end + 1;
                    let trimmed = std::str::from_utf8(line_bytes)
                        .map_err(|_| "inbound NDJSON frame is not valid UTF-8".to_owned())?
                        .trim();
                    if !trimmed.is_empty() {
                        rpc_frames.push(trimmed.to_owned());
                    }
                }
                if start > 0 {
                    buf.drain(..start);
                }

                // Track draining unary RPCs & monotonic event watermarks via caller inspector.
                for line in &rpc_frames {
                    match inspector.inspect_line(line) {
                        Some(InspectedFrame::RpcResponseId(id)) => {
                            peer.route_mux.complete_in_flight_rpc(&id.to_string());
                            if route == PeerRouteKind::RelayWss {
                                peer.in_flight_relay_rpc_ids.remove(&id);
                            }
                        }
                        Some(InspectedFrame::EventWatermark { scope_key, seq }) if seq > 0 => {
                            let entry = peer.last_seen_seq.entry(scope_key.clone()).or_insert(0);
                            if seq > *entry {
                                *entry = seq;
                            }
                            let _ = peer.route_mux.record_scope_watermark(scope_key, seq);
                        }
                        _ => {}
                    }
                }
            }
            NoiseLane::BinaryChunk => {
                binary_chunk_b64 = Some(encode_base64(&mux.payload));
            }
        }

        // Complete lossless Relay -> Loopback promotion cutover as soon as draining relay RPCs finish.
        let mut relay_stream_can_close = false;
        if peer.promoted_transport.is_some() && peer.in_flight_relay_rpc_ids.is_empty() {
            peer.transport = peer.promoted_transport.take();
            peer.active_route = PeerRouteKind::LoopbackWs;
            peer.preferred_route = PeerRouteKind::LoopbackWs;
            peer.relay_ndjson_buf.clear();
            relay_stream_can_close = true;
        }

        Ok(NoiseDecryptFrameResponse {
            peer_id: req.peer_id,
            route,
            lane: mux.lane as u8,
            rpc_frames,
            binary_chunk_b64,
            control_replies_b64,
            relay_stream_can_close,
            closed,
        })
    }

    /// Begin SPAKE2 web browser pairing (`0x02` Frame 1: `WebPairClientHello`).
    pub fn spake2_begin_web_pair(
        &mut self,
        req: Spake2BeginWebPairRequest,
    ) -> Result<Spake2BeginWebPairResponse, String> {
        validate_slot_id(&req.slot_id).map_err(|e| format!("invalid slot_id: {e}"))?;
        let ed_bytes = Zeroizing::new(decode_hex_32(&req.client_ed25519_secret_hex)?);
        let x_bytes = Zeroizing::new(decode_hex_32(&req.client_x25519_secret_hex)?);
        let seed_32 = Zeroizing::new(self.take_ephemeral_seed()?);
        let expanded = hkdf_sha256(b"", &*seed_32, b"eps-spake2-joiner-scalar-v1", 64)
            .map_err(|e| format!("SPAKE2 scalar HKDF failed: {e}"))?;
        let mut scalar_entropy = Zeroizing::new([0u8; 64]);
        scalar_entropy.copy_from_slice(&expanded);

        let (joiner, p_b) =
            Spake2Joiner::start_with_entropy(&req.slot_id, &req.pin, *scalar_entropy)
                .map_err(|e| format!("SPAKE2 joiner start failed: {e}"))?;

        let hello = WebPairClientHello {
            slot_id: req.slot_id.clone(),
            p_b_b64: encode_base64(&p_b),
        };
        let mut frame1 = vec![WIRE_TAG_PAIR_SPAKE2];
        frame1.extend_from_slice(
            &serde_json::to_vec(&hello).map_err(|e| format!("serialize client hello: {e}"))?,
        );

        self.active_spake2 = Some(ActiveWebPairJoiner {
            slot_id: req.slot_id.clone(),
            client_ed25519: Ed25519KeyPair::from_secret_bytes(&ed_bytes),
            client_x25519: X25519KeyPair::from_secret_bytes(*x_bytes),
            label: req.label,
            stage: ActiveWebPairStage::AwaitingHostHello(joiner),
        });

        Ok(Spake2BeginWebPairResponse {
            slot_id: req.slot_id,
            frame1_b64: encode_base64(&frame1),
        })
    }

    /// Advance or complete SPAKE2 web browser pairing:
    /// - Supplying `frame2_b64` verifies `WebPairHostHello`, derives the 6-digit SAS, and produces
    ///   Frame 3 (`WebPairClientConfirm`).
    /// - Supplying `frame4_b64` decrypts the owner-approved `WebPairIssuedBundle` and drops SPAKE2 keys.
    pub fn spake2_finish_web_pair(
        &mut self,
        req: Spake2FinishWebPairRequest,
        nonces: &(impl NonceProvider + ?Sized),
    ) -> Result<Spake2FinishWebPairResponse<Scope>, String>
    where
        Scope: DeserializeOwned,
    {
        let mut session = self
            .active_spake2
            .take()
            .ok_or_else(|| "no active SPAKE2 web pairing session".to_owned())?;

        match (req.frame2_b64, req.frame4_b64, session.stage) {
            (Some(frame2_b64), None, ActiveWebPairStage::AwaitingHostHello(joiner)) => {
                let frame2 =
                    decode_base64(&frame2_b64).map_err(|e| format!("invalid frame2_b64: {e}"))?;
                if frame2.first() != Some(&WIRE_TAG_PAIR_SPAKE2) {
                    return Err("invalid WebPairHostHello wire tag (expected 0x02)".to_owned());
                }
                let host_hello: WebPairHostHello = serde_json::from_slice(&frame2[1..])
                    .map_err(|e| format!("invalid WebPairHostHello JSON: {e}"))?;
                let p_a_vec = decode_base64(&host_hello.p_a_b64)
                    .map_err(|e| format!("invalid p_a_b64: {e}"))?;
                let p_a: [u8; 32] = p_a_vec
                    .try_into()
                    .map_err(|_| "invalid p_a length (expected 32)".to_owned())?;

                let keys = joiner
                    .finish(&p_a)
                    .map_err(|e| format!("SPAKE2 finish failed: {e}"))?;
                let host_proof = open_pair_confirm_frame(
                    &session.slot_id,
                    PairRole::Host,
                    &keys,
                    &host_hello.host_confirm,
                )
                .map_err(|e| format!("host confirm invalid: {e}"))?;

                let sas_code = derive_pair_sas(&keys.transcript_hash);
                let sas_display = format_sas_display(&sas_code);

                let confirm_nonce = nonces
                    .next_nonce()
                    .map_err(|e| format!("missing 12-byte CSPRNG nonce for SPAKE2 confirm: {e}"))?;

                let joiner_proof = PairIdentityProof::sign(
                    PairRole::Joiner,
                    session.client_ed25519.peer_id(),
                    &session.client_ed25519,
                    session.client_x25519.public_key_hex(),
                    &keys.transcript_hash,
                );
                let joiner_confirm = seal_pair_confirm_frame_with_nonce(
                    &session.slot_id,
                    PairRole::Joiner,
                    &keys,
                    &joiner_proof,
                    confirm_nonce,
                )
                .map_err(|e| format!("seal joiner confirm failed: {e}"))?;

                let client_confirm = WebPairClientConfirm {
                    joiner_confirm,
                    label: session.label.clone(),
                };
                let mut frame3 = vec![WIRE_TAG_PAIR_SPAKE2];
                frame3.extend_from_slice(
                    &serde_json::to_vec(&client_confirm)
                        .map_err(|e| format!("serialize client confirm: {e}"))?,
                );

                session.stage = ActiveWebPairStage::AwaitingCompletion(keys);
                self.active_spake2 = Some(session);

                Ok(Spake2FinishWebPairResponse::AwaitingOwnerConfirm {
                    sas_code,
                    sas_display,
                    host_peer_id: host_proof.node_id,
                    host_x25519_pubkey_hex: host_proof.x25519_pubkey_hex,
                    frame3_b64: encode_base64(&frame3),
                })
            }
            (None, Some(frame4_b64), ActiveWebPairStage::AwaitingCompletion(keys)) => {
                let frame4 =
                    decode_base64(&frame4_b64).map_err(|e| format!("invalid frame4_b64: {e}"))?;
                if frame4.first() != Some(&WIRE_TAG_PAIR_SPAKE2) {
                    return Err("invalid WebPairCompletion wire tag (expected 0x02)".to_owned());
                }
                let completion: WebPairCompletion = serde_json::from_slice(&frame4[1..])
                    .map_err(|e| format!("invalid WebPairCompletion JSON: {e}"))?;
                let WebPairCompletion::Approved {
                    nonce_b64,
                    ciphertext_b64,
                } = completion
                else {
                    return Err("web pairing was rejected by daemon".to_owned());
                };
                let nonce_vec =
                    decode_base64(&nonce_b64).map_err(|e| format!("invalid nonce_b64: {e}"))?;
                let nonce: [u8; CHACHA20_POLY1305_NONCE_LEN] = nonce_vec
                    .try_into()
                    .map_err(|_| "invalid bundle nonce length".to_owned())?;
                let ct = decode_base64(&ciphertext_b64)
                    .map_err(|e| format!("invalid ciphertext_b64: {e}"))?;

                let mut aad = Vec::with_capacity(WEB_PAIR_BUNDLE_AAD_DOMAIN.len() + 32);
                aad.extend_from_slice(WEB_PAIR_BUNDLE_AAD_DOMAIN);
                aad.extend_from_slice(&keys.transcript_hash);

                let pt = ChaCha20Poly1305Cipher
                    .decrypt(&keys.session_key, &nonce, &aad, &ct)
                    .map_err(|e| format!("decrypt web pair bundle failed: {e}"))?;
                let bundle: WebPairIssuedBundle<Scope> = serde_json::from_slice(&pt)
                    .map_err(|e| format!("invalid WebPairIssuedBundle JSON: {e}"))?;

                Ok(Spake2FinishWebPairResponse::Completed {
                    bundle: Box::new(bundle),
                })
            }
            _ => Err("invalid SPAKE2 web pairing state transition".to_owned()),
        }
    }
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64 hex chars (32 bytes), got {} chars",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character 0x{b:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_crypto::{NoiseIkResponder, issue_root_node_cert};
    use mesh_wire::{NodeCertClaims, NodeTrustTier, RpcId, RpcOutcome, RpcResponse};

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(tag = "frame", rename_all = "snake_case")]
    enum TestServerFrame {
        Response(RpcResponse),
        Event { seq: u64, scope: serde_json::Value },
    }

    struct TestFrameInspector;

    impl FrameWatermarkInspector for TestFrameInspector {
        fn inspect_line(&self, ndjson_line: &str) -> Option<InspectedFrame> {
            let frame: TestServerFrame = serde_json::from_str(ndjson_line).ok()?;
            match frame {
                TestServerFrame::Response(resp) => match resp.id {
                    RpcId::Number(id) => Some(InspectedFrame::RpcResponseId(id)),
                    _ => None,
                },
                TestServerFrame::Event { seq, scope } if seq > 0 => {
                    let scope_key = serde_json::to_string(&scope).ok()?;
                    Some(InspectedFrame::EventWatermark { scope_key, seq })
                }
                _ => None,
            }
        }
    }

    fn hex_encode_32(bytes: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    fn make_cert(
        ca: &Ed25519KeyPair,
        subject: &Ed25519KeyPair,
        cert_id: &str,
        label: &str,
    ) -> SignedNodeCert {
        issue_root_node_cert(
            NodeCertClaims {
                cert_id: cert_id.to_owned(),
                peer_id: subject.peer_id(),
                label: label.to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: 1_000,
                expires_at_ms: 1_000_000_000,
            },
            ca,
        )
        .expect("issue cert")
    }

    fn responder_complete(
        daemon_static: &X25519KeyPair,
        daemon_ed: &Ed25519KeyPair,
        daemon_cert: &SignedNodeCert,
        flight1_b64: &str,
        resp_ephemeral_seed: [u8; 32],
        now_ms: u64,
    ) -> (String, NoiseTransport) {
        let f1 = decode_base64(flight1_b64).expect("decode f1");
        assert_eq!(f1[0], WIRE_TAG_NOISE_IK);
        let mut resp = NoiseIkResponder::new(daemon_static.clone(), &[]);
        let recv = resp.read_message_1(&f1[1..]).expect("read msg1");
        let p1: NoiseFlight1Payload = serde_json::from_slice(&recv.payload).expect("p1 json");
        p1.verify_signature(
            &recv.h_before_payload1,
            &daemon_static.public_key_bytes(),
            now_ms,
            DEFAULT_FLIGHT1_SKEW_MS,
        )
        .expect("verify client sig");

        let (f2_raw, _h2, transport) = resp
            .write_message_2_with(resp_ephemeral_seed, |h2| {
                let p2 = NoiseFlight2Payload::sign(
                    daemon_cert.clone(),
                    daemon_ed,
                    h2,
                    &recv.remote_static_pub,
                    now_ms,
                    NOISE_TUNNEL_PROTOCOL_VERSION,
                    Some("0.1.0-test".to_owned()),
                );
                serde_json::to_vec(&p2)
                    .map_err(|e| mesh_crypto::CryptoError::InvalidEntry(e.to_string()))
            })
            .expect("write msg2");
        let mut f2_wire = vec![WIRE_TAG_NOISE_IK];
        f2_wire.extend_from_slice(&f2_raw);
        (encode_base64(&f2_wire), transport)
    }

    #[test]
    fn deterministic_noise_ik_handshake_3lane_rpc_and_lossless_relay_to_loopback_promotion() {
        let now_ms = 50_000;
        let ca = Ed25519KeyPair::from_secret_bytes(&[1u8; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[2u8; 32]);
        let daemon_ed = Ed25519KeyPair::from_secret_bytes(&[3u8; 32]);
        let client_static_secret = [4u8; 32];
        let daemon_static = X25519KeyPair::from_secret_bytes([5u8; 32]);

        let client_cert = make_cert(&ca, &client_ed, "nc-browser-1", "browser");
        let daemon_cert = make_cert(&ca, &daemon_ed, "nc-daemon-1", "macbook");
        let daemon_peer = daemon_ed.peer_id();

        let mut mgr = NoiseClientManager::new();
        mgr.push_ephemeral_seed(&[11u8; 32]).unwrap();
        mgr.push_ephemeral_seed(&[12u8; 32]).unwrap();

        // 1. Establish initial Noise_IK session over RelayWss.
        let begin_relay = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[2u8; 32]),
                client_cert: client_cert.clone(),
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::RelayWss,
                now_ms,
                client_version: Some("web-test".to_owned()),
            })
            .expect("begin relay handshake");

        let (f2_relay_b64, mut daemon_relay_tx) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_relay.flight1_b64,
            [21u8; 32],
            now_ms,
        );
        let fin_relay = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_relay_b64,
                now_ms,
                route: Some(PeerRouteKind::RelayWss),
            })
            .expect("finish relay handshake");
        assert_eq!(fin_relay.route, PeerRouteKind::RelayWss);
        assert_eq!(fin_relay.transport_path, TransportPath::Relay);
        assert!(!fin_relay.promoted_from_relay);

        // 2. Send an RPC (#42) over RelayWss and receive an event (seq=7) on Global scope.
        let enc_rpc = mgr
            .encrypt_rpc(NoiseEncryptRpcRequest {
                peer_id: daemon_peer.clone(),
                rpc_json: r#"{"id":42,"method":"daemon.info","params":{}}"#.to_owned(),
                rpc_id: Some(42),
            })
            .expect("encrypt relay rpc");
        assert_eq!(enc_rpc.route, PeerRouteKind::RelayWss);
        assert_eq!(enc_rpc.frames_b64.len(), 1);

        // Daemon decrypts client's 3-lane RpcNdjson frame.
        let ct_from_client = decode_base64(&enc_rpc.frames_b64[0]).unwrap();
        let pt_from_client = daemon_relay_tx.decrypt_frame(&ct_from_client).unwrap();
        let mux_in = NoiseMuxFrame::decode(&pt_from_client).unwrap();
        assert_eq!(mux_in.lane, NoiseLane::RpcNdjson);
        assert!(
            String::from_utf8(mux_in.payload)
                .unwrap()
                .contains("daemon.info")
        );

        // Daemon sends a sequenced event (seq=7) before answering RPC #42.
        let ev_frame = TestServerFrame::Event {
            seq: 7,
            scope: serde_json::json!({"kind": "global"}),
        };
        let ev_line = format!("{}\n", serde_json::to_string(&ev_frame).unwrap());
        let ev_ct = daemon_relay_tx
            .encrypt_frame(
                &NoiseMuxFrame::new(NoiseLane::RpcNdjson, ev_line.into_bytes())
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let dec_ev = mgr
            .decrypt_frame_with_inspector(
                NoiseDecryptFrameRequest {
                    peer_id: daemon_peer.clone(),
                    ciphertext_b64: encode_base64(&ev_ct),
                    from_route: Some(PeerRouteKind::RelayWss),
                },
                &TestFrameInspector,
            )
            .expect("decrypt relay event");
        assert_eq!(dec_ev.rpc_frames.len(), 1);
        assert!(!dec_ev.relay_stream_can_close);

        // 3. Background LoopbackWs promotion handshake succeeds WHILE RPC #42 is still in-flight on RelayWss!
        let begin_lb = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[2u8; 32]),
                client_cert,
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::LoopbackWs,
                now_ms: now_ms + 50,
                client_version: Some("web-test".to_owned()),
            })
            .expect("begin loopback promotion handshake");

        let (f2_lb_b64, mut daemon_lb_tx) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_lb.flight1_b64,
            [22u8; 32],
            now_ms + 50,
        );
        let fin_lb = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_lb_b64,
                now_ms: now_ms + 50,
                route: Some(PeerRouteKind::LoopbackWs),
            })
            .expect("finish loopback promotion handshake");
        assert!(fin_lb.promoted_from_relay);
        assert_eq!(fin_lb.transport_path, TransportPath::Local);
        assert!(
            !fin_lb.relay_stream_can_close,
            "RPC #42 is still draining on relay!"
        );
        assert_eq!(fin_lb.pending_relay_rpcs, 1);
        assert_eq!(fin_lb.resubscribe_scopes.len(), 1);
        assert_eq!(fin_lb.resubscribe_scopes[0].after_seq, 7);

        // New outbound RPC (#43) immediately uses promoted LoopbackWs!
        let enc_lb = mgr
            .encrypt_rpc(NoiseEncryptRpcRequest {
                peer_id: daemon_peer.clone(),
                rpc_json: r#"{"id":43,"method":"events.subscribe","params":{"scope":"global","after_seq":7}}"#.to_owned(),
                rpc_id: Some(43),
            })
            .expect("encrypt loopback rpc");
        assert_eq!(enc_lb.route, PeerRouteKind::LoopbackWs);
        let lb_pt = daemon_lb_tx
            .decrypt_frame(&decode_base64(&enc_lb.frames_b64[0]).unwrap())
            .expect("daemon loopback decrypts rpc #43");
        assert!(
            String::from_utf8(NoiseMuxFrame::decode(&lb_pt).unwrap().payload)
                .unwrap()
                .contains("\"after_seq\":7")
        );

        // 4. Draining response for RPC #42 arrives on RelayWss -> atomically completes cutover!
        let resp_42 = TestServerFrame::Response(RpcResponse {
            id: RpcId::Number(42),
            outcome: RpcOutcome::Ok(serde_json::json!({"ok": true})),
        });
        let resp_line = format!("{}\n", serde_json::to_string(&resp_42).unwrap());
        let resp_ct = daemon_relay_tx
            .encrypt_frame(
                &NoiseMuxFrame::new(NoiseLane::RpcNdjson, resp_line.into_bytes())
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let dec_resp = mgr
            .decrypt_frame_with_inspector(
                NoiseDecryptFrameRequest {
                    peer_id: daemon_peer.clone(),
                    ciphertext_b64: encode_base64(&resp_ct),
                    from_route: Some(PeerRouteKind::RelayWss),
                },
                &TestFrameInspector,
            )
            .expect("decrypt draining relay response");
        assert_eq!(dec_resp.rpc_frames.len(), 1);
        assert!(
            dec_resp.relay_stream_can_close,
            "once draining RPC #42 finishes, old relay stream MUST be signaled safe to close!"
        );
        assert_eq!(
            mgr.peer(&daemon_peer).unwrap().active_route,
            PeerRouteKind::LoopbackWs
        );
    }

    #[test]
    fn overlapping_loopback_and_relay_handshakes_complete_out_of_order_without_clobbering() {
        let now_ms = 50_000;
        let ca = Ed25519KeyPair::from_secret_bytes(&[51u8; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[52u8; 32]);
        let daemon_ed = Ed25519KeyPair::from_secret_bytes(&[53u8; 32]);
        let client_static_secret = [54u8; 32];
        let daemon_static = X25519KeyPair::from_secret_bytes([55u8; 32]);

        let client_cert = make_cert(&ca, &client_ed, "nc-browser-overlap", "browser");
        let daemon_cert = make_cert(&ca, &daemon_ed, "nc-daemon-overlap", "macbook");
        let daemon_peer = daemon_ed.peer_id();

        // Case 1: Start LoopbackWs THEN start RelayWss concurrently; RelayWss finishes FIRST,
        // then LoopbackWs finishes SECOND and promotes cleanly without clobbering either initiator.
        let mut mgr = NoiseClientManager::new();
        mgr.push_ephemeral_seed(&[61u8; 32]).unwrap();
        let begin_lb = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[52u8; 32]),
                client_cert: client_cert.clone(),
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::LoopbackWs,
                now_ms,
                client_version: Some("web-client-test/1".to_owned()),
            })
            .expect("begin loopback handshake");

        mgr.push_ephemeral_seed(&[62u8; 32]).unwrap();
        let begin_relay = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[52u8; 32]),
                client_cert: client_cert.clone(),
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::RelayWss,
                now_ms: now_ms + 1,
                client_version: Some("web-client-test/1".to_owned()),
            })
            .expect("begin relay handshake");

        let (f2_lb_b64, _daemon_lb_tx) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_lb.flight1_b64,
            [63u8; 32],
            now_ms + 2,
        );
        let (f2_relay_b64, _daemon_relay_tx) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_relay.flight1_b64,
            [64u8; 32],
            now_ms + 3,
        );

        // Omitting `route` when two handshakes are pending MUST fail closed!
        let ambig = mgr.finish_handshake(NoiseFinishHandshakeRequest {
            peer_id: daemon_peer.clone(),
            flight2_b64: f2_relay_b64.clone(),
            now_ms: now_ms + 4,
            route: None,
        });
        assert!(
            ambig.is_err(),
            "finish_handshake without explicit route MUST fail closed when multiple routes are pending"
        );

        // Complete RelayWss first, then LoopbackWs second.
        let fin_relay = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_relay_b64,
                now_ms: now_ms + 5,
                route: Some(PeerRouteKind::RelayWss),
            })
            .expect("finish relay handshake first");
        assert_eq!(fin_relay.route, PeerRouteKind::RelayWss);
        assert!(!fin_relay.promoted_from_relay);

        let fin_lb = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_lb_b64,
                now_ms: now_ms + 6,
                route: Some(PeerRouteKind::LoopbackWs),
            })
            .expect("finish loopback handshake second without clobbering");
        assert_eq!(fin_lb.route, PeerRouteKind::LoopbackWs);
        assert!(fin_lb.promoted_from_relay);
        assert!(fin_lb.relay_stream_can_close);
        assert_eq!(
            mgr.peer(&daemon_peer).unwrap().active_route,
            PeerRouteKind::LoopbackWs
        );

        // Case 2: Start both concurrently again; LoopbackWs finishes FIRST, then late RelayWss
        // finishes SECOND -> LoopbackWs stays active and late RelayWss signals safe close!
        let mut mgr2 = NoiseClientManager::new();
        mgr2.push_ephemeral_seed(&[71u8; 32]).unwrap();
        let b_lb2 = mgr2
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[52u8; 32]),
                client_cert: client_cert.clone(),
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::LoopbackWs,
                now_ms: now_ms + 10,
                client_version: Some("web-client-test/1".to_owned()),
            })
            .expect("begin loopback #2");
        mgr2.push_ephemeral_seed(&[72u8; 32]).unwrap();
        let b_relay2 = mgr2
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[52u8; 32]),
                client_cert,
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::RelayWss,
                now_ms: now_ms + 11,
                client_version: Some("web-client-test/1".to_owned()),
            })
            .expect("begin relay #2");

        let (f2_lb2, _) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &b_lb2.flight1_b64,
            [73u8; 32],
            now_ms + 12,
        );
        let (f2_relay2, _) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &b_relay2.flight1_b64,
            [74u8; 32],
            now_ms + 13,
        );

        let fin_lb2 = mgr2
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_lb2,
                now_ms: now_ms + 14,
                route: Some(PeerRouteKind::LoopbackWs),
            })
            .expect("finish loopback first");
        assert_eq!(fin_lb2.route, PeerRouteKind::LoopbackWs);

        let fin_relay2 = mgr2
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_relay2,
                now_ms: now_ms + 15,
                route: Some(PeerRouteKind::RelayWss),
            })
            .expect("finish late relay second");
        assert!(
            fin_relay2.relay_stream_can_close,
            "late RelayWss completion MUST signal superseded relay stream can close"
        );
        assert_eq!(
            fin_relay2.route,
            PeerRouteKind::LoopbackWs,
            "late RelayWss completion MUST report effective active LoopbackWs route"
        );
        assert_eq!(
            fin_relay2.transport_path,
            TransportPath::Local,
            "late RelayWss completion MUST report effective TransportPath::Local so UiModel never downgrades"
        );
        assert_eq!(
            mgr2.peer(&daemon_peer).unwrap().active_route,
            PeerRouteKind::LoopbackWs,
            "late RelayWss completion MUST NOT downgrade active LoopbackWs transport"
        );
    }

    #[test]
    fn drop_route_clears_loopback_transport_and_allows_fallback_relay_handshake() {
        let now_ms = 60_000;
        let ca = Ed25519KeyPair::from_secret_bytes(&[81u8; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[82u8; 32]);
        let daemon_ed = Ed25519KeyPair::from_secret_bytes(&[83u8; 32]);
        let client_static_secret = [84u8; 32];
        let daemon_static = X25519KeyPair::from_secret_bytes([85u8; 32]);

        let client_cert = make_cert(&ca, &client_ed, "nc-browser-drop", "browser");
        let daemon_cert = make_cert(&ca, &daemon_ed, "nc-daemon-drop", "macbook");
        let daemon_peer = daemon_ed.peer_id();

        let mut mgr = NoiseClientManager::new();
        mgr.push_ephemeral_seed(&[86u8; 32]).unwrap();
        let begin_lb = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[82u8; 32]),
                client_cert: client_cert.clone(),
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::LoopbackWs,
                now_ms,
                client_version: Some("web-test".to_owned()),
            })
            .expect("begin loopback");
        let (f2_lb, _) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_lb.flight1_b64,
            [87u8; 32],
            now_ms + 1,
        );
        let fin_lb = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_lb,
                now_ms: now_ms + 2,
                route: Some(PeerRouteKind::LoopbackWs),
            })
            .expect("finish loopback");
        assert_eq!(fin_lb.route, PeerRouteKind::LoopbackWs);
        assert_eq!(
            mgr.peer(&daemon_peer).unwrap().active_route,
            PeerRouteKind::LoopbackWs
        );

        // Drop LoopbackWs when socket closes, then establish fallback RelayWss!
        mgr.drop_route(&daemon_peer, Some(PeerRouteKind::LoopbackWs));

        mgr.push_ephemeral_seed(&[88u8; 32]).unwrap();
        let begin_relay = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[82u8; 32]),
                client_cert,
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::RelayWss,
                now_ms: now_ms + 10,
                client_version: Some("web-test".to_owned()),
            })
            .expect("begin fallback relay");
        let (f2_relay, _) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_relay.flight1_b64,
            [89u8; 32],
            now_ms + 11,
        );
        let fin_relay = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_relay,
                now_ms: now_ms + 12,
                route: Some(PeerRouteKind::RelayWss),
            })
            .expect("finish fallback relay after loopback drop");
        assert!(
            !fin_relay.relay_stream_can_close,
            "fallback RelayWss after drop_route(LoopbackWs) MUST NOT be treated as superseded"
        );
        assert_eq!(fin_relay.route, PeerRouteKind::RelayWss);
        assert_eq!(fin_relay.transport_path, TransportPath::Relay);
        assert_eq!(
            mgr.peer(&daemon_peer).unwrap().active_route,
            PeerRouteKind::RelayWss
        );
    }

    #[test]
    fn bidirectional_silent_demotion_loopback_to_relay_preserves_scope_watermarks_and_grace() {
        let now_ms = 60_000u64;
        let ca = Ed25519KeyPair::from_secret_bytes(&[90u8; 32]);
        let daemon_ed = Ed25519KeyPair::from_secret_bytes(&[91u8; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[92u8; 32]);
        let daemon_static = X25519KeyPair::from_secret_bytes([93u8; 32]);
        let client_static_secret = [94u8; 32];

        let daemon_peer = daemon_ed.peer_id();
        let daemon_cert = make_cert(&ca, &daemon_ed, "d-demote", "daemon");
        let client_cert = make_cert(&ca, &client_ed, "c-demote", "browser");

        let mut mgr = NoiseClientManager::new();
        mgr.push_ephemeral_seed(&[95u8; 32]).unwrap();
        let begin_lb = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[92u8; 32]),
                client_cert: client_cert.clone(),
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::LoopbackWs,
                now_ms,
                client_version: Some("web-test".to_owned()),
            })
            .unwrap();
        let (f2_lb, _) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_lb.flight1_b64,
            [96u8; 32],
            now_ms + 1,
        );
        mgr.finish_handshake(NoiseFinishHandshakeRequest {
            peer_id: daemon_peer.clone(),
            flight2_b64: f2_lb,
            now_ms: now_ms + 2,
            route: Some(PeerRouteKind::LoopbackWs),
        })
        .unwrap();

        // Record distinct watermarks across two scopes.
        mgr.record_scope_seq(&daemon_peer, "session:s1", 19);
        mgr.record_scope_seq(&daemon_peer, "swarm:w1", 7);

        // Request silent make-before-break demotion while LoopbackWs is still up.
        mgr.begin_demotion_to_relay(&daemon_peer, now_ms + 10);
        assert_eq!(
            mgr.peer_ui_state(&daemon_peer, now_ms + 10),
            MuxUiState::Connected {
                route: RouteKind::LocalLoopback
            }
        );

        mgr.push_ephemeral_seed(&[97u8; 32]).unwrap();
        let begin_relay = mgr
            .begin_handshake(NoiseBeginHandshakeRequest {
                peer_id: daemon_peer.clone(),
                client_static_secret_hex: hex_encode_32(&client_static_secret),
                client_ed25519_secret_hex: hex_encode_32(&[92u8; 32]),
                client_cert,
                root_ca_pubkey_hex: ca.public_key_hex(),
                daemon_static_pub_hex: daemon_static.public_key_hex(),
                relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
                route: PeerRouteKind::RelayWss,
                now_ms: now_ms + 12,
                client_version: Some("web-test".to_owned()),
            })
            .unwrap();
        let (f2_relay, _) = responder_complete(
            &daemon_static,
            &daemon_ed,
            &daemon_cert,
            &begin_relay.flight1_b64,
            [98u8; 32],
            now_ms + 13,
        );
        let fin = mgr
            .finish_handshake(NoiseFinishHandshakeRequest {
                peer_id: daemon_peer.clone(),
                flight2_b64: f2_relay,
                now_ms: now_ms + 14,
                route: Some(PeerRouteKind::RelayWss),
            })
            .unwrap();
        assert_eq!(fin.route, PeerRouteKind::RelayWss);
        assert!(!fin.relay_stream_can_close);
        assert_eq!(fin.resubscribe_scopes.len(), 2);
        assert_eq!(
            mgr.peer_ui_state(&daemon_peer, now_ms + 14),
            MuxUiState::Connected {
                route: RouteKind::RelayWss { coord_index: 0 }
            }
        );

        // Now drop relay route at now_ms + 20 -> UI enters Migrating (not Disconnected) during grace!
        mgr.drop_route_at(&daemon_peer, Some(PeerRouteKind::RelayWss), now_ms + 20);
        assert!(matches!(
            mgr.peer_ui_state(&daemon_peer, now_ms + 500),
            MuxUiState::Migrating { .. }
        ));
        assert_eq!(
            mgr.peer_ui_state(&daemon_peer, now_ms + 3_000),
            MuxUiState::Disconnected
        );
    }
}
