//! Embedded client-only `iroh 1.7` QUIC `/epsilon/rpc/1` Personal Mesh peer + thin `/v2`
//! Rendezvous client + non-blocking C-ABI event callback dispatcher (`ADR 0024`, `[D81]`).
//!
//! Security invariants:
//! - Mutual zero-trust `/epsilon/rpc/1` handshake (`perform_rpc_stream_client_handshake`)
//!   verifying remote daemon `SignedNodeCert` against `mesh_ca_public_key_hex` and TLS
//!   `conn.remote_id()` BEFORE transmitting any RPC or trusting `advertised_addrs`.
//! - Fail-closed `owner_device` depth-0 credential validation (`apply_credentials`).
//! - `#fragment`-only `epsilon-pair://v2#<base64url>` URI parsing rejecting `?query` params.
//! - Live revocation terminal state (`ConnectionStatus::Revoked`) halting reconnect loops.
//! - Zeroized secrets (`Ed25519KeyPair`, `MeshRendezvousKey`, decoded seed/pairing buffers),
//!   never echoed in logs, `Debug`, or error strings.

use std::collections::BTreeMap;
use std::ffi::{CString, c_char, c_void};
use std::fmt;
use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, mpsc as std_mpsc};
use std::thread::JoinHandle as StdJoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use epsilon_bus::{
    ChaCha20Poly1305Cipher, EPSILON_PAIR_ALPN, EPSILON_RPC_ALPN, Ed25519Verifier,
    MeshNodeAuthorizer, MeshRendezvousKey, RelayConfig, RendezvousClient, TransportPath,
    derive_contact_slot_id, derive_note_mailbox_id, open_and_verify_contact_card,
    open_and_verify_offline_note, seal_offline_note, sign_offline_note, validate_http_relay_url,
};
use epsilon_crypto::{
    compute_joiner_proof_mac, decode_pair_v3_secret, derive_pair_v3_sas,
    normalize_rendezvous_v2_url, parse_pairing_uri_v3, verify_host_proof_mac_ct,
};
use epsilon_proto::{
    DEFAULT_PAIR_V3_TTL_MS, EventScope, MAX_CONTACT_DIRECT_ADDRS, MAX_OFFLINE_NOTE_TTL_MS,
    MAX_PAIR_V3_FRAME_BYTES, MAX_PAIR_V3_TTL_MS, NodeCapabilities, NodeTrustTier, NoiseRouteMux,
    OfflineNote, OfflineNotePayload, PAIR_V3_NONCE_BYTES, PAIRING_V3_VERSION, PairV3Completion,
    PairV3HostChallengeAck, PairV3IssuedBundle, PairV3JoinRequest, PeerId, PeerRecord, ProjectSlug,
    RENDEZVOUS_V2_VERSION, RouteKind, RpcOutcome, ServerFrame, SignedNodeCert, is_strict_lower_hex,
    validate_pair_direct_addr, validate_pair_node_label, validate_pair_relay_hint,
};
use iroh::endpoint::{RecvStream, SendStream, VarInt};
use iroh::{EndpointAddr, PublicKey as IrohPublicKey, RelayUrl};
use iroh_mesh_bus::mobile_peer::{
    ContactCardResolver, DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_STAGE1_TIMEOUT_MS,
    DEFAULT_STAGE2_TIMEOUT_MS, DEFAULT_STAGE3_TIMEOUT_MS, DEFAULT_SUSPEND_DRAIN_TIMEOUT_MS,
    MAX_DIAL_TIMEOUT_MS, MAX_DRAIN_TIMEOUT_MS, MIN_DIAL_TIMEOUT_MS, MIN_DRAIN_TIMEOUT_MS,
    MobileIrohPeer, MobilePeerConfig, MobilePeerConnectionStatus, MobilePeerCredentials,
    MobilePeerEntry, MobilePeerError, MobilePeerEvent, MobilePeerTimeouts, ResolvedContactCard,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;
use url::Url;

use epsilon_ui_model::{ConnectionStatus as UiConnectionStatus, UiWireInput};

use crate::crypto::{SignApprovalResponse, sign_approval_with_key};
use crate::ffi_util::{
    FfiError, extract_url_host, is_strict_64_lower_hex, short_fingerprint, volatile_zeroize_bytes,
    volatile_zeroize_string,
};
use crate::ui_model_ffi::{EpsilonUiModel, EpsilonUiUpdateCallback, UiModelAttachment};

/// Current schema version for Keychain-backed owner mesh credentials.
pub const MESH_CREDENTIALS_V2_VERSION: u32 = 2;

/// Hard bound on paired peers per credentials bundle (`PR-08`).
pub const MAX_KNOWN_PEERS: usize = 64;

/// Bounded capacity of the non-blocking callback event channel.
const CALLBACK_CHANNEL_CAPACITY: usize = 256;

/// `epsilon-bus` QUIC application close code for unauthorized / revoked peer (`ERR_UNAUTHORIZED`).
const IROH_ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(1);

/// Default & max RPC call timeouts.
const DEFAULT_RPC_TIMEOUT_MS: u64 = 30_000;
const MAX_RPC_TIMEOUT_MS: u64 = 300_000;

impl From<MobilePeerError> for FfiError {
    fn from(err: MobilePeerError) -> Self {
        match err {
            MobilePeerError::InvalidInput(m) => Self::InvalidInput(m),
            MobilePeerError::InvalidHex(m) => Self::InvalidHex(m),
            MobilePeerError::CryptoError(m) => Self::CryptoError(m),
            MobilePeerError::VerificationFailed(m) => Self::VerificationFailed(m),
            MobilePeerError::InternalState(m) => Self::InternalState(m),
            MobilePeerError::NotConfigured(m) => Self::NotConfigured(m),
            MobilePeerError::NotConnected(m) => Self::NotConnected(m),
            MobilePeerError::Revoked(m) => Self::Revoked(m),
            MobilePeerError::Timeout(m) => Self::Timeout(m),
            MobilePeerError::TransportError(m) => Self::TransportError(m),
        }
    }
}

/// C-ABI event callback signature.
///
/// Invoked serially on a dedicated background thread with a temporary NUL-terminated UTF-8 JSON
/// string (`MeshCallbackEvent`) valid only for the duration of the callback invocation.
/// Guaranteed never to fire again after `epsilon_mobile_mesh_handle_free` returns.
pub type EpsilonMeshEventCallback = Option<unsafe extern "C" fn(*mut c_void, *const c_char)>;

/// Sendable wrapper around the caller's opaque C callback and context pointer.
struct RawCallback {
    func: EpsilonMeshEventCallback,
    ctx: usize,
}

// SAFETY: The C/Swift caller guarantees `callback_ctx` remains valid and thread-safe for serial
// background callback invocations until `epsilon_mobile_mesh_handle_free` returns.
unsafe impl Send for RawCallback {}

impl RawCallback {
    fn invoke(&self, json: &str) {
        let Some(func) = self.func else {
            return;
        };
        let Ok(cstr) = CString::new(json) else {
            warn!("dropping callback event containing interior NUL byte");
            return;
        };
        let ctx_ptr = self.ctx as *mut c_void;
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `func` and `ctx_ptr` are valid until handle free completes.
            unsafe { func(ctx_ptr, cstr.as_ptr()) };
        }));
    }
}

/// Tagged callback event JSON emitted serially over `EpsilonMeshEventCallback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MeshCallbackEvent {
    ConnectionState {
        peer_id: String,
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
        transport_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rtt_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_expires_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    DaemonEvent {
        peer_id: String,
        seq: u64,
        event_type: String,
        event_json: String,
    },
    PeerEndpointsUpdated {
        peer_id: String,
        direct_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_url: Option<String>,
        endpoint_epoch_ms: u64,
    },
    OfflineNotesDrained {
        notes_json: String,
        next_seq: u64,
    },
}

/// Public owner identity metadata returned by `epsilon_mobile_mesh_create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshOwnerIdentity {
    pub peer_id: String,
    pub public_key_hex: String,
    pub short_fingerprint: String,
}

/// Response returned by `epsilon_mobile_mesh_create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshCreateResponse {
    pub owner_identity: MeshOwnerIdentity,
}

/// JSON configuration passed to `epsilon_mobile_mesh_create`.
#[derive(Deserialize)]
pub struct MeshClientConfig {
    #[serde(default)]
    pub seed_hex: Option<String>,
    #[serde(default = "default_relay_mode")]
    pub relay_mode: String,
    #[serde(default)]
    pub stage1_timeout_ms: Option<u64>,
    #[serde(default)]
    pub stage2_timeout_ms: Option<u64>,
    #[serde(default)]
    pub stage3_timeout_ms: Option<u64>,
    #[serde(default)]
    pub handshake_timeout_ms: Option<u64>,
    #[serde(default)]
    pub suspend_drain_timeout_ms: Option<u64>,
}

impl Drop for MeshClientConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.seed_hex {
            volatile_zeroize_string(s);
        }
    }
}

fn default_relay_mode() -> String {
    "public".to_owned()
}

/// Paired mesh peer metadata stored inside Keychain [`MeshOwnerCredentialsV2`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedPeerEntry {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub cert: SignedNodeCert,
    #[serde(default)]
    pub endpoint_epoch_ms: u64,
}

/// Keychain-backed `owner_device` Personal Mesh credentials bundle (v2).
#[derive(Clone, Serialize, Deserialize)]
pub struct MeshOwnerCredentialsV2 {
    pub version: u32,
    pub mesh_ca_public_key_hex: String,
    pub owner_node_cert: SignedNodeCert,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_key_hex: Option<String>,
    #[serde(default)]
    pub known_peers: Vec<PairedPeerEntry>,
}

impl fmt::Debug for MeshOwnerCredentialsV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshOwnerCredentialsV2")
            .field("version", &self.version)
            .field("mesh_ca_public_key_hex", &self.mesh_ca_public_key_hex)
            .field("owner_node_cert", &self.owner_node_cert.claims.cert_id)
            .field("rendezvous_url", &self.rendezvous_url)
            .field(
                "rendezvous_key_hex",
                &self.rendezvous_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("known_peers_len", &self.known_peers.len())
            .finish()
    }
}

impl Drop for MeshOwnerCredentialsV2 {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.rendezvous_key_hex {
            volatile_zeroize_string(key);
        }
    }
}

/// Non-secret summary of a single paired mesh peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerSummary {
    pub peer_id: String,
    pub short_fingerprint: String,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub endpoint_epoch_ms: u64,
    pub cert_expires_at_ms: u64,
}

/// Non-secret summary returned by `apply_credentials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshIdentitySummary {
    pub owner_peer_id: String,
    pub owner_public_key_hex: String,
    pub short_fingerprint: String,
    pub cert_expires_at_ms: u64,
    pub peer_count: usize,
    pub rendezvous_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_host: Option<String>,
    pub known_peers: Vec<MeshPeerSummary>,
}

/// Safe preview returned by `parse_mesh_pairing_uri_v2` (NEVER echoes `rendezvous_key_hex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPairingV2Preview {
    pub version: u32,
    pub mesh_ca_public_key_hex: String,
    pub owner_peer_id: String,
    pub owner_label: String,
    pub cert_expires_at_ms: u64,
    pub rendezvous_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_host: Option<String>,
    pub peer_count: usize,
    pub known_peers: Vec<MeshPeerSummary>,
}

/// Connection info returned by `connect_peer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConnectionInfo {
    pub peer_id: String,
    pub transport_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
    pub protocol_version: u32,
    pub daemon_version: String,
    pub cert_expires_at_ms: u64,
}

/// Live peer status + telemetry returned by `peer_telemetry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTelemetrySnapshot {
    pub peer_id: String,
    pub state: String,
    pub transport_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scope_watermarks: BTreeMap<String, u64>,
    pub subscribed: bool,
    pub endpoint_epoch_ms: u64,
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub cert_expires_at_ms: u64,
}

/// Result returned by `refresh_contact_card`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshContactCardResponse {
    pub peer_id: String,
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub endpoint_epoch_ms: u64,
    pub expires_at_ms: u64,
}

/// Result returned by `send_offline_note`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendOfflineNoteResponse {
    pub seq: u64,
    pub note_id: String,
}

/// Single verified offline note with its server-assigned monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainedOfflineNote {
    pub seq: u64,
    pub note: OfflineNote,
}

/// Result returned by `drain_offline_notes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainOfflineNotesResponse {
    pub notes: Vec<DrainedOfflineNote>,
    pub next_seq: u64,
    pub rejected_count: usize,
}

/// Result returned by `resume` / `suspend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshLifecycleResponse {
    pub running: bool,
}

/// Result returned by `notify_network_change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkChangeResponse {
    pub notified: bool,
}

/// Result returned by `disconnect_peer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisconnectPeerResponse {
    pub peer_id: String,
    pub disconnected: bool,
}

/// Result returned by `unsubscribe_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsubscribeEventsResponse {
    pub peer_id: String,
    pub unsubscribed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_seq: Option<u64>,
}

struct RendezvousHandle {
    client: RendezvousClient,
    mesh_key: MeshRendezvousKey,
    url: String,
    host: String,
}

struct ActiveRendezvousCredentials {
    ca_pubkey_hex: String,
    rendezvous: Option<RendezvousHandle>,
}

fn event_scope_key(scope: &EventScope) -> String {
    match scope {
        EventScope::Global => "global".to_owned(),
        EventScope::Session(id) => format!("session:{id}"),
        EventScope::Swarm(id) => format!("swarm:{id}"),
        EventScope::Scope(id) => format!("scope:{id}"),
    }
}

fn transport_path_to_route_kind(path: TransportPath) -> Option<RouteKind> {
    match path {
        TransportPath::Local => Some(RouteKind::LocalLoopback),
        TransportPath::DirectQuic => Some(RouteKind::DirectQuic),
        TransportPath::Relay => Some(RouteKind::RelayWss { coord_index: 0 }),
        TransportPath::Unknown | TransportPath::Unreachable => None,
    }
}

struct PeerEventCursor {
    route_mux: NoiseRouteMux,
    legacy_last_seen_seq: Option<u64>,
    subscribed: bool,
}

impl PeerEventCursor {
    fn new(legacy_last_seen_seq: Option<u64>, subscribed: bool) -> Self {
        Self {
            route_mux: NoiseRouteMux::new(),
            legacy_last_seen_seq,
            subscribed,
        }
    }

    fn effective_last_seen_seq(&self) -> Option<u64> {
        self.route_mux
            .max_scope_watermark()
            .or(self.legacy_last_seen_seq)
    }

    fn after_seq_for_scope(&self, scope: &EventScope) -> Option<u64> {
        let key = event_scope_key(scope);
        self.route_mux
            .scope_watermark(&key)
            .or(self.legacy_last_seen_seq)
    }
}

struct MeshSharedState {
    credentials: Option<ActiveRendezvousCredentials>,
    peers: BTreeMap<PeerId, PeerEventCursor>,
}

struct MeshInner {
    peer: MobileIrohPeer<ProjectSlug>,
    state: StdMutex<MeshSharedState>,
    cb_tx: StdMutex<Option<std_mpsc::SyncSender<MeshCallbackEvent>>>,
    ui_attachment: StdMutex<Option<Arc<UiModelAttachment>>>,
}

fn map_mesh_state_to_connection_status(state: &str, error: Option<&str>) -> UiConnectionStatus {
    match state {
        "connected" => UiConnectionStatus::Connected,
        "connecting" => UiConnectionStatus::Connecting,
        "reconnecting" => UiConnectionStatus::Reconnecting { attempt: 1 },
        "revoked" => UiConnectionStatus::Disconnected {
            reason: error.unwrap_or("peer revoked").to_owned(),
        },
        _ => UiConnectionStatus::Disconnected {
            reason: error.unwrap_or(state).to_owned(),
        },
    }
}

impl MeshInner {
    fn current_ui_attachment(&self) -> Option<Arc<UiModelAttachment>> {
        self.ui_attachment
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone))
    }

    /// Enqueue a callback event onto the bounded non-blocking callback channel.
    ///
    /// Strictly acquires ONLY `self.cb_tx` (never `self.state` or `self.ui_attachment`) and
    /// performs only a non-blocking `try_send`, enforcing the acyclic lock order `state -> cb_tx`
    /// when called from [`Self::handle_incoming_event`].
    ///
    /// Returns `false` if the bounded callback channel was `Full` and dropped the event (so
    /// callers must NOT advance `last_seen_seq` past a dropped terminal event).
    fn try_send_callback_event(&self, event: MeshCallbackEvent) -> bool {
        let guard = match self.cb_tx.lock() {
            Ok(g) => g,
            Err(_) => return true,
        };
        if let Some(ref tx) = *guard
            && let Err(err) = tx.try_send(event)
        {
            let dropped_full = matches!(err, std::sync::mpsc::TrySendError::Full(_));
            warn!("dropping mesh callback event (channel full or closed): {err}");
            return !dropped_full;
        }
        true
    }

    /// Forward `ConnectionState` updates to any attached `UiModel` and enqueue `event` onto the
    /// bounded non-blocking callback channel.
    ///
    /// Must NOT be called while holding `self.state` (acquires `self.ui_attachment` for
    /// `ConnectionState` events). Callers holding `self.state` must call
    /// [`Self::try_send_callback_event`] directly.
    fn emit_event(&self, event: MeshCallbackEvent) -> bool {
        if let MeshCallbackEvent::ConnectionState {
            peer_id,
            state,
            error,
            ..
        } = &event
            && let Some(att) = self.current_ui_attachment()
        {
            let status = map_mesh_state_to_connection_status(state, error.as_deref());
            att.apply_wire(UiWireInput::ConnectionChanged {
                peer_id: Some(PeerId::from(peer_id.as_str())),
                status,
                transport_path: None,
            });
        }
        self.try_send_callback_event(event)
    }

    /// Process an incoming [`ServerFrame::Event`] envelope from `peer_id`, forwarding to callback
    /// subscribers + any attached `UiModel` and updating `peer.last_seen_seq`.
    ///
    /// On `SnapshotCatchUp`, unconditionally resets `peer.last_seen_seq = Some(latest_seq)` so
    /// daemon restarts that lower sequence numbers never stall replay cursors.
    /// If the bounded callback channel is full and drops the event, `last_seen_seq` is NOT
    /// advanced past the dropped event.
    ///
    /// Callback enqueue (`try_send_callback_event`) and `peer.last_seen_seq` advancement run
    /// atomically under a single `self.state` lock acquisition (strict lock order `state -> cb_tx`)
    /// so any consumer woken by `DaemonEvent { seq }` immediately observes the updated cursor when
    /// calling `unsubscribe_events`, `peer_telemetry`, or `suspend`.
    fn handle_incoming_event(&self, peer_id: &PeerId, env: Box<epsilon_proto::EventEnvelope>) {
        let catch_up_latest_seq = match &env.event {
            epsilon_proto::DaemonEvent::SnapshotCatchUp { latest_seq, .. } => Some(*latest_seq),
            _ => None,
        };
        let event_type = serde_json::to_value(&env.event)
            .ok()
            .and_then(|v| v.get("type").and_then(Value::as_str).map(ToOwned::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());
        let event_json = serde_json::to_string(&*env).ok();

        let should_forward = {
            if let Ok(mut state) = self.state.lock()
                && let Some(peer) = state.peers.get_mut(peer_id)
            {
                let subscribed = peer.subscribed;
                let delivered = if subscribed {
                    if let Some(event_json) = event_json {
                        // Lock order: `state -> cb_tx` (`try_send_callback_event` never acquires
                        // `state` or `ui_attachment` and performs only a non-blocking `try_send`).
                        self.try_send_callback_event(MeshCallbackEvent::DaemonEvent {
                            peer_id: peer_id.as_str().to_owned(),
                            seq: env.seq,
                            event_type,
                            event_json,
                        })
                    } else {
                        true
                    }
                } else {
                    true
                };
                if delivered {
                    let scope_key = event_scope_key(&env.scope);
                    if let Some(latest_seq) = catch_up_latest_seq {
                        // Unconditionally reset per-scope watermark on SnapshotCatchUp (supports
                        // daemon restarts where sequence numbers reset below the previous cursor).
                        let _ = peer.route_mux.reset_scope_watermark(scope_key, latest_seq);
                        peer.legacy_last_seen_seq = Some(latest_seq);
                    } else {
                        let _ = peer.route_mux.record_scope_watermark(scope_key, env.seq);
                        peer.legacy_last_seen_seq = Some(
                            peer.legacy_last_seen_seq
                                .map_or(env.seq, |prev| prev.max(env.seq)),
                        );
                    }
                }
                subscribed
            } else {
                false
            }
        };

        if should_forward && let Some(att) = self.current_ui_attachment() {
            att.apply_wire(UiWireInput::ServerFrame {
                peer_id: Some(peer_id.clone()),
                frame: ServerFrame::Event(env),
            });
        }
    }

    /// Translate pure-Rust [`MobilePeerEvent`]s emitted by [`MobileIrohPeer`] into FFI
    /// [`MeshCallbackEvent`]s, `UiModelAttachment` updates, and `ServerFrame` event dispatch.
    fn handle_peer_event(&self, event: MobilePeerEvent) {
        match event {
            MobilePeerEvent::ConnectionState {
                peer_id,
                state,
                phase,
                transport_path,
                rtt_ms,
                active_addr,
                cert_expires_at_ms,
                error,
            } => {
                if let Ok(mut guard) = self.state.lock()
                    && let Some(cursor) = guard.peers.get_mut(&peer_id)
                {
                    let now_ms = current_unix_ms();
                    match state {
                        MobilePeerConnectionStatus::Revoked => {
                            cursor.subscribed = false;
                            if let Some(active) = cursor.route_mux.active_route {
                                cursor.route_mux.on_route_lost(active, now_ms);
                            }
                        }
                        MobilePeerConnectionStatus::Connected => {
                            if let Some(rk) = transport_path_to_route_kind(transport_path) {
                                cursor.route_mux.activate_route(rk, now_ms);
                            }
                        }
                        MobilePeerConnectionStatus::Disconnected
                        | MobilePeerConnectionStatus::OfflineNote => {
                            if let Some(active) = cursor.route_mux.active_route {
                                cursor.route_mux.on_route_lost(active, now_ms);
                            }
                        }
                        MobilePeerConnectionStatus::Connecting => {
                            if let Some(rk) = transport_path_to_route_kind(transport_path) {
                                cursor.route_mux.begin_candidate(rk, now_ms);
                            }
                        }
                    }
                }
                self.emit_event(MeshCallbackEvent::ConnectionState {
                    peer_id: peer_id.as_str().to_owned(),
                    state: state.as_str().to_owned(),
                    phase,
                    transport_path: transport_path_str(transport_path).to_owned(),
                    rtt_ms,
                    active_addr,
                    cert_expires_at_ms,
                    error,
                });
            }
            MobilePeerEvent::PeerEndpointsUpdated {
                peer_id,
                direct_addrs,
                relay_url,
                endpoint_epoch_ms,
            } => {
                self.emit_event(MeshCallbackEvent::PeerEndpointsUpdated {
                    peer_id: peer_id.as_str().to_owned(),
                    direct_addrs,
                    relay_url,
                    endpoint_epoch_ms,
                });
            }
            MobilePeerEvent::InboundFrame { peer_id, raw_json } => {
                match serde_json::from_slice::<ServerFrame>(&raw_json) {
                    Ok(ServerFrame::Event(env)) => {
                        self.handle_incoming_event(&peer_id, env);
                    }
                    Ok(ServerFrame::Response(_)) => {}
                    Err(err) => {
                        warn!("malformed ServerFrame from peer '{peer_id}': {err}");
                        let _ = self.peer.disconnect_peer(&peer_id);
                    }
                }
            }
        }
    }
}

/// First-class `owner_device` Personal Mesh client with embedded client-only `iroh 1.7` QUIC
/// endpoint, full-duplex `/epsilon/rpc/1` multiplexing, thin `/v2` Rendezvous, and panic-safe
/// non-blocking callback delivery.
pub struct MobileMeshClient {
    inner: Arc<MeshInner>,
    runtime: Option<tokio::runtime::Runtime>,
    tearing_down: Arc<AtomicBool>,
    cb_thread: Option<StdJoinHandle<()>>,
}

impl MobileMeshClient {
    /// Construct a new [`MobileMeshClient`] with its own bounded 2-worker Tokio runtime and
    /// dedicated callback dispatcher OS thread.
    pub fn create(
        config_json: &str,
        callback: EpsilonMeshEventCallback,
        callback_ctx: *mut c_void,
    ) -> Result<(Self, MeshCreateResponse), FfiError> {
        let mut config: MeshClientConfig = if config_json.trim().is_empty() {
            serde_json::from_str("{}").map_err(|err| {
                FfiError::InvalidJson(format!("failed to build default config: {err}"))
            })?
        } else {
            serde_json::from_str(config_json).map_err(|err| {
                FfiError::InvalidJson(format!("invalid mesh client config JSON: {err}"))
            })?
        };

        let relay_config = RelayConfig::from_cli_str(&config.relay_mode)
            .map_err(|err| FfiError::InvalidInput(format!("invalid relay_mode: {err}")))?;

        let timeouts = MobilePeerTimeouts {
            stage1: Duration::from_millis(clamp_timeout(
                config
                    .stage1_timeout_ms
                    .unwrap_or(DEFAULT_STAGE1_TIMEOUT_MS),
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            )),
            stage2: Duration::from_millis(clamp_timeout(
                config
                    .stage2_timeout_ms
                    .unwrap_or(DEFAULT_STAGE2_TIMEOUT_MS),
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            )),
            stage3: Duration::from_millis(clamp_timeout(
                config
                    .stage3_timeout_ms
                    .unwrap_or(DEFAULT_STAGE3_TIMEOUT_MS),
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            )),
            handshake: Duration::from_millis(clamp_timeout(
                config
                    .handshake_timeout_ms
                    .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT_MS),
                MIN_DIAL_TIMEOUT_MS,
                MAX_DIAL_TIMEOUT_MS,
            )),
            suspend_drain: Duration::from_millis(clamp_timeout(
                config
                    .suspend_drain_timeout_ms
                    .unwrap_or(DEFAULT_SUSPEND_DRAIN_TIMEOUT_MS),
                MIN_DRAIN_TIMEOUT_MS,
                MAX_DRAIN_TIMEOUT_MS,
            )),
        };

        let peer_config = MobilePeerConfig {
            seed_hex: config.seed_hex.take(),
            relay_config,
            timeouts,
            rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
            request_id_prefix: "ios".to_owned(),
        };
        let peer = MobileIrohPeer::<ProjectSlug>::new(peer_config, None)?.with_scope_validator(
            |slug: &ProjectSlug| ProjectSlug::parse(slug.as_str()).map(|_| ()),
        );

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("epsilon-ios-iroh")
            .build()
            .map_err(|err| {
                FfiError::InternalState(format!("failed to build Tokio runtime: {err}"))
            })?;

        let (cb_tx, cb_rx) = std_mpsc::sync_channel::<MeshCallbackEvent>(CALLBACK_CHANNEL_CAPACITY);
        let tearing_down = Arc::new(AtomicBool::new(false));
        let tearing_down_cb = Arc::clone(&tearing_down);
        let raw_cb = RawCallback {
            func: callback,
            ctx: callback_ctx as usize,
        };

        let cb_thread = std::thread::Builder::new()
            .name("epsilon-ios-cb".to_owned())
            .spawn(move || {
                while let Ok(event) = cb_rx.recv() {
                    if tearing_down_cb.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Ok(json) = serde_json::to_string(&event) {
                        raw_cb.invoke(&json);
                    }
                }
            })
            .map_err(|err| {
                FfiError::InternalState(format!("failed to spawn callback thread: {err}"))
            })?;

        let owner_pubkey_hex = peer.owner_public_key_hex();
        let owner_identity = MeshOwnerIdentity {
            peer_id: peer.owner_peer_id().as_str().to_owned(),
            public_key_hex: owner_pubkey_hex.clone(),
            short_fingerprint: short_fingerprint(&owner_pubkey_hex),
        };

        let inner = Arc::new(MeshInner {
            peer,
            state: StdMutex::new(MeshSharedState {
                credentials: None,
                peers: BTreeMap::new(),
            }),
            cb_tx: StdMutex::new(Some(cb_tx)),
            ui_attachment: StdMutex::new(None),
        });

        let weak_inner = Arc::downgrade(&inner);
        inner.peer.set_event_callback(Some(Arc::new(move |ev| {
            if let Some(strong) = weak_inner.upgrade() {
                strong.handle_peer_event(ev);
            }
        })));

        let client = Self {
            inner,
            runtime: Some(runtime),
            tearing_down,
            cb_thread: Some(cb_thread),
        };

        Ok((client, MeshCreateResponse { owner_identity }))
    }

    /// Return this client's Ed25519 owner peer ID.
    pub fn owner_peer_id(&self) -> &PeerId {
        self.inner.peer.owner_peer_id()
    }

    /// Return this client's public owner identity.
    pub fn owner_identity(&self) -> MeshOwnerIdentity {
        let pk = self.inner.peer.owner_public_key_hex();
        MeshOwnerIdentity {
            peer_id: self.inner.peer.owner_peer_id().as_str().to_owned(),
            public_key_hex: pk.clone(),
            short_fingerprint: short_fingerprint(&pk),
        }
    }

    /// Strictly validate and activate Keychain-backed [`MeshOwnerCredentialsV2`] JSON.
    pub fn apply_credentials(&self, creds_json: &str) -> Result<MeshIdentitySummary, FfiError> {
        let creds: MeshOwnerCredentialsV2 = serde_json::from_str(creds_json).map_err(|err| {
            FfiError::InvalidJson(format!("invalid MeshOwnerCredentialsV2 JSON: {err}"))
        })?;
        let now_ms = current_unix_ms();
        let validated =
            validate_credentials_v2(&creds, Some(self.inner.peer.owner_peer_id()), now_ms)?;

        let rendezvous_configured = validated.rendezvous.is_some();
        let rendezvous_host = validated.rendezvous.as_ref().map(|r| r.host.clone());
        let owner_cert_expires_at_ms = validated.owner_cert_expires_at_ms;
        let peer_summaries = validated.peer_summaries.clone();

        let contact_card_resolver: Option<ContactCardResolver> =
            validated.rendezvous.as_ref().map(|rv| {
                let rv_client = rv.client.clone();
                let mesh_key = Arc::new(MeshRendezvousKey::from_bytes(*rv.mesh_key.as_bytes()));
                let ca_pubkey_hex = validated.ca_pubkey_hex.clone();
                let hook: ContactCardResolver = Arc::new(move |peer_id, cached_epoch| {
                    let rv_client = rv_client.clone();
                    let mesh_key = Arc::clone(&mesh_key);
                    let ca_pubkey_hex = ca_pubkey_hex.clone();
                    Box::pin(async move {
                        let card = fetch_verified_contact_card(
                            &rv_client,
                            &mesh_key,
                            &ca_pubkey_hex,
                            &peer_id,
                            cached_epoch,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        Ok(ResolvedContactCard {
                            direct_addrs: card.direct_addrs,
                            relay_url: card.relay_url,
                            endpoint_epoch_ms: card.ts_ms,
                        })
                    })
                });
                hook
            });

        let mut mobile_peers = Vec::with_capacity(validated.peers.len());
        let mut peer_ids = Vec::with_capacity(validated.peers.len());
        for (entry, expires_at_ms) in validated.peers {
            peer_ids.push(entry.peer_id.clone());
            mobile_peers.push(MobilePeerEntry {
                peer_id: entry.peer_id,
                direct_addrs: entry.direct_addrs,
                relay_url: entry.relay_url,
                endpoint_epoch_ms: entry.endpoint_epoch_ms,
                cert_expires_at_ms: expires_at_ms,
            });
        }

        let active_rv_creds = ActiveRendezvousCredentials {
            ca_pubkey_hex: validated.ca_pubkey_hex,
            rendezvous: validated.rendezvous,
        };

        self.inner.peer.set_credentials(MobilePeerCredentials {
            local_cert: creds.owner_node_cert.clone(),
            local_cert_expires_at_ms: owner_cert_expires_at_ms,
            authorizer: validated.authorizer.as_inner().clone(),
            peers: mobile_peers,
            contact_card_resolver,
            has_offline_fallback: rendezvous_configured,
        })?;

        {
            let mut state = self.inner.state.lock().map_err(|_| {
                FfiError::InternalState("mesh client state lock poisoned".to_owned())
            })?;

            // Preserve per-scope watermarks and legacy cursor for peers across credential rotation.
            let mut prev_cursors: BTreeMap<PeerId, (BTreeMap<String, u64>, Option<u64>)> =
                BTreeMap::new();
            for (pid, ps) in std::mem::take(&mut state.peers) {
                prev_cursors.insert(
                    pid,
                    (ps.route_mux.scope_watermarks, ps.legacy_last_seen_seq),
                );
            }

            let mut new_peers = BTreeMap::new();
            for pid in peer_ids {
                let (watermarks, legacy_seq) = prev_cursors.remove(&pid).unwrap_or_default();
                let mut cursor = PeerEventCursor::new(legacy_seq, false);
                cursor.route_mux.scope_watermarks = watermarks;
                new_peers.insert(pid, cursor);
            }

            state.credentials = Some(active_rv_creds);
            state.peers = new_peers;
        }

        let pk = self.inner.peer.owner_public_key_hex();
        Ok(MeshIdentitySummary {
            owner_peer_id: self.inner.peer.owner_peer_id().as_str().to_owned(),
            owner_public_key_hex: pk.clone(),
            short_fingerprint: short_fingerprint(&pk),
            cert_expires_at_ms: owner_cert_expires_at_ms,
            peer_count: peer_summaries.len(),
            rendezvous_configured,
            rendezvous_host,
            known_peers: peer_summaries,
        })
    }

    /// Idempotently bind a fresh client-only `iroh::Endpoint` (`PortmapperConfig::Disabled`) and
    /// mark the mesh client running.
    pub fn resume(&self) -> Result<MeshLifecycleResponse, FfiError> {
        let rt = self.runtime_ref()?;
        let running = rt.block_on(self.inner.peer.resume())?;
        Ok(MeshLifecycleResponse { running })
    }

    /// Gracefully suspend the client for iOS background transition:
    /// 1. Drain in-flight RPCs up to bounded timeout (`suspend_drain_timeout`, default 1.5s).
    /// 2. Close all QUIC connections & cancel reader/writer tasks while preserving `last_seen_seq`.
    /// 3. Cleanly close and drop the `iroh::Endpoint` (bounded 1.5s) so zero UDP FDs leak.
    pub fn suspend(&self) -> Result<MeshLifecycleResponse, FfiError> {
        let rt = self.runtime_ref()?;
        let running = rt.block_on(self.inner.peer.suspend())?;
        Ok(MeshLifecycleResponse { running })
    }

    /// Inform the active `iroh::Endpoint` of a network interface change (e.g. Wi-Fi <-> Cellular).
    pub fn notify_network_change(&self) -> Result<NetworkChangeResponse, FfiError> {
        let rt = self.runtime_ref()?;
        let notified = rt.block_on(self.inner.peer.notify_network_change())?;
        Ok(NetworkChangeResponse { notified })
    }

    /// Execute the 4-stage dial cascade for `peer_id` (warm reuse -> direct+cached relay ->
    /// Rendezvous `/v2` `ContactCard` -> pure relay fallback) and negotiate `/epsilon/rpc/1`.
    pub fn connect_peer(&self, peer_id_raw: &str) -> Result<PeerConnectionInfo, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        let rt = self.runtime_ref()?;
        let info = rt.block_on(self.inner.peer.connect_peer(&peer_id))?;
        Ok(PeerConnectionInfo {
            peer_id: info.peer_id.as_str().to_owned(),
            transport_path: transport_path_str(info.transport_path).to_owned(),
            rtt_ms: info.rtt_ms,
            active_addr: info.active_addr,
            protocol_version: info.protocol_version,
            daemon_version: info.daemon_version,
            cert_expires_at_ms: info.cert_expires_at_ms,
        })
    }

    /// Cleanly disconnect an active `/epsilon/rpc/1` stream to `peer_id` (preserving `last_seen_seq`).
    pub fn disconnect_peer(&self, peer_id_raw: &str) -> Result<DisconnectPeerResponse, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        let disconnected = self.inner.peer.disconnect_peer(&peer_id)?;
        Ok(DisconnectPeerResponse {
            peer_id: peer_id.as_str().to_owned(),
            disconnected,
        })
    }

    /// Execute a correlated JSON-RPC call over the peer's active `/epsilon/rpc/1` QUIC stream.
    ///
    /// Preserves daemon [`epsilon_proto::RpcError`] faithfully (`FfiError::RpcError`).
    pub fn rpc_call(
        &self,
        peer_id_raw: &str,
        method: &str,
        params_json: &str,
        timeout_ms: u64,
    ) -> Result<Value, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        if method.trim().is_empty() || method.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(FfiError::InvalidInput(
                "RPC method must be non-empty without whitespace or control characters".to_owned(),
            ));
        }
        let params: Value = if params_json.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(params_json)
                .map_err(|err| FfiError::InvalidJson(format!("invalid RPC params JSON: {err}")))?
        };
        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_RPC_TIMEOUT_MS
        } else {
            timeout_ms.min(MAX_RPC_TIMEOUT_MS)
        };
        let rt = self.runtime_ref()?;
        let response = rt.block_on(self.inner.peer.rpc_call(
            &peer_id,
            method.to_owned(),
            params,
            Duration::from_millis(effective_timeout_ms),
        ))?;
        match response.outcome {
            RpcOutcome::Ok(val) => Ok(val),
            RpcOutcome::Err(rpc_err) => Err(FfiError::RpcError {
                rpc_code: rpc_err.code,
                message: rpc_err.message,
                data: rpc_err.data,
            }),
        }
    }

    /// Subscribe to sequenced daemon events on `peer_id` via `events.subscribe` over `/epsilon/rpc/1`.
    ///
    /// When `after_seq` is `None` (passed as `< 0` over C-ABI), automatically reuses the peer's
    /// preserved `last_seen_seq` cursor if present for lossless reconnect replay.
    pub fn subscribe_events(
        &self,
        peer_id_raw: &str,
        scope_json: &str,
        after_seq: Option<u64>,
    ) -> Result<Value, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        let scope: EventScope = serde_json::from_str(scope_json)
            .map_err(|err| FfiError::InvalidJson(format!("invalid EventScope JSON: {err}")))?;

        let status = self.inner.peer.peer_status(&peer_id)?;
        if status == MobilePeerConnectionStatus::Revoked {
            return Err(FfiError::Revoked(format!(
                "peer '{peer_id}' revoked this device"
            )));
        }

        let effective_after_seq = {
            let mut state = self.inner.state.lock().map_err(|_| {
                FfiError::InternalState("mesh client state lock poisoned".to_owned())
            })?;
            let Some(peer) = state.peers.get_mut(&peer_id) else {
                return Err(FfiError::InvalidInput(format!(
                    "unknown peer_id '{peer_id}'"
                )));
            };
            peer.subscribed = true;
            after_seq.or_else(|| peer.after_seq_for_scope(&scope))
        };

        let mut params = json!({ "scope": scope });
        if let Some(seq) = effective_after_seq {
            params["after_seq"] = json!(seq);
        }

        let rt = self.runtime_ref()?;
        let response = rt.block_on(self.inner.peer.rpc_call(
            &peer_id,
            "events.subscribe".to_owned(),
            params,
            Duration::from_millis(DEFAULT_RPC_TIMEOUT_MS),
        ))?;
        match response.outcome {
            RpcOutcome::Ok(val) => Ok(val),
            RpcOutcome::Err(rpc_err) => Err(FfiError::RpcError {
                rpc_code: rpc_err.code,
                message: rpc_err.message,
                data: rpc_err.data,
            }),
        }
    }

    /// Stop forwarding live `daemon_event` callbacks for `peer_id` while preserving `last_seen_seq`.
    pub fn unsubscribe_events(
        &self,
        peer_id_raw: &str,
    ) -> Result<UnsubscribeEventsResponse, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        let mut state =
            self.inner.state.lock().map_err(|_| {
                FfiError::InternalState("mesh client state lock poisoned".to_owned())
            })?;
        let Some(peer) = state.peers.get_mut(&peer_id) else {
            return Err(FfiError::InvalidInput(format!(
                "unknown peer_id '{peer_id}'"
            )));
        };
        peer.subscribed = false;
        Ok(UnsubscribeEventsResponse {
            peer_id: peer_id.as_str().to_owned(),
            unsubscribed: true,
            last_seen_seq: peer.effective_last_seen_seq(),
        })
    }

    /// Inspect live connection state, path telemetry (`direct_quic` / `relay`), RTT, and cursor
    /// metadata for `peer_id`.
    pub fn peer_telemetry(&self, peer_id_raw: &str) -> Result<PeerTelemetrySnapshot, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        let telemetry = self.inner.peer.peer_telemetry(&peer_id)?;
        let (last_seen_seq, scope_watermarks, subscribed) = {
            let state = self.inner.state.lock().map_err(|_| {
                FfiError::InternalState("mesh client state lock poisoned".to_owned())
            })?;
            state
                .peers
                .get(&peer_id)
                .map(|p| {
                    (
                        p.effective_last_seen_seq(),
                        p.route_mux.scope_watermarks.clone(),
                        p.subscribed,
                    )
                })
                .unwrap_or((None, BTreeMap::new(), false))
        };
        Ok(PeerTelemetrySnapshot {
            peer_id: telemetry.peer_id.as_str().to_owned(),
            state: telemetry.status.as_str().to_owned(),
            transport_path: transport_path_str(telemetry.transport_path).to_owned(),
            rtt_ms: telemetry.rtt_ms,
            active_addr: telemetry.active_addr,
            last_seen_seq,
            scope_watermarks,
            subscribed,
            endpoint_epoch_ms: telemetry.endpoint_epoch_ms,
            direct_addrs: telemetry.direct_addrs,
            relay_url: telemetry.relay_url,
            cert_expires_at_ms: telemetry.cert_expires_at_ms,
        })
    }

    /// Fetch, decrypt, verify (Ed25519 + expiry + monotonic epoch), and apply a peer's `/v2`
    /// `ContactCard` from Rendezvous.
    pub fn refresh_contact_card(
        &self,
        peer_id_raw: &str,
    ) -> Result<RefreshContactCardResponse, FfiError> {
        let peer_id = PeerId::parse(peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid peer_id: {err}")))?;
        let rt = self.runtime_ref()?;
        rt.block_on(refresh_contact_card_inner(Arc::clone(&self.inner), peer_id))
    }

    /// Sign an [`OfflineNote`] with this device's Ed25519 key, AEAD-seal it for `target_peer_id`'s
    /// opaque `/v2` mailbox, and post it to Rendezvous.
    pub fn send_offline_note(
        &self,
        target_peer_id_raw: &str,
        payload_json: &str,
        ttl_ms: u64,
    ) -> Result<SendOfflineNoteResponse, FfiError> {
        let target_peer = PeerId::parse(target_peer_id_raw)
            .map_err(|err| FfiError::InvalidInput(format!("invalid target_peer_id: {err}")))?;
        if ttl_ms == 0 || ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
            return Err(FfiError::InvalidInput(format!(
                "invalid offline note ttl_ms {ttl_ms}: must be 1..={MAX_OFFLINE_NOTE_TTL_MS}"
            )));
        }
        let payload: OfflineNotePayload = serde_json::from_str(payload_json).map_err(|err| {
            FfiError::InvalidJson(format!("invalid OfflineNotePayload JSON: {err}"))
        })?;
        payload
            .validate_structure()
            .map_err(|err| FfiError::InvalidInput(format!("invalid OfflineNotePayload: {err}")))?;

        let rt = self.runtime_ref()?;
        rt.block_on(send_offline_note_inner(
            Arc::clone(&self.inner),
            target_peer,
            payload,
            ttl_ms,
        ))
    }

    /// Drain and individually verify `/v2` [`OfflineNote`]s addressed to this device's opaque
    /// mailbox (`after_seq`), isolating malformed/forged/expired notes per note.
    pub fn drain_offline_notes(
        &self,
        after_seq: u64,
    ) -> Result<DrainOfflineNotesResponse, FfiError> {
        let rt = self.runtime_ref()?;
        rt.block_on(drain_offline_notes_inner(
            Arc::clone(&self.inner),
            after_seq,
        ))
    }

    /// Sign and self-verify an owner Attention Inbox approval decision (`[D70]`) using this
    /// client's Ed25519 owner key.
    pub fn sign_approval(&self, request_json: &str) -> Result<SignApprovalResponse, FfiError> {
        sign_approval_with_key(self.inner.peer.owner_key(), request_json)
    }

    /// Attach (or detach when `ui_model` is `None`) an [`EpsilonUiModel`] so inbound mesh
    /// `EventEnvelope`s and peer `ConnectionChanged` transitions feed directly into the shared
    /// `UiModel` using the exact same [`EpsilonUiUpdateCallback`] contract as
    /// `EpsilonLocalDaemonClient`.
    pub fn attach_ui_model(
        &self,
        ui_model: Option<&EpsilonUiModel>,
        callback: EpsilonUiUpdateCallback,
        user_ctx: *mut c_void,
    ) -> Result<(), FfiError> {
        let new_att = match ui_model {
            Some(model) => Some(Arc::new(UiModelAttachment::new(
                model,
                "epsilon-mesh-ui-cb",
                callback,
                user_ctx,
            )?)),
            None => None,
        };

        let old_att = {
            let mut guard = self.inner.ui_attachment.lock().map_err(|_| {
                FfiError::InternalState("mesh ui_attachment lock poisoned".to_owned())
            })?;
            std::mem::replace(&mut *guard, new_att.clone())
        };

        if let Some(old) = old_att {
            old.shutdown();
        }

        if let Some(att) = new_att {
            let peer_statuses: Vec<(PeerId, UiConnectionStatus)> = self
                .inner
                .peer
                .all_peer_statuses()
                .into_iter()
                .map(|(pid, st)| {
                    let status = map_mesh_state_to_connection_status(st.as_str(), None);
                    (pid, status)
                })
                .collect();
            for (pid, status) in peer_statuses {
                att.apply_wire(UiWireInput::ConnectionChanged {
                    peer_id: Some(pid),
                    status,
                    transport_path: None,
                });
            }
        }

        Ok(())
    }

    /// Execute a real 1-way ephemeral v3 pairing handshake over `/epsilon/pair/1` (`ALPN_PAIR_V1`),
    /// verifying host QUIC Ed25519 identity, mutual HMAC-SHA256 proof MACs, 6-digit SAS, and
    /// `SignedNodeCert` chain against the bundle's Root CA.
    pub fn pair_v3_join(
        &self,
        uri: &str,
        device_label: Option<String>,
        timeout_ms: u64,
    ) -> Result<MeshPairingV3JoinResult, FfiError> {
        let rt = self.runtime_ref()?;
        let bounded_timeout_ms = if timeout_ms == 0 {
            DEFAULT_PAIR_V3_TTL_MS
        } else {
            timeout_ms.clamp(1_000, MAX_PAIR_V3_TTL_MS)
        };
        let uri_owned = uri.to_owned();
        rt.block_on(pair_v3_join_inner(
            Arc::clone(&self.inner),
            uri_owned,
            device_label,
            Duration::from_millis(bounded_timeout_ms),
        ))
    }

    fn runtime_ref(&self) -> Result<&tokio::runtime::Runtime, FfiError> {
        self.runtime
            .as_ref()
            .ok_or_else(|| FfiError::InternalState("mesh client runtime shut down".to_owned()))
    }
}

impl Drop for MobileMeshClient {
    fn drop(&mut self) {
        // 1. Prevent any further C callback invocations immediately.
        self.tearing_down.store(true, Ordering::SeqCst);

        // 2. Suspend active connections & endpoint and shut down Tokio runtime so zero tasks
        //    can produce events or touch callback channels or UI attachments.
        if let Some(rt) = self.runtime.take() {
            let _ = rt.block_on(self.inner.peer.suspend());
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        self.inner.peer.set_event_callback(None);

        // 3. Close the legacy mesh callback channel and join its dispatcher thread.
        if let Ok(mut tx_slot) = self.inner.cb_tx.lock() {
            tx_slot.take();
        }
        if let Some(handle) = self.cb_thread.take() {
            let _ = handle.join();
        }

        // 4. Detach and join the attached UI model callback thread BEFORE returning so zero
        //    callbacks can ever fire on `user_ctx` after `epsilon_mobile_mesh_handle_free`.
        let old_att = self
            .inner
            .ui_attachment
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(att) = old_att {
            att.shutdown();
        }
    }
}

/// Safe non-secret preview returned by [`parse_mesh_pairing_uri_v3`] (NEVER echoes `ephemeral_secret`
/// or the raw URI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPairingV3Preview {
    pub host_peer_id: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
    pub session_id: String,
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub expires_at_ms: u64,
}

/// Verified credential bundle returned by [`MobileMeshClient::pair_v3_join`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPairingV3JoinResult {
    pub host_peer_id: PeerId,
    pub sas_code: String,
    pub mesh_ca_public_key_hex: String,
    pub issued_cert: SignedNodeCert,
    pub host_peer: PeerRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_key_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
enum PairV3HostStep2Frame {
    ChallengeAck(PairV3HostChallengeAck),
    Rejected { reason: String },
}

/// Strictly parse and validate a `#fragment`-only `epsilon-pair://v3#<base64url>` pairing URI
/// fail-closed via `epsilon_crypto::parse_pairing_uri_v3`, returning safe preview metadata
/// WITHOUT echoing `ephemeral_secret` or the raw URI.
pub fn parse_mesh_pairing_uri_v3(uri: &str) -> Result<MeshPairingV3Preview, FfiError> {
    let payload =
        parse_pairing_uri_v3(uri).map_err(|err| FfiError::InvalidPairingUri(err.to_string()))?;
    Ok(MeshPairingV3Preview {
        host_peer_id: payload.host_peer_id.clone(),
        node_label: payload.node_label.clone(),
        session_id: payload.session_id.clone(),
        direct_addrs: payload.direct_addrs.clone(),
        relay_url: payload.relay_url.clone(),
        expires_at_ms: payload.expires_at_ms,
    })
}

async fn write_pair_v3_frame<T: Serialize>(
    send: &mut SendStream,
    msg: &T,
    timeout: Duration,
) -> Result<(), FfiError> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| FfiError::InvalidJson(format!("serialize pair frame: {e}")))?;
    if payload.is_empty() || payload.len() > MAX_PAIR_V3_FRAME_BYTES {
        return Err(FfiError::InvalidInput(format!(
            "pair frame size {} exceeds allowed 1..={MAX_PAIR_V3_FRAME_BYTES} bytes",
            payload.len()
        )));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    tokio::time::timeout(timeout, async {
        send.write_all(&len_be)
            .await
            .map_err(|e| FfiError::TransportError(format!("write pair frame length: {e}")))?;
        send.write_all(&payload)
            .await
            .map_err(|e| FfiError::TransportError(format!("write pair frame payload: {e}")))?;
        Ok::<(), FfiError>(())
    })
    .await
    .map_err(|_| FfiError::Timeout("timed out writing /epsilon/pair/1 frame".to_owned()))?
}

async fn read_pair_v3_frame<T: serde::de::DeserializeOwned>(
    recv: &mut RecvStream,
    timeout: Duration,
) -> Result<T, FfiError> {
    tokio::time::timeout(timeout, async {
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| FfiError::TransportError(format!("read pair frame length: {e}")))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_PAIR_V3_FRAME_BYTES {
            return Err(FfiError::TransportError(format!(
                "invalid /epsilon/pair/1 frame length {len}"
            )));
        }
        let mut buf = vec![0u8; len];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| FfiError::TransportError(format!("read pair frame payload: {e}")))?;
        serde_json::from_slice(&buf)
            .map_err(|e| FfiError::InvalidJson(format!("invalid /epsilon/pair/1 JSON: {e}")))
    })
    .await
    .map_err(|_| FfiError::Timeout("timed out reading /epsilon/pair/1 frame".to_owned()))?
}

fn verify_pair_v3_bundle_strict(
    bundle: &PairV3IssuedBundle,
    expected_joiner: &PeerId,
    expected_host: &PeerId,
    now_ms: u64,
) -> Result<(), FfiError> {
    if !is_strict_lower_hex(&bundle.mesh_ca_public_key_hex, 64) {
        return Err(FfiError::VerificationFailed(
            "invalid mesh_ca_public_key_hex in issued bundle".to_owned(),
        ));
    }
    if bundle.host_peer_id != *expected_host {
        return Err(FfiError::VerificationFailed(
            "bundle host_peer_id does not match authenticated pairing host".to_owned(),
        ));
    }
    if bundle.issued_cert.claims.peer_id != *expected_joiner {
        return Err(FfiError::VerificationFailed(
            "issued_cert peer_id does not match local joiner identity".to_owned(),
        ));
    }
    if bundle.host_cert.claims.peer_id != bundle.host_peer_id {
        return Err(FfiError::VerificationFailed(
            "host_cert peer_id does not match host_peer_id".to_owned(),
        ));
    }
    validate_pair_node_label(&bundle.host_label).map_err(|e| {
        FfiError::VerificationFailed(format!("invalid host_label in issued bundle: {e}"))
    })?;
    if bundle.host_direct_addrs.len() > MAX_CONTACT_DIRECT_ADDRS {
        return Err(FfiError::VerificationFailed(
            "too many host_direct_addrs in issued bundle".to_owned(),
        ));
    }
    for addr in &bundle.host_direct_addrs {
        validate_pair_direct_addr(addr)
            .map_err(|e| FfiError::VerificationFailed(format!("invalid host_direct_addr: {e}")))?;
    }
    if let Some(ref relay_url) = bundle.host_relay_url {
        validate_pair_relay_hint(relay_url)
            .map_err(|e| FfiError::VerificationFailed(format!("invalid host_relay_url: {e}")))?;
    }
    match (&bundle.rendezvous_url, &bundle.rendezvous_key_hex) {
        (None, None) => {}
        (Some(url), Some(key_hex)) => {
            normalize_rendezvous_v2_url(url).map_err(|e| {
                FfiError::VerificationFailed(format!("invalid rendezvous_url: {e}"))
            })?;
            if !is_strict_lower_hex(key_hex, 64) {
                return Err(FfiError::VerificationFailed(
                    "invalid rendezvous_key_hex in issued bundle".to_owned(),
                ));
            }
        }
        _ => {
            return Err(FfiError::VerificationFailed(
                "issued bundle rendezvous_url and rendezvous_key_hex must both be set or omitted"
                    .to_owned(),
            ));
        }
    }

    let authorizer = MeshNodeAuthorizer::new(bundle.mesh_ca_public_key_hex.clone());
    let verify_now_ms = if bundle.issued_cert.claims.issued_at_ms > now_ms
        && bundle.issued_cert.claims.issued_at_ms - now_ms <= 5_000
    {
        bundle.issued_cert.claims.issued_at_ms
    } else {
        now_ms
    };
    authorizer
        .authorize(
            &bundle.issued_cert,
            expected_joiner,
            verify_now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| {
            FfiError::VerificationFailed(format!("issued_cert verification failed: {e}"))
        })?;
    authorizer
        .authorize(
            &bundle.host_cert,
            expected_host,
            verify_now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| FfiError::VerificationFailed(format!("host_cert verification failed: {e}")))?;
    Ok(())
}

async fn pair_v3_join_inner(
    inner: Arc<MeshInner>,
    uri: String,
    device_label: Option<String>,
    total_timeout: Duration,
) -> Result<MeshPairingV3JoinResult, FfiError> {
    let payload =
        parse_pairing_uri_v3(&uri).map_err(|err| FfiError::InvalidPairingUri(err.to_string()))?;
    let now_ms = current_unix_ms();
    if now_ms >= payload.expires_at_ms {
        return Err(FfiError::InvalidPairingUri(
            "pairing URI has already expired".to_owned(),
        ));
    }
    let clean_label = match device_label {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().to_owned();
            validate_pair_node_label(&trimmed)
                .map_err(|e| FfiError::InvalidInput(format!("invalid device_label: {e}")))?;
            Some(trimmed)
        }
        _ => None,
    };

    let joiner_peer_id = inner.peer.owner_peer_id().clone();
    if joiner_peer_id == payload.host_peer_id {
        return Err(FfiError::InvalidInput(
            "refusing to pair node with itself".to_owned(),
        ));
    }
    let secret = decode_pair_v3_secret(&payload.ephemeral_secret)
        .map_err(|err| FfiError::InvalidPairingUri(err.to_string()))?;

    let host_pk: IrohPublicKey = payload.host_peer_id.as_str().parse().map_err(|err| {
        FfiError::InvalidPairingUri(format!("invalid host_peer_id public key: {err}"))
    })?;
    let mut addr = EndpointAddr::new(host_pk);
    for raw_addr in &payload.direct_addrs {
        if let Ok(sock) = raw_addr.parse::<SocketAddr>() {
            addr = addr.with_ip_addr(sock);
        }
    }
    if let Some(ref relay_raw) = payload.relay_url
        && let Ok(url) = Url::parse(relay_raw)
    {
        addr = addr.with_relay_url(RelayUrl::from(url));
    }

    let (endpoint, ephemeral_endpoint) = match inner.peer.active_endpoint() {
        Some(ep) => (ep, false),
        None => {
            let ep = inner.peer.bind_ephemeral_endpoint().await?;
            (ep, true)
        }
    };

    let io_timeout = Duration::from_secs(10).min(total_timeout);
    let handshake_res = async {
        let conn = tokio::time::timeout(io_timeout, endpoint.connect(addr, EPSILON_PAIR_ALPN))
            .await
            .map_err(|_| FfiError::Timeout("timed out dialing /epsilon/pair/1 host".to_owned()))?
            .map_err(|err| {
                FfiError::TransportError(format!("failed to connect /epsilon/pair/1: {err}"))
            })?;

        if conn.remote_id().to_string() != payload.host_peer_id.as_str() {
            conn.close(IROH_ERR_UNAUTHORIZED, b"peer_id_mismatch");
            return Err(FfiError::VerificationFailed(
                "connected QUIC remote_id does not match host_peer_id in URI".to_owned(),
            ));
        }

        let (mut send, mut recv) = tokio::time::timeout(io_timeout, conn.open_bi())
            .await
            .map_err(|_| FfiError::Timeout("timed out opening /epsilon/pair/1 stream".to_owned()))?
            .map_err(|err| {
                FfiError::TransportError(format!("failed to open /epsilon/pair/1 stream: {err}"))
            })?;

        let n1 = ChaCha20Poly1305Cipher::try_generate_nonce()
            .map_err(|_| FfiError::CryptoError("failed to generate pairing nonce".to_owned()))?;
        let n2 = ChaCha20Poly1305Cipher::try_generate_nonce()
            .map_err(|_| FfiError::CryptoError("failed to generate pairing nonce".to_owned()))?;
        let mut nonce_bytes = [0u8; PAIR_V3_NONCE_BYTES];
        nonce_bytes[..12].copy_from_slice(&n1);
        nonce_bytes[12..16].copy_from_slice(&n2[..4]);
        let joiner_nonce_hex = hex::encode(nonce_bytes);

        let proof_mac_hex = compute_joiner_proof_mac(
            &payload.session_id,
            &payload.host_peer_id,
            &joiner_peer_id,
            &joiner_nonce_hex,
            &secret,
        );
        let req = PairV3JoinRequest {
            version: PAIRING_V3_VERSION,
            session_id: payload.session_id.clone(),
            joiner_peer_id: joiner_peer_id.clone(),
            joiner_label: clean_label,
            joiner_nonce_hex: joiner_nonce_hex.clone(),
            proof_mac_hex,
        };
        write_pair_v3_frame(&mut send, &req, io_timeout).await?;

        let step2: PairV3HostStep2Frame = read_pair_v3_frame(&mut recv, io_timeout).await?;
        let ack = match step2 {
            PairV3HostStep2Frame::ChallengeAck(ack) => ack,
            PairV3HostStep2Frame::Rejected { reason } => {
                let _ = send.finish();
                return Err(FfiError::VerificationFailed(format!(
                    "host rejected pairing: {reason}"
                )));
            }
        };
        ack.validate().map_err(|e| {
            FfiError::VerificationFailed(format!("invalid host challenge ack: {e}"))
        })?;
        if ack.session_id != payload.session_id || ack.host_peer_id != payload.host_peer_id {
            return Err(FfiError::VerificationFailed(
                "host challenge ack session_id or host_peer_id mismatch".to_owned(),
            ));
        }
        if !verify_host_proof_mac_ct(
            &payload.session_id,
            &payload.host_peer_id,
            &joiner_peer_id,
            &joiner_nonce_hex,
            &ack.host_nonce_hex,
            &secret,
            &ack.host_proof_mac_hex,
        ) {
            return Err(FfiError::VerificationFailed(
                "host mutual proof MAC verification failed".to_owned(),
            ));
        }

        let sas_code = derive_pair_v3_sas(
            &payload.session_id,
            &payload.host_peer_id,
            &joiner_peer_id,
            &secret,
        );

        let completion: PairV3Completion = read_pair_v3_frame(&mut recv, total_timeout).await?;
        let _ = send.finish();
        match completion {
            PairV3Completion::Approved { bundle } => {
                let completion_now_ms = current_unix_ms();
                verify_pair_v3_bundle_strict(
                    &bundle,
                    &joiner_peer_id,
                    &payload.host_peer_id,
                    completion_now_ms,
                )?;
                let host_peer = PeerRecord {
                    peer_id: bundle.host_peer_id.clone(),
                    label: bundle.host_label.clone(),
                    trust_tier: bundle.host_cert.claims.trust_tier,
                    can_enroll_ephemeral: bundle.host_cert.claims.can_enroll_ephemeral,
                    cert: bundle.host_cert.clone(),
                    direct_addrs: bundle.host_direct_addrs.clone(),
                    relay_url: bundle.host_relay_url.clone(),
                    capabilities: NodeCapabilities {
                        can_enroll_ephemeral: bundle.host_cert.claims.can_enroll_ephemeral,
                        ..NodeCapabilities::default()
                    },
                    revoked: false,
                    enrolled_by_cert_id: bundle.host_cert.claims.issuer_cert_id.clone(),
                    paired_at_ms: completion_now_ms,
                    last_seen_ms: Some(completion_now_ms),
                    bound_origin: None,
                    tunnel_x25519_pubkey_hex: None,
                    webauthn_credential: None,
                };
                Ok(MeshPairingV3JoinResult {
                    host_peer_id: bundle.host_peer_id.clone(),
                    sas_code,
                    mesh_ca_public_key_hex: bundle.mesh_ca_public_key_hex.clone(),
                    issued_cert: bundle.issued_cert.clone(),
                    host_peer,
                    rendezvous_url: bundle.rendezvous_url.clone(),
                    rendezvous_key_hex: bundle.rendezvous_key_hex.clone(),
                })
            }
            PairV3Completion::Rejected { reason } => Err(FfiError::VerificationFailed(format!(
                "pairing rejected by host: {reason}"
            ))),
        }
    }
    .await;

    if ephemeral_endpoint {
        let _ = tokio::time::timeout(Duration::from_millis(1_500), endpoint.close()).await;
    }
    handshake_res
}

/// Strictly parse and validate a `#fragment`-only `epsilon-pair://v2#<base64url-json>` URI,
/// returning safe preview metadata WITHOUT echoing `rendezvous_key_hex` (`ADR 0017`, `PR-08`).
pub fn parse_mesh_pairing_uri_v2(uri: &str) -> Result<MeshPairingV2Preview, FfiError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(FfiError::InvalidPairingUri(
            "pairing URI must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(FfiError::InvalidPairingUri(
            "pairing URI must not contain control characters".to_owned(),
        ));
    }
    let Some((before_hash, fragment)) = trimmed.split_once('#') else {
        return Err(FfiError::InvalidPairingUri(
            "pairing URI must place credentials strictly in '#fragment' (missing '#')".to_owned(),
        ));
    };
    if before_hash.contains('?') || fragment.contains('?') {
        return Err(FfiError::InvalidPairingUri(
            "pairing URI forbids '?query' parameters; credentials must live strictly in '#fragment'"
                .to_owned(),
        ));
    }
    if before_hash != "epsilon-pair://v2" {
        return Err(FfiError::InvalidPairingUri(
            "invalid pairing URI prefix: expected 'epsilon-pair://v2'".to_owned(),
        ));
    }
    if fragment.is_empty() || fragment.contains('#') {
        return Err(FfiError::InvalidPairingUri(
            "invalid pairing URI fragment: must be non-empty base64url without nested '#'"
                .to_owned(),
        ));
    }
    if !fragment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
    {
        return Err(FfiError::InvalidPairingUri(
            "invalid pairing URI fragment: expected base64url characters only".to_owned(),
        ));
    }

    let mut decoded = if fragment.contains('=') {
        URL_SAFE.decode(fragment)
    } else {
        URL_SAFE_NO_PAD.decode(fragment)
    }
    .map_err(|_| {
        FfiError::InvalidPairingUri("invalid base64url encoding in v2 pairing URI".to_owned())
    })?;

    let parse_res: Result<MeshOwnerCredentialsV2, _> = serde_json::from_slice(&decoded);
    volatile_zeroize_bytes(&mut decoded);
    let creds = parse_res.map_err(|err| {
        FfiError::InvalidPairingUri(format!(
            "invalid MeshOwnerCredentialsV2 JSON in v2 pairing URI: {err}"
        ))
    })?;

    let now_ms = current_unix_ms();
    let validated = validate_credentials_v2(&creds, None, now_ms)?;
    let preview = MeshPairingV2Preview {
        version: creds.version,
        mesh_ca_public_key_hex: validated.ca_pubkey_hex,
        owner_peer_id: creds.owner_node_cert.claims.peer_id.as_str().to_owned(),
        owner_label: creds.owner_node_cert.claims.label.clone(),
        cert_expires_at_ms: validated.owner_cert_expires_at_ms,
        rendezvous_configured: validated.rendezvous.is_some(),
        rendezvous_url: validated.rendezvous.as_ref().map(|r| r.url.clone()),
        rendezvous_host: validated.rendezvous.as_ref().map(|r| r.host.clone()),
        peer_count: validated.peer_summaries.len(),
        known_peers: validated.peer_summaries,
    };
    drop(creds);
    Ok(preview)
}

struct ValidatedCredentials {
    ca_pubkey_hex: String,
    owner_cert_expires_at_ms: u64,
    authorizer: MeshNodeAuthorizer,
    rendezvous: Option<RendezvousHandle>,
    peers: Vec<(PairedPeerEntry, u64)>,
    peer_summaries: Vec<MeshPeerSummary>,
}

fn validate_credentials_v2(
    creds: &MeshOwnerCredentialsV2,
    expected_local_peer: Option<&PeerId>,
    now_ms: u64,
) -> Result<ValidatedCredentials, FfiError> {
    if creds.version != MESH_CREDENTIALS_V2_VERSION {
        return Err(FfiError::InvalidInput(format!(
            "unsupported credentials version {} (expected {MESH_CREDENTIALS_V2_VERSION})",
            creds.version
        )));
    }
    if !is_strict_64_lower_hex(&creds.mesh_ca_public_key_hex) {
        return Err(FfiError::InvalidHex(
            "invalid mesh_ca_public_key_hex: expected 64 lowercase hex characters".to_owned(),
        ));
    }

    let owner_peer = expected_local_peer.unwrap_or(&creds.owner_node_cert.claims.peer_id);
    if creds.owner_node_cert.claims.peer_id != *owner_peer {
        return Err(FfiError::VerificationFailed(
            "owner_node_cert peer_id does not match local device owner_peer_id".to_owned(),
        ));
    }

    let authorizer = MeshNodeAuthorizer::new(creds.mesh_ca_public_key_hex.clone());
    let authorized_owner = authorizer
        .authorize(&creds.owner_node_cert, owner_peer, now_ms, &Ed25519Verifier)
        .map_err(|err| {
            FfiError::VerificationFailed(format!("owner_node_cert authorization failed: {err}"))
        })?;

    if authorized_owner.trust_tier != NodeTrustTier::OwnerDevice {
        return Err(FfiError::VerificationFailed(format!(
            "owner_node_cert must have trust_tier OwnerDevice (got {:?})",
            authorized_owner.trust_tier
        )));
    }
    if authorized_owner.delegation_depth != 0 {
        return Err(FfiError::VerificationFailed(format!(
            "owner_node_cert must have delegation_depth 0 (got {})",
            authorized_owner.delegation_depth
        )));
    }
    if now_ms >= authorized_owner.expires_at_ms {
        return Err(FfiError::VerificationFailed(
            "owner_node_cert is expired".to_owned(),
        ));
    }

    if creds.known_peers.len() > MAX_KNOWN_PEERS {
        return Err(FfiError::InputTooLarge(format!(
            "known_peers contains {} entries (max {MAX_KNOWN_PEERS})",
            creds.known_peers.len()
        )));
    }

    let mut seen_peers = std::collections::BTreeSet::new();
    let mut validated_peers = Vec::with_capacity(creds.known_peers.len());
    let mut peer_summaries = Vec::with_capacity(creds.known_peers.len());

    for entry in &creds.known_peers {
        if !seen_peers.insert(entry.peer_id.clone()) {
            return Err(FfiError::InvalidInput(format!(
                "duplicate peer_id '{}' in known_peers",
                entry.peer_id
            )));
        }
        if entry.cert.claims.peer_id != entry.peer_id {
            return Err(FfiError::VerificationFailed(format!(
                "known peer '{}' cert peer_id mismatch",
                entry.peer_id
            )));
        }
        let peer_auth = authorizer
            .authorize(&entry.cert, &entry.peer_id, now_ms, &Ed25519Verifier)
            .map_err(|err| {
                FfiError::VerificationFailed(format!(
                    "known peer '{}' cert authorization failed: {err}",
                    entry.peer_id
                ))
            })?;
        if peer_auth.trust_tier != entry.trust_tier {
            return Err(FfiError::VerificationFailed(format!(
                "known peer '{}' trust_tier mismatch with signed cert",
                entry.peer_id
            )));
        }
        if entry.direct_addrs.len() > MAX_CONTACT_DIRECT_ADDRS {
            return Err(FfiError::InputTooLarge(format!(
                "known peer '{}' has {} direct_addrs (max {MAX_CONTACT_DIRECT_ADDRS})",
                entry.peer_id,
                entry.direct_addrs.len()
            )));
        }
        for addr in &entry.direct_addrs {
            addr.parse::<SocketAddr>().map_err(|_| {
                FfiError::InvalidInput(format!(
                    "known peer '{}' has invalid SocketAddr '{addr}'",
                    entry.peer_id
                ))
            })?;
        }
        if let Some(ref relay) = entry.relay_url {
            validate_http_relay_url(relay).map_err(|err| {
                FfiError::InvalidInput(format!(
                    "known peer '{}' has invalid relay_url: {err}",
                    entry.peer_id
                ))
            })?;
        }

        peer_summaries.push(MeshPeerSummary {
            peer_id: entry.peer_id.as_str().to_owned(),
            short_fingerprint: short_fingerprint(entry.peer_id.as_str()),
            label: entry.label.clone(),
            trust_tier: entry.trust_tier,
            direct_addrs: entry.direct_addrs.clone(),
            relay_url: entry.relay_url.clone(),
            endpoint_epoch_ms: entry.endpoint_epoch_ms,
            cert_expires_at_ms: peer_auth.expires_at_ms,
        });
        validated_peers.push((entry.clone(), peer_auth.expires_at_ms));
    }

    let rendezvous = match (&creds.rendezvous_url, &creds.rendezvous_key_hex) {
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(FfiError::InvalidInput(
                "rendezvous_url and rendezvous_key_hex must either both be set or both omitted"
                    .to_owned(),
            ));
        }
        (Some(raw_url), Some(raw_key_hex)) => {
            let clean_url = validate_rendezvous_url(raw_url)?;
            let mesh_key = MeshRendezvousKey::from_hex(raw_key_hex).map_err(|_| {
                FfiError::InvalidHex(
                    "invalid rendezvous_key_hex: expected exactly 64 lowercase hex characters"
                        .to_owned(),
                )
            })?;
            let client = RendezvousClient::new(&clean_url).map_err(|err| {
                FfiError::InvalidInput(format!("failed to configure RendezvousClient: {err}"))
            })?;
            let host = extract_url_host(&clean_url);
            Some(RendezvousHandle {
                client,
                mesh_key,
                url: clean_url,
                host,
            })
        }
    };

    Ok(ValidatedCredentials {
        ca_pubkey_hex: creds.mesh_ca_public_key_hex.clone(),
        owner_cert_expires_at_ms: authorized_owner.expires_at_ms,
        authorizer,
        rendezvous,
        peers: validated_peers,
        peer_summaries,
    })
}

fn validate_rendezvous_url(raw: &str) -> Result<String, FfiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(FfiError::InvalidInput(
            "rendezvous_url must be non-empty without control characters".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| FfiError::InvalidInput(format!("invalid rendezvous_url: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(FfiError::InvalidInput(
            "rendezvous_url must not contain embedded credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(FfiError::InvalidInput(
            "rendezvous_url must not contain '?query' or '#fragment'".to_owned(),
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(FfiError::InvalidInput(
            "rendezvous_url must include a host".to_owned(),
        ));
    };
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        _ => {
            return Err(FfiError::InvalidInput(
                "rendezvous_url must use https:// (or http:// on loopback for local dev/tests)"
                    .to_owned(),
            ));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

async fn fetch_verified_contact_card(
    rv_client: &RendezvousClient,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
    cached_epoch_ms: u64,
) -> Result<epsilon_proto::ContactCard, FfiError> {
    let slot_id = derive_contact_slot_id(mesh_key, ca_pubkey_hex, peer_id)
        .map_err(|err| FfiError::CryptoError(format!("failed to derive contact slot_id: {err}")))?;
    let sealed = rv_client
        .fetch_contact_card(&slot_id)
        .await
        .map_err(|err| FfiError::TransportError(format!("fetch_contact_card failed: {err}")))?
        .ok_or_else(|| {
            FfiError::NotConnected(format!("no ContactCard published for peer '{peer_id}'"))
        })?;

    let now_ms = current_unix_ms();
    let card = open_and_verify_contact_card(
        mesh_key,
        ca_pubkey_hex,
        peer_id,
        &sealed,
        now_ms,
        &Ed25519Verifier,
    )
    .map_err(|err| {
        FfiError::VerificationFailed(format!("ContactCard verification failed: {err}"))
    })?;

    // Strict anti-rollback check: ts_ms MUST strictly advance past cached endpoint_epoch_ms.
    if card.ts_ms <= cached_epoch_ms {
        return Err(FfiError::VerificationFailed(format!(
            "stale ContactCard rejected: ts_ms {} <= cached endpoint_epoch_ms {cached_epoch_ms}",
            card.ts_ms
        )));
    }

    Ok(card)
}

async fn refresh_contact_card_inner(
    inner: Arc<MeshInner>,
    peer_id: PeerId,
) -> Result<RefreshContactCardResponse, FfiError> {
    let (rv_client, mesh_key, ca_pubkey_hex) = {
        let state = inner
            .state
            .lock()
            .map_err(|_| FfiError::InternalState("mesh client state lock poisoned".to_owned()))?;
        let Some(ref creds) = state.credentials else {
            return Err(FfiError::NotConfigured(
                "mesh credentials not configured".to_owned(),
            ));
        };
        let Some(ref rv) = creds.rendezvous else {
            return Err(FfiError::NotConfigured(
                "rendezvous is not configured in credentials".to_owned(),
            ));
        };
        (
            rv.client.clone(),
            MeshRendezvousKey::from_bytes(*rv.mesh_key.as_bytes()),
            creds.ca_pubkey_hex.clone(),
        )
    };
    let cached_epoch_ms = inner.peer.peer_telemetry(&peer_id)?.endpoint_epoch_ms;

    let card = fetch_verified_contact_card(
        &rv_client,
        &mesh_key,
        &ca_pubkey_hex,
        &peer_id,
        cached_epoch_ms,
    )
    .await?;

    let resolved = ResolvedContactCard {
        direct_addrs: card.direct_addrs.clone(),
        relay_url: card.relay_url.clone(),
        endpoint_epoch_ms: card.ts_ms,
    };
    inner.peer.apply_contact_card(&peer_id, &resolved)?;

    Ok(RefreshContactCardResponse {
        peer_id: peer_id.as_str().to_owned(),
        direct_addrs: card.direct_addrs,
        relay_url: card.relay_url,
        endpoint_epoch_ms: card.ts_ms,
        expires_at_ms: card.expires_at_ms,
    })
}

async fn send_offline_note_inner(
    inner: Arc<MeshInner>,
    target_peer: PeerId,
    payload: OfflineNotePayload,
    ttl_ms: u64,
) -> Result<SendOfflineNoteResponse, FfiError> {
    let owner_peer_id = inner.peer.owner_peer_id();
    let (rv_client, mesh_key, ca_pubkey_hex) = {
        let state = inner
            .state
            .lock()
            .map_err(|_| FfiError::InternalState("mesh client state lock poisoned".to_owned()))?;
        let Some(ref creds) = state.credentials else {
            return Err(FfiError::NotConfigured(
                "mesh credentials not configured".to_owned(),
            ));
        };
        let Some(ref rv) = creds.rendezvous else {
            return Err(FfiError::NotConfigured(
                "rendezvous is not configured in credentials".to_owned(),
            ));
        };
        if !state.peers.contains_key(&target_peer) && target_peer != *owner_peer_id {
            return Err(FfiError::InvalidInput(format!(
                "unknown target_peer_id '{target_peer}'"
            )));
        }
        (
            rv.client.clone(),
            MeshRendezvousKey::from_bytes(*rv.mesh_key.as_bytes()),
            creds.ca_pubkey_hex.clone(),
        )
    };

    let id_rand = ChaCha20Poly1305Cipher::try_generate_nonce().map_err(|_| {
        FfiError::CryptoError("failed to generate random offline note ID".to_owned())
    })?;
    let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().map_err(|_| {
        FfiError::CryptoError("failed to generate ChaCha20-Poly1305 nonce".to_owned())
    })?;

    let note_id = format!("note-{}", hex::encode(id_rand));
    let now_ms = current_unix_ms();
    let unsigned = OfflineNote {
        version: RENDEZVOUS_V2_VERSION,
        note_id: note_id.clone(),
        sender_peer: owner_peer_id.clone(),
        recipient_peer: target_peer,
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(ttl_ms),
        payload,
        signature_hex: String::new(),
    };
    let signed = sign_offline_note(unsigned, inner.peer.owner_key())
        .map_err(|err| FfiError::CryptoError(format!("failed to sign OfflineNote: {err}")))?;
    let sealed = seal_offline_note(&mesh_key, &ca_pubkey_hex, &signed, ttl_ms, nonce)
        .map_err(|err| FfiError::CryptoError(format!("failed to seal OfflineNote: {err}")))?;
    let seq = rv_client
        .leave_offline_note(&sealed)
        .await
        .map_err(|err| FfiError::TransportError(format!("leave_offline_note failed: {err}")))?;

    Ok(SendOfflineNoteResponse { seq, note_id })
}

async fn drain_offline_notes_inner(
    inner: Arc<MeshInner>,
    after_seq: u64,
) -> Result<DrainOfflineNotesResponse, FfiError> {
    let owner_peer_id = inner.peer.owner_peer_id();
    let (rv_client, mesh_key, ca_pubkey_hex, known_peer_ids) = {
        let state = inner
            .state
            .lock()
            .map_err(|_| FfiError::InternalState("mesh client state lock poisoned".to_owned()))?;
        let Some(ref creds) = state.credentials else {
            return Err(FfiError::NotConfigured(
                "mesh credentials not configured".to_owned(),
            ));
        };
        let Some(ref rv) = creds.rendezvous else {
            return Err(FfiError::NotConfigured(
                "rendezvous is not configured in credentials".to_owned(),
            ));
        };
        let known: std::collections::BTreeSet<PeerId> = state.peers.keys().cloned().collect();
        (
            rv.client.clone(),
            MeshRendezvousKey::from_bytes(*rv.mesh_key.as_bytes()),
            creds.ca_pubkey_hex.clone(),
            known,
        )
    };

    let mailbox_id = derive_note_mailbox_id(&mesh_key, &ca_pubkey_hex, owner_peer_id)
        .map_err(|err| FfiError::CryptoError(format!("failed to derive mailbox_id: {err}")))?;
    let sequenced = rv_client
        .drain_offline_notes(&mailbox_id, after_seq)
        .await
        .map_err(|err| FfiError::TransportError(format!("drain_offline_notes failed: {err}")))?;

    let now_ms = current_unix_ms();
    let mut notes = Vec::new();
    let mut next_seq = after_seq;
    let mut rejected_count = 0usize;

    // Per-note isolation: one corrupted/forged/expired/unauthorized note never blocks valid notes.
    for item in sequenced {
        next_seq = next_seq.max(item.seq);
        match open_and_verify_offline_note(
            &mesh_key,
            &ca_pubkey_hex,
            owner_peer_id,
            &item.envelope,
            now_ms,
            &Ed25519Verifier,
        ) {
            Ok(note) => {
                if !known_peer_ids.contains(&note.sender_peer) && note.sender_peer != *owner_peer_id
                {
                    warn!(
                        "rejecting OfflineNote seq={} from unauthorized sender '{}'",
                        item.seq, note.sender_peer
                    );
                    rejected_count = rejected_count.saturating_add(1);
                    continue;
                }
                notes.push(DrainedOfflineNote {
                    seq: item.seq,
                    note,
                });
            }
            Err(err) => {
                warn!("rejecting invalid OfflineNote seq={}: {err}", item.seq);
                rejected_count = rejected_count.saturating_add(1);
            }
        }
    }

    if !notes.is_empty()
        && let Ok(notes_json) = serde_json::to_string(&notes)
    {
        inner.emit_event(MeshCallbackEvent::OfflineNotesDrained {
            notes_json,
            next_seq,
        });
    }

    Ok(DrainOfflineNotesResponse {
        notes,
        next_seq,
        rejected_count,
    })
}

fn transport_path_str(path: TransportPath) -> &'static str {
    path.as_str()
}

fn clamp_timeout(val: u64, min: u64, max: u64) -> u64 {
    val.clamp(min, max)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use epsilon_proto::{
        DaemonEvent, EventEnvelope, EventScope, ProjectSlug, SessionId, SessionState,
    };
    use serde_json::json;

    fn make_test_mesh_inner(
        initial_last_seen_seq: Option<u64>,
        channel_cap: usize,
    ) -> (
        Arc<MeshInner>,
        PeerId,
        std_mpsc::Receiver<MeshCallbackEvent>,
    ) {
        let peer_key = epsilon_bus::Ed25519KeyPair::from_secret_bytes(&[3u8; 32]);
        let peer_id = PeerId::from(peer_key.public_key_hex());

        let (cb_tx, cb_rx) = std_mpsc::sync_channel::<MeshCallbackEvent>(channel_cap);
        let mut peers = BTreeMap::new();
        peers.insert(
            peer_id.clone(),
            PeerEventCursor::new(initial_last_seen_seq, true),
        );

        let peer = MobileIrohPeer::<ProjectSlug>::new(
            MobilePeerConfig {
                seed_hex: Some(hex::encode([2u8; 32])),
                relay_config: RelayConfig::DisabledLocalOnly,
                timeouts: MobilePeerTimeouts {
                    stage1: Duration::from_secs(1),
                    stage2: Duration::from_secs(1),
                    stage3: Duration::from_secs(1),
                    handshake: Duration::from_secs(1),
                    suspend_drain: Duration::from_secs(1),
                },
                rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
                request_id_prefix: "ios".to_owned(),
            },
            None,
        )
        .expect("build MobileIrohPeer");

        let inner = Arc::new(MeshInner {
            peer,
            state: StdMutex::new(MeshSharedState {
                credentials: None,
                peers,
            }),
            cb_tx: StdMutex::new(Some(cb_tx)),
            ui_attachment: StdMutex::new(None),
        });

        (inner, peer_id, cb_rx)
    }

    #[test]
    fn snapshot_catch_up_resets_peer_last_seen_seq_downward_and_full_channel_does_not_advance() {
        let (inner, peer_id, cb_rx) = make_test_mesh_inner(Some(500), 1);

        let sid = SessionId::from("sess-1");
        let scope = EventScope::Session(sid.clone());

        // 1. SnapshotCatchUp with latest_seq=12 (< 500) resets peer.last_seen_seq downward cleanly!
        inner.handle_incoming_event(
            &peer_id,
            Box::new(EventEnvelope {
                seq: 12,
                scope: scope.clone(),
                event: DaemonEvent::SnapshotCatchUp {
                    scope: scope.clone(),
                    latest_seq: 12,
                    snapshot: json!({"found": true}),
                },
            }),
        );
        assert_eq!(
            inner.state.lock().unwrap().peers[&peer_id].effective_last_seen_seq(),
            Some(12)
        );

        // Drain the 1-slot channel, then fill it to verify TrySendError::Full does NOT advance seq.
        let _ = cb_rx.try_recv().expect("catch-up event delivered");
        inner.handle_incoming_event(
            &peer_id,
            Box::new(EventEnvelope {
                seq: 13,
                scope: scope.clone(),
                event: DaemonEvent::SessionStateChanged {
                    session_id: sid.clone(),
                    state: SessionState::Streaming,
                },
            }),
        );
        assert_eq!(
            inner.state.lock().unwrap().peers[&peer_id].effective_last_seen_seq(),
            Some(13)
        );

        // Channel is now full (cap=1); seq=14 is dropped and MUST NOT advance last_seen_seq!
        inner.handle_incoming_event(
            &peer_id,
            Box::new(EventEnvelope {
                seq: 14,
                scope,
                event: DaemonEvent::SessionStateChanged {
                    session_id: sid,
                    state: SessionState::Idle,
                },
            }),
        );
        assert_eq!(
            inner.state.lock().unwrap().peers[&peer_id].effective_last_seen_seq(),
            Some(13),
            "dropped event on full callback channel must not advance peer.last_seen_seq"
        );
    }

    #[test]
    fn daemon_event_callback_observes_updated_last_seen_seq_immediately() {
        const TOTAL_EVENTS: u64 = 500;
        let (inner, peer_id, cb_rx) = make_test_mesh_inner(None, 1);
        let (ack_tx, ack_rx) = std_mpsc::sync_channel::<()>(1);

        let inner_reader = Arc::clone(&inner);
        let peer_id_reader = peer_id.clone();
        let reader = std::thread::spawn(move || {
            for expected_seq in 1..=TOTAL_EVENTS {
                let ev = cb_rx.recv().expect("callback event");
                match ev {
                    MeshCallbackEvent::DaemonEvent { seq, .. } => {
                        assert_eq!(seq, expected_seq);
                        let observed = inner_reader.state.lock().unwrap().peers[&peer_id_reader]
                            .effective_last_seen_seq();
                        assert_eq!(
                            observed,
                            Some(seq),
                            "consumer woken by DaemonEvent(seq={seq}) must immediately observe peer.last_seen_seq == Some({seq})"
                        );
                    }
                    other => panic!("unexpected callback event: {other:?}"),
                }
                ack_tx.send(()).expect("ack");
            }
        });

        let sid = SessionId::from("sess-race");
        let scope = EventScope::Session(sid.clone());
        for seq in 1..=TOTAL_EVENTS {
            inner.handle_incoming_event(
                &peer_id,
                Box::new(EventEnvelope {
                    seq,
                    scope: scope.clone(),
                    event: DaemonEvent::SessionStateChanged {
                        session_id: sid.clone(),
                        state: if seq % 2 == 0 {
                            SessionState::Idle
                        } else {
                            SessionState::Streaming
                        },
                    },
                }),
            );
            ack_rx.recv().expect("reader ack");
        }

        reader.join().expect("reader thread clean");
        assert_eq!(
            inner.state.lock().unwrap().peers[&peer_id].effective_last_seen_seq(),
            Some(TOTAL_EVENTS)
        );
    }

    #[test]
    fn per_scope_watermarks_isolate_concurrent_session_and_swarm_subscriptions() {
        let (inner, peer_id, cb_rx) = make_test_mesh_inner(None, 16);

        let sid = SessionId::from("sess-concurrent");
        let session_scope = EventScope::Session(sid.clone());
        let swarm_scope = EventScope::Swarm(epsilon_proto::SwarmId::from("swarm-concurrent"));

        // Deliver seq=100 on session scope and seq=7 on swarm scope.
        inner.handle_incoming_event(
            &peer_id,
            Box::new(EventEnvelope {
                seq: 100,
                scope: session_scope.clone(),
                event: DaemonEvent::SessionStateChanged {
                    session_id: sid.clone(),
                    state: SessionState::Streaming,
                },
            }),
        );
        inner.handle_incoming_event(
            &peer_id,
            Box::new(EventEnvelope {
                seq: 7,
                scope: swarm_scope.clone(),
                event: DaemonEvent::SessionStateChanged {
                    session_id: sid.clone(),
                    state: SessionState::Idle,
                },
            }),
        );
        let _ = cb_rx.try_recv().unwrap();
        let _ = cb_rx.try_recv().unwrap();

        let state = inner.state.lock().unwrap();
        let cursor = &state.peers[&peer_id];
        assert_eq!(cursor.after_seq_for_scope(&session_scope), Some(100));
        assert_eq!(cursor.after_seq_for_scope(&swarm_scope), Some(7));
        assert_eq!(cursor.effective_last_seen_seq(), Some(100));
    }
}
