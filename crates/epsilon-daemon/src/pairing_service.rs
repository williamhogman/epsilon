//! Ephemeral `/epsilon/pair/1` (`epsilon-pair://v3#`) Personal Mesh pairing service.
//!
//! Host workflow:
//! 1. `mesh.pair.start` allocates a short-lived single-use session (`session_id` + 32-byte
//!    `ephemeral_secret`), ensures the live `iroh` `/epsilon/pair/1` listener is running, and
//!    returns an `epsilon-pair://v3#...` URI (+ optional ISO/IEC 18004 QR SVG / UTF-8 rendering).
//! 2. An unenrolled joiner connects on `/epsilon/pair/1` and sends [`PairV3JoinRequest`] carrying
//!    an HMAC-SHA256 proof MAC (never sending `ephemeral_secret` in plaintext on the wire).
//! 3. Host verifies the proof MAC in constant time, binds `joiner_peer_id` (QUIC-authenticated
//!    Ed25519 identity), computes the deterministic 6-digit SAS, and sends
//!    [`PairV3HostChallengeAck`] so both sides display the identical 6-digit SAS.
//! 4. `mesh.pair.status` lets the owner inspect the redacted status and 6-digit SAS.
//! 5. `mesh.pair.confirm` confirms (or rejects) the SAS; on confirm, host mints the joiner's
//!    `SignedNodeCert`, enrolls the peer in `PeerStore` + live `IrohBusTransport`, delivers
//!    [`PairV3Completion::Approved`] over `/epsilon/pair/1`, and permanently burns the session.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use epsilon_bus::{
    Ed25519KeyPair, Ed25519KeyPairExt, Ed25519Verifier, InboundPairStream, IrohBusTransport,
    MeshNodeAuthorizer, PairRecvStream, PairSendStream, PairV3ConfirmOutcome, PairV3SessionConfig,
    PairV3SessionManager, RelayConfig, Zeroizing, compute_joiner_proof_mac, constant_time_eq,
    decode_pair_v3_secret, derive_pair_v3_sas, dial_pair_stream_ephemeral, format_pairing_uri_v3,
    format_sas_display, issue_delegated_ephemeral_cert, issue_root_node_cert,
    normalize_rendezvous_v2_url, parse_pairing_uri_v3, validate_http_relay_url,
    verify_host_proof_mac_ct,
};
use epsilon_core::{CoreError, CoreResult, PeerStore};
use epsilon_proto::{
    DEFAULT_PAIR_V3_TTL_MS, DEFAULT_QR_QUIET_ZONE, MAX_CONTACT_DIRECT_ADDRS,
    MAX_PAIR_V3_FRAME_BYTES, MAX_PAIR_V3_TTL_MS, NodeCapabilities, NodeCertClaims, NodeTrustTier,
    PAIR_V3_NONCE_BYTES, PAIR_V3_SECRET_BYTES, PAIR_V3_SESSION_ID_BYTES, PAIRING_V3_VERSION,
    PairV3Completion, PairV3HostChallengeAck, PairV3IssuedBundle, PairV3JoinRequest, PairV3Payload,
    PeerId, PeerRecord, ProjectSlug, QrCode, RpcError, SignedNodeCert, is_strict_lower_hex,
    validate_pair_direct_addr, validate_pair_node_label, validate_pair_relay_hint,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, oneshot};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::mesh_rpc::{
    IROH_ONLINE_WAIT_TIMEOUT, MAX_MESH_JSON_BYTES, ensure_non_symlink_dir, format_bound_addrs,
    generate_mesh_cert_id, path_exists_no_symlink, read_private_json,
    register_active_peers_on_transport, validate_ttl_rpc, write_private_json_atomic,
};
use crate::state::{DaemonState, map_core_err, parse_params};

/// Default issued certificate TTL for v3-paired devices when omitted (30 days).
const DEFAULT_PAIR_V3_CERT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Default issued certificate TTL for v3-paired `ephemeral_vm` nodes when omitted (24 hours).
const DEFAULT_PAIR_V3_EPHEMERAL_CERT_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Timeout for reading or writing a single `/epsilon/pair/1` handshake frame.
const PAIR_FRAME_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum concurrent in-flight `/epsilon/pair/1` stream handlers on the host.
const MAX_CONCURRENT_PAIR_HANDLERS: usize = 8;

/// Extra grace period on the joiner side waiting for the host's final completion frame.
const JOINER_COMPLETION_GRACE_MS: u64 = 5_000;

/// Internal daemon controller owning the fail-closed [`PairV3SessionManager`] and
/// active `/epsilon/pair/1` stream completion channels.
#[derive(Default)]
pub(crate) struct PairingServiceController {
    manager: AsyncMutex<PairV3SessionManager>,
    waiters: AsyncMutex<BTreeMap<String, oneshot::Sender<PairV3Completion>>>,
    pub(crate) web_sessions: std::sync::Mutex<crate::web_pairing::WebPairingManager>,
}

impl PairingServiceController {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

// -----------------------------------------------------------------------------
// Bounded Length-Prefixed JSON Wire Framing (`u32 BE len + UTF-8 JSON`)
// -----------------------------------------------------------------------------

async fn write_pair_frame<T: Serialize>(send: &mut PairSendStream, msg: &T) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("serialize pair frame: {e}"))?;
    if payload.is_empty() || payload.len() > MAX_PAIR_V3_FRAME_BYTES {
        return Err(format!(
            "pair frame size {} exceeds allowed 1..={MAX_PAIR_V3_FRAME_BYTES} bytes",
            payload.len()
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    tokio::time::timeout(PAIR_FRAME_IO_TIMEOUT, async {
        send.write_all(&len_be)
            .await
            .map_err(|e| format!("write pair frame length: {e}"))?;
        send.write_all(&payload)
            .await
            .map_err(|e| format!("write pair frame payload: {e}"))?;
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "timed out writing /epsilon/pair/1 frame".to_owned())?
}

async fn read_pair_frame_with_timeout<T: DeserializeOwned>(
    recv: &mut PairRecvStream,
    timeout: Duration,
) -> Result<T, String> {
    tokio::time::timeout(timeout, async {
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("read pair frame length: {e}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_PAIR_V3_FRAME_BYTES {
            return Err(format!(
                "invalid /epsilon/pair/1 frame length {len} (allowed 1..={MAX_PAIR_V3_FRAME_BYTES})"
            ));
        }
        let mut buf = vec![0u8; len];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| format!("read pair frame payload: {e}"))?;
        serde_json::from_slice(&buf).map_err(|e| format!("invalid /epsilon/pair/1 JSON: {e}"))
    })
    .await
    .map_err(|_| "timed out reading /epsilon/pair/1 frame".to_owned())?
}

/// Wire union sent by host in Step 2 so immediate rejections are cleanly distinguished from
/// [`PairV3HostChallengeAck`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
enum HostStep2Frame {
    ChallengeAck(PairV3HostChallengeAck),
    Rejected { reason: String },
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn random_hex_bytes(len: usize) -> Result<String, String> {
    let mut buf = vec![0u8; len];
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    Ok(hex_encode_lower(&buf))
}

fn random_secret_32() -> Result<Zeroizing<[u8; PAIR_V3_SECRET_BYTES]>, String> {
    let mut secret = Zeroizing::new([0u8; PAIR_V3_SECRET_BYTES]);
    OsRng
        .try_fill_bytes(&mut *secret)
        .map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    Ok(secret)
}

// -----------------------------------------------------------------------------
// RPC Parameter Schemas
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MeshPairStartParams {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    ttl_ms: Option<u64>,
    #[serde(default)]
    trust_tier: Option<NodeTrustTier>,
    #[serde(default)]
    can_enroll_ephemeral: bool,
    #[serde(default)]
    allowed_projects: Vec<ProjectSlug>,
    #[serde(default)]
    cert_ttl_ms: Option<u64>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    failover_relay_url: Option<String>,
    #[serde(default)]
    pwa_url: Option<String>,
    #[serde(default)]
    include_qr_svg: bool,
    #[serde(default)]
    include_qr_utf8: bool,
}

#[derive(Debug, Deserialize)]
struct MeshPairStatusParams {
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MeshPairConfirmParams {
    session_id: String,
    confirm: bool,
    #[serde(default)]
    sas_code: Option<String>,
    #[serde(default)]
    expected_origin: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MeshPairCancelParams {
    session_id: String,
}

#[derive(Debug, Deserialize)]
struct MeshPairJoinParams {
    uri: String,
    #[serde(default)]
    label: Option<String>,
}

// -----------------------------------------------------------------------------
// DaemonState `/epsilon/pair/1` Acceptor & RPC Handlers
// -----------------------------------------------------------------------------

impl DaemonState {
    /// Spawn the background `/epsilon/pair/1` stream acceptor draining
    /// [`IrohBusTransport::take_pair_stream_rx`].
    pub(crate) fn spawn_iroh_pair_stream_acceptor(
        self: &Arc<Self>,
        transport: Arc<IrohBusTransport>,
    ) {
        if self.is_draining() {
            return;
        }
        let mut slot = self
            .iroh_pair_stream_acceptor_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        *slot = None;

        let weak_state = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let Some(mut rx) = transport.take_pair_stream_rx().await else {
                return;
            };
            let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_PAIR_HANDLERS));
            let mut active: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    maybe_stream = rx.recv() => {
                        let Some(stream) = maybe_stream else {
                            break;
                        };
                        let Some(state) = weak_state.upgrade() else {
                            break;
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            warn!(
                                "dropping inbound /epsilon/pair/1 stream from '{}': handler limit reached",
                                stream.peer_id
                            );
                            stream.close(2, b"pair handler limit");
                            continue;
                        };
                        active.spawn(async move {
                            let _permit = permit;
                            state.handle_inbound_pair_stream(stream).await;
                        });
                    }
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                }
            }
            active.abort_all();
            while active.join_next().await.is_some() {}
        });
        *slot = Some(handle);
    }

    async fn handle_inbound_pair_stream(self: Arc<Self>, mut stream: InboundPairStream) {
        let verified_peer_id = stream.peer_id.clone();

        // 1. Read bounded PairV3JoinRequest.
        let req: PairV3JoinRequest =
            match read_pair_frame_with_timeout(&mut stream.recv, PAIR_FRAME_IO_TIMEOUT).await {
                Ok(r) => r,
                Err(err) => {
                    debug!("closing /epsilon/pair/1 stream from '{verified_peer_id}': {err}");
                    let _ = write_pair_frame(
                        &mut stream.send,
                        &HostStep2Frame::Rejected {
                            reason: "invalid pairing request frame".to_owned(),
                        },
                    )
                    .await;
                    let _ = stream.send.finish();
                    stream.close(1, b"invalid pair request");
                    return;
                }
            };

        let host_nonce = match random_hex_bytes(PAIR_V3_NONCE_BYTES) {
            Ok(n) => n,
            Err(err) => {
                warn!("pair host nonce generation failed: {err}");
                stream.close(2, b"internal error");
                return;
            }
        };

        // 2. Authenticate joiner proof MAC & bind session -> AwaitingSasConfirm.
        let now_ms = self.clock().now_ms();
        let (ack, rx) = {
            let controller = self.pairing_controller();
            let mut mgr = controller.manager.lock().await;
            let (ack, _status) =
                match mgr.accept_join_request(&req, &verified_peer_id, host_nonce, now_ms) {
                    Ok(pair) => pair,
                    Err(err) => {
                        let reason = err.to_string();
                        drop(mgr);
                        let _ = write_pair_frame(
                            &mut stream.send,
                            &HostStep2Frame::Rejected { reason },
                        )
                        .await;
                        let _ = stream.send.finish();
                        let mut drain = [0u8; 1];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            stream.recv.read(&mut drain),
                        )
                        .await;
                        stream.close(1, b"pairing rejected");
                        return;
                    }
                };
            let (tx, rx) = oneshot::channel::<PairV3Completion>();
            controller
                .waiters
                .lock()
                .await
                .insert(ack.session_id.clone(), tx);
            (ack, rx)
        };

        let session_id = ack.session_id.clone();
        let remaining_ms = ack.expires_at_ms.saturating_sub(self.clock().now_ms());

        // 3. Send mutual HostChallengeAck so joiner displays the matching 6-digit SAS.
        if let Err(err) =
            write_pair_frame(&mut stream.send, &HostStep2Frame::ChallengeAck(ack)).await
        {
            debug!("failed sending HostChallengeAck for session '{session_id}': {err}");
            let controller = self.pairing_controller();
            controller.waiters.lock().await.remove(&session_id);
            controller.manager.lock().await.mark_failed(
                &session_id,
                "joiner disconnected before SAS confirm".to_owned(),
            );
            stream.close(2, b"write ack failed");
            return;
        }

        // 4. Wait until owner calls mesh.pair.confirm / mesh.pair.cancel or session TTL expires.
        let completion = match tokio::time::timeout(Duration::from_millis(remaining_ms), rx).await {
            Ok(Ok(comp)) => comp,
            Ok(Err(_)) => PairV3Completion::Rejected {
                reason: "pairing session closed".to_owned(),
            },
            Err(_) => {
                let controller = self.pairing_controller();
                controller.waiters.lock().await.remove(&session_id);
                controller
                    .manager
                    .lock()
                    .await
                    .prune_expired(self.clock().now_ms());
                PairV3Completion::Rejected {
                    reason: "pairing session expired".to_owned(),
                }
            }
        };

        // 5. Deliver final Approved / Rejected frame and close cleanly.
        let _ = write_pair_frame(&mut stream.send, &completion).await;
        let _ = stream.send.finish();
        // Briefly await client EOF/FIN so QUIC delivers the final stream bytes before close.
        let mut drain = [0u8; 1];
        let _ =
            tokio::time::timeout(Duration::from_millis(500), stream.recv.read(&mut drain)).await;
        stream.close(0, b"pairing complete");
    }

    pub(crate) async fn rpc_mesh_pair_start(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshPairStartParams = parse_params(params)?;
        let ttl_ms = params.ttl_ms.unwrap_or(DEFAULT_PAIR_V3_TTL_MS);
        if ttl_ms == 0 || ttl_ms > MAX_PAIR_V3_TTL_MS {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("ttl_ms must be 1..={MAX_PAIR_V3_TTL_MS}"),
            ));
        }
        let trust_tier = params.trust_tier.unwrap_or(NodeTrustTier::OwnerDevice);
        if let Some(ref lbl) = params.label {
            validate_pair_node_label(lbl)
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;
        }
        for slug in &params.allowed_projects {
            ProjectSlug::parse(slug.as_str())
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;
        }
        let allow_loopback_http = self.allow_loopback_relay_http();
        if let Some(ref relay) = params.relay_url {
            validate_http_relay_url(relay)
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;
        }
        if let Some(ref failover) = params.failover_relay_url {
            validate_http_relay_url(failover)
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;
        }
        let validated_pwa_override = match params.pwa_url.as_deref() {
            Some(raw) => Some(
                epsilon_coord::validate_discovered_coord_origin(raw, allow_loopback_http)
                    .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?,
            ),
            None => None,
        };
        let cert_ttl_ms = params.cert_ttl_ms.unwrap_or(match trust_tier {
            NodeTrustTier::EphemeralVm => DEFAULT_PAIR_V3_EPHEMERAL_CERT_TTL_MS,
            NodeTrustTier::OwnerDevice | NodeTrustTier::DevServer => DEFAULT_PAIR_V3_CERT_TTL_MS,
        });
        validate_ttl_rpc(cert_ttl_ms)?;

        let _mesh_guard = self.mesh_lock().lock().await;
        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let host_peer_id = bus_key.peer_id();
        drop(bus_key);

        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();
        let (has_ca, local_cert, peer_store) = tokio::task::spawn_blocking(
            move || -> CoreResult<(bool, SignedNodeCert, PeerStore)> {
                ensure_non_symlink_dir(&mesh_dir)?;
                let has_ca = path_exists_no_symlink(&ca_key_path)?;
                let local_cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir,
                    &node_cert_path,
                    MAX_MESH_JSON_BYTES,
                )?
                .ok_or_else(|| {
                    CoreError::InvalidState(
                        "personal mesh is not initialized on this node (run `epsilon mesh init` first)"
                            .to_owned(),
                    )
                })?;
                let store = read_private_json::<PeerStore>(
                    &mesh_dir,
                    &peers_path,
                    MAX_MESH_JSON_BYTES,
                )?
                .unwrap_or_default();
                Ok((has_ca, local_cert, store))
            },
        )
        .await
        .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, format!("mesh read panicked: {e}")))?
        .map_err(map_core_err)?;

        if !has_ca {
            if !local_cert.claims.can_enroll_ephemeral {
                return Err(map_core_err(CoreError::InvalidState(
                    "this node is neither a Personal Mesh Root CA nor an authorized ephemeral delegate"
                        .to_owned(),
                )));
            }
            if trust_tier != NodeTrustTier::EphemeralVm {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "delegated node without Root CA can only pair `ephemeral_vm` peers",
                ));
            }
        }

        let tunnel_key = self.load_or_generate_tunnel_x25519_key().await?;
        let tunnel_x25519_pubkey_hex = tunnel_key.public_key_hex();
        let relay_slot_id =
            crate::mesh_rpc::derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes());
        drop(tunnel_key);
        let loopback_ws_port = self.loopback_ws_port();

        if let Some(ref mode_str) = params.mode {
            match mode_str.as_str() {
                "web" => {
                    let slot_id = crate::web_pairing::generate_web_slot_id(self);
                    let pin = crate::web_pairing::generate_web_pin(self);
                    let pin_display = crate::web_pairing::format_pin_display(pin.as_str());
                    let scalar_entropy = crate::web_pairing::fill_rng_64(self);
                    let now_ms = self.clock().now_ms();
                    let status = {
                        let mut web_mgr = self
                            .pairing_controller()
                            .web_sessions
                            .lock()
                            .expect("web_sessions lock poisoned");
                        web_mgr
                            .create_session(
                                crate::web_pairing::WebPairSessionConfig {
                                    slot_id: slot_id.clone(),
                                    pin: pin.clone(),
                                    scalar_entropy,
                                    host_peer_id: host_peer_id.clone(),
                                    trust_tier,
                                    can_enroll_ephemeral: params.can_enroll_ephemeral,
                                    allowed_projects: params.allowed_projects,
                                    cert_ttl_ms,
                                    label_override: params.label,
                                    ttl_ms,
                                },
                                now_ms,
                            )
                            .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?
                    };
                    let infra_cfg = self.load_mesh_infra_config_async().await.ok().flatten();
                    let effective_relay_url = params
                        .relay_url
                        .clone()
                        .or_else(|| infra_cfg.as_ref().and_then(|c| c.coords.first().cloned()));
                    let effective_failover_relay_url = params
                        .failover_relay_url
                        .clone()
                        .or_else(|| infra_cfg.as_ref().and_then(|c| c.coords.get(1).cloned()));
                    let effective_pwa_url = validated_pwa_override
                        .or_else(|| infra_cfg.as_ref().and_then(|c| c.pwa_url.clone()));
                    let mut effective_coords: Vec<String> = Vec::new();
                    if let Some(ref primary) = effective_relay_url {
                        effective_coords.push(primary.clone());
                    }
                    if let Some(ref failover) = effective_failover_relay_url
                        && !effective_coords.contains(failover)
                    {
                        effective_coords.push(failover.clone());
                    }

                    let invite_uri = crate::web_pairing::format_web_pairing_uri(
                        &slot_id,
                        pin.as_str(),
                        &tunnel_x25519_pubkey_hex,
                        &relay_slot_id,
                        loopback_ws_port,
                        effective_relay_url.as_deref(),
                        effective_failover_relay_url.as_deref(),
                        effective_pwa_url.as_deref(),
                    );
                    return Ok(json!({
                        "session_id": slot_id,
                        "slot_id": slot_id,
                        "mode": "web",
                        "pin": pin.as_str(),
                        "pin_display": pin_display,
                        "invite_uri": invite_uri,
                        "pairing_uri": invite_uri,
                        "tunnel_x25519_pubkey_hex": tunnel_x25519_pubkey_hex,
                        "relay_slot_id": relay_slot_id,
                        "loopback_ws_port": loopback_ws_port,
                        "expires_at_ms": status.expires_at_ms,
                        "ttl_ms": ttl_ms,
                        "host_peer_id": host_peer_id,
                        "trust_tier": trust_tier,
                        "relay_url": effective_relay_url,
                        "failover_relay_url": effective_failover_relay_url,
                        "pwa_url": effective_pwa_url,
                        "coords": effective_coords,
                        "state": status.state,
                    }));
                }
                "iroh" => {}
                other => {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("unsupported pairing mode '{other}' (expected 'iroh' or 'web')"),
                    ));
                }
            }
        }

        let mesh_ca_pub = local_cert
            .root_ca_public_key_hex()
            .ok_or_else(|| {
                map_core_err(CoreError::InvalidState(
                    "local node certificate has invalid delegation chain".to_owned(),
                ))
            })?
            .to_owned();

        let mut authz = MeshNodeAuthorizer::new(mesh_ca_pub);
        peer_store.sync_revocations_to(&mut authz);
        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(local_cert.clone()))
            .await
            .map_err(map_core_err)?;
        register_active_peers_on_transport(&transport, &peer_store);
        let _ = transport.wait_online(IROH_ONLINE_WAIT_TIMEOUT).await;

        let direct_addrs = format_bound_addrs(&transport);
        let relay_url = params.relay_url.or_else(|| transport.local_relay_url());

        let session_id = random_hex_bytes(PAIR_V3_SESSION_ID_BYTES)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e))?;
        let ephemeral_secret =
            random_secret_32().map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e))?;
        let secret_hex = Zeroizing::new(hex_encode_lower(&*ephemeral_secret));

        let now_ms = self.clock().now_ms();
        let status = {
            let mut mgr = self.pairing_controller().manager.lock().await;
            mgr.create_session(
                PairV3SessionConfig {
                    session_id: session_id.clone(),
                    host_peer_id: host_peer_id.clone(),
                    ephemeral_secret,
                    trust_tier,
                    can_enroll_ephemeral: params.can_enroll_ephemeral,
                    allowed_projects: params.allowed_projects,
                    cert_ttl_ms,
                    label_override: params.label,
                    ttl_ms,
                },
                now_ms,
            )
            .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?
        };

        let payload = PairV3Payload {
            v: PAIRING_V3_VERSION,
            host_peer_id: host_peer_id.clone(),
            direct_addrs: direct_addrs.clone(),
            relay_url: relay_url.clone(),
            session_id: session_id.clone(),
            ephemeral_secret: secret_hex.to_string(),
            expires_at_ms: status.expires_at_ms,
            node_label: Some(local_cert.claims.label.clone()),
        };
        let uri = format_pairing_uri_v3(&payload)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))?;

        let qr_svg = if params.include_qr_svg {
            let qr = QrCode::encode_auto(uri.expose_uri().as_bytes())
                .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))?;
            Some(qr.to_svg(DEFAULT_QR_QUIET_ZONE))
        } else {
            None
        };
        let qr_utf8 = if params.include_qr_utf8 {
            let qr = QrCode::encode_auto(uri.expose_uri().as_bytes())
                .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))?;
            Some(qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE))
        } else {
            None
        };

        let mut resp = json!({
            "session_id": session_id,
            "pairing_uri": uri.expose_uri(),
            "tunnel_x25519_pubkey_hex": tunnel_x25519_pubkey_hex,
            "relay_slot_id": relay_slot_id,
            "loopback_ws_port": loopback_ws_port,
            "expires_at_ms": status.expires_at_ms,
            "ttl_ms": ttl_ms,
            "host_peer_id": host_peer_id,
            "trust_tier": trust_tier,
            "direct_addrs": direct_addrs,
            "relay_url": relay_url,
            "state": status.state,
        });
        if let Some(svg) = qr_svg {
            resp["qr_svg"] = Value::String(svg);
        }
        if let Some(utf8) = qr_utf8 {
            resp["qr_utf8"] = Value::String(utf8);
        }
        Ok(resp)
    }

    pub(crate) async fn rpc_mesh_pair_status(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshPairStatusParams = parse_params(params)?;
        let now_ms = self.clock().now_ms();
        let controller = self.pairing_controller();
        let mut mgr = controller.manager.lock().await;
        let expired_ids = mgr.prune_expired(now_ms);
        if !expired_ids.is_empty() {
            let mut waiters = controller.waiters.lock().await;
            for eid in expired_ids {
                if let Some(tx) = waiters.remove(&eid) {
                    let _ = tx.send(PairV3Completion::Rejected {
                        reason: "pairing session expired".to_owned(),
                    });
                }
            }
        }

        if let Some(ref sid) = params.session_id {
            if let Some(status) = mgr.status(sid, now_ms) {
                return serde_json::to_value(status).map_err(|e| {
                    RpcError::new(RpcError::INTERNAL_ERROR, format!("serialize status: {e}"))
                });
            }
            drop(mgr);
            let mut web_mgr = controller
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned");
            if let Some(web_status) = web_mgr.status(sid, now_ms) {
                return serde_json::to_value(web_status).map_err(|e| {
                    RpcError::new(RpcError::INTERNAL_ERROR, format!("serialize status: {e}"))
                });
            }
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("unknown pairing session_id '{sid}'"),
            ));
        }

        let mut sessions: Vec<Value> = mgr
            .list_statuses(now_ms)
            .into_iter()
            .filter_map(|s| serde_json::to_value(s).ok())
            .collect();
        drop(mgr);
        let mut web_mgr = controller
            .web_sessions
            .lock()
            .expect("web_sessions lock poisoned");
        for ws in web_mgr.list_statuses(now_ms) {
            if let Ok(v) = serde_json::to_value(ws) {
                sessions.push(v);
            }
        }
        Ok(json!({ "sessions": sessions }))
    }

    pub(crate) async fn rpc_mesh_pair_confirm(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshPairConfirmParams = parse_params(params)?;
        if let Some(ref lbl) = params.label {
            validate_pair_node_label(lbl)
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;
        }
        let now_ms = self.clock().now_ms();
        let controller = self.pairing_controller();

        // Check whether this session belongs to the SPAKE2 web pairing manager first.
        let is_web_session = {
            let web_mgr = controller
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned");
            web_mgr.contains_session(&params.session_id)
        };
        if is_web_session {
            let outcome = {
                let mut web_mgr = controller
                    .web_sessions
                    .lock()
                    .expect("web_sessions lock poisoned");
                web_mgr
                    .confirm_session(
                        &params.session_id,
                        params.confirm,
                        params.sas_code.as_deref(),
                        params.expected_origin.as_deref(),
                        params.label.as_deref(),
                        now_ms,
                    )
                    .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?
            };
            return match outcome {
                crate::web_pairing::WebPairConfirmOutcome::Rejected {
                    status,
                    completion_tx,
                    reason,
                } => {
                    if let Some(tx) = completion_tx {
                        let _ = tx.send(crate::web_pairing::WebPairCompletion::Rejected { reason });
                    }
                    Ok(json!({
                        "confirmed": false,
                        "mode": "web",
                        "status": status,
                    }))
                }
                crate::web_pairing::WebPairConfirmOutcome::Approved(approved) => {
                    crate::web_pairing::finalize_approved_web_pairing(self, *approved).await
                }
            };
        }

        // Atomically transition the session state and take ownership of the waiting stream
        // ONLY when `confirm_sas` actually leaves `AwaitingSasConfirm` or burns the session.
        let (outcome, taken_waiter) = {
            let mut mgr = controller.manager.lock().await;
            match mgr.confirm_sas(
                &params.session_id,
                params.confirm,
                params.sas_code.as_deref(),
                params.label.as_deref(),
                now_ms,
            ) {
                Ok(out) => {
                    let waiter = controller.waiters.lock().await.remove(&params.session_id);
                    (out, waiter)
                }
                Err(err) => {
                    let reason = err.to_string();
                    let burned = !mgr.is_active(&params.session_id);
                    let waiter = if burned {
                        controller.waiters.lock().await.remove(&params.session_id)
                    } else {
                        None
                    };
                    drop(mgr);
                    if let Some(tx) = waiter {
                        let _ = tx.send(PairV3Completion::Rejected {
                            reason: reason.clone(),
                        });
                    }
                    return Err(RpcError::new(RpcError::INVALID_PARAMS, reason));
                }
            }
        };

        match outcome {
            PairV3ConfirmOutcome::Rejected { session_id, reason } => {
                if let Some(tx) = taken_waiter {
                    let _ = tx.send(PairV3Completion::Rejected { reason });
                }
                let status = controller
                    .manager
                    .lock()
                    .await
                    .status(&session_id, self.clock().now_ms());
                Ok(json!({
                    "confirmed": false,
                    "status": status,
                }))
            }
            PairV3ConfirmOutcome::Approved {
                session_id,
                joiner_peer_id,
                label,
                trust_tier,
                can_enroll_ephemeral,
                allowed_projects,
                cert_ttl_ms,
            } => {
                let mint_res = self
                    .mint_and_enroll_pair_v3_peer(
                        &joiner_peer_id,
                        &label,
                        trust_tier,
                        can_enroll_ephemeral,
                        allowed_projects,
                        cert_ttl_ms,
                    )
                    .await;
                match mint_res {
                    Ok((bundle, peer_record)) => {
                        let delivered = match taken_waiter {
                            Some(tx) => tx
                                .send(PairV3Completion::Approved {
                                    bundle: Box::new(bundle),
                                })
                                .is_ok(),
                            None => false,
                        };
                        let status = controller.manager.lock().await.mark_completed(&session_id);
                        Ok(json!({
                            "confirmed": true,
                            "delivered": delivered,
                            "status": status,
                            "peer": peer_record,
                        }))
                    }
                    Err(err) => {
                        let reason = err.message.clone();
                        if let Some(tx) = taken_waiter {
                            let _ = tx.send(PairV3Completion::Rejected {
                                reason: reason.clone(),
                            });
                        }
                        controller
                            .manager
                            .lock()
                            .await
                            .mark_failed(&session_id, reason);
                        Err(err)
                    }
                }
            }
        }
    }

    pub(crate) async fn rpc_mesh_pair_cancel(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshPairCancelParams = parse_params(params)?;
        let now_ms = self.clock().now_ms();
        let controller = self.pairing_controller();

        let is_web_session = {
            let web_mgr = controller
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned");
            web_mgr.contains_session(&params.session_id)
        };
        if is_web_session {
            let (status, tx) = controller
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned")
                .cancel_session(&params.session_id, now_ms)
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;
            if let Some(tx) = tx {
                let _ = tx.send(crate::web_pairing::WebPairCompletion::Rejected {
                    reason: "cancelled by host".to_owned(),
                });
            }
            return serde_json::to_value(status).map_err(|e| {
                RpcError::new(RpcError::INTERNAL_ERROR, format!("serialize status: {e}"))
            });
        }

        let status = controller
            .manager
            .lock()
            .await
            .cancel_session(&params.session_id, now_ms)
            .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;

        if let Some(tx) = controller.waiters.lock().await.remove(&params.session_id) {
            let _ = tx.send(PairV3Completion::Rejected {
                reason: "cancelled by host".to_owned(),
            });
        }

        serde_json::to_value(status)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, format!("serialize status: {e}")))
    }

    /// Daemon-driven joiner RPC (`mesh.pair.join`): connects to a host over `/epsilon/pair/1`
    /// using an `epsilon-pair://v3#...` URI, persists the issued `SignedNodeCert` + host peer,
    /// and boots the live mesh transport.
    pub(crate) async fn rpc_mesh_pair_join(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshPairJoinParams = parse_params(params)?;
        if let Some(ref lbl) = params.label {
            validate_pair_node_label(lbl)
                .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;
        }

        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let now_ms = self.clock().now_ms();
        let relay_config = self.config().iroh_relay_config.clone();

        let joined = execute_pair_v3_join(
            &params.uri,
            &bus_key,
            params.label,
            &relay_config,
            now_ms,
            |_sas, _ack| {},
        )
        .await
        .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;
        drop(bus_key);

        let result = self
            .apply_pair_v3_issued_bundle(&joined.bundle, &joined.host_peer_id)
            .await?;
        Ok(json!({
            "paired": true,
            "sas_code": joined.sas_code,
            "sas_display": format_sas_display(&joined.sas_code),
            "peer_id": result.local_peer_id,
            "host_peer_id": joined.bundle.host_peer_id,
            "host_label": joined.bundle.host_label,
            "trust_tier": joined.bundle.issued_cert.claims.trust_tier,
            "cert_expires_at_ms": joined.bundle.issued_cert.claims.expires_at_ms,
            "bound_addrs": result.bound_addrs,
        }))
    }

    /// Returns `true` if any owner-initiated web SPAKE2 pairing session is currently active.
    pub async fn has_active_web_pairing(&self) -> bool {
        let now_ms = self.clock().now_ms();
        let mut web_mgr = self
            .pairing_controller()
            .web_sessions
            .lock()
            .expect("web_sessions lock poisoned");
        web_mgr.has_active_session(now_ms)
    }

    async fn mint_and_enroll_pair_v3_peer(
        self: &Arc<Self>,
        joiner_peer_id: &PeerId,
        label: &str,
        trust_tier: NodeTrustTier,
        can_enroll_ephemeral: bool,
        allowed_projects: Vec<ProjectSlug>,
        cert_ttl_ms: u64,
    ) -> Result<(PairV3IssuedBundle, PeerRecord), RpcError> {
        self.mint_and_enroll_pair_peer_with_metadata(
            joiner_peer_id,
            label,
            trust_tier,
            can_enroll_ephemeral,
            allowed_projects,
            cert_ttl_ms,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn mint_and_enroll_pair_peer_with_metadata(
        self: &Arc<Self>,
        joiner_peer_id: &PeerId,
        label: &str,
        trust_tier: NodeTrustTier,
        can_enroll_ephemeral: bool,
        allowed_projects: Vec<ProjectSlug>,
        cert_ttl_ms: u64,
        bound_origin: Option<String>,
        tunnel_x25519_pubkey_hex: Option<String>,
    ) -> Result<(PairV3IssuedBundle, PeerRecord), RpcError> {
        let _mesh_guard = self.mesh_lock().lock().await;
        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let host_peer_id = bus_key.peer_id();

        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let now_ms = self.clock().now_ms();
        let cert_id = generate_mesh_cert_id()?;

        let mesh_dir_r = mesh_dir.clone();
        let ca_path_r = ca_key_path.clone();
        let node_cert_r = node_cert_path.clone();
        let peers_r = peers_path.clone();
        let (has_ca, local_cert, mut peer_store) = tokio::task::spawn_blocking(
            move || -> CoreResult<(bool, SignedNodeCert, PeerStore)> {
                ensure_non_symlink_dir(&mesh_dir_r)?;
                let has_ca = path_exists_no_symlink(&ca_path_r)?;
                let local_cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir_r,
                    &node_cert_r,
                    MAX_MESH_JSON_BYTES,
                )?
                .ok_or_else(|| {
                    CoreError::InvalidState("personal mesh is not initialized".to_owned())
                })?;
                let store =
                    read_private_json::<PeerStore>(&mesh_dir_r, &peers_r, MAX_MESH_JSON_BYTES)?
                        .unwrap_or_default();
                Ok((has_ca, local_cert, store))
            },
        )
        .await
        .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, format!("mesh read panicked: {e}")))?
        .map_err(map_core_err)?;

        if peer_store.is_peer_revoked(joiner_peer_id) {
            return Err(map_core_err(CoreError::InvalidState(format!(
                "refusing to enroll revoked peer '{joiner_peer_id}'"
            ))));
        }

        let mesh_ca_pub = local_cert
            .root_ca_public_key_hex()
            .ok_or_else(|| {
                map_core_err(CoreError::InvalidState(
                    "local node certificate has invalid delegation chain".to_owned(),
                ))
            })?
            .to_owned();

        let issued_cert = if has_ca {
            let expires_at_ms = now_ms.checked_add(cert_ttl_ms).ok_or_else(|| {
                RpcError::new(RpcError::INVALID_PARAMS, "cert_ttl_ms overflowed u64")
            })?;
            let expected_ca_pub = mesh_ca_pub.clone();
            let ca_path = ca_key_path.clone();
            let claims = NodeCertClaims {
                cert_id,
                peer_id: joiner_peer_id.clone(),
                label: label.to_owned(),
                trust_tier,
                can_enroll_ephemeral,
                allowed_projects,
                issued_at_ms: now_ms,
                expires_at_ms,
                delegation_depth: 0,
                issuer_cert_id: None,
            };
            tokio::task::spawn_blocking(move || -> CoreResult<SignedNodeCert> {
                let ca_keypair = Ed25519KeyPair::load_from_file(&ca_path)?;
                let loaded_pub = ca_keypair.public_key_hex();
                if !constant_time_eq(loaded_pub.as_bytes(), expected_ca_pub.as_bytes()) {
                    return Err(CoreError::InvalidState(
                        "persisted ca.key public key does not match local Root CA".to_owned(),
                    ));
                }
                let cert = issue_root_node_cert(claims, &ca_keypair)?;
                drop(ca_keypair);
                Ok(cert)
            })
            .await
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, format!("CA sign panicked: {e}")))?
            .map_err(map_core_err)?
        } else {
            let clamped_expires = now_ms
                .saturating_add(cert_ttl_ms)
                .min(local_cert.claims.expires_at_ms);
            let claims = NodeCertClaims {
                cert_id,
                peer_id: joiner_peer_id.clone(),
                label: label.to_owned(),
                trust_tier,
                can_enroll_ephemeral,
                allowed_projects,
                issued_at_ms: now_ms,
                expires_at_ms: clamped_expires,
                delegation_depth: 1,
                issuer_cert_id: Some(local_cert.claims.cert_id.clone()),
            };
            issue_delegated_ephemeral_cert(
                claims,
                &local_cert,
                &bus_key,
                &mesh_ca_pub,
                now_ms,
                &Ed25519Verifier,
            )
            .map_err(map_core_err)?
        };
        drop(bus_key);

        let peer_record = PeerRecord {
            peer_id: issued_cert.claims.peer_id.clone(),
            label: issued_cert.claims.label.clone(),
            trust_tier: issued_cert.claims.trust_tier,
            can_enroll_ephemeral: issued_cert.claims.can_enroll_ephemeral,
            cert: issued_cert.clone(),
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: NodeCapabilities {
                can_enroll_ephemeral: issued_cert.claims.can_enroll_ephemeral,
                ..NodeCapabilities::default()
            },
            revoked: false,
            enrolled_by_cert_id: issued_cert.claims.issuer_cert_id.clone(),
            paired_at_ms: now_ms,
            last_seen_ms: None,
            bound_origin,
            tunnel_x25519_pubkey_hex,
            webauthn_credential: None,
        };
        peer_store
            .upsert_peer(peer_record.clone())
            .map_err(map_core_err)?;

        let store_to_save = peer_store.clone();
        tokio::task::spawn_blocking(move || {
            write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)
        })
        .await
        .map_err(|e| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("peers save panicked: {e}"),
            )
        })?
        .map_err(map_core_err)?;

        let mut authz = MeshNodeAuthorizer::new(mesh_ca_pub.clone());
        peer_store.sync_revocations_to(&mut authz);
        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(local_cert.clone()))
            .await
            .map_err(map_core_err)?;
        register_active_peers_on_transport(&transport, &peer_store);

        let host_direct_addrs = format_bound_addrs(&transport);
        let host_relay_url = transport.local_relay_url();
        // Never disclose mesh-wide Rendezvous `/v2` credentials to EphemeralVm joiners.
        let (rendezvous_url, rendezvous_key_hex) = if trust_tier == NodeTrustTier::EphemeralVm {
            (None, None)
        } else {
            match self.load_rendezvous_v2_credentials().await {
                Ok(Some((u, k))) => (Some(u), Some(k.to_string())),
                _ => (None, None),
            }
        };

        let bundle = PairV3IssuedBundle {
            mesh_ca_public_key_hex: mesh_ca_pub,
            issued_cert,
            host_peer_id,
            host_label: local_cert.claims.label.clone(),
            host_cert: local_cert,
            host_direct_addrs,
            host_relay_url,
            rendezvous_url,
            rendezvous_key_hex,
        };
        Ok((bundle, peer_record))
    }

    /// Persist a cryptographically verified [`PairV3IssuedBundle`] onto this joiner daemon
    /// (`node.cert.json` + `peers.json`) and boot the live `iroh` transport.
    pub(crate) async fn apply_pair_v3_issued_bundle(
        self: &Arc<Self>,
        bundle: &PairV3IssuedBundle,
        expected_host_peer_id: &PeerId,
    ) -> Result<AppliedPairV3Bundle, RpcError> {
        let _mesh_guard = self.mesh_lock().lock().await;
        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = bus_key.peer_id();
        drop(bus_key);

        let now_ms = self.clock().now_ms();
        verify_pair_v3_issued_bundle(bundle, &local_peer_id, expected_host_peer_id, now_ms)
            .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e))?;

        let mesh_dir = self.mesh_dir();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let host_record = PeerRecord {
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
            paired_at_ms: now_ms,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        };

        let issued_cert = bundle.issued_cert.clone();
        let peer_store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
            ensure_non_symlink_dir(&mesh_dir)?;
            let mut store =
                read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                    .unwrap_or_default();
            store.upsert_peer(host_record)?;
            write_private_json_atomic(&mesh_dir, &node_cert_path, &issued_cert)?;
            write_private_json_atomic(&mesh_dir, &peers_path, &store)?;
            Ok(store)
        })
        .await
        .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, format!("mesh save panicked: {e}")))?
        .map_err(map_core_err)?;

        let mut authz = MeshNodeAuthorizer::new(bundle.mesh_ca_public_key_hex.clone());
        peer_store.sync_revocations_to(&mut authz);
        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(bundle.issued_cert.clone()))
            .await
            .map_err(map_core_err)?;
        register_active_peers_on_transport(&transport, &peer_store);
        let bound_addrs = format_bound_addrs(&transport);

        Ok(AppliedPairV3Bundle {
            local_peer_id,
            bound_addrs,
        })
    }
}

pub(crate) struct AppliedPairV3Bundle {
    pub(crate) local_peer_id: PeerId,
    pub(crate) bound_addrs: Vec<String>,
}

/// Strictly verify every certificate, peer binding, and host metadata field inside a
/// [`PairV3IssuedBundle`] fail-closed.
pub fn verify_pair_v3_issued_bundle(
    bundle: &PairV3IssuedBundle,
    expected_joiner_peer_id: &PeerId,
    expected_host_peer_id: &PeerId,
    now_ms: u64,
) -> Result<(), String> {
    if !is_strict_lower_hex(&bundle.mesh_ca_public_key_hex, 64) {
        return Err(
            "invalid mesh_ca_public_key_hex in issued bundle: expected 64 lowercase hex characters"
                .to_owned(),
        );
    }
    if bundle.host_peer_id != *expected_host_peer_id {
        return Err("bundle host_peer_id does not match authenticated pairing host".to_owned());
    }
    if bundle.issued_cert.claims.peer_id != *expected_joiner_peer_id {
        return Err("issued_cert peer_id does not match local joiner identity".to_owned());
    }
    if bundle.host_cert.claims.peer_id != bundle.host_peer_id {
        return Err("host_cert peer_id does not match host_peer_id".to_owned());
    }
    validate_pair_node_label(&bundle.host_label)
        .map_err(|e| format!("invalid host_label in issued bundle: {e}"))?;
    if bundle.host_direct_addrs.len() > MAX_CONTACT_DIRECT_ADDRS {
        return Err(format!(
            "too many host_direct_addrs in issued bundle ({} > {MAX_CONTACT_DIRECT_ADDRS})",
            bundle.host_direct_addrs.len()
        ));
    }
    for addr in &bundle.host_direct_addrs {
        validate_pair_direct_addr(addr)
            .map_err(|e| format!("invalid host_direct_addr in issued bundle: {e}"))?;
    }
    if let Some(ref relay_url) = bundle.host_relay_url {
        validate_pair_relay_hint(relay_url)
            .map_err(|e| format!("invalid host_relay_url in issued bundle: {e}"))?;
    }
    match (&bundle.rendezvous_url, &bundle.rendezvous_key_hex) {
        (None, None) => {}
        (Some(url), Some(key_hex)) => {
            normalize_rendezvous_v2_url(url)
                .map_err(|e| format!("invalid rendezvous_url in issued bundle: {e}"))?;
            if !is_strict_lower_hex(key_hex, 64) {
                return Err(
                    "invalid rendezvous_key_hex in issued bundle: expected 64 lowercase hex characters"
                        .to_owned(),
                );
            }
        }
        _ => {
            return Err(
                "issued bundle rendezvous_url and rendezvous_key_hex must either both be set or both omitted"
                    .to_owned(),
            );
        }
    }

    let authorizer = MeshNodeAuthorizer::new(bundle.mesh_ca_public_key_hex.clone());
    // Allow up to 5s of forward host clock skew on newly minted certs.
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
            expected_joiner_peer_id,
            verify_now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| format!("issued_cert verification failed: {e}"))?;
    authorizer
        .authorize(
            &bundle.host_cert,
            expected_host_peer_id,
            verify_now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| format!("host_cert verification failed: {e}"))?;
    Ok(())
}

fn compute_completion_now_ms(initial_now_ms: u64, elapsed: Duration) -> u64 {
    initial_now_ms.saturating_add(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

// -----------------------------------------------------------------------------
// Joiner Client Helper (`execute_pair_v3_join`)
// -----------------------------------------------------------------------------

/// Result of a completed `/epsilon/pair/1` joiner handshake.
#[derive(Debug)]
pub struct PairV3JoinResult {
    pub host_peer_id: PeerId,
    pub sas_code: String,
    pub bundle: PairV3IssuedBundle,
}

/// Connect to a host over `/epsilon/pair/1` using an `epsilon-pair://v3#...` URI, mutually
/// authenticate via HMAC-SHA256 proof MACs, compute and surface the 6-digit SAS via `on_sas`,
/// await host owner confirmation, and cryptographically verify the issued `SignedNodeCert`.
pub async fn execute_pair_v3_join<F>(
    uri: &str,
    joiner_keypair: &Ed25519KeyPair,
    joiner_label: Option<String>,
    relay_config: &RelayConfig,
    now_ms: u64,
    on_sas: F,
) -> Result<PairV3JoinResult, String>
where
    F: FnOnce(&str, &PairV3HostChallengeAck) + Send,
{
    let started = tokio::time::Instant::now();
    let payload = parse_pairing_uri_v3(uri).map_err(|e| e.to_string())?;
    if now_ms >= payload.expires_at_ms {
        return Err("pairing URI has already expired".to_owned());
    }
    if let Some(ref lbl) = joiner_label {
        validate_pair_node_label(lbl)?;
    }

    let joiner_peer_id = joiner_keypair.peer_id();
    if joiner_peer_id == payload.host_peer_id {
        return Err("refusing to pair node with itself".to_owned());
    }
    let secret = decode_pair_v3_secret(&payload.ephemeral_secret).map_err(|e| e.to_string())?;

    let direct_addrs: Vec<SocketAddr> = payload
        .direct_addrs
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();

    let (endpoint, conn, mut send, mut recv) = dial_pair_stream_ephemeral(
        joiner_keypair,
        &payload.host_peer_id,
        &direct_addrs,
        payload.relay_url.as_deref(),
        relay_config,
    )
    .await
    .map_err(|e| e.to_string())?;

    let run = async {
        // Verify QUIC TLS remote Ed25519 identity matches host_peer_id from URI.
        if conn.remote_id().to_string() != payload.host_peer_id.as_str() {
            return Err("connected QUIC remote_id does not match host_peer_id in URI".to_owned());
        }

        let joiner_nonce_hex = random_hex_bytes(PAIR_V3_NONCE_BYTES)?;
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
            joiner_label,
            joiner_nonce_hex: joiner_nonce_hex.clone(),
            proof_mac_hex,
        };
        write_pair_frame(&mut send, &req).await?;

        let step2: HostStep2Frame =
            read_pair_frame_with_timeout(&mut recv, PAIR_FRAME_IO_TIMEOUT).await?;
        let ack = match step2 {
            HostStep2Frame::ChallengeAck(ack) => ack,
            HostStep2Frame::Rejected { reason } => {
                let _ = send.finish();
                return Err(format!("host rejected pairing: {reason}"));
            }
        };
        ack.validate()?;
        if ack.session_id != payload.session_id || ack.host_peer_id != payload.host_peer_id {
            return Err("host challenge ack session_id or host_peer_id mismatch".to_owned());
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
            return Err("host mutual proof MAC verification failed".to_owned());
        }

        let sas_code = derive_pair_v3_sas(
            &payload.session_id,
            &payload.host_peer_id,
            &joiner_peer_id,
            &secret,
        );
        on_sas(&sas_code, &ack);

        let wait_ms = ack
            .expires_at_ms
            .saturating_sub(now_ms)
            .saturating_add(JOINER_COMPLETION_GRACE_MS)
            .min(MAX_PAIR_V3_TTL_MS + JOINER_COMPLETION_GRACE_MS);
        let completion: PairV3Completion =
            read_pair_frame_with_timeout(&mut recv, Duration::from_millis(wait_ms)).await?;

        let _ = send.finish();
        match completion {
            PairV3Completion::Approved { bundle } => {
                let completion_now_ms = compute_completion_now_ms(now_ms, started.elapsed());
                verify_pair_v3_issued_bundle(
                    &bundle,
                    &joiner_peer_id,
                    &payload.host_peer_id,
                    completion_now_ms,
                )?;
                Ok(PairV3JoinResult {
                    host_peer_id: payload.host_peer_id.clone(),
                    sas_code,
                    bundle: *bundle,
                })
            }
            PairV3Completion::Rejected { reason } => {
                Err(format!("pairing rejected by host: {reason}"))
            }
        }
    }
    .await;

    conn.close(0u32.into(), b"done");
    endpoint.close().await;
    run
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DaemonConfig, SystemClock};
    use epsilon_bus::Clock;
    use epsilon_proto::{PairV3SessionState, PairV3SessionStatus};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tempfile::TempDir;

    struct ControllableClock(AtomicU64);

    impl ControllableClock {
        fn new(initial_ms: u64) -> Self {
            Self(AtomicU64::new(initial_ms))
        }

        fn advance_ms(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::SeqCst);
        }
    }

    impl Clock for ControllableClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    async fn spawn_test_host(clock: Arc<dyn Clock>) -> (TempDir, Arc<DaemonState>) {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("host-home");
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
            .with_enable_iroh_inbound_supervisor(true);
        let (state, _exit_rx) = DaemonState::initialize(cfg)
            .await
            .expect("initialize host DaemonState");
        let _ = state
            .rpc_mesh_init(json!({ "label": "host-laptop" }))
            .await
            .expect("mesh.init");
        (tmp, state)
    }

    async fn wait_for_awaiting_sas(
        state: &Arc<DaemonState>,
        session_id: &str,
    ) -> PairV3SessionStatus {
        for _ in 0..100 {
            let val = state
                .rpc_mesh_pair_status(json!({ "session_id": session_id }))
                .await
                .expect("mesh.pair.status");
            let st: PairV3SessionStatus = serde_json::from_value(val).expect("parse status");
            if st.state == PairV3SessionState::AwaitingSasConfirm {
                return st;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for session '{session_id}' to reach AwaitingSasConfirm");
    }

    #[tokio::test]
    async fn e2e_pair_v3_happy_path_matching_sas_cert_enrollment_and_replay_rejection() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let (_tmp, host) = spawn_test_host(Arc::clone(&clock)).await;

        let started = host
            .rpc_mesh_pair_start(json!({
                "ttl_ms": 60_000,
                "trust_tier": "owner_device",
                "include_qr_svg": true,
                "include_qr_utf8": true,
            }))
            .await
            .expect("mesh.pair.start");

        let session_id = started["session_id"].as_str().unwrap().to_owned();
        let pairing_uri = started["pairing_uri"].as_str().unwrap().to_owned();
        assert!(pairing_uri.starts_with("epsilon-pair://v3#"));
        assert!(
            started["qr_svg"]
                .as_str()
                .unwrap()
                .starts_with("<svg class=\"eps-pair-qr\"")
        );
        assert!(started["qr_utf8"].as_str().unwrap().contains('█'));

        let parsed_payload = parse_pairing_uri_v3(&pairing_uri).expect("parse v3 URI");
        let raw_secret_hex = parsed_payload.ephemeral_secret.clone();

        let joiner_key = Ed25519KeyPair::try_generate().expect("joiner keypair");
        let joiner_peer_id = joiner_key.peer_id();
        let (sas_tx, sas_rx) = oneshot::channel::<String>();

        let uri_clone = pairing_uri.clone();
        let joiner_now = clock.now_ms();
        let joiner_key_clone = Ed25519KeyPair::from_secret_bytes(&joiner_key.secret_bytes());
        let join_task = tokio::spawn(async move {
            execute_pair_v3_join(
                &uri_clone,
                &joiner_key_clone,
                Some("iphone-16".to_owned()),
                &RelayConfig::DisabledLocalOnly,
                joiner_now,
                move |sas, _ack| {
                    let _ = sas_tx.send(sas.to_owned());
                },
            )
            .await
        });

        // Wait for joiner to authenticate on /epsilon/pair/1 and host to compute SAS.
        let host_status = wait_for_awaiting_sas(&host, &session_id).await;
        let joiner_sas = sas_rx.await.expect("joiner computed SAS");
        assert_eq!(
            host_status.sas_code.as_deref(),
            Some(joiner_sas.as_str()),
            "host and joiner MUST compute identical 6-digit SAS"
        );
        assert_eq!(host_status.joiner_peer_id.as_ref(), Some(&joiner_peer_id));

        // Verify secret redaction: status JSON must NEVER expose ephemeral_secret or raw URI!
        let status_json = serde_json::to_string(&host_status).expect("serialize status");
        assert!(!status_json.contains(&raw_secret_hex));
        assert!(!status_json.contains("epsilon-pair://v3#"));

        // Owner confirms the 6-digit SAS!
        let confirm_resp = host
            .rpc_mesh_pair_confirm(json!({
                "session_id": session_id,
                "confirm": true,
                "sas_code": format_sas_display(&joiner_sas),
            }))
            .await
            .expect("mesh.pair.confirm");
        assert_eq!(confirm_resp["confirmed"], true);
        assert_eq!(confirm_resp["delivered"], true);

        // Joiner receives and cryptographically verifies its issued NodeCert!
        let join_res = join_task
            .await
            .expect("join task join")
            .expect("joiner pairing must succeed");
        assert_eq!(join_res.sas_code, joiner_sas);
        assert_eq!(join_res.bundle.issued_cert.claims.peer_id, joiner_peer_id);
        assert_eq!(join_res.bundle.issued_cert.claims.label, "iphone-16");
        assert_eq!(
            join_res.bundle.issued_cert.claims.trust_tier,
            NodeTrustTier::OwnerDevice
        );

        // Verify host PeerStore enrolled joiner!
        let list = host.rpc_mesh_list(json!({})).await.expect("mesh.list");
        let peers = list["peers"].as_array().unwrap();
        assert!(
            peers
                .iter()
                .any(|p| p["peer_id"].as_str() == Some(joiner_peer_id.as_str())),
            "host PeerStore must contain newly paired joiner"
        );

        // SECURITY: Replay of the single-use pairing URI immediately after completion MUST fail closed!
        let replay_key = Ed25519KeyPair::try_generate().expect("replay key");
        let replay_err = execute_pair_v3_join(
            &pairing_uri,
            &replay_key,
            None,
            &RelayConfig::DisabledLocalOnly,
            clock.now_ms(),
            |_, _| {},
        )
        .await
        .expect_err("replaying consumed single-use v3 pairing token MUST fail closed");
        assert!(
            replay_err.contains("replay")
                || replay_err.contains("burned")
                || replay_err.contains("rejected"),
            "unexpected replay error: {replay_err}"
        );

        host.shutdown_iroh_inbound_supervisor().await;
    }

    #[tokio::test]
    async fn e2e_pair_v3_rejects_expired_wrong_secret_wrong_sas_and_retired_v1() {
        let clock = Arc::new(ControllableClock::new(1_700_000_000_000));
        let (_tmp, host) = spawn_test_host(clock.clone()).await;
        let joiner_key = Ed25519KeyPair::try_generate().expect("joiner key");

        // 1. Retired v1 URI fails closed immediately with explicit retirement message!
        let v1_err = execute_pair_v3_join(
            "epsilon-pair://v1#url=https%3A%2F%2Frv.example.com&swarm=s&target=p&key=00",
            &joiner_key,
            None,
            &RelayConfig::DisabledLocalOnly,
            clock.now_ms(),
            |_, _| {},
        )
        .await
        .expect_err("v1 URI must be rejected");
        assert!(
            v1_err.contains("retired"),
            "expected retirement msg: {v1_err}"
        );

        // 2. Wrong ephemeral secret / bad proof MAC fails closed!
        let started = host
            .rpc_mesh_pair_start(json!({ "ttl_ms": 60_000 }))
            .await
            .expect("start session 1");
        let good_uri = started["pairing_uri"].as_str().unwrap().to_owned();
        let mut tampered_payload = parse_pairing_uri_v3(&good_uri).expect("parse");
        tampered_payload.ephemeral_secret = "ff".repeat(32);
        let tampered_uri = format_pairing_uri_v3(&tampered_payload).expect("format tampered");

        let bad_mac_err = execute_pair_v3_join(
            tampered_uri.expose_uri(),
            &joiner_key,
            None,
            &RelayConfig::DisabledLocalOnly,
            clock.now_ms(),
            |_, _| {},
        )
        .await
        .expect_err("wrong ephemeral secret / bad MAC must fail closed");
        assert!(
            bad_mac_err.contains("MAC") || bad_mac_err.contains("rejected"),
            "unexpected bad MAC error: {bad_mac_err}"
        );

        // 3. Wrong SAS confirmation fails closed, burns session, and rejects waiting joiner!
        let started2 = host
            .rpc_mesh_pair_start(json!({ "ttl_ms": 60_000 }))
            .await
            .expect("start session 2");
        let sid2 = started2["session_id"].as_str().unwrap().to_owned();
        let uri2 = started2["pairing_uri"].as_str().unwrap().to_owned();
        let joiner2_key = Ed25519KeyPair::from_secret_bytes(&joiner_key.secret_bytes());
        let now2 = clock.now_ms();
        let join_task2 = tokio::spawn(async move {
            execute_pair_v3_join(
                &uri2,
                &joiner2_key,
                Some("phone".to_owned()),
                &RelayConfig::DisabledLocalOnly,
                now2,
                |_, _| {},
            )
            .await
        });

        let st2 = wait_for_awaiting_sas(&host, &sid2).await;
        let wrong_sas = if st2.sas_code.as_deref() == Some("000000") {
            "111111"
        } else {
            "000000"
        };
        let confirm_err = host
            .rpc_mesh_pair_confirm(json!({
                "session_id": sid2,
                "confirm": true,
                "sas_code": wrong_sas,
            }))
            .await
            .expect_err("wrong SAS must fail closed");
        assert!(confirm_err.message.contains("SAS"));

        let join2_err = join_task2
            .await
            .expect("join task2")
            .expect_err("joiner must receive rejection on SAS mismatch");
        assert!(join2_err.contains("rejected") || join2_err.contains("SAS"));

        // 4. Expired token rejected fail-closed (both locally and on host)!
        let started3 = host
            .rpc_mesh_pair_start(json!({ "ttl_ms": 5_000 }))
            .await
            .expect("start session 3");
        let uri3 = started3["pairing_uri"].as_str().unwrap().to_owned();
        clock.advance_ms(10_000);
        // Even if joiner lies about its local clock (passes old now_ms), host rejects expired session!
        let host_expired_err = execute_pair_v3_join(
            &uri3,
            &joiner_key,
            None,
            &RelayConfig::DisabledLocalOnly,
            clock.now_ms() - 10_000,
            |_, _| {},
        )
        .await
        .expect_err("host must reject expired session fail-closed");
        assert!(
            host_expired_err.contains("expired") || host_expired_err.contains("rejected"),
            "unexpected expiry error: {host_expired_err}"
        );

        host.shutdown_iroh_inbound_supervisor().await;
    }

    #[tokio::test]
    async fn pair_v3_bundle_verification_binds_host_metadata_and_handles_elapsed_sas_wait() {
        let now_ms = 1_700_000_000_000u64;
        let ca = Ed25519KeyPair::try_generate().unwrap();
        let host_a = Ed25519KeyPair::try_generate().unwrap();
        let host_b = Ed25519KeyPair::try_generate().unwrap();
        let joiner = Ed25519KeyPair::try_generate().unwrap();

        // Mint issued_cert 15s AFTER join started (simulating real human SAS wait > 5s!).
        let human_wait = Duration::from_secs(15);
        let issued_at = now_ms + 15_000;
        let issued_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-joiner".to_owned(),
                peer_id: joiner.peer_id(),
                label: "iphone".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: issued_at,
                expires_at_ms: issued_at + 86_400_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca,
        )
        .unwrap();
        let host_a_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-host-a".to_owned(),
                peer_id: host_a.peer_id(),
                label: "laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 86_400_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca,
        )
        .unwrap();

        let valid_bundle = PairV3IssuedBundle {
            mesh_ca_public_key_hex: ca.public_key_hex(),
            issued_cert,
            host_peer_id: host_a.peer_id(),
            host_label: "laptop".to_owned(),
            host_cert: host_a_cert,
            host_direct_addrs: vec!["127.0.0.1:41234".to_owned()],
            host_relay_url: Some("https://relay.example.com".to_owned()),
            rendezvous_url: Some("https://rv.example.com".to_owned()),
            rendezvous_key_hex: Some("aa".repeat(32)),
        };

        // Using stale `now_ms` (without elapsed wait) would fail, while `compute_completion_now_ms`
        // succeeds cleanly after a 15s human confirmation wait!
        assert!(
            verify_pair_v3_issued_bundle(
                &valid_bundle,
                &joiner.peer_id(),
                &host_a.peer_id(),
                now_ms
            )
            .is_err()
        );
        let completion_now = compute_completion_now_ms(now_ms, human_wait);
        verify_pair_v3_issued_bundle(
            &valid_bundle,
            &joiner.peer_id(),
            &host_a.peer_id(),
            completion_now,
        )
        .expect("elapsed now_ms > 5s must succeed");

        // Mismatched expected_host_peer_id MUST fail closed!
        let err_host = verify_pair_v3_issued_bundle(
            &valid_bundle,
            &joiner.peer_id(),
            &host_b.peer_id(),
            completion_now,
        )
        .expect_err("mismatched host_peer_id must fail closed");
        assert!(err_host.contains("host_peer_id"));

        // Spoofed http://localhost.attacker.example relay hint MUST fail closed!
        let mut bad_relay = valid_bundle.clone();
        bad_relay.host_relay_url = Some("http://localhost.attacker.example".to_owned());
        assert!(
            verify_pair_v3_issued_bundle(
                &bad_relay,
                &joiner.peer_id(),
                &host_a.peer_id(),
                completion_now,
            )
            .is_err()
        );

        // Invalid host_label, invalid direct_addr, and half-populated rendezvous MUST fail closed!
        let mut bad_label = valid_bundle.clone();
        bad_label.host_label = "bad\nlabel".to_owned();
        assert!(
            verify_pair_v3_issued_bundle(
                &bad_label,
                &joiner.peer_id(),
                &host_a.peer_id(),
                completion_now,
            )
            .is_err()
        );

        let mut bad_addr = valid_bundle.clone();
        bad_addr.host_direct_addrs = vec!["0.0.0.0:1234".to_owned()];
        assert!(
            verify_pair_v3_issued_bundle(
                &bad_addr,
                &joiner.peer_id(),
                &host_a.peer_id(),
                completion_now,
            )
            .is_err()
        );

        let mut half_rdv = valid_bundle.clone();
        half_rdv.rendezvous_key_hex = None;
        assert!(
            verify_pair_v3_issued_bundle(
                &half_rdv,
                &joiner.peer_id(),
                &host_a.peer_id(),
                completion_now,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn pair_v3_ephemeral_vm_omits_rendezvous_key_and_invalid_label_confirm_preserves_waiter()
    {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let (_tmp, host) = spawn_test_host(Arc::clone(&clock)).await;

        // Configure & enable Rendezvous /v2 on host so rendezvous credentials exist on disk.
        let rdv_key_hex = "cc".repeat(32);
        let _ = host
            .rpc_mesh_rendezvous_configure(json!({
                "enabled": true,
                "url": "https://rv.example.com/v2",
                "key_hex": rdv_key_hex,
            }))
            .await
            .expect("configure rendezvous");

        // Start an EphemeralVm pairing session (must NOT receive mesh-wide rendezvous_key_hex).
        let started = host
            .rpc_mesh_pair_start(json!({
                "ttl_ms": 60_000,
                "trust_tier": "ephemeral_vm",
                "allowed_projects": ["demo-proj"],
            }))
            .await
            .expect("start ephemeral_vm session");
        let session_id = started["session_id"].as_str().unwrap().to_owned();
        let pairing_uri = started["pairing_uri"].as_str().unwrap().to_owned();

        let joiner_key = Ed25519KeyPair::try_generate().unwrap();
        let joiner_key_clone = Ed25519KeyPair::from_secret_bytes(&joiner_key.secret_bytes());
        let now = clock.now_ms();
        let join_task = tokio::spawn(async move {
            execute_pair_v3_join(
                &pairing_uri,
                &joiner_key_clone,
                Some("vm-1".to_owned()),
                &RelayConfig::DisabledLocalOnly,
                now,
                |_, _| {},
            )
            .await
        });

        let awaiting = wait_for_awaiting_sas(&host, &session_id).await;
        let sas = awaiting.sas_code.clone().expect("sas");

        // Calling confirm with an INVALID label MUST fail without dropping/cancelling the active waiter!
        let bad_label_err = host
            .rpc_mesh_pair_confirm(json!({
                "session_id": session_id,
                "confirm": true,
                "sas_code": sas,
                "label": "bad\nlabel",
            }))
            .await
            .expect_err("invalid label must be rejected");
        assert!(bad_label_err.message.contains("node_label"));

        // Follow-up valid confirm MUST still succeed and deliver the bundle to the waiting joiner!
        let ok_confirm = host
            .rpc_mesh_pair_confirm(json!({
                "session_id": session_id,
                "confirm": true,
                "sas_code": sas,
                "label": "vm-sandbox",
            }))
            .await
            .expect("valid confirm after invalid-label error must succeed");
        assert_eq!(ok_confirm["confirmed"], true);
        assert_eq!(ok_confirm["delivered"], true);

        let join_res = join_task
            .await
            .expect("join task")
            .expect("ephemeral_vm join must complete cleanly");
        assert_eq!(
            join_res.bundle.issued_cert.claims.trust_tier,
            NodeTrustTier::EphemeralVm
        );
        assert!(
            join_res.bundle.rendezvous_url.is_none(),
            "EphemeralVm must NOT receive mesh-wide rendezvous_url"
        );
        assert!(
            join_res.bundle.rendezvous_key_hex.is_none(),
            "EphemeralVm must NOT receive mesh-wide rendezvous_key_hex"
        );

        host.shutdown_iroh_inbound_supervisor().await;
    }
}
