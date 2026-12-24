//! Unified `Noise_IK_25519_ChaChaPoly_SHA256` authenticated tunnel (`serve_noise_ik_tunnel`)
//! shared identically by BOTH the loopback WebSocket listener (`loopback_ws.rs`) and the outbound
//! blind-relay WSS tunnel (`relay_tunnel.rs`) (`PR-08`, ADR 0011, ADR 0024).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, PeerStore};
use epsilon_crypto::{
    DEFAULT_FLIGHT1_SKEW_MS, Ed25519KeyPair, Ed25519Verifier, MAX_FLIGHT1_BYTES,
    MAX_NOISE_MUX_PAYLOAD_BYTES, MIN_FLIGHT1_BYTES, MeshNodeAuthorizer, NoiseFlight1Payload,
    NoiseFlight2Payload, NoiseIkInitiator, NoiseIkResponder, NoiseLane, NoiseMuxFrame,
    NoiseTransport, WIRE_TAG_NOISE_IK, X25519_KEY_LEN, X25519KeyPair, Zeroizing,
};
use epsilon_proto::{RpcId, RpcRequest, RpcResponse, SignedNodeCert};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tracing::debug;

use crate::mesh_authz::{RpcCallerContext, VerifiedMeshPeer};
use crate::mesh_rpc::{MAX_MESH_JSON_BYTES, ensure_non_symlink_dir, read_private_json};
use crate::server::serve_stream_with_caller;
use crate::state::DaemonState;

/// Control-lane sub-opcodes carried on [`NoiseLane::Control`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseControlOp {
    /// Keepalive ping: `[0x01 || opaque_bytes]`.
    Ping = 0x01,
    /// Keepalive pong: `[0x02 || opaque_bytes]`.
    Pong = 0x02,
    /// Symmetric Noise §11.3 directional rekey notification: `[0x03]`.
    /// Sent encrypted under the OLD send key; sender immediately calls `rekey_send()` after
    /// encrypting, and receiver immediately calls `rekey_recv()` after decrypting.
    Rekey = 0x03,
    /// Graceful encrypted tunnel close notification: `[0x04]`.
    Close = 0x04,
}

impl NoiseControlOp {
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Ping),
            0x02 => Some(Self::Pong),
            0x03 => Some(Self::Rekey),
            0x04 => Some(Self::Close),
            _ => None,
        }
    }
}

/// Supported Noise_IK inner protocol version.
pub const NOISE_TUNNEL_PROTOCOL_VERSION: u32 = 1;

/// Duplex buffer size bridging decrypted `NoiseLane::RpcNdjson` into `serve_stream_with_caller`.
const RPC_DUPLEX_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum outbound NDJSON chunk read per encrypted Noise transport frame.
/// Kept at `7680` bytes so `6` (mux header) + `7680` + `16` (Poly1305 tag) = `7702 <= MAX_FLIGHT1_BYTES (8192)`,
/// allowing arbitrarily large NDJSON RPC requests and responses to stream cleanly even under
/// loopback WebSocket's strict `8192`-byte frame cap.
const MAX_OUTBOUND_RPC_CHUNK_BYTES: usize = 7680;

/// Maximum poll slice for live certificate expiry checks on active Noise tunnels (`SEC-08`).
const TUNNEL_EXPIRY_CHECK_SLICE_MS: u64 = 50;

/// Bounded inbound `NoiseLane::RpcNdjson` decoupling queue feeding `serve_stream_with_caller`
/// so two-pipe `tokio::io::duplex` backpressure deadlock is structurally impossible.
const RPC_INBOUND_DECOUPLE_FRAMES: usize = 64;

enum SendInterruptOutcome {
    Sent,
    PolicyTerminate,
    Shutdown,
    Err(TunnelTransportError),
}

/// Race a single `transport.send_binary(data)` call against live revocation watch, certificate
/// expiry, and daemon shutdown so a stalled client withholding `RelayOp::Credit` can NEVER block
/// revocation, expiry, or shutdown teardown.
async fn send_binary_interruptible<T: BinaryFrameTransport>(
    state: &Arc<DaemonState>,
    verified_peer: &VerifiedMeshPeer,
    transport: &mut T,
    data: Vec<u8>,
    revocation_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
) -> SendInterruptOutcome {
    if state.clock().now_ms() >= verified_peer.auth_node.expires_at_ms {
        return SendInterruptOutcome::PolicyTerminate;
    }
    let mut expiry_tick =
        tokio::time::interval(Duration::from_millis(TUNNEL_EXPIRY_CHECK_SLICE_MS));
    expiry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let send_fut = transport.send_binary(data);
    tokio::pin!(send_fut);

    loop {
        tokio::select! {
            biased;
            changed = revocation_rx.changed() => {
                if changed.is_err() || state.verify_mesh_peer_live(verified_peer).await.is_err() {
                    return SendInterruptOutcome::PolicyTerminate;
                }
            }
            _ = async {
                match shutdown_rx.as_mut() {
                    Some(rx) => {
                        if *rx.borrow() {
                            return;
                        }
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                return SendInterruptOutcome::Shutdown;
            }
            _ = expiry_tick.tick() => {
                if state.clock().now_ms() >= verified_peer.auth_node.expires_at_ms {
                    return SendInterruptOutcome::PolicyTerminate;
                }
            }
            res = &mut send_fut => {
                return match res {
                    Ok(()) => SendInterruptOutcome::Sent,
                    Err(err) => SendInterruptOutcome::Err(err),
                };
            }
        }
    }
}

/// Transport-level errors for [`BinaryFrameTransport`] and [`serve_noise_ik_tunnel`].
#[derive(Debug, Error)]
pub enum TunnelTransportError {
    #[error("tunnel authentication failed: {0}")]
    AuthFailed(String),
    #[error("tunnel protocol violation: {0}")]
    Protocol(String),
    #[error("tunnel I/O error: {0}")]
    Io(String),
    #[error("tunnel closed")]
    Closed,
}

/// Abstract binary frame transport implemented by loopback WebSockets, blind-relay virtual
/// streams, and deterministic in-memory simulation links.
#[async_trait]
pub trait BinaryFrameTransport: Send {
    /// Receive the next binary frame, or `Ok(None)` on clean EOF/close.
    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError>;

    /// Send one binary frame.
    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TunnelTransportError>;

    /// Hook invoked AFTER Packet #1 authentication succeeds and BEFORE Flight 2 is emitted.
    /// Allows transports (e.g. `loopback_ws`) to upgrade pre-auth semaphore permits and raise
    /// post-auth frame size caps fail-closed.
    async fn on_handshake_authenticated(&mut self) -> Result<(), TunnelTransportError> {
        Ok(())
    }

    /// Close uniformly with WebSocket `CloseCode::Policy (1008)` and empty reason `""`.
    async fn close_policy(&mut self);

    /// Close cleanly with normal WebSocket closure.
    async fn close_normal(&mut self);
}

fn fill_rng_32(state: &DaemonState) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    for chunk in seed.as_chunks_mut::<8>().0 {
        *chunk = state.rng().next_u64().to_le_bytes();
    }
    seed
}

async fn load_mesh_auth_state(state: &DaemonState) -> CoreResult<(SignedNodeCert, PeerStore)> {
    let mesh_dir = state.mesh_dir();
    let node_cert_path = state.mesh_node_cert_path();
    let peers_path = state.mesh_peers_path();

    tokio::task::spawn_blocking(move || -> CoreResult<(SignedNodeCert, PeerStore)> {
        ensure_non_symlink_dir(&mesh_dir)?;
        let local_cert =
            read_private_json::<SignedNodeCert>(&mesh_dir, &node_cert_path, MAX_MESH_JSON_BYTES)?
                .ok_or_else(|| {
                CoreError::InvalidState("personal mesh is not initialized on this node".to_owned())
            })?;
        let peer_store =
            read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                .unwrap_or_default();
        Ok((local_cert, peer_store))
    })
    .await
    .map_err(|err| CoreError::Io(format!("mesh auth read worker panicked: {err}")))?
}

struct VerifiedFlight1 {
    responder: NoiseIkResponder,
    remote_static_pub: [u8; X25519_KEY_LEN],
    verified_peer: VerifiedMeshPeer,
    local_cert: SignedNodeCert,
    bus_key: Ed25519KeyPair,
    revocation_rx: watch::Receiver<u64>,
}

async fn verify_flight1_fail_closed(
    state: &Arc<DaemonState>,
    first_frame: &[u8],
    expected_origin: Option<&str>,
) -> Result<VerifiedFlight1, TunnelTransportError> {
    if first_frame.len() < MIN_FLIGHT1_BYTES || first_frame.len() > MAX_FLIGHT1_BYTES {
        return Err(TunnelTransportError::AuthFailed(format!(
            "Flight 1 length {} outside allowed {MIN_FLIGHT1_BYTES}..={MAX_FLIGHT1_BYTES}",
            first_frame.len()
        )));
    }
    if first_frame[0] != WIRE_TAG_NOISE_IK {
        return Err(TunnelTransportError::AuthFailed(format!(
            "unexpected Flight 1 wire tag 0x{:02x}",
            first_frame[0]
        )));
    }

    let tunnel_key = state
        .load_or_generate_tunnel_x25519_key()
        .await
        .map_err(|e| TunnelTransportError::AuthFailed(e.message))?;
    let bus_key = state
        .load_or_generate_bus_identity_key()
        .await
        .map_err(|e| TunnelTransportError::AuthFailed(e.message))?;

    // Subscribe to daemon-wide revocation watch STRICTLY BEFORE loading PeerStore / verifying
    // live peer status so a concurrent `mesh.revoke` cannot race past us (`SEC-02`).
    let revocation_rx = state.subscribe_mesh_revocations();

    let (local_cert, peer_store) = load_mesh_auth_state(state)
        .await
        .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

    let ca_pubkey_hex = local_cert
        .root_ca_public_key_hex()
        .ok_or_else(|| {
            TunnelTransportError::AuthFailed("local node cert missing root CA key".to_owned())
        })?
        .to_owned();

    let mut responder = NoiseIkResponder::new(tunnel_key.clone(), &[]);
    let f1 = responder
        .read_message_1(&first_frame[1..])
        .map_err(|e| TunnelTransportError::AuthFailed(format!("Noise Flight 1 decrypt: {e}")))?;

    let payload1: NoiseFlight1Payload = serde_json::from_slice(&f1.payload)
        .map_err(|e| TunnelTransportError::AuthFailed(format!("Flight 1 JSON invalid: {e}")))?;

    if payload1.protocol_version == 0 {
        return Err(TunnelTransportError::AuthFailed(
            "Flight 1 protocol_version must be >= 1".to_owned(),
        ));
    }

    let now_ms = state.clock().now_ms();

    // 1. Verify ±120s timestamp skew and strict Ed25519 signature over `noise_ik_c2s_sign_input`.
    payload1
        .verify_signature(
            &f1.h_before_payload1,
            &tunnel_key.public_key_bytes(),
            now_ms,
            DEFAULT_FLIGHT1_SKEW_MS,
        )
        .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

    // 2. Verify `client_cert` against local Root CA + live revocations (`PeerStore`).
    let mut authz = MeshNodeAuthorizer::new(ca_pubkey_hex);
    peer_store.sync_revocations_to(&mut authz);
    let auth_node = authz
        .authorize(
            &payload1.client_cert,
            &payload1.client_cert.claims.peer_id,
            now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| TunnelTransportError::AuthFailed(format!("cert authz failed: {e}")))?;

    // 3. Enforce `PeerRecord.bound_origin == expected_origin` when on loopback WS.
    if let Some(origin) = expected_origin {
        let Some(peer_rec) = peer_store.peers().get(&auth_node.peer_id) else {
            return Err(TunnelTransportError::AuthFailed(
                "peer not enrolled in local PeerStore for origin-bound loopback WS".to_owned(),
            ));
        };
        if peer_rec.revoked {
            return Err(TunnelTransportError::AuthFailed(
                "peer is revoked in PeerStore".to_owned(),
            ));
        }
        if peer_rec.bound_origin.as_deref() != Some(origin) {
            return Err(TunnelTransportError::AuthFailed(format!(
                "Origin mismatch for peer '{}' (expected {:?}, got {origin:?})",
                auth_node.peer_id, peer_rec.bound_origin
            )));
        }
    }

    // 4. Verify live peer status (expiry, delegation invariants, revocations).
    let negotiated_protocol = payload1.protocol_version.min(NOISE_TUNNEL_PROTOCOL_VERSION);
    let verified_peer = VerifiedMeshPeer {
        auth_node,
        hop_count: 0,
        negotiated_protocol,
        remote_daemon_version: payload1.client_version,
    };
    state
        .verify_mesh_peer_live(&verified_peer)
        .await
        .map_err(|e| TunnelTransportError::AuthFailed(e.message))?;

    // 5. Check & insert Flight 1 `e_c` into daemon-wide 240s replay cache AFTER cryptographic
    //    authentication so unauthenticated garbage cannot pollute the replay cache.
    state
        .check_and_insert_flight1_replay(f1.remote_ephemeral_pub, now_ms)
        .map_err(|e| TunnelTransportError::AuthFailed(format!("replay check failed: {e}")))?;

    Ok(VerifiedFlight1 {
        responder,
        remote_static_pub: f1.remote_static_pub,
        verified_peer,
        local_cert,
        bus_key,
        revocation_rx,
    })
}

/// Serve one authenticated `Noise_IK_25519_ChaChaPoly_SHA256` tunnel session over any
/// [`BinaryFrameTransport`] (loopback WS, blind WSS relay virtual stream, or sim link).
///
/// Guarantees:
/// - Any Packet #1 verification failure emits **ZERO application bytes** and closes uniformly with
///   `CloseCode::Policy (1008)` and empty reason `""`.
/// - Bridges `NoiseLane::RpcNdjson` directly into `serve_stream_with_caller` with
///   `RpcCallerContext::MeshPeer(...)` and live `revocation_rx` subscribed strictly BEFORE live
///   verification.
/// - Immediately tears down on `mesh.revoke`, certificate expiry, AEAD tamper/reorder/replay, or
///   daemon shutdown.
pub async fn serve_noise_ik_tunnel<T: BinaryFrameTransport>(
    state: Arc<DaemonState>,
    transport: &mut T,
    first_frame: Vec<u8>,
    expected_origin: Option<&str>,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
) -> Result<(), TunnelTransportError> {
    let verified = match verify_flight1_fail_closed(&state, &first_frame, expected_origin).await {
        Ok(v) => v,
        Err(err) => {
            debug!(error = %err, "Noise_IK Flight 1 rejected fail-closed (0 bytes emitted)");
            transport.close_policy().await;
            return Err(err);
        }
    };

    if let Err(err) = transport.on_handshake_authenticated().await {
        debug!(error = %err, "post-auth transport upgrade rejected fail-closed (0 bytes emitted)");
        transport.close_policy().await;
        return Err(err);
    }

    let VerifiedFlight1 {
        responder,
        remote_static_pub,
        verified_peer,
        local_cert,
        bus_key,
        mut revocation_rx,
    } = verified;

    // Build and emit Flight 2 (`[WIRE_TAG_NOISE_IK || flight2_raw]`).
    let eph_seed = fill_rng_32(&state);
    let server_ts_ms = state.clock().now_ms();
    let negotiated_protocol = verified_peer.negotiated_protocol;
    let (flight2_raw, _h2, mut noise) = match responder.write_message_2_with(*eph_seed, |h2| {
        let payload2 = NoiseFlight2Payload::sign(
            local_cert,
            &bus_key,
            h2,
            &remote_static_pub,
            server_ts_ms,
            negotiated_protocol,
            Some(env!("CARGO_PKG_VERSION").to_owned()),
        );
        serde_json::to_vec(&payload2)
            .map_err(|e| epsilon_crypto::CryptoError::InvalidEntry(e.to_string()))
    }) {
        Ok(triple) => triple,
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(err.to_string()));
        }
    };

    let mut flight2_wire = Vec::with_capacity(1 + flight2_raw.len());
    flight2_wire.push(WIRE_TAG_NOISE_IK);
    flight2_wire.extend_from_slice(&flight2_raw);
    match send_binary_interruptible(
        &state,
        &verified_peer,
        transport,
        flight2_wire,
        &mut revocation_rx,
        &mut shutdown_rx,
    )
    .await
    {
        SendInterruptOutcome::Sent => {}
        SendInterruptOutcome::PolicyTerminate => {
            transport.close_policy().await;
            return Ok(());
        }
        SendInterruptOutcome::Shutdown => {
            transport.close_normal().await;
            return Ok(());
        }
        SendInterruptOutcome::Err(err) => return Err(err),
    }

    // Bridge `NoiseLane::RpcNdjson` into `serve_stream_with_caller` via two in-memory duplex pipes,
    // decoupling `rpc_in_write` through a bounded `mpsc` + dedicated writer task so two-pipe duplex
    // deadlock is structurally impossible.
    let (mut rpc_in_write, rpc_in_read) = tokio::io::duplex(RPC_DUPLEX_BUFFER_BYTES);
    let (rpc_out_write, mut rpc_out_read) = tokio::io::duplex(RPC_DUPLEX_BUFFER_BYTES);
    let (rpc_in_tx, mut rpc_in_rx) = mpsc::channel::<Vec<u8>>(RPC_INBOUND_DECOUPLE_FRAMES);

    let rpc_in_writer_task = tokio::spawn(async move {
        while let Some(chunk) = rpc_in_rx.recv().await {
            if rpc_in_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let rpc_state = Arc::clone(&state);
    let rpc_caller = RpcCallerContext::MeshPeer(verified_peer.clone());
    let rpc_revocation_rx = revocation_rx.clone();
    let mut rpc_task = tokio::spawn(async move {
        let _ = serve_stream_with_caller(
            rpc_state,
            rpc_caller,
            rpc_in_read,
            rpc_out_write,
            Some(rpc_revocation_rx),
        )
        .await;
    });

    let mut out_buf = vec![0u8; MAX_OUTBOUND_RPC_CHUNK_BYTES];
    let mut expiry_interval =
        tokio::time::interval(Duration::from_millis(TUNNEL_EXPIRY_CHECK_SLICE_MS));
    expiry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut policy_close = false;
    let mut tunnel_err: Option<TunnelTransportError> = None;

    loop {
        if state.clock().now_ms() >= verified_peer.auth_node.expires_at_ms {
            policy_close = true;
            break;
        }

        tokio::select! {
            biased;
            changed = revocation_rx.changed() => {
                if changed.is_err() || state.verify_mesh_peer_live(&verified_peer).await.is_err() {
                    policy_close = true;
                    break;
                }
            }
            _ = async {
                match shutdown_rx.as_mut() {
                    Some(rx) => {
                        if *rx.borrow() {
                            return;
                        }
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                break;
            }
            _ = expiry_interval.tick() => {
                if state.clock().now_ms() >= verified_peer.auth_node.expires_at_ms {
                    policy_close = true;
                    break;
                }
            }
            _ = &mut rpc_task => {
                // `serve_stream_with_caller` exited (e.g. live revocation or peer EOF).
                break;
            }
            read_res = rpc_out_read.read(&mut out_buf) => {
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        // Re-check live revocation/expiry right before emitting any encrypted frame.
                        if state.clock().now_ms() >= verified_peer.auth_node.expires_at_ms
                            || state.verify_mesh_peer_live(&verified_peer).await.is_err()
                        {
                            policy_close = true;
                            break;
                        }
                        let frame = NoiseMuxFrame::new(NoiseLane::RpcNdjson, out_buf[..n].to_vec());
                        let pt = match frame.encode() {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                policy_close = true;
                                tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                break;
                            }
                        };
                        let ct = match noise.encrypt_frame(&pt) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                policy_close = true;
                                tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                break;
                            }
                        };
                        match send_binary_interruptible(
                            &state,
                            &verified_peer,
                            transport,
                            ct,
                            &mut revocation_rx,
                            &mut shutdown_rx,
                        )
                        .await
                        {
                            SendInterruptOutcome::Sent => {}
                            SendInterruptOutcome::PolicyTerminate => {
                                policy_close = true;
                                break;
                            }
                            SendInterruptOutcome::Shutdown => break,
                            SendInterruptOutcome::Err(err) => {
                                tunnel_err = Some(err);
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        tunnel_err = Some(TunnelTransportError::Io(err.to_string()));
                        break;
                    }
                }
            }
            inbound = transport.recv_binary() => {
                match inbound {
                    Ok(None) => break,
                    Err(err) => {
                        policy_close = true;
                        tunnel_err = Some(err);
                        break;
                    }
                    Ok(Some(ct)) => {
                        let pt = match noise.decrypt_frame(&ct) {
                            Ok(p) => p,
                            Err(err) => {
                                debug!(error = %err, "Noise transport AEAD decryption failed; closing fail-closed");
                                policy_close = true;
                                tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                break;
                            }
                        };
                        let mux = match NoiseMuxFrame::decode(&pt) {
                            Ok(m) => m,
                            Err(err) => {
                                debug!(error = %err, "NoiseMuxFrame decode failed; closing fail-closed");
                                policy_close = true;
                                tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                break;
                            }
                        };
                        match mux.lane {
                            NoiseLane::RpcNdjson => {
                                match rpc_in_tx.try_send(mux.payload) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        debug!("inbound RPC decoupling queue full; closing fail-closed");
                                        policy_close = true;
                                        tunnel_err = Some(TunnelTransportError::Protocol(
                                            "inbound RPC queue saturated".to_owned(),
                                        ));
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                                }
                            }
                            NoiseLane::Control => {
                                let Some((&op_byte, rest)) = mux.payload.split_first() else {
                                    policy_close = true;
                                    tunnel_err = Some(TunnelTransportError::Protocol(
                                        "empty NoiseLane::Control payload".to_owned(),
                                    ));
                                    break;
                                };
                                match NoiseControlOp::from_u8(op_byte) {
                                    Some(NoiseControlOp::Ping) => {
                                        if rest.len() > 256 {
                                            policy_close = true;
                                            tunnel_err = Some(TunnelTransportError::Protocol(
                                                "Control Ping payload exceeds 256 bytes".to_owned(),
                                            ));
                                            break;
                                        }
                                        let mut pong_payload = Vec::with_capacity(1 + rest.len());
                                        pong_payload.push(NoiseControlOp::Pong as u8);
                                        pong_payload.extend_from_slice(rest);
                                        let pong = NoiseMuxFrame::new(NoiseLane::Control, pong_payload);
                                        let encoded = match pong.encode() {
                                            Ok(b) => b,
                                            Err(err) => {
                                                policy_close = true;
                                                tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                                break;
                                            }
                                        };
                                        let ct = match noise.encrypt_frame(&encoded) {
                                            Ok(b) => b,
                                            Err(err) => {
                                                policy_close = true;
                                                tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                                break;
                                            }
                                        };
                                        match send_binary_interruptible(
                                            &state,
                                            &verified_peer,
                                            transport,
                                            ct,
                                            &mut revocation_rx,
                                            &mut shutdown_rx,
                                        )
                                        .await
                                        {
                                            SendInterruptOutcome::Sent => {}
                                            SendInterruptOutcome::PolicyTerminate => {
                                                policy_close = true;
                                                break;
                                            }
                                            SendInterruptOutcome::Shutdown => break,
                                            SendInterruptOutcome::Err(err) => {
                                                tunnel_err = Some(err);
                                                break;
                                            }
                                        }
                                    }
                                    Some(NoiseControlOp::Pong) => {}
                                    Some(NoiseControlOp::Rekey) => {
                                        if !rest.is_empty() {
                                            policy_close = true;
                                            tunnel_err = Some(TunnelTransportError::Protocol(
                                                "Control Rekey frame must have empty body".to_owned(),
                                            ));
                                            break;
                                        }
                                        if let Err(err) = noise.rekey_recv() {
                                            policy_close = true;
                                            tunnel_err = Some(TunnelTransportError::Protocol(err.to_string()));
                                            break;
                                        }
                                    }
                                    Some(NoiseControlOp::Close) => {
                                        break;
                                    }
                                    None => {
                                        policy_close = true;
                                        tunnel_err = Some(TunnelTransportError::Protocol(format!(
                                            "unknown NoiseLane::Control opcode 0x{op_byte:02x}"
                                        )));
                                        break;
                                    }
                                }
                            }
                            NoiseLane::BinaryChunk => {
                                if mux.payload.is_empty() || mux.payload.len() > MAX_NOISE_MUX_PAYLOAD_BYTES {
                                    policy_close = true;
                                    tunnel_err = Some(TunnelTransportError::Protocol(
                                        "invalid NoiseLane::BinaryChunk payload length".to_owned(),
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    drop(rpc_in_tx);
    rpc_in_writer_task.abort();
    let _ = rpc_in_writer_task.await;
    rpc_task.abort();
    let _ = rpc_task.await;

    if policy_close {
        transport.close_policy().await;
    } else {
        transport.close_normal().await;
    }

    match tunnel_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

// ============================================================================
// Reusable Client Helper (`NoiseIkClient`) & In-Memory Simulation Transport
// ============================================================================

/// Parameters required by a client initiating an authenticated `Noise_IK` tunnel.
#[derive(Clone)]
pub struct NoiseIkClientConfig {
    pub client_static: X25519KeyPair,
    pub client_ed25519: Ed25519KeyPair,
    pub client_cert: SignedNodeCert,
    pub daemon_static_pub: [u8; X25519_KEY_LEN],
    pub root_ca_pubkey_hex: String,
    pub client_version: Option<String>,
}

/// Authenticated initiator side of an Epsilon `Noise_IK` 3-lane tunnel.
pub struct NoiseIkClient<T: BinaryFrameTransport> {
    transport: T,
    noise: NoiseTransport,
    server_payload: NoiseFlight2Payload,
    next_rpc_id: u64,
    rpc_read_buf: Vec<u8>,
}

impl<T: BinaryFrameTransport> NoiseIkClient<T> {
    /// Execute a full `Noise_IK` handshake over `transport`, verifying the daemon's `SignedNodeCert`
    /// and Ed25519 signature over `noise_ik_s2c_sign_input`.
    pub async fn connect(
        mut transport: T,
        cfg: &NoiseIkClientConfig,
        ephemeral_seed: [u8; X25519_KEY_LEN],
        now_ms: u64,
    ) -> Result<Self, TunnelTransportError> {
        let mut initiator =
            NoiseIkInitiator::new(cfg.client_static.clone(), cfg.daemon_static_pub, &[]);
        let (flight1_raw, _h1) = initiator
            .write_message_1_with(ephemeral_seed, |h1| {
                let p1 = NoiseFlight1Payload::sign(
                    cfg.client_cert.clone(),
                    &cfg.client_ed25519,
                    h1,
                    &cfg.daemon_static_pub,
                    now_ms,
                    NOISE_TUNNEL_PROTOCOL_VERSION,
                    cfg.client_version.clone(),
                );
                serde_json::to_vec(&p1)
                    .map_err(|e| epsilon_crypto::CryptoError::InvalidEntry(e.to_string()))
            })
            .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

        let mut flight1_wire = Vec::with_capacity(1 + flight1_raw.len());
        flight1_wire.push(WIRE_TAG_NOISE_IK);
        flight1_wire.extend_from_slice(&flight1_raw);
        transport.send_binary(flight1_wire).await?;

        let flight2_wire = transport
            .recv_binary()
            .await?
            .ok_or(TunnelTransportError::Closed)?;
        if flight2_wire.first() != Some(&WIRE_TAG_NOISE_IK) {
            return Err(TunnelTransportError::AuthFailed(
                "invalid Flight 2 wire tag".to_owned(),
            ));
        }

        let (payload2_bytes, h2, noise) = initiator
            .read_message_2(&flight2_wire[1..])
            .map_err(|e| TunnelTransportError::AuthFailed(format!("Flight 2 decrypt: {e}")))?;

        let server_payload: NoiseFlight2Payload = serde_json::from_slice(&payload2_bytes)
            .map_err(|e| TunnelTransportError::AuthFailed(format!("Flight 2 JSON: {e}")))?;
        server_payload
            .verify_signature(
                &h2,
                &cfg.client_static.public_key_bytes(),
                now_ms,
                DEFAULT_FLIGHT1_SKEW_MS,
            )
            .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

        let authz = MeshNodeAuthorizer::new(cfg.root_ca_pubkey_hex.clone());
        authz
            .authorize(
                &server_payload.server_cert,
                &server_payload.server_cert.claims.peer_id,
                now_ms,
                &Ed25519Verifier,
            )
            .map_err(|e| TunnelTransportError::AuthFailed(format!("server cert invalid: {e}")))?;

        Ok(Self {
            transport,
            noise,
            server_payload,
            next_rpc_id: 1,
            rpc_read_buf: Vec::new(),
        })
    }

    pub fn server_payload(&self) -> &NoiseFlight2Payload {
        &self.server_payload
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn noise_mut(&mut self) -> &mut NoiseTransport {
        &mut self.noise
    }

    /// Send an encrypted [`NoiseMuxFrame`] over the tunnel.
    pub async fn send_mux(&mut self, frame: &NoiseMuxFrame) -> Result<(), TunnelTransportError> {
        let pt = frame
            .encode()
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
        let ct = self
            .noise
            .encrypt_frame(&pt)
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
        self.transport.send_binary(ct).await
    }

    /// Receive and decrypt the next [`NoiseMuxFrame`].
    pub async fn recv_mux(&mut self) -> Result<Option<NoiseMuxFrame>, TunnelTransportError> {
        let Some(ct) = self.transport.recv_binary().await? else {
            return Ok(None);
        };
        let pt = self
            .noise
            .decrypt_frame(&ct)
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
        let frame = NoiseMuxFrame::decode(&pt)
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?;
        Ok(Some(frame))
    }

    /// Send a `NoiseLane::Control` Ping and await the matching Pong payload.
    pub async fn ping(&mut self, payload: &[u8]) -> Result<Vec<u8>, TunnelTransportError> {
        let mut body = Vec::with_capacity(1 + payload.len());
        body.push(NoiseControlOp::Ping as u8);
        body.extend_from_slice(payload);
        self.send_mux(&NoiseMuxFrame::new(NoiseLane::Control, body))
            .await?;
        let Some(frame) = self.recv_mux().await? else {
            return Err(TunnelTransportError::Closed);
        };
        if frame.lane != NoiseLane::Control
            || frame.payload.first() != Some(&(NoiseControlOp::Pong as u8))
        {
            return Err(TunnelTransportError::Protocol(
                "expected Control Pong reply".to_owned(),
            ));
        }
        Ok(frame.payload[1..].to_vec())
    }

    /// Initiate symmetric outbound key rotation (Noise §11.3) on the client->daemon cipher.
    pub async fn rekey_send(&mut self) -> Result<(), TunnelTransportError> {
        self.send_mux(&NoiseMuxFrame::new(
            NoiseLane::Control,
            vec![NoiseControlOp::Rekey as u8],
        ))
        .await?;
        self.noise
            .rekey_send()
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))
    }

    /// Execute one JSON-RPC request over `NoiseLane::RpcNdjson` and return its [`RpcResponse`].
    pub async fn call_rpc(
        &mut self,
        method: impl Into<String>,
        params: Value,
    ) -> Result<RpcResponse, TunnelTransportError> {
        let id = self.next_rpc_id;
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        let req = RpcRequest::new(RpcId::Number(id), method, params);
        let mut line = serde_json::to_vec(&req)
            .map_err(|e| TunnelTransportError::Protocol(format!("serialize RPC request: {e}")))?;
        line.push(b'\n');
        for chunk in line.chunks(MAX_OUTBOUND_RPC_CHUNK_BYTES) {
            self.send_mux(&NoiseMuxFrame::new(NoiseLane::RpcNdjson, chunk.to_vec()))
                .await?;
        }

        loop {
            if let Some(pos) = self.rpc_read_buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = self.rpc_read_buf.drain(..=pos).collect();
                let resp: RpcResponse = serde_json::from_slice(&raw_line).map_err(|e| {
                    TunnelTransportError::Protocol(format!("deserialize RPC response: {e}"))
                })?;
                return Ok(resp);
            }
            let Some(frame) = self.recv_mux().await? else {
                return Err(TunnelTransportError::Closed);
            };
            if frame.lane == NoiseLane::RpcNdjson {
                self.rpc_read_buf.extend_from_slice(&frame.payload);
            }
        }
    }

    /// Close the tunnel cleanly.
    pub async fn close(mut self) {
        let _ = self
            .send_mux(&NoiseMuxFrame::new(
                NoiseLane::Control,
                vec![NoiseControlOp::Close as u8],
            ))
            .await;
        self.transport.close_normal().await;
    }
}

/// Deterministic in-memory [`BinaryFrameTransport`] backed by bounded Tokio channels,
/// ideal for `epsilon-sim` adversarial MITM / replay / reorder / zero-plaintext-on-wire tests.
pub struct ChannelFrameTransport {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    closed_with_policy: Arc<std::sync::atomic::AtomicBool>,
}

impl ChannelFrameTransport {
    pub fn pair(
        capacity: usize,
    ) -> (
        Self,
        Self,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let (a_tx, b_rx) = mpsc::channel(capacity);
        let (b_tx, a_rx) = mpsc::channel(capacity);
        let a_policy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let b_policy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                tx: a_tx,
                rx: a_rx,
                closed_with_policy: Arc::clone(&a_policy),
            },
            Self {
                tx: b_tx,
                rx: b_rx,
                closed_with_policy: Arc::clone(&b_policy),
            },
            a_policy,
            b_policy,
        )
    }

    /// Construct a custom endpoint directly from channel halves (for MITM / wire-tap proxies).
    pub fn from_channels(
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
    ) -> (Self, Arc<std::sync::atomic::AtomicBool>) {
        let policy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                tx,
                rx,
                closed_with_policy: Arc::clone(&policy),
            },
            policy,
        )
    }
}

#[async_trait]
impl BinaryFrameTransport for ChannelFrameTransport {
    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError> {
        Ok(self.rx.recv().await)
    }

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TunnelTransportError> {
        self.tx
            .send(data)
            .await
            .map_err(|_| TunnelTransportError::Closed)
    }

    async fn close_policy(&mut self) {
        self.closed_with_policy
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.rx.close();
    }

    async fn close_normal(&mut self) {
        self.rx.close();
    }
}
