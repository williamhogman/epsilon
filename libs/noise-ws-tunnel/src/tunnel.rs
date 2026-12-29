//! Unified `Noise_IK_25519_ChaChaPoly_SHA256` authenticated tunnel (`serve_noise_ik_tunnel`)
//! shared identically by BOTH the loopback WebSocket listener (`loopback.rs`) and the outbound
//! blind-relay WSS tunnel (`relay.rs`).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use mesh_crypto::{
    AuthorizedNode, CryptoError, DEFAULT_FLIGHT1_SKEW_MS, Ed25519KeyPair, Ed25519Verifier,
    MAX_FLIGHT1_BYTES, MAX_NOISE_MUX_PAYLOAD_BYTES, MIN_FLIGHT1_BYTES, MeshNodeAuthorizer,
    NoiseFlight1Payload, NoiseFlight2Payload, NoiseIkInitiator, NoiseIkResponder, NoiseLane,
    NoiseMuxFrame, NoiseTransport, WIRE_TAG_NOISE_IK, X25519_KEY_LEN, X25519KeyPair, Zeroizing,
};
use mesh_wire::{RpcId, RpcRequest, RpcResponse, SignedNodeCert};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tracing::debug;

/// Authenticated peer context produced after fail-closed `Noise_IK` Flight 1 verification.
#[derive(Debug, Clone)]
pub struct AuthenticatedTunnelPeer<S = String> {
    pub auth_node: AuthorizedNode<S>,
    pub negotiated_protocol: u32,
    pub remote_client_version: Option<String>,
}

/// Local server credentials required to answer a `Noise_IK` Flight 1 handshake.
pub struct TunnelServerCredentials<S = String> {
    pub tunnel_key: X25519KeyPair,
    pub bus_key: Ed25519KeyPair,
    pub local_cert: SignedNodeCert<S>,
    pub server_version: Option<String>,
}

/// Host-injected authorization, clock, entropy, revocation, and replay-cache seam for
/// [`serve_noise_ik_tunnel`].
#[async_trait]
pub trait TunnelAuthorizer<S = String>: Send + Sync {
    /// Current wall-clock timestamp in milliseconds since Unix epoch.
    fn now_ms(&self) -> u64;

    /// Generate 32 cryptographically strong random bytes for the responder ephemeral key.
    fn random_bytes_32(&self) -> Zeroizing<[u8; 32]>;

    /// Load local tunnel X25519 key, Ed25519 identity signing key, and local node cert.
    async fn server_credentials(&self) -> Result<TunnelServerCredentials<S>, TunnelTransportError>;

    /// Subscribe to live revocation notifications. Invoked STRICTLY BEFORE
    /// [`Self::authorize_client_cert`] so concurrent revocations cannot race past verification.
    fn subscribe_revocations(&self) -> watch::Receiver<u64>;

    /// Authorize `client_cert` against the local Root CA, revocations, optional `expected_origin`,
    /// and live peer invariants.
    async fn authorize_client_cert(
        &self,
        client_cert: &SignedNodeCert<S>,
        expected_origin: Option<&str>,
        negotiated_protocol: u32,
        client_version: Option<&str>,
        now_ms: u64,
    ) -> Result<AuthorizedNode<S>, TunnelTransportError>;

    /// Re-verify that an already-authenticated peer has not been revoked or expired.
    async fn verify_peer_live(
        &self,
        peer: &AuthenticatedTunnelPeer<S>,
    ) -> Result<(), TunnelTransportError>;

    /// Check & insert Flight 1 ephemeral public key `e_c` into the replay cache.
    fn check_and_insert_flight1_replay(
        &self,
        ephemeral_pub: [u8; X25519_KEY_LEN],
        now_ms: u64,
    ) -> Result<(), TunnelTransportError>;
}

/// Host-injected session handler bridging decrypted `NoiseLane::RpcNdjson` byte streams.
#[async_trait]
pub trait TunnelSessionHandler<S = String>: Send + Sync {
    /// Serve one authenticated tunnel's decrypted NDJSON streams until EOF, error, or revocation.
    async fn serve_session(
        &self,
        peer: AuthenticatedTunnelPeer<S>,
        inbound: tokio::io::DuplexStream,
        outbound: tokio::io::DuplexStream,
        revocation_rx: watch::Receiver<u64>,
    );
}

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
    /// Graceful encrypted tunnel draining notification: `[0x05 || reason: u8 || eta_ms: u32 BE]`
    /// (ADR 0029).
    Draining = 0x05,
}

impl NoiseControlOp {
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Ping),
            0x02 => Some(Self::Pong),
            0x03 => Some(Self::Rekey),
            0x04 => Some(Self::Close),
            0x05 => Some(Self::Draining),
            _ => None,
        }
    }

    /// Encode a `NoiseLane::Control` `Draining` payload: `[0x05 || reason: u8 || eta_ms: u32 BE]`.
    pub fn encode_draining(reason: u8, eta_ms: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(6);
        out.push(Self::Draining as u8);
        out.push(reason);
        out.extend_from_slice(&eta_ms.to_be_bytes());
        out
    }

    /// Parse the 5-byte body following `NoiseControlOp::Draining` into `(reason, eta_ms)`.
    pub fn parse_draining_body(rest: &[u8]) -> Option<(u8, u32)> {
        if rest.len() != 5 {
            return None;
        }
        let reason = rest[0];
        let eta_ms = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
        Some((reason, eta_ms))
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
async fn send_binary_interruptible<T, A, S>(
    authorizer: &A,
    verified_peer: &AuthenticatedTunnelPeer<S>,
    transport: &mut T,
    data: Vec<u8>,
    revocation_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut Option<watch::Receiver<bool>>,
) -> SendInterruptOutcome
where
    T: BinaryFrameTransport,
    A: TunnelAuthorizer<S> + ?Sized,
    S: Send + Sync,
{
    if authorizer.now_ms() >= verified_peer.auth_node.expires_at_ms {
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
                if changed.is_err() || authorizer.verify_peer_live(verified_peer).await.is_err() {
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
                if authorizer.now_ms() >= verified_peer.auth_node.expires_at_ms {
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

struct VerifiedFlight1<S> {
    responder: NoiseIkResponder,
    remote_static_pub: [u8; X25519_KEY_LEN],
    verified_peer: AuthenticatedTunnelPeer<S>,
    local_cert: SignedNodeCert<S>,
    bus_key: Ed25519KeyPair,
    server_version: Option<String>,
    revocation_rx: watch::Receiver<u64>,
}

async fn verify_flight1_fail_closed<A, S>(
    authorizer: &A,
    first_frame: &[u8],
    expected_origin: Option<&str>,
) -> Result<VerifiedFlight1<S>, TunnelTransportError>
where
    A: TunnelAuthorizer<S> + ?Sized,
    S: DeserializeOwned + Send + Sync,
{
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

    let TunnelServerCredentials {
        tunnel_key,
        bus_key,
        local_cert,
        server_version,
    } = authorizer.server_credentials().await?;

    // Subscribe to revocation watch STRICTLY BEFORE loading PeerStore / verifying live peer status
    // so a concurrent revocation cannot race past us.
    let revocation_rx = authorizer.subscribe_revocations();

    let mut responder = NoiseIkResponder::new(tunnel_key.clone(), &[]);
    let f1 = responder
        .read_message_1(&first_frame[1..])
        .map_err(|e| TunnelTransportError::AuthFailed(format!("Noise Flight 1 decrypt: {e}")))?;

    let payload1: NoiseFlight1Payload<S> = serde_json::from_slice(&f1.payload)
        .map_err(|e| TunnelTransportError::AuthFailed(format!("Flight 1 JSON invalid: {e}")))?;

    if payload1.protocol_version == 0 {
        return Err(TunnelTransportError::AuthFailed(
            "Flight 1 protocol_version must be >= 1".to_owned(),
        ));
    }

    let now_ms = authorizer.now_ms();

    // 1. Verify ±120s timestamp skew and strict Ed25519 signature over `noise_ik_c2s_sign_input`.
    payload1
        .verify_signature(
            &f1.h_before_payload1,
            &tunnel_key.public_key_bytes(),
            now_ms,
            DEFAULT_FLIGHT1_SKEW_MS,
        )
        .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

    // 2. Authorize `client_cert`, optional `expected_origin`, and live peer invariants.
    let negotiated_protocol = payload1.protocol_version.min(NOISE_TUNNEL_PROTOCOL_VERSION);
    let auth_node = authorizer
        .authorize_client_cert(
            &payload1.client_cert,
            expected_origin,
            negotiated_protocol,
            payload1.client_version.as_deref(),
            now_ms,
        )
        .await?;

    let verified_peer = AuthenticatedTunnelPeer {
        auth_node,
        negotiated_protocol,
        remote_client_version: payload1.client_version,
    };

    // 3. Check & insert Flight 1 `e_c` into 240s replay cache AFTER cryptographic authentication so
    //    unauthenticated garbage cannot pollute the replay cache.
    authorizer.check_and_insert_flight1_replay(f1.remote_ephemeral_pub, now_ms)?;

    Ok(VerifiedFlight1 {
        responder,
        remote_static_pub: f1.remote_static_pub,
        verified_peer,
        local_cert,
        bus_key,
        server_version,
        revocation_rx,
    })
}

/// Serve one authenticated `Noise_IK_25519_ChaChaPoly_SHA256` tunnel session over any
/// [`BinaryFrameTransport`] (loopback WS, blind WSS relay virtual stream, or sim link).
///
/// Guarantees:
/// - Any Packet #1 verification failure emits **ZERO application bytes** and closes uniformly with
///   `CloseCode::Policy (1008)` and empty reason `""`.
/// - Bridges `NoiseLane::RpcNdjson` into [`TunnelSessionHandler`] with live `revocation_rx`
///   subscribed strictly BEFORE peer verification.
/// - Immediately tears down on live revocation, certificate expiry, AEAD tamper/reorder/replay, or
///   shutdown.
pub async fn serve_noise_ik_tunnel<T, A, H, S>(
    authorizer: Arc<A>,
    handler: Arc<H>,
    transport: &mut T,
    first_frame: Vec<u8>,
    expected_origin: Option<&str>,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
) -> Result<(), TunnelTransportError>
where
    T: BinaryFrameTransport,
    A: TunnelAuthorizer<S> + 'static,
    H: TunnelSessionHandler<S> + 'static,
    S: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let verified =
        match verify_flight1_fail_closed(&*authorizer, &first_frame, expected_origin).await {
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
        server_version,
        mut revocation_rx,
    } = verified;

    // Build and emit Flight 2 (`[WIRE_TAG_NOISE_IK || flight2_raw]`).
    let eph_seed = authorizer.random_bytes_32();
    let server_ts_ms = authorizer.now_ms();
    let negotiated_protocol = verified_peer.negotiated_protocol;
    let (flight2_raw, _h2, mut noise) = match responder.write_message_2_with(*eph_seed, |h2| {
        let payload2 = NoiseFlight2Payload::sign(
            local_cert,
            &bus_key,
            h2,
            &remote_static_pub,
            server_ts_ms,
            negotiated_protocol,
            server_version,
        );
        serde_json::to_vec(&payload2).map_err(|e| CryptoError::InvalidEntry(e.to_string()))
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
        &*authorizer,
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

    // Bridge `NoiseLane::RpcNdjson` into `TunnelSessionHandler` via two in-memory duplex pipes,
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

    let rpc_handler = Arc::clone(&handler);
    let rpc_peer = verified_peer.clone();
    let rpc_revocation_rx = revocation_rx.clone();
    let mut rpc_task = tokio::spawn(async move {
        rpc_handler
            .serve_session(rpc_peer, rpc_in_read, rpc_out_write, rpc_revocation_rx)
            .await;
    });

    let mut out_buf = vec![0u8; MAX_OUTBOUND_RPC_CHUNK_BYTES];
    let mut expiry_interval =
        tokio::time::interval(Duration::from_millis(TUNNEL_EXPIRY_CHECK_SLICE_MS));
    expiry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut policy_close = false;
    let mut tunnel_err: Option<TunnelTransportError> = None;

    loop {
        if authorizer.now_ms() >= verified_peer.auth_node.expires_at_ms {
            policy_close = true;
            break;
        }

        tokio::select! {
            biased;
            changed = revocation_rx.changed() => {
                if changed.is_err() || authorizer.verify_peer_live(&verified_peer).await.is_err() {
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
                if authorizer.now_ms() >= verified_peer.auth_node.expires_at_ms {
                    policy_close = true;
                    break;
                }
            }
            _ = &mut rpc_task => {
                break;
            }
            read_res = rpc_out_read.read(&mut out_buf) => {
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        // Re-check live revocation/expiry right before emitting any encrypted frame.
                        if authorizer.now_ms() >= verified_peer.auth_node.expires_at_ms
                            || authorizer.verify_peer_live(&verified_peer).await.is_err()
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
                            &*authorizer,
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
                                            &*authorizer,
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
                                    Some(NoiseControlOp::Draining) => {
                                        if let Some((reason, eta_ms)) =
                                            NoiseControlOp::parse_draining_body(rest)
                                        {
                                            debug!(
                                                reason,
                                                eta_ms,
                                                "received NoiseLane::Control Draining notification"
                                            );
                                        } else {
                                            policy_close = true;
                                            tunnel_err = Some(TunnelTransportError::Protocol(
                                                "Control Draining frame must be 5 bytes (reason + eta_ms)"
                                                    .to_owned(),
                                            ));
                                            break;
                                        }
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
pub struct NoiseIkClientConfig<S = String> {
    pub client_static: X25519KeyPair,
    pub client_ed25519: Ed25519KeyPair,
    pub client_cert: SignedNodeCert<S>,
    pub daemon_static_pub: [u8; X25519_KEY_LEN],
    pub root_ca_pubkey_hex: String,
    pub client_version: Option<String>,
}

/// Authenticated initiator side of a `Noise_IK` 3-lane tunnel.
pub struct NoiseIkClient<T: BinaryFrameTransport, S = String> {
    transport: T,
    noise: NoiseTransport,
    server_payload: NoiseFlight2Payload<S>,
    next_rpc_id: u64,
    rpc_read_buf: Vec<u8>,
}

impl<T: BinaryFrameTransport, S> NoiseIkClient<T, S> {
    /// Execute a full `Noise_IK` handshake over `transport`, verifying the daemon's `SignedNodeCert`
    /// and Ed25519 signature over `noise_ik_s2c_sign_input`.
    pub async fn connect(
        mut transport: T,
        cfg: &NoiseIkClientConfig<S>,
        ephemeral_seed: [u8; X25519_KEY_LEN],
        now_ms: u64,
    ) -> Result<Self, TunnelTransportError>
    where
        S: AsRef<str> + Clone + Eq + Ord + Serialize + DeserializeOwned,
    {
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
                serde_json::to_vec(&p1).map_err(|e| CryptoError::InvalidEntry(e.to_string()))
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

        let server_payload: NoiseFlight2Payload<S> = serde_json::from_slice(&payload2_bytes)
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

    pub fn server_payload(&self) -> &NoiseFlight2Payload<S> {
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

    /// Send a graceful `NoiseLane::Control` `Draining` signal (`[0x05 || reason || eta_ms]`).
    pub async fn send_draining(
        &mut self,
        reason: u8,
        eta_ms: u32,
    ) -> Result<(), TunnelTransportError> {
        self.send_mux(&NoiseMuxFrame::new(
            NoiseLane::Control,
            NoiseControlOp::encode_draining(reason, eta_ms),
        ))
        .await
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
