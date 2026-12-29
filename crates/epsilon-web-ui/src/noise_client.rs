//! Thin `epsilon-web-ui` adapter over [`noise_ws_tunnel::client`] (`PR-05`, `PR-08`).
//!
//! Binds the brand-neutral `noise-ws-tunnel` client state machine to `epsilon-proto`'s
//! [`ProjectSlug`] certificate scope and [`ServerFrame`] NDJSON watermark inspector while
//! preserving 100% API and wire compatibility for `wasm_abi` and downstream tests.

#![forbid(unsafe_code)]

use epsilon_crypto::CHACHA20_POLY1305_NONCE_LEN;
use epsilon_proto::{PeerId, ProjectSlug, RpcId, ServerFrame};
pub use noise_ws_tunnel::client::{
    FrameWatermarkInspector, InspectedFrame, MAX_NDJSON_REASSEMBLY_BYTES,
    MAX_OUTBOUND_RPC_CHUNK_BYTES, MAX_QUEUED_EPHEMERAL_SEEDS, NOISE_TUNNEL_PROTOCOL_VERSION,
    NoiseBeginHandshakeResponse, NoiseDecryptFrameRequest, NoiseDecryptFrameResponse,
    NoiseEncryptRpcRequest, NoiseEncryptRpcResponse, NoiseFinishHandshakeRequest,
    NoiseFinishHandshakeResponse, NoopWatermarkInspector, PeerRouteKind, PromotionScopeWatermark,
    Spake2BeginWebPairRequest, Spake2BeginWebPairResponse, Spake2FinishWebPairRequest,
};

use crate::rendezvous_crypto::{NonceProvider as _, QueuedNonceProvider};

/// `epsilon-proto`-scoped [`noise_ws_tunnel::client::NoiseBeginHandshakeRequest`].
pub type NoiseBeginHandshakeRequest =
    noise_ws_tunnel::client::NoiseBeginHandshakeRequest<ProjectSlug>;

/// `epsilon-proto`-scoped [`noise_ws_tunnel::client::NoisePeerTransportState`].
pub type NoisePeerTransportState = noise_ws_tunnel::client::NoisePeerTransportState<ProjectSlug>;

/// `epsilon-proto`-scoped [`noise_ws_tunnel::client::WebPairIssuedBundle`].
pub type WebPairIssuedBundle = noise_ws_tunnel::client::WebPairIssuedBundle<ProjectSlug>;

/// `epsilon-proto`-scoped [`noise_ws_tunnel::client::Spake2FinishWebPairResponse`].
pub type Spake2FinishWebPairResponse =
    noise_ws_tunnel::client::Spake2FinishWebPairResponse<ProjectSlug>;

/// [`FrameWatermarkInspector`] for `epsilon-proto` [`ServerFrame`] NDJSON lines.
///
/// Tracks draining unary `ServerFrame::Response` numeric IDs on `RelayWss` and monotonic
/// per-`EventScope` `after_seq` watermarks on `ServerFrame::Event`.
#[derive(Debug, Clone, Copy, Default)]
pub struct EpsilonServerFrameWatermarkInspector;

impl FrameWatermarkInspector for EpsilonServerFrameWatermarkInspector {
    fn extract_event_seq(&self, ndjson_line: &str) -> Option<u64> {
        match serde_json::from_str::<ServerFrame>(ndjson_line).ok()? {
            ServerFrame::Event(env) if env.seq > 0 => Some(env.seq),
            _ => None,
        }
    }

    fn inspect_line(&self, ndjson_line: &str) -> Option<InspectedFrame> {
        match serde_json::from_str::<ServerFrame>(ndjson_line).ok()? {
            ServerFrame::Response(resp) => match resp.id {
                RpcId::Number(id) => Some(InspectedFrame::RpcResponseId(id)),
                _ => None,
            },
            ServerFrame::Event(env) if env.seq > 0 => {
                let scope_key = serde_json::to_string(&env.scope).ok()?;
                Some(InspectedFrame::EventWatermark {
                    scope_key,
                    seq: env.seq,
                })
            }
            _ => None,
        }
    }
}

struct RendezvousNonceAdapter<'a>(&'a QueuedNonceProvider);

impl noise_ws_tunnel::client::NonceProvider for RendezvousNonceAdapter<'_> {
    fn next_nonce(&self) -> Result<[u8; CHACHA20_POLY1305_NONCE_LEN], String> {
        self.0.next_nonce().map_err(|e| e.to_string())
    }
}

/// Deterministic multi-peer WASM `Noise_IK` + SPAKE2 client manager (`BTreeMap`-backed, ADR 0011).
#[derive(Debug, Default)]
pub struct NoiseClientManager(noise_ws_tunnel::client::NoiseClientManager<ProjectSlug>);

impl NoiseClientManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push one fresh 32-byte CSPRNG seed (from `window.crypto.getRandomValues`) into WASM memory.
    pub fn push_ephemeral_seed(&mut self, seed_bytes: &[u8]) -> Result<(), String> {
        self.0.push_ephemeral_seed(seed_bytes)
    }

    /// Borrow a peer's transport state (useful for telemetry & tests).
    pub fn peer(&self, peer_id: &PeerId) -> Option<&NoisePeerTransportState> {
        self.0.peer(peer_id)
    }

    /// Record a monotonic event watermark `seq` for `(peer_id, scope_key)`.
    pub fn record_scope_seq(&mut self, peer_id: &PeerId, scope_key: &str, seq: u64) {
        self.0.record_scope_seq(peer_id, scope_key, seq);
    }

    /// Begin a `Noise_IK` initiator handshake to `req.peer_id` on `req.route` (`LoopbackWs` or `RelayWss`).
    pub fn begin_handshake(
        &mut self,
        req: NoiseBeginHandshakeRequest,
    ) -> Result<NoiseBeginHandshakeResponse, String> {
        self.0.begin_handshake(req)
    }

    /// Complete a `Noise_IK` handshake by verifying Flight 2, daemon `SignedNodeCert`, Ed25519
    /// signature, and pinned `daemon_static_pub`, handling lossless `RelayWss -> LoopbackWs` promotion.
    pub fn finish_handshake(
        &mut self,
        req: NoiseFinishHandshakeRequest,
    ) -> Result<NoiseFinishHandshakeResponse, String> {
        self.0.finish_handshake(req)
    }

    /// Clear active/promoted transport state when a peer route disconnects or enters reconnecting.
    pub fn drop_route(&mut self, peer_id: &PeerId, route: Option<PeerRouteKind>) {
        self.0.drop_route(peer_id, route);
    }

    /// Encrypt one outbound JSON-RPC line into chunked 3-lane `NoiseLane::RpcNdjson` AEAD frame(s).
    pub fn encrypt_rpc(
        &mut self,
        req: NoiseEncryptRpcRequest,
    ) -> Result<NoiseEncryptRpcResponse, String> {
        self.0.encrypt_rpc(req)
    }

    /// Decrypt one inbound encrypted `NoiseTransport` binary frame from `req.peer_id`, inspecting
    /// reassembled `epsilon-proto` [`ServerFrame`] lines for draining RPCs and event watermarks.
    pub fn decrypt_frame(
        &mut self,
        req: NoiseDecryptFrameRequest,
    ) -> Result<NoiseDecryptFrameResponse, String> {
        self.0
            .decrypt_frame_with_inspector(req, &EpsilonServerFrameWatermarkInspector)
    }

    /// Begin SPAKE2 web browser pairing (`0x02` Frame 1: `WebPairClientHello`).
    pub fn spake2_begin_web_pair(
        &mut self,
        req: Spake2BeginWebPairRequest,
    ) -> Result<Spake2BeginWebPairResponse, String> {
        self.0.spake2_begin_web_pair(req)
    }

    /// Advance or complete SPAKE2 web browser pairing.
    pub fn spake2_finish_web_pair(
        &mut self,
        req: Spake2FinishWebPairRequest,
        nonces: &QueuedNonceProvider,
    ) -> Result<Spake2FinishWebPairResponse, String> {
        self.0
            .spake2_finish_web_pair(req, &RendezvousNonceAdapter(nonces))
    }
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{
        DaemonEvent, EventEnvelope, EventScope, RpcId, RpcOutcome, RpcResponse, ServerFrame,
    };

    use super::*;

    #[test]
    fn epsilon_server_frame_inspector_extracts_event_watermarks_and_rpc_ids() {
        let inspector = EpsilonServerFrameWatermarkInspector;

        let ev = ServerFrame::event(EventEnvelope {
            seq: 19,
            scope: EventScope::Global,
            event: DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Global,
                latest_seq: 19,
                snapshot: serde_json::json!({}),
            },
        });
        let ev_json = serde_json::to_string(&ev).unwrap();
        assert_eq!(inspector.extract_event_seq(&ev_json), Some(19));
        assert_eq!(
            inspector.inspect_line(&ev_json),
            Some(InspectedFrame::EventWatermark {
                scope_key: serde_json::to_string(&EventScope::Global).unwrap(),
                seq: 19,
            })
        );

        let resp = ServerFrame::Response(RpcResponse {
            id: RpcId::Number(42),
            outcome: RpcOutcome::Ok(serde_json::json!({"ok": true})),
        });
        let resp_json = serde_json::to_string(&resp).unwrap();
        assert_eq!(inspector.extract_event_seq(&resp_json), None);
        assert_eq!(
            inspector.inspect_line(&resp_json),
            Some(InspectedFrame::RpcResponseId(42))
        );

        assert_eq!(inspector.inspect_line("not valid json"), None);
    }
}
