//! Thin `epsilon-daemon` adapter over `noise_ws_tunnel::tunnel` (`PR-08`, ADR 0011, ADR 0024).

use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, PeerStore};
use epsilon_crypto::{
    AuthorizedNode, Ed25519Verifier, MeshNodeAuthorizer, X25519_KEY_LEN, Zeroizing,
};
use epsilon_proto::{ProjectSlug, SignedNodeCert};
pub use noise_ws_tunnel::tunnel::{
    BinaryFrameTransport, ChannelFrameTransport, NOISE_TUNNEL_PROTOCOL_VERSION, NoiseControlOp,
    TunnelAuthorizer, TunnelSessionHandler, TunnelTransportError,
};

pub type AuthenticatedTunnelPeer = noise_ws_tunnel::tunnel::AuthenticatedTunnelPeer<ProjectSlug>;
pub type TunnelServerCredentials = noise_ws_tunnel::tunnel::TunnelServerCredentials<ProjectSlug>;
pub type NoiseIkClientConfig = noise_ws_tunnel::tunnel::NoiseIkClientConfig<ProjectSlug>;
pub type NoiseIkClient<T> = noise_ws_tunnel::tunnel::NoiseIkClient<T, ProjectSlug>;
use tokio::sync::watch;

use crate::mesh_authz::{RpcCallerContext, VerifiedMeshPeer};
use crate::mesh_rpc::{MAX_MESH_JSON_BYTES, ensure_non_symlink_dir, read_private_json};
use crate::server::serve_stream_with_caller;
use crate::state::DaemonState;

/// Daemon host adapter implementing `noise-ws-tunnel` server traits over `Arc<DaemonState>`.
#[derive(Clone)]
pub(crate) struct DaemonTunnelAdapter(pub(crate) Arc<DaemonState>);

impl DaemonTunnelAdapter {
    pub(crate) fn new(state: Arc<DaemonState>) -> Arc<Self> {
        Arc::new(Self(state))
    }

    pub(crate) fn to_verified_mesh_peer(peer: &AuthenticatedTunnelPeer) -> VerifiedMeshPeer {
        VerifiedMeshPeer {
            auth_node: peer.auth_node.clone(),
            hop_count: 0,
            negotiated_protocol: peer.negotiated_protocol,
            remote_daemon_version: peer.remote_client_version.clone(),
        }
    }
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

#[async_trait]
impl TunnelAuthorizer<ProjectSlug> for DaemonTunnelAdapter {
    fn now_ms(&self) -> u64 {
        self.0.clock().now_ms()
    }

    fn random_bytes_32(&self) -> Zeroizing<[u8; 32]> {
        let mut seed = Zeroizing::new([0u8; 32]);
        for chunk in seed.as_chunks_mut::<8>().0 {
            *chunk = self.0.rng().next_u64().to_le_bytes();
        }
        seed
    }

    async fn server_credentials(&self) -> Result<TunnelServerCredentials, TunnelTransportError> {
        let tunnel_key = self
            .0
            .load_or_generate_tunnel_x25519_key()
            .await
            .map_err(|e| TunnelTransportError::AuthFailed(e.message))?;
        let bus_key = self
            .0
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| TunnelTransportError::AuthFailed(e.message))?;
        let (local_cert, _peer_store) = load_mesh_auth_state(&self.0)
            .await
            .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;
        Ok(TunnelServerCredentials {
            tunnel_key,
            bus_key,
            local_cert,
            server_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        })
    }

    fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.0.subscribe_mesh_revocations()
    }

    async fn authorize_client_cert(
        &self,
        client_cert: &SignedNodeCert,
        expected_origin: Option<&str>,
        negotiated_protocol: u32,
        client_version: Option<&str>,
        now_ms: u64,
    ) -> Result<AuthorizedNode, TunnelTransportError> {
        let (local_cert, peer_store) = load_mesh_auth_state(&self.0)
            .await
            .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;
        let ca_pubkey_hex = local_cert
            .root_ca_public_key_hex()
            .ok_or_else(|| {
                TunnelTransportError::AuthFailed("local node cert missing root CA key".to_owned())
            })?
            .to_owned();

        let mut authz = MeshNodeAuthorizer::new(ca_pubkey_hex);
        peer_store.sync_revocations_to(&mut authz);
        let auth_node = authz
            .authorize(
                client_cert,
                &client_cert.claims.peer_id,
                now_ms,
                &Ed25519Verifier,
            )
            .map_err(|e| TunnelTransportError::AuthFailed(format!("cert authz failed: {e}")))?;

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

        let verified_peer = VerifiedMeshPeer {
            auth_node: auth_node.clone(),
            hop_count: 0,
            negotiated_protocol,
            remote_daemon_version: client_version.map(str::to_owned),
        };
        self.0
            .verify_mesh_peer_live(&verified_peer)
            .await
            .map_err(|e| TunnelTransportError::AuthFailed(e.message))?;

        Ok(auth_node)
    }

    async fn verify_peer_live(
        &self,
        peer: &AuthenticatedTunnelPeer,
    ) -> Result<(), TunnelTransportError> {
        let verified = Self::to_verified_mesh_peer(peer);
        self.0
            .verify_mesh_peer_live(&verified)
            .await
            .map_err(|e| TunnelTransportError::AuthFailed(e.message))
    }

    fn check_and_insert_flight1_replay(
        &self,
        ephemeral_pub: [u8; X25519_KEY_LEN],
        now_ms: u64,
    ) -> Result<(), TunnelTransportError> {
        self.0
            .check_and_insert_flight1_replay(ephemeral_pub, now_ms)
            .map_err(|e| TunnelTransportError::AuthFailed(format!("replay check failed: {e}")))
    }
}

#[async_trait]
impl TunnelSessionHandler<ProjectSlug> for DaemonTunnelAdapter {
    async fn serve_session(
        &self,
        peer: AuthenticatedTunnelPeer,
        inbound: tokio::io::DuplexStream,
        outbound: tokio::io::DuplexStream,
        revocation_rx: watch::Receiver<u64>,
    ) {
        let verified = Self::to_verified_mesh_peer(&peer);
        let caller = RpcCallerContext::MeshPeer(verified);
        let _ = serve_stream_with_caller(
            Arc::clone(&self.0),
            caller,
            inbound,
            outbound,
            Some(revocation_rx),
        )
        .await;
    }
}

/// Serve one authenticated `Noise_IK_25519_ChaChaPoly_SHA256` tunnel session over any
/// [`BinaryFrameTransport`] (loopback WS, blind WSS relay virtual stream, or sim link).
pub async fn serve_noise_ik_tunnel<T: BinaryFrameTransport>(
    state: Arc<DaemonState>,
    transport: &mut T,
    first_frame: Vec<u8>,
    expected_origin: Option<&str>,
    shutdown_rx: Option<watch::Receiver<bool>>,
) -> Result<(), TunnelTransportError> {
    let adapter = DaemonTunnelAdapter::new(state);
    noise_ws_tunnel::tunnel::serve_noise_ik_tunnel(
        Arc::clone(&adapter),
        adapter,
        transport,
        first_frame,
        expected_origin,
        shutdown_rx,
    )
    .await
}
