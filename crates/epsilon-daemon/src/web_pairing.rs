//! Thin `epsilon-daemon` adapter over `noise_ws_tunnel::web_pairing` (`PR-08`, ADR 0027).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_crypto::{
    CHACHA20_POLY1305_NONCE_LEN, Ed25519KeyPair, PairIdentityProof, X25519KeyPair, Zeroizing,
};
use epsilon_proto::{ProjectSlug, RpcError};
pub use noise_ws_tunnel::web_pairing::{
    MAX_WEB_PAIR_ATTEMPTS, MAX_WEB_PAIR_FRAME_BYTES, WebPairClientConfirm, WebPairClientHello,
    WebPairCompletion, WebPairHostHello, WebPairState, WebPairStatus, WebPairingHost,
    format_pin_display, format_web_pairing_uri, seal_web_pair_bundle,
};

pub type WebPairIssuedBundle = noise_ws_tunnel::web_pairing::WebPairIssuedBundle<ProjectSlug>;

/// Open a sealed [`WebPairIssuedBundle`] under the derived SPAKE2 `session_key`.
pub fn open_web_pair_bundle(
    completion: &WebPairCompletion,
    session_key: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<WebPairIssuedBundle, String> {
    noise_ws_tunnel::web_pairing::open_web_pair_bundle(completion, session_key, transcript_hash)
}

/// Reusable client-side SPAKE2 web pairing driver (for tests and CLI/browser parity).
#[allow(clippy::too_many_arguments)]
pub async fn execute_web_pairing_client<T: BinaryFrameTransport>(
    transport: &mut T,
    slot_id: &str,
    pin: &str,
    client_ed25519: &Ed25519KeyPair,
    client_x25519: &X25519KeyPair,
    label: Option<String>,
    scalar_entropy: [u8; 64],
    confirm_nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
    on_sas: impl FnOnce(&str, &PairIdentityProof),
) -> Result<(WebPairIssuedBundle, String), TunnelTransportError> {
    noise_ws_tunnel::web_pairing::execute_web_pairing_client(
        transport,
        slot_id,
        pin,
        client_ed25519,
        client_x25519,
        label,
        scalar_entropy,
        confirm_nonce,
        on_sas,
    )
    .await
}
use serde_json::{Value, json};

use crate::mesh_rpc::derive_daemon_relay_slot_id;
use crate::noise_tunnel::{BinaryFrameTransport, DaemonTunnelAdapter, TunnelTransportError};
use crate::state::DaemonState;

pub(crate) type WebPairingManager = noise_ws_tunnel::web_pairing::WebPairingManager<ProjectSlug>;
pub(crate) type WebPairSessionConfig =
    noise_ws_tunnel::web_pairing::WebPairSessionConfig<ProjectSlug>;
pub(crate) type WebPairConfirmApproved =
    noise_ws_tunnel::web_pairing::WebPairConfirmApproved<ProjectSlug>;
pub(crate) type WebPairConfirmOutcome =
    noise_ws_tunnel::web_pairing::WebPairConfirmOutcome<ProjectSlug>;

fn fill_nonce_12(state: &DaemonState) -> [u8; CHACHA20_POLY1305_NONCE_LEN] {
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    let a = state.rng().next_u64().to_le_bytes();
    let b = state.rng().next_u64().to_le_bytes();
    nonce[..8].copy_from_slice(&a);
    nonce[8..12].copy_from_slice(&b[..4]);
    nonce
}

/// Generate a 6-digit numeric SPAKE2 PIN using the daemon's injected `rng()` seam.
pub(crate) fn generate_web_pin(state: &DaemonState) -> Zeroizing<String> {
    let num = state.rng().next_u64() % 1_000_000;
    Zeroizing::new(format!("{num:06}"))
}

pub(crate) fn fill_rng_64(state: &DaemonState) -> [u8; 64] {
    let mut buf = [0u8; 64];
    for chunk in buf.as_chunks_mut::<8>().0 {
        *chunk = state.rng().next_u64().to_le_bytes();
    }
    buf
}

pub(crate) fn generate_web_slot_id(state: &DaemonState) -> String {
    let mut buf = [0u8; 16];
    for chunk in buf.as_chunks_mut::<8>().0 {
        *chunk = state.rng().next_u64().to_le_bytes();
    }
    hex::encode(buf)
}

#[async_trait]
impl WebPairingHost<ProjectSlug> for DaemonTunnelAdapter {
    fn now_ms(&self) -> u64 {
        self.0.clock().now_ms()
    }

    fn random_nonce_12(&self) -> [u8; CHACHA20_POLY1305_NONCE_LEN] {
        fill_nonce_12(&self.0)
    }

    fn web_sessions(&self) -> &Mutex<WebPairingManager> {
        &self.0.pairing_controller().web_sessions
    }

    async fn load_host_keys(
        &self,
    ) -> Result<(Ed25519KeyPair, X25519KeyPair), TunnelTransportError> {
        let bus_key = self
            .0
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| TunnelTransportError::AuthFailed(err.message))?;
        let tunnel_key = self
            .0
            .load_or_generate_tunnel_x25519_key()
            .await
            .map_err(|err| TunnelTransportError::AuthFailed(err.message))?;
        Ok((bus_key, tunnel_key))
    }
}

/// Serve one incoming `WIRE_TAG_PAIR_SPAKE2 (0x02)` stream over loopback WS or blind WSS relay.
pub async fn serve_web_pairing_stream<T: BinaryFrameTransport>(
    state: Arc<DaemonState>,
    transport: &mut T,
    first_frame: Vec<u8>,
    browser_origin: Option<String>,
) -> Result<(), TunnelTransportError> {
    let adapter = DaemonTunnelAdapter::new(state);
    noise_ws_tunnel::web_pairing::serve_web_pairing_stream(
        adapter,
        transport,
        first_frame,
        browser_origin,
    )
    .await
}

/// Complete the owner-side confirmation for an approved web pairing session by minting the
/// `SignedNodeCert`, saving `PeerRecord` with `bound_origin` + `tunnel_x25519_pubkey_hex`, and
/// encrypting & delivering [`WebPairIssuedBundle`] over the SPAKE2 channel.
pub(crate) async fn finalize_approved_web_pairing(
    state: &Arc<DaemonState>,
    approved: WebPairConfirmApproved,
) -> Result<Value, RpcError> {
    let tunnel_key = state.load_or_generate_tunnel_x25519_key().await?;
    let tunnel_pub_hex = tunnel_key.public_key_hex();
    let relay_slot_id = derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes());
    let loopback_ws_port = state.loopback_ws_port();

    let mint_res = state
        .mint_and_enroll_pair_peer_with_metadata(
            &approved.joiner_peer_id,
            &approved.label,
            approved.trust_tier,
            approved.can_enroll_ephemeral,
            approved.allowed_projects,
            approved.cert_ttl_ms,
            approved.browser_origin.clone(),
            Some(approved.joiner_x25519_pubkey_hex.clone()),
        )
        .await;

    match mint_res {
        Ok((v3_bundle, peer_record)) => {
            let web_bundle = WebPairIssuedBundle {
                issued_cert: v3_bundle.issued_cert.clone(),
                host_peer_id: v3_bundle.host_peer_id.clone(),
                host_label: v3_bundle.host_label.clone(),
                host_cert: v3_bundle.host_cert.clone(),
                mesh_ca_public_key_hex: v3_bundle.mesh_ca_public_key_hex.clone(),
                tunnel_x25519_pubkey_hex: tunnel_pub_hex,
                relay_slot_id,
                loopback_ws_port,
                bound_origin: approved.browser_origin.clone(),
            };
            let nonce = fill_nonce_12(state);
            let completion = seal_web_pair_bundle(
                &web_bundle,
                &approved.session_key,
                &approved.transcript_hash,
                nonce,
            )
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e))?;

            if let Some(tx) = approved.completion_tx {
                let _ = tx.send(completion);
            }

            let status = state
                .pairing_controller()
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned")
                .status(&approved.session_id, state.clock().now_ms());

            Ok(json!({
                "confirmed": true,
                "mode": "web",
                "peer_id": peer_record.peer_id,
                "label": peer_record.label,
                "trust_tier": peer_record.trust_tier,
                "bound_origin": peer_record.bound_origin,
                "tunnel_x25519_pubkey_hex": peer_record.tunnel_x25519_pubkey_hex,
                "cert_id": peer_record.cert.claims.cert_id,
                "cert_expires_at_ms": peer_record.cert.claims.expires_at_ms,
                "status": status,
            }))
        }
        Err(err) => {
            if let Some(tx) = approved.completion_tx {
                let _ = tx.send(WebPairCompletion::Rejected {
                    reason: err.message.clone(),
                });
            }
            Err(err)
        }
    }
}
