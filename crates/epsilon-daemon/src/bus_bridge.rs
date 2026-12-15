//! Ultra-thin temporary bridge between L1 `epsilon-bus` traits/errors and L2 `epsilon-core`
//! traits/errors while `epsilon-crypto` (ADR 0021 Wave 1 `OPP-01`) lands in parallel.
//!
//! Zero domain logic lives here; `@foundation-director` can collapse the crypto trait adapters
//! once `epsilon-bus` and `epsilon-core` both re-export `epsilon-crypto`.

use std::sync::Arc;

use epsilon_bus::{
    BusClock, BusError, ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier,
    EnvelopeCipher as BusEnvelopeCipher, JoinCertAuthorizer as BusJoinCertAuthorizer,
    MeshNodeAuthorizer as BusMeshNodeAuthorizer, SignatureSigner as BusSignatureSigner,
    SignatureVerifier as BusSignatureVerifier,
};
use epsilon_core::{
    Clock as CoreClock, CoreError, CoreResult, EnvelopeCipher as CoreEnvelopeCipher,
    JoinCertAuthorizer as CoreJoinCertAuthorizer, MeshNodeAuthorizer as CoreMeshNodeAuthorizer,
    SignatureSigner as CoreSignatureSigner, SignatureVerifier as CoreSignatureVerifier,
};
use epsilon_proto::RpcError;

use crate::state::map_core_err;

/// Map a Layer 1 [`BusError`] into [`CoreError`] preserving fail-closed semantics.
pub fn bus_err_to_core(err: BusError) -> CoreError {
    match err {
        BusError::InvalidInput(msg) | BusError::InvalidEntry(msg) => CoreError::InvalidEntry(msg),
        BusError::NotFound(msg) => CoreError::NotFound(msg),
        BusError::Io(msg) => CoreError::Io(msg),
        BusError::Crypto(msg)
        | BusError::Unauthorized(msg)
        | BusError::InvalidState(msg)
        | BusError::LimitExceeded(msg)
        | BusError::Transport(msg) => CoreError::InvalidState(msg),
    }
}

/// Map a Layer 1 [`BusError`] into a JSON-RPC [`RpcError`].
pub fn map_bus_err(err: BusError) -> RpcError {
    map_core_err(bus_err_to_core(err))
}

/// Adapter exposing [`epsilon_bus::Ed25519Verifier`] as an [`epsilon_core::SignatureVerifier`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CoreEd25519Verifier;

impl CoreSignatureVerifier for CoreEd25519Verifier {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
        Ed25519Verifier.verify(public_key_hex, payload, signature_hex)
    }
}

/// Borrowed adapter exposing [`epsilon_bus::Ed25519KeyPair`] as an [`epsilon_core::SignatureSigner`].
#[derive(Debug, Clone, Copy)]
pub struct CoreEd25519Signer<'a>(pub &'a Ed25519KeyPair);

impl CoreSignatureSigner for CoreEd25519Signer<'_> {
    fn public_key_hex(&self) -> String {
        BusSignatureSigner::public_key_hex(self.0)
    }

    fn sign(&self, payload: &[u8]) -> String {
        BusSignatureSigner::sign(self.0, payload)
    }
}

/// Adapter exposing [`epsilon_bus::ChaCha20Poly1305Cipher`] as an [`epsilon_core::EnvelopeCipher`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CoreChaCha20Cipher;

impl CoreEnvelopeCipher for CoreChaCha20Cipher {
    fn encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CoreResult<Vec<u8>> {
        ChaCha20Poly1305Cipher
            .encrypt(key, nonce, aad, plaintext)
            .map_err(bus_err_to_core)
    }

    fn decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CoreResult<Vec<u8>> {
        ChaCha20Poly1305Cipher
            .decrypt(key, nonce, aad, ciphertext)
            .map_err(bus_err_to_core)
    }
}

/// Adapter exposing an [`epsilon_core::Clock`] as an [`epsilon_bus::BusClock`].
#[derive(Clone)]
pub struct BusClockAdapter(pub Arc<dyn CoreClock>);

impl BusClock for BusClockAdapter {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
}

/// Convert an [`epsilon_core::JoinCertAuthorizer`] into an [`epsilon_bus::JoinCertAuthorizer`].
pub fn core_to_bus_join_authorizer(authz: &CoreJoinCertAuthorizer) -> BusJoinCertAuthorizer {
    let mut out = BusJoinCertAuthorizer::new(
        authz.ca_public_key_hex(),
        authz.swarm_id().clone(),
        authz.project().cloned(),
    );
    out.revoke_certs(authz.revoked_cert_ids().iter().cloned());
    out
}

/// Convert an [`epsilon_core::MeshNodeAuthorizer`] into an [`epsilon_bus::MeshNodeAuthorizer`].
pub fn core_to_bus_mesh_authorizer(authz: &CoreMeshNodeAuthorizer) -> BusMeshNodeAuthorizer {
    let mut out = BusMeshNodeAuthorizer::new(authz.mesh_ca_public_key_hex());
    out.revoke_certs(authz.revoked_cert_ids().iter().cloned());
    out.revoke_peers(authz.revoked_peers().iter().cloned());
    out
}
