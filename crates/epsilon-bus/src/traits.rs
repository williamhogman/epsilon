//! Layer 1 transport, clock, signature, and AEAD cipher seams (`ADR 0020`, `ADR 0021`, `OPP-02`).
//!
//! Designed so `@foundation-director` can swap `SignatureSigner`, `SignatureVerifier`, and
//! `EnvelopeCipher` to re-export `epsilon-crypto` cleanly during Wave 1 integration.

use async_trait::async_trait;
use epsilon_proto::{PeerId, TransportLayer};

use crate::error::BusResult;

/// Deterministic wall-clock seam for certificate validity checks and rendezvous TTLs (`PR-01`).
pub trait BusClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Alias preserving concise `Clock` naming for callers.
pub use BusClock as Clock;

/// Pure signature verification seam (`[D39]` `[D50]`).
pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool;
}

/// Pure signature generation seam (`[D39]` `[D50]`).
pub trait SignatureSigner: Send + Sync {
    fn public_key_hex(&self) -> String;
    fn sign(&self, payload: &[u8]) -> String;
}

/// Pure AEAD cipher seam for zero-knowledge `RendezvousEnvelope`s (`[D52]`, `PR-08`).
pub trait EnvelopeCipher: Send + Sync {
    fn encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> BusResult<Vec<u8>>;

    fn decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> BusResult<Vec<u8>>;
}

/// Layered peer bus transport seam unifying local Unix sockets, `epsilon ssh`, `iroh` QUIC,
/// and deterministic test transports (ADR 0016, `[D42]` `[D43]`, `PR-01`).
#[async_trait]
pub trait BusTransport: Send + Sync {
    fn layer(&self) -> TransportLayer;
    fn local_peer_id(&self) -> &PeerId;
    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> BusResult<()>;
    async fn recv_frame(&self) -> BusResult<Option<(PeerId, String, Vec<u8>)>>;
}
