//! Real `iroh 1.7.0` QUIC [`BusTransport`](epsilon_core::BusTransport), Ed25519 swarm CA
//! cryptography, and ChaCha20-Poly1305 AEAD zero-knowledge rendezvous cipher
//! (`[D39]`–`[D43]`, `[D49]`–`[D52]`, ADR 0016).

pub mod crypto;
pub mod iroh_transport;

pub use crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, SwarmKey,
};
pub use iroh_transport::{
    DEFAULT_FRAME_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS,
    DEFAULT_MAX_INBOX_FRAMES, EPSILON_BUS_ALPN, IrohBusConfig, IrohBusTransport, KeySource,
    MAX_ALPN_LEN, MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES, RelayConfig,
};
