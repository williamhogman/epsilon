//! OS key-file persistence (`0600` + `O_NOFOLLOW` + `O_NONBLOCK`) and `iroh::SecretKey`
//! conversion adapters re-exported from [`iroh_mesh_bus::crypto`] (ADR 0016, ADR 0021,
//! `OPP-01`, `[D39]`, `[D50]`, `[D52]`, `[D85]`).
//!
//! All cryptographic primitives live in the single audited `epsilon-crypto` leaf crate.

pub use epsilon_crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, SwarmKey,
};
pub use iroh_mesh_bus::crypto::Ed25519KeyPairExt;
