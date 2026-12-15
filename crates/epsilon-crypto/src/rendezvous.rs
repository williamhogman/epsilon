//! Zero-knowledge rendezvous envelope sealing/opening and `#fragment`-only
//! `MobilePairingBundle` URI parsing/formatting (`[D52]`, `PR-08`, ADR 0016, ADR 0021).

use epsilon_proto::{MobilePairingBundle, PeerId, RendezvousEnvelope, SwarmId};

use crate::encoding::{constant_time_eq, decode_base64, encode_base64, sha256_hex};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{CHACHA20_POLY1305_KEY_LEN, EnvelopeCipher};

const MAX_ID_LEN: usize = 128;

/// Compute the deterministic domain-separated SHA-256 routing tag for a swarm (`[D52]`).
///
/// Byte-for-byte identical across daemon, CLI, WASM WebUI, and iOS FFI.
pub fn hash_swarm_id(swarm_id: &SwarmId) -> String {
    let mut input = Vec::with_capacity(64 + swarm_id.as_str().len());
    input.extend_from_slice(b"epsilon.bus.rendezvous.swarm_id.v1\0");
    input.extend_from_slice(swarm_id.as_str().as_bytes());
    sha256_hex(&input)
}

/// Compute the authenticated metadata AAD for a zero-knowledge [`RendezvousEnvelope`] (`[D52]`).
pub fn rendezvous_aad(swarm_id_hash: &str, sender_peer: &PeerId, created_at_ms: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(b"epsilon.bus.rendezvous.aad.v1\0");
    aad.extend_from_slice(&(swarm_id_hash.len() as u64).to_be_bytes());
    aad.extend_from_slice(swarm_id_hash.as_bytes());
    aad.extend_from_slice(&(sender_peer.as_str().len() as u64).to_be_bytes());
    aad.extend_from_slice(sender_peer.as_str().as_bytes());
    aad.extend_from_slice(&created_at_ms.to_be_bytes());
    aad
}

/// Seal `plaintext` into a zero-knowledge [`RendezvousEnvelope`] with authenticated metadata AAD.
///
/// Takes an explicit `nonce` so both native OS CSPRNG callers and WASM host-injected entropy
/// callers share one single audited AEAD implementation (`PR-08`).
pub fn seal_rendezvous_envelope(
    swarm_id: &SwarmId,
    sender_peer: PeerId,
    nonce: &[u8],
    created_at_ms: u64,
    plaintext: &[u8],
    swarm_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    cipher: &dyn EnvelopeCipher,
) -> CryptoResult<RendezvousEnvelope> {
    validate_non_empty_id("swarm_id", swarm_id.as_str())?;
    PeerId::parse(sender_peer.as_str()).map_err(CryptoError::InvalidEntry)?;
    if nonce.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "rendezvous envelope nonce must not be empty".to_owned(),
        ));
    }
    let swarm_id_hash = hash_swarm_id(swarm_id);
    let aad = rendezvous_aad(&swarm_id_hash, &sender_peer, created_at_ms);
    let ciphertext = cipher.encrypt(swarm_key, nonce, &aad, plaintext)?;
    let env = RendezvousEnvelope {
        swarm_id_hash,
        sender_peer,
        nonce_b64: encode_base64(nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        created_at_ms,
    };
    env.validate().map_err(CryptoError::InvalidEntry)?;
    Ok(env)
}

/// Verify and decrypt a zero-knowledge [`RendezvousEnvelope`] fail-closed (`[D52]`, `PR-08`).
pub fn open_rendezvous_envelope(
    env: &RendezvousEnvelope,
    expected_swarm_id: &SwarmId,
    swarm_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    cipher: &dyn EnvelopeCipher,
) -> CryptoResult<Vec<u8>> {
    env.validate().map_err(CryptoError::InvalidEntry)?;
    let expected_hash = hash_swarm_id(expected_swarm_id);
    if !constant_time_eq(env.swarm_id_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(CryptoError::InvalidState(
            "rendezvous envelope swarm_id_hash does not match expected swarm".to_owned(),
        ));
    }
    let nonce = decode_base64(&env.nonce_b64)?;
    let ciphertext = decode_base64(&env.ciphertext_b64)?;
    let aad = rendezvous_aad(&env.swarm_id_hash, &env.sender_peer, env.created_at_ms);
    cipher.decrypt(swarm_key, &nonce, &aad, &ciphertext)
}

/// Parse and validate a strict `#fragment`-only `epsilon-pair://v1#...` pairing URI (`[D52]`, `PR-08`).
///
/// Rejects `?query` secrets, non-HTTPS remote URLs (while permitting loopback `http://`),
/// duplicate/unknown parameters, invalid keys, and invalid `SwarmId`/`PeerId` fail-closed.
pub fn parse_pairing_uri(raw: &str) -> CryptoResult<MobilePairingBundle> {
    MobilePairingBundle::from_pairing_uri(raw).map_err(CryptoError::InvalidInput)
}

/// Format a validated [`MobilePairingBundle`] as a strict `#fragment`-only `epsilon-pair://v1#...`
/// pairing URI (`[D52]`, `PR-08`).
pub fn format_pairing_uri(bundle: &MobilePairingBundle) -> CryptoResult<String> {
    bundle.to_pairing_uri().map_err(CryptoError::InvalidInput)
}

pub(crate) fn validate_non_empty_id(label: &str, value: &str) -> CryptoResult<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid {label}: must be 1..={MAX_ID_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid {label}: contains NUL or control characters"
        )));
    }
    Ok(())
}
