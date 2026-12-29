//! Pure Ristretto255 SPAKE2 PAKE pairing primitives (`PR-08`, ADR 0027).
//!
//! WASM-clean, `#[forbid(unsafe_code)]`, deterministic via explicit entropy inputs, with
//! constant-time key confirmation MAC verification, ChaCha20-Poly1305 AEAD identity proof
//! envelopes, and 6-digit SAS derivation compatible with [`crate::pairing::format_sas_display`].

#![forbid(unsafe_code)]

use std::fmt;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use mesh_wire::PeerId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::domain::ProtocolDomain;
use crate::encoding::{decode_base64, encode_base64, sha256};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier,
    EnvelopeCipher,
};

/// Strictly validate and canonicalize a mobile short PIN or high-entropy URI PIN.
///
/// Accepts:
/// - 6 to 8 decimal digits (ignoring `-` or space visual separators, e.g. `482-917` -> `482917`)
/// - `word-word-NNN` (`[a-z]{3,12}-[a-z]{3,12}-[0-9]{3}`, case-insensitive -> lowercase)
/// - High-entropy URI fragment secret (`[A-Za-z0-9_-]{16,128}`)
pub fn canonicalize_pin(raw: &str) -> CryptoResult<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::InvalidInput("PIN cannot be empty".to_owned()));
    }

    // Check 6..=8 digits with optional '-' / space separators.
    let stripped_digits: String = trimmed.chars().filter(|c| *c != '-' && *c != ' ').collect();
    if !stripped_digits.is_empty() && stripped_digits.chars().all(|c| c.is_ascii_digit()) {
        if (6..=8).contains(&stripped_digits.len()) {
            return Ok(Zeroizing::new(stripped_digits));
        }
        return Err(CryptoError::InvalidInput(format!(
            "numeric PIN must be 6 to 8 digits, got {}",
            stripped_digits.len()
        )));
    }

    // Check `word-word-NNN`.
    let lower = trimmed.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('-').collect();
    if parts.len() == 3
        && (3..=12).contains(&parts[0].len())
        && parts[0].bytes().all(|b| b.is_ascii_lowercase())
        && (3..=12).contains(&parts[1].len())
        && parts[1].bytes().all(|b| b.is_ascii_lowercase())
        && parts[2].len() == 3
        && parts[2].bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(Zeroizing::new(format!(
            "{}-{}-{}",
            parts[0], parts[1], parts[2]
        )));
    }

    // Check high-entropy URI token.
    if (16..=128).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Ok(Zeroizing::new(trimmed.to_owned()));
    }

    Err(CryptoError::InvalidInput(
        "PIN must be 6-8 digits, 'word-word-123', or a 16..128-char URL-safe secret".to_owned(),
    ))
}

/// Validate a 16..=64 lowercase hex pairing slot identifier.
pub fn validate_slot_id(slot_id: &str) -> CryptoResult<()> {
    if !(16..=64).contains(&slot_id.len())
        || !slot_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CryptoError::InvalidInput(
            "slot_id must be 16..=64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

fn spake2_point_m(domain: ProtocolDomain) -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(domain.spake2_m_seed)
}

fn spake2_point_n(domain: ProtocolDomain) -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(domain.spake2_n_seed)
}

fn password_scalar(domain: ProtocolDomain, slot_id: &str, canonical_pin: &str) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(domain.spake2_pw_domain);
    hasher.update([0x00]);
    hasher.update(slot_id.as_bytes());
    hasher.update([0x00]);
    hasher.update(canonical_pin.as_bytes());
    let mut wide: [u8; 64] = hasher.finalize().into();
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    scalar
}

fn derive_scalar_and_blinded_point(
    domain: ProtocolDomain,
    mut entropy: [u8; 64],
    w: Scalar,
    blinding_point: RistrettoPoint,
) -> (Scalar, [u8; 32]) {
    let mut counter: u64 = 0;
    let mut wide = entropy;
    loop {
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if s != Scalar::ZERO {
            let p = s * RISTRETTO_BASEPOINT_POINT + w * blinding_point;
            if !p.is_identity() {
                entropy.zeroize();
                return (s, p.compress().to_bytes());
            }
        }
        counter = counter.wrapping_add(1);
        let mut hasher = Sha512::new();
        hasher.update(domain.spake2_scalar_rehash_domain);
        hasher.update([0x00]);
        hasher.update(counter.to_be_bytes());
        hasher.update(entropy);
        wide = hasher.finalize().into();
    }
}

/// Validate that `bytes` decodes to a canonical non-identity Ristretto255 point.
pub fn validate_pake_point(bytes: &[u8; 32]) -> CryptoResult<()> {
    let _ = decode_non_identity_point(bytes)?;
    Ok(())
}

fn decode_non_identity_point(bytes: &[u8; 32]) -> CryptoResult<RistrettoPoint> {
    let compressed = CompressedRistretto(*bytes);
    let point = compressed.decompress().ok_or_else(|| {
        CryptoError::Crypto("invalid Ristretto255 PAKE point (malformed encoding)".to_owned())
    })?;
    if point.is_identity() {
        return Err(CryptoError::Crypto(
            "invalid Ristretto255 PAKE point (identity element)".to_owned(),
        ));
    }
    Ok(point)
}

fn compute_transcript_and_keys(
    domain: ProtocolDomain,
    slot_id: &str,
    p_a_bytes: &[u8; 32],
    p_b_bytes: &[u8; 32],
    k_bytes: &[u8; 32],
    w_bytes: &[u8; 32],
) -> Spake2DerivedKeys {
    let mut tt_in = Vec::with_capacity(200 + slot_id.len());
    tt_in.extend_from_slice(domain.spake2_tt_domain);
    tt_in.extend_from_slice(&(slot_id.len() as u32).to_be_bytes());
    tt_in.extend_from_slice(slot_id.as_bytes());
    tt_in.extend_from_slice(b"host");
    tt_in.extend_from_slice(b"joiner");
    tt_in.extend_from_slice(p_a_bytes);
    tt_in.extend_from_slice(p_b_bytes);
    tt_in.extend_from_slice(k_bytes);
    tt_in.extend_from_slice(w_bytes);
    let transcript_hash = sha256(&tt_in);
    tt_in.zeroize();

    let mut sk_in = Vec::with_capacity(domain.spake2_sk_domain.len() + 1 + 32);
    sk_in.extend_from_slice(domain.spake2_sk_domain);
    sk_in.push(0x00);
    sk_in.extend_from_slice(&transcript_hash);
    let session_key = Zeroizing::new(sha256(&sk_in));
    sk_in.zeroize();

    let mut hc_in = Vec::with_capacity(domain.spake2_hc_domain.len() + 1 + 32);
    hc_in.extend_from_slice(domain.spake2_hc_domain);
    hc_in.push(0x00);
    hc_in.extend_from_slice(&transcript_hash);
    let host_confirm_mac = sha256(&hc_in);

    let mut jc_in = Vec::with_capacity(domain.spake2_jc_domain.len() + 1 + 32);
    jc_in.extend_from_slice(domain.spake2_jc_domain);
    jc_in.push(0x00);
    jc_in.extend_from_slice(&transcript_hash);
    let joiner_confirm_mac = sha256(&jc_in);

    Spake2DerivedKeys {
        session_key,
        host_confirm_mac,
        joiner_confirm_mac,
        transcript_hash,
    }
}

/// Derive a 6-digit Short Authentication String (SAS) from a completed SPAKE2 transcript hash
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
///
/// The returned 6-digit string (`"042819"`) is directly compatible with
/// [`crate::pairing::format_sas_display`] and [`crate::pairing::verify_sas_code_ct`].
pub fn derive_pair_sas(transcript_hash: &[u8; 32]) -> String {
    derive_pair_sas_with_domain(ProtocolDomain::EPSILON_DEFAULT, transcript_hash)
}

/// Derive a 6-digit Short Authentication String (SAS) from a completed SPAKE2 transcript hash
/// with an explicit [`ProtocolDomain`].
pub fn derive_pair_sas_with_domain(domain: ProtocolDomain, transcript_hash: &[u8; 32]) -> String {
    let mut input = Vec::with_capacity(domain.spake2_sas_domain.len() + 1 + 32);
    input.extend_from_slice(domain.spake2_sas_domain);
    input.push(0x00);
    input.extend_from_slice(transcript_hash);
    let digest = sha256(&input);
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    format!("{:06}", raw % 1_000_000)
}

/// Keys derived from a completed SPAKE2-Ristretto255 exchange.
#[derive(Clone)]
pub struct Spake2DerivedKeys {
    pub session_key: Zeroizing<[u8; 32]>,
    pub host_confirm_mac: [u8; 32],
    pub joiner_confirm_mac: [u8; 32],
    pub transcript_hash: [u8; 32],
}

impl fmt::Debug for Spake2DerivedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spake2DerivedKeys")
            .field("session_key", &"<redacted>")
            .field("transcript_hash", &hex::encode(self.transcript_hash))
            .finish()
    }
}

/// Host-side SPAKE2 state (reusable across up to 3 joiner attempts on the same slot).
pub struct Spake2Host {
    domain: Option<Box<ProtocolDomain>>,
    slot_id: String,
    x: Scalar,
    w: Scalar,
    p_a_bytes: [u8; 32],
}

impl Drop for Spake2Host {
    fn drop(&mut self) {
        self.x.zeroize();
        self.w.zeroize();
    }
}

impl Spake2Host {
    /// Start a host-side SPAKE2 session deterministically from 64 bytes of scalar entropy
    /// using [`ProtocolDomain::EPSILON_DEFAULT`].
    ///
    /// Safe for `wasm32-unknown-unknown` and deterministic simulation.
    pub fn start_with_entropy(
        slot_id: &str,
        pin: &str,
        scalar_entropy: [u8; 64],
    ) -> CryptoResult<(Self, [u8; 32])> {
        Self::start_with_entropy_and_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            slot_id,
            pin,
            scalar_entropy,
        )
    }

    /// Start a host-side SPAKE2 session deterministically from 64 bytes of scalar entropy
    /// under an explicit [`ProtocolDomain`].
    pub fn start_with_entropy_and_domain(
        domain: ProtocolDomain,
        slot_id: &str,
        pin: &str,
        scalar_entropy: [u8; 64],
    ) -> CryptoResult<(Self, [u8; 32])> {
        validate_slot_id(slot_id)?;
        let canonical = canonicalize_pin(pin)?;
        let w = password_scalar(domain, slot_id, canonical.as_str());
        let (x, p_a_bytes) =
            derive_scalar_and_blinded_point(domain, scalar_entropy, w, spake2_point_m(domain));
        Ok((
            Self {
                domain: if domain == ProtocolDomain::EPSILON_DEFAULT {
                    None
                } else {
                    Some(Box::new(domain))
                },
                slot_id: slot_id.to_owned(),
                x,
                w,
                p_a_bytes,
            },
            p_a_bytes,
        ))
    }

    /// Start a host-side SPAKE2 session using an explicit RNG and [`ProtocolDomain::EPSILON_DEFAULT`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start(
        slot_id: &str,
        pin: &str,
        rng: &mut impl rand::RngCore,
    ) -> CryptoResult<(Self, [u8; 32])> {
        Self::start_with_domain(ProtocolDomain::EPSILON_DEFAULT, slot_id, pin, rng)
    }

    /// Start a host-side SPAKE2 session using an explicit RNG and [`ProtocolDomain`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start_with_domain(
        domain: ProtocolDomain,
        slot_id: &str,
        pin: &str,
        rng: &mut impl rand::RngCore,
    ) -> CryptoResult<(Self, [u8; 32])> {
        let mut entropy = [0u8; 64];
        rng.fill_bytes(&mut entropy);
        let res = Self::start_with_entropy_and_domain(domain, slot_id, pin, entropy);
        entropy.zeroize();
        res
    }

    pub fn p_a_bytes(&self) -> [u8; 32] {
        self.p_a_bytes
    }

    pub fn domain(&self) -> ProtocolDomain {
        self.domain
            .as_deref()
            .copied()
            .unwrap_or(ProtocolDomain::EPSILON_DEFAULT)
    }

    /// Derive shared session keys for an incoming joiner `pB` message.
    /// Does not consume `self` so the host can evaluate up to `MAX_PAIR_ATTEMPTS` attempts.
    pub fn derive_keys(&self, p_b_bytes: &[u8; 32]) -> CryptoResult<Spake2DerivedKeys> {
        let domain = self.domain();
        let p_b = decode_non_identity_point(p_b_bytes)?;
        let unblinded = p_b - self.w * spake2_point_n(domain);
        let k_point = self.x * unblinded;
        if k_point.is_identity() {
            return Err(CryptoError::Crypto(
                "invalid Ristretto255 PAKE shared point (identity element)".to_owned(),
            ));
        }
        let mut k_bytes = k_point.compress().to_bytes();
        let mut w_bytes = self.w.to_bytes();
        let keys = compute_transcript_and_keys(
            domain,
            &self.slot_id,
            &self.p_a_bytes,
            p_b_bytes,
            &k_bytes,
            &w_bytes,
        );
        k_bytes.zeroize();
        w_bytes.zeroize();
        Ok(keys)
    }
}

/// Joiner-side SPAKE2 state.
pub struct Spake2Joiner {
    domain: Option<Box<ProtocolDomain>>,
    slot_id: String,
    y: Scalar,
    w: Scalar,
    p_b_bytes: [u8; 32],
}

impl Drop for Spake2Joiner {
    fn drop(&mut self) {
        self.y.zeroize();
        self.w.zeroize();
    }
}

impl Spake2Joiner {
    /// Start a joiner-side SPAKE2 attempt deterministically from 64 bytes of scalar entropy
    /// using [`ProtocolDomain::EPSILON_DEFAULT`].
    ///
    /// Safe for `wasm32-unknown-unknown` and deterministic simulation.
    pub fn start_with_entropy(
        slot_id: &str,
        pin: &str,
        scalar_entropy: [u8; 64],
    ) -> CryptoResult<(Self, [u8; 32])> {
        Self::start_with_entropy_and_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            slot_id,
            pin,
            scalar_entropy,
        )
    }

    /// Start a joiner-side SPAKE2 attempt deterministically from 64 bytes of scalar entropy
    /// under an explicit [`ProtocolDomain`].
    pub fn start_with_entropy_and_domain(
        domain: ProtocolDomain,
        slot_id: &str,
        pin: &str,
        scalar_entropy: [u8; 64],
    ) -> CryptoResult<(Self, [u8; 32])> {
        validate_slot_id(slot_id)?;
        let canonical = canonicalize_pin(pin)?;
        let w = password_scalar(domain, slot_id, canonical.as_str());
        let (y, p_b_bytes) =
            derive_scalar_and_blinded_point(domain, scalar_entropy, w, spake2_point_n(domain));
        Ok((
            Self {
                domain: if domain == ProtocolDomain::EPSILON_DEFAULT {
                    None
                } else {
                    Some(Box::new(domain))
                },
                slot_id: slot_id.to_owned(),
                y,
                w,
                p_b_bytes,
            },
            p_b_bytes,
        ))
    }

    /// Start a joiner-side SPAKE2 attempt using an explicit RNG and [`ProtocolDomain::EPSILON_DEFAULT`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start(
        slot_id: &str,
        pin: &str,
        rng: &mut impl rand::RngCore,
    ) -> CryptoResult<(Self, [u8; 32])> {
        Self::start_with_domain(ProtocolDomain::EPSILON_DEFAULT, slot_id, pin, rng)
    }

    /// Start a joiner-side SPAKE2 attempt using an explicit RNG and [`ProtocolDomain`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start_with_domain(
        domain: ProtocolDomain,
        slot_id: &str,
        pin: &str,
        rng: &mut impl rand::RngCore,
    ) -> CryptoResult<(Self, [u8; 32])> {
        let mut entropy = [0u8; 64];
        rng.fill_bytes(&mut entropy);
        let res = Self::start_with_entropy_and_domain(domain, slot_id, pin, entropy);
        entropy.zeroize();
        res
    }

    pub fn p_b_bytes(&self) -> [u8; 32] {
        self.p_b_bytes
    }

    pub fn domain(&self) -> ProtocolDomain {
        self.domain
            .as_deref()
            .copied()
            .unwrap_or(ProtocolDomain::EPSILON_DEFAULT)
    }

    /// Derive shared session keys from the host's `pA` message.
    pub fn finish(self, p_a_bytes: &[u8; 32]) -> CryptoResult<Spake2DerivedKeys> {
        let domain = self.domain();
        let p_a = decode_non_identity_point(p_a_bytes)?;
        let unblinded = p_a - self.w * spake2_point_m(domain);
        let k_point = self.y * unblinded;
        if k_point.is_identity() {
            return Err(CryptoError::Crypto(
                "invalid Ristretto255 PAKE shared point (identity element)".to_owned(),
            ));
        }
        let mut k_bytes = k_point.compress().to_bytes();
        let mut w_bytes = self.w.to_bytes();
        let keys = compute_transcript_and_keys(
            domain,
            &self.slot_id,
            p_a_bytes,
            &self.p_b_bytes,
            &k_bytes,
            &w_bytes,
        );
        k_bytes.zeroize();
        w_bytes.zeroize();
        Ok(keys)
    }
}

// ============================================================================
// Key Confirmation + AEAD-Encrypted Signed PairIdentityProof
// ============================================================================

/// Role inside a PAKE pairing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRole {
    Host,
    Joiner,
}

impl PairRole {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Joiner => "joiner",
        }
    }
}

/// Ed25519-signed peer identity proof bound to the SPAKE2 transcript hash and encrypted
/// under the derived E2EE session key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairIdentityProof {
    pub role: PairRole,
    pub node_id: PeerId,
    pub node_pubkey_hex: String,
    pub x25519_pubkey_hex: String,
    pub transcript_hash_hex: String,
    pub sig_ed25519: String,
}

fn canonical_identity_proof_bytes(
    domain: ProtocolDomain,
    role: PairRole,
    node_id: &PeerId,
    node_pubkey_hex: &str,
    x25519_pubkey_hex: &str,
    transcript_hash_hex: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(200);
    for field in [
        domain.pair_id_domain,
        role.tag().as_bytes(),
        node_id.as_str().as_bytes(),
        node_pubkey_hex.as_bytes(),
        x25519_pubkey_hex.as_bytes(),
        transcript_hash_hex.as_bytes(),
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

impl PairIdentityProof {
    pub fn sign(
        role: PairRole,
        node_id: PeerId,
        keypair: &Ed25519KeyPair,
        x25519_pubkey_hex: impl Into<String>,
        transcript_hash: &[u8; 32],
    ) -> Self {
        Self::sign_with_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            role,
            node_id,
            keypair,
            x25519_pubkey_hex,
            transcript_hash,
        )
    }

    pub fn sign_with_domain(
        domain: ProtocolDomain,
        role: PairRole,
        node_id: PeerId,
        keypair: &Ed25519KeyPair,
        x25519_pubkey_hex: impl Into<String>,
        transcript_hash: &[u8; 32],
    ) -> Self {
        let node_pubkey_hex = keypair.public_key_hex();
        let x25519_pubkey_hex = x25519_pubkey_hex.into();
        let transcript_hash_hex = hex::encode(transcript_hash);
        let canonical = canonical_identity_proof_bytes(
            domain,
            role,
            &node_id,
            &node_pubkey_hex,
            &x25519_pubkey_hex,
            &transcript_hash_hex,
        );
        let sig_ed25519 = keypair.sign_bytes(&canonical);
        Self {
            role,
            node_id,
            node_pubkey_hex,
            x25519_pubkey_hex,
            transcript_hash_hex,
            sig_ed25519,
        }
    }

    pub fn verify(
        &self,
        expected_role: PairRole,
        expected_transcript: &[u8; 32],
    ) -> CryptoResult<()> {
        self.verify_with_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            expected_role,
            expected_transcript,
        )
    }

    pub fn verify_with_domain(
        &self,
        domain: ProtocolDomain,
        expected_role: PairRole,
        expected_transcript: &[u8; 32],
    ) -> CryptoResult<()> {
        if self.role != expected_role {
            return Err(CryptoError::Unauthorized(format!(
                "identity mismatch: expected '{}', got '{}'",
                expected_role.tag(),
                self.role.tag()
            )));
        }
        let expected_tt = hex::encode(expected_transcript);
        if self.transcript_hash_hex != expected_tt {
            return Err(CryptoError::Crypto(
                "PAKE key confirmation transcript hash mismatch".to_owned(),
            ));
        }
        if !PeerId::is_valid(self.node_id.as_str()) {
            return Err(CryptoError::InvalidInput("invalid peer node_id".to_owned()));
        }
        if self.node_id.as_str().len() == 64
            && self
                .node_id
                .as_str()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && self.node_id.as_str() != self.node_pubkey_hex
        {
            return Err(CryptoError::Unauthorized(format!(
                "identity mismatch: expected '{}', got '{}'",
                self.node_id.as_str(),
                self.node_pubkey_hex
            )));
        }
        if self.x25519_pubkey_hex.len() != 64
            || !self
                .x25519_pubkey_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(CryptoError::InvalidInput(
                "x25519_pubkey_hex must be 64 lowercase hex characters".to_owned(),
            ));
        }
        let canonical = canonical_identity_proof_bytes(
            domain,
            self.role,
            &self.node_id,
            &self.node_pubkey_hex,
            &self.x25519_pubkey_hex,
            &self.transcript_hash_hex,
        );
        if !Ed25519Verifier::verify_strict_hex(&self.node_pubkey_hex, &canonical, &self.sig_ed25519)
        {
            return Err(CryptoError::Crypto(
                "PairIdentityProof Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Wire confirmation frame exchanged through an untrusted pairing broker or relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairConfirmFrame {
    pub confirm_mac_hex: String,
    pub nonce_b64: String,
    pub encrypted_proof_b64: String,
}

fn pair_confirm_aad(
    domain: ProtocolDomain,
    slot_id: &str,
    role: PairRole,
    transcript_hash: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96 + slot_id.len());
    aad.extend_from_slice(domain.pair_confirm_aad_domain);
    aad.push(0x00);
    aad.extend_from_slice(slot_id.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(role.tag().as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(transcript_hash);
    aad
}

/// Deterministically seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`]
/// using an explicit 12-byte AEAD nonce (WASM-clean) and [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn seal_pair_confirm_frame_with_nonce(
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<PairConfirmFrame> {
    seal_pair_confirm_frame_with_nonce_and_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        slot_id,
        role,
        keys,
        proof,
        nonce,
    )
}

/// Deterministically seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`]
/// using an explicit 12-byte AEAD nonce and [`ProtocolDomain`].
pub fn seal_pair_confirm_frame_with_nonce_and_domain(
    domain: ProtocolDomain,
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<PairConfirmFrame> {
    let mac = match role {
        PairRole::Host => keys.host_confirm_mac,
        PairRole::Joiner => keys.joiner_confirm_mac,
    };
    let mut plaintext = serde_json::to_vec(proof)
        .map_err(|e| CryptoError::InvalidEntry(format!("PairIdentityProof encode failed: {e}")))?;
    let aad = pair_confirm_aad(domain, slot_id, role, &keys.transcript_hash);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(&keys.session_key, &nonce, &aad, &plaintext)?;
    plaintext.zeroize();
    Ok(PairConfirmFrame {
        confirm_mac_hex: hex::encode(mac),
        nonce_b64: encode_base64(&nonce),
        encrypted_proof_b64: encode_base64(&ciphertext),
    })
}

/// Seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`] using an explicit RNG.
#[cfg(not(target_arch = "wasm32"))]
pub fn seal_pair_confirm_frame(
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    rng: &mut impl rand::RngCore,
) -> CryptoResult<PairConfirmFrame> {
    seal_pair_confirm_frame_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        slot_id,
        role,
        keys,
        proof,
        rng,
    )
}

/// Seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`] using an explicit RNG
/// and [`ProtocolDomain`].
#[cfg(not(target_arch = "wasm32"))]
pub fn seal_pair_confirm_frame_with_domain(
    domain: ProtocolDomain,
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    rng: &mut impl rand::RngCore,
) -> CryptoResult<PairConfirmFrame> {
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    seal_pair_confirm_frame_with_nonce_and_domain(domain, slot_id, role, keys, proof, nonce)
}

/// Verify constant-time key confirmation MAC, AEAD-decrypt [`PairIdentityProof`], and verify
/// the peer's Ed25519 identity signature fail-closed using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn open_pair_confirm_frame(
    slot_id: &str,
    expected_role: PairRole,
    keys: &Spake2DerivedKeys,
    frame: &PairConfirmFrame,
) -> CryptoResult<PairIdentityProof> {
    open_pair_confirm_frame_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        slot_id,
        expected_role,
        keys,
        frame,
    )
}

/// Verify constant-time key confirmation MAC, AEAD-decrypt [`PairIdentityProof`], and verify
/// the peer's Ed25519 identity signature fail-closed under an explicit [`ProtocolDomain`].
pub fn open_pair_confirm_frame_with_domain(
    domain: ProtocolDomain,
    slot_id: &str,
    expected_role: PairRole,
    keys: &Spake2DerivedKeys,
    frame: &PairConfirmFrame,
) -> CryptoResult<PairIdentityProof> {
    let expected_mac = match expected_role {
        PairRole::Host => keys.host_confirm_mac,
        PairRole::Joiner => keys.joiner_confirm_mac,
    };
    let received_mac = hex::decode(&frame.confirm_mac_hex)
        .map_err(|_| CryptoError::Crypto("PAKE key confirmation failed".to_owned()))?;
    if received_mac.len() != 32 || !bool::from(expected_mac.ct_eq(&received_mac)) {
        return Err(CryptoError::Crypto(
            "PAKE key confirmation failed".to_owned(),
        ));
    }
    let nonce = decode_base64(&frame.nonce_b64)
        .map_err(|_| CryptoError::Crypto("PAKE key confirmation failed".to_owned()))?;
    let ciphertext = decode_base64(&frame.encrypted_proof_b64)
        .map_err(|_| CryptoError::Crypto("PAKE key confirmation failed".to_owned()))?;
    let aad = pair_confirm_aad(domain, slot_id, expected_role, &keys.transcript_hash);
    let mut plaintext = ChaCha20Poly1305Cipher
        .decrypt(&keys.session_key, &nonce, &aad, &ciphertext)
        .map_err(|_| CryptoError::Crypto("PAKE key confirmation failed".to_owned()))?;
    let parsed = serde_json::from_slice::<PairIdentityProof>(&plaintext)
        .map_err(|_| CryptoError::Crypto("PAKE key confirmation failed".to_owned()));
    plaintext.zeroize();
    let proof = parsed?;
    proof.verify_with_domain(domain, expected_role, &keys.transcript_hash)?;
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{format_sas_display, verify_sas_code_ct};
    use crate::x25519::X25519KeyPair;

    #[test]
    fn deterministic_spake2_roundtrip_and_sas() {
        let slot = "0123456789abcdef0123456789abcdef";
        let (host, p_a) = Spake2Host::start_with_entropy(slot, "482-917", [0x11; 64]).expect("h");
        let (joiner, p_b) =
            Spake2Joiner::start_with_entropy(slot, "482 917", [0x22; 64]).expect("j");

        let host_keys = host.derive_keys(&p_b).expect("host keys");
        let joiner_keys = joiner.finish(&p_a).expect("joiner keys");
        assert_eq!(*host_keys.session_key, *joiner_keys.session_key);
        assert_eq!(host_keys.transcript_hash, joiner_keys.transcript_hash);
        assert_eq!(host_keys.host_confirm_mac, joiner_keys.host_confirm_mac);
        assert_eq!(host_keys.joiner_confirm_mac, joiner_keys.joiner_confirm_mac);

        let host_sas = derive_pair_sas(&host_keys.transcript_hash);
        let joiner_sas = derive_pair_sas(&joiner_keys.transcript_hash);
        assert_eq!(host_sas, joiner_sas);
        assert_eq!(host_sas.len(), 6);
        assert!(verify_sas_code_ct(
            &host_sas,
            &format_sas_display(&joiner_sas)
        ));

        let host_ed = Ed25519KeyPair::from_secret_bytes(&[0x31; 32]);
        let joiner_ed = Ed25519KeyPair::from_secret_bytes(&[0x32; 32]);
        let host_x = X25519KeyPair::from_secret_bytes([0x41; 32]);
        let joiner_x = X25519KeyPair::from_secret_bytes([0x42; 32]);

        let joiner_proof = PairIdentityProof::sign(
            PairRole::Joiner,
            joiner_ed.peer_id(),
            &joiner_ed,
            joiner_x.public_key_hex(),
            &joiner_keys.transcript_hash,
        );
        let joiner_frame = seal_pair_confirm_frame_with_nonce(
            slot,
            PairRole::Joiner,
            &joiner_keys,
            &joiner_proof,
            [0x55; 12],
        )
        .expect("seal joiner");
        let opened_joiner =
            open_pair_confirm_frame(slot, PairRole::Joiner, &host_keys, &joiner_frame)
                .expect("open joiner");
        assert_eq!(opened_joiner, joiner_proof);

        let host_proof = PairIdentityProof::sign(
            PairRole::Host,
            host_ed.peer_id(),
            &host_ed,
            host_x.public_key_hex(),
            &host_keys.transcript_hash,
        );
        let host_frame = seal_pair_confirm_frame_with_nonce(
            slot,
            PairRole::Host,
            &host_keys,
            &host_proof,
            [0x66; 12],
        )
        .expect("seal host");
        let opened_host = open_pair_confirm_frame(slot, PairRole::Host, &joiner_keys, &host_frame)
            .expect("open host");
        assert_eq!(opened_host, host_proof);
    }

    #[test]
    fn wrong_pin_and_identity_point_fail_closed() {
        let slot = "0123456789abcdef0123456789abcdef";
        let (host, p_a) =
            Spake2Host::start_with_entropy(slot, "amber-cedar-123", [0x11; 64]).expect("host");
        let (joiner, p_b) =
            Spake2Joiner::start_with_entropy(slot, "amber-cedar-124", [0x22; 64]).expect("joiner");
        let host_keys = host.derive_keys(&p_b).expect("host keys");
        let joiner_keys = joiner.finish(&p_a).expect("joiner keys");
        assert_ne!(*host_keys.session_key, *joiner_keys.session_key);

        let ed = Ed25519KeyPair::from_secret_bytes(&[0x77; 32]);
        let proof = PairIdentityProof::sign(
            PairRole::Joiner,
            ed.peer_id(),
            &ed,
            "aa".repeat(32),
            &joiner_keys.transcript_hash,
        );
        let frame = seal_pair_confirm_frame_with_nonce(
            slot,
            PairRole::Joiner,
            &joiner_keys,
            &proof,
            [0x99; 12],
        )
        .expect("seal");
        assert!(open_pair_confirm_frame(slot, PairRole::Joiner, &host_keys, &frame).is_err());

        // Identity Ristretto point (32 zero bytes) must fail closed.
        assert!(host.derive_keys(&[0u8; 32]).is_err());
    }

    #[test]
    fn zero_entropy_rehashes_deterministically_to_valid_point() {
        let slot = "0123456789abcdef0123456789abcdef";
        let (host, p_a) = Spake2Host::start_with_entropy(slot, "123456", [0u8; 64]).expect("h");
        let (joiner, p_b) = Spake2Joiner::start_with_entropy(slot, "123456", [0u8; 64]).expect("j");
        let hk = host.derive_keys(&p_b).expect("hk");
        let jk = joiner.finish(&p_a).expect("jk");
        assert_eq!(*hk.session_key, *jk.session_key);
    }
}
