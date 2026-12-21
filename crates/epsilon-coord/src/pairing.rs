//! PAKE + mobile-friendly short PIN pairing broker using SPAKE2 over Ristretto255 (ADR 0027).
//!
//! Supports both `#fragment`-only invite URIs (`eps://pair/v1?coord=...&slot=...#pin=...`)
//! and human-typable mobile PINs (6-8 digits or `word-word-123`). The coordinator never sees
//! the PIN and permanently burns the slot (`410 Gone`) after [`MAX_PAIR_ATTEMPTS`] (3) failed
//! attempts.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use epsilon_crypto::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier,
    EnvelopeCipher, Zeroize, Zeroizing, decode_base64, encode_base64, sha256,
};
use epsilon_proto::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use url::Url;

use crate::auth::TokenBucket;
use crate::config::{
    MAX_CONFIGURABLE_PIN_ATTEMPTS, MIN_PAIR_TTL_MS, MIN_PIN_ATTEMPTS, PairingLimits,
};
use crate::error::{CoordError, CoordResult};

/// Invite URI scheme and authority prefix for coordinator pairing.
pub const PAIR_URI_PREFIX: &str = "eps://pair/v1";

const SPAKE2_M_SEED: &[u8] = b"eps-spake2-v1-M";
const SPAKE2_N_SEED: &[u8] = b"eps-spake2-v1-N";
const SPAKE2_PW_DOMAIN: &[u8] = b"eps-spake2-v1-pw";
const SPAKE2_TT_DOMAIN: &[u8] = b"eps-spake2-v1-tt";
const SPAKE2_SK_DOMAIN: &[u8] = b"eps-spake2-v1-sk";
const SPAKE2_HC_DOMAIN: &[u8] = b"eps-spake2-v1-hc";
const SPAKE2_JC_DOMAIN: &[u8] = b"eps-spake2-v1-jc";
const PAIR_ID_DOMAIN: &[u8] = b"eps-pair-id-v1";
const PAIR_CONFIRM_AAD_DOMAIN: &[u8] = b"eps-pair-confirm-v1";

/// Unambiguous 64-word lowercase list for `word-word-123` mobile short PINs.
const PIN_WORDS: [&str; 64] = [
    "acorn", "alder", "amber", "apple", "aspen", "atlas", "badge", "basil", "birch", "bloom",
    "brisk", "brook", "cairn", "cedar", "chalk", "cider", "cliff", "cloud", "clover", "coral",
    "crane", "creek", "crest", "cypress", "daisy", "delta", "dune", "ember", "falcon", "fern",
    "field", "finch", "fjord", "flame", "flint", "flora", "frost", "glade", "grain", "grove",
    "harbor", "hazel", "heath", "heron", "holly", "ivory", "jasper", "larch", "laurel", "lemon",
    "lilac", "linden", "lotus", "maple", "marsh", "meadow", "moss", "olive", "orchid", "otter",
    "pebble", "pine", "quartz", "river",
];

/// Supported human-typable mobile short PIN formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinFormat {
    /// 6 decimal digits formatted visually as `NNN-NNN` (canonical `NNNNNN`).
    Digits6,
    /// 8 decimal digits formatted visually as `NNNN-NNNN` (canonical `NNNNNNNN`).
    Digits8,
    /// Two words + 3 digits formatted as `word-word-NNN`.
    WordWordDigits,
}

/// Generate a fresh mobile-friendly short PIN from `rng`.
pub fn generate_mobile_pin(format: PinFormat, rng: &mut impl RngCore) -> Zeroizing<String> {
    match format {
        PinFormat::Digits6 => {
            let n = rng.next_u32() % 1_000_000;
            Zeroizing::new(format!("{:03}-{:03}", n / 1000, n % 1000))
        }
        PinFormat::Digits8 => {
            let n = rng.next_u32() % 100_000_000;
            Zeroizing::new(format!("{:04}-{:04}", n / 10_000, n % 10_000))
        }
        PinFormat::WordWordDigits => {
            let w1 = PIN_WORDS[(rng.next_u32() as usize) % PIN_WORDS.len()];
            let w2 = PIN_WORDS[(rng.next_u32() as usize) % PIN_WORDS.len()];
            let digits = rng.next_u32() % 1000;
            Zeroizing::new(format!("{w1}-{w2}-{digits:03}"))
        }
    }
}

/// Strictly validate and canonicalize a mobile short PIN or high-entropy URI PIN.
///
/// Accepts:
/// - 6 to 8 decimal digits (ignoring `-` or space visual separators, e.g. `482-917` -> `482917`)
/// - `word-word-NNN` (`[a-z]{3,12}-[a-z]{3,12}-[0-9]{3}`, case-insensitive -> lowercase)
/// - High-entropy URI fragment secret (`[A-Za-z0-9_-]{16,128}`)
pub fn canonicalize_pin(raw: &str) -> CoordResult<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoordError::InvalidPin("PIN cannot be empty".to_owned()));
    }

    // Check 6..=8 digits with optional '-' / space separators.
    let stripped_digits: String = trimmed.chars().filter(|c| *c != '-' && *c != ' ').collect();
    if !stripped_digits.is_empty() && stripped_digits.chars().all(|c| c.is_ascii_digit()) {
        if (6..=8).contains(&stripped_digits.len()) {
            return Ok(Zeroizing::new(stripped_digits));
        }
        return Err(CoordError::InvalidPin(format!(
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

    Err(CoordError::InvalidPin(
        "PIN must be 6-8 digits, 'word-word-123', or a 16..128-char URL-safe secret".to_owned(),
    ))
}

/// `#fragment`-only PAKE pairing invite URI (`eps://pair/v1?coord=...&slot=...#pin=...`).
///
/// The secret PIN lives strictly in the URL `#fragment` (never sent in HTTP requests or logs)
/// and is redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct PairInviteUri {
    pub coord_url: String,
    pub slot_id: String,
    pub pin: Zeroizing<String>,
}

impl fmt::Debug for PairInviteUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairInviteUri")
            .field("coord_url", &self.coord_url)
            .field("slot_id", &self.slot_id)
            .field("pin", &"<redacted>")
            .finish()
    }
}

impl PairInviteUri {
    pub fn new(
        coord_url: impl Into<String>,
        slot_id: impl Into<String>,
        pin: impl Into<String>,
    ) -> CoordResult<Self> {
        let coord_url = coord_url.into();
        let slot_id = slot_id.into();
        let pin_raw = pin.into();
        validate_slot_id(&slot_id)?;
        let _ = canonicalize_pin(&pin_raw)?;
        let parsed = Url::parse(&coord_url)
            .map_err(|e| CoordError::InvalidInput(format!("invalid coord URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(CoordError::InvalidInput(
                "coord URL must use http or https".to_owned(),
            ));
        }
        Ok(Self {
            coord_url: coord_url.trim_end_matches('/').to_owned(),
            slot_id,
            pin: Zeroizing::new(pin_raw),
        })
    }

    /// Format as `eps://pair/v1?coord=...&slot=...#pin=...` keeping the secret strictly in `#fragment`.
    pub fn format_uri(&self) -> CoordResult<String> {
        let mut url = Url::parse(PAIR_URI_PREFIX)
            .map_err(|e| CoordError::InvalidInput(format!("base URI error: {e}")))?;
        url.query_pairs_mut()
            .append_pair("coord", &self.coord_url)
            .append_pair("slot", &self.slot_id);
        url.set_fragment(Some(&format!("pin={}", self.pin.as_str())));
        Ok(url.into())
    }

    /// Parse `eps://pair/v1?coord=...&slot=...#pin=...`, failing closed if `pin` appears in the
    /// query string instead of `#fragment`.
    pub fn parse_uri(raw: &str) -> CoordResult<Self> {
        let trimmed = raw.trim();
        let url = Url::parse(trimmed)
            .map_err(|e| CoordError::InvalidInput(format!("invalid pair URI: {e}")))?;
        if url.scheme() != "eps" || url.host_str() != Some("pair") || url.path() != "/v1" {
            return Err(CoordError::InvalidInput(
                "pair URI must start with eps://pair/v1".to_owned(),
            ));
        }
        let mut coord_url: Option<String> = None;
        let mut slot_id: Option<String> = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "coord" => coord_url = Some(v.into_owned()),
                "slot" => slot_id = Some(v.into_owned()),
                "pin" | "secret" => {
                    return Err(CoordError::InvalidInput(
                        "pair URI secret/PIN must be in #fragment, never in query string"
                            .to_owned(),
                    ));
                }
                _ => {
                    return Err(CoordError::InvalidInput(format!(
                        "unexpected query parameter '{k}' in pair URI"
                    )));
                }
            }
        }
        let coord_url = coord_url
            .ok_or_else(|| CoordError::InvalidInput("pair URI missing 'coord' param".to_owned()))?;
        let slot_id = slot_id
            .ok_or_else(|| CoordError::InvalidInput("pair URI missing 'slot' param".to_owned()))?;
        let fragment = url.fragment().ok_or_else(|| {
            CoordError::InvalidInput("pair URI missing #pin=... fragment".to_owned())
        })?;
        let pin = fragment.strip_prefix("pin=").ok_or_else(|| {
            CoordError::InvalidInput("pair URI fragment must be #pin=...".to_owned())
        })?;
        Self::new(coord_url, slot_id, pin)
    }
}

/// Validate a 16..=64 hex pairing slot identifier.
pub fn validate_slot_id(slot_id: &str) -> CoordResult<()> {
    if !(16..=64).contains(&slot_id.len())
        || !slot_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoordError::InvalidInput(
            "slot_id must be 16..=64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

// ============================================================================
// SPAKE2 over Ristretto255
// ============================================================================

fn spake2_point_m() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(SPAKE2_M_SEED)
}

fn spake2_point_n() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(SPAKE2_N_SEED)
}

fn password_scalar(slot_id: &str, canonical_pin: &str) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(SPAKE2_PW_DOMAIN);
    hasher.update([0x00]);
    hasher.update(slot_id.as_bytes());
    hasher.update([0x00]);
    hasher.update(canonical_pin.as_bytes());
    let mut wide: [u8; 64] = hasher.finalize().into();
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    scalar
}

fn random_nonzero_scalar(rng: &mut impl RngCore) -> Scalar {
    loop {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if s != Scalar::ZERO {
            return s;
        }
    }
}

fn decode_non_identity_point(bytes: &[u8; 32]) -> CoordResult<RistrettoPoint> {
    let compressed = CompressedRistretto(*bytes);
    let point = compressed
        .decompress()
        .ok_or(CoordError::InvalidPakePoint)?;
    if point.is_identity() {
        return Err(CoordError::InvalidPakePoint);
    }
    Ok(point)
}

fn compute_transcript_and_keys(
    slot_id: &str,
    p_a_bytes: &[u8; 32],
    p_b_bytes: &[u8; 32],
    k_bytes: &[u8; 32],
    w_bytes: &[u8; 32],
) -> Spake2DerivedKeys {
    let mut tt_in = Vec::with_capacity(200 + slot_id.len());
    tt_in.extend_from_slice(SPAKE2_TT_DOMAIN);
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

    let mut sk_in = Vec::with_capacity(SPAKE2_SK_DOMAIN.len() + 1 + 32);
    sk_in.extend_from_slice(SPAKE2_SK_DOMAIN);
    sk_in.push(0x00);
    sk_in.extend_from_slice(&transcript_hash);
    let session_key = Zeroizing::new(sha256(&sk_in));
    sk_in.zeroize();

    let mut hc_in = Vec::with_capacity(SPAKE2_HC_DOMAIN.len() + 1 + 32);
    hc_in.extend_from_slice(SPAKE2_HC_DOMAIN);
    hc_in.push(0x00);
    hc_in.extend_from_slice(&transcript_hash);
    let host_confirm_mac = sha256(&hc_in);

    let mut jc_in = Vec::with_capacity(SPAKE2_JC_DOMAIN.len() + 1 + 32);
    jc_in.extend_from_slice(SPAKE2_JC_DOMAIN);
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
    /// Start a host-side SPAKE2 session for `slot_id` and `pin`.
    /// Returns `(host_state, p_a_bytes)` where `p_a_bytes` is safe to post to the untrusted broker.
    pub fn start(
        slot_id: &str,
        pin: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<(Self, [u8; 32])> {
        validate_slot_id(slot_id)?;
        let canonical = canonicalize_pin(pin)?;
        let w = password_scalar(slot_id, canonical.as_str());
        let m = spake2_point_m();
        loop {
            let x = random_nonzero_scalar(rng);
            let p_a = x * RISTRETTO_BASEPOINT_POINT + w * m;
            if p_a.is_identity() {
                continue;
            }
            let p_a_bytes = p_a.compress().to_bytes();
            return Ok((
                Self {
                    slot_id: slot_id.to_owned(),
                    x,
                    w,
                    p_a_bytes,
                },
                p_a_bytes,
            ));
        }
    }

    pub fn p_a_bytes(&self) -> [u8; 32] {
        self.p_a_bytes
    }

    /// Derive shared session keys for an incoming joiner `pB` message.
    /// Does not consume `self` so the host can evaluate up to `MAX_PAIR_ATTEMPTS` attempts.
    pub fn derive_keys(&self, p_b_bytes: &[u8; 32]) -> CoordResult<Spake2DerivedKeys> {
        let p_b = decode_non_identity_point(p_b_bytes)?;
        let unblinded = p_b - self.w * spake2_point_n();
        let k_point = self.x * unblinded;
        if k_point.is_identity() {
            return Err(CoordError::InvalidPakePoint);
        }
        let mut k_bytes = k_point.compress().to_bytes();
        let mut w_bytes = self.w.to_bytes();
        let keys = compute_transcript_and_keys(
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
    /// Start a joiner-side SPAKE2 attempt for `slot_id` and `pin`.
    pub fn start(
        slot_id: &str,
        pin: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<(Self, [u8; 32])> {
        validate_slot_id(slot_id)?;
        let canonical = canonicalize_pin(pin)?;
        let w = password_scalar(slot_id, canonical.as_str());
        let n = spake2_point_n();
        loop {
            let y = random_nonzero_scalar(rng);
            let p_b = y * RISTRETTO_BASEPOINT_POINT + w * n;
            if p_b.is_identity() {
                continue;
            }
            let p_b_bytes = p_b.compress().to_bytes();
            return Ok((
                Self {
                    slot_id: slot_id.to_owned(),
                    y,
                    w,
                    p_b_bytes,
                },
                p_b_bytes,
            ));
        }
    }

    pub fn p_b_bytes(&self) -> [u8; 32] {
        self.p_b_bytes
    }

    /// Derive shared session keys from the host's `pA` message.
    pub fn finish(self, p_a_bytes: &[u8; 32]) -> CoordResult<Spake2DerivedKeys> {
        let p_a = decode_non_identity_point(p_a_bytes)?;
        let unblinded = p_a - self.w * spake2_point_m();
        let k_point = self.y * unblinded;
        if k_point.is_identity() {
            return Err(CoordError::InvalidPakePoint);
        }
        let mut k_bytes = k_point.compress().to_bytes();
        let mut w_bytes = self.w.to_bytes();
        let keys = compute_transcript_and_keys(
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
    fn tag(self) -> &'static str {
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
    role: PairRole,
    node_id: &PeerId,
    node_pubkey_hex: &str,
    x25519_pubkey_hex: &str,
    transcript_hash_hex: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(200);
    for field in [
        PAIR_ID_DOMAIN,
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
        let node_pubkey_hex = keypair.public_key_hex();
        let x25519_pubkey_hex = x25519_pubkey_hex.into();
        let transcript_hash_hex = hex::encode(transcript_hash);
        let canonical = canonical_identity_proof_bytes(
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
    ) -> CoordResult<()> {
        if self.role != expected_role {
            return Err(CoordError::IdentityMismatch {
                expected: expected_role.tag().to_owned(),
                actual: self.role.tag().to_owned(),
            });
        }
        let expected_tt = hex::encode(expected_transcript);
        if self.transcript_hash_hex != expected_tt {
            return Err(CoordError::KeyConfirmationFailed);
        }
        if !PeerId::is_valid(self.node_id.as_str()) {
            return Err(CoordError::InvalidInput("invalid peer node_id".to_owned()));
        }
        if self.node_id.as_str().len() == 64
            && self
                .node_id
                .as_str()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && self.node_id.as_str() != self.node_pubkey_hex
        {
            return Err(CoordError::IdentityMismatch {
                expected: self.node_id.as_str().to_owned(),
                actual: self.node_pubkey_hex.clone(),
            });
        }
        if self.x25519_pubkey_hex.len() != 64
            || !self
                .x25519_pubkey_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(CoordError::InvalidInput(
                "x25519_pubkey_hex must be 64 lowercase hex characters".to_owned(),
            ));
        }
        let canonical = canonical_identity_proof_bytes(
            self.role,
            &self.node_id,
            &self.node_pubkey_hex,
            &self.x25519_pubkey_hex,
            &self.transcript_hash_hex,
        );
        if !Ed25519Verifier::verify_strict_hex(&self.node_pubkey_hex, &canonical, &self.sig_ed25519)
        {
            return Err(CoordError::InvalidSignature(
                "PairIdentityProof Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Wire confirmation frame exchanged through the untrusted pairing broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairConfirmFrame {
    pub confirm_mac_hex: String,
    pub nonce_b64: String,
    pub encrypted_proof_b64: String,
}

fn pair_confirm_aad(slot_id: &str, role: PairRole, transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96 + slot_id.len());
    aad.extend_from_slice(PAIR_CONFIRM_AAD_DOMAIN);
    aad.push(0x00);
    aad.extend_from_slice(slot_id.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(role.tag().as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(transcript_hash);
    aad
}

/// Seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`].
pub fn seal_pair_confirm_frame(
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    rng: &mut impl RngCore,
) -> CoordResult<PairConfirmFrame> {
    let mac = match role {
        PairRole::Host => keys.host_confirm_mac,
        PairRole::Joiner => keys.joiner_confirm_mac,
    };
    let plaintext =
        serde_json::to_vec(proof).map_err(|e| CoordError::Serialization(e.to_string()))?;
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = pair_confirm_aad(slot_id, role, &keys.transcript_hash);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(&keys.session_key, &nonce, &aad, &plaintext)?;
    Ok(PairConfirmFrame {
        confirm_mac_hex: hex::encode(mac),
        nonce_b64: encode_base64(&nonce),
        encrypted_proof_b64: encode_base64(&ciphertext),
    })
}

/// Verify constant-time key confirmation MAC, AEAD-decrypt [`PairIdentityProof`], and verify
/// the peer's Ed25519 identity signature fail-closed.
pub fn open_pair_confirm_frame(
    slot_id: &str,
    expected_role: PairRole,
    keys: &Spake2DerivedKeys,
    frame: &PairConfirmFrame,
) -> CoordResult<PairIdentityProof> {
    let expected_mac = match expected_role {
        PairRole::Host => keys.host_confirm_mac,
        PairRole::Joiner => keys.joiner_confirm_mac,
    };
    let received_mac =
        hex::decode(&frame.confirm_mac_hex).map_err(|_| CoordError::KeyConfirmationFailed)?;
    if received_mac.len() != 32 || !bool::from(expected_mac.ct_eq(&received_mac)) {
        return Err(CoordError::KeyConfirmationFailed);
    }
    let nonce = decode_base64(&frame.nonce_b64).map_err(|_| CoordError::KeyConfirmationFailed)?;
    let ciphertext =
        decode_base64(&frame.encrypted_proof_b64).map_err(|_| CoordError::KeyConfirmationFailed)?;
    let aad = pair_confirm_aad(slot_id, expected_role, &keys.transcript_hash);
    let plaintext = ChaCha20Poly1305Cipher
        .decrypt(&keys.session_key, &nonce, &aad, &ciphertext)
        .map_err(|_| CoordError::KeyConfirmationFailed)?;
    let proof: PairIdentityProof =
        serde_json::from_slice(&plaintext).map_err(|_| CoordError::KeyConfirmationFailed)?;
    proof.verify(expected_role, &keys.transcript_hash)?;
    Ok(proof)
}

// ============================================================================
// Wire Request/Response Types & Broker State Machine
// ============================================================================

/// Pairing slot lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotStatus {
    Open,
    Completed,
    Burned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePairSlotRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub host_p_a_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePairSlotResponse {
    pub slot_id: String,
    pub expires_at_ms: u64,
    pub max_attempts: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPairAttemptRequest {
    pub joiner_p_b_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPairAttemptResponse {
    pub slot_id: String,
    pub attempt_id: String,
    pub host_p_a_b64: String,
    pub attempts_used: u8,
    pub max_attempts: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PairConfirmAction {
    SubmitFrame { frame: PairConfirmFrame },
    ReportFailure,
    MarkCompleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPairConfirmRequest {
    pub attempt_id: String,
    pub role: PairRole,
    pub action: PairConfirmAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairSlotPollResponse {
    pub slot_id: String,
    pub status: SlotStatus,
    pub expires_at_ms: u64,
    pub attempts_used: u8,
    pub failed_attempts: u8,
    pub max_attempts: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_p_b_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_confirm: Option<PairConfirmFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_confirm: Option<PairConfirmFrame>,
}

struct PairSlotState {
    slot_id: String,
    host_p_a_b64: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    status: SlotStatus,
    attempts_used: u8,
    failed_attempts: u8,
    active_attempt_id: Option<String>,
    joiner_p_b_b64: Option<String>,
    host_confirm: Option<PairConfirmFrame>,
    joiner_confirm: Option<PairConfirmFrame>,
    rate_bucket: TokenBucket,
    notify: Arc<Notify>,
}

impl PairSlotState {
    fn scrub_payloads(&mut self) {
        self.host_p_a_b64.zeroize();
        if let Some(ref mut jb) = self.joiner_p_b_b64 {
            jb.zeroize();
        }
        self.joiner_p_b_b64 = None;
        self.host_confirm = None;
        self.joiner_confirm = None;
        self.active_attempt_id = None;
    }

    fn snapshot(&self, max_attempts: u8) -> PairSlotPollResponse {
        PairSlotPollResponse {
            slot_id: self.slot_id.clone(),
            status: self.status,
            expires_at_ms: self.expires_at_ms,
            attempts_used: self.attempts_used,
            failed_attempts: self.failed_attempts,
            max_attempts,
            active_attempt_id: self.active_attempt_id.clone(),
            joiner_p_b_b64: self.joiner_p_b_b64.clone(),
            host_confirm: self.host_confirm.clone(),
            joiner_confirm: self.joiner_confirm.clone(),
        }
    }
}

/// Server-side blind PAKE/PIN pairing slot broker enforcing short TTL, per-slot rate limits,
/// and permanent slot burn (`410 Gone`) after [`MAX_PAIR_ATTEMPTS`] (3) failed attempts.
pub struct PairingBroker {
    limits: PairingLimits,
    slots: BTreeMap<String, PairSlotState>,
    next_attempt_seq: u64,
}

impl PairingBroker {
    pub fn new(limits: PairingLimits) -> Self {
        Self {
            limits,
            slots: BTreeMap::new(),
            next_attempt_seq: 1,
        }
    }

    fn effective_max_attempts(&self) -> u8 {
        self.limits
            .max_pin_attempts
            .clamp(MIN_PIN_ATTEMPTS, MAX_CONFIGURABLE_PIN_ATTEMPTS)
    }

    fn validate_point_b64(b64: &str) -> CoordResult<()> {
        let raw = decode_base64(b64).map_err(|_| CoordError::InvalidPakePoint)?;
        if raw.len() != 32 {
            return Err(CoordError::InvalidPakePoint);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        let _ = decode_non_identity_point(&arr)?;
        Ok(())
    }

    pub fn prune_expired_non_burned(&mut self, now_ms: u64) {
        // Keep burned tombstones until slot capacity requires eviction so callers always see 410 Gone.
        self.slots
            .retain(|_, s| s.status == SlotStatus::Burned || s.expires_at_ms > now_ms);
    }

    pub fn create_slot(
        &mut self,
        req: CreatePairSlotRequest,
        now_ms: u64,
        rng: &mut impl RngCore,
    ) -> CoordResult<CreatePairSlotResponse> {
        Self::validate_point_b64(&req.host_p_a_b64)?;
        self.prune_expired_non_burned(now_ms);

        let slot_id = match req.slot_id {
            Some(id) => {
                validate_slot_id(&id)?;
                if self.slots.contains_key(&id) {
                    return Err(CoordError::InvalidInput(
                        "pairing slot_id already exists".to_owned(),
                    ));
                }
                id
            }
            None => {
                let mut raw = [0u8; 16];
                rng.fill_bytes(&mut raw);
                hex::encode(raw)
            }
        };

        if self.slots.len() >= self.limits.max_slots
            && let Some(oldest) = self
                .slots
                .iter()
                .min_by_key(|(_, s)| s.created_at_ms)
                .map(|(k, _)| k.clone())
        {
            self.slots.remove(&oldest);
        }

        let ttl_ms = req
            .ttl_ms
            .unwrap_or(self.limits.default_ttl_ms)
            .clamp(MIN_PAIR_TTL_MS, self.limits.max_ttl_ms);
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        let state = PairSlotState {
            slot_id: slot_id.clone(),
            host_p_a_b64: req.host_p_a_b64,
            created_at_ms: now_ms,
            expires_at_ms,
            status: SlotStatus::Open,
            attempts_used: 0,
            failed_attempts: 0,
            active_attempt_id: None,
            joiner_p_b_b64: None,
            host_confirm: None,
            joiner_confirm: None,
            rate_bucket: TokenBucket::new(
                self.limits.per_slot_rate_capacity,
                self.limits.per_slot_rate_refill_per_sec,
                now_ms,
            ),
            notify: Arc::new(Notify::new()),
        };
        self.slots.insert(slot_id.clone(), state);

        Ok(CreatePairSlotResponse {
            slot_id,
            expires_at_ms,
            max_attempts: self.effective_max_attempts(),
        })
    }

    pub fn submit_attempt(
        &mut self,
        slot_id: &str,
        req: SubmitPairAttemptRequest,
        now_ms: u64,
    ) -> CoordResult<SubmitPairAttemptResponse> {
        validate_slot_id(slot_id)?;
        Self::validate_point_b64(&req.joiner_p_b_b64)?;

        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(CoordError::SlotNotFound)?;
        match slot.status {
            SlotStatus::Burned => return Err(CoordError::SlotBurned),
            SlotStatus::Completed => return Err(CoordError::SlotCompleted),
            SlotStatus::Open => {}
        }
        if slot.expires_at_ms <= now_ms {
            return Err(CoordError::SlotExpired);
        }
        if !slot.rate_bucket.try_consume(now_ms) {
            return Err(CoordError::RateLimited);
        }
        let max_attempts = self.effective_max_attempts();
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(CoordError::SlotNotFound)?;
        if slot.attempts_used >= max_attempts {
            slot.status = SlotStatus::Burned;
            slot.scrub_payloads();
            slot.notify.notify_waiters();
            return Err(CoordError::SlotBurned);
        }

        slot.attempts_used += 1;
        let attempt_id = format!("att-{:08x}", self.next_attempt_seq);
        self.next_attempt_seq += 1;
        slot.active_attempt_id = Some(attempt_id.clone());
        slot.joiner_p_b_b64 = Some(req.joiner_p_b_b64);
        slot.host_confirm = None;
        slot.joiner_confirm = None;
        slot.notify.notify_waiters();

        Ok(SubmitPairAttemptResponse {
            slot_id: slot.slot_id.clone(),
            attempt_id,
            host_p_a_b64: slot.host_p_a_b64.clone(),
            attempts_used: slot.attempts_used,
            max_attempts,
        })
    }

    pub fn submit_confirm(
        &mut self,
        slot_id: &str,
        req: SubmitPairConfirmRequest,
        now_ms: u64,
    ) -> CoordResult<PairSlotPollResponse> {
        validate_slot_id(slot_id)?;
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(CoordError::SlotNotFound)?;
        match slot.status {
            SlotStatus::Burned => return Err(CoordError::SlotBurned),
            SlotStatus::Completed => return Err(CoordError::SlotCompleted),
            SlotStatus::Open => {}
        }
        if slot.expires_at_ms <= now_ms {
            return Err(CoordError::SlotExpired);
        }
        if slot.active_attempt_id.as_deref() != Some(req.attempt_id.as_str()) {
            return Err(CoordError::InvalidInput(
                "attempt_id does not match active pairing attempt".to_owned(),
            ));
        }

        let max_attempts = self.effective_max_attempts();
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(CoordError::SlotNotFound)?;
        match req.action {
            PairConfirmAction::SubmitFrame { frame } => {
                match req.role {
                    PairRole::Host => slot.host_confirm = Some(frame),
                    PairRole::Joiner => slot.joiner_confirm = Some(frame),
                }
                slot.notify.notify_waiters();
                Ok(slot.snapshot(max_attempts))
            }
            PairConfirmAction::ReportFailure => {
                slot.failed_attempts = slot.failed_attempts.saturating_add(1);
                slot.joiner_p_b_b64 = None;
                slot.host_confirm = None;
                slot.joiner_confirm = None;
                slot.active_attempt_id = None;
                if slot.failed_attempts >= max_attempts || slot.attempts_used >= max_attempts {
                    slot.status = SlotStatus::Burned;
                    slot.scrub_payloads();
                    slot.notify.notify_waiters();
                    return Err(CoordError::SlotBurned);
                }
                slot.notify.notify_waiters();
                Ok(slot.snapshot(max_attempts))
            }
            PairConfirmAction::MarkCompleted => {
                slot.status = SlotStatus::Completed;
                let snap = slot.snapshot(max_attempts);
                slot.scrub_payloads();
                slot.notify.notify_waiters();
                Ok(snap)
            }
        }
    }

    pub fn poll_slot(
        &self,
        slot_id: &str,
        now_ms: u64,
    ) -> CoordResult<(PairSlotPollResponse, Arc<Notify>)> {
        validate_slot_id(slot_id)?;
        let max_attempts = self.effective_max_attempts();
        let slot = self.slots.get(slot_id).ok_or(CoordError::SlotNotFound)?;
        match slot.status {
            SlotStatus::Burned => return Err(CoordError::SlotBurned),
            SlotStatus::Completed => {
                return Ok((slot.snapshot(max_attempts), Arc::clone(&slot.notify)));
            }
            SlotStatus::Open => {}
        }
        if slot.expires_at_ms <= now_ms {
            return Err(CoordError::SlotExpired);
        }
        Ok((slot.snapshot(max_attempts), Arc::clone(&slot.notify)))
    }
}
