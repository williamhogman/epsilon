//! PAKE + mobile-friendly short PIN pairing broker using SPAKE2 over Ristretto255 (ADR 0027).
//!
//! Supports both `#fragment`-only invite URIs (`eps://pair/v1?coord=...&slot=...#pin=...`)
//! and human-typable mobile PINs (6-8 digits or `word-word-123`). The coordinator never sees
//! the PIN and permanently burns the slot (`410 Gone`) after [`MAX_PAIR_ATTEMPTS`] (3) failed
//! attempts.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

pub use mesh_crypto::spake2::{
    PairConfirmFrame, PairRole, SHORT_PAIR_CODE_ALPHABET, SealedSpake2Bundle, ShortPairCodeBinding,
    Spake2DerivedKeys, canonicalize_short_pair_code, derive_short_pair_code_binding,
    derive_short_pair_code_binding_with_domain, open_spake2_bundle, open_spake2_bundle_with_domain,
    seal_spake2_bundle_with_nonce, seal_spake2_bundle_with_nonce_and_domain,
};
use mesh_crypto::{CryptoError, Ed25519KeyPair, ProtocolDomain, Zeroize, Zeroizing, decode_base64};
use mesh_wire::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use url::Url;

use crate::auth::TokenBucket;
use crate::brand::CoordBrandConfig;
use crate::config::{
    MAX_CONFIGURABLE_PIN_ATTEMPTS, MIN_PAIR_TTL_MS, MIN_PIN_ATTEMPTS, PairingLimits,
};
use crate::error::{CoordError, CoordResult};

/// Default invite URI scheme and authority prefix for coordinator pairing.
pub const PAIR_URI_PREFIX: &str = CoordBrandConfig::EPSILON_DEFAULT.pair_uri_prefix;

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
    /// Human-typable 6-character short pair code formatted as `XXX-XXX` (e.g. `K7M-4P2`).
    ShortCode6,
    /// Human-typable 8-character short pair code formatted as `XXXX-XXXX` (e.g. `K7M4-P2Q9`).
    ShortCode8,
}

fn pick_short_code_chars(count: usize, rng: &mut impl RngCore) -> String {
    let mut s = String::with_capacity(count);
    for _ in 0..count {
        let idx = (rng.next_u32() as usize) % SHORT_PAIR_CODE_ALPHABET.len();
        s.push(SHORT_PAIR_CODE_ALPHABET[idx] as char);
    }
    s
}

/// Generate a fresh mobile-friendly short PIN or short pair code from `rng`.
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
        PinFormat::ShortCode6 => {
            let left = pick_short_code_chars(3, rng);
            let right = pick_short_code_chars(3, rng);
            Zeroizing::new(format!("{left}-{right}"))
        }
        PinFormat::ShortCode8 => {
            let left = pick_short_code_chars(4, rng);
            let right = pick_short_code_chars(4, rng);
            Zeroizing::new(format!("{left}-{right}"))
        }
    }
}

/// Strictly validate and canonicalize a mobile short PIN or high-entropy URI PIN.
///
/// Delegates to [`mesh_crypto::spake2::canonicalize_pin`].
pub fn canonicalize_pin(raw: &str) -> CoordResult<Zeroizing<String>> {
    mesh_crypto::spake2::canonicalize_pin(raw).map_err(|err| match err {
        CryptoError::InvalidInput(msg) => CoordError::InvalidPin(msg),
        other => CoordError::InvalidPin(other.to_string()),
    })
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

    /// Format as `<pair_uri_prefix>?coord=...&slot=...#pin=...` using
    /// [`CoordBrandConfig::EPSILON_DEFAULT`], keeping the secret strictly in `#fragment`.
    pub fn format_uri(&self) -> CoordResult<String> {
        self.format_uri_with_brand(&CoordBrandConfig::EPSILON_DEFAULT)
    }

    /// Format as `<brand.pair_uri_prefix>?coord=...&slot=...#pin=...` keeping the secret
    /// strictly in `#fragment`.
    pub fn format_uri_with_brand(&self, brand: &CoordBrandConfig) -> CoordResult<String> {
        let mut url = Url::parse(brand.pair_uri_prefix)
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
        Self::parse_uri_with_brand(raw, &CoordBrandConfig::EPSILON_DEFAULT)
    }

    /// Parse `<brand.pair_uri_prefix>?coord=...&slot=...#pin=...`, failing closed if the prefix
    /// does not match `brand.pair_uri_prefix` or if `pin` appears in the query string.
    pub fn parse_uri_with_brand(raw: &str, brand: &CoordBrandConfig) -> CoordResult<Self> {
        let trimmed = raw.trim();
        let expected_base = Url::parse(brand.pair_uri_prefix)
            .map_err(|e| CoordError::InvalidInput(format!("invalid brand pair URI prefix: {e}")))?;
        let url = Url::parse(trimmed)
            .map_err(|e| CoordError::InvalidInput(format!("invalid pair URI: {e}")))?;
        if url.scheme() != expected_base.scheme()
            || url.host_str() != expected_base.host_str()
            || url.path() != expected_base.path()
        {
            return Err(CoordError::InvalidInput(format!(
                "pair URI must start with {}",
                brand.pair_uri_prefix
            )));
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
///
/// Delegates to [`mesh_crypto::spake2::validate_slot_id`].
pub fn validate_slot_id(slot_id: &str) -> CoordResult<()> {
    mesh_crypto::spake2::validate_slot_id(slot_id).map_err(|err| match err {
        CryptoError::InvalidInput(msg) => CoordError::InvalidInput(msg),
        other => CoordError::InvalidInput(other.to_string()),
    })
}

// ============================================================================
// SPAKE2 over Ristretto255 (delegated to `mesh_crypto::spake2`)
// ============================================================================

/// Host-side SPAKE2 state (reusable across up to 3 joiner attempts on the same slot).
pub struct Spake2Host(mesh_crypto::spake2::Spake2Host);

impl Spake2Host {
    /// Start a host-side SPAKE2 session for `slot_id` and `pin` using
    /// [`ProtocolDomain::EPSILON_DEFAULT`].
    /// Returns `(host_state, p_a_bytes)` where `p_a_bytes` is safe to post to the untrusted broker.
    pub fn start(
        slot_id: &str,
        pin: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<(Self, [u8; 32])> {
        Self::start_with_domain(ProtocolDomain::EPSILON_DEFAULT, slot_id, pin, rng)
    }

    /// Start a host-side SPAKE2 session under an explicit [`ProtocolDomain`].
    pub fn start_with_domain(
        domain: ProtocolDomain,
        slot_id: &str,
        pin: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<(Self, [u8; 32])> {
        validate_slot_id(slot_id)?;
        let _ = canonicalize_pin(pin)?;
        let (inner, p_a_bytes) =
            mesh_crypto::spake2::Spake2Host::start_with_domain(domain, slot_id, pin, rng)?;
        Ok((Self(inner), p_a_bytes))
    }

    pub fn p_a_bytes(&self) -> [u8; 32] {
        self.0.p_a_bytes()
    }

    /// Derive shared session keys for an incoming joiner `pB` message.
    /// Does not consume `self` so the host can evaluate up to `MAX_PAIR_ATTEMPTS` attempts.
    pub fn derive_keys(&self, p_b_bytes: &[u8; 32]) -> CoordResult<Spake2DerivedKeys> {
        self.0
            .derive_keys(p_b_bytes)
            .map_err(|_| CoordError::InvalidPakePoint)
    }
}

/// Joiner-side SPAKE2 state.
pub struct Spake2Joiner(mesh_crypto::spake2::Spake2Joiner);

impl Spake2Joiner {
    /// Start a joiner-side SPAKE2 attempt for `slot_id` and `pin` using
    /// [`ProtocolDomain::EPSILON_DEFAULT`].
    pub fn start(
        slot_id: &str,
        pin: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<(Self, [u8; 32])> {
        Self::start_with_domain(ProtocolDomain::EPSILON_DEFAULT, slot_id, pin, rng)
    }

    /// Start a joiner-side SPAKE2 attempt under an explicit [`ProtocolDomain`].
    pub fn start_with_domain(
        domain: ProtocolDomain,
        slot_id: &str,
        pin: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<(Self, [u8; 32])> {
        validate_slot_id(slot_id)?;
        let _ = canonicalize_pin(pin)?;
        let (inner, p_b_bytes) =
            mesh_crypto::spake2::Spake2Joiner::start_with_domain(domain, slot_id, pin, rng)?;
        Ok((Self(inner), p_b_bytes))
    }

    pub fn p_b_bytes(&self) -> [u8; 32] {
        self.0.p_b_bytes()
    }

    /// Derive shared session keys from the host's `pA` message.
    pub fn finish(self, p_a_bytes: &[u8; 32]) -> CoordResult<Spake2DerivedKeys> {
        self.0
            .finish(p_a_bytes)
            .map_err(|_| CoordError::InvalidPakePoint)
    }
}

// ============================================================================
// Key Confirmation + AEAD-Encrypted Signed PairIdentityProof
// ============================================================================

/// Ed25519-signed peer identity proof bound to the SPAKE2 transcript hash and encrypted
/// under the derived E2EE session key (thin wrapper over [`mesh_crypto::spake2::PairIdentityProof`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PairIdentityProof(pub mesh_crypto::spake2::PairIdentityProof);

impl Deref for PairIdentityProof {
    type Target = mesh_crypto::spake2::PairIdentityProof;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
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
        Self(mesh_crypto::spake2::PairIdentityProof::sign_with_domain(
            domain,
            role,
            node_id,
            keypair,
            x25519_pubkey_hex,
            transcript_hash,
        ))
    }

    pub fn verify(
        &self,
        expected_role: PairRole,
        expected_transcript: &[u8; 32],
    ) -> CoordResult<()> {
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
    ) -> CoordResult<()> {
        self.0
            .verify_with_domain(domain, expected_role, expected_transcript)
            .map_err(|err| match err {
                CryptoError::Unauthorized(_) => {
                    if self.0.role != expected_role {
                        CoordError::IdentityMismatch {
                            expected: expected_role.tag().to_owned(),
                            actual: self.0.role.tag().to_owned(),
                        }
                    } else {
                        CoordError::IdentityMismatch {
                            expected: self.0.node_id.as_str().to_owned(),
                            actual: self.0.node_pubkey_hex.clone(),
                        }
                    }
                }
                CryptoError::InvalidInput(msg) => CoordError::InvalidInput(msg),
                CryptoError::Crypto(msg) if msg.contains("signature") => {
                    CoordError::InvalidSignature(msg)
                }
                CryptoError::Crypto(_) => CoordError::KeyConfirmationFailed,
                other => CoordError::Crypto(other),
            })
    }
}

/// Seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`] using
/// [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn seal_pair_confirm_frame(
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    rng: &mut impl RngCore,
) -> CoordResult<PairConfirmFrame> {
    seal_pair_confirm_frame_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        slot_id,
        role,
        keys,
        proof,
        rng,
    )
}

/// Seal a peer's confirmation MAC and AEAD-encrypted [`PairIdentityProof`] under an explicit
/// [`ProtocolDomain`].
pub fn seal_pair_confirm_frame_with_domain(
    domain: ProtocolDomain,
    slot_id: &str,
    role: PairRole,
    keys: &Spake2DerivedKeys,
    proof: &PairIdentityProof,
    rng: &mut impl RngCore,
) -> CoordResult<PairConfirmFrame> {
    mesh_crypto::spake2::seal_pair_confirm_frame_with_domain(
        domain, slot_id, role, keys, &proof.0, rng,
    )
    .map_err(|err| match err {
        CryptoError::InvalidEntry(msg) => CoordError::Serialization(msg),
        other => CoordError::Crypto(other),
    })
}

/// Verify constant-time key confirmation MAC, AEAD-decrypt [`PairIdentityProof`], and verify
/// the peer's Ed25519 identity signature fail-closed using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn open_pair_confirm_frame(
    slot_id: &str,
    expected_role: PairRole,
    keys: &Spake2DerivedKeys,
    frame: &PairConfirmFrame,
) -> CoordResult<PairIdentityProof> {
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
) -> CoordResult<PairIdentityProof> {
    let inner = mesh_crypto::spake2::open_pair_confirm_frame_with_domain(
        domain,
        slot_id,
        expected_role,
        keys,
        frame,
    )
    .map_err(|err| match err {
        CryptoError::InvalidInput(msg) => CoordError::InvalidInput(msg),
        CryptoError::Crypto(msg) if msg.contains("signature") => CoordError::InvalidSignature(msg),
        CryptoError::Unauthorized(msg) => CoordError::IdentityMismatch {
            expected: expected_role.tag().to_owned(),
            actual: msg,
        },
        _ => CoordError::KeyConfirmationFailed,
    })?;
    Ok(PairIdentityProof(inner))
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
        mesh_crypto::spake2::validate_pake_point(&arr).map_err(|_| CoordError::InvalidPakePoint)?;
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
