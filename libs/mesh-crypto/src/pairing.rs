//! Ephemeral `/epsilon/pair/1` (`epsilon-pair://v3#`) cryptographic primitives,
//! deterministic 6-digit SAS derivation, constant-time HMAC-SHA256 proof MACs,
//! Rendezvous `/v2` URL normalization, and fail-closed pairing session state machine.
//!
//! 100% pure Rust, deterministic, and WASM-compatible (ADR 0011).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use mesh_wire::{
    MAX_PAIR_V3_PENDING_SESSIONS, MAX_PAIR_V3_TTL_MS, MAX_PAIR_V3_URI_BYTES, NodeTrustTier,
    PAIR_V3_NONCE_BYTES, PAIR_V3_SECRET_BYTES, PAIR_V3_SESSION_ID_BYTES, PAIRING_V3_VERSION,
    PairV3HostChallengeAck, PairV3JoinRequest, PairV3Payload, PairV3SessionState,
    PairV3SessionStatus, PeerId, RedactedPairingUri, is_strict_lower_hex, reject_if_pairing_uri_v1,
    validate_pair_node_label,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::domain::ProtocolDomain;
use crate::encoding::constant_time_eq;
use crate::error::{CryptoError, CryptoResult};

/// Maximum failed MAC verification attempts before a pending v3 session is auto-burned.
pub const MAX_PAIR_V3_FAILED_ATTEMPTS: u8 = 3;

/// Maximum burned session status snapshots retained for `mesh.pair.status` inspection.
const MAX_BURNED_STATUS_HISTORY: usize = 64;

// -----------------------------------------------------------------------------
// RFC 2104 HMAC-SHA256 (zeroized key pads, no extra crate dependency)
// -----------------------------------------------------------------------------

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let mut inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac: [u8; 32] = outer.finalize().into();

    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    mac
}

fn push_len_prefixed(buf: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).expect("pairing field fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(field);
}

// -----------------------------------------------------------------------------
// URI Encode / Decode & Rendezvous `/v2` URL Normalization
// -----------------------------------------------------------------------------

/// Decode a validated 64-lowercase-hex `ephemeral_secret` into a [`Zeroizing`] 32-byte key.
pub fn decode_pair_v3_secret(secret_hex: &str) -> CryptoResult<Zeroizing<[u8; 32]>> {
    if !is_strict_lower_hex(secret_hex, PAIR_V3_SECRET_BYTES * 2) {
        return Err(CryptoError::InvalidInput(format!(
            "invalid ephemeral_secret: expected {} lowercase hex characters",
            PAIR_V3_SECRET_BYTES * 2
        )));
    }
    let mut raw = Zeroizing::new(hex::decode(secret_hex).map_err(|_| {
        CryptoError::InvalidInput("invalid hex encoding in ephemeral_secret".to_owned())
    })?);
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    raw.zeroize();
    Ok(arr)
}

/// Format a validated [`PairV3Payload`] into a strict `#fragment`-only `epsilon-pair://v3#<base64url>`
/// wrapped in [`RedactedPairingUri`] using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn format_pairing_uri_v3(payload: &PairV3Payload) -> CryptoResult<RedactedPairingUri> {
    format_pairing_uri_v3_with_domain(ProtocolDomain::EPSILON_DEFAULT, payload)
}

/// Format a validated [`PairV3Payload`] into a strict `#fragment`-only URI using the prefix from
/// `domain.pair_v3_uri_prefix`.
pub fn format_pairing_uri_v3_with_domain(
    domain: ProtocolDomain,
    payload: &PairV3Payload,
) -> CryptoResult<RedactedPairingUri> {
    let prefix = domain.pair_v3_uri_prefix;
    if !prefix.ends_with('#') || prefix.len() < 2 {
        return Err(CryptoError::InvalidInput(
            "invalid pair_v3_uri_prefix: must end with '#'".to_owned(),
        ));
    }
    payload.validate().map_err(CryptoError::InvalidInput)?;
    let json_bytes = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|err| CryptoError::InvalidInput(format!("serialize v3 payload: {err}")))?,
    );
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*json_bytes));
    let mut uri = String::with_capacity(prefix.len() + encoded.len());
    uri.push_str(prefix);
    uri.push_str(&encoded);
    if uri.len() > MAX_PAIR_V3_URI_BYTES {
        uri.zeroize();
        return Err(CryptoError::InvalidInput(format!(
            "encoded v3 pairing URI exceeds maximum {MAX_PAIR_V3_URI_BYTES} bytes"
        )));
    }
    Ok(RedactedPairingUri::new(uri))
}

/// Strictly parse and validate a `#fragment`-only `epsilon-pair://v3#<base64url>` URI
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
///
/// Explicitly rejects `epsilon-pair://v1#` URIs with a clear retirement error message.
pub fn parse_pairing_uri_v3(raw: &str) -> CryptoResult<PairV3Payload> {
    parse_pairing_uri_v3_with_domain(ProtocolDomain::EPSILON_DEFAULT, raw)
}

/// Strictly parse and validate a `#fragment`-only v3 pairing URI under an explicit [`ProtocolDomain`].
pub fn parse_pairing_uri_v3_with_domain(
    domain: ProtocolDomain,
    raw: &str,
) -> CryptoResult<PairV3Payload> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::InvalidInput(
            "pairing URI must not be empty".to_owned(),
        ));
    }
    reject_if_pairing_uri_v1(trimmed).map_err(CryptoError::InvalidInput)?;
    if trimmed.len() > MAX_PAIR_V3_URI_BYTES {
        return Err(CryptoError::InvalidInput(format!(
            "v3 pairing URI ({} bytes) exceeds maximum {MAX_PAIR_V3_URI_BYTES} bytes",
            trimmed.len()
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CryptoError::InvalidInput(
            "pairing URI must not contain control characters".to_owned(),
        ));
    }
    let Some((before_hash, fragment)) = trimmed.split_once('#') else {
        return Err(CryptoError::InvalidInput(
            "pairing URI must place credentials strictly in '#fragment' (missing '#')".to_owned(),
        ));
    };
    if before_hash.contains('?') || fragment.contains('?') {
        return Err(CryptoError::InvalidInput(
            "pairing URI forbids '?query' parameters; secrets must live strictly in '#fragment'"
                .to_owned(),
        ));
    }
    let expected_before_hash = domain.pair_v3_uri_prefix.strip_suffix('#').ok_or_else(|| {
        CryptoError::InvalidInput("invalid pair_v3_uri_prefix: must end with '#'".to_owned())
    })?;
    if before_hash != expected_before_hash {
        return Err(CryptoError::InvalidInput(format!(
            "invalid pairing URI prefix: expected '{}'",
            domain.pair_v3_uri_prefix
        )));
    }
    if fragment.is_empty() || fragment.contains('#') {
        return Err(CryptoError::InvalidInput(
            "invalid v3 pairing URI fragment: must be non-empty base64url without nested '#'"
                .to_owned(),
        ));
    }
    if !fragment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
    {
        return Err(CryptoError::InvalidInput(
            "invalid v3 pairing URI fragment: expected base64url characters only".to_owned(),
        ));
    }

    let decoded = Zeroizing::new(
        if fragment.contains('=') {
            URL_SAFE.decode(fragment)
        } else {
            URL_SAFE_NO_PAD.decode(fragment)
        }
        .map_err(|_| {
            CryptoError::InvalidInput("invalid base64url encoding in v3 pairing URI".to_owned())
        })?,
    );
    let payload: PairV3Payload = serde_json::from_slice(&decoded).map_err(|err| {
        CryptoError::InvalidInput(format!("invalid PairV3Payload JSON in v3 URI: {err}"))
    })?;
    payload.validate().map_err(CryptoError::InvalidInput)?;
    Ok(payload)
}

/// Normalize and validate a Rendezvous `/v2` base URL.
///
/// - Enforces `https://` (or `http://` strictly on loopback `localhost` / `127.0.0.1` / `[::1]`).
/// - Rejects control characters, whitespace, embedded credentials, `?query`, and `#fragment`.
/// - Strips trailing `/` AND strips a redundant trailing `/v2` path segment so clients appending
///   `/v2/health`, `/v2/contacts/{slot}`, or `/v2/notes/{mailbox}` never emit `/v2/v2/...`.
pub fn normalize_rendezvous_v2_url(raw: &str) -> CryptoResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CryptoError::InvalidInput(
            "rendezvous_url must be non-empty without whitespace or control characters".to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(CryptoError::InvalidInput(
            "rendezvous_url must not contain '?query' or '#fragment'".to_owned(),
        ));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(CryptoError::InvalidInput(
            "rendezvous_url must include scheme (https:// or loopback http://)".to_owned(),
        ));
    };
    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CryptoError::InvalidInput(
            "rendezvous_url must include a host and must not contain embedded credentials"
                .to_owned(),
        ));
    }
    let host_only = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };
    if host_only.is_empty() {
        return Err(CryptoError::InvalidInput(
            "rendezvous_url must include a non-empty host".to_owned(),
        ));
    }
    let is_loopback = matches!(host_only.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    match scheme {
        "https" => {}
        "http" if is_loopback => {}
        "http" => {
            return Err(CryptoError::InvalidInput(
                "rendezvous_url must use https:// (or http:// on loopback for local dev/tests)"
                    .to_owned(),
            ));
        }
        other => {
            return Err(CryptoError::InvalidInput(format!(
                "invalid rendezvous_url scheme '{other}': expected https:// (or loopback http://)"
            )));
        }
    }

    let mut clean_path = path_raw.trim_end_matches('/');
    if clean_path == "/v2" {
        clean_path = "";
    } else if let Some(prefix) = clean_path.strip_suffix("/v2") {
        clean_path = prefix.trim_end_matches('/');
    }

    Ok(format!("{scheme}://{authority}{clean_path}"))
}

// -----------------------------------------------------------------------------
// Deterministic 6-Digit SAS & Constant-Time Proof MACs
// -----------------------------------------------------------------------------

/// Derive the deterministic 6-digit Short Authentication String (SAS) for a v3 pairing session
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
///
/// Domain-separated SHA-256 over:
/// `b"epsilon.pair.v3.sas\0" || lp(session_id) || lp(host_peer_id) || lp(joiner_peer_id) || ephemeral_secret`
/// taking the first 4 bytes as big-endian `u32 % 1_000_000`, zero-padded to 6 ASCII digits.
pub fn derive_pair_v3_sas(
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    ephemeral_secret: &[u8; 32],
) -> String {
    derive_pair_v3_sas_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        ephemeral_secret,
    )
}

/// Derive the deterministic 6-digit SAS for a v3 pairing session under an explicit [`ProtocolDomain`].
pub fn derive_pair_v3_sas_with_domain(
    domain: ProtocolDomain,
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    ephemeral_secret: &[u8; 32],
) -> String {
    let mut input = Vec::with_capacity(
        domain.pair_v3_sas_domain.len()
            + 16
            + session_id_hex.len()
            + host_peer_id.as_str().len()
            + joiner_peer_id.as_str().len()
            + 32,
    );
    input.extend_from_slice(domain.pair_v3_sas_domain);
    push_len_prefixed(&mut input, session_id_hex.as_bytes());
    push_len_prefixed(&mut input, host_peer_id.as_str().as_bytes());
    push_len_prefixed(&mut input, joiner_peer_id.as_str().as_bytes());
    input.extend_from_slice(ephemeral_secret);

    let digest: [u8; 32] = Sha256::digest(&input).into();
    input.zeroize();

    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    format!("{:06}", raw % 1_000_000)
}

/// Format a 6-digit SAS code for human comparison (`"042819"` -> `"042 819"`).
pub fn format_sas_display(sas: &str) -> String {
    if sas.len() == 6 && sas.bytes().all(|b| b.is_ascii_digit()) {
        format!("{} {}", &sas[..3], &sas[3..])
    } else {
        sas.to_owned()
    }
}

/// Verify a user-supplied 6-digit SAS code in constant time (accepts `"042819"`, `"042 819"`, `"042-819"`).
pub fn verify_sas_code_ct(expected: &str, provided: &str) -> bool {
    let normalized: String = provided
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '\t'))
        .collect();
    if expected.len() != 6
        || normalized.len() != 6
        || !expected.bytes().all(|b| b.is_ascii_digit())
        || !normalized.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    constant_time_eq(expected.as_bytes(), normalized.as_bytes())
}

/// Compute the joiner's HMAC-SHA256 proof MAC proving possession of `ephemeral_secret`
/// without transmitting the raw secret on the wire, using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn compute_joiner_proof_mac(
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
) -> String {
    compute_joiner_proof_mac_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        joiner_nonce_hex,
        ephemeral_secret,
    )
}

/// Compute the joiner's HMAC-SHA256 proof MAC under an explicit [`ProtocolDomain`].
pub fn compute_joiner_proof_mac_with_domain(
    domain: ProtocolDomain,
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
) -> String {
    let mut msg = Vec::with_capacity(
        domain.pair_v3_joiner_mac_domain.len()
            + 20
            + session_id_hex.len()
            + host_peer_id.as_str().len()
            + joiner_peer_id.as_str().len()
            + joiner_nonce_hex.len(),
    );
    msg.extend_from_slice(domain.pair_v3_joiner_mac_domain);
    push_len_prefixed(&mut msg, session_id_hex.as_bytes());
    push_len_prefixed(&mut msg, host_peer_id.as_str().as_bytes());
    push_len_prefixed(&mut msg, joiner_peer_id.as_str().as_bytes());
    push_len_prefixed(&mut msg, joiner_nonce_hex.as_bytes());
    hex::encode(hmac_sha256(ephemeral_secret, &msg))
}

/// Verify the joiner's HMAC-SHA256 proof MAC in constant time using
/// [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn verify_joiner_proof_mac_ct(
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
    provided_mac_hex: &str,
) -> bool {
    verify_joiner_proof_mac_ct_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        joiner_nonce_hex,
        ephemeral_secret,
        provided_mac_hex,
    )
}

/// Verify the joiner's HMAC-SHA256 proof MAC in constant time under an explicit [`ProtocolDomain`].
#[allow(clippy::too_many_arguments)]
pub fn verify_joiner_proof_mac_ct_with_domain(
    domain: ProtocolDomain,
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
    provided_mac_hex: &str,
) -> bool {
    if !is_strict_lower_hex(provided_mac_hex, 64) {
        return false;
    }
    let expected = compute_joiner_proof_mac_with_domain(
        domain,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        joiner_nonce_hex,
        ephemeral_secret,
    );
    constant_time_eq(expected.as_bytes(), provided_mac_hex.as_bytes())
}

/// Compute the host's mutual HMAC-SHA256 proof MAC binding both nonces and identities
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn compute_host_proof_mac(
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    host_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
) -> String {
    compute_host_proof_mac_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        joiner_nonce_hex,
        host_nonce_hex,
        ephemeral_secret,
    )
}

/// Compute the host's mutual HMAC-SHA256 proof MAC under an explicit [`ProtocolDomain`].
#[allow(clippy::too_many_arguments)]
pub fn compute_host_proof_mac_with_domain(
    domain: ProtocolDomain,
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    host_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
) -> String {
    let mut msg = Vec::with_capacity(
        domain.pair_v3_host_mac_domain.len()
            + 24
            + session_id_hex.len()
            + host_peer_id.as_str().len()
            + joiner_peer_id.as_str().len()
            + joiner_nonce_hex.len()
            + host_nonce_hex.len(),
    );
    msg.extend_from_slice(domain.pair_v3_host_mac_domain);
    push_len_prefixed(&mut msg, session_id_hex.as_bytes());
    push_len_prefixed(&mut msg, host_peer_id.as_str().as_bytes());
    push_len_prefixed(&mut msg, joiner_peer_id.as_str().as_bytes());
    push_len_prefixed(&mut msg, joiner_nonce_hex.as_bytes());
    push_len_prefixed(&mut msg, host_nonce_hex.as_bytes());
    hex::encode(hmac_sha256(ephemeral_secret, &msg))
}

/// Verify the host's mutual HMAC-SHA256 proof MAC in constant time using
/// [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn verify_host_proof_mac_ct(
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    host_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
    provided_mac_hex: &str,
) -> bool {
    verify_host_proof_mac_ct_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        joiner_nonce_hex,
        host_nonce_hex,
        ephemeral_secret,
        provided_mac_hex,
    )
}

/// Verify the host's mutual HMAC-SHA256 proof MAC in constant time under an explicit [`ProtocolDomain`].
#[allow(clippy::too_many_arguments)]
pub fn verify_host_proof_mac_ct_with_domain(
    domain: ProtocolDomain,
    session_id_hex: &str,
    host_peer_id: &PeerId,
    joiner_peer_id: &PeerId,
    joiner_nonce_hex: &str,
    host_nonce_hex: &str,
    ephemeral_secret: &[u8; 32],
    provided_mac_hex: &str,
) -> bool {
    if !is_strict_lower_hex(provided_mac_hex, 64) {
        return false;
    }
    let expected = compute_host_proof_mac_with_domain(
        domain,
        session_id_hex,
        host_peer_id,
        joiner_peer_id,
        joiner_nonce_hex,
        host_nonce_hex,
        ephemeral_secret,
    );
    constant_time_eq(expected.as_bytes(), provided_mac_hex.as_bytes())
}

// -----------------------------------------------------------------------------
// Pure Fail-Closed Ephemeral Pairing Session State Machine
// -----------------------------------------------------------------------------

/// Parameters for opening a new ephemeral v3 pairing session on the host.
#[derive(Clone)]
pub struct PairV3SessionConfig<Scope = String> {
    pub session_id: String,
    pub host_peer_id: PeerId,
    pub ephemeral_secret: Zeroizing<[u8; 32]>,
    pub trust_tier: NodeTrustTier,
    pub can_enroll_ephemeral: bool,
    pub allowed_projects: Vec<Scope>,
    pub cert_ttl_ms: u64,
    pub label_override: Option<String>,
    pub ttl_ms: u64,
}

impl<Scope: std::fmt::Debug> std::fmt::Debug for PairV3SessionConfig<Scope> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairV3SessionConfig")
            .field("session_id", &self.session_id)
            .field("host_peer_id", &self.host_peer_id)
            .field("ephemeral_secret", &"<redacted>")
            .field("trust_tier", &self.trust_tier)
            .field("can_enroll_ephemeral", &self.can_enroll_ephemeral)
            .field("allowed_projects", &self.allowed_projects)
            .field("cert_ttl_ms", &self.cert_ttl_ms)
            .field("label_override", &self.label_override)
            .field("ttl_ms", &self.ttl_ms)
            .finish()
    }
}

/// Outcome of owner SAS confirmation via [`PairV3SessionManager::confirm_sas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairV3ConfirmOutcome<Scope = String> {
    Approved {
        session_id: String,
        joiner_peer_id: PeerId,
        label: String,
        trust_tier: NodeTrustTier,
        can_enroll_ephemeral: bool,
        allowed_projects: Vec<Scope>,
        cert_ttl_ms: u64,
    },
    Rejected {
        session_id: String,
        reason: String,
    },
}

struct ActivePairV3Session<Scope> {
    session_id: String,
    host_peer_id: PeerId,
    ephemeral_secret: Zeroizing<[u8; 32]>,
    trust_tier: NodeTrustTier,
    can_enroll_ephemeral: bool,
    allowed_projects: Vec<Scope>,
    cert_ttl_ms: u64,
    label_override: Option<String>,
    created_at_ms: u64,
    expires_at_ms: u64,
    state: PairV3SessionState,
    joiner_peer_id: Option<PeerId>,
    joiner_label: Option<String>,
    sas_code: Option<String>,
    failed_attempts: u8,
}

impl<Scope> ActivePairV3Session<Scope> {
    fn to_status(&self, failure_reason: Option<String>) -> PairV3SessionStatus {
        PairV3SessionStatus {
            session_id: self.session_id.clone(),
            state: self.state,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            trust_tier: self.trust_tier,
            joiner_peer_id: self.joiner_peer_id.clone(),
            joiner_label: self.joiner_label.clone(),
            sas_code: self.sas_code.clone(),
            sas_display: self.sas_code.as_deref().map(format_sas_display),
            failure_reason,
        }
    }
}

/// Fail-closed state machine tracking short-lived, single-use ephemeral v3 pairing sessions.
///
/// Guarantees:
/// - Strict cap of [`MAX_PAIR_V3_PENDING_SESSIONS`] concurrent active sessions.
/// - Hard TTL cap of [`MAX_PAIR_V3_TTL_MS`].
/// - Constant-time HMAC proof MAC & SAS verification.
/// - Single-use burn on completion, rejection, cancellation, expiry, or repeated bad MACs.
/// - Zeroized secrets immediately upon burn.
pub struct PairV3SessionManager<Scope = String> {
    active: BTreeMap<String, ActivePairV3Session<Scope>>,
    burned_history: BTreeMap<String, PairV3SessionStatus>,
    burned_order: Vec<String>,
    burned_ids: BTreeSet<String>,
    domain: Option<Box<ProtocolDomain>>,
}

impl<Scope> Default for PairV3SessionManager<Scope> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Scope> PairV3SessionManager<Scope> {
    pub fn new() -> Self {
        Self::with_domain(ProtocolDomain::EPSILON_DEFAULT)
    }

    pub fn with_domain(domain: ProtocolDomain) -> Self {
        Self {
            active: BTreeMap::new(),
            burned_history: BTreeMap::new(),
            burned_order: Vec::new(),
            burned_ids: BTreeSet::new(),
            domain: if domain == ProtocolDomain::EPSILON_DEFAULT {
                None
            } else {
                Some(Box::new(domain))
            },
        }
    }

    pub fn domain(&self) -> ProtocolDomain {
        self.domain
            .as_deref()
            .copied()
            .unwrap_or(ProtocolDomain::EPSILON_DEFAULT)
    }

    /// Expire and burn any active sessions whose `expires_at_ms <= now_ms`.
    /// Returns the list of newly expired `session_id`s so callers can abort waiting streams.
    pub fn prune_expired(&mut self, now_ms: u64) -> Vec<String> {
        let expired_ids: Vec<String> = self
            .active
            .iter()
            .filter(|(_, s)| now_ms >= s.expires_at_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired_ids {
            self.burn_active(
                id,
                PairV3SessionState::Expired,
                Some("pairing session expired".to_owned()),
            );
        }
        expired_ids
    }

    /// Create and register a new `Pending` ephemeral v3 pairing session.
    pub fn create_session(
        &mut self,
        cfg: PairV3SessionConfig<Scope>,
        now_ms: u64,
    ) -> CryptoResult<PairV3SessionStatus> {
        self.prune_expired(now_ms);

        if !is_strict_lower_hex(&cfg.session_id, PAIR_V3_SESSION_ID_BYTES * 2) {
            return Err(CryptoError::InvalidInput(
                "invalid session_id: expected 32 lowercase hex characters".to_owned(),
            ));
        }
        if cfg.ttl_ms == 0 || cfg.ttl_ms > MAX_PAIR_V3_TTL_MS {
            return Err(CryptoError::InvalidInput(format!(
                "invalid pairing TTL {}ms: must be 1..={MAX_PAIR_V3_TTL_MS}ms",
                cfg.ttl_ms
            )));
        }
        if let Some(ref label) = cfg.label_override {
            validate_pair_node_label(label).map_err(CryptoError::InvalidInput)?;
        }
        if self.active.contains_key(&cfg.session_id) || self.burned_ids.contains(&cfg.session_id) {
            return Err(CryptoError::InvalidInput(
                "pairing session_id already exists or was previously burned".to_owned(),
            ));
        }
        if self.active.len() >= MAX_PAIR_V3_PENDING_SESSIONS {
            return Err(CryptoError::InvalidInput(format!(
                "maximum concurrent pending pairing sessions ({MAX_PAIR_V3_PENDING_SESSIONS}) reached; cancel or wait for an existing session to expire"
            )));
        }

        let expires_at_ms = now_ms.checked_add(cfg.ttl_ms).ok_or_else(|| {
            CryptoError::InvalidInput("pairing expires_at_ms overflowed u64".to_owned())
        })?;

        let entry = ActivePairV3Session {
            session_id: cfg.session_id.clone(),
            host_peer_id: cfg.host_peer_id,
            ephemeral_secret: cfg.ephemeral_secret,
            trust_tier: cfg.trust_tier,
            can_enroll_ephemeral: cfg.can_enroll_ephemeral,
            allowed_projects: cfg.allowed_projects,
            cert_ttl_ms: cfg.cert_ttl_ms,
            label_override: cfg.label_override,
            created_at_ms: now_ms,
            expires_at_ms,
            state: PairV3SessionState::Pending,
            joiner_peer_id: None,
            joiner_label: None,
            sas_code: None,
            failed_attempts: 0,
        };
        let status = entry.to_status(None);
        self.active.insert(cfg.session_id, entry);
        Ok(status)
    }

    /// Authenticate an inbound `/epsilon/pair/1` [`PairV3JoinRequest`] from a QUIC-authenticated
    /// `verified_quic_peer_id`, transition `Pending -> AwaitingSasConfirm`, and return the
    /// mutual [`PairV3HostChallengeAck`] + computed 6-digit SAS.
    pub fn accept_join_request(
        &mut self,
        req: &PairV3JoinRequest,
        verified_quic_peer_id: &PeerId,
        host_nonce_hex: String,
        now_ms: u64,
    ) -> CryptoResult<(PairV3HostChallengeAck, PairV3SessionStatus)> {
        req.validate().map_err(CryptoError::InvalidInput)?;
        if !is_strict_lower_hex(&host_nonce_hex, PAIR_V3_NONCE_BYTES * 2) {
            return Err(CryptoError::InvalidInput(
                "invalid host_nonce_hex: expected 32 lowercase hex characters".to_owned(),
            ));
        }

        self.prune_expired(now_ms);

        if self.burned_ids.contains(&req.session_id) {
            return Err(CryptoError::Unauthorized(
                "pairing session has already been used, expired, or burned (replay rejected)"
                    .to_owned(),
            ));
        }

        let domain = self.domain();
        let Some(session) = self.active.get_mut(&req.session_id) else {
            return Err(CryptoError::Unauthorized(
                "unknown or expired pairing session_id".to_owned(),
            ));
        };

        if now_ms >= session.expires_at_ms {
            let sid = req.session_id.clone();
            self.burn_active(
                &sid,
                PairV3SessionState::Expired,
                Some("pairing session expired".to_owned()),
            );
            return Err(CryptoError::Unauthorized(
                "pairing session expired".to_owned(),
            ));
        }

        if session.state != PairV3SessionState::Pending {
            return Err(CryptoError::Unauthorized(
                "pairing session already claimed by a joiner (replay rejected)".to_owned(),
            ));
        }

        if req.joiner_peer_id != *verified_quic_peer_id {
            return Err(CryptoError::Unauthorized(
                "joiner_peer_id does not match authenticated QUIC peer identity".to_owned(),
            ));
        }

        if req.joiner_peer_id == session.host_peer_id {
            return Err(CryptoError::Unauthorized(
                "refusing to pair host node with itself".to_owned(),
            ));
        }

        let mac_ok = verify_joiner_proof_mac_ct_with_domain(
            domain,
            &session.session_id,
            &session.host_peer_id,
            &req.joiner_peer_id,
            &req.joiner_nonce_hex,
            &session.ephemeral_secret,
            &req.proof_mac_hex,
        );
        if !mac_ok {
            session.failed_attempts = session.failed_attempts.saturating_add(1);
            let attempts = session.failed_attempts;
            if attempts >= MAX_PAIR_V3_FAILED_ATTEMPTS {
                let sid = req.session_id.clone();
                self.burn_active(
                    &sid,
                    PairV3SessionState::Rejected,
                    Some("pairing session burned after repeated invalid proof MACs".to_owned()),
                );
            }
            return Err(CryptoError::Unauthorized(
                "invalid pairing ephemeral proof MAC".to_owned(),
            ));
        }

        let sas = derive_pair_v3_sas_with_domain(
            domain,
            &session.session_id,
            &session.host_peer_id,
            &req.joiner_peer_id,
            &session.ephemeral_secret,
        );
        let host_proof_mac_hex = compute_host_proof_mac_with_domain(
            domain,
            &session.session_id,
            &session.host_peer_id,
            &req.joiner_peer_id,
            &req.joiner_nonce_hex,
            &host_nonce_hex,
            &session.ephemeral_secret,
        );

        session.state = PairV3SessionState::AwaitingSasConfirm;
        session.joiner_peer_id = Some(req.joiner_peer_id.clone());
        session.joiner_label = req.joiner_label.clone();
        session.sas_code = Some(sas);

        let ack = PairV3HostChallengeAck {
            version: PAIRING_V3_VERSION,
            session_id: session.session_id.clone(),
            host_peer_id: session.host_peer_id.clone(),
            host_nonce_hex,
            host_proof_mac_hex,
            expires_at_ms: session.expires_at_ms,
        };
        let status = session.to_status(None);
        Ok((ack, status))
    }

    /// Owner confirms or rejects the 6-digit SAS for a session in `AwaitingSasConfirm`.
    pub fn confirm_sas(
        &mut self,
        session_id: &str,
        confirm: bool,
        provided_sas: Option<&str>,
        label_override: Option<&str>,
        now_ms: u64,
    ) -> CryptoResult<PairV3ConfirmOutcome<Scope>>
    where
        Scope: Clone,
    {
        self.prune_expired(now_ms);

        if let Some(lbl) = label_override {
            validate_pair_node_label(lbl).map_err(CryptoError::InvalidInput)?;
        }

        if self.burned_ids.contains(session_id) {
            return Err(CryptoError::Unauthorized(
                "pairing session has already been completed, expired, or burned".to_owned(),
            ));
        }

        let Some(session) = self.active.get_mut(session_id) else {
            return Err(CryptoError::InvalidInput(format!(
                "unknown pairing session_id '{session_id}'"
            )));
        };

        if now_ms >= session.expires_at_ms {
            self.burn_active(
                session_id,
                PairV3SessionState::Expired,
                Some("pairing session expired before confirmation".to_owned()),
            );
            return Err(CryptoError::Unauthorized(
                "pairing session expired before confirmation".to_owned(),
            ));
        }

        if session.state != PairV3SessionState::AwaitingSasConfirm {
            return Err(CryptoError::InvalidInput(format!(
                "pairing session '{session_id}' is in state {:?}, expected awaiting_sas_confirm",
                session.state
            )));
        }

        if !confirm {
            let reason = "owner rejected pairing SAS".to_owned();
            self.burn_active(
                session_id,
                PairV3SessionState::Rejected,
                Some(reason.clone()),
            );
            return Ok(PairV3ConfirmOutcome::Rejected {
                session_id: session_id.to_owned(),
                reason,
            });
        }

        let expected_sas = session.sas_code.as_deref().ok_or_else(|| {
            CryptoError::Unauthorized("missing SAS on awaiting session".to_owned())
        })?;
        if let Some(code) = provided_sas
            && !verify_sas_code_ct(expected_sas, code)
        {
            let reason = "SAS confirmation code mismatch".to_owned();
            self.burn_active(
                session_id,
                PairV3SessionState::Rejected,
                Some(reason.clone()),
            );
            return Err(CryptoError::Unauthorized(reason));
        }

        let joiner_peer_id = session.joiner_peer_id.clone().ok_or_else(|| {
            CryptoError::Unauthorized("missing joiner_peer_id on awaiting session".to_owned())
        })?;
        let resolved_label = label_override
            .map(ToOwned::to_owned)
            .or_else(|| session.label_override.clone())
            .or_else(|| session.joiner_label.clone())
            .unwrap_or_else(|| {
                let short = &joiner_peer_id.as_str()[..joiner_peer_id.as_str().len().min(8)];
                format!("peer-{short}")
            });
        validate_pair_node_label(&resolved_label).map_err(CryptoError::InvalidInput)?;

        session.state = PairV3SessionState::Confirmed;
        session.joiner_label = Some(resolved_label.clone());

        Ok(PairV3ConfirmOutcome::Approved {
            session_id: session.session_id.clone(),
            joiner_peer_id,
            label: resolved_label,
            trust_tier: session.trust_tier,
            can_enroll_ephemeral: session.can_enroll_ephemeral,
            allowed_projects: session.allowed_projects.clone(),
            cert_ttl_ms: session.cert_ttl_ms,
        })
    }

    /// Return `true` iff `session_id` is currently active (not burned or unknown).
    pub fn is_active(&self, session_id: &str) -> bool {
        self.active.contains_key(session_id)
    }

    /// Permanently burn a `Confirmed` session once the signed certificate bundle is issued
    /// and handed off, immediately zeroizing `ephemeral_secret`.
    pub fn mark_completed(&mut self, session_id: &str) -> Option<PairV3SessionStatus> {
        self.burn_active(session_id, PairV3SessionState::Completed, None)
    }

    /// Permanently burn a session after an issuance/delivery error.
    pub fn mark_failed(&mut self, session_id: &str, reason: String) -> Option<PairV3SessionStatus> {
        self.burn_active(session_id, PairV3SessionState::Rejected, Some(reason))
    }

    /// Cancel and burn an active session immediately.
    pub fn cancel_session(
        &mut self,
        session_id: &str,
        now_ms: u64,
    ) -> CryptoResult<PairV3SessionStatus> {
        self.prune_expired(now_ms);
        if let Some(status) = self.burn_active(
            session_id,
            PairV3SessionState::Cancelled,
            Some("cancelled by host".to_owned()),
        ) {
            return Ok(status);
        }
        if let Some(burned) = self.burned_history.get(session_id) {
            return Ok(burned.clone());
        }
        Err(CryptoError::InvalidInput(format!(
            "unknown pairing session_id '{session_id}'"
        )))
    }

    /// Query redacted status for a single `session_id` (active or recently burned).
    pub fn status(&mut self, session_id: &str, now_ms: u64) -> Option<PairV3SessionStatus> {
        self.prune_expired(now_ms);
        if let Some(active) = self.active.get(session_id) {
            return Some(active.to_status(None));
        }
        self.burned_history.get(session_id).cloned()
    }

    /// List redacted statuses for all active and recently burned sessions.
    pub fn list_statuses(&mut self, now_ms: u64) -> Vec<PairV3SessionStatus> {
        self.prune_expired(now_ms);
        let mut out: Vec<PairV3SessionStatus> = self
            .active
            .values()
            .map(|s| s.to_status(None))
            .chain(self.burned_history.values().cloned())
            .collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        out
    }

    fn burn_active(
        &mut self,
        session_id: &str,
        terminal_state: PairV3SessionState,
        failure_reason: Option<String>,
    ) -> Option<PairV3SessionStatus> {
        let mut entry = self.active.remove(session_id)?;
        entry.state = terminal_state;
        let status = entry.to_status(failure_reason);
        // Zeroize ephemeral_secret immediately on burn.
        entry.ephemeral_secret.zeroize();
        drop(entry);

        self.burned_ids.insert(session_id.to_owned());
        self.burned_history
            .insert(session_id.to_owned(), status.clone());
        self.burned_order.push(session_id.to_owned());
        while self.burned_order.len() > MAX_BURNED_STATUS_HISTORY {
            let oldest = self.burned_order.remove(0);
            self.burned_history.remove(&oldest);
        }
        Some(status)
    }
}

#[cfg(test)]
mod tests {
    use mesh_wire::PAIRING_URI_V3_PREFIX;

    use super::*;

    fn test_peer(byte: u8) -> PeerId {
        PeerId::parse(hex::encode([byte; 32])).expect("valid peer id")
    }

    fn test_session_cfg(id_byte: u8, secret_byte: u8, ttl_ms: u64) -> PairV3SessionConfig {
        PairV3SessionConfig {
            session_id: hex::encode([id_byte; 16]),
            host_peer_id: test_peer(0x11),
            ephemeral_secret: Zeroizing::new([secret_byte; 32]),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            cert_ttl_ms: 86_400_000,
            label_override: None,
            ttl_ms,
        }
    }

    #[test]
    fn pairing_uri_v3_round_trips_and_rejects_v1_and_query_leaks() {
        let secret_hex = hex::encode([0x5a; 32]);
        let payload = PairV3Payload {
            v: PAIRING_V3_VERSION,
            host_peer_id: test_peer(0x11),
            direct_addrs: vec!["127.0.0.1:41234".to_owned()],
            relay_url: Some("https://relay.example.com".to_owned()),
            session_id: hex::encode([0x22; 16]),
            ephemeral_secret: secret_hex.clone(),
            expires_at_ms: 1_700_000_120_000,
            node_label: Some("laptop".to_owned()),
        };

        let uri = format_pairing_uri_v3(&payload).expect("format v3 uri");
        assert!(uri.expose_uri().starts_with(PAIRING_URI_V3_PREFIX));
        assert!(!format!("{uri:?}").contains(&secret_hex));
        assert!(!format!("{uri}").contains(&secret_hex));

        let parsed = parse_pairing_uri_v3(uri.expose_uri()).expect("parse v3 uri");
        assert_eq!(parsed, payload);

        // v1 URI must be rejected with clear retirement error!
        let v1_err = parse_pairing_uri_v3(
            "epsilon-pair://v1#url=https%3A%2F%2Frv.example.com&swarm=s&target=p&key=00",
        )
        .unwrap_err()
        .to_string();
        assert!(v1_err.contains("retired"), "got: {v1_err}");

        // Query parameters must fail closed!
        let query_uri = uri.expose_uri().replace('#', "?leak=1#");
        assert!(parse_pairing_uri_v3(&query_uri).is_err());
    }

    #[test]
    fn normalize_rendezvous_v2_url_strips_redundant_v2_and_validates_scheme() {
        assert_eq!(
            normalize_rendezvous_v2_url("https://rv.example.com/v2").unwrap(),
            "https://rv.example.com"
        );
        assert_eq!(
            normalize_rendezvous_v2_url("https://rv.example.com/v2/").unwrap(),
            "https://rv.example.com"
        );
        assert_eq!(
            normalize_rendezvous_v2_url("https://rv.example.com/cap-secret/v2/").unwrap(),
            "https://rv.example.com/cap-secret"
        );
        assert_eq!(
            normalize_rendezvous_v2_url("http://127.0.0.1:8080/v2").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalize_rendezvous_v2_url("http://rv.example.com/v2").is_err());
        assert!(normalize_rendezvous_v2_url("https://user:pass@rv.example.com/v2").is_err());
        assert!(normalize_rendezvous_v2_url("https://rv.example.com/v2?foo=bar").is_err());
    }

    #[test]
    fn sas_is_deterministic_6_digits_and_constant_time_verified() {
        let host = test_peer(0x11);
        let joiner = test_peer(0x22);
        let secret = [0x99u8; 32];
        let sid = hex::encode([0x33; 16]);

        let sas1 = derive_pair_v3_sas(&sid, &host, &joiner, &secret);
        let sas2 = derive_pair_v3_sas(&sid, &host, &joiner, &secret);
        assert_eq!(sas1, sas2);
        assert_eq!(sas1.len(), 6);
        assert!(sas1.bytes().all(|b| b.is_ascii_digit()));

        let display = format_sas_display(&sas1);
        assert_eq!(display.len(), 7);
        assert!(verify_sas_code_ct(&sas1, &sas1));
        assert!(verify_sas_code_ct(&sas1, &display));
        assert!(!verify_sas_code_ct(&sas1, "999999"));
        assert!(!verify_sas_code_ct(&sas1, "abc123"));

        // Changing any bound input changes SAS.
        let other_joiner = test_peer(0x23);
        let sas_other = derive_pair_v3_sas(&sid, &host, &other_joiner, &secret);
        assert_ne!(sas1, sas_other);
    }

    #[test]
    fn state_machine_happy_path_single_use_burn_and_replay_rejection() {
        let mut mgr = PairV3SessionManager::new();
        let now = 1_700_000_000_000u64;
        let cfg = test_session_cfg(0xaa, 0x55, 120_000);
        let sid = cfg.session_id.clone();
        let host = cfg.host_peer_id.clone();
        let secret = *cfg.ephemeral_secret;

        let created = mgr.create_session(cfg, now).expect("create session");
        assert_eq!(created.state, PairV3SessionState::Pending);

        let joiner = test_peer(0x22);
        let joiner_nonce = hex::encode([0x01; 16]);
        let host_nonce = hex::encode([0x02; 16]);
        let mac = compute_joiner_proof_mac(&sid, &host, &joiner, &joiner_nonce, &secret);

        let req = PairV3JoinRequest {
            version: PAIRING_V3_VERSION,
            session_id: sid.clone(),
            joiner_peer_id: joiner.clone(),
            joiner_label: Some("iphone".to_owned()),
            joiner_nonce_hex: joiner_nonce.clone(),
            proof_mac_hex: mac,
        };

        let (ack, st) = mgr
            .accept_join_request(&req, &joiner, host_nonce.clone(), now + 1000)
            .expect("accept valid join request");
        assert_eq!(st.state, PairV3SessionState::AwaitingSasConfirm);
        let expected_sas = derive_pair_v3_sas(&sid, &host, &joiner, &secret);
        assert_eq!(st.sas_code.as_deref(), Some(expected_sas.as_str()));
        assert!(verify_host_proof_mac_ct(
            &sid,
            &host,
            &joiner,
            &joiner_nonce,
            &host_nonce,
            &secret,
            &ack.host_proof_mac_hex,
        ));

        // Second join attempt while AwaitingSasConfirm MUST be rejected as replay!
        assert!(
            mgr.accept_join_request(&req, &joiner, host_nonce.clone(), now + 1500)
                .is_err()
        );

        let outcome = mgr
            .confirm_sas(
                &sid,
                true,
                Some(&format_sas_display(&expected_sas)),
                None,
                now + 2000,
            )
            .expect("confirm sas");
        assert!(matches!(outcome, PairV3ConfirmOutcome::Approved { .. }));

        let completed = mgr.mark_completed(&sid).expect("mark completed");
        assert_eq!(completed.state, PairV3SessionState::Completed);

        // Replay after completion MUST fail closed!
        let replay_err = mgr
            .accept_join_request(&req, &joiner, host_nonce, now + 3000)
            .unwrap_err()
            .to_string();
        assert!(
            replay_err.contains("replay"),
            "expected replay error: {replay_err}"
        );
    }

    #[test]
    fn state_machine_fail_closed_on_expiry_wrong_mac_wrong_sas_and_cap() {
        let mut mgr = PairV3SessionManager::new();
        let now = 1_700_000_000_000u64;

        // Hard TTL cap enforced (> 300s rejected).
        assert!(
            mgr.create_session(test_session_cfg(0x01, 0x11, MAX_PAIR_V3_TTL_MS + 1), now)
                .is_err()
        );

        // Max concurrent sessions cap (4) enforced.
        for i in 1..=MAX_PAIR_V3_PENDING_SESSIONS {
            mgr.create_session(test_session_cfg(i as u8, i as u8, 60_000), now)
                .expect("within cap");
        }
        assert!(
            mgr.create_session(test_session_cfg(99, 99, 60_000), now)
                .is_err()
        );

        // Expiry rejects join and frees capacity.
        let expired_sid = hex::encode([1u8; 16]);
        let joiner = test_peer(0x22);
        let req_expired = PairV3JoinRequest {
            version: PAIRING_V3_VERSION,
            session_id: expired_sid,
            joiner_peer_id: joiner.clone(),
            joiner_label: None,
            joiner_nonce_hex: hex::encode([0x10; 16]),
            proof_mac_hex: hex::encode([0x00; 32]),
        };
        assert!(
            mgr.accept_join_request(&req_expired, &joiner, hex::encode([0x20; 16]), now + 60_000)
                .is_err()
        );

        // Wrong MAC rejected & auto-burned after MAX_PAIR_V3_FAILED_ATTEMPTS.
        let cfg = test_session_cfg(0x50, 0x77, 120_000);
        let sid = cfg.session_id.clone();
        mgr.create_session(cfg, now + 61_000)
            .expect("capacity freed");
        let bad_req = PairV3JoinRequest {
            version: PAIRING_V3_VERSION,
            session_id: sid.clone(),
            joiner_peer_id: joiner.clone(),
            joiner_label: None,
            joiner_nonce_hex: hex::encode([0x10; 16]),
            proof_mac_hex: hex::encode([0xff; 32]),
        };
        for _ in 0..MAX_PAIR_V3_FAILED_ATTEMPTS {
            assert!(
                mgr.accept_join_request(&bad_req, &joiner, hex::encode([0x20; 16]), now + 62_000)
                    .is_err()
            );
        }
        assert_eq!(
            mgr.status(&sid, now + 62_000).unwrap().state,
            PairV3SessionState::Rejected
        );

        // Wrong SAS burns session fail-closed!
        let cfg2 = test_session_cfg(0x51, 0x88, 120_000);
        let sid2 = cfg2.session_id.clone();
        let host = cfg2.host_peer_id.clone();
        mgr.create_session(cfg2, now + 63_000).expect("create");
        let jnonce = hex::encode([0x33; 16]);
        let good_mac = compute_joiner_proof_mac(&sid2, &host, &joiner, &jnonce, &[0x88; 32]);
        let good_req = PairV3JoinRequest {
            version: PAIRING_V3_VERSION,
            session_id: sid2.clone(),
            joiner_peer_id: joiner.clone(),
            joiner_label: None,
            joiner_nonce_hex: jnonce,
            proof_mac_hex: good_mac,
        };
        mgr.accept_join_request(&good_req, &joiner, hex::encode([0x44; 16]), now + 64_000)
            .expect("accept");
        let wrong_sas_err = mgr
            .confirm_sas(&sid2, true, Some("000000"), None, now + 65_000)
            .unwrap_err()
            .to_string();
        assert!(wrong_sas_err.contains("SAS"), "got: {wrong_sas_err}");
        assert_eq!(
            mgr.status(&sid2, now + 65_000).unwrap().state,
            PairV3SessionState::Rejected
        );
    }
}
