//! Zero-trust E2EE Push cryptography: RFC 8292 VAPID ES256 (`p256`) JWT signing/verification,
//! scoped HKDF-SHA256 push subkeys, and fixed-bucket padded ChaCha20-Poly1305 push envelopes
//! with sender Ed25519 signature verification (ADR 0029 `[D89]`).
//!
//! Pure, deterministic, `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown`-clean, zero external
//! runtime dependencies.

#![forbid(unsafe_code)]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use p256::EncodedPoint;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::encoding::{
    constant_time_eq, decode_base64, decode_strict_lowercase_hex, encode_base64,
    is_strict_64_lower_hex,
};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    Ed25519KeyPair, Ed25519Verifier, SignatureVerifier,
};
use crate::noise_ik::hkdf_sha256;
use crate::webauthn::{decode_base64url_nopad, encode_base64url_nopad};

/// Default VAPID JWT lifetime (12 hours; RFC 8292 §2 caps at 24 hours).
pub const VAPID_DEFAULT_EXP_SECS: u64 = 12 * 3600;

/// Maximum permitted RFC 8292 VAPID JWT lifetime (24 hours).
pub const VAPID_MAX_EXP_SECS: u64 = 24 * 3600;

/// Maximum byte length of a VAPID `sub` or `aud` claim string.
pub const MAX_VAPID_CLAIM_STR_LEN: usize = 256;

/// Uncompressed SEC1 P-256 public key byte length (`0x04 || X(32) || Y(32)`).
pub const VAPID_UNCOMPRESSED_PUBKEY_LEN: usize = 65;

/// IEEE P1363 raw `r || s` ES256 signature byte length for JWTs (RFC 7515 §3.4).
pub const VAPID_ES256_SIG_LEN: usize = 64;

/// Supported E2EE push envelope protocol version.
pub const PUSH_ENVELOPE_VERSION: u8 = 1;

/// Fixed padded plaintext size buckets (in bytes, before 16-byte Poly1305 AEAD tag) so blind
/// coordinators and APNs/FCM gateways cannot infer alert type from ciphertext length.
pub const PUSH_ENVELOPE_PADDING_BUCKETS: [usize; 3] = [512, 1024, 2048];

/// Maximum inner JSON byte length that fits inside the largest padded bucket (4B len prefix).
pub const MAX_PUSH_ENVELOPE_INNER_BYTES: usize = 2048 - 4;

/// AEAD associated-data domain separator for E2EE push envelopes (ADR 0029).
pub const PUSH_ENVELOPE_AAD_DOMAIN: &[u8] = b"eps-push-v1\0";

const PUSH_SIG_DOMAIN: &[u8] = b"mesh-push-sig-v1\0";
const HKDF_SALT_PUSH_ROOT: &[u8] = b"mesh-push-secret-v1\0";
const HKDF_SALT_PUSH_TOPIC: &[u8] = b"mesh-push-topic-v1\0";
const HKDF_SALT_PUSH_AEAD: &[u8] = b"mesh-push-aead-v1\0";
const HKDF_SALT_PUSH_COLLAPSE: &[u8] = b"mesh-push-collapse-v1\0";

// ============================================================================
// RFC 8292 VAPID ES256 (`p256`) Keypair & JWT Builder / Verifier
// ============================================================================

/// P-256 (`ES256`) VAPID application server signing keypair (RFC 8292).
#[derive(Clone)]
pub struct VapidKeyPair {
    secret: Zeroizing<[u8; 32]>,
    signing_key: SigningKey,
}

impl std::fmt::Debug for VapidKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VapidKeyPair")
            .field("public_key_b64url", &self.public_key_b64url())
            .finish_non_exhaustive()
    }
}

impl VapidKeyPair {
    /// Construct a [`VapidKeyPair`] from a 32-byte P-256 scalar seed.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> CryptoResult<Self> {
        let signing_key = SigningKey::from_slice(bytes)
            .map_err(|e| CryptoError::InvalidInput(format!("invalid P-256 VAPID scalar: {e}")))?;
        Ok(Self {
            secret: Zeroizing::new(*bytes),
            signing_key,
        })
    }

    /// Generate a fresh P-256 VAPID keypair using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> CryptoResult<Self> {
        use rand::TryRngCore as _;
        let mut raw = Zeroizing::new([0u8; 32]);
        for _ in 0..16 {
            rand::rngs::OsRng
                .try_fill_bytes(&mut *raw)
                .map_err(|e| CryptoError::Crypto(format!("OS CSPRNG error: {e}")))?;
            if let Ok(kp) = Self::from_secret_bytes(&raw) {
                return Ok(kp);
            }
        }
        Err(CryptoError::Crypto(
            "failed to sample valid P-256 VAPID scalar".to_owned(),
        ))
    }

    /// Export the raw 32-byte P-256 scalar inside a [`Zeroizing`] wrapper.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.secret.clone()
    }

    /// Return the 65-byte uncompressed SEC1 P-256 public key (`0x04 || X || Y`).
    pub fn public_key_uncompressed(&self) -> [u8; VAPID_UNCOMPRESSED_PUBKEY_LEN] {
        let vk = VerifyingKey::from(&self.signing_key);
        let point = vk.to_encoded_point(false);
        let mut out = [0u8; VAPID_UNCOMPRESSED_PUBKEY_LEN];
        out.copy_from_slice(point.as_bytes());
        out
    }

    /// Return the strict unpadded base64url-encoded 65-byte uncompressed P-256 public key
    /// suitable for Web Push `applicationServerKey` / RFC 8292 `k=` parameter.
    pub fn public_key_b64url(&self) -> String {
        encode_base64url_nopad(&self.public_key_uncompressed())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VapidJwtHeader {
    typ: String,
    alg: String,
}

/// RFC 8292 VAPID JWT claims payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VapidClaims {
    /// Push service origin (`https://host[:port]`).
    pub aud: String,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
    /// Operator contact URI (`mailto:...` or `https://...`).
    pub sub: String,
}

fn validate_vapid_aud(aud: &str) -> CryptoResult<()> {
    if aud.is_empty()
        || aud.len() > MAX_VAPID_CLAIM_STR_LEN
        || aud
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CryptoError::InvalidInput(
            "invalid VAPID aud: must be a non-empty bounded origin without whitespace".to_owned(),
        ));
    }
    let rest = aud
        .strip_prefix("https://")
        .or_else(|| aud.strip_prefix("http://"))
        .ok_or_else(|| {
            CryptoError::InvalidInput(
                "invalid VAPID aud: must start with https:// or http://".to_owned(),
            )
        })?;
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        return Err(CryptoError::InvalidInput(
            "invalid VAPID aud: must be a pure origin with no path, query, fragment, or userinfo"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_vapid_sub(sub: &str) -> CryptoResult<()> {
    if sub.is_empty()
        || sub.len() > MAX_VAPID_CLAIM_STR_LEN
        || sub
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CryptoError::InvalidInput(
            "invalid VAPID sub: must be a non-empty bounded URI without whitespace".to_owned(),
        ));
    }
    let valid_mailto = sub
        .strip_prefix("mailto:")
        .is_some_and(|addr| addr.contains('@') && !addr.starts_with('@') && !addr.ends_with('@'));
    let valid_https = sub
        .strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty());
    if !valid_mailto && !valid_https {
        return Err(CryptoError::InvalidInput(
            "invalid VAPID sub: must be a valid mailto: or https:// URI".to_owned(),
        ));
    }
    Ok(())
}

/// Build an RFC 8292 ES256 VAPID JWT (`header.payload.signature`) with raw 64-byte IEEE P1363
/// `r || s` signature encoding.
pub fn build_vapid_jwt(
    keypair: &VapidKeyPair,
    aud: &str,
    sub: &str,
    now_secs: u64,
    ttl_secs: u64,
) -> CryptoResult<String> {
    validate_vapid_aud(aud)?;
    validate_vapid_sub(sub)?;
    if ttl_secs == 0 || ttl_secs > VAPID_MAX_EXP_SECS {
        return Err(CryptoError::InvalidInput(format!(
            "VAPID ttl_secs must be in 1..={VAPID_MAX_EXP_SECS}, got {ttl_secs}"
        )));
    }
    let exp = now_secs
        .checked_add(ttl_secs)
        .ok_or_else(|| CryptoError::InvalidInput("VAPID exp timestamp overflow".to_owned()))?;

    let header = VapidJwtHeader {
        typ: "JWT".to_owned(),
        alg: "ES256".to_owned(),
    };
    let claims = VapidClaims {
        aud: aud.to_owned(),
        exp,
        sub: sub.to_owned(),
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    let claims_json =
        serde_json::to_vec(&claims).map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    let header_b64 = encode_base64url_nopad(&header_json);
    let claims_b64 = encode_base64url_nopad(&claims_json);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let sig: Signature = keypair.signing_key.sign(signing_input.as_bytes());
    let sig_bytes = sig.to_bytes();
    debug_assert_eq!(sig_bytes.len(), VAPID_ES256_SIG_LEN);
    let sig_b64 = encode_base64url_nopad(&sig_bytes);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Build an RFC 8292 `Authorization` header value: `vapid t=<jwt>, k=<pubkey_b64url>`.
pub fn build_vapid_authorization_header(
    keypair: &VapidKeyPair,
    aud: &str,
    sub: &str,
    now_secs: u64,
    ttl_secs: u64,
) -> CryptoResult<String> {
    let jwt = build_vapid_jwt(keypair, aud, sub, now_secs, ttl_secs)?;
    Ok(format!("vapid t={jwt}, k={}", keypair.public_key_b64url()))
}

/// Strictly verify an RFC 8292 ES256 VAPID JWT against an uncompressed P-256 public key,
/// expected `aud` origin, and current Unix timestamp `now_secs`.
pub fn verify_vapid_jwt(
    jwt: &str,
    pubkey_b64url: &str,
    expected_aud: &str,
    now_secs: u64,
) -> CryptoResult<VapidClaims> {
    validate_vapid_aud(expected_aud)?;
    let mut parts = jwt.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(CryptoError::InvalidEntry(
            "VAPID JWT missing header".to_owned(),
        ));
    };
    let Some(claims_b64) = parts.next() else {
        return Err(CryptoError::InvalidEntry(
            "VAPID JWT missing claims".to_owned(),
        ));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(CryptoError::InvalidEntry(
            "VAPID JWT missing signature".to_owned(),
        ));
    };
    if parts.next().is_some() {
        return Err(CryptoError::InvalidEntry(
            "VAPID JWT must have exactly 3 dot-separated segments".to_owned(),
        ));
    }

    let pubkey_bytes = decode_base64url_nopad(pubkey_b64url)?;
    if pubkey_bytes.len() != VAPID_UNCOMPRESSED_PUBKEY_LEN || pubkey_bytes[0] != 0x04 {
        return Err(CryptoError::InvalidInput(
            "VAPID public key must be 65-byte uncompressed SEC1 point (0x04 prefix)".to_owned(),
        ));
    }
    let encoded_point = EncodedPoint::from_bytes(&pubkey_bytes)
        .map_err(|e| CryptoError::InvalidInput(format!("invalid P-256 VAPID point: {e}")))?;
    let verifying_key = VerifyingKey::from_encoded_point(&encoded_point).map_err(|e| {
        CryptoError::InvalidInput(format!("invalid P-256 VAPID verifying key: {e}"))
    })?;

    let header_bytes = decode_base64url_nopad(header_b64)?;
    let header: VapidJwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| CryptoError::InvalidEntry(format!("invalid VAPID JWT header JSON: {e}")))?;
    if header.alg != "ES256" || header.typ != "JWT" {
        return Err(CryptoError::Unauthorized(format!(
            "unsupported VAPID JWT header alg='{}' typ='{}'",
            header.alg, header.typ
        )));
    }

    let sig_bytes = decode_base64url_nopad(sig_b64)?;
    if sig_bytes.len() != VAPID_ES256_SIG_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid VAPID ES256 signature length: expected {VAPID_ES256_SIG_LEN}, got {}",
            sig_bytes.len()
        )));
    }
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| CryptoError::InvalidEntry(format!("invalid VAPID ES256 signature: {e}")))?;

    let signing_input = format!("{header_b64}.{claims_b64}");
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            CryptoError::Unauthorized("VAPID ES256 signature verification failed".to_owned())
        })?;

    let claims_bytes = decode_base64url_nopad(claims_b64)?;
    let claims: VapidClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| CryptoError::InvalidEntry(format!("invalid VAPID JWT claims JSON: {e}")))?;
    validate_vapid_aud(&claims.aud)?;
    validate_vapid_sub(&claims.sub)?;
    if claims.aud != expected_aud {
        return Err(CryptoError::Unauthorized(format!(
            "VAPID aud mismatch: expected '{expected_aud}', got '{}'",
            claims.aud
        )));
    }
    if now_secs >= claims.exp {
        return Err(CryptoError::Unauthorized(format!(
            "VAPID JWT expired at {} (now={now_secs})",
            claims.exp
        )));
    }
    if claims.exp.saturating_sub(now_secs) > VAPID_MAX_EXP_SECS {
        return Err(CryptoError::Unauthorized(format!(
            "VAPID JWT exp exceeds maximum {}s horizon",
            VAPID_MAX_EXP_SECS
        )));
    }

    Ok(claims)
}

// ============================================================================
// Scoped HKDF-SHA256 Push Subkeys (Least Privilege — Never Root Owner Seed!)
// ============================================================================

fn validate_device_peer_id(device_peer_id: &str) -> CryptoResult<()> {
    if device_peer_id.is_empty()
        || device_peer_id.len() > 128
        || device_peer_id
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CryptoError::InvalidInput(
            "device_peer_id must be 1..=128 printable non-whitespace characters".to_owned(),
        ));
    }
    Ok(())
}

fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
    let okm = hkdf_sha256(salt, ikm, info, 32)?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&okm);
    Ok(out)
}

/// Derive a dedicated 32-byte `mesh_push_secret` from a mesh rendezvous/sync secret via HKDF-SHA256
/// so push subkeys are cryptographically isolated from all other mesh keys.
pub fn derive_mesh_push_secret(mesh_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(HKDF_SALT_PUSH_ROOT, mesh_secret, b"mesh-push-root\0")
        .expect("32-byte HKDF-SHA256 output is always valid")
}

/// Derive a 64-char lowercase hex blinded push topic route ID for `device_peer_id`.
pub fn derive_push_topic_id(
    mesh_push_secret: &[u8; 32],
    device_peer_id: &str,
) -> CryptoResult<String> {
    validate_device_peer_id(device_peer_id)?;
    let mut info = Vec::with_capacity(6 + device_peer_id.len());
    info.extend_from_slice(b"topic\0");
    info.extend_from_slice(device_peer_id.as_bytes());
    let derived = hkdf_sha256_32(HKDF_SALT_PUSH_TOPIC, mesh_push_secret, &info)?;
    Ok(hex::encode(*derived))
}

/// Derive a scoped 32-byte ChaCha20-Poly1305 AEAD key for decrypting push notifications
/// addressed to `(device_peer_id, push_epoch)`. Safe to share with an iOS Notification Service
/// Extension App Group Keychain item without exposing any root signing key.
pub fn derive_push_aead_key(
    mesh_push_secret: &[u8; 32],
    device_peer_id: &str,
    push_epoch: u64,
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    validate_device_peer_id(device_peer_id)?;
    let mut info = Vec::with_capacity(5 + device_peer_id.len() + 1 + 8);
    info.extend_from_slice(b"aead\0");
    info.extend_from_slice(device_peer_id.as_bytes());
    info.push(0x00);
    info.extend_from_slice(&push_epoch.to_be_bytes());
    hkdf_sha256_32(HKDF_SALT_PUSH_AEAD, mesh_push_secret, &info)
}

/// Derive a 32-char lowercase hex (16-byte) opaque collapse tag from `(push_topic_id, dedup_key)`
/// so relays and APNs/FCM can coalesce duplicate alerts without learning the semantic dedup key.
pub fn derive_push_collapse_tag(
    mesh_push_secret: &[u8; 32],
    push_topic_id: &str,
    dedup_key: &str,
) -> CryptoResult<String> {
    if !is_strict_64_lower_hex(push_topic_id) {
        return Err(CryptoError::InvalidInput(
            "push_topic_id must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if dedup_key.is_empty() || dedup_key.len() > 256 || dedup_key.as_bytes().contains(&0) {
        return Err(CryptoError::InvalidInput(
            "dedup_key must be 1..=256 non-NUL bytes".to_owned(),
        ));
    }
    let mut info = Vec::with_capacity(9 + push_topic_id.len() + 1 + dedup_key.len());
    info.extend_from_slice(b"collapse\0");
    info.extend_from_slice(push_topic_id.as_bytes());
    info.push(0x00);
    info.extend_from_slice(dedup_key.as_bytes());
    let derived = hkdf_sha256_32(HKDF_SALT_PUSH_COLLAPSE, mesh_push_secret, &info)?;
    Ok(hex::encode(&derived[..16]))
}

// ============================================================================
// Padded E2EE Push Envelopes (Fixed Size Buckets + Ed25519 Sender Auth)
// ============================================================================

/// Wire E2EE padded push envelope (ADR 0029).
///
/// Ciphertext length is strictly bucket-padded (`512`, `1024`, or `2048` bytes plaintext plus
/// 16-byte Poly1305 tag) and bound via AEAD AAD to `(push_topic_id, expires_at_ms, collapse_tag_hex)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedPushEnvelope {
    pub v: u8,
    pub push_topic_id: String,
    pub push_epoch: u64,
    pub expires_at_ms: u64,
    pub collapse_tag_hex: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPushPayload {
    sender_pubkey_hex: String,
    sender_sig_ed25519: String,
    payload_b64: String,
}

/// Decrypted and sender-signature-verified inner push payload returned by [`open_push_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPushPayload {
    pub sender_pubkey_hex: String,
    pub payload: Vec<u8>,
}

/// Returns `true` iff `raw` is strictly 32 lowercase hexadecimal characters (16 bytes).
pub fn is_strict_32_lower_hex(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Build the canonical ChaCha20-Poly1305 AAD for a push envelope:
/// `"eps-push-v1\0" || push_topic_id (64B) || expires_at_ms (8B BE) || collapse_tag_hex (32B)`.
pub fn push_envelope_aad(
    push_topic_id: &str,
    expires_at_ms: u64,
    collapse_tag_hex: &str,
) -> CryptoResult<Vec<u8>> {
    if !is_strict_64_lower_hex(push_topic_id) {
        return Err(CryptoError::InvalidInput(
            "push_topic_id must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if !is_strict_32_lower_hex(collapse_tag_hex) {
        return Err(CryptoError::InvalidInput(
            "collapse_tag_hex must be 32 lowercase hex characters".to_owned(),
        ));
    }
    let mut aad = Vec::with_capacity(PUSH_ENVELOPE_AAD_DOMAIN.len() + 64 + 8 + 32);
    aad.extend_from_slice(PUSH_ENVELOPE_AAD_DOMAIN);
    aad.extend_from_slice(push_topic_id.as_bytes());
    aad.extend_from_slice(&expires_at_ms.to_be_bytes());
    aad.extend_from_slice(collapse_tag_hex.as_bytes());
    Ok(aad)
}

/// Canonical Ed25519 signing preimage binding envelope metadata and payload bytes so a hostile
/// coordinator can NEVER forge or splice a push alert even if it observes/replays ciphertexts.
pub fn canonical_push_payload_sig_bytes(
    push_topic_id: &str,
    push_epoch: u64,
    expires_at_ms: u64,
    collapse_tag_hex: &str,
    sender_pubkey_hex: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(PUSH_SIG_DOMAIN.len() + 64 + 8 + 8 + 32 + 64 + 4 + payload.len());
    out.extend_from_slice(PUSH_SIG_DOMAIN);
    out.extend_from_slice(push_topic_id.as_bytes());
    out.extend_from_slice(&push_epoch.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(collapse_tag_hex.as_bytes());
    out.extend_from_slice(sender_pubkey_hex.as_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn pad_to_push_bucket(inner: &[u8]) -> CryptoResult<Vec<u8>> {
    let needed = inner
        .len()
        .checked_add(4)
        .ok_or_else(|| CryptoError::LimitExceeded("push payload length overflow".to_owned()))?;
    let Some(&bucket) = PUSH_ENVELOPE_PADDING_BUCKETS.iter().find(|&&b| needed <= b) else {
        return Err(CryptoError::LimitExceeded(format!(
            "push envelope inner payload ({} bytes) exceeds maximum bucket ({MAX_PUSH_ENVELOPE_INNER_BYTES} bytes)",
            inner.len()
        )));
    };
    let mut padded = vec![0u8; bucket];
    padded[..4].copy_from_slice(&(inner.len() as u32).to_be_bytes());
    padded[4..4 + inner.len()].copy_from_slice(inner);
    Ok(padded)
}

fn unpad_push_bucket(padded: &[u8]) -> CryptoResult<&[u8]> {
    if !PUSH_ENVELOPE_PADDING_BUCKETS.contains(&padded.len()) {
        return Err(CryptoError::InvalidEntry(format!(
            "push envelope plaintext length {} is not a valid fixed padding bucket",
            padded.len()
        )));
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len == 0 || 4 + len > padded.len() {
        return Err(CryptoError::InvalidEntry(
            "invalid push envelope length prefix inside padded bucket".to_owned(),
        ));
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(CryptoError::InvalidEntry(
            "non-zero trailing padding bytes in push envelope".to_owned(),
        ));
    }
    Ok(&padded[4..4 + len])
}

/// Deterministically sign and AEAD-seal a padded [`SealedPushEnvelope`] using an explicit
/// 12-byte nonce (`wasm32`-clean).
#[allow(clippy::too_many_arguments)]
pub fn seal_push_envelope_with_nonce(
    push_topic_id: &str,
    push_epoch: u64,
    expires_at_ms: u64,
    collapse_tag_hex: &str,
    payload: &[u8],
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    sender_keypair: &Ed25519KeyPair,
    nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<SealedPushEnvelope> {
    if expires_at_ms == 0 {
        return Err(CryptoError::InvalidInput(
            "expires_at_ms must be > 0".to_owned(),
        ));
    }
    let aad = push_envelope_aad(push_topic_id, expires_at_ms, collapse_tag_hex)?;
    let sender_pubkey_hex = sender_keypair.public_key_hex();
    let sig_input = canonical_push_payload_sig_bytes(
        push_topic_id,
        push_epoch,
        expires_at_ms,
        collapse_tag_hex,
        &sender_pubkey_hex,
        payload,
    );
    let sender_sig_ed25519 = sender_keypair.sign_bytes(&sig_input);
    let signed = SignedPushPayload {
        sender_pubkey_hex,
        sender_sig_ed25519,
        payload_b64: encode_base64(payload),
    };
    let inner_json =
        serde_json::to_vec(&signed).map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    let padded = pad_to_push_bucket(&inner_json)?;

    let cipher = ChaCha20Poly1305::new(push_aead_key.into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Crypto("push envelope AEAD encryption failed".to_owned()))?;

    Ok(SealedPushEnvelope {
        v: PUSH_ENVELOPE_VERSION,
        push_topic_id: push_topic_id.to_owned(),
        push_epoch,
        expires_at_ms,
        collapse_tag_hex: collapse_tag_hex.to_owned(),
        nonce_b64: encode_base64(nonce),
        ciphertext_b64: encode_base64(&ciphertext),
    })
}

/// Sign and AEAD-seal a padded [`SealedPushEnvelope`] using a fresh random 12-byte OS CSPRNG nonce.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn seal_push_envelope(
    push_topic_id: &str,
    push_epoch: u64,
    expires_at_ms: u64,
    collapse_tag_hex: &str,
    payload: &[u8],
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    sender_keypair: &Ed25519KeyPair,
) -> CryptoResult<SealedPushEnvelope> {
    use rand::TryRngCore as _;
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| CryptoError::Crypto(format!("OS CSPRNG error: {e}")))?;
    seal_push_envelope_with_nonce(
        push_topic_id,
        push_epoch,
        expires_at_ms,
        collapse_tag_hex,
        payload,
        push_aead_key,
        sender_keypair,
        &nonce,
    )
}

/// Decrypt, unpad, check expiry, check pinned sender public keys, and verify the Ed25519 sender
/// signature of a [`SealedPushEnvelope`] fail-closed.
pub fn open_push_envelope(
    envelope: &SealedPushEnvelope,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    allowed_sender_pubkeys_hex: &[String],
    now_ms: u64,
) -> CryptoResult<OpenedPushPayload> {
    if envelope.v != PUSH_ENVELOPE_VERSION {
        return Err(CryptoError::InvalidEntry(format!(
            "unsupported push envelope version: {}",
            envelope.v
        )));
    }
    if allowed_sender_pubkeys_hex.is_empty() {
        return Err(CryptoError::Unauthorized(
            "allowed_sender_pubkeys_hex must not be empty".to_owned(),
        ));
    }
    if now_ms >= envelope.expires_at_ms {
        return Err(CryptoError::Unauthorized(format!(
            "push envelope expired at {} (now={now_ms})",
            envelope.expires_at_ms
        )));
    }
    let aad = push_envelope_aad(
        &envelope.push_topic_id,
        envelope.expires_at_ms,
        &envelope.collapse_tag_hex,
    )?;

    let nonce_bytes = decode_base64(&envelope.nonce_b64)?;
    if nonce_bytes.len() != CHACHA20_POLY1305_NONCE_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid push envelope nonce length: expected {CHACHA20_POLY1305_NONCE_LEN}, got {}",
            nonce_bytes.len()
        )));
    }
    let ct_bytes = decode_base64(&envelope.ciphertext_b64)?;
    let valid_ct_len = PUSH_ENVELOPE_PADDING_BUCKETS
        .iter()
        .any(|&b| ct_bytes.len() == b + CHACHA20_POLY1305_TAG_LEN);
    if !valid_ct_len {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid push envelope ciphertext length {} (not a valid padded bucket)",
            ct_bytes.len()
        )));
    }

    let cipher = ChaCha20Poly1305::new(push_aead_key.into());
    let padded = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Crypto("push envelope AEAD decryption failed".to_owned()))?;

    let inner_json = unpad_push_bucket(&padded)?;
    let signed: SignedPushPayload = serde_json::from_slice(inner_json)
        .map_err(|e| CryptoError::InvalidEntry(format!("invalid signed push payload JSON: {e}")))?;
    if !is_strict_64_lower_hex(&signed.sender_pubkey_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid sender_pubkey_hex in push payload".to_owned(),
        ));
    }
    let sender_allowed = allowed_sender_pubkeys_hex.iter().any(|allowed| {
        is_strict_64_lower_hex(allowed)
            && constant_time_eq(allowed.as_bytes(), signed.sender_pubkey_hex.as_bytes())
    });
    if !sender_allowed {
        return Err(CryptoError::Unauthorized(
            "push sender public key is not in pinned known-peer allowlist".to_owned(),
        ));
    }
    if decode_strict_lowercase_hex::<64>(&signed.sender_sig_ed25519).is_none() {
        return Err(CryptoError::InvalidEntry(
            "invalid sender_sig_ed25519 format in push payload".to_owned(),
        ));
    }

    let payload = decode_base64(&signed.payload_b64)?;
    let sig_input = canonical_push_payload_sig_bytes(
        &envelope.push_topic_id,
        envelope.push_epoch,
        envelope.expires_at_ms,
        &envelope.collapse_tag_hex,
        &signed.sender_pubkey_hex,
        &payload,
    );
    if !Ed25519Verifier.verify(
        &signed.sender_pubkey_hex,
        &sig_input,
        &signed.sender_sig_ed25519,
    ) {
        return Err(CryptoError::Unauthorized(
            "push envelope Ed25519 sender signature verification failed".to_owned(),
        ));
    }

    Ok(OpenedPushPayload {
        sender_pubkey_hex: signed.sender_pubkey_hex,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vapid_es256_jwt_sign_verify_and_adversarial_rejections() {
        let kp = VapidKeyPair::from_secret_bytes(&[0x42; 32]).expect("valid p256 scalar");
        let pub_b64 = kp.public_key_b64url();
        let pub_raw = kp.public_key_uncompressed();
        assert_eq!(pub_raw.len(), 65);
        assert_eq!(pub_raw[0], 0x04);

        let now = 1_750_000_000u64;
        let aud = "https://fcm.googleapis.com";
        let sub = "mailto:ops@example.invalid";
        let jwt = build_vapid_jwt(&kp, aud, sub, now, VAPID_DEFAULT_EXP_SECS).expect("build jwt");

        // Valid verification.
        let claims = verify_vapid_jwt(&jwt, &pub_b64, aud, now + 60).expect("verify jwt");
        assert_eq!(claims.aud, aud);
        assert_eq!(claims.sub, sub);
        assert_eq!(claims.exp, now + VAPID_DEFAULT_EXP_SECS);

        // Authorization header format matches RFC 8292.
        let hdr = build_vapid_authorization_header(&kp, aud, sub, now, 3600).expect("auth header");
        assert!(hdr.starts_with("vapid t="));
        assert!(hdr.contains(&format!(", k={pub_b64}")));

        // Tampered payload rejected.
        let mut parts: Vec<String> = jwt.split('.').map(str::to_owned).collect();
        let mut tampered_claims = decode_base64url_nopad(&parts[1]).expect("decode claims");
        tampered_claims[0] ^= 0x01;
        parts[1] = encode_base64url_nopad(&tampered_claims);
        let tampered_jwt = parts.join(".");
        assert!(verify_vapid_jwt(&tampered_jwt, &pub_b64, aud, now + 60).is_err());

        // Wrong audience rejected.
        assert!(verify_vapid_jwt(&jwt, &pub_b64, "https://web.push.apple.com", now + 60).is_err());

        // Wrong key rejected.
        let other = VapidKeyPair::from_secret_bytes(&[0x43; 32]).expect("other key");
        assert!(verify_vapid_jwt(&jwt, &other.public_key_b64url(), aud, now + 60).is_err());

        // Expired JWT rejected at exact exp boundary.
        assert!(verify_vapid_jwt(&jwt, &pub_b64, aud, now + VAPID_DEFAULT_EXP_SECS).is_err());

        // Over-24h TTL rejected at build time.
        assert!(build_vapid_jwt(&kp, aud, sub, now, VAPID_MAX_EXP_SECS + 1).is_err());

        // Invalid sub / aud rejected.
        assert!(build_vapid_jwt(&kp, "https://fcm.googleapis.com/path", sub, now, 60).is_err());
        assert!(build_vapid_jwt(&kp, aud, "javascript:alert(1)", now, 60).is_err());
    }

    #[test]
    fn hkdf_push_subkeys_are_deterministic_and_domain_separated() {
        let mesh_secret = [0x99u8; 32];
        let push_secret = derive_mesh_push_secret(&mesh_secret);
        assert_ne!(&*push_secret, &mesh_secret);

        let topic_a = derive_push_topic_id(&push_secret, "peer-a").expect("topic a");
        let topic_b = derive_push_topic_id(&push_secret, "peer-b").expect("topic b");
        assert!(is_strict_64_lower_hex(&topic_a));
        assert_ne!(topic_a, topic_b);

        let key_e1 = derive_push_aead_key(&push_secret, "peer-a", 1).expect("key e1");
        let key_e2 = derive_push_aead_key(&push_secret, "peer-a", 2).expect("key e2");
        let key_b1 = derive_push_aead_key(&push_secret, "peer-b", 1).expect("key b1");
        assert_ne!(&*key_e1, &*key_e2);
        assert_ne!(&*key_e1, &*key_b1);
        assert_ne!(&*key_e1, &*push_secret);

        let c1 = derive_push_collapse_tag(&push_secret, &topic_a, "appr-1").expect("c1");
        let c2 = derive_push_collapse_tag(&push_secret, &topic_a, "appr-2").expect("c2");
        assert!(is_strict_32_lower_hex(&c1));
        assert_ne!(c1, c2);
    }

    #[test]
    fn padded_push_envelope_buckets_verify_and_block_forgeries() {
        let push_secret = derive_mesh_push_secret(&[0x11u8; 32]);
        let topic = derive_push_topic_id(&push_secret, "iphone-1").expect("topic");
        let aead_key = derive_push_aead_key(&push_secret, "iphone-1", 3).expect("aead key");
        let collapse = derive_push_collapse_tag(&push_secret, &topic, "ev-1").expect("collapse");
        let daemon = Ed25519KeyPair::from_secret_bytes(&[0x21u8; 32]);
        let attacker = Ed25519KeyPair::from_secret_bytes(&[0x22u8; 32]);
        let now_ms = 1_750_000_000_000u64;
        let exp_ms = now_ms + 60_000;

        // Small payload pads to 512 + 16 = 528B; medium to 1024 + 16 = 1040B; large to 2048 + 16 = 2064B.
        for (size, expected_ct_len) in [
            (20usize, 528usize),
            (500usize, 1040usize),
            (1100usize, 2064usize),
        ] {
            let payload = vec![b'x'; size];
            let env = seal_push_envelope_with_nonce(
                &topic,
                3,
                exp_ms,
                &collapse,
                &payload,
                &aead_key,
                &daemon,
                &[0x55u8; 12],
            )
            .expect("seal");
            let ct = decode_base64(&env.ciphertext_b64).expect("ct b64");
            assert_eq!(ct.len(), expected_ct_len);

            let opened =
                open_push_envelope(&env, &aead_key, &[daemon.public_key_hex()], now_ms + 1_000)
                    .expect("open");
            assert_eq!(opened.sender_pubkey_hex, daemon.public_key_hex());
            assert_eq!(opened.payload, payload);
        }

        // Hostile coordinator forging an envelope with attacker's key (even knowing aead_key!) fails closed!
        let forged = seal_push_envelope_with_nonce(
            &topic,
            3,
            exp_ms,
            &collapse,
            b"fake approval alert",
            &aead_key,
            &attacker,
            &[0x56u8; 12],
        )
        .expect("attacker seals");
        assert!(
            open_push_envelope(&forged, &aead_key, &[daemon.public_key_hex()], now_ms + 10)
                .is_err()
        );

        // Tampered expires_at_ms fails AEAD AAD check.
        let mut tampered = seal_push_envelope_with_nonce(
            &topic,
            3,
            exp_ms,
            &collapse,
            b"real alert",
            &aead_key,
            &daemon,
            &[0x57u8; 12],
        )
        .expect("seal");
        tampered.expires_at_ms += 1;
        assert!(
            open_push_envelope(
                &tampered,
                &aead_key,
                &[daemon.public_key_hex()],
                now_ms + 10
            )
            .is_err()
        );

        // Expired envelope fails closed.
        let valid = seal_push_envelope_with_nonce(
            &topic,
            3,
            exp_ms,
            &collapse,
            b"real alert",
            &aead_key,
            &daemon,
            &[0x58u8; 12],
        )
        .expect("seal");
        assert!(open_push_envelope(&valid, &aead_key, &[daemon.public_key_hex()], exp_ms).is_err());

        // Empty allowlist fails closed.
        assert!(open_push_envelope(&valid, &aead_key, &[], now_ms + 10).is_err());
    }
}
