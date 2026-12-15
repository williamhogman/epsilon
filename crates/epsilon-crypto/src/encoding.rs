//! Canonical RFC 4648 base64, constant-time comparison, SHA-256, and strict hex helpers
//! (`PR-08`, ADR 0021).

use base64::Engine as _;
use base64::alphabet::STANDARD as STANDARD_ALPHABET;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{CryptoError, CryptoResult};

/// Strict RFC 4648 standard base64 engine rejecting non-canonical padding and trailing bits (`PR-08`).
const STRICT_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD_ALPHABET,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_allow_trailing_bits(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

/// Constant-time byte slice equality check for cryptographic keys, digests, and MAC tags (`PR-08`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Compute the FIPS 180-4 SHA-256 32-byte digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute the SHA-256 digest of `data` as a 64-character lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Canonical RFC 4648 standard base64 encoder with `=` padding.
pub fn encode_base64(input: &[u8]) -> String {
    STRICT_BASE64.encode(input)
}

/// Strict RFC 4648 standard base64 decoder (`PR-08`).
///
/// Fails closed on non-multiple-of-4 lengths, non-alphabet bytes (including whitespace),
/// misplaced `=` padding, or non-zero canonical padding bits.
pub fn decode_base64(input: &str) -> CryptoResult<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(CryptoError::InvalidEntry(
            "invalid base64 length: must be a multiple of 4".to_owned(),
        ));
    }
    STRICT_BASE64
        .decode(bytes)
        .map_err(|err| CryptoError::InvalidEntry(format!("invalid canonical base64: {err}")))
}

/// Decode an exact `N`-byte array from strict `2 * N` lowercase hexadecimal characters.
pub(crate) fn decode_strict_lowercase_hex<const N: usize>(input: &str) -> Option<[u8; N]> {
    if input.len() != N * 2 {
        return None;
    }
    if !input
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(input, &mut out).ok()?;
    Some(out)
}

/// Returns `true` iff `raw` is exactly 64 lowercase hexadecimal characters (`[0-9a-f]{64}`).
pub(crate) fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
