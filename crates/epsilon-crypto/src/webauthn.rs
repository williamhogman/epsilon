//! Pure-Rust `p256` (`ES256`) WebAuthn `UV=1` Passkey Enrollment & Hardware Approval
//! Verification (`[D68]`, `[D70]`, `PR-08`, ADR 0027).
//!
//! Zero unsafe code, zero C dependencies, 100% `wasm32-unknown-unknown` and ADR 0011 clean.

#![forbid(unsafe_code)]

use base64::Engine as _;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use epsilon_proto::{PeerId, SwarmId, WebAuthnApprovalAssertion, WebAuthnCredentialRecord};
use p256::EncodedPoint;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::Deserialize;

use crate::encoding::{constant_time_eq, decode_strict_lowercase_hex, sha256};
use crate::error::{CryptoError, CryptoResult};

/// Domain separator for WebAuthn approval challenge derivation (`SHA-256(DOMAIN || approval_digest)`).
pub const WEBAUTHN_APPROVAL_CHALLENGE_DOMAIN: &[u8] = b"eps-webauthn-approval-v1\0";

/// Domain separator for canonical approval payload digest (matches `epsilon-core` approval response bytes).
pub const APPROVAL_CARD_RESPONSE_DOMAIN: &[u8] = b"epsilon/approval-card-response/v1\0";

/// Minimum byte length of WebAuthn `authenticatorData` (`32B rpIdHash + 1B flags + 4B signCount`).
pub const WEBAUTHN_MIN_AUTH_DATA_LEN: usize = 37;

/// Maximum permitted `authenticatorData` byte length.
pub const WEBAUTHN_MAX_AUTH_DATA_LEN: usize = 4096;

/// Maximum permitted `clientDataJSON` byte length.
pub const WEBAUTHN_MAX_CLIENT_DATA_LEN: usize = 4096;

/// Maximum permitted ASN.1 DER `ES256` signature byte length.
pub const WEBAUTHN_MAX_DER_SIG_LEN: usize = 128;

/// Maximum permitted WebAuthn credential ID decoded byte length.
pub const WEBAUTHN_MAX_CREDENTIAL_ID_LEN: usize = 1024;

/// WebAuthn `authenticatorData` User Present (`UP`) bitmask (`bit 0`).
pub const WEBAUTHN_FLAG_UP: u8 = 0x01;

/// WebAuthn `authenticatorData` User Verified (`UV`) bitmask (`bit 2`).
pub const WEBAUTHN_FLAG_UV: u8 = 0x04;

/// Strict unpadded RFC 4648 base64url engine (`PR-08`).
const STRICT_BASE64URL_NOPAD: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_allow_trailing_bits(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Encode bytes as strict unpadded RFC 4648 base64url.
pub fn encode_base64url_nopad(input: &[u8]) -> String {
    STRICT_BASE64URL_NOPAD.encode(input)
}

/// Decode strict unpadded RFC 4648 base64url, rejecting padding, whitespace, and trailing bits.
pub fn decode_base64url_nopad(input: &str) -> CryptoResult<Vec<u8>> {
    if input.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "invalid base64url: input must not be empty".to_owned(),
        ));
    }
    STRICT_BASE64URL_NOPAD
        .decode(input.as_bytes())
        .map_err(|err| CryptoError::InvalidEntry(format!("invalid canonical base64url: {err}")))
}

/// Compute the canonical 32-byte approval digest binding all approval governance fields.
#[allow(clippy::too_many_arguments)]
pub fn canonical_webauthn_approval_digest(
    swarm_id: &SwarmId,
    card_id: &str,
    approval_id: &str,
    dispatch_id: &str,
    payload_sha256: &str,
    action: &str,
    target_peer_id: Option<&PeerId>,
) -> [u8; 32] {
    let mut out = Vec::new();
    out.extend_from_slice(APPROVAL_CARD_RESPONSE_DOMAIN);
    let payload_lower = payload_sha256.to_ascii_lowercase();
    for field in [
        swarm_id.as_str(),
        card_id,
        approval_id,
        dispatch_id,
        payload_lower.as_str(),
        action,
        target_peer_id.map_or("", PeerId::as_str),
    ] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    sha256(&out)
}

/// Derive the 32-byte WebAuthn approval challenge:
/// `SHA-256("eps-webauthn-approval-v1\0" || canonical_approval_digest)`.
pub fn compute_webauthn_approval_challenge(approval_digest: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(WEBAUTHN_APPROVAL_CHALLENGE_DOMAIN.len() + 32);
    input.extend_from_slice(WEBAUTHN_APPROVAL_CHALLENGE_DOMAIN);
    input.extend_from_slice(approval_digest);
    sha256(&input)
}

/// Derive the unpadded base64url WebAuthn challenge string expected in `clientDataJSON.challenge`.
pub fn compute_webauthn_approval_challenge_b64url(approval_digest: &[u8; 32]) -> String {
    encode_base64url_nopad(&compute_webauthn_approval_challenge(approval_digest))
}

/// Extract the lowercase hostname from a strict browser origin (`https://host[:port]` or
/// `http://host[:port]`) with zero path/query/fragment/userinfo/whitespace.
pub fn extract_origin_host(origin: &str) -> CryptoResult<String> {
    if origin.is_empty()
        || origin.len() > 256
        || origin
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(CryptoError::InvalidEntry(
            "invalid WebAuthn origin: contains empty, oversized, or forbidden characters"
                .to_owned(),
        ));
    }
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .ok_or_else(|| {
            CryptoError::InvalidEntry(format!(
                "invalid WebAuthn origin '{origin}': must start with https:// or http://"
            ))
        })?;
    if rest.is_empty() || rest.contains('/') {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid WebAuthn origin '{origin}': must be a bare origin without path"
        )));
    }
    let host_raw = if let Some(bracketed) = rest.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid WebAuthn IPv6 origin '{origin}'"
            )));
        };
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(CryptoError::InvalidEntry(format!(
                    "invalid WebAuthn IPv6 origin port in '{origin}'"
                )));
            };
            validate_origin_port(port_str)?;
        }
        host
    } else if let Some((host, port_str)) = rest.rsplit_once(':') {
        validate_origin_port(port_str)?;
        host
    } else {
        rest
    };

    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid WebAuthn origin host in '{origin}'"
        )));
    }
    Ok(host)
}

fn validate_origin_port(port_str: &str) -> CryptoResult<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid WebAuthn origin port '{port_str}'"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        CryptoError::InvalidEntry(format!("invalid WebAuthn origin port '{port_str}'"))
    })?;
    if port == 0 {
        return Err(CryptoError::InvalidEntry(
            "invalid WebAuthn origin port 0".to_owned(),
        ));
    }
    Ok(port)
}

fn is_ip_literal(host: &str) -> bool {
    if host.contains(':') {
        return true;
    }
    host.split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_rp_id_syntax(rp_id: &str) -> bool {
    if rp_id.is_empty() || rp_id.len() > 253 || rp_id.starts_with('.') || rp_id.ends_with('.') {
        return false;
    }
    if rp_id.contains(':') {
        // Allow canonical IPv6 literal if exact match with origin host.
        return rp_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    }
    rp_id.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

/// Validate a `WebAuthnCredentialRecord` during Passkey enrollment and return the verified
/// on-curve NIST P-256 [`VerifyingKey`].
///
/// Fails closed on:
/// - invalid/empty `credential_id_b64url`
/// - `record.origin != expected_origin`
/// - invalid or non-matching `rp_id` for `expected_origin`'s host
/// - malformed hex or off-curve / point-at-infinity P-256 coordinates
pub fn parse_and_validate_webauthn_enrollment(
    record: &WebAuthnCredentialRecord,
    expected_origin: &str,
) -> CryptoResult<VerifyingKey> {
    let cred_id_bytes = decode_base64url_nopad(&record.credential_id_b64url)?;
    if cred_id_bytes.is_empty() || cred_id_bytes.len() > WEBAUTHN_MAX_CREDENTIAL_ID_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid WebAuthn credential_id length: must be 1..={WEBAUTHN_MAX_CREDENTIAL_ID_LEN} bytes"
        )));
    }

    let origin_host = extract_origin_host(expected_origin)?;
    if record.origin != expected_origin {
        return Err(CryptoError::Unauthorized(format!(
            "WebAuthn credential origin '{}' does not match expected bound origin '{expected_origin}'",
            record.origin
        )));
    }

    if !is_valid_rp_id_syntax(&record.rp_id) {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid WebAuthn rp_id '{}'",
            record.rp_id
        )));
    }
    let rp_matches_origin = record.rp_id == origin_host
        || (!is_ip_literal(&origin_host)
            && record.rp_id.contains('.')
            && origin_host.ends_with(&format!(".{}", record.rp_id)));
    if !rp_matches_origin {
        return Err(CryptoError::Unauthorized(format!(
            "WebAuthn rp_id '{}' is not valid for origin host '{origin_host}'",
            record.rp_id
        )));
    }

    let x_bytes = decode_strict_lowercase_hex::<32>(&record.cose_x_hex).ok_or_else(|| {
        CryptoError::InvalidEntry(
            "invalid WebAuthn cose_x_hex: expected 64 lowercase hex characters".to_owned(),
        )
    })?;
    let y_bytes = decode_strict_lowercase_hex::<32>(&record.cose_y_hex).ok_or_else(|| {
        CryptoError::InvalidEntry(
            "invalid WebAuthn cose_y_hex: expected 64 lowercase hex characters".to_owned(),
        )
    })?;

    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x_bytes);
    sec1[33..65].copy_from_slice(&y_bytes);

    let encoded_point = EncodedPoint::from_bytes(sec1).map_err(|_| {
        CryptoError::InvalidEntry("invalid WebAuthn SEC1 P-256 public key encoding".to_owned())
    })?;
    VerifyingKey::from_encoded_point(&encoded_point).map_err(|_| {
        CryptoError::InvalidEntry(
            "invalid WebAuthn P-256 public key: point is not on NIST P-256 curve".to_owned(),
        )
    })
}

#[derive(Debug, Deserialize)]
struct CollectedClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: Option<bool>,
}

/// Strictly verify a W3C WebAuthn Level 2/3 `ES256` (`P-256`) `webauthn.get` hardware
/// approval assertion fail-closed and return the verified authenticator `signCount` (`u32`).
///
/// Enforces:
/// 1. Valid on-curve P-256 key + origin/RP ID binding via [`parse_and_validate_webauthn_enrollment`].
/// 2. `record.rp_id == expected_rp_id` and constant-time credential ID match.
/// 3. `clientDataJSON`: `type == "webauthn.get"`, `origin == expected_origin`,
///    constant-time `challenge == expected_challenge_b64url`, and `crossOrigin != true`.
/// 4. `authenticatorData` (`>= 37` bytes):
///    - Constant-time `rpIdHash[0..32] == SHA-256(expected_rp_id)`.
///    - `UP` flag (`flags & 0x01 != 0`) AND mandatory **`UV` flag (`flags & 0x04 != 0`)**.
///    - Monotonic `signCount`: whenever `record.sign_count > 0 || new_sign_count > 0`,
///      requires `new_sign_count > record.sign_count`.
/// 5. Strict ASN.1 DER `ES256` (`P-256`) ECDSA signature verification over
///    `authenticatorData || SHA-256(clientDataJSON_raw)`.
pub fn verify_webauthn_approval_assertion(
    record: &WebAuthnCredentialRecord,
    assertion: &WebAuthnApprovalAssertion,
    expected_origin: &str,
    expected_rp_id: &str,
    expected_challenge_b64url: &str,
) -> CryptoResult<u32> {
    let verifying_key = parse_and_validate_webauthn_enrollment(record, expected_origin)?;

    if record.rp_id != expected_rp_id {
        return Err(CryptoError::Unauthorized(format!(
            "WebAuthn expected_rp_id '{expected_rp_id}' does not match enrolled rp_id '{}'",
            record.rp_id
        )));
    }
    if !constant_time_eq(
        assertion.credential_id_b64url.as_bytes(),
        record.credential_id_b64url.as_bytes(),
    ) {
        return Err(CryptoError::Unauthorized(
            "WebAuthn assertion credential_id does not match enrolled credential".to_owned(),
        ));
    }

    // 1. Parse and verify clientDataJSON.
    let client_data_raw = decode_base64url_nopad(&assertion.client_data_json_b64url)?;
    if client_data_raw.is_empty() || client_data_raw.len() > WEBAUTHN_MAX_CLIENT_DATA_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "WebAuthn clientDataJSON length {} out of bounds (1..={WEBAUTHN_MAX_CLIENT_DATA_LEN})",
            client_data_raw.len()
        )));
    }
    let client_data: CollectedClientData =
        serde_json::from_slice(&client_data_raw).map_err(|err| {
            CryptoError::InvalidEntry(format!("invalid WebAuthn clientDataJSON: {err}"))
        })?;
    if client_data.kind != "webauthn.get" {
        return Err(CryptoError::Unauthorized(format!(
            "WebAuthn clientDataJSON.type '{}' is not 'webauthn.get'",
            client_data.kind
        )));
    }
    if client_data.cross_origin == Some(true) {
        return Err(CryptoError::Unauthorized(
            "WebAuthn crossOrigin assertion rejected fail-closed".to_owned(),
        ));
    }
    if client_data.origin != expected_origin {
        return Err(CryptoError::Unauthorized(format!(
            "WebAuthn clientDataJSON.origin '{}' does not match expected origin '{expected_origin}'",
            client_data.origin
        )));
    }
    if expected_challenge_b64url.is_empty()
        || !constant_time_eq(
            client_data.challenge.as_bytes(),
            expected_challenge_b64url.as_bytes(),
        )
    {
        return Err(CryptoError::Unauthorized(
            "WebAuthn clientDataJSON.challenge does not match approval digest challenge".to_owned(),
        ));
    }

    // 2. Parse and verify authenticatorData.
    let auth_data = decode_base64url_nopad(&assertion.authenticator_data_b64url)?;
    if auth_data.len() < WEBAUTHN_MIN_AUTH_DATA_LEN || auth_data.len() > WEBAUTHN_MAX_AUTH_DATA_LEN
    {
        return Err(CryptoError::InvalidEntry(format!(
            "WebAuthn authenticatorData length {} out of bounds ({WEBAUTHN_MIN_AUTH_DATA_LEN}..={WEBAUTHN_MAX_AUTH_DATA_LEN})",
            auth_data.len()
        )));
    }
    let expected_rp_id_hash = sha256(expected_rp_id.as_bytes());
    if !constant_time_eq(&auth_data[0..32], &expected_rp_id_hash) {
        return Err(CryptoError::Unauthorized(
            "WebAuthn authenticatorData rpIdHash mismatch".to_owned(),
        ));
    }
    let flags = auth_data[32];
    if flags & WEBAUTHN_FLAG_UP == 0 {
        return Err(CryptoError::Unauthorized(
            "WebAuthn assertion missing mandatory UP (User Present) flag".to_owned(),
        ));
    }
    if flags & WEBAUTHN_FLAG_UV == 0 {
        return Err(CryptoError::Unauthorized(
            "WebAuthn assertion missing mandatory UV=1 (User Verified) hardware/biometric flag"
                .to_owned(),
        ));
    }
    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (record.sign_count > 0 || new_sign_count > 0) && new_sign_count <= record.sign_count {
        return Err(CryptoError::Unauthorized(format!(
            "WebAuthn signCount rollback/replay rejected: new {} <= stored {}",
            new_sign_count, record.sign_count
        )));
    }

    // 3. Compute signed_data = authenticatorData || SHA-256(clientDataJSON_raw).
    let client_data_hash = sha256(&client_data_raw);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    // 4. Parse strict ASN.1 DER signature and verify ES256 (P-256 + SHA-256).
    let sig_der = decode_base64url_nopad(&assertion.signature_der_b64url)?;
    if sig_der.is_empty() || sig_der.len() > WEBAUTHN_MAX_DER_SIG_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "WebAuthn DER signature length {} out of bounds",
            sig_der.len()
        )));
    }
    let signature = Signature::from_der(&sig_der).map_err(|_| {
        CryptoError::Unauthorized("WebAuthn signature is not valid ASN.1 DER".to_owned())
    })?;
    verifying_key
        .verify(&signed_data, &signature)
        .map_err(|_| {
            CryptoError::Unauthorized(
                "WebAuthn ES256 (P-256) signature verification failed".to_owned(),
            )
        })?;

    Ok(new_sign_count)
}

/// Derive the uncompressed NIST P-256 affine public key coordinates `(cose_x_hex, cose_y_hex)`
/// from a 32-byte private scalar (deterministic, `wasm32`-clean).
pub fn p256_public_coords_from_seed(seed: &[u8; 32]) -> CryptoResult<(String, String)> {
    let sk = SigningKey::from_bytes(seed.into())
        .map_err(|_| CryptoError::InvalidInput("invalid P-256 scalar seed".to_owned()))?;
    let point = sk.verifying_key().to_encoded_point(false);
    let x_hex = hex::encode(
        point
            .x()
            .ok_or_else(|| CryptoError::Crypto("missing P-256 X coordinate".to_owned()))?,
    );
    let y_hex = hex::encode(
        point
            .y()
            .ok_or_else(|| CryptoError::Crypto("missing P-256 Y coordinate".to_owned()))?,
    );
    Ok((x_hex, y_hex))
}

/// Construct a real RFC 6979 deterministic `ES256` (`P-256` + ASN.1 DER) WebAuthn
/// `webauthn.get` assertion from a 32-byte private scalar (useful for deterministic
/// simulation and adversarial verification harnesses).
#[allow(clippy::too_many_arguments)]
pub fn sign_webauthn_approval_assertion_es256(
    seed: &[u8; 32],
    credential_id_b64url: &str,
    rp_id: &str,
    origin: &str,
    challenge_b64url: &str,
    flags: u8,
    sign_count: u32,
    cross_origin: Option<bool>,
) -> CryptoResult<WebAuthnApprovalAssertion> {
    let sk = SigningKey::from_bytes(seed.into())
        .map_err(|_| CryptoError::InvalidInput("invalid P-256 scalar seed".to_owned()))?;
    let client_data = match cross_origin {
        Some(co) => format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"{origin}","crossOrigin":{co}}}"#
        ),
        None => format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"{origin}"}}"#
        ),
    };
    let mut auth_data = Vec::with_capacity(WEBAUTHN_MIN_AUTH_DATA_LEN);
    auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&sha256(client_data.as_bytes()));

    let sig: Signature = sk.sign(&signed_data);
    let sig_der = sig.to_der();

    Ok(WebAuthnApprovalAssertion {
        credential_id_b64url: credential_id_b64url.to_owned(),
        authenticator_data_b64url: encode_base64url_nopad(&auth_data),
        client_data_json_b64url: encode_base64url_nopad(client_data.as_bytes()),
        signature_der_b64url: encode_base64url_nopad(sig_der.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_p256_key(seed: u8) -> (SigningKey, String, String) {
        let mut scalar = [0u8; 32];
        scalar.fill(seed);
        let sk = SigningKey::from_bytes((&scalar).into()).expect("valid p256 scalar");
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false);
        let x_hex = hex::encode(point.x().expect("x"));
        let y_hex = hex::encode(point.y().expect("y"));
        (sk, x_hex, y_hex)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_assertion(
        sk: &SigningKey,
        cred_id_b64url: &str,
        rp_id: &str,
        origin: &str,
        challenge_b64url: &str,
        flags: u8,
        sign_count: u32,
        cross_origin: Option<bool>,
    ) -> WebAuthnApprovalAssertion {
        let client_data = match cross_origin {
            Some(co) => format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"{origin}","crossOrigin":{co}}}"#
            ),
            None => format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge_b64url}","origin":"{origin}"}}"#
            ),
        };
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
        signed_data.extend_from_slice(&auth_data);
        signed_data.extend_from_slice(&sha256(client_data.as_bytes()));

        let sig: Signature = sk.sign(&signed_data);
        let sig_der = sig.to_der();

        WebAuthnApprovalAssertion {
            credential_id_b64url: cred_id_b64url.to_owned(),
            authenticator_data_b64url: encode_base64url_nopad(&auth_data),
            client_data_json_b64url: encode_base64url_nopad(client_data.as_bytes()),
            signature_der_b64url: encode_base64url_nopad(sig_der.as_bytes()),
        }
    }

    #[test]
    fn valid_uv1_es256_assertion_succeeds_and_returns_incremented_sign_count() {
        let (sk, x_hex, y_hex) = make_p256_key(0x37);
        let origin = "https://app.epsilon.example";
        let rp_id = "app.epsilon.example";
        let cred_id = encode_base64url_nopad(b"cred-hardware-key-01");
        let record = WebAuthnCredentialRecord {
            credential_id_b64url: cred_id.clone(),
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            cose_x_hex: x_hex,
            cose_y_hex: y_hex,
            sign_count: 10,
            enrolled_at_ms: 1_735_000_000_000,
        };

        let digest = canonical_webauthn_approval_digest(
            &SwarmId::from("sw-1"),
            "card-1",
            "appr-1",
            "disp-1",
            &"ab".repeat(32),
            "approve_once",
            Some(&PeerId::from("peer-daemon")),
        );
        let challenge = compute_webauthn_approval_challenge_b64url(&digest);
        let assertion = build_assertion(
            &sk,
            &cred_id,
            rp_id,
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            11,
            Some(false),
        );

        let new_count =
            verify_webauthn_approval_assertion(&record, &assertion, origin, rp_id, &challenge)
                .expect("valid UV=1 ES256 assertion");
        assert_eq!(new_count, 11);
    }

    #[test]
    fn adversarial_uv0_wrong_rpid_origin_crossorigin_digest_replay_and_forged_sig_fail_closed() {
        let (sk, x_hex, y_hex) = make_p256_key(0x55);
        let (other_sk, _, _) = make_p256_key(0x77);
        let origin = "https://app.epsilon.example";
        let rp_id = "app.epsilon.example";
        let cred_id = encode_base64url_nopad(b"cred-hardware-key-02");
        let record = WebAuthnCredentialRecord {
            credential_id_b64url: cred_id.clone(),
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            cose_x_hex: x_hex.clone(),
            cose_y_hex: y_hex.clone(),
            sign_count: 5,
            enrolled_at_ms: 1_735_000_000_000,
        };

        let digest = canonical_webauthn_approval_digest(
            &SwarmId::from("sw-1"),
            "card-1",
            "appr-1",
            "disp-1",
            &"cd".repeat(32),
            "approve_once",
            Some(&PeerId::from("peer-daemon")),
        );
        let challenge = compute_webauthn_approval_challenge_b64url(&digest);

        // 1. UV=0 (UP only) -> FAIL CLOSED
        let uv0 = build_assertion(
            &sk,
            &cred_id,
            rp_id,
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP,
            6,
            None,
        );
        assert!(
            verify_webauthn_approval_assertion(&record, &uv0, origin, rp_id, &challenge).is_err()
        );

        // 2. Wrong rpIdHash -> FAIL CLOSED
        let bad_rp = build_assertion(
            &sk,
            &cred_id,
            "evil.example",
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            6,
            None,
        );
        assert!(
            verify_webauthn_approval_assertion(&record, &bad_rp, origin, rp_id, &challenge)
                .is_err()
        );

        // 3. Wrong origin -> FAIL CLOSED
        let bad_origin = build_assertion(
            &sk,
            &cred_id,
            rp_id,
            "https://evil.example",
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            6,
            None,
        );
        assert!(
            verify_webauthn_approval_assertion(&record, &bad_origin, origin, rp_id, &challenge)
                .is_err()
        );

        // 4. crossOrigin: true -> FAIL CLOSED
        let cross_orig = build_assertion(
            &sk,
            &cred_id,
            rp_id,
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            6,
            Some(true),
        );
        assert!(
            verify_webauthn_approval_assertion(&record, &cross_orig, origin, rp_id, &challenge)
                .is_err()
        );

        // 5. Mutated approval action (approve_once -> approve_swarm) -> FAIL CLOSED
        let mutated_digest = canonical_webauthn_approval_digest(
            &SwarmId::from("sw-1"),
            "card-1",
            "appr-1",
            "disp-1",
            &"cd".repeat(32),
            "approve_swarm",
            Some(&PeerId::from("peer-daemon")),
        );
        let mutated_challenge = compute_webauthn_approval_challenge_b64url(&mutated_digest);
        let valid_for_once = build_assertion(
            &sk,
            &cred_id,
            rp_id,
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            6,
            None,
        );
        assert!(
            verify_webauthn_approval_assertion(
                &record,
                &valid_for_once,
                origin,
                rp_id,
                &mutated_challenge,
            )
            .is_err()
        );

        // 6. Non-increasing sign_count (5 <= 5) -> FAIL CLOSED
        let replayed_count = build_assertion(
            &sk,
            &cred_id,
            rp_id,
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            5,
            None,
        );
        assert!(
            verify_webauthn_approval_assertion(
                &record,
                &replayed_count,
                origin,
                rp_id,
                &challenge,
            )
            .is_err()
        );

        // 7. Forged signature (signed with wrong P-256 key) -> FAIL CLOSED
        let forged = build_assertion(
            &other_sk,
            &cred_id,
            rp_id,
            origin,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            6,
            None,
        );
        assert!(
            verify_webauthn_approval_assertion(&record, &forged, origin, rp_id, &challenge)
                .is_err()
        );

        // 8. Off-curve P-256 point rejected at enrollment -> FAIL CLOSED
        let mut off_curve = record.clone();
        off_curve.cose_y_hex = "00".repeat(32);
        assert!(parse_and_validate_webauthn_enrollment(&off_curve, origin).is_err());

        // 9. TLD rp_id ("example") rejected for multi-label origin -> FAIL CLOSED
        let mut bad_tld = record;
        bad_tld.rp_id = "example".to_owned();
        assert!(parse_and_validate_webauthn_enrollment(&bad_tld, origin).is_err());
    }
}
