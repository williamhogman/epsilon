//! Epsilon WebAuthn approval digest derivation paired with pure-Rust `p256` (`ES256`)
//! `UV=1` assertion verification from [`mesh_crypto::webauthn`].

#![forbid(unsafe_code)]

use epsilon_proto::{PeerId, SwarmId};

use crate::encoding::sha256;

pub use mesh_crypto::webauthn::{
    WEBAUTHN_APPROVAL_CHALLENGE_DOMAIN, WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV,
    WEBAUTHN_MAX_AUTH_DATA_LEN, WEBAUTHN_MAX_CLIENT_DATA_LEN, WEBAUTHN_MAX_CREDENTIAL_ID_LEN,
    WEBAUTHN_MAX_DER_SIG_LEN, WEBAUTHN_MIN_AUTH_DATA_LEN, compute_webauthn_approval_challenge,
    compute_webauthn_approval_challenge_b64url,
    compute_webauthn_approval_challenge_b64url_with_domain,
    compute_webauthn_approval_challenge_with_domain, decode_base64url_nopad,
    encode_base64url_nopad, extract_origin_host, p256_public_coords_from_seed,
    parse_and_validate_webauthn_enrollment, sign_webauthn_approval_assertion_es256,
    verify_webauthn_approval_assertion,
};

/// Domain separator for canonical approval payload digest (matches `epsilon-core` approval response bytes).
pub const APPROVAL_CARD_RESPONSE_DOMAIN: &[u8] = b"epsilon/approval-card-response/v1\0";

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

#[cfg(test)]
mod tests {
    use epsilon_proto::WebAuthnCredentialRecord;

    use super::*;

    #[test]
    fn epsilon_approval_digest_binds_swarm_action_and_verifies_uv1_es256() {
        let seed = [0x37u8; 32];
        let (x_hex, y_hex) = p256_public_coords_from_seed(&seed).expect("coords");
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

        let digest_once = canonical_webauthn_approval_digest(
            &SwarmId::from("sw-1"),
            "card-1",
            "appr-1",
            "disp-1",
            &"ab".repeat(32),
            "approve_once",
            Some(&PeerId::from("peer-daemon")),
        );
        let digest_swarm = canonical_webauthn_approval_digest(
            &SwarmId::from("sw-1"),
            "card-1",
            "appr-1",
            "disp-1",
            &"ab".repeat(32),
            "approve_swarm",
            Some(&PeerId::from("peer-daemon")),
        );
        assert_ne!(digest_once, digest_swarm);

        let challenge_once = compute_webauthn_approval_challenge_b64url(&digest_once);
        let challenge_swarm = compute_webauthn_approval_challenge_b64url(&digest_swarm);
        let assertion = sign_webauthn_approval_assertion_es256(
            &seed,
            &cred_id,
            rp_id,
            origin,
            &challenge_once,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            11,
            Some(false),
        )
        .expect("sign assertion");

        assert_eq!(
            verify_webauthn_approval_assertion(&record, &assertion, origin, rp_id, &challenge_once)
                .expect("valid assertion"),
            11
        );
        assert!(
            verify_webauthn_approval_assertion(
                &record,
                &assertion,
                origin,
                rp_id,
                &challenge_swarm
            )
            .is_err()
        );
    }
}
