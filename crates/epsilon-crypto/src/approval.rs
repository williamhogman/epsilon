//! Owner-signed mobile Attention Inbox approval payload canonicalization, signing, and
//! strict fail-closed verification (`[D49]`, `[D52]`, `[D70]`, `PR-08`, ADR 0019, ADR 0021).

use std::collections::BTreeSet;

use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, MAX_DISPATCH_ID_LEN, MAX_MOBILE_APPROVAL_TTL_MS, PeerId,
    SignedMobileApprovalDecision,
};

use crate::encoding::{constant_time_eq, is_strict_64_lower_hex};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{SignatureSigner, SignatureVerifier};

/// Maximum UTF-8 byte length permitted for an optional mobile approval reason.
const MAX_APPROVAL_REASON_BYTES: usize = 512;

/// Compute the deterministic domain-separated canonical signing bytes for a
/// [`SignedMobileApprovalDecision`].
pub fn canonical_mobile_approval_payload(decision: &SignedMobileApprovalDecision) -> Vec<u8> {
    decision.canonical_bytes()
}

/// Validate structural fields and sign an owner [`SignedMobileApprovalDecision`] (`[D70]`, `PR-08`).
pub fn sign_mobile_approval_decision(
    mut decision: SignedMobileApprovalDecision,
    owner_signer: &dyn SignatureSigner,
) -> CryptoResult<SignedMobileApprovalDecision> {
    validate_mobile_approval_structure(&decision)?;
    let sig = owner_signer.sign(&canonical_mobile_approval_payload(&decision));
    if sig.is_empty() {
        return Err(CryptoError::InvalidState(
            "mobile approval signer returned empty signature".to_owned(),
        ));
    }
    decision.signature_hex = sig;
    Ok(decision)
}

/// Strictly verify an owner-signed mobile Attention Inbox approval decision fail-closed
/// (`[D49]`, `[D52]`, `[D70]`, `PR-08`, ADR 0019):
/// 1. `owner_public_key_hex` must be 64 lowercase hex AND in `authorized_owner_pubkeys`
///    (constant-time scan over Mesh Root CA pubkey and active non-revoked `OwnerDevice` peers).
/// 2. `decision.target_peer_id == *local_peer_id`.
/// 3. `decision.approval_id == expected_approval.approval_id` and
///    `decision.dispatch_id == expected_approval.dispatch_id`, and `expected_approval` is `Pending`.
/// 4. Constant-time `decision.payload_sha256_hex == expected_approval.payload_sha256_hex`.
/// 5. Strict clock window: `issued_at_ms < expires_at_ms`, `now_ms >= issued_at_ms`,
///    `now_ms < expires_at_ms`, `expires_at_ms - issued_at_ms <= MAX_MOBILE_APPROVAL_TTL_MS`,
///    and `now_ms < expected_approval.expires_at_ms`.
/// 6. Valid Ed25519 signature over `canonical_mobile_approval_payload(decision)` under
///    `decision.owner_public_key_hex`.
pub fn verify_mobile_approval_decision(
    decision: &SignedMobileApprovalDecision,
    expected_approval: &ApprovalRecord,
    local_peer_id: &PeerId,
    authorized_owner_pubkeys: &BTreeSet<String>,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<()> {
    validate_mobile_approval_structure(decision)?;

    if authorized_owner_pubkeys.is_empty() {
        return Err(CryptoError::Unauthorized(
            "no authorized owner public keys configured; rejecting mobile approval fail-closed"
                .to_owned(),
        ));
    }
    let mut authorized_match = false;
    for candidate in authorized_owner_pubkeys {
        if is_strict_64_lower_hex(candidate)
            && constant_time_eq(
                candidate.as_bytes(),
                decision.owner_public_key_hex.as_bytes(),
            )
        {
            authorized_match = true;
        }
    }
    if !authorized_match {
        return Err(CryptoError::Unauthorized(format!(
            "mobile approval '{}' signer '{}' is not an authorized Mesh Root CA or active OwnerDevice",
            decision.approval_id, decision.owner_public_key_hex
        )));
    }

    if decision.target_peer_id != *local_peer_id {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval '{}' target_peer_id '{}' does not match local peer '{}'",
            decision.approval_id, decision.target_peer_id, local_peer_id
        )));
    }
    if decision.approval_id != expected_approval.approval_id {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval id '{}' does not match expected approval '{}'",
            decision.approval_id, expected_approval.approval_id
        )));
    }
    if decision.dispatch_id != expected_approval.dispatch_id {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval '{}' dispatch_id '{}' does not match expected '{}'",
            decision.approval_id, decision.dispatch_id, expected_approval.dispatch_id
        )));
    }
    if expected_approval.status != ApprovalStatus::Pending {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval '{}' cannot be applied because approval is already {}",
            decision.approval_id, expected_approval.status
        )));
    }
    if !is_strict_64_lower_hex(&expected_approval.payload_sha256_hex)
        || !constant_time_eq(
            decision.payload_sha256_hex.as_bytes(),
            expected_approval.payload_sha256_hex.as_bytes(),
        )
    {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval '{}' payload_sha256_hex mismatch",
            decision.approval_id
        )));
    }

    if now_ms < decision.issued_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval '{}' is not yet valid at {} (issued_at_ms={})",
            decision.approval_id, now_ms, decision.issued_at_ms
        )));
    }
    if now_ms >= decision.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "mobile approval '{}' expired at {} (now_ms={now_ms})",
            decision.approval_id, decision.expires_at_ms
        )));
    }
    if now_ms >= expected_approval.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "pending approval '{}' expired at {} (now_ms={now_ms})",
            expected_approval.approval_id, expected_approval.expires_at_ms
        )));
    }

    if decision.signature_hex.is_empty()
        || !verifier.verify(
            &decision.owner_public_key_hex,
            &canonical_mobile_approval_payload(decision),
            &decision.signature_hex,
        )
    {
        return Err(CryptoError::Unauthorized(format!(
            "mobile approval '{}' failed Ed25519 signature verification",
            decision.approval_id
        )));
    }

    Ok(())
}

fn validate_mobile_approval_structure(decision: &SignedMobileApprovalDecision) -> CryptoResult<()> {
    validate_dispatch_id("approval_id", &decision.approval_id)?;
    validate_dispatch_id("dispatch_id", &decision.dispatch_id)?;
    PeerId::parse(decision.target_peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
    if !is_strict_64_lower_hex(&decision.payload_sha256_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid payload_sha256_hex: must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(&decision.owner_public_key_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid owner_public_key_hex: must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if let Some(reason) = &decision.reason {
        if reason.len() > MAX_APPROVAL_REASON_BYTES {
            return Err(CryptoError::InvalidEntry(format!(
                "mobile approval reason exceeds {MAX_APPROVAL_REASON_BYTES} bytes"
            )));
        }
        if reason.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CryptoError::InvalidEntry(
                "mobile approval reason must not contain control characters".to_owned(),
            ));
        }
    }
    if decision.expires_at_ms <= decision.issued_at_ms {
        return Err(CryptoError::InvalidEntry(format!(
            "mobile approval '{}' has invalid validity window [{}, {})",
            decision.approval_id, decision.issued_at_ms, decision.expires_at_ms
        )));
    }
    let ttl_ms = decision.expires_at_ms.saturating_sub(decision.issued_at_ms);
    if ttl_ms > MAX_MOBILE_APPROVAL_TTL_MS {
        return Err(CryptoError::InvalidEntry(format!(
            "mobile approval '{}' TTL {ttl_ms}ms exceeds MAX_MOBILE_APPROVAL_TTL_MS {MAX_MOBILE_APPROVAL_TTL_MS}ms",
            decision.approval_id
        )));
    }
    Ok(())
}

fn validate_dispatch_id(label: &str, value: &str) -> CryptoResult<()> {
    if value.is_empty() || value.len() > MAX_DISPATCH_ID_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid {label}: must be 1..={MAX_DISPATCH_ID_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid {label}: contains NUL or control characters"
        )));
    }
    Ok(())
}
