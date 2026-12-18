//! Thread-safe mobile client identity, `#fragment`-only zero-knowledge pairing,
//! ChaCha20-Poly1305 AEAD rendezvous codec, and owner-signed mobile approvals
//! (`[D52]`, `[D70]`, `[D81]`, ADR 0016, ADR 0017, ADR 0019).
//!
//! Reuses `epsilon-crypto` primitives directly with zero duplicated cryptographic code
//! and zero async/network runtime dependencies (`OPP-01`, ADR 0021).

use std::collections::BTreeSet;
use std::ffi::{CString, c_char};
use std::fmt;
use std::sync::Mutex;

use epsilon_crypto::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier, SwarmKey, constant_time_eq,
    hash_swarm_id, open_rendezvous_envelope, seal_rendezvous_envelope,
    sign_mobile_approval_decision, verify_mobile_approval_decision,
};
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, MAX_DISPATCH_ID_LEN,
    MAX_MOBILE_APPROVAL_TTL_MS, MobilePairingBundle, MobileRendezvousMessage, NodeTrustTier,
    PeerId, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, RendezvousEnvelope,
    SignedMobileApprovalDecision, SwarmId,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::ffi_util::{
    FfiError, decode_strict_64_lower_hex, encode_error_json, extract_url_host,
    is_strict_64_lower_hex, short_fingerprint, volatile_zeroize_string,
};

/// Maximum UTF-8 byte length permitted for an optional mobile approval reason (`epsilon-core` limit).
const MAX_APPROVAL_REASON_BYTES: usize = 512;

/// Public owner identity metadata (zero private key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerIdentity {
    pub owner_public_key_hex: String,
    pub owner_peer_id: String,
    pub short_fingerprint: String,
}

/// Safe, non-secret pairing metadata returned by pairing preview and client pairing inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingInfo {
    pub version: u32,
    pub rendezvous_url: String,
    pub rendezvous_host: String,
    pub swarm_id: String,
    pub swarm_id_hash: String,
    pub target_peer_id: String,
    pub target_short_fingerprint: String,
}

/// Acknowledgement payload returned by `epsilon_mobile_client_clear_pairing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearPairingResponse {
    pub cleared: bool,
}

/// JSON request payload for `epsilon_mobile_client_sign_approval`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignApprovalRequest {
    pub approval_id: String,
    pub dispatch_id: String,
    pub payload_sha256_hex: String,
    pub target_peer_id: String,
    pub decision: ApprovalDecisionKind,
    #[serde(default)]
    pub reason: Option<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// JSON response payload returned by `epsilon_mobile_client_sign_approval`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignApprovalResponse {
    pub decision: SignedMobileApprovalDecision,
    pub message: MobileRendezvousMessage,
}

/// JSON response payload returned by `epsilon_mobile_verify_approval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyApprovalResponse {
    pub valid: bool,
}

/// Internally stored zero-knowledge pairing state.
///
/// Both [`MobilePairingBundle`] and [`SwarmKey`] zeroize their secret bytes on [`Drop`] and
/// redact secret fields in [`fmt::Debug`].
struct PairingState {
    bundle: MobilePairingBundle,
    swarm_key: SwarmKey,
    swarm_id_hash: String,
    rendezvous_host: String,
}

impl fmt::Debug for PairingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingState")
            .field("info", &self.info())
            .field("swarm_key", &"<redacted>")
            .finish()
    }
}

impl PairingState {
    fn from_bundle(bundle: MobilePairingBundle) -> Result<Self, FfiError> {
        let mut key_bytes = decode_strict_64_lower_hex(&bundle.swarm_key_hex, "swarm_key_hex")?;
        let swarm_key = SwarmKey::from_bytes(key_bytes);
        key_bytes.zeroize();
        let swarm_id_hash = hash_swarm_id(&bundle.swarm_id);
        let rendezvous_host = extract_url_host(&bundle.rendezvous_url);
        Ok(Self {
            bundle,
            swarm_key,
            swarm_id_hash,
            rendezvous_host,
        })
    }

    fn info(&self) -> PairingInfo {
        pairing_info_from_bundle(&self.bundle, &self.swarm_id_hash, &self.rendezvous_host)
    }
}

fn pairing_info_from_bundle(
    bundle: &MobilePairingBundle,
    swarm_id_hash: &str,
    rendezvous_host: &str,
) -> PairingInfo {
    PairingInfo {
        version: bundle.version,
        rendezvous_url: bundle.rendezvous_url.clone(),
        rendezvous_host: rendezvous_host.to_owned(),
        swarm_id: bundle.swarm_id.as_str().to_owned(),
        swarm_id_hash: swarm_id_hash.to_owned(),
        target_peer_id: bundle.target_peer_id.as_str().to_owned(),
        target_short_fingerprint: short_fingerprint(bundle.target_peer_id.as_str()),
    }
}

/// Opaque thread-safe mobile companion client (`Send + Sync`).
///
/// Holds the device's Ed25519 owner identity keypair and an optional mutex-protected
/// zero-knowledge rendezvous pairing state. Dropping the client zeroizes all key material.
pub struct EpsilonMobileClient {
    owner_key: Ed25519KeyPair,
    pairing: Mutex<Option<PairingState>>,
}

// Static compile-time guarantee that `EpsilonMobileClient` is safe to share across threads / actors.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<EpsilonMobileClient>();
};

impl fmt::Debug for EpsilonMobileClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let paired = self
            .pairing
            .lock()
            .ok()
            .is_some_and(|guard| guard.is_some());
        f.debug_struct("EpsilonMobileClient")
            .field("owner_identity", &self.owner_identity())
            .field("paired", &paired)
            .field("owner_key", &"<redacted>")
            .finish()
    }
}

impl EpsilonMobileClient {
    /// Generate a fresh client with an OS-CSPRNG Ed25519 owner keypair.
    pub fn create_generated() -> Result<Self, FfiError> {
        let owner_key = Ed25519KeyPair::try_generate()
            .map_err(|_| FfiError::CryptoError("failed to generate Ed25519 keypair".to_owned()))?;
        Ok(Self {
            owner_key,
            pairing: Mutex::new(None),
        })
    }

    /// Construct a client from a strict 64-character lowercase hex Ed25519 seed.
    pub fn create_from_seed_hex(seed_hex: &str) -> Result<Self, FfiError> {
        let mut seed = decode_strict_64_lower_hex(seed_hex, "Ed25519 seed")?;
        let owner_key = Ed25519KeyPair::from_secret_bytes(&seed);
        seed.zeroize();
        Ok(Self {
            owner_key,
            pairing: Mutex::new(None),
        })
    }

    /// Public owner identity metadata.
    pub fn owner_identity(&self) -> OwnerIdentity {
        let pub_hex = self.owner_key.public_key_hex();
        let peer_id = self.owner_key.peer_id().as_str().to_owned();
        let fp = short_fingerprint(&pub_hex);
        OwnerIdentity {
            owner_public_key_hex: pub_hex,
            owner_peer_id: peer_id,
            short_fingerprint: fp,
        }
    }

    /// Export the Ed25519 seed directly into an owned C-string JSON envelope, scrubbing all
    /// temporary Rust buffers before returning (`PR-08`).
    ///
    /// Caller MUST free the returned pointer with `epsilon_mobile_secret_string_free`.
    pub fn export_seed_hex_c_string(&self) -> *mut c_char {
        let mut seed = self.owner_key.secret_bytes();
        let mut seed_hex = hex::encode(seed);
        seed.zeroize();

        // Build JSON directly in a pre-sized buffer (`>= 98` bytes) without intermediate
        // `serde_json::Value` allocations or reallocations that would leave an unzeroized copy.
        let mut json = build_seed_envelope_json(&seed_hex);
        seed_hex.zeroize();

        let out = match CString::new(json.as_bytes()) {
            Ok(cstr) => cstr.into_raw(),
            Err(_) => {
                let err = FfiError::InternalState("failed to encode seed envelope".to_owned());
                encode_error_json(&err)
            }
        };
        volatile_zeroize_string(&mut json);
        out
    }

    /// Parse and install a `#fragment`-only zero-knowledge pairing URI into this client.
    pub fn configure_pairing(&self, uri: &str) -> Result<PairingInfo, FfiError> {
        let bundle =
            MobilePairingBundle::from_pairing_uri(uri).map_err(FfiError::InvalidPairingUri)?;
        let state = PairingState::from_bundle(bundle)?;
        let info = state.info();
        let mut guard = self.pairing.lock().map_err(|_| {
            FfiError::InternalState("client pairing state lock poisoned".to_owned())
        })?;
        *guard = Some(state);
        Ok(info)
    }

    /// Return SAFE pairing metadata if paired, or `None` if unpaired.
    pub fn pairing_info(&self) -> Result<Option<PairingInfo>, FfiError> {
        let guard = self.pairing.lock().map_err(|_| {
            FfiError::InternalState("client pairing state lock poisoned".to_owned())
        })?;
        Ok(guard.as_ref().map(PairingState::info))
    }

    /// Clear and zeroize any stored pairing state.
    pub fn clear_pairing(&self) -> Result<ClearPairingResponse, FfiError> {
        let mut guard = self.pairing.lock().map_err(|_| {
            FfiError::InternalState("client pairing state lock poisoned".to_owned())
        })?;
        *guard = None;
        Ok(ClearPairingResponse { cleared: true })
    }

    /// Validate `message_json` as a [`MobileRendezvousMessage`] and seal it into a zero-knowledge
    /// ChaCha20-Poly1305 AEAD [`RendezvousEnvelope`].
    pub fn seal_envelope(
        &self,
        message_json: &str,
        created_at_ms: u64,
    ) -> Result<RendezvousEnvelope, FfiError> {
        let msg: MobileRendezvousMessage = serde_json::from_str(message_json).map_err(|err| {
            FfiError::InvalidJson(format!("invalid MobileRendezvousMessage JSON: {err}"))
        })?;
        let plaintext = serde_json::to_vec(&msg).map_err(|err| {
            FfiError::InvalidJson(format!(
                "failed to serialize MobileRendezvousMessage: {err}"
            ))
        })?;

        let guard = self.pairing.lock().map_err(|_| {
            FfiError::InternalState("client pairing state lock poisoned".to_owned())
        })?;
        let pairing = guard
            .as_ref()
            .ok_or_else(|| FfiError::NotPaired("client is not paired with a swarm".to_owned()))?;

        let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().map_err(|_| {
            FfiError::CryptoError("failed to generate ChaCha20-Poly1305 nonce".to_owned())
        })?;

        seal_rendezvous_envelope(
            &pairing.bundle.swarm_id,
            self.owner_key.peer_id(),
            &nonce,
            created_at_ms,
            &plaintext,
            pairing.swarm_key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )
        .map_err(|err| FfiError::CryptoError(format!("failed to seal rendezvous envelope: {err}")))
    }

    /// Verify `swarm_id_hash` (constant-time), decrypt a [`RendezvousEnvelope`], and parse the
    /// decrypted plaintext as a [`MobileRendezvousMessage`].
    pub fn open_envelope(&self, envelope_json: &str) -> Result<MobileRendezvousMessage, FfiError> {
        let env: RendezvousEnvelope = serde_json::from_str(envelope_json).map_err(|err| {
            FfiError::InvalidJson(format!("invalid RendezvousEnvelope JSON: {err}"))
        })?;

        let guard = self.pairing.lock().map_err(|_| {
            FfiError::InternalState("client pairing state lock poisoned".to_owned())
        })?;
        let pairing = guard
            .as_ref()
            .ok_or_else(|| FfiError::NotPaired("client is not paired with a swarm".to_owned()))?;

        if !constant_time_eq(
            env.swarm_id_hash.as_bytes(),
            pairing.swarm_id_hash.as_bytes(),
        ) {
            return Err(FfiError::VerificationFailed(
                "rendezvous envelope swarm_id_hash does not match paired swarm".to_owned(),
            ));
        }

        let plaintext = open_rendezvous_envelope(
            &env,
            &pairing.bundle.swarm_id,
            pairing.swarm_key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )
        .map_err(|err| {
            FfiError::CryptoError(format!("failed to open rendezvous envelope: {err}"))
        })?;

        let text = std::str::from_utf8(&plaintext).map_err(|_| {
            FfiError::InvalidUtf8("decrypted rendezvous payload is not valid UTF-8".to_owned())
        })?;
        serde_json::from_str::<MobileRendezvousMessage>(text).map_err(|err| {
            FfiError::InvalidJson(format!(
                "decrypted payload is not a valid MobileRendezvousMessage: {err}"
            ))
        })
    }

    /// Validate, sign, and self-verify an owner mobile Attention Inbox approval decision (`[D70]`).
    pub fn sign_approval(&self, request_json: &str) -> Result<SignApprovalResponse, FfiError> {
        sign_approval_with_key(&self.owner_key, request_json)
    }
}

/// Shared audited approval-signing routine used by both [`EpsilonMobileClient`] and
/// [`crate::mesh_client::MobileMeshClient`].
pub(crate) fn sign_approval_with_key(
    owner_key: &Ed25519KeyPair,
    request_json: &str,
) -> Result<SignApprovalResponse, FfiError> {
    let req: SignApprovalRequest = serde_json::from_str(request_json).map_err(|err| {
        FfiError::InvalidJson(format!("invalid approval signing request JSON: {err}"))
    })?;
    validate_sign_approval_request(&req)?;

    let target_peer = PeerId::parse(&req.target_peer_id)
        .map_err(|err| FfiError::InvalidInput(format!("invalid target_peer_id: {err}")))?;

    let unsigned = SignedMobileApprovalDecision {
        approval_id: req.approval_id,
        dispatch_id: req.dispatch_id,
        payload_sha256_hex: req.payload_sha256_hex,
        target_peer_id: target_peer,
        decision: req.decision,
        reason: req.reason,
        issued_at_ms: req.issued_at_ms,
        expires_at_ms: req.expires_at_ms,
        owner_public_key_hex: owner_key.public_key_hex(),
        signature_hex: String::new(),
    };

    let signed = sign_mobile_approval_decision(unsigned, owner_key).map_err(|err| {
        FfiError::InvalidInput(format!("failed to sign mobile approval decision: {err}"))
    })?;

    // Fail-closed self-verification immediately after signing using `epsilon-crypto`.
    verify_decision_with_core(&signed, &owner_key.public_key_hex(), signed.issued_at_ms).map_err(
        |err| {
            FfiError::CryptoError(format!(
                "post-sign approval self-verification failed: {err}"
            ))
        },
    )?;

    let message = MobileRendezvousMessage::ApprovalDecision(signed.clone());
    Ok(SignApprovalResponse {
        decision: signed,
        message,
    })
}

/// Parse a `#fragment`-only pairing URI and return SAFE preview metadata without storing or
/// echoing `swarm_key_hex`.
pub fn parse_pairing_uri_preview(uri: &str) -> Result<PairingInfo, FfiError> {
    let bundle = MobilePairingBundle::from_pairing_uri(uri).map_err(FfiError::InvalidPairingUri)?;
    let swarm_id_hash = hash_swarm_id(&bundle.swarm_id);
    let rendezvous_host = extract_url_host(&bundle.rendezvous_url);
    let info = pairing_info_from_bundle(&bundle, &swarm_id_hash, &rendezvous_host);
    drop(bundle);
    Ok(info)
}

/// Strictly verify a [`SignedMobileApprovalDecision`] JSON payload against
/// `expected_owner_pubkey_hex` and `now_ms` using `epsilon-core` directly.
pub fn verify_approval(
    decision_json: &str,
    expected_owner_pubkey_hex: &str,
    now_ms: u64,
) -> Result<VerifyApprovalResponse, FfiError> {
    if !is_strict_64_lower_hex(expected_owner_pubkey_hex) {
        return Err(FfiError::InvalidHex(
            "invalid expected_owner_pubkey_hex: expected exactly 64 lowercase hex characters"
                .to_owned(),
        ));
    }
    let decision: SignedMobileApprovalDecision =
        serde_json::from_str(decision_json).map_err(|err| {
            FfiError::InvalidJson(format!("invalid SignedMobileApprovalDecision JSON: {err}"))
        })?;
    verify_decision_with_core(&decision, expected_owner_pubkey_hex, now_ms)?;
    Ok(VerifyApprovalResponse { valid: true })
}

fn validate_sign_approval_request(req: &SignApprovalRequest) -> Result<(), FfiError> {
    validate_non_empty_id("approval_id", &req.approval_id)?;
    validate_non_empty_id("dispatch_id", &req.dispatch_id)?;
    PeerId::parse(&req.target_peer_id)
        .map_err(|err| FfiError::InvalidInput(format!("invalid target_peer_id: {err}")))?;
    if !is_strict_64_lower_hex(&req.payload_sha256_hex) {
        return Err(FfiError::InvalidHex(
            "invalid payload_sha256_hex: expected exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    if req.expires_at_ms <= req.issued_at_ms {
        return Err(FfiError::InvalidInput(
            "expires_at_ms must be strictly greater than issued_at_ms".to_owned(),
        ));
    }
    let ttl_ms = req.expires_at_ms.saturating_sub(req.issued_at_ms);
    if ttl_ms > MAX_MOBILE_APPROVAL_TTL_MS {
        return Err(FfiError::InvalidInput(format!(
            "approval TTL {ttl_ms}ms exceeds maximum {MAX_MOBILE_APPROVAL_TTL_MS}ms"
        )));
    }
    if let Some(reason) = &req.reason {
        if reason.len() > MAX_APPROVAL_REASON_BYTES {
            return Err(FfiError::InvalidInput(format!(
                "reason exceeds maximum length of {MAX_APPROVAL_REASON_BYTES} bytes"
            )));
        }
        if reason.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(FfiError::InvalidInput(
                "reason must not contain control characters".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_non_empty_id(label: &str, value: &str) -> Result<(), FfiError> {
    if value.trim().is_empty() || value.len() > MAX_DISPATCH_ID_LEN {
        return Err(FfiError::InvalidInput(format!(
            "invalid {label}: must be 1..={MAX_DISPATCH_ID_LEN} bytes and non-empty"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(FfiError::InvalidInput(format!(
            "invalid {label}: must not contain control characters"
        )));
    }
    Ok(())
}

/// Delegate standalone approval decision verification directly to
/// `epsilon_core::verify_mobile_approval_decision` with `Ed25519Verifier`.
fn verify_decision_with_core(
    decision: &SignedMobileApprovalDecision,
    expected_owner_pubkey_hex: &str,
    now_ms: u64,
) -> Result<(), FfiError> {
    let synthetic_swarm = SwarmId::from("verify");
    let synthetic_project = ProjectSlug::from("verify");
    let synthetic_req = RemoteDispatchRequest {
        dispatch_id: decision.dispatch_id.clone(),
        requester_peer: decision.target_peer_id.clone(),
        target_peer: decision.target_peer_id.clone(),
        swarm_id: synthetic_swarm.clone(),
        project: synthetic_project.clone(),
        op: RemoteDispatchOp::CancelTurn {
            swarm_id: synthetic_swarm.clone(),
            member_name: "worker".to_owned(),
        },
        issued_at_ms: decision.issued_at_ms,
        expires_at_ms: decision.expires_at_ms,
        payload_sha256_hex: decision.payload_sha256_hex.clone(),
        signature_hex: String::new(),
    };
    let expected_approval = ApprovalRecord {
        approval_id: decision.approval_id.clone(),
        dispatch_id: decision.dispatch_id.clone(),
        requester_peer: decision.target_peer_id.clone(),
        requester_label: "peer".to_owned(),
        requester_tier: NodeTrustTier::DevServer,
        swarm_id: synthetic_swarm,
        project: synthetic_project,
        op_summary: "verify".to_owned(),
        payload_sha256_hex: decision.payload_sha256_hex.clone(),
        request: synthetic_req,
        status: ApprovalStatus::Pending,
        created_at_ms: decision.issued_at_ms,
        expires_at_ms: decision.expires_at_ms,
        decided_at_ms: None,
        decided_by: None,
    };

    let mut authorized = BTreeSet::new();
    authorized.insert(expected_owner_pubkey_hex.to_owned());

    verify_mobile_approval_decision(
        decision,
        &expected_approval,
        &decision.target_peer_id,
        &authorized,
        now_ms,
        &Ed25519Verifier,
    )
    .map_err(|err| FfiError::VerificationFailed(err.to_string()))
}

const SEED_ENVELOPE_PREFIX: &str = r#"{"ok":true,"data":{"seed_hex":""#;
const SEED_ENVELOPE_SUFFIX: &str = r#""}}"#;
const SEED_ENVELOPE_CAPACITY: usize = 128;

fn build_seed_envelope_json(seed_hex: &str) -> String {
    let required = SEED_ENVELOPE_PREFIX.len() + seed_hex.len() + SEED_ENVELOPE_SUFFIX.len();
    let capacity = SEED_ENVELOPE_CAPACITY.max(required);
    let mut json = String::with_capacity(capacity);
    let initial_ptr = json.as_ptr();
    assert!(
        json.capacity() >= required,
        "seed envelope capacity {} is smaller than required {} bytes",
        json.capacity(),
        required
    );
    json.push_str(SEED_ENVELOPE_PREFIX);
    json.push_str(seed_hex);
    json.push_str(SEED_ENVELOPE_SUFFIX);
    debug_assert_eq!(
        json.as_ptr(),
        initial_ptr,
        "seed envelope JSON must never reallocate while holding private key hex"
    );
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_envelope_json_never_reallocates_secret_buffer() {
        let seed_hex = "ab".repeat(32);
        let required = SEED_ENVELOPE_PREFIX.len() + seed_hex.len() + SEED_ENVELOPE_SUFFIX.len();
        const { assert!(SEED_ENVELOPE_CAPACITY >= 98) };
        assert!(SEED_ENVELOPE_CAPACITY >= required);

        let mut json = String::with_capacity(SEED_ENVELOPE_CAPACITY);
        let initial_ptr = json.as_ptr();
        let initial_cap = json.capacity();
        json.push_str(SEED_ENVELOPE_PREFIX);
        json.push_str(&seed_hex);
        json.push_str(SEED_ENVELOPE_SUFFIX);
        assert_eq!(json.as_ptr(), initial_ptr);
        assert_eq!(json.capacity(), initial_cap);
        assert_eq!(json.len(), required);

        let mut built = build_seed_envelope_json(&seed_hex);
        assert_eq!(built, json);
        assert!(built.capacity() >= 98);
        volatile_zeroize_string(&mut json);
        volatile_zeroize_string(&mut built);
    }
}
