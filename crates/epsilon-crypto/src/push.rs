//! Epsilon E2EE Push Alert schema, canonical Ed25519 alert signing/verification, and
//! defense-in-depth `SEC-11` `Sealed` project redaction (ADR 0029 `[D89]`).
//!
//! Pure, synchronous, zero-runtime, `wasm32`-clean — safe inside iOS Notification Service
//! Extensions under the strict 24 MB Jetsam limit.

use std::collections::BTreeSet;

use epsilon_proto::{PeerId, ProjectSlug};
use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
pub use mesh_crypto::push::seal_push_envelope;
pub use mesh_crypto::push::{
    MAX_PUSH_ENVELOPE_INNER_BYTES, MAX_VAPID_CLAIM_STR_LEN, OpenedPushPayload,
    PUSH_ENVELOPE_AAD_DOMAIN, PUSH_ENVELOPE_PADDING_BUCKETS, PUSH_ENVELOPE_VERSION,
    SealedPushEnvelope, VAPID_DEFAULT_EXP_SECS, VAPID_ES256_SIG_LEN, VAPID_MAX_EXP_SECS,
    VAPID_UNCOMPRESSED_PUBKEY_LEN, VapidClaims, VapidKeyPair, build_vapid_authorization_header,
    build_vapid_jwt, canonical_push_payload_sig_bytes, derive_mesh_push_secret,
    derive_push_aead_key, derive_push_collapse_tag, derive_push_topic_id, is_strict_32_lower_hex,
    open_push_envelope, push_envelope_aad, seal_push_envelope_with_nonce, verify_vapid_jwt,
};

use crate::encoding::{constant_time_eq, decode_strict_lowercase_hex, is_strict_64_lower_hex};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, Ed25519KeyPair, Ed25519Verifier,
    SignatureVerifier,
};

/// Current [`PushAlertPlaintextV1`] schema version.
pub const PUSH_ALERT_VERSION: u8 = 1;

/// Generic redacted push notification title enforced for `SEC-11` `Sealed` projects.
pub const SEALED_PUSH_TITLE: &str = "Private item requires attention";

/// Generic redacted push notification body enforced for `SEC-11` `Sealed` projects.
pub const SEALED_PUSH_BODY: &str = "Open Epsilon to view details";

const PUSH_ALERT_SIG_DOMAIN: &[u8] = b"eps-push-alert-v1\0";

/// Lifecycle action for an E2EE push alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushAlertAction {
    Notify,
    Dismiss,
}

impl PushAlertAction {
    fn tag(self) -> u8 {
        match self {
            Self::Notify => 1,
            Self::Dismiss => 2,
        }
    }
}

/// Semantic alert kind rendered by native iOS NSE / PWA Service Worker after E2EE decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushAlertKind {
    Approval,
    Question,
    Alert,
    RunComplete,
}

impl PushAlertKind {
    fn tag(self) -> u8 {
        match self {
            Self::Approval => 1,
            Self::Question => 2,
            Self::Alert => 3,
            Self::RunComplete => 4,
        }
    }
}

/// Plaintext E2EE push alert payload sealed inside [`SealedPushEnvelope`] (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushAlertPlaintextV1 {
    pub v: u8,
    pub event_id: String,
    pub dedup_key: String,
    pub action: PushAlertAction,
    pub kind: PushAlertKind,
    pub project_sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_path: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    pub body: String,
    pub badge_count: u32,
    pub node_peer_id: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub snapshot_seq: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub sender_pubkey_hex: String,
    pub sender_sig_ed25519: String,
}

fn push_len_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            push_len_str(out, v);
        }
    }
}

impl PushAlertPlaintextV1 {
    /// Canonical byte encoding signed by `sender_sig_ed25519` (covers every field except
    /// `sender_sig_ed25519`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(PUSH_ALERT_SIG_DOMAIN);
        out.push(self.v);
        push_len_str(&mut out, &self.event_id);
        push_len_str(&mut out, &self.dedup_key);
        out.push(self.action.tag());
        out.push(self.kind.tag());
        out.push(u8::from(self.project_sealed));
        push_opt_str(
            &mut out,
            self.project_slug.as_ref().map(ProjectSlug::as_str),
        );
        push_opt_str(&mut out, self.tree_path.as_deref());
        push_len_str(&mut out, &self.title);
        push_opt_str(&mut out, self.subtitle.as_deref());
        push_len_str(&mut out, &self.body);
        out.extend_from_slice(&self.badge_count.to_be_bytes());
        push_len_str(&mut out, self.node_peer_id.as_str());
        push_opt_str(&mut out, self.swarm_id.as_deref());
        push_opt_str(&mut out, self.card_id.as_deref());
        push_opt_str(&mut out, self.approval_id.as_deref());
        out.extend_from_slice(&self.snapshot_seq.to_be_bytes());
        out.extend_from_slice(&self.created_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        push_len_str(&mut out, &self.sender_pubkey_hex);
        out
    }

    /// Enforce `SEC-11` fail-closed redaction in place: strips sealed project slug, tree path,
    /// swarm_id, subtitle, and replaces title/body with generic non-sensitive placeholders.
    pub fn apply_sealed_redaction(&mut self) {
        self.project_sealed = true;
        self.project_slug = None;
        self.tree_path = None;
        self.swarm_id = None;
        self.title = SEALED_PUSH_TITLE.to_owned();
        self.subtitle = None;
        self.body = SEALED_PUSH_BODY.to_owned();
    }

    /// Validate structural invariants fail-closed.
    pub fn validate_structure(&self) -> CryptoResult<()> {
        if self.v != PUSH_ALERT_VERSION {
            return Err(CryptoError::InvalidEntry(format!(
                "unsupported PushAlertPlaintextV1 version: {}",
                self.v
            )));
        }
        if self.event_id.is_empty() || self.event_id.len() > 128 {
            return Err(CryptoError::InvalidEntry(
                "invalid push alert event_id length".to_owned(),
            ));
        }
        if self.dedup_key.is_empty() || self.dedup_key.len() > 256 {
            return Err(CryptoError::InvalidEntry(
                "invalid push alert dedup_key length".to_owned(),
            ));
        }
        if self.expires_at_ms == 0 || self.expires_at_ms <= self.created_at_ms {
            return Err(CryptoError::InvalidEntry(
                "invalid push alert timestamps: expires_at_ms must exceed created_at_ms".to_owned(),
            ));
        }
        if !is_strict_64_lower_hex(&self.sender_pubkey_hex) {
            return Err(CryptoError::InvalidEntry(
                "invalid push alert sender_pubkey_hex".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Normalize a path and return `true` iff it contains any `..` traversal segment (fail-closed)
/// or its first segment case-insensitively matches any slug in `sealed_projects`.
fn is_path_or_scope_sealed(
    project_slug: Option<&ProjectSlug>,
    tree_path: Option<&str>,
    swarm_id: Option<&str>,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> bool {
    if let Some(raw_path) = tree_path {
        let normalized = raw_path.trim().replace('\\', "/");
        if normalized.split('/').any(|seg| seg == "..") {
            return true;
        }
        if !sealed_projects.is_empty() {
            let first = normalized
                .split('/')
                .find(|seg| !seg.is_empty() && *seg != ".")
                .unwrap_or("");
            if !first.is_empty()
                && sealed_projects
                    .iter()
                    .any(|s| s.as_str().eq_ignore_ascii_case(first))
            {
                return true;
            }
        }
    }
    if sealed_projects.is_empty() {
        return false;
    }
    if let Some(slug) = project_slug
        && sealed_projects
            .iter()
            .any(|s| s.as_str().eq_ignore_ascii_case(slug.as_str()))
    {
        return true;
    }
    if let Some(scope) = swarm_id {
        let lower = scope.trim().replace('\\', "/").to_ascii_lowercase();
        let stripped = lower
            .strip_prefix("project:")
            .or_else(|| lower.strip_prefix("swarm:"))
            .or_else(|| lower.strip_prefix("project/"))
            .or_else(|| lower.strip_prefix("swarm/"))
            .or_else(|| lower.strip_prefix("project."))
            .or_else(|| lower.strip_prefix("swarm."))
            .unwrap_or(lower.as_str());
        if stripped.split('/').any(|seg| seg == "..") {
            return true;
        }
        let first = stripped
            .split('/')
            .find(|seg| !seg.is_empty() && *seg != ".")
            .unwrap_or("");
        let candidate = first.split([':', '.']).next().unwrap_or("");
        if !candidate.is_empty()
            && sealed_projects
                .iter()
                .any(|s| s.as_str().eq_ignore_ascii_case(candidate))
        {
            return true;
        }
    }
    false
}

/// Daemon-side helper: enforces `SEC-11` redaction BEFORE signing and sealing a
/// [`PushAlertPlaintextV1`] into a fixed-bucket padded [`SealedPushEnvelope`], using an explicit
/// 12-byte nonce (`wasm32`-clean).
#[allow(clippy::too_many_arguments)]
pub fn seal_push_alert_with_nonce(
    alert: &PushAlertPlaintextV1,
    push_topic_id: &str,
    push_epoch: u64,
    collapse_tag_hex: &str,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    sender_keypair: &Ed25519KeyPair,
    sealed_projects: &BTreeSet<ProjectSlug>,
    nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<SealedPushEnvelope> {
    let mut prepared = alert.clone();
    prepared.v = PUSH_ALERT_VERSION;
    if prepared.project_sealed
        || is_path_or_scope_sealed(
            prepared.project_slug.as_ref(),
            prepared.tree_path.as_deref(),
            prepared.swarm_id.as_deref(),
            sealed_projects,
        )
    {
        prepared.apply_sealed_redaction();
    }
    prepared.sender_pubkey_hex = sender_keypair.public_key_hex();
    prepared.validate_structure()?;
    prepared.sender_sig_ed25519 = sender_keypair.sign_bytes(&prepared.canonical_bytes());

    let plaintext =
        serde_json::to_vec(&prepared).map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    seal_push_envelope_with_nonce(
        push_topic_id,
        push_epoch,
        prepared.expires_at_ms,
        collapse_tag_hex,
        &plaintext,
        push_aead_key,
        sender_keypair,
        nonce,
    )
}

/// Daemon-side helper: enforces `SEC-11` redaction BEFORE signing and sealing a
/// [`PushAlertPlaintextV1`] into a fixed-bucket padded [`SealedPushEnvelope`] using OS CSPRNG.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn seal_push_alert(
    alert: &PushAlertPlaintextV1,
    push_topic_id: &str,
    push_epoch: u64,
    collapse_tag_hex: &str,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    sender_keypair: &Ed25519KeyPair,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> CryptoResult<SealedPushEnvelope> {
    let mut prepared = alert.clone();
    prepared.v = PUSH_ALERT_VERSION;
    if prepared.project_sealed
        || is_path_or_scope_sealed(
            prepared.project_slug.as_ref(),
            prepared.tree_path.as_deref(),
            prepared.swarm_id.as_deref(),
            sealed_projects,
        )
    {
        prepared.apply_sealed_redaction();
    }
    prepared.sender_pubkey_hex = sender_keypair.public_key_hex();
    prepared.validate_structure()?;
    prepared.sender_sig_ed25519 = sender_keypair.sign_bytes(&prepared.canonical_bytes());

    let plaintext =
        serde_json::to_vec(&prepared).map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    seal_push_envelope(
        push_topic_id,
        push_epoch,
        prepared.expires_at_ms,
        collapse_tag_hex,
        &plaintext,
        push_aead_key,
        sender_keypair,
    )
}

/// Client / iOS NSE decryptor: opens a [`SealedPushEnvelope`], verifies BOTH outer and inner
/// Ed25519 signatures against `known_peer_pubkeys_hex`, enforces `now_ms < expires_at_ms`, and
/// applies defense-in-depth `SEC-11` redaction whenever `project_sealed == true` or the alert
/// matches `sealed_projects` (or contains a `..` traversal path).
pub fn open_push_alert(
    envelope: &SealedPushEnvelope,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    known_peer_pubkeys_hex: &[String],
    sealed_projects: Option<&BTreeSet<ProjectSlug>>,
    now_ms: u64,
) -> CryptoResult<PushAlertPlaintextV1> {
    let opened = open_push_envelope(envelope, push_aead_key, known_peer_pubkeys_hex, now_ms)?;
    let mut alert: PushAlertPlaintextV1 = serde_json::from_slice(&opened.payload).map_err(|e| {
        CryptoError::InvalidEntry(format!("invalid PushAlertPlaintextV1 JSON: {e}"))
    })?;
    alert.validate_structure()?;

    if alert.expires_at_ms != envelope.expires_at_ms {
        return Err(CryptoError::Unauthorized(
            "push alert expires_at_ms does not match authenticated envelope header".to_owned(),
        ));
    }
    if now_ms >= alert.expires_at_ms {
        return Err(CryptoError::Unauthorized(format!(
            "push alert expired at {} (now={now_ms})",
            alert.expires_at_ms
        )));
    }
    if !constant_time_eq(
        alert.sender_pubkey_hex.as_bytes(),
        opened.sender_pubkey_hex.as_bytes(),
    ) {
        return Err(CryptoError::Unauthorized(
            "push alert sender_pubkey_hex does not match outer envelope sender".to_owned(),
        ));
    }
    if decode_strict_lowercase_hex::<64>(&alert.sender_sig_ed25519).is_none() {
        return Err(CryptoError::InvalidEntry(
            "invalid push alert sender_sig_ed25519".to_owned(),
        ));
    }
    if !Ed25519Verifier.verify(
        &alert.sender_pubkey_hex,
        &alert.canonical_bytes(),
        &alert.sender_sig_ed25519,
    ) {
        return Err(CryptoError::Unauthorized(
            "push alert inner Ed25519 sender signature verification failed".to_owned(),
        ));
    }

    // Defense-in-depth SEC-11 redaction on decrypt:
    // - Always redact if `alert.project_sealed` is true (even if a buggy sender forgot to blank fields).
    // - Also redact if `sealed_projects` matches slug/path/swarm_id or path contains `..`.
    let empty = BTreeSet::new();
    let sealed_set = sealed_projects.unwrap_or(&empty);
    if alert.project_sealed
        || is_path_or_scope_sealed(
            alert.project_slug.as_ref(),
            alert.tree_path.as_deref(),
            alert.swarm_id.as_deref(),
            sealed_set,
        )
    {
        alert.apply_sealed_redaction();
    }

    Ok(alert)
}
