//! Thin Layer-1 Rendezvous `/v2` protocol types (`ContactCard` beacons + `OfflineNote`
//! store-and-forward envelopes).
//!
//! Pure, deterministic wire structs with zero OS or network I/O (ADR 0011).
//! Every wire/crypto struct enforces `#[serde(deny_unknown_fields)]` fail-closed (`PR-08`).

use serde::{Deserialize, Serialize};

pub use mesh_wire::rendezvous::{
    ContactCard, DEFAULT_CONTACT_CARD_DOMAIN, DEFAULT_CONTACT_WRITE_DOMAIN,
    DEFAULT_OFFLINE_NOTE_DOMAIN, MAX_CONTACT_BODY_BYTES, MAX_CONTACT_CARD_TTL_MS,
    MAX_CONTACT_CIPHERTEXT_BYTES, MAX_CONTACT_CLOCK_SKEW_MS, MAX_CONTACT_DIRECT_ADDRS,
    MAX_OFFLINE_NOTE_BODY_BYTES, MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES,
    MAX_OFFLINE_NOTE_PLAINTEXT_BYTES, MAX_OFFLINE_NOTE_TTL_MS, MAX_OFFLINE_NOTES_PER_MAILBOX,
    MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES, OfflineNoteBody, OpaqueNotePayload,
    RENDEZVOUS_V2_VERSION, SealedContactCard, SealedOfflineNote, SequencedOfflineNote,
};
use mesh_wire::rendezvous::{
    is_strict_64_lower_hex, is_strict_128_lower_hex, validate_bounded_text, validate_id,
    validate_no_ws_token, write_len_prefixed_str, write_opt_str, write_opt_u64,
};

use crate::bus::PeerId;
use crate::dispatch::{
    MAX_DISPATCH_ID_LEN, MAX_MOBILE_APPROVAL_TTL_MS, SignedMobileApprovalDecision,
};
use crate::project::ProjectSlug;
use crate::session::SessionId;
use crate::swarm::SwarmId;

/// Maximum UTF-8 byte length for offline prompt payloads (`UserAgentPrompt`, `AgentPrompt`).
pub const MAX_OFFLINE_PROMPT_BYTES: usize = 8 * 1024;

/// Maximum UTF-8 byte length for offline card/board body payloads (`CardRespond`, `BoardPost`).
pub const MAX_OFFLINE_CARD_BODY_BYTES: usize = 4 * 1024;

/// Maximum UTF-8 byte length for `PendingIntentKind::AgentSend.target_agent_path`.
pub const MAX_OFFLINE_AGENT_PATH_BYTES: usize = 256;

/// Maximum byte length for `PendingIntentKind::AgentSend.idempotency_key`.
pub const MAX_OFFLINE_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Maximum number of encrypted blob capability strings attached to an offline `AgentSend`.
pub const MAX_OFFLINE_ATTACHMENT_CAPS: usize = 16;

/// Maximum byte length per `AgentSend` attachment capability token.
pub const MAX_OFFLINE_ATTACHMENT_CAP_LEN: usize = 256;

const MAX_APPROVAL_OP_SUMMARY_BYTES: usize = 256;
const MAX_APPROVAL_REASON_BYTES: usize = 512;
const MAX_ID_LEN: usize = 128;
const MAX_MENTIONS: usize = 64;

/// Reason tag for a [`SyncWakeupNote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncWakeupReason {
    BoardSync,
    ApprovalPending,
    InboxUrgent,
    PeerOnline,
}

impl SyncWakeupReason {
    fn canonical_tag(self) -> u8 {
        match self {
            Self::BoardSync => 1,
            Self::ApprovalPending => 2,
            Self::InboxUrgent => 3,
            Self::PeerOnline => 4,
        }
    }
}

/// Compact approval summary carried inside an `ApprovalPending` [`SyncWakeupNote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalWakeupHint {
    pub approval_id: String,
    pub dispatch_id: String,
    pub payload_sha256_hex: String,
    pub target_peer_id: PeerId,
    pub requester_label: String,
    pub op_summary: String,
    pub expires_at_ms: u64,
}

impl ApprovalWakeupHint {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.approval_id);
        write_len_prefixed_str(buf, &self.dispatch_id);
        write_len_prefixed_str(buf, &self.payload_sha256_hex);
        write_len_prefixed_str(buf, self.target_peer_id.as_str());
        write_len_prefixed_str(buf, &self.requester_label);
        write_len_prefixed_str(buf, &self.op_summary);
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
    }

    pub fn validate_structure(&self) -> Result<(), String> {
        validate_id("approval_id", &self.approval_id, MAX_DISPATCH_ID_LEN)?;
        validate_id("dispatch_id", &self.dispatch_id, MAX_DISPATCH_ID_LEN)?;
        if !is_strict_64_lower_hex(&self.payload_sha256_hex) {
            return Err(
                "invalid ApprovalWakeupHint payload_sha256_hex: expected 64 lowercase hex characters"
                    .to_owned(),
            );
        }
        PeerId::parse(self.target_peer_id.as_str())
            .map_err(|e| format!("invalid ApprovalWakeupHint target_peer_id: {e}"))?;
        validate_bounded_text("requester_label", &self.requester_label, MAX_ID_LEN, false)?;
        validate_bounded_text(
            "op_summary",
            &self.op_summary,
            MAX_APPROVAL_OP_SUMMARY_BYTES,
            false,
        )?;
        if self.expires_at_ms == 0 {
            return Err(
                "invalid ApprovalWakeupHint expires_at_ms: must be greater than 0".to_owned(),
            );
        }
        Ok(())
    }
}

/// Lightweight wake-up signal telling an offline or sleeping peer to reconnect via `iroh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncWakeupNote {
    pub reason: SyncWakeupReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_hint: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_hint: Option<ApprovalWakeupHint>,
}

impl SyncWakeupNote {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        buf.push(self.reason.canonical_tag());
        write_opt_str(buf, self.swarm_id.as_ref().map(SwarmId::as_str));
        write_opt_str(buf, self.project.as_ref().map(ProjectSlug::as_str));
        write_opt_u64(buf, self.cursor_hint);
        match &self.approval_hint {
            None => buf.push(0),
            Some(hint) => {
                buf.push(1);
                hint.write_canonical_bytes(buf);
            }
        }
    }

    pub fn validate_structure(&self) -> Result<(), String> {
        if let Some(swarm_id) = &self.swarm_id {
            validate_id("swarm_id", swarm_id.as_str(), MAX_ID_LEN)?;
        }
        if let Some(project) = &self.project {
            ProjectSlug::parse(project.as_str())?;
        }
        if let Some(hint) = &self.approval_hint {
            hint.validate_structure()?;
        }
        Ok(())
    }
}

/// Asynchronous owner intent left while the target node is offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingIntentNote {
    pub intent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub action: PendingIntentKind,
}

impl PendingIntentNote {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.intent_id);
        write_opt_str(buf, self.project.as_ref().map(ProjectSlug::as_str));
        self.action.write_canonical_bytes(buf);
    }

    pub fn validate_structure(&self) -> Result<(), String> {
        validate_id("intent_id", &self.intent_id, MAX_ID_LEN)?;
        if let Some(project) = &self.project {
            ProjectSlug::parse(project.as_str())?;
        }
        self.action.validate_structure()
    }
}

/// Strictly closed action variants allowed inside a [`PendingIntentNote`].
///
/// Note: `CardRespond.action` serializes on the wire as `"card_action"` to avoid colliding
/// with the internally tagged enum discriminator `"action"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum PendingIntentKind {
    UserAgentPrompt {
        prompt: String,
    },
    AgentPrompt {
        swarm_id: SwarmId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
        prompt: String,
    },
    CardRespond {
        card_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swarm_id: Option<SwarmId>,
        #[serde(rename = "card_action")]
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        selected_choices: Vec<String>,
    },
    BoardPost {
        swarm_id: SwarmId,
        #[serde(default)]
        mentions: Vec<String>,
        body: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        urgent: bool,
    },
    AgentSend {
        target_agent_path: String,
        idempotency_key: String,
        body: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachment_caps: Vec<String>,
    },
}

impl PendingIntentKind {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        match self {
            Self::UserAgentPrompt { prompt } => {
                buf.push(1);
                write_len_prefixed_str(buf, prompt);
            }
            Self::AgentPrompt {
                swarm_id,
                member_name,
                session_id,
                prompt,
            } => {
                buf.push(2);
                write_len_prefixed_str(buf, swarm_id.as_str());
                write_opt_str(buf, member_name.as_deref());
                write_opt_str(buf, session_id.as_ref().map(SessionId::as_str));
                write_len_prefixed_str(buf, prompt);
            }
            Self::CardRespond {
                card_id,
                swarm_id,
                action,
                body,
                selected_choices,
            } => {
                buf.push(3);
                write_len_prefixed_str(buf, card_id);
                write_opt_str(buf, swarm_id.as_ref().map(SwarmId::as_str));
                write_len_prefixed_str(buf, action);
                write_opt_str(buf, body.as_deref());
                if !selected_choices.is_empty() {
                    buf.push(1);
                    buf.extend_from_slice(&(selected_choices.len() as u64).to_be_bytes());
                    for choice in selected_choices {
                        write_len_prefixed_str(buf, choice);
                    }
                }
            }
            Self::BoardPost {
                swarm_id,
                mentions,
                body,
                urgent,
            } => {
                buf.push(4);
                write_len_prefixed_str(buf, swarm_id.as_str());
                buf.extend_from_slice(&(mentions.len() as u64).to_be_bytes());
                for mention in mentions {
                    write_len_prefixed_str(buf, mention);
                }
                write_len_prefixed_str(buf, body);
                if *urgent {
                    buf.push(1);
                }
            }
            Self::AgentSend {
                target_agent_path,
                idempotency_key,
                body,
                attachment_caps,
            } => {
                buf.push(5);
                write_len_prefixed_str(buf, target_agent_path);
                write_len_prefixed_str(buf, idempotency_key);
                write_len_prefixed_str(buf, body);
                buf.extend_from_slice(&(attachment_caps.len() as u64).to_be_bytes());
                for cap in attachment_caps {
                    write_len_prefixed_str(buf, cap);
                }
            }
        }
    }

    pub fn validate_structure(&self) -> Result<(), String> {
        match self {
            Self::UserAgentPrompt { prompt } => {
                validate_bounded_text("prompt", prompt, MAX_OFFLINE_PROMPT_BYTES, true)
            }
            Self::AgentPrompt {
                swarm_id,
                member_name,
                session_id,
                prompt,
            } => {
                validate_id("swarm_id", swarm_id.as_str(), MAX_ID_LEN)?;
                if let Some(member) = member_name {
                    validate_id("member_name", member, MAX_ID_LEN)?;
                }
                if let Some(sid) = session_id {
                    validate_id("session_id", sid.as_str(), MAX_ID_LEN)?;
                }
                validate_bounded_text("prompt", prompt, MAX_OFFLINE_PROMPT_BYTES, true)
            }
            Self::CardRespond {
                card_id,
                swarm_id,
                action,
                body,
                selected_choices,
            } => {
                validate_id("card_id", card_id, MAX_ID_LEN)?;
                if let Some(sid) = swarm_id {
                    validate_id("swarm_id", sid.as_str(), MAX_ID_LEN)?;
                }
                validate_no_ws_token("card_respond.action", action, MAX_ID_LEN)?;
                if is_forbidden_card_respond_approval_action(action) {
                    return Err(format!(
                        "forbidden CardRespond action '{action}': approval decisions must use SignedApprovalDecision"
                    ));
                }
                if let Some(body) = body {
                    validate_bounded_text(
                        "card_respond.body",
                        body,
                        MAX_OFFLINE_CARD_BODY_BYTES,
                        true,
                    )?;
                }
                if selected_choices.len() > crate::MAX_CARD_CHOICES {
                    return Err(format!(
                        "too many CardRespond selected_choices: got {}, maximum allowed is {}",
                        selected_choices.len(),
                        crate::MAX_CARD_CHOICES
                    ));
                }
                for choice in selected_choices {
                    validate_no_ws_token("card_respond.selected_choice", choice, MAX_ID_LEN)?;
                }
                Ok(())
            }
            Self::BoardPost {
                swarm_id,
                mentions,
                body,
                urgent: _,
            } => {
                validate_id("swarm_id", swarm_id.as_str(), MAX_ID_LEN)?;
                if mentions.len() > MAX_MENTIONS {
                    return Err(format!(
                        "too many BoardPost mentions: got {}, maximum allowed is {MAX_MENTIONS}",
                        mentions.len()
                    ));
                }
                for mention in mentions {
                    validate_no_ws_token("mention", mention, MAX_ID_LEN)?;
                }
                validate_bounded_text("board_post.body", body, MAX_OFFLINE_CARD_BODY_BYTES, true)
            }
            Self::AgentSend {
                target_agent_path,
                idempotency_key,
                body,
                attachment_caps,
            } => {
                validate_no_ws_token(
                    "agent_send.target_agent_path",
                    target_agent_path,
                    MAX_OFFLINE_AGENT_PATH_BYTES,
                )?;
                let normalized_path = target_agent_path.replace('\\', "/");
                if normalized_path.split('/').any(|seg| seg == "..") {
                    return Err(
                        "invalid agent_send.target_agent_path: '..' traversal segments are forbidden"
                            .to_owned(),
                    );
                }
                if normalized_path
                    .split('/')
                    .all(|seg| seg.is_empty() || seg == ".")
                {
                    return Err(
                        "invalid agent_send.target_agent_path: must reference a concrete agent path"
                            .to_owned(),
                    );
                }
                validate_id(
                    "agent_send.idempotency_key",
                    idempotency_key,
                    MAX_OFFLINE_IDEMPOTENCY_KEY_LEN,
                )?;
                validate_bounded_text("agent_send.body", body, MAX_OFFLINE_PROMPT_BYTES, true)?;
                if attachment_caps.len() > MAX_OFFLINE_ATTACHMENT_CAPS {
                    return Err(format!(
                        "too many AgentSend attachment_caps: got {}, maximum allowed is {MAX_OFFLINE_ATTACHMENT_CAPS}",
                        attachment_caps.len()
                    ));
                }
                for cap in attachment_caps {
                    validate_no_ws_token(
                        "agent_send.attachment_cap",
                        cap,
                        MAX_OFFLINE_ATTACHMENT_CAP_LEN,
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// Strictly closed 3-variant payload permitted inside an [`OfflineNote`].
///
/// Live RPC proxying and streaming frames are intentionally excluded by construction.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OfflineNotePayload {
    SyncWakeup(SyncWakeupNote),
    SignedApprovalDecision(SignedMobileApprovalDecision),
    PendingIntent(PendingIntentNote),
}

impl OfflineNotePayload {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        match self {
            Self::SyncWakeup(note) => {
                buf.push(1);
                note.write_canonical_bytes(buf);
            }
            Self::SignedApprovalDecision(decision) => {
                buf.push(2);
                let inner = decision.canonical_bytes();
                buf.extend_from_slice(&(inner.len() as u64).to_be_bytes());
                buf.extend_from_slice(&inner);
                write_len_prefixed_str(buf, &decision.signature_hex);
            }
            Self::PendingIntent(intent) => {
                buf.push(3);
                intent.write_canonical_bytes(buf);
            }
        }
    }

    pub fn validate_structure(&self) -> Result<(), String> {
        match self {
            Self::SyncWakeup(note) => note.validate_structure(),
            Self::SignedApprovalDecision(decision) => {
                validate_signed_approval_decision_structure(decision)
            }
            Self::PendingIntent(intent) => intent.validate_structure(),
        }
    }
}

impl OfflineNoteBody for OfflineNotePayload {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        Self::write_canonical_bytes(self, buf);
    }

    fn validate_structure(&self) -> Result<(), String> {
        Self::validate_structure(self)
    }
}

/// Signed inner store-and-forward offline note specialized to [`OfflineNotePayload`].
pub type OfflineNote = mesh_wire::OfflineNote<OfflineNotePayload>;

fn is_forbidden_card_respond_approval_action(action: &str) -> bool {
    let lower = action.trim().to_ascii_lowercase();
    lower.starts_with("approve")
        || lower == "deny"
        || lower.starts_with("deny_")
        || lower.starts_with("deny-")
        || lower.starts_with("reject_approval")
}

fn validate_signed_approval_decision_structure(
    decision: &SignedMobileApprovalDecision,
) -> Result<(), String> {
    validate_id("approval_id", &decision.approval_id, MAX_DISPATCH_ID_LEN)?;
    validate_id("dispatch_id", &decision.dispatch_id, MAX_DISPATCH_ID_LEN)?;
    if !is_strict_64_lower_hex(&decision.payload_sha256_hex) {
        return Err(
            "invalid SignedMobileApprovalDecision payload_sha256_hex: expected 64 lowercase hex characters"
                .to_owned(),
        );
    }
    PeerId::parse(decision.target_peer_id.as_str())
        .map_err(|e| format!("invalid SignedMobileApprovalDecision target_peer_id: {e}"))?;
    if !is_strict_64_lower_hex(&decision.owner_public_key_hex) {
        return Err(
            "invalid SignedMobileApprovalDecision owner_public_key_hex: expected 64 lowercase hex characters"
                .to_owned(),
        );
    }
    if let Some(reason) = &decision.reason {
        if reason.len() > MAX_APPROVAL_REASON_BYTES {
            return Err(format!(
                "SignedMobileApprovalDecision reason exceeds {MAX_APPROVAL_REASON_BYTES} bytes"
            ));
        }
        if reason.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(
                "SignedMobileApprovalDecision reason must not contain control characters"
                    .to_owned(),
            );
        }
    }
    if decision.expires_at_ms <= decision.issued_at_ms {
        return Err(format!(
            "SignedMobileApprovalDecision has invalid validity window [{}, {})",
            decision.issued_at_ms, decision.expires_at_ms
        ));
    }
    let ttl_ms = decision.expires_at_ms - decision.issued_at_ms;
    if ttl_ms > MAX_MOBILE_APPROVAL_TTL_MS {
        return Err(format!(
            "SignedMobileApprovalDecision TTL {ttl_ms}ms exceeds maximum {MAX_MOBILE_APPROVAL_TTL_MS}ms"
        ));
    }
    if !is_strict_128_lower_hex(&decision.signature_hex) {
        return Err(
            "invalid SignedMobileApprovalDecision signature_hex: expected 128 lowercase hex characters"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::ApprovalDecisionKind;

    fn hex64(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn hex128(byte: u8) -> String {
        format!("{byte:02x}").repeat(64)
    }

    fn sample_approval_decision() -> SignedMobileApprovalDecision {
        SignedMobileApprovalDecision {
            approval_id: "appr-1".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            payload_sha256_hex: hex64(0x22),
            target_peer_id: PeerId::from(hex64(0xbb)),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: Some("looks good".to_owned()),
            issued_at_ms: 1_000,
            expires_at_ms: 61_000,
            owner_public_key_hex: hex64(0xaa),
            signature_hex: hex128(0x33),
        }
    }

    fn sample_offline_note(payload: OfflineNotePayload) -> OfflineNote {
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-001".to_owned(),
            sender_peer: PeerId::from(hex64(0xaa)),
            recipient_peer: PeerId::from(hex64(0xbb)),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_003_600_000,
            payload,
            signature_hex: hex128(0x44),
        }
    }

    #[test]
    fn golden_vector_contact_card_and_sealed_write_signing_bytes_byte_identical_to_pre_split() {
        let card = ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: PeerId::from(hex64(0xaa)),
            direct_addrs: vec!["192.0.2.10:4433".to_owned()],
            relay_url: Some("https://relay.example.invalid".to_owned()),
            ts_ms: 0x0102_0304_0506_0708,
            expires_at_ms: 0x0102_0304_0506_f108,
            signature_hex: hex128(0x11),
        };
        let mut expected_card = Vec::new();
        expected_card.extend_from_slice(b"epsilon.rendezvous.contact_card.v1\0");
        expected_card.extend_from_slice(&1u32.to_be_bytes());
        write_len_prefixed_str(&mut expected_card, &hex64(0xaa));
        expected_card.extend_from_slice(&1u64.to_be_bytes());
        write_len_prefixed_str(&mut expected_card, "192.0.2.10:4433");
        expected_card.push(1);
        write_len_prefixed_str(&mut expected_card, "https://relay.example.invalid");
        expected_card.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        expected_card.extend_from_slice(&0x0102_0304_0506_f108u64.to_be_bytes());
        assert_eq!(card.canonical_bytes(), expected_card);

        let sealed = SealedContactCard {
            slot_id: hex64(0x12),
            writer_pubkey_hex: hex64(0x34),
            updated_at_ms: 0x0000_018b_cfb0_0000,
            ttl_ms: 60_000,
            nonce_b64: "AAAAAAAAAAAAAAAA".to_owned(), // 12 zero bytes
            ciphertext_b64: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(), // 16 zero bytes
            write_sig_hex: hex128(0x56),
        };
        let mut expected_write = Vec::new();
        expected_write.extend_from_slice(b"epsilon.rendezvous.v2.contact_write\0");
        write_len_prefixed_str(&mut expected_write, &hex64(0x12));
        expected_write.extend_from_slice(&0x0000_018b_cfb0_0000u64.to_be_bytes());
        expected_write.extend_from_slice(&60_000u64.to_be_bytes());
        // sha256(28 zero bytes)
        expected_write.extend_from_slice(&mesh_wire::rendezvous::sha256_bytes(&[0u8; 28]));
        assert_eq!(
            sealed.write_signing_bytes().expect("write_signing_bytes"),
            expected_write
        );
    }

    #[test]
    fn golden_vector_offline_note_canonical_bytes_byte_identical_to_pre_split() {
        let note = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-golden".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            action: PendingIntentKind::UserAgentPrompt {
                prompt: "hello".to_owned(),
            },
        }));
        let actual = note.canonical_bytes();

        let mut expected = Vec::new();
        expected.extend_from_slice(b"epsilon.rendezvous.offline_note.v1\0");
        expected.extend_from_slice(&1u32.to_be_bytes());
        write_len_prefixed_str(&mut expected, "note-001");
        write_len_prefixed_str(&mut expected, &hex64(0xaa));
        write_len_prefixed_str(&mut expected, &hex64(0xbb));
        expected.extend_from_slice(&1_700_000_000_000u64.to_be_bytes());
        expected.extend_from_slice(&1_700_003_600_000u64.to_be_bytes());
        // OfflineNotePayload::PendingIntent tag = 3
        expected.push(3);
        write_len_prefixed_str(&mut expected, "int-golden");
        expected.push(1);
        write_len_prefixed_str(&mut expected, "epsilon");
        // PendingIntentKind::UserAgentPrompt tag = 1
        expected.push(1);
        write_len_prefixed_str(&mut expected, "hello");

        assert_eq!(actual, expected);
    }

    #[test]
    fn offline_note_canonical_bytes_are_injective_across_all_variants() {
        let wakeup = sample_offline_note(OfflineNotePayload::SyncWakeup(SyncWakeupNote {
            reason: SyncWakeupReason::ApprovalPending,
            swarm_id: Some(SwarmId::from("swarm-1")),
            project: Some(ProjectSlug::from("epsilon")),
            cursor_hint: Some(42),
            approval_hint: Some(ApprovalWakeupHint {
                approval_id: "appr-1".to_owned(),
                dispatch_id: "disp-1".to_owned(),
                payload_sha256_hex: hex64(0x99),
                target_peer_id: PeerId::from(hex64(0xbb)),
                requester_label: "orcrist".to_owned(),
                op_summary: "run build".to_owned(),
                expires_at_ms: 1_700_000_060_000,
            }),
        }));
        wakeup.validate_structure().expect("valid wakeup note");

        let approval = sample_offline_note(OfflineNotePayload::SignedApprovalDecision(
            sample_approval_decision(),
        ));
        approval.validate_structure().expect("valid approval note");

        let intent_u = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-1".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            action: PendingIntentKind::UserAgentPrompt {
                prompt: "check status".to_owned(),
            },
        }));
        intent_u.validate_structure().expect("valid user prompt");

        let intent_a = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-2".to_owned(),
            project: None,
            action: PendingIntentKind::AgentPrompt {
                swarm_id: SwarmId::from("swarm-1"),
                member_name: Some("worker-1".to_owned()),
                session_id: Some(SessionId::from("sess-1")),
                prompt: "continue".to_owned(),
            },
        }));
        intent_a.validate_structure().expect("valid agent prompt");

        let intent_c = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-3".to_owned(),
            project: None,
            action: PendingIntentKind::CardRespond {
                card_id: "card-1".to_owned(),
                swarm_id: Some(SwarmId::from("swarm-1")),
                action: "reply".to_owned(),
                body: Some("done".to_owned()),
                selected_choices: Vec::new(),
            },
        }));
        intent_c.validate_structure().expect("valid card respond");

        let intent_b = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-4".to_owned(),
            project: None,
            action: PendingIntentKind::BoardPost {
                swarm_id: SwarmId::from("swarm-1"),
                mentions: vec!["coordinator".to_owned()],
                body: "hello board".to_owned(),
                urgent: false,
            },
        }));
        intent_b.validate_structure().expect("valid board post");

        // All JSON roundtrips succeed (especially CardRespond with tag="action" + card_action).
        for note in [
            &wakeup, &approval, &intent_u, &intent_a, &intent_c, &intent_b,
        ] {
            let json = serde_json::to_string(note).expect("serialize");
            let parsed: OfflineNote = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(&parsed, note);
        }

        // Canonical bytes exclude signature_hex and distinguish every variant.
        let mut diff_sig = wakeup.clone();
        diff_sig.signature_hex = hex128(0xff);
        assert_eq!(wakeup.canonical_bytes(), diff_sig.canonical_bytes());

        let all = [
            wakeup.canonical_bytes(),
            approval.canonical_bytes(),
            intent_u.canonical_bytes(),
            intent_a.canonical_bytes(),
            intent_c.canonical_bytes(),
            intent_b.canonical_bytes(),
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "canonical collision between {i} and {j}");
            }
        }
    }

    #[test]
    fn card_respond_rejects_approve_and_deny_actions_fail_closed() {
        for forbidden in [
            "approve",
            "Approve",
            "APPROVE_ONCE",
            "approve_once",
            "approve_always",
            "approve-session",
            "deny",
            "Deny",
            "DENY",
            "deny_once",
            "deny-all",
            "reject_approval",
        ] {
            let note = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-bad".to_owned(),
                project: None,
                action: PendingIntentKind::CardRespond {
                    card_id: "card-1".to_owned(),
                    swarm_id: None,
                    action: forbidden.to_owned(),
                    body: None,
                    selected_choices: Vec::new(),
                },
            }));
            assert!(
                note.validate_structure().is_err(),
                "expected CardRespond action '{forbidden}' to be rejected fail-closed"
            );
        }
    }

    #[test]
    fn offline_note_rejects_unknown_fields_and_unknown_payload_kinds() {
        let intent_c = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-3".to_owned(),
            project: None,
            action: PendingIntentKind::CardRespond {
                card_id: "card-1".to_owned(),
                swarm_id: None,
                action: "reply".to_owned(),
                body: None,
                selected_choices: Vec::new(),
            },
        }));
        let mut val = serde_json::to_value(&intent_c).expect("to_value");
        val.as_object_mut()
            .expect("object")
            .insert("unknown".to_owned(), serde_json::json!(true));
        assert!(serde_json::from_value::<OfflineNote>(val).is_err());

        // Unknown payload variant kind must fail closed.
        let mut val2 = serde_json::to_value(&intent_c).expect("to_value");
        val2["payload"] = serde_json::json!({"kind": "rpc_request", "method": "session.prompt"});
        assert!(serde_json::from_value::<OfflineNote>(val2).is_err());
    }

    #[test]
    fn card_respond_selected_choices_roundtrip_validation_and_canonical_bytes() {
        let with_choices =
            sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-choices".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::CardRespond {
                    card_id: "card-q1".to_owned(),
                    swarm_id: Some(SwarmId::from("swarm-1")),
                    action: "reply".to_owned(),
                    body: Some("extra comment".to_owned()),
                    selected_choices: vec!["opt_a".to_owned(), "opt_b".to_owned()],
                },
            }));
        with_choices
            .validate_structure()
            .expect("valid CardRespond with selected_choices");

        // JSON roundtrip preserves selected_choices and body separately.
        let json = serde_json::to_string(&with_choices).expect("serialize");
        assert!(json.contains("\"selected_choices\""));
        let parsed: OfflineNote = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, with_choices);

        // Legacy JSON without `selected_choices` deserializes cleanly with empty vec,
        // and omits `selected_choices` on re-serialization.
        let legacy_note =
            sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-choices".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::CardRespond {
                    card_id: "card-q1".to_owned(),
                    swarm_id: Some(SwarmId::from("swarm-1")),
                    action: "reply".to_owned(),
                    body: Some("extra comment".to_owned()),
                    selected_choices: Vec::new(),
                },
            }));
        let legacy_json = serde_json::to_string(&legacy_note).expect("serialize legacy");
        assert!(
            !legacy_json.contains("selected_choices"),
            "empty selected_choices should be omitted on the wire"
        );
        let parsed_legacy: OfflineNote =
            serde_json::from_str(&legacy_json).expect("deserialize legacy");
        assert_eq!(parsed_legacy, legacy_note);

        // Canonical bytes distinguish empty vs non-empty and distinct choice lists.
        let tampered_choices =
            sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-choices".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::CardRespond {
                    card_id: "card-q1".to_owned(),
                    swarm_id: Some(SwarmId::from("swarm-1")),
                    action: "reply".to_owned(),
                    body: Some("extra comment".to_owned()),
                    selected_choices: vec!["opt_a".to_owned(), "opt_c".to_owned()],
                },
            }));
        assert_ne!(
            legacy_note.canonical_bytes(),
            with_choices.canonical_bytes()
        );
        assert_ne!(
            with_choices.canonical_bytes(),
            tampered_choices.canonical_bytes()
        );

        // Validation enforces MAX_CARD_CHOICES and rejects whitespace choice tokens.
        let too_many = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-many".to_owned(),
            project: None,
            action: PendingIntentKind::CardRespond {
                card_id: "card-q1".to_owned(),
                swarm_id: None,
                action: "reply".to_owned(),
                body: None,
                selected_choices: (0..=crate::MAX_CARD_CHOICES)
                    .map(|i| format!("opt_{i}"))
                    .collect(),
            },
        }));
        assert!(too_many.validate_structure().is_err());

        let ws_choice = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-ws".to_owned(),
            project: None,
            action: PendingIntentKind::CardRespond {
                card_id: "card-q1".to_owned(),
                swarm_id: None,
                action: "reply".to_owned(),
                body: None,
                selected_choices: vec!["bad choice".to_owned()],
            },
        }));
        assert!(ws_choice.validate_structure().is_err());
    }

    #[test]
    fn board_post_urgent_roundtrip_legacy_and_canonical_bytes() {
        let urgent_note =
            sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-board-urgent".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::BoardPost {
                    swarm_id: SwarmId::from("swarm-1"),
                    mentions: vec!["coordinator".to_owned()],
                    body: "stop everything".to_owned(),
                    urgent: true,
                },
            }));
        urgent_note
            .validate_structure()
            .expect("valid urgent board post");

        let json = serde_json::to_string(&urgent_note).expect("serialize urgent");
        assert!(json.contains("\"urgent\":true"));
        let parsed: OfflineNote = serde_json::from_str(&json).expect("deserialize urgent");
        assert_eq!(parsed, urgent_note);

        // Legacy JSON without `urgent` defaults to `false` and omits `"urgent"` on serialization.
        let normal_note =
            sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-board-urgent".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::BoardPost {
                    swarm_id: SwarmId::from("swarm-1"),
                    mentions: vec!["coordinator".to_owned()],
                    body: "stop everything".to_owned(),
                    urgent: false,
                },
            }));
        let normal_json = serde_json::to_string(&normal_note).expect("serialize normal");
        assert!(!normal_json.contains("\"urgent\""));
        let parsed_normal: OfflineNote =
            serde_json::from_str(&normal_json).expect("deserialize legacy normal");
        assert_eq!(parsed_normal, normal_note);

        // Canonical bytes authenticate the urgent flag.
        assert_ne!(normal_note.canonical_bytes(), urgent_note.canonical_bytes());
    }

    #[test]
    fn agent_send_pending_intent_roundtrip_canonical_bytes_and_validation() {
        let send_note = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "int-send-1".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "/epsilon/worker-1".to_owned(),
                idempotency_key: "idem-key-001".to_owned(),
                body: "run full test suite".to_owned(),
                attachment_caps: vec!["blob:abc123".to_owned()],
            },
        }));
        send_note
            .validate_structure()
            .expect("valid AgentSend note");

        let json = serde_json::to_string(&send_note).expect("serialize");
        let parsed: OfflineNote = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, send_note);

        // Distinct idempotency_key or attachment_caps changes canonical bytes.
        let mut alt = send_note.clone();
        if let OfflineNotePayload::PendingIntent(ref mut p) = alt.payload
            && let PendingIntentKind::AgentSend {
                ref mut idempotency_key,
                ..
            } = p.action
        {
            *idempotency_key = "idem-key-002".to_owned();
        }
        assert_ne!(send_note.canonical_bytes(), alt.canonical_bytes());

        // Traversal path, empty idempotency_key, empty path, and too many caps fail closed.
        for bad_action in [
            PendingIntentKind::AgentSend {
                target_agent_path: "/epsilon/../secret".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                body: "hi".to_owned(),
                attachment_caps: Vec::new(),
            },
            PendingIntentKind::AgentSend {
                target_agent_path: "/".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                body: "hi".to_owned(),
                attachment_caps: Vec::new(),
            },
            PendingIntentKind::AgentSend {
                target_agent_path: "/epsilon/worker".to_owned(),
                idempotency_key: String::new(),
                body: "hi".to_owned(),
                attachment_caps: Vec::new(),
            },
            PendingIntentKind::AgentSend {
                target_agent_path: "/epsilon/worker".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                body: "hi".to_owned(),
                attachment_caps: (0..=MAX_OFFLINE_ATTACHMENT_CAPS)
                    .map(|i| format!("cap-{i}"))
                    .collect(),
            },
        ] {
            let bad = sample_offline_note(OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "int-bad-send".to_owned(),
                project: None,
                action: bad_action,
            }));
            assert!(bad.validate_structure().is_err());
        }
    }
}
