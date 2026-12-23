//! Thin Layer-1 Rendezvous `/v2` protocol types (`ContactCard` beacons + `OfflineNote`
//! store-and-forward envelopes).
//!
//! Pure, deterministic wire structs with zero OS or network I/O (ADR 0011).
//! Every wire/crypto struct enforces `#[serde(deny_unknown_fields)]` fail-closed (`PR-08`).

use std::net::{Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::dispatch::{
    MAX_DISPATCH_ID_LEN, MAX_MOBILE_APPROVAL_TTL_MS, SignedMobileApprovalDecision,
};
use crate::project::ProjectSlug;
use crate::session::SessionId;
use crate::swarm::SwarmId;

/// Current wire schema version for Rendezvous `/v2` `ContactCard` and `OfflineNote`.
pub const RENDEZVOUS_V2_VERSION: u32 = 1;

/// Maximum number of direct socket addresses permitted inside a [`ContactCard`].
pub const MAX_CONTACT_DIRECT_ADDRS: usize = 16;

/// Maximum validity window / TTL for a [`ContactCard`] or [`SealedContactCard`] (24 hours).
pub const MAX_CONTACT_CARD_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Maximum decoded ciphertext byte length for a [`SealedContactCard`] (4 KiB).
pub const MAX_CONTACT_CIPHERTEXT_BYTES: usize = 4 * 1024;

/// Maximum HTTP request body byte length for `PUT /v2/contacts/{slot_id}` (8 KiB).
pub const MAX_CONTACT_BODY_BYTES: usize = 8 * 1024;

/// Maximum permitted forward clock skew when verifying a [`ContactCard`] (60 seconds).
pub const MAX_CONTACT_CLOCK_SKEW_MS: u64 = 60_000;

/// Maximum validity window / TTL for an [`OfflineNote`] or [`SealedOfflineNote`] (7 days).
pub const MAX_OFFLINE_NOTE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Maximum serialized JSON plaintext byte length for an [`OfflineNote`] (16 KiB).
pub const MAX_OFFLINE_NOTE_PLAINTEXT_BYTES: usize = 16 * 1024;

/// Maximum decoded ciphertext byte length for a [`SealedOfflineNote`] (18 KiB).
pub const MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES: usize = 18 * 1024;

/// Maximum HTTP request body byte length for `POST /v2/notes/{mailbox_id}` (32 KiB).
pub const MAX_OFFLINE_NOTE_BODY_BYTES: usize = 32 * 1024;

/// Maximum FIFO capacity per recipient mailbox on the Rendezvous server.
pub const MAX_OFFLINE_NOTES_PER_MAILBOX: usize = 128;

/// Maximum JSON response byte budget for `GET /v2/notes/{mailbox_id}` (256 KiB).
pub const MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length for offline prompt payloads (`UserAgentPrompt`, `AgentPrompt`).
pub const MAX_OFFLINE_PROMPT_BYTES: usize = 8 * 1024;

/// Maximum UTF-8 byte length for offline card/board body payloads (`CardRespond`, `BoardPost`).
pub const MAX_OFFLINE_CARD_BODY_BYTES: usize = 4 * 1024;

const MAX_CONTACT_RELAY_URL_BYTES: usize = 256;
const MAX_CONTACT_DIRECT_ADDR_BYTES: usize = 256;
const MAX_APPROVAL_OP_SUMMARY_BYTES: usize = 256;
const MAX_APPROVAL_REASON_BYTES: usize = 512;
const MAX_ID_LEN: usize = 128;
const MAX_MENTIONS: usize = 64;
const AEAD_NONCE_BYTES: usize = 12;
const AEAD_TAG_BYTES: usize = 16;

/// Signed inner peer contact beacon sealed inside a [`SealedContactCard`].
///
/// Carried end-to-end encrypted through Rendezvous `/v2` so the server never learns
/// `peer_id`, `direct_addrs`, or `relay_url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCard {
    pub version: u32,
    pub peer_id: PeerId,
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub ts_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl ContactCard {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex` (`PR-01`, `PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon.rendezvous.contact_card.v1\0");
        buf.extend_from_slice(&self.version.to_be_bytes());
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        buf.extend_from_slice(&(self.direct_addrs.len() as u64).to_be_bytes());
        for addr in &self.direct_addrs {
            write_len_prefixed_str(&mut buf, addr);
        }
        write_opt_str(&mut buf, self.relay_url.as_deref());
        buf.extend_from_slice(&self.ts_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf
    }

    /// Validate structural invariants fail-closed (excluding clock and Ed25519 signature).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.version != RENDEZVOUS_V2_VERSION {
            return Err(format!(
                "unsupported ContactCard version {} (expected {RENDEZVOUS_V2_VERSION})",
                self.version
            ));
        }
        if !is_strict_64_lower_hex(self.peer_id.as_str()) {
            return Err(
                "invalid ContactCard peer_id: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.direct_addrs.len() > MAX_CONTACT_DIRECT_ADDRS {
            return Err(format!(
                "too many ContactCard direct_addrs: got {}, maximum allowed is {MAX_CONTACT_DIRECT_ADDRS}",
                self.direct_addrs.len()
            ));
        }
        for addr in &self.direct_addrs {
            validate_direct_socket_addr(addr)?;
        }
        if let Some(relay_url) = &self.relay_url {
            validate_contact_relay_url(relay_url)?;
        }
        if self.ts_ms == 0 {
            return Err("invalid ContactCard ts_ms: must be greater than 0".to_owned());
        }
        if self.ts_ms >= self.expires_at_ms {
            return Err(format!(
                "invalid ContactCard validity window: ts_ms ({}) must be strictly less than expires_at_ms ({})",
                self.ts_ms, self.expires_at_ms
            ));
        }
        let ttl_ms = self.expires_at_ms - self.ts_ms;
        if ttl_ms > MAX_CONTACT_CARD_TTL_MS {
            return Err(format!(
                "ContactCard TTL {ttl_ms}ms exceeds maximum {MAX_CONTACT_CARD_TTL_MS}ms"
            ));
        }
        Ok(())
    }
}

/// Zero-knowledge AEAD-sealed [`ContactCard`] stored at opaque `PUT /v2/contacts/{slot_id}`.
///
/// Authenticated to the Rendezvous server solely by an unlinkable Ed25519 slot-writer key
/// (`writer_pubkey_hex` + `write_sig_hex`) so the server enforces anti-vandalism (`403`)
/// and anti-rollback (`409`) without ever learning the peer's mesh identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedContactCard {
    pub slot_id: String,
    pub writer_pubkey_hex: String,
    pub updated_at_ms: u64,
    pub ttl_ms: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub write_sig_hex: String,
}

impl SealedContactCard {
    /// Deterministic, domain-separated signing payload for `write_sig_hex`:
    /// `b"epsilon.rendezvous.v2.contact_write\0" || len(slot_id) || slot_id || updated_at_ms || ttl_ms || sha256(nonce_raw || ct_raw)`.
    pub fn write_signing_bytes(&self) -> Result<Vec<u8>, String> {
        let (nonce_raw, ct_raw) = decode_sealed_aead_parts(
            &self.nonce_b64,
            &self.ciphertext_b64,
            MAX_CONTACT_CIPHERTEXT_BYTES,
        )?;
        let mut digest_input = Vec::with_capacity(nonce_raw.len() + ct_raw.len());
        digest_input.extend_from_slice(&nonce_raw);
        digest_input.extend_from_slice(&ct_raw);
        let digest = sha256_bytes(&digest_input);

        let mut buf = Vec::with_capacity(128 + self.slot_id.len());
        buf.extend_from_slice(b"epsilon.rendezvous.v2.contact_write\0");
        write_len_prefixed_str(&mut buf, &self.slot_id);
        buf.extend_from_slice(&self.updated_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.ttl_ms.to_be_bytes());
        buf.extend_from_slice(&digest);
        Ok(buf)
    }

    /// Validate structural invariants fail-closed (excluding signature verification).
    pub fn validate_structure(&self) -> Result<(), String> {
        if !is_strict_64_lower_hex(&self.slot_id) {
            return Err(
                "invalid SealedContactCard slot_id: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if !is_strict_64_lower_hex(&self.writer_pubkey_hex) {
            return Err(
                "invalid SealedContactCard writer_pubkey_hex: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.updated_at_ms == 0 {
            return Err(
                "invalid SealedContactCard updated_at_ms: must be greater than 0".to_owned(),
            );
        }
        if self.ttl_ms == 0 || self.ttl_ms > MAX_CONTACT_CARD_TTL_MS {
            return Err(format!(
                "invalid SealedContactCard ttl_ms {}: must be 1..={MAX_CONTACT_CARD_TTL_MS}",
                self.ttl_ms
            ));
        }
        let _ = decode_sealed_aead_parts(
            &self.nonce_b64,
            &self.ciphertext_b64,
            MAX_CONTACT_CIPHERTEXT_BYTES,
        )?;
        if !is_strict_128_lower_hex(&self.write_sig_hex) {
            return Err(
                "invalid SealedContactCard write_sig_hex: expected 128 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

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

/// Signed inner store-and-forward offline note sealed inside a [`SealedOfflineNote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineNote {
    pub version: u32,
    pub note_id: String,
    pub sender_peer: PeerId,
    pub recipient_peer: PeerId,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub payload: OfflineNotePayload,
    pub signature_hex: String,
}

impl OfflineNote {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex` (`PR-01`, `PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(384);
        buf.extend_from_slice(b"epsilon.rendezvous.offline_note.v1\0");
        buf.extend_from_slice(&self.version.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.note_id);
        write_len_prefixed_str(&mut buf, self.sender_peer.as_str());
        write_len_prefixed_str(&mut buf, self.recipient_peer.as_str());
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        self.payload.write_canonical_bytes(&mut buf);
        buf
    }

    /// Validate structural invariants fail-closed (excluding clock and outer Ed25519 signature).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.version != RENDEZVOUS_V2_VERSION {
            return Err(format!(
                "unsupported OfflineNote version {} (expected {RENDEZVOUS_V2_VERSION})",
                self.version
            ));
        }
        validate_no_ws_token("note_id", &self.note_id, MAX_ID_LEN)?;
        if !is_strict_64_lower_hex(self.sender_peer.as_str()) {
            return Err(
                "invalid OfflineNote sender_peer: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if !is_strict_64_lower_hex(self.recipient_peer.as_str()) {
            return Err(
                "invalid OfflineNote recipient_peer: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.created_at_ms == 0 {
            return Err("invalid OfflineNote created_at_ms: must be greater than 0".to_owned());
        }
        if self.created_at_ms >= self.expires_at_ms {
            return Err(format!(
                "invalid OfflineNote validity window: created_at_ms ({}) must be strictly less than expires_at_ms ({})",
                self.created_at_ms, self.expires_at_ms
            ));
        }
        let ttl_ms = self.expires_at_ms - self.created_at_ms;
        if ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
            return Err(format!(
                "OfflineNote TTL {ttl_ms}ms exceeds maximum {MAX_OFFLINE_NOTE_TTL_MS}ms"
            ));
        }
        self.payload.validate_structure()
    }
}

/// Zero-knowledge AEAD-sealed [`OfflineNote`] posted to opaque `POST /v2/notes/{mailbox_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedOfflineNote {
    pub mailbox_id: String,
    pub ttl_ms: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl SealedOfflineNote {
    /// Validate structural invariants fail-closed.
    pub fn validate_structure(&self) -> Result<(), String> {
        if !is_strict_64_lower_hex(&self.mailbox_id) {
            return Err(
                "invalid SealedOfflineNote mailbox_id: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.ttl_ms == 0 || self.ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
            return Err(format!(
                "invalid SealedOfflineNote ttl_ms {}: must be 1..={MAX_OFFLINE_NOTE_TTL_MS}",
                self.ttl_ms
            ));
        }
        let _ = decode_sealed_aead_parts(
            &self.nonce_b64,
            &self.ciphertext_b64,
            MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES,
        )?;
        Ok(())
    }
}

/// Monotonically sequenced zero-knowledge [`SealedOfflineNote`] returned by
/// `GET /v2/notes/{mailbox_id}?after_seq=<N>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedOfflineNote {
    pub seq: u64,
    pub envelope: SealedOfflineNote,
}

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

fn validate_direct_socket_addr(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_CONTACT_DIRECT_ADDR_BYTES {
        return Err(format!(
            "invalid direct_addr: must be 1..={MAX_CONTACT_DIRECT_ADDR_BYTES} bytes"
        ));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(
            "invalid direct_addr: must not contain whitespace or control characters".to_owned(),
        );
    }
    let parsed: SocketAddr = raw
        .parse()
        .map_err(|err| format!("invalid direct_addr '{raw}': expected IP:port ({err})"))?;
    if parsed.port() == 0 {
        return Err(format!(
            "invalid direct_addr '{raw}': port must be non-zero"
        ));
    }
    Ok(())
}

fn validate_contact_relay_url(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_CONTACT_RELAY_URL_BYTES {
        return Err(format!(
            "invalid relay_url: must be 1..={MAX_CONTACT_RELAY_URL_BYTES} bytes"
        ));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(
            "invalid relay_url: must not contain whitespace or control characters".to_owned(),
        );
    }
    if raw.contains('#') {
        return Err("invalid relay_url: URL fragments are forbidden".to_owned());
    }
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| "invalid relay_url: scheme must be http:// or https://".to_owned())?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("invalid relay_url: missing host".to_owned());
    }
    if authority.contains('@') {
        return Err("invalid relay_url: embedded credentials are forbidden".to_owned());
    }
    if authority.contains('\\') {
        return Err("invalid relay_url: invalid backslash in authority".to_owned());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return Err("invalid relay_url: malformed IPv6 host".to_owned());
        };
        ipv6.parse::<Ipv6Addr>()
            .map_err(|_| "invalid relay_url: malformed IPv6 address".to_owned())?;
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return Err("invalid relay_url: malformed port suffix".to_owned());
            };
            validate_url_port(port)?;
        }
        ipv6
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("invalid relay_url: unbracketed IPv6 or duplicate ':' in host".to_owned());
        }
        validate_url_port(port)?;
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err("invalid relay_url: empty host".to_owned());
    }
    if !authority.starts_with('[') && !is_valid_url_hostname(host) {
        return Err(format!("invalid relay_url host '{host}'"));
    }
    Ok(())
}

fn validate_url_port(port: &str) -> Result<(), String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid relay_url port".to_owned());
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| "invalid relay_url port".to_owned())?;
    if parsed == 0 {
        return Err("invalid relay_url port '0'".to_owned());
    }
    Ok(())
}

fn is_valid_url_hostname(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn validate_id(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("invalid {label}: must be 1..={max_len} bytes"));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "invalid {label}: must not contain NUL or control characters"
        ));
    }
    Ok(())
}

fn validate_no_ws_token(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    validate_id(label, value, max_len)?;
    if value.chars().any(char::is_whitespace) {
        return Err(format!("invalid {label}: must not contain whitespace"));
    }
    Ok(())
}

fn validate_bounded_text(
    label: &str,
    value: &str,
    max_len: usize,
    allow_newlines: bool,
) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("invalid {label}: must be 1..={max_len} bytes"));
    }
    if allow_newlines {
        if value.contains('\0') {
            return Err(format!("invalid {label}: must not contain NUL bytes"));
        }
    } else if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "invalid {label}: must not contain NUL or control characters"
        ));
    }
    Ok(())
}

fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_strict_128_lower_hex(raw: &str) -> bool {
    raw.len() == 128 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => buf.push(0),
        Some(s) => {
            buf.push(1);
            write_len_prefixed_str(buf, s);
        }
    }
}

fn write_opt_u64(buf: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => buf.push(0),
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
    }
}

fn decode_sealed_aead_parts(
    nonce_b64: &str,
    ciphertext_b64: &str,
    max_ciphertext_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let expected_nonce_b64_len = AEAD_NONCE_BYTES.div_ceil(3) * 4;
    if nonce_b64.len() != expected_nonce_b64_len {
        return Err(format!(
            "invalid nonce_b64 length: expected {expected_nonce_b64_len} base64 chars for {AEAD_NONCE_BYTES}-byte nonce"
        ));
    }
    let nonce_raw =
        decode_strict_base64(nonce_b64).map_err(|err| format!("invalid nonce_b64: {err}"))?;
    if nonce_raw.len() != AEAD_NONCE_BYTES {
        return Err(format!(
            "invalid nonce length: expected {AEAD_NONCE_BYTES} bytes, got {}",
            nonce_raw.len()
        ));
    }

    let max_ct_b64_len = max_ciphertext_bytes.div_ceil(3).saturating_mul(4);
    if ciphertext_b64.is_empty() || ciphertext_b64.len() > max_ct_b64_len {
        return Err(format!(
            "invalid ciphertext_b64 length: must decode to {AEAD_TAG_BYTES}..={max_ciphertext_bytes} bytes"
        ));
    }
    let ct_raw = decode_strict_base64(ciphertext_b64)
        .map_err(|err| format!("invalid ciphertext_b64: {err}"))?;
    if ct_raw.len() < AEAD_TAG_BYTES || ct_raw.len() > max_ciphertext_bytes {
        return Err(format!(
            "invalid ciphertext length: expected {AEAD_TAG_BYTES}..={max_ciphertext_bytes} bytes, got {}",
            ct_raw.len()
        ));
    }
    Ok((nonce_raw, ct_raw))
}

/// Strict RFC 4648 standard base64 decoder rejecting whitespace, invalid alphabet bytes,
/// misplaced padding, and non-canonical trailing bits.
fn decode_strict_base64(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length: must be a multiple of 4".to_owned());
    }

    let (quads, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(quads.len() * 3);
    let num_chunks = quads.len();
    for (idx, &[c0, c1, c2, c3]) in quads.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        if c0 == b'=' || c1 == b'=' {
            return Err("invalid base64 padding position".to_owned());
        }
        let v0 = decode_b64_char(c0)?;
        let v1 = decode_b64_char(c1)?;

        if c2 == b'=' {
            if !is_last || c3 != b'=' {
                return Err("invalid base64 padding".to_owned());
            }
            if (v1 & 0x0f) != 0 {
                return Err("non-canonical trailing base64 bits".to_owned());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return Err("invalid base64 padding in non-final quad".to_owned());
            }
            let v2 = decode_b64_char(c2)?;
            if (v2 & 0x03) != 0 {
                return Err("non-canonical trailing base64 bits".to_owned());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        } else {
            let v2 = decode_b64_char(c2)?;
            let v3 = decode_b64_char(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(out)
}

fn decode_b64_char(c: u8) -> Result<u8, String> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte 0x{c:02x}")),
    }
}

/// Pure, deterministic FIPS 180-4 SHA-256 implementation for `epsilon-proto` (zero external deps).
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (slot, &word) in w.iter_mut().take(16).zip(words.iter()) {
            *slot = u32::from_be_bytes(word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let first_block: &[u8; 64] = pad[..64].try_into().expect("first pad block");
    compress(&mut state, first_block);
    if total_pad_len == 128 {
        let second_block: &[u8; 64] = pad[64..128].try_into().expect("second pad block");
        compress(&mut state, second_block);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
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

    fn sample_contact_card() -> ContactCard {
        ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: PeerId::from(hex64(0xaa)),
            direct_addrs: vec![
                "192.0.2.10:4433".to_owned(),
                "[2001:db8::1]:4433".to_owned(),
            ],
            relay_url: Some("https://relay.example.invalid:443/".to_owned()),
            ts_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_060_000,
            signature_hex: hex128(0x11),
        }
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
    fn sha256_matches_fips_180_4_vectors() {
        fn to_hex(bytes: [u8; 32]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        assert_eq!(
            to_hex(sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn strict_base64_decoder_matches_rfc4648_and_rejects_malformed() {
        assert_eq!(decode_strict_base64("").expect("empty"), b"");
        assert_eq!(decode_strict_base64("Zg==").expect("f"), b"f");
        assert_eq!(decode_strict_base64("Zm8=").expect("fo"), b"fo");
        assert_eq!(decode_strict_base64("Zm9v").expect("foo"), b"foo");
        assert_eq!(decode_strict_base64("Zm9vYmFy").expect("foobar"), b"foobar");

        for bad in [
            "Zm9",
            "Zm9v ",
            " Zm9v",
            "Zm9=",
            "AB==",
            "====",
            "AA=A",
            "AA==AAAA",
            "Zm9!",
            "Zm9vYmFy==",
        ] {
            assert!(
                decode_strict_base64(bad).is_err(),
                "expected malformed base64 '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn contact_card_canonical_bytes_are_injective_and_exclude_signature() {
        let base = sample_contact_card();
        base.validate_structure().expect("valid contact card");

        let mut diff_sig = base.clone();
        diff_sig.signature_hex = hex128(0xff);
        assert_eq!(base.canonical_bytes(), diff_sig.canonical_bytes());

        let mut diff_ver = base.clone();
        diff_ver.version = 2;
        assert_ne!(base.canonical_bytes(), diff_ver.canonical_bytes());

        let mut diff_peer = base.clone();
        diff_peer.peer_id = PeerId::from(hex64(0xab));
        assert_ne!(base.canonical_bytes(), diff_peer.canonical_bytes());

        let mut diff_addrs = base.clone();
        diff_addrs.direct_addrs.reverse();
        assert_ne!(base.canonical_bytes(), diff_addrs.canonical_bytes());

        let mut diff_relay = base.clone();
        diff_relay.relay_url = None;
        assert_ne!(base.canonical_bytes(), diff_relay.canonical_bytes());

        let mut diff_ts = base.clone();
        diff_ts.ts_ms += 1;
        assert_ne!(base.canonical_bytes(), diff_ts.canonical_bytes());

        let mut diff_exp = base.clone();
        diff_exp.expires_at_ms += 1;
        assert_ne!(base.canonical_bytes(), diff_exp.canonical_bytes());
    }

    #[test]
    fn contact_card_validate_structure_fails_closed() {
        let base = sample_contact_card();

        let mut bad_ver = base.clone();
        bad_ver.version = 2;
        assert!(bad_ver.validate_structure().is_err());

        let mut bad_peer = base.clone();
        bad_peer.peer_id = PeerId::from("AA".repeat(32));
        assert!(bad_peer.validate_structure().is_err());

        let mut too_many = base.clone();
        too_many.direct_addrs = (1..=17)
            .map(|i| format!("192.0.2.1:{}", 4000 + i))
            .collect();
        assert!(too_many.validate_structure().is_err());

        let mut zero_port = base.clone();
        zero_port.direct_addrs = vec!["192.0.2.1:0".to_owned()];
        assert!(zero_port.validate_structure().is_err());

        for bad_relay in [
            "ftp://relay.example.invalid",
            "https://user:pass@relay.example.invalid",
            "https://relay.example.invalid#frag",
            "https://",
            "https://relay.example.invalid:0",
            &format!("https://{}.invalid", "a".repeat(250)),
        ] {
            let mut bad = base.clone();
            bad.relay_url = Some(bad_relay.to_owned());
            assert!(
                bad.validate_structure().is_err(),
                "expected bad relay_url '{bad_relay}' to fail"
            );
        }

        let mut zero_ts = base.clone();
        zero_ts.ts_ms = 0;
        assert!(zero_ts.validate_structure().is_err());

        let mut inv_window = base.clone();
        inv_window.expires_at_ms = inv_window.ts_ms;
        assert!(inv_window.validate_structure().is_err());

        let mut huge_ttl = base.clone();
        huge_ttl.expires_at_ms = huge_ttl.ts_ms + MAX_CONTACT_CARD_TTL_MS + 1;
        assert!(huge_ttl.validate_structure().is_err());
    }

    #[test]
    fn contact_card_rejects_unknown_fields_on_deserialization() {
        let mut val = serde_json::to_value(sample_contact_card()).expect("to_value");
        val.as_object_mut()
            .expect("object")
            .insert("extra".to_owned(), serde_json::json!(1));
        assert!(serde_json::from_value::<ContactCard>(val).is_err());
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
}
