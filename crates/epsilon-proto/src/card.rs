//! First-class extensible `Card` and `CardResponse` primitives hosted directly on the causal
//! Board (`[D78]`, `PR-01`, `PR-06`, `PR-08`, ADR 0020).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact::{
    FilePresentationRef, MAX_PRESENTED_FILES_PER_CARD, PresentedFile, validate_media_type,
    validate_presentation_rel_path,
};
use crate::bus::PeerId;
use crate::scope::ScopeId;
use crate::session::{EntryId, SessionId};
use crate::swarm::{AlertSeverity, ReviewOutcome, SwarmId};

/// Maximum UTF-8 byte length for a `Card` prompt/summary/markdown body (`PR-08`).
pub const MAX_CARD_BODY_BYTES: usize = 64 * 1024;

/// Maximum serialized JSON byte length for `CardKind::Custom::data_json` and
/// `CardResponse::data_json` (`PR-08`).
pub const MAX_CARD_DATA_JSON_BYTES: usize = 32 * 1024;

/// Maximum number of choices allowed on a `CardKind::Question` (`PR-08`).
pub const MAX_CARD_CHOICES: usize = 64;

/// Maximum number of actions allowed on a `CardKind::Custom` (`PR-08`).
pub const MAX_CARD_ACTIONS: usize = 32;

/// Maximum ASCII slug length for `CardKind::Custom::type_tag` (`PR-08`).
pub const MAX_CARD_TYPE_TAG_LEN: usize = 64;

/// Maximum UTF-8 byte length for `CardKind::Interactive::source_iui` (`PR-08`, ADR 0026).
pub const MAX_CARD_INTERACTIVE_SOURCE_BYTES: usize = 64 * 1024;

/// Maximum interactive rendering tier for `CardKind::Interactive::interactive_tier` (`1..=3`:
/// Tier 1 pure-Rust deterministic reactive, Tier 2 Web/Desktop rich placeholder on TUI,
/// Tier 3 static-default HTML sandbox; ADR 0026).
pub const MAX_CARD_INTERACTIVE_TIER: u8 = 3;

/// Maximum UTF-8 byte length for `CardKind::Interactive::title` (`PR-08`, ADR 0026).
pub const MAX_CARD_INTERACTIVE_TITLE_BYTES: usize = 512;

/// Maximum UTF-8 byte length for `CardPayload::dedup_key` (`PR-02`, `PR-08`).
pub const MAX_CARD_DEDUP_KEY_BYTES: usize = 256;

/// Maximum UTF-8 byte length for `CardPayload::reply_to_member` (`PR-02`, `PR-08`).
pub const MAX_CARD_REPLY_TO_MEMBER_BYTES: usize = 256;

/// Delivery outcome of an owner or agent [`CardResponse`] (`PR-02`).
///
/// Distinguishes an answer that was merely persisted to the causal Board/Card (`Recorded`)
/// from an answer that deterministically woke at least one live target (`Resumed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardAnswerDeliveryStatus {
    Recorded,
    Resumed,
}

impl CardAnswerDeliveryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Resumed => "resumed",
        }
    }

    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::Recorded => 1,
            Self::Resumed => 2,
        }
    }
}

impl fmt::Display for CardAnswerDeliveryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Append-only causal lifecycle state of a Board [`Card`] (`[D78]`, ADR 0020).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CardLifecycleState {
    #[default]
    Open,
    Responded,
    Resolved,
    Expired,
    Cancelled,
}

impl CardLifecycleState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Responded => "responded",
            Self::Resolved => "resolved",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::Open => 1,
            Self::Responded => 2,
            Self::Resolved => 3,
            Self::Expired => 4,
            Self::Cancelled => 5,
        }
    }

    /// Returns `true` once the card has reached a terminal causal state.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Resolved | Self::Expired | Self::Cancelled)
    }
}

impl fmt::Display for CardLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CardLifecycleState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "responded" => Ok(Self::Responded),
            "resolved" => Ok(Self::Resolved),
            "expired" => Ok(Self::Expired),
            "cancelled" | "canceled" => Ok(Self::Cancelled),
            other => Err(format!(
                "unknown card lifecycle state '{other}' (expected open, responded, resolved, expired, or cancelled)"
            )),
        }
    }
}

/// One selectable option presented inside a [`CardKind::Question`] (`[D78]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardChoice {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl CardChoice {
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.id);
        write_len_prefixed_str(buf, &self.label);
        write_opt_str(buf, self.description.as_deref());
    }
}

fn default_true() -> bool {
    true
}

fn default_interactive_tier() -> u8 {
    1
}

/// Extensible typed hierarchy for first-class Board [`Card`] entries (`[D78]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "card_kind", rename_all = "snake_case")]
pub enum CardKind {
    /// Base case: ask the user (or another agent) a structured question with optional single/multi
    /// choices and optional freeform response.
    Question {
        prompt: String,
        #[serde(default)]
        choices: Vec<CardChoice>,
        #[serde(default)]
        multi_select: bool,
        #[serde(default = "default_true")]
        allow_freeform: bool,
    },
    /// Receiver-side governed approval card bound to `(dispatch_id, payload_sha256,
    /// target_peer_id, expires_at_ms)` (`[D68]`, `[D70]`, `[D78]`).
    Approval {
        approval_id: String,
        dispatch_id: String,
        payload_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_peer_id: Option<PeerId>,
        expires_at_ms: u64,
        summary: String,
    },
    /// Structured worker handoff summary card (branch, commit, tree, verification checks).
    Handoff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tree: Option<String>,
        #[serde(default)]
        checks: Vec<String>,
        summary: String,
    },
    /// Structured review verdict targeting another card (`target_card_id`).
    Review {
        target_card_id: String,
        verdict: ReviewOutcome,
        #[serde(default)]
        findings: Vec<String>,
    },
    /// Visual or textual artifact preview (screenshot, diff, brief, report) or multi-file
    /// deliverable bundle unified across 1:1 Chat, Chief-of-Staff, and Swarm Boards (`PR-02`).
    Artifact {
        title: String,
        media_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preview: Option<String>,
        /// Additive v2 primary file/snapshot reference (`PR-02`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<FilePresentationRef>,
        /// Additive v2 multi-file bundle entries (`<= MAX_PRESENTED_FILES_PER_CARD`, `PR-02`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<PresentedFile>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_session_id: Option<SessionId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_entry_id: Option<EntryId>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pinned: bool,
    },
    /// Actionable operational alert (stall, `PR-09` dirty-worktree guard, budget cap).
    Alert {
        severity: AlertSeverity,
        code: String,
        summary: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        details: BTreeMap<String, String>,
    },
    /// Future-extensible custom card with strict `PR-08` size and slug validation.
    Custom {
        type_tag: String,
        schema_version: u32,
        body_md: String,
        #[serde(default)]
        actions: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_json: Option<Value>,
    },
    /// First-class Interactive UI (`:::ui`) card carrying bounded declarative source,
    /// deterministic state snapshot, and `PR-02` Markdown fallback for older/text clients (ADR 0026).
    Interactive {
        title: String,
        source_iui: String,
        fallback_md: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state_snapshot: Option<Value>,
        #[serde(default = "default_interactive_tier")]
        interactive_tier: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_session_id: Option<SessionId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_entry_id: Option<EntryId>,
    },
}

impl CardKind {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Question { .. } => "question",
            Self::Approval { .. } => "approval",
            Self::Handoff { .. } => "handoff",
            Self::Review { .. } => "review",
            Self::Artifact { .. } => "artifact",
            Self::Alert { .. } => "alert",
            Self::Custom { .. } => "custom",
            Self::Interactive { .. } => "interactive",
        }
    }

    /// Short human summary for projection into Attention Inbox and CLI listings.
    pub fn summary_text(&self) -> &str {
        match self {
            Self::Question { prompt, .. } => prompt.as_str(),
            Self::Approval { summary, .. } => summary.as_str(),
            Self::Handoff { summary, .. } => summary.as_str(),
            Self::Review { target_card_id, .. } => target_card_id.as_str(),
            Self::Artifact { title, .. } => title.as_str(),
            Self::Alert { summary, .. } => summary.as_str(),
            Self::Custom { body_md, .. } => body_md.as_str(),
            Self::Interactive {
                title, fallback_md, ..
            } => {
                if !title.trim().is_empty() {
                    title.as_str()
                } else {
                    fallback_md.as_str()
                }
            }
        }
    }

    /// Strict fail-closed validation (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Question {
                prompt,
                choices,
                allow_freeform,
                ..
            } => {
                if prompt.trim().is_empty() {
                    return Err("question card 'prompt' must not be empty".to_owned());
                }
                if prompt.len() > MAX_CARD_BODY_BYTES {
                    return Err(format!(
                        "question card 'prompt' exceeds max {MAX_CARD_BODY_BYTES} bytes"
                    ));
                }
                if choices.len() > MAX_CARD_CHOICES {
                    return Err(format!(
                        "question card exceeds max {MAX_CARD_CHOICES} choices"
                    ));
                }
                if choices.is_empty() && !allow_freeform {
                    return Err(
                        "question card with no choices must set allow_freeform=true".to_owned()
                    );
                }
                let mut seen = std::collections::BTreeSet::new();
                for c in choices {
                    if c.id.trim().is_empty() || c.label.trim().is_empty() {
                        return Err(
                            "question card choice id and label must be non-empty".to_owned()
                        );
                    }
                    if !seen.insert(c.id.as_str()) {
                        return Err(format!("duplicate question card choice id '{}'", c.id));
                    }
                }
                Ok(())
            }
            Self::Approval {
                approval_id,
                dispatch_id,
                payload_sha256,
                expires_at_ms,
                summary,
                ..
            } => {
                if approval_id.trim().is_empty() {
                    return Err("approval card 'approval_id' must not be empty".to_owned());
                }
                if dispatch_id.trim().is_empty() {
                    return Err("approval card 'dispatch_id' must not be empty".to_owned());
                }
                if payload_sha256.len() != 64
                    || !payload_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(
                        "approval card 'payload_sha256' must be a 64-character hex SHA-256 digest"
                            .to_owned(),
                    );
                }
                if *expires_at_ms == 0 {
                    return Err("approval card 'expires_at_ms' must be > 0".to_owned());
                }
                if summary.trim().is_empty() || summary.len() > MAX_CARD_BODY_BYTES {
                    return Err(
                        "approval card 'summary' must be non-empty and within size bounds"
                            .to_owned(),
                    );
                }
                Ok(())
            }
            Self::Handoff { summary, .. } => {
                if summary.trim().is_empty() || summary.len() > MAX_CARD_BODY_BYTES {
                    return Err(
                        "handoff card 'summary' must be non-empty and within size bounds"
                            .to_owned(),
                    );
                }
                Ok(())
            }
            Self::Review { target_card_id, .. } => {
                if target_card_id.trim().is_empty() {
                    return Err("review card 'target_card_id' must not be empty".to_owned());
                }
                Ok(())
            }
            Self::Artifact {
                title,
                media_type,
                path,
                preview,
                reference,
                files,
                ..
            } => {
                if title.trim().is_empty() {
                    return Err("artifact card 'title' must not be empty".to_owned());
                }
                validate_media_type(media_type)?;
                if let Some(rel) = path {
                    validate_presentation_rel_path(rel)?;
                }
                if let Some(p) = preview
                    && p.len() > MAX_CARD_BODY_BYTES
                {
                    return Err(format!(
                        "artifact card 'preview' exceeds max {MAX_CARD_BODY_BYTES} bytes"
                    ));
                }
                if let Some(r) = reference {
                    r.validate()?;
                }
                if files.len() > MAX_PRESENTED_FILES_PER_CARD {
                    return Err(format!(
                        "artifact card exceeds max {MAX_PRESENTED_FILES_PER_CARD} bundled files"
                    ));
                }
                for f in files {
                    f.validate()?;
                }
                Ok(())
            }
            Self::Alert { code, summary, .. } => {
                if code.trim().is_empty() {
                    return Err("alert card 'code' must not be empty".to_owned());
                }
                if summary.trim().is_empty() || summary.len() > MAX_CARD_BODY_BYTES {
                    return Err(
                        "alert card 'summary' must be non-empty and within size bounds".to_owned(),
                    );
                }
                Ok(())
            }
            Self::Custom {
                type_tag,
                schema_version,
                body_md,
                actions,
                data_json,
            } => {
                if type_tag.is_empty()
                    || type_tag.len() > MAX_CARD_TYPE_TAG_LEN
                    || !type_tag.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'-' | b'_' | b'.')
                    })
                    || type_tag.starts_with('-')
                {
                    return Err(format!(
                        "custom card 'type_tag' must be 1..={MAX_CARD_TYPE_TAG_LEN} lowercase ASCII [a-z0-9._-] without leading '-'"
                    ));
                }
                if *schema_version == 0 {
                    return Err("custom card 'schema_version' must be >= 1".to_owned());
                }
                if body_md.len() > MAX_CARD_BODY_BYTES {
                    return Err(format!(
                        "custom card 'body_md' exceeds max {MAX_CARD_BODY_BYTES} bytes"
                    ));
                }
                if actions.len() > MAX_CARD_ACTIONS {
                    return Err(format!(
                        "custom card exceeds max {MAX_CARD_ACTIONS} actions"
                    ));
                }
                for act in actions {
                    if act.trim().is_empty() {
                        return Err("custom card action must not be empty".to_owned());
                    }
                }
                if let Some(val) = data_json {
                    let encoded = canonical_json_bytes(val);
                    if encoded.len() > MAX_CARD_DATA_JSON_BYTES {
                        return Err(format!(
                            "custom card 'data_json' exceeds max {MAX_CARD_DATA_JSON_BYTES} bytes"
                        ));
                    }
                }
                Ok(())
            }
            Self::Interactive {
                title,
                source_iui,
                fallback_md,
                state_snapshot,
                interactive_tier,
                ..
            } => {
                if title.trim().is_empty() || title.len() > MAX_CARD_INTERACTIVE_TITLE_BYTES {
                    return Err(format!(
                        "interactive card 'title' must be non-empty and at most {MAX_CARD_INTERACTIVE_TITLE_BYTES} bytes"
                    ));
                }
                if source_iui.trim().is_empty() {
                    return Err("interactive card 'source_iui' must not be empty".to_owned());
                }
                if source_iui.len() > MAX_CARD_INTERACTIVE_SOURCE_BYTES {
                    return Err(format!(
                        "interactive card 'source_iui' exceeds max {MAX_CARD_INTERACTIVE_SOURCE_BYTES} bytes"
                    ));
                }
                if fallback_md.trim().is_empty() {
                    return Err("interactive card 'fallback_md' must not be empty".to_owned());
                }
                if fallback_md.len() > MAX_CARD_BODY_BYTES {
                    return Err(format!(
                        "interactive card 'fallback_md' exceeds max {MAX_CARD_BODY_BYTES} bytes"
                    ));
                }
                if !(1..=MAX_CARD_INTERACTIVE_TIER).contains(interactive_tier) {
                    return Err(format!(
                        "interactive card 'interactive_tier' must be in 1..={MAX_CARD_INTERACTIVE_TIER}"
                    ));
                }
                if let Some(val) = state_snapshot {
                    let encoded = canonical_json_bytes(val);
                    if encoded.len() > MAX_CARD_DATA_JSON_BYTES {
                        return Err(format!(
                            "interactive card 'state_snapshot' exceeds max {MAX_CARD_DATA_JSON_BYTES} bytes"
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    /// Deterministic injective canonical encoding for signed `SyncEnvelope`s (`PR-01`, `PR-08`).
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Question {
                prompt,
                choices,
                multi_select,
                allow_freeform,
            } => {
                buf.push(1);
                write_len_prefixed_str(buf, prompt);
                buf.extend_from_slice(&(choices.len() as u64).to_be_bytes());
                for c in choices {
                    c.write_canonical_into(buf);
                }
                buf.push(u8::from(*multi_select));
                buf.push(u8::from(*allow_freeform));
            }
            Self::Approval {
                approval_id,
                dispatch_id,
                payload_sha256,
                target_peer_id,
                expires_at_ms,
                summary,
            } => {
                buf.push(2);
                write_len_prefixed_str(buf, approval_id);
                write_len_prefixed_str(buf, dispatch_id);
                write_len_prefixed_str(buf, payload_sha256);
                write_opt_str(buf, target_peer_id.as_ref().map(PeerId::as_str));
                buf.extend_from_slice(&expires_at_ms.to_be_bytes());
                write_len_prefixed_str(buf, summary);
            }
            Self::Handoff {
                branch,
                commit,
                tree,
                checks,
                summary,
            } => {
                buf.push(3);
                write_opt_str(buf, branch.as_deref());
                write_opt_str(buf, commit.as_deref());
                write_opt_str(buf, tree.as_deref());
                write_str_vec(buf, checks);
                write_len_prefixed_str(buf, summary);
            }
            Self::Review {
                target_card_id,
                verdict,
                findings,
            } => {
                buf.push(4);
                write_len_prefixed_str(buf, target_card_id);
                buf.push(verdict.tag_byte());
                write_str_vec(buf, findings);
            }
            Self::Artifact {
                title,
                media_type,
                path,
                preview,
                reference,
                files,
                source_session_id,
                source_entry_id,
                pinned,
            } => {
                // Preserve historical Ed25519 signing bytes bit-for-bit on v1 artifacts (tag 0x05);
                // emit prefix-free v2 tag 0x08 whenever any additive v2 field is populated.
                let is_v1 = reference.is_none()
                    && files.is_empty()
                    && source_session_id.is_none()
                    && source_entry_id.is_none()
                    && !*pinned;
                if is_v1 {
                    buf.push(5);
                    write_len_prefixed_str(buf, title);
                    write_len_prefixed_str(buf, media_type);
                    write_opt_str(buf, path.as_deref());
                    write_opt_str(buf, preview.as_deref());
                } else {
                    buf.push(8);
                    write_len_prefixed_str(buf, title);
                    write_len_prefixed_str(buf, media_type);
                    write_opt_str(buf, path.as_deref());
                    write_opt_str(buf, preview.as_deref());
                    match reference {
                        Some(r) => {
                            buf.push(1);
                            r.write_canonical_into(buf);
                        }
                        None => buf.push(0),
                    }
                    buf.extend_from_slice(&(files.len() as u64).to_be_bytes());
                    for f in files {
                        f.write_canonical_into(buf);
                    }
                    write_opt_str(buf, source_session_id.as_ref().map(SessionId::as_str));
                    write_opt_str(buf, source_entry_id.as_ref().map(EntryId::as_str));
                    buf.push(u8::from(*pinned));
                }
            }
            Self::Alert {
                severity,
                code,
                summary,
                details,
            } => {
                buf.push(6);
                buf.push(severity.tag_byte());
                write_len_prefixed_str(buf, code);
                write_len_prefixed_str(buf, summary);
                buf.extend_from_slice(&(details.len() as u64).to_be_bytes());
                for (k, v) in details {
                    write_len_prefixed_str(buf, k);
                    write_len_prefixed_str(buf, v);
                }
            }
            Self::Custom {
                type_tag,
                schema_version,
                body_md,
                actions,
                data_json,
            } => {
                buf.push(7);
                write_len_prefixed_str(buf, type_tag);
                buf.extend_from_slice(&schema_version.to_be_bytes());
                write_len_prefixed_str(buf, body_md);
                write_str_vec(buf, actions);
                write_opt_json(buf, data_json.as_ref());
            }
            Self::Interactive {
                title,
                source_iui,
                fallback_md,
                state_snapshot,
                interactive_tier,
                source_session_id,
                source_entry_id,
            } => {
                buf.push(9);
                write_len_prefixed_str(buf, title);
                write_len_prefixed_str(buf, source_iui);
                write_len_prefixed_str(buf, fallback_md);
                write_opt_json(buf, state_snapshot.as_ref());
                buf.push(*interactive_tier);
                write_opt_str(buf, source_session_id.as_ref().map(SessionId::as_str));
                write_opt_str(buf, source_entry_id.as_ref().map(EntryId::as_str));
            }
        }
    }
}

/// Structured board payload stored on `BoardEntry` for a first-class [`Card`] (`[D78]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_card_id: Option<String>,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub kind: CardKind,
    /// Optional idempotency/deduplication key for open Cards in the same scope (`PR-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    /// Optional explicit swarm member target to resume when an owner responds to this Card (`PR-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_member: Option<String>,
}

impl CardPayload {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(title) = &self.title
            && title.len() > 512
        {
            return Err("card 'title' exceeds max 512 bytes".to_owned());
        }
        if let Some(parent) = &self.parent_card_id
            && parent.trim().is_empty()
        {
            return Err("card 'parent_card_id' must not be empty when set".to_owned());
        }
        if let Some(dedup_key) = &self.dedup_key {
            let trimmed = dedup_key.trim();
            if trimmed.is_empty() {
                return Err("card 'dedup_key' must not be empty when set".to_owned());
            }
            if dedup_key.len() > MAX_CARD_DEDUP_KEY_BYTES {
                return Err(format!(
                    "card 'dedup_key' exceeds max {MAX_CARD_DEDUP_KEY_BYTES} bytes"
                ));
            }
            if dedup_key.chars().any(char::is_control) {
                return Err("card 'dedup_key' must not contain control characters".to_owned());
            }
        }
        if let Some(reply_to) = &self.reply_to_member {
            let trimmed = reply_to.trim();
            if trimmed.is_empty() {
                return Err("card 'reply_to_member' must not be empty when set".to_owned());
            }
            if reply_to.len() > MAX_CARD_REPLY_TO_MEMBER_BYTES {
                return Err(format!(
                    "card 'reply_to_member' exceeds max {MAX_CARD_REPLY_TO_MEMBER_BYTES} bytes"
                ));
            }
            if reply_to.chars().any(char::is_control) {
                return Err("card 'reply_to_member' must not contain control characters".to_owned());
            }
        }
        self.kind.validate()
    }

    /// Deterministic canonical encoding preserving byte-identical signatures when `dedup_key`
    /// and `reply_to_member` are both `None` (`PR-01`, `PR-02`).
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_opt_str(buf, self.title.as_deref());
        write_opt_str(buf, self.parent_card_id.as_deref());
        write_str_vec(buf, &self.to);
        write_opt_u64(buf, self.expires_at_ms);
        self.kind.write_canonical_into(buf);
        if let Some(ref key) = self.dedup_key {
            buf.push(0x01);
            write_len_prefixed_str(buf, key);
        }
        if let Some(ref member) = self.reply_to_member {
            buf.push(0x02);
            write_len_prefixed_str(buf, member);
        }
    }
}

/// Structured board payload stored on `BoardEntry` for an append-only [`CardResponse`] (`[D78]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardResponsePayload {
    pub card_id: String,
    #[serde(default)]
    pub selected_choices: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_state: Option<CardLifecycleState>,
    /// Deterministic answer delivery status (`Recorded` vs `Resumed`, `PR-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_status: Option<CardAnswerDeliveryStatus>,
    /// Live targets actually woken/resumed by this response (`PR-02`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_targets: Vec<String>,
}

impl CardResponsePayload {
    pub fn validate(&self) -> Result<(), String> {
        if self.card_id.trim().is_empty() {
            return Err("card response 'card_id' must not be empty".to_owned());
        }
        if self.selected_choices.len() > MAX_CARD_CHOICES {
            return Err(format!(
                "card response exceeds max {MAX_CARD_CHOICES} selected_choices"
            ));
        }
        if let Some(text) = &self.text
            && text.len() > MAX_CARD_BODY_BYTES
        {
            return Err(format!(
                "card response 'text' exceeds max {MAX_CARD_BODY_BYTES} bytes"
            ));
        }
        if let Some(val) = &self.data_json {
            let encoded = canonical_json_bytes(val);
            if encoded.len() > MAX_CARD_DATA_JSON_BYTES {
                return Err(format!(
                    "card response 'data_json' exceeds max {MAX_CARD_DATA_JSON_BYTES} bytes"
                ));
            }
        }
        if matches!(
            self.next_state,
            Some(CardLifecycleState::Open | CardLifecycleState::Expired)
        ) {
            return Err(
                "card response 'next_state' cannot set 'open' or 'expired' (monotonic lifecycle: open -> responded -> resolved | cancelled)"
                    .to_owned(),
            );
        }
        for target in &self.resumed_targets {
            if target.trim().is_empty()
                || target.len() > MAX_CARD_REPLY_TO_MEMBER_BYTES
                || target.chars().any(char::is_control)
            {
                return Err(
                    "card response 'resumed_targets' entries must be non-empty, <= 256 bytes, and contain no control characters"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }

    /// Deterministic canonical encoding preserving byte-identical signatures when
    /// `delivery_status` is `None` and `resumed_targets` is empty (`PR-01`, `PR-02`).
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.card_id);
        write_str_vec(buf, &self.selected_choices);
        write_opt_str(buf, self.action.as_deref());
        write_opt_str(buf, self.text.as_deref());
        write_opt_json(buf, self.data_json.as_ref());
        match self.next_state {
            Some(s) => {
                buf.push(1);
                buf.push(s.tag_byte());
            }
            None => buf.push(0),
        }
        if let Some(status) = self.delivery_status {
            buf.push(0x01);
            buf.push(status.tag_byte());
        }
        if !self.resumed_targets.is_empty() {
            buf.push(0x02);
            write_str_vec(buf, &self.resumed_targets);
        }
    }
}

/// Projected append-only response attached to a [`Card`] (`[D78]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardResponse {
    pub response_id: String,
    pub card_id: String,
    pub from: String,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
    #[serde(default)]
    pub selected_choices: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_state: Option<CardLifecycleState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_status: Option<CardAnswerDeliveryStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_targets: Vec<String>,
    pub created_at_ms: u64,
}

/// Deterministic causal projection of a first-class Board [`Card`] and all its responses (`[D78]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub card_id: String,
    #[serde(default)]
    pub swarm_id: SwarmId,
    /// Generalized owning [`ScopeId`] across Swarm, Agent, Project, and 1:1 Session scopes
    /// (`PR-02` additive; falls back to `swarm_id` on legacy board replay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    pub seq: u64,
    pub from: String,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub kind: CardKind,
    pub state: CardLifecycleState,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_member: Option<String>,
    #[serde(default)]
    pub responses: Vec<CardResponse>,
}

impl Card {
    /// Return the canonical owning scope identifier (`scope_id` if present, otherwise `swarm_id`).
    pub fn effective_scope_id(&self) -> &str {
        self.scope_id
            .as_ref()
            .map(ScopeId::as_str)
            .unwrap_or_else(|| self.swarm_id.as_str())
    }
}

/// Maximum length in Unicode scalar values for an advisory pre-triage recommendation (`PR-08`).
pub const MAX_CARD_TRIAGE_RECOMMENDATION_CHARS: usize = 280;

/// Durable causal Card triage operation for snooze / unsnooze with wake-on-activity OR advisory
/// pre-triage recommendation (`OPP-06`, `[D83]`, `[D85]`, `PR-01`, `PR-02`, ADR 0021).
///
/// - Snooze/unsnooze (`recommendation == None`): setting `snoozed_until_ms = Some(ts)` snoozes the
///   card until `ts`; setting `snoozed_until_ms = None` explicitly unsnoozes it. When
///   `wake_on_activity` is `true`, any causal activity on `card_id` wakes the card immediately.
/// - Advisory pre-triage (`recommendation == Some(rec)`): attaches a non-binding CoS
///   recommendation (`<= 280` chars) without altering card lifecycle state or snooze status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardTriageOp {
    pub card_id: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until_ms: Option<u64>,
    #[serde(default)]
    pub wake_on_activity: bool,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

impl CardTriageOp {
    /// Construct an advisory pre-triage `Recommend` triage operation (`<= 280` chars, trimmed).
    pub fn recommend(
        card_id: impl Into<String>,
        actor: impl Into<String>,
        recommendation: impl Into<String>,
        ts_ms: u64,
    ) -> Self {
        Self {
            card_id: card_id.into(),
            actor: actor.into(),
            snoozed_until_ms: None,
            wake_on_activity: false,
            updated_at_ms: ts_ms,
            recommendation: Some(recommendation.into().trim().to_owned()),
        }
    }

    /// Returns `true` iff this triage op is an advisory pre-triage `Recommend` op.
    pub fn is_recommend(&self) -> bool {
        self.recommendation.is_some()
    }

    /// Fail-closed validation (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        if self.card_id.trim().is_empty() {
            return Err("card triage 'card_id' must not be empty".to_owned());
        }
        if self.actor.trim().is_empty() {
            return Err("card triage 'actor' must not be empty".to_owned());
        }
        if let Some(ref rec) = self.recommendation {
            let trimmed = rec.trim();
            if trimmed.is_empty() {
                return Err("card triage 'recommendation' must not be empty".to_owned());
            }
            if trimmed.chars().count() > MAX_CARD_TRIAGE_RECOMMENDATION_CHARS {
                return Err(format!(
                    "card triage 'recommendation' must be <= {MAX_CARD_TRIAGE_RECOMMENDATION_CHARS} characters"
                ));
            }
            if trimmed.chars().any(|c| c.is_control() && c != '\n') {
                return Err(
                    "card triage 'recommendation' must not contain control characters".to_owned(),
                );
            }
            if self.snoozed_until_ms.is_some() {
                return Err(
                    "card triage 'recommendation' cannot be combined with 'snoozed_until_ms'"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }

    /// Deterministic length-prefixed canonical encoding for signed `ScopeSyncLog` envelopes
    /// (`PR-01`, `PR-08`). Preserves exact legacy bytes when `recommendation` is `None`.
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.card_id);
        write_len_prefixed_str(buf, &self.actor);
        write_opt_u64(buf, self.snoozed_until_ms);
        buf.push(u8::from(self.wake_on_activity));
        buf.extend_from_slice(&self.updated_at_ms.to_be_bytes());
        if let Some(ref rec) = self.recommendation {
            buf.push(1);
            write_len_prefixed_str(buf, rec);
        }
    }
}

/// Canonical wire parameters for Card lifecycle transitions (`card.resolve`, `card.cancel`,
/// `OPP-04`, `[D78]`, `[D83]`, `[D85]`, `PR-02`, `PR-08`, ADR 0021).
///
/// Locked delegation polarity (`[D83]`, `PR-08`): `--from <acting_agent> --delegated-by <principal>`
/// (e.g. `from = "chief-of-staff"`, `delegated_by = Some("user")`). Agents always post under
/// their own identity and must never impersonate `"user"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardTransitionParams {
    #[serde(default)]
    pub swarm_id: SwarmId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    pub card_id: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_option: Option<String>,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
}

/// Deterministic sorted-key JSON serialization (`PR-01`).
fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json_value(val, &mut out);
    out
}

fn write_canonical_json_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Object(map) => {
            out.push(b'{');
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(ks) = serde_json::to_string(k) {
                    out.extend_from_slice(ks.as_bytes());
                }
                out.push(b':');
                write_canonical_json_value(v, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value(item, out);
            }
            out.push(b']');
        }
        other => {
            if let Ok(s) = serde_json::to_string(other) {
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.push(1);
            write_len_prefixed_str(buf, v);
        }
        None => buf.push(0),
    }
}

fn write_opt_u64(buf: &mut Vec<u8>, val: Option<u64>) {
    match val {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        None => buf.push(0),
    }
}

fn write_str_vec(buf: &mut Vec<u8>, items: &[String]) {
    buf.extend_from_slice(&(items.len() as u64).to_be_bytes());
    for item in items {
        write_len_prefixed_str(buf, item);
    }
}

fn write_opt_json(buf: &mut Vec<u8>, val: Option<&Value>) {
    match val {
        Some(v) => {
            buf.push(1);
            let bytes = canonical_json_bytes(v);
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(&bytes);
        }
        None => buf.push(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn card_question_and_custom_validate_fail_closed() {
        let valid_q = CardKind::Question {
            prompt: "Choose backend?".to_owned(),
            choices: vec![
                CardChoice {
                    id: "git".to_owned(),
                    label: "Git worktree".to_owned(),
                    description: None,
                },
                CardChoice {
                    id: "hr".to_owned(),
                    label: "Hyperrepo".to_owned(),
                    description: Some("Fast CoW".to_owned()),
                },
            ],
            multi_select: false,
            allow_freeform: true,
        };
        assert!(valid_q.validate().is_ok());

        let dup_choice = CardKind::Question {
            prompt: "Dup".to_owned(),
            choices: vec![
                CardChoice {
                    id: "a".to_owned(),
                    label: "A".to_owned(),
                    description: None,
                },
                CardChoice {
                    id: "a".to_owned(),
                    label: "A2".to_owned(),
                    description: None,
                },
            ],
            multi_select: false,
            allow_freeform: false,
        };
        assert!(dup_choice.validate().is_err());

        let oversized_custom = CardKind::Custom {
            type_tag: "deploy.plan".to_owned(),
            schema_version: 1,
            body_md: "ok".to_owned(),
            actions: vec!["run".to_owned()],
            data_json: Some(json!({ "blob": "x".repeat(MAX_CARD_DATA_JSON_BYTES + 10) })),
        };
        assert!(oversized_custom.validate().is_err());

        let bad_tag = CardKind::Custom {
            type_tag: "-flag-injection".to_owned(),
            schema_version: 1,
            body_md: "ok".to_owned(),
            actions: vec![],
            data_json: None,
        };
        assert!(bad_tag.validate().is_err());
    }

    #[test]
    fn custom_card_canonical_bytes_are_key_order_independent() {
        let a = CardKind::Custom {
            type_tag: "plan.v1".to_owned(),
            schema_version: 1,
            body_md: "body".to_owned(),
            actions: vec!["ok".to_owned()],
            data_json: Some(json!({"b": 2, "a": {"y": 1, "x": 0}})),
        };
        let b = CardKind::Custom {
            type_tag: "plan.v1".to_owned(),
            schema_version: 1,
            body_md: "body".to_owned(),
            actions: vec!["ok".to_owned()],
            data_json: Some(json!({"a": {"x": 0, "y": 1}, "b": 2})),
        };
        let mut ba = Vec::new();
        let mut bb = Vec::new();
        a.write_canonical_into(&mut ba);
        b.write_canonical_into(&mut bb);
        assert_eq!(ba, bb);
    }

    #[test]
    fn card_response_payload_rejects_non_monotonic_open_and_expired_states() {
        for forbidden in [CardLifecycleState::Open, CardLifecycleState::Expired] {
            let resp = CardResponsePayload {
                card_id: "card-1".to_owned(),
                selected_choices: vec![],
                action: None,
                text: Some("try regress".to_owned()),
                data_json: None,
                next_state: Some(forbidden),
                delivery_status: None,
                resumed_targets: Vec::new(),
            };
            assert!(
                resp.validate().is_err(),
                "next_state={forbidden:?} must fail closed"
            );
        }
        for allowed in [
            None,
            Some(CardLifecycleState::Responded),
            Some(CardLifecycleState::Resolved),
            Some(CardLifecycleState::Cancelled),
        ] {
            let resp = CardResponsePayload {
                card_id: "card-1".to_owned(),
                selected_choices: vec![],
                action: None,
                text: Some("ok".to_owned()),
                data_json: None,
                next_state: allowed,
                delivery_status: None,
                resumed_targets: Vec::new(),
            };
            assert!(
                resp.validate().is_ok(),
                "next_state={allowed:?} must be accepted"
            );
        }
    }

    #[test]
    fn card_and_response_canonical_bytes_are_pr02_backward_compatible() {
        let base_kind = CardKind::Alert {
            severity: AlertSeverity::Warning,
            code: "stall".to_owned(),
            summary: "Swarm stalled".to_owned(),
            details: BTreeMap::new(),
        };
        let legacy_card = CardPayload {
            title: Some("Stall".to_owned()),
            parent_card_id: None,
            to: vec!["user".to_owned()],
            expires_at_ms: Some(9_000),
            kind: base_kind.clone(),
            dedup_key: None,
            reply_to_member: None,
        };
        assert!(legacy_card.validate().is_ok());

        // Compute expected legacy bytes manually (exact pre-additive encoding).
        let mut expected_legacy = Vec::new();
        write_opt_str(&mut expected_legacy, legacy_card.title.as_deref());
        write_opt_str(&mut expected_legacy, legacy_card.parent_card_id.as_deref());
        write_str_vec(&mut expected_legacy, &legacy_card.to);
        write_opt_u64(&mut expected_legacy, legacy_card.expires_at_ms);
        legacy_card.kind.write_canonical_into(&mut expected_legacy);

        let mut actual_legacy = Vec::new();
        legacy_card.write_canonical_into(&mut actual_legacy);
        assert_eq!(
            actual_legacy, expected_legacy,
            "CardPayload canonical bytes MUST be byte-identical when dedup_key and reply_to_member are None"
        );

        // With additive fields, canonical bytes append tagged extensions cleanly.
        let extended_card = CardPayload {
            dedup_key: Some("stall:sw-1:100".to_owned()),
            reply_to_member: Some("coordinator".to_owned()),
            ..legacy_card.clone()
        };
        assert!(extended_card.validate().is_ok());
        let mut actual_ext = Vec::new();
        extended_card.write_canonical_into(&mut actual_ext);
        assert!(actual_ext.starts_with(&expected_legacy));
        assert_ne!(actual_ext, expected_legacy);

        // Validation fails closed on empty, oversized, or control-char values.
        for bad in ["   ", &"x".repeat(MAX_CARD_DEDUP_KEY_BYTES + 1), "bad\nkey"] {
            let mut c1 = legacy_card.clone();
            c1.dedup_key = Some(bad.to_owned());
            assert!(c1.validate().is_err());
            let mut c2 = legacy_card.clone();
            c2.reply_to_member = Some(bad.to_owned());
            assert!(c2.validate().is_err());
        }

        // CardResponsePayload canonical backward compatibility.
        let legacy_resp = CardResponsePayload {
            card_id: "card-9".to_owned(),
            selected_choices: vec!["yes".to_owned()],
            action: Some("reply".to_owned()),
            text: Some("Proceed".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Responded),
            delivery_status: None,
            resumed_targets: Vec::new(),
        };
        let mut expected_resp = Vec::new();
        write_len_prefixed_str(&mut expected_resp, &legacy_resp.card_id);
        write_str_vec(&mut expected_resp, &legacy_resp.selected_choices);
        write_opt_str(&mut expected_resp, legacy_resp.action.as_deref());
        write_opt_str(&mut expected_resp, legacy_resp.text.as_deref());
        write_opt_json(&mut expected_resp, legacy_resp.data_json.as_ref());
        expected_resp.push(1);
        expected_resp.push(CardLifecycleState::Responded.tag_byte());

        let mut actual_resp = Vec::new();
        legacy_resp.write_canonical_into(&mut actual_resp);
        assert_eq!(
            actual_resp, expected_resp,
            "CardResponsePayload canonical bytes MUST be byte-identical when delivery_status=None and resumed_targets is empty"
        );

        let resumed_resp = CardResponsePayload {
            delivery_status: Some(CardAnswerDeliveryStatus::Resumed),
            resumed_targets: vec!["coordinator".to_owned()],
            ..legacy_resp
        };
        assert!(resumed_resp.validate().is_ok());
        let mut actual_resumed = Vec::new();
        resumed_resp.write_canonical_into(&mut actual_resumed);
        assert!(actual_resumed.starts_with(&expected_resp));
        assert_ne!(actual_resumed, expected_resp);
    }

    #[test]
    fn card_triage_op_roundtrips_validates_and_supports_pr02_defaults() {
        let op = CardTriageOp {
            card_id: "card-42".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(1_700_000_060_000),
            wake_on_activity: true,
            updated_at_ms: 1_700_000_000_000,
            recommendation: None,
        };
        assert!(op.validate().is_ok());
        assert!(!op.is_recommend());
        let json = serde_json::to_string(&op).expect("serialize CardTriageOp");
        assert!(!json.contains("recommendation"));
        let back: CardTriageOp = serde_json::from_str(&json).expect("deserialize CardTriageOp");
        assert_eq!(back, op);

        // PR-02 minimal legacy JSON omitting snoozed_until_ms, wake_on_activity, and recommendation.
        let unsnooze_json = r#"{"card_id":"card-42","actor":"user","updated_at_ms":500}"#;
        let unsnooze: CardTriageOp =
            serde_json::from_str(unsnooze_json).expect("deserialize minimal CardTriageOp");
        assert!(unsnooze.snoozed_until_ms.is_none());
        assert!(!unsnooze.wake_on_activity);
        assert!(unsnooze.recommendation.is_none());

        // Advisory Recommend op roundtrips, validates bounds, and has distinct canonical bytes.
        let rec = CardTriageOp::recommend(
            "card-42",
            "cos/alpha",
            "  Approve Option A — tests are green.  ",
            1_700_000_000_500,
        );
        assert!(rec.is_recommend());
        assert!(rec.validate().is_ok());
        assert_eq!(
            rec.recommendation.as_deref(),
            Some("Approve Option A — tests are green.")
        );
        let rec_json = serde_json::to_string(&rec).expect("serialize recommend CardTriageOp");
        let rec_back: CardTriageOp =
            serde_json::from_str(&rec_json).expect("deserialize recommend CardTriageOp");
        assert_eq!(rec_back, rec);

        // Reject empty recommendation, >280 chars, and mixed snooze + recommend.
        let empty_rec = CardTriageOp::recommend("card-42", "cos/alpha", "   ", 10);
        assert!(empty_rec.validate().is_err());
        let too_long = CardTriageOp::recommend(
            "card-42",
            "cos/alpha",
            "x".repeat(MAX_CARD_TRIAGE_RECOMMENDATION_CHARS + 1),
            10,
        );
        assert!(too_long.validate().is_err());
        let max_ok = CardTriageOp::recommend(
            "card-42",
            "cos/alpha",
            "x".repeat(MAX_CARD_TRIAGE_RECOMMENDATION_CHARS),
            10,
        );
        assert!(max_ok.validate().is_ok());
        let mut mixed = rec.clone();
        mixed.snoozed_until_ms = Some(9_999);
        assert!(mixed.validate().is_err());

        // Canonical encoding distinguishes snooze vs unsnooze vs recommend.
        let mut b1 = Vec::new();
        let mut b2 = Vec::new();
        let mut b3 = Vec::new();
        op.write_canonical_into(&mut b1);
        unsnooze.write_canonical_into(&mut b2);
        rec.write_canonical_into(&mut b3);
        assert_ne!(b1, b2);
        assert_ne!(b2, b3);
        assert_ne!(b1, b3);

        // Empty card_id or actor must fail closed.
        let mut bad = op.clone();
        bad.card_id = "  ".to_owned();
        assert!(bad.validate().is_err());
        let mut bad_actor = op;
        bad_actor.actor = String::new();
        assert!(bad_actor.validate().is_err());
    }

    #[test]
    fn card_transition_params_preserves_delegated_by_and_pr02_legacy_json() {
        let params = CardTransitionParams {
            swarm_id: SwarmId::from("sw-1"),
            scope_id: None,
            card_id: "card-9".to_owned(),
            from: "chief-of-staff".to_owned(),
            rationale: Some("Owner confirmed via inbox".to_owned()),
            chosen_option: Some("opt-a".to_owned()),
            delegated_by: Some("user".to_owned()),
        };
        let json = serde_json::to_string(&params).expect("serialize CardTransitionParams");
        assert!(json.contains("\"delegated_by\":\"user\""));
        let back: CardTransitionParams =
            serde_json::from_str(&json).expect("deserialize CardTransitionParams");
        assert_eq!(back, params);

        // PR-02 legacy JSON omitting optional fields and delegated_by.
        let legacy = r#"{"swarm_id":"sw-1","card_id":"card-9","from":"coordinator"}"#;
        let parsed: CardTransitionParams =
            serde_json::from_str(legacy).expect("deserialize legacy CardTransitionParams");
        assert!(parsed.rationale.is_none());
        assert!(parsed.chosen_option.is_none());
        assert!(parsed.delegated_by.is_none());
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(!reserialized.contains("delegated_by"));
    }

    #[test]
    fn card_kind_artifact_v1_vs_v2_canonical_tags_and_gap3_path_validation() {
        use crate::artifact::{ArtifactRef, FilePresentationRef, Sha256Digest};

        let v1 = CardKind::Artifact {
            title: "Report".to_owned(),
            media_type: "text/markdown".to_owned(),
            path: Some("docs/report.md".to_owned()),
            preview: Some("# Hi".to_owned()),
            reference: None,
            files: Vec::new(),
            source_session_id: None,
            source_entry_id: None,
            pinned: false,
        };
        assert!(v1.validate().is_ok());
        let mut b_v1 = Vec::new();
        v1.write_canonical_into(&mut b_v1);
        assert_eq!(b_v1[0], 5, "v1 Artifact MUST preserve canonical tag 0x05");

        let sha =
            Sha256Digest::parse("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
                .unwrap();
        let v2 = CardKind::Artifact {
            title: "Report".to_owned(),
            media_type: "text/markdown".to_owned(),
            path: Some("docs/report.md".to_owned()),
            preview: Some("# Hi".to_owned()),
            reference: Some(FilePresentationRef::artifact(ArtifactRef {
                sha256: sha,
                size_bytes: 128,
                media_type: "text/markdown".to_owned(),
                filename: "report.md".to_owned(),
                origin_peer: None,
                preview_sha256: None,
                preview_media_type: None,
            })),
            files: Vec::new(),
            source_session_id: Some(SessionId::from("sess-1")),
            source_entry_id: None,
            pinned: true,
        };
        assert!(v2.validate().is_ok());
        let mut b_v2 = Vec::new();
        v2.write_canonical_into(&mut b_v2);
        assert_eq!(b_v2[0], 8, "v2 Artifact MUST emit prefix-free tag 0x08");
        assert_ne!(b_v1, b_v2);

        // GAP-3: path traversal MUST fail closed in CardKind::validate.
        let evil = CardKind::Artifact {
            title: "Evil".to_owned(),
            media_type: "text/plain".to_owned(),
            path: Some("../.ssh/id_ed25519".to_owned()),
            preview: None,
            reference: None,
            files: Vec::new(),
            source_session_id: None,
            source_entry_id: None,
            pinned: false,
        };
        assert!(evil.validate().is_err());

        // Legacy v1 JSON without v2 fields deserializes cleanly.
        let legacy_json =
            r#"{"card_kind":"artifact","title":"Old","media_type":"text/plain","path":"a/b.txt"}"#;
        let parsed: CardKind = serde_json::from_str(legacy_json).expect("legacy v1 artifact json");
        assert!(parsed.validate().is_ok());
    }

    fn sample_interactive_card() -> CardKind {
        CardKind::Interactive {
            title: "Deployment Estimator".to_owned(),
            source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
            fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
            state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
            interactive_tier: 1,
            source_session_id: Some(SessionId::from("sess-iui-1")),
            source_entry_id: Some(EntryId::from("entry-iui-42")),
        }
    }

    #[test]
    fn card_kind_interactive_roundtrip_defaults_and_accessors() {
        let card = sample_interactive_card();
        assert!(card.validate().is_ok());
        assert_eq!(card.kind_name(), "interactive");
        assert_eq!(card.summary_text(), "Deployment Estimator");

        let json_str = serde_json::to_string(&card).expect("serialize Interactive");
        assert!(json_str.contains("\"card_kind\":\"interactive\""));
        let back: CardKind = serde_json::from_str(&json_str).expect("deserialize Interactive");
        assert_eq!(back, card);

        // PR-02: omitting interactive_tier defaults to 1, optional fields default to None.
        let minimal_json = r#"{
            "card_kind": "interactive",
            "title": "Budget Slider",
            "source_iui": "slider budget 0..100",
            "fallback_md": "Budget: 50"
        }"#;
        let parsed: CardKind =
            serde_json::from_str(minimal_json).expect("deserialize minimal Interactive");
        assert!(parsed.validate().is_ok());
        match parsed {
            CardKind::Interactive {
                title,
                source_iui,
                fallback_md,
                state_snapshot,
                interactive_tier,
                source_session_id,
                source_entry_id,
            } => {
                assert_eq!(title, "Budget Slider");
                assert_eq!(source_iui, "slider budget 0..100");
                assert_eq!(fallback_md, "Budget: 50");
                assert!(state_snapshot.is_none());
                assert_eq!(interactive_tier, 1);
                assert!(source_session_id.is_none());
                assert!(source_entry_id.is_none());
            }
            other => panic!("expected CardKind::Interactive, got {other:?}"),
        }

        // summary_text falls back to fallback_md when title is whitespace-only.
        let blank_title = CardKind::Interactive {
            title: "   ".to_owned(),
            source_iui: "text hi".to_owned(),
            fallback_md: "Fallback summary".to_owned(),
            state_snapshot: None,
            interactive_tier: 1,
            source_session_id: None,
            source_entry_id: None,
        };
        assert_eq!(blank_title.summary_text(), "Fallback summary");
    }

    #[test]
    fn card_kind_interactive_canonical_tag_key_order_and_field_sensitivity() {
        let base = sample_interactive_card();
        let mut base_bytes = Vec::new();
        base.write_canonical_into(&mut base_bytes);
        assert_eq!(
            base_bytes[0], 9,
            "Interactive card MUST emit prefix-free canonical tag 0x09"
        );

        // Key-order independence for nested state_snapshot JSON (PR-01).
        let snap_a = CardKind::Interactive {
            title: "Calc".to_owned(),
            source_iui: "calc".to_owned(),
            fallback_md: "Result".to_owned(),
            state_snapshot: Some(json!({"z": 1, "a": {"k2": "v2", "k1": "v1"}})),
            interactive_tier: 2,
            source_session_id: None,
            source_entry_id: None,
        };
        let snap_b = CardKind::Interactive {
            title: "Calc".to_owned(),
            source_iui: "calc".to_owned(),
            fallback_md: "Result".to_owned(),
            state_snapshot: Some(json!({"a": {"k1": "v1", "k2": "v2"}, "z": 1})),
            interactive_tier: 2,
            source_session_id: None,
            source_entry_id: None,
        };
        let mut bytes_a = Vec::new();
        let mut bytes_b = Vec::new();
        snap_a.write_canonical_into(&mut bytes_a);
        snap_b.write_canonical_into(&mut bytes_b);
        assert_eq!(bytes_a, bytes_b);

        // Mutating every single field individually MUST change canonical bytes.
        let mutations: Vec<(&str, CardKind)> = vec![
            (
                "title",
                CardKind::Interactive {
                    title: "Deployment Estimator v2".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
                    state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
                    interactive_tier: 1,
                    source_session_id: Some(SessionId::from("sess-iui-1")),
                    source_entry_id: Some(EntryId::from("entry-iui-42")),
                },
            ),
            (
                "source_iui",
                CardKind::Interactive {
                    title: "Deployment Estimator".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 3\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
                    state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
                    interactive_tier: 1,
                    source_session_id: Some(SessionId::from("sess-iui-1")),
                    source_entry_id: Some(EntryId::from("entry-iui-42")),
                },
            ),
            (
                "fallback_md",
                CardKind::Interactive {
                    title: "Deployment Estimator".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 3 replicas configured.".to_owned(),
                    state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
                    interactive_tier: 1,
                    source_session_id: Some(SessionId::from("sess-iui-1")),
                    source_entry_id: Some(EntryId::from("entry-iui-42")),
                },
            ),
            (
                "state_snapshot",
                CardKind::Interactive {
                    title: "Deployment Estimator".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
                    state_snapshot: None,
                    interactive_tier: 1,
                    source_session_id: Some(SessionId::from("sess-iui-1")),
                    source_entry_id: Some(EntryId::from("entry-iui-42")),
                },
            ),
            (
                "interactive_tier",
                CardKind::Interactive {
                    title: "Deployment Estimator".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
                    state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
                    interactive_tier: 2,
                    source_session_id: Some(SessionId::from("sess-iui-1")),
                    source_entry_id: Some(EntryId::from("entry-iui-42")),
                },
            ),
            (
                "source_session_id",
                CardKind::Interactive {
                    title: "Deployment Estimator".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
                    state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
                    interactive_tier: 1,
                    source_session_id: Some(SessionId::from("sess-iui-2")),
                    source_entry_id: Some(EntryId::from("entry-iui-42")),
                },
            ),
            (
                "source_entry_id",
                CardKind::Interactive {
                    title: "Deployment Estimator".to_owned(),
                    source_iui: ":::ui\nstate:\n  replicas: 2\n:::\n".to_owned(),
                    fallback_md: "**Deployment Estimator**: 2 replicas configured.".to_owned(),
                    state_snapshot: Some(json!({"replicas": 2, "region": "us-east"})),
                    interactive_tier: 1,
                    source_session_id: Some(SessionId::from("sess-iui-1")),
                    source_entry_id: None,
                },
            ),
        ];

        for (field, mutated) in mutations {
            let mut mutated_bytes = Vec::new();
            mutated.write_canonical_into(&mut mutated_bytes);
            assert_ne!(
                base_bytes, mutated_bytes,
                "mutating Interactive.{field} MUST change canonical signing bytes"
            );
        }
    }

    #[test]
    fn card_kind_interactive_validate_fails_closed() {
        // Valid tiers 1..=3 and exact source_iui boundary (64 KiB) succeed.
        for tier in 1..=MAX_CARD_INTERACTIVE_TIER {
            let ok = CardKind::Interactive {
                title: "T".repeat(MAX_CARD_INTERACTIVE_TITLE_BYTES),
                source_iui: "s".repeat(MAX_CARD_INTERACTIVE_SOURCE_BYTES),
                fallback_md: "f".repeat(MAX_CARD_BODY_BYTES),
                state_snapshot: None,
                interactive_tier: tier,
                source_session_id: None,
                source_entry_id: None,
            };
            assert!(
                ok.validate().is_ok(),
                "tier {tier} at max bounds should pass"
            );
        }

        // Empty / whitespace title.
        for bad_title in [
            "",
            "   \n\t  ",
            &"t".repeat(MAX_CARD_INTERACTIVE_TITLE_BYTES + 1),
        ] {
            let card = CardKind::Interactive {
                title: bad_title.to_owned(),
                source_iui: "text ok".to_owned(),
                fallback_md: "ok".to_owned(),
                state_snapshot: None,
                interactive_tier: 1,
                source_session_id: None,
                source_entry_id: None,
            };
            assert!(card.validate().is_err(), "invalid title must fail closed");
        }

        // Empty / whitespace / oversized source_iui.
        for bad_src in [
            "",
            "  \n ",
            &"s".repeat(MAX_CARD_INTERACTIVE_SOURCE_BYTES + 1),
        ] {
            let card = CardKind::Interactive {
                title: "Valid".to_owned(),
                source_iui: bad_src.to_owned(),
                fallback_md: "ok".to_owned(),
                state_snapshot: None,
                interactive_tier: 1,
                source_session_id: None,
                source_entry_id: None,
            };
            assert!(
                card.validate().is_err(),
                "invalid source_iui must fail closed"
            );
        }

        // Empty / whitespace / oversized fallback_md.
        for bad_md in ["", "   ", &"m".repeat(MAX_CARD_BODY_BYTES + 1)] {
            let card = CardKind::Interactive {
                title: "Valid".to_owned(),
                source_iui: "text ok".to_owned(),
                fallback_md: bad_md.to_owned(),
                state_snapshot: None,
                interactive_tier: 1,
                source_session_id: None,
                source_entry_id: None,
            };
            assert!(
                card.validate().is_err(),
                "invalid fallback_md must fail closed"
            );
        }

        // Invalid tiers: 0, 4, 255.
        for bad_tier in [0u8, 4, 255] {
            let card = CardKind::Interactive {
                title: "Valid".to_owned(),
                source_iui: "text ok".to_owned(),
                fallback_md: "ok".to_owned(),
                state_snapshot: None,
                interactive_tier: bad_tier,
                source_session_id: None,
                source_entry_id: None,
            };
            assert!(
                card.validate().is_err(),
                "interactive_tier={bad_tier} must fail closed"
            );
        }

        // Oversized state_snapshot (> MAX_CARD_DATA_JSON_BYTES).
        let oversized_snap = CardKind::Interactive {
            title: "Valid".to_owned(),
            source_iui: "text ok".to_owned(),
            fallback_md: "ok".to_owned(),
            state_snapshot: Some(json!({"blob": "x".repeat(MAX_CARD_DATA_JSON_BYTES + 1)})),
            interactive_tier: 1,
            source_session_id: None,
            source_entry_id: None,
        };
        assert!(oversized_snap.validate().is_err());
    }

    #[test]
    fn card_kind_existing_canonical_tags_0x01_through_0x08_preserved() {
        let cases: Vec<(u8, CardKind)> = vec![
            (
                1,
                CardKind::Question {
                    prompt: "P?".to_owned(),
                    choices: vec![],
                    multi_select: false,
                    allow_freeform: true,
                },
            ),
            (
                2,
                CardKind::Approval {
                    approval_id: "appr-1".to_owned(),
                    dispatch_id: "disp-1".to_owned(),
                    payload_sha256: "a".repeat(64),
                    target_peer_id: None,
                    expires_at_ms: 1_000,
                    summary: "Approve?".to_owned(),
                },
            ),
            (
                3,
                CardKind::Handoff {
                    branch: None,
                    commit: None,
                    tree: None,
                    checks: vec![],
                    summary: "Done".to_owned(),
                },
            ),
            (
                4,
                CardKind::Review {
                    target_card_id: "card-1".to_owned(),
                    verdict: ReviewOutcome::Approve,
                    findings: vec![],
                },
            ),
            (
                5,
                CardKind::Artifact {
                    title: "Doc".to_owned(),
                    media_type: "text/plain".to_owned(),
                    path: None,
                    preview: None,
                    reference: None,
                    files: vec![],
                    source_session_id: None,
                    source_entry_id: None,
                    pinned: false,
                },
            ),
            (
                6,
                CardKind::Alert {
                    severity: AlertSeverity::Info,
                    code: "INFO_1".to_owned(),
                    summary: "Notice".to_owned(),
                    details: BTreeMap::new(),
                },
            ),
            (
                7,
                CardKind::Custom {
                    type_tag: "demo.v1".to_owned(),
                    schema_version: 1,
                    body_md: "hi".to_owned(),
                    actions: vec![],
                    data_json: None,
                },
            ),
            (
                8,
                CardKind::Artifact {
                    title: "Doc".to_owned(),
                    media_type: "text/plain".to_owned(),
                    path: None,
                    preview: None,
                    reference: None,
                    files: vec![],
                    source_session_id: None,
                    source_entry_id: None,
                    pinned: true,
                },
            ),
            (9, sample_interactive_card()),
        ];

        for (expected_tag, kind) in cases {
            assert!(kind.validate().is_ok());
            let mut buf = Vec::new();
            kind.write_canonical_into(&mut buf);
            assert_eq!(
                buf[0],
                expected_tag,
                "canonical tag mismatch for {}",
                kind.kind_name()
            );
        }
    }
}
