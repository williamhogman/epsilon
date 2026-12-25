use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use epsilon_proto::{
    AlertSeverity, BoardEntry, BoardEntryKind, BoardEventKind, BoardMessage, BoardPayload,
    BoardResolution, BoardResolutionStatus, BoardThreadSummary, Card, CardChoice, CardKind,
    CardLifecycleState, CardPayload, CardResponse, CardTriageOp, DaemonEvent, DirenvMode, EntryId,
    EntryKind, MemberState, ModelConfig, PeerId, ProjectSlug, PromptMode, ResolvedBoardEntry,
    ReviewOutcome, SessionEntry, SessionId, SessionMeta, SignedJoinCert, SkillNamespace, SkillRef,
    SwarmId, SwarmMember, SwarmRoster, SwarmTreeNode, SyncEnvelope, SyncOpKind, WorkspaceMode,
};
use futures::channel::mpsc::UnboundedSender;
use serde::{Deserialize, Serialize};
use serde_json::json;

pub use crate::bus::validate_delegated_by;
use crate::bus::{JoinCertAuthorizer, OfflineSwarmSync, SignatureSigner, SignatureVerifier};
use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::scheduler::StallMonitorEntry;
use crate::seams::{Clock, RngSource, WorkspaceBackend, WorkspaceFs, WorkspaceHandle};
use crate::session_tree::SessionTree;

/// Reserved name of the primary swarm coordinator member (ADR 0007).
pub const COORDINATOR_NAME: &str = "coordinator";

/// Reserved human owner actor identity (`[D83]`).
pub const OWNER_ACTOR_NAME: &str = "user";

/// Reserved daemon/system actor identity for typed Board Events (`OPP-05`, `OPP-13`).
pub const SYSTEM_ACTOR_NAME: &str = "system";

/// Reserved broadcast mention target (`@all`).
pub const BROADCAST_TARGET_NAME: &str = "all";

/// Core reserved identities that ordinary workers must never spoof (`PR-08`).
pub const RESERVED_SYSTEM_ACTORS: &[&str] = &[
    COORDINATOR_NAME,
    BROADCAST_TARGET_NAME,
    OWNER_ACTOR_NAME,
    SYSTEM_ACTOR_NAME,
];

/// Built-in scope/skill actor slugs protected from worker spoofing (`OPP-10`, `PR-02`, ADR 0021).
///
/// Modern callers should prefer namespaced `builtin:<name>` [`SkillRef`] actors; these legacy
/// unprefixed slugs stay authorized and reserved as a `PR-02` compatibility bridge.
pub const BUILTIN_SCOPE_SKILL_ACTORS: &[&str] = &["self-reflect", "chief-of-staff"];

/// Internal `CardKind::Custom::type_tag` hosting typed [`BoardEventKind`] entries (`OPP-05`, `OPP-13`).
pub const BOARD_EVENT_TYPE_TAG: &str = "epsilon.board_event";

/// Internal `CardKind::Custom::type_tag` hosting durable [`CardTriageOp`] entries (`OPP-06`).
pub const CARD_TRIAGE_TYPE_TAG: &str = "epsilon.card_triage";

/// Internal `CardKind::Custom::type_tag` hosting post-delivery confirmation of a `CardResponse`
/// (`Recorded` -> `Resumed` ONLY after actual wake enqueue succeeds; never mutates or re-signs
/// the owner's `CardResponse` entry).
pub const CARD_DELIVERY_CONFIRM_TYPE_TAG: &str = "epsilon.card_delivery_confirm";

/// Lightweight daemon/system delivery-confirmation record folded onto an existing `CardResponse`
/// during deterministic Board/Card/Inbox projection (`PR-02` additive, never re-signs owner entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardDeliveryConfirmOp {
    pub card_id: String,
    pub response_id: String,
    pub delivery_status: epsilon_proto::CardAnswerDeliveryStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_targets: Vec<String>,
    pub confirmed_at_ms: u64,
}

/// Read-side upcast `CardKind::Custom::type_tag` for legacy `TaskCard` entries (`OPP-05`, `PR-02`).
pub const LEGACY_TASK_CARD_TYPE_TAG: &str = "legacy.task_card";

/// Canonical 5-kind Board schema (`OPP-05`, `[D80]`, `[D85]`, ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalBoardKind {
    Message,
    Card,
    CardResponse,
    Event,
    Resolve,
}

impl CanonicalBoardKind {
    pub const ALL: &'static [Self] = &[
        Self::Message,
        Self::Card,
        Self::CardResponse,
        Self::Event,
        Self::Resolve,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Card => "card",
            Self::CardResponse => "card_response",
            Self::Event => "event",
            Self::Resolve => "resolve",
        }
    }
}

impl fmt::Display for CanonicalBoardKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CanonicalBoardKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "message" | "msg" => Ok(Self::Message),
            "card" => Ok(Self::Card),
            "card_response" | "card-response" => Ok(Self::CardResponse),
            "event" => Ok(Self::Event),
            "resolve" | "resolution" => Ok(Self::Resolve),
            other => Err(format!(
                "unknown canonical board kind '{other}' (expected message, card, card_response, event, or resolve)"
            )),
        }
    }
}

/// Typed payload for canonical Board `Event` entries (`OPP-05`, `OPP-13`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardEventPayload {
    pub event_kind: BoardEventKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

/// Projected durable snooze/unsnooze triage state for a Board [`Card`] (`OPP-06`, `[D83]`, `[D85]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardTriageState {
    pub card_id: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until_ms: Option<u64>,
    #[serde(default)]
    pub wake_on_activity: bool,
    pub updated_at_ms: u64,
    /// `true` iff the card currently has an active unexpired snooze that has not been woken.
    pub is_snoozed: bool,
    /// `true` iff the latest snooze was cleared automatically by new causal activity on the card.
    #[serde(default)]
    pub woken_by_activity: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub woken_at_ms: Option<u64>,
}

/// Returns `true` iff `name` is a reserved system, owner, broadcast, Project CoS (`cos/*`), or
/// built-in skill slug that ordinary swarm workers may never claim (`OPP-10`, `PR-08`, ADR 0021).
pub fn is_reserved_system_slug(name: &str) -> bool {
    if RESERVED_SYSTEM_ACTORS.contains(&name) || BUILTIN_SCOPE_SKILL_ACTORS.contains(&name) {
        return true;
    }
    if name.to_ascii_lowercase().starts_with("cos/") {
        return true;
    }
    name.parse::<SkillRef>()
        .is_ok_and(|skill| skill.namespace == SkillNamespace::Builtin)
}

/// Returns `true` iff `name` is an authorized non-member system or built-in skill Board actor
/// (`OPP-10`, `PR-08`, ADR 0021).
///
/// NOTE: Project CoS actors (`cos/<slug>`) are intentionally NOT globally authorized here; use
/// [`is_authorized_system_actor_for_project`] so `cos/<slug>` is authorized ONLY inside project
/// `<slug>`.
pub fn is_authorized_system_actor(name: &str) -> bool {
    if matches!(name, OWNER_ACTOR_NAME | SYSTEM_ACTOR_NAME)
        || BUILTIN_SCOPE_SKILL_ACTORS.contains(&name)
    {
        return true;
    }
    name.parse::<SkillRef>()
        .is_ok_and(|skill| skill.namespace == SkillNamespace::Builtin)
}

/// Returns `true` iff `name` is an authorized system/CoS Board actor for a swarm owned by
/// `swarm_project` (`[D58]`, `PR-08`):
/// - Globally authorized system/skill actors (`user`, `system`, `chief-of-staff`, `builtin/*`).
/// - Project CoS `"cos/<slug>"` STRICTLY when `swarm_project == Some(slug)`.
pub fn is_authorized_system_actor_for_project(
    name: &str,
    swarm_project: Option<&ProjectSlug>,
) -> bool {
    if is_authorized_system_actor(name) {
        return true;
    }
    if let Some(slug) = name.strip_prefix("cos/") {
        return !slug.is_empty() && swarm_project.is_some_and(|proj| proj.as_str() == slug);
    }
    false
}

/// Returns `true` iff `payload` is an internal system meta-card (`epsilon.board_event`,
/// `epsilon.card_triage`, or `epsilon.card_delivery_confirm`) rather than a user-facing Board [`Card`].
pub fn is_internal_board_meta_card(payload: &CardPayload) -> bool {
    matches!(
        &payload.kind,
        CardKind::Custom { type_tag, .. }
            if type_tag == BOARD_EVENT_TYPE_TAG
                || type_tag == CARD_TRIAGE_TYPE_TAG
                || type_tag == CARD_DELIVERY_CONFIRM_TYPE_TAG
    )
}

/// Extract a durable [`CardDeliveryConfirmOp`] if `entry` is a system-authored post-delivery
/// confirmation meta-card (`epsilon.card_delivery_confirm`).
fn normalized_dedup_audience(to: &[String]) -> BTreeSet<String> {
    to.iter()
        .map(|target| target.trim().trim_start_matches('@').to_owned())
        .filter(|target| !target.is_empty())
        .collect()
}

fn card_kind_dedup_key(kind: &CardKind) -> (&'static str, Option<&str>) {
    match kind {
        CardKind::Question { .. } => ("question", None),
        CardKind::Approval { .. } => ("approval", None),
        CardKind::Alert { code, .. } => ("alert", Some(code.as_str())),
        CardKind::Handoff { .. } => ("handoff", None),
        CardKind::Review { .. } => ("review", None),
        CardKind::Artifact { .. } => ("artifact", None),
        CardKind::Custom { type_tag, .. } => ("custom", Some(type_tag.as_str())),
        CardKind::Interactive { .. } => ("interactive", None),
    }
}

/// Strict scoped dedup isolation predicate shared by Swarm Boards and standalone Scope Boards.
///
/// Two `Open` Cards deduplicate **if and only if**:
/// 1. Both carry the exact same `dedup_key`;
/// 2. Author authority/actor matches (`system` ONLY deduplicates against `system`; non-system
///    callers ONLY deduplicate against the same normalized `from` actor);
/// 3. `CardKind` discriminant matches (plus `code` for `Alert`, `type_tag` for `Custom`,
///    `template` for `Interactive`);
/// 4. Normalized recipient audience (`to`) set matches identically (so a coordinator-only card can
///    never suppress an `@user`-directed card, and vice versa).
pub fn card_matches_scoped_dedup(
    existing: &Card,
    dedup_key: &str,
    candidate_from: &str,
    candidate_kind: &CardKind,
    candidate_to: &[String],
) -> bool {
    if existing.state != CardLifecycleState::Open
        || existing.dedup_key.as_deref() != Some(dedup_key)
    {
        return false;
    }
    let existing_from = existing.from.trim().trim_start_matches('@');
    let cand_from = candidate_from.trim().trim_start_matches('@');
    let existing_is_system = existing_from == SYSTEM_ACTOR_NAME;
    let cand_is_system = cand_from == SYSTEM_ACTOR_NAME;
    if existing_is_system != cand_is_system {
        return false;
    }
    if !cand_is_system && existing_from != cand_from {
        return false;
    }
    if card_kind_dedup_key(&existing.kind) != card_kind_dedup_key(candidate_kind) {
        return false;
    }
    normalized_dedup_audience(&existing.to) == normalized_dedup_audience(candidate_to)
}

pub fn extract_card_delivery_confirm(entry: &BoardEntry) -> Option<CardDeliveryConfirmOp> {
    if entry.from != SYSTEM_ACTOR_NAME {
        return None;
    }
    let Some(BoardPayload::Card(card)) = &entry.payload else {
        return None;
    };
    let CardKind::Custom {
        type_tag,
        data_json: Some(val),
        ..
    } = &card.kind
    else {
        return None;
    };
    if type_tag != CARD_DELIVERY_CONFIRM_TYPE_TAG {
        return None;
    }
    serde_json::from_value(val.clone()).ok()
}

/// Extract a typed [`BoardEventPayload`] if `entry` is a canonical Board `Event` (`OPP-05`, `OPP-13`).
pub fn extract_board_event(entry: &BoardEntry) -> Option<BoardEventPayload> {
    let Some(BoardPayload::Card(card)) = &entry.payload else {
        return None;
    };
    let CardKind::Custom {
        type_tag,
        body_md,
        data_json: Some(val),
        ..
    } = &card.kind
    else {
        return None;
    };
    if type_tag != BOARD_EVENT_TYPE_TAG {
        return None;
    }
    let mut payload: BoardEventPayload = serde_json::from_value(val.clone()).ok()?;
    if payload.summary.trim().is_empty() {
        payload.summary = body_md.clone();
    }
    Some(payload)
}

/// Extract a durable [`CardTriageOp`] if `entry` is a causal `CardTriage` op (`OPP-06`).
pub fn extract_card_triage(entry: &BoardEntry) -> Option<CardTriageOp> {
    let Some(BoardPayload::Card(card)) = &entry.payload else {
        return None;
    };
    let CardKind::Custom {
        type_tag,
        data_json: Some(val),
        ..
    } = &card.kind
    else {
        return None;
    };
    if type_tag != CARD_TRIAGE_TYPE_TAG {
        return None;
    }
    let op: CardTriageOp = serde_json::from_value(val.clone()).ok()?;
    op.validate().ok()?;
    Some(op)
}

/// Classify any raw or legacy [`BoardEntry`] into the canonical 5-kind Board schema (`OPP-05`).
pub fn canonical_board_kind(entry: &BoardEntry) -> CanonicalBoardKind {
    if entry.is_resolution_op() {
        return CanonicalBoardKind::Resolve;
    }
    if extract_board_event(entry).is_some() || extract_card_triage(entry).is_some() {
        return CanonicalBoardKind::Event;
    }
    match entry.kind {
        BoardEntryKind::Message => CanonicalBoardKind::Message,
        BoardEntryKind::CardResponse => CanonicalBoardKind::CardResponse,
        BoardEntryKind::Card
        | BoardEntryKind::DecisionRequest
        | BoardEntryKind::Handoff
        | BoardEntryKind::TaskCard
        | BoardEntryKind::ReviewVerdict
        | BoardEntryKind::SystemAlert => CanonicalBoardKind::Card,
    }
}

fn non_empty_summary(primary: &str, fallback: &str) -> String {
    let trimmed = primary.trim();
    if !trimmed.is_empty() {
        trimmed.to_owned()
    } else if !fallback.trim().is_empty() {
        fallback.trim().to_owned()
    } else {
        "legacy entry".to_owned()
    }
}

fn dedup_recipients(mentions: &[String], extra: Option<&str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for m in mentions {
        let clean = m.trim().trim_start_matches('@').to_owned();
        if !clean.is_empty() && seen.insert(clean.clone()) {
            out.push(clean);
        }
    }
    if let Some(raw) = extra {
        let clean = raw.trim().trim_start_matches('@').to_owned();
        if !clean.is_empty() && seen.insert(clean.clone()) {
            out.push(clean);
        }
    }
    out
}

/// Lossless `PR-02` read-side upcast of a legacy `BoardEntryKind` (`DecisionRequest`, `Handoff`,
/// `TaskCard`, `ReviewVerdict`, `SystemAlert`) into a canonical [`CardPayload`] (`OPP-05`).
pub fn upcast_legacy_entry_to_card_payload(entry: &BoardEntry) -> Option<CardPayload> {
    if entry.is_resolution_op() {
        return None;
    }
    let entry_id = entry
        .op_id
        .clone()
        .unwrap_or_else(|| format!("seq-{}", entry.seq));
    match (&entry.kind, &entry.payload) {
        (
            BoardEntryKind::DecisionRequest,
            Some(BoardPayload::DecisionRequest {
                question,
                options,
                recommended,
                blocking,
            }),
        ) => {
            let choices = options
                .iter()
                .map(|opt| CardChoice {
                    id: opt.clone(),
                    label: opt.clone(),
                    description: recommended
                        .as_deref()
                        .filter(|rec| *rec == opt.as_str())
                        .map(|_| "recommended".to_owned()),
                })
                .collect();
            Some(CardPayload {
                title: Some(if *blocking {
                    "Blocking decision".to_owned()
                } else {
                    "Decision".to_owned()
                }),
                parent_card_id: entry.reply_to.clone(),
                to: dedup_recipients(&entry.mentions, None),
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Question {
                    prompt: non_empty_summary(question, &entry.body),
                    choices,
                    multi_select: false,
                    allow_freeform: true,
                },
            })
        }
        (BoardEntryKind::DecisionRequest, _) => Some(CardPayload {
            title: Some("Decision".to_owned()),
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, None),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Question {
                prompt: non_empty_summary(&entry.body, "decision request"),
                choices: Vec::new(),
                multi_select: false,
                allow_freeform: true,
            },
        }),
        (
            BoardEntryKind::Handoff,
            Some(BoardPayload::Handoff {
                branch,
                commit,
                tree,
                artifacts,
                next_owner,
            }),
        ) => Some(CardPayload {
            title: None,
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, next_owner.as_deref()),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Handoff {
                branch: branch.clone(),
                commit: commit.clone(),
                tree: tree.clone(),
                checks: artifacts.clone(),
                summary: non_empty_summary(&entry.body, "handoff"),
            },
        }),
        (BoardEntryKind::Handoff, _) => Some(CardPayload {
            title: None,
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, None),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Handoff {
                branch: None,
                commit: None,
                tree: None,
                checks: Vec::new(),
                summary: non_empty_summary(&entry.body, "handoff"),
            },
        }),
        (
            BoardEntryKind::TaskCard,
            Some(BoardPayload::TaskCard {
                task_id,
                title,
                owner,
                status,
                acceptance,
            }),
        ) => Some(CardPayload {
            title: Some(title.clone()),
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, owner.as_deref()),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Custom {
                type_tag: LEGACY_TASK_CARD_TYPE_TAG.to_owned(),
                schema_version: 1,
                body_md: non_empty_summary(&entry.body, title),
                actions: Vec::new(),
                data_json: Some(json!({
                    "task_id": task_id,
                    "title": title,
                    "owner": owner,
                    "status": status,
                    "acceptance": acceptance,
                })),
            },
        }),
        (BoardEntryKind::TaskCard, _) => Some(CardPayload {
            title: Some(format!("Task {entry_id}")),
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, None),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Custom {
                type_tag: LEGACY_TASK_CARD_TYPE_TAG.to_owned(),
                schema_version: 1,
                body_md: non_empty_summary(&entry.body, "task"),
                actions: Vec::new(),
                data_json: Some(json!({ "task_id": entry_id })),
            },
        }),
        (
            BoardEntryKind::ReviewVerdict,
            Some(BoardPayload::ReviewVerdict {
                outcome,
                target_commit,
                findings,
            }),
        ) => {
            let target_card_id = entry
                .reply_to
                .clone()
                .or_else(|| target_commit.clone())
                .or_else(|| entry.thread_id.clone())
                .unwrap_or(entry_id);
            Some(CardPayload {
                title: None,
                parent_card_id: entry.reply_to.clone(),
                to: dedup_recipients(&entry.mentions, None),
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Review {
                    target_card_id,
                    verdict: *outcome,
                    findings: findings.clone(),
                },
            })
        }
        (BoardEntryKind::ReviewVerdict, _) => Some(CardPayload {
            title: None,
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, None),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Review {
                target_card_id: entry
                    .reply_to
                    .clone()
                    .or_else(|| entry.thread_id.clone())
                    .unwrap_or(entry_id),
                verdict: ReviewOutcome::NoRefutation,
                findings: Vec::new(),
            },
        }),
        (
            BoardEntryKind::SystemAlert,
            Some(BoardPayload::SystemAlert {
                severity,
                code,
                details,
            }),
        ) => Some(CardPayload {
            title: Some(code.clone()),
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, None),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Alert {
                severity: *severity,
                code: code.clone(),
                summary: non_empty_summary(&entry.body, code),
                details: details.clone(),
            },
        }),
        (BoardEntryKind::SystemAlert, _) => Some(CardPayload {
            title: Some("LEGACY_ALERT".to_owned()),
            parent_card_id: entry.reply_to.clone(),
            to: dedup_recipients(&entry.mentions, None),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Alert {
                severity: AlertSeverity::Warning,
                code: "LEGACY_ALERT".to_owned(),
                summary: non_empty_summary(&entry.body, "system alert"),
                details: BTreeMap::new(),
            },
        }),
        _ => None,
    }
}

/// Read-side `PR-02` upcast of any [`BoardEntry`] onto the canonical 5-kind schema (`OPP-05`).
pub fn upcast_board_entry(entry: &BoardEntry) -> BoardEntry {
    if let Some(card_payload) = upcast_legacy_entry_to_card_payload(entry) {
        let mut upcast = entry.clone();
        upcast.kind = BoardEntryKind::Card;
        upcast.payload = Some(BoardPayload::Card(Box::new(card_payload)));
        upcast
    } else {
        entry.clone()
    }
}

/// Deterministic canonical signing payload for an Ed25519 owner-signed `CardResponse` deciding a
/// receiver-validated `CardKind::Approval` (`OPP-04`, `[D68]`, `[D70]`, `PR-01`, `PR-08`).
pub fn canonical_approval_card_response_bytes(
    swarm_id: &SwarmId,
    card_id: &str,
    approval_id: &str,
    dispatch_id: &str,
    payload_sha256: &str,
    action: &str,
    target_peer_id: Option<&PeerId>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"epsilon/approval-card-response/v1\0");
    for field in [
        swarm_id.as_str(),
        card_id,
        approval_id,
        dispatch_id,
        &payload_sha256.to_ascii_lowercase(),
        action,
        target_peer_id.map_or("", PeerId::as_str),
    ] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Sign a canonical `CardKind::Approval` response with the owner's Ed25519 key (`OPP-04`).
#[allow(clippy::too_many_arguments)]
pub fn sign_approval_card_response(
    swarm_id: &SwarmId,
    card_id: &str,
    approval_id: &str,
    dispatch_id: &str,
    payload_sha256: &str,
    action: &str,
    target_peer_id: Option<&PeerId>,
    signer: &dyn SignatureSigner,
) -> String {
    let bytes = canonical_approval_card_response_bytes(
        swarm_id,
        card_id,
        approval_id,
        dispatch_id,
        payload_sha256,
        action,
        target_peer_id,
    );
    signer.sign(&bytes)
}

/// Fail-closed Ed25519 verification of an owner-signed `CardResponse` against the node's trusted
/// Personal Mesh root/owner Ed25519 keyset (`OPP-04`, `[D68]`, `[D70]`, `PR-08`).
#[allow(clippy::too_many_arguments)]
pub fn verify_approval_card_response_signature(
    swarm_id: &SwarmId,
    card_id: &str,
    approval_id: &str,
    dispatch_id: &str,
    payload_sha256: &str,
    action: &str,
    target_peer_id: Option<&PeerId>,
    owner_pubkey_hex: &str,
    signature_hex: &str,
    authorized_owner_pubkeys: &BTreeSet<String>,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    let pubkey_norm = owner_pubkey_hex.trim().to_ascii_lowercase();
    if pubkey_norm.len() != 64
        || !pubkey_norm
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoreError::InvalidEntry(
            "owner_pubkey_hex must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if !authorized_owner_pubkeys.contains(&pubkey_norm) {
        return Err(CoreError::InvalidState(format!(
            "owner public key '{pubkey_norm}' is not an authorized Personal Mesh root/owner key"
        )));
    }
    let bytes = canonical_approval_card_response_bytes(
        swarm_id,
        card_id,
        approval_id,
        dispatch_id,
        payload_sha256,
        action,
        target_peer_id,
    );
    if !verifier.verify(&pubkey_norm, &bytes, signature_hex.trim()) {
        return Err(CoreError::InvalidState(
            "approval CardResponse failed Ed25519 owner signature verification".to_owned(),
        ));
    }
    Ok(())
}

/// Shared deterministic seam dependencies injected into `SwarmManager`.
#[derive(Clone)]
pub struct SwarmDeps {
    pub clock: Arc<dyn Clock>,
    pub rng: Arc<dyn RngSource>,
    pub fs: Arc<dyn WorkspaceFs>,
    pub workspace: Arc<dyn WorkspaceBackend>,
}

/// Configuration for creating a new durable swarm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateSwarmConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    pub title: String,
    pub base_repo_path: String,
    /// Directory in `WorkspaceFs` where `roster.json`, `board.jsonl`, and `sessions/` live.
    pub swarm_dir: String,
    pub coordinator_model: ModelConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
}

/// Request parameters for spawning one or more (sharded) swarm workers (ADR 0007, ADR 0008).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddWorkerRequest {
    /// Existing non-killed member requesting the spawn (`coordinator` or a worker adding a helper).
    pub requester: String,
    /// Base lowercase slug name; when `shards = Some(n)`, spawns `<name>-1` .. `<name>-<n>`.
    pub name: String,
    pub workspace_mode: WorkspaceMode,
    /// Optional member whose JSONL session tree (and workspace if `WorkspaceMode::Fork`) is forked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_from_member: Option<String>,
    /// Optional model override (defaults to requester's model).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelConfig>,
    /// Optional shard count `>= 1` creating `<name>-1` .. `<name>-<n>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards: Option<u32>,
    /// Initial assignment brief appended to the worker's session tree.
    pub brief: String,
    /// Auto-retire (`force = false`) after completing a clean turn with no queued work or live
    /// descendants (`PR-09`: dirty isolated worktrees are protected and stay `Waiting`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
}

/// How a board `@mention` wake-up should be delivered to the target member's `AgentLoop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeUpMode {
    /// Target was `Waiting` or `Stopped` and transitioned to `Working`.
    WakeFromSleep,
    /// Target was already `Working`; queue message as normal `follow_up`.
    QueueFollowUp,
    /// Target was already `Working` and post was urgent; inject into `steer` queue.
    QueueSteer,
}

/// Durable wake-up routing instruction generated by `SwarmManager::post_board`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeUpDelivery {
    pub member: String,
    pub session_id: SessionId,
    pub previous_state: MemberState,
    pub new_state: MemberState,
    pub delivery_mode: WakeUpMode,
    pub unread_messages: Vec<BoardMessage>,
}

/// Alert emitted when all non-killed swarm members remain `Waiting` beyond `stall_timeout_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmStallAlert {
    pub swarm_id: SwarmId,
    pub coordinator_session_id: SessionId,
    pub stalled_for_ms: u64,
    pub waiting_members: Vec<String>,
}

/// Deterministic outcome of applying one remote signed [`SyncEnvelope`] into [`SwarmManager`]
/// (`[D40]`, `[D71]`, `PR-06`, `PR-08`, ADR 0016, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedSyncOutcome {
    /// `true` iff the envelope was newly applied; `false` iff an identical `op_id` was already seen.
    pub applied: bool,
    pub op_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_message: Option<BoardMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_entry: Option<BoardEntry>,
    #[serde(default)]
    pub wake_ups: Vec<WakeUpDelivery>,
}

#[derive(Default)]
struct BoardEntryV2Fields {
    delegated_by: Option<String>,
    kind: BoardEntryKind,
    thread_id: Option<String>,
    reply_to: Option<String>,
    payload: Option<BoardPayload>,
    resolves_op_id: Option<String>,
    resolution: Option<BoardResolution>,
}

/// Pure deterministic swarm coordinator managing durable board posts, roster metadata,
/// helper ownership checks, `@mention` wake-ups, `--fork` session cloning, and `PR-09`
/// dirty worktree guards (ADR 0007, ADR 0008, PR-06, PR-09).
#[derive(Debug, Serialize, Deserialize)]
struct PersistedSwarmRoster {
    #[serde(flatten)]
    roster: SwarmRoster,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_cached_content: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    workspace_backends: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    remote_dispatched_members: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    direnv_mode: Option<DirenvMode>,
}

pub struct SwarmManager {
    deps: SwarmDeps,
    swarm_dir: String,
    roster: SwarmRoster,
    shared_cached_content: Option<String>,
    direnv_mode: Option<DirenvMode>,
    board: Vec<BoardEntry>,
    last_seq: u64,
    sync: OfflineSwarmSync,
    delivered_op_ids: BTreeMap<String, BTreeSet<String>>,
    peer_certs: BTreeMap<PeerId, SignedJoinCert>,
    workspace_handles: BTreeMap<String, WorkspaceHandle>,
    remote_dispatched_members: BTreeSet<String>,
    has_open_work: bool,
    stall_monitor: Option<StallMonitorEntry>,
    authorized_scope_actors: BTreeSet<String>,
    event_tx: Option<UnboundedSender<DaemonEvent>>,
}

fn build_stall_monitor_for_roster(roster: &SwarmRoster) -> Option<StallMonitorEntry> {
    let timeout_ms = roster.stall_timeout_ms?;
    let coord = roster.members.get(COORDINATOR_NAME)?;
    StallMonitorEntry::new(
        roster.swarm_id.clone(),
        coord.session_id.clone(),
        timeout_ms,
    )
    .ok()
}

impl SwarmManager {
    /// Create a brand-new swarm with a durable `coordinator`, empty board, and persisted `roster.json`.
    pub async fn create(deps: SwarmDeps, config: CreateSwarmConfig) -> CoreResult<Self> {
        Self::create_with_shared_cache(deps, config, None).await
    }

    /// Create a brand-new swarm with an optional shared read-only Gemini `CachedContent` prefix
    /// inherited by the coordinator and every newly added worker unless overridden (`[D29]`).
    pub async fn create_with_shared_cache(
        deps: SwarmDeps,
        mut config: CreateSwarmConfig,
        shared_cached_content: Option<String>,
    ) -> CoreResult<Self> {
        let shared_cached_content = normalize_optional_cached_content(shared_cached_content)?;
        config.coordinator_model.cached_content =
            normalize_optional_cached_content(config.coordinator_model.cached_content)?;
        if config.coordinator_model.cached_content.is_none()
            && let Some(ref shared) = shared_cached_content
        {
            config.coordinator_model.cached_content = Some(shared.clone());
        }

        let swarm_id = config
            .swarm_id
            .unwrap_or_else(|| SwarmId::from(deps.rng.next_id("swarm")));
        let swarm_dir = normalize_posix_path(&config.swarm_dir);
        let base_repo_path = normalize_posix_path(&config.base_repo_path);
        let sessions_dir = join_posix_path(&swarm_dir, "sessions");
        deps.fs.create_dir_all(&sessions_dir).await?;

        let now_ms = deps.clock.now_ms();
        let coord_session_id = SessionId::from(deps.rng.next_id("sess"));
        let coord_member = SwarmMember {
            name: COORDINATOR_NAME.to_owned(),
            session_id: coord_session_id.clone(),
            state: MemberState::Working,
            model: config.coordinator_model.clone(),
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: base_repo_path.clone(),
            branch: None,
            spawned_by: None,
            parent: None,
            depth: 0,
            last_board_seq: 0,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        };

        let mut members = BTreeMap::new();
        members.insert(COORDINATOR_NAME.to_owned(), coord_member);

        let roster = SwarmRoster {
            swarm_id: swarm_id.clone(),
            title: config.title,
            base_repo_path: base_repo_path.clone(),
            project: config.project,
            members,
            stall_timeout_ms: config.stall_timeout_ms,
            created_at_ms: now_ms,
            archived: false,
            archived_at_ms: None,
        };

        // Initialize coordinator's durable root session log.
        let mut coord_tree = SessionTree::new();
        let root_id = EntryId::from(deps.rng.next_id("ent"));
        coord_tree.append(SessionEntry {
            id: root_id.clone(),
            parent_id: None,
            ts_ms: now_ms,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: coord_session_id,
                project_key: swarm_id.as_str().to_owned(),
                workspace_path: base_repo_path.clone(),
                title: Some(format!("swarm:{} ({})", roster.title, COORDINATOR_NAME)),
                model: config.coordinator_model,
                created_at_ms: now_ms,
                head_id: Some(root_id),
                swarm_id: Some(swarm_id),
                agent_name: Some(COORDINATOR_NAME.to_owned()),
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        })?;
        let coord_session_path = Self::session_path_for(&swarm_dir, COORDINATOR_NAME);
        deps.fs
            .write_bytes(&coord_session_path, coord_tree.to_jsonl()?.as_bytes())
            .await?;

        let sync = OfflineSwarmSync::new(roster.swarm_id.clone());
        let stall_monitor = build_stall_monitor_for_roster(&roster);
        let manager = Self {
            deps,
            swarm_dir,
            roster,
            shared_cached_content,
            direnv_mode: None,
            board: Vec::new(),
            last_seq: 0,
            sync,
            delivered_op_ids: BTreeMap::new(),
            peer_certs: BTreeMap::new(),
            workspace_handles: BTreeMap::new(),
            remote_dispatched_members: BTreeSet::new(),
            has_open_work: true,
            stall_monitor,
            authorized_scope_actors: BTreeSet::new(),
            event_tx: None,
        };
        manager.persist_roster().await?;
        Ok(manager)
    }

    /// Promote an existing solo JSONL session losslessly into a brand-new swarm's `coordinator`
    /// (`[D71]`, `PR-02`, ADR 0019).
    ///
    /// Strictly validates `solo_jsonl` via [`SessionTree::from_jsonl`] and verifies a root
    /// `EntryKind::SessionMeta` BEFORE creating directories or mutating disk (`PR-02`, `PR-08`).
    /// Preserves every entry ID, `parent_id`, `head_id`, compaction node, branch summary, and
    /// tool result verbatim in `<swarm_dir>/sessions/coordinator.jsonl`.
    pub async fn promote_solo_session(
        deps: SwarmDeps,
        config: CreateSwarmConfig,
        solo_jsonl: &str,
    ) -> CoreResult<Self> {
        Self::promote_solo_session_with_shared_cache(deps, config, solo_jsonl, None).await
    }

    /// Promote an existing solo JSONL session losslessly into a brand-new swarm's `coordinator`
    /// with an optional shared read-only Gemini `CachedContent` prefix (`[D29]`, `[D71]`, `PR-02`).
    pub async fn promote_solo_session_with_shared_cache(
        deps: SwarmDeps,
        mut config: CreateSwarmConfig,
        solo_jsonl: &str,
        shared_cached_content: Option<String>,
    ) -> CoreResult<Self> {
        // 1. Validate inputs and parse the solo `SessionTree` BEFORE any filesystem mutations!
        if config.title.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "swarm title must not be empty".to_owned(),
            ));
        }
        let tree = SessionTree::from_jsonl(solo_jsonl)?;
        let branch = tree.active_branch()?;
        let root_meta = match branch.first().map(|e| &e.kind) {
            Some(EntryKind::SessionMeta(meta)) => meta.clone(),
            _ => {
                return Err(CoreError::InvalidState(
                    "solo session JSONL must start with a SessionMeta root entry".to_owned(),
                ));
            }
        };
        if root_meta.session_id.as_str().trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "solo session SessionMeta must have a non-empty session_id".to_owned(),
            ));
        }
        let canonical_jsonl = tree.to_jsonl()?;

        let shared_cached_content = normalize_optional_cached_content(shared_cached_content)?;
        config.coordinator_model.cached_content =
            normalize_optional_cached_content(config.coordinator_model.cached_content)?;
        if config.coordinator_model.cached_content.is_none()
            && let Some(ref shared) = shared_cached_content
        {
            config.coordinator_model.cached_content = Some(shared.clone());
        }

        let swarm_id = config
            .swarm_id
            .unwrap_or_else(|| SwarmId::from(deps.rng.next_id("swarm")));
        let swarm_dir = normalize_posix_path(&config.swarm_dir);
        let base_repo_path = normalize_posix_path(&config.base_repo_path);
        let roster_path = join_posix_path(&swarm_dir, "roster.json");
        if deps.fs.exists(&roster_path).await? {
            return Err(CoreError::InvalidState(format!(
                "swarm '{swarm_id}' already exists at '{roster_path}'"
            )));
        }

        // 2. Materialize durable swarm files (`sessions/coordinator.jsonl`, `board.jsonl`, `roster.json`).
        let sessions_dir = join_posix_path(&swarm_dir, "sessions");
        deps.fs.create_dir_all(&sessions_dir).await?;

        let coord_session_path = Self::session_path_for(&swarm_dir, COORDINATOR_NAME);
        deps.fs
            .write_bytes(&coord_session_path, canonical_jsonl.as_bytes())
            .await?;

        let board_path = join_posix_path(&swarm_dir, "board.jsonl");
        deps.fs.write_bytes(&board_path, b"").await?;

        let now_ms = deps.clock.now_ms();
        let coord_session_id = root_meta.session_id;
        let coord_member = SwarmMember {
            name: COORDINATOR_NAME.to_owned(),
            session_id: coord_session_id,
            state: MemberState::Working,
            model: config.coordinator_model,
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: base_repo_path.clone(),
            branch: None,
            spawned_by: None,
            parent: None,
            depth: 0,
            last_board_seq: 0,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        };

        let mut members = BTreeMap::new();
        members.insert(COORDINATOR_NAME.to_owned(), coord_member);

        let roster = SwarmRoster {
            swarm_id: swarm_id.clone(),
            title: config.title,
            base_repo_path,
            project: config.project,
            members,
            stall_timeout_ms: config.stall_timeout_ms,
            created_at_ms: now_ms,
            archived: false,
            archived_at_ms: None,
        };

        let sync = OfflineSwarmSync::new(roster.swarm_id.clone());
        let stall_monitor = build_stall_monitor_for_roster(&roster);
        let manager = Self {
            deps,
            swarm_dir,
            roster,
            shared_cached_content,
            direnv_mode: None,
            board: Vec::new(),
            last_seq: 0,
            sync,
            delivered_op_ids: BTreeMap::new(),
            peer_certs: BTreeMap::new(),
            workspace_handles: BTreeMap::new(),
            remote_dispatched_members: BTreeSet::new(),
            has_open_work: true,
            stall_monitor,
            authorized_scope_actors: BTreeSet::new(),
            event_tx: None,
        };
        manager.persist_roster().await?;
        Ok(manager)
    }

    /// Reload a durable swarm (`roster.json` + `board.jsonl`) from `WorkspaceFs` (PR-06, PR-08).
    ///
    /// Fails closed on corrupt JSON or non-monotonic board sequence numbers.
    pub async fn load(deps: SwarmDeps, swarm_dir: impl Into<String>) -> CoreResult<Self> {
        let swarm_dir = normalize_posix_path(&swarm_dir.into());
        let roster_path = join_posix_path(&swarm_dir, "roster.json");
        let roster_raw = deps.fs.read_to_string(&roster_path).await?;
        let persisted: PersistedSwarmRoster = serde_json::from_str(&roster_raw).map_err(|err| {
            CoreError::InvalidEntry(format!("corrupt swarm roster '{roster_path}': {err}"))
        })?;
        let mut roster = persisted.roster;
        backfill_hierarchy(&mut roster.members);
        let shared_cached_content =
            normalize_optional_cached_content(persisted.shared_cached_content)?;

        let board_path = join_posix_path(&swarm_dir, "board.jsonl");
        let mut board = Vec::new();
        let mut last_seq = 0u64;
        if deps.fs.exists(&board_path).await? {
            let board_raw = deps.fs.read_to_string(&board_path).await?;
            for (idx, raw_line) in board_raw.lines().enumerate() {
                let line_no = idx + 1;
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let entry: BoardEntry =
                    serde_json::from_str(trimmed).map_err(|err| CoreError::CorruptSessionLog {
                        line: line_no,
                        message: format!("corrupt board.jsonl entry: {err}"),
                    })?;
                if entry.seq <= last_seq {
                    return Err(CoreError::CorruptSessionLog {
                        line: line_no,
                        message: format!(
                            "non-monotonic board seq {} after {}",
                            entry.seq, last_seq
                        ),
                    });
                }
                if let Some(ref payload) = entry.payload
                    && payload.kind() != entry.kind
                {
                    return Err(CoreError::CorruptSessionLog {
                        line: line_no,
                        message: format!(
                            "board.jsonl entry seq {} payload kind '{}' does not match entry kind '{}'",
                            entry.seq,
                            payload.kind(),
                            entry.kind
                        ),
                    });
                }
                last_seq = entry.seq;
                board.push(entry);
            }
        }

        // Reconstruct workspace handles for active local isolated members.
        let mut workspace_handles = BTreeMap::new();
        for (name, member) in &roster.members {
            if member.state != MemberState::Killed
                && member.workspace_mode != WorkspaceMode::Inherit
                && member.host_peer.is_none()
            {
                let backend = persisted
                    .workspace_backends
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| {
                        let default_name = deps.workspace.name();
                        if default_name == "composite" {
                            "git-worktree".to_owned()
                        } else {
                            default_name.to_owned()
                        }
                    });
                workspace_handles.insert(
                    name.clone(),
                    WorkspaceHandle {
                        name: name.clone(),
                        path: member.workspace_path.clone(),
                        branch: member.branch.clone(),
                        mode: member.workspace_mode,
                        backend,
                    },
                );
            }
        }

        let mut sync = OfflineSwarmSync::new(roster.swarm_id.clone());
        let sync_log_path = join_posix_path(&swarm_dir, "sync_log.jsonl");
        if deps.fs.exists(&sync_log_path).await? {
            let sync_raw = deps.fs.read_to_string(&sync_log_path).await?;
            for (idx, raw_line) in sync_raw.lines().enumerate() {
                let line_no = idx + 1;
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let env: SyncEnvelope =
                    serde_json::from_str(trimmed).map_err(|err| CoreError::CorruptSessionLog {
                        line: line_no,
                        message: format!("corrupt sync_log.jsonl entry: {err}"),
                    })?;
                sync.reload_persisted_envelope(env).map_err(|err| {
                    CoreError::CorruptSessionLog {
                        line: line_no,
                        message: format!("invalid sync_log.jsonl entry: {err}"),
                    }
                })?;
            }
        }

        let delivered_ops_path = join_posix_path(&swarm_dir, "delivered_ops.json");
        let delivered_op_ids: BTreeMap<String, BTreeSet<String>> =
            if deps.fs.exists(&delivered_ops_path).await? {
                let raw = deps.fs.read_to_string(&delivered_ops_path).await?;
                serde_json::from_str(&raw).map_err(|err| {
                    CoreError::InvalidEntry(format!(
                        "corrupt delivered_ops.json '{delivered_ops_path}': {err}"
                    ))
                })?
            } else {
                BTreeMap::new()
            };

        let remote_dispatched_members: BTreeSet<String> = persisted
            .remote_dispatched_members
            .into_iter()
            .filter(|name| {
                roster
                    .members
                    .get(name)
                    .is_some_and(|m| m.state != MemberState::Killed && m.host_peer.is_none())
            })
            .collect();

        let stall_monitor = build_stall_monitor_for_roster(&roster);
        let mut manager = Self {
            deps,
            swarm_dir,
            roster,
            shared_cached_content,
            direnv_mode: persisted.direnv_mode,
            board,
            last_seq,
            sync,
            delivered_op_ids,
            peer_certs: BTreeMap::new(),
            workspace_handles,
            remote_dispatched_members,
            has_open_work: true,
            stall_monitor,
            authorized_scope_actors: BTreeSet::new(),
            event_tx: None,
        };
        manager.refresh_stall_timer();
        Ok(manager)
    }

    /// Optional swarm-level `direnv` mode override persisted in `roster.json`.
    pub fn direnv_mode(&self) -> Option<DirenvMode> {
        self.direnv_mode
    }

    /// Update and durably persist the swarm-level `direnv` mode override.
    pub async fn set_direnv_mode(&mut self, mode: Option<DirenvMode>) -> CoreResult<()> {
        self.direnv_mode = mode;
        self.persist_roster().await
    }

    pub fn set_event_sink(&mut self, tx: Option<UnboundedSender<DaemonEvent>>) {
        self.event_tx = tx;
    }

    pub fn swarm_id(&self) -> &SwarmId {
        &self.roster.swarm_id
    }

    pub fn swarm_dir(&self) -> &str {
        &self.swarm_dir
    }

    pub fn roster(&self) -> &SwarmRoster {
        &self.roster
    }

    /// Optional shared read-only Gemini `CachedContent` prefix configured for this swarm (`[D29]`).
    pub fn shared_cached_content(&self) -> Option<&str> {
        self.shared_cached_content.as_deref()
    }

    pub fn member(&self, name: &str) -> Option<&SwarmMember> {
        self.roster.members.get(name)
    }

    pub fn member_session_path(&self, name: &str) -> String {
        Self::session_path_for(&self.swarm_dir, name)
    }

    pub fn last_board_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn workspace_handle(&self, name: &str) -> Option<&WorkspaceHandle> {
        self.workspace_handles.get(name)
    }

    /// Resolve the spawning parent member's current git branch ref (if any) so `PR-09`
    /// dirty-worktree checks treat commits merged into a live parent Director branch as merged
    /// in addition to `main` (Card #166).
    pub fn parent_merged_refs(&self, target: &str) -> Vec<String> {
        let Some(target_member) = self.roster.members.get(target) else {
            return Vec::new();
        };
        let Some(parent_name) = target_member.spawned_by.as_deref() else {
            return Vec::new();
        };
        if parent_name == target {
            return Vec::new();
        }
        let Some(parent_member) = self.roster.members.get(parent_name) else {
            return Vec::new();
        };
        if parent_member.state == MemberState::Killed {
            return Vec::new();
        }
        let parent_branch = self
            .workspace_handles
            .get(parent_name)
            .and_then(|h| h.branch.as_deref())
            .or(parent_member.branch.as_deref());
        let Some(branch) = parent_branch else {
            return Vec::new();
        };
        let target_branch = self
            .workspace_handles
            .get(target)
            .and_then(|h| h.branch.as_deref())
            .or(target_member.branch.as_deref());
        if branch.is_empty() || target_branch == Some(branch) {
            return Vec::new();
        }
        vec![branch.to_owned()]
    }

    /// Return all active local members that were spawned via inbound remote dispatch (`[D68]`).
    pub fn remote_dispatched_members(&self) -> &BTreeSet<String> {
        &self.remote_dispatched_members
    }

    /// Durably mark an active local worker as remote-dispatched so `max_concurrent_remote_workers`
    /// remains accurately enforced across daemon restarts (`[D68]`, ADR 0019).
    pub async fn mark_member_remote_dispatched(&mut self, name: &str) -> CoreResult<()> {
        let member = self
            .roster
            .members
            .get(name)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{name}'")))?;
        if member.host_peer.is_some() {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{name}' is a remote proxy, not a locally hosted remote-dispatched worker"
            )));
        }
        if member.state != MemberState::Killed {
            self.remote_dispatched_members.insert(name.to_owned());
            self.persist_roster().await?;
        }
        Ok(())
    }

    pub fn set_open_work(&mut self, has_open_work: bool) {
        self.has_open_work = has_open_work;
        if has_open_work {
            self.notify_stall_activity();
        }
        self.refresh_stall_timer();
    }

    /// Grant an external scope/skill actor capability to post to this swarm's Board (`OPP-10`).
    pub fn authorize_scope_actor(&mut self, actor: impl Into<String>) -> CoreResult<()> {
        let actor = actor.into();
        let trimmed = actor.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::InvalidEntry(
                "authorized scope actor must be non-empty without whitespace or control chars"
                    .to_owned(),
            ));
        }
        self.authorized_scope_actors.insert(trimmed.to_owned());
        Ok(())
    }

    /// Revoke a previously granted external scope/skill actor capability (`OPP-10`).
    pub fn revoke_scope_actor(&mut self, actor: &str) -> bool {
        self.authorized_scope_actors.remove(actor)
    }

    /// Return `true` iff `actor` is authorized to post to this swarm's Board.
    pub fn can_post_to_board(&self, actor: &str) -> bool {
        self.validate_local_board_sender(actor).is_ok()
    }

    /// Return `true` iff the swarm currently has an open `@user`-blocking `Question` or `Approval`
    /// Card (`INV-W6` human-input exemption: a swarm legitimately waiting on owner input/approval
    /// is NOT stalled and MUST NOT false-positive escalate).
    pub fn has_open_user_blocking_card(&self) -> bool {
        let now_ms = self.deps.clock.now_ms();
        self.project_cards(now_ms).into_iter().any(|card| {
            card.state == CardLifecycleState::Open
                && match card.kind {
                    CardKind::Approval { .. } => true,
                    CardKind::Question { .. } => {
                        card.to.iter().any(|target| target == OWNER_ACTOR_NAME)
                    }
                    _ => false,
                }
        })
    }

    /// Return `true` iff any live (non-killed) member has an `AgentDisposition` blocked on human
    /// input, approval, or budget (`INV-W6`).
    pub fn has_blocked_human_or_budget_member(&self) -> bool {
        self.roster.members.values().any(|member| {
            member.state != MemberState::Killed
                && member
                    .disposition
                    .as_ref()
                    .is_some_and(epsilon_proto::AgentDisposition::is_blocked_human_or_budget)
        })
    }

    /// Return `true` iff this swarm is exempt from stall detection/escalation (`INV-W6`):
    /// archived, waiting on an open `@user` Question/Approval Card, or blocked on human/budget.
    pub fn is_stall_exempt(&self) -> bool {
        self.roster.archived
            || self.has_open_user_blocking_card()
            || self.has_blocked_human_or_budget_member()
    }

    /// Return `true` iff this swarm has genuine evidence of unresolved work warranting 2nd-tier
    /// `@user` stall escalation (rather than merely having an unstarted/inactive roster member
    /// with zero tasks, cards, faults, barriers, or board work).
    ///
    /// Returns `false` whenever [`Self::is_stall_exempt`] holds.
    pub fn has_unresolved_work_for_escalation(&self) -> bool {
        if self.is_stall_exempt() {
            return false;
        }
        let now_ms = self.deps.clock.now_ms();
        // 1. Any open non-user-blocking, non-stall Card (e.g. open handoff, task, review, or alert).
        let has_open_work_card = self.project_cards(now_ms).into_iter().any(|card| {
            card.state == CardLifecycleState::Open
                && !card
                    .dedup_key
                    .as_deref()
                    .is_some_and(|k| k.starts_with("stall:"))
        });
        if has_open_work_card {
            return true;
        }
        // 2. Any live non-killed member with unacked faults, non-human/budget block, or actual
        //    non-coordinator dispatch (`dispatch_epoch > 0`).
        let has_member_work = self.roster.members.iter().any(|(name, member)| {
            if member.state == MemberState::Killed {
                return false;
            }
            if member.fault_counters.fault_epoch > member.fault_counters.fault_acked_epoch {
                return true;
            }
            if let Some(ref disp) = member.disposition
                && (matches!(disp, epsilon_proto::AgentDisposition::Faulted { .. })
                    || (matches!(disp, epsilon_proto::AgentDisposition::Blocked { .. })
                        && !disp.is_blocked_human_or_budget()))
            {
                return true;
            }
            name != COORDINATOR_NAME && member.dispatch_epoch > 0
        });
        if has_member_work {
            return true;
        }
        // 3. Any non-system, non-meta Board entry indicating real work posted on the swarm Board.
        self.canonical_board_entries().iter().any(|entry| {
            if entry.from == SYSTEM_ACTOR_NAME {
                return false;
            }
            !matches!(
                &entry.payload,
                Some(BoardPayload::Card(card)) if is_internal_board_meta_card(card)
            )
        })
    }

    /// Single-source-of-truth `(all_waiting, has_active_workers)` readiness calculation shared
    /// between `SwarmManager::check_stall` and `DaemonState::sync_swarm_stall_status` (`OPP-13`).
    ///
    /// Matches `CoordinatorStallGuard`'s `INV-W6` exemption: returns `(false, false)` when
    /// [`Self::is_stall_exempt`] holds.
    pub fn stall_readiness(&self) -> (bool, bool) {
        if self.is_stall_exempt() {
            return (false, false);
        }
        let mut has_active_workers = false;
        let mut all_waiting = true;
        for (name, member) in &self.roster.members {
            if member.state == MemberState::Killed {
                continue;
            }
            if name != COORDINATOR_NAME
                && matches!(member.state, MemberState::Working | MemberState::Waiting)
            {
                has_active_workers = true;
            }
            if member.state != MemberState::Waiting {
                all_waiting = false;
            }
        }
        (has_active_workers && all_waiting, has_active_workers)
    }

    /// Inspect the embedded unified [`StallMonitorEntry`], if `stall_timeout_ms` is configured.
    pub fn stall_monitor(&self) -> Option<&StallMonitorEntry> {
        self.stall_monitor.as_ref()
    }

    fn notify_stall_activity(&mut self) {
        if let Some(ref mut mon) = self.stall_monitor {
            mon.notify_activity();
        }
    }

    /// Build a deterministic, cycle-safe hierarchical agent tree rooted at `coordinator`
    /// (`PR-01`, `[D45]`, ADR 0014).
    pub fn build_tree(&self) -> SwarmTreeNode {
        let children_by_parent = self.children_by_parent_map();
        let mut visited = BTreeSet::new();

        let mut root = if let Some(coord) = self.roster.members.get(COORDINATOR_NAME) {
            build_tree_node_recursive(
                coord,
                &self.roster.members,
                &children_by_parent,
                &mut visited,
            )
        } else {
            SwarmTreeNode {
                name: COORDINATOR_NAME.to_owned(),
                parent: None,
                depth: 0,
                state: MemberState::Stopped,
                model: String::new(),
                workspace_mode: WorkspaceMode::Inherit,
                branch: None,
                session_id: SessionId::from("missing-coordinator"),
                children: Vec::new(),
            }
        };

        // Attach any orphan/cyclic members not reachable from coordinator so none are silently dropped.
        for (name, member) in &self.roster.members {
            if !visited.contains(name) {
                root.children.push(build_tree_node_recursive(
                    member,
                    &self.roster.members,
                    &children_by_parent,
                    &mut visited,
                ));
            }
        }
        root
    }

    /// Return all strict descendants of `name` in cycle-safe post-order (deepest children first,
    /// direct children last, excluding `name` itself) (`PR-01`, `[D45]`, ADR 0014).
    pub fn descendants_postorder(&self, name: &str) -> CoreResult<Vec<String>> {
        if !self.roster.members.contains_key(name) {
            return Err(CoreError::NotFound(format!("swarm member '{name}'")));
        }
        let children_by_parent = self.children_by_parent_map();
        let mut visited = BTreeSet::new();
        visited.insert(name.to_owned());
        let mut out = Vec::new();
        if let Some(children) = children_by_parent.get(name) {
            for child in children {
                visit_postorder(child, &children_by_parent, &mut visited, &mut out);
            }
        }
        Ok(out)
    }

    /// Return the full subtree rooted at `name` in cycle-safe post-order (children before parents,
    /// with `name` last).
    pub fn subtree_postorder(&self, name: &str) -> CoreResult<Vec<String>> {
        let mut nodes = self.descendants_postorder(name)?;
        nodes.push(name.to_owned());
        Ok(nodes)
    }

    /// Return `true` iff `name` has at least one strict descendant in the swarm roster whose
    /// state is not `MemberState::Killed`.
    pub fn has_live_descendants(&self, name: &str) -> bool {
        self.descendants_postorder(name)
            .map(|descs| {
                descs.into_iter().any(|desc_name| {
                    self.roster
                        .members
                        .get(&desc_name)
                        .is_some_and(|m| m.state != MemberState::Killed)
                })
            })
            .unwrap_or(false)
    }

    /// Return `true` iff `ancestor` is a strict ancestor of `member` in the delegation tree
    /// (cycle-safe via visited `BTreeSet`).
    pub fn is_strict_ancestor(&self, ancestor: &str, member: &str) -> bool {
        if ancestor == member {
            return false;
        }
        let mut visited = BTreeSet::new();
        visited.insert(member.to_owned());
        let mut cur = self
            .roster
            .members
            .get(member)
            .and_then(|m| m.parent.as_deref().or(m.spawned_by.as_deref()))
            .map(str::to_owned);
        while let Some(parent_name) = cur {
            if parent_name == ancestor {
                return true;
            }
            if !visited.insert(parent_name.clone()) {
                return false;
            }
            cur = self
                .roster
                .members
                .get(&parent_name)
                .and_then(|m| m.parent.as_deref().or(m.spawned_by.as_deref()))
                .map(str::to_owned);
        }
        false
    }

    fn children_by_parent_map(&self) -> BTreeMap<String, Vec<String>> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, member) in &self.roster.members {
            if name == COORDINATOR_NAME {
                continue;
            }
            if let Some(parent) = member.parent.as_deref().or(member.spawned_by.as_deref()) {
                map.entry(parent.to_owned()).or_default().push(name.clone());
            }
        }
        map
    }

    /// Spawn one named worker or a sharded group `<name>-1` .. `<name>-<n>` (`PR-06`, ADR 0007).
    pub async fn add_worker(&mut self, req: AddWorkerRequest) -> CoreResult<Vec<SwarmMember>> {
        self.add_worker_with_cache_override(req, None, true).await
    }

    /// Spawn one named worker or a sharded group with an optional explicit `cached_content`
    /// override (`None` inherits the swarm's `shared_cached_content`, `Some(None)` explicitly
    /// clears `cached_content`, `Some(Some(name))` overrides with `name`, `[D29]`) and whether
    /// an initial turn is being started (`start_turn == false` leaves the worker in `Waiting`).
    pub async fn add_worker_with_cache_override(
        &mut self,
        req: AddWorkerRequest,
        cached_content_override: Option<Option<String>>,
        start_turn: bool,
    ) -> CoreResult<Vec<SwarmMember>> {
        let requester_member = self
            .roster
            .members
            .get(&req.requester)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{}'", req.requester)))?
            .clone();
        if requester_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{}' cannot spawn workers",
                req.requester
            )));
        }

        validate_member_slug(&req.name)?;

        let names: Vec<String> = match req.shards {
            None => vec![req.name.clone()],
            Some(0) => {
                return Err(CoreError::InvalidEntry(
                    "shard count must be at least 1".to_owned(),
                ));
            }
            Some(count) => (1..=count)
                .map(|idx| format!("{}-{idx}", req.name))
                .collect(),
        };

        // Fail closed before mutating if any target name already exists or fork source is invalid.
        for worker_name in &names {
            if self.roster.members.contains_key(worker_name) {
                return Err(CoreError::InvalidState(format!(
                    "swarm member '{worker_name}' already exists"
                )));
            }
        }

        let fork_source_tree = if let Some(ref src_name) = req.fork_from_member {
            if !self.roster.members.contains_key(src_name) {
                return Err(CoreError::NotFound(format!(
                    "fork source member '{src_name}'"
                )));
            }
            let src_path = self.member_session_path(src_name);
            let raw = self.deps.fs.read_to_string(&src_path).await?;
            Some(SessionTree::from_jsonl(&raw)?)
        } else {
            None
        };

        let mut model = req.model.unwrap_or(requester_member.model);
        if req.ephemeral && model.persistent_mode {
            return Err(CoreError::InvalidState(
                "ephemeral and persistent_mode are mutually exclusive".to_owned(),
            ));
        }
        model.cached_content = normalize_optional_cached_content(model.cached_content)?;
        match cached_content_override {
            Some(Some(explicit)) => {
                model.cached_content = normalize_optional_cached_content(Some(explicit))?;
            }
            Some(None) => {
                model.cached_content = None;
            }
            None => {
                if model.cached_content.is_none()
                    && let Some(ref shared) = self.shared_cached_content
                {
                    model.cached_content = Some(shared.clone());
                }
            }
        }
        if matches!(
            req.workspace_mode,
            WorkspaceMode::None | WorkspaceMode::Isolated
        ) {
            return Err(CoreError::InvalidState(format!(
                "workspace mode '{:?}' is not yet provisioned by SwarmManager (planned for ADR 0021 Wave 2)",
                req.workspace_mode
            )));
        }

        // Stage every shard locally before mutating `self.roster.members`, `self.workspace_handles`,
        // or emitting events so a mid-batch failure (e.g. branch collision on shard N) rolls back
        // all earlier shards' worktrees, branches, and session JSONL files with zero orphans.
        struct StagedWorker {
            name: String,
            handle: Option<WorkspaceHandle>,
            session_path: Option<String>,
            member: Option<SwarmMember>,
        }

        let mut staged: Vec<StagedWorker> = Vec::with_capacity(names.len());

        for worker_name in names {
            // 1. Provision isolated or inherited workspace via WorkspaceBackend.
            let handle_res = match req.workspace_mode {
                WorkspaceMode::Fork => {
                    let source_key = req.fork_from_member.as_deref().unwrap_or(&req.requester);
                    if let Some(src_handle) = self.workspace_handles.get(source_key).cloned() {
                        self.deps.workspace.fork(&src_handle, &worker_name).await
                    } else {
                        self.deps
                            .workspace
                            .create(
                                &self.roster.base_repo_path,
                                &worker_name,
                                WorkspaceMode::Fork,
                            )
                            .await
                    }
                }
                WorkspaceMode::Inherit => {
                    self.deps
                        .workspace
                        .create(
                            &requester_member.workspace_path,
                            &worker_name,
                            WorkspaceMode::Inherit,
                        )
                        .await
                }
                WorkspaceMode::Worktree => {
                    self.deps
                        .workspace
                        .create(
                            &self.roster.base_repo_path,
                            &worker_name,
                            WorkspaceMode::Worktree,
                        )
                        .await
                }
                WorkspaceMode::None | WorkspaceMode::Isolated => unreachable!(),
            };
            let handle = match handle_res {
                Ok(h) => h,
                Err(err) => {
                    for prev in staged.into_iter().rev() {
                        if let Some(path) = prev.session_path {
                            let _ = self.deps.fs.remove_file(&path).await;
                        }
                        if let Some(prev_handle) = prev.handle {
                            let _ = self.deps.workspace.remove(&prev_handle, true).await;
                        }
                    }
                    return Err(err);
                }
            };

            staged.push(StagedWorker {
                name: worker_name.clone(),
                handle: (req.workspace_mode != WorkspaceMode::Inherit).then_some(handle.clone()),
                session_path: None,
                member: None,
            });

            let session_id = SessionId::from(self.deps.rng.next_id("sess"));
            let now_ms = self.deps.clock.now_ms();

            // 2. Initialize or fork the worker's durable JSONL session tree.
            let tree_res = if let Some(ref source_tree) = fork_source_tree {
                self.clone_session_tree_for_fork(
                    source_tree,
                    &session_id,
                    &worker_name,
                    &handle.path,
                    &model,
                    &req.brief,
                    now_ms,
                )
            } else {
                self.build_fresh_worker_tree(
                    &session_id,
                    &worker_name,
                    &handle.path,
                    &model,
                    &req.brief,
                    now_ms,
                )
            };
            let jsonl_res = tree_res.and_then(|tree| tree.to_jsonl());
            let jsonl = match jsonl_res {
                Ok(j) => j,
                Err(err) => {
                    for prev in staged.into_iter().rev() {
                        if let Some(path) = prev.session_path {
                            let _ = self.deps.fs.remove_file(&path).await;
                        }
                        if let Some(prev_handle) = prev.handle {
                            let _ = self.deps.workspace.remove(&prev_handle, true).await;
                        }
                    }
                    return Err(err);
                }
            };

            let session_path = self.member_session_path(&worker_name);
            if let Err(err) = self
                .deps
                .fs
                .write_bytes(&session_path, jsonl.as_bytes())
                .await
            {
                let _ = self.deps.fs.remove_file(&session_path).await;
                for prev in staged.into_iter().rev() {
                    if let Some(path) = prev.session_path {
                        let _ = self.deps.fs.remove_file(&path).await;
                    }
                    if let Some(prev_handle) = prev.handle {
                        let _ = self.deps.workspace.remove(&prev_handle, true).await;
                    }
                }
                return Err(err);
            }

            let initial_state = if !start_turn || req.brief.trim().is_empty() {
                MemberState::Waiting
            } else {
                MemberState::Working
            };

            let member = SwarmMember {
                name: worker_name,
                session_id,
                state: initial_state,
                model: model.clone(),
                workspace_mode: req.workspace_mode,
                workspace_path: handle.path.clone(),
                branch: handle.branch.clone(),
                spawned_by: Some(req.requester.clone()),
                parent: Some(req.requester.clone()),
                depth: requester_member.depth.saturating_add(1),
                last_board_seq: self.last_seq,
                host_peer: None,
                ephemeral: req.ephemeral,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            };

            if let Some(last) = staged.last_mut() {
                last.session_path = Some(session_path);
                last.member = Some(member);
            }
        }

        // All shards succeeded on disk: publish into live state and persist roster atomically.
        // If `persist_roster` fails, revert live state and roll back all provisioned artifacts.
        let mut inserted_names = Vec::with_capacity(staged.len());
        for entry in &staged {
            if let Some(ref handle) = entry.handle {
                self.workspace_handles
                    .insert(entry.name.clone(), handle.clone());
            }
            if let Some(ref member) = entry.member {
                self.roster
                    .members
                    .insert(entry.name.clone(), member.clone());
            }
            inserted_names.push(entry.name.clone());
        }

        if let Err(err) = self.persist_roster().await {
            for name in &inserted_names {
                self.roster.members.remove(name);
                self.workspace_handles.remove(name);
            }
            for prev in staged.into_iter().rev() {
                if let Some(path) = prev.session_path {
                    let _ = self.deps.fs.remove_file(&path).await;
                }
                if let Some(prev_handle) = prev.handle {
                    let _ = self.deps.workspace.remove(&prev_handle, true).await;
                }
            }
            return Err(err);
        }

        let mut spawned = Vec::with_capacity(staged.len());
        for entry in staged {
            if let Some(member) = entry.member {
                self.emit(DaemonEvent::MemberStateChanged {
                    swarm_id: self.roster.swarm_id.clone(),
                    member: member.name.clone(),
                    state: member.state,
                });
                spawned.push(member);
            }
        }

        self.notify_stall_activity();
        self.refresh_stall_timer();
        Ok(spawned)
    }

    /// Roll back newly added workers (for example when post-add sandbox seeding or binding fails)
    /// so zero orphan members, worktrees, branches, or session JSONL files remain (`BOX-08`,
    /// `WS-02`).
    pub async fn rollback_added_workers(&mut self, names: &[String]) -> CoreResult<()> {
        for name in names.iter().rev() {
            self.roster.members.remove(name);
            let session_path = self.member_session_path(name);
            let _ = self.deps.fs.remove_file(&session_path).await;
            if let Some(handle) = self.workspace_handles.remove(name) {
                let _ = self.deps.workspace.remove(&handle, true).await;
            }
        }
        self.persist_roster().await?;
        self.refresh_stall_timer();
        Ok(())
    }

    /// Register a remote proxy worker hosted on `host_peer` in `roster.json` without creating a
    /// local git worktree or local `AgentLoop` session file (`[D68]`, ADR 0019).
    #[allow(clippy::too_many_arguments)]
    pub async fn register_remote_proxy_member(
        &mut self,
        requester: &str,
        member_name: impl Into<String>,
        host_peer: PeerId,
        workspace_mode: WorkspaceMode,
        model: Option<ModelConfig>,
        initial_state: MemberState,
        remote_session_id: Option<SessionId>,
    ) -> CoreResult<SwarmMember> {
        let member_name = member_name.into();
        validate_member_slug(&member_name)?;
        if member_name == COORDINATOR_NAME {
            return Err(CoreError::InvalidEntry(
                "remote proxy member cannot use reserved name 'coordinator'".to_owned(),
            ));
        }
        PeerId::parse(host_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        if !matches!(
            workspace_mode,
            WorkspaceMode::Worktree | WorkspaceMode::Fork
        ) {
            return Err(CoreError::InvalidState(format!(
                "remote proxy member '{member_name}' requires isolated workspace_mode (worktree or fork)"
            )));
        }
        let requester_member = self
            .roster
            .members
            .get(requester)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{requester}'")))?
            .clone();
        if requester_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{requester}' cannot spawn remote workers"
            )));
        }
        if self.roster.members.contains_key(&member_name) {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{member_name}' already exists"
            )));
        }

        let session_id = remote_session_id
            .unwrap_or_else(|| SessionId::from(self.deps.rng.next_id("remote-sess")));
        let resolved_model = model.unwrap_or_else(|| requester_member.model.clone());
        let project_label = self
            .roster
            .project
            .as_ref()
            .map_or("_", ProjectSlug::as_str);
        let member = SwarmMember {
            name: member_name.clone(),
            session_id,
            state: initial_state,
            model: resolved_model,
            workspace_mode,
            workspace_path: format!("remote://{host_peer}/{project_label}/{member_name}"),
            branch: None,
            spawned_by: Some(requester.to_owned()),
            parent: Some(requester.to_owned()),
            depth: requester_member.depth.saturating_add(1),
            last_board_seq: self.last_seq,
            host_peer: Some(host_peer),
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        };

        self.roster
            .members
            .insert(member_name.clone(), member.clone());
        self.emit(DaemonEvent::MemberStateChanged {
            swarm_id: self.roster.swarm_id.clone(),
            member: member_name,
            state: initial_state,
        });
        self.notify_stall_activity();
        self.refresh_stall_timer();
        self.persist_roster().await?;
        Ok(member)
    }

    /// Update a remote proxy member's reconciled session ID and lifecycle state after receiving a
    /// verified `DispatchAck` from its `host_peer`.
    pub async fn update_remote_proxy_member(
        &mut self,
        member_name: &str,
        remote_session_id: Option<SessionId>,
        state: MemberState,
    ) -> CoreResult<SwarmMember> {
        let updated = {
            let member = self
                .roster
                .members
                .get_mut(member_name)
                .ok_or_else(|| CoreError::NotFound(format!("swarm member '{member_name}'")))?;
            if member.host_peer.is_none() {
                return Err(CoreError::InvalidState(format!(
                    "swarm member '{member_name}' is not a remote proxy member"
                )));
            }
            if let Some(sid) = remote_session_id {
                member.session_id = sid;
            }
            member.state = state;
            member.clone()
        };
        self.emit(DaemonEvent::MemberStateChanged {
            swarm_id: self.roster.swarm_id.clone(),
            member: member_name.to_owned(),
            state,
        });
        self.persist_roster().await?;
        Ok(updated)
    }

    /// Mark an already-terminated remote proxy worker as `Killed` in `roster.json` without
    /// touching local workspaces (`[D68]`, `PR-09`, ADR 0019).
    pub async fn mark_remote_member_killed(
        &mut self,
        requester: &str,
        target: &str,
    ) -> CoreResult<SwarmMember> {
        if target == COORDINATOR_NAME {
            return Err(CoreError::InvalidState(
                "cannot kill the swarm coordinator".to_owned(),
            ));
        }
        let req_member = self
            .roster
            .members
            .get(requester)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{requester}'")))?;
        if req_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{requester}' cannot kill other workers"
            )));
        }
        let target_member = self
            .roster
            .members
            .get(target)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?
            .clone();
        if target_member.host_peer.is_none() {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{target}' is a local member, not a remote proxy member"
            )));
        }
        if target_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{target}' is already killed"
            )));
        }
        if requester != COORDINATOR_NAME && target_member.spawned_by.as_deref() != Some(requester) {
            return Err(CoreError::InvalidState(format!(
                "worker '{requester}' may only kill helpers it added (not '{target}')"
            )));
        }

        let killed_member = {
            let member = self
                .roster
                .members
                .get_mut(target)
                .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?;
            member.state = MemberState::Killed;
            member.clone()
        };
        self.emit(DaemonEvent::MemberStateChanged {
            swarm_id: self.roster.swarm_id.clone(),
            member: target.to_owned(),
            state: MemberState::Killed,
        });
        self.notify_stall_activity();
        self.refresh_stall_timer();
        self.persist_roster().await?;
        Ok(killed_member)
    }

    /// Update a member's model configuration (coordinator may update any; workers may update
    /// themselves or helpers they spawned).
    pub async fn set_member_model(
        &mut self,
        requester: &str,
        target: &str,
        mut model: ModelConfig,
    ) -> CoreResult<SwarmMember> {
        model.cached_content = normalize_optional_cached_content(model.cached_content)?;
        let req_member = self
            .roster
            .members
            .get(requester)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{requester}'")))?;
        if req_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{requester}' cannot change models"
            )));
        }

        let target_member = self
            .roster
            .members
            .get(target)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?;
        if target_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "cannot change model of killed member '{target}'"
            )));
        }
        if requester != COORDINATOR_NAME
            && requester != target
            && target_member.spawned_by.as_deref() != Some(requester)
        {
            return Err(CoreError::InvalidState(format!(
                "worker '{requester}' may only update model for itself or helpers it added"
            )));
        }
        if target_member.ephemeral && model.persistent_mode {
            return Err(CoreError::InvalidState(format!(
                "ephemeral worker '{target}' cannot enable persistent_mode"
            )));
        }

        // Persist ModelChange durably in the member's session log before mutating roster so
        // reviving a Stopped member reloads the updated model.
        let session_path = self.member_session_path(target);
        let raw = self.deps.fs.read_to_string(&session_path).await?;
        let tree = SessionTree::from_jsonl(&raw)?;
        let entry = SessionEntry {
            id: EntryId::from(self.deps.rng.next_id("ent")),
            parent_id: tree.head_id().cloned(),
            ts_ms: self.deps.clock.now_ms(),
            kind: EntryKind::ModelChange {
                model: model.clone(),
            },
            idempotency_key: None,
        };
        tree.validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.deps.fs.append_line(&session_path, &line).await?;

        let updated = {
            let member = self
                .roster
                .members
                .get_mut(target)
                .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?;
            member.model = model;
            member.clone()
        };
        self.persist_roster().await?;
        Ok(updated)
    }

    /// Kill a swarm worker, enforcing helper ownership (ADR 0007) and uncommitted-work safety
    /// via `WorkspaceBackend::is_dirty` unless `force = true` (`PR-09`, ADR 0008).
    pub async fn kill_worker(
        &mut self,
        requester: &str,
        target: &str,
        force: bool,
    ) -> CoreResult<SwarmMember> {
        if target == COORDINATOR_NAME {
            return Err(CoreError::InvalidState(
                "cannot kill the swarm coordinator".to_owned(),
            ));
        }
        let req_member = self
            .roster
            .members
            .get(requester)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{requester}'")))?;
        if req_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{requester}' cannot kill other workers"
            )));
        }

        let target_member = self
            .roster
            .members
            .get(target)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?
            .clone();
        if target_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{target}' is already killed"
            )));
        }

        // Helper ownership check (ADR 0007): workers may kill ONLY helpers they added.
        if requester != COORDINATOR_NAME && target_member.spawned_by.as_deref() != Some(requester) {
            return Err(CoreError::InvalidState(format!(
                "worker '{requester}' may only kill helpers it added (not '{target}')"
            )));
        }
        if target_member.host_peer.is_some() {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{target}' is a remote proxy member; kill via remote dispatch and mark_remote_member_killed"
            )));
        }

        // PR-09 uncommitted-work guard on isolated worktrees/forks before any state mutation.
        if target_member.workspace_mode != WorkspaceMode::Inherit {
            let handle = self
                .workspace_handles
                .get(target)
                .cloned()
                .unwrap_or_else(|| WorkspaceHandle {
                    name: target.to_owned(),
                    path: target_member.workspace_path.clone(),
                    branch: target_member.branch.clone(),
                    mode: target_member.workspace_mode,
                    backend: self.deps.workspace.name().to_owned(),
                });

            let extra_merged_refs = self.parent_merged_refs(target);
            if !force {
                let dirty = self
                    .deps
                    .workspace
                    .is_dirty_with_merged_refs(&handle, &extra_merged_refs)
                    .await?;
                if dirty.has_uncommitted_work() {
                    return Err(CoreError::DirtyWorkspace {
                        path: handle.path,
                        reason: format!(
                            "{} uncommitted file(s), {} unmerged commit(s)",
                            dirty.uncommitted_files.len(),
                            dirty.unmerged_commits
                        ),
                    });
                }
            }

            self.deps
                .workspace
                .remove_with_merged_refs(&handle, force, &extra_merged_refs)
                .await?;
            self.workspace_handles.remove(target);
        }
        self.remote_dispatched_members.remove(target);

        let killed_member = {
            let member = self
                .roster
                .members
                .get_mut(target)
                .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?;
            member.state = MemberState::Killed;
            member.clone()
        };

        self.emit(DaemonEvent::MemberStateChanged {
            swarm_id: self.roster.swarm_id.clone(),
            member: target.to_owned(),
            state: MemberState::Killed,
        });
        self.notify_stall_activity();
        self.refresh_stall_timer();
        self.persist_roster().await?;
        Ok(killed_member)
    }

    /// Recursively kill a worker and all of its non-killed descendants in post-order (children
    /// before parents), checking `PR-09` `is_dirty` on EVERY member in the subtree BEFORE
    /// removing ANY worktree so a dirty child never leaves a half-killed parent or sibling
    /// (atomic fail-closed unless `force == true`, `[D45]`, ADR 0014).
    pub async fn kill_worker_subtree(
        &mut self,
        requester: &str,
        name: &str,
        force: bool,
    ) -> CoreResult<Vec<SwarmMember>> {
        if name == COORDINATOR_NAME {
            return Err(CoreError::InvalidState(
                "cannot kill the swarm coordinator".to_owned(),
            ));
        }
        let req_member = self
            .roster
            .members
            .get(requester)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{requester}'")))?;
        if req_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{requester}' cannot kill other workers"
            )));
        }

        let target_member = self
            .roster
            .members
            .get(name)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{name}'")))?;
        if target_member.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{name}' is already killed"
            )));
        }

        if requester != COORDINATOR_NAME && !self.is_strict_ancestor(requester, name) {
            return Err(CoreError::InvalidState(format!(
                "worker '{requester}' may only kill subtrees it owns (not '{name}')"
            )));
        }

        let postorder = self.subtree_postorder(name)?;
        let mut live_targets: Vec<String> = Vec::with_capacity(postorder.len());
        for member_name in postorder {
            if member_name == COORDINATOR_NAME {
                return Err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                ));
            }
            if let Some(m) = self.roster.members.get(&member_name)
                && m.state != MemberState::Killed
            {
                live_targets.push(member_name);
            }
        }

        // Phase 1 (Atomic PR-09 check): verify EVERY isolated workspace in the subtree is clean
        // before mutating state or removing ANY worktree.
        let mut handles_to_remove: BTreeMap<String, (WorkspaceHandle, Vec<String>)> =
            BTreeMap::new();
        for target_name in &live_targets {
            let member = self
                .roster
                .members
                .get(target_name)
                .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target_name}'")))?;
            if member.host_peer.is_some() {
                return Err(CoreError::InvalidState(format!(
                    "subtree contains remote proxy member '{target_name}'; kill remote members via remote dispatch first"
                )));
            }
            if member.workspace_mode != WorkspaceMode::Inherit {
                let handle = self
                    .workspace_handles
                    .get(target_name)
                    .cloned()
                    .unwrap_or_else(|| WorkspaceHandle {
                        name: target_name.clone(),
                        path: member.workspace_path.clone(),
                        branch: member.branch.clone(),
                        mode: member.workspace_mode,
                        backend: self.deps.workspace.name().to_owned(),
                    });
                let extra_merged_refs = self.parent_merged_refs(target_name);
                if !force {
                    let dirty = self
                        .deps
                        .workspace
                        .is_dirty_with_merged_refs(&handle, &extra_merged_refs)
                        .await?;
                    if dirty.has_uncommitted_work() {
                        return Err(CoreError::DirtyWorkspace {
                            path: handle.path,
                            reason: format!(
                                "subtree member '{target_name}' has {} uncommitted file(s), {} unmerged commit(s)",
                                dirty.uncommitted_files.len(),
                                dirty.unmerged_commits
                            ),
                        });
                    }
                }
                handles_to_remove.insert(target_name.clone(), (handle, extra_merged_refs));
            }
        }

        // Phase 2: remove worktrees and mark Killed strictly in post-order (children before parents).
        let mut killed = Vec::with_capacity(live_targets.len());
        for target_name in live_targets {
            if let Some((handle, extra_merged_refs)) = handles_to_remove.remove(&target_name) {
                self.deps
                    .workspace
                    .remove_with_merged_refs(&handle, force, &extra_merged_refs)
                    .await?;
                self.workspace_handles.remove(&target_name);
            }
            self.remote_dispatched_members.remove(&target_name);
            let killed_member = {
                let member =
                    self.roster.members.get_mut(&target_name).ok_or_else(|| {
                        CoreError::NotFound(format!("swarm member '{target_name}'"))
                    })?;
                member.state = MemberState::Killed;
                member.clone()
            };
            self.emit(DaemonEvent::MemberStateChanged {
                swarm_id: self.roster.swarm_id.clone(),
                member: target_name,
                state: MemberState::Killed,
            });
            killed.push(killed_member);
        }

        self.notify_stall_activity();
        self.refresh_stall_timer();
        self.persist_roster().await?;
        Ok(killed)
    }

    /// Explicitly transition a member's lifecycle state (for example `Working` -> `Waiting`,
    /// or `Stopped` across a daemon restart).
    pub async fn set_member_state(
        &mut self,
        name: &str,
        state: MemberState,
    ) -> CoreResult<SwarmMember> {
        let updated = {
            let member = self
                .roster
                .members
                .get_mut(name)
                .ok_or_else(|| CoreError::NotFound(format!("swarm member '{name}'")))?;
            if member.state == MemberState::Killed && state != MemberState::Killed {
                return Err(CoreError::InvalidState(format!(
                    "killed member '{name}' cannot transition to {state:?}"
                )));
            }
            member.state = state;
            member.clone()
        };

        self.emit(DaemonEvent::MemberStateChanged {
            swarm_id: self.roster.swarm_id.clone(),
            member: name.to_owned(),
            state,
        });
        if name != COORDINATOR_NAME {
            self.notify_stall_activity();
        }
        self.refresh_stall_timer();
        self.persist_roster().await?;
        Ok(updated)
    }

    /// Contiguously advance a local active member's `last_board_seq` cursor after a `board.tail`
    /// read that returned all deliverable messages strictly after `effective_since_seq` through
    /// `read_up_to_seq` (`PR-06`).
    ///
    /// Preserves non-skipping guarantees:
    /// - Only advances when `effective_since_seq <= member.last_board_seq` (zero unread gap).
    /// - Clamps `read_up_to_seq` to `self.last_seq`.
    /// - Strictly monotonic (`target > member.last_board_seq`); no disk write if unchanged.
    /// - Ignores killed, mismatched-session, or remote-proxy (`host_peer.is_some()`) members.
    pub async fn advance_member_board_cursor(
        &mut self,
        name: &str,
        expected_session_id: &SessionId,
        effective_since_seq: u64,
        read_up_to_seq: u64,
    ) -> CoreResult<bool> {
        let clamped_target = read_up_to_seq.min(self.last_seq);
        let prev_seq = {
            let Some(member) = self.roster.members.get_mut(name) else {
                return Ok(false);
            };
            if member.session_id != *expected_session_id
                || member.state == MemberState::Killed
                || member.host_peer.is_some()
            {
                return Ok(false);
            }
            if effective_since_seq <= member.last_board_seq
                && clamped_target > member.last_board_seq
            {
                let prev = member.last_board_seq;
                member.last_board_seq = clamped_target;
                Some(prev)
            } else {
                None
            }
        };
        if let Some(prev) = prev_seq {
            if let Err(err) = self.persist_roster().await {
                if let Some(member) = self.roster.members.get_mut(name) {
                    member.last_board_seq = prev;
                }
                return Err(err);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Mark all non-killed members as `Stopped` (for example after a daemon restart), ready
    /// to be revived cleanly by a subsequent `@mention` (ADR 0007).
    pub async fn mark_all_stopped(&mut self) -> CoreResult<()> {
        let names: Vec<String> = self
            .roster
            .members
            .iter()
            .filter(|(_, m)| m.state != MemberState::Killed)
            .map(|(name, _)| name.clone())
            .collect();
        for name in names {
            if let Some(member) = self.roster.members.get_mut(&name) {
                member.state = MemberState::Stopped;
            }
            self.emit(DaemonEvent::MemberStateChanged {
                swarm_id: self.roster.swarm_id.clone(),
                member: name,
                state: MemberState::Stopped,
            });
        }
        if let Some(ref mut mon) = self.stall_monitor {
            mon.waiting_since_ms = None;
        }
        self.persist_roster().await?;
        Ok(())
    }

    /// Disposition-preserving cold-boot swarm recovery (`#7 §1.4` T14, `#7 §4.2 #1`).
    ///
    /// Preserves persisted `AgentDisposition` (`Waiting`, `Blocked`, `Idle`, `Faulted`, `Stopped`,
    /// `Killed`) instead of clobbering them to `Stopped`, while transitioning any member persisted
    /// as `Working` (without a live driver) to `Faulted(RuntimeDaemonCrash)` and bumping
    /// `fault_epoch += 1`. Legacy `MemberState` still transitions non-killed members to `Stopped`
    /// for PR-02 backwards compatibility with legacy callers.
    pub async fn reload_recover_dispositions(&mut self) -> CoreResult<()> {
        let empty = BTreeSet::new();
        self.reload_recover_dispositions_with_reviving(&empty).await
    }

    /// Disposition-preserving crash/restart recovery aware of `drain_revive.json` entries
    /// (`#7 §4.2 #1`, `F2-C8`, `LB-5`):
    ///
    /// - Preserves persisted `Waiting`/`Blocked`/`Idle`/`Faulted`/`Stopped`/`Killed` dispositions.
    /// - Only transitions persisted `Working` members with NO matching entry in `reviving_sessions`
    ///   to `Faulted(RuntimeDaemonCrash)` (`fault_epoch += 1`).
    /// - Never clobbers live `reviving_sessions` members' legacy `MemberState` to `Stopped` so
    ///   Step-3 terminal-state skip (`disposition.is_terminal() || matches!(state, Stopped|Killed)`)
    ///   strictly rejects genuinely `Stopped`/`Killed` members while reviving live drained ones.
    pub async fn reload_recover_dispositions_with_reviving(
        &mut self,
        reviving_sessions: &BTreeSet<SessionId>,
    ) -> CoreResult<()> {
        let names: Vec<String> = self.roster.members.keys().cloned().collect();
        for name in names {
            let mut emit_stopped = false;
            if let Some(member) = self.roster.members.get_mut(&name) {
                if member.host_peer.is_some() {
                    // Remote proxy members execute on their authoritative `host_peer`; a local
                    // initiator daemon restart did not crash or stop the remote host. Preserve
                    // the proxy's persisted state/disposition without fabricating
                    // `FaultClass::RuntimeDaemonCrash` or bumping `fault_epoch`.
                    continue;
                }
                let is_reviving = reviving_sessions.contains(&member.session_id);
                let persisted_was_stopped = member.state == MemberState::Stopped;
                let recovered_disposition = match member.disposition.take() {
                    Some(epsilon_proto::AgentDisposition::Working) => {
                        if is_reviving {
                            epsilon_proto::AgentDisposition::Idle {
                                implicit: true,
                                summary: None,
                            }
                        } else {
                            let next_epoch = member.fault_counters.fault_epoch.saturating_add(1);
                            member.fault_counters.fault_epoch = next_epoch;
                            epsilon_proto::AgentDisposition::Faulted {
                                class: epsilon_proto::FaultClass::RuntimeDaemonCrash,
                                summary: "daemon restarted while turn was active".to_owned(),
                                side_effect_safety: epsilon_proto::SideEffectSafety::Unknown,
                                recoverable: true,
                                fault_epoch: next_epoch,
                            }
                        }
                    }
                    Some(preserved) => preserved,
                    None => match member.state {
                        MemberState::Killed => epsilon_proto::AgentDisposition::Killed {
                            reason: "persisted killed".to_owned(),
                        },
                        MemberState::Stopped => epsilon_proto::AgentDisposition::Stopped {
                            reason: "persisted stopped".to_owned(),
                        },
                        MemberState::Waiting => epsilon_proto::AgentDisposition::Idle {
                            implicit: true,
                            summary: None,
                        },
                        MemberState::Working => {
                            if is_reviving {
                                epsilon_proto::AgentDisposition::Idle {
                                    implicit: true,
                                    summary: None,
                                }
                            } else {
                                let next_epoch =
                                    member.fault_counters.fault_epoch.saturating_add(1);
                                member.fault_counters.fault_epoch = next_epoch;
                                epsilon_proto::AgentDisposition::Faulted {
                                    class: epsilon_proto::FaultClass::RuntimeDaemonCrash,
                                    summary: "daemon restarted while turn was active".to_owned(),
                                    side_effect_safety: epsilon_proto::SideEffectSafety::Unknown,
                                    recoverable: true,
                                    fault_epoch: next_epoch,
                                }
                            }
                        }
                    },
                };
                let is_terminal = recovered_disposition.is_terminal();
                member.disposition = Some(recovered_disposition);
                if member.state != MemberState::Killed {
                    if is_reviving && !is_terminal && !persisted_was_stopped {
                        member.state = MemberState::Waiting;
                    } else {
                        member.state = MemberState::Stopped;
                        emit_stopped = true;
                    }
                }
            }
            if emit_stopped {
                self.emit(DaemonEvent::MemberStateChanged {
                    swarm_id: self.roster.swarm_id.clone(),
                    member: name,
                    state: MemberState::Stopped,
                });
            }
        }
        if let Some(ref mut mon) = self.stall_monitor {
            mon.waiting_since_ms = None;
        }
        self.persist_roster().await?;
        Ok(())
    }

    /// Persist canonical [`AgentDisposition`] for `member_name`, bumping `dispatch_epoch` on every
    /// transition into `Working` (`#7 §1.2B`, T1) and `fault_epoch` / `block_epoch` when entering
    /// `Faulted` or parent-triage `Blocked` (`#7 §3.1`, T3).
    pub async fn set_member_disposition(
        &mut self,
        member_name: &str,
        disposition: epsilon_proto::AgentDisposition,
    ) -> CoreResult<u64> {
        let member = self
            .roster
            .members
            .get_mut(member_name)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{member_name}'")))?;
        if member
            .disposition
            .as_ref()
            .is_some_and(epsilon_proto::AgentDisposition::is_terminal)
            && !disposition.is_terminal()
        {
            return Err(CoreError::InvalidState(format!(
                "swarm member '{member_name}' is in absorbing terminal disposition and cannot transition"
            )));
        }
        match &disposition {
            epsilon_proto::AgentDisposition::Working => {
                member.dispatch_epoch = member.dispatch_epoch.saturating_add(1);
                member.state = MemberState::Working;
            }
            epsilon_proto::AgentDisposition::Faulted { fault_epoch, .. } => {
                let next = (*fault_epoch).max(member.fault_counters.fault_epoch.saturating_add(1));
                member.fault_counters.fault_epoch = next;
                member.state = MemberState::Waiting;
            }
            epsilon_proto::AgentDisposition::Blocked { reason } => {
                if reason.needs_parent_triage() {
                    member.fault_counters.block_epoch =
                        member.fault_counters.block_epoch.saturating_add(1);
                }
                member.state = MemberState::Waiting;
            }
            epsilon_proto::AgentDisposition::Waiting { .. }
            | epsilon_proto::AgentDisposition::Idle { .. } => {
                member.state = MemberState::Waiting;
            }
            epsilon_proto::AgentDisposition::Stopped { .. } => {
                member.state = MemberState::Stopped;
            }
            epsilon_proto::AgentDisposition::Killed { .. } => {
                member.state = MemberState::Killed;
            }
        }
        let epoch = member.dispatch_epoch;
        member.disposition = Some(disposition);
        self.persist_roster().await?;
        Ok(epoch)
    }

    /// Durably advance `fault_acked_epoch` (and `block_acked_epoch` if needed) for a child member
    /// once its fault wave has been committed to a live parent (`#7 §3.1 Rule 2`).
    pub async fn ack_member_fault_epoch(
        &mut self,
        member_name: &str,
        acked_fault_epoch: u64,
    ) -> CoreResult<()> {
        let member = self
            .roster
            .members
            .get_mut(member_name)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{member_name}'")))?;
        if acked_fault_epoch > member.fault_counters.fault_acked_epoch {
            member.fault_counters.fault_acked_epoch = acked_fault_epoch;
            self.persist_roster().await?;
        }
        Ok(())
    }

    /// Read-only access to the integrated [`OfflineSwarmSync`] causal CRDT state.
    pub fn sync_state(&self) -> &OfflineSwarmSync {
        &self.sync
    }

    /// Durable per-local-member delivered `op_id` map backing zero-double-wake deduplication (`[D71]`).
    pub fn delivered_op_ids(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.delivered_op_ids
    }

    /// Register a peer's [`SignedJoinCert`] for use by [`Self::apply_remote_sync_envelope`].
    pub fn register_peer_cert(&mut self, cert: SignedJoinCert) {
        self.peer_certs.insert(cert.claims.peer_id.clone(), cert);
    }

    /// Return all local signed [`SyncEnvelope`]s missing from `remote_seen_op_ids` in deterministic
    /// global order `(lamport_ts, author_peer, op_id)` (`[D40]`, `[D71]`).
    pub fn sync_diff_missing(&self, remote_seen_op_ids: &BTreeSet<String>) -> Vec<SyncEnvelope> {
        self.sync.diff_missing_ops(remote_seen_op_ids)
    }

    /// Return all board messages sorted in deterministic canonical global order
    /// `(lamport_ts, origin_peer, op_id, seq)` (`[D40]`, `[D71]`, `PR-01`).
    pub fn canonical_board_messages(&self) -> Vec<BoardMessage> {
        self.canonical_board_entries()
            .into_iter()
            .filter(|e| extract_card_delivery_confirm(e).is_none())
            .map(|e| e.to_board_message())
            .collect()
    }

    /// Append a totally ordered message to `board.jsonl`, parse `@mention` / `@all` targets,
    /// transition sleeping/stopped targets to `Working`, and return wake-up deliveries (`PR-06`).
    pub async fn post_board(
        &mut self,
        from: &str,
        body: impl Into<String>,
        explicit_to: &[String],
        urgent: bool,
    ) -> CoreResult<(BoardMessage, Vec<WakeUpDelivery>)> {
        self.validate_local_board_sender(from)?;
        let body = body.into();
        let mentions = parse_mentions(&body, explicit_to);
        let ts_ms = self.deps.clock.now_ms();
        let (entry, wake_ups) = self
            .append_board_entry_and_wakeups(
                from,
                body,
                mentions,
                ts_ms,
                urgent,
                None,
                None,
                None,
                BoardEntryV2Fields::default(),
            )
            .await?;
        Ok((entry.to_board_message(), wake_ups))
    }

    /// Append a local board post AND mint/persist a signed [`SyncEnvelope`] in `<swarm_dir>/sync_log.jsonl`,
    /// recording its `op_id` in durable `<swarm_dir>/delivered_ops.json` for all woken local members
    /// so anti-entropy or restart catch-up never double-wakes (`[D40]`, `[D71]`, `PR-06`, `PR-08`).
    #[allow(clippy::too_many_arguments)]
    pub async fn post_board_signed(
        &mut self,
        from: &str,
        body: impl Into<String>,
        explicit_to: &[String],
        urgent: bool,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardMessage, SyncEnvelope, Vec<WakeUpDelivery>)> {
        let (entry, envelope, wake_ups) = self
            .post_board_v2_delegated_signed(
                from,
                body,
                explicit_to,
                urgent,
                BoardEntryKind::Message,
                None,
                None,
                None,
                None,
                author_peer,
                signer,
                verifier,
            )
            .await?;
        Ok((entry.to_board_message(), envelope, wake_ups))
    }

    /// Append a structured/threaded Board v2 entry AND mint/persist a signed [`SyncEnvelope`]
    /// (`[D75]`, `PR-02`, `PR-06`, `PR-08`, ADR 0020).
    ///
    /// Emits `SyncOpKind::BoardPost` for plain default v1 messages (no v2 fields) and
    /// `SyncOpKind::BoardPostV2` whenever `kind != Message`, `thread_id`, `reply_to`, or
    /// `payload` is present. Fails closed when `payload.kind() != kind` (`PR-08`).
    #[allow(clippy::too_many_arguments)]
    pub async fn post_board_v2_signed(
        &mut self,
        from: &str,
        body: impl Into<String>,
        explicit_to: &[String],
        urgent: bool,
        kind: BoardEntryKind,
        thread_id: Option<String>,
        reply_to: Option<String>,
        payload: Option<BoardPayload>,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardEntry, SyncEnvelope, Vec<WakeUpDelivery>)> {
        self.post_board_v2_delegated_signed(
            from,
            body,
            explicit_to,
            urgent,
            kind,
            thread_id,
            reply_to,
            payload,
            None,
            author_peer,
            signer,
            verifier,
        )
        .await
    }

    /// Append a structured/threaded Board v2 entry with optional non-impersonating `delegated_by`
    /// provenance AND mint/persist a signed [`SyncEnvelope`] (`[D75]`, `[D83]`, `PR-02`, `PR-06`, `PR-08`).
    #[allow(clippy::too_many_arguments)]
    pub async fn post_board_v2_delegated_signed(
        &mut self,
        from: &str,
        body: impl Into<String>,
        explicit_to: &[String],
        urgent: bool,
        kind: BoardEntryKind,
        thread_id: Option<String>,
        reply_to: Option<String>,
        payload: Option<BoardPayload>,
        delegated_by: Option<String>,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardEntry, SyncEnvelope, Vec<WakeUpDelivery>)> {
        self.validate_local_board_sender(from)?;
        let delegated_by = validate_delegated_by(from, delegated_by.as_deref())?;
        PeerId::parse(author_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        let thread_id = normalize_optional_board_id("thread_id", thread_id)?;
        let reply_to = normalize_optional_board_id("reply_to", reply_to)?;
        if let Some(ref p) = payload {
            if p.kind() != kind {
                return Err(CoreError::InvalidEntry(format!(
                    "board entry payload kind '{}' does not match entry kind '{}'",
                    p.kind(),
                    kind
                )));
            }
            match p {
                BoardPayload::Card(card) => {
                    card.validate().map_err(CoreError::InvalidEntry)?;
                }
                BoardPayload::CardResponse(resp) => {
                    resp.validate().map_err(CoreError::InvalidEntry)?;
                }
                _ => {}
            }
        }

        let body = body.into();
        // `BoardEntryKind::Card` and `BoardEntryKind::CardResponse` wake-ups are routed strictly
        // by explicit recipients (`to`), never by scanning rendered prose for `@all` or `@member`
        // substrings (`op-930ea2d023c75b4c`, Card #245).
        let mentions = if matches!(kind, BoardEntryKind::Card | BoardEntryKind::CardResponse) {
            parse_mentions("", explicit_to)
        } else {
            parse_mentions(&body, explicit_to)
        };
        let ts_ms = self.deps.clock.now_ms();
        let op_id = self.deps.rng.next_id("op");

        let is_plain_v1 = kind == BoardEntryKind::Message
            && thread_id.is_none()
            && reply_to.is_none()
            && payload.is_none()
            && delegated_by.is_none();
        let sync_op = if is_plain_v1 {
            SyncOpKind::BoardPost {
                from: from.to_owned(),
                mentions: mentions.clone(),
                body: body.clone(),
            }
        } else {
            SyncOpKind::BoardPostV2 {
                from: from.to_owned(),
                mentions: mentions.clone(),
                body: body.clone(),
                entry_kind: kind,
                thread_id: thread_id.clone(),
                reply_to: reply_to.clone(),
                payload: payload.clone(),
                delegated_by: delegated_by.clone(),
            }
        };

        let envelope =
            self.sync
                .create_signed_envelope(op_id, author_peer.clone(), ts_ms, sync_op, signer);
        self.sync.apply_peer_signed(envelope.clone(), verifier)?;
        self.append_sync_log(&envelope).await?;

        let (entry, wake_ups) = self
            .append_board_entry_and_wakeups(
                from,
                body,
                mentions,
                ts_ms,
                urgent,
                Some(envelope.op_id.clone()),
                Some(author_peer),
                Some(envelope.lamport_ts),
                BoardEntryV2Fields {
                    delegated_by,
                    kind,
                    thread_id,
                    reply_to,
                    payload,
                    resolves_op_id: None,
                    resolution: None,
                },
            )
            .await?;
        Ok((entry, envelope, wake_ups))
    }

    /// Append a typed canonical Board `Event` (`BoardEventKind`) AND mint/persist a signed
    /// [`SyncEnvelope`] (`OPP-05`, `OPP-13`, `PR-06`, ADR 0021).
    #[allow(clippy::too_many_arguments)]
    pub async fn post_board_event_signed(
        &mut self,
        from: &str,
        event_kind: BoardEventKind,
        summary: impl Into<String>,
        details: BTreeMap<String, String>,
        thread_id: Option<String>,
        reply_to: Option<String>,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardEntry, SyncEnvelope)> {
        let summary = summary.into();
        let event_payload = BoardEventPayload {
            event_kind,
            summary: summary.clone(),
            details,
        };
        let data_json = serde_json::to_value(&event_payload)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let card_payload = CardPayload {
            title: Some(format!("event:{event_kind}")),
            parent_card_id: reply_to.clone(),
            to: Vec::new(),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Custom {
                type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                schema_version: 1,
                body_md: summary.clone(),
                actions: Vec::new(),
                data_json: Some(data_json),
            },
        };
        let body = format!("[event:{event_kind}] {summary}");
        let (entry, envelope, _) = self
            .post_board_v2_delegated_signed(
                from,
                body,
                &[],
                false,
                BoardEntryKind::Card,
                thread_id,
                reply_to,
                Some(BoardPayload::Card(Box::new(card_payload))),
                None,
                author_peer,
                signer,
                verifier,
            )
            .await?;
        Ok((entry, envelope))
    }

    /// Append a durable causal [`CardTriageOp`] (snooze / unsnooze with wake-on-activity) to the
    /// Board log AND signed sync log (`OPP-06`, `[D83]`, `[D85]`, `PR-06`, ADR 0021).
    #[allow(clippy::too_many_arguments)]
    pub async fn triage_card_signed(
        &mut self,
        op: CardTriageOp,
        delegated_by: Option<String>,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardEntry, SyncEnvelope, CardTriageState)> {
        op.validate().map_err(CoreError::InvalidEntry)?;
        if op.snoozed_until_ms == Some(0) {
            return Err(CoreError::InvalidEntry(
                "card triage 'snoozed_until_ms' must be > 0 when set".to_owned(),
            ));
        }
        let now_ms = self.deps.clock.now_ms();
        let target_card = self.project_card(&op.card_id, now_ms).ok_or_else(|| {
            CoreError::NotFound(format!(
                "card '{}' not found in swarm '{}'",
                op.card_id, self.roster.swarm_id
            ))
        })?;
        let thread_id = target_card
            .thread_id
            .clone()
            .or_else(|| Some(target_card.card_id.clone()));
        let body_md = if let Some(ref rec) = op.recommendation {
            format!("[card_triage:{}] recommend: {}", op.card_id, rec.trim())
        } else {
            match op.snoozed_until_ms {
                Some(until) => format!(
                    "[card_triage:{}] snoozed until {} (wake_on_activity={})",
                    op.card_id, until, op.wake_on_activity
                ),
                None => format!("[card_triage:{}] unsnoozed", op.card_id),
            }
        };
        let data_json =
            serde_json::to_value(&op).map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let card_payload = CardPayload {
            title: Some(format!("triage:{}", op.card_id)),
            parent_card_id: Some(op.card_id.clone()),
            to: Vec::new(),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Custom {
                type_tag: CARD_TRIAGE_TYPE_TAG.to_owned(),
                schema_version: 1,
                body_md: body_md.clone(),
                actions: Vec::new(),
                data_json: Some(data_json),
            },
        };
        let (entry, envelope, _) = self
            .post_board_v2_delegated_signed(
                &op.actor,
                body_md,
                &[],
                false,
                BoardEntryKind::Card,
                thread_id,
                Some(op.card_id.clone()),
                Some(BoardPayload::Card(Box::new(card_payload))),
                delegated_by,
                author_peer,
                signer,
                verifier,
            )
            .await?;
        let state = if op.is_recommend() {
            self.project_card_triage(&op.card_id, now_ms)
                .unwrap_or_else(|| CardTriageState {
                    card_id: op.card_id.clone(),
                    actor: op.actor.clone(),
                    snoozed_until_ms: None,
                    wake_on_activity: false,
                    updated_at_ms: op.updated_at_ms,
                    is_snoozed: false,
                    woken_by_activity: false,
                    woken_at_ms: None,
                })
        } else {
            self.project_card_triage(&op.card_id, now_ms)
                .ok_or_else(|| {
                    CoreError::InvalidState("card triage state missing after append".to_owned())
                })?
        };
        Ok((entry, envelope, state))
    }

    /// Append an append-only causal `Resolve` operation for a prior Board v2 entry (`[D75]`,
    /// `PR-06`, `PR-08`, ADR 0020).
    ///
    /// Deterministically populates `resolved_by`, `resolved_at_ms`, and `resolver_op_id` before
    /// signing so every syncing peer computes identical causal resolution state.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_board_entry_signed(
        &mut self,
        from: &str,
        target_op_id: impl Into<String>,
        resolution: BoardResolution,
        body: impl Into<String>,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardEntry, SyncEnvelope, Vec<WakeUpDelivery>)> {
        self.resolve_board_entry_delegated_signed(
            from,
            target_op_id,
            resolution,
            body,
            None,
            author_peer,
            signer,
            verifier,
        )
        .await
    }

    /// Append an append-only causal `Resolve` operation with optional non-impersonating
    /// `delegated_by` provenance (`OPP-06`, `[D75]`, `[D83]`, `PR-06`, `PR-08`, ADR 0021).
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_board_entry_delegated_signed(
        &mut self,
        from: &str,
        target_op_id: impl Into<String>,
        resolution: BoardResolution,
        body: impl Into<String>,
        delegated_by: Option<String>,
        author_peer: PeerId,
        signer: &dyn SignatureSigner,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<(BoardEntry, SyncEnvelope, Vec<WakeUpDelivery>)> {
        self.validate_local_board_sender(from)?;
        let delegated_by = validate_delegated_by(from, delegated_by.as_deref())?;
        PeerId::parse(author_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        let target_op_id = normalize_required_board_id("target_op_id", &target_op_id.into())?;

        let body = body.into();
        let mentions = parse_mentions(&body, &[]);
        let ts_ms = self.deps.clock.now_ms();
        let op_id = self.deps.rng.next_id("op");
        let normalized_resolution = normalize_resolution_metadata(resolution, from, ts_ms, &op_id);

        let envelope = self.sync.create_signed_envelope(
            op_id,
            author_peer.clone(),
            ts_ms,
            SyncOpKind::BoardResolve {
                from: from.to_owned(),
                target_op_id: target_op_id.clone(),
                resolution: normalized_resolution.clone(),
                body: body.clone(),
            },
            signer,
        );
        self.sync.apply_peer_signed(envelope.clone(), verifier)?;
        self.append_sync_log(&envelope).await?;

        let (entry, wake_ups) = self
            .append_board_entry_and_wakeups(
                from,
                body,
                mentions,
                ts_ms,
                false,
                Some(envelope.op_id.clone()),
                Some(author_peer),
                Some(envelope.lamport_ts),
                BoardEntryV2Fields {
                    delegated_by,
                    kind: BoardEntryKind::Message,
                    thread_id: None,
                    reply_to: None,
                    payload: None,
                    resolves_op_id: Some(target_op_id),
                    resolution: Some(normalized_resolution),
                },
            )
            .await?;
        Ok((entry, envelope, wake_ups))
    }

    /// Verify, deduplicate, and apply a remote signed [`SyncEnvelope`] using any registered join
    /// certificate for `envelope.author_peer` when `authz` is `Some` (`[D40]`, `[D71]`, `PR-08`).
    pub async fn apply_remote_sync_envelope(
        &mut self,
        envelope: SyncEnvelope,
        now_ms: u64,
        authz: Option<&JoinCertAuthorizer>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<AppliedSyncOutcome> {
        let registered_cert = self.peer_certs.get(&envelope.author_peer).cloned();
        self.apply_remote_sync_envelope_with_cert(
            envelope,
            registered_cert.as_ref(),
            now_ms,
            authz,
            verifier,
        )
        .await
    }

    /// Verify, deduplicate, and apply a remote signed [`SyncEnvelope`] with an optional explicit
    /// [`SignedJoinCert`] (`[D40]`, `[D71]`, `PR-06`, `PR-08`).
    ///
    /// Fails closed on tampered signature, wrong swarm, forged `op_id` digest, `author_seq`
    /// equivocation, missing cert when `authz` is `Some`, or revoked cert. Guarantees zero
    /// double-wakes across anti-entropy, rendezvous catch-up, and daemon restarts via durable
    /// `<swarm_dir>/delivered_ops.json`.
    pub async fn apply_remote_sync_envelope_with_cert(
        &mut self,
        envelope: SyncEnvelope,
        cert: Option<&SignedJoinCert>,
        now_ms: u64,
        authz: Option<&JoinCertAuthorizer>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<AppliedSyncOutcome> {
        // Fail closed against remote peer CardKind::Approval spoofing or unauthorized termination
        // (`OPP-04`, `[D68]`, `[D70]`, `PR-08`): only the local receiving daemon's authorized
        // admission path may admit, respond to, or resolve a receiver-admitted Approval card.
        match &envelope.kind {
            SyncOpKind::BoardPostV2 {
                payload: Some(BoardPayload::Card(card_payload)),
                ..
            } if matches!(card_payload.kind, CardKind::Approval { .. }) => {
                return Err(CoreError::InvalidState(format!(
                    "remote peer '{}' cannot admit CardKind::Approval onto the local Board ([D68]/[D70])",
                    envelope.author_peer
                )));
            }
            SyncOpKind::BoardPostV2 {
                payload: Some(BoardPayload::CardResponse(resp)),
                ..
            } => {
                if let Some(card_entry) = self.find_approval_card_entry(&resp.card_id)
                    && card_entry.origin_peer.as_ref() != Some(&envelope.author_peer)
                {
                    return Err(CoreError::InvalidState(format!(
                        "remote peer '{}' cannot post CardResponse to receiver-admitted CardKind::Approval '{}' ([D68]/[D70])",
                        envelope.author_peer, resp.card_id
                    )));
                }
            }
            SyncOpKind::BoardResolve { target_op_id, .. } => {
                if let Some(card_entry) = self.find_approval_card_entry(target_op_id)
                    && card_entry.origin_peer.as_ref() != Some(&envelope.author_peer)
                {
                    return Err(CoreError::InvalidState(format!(
                        "remote peer '{}' cannot resolve receiver-admitted CardKind::Approval '{}' ([D68]/[D70])",
                        envelope.author_peer, target_op_id
                    )));
                }
            }
            _ => {}
        }

        let applied = match (authz, cert) {
            (Some(authorizer), Some(join_cert)) => {
                self.sync
                    .apply(envelope.clone(), join_cert, now_ms, authorizer, verifier)?
            }
            (Some(_), None) => {
                return Err(CoreError::InvalidState(format!(
                    "missing join cert for author peer '{}' during authorized sync",
                    envelope.author_peer
                )));
            }
            (None, Some(join_cert)) => {
                if self
                    .sync
                    .revoked_certs()
                    .contains(&join_cert.claims.cert_id)
                {
                    return Err(CoreError::InvalidState(format!(
                        "join cert '{}' is revoked in swarm sync state",
                        join_cert.claims.cert_id
                    )));
                }
                if join_cert.claims.peer_id != envelope.author_peer {
                    return Err(CoreError::InvalidState(format!(
                        "join cert peer_id '{}' does not match envelope author '{}'",
                        join_cert.claims.peer_id, envelope.author_peer
                    )));
                }
                if join_cert.claims.swarm_id != self.roster.swarm_id {
                    return Err(CoreError::InvalidState(format!(
                        "join cert swarm_id '{}' does not match local swarm '{}'",
                        join_cert.claims.swarm_id, self.roster.swarm_id
                    )));
                }
                self.sync.apply_peer_signed(envelope.clone(), verifier)?
            }
            (None, None) => {
                if let Some(reg) = self.peer_certs.get(&envelope.author_peer)
                    && self.sync.revoked_certs().contains(&reg.claims.cert_id)
                {
                    return Err(CoreError::InvalidState(format!(
                        "registered join cert '{}' for peer '{}' is revoked",
                        reg.claims.cert_id, envelope.author_peer
                    )));
                }
                self.sync.apply_peer_signed(envelope.clone(), verifier)?
            }
        };

        if !applied {
            return Ok(AppliedSyncOutcome {
                applied: false,
                op_id: envelope.op_id,
                board_message: None,
                board_entry: None,
                wake_ups: Vec::new(),
            });
        }

        self.append_sync_log(&envelope).await?;

        match &envelope.kind {
            SyncOpKind::BoardPost {
                from,
                mentions,
                body,
            } => {
                let normalized_mentions = parse_mentions(body, mentions);
                let (entry, wake_ups) = self
                    .append_board_entry_and_wakeups(
                        from,
                        body.clone(),
                        normalized_mentions,
                        envelope.created_at_ms,
                        false,
                        Some(envelope.op_id.clone()),
                        Some(envelope.author_peer.clone()),
                        Some(envelope.lamport_ts),
                        BoardEntryV2Fields::default(),
                    )
                    .await?;
                Ok(AppliedSyncOutcome {
                    applied: true,
                    op_id: envelope.op_id,
                    board_message: Some(entry.to_board_message()),
                    board_entry: Some(entry),
                    wake_ups,
                })
            }
            SyncOpKind::BoardPostV2 {
                from,
                mentions,
                body,
                entry_kind,
                thread_id,
                reply_to,
                payload,
                delegated_by,
            } => {
                let normalized_mentions = if matches!(
                    *entry_kind,
                    BoardEntryKind::Card | BoardEntryKind::CardResponse
                ) {
                    parse_mentions("", mentions)
                } else {
                    parse_mentions(body, mentions)
                };
                let (entry, wake_ups) = self
                    .append_board_entry_and_wakeups(
                        from,
                        body.clone(),
                        normalized_mentions,
                        envelope.created_at_ms,
                        false,
                        Some(envelope.op_id.clone()),
                        Some(envelope.author_peer.clone()),
                        Some(envelope.lamport_ts),
                        BoardEntryV2Fields {
                            delegated_by: delegated_by.clone(),
                            kind: *entry_kind,
                            thread_id: thread_id.clone(),
                            reply_to: reply_to.clone(),
                            payload: payload.clone(),
                            resolves_op_id: None,
                            resolution: None,
                        },
                    )
                    .await?;
                Ok(AppliedSyncOutcome {
                    applied: true,
                    op_id: envelope.op_id,
                    board_message: Some(entry.to_board_message()),
                    board_entry: Some(entry),
                    wake_ups,
                })
            }
            SyncOpKind::BoardResolve {
                from,
                target_op_id,
                resolution,
                body,
            } => {
                let normalized_mentions = parse_mentions(body, &[]);
                let normalized_resolution = normalize_resolution_metadata(
                    resolution.clone(),
                    from,
                    envelope.created_at_ms,
                    &envelope.op_id,
                );
                let (entry, wake_ups) = self
                    .append_board_entry_and_wakeups(
                        from,
                        body.clone(),
                        normalized_mentions,
                        envelope.created_at_ms,
                        false,
                        Some(envelope.op_id.clone()),
                        Some(envelope.author_peer.clone()),
                        Some(envelope.lamport_ts),
                        BoardEntryV2Fields {
                            delegated_by: None,
                            kind: BoardEntryKind::Message,
                            thread_id: None,
                            reply_to: None,
                            payload: None,
                            resolves_op_id: Some(target_op_id.clone()),
                            resolution: Some(normalized_resolution),
                        },
                    )
                    .await?;
                Ok(AppliedSyncOutcome {
                    applied: true,
                    op_id: envelope.op_id,
                    board_message: Some(entry.to_board_message()),
                    board_entry: Some(entry),
                    wake_ups,
                })
            }
            SyncOpKind::MemberStateUpdate { .. } | SyncOpKind::RevokeCert { .. } => {
                Ok(AppliedSyncOutcome {
                    applied: true,
                    op_id: envelope.op_id,
                    board_message: None,
                    board_entry: None,
                    wake_ups: Vec::new(),
                })
            }
        }
    }

    fn validate_local_board_sender(&self, from: &str) -> CoreResult<()> {
        if is_authorized_system_actor_for_project(from, self.roster.project.as_ref())
            || self.authorized_scope_actors.contains(from)
        {
            return Ok(());
        }
        let sender = self
            .roster
            .members
            .get(from)
            .ok_or_else(|| CoreError::NotFound(format!("swarm member '{from}'")))?;
        if sender.state == MemberState::Killed {
            return Err(CoreError::InvalidState(format!(
                "killed member '{from}' cannot post to the board"
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn append_board_entry_and_wakeups(
        &mut self,
        from: &str,
        body: String,
        mentions: Vec<String>,
        ts_ms: u64,
        urgent: bool,
        op_id: Option<String>,
        origin_peer: Option<PeerId>,
        lamport_ts: Option<u64>,
        v2: BoardEntryV2Fields,
    ) -> CoreResult<(BoardEntry, Vec<WakeUpDelivery>)> {
        let seq = self.last_seq.saturating_add(1);
        let entry = BoardEntry {
            seq,
            swarm_id: self.roster.swarm_id.clone(),
            from: from.to_owned(),
            delegated_by: v2.delegated_by,
            mentions: mentions.clone(),
            body,
            ts_ms,
            op_id: op_id.clone(),
            origin_peer,
            lamport_ts,
            kind: v2.kind,
            thread_id: v2.thread_id,
            reply_to: v2.reply_to,
            payload: v2.payload,
            resolves_op_id: v2.resolves_op_id,
            resolution: v2.resolution,
        };

        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let board_path = join_posix_path(&self.swarm_dir, "board.jsonl");
        self.deps.fs.append_line(&board_path, &line).await?;

        self.last_seq = seq;
        self.board.push(entry.clone());
        self.emit(DaemonEvent::BoardPosted {
            message: entry.to_board_message(),
        });

        // Do not advance the sender's `last_board_seq` on send: cursors advance strictly on
        // wake-up delivery so posting never skips unread messages from other members (`PR-06`),
        // while `entry.from != target` prevents self-echoes on subsequent wake-ups.

        // Resolve local recipients in deterministic sorted order.
        // Remote proxy members (`host_peer.is_some()`) run on their authoritative host peer, not
        // locally on this daemon; skip them for local wake-up delivery so they never mutate local
        // proxy state or block local recipients (`PR-06`).
        let mut recipients = BTreeSet::new();
        let broadcast = mentions.iter().any(|m| m == "all");
        if broadcast {
            for (name, member) in &self.roster.members {
                if name != from && member.state != MemberState::Killed && member.host_peer.is_none()
                {
                    recipients.insert(name.clone());
                }
            }
        } else {
            for target in &mentions {
                if target != from
                    && let Some(member) = self.roster.members.get(target)
                    && member.state != MemberState::Killed
                    && member.host_peer.is_none()
                {
                    recipients.insert(target.clone());
                }
            }
        }

        let mut wake_ups = Vec::with_capacity(recipients.len());
        let mut delivered_ops_dirty = false;

        for target in recipients {
            if let Some(ref oid) = op_id
                && self
                    .delivered_op_ids
                    .get(&target)
                    .is_some_and(|set| set.contains(oid))
            {
                // Durable zero-double-wake guard (`[D71]`): this op_id was already delivered to
                // `target` (e.g. before restart or via another sync path).
                continue;
            }

            let already_delivered = self.delivered_op_ids.get(&target);
            let (previous_state, new_state, delivery_mode, unread_messages, session_id) = {
                let member = self
                    .roster
                    .members
                    .get_mut(&target)
                    .ok_or_else(|| CoreError::NotFound(format!("swarm member '{target}'")))?;
                let prev = member.state;
                let is_coordinator = target == COORDINATOR_NAME;
                let unread: Vec<BoardMessage> = self
                    .board
                    .iter()
                    .filter(|entry| {
                        let not_redelivered = match &entry.op_id {
                            Some(entry_oid) => {
                                entry.seq == seq
                                    || !already_delivered.is_some_and(|set| set.contains(entry_oid))
                            }
                            None => true,
                        };
                        not_redelivered
                            && entry.seq > member.last_board_seq
                            && entry.from != target
                            && (entry.seq == seq
                                || entry.mentions.iter().any(|m| m == &target || m == "all")
                                || (is_coordinator && entry.mentions.is_empty()))
                    })
                    .map(BoardEntry::to_board_message)
                    .collect();

                let (next_state, mode) = match prev {
                    MemberState::Waiting | MemberState::Stopped => {
                        (MemberState::Working, WakeUpMode::WakeFromSleep)
                    }
                    MemberState::Working => {
                        let mode = if urgent {
                            WakeUpMode::QueueSteer
                        } else {
                            WakeUpMode::QueueFollowUp
                        };
                        (MemberState::Working, mode)
                    }
                    MemberState::Killed => continue,
                };

                member.state = next_state;
                member.last_board_seq = seq;
                (prev, next_state, mode, unread, member.session_id.clone())
            };

            if let Some(ref oid) = op_id {
                let set = self.delivered_op_ids.entry(target.clone()).or_default();
                if set.insert(oid.clone()) {
                    delivered_ops_dirty = true;
                }
                for entry in &unread_messages {
                    if let Some(ref uoid) = entry.op_id
                        && set.insert(uoid.clone())
                    {
                        delivered_ops_dirty = true;
                    }
                }
            }

            if previous_state != new_state {
                self.emit(DaemonEvent::MemberStateChanged {
                    swarm_id: self.roster.swarm_id.clone(),
                    member: target.clone(),
                    state: new_state,
                });
            }

            wake_ups.push(WakeUpDelivery {
                member: target,
                session_id,
                previous_state,
                new_state,
                delivery_mode,
                unread_messages,
            });
        }

        if delivered_ops_dirty {
            self.persist_delivered_ops().await?;
        }

        // Self-generated internal Board meta-cards (`BOARD_EVENT_TYPE_TAG`, `CARD_TRIAGE_TYPE_TAG`)
        // and system stall escalation alert cards (`dedup_key` starting with `stall:`) are NOT
        // worker/board progress and MUST NOT clear or re-arm the stall monitor (`OPP-06`, `OPP-13`).
        let is_non_progress_meta = match &entry.payload {
            Some(BoardPayload::Card(card)) => {
                is_internal_board_meta_card(card)
                    || card
                        .dedup_key
                        .as_deref()
                        .is_some_and(|k| k.starts_with("stall:"))
            }
            _ => false,
        };
        if !is_non_progress_meta {
            self.notify_stall_activity();
        }
        self.refresh_stall_timer();
        self.persist_roster().await?;
        Ok((entry, wake_ups))
    }

    async fn append_sync_log(&self, envelope: &SyncEnvelope) -> CoreResult<()> {
        let line = serde_json::to_string(envelope)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let sync_log_path = join_posix_path(&self.swarm_dir, "sync_log.jsonl");
        self.deps.fs.append_line(&sync_log_path, &line).await
    }

    async fn persist_delivered_ops(&self) -> CoreResult<()> {
        let path = join_posix_path(&self.swarm_dir, "delivered_ops.json");
        let json = serde_json::to_string_pretty(&self.delivered_op_ids)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.deps.fs.write_bytes(&path, json.as_bytes()).await
    }

    /// Return all board messages strictly after `since_seq` in exact monotonic `seq` order (`PR-06`).
    pub fn board_tail(&self, since_seq: u64) -> Vec<BoardMessage> {
        self.board
            .iter()
            .filter(|m| m.seq > since_seq && extract_card_delivery_confirm(m).is_none())
            .map(BoardEntry::to_board_message)
            .collect()
    }

    /// Return all Board v2 entries strictly after `since_seq` in monotonic local `seq` order (`[D75]`).
    pub fn board_entries(&self, since_seq: u64) -> Vec<BoardEntry> {
        self.board
            .iter()
            .filter(|e| e.seq > since_seq)
            .cloned()
            .collect()
    }

    /// Return all Board v2 entries sorted in deterministic canonical global order
    /// `(lamport_ts, origin_peer, op_id, seq)` (`[D75]`, `PR-01`, `PR-06`).
    pub fn canonical_board_entries(&self) -> Vec<BoardEntry> {
        let mut out = self.board.clone();
        out.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
        out
    }

    /// Look up a Board v2 entry by its global causal `op_id`.
    pub fn board_entry_by_op_id(&self, op_id: &str) -> Option<&BoardEntry> {
        self.board
            .iter()
            .find(|e| e.op_id.as_deref() == Some(op_id))
    }

    /// Compute deterministic effective causal resolutions keyed by target `op_id` (`PR-01`, `PR-06`).
    ///
    /// When multiple `Resolve` ops target the same `op_id`, the deterministically latest one by
    /// `canonical_sort_key()` wins identically on every syncing peer.
    fn find_approval_card_entry(&self, target_id: &str) -> Option<&BoardEntry> {
        self.board.iter().find(|entry| {
            let matches_id = entry.op_id.as_deref() == Some(target_id)
                || format!("seq-{}", entry.seq) == target_id;
            matches_id
                && matches!(
                    &entry.payload,
                    Some(BoardPayload::Card(card))
                        if matches!(card.kind, CardKind::Approval { .. })
                )
        })
    }

    fn effective_resolutions(&self) -> BTreeMap<String, BoardResolution> {
        let mut sorted: Vec<&BoardEntry> = self.board.iter().collect();
        sorted.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
        let mut approval_origins: BTreeMap<String, Option<PeerId>> = BTreeMap::new();
        for entry in &sorted {
            if let Some(BoardPayload::Card(card)) = &entry.payload
                && matches!(card.kind, CardKind::Approval { .. })
            {
                let entry_id = entry
                    .op_id
                    .clone()
                    .unwrap_or_else(|| format!("seq-{}", entry.seq));
                approval_origins.insert(entry_id, entry.origin_peer.clone());
            }
        }
        let mut map = BTreeMap::new();
        for entry in sorted {
            if let (Some(target), Some(res)) = (&entry.resolves_op_id, &entry.resolution) {
                if let Some(expected_origin) = approval_origins.get(target)
                    && entry.origin_peer != *expected_origin
                {
                    continue;
                }
                map.insert(target.clone(), res.clone());
            }
        }
        map
    }

    /// Return Board v2 entries enriched with deterministic causal resolution state (`[D75]`, `PR-01`).
    pub fn resolved_board_entries(&self, canonical: bool) -> Vec<ResolvedBoardEntry> {
        let resolutions = self.effective_resolutions();
        let entries = if canonical {
            self.canonical_board_entries()
        } else {
            self.board.clone()
        };
        entries
            .into_iter()
            .map(|entry| {
                let effective_resolution = entry
                    .op_id
                    .as_deref()
                    .and_then(|oid| resolutions.get(oid))
                    .cloned();
                let is_resolved = effective_resolution.is_some();
                ResolvedBoardEntry {
                    entry,
                    is_resolved,
                    effective_resolution,
                }
            })
            .collect()
    }

    /// Return unresolved Board v2 `DecisionRequest` entries in deterministic causal order (`[D75]`).
    pub fn open_decisions(&self) -> Vec<BoardEntry> {
        self.resolved_board_entries(true)
            .into_iter()
            .filter(|r| {
                !r.is_resolved
                    && !r.entry.is_resolution_op()
                    && r.entry.kind == BoardEntryKind::DecisionRequest
            })
            .map(|r| r.entry)
            .collect()
    }

    /// Return unresolved Board v2 `SystemAlert` entries in deterministic causal order (`[D75]`).
    pub fn open_system_alerts(&self) -> Vec<BoardEntry> {
        self.resolved_board_entries(true)
            .into_iter()
            .filter(|r| {
                !r.is_resolved
                    && !r.entry.is_resolution_op()
                    && r.entry.kind == BoardEntryKind::SystemAlert
            })
            .map(|r| r.entry)
            .collect()
    }

    /// Return all board entries read-side upcasted onto the canonical 5-kind schema
    /// (`Message | Card | CardResponse | Event | Resolve`, `OPP-05`, `PR-02`, ADR 0021).
    pub fn upcast_board_entries(&self, canonical_order: bool) -> Vec<BoardEntry> {
        let entries = if canonical_order {
            self.canonical_board_entries()
        } else {
            self.board.clone()
        };
        entries.iter().map(upcast_board_entry).collect()
    }

    /// Return all resolved board entries with `PR-02` read-side upcasting applied (`OPP-05`).
    pub fn resolved_upcast_board_entries(&self, canonical_order: bool) -> Vec<ResolvedBoardEntry> {
        self.resolved_board_entries(canonical_order)
            .into_iter()
            .map(|mut r| {
                r.entry = upcast_board_entry(&r.entry);
                r
            })
            .collect()
    }

    /// Return all typed canonical Board `Event` entries (`BoardEventKind`) in causal order
    /// (`OPP-05`, `OPP-13`, ADR 0021).
    pub fn board_events(&self) -> Vec<(BoardEntry, BoardEventPayload)> {
        self.canonical_board_entries()
            .into_iter()
            .filter_map(|entry| {
                let ev = extract_board_event(&entry)?;
                Some((entry, ev))
            })
            .collect()
    }

    /// Project all first-class Board [`Card`] entries (including `PR-02` read-side upcasted legacy
    /// `DecisionRequest`, `Handoff`, `TaskCard`, `ReviewVerdict`, and `SystemAlert` entries) with
    /// their deterministic causal responses and lifecycle state
    /// (`Open -> Responded -> Resolved | Expired | Cancelled`, `[D78]`, `OPP-05`, `PR-01`, `PR-06`).
    pub fn project_cards(&self, now_ms: u64) -> Vec<Card> {
        let canonical = self.canonical_board_entries();
        let resolutions = self.effective_resolutions();

        let mut cards_by_id: BTreeMap<String, Card> = BTreeMap::new();
        let mut card_origin_peers: BTreeMap<String, Option<PeerId>> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        let mut pending_responses: BTreeMap<String, Vec<(Option<PeerId>, CardResponse)>> =
            BTreeMap::new();
        let mut delivery_confirms: BTreeMap<(String, String), CardDeliveryConfirmOp> =
            BTreeMap::new();

        for entry in &canonical {
            let entry_id = entry
                .op_id
                .clone()
                .unwrap_or_else(|| format!("seq-{}", entry.seq));
            if let Some(confirm) = extract_card_delivery_confirm(entry) {
                delivery_confirms.insert(
                    (confirm.card_id.clone(), confirm.response_id.clone()),
                    confirm,
                );
                continue;
            }
            match &entry.payload {
                Some(BoardPayload::Card(payload)) => {
                    if is_internal_board_meta_card(payload) {
                        continue;
                    }
                    let effective_expires = match &payload.kind {
                        CardKind::Approval { expires_at_ms, .. } => Some(
                            payload
                                .expires_at_ms
                                .map_or(*expires_at_ms, |outer| outer.min(*expires_at_ms)),
                        ),
                        _ => payload.expires_at_ms,
                    };
                    let card = Card {
                        card_id: entry_id.clone(),
                        swarm_id: entry.swarm_id.clone(),
                        scope_id: epsilon_proto::ScopeId::new(entry.swarm_id.as_str()).ok(),
                        seq: entry.seq,
                        from: entry.from.clone(),
                        delegated_by: entry.delegated_by.clone(),
                        to: payload.to.clone(),
                        parent_card_id: payload.parent_card_id.clone(),
                        thread_id: entry.thread_id.clone(),
                        title: payload.title.clone(),
                        kind: payload.kind.clone(),
                        state: CardLifecycleState::Open,
                        created_at_ms: entry.ts_ms,
                        expires_at_ms: effective_expires,
                        dedup_key: payload.dedup_key.clone(),
                        reply_to_member: payload.reply_to_member.clone(),
                        responses: Vec::new(),
                    };
                    if !cards_by_id.contains_key(&entry_id) {
                        order.push(entry_id.clone());
                    }
                    card_origin_peers.insert(entry_id.clone(), entry.origin_peer.clone());
                    cards_by_id.insert(entry_id, card);
                }
                Some(BoardPayload::CardResponse(resp)) => {
                    pending_responses
                        .entry(resp.card_id.clone())
                        .or_default()
                        .push((
                            entry.origin_peer.clone(),
                            CardResponse {
                                response_id: entry_id,
                                card_id: resp.card_id.clone(),
                                from: entry.from.clone(),
                                delegated_by: entry.delegated_by.clone(),
                                selected_choices: resp.selected_choices.clone(),
                                action: resp.action.clone(),
                                text: resp.text.clone(),
                                data_json: resp.data_json.clone(),
                                next_state: resp.next_state,
                                delivery_status: resp.delivery_status,
                                resumed_targets: resp.resumed_targets.clone(),
                                created_at_ms: entry.ts_ms,
                            },
                        ));
                }
                _ => {
                    if let Some(payload) = upcast_legacy_entry_to_card_payload(entry) {
                        let card = Card {
                            card_id: entry_id.clone(),
                            swarm_id: entry.swarm_id.clone(),
                            scope_id: epsilon_proto::ScopeId::new(entry.swarm_id.as_str()).ok(),
                            seq: entry.seq,
                            from: entry.from.clone(),
                            delegated_by: entry.delegated_by.clone(),
                            to: payload.to,
                            parent_card_id: payload.parent_card_id,
                            thread_id: entry.thread_id.clone(),
                            title: payload.title,
                            kind: payload.kind,
                            state: CardLifecycleState::Open,
                            created_at_ms: entry.ts_ms,
                            expires_at_ms: payload.expires_at_ms,
                            dedup_key: payload.dedup_key,
                            reply_to_member: payload.reply_to_member,
                            responses: Vec::new(),
                        };
                        if !cards_by_id.contains_key(&entry_id) {
                            order.push(entry_id.clone());
                        }
                        cards_by_id.insert(entry_id, card);
                    }
                }
            }
        }

        let mut projected = Vec::with_capacity(order.len());
        for card_id in order {
            let Some(mut card) = cards_by_id.remove(&card_id) else {
                continue;
            };
            let card_origin_peer = card_origin_peers.get(&card.card_id).cloned().flatten();
            let is_approval_card = matches!(card.kind, CardKind::Approval { .. });
            if let Some(resps) = pending_responses.remove(&card.card_id) {
                for (resp_origin_peer, mut resp) in resps {
                    // Defense-in-depth (`OPP-04`, `[D68]`/`[D70]`): ignore any response to a
                    // receiver-admitted `CardKind::Approval` whose `origin_peer` does not match
                    // the card's admitting peer.
                    if is_approval_card && resp_origin_peer != card_origin_peer {
                        continue;
                    }
                    if let Some(confirm) =
                        delivery_confirms.get(&(card.card_id.clone(), resp.response_id.clone()))
                    {
                        resp.delivery_status = Some(confirm.delivery_status);
                        resp.resumed_targets = confirm.resumed_targets.clone();
                    }
                    if !card.state.is_terminal() {
                        match resp.next_state {
                            Some(CardLifecycleState::Resolved) => {
                                card.state = CardLifecycleState::Resolved;
                            }
                            Some(CardLifecycleState::Cancelled) => {
                                card.state = CardLifecycleState::Cancelled;
                            }
                            Some(CardLifecycleState::Responded)
                            | Some(CardLifecycleState::Open)
                            | Some(CardLifecycleState::Expired)
                            | None => {
                                // Enforce strict monotonic progression: Open -> Responded, never
                                // regressing Responded -> Open or faking Expired from a response.
                                if card.state == CardLifecycleState::Open {
                                    card.state = CardLifecycleState::Responded;
                                }
                            }
                        }
                    }
                    card.responses.push(resp);
                }
            }
            if let Some(res) = resolutions.get(&card.card_id) {
                card.state = match res.status {
                    BoardResolutionStatus::Dismissed => CardLifecycleState::Cancelled,
                    BoardResolutionStatus::Resolved
                    | BoardResolutionStatus::Approved
                    | BoardResolutionStatus::Rejected
                    | BoardResolutionStatus::Superseded => CardLifecycleState::Resolved,
                };
            }
            if card.state == CardLifecycleState::Open
                && card.expires_at_ms.is_some_and(|exp| now_ms >= exp)
            {
                card.state = CardLifecycleState::Expired;
            }
            projected.push(card);
        }
        projected
    }

    /// Project a single Board [`Card`] by `card_id` (`[D78]`).
    pub fn project_card(&self, card_id: &str, now_ms: u64) -> Option<Card> {
        self.project_cards(now_ms)
            .into_iter()
            .find(|c| c.card_id == card_id)
    }

    /// Find the first currently `Open` projected [`Card`] matching `dedup_key` within the exact
    /// scoped dedup isolation boundary (same author authority/actor, same `CardKind` discriminant
    /// & alert `code`, and same normalized recipient audience `to`).
    ///
    /// Guarantees that an ordinary caller, a different `CardKind`, or a non-owner audience can
    /// NEVER accidentally or adversarially suppress an internal daemon/system `Alert` or
    /// owner-directed `Question`, while keeping legitimate duplicates strictly idempotent.
    pub fn find_open_card_by_dedup_key(
        &self,
        dedup_key: &str,
        candidate_from: &str,
        candidate_kind: &CardKind,
        candidate_to: &[String],
        now_ms: u64,
    ) -> Option<Card> {
        self.project_cards(now_ms).into_iter().find(|c| {
            card_matches_scoped_dedup(c, dedup_key, candidate_from, candidate_kind, candidate_to)
        })
    }

    /// Return all direct child [`Card`]s nested under `parent_card_id` in causal order (`[D78]`).
    pub fn child_cards(&self, parent_card_id: &str, now_ms: u64) -> Vec<Card> {
        self.project_cards(now_ms)
            .into_iter()
            .filter(|c| c.parent_card_id.as_deref() == Some(parent_card_id))
            .collect()
    }

    /// Project durable [`CardTriageState`] (snooze / unsnooze + automatic wake-on-activity) for
    /// every card that has a recorded [`CardTriageOp`] (`OPP-06`, `[D83]`, `[D85]`, `PR-01`).
    ///
    /// When `wake_on_activity` is `true`, any subsequent causal `CardResponse`, `Resolve`, child
    /// `Card`, follow-up `Message`, or typed `Event` referencing `card_id` visited strictly after
    /// the triage entry in deterministic `canonical_sort_key()` order immediately clears the
    /// active snooze identically across all syncing peers.
    pub fn project_card_triage_map(&self, now_ms: u64) -> BTreeMap<String, CardTriageState> {
        let canonical = self.canonical_board_entries();
        let cards_by_id: BTreeMap<String, Card> = self
            .project_cards(now_ms)
            .into_iter()
            .map(|c| (c.card_id.clone(), c))
            .collect();
        let thread_to_cards: BTreeMap<String, Vec<String>> = {
            let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for card in cards_by_id.values() {
                if let Some(ref tid) = card.thread_id {
                    map.entry(tid.clone())
                        .or_default()
                        .push(card.card_id.clone());
                }
            }
            map
        };

        struct TrackedTriage {
            op: CardTriageOp,
            effective_snoozed_until_ms: Option<u64>,
            woken_by_activity: bool,
            woken_at_ms: Option<u64>,
        }

        let mut tracked: BTreeMap<String, TrackedTriage> = BTreeMap::new();

        for entry in &canonical {
            if let Some(op) = extract_card_triage(entry) {
                if op.is_recommend() {
                    // Advisory pre-triage recommendations never alter snooze state or wake cards.
                    continue;
                }
                let snoozed_until = op.snoozed_until_ms;
                tracked.insert(
                    op.card_id.clone(),
                    TrackedTriage {
                        op,
                        effective_snoozed_until_ms: snoozed_until,
                        woken_by_activity: false,
                        woken_at_ms: None,
                    },
                );
                continue;
            }

            let entry_id = entry
                .op_id
                .clone()
                .unwrap_or_else(|| format!("seq-{}", entry.seq));
            let mut referenced_cards: BTreeSet<String> = BTreeSet::new();
            match &entry.payload {
                Some(BoardPayload::CardResponse(resp)) => {
                    referenced_cards.insert(resp.card_id.clone());
                }
                Some(BoardPayload::Card(card_payload)) => {
                    if let Some(ref parent) = card_payload.parent_card_id {
                        referenced_cards.insert(parent.clone());
                    }
                    if let Some(ev) = extract_board_event(entry)
                        && let Some(cid) = ev.details.get("card_id")
                    {
                        referenced_cards.insert(cid.clone());
                    }
                }
                _ => {}
            }
            if let Some(ref reply) = entry.reply_to {
                referenced_cards.insert(reply.clone());
            }
            if let Some(ref target) = entry.resolves_op_id {
                referenced_cards.insert(target.clone());
            }
            if let Some(ref tid) = entry.thread_id {
                if cards_by_id.contains_key(tid) {
                    referenced_cards.insert(tid.clone());
                }
                if let Some(cids) = thread_to_cards.get(tid) {
                    for cid in cids {
                        referenced_cards.insert(cid.clone());
                    }
                }
            }
            referenced_cards.remove(&entry_id);

            // Because `canonical` is sorted by deterministic `canonical_sort_key()`, every entry
            // visited after `extract_card_triage(entry)` in this forward scan is canonically
            // subsequent to the latest triage op regardless of local arrival `seq` or clock skew.
            for cid in referenced_cards {
                if let Some(state) = tracked.get_mut(&cid)
                    && state.effective_snoozed_until_ms.is_some()
                    && state.op.wake_on_activity
                {
                    state.effective_snoozed_until_ms = None;
                    state.woken_by_activity = true;
                    state.woken_at_ms = Some(entry.ts_ms);
                }
            }
        }

        let mut out = BTreeMap::new();
        for (card_id, st) in tracked {
            let is_terminal = cards_by_id
                .get(&card_id)
                .is_some_and(|c| c.state.is_terminal());
            let is_snoozed = !is_terminal
                && st
                    .effective_snoozed_until_ms
                    .is_some_and(|until| now_ms < until);
            out.insert(
                card_id.clone(),
                CardTriageState {
                    card_id,
                    actor: st.op.actor,
                    snoozed_until_ms: st.effective_snoozed_until_ms,
                    wake_on_activity: st.op.wake_on_activity,
                    updated_at_ms: st.op.updated_at_ms,
                    is_snoozed,
                    woken_by_activity: st.woken_by_activity,
                    woken_at_ms: st.woken_at_ms,
                },
            );
        }
        out
    }

    /// Project durable [`CardTriageState`] for a single `card_id` (`OPP-06`).
    pub fn project_card_triage(&self, card_id: &str, now_ms: u64) -> Option<CardTriageState> {
        self.project_card_triage_map(now_ms).remove(card_id)
    }

    /// Return `true` iff `card_id` currently has an active unexpired snooze (`OPP-06`).
    pub fn is_card_snoozed(&self, card_id: &str, now_ms: u64) -> bool {
        self.project_card_triage(card_id, now_ms)
            .is_some_and(|t| t.is_snoozed)
    }

    /// Return all `Open` Board [`Card`]s addressed to `recipient` (e.g. `"user"`) for Layer-5
    /// Attention Inbox projection (`[D78]`, ADR 0020).
    ///
    /// Legacy `DecisionRequest` and `SystemAlert` entries remain surfaced via `open_decisions()`
    /// and `open_system_alerts()` for `PR-02` compatibility so callers invoking all three do not
    /// double-count them.
    pub fn open_cards_for(&self, recipient: &str, now_ms: u64) -> Vec<Card> {
        let norm_target = recipient.trim().trim_start_matches('@');
        let legacy_decision_or_alert_ids: BTreeSet<String> = self
            .board
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    BoardEntryKind::DecisionRequest | BoardEntryKind::SystemAlert
                )
            })
            .map(|e| e.op_id.clone().unwrap_or_else(|| format!("seq-{}", e.seq)))
            .collect();
        self.project_cards(now_ms)
            .into_iter()
            .filter(|c| {
                c.state == CardLifecycleState::Open
                    && !legacy_decision_or_alert_ids.contains(&c.card_id)
                    && c.to.iter().any(|t| {
                        let norm = t.trim().trim_start_matches('@');
                        norm.eq_ignore_ascii_case(norm_target) || norm.eq_ignore_ascii_case("all")
                    })
            })
            .collect()
    }

    /// Compute deterministic `seq -> thread_id` assignments across all board entries (`PR-01`).
    ///
    /// Follows `reply_to` and `resolves_op_id` pointers cycle-safely up to any ancestor's explicit
    /// `thread_id`, and includes unthreaded root entries whose `op_id` is referenced by a reply or
    /// resolution.
    fn compute_thread_assignments(&self) -> BTreeMap<u64, String> {
        let op_to_entry: BTreeMap<&str, &BoardEntry> = self
            .board
            .iter()
            .filter_map(|e| e.op_id.as_deref().map(|oid| (oid, e)))
            .collect();

        let mut assignments: BTreeMap<u64, String> = BTreeMap::new();
        let mut referenced_root_ops: BTreeSet<String> = BTreeSet::new();

        for entry in &self.board {
            if let Some(ref tid) = entry.thread_id {
                assignments.insert(entry.seq, tid.clone());
            } else if let Some(parent_op) = entry
                .reply_to
                .as_deref()
                .or(entry.resolves_op_id.as_deref())
            {
                let mut cur_op = parent_op;
                let mut visited = BTreeSet::new();
                if let Some(ref own_oid) = entry.op_id {
                    visited.insert(own_oid.as_str());
                }
                let resolved_tid = loop {
                    if !visited.insert(cur_op) {
                        break cur_op.to_owned();
                    }
                    match op_to_entry.get(cur_op) {
                        Some(ancestor) => {
                            if let Some(ref tid) = ancestor.thread_id {
                                break tid.clone();
                            }
                            if let Some(next_op) = ancestor
                                .reply_to
                                .as_deref()
                                .or(ancestor.resolves_op_id.as_deref())
                            {
                                cur_op = next_op;
                            } else {
                                break cur_op.to_owned();
                            }
                        }
                        None => break cur_op.to_owned(),
                    }
                };
                referenced_root_ops.insert(resolved_tid.clone());
                assignments.insert(entry.seq, resolved_tid);
            }
        }

        for entry in &self.board {
            if !assignments.contains_key(&entry.seq)
                && let Some(ref oid) = entry.op_id
                && referenced_root_ops.contains(oid)
            {
                assignments.insert(entry.seq, oid.clone());
            }
        }

        assignments
    }

    /// Return the resolved thread identifier for `entry`, if it participates in a thread (`[D75]`).
    pub fn entry_thread_id(&self, entry: &BoardEntry) -> Option<String> {
        let assignments = self.compute_thread_assignments();
        assignments.get(&entry.seq).cloned()
    }

    /// Group threaded Board v2 conversations deterministically (`[D75]`, `PR-01`, `PR-06`).
    pub fn list_threads(&self, open_only: bool) -> Vec<BoardThreadSummary> {
        let assignments = self.compute_thread_assignments();
        let resolutions = self.effective_resolutions();

        let mut grouped: BTreeMap<String, Vec<&BoardEntry>> = BTreeMap::new();
        for entry in &self.board {
            if let Some(tid) = assignments.get(&entry.seq) {
                grouped.entry(tid.clone()).or_default().push(entry);
            }
        }

        let mut summaries_with_key: Vec<((u64, String, String, String), BoardThreadSummary)> =
            Vec::with_capacity(grouped.len());

        for (thread_id, mut entries) in grouped {
            entries.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
            let root = entries
                .iter()
                .copied()
                .find(|e| !e.is_resolution_op())
                .unwrap_or(entries[0]);

            let mut participants_set = BTreeSet::new();
            let mut latest_seq = 0u64;
            let mut latest_ts_ms = 0u64;
            let mut open_decision_count = 0u64;
            let mut latest_thread_resolution: Option<BoardResolution> = None;

            for e in &entries {
                participants_set.insert(e.from.clone());
                latest_seq = latest_seq.max(e.seq);
                latest_ts_ms = latest_ts_ms.max(e.ts_ms);
                if !e.is_resolution_op() && e.kind == BoardEntryKind::DecisionRequest {
                    let is_res = e
                        .op_id
                        .as_deref()
                        .is_some_and(|oid| resolutions.contains_key(oid));
                    if !is_res {
                        open_decision_count += 1;
                    }
                }
                if let Some(ref res) = e.resolution {
                    latest_thread_resolution = Some(res.clone());
                }
            }

            let root_resolution = root
                .op_id
                .as_deref()
                .and_then(|oid| resolutions.get(oid))
                .cloned();
            let effective_resolution = root_resolution.clone().or(latest_thread_resolution);
            let resolved = open_decision_count == 0 && effective_resolution.is_some();

            if open_only && resolved {
                continue;
            }

            let sort_key = (
                root.lamport_ts.unwrap_or(0),
                root.origin_peer
                    .as_ref()
                    .map_or_else(String::new, |p| p.as_str().to_owned()),
                root.op_id.clone().unwrap_or_default(),
                thread_id.clone(),
            );
            summaries_with_key.push((
                sort_key,
                BoardThreadSummary {
                    thread_id,
                    root_seq: root.seq,
                    root_op_id: root.op_id.clone(),
                    root_kind: root.kind,
                    root_from: root.from.clone(),
                    root_body_preview: format_body_preview(&root.body, 120),
                    entry_count: entries.len() as u64,
                    latest_seq,
                    latest_ts_ms,
                    participants: participants_set.into_iter().collect(),
                    open_decision_count,
                    resolved,
                    resolution: effective_resolution,
                },
            ));
        }

        summaries_with_key.sort_by(|a, b| a.0.cmp(&b.0));
        summaries_with_key.into_iter().map(|(_, s)| s).collect()
    }

    /// Check whether all non-killed members have remained `Waiting` for at least `stall_timeout_ms`
    /// while open work exists using the unified [`StallMonitorEntry`] state machine; when
    /// triggered, emits a typed `BoardEventKind::StallDetected` Board Event, wakes `coordinator`,
    /// and returns a `SwarmStallAlert` (`OPP-13`, `PR-06`, ADR 0007, ADR 0021).
    /// Mark this swarm archived or unarchived and durably persist `roster.json` (`PR-06`, `PR-09`).
    ///
    /// Never removes worktrees or session logs; archiving only updates roster metadata and disarms
    /// stall-monitor readiness cleanly.
    pub async fn set_archived(&mut self, archived: bool) -> CoreResult<SwarmRoster> {
        if archived {
            self.roster.archived = true;
            if self.roster.archived_at_ms.is_none() {
                self.roster.archived_at_ms = Some(self.deps.clock.now_ms());
            }
        } else {
            self.roster.archived = false;
            self.roster.archived_at_ms = None;
        }
        let (all_waiting, has_active_workers) = self.stall_readiness();
        let now_ms = self.deps.clock.now_ms();
        if let Some(ref mut mon) = self.stall_monitor {
            mon.notify_activity();
            mon.report_waiting(
                all_waiting,
                has_active_workers && self.has_open_work,
                now_ms,
            );
        }
        self.persist_roster().await?;
        Ok(self.roster.clone())
    }

    pub async fn check_stall(&mut self) -> CoreResult<Option<SwarmStallAlert>> {
        if !self.has_open_work || self.roster.archived {
            return Ok(None);
        }
        let now_ms = self.deps.clock.now_ms();
        let Some(elapsed) = self
            .stall_monitor
            .as_mut()
            .and_then(|mon| mon.check_elapsed(now_ms))
        else {
            return Ok(None);
        };

        let waiting_members: Vec<String> = self
            .roster
            .members
            .iter()
            .filter(|(_, m)| m.state == MemberState::Waiting)
            .map(|(name, _)| name.clone())
            .collect();

        let coord_session_id = {
            let coord = self
                .roster
                .members
                .get_mut(COORDINATOR_NAME)
                .ok_or_else(|| CoreError::NotFound("swarm coordinator".to_owned()))?;
            coord.state = MemberState::Working;
            coord.session_id.clone()
        };

        self.emit(DaemonEvent::MemberStateChanged {
            swarm_id: self.roster.swarm_id.clone(),
            member: COORDINATOR_NAME.to_owned(),
            state: MemberState::Working,
        });

        // Emit a durable typed `BoardEventKind::StallDetected` Board Event as the single source
        // of truth for stall detection (`OPP-13`), preserving the one-shot `fired` latch.
        let mut details = BTreeMap::new();
        details.insert(
            "swarm_id".to_owned(),
            self.roster.swarm_id.as_str().to_owned(),
        );
        details.insert(
            "coordinator_session_id".to_owned(),
            coord_session_id.as_str().to_owned(),
        );
        details.insert("stalled_for_ms".to_owned(), elapsed.to_string());
        details.insert("fired_at_ms".to_owned(), now_ms.to_string());
        if !waiting_members.is_empty() {
            details.insert("waiting_members".to_owned(), waiting_members.join(","));
        }
        let summary = format!(
            "Swarm '{}' stalled: all active members waiting for {elapsed}ms",
            self.roster.swarm_id
        );
        let event_payload = BoardEventPayload {
            event_kind: BoardEventKind::StallDetected,
            summary: summary.clone(),
            details,
        };
        let data_json = serde_json::to_value(&event_payload)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let card_payload = CardPayload {
            title: Some(format!("event:{}", BoardEventKind::StallDetected)),
            parent_card_id: None,
            to: Vec::new(),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Custom {
                type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                schema_version: 1,
                body_md: summary.clone(),
                actions: Vec::new(),
                data_json: Some(data_json),
            },
        };
        let _ = self
            .append_board_entry_and_wakeups(
                SYSTEM_ACTOR_NAME,
                format!("[event:{}] {summary}", BoardEventKind::StallDetected),
                Vec::new(),
                now_ms,
                false,
                None,
                None,
                None,
                BoardEntryV2Fields {
                    delegated_by: None,
                    kind: BoardEntryKind::Card,
                    thread_id: None,
                    reply_to: None,
                    payload: Some(BoardPayload::Card(Box::new(card_payload))),
                    resolves_op_id: None,
                    resolution: None,
                },
            )
            .await?;

        Ok(Some(SwarmStallAlert {
            swarm_id: self.roster.swarm_id.clone(),
            coordinator_session_id: coord_session_id,
            stalled_for_ms: elapsed,
            waiting_members,
        }))
    }

    fn refresh_stall_timer(&mut self) {
        let (all_waiting, _has_active_workers) = self.stall_readiness();
        let now_ms = self.deps.clock.now_ms();
        let has_open_work = self.has_open_work;
        if let Some(ref mut mon) = self.stall_monitor {
            mon.report_waiting(all_waiting, has_open_work, now_ms);
        }
    }

    fn build_fresh_worker_tree(
        &self,
        session_id: &SessionId,
        worker_name: &str,
        workspace_path: &str,
        model: &ModelConfig,
        brief: &str,
        now_ms: u64,
    ) -> CoreResult<SessionTree> {
        let mut tree = SessionTree::new();
        let root_id = EntryId::from(self.deps.rng.next_id("ent"));
        tree.append(SessionEntry {
            id: root_id.clone(),
            parent_id: None,
            ts_ms: now_ms,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: session_id.clone(),
                project_key: self.roster.swarm_id.as_str().to_owned(),
                workspace_path: normalize_posix_path(workspace_path),
                title: Some(format!("swarm:{} ({worker_name})", self.roster.title)),
                model: model.clone(),
                created_at_ms: now_ms,
                head_id: Some(root_id.clone()),
                swarm_id: Some(self.roster.swarm_id.clone()),
                agent_name: Some(worker_name.to_owned()),
                is_reflector: false,
                direnv_mode: self.direnv_mode,
            }),
            idempotency_key: None,
        })?;

        if !brief.trim().is_empty() {
            let brief_id = EntryId::from(self.deps.rng.next_id("ent"));
            tree.append(SessionEntry {
                id: brief_id,
                parent_id: Some(root_id),
                ts_ms: now_ms,
                kind: EntryKind::UserMessage {
                    text: brief.to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            })?;
        }
        Ok(tree)
    }

    #[allow(clippy::too_many_arguments)]
    fn clone_session_tree_for_fork(
        &self,
        source: &SessionTree,
        session_id: &SessionId,
        worker_name: &str,
        workspace_path: &str,
        model: &ModelConfig,
        brief: &str,
        now_ms: u64,
    ) -> CoreResult<SessionTree> {
        let source_head = source.head_id().cloned();
        let mut cloned = SessionTree::new();

        for (idx, entry_id) in source.entry_ids().iter().enumerate() {
            let mut entry = source
                .get(entry_id)
                .ok_or_else(|| CoreError::EntryNotFound(entry_id.clone()))?
                .clone();

            if idx == 0
                && let EntryKind::SessionMeta(ref mut meta) = entry.kind
            {
                meta.session_id = session_id.clone();
                meta.workspace_path = normalize_posix_path(workspace_path);
                meta.swarm_id = Some(self.roster.swarm_id.clone());
                meta.agent_name = Some(worker_name.to_owned());
                meta.title = Some(format!("swarm:{} ({worker_name})", self.roster.title));
                meta.created_at_ms = now_ms;
            }
            cloned.append(entry)?;
        }

        // Preserve exact active branch head from the forked parent session.
        if let Some(ref head_id) = source_head {
            cloned.switch_branch(head_id)?;
        }

        // If the forked worker's requested model differs from the copied branch's effective model
        // (including after any parent ModelChange entries), append a durable ModelChange entry.
        let mut effective_model: Option<ModelConfig> = None;
        for entry in cloned.active_branch()? {
            match &entry.kind {
                EntryKind::SessionMeta(meta) => effective_model = Some(meta.model.clone()),
                EntryKind::ModelChange { model: m } => effective_model = Some(m.clone()),
                _ => {}
            }
        }
        if effective_model.as_ref() != Some(model) {
            let model_change_id = EntryId::from(self.deps.rng.next_id("ent"));
            cloned.append(SessionEntry {
                id: model_change_id,
                parent_id: cloned.head_id().cloned(),
                ts_ms: now_ms,
                kind: EntryKind::ModelChange {
                    model: model.clone(),
                },
                idempotency_key: None,
            })?;
        }

        if !brief.trim().is_empty() {
            let brief_id = EntryId::from(self.deps.rng.next_id("ent"));
            cloned.append(SessionEntry {
                id: brief_id,
                parent_id: cloned.head_id().cloned(),
                ts_ms: now_ms,
                kind: EntryKind::UserMessage {
                    text: brief.to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            })?;
        }
        Ok(cloned)
    }

    async fn persist_roster(&self) -> CoreResult<()> {
        let roster_path = join_posix_path(&self.swarm_dir, "roster.json");
        let workspace_backends = self
            .workspace_handles
            .iter()
            .map(|(k, h)| (k.clone(), h.backend.clone()))
            .collect();
        let persisted = PersistedSwarmRoster {
            roster: self.roster.clone(),
            shared_cached_content: self.shared_cached_content.clone(),
            workspace_backends,
            remote_dispatched_members: self.remote_dispatched_members.clone(),
            direnv_mode: self.direnv_mode,
        };
        let json = serde_json::to_string_pretty(&persisted)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.deps
            .fs
            .write_bytes(&roster_path, json.as_bytes())
            .await
    }

    fn session_path_for(swarm_dir: &str, member_name: &str) -> String {
        join_posix_path(
            &join_posix_path(swarm_dir, "sessions"),
            &format!("{member_name}.jsonl"),
        )
    }

    fn emit(&self, event: DaemonEvent) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.unbounded_send(event);
        }
    }
}

/// Backfill `parent` from `spawned_by` and compute cycle-safe `depth` deterministically
/// when loading legacy `roster.json` files (ADR 0014, `[D45]`).
fn backfill_hierarchy(members: &mut BTreeMap<String, SwarmMember>) {
    for (name, member) in members.iter_mut() {
        if name == COORDINATOR_NAME {
            member.parent = None;
            member.depth = 0;
        } else if member.parent.is_none() {
            member.parent = member.spawned_by.clone();
        }
    }

    let parents: BTreeMap<String, Option<String>> = members
        .iter()
        .map(|(name, m)| (name.clone(), m.parent.clone()))
        .collect();

    for (name, member) in members.iter_mut() {
        if name == COORDINATOR_NAME {
            member.depth = 0;
            continue;
        }
        let mut visited = BTreeSet::new();
        visited.insert(name.clone());
        let mut depth = 0u32;
        let mut cur = parents.get(name).and_then(|p| p.clone());
        while let Some(parent_name) = cur {
            if !visited.insert(parent_name.clone()) {
                break;
            }
            depth = depth.saturating_add(1);
            cur = parents.get(&parent_name).and_then(|gp| gp.clone());
        }
        member.depth = depth;
    }
}

fn build_tree_node_recursive(
    member: &SwarmMember,
    members: &BTreeMap<String, SwarmMember>,
    children_by_parent: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
) -> SwarmTreeNode {
    visited.insert(member.name.clone());
    let mut children = Vec::new();
    if let Some(child_names) = children_by_parent.get(&member.name) {
        for child_name in child_names {
            if !visited.contains(child_name)
                && let Some(child_member) = members.get(child_name)
            {
                children.push(build_tree_node_recursive(
                    child_member,
                    members,
                    children_by_parent,
                    visited,
                ));
            }
        }
    }
    SwarmTreeNode {
        name: member.name.clone(),
        parent: member.parent.clone(),
        depth: member.depth,
        state: member.state,
        model: member.model.model.clone(),
        workspace_mode: member.workspace_mode,
        branch: member.branch.clone(),
        session_id: member.session_id.clone(),
        children,
    }
}

fn visit_postorder(
    node: &str,
    children_by_parent: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    if !visited.insert(node.to_owned()) {
        return;
    }
    if let Some(children) = children_by_parent.get(node) {
        for child in children {
            visit_postorder(child, children_by_parent, visited, out);
        }
    }
    out.push(node.to_owned());
}

/// Validate that a swarm worker slug is non-empty, lowercase ASCII (`[a-z0-9][a-z0-9_-]*`),
/// and does not collide with any reserved system, owner, broadcast, or built-in skill actor slug
/// (`OPP-10`, `PR-08`, ADR 0021).
pub fn validate_member_slug(name: &str) -> CoreResult<()> {
    if name.is_empty() {
        return Err(CoreError::InvalidEntry(
            "swarm member name must not be empty".to_owned(),
        ));
    }
    if is_reserved_system_slug(name) {
        return Err(CoreError::InvalidEntry(format!(
            "swarm member name '{name}' is reserved"
        )));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(CoreError::InvalidEntry(format!(
            "swarm member name '{name}' must start with a lowercase letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(CoreError::InvalidEntry(format!(
            "swarm member name '{name}' must contain only lowercase ASCII letters, digits, '-', or '_'"
        )));
    }
    Ok(())
}

/// Deterministically parse `@mention` and `@all` targets from a message body plus explicit `--to`
/// recipients, ignoring email addresses like `alice@example.com` as well as Markdown fenced code
/// blocks (```` ``` ```` / `~~~`) and inline code spans (`` `...` ``) (ADR 0007, PR-06).
pub fn parse_mentions(body: &str, explicit_to: &[String]) -> Vec<String> {
    let mut targets = BTreeSet::new();

    for raw in explicit_to {
        let cleaned = raw.trim().trim_start_matches('@').to_ascii_lowercase();
        if !cleaned.is_empty() {
            targets.insert(cleaned);
        }
    }

    let bytes = body.as_bytes();
    let mut fence: Option<(u8, usize)> = None;
    let mut para_start: Option<usize> = None;
    let mut line_start = 0usize;

    while line_start < bytes.len() {
        let mut line_end = line_start;
        while line_end < bytes.len() && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let next_line_start = if line_end < bytes.len() {
            line_end + 1
        } else {
            line_end
        };
        let raw_line = &bytes[line_start..line_end];
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);

        if let Some((fence_char, fence_len)) = fence {
            if is_closing_fence(line, fence_char, fence_len) {
                fence = None;
            }
        } else if let Some(opened) = parse_opening_fence(line) {
            if let Some(start) = para_start.take() {
                scan_mentions_in_paragraph(&body[start..line_start], &mut targets);
            }
            fence = Some(opened);
        } else if is_blank_line(line) {
            if let Some(start) = para_start.take() {
                scan_mentions_in_paragraph(&body[start..line_start], &mut targets);
            }
        } else if para_start.is_none() {
            para_start = Some(line_start);
        }

        line_start = next_line_start;
    }

    if let Some(start) = para_start {
        scan_mentions_in_paragraph(&body[start..], &mut targets);
    }

    targets.into_iter().collect()
}

fn trim_leading_ws(line: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    &line[i..]
}

fn is_blank_line(line: &[u8]) -> bool {
    trim_leading_ws(line).is_empty()
}

fn parse_opening_fence(line: &[u8]) -> Option<(u8, usize)> {
    let rest = trim_leading_ws(line);
    let first = *rest.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let mut count = 0usize;
    while count < rest.len() && rest[count] == first {
        count += 1;
    }
    if count < 3 {
        return None;
    }
    let info = &rest[count..];
    // Per CommonMark, a backtick fence info string cannot contain backticks
    // (otherwise the line contains an inline code span such as ```@foo```).
    if first == b'`' && info.contains(&b'`') {
        return None;
    }
    Some((first, count))
}

fn is_closing_fence(line: &[u8], fence_char: u8, fence_len: usize) -> bool {
    let rest = trim_leading_ws(line);
    let mut count = 0usize;
    while count < rest.len() && rest[count] == fence_char {
        count += 1;
    }
    count >= fence_len && trim_leading_ws(&rest[count..]).is_empty()
}

fn scan_mentions_in_paragraph(para: &str, targets: &mut BTreeSet<String>) {
    let bytes = para.as_bytes();

    // Pre-index contiguous backtick runs by length for linear-pass matching with
    // zero quadratic backtracking on unclosed backticks.
    let mut runs_by_len: BTreeMap<usize, VecDeque<(usize, usize)>> = BTreeMap::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'`' {
            let start = idx;
            while idx < bytes.len() && bytes[idx] == b'`' {
                idx += 1;
            }
            runs_by_len
                .entry(idx - start)
                .or_default()
                .push_back((start, idx));
        } else {
            idx += 1;
        }
    }

    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let run_len = i - run_start;
            if let Some(queue) = runs_by_len.get_mut(&run_len) {
                while let Some(&(pos, _)) = queue.front() {
                    if pos <= run_start {
                        queue.pop_front();
                    } else {
                        break;
                    }
                }
                if let Some(&(_, close_end)) = queue.front() {
                    queue.pop_front();
                    i = close_end;
                }
            }
            continue;
        }

        if bytes[i] == b'@' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'-'
                        || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let token = para[start..end].to_ascii_lowercase();
                    if token == "cos" && end < bytes.len() && bytes[end] == b'/' {
                        // Phase 1 `@cos/<slug>` mention parsing: match `cos/` followed by a valid
                        // slug `[a-zA-Z0-9][a-zA-Z0-9_-]*` with no trailing slash or second slash.
                        // Strictly parsing only — zero automatic agent wakeups!
                        let slug_start = end + 1;
                        let mut slug_end = slug_start;
                        if slug_start < bytes.len() && bytes[slug_start].is_ascii_alphanumeric() {
                            slug_end += 1;
                            while slug_end < bytes.len()
                                && (bytes[slug_end].is_ascii_alphanumeric()
                                    || bytes[slug_end] == b'-'
                                    || bytes[slug_end] == b'_')
                            {
                                slug_end += 1;
                            }
                        }
                        let has_extra_slash = slug_end < bytes.len() && bytes[slug_end] == b'/';
                        if slug_end > slug_start && !has_extra_slash {
                            targets.insert(para[start..slug_end].to_ascii_lowercase());
                            i = slug_end;
                            continue;
                        }
                        // Malformed `@cos/`, `@cos/foo/bar`, or `@cos/-bad`: consume slash chain
                        // without truncating to `"cos"`.
                        let mut skip = end + 1;
                        while skip < bytes.len()
                            && (bytes[skip].is_ascii_alphanumeric()
                                || bytes[skip] == b'-'
                                || bytes[skip] == b'_'
                                || bytes[skip] == b'/')
                        {
                            skip += 1;
                        }
                        i = skip;
                        continue;
                    }
                    targets.insert(token);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn normalize_optional_cached_content(raw: Option<String>) -> CoreResult<Option<String>> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "cached_content resource name must not be empty".to_owned(),
                ));
            }
            Ok(Some(trimmed.to_owned()))
        }
    }
}

fn normalize_required_board_id(label: &str, raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidEntry(format!(
            "board {label} must not be empty"
        )));
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidEntry(format!(
            "invalid board {label}: must be <= 256 chars and contain no control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn normalize_optional_board_id(label: &str, raw: Option<String>) -> CoreResult<Option<String>> {
    match raw {
        None => Ok(None),
        Some(value) => Ok(Some(normalize_required_board_id(label, &value)?)),
    }
}

fn normalize_resolution_metadata(
    res: BoardResolution,
    from: &str,
    ts_ms: u64,
    resolver_op_id: &str,
) -> BoardResolution {
    BoardResolution {
        status: res.status,
        chosen_option: res
            .chosen_option
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        rationale: res
            .rationale
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        resolved_by: res
            .resolved_by
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(from.to_owned())),
        resolved_at_ms: res.resolved_at_ms.or(Some(ts_ms)),
        resolver_op_id: res
            .resolver_op_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(resolver_op_id.to_owned())),
    }
}

fn format_body_preview(body: &str, max_chars: usize) -> String {
    let first_line = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_else(|| body.trim());
    let count = first_line.chars().count();
    if count <= max_chars {
        first_line.to_owned()
    } else {
        let take_n = max_chars.saturating_sub(3);
        let mut preview: String = first_line.chars().take(take_n).collect();
        preview.push_str("...");
        preview
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mentions_ignores_inline_code_and_fenced_blocks() {
        let body = concat!(
            "Ping @worker-1 (not `@ghost-1`, not `` `@ghost-2` ``, adjacent `code`@worker-2 is outside).\n",
            "Use `\\` to escape `@ghost-3` and email dev@example.com.\n",
            "```@ghost-inline``` and @checker\n",
            "```bash\n",
            "epsilon board post --to @ghost-4 \"hi @all\"\n",
            "```\n",
            "    ````markdown\n",
            "    ```\n",
            "    @ghost-nested\n",
            "    ````\n",
            "~~~rust\r\n",
            "// @ghost-tilde\r\n",
            "~~~\r\n",
            "Done @coordinator!\n",
        );
        assert_eq!(
            parse_mentions(body, &["@explicit-target".to_owned()]),
            vec![
                "checker",
                "coordinator",
                "explicit-target",
                "worker-1",
                "worker-2",
            ]
        );
    }

    #[test]
    fn parse_mentions_explicit_to_honored_even_with_code_only_body() {
        let body = "```\n@ghost\n```\n`@ghost-2`";
        assert_eq!(
            parse_mentions(body, &["@worker-1".to_owned(), "all".to_owned()]),
            vec!["all", "worker-1"]
        );
    }

    #[test]
    fn parse_mentions_handles_unclosed_backticks_and_fences_safely() {
        // Unclosed inline backtick is literal text, so trailing mentions still parse.
        assert_eq!(
            parse_mentions("Oops ` typo, notify @worker-1", &[]),
            vec!["worker-1"]
        );

        // Unclosed backtick in paragraph 1 does not swallow paragraph 2's mention.
        assert_eq!(
            parse_mentions(
                "Para 1 has `unclosed.\n\nHey @worker-2 check `@ghost`.",
                &[]
            ),
            vec!["worker-2"]
        );

        // Unclosed fenced code blocks run to EOF without panicking.
        assert_eq!(
            parse_mentions("Before @worker-1\n```bash\n@ghost-inside\n", &[]),
            vec!["worker-1"]
        );
        assert_eq!(
            parse_mentions("Before @worker-2\n~~~\n@ghost-tilde\n", &[]),
            vec!["worker-2"]
        );

        // Many distinct unclosed backtick run lengths complete linearly without backtracking.
        let mut adversarial = String::new();
        for run_len in 1..=250 {
            for _ in 0..run_len {
                adversarial.push('`');
            }
            adversarial.push(' ');
        }
        adversarial.push_str("@worker-fast");
        assert_eq!(parse_mentions(&adversarial, &[]), vec!["worker-fast"]);
    }

    struct TestClock(u64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    struct TestRng(std::sync::atomic::AtomicU64);
    impl RngSource for TestRng {
        fn next_u64(&self) -> u64 {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct TestFs(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);

    #[async_trait::async_trait]
    impl WorkspaceFs for TestFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::NotFound(path.to_owned()))
        }
        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
        }
        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.0
                .lock()
                .unwrap()
                .insert(path.to_owned(), data.to_vec());
            Ok(())
        }
        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.0.lock().unwrap();
            let entry = guard.entry(path.to_owned()).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }
        async fn exists(&self, path: &str) -> CoreResult<bool> {
            Ok(self.0.lock().unwrap().contains_key(path))
        }
        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }
        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
    }

    struct TestWorkspace;

    #[async_trait::async_trait]
    impl WorkspaceBackend for TestWorkspace {
        fn name(&self) -> &'static str {
            "test"
        }
        async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
            Ok(true)
        }
        async fn create(
            &self,
            repo_path: &str,
            name: &str,
            mode: WorkspaceMode,
        ) -> CoreResult<WorkspaceHandle> {
            Ok(WorkspaceHandle {
                name: name.to_owned(),
                path: repo_path.to_owned(),
                branch: None,
                mode,
                backend: "test".to_owned(),
            })
        }
        async fn fork(
            &self,
            source: &WorkspaceHandle,
            new_name: &str,
        ) -> CoreResult<WorkspaceHandle> {
            Ok(WorkspaceHandle {
                name: new_name.to_owned(),
                path: source.path.clone(),
                branch: None,
                mode: WorkspaceMode::Fork,
                backend: "test".to_owned(),
            })
        }
        async fn is_dirty(
            &self,
            _handle: &WorkspaceHandle,
        ) -> CoreResult<crate::seams::DirtyStatus> {
            Ok(crate::seams::DirtyStatus::default())
        }
        async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
            Ok(())
        }
        async fn salvage(
            &self,
            _handle: &WorkspaceHandle,
        ) -> CoreResult<crate::seams::SalvageReport> {
            Ok(crate::seams::SalvageReport::default())
        }
    }

    struct TestStubSigner(String);
    impl SignatureSigner for TestStubSigner {
        fn public_key_hex(&self) -> String {
            self.0.clone()
        }
        fn sign(&self, _payload: &[u8]) -> String {
            format!("sig-{}", self.0)
        }
    }

    struct TestStubVerifier;
    impl SignatureVerifier for TestStubVerifier {
        fn verify(&self, public_key_hex: &str, _payload: &[u8], signature_hex: &str) -> bool {
            signature_hex == format!("sig-{public_key_hex}")
        }
    }

    #[test]
    fn board_v2_core_kinds_open_tracking_and_fail_closed_reload() {
        use epsilon_proto::{AlertSeverity, BoardResolutionStatus};

        futures::executor::block_on(async {
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(7))),
                fs: fs.clone(),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-core-v2")),
                    title: "Core Board v2".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-core-v2".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            let peer_hex = "a".repeat(64);
            let peer_id = PeerId::parse(&peer_hex).expect("peer id");
            let signer = TestStubSigner(peer_hex);
            let verifier = TestStubVerifier;

            // Plain default post emits v1 `SyncOpKind::BoardPost`.
            let (_m_entry, m_env, _) = sw
                .post_board_v2_signed(
                    "coordinator",
                    "plain v1",
                    &[],
                    false,
                    BoardEntryKind::Message,
                    None,
                    None,
                    None,
                    peer_id.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("plain v1 post");
            assert!(matches!(m_env.kind, SyncOpKind::BoardPost { .. }));

            // Mismatched kind & payload fails closed (`PR-08`).
            let bad = sw
                .post_board_v2_signed(
                    "coordinator",
                    "bad",
                    &[],
                    false,
                    BoardEntryKind::Handoff,
                    None,
                    None,
                    Some(BoardPayload::SystemAlert {
                        severity: AlertSeverity::Error,
                        code: "ERR".to_owned(),
                        details: BTreeMap::new(),
                    }),
                    peer_id.clone(),
                    &signer,
                    &verifier,
                )
                .await;
            assert!(bad.is_err());

            // DecisionRequest + SystemAlert populate `open_decisions()` and `open_system_alerts()`.
            let (dec, dec_env, _) = sw
                .post_board_v2_signed(
                    "coordinator",
                    "Decide A or B",
                    &[],
                    false,
                    BoardEntryKind::DecisionRequest,
                    Some("thr-1".to_owned()),
                    None,
                    Some(BoardPayload::DecisionRequest {
                        question: "Decide A or B".to_owned(),
                        options: vec!["A".to_owned(), "B".to_owned()],
                        recommended: Some("A".to_owned()),
                        blocking: true,
                    }),
                    peer_id.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("post decision");
            assert!(matches!(dec_env.kind, SyncOpKind::BoardPostV2 { .. }));

            let (alert, _, _) = sw
                .post_board_v2_signed(
                    "coordinator",
                    "Disk warning",
                    &[],
                    false,
                    BoardEntryKind::SystemAlert,
                    None,
                    None,
                    Some(BoardPayload::SystemAlert {
                        severity: AlertSeverity::Warning,
                        code: "DISK_LOW".to_owned(),
                        details: BTreeMap::new(),
                    }),
                    peer_id.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("post alert");

            assert_eq!(sw.open_decisions().len(), 1);
            assert_eq!(sw.open_system_alerts().len(), 1);

            // Resolve both and verify open projections drop to 0.
            sw.resolve_board_entry_signed(
                "user",
                dec.op_id.as_deref().unwrap(),
                BoardResolution {
                    status: BoardResolutionStatus::Approved,
                    chosen_option: Some("A".to_owned()),
                    rationale: None,
                    resolved_by: None,
                    resolved_at_ms: None,
                    resolver_op_id: None,
                },
                "Approved A",
                peer_id.clone(),
                &signer,
                &verifier,
            )
            .await
            .expect("resolve decision");
            sw.resolve_board_entry_signed(
                "user",
                alert.op_id.as_deref().unwrap(),
                BoardResolution {
                    status: BoardResolutionStatus::Dismissed,
                    chosen_option: None,
                    rationale: Some("Disk cleaned".to_owned()),
                    resolved_by: None,
                    resolved_at_ms: None,
                    resolver_op_id: None,
                },
                "Dismissed",
                peer_id,
                &signer,
                &verifier,
            )
            .await
            .expect("resolve alert");

            assert!(sw.open_decisions().is_empty());
            assert!(sw.open_system_alerts().is_empty());
            assert_eq!(sw.board_entries(0).len(), 5);

            // Reload succeeds cleanly; corrupt mismatched kind/payload line fails closed.
            let reloaded = SwarmManager::load(deps.clone(), "/sw-core-v2")
                .await
                .expect("reload swarm");
            assert!(reloaded.open_decisions().is_empty());
            assert!(reloaded.open_system_alerts().is_empty());

            let board_path = "/sw-core-v2/board.jsonl";
            let bad_line = r#"{"seq":6,"swarm_id":"sw-core-v2","from":"user","mentions":[],"body":"bad","ts_ms":1,"kind":"handoff","payload":{"type":"system_alert","severity":"error","code":"X"}}"#;
            fs.append_line(board_path, bad_line)
                .await
                .expect("append bad line");
            let corrupt = SwarmManager::load(deps, "/sw-core-v2").await;
            assert!(
                corrupt.is_err(),
                "corrupt payload/kind mismatch must fail closed on reload"
            );
        });
    }

    #[test]
    fn card_projection_clamps_approval_ttl_to_min_and_enforces_monotonic_lifecycle() {
        futures::executor::block_on(async {
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(9))),
                fs: fs.clone(),
                workspace: Arc::new(TestWorkspace),
            };
            let _sw = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-card-guard")),
                    title: "Card Guard".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-card-guard".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            let board_path = "/sw-card-guard/board.jsonl";
            // 1. Approval card with outer expires_at_ms (99_000) > inner expires_at_ms (5_000).
            let appr_line = serde_json::to_string(&BoardEntry {
                seq: 1,
                swarm_id: SwarmId::from("sw-card-guard"),
                from: "coordinator".to_owned(),
                delegated_by: None,
                mentions: vec![],
                body: "approval".to_owned(),
                ts_ms: 1_000,
                op_id: Some("op-appr".to_owned()),
                origin_peer: Some(PeerId::from("peer-a")),
                lamport_ts: Some(1),
                kind: BoardEntryKind::Card,
                thread_id: None,
                reply_to: None,
                payload: Some(BoardPayload::Card(Box::new(epsilon_proto::CardPayload {
                    title: Some("Appr".to_owned()),
                    parent_card_id: None,
                    to: vec!["user".to_owned()],
                    expires_at_ms: Some(99_000),
                    dedup_key: None,
                    reply_to_member: None,
                    kind: CardKind::Approval {
                        approval_id: "a1".to_owned(),
                        dispatch_id: "d1".to_owned(),
                        payload_sha256: "aa".repeat(32),
                        target_peer_id: None,
                        expires_at_ms: 5_000,
                        summary: "Approve?".to_owned(),
                    },
                }))),
                resolves_op_id: None,
                resolution: None,
            })
            .expect("serialize appr");
            fs.append_line(board_path, &appr_line)
                .await
                .expect("append");

            // 2. Question card + valid response + legacy/replayed response trying to regress to Open.
            let q_line = serde_json::to_string(&BoardEntry {
                seq: 2,
                swarm_id: SwarmId::from("sw-card-guard"),
                from: "coordinator".to_owned(),
                delegated_by: None,
                mentions: vec![],
                body: "q".to_owned(),
                ts_ms: 1_100,
                op_id: Some("op-q".to_owned()),
                origin_peer: Some(PeerId::from("peer-a")),
                lamport_ts: Some(2),
                kind: BoardEntryKind::Card,
                thread_id: None,
                reply_to: None,
                payload: Some(BoardPayload::Card(Box::new(epsilon_proto::CardPayload {
                    title: None,
                    parent_card_id: None,
                    to: vec!["user".to_owned()],
                    expires_at_ms: None,
                    dedup_key: None,
                    reply_to_member: None,
                    kind: CardKind::Question {
                        prompt: "Q?".to_owned(),
                        choices: vec![],
                        multi_select: false,
                        allow_freeform: true,
                    },
                }))),
                resolves_op_id: None,
                resolution: None,
            })
            .expect("serialize q");
            fs.append_line(board_path, &q_line).await.expect("append");

            let resp_ok = serde_json::to_string(&BoardEntry {
                seq: 3,
                swarm_id: SwarmId::from("sw-card-guard"),
                from: "user".to_owned(),
                delegated_by: None,
                mentions: vec![],
                body: "ans".to_owned(),
                ts_ms: 1_200,
                op_id: Some("op-r1".to_owned()),
                origin_peer: Some(PeerId::from("peer-a")),
                lamport_ts: Some(3),
                kind: BoardEntryKind::CardResponse,
                thread_id: None,
                reply_to: Some("op-q".to_owned()),
                payload: Some(BoardPayload::CardResponse(Box::new(
                    epsilon_proto::CardResponsePayload {
                        card_id: "op-q".to_owned(),
                        selected_choices: vec![],
                        action: None,
                        text: Some("yes".to_owned()),
                        data_json: None,
                        next_state: Some(CardLifecycleState::Responded),
                        delivery_status: None,
                        resumed_targets: Vec::new(),
                    },
                ))),
                resolves_op_id: None,
                resolution: None,
            })
            .expect("serialize r1");
            fs.append_line(board_path, &resp_ok).await.expect("append");

            let resp_regress = serde_json::to_string(&BoardEntry {
                seq: 4,
                swarm_id: SwarmId::from("sw-card-guard"),
                from: "user".to_owned(),
                delegated_by: None,
                mentions: vec![],
                body: "regress".to_owned(),
                ts_ms: 1_300,
                op_id: Some("op-r2".to_owned()),
                origin_peer: Some(PeerId::from("peer-a")),
                lamport_ts: Some(4),
                kind: BoardEntryKind::CardResponse,
                thread_id: None,
                reply_to: Some("op-q".to_owned()),
                payload: Some(BoardPayload::CardResponse(Box::new(
                    epsilon_proto::CardResponsePayload {
                        card_id: "op-q".to_owned(),
                        selected_choices: vec![],
                        action: None,
                        text: Some("reopen".to_owned()),
                        data_json: None,
                        next_state: Some(CardLifecycleState::Open),
                        delivery_status: None,
                        resumed_targets: Vec::new(),
                    },
                ))),
                resolves_op_id: None,
                resolution: None,
            })
            .expect("serialize r2");
            fs.append_line(board_path, &resp_regress)
                .await
                .expect("append");

            let reloaded = SwarmManager::load(deps, "/sw-card-guard")
                .await
                .expect("reload");

            let appr = reloaded.project_card("op-appr", 5_000).expect("appr card");
            assert_eq!(appr.expires_at_ms, Some(5_000));
            assert_eq!(appr.state, CardLifecycleState::Expired);

            let q = reloaded.project_card("op-q", 5_000).expect("q card");
            assert_eq!(
                q.state,
                CardLifecycleState::Responded,
                "Responded must never regress back to Open"
            );
        });
    }

    #[test]
    fn card_prose_mentions_do_not_trigger_worker_wakeups_locally_or_via_sync() {
        futures::executor::block_on(async {
            let deps_a = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(11))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw_a = SwarmManager::create(
                deps_a,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-card-mentions")),
                    title: "card mention isolation".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-card-mentions-a".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm a");
            sw_a.add_worker(AddWorkerRequest {
                requester: "coordinator".to_owned(),
                name: "worker-1".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "stand by".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add worker-1 a");
            sw_a.set_member_state("worker-1", MemberState::Waiting)
                .await
                .expect("waiting a");

            let deps_b = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(22))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw_b = SwarmManager::create(
                deps_b,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-card-mentions")),
                    title: "card mention isolation".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-card-mentions-b".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm b");
            sw_b.add_worker(AddWorkerRequest {
                requester: "coordinator".to_owned(),
                name: "worker-1".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "stand by".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add worker-1 b");
            sw_b.set_member_state("worker-1", MemberState::Waiting)
                .await
                .expect("waiting b");

            let peer_hex = "a".repeat(64);
            let peer_id = PeerId::parse(&peer_hex).expect("peer id");
            let signer = TestStubSigner(peer_hex);
            let verifier = TestStubVerifier;

            let card_payload = epsilon_proto::CardPayload {
                kind: epsilon_proto::CardKind::Question {
                    prompt: "Should @all and @worker-1 stop receiving @user prose pings?"
                        .to_owned(),
                    choices: vec![],
                    multi_select: false,
                    allow_freeform: true,
                },
                to: vec!["user".to_owned()],
                title: Some("Routing @all question".to_owned()),
                parent_card_id: None,
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
            };
            let (entry, env, wake_ups) = sw_a
                .post_board_v2_signed(
                    "self-reflect",
                    "[card:question] Routing @all question - Should @all and @worker-1 stop receiving @user prose pings?",
                    &["user".to_owned()],
                    false,
                    BoardEntryKind::Card,
                    None,
                    None,
                    Some(BoardPayload::Card(Box::new(card_payload))),
                    peer_id,
                    &signer,
                    &verifier,
                )
                .await
                .expect("post card");

            assert_eq!(entry.mentions, vec!["user".to_owned()]);
            assert!(
                wake_ups.is_empty(),
                "Card prose mentioning @all/@worker-1 must not emit worker wake-ups: {wake_ups:?}"
            );

            let synced = sw_b
                .apply_remote_sync_envelope(env, 1_700_000_000_000, None, &verifier)
                .await
                .expect("apply synced card envelope");
            let synced_entry = synced.board_entry.expect("synced board entry");
            assert_eq!(synced_entry.mentions, vec!["user".to_owned()]);
            assert!(
                synced.wake_ups.is_empty(),
                "Synced Card prose mentioning @all/@worker-1 must not emit worker wake-ups: {:?}",
                synced.wake_ups
            );
        });
    }

    #[test]
    fn validate_member_slug_rejects_reserved_identities_including_chief_of_staff() {
        for reserved in [
            COORDINATOR_NAME,
            "all",
            "user",
            "self-reflect",
            "chief-of-staff",
        ] {
            let err = validate_member_slug(reserved)
                .expect_err(&format!("reserved slug '{reserved}' must be rejected"));
            assert!(
                err.to_string().contains("reserved"),
                "unexpected error for '{reserved}': {err}"
            );
        }
        assert!(validate_member_slug("worker-1").is_ok());
        assert!(validate_member_slug("cos-helper").is_ok());
    }

    #[test]
    fn coordinator_board_catchup_scopes_to_coordinator_all_and_unmentioned_only() {
        futures::executor::block_on(async {
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(31))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-coord-catchup")),
                    title: "Card #167 Option A".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-coord-catchup".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-2.5-flash"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "ui-director".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "direct ui".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add ui-director");
            sw.add_worker(AddWorkerRequest {
                requester: "ui-director".to_owned(),
                name: "ui-maker".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "build ui".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add ui-maker");

            // Seq 1: specialist post mentioning ONLY @ui-director -> must NOT be bundled into
            // @coordinator's unread catch-up.
            let (m1, w1) = sw
                .post_board("ui-maker", "@ui-director depth-2 slice ready", &[], false)
                .await
                .expect("seq 1");
            assert_eq!(m1.seq, 1);
            assert_eq!(w1.len(), 1);
            assert_eq!(w1[0].member, "ui-director");

            // Seq 2: unmentioned status post -> MUST be delivered to @coordinator on catch-up.
            let (m2, w2) = sw
                .post_board("ui-maker", "background asset compile finished", &[], false)
                .await
                .expect("seq 2");
            assert_eq!(m2.seq, 2);
            assert!(w2.is_empty());

            // Seq 3: @coordinator mention wakes coordinator with [2, 3] (excluding seq 1!).
            let (m3, w3) = sw
                .post_board("ui-director", "@coordinator wave summary ready", &[], false)
                .await
                .expect("seq 3");
            assert_eq!(m3.seq, 3);
            assert_eq!(w3.len(), 1);
            assert_eq!(w3[0].member, COORDINATOR_NAME);
            let coord_seqs_3: Vec<u64> = w3[0].unread_messages.iter().map(|m| m.seq).collect();
            assert_eq!(
                coord_seqs_3,
                vec![2, 3],
                "@coordinator catch-up must include unmentioned + @coordinator and exclude @ui-director-only seq 1"
            );

            // @coordinator can still inspect full board on demand via board_tail.
            let tail_seqs: Vec<u64> = sw.board_tail(0).into_iter().map(|m| m.seq).collect();
            assert_eq!(tail_seqs, vec![1, 2, 3]);

            // Seq 4: another @ui-director-only post.
            let (m4, _) = sw
                .post_board("ui-maker", "@ui-director follow-up diff", &[], false)
                .await
                .expect("seq 4");
            assert_eq!(m4.seq, 4);

            // Seq 5: @all broadcast wakes @coordinator with ONLY [5] (excluding seq 4!).
            let (m5, w5) = sw
                .post_board("ui-director", "@all merge freeze", &[], false)
                .await
                .expect("seq 5");
            assert_eq!(m5.seq, 5);
            let coord_w5 = w5
                .iter()
                .find(|w| w.member == COORDINATOR_NAME)
                .expect("coordinator wakes on @all");
            let coord_seqs_5: Vec<u64> = coord_w5.unread_messages.iter().map(|m| m.seq).collect();
            assert_eq!(
                coord_seqs_5,
                vec![5],
                "@coordinator @all wake-up must deliver seq 5 without bundling @ui-director-only seq 4"
            );
        });
    }

    #[test]
    fn card_response_prose_mentions_do_not_trigger_worker_wakeups_locally_or_via_sync() {
        futures::executor::block_on(async {
            let deps_a = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(41))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw_a = SwarmManager::create(
                deps_a,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-card-resp-mentions")),
                    title: "Card #245".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-a".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-2.5-flash"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm a");
            sw_a.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "worker-1".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "stand by".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add worker-1 a");
            sw_a.set_member_state("worker-1", MemberState::Waiting)
                .await
                .expect("waiting a");

            let deps_b = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(51))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw_b = SwarmManager::create(
                deps_b,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-card-resp-mentions")),
                    title: "Card #245".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-b".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-2.5-flash"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm b");
            sw_b.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "worker-1".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "stand by".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add worker-1 b");
            sw_b.set_member_state("worker-1", MemberState::Waiting)
                .await
                .expect("waiting b");

            let peer_hex = "b".repeat(64);
            let peer_id = PeerId::parse(&peer_hex).expect("peer id");
            let signer = TestStubSigner(peer_hex);
            let verifier = TestStubVerifier;

            // Case 1: CardResponse addressed to to=["coordinator"] whose text contains @all and @worker-1.
            let resp_to_coord = epsilon_proto::CardResponsePayload {
                card_id: "op-167".to_owned(),
                selected_choices: vec!["option-a".to_owned()],
                action: None,
                text: Some(
                    "Pick Option (A): scope catch-up instead of waking @all or @worker-1"
                        .to_owned(),
                ),
                data_json: None,
                next_state: Some(CardLifecycleState::Responded),
                delivery_status: None,
                resumed_targets: Vec::new(),
            };
            let (entry_c, env_c, wakes_c) = sw_a
                .post_board_v2_signed(
                    "user",
                    "[card_response:op-167] Option (A): do not wake @all or @worker-1",
                    &[COORDINATOR_NAME.to_owned()],
                    false,
                    BoardEntryKind::CardResponse,
                    Some("op-167".to_owned()),
                    Some("op-167".to_owned()),
                    Some(BoardPayload::CardResponse(Box::new(resp_to_coord))),
                    peer_id.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("post card response to coordinator");

            assert_eq!(entry_c.mentions, vec![COORDINATOR_NAME.to_owned()]);
            assert_eq!(
                wakes_c.len(),
                1,
                "only coordinator should wake: {wakes_c:?}"
            );
            assert_eq!(wakes_c[0].member, COORDINATOR_NAME);
            assert_eq!(sw_a.member("worker-1").unwrap().state, MemberState::Waiting);

            let synced_c = sw_b
                .apply_remote_sync_envelope(env_c, 1_700_000_000_000, None, &verifier)
                .await
                .expect("sync card response to coordinator");
            assert_eq!(
                synced_c.board_entry.expect("entry").mentions,
                vec![COORDINATOR_NAME.to_owned()]
            );
            assert_eq!(synced_c.wake_ups.len(), 1);
            assert_eq!(synced_c.wake_ups[0].member, COORDINATOR_NAME);
            assert_eq!(sw_b.member("worker-1").unwrap().state, MemberState::Waiting);

            // Case 2: CardResponse addressed to to=["user"] whose text contains @all and @worker-1.
            let resp_to_user = epsilon_proto::CardResponsePayload {
                card_id: "op-245".to_owned(),
                selected_choices: vec![],
                action: Some("ack".to_owned()),
                text: Some("Acknowledged @all and @worker-1 prose mention leak".to_owned()),
                data_json: None,
                next_state: Some(CardLifecycleState::Resolved),
                delivery_status: None,
                resumed_targets: Vec::new(),
            };
            let (entry_u, env_u, wakes_u) = sw_a
                .post_board_v2_signed(
                    COORDINATOR_NAME,
                    "[card_response:op-245] Acknowledged @all and @worker-1 prose mention leak",
                    &["user".to_owned()],
                    false,
                    BoardEntryKind::CardResponse,
                    Some("op-245".to_owned()),
                    Some("op-245".to_owned()),
                    Some(BoardPayload::CardResponse(Box::new(resp_to_user))),
                    peer_id,
                    &signer,
                    &verifier,
                )
                .await
                .expect("post card response to user");

            assert_eq!(entry_u.mentions, vec!["user".to_owned()]);
            assert!(
                wakes_u.is_empty(),
                "CardResponse to user mentioning @all/@worker-1 must emit zero worker wake-ups: {wakes_u:?}"
            );

            let synced_u = sw_b
                .apply_remote_sync_envelope(env_u, 1_700_000_000_000, None, &verifier)
                .await
                .expect("sync card response to user");
            assert_eq!(
                synced_u.board_entry.expect("entry").mentions,
                vec!["user".to_owned()]
            );
            assert!(
                synced_u.wake_ups.is_empty(),
                "Synced CardResponse to user mentioning @all/@worker-1 must emit zero worker wake-ups: {:?}",
                synced_u.wake_ups
            );
        });
    }

    #[test]
    fn parent_merged_refs_resolves_live_spawning_parent_branch_only() {
        struct BranchedTestWorkspace;

        #[async_trait::async_trait]
        impl WorkspaceBackend for BranchedTestWorkspace {
            fn name(&self) -> &'static str {
                "test"
            }
            async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
                Ok(true)
            }
            async fn create(
                &self,
                repo_path: &str,
                name: &str,
                mode: WorkspaceMode,
            ) -> CoreResult<WorkspaceHandle> {
                Ok(WorkspaceHandle {
                    name: name.to_owned(),
                    path: format!("{repo_path}/{name}"),
                    branch: (mode != WorkspaceMode::Inherit).then(|| format!("epsilon/{name}")),
                    mode,
                    backend: "test".to_owned(),
                })
            }
            async fn fork(
                &self,
                source: &WorkspaceHandle,
                new_name: &str,
            ) -> CoreResult<WorkspaceHandle> {
                Ok(WorkspaceHandle {
                    name: new_name.to_owned(),
                    path: format!("{}/{new_name}", source.path),
                    branch: Some(format!("epsilon/{new_name}")),
                    mode: WorkspaceMode::Fork,
                    backend: "test".to_owned(),
                })
            }
            async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<crate::DirtyStatus> {
                Ok(crate::DirtyStatus::default())
            }
            async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
                Ok(())
            }
            async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<crate::SalvageReport> {
                Ok(crate::SalvageReport::default())
            }
        }

        futures::executor::block_on(async {
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(61))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(BranchedTestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-parent-refs")),
                    title: "Card #166".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-parent-refs".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-2.5-flash"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "ui-director".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "direct ui".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add ui-director");
            sw.add_worker(AddWorkerRequest {
                requester: "ui-director".to_owned(),
                name: "ui-maker".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "build ui".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add ui-maker");

            // Depth-1 director was spawned by coordinator (Inherit, no branch) -> empty extra refs.
            assert!(sw.parent_merged_refs("ui-director").is_empty());
            // Depth-2 child was spawned by ui-director -> resolves ui-director's branch.
            assert_eq!(
                sw.parent_merged_refs("ui-maker"),
                vec!["epsilon/ui-director".to_owned()]
            );
            // Unknown member -> empty.
            assert!(sw.parent_merged_refs("nonexistent").is_empty());

            // Once parent is killed, parent_merged_refs fails closed (returns empty).
            sw.kill_worker(COORDINATOR_NAME, "ui-director", true)
                .await
                .expect("kill ui-director");
            assert!(sw.parent_merged_refs("ui-maker").is_empty());
        });
    }

    struct TestAtomicClock(std::sync::atomic::AtomicU64);
    impl Clock for TestAtomicClock {
        fn now_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn pr02_read_side_upcasting_collapses_all_five_legacy_kinds_losslessly() {
        futures::executor::block_on(async {
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(10_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: fs.clone(),
                workspace: Arc::new(TestWorkspace),
            };
            let _sw = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-upcast")),
                    title: "Upcast".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-upcast".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            let board_path = "/sw-upcast/board.jsonl";
            let legacy_entries = vec![
                BoardEntry {
                    seq: 1,
                    swarm_id: SwarmId::from("sw-upcast"),
                    from: "coordinator".to_owned(),
                    delegated_by: None,
                    mentions: vec!["user".to_owned()],
                    body: "Choose storage?".to_owned(),
                    ts_ms: 10_001,
                    op_id: Some("op-dec".to_owned()),
                    origin_peer: Some(PeerId::from("a".repeat(64))),
                    lamport_ts: Some(1),
                    kind: BoardEntryKind::DecisionRequest,
                    thread_id: Some("thr-1".to_owned()),
                    reply_to: None,
                    payload: Some(BoardPayload::DecisionRequest {
                        question: "Choose storage?".to_owned(),
                        options: vec!["sqlite".to_owned(), "jsonl".to_owned()],
                        recommended: Some("jsonl".to_owned()),
                        blocking: true,
                    }),
                    resolves_op_id: None,
                    resolution: None,
                },
                BoardEntry {
                    seq: 2,
                    swarm_id: SwarmId::from("sw-upcast"),
                    from: "worker-1".to_owned(),
                    delegated_by: None,
                    mentions: vec!["coordinator".to_owned()],
                    body: "Ready for merge".to_owned(),
                    ts_ms: 10_002,
                    op_id: Some("op-ho".to_owned()),
                    origin_peer: Some(PeerId::from("a".repeat(64))),
                    lamport_ts: Some(2),
                    kind: BoardEntryKind::Handoff,
                    thread_id: None,
                    reply_to: None,
                    payload: Some(BoardPayload::Handoff {
                        branch: Some("epsilon/w1".to_owned()),
                        commit: Some("abc123".to_owned()),
                        tree: Some("def456".to_owned()),
                        artifacts: vec!["tests:pass".to_owned()],
                        next_owner: Some("reviewer".to_owned()),
                    }),
                    resolves_op_id: None,
                    resolution: None,
                },
                BoardEntry {
                    seq: 3,
                    swarm_id: SwarmId::from("sw-upcast"),
                    from: "coordinator".to_owned(),
                    delegated_by: None,
                    mentions: vec![],
                    body: "Implement OPP-05".to_owned(),
                    ts_ms: 10_003,
                    op_id: Some("op-task".to_owned()),
                    origin_peer: Some(PeerId::from("a".repeat(64))),
                    lamport_ts: Some(3),
                    kind: BoardEntryKind::TaskCard,
                    thread_id: None,
                    reply_to: None,
                    payload: Some(BoardPayload::TaskCard {
                        task_id: "T-42".to_owned(),
                        title: "Upcast board".to_owned(),
                        owner: Some("worker-1".to_owned()),
                        status: Some("in_progress".to_owned()),
                        acceptance: vec!["zero regressions".to_owned()],
                    }),
                    resolves_op_id: None,
                    resolution: None,
                },
                BoardEntry {
                    seq: 4,
                    swarm_id: SwarmId::from("sw-upcast"),
                    from: "reviewer".to_owned(),
                    delegated_by: None,
                    mentions: vec!["worker-1".to_owned()],
                    body: "No refutation found".to_owned(),
                    ts_ms: 10_004,
                    op_id: Some("op-rev".to_owned()),
                    origin_peer: Some(PeerId::from("a".repeat(64))),
                    lamport_ts: Some(4),
                    kind: BoardEntryKind::ReviewVerdict,
                    thread_id: None,
                    reply_to: Some("op-ho".to_owned()),
                    payload: Some(BoardPayload::ReviewVerdict {
                        outcome: ReviewOutcome::NoRefutation,
                        target_commit: Some("abc123".to_owned()),
                        findings: vec!["clean".to_owned()],
                    }),
                    resolves_op_id: None,
                    resolution: None,
                },
                BoardEntry {
                    seq: 5,
                    swarm_id: SwarmId::from("sw-upcast"),
                    from: "system".to_owned(),
                    delegated_by: None,
                    mentions: vec!["user".to_owned()],
                    body: "Worktree dirty".to_owned(),
                    ts_ms: 10_005,
                    op_id: Some("op-alert".to_owned()),
                    origin_peer: Some(PeerId::from("a".repeat(64))),
                    lamport_ts: Some(5),
                    kind: BoardEntryKind::SystemAlert,
                    thread_id: None,
                    reply_to: None,
                    payload: Some(BoardPayload::SystemAlert {
                        severity: AlertSeverity::Error,
                        code: "PR09_DIRTY".to_owned(),
                        details: BTreeMap::from([("branch".to_owned(), "epsilon/w1".to_owned())]),
                    }),
                    resolves_op_id: None,
                    resolution: None,
                },
            ];
            for e in &legacy_entries {
                assert_eq!(canonical_board_kind(e), CanonicalBoardKind::Card);
                fs.append_line(board_path, &serde_json::to_string(e).unwrap())
                    .await
                    .unwrap();
            }

            let reloaded = SwarmManager::load(deps, "/sw-upcast")
                .await
                .expect("reload");

            let cards = reloaded.project_cards(10_100);
            assert_eq!(cards.len(), 5, "all 5 legacy kinds must upcast into Cards");

            let dec = reloaded.project_card("op-dec", 10_100).unwrap();
            assert!(matches!(
                dec.kind,
                CardKind::Question { ref prompt, ref choices, .. }
                    if prompt == "Choose storage?"
                        && choices.len() == 2
                        && choices[1].description.as_deref() == Some("recommended")
            ));

            let ho = reloaded.project_card("op-ho", 10_100).unwrap();
            assert!(ho.to.contains(&"reviewer".to_owned()));
            assert!(matches!(
                ho.kind,
                CardKind::Handoff { ref branch, ref commit, ref checks, .. }
                    if branch.as_deref() == Some("epsilon/w1")
                        && commit.as_deref() == Some("abc123")
                        && checks == &vec!["tests:pass".to_owned()]
            ));

            let task = reloaded.project_card("op-task", 10_100).unwrap();
            assert!(task.to.contains(&"worker-1".to_owned()));
            assert!(matches!(
                task.kind,
                CardKind::Custom { ref type_tag, data_json: Some(ref val), .. }
                    if type_tag == LEGACY_TASK_CARD_TYPE_TAG && val["task_id"] == "T-42"
            ));

            let rev = reloaded.project_card("op-rev", 10_100).unwrap();
            assert!(matches!(
                rev.kind,
                CardKind::Review { ref target_card_id, verdict: ReviewOutcome::NoRefutation, ref findings }
                    if target_card_id == "op-ho" && findings == &vec!["clean".to_owned()]
            ));

            let alert = reloaded.project_card("op-alert", 10_100).unwrap();
            assert!(matches!(
                alert.kind,
                CardKind::Alert { severity: AlertSeverity::Error, ref code, ref details, .. }
                    if code == "PR09_DIRTY" && details.get("branch").map(String::as_str) == Some("epsilon/w1")
            ));

            // PR-02 inbox anti-duplication: open_cards_for("user") skips legacy DecisionRequest & SystemAlert.
            assert!(
                reloaded.open_cards_for("user", 10_100).is_empty(),
                "legacy DecisionRequest/SystemAlert must stay on open_decisions/open_system_alerts"
            );
            assert_eq!(reloaded.open_decisions().len(), 1);
            assert_eq!(reloaded.open_system_alerts().len(), 1);
        });
    }

    #[test]
    fn durable_card_triage_snooze_unsnooze_reload_and_wake_on_activity() {
        futures::executor::block_on(async {
            let clock = Arc::new(TestAtomicClock(std::sync::atomic::AtomicU64::new(10_000)));
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: clock.clone(),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: fs.clone(),
                workspace: Arc::new(TestWorkspace),
            };
            let peer = PeerId::from("a".repeat(64));
            let signer = TestStubSigner(peer.as_str().to_owned());
            let verifier = TestStubVerifier;

            let mut sw = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-triage")),
                    title: "Triage".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-triage".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            let card_payload = CardPayload {
                title: Some("Release?".to_owned()),
                parent_card_id: None,
                to: vec!["user".to_owned()],
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Question {
                    prompt: "Ship now?".to_owned(),
                    choices: vec![],
                    multi_select: false,
                    allow_freeform: true,
                },
            };
            let (card_entry, _, _) = sw
                .post_board_v2_signed(
                    COORDINATOR_NAME,
                    "Ship now?",
                    &[],
                    false,
                    BoardEntryKind::Card,
                    Some("thr-release".to_owned()),
                    None,
                    Some(BoardPayload::Card(Box::new(card_payload))),
                    peer.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("post card");
            let card_id = card_entry.op_id.clone().unwrap();

            // Snooze until 50_000 with wake_on_activity = true.
            clock.0.store(11_000, std::sync::atomic::Ordering::SeqCst);
            let (triage_entry, _, st) = sw
                .triage_card_signed(
                    CardTriageOp {
                        card_id: card_id.clone(),
                        actor: "user".to_owned(),
                        snoozed_until_ms: Some(50_000),
                        wake_on_activity: true,
                        updated_at_ms: 11_000,

                        recommendation: None,
                    },
                    None,
                    peer.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("triage snooze");
            assert_eq!(
                canonical_board_kind(&triage_entry),
                CanonicalBoardKind::Event
            );
            assert!(st.is_snoozed);
            assert!(!st.woken_by_activity);
            // Triage meta-card must never pollute project_cards().
            assert_eq!(sw.project_cards(11_000).len(), 1);

            // Survives reload from WorkspaceFs.
            let mut reloaded = SwarmManager::load(deps, "/sw-triage")
                .await
                .expect("reload");
            assert!(reloaded.is_card_snoozed(&card_id, 20_000));
            assert!(!reloaded.is_card_snoozed(&card_id, 50_000));

            // New follow-up Message referencing the card wakes it automatically!
            clock.0.store(12_000, std::sync::atomic::Ordering::SeqCst);
            reloaded
                .post_board_v2_signed(
                    COORDINATOR_NAME,
                    "Updated diff attached",
                    &[],
                    false,
                    BoardEntryKind::Message,
                    Some("thr-release".to_owned()),
                    Some(card_id.clone()),
                    None,
                    peer.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("follow-up msg");

            let after_wake = reloaded
                .project_card_triage(&card_id, 12_500)
                .expect("triage present");
            assert!(!after_wake.is_snoozed);
            assert!(after_wake.woken_by_activity);
            assert_eq!(after_wake.woken_at_ms, Some(12_000));

            // Re-snooze with wake_on_activity = false -> follow-up does NOT wake until explicit unsnooze.
            clock.0.store(13_000, std::sync::atomic::Ordering::SeqCst);
            reloaded
                .triage_card_signed(
                    CardTriageOp {
                        card_id: card_id.clone(),
                        actor: "user".to_owned(),
                        snoozed_until_ms: Some(60_000),
                        wake_on_activity: false,
                        updated_at_ms: 13_000,

                        recommendation: None,
                    },
                    None,
                    peer.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("re-snooze");
            clock.0.store(14_000, std::sync::atomic::Ordering::SeqCst);
            reloaded
                .post_board_v2_signed(
                    COORDINATOR_NAME,
                    "Still snoozed ping",
                    &[],
                    false,
                    BoardEntryKind::Message,
                    None,
                    Some(card_id.clone()),
                    None,
                    peer.clone(),
                    &signer,
                    &verifier,
                )
                .await
                .expect("follow-up while wake_on_activity=false");
            assert!(reloaded.is_card_snoozed(&card_id, 14_500));

            // Explicit unsnooze (snoozed_until_ms = None) clears snooze.
            clock.0.store(15_000, std::sync::atomic::Ordering::SeqCst);
            let (_, _, unsnoozed) = reloaded
                .triage_card_signed(
                    CardTriageOp {
                        card_id: card_id.clone(),
                        actor: "user".to_owned(),
                        snoozed_until_ms: None,
                        wake_on_activity: false,
                        updated_at_ms: 15_000,

                        recommendation: None,
                    },
                    None,
                    peer,
                    &signer,
                    &verifier,
                )
                .await
                .expect("explicit unsnooze");
            assert!(!unsnoozed.is_snoozed);
            assert!(unsnoozed.snoozed_until_ms.is_none());
        });
    }

    #[test]
    fn remote_sync_rejects_spoofed_approval_card_fail_closed() {
        futures::executor::block_on(async {
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(20_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut receiver = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-appr-anti-spoof")),
                    title: "AntiSpoof".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-appr-anti-spoof".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            let remote_peer = PeerId::from("b".repeat(64));
            let remote_signer = TestStubSigner(remote_peer.as_str().to_owned());
            let remote_sync = OfflineSwarmSync::new(SwarmId::from("sw-appr-anti-spoof"));
            let spoofed_env = remote_sync.create_signed_envelope(
                "op-spoof-appr",
                remote_peer,
                20_001,
                SyncOpKind::BoardPostV2 {
                    from: "coordinator".to_owned(),
                    mentions: vec![],
                    body: "Spoofed approval".to_owned(),
                    entry_kind: BoardEntryKind::Card,
                    thread_id: None,
                    reply_to: None,
                    payload: Some(BoardPayload::Card(Box::new(CardPayload {
                        title: Some("Spoof".to_owned()),
                        parent_card_id: None,
                        to: vec!["user".to_owned()],
                        expires_at_ms: Some(90_000),
                        dedup_key: None,
                        reply_to_member: None,
                        kind: CardKind::Approval {
                            approval_id: "appr-spoof".to_owned(),
                            dispatch_id: "disp-spoof".to_owned(),
                            payload_sha256: "aa".repeat(32),
                            target_peer_id: None,
                            expires_at_ms: 90_000,
                            summary: "Spoofed".to_owned(),
                        },
                    }))),
                    delegated_by: None,
                },
                &remote_signer,
            );

            let err = receiver
                .apply_remote_sync_envelope(spoofed_env, 20_002, None, &TestStubVerifier)
                .await
                .expect_err("remote CardKind::Approval MUST fail closed");
            assert!(
                err.to_string().contains("CardKind::Approval"),
                "unexpected error: {err}"
            );
            assert!(receiver.project_cards(20_002).is_empty());
            assert_eq!(receiver.last_board_seq(), 0);
        });
    }

    #[test]
    fn multi_peer_card_triage_out_of_order_convergence() {
        futures::executor::block_on(async {
            let swarm_id = SwarmId::from("sw-triage-converge");
            let peer_a = PeerId::from("a".repeat(64));
            let peer_b = PeerId::from("b".repeat(64));
            let signer_a = TestStubSigner(peer_a.as_str().to_owned());
            let signer_b = TestStubSigner(peer_b.as_str().to_owned());
            let verifier = TestStubVerifier;

            // Author 3 envelopes: Card (L=1), earlier Activity (L=2), later Triage snooze (L=3).
            // Activity has a LATER wall-clock ts_ms than Triage (clock skew), and on Node 2 it
            // arrives AFTER Triage (local arrival `activity.seq > triage.seq`). In canonical
            // causal order, Activity (L=2) precedes Triage (L=3), so BOTH peers MUST stay snoozed!
            let mut author_a = OfflineSwarmSync::new(swarm_id.clone());
            let mut author_b = OfflineSwarmSync::new(swarm_id.clone());

            let card_env = author_a.create_signed_envelope(
                "op-card-1",
                peer_a.clone(),
                10_000,
                SyncOpKind::BoardPostV2 {
                    from: COORDINATOR_NAME.to_owned(),
                    mentions: vec![],
                    body: "Approve release?".to_owned(),
                    entry_kind: BoardEntryKind::Card,
                    thread_id: Some("thr-1".to_owned()),
                    reply_to: None,
                    payload: Some(BoardPayload::Card(Box::new(CardPayload {
                        title: Some("Release".to_owned()),
                        parent_card_id: None,
                        to: vec!["user".to_owned()],
                        expires_at_ms: None,
                        dedup_key: None,
                        reply_to_member: None,
                        kind: CardKind::Question {
                            prompt: "Approve?".to_owned(),
                            choices: vec![],
                            multi_select: false,
                            allow_freeform: true,
                        },
                    }))),
                    delegated_by: None,
                },
                &signer_a,
            );
            author_a
                .apply_peer_signed(card_env.clone(), &verifier)
                .unwrap();
            author_b
                .apply_peer_signed(card_env.clone(), &verifier)
                .unwrap();

            // Activity from peer_b at lamport=2, skewed ts_ms=15_000.
            let early_activity_env = author_b.create_signed_envelope(
                "op-act-early",
                peer_b.clone(),
                15_000,
                SyncOpKind::BoardPostV2 {
                    from: COORDINATOR_NAME.to_owned(),
                    mentions: vec![],
                    body: "Early comment before snooze".to_owned(),
                    entry_kind: BoardEntryKind::Message,
                    thread_id: Some("thr-1".to_owned()),
                    reply_to: Some("op-card-1".to_owned()),
                    payload: None,
                    delegated_by: None,
                },
                &signer_b,
            );
            author_b
                .apply_peer_signed(early_activity_env.clone(), &verifier)
                .unwrap();
            author_a
                .apply_peer_signed(early_activity_env.clone(), &verifier)
                .unwrap();

            // Triage snooze from peer_a at lamport=3 (causally AFTER early_activity_env), ts_ms=12_000.
            let triage_op = CardTriageOp {
                card_id: "op-card-1".to_owned(),
                actor: "user".to_owned(),
                snoozed_until_ms: Some(90_000),
                wake_on_activity: true,
                updated_at_ms: 12_000,

                recommendation: None,
            };
            let triage_env = author_a.create_signed_envelope(
                "op-triage-1",
                peer_a.clone(),
                12_000,
                SyncOpKind::BoardPostV2 {
                    from: "user".to_owned(),
                    mentions: vec![],
                    body: "[card_triage:op-card-1] snoozed".to_owned(),
                    entry_kind: BoardEntryKind::Card,
                    thread_id: None,
                    reply_to: Some("op-card-1".to_owned()),
                    payload: Some(BoardPayload::Card(Box::new(CardPayload {
                        title: Some("card_triage:op-card-1".to_owned()),
                        parent_card_id: Some("op-card-1".to_owned()),
                        to: vec![],
                        expires_at_ms: None,
                        dedup_key: None,
                        reply_to_member: None,
                        kind: CardKind::Custom {
                            type_tag: CARD_TRIAGE_TYPE_TAG.to_owned(),
                            schema_version: 1,
                            body_md: "[card_triage:op-card-1] snoozed".to_owned(),
                            data_json: Some(serde_json::to_value(&triage_op).unwrap()),
                            actions: vec![],
                        },
                    }))),
                    delegated_by: None,
                },
                &signer_a,
            );
            author_a
                .apply_peer_signed(triage_env.clone(), &verifier)
                .unwrap();

            let make_node = |dir: &str| {
                let swarm_id = swarm_id.clone();
                let dir = dir.to_owned();
                async move {
                    let deps = SwarmDeps {
                        clock: Arc::new(TestClock(20_000)),
                        rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                        fs: Arc::new(TestFs::default()),
                        workspace: Arc::new(TestWorkspace),
                    };
                    SwarmManager::create(
                        deps,
                        CreateSwarmConfig {
                            swarm_id: Some(swarm_id),
                            title: "Converge".to_owned(),
                            base_repo_path: "/repo".to_owned(),
                            swarm_dir: dir,
                            coordinator_model: ModelConfig::new("gemini-4-neon"),
                            stall_timeout_ms: None,
                            project: None,
                        },
                    )
                    .await
                    .expect("create node")
                }
            };

            // Node 1 receives in causal order: card -> early_activity -> triage.
            let mut node1 = make_node("/sw-node1").await;
            node1
                .apply_remote_sync_envelope(card_env.clone(), 20_000, None, &verifier)
                .await
                .unwrap();
            node1
                .apply_remote_sync_envelope(early_activity_env.clone(), 20_001, None, &verifier)
                .await
                .unwrap();
            node1
                .apply_remote_sync_envelope(triage_env.clone(), 20_002, None, &verifier)
                .await
                .unwrap();

            // Node 2 receives OUT OF ORDER: card -> triage (seq=2) -> early_activity (seq=3)!
            let mut node2 = make_node("/sw-node2").await;
            node2
                .apply_remote_sync_envelope(card_env, 20_000, None, &verifier)
                .await
                .unwrap();
            node2
                .apply_remote_sync_envelope(triage_env.clone(), 20_001, None, &verifier)
                .await
                .unwrap();
            node2
                .apply_remote_sync_envelope(early_activity_env, 20_002, None, &verifier)
                .await
                .unwrap();

            let map1 = node1.project_card_triage_map(25_000);
            let map2 = node2.project_card_triage_map(25_000);
            assert_eq!(map1, map2, "out-of-order peers MUST converge identically");
            assert!(map1["op-card-1"].is_snoozed);
            assert!(!map1["op-card-1"].woken_by_activity);

            // Now peer_b posts a causally SUBSEQUENT activity (lamport=4) with a skewed EARLIER
            // wall-clock ts_ms=11_000 (< triage.updated_at_ms=12_000). Both peers MUST wake!
            author_b.apply_peer_signed(triage_env, &verifier).unwrap();
            let late_activity_env = author_b.create_signed_envelope(
                "op-act-late",
                peer_b,
                11_000,
                SyncOpKind::BoardPostV2 {
                    from: COORDINATOR_NAME.to_owned(),
                    mentions: vec![],
                    body: "Post-snooze wake activity".to_owned(),
                    entry_kind: BoardEntryKind::Message,
                    thread_id: Some("thr-1".to_owned()),
                    reply_to: Some("op-card-1".to_owned()),
                    payload: None,
                    delegated_by: None,
                },
                &signer_b,
            );
            node1
                .apply_remote_sync_envelope(late_activity_env.clone(), 26_000, None, &verifier)
                .await
                .unwrap();
            node2
                .apply_remote_sync_envelope(late_activity_env, 26_000, None, &verifier)
                .await
                .unwrap();

            let woken1 = node1.project_card_triage_map(27_000);
            let woken2 = node2.project_card_triage_map(27_000);
            assert_eq!(woken1, woken2);
            assert!(!woken1["op-card-1"].is_snoozed);
            assert!(woken1["op-card-1"].woken_by_activity);
        });
    }

    #[test]
    fn remote_sync_blocks_unauthorized_termination_of_receiver_approval_card() {
        futures::executor::block_on(async {
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(30_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: fs.clone(),
                workspace: Arc::new(TestWorkspace),
            };
            let local_peer = PeerId::from("a".repeat(64));
            let remote_peer = PeerId::from("b".repeat(64));
            let local_signer = TestStubSigner(local_peer.as_str().to_owned());
            let remote_signer = TestStubSigner(remote_peer.as_str().to_owned());
            let verifier = TestStubVerifier;

            let mut receiver = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-appr-term")),
                    title: "ApprTerm".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-appr-term".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            // Local receiver daemon admits a CardKind::Approval signed by local_peer.
            let (appr_entry, _, _) = receiver
                .post_board_v2_signed(
                    COORDINATOR_NAME,
                    "Approve remote dispatch?",
                    &[],
                    false,
                    BoardEntryKind::Card,
                    None,
                    None,
                    Some(BoardPayload::Card(Box::new(CardPayload {
                        title: Some("Approval".to_owned()),
                        parent_card_id: None,
                        to: vec!["user".to_owned()],
                        expires_at_ms: Some(90_000),
                        dedup_key: None,
                        reply_to_member: None,
                        kind: CardKind::Approval {
                            approval_id: "appr-local-1".to_owned(),
                            dispatch_id: "disp-1".to_owned(),
                            payload_sha256: "11".repeat(32),
                            target_peer_id: Some(local_peer.clone()),
                            expires_at_ms: 90_000,
                            summary: "Local receiver approval".to_owned(),
                        },
                    }))),
                    local_peer.clone(),
                    &local_signer,
                    &verifier,
                )
                .await
                .expect("admit local approval");
            let appr_id = appr_entry.op_id.clone().expect("op_id");

            // Remote peer tries to terminate it with a CardResponse -> MUST fail closed.
            let remote_sync = OfflineSwarmSync::new(SwarmId::from("sw-appr-term"));
            let forged_resp = remote_sync.create_signed_envelope(
                "op-forged-resp",
                remote_peer.clone(),
                30_001,
                SyncOpKind::BoardPostV2 {
                    from: "user".to_owned(),
                    mentions: vec![],
                    body: "Forged approve".to_owned(),
                    entry_kind: BoardEntryKind::CardResponse,
                    thread_id: None,
                    reply_to: Some(appr_id.clone()),
                    payload: Some(BoardPayload::CardResponse(Box::new(
                        epsilon_proto::CardResponsePayload {
                            card_id: appr_id.clone(),
                            selected_choices: vec![],
                            action: Some("approve_once".to_owned()),
                            text: None,
                            data_json: None,
                            next_state: Some(CardLifecycleState::Resolved),
                            delivery_status: None,
                            resumed_targets: Vec::new(),
                        },
                    ))),
                    delegated_by: None,
                },
                &remote_signer,
            );
            let resp_err = receiver
                .apply_remote_sync_envelope(forged_resp, 30_002, None, &verifier)
                .await
                .expect_err("remote CardResponse to receiver Approval MUST fail closed");
            assert!(resp_err.to_string().contains("CardKind::Approval"));

            // Remote peer tries to resolve it with BoardResolve -> MUST fail closed.
            let forged_resolve = remote_sync.create_signed_envelope(
                "op-forged-resolve",
                remote_peer.clone(),
                30_003,
                SyncOpKind::BoardResolve {
                    from: "user".to_owned(),
                    target_op_id: appr_id.clone(),
                    resolution: BoardResolution {
                        status: BoardResolutionStatus::Approved,
                        chosen_option: None,
                        rationale: Some("forged".to_owned()),
                        resolved_by: Some("user".to_owned()),
                        resolved_at_ms: Some(30_003),
                        resolver_op_id: None,
                    },
                    body: "Forged resolve".to_owned(),
                },
                &remote_signer,
            );
            let res_err = receiver
                .apply_remote_sync_envelope(forged_resolve, 30_004, None, &verifier)
                .await
                .expect_err("remote BoardResolve on receiver Approval MUST fail closed");
            assert!(res_err.to_string().contains("CardKind::Approval"));

            let card = receiver.project_card(&appr_id, 30_005).expect("card");
            assert_eq!(card.state, CardLifecycleState::Open);
            assert!(card.responses.is_empty());

            // Defense-in-depth: even if foreign-origin CardResponse & Resolve rows are injected
            // directly into board.jsonl on disk, project_cards() & resolved_board_entries() ignore
            // them completely!
            let injected_resp = BoardEntry {
                seq: 2,
                swarm_id: SwarmId::from("sw-appr-term"),
                from: "user".to_owned(),
                mentions: vec![],
                body: "Injected foreign response".to_owned(),
                ts_ms: 30_010,
                op_id: Some("op-injected-resp".to_owned()),
                origin_peer: Some(remote_peer.clone()),
                lamport_ts: Some(10),
                kind: BoardEntryKind::CardResponse,
                thread_id: None,
                reply_to: Some(appr_id.clone()),
                payload: Some(BoardPayload::CardResponse(Box::new(
                    epsilon_proto::CardResponsePayload {
                        card_id: appr_id.clone(),
                        selected_choices: vec![],
                        action: Some("approve_once".to_owned()),
                        text: None,
                        data_json: None,
                        next_state: Some(CardLifecycleState::Resolved),
                        delivery_status: None,
                        resumed_targets: Vec::new(),
                    },
                ))),
                resolves_op_id: None,
                resolution: None,
                delegated_by: None,
            };
            let injected_resolve = BoardEntry {
                seq: 3,
                swarm_id: SwarmId::from("sw-appr-term"),
                from: "user".to_owned(),
                mentions: vec![],
                body: "Injected foreign resolve".to_owned(),
                ts_ms: 30_011,
                op_id: Some("op-injected-resolve".to_owned()),
                origin_peer: Some(remote_peer),
                lamport_ts: Some(11),
                kind: BoardEntryKind::Message,
                thread_id: None,
                reply_to: Some(appr_id.clone()),
                payload: None,
                resolves_op_id: Some(appr_id.clone()),
                resolution: Some(BoardResolution {
                    status: BoardResolutionStatus::Approved,
                    chosen_option: None,
                    rationale: None,
                    resolved_by: Some("user".to_owned()),
                    resolved_at_ms: Some(30_011),
                    resolver_op_id: None,
                }),
                delegated_by: None,
            };
            let board_path = "/sw-appr-term/board.jsonl";
            let mut raw = fs.read_to_string(board_path).await.unwrap();
            raw.push_str(&serde_json::to_string(&injected_resp).unwrap());
            raw.push('\n');
            raw.push_str(&serde_json::to_string(&injected_resolve).unwrap());
            raw.push('\n');
            fs.write_bytes(board_path, raw.as_bytes()).await.unwrap();

            let mut reloaded = SwarmManager::load(deps, "/sw-appr-term")
                .await
                .expect("reload");
            let reloaded_card = reloaded.project_card(&appr_id, 30_020).expect("card");
            assert_eq!(reloaded_card.state, CardLifecycleState::Open);
            assert!(reloaded_card.responses.is_empty());
            let resolved_entries = reloaded.resolved_board_entries(true);
            let appr_resolved = resolved_entries
                .iter()
                .find(|r| r.entry.op_id.as_deref() == Some(appr_id.as_str()))
                .expect("approval entry");
            assert!(!appr_resolved.is_resolved);

            // Matching local_peer response still transitions cleanly!
            reloaded
                .post_board_v2_signed(
                    "user",
                    "Local verified owner approval",
                    &[],
                    false,
                    BoardEntryKind::CardResponse,
                    None,
                    Some(appr_id.clone()),
                    Some(BoardPayload::CardResponse(Box::new(
                        epsilon_proto::CardResponsePayload {
                            card_id: appr_id.clone(),
                            selected_choices: vec![],
                            action: Some("approve_once".to_owned()),
                            text: None,
                            data_json: None,
                            next_state: Some(CardLifecycleState::Resolved),
                            delivery_status: None,
                            resumed_targets: Vec::new(),
                        },
                    ))),
                    local_peer,
                    &local_signer,
                    &verifier,
                )
                .await
                .expect("local response");
            let final_card = reloaded.project_card(&appr_id, 30_030).expect("card");
            assert_eq!(final_card.state, CardLifecycleState::Resolved);
            assert_eq!(final_card.responses.len(), 1);
        });
    }

    #[test]
    fn unified_check_stall_emits_typed_stall_detected_board_event_without_clearing_latch() {
        futures::executor::block_on(async {
            let clock = Arc::new(TestAtomicClock(std::sync::atomic::AtomicU64::new(1_000)));
            let deps = SwarmDeps {
                clock: clock.clone(),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-stall-ev")),
                    title: "StallEv".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-stall-ev".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: Some(5_000),
                    project: None,
                },
            )
            .await
            .expect("create swarm");
            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "w1".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "work".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add w1");

            sw.set_member_state(COORDINATOR_NAME, MemberState::Waiting)
                .await
                .unwrap();
            sw.set_member_state("w1", MemberState::Waiting)
                .await
                .unwrap();

            clock.0.store(6_000, std::sync::atomic::Ordering::SeqCst);
            let alert = sw
                .check_stall()
                .await
                .expect("check_stall")
                .expect("stall fires");
            assert_eq!(alert.stalled_for_ms, 5_000);

            // Typed StallDetected Board Event emitted and does NOT pollute project_cards().
            let events = sw.board_events();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].1.event_kind, BoardEventKind::StallDetected);
            assert_eq!(
                canonical_board_kind(&events[0].0),
                CanonicalBoardKind::Event
            );
            assert!(sw.project_cards(6_000).is_empty());

            // Coordinator returning to Waiting without genuine new activity does NOT re-arm latch!
            sw.set_member_state(COORDINATOR_NAME, MemberState::Waiting)
                .await
                .unwrap();
            clock.0.store(20_000, std::sync::atomic::Ordering::SeqCst);
            assert!(
                sw.check_stall().await.unwrap().is_none(),
                "StallDetected event emission must NOT clear one-shot stall latch"
            );
        });
    }

    #[test]
    fn scope_capability_actors_authorize_builtin_skill_refs_and_reject_reserved_worker_slugs() {
        futures::executor::block_on(async {
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: Arc::new(TestFs::default()),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-cap")),
                    title: "Cap".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-cap".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");

            assert!(sw.can_post_to_board("builtin:self-reflect"));
            assert!(sw.can_post_to_board("builtin:custom-watcher"));
            assert!(sw.can_post_to_board("system"));
            assert!(sw.can_post_to_board("user"));
            assert!(!sw.can_post_to_board("global:ungranted"));
            assert!(!sw.can_post_to_board("repo:hostile"));

            sw.authorize_scope_actor("global:ops-bot").unwrap();
            assert!(sw.can_post_to_board("global:ops-bot"));
            let (msg, _) = sw
                .post_board("global:ops-bot", "health ok", &[], false)
                .await
                .expect("authorized scope actor posts");
            assert_eq!(msg.from, "global:ops-bot");

            assert!(sw.revoke_scope_actor("global:ops-bot"));
            assert!(!sw.can_post_to_board("global:ops-bot"));

            // Reserved slugs remain strictly protected from worker spoofing.
            for reserved in [
                "system",
                "builtin:self-reflect",
                "chief-of-staff",
                "self-reflect",
            ] {
                assert!(
                    validate_member_slug(reserved).is_err(),
                    "reserved slug '{reserved}' must be rejected"
                );
            }
        });
    }

    #[test]
    fn approval_card_response_ed25519_signature_helper_fail_closed() {
        struct PayloadBoundSigner(String);
        impl SignatureSigner for PayloadBoundSigner {
            fn public_key_hex(&self) -> String {
                self.0.clone()
            }
            fn sign(&self, payload: &[u8]) -> String {
                format!("{}:{}", self.0, crate::bus::sha256_hex(payload))
            }
        }
        struct PayloadBoundVerifier;
        impl SignatureVerifier for PayloadBoundVerifier {
            fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
                signature_hex == format!("{public_key_hex}:{}", crate::bus::sha256_hex(payload))
            }
        }

        let owner_pub = "a".repeat(64);
        let stranger_pub = "b".repeat(64);
        let owner_signer = PayloadBoundSigner(owner_pub.clone());
        let stranger_signer = PayloadBoundSigner(stranger_pub.clone());
        let verifier = PayloadBoundVerifier;
        let authorized = BTreeSet::from([owner_pub.clone()]);
        let swarm_id = SwarmId::from("sw-sig");
        let sha = "cd".repeat(32);

        let sig = sign_approval_card_response(
            &swarm_id,
            "card-1",
            "appr-1",
            "disp-1",
            &sha,
            "approve_once",
            None,
            &owner_signer,
        );
        assert!(
            verify_approval_card_response_signature(
                &swarm_id,
                "card-1",
                "appr-1",
                "disp-1",
                &sha,
                "approve_once",
                None,
                &owner_pub,
                &sig,
                &authorized,
                &verifier,
            )
            .is_ok()
        );

        // Tampered action fails closed.
        assert!(
            verify_approval_card_response_signature(
                &swarm_id,
                "card-1",
                "appr-1",
                "disp-1",
                &sha,
                "approve_swarm",
                None,
                &owner_pub,
                &sig,
                &authorized,
                &verifier,
            )
            .is_err()
        );

        // Untrusted key fails closed even with valid signature.
        let stranger_sig = sign_approval_card_response(
            &swarm_id,
            "card-1",
            "appr-1",
            "disp-1",
            &sha,
            "approve_once",
            None,
            &stranger_signer,
        );
        assert!(
            verify_approval_card_response_signature(
                &swarm_id,
                "card-1",
                "appr-1",
                "disp-1",
                &sha,
                "approve_once",
                None,
                &stranger_pub,
                &stranger_sig,
                &authorized,
                &verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn set_archived_persists_across_reload_and_suppresses_stall_checks() {
        futures::executor::block_on(async {
            let clock = Arc::new(TestAtomicClock(std::sync::atomic::AtomicU64::new(1_000)));
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: clock.clone(),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: fs.clone(),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-arch")),
                    title: "Archivable".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-arch".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: Some(5_000),
                    project: None,
                },
            )
            .await
            .expect("create swarm");
            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "w1".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "work".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add w1");
            sw.set_member_state(COORDINATOR_NAME, MemberState::Waiting)
                .await
                .unwrap();
            sw.set_member_state("w1", MemberState::Waiting)
                .await
                .unwrap();
            assert_eq!(sw.stall_readiness(), (true, true));

            clock.0.store(2_000, std::sync::atomic::Ordering::SeqCst);
            let archived = sw.set_archived(true).await.expect("archive");
            assert!(archived.archived);
            assert_eq!(archived.archived_at_ms, Some(2_000));
            assert_eq!(sw.stall_readiness(), (false, false));

            clock.0.store(20_000, std::sync::atomic::Ordering::SeqCst);
            assert!(sw.check_stall().await.unwrap().is_none());

            // Reload from disk preserves archived state.
            let mut reloaded = SwarmManager::load(deps, "/sw-arch").await.expect("reload");
            assert!(reloaded.roster().archived);
            assert_eq!(reloaded.roster().archived_at_ms, Some(2_000));
            assert_eq!(reloaded.stall_readiness(), (false, false));
            assert!(reloaded.check_stall().await.unwrap().is_none());

            // Unarchive restores readiness cleanly.
            let unarchived = reloaded.set_archived(false).await.expect("unarchive");
            assert!(!unarchived.archived);
            assert!(unarchived.archived_at_ms.is_none());
            assert_eq!(reloaded.stall_readiness(), (true, true));
        });
    }

    #[test]
    fn ws02_sharded_spawn_rolls_back_workspace_session_and_events_on_shard_collision() {
        #[derive(Default)]
        struct CollidingWorkspace {
            created: std::sync::Mutex<Vec<String>>,
            removed: std::sync::Mutex<Vec<(String, bool)>>,
        }

        #[async_trait::async_trait]
        impl WorkspaceBackend for CollidingWorkspace {
            fn name(&self) -> &'static str {
                "colliding"
            }
            async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
                Ok(true)
            }
            async fn create(
                &self,
                repo_path: &str,
                name: &str,
                mode: WorkspaceMode,
            ) -> CoreResult<WorkspaceHandle> {
                if name == "pair-2" {
                    return Err(CoreError::Workspace(
                        "branch 'epsilon/pair-2' already exists".to_owned(),
                    ));
                }
                self.created.lock().unwrap().push(name.to_owned());
                Ok(WorkspaceHandle {
                    name: name.to_owned(),
                    path: format!("{repo_path}/wt/{name}"),
                    branch: Some(format!("epsilon/{name}")),
                    mode,
                    backend: "colliding".to_owned(),
                })
            }
            async fn fork(
                &self,
                _source: &WorkspaceHandle,
                _new_name: &str,
            ) -> CoreResult<WorkspaceHandle> {
                unreachable!()
            }
            async fn is_dirty(
                &self,
                _handle: &WorkspaceHandle,
            ) -> CoreResult<crate::seams::DirtyStatus> {
                Ok(crate::seams::DirtyStatus::default())
            }
            async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
                self.removed
                    .lock()
                    .unwrap()
                    .push((handle.name.clone(), force));
                Ok(())
            }
            async fn salvage(
                &self,
                _handle: &WorkspaceHandle,
            ) -> CoreResult<crate::seams::SalvageReport> {
                Ok(crate::seams::SalvageReport::default())
            }
        }

        futures::executor::block_on(async {
            let fs = Arc::new(TestFs::default());
            let ws = Arc::new(CollidingWorkspace::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs: fs.clone(),
                workspace: ws.clone(),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-ws02")),
                    title: "WS02 Rollback".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-ws02".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");
            let (tx, mut rx) = futures::channel::mpsc::unbounded();
            sw.set_event_sink(Some(tx));

            let err = sw
                .add_worker(AddWorkerRequest {
                    requester: COORDINATOR_NAME.to_owned(),
                    name: "pair".to_owned(),
                    workspace_mode: WorkspaceMode::Worktree,
                    fork_from_member: None,
                    model: None,
                    shards: Some(2),
                    brief: String::new(),
                    ephemeral: false,
                })
                .await
                .expect_err("shard collision must fail");
            assert!(matches!(err, CoreError::Workspace(_)));

            // `pair-1` was created, then forcibly rolled back on `pair-2` failure.
            assert_eq!(*ws.created.lock().unwrap(), vec!["pair-1".to_owned()]);
            assert_eq!(
                *ws.removed.lock().unwrap(),
                vec![("pair-1".to_owned(), true)]
            );
            // Zero live roster leak, zero workspace handle leak, zero emitted MemberStateChanged events,
            // and zero orphan session JSONL file.
            assert!(!sw.roster().members.contains_key("pair-1"));
            assert!(!sw.roster().members.contains_key("pair-2"));
            assert!(sw.workspace_handle("pair-1").is_none());
            assert!(rx.try_recv().is_err());
            assert!(
                !fs.exists(&sw.member_session_path("pair-1"))
                    .await
                    .expect("exists check")
            );
        });
    }

    #[test]
    fn mesh_01_remote_proxy_before_local_worker_does_not_receive_local_wakeup() {
        futures::executor::block_on(async {
            let clock = Arc::new(TestAtomicClock(std::sync::atomic::AtomicU64::new(1_000)));
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock,
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs,
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-mesh01")),
                    title: "Mesh 01".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-mesh01".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: Some(ProjectSlug::from("proj")),
                },
            )
            .await
            .expect("create swarm");

            sw.register_remote_proxy_member(
                COORDINATOR_NAME,
                "a-remote",
                PeerId::from("peer-remote-a"),
                WorkspaceMode::Worktree,
                None,
                MemberState::Waiting,
                None,
            )
            .await
            .expect("register a-remote");

            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "z-local".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: String::new(),
                ephemeral: false,
            })
            .await
            .expect("add z-local");

            let (_msg, wake_ups) = sw
                .post_board(COORDINATOR_NAME, "@all hello local workers", &[], false)
                .await
                .expect("post @all");

            let members: Vec<&str> = wake_ups.iter().map(|w| w.member.as_str()).collect();
            assert_eq!(
                members,
                vec!["z-local"],
                "remote proxy a-remote must not receive a local wake-up or block z-local"
            );
            assert_eq!(sw.member("a-remote").unwrap().state, MemberState::Waiting);
            assert_eq!(sw.member("z-local").unwrap().state, MemberState::Working);
        });
    }

    #[test]
    fn mesh_02_local_cold_load_preserves_remote_proxy_working_state_without_daemon_crash() {
        futures::executor::block_on(async {
            let clock = Arc::new(TestAtomicClock(std::sync::atomic::AtomicU64::new(1_000)));
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock,
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
                fs,
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps.clone(),
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-mesh02")),
                    title: "Mesh 02".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-mesh02".to_owned(),
                    coordinator_model: ModelConfig::new("gemini-4-neon"),
                    stall_timeout_ms: None,
                    project: Some(ProjectSlug::from("proj")),
                },
            )
            .await
            .expect("create swarm");

            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "local-worker".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: "work locally".to_owned(),
                ephemeral: false,
            })
            .await
            .expect("add local-worker");

            sw.register_remote_proxy_member(
                COORDINATOR_NAME,
                "remote-worker",
                PeerId::from("peer-remote-b"),
                WorkspaceMode::Worktree,
                None,
                MemberState::Working,
                Some(SessionId::from("sess-remote-working")),
            )
            .await
            .expect("register remote-worker");

            let mut reloaded = SwarmManager::load(deps, "/sw-mesh02")
                .await
                .expect("cold load swarm");
            reloaded
                .reload_recover_dispositions()
                .await
                .expect("recover dispositions");

            // Local worker was active when local daemon restarted -> Stopped + RuntimeDaemonCrash.
            let local = reloaded.member("local-worker").unwrap();
            assert_eq!(local.state, MemberState::Stopped);
            assert_eq!(local.fault_counters.fault_epoch, 1);
            assert!(matches!(
                local.disposition,
                Some(epsilon_proto::AgentDisposition::Faulted {
                    class: epsilon_proto::FaultClass::RuntimeDaemonCrash,
                    ..
                })
            ));

            // Remote proxy ran on `peer-remote-b` -> local restart MUST NOT fabricate Stopped or RuntimeDaemonCrash.
            let remote = reloaded.member("remote-worker").unwrap();
            assert_eq!(remote.state, MemberState::Working);
            assert_eq!(remote.fault_counters.fault_epoch, 0);
            assert!(
                !matches!(
                    remote.disposition,
                    Some(epsilon_proto::AgentDisposition::Faulted {
                        class: epsilon_proto::FaultClass::RuntimeDaemonCrash,
                        ..
                    }) | Some(epsilon_proto::AgentDisposition::Stopped { .. })
                ),
                "remote proxy must not be marked Faulted(RuntimeDaemonCrash) or Stopped on local restart: {:?}",
                remote.disposition
            );
        });
    }

    #[test]
    fn project_cos_actor_slug_is_reserved_and_strictly_project_scoped() {
        // cos/* is reserved so workers can never register or masquerade as cos/foo.
        assert!(is_reserved_system_slug("cos/alpha"));
        assert!(is_reserved_system_slug("COS/Alpha"));
        assert!(is_reserved_system_slug("cos/"));
        assert!(!is_reserved_system_slug("maker-1"));

        // Global is_authorized_system_actor MUST NOT authorize cos/*.
        assert!(!is_authorized_system_actor("cos/alpha"));
        assert!(!is_authorized_system_actor("cos/beta"));
        assert!(is_authorized_system_actor("chief-of-staff"));
        assert!(is_authorized_system_actor("user"));

        // Project-scoped check authorizes cos/<slug> ONLY when swarm_project == Some(<slug>).
        let alpha = ProjectSlug::from("alpha");
        let beta = ProjectSlug::from("beta");
        assert!(is_authorized_system_actor_for_project(
            "cos/alpha",
            Some(&alpha)
        ));
        assert!(!is_authorized_system_actor_for_project(
            "cos/alpha",
            Some(&beta)
        ));
        assert!(!is_authorized_system_actor_for_project("cos/alpha", None));
        assert!(!is_authorized_system_actor_for_project(
            "cos/",
            Some(&alpha)
        ));
        assert!(is_authorized_system_actor_for_project(
            "chief-of-staff",
            Some(&alpha)
        ));
        assert!(is_authorized_system_actor_for_project(
            "chief-of-staff",
            None
        ));
    }

    #[test]
    fn parse_mentions_supports_cos_slug_without_truncation_or_auto_wakes() {
        assert_eq!(
            parse_mentions("FYI @cos/alpha and @COS/My-Proj_1, cc @worker-1.", &[]),
            vec!["cos/alpha", "cos/my-proj_1", "worker-1"]
        );
        // Plain `@cos` (not followed by `/`) keeps existing behavior.
        assert_eq!(parse_mentions("ping @cos please", &[]), vec!["cos"]);
        // Malformed slash variants must not truncate to `"cos"` or produce invalid slugs.
        assert!(parse_mentions("bad @cos/ trailing", &[]).is_empty());
        assert!(parse_mentions("bad @cos/alpha/extra second slash", &[]).is_empty());
        assert!(parse_mentions("bad @cos/-leading-dash", &[]).is_empty());
        assert!(parse_mentions("bad @cos/_leading_under", &[]).is_empty());
        // Code spans still suppress mentions.
        assert!(parse_mentions("ignore `@cos/alpha` in code", &[]).is_empty());

        // Posting a swarm board message mentioning `@cos/alpha` produces ZERO automatic agent wakeups!
        futures::executor::block_on(async {
            let fs = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(77))),
                fs,
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-cos-mention")),
                    title: "CoS mention".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-cos-mention".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: Some(ProjectSlug::from("alpha")),
                },
            )
            .await
            .expect("create swarm");
            let (_msg, wakes) = sw
                .post_board(
                    COORDINATOR_NAME,
                    "Status update for @cos/alpha — no wakeups should fire.",
                    &[],
                    false,
                )
                .await
                .expect("post_board");
            assert!(
                wakes.is_empty(),
                "mentioning @cos/<slug> must produce ZERO automatic wakeups, got: {wakes:?}"
            );
        });
    }

    #[test]
    fn advance_member_board_cursor_preserves_pr06_non_skipping_and_persists() {
        futures::executor::block_on(async {
            let fs: Arc<dyn WorkspaceFs> = Arc::new(TestFs::default());
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(91))),
                fs: Arc::clone(&fs),
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-cursor")),
                    title: "Cursor test".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-cursor".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");
            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "worker-a".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: Some(ModelConfig::new("test-model")),
                brief: String::new(),
                shards: None,
                ephemeral: false,
            })
            .await
            .expect("add worker");

            // Post 3 unmentioned messages from worker-a (coordinator cursor stays at 0).
            for idx in 1..=3 {
                sw.post_board("worker-a", format!("status-{idx}"), &[], false)
                    .await
                    .expect("post");
            }
            let coord_sid = sw
                .member(COORDINATOR_NAME)
                .expect("coord")
                .session_id
                .clone();
            assert_eq!(
                sw.member(COORDINATOR_NAME).expect("coord").last_board_seq,
                0
            );

            // Gap read (`effective_since_seq = 1 > 0`) MUST NOT advance cursor (`PR-06`).
            assert!(
                !sw.advance_member_board_cursor(COORDINATOR_NAME, &coord_sid, 1, 3)
                    .await
                    .expect("gap cursor"),
                "non-contiguous read must not advance last_board_seq"
            );
            assert_eq!(
                sw.member(COORDINATOR_NAME).expect("coord").last_board_seq,
                0
            );

            // Wrong session_id MUST NOT advance cursor.
            assert!(
                !sw.advance_member_board_cursor(
                    COORDINATOR_NAME,
                    &SessionId::from("sess-wrong"),
                    0,
                    3
                )
                .await
                .expect("wrong sid"),
            );
            assert_eq!(
                sw.member(COORDINATOR_NAME).expect("coord").last_board_seq,
                0
            );

            // Contiguous read (`effective_since_seq = 0 <= 0`) advances and clamps to `last_seq = 3`.
            assert!(
                sw.advance_member_board_cursor(COORDINATOR_NAME, &coord_sid, 0, 99)
                    .await
                    .expect("contiguous cursor"),
            );
            assert_eq!(
                sw.member(COORDINATOR_NAME).expect("coord").last_board_seq,
                3
            );

            // Reload from disk and verify durable persistence (`PR-02`, `PR-06`).
            let deps2 = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(92))),
                fs,
                workspace: Arc::new(TestWorkspace),
            };
            let reloaded = SwarmManager::load(deps2, "/sw-cursor")
                .await
                .expect("reload swarm");
            assert_eq!(
                reloaded
                    .member(COORDINATOR_NAME)
                    .expect("coord")
                    .last_board_seq,
                3
            );
        });
    }

    #[test]
    fn advance_member_board_cursor_rolls_back_in_memory_cursor_on_persist_error() {
        struct ToggleFailFs {
            inner: TestFs,
            fail_writes: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl WorkspaceFs for ToggleFailFs {
            async fn read_to_string(&self, path: &str) -> CoreResult<String> {
                self.inner.read_to_string(path).await
            }
            async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
                self.inner.read_bytes(path).await
            }
            async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
                if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(CoreError::Io("simulated ENOSPC".to_owned()));
                }
                self.inner.write_bytes(path, data).await
            }
            async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
                self.inner.append_line(path, line).await
            }
            async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
                self.inner.create_dir_all(path).await
            }
            async fn exists(&self, path: &str) -> CoreResult<bool> {
                self.inner.exists(path).await
            }
            async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
                self.inner.list_dir(path).await
            }
            async fn remove_file(&self, path: &str) -> CoreResult<()> {
                self.inner.remove_file(path).await
            }
        }

        futures::executor::block_on(async {
            let toggle_fs = Arc::new(ToggleFailFs {
                inner: TestFs::default(),
                fail_writes: std::sync::atomic::AtomicBool::new(false),
            });
            let fs: Arc<dyn WorkspaceFs> = toggle_fs.clone();
            let deps = SwarmDeps {
                clock: Arc::new(TestClock(1_700_000_000_000)),
                rng: Arc::new(TestRng(std::sync::atomic::AtomicU64::new(93))),
                fs,
                workspace: Arc::new(TestWorkspace),
            };
            let mut sw = SwarmManager::create(
                deps,
                CreateSwarmConfig {
                    swarm_id: Some(SwarmId::from("sw-cursor-rollback")),
                    title: "Rollback test".to_owned(),
                    base_repo_path: "/repo".to_owned(),
                    swarm_dir: "/sw-cursor-rollback".to_owned(),
                    coordinator_model: ModelConfig::new("test-model"),
                    stall_timeout_ms: None,
                    project: None,
                },
            )
            .await
            .expect("create swarm");
            sw.add_worker(AddWorkerRequest {
                requester: COORDINATOR_NAME.to_owned(),
                name: "worker-a".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                fork_from_member: None,
                model: Some(ModelConfig::new("test-model")),
                brief: String::new(),
                shards: None,
                ephemeral: false,
            })
            .await
            .expect("add worker");
            sw.post_board("worker-a", "unmentioned-1", &[], false)
                .await
                .expect("post 1");
            let coord_sid = sw
                .member(COORDINATOR_NAME)
                .expect("coord")
                .session_id
                .clone();
            assert_eq!(
                sw.member(COORDINATOR_NAME).expect("coord").last_board_seq,
                0
            );

            // Simulate persist_roster I/O failure -> cursor MUST roll back to 0 (`PR-06`).
            toggle_fs
                .fail_writes
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let err = sw
                .advance_member_board_cursor(COORDINATOR_NAME, &coord_sid, 0, 1)
                .await
                .expect_err("persist_roster failure must propagate");
            assert!(err.to_string().contains("ENOSPC"), "unexpected err: {err}");
            assert_eq!(
                sw.member(COORDINATOR_NAME).expect("coord").last_board_seq,
                0,
                "failed persist_roster must roll back in-memory last_board_seq to preserve PR-06"
            );

            // Once writes recover, next @coordinator mention still delivers unread #1 alongside #2!
            toggle_fs
                .fail_writes
                .store(false, std::sync::atomic::Ordering::SeqCst);
            let (_m2, wakes) = sw
                .post_board("worker-a", "@coordinator ping-2", &[], false)
                .await
                .expect("post 2");
            let seqs: Vec<u64> = wakes[0].unread_messages.iter().map(|m| m.seq).collect();
            assert_eq!(
                seqs,
                vec![1, 2],
                "unread #1 must not be skipped after rollback"
            );
        });
    }
}
