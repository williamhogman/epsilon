//! Pure deterministic mobile UI projections and RPC payload builders
//! (`[D77]`, `[D78]`, `[D81]`, `PR-01`, `PR-08`).
//!
//! Strictly uses `BTreeSet` / `BTreeMap` (zero `HashMap`) and performs zero OS or network I/O.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, AssistantPart, Card, CardChoice, CardKind, CardLifecycleState,
    CardResponsePayload, EntryKind, MAX_DISPATCH_ID_LEN, MobileRendezvousMessage, RpcId,
    RpcRequest, SessionEntry,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ffi_util::{FfiError, is_raw_hex_wall, short_fingerprint};

/// Maximum number of cards accepted in one Attention Inbox snapshot (`PR-08`).
pub const MAX_INBOX_CARDS: usize = 256;

/// Maximum number of approval records accepted in one Attention Inbox snapshot (`PR-08`).
pub const MAX_INBOX_APPROVALS: usize = 256;

/// Maximum number of entries per section in one Swarm Pulse snapshot (`PR-08`).
pub const MAX_PULSE_SECTION_ITEMS: usize = 256;

/// Maximum number of raw messages accepted in one CoS conversation projection (`PR-08`).
pub const MAX_COS_RAW_MESSAGES: usize = 512;

/// Maximum number of trace entries attached per turn when `include_trace == true` (`PR-08`).
pub const MAX_TRACE_ENTRIES_PER_TURN: usize = 32;

/// Maximum UTF-8 byte length of a single trace summary snippet (`PR-08`).
pub const MAX_TRACE_SNIPPET_BYTES: usize = 512;

const MAX_CARD_TITLE_BYTES: usize = 512;
const MAX_CARD_KIND_BYTES: usize = 64;
const MAX_USER_NOTE_BYTES: usize = 2048;

// -----------------------------------------------------------------------------
// 1. Attention Inbox Projection (`epsilon_mobile_parse_inbox_snapshot`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxSnapshotInput {
    #[serde(default)]
    cards: Vec<Card>,
    #[serde(default)]
    approvals: Vec<ApprovalRecord>,
}

/// Canonical approval fields (for signing) paired with calm UI fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileApprovalMeta {
    pub approval_id: String,
    pub dispatch_id: String,
    pub payload_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_peer_id: Option<String>,
    pub short_target_fingerprint: String,
    pub short_digest_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_tier: Option<String>,
}

/// Structured card fields for interactive mobile rendering (`[D78]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCardMeta {
    pub card_id: String,
    pub card_kind: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<CardChoice>,
    pub multi_select: bool,
    pub allow_freeform: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    pub response_count: usize,
}

/// One calm, urgency-ranked Attention Inbox item projected for mobile display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileInboxItem {
    pub id: String,
    pub item_kind: String,
    pub title: String,
    pub subtitle: String,
    pub summary: String,
    pub swarm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<String>,
    pub state: String,
    pub is_open: bool,
    pub is_expired: bool,
    pub urgency_rank: u8,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<MobileApprovalMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<MobileCardMeta>,
}

/// Root projection returned by `epsilon_mobile_parse_inbox_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileInboxProjection {
    pub open_count: usize,
    pub approval_count: usize,
    pub question_count: usize,
    pub items: Vec<MobileInboxItem>,
}

/// Parse and project raw Attention Inbox JSON into a calm, urgency-sorted mobile list.
pub fn parse_inbox_snapshot(
    raw_json: &str,
    now_ms: u64,
) -> Result<MobileInboxProjection, FfiError> {
    let input: InboxSnapshotInput = serde_json::from_str(raw_json)
        .map_err(|err| FfiError::InvalidJson(format!("invalid inbox snapshot JSON: {err}")))?;

    if input.cards.len() > MAX_INBOX_CARDS {
        return Err(FfiError::InputTooLarge(format!(
            "inbox snapshot contains {} cards (max {MAX_INBOX_CARDS})",
            input.cards.len()
        )));
    }
    if input.approvals.len() > MAX_INBOX_APPROVALS {
        return Err(FfiError::InputTooLarge(format!(
            "inbox snapshot contains {} approvals (max {MAX_INBOX_APPROVALS})",
            input.approvals.len()
        )));
    }

    let mut items = Vec::with_capacity(input.approvals.len() + input.cards.len());
    let mut seen_approval_ids: BTreeSet<String> = BTreeSet::new();

    for rec in input.approvals {
        seen_approval_ids.insert(rec.approval_id.clone());
        let effective_status =
            if rec.status == ApprovalStatus::Pending && now_ms >= rec.expires_at_ms {
                ApprovalStatus::Expired
            } else {
                rec.status
            };
        let is_open = effective_status == ApprovalStatus::Pending;
        let is_expired = effective_status == ApprovalStatus::Expired;
        let urgency_rank = if is_open { 0 } else { 3 };

        let calm_requester = calm_label(
            Some(rec.requester_label.as_str()),
            rec.requester_peer.as_str(),
            "Peer",
        );
        let title = calm_title(
            Some(rec.op_summary.as_str()),
            &format!("Approval for {}", rec.project.as_str()),
        );
        let subtitle = format!("{calm_requester} • {}", rec.project.as_str());
        let target_peer = rec.request.target_peer.as_str().to_owned();

        items.push(MobileInboxItem {
            id: rec.approval_id.clone(),
            item_kind: "approval".to_owned(),
            title,
            subtitle,
            summary: sanitize_hex_tokens_for_display(&rec.op_summary),
            swarm_id: rec.swarm_id.as_str().to_owned(),
            project_slug: Some(rec.project.as_str().to_owned()),
            state: effective_status.as_str().to_owned(),
            is_open,
            is_expired,
            urgency_rank,
            created_at_ms: rec.created_at_ms,
            expires_at_ms: Some(rec.expires_at_ms),
            approval: Some(MobileApprovalMeta {
                approval_id: rec.approval_id,
                dispatch_id: rec.dispatch_id,
                payload_sha256_hex: rec.payload_sha256_hex.clone(),
                target_peer_id: Some(target_peer.clone()),
                short_target_fingerprint: short_fingerprint(&target_peer),
                short_digest_fingerprint: short_fingerprint(&rec.payload_sha256_hex),
                requester_label: Some(calm_requester),
                requester_tier: Some(format_trust_tier(&rec.requester_tier)),
            }),
            card: None,
        });
    }

    for card in input.cards {
        // Avoid duplicating an approval already projected from the richer `ApprovalRecord`.
        if let CardKind::Approval { approval_id, .. } = &card.kind
            && seen_approval_ids.contains(approval_id)
        {
            continue;
        }

        let effective_expires = match (&card.kind, card.expires_at_ms) {
            (CardKind::Approval { expires_at_ms, .. }, _) => Some(*expires_at_ms),
            (_, exp) => exp,
        };
        let effective_state = if card.state == CardLifecycleState::Open
            && effective_expires.is_some_and(|exp| now_ms >= exp)
        {
            CardLifecycleState::Expired
        } else {
            card.state
        };
        let is_open = effective_state == CardLifecycleState::Open;
        let is_expired = effective_state == CardLifecycleState::Expired;
        let is_approval_card = matches!(card.kind, CardKind::Approval { .. });
        let urgency_rank = if is_open && is_approval_card {
            0
        } else if is_open {
            1
        } else if effective_state == CardLifecycleState::Responded {
            2
        } else {
            3
        };

        let calm_from = calm_label(Some(card.from.as_str()), card.from.as_str(), "Peer");
        let default_title = default_card_title(&card.kind, &calm_from);
        let title = calm_title(card.title.as_deref(), &default_title);
        let subtitle = format!("{calm_from} • {}", card.swarm_id.as_str());
        let summary = sanitize_hex_tokens_for_display(card.kind.summary_text());

        let (choices, multi_select, allow_freeform, actions, approval_meta) = match &card.kind {
            CardKind::Question {
                choices,
                multi_select,
                allow_freeform,
                ..
            } => (
                choices.clone(),
                *multi_select,
                *allow_freeform,
                Vec::new(),
                None,
            ),
            CardKind::Custom { actions, .. } => (Vec::new(), false, false, actions.clone(), None),
            CardKind::Approval {
                approval_id,
                dispatch_id,
                payload_sha256,
                target_peer_id,
                ..
            } => {
                let target_str = target_peer_id.as_ref().map(|p| p.as_str().to_owned());
                let target_fp = target_str
                    .as_deref()
                    .map(short_fingerprint)
                    .unwrap_or_default();
                let meta = MobileApprovalMeta {
                    approval_id: approval_id.clone(),
                    dispatch_id: dispatch_id.clone(),
                    payload_sha256_hex: payload_sha256.clone(),
                    target_peer_id: target_str,
                    short_target_fingerprint: target_fp,
                    short_digest_fingerprint: short_fingerprint(payload_sha256),
                    requester_label: Some(calm_from.clone()),
                    requester_tier: None,
                };
                (Vec::new(), false, false, Vec::new(), Some(meta))
            }
            _ => (Vec::new(), false, false, Vec::new(), None),
        };

        items.push(MobileInboxItem {
            id: card.card_id.clone(),
            item_kind: card.kind.kind_name().to_owned(),
            title,
            subtitle,
            summary,
            swarm_id: card.swarm_id.as_str().to_owned(),
            project_slug: None,
            state: effective_state.as_str().to_owned(),
            is_open,
            is_expired,
            urgency_rank,
            created_at_ms: card.created_at_ms,
            expires_at_ms: effective_expires,
            approval: approval_meta,
            card: Some(MobileCardMeta {
                card_id: card.card_id,
                card_kind: card.kind.kind_name().to_owned(),
                from: calm_from,
                choices,
                multi_select,
                allow_freeform,
                actions,
                response_count: card.responses.len(),
            }),
        });
    }

    items.sort_by(|a, b| {
        let a_deadline = if a.is_open {
            a.expires_at_ms.unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };
        let b_deadline = if b.is_open {
            b.expires_at_ms.unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };
        (
            a.urgency_rank,
            a.is_expired,
            a_deadline,
            Reverse(a.created_at_ms),
            a.id.as_str(),
        )
            .cmp(&(
                b.urgency_rank,
                b.is_expired,
                b_deadline,
                Reverse(b.created_at_ms),
                b.id.as_str(),
            ))
    });

    let open_count = items.iter().filter(|item| item.is_open).count();
    let approval_count = items
        .iter()
        .filter(|item| item.is_open && item.item_kind == "approval")
        .count();
    let question_count = items
        .iter()
        .filter(|item| item.is_open && item.item_kind == "question")
        .count();

    Ok(MobileInboxProjection {
        open_count,
        approval_count,
        question_count,
        items,
    })
}

fn default_card_title(kind: &CardKind, calm_from: &str) -> String {
    match kind {
        CardKind::Question { .. } => format!("Question from {calm_from}"),
        CardKind::Approval { .. } => format!("Approval requested by {calm_from}"),
        CardKind::Handoff { .. } => format!("Handoff from {calm_from}"),
        CardKind::Review { verdict, .. } => {
            format!(
                "Review ({}) from {calm_from}",
                format_review_outcome(verdict)
            )
        }
        CardKind::Artifact { title, .. } => calm_title(Some(title.as_str()), "Artifact"),
        CardKind::Alert { code, .. } => {
            if code.trim().is_empty() || is_raw_hex_wall(code) {
                "Operational Alert".to_owned()
            } else {
                format!("Alert: {}", code.trim())
            }
        }
        CardKind::Custom { type_tag, .. } => format!("Card: {type_tag}"),
    }
}

fn format_review_outcome(verdict: &epsilon_proto::ReviewOutcome) -> &'static str {
    match verdict {
        epsilon_proto::ReviewOutcome::Approve => "approve",
        epsilon_proto::ReviewOutcome::RequestChanges => "request_changes",
        epsilon_proto::ReviewOutcome::Refuted => "refuted",
        epsilon_proto::ReviewOutcome::NoRefutation => "no_refutation",
    }
}

fn format_trust_tier(tier: &epsilon_proto::NodeTrustTier) -> String {
    serde_json::to_value(tier)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

// -----------------------------------------------------------------------------
// 2. Card Response Payload Builder (`epsilon_mobile_build_card_response_payload`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildCardResponseRequest {
    #[serde(default)]
    request_id: Option<RpcId>,
    swarm_id: String,
    card_id: String,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    choice_ids: Vec<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    approved: Option<bool>,
    #[serde(default)]
    next_state: Option<CardLifecycleState>,
    #[serde(default)]
    data_json: Option<Value>,
}

/// Output returned by `epsilon_mobile_build_card_response_payload`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuiltCardResponse {
    pub payload: CardResponsePayload,
    pub rpc_request: RpcRequest,
    pub message: MobileRendezvousMessage,
}

/// Construct and fail-closed validate a [`CardResponsePayload`], daemon-compatible
/// `card.respond` [`RpcRequest`], and [`MobileRendezvousMessage::RpcRequest`].
pub fn build_card_response_payload(request_json: &str) -> Result<BuiltCardResponse, FfiError> {
    let req: BuildCardResponseRequest = serde_json::from_str(request_json).map_err(|err| {
        FfiError::InvalidJson(format!("invalid card response request JSON: {err}"))
    })?;

    validate_slug_id("swarm_id", &req.swarm_id)?;
    validate_clean_id("card_id", &req.card_id)?;

    let actor = match req.actor {
        Some(raw) => {
            validate_clean_id("actor", &raw)?;
            raw.trim().to_owned()
        }
        None => "owner".to_owned(),
    };

    for choice in &req.choice_ids {
        if choice.trim().is_empty() || choice.len() > MAX_DISPATCH_ID_LEN {
            return Err(FfiError::InvalidInput(
                "choice_ids entries must be non-empty and <= 128 bytes".to_owned(),
            ));
        }
        if choice.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(FfiError::InvalidInput(
                "choice_ids entries must not contain control characters".to_owned(),
            ));
        }
    }

    let action = match (req.action, req.approved) {
        (Some(act), _) => {
            if act.trim().is_empty() || act.len() > MAX_DISPATCH_ID_LEN {
                return Err(FfiError::InvalidInput(
                    "action must be non-empty and <= 128 bytes when specified".to_owned(),
                ));
            }
            if act.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(FfiError::InvalidInput(
                    "action must not contain control characters".to_owned(),
                ));
            }
            Some(act.trim().to_owned())
        }
        (None, Some(true)) => Some("approve".to_owned()),
        (None, Some(false)) => Some("deny".to_owned()),
        (None, None) => None,
    };

    if let Some(text) = &req.text
        && text.contains('\0')
    {
        return Err(FfiError::InvalidInput(
            "text must not contain NUL characters".to_owned(),
        ));
    }

    let has_text = req.text.as_deref().is_some_and(|t| !t.trim().is_empty());
    if req.choice_ids.is_empty()
        && !has_text
        && action.is_none()
        && req.data_json.is_none()
        && req.next_state.is_none()
    {
        return Err(FfiError::InvalidInput(
            "card response must include at least one of choice_ids, text, action, approved, data_json, or next_state".to_owned(),
        ));
    }

    let payload = CardResponsePayload {
        card_id: req.card_id.clone(),
        selected_choices: req.choice_ids,
        action,
        text: req.text,
        data_json: req.data_json,
        next_state: req.next_state,
    };
    payload
        .validate()
        .map_err(|err| FfiError::InvalidInput(format!("invalid card response payload: {err}")))?;

    let mut params = Map::new();
    params.insert("swarm_id".to_owned(), Value::String(req.swarm_id));
    params.insert("card_id".to_owned(), Value::String(payload.card_id.clone()));
    params.insert("from".to_owned(), Value::String(actor));
    params.insert(
        "selected_choices".to_owned(),
        serde_json::to_value(&payload.selected_choices).map_err(|err| {
            FfiError::InvalidJson(format!("failed to encode selected_choices: {err}"))
        })?,
    );
    if let Some(act) = &payload.action {
        params.insert("action".to_owned(), Value::String(act.clone()));
    }
    if let Some(text) = &payload.text {
        params.insert("text".to_owned(), Value::String(text.clone()));
    }
    if let Some(data_json) = &payload.data_json {
        params.insert("data_json".to_owned(), data_json.clone());
    }
    if let Some(next_state) = payload.next_state {
        params.insert(
            "next_state".to_owned(),
            Value::String(next_state.as_str().to_owned()),
        );
    }

    let rpc_id = req
        .request_id
        .unwrap_or_else(|| RpcId::String(format!("mobile-card-resp-{}", payload.card_id)));
    let rpc_request = RpcRequest::new(rpc_id, "card.respond", Value::Object(params));
    let message = MobileRendezvousMessage::RpcRequest(rpc_request.clone());

    Ok(BuiltCardResponse {
        payload,
        rpc_request,
        message,
    })
}

// -----------------------------------------------------------------------------
// 3. Swarm Pulse Projection (`epsilon_mobile_parse_swarm_pulse_snapshot`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SwarmPulseInput {
    #[serde(default)]
    nodes: Vec<RawPulseNode>,
    #[serde(default)]
    projects: Vec<RawPulseProject>,
    #[serde(default)]
    swarms: Vec<RawPulseSwarm>,
    #[serde(default)]
    board_highlights: Vec<RawBoardHighlight>,
}

#[derive(Debug, Deserialize)]
struct RawPulseNode {
    #[serde(default)]
    peer_id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    trust_tier: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    active_swarms: Option<usize>,
    #[serde(default)]
    active_workers: Option<usize>,
    #[serde(default)]
    projects: Vec<RawPulseProject>,
    #[serde(default)]
    swarms: Vec<RawPulseSwarm>,
}

#[derive(Debug, Deserialize)]
struct RawPulseProject {
    slug: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    active_swarms: Option<usize>,
    #[serde(default)]
    open_cards: usize,
    #[serde(default)]
    spend_usd: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RawPulseSwarmMember {
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawPulseSwarm {
    swarm_id: String,
    #[serde(default)]
    project_slug: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    member_count: Option<usize>,
    #[serde(default)]
    active_workers: Option<usize>,
    #[serde(default)]
    members: BTreeMap<String, RawPulseSwarmMember>,
    #[serde(default)]
    open_cards: usize,
    #[serde(default)]
    stalled_count: usize,
}

#[derive(Debug, Deserialize)]
struct RawBoardHighlight {
    #[serde(default)]
    id: String,
    #[serde(default)]
    swarm_id: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmPulseSummary {
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub total_projects: usize,
    pub active_swarms: usize,
    pub stalled_swarms: usize,
    pub open_cards: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulseNodeView {
    pub label: String,
    pub role: String,
    pub status: String,
    pub short_fingerprint: String,
    pub active_swarms: usize,
    pub active_workers: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PulseProjectView {
    pub slug: String,
    pub label: String,
    pub status: String,
    pub active_swarms: usize,
    pub open_cards: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulseSwarmView {
    pub swarm_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<String>,
    pub status: String,
    pub member_count: usize,
    pub active_workers: usize,
    pub open_cards: usize,
    pub stalled_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulseBoardHighlightView {
    pub id: String,
    pub swarm_id: String,
    pub from: String,
    pub kind: String,
    pub summary: String,
    pub created_at_ms: u64,
}

/// Calm, glanceable Swarm Pulse projection containing ZERO raw 64-char hex PeerIds in display fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmPulseProjection {
    pub summary: SwarmPulseSummary,
    pub nodes: Vec<PulseNodeView>,
    pub projects: Vec<PulseProjectView>,
    pub swarms: Vec<PulseSwarmView>,
    pub board_highlights: Vec<PulseBoardHighlightView>,
}

struct AggregatedPulseProject {
    slug: String,
    preferred_label: Option<String>,
    explicit_status: Option<String>,
    explicit_active_swarms: Option<usize>,
    open_cards: usize,
    spend_usd: Option<f64>,
}

fn first_non_empty<const N: usize>(candidates: [Option<&str>; N]) -> Option<&str> {
    candidates
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
}

fn is_active_member_state(state: Option<&str>) -> bool {
    state
        .map(str::trim)
        .is_some_and(|s| s.eq_ignore_ascii_case("working") || s.eq_ignore_ascii_case("waiting"))
}

fn swarm_status_rank(status: &str, active_workers: usize, stalled_count: usize) -> u8 {
    if stalled_count > 0 || status == "stalled" {
        0
    } else if status == "active" || active_workers > 0 {
        1
    } else {
        2
    }
}

fn project_raw_swarm(sw: RawPulseSwarm) -> PulseSwarmView {
    let member_count = sw.member_count.unwrap_or(sw.members.len());
    let active_workers = sw.active_workers.unwrap_or_else(|| {
        sw.members
            .values()
            .filter(|m| is_active_member_state(m.state.as_deref()))
            .count()
    });
    let status = sw
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if sw.stalled_count > 0 {
            "stalled"
        } else if active_workers > 0 {
            "active"
        } else {
            "idle"
        })
        .to_ascii_lowercase();
    let preferred_label = first_non_empty([sw.label.as_deref(), sw.title.as_deref()]);
    let label = calm_label(preferred_label, &sw.swarm_id, "Swarm");
    let project_slug =
        first_non_empty([sw.project_slug.as_deref(), sw.project.as_deref()]).map(ToOwned::to_owned);
    PulseSwarmView {
        swarm_id: sw.swarm_id,
        label,
        project_slug,
        status,
        member_count,
        active_workers,
        open_cards: sw.open_cards,
        stalled_count: sw.stalled_count,
    }
}

fn merge_swarm_view(by_id: &mut BTreeMap<String, PulseSwarmView>, incoming: PulseSwarmView) {
    match by_id.get_mut(&incoming.swarm_id) {
        None => {
            by_id.insert(incoming.swarm_id.clone(), incoming);
        }
        Some(existing) => {
            // Compute ranks strictly BEFORE mutating `active_workers` / `stalled_count`
            // so status promotion is deterministic and independent of node order.
            let existing_rank = swarm_status_rank(
                &existing.status,
                existing.active_workers,
                existing.stalled_count,
            );
            let incoming_rank = swarm_status_rank(
                &incoming.status,
                incoming.active_workers,
                incoming.stalled_count,
            );
            if existing.project_slug.is_none() {
                existing.project_slug = incoming.project_slug;
            }
            if existing.label == existing.swarm_id && incoming.label != incoming.swarm_id {
                existing.label = incoming.label;
            }
            existing.member_count = existing.member_count.max(incoming.member_count);
            existing.active_workers = existing.active_workers.max(incoming.active_workers);
            existing.open_cards = existing.open_cards.max(incoming.open_cards);
            existing.stalled_count = existing.stalled_count.max(incoming.stalled_count);
            if incoming_rank < existing_rank {
                existing.status = incoming.status;
            }
        }
    }
}

fn merge_project_record(
    by_slug: &mut BTreeMap<String, AggregatedPulseProject>,
    proj: RawPulseProject,
) {
    let preferred_label = first_non_empty([
        proj.name.as_deref(),
        proj.title.as_deref(),
        proj.label.as_deref(),
    ])
    .filter(|s| !is_raw_hex_wall(s))
    .map(ToOwned::to_owned);
    let explicit_status = proj
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let spend_usd = proj.spend_usd.filter(|v| v.is_finite() && *v >= 0.0);

    match by_slug.get_mut(&proj.slug) {
        None => {
            by_slug.insert(
                proj.slug.clone(),
                AggregatedPulseProject {
                    slug: proj.slug,
                    preferred_label,
                    explicit_status,
                    explicit_active_swarms: proj.active_swarms,
                    open_cards: proj.open_cards,
                    spend_usd,
                },
            );
        }
        Some(existing) => {
            if existing.preferred_label.is_none() {
                existing.preferred_label = preferred_label;
            }
            if existing.explicit_status.is_none() {
                existing.explicit_status = explicit_status;
            }
            existing.explicit_active_swarms =
                match (existing.explicit_active_swarms, proj.active_swarms) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
            existing.open_cards = existing.open_cards.max(proj.open_cards);
            if existing.spend_usd.is_none() {
                existing.spend_usd = spend_usd;
            }
        }
    }
}

/// Parse and project raw mesh/projects/swarms/board JSON into a calm Swarm Pulse snapshot.
///
/// Accepts both live `MeshGatewaySnapshot` JSON (with `projects` and `swarms` nested inside
/// `nodes[i]`) and flat top-level `projects`/`swarms` JSON for backwards compatibility.
pub fn parse_swarm_pulse_snapshot(raw_json: &str) -> Result<SwarmPulseProjection, FfiError> {
    let input: SwarmPulseInput = serde_json::from_str(raw_json).map_err(|err| {
        FfiError::InvalidJson(format!("invalid swarm pulse snapshot JSON: {err}"))
    })?;

    if input.nodes.len() > MAX_PULSE_SECTION_ITEMS {
        return Err(FfiError::InputTooLarge(format!(
            "swarm pulse contains {} nodes (max {MAX_PULSE_SECTION_ITEMS})",
            input.nodes.len()
        )));
    }
    let total_raw_projects = input.nodes.iter().fold(input.projects.len(), |acc, node| {
        acc.saturating_add(node.projects.len())
    });
    if total_raw_projects > MAX_PULSE_SECTION_ITEMS {
        return Err(FfiError::InputTooLarge(format!(
            "swarm pulse contains {total_raw_projects} projects (max {MAX_PULSE_SECTION_ITEMS})"
        )));
    }
    let total_raw_swarms = input.nodes.iter().fold(input.swarms.len(), |acc, node| {
        acc.saturating_add(node.swarms.len())
    });
    if total_raw_swarms > MAX_PULSE_SECTION_ITEMS {
        return Err(FfiError::InputTooLarge(format!(
            "swarm pulse contains {total_raw_swarms} swarms (max {MAX_PULSE_SECTION_ITEMS})"
        )));
    }
    if input.board_highlights.len() > MAX_PULSE_SECTION_ITEMS {
        return Err(FfiError::InputTooLarge(format!(
            "swarm pulse contains {} board_highlights (max {MAX_PULSE_SECTION_ITEMS})",
            input.board_highlights.len()
        )));
    }

    let mut projects_by_slug: BTreeMap<String, AggregatedPulseProject> = BTreeMap::new();
    for proj in input.projects {
        merge_project_record(&mut projects_by_slug, proj);
    }

    let mut swarms_by_id: BTreeMap<String, PulseSwarmView> = BTreeMap::new();
    for sw in input.swarms {
        merge_swarm_view(&mut swarms_by_id, project_raw_swarm(sw));
    }

    let mut nodes: Vec<PulseNodeView> = Vec::with_capacity(input.nodes.len());
    for node in input.nodes {
        for proj in node.projects {
            merge_project_record(&mut projects_by_slug, proj);
        }

        let node_swarms: Vec<PulseSwarmView> =
            node.swarms.into_iter().map(project_raw_swarm).collect();
        let derived_active_swarms = node_swarms
            .iter()
            .filter(|s| s.status == "active" || s.active_workers > 0)
            .count();
        let derived_active_workers = node_swarms
            .iter()
            .map(|s| s.active_workers)
            .fold(0usize, usize::saturating_add);
        for sw in node_swarms {
            merge_swarm_view(&mut swarms_by_id, sw);
        }

        let role = node
            .role
            .or(node.trust_tier)
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty() && !is_raw_hex_wall(r))
            .unwrap_or_else(|| "peer".to_owned());
        let status = match (node.status, node.online) {
            (Some(s), _) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
            (_, Some(true)) => "online".to_owned(),
            (_, Some(false)) => "offline".to_owned(),
            _ => "unknown".to_owned(),
        };
        let label = calm_label(node.label.as_deref(), &node.peer_id, "Node");
        let fp = short_fingerprint(&node.peer_id);
        nodes.push(PulseNodeView {
            label,
            role,
            status,
            short_fingerprint: fp,
            active_swarms: node.active_swarms.unwrap_or(derived_active_swarms),
            active_workers: node.active_workers.unwrap_or(derived_active_workers),
        });
    }

    nodes.sort_by(|a, b| {
        let a_rank = u8::from(a.status != "online");
        let b_rank = u8::from(b.status != "online");
        (a_rank, a.label.as_str(), a.short_fingerprint.as_str()).cmp(&(
            b_rank,
            b.label.as_str(),
            b.short_fingerprint.as_str(),
        ))
    });

    let mut swarms: Vec<PulseSwarmView> = swarms_by_id.into_values().collect();
    swarms.sort_by(|a, b| {
        let a_rank = swarm_status_rank(&a.status, a.active_workers, a.stalled_count);
        let b_rank = swarm_status_rank(&b.status, b.active_workers, b.stalled_count);
        (a_rank, a.swarm_id.as_str()).cmp(&(b_rank, b.swarm_id.as_str()))
    });

    let mut active_swarms_by_project: BTreeMap<&str, usize> = BTreeMap::new();
    for sw in &swarms {
        if (sw.status == "active" || sw.active_workers > 0)
            && let Some(slug) = sw.project_slug.as_deref()
        {
            let entry = active_swarms_by_project.entry(slug).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    let projects: Vec<PulseProjectView> = projects_by_slug
        .into_values()
        .map(|proj| {
            let active_swarms = proj.explicit_active_swarms.unwrap_or_else(|| {
                active_swarms_by_project
                    .get(proj.slug.as_str())
                    .copied()
                    .unwrap_or(0)
            });
            let label = calm_label(proj.preferred_label.as_deref(), &proj.slug, "Project");
            let status = proj
                .explicit_status
                .unwrap_or_else(|| {
                    if active_swarms > 0 {
                        "active".to_owned()
                    } else {
                        "idle".to_owned()
                    }
                })
                .to_ascii_lowercase();
            PulseProjectView {
                slug: proj.slug,
                label,
                status,
                active_swarms,
                open_cards: proj.open_cards,
                spend_usd: proj.spend_usd,
            }
        })
        .collect();

    let mut board_highlights: Vec<PulseBoardHighlightView> = input
        .board_highlights
        .into_iter()
        .map(|hl| PulseBoardHighlightView {
            id: hl.id,
            swarm_id: hl.swarm_id,
            from: calm_label(Some(hl.from.as_str()), hl.from.as_str(), "Peer"),
            kind: hl
                .kind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("message")
                .to_ascii_lowercase(),
            summary: sanitize_hex_tokens_for_display(&hl.summary),
            created_at_ms: hl.created_at_ms,
        })
        .collect();
    board_highlights.sort_by(|a, b| {
        (Reverse(a.created_at_ms), a.id.as_str()).cmp(&(Reverse(b.created_at_ms), b.id.as_str()))
    });

    let online_nodes = nodes.iter().filter(|n| n.status == "online").count();
    let stalled_swarms = swarms
        .iter()
        .filter(|s| s.stalled_count > 0 || s.status == "stalled")
        .count();
    let active_swarms = swarms
        .iter()
        .filter(|s| s.status == "active" || s.active_workers > 0)
        .count();
    let open_cards_from_swarms: usize = swarms
        .iter()
        .map(|s| s.open_cards)
        .fold(0usize, usize::saturating_add);
    let open_cards_from_projects: usize = projects
        .iter()
        .map(|p| p.open_cards)
        .fold(0usize, usize::saturating_add);
    let open_cards = open_cards_from_swarms.max(open_cards_from_projects);

    Ok(SwarmPulseProjection {
        summary: SwarmPulseSummary {
            total_nodes: nodes.len(),
            online_nodes,
            total_projects: projects.len(),
            active_swarms,
            stalled_swarms,
            open_cards,
        },
        nodes,
        projects,
        swarms,
        board_highlights,
    })
}

// -----------------------------------------------------------------------------
// 4. CoS Conversation Projection (`epsilon_mobile_parse_cos_messages`, `[D77]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CosMessagesInput {
    messages: Vec<Value>,
    #[serde(default)]
    active_status: Option<String>,
}

/// One bounded opt-in trace step emitted only when `include_trace == true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosTraceEntry {
    pub kind: String,
    pub label: String,
    pub summary: String,
    pub ts_ms: u64,
}

/// One visible Chief-of-Staff chat bubble (`user` or `assistant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosChatMessage {
    pub id: String,
    pub role: String,
    pub text: String,
    pub ts_ms: u64,
    pub step_count: usize,
    #[serde(default)]
    pub trace: Vec<CosTraceEntry>,
}

/// Calm Chief-of-Staff conversation projection honoring `[D77]` trace hiding by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosMessagesProjection {
    pub include_trace: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_pill: Option<String>,
    pub hidden_step_count: usize,
    pub messages: Vec<CosChatMessage>,
    #[serde(default)]
    pub trailing_trace: Vec<CosTraceEntry>,
}

#[derive(Debug, Deserialize)]
struct FlatCosMessage {
    #[serde(default)]
    id: Option<String>,
    role: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    ts_ms: u64,
}

/// Project raw Chief-of-Staff conversation entries honoring `[D77]` calm chat defaults.
pub fn parse_cos_messages(
    raw_json: &str,
    include_trace: bool,
) -> Result<CosMessagesProjection, FfiError> {
    let input: CosMessagesInput = serde_json::from_str(raw_json)
        .map_err(|err| FfiError::InvalidJson(format!("invalid CoS messages JSON: {err}")))?;

    if input.messages.len() > MAX_COS_RAW_MESSAGES {
        return Err(FfiError::InputTooLarge(format!(
            "CoS messages input contains {} entries (max {MAX_COS_RAW_MESSAGES})",
            input.messages.len()
        )));
    }

    let mut visible_messages: Vec<CosChatMessage> = Vec::new();
    let mut pending_trace: Vec<CosTraceEntry> = Vec::new();
    let mut pending_step_count: usize = 0;
    let mut total_hidden_steps: usize = 0;

    for (idx, raw_entry) in input.messages.into_iter().enumerate() {
        let Some(obj) = raw_entry.as_object() else {
            return Err(FfiError::InvalidJson(format!(
                "CoS message entry at index {idx} must be a JSON object"
            )));
        };

        let is_session_entry = obj
            .get("kind")
            .and_then(Value::as_object)
            .and_then(|k| k.get("type"))
            .is_some();

        if is_session_entry {
            let entry: SessionEntry = serde_json::from_value(raw_entry).map_err(|err| {
                FfiError::InvalidJson(format!("invalid SessionEntry at index {idx}: {err}"))
            })?;
            process_session_entry(
                entry,
                include_trace,
                &mut visible_messages,
                &mut pending_trace,
                &mut pending_step_count,
                &mut total_hidden_steps,
            );
        } else {
            let flat: FlatCosMessage = serde_json::from_value(raw_entry).map_err(|err| {
                FfiError::InvalidJson(format!("invalid CoS message at index {idx}: {err}"))
            })?;
            process_flat_cos_message(
                idx,
                flat,
                include_trace,
                &mut visible_messages,
                &mut pending_trace,
                &mut pending_step_count,
                &mut total_hidden_steps,
            )?;
        }
    }

    let trailing_trace = if include_trace {
        pending_trace
    } else {
        Vec::new()
    };

    let explicit_status = input
        .active_status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8_clean(s, 128));

    let activity_pill = if let Some(status) = explicit_status {
        Some(status)
    } else if pending_step_count > 0 {
        Some("Working...".to_owned())
    } else if total_hidden_steps > 0 {
        let noun = if total_hidden_steps == 1 {
            "step"
        } else {
            "steps"
        };
        Some(format!("Completed in {total_hidden_steps} {noun}"))
    } else {
        None
    };

    Ok(CosMessagesProjection {
        include_trace,
        activity_pill,
        hidden_step_count: total_hidden_steps,
        messages: visible_messages,
        trailing_trace,
    })
}

fn push_bounded_trace(
    include_trace: bool,
    pending_trace: &mut Vec<CosTraceEntry>,
    pending_step_count: &mut usize,
    total_hidden_steps: &mut usize,
    entry: CosTraceEntry,
) {
    *pending_step_count += 1;
    *total_hidden_steps += 1;
    if include_trace && pending_trace.len() < MAX_TRACE_ENTRIES_PER_TURN {
        pending_trace.push(entry);
    }
}

fn process_session_entry(
    entry: SessionEntry,
    include_trace: bool,
    visible_messages: &mut Vec<CosChatMessage>,
    pending_trace: &mut Vec<CosTraceEntry>,
    pending_step_count: &mut usize,
    total_hidden_steps: &mut usize,
) {
    let entry_id = entry.id.as_str().to_owned();
    let ts_ms = entry.ts_ms;
    match entry.kind {
        EntryKind::UserMessage { text, .. } => {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                visible_messages.push(CosChatMessage {
                    id: entry_id,
                    role: "user".to_owned(),
                    text: trimmed.to_owned(),
                    ts_ms,
                    step_count: 0,
                    trace: Vec::new(),
                });
            }
        }
        EntryKind::AssistantTurn { parts, .. } => {
            let mut text_segments = Vec::new();
            for part in parts {
                match part {
                    AssistantPart::Text { text, .. } => {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            text_segments.push(trimmed.to_owned());
                        }
                    }
                    AssistantPart::Thought { text, .. } => {
                        push_bounded_trace(
                            include_trace,
                            pending_trace,
                            pending_step_count,
                            total_hidden_steps,
                            CosTraceEntry {
                                kind: "thought".to_owned(),
                                label: "Thinking".to_owned(),
                                summary: truncate_utf8_clean(text.trim(), MAX_TRACE_SNIPPET_BYTES),
                                ts_ms,
                            },
                        );
                    }
                    AssistantPart::ToolCall(call) => {
                        push_bounded_trace(
                            include_trace,
                            pending_trace,
                            pending_step_count,
                            total_hidden_steps,
                            CosTraceEntry {
                                kind: "tool_call".to_owned(),
                                label: format!("Tool: {}", call.tool.as_str()),
                                summary: truncate_utf8_clean(
                                    &call.arguments.to_string(),
                                    MAX_TRACE_SNIPPET_BYTES,
                                ),
                                ts_ms,
                            },
                        );
                    }
                }
            }
            if !text_segments.is_empty() {
                let step_count = *pending_step_count;
                *pending_step_count = 0;
                let trace = if include_trace {
                    std::mem::take(pending_trace)
                } else {
                    pending_trace.clear();
                    Vec::new()
                };
                visible_messages.push(CosChatMessage {
                    id: entry_id,
                    role: "assistant".to_owned(),
                    text: text_segments.join("\n\n"),
                    ts_ms,
                    step_count,
                    trace,
                });
            }
        }
        EntryKind::ToolCall(call) => {
            push_bounded_trace(
                include_trace,
                pending_trace,
                pending_step_count,
                total_hidden_steps,
                CosTraceEntry {
                    kind: "tool_call".to_owned(),
                    label: format!("Tool: {}", call.tool.as_str()),
                    summary: truncate_utf8_clean(
                        &call.arguments.to_string(),
                        MAX_TRACE_SNIPPET_BYTES,
                    ),
                    ts_ms,
                },
            );
        }
        EntryKind::ToolResult(res) => {
            let label = if res.is_error {
                format!("Tool error: {}", res.tool.as_str())
            } else {
                format!("Tool output: {}", res.tool.as_str())
            };
            push_bounded_trace(
                include_trace,
                pending_trace,
                pending_step_count,
                total_hidden_steps,
                CosTraceEntry {
                    kind: "tool_result".to_owned(),
                    label,
                    summary: truncate_utf8_clean(res.output.trim(), MAX_TRACE_SNIPPET_BYTES),
                    ts_ms,
                },
            );
        }
        EntryKind::SystemNotice { source, body, .. } => {
            push_bounded_trace(
                include_trace,
                pending_trace,
                pending_step_count,
                total_hidden_steps,
                CosTraceEntry {
                    kind: "system_notice".to_owned(),
                    label: format!("Notice: {source}"),
                    summary: truncate_utf8_clean(body.trim(), MAX_TRACE_SNIPPET_BYTES),
                    ts_ms,
                },
            );
        }
        EntryKind::Compaction { summary, .. } | EntryKind::BranchSummary { summary, .. } => {
            push_bounded_trace(
                include_trace,
                pending_trace,
                pending_step_count,
                total_hidden_steps,
                CosTraceEntry {
                    kind: "system_notice".to_owned(),
                    label: "Summary checkpoint".to_owned(),
                    summary: truncate_utf8_clean(summary.trim(), MAX_TRACE_SNIPPET_BYTES),
                    ts_ms,
                },
            );
        }
        EntryKind::SessionMeta(_) | EntryKind::ModelChange { .. } | EntryKind::Cancelled { .. } => {
            // Internal session bookkeeping omitted from calm chat stream.
        }
    }
}

fn process_flat_cos_message(
    idx: usize,
    flat: FlatCosMessage,
    include_trace: bool,
    visible_messages: &mut Vec<CosChatMessage>,
    pending_trace: &mut Vec<CosTraceEntry>,
    pending_step_count: &mut usize,
    total_hidden_steps: &mut usize,
) -> Result<(), FfiError> {
    let id = flat.id.unwrap_or_else(|| format!("msg-{idx}"));
    let body = flat.text.or(flat.content).unwrap_or_default();
    let role_lc = flat.role.trim().to_ascii_lowercase();
    let kind_lc = flat
        .kind
        .as_deref()
        .map(|k| k.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let is_trace_kind = matches!(
        kind_lc.as_str(),
        "tool"
            | "tool_call"
            | "tool_result"
            | "thought"
            | "thinking"
            | "system"
            | "system_notice"
            | "wake_up"
    );

    match role_lc.as_str() {
        "user" | "owner" if !is_trace_kind => {
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                visible_messages.push(CosChatMessage {
                    id,
                    role: "user".to_owned(),
                    text: trimmed.to_owned(),
                    ts_ms: flat.ts_ms,
                    step_count: 0,
                    trace: Vec::new(),
                });
            }
            Ok(())
        }
        "assistant" | "cos" if !is_trace_kind => {
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                let step_count = *pending_step_count;
                *pending_step_count = 0;
                let trace = if include_trace {
                    std::mem::take(pending_trace)
                } else {
                    pending_trace.clear();
                    Vec::new()
                };
                visible_messages.push(CosChatMessage {
                    id,
                    role: "assistant".to_owned(),
                    text: trimmed.to_owned(),
                    ts_ms: flat.ts_ms,
                    step_count,
                    trace,
                });
            }
            Ok(())
        }
        "tool" | "tool_call" | "tool_result" | "thinking" | "thought" | "system"
        | "system_notice" => {
            let trace_kind = match role_lc.as_str() {
                "thinking" | "thought" => "thought",
                "tool" | "tool_call" => "tool_call",
                "tool_result" => "tool_result",
                _ => "system_notice",
            };
            let label = match (trace_kind, flat.tool_name.as_deref()) {
                ("tool_call", Some(name)) if !name.trim().is_empty() => {
                    format!("Tool: {}", name.trim())
                }
                ("tool_result", Some(name)) if !name.trim().is_empty() => {
                    format!("Tool output: {}", name.trim())
                }
                ("thought", _) => "Thinking".to_owned(),
                ("tool_call", _) => "Tool call".to_owned(),
                ("tool_result", _) => "Tool output".to_owned(),
                _ => "System notice".to_owned(),
            };
            push_bounded_trace(
                include_trace,
                pending_trace,
                pending_step_count,
                total_hidden_steps,
                CosTraceEntry {
                    kind: trace_kind.to_owned(),
                    label,
                    summary: truncate_utf8_clean(body.trim(), MAX_TRACE_SNIPPET_BYTES),
                    ts_ms: flat.ts_ms,
                },
            );
            Ok(())
        }
        _ if is_trace_kind => {
            let label = match (kind_lc.as_str(), flat.tool_name.as_deref()) {
                ("tool" | "tool_call", Some(name)) if !name.trim().is_empty() => {
                    format!("Tool: {}", name.trim())
                }
                ("thought" | "thinking", _) => "Thinking".to_owned(),
                ("tool_result", _) => "Tool output".to_owned(),
                _ => "System notice".to_owned(),
            };
            push_bounded_trace(
                include_trace,
                pending_trace,
                pending_step_count,
                total_hidden_steps,
                CosTraceEntry {
                    kind: kind_lc,
                    label,
                    summary: truncate_utf8_clean(body.trim(), MAX_TRACE_SNIPPET_BYTES),
                    ts_ms: flat.ts_ms,
                },
            );
            Ok(())
        }
        _ => Err(FfiError::InvalidInput(format!(
            "unsupported CoS message role at index {idx}"
        ))),
    }
}

// -----------------------------------------------------------------------------
// 5. CoS Card Handoff Builder (`epsilon_mobile_build_cos_card_handoff_request`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CosCardHandoffInput {
    #[serde(default)]
    request_id: Option<RpcId>,
    card_id: String,
    card_title: String,
    card_kind: String,
    #[serde(default)]
    swarm_id: Option<String>,
    #[serde(default)]
    project_slug: Option<String>,
    #[serde(default)]
    user_note: Option<String>,
    #[serde(default)]
    wait: Option<bool>,
}

/// Output returned by `epsilon_mobile_build_cos_card_handoff_request`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuiltCosCardHandoff {
    pub prompt: String,
    pub rpc_request: RpcRequest,
    pub message: MobileRendezvousMessage,
}

/// Build a crisp, bounded `user_agent.prompt` RPC request for 1-tap "Discuss Card with CoS".
pub fn build_cos_card_handoff_request(request_json: &str) -> Result<BuiltCosCardHandoff, FfiError> {
    let req: CosCardHandoffInput = serde_json::from_str(request_json).map_err(|err| {
        FfiError::InvalidJson(format!("invalid CoS card handoff request JSON: {err}"))
    })?;

    validate_clean_id("card_id", &req.card_id)?;

    let card_title = req.card_title.trim();
    if card_title.is_empty() || card_title.len() > MAX_CARD_TITLE_BYTES {
        return Err(FfiError::InvalidInput(format!(
            "invalid card_title: must be 1..={MAX_CARD_TITLE_BYTES} bytes"
        )));
    }
    if card_title.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(FfiError::InvalidInput(
            "invalid card_title: must not contain control characters".to_owned(),
        ));
    }

    let card_kind = req.card_kind.trim();
    if card_kind.is_empty() || card_kind.len() > MAX_CARD_KIND_BYTES {
        return Err(FfiError::InvalidInput(format!(
            "invalid card_kind: must be 1..={MAX_CARD_KIND_BYTES} bytes"
        )));
    }
    if card_kind.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(FfiError::InvalidInput(
            "invalid card_kind: must not contain control characters".to_owned(),
        ));
    }

    if let Some(swarm_id) = &req.swarm_id {
        validate_slug_id("swarm_id", swarm_id)?;
    }
    if let Some(project_slug) = &req.project_slug {
        validate_slug_id("project_slug", project_slug)?;
    }
    if let Some(note) = &req.user_note {
        if note.len() > MAX_USER_NOTE_BYTES {
            return Err(FfiError::InvalidInput(format!(
                "user_note exceeds maximum length of {MAX_USER_NOTE_BYTES} bytes"
            )));
        }
        if note
            .chars()
            .any(|c| c == '\0' || (c.is_control() && c != '\n' && c != '\r' && c != '\t'))
        {
            return Err(FfiError::InvalidInput(
                "user_note must not contain control characters".to_owned(),
            ));
        }
    }

    let mut prompt = format!(
        "Please help me review this Attention Inbox card:\n- Card: {} (id: {}, kind: {})",
        sanitize_hex_tokens_for_display(card_title),
        req.card_id.trim(),
        card_kind
    );
    if let Some(swarm_id) = req.swarm_id.as_deref().map(str::trim) {
        prompt.push_str(&format!("\n- Swarm: {swarm_id}"));
    }
    if let Some(project_slug) = req.project_slug.as_deref().map(str::trim) {
        prompt.push_str(&format!("\n- Project: {project_slug}"));
    }
    if let Some(note) = req
        .user_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        prompt.push_str(&format!("\n- Note: {note}"));
    }

    let wait = req.wait.unwrap_or(false);
    let rpc_id = req
        .request_id
        .unwrap_or_else(|| RpcId::String(format!("mobile-cos-card-{}", req.card_id.trim())));
    let rpc_request = RpcRequest::new(
        rpc_id,
        "user_agent.prompt",
        json!({
            "prompt": prompt,
            "wait": wait,
        }),
    );
    let message = MobileRendezvousMessage::RpcRequest(rpc_request.clone());

    Ok(BuiltCosCardHandoff {
        prompt,
        rpc_request,
        message,
    })
}

// -----------------------------------------------------------------------------
// Shared Pure Display & Validation Helpers
// -----------------------------------------------------------------------------

fn validate_clean_id(label: &str, value: &str) -> Result<(), FfiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > MAX_DISPATCH_ID_LEN {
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

fn validate_slug_id(label: &str, value: &str) -> Result<(), FfiError> {
    validate_clean_id(label, value)?;
    if value
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(FfiError::InvalidInput(format!(
            "invalid {label}: must not contain whitespace or path separators"
        )));
    }
    Ok(())
}

fn calm_label(preferred: Option<&str>, fallback_id: &str, prefix: &str) -> String {
    if let Some(pref) = preferred.map(str::trim).filter(|s| !s.is_empty())
        && !is_raw_hex_wall(pref)
    {
        return sanitize_hex_tokens_for_display(pref);
    }
    let fb = fallback_id.trim();
    if !fb.is_empty() && !is_raw_hex_wall(fb) {
        return sanitize_hex_tokens_for_display(fb);
    }
    let fp = short_fingerprint(fb);
    if fp.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix} {fp}")
    }
}

fn calm_title(preferred: Option<&str>, fallback: &str) -> String {
    if let Some(pref) = preferred.map(str::trim).filter(|s| !s.is_empty())
        && !is_raw_hex_wall(pref)
    {
        return sanitize_hex_tokens_for_display(pref);
    }
    fallback.to_owned()
}

/// Replace any standalone 64-character hex wall inside human-facing display text with its calm
/// 8-character short fingerprint prefix.
fn sanitize_hex_tokens_for_display(text: &str) -> String {
    if text.len() < 32 {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut first = true;
    for token in text.split(' ') {
        if !first {
            out.push(' ');
        }
        first = false;
        let trimmed = token
            .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | '.' | ':' | ';'));
        if is_raw_hex_wall(trimmed) && trimmed.len() >= 64 {
            let short = short_fingerprint(trimmed);
            out.push_str(&token.replace(trimmed, &short));
        } else {
            out.push_str(token);
        }
    }
    out
}

fn truncate_utf8_clean(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    if max_bytes <= 3 {
        return "...".chars().take(max_bytes).collect();
    }
    let target = max_bytes - 3;
    let mut end = target;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swarm_pulse_open_cards_saturates_instead_of_overflowing() {
        let max = usize::MAX;
        let raw = serde_json::json!({
            "projects": [
                {"slug": "p1", "label": "P1", "status": "active", "active_swarms": 1, "open_cards": max},
                {"slug": "p2", "label": "P2", "status": "active", "active_swarms": 1, "open_cards": 2}
            ],
            "swarms": [
                {"swarm_id": "sw-1", "label": "S1", "status": "active", "member_count": 1, "active_workers": 1, "open_cards": max, "stalled_count": 0},
                {"swarm_id": "sw-2", "label": "S2", "status": "active", "member_count": 1, "active_workers": 1, "open_cards": 1, "stalled_count": 0}
            ]
        })
        .to_string();

        let projected =
            parse_swarm_pulse_snapshot(&raw).expect("overflowing open_cards must saturate cleanly");
        assert_eq!(projected.summary.open_cards, usize::MAX);
    }

    #[test]
    fn merge_swarm_view_promotes_status_deterministically_regardless_of_node_order() {
        let make_snapshot = |first_active: bool| {
            let idle_node = serde_json::json!({
                "peer_id": "node-idle",
                "label": "Node Idle",
                "swarms": [{
                    "swarm_id": "sw-shared",
                    "label": "Shared Swarm",
                    "status": "idle",
                    "member_count": 2,
                    "active_workers": 0,
                    "open_cards": 0,
                    "stalled_count": 0
                }]
            });
            let active_node = serde_json::json!({
                "peer_id": "node-active",
                "label": "Node Active",
                "swarms": [{
                    "swarm_id": "sw-shared",
                    "label": "Shared Swarm",
                    "status": "active",
                    "member_count": 3,
                    "active_workers": 2,
                    "open_cards": 1,
                    "stalled_count": 0
                }]
            });
            let nodes = if first_active {
                vec![active_node, idle_node]
            } else {
                vec![idle_node, active_node]
            };
            serde_json::json!({ "nodes": nodes }).to_string()
        };

        let idle_then_active =
            parse_swarm_pulse_snapshot(&make_snapshot(false)).expect("parse [idle/0, active/2]");
        let active_then_idle =
            parse_swarm_pulse_snapshot(&make_snapshot(true)).expect("parse [active/2, idle/0]");

        for projected in [&idle_then_active, &active_then_idle] {
            assert_eq!(projected.swarms.len(), 1);
            assert_eq!(projected.swarms[0].swarm_id, "sw-shared");
            assert_eq!(projected.swarms[0].status, "active");
            assert_eq!(projected.swarms[0].active_workers, 2);
            assert_eq!(projected.swarms[0].member_count, 3);
            assert_eq!(projected.swarms[0].open_cards, 1);
        }
        assert_eq!(idle_then_active.swarms, active_then_idle.swarms);
    }
}
