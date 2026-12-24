//! Pure deterministic mobile UI projections and RPC payload builders
//! (`[D77]`, `[D78]`, `[D81]`, `PR-01`, `PR-08`).
//!
//! Strictly uses `BTreeSet` / `BTreeMap` (zero `HashMap`) and performs zero OS or network I/O.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, AssistantPart, Card, CardChoice, CardKind, CardLifecycleState,
    CardResponsePayload, CardTriageOp, EntryKind, InboxItem, InboxItemKind, InboxProjectionItem,
    InboxProjectionSnapshot, InboxTier, InboxTierCounts, MAX_DISPATCH_ID_LEN,
    MobileRendezvousMessage, PeerId, RpcId, RpcRequest, SessionEntry, SwarmId,
    cmp_inbox_projection_items,
};
use epsilon_ui_model::{SwarmKey, sort_inbox_snapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ffi_util::{FfiError, is_raw_hex_wall, short_fingerprint};

/// Maximum number of projected Attention Inbox items retained after deterministic pruning (`PR-08`).
pub const MAX_INBOX_CARDS: usize = 256;

/// Maximum number of approval records retained after deterministic pruning (`PR-08`).
pub const MAX_INBOX_APPROVALS: usize = 256;

/// Hard fail-closed DoS cap on raw input entries accepted in a single inbox snapshot (`PR-08`).
///
/// Inputs above `MAX_INBOX_CARDS` (256) and up to `MAX_INBOX_RAW_INPUT_ITEMS` are deterministically
/// pruned (evicting oldest resolved/expired items first) instead of freezing the mobile inbox.
pub const MAX_INBOX_RAW_INPUT_ITEMS: usize = 4096;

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

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct RawInboxCardInput {
    #[serde(flatten)]
    card: Card,
    #[serde(default)]
    updated_at_ms: Option<u64>,
    #[serde(default)]
    node_label: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    project_slug: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawInboxApprovalInput {
    #[serde(flatten)]
    record: ApprovalRecord,
    #[serde(default)]
    node_label: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    delegated_by: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyDecisionInput {
    id: String,
    #[serde(default)]
    swarm_id: Option<String>,
    #[serde(default)]
    project_slug: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    delegated_by: Option<String>,
    #[serde(default)]
    node_label: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    question: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    updated_at_ms: Option<u64>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct LegacyAlertInput {
    id: String,
    #[serde(default)]
    swarm_id: Option<String>,
    #[serde(default)]
    project_slug: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    delegated_by: Option<String>,
    #[serde(default)]
    node_label: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    updated_at_ms: Option<u64>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct InboxSnapshotInput {
    /// Canonical 5-tier snapshot emitted by daemon `inbox.list` (`OPP-07`, ADR 0021).
    #[serde(default)]
    projection: Option<InboxProjectionSnapshot>,
    /// Raw cards (also used for UI enrichment when paired with `projection`).
    #[serde(default)]
    cards: Vec<RawInboxCardInput>,
    /// Legacy daemon `inbox.list` field alias for `cards` (`PR-02`).
    #[serde(default)]
    open_cards: Vec<RawInboxCardInput>,
    /// Raw governance approval records (also used for Ed25519 signing enrichment).
    #[serde(default)]
    approvals: Vec<RawInboxApprovalInput>,
    /// Durable snooze / unsnooze triage operations (`OPP-06`, ADR 0021).
    #[serde(default)]
    triage_ops: Vec<CardTriageOp>,
    /// Either top-level canonical `InboxProjectionItem` entries (when caller passes a bare
    /// `InboxProjectionSnapshot` JSON) or PR-02 legacy `InboxItem` entries.
    #[serde(default)]
    items: Vec<Value>,
    /// PR-02 legacy `DecisionRequest` entries.
    #[serde(default)]
    decisions: Vec<LegacyDecisionInput>,
    /// PR-02 legacy `SystemAlert` entries.
    #[serde(default)]
    alerts: Vec<LegacyAlertInput>,
    /// Optional snapshot-level canonical metadata (when caller passes a bare
    /// `InboxProjectionSnapshot` JSON).
    #[serde(default)]
    generated_at_ms: Option<u64>,
    #[serde(default)]
    counts: Option<InboxTierCounts>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    revision: Option<u64>,
    /// Optional snapshot-level node origin fallback.
    #[serde(default)]
    node_label: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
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

/// One calm, canonical 5-tier Attention Inbox item projected for mobile display (`OPP-07`,
/// `[D83]`, `[D85]`, ADR 0021).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
    pub state: String,
    pub is_open: bool,
    pub is_expired: bool,
    pub is_snoozed: bool,
    /// Canonical 5-tier priority rank (`0..=4`, matching `epsilon_proto::InboxTier::rank()`):
    /// `0` = `needs_approval`, `1` = `questions`, `2` = `alerts_and_updates`,
    /// `3` = `snoozed`, `4` = `resolved`.
    pub tier: u8,
    pub tier_name: InboxTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until_ms: Option<u64>,
    #[serde(default)]
    pub wake_on_activity: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<MobileApprovalMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<MobileCardMeta>,
}

/// Root canonical 5-tier projection returned by `epsilon_mobile_parse_inbox_snapshot` (`OPP-07`,
/// `[D83]`, `[D85]`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileInboxProjection {
    pub open_count: usize,
    pub approval_count: usize,
    pub question_count: usize,
    pub tier_counts: InboxTierCounts,
    #[serde(default)]
    pub pruned_count: usize,
    #[serde(default)]
    pub generated_at_ms: u64,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub items: Vec<MobileInboxItem>,
}

/// Build a deterministic lookup map of the latest [`CardTriageOp`] per `card_id` (`PR-01`).
fn index_latest_triage_ops(
    ops: Vec<CardTriageOp>,
) -> Result<BTreeMap<String, CardTriageOp>, FfiError> {
    let mut by_card: BTreeMap<String, CardTriageOp> = BTreeMap::new();
    for op in ops {
        op.validate()
            .map_err(|err| FfiError::InvalidInput(format!("invalid card triage op: {err}")))?;
        match by_card.get(&op.card_id) {
            Some(existing)
                if existing.updated_at_ms > op.updated_at_ms
                    || (existing.updated_at_ms == op.updated_at_ms
                        && existing.snoozed_until_ms.is_none()
                        && op.snoozed_until_ms.is_some()) => {}
            _ => {
                by_card.insert(op.card_id.clone(), op);
            }
        }
    }
    Ok(by_card)
}

/// Evaluate whether a durable [`CardTriageOp`] keeps an open item snoozed at `now_ms`, honoring
/// explicit unsnooze (`snoozed_until_ms == None`), snooze expiry (`now_ms >= until`), and
/// automatic wake-on-activity (`wake_on_activity && item_updated_at_ms > triage.updated_at_ms`).
fn evaluate_triage_snooze(
    triage: Option<&CardTriageOp>,
    item_updated_at_ms: u64,
    now_ms: u64,
) -> (Option<u64>, bool) {
    let Some(op) = triage else {
        return (None, false);
    };
    let Some(until_ms) = op.snoozed_until_ms else {
        return (None, op.wake_on_activity);
    };
    if now_ms >= until_ms {
        return (None, op.wake_on_activity);
    }
    if op.wake_on_activity && item_updated_at_ms > op.updated_at_ms {
        return (None, true);
    }
    (Some(until_ms), op.wake_on_activity)
}

/// Canonical 5-tier unblock-oldest-first ordering matching `epsilon-core` (`OPP-07`, `[D83]`,
/// ADR 0021):
/// - Tier 0 (`needs_approval`): earliest `expires_at_ms` first, then oldest `created_at_ms`, then `id`.
/// - Tier 1 (`questions`): oldest `created_at_ms`, then `id`.
/// - Tier 2 (`alerts_and_updates`): oldest `created_at_ms`, then `id`.
/// - Tier 3 (`snoozed`): earliest `snoozed_until_ms` first, then oldest `created_at_ms`, then `id`.
/// - Tier 4 (`resolved`): newest `updated_at_ms` DESC, then newest `created_at_ms` DESC, then `id`.
fn inbox_sort_proxy(item: &MobileInboxItem) -> InboxProjectionItem {
    InboxProjectionItem {
        id: item.id.clone(),
        tier: item.tier_name,
        created_at_ms: item.created_at_ms,
        updated_at_ms: item.updated_at_ms,
        expires_at_ms: item.expires_at_ms,
        snoozed_until_ms: item.snoozed_until_ms,
        wake_on_activity: item.wake_on_activity,
        ..InboxProjectionItem::default()
    }
}

/// Delegate canonical 5-tier Attention Inbox ordering strictly to L0
/// `epsilon_proto::cmp_inbox_projection_items` (ADR 0021, ADR 0025).
fn cmp_canonical_inbox_item(a: &MobileInboxItem, b: &MobileInboxItem) -> Ordering {
    cmp_inbox_projection_items(&inbox_sort_proxy(a), &inbox_sort_proxy(b))
}

fn active_tier_for_kind(item_kind: Option<InboxItemKind>, card_kind: Option<&str>) -> InboxTier {
    if item_kind == Some(InboxItemKind::Approval)
        || card_kind.is_some_and(|k| k.eq_ignore_ascii_case("approval"))
    {
        InboxTier::NeedsApproval
    } else if card_kind.is_some_and(|k| k.eq_ignore_ascii_case("question")) {
        InboxTier::Questions
    } else {
        InboxTier::AlertsAndUpdates
    }
}

fn calm_optional_label(
    preferred: Option<&str>,
    fallback_peer: Option<&str>,
    prefix: &str,
) -> Option<String> {
    let pref = preferred.map(str::trim).filter(|s| !s.is_empty());
    let peer = fallback_peer.map(str::trim).filter(|s| !s.is_empty());
    match (pref, peer) {
        (Some(p), Some(id)) => Some(calm_label(Some(p), id, prefix)),
        (Some(p), None) => Some(calm_label(Some(p), p, prefix)),
        (None, Some(id)) => Some(calm_label(None, id, prefix)),
        (None, None) => None,
    }
}

fn calm_optional_actor(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(calm_label(Some(trimmed), trimmed, "Agent"))
}

fn card_updated_at_ms(raw: &RawInboxCardInput) -> u64 {
    let from_responses = raw
        .card
        .responses
        .iter()
        .map(|r| r.created_at_ms)
        .fold(raw.card.created_at_ms, u64::max);
    raw.updated_at_ms
        .unwrap_or(from_responses)
        .max(from_responses)
}

fn approval_meta_from_record(rec: &ApprovalRecord) -> MobileApprovalMeta {
    let calm_requester = calm_label(
        Some(rec.requester_label.as_str()),
        rec.requester_peer.as_str(),
        "Peer",
    );
    let target_peer = rec.request.target_peer.as_str().to_owned();
    MobileApprovalMeta {
        approval_id: rec.approval_id.clone(),
        dispatch_id: rec.dispatch_id.clone(),
        payload_sha256_hex: rec.payload_sha256_hex.clone(),
        target_peer_id: Some(target_peer.clone()),
        short_target_fingerprint: short_fingerprint(&target_peer),
        short_digest_fingerprint: short_fingerprint(&rec.payload_sha256_hex),
        requester_label: Some(calm_requester),
        requester_tier: Some(format_trust_tier(&rec.requester_tier)),
    }
}

fn card_meta_from_card(card: &Card) -> (MobileCardMeta, Option<MobileApprovalMeta>) {
    let calm_from = calm_label(Some(card.from.as_str()), card.from.as_str(), "Peer");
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
    let card_meta = MobileCardMeta {
        card_id: card.card_id.clone(),
        card_kind: card.kind.kind_name().to_owned(),
        from: calm_from,
        choices,
        multi_select,
        allow_freeform,
        actions,
        response_count: card.responses.len(),
    };
    (card_meta, approval_meta)
}

fn approval_meta_from_projection_item(item: &InboxProjectionItem) -> Option<MobileApprovalMeta> {
    let approval_id = item.approval_id.clone().or_else(|| {
        if item.item_kind == Some(InboxItemKind::Approval)
            || item
                .card_kind
                .as_deref()
                .is_some_and(|k| k.eq_ignore_ascii_case("approval"))
        {
            Some(item.id.clone())
        } else {
            None
        }
    })?;
    let dispatch_id = item
        .metadata
        .get("dispatch_id")
        .cloned()
        .unwrap_or_default();
    let payload_sha256_hex = item
        .metadata
        .get("payload_sha256_hex")
        .or_else(|| item.metadata.get("payload_sha256"))
        .cloned()
        .unwrap_or_default();
    if dispatch_id.is_empty() && payload_sha256_hex.is_empty() {
        return None;
    }
    let target_peer = item
        .metadata
        .get("target_peer_id")
        .cloned()
        .or_else(|| item.peer_id.as_ref().map(|p| p.as_str().to_owned()));
    let short_target_fingerprint = target_peer
        .as_deref()
        .map(short_fingerprint)
        .unwrap_or_default();
    let short_digest_fingerprint = short_fingerprint(&payload_sha256_hex);
    let requester_label = calm_optional_label(
        item.metadata
            .get("requester_label")
            .map(String::as_str)
            .or(item.node_label.as_deref())
            .or(item.from.as_deref()),
        item.peer_id.as_ref().map(|p| p.as_str()),
        "Peer",
    );
    let requester_tier = item.metadata.get("requester_tier").cloned();
    Some(MobileApprovalMeta {
        approval_id,
        dispatch_id,
        payload_sha256_hex,
        target_peer_id: target_peer,
        short_target_fingerprint,
        short_digest_fingerprint,
        requester_label,
        requester_tier,
    })
}

fn is_canonical_projection_item_value(val: &Value) -> bool {
    val.as_object()
        .is_some_and(|obj| obj.contains_key("id") && obj.contains_key("tier"))
}

fn project_canonical_snapshot(
    mut snapshot: InboxProjectionSnapshot,
    cards_by_id: &BTreeMap<String, RawInboxCardInput>,
    approvals_by_id: &BTreeMap<String, RawInboxApprovalInput>,
    triage_by_card: &BTreeMap<String, CardTriageOp>,
    default_node_label: Option<&str>,
    default_peer_id: Option<&str>,
    now_ms: u64,
) -> MobileInboxProjection {
    sort_inbox_snapshot(&mut snapshot);
    let mut items = Vec::with_capacity(snapshot.items.len());
    for item in snapshot.items {
        let matched_approval = item
            .approval_id
            .as_deref()
            .and_then(|id| approvals_by_id.get(id))
            .or_else(|| approvals_by_id.get(item.id.as_str()));
        let matched_card = item
            .card_id
            .as_deref()
            .and_then(|id| cards_by_id.get(id))
            .or_else(|| cards_by_id.get(item.id.as_str()));

        let effective_updated_at = item.updated_at_ms.max(item.created_at_ms);
        let triage = item
            .card_id
            .as_deref()
            .and_then(|id| triage_by_card.get(id))
            .or_else(|| triage_by_card.get(item.id.as_str()))
            .or_else(|| {
                item.approval_id
                    .as_deref()
                    .and_then(|id| triage_by_card.get(id))
            });

        let raw_expired = item.status.eq_ignore_ascii_case("expired")
            || (item.tier != InboxTier::Resolved
                && item.expires_at_ms.is_some_and(|exp| now_ms >= exp));

        let (effective_tier, effective_state, snoozed_until_ms, wake_on_activity) = if raw_expired {
            (InboxTier::Resolved, "expired".to_owned(), None, false)
        } else if item.tier == InboxTier::Resolved {
            let state = if item.status.trim().is_empty() {
                "resolved".to_owned()
            } else {
                item.status.trim().to_ascii_lowercase()
            };
            (InboxTier::Resolved, state, None, false)
        } else if let Some(op) = triage {
            let (active_until, wake) =
                evaluate_triage_snooze(Some(op), effective_updated_at, now_ms);
            if let Some(until) = active_until {
                let state = if item.status.trim().is_empty() {
                    "open".to_owned()
                } else {
                    item.status.trim().to_ascii_lowercase()
                };
                (InboxTier::Snoozed, state, Some(until), wake)
            } else {
                let active_tier = if item.tier == InboxTier::Snoozed {
                    active_tier_for_kind(item.item_kind, item.card_kind.as_deref())
                } else {
                    item.tier
                };
                let state = if item.status.trim().is_empty() {
                    "open".to_owned()
                } else {
                    item.status.trim().to_ascii_lowercase()
                };
                (active_tier, state, None, wake)
            }
        } else if item.tier == InboxTier::Snoozed {
            if item.snoozed_until_ms.is_some_and(|until| now_ms >= until) {
                let active_tier = active_tier_for_kind(item.item_kind, item.card_kind.as_deref());
                let state = if item.status.trim().is_empty() {
                    "open".to_owned()
                } else {
                    item.status.trim().to_ascii_lowercase()
                };
                (active_tier, state, None, item.wake_on_activity)
            } else {
                let state = if item.status.trim().is_empty() {
                    "open".to_owned()
                } else {
                    item.status.trim().to_ascii_lowercase()
                };
                (
                    InboxTier::Snoozed,
                    state,
                    item.snoozed_until_ms,
                    item.wake_on_activity,
                )
            }
        } else {
            let state = if item.status.trim().is_empty() {
                if item.tier == InboxTier::NeedsApproval {
                    "pending".to_owned()
                } else {
                    "open".to_owned()
                }
            } else {
                item.status.trim().to_ascii_lowercase()
            };
            (item.tier, state, None, item.wake_on_activity)
        };

        let is_open = effective_tier.is_active();
        let is_snoozed = effective_tier == InboxTier::Snoozed;
        let is_expired = effective_state == "expired";

        let item_kind = item
            .card_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| match item.item_kind {
                Some(InboxItemKind::Approval) => "approval".to_owned(),
                Some(InboxItemKind::DecisionRequest) => "decision".to_owned(),
                Some(InboxItemKind::Alert) => "alert".to_owned(),
                Some(InboxItemKind::Card) | None => {
                    if effective_tier == InboxTier::NeedsApproval {
                        "approval".to_owned()
                    } else if effective_tier == InboxTier::Questions {
                        "question".to_owned()
                    } else {
                        "card".to_owned()
                    }
                }
            });

        let peer_id = item
            .peer_id
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .or_else(|| matched_card.and_then(|c| c.peer_id.clone()))
            .or_else(|| {
                matched_approval.map(|a| {
                    a.peer_id
                        .clone()
                        .unwrap_or_else(|| a.record.requester_peer.as_str().to_owned())
                })
            })
            .or_else(|| default_peer_id.map(ToOwned::to_owned));

        let node_label = calm_optional_label(
            item.node_label
                .as_deref()
                .or_else(|| matched_card.and_then(|c| c.node_label.as_deref()))
                .or_else(|| {
                    matched_approval.map(|a| {
                        a.node_label
                            .as_deref()
                            .unwrap_or(a.record.requester_label.as_str())
                    })
                })
                .or(default_node_label),
            peer_id.as_deref(),
            "Node",
        );

        let from = calm_optional_actor(
            item.from
                .as_deref()
                .or_else(|| matched_card.map(|c| c.card.from.as_str()))
                .or_else(|| matched_approval.map(|a| a.record.requester_label.as_str())),
        );
        let delegated_by = calm_optional_actor(
            item.delegated_by
                .as_deref()
                .or_else(|| matched_card.and_then(|c| c.card.delegated_by.as_deref()))
                .or_else(|| matched_approval.and_then(|a| a.delegated_by.as_deref())),
        );

        let swarm_id = item
            .swarm_id
            .as_ref()
            .map(|s| s.as_str().to_owned())
            .or_else(|| matched_card.map(|c| c.card.swarm_id.as_str().to_owned()))
            .or_else(|| matched_approval.map(|a| a.record.swarm_id.as_str().to_owned()))
            .unwrap_or_default();

        let project_slug = item
            .project_slug
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .or_else(|| matched_card.and_then(|c| c.project_slug.clone()))
            .or_else(|| matched_approval.map(|a| a.record.project.as_str().to_owned()));

        let title_fallback = if item_kind == "approval" {
            format!(
                "Approval for {}",
                project_slug.as_deref().unwrap_or(if swarm_id.is_empty() {
                    "mesh"
                } else {
                    swarm_id.as_str()
                })
            )
        } else {
            format!("{} from {}", item_kind, from.as_deref().unwrap_or("Peer"))
        };
        let title = calm_title(Some(item.title.as_str()), &title_fallback);
        let summary = sanitize_hex_tokens_for_display(&item.summary);
        let subtitle_origin = from.as_deref().or(node_label.as_deref()).unwrap_or("Peer");
        let subtitle_scope = project_slug
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| (!swarm_id.is_empty()).then_some(swarm_id.as_str()))
            .unwrap_or("inbox");
        let subtitle = format!("{subtitle_origin} • {subtitle_scope}");

        let (card_meta, card_approval_meta) = if let Some(raw_card) = matched_card {
            let (cm, am) = card_meta_from_card(&raw_card.card);
            (Some(cm), am)
        } else if let Some(card_id) = item.card_id.clone() {
            (
                Some(MobileCardMeta {
                    card_id,
                    card_kind: item_kind.clone(),
                    from: from.clone().unwrap_or_else(|| "Peer".to_owned()),
                    choices: Vec::new(),
                    multi_select: false,
                    allow_freeform: item_kind == "question",
                    actions: Vec::new(),
                    response_count: 0,
                }),
                None,
            )
        } else {
            (None, None)
        };

        let approval_meta = matched_approval
            .map(|a| approval_meta_from_record(&a.record))
            .or(card_approval_meta)
            .or_else(|| approval_meta_from_projection_item(&item));

        items.push(MobileInboxItem {
            id: item.id,
            item_kind,
            title,
            subtitle,
            summary,
            swarm_id,
            project_slug,
            node_label,
            peer_id,
            from,
            delegated_by,
            state: effective_state,
            is_open,
            is_expired,
            is_snoozed,
            tier: effective_tier.rank(),
            tier_name: effective_tier,
            snoozed_until_ms,
            wake_on_activity,
            created_at_ms: item.created_at_ms,
            updated_at_ms: effective_updated_at,
            expires_at_ms: item.expires_at_ms,
            metadata: item.metadata,
            approval: approval_meta,
            card: card_meta,
        });
    }

    finalize_mobile_inbox_projection(
        items,
        if snapshot.generated_at_ms > 0 {
            snapshot.generated_at_ms
        } else {
            now_ms
        },
        snapshot.revision,
        snapshot.cursor,
    )
}

fn finalize_mobile_inbox_projection(
    mut items: Vec<MobileInboxItem>,
    generated_at_ms: u64,
    revision: u64,
    cursor: Option<String>,
) -> MobileInboxProjection {
    items.sort_by(cmp_canonical_inbox_item);

    // Deterministic bounded pruning past `MAX_INBOX_CARDS`: because canonical 5-tier ordering
    // places active open items (Tiers 0..=2) first, snoozed items (Tier 3) next, and resolved /
    // expired items (Tier 4) last ordered newest-first, truncating to `MAX_INBOX_CARDS` always
    // evicts the oldest resolved/expired items deterministically without silently freezing.
    let pruned_count = items.len().saturating_sub(MAX_INBOX_CARDS);
    if pruned_count > 0 {
        items.truncate(MAX_INBOX_CARDS);
    }

    let mut tier_counts = InboxTierCounts::default();
    for item in &items {
        tier_counts.increment(item.tier_name);
    }

    MobileInboxProjection {
        open_count: tier_counts.all_open(),
        approval_count: tier_counts.needs_approval,
        question_count: tier_counts.questions,
        tier_counts,
        pruned_count,
        generated_at_ms,
        revision,
        cursor,
        items,
    }
}

/// Parse and project Attention Inbox JSON into the canonical 5-tier unblock-oldest-first mobile
/// view (`OPP-07`, `[D83]`, `[D85]`, `PR-01`, `PR-02`, ADR 0021).
///
/// Accepts:
/// 1. Direct canonical `epsilon_proto::InboxProjectionSnapshot` (either wrapped under
///    `"projection"` as returned by daemon `inbox.list`, or at the top level), optionally
///    enriched with `cards`/`open_cards`, `approvals`, and `triage_ops`.
/// 2. PR-02 fallback input (`cards`/`open_cards`, `approvals`, `triage_ops`, plus legacy
///    `items`/`decisions`/`alerts`), projected into the exact same 5-tier schema.
pub fn parse_inbox_snapshot(
    raw_json: &str,
    now_ms: u64,
) -> Result<MobileInboxProjection, FfiError> {
    let input: InboxSnapshotInput = serde_json::from_str(raw_json)
        .map_err(|err| FfiError::InvalidJson(format!("invalid inbox snapshot JSON: {err}")))?;

    let projection_len = input.projection.as_ref().map_or(0, |p| p.items.len());
    let total_raw = projection_len
        .saturating_add(input.cards.len())
        .saturating_add(input.open_cards.len())
        .saturating_add(input.approvals.len())
        .saturating_add(input.triage_ops.len())
        .saturating_add(input.items.len())
        .saturating_add(input.decisions.len())
        .saturating_add(input.alerts.len());
    if total_raw > MAX_INBOX_RAW_INPUT_ITEMS {
        return Err(FfiError::InputTooLarge(format!(
            "inbox snapshot contains {total_raw} raw entries (max {MAX_INBOX_RAW_INPUT_ITEMS})"
        )));
    }

    let triage_by_card = index_latest_triage_ops(input.triage_ops)?;

    // Collect cards (supporting both `cards` and legacy daemon `open_cards` key).
    let mut all_cards: Vec<RawInboxCardInput> =
        Vec::with_capacity(input.cards.len() + input.open_cards.len());
    all_cards.extend(input.cards);
    all_cards.extend(input.open_cards);

    // Detect either wrapped `"projection"` OR bare top-level `InboxProjectionSnapshot` JSON.
    let direct_projection = if let Some(proj) = input.projection {
        Some(proj)
    } else if !input.items.is_empty() && input.items.iter().all(is_canonical_projection_item_value)
    {
        let mut parsed_items = Vec::with_capacity(input.items.len());
        for (idx, val) in input.items.iter().enumerate() {
            let item: InboxProjectionItem = serde_json::from_value(val.clone()).map_err(|err| {
                FfiError::InvalidJson(format!(
                    "invalid canonical InboxProjectionItem at index {idx}: {err}"
                ))
            })?;
            parsed_items.push(item);
        }
        let counts = input
            .counts
            .unwrap_or_else(|| InboxTierCounts::from_items(&parsed_items));
        Some(InboxProjectionSnapshot {
            items: parsed_items,
            generated_at_ms: input.generated_at_ms.unwrap_or(now_ms),
            counts,
            cursor: input.cursor.clone(),
            revision: input.revision.unwrap_or(0),
        })
    } else if input.counts.is_some()
        && input.items.is_empty()
        && all_cards.is_empty()
        && input.approvals.is_empty()
        && input.decisions.is_empty()
        && input.alerts.is_empty()
    {
        Some(InboxProjectionSnapshot {
            items: Vec::new(),
            generated_at_ms: input.generated_at_ms.unwrap_or(now_ms),
            counts: input.counts.unwrap_or_default(),
            cursor: input.cursor.clone(),
            revision: input.revision.unwrap_or(0),
        })
    } else {
        None
    };

    if let Some(snapshot) = direct_projection {
        let mut cards_by_id: BTreeMap<String, RawInboxCardInput> = BTreeMap::new();
        for raw_card in all_cards {
            cards_by_id
                .entry(raw_card.card.card_id.clone())
                .or_insert(raw_card);
        }
        let mut approvals_by_id: BTreeMap<String, RawInboxApprovalInput> = BTreeMap::new();
        for raw_appr in input.approvals {
            approvals_by_id
                .entry(raw_appr.record.approval_id.clone())
                .or_insert(raw_appr);
        }
        return Ok(project_canonical_snapshot(
            snapshot,
            &cards_by_id,
            &approvals_by_id,
            &triage_by_card,
            input.node_label.as_deref(),
            input.peer_id.as_deref(),
            now_ms,
        ));
    }

    // PR-02 Fallback Projection: project raw `approvals`, `cards`, `triage_ops`, and legacy
    // `DecisionRequest` / `SystemAlert` entries into the exact same canonical 5-tier schema.
    let mut items = Vec::with_capacity(
        input.approvals.len()
            + all_cards.len()
            + input.items.len()
            + input.decisions.len()
            + input.alerts.len(),
    );
    let mut seen_approval_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_card_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_item_ids: BTreeSet<String> = BTreeSet::new();

    for raw_appr in input.approvals {
        let rec = raw_appr.record;
        if !seen_approval_ids.insert(rec.approval_id.clone()) {
            continue;
        }
        seen_item_ids.insert(rec.approval_id.clone());

        let effective_status =
            if rec.status == ApprovalStatus::Pending && now_ms >= rec.expires_at_ms {
                ApprovalStatus::Expired
            } else {
                rec.status
            };
        let is_pending = effective_status == ApprovalStatus::Pending;
        let is_expired = effective_status == ApprovalStatus::Expired;
        let updated_at_ms = rec
            .decided_at_ms
            .unwrap_or(rec.created_at_ms)
            .max(rec.created_at_ms);

        let (tier_name, snoozed_until_ms, wake_on_activity) = if !is_pending {
            (InboxTier::Resolved, None, false)
        } else {
            let triage = triage_by_card.get(&rec.approval_id);
            let (until, wake) = evaluate_triage_snooze(triage, updated_at_ms, now_ms);
            if let Some(u) = until {
                (InboxTier::Snoozed, Some(u), wake)
            } else {
                (InboxTier::NeedsApproval, None, wake)
            }
        };

        let calm_requester = calm_label(
            Some(rec.requester_label.as_str()),
            rec.requester_peer.as_str(),
            "Peer",
        );
        let peer_id = raw_appr
            .peer_id
            .or_else(|| input.peer_id.clone())
            .or_else(|| Some(rec.requester_peer.as_str().to_owned()));
        let node_label = calm_optional_label(
            raw_appr
                .node_label
                .as_deref()
                .or(input.node_label.as_deref())
                .or(Some(rec.requester_label.as_str())),
            peer_id.as_deref(),
            "Node",
        );
        let delegated_by = calm_optional_actor(raw_appr.delegated_by.as_deref());
        let title = calm_title(
            Some(rec.op_summary.as_str()),
            &format!("Approval for {}", rec.project.as_str()),
        );
        let subtitle = format!("{calm_requester} • {}", rec.project.as_str());
        let approval_meta = approval_meta_from_record(&rec);

        items.push(MobileInboxItem {
            id: rec.approval_id,
            item_kind: "approval".to_owned(),
            title,
            subtitle,
            summary: sanitize_hex_tokens_for_display(&rec.op_summary),
            swarm_id: rec.swarm_id.as_str().to_owned(),
            project_slug: Some(rec.project.as_str().to_owned()),
            node_label,
            peer_id,
            from: Some(calm_requester),
            delegated_by,
            state: effective_status.as_str().to_owned(),
            is_open: tier_name.is_active(),
            is_expired,
            is_snoozed: tier_name == InboxTier::Snoozed,
            tier: tier_name.rank(),
            tier_name,
            snoozed_until_ms,
            wake_on_activity,
            created_at_ms: rec.created_at_ms,
            updated_at_ms,
            expires_at_ms: Some(rec.expires_at_ms),
            metadata: BTreeMap::new(),
            approval: Some(approval_meta),
            card: None,
        });
    }

    for raw_card in all_cards {
        // Avoid duplicating an approval already projected from the richer `ApprovalRecord`.
        if let CardKind::Approval { approval_id, .. } = &raw_card.card.kind
            && seen_approval_ids.contains(approval_id)
        {
            continue;
        }
        if !seen_card_ids.insert(raw_card.card.card_id.clone()) {
            continue;
        }
        seen_item_ids.insert(raw_card.card.card_id.clone());

        let updated_at_ms = card_updated_at_ms(&raw_card);
        let card = raw_card.card;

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
        let is_card_open = effective_state == CardLifecycleState::Open;
        let is_expired = effective_state == CardLifecycleState::Expired;

        let base_tier = match &card.kind {
            CardKind::Approval { .. } => InboxTier::NeedsApproval,
            CardKind::Question { .. } => InboxTier::Questions,
            _ => InboxTier::AlertsAndUpdates,
        };

        let (tier_name, snoozed_until_ms, wake_on_activity) = if !is_card_open {
            (InboxTier::Resolved, None, false)
        } else {
            let triage = triage_by_card.get(&card.card_id);
            let (until, wake) = evaluate_triage_snooze(triage, updated_at_ms, now_ms);
            if let Some(u) = until {
                (InboxTier::Snoozed, Some(u), wake)
            } else {
                (base_tier, None, wake)
            }
        };

        let calm_from = calm_label(Some(card.from.as_str()), card.from.as_str(), "Peer");
        let delegated_by = calm_optional_actor(card.delegated_by.as_deref());
        let peer_id = raw_card.peer_id.or_else(|| input.peer_id.clone());
        let node_label = calm_optional_label(
            raw_card
                .node_label
                .as_deref()
                .or(input.node_label.as_deref()),
            peer_id.as_deref(),
            "Node",
        );
        let default_title = default_card_title(&card.kind, &calm_from);
        let title = calm_title(card.title.as_deref(), &default_title);
        let subtitle = format!("{calm_from} • {}", card.swarm_id.as_str());
        let summary = sanitize_hex_tokens_for_display(card.kind.summary_text());
        let (card_meta, approval_meta) = card_meta_from_card(&card);

        items.push(MobileInboxItem {
            id: card.card_id,
            item_kind: card.kind.kind_name().to_owned(),
            title,
            subtitle,
            summary,
            swarm_id: card.swarm_id.as_str().to_owned(),
            project_slug: raw_card.project_slug,
            node_label,
            peer_id,
            from: Some(calm_from),
            delegated_by,
            state: effective_state.as_str().to_owned(),
            is_open: tier_name.is_active(),
            is_expired,
            is_snoozed: tier_name == InboxTier::Snoozed,
            tier: tier_name.rank(),
            tier_name,
            snoozed_until_ms,
            wake_on_activity,
            created_at_ms: card.created_at_ms,
            updated_at_ms,
            expires_at_ms: effective_expires,
            metadata: BTreeMap::new(),
            approval: approval_meta,
            card: Some(card_meta),
        });
    }

    // Project PR-02 legacy `InboxItem` entries (e.g. `DecisionRequest` / `SystemAlert` from
    // pre-Wave-2 `inbox.list` `"items"` arrays) without duplicating already-projected approvals/cards.
    for (idx, raw_val) in input.items.into_iter().enumerate() {
        let legacy: InboxItem = serde_json::from_value(raw_val).map_err(|err| {
            FfiError::InvalidJson(format!("invalid legacy InboxItem at index {idx}: {err}"))
        })?;
        if legacy.kind == InboxItemKind::Approval
            && (seen_approval_ids.contains(&legacy.item_id)
                || legacy
                    .approval_id
                    .as_deref()
                    .is_some_and(|id| seen_approval_ids.contains(id)))
        {
            continue;
        }
        if legacy.kind == InboxItemKind::Card && seen_card_ids.contains(&legacy.item_id) {
            continue;
        }
        if !seen_item_ids.insert(legacy.item_id.clone()) {
            continue;
        }

        let status_lc = legacy.status.trim().to_ascii_lowercase();
        let raw_open = matches!(status_lc.as_str(), "" | "open" | "pending");
        let is_expired = status_lc == "expired"
            || (raw_open && legacy.expires_at_ms.is_some_and(|exp| now_ms >= exp));
        let effective_state = if is_expired {
            "expired".to_owned()
        } else if status_lc.is_empty() {
            "open".to_owned()
        } else {
            status_lc
        };
        let updated_at_ms = legacy.created_at_ms;
        let base_tier = match legacy.kind {
            InboxItemKind::Approval => InboxTier::NeedsApproval,
            InboxItemKind::DecisionRequest | InboxItemKind::Alert | InboxItemKind::Card => {
                InboxTier::AlertsAndUpdates
            }
        };
        let (tier_name, snoozed_until_ms, wake_on_activity) = if !raw_open || is_expired {
            (InboxTier::Resolved, None, false)
        } else {
            let triage = triage_by_card.get(&legacy.item_id);
            let (until, wake) = evaluate_triage_snooze(triage, updated_at_ms, now_ms);
            if let Some(u) = until {
                (InboxTier::Snoozed, Some(u), wake)
            } else {
                (base_tier, None, wake)
            }
        };

        let item_kind = match legacy.kind {
            InboxItemKind::Approval => "approval",
            InboxItemKind::DecisionRequest => "decision",
            InboxItemKind::Alert => "alert",
            InboxItemKind::Card => "card",
        }
        .to_owned();
        let peer_id = legacy
            .source_peer
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .or_else(|| input.peer_id.clone());
        let node_label = calm_optional_label(
            legacy
                .metadata
                .get("node_label")
                .map(String::as_str)
                .or(input.node_label.as_deref()),
            peer_id.as_deref(),
            "Node",
        );
        let from = calm_optional_actor(legacy.from.as_deref());
        let delegated_by =
            calm_optional_actor(legacy.metadata.get("delegated_by").map(String::as_str));
        let swarm_id = legacy
            .swarm_id
            .as_ref()
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default();
        let project_slug = legacy.project.as_ref().map(|p| p.as_str().to_owned());
        let title = calm_title(Some(legacy.title.as_str()), "Operational Update");
        let subtitle = format!(
            "{} • {}",
            from.as_deref().unwrap_or("Peer"),
            project_slug
                .as_deref()
                .or_else(|| (!swarm_id.is_empty()).then_some(swarm_id.as_str()))
                .unwrap_or("inbox")
        );

        items.push(MobileInboxItem {
            id: legacy.item_id,
            item_kind,
            title,
            subtitle,
            summary: sanitize_hex_tokens_for_display(&legacy.summary),
            swarm_id,
            project_slug,
            node_label,
            peer_id,
            from,
            delegated_by,
            state: effective_state,
            is_open: tier_name.is_active(),
            is_expired,
            is_snoozed: tier_name == InboxTier::Snoozed,
            tier: tier_name.rank(),
            tier_name,
            snoozed_until_ms,
            wake_on_activity,
            created_at_ms: legacy.created_at_ms,
            updated_at_ms,
            expires_at_ms: legacy.expires_at_ms,
            metadata: legacy.metadata,
            approval: None,
            card: None,
        });
    }

    // Project explicit PR-02 legacy `decisions` (DecisionRequest) array.
    for dec in input.decisions {
        if !seen_item_ids.insert(dec.id.clone()) {
            continue;
        }
        let status_lc = dec
            .status
            .as_deref()
            .unwrap_or("open")
            .trim()
            .to_ascii_lowercase();
        let raw_open = matches!(status_lc.as_str(), "" | "open" | "pending");
        let is_expired =
            status_lc == "expired" || (raw_open && dec.expires_at_ms.is_some_and(|e| now_ms >= e));
        let effective_state = if is_expired {
            "expired".to_owned()
        } else if status_lc.is_empty() {
            "open".to_owned()
        } else {
            status_lc
        };
        let updated_at_ms = dec
            .updated_at_ms
            .unwrap_or(dec.created_at_ms)
            .max(dec.created_at_ms);
        let (tier_name, snoozed_until_ms, wake_on_activity) = if !raw_open || is_expired {
            (InboxTier::Resolved, None, false)
        } else {
            let triage = triage_by_card.get(&dec.id);
            let (until, wake) = evaluate_triage_snooze(triage, updated_at_ms, now_ms);
            if let Some(u) = until {
                (InboxTier::Snoozed, Some(u), wake)
            } else {
                (InboxTier::AlertsAndUpdates, None, wake)
            }
        };
        let from = calm_optional_actor(dec.from.as_deref());
        let delegated_by = calm_optional_actor(dec.delegated_by.as_deref());
        let peer_id = dec.peer_id.or_else(|| input.peer_id.clone());
        let node_label = calm_optional_label(
            dec.node_label.as_deref().or(input.node_label.as_deref()),
            peer_id.as_deref(),
            "Node",
        );
        let swarm_id = dec.swarm_id.unwrap_or_default();
        let title = calm_title(
            dec.title.as_deref().or(dec.question.as_deref()),
            "Decision Request",
        );
        let summary = sanitize_hex_tokens_for_display(
            dec.summary
                .as_deref()
                .or(dec.question.as_deref())
                .unwrap_or(&title),
        );
        let subtitle = format!(
            "{} • {}",
            from.as_deref().unwrap_or("Peer"),
            dec.project_slug
                .as_deref()
                .or_else(|| (!swarm_id.is_empty()).then_some(swarm_id.as_str()))
                .unwrap_or("inbox")
        );
        items.push(MobileInboxItem {
            id: dec.id,
            item_kind: "decision".to_owned(),
            title,
            subtitle,
            summary,
            swarm_id,
            project_slug: dec.project_slug,
            node_label,
            peer_id,
            from,
            delegated_by,
            state: effective_state,
            is_open: tier_name.is_active(),
            is_expired,
            is_snoozed: tier_name == InboxTier::Snoozed,
            tier: tier_name.rank(),
            tier_name,
            snoozed_until_ms,
            wake_on_activity,
            created_at_ms: dec.created_at_ms,
            updated_at_ms,
            expires_at_ms: dec.expires_at_ms,
            metadata: BTreeMap::new(),
            approval: None,
            card: None,
        });
    }

    // Project explicit PR-02 legacy `alerts` (SystemAlert) array.
    for alert in input.alerts {
        if !seen_item_ids.insert(alert.id.clone()) {
            continue;
        }
        let status_lc = alert
            .status
            .as_deref()
            .unwrap_or("open")
            .trim()
            .to_ascii_lowercase();
        let raw_open = matches!(status_lc.as_str(), "" | "open" | "pending");
        let is_expired = status_lc == "expired"
            || (raw_open && alert.expires_at_ms.is_some_and(|e| now_ms >= e));
        let effective_state = if is_expired {
            "expired".to_owned()
        } else if status_lc.is_empty() {
            "open".to_owned()
        } else {
            status_lc
        };
        let updated_at_ms = alert
            .updated_at_ms
            .unwrap_or(alert.created_at_ms)
            .max(alert.created_at_ms);
        let (tier_name, snoozed_until_ms, wake_on_activity) = if !raw_open || is_expired {
            (InboxTier::Resolved, None, false)
        } else {
            let triage = triage_by_card.get(&alert.id);
            let (until, wake) = evaluate_triage_snooze(triage, updated_at_ms, now_ms);
            if let Some(u) = until {
                (InboxTier::Snoozed, Some(u), wake)
            } else {
                (InboxTier::AlertsAndUpdates, None, wake)
            }
        };
        let from = calm_optional_actor(alert.from.as_deref());
        let delegated_by = calm_optional_actor(alert.delegated_by.as_deref());
        let peer_id = alert.peer_id.or_else(|| input.peer_id.clone());
        let node_label = calm_optional_label(
            alert.node_label.as_deref().or(input.node_label.as_deref()),
            peer_id.as_deref(),
            "Node",
        );
        let swarm_id = alert.swarm_id.unwrap_or_default();
        let fallback_title = alert
            .code
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty() && !is_raw_hex_wall(c))
            .map(|c| format!("Alert: {c}"))
            .unwrap_or_else(|| "Operational Alert".to_owned());
        let title = calm_title(alert.title.as_deref(), &fallback_title);
        let summary = sanitize_hex_tokens_for_display(
            alert
                .summary
                .as_deref()
                .or(alert.message.as_deref())
                .unwrap_or(&title),
        );
        let subtitle = format!(
            "{} • {}",
            from.as_deref().unwrap_or("System"),
            alert
                .project_slug
                .as_deref()
                .or_else(|| (!swarm_id.is_empty()).then_some(swarm_id.as_str()))
                .unwrap_or("inbox")
        );
        items.push(MobileInboxItem {
            id: alert.id,
            item_kind: "alert".to_owned(),
            title,
            subtitle,
            summary,
            swarm_id,
            project_slug: alert.project_slug,
            node_label,
            peer_id,
            from,
            delegated_by,
            state: effective_state,
            is_open: tier_name.is_active(),
            is_expired,
            is_snoozed: tier_name == InboxTier::Snoozed,
            tier: tier_name.rank(),
            tier_name,
            snoozed_until_ms,
            wake_on_activity,
            created_at_ms: alert.created_at_ms,
            updated_at_ms,
            expires_at_ms: alert.expires_at_ms,
            metadata: BTreeMap::new(),
            approval: None,
            card: None,
        });
    }

    Ok(finalize_mobile_inbox_projection(
        items,
        input.generated_at_ms.unwrap_or(now_ms),
        input.revision.unwrap_or(0),
        input.cursor,
    ))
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
        CardKind::Interactive { title, .. } => calm_title(Some(title.as_str()), "Interactive Card"),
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
// 2. Card Response & Durable Triage Builders (`card.respond` / `inbox.respond` / `inbox.triage`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildCardResponseRequest {
    #[serde(default)]
    request_id: Option<RpcId>,
    #[serde(default)]
    swarm_id: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    card_id: String,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    delegated_by: Option<String>,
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
/// `card.respond` (or cross-node `inbox.respond` when `peer_id` is supplied) [`RpcRequest`],
/// and [`MobileRendezvousMessage::RpcRequest`].
pub fn build_card_response_payload(request_json: &str) -> Result<BuiltCardResponse, FfiError> {
    let req: BuildCardResponseRequest = serde_json::from_str(request_json).map_err(|err| {
        FfiError::InvalidJson(format!("invalid card response request JSON: {err}"))
    })?;

    if let Some(swarm_id) = &req.swarm_id {
        validate_slug_id("swarm_id", swarm_id)?;
    }
    if let Some(peer_id) = &req.peer_id {
        validate_slug_id("peer_id", peer_id)?;
    }
    if req.swarm_id.is_none() && req.peer_id.is_none() {
        return Err(FfiError::InvalidInput(
            "card response must include swarm_id or peer_id".to_owned(),
        ));
    }
    validate_clean_id("card_id", &req.card_id)?;

    let actor = match req.actor {
        Some(raw) => {
            validate_clean_id("actor", &raw)?;
            raw.trim().to_owned()
        }
        None => "owner".to_owned(),
    };
    let delegated_by = match req.delegated_by {
        Some(raw) => {
            validate_clean_id("delegated_by", &raw)?;
            Some(raw.trim().to_owned())
        }
        None => None,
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
        delivery_status: None,
        resumed_targets: Vec::new(),
    };
    payload
        .validate()
        .map_err(|err| FfiError::InvalidInput(format!("invalid card response payload: {err}")))?;

    let use_inbox_respond = req.peer_id.is_some() || req.swarm_id.is_none();
    let method = if use_inbox_respond {
        "inbox.respond"
    } else {
        "card.respond"
    };

    let mut params = Map::new();
    if let Some(swarm_id) = req.swarm_id {
        params.insert("swarm_id".to_owned(), Value::String(swarm_id));
    }
    if let Some(peer_id) = req.peer_id {
        params.insert("peer_id".to_owned(), Value::String(peer_id));
    }
    params.insert("card_id".to_owned(), Value::String(payload.card_id.clone()));
    params.insert("from".to_owned(), Value::String(actor));
    if let Some(delegated_by) = delegated_by {
        params.insert("delegated_by".to_owned(), Value::String(delegated_by));
    }
    params.insert(
        "selected_choices".to_owned(),
        serde_json::to_value(&payload.selected_choices).map_err(|err| {
            FfiError::InvalidJson(format!("failed to encode selected_choices: {err}"))
        })?,
    );
    if use_inbox_respond && let Some(first_choice) = payload.selected_choices.first() {
        params.insert(
            "selected_choice".to_owned(),
            Value::String(first_choice.clone()),
        );
    }
    if let Some(act) = &payload.action {
        params.insert("action".to_owned(), Value::String(act.clone()));
    }
    if let Some(text) = &payload.text {
        params.insert("text".to_owned(), Value::String(text.clone()));
        if use_inbox_respond {
            params.insert("answer".to_owned(), Value::String(text.clone()));
        }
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
    let rpc_request = RpcRequest::new(rpc_id, method, Value::Object(params));
    let message = MobileRendezvousMessage::RpcRequest(rpc_request.clone());

    Ok(BuiltCardResponse {
        payload,
        rpc_request,
        message,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildInboxTriageInput {
    #[serde(default)]
    request_id: Option<RpcId>,
    card_id: String,
    #[serde(default)]
    snoozed_until_ms: Option<u64>,
    #[serde(default = "default_true")]
    wake_on_activity: bool,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    updated_at_ms: Option<u64>,
}

/// Output returned by `epsilon_mobile_build_inbox_triage_request` (`OPP-06`, `[D83]`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuiltInboxTriageRequest {
    pub op: CardTriageOp,
    pub rpc_request: RpcRequest,
    pub message: MobileRendezvousMessage,
}

/// Construct and fail-closed validate a durable snooze / unsnooze [`CardTriageOp`],
/// daemon-compatible `inbox.triage` [`RpcRequest`], and [`MobileRendezvousMessage::RpcRequest`].
pub fn build_inbox_triage_request(request_json: &str) -> Result<BuiltInboxTriageRequest, FfiError> {
    let req: BuildInboxTriageInput = serde_json::from_str(request_json).map_err(|err| {
        FfiError::InvalidJson(format!("invalid inbox triage request JSON: {err}"))
    })?;

    validate_clean_id("card_id", &req.card_id)?;
    let card_id = req.card_id.trim().to_owned();

    let actor = match req.actor {
        Some(raw) => {
            validate_clean_id("actor", &raw)?;
            raw.trim().to_owned()
        }
        None => "user".to_owned(),
    };

    if let Some(peer_id) = &req.peer_id {
        validate_slug_id("peer_id", peer_id)?;
    }

    if let Some(until_ms) = req.snoozed_until_ms
        && until_ms == 0
    {
        return Err(FfiError::InvalidInput(
            "snoozed_until_ms must be > 0 when snoozing (omit or pass null to unsnooze)".to_owned(),
        ));
    }

    let op = CardTriageOp {
        card_id: card_id.clone(),
        actor: actor.clone(),
        snoozed_until_ms: req.snoozed_until_ms,
        wake_on_activity: req.wake_on_activity,
        updated_at_ms: req.updated_at_ms.unwrap_or(0),

        recommendation: None,
    };
    op.validate()
        .map_err(|err| FfiError::InvalidInput(format!("invalid card triage op: {err}")))?;

    let mut params = Map::new();
    params.insert("card_id".to_owned(), Value::String(card_id.clone()));
    params.insert(
        "snoozed_until_ms".to_owned(),
        match req.snoozed_until_ms {
            Some(ts) => Value::Number(ts.into()),
            None => Value::Null,
        },
    );
    params.insert(
        "wake_on_activity".to_owned(),
        Value::Bool(req.wake_on_activity),
    );
    params.insert("actor".to_owned(), Value::String(actor));
    if let Some(peer_id) = req.peer_id {
        params.insert("peer_id".to_owned(), Value::String(peer_id));
    }

    let rpc_id = req
        .request_id
        .unwrap_or_else(|| RpcId::String(format!("mobile-inbox-triage-{card_id}")));
    let rpc_request = RpcRequest::new(rpc_id, "inbox.triage", Value::Object(params));
    let message = MobileRendezvousMessage::RpcRequest(rpc_request.clone());

    Ok(BuiltInboxTriageRequest {
        op,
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
    node_label: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    trust_tier: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    transport_path: Option<String>,
    #[serde(default)]
    rtt_ms: Option<u64>,
    #[serde(default)]
    active_addr: Option<String>,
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
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawPulseSwarm {
    swarm_id: String,
    #[serde(default)]
    project_slug: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    node_peer_id: Option<String>,
    #[serde(default)]
    coordinator_session_id: Option<String>,
    #[serde(default)]
    coordinator_session: Option<String>,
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

fn default_unknown_transport_path() -> String {
    "unknown".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulseNodeView {
    pub label: String,
    pub role: String,
    pub status: String,
    pub short_fingerprint: String,
    #[serde(default)]
    pub peer_id: String,
    #[serde(default = "default_unknown_transport_path")]
    pub transport_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_session_id: Option<String>,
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

fn project_raw_swarm(sw: RawPulseSwarm, owning_node_peer_id: Option<&str>) -> PulseSwarmView {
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
    let node_peer_id =
        first_non_empty([sw.node_peer_id.as_deref(), owning_node_peer_id]).map(ToOwned::to_owned);
    let member_coord_session = sw
        .members
        .get("coordinator")
        .and_then(|m| m.session_id.as_deref());
    let coordinator_session_id = first_non_empty([
        sw.coordinator_session_id.as_deref(),
        sw.coordinator_session.as_deref(),
        member_coord_session,
    ])
    .map(ToOwned::to_owned);
    PulseSwarmView {
        swarm_id: sw.swarm_id,
        label,
        project_slug,
        node_peer_id,
        coordinator_session_id,
        status,
        member_count,
        active_workers,
        open_cards: sw.open_cards,
        stalled_count: sw.stalled_count,
    }
}

/// Key swarms by composite `(host_peer, swarm_id)` via `epsilon_ui_model::SwarmKey` so
/// cross-node swarms sharing a name NEVER silently collide (Bug #6 fix, ADR 0025).
fn swarm_view_key(view: &PulseSwarmView) -> SwarmKey {
    SwarmKey {
        host_peer: view
            .node_peer_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PeerId::from),
        swarm_id: SwarmId::from(view.swarm_id.as_str()),
    }
}

fn merge_swarm_view(by_key: &mut BTreeMap<SwarmKey, PulseSwarmView>, incoming: PulseSwarmView) {
    let key = swarm_view_key(&incoming);
    match by_key.get_mut(&key) {
        None => {
            by_key.insert(key, incoming);
        }
        Some(existing) => {
            // Compute ranks strictly BEFORE mutating `active_workers` / `stalled_count`
            // so status promotion is deterministic and independent of input order.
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
                if incoming.coordinator_session_id.is_some() {
                    existing.coordinator_session_id = incoming.coordinator_session_id;
                }
            } else if incoming_rank == existing_rank {
                existing.coordinator_session_id = match (
                    existing.coordinator_session_id.take(),
                    incoming.coordinator_session_id,
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
            } else if existing.coordinator_session_id.is_none() {
                existing.coordinator_session_id = incoming.coordinator_session_id;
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

    let mut swarms_by_key: BTreeMap<SwarmKey, PulseSwarmView> = BTreeMap::new();
    for sw in input.swarms {
        merge_swarm_view(&mut swarms_by_key, project_raw_swarm(sw, None));
    }

    let mut nodes: Vec<PulseNodeView> = Vec::with_capacity(input.nodes.len());
    for node in input.nodes {
        let trimmed_peer_id = node.peer_id.trim().to_owned();
        let owning_peer_opt = if trimmed_peer_id.is_empty() {
            None
        } else {
            Some(trimmed_peer_id.as_str())
        };
        for proj in node.projects {
            merge_project_record(&mut projects_by_slug, proj);
        }

        let node_swarms: Vec<PulseSwarmView> = node
            .swarms
            .into_iter()
            .map(|sw| project_raw_swarm(sw, owning_peer_opt))
            .collect();
        let derived_active_swarms = node_swarms
            .iter()
            .filter(|s| s.status == "active" || s.active_workers > 0)
            .count();
        let derived_active_workers = node_swarms
            .iter()
            .map(|s| s.active_workers)
            .fold(0usize, usize::saturating_add);
        for sw in node_swarms {
            merge_swarm_view(&mut swarms_by_key, sw);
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
        let transport_path = node
            .transport_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_raw_hex_wall(s))
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(default_unknown_transport_path);
        let active_addr = node
            .active_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let preferred_node_label =
            first_non_empty([node.node_label.as_deref(), node.label.as_deref()]);
        let label = calm_label(preferred_node_label, &trimmed_peer_id, "Node");
        let fp = short_fingerprint(&trimmed_peer_id);
        nodes.push(PulseNodeView {
            label,
            role,
            status,
            short_fingerprint: fp,
            peer_id: trimmed_peer_id,
            transport_path,
            rtt_ms: node.rtt_ms,
            active_addr,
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

    let mut swarms: Vec<PulseSwarmView> = swarms_by_key.into_values().collect();
    swarms.sort_by(|a, b| {
        let a_rank = swarm_status_rank(&a.status, a.active_workers, a.stalled_count);
        let b_rank = swarm_status_rank(&b.status, b.active_workers, b.stalled_count);
        (a_rank, a.swarm_id.as_str(), a.node_peer_id.as_deref()).cmp(&(
            b_rank,
            b.swarm_id.as_str(),
            b.node_peer_id.as_deref(),
        ))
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
                    AssistantPart::ExecutableCode { language, code, .. } => {
                        let rendered =
                            epsilon_proto::render_executable_code_display(&language, &code);
                        let trimmed = rendered.trim();
                        if !trimmed.is_empty() {
                            text_segments.push(trimmed.to_owned());
                        }
                    }
                    AssistantPart::CodeExecutionResult {
                        outcome, output, ..
                    } => {
                        let rendered = epsilon_proto::render_code_execution_result_display(
                            &outcome,
                            output.as_deref(),
                        );
                        let trimmed = rendered.trim();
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
        EntryKind::SessionMeta(_)
        | EntryKind::ModelChange { .. }
        | EntryKind::Cancelled { .. }
        | EntryKind::CardRef { .. } => {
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
    fn merge_swarm_view_preserves_distinct_cross_node_swarms_and_merges_same_host_deterministically()
     {
        // Bug #6 regression: two distinct nodes hosting the same `swarm_id` MUST NOT collide!
        let cross_node_raw = serde_json::json!({
            "nodes": [
                {
                    "peer_id": "node-idle",
                    "label": "Node Idle",
                    "swarms": [{
                        "swarm_id": "sw-shared",
                        "label": "Idle Swarm",
                        "status": "idle",
                        "member_count": 2,
                        "active_workers": 0,
                        "open_cards": 0,
                        "stalled_count": 0
                    }]
                },
                {
                    "peer_id": "node-active",
                    "label": "Node Active",
                    "swarms": [{
                        "swarm_id": "sw-shared",
                        "label": "Active Swarm",
                        "status": "active",
                        "member_count": 3,
                        "active_workers": 2,
                        "open_cards": 1,
                        "stalled_count": 0
                    }]
                }
            ]
        })
        .to_string();

        let cross_node =
            parse_swarm_pulse_snapshot(&cross_node_raw).expect("parse cross-node same swarm_id");
        assert_eq!(cross_node.swarms.len(), 2);
        assert_eq!(
            cross_node.swarms[0].node_peer_id.as_deref(),
            Some("node-active")
        );
        assert_eq!(cross_node.swarms[0].status, "active");
        assert_eq!(
            cross_node.swarms[1].node_peer_id.as_deref(),
            Some("node-idle")
        );
        assert_eq!(cross_node.swarms[1].status, "idle");

        // Duplicate entries for the SAME composite `(host_peer, swarm_id)` key still merge
        // deterministically regardless of input order.
        let make_same_host = |first_active: bool| {
            let idle = serde_json::json!({
                "swarm_id": "sw-shared",
                "label": "Shared Swarm",
                "status": "idle",
                "member_count": 2,
                "active_workers": 0,
                "open_cards": 0,
                "stalled_count": 0
            });
            let active = serde_json::json!({
                "swarm_id": "sw-shared",
                "label": "Shared Swarm",
                "status": "active",
                "member_count": 3,
                "active_workers": 2,
                "open_cards": 1,
                "stalled_count": 0
            });
            let swarms = if first_active {
                vec![active, idle]
            } else {
                vec![idle, active]
            };
            serde_json::json!({
                "nodes": [{
                    "peer_id": "node-same",
                    "label": "Node Same",
                    "swarms": swarms
                }]
            })
            .to_string()
        };

        let idle_then_active =
            parse_swarm_pulse_snapshot(&make_same_host(false)).expect("parse [idle, active]");
        let active_then_idle =
            parse_swarm_pulse_snapshot(&make_same_host(true)).expect("parse [active, idle]");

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
