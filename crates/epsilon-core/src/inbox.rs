//! Canonical pure deterministic Attention Inbox projection and durable `CardTriage` store
//! (`OPP-06`, `OPP-07`, `[D68]`, `[D70]`, `[D83]`, `[D85]`, `PR-01`, `PR-02`, ADR 0021).
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeMap`/`BTreeSet` (`PR-01`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub use epsilon_proto::cmp_inbox_projection_items;
use epsilon_proto::{
    AlertSeverity, ApprovalRecord, ApprovalStatus, BoardEntry, BoardPayload, Card,
    CardAnswerDeliveryStatus, CardKind, CardLifecycleState, CardTriageOp, InboxItemKind,
    InboxProjectionItem, InboxProjectionSnapshot, InboxTier, PeerId, ProjectSlug, ReviewOutcome,
    ScopeId, SwarmId,
};

use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;

/// Locked `InboxProjectionItem.metadata` keys for advisory CoS pre-triage recommendations.
pub const META_COS_TRIAGE_BY: &str = "cos_triage_by";
pub const META_COS_TRIAGE_RECOMMENDATION: &str = "cos_triage_recommendation";
pub const META_COS_TRIAGE_TS_MS: &str = "cos_triage_ts_ms";

/// Locked `InboxProjectionItem.metadata` keys for Phase-1 Upward Escalation (`PR-02`, `[D58]`).
pub const META_PROJECT_SEALED: &str = "project_sealed";
pub const META_DEDUP_KEY: &str = "dedup_key";
pub const META_ANSWER_DELIVERY_STATUS: &str = "answer_delivery_status";
pub const META_ANSWER_RESUMED_TARGETS: &str = "answer_resumed_targets";
pub const META_QUIET_HANDOFF: &str = "quiet_handoff";

/// Normalize a CoS triage actor (`"cos/<slug>"` -> `"cos.<slug>"`) for `cos_triage_by`.
pub fn canonical_cos_triage_by(actor: &str) -> String {
    let trimmed = actor.trim().trim_start_matches('@');
    if let Some(slug) = trimmed.strip_prefix("cos/")
        && !slug.is_empty()
    {
        return format!("cos.{slug}");
    }
    trimmed.to_owned()
}

/// Complete deterministic input for [`project_inbox`].
#[derive(Debug, Clone, Default)]
pub struct InboxProjectionInput {
    pub approvals: Vec<ApprovalRecord>,
    pub cards: Vec<Card>,
    pub open_decisions: Vec<BoardEntry>,
    pub open_alerts: Vec<BoardEntry>,
    pub triage_ops: Vec<CardTriageOp>,
    /// Optional `SwarmId -> ProjectSlug` lookup for enriching Cards and legacy Board entries.
    pub swarm_projects: BTreeMap<SwarmId, ProjectSlug>,
    /// Optional `ScopeId -> ProjectSlug` lookup for standalone non-swarm scoped Cards.
    pub scope_projects: BTreeMap<ScopeId, ProjectSlug>,
    /// Optional set of locally known `Sealed` project slugs so owner clients receive
    /// `META_PROJECT_SEALED = "true"` deterministically on `Sealed` items (`SEC-11`, `[D58]`).
    pub sealed_projects: BTreeSet<ProjectSlug>,
    /// Optional `SwarmId -> ScopeId` lookup for enriching items with scope provenance.
    pub swarm_scopes: BTreeMap<SwarmId, ScopeId>,
    /// Optional causal activity timestamps (`card_id` or item `id` -> latest activity `ts_ms`)
    /// from thread replies, child cards, or board updates so wake-on-activity wakes open snoozed
    /// items cleanly (`OPP-06`, `[D83]`).
    pub activity_timestamps: BTreeMap<String, u64>,
    /// Originating node peer ID tagged on every projected item.
    pub peer_id: Option<PeerId>,
    /// Originating node human-readable label tagged on every projected item.
    pub node_label: Option<String>,
    /// Deterministic clock timestamp (epoch milliseconds).
    pub now_ms: u64,
    /// Include Tier 3 (`InboxTier::Snoozed`) items in the resulting snapshot.
    pub include_snoozed: bool,
    /// Include Tier 4 (`InboxTier::Resolved`) items in the resulting snapshot.
    pub include_resolved: bool,
    /// Monotonic snapshot revision.
    pub revision: u64,
    /// Optional pagination/sync cursor.
    pub cursor: Option<String>,
}

/// Pure deterministic canonical Attention Inbox projection (`OPP-07`, `[D68]`, `[D70]`, `[D83]`,
/// `[D85]`, `PR-01`, ADR 0021).
///
/// Produces one identical five-tier unblock-oldest-first [`InboxProjectionSnapshot`] for CLI,
/// TUI, WebUI, and Mobile, deduplicating `CardKind::Approval` against authoritative receiver-side
/// [`ApprovalRecord`]s and applying durable [`CardTriageOp`] snooze + automatic wake-on-activity.
pub fn project_inbox(input: InboxProjectionInput) -> InboxProjectionSnapshot {
    let triage_map = fold_triage_ops(&input.triage_ops);
    let recommend_map = fold_triage_recommendations(&input.triage_ops);

    // Index `CardKind::Approval` cards so authoritative `ApprovalRecord`s can enrich provenance
    // (`card_id`, `thread_id`, `delegated_by`) while strictly deduplicating against them.
    let mut approval_cards_by_approval_id: BTreeMap<&str, &Card> = BTreeMap::new();
    let mut approval_cards_by_dispatch_id: BTreeMap<&str, &Card> = BTreeMap::new();
    let mut approval_cards_by_card_id: BTreeMap<&str, &Card> = BTreeMap::new();
    for card in &input.cards {
        if let CardKind::Approval {
            approval_id,
            dispatch_id,
            ..
        } = &card.kind
        {
            insert_deterministic_card(
                &mut approval_cards_by_approval_id,
                approval_id.as_str(),
                card,
            );
            insert_deterministic_card(
                &mut approval_cards_by_dispatch_id,
                dispatch_id.as_str(),
                card,
            );
            insert_deterministic_card(&mut approval_cards_by_card_id, card.card_id.as_str(), card);
        }
    }

    let mut known_approval_ids: BTreeSet<String> = BTreeSet::new();
    let mut known_dispatch_ids: BTreeSet<String> = BTreeSet::new();
    let mut items: Vec<InboxProjectionItem> = Vec::with_capacity(
        input.approvals.len()
            + input.cards.len()
            + input.open_decisions.len()
            + input.open_alerts.len(),
    );

    // 1. Authoritative receiver-side Governance ApprovalRecords (`[D68]`, `[D70]`).
    let mut deduped_approvals: BTreeMap<String, &ApprovalRecord> = BTreeMap::new();
    for record in &input.approvals {
        deduped_approvals
            .entry(record.approval_id.clone())
            .and_modify(|existing| {
                if cmp_approval_record_precedence(record, existing) == Ordering::Greater {
                    *existing = record;
                }
            })
            .or_insert(record);
    }

    for record in deduped_approvals.into_values() {
        known_approval_ids.insert(record.approval_id.clone());
        known_dispatch_ids.insert(record.dispatch_id.clone());

        let matched_card = approval_cards_by_approval_id
            .get(record.approval_id.as_str())
            .or_else(|| approval_cards_by_dispatch_id.get(record.dispatch_id.as_str()))
            .or_else(|| approval_cards_by_card_id.get(record.approval_id.as_str()))
            .copied();

        let mut item = project_approval_record(record, matched_card, &input);
        apply_triage_to_item(&mut item, &triage_map, &recommend_map, input.now_ms);
        items.push(item);
    }

    // 2. First-class Board Cards (`CardKind::*`), skipping any `CardKind::Approval` already
    //    covered by an authoritative `ApprovalRecord`.
    let mut deduped_cards: BTreeMap<(String, String), &Card> = BTreeMap::new();
    for card in &input.cards {
        if let CardKind::Approval {
            approval_id,
            dispatch_id,
            ..
        } = &card.kind
            && (known_approval_ids.contains(approval_id)
                || known_dispatch_ids.contains(dispatch_id)
                || known_approval_ids.contains(&card.card_id))
        {
            continue;
        }
        let key = (card.effective_scope_id().to_owned(), card.card_id.clone());
        deduped_cards
            .entry(key)
            .and_modify(|existing| {
                if cmp_card_precedence(card, existing) == Ordering::Greater {
                    *existing = card;
                }
            })
            .or_insert(card);
    }

    for card in deduped_cards.into_values() {
        let Some(mut item) = project_card(card, &input) else {
            continue;
        };
        apply_triage_to_item(&mut item, &triage_map, &recommend_map, input.now_ms);
        items.push(item);
    }

    // 3. Legacy open Board v2 DecisionRequests -> Tier 2 (`AlertsAndUpdates`).
    for entry in &input.open_decisions {
        let mut item = project_legacy_decision(entry, &input);
        apply_triage_to_item(&mut item, &triage_map, &recommend_map, input.now_ms);
        items.push(item);
    }

    // 4. Legacy open Board v2 SystemAlerts -> Tier 2 (`AlertsAndUpdates`).
    for entry in &input.open_alerts {
        let mut item = project_legacy_alert(entry, &input);
        apply_triage_to_item(&mut item, &triage_map, &recommend_map, input.now_ms);
        items.push(item);
    }

    // Filter out Snoozed / Resolved tiers if caller excluded them.
    items.retain(|item| match item.tier {
        InboxTier::Snoozed => input.include_snoozed,
        InboxTier::Resolved => input.include_resolved,
        InboxTier::NeedsApproval | InboxTier::Questions | InboxTier::AlertsAndUpdates => true,
    });

    items.sort_by(cmp_inbox_projection_items);
    InboxProjectionSnapshot::from_items(items, input.now_ms, input.revision, input.cursor)
}

/// Pure deterministic multi-node Personal Mesh Attention Inbox merger (`#235`, `OPP-07`, `PR-01`).
///
/// Deduplicates items across `snapshots` by `(peer_id, id)` (with deterministic conflict winner
/// selection), evaluates expiry at `now_ms`, applies local/remote [`CardTriageOp`]s with
/// automatic wake-on-activity, filters by `include_snoozed` / `include_resolved`, and sorts into
/// strict 5-tier unblock-oldest-first order via [`cmp_inbox_projection_items`].
pub fn merge_inbox_snapshots(
    snapshots: Vec<InboxProjectionSnapshot>,
    triage_ops: &[CardTriageOp],
    now_ms: u64,
    include_snoozed: bool,
    include_resolved: bool,
) -> InboxProjectionSnapshot {
    let triage_map = fold_triage_ops(triage_ops);
    let recommend_map = fold_triage_recommendations(triage_ops);
    let mut revision = 0u64;
    let mut deduped: BTreeMap<(Option<PeerId>, String), InboxProjectionItem> = BTreeMap::new();

    for snap in snapshots {
        revision = revision.max(snap.revision);
        for item in snap.items {
            let key = (item.peer_id.clone(), item.id.clone());
            deduped
                .entry(key)
                .and_modify(|existing| {
                    if cmp_projection_item_freshness(&item, existing) == Ordering::Greater {
                        *existing = item.clone();
                    }
                })
                .or_insert(item);
        }
    }

    let mut items: Vec<InboxProjectionItem> = Vec::with_capacity(deduped.len());
    for mut item in deduped.into_values() {
        // Re-evaluate expiry on active / snoozed items against current deterministic clock.
        if item.tier != InboxTier::Resolved && item.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
            item.tier = InboxTier::Resolved;
            item.status = "expired".to_owned();
            item.snoozed_until_ms = None;
            item.wake_on_activity = false;
        }

        // If item arrived snoozed from a remote node, validate remote snooze TTL before applying
        // overriding local/shared triage ops.
        if item.tier == InboxTier::Snoozed {
            let still_snoozed = item.snoozed_until_ms.is_some_and(|until| now_ms < until);
            if !still_snoozed {
                item.tier = active_base_tier(&item);
                item.snoozed_until_ms = None;
                item.wake_on_activity = false;
            }
        }

        // Apply durable triage ops (local overrides / unsnooze / wake-on-activity / recommendations).
        apply_triage_to_item(&mut item, &triage_map, &recommend_map, now_ms);

        let keep = match item.tier {
            InboxTier::Snoozed => include_snoozed,
            InboxTier::Resolved => include_resolved,
            InboxTier::NeedsApproval | InboxTier::Questions | InboxTier::AlertsAndUpdates => true,
        };
        if keep {
            items.push(item);
        }
    }

    items.sort_by(cmp_inbox_projection_items);
    InboxProjectionSnapshot::from_items(items, now_ms, revision, None)
}

// -----------------------------------------------------------------------------
// Durable Append-Only `CardTriageStore` (`OPP-06`, `[D83]`, `PR-01`, ADR 0021)
// -----------------------------------------------------------------------------

/// Durable append-only JSONL store for [`CardTriageOp`] snooze / unsnooze records backed by
/// [`WorkspaceFs`] (`0600` + `O_NOFOLLOW` + `sync_data()` + parent-dir `fsync` on OS fs).
#[derive(Debug, Clone)]
pub struct CardTriageStore {
    path: String,
    ops: Vec<CardTriageOp>,
    latest_by_card: BTreeMap<String, CardTriageOp>,
    latest_recommend_by_card: BTreeMap<String, CardTriageOp>,
}

impl CardTriageStore {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            ops: Vec::new(),
            latest_by_card: BTreeMap::new(),
            latest_recommend_by_card: BTreeMap::new(),
        }
    }

    /// Load and replay all valid [`CardTriageOp`] entries from `path`.
    pub async fn load(fs: &dyn WorkspaceFs, path: impl Into<String>) -> CoreResult<Self> {
        let path = path.into();
        let mut store = Self::new(path.clone());
        if !fs.exists(&path).await? {
            return Ok(store);
        }
        let raw = fs.read_to_string(&path).await?;
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let op: CardTriageOp = serde_json::from_str(trimmed).map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "corrupt card triage entry at line {} of '{path}': {err}",
                    line_idx + 1
                ))
            })?;
            op.validate().map_err(|msg| {
                CoreError::InvalidEntry(format!(
                    "invalid card triage entry at line {} of '{path}': {msg}",
                    line_idx + 1
                ))
            })?;
            store.apply_in_memory(op);
        }
        Ok(store)
    }

    /// Validate and durably append one [`CardTriageOp`] to the JSONL log.
    pub async fn record(
        &mut self,
        fs: &dyn WorkspaceFs,
        op: CardTriageOp,
    ) -> CoreResult<CardTriageOp> {
        op.validate().map_err(CoreError::InvalidEntry)?;
        let line = serde_json::to_string(&op).map_err(|err| {
            CoreError::InvalidEntry(format!("serialize card triage op failed: {err}"))
        })?;
        fs.append_line(&self.path, &line).await?;
        self.apply_in_memory(op.clone());
        Ok(op)
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn all_ops(&self) -> &[CardTriageOp] {
        &self.ops
    }

    /// Deterministic slice of latest LWW snooze AND recommendation [`CardTriageOp`]s per `card_id`.
    pub fn latest_ops(&self) -> Vec<CardTriageOp> {
        let mut out: Vec<CardTriageOp> =
            Vec::with_capacity(self.latest_by_card.len() + self.latest_recommend_by_card.len());
        out.extend(self.latest_by_card.values().cloned());
        out.extend(self.latest_recommend_by_card.values().cloned());
        out
    }

    pub fn get(&self, card_id: &str) -> Option<&CardTriageOp> {
        self.latest_by_card.get(card_id)
    }

    pub fn get_recommendation(&self, card_id: &str) -> Option<&CardTriageOp> {
        self.latest_recommend_by_card.get(card_id)
    }

    fn apply_in_memory(&mut self, op: CardTriageOp) {
        let target = if op.is_recommend() {
            &mut self.latest_recommend_by_card
        } else {
            &mut self.latest_by_card
        };
        target
            .entry(op.card_id.clone())
            .and_modify(|existing| {
                if cmp_triage_op_lww(&op, existing) == Ordering::Greater {
                    *existing = op.clone();
                }
            })
            .or_insert_with(|| op.clone());
        self.ops.push(op);
    }
}

// -----------------------------------------------------------------------------
// Internal Deterministic Helpers
// -----------------------------------------------------------------------------

/// Deterministic LWW comparator for [`CardTriageOp`]: latest `updated_at_ms` wins, with a
/// deterministic total tie-breaker (`PR-01`).
fn cmp_triage_op_lww(a: &CardTriageOp, b: &CardTriageOp) -> Ordering {
    a.updated_at_ms
        .cmp(&b.updated_at_ms)
        .then_with(|| a.snoozed_until_ms.cmp(&b.snoozed_until_ms))
        .then_with(|| a.wake_on_activity.cmp(&b.wake_on_activity))
        .then_with(|| a.recommendation.cmp(&b.recommendation))
        .then_with(|| a.actor.cmp(&b.actor))
        .then_with(|| a.card_id.cmp(&b.card_id))
}

/// Fold snooze/unsnooze `ops` (excluding advisory recommendations) into deterministic LWW map.
fn fold_triage_ops(ops: &[CardTriageOp]) -> BTreeMap<&str, &CardTriageOp> {
    let mut map: BTreeMap<&str, &CardTriageOp> = BTreeMap::new();
    for op in ops {
        if op.is_recommend() {
            continue;
        }
        let key = op.card_id.trim();
        if key.is_empty() {
            continue;
        }
        map.entry(key)
            .and_modify(|existing| {
                if cmp_triage_op_lww(op, existing) == Ordering::Greater {
                    *existing = op;
                }
            })
            .or_insert(op);
    }
    map
}

/// Fold advisory pre-triage `Recommend` ops into an independent deterministic LWW map.
fn fold_triage_recommendations(ops: &[CardTriageOp]) -> BTreeMap<&str, &CardTriageOp> {
    let mut map: BTreeMap<&str, &CardTriageOp> = BTreeMap::new();
    for op in ops {
        if !op.is_recommend() {
            continue;
        }
        let key = op.card_id.trim();
        if key.is_empty() {
            continue;
        }
        map.entry(key)
            .and_modify(|existing| {
                if cmp_triage_op_lww(op, existing) == Ordering::Greater {
                    *existing = op;
                }
            })
            .or_insert(op);
    }
    map
}

/// Find the winning [`CardTriageOp`] matching any canonical identifier of `item`.
fn find_matching_triage<'a>(
    item: &InboxProjectionItem,
    triage_map: &BTreeMap<&'a str, &'a CardTriageOp>,
) -> Option<&'a CardTriageOp> {
    let candidates = [
        item.card_id.as_deref(),
        item.approval_id.as_deref(),
        item.target_op_id.as_deref(),
        Some(item.id.as_str()),
    ];
    let mut best: Option<&'a CardTriageOp> = None;
    for candidate in candidates.into_iter().flatten() {
        if let Some(&op) = triage_map.get(candidate) {
            best = match best {
                Some(prev) if cmp_triage_op_lww(op, prev) != Ordering::Greater => Some(prev),
                _ => Some(op),
            };
        }
    }
    best
}

/// Recover the active (non-snoozed) base tier of a non-resolved [`InboxProjectionItem`].
fn active_base_tier(item: &InboxProjectionItem) -> InboxTier {
    if item.item_kind == Some(InboxItemKind::Approval)
        || item.card_kind.as_deref() == Some("approval")
    {
        InboxTier::NeedsApproval
    } else if item.card_kind.as_deref() == Some("question") {
        InboxTier::Questions
    } else {
        InboxTier::AlertsAndUpdates
    }
}

/// Apply durable [`CardTriageOp`] snooze, explicit unsnooze, TTL expiry, and automatic
/// wake-on-activity to `item`.
///
/// Resolved items (`InboxTier::Resolved`) are never demoted back into `Snoozed`.
fn apply_triage_to_item(
    item: &mut InboxProjectionItem,
    triage_map: &BTreeMap<&str, &CardTriageOp>,
    recommend_map: &BTreeMap<&str, &CardTriageOp>,
    now_ms: u64,
) {
    // Advisory pre-triage recommendation projects strictly onto metadata and NEVER changes
    // lifecycle state, tier, or snooze/resolved status.
    if let Some(rec_op) = find_matching_triage(item, recommend_map)
        && let Some(ref rec) = rec_op.recommendation
    {
        let trimmed = rec.trim();
        if !trimmed.is_empty() {
            item.metadata.insert(
                META_COS_TRIAGE_BY.to_owned(),
                canonical_cos_triage_by(&rec_op.actor),
            );
            item.metadata.insert(
                META_COS_TRIAGE_RECOMMENDATION.to_owned(),
                trimmed.to_owned(),
            );
            item.metadata.insert(
                META_COS_TRIAGE_TS_MS.to_owned(),
                rec_op.updated_at_ms.to_string(),
            );
        }
    }

    if item.tier == InboxTier::Resolved {
        item.snoozed_until_ms = None;
        item.wake_on_activity = false;
        return;
    }

    let Some(triage) = find_matching_triage(item, triage_map) else {
        return;
    };

    match triage.snoozed_until_ms {
        None => {
            // Explicit unsnooze -> return to active Tier 0/1/2.
            item.tier = active_base_tier(item);
            item.snoozed_until_ms = None;
            item.wake_on_activity = false;
        }
        Some(until_ms) => {
            let expired = now_ms >= until_ms;
            let woken = triage.wake_on_activity && item.updated_at_ms > triage.updated_at_ms;
            if expired || woken {
                item.tier = active_base_tier(item);
                item.snoozed_until_ms = None;
                item.wake_on_activity = false;
            } else {
                item.tier = InboxTier::Snoozed;
                item.snoozed_until_ms = Some(until_ms);
                item.wake_on_activity = triage.wake_on_activity;
            }
        }
    }
}

fn insert_deterministic_card<'a>(
    map: &mut BTreeMap<&'a str, &'a Card>,
    key: &'a str,
    card: &'a Card,
) {
    map.entry(key)
        .and_modify(|existing| {
            if cmp_card_precedence(card, existing) == Ordering::Greater {
                *existing = card;
            }
        })
        .or_insert(card);
}

fn card_updated_at_ms(card: &Card) -> u64 {
    card.responses
        .iter()
        .map(|r| r.created_at_ms)
        .fold(card.created_at_ms, u64::max)
}

fn cmp_card_precedence(a: &Card, b: &Card) -> Ordering {
    let a_terminal = a.state != CardLifecycleState::Open;
    let b_terminal = b.state != CardLifecycleState::Open;
    a_terminal
        .cmp(&b_terminal)
        .then_with(|| card_updated_at_ms(a).cmp(&card_updated_at_ms(b)))
        .then_with(|| a.responses.len().cmp(&b.responses.len()))
        .then_with(|| a.seq.cmp(&b.seq))
        .then_with(|| a.card_id.cmp(&b.card_id))
}

fn cmp_approval_record_precedence(a: &ApprovalRecord, b: &ApprovalRecord) -> Ordering {
    let a_decided = a.status != ApprovalStatus::Pending;
    let b_decided = b.status != ApprovalStatus::Pending;
    a_decided
        .cmp(&b_decided)
        .then_with(|| a.decided_at_ms.cmp(&b.decided_at_ms))
        .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
        .then_with(|| a.approval_id.cmp(&b.approval_id))
}

fn cmp_projection_item_freshness(a: &InboxProjectionItem, b: &InboxProjectionItem) -> Ordering {
    let a_resolved = a.tier == InboxTier::Resolved;
    let b_resolved = b.tier == InboxTier::Resolved;
    a_resolved
        .cmp(&b_resolved)
        .then_with(|| a.updated_at_ms.cmp(&b.updated_at_ms))
        .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
        .then_with(|| a.snoozed_until_ms.cmp(&b.snoozed_until_ms))
        .then_with(|| a.node_label.cmp(&b.node_label))
        .then_with(|| a.title.cmp(&b.title))
        .then_with(|| a.summary.cmp(&b.summary))
}

fn project_approval_record(
    record: &ApprovalRecord,
    matched_card: Option<&Card>,
    input: &InboxProjectionInput,
) -> InboxProjectionItem {
    let effective_status =
        if record.status == ApprovalStatus::Pending && input.now_ms >= record.expires_at_ms {
            ApprovalStatus::Expired
        } else {
            record.status
        };
    let tier = if effective_status == ApprovalStatus::Pending {
        InboxTier::NeedsApproval
    } else {
        InboxTier::Resolved
    };
    let title = if record.op_summary.trim().is_empty() {
        format!("Approval {}", record.approval_id)
    } else {
        record.op_summary.clone()
    };
    let summary = format!(
        "{} ({}) requested {} in swarm '{}' (project '{}')",
        record.requester_label,
        record.requester_tier,
        record.op_summary,
        record.swarm_id,
        record.project
    );

    let mut metadata = BTreeMap::new();
    metadata.insert("dispatch_id".to_owned(), record.dispatch_id.clone());
    metadata.insert(
        "requester_peer".to_owned(),
        record.requester_peer.as_str().to_owned(),
    );
    metadata.insert(
        "requester_tier".to_owned(),
        record.requester_tier.as_str().to_owned(),
    );
    metadata.insert(
        "payload_sha256_hex".to_owned(),
        record.payload_sha256_hex.clone(),
    );
    metadata.insert("target_op_summary".to_owned(), record.op_summary.clone());
    if let Some(ref decided_by) = record.decided_by {
        metadata.insert("decided_by".to_owned(), decided_by.clone());
    }
    if let Some(decided_at_ms) = record.decided_at_ms {
        metadata.insert("decided_at_ms".to_owned(), decided_at_ms.to_string());
    }
    if let Some(card) = matched_card {
        metadata.insert("card_id".to_owned(), card.card_id.clone());
    }
    if input.sealed_projects.contains(&record.project) {
        metadata.insert(META_PROJECT_SEALED.to_owned(), "true".to_owned());
    }

    let updated_at_ms = record.decided_at_ms.unwrap_or(record.created_at_ms);

    InboxProjectionItem {
        id: format!("approval:{}", record.approval_id),
        card_id: matched_card.map(|c| c.card_id.clone()),
        approval_id: Some(record.approval_id.clone()),
        tier,
        item_kind: Some(InboxItemKind::Approval),
        card_kind: Some("approval".to_owned()),
        scope_id: input.swarm_scopes.get(&record.swarm_id).cloned(),
        swarm_id: Some(record.swarm_id.clone()),
        project_slug: Some(record.project.clone()),
        peer_id: input.peer_id.clone(),
        node_label: input.node_label.clone(),
        title,
        summary,
        from: Some(record.requester_label.clone()),
        delegated_by: matched_card.and_then(|c| c.delegated_by.clone()),
        thread_id: matched_card.and_then(|c| c.thread_id.clone()),
        target_op_id: Some(record.dispatch_id.clone()),
        status: effective_status.as_str().to_owned(),
        snoozed_until_ms: None,
        wake_on_activity: false,
        created_at_ms: record.created_at_ms,
        updated_at_ms,
        expires_at_ms: Some(record.expires_at_ms),
        metadata,
    }
}

fn project_card(card: &Card, input: &InboxProjectionInput) -> Option<InboxProjectionItem> {
    let effective_expires = match &card.kind {
        CardKind::Approval { expires_at_ms, .. } => Some(
            card.expires_at_ms
                .map_or(*expires_at_ms, |outer| outer.min(*expires_at_ms)),
        ),
        _ => card.expires_at_ms,
    };

    let effective_state = if card.state == CardLifecycleState::Open
        && effective_expires.is_some_and(|exp| input.now_ms >= exp)
    {
        CardLifecycleState::Expired
    } else {
        card.state
    };

    // Informational `CardKind::Artifact` cards with empty `to` are excluded from active
    // `InboxTier::AlertsAndUpdates` (`[Q-FILE-INBOX-POLICY]`, Spec §3.3).
    if effective_state == CardLifecycleState::Open
        && matches!(card.kind, CardKind::Artifact { .. })
        && card.to.is_empty()
    {
        return None;
    }

    let latest_response = card.responses.last();
    let has_undelivered_answer = matches!(
        effective_state,
        CardLifecycleState::Responded | CardLifecycleState::Resolved
    ) && latest_response.and_then(|r| r.delivery_status)
        == Some(CardAnswerDeliveryStatus::Recorded);

    let tier = if effective_state != CardLifecycleState::Open && !has_undelivered_answer {
        InboxTier::Resolved
    } else {
        match &card.kind {
            CardKind::Approval { .. } => InboxTier::NeedsApproval,
            CardKind::Question { .. } => InboxTier::Questions,
            CardKind::Alert { .. }
            | CardKind::Handoff { .. }
            | CardKind::Review { .. }
            | CardKind::Artifact { .. }
            | CardKind::Custom { .. }
            | CardKind::Interactive { .. } => InboxTier::AlertsAndUpdates,
        }
    };

    let mut metadata = BTreeMap::new();
    metadata.insert("card_id".to_owned(), card.card_id.clone());
    metadata.insert("seq".to_owned(), card.seq.to_string());
    if let Some(ref scope_id) = card.scope_id {
        metadata.insert("scope_id".to_owned(), scope_id.as_str().to_owned());
    }
    if let Some(ref dedup_key) = card.dedup_key {
        metadata.insert(META_DEDUP_KEY.to_owned(), dedup_key.clone());
    }
    if !card.responses.is_empty() {
        metadata.insert(
            "responses_count".to_owned(),
            card.responses.len().to_string(),
        );
    }
    if let Some(resp) = latest_response {
        if let Some(status) = resp.delivery_status {
            metadata.insert(
                META_ANSWER_DELIVERY_STATUS.to_owned(),
                status.as_str().to_owned(),
            );
        }
        if !resp.resumed_targets.is_empty() {
            metadata.insert(
                META_ANSWER_RESUMED_TARGETS.to_owned(),
                resp.resumed_targets.join(","),
            );
        }
    }
    if let Some(ref parent) = card.parent_card_id {
        metadata.insert("parent_card_id".to_owned(), parent.clone());
    }

    let (item_kind, approval_id) = match &card.kind {
        CardKind::Question {
            choices,
            multi_select,
            allow_freeform,
            ..
        } => {
            metadata.insert("multi_select".to_owned(), multi_select.to_string());
            metadata.insert("allow_freeform".to_owned(), allow_freeform.to_string());
            if !choices.is_empty() {
                if let Ok(json_str) = serde_json::to_string(choices) {
                    metadata.insert("choices_json".to_owned(), json_str);
                }
                let ids: Vec<&str> = choices.iter().map(|c| c.id.as_str()).collect();
                metadata.insert("choices".to_owned(), ids.join(", "));
            }
            (InboxItemKind::Card, None)
        }
        CardKind::Approval {
            approval_id,
            dispatch_id,
            payload_sha256,
            target_peer_id,
            summary,
            ..
        } => {
            metadata.insert("dispatch_id".to_owned(), dispatch_id.clone());
            metadata.insert("payload_sha256".to_owned(), payload_sha256.clone());
            metadata.insert("target_op_summary".to_owned(), summary.clone());
            if let Some(tp) = target_peer_id {
                metadata.insert("target_peer_id".to_owned(), tp.as_str().to_owned());
            }
            (InboxItemKind::Approval, Some(approval_id.clone()))
        }
        CardKind::Alert {
            severity,
            code,
            details,
            ..
        } => {
            metadata.insert(
                "severity".to_owned(),
                alert_severity_str(*severity).to_owned(),
            );
            metadata.insert("code".to_owned(), code.clone());
            for (k, v) in details {
                metadata.insert(format!("detail.{k}"), v.clone());
            }
            (InboxItemKind::Card, None)
        }
        CardKind::Handoff {
            branch,
            commit,
            tree,
            checks,
            ..
        } => {
            metadata.insert(META_QUIET_HANDOFF.to_owned(), "true".to_owned());
            if let Some(b) = branch {
                metadata.insert("branch".to_owned(), b.clone());
            }
            if let Some(c) = commit {
                metadata.insert("commit".to_owned(), c.clone());
            }
            if let Some(t) = tree {
                metadata.insert("tree".to_owned(), t.clone());
            }
            if !checks.is_empty()
                && let Ok(json_str) = serde_json::to_string(checks)
            {
                metadata.insert("checks_json".to_owned(), json_str);
            }
            (InboxItemKind::Card, None)
        }
        CardKind::Review {
            target_card_id,
            verdict,
            findings,
        } => {
            metadata.insert("target_card_id".to_owned(), target_card_id.clone());
            metadata.insert(
                "verdict".to_owned(),
                review_outcome_str(*verdict).to_owned(),
            );
            if !findings.is_empty()
                && let Ok(json_str) = serde_json::to_string(findings)
            {
                metadata.insert("findings_json".to_owned(), json_str);
            }
            (InboxItemKind::Card, None)
        }
        CardKind::Artifact {
            media_type, path, ..
        } => {
            metadata.insert("media_type".to_owned(), media_type.clone());
            if let Some(p) = path {
                metadata.insert("path".to_owned(), p.clone());
            }
            (InboxItemKind::Card, None)
        }
        CardKind::Custom {
            type_tag,
            schema_version,
            actions,
            ..
        } => {
            metadata.insert("type_tag".to_owned(), type_tag.clone());
            metadata.insert("schema_version".to_owned(), schema_version.to_string());
            if !actions.is_empty()
                && let Ok(json_str) = serde_json::to_string(actions)
            {
                metadata.insert("actions_json".to_owned(), json_str);
            }
            (InboxItemKind::Card, None)
        }
        CardKind::Interactive {
            interactive_tier,
            fallback_md,
            ..
        } => {
            metadata.insert("interactive_tier".to_owned(), interactive_tier.to_string());
            metadata.insert("fallback_md".to_owned(), fallback_md.clone());
            (InboxItemKind::Card, None)
        }
    };

    let title = card
        .title
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| first_non_empty_line(card.kind.summary_text(), "Open card"));
    let summary = card.kind.summary_text().to_owned();
    let card_item_id = format!("card:{}:{}", card.effective_scope_id(), card.card_id);
    let updated_at_ms = card_updated_at_ms(card)
        .max(
            input
                .activity_timestamps
                .get(&card.card_id)
                .copied()
                .unwrap_or(0),
        )
        .max(
            input
                .activity_timestamps
                .get(&card_item_id)
                .copied()
                .unwrap_or(0),
        );

    let project_slug = input
        .swarm_projects
        .get(&card.swarm_id)
        .cloned()
        .or_else(|| {
            card.scope_id
                .as_ref()
                .and_then(|sc| input.scope_projects.get(sc))
                .cloned()
        });
    if project_slug
        .as_ref()
        .is_some_and(|slug| input.sealed_projects.contains(slug))
    {
        metadata.insert(META_PROJECT_SEALED.to_owned(), "true".to_owned());
    }

    Some(InboxProjectionItem {
        id: card_item_id,
        card_id: Some(card.card_id.clone()),
        approval_id,
        tier,
        item_kind: Some(item_kind),
        card_kind: Some(card.kind.kind_name().to_owned()),
        scope_id: card
            .scope_id
            .clone()
            .or_else(|| input.swarm_scopes.get(&card.swarm_id).cloned()),
        swarm_id: (!card.swarm_id.as_str().is_empty()).then(|| card.swarm_id.clone()),
        project_slug,
        peer_id: input.peer_id.clone(),
        node_label: input.node_label.clone(),
        title,
        summary,
        from: Some(card.from.clone()),
        delegated_by: card.delegated_by.clone(),
        thread_id: card.thread_id.clone(),
        target_op_id: Some(card.card_id.clone()),
        status: effective_state.as_str().to_owned(),
        snoozed_until_ms: None,
        wake_on_activity: false,
        created_at_ms: card.created_at_ms,
        updated_at_ms,
        expires_at_ms: effective_expires,
        metadata,
    })
}

fn project_legacy_decision(
    entry: &BoardEntry,
    input: &InboxProjectionInput,
) -> InboxProjectionItem {
    let id_suffix = entry_op_id_or_seq(entry);
    let mut metadata = BTreeMap::new();
    metadata.insert("seq".to_owned(), entry.seq.to_string());

    let (title, summary) = match &entry.payload {
        Some(BoardPayload::DecisionRequest {
            question,
            options,
            recommended,
            blocking,
        }) => {
            metadata.insert("blocking".to_owned(), blocking.to_string());
            if !options.is_empty() {
                metadata.insert("options".to_owned(), options.join(", "));
                metadata.insert("options_count".to_owned(), options.len().to_string());
                if let Ok(json_str) = serde_json::to_string(options) {
                    metadata.insert("options_json".to_owned(), json_str);
                }
            }
            if let Some(rec) = recommended {
                metadata.insert("recommended".to_owned(), rec.clone());
            }
            let title = if question.trim().is_empty() {
                first_non_empty_line(&entry.body, "Decision request")
            } else {
                question.clone()
            };
            let summary = if entry.body.trim().is_empty() {
                question.clone()
            } else {
                entry.body.clone()
            };
            (title, summary)
        }
        _ => (
            first_non_empty_line(&entry.body, "Decision request"),
            entry.body.clone(),
        ),
    };

    let project_slug = input.swarm_projects.get(&entry.swarm_id).cloned();
    if project_slug
        .as_ref()
        .is_some_and(|slug| input.sealed_projects.contains(slug))
    {
        metadata.insert(META_PROJECT_SEALED.to_owned(), "true".to_owned());
    }

    InboxProjectionItem {
        id: format!("decision:{}:{}", entry.swarm_id, id_suffix),
        card_id: None,
        approval_id: None,
        tier: InboxTier::AlertsAndUpdates,
        item_kind: Some(InboxItemKind::DecisionRequest),
        card_kind: None,
        scope_id: input.swarm_scopes.get(&entry.swarm_id).cloned(),
        swarm_id: Some(entry.swarm_id.clone()),
        project_slug,
        peer_id: input.peer_id.clone().or_else(|| entry.origin_peer.clone()),
        node_label: input.node_label.clone(),
        title,
        summary,
        from: Some(entry.from.clone()),
        delegated_by: entry.delegated_by.clone(),
        thread_id: entry.effective_thread_id().map(ToOwned::to_owned),
        target_op_id: entry.op_id.clone(),
        status: "open".to_owned(),
        snoozed_until_ms: None,
        wake_on_activity: false,
        created_at_ms: entry.ts_ms,
        updated_at_ms: entry.ts_ms,
        expires_at_ms: None,
        metadata,
    }
}

fn project_legacy_alert(entry: &BoardEntry, input: &InboxProjectionInput) -> InboxProjectionItem {
    let id_suffix = entry_op_id_or_seq(entry);
    let mut metadata = BTreeMap::new();
    metadata.insert("seq".to_owned(), entry.seq.to_string());

    let (title, summary) = match &entry.payload {
        Some(BoardPayload::SystemAlert {
            severity,
            code,
            details,
        }) => {
            let sev = alert_severity_str(*severity);
            metadata.insert("severity".to_owned(), sev.to_owned());
            metadata.insert("code".to_owned(), code.clone());
            for (k, v) in details {
                metadata.insert(format!("detail.{k}"), v.clone());
            }
            let title = if code.trim().is_empty() {
                format!("[{sev}] system_alert")
            } else {
                format!("[{sev}] {code}")
            };
            let summary = if entry.body.trim().is_empty() {
                title.clone()
            } else {
                entry.body.clone()
            };
            (title, summary)
        }
        _ => (
            first_non_empty_line(&entry.body, "System alert"),
            entry.body.clone(),
        ),
    };

    let project_slug = input.swarm_projects.get(&entry.swarm_id).cloned();
    if project_slug
        .as_ref()
        .is_some_and(|slug| input.sealed_projects.contains(slug))
    {
        metadata.insert(META_PROJECT_SEALED.to_owned(), "true".to_owned());
    }

    InboxProjectionItem {
        id: format!("alert:{}:{}", entry.swarm_id, id_suffix),
        card_id: None,
        approval_id: None,
        tier: InboxTier::AlertsAndUpdates,
        item_kind: Some(InboxItemKind::Alert),
        card_kind: None,
        scope_id: input.swarm_scopes.get(&entry.swarm_id).cloned(),
        swarm_id: Some(entry.swarm_id.clone()),
        project_slug,
        peer_id: input.peer_id.clone().or_else(|| entry.origin_peer.clone()),
        node_label: input.node_label.clone(),
        title,
        summary,
        from: Some(entry.from.clone()),
        delegated_by: entry.delegated_by.clone(),
        thread_id: entry.effective_thread_id().map(ToOwned::to_owned),
        target_op_id: entry.op_id.clone(),
        status: "open".to_owned(),
        snoozed_until_ms: None,
        wake_on_activity: false,
        created_at_ms: entry.ts_ms,
        updated_at_ms: entry.ts_ms,
        expires_at_ms: None,
        metadata,
    }
}

fn entry_op_id_or_seq(entry: &BoardEntry) -> String {
    entry
        .op_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("seq-{}", entry.seq))
}

fn first_non_empty_line<'a>(body: &'a str, fallback: &'a str) -> String {
    body.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

fn alert_severity_str(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "info",
        AlertSeverity::Warning => "warning",
        AlertSeverity::Error => "error",
        AlertSeverity::Critical => "critical",
    }
}

fn review_outcome_str(verdict: ReviewOutcome) -> &'static str {
    match verdict {
        ReviewOutcome::Approve => "approve",
        ReviewOutcome::RequestChanges => "request_changes",
        ReviewOutcome::Refuted => "refuted",
        ReviewOutcome::NoRefutation => "no_refutation",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use epsilon_proto::{
        BoardEntryKind, CardChoice, CardResponse, NodeTrustTier, RemoteDispatchOp,
        RemoteDispatchRequest, WorkspaceMode,
    };
    use std::sync::Mutex;

    fn sample_approval(
        id: &str,
        dispatch_id: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
        status: ApprovalStatus,
        decided_at_ms: Option<u64>,
    ) -> ApprovalRecord {
        let requester_peer = PeerId::from("a".repeat(64));
        let target_peer = PeerId::from("b".repeat(64));
        let swarm_id = SwarmId::from("sw-alpha");
        let project = ProjectSlug::from("epsilon");
        ApprovalRecord {
            approval_id: id.to_owned(),
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: requester_peer.clone(),
            requester_label: "dev-server".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id: swarm_id.clone(),
            project: project.clone(),
            op_summary: format!("spawn worker for {id}"),
            payload_sha256_hex: "f".repeat(64),
            request: RemoteDispatchRequest {
                dispatch_id: dispatch_id.to_owned(),
                requester_peer,
                target_peer,
                swarm_id: swarm_id.clone(),
                project: project.clone(),
                op: RemoteDispatchOp::SpawnMember {
                    swarm_id,
                    project,
                    member_name: "worker-1".to_owned(),
                    brief: "run checks".to_owned(),
                    model: None,
                    workspace_mode: WorkspaceMode::Worktree,
                    git_bundle_b64: None,
                    git_ref: None,
                },
                issued_at_ms: created_at_ms,
                expires_at_ms,
                payload_sha256_hex: "f".repeat(64),
                signature_hex: "0".repeat(128),
            },
            status,
            created_at_ms,
            expires_at_ms,
            decided_at_ms,
            decided_by: decided_at_ms.map(|_| "user".to_owned()),
        }
    }

    fn sample_card(
        card_id: &str,
        kind: CardKind,
        state: CardLifecycleState,
        created_at_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Card {
        Card {
            card_id: card_id.to_owned(),
            swarm_id: SwarmId::from("sw-alpha"),
            scope_id: Some(epsilon_proto::ScopeId::new("sw-alpha").unwrap()),
            seq: 1,
            from: "chief-of-staff".to_owned(),
            delegated_by: Some("user".to_owned()),
            to: vec!["user".to_owned()],
            parent_card_id: None,
            thread_id: Some("thr-1".to_owned()),
            title: Some(format!("Title {card_id}")),
            kind,
            state,
            created_at_ms,
            expires_at_ms,
            dedup_key: None,
            reply_to_member: None,
            responses: Vec::new(),
        }
    }

    fn sample_legacy_decision(op_id: &str, ts_ms: u64) -> BoardEntry {
        BoardEntry {
            seq: 10,
            swarm_id: SwarmId::from("sw-alpha"),
            from: "coordinator".to_owned(),
            delegated_by: None,
            mentions: vec!["user".to_owned()],
            body: "Choose rollout".to_owned(),
            ts_ms,
            op_id: Some(op_id.to_owned()),
            origin_peer: None,
            lamport_ts: Some(10),
            kind: BoardEntryKind::DecisionRequest,
            thread_id: Some("thr-dec".to_owned()),
            reply_to: None,
            payload: Some(BoardPayload::DecisionRequest {
                question: "Ship today?".to_owned(),
                options: vec!["yes".to_owned(), "no".to_owned()],
                recommended: Some("yes".to_owned()),
                blocking: true,
            }),
            resolves_op_id: None,
            resolution: None,
        }
    }

    fn sample_legacy_alert(op_id: &str, ts_ms: u64) -> BoardEntry {
        BoardEntry {
            seq: 11,
            swarm_id: SwarmId::from("sw-alpha"),
            from: "daemon".to_owned(),
            delegated_by: None,
            mentions: vec![],
            body: "Worker stalled".to_owned(),
            ts_ms,
            op_id: Some(op_id.to_owned()),
            origin_peer: None,
            lamport_ts: Some(11),
            kind: BoardEntryKind::SystemAlert,
            thread_id: None,
            reply_to: None,
            payload: Some(BoardPayload::SystemAlert {
                severity: AlertSeverity::Critical,
                code: "stall".to_owned(),
                details: BTreeMap::from([("member".to_owned(), "worker-2".to_owned())]),
            }),
            resolves_op_id: None,
            resolution: None,
        }
    }

    #[test]
    fn five_tier_strict_unblock_oldest_first_ordering() {
        // Tier 0: earliest expiry first (Some before None), then oldest created_at_ms ASC, then id ASC.
        let appr_later_exp = sample_approval(
            "appr-late",
            "d-late",
            1_000,
            90_000,
            ApprovalStatus::Pending,
            None,
        );
        let appr_early_exp_new = sample_approval(
            "appr-early-new",
            "d-en",
            2_000,
            50_000,
            ApprovalStatus::Pending,
            None,
        );
        let appr_early_exp_old = sample_approval(
            "appr-early-old",
            "d-eo",
            1_000,
            50_000,
            ApprovalStatus::Pending,
            None,
        );
        // Resolved approvals for Tier 4 (newest updated_at_ms DESC, then id ASC).
        let appr_resolved_older = sample_approval(
            "appr-res-old",
            "d-ro",
            1_000,
            90_000,
            ApprovalStatus::Denied,
            Some(10_000),
        );
        let appr_resolved_newer = sample_approval(
            "appr-res-new",
            "d-rn",
            1_000,
            90_000,
            ApprovalStatus::ApprovedOnce,
            Some(15_000),
        );

        // Tier 1: Questions sorted by oldest created_at_ms ASC, then id ASC.
        let q_new = sample_card(
            "q-new",
            CardKind::Question {
                prompt: "New question?".to_owned(),
                choices: vec![CardChoice {
                    id: "a".to_owned(),
                    label: "Option A".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            4_000,
            None,
        );
        let q_old_b = sample_card(
            "q-old-b",
            CardKind::Question {
                prompt: "Old question B?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            2_000,
            None,
        );
        let q_old_a = sample_card(
            "q-old-a",
            CardKind::Question {
                prompt: "Old question A?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            2_000,
            None,
        );

        // Tier 2: Alerts/Updates/Custom + legacy DecisionRequest/SystemAlert (oldest created_at_ms ASC).
        let alert_card = sample_card(
            "alert-c",
            CardKind::Alert {
                severity: AlertSeverity::Warning,
                code: "budget".to_owned(),
                summary: "80% budget used".to_owned(),
                details: BTreeMap::new(),
            },
            CardLifecycleState::Open,
            3_000,
            None,
        );
        let custom_card = sample_card(
            "custom-c",
            CardKind::Custom {
                type_tag: "deploy.plan".to_owned(),
                schema_version: 1,
                body_md: "Deploy release".to_owned(),
                actions: vec!["deploy".to_owned(), "hold".to_owned()],
                data_json: None,
            },
            CardLifecycleState::Open,
            1_500,
            None,
        );
        let legacy_dec = sample_legacy_decision("dec-1", 2_500);
        let legacy_al = sample_legacy_alert("al-1", 1_000);

        // Tier 3: Snoozed items sorted by earliest snoozed_until_ms ASC, then created_at_ms ASC.
        let snoozed_late = sample_card(
            "snooze-late",
            CardKind::Question {
                prompt: "Snoozed late?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            500,
            None,
        );
        let snoozed_early = sample_card(
            "snooze-early",
            CardKind::Alert {
                severity: AlertSeverity::Info,
                code: "info".to_owned(),
                summary: "Snoozed early".to_owned(),
                details: BTreeMap::new(),
            },
            CardLifecycleState::Open,
            900,
            None,
        );

        // Tier 4: Resolved card with updated_at_ms = 12_000 (between appr-res-new 15_000 and appr-res-old 10_000).
        let mut resolved_card = sample_card(
            "card-res",
            CardKind::Handoff {
                branch: Some("feat/x".to_owned()),
                commit: Some("abc123".to_owned()),
                tree: None,
                checks: vec!["nextest".to_owned()],
                summary: "Done".to_owned(),
            },
            CardLifecycleState::Resolved,
            1_000,
            None,
        );
        resolved_card.responses.push(CardResponse {
            response_id: "r1".to_owned(),
            card_id: "card-res".to_owned(),
            from: "user".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("looks good".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Resolved),
            delivery_status: None,
            resumed_targets: Vec::new(),
            created_at_ms: 12_000,
        });

        let snap = project_inbox(InboxProjectionInput {
            approvals: vec![
                appr_later_exp,
                appr_early_exp_new,
                appr_early_exp_old,
                appr_resolved_older,
                appr_resolved_newer,
            ],
            cards: vec![
                q_new,
                q_old_b,
                q_old_a,
                alert_card,
                custom_card,
                snoozed_late,
                snoozed_early,
                resolved_card,
            ],
            open_decisions: vec![legacy_dec],
            open_alerts: vec![legacy_al],
            triage_ops: vec![
                CardTriageOp {
                    card_id: "snooze-late".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: Some(80_000),
                    wake_on_activity: true,
                    updated_at_ms: 20_000,

                    recommendation: None,
                },
                CardTriageOp {
                    card_id: "snooze-early".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: Some(40_000),
                    wake_on_activity: true,
                    updated_at_ms: 20_000,

                    recommendation: None,
                },
            ],
            swarm_projects: BTreeMap::from([(
                SwarmId::from("sw-alpha"),
                ProjectSlug::from("epsilon"),
            )]),
            scope_projects: BTreeMap::new(),
            sealed_projects: BTreeSet::new(),
            swarm_scopes: BTreeMap::new(),
            activity_timestamps: BTreeMap::new(),
            peer_id: Some(PeerId::from("peer-local")),
            node_label: Some("laptop".to_owned()),
            now_ms: 25_000,
            include_snoozed: true,
            include_resolved: true,
            revision: 42,
            cursor: Some("cur-42".to_owned()),
        });

        assert_eq!(snap.revision, 42);
        assert_eq!(snap.cursor.as_deref(), Some("cur-42"));
        assert_eq!(snap.counts.needs_approval, 3);
        assert_eq!(snap.counts.questions, 3);
        assert_eq!(snap.counts.alerts_and_updates, 4);
        assert_eq!(snap.counts.snoozed, 2);
        assert_eq!(snap.counts.resolved, 3);

        let ids: Vec<&str> = snap.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                // Tier 0: earliest expiry 50_000 (oldest created 1_000 before 2_000), then 90_000
                "approval:appr-early-old",
                "approval:appr-early-new",
                "approval:appr-late",
                // Tier 1: oldest created_at_ms ASC, then id ASC
                "card:sw-alpha:q-old-a",
                "card:sw-alpha:q-old-b",
                "card:sw-alpha:q-new",
                // Tier 2: oldest created_at_ms ASC (1_000, 1_500, 2_500, 3_000)
                "alert:sw-alpha:al-1",
                "card:sw-alpha:custom-c",
                "decision:sw-alpha:dec-1",
                "card:sw-alpha:alert-c",
                // Tier 3: earliest snoozed_until_ms ASC (40_000 before 80_000)
                "card:sw-alpha:snooze-early",
                "card:sw-alpha:snooze-late",
                // Tier 4: newest updated_at_ms DESC (15_000, 12_000, 10_000)
                "approval:appr-res-new",
                "card:sw-alpha:card-res",
                "approval:appr-res-old",
            ]
        );

        // Verify provenance and rich metadata preservation for L5 1-click actions.
        let q_new_item = snap
            .items
            .iter()
            .find(|i| i.id == "card:sw-alpha:q-new")
            .unwrap();
        assert_eq!(q_new_item.from.as_deref(), Some("chief-of-staff"));
        assert_eq!(q_new_item.delegated_by.as_deref(), Some("user"));
        assert_eq!(
            q_new_item.peer_id.as_ref().map(PeerId::as_str),
            Some("peer-local")
        );
        assert_eq!(q_new_item.node_label.as_deref(), Some("laptop"));
        assert_eq!(
            q_new_item.project_slug.as_ref().map(ProjectSlug::as_str),
            Some("epsilon")
        );
        assert!(q_new_item.metadata.contains_key("choices_json"));

        let custom_item = snap
            .items
            .iter()
            .find(|i| i.id == "card:sw-alpha:custom-c")
            .unwrap();
        assert_eq!(
            custom_item.metadata.get("actions_json").map(String::as_str),
            Some(r#"["deploy","hold"]"#)
        );

        let alert_item = snap
            .items
            .iter()
            .find(|i| i.id == "card:sw-alpha:alert-c")
            .unwrap();
        assert_eq!(
            alert_item.metadata.get("severity").map(String::as_str),
            Some("warning")
        );

        let appr_item = snap
            .items
            .iter()
            .find(|i| i.id == "approval:appr-early-old")
            .unwrap();
        assert_eq!(
            appr_item
                .metadata
                .get("target_op_summary")
                .map(String::as_str),
            Some("spawn worker for appr-early-old")
        );
    }

    #[test]
    fn approval_record_deduplicates_and_overrides_approval_card_authoritatively() {
        let pending_rec = sample_approval(
            "appr-1",
            "disp-1",
            1_000,
            60_000,
            ApprovalStatus::Pending,
            None,
        );
        let denied_rec = sample_approval(
            "appr-2",
            "disp-2",
            1_000,
            60_000,
            ApprovalStatus::Denied,
            Some(5_000),
        );

        let card_matching_pending = sample_card(
            "card-appr-1",
            CardKind::Approval {
                approval_id: "appr-1".to_owned(),
                dispatch_id: "disp-1".to_owned(),
                payload_sha256: "f".repeat(64),
                target_peer_id: None,
                expires_at_ms: 99_999,
                summary: "Card copy of appr-1".to_owned(),
            },
            CardLifecycleState::Open,
            1_100,
            Some(99_999),
        );
        // Card still looks Open on Board, but receiver-side ApprovalRecord is Denied!
        let card_matching_denied = sample_card(
            "card-appr-2",
            CardKind::Approval {
                approval_id: "appr-2".to_owned(),
                dispatch_id: "disp-2".to_owned(),
                payload_sha256: "f".repeat(64),
                target_peer_id: None,
                expires_at_ms: 99_999,
                summary: "Card copy of denied appr-2".to_owned(),
            },
            CardLifecycleState::Open,
            1_100,
            Some(99_999),
        );
        // Standalone Approval card with no matching ApprovalRecord enters Tier 0.
        let standalone_card = sample_card(
            "card-appr-3",
            CardKind::Approval {
                approval_id: "appr-3".to_owned(),
                dispatch_id: "disp-3".to_owned(),
                payload_sha256: "e".repeat(64),
                target_peer_id: None,
                expires_at_ms: 45_000,
                summary: "Standalone approval card".to_owned(),
            },
            CardLifecycleState::Open,
            1_200,
            Some(45_000),
        );

        let snap = project_inbox(InboxProjectionInput {
            approvals: vec![pending_rec, denied_rec],
            cards: vec![card_matching_pending, card_matching_denied, standalone_card],
            now_ms: 10_000,
            include_snoozed: true,
            include_resolved: false,
            ..InboxProjectionInput::default()
        });

        // Denied approval must NOT resurface via its Open CardKind::Approval!
        assert_eq!(snap.counts.needs_approval, 2);
        assert_eq!(snap.items.len(), 2);
        // Earliest expiry first: standalone card (45_000) before pending ApprovalRecord (60_000).
        assert_eq!(snap.items[0].id, "card:sw-alpha:card-appr-3");
        assert_eq!(snap.items[1].id, "approval:appr-1");
        // Authoritative ApprovalRecord enriched with card_id, thread_id, delegated_by from card!
        assert_eq!(snap.items[1].card_id.as_deref(), Some("card-appr-1"));
        assert_eq!(snap.items[1].thread_id.as_deref(), Some("thr-1"));
        assert_eq!(snap.items[1].delegated_by.as_deref(), Some("user"));
        // Receiver-side ApprovalRecord expiry (60_000) wins over Card's 99_999!
        assert_eq!(snap.items[1].expires_at_ms, Some(60_000));
    }

    #[test]
    fn triage_snooze_unsnooze_ttl_expiry_and_wake_on_activity() {
        let mut active_card = sample_card(
            "q-wake",
            CardKind::Question {
                prompt: "Wake me on reply".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            1_000,
            None,
        );
        // New activity at t = 5_000 (after snooze op at t = 3_000).
        active_card.responses.push(CardResponse {
            response_id: "resp-1".to_owned(),
            card_id: "q-wake".to_owned(),
            from: "worker-1".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("added more context".to_owned()),
            data_json: None,
            next_state: None,
            delivery_status: None,
            resumed_targets: Vec::new(),
            created_at_ms: 5_000,
        });

        let mut no_wake_card = active_card.clone();
        no_wake_card.card_id = "q-no-wake".to_owned();

        let unsnoozed_card = sample_card(
            "q-unsnooze",
            CardKind::Question {
                prompt: "Explicitly unsnoozed".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            1_000,
            None,
        );

        let ttl_expired_card = sample_card(
            "q-ttl",
            CardKind::Question {
                prompt: "Snooze expired".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Open,
            1_000,
            None,
        );

        let snap = project_inbox(InboxProjectionInput {
            cards: vec![active_card, no_wake_card, unsnoozed_card, ttl_expired_card],
            triage_ops: vec![
                // q-wake: snoozed at t=3_000 until 99_000 with wake_on_activity=true ->
                // response at t=5_000 > 3_000 automatically wakes it back to Tier 1!
                CardTriageOp {
                    card_id: "q-wake".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: Some(99_000),
                    wake_on_activity: true,
                    updated_at_ms: 3_000,

                    recommendation: None,
                },
                // q-no-wake: same response at t=5_000, but wake_on_activity=false -> stays Snoozed!
                CardTriageOp {
                    card_id: "q-no-wake".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: Some(99_000),
                    wake_on_activity: false,
                    updated_at_ms: 3_000,

                    recommendation: None,
                },
                // q-unsnooze: snoozed at t=2_000, then explicitly unsnoozed (None) at t=4_000 -> Tier 1!
                CardTriageOp {
                    card_id: "q-unsnooze".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: Some(99_000),
                    wake_on_activity: true,
                    updated_at_ms: 2_000,

                    recommendation: None,
                },
                CardTriageOp {
                    card_id: "q-unsnooze".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: None,
                    wake_on_activity: true,
                    updated_at_ms: 4_000,

                    recommendation: None,
                },
                // q-ttl: snoozed until 10_000, now_ms=10_000 -> TTL expired -> Tier 1!
                CardTriageOp {
                    card_id: "q-ttl".to_owned(),
                    actor: "user".to_owned(),
                    snoozed_until_ms: Some(10_000),
                    wake_on_activity: true,
                    updated_at_ms: 2_000,

                    recommendation: None,
                },
            ],
            now_ms: 10_000,
            include_snoozed: true,
            include_resolved: false,
            ..InboxProjectionInput::default()
        });

        assert_eq!(snap.counts.questions, 3);
        assert_eq!(snap.counts.snoozed, 1);

        let by_card: BTreeMap<&str, &InboxProjectionItem> = snap
            .items
            .iter()
            .filter_map(|i| i.card_id.as_deref().map(|cid| (cid, i)))
            .collect();

        assert_eq!(by_card["q-wake"].tier, InboxTier::Questions);
        assert_eq!(by_card["q-wake"].snoozed_until_ms, None);

        assert_eq!(by_card["q-no-wake"].tier, InboxTier::Snoozed);
        assert_eq!(by_card["q-no-wake"].snoozed_until_ms, Some(99_000));
        assert!(!by_card["q-no-wake"].wake_on_activity);

        assert_eq!(by_card["q-unsnooze"].tier, InboxTier::Questions);
        assert_eq!(by_card["q-ttl"].tier, InboxTier::Questions);
    }

    #[test]
    fn merge_inbox_snapshots_is_permutation_deterministic_and_applies_triage() {
        let snap_a = project_inbox(InboxProjectionInput {
            cards: vec![sample_card(
                "q-a",
                CardKind::Question {
                    prompt: "From node A".to_owned(),
                    choices: vec![],
                    multi_select: false,
                    allow_freeform: true,
                },
                CardLifecycleState::Open,
                2_000,
                None,
            )],
            peer_id: Some(PeerId::from("peer-a")),
            node_label: Some("laptop".to_owned()),
            now_ms: 10_000,
            include_snoozed: true,
            include_resolved: false,
            revision: 3,
            ..InboxProjectionInput::default()
        });

        let snap_b = project_inbox(InboxProjectionInput {
            approvals: vec![sample_approval(
                "appr-b",
                "disp-b",
                3_000,
                50_000,
                ApprovalStatus::Pending,
                None,
            )],
            cards: vec![sample_card(
                "q-b",
                CardKind::Question {
                    prompt: "From node B".to_owned(),
                    choices: vec![],
                    multi_select: false,
                    allow_freeform: true,
                },
                CardLifecycleState::Open,
                1_000,
                None,
            )],
            peer_id: Some(PeerId::from("peer-b")),
            node_label: Some("dev-server".to_owned()),
            now_ms: 10_000,
            include_snoozed: true,
            include_resolved: false,
            revision: 7,
            ..InboxProjectionInput::default()
        });

        // Duplicate copy of snap_b to verify deduplication.
        let triage = vec![CardTriageOp {
            card_id: "q-a".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(90_000),
            wake_on_activity: true,
            updated_at_ms: 5_000,

            recommendation: None,
        }];

        let merged_1 = merge_inbox_snapshots(
            vec![snap_a.clone(), snap_b.clone(), snap_b.clone()],
            &triage,
            10_000,
            true,
            false,
        );
        let merged_2 = merge_inbox_snapshots(vec![snap_b, snap_a], &triage, 10_000, true, false);

        assert_eq!(
            merged_1, merged_2,
            "merge must be order-independent (PR-01)"
        );
        assert_eq!(merged_1.revision, 7);
        assert_eq!(merged_1.items.len(), 3);
        assert_eq!(merged_1.counts.needs_approval, 1);
        assert_eq!(merged_1.counts.questions, 1);
        assert_eq!(merged_1.counts.snoozed, 1);

        // Strict tier ordering: Approval (peer-b) -> Question (peer-b) -> Snoozed (peer-a)
        assert_eq!(merged_1.items[0].id, "approval:appr-b");
        assert_eq!(merged_1.items[0].node_label.as_deref(), Some("dev-server"));
        assert_eq!(merged_1.items[1].id, "card:sw-alpha:q-b");
        assert_eq!(merged_1.items[1].node_label.as_deref(), Some("dev-server"));
        assert_eq!(merged_1.items[2].id, "card:sw-alpha:q-a");
        assert_eq!(merged_1.items[2].tier, InboxTier::Snoozed);
        assert_eq!(merged_1.items[2].node_label.as_deref(), Some("laptop"));
    }

    #[derive(Default)]
    struct MemFs {
        files: Mutex<BTreeMap<String, String>>,
    }

    #[async_trait]
    impl WorkspaceFs for MemFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.read_to_string(path).await.map(String::into_bytes)
        }

        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::NotFound(path.to_owned()))
        }

        async fn write_bytes(&self, path: &str, bytes: &[u8]) -> CoreResult<()> {
            let s =
                String::from_utf8(bytes.to_vec()).map_err(|err| CoreError::Io(err.to_string()))?;
            self.files.lock().unwrap().insert(path.to_owned(), s);
            Ok(())
        }

        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.files.lock().unwrap();
            let entry = guard.entry(path.to_owned()).or_default();
            entry.push_str(line);
            entry.push('\n');
            Ok(())
        }

        async fn exists(&self, path: &str) -> CoreResult<bool> {
            Ok(self.files.lock().unwrap().contains_key(path))
        }

        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }

        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.files.lock().unwrap().remove(path);
            Ok(())
        }
    }

    #[test]
    fn card_triage_store_persists_reloads_and_fails_closed() {
        futures::executor::block_on(async {
            let fs = MemFs::default();
            let path = "/mesh/card_triage.jsonl";

            let mut store = CardTriageStore::load(&fs, path).await.expect("empty load");
            assert!(store.latest_ops().is_empty());

            // Empty card_id fails closed.
            let bad = CardTriageOp {
                card_id: "   ".to_owned(),
                actor: "user".to_owned(),
                snoozed_until_ms: Some(50_000),
                wake_on_activity: true,
                updated_at_ms: 1_000,

                recommendation: None,
            };
            assert!(store.record(&fs, bad).await.is_err());

            // Record snooze, then later unsnooze -> LWW reload picks unsnooze.
            let op1 = CardTriageOp {
                card_id: "card-1".to_owned(),
                actor: "user".to_owned(),
                snoozed_until_ms: Some(50_000),
                wake_on_activity: true,
                updated_at_ms: 1_000,

                recommendation: None,
            };
            let op2 = CardTriageOp {
                card_id: "card-1".to_owned(),
                actor: "user".to_owned(),
                snoozed_until_ms: None,
                wake_on_activity: true,
                updated_at_ms: 2_000,

                recommendation: None,
            };
            store.record(&fs, op1).await.expect("record op1");
            store.record(&fs, op2.clone()).await.expect("record op2");

            let reloaded = CardTriageStore::load(&fs, path).await.expect("reload");
            assert_eq!(reloaded.all_ops().len(), 2);
            assert_eq!(reloaded.get("card-1"), Some(&op2));
        });
    }

    fn make_artifact_card(
        card_id: &str,
        swarm_id: &str,
        scope_id: Option<&str>,
        to: Vec<&str>,
        state: CardLifecycleState,
    ) -> Card {
        Card {
            card_id: card_id.to_owned(),
            swarm_id: SwarmId::from(swarm_id),
            scope_id: scope_id.map(|s| epsilon_proto::ScopeId::new(s).unwrap()),
            seq: 1,
            from: "maker".to_owned(),
            delegated_by: None,
            to: to.into_iter().map(str::to_owned).collect(),
            parent_card_id: None,
            thread_id: None,
            title: Some(format!("Report {card_id}")),
            kind: CardKind::Artifact {
                title: format!("Report {card_id}"),
                media_type: "text/markdown".to_owned(),
                preview: Some("summary".to_owned()),
                path: Some("report.md".to_owned()),
                reference: None,
                files: Vec::new(),
                source_session_id: None,
                source_entry_id: None,
                pinned: false,
            },
            state,
            created_at_ms: 1_000,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: Vec::new(),
        }
    }

    #[test]
    fn unaddressed_artifact_cards_excluded_while_addressed_enter_alerts_and_updates() {
        let unaddressed = make_artifact_card(
            "art-info",
            "",
            Some("sess-1"),
            vec![],
            CardLifecycleState::Open,
        );
        let addressed = make_artifact_card(
            "art-review",
            "",
            Some("sess-1"),
            vec!["user"],
            CardLifecycleState::Open,
        );
        let resolved_unaddressed = make_artifact_card(
            "art-old",
            "",
            Some("sess-1"),
            vec![],
            CardLifecycleState::Resolved,
        );

        let snap = project_inbox(InboxProjectionInput {
            cards: vec![unaddressed, addressed, resolved_unaddressed],
            now_ms: 2_000,
            include_resolved: false,
            ..Default::default()
        });
        assert_eq!(snap.items.len(), 1);
        assert_eq!(snap.items[0].card_id.as_deref(), Some("art-review"));
        assert_eq!(snap.items[0].tier, InboxTier::AlertsAndUpdates);

        let snap_with_resolved = project_inbox(InboxProjectionInput {
            cards: vec![make_artifact_card(
                "art-old",
                "",
                Some("sess-1"),
                vec![],
                CardLifecycleState::Resolved,
            )],
            now_ms: 2_000,
            include_resolved: true,
            ..Default::default()
        });
        assert_eq!(snap_with_resolved.items.len(), 1);
        assert_eq!(snap_with_resolved.items[0].tier, InboxTier::Resolved);
    }

    #[test]
    fn cross_scope_dedup_preserves_same_card_id_in_different_scopes() {
        let c1 = make_artifact_card(
            "art-same",
            "",
            Some("scope-a"),
            vec!["user"],
            CardLifecycleState::Open,
        );
        let c2 = make_artifact_card(
            "art-same",
            "",
            Some("scope-b"),
            vec!["user"],
            CardLifecycleState::Open,
        );
        let snap = project_inbox(InboxProjectionInput {
            cards: vec![c1, c2],
            now_ms: 2_000,
            ..Default::default()
        });
        assert_eq!(snap.items.len(), 2);
        let ids: BTreeSet<&str> = snap.items.iter().map(|i| i.id.as_str()).collect();
        assert!(ids.contains("card:scope-a:art-same"));
        assert!(ids.contains("card:scope-b:art-same"));
    }

    #[test]
    fn cos_triage_recommend_projects_metadata_without_changing_card_or_snooze_state() {
        let q_card = sample_card(
            "card-q1",
            CardKind::Question {
                prompt: "Pick an option?".to_owned(),
                choices: vec![CardChoice {
                    id: "opt-a".to_owned(),
                    label: "Option A".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: false,
            },
            CardLifecycleState::Open,
            1_000,
            None,
        );
        let snooze_op = CardTriageOp {
            card_id: "card-q1".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(9_000),
            wake_on_activity: true,
            updated_at_ms: 2_000,
            recommendation: None,
        };
        let rec_old = CardTriageOp::recommend("card-q1", "cos/alpha", "Old recommendation", 2_500);
        let rec_new = CardTriageOp::recommend(
            "card-q1",
            "cos/alpha",
            "Approve Option A — CI green and diff minimal.",
            3_000,
        );

        // Open card with recommendation only: stays Open / Tier 1 Questions, metadata set.
        let open_snap = project_inbox(InboxProjectionInput {
            cards: vec![q_card.clone()],
            triage_ops: vec![rec_old.clone(), rec_new.clone()],
            now_ms: 4_000,
            include_snoozed: true,
            include_resolved: false,
            ..Default::default()
        });
        assert_eq!(open_snap.items.len(), 1);
        let item = &open_snap.items[0];
        assert_eq!(item.tier, InboxTier::Questions);
        assert_eq!(item.status, "open");
        assert_eq!(item.snoozed_until_ms, None);
        assert_eq!(
            item.metadata.get(META_COS_TRIAGE_BY).map(String::as_str),
            Some("cos.alpha")
        );
        assert_eq!(
            item.metadata
                .get(META_COS_TRIAGE_RECOMMENDATION)
                .map(String::as_str),
            Some("Approve Option A — CI green and diff minimal.")
        );
        assert_eq!(
            item.metadata.get(META_COS_TRIAGE_TS_MS).map(String::as_str),
            Some("3000")
        );

        // Snoozed card + later Recommend op: MUST stay Snoozed AND carry recommendation metadata.
        let snoozed_snap = project_inbox(InboxProjectionInput {
            cards: vec![q_card],
            triage_ops: vec![snooze_op.clone(), rec_new.clone()],
            now_ms: 4_000,
            include_snoozed: true,
            include_resolved: false,
            ..Default::default()
        });
        assert_eq!(snoozed_snap.items.len(), 1);
        let snoozed_item = &snoozed_snap.items[0];
        assert_eq!(snoozed_item.tier, InboxTier::Snoozed);
        assert_eq!(snoozed_item.snoozed_until_ms, Some(9_000));
        assert_eq!(
            snoozed_item
                .metadata
                .get(META_COS_TRIAGE_BY)
                .map(String::as_str),
            Some("cos.alpha")
        );
        assert_eq!(
            snoozed_item
                .metadata
                .get(META_COS_TRIAGE_RECOMMENDATION)
                .map(String::as_str),
            Some("Approve Option A — CI green and diff minimal.")
        );

        // CardTriageStore keeps snooze and recommend independently across reload.
        futures::executor::block_on(async {
            let fs = MemFs::default();
            let path = "/home/mesh/card_triage.jsonl";
            let mut store = CardTriageStore::load(&fs, path).await.unwrap();
            store.record(&fs, snooze_op).await.unwrap();
            store.record(&fs, rec_new).await.unwrap();
            let reloaded = CardTriageStore::load(&fs, path).await.unwrap();
            assert_eq!(
                reloaded.get("card-q1").unwrap().snoozed_until_ms,
                Some(9_000)
            );
            assert_eq!(
                reloaded
                    .get_recommendation("card-q1")
                    .unwrap()
                    .recommendation
                    .as_deref(),
                Some("Approve Option A — CI green and diff minimal.")
            );
            assert_eq!(reloaded.latest_ops().len(), 2);
        });
    }

    #[test]
    fn phase1_metadata_undelivered_answer_visibility_quiet_handoff_and_sealed_tag() {
        let mut recorded_q = sample_card(
            "q-undelivered",
            CardKind::Question {
                prompt: "Pick rollout strategy?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Responded,
            1_000,
            None,
        );
        recorded_q.dedup_key = Some("ask:sw-alpha:rollout".to_owned());
        recorded_q.responses.push(CardResponse {
            response_id: "resp-rec".to_owned(),
            card_id: "q-undelivered".to_owned(),
            from: "user".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("Use canary".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Responded),
            delivery_status: Some(CardAnswerDeliveryStatus::Recorded),
            resumed_targets: Vec::new(),
            created_at_ms: 2_000,
        });

        let mut resumed_q = sample_card(
            "q-resumed",
            CardKind::Question {
                prompt: "Already resumed?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            CardLifecycleState::Responded,
            1_100,
            None,
        );
        resumed_q.responses.push(CardResponse {
            response_id: "resp-res".to_owned(),
            card_id: "q-resumed".to_owned(),
            from: "user".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("Ship it".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Responded),
            delivery_status: Some(CardAnswerDeliveryStatus::Resumed),
            resumed_targets: vec!["coordinator".to_owned()],
            created_at_ms: 2_100,
        });

        let handoff = sample_card(
            "handoff-1",
            CardKind::Handoff {
                branch: Some("feat/p1".to_owned()),
                commit: Some("abc1234".to_owned()),
                tree: None,
                checks: vec!["nextest".to_owned()],
                summary: "Phase 1 ready for review".to_owned(),
            },
            CardLifecycleState::Open,
            1_200,
            None,
        );

        let snap = project_inbox(InboxProjectionInput {
            cards: vec![recorded_q, resumed_q, handoff],
            swarm_projects: BTreeMap::from([(
                SwarmId::from("sw-alpha"),
                ProjectSlug::from("vault"),
            )]),
            sealed_projects: BTreeSet::from([ProjectSlug::from("vault")]),
            now_ms: 3_000,
            include_snoozed: true,
            include_resolved: false,
            ..InboxProjectionInput::default()
        });

        // `q-undelivered` stays visible in active Questions tier; `q-resumed` is in Resolved (filtered out).
        let ids: Vec<&str> = snap
            .items
            .iter()
            .filter_map(|i| i.card_id.as_deref())
            .collect();
        assert_eq!(ids, vec!["q-undelivered", "handoff-1"]);

        let q_item = &snap.items[0];
        assert_eq!(q_item.tier, InboxTier::Questions);
        assert_eq!(
            q_item.metadata.get(META_DEDUP_KEY).map(String::as_str),
            Some("ask:sw-alpha:rollout")
        );
        assert_eq!(
            q_item
                .metadata
                .get(META_ANSWER_DELIVERY_STATUS)
                .map(String::as_str),
            Some("recorded")
        );
        assert_eq!(
            q_item.metadata.get(META_PROJECT_SEALED).map(String::as_str),
            Some("true")
        );

        let h_item = &snap.items[1];
        assert_eq!(h_item.tier, InboxTier::AlertsAndUpdates);
        assert_eq!(
            h_item.metadata.get(META_QUIET_HANDOFF).map(String::as_str),
            Some("true")
        );
        assert_eq!(
            h_item.metadata.get(META_PROJECT_SEALED).map(String::as_str),
            Some("true")
        );

        // With include_resolved=true, `q-resumed` exposes delivery metadata cleanly.
        let snap_all = project_inbox(InboxProjectionInput {
            cards: vec![{
                let mut c = sample_card(
                    "q-resumed",
                    CardKind::Question {
                        prompt: "Already resumed?".to_owned(),
                        choices: vec![],
                        multi_select: false,
                        allow_freeform: true,
                    },
                    CardLifecycleState::Responded,
                    1_100,
                    None,
                );
                c.responses.push(CardResponse {
                    response_id: "resp-res".to_owned(),
                    card_id: "q-resumed".to_owned(),
                    from: "user".to_owned(),
                    delegated_by: None,
                    selected_choices: vec![],
                    action: None,
                    text: Some("Ship it".to_owned()),
                    data_json: None,
                    next_state: Some(CardLifecycleState::Responded),
                    delivery_status: Some(CardAnswerDeliveryStatus::Resumed),
                    resumed_targets: vec!["coordinator".to_owned()],
                    created_at_ms: 2_100,
                });
                c
            }],
            now_ms: 3_000,
            include_resolved: true,
            ..InboxProjectionInput::default()
        });
        assert_eq!(snap_all.items[0].tier, InboxTier::Resolved);
        assert_eq!(
            snap_all.items[0]
                .metadata
                .get(META_ANSWER_DELIVERY_STATUS)
                .map(String::as_str),
            Some("resumed")
        );
        assert_eq!(
            snap_all.items[0]
                .metadata
                .get(META_ANSWER_RESUMED_TARGETS)
                .map(String::as_str),
            Some("coordinator")
        );
    }
}
