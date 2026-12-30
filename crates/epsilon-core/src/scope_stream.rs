//! Single canonical per-scope stream projection & durable JSONL persistence over [`ScopeSyncLog`]
//! (`ADR 0021`, `OPP-05`, `OPP-06`, `PR-01`, `PR-02`, `PR-08`).
//!
//! Replaces the 4 duplicate triage projectors, 2 incompatible `CardTriageState` structs,
//! duplicated `project_scope_cards`, and unsigned `scopes/<id>/board.jsonl` sidecar with ONE
//! deterministic forward scan in canonical `(lamport_ts, author_peer, op_id)` total order —
//! structurally eliminating `[Q-INBOX-ORDERED-WAKES]` at the root.

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, BoardEntry, BoardEntryKind, BoardPayload, BoardResolution,
    BoardResolutionStatus, BoardThreadSummary, Card, CardKind, CardLifecycleState, CardPayload,
    CardResponse, CardTriageOp, CausalClock, MemberState, PeerId, ProjectSlug, ResolvedBoardEntry,
    ScopeId, SwarmId,
};
use serde::Deserialize;

use crate::board_events::ScopeBoardEventPayload;
use crate::bus::{
    CardDeliveryConfirmOp, CardTriageState, ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind,
};
use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;
use crate::swarm::{
    BOARD_EVENT_TYPE_TAG, BoardEventPayload, extract_board_event, extract_card_delivery_confirm,
    extract_card_triage, is_internal_board_meta_card, upcast_legacy_entry_to_card_payload,
};

/// Canonical deterministic projection of a [`ScopeSyncLog`] at timestamp `now_ms` (`PR-01`).
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeStreamProjection {
    pub scope_id: ScopeId,
    /// Board-visible entries in canonical `(lamport_ts, author_peer, op_id)` causal total order.
    pub entries: Vec<BoardEntry>,
    /// Board-visible entries in monotonic local append `seq` order (for incremental `since_seq` cursors).
    pub local_ordered_entries: Vec<BoardEntry>,
    /// Canonical entries enriched with deterministic resolution state.
    pub resolved_entries: Vec<ResolvedBoardEntry>,
    /// Local-seq ordered entries enriched with deterministic resolution state.
    pub local_resolved_entries: Vec<ResolvedBoardEntry>,
    /// Effective causal resolution per target `op_id` (latest in canonical order wins).
    pub resolutions: BTreeMap<String, BoardResolution>,
    /// Projected first-class [`Card`]s in canonical causal order with responses, delivery confirms,
    /// resolution transitions, expiry, and `CardKind::Approval` origin_peer defense-in-depth.
    pub cards: Vec<Card>,
    /// Unified durable snooze/unsnooze triage state per `card_id` with causal ordered wake-on-activity.
    pub triage: BTreeMap<String, CardTriageState>,
    /// Latest advisory CoS pre-triage recommendation per `card_id` (never mutates snooze state).
    pub recommendations: BTreeMap<String, CardTriageOp>,
    /// Deterministic threaded conversation summaries.
    pub threads: Vec<BoardThreadSummary>,
    /// Replicated swarm member runtime state map (latest in canonical order wins).
    pub member_states: BTreeMap<String, MemberState>,
    /// Typed Board `Event` entries in canonical causal order.
    pub events: Vec<(BoardEntry, BoardEventPayload)>,
    /// Strictly-local receiver-attested approval records (ONLY populated for `__local_approvals`).
    pub approval_records: BTreeMap<String, ApprovalRecord>,
    /// Durable `ApprovedForSwarm` grants (ONLY populated for `__local_approvals`).
    pub swarm_grants: BTreeMap<(PeerId, SwarmId, ProjectSlug), u64>,
}

impl ScopeStreamProjection {
    /// Look up a projected [`Card`] by `card_id`.
    pub fn card(&self, card_id: &str) -> Option<&Card> {
        self.cards.iter().find(|c| c.card_id == card_id)
    }

    /// Return all direct child [`Card`]s nested under `parent_card_id` in causal order.
    pub fn child_cards(&self, parent_card_id: &str) -> Vec<Card> {
        self.cards
            .iter()
            .filter(|c| c.parent_card_id.as_deref() == Some(parent_card_id))
            .cloned()
            .collect()
    }

    /// Return threads optionally filtered to unresolved (`open_only == true`).
    pub fn list_threads(&self, open_only: bool) -> Vec<BoardThreadSummary> {
        if open_only {
            self.threads
                .iter()
                .filter(|t| !t.resolved)
                .cloned()
                .collect()
        } else {
            self.threads.clone()
        }
    }
}

/// Convert a board-visible [`ScopeSyncEnvelope`] into its projected [`BoardEntry`] view.
pub fn envelope_to_board_entry(env: &ScopeSyncEnvelope, seq: u64) -> Option<BoardEntry> {
    let swarm_id = env
        .swarm_id
        .clone()
        .unwrap_or_else(|| SwarmId::from(env.scope_id.as_str()));
    match &env.kind {
        ScopeSyncOpKind::Message {
            from,
            mentions,
            body,
            thread_id,
            reply_to,
            delegated_by,
        } => Some(BoardEntry {
            seq,
            swarm_id,
            from: from.clone(),
            delegated_by: delegated_by.clone(),
            mentions: mentions.clone(),
            body: body.clone(),
            ts_ms: env.created_at_ms,
            op_id: Some(env.op_id.clone()),
            origin_peer: Some(env.author_peer.clone()),
            lamport_ts: Some(env.lamport_ts),
            kind: BoardEntryKind::Message,
            thread_id: thread_id.clone(),
            reply_to: reply_to.clone(),
            payload: None,
            resolves_op_id: None,
            resolution: None,
        }),
        ScopeSyncOpKind::Card {
            from,
            mentions,
            body,
            thread_id,
            reply_to,
            payload,
            delegated_by,
            ..
        } => Some(BoardEntry {
            seq,
            swarm_id,
            from: from.clone(),
            delegated_by: delegated_by.clone(),
            mentions: mentions.clone(),
            body: body.clone(),
            ts_ms: env.created_at_ms,
            op_id: Some(env.op_id.clone()),
            origin_peer: Some(env.author_peer.clone()),
            lamport_ts: Some(env.lamport_ts),
            kind: BoardEntryKind::Card,
            thread_id: thread_id.clone(),
            reply_to: reply_to.clone(),
            payload: Some(BoardPayload::Card(Box::new(payload.clone()))),
            resolves_op_id: None,
            resolution: None,
        }),
        ScopeSyncOpKind::CardResponse {
            from,
            mentions,
            body,
            thread_id,
            reply_to,
            payload,
            delegated_by,
        } => Some(BoardEntry {
            seq,
            swarm_id,
            from: from.clone(),
            delegated_by: delegated_by.clone(),
            mentions: mentions.clone(),
            body: body.clone(),
            ts_ms: env.created_at_ms,
            op_id: Some(env.op_id.clone()),
            origin_peer: Some(env.author_peer.clone()),
            lamport_ts: Some(env.lamport_ts),
            kind: BoardEntryKind::CardResponse,
            thread_id: thread_id.clone(),
            reply_to: reply_to.clone(),
            payload: Some(BoardPayload::CardResponse(Box::new(payload.clone()))),
            resolves_op_id: None,
            resolution: None,
        }),
        ScopeSyncOpKind::Resolve {
            from,
            target_op_id,
            resolution,
            body,
            delegated_by,
        } => Some(BoardEntry {
            seq,
            swarm_id,
            from: from.clone(),
            delegated_by: delegated_by.clone(),
            mentions: Vec::new(),
            body: body.clone(),
            ts_ms: env.created_at_ms,
            op_id: Some(env.op_id.clone()),
            origin_peer: Some(env.author_peer.clone()),
            lamport_ts: Some(env.lamport_ts),
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: Some(target_op_id.clone()),
            resolution: Some(resolution.clone()),
        }),
        ScopeSyncOpKind::BoardEvent { event, .. } => {
            let from = event
                .from
                .clone()
                .or_else(|| event.member.clone())
                .unwrap_or_else(|| crate::swarm::SYSTEM_ACTOR_NAME.to_owned());
            let summary = event
                .summary
                .clone()
                .unwrap_or_else(|| format!("[event:{}]", event.kind));
            let body = if summary.starts_with("[event:") {
                summary.clone()
            } else {
                format!("[event:{}] {summary}", event.kind)
            };
            let ev_payload = BoardEventPayload {
                event_kind: event.kind,
                summary: event.summary.clone().unwrap_or_default(),
                details: event.metadata.clone(),
            };
            let data_json = serde_json::to_value(&ev_payload).ok();
            let card_payload = CardPayload {
                title: Some(format!("event:{}", event.kind)),
                parent_card_id: None,
                to: Vec::new(),
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: ev_payload.summary,
                    actions: Vec::new(),
                    data_json,
                },
            };
            Some(BoardEntry {
                seq,
                swarm_id,
                from,
                delegated_by: None,
                mentions: event.mentions.clone(),
                body,
                ts_ms: env.created_at_ms,
                op_id: Some(env.op_id.clone()),
                origin_peer: Some(env.author_peer.clone()),
                lamport_ts: Some(env.lamport_ts),
                kind: BoardEntryKind::Card,
                thread_id: event.thread_id.clone(),
                reply_to: event.reply_to.clone(),
                payload: Some(BoardPayload::Card(Box::new(card_payload))),
                resolves_op_id: None,
                resolution: None,
            })
        }
        _ => None,
    }
}

/// ONE canonical deterministic projector for every scope's [`ScopeSyncLog`] in exact
/// `(lamport_ts, author_peer, op_id)` total order (`ADR 0021`, `PR-01`, `PR-06`, `PR-08`).
///
/// Structurally eliminates out-of-order wake races (`[Q-INBOX-ORDERED-WAKES]`) because every
/// `Card`, `CardResponse`, `Resolve`, `BoardEvent`, `CardTriage`, and `CardDeliveryConfirm`
/// replays in the exact same global causal total order on every peer.
pub fn project_scope_stream(log: &ScopeSyncLog, now_ms: u64) -> ScopeStreamProjection {
    let is_local_approvals = log.scope_id().is_local_approvals();
    let scope_id = log.scope_id().clone();

    let mut entries: Vec<BoardEntry> = Vec::new();
    let mut resolutions: BTreeMap<String, BoardResolution> = BTreeMap::new();
    let mut member_states: BTreeMap<String, MemberState> = BTreeMap::new();
    let mut events: Vec<(BoardEntry, BoardEventPayload)> = Vec::new();

    // Card projection accumulators
    let mut cards_by_id: BTreeMap<String, Card> = BTreeMap::new();
    let mut card_origin_peers: BTreeMap<String, PeerId> = BTreeMap::new();
    let mut card_order: Vec<String> = Vec::new();
    let mut pending_responses: BTreeMap<String, Vec<(PeerId, CardResponse)>> = BTreeMap::new();
    let mut delivery_confirms: BTreeMap<(String, String), CardDeliveryConfirmOp> = BTreeMap::new();

    // Strictly-local approval scope accumulators
    let mut approval_records: BTreeMap<String, ApprovalRecord> = BTreeMap::new();
    let mut swarm_grants: BTreeMap<(PeerId, SwarmId, ProjectSlug), u64> = BTreeMap::new();

    // Pre-scan receiver-admitted `CardKind::Approval` origin peers for defense-in-depth (`[D68]`/`[D70]`).
    let mut approval_card_origins: BTreeMap<String, PeerId> = BTreeMap::new();
    for env in log.ops().values() {
        if let ScopeSyncOpKind::Card { payload, .. } = &env.kind
            && matches!(payload.kind, CardKind::Approval { .. })
        {
            approval_card_origins.insert(env.op_id.clone(), env.author_peer.clone());
        }
    }

    // Canonical pass 1: build entries, resolutions, cards, responses, confirmations, events,
    // member states, and local approval records in `(lamport_ts, author_peer, op_id)` order.
    // Canonical `entries` carry deterministic 1-indexed `canonical_seq` so multi-master peers
    // converge byte-identically regardless of delivery order (`PR-01`/`PR-06`).
    let mut canonical_seq: u64 = 0;
    for env in log.ops().values() {
        let seq = if env.kind.is_board_visible() {
            canonical_seq = canonical_seq.saturating_add(1);
            canonical_seq
        } else {
            0
        };

        if let Some(entry) = envelope_to_board_entry(env, seq) {
            if let ScopeSyncOpKind::BoardEvent { event, .. } = &env.kind {
                let ev_payload = BoardEventPayload {
                    event_kind: event.kind,
                    summary: event.summary.clone().unwrap_or_default(),
                    details: event.metadata.clone(),
                };
                events.push((entry.clone(), ev_payload));
            }
            entries.push(entry);
        }

        match &env.kind {
            ScopeSyncOpKind::MemberStateUpdate { member, state } => {
                member_states.insert(member.clone(), *state);
            }
            ScopeSyncOpKind::CardDeliveryConfirm(confirm) => {
                delivery_confirms.insert(
                    (confirm.card_id.clone(), confirm.response_id.clone()),
                    confirm.clone(),
                );
            }
            ScopeSyncOpKind::Resolve {
                from,
                target_op_id,
                resolution,
                ..
            } => {
                if let Some(expected_origin) = approval_card_origins.get(target_op_id) {
                    let is_legacy_local_approval = scope_id == ScopeId::local_approvals()
                        && expected_origin.as_str() == "legacy-local-approvals";
                    if expected_origin != &env.author_peer && !is_legacy_local_approval {
                        continue;
                    }
                }
                let mut res = resolution.clone();
                if res.resolved_by.is_none() {
                    res.resolved_by = Some(from.clone());
                }
                if res.resolved_at_ms.is_none() {
                    res.resolved_at_ms = Some(env.created_at_ms);
                }
                if res.resolver_op_id.is_none() {
                    res.resolver_op_id = Some(env.op_id.clone());
                }
                resolutions.insert(target_op_id.clone(), res);
            }
            ScopeSyncOpKind::Card {
                from,
                thread_id,
                payload,
                delegated_by,
                local_approval_meta,
                ..
            } => {
                if is_internal_board_meta_card(payload) {
                    continue;
                }
                let card_id = env.op_id.clone();
                let effective_expires = match &payload.kind {
                    CardKind::Approval { expires_at_ms, .. } => Some(
                        payload
                            .expires_at_ms
                            .map_or(*expires_at_ms, |outer| outer.min(*expires_at_ms)),
                    ),
                    _ => payload.expires_at_ms,
                };
                let swarm_id = env
                    .swarm_id
                    .clone()
                    .unwrap_or_else(|| SwarmId::from(scope_id.as_str()));
                let card = Card {
                    card_id: card_id.clone(),
                    swarm_id,
                    scope_id: Some(scope_id.clone()),
                    seq,
                    from: from.clone(),
                    delegated_by: delegated_by.clone(),
                    to: payload.to.clone(),
                    parent_card_id: payload.parent_card_id.clone(),
                    thread_id: thread_id.clone(),
                    title: payload.title.clone(),
                    kind: payload.kind.clone(),
                    state: CardLifecycleState::Open,
                    created_at_ms: env.created_at_ms,
                    expires_at_ms: effective_expires,
                    dedup_key: payload.dedup_key.clone(),
                    reply_to_member: payload.reply_to_member.clone(),
                    responses: Vec::new(),
                };
                if !cards_by_id.contains_key(&card_id) {
                    card_order.push(card_id.clone());
                }
                card_origin_peers.insert(card_id.clone(), env.author_peer.clone());
                cards_by_id.insert(card_id, card);

                if is_local_approvals && let Some(meta) = local_approval_meta {
                    let rec = (**meta).clone();
                    if rec.status == ApprovalStatus::ApprovedForSwarm {
                        swarm_grants.insert(
                            (
                                rec.requester_peer.clone(),
                                rec.swarm_id.clone(),
                                rec.project.clone(),
                            ),
                            rec.decided_at_ms.unwrap_or(rec.created_at_ms),
                        );
                    }
                    approval_records.insert(rec.approval_id.clone(), rec);
                }
            }
            ScopeSyncOpKind::CardResponse {
                from,
                payload,
                delegated_by,
                ..
            } => {
                pending_responses
                    .entry(payload.card_id.clone())
                    .or_default()
                    .push((
                        env.author_peer.clone(),
                        CardResponse {
                            response_id: env.op_id.clone(),
                            card_id: payload.card_id.clone(),
                            from: from.clone(),
                            delegated_by: delegated_by.clone(),
                            selected_choices: payload.selected_choices.clone(),
                            action: payload.action.clone(),
                            text: payload.text.clone(),
                            data_json: payload.data_json.clone(),
                            next_state: payload.next_state,
                            delivery_status: payload.delivery_status,
                            resumed_targets: payload.resumed_targets.clone(),
                            created_at_ms: env.created_at_ms,
                        },
                    ));

                if is_local_approvals && let Some(rec) = approval_records.get_mut(&payload.card_id)
                {
                    let next_status = match payload.action.as_deref() {
                        Some("approve_once") | Some("approve") => {
                            Some(ApprovalStatus::ApprovedOnce)
                        }
                        Some("approve_for_swarm") | Some("approve_swarm") => {
                            Some(ApprovalStatus::ApprovedForSwarm)
                        }
                        Some("deny") => Some(ApprovalStatus::Denied),
                        Some("expire") => Some(ApprovalStatus::Expired),
                        _ => None,
                    };
                    if let Some(status) = next_status {
                        rec.status = status;
                        rec.decided_at_ms = Some(env.created_at_ms);
                        rec.decided_by = Some(from.clone());
                        if status == ApprovalStatus::ApprovedForSwarm {
                            swarm_grants.insert(
                                (
                                    rec.requester_peer.clone(),
                                    rec.swarm_id.clone(),
                                    rec.project.clone(),
                                ),
                                env.created_at_ms,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Finalize cards in canonical order.
    let mut cards = Vec::with_capacity(card_order.len());
    let mut final_cards_by_id: BTreeMap<String, Card> = BTreeMap::new();
    let mut thread_to_cards: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for card_id in card_order {
        let Some(mut card) = cards_by_id.remove(&card_id) else {
            continue;
        };
        let card_origin_peer = card_origin_peers.get(&card.card_id).cloned();
        let is_approval_card = matches!(card.kind, CardKind::Approval { .. });

        if let Some(resps) = pending_responses.remove(&card.card_id) {
            for (resp_origin_peer, mut resp) in resps {
                // Defense-in-depth (`OPP-04`, `[D68]`/`[D70]`): ignore any response to a
                // receiver-admitted `CardKind::Approval` whose `origin_peer` does not match
                // the card's admitting peer. Strictly inside non-replicated `__local_approvals`,
                // permit local owner decisions targeting legacy-imported `approvals.jsonl` cards.
                let is_legacy_local_approval = scope_id == ScopeId::local_approvals()
                    && card_origin_peer
                        .as_ref()
                        .is_some_and(|p| p.as_str() == "legacy-local-approvals");
                if is_approval_card
                    && card_origin_peer.as_ref() != Some(&resp_origin_peer)
                    && !is_legacy_local_approval
                {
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
        if let Some(ref tid) = card.thread_id {
            thread_to_cards
                .entry(tid.clone())
                .or_default()
                .push(card.card_id.clone());
        }
        final_cards_by_id.insert(card.card_id.clone(), card.clone());
        cards.push(card);
    }

    // Canonical pass 2: unified durable CardTriage + ordered wake-on-activity strictly in
    // `(lamport_ts, author_peer, op_id)` total order (`[Q-INBOX-ORDERED-WAKES]`).
    struct TrackedTriage {
        op: CardTriageOp,
        effective_snoozed_until_ms: Option<u64>,
        woken_by_activity: bool,
        woken_at_ms: Option<u64>,
        woken_by_op_id: Option<String>,
    }

    let mut tracked_triage: BTreeMap<String, TrackedTriage> = BTreeMap::new();
    let mut recommendations: BTreeMap<String, CardTriageOp> = BTreeMap::new();

    for env in log.ops().values() {
        if let ScopeSyncOpKind::CardTriage(op) = &env.kind {
            if op.is_recommend() {
                recommendations.insert(op.card_id.clone(), op.clone());
                continue;
            }
            tracked_triage.insert(
                op.card_id.clone(),
                TrackedTriage {
                    op: op.clone(),
                    effective_snoozed_until_ms: op.snoozed_until_ms,
                    woken_by_activity: false,
                    woken_at_ms: None,
                    woken_by_op_id: None,
                },
            );
            continue;
        }

        let mut referenced_cards: BTreeSet<String> = BTreeSet::new();
        match &env.kind {
            ScopeSyncOpKind::CardResponse {
                thread_id,
                reply_to,
                payload,
                ..
            } => {
                referenced_cards.insert(payload.card_id.clone());
                collect_thread_and_reply_refs(
                    thread_id.as_deref(),
                    reply_to.as_deref(),
                    &final_cards_by_id,
                    &thread_to_cards,
                    &mut referenced_cards,
                );
            }
            ScopeSyncOpKind::Card {
                thread_id,
                reply_to,
                payload,
                ..
            } => {
                if let Some(ref parent) = payload.parent_card_id {
                    referenced_cards.insert(parent.clone());
                }
                collect_thread_and_reply_refs(
                    thread_id.as_deref(),
                    reply_to.as_deref(),
                    &final_cards_by_id,
                    &thread_to_cards,
                    &mut referenced_cards,
                );
            }
            ScopeSyncOpKind::Message {
                thread_id,
                reply_to,
                ..
            } => {
                collect_thread_and_reply_refs(
                    thread_id.as_deref(),
                    reply_to.as_deref(),
                    &final_cards_by_id,
                    &thread_to_cards,
                    &mut referenced_cards,
                );
            }
            ScopeSyncOpKind::Resolve { target_op_id, .. } => {
                referenced_cards.insert(target_op_id.clone());
            }
            ScopeSyncOpKind::BoardEvent { event, .. } => {
                if let Some(cid) = event.metadata.get("card_id") {
                    referenced_cards.insert(cid.clone());
                }
                collect_thread_and_reply_refs(
                    event.thread_id.as_deref(),
                    event.reply_to.as_deref(),
                    &final_cards_by_id,
                    &thread_to_cards,
                    &mut referenced_cards,
                );
            }
            _ => {}
        }
        referenced_cards.remove(&env.op_id);

        for cid in referenced_cards {
            if let Some(st) = tracked_triage.get_mut(&cid)
                && st.effective_snoozed_until_ms.is_some()
                && st.op.wake_on_activity
            {
                st.effective_snoozed_until_ms = None;
                st.woken_by_activity = true;
                st.woken_at_ms = Some(env.created_at_ms);
                st.woken_by_op_id = Some(env.op_id.clone());
            }
        }
    }

    let mut triage: BTreeMap<String, CardTriageState> = BTreeMap::new();
    for (card_id, st) in tracked_triage {
        let is_terminal = final_cards_by_id
            .get(&card_id)
            .is_some_and(|c| c.state.is_terminal());
        let is_snoozed = !is_terminal
            && st
                .effective_snoozed_until_ms
                .is_some_and(|until| now_ms < until);
        triage.insert(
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
                woken_by_op_id: st.woken_by_op_id,
            },
        );
    }

    // Build resolved entries (canonical order & local arrival `append_seq` order) and thread summaries.
    // Local arrival entries carry monotonic `log.append_seq(&op_id)` (`PR-05`/`PR-06`) so
    // incremental `board.read(since_seq)` cursors never drop out-of-order synced ops with lower
    // `lamport_ts` and preserve explicit legacy `board.jsonl` sequence gaps.
    let mut local_ordered_entries: Vec<BoardEntry> = entries
        .iter()
        .map(|e| {
            let mut local = e.clone();
            if let Some(op_id) = local.op_id.as_deref()
                && let Some(append_seq) = log.append_seq(op_id)
            {
                local.seq = append_seq;
            }
            local
        })
        .collect();
    local_ordered_entries.sort_by_key(|e| e.seq);

    let to_resolved = |e: &BoardEntry| -> ResolvedBoardEntry {
        let eff = e
            .op_id
            .as_deref()
            .and_then(|id| resolutions.get(id))
            .cloned();
        let is_resolved = eff.is_some();
        ResolvedBoardEntry {
            entry: e.clone(),
            is_resolved,
            effective_resolution: eff,
        }
    };
    let resolved_entries: Vec<ResolvedBoardEntry> = entries.iter().map(to_resolved).collect();
    let local_resolved_entries: Vec<ResolvedBoardEntry> =
        local_ordered_entries.iter().map(to_resolved).collect();
    let threads = build_board_threads(&entries, &resolutions);

    ScopeStreamProjection {
        scope_id,
        entries,
        local_ordered_entries,
        resolved_entries,
        local_resolved_entries,
        resolutions,
        cards,
        triage,
        recommendations,
        threads,
        member_states,
        events,
        approval_records,
        swarm_grants,
    }
}

fn collect_thread_and_reply_refs(
    thread_id: Option<&str>,
    reply_to: Option<&str>,
    cards_by_id: &BTreeMap<String, Card>,
    thread_to_cards: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    if let Some(reply) = reply_to {
        out.insert(reply.to_owned());
    }
    if let Some(tid) = thread_id {
        if cards_by_id.contains_key(tid) {
            out.insert(tid.to_owned());
        }
        if let Some(cids) = thread_to_cards.get(tid) {
            for cid in cids {
                out.insert(cid.clone());
            }
        }
    }
}

/// Compute deterministic `seq -> thread_id` assignments across `entries` cycle-safely (`PR-01`).
pub fn compute_thread_assignments(entries: &[BoardEntry]) -> BTreeMap<u64, String> {
    let op_to_entry: BTreeMap<&str, &BoardEntry> = entries
        .iter()
        .filter_map(|e| e.op_id.as_deref().map(|oid| (oid, e)))
        .collect();

    let mut assignments: BTreeMap<u64, String> = BTreeMap::new();
    let mut referenced_root_ops: BTreeSet<String> = BTreeSet::new();

    for entry in entries {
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

    for entry in entries {
        if !assignments.contains_key(&entry.seq)
            && let Some(ref oid) = entry.op_id
            && referenced_root_ops.contains(oid)
        {
            assignments.insert(entry.seq, oid.clone());
        }
    }

    assignments
}

fn format_body_preview(body: &str, max_chars: usize) -> String {
    let collapsed: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn build_board_threads(
    entries: &[BoardEntry],
    resolutions: &BTreeMap<String, BoardResolution>,
) -> Vec<BoardThreadSummary> {
    let assignments = compute_thread_assignments(entries);
    let mut grouped: BTreeMap<String, Vec<&BoardEntry>> = BTreeMap::new();
    for entry in entries {
        if let Some(tid) = assignments.get(&entry.seq) {
            grouped.entry(tid.clone()).or_default().push(entry);
        }
    }

    let mut summaries_with_key: Vec<((u64, String, String, String), BoardThreadSummary)> =
        Vec::with_capacity(grouped.len());

    for (thread_id, mut group) in grouped {
        group.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
        let root = group
            .iter()
            .copied()
            .find(|e| !e.is_resolution_op())
            .unwrap_or(group[0]);

        let mut participants_set = BTreeSet::new();
        let mut latest_seq = 0u64;
        let mut latest_ts_ms = 0u64;
        let mut open_decision_count = 0u64;
        let mut latest_thread_resolution: Option<BoardResolution> = None;

        for e in &group {
            participants_set.insert(e.from.clone());
            latest_seq = latest_seq.max(e.seq);
            latest_ts_ms = latest_ts_ms.max(e.ts_ms);
            let is_decision_or_question = !e.is_resolution_op()
                && (e.kind == BoardEntryKind::DecisionRequest
                    || matches!(
                        &e.payload,
                        Some(BoardPayload::Card(c)) if matches!(c.kind, CardKind::Question { .. })
                    ));
            if is_decision_or_question {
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
                entry_count: group.len() as u64,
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

// ============================================================================
// Durable JSONL Persistence + Lossless PR-02 Legacy Decode Shims
// ============================================================================

/// Read-only `PR-02` deserializer for legacy pre-W1-3 `ScopeSyncOpKind::BoardEntry(SyncOpKind)`
/// lines that may exist in older `sync.jsonl` files.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LegacySyncOpKind {
    BoardPost {
        from: String,
        #[serde(default)]
        mentions: Vec<String>,
        body: String,
    },
    MemberStateUpdate {
        member: String,
        state: MemberState,
    },
    RevokeCert {
        cert_id: String,
    },
    BoardPostV2 {
        from: String,
        #[serde(default)]
        mentions: Vec<String>,
        body: String,
        #[serde(default)]
        entry_kind: BoardEntryKind,
        #[serde(default)]
        thread_id: Option<String>,
        #[serde(default)]
        reply_to: Option<String>,
        #[serde(default)]
        payload: Option<BoardPayload>,
        #[serde(default)]
        delegated_by: Option<String>,
    },
    BoardResolve {
        from: String,
        target_op_id: String,
        resolution: BoardResolution,
        #[serde(default)]
        body: String,
    },
}

#[derive(Debug, Deserialize)]
struct LegacyBoardEntryEnvelope {
    op_id: String,
    scope_id: ScopeId,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    author_peer: PeerId,
    lamport_ts: u64,
    clock: CausalClock,
    created_at_ms: u64,
    kind: LegacyBoardEntryOpWrapper,
    signature_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LegacyBoardEntryOpWrapper {
    BoardEntry(LegacySyncOpKind),
}

fn upcast_legacy_sync_op(
    legacy: LegacySyncOpKind,
    scope_id: &ScopeId,
    op_id: &str,
    created_at_ms: u64,
) -> ScopeSyncOpKind {
    match legacy {
        LegacySyncOpKind::BoardPost {
            from,
            mentions,
            body,
        } => ScopeSyncOpKind::Message {
            from,
            mentions,
            body,
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        LegacySyncOpKind::MemberStateUpdate { member, state } => {
            ScopeSyncOpKind::MemberStateUpdate { member, state }
        }
        LegacySyncOpKind::RevokeCert { cert_id } => ScopeSyncOpKind::RevokeCert { cert_id },
        LegacySyncOpKind::BoardResolve {
            from,
            target_op_id,
            resolution,
            body,
        } => ScopeSyncOpKind::Resolve {
            from,
            target_op_id,
            resolution,
            body,
            delegated_by: None,
        },
        LegacySyncOpKind::BoardPostV2 {
            from,
            mentions,
            body,
            entry_kind,
            thread_id,
            reply_to,
            payload,
            delegated_by,
        } => {
            let synthetic = BoardEntry {
                seq: 0,
                swarm_id: SwarmId::from(scope_id.as_str()),
                from: from.clone(),
                delegated_by: delegated_by.clone(),
                mentions: mentions.clone(),
                body: body.clone(),
                ts_ms: created_at_ms,
                op_id: Some(op_id.to_owned()),
                origin_peer: None,
                lamport_ts: None,
                kind: entry_kind,
                thread_id: thread_id.clone(),
                reply_to: reply_to.clone(),
                payload: payload.clone(),
                resolves_op_id: None,
                resolution: None,
            };
            upcast_board_entry_to_op(&synthetic)
        }
    }
}

/// Losslessly upcast a legacy [`BoardEntry`] (from pre-W1-3 `board.jsonl` or `BoardPostV2`) into
/// its canonical [`ScopeSyncOpKind`] (`PR-02`), eliminating `Custom` meta-card smuggling and
/// legacy 5-kind `BoardPayload` duplication on read.
pub fn upcast_board_entry_to_op(entry: &BoardEntry) -> ScopeSyncOpKind {
    if let Some(op) = extract_card_triage(entry) {
        return ScopeSyncOpKind::CardTriage(op);
    }
    if let Some(confirm) = extract_card_delivery_confirm(entry) {
        return ScopeSyncOpKind::CardDeliveryConfirm(confirm);
    }
    if let Some(ev) = extract_board_event(entry) {
        return ScopeSyncOpKind::BoardEvent {
            dedup_key: None,
            event: ScopeBoardEventPayload {
                from: Some(entry.from.clone()),
                mentions: entry.mentions.clone(),
                thread_id: entry.thread_id.clone(),
                reply_to: entry.reply_to.clone(),
                summary: Some(ev.summary),
                metadata: ev.details,
                ..ScopeBoardEventPayload::new(ev.event_kind)
            },
        };
    }
    if let Some(ref target_op_id) = entry.resolves_op_id
        && let Some(ref resolution) = entry.resolution
    {
        return ScopeSyncOpKind::Resolve {
            from: entry.from.clone(),
            target_op_id: target_op_id.clone(),
            resolution: resolution.clone(),
            body: entry.body.clone(),
            delegated_by: entry.delegated_by.clone(),
        };
    }
    match &entry.payload {
        Some(BoardPayload::Card(card_payload)) => ScopeSyncOpKind::Card {
            from: entry.from.clone(),
            mentions: entry.mentions.clone(),
            body: entry.body.clone(),
            thread_id: entry.thread_id.clone(),
            reply_to: entry.reply_to.clone(),
            payload: (**card_payload).clone(),
            delegated_by: entry.delegated_by.clone(),
            local_approval_meta: None,
        },
        Some(BoardPayload::CardResponse(resp_payload)) => ScopeSyncOpKind::CardResponse {
            from: entry.from.clone(),
            mentions: entry.mentions.clone(),
            body: entry.body.clone(),
            thread_id: entry.thread_id.clone(),
            reply_to: entry.reply_to.clone(),
            payload: (**resp_payload).clone(),
            delegated_by: entry.delegated_by.clone(),
        },
        _ => {
            if let Some(card_payload) = upcast_legacy_entry_to_card_payload(entry) {
                ScopeSyncOpKind::Card {
                    from: entry.from.clone(),
                    mentions: entry.mentions.clone(),
                    body: entry.body.clone(),
                    thread_id: entry.thread_id.clone(),
                    reply_to: entry.reply_to.clone(),
                    payload: card_payload,
                    delegated_by: entry.delegated_by.clone(),
                    local_approval_meta: None,
                }
            } else {
                ScopeSyncOpKind::Message {
                    from: entry.from.clone(),
                    mentions: entry.mentions.clone(),
                    body: entry.body.clone(),
                    thread_id: entry.thread_id.clone(),
                    reply_to: entry.reply_to.clone(),
                    delegated_by: entry.delegated_by.clone(),
                }
            }
        }
    }
}

/// Convert a legacy `board.jsonl` [`BoardEntry`] line into a replayable [`ScopeSyncEnvelope`]
/// (`PR-02` read-only migration shim).
fn legacy_board_entry_to_envelope(
    entry: BoardEntry,
    scope_id: &ScopeId,
    per_peer_seq: &mut BTreeMap<PeerId, u64>,
) -> CoreResult<(ScopeSyncEnvelope, u64)> {
    if let Some(ref p) = entry.payload
        && p.kind() != entry.kind
    {
        return Err(CoreError::InvalidEntry(format!(
            "board.jsonl entry seq {} payload kind '{}' does not match entry kind '{}'",
            entry.seq,
            p.kind(),
            entry.kind
        )));
    }
    let author_peer = entry
        .origin_peer
        .clone()
        .unwrap_or_else(|| PeerId::from("legacy-local"));
    let op_id = entry
        .op_id
        .clone()
        .unwrap_or_else(|| format!("seq-{}", entry.seq));
    let seq_counter = per_peer_seq.entry(author_peer.clone()).or_insert(0);
    *seq_counter = seq_counter.saturating_add(1);
    let author_seq = *seq_counter;
    let mut clock = CausalClock::new();
    clock.entries.insert(author_peer.clone(), author_seq);
    let lamport_ts = entry.lamport_ts.unwrap_or(entry.seq.max(author_seq));
    let kind = upcast_board_entry_to_op(&entry);
    let env = ScopeSyncEnvelope {
        op_id,
        scope_id: scope_id.clone(),
        swarm_id: Some(entry.swarm_id),
        author_peer,
        lamport_ts,
        clock,
        created_at_ms: entry.ts_ms,
        kind,
        signature_hex: "legacy-board-jsonl".to_owned(),
    };
    Ok((env, entry.seq))
}

impl ScopeSyncLog {
    /// Load a [`ScopeSyncLog`] from durable append-only `scopes/<id>/sync.jsonl`, with optional
    /// lossless `PR-02` read-only fallback onto legacy `board.jsonl` when `sync.jsonl` does not
    /// yet exist (`PR-02`, `PR-06`, `PR-08`).
    pub async fn load_jsonl_with_legacy_board(
        fs: &dyn WorkspaceFs,
        sync_path: &str,
        legacy_board_path: Option<&str>,
        scope_id: ScopeId,
    ) -> CoreResult<Self> {
        let mut log = Self::new(scope_id.clone());

        // 1. Read-only PR-02 import of any pre-existing legacy `board.jsonl` entries first so
        //    upgrading swarms never lose historical entries once new writes go to `sync.jsonl`.
        if let Some(board_path) = legacy_board_path
            && fs.exists(board_path).await?
        {
            let raw = fs.read_to_string(board_path).await?;
            let mut per_peer_seq: BTreeMap<PeerId, u64> = BTreeMap::new();
            for (line_idx, line) in raw.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let entry: BoardEntry = serde_json::from_str(trimmed).map_err(|err| {
                    CoreError::InvalidEntry(format!(
                        "corrupt board.jsonl entry at line {} of '{board_path}': {err}",
                        line_idx + 1
                    ))
                })?;
                let (env, legacy_seq) =
                    legacy_board_entry_to_envelope(entry, &scope_id, &mut per_peer_seq)?;
                let op_id = env.op_id.clone();
                let is_visible = env.kind.is_board_visible();
                log.reload_persisted_envelope(env)?;
                if is_visible {
                    log.set_legacy_append_seq(&op_id, legacy_seq);
                }
            }
        }

        // 2. Replay canonical `sync.jsonl` on top (idempotently deduped by `op_id`).
        log.replay_jsonl_into(fs, sync_path).await?;

        Ok(log)
    }

    /// Replay persisted canonical `sync.jsonl` lines into `self` (idempotently deduped by `op_id`).
    pub(crate) async fn replay_jsonl_into(
        &mut self,
        fs: &dyn WorkspaceFs,
        sync_path: &str,
    ) -> CoreResult<()> {
        if !fs.exists(sync_path).await? {
            return Ok(());
        }
        let raw = fs.read_to_string(sync_path).await?;
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let env: ScopeSyncEnvelope = match serde_json::from_str::<ScopeSyncEnvelope>(trimmed) {
                Ok(env) => env,
                Err(primary_err) => {
                    if let Ok(legacy) = serde_json::from_str::<LegacyBoardEntryEnvelope>(trimmed) {
                        let LegacyBoardEntryOpWrapper::BoardEntry(inner) = legacy.kind;
                        let kind = upcast_legacy_sync_op(
                            inner,
                            &legacy.scope_id,
                            &legacy.op_id,
                            legacy.created_at_ms,
                        );
                        ScopeSyncEnvelope {
                            op_id: legacy.op_id,
                            scope_id: legacy.scope_id,
                            swarm_id: legacy.swarm_id,
                            author_peer: legacy.author_peer,
                            lamport_ts: legacy.lamport_ts,
                            clock: legacy.clock,
                            created_at_ms: legacy.created_at_ms,
                            kind,
                            signature_hex: legacy.signature_hex,
                        }
                    } else {
                        return Err(CoreError::InvalidEntry(format!(
                            "corrupt sync.jsonl entry at line {} of '{sync_path}': {primary_err}",
                            line_idx + 1
                        )));
                    }
                }
            };
            self.reload_persisted_envelope(env)?;
        }
        Ok(())
    }

    /// Load a [`ScopeSyncLog`] from `sync_path` (`scopes/<id>/sync.jsonl`).
    pub async fn load_jsonl(
        fs: &dyn WorkspaceFs,
        sync_path: &str,
        scope_id: ScopeId,
    ) -> CoreResult<Self> {
        Self::load_jsonl_with_legacy_board(fs, sync_path, None, scope_id).await
    }

    /// Append one already-verified [`ScopeSyncEnvelope`] durably to `sync_path`.
    pub async fn append_jsonl(
        fs: &dyn WorkspaceFs,
        sync_path: &str,
        env: &ScopeSyncEnvelope,
    ) -> CoreResult<()> {
        let line = serde_json::to_string(env).map_err(|err| {
            CoreError::InvalidEntry(format!("serialize ScopeSyncEnvelope failed: {err}"))
        })?;
        fs.append_line(sync_path, &line).await
    }
}

#[cfg(test)]
mod w1_3_fix_round1_tests {
    use super::*;
    use crate::bus::{ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind};
    use epsilon_proto::{CausalClock, PeerId, ScopeId, SwarmId};

    fn make_msg_env(
        scope_id: &ScopeId,
        op_id: &str,
        author_peer: &str,
        lamport_ts: u64,
        seq_for_author: u64,
        body: &str,
    ) -> ScopeSyncEnvelope {
        let peer = PeerId::from(author_peer);
        let mut clock = CausalClock::new();
        clock.entries.insert(peer.clone(), seq_for_author);
        ScopeSyncEnvelope {
            op_id: op_id.to_owned(),
            scope_id: scope_id.clone(),
            swarm_id: Some(SwarmId::from(scope_id.as_str())),
            author_peer: peer,
            lamport_ts,
            clock,
            created_at_ms: lamport_ts * 100,
            kind: ScopeSyncOpKind::Message {
                from: "worker".to_owned(),
                mentions: Vec::new(),
                body: body.to_owned(),
                thread_id: None,
                reply_to: None,
                delegated_by: None,
            },
            signature_hex: "test-sig".to_owned(),
        }
    }

    #[test]
    fn w1_3_fix_round1_must3_out_of_order_sync_preserves_local_append_seq_for_since_seq_cursors() {
        let scope = ScopeId::new("sw-ooo-seq").unwrap();
        let mut log = ScopeSyncLog::new(scope.clone());

        // 1. Local post B1 arrives first with higher lamport_ts = 5 -> local append_seq = 1.
        let b1 = make_msg_env(&scope, "op-b1", "peer-b", 5, 1, "B1-newer-lamport");
        log.reload_persisted_envelope(b1).unwrap();

        let proj1 = project_scope_stream(&log, 1_000);
        let tail1: Vec<_> = proj1
            .local_ordered_entries
            .iter()
            .filter(|e| e.seq > 0)
            .collect();
        assert_eq!(tail1.len(), 1);
        assert_eq!(tail1[0].op_id.as_deref(), Some("op-b1"));
        assert_eq!(tail1[0].seq, 1);

        // 2. Offline message A1 arrives out-of-order with LOWER lamport_ts = 1 -> local append_seq = 2.
        let a1 = make_msg_env(&scope, "op-a1", "peer-a", 1, 1, "A1-older-lamport");
        log.reload_persisted_envelope(a1).unwrap();

        let proj2 = project_scope_stream(&log, 2_000);
        // Canonical causal order puts A1 (lamport 1) before B1 (lamport 5).
        assert_eq!(proj2.entries[0].op_id.as_deref(), Some("op-a1"));
        assert_eq!(proj2.entries[1].op_id.as_deref(), Some("op-b1"));
        // Incremental `since_seq = 1` over local arrival order MUST return A1 (seq = 2)
        // and MUST NOT silently drop A1 or re-deliver B1 (seq = 1)!
        let tail2: Vec<_> = proj2
            .local_ordered_entries
            .iter()
            .filter(|e| e.seq > 1)
            .collect();
        assert_eq!(tail2.len(), 1);
        assert_eq!(tail2[0].op_id.as_deref(), Some("op-a1"));
        assert_eq!(tail2[0].seq, 2);

        // 3. Explicit legacy seq gap via `set_legacy_append_seq` is preserved verbatim.
        let c1 = make_msg_env(&scope, "op-c1", "peer-c", 3, 1, "C1-legacy-gap");
        log.reload_persisted_envelope(c1).unwrap();
        log.set_legacy_append_seq("op-c1", 10);
        let proj3 = project_scope_stream(&log, 3_000);
        let c1_entry = proj3
            .local_ordered_entries
            .iter()
            .find(|e| e.op_id.as_deref() == Some("op-c1"))
            .expect("c1 entry");
        assert_eq!(c1_entry.seq, 10);
    }
}
