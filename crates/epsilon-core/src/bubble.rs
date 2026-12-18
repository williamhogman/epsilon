//! Unified barrier-aware fault delivery, durable unsubscribed pending faults
//! (`fault_acked_epoch < fault_epoch`), `CoordinatorStallGuard` + Step-0 `reconcile_missed_wakes`,
//! scope-wide `ScopeRecoveryBudgetState`, and 5-layer anti-loop `CausalProvenance` enforcement
//! (`#7 §3.1–§3.2`, `F2-C4`, `F2-H1`, `INV-W6`, `INV-W8`, `PR-01`, `PR-08`, `[D4]`).
//!
//! Zero separate `BubbleCoalescer` racing `AllOf`/`Quorum` barriers and zero ephemeral RAM
//! coalescer queues (`#7 §0 #8–#9`). Pure deterministic Rust (`BTreeMap`/`BTreeSet` only).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use epsilon_proto::{
    AgentDisposition, CausalProvenance, FaultClass, MemberFaultCounters, SessionId,
    StructuralHopKey, WaitReason,
};
use serde::{Deserialize, Serialize};

use crate::board_events::{BarrierStatus, JoinPredicate, ProjectedBarrier};
use crate::bus::sha256_hex;
use crate::error::{CoreError, CoreResult};
use crate::wfg::DiagnosticEdge;

/// Default sliding window for `ScopeRecoveryBudgetState` (`#7 §3.2`, TBD, measure first).
pub const DEFAULT_RECOVERY_BUDGET_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Default max per-(child, fault_class) recoveries in window (`#7 §3.2`, TBD, measure first).
pub const DEFAULT_MAX_PER_CHILD_RECOVERIES: usize = 3;
/// Default max scope-wide recoveries for one `FaultClass` in window (`#7 §3.2`, TBD, measure first).
pub const DEFAULT_MAX_SCOPE_FAULT_RECOVERIES: usize = 8;
/// Default max scope-wide agent-originated spawns + recoveries in window (`#7 §3.2`, TBD, measure first).
pub const DEFAULT_MAX_SCOPE_SPAWNS_PER_WINDOW: usize = 16;
/// Hard ceiling for upward bubble ascent hops (`min(tree_depth + 3, 16)`, `#7 §3.2`).
pub const MAX_HARD_BUBBLE_HOPS: u32 = 16;

/// Snapshot of one member in a scope tree for pure durable fault derivation & routing (`#7 §3.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberFaultView {
    pub member: String,
    pub session_id: SessionId,
    pub parent: Option<String>,
    pub dispatch_epoch: u64,
    pub disposition: AgentDisposition,
    pub fault_counters: MemberFaultCounters,
}

/// One durable unsubscribed child fault derived purely from `fault_acked_epoch < fault_epoch`
/// (`#7 §3.1 Rule 2`, `F2-H1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChildFault {
    pub child_member: String,
    pub child_session_id: SessionId,
    pub dispatch_epoch: u64,
    pub fault_epoch: u64,
    pub class: FaultClass,
    pub summary: String,
}

/// Derive all durable unsubscribed child faults for `parent_member` (`#7 §3.1 Rules 1–2`, `F2-H1`).
///
/// Pure function over canonical state (zero ephemeral RAM coalescer queue!):
/// `pending_faults(P) = { c in direct_children(P) | c.disposition.is_faulted() && c.fault_acked_epoch < c.fault_epoch && !is_covered_by_active_barrier(P, c) }`.
pub fn derive_pending_unsubscribed_faults(
    parent_member: &str,
    members: &BTreeMap<String, MemberFaultView>,
    active_barriers: &[(&str, &JoinPredicate, &BarrierStatus)],
) -> Vec<PendingChildFault> {
    let mut out = Vec::new();
    for view in members.values() {
        if view.parent.as_deref() != Some(parent_member) {
            continue;
        }
        let AgentDisposition::Faulted {
            class,
            ref summary,
            fault_epoch,
            ..
        } = view.disposition
        else {
            continue;
        };
        let effective_epoch = fault_epoch.max(view.fault_counters.fault_epoch);
        if view.fault_counters.fault_acked_epoch >= effective_epoch {
            continue;
        }
        // Rule 1: If ANY armed active barrier owned by `parent_member` covers this child at its
        // `dispatch_epoch`, the barrier owns the wake completely — suppress separate unsubscribed
        // fault coalescing!
        let covered = active_barriers.iter().any(|(owner, pred, status)| {
            *owner == parent_member
                && status.is_armed()
                && pred.covers_child(&view.member, view.dispatch_epoch)
        });
        if covered {
            continue;
        }
        out.push(PendingChildFault {
            child_member: view.member.clone(),
            child_session_id: view.session_id.clone(),
            dispatch_epoch: view.dispatch_epoch,
            fault_epoch: effective_epoch,
            class,
            summary: summary.clone(),
        });
    }
    out.sort_by(|a, b| a.child_member.cmp(&b.child_member));
    out
}

/// Deterministic fault-wave delivery action planned for `parent_member` (`#7 §3.1 Rules 2–4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultDeliveryAction {
    /// No pending unsubscribed child faults.
    None,
    /// Rule 3: Parent is currently `Working`; hold pending faults durably (`fault_acked_epoch <
    /// fault_epoch`) and flush in one batch on Turn-Exit Precedence #5 (`F2-H1` Trace C).
    HoldWhileWorking {
        parent_member: String,
        held_faults: Vec<PendingChildFault>,
    },
    /// Rule 2: Deliver ONE `CoalescedFaultWave` `SessionAppend(wake_op_id)` to `parent_member`
    /// and advance `fault_acked_epoch = c.fault_epoch` atomically.
    DeliverCoalescedWave {
        parent_member: String,
        parent_session_id: SessionId,
        faults: Vec<PendingChildFault>,
        wake_op_id: String,
        dedup_key: String,
    },
    /// Rule 4a: Parent is `Blocked(HumanApproval | HumanQuestion | BudgetCap)` — NEVER fault the
    /// blocked parent! Keep `fault_acked_epoch` unacked for `parent_member` and emit ONE advisory
    /// CC 1 hop up to `target_ancestor` (or Layer-5 Inbox if `target_ancestor` is `None`).
    AdvisoryCcBlockedParent {
        blocked_parent: String,
        target_ancestor: Option<String>,
        faults: Vec<PendingChildFault>,
        dedup_key: String,
    },
    /// Rule 4b: Parent is `Stopped` or `Killed` (absorbing terminal, `INV-W2`) — walk up
    /// ancestors until the first live non-terminal target (or Layer-5 Inbox if all ancestors are
    /// terminal), recording `rerouted_past`.
    ReroutePastTerminalParent {
        original_parent: String,
        target_ancestor: Option<String>,
        rerouted_past: Vec<String>,
        faults: Vec<PendingChildFault>,
        dedup_key: String,
    },
}

/// Deterministic routing helper implementing `#7 §3.1 Rules 1–4` (`F2-H1`).
pub fn plan_unsubscribed_fault_delivery(
    parent_member: &str,
    members: &BTreeMap<String, MemberFaultView>,
    active_barriers: &[(&str, &JoinPredicate, &BarrierStatus)],
) -> FaultDeliveryAction {
    let faults = derive_pending_unsubscribed_faults(parent_member, members, active_barriers);
    if faults.is_empty() {
        return FaultDeliveryAction::None;
    }

    let wave_digest = compute_fault_wave_digest(parent_member, &faults);

    let Some(parent_view) = members.get(parent_member) else {
        return FaultDeliveryAction::ReroutePastTerminalParent {
            original_parent: parent_member.to_owned(),
            target_ancestor: None,
            rerouted_past: vec![parent_member.to_owned()],
            faults,
            dedup_key: format!("fault_reroute:{parent_member}:{wave_digest}"),
        };
    };

    match &parent_view.disposition {
        // Rule 3: Wave-2 hold while parent is `Working`.
        AgentDisposition::Working => FaultDeliveryAction::HoldWhileWorking {
            parent_member: parent_member.to_owned(),
            held_faults: faults,
        },
        // Rule 4a: Blocked on HumanApproval / HumanQuestion / BudgetCap -> advisory CC 1 hop up,
        // NEVER fault the parent and keep faults unacked for parent!
        AgentDisposition::Blocked { reason } if reason.is_human_or_budget() => {
            let ancestor = find_nearest_live_ancestor(parent_view.parent.as_deref(), members).0;
            FaultDeliveryAction::AdvisoryCcBlockedParent {
                blocked_parent: parent_member.to_owned(),
                target_ancestor: ancestor,
                faults,
                dedup_key: format!("advisory_cc:{parent_member}:{wave_digest}"),
            }
        }
        // Rule 4b: Terminal parent (`Stopped` / `Killed`) -> deterministic ancestor walk.
        d if d.is_terminal() => {
            let (target, mut skipped) =
                find_nearest_live_ancestor(parent_view.parent.as_deref(), members);
            skipped.insert(0, parent_member.to_owned());
            FaultDeliveryAction::ReroutePastTerminalParent {
                original_parent: parent_member.to_owned(),
                target_ancestor: target,
                rerouted_past: skipped,
                faults,
                dedup_key: format!("fault_reroute:{parent_member}:{wave_digest}"),
            }
        }
        // Live non-working parent (`Idle`, `Waiting`, non-human `Blocked`, or `Faulted`) -> deliver
        // coalesced wave directly.
        _ => FaultDeliveryAction::DeliverCoalescedWave {
            parent_member: parent_member.to_owned(),
            parent_session_id: parent_view.session_id.clone(),
            faults,
            wake_op_id: format!("wake:fault_wave:{parent_member}:{wave_digest}"),
            dedup_key: format!("fault_wave:{parent_member}:{wave_digest}"),
        },
    }
}

fn find_nearest_live_ancestor(
    start: Option<&str>,
    members: &BTreeMap<String, MemberFaultView>,
) -> (Option<String>, Vec<String>) {
    let mut visited = BTreeSet::new();
    let mut skipped = Vec::new();
    let mut cursor = start;
    while let Some(name) = cursor {
        if !visited.insert(name.to_owned()) {
            break;
        }
        match members.get(name) {
            Some(view) if !view.disposition.is_terminal() => {
                return (Some(view.member.clone()), skipped);
            }
            Some(view) => {
                skipped.push(view.member.clone());
                cursor = view.parent.as_deref();
            }
            None => {
                skipped.push(name.to_owned());
                break;
            }
        }
    }
    (None, skipped)
}

fn compute_fault_wave_digest(parent_member: &str, faults: &[PendingChildFault]) -> String {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"epsilon.fault_wave.v2\0");
    buf.extend_from_slice(parent_member.as_bytes());
    buf.push(0);
    for f in faults {
        buf.extend_from_slice(f.child_member.as_bytes());
        buf.push(b'@');
        buf.extend_from_slice(f.dispatch_epoch.to_string().as_bytes());
        buf.push(b':');
        buf.extend_from_slice(f.fault_epoch.to_string().as_bytes());
        buf.push(b'\n');
    }
    sha256_hex(&buf)[..16].to_owned()
}

/// Step-0 reconciliation output computed by [`CoordinatorStallGuard::reconcile_missed_wakes`]
/// BEFORE any `StallDetected` alert is ever emitted (`#7 §2.2`, `§3.1`, `INV-W6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorStallVerdict {
    /// Coordinator is exempt from stall detection (`Blocked(Human*)`, healthy `Cooldown`, or
    /// terminal `Stopped`/`Killed`, `INV-W6`).
    Exempt,
    /// Coordinator is healthy / within stall threshold.
    Healthy,
    /// Step-0 reconciled missed wakes (settled barriers or unacked child faults) — deliver these
    /// immediately instead of emitting a false `StallDetected`!
    ReconcileMissedWakes {
        ready_barrier_ids: Vec<String>,
        fault_actions: Vec<FaultDeliveryAction>,
    },
    /// Genuine stall confirmed after Step-0 reconciliation found zero missed wakes.
    StallConfirmed {
        waiting_ms: u64,
        os_lock_contentions: Vec<DiagnosticEdge>,
    },
}

/// Pure deterministic `CoordinatorStallGuard` with mandatory Step-0 `reconcile_missed_wakes`
/// (`#7 §2.2`, `INV-W6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorStallGuard {
    /// Stall escalation threshold in ms (TBD, measure first).
    pub stall_timeout_ms: u64,
    /// Advisory threshold for OS-lock contention on a `Working` child (TBD, measure first).
    pub os_lock_warn_ms: u64,
}

impl CoordinatorStallGuard {
    pub const fn new(stall_timeout_ms: u64, os_lock_warn_ms: u64) -> Self {
        Self {
            stall_timeout_ms,
            os_lock_warn_ms,
        }
    }

    /// Step-0: Reconcile any missed barrier wakes or durable unacked child faults before
    /// considering a coordinator stalled.
    pub fn reconcile_missed_wakes(
        coordinator_member: &str,
        members: &BTreeMap<String, MemberFaultView>,
        barriers: &BTreeMap<String, ProjectedBarrier>,
    ) -> (Vec<String>, Vec<FaultDeliveryAction>) {
        let mut ready_barrier_ids = Vec::new();
        let mut active_refs: Vec<(&str, &JoinPredicate, &BarrierStatus)> = Vec::new();
        for b in barriers.values() {
            if let Some(ref owner) = b.owner_member {
                active_refs.push((owner.as_str(), &b.predicate, &b.status));
                if owner == coordinator_member
                    && b.status.is_armed()
                    && matches!(
                        b.predicate.evaluate(&b.latches, &b.human_card_ids),
                        crate::board_events::BarrierEvaluation::Ready { .. }
                    )
                {
                    ready_barrier_ids.push(b.subscription_id.clone());
                }
            }
        }
        ready_barrier_ids.sort();

        let mut fault_actions = Vec::new();
        let action = plan_unsubscribed_fault_delivery(coordinator_member, members, &active_refs);
        if !matches!(
            action,
            FaultDeliveryAction::None | FaultDeliveryAction::HoldWhileWorking { .. }
        ) {
            fault_actions.push(action);
        }
        (ready_barrier_ids, fault_actions)
    }

    /// Evaluate coordinator liveness: Step-0 reconciliation ALWAYS runs first, `Blocked(Human*)`
    /// is strictly exempt (`INV-W6`), and `DiagnosticEdge::OsLockContention` cancels healthy-wait
    /// exemptions when a `Working` child is lock-contended beyond `os_lock_warn_ms` (`F2-C6`).
    pub fn evaluate(
        &self,
        coordinator_member: &str,
        members: &BTreeMap<String, MemberFaultView>,
        barriers: &BTreeMap<String, ProjectedBarrier>,
        waiting_since_ms: Option<u64>,
        now_ms: u64,
        os_lock_contentions: &[DiagnosticEdge],
    ) -> CoordinatorStallVerdict {
        let Some(coord) = members.get(coordinator_member) else {
            return CoordinatorStallVerdict::Exempt;
        };
        if coord.disposition.is_terminal() || coord.disposition.is_blocked_human_or_budget() {
            return CoordinatorStallVerdict::Exempt;
        }

        // Step-0: Reconcile missed wakes FIRST.
        let (ready_barrier_ids, fault_actions) =
            Self::reconcile_missed_wakes(coordinator_member, members, barriers);
        if !ready_barrier_ids.is_empty() || !fault_actions.is_empty() {
            return CoordinatorStallVerdict::ReconcileMissedWakes {
                ready_barrier_ids,
                fault_actions,
            };
        }

        let Some(since) = waiting_since_ms else {
            return CoordinatorStallVerdict::Healthy;
        };
        let elapsed = now_ms.saturating_sub(since);

        // Cooldown / ExternalEvent is exempt ONLY when no Working child is OS-lock contended
        // beyond `os_lock_warn_ms` (`#7 §2.2 #3`).
        let has_lock_contention =
            !os_lock_contentions.is_empty() && elapsed >= self.os_lock_warn_ms;
        if !has_lock_contention
            && matches!(
                coord.disposition,
                AgentDisposition::Waiting {
                    reason: WaitReason::Cooldown | WaitReason::ExternalEvent
                }
            )
        {
            return CoordinatorStallVerdict::Exempt;
        }

        if elapsed >= self.stall_timeout_ms || has_lock_contention {
            CoordinatorStallVerdict::StallConfirmed {
                waiting_ms: elapsed,
                os_lock_contentions: os_lock_contentions.to_vec(),
            }
        } else {
            CoordinatorStallVerdict::Healthy
        }
    }
}

/// Configuration for [`ScopeRecoveryBudgetState`] (`#7 §3.2`, all thresholds TBD, measure first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRecoveryBudgetConfig {
    /// Sliding window `W_recovery` in ms (TBD, measure first).
    pub window_ms: u64,
    /// Max recoveries per `(child_name, fault_class)` in `window_ms` (TBD, measure first).
    pub max_per_child_recoveries: usize,
    /// Max scope-wide recoveries per `fault_class` across ALL child names (TBD, measure first).
    pub max_scope_fault_recoveries: usize,
    /// Max scope-wide agent-originated `swarm.spawn` + `agent.spawn` + `agent.recover` in
    /// `window_ms` (TBD, measure first).
    pub max_scope_spawns_per_window: usize,
}

impl Default for ScopeRecoveryBudgetConfig {
    fn default() -> Self {
        Self {
            window_ms: DEFAULT_RECOVERY_BUDGET_WINDOW_MS,
            max_per_child_recoveries: DEFAULT_MAX_PER_CHILD_RECOVERIES,
            max_scope_fault_recoveries: DEFAULT_MAX_SCOPE_FAULT_RECOVERIES,
            max_scope_spawns_per_window: DEFAULT_MAX_SCOPE_SPAWNS_PER_WINDOW,
        }
    }
}

/// Deterministic Layer-5 Attention Inbox Alert Card `dedup_key` minted when any anti-loop breaker
/// trips (`#7 §3.2`, `INV-W8`).
pub fn loop_guard_alert_dedup_key(root_trigger_id: &str) -> String {
    format!("inbox-loop-guard:{root_trigger_id}")
}

/// Scope-wide cumulative recovery & spawn budget breaker closing the `kill maker-1 && spawn
/// maker-2` bypass (`#7 §3.2 #3`, `F2-C4` Trace A, `INV-W8`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRecoveryBudgetState {
    /// Per-(child_name, fault_class) recovery timestamps in sliding window `W_recovery`.
    #[serde(default)]
    pub per_child_fault: BTreeMap<(String, FaultClass), VecDeque<u64>>,
    /// Scope-wide cumulative fault recoveries across ALL child names in `W_recovery`.
    #[serde(default)]
    pub scope_fault_total: BTreeMap<FaultClass, VecDeque<u64>>,
    /// Scope-wide cumulative agent-initiated `swarm.spawn` + `agent.spawn` + `agent.recover`
    /// timestamps in `W_recovery`.
    #[serde(default)]
    pub scope_spawns_and_recoveries: VecDeque<u64>,
}

impl ScopeRecoveryBudgetState {
    fn prune_window(queue: &mut VecDeque<u64>, now_ms: u64, window_ms: u64) {
        let cutoff = now_ms.saturating_sub(window_ms);
        while let Some(&ts) = queue.front() {
            if ts < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Check and record `count` agent-originated `swarm.spawn` / `agent.spawn` slots atomically
    /// (`F2-C4` Trace A, MF-7c). Fails closed with
    /// `CoreError::InvalidState("recovery_budget_exhausted: ...")` without mutating state when
    /// `len + count > max_scope_spawns_per_window`.
    pub fn check_and_record_spawns(
        &mut self,
        count: usize,
        now_ms: u64,
        cfg: &ScopeRecoveryBudgetConfig,
        root_trigger_id: &str,
    ) -> CoreResult<()> {
        let count = count.max(1);
        Self::prune_window(&mut self.scope_spawns_and_recoveries, now_ms, cfg.window_ms);
        if self.scope_spawns_and_recoveries.len().saturating_add(count)
            > cfg.max_scope_spawns_per_window
        {
            return Err(CoreError::InvalidState(format!(
                "recovery_budget_exhausted: scope agent spawns/recoveries ({} + {count}) exceeds cap {} within {}ms (alert={})",
                self.scope_spawns_and_recoveries.len(),
                cfg.max_scope_spawns_per_window,
                cfg.window_ms,
                loop_guard_alert_dedup_key(root_trigger_id)
            )));
        }
        for _ in 0..count {
            self.scope_spawns_and_recoveries.push_back(now_ms);
        }
        Ok(())
    }

    /// Check and record a single agent-originated `swarm.spawn` / `agent.spawn` (`F2-C4` Trace A).
    pub fn check_and_record_spawn(
        &mut self,
        now_ms: u64,
        cfg: &ScopeRecoveryBudgetConfig,
        root_trigger_id: &str,
    ) -> CoreResult<()> {
        self.check_and_record_spawns(1, now_ms, cfg, root_trigger_id)
    }

    /// Check and record an `agent.recover` action across per-child, scope-wide fault class, AND
    /// scope-wide cumulative spawn/recovery caps (`F2-C4` Trace A).
    pub fn check_and_record_recovery(
        &mut self,
        child_name: &str,
        fault_class: FaultClass,
        now_ms: u64,
        cfg: &ScopeRecoveryBudgetConfig,
        root_trigger_id: &str,
    ) -> CoreResult<()> {
        Self::prune_window(&mut self.scope_spawns_and_recoveries, now_ms, cfg.window_ms);
        let child_key = (child_name.to_owned(), fault_class);
        if let Some(q) = self.per_child_fault.get_mut(&child_key) {
            Self::prune_window(q, now_ms, cfg.window_ms);
        }
        if let Some(q) = self.scope_fault_total.get_mut(&fault_class) {
            Self::prune_window(q, now_ms, cfg.window_ms);
        }

        let per_child_len = self
            .per_child_fault
            .get(&child_key)
            .map_or(0, VecDeque::len);
        if per_child_len >= cfg.max_per_child_recoveries {
            return Err(CoreError::InvalidState(format!(
                "recovery_budget_exhausted: child '{child_name}' fault '{}' recoveries ({per_child_len}) reached cap {} (alert={})",
                fault_class.short_label(),
                cfg.max_per_child_recoveries,
                loop_guard_alert_dedup_key(root_trigger_id)
            )));
        }

        let scope_fault_len = self
            .scope_fault_total
            .get(&fault_class)
            .map_or(0, VecDeque::len);
        if scope_fault_len >= cfg.max_scope_fault_recoveries {
            return Err(CoreError::InvalidState(format!(
                "recovery_budget_exhausted: scope-wide fault '{}' recoveries ({scope_fault_len}) reached cap {} (alert={})",
                fault_class.short_label(),
                cfg.max_scope_fault_recoveries,
                loop_guard_alert_dedup_key(root_trigger_id)
            )));
        }

        if self.scope_spawns_and_recoveries.len() >= cfg.max_scope_spawns_per_window {
            return Err(CoreError::InvalidState(format!(
                "recovery_budget_exhausted: scope cumulative spawns/recoveries ({}) reached cap {} (alert={})",
                self.scope_spawns_and_recoveries.len(),
                cfg.max_scope_spawns_per_window,
                loop_guard_alert_dedup_key(root_trigger_id)
            )));
        }

        self.per_child_fault
            .entry(child_key)
            .or_default()
            .push_back(now_ms);
        self.scope_fault_total
            .entry(fault_class)
            .or_default()
            .push_back(now_ms);
        self.scope_spawns_and_recoveries.push_back(now_ms);
        Ok(())
    }
}

/// 5-layer anti-loop `CausalProvenance` validation helper (`#7 §3.2`, `F2-C4`, `INV-W8`):
/// 1. Sticky `no_recurse_inherited`
/// 2. Trigger `op_id` cycle (`has_cycle`)
/// 3. Structural actor/subscription hop cycle (`has_structural_cycle` — closes board-indirection
///    oscillation with fresh `op_id`s!)
/// 4. `wake_depth <= max_wake_depth` (or `bubble_hops <= min(tree_depth + 3, 16)` when `is_bubble`)
/// 5. Deterministic Layer-5 alert dedup key reported in error message.
pub fn validate_reactive_hop(
    parent: &CausalProvenance,
    trigger_op_id: &str,
    target_hop: StructuralHopKey,
    max_wake_depth: u32,
    tree_depth: u32,
    is_bubble: bool,
    requested_no_recurse: bool,
) -> CoreResult<CausalProvenance> {
    let alert_key = loop_guard_alert_dedup_key(&parent.root_trigger_id);
    if parent.no_recurse_inherited && !is_bubble {
        return Err(CoreError::InvalidState(format!(
            "anti_loop_rejected: no_recurse_inherited is active on root '{}' (alert={alert_key})",
            parent.root_trigger_id
        )));
    }
    if parent.has_cycle(trigger_op_id) {
        return Err(CoreError::InvalidState(format!(
            "anti_loop_rejected: causal op_id cycle on '{trigger_op_id}' (root '{}', alert={alert_key})",
            parent.root_trigger_id
        )));
    }
    if parent.has_structural_cycle(&target_hop) {
        return Err(CoreError::InvalidState(format!(
            "anti_loop_rejected: structural hop cycle at ({}, {}) (root '{}', alert={alert_key})",
            target_hop.scope_id, target_hop.actor_or_sub_id, parent.root_trigger_id
        )));
    }
    if is_bubble {
        let max_bubble = tree_depth.saturating_add(3).min(MAX_HARD_BUBBLE_HOPS);
        return parent
            .bubble_child(trigger_op_id, target_hop, max_bubble)
            .map_err(|msg| {
                CoreError::InvalidState(format!("anti_loop_rejected: {msg} (alert={alert_key})"))
            });
    }
    let next_depth = parent
        .wake_depth
        .checked_add(1)
        .ok_or_else(|| CoreError::InvalidState("wake_depth overflow".to_owned()))?;
    if next_depth > max_wake_depth {
        return Err(CoreError::InvalidState(format!(
            "anti_loop_rejected: wake_depth {next_depth} exceeds max_wake_depth {max_wake_depth} (alert={alert_key})"
        )));
    }
    Ok(parent.child_with_hop(trigger_op_id, Some(target_hop), requested_no_recurse))
}
