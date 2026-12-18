//! Causal snapshots, projection-time `dedup_key` folding, monotone `(member, dispatch_epoch)`
//! branch latches, replicated `SessionAppend(wake_op_id)` wake projection, and Wait/Block/Yield
//! Turn-Exit Classification Precedence (`#7 §1.1–§1.4`, `F2-C1`, `F2-C2`, `F2-C3`, `F2-H1`,
//! `F2-H2`, `PR-01`, `PR-08`, `[D4]`).
//!
//! Strictly pure deterministic Rust: `BTreeMap`/`BTreeSet` only, zero wall-clock or OS I/O.

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    AgentDisposition, BlockReason, BoardEventKind, BranchOutcome, CausalClock, CausalProvenance,
    EntryId, EntryKind, FaultClass, MemberFaultCounters, PeerId, SessionEntry, SessionId,
    SideEffectSafety, SystemNoticeKind, TerminalKind, WaitReason,
};
use serde::{Deserialize, Serialize};

use crate::bus::{
    ActiveWriterLease, ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind, SignatureSigner,
    sha256_hex,
};
use crate::error::CoreResult;

/// Exact causal snapshot at subscription arming time replacing `armed_after_lamport_ts`
/// (`#7 §1.2A`, `F2-C2`, `PR-01`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSnapshot {
    /// Contiguous per-peer `author_seq` prefix already observed when armed.
    #[serde(default)]
    pub clock: CausalClock,
    /// Out-of-order ops strictly above `clock[peer]` already observed when armed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub above_watermark_ops: BTreeSet<String>,
}

impl CausalSnapshot {
    /// Returns `true` iff an op `(author_peer, author_seq, op_id)` was ALREADY observed when this
    /// snapshot was captured. Any concurrent remote op with lower Lamport clock returns `false`
    /// and WILL match (eliminates `F2-C2` Trace A lost wakeup).
    pub fn contains_op(&self, author_peer: &PeerId, author_seq: u64, op_id: &str) -> bool {
        (author_seq > 0 && author_seq <= self.clock.get(author_peer))
            || self.above_watermark_ops.contains(op_id)
    }
}

/// Canonical monotone branch key inside a `JoinPredicate` (`#7 §1.2B`, `F2-C2`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "branch_kind", rename_all = "snake_case")]
pub enum BranchKey {
    Child {
        member: String,
        dispatch_epoch: u64,
    },
    SiblingHandoff {
        sibling: String,
        dispatch_epoch: u64,
    },
    Card {
        card_id: String,
    },
    External {
        source: String,
        topic: String,
        match_key: String,
    },
}

impl BranchKey {
    pub fn canonical_label(&self) -> String {
        match self {
            Self::Child {
                member,
                dispatch_epoch,
            } => format!("child:{member}@{dispatch_epoch}"),
            Self::SiblingHandoff {
                sibling,
                dispatch_epoch,
            } => format!("sibling:{sibling}@{dispatch_epoch}"),
            Self::Card { card_id } => format!("card:{card_id}"),
            Self::External {
                source,
                topic,
                match_key,
            } => format!("ext:{source}:{topic}:{match_key}"),
        }
    }

    pub const fn is_card(&self) -> bool {
        matches!(self, Self::Card { .. })
    }
}

/// Strictly monotone join-semilattice latch for a single [`BranchKey`] (`#7 §1.2B`, `F2-C2`).
///
/// Law: `Pending < Settled(x)`. If two ops claim settlement of the same `BranchKey`, the
/// canonical minimum `(settled_lamport_ts, settled_author_peer, settled_by_op_id)` wins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "latch", rename_all = "snake_case")]
pub enum BranchLatch {
    #[default]
    Pending,
    Settled {
        outcome: BranchOutcome,
        settled_by_op_id: String,
        settled_lamport_ts: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settled_author_peer: Option<PeerId>,
    },
}

impl BranchLatch {
    /// Associative, commutative, idempotent join-semilattice merge (`INV-W7`, `PROP-F2-02`).
    pub fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Pending, x) | (x, Self::Pending) => x.clone(),
            (
                Self::Settled {
                    settled_lamport_ts: l_ts,
                    settled_author_peer: l_peer,
                    settled_by_op_id: l_op,
                    ..
                },
                Self::Settled {
                    settled_lamport_ts: r_ts,
                    settled_author_peer: r_peer,
                    settled_by_op_id: r_op,
                    ..
                },
            ) => {
                let l_key = (
                    *l_ts,
                    l_peer.as_ref().map(PeerId::as_str).unwrap_or(""),
                    l_op.as_str(),
                );
                let r_key = (
                    *r_ts,
                    r_peer.as_ref().map(PeerId::as_str).unwrap_or(""),
                    r_op.as_str(),
                );
                if l_key <= r_key {
                    self.clone()
                } else {
                    other.clone()
                }
            }
        }
    }

    pub fn outcome(&self) -> Option<&BranchOutcome> {
        match self {
            Self::Pending => None,
            Self::Settled { outcome, .. } => Some(outcome),
        }
    }

    pub fn settled_op_id(&self) -> Option<&str> {
        match self {
            Self::Pending => None,
            Self::Settled {
                settled_by_op_id, ..
            } => Some(settled_by_op_id.as_str()),
        }
    }

    pub const fn is_settled(&self) -> bool {
        matches!(self, Self::Settled { .. })
    }
}

/// Partial failure policy governing `AllOf` barriers (`#7 §3.1`, `F2-H1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case")]
pub enum PartialFailurePolicy {
    /// Wake parent immediately on the first failed branch (exactly 1 wake).
    FailFast,
    /// Suppress early wakes until EVERY branch settles; deliver ONE coalesced `BarrierOutcome`.
    WaitAllSettled,
    /// Succeed once `min_succeeded` branches succeed; fail early once fewer than `min_succeeded`
    /// branches can possibly succeed (`QuorumImpossible`).
    Quorum { min_succeeded: u32 },
}

/// Declarative join predicate over a finite set of [`BranchKey`]s (`#7 §1.2`, `F2-C2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "join", rename_all = "snake_case")]
pub enum JoinPredicate {
    AllOf {
        branches: BTreeSet<BranchKey>,
        policy: PartialFailurePolicy,
    },
    AnyOf {
        branches: BTreeSet<BranchKey>,
    },
    Quorum {
        branches: BTreeSet<BranchKey>,
        min_succeeded: u32,
    },
}

impl JoinPredicate {
    pub fn branches(&self) -> &BTreeSet<BranchKey> {
        match self {
            Self::AllOf { branches, .. }
            | Self::AnyOf { branches }
            | Self::Quorum { branches, .. } => branches,
        }
    }

    /// Returns `true` iff `branch` is covered by this barrier predicate.
    pub fn covers(&self, branch: &BranchKey) -> bool {
        self.branches().contains(branch)
    }

    /// Returns `true` iff `member` at `dispatch_epoch` is covered as a child branch.
    pub fn covers_child(&self, member: &str, dispatch_epoch: u64) -> bool {
        self.branches().contains(&BranchKey::Child {
            member: member.to_owned(),
            dispatch_epoch,
        })
    }

    /// Evaluate the predicate purely against monotone `latches` (`INV-W7`).
    ///
    /// Arrival order of settlement ops NEVER alters the outcome because `latches` is a pure
    /// `BTreeMap<BranchKey, BranchLatch>` join-semilattice.
    pub fn evaluate(
        &self,
        latches: &BTreeMap<BranchKey, BranchLatch>,
        human_card_ids: &BTreeSet<String>,
    ) -> BarrierEvaluation {
        let branches = self.branches();
        let mut settled: BTreeMap<BranchKey, BranchOutcome> = BTreeMap::new();
        let mut failed: BTreeMap<BranchKey, BranchOutcome> = BTreeMap::new();
        let mut succeeded_count: u32 = 0;
        let mut pending_keys: Vec<&BranchKey> = Vec::new();

        for key in branches {
            match latches.get(key) {
                Some(BranchLatch::Settled { outcome, .. }) => {
                    if outcome.is_succeeded() {
                        succeeded_count = succeeded_count.saturating_add(1);
                    } else {
                        // MF-5: Every non-Succeeded settled outcome (including `Blocked`,
                        // `Faulted`, `TimedOut`, `Terminated`, `Cancelled`) MUST be recorded in
                        // `failed` so `AllOf` returns `AllSucceeded` strictly iff
                        // `succeeded_count == branches.len()`.
                        failed.insert(key.clone(), outcome.clone());
                    }
                    settled.insert(key.clone(), outcome.clone());
                }
                _ => pending_keys.push(key),
            }
        }

        let pending_count = pending_keys.len() as u32;
        let only_human_cards_remaining = !pending_keys.is_empty()
            && pending_keys.iter().all(|k| match k {
                BranchKey::Card { card_id } => human_card_ids.contains(card_id),
                _ => false,
            });

        match self {
            Self::AnyOf { .. } => {
                if let Some((matched_branch, outcome)) =
                    settled.iter().next().map(|(k, v)| (k.clone(), v.clone()))
                {
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::AnyMatched {
                            matched_branch,
                            outcome,
                        },
                    };
                }
                if branches.is_empty() {
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::AllSucceeded { settled },
                    };
                }
                BarrierEvaluation::Pending {
                    remaining_needed: 1,
                    only_human_cards_remaining,
                }
            }
            Self::Quorum { min_succeeded, .. }
            | Self::AllOf {
                policy: PartialFailurePolicy::Quorum { min_succeeded },
                ..
            } => {
                if succeeded_count >= *min_succeeded {
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::QuorumMet { settled },
                    };
                }
                let max_possible = succeeded_count.saturating_add(pending_count);
                if max_possible < *min_succeeded {
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::QuorumImpossible { settled, failed },
                    };
                }
                BarrierEvaluation::Pending {
                    remaining_needed: min_succeeded.saturating_sub(succeeded_count),
                    only_human_cards_remaining,
                }
            }
            Self::AllOf {
                policy: PartialFailurePolicy::FailFast,
                ..
            } => {
                if let Some((trigger_branch, _)) = failed.iter().next() {
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::FailFastTriggered {
                            trigger_branch: trigger_branch.clone(),
                            settled,
                        },
                    };
                }
                if pending_count == 0 {
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::AllSucceeded { settled },
                    };
                }
                BarrierEvaluation::Pending {
                    remaining_needed: pending_count,
                    only_human_cards_remaining,
                }
            }
            Self::AllOf {
                policy: PartialFailurePolicy::WaitAllSettled,
                ..
            } => {
                if pending_count == 0 {
                    if failed.is_empty() {
                        return BarrierEvaluation::Ready {
                            outcome: BarrierOutcome::AllSucceeded { settled },
                        };
                    }
                    return BarrierEvaluation::Ready {
                        outcome: BarrierOutcome::PartialFailure { settled, failed },
                    };
                }
                BarrierEvaluation::Pending {
                    remaining_needed: pending_count,
                    only_human_cards_remaining,
                }
            }
        }
    }
}

/// Evaluation state of a join barrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "eval", rename_all = "snake_case")]
pub enum BarrierEvaluation {
    Pending {
        remaining_needed: u32,
        only_human_cards_remaining: bool,
    },
    Ready {
        outcome: BarrierOutcome,
    },
}

/// Coalesced wake payload delivered directly by a barrier (`#7 §3.1`, `F2-H1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "barrier_outcome", rename_all = "snake_case")]
pub enum BarrierOutcome {
    AllSucceeded {
        settled: BTreeMap<BranchKey, BranchOutcome>,
    },
    PartialFailure {
        settled: BTreeMap<BranchKey, BranchOutcome>,
        failed: BTreeMap<BranchKey, BranchOutcome>,
    },
    FailFastTriggered {
        trigger_branch: BranchKey,
        settled: BTreeMap<BranchKey, BranchOutcome>,
    },
    QuorumMet {
        settled: BTreeMap<BranchKey, BranchOutcome>,
    },
    QuorumImpossible {
        settled: BTreeMap<BranchKey, BranchOutcome>,
        failed: BTreeMap<BranchKey, BranchOutcome>,
    },
    AnyMatched {
        matched_branch: BranchKey,
        outcome: BranchOutcome,
    },
    TimedOut {
        settled: BTreeMap<BranchKey, BranchOutcome>,
    },
    DeadlockBroken {
        deadlocked_nodes: Vec<String>,
    },
}

/// Lifecycle status of an armed one-shot barrier (`#7 §1.4` T12, `F2-H2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BarrierStatus {
    Armed,
    /// Transitioned when a human `@user` `PromptMode::Steer` interrupts a `Waiting(*)` parent
    /// (`#7 §1.4` T12, `F2-H2`) so the parent explicitly resumes or cancels instead of silently
    /// re-sleeping on stale barrier state.
    SuspendedBySteer {
        suspended_at_ms: u64,
        latched_snapshot: BTreeMap<BranchKey, BranchOutcome>,
    },
    Satisfied {
        wake_op_id: String,
    },
    Disarmed {
        reason: DisarmReason,
    },
}

impl BarrierStatus {
    pub const fn is_armed(&self) -> bool {
        matches!(self, Self::Armed)
    }
}

/// Reason a barrier subscription was disarmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisarmReason {
    Cancelled,
    TimedOut,
    DeadlockBroken,
    Teardown,
    Manual,
}

/// Typed causal Board Event payload replicated via `ScopeSyncOpKind::BoardEvent` (`#7 §1.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeBoardEventPayload {
    pub kind: BoardEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default)]
    pub dispatch_epoch: u64,
    #[serde(default)]
    pub fault_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<AgentDisposition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_key: Option<BranchKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_outcome: Option<BranchOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CausalProvenance>,
}

/// Replicated subscription lifecycle operation inside `ScopeSyncOpKind::SubscriptionOp`
/// (`#7 §1.1–§1.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sub_op", rename_all = "snake_case")]
pub enum SubscriptionSyncOp {
    Arm {
        subscription_id: String,
        owner_session_id: SessionId,
        owner_member: Option<String>,
        wait_reason: WaitReason,
        predicate: JoinPredicate,
        armed_snapshot: CausalSnapshot,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        initial_latches: BTreeMap<BranchKey, BranchOutcome>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        human_card_ids: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
        #[serde(default)]
        once: bool,
    },
    SuspendBySteer {
        subscription_id: String,
        suspended_at_ms: u64,
    },
    Resume {
        subscription_id: String,
    },
    Satisfied {
        subscription_id: String,
        wake_op_id: String,
    },
    Disarm {
        subscription_id: String,
        reason: DisarmReason,
    },
}

/// Replicated bubble / durable fault acknowledgement op inside `ScopeSyncOpKind::BubbleOp`
/// (`#7 §1.1`, `§3.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "bubble_op", rename_all = "snake_case")]
pub enum BubbleSyncOp {
    CoalescedFaultWave {
        parent_session_id: SessionId,
        parent_member: String,
        child_fault_epochs: BTreeMap<String, u64>,
        wake_op_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<CausalProvenance>,
    },
    AdvisoryCcBlockedParent {
        blocked_parent: String,
        target_ancestor: String,
        child_fault_epochs: BTreeMap<String, u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<CausalProvenance>,
    },
    EscalatedToAncestor {
        target: String,
        rerouted_past: Vec<String>,
        child_fault_epochs: BTreeMap<String, u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance: Option<CausalProvenance>,
    },
    AckFaults {
        child_fault_epochs: BTreeMap<String, u64>,
    },
}

/// Reference to the canonical winning op for a `dedup_key` (`#7 §1.1`, `F2-C1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanonicalOpRef {
    pub lamport_ts: u64,
    pub author_peer: PeerId,
    pub op_id: String,
}

/// Result of canonical projection-time `dedup_key` folding (`#7 §1.1`, `F2-C1`, `PROP-F2-01`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DedupFoldResult<'a> {
    /// Surviving operations in canonical total order `(lamport_ts, author_peer, op_id)`.
    pub projected_ops: Vec<&'a ScopeSyncEnvelope>,
    /// Winning `CanonicalOpRef` for every observed `dedup_key`.
    pub winners_by_dedup_key: BTreeMap<String, CanonicalOpRef>,
    /// Number of duplicate-`dedup_key` ops skipped as projection no-ops (still retained in
    /// `ScopeSyncLog.ops` so anti-entropy `author_seqs` and `CausalClock` never stall!).
    pub suppressed_duplicates: usize,
}

/// Extract optional semantic `dedup_key` carried by a [`ScopeSyncOpKind`] (`F2-C1`).
pub fn op_dedup_key(kind: &ScopeSyncOpKind) -> Option<&str> {
    match kind {
        ScopeSyncOpKind::BoardEvent { dedup_key, .. }
        | ScopeSyncOpKind::SubscriptionOp { dedup_key, .. }
        | ScopeSyncOpKind::BubbleOp { dedup_key, .. } => dedup_key.as_deref(),
        _ => None,
    }
}

/// Canonical projection-time `dedup_key` fold (`#7 §1.1`, `F2-C1`, `INV-W7`).
///
/// Iterates `ScopeSyncLog::ops()` in canonical total order `(lamport_ts, author_peer, op_id)`.
/// The first op carrying a given `dedup_key: Some(k)` wins (`min(lamport_ts, author_peer, op_id)`);
/// any later op sharing `k` is a projection no-op while remaining in `ScopeSyncLog` for sync.
pub fn fold_canonical_dedup_key(log: &ScopeSyncLog) -> DedupFoldResult<'_> {
    let mut out = DedupFoldResult::default();
    for env in log.ops().values() {
        if let Some(key) = op_dedup_key(&env.kind) {
            if out.winners_by_dedup_key.contains_key(key) {
                out.suppressed_duplicates = out.suppressed_duplicates.saturating_add(1);
                continue;
            }
            out.winners_by_dedup_key.insert(
                key.to_owned(),
                CanonicalOpRef {
                    lamport_ts: env.lamport_ts,
                    author_peer: env.author_peer.clone(),
                    op_id: env.op_id.clone(),
                },
            );
        }
        out.projected_ops.push(env);
    }
    out
}

/// Compute deterministic `wake_op_id = "wake:{subscription_id}:{sha256_prefix}"` (`#7 §1.3`).
pub fn compute_wake_op_id(
    subscription_id: &str,
    latches: &BTreeMap<BranchKey, BranchLatch>,
    fallback_trigger: Option<&str>,
) -> String {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"epsilon.wake.v2\0");
    buf.extend_from_slice(subscription_id.as_bytes());
    buf.push(0);
    let mut any_settled = false;
    for (branch, latch) in latches {
        if let Some(op_id) = latch.settled_op_id() {
            any_settled = true;
            buf.extend_from_slice(branch.canonical_label().as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(op_id.as_bytes());
            buf.push(b'\n');
        }
    }
    if !any_settled && let Some(trigger) = fallback_trigger {
        buf.extend_from_slice(trigger.as_bytes());
    }
    let digest = sha256_hex(&buf);
    let prefix = &digest[..16];
    format!("wake:{subscription_id}:{prefix}")
}

/// Projected state of a single barrier subscription from canonical `ScopeSyncLog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedBarrier {
    pub subscription_id: String,
    pub owner_session_id: SessionId,
    pub owner_member: Option<String>,
    pub wait_reason: WaitReason,
    pub predicate: JoinPredicate,
    pub armed_snapshot: CausalSnapshot,
    pub latches: BTreeMap<BranchKey, BranchLatch>,
    pub human_card_ids: BTreeSet<String>,
    pub expires_at_ms: Option<u64>,
    pub once: bool,
    pub status: BarrierStatus,
    pub armed_lamport_ts: u64,
    pub armed_author_peer: PeerId,
}

/// Wake action ready to be committed as a replicated `ScopeSyncOpKind::SessionAppend` (`F2-C3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyBarrierWake {
    pub subscription_id: String,
    pub target_session_id: SessionId,
    pub wake_op_id: String,
    pub outcome: BarrierOutcome,
    pub once: bool,
}

/// Result of projecting all barriers and pending wakes from a [`ScopeSyncLog`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BarrierProjection {
    pub barriers: BTreeMap<String, ProjectedBarrier>,
    /// Satisfied barriers whose `wake_op_id` is NOT yet committed in `ScopeSyncLog`
    /// (`!log.has_session_append_key(target_session_id, &wake_op_id)`).
    pub pending_wakes: Vec<ReadyBarrierWake>,
    /// Number of unauthorized non-lease-holder `Disarm(DeadlockBroken)` ops rejected fail-closed
    /// (`F2-C6`).
    pub rejected_non_lease_deadlock_disarms: usize,
}

/// Project barriers, monotone `(member, dispatch_epoch)` latches, single-lease `DeadlockBroken`
/// validation, and uncommitted replicated wakes from a [`ScopeSyncLog`] (`#7 §1.1–§1.3`, `§2.2`).
pub fn project_barriers_and_wakes(log: &ScopeSyncLog) -> BarrierProjection {
    let folded = fold_canonical_dedup_key(log);
    let mut barriers: BTreeMap<String, ProjectedBarrier> = BTreeMap::new();
    let mut board_events: Vec<(&ScopeSyncEnvelope, &ScopeBoardEventPayload)> = Vec::new();
    let mut rejected_non_lease_deadlock_disarms = 0usize;
    let mut highest_lease_epoch: u64 = 0;
    let mut current_lease_holder: Option<PeerId> = None;

    for env in &folded.projected_ops {
        match &env.kind {
            ScopeSyncOpKind::LeaseGrant {
                holder_peer, epoch, ..
            } => {
                // MF-2: Lease ownership is strictly monotonic by `epoch` (never inverted by
                // lower-epoch grants carrying higher Lamport timestamps).
                if *epoch > highest_lease_epoch {
                    highest_lease_epoch = *epoch;
                    current_lease_holder = Some(holder_peer.clone());
                }
            }
            ScopeSyncOpKind::BoardEvent { event, .. } => {
                board_events.push((env, event));
            }
            ScopeSyncOpKind::SubscriptionOp { action: op, .. } => match op {
                SubscriptionSyncOp::Arm {
                    subscription_id,
                    owner_session_id,
                    owner_member,
                    wait_reason,
                    predicate,
                    armed_snapshot,
                    initial_latches,
                    human_card_ids,
                    expires_at_ms,
                    once,
                } => {
                    let mut latches = BTreeMap::new();
                    for b in predicate.branches() {
                        if let Some(outcome) = initial_latches.get(b) {
                            latches.insert(
                                b.clone(),
                                BranchLatch::Settled {
                                    outcome: outcome.clone(),
                                    settled_by_op_id: env.op_id.clone(),
                                    settled_lamport_ts: env.lamport_ts,
                                    settled_author_peer: Some(env.author_peer.clone()),
                                },
                            );
                        } else {
                            latches.insert(b.clone(), BranchLatch::Pending);
                        }
                    }
                    barriers.insert(
                        subscription_id.clone(),
                        ProjectedBarrier {
                            subscription_id: subscription_id.clone(),
                            owner_session_id: owner_session_id.clone(),
                            owner_member: owner_member.clone(),
                            wait_reason: wait_reason.clone(),
                            predicate: predicate.clone(),
                            armed_snapshot: armed_snapshot.clone(),
                            latches,
                            human_card_ids: human_card_ids.clone(),
                            expires_at_ms: *expires_at_ms,
                            once: *once,
                            status: BarrierStatus::Armed,
                            armed_lamport_ts: env.lamport_ts,
                            armed_author_peer: env.author_peer.clone(),
                        },
                    );
                }
                SubscriptionSyncOp::SuspendBySteer {
                    subscription_id,
                    suspended_at_ms,
                } => {
                    if let Some(b) = barriers.get_mut(subscription_id)
                        && b.status.is_armed()
                    {
                        let snap = b
                            .latches
                            .iter()
                            .filter_map(|(k, v)| v.outcome().map(|o| (k.clone(), o.clone())))
                            .collect();
                        b.status = BarrierStatus::SuspendedBySteer {
                            suspended_at_ms: *suspended_at_ms,
                            latched_snapshot: snap,
                        };
                    }
                }
                SubscriptionSyncOp::Resume { subscription_id } => {
                    if let Some(b) = barriers.get_mut(subscription_id)
                        && matches!(b.status, BarrierStatus::SuspendedBySteer { .. })
                    {
                        b.status = BarrierStatus::Armed;
                    }
                }
                SubscriptionSyncOp::Satisfied {
                    subscription_id,
                    wake_op_id,
                } => {
                    if let Some(b) = barriers.get_mut(subscription_id)
                        && !matches!(b.status, BarrierStatus::Disarmed { .. })
                    {
                        b.status = BarrierStatus::Satisfied {
                            wake_op_id: wake_op_id.clone(),
                        };
                    }
                }
                SubscriptionSyncOp::Disarm {
                    subscription_id,
                    reason,
                } => {
                    if *reason == DisarmReason::DeadlockBroken
                        && current_lease_holder.as_ref() != Some(&env.author_peer)
                    {
                        // MF-2 / F2-C6 fail-closed: reject DeadlockBroken whenever there is no
                        // established lease holder OR the author is not the highest-epoch holder.
                        rejected_non_lease_deadlock_disarms =
                            rejected_non_lease_deadlock_disarms.saturating_add(1);
                        continue;
                    }
                    if let Some(b) = barriers.get_mut(subscription_id) {
                        b.status = BarrierStatus::Disarmed { reason: *reason };
                    }
                }
            },
            _ => {}
        }
    }

    // Apply all matching BoardEvents monotonically across armed/suspended barriers using
    // CausalSnapshot::contains_op (eliminating F2-C2 Trace A low-Lamport lost wakeups).
    for (env, ev) in board_events {
        let author_seq = env.clock.get(&env.author_peer);
        let derived = derive_branch_settlement_from_event(ev);
        let Some((branch_key, outcome)) = derived else {
            continue;
        };
        let candidate_latch = BranchLatch::Settled {
            outcome,
            settled_by_op_id: env.op_id.clone(),
            settled_lamport_ts: env.lamport_ts,
            settled_author_peer: Some(env.author_peer.clone()),
        };

        for barrier in barriers.values_mut() {
            if !barrier.predicate.covers(&branch_key) {
                continue;
            }
            if barrier
                .armed_snapshot
                .contains_op(&env.author_peer, author_seq, &env.op_id)
            {
                continue;
            }
            let current = barrier
                .latches
                .entry(branch_key.clone())
                .or_insert(BranchLatch::Pending);
            *current = current.join(&candidate_latch);
        }
    }

    // MF-3: Synchronize `SuspendedBySteer.latched_snapshot` after causal `BoardEvent` latches
    // have been monotonically applied so settled branches are NEVER lost across steer suspension.
    for barrier in barriers.values_mut() {
        if let BarrierStatus::SuspendedBySteer {
            latched_snapshot, ..
        } = &mut barrier.status
        {
            *latched_snapshot = barrier
                .latches
                .iter()
                .filter_map(|(k, v)| v.outcome().map(|o| (k.clone(), o.clone())))
                .collect();
        }
    }

    let mut pending_wakes = Vec::new();
    for barrier in barriers.values_mut() {
        if !barrier.status.is_armed() {
            continue;
        }
        // MF-4: For one-shot (`once: true`) barriers, any already-committed `SessionAppend`
        // carrying `wake:{subscription_id}:*` immediately marks the barrier `Satisfied` so
        // subsequent branch settlements across failover never emit a duplicate wake.
        if barrier.once {
            let prefix = format!("wake:{}:", barrier.subscription_id);
            if let Some(existing_wake_op_id) =
                log.find_session_append_key_with_prefix(&barrier.owner_session_id, &prefix)
            {
                barrier.status = BarrierStatus::Satisfied {
                    wake_op_id: existing_wake_op_id,
                };
                continue;
            }
        }
        if let BarrierEvaluation::Ready { outcome } = barrier
            .predicate
            .evaluate(&barrier.latches, &barrier.human_card_ids)
        {
            let wake_op_id = compute_wake_op_id(&barrier.subscription_id, &barrier.latches, None);
            if log.has_session_append_key(&barrier.owner_session_id, &wake_op_id) {
                if barrier.once {
                    barrier.status = BarrierStatus::Satisfied { wake_op_id };
                }
            } else {
                pending_wakes.push(ReadyBarrierWake {
                    subscription_id: barrier.subscription_id.clone(),
                    target_session_id: barrier.owner_session_id.clone(),
                    wake_op_id,
                    outcome,
                    once: barrier.once,
                });
            }
        }
    }

    BarrierProjection {
        barriers,
        pending_wakes,
        rejected_non_lease_deadlock_disarms,
    }
}

fn derive_branch_settlement_from_event(
    ev: &ScopeBoardEventPayload,
) -> Option<(BranchKey, BranchOutcome)> {
    if let (Some(key), Some(outcome)) = (&ev.branch_key, &ev.branch_outcome) {
        return Some((key.clone(), outcome.clone()));
    }
    if ev.kind == BoardEventKind::MemberStateChanged
        && let (Some(member), Some(disp)) = (&ev.member, &ev.disposition)
    {
        let outcome = match disp {
            AgentDisposition::Idle { summary, .. } => Some(BranchOutcome::Succeeded {
                summary: summary.clone(),
            }),
            AgentDisposition::Faulted {
                class,
                summary,
                fault_epoch,
                ..
            } => Some(BranchOutcome::Faulted {
                class: *class,
                summary: summary.clone(),
                fault_epoch: (*fault_epoch).max(ev.fault_epoch),
            }),
            AgentDisposition::Blocked { reason } => {
                Some(BranchOutcome::Blocked { reason: *reason })
            }
            AgentDisposition::Stopped { .. } => Some(BranchOutcome::Terminated {
                disposition: TerminalKind::Stopped,
            }),
            AgentDisposition::Killed { .. } => Some(BranchOutcome::Terminated {
                disposition: TerminalKind::Killed,
            }),
            AgentDisposition::Working | AgentDisposition::Waiting { .. } => None,
        };
        if let Some(outcome) = outcome {
            return Some((
                BranchKey::Child {
                    member: member.clone(),
                    dispatch_epoch: ev.dispatch_epoch,
                },
                outcome,
            ));
        }
    }
    None
}

/// Parameters for committing a single-step replicated `SessionAppend(wake_op_id)` (`#7 §1.3`,
/// `F2-C3`).
#[derive(Debug, Clone)]
pub struct ReplicatedWakeCommitRequest {
    pub subscription_id: String,
    pub target_session_id: SessionId,
    pub entry_id: EntryId,
    pub parent_entry_id: Option<EntryId>,
    pub wake_op_id: String,
    pub notice_kind: SystemNoticeKind,
    pub source: String,
    pub body: String,
    pub metadata: BTreeMap<String, String>,
    pub once: bool,
    pub now_ms: u64,
}

/// Outcome of attempting to commit a replicated wake to `ScopeSyncLog`.
#[derive(Debug, Clone, PartialEq)]
pub enum ReplicatedWakeCommitResult {
    /// Wake was already committed in `ScopeSyncLog` (or local `SessionTree`) — exact idempotent no-op.
    AlreadyCommitted,
    /// Newly signed author-unique envelopes ready for local `session.jsonl` fsync + replication.
    Committed {
        session_entry: Box<SessionEntry>,
        session_append_envelope: Box<ScopeSyncEnvelope>,
        satisfied_envelope: Option<Box<ScopeSyncEnvelope>>,
    },
}

/// Single-step replicated wake commit builder (`#7 §1.3`, `F2-C3`).
///
/// Enforces:
/// 1. Caller holds the Scope's single `ActiveWriterLease` with `SyncPendingHold` cleared and
///    outside `PreExpiryKillpg` margin (`LeaseGuardDecision::AllowCommit`).
/// 2. Idempotency check against both `ScopeSyncLog` AND `local_tree_has_key`.
/// 3. Strictly author-unique envelope `op_id = "{author_peer}:{author_seq}"` (`F2-C1`).
#[allow(clippy::too_many_arguments)]
pub fn commit_replicated_wake(
    log: &mut ScopeSyncLog,
    lease: &ActiveWriterLease,
    author_peer: PeerId,
    signer: &dyn SignatureSigner,
    local_tree_has_key: bool,
    req: ReplicatedWakeCommitRequest,
) -> CoreResult<ReplicatedWakeCommitResult> {
    lease.check_commit_allowed(lease.epoch(), &author_peer, req.now_ms)?;

    let already_committed_once = req.once
        && log
            .find_session_append_key_with_prefix(
                &req.target_session_id,
                &format!("wake:{}:", req.subscription_id),
            )
            .is_some();
    if local_tree_has_key
        || already_committed_once
        || log.has_session_append_key(&req.target_session_id, &req.wake_op_id)
    {
        return Ok(ReplicatedWakeCommitResult::AlreadyCommitted);
    }

    let session_entry = SessionEntry {
        id: req.entry_id,
        parent_id: req.parent_entry_id,
        ts_ms: req.now_ms,
        kind: EntryKind::SystemNotice {
            kind: req.notice_kind,
            source: req.source,
            body: req.body,
            metadata: req.metadata,
        },
        idempotency_key: Some(req.wake_op_id.clone()),
    };

    let session_append_envelope = log.create_signed_author_envelope(
        author_peer.clone(),
        req.now_ms,
        ScopeSyncOpKind::SessionAppend {
            session_id: req.target_session_id,
            entry: session_entry.clone(),
        },
        signer,
    );
    log.apply_verified_local_envelope(session_append_envelope.clone())?;

    let satisfied_envelope = if req.once {
        let sat_env = log.create_signed_author_envelope(
            author_peer,
            req.now_ms,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: Some(format!(
                    "sub_sat:{}:{}",
                    req.subscription_id, req.wake_op_id
                )),
                action: SubscriptionSyncOp::Satisfied {
                    subscription_id: req.subscription_id,
                    wake_op_id: req.wake_op_id,
                },
            },
            signer,
        );
        log.apply_verified_local_envelope(sat_env.clone())?;
        Some(sat_env)
    } else {
        None
    };

    Ok(ReplicatedWakeCommitResult::Committed {
        session_entry: Box::new(session_entry),
        session_append_envelope: Box::new(session_append_envelope),
        satisfied_envelope: satisfied_envelope.map(Box::new),
    })
}

/// Snapshot of a direct child's state used by Turn-Exit Classification Precedence #5 & #10
/// (`#7 §1.4`, `F2-H2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectChildSnapshot {
    pub member: String,
    pub disposition: AgentDisposition,
    pub fault_counters: MemberFaultCounters,
    pub covered_by_active_barrier: bool,
}

/// Complete inputs to Turn-Exit Classification Precedence #1..#11 (`#7 §1.4`, `F2-H2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnExitContext {
    pub current_disposition: AgentDisposition,
    pub unrecovered_fault: Option<(FaultClass, String, SideEffectSafety, bool)>,
    pub prev_fault_epoch: u64,
    pub sync_pending_hold: bool,
    pub cooldown_scheduled: bool,
    pub direct_children: Vec<DirectChildSnapshot>,
    pub explicit_blocked: Option<BlockReason>,
    pub open_human_card_block: Option<BlockReason>,
    /// Active (`status == Armed`, NOT `SuspendedBySteer`) one-shot barrier wait reason &
    /// whether ONLY human Card branches remain unlatched.
    pub armed_barrier_wait: Option<(WaitReason, bool)>,
    pub active_escalated_bubble: bool,
    pub has_running_background_tasks: bool,
    pub explicit_done: bool,
    pub summary: Option<String>,
}

/// Result of Turn-Exit Classification Precedence #1..#11 (`#7 §1.4`, `F2-H2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnExitDecision {
    pub next_disposition: AgentDisposition,
    /// When Precedence #5 fires, the agent MUST NOT sleep (`next_disposition == Working`) and
    /// MUST immediately flush a coalesced wake notice for these unacknowledged direct children.
    pub flush_unacked_children: Vec<String>,
}

/// Pure deterministic Turn-Exit Classification Precedence #1..#11 (`#7 §1.4`, `F2-H2`).
///
/// Guarantees:
/// - #1 Terminal (`Stopped`/`Killed`) stays terminal (`INV-W2`).
/// - #2 Unrecovered turn fault -> `Faulted { fault_epoch: prev + 1 }`.
/// - #3 Scope lease in `SyncPendingHold` -> `Blocked(SyncPending)`.
/// - #4 Durable cooldown -> `Waiting(Cooldown)`.
/// - #5 Unacknowledged direct-child fault or parent-triage block (not covered by an active
///   barrier) -> DO NOT SLEEP! Remain `Working` and flush coalesced wake notice (`F2-H2` Trace A).
/// - #6 Explicit `Blocked` or open blocking human Card -> `Blocked(...)`.
/// - #7 Active (`Armed`, NOT `SuspendedBySteer`) one-shot barrier -> `Waiting(...)` (or
///   auto-promoted to `Blocked(Human*)` when only human Card branches remain).
/// - #8 Active escalated bubble -> `Waiting(EscalatedBubble)`.
/// - #9 Running background tasks -> `Waiting(BackgroundTask)`.
/// - #10 Strict `WorkingChildrenImplicit`: ONLY direct children in `AgentDisposition::Working`
///   (`F2-H2`, `INV-W1`), explicitly EXCLUDING `Blocked`, `Faulted`, `Waiting`, `Idle`, `Stopped`,
///   `Killed`.
/// - #11 Otherwise -> `Idle { implicit: !explicit_done, summary }`.
pub fn classify_turn_exit(ctx: &TurnExitContext) -> TurnExitDecision {
    // #1 Terminal state stays terminal (`INV-W2`).
    if ctx.current_disposition.is_terminal() {
        return TurnExitDecision {
            next_disposition: ctx.current_disposition.clone(),
            flush_unacked_children: Vec::new(),
        };
    }

    // #2 Unrecovered turn fault.
    if let Some((class, summary, side_effect_safety, recoverable)) = &ctx.unrecovered_fault {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Faulted {
                class: *class,
                summary: summary.clone(),
                side_effect_safety: *side_effect_safety,
                recoverable: *recoverable,
                fault_epoch: ctx.prev_fault_epoch.saturating_add(1),
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #3 Scope lease in SyncPendingHold.
    if ctx.sync_pending_hold {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Blocked {
                reason: BlockReason::SyncPending,
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #4 Durable cooldown scheduled.
    if ctx.cooldown_scheduled {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Waiting {
                reason: WaitReason::Cooldown,
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #5 Unacknowledged direct-child fault or block needing parent triage -> DO NOT SLEEP!
    let mut unacked: Vec<String> = ctx
        .direct_children
        .iter()
        .filter(|c| !c.covered_by_active_barrier)
        .filter(|c| {
            (c.disposition.is_faulted() && c.fault_counters.has_unacked_fault())
                || (c.disposition.is_blocked_needing_parent()
                    && c.fault_counters.has_unacked_block())
        })
        .map(|c| c.member.clone())
        .collect();
    unacked.sort();
    if !unacked.is_empty() {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Working,
            flush_unacked_children: unacked,
        };
    }

    // #6 Explicit Blocked or open blocking HumanApproval/HumanQuestion Card.
    if let Some(reason) = ctx.explicit_blocked.or(ctx.open_human_card_block) {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Blocked { reason },
            flush_unacked_children: Vec::new(),
        };
    }

    // #7 Armed active one-shot barrier (NOT SuspendedBySteer).
    if let Some((wait_reason, only_human_cards_remaining)) = &ctx.armed_barrier_wait {
        if *only_human_cards_remaining {
            let reason = ctx
                .open_human_card_block
                .unwrap_or(BlockReason::HumanApproval);
            return TurnExitDecision {
                next_disposition: AgentDisposition::Blocked { reason },
                flush_unacked_children: Vec::new(),
            };
        }
        return TurnExitDecision {
            next_disposition: AgentDisposition::Waiting {
                reason: wait_reason.clone(),
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #8 Active escalated bubble.
    if ctx.active_escalated_bubble {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Waiting {
                reason: WaitReason::EscalatedBubble,
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #9 Running background task(s).
    if ctx.has_running_background_tasks {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Waiting {
                reason: WaitReason::BackgroundTask,
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #10 Strict WorkingChildrenImplicit: ONLY children in AgentDisposition::Working!
    let working_count = ctx
        .direct_children
        .iter()
        .filter(|c| c.disposition.is_working())
        .count() as u32;
    if working_count > 0 {
        return TurnExitDecision {
            next_disposition: AgentDisposition::Waiting {
                reason: WaitReason::WorkingChildrenImplicit { working_count },
            },
            flush_unacked_children: Vec::new(),
        };
    }

    // #11 Idle.
    TurnExitDecision {
        next_disposition: AgentDisposition::Idle {
            implicit: !ctx.explicit_done,
            summary: ctx.summary.clone(),
        },
        flush_unacked_children: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::SignatureSigner;
    use epsilon_proto::ScopeId;

    struct DummySigner;
    impl SignatureSigner for DummySigner {
        fn sign(&self, payload: &[u8]) -> String {
            sha256_hex(payload)
        }
        fn public_key_hex(&self) -> String {
            "00".repeat(32)
        }
    }

    struct Lcg(u64);
    impl Lcg {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }
        fn shuffle<T>(&mut self, slice: &mut [T]) {
            for i in (1..slice.len()).rev() {
                let j = (self.next_u64() as usize) % (i + 1);
                slice.swap(i, j);
            }
        }
    }

    /// `PROP-F2-01` (CRDT `dedup_key` Permuted-Order Convergence):
    /// 500 random multi-peer op DAGs with duplicate `dedup_key`s replayed under 20 random
    /// topological shuffles produce byte-identical projected state (`INV-W7`).
    #[test]
    fn prop_f2_01_crdt_dedup_key_permuted_order_convergence() {
        let mut rng = Lcg(0xF201_CAFE_BEEF_0001);
        let peers = [
            PeerId::from("peer-a"),
            PeerId::from("peer-b"),
            PeerId::from("peer-c"),
        ];

        for trial in 0..500u64 {
            let scope_id = ScopeId::new(format!("scope-p1-{trial}")).unwrap();
            let mut per_peer_seq = [0u64; 3];
            let op_count = 4 + ((rng.next_u64() % 10) as usize);
            let mut envelopes = Vec::with_capacity(op_count);

            for idx in 0..op_count {
                let p_idx = (rng.next_u64() as usize) % peers.len();
                per_peer_seq[p_idx] += 1;
                let seq = per_peer_seq[p_idx];
                let peer = peers[p_idx].clone();
                let mut clock = CausalClock::new();
                clock.entries.insert(peer.clone(), seq);
                let lamport_ts = 1 + (rng.next_u64() % 8);
                let dedup_key = if !rng.next_u64().is_multiple_of(3) {
                    Some(format!("ext:gh:deliv-{}", rng.next_u64() % 4))
                } else {
                    None
                };
                let mut env = ScopeSyncEnvelope {
                    op_id: ScopeSyncLog::author_op_id(&peer, seq),
                    scope_id: scope_id.clone(),
                    swarm_id: None,
                    author_peer: peer,
                    lamport_ts,
                    clock,
                    created_at_ms: 1000 + idx as u64,
                    kind: ScopeSyncOpKind::BoardEvent {
                        dedup_key,
                        event: ScopeBoardEventPayload {
                            kind: BoardEventKind::External,
                            member: None,
                            dispatch_epoch: 0,
                            fault_epoch: 0,
                            disposition: None,
                            branch_key: None,
                            branch_outcome: None,
                            summary: Some(format!("trial-{trial}-op-{idx}")),
                            metadata: BTreeMap::new(),
                            provenance: None,
                        },
                    },
                    signature_hex: String::new(),
                };
                env.signature_hex = DummySigner.sign(&env.canonical_bytes());
                envelopes.push(env);
            }

            let mut baseline_json: Option<String> = None;
            for _ in 0..20 {
                let mut perm = envelopes.clone();
                rng.shuffle(&mut perm);
                let mut log = ScopeSyncLog::new(scope_id.clone());
                for env in perm {
                    log.apply_verified_local_envelope(env)
                        .expect("unique author op_ids must never equivocate");
                }
                let folded = fold_canonical_dedup_key(&log);
                let projected_ids: Vec<String> = folded
                    .projected_ops
                    .iter()
                    .map(|e| e.op_id.clone())
                    .collect();
                let snapshot = serde_json::to_string(&(projected_ids, folded.winners_by_dedup_key))
                    .expect("serialize projection");
                match &baseline_json {
                    None => baseline_json = Some(snapshot),
                    Some(expected) => assert_eq!(&snapshot, expected, "trial {trial} diverged"),
                }
            }
        }
    }

    /// `PROP-F2-02` (Monotone `(member, dispatch_epoch)` Semilattice Laws):
    /// Idempotency, commutativity, associativity, and arrival-order invariance of `QuorumMet`
    /// vs `QuorumImpossible` across random multi-epoch fault/retry histories (`INV-W7`).
    #[test]
    fn prop_f2_02_monotone_dispatch_epoch_semilattice_laws() {
        let mut rng = Lcg(0xF202_DEAD_BEEF_0002);
        let peers = [PeerId::from("peer-a"), PeerId::from("peer-b")];

        let mk_latch = |rng: &mut Lcg| -> BranchLatch {
            match rng.next_u64() % 4 {
                0 => BranchLatch::Pending,
                1 => {
                    let ts = 1 + (rng.next_u64() % 20);
                    let peer = peers[(rng.next_u64() as usize) % 2].clone();
                    BranchLatch::Settled {
                        outcome: BranchOutcome::Succeeded {
                            summary: Some(format!("ok-{ts}")),
                        },
                        settled_by_op_id: format!("{}:{ts}", peer.as_str()),
                        settled_lamport_ts: ts,
                        settled_author_peer: Some(peer),
                    }
                }
                _ => {
                    let ts = 1 + (rng.next_u64() % 20);
                    let peer = peers[(rng.next_u64() as usize) % 2].clone();
                    BranchLatch::Settled {
                        outcome: BranchOutcome::Faulted {
                            class: FaultClass::ToolSubprocessWedged,
                            summary: format!("fault-{ts}"),
                            fault_epoch: 1,
                        },
                        settled_by_op_id: format!("{}:{ts}", peer.as_str()),
                        settled_lamport_ts: ts,
                        settled_author_peer: Some(peer),
                    }
                }
            }
        };

        for _ in 0..500 {
            let a = mk_latch(&mut rng);
            let b = mk_latch(&mut rng);
            let c = mk_latch(&mut rng);
            // Idempotency
            assert_eq!(a.join(&a), a);
            // Commutativity
            assert_eq!(a.join(&b), b.join(&a));
            // Associativity
            assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
        }

        // Multi-epoch quorum arrival-order invariance.
        for trial in 0..200u64 {
            let mut branches = BTreeSet::new();
            for m in 0..4 {
                branches.insert(BranchKey::Child {
                    member: format!("w{m}"),
                    dispatch_epoch: 1,
                });
            }
            let predicate = JoinPredicate::Quorum {
                branches: branches.clone(),
                min_succeeded: 3,
            };
            // Generate events spanning epoch 1 and epoch 2 (retry) for the same member names.
            let mut events: Vec<(BranchKey, BranchLatch)> = Vec::new();
            for m in 0..4 {
                let succeeds_e1 = rng.next_u64().is_multiple_of(2);
                let ts = 1 + (rng.next_u64() % 50);
                let peer = peers[(rng.next_u64() as usize) % 2].clone();
                events.push((
                    BranchKey::Child {
                        member: format!("w{m}"),
                        dispatch_epoch: 1,
                    },
                    BranchLatch::Settled {
                        outcome: if succeeds_e1 {
                            BranchOutcome::Succeeded { summary: None }
                        } else {
                            BranchOutcome::Faulted {
                                class: FaultClass::ProviderStreamDropped,
                                summary: "err".to_owned(),
                                fault_epoch: 1,
                            }
                        },
                        settled_by_op_id: format!("{}:{ts}", peer.as_str()),
                        settled_lamport_ts: ts,
                        settled_author_peer: Some(peer.clone()),
                    },
                ));
                // Epoch 2 opposite outcome must NEVER contaminate epoch 1 barrier!
                events.push((
                    BranchKey::Child {
                        member: format!("w{m}"),
                        dispatch_epoch: 2,
                    },
                    BranchLatch::Settled {
                        outcome: if !succeeds_e1 {
                            BranchOutcome::Succeeded { summary: None }
                        } else {
                            BranchOutcome::Faulted {
                                class: FaultClass::ToolOomKilled,
                                summary: "oom".to_owned(),
                                fault_epoch: 2,
                            }
                        },
                        settled_by_op_id: format!("{}:{}", peer.as_str(), ts + 100),
                        settled_lamport_ts: ts + 100,
                        settled_author_peer: Some(peer),
                    },
                ));
            }

            let mut baseline: Option<BarrierEvaluation> = None;
            let no_cards = BTreeSet::new();
            for _ in 0..10 {
                let mut perm = events.clone();
                rng.shuffle(&mut perm);
                let mut latches: BTreeMap<BranchKey, BranchLatch> = BTreeMap::new();
                for (k, l) in perm {
                    if !predicate.covers(&k) {
                        continue;
                    }
                    let cur = latches.entry(k).or_insert(BranchLatch::Pending);
                    *cur = cur.join(&l);
                }
                let eval = predicate.evaluate(&latches, &no_cards);
                match &baseline {
                    None => baseline = Some(eval),
                    Some(exp) => assert_eq!(&eval, exp, "trial {trial} quorum eval diverged"),
                }
            }
        }
    }

    #[test]
    fn mf2_deadlock_disarm_fails_closed_without_lease_and_respects_highest_epoch() {
        use crate::bus::{ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind, SignatureSigner};
        use epsilon_proto::{CausalClock, PeerId, ScopeId, SessionId, WaitReason};

        struct DummySigner;
        impl SignatureSigner for DummySigner {
            fn public_key_hex(&self) -> String {
                "00".repeat(32)
            }
            fn sign(&self, _payload: &[u8]) -> String {
                "sig".to_owned()
            }
        }

        let scope = ScopeId::from("scope-mf2");
        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");
        let mut log = ScopeSyncLog::new(scope.clone());

        let arm_env = log.create_signed_author_envelope(
            peer_a.clone(),
            10,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: Some("sub:sub-1:arm".to_owned()),
                action: SubscriptionSyncOp::Arm {
                    subscription_id: "sub-1".to_owned(),
                    owner_session_id: SessionId::from("sess-coord"),
                    owner_member: Some("coord".to_owned()),
                    wait_reason: WaitReason::Children,
                    predicate: JoinPredicate::AnyOf {
                        branches: BTreeSet::from([BranchKey::Child {
                            member: "w1".to_owned(),
                            dispatch_epoch: 1,
                        }]),
                    },
                    armed_snapshot: CausalSnapshot::default(),
                    initial_latches: BTreeMap::new(),
                    human_card_ids: BTreeSet::new(),
                    expires_at_ms: None,
                    once: true,
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(arm_env).unwrap();

        // 1. Disarm(DeadlockBroken) with NO LeaseGrant MUST fail closed!
        let rogue_disarm = log.create_signed_author_envelope(
            peer_a.clone(),
            20,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: Some("deadlock_break:sub-1:no-lease".to_owned()),
                action: SubscriptionSyncOp::Disarm {
                    subscription_id: "sub-1".to_owned(),
                    reason: DisarmReason::DeadlockBroken,
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(rogue_disarm).unwrap();
        let proj = project_barriers_and_wakes(&log);
        assert_eq!(proj.rejected_non_lease_deadlock_disarms, 1);
        assert!(proj.barriers["sub-1"].status.is_armed());

        // 2. Lamport epoch inversion: epoch 2 (holder=peer_b, ts=5) AND epoch 1 (holder=peer_a, ts=50).
        let mut clock_b = CausalClock::default();
        clock_b.entries.insert(peer_b.clone(), 1);
        let grant_e2 = ScopeSyncEnvelope {
            op_id: "peer-b:1".to_owned(),
            scope_id: scope.clone(),
            swarm_id: None,
            author_peer: peer_b.clone(),
            lamport_ts: 5,
            clock: clock_b,
            created_at_ms: 100,
            signature_hex: "sig".to_owned(),
            kind: ScopeSyncOpKind::LeaseGrant {
                epoch: 2,
                holder_peer: peer_b.clone(),
                ttl_ms: 60_000,
                break_glass_root_ca: false,
            },
        };
        let mut clock_a = CausalClock::default();
        clock_a.entries.insert(peer_a.clone(), 3);
        let grant_e1_high_ts = ScopeSyncEnvelope {
            op_id: "peer-a:3".to_owned(),
            scope_id: scope.clone(),
            swarm_id: None,
            author_peer: peer_a.clone(),
            lamport_ts: 50,
            clock: clock_a,
            created_at_ms: 50,
            signature_hex: "sig".to_owned(),
            kind: ScopeSyncOpKind::LeaseGrant {
                epoch: 1,
                holder_peer: peer_a.clone(),
                ttl_ms: 60_000,
                break_glass_root_ca: false,
            },
        };
        log.apply_verified_local_envelope(grant_e2).unwrap();
        log.apply_verified_local_envelope(grant_e1_high_ts).unwrap();

        // Stale epoch-1 holder peer_a's DeadlockBroken at ts=60 MUST be rejected!
        let mut clock_a2 = CausalClock::default();
        clock_a2.entries.insert(peer_a.clone(), 4);
        let stale_disarm = ScopeSyncEnvelope {
            op_id: "peer-a:4".to_owned(),
            scope_id: scope.clone(),
            swarm_id: None,
            author_peer: peer_a,
            lamport_ts: 60,
            clock: clock_a2,
            created_at_ms: 60,
            signature_hex: "sig".to_owned(),
            kind: ScopeSyncOpKind::SubscriptionOp {
                dedup_key: Some("deadlock_break:sub-1:stale-e1".to_owned()),
                action: SubscriptionSyncOp::Disarm {
                    subscription_id: "sub-1".to_owned(),
                    reason: DisarmReason::DeadlockBroken,
                },
            },
        };
        log.apply_verified_local_envelope(stale_disarm).unwrap();
        let proj2 = project_barriers_and_wakes(&log);
        assert_eq!(proj2.rejected_non_lease_deadlock_disarms, 2);
        assert!(proj2.barriers["sub-1"].status.is_armed());

        // Authorized epoch-2 holder peer_b's DeadlockBroken MUST succeed!
        let mut clock_b2 = CausalClock::default();
        clock_b2.entries.insert(peer_b.clone(), 2);
        let valid_disarm = ScopeSyncEnvelope {
            op_id: "peer-b:2".to_owned(),
            scope_id: scope,
            swarm_id: None,
            author_peer: peer_b,
            lamport_ts: 70,
            clock: clock_b2,
            created_at_ms: 70,
            signature_hex: "sig".to_owned(),
            kind: ScopeSyncOpKind::SubscriptionOp {
                dedup_key: Some("deadlock_break:sub-1:valid-e2".to_owned()),
                action: SubscriptionSyncOp::Disarm {
                    subscription_id: "sub-1".to_owned(),
                    reason: DisarmReason::DeadlockBroken,
                },
            },
        };
        log.apply_verified_local_envelope(valid_disarm).unwrap();
        let proj3 = project_barriers_and_wakes(&log);
        assert_eq!(
            proj3.barriers["sub-1"].status,
            BarrierStatus::Disarmed {
                reason: DisarmReason::DeadlockBroken
            }
        );
    }

    #[test]
    fn mf3_suspend_by_steer_retains_causal_board_event_latches() {
        use crate::bus::{ScopeSyncLog, ScopeSyncOpKind, SignatureSigner};
        use epsilon_proto::{
            AgentDisposition, BoardEventKind, PeerId, ScopeId, SessionId, WaitReason,
        };

        struct DummySigner;
        impl SignatureSigner for DummySigner {
            fn public_key_hex(&self) -> String {
                "00".repeat(32)
            }
            fn sign(&self, _payload: &[u8]) -> String {
                "sig".to_owned()
            }
        }

        let peer_a = PeerId::from("peer-a");
        let mut log = ScopeSyncLog::new(ScopeId::from("scope-mf3"));
        let b1 = BranchKey::Child {
            member: "w1".to_owned(),
            dispatch_epoch: 1,
        };
        let b2 = BranchKey::Child {
            member: "w2".to_owned(),
            dispatch_epoch: 1,
        };

        let arm = log.create_signed_author_envelope(
            peer_a.clone(),
            10,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: None,
                action: SubscriptionSyncOp::Arm {
                    subscription_id: "sub-steer".to_owned(),
                    owner_session_id: SessionId::from("sess-coord"),
                    owner_member: Some("coord".to_owned()),
                    wait_reason: WaitReason::Children,
                    predicate: JoinPredicate::AllOf {
                        branches: BTreeSet::from([b1.clone(), b2]),
                        policy: PartialFailurePolicy::WaitAllSettled,
                    },
                    armed_snapshot: CausalSnapshot::default(),
                    initial_latches: BTreeMap::new(),
                    human_card_ids: BTreeSet::new(),
                    expires_at_ms: None,
                    once: true,
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(arm).unwrap();

        let ev_w1 = log.create_signed_author_envelope(
            peer_a.clone(),
            20,
            ScopeSyncOpKind::BoardEvent {
                dedup_key: None,
                event: ScopeBoardEventPayload {
                    kind: BoardEventKind::MemberStateChanged,
                    member: Some("w1".to_owned()),
                    dispatch_epoch: 1,
                    disposition: Some(AgentDisposition::Idle {
                        summary: Some("w1 done".to_owned()),
                        implicit: false,
                    }),
                    fault_epoch: 0,
                    branch_key: None,
                    branch_outcome: None,
                    summary: None,
                    metadata: BTreeMap::new(),
                    provenance: Default::default(),
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(ev_w1).unwrap();

        let suspend = log.create_signed_author_envelope(
            peer_a,
            30,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: None,
                action: SubscriptionSyncOp::SuspendBySteer {
                    subscription_id: "sub-steer".to_owned(),
                    suspended_at_ms: 30,
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(suspend).unwrap();

        let proj = project_barriers_and_wakes(&log);
        match &proj.barriers["sub-steer"].status {
            BarrierStatus::SuspendedBySteer {
                latched_snapshot, ..
            } => {
                assert!(
                    latched_snapshot.contains_key(&b1),
                    "MF-3: settled BoardEvent branch w1 must be preserved in latched_snapshot"
                );
                assert!(latched_snapshot[&b1].is_succeeded());
            }
            other => panic!("expected SuspendedBySteer, got {other:?}"),
        }
    }

    #[test]
    fn mf4_once_any_of_barrier_never_double_wakes_when_second_branch_settles_after_failover() {
        use crate::bus::{ActiveWriterLease, ScopeSyncLog, ScopeSyncOpKind, SignatureSigner};
        use epsilon_proto::{
            AgentDisposition, BoardEventKind, EntryId, PeerId, ScopeId, SessionId,
            SystemNoticeKind, WaitReason,
        };

        struct DummySigner;
        impl SignatureSigner for DummySigner {
            fn public_key_hex(&self) -> String {
                "00".repeat(32)
            }
            fn sign(&self, _payload: &[u8]) -> String {
                "sig".to_owned()
            }
        }

        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");
        let owner_sid = SessionId::from("sess-coord");
        let mut log = ScopeSyncLog::new(ScopeId::from("scope-mf4"));
        let b1 = BranchKey::Child {
            member: "w1".to_owned(),
            dispatch_epoch: 1,
        };
        let b2 = BranchKey::Child {
            member: "w2".to_owned(),
            dispatch_epoch: 1,
        };

        let arm = log.create_signed_author_envelope(
            peer_a.clone(),
            10,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: None,
                action: SubscriptionSyncOp::Arm {
                    subscription_id: "sub-any".to_owned(),
                    owner_session_id: owner_sid.clone(),
                    owner_member: Some("coord".to_owned()),
                    wait_reason: WaitReason::Children,
                    predicate: JoinPredicate::AnyOf {
                        branches: BTreeSet::from([b1, b2]),
                    },
                    armed_snapshot: CausalSnapshot::default(),
                    initial_latches: BTreeMap::new(),
                    human_card_ids: BTreeSet::new(),
                    expires_at_ms: None,
                    once: true,
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(arm).unwrap();

        let ev1 = log.create_signed_author_envelope(
            peer_a.clone(),
            20,
            ScopeSyncOpKind::BoardEvent {
                dedup_key: None,
                event: ScopeBoardEventPayload {
                    kind: BoardEventKind::MemberStateChanged,
                    member: Some("w1".to_owned()),
                    dispatch_epoch: 1,
                    disposition: Some(AgentDisposition::Idle {
                        summary: Some("w1 ok".to_owned()),
                        implicit: false,
                    }),
                    fault_epoch: 0,
                    branch_key: None,
                    branch_outcome: None,
                    summary: None,
                    metadata: BTreeMap::new(),
                    provenance: Default::default(),
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(ev1).unwrap();
        let proj1 = project_barriers_and_wakes(&log);
        assert_eq!(proj1.pending_wakes.len(), 1);
        let wake1_id = proj1.pending_wakes[0].wake_op_id.clone();

        let mut lease_a = ActiveWriterLease::new_default(1, peer_a.clone(), 10).unwrap();
        lease_a.mark_sync_ready();
        let res = commit_replicated_wake(
            &mut log,
            &lease_a,
            peer_a,
            &DummySigner,
            false,
            ReplicatedWakeCommitRequest {
                subscription_id: "sub-any".to_owned(),
                target_session_id: owner_sid.clone(),
                entry_id: EntryId::from("e-wake-1"),
                parent_entry_id: None,
                wake_op_id: wake1_id.clone(),
                notice_kind: SystemNoticeKind::SwarmMention,
                source: "barrier:sub-any".to_owned(),
                body: "w1 done".to_owned(),
                metadata: BTreeMap::new(),
                once: false,
                now_ms: 25,
            },
        )
        .unwrap();
        assert!(matches!(res, ReplicatedWakeCommitResult::Committed { .. }));

        let ev2 = log.create_signed_author_envelope(
            peer_b.clone(),
            30,
            ScopeSyncOpKind::BoardEvent {
                dedup_key: None,
                event: ScopeBoardEventPayload {
                    kind: BoardEventKind::MemberStateChanged,
                    member: Some("w2".to_owned()),
                    dispatch_epoch: 1,
                    disposition: Some(AgentDisposition::Idle {
                        summary: Some("w2 ok".to_owned()),
                        implicit: false,
                    }),
                    fault_epoch: 0,
                    branch_key: None,
                    branch_outcome: None,
                    summary: None,
                    metadata: BTreeMap::new(),
                    provenance: Default::default(),
                },
            },
            &DummySigner,
        );
        log.apply_verified_local_envelope(ev2).unwrap();

        let proj2 = project_barriers_and_wakes(&log);
        assert!(proj2.pending_wakes.is_empty());
        assert_eq!(
            proj2.barriers["sub-any"].status,
            BarrierStatus::Satisfied {
                wake_op_id: wake1_id
            }
        );

        let mut lease_b = ActiveWriterLease::new_default(2, peer_b.clone(), 30).unwrap();
        lease_b.mark_sync_ready();
        let res2 = commit_replicated_wake(
            &mut log,
            &lease_b,
            peer_b,
            &DummySigner,
            false,
            ReplicatedWakeCommitRequest {
                subscription_id: "sub-any".to_owned(),
                target_session_id: owner_sid,
                entry_id: EntryId::from("e-wake-2"),
                parent_entry_id: None,
                wake_op_id: "wake:sub-any:different-hash-after-b2".to_owned(),
                notice_kind: SystemNoticeKind::SwarmMention,
                source: "barrier:sub-any".to_owned(),
                body: "w2 done".to_owned(),
                metadata: BTreeMap::new(),
                once: true,
                now_ms: 35,
            },
        )
        .unwrap();
        assert_eq!(res2, ReplicatedWakeCommitResult::AlreadyCommitted);
    }

    #[test]
    fn mf5_all_of_blocked_branch_never_reports_all_succeeded() {
        use epsilon_proto::BlockReason;

        let b1 = BranchKey::Child {
            member: "w1".to_owned(),
            dispatch_epoch: 1,
        };
        let b2 = BranchKey::Child {
            member: "w2".to_owned(),
            dispatch_epoch: 1,
        };
        let mut latches = BTreeMap::new();
        latches.insert(
            b1.clone(),
            BranchLatch::Settled {
                outcome: BranchOutcome::Succeeded {
                    summary: Some("ok".to_owned()),
                },
                settled_by_op_id: "p:1".to_owned(),
                settled_lamport_ts: 1,
                settled_author_peer: None,
            },
        );
        latches.insert(
            b2.clone(),
            BranchLatch::Settled {
                outcome: BranchOutcome::Blocked {
                    reason: BlockReason::HumanApproval,
                },
                settled_by_op_id: "p:2".to_owned(),
                settled_lamport_ts: 2,
                settled_author_peer: None,
            },
        );

        let pred_wait_all = JoinPredicate::AllOf {
            branches: BTreeSet::from([b1.clone(), b2.clone()]),
            policy: PartialFailurePolicy::WaitAllSettled,
        };
        match pred_wait_all.evaluate(&latches, &BTreeSet::new()) {
            BarrierEvaluation::Ready {
                outcome: BarrierOutcome::PartialFailure { failed, .. },
            } => {
                assert!(failed.contains_key(&b2));
                assert!(!failed.contains_key(&b1));
            }
            other => panic!(
                "MF-5: WaitAllSettled with Blocked branch must return PartialFailure, got {other:?}"
            ),
        }

        let pred_fail_fast = JoinPredicate::AllOf {
            branches: BTreeSet::from([b1, b2.clone()]),
            policy: PartialFailurePolicy::FailFast,
        };
        match pred_fail_fast.evaluate(&latches, &BTreeSet::new()) {
            BarrierEvaluation::Ready {
                outcome: BarrierOutcome::FailFastTriggered { trigger_branch, .. },
            } => {
                assert_eq!(trigger_branch, b2);
            }
            other => panic!(
                "MF-5: FailFast with Blocked branch must trigger FailFastTriggered, got {other:?}"
            ),
        }
    }
}
