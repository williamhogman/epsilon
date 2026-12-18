//! Join-aware Wait-For Graph (WFG) using the Bracha-Toueg (1987) Iterated Sink-Elimination
//! Fixpoint (`O(V + E)`), fail-closed online wait admission, and lease-gated deterministic
//! victim selection (Proposed ADR 0026 §2.5 + Mandatory Red-Team Patches `F2-C5`, `F2-C6`,
//! `F2-C1`; `PR-01`, `PR-08`, `[D4]`).
//!
//! Design invariants:
//! - Strictly pure deterministic Rust: `BTreeMap` / `BTreeSet` / `VecDeque` only (ADR 0011),
//!   zero floats, zero `tokio`, zero wall-clock calls.
//! - **Patch `F2-C5`**: Uses Bracha-Toueg sink-elimination fixpoint (NOT Tarjan SCC!), which is
//!   mathematically sound and complete for arbitrary mixed `All` / `Any` / `Quorum { needed }` /
//!   `Sink` wait-for graphs.
//! - **Patch `F2-C6`**: Victim selection requires `LeaseAuthority::is_active_writer_lease_holder == true`
//!   (refuses fail-closed on non-lease peers to prevent split-brain multi-victim kills).
//! - **Patch `F2-C1`**: Emitted `DeadlockBreakDecision` ALWAYS assigns a strictly unique author
//!   `op_id = format!("{author_peer}:{author_seq}")` (NEVER a cross-peer deterministic `op_id`
//!   such as `"deadlock_break:..."`) paired with a separate typed payload `dedup_key: String`
//!   for deterministic projection-time folding without `ScopeSyncLog` equivocation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use epsilon_proto::{PeerId, ScopeId, SessionId, TaskId, WaitReason};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bus::sha256_hex;
use crate::error::{CoreError, CoreResult};

/// Canonical member identity key within a Scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MemberKey {
    pub scope_id: ScopeId,
    pub member: String,
}

impl MemberKey {
    pub fn new(scope_id: impl Into<ScopeId>, member: impl Into<String>) -> Self {
        Self {
            scope_id: scope_id.into(),
            member: member.into(),
        }
    }
}

impl fmt::Display for MemberKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scope_id.as_str(), self.member)
    }
}

/// Canonical identifier for a Board Card node in the WFG.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CardId(pub String);

impl CardId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for CardId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for CardId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Display for CardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Out-degree-0 terminal sinks that are mathematically incapable of forming a deadlock cycle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SinkKind {
    /// `@user` human-addressed Approval / Question Card (even while snoozed).
    HumanCard { card_id: CardId },
    /// External webhook / CI / repository event sink.
    ExternalEvent { source: String, topic: String },
    /// Schedule timer or backoff cooldown sink.
    Timer { timer_id: String },
    /// Detached background bash task sink.
    BackgroundTask { task_id: TaskId },
}

/// Canonical node in the generalized join-aware Wait-For Graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "node_type", rename_all = "snake_case")]
pub enum WfgNode {
    Agent(MemberKey),
    Card(CardId),
    /// Out-degree-0 terminal sink; always unblocked in Bracha-Toueg sink elimination.
    Sink(SinkKind),
}

impl WfgNode {
    pub fn agent(scope_id: impl Into<ScopeId>, member: impl Into<String>) -> Self {
        Self::Agent(MemberKey::new(scope_id, member))
    }

    pub fn card(card_id: impl Into<CardId>) -> Self {
        Self::Card(card_id.into())
    }

    pub fn is_sink(&self) -> bool {
        matches!(self, Self::Sink(_))
    }

    pub fn is_agent(&self) -> bool {
        matches!(self, Self::Agent(_))
    }

    /// Canonical stable string key used in deterministic digests and payload `dedup_key`s.
    pub fn canonical_key(&self) -> String {
        match self {
            Self::Agent(key) => format!("agent:{}:{}", key.scope_id.as_str(), key.member),
            Self::Card(card_id) => format!("card:{}", card_id.as_str()),
            Self::Sink(SinkKind::HumanCard { card_id }) => {
                format!("sink:human_card:{}", card_id.as_str())
            }
            Self::Sink(SinkKind::ExternalEvent { source, topic }) => {
                format!("sink:external_event:{source}:{topic}")
            }
            Self::Sink(SinkKind::Timer { timer_id }) => format!("sink:timer:{timer_id}"),
            Self::Sink(SinkKind::BackgroundTask { task_id }) => {
                format!("sink:background_task:{}", task_id.as_str())
            }
        }
    }
}

/// Join requirement for a waiting WFG node (`Any == Quorum { needed: 1 }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum JoinCondition {
    /// AND-join: requires ALL distinct waited-on targets to become unblocked.
    All,
    /// K-of-N join (`Any == Quorum { needed: 1 }`): requires `needed` distinct waited-on targets
    /// to become unblocked (never clamped by `out_degree`; an impossible quorum where
    /// `needed > unique_targets.len()` fails closed as deadlocked).
    Quorum { needed: usize },
}

impl JoinCondition {
    /// Convenience constructor for `Any` (`Quorum { needed: 1 }`).
    pub const fn any() -> Self {
        Self::Quorum { needed: 1 }
    }

    /// Required number of satisfied distinct targets given `out_degree`.
    pub fn required_count(self, out_degree: usize) -> usize {
        match self {
            Self::All => out_degree,
            Self::Quorum { needed } => needed,
        }
    }
}

/// `[D35]`-safe victim selection rank (lowest broken first, `#7 §2.2 #2`, `F2-C6`).
///
/// Breaking a deadlock NEVER kills processes or touches worktrees; it ONLY disarms one waiting
/// subscription and wakes the waiter + LCA parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VictimRank {
    SiblingHandoff = 0,
    AgentTargetedCard = 1,
    Compound = 2,
    ExplicitChild = 3,
}

/// Semantic class of a wait edge (governs deterministic victim-selection preference).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitEdgeKind {
    ExplicitChild,
    SiblingHandoff,
    AgentTargetedCard,
    ParentChild,
    Compound,
}

impl WaitEdgeKind {
    /// Canonical [`VictimRank`] (lowest value = broken first).
    pub const fn victim_rank(self) -> VictimRank {
        match self {
            Self::SiblingHandoff => VictimRank::SiblingHandoff,
            Self::AgentTargetedCard => VictimRank::AgentTargetedCard,
            Self::Compound => VictimRank::Compound,
            Self::ExplicitChild | Self::ParentChild => VictimRank::ExplicitChild,
        }
    }

    /// Victim-selection preference tier: higher value means MORE preferred to break.
    ///
    /// Prefer breaking `SiblingHandoff` / `AgentTargetedCard` edges over `Compound` and
    /// structural `ExplicitChild` / `ParentChild` edges to preserve the agent tree hierarchy.
    pub const fn victim_break_priority(self) -> u8 {
        match self {
            Self::SiblingHandoff | Self::AgentTargetedCard => 3,
            Self::Compound => 2,
            Self::ExplicitChild | Self::ParentChild => 1,
        }
    }
}

/// Requirement record for one waiting node in the pure Bracha-Toueg P-out-of-Q fixpoint
/// (`#7 §2.1`, `F2-C5`, `F2-C6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitRequirement {
    pub subscription_id: String,
    pub wait_rank: VictimRank,
    pub armed_lamport_ts: u64,
    pub armed_author_peer: PeerId,
    /// `targets.len()` for `AllOf`, `k` for `Quorum { min_succeeded: k }`, `1` for `AnyOf`,
    /// pre-decremented by any branches already `Settled` in the subscription's monotone latches.
    pub remaining_needed: u32,
    /// Strictly the still-`Pending` dependency nodes.
    pub pending_targets: BTreeSet<WfgNode>,
}

/// Advisory cross-layer diagnostic edge surfaced by `daemon doctor` and counted by
/// `CoordinatorStallGuard` (`#7 §2.2 #3`, `F2-C6`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "diag_kind", rename_all = "snake_case")]
pub enum DiagnosticEdge {
    OsLockContention {
        waiter_session: SessionId,
        holder_session: SessionId,
        lock_path: String,
    },
}

/// Mandatory finite timeout policy for non-human waits (`SiblingHandoff`, `ExternalEvent`)
/// (`#7 §2.2 #3`, `F2-C6` Trace C; all values TBD, measure first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonHumanWaitTimeoutPolicy {
    /// Default finite timeout applied when caller omits `--timeout` (TBD, measure first).
    pub default_non_human_wait_timeout_ms: u64,
    /// Hard upper bound for non-human wait timeouts (TBD, measure first).
    pub max_non_human_wait_timeout_ms: u64,
}

impl Default for NonHumanWaitTimeoutPolicy {
    fn default() -> Self {
        Self {
            default_non_human_wait_timeout_ms: 15 * 60 * 1000,
            max_non_human_wait_timeout_ms: 60 * 60 * 1000,
        }
    }
}

/// Validate or fill mandatory finite `expires_at_ms` for non-human waits (`SiblingHandoff` /
/// `ExternalEvent`, `#7 §2.2 #3`, `F2-C6` Trace C).
///
/// - Rejects fail-closed (`CoreError::InvalidEntry`) if caller explicitly passes `no_timeout == true`
///   for `SiblingHandoff` / `ExternalEvent`, OR if `expires_at_ms` is in the past (`<= now_ms`), OR
///   if `expires_at_ms - now_ms > policy.max_non_human_wait_timeout_ms`.
/// - When caller omits `expires_at_ms` (and `explicit_no_timeout == false`), fills
///   `Some(now_ms + policy.default_non_human_wait_timeout_ms)` — NEVER unbounded!
pub fn validate_non_human_wait_timeout(
    reason: &WaitReason,
    expires_at_ms: Option<u64>,
    now_ms: u64,
    explicit_no_timeout: bool,
    policy: &NonHumanWaitTimeoutPolicy,
) -> CoreResult<Option<u64>> {
    let requires_finite = matches!(
        reason,
        WaitReason::SiblingHandoff | WaitReason::ExternalEvent
    );
    if !requires_finite {
        return Ok(expires_at_ms);
    }
    if explicit_no_timeout {
        return Err(CoreError::InvalidEntry(format!(
            "non-human wait '{reason:?}' requires a finite expires_at_ms; --no-timeout is forbidden (F2-C6)"
        )));
    }
    match expires_at_ms {
        None => {
            if policy.default_non_human_wait_timeout_ms == 0
                || policy.default_non_human_wait_timeout_ms > policy.max_non_human_wait_timeout_ms
            {
                return Err(CoreError::InvalidEntry(
                    "invalid NonHumanWaitTimeoutPolicy: default must be in 1..=max".to_owned(),
                ));
            }
            Ok(Some(
                now_ms.saturating_add(policy.default_non_human_wait_timeout_ms),
            ))
        }
        Some(exp) => {
            if exp <= now_ms {
                return Err(CoreError::InvalidEntry(format!(
                    "non-human wait expires_at_ms ({exp}) must be strictly greater than now_ms ({now_ms})"
                )));
            }
            let delta = exp.saturating_sub(now_ms);
            if delta > policy.max_non_human_wait_timeout_ms {
                return Err(CoreError::InvalidEntry(format!(
                    "non-human wait timeout ({delta}ms) exceeds max_non_human_wait_timeout_ms ({}ms) (F2-C6)",
                    policy.max_non_human_wait_timeout_ms
                )));
            }
            Ok(Some(exp))
        }
    }
}

/// Pure, deterministic, O(V + E) **Bracha-Toueg (1987) P-out-of-Q sink-elimination fixpoint**
/// (`#7 §2.1`, `F2-C5`).
///
/// Necessary and sufficient for arbitrary mixed `AllOf` / `Quorum(k, n)` / `AnyOf` / `Sink` graphs:
/// - `satisfiable` starts with every node that has NO unsatisfied `WaitRequirement`
///   (all `Working` / `Idle` agents and all `WfgNode::Sink` nodes).
/// - Each popped satisfiable node `v` decrements `remaining_needed[u]` for every waiter `u -> v`.
/// - When `remaining_needed[u]` reaches `0`, `u` becomes satisfiable and enters the worklist.
/// - At fixpoint, `deadlocked = waiting_nodes \ satisfiable`.
pub fn detect_deadlocked_nodes(
    all_nodes: &BTreeSet<WfgNode>,
    wait_reqs: &BTreeMap<WfgNode, WaitRequirement>,
) -> BTreeSet<WfgNode> {
    let mut remaining: BTreeMap<WfgNode, u32> = BTreeMap::new();
    let mut reverse_adj: BTreeMap<WfgNode, BTreeSet<WfgNode>> = BTreeMap::new();
    let mut satisfiable: BTreeSet<WfgNode> = BTreeSet::new();
    let mut worklist: VecDeque<WfgNode> = VecDeque::new();

    for (waiter, req) in wait_reqs {
        if waiter.is_sink() || req.remaining_needed == 0 {
            if satisfiable.insert(waiter.clone()) {
                worklist.push_back(waiter.clone());
            }
        } else {
            remaining.insert(waiter.clone(), req.remaining_needed);
            for target in &req.pending_targets {
                reverse_adj
                    .entry(target.clone())
                    .or_default()
                    .insert(waiter.clone());
            }
        }
    }

    for node in all_nodes {
        if (node.is_sink() || !wait_reqs.contains_key(node)) && satisfiable.insert(node.clone()) {
            worklist.push_back(node.clone());
        }
    }
    for req in wait_reqs.values() {
        for target in &req.pending_targets {
            if (target.is_sink() || !wait_reqs.contains_key(target))
                && satisfiable.insert(target.clone())
            {
                worklist.push_back(target.clone());
            }
        }
    }

    while let Some(v) = worklist.pop_front() {
        if let Some(waiters) = reverse_adj.get(&v) {
            for u in waiters {
                if let Some(rem) = remaining.get_mut(u)
                    && *rem > 0
                {
                    *rem -= 1;
                    if *rem == 0 && satisfiable.insert(u.clone()) {
                        worklist.push_back(u.clone());
                    }
                }
            }
        }
    }

    wait_reqs
        .keys()
        .filter(|u| !satisfiable.contains(*u))
        .cloned()
        .collect()
}

/// Deterministic victim selected from [`WaitRequirement`]s by the single `ActiveWriterLease`
/// holder after `SyncPendingHold` clears (`#7 §2.2`, `F2-C6`, `F2-C1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementVictimDecision {
    /// Strictly unique author `op_id = "{author_peer}:{author_seq}"` (`F2-C1`).
    pub op_id: String,
    /// Projection-folded semantic `dedup_key` (`F2-C1`).
    pub dedup_key: String,
    pub victim_node: WfgNode,
    pub subscription_id: String,
    pub wait_rank: VictimRank,
    pub deadlocked_nodes: BTreeSet<WfgNode>,
}

/// Select the deterministic `[D35]`-safe deadlock victim among `deadlocked` minimizing `wait_rank`,
/// tie-breaking by maximum `(armed_lamport_ts, armed_author_peer, subscription_id)` (`#7 §2.2`).
///
/// Fails closed if caller is NOT the `ActiveWriterLease` holder OR if `SyncPendingHold` has not
/// cleared (`F2-C6`).
pub fn select_deadlock_victim_from_reqs(
    deadlocked: &BTreeSet<WfgNode>,
    wait_reqs: &BTreeMap<WfgNode, WaitRequirement>,
    authority: &LeaseAuthority,
    sync_pending_hold_cleared: bool,
) -> Result<RequirementVictimDecision, VictimSelectionError> {
    if !authority.is_active_writer_lease_holder {
        return Err(VictimSelectionError::NotActiveWriterLeaseHolder);
    }
    if !sync_pending_hold_cleared {
        return Err(VictimSelectionError::SyncPendingHoldActive);
    }
    if authority.author_peer.trim().is_empty() {
        return Err(VictimSelectionError::InvalidAuthorPeer);
    }
    if deadlocked.is_empty() {
        return Err(VictimSelectionError::NoDeadlock);
    }

    // Prefer Agent waiters over intermediary Card waiters, minimize `wait_rank` (lowest broken
    // first), and tie-break by MAXIMUM `(armed_lamport_ts, armed_author_peer, subscription_id)`
    // so the most recently armed edge yields first (`#7 §2.2 #2`).
    let (victim_node, victim_req) = deadlocked
        .iter()
        .filter_map(|node| wait_reqs.get(node).map(|req| (node, req)))
        .min_by(|(node_a, req_a), (node_b, req_b)| {
            let rank_a = (
                !node_a.is_agent(),
                req_a.wait_rank,
                std::cmp::Reverse(req_a.armed_lamport_ts),
                std::cmp::Reverse(req_a.armed_author_peer.as_str()),
                std::cmp::Reverse(req_a.subscription_id.as_str()),
                node_a,
            );
            let rank_b = (
                !node_b.is_agent(),
                req_b.wait_rank,
                std::cmp::Reverse(req_b.armed_lamport_ts),
                std::cmp::Reverse(req_b.armed_author_peer.as_str()),
                std::cmp::Reverse(req_b.subscription_id.as_str()),
                node_b,
            );
            rank_a.cmp(&rank_b)
        })
        .ok_or(VictimSelectionError::NoBreakableEdge)?;

    let mut digest_payload = String::new();
    for node in deadlocked {
        digest_payload.push_str(&node.canonical_key());
        digest_payload.push('\n');
    }
    let digest = sha256_hex(digest_payload.as_bytes());
    let op_id = format!("{}:{}", authority.author_peer, authority.author_seq);
    let dedup_key = format!(
        "deadlock_break:{}:{}",
        &digest[..16],
        victim_req.subscription_id
    );

    Ok(RequirementVictimDecision {
        op_id,
        dedup_key,
        victim_node: victim_node.clone(),
        subscription_id: victim_req.subscription_id.clone(),
        wait_rank: victim_req.wait_rank,
        deadlocked_nodes: deadlocked.clone(),
    })
}

/// Iterative post-merge / post-failover deadlock sweep run strictly on the Scope's single
/// `ActiveWriterLease` holder AFTER `SyncPendingHold` clears (`#7 §2.2 #1`, `F2-C6`).
///
/// Mutates `wait_reqs` by removing each disarmed victim until `detect_deadlocked_nodes` converges
/// to `∅` (`INV-W4`), assigning monotonically increasing `author_seq` values so every emitted
/// `op_id = "{author_peer}:{seq}"` is strictly author-unique (`F2-C1`).
pub fn sweep_deadlocks_until_free(
    all_nodes: &BTreeSet<WfgNode>,
    wait_reqs: &mut BTreeMap<WfgNode, WaitRequirement>,
    authority: &LeaseAuthority,
    sync_pending_hold_cleared: bool,
) -> Result<Vec<RequirementVictimDecision>, VictimSelectionError> {
    if !authority.is_active_writer_lease_holder {
        return Err(VictimSelectionError::NotActiveWriterLeaseHolder);
    }
    if !sync_pending_hold_cleared {
        return Err(VictimSelectionError::SyncPendingHoldActive);
    }
    if authority.author_peer.trim().is_empty() {
        return Err(VictimSelectionError::InvalidAuthorPeer);
    }

    let mut decisions = Vec::new();
    let mut seq = authority.author_seq;
    loop {
        let deadlocked = detect_deadlocked_nodes(all_nodes, wait_reqs);
        if deadlocked.is_empty() {
            break;
        }
        let step_auth = LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: authority.author_peer.clone(),
            author_seq: seq,
        };
        let decision = select_deadlock_victim_from_reqs(&deadlocked, wait_reqs, &step_auth, true)?;
        wait_reqs.remove(&decision.victim_node);
        decisions.push(decision);
        seq = seq.saturating_add(1);
    }
    Ok(decisions)
}

/// Directed wait edge `waiter -> target` carrying causal ordering metadata for deterministic
/// tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WfgEdge {
    pub target: WfgNode,
    pub kind: WaitEdgeKind,
    pub lamport_ts: u64,
    pub origin_peer: String,
    pub op_id: String,
}

/// Current execution/wait state of a WFG node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WfgNodeState {
    /// Not waiting (`Working`, `Idle`, resolved Card, or `Sink`): immediately unblocked.
    Active,
    /// Waiting on `edges` subject to `join`.
    Waiting {
        join: JoinCondition,
        edges: Vec<WfgEdge>,
    },
}

/// Result of running Bracha-Toueg iterated sink-elimination fixpoint on a `WaitForGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlockAnalysis {
    /// Exact mathematically deadlocked set of waiting nodes (empty iff deadlock-free).
    pub deadlocked_nodes: BTreeSet<WfgNode>,
    /// Nodes proven unblocked by iterated sink elimination.
    pub unblocked_nodes: BTreeSet<WfgNode>,
    /// Edges `(waiter, edge)` inside the deadlocked subgraph (`waiter` and `edge.target` both deadlocked).
    pub deadlocked_edges: Vec<(WfgNode, WfgEdge)>,
    /// Deterministic SHA-256 hex digest over sorted `deadlocked_nodes` and `deadlocked_edges`.
    pub deadlock_digest: String,
}

impl DeadlockAnalysis {
    pub fn has_deadlock(&self) -> bool {
        !self.deadlocked_nodes.is_empty()
    }

    /// Convert a deadlocked analysis into a fail-closed `CoreError::InvalidState`.
    pub fn into_core_error(&self) -> CoreError {
        let nodes: Vec<String> = self
            .deadlocked_nodes
            .iter()
            .map(WfgNode::canonical_key)
            .collect();
        CoreError::InvalidState(format!(
            "deadlock detected across {} node(s): [{}] (digest={})",
            nodes.len(),
            nodes.join(", "),
            self.deadlock_digest
        ))
    }
}

/// Explicit lease authority passed into victim selection (`F2-C6` + `F2-C1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseAuthority {
    /// MUST be `true` (caller holds the Scope's single `ActiveWriterLease`).
    pub is_active_writer_lease_holder: bool,
    /// Author peer ID used to generate strictly unique `op_id = "{author_peer}:{author_seq}"` (`F2-C1`).
    pub author_peer: String,
    /// Monotonic per-author sequence number for `op_id` (`F2-C1`).
    pub author_seq: u64,
}

/// Fail-closed error returned when refusing to emit a `DeadlockBreakDecision`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VictimSelectionError {
    #[error("refusing to break deadlock: caller does not hold ActiveWriterLease (F2-C6)")]
    NotActiveWriterLeaseHolder,

    #[error(
        "refusing to break deadlock: ActiveWriterLease SyncPendingHold has not cleared (F2-C6)"
    )]
    SyncPendingHoldActive,

    #[error("refusing to break deadlock: author_peer must not be empty (F2-C1)")]
    InvalidAuthorPeer,

    #[error("no deadlock present in wait-for graph")]
    NoDeadlock,

    #[error("deadlock contains no breakable wait edge")]
    NoBreakableEdge,
}

/// Deterministic deadlock-break action emitted strictly by the `ActiveWriterLease` holder
/// (`F2-C6`) with a unique author `op_id` and separate typed payload `dedup_key` (`F2-C1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlockBreakDecision {
    /// Strictly unique author operation ID: `"{author_peer}:{author_seq}"` (`F2-C1`).
    /// NEVER a cross-peer deterministic string like `"deadlock_break:..."`.
    pub op_id: String,
    /// Typed deterministic payload deduplication key folded at projection time (`F2-C1`).
    pub dedup_key: String,
    pub author_peer: String,
    pub author_seq: u64,
    pub victim_waiter: WfgNode,
    pub victim_edge: WfgEdge,
    pub deadlocked_nodes: BTreeSet<WfgNode>,
    pub deadlock_digest: String,
}

/// Generalized join-aware Wait-For Graph projected purely from canonical L2/L3 state (`PR-01`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitForGraph {
    nodes: BTreeMap<WfgNode, WfgNodeState>,
}

impl WaitForGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a node as `Active` (not waiting — e.g., `Working`/`Idle` agent, resolved Card, or `Sink`).
    pub fn set_active(&mut self, node: WfgNode) {
        self.nodes.insert(node, WfgNodeState::Active);
    }

    /// Mark a non-sink node as `Waiting` with `join` over `edges`.
    ///
    /// Out-degree-0 `Sink` nodes are always treated as `Active` regardless of caller input.
    pub fn set_waiting(&mut self, node: WfgNode, join: JoinCondition, edges: Vec<WfgEdge>) {
        if node.is_sink() {
            self.nodes.insert(node, WfgNodeState::Active);
            return;
        }
        self.nodes
            .insert(node, WfgNodeState::Waiting { join, edges });
    }

    /// Add one wait edge to `waiter` (setting/updating its `JoinCondition`).
    pub fn add_wait_edge(&mut self, waiter: WfgNode, join: JoinCondition, edge: WfgEdge) {
        if waiter.is_sink() {
            self.nodes.insert(waiter, WfgNodeState::Active);
            return;
        }
        match self.nodes.get_mut(&waiter) {
            Some(WfgNodeState::Waiting {
                join: existing_join,
                edges,
            }) => {
                *existing_join = join;
                edges.push(edge);
            }
            _ => {
                self.nodes.insert(
                    waiter,
                    WfgNodeState::Waiting {
                        join,
                        edges: vec![edge],
                    },
                );
            }
        }
    }

    pub fn node_state(&self, node: &WfgNode) -> Option<&WfgNodeState> {
        self.nodes.get(node)
    }

    pub fn nodes(&self) -> &BTreeMap<WfgNode, WfgNodeState> {
        &self.nodes
    }

    /// Run the **Bracha-Toueg (1987) Iterated Sink-Elimination Fixpoint (`O(V + E)`)** (`F2-C5`).
    ///
    /// Sound and complete for arbitrary mixed `All` / `Any` / `Quorum { needed }` / `Sink` graphs:
    /// 1. Seed `unblocked` worklist with all non-waiting nodes (`Active`, `Sink(*)`, or waiting
    ///    nodes with `required_count == 0`).
    /// 2. Build reverse adjacency `waiters_of[v]` over distinct targets `v` of every waiting node `u`.
    /// 3. Pop `v` from `unblocked`; for each `u` waiting on `v`, increment `satisfied_count[u]`;
    ///    once `satisfied_count[u] >= required_count[u]`, mark `u` unblocked and push onto worklist.
    /// 4. Every waiting node NOT marked unblocked when the worklist empties is in the exact
    ///    mathematically deadlocked set.
    pub fn analyze_deadlocks(&self) -> DeadlockAnalysis {
        let mut all_nodes: BTreeSet<WfgNode> = BTreeSet::new();
        for (node, state) in &self.nodes {
            all_nodes.insert(node.clone());
            if let WfgNodeState::Waiting { edges, .. } = state {
                for edge in edges {
                    all_nodes.insert(edge.target.clone());
                }
            }
        }

        let mut waiters_of: BTreeMap<WfgNode, BTreeSet<WfgNode>> = BTreeMap::new();
        let mut required: BTreeMap<WfgNode, usize> = BTreeMap::new();
        let mut waiting_nodes: BTreeSet<WfgNode> = BTreeSet::new();
        let mut unblocked: BTreeSet<WfgNode> = BTreeSet::new();
        let mut worklist: VecDeque<WfgNode> = VecDeque::new();

        for node in &all_nodes {
            if node.is_sink() {
                unblocked.insert(node.clone());
                worklist.push_back(node.clone());
                continue;
            }
            match self.nodes.get(node) {
                Some(WfgNodeState::Waiting { join, edges }) => {
                    let unique_targets: BTreeSet<WfgNode> =
                        edges.iter().map(|e| e.target.clone()).collect();
                    let req = join.required_count(unique_targets.len());
                    if req == 0 {
                        unblocked.insert(node.clone());
                        worklist.push_back(node.clone());
                    } else {
                        waiting_nodes.insert(node.clone());
                        required.insert(node.clone(), req);
                        for target in unique_targets {
                            waiters_of.entry(target).or_default().insert(node.clone());
                        }
                    }
                }
                Some(WfgNodeState::Active) | None => {
                    unblocked.insert(node.clone());
                    worklist.push_back(node.clone());
                }
            }
        }

        let mut satisfied_count: BTreeMap<WfgNode, usize> = BTreeMap::new();
        while let Some(v) = worklist.pop_front() {
            if let Some(waiters) = waiters_of.get(&v) {
                for u in waiters {
                    if unblocked.contains(u) {
                        continue;
                    }
                    let count = satisfied_count.entry(u.clone()).or_insert(0);
                    *count = count.saturating_add(1);
                    if let Some(&req) = required.get(u)
                        && *count >= req
                    {
                        unblocked.insert(u.clone());
                        worklist.push_back(u.clone());
                    }
                }
            }
        }

        let deadlocked_nodes: BTreeSet<WfgNode> = waiting_nodes
            .into_iter()
            .filter(|n| !unblocked.contains(n))
            .collect();

        let mut deadlocked_edges: Vec<(WfgNode, WfgEdge)> = Vec::new();
        for waiter in &deadlocked_nodes {
            if let Some(WfgNodeState::Waiting { edges, .. }) = self.nodes.get(waiter) {
                for edge in edges {
                    if deadlocked_nodes.contains(&edge.target) {
                        deadlocked_edges.push((waiter.clone(), edge.clone()));
                    }
                }
            }
        }
        deadlocked_edges.sort();

        let deadlock_digest = compute_deadlock_digest(&deadlocked_nodes, &deadlocked_edges);

        DeadlockAnalysis {
            deadlocked_nodes,
            unblocked_nodes: unblocked,
            deadlocked_edges,
            deadlock_digest,
        }
    }

    /// Online fail-closed admission check (`PR-08`): evaluates adding candidate wait edge(s) for
    /// `waiter` under `join` and rejects with `Err(DeadlockAnalysis)` if ANY node becomes deadlocked.
    pub fn check_wait_admission(
        &self,
        waiter: WfgNode,
        join: JoinCondition,
        candidate_edges: Vec<WfgEdge>,
    ) -> Result<(), DeadlockAnalysis> {
        let mut trial = self.clone();
        trial.set_waiting(waiter, join, candidate_edges);
        let analysis = trial.analyze_deadlocks();
        if analysis.has_deadlock() {
            Err(analysis)
        } else {
            Ok(())
        }
    }

    /// Online fail-closed admission check returning `CoreResult<()>` (`CoreError::InvalidState` on
    /// deadlock).
    pub fn check_wait_admission_core(
        &self,
        waiter: WfgNode,
        join: JoinCondition,
        candidate_edges: Vec<WfgEdge>,
    ) -> CoreResult<()> {
        self.check_wait_admission(waiter, join, candidate_edges)
            .map_err(|analysis| analysis.into_core_error())
    }

    /// Lease-gated deterministic victim selection (`F2-C6` + `F2-C1`).
    ///
    /// - Refuses fail-closed (`NotActiveWriterLeaseHolder`) unless
    ///   `authority.is_active_writer_lease_holder == true` (`F2-C6`).
    /// - Ranks breakable edges deterministically:
    ///   1. Prefer `Agent`-originated wait edges over `Card` intermediary edges.
    ///   2. Prefer breaking `SiblingHandoff` / `AgentTargetedCard` over `ExplicitChild` / `ParentChild`.
    ///   3. Tie-break by highest `(lamport_ts, origin_peer, op_id)`.
    /// - Emits strictly unique author `op_id = format!("{author_peer}:{author_seq}")` paired with
    ///   separate typed payload `dedup_key` for projection-time folding (`F2-C1`).
    pub fn select_deadlock_victim(
        &self,
        authority: &LeaseAuthority,
    ) -> Result<DeadlockBreakDecision, VictimSelectionError> {
        if !authority.is_active_writer_lease_holder {
            return Err(VictimSelectionError::NotActiveWriterLeaseHolder);
        }
        if authority.author_peer.trim().is_empty() {
            return Err(VictimSelectionError::InvalidAuthorPeer);
        }

        let analysis = self.analyze_deadlocks();
        if !analysis.has_deadlock() {
            return Err(VictimSelectionError::NoDeadlock);
        }

        // Build adjacency over G[deadlocked_nodes] and restrict victim candidates strictly to
        // cycle edges (edges (u, e) where e.target can reach u inside G[deadlocked_nodes]) so a
        // bystander tail edge pointing into a cycle is never chosen over an actual cycle edge,
        // and pure impossible-quorum deadlocks without any cycle fail closed with NoBreakableEdge.
        let mut deadlocked_adj: BTreeMap<&WfgNode, BTreeSet<&WfgNode>> = BTreeMap::new();
        for (waiter, edge) in &analysis.deadlocked_edges {
            deadlocked_adj
                .entry(waiter)
                .or_default()
                .insert(&edge.target);
        }

        let (victim_waiter, victim_edge) = analysis
            .deadlocked_edges
            .iter()
            .filter(|(waiter, edge)| can_reach_in_subgraph(&deadlocked_adj, &edge.target, waiter))
            .max_by(|(w_a, e_a), (w_b, e_b)| {
                let key_a = (
                    w_a.is_agent(),
                    e_a.kind.victim_break_priority(),
                    e_a.lamport_ts,
                    e_a.origin_peer.as_str(),
                    e_a.op_id.as_str(),
                    w_a,
                    &e_a.target,
                );
                let key_b = (
                    w_b.is_agent(),
                    e_b.kind.victim_break_priority(),
                    e_b.lamport_ts,
                    e_b.origin_peer.as_str(),
                    e_b.op_id.as_str(),
                    w_b,
                    &e_b.target,
                );
                key_a.cmp(&key_b)
            })
            .cloned()
            .ok_or(VictimSelectionError::NoBreakableEdge)?;

        // F2-C1: op_id MUST be unique per author ("{author_peer}:{author_seq}"), NEVER a
        // cross-peer deterministic string! Deterministic idempotency lives strictly in `dedup_key`.
        let op_id = format!("{}:{}", authority.author_peer, authority.author_seq);
        let dedup_key = format!(
            "deadlock_break:{}:{}:{}",
            analysis.deadlock_digest,
            victim_waiter.canonical_key(),
            victim_edge.op_id
        );

        Ok(DeadlockBreakDecision {
            op_id,
            dedup_key,
            author_peer: authority.author_peer.clone(),
            author_seq: authority.author_seq,
            victim_waiter,
            victim_edge,
            deadlocked_nodes: analysis.deadlocked_nodes,
            deadlock_digest: analysis.deadlock_digest,
        })
    }
}

fn can_reach_in_subgraph(
    adj: &BTreeMap<&WfgNode, BTreeSet<&WfgNode>>,
    start: &WfgNode,
    goal: &WfgNode,
) -> bool {
    if start == goal {
        return true;
    }
    let mut visited: BTreeSet<&WfgNode> = BTreeSet::new();
    let mut queue: VecDeque<&WfgNode> = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(curr) = queue.pop_front() {
        if let Some(neighbors) = adj.get(curr) {
            for &next in neighbors {
                if next == goal {
                    return true;
                }
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    false
}

fn compute_deadlock_digest(
    deadlocked_nodes: &BTreeSet<WfgNode>,
    deadlocked_edges: &[(WfgNode, WfgEdge)],
) -> String {
    if deadlocked_nodes.is_empty() {
        return String::new();
    }
    let mut payload = String::new();
    for node in deadlocked_nodes {
        payload.push_str("N:");
        payload.push_str(&node.canonical_key());
        payload.push('\n');
    }
    for (waiter, edge) in deadlocked_edges {
        payload.push_str("E:");
        payload.push_str(&waiter.canonical_key());
        payload.push_str("->");
        payload.push_str(&edge.target.canonical_key());
        payload.push(':');
        payload.push_str(&edge.lamport_ts.to_string());
        payload.push(':');
        payload.push_str(&edge.origin_peer);
        payload.push(':');
        payload.push_str(&edge.op_id);
        payload.push('\n');
    }
    sha256_hex(payload.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(target: WfgNode, kind: WaitEdgeKind, lamport_ts: u64, peer: &str, op: &str) -> WfgEdge {
        WfgEdge {
            target,
            kind,
            lamport_ts,
            origin_peer: peer.to_owned(),
            op_id: op.to_owned(),
        }
    }

    #[test]
    fn f2_c5_counterexample_1_any_with_live_branch_is_not_deadlocked() {
        let a = WfgNode::agent("scope-1", "A");
        let b = WfgNode::agent("scope-1", "B");
        let c = WfgNode::agent("scope-1", "C");

        let mut g = WaitForGraph::new();
        g.set_waiting(
            a.clone(),
            JoinCondition::any(),
            vec![
                edge(b.clone(), WaitEdgeKind::SiblingHandoff, 1, "p1", "p1:1"),
                edge(c.clone(), WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2"),
            ],
        );
        g.set_waiting(
            b.clone(),
            JoinCondition::All,
            vec![edge(
                a.clone(),
                WaitEdgeKind::SiblingHandoff,
                3,
                "p1",
                "p1:3",
            )],
        );
        g.set_active(c);

        let analysis = g.analyze_deadlocks();
        assert!(!analysis.has_deadlock());
        assert!(analysis.deadlocked_nodes.is_empty());
    }

    #[test]
    fn f2_c5_counterexample_2_nested_deadlocked_branch_detects_exact_set() {
        let a = WfgNode::agent("scope-1", "A");
        let b = WfgNode::agent("scope-1", "B");
        let c = WfgNode::agent("scope-1", "C");
        let d = WfgNode::agent("scope-1", "D");
        let e = WfgNode::agent("scope-1", "E");

        let mut g = WaitForGraph::new();
        g.set_waiting(
            a.clone(),
            JoinCondition::any(),
            vec![
                edge(b.clone(), WaitEdgeKind::SiblingHandoff, 1, "p1", "p1:1"),
                edge(c.clone(), WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2"),
            ],
        );
        g.set_waiting(
            b.clone(),
            JoinCondition::All,
            vec![edge(
                a.clone(),
                WaitEdgeKind::SiblingHandoff,
                3,
                "p1",
                "p1:3",
            )],
        );
        g.set_waiting(
            c.clone(),
            JoinCondition::All,
            vec![
                edge(d.clone(), WaitEdgeKind::ExplicitChild, 4, "p1", "p1:4"),
                edge(e.clone(), WaitEdgeKind::ExplicitChild, 5, "p1", "p1:5"),
            ],
        );
        g.set_waiting(
            d.clone(),
            JoinCondition::All,
            vec![edge(c.clone(), WaitEdgeKind::ParentChild, 6, "p1", "p1:6")],
        );
        g.set_active(e.clone());

        let analysis = g.analyze_deadlocks();
        assert!(analysis.has_deadlock());
        assert_eq!(analysis.deadlocked_nodes, BTreeSet::from([a, b, c, d]));
        assert!(analysis.unblocked_nodes.contains(&e));
    }

    #[test]
    fn f2_c6_and_f2_c1_lease_guard_and_unique_author_op_id() {
        let a = WfgNode::agent("scope-1", "A");
        let b = WfgNode::agent("scope-1", "B");

        let mut g = WaitForGraph::new();
        g.set_waiting(
            a.clone(),
            JoinCondition::All,
            vec![edge(
                b.clone(),
                WaitEdgeKind::ExplicitChild,
                10,
                "peer-a",
                "peer-a:1",
            )],
        );
        g.set_waiting(
            b.clone(),
            JoinCondition::All,
            vec![edge(
                a.clone(),
                WaitEdgeKind::SiblingHandoff,
                5,
                "peer-b",
                "peer-b:1",
            )],
        );

        let non_holder = LeaseAuthority {
            is_active_writer_lease_holder: false,
            author_peer: "peer-a".to_owned(),
            author_seq: 42,
        };
        assert_eq!(
            g.select_deadlock_victim(&non_holder),
            Err(VictimSelectionError::NotActiveWriterLeaseHolder)
        );

        let holder = LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: "peer-a".to_owned(),
            author_seq: 42,
        };
        let decision = g.select_deadlock_victim(&holder).unwrap();
        assert_eq!(decision.victim_waiter, b);
        assert_eq!(decision.victim_edge.kind, WaitEdgeKind::SiblingHandoff);
        assert_eq!(decision.op_id, "peer-a:42");
        assert!(!decision.op_id.starts_with("deadlock_break:"));
        assert!(decision.dedup_key.starts_with("deadlock_break:"));
    }

    /// `PROP-F2-03` (Bracha-Toueg Soundness & Completeness Oracle):
    /// Generate 1,000 random mixed `AllOf`/`Quorum(k, n)`/`AnyOf`/`Sink` graphs (up to 16 nodes);
    /// compare `detect_deadlocked_nodes` against a brute-force finite-progress reachability oracle
    /// -> assert 100% exact set equality (`0` FP, `0` FN).
    #[test]
    fn prop_f2_03_bracha_toueg_soundness_and_completeness_oracle() {
        let mut seed: u64 = 0xF203_9999_AAAA_5555;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        for trial in 0..1_000u64 {
            let n = 2 + ((next_u64() % 15) as usize); // 2..=16 nodes
            let mut nodes_vec = Vec::with_capacity(n);
            for i in 0..n {
                if i == n - 1 && next_u64() % 2 == 0 {
                    nodes_vec.push(WfgNode::Sink(SinkKind::ExternalEvent {
                        source: "ci".to_owned(),
                        topic: format!("t{i}"),
                    }));
                } else {
                    nodes_vec.push(WfgNode::agent("scope-oracle", format!("n{i}")));
                }
            }
            let all_nodes: BTreeSet<WfgNode> = nodes_vec.iter().cloned().collect();
            let mut wait_reqs: BTreeMap<WfgNode, WaitRequirement> = BTreeMap::new();

            for (i, node) in nodes_vec.iter().enumerate() {
                if node.is_sink() || next_u64() % 4 == 0 {
                    continue; // Active / Working / Sink
                }
                let mut targets = BTreeSet::new();
                for (j, target) in nodes_vec.iter().enumerate() {
                    if i != j && next_u64() % 3 == 0 {
                        targets.insert(target.clone());
                    }
                }
                if targets.is_empty() {
                    continue;
                }
                let deg = targets.len() as u32;
                let remaining_needed = match next_u64() % 4 {
                    0 => deg,                           // AllOf
                    1 => 1,                             // AnyOf
                    2 => 1 + (next_u64() as u32 % deg), // Quorum(k, n)
                    _ => deg + 1,                       // Impossible Quorum (k > n)
                };
                wait_reqs.insert(
                    node.clone(),
                    WaitRequirement {
                        subscription_id: format!("sub-{trial}-{i}"),
                        wait_rank: VictimRank::ExplicitChild,
                        armed_lamport_ts: (i as u64) + 1,
                        armed_author_peer: PeerId::from("peer-a"),
                        remaining_needed,
                        pending_targets: targets,
                    },
                );
            }

            // Brute-force finite-progress reachability oracle (fixed-point induction over steps).
            let mut oracle_can_finish: BTreeSet<WfgNode> = all_nodes
                .iter()
                .filter(|u| u.is_sink() || !wait_reqs.contains_key(*u))
                .cloned()
                .collect();
            loop {
                let mut changed = false;
                for (waiter, req) in &wait_reqs {
                    if oracle_can_finish.contains(waiter) {
                        continue;
                    }
                    let satisfied = req
                        .pending_targets
                        .iter()
                        .filter(|t| oracle_can_finish.contains(*t))
                        .count() as u32;
                    if satisfied >= req.remaining_needed {
                        oracle_can_finish.insert(waiter.clone());
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
            let oracle_deadlocked: BTreeSet<WfgNode> = wait_reqs
                .keys()
                .filter(|u| !oracle_can_finish.contains(*u))
                .cloned()
                .collect();

            let actual = detect_deadlocked_nodes(&all_nodes, &wait_reqs);
            assert_eq!(
                actual, oracle_deadlocked,
                "trial {trial}: Bracha-Toueg fixpoint diverged from brute-force reachability oracle"
            );
        }
    }
}
