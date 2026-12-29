//! Unified Layer-2 `Agent` primitive and Layer-5 unified `Inbox` view projection types
//! (`[D73]`, `[D74]`, ADR 0020).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::health::FaultClass;
use crate::model::ModelConfig;
use crate::project::{DirenvMode, ProjectSlug, ReplicationScope};
use crate::scope::{ScopeId, ScopePolicy};
use crate::session::{SessionId, SessionState};
use crate::skill::{BootSkillSnapshot, CausalProvenance};
use crate::swarm::{MemberFaultCounters, MemberState, SwarmId, WorkspaceMode};

/// Unified agent node identifier (`AgentId == ScopeId`, `[D86]`, ADR 0028).
pub type AgentId = ScopeId;

/// Maximum byte length for a validated [`AgentNode::slug`] (`PR-08`, ADR 0028).
pub const MAX_AGENT_SLUG_LEN: usize = 64;

/// Schema version for persisted [`AgentTreeSnapshot`] files (`<home>/scopes/tree.json`, ADR 0028).
pub const AGENT_TREE_SCHEMA_VERSION: u32 = 1;

/// Validate an [`AgentNode::slug`] strictly against `^[a-z0-9][a-z0-9._-]*$` with length
/// `1..=64`, rejecting `".."`, `/`, `\`, spaces, NUL, and control characters (`PR-08`, ADR 0028).
pub fn validate_agent_slug(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_AGENT_SLUG_LEN {
        return Err(format!(
            "invalid agent slug '{raw}': must be 1..={MAX_AGENT_SLUG_LEN} lowercase ASCII characters matching ^[a-z0-9][a-z0-9._-]*$ without '..'"
        ));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid agent slug '{raw}': must start with a lowercase ASCII letter or digit"
        ));
    }
    if raw.contains("..") {
        return Err(format!("invalid agent slug '{raw}': must not contain '..'"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid agent slug '{raw}': must contain only lowercase ASCII letters, digits, '.', '_', or '-'"
        ));
    }
    Ok(())
}

/// Monotonic privacy and visibility tier inherited and narrowed down an `AgentTree`
/// (`[D86]`, `PR-08`, ADR 0028).
///
/// Strictly ordered `Standard < OwnerPrivate < Sealed`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyBoundary {
    #[default]
    Standard,
    OwnerPrivate,
    Sealed,
}

impl PrivacyBoundary {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::OwnerPrivate => "owner_private",
            Self::Sealed => "sealed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "owner_private" => Ok(Self::OwnerPrivate),
            "sealed" => Ok(Self::Sealed),
            _ => Err(format!(
                "invalid privacy boundary '{raw}': expected 'standard', 'owner_private', or 'sealed'"
            )),
        }
    }
}

impl fmt::Display for PrivacyBoundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PrivacyBoundary {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Optional lazy Board attachment on an [`AgentNode`] granting a shared causal Board and
/// `@mention` wake-ups without a separate Swarm entity (`[D86]`, ADR 0028).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardBinding {
    pub board_scope_id: ScopeId,
    pub handle: String,
    #[serde(default)]
    pub last_board_seq: u64,
}

/// Ephemeral live turn execution phase (`[D86]`, ADR 0028).
///
/// Durable lifecycle state lives solely in [`AgentDisposition`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LiveTurnPhase {
    #[default]
    Idle,
    Streaming,
    RunningTool,
    Compacting,
}

/// Orthogonal kind of an `Agent` in Layer 2 (`[D73]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    Solo,
    SwarmMember,
    UserAgent,
}

/// Unified lifecycle state across solo sessions, swarm members, and the persistent User Agent
/// (`[D73]`, ADR 0020).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AgentLifecycleState {
    #[default]
    Idle,
    Working,
    Waiting,
    Streaming,
    RunningTool,
    Compacting,
    Stopped,
    Killed,
}

impl From<SessionState> for AgentLifecycleState {
    fn from(state: SessionState) -> Self {
        match state {
            SessionState::Idle => Self::Idle,
            SessionState::Streaming => Self::Streaming,
            SessionState::RunningTool => Self::RunningTool,
            SessionState::Compacting => Self::Compacting,
            SessionState::Waiting => Self::Waiting,
        }
    }
}

impl From<MemberState> for AgentLifecycleState {
    fn from(state: MemberState) -> Self {
        match state {
            MemberState::Working => Self::Working,
            MemberState::Waiting => Self::Waiting,
            MemberState::Stopped => Self::Stopped,
            MemberState::Killed => Self::Killed,
        }
    }
}

/// Unified orthogonal Layer-2 `Agent` descriptor (`(SessionTree, Model, Workspace, Node, parent?,
/// epoch?)`, `[D73]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRecord {
    /// Canonical agent identifier (`<session_id>` for solo, `<swarm_id>/<name>` for swarm members,
    /// `"user-agent"` for the singleton User Agent).
    pub agent_id: String,
    pub session_id: SessionId,
    pub kind: AgentKind,
    pub name: String,
    pub state: AgentLifecycleState,
    pub model: ModelConfig,
    pub workspace_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_mode: Option<WorkspaceMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub depth: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    pub created_at_ms: u64,
}

/// Hierarchical node in `agent.tree` spanning solo roots, nested swarm hierarchies, and the
/// singleton User Agent (`[D73]`, ADR 0014, ADR 0020).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentTreeNode {
    pub agent: AgentRecord,
    #[serde(default)]
    pub children: Vec<AgentTreeNode>,
}

/// Category of an item surfaced by the Layer-5 Stateless View `Inbox` projection (`[D74]`,
/// `[D75]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxItemKind {
    Approval,
    DecisionRequest,
    Alert,
    Card,
}

/// Unified read-projection item returned by `inbox.list` combining Governance Approvals, open
/// Board v2 `DecisionRequest`s, and `SystemAlert`s (`[D74]`, `[D75]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    pub item_id: String,
    pub kind: InboxItemKind,
    pub title: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_op_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub status: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Side-effect safety classification attached to a daemon-authored `AgentDisposition::Faulted`
/// record (`#7 §1.4`, `PR-07`, `PR-08`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectSafety {
    Pure,
    ReadOnly,
    Idempotent,
    Committed,
    #[default]
    Unknown,
}

/// Terminal disposition kind for absorbing agent states (`INV-W2`, `[D35]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalKind {
    Stopped,
    Killed,
}

/// Canonical reason why an agent is in `AgentDisposition::Waiting` (`#7 §1.4`, `F2-H2`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "wait_kind", rename_all = "snake_case")]
pub enum WaitReason {
    Children,
    /// Strictly entered ONLY when direct children are in `AgentDisposition::Working` (`F2-H2`,
    /// `INV-W1`). Never entered for `Blocked`, `Faulted`, `Waiting`, `Idle`, `Stopped`, or `Killed`.
    WorkingChildrenImplicit {
        working_count: u32,
    },
    ExternalEvent,
    SiblingHandoff,
    Compound,
    Cooldown,
    EscalatedBubble,
    BackgroundTask,
}

/// Canonical reason why an agent is in `AgentDisposition::Blocked` (`#7 §1.4`, `INV-W6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    HumanApproval,
    HumanQuestion,
    BudgetCap,
    DependencyFaulted,
    ModelLoopOrCap,
    SyncPending,
    RewindBudgetExhausted,
    RewindRecoveryNeedsOwner,
    Explicit,
}

impl BlockReason {
    /// Returns `true` for human-input or budget-cap blocks that are exempt from `StallDetected`
    /// and receive advisory CC rather than parent-triage faulting (`INV-W6`, `F2-H1`).
    pub const fn is_human_or_budget(self) -> bool {
        matches!(
            self,
            Self::HumanApproval | Self::HumanQuestion | Self::BudgetCap
        )
    }

    /// Returns `true` when this block requires parent/ancestor triage on Turn-Exit Precedence #5.
    pub const fn needs_parent_triage(self) -> bool {
        matches!(
            self,
            Self::DependencyFaulted
                | Self::ModelLoopOrCap
                | Self::RewindBudgetExhausted
                | Self::RewindRecoveryNeedsOwner
                | Self::Explicit
        )
    }
}

/// Canonical Wait/Block/Yield FSM disposition (`#7 §1.4`, `INV-W1..INV-W8`, `PR-02` additive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum AgentDisposition {
    Working,
    Waiting {
        reason: WaitReason,
    },
    Blocked {
        reason: BlockReason,
    },
    Idle {
        #[serde(default)]
        implicit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    /// Daemon-only disposition; rejected fail-closed from agent RPCs (`PR-08`).
    Faulted {
        class: FaultClass,
        summary: String,
        #[serde(default)]
        side_effect_safety: SideEffectSafety,
        #[serde(default)]
        recoverable: bool,
        #[serde(default)]
        fault_epoch: u64,
    },
    /// Absorbing terminal state preserving dirty worktrees (`[D35]`, `INV-W2`).
    Stopped {
        reason: String,
    },
    /// Absorbing terminal state (`INV-W2`).
    Killed {
        reason: String,
    },
}

impl AgentDisposition {
    /// Returns `true` iff this disposition is an absorbing terminal state (`Stopped` or `Killed`,
    /// `INV-W2`).
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Stopped { .. } | Self::Killed { .. })
    }

    pub const fn is_working(&self) -> bool {
        matches!(self, Self::Working)
    }

    pub const fn is_faulted(&self) -> bool {
        matches!(self, Self::Faulted { .. })
    }

    pub const fn is_blocked_human_or_budget(&self) -> bool {
        matches!(self, Self::Blocked { reason } if reason.is_human_or_budget())
    }

    pub const fn is_blocked_needing_parent(&self) -> bool {
        matches!(self, Self::Blocked { reason } if reason.needs_parent_triage())
    }

    pub const fn terminal_kind(&self) -> Option<TerminalKind> {
        match self {
            Self::Stopped { .. } => Some(TerminalKind::Stopped),
            Self::Killed { .. } => Some(TerminalKind::Killed),
            _ => None,
        }
    }
}

impl From<&AgentDisposition> for MemberState {
    fn from(disposition: &AgentDisposition) -> Self {
        match disposition {
            AgentDisposition::Working => Self::Working,
            AgentDisposition::Waiting { .. }
            | AgentDisposition::Blocked { .. }
            | AgentDisposition::Idle { .. }
            | AgentDisposition::Faulted { .. } => Self::Waiting,
            AgentDisposition::Stopped { .. } => Self::Stopped,
            AgentDisposition::Killed { .. } => Self::Killed,
        }
    }
}

impl From<&AgentDisposition> for AgentLifecycleState {
    fn from(disposition: &AgentDisposition) -> Self {
        match disposition {
            AgentDisposition::Working => Self::Working,
            AgentDisposition::Waiting { .. }
            | AgentDisposition::Blocked { .. }
            | AgentDisposition::Faulted { .. } => Self::Waiting,
            AgentDisposition::Idle { .. } => Self::Idle,
            AgentDisposition::Stopped { .. } => Self::Stopped,
            AgentDisposition::Killed { .. } => Self::Killed,
        }
    }
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn default_agent_disposition() -> AgentDisposition {
    AgentDisposition::Idle {
        implicit: false,
        summary: None,
    }
}

fn default_agent_tree_schema_version() -> u32 {
    AGENT_TREE_SCHEMA_VERSION
}

/// Unified recursive `AgentNode` primitive collapsing Root CoS, Project CoS, Swarm Coordinator,
/// Swarm Worker, and Free-Floating Session onto one schema (`[D86]`, ADR 0028).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentNode {
    pub id: AgentId,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<AgentId>,
    pub session_id: SessionId,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default)]
    pub privacy: PrivacyBoundary,
    #[serde(default)]
    pub replication: ReplicationScope,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single_voice: bool,
    #[serde(default, skip_serializing_if = "ScopePolicy::is_empty")]
    pub policy: ScopePolicy,
    pub model: ModelConfig,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
    pub workspace_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_cached_content: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_memory: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_skills: Vec<BootSkillSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<BoardBinding>,
    #[serde(default = "default_agent_disposition")]
    pub disposition: AgentDisposition,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dispatch_epoch: u64,
    #[serde(default, skip_serializing_if = "MemberFaultCounters::is_zero")]
    pub fault_counters: MemberFaultCounters,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CausalProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub lease_epoch: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remote_dispatched: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl AgentNode {
    /// Return the relative outside-repo memory path `scopes/<id>/memory/MEMORY.md` when
    /// `self.has_memory` is enabled and `self.id` is path-safe (`[D59]`, `[D80]`, `[D85]`,
    /// ADR 0028).
    pub fn memory_rel_path(&self) -> Option<String> {
        if self.has_memory && ScopeId::is_valid(self.id.as_str()) {
            Some(format!("scopes/{}/memory/MEMORY.md", self.id.as_str()))
        } else {
            None
        }
    }
}

/// Deterministic persisted snapshot of an `AgentTree` (`<home>/scopes/tree.json`, ADR 0028).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentTreeSnapshot {
    #[serde(default = "default_agent_tree_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub nodes: BTreeMap<AgentId, AgentNode>,
}

impl Default for AgentTreeSnapshot {
    fn default() -> Self {
        Self {
            schema_version: AGENT_TREE_SCHEMA_VERSION,
            nodes: BTreeMap::new(),
        }
    }
}

/// Lifecycle phase of the single-flight `DrainController` (`#7 §4.1`, shared with Slice 2C).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DrainPhase {
    #[default]
    Idle,
    Phase0Quiesce,
    Phase1Cooperative,
    /// Point of no return: `cancel_drain` MUST fail closed (`F2-C7`).
    Phase2InterruptAndSalvage,
    Phase3ManifestAndReap,
    Complete,
    Cancelled,
}

/// Canonical 2-variant drain policy reconciled across Specs `#6` and `#7` (`#11 §1 #1`, shared
/// with Slice 2C).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DrainPolicy {
    /// Phase 0 -> Phase 1 wait only; never interrupts healthy active turns.
    #[default]
    StrictWait,
    /// Phase 0 -> Phase 1 (evicts ConfirmedWedged early) -> Phase 2 (non-mutating [D35] salvage
    /// + interrupt) -> Phase 3.
    #[serde(alias = "evict_stuck_then_wait")]
    EvictStuckThenInterruptActive,
}

/// Monotonic observable snapshot of `DrainController` progress (`#7 §4.1`, shared with Slice 2C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainSnapshot {
    pub drain_id: u64,
    pub phase: DrainPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<DrainPolicy>,
    pub active_turns: usize,
    pub running_tasks: usize,
    pub revive_count: usize,
    pub timed_out: bool,
}

/// Phase-2 drain interruption boundary classification preventing `EntryKind::Cancelled`
/// corruption on pre-tool interrupts (`#7 §4.2`, `F2-C8`, shared with Slice 2C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainInterruptPhase {
    PurePreTool,
    CommittedPrevToolOnly,
    MidToolInterrupted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_record_and_tree_roundtrip_json() {
        let root = AgentRecord {
            agent_id: "sw-1/coordinator".to_owned(),
            session_id: SessionId::from("sess-coord"),
            kind: AgentKind::SwarmMember,
            name: "coordinator".to_owned(),
            state: AgentLifecycleState::from(MemberState::Waiting),
            model: ModelConfig::new("gemini-4-neon"),
            workspace_path: "/repo".to_owned(),
            workspace_mode: Some(WorkspaceMode::Inherit),
            branch: Some("main".to_owned()),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: Some(SwarmId::from("sw-1")),
            host_peer: None,
            parent: None,
            depth: 0,
            epoch: None,
            created_at_ms: 100,
        };
        let tree = AgentTreeNode {
            agent: root.clone(),
            children: Vec::new(),
        };
        let json = serde_json::to_string(&tree).expect("serialize");
        assert!(!json.contains("host_peer"));
        assert!(!json.contains("epoch"));
        let back: AgentTreeNode = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, tree);
    }

    #[test]
    fn inbox_item_roundtrips_json_deterministically() {
        let item = InboxItem {
            item_id: "decision:sw-1:op-42".to_owned(),
            kind: InboxItemKind::DecisionRequest,
            title: "Choose backend".to_owned(),
            summary: "Should we enable hyperrepo by default?".to_owned(),
            swarm_id: Some(SwarmId::from("sw-1")),
            project: None,
            from: Some("coordinator".to_owned()),
            source_peer: None,
            thread_id: Some("thr-1".to_owned()),
            target_op_id: Some("op-42".to_owned()),
            approval_id: None,
            status: "open".to_owned(),
            created_at_ms: 500,
            expires_at_ms: None,
            metadata: BTreeMap::new(),
        };
        let json = serde_json::to_string(&item).expect("serialize");
        assert!(json.contains("\"kind\":\"decision_request\""));
        assert!(!json.contains("metadata"));
        let back: InboxItem = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, item);
    }

    #[test]
    fn privacy_boundary_orders_and_roundtrips() {
        assert!(PrivacyBoundary::Standard < PrivacyBoundary::OwnerPrivate);
        assert!(PrivacyBoundary::OwnerPrivate < PrivacyBoundary::Sealed);
        assert_eq!(PrivacyBoundary::default(), PrivacyBoundary::Standard);

        for (boundary, wire) in [
            (PrivacyBoundary::Standard, "standard"),
            (PrivacyBoundary::OwnerPrivate, "owner_private"),
            (PrivacyBoundary::Sealed, "sealed"),
        ] {
            assert_eq!(boundary.as_str(), wire);
            assert_eq!(boundary.to_string(), wire);
            assert_eq!(PrivacyBoundary::parse(wire).unwrap(), boundary);
            let json = serde_json::to_string(&boundary).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            let back: PrivacyBoundary = serde_json::from_str(&json).unwrap();
            assert_eq!(back, boundary);
        }
        assert!(PrivacyBoundary::parse("public").is_err());
    }

    #[test]
    fn validate_agent_slug_enforces_strict_path_safe_rules() {
        for ok in [
            "root",
            "epsilon",
            "worker-1",
            "maker_2.a",
            "0",
            &"a".repeat(MAX_AGENT_SLUG_LEN),
        ] {
            assert!(
                validate_agent_slug(ok).is_ok(),
                "expected slug '{ok}' to be valid"
            );
        }

        let too_long = "a".repeat(MAX_AGENT_SLUG_LEN + 1);
        for bad in [
            "",
            "Root",
            "-dash",
            "_under",
            ".dot",
            "..",
            "a..b",
            "a/b",
            "a\\b",
            "a b",
            "bad\0nul",
            "bad\nline",
            &too_long,
        ] {
            assert!(
                validate_agent_slug(bad).is_err(),
                "expected slug '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn disposition_projections_cover_all_variants() {
        let cases = [
            (
                AgentDisposition::Working,
                MemberState::Working,
                AgentLifecycleState::Working,
            ),
            (
                AgentDisposition::Waiting {
                    reason: WaitReason::Children,
                },
                MemberState::Waiting,
                AgentLifecycleState::Waiting,
            ),
            (
                AgentDisposition::Blocked {
                    reason: BlockReason::HumanApproval,
                },
                MemberState::Waiting,
                AgentLifecycleState::Waiting,
            ),
            (
                AgentDisposition::Idle {
                    implicit: false,
                    summary: None,
                },
                MemberState::Waiting,
                AgentLifecycleState::Idle,
            ),
            (
                AgentDisposition::Faulted {
                    class: FaultClass::ToolSubprocessWedged,
                    summary: "stuck".to_owned(),
                    side_effect_safety: SideEffectSafety::Unknown,
                    recoverable: true,
                    fault_epoch: 1,
                },
                MemberState::Waiting,
                AgentLifecycleState::Waiting,
            ),
            (
                AgentDisposition::Stopped {
                    reason: "done".to_owned(),
                },
                MemberState::Stopped,
                AgentLifecycleState::Stopped,
            ),
            (
                AgentDisposition::Killed {
                    reason: "aborted".to_owned(),
                },
                MemberState::Killed,
                AgentLifecycleState::Killed,
            ),
        ];

        for (disp, expected_member, expected_lifecycle) in cases {
            assert_eq!(MemberState::from(&disp), expected_member);
            assert_eq!(AgentLifecycleState::from(&disp), expected_lifecycle);
        }
    }

    #[test]
    fn agent_node_and_snapshot_roundtrip_and_memory_path() {
        let node = AgentNode {
            id: AgentId::new("cos.finances").unwrap(),
            slug: "finances".to_owned(),
            parent_id: None,
            session_id: SessionId::from("sess-fin-1"),
            label: "Finances CoS".to_owned(),
            project: Some(ProjectSlug::from("finances")),
            privacy: PrivacyBoundary::Sealed,
            replication: ReplicationScope::OwnerDevicesOnly,
            single_voice: true,
            policy: ScopePolicy::default(),
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Isolated,
            workspace_path: "/home/u/.epsilon/scopes/cos.finances/workspace".to_owned(),
            branch: None,
            direnv_mode: Some(DirenvMode::Off),
            shared_cached_content: None,
            has_memory: true,
            boot_skills: Vec::new(),
            board: Some(BoardBinding {
                board_scope_id: ScopeId::new("cos.finances").unwrap(),
                handle: "finances".to_owned(),
                last_board_seq: 7,
            }),
            disposition: AgentDisposition::Idle {
                implicit: false,
                summary: None,
            },
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            ephemeral: false,
            enabled: true,
            archived: false,
            archived_at_ms: None,
            provenance: None,
            pinned_node: Some(PeerId::from("mac-local")),
            lease_epoch: 2,
            remote_dispatched: false,
            created_at_ms: 1_000,
            updated_at_ms: 2_000,
        };
        assert_eq!(
            node.memory_rel_path().as_deref(),
            Some("scopes/cos.finances/memory/MEMORY.md")
        );

        let mut no_mem = node.clone();
        no_mem.has_memory = false;
        assert_eq!(no_mem.memory_rel_path(), None);

        let mut snap = AgentTreeSnapshot::default();
        assert_eq!(snap.schema_version, AGENT_TREE_SCHEMA_VERSION);
        snap.nodes.insert(node.id.clone(), node.clone());

        let json = serde_json::to_string(&snap).expect("serialize AgentTreeSnapshot");
        assert!(!json.contains("\"enabled\""));
        assert!(!json.contains("\"archived\""));
        let back: AgentTreeSnapshot =
            serde_json::from_str(&json).expect("deserialize AgentTreeSnapshot");
        assert_eq!(back, snap);

        // Minimal legacy/forward-compat JSON verifies defaults (`enabled == true`).
        let minimal = r#"{
            "id": "solo-1",
            "slug": "solo-1",
            "session_id": "sess-solo-1",
            "label": "Solo",
            "model": {"model": "gemini-4-neon"},
            "workspace_path": "/repo",
            "created_at_ms": 10,
            "updated_at_ms": 20
        }"#;
        let parsed: AgentNode = serde_json::from_str(minimal).expect("minimal AgentNode");
        assert!(parsed.enabled);
        assert_eq!(parsed.privacy, PrivacyBoundary::Standard);
        assert_eq!(parsed.replication, ReplicationScope::MeshWide);
        assert!(!parsed.has_memory);
        assert_eq!(
            parsed.disposition,
            AgentDisposition::Idle {
                implicit: false,
                summary: None
            }
        );
    }
}
