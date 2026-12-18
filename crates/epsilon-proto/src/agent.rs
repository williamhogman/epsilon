//! Unified Layer-2 `Agent` primitive and Layer-5 unified `Inbox` view projection types
//! (`[D73]`, `[D74]`, ADR 0020).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::health::FaultClass;
use crate::model::ModelConfig;
use crate::project::ProjectSlug;
use crate::session::{SessionId, SessionState};
use crate::swarm::{MemberState, SwarmId, WorkspaceMode};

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
}
