//! Unified Layer-2 `Agent` primitive and Layer-5 unified `Inbox` view projection types
//! (`[D73]`, `[D74]`, ADR 0020).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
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
