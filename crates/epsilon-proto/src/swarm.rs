use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::ModelConfig;
use crate::project::ProjectSlug;
use crate::session::SessionId;

/// Unique identifier for a coordinated multi-agent swarm (ADR 0007).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SwarmId(pub String);

impl SwarmId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for SwarmId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SwarmId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for SwarmId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SwarmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state of a swarm member (ADR 0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberState {
    Working,
    Waiting,
    Stopped,
    Killed,
}

/// Workspace isolation mode assigned to a swarm worker (ADR 0008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum WorkspaceMode {
    #[default]
    Inherit,
    Worktree,
    Fork,
}

/// Roster record for one swarm member (`coordinator` or named worker).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmMember {
    pub name: String,
    pub session_id: SessionId,
    pub state: MemberState,
    pub model: ModelConfig,
    pub workspace_mode: WorkspaceMode,
    pub workspace_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawned_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub depth: u32,
    #[serde(default)]
    pub last_board_seq: u64,
}

/// Persistent swarm roster metadata (`roster.json`, ADR 0007, ADR 0014).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmRoster {
    pub swarm_id: SwarmId,
    pub title: String,
    pub base_repo_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub members: BTreeMap<String, SwarmMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall_timeout_ms: Option<u64>,
    pub created_at_ms: u64,
}

/// Hierarchical agent tree node exposed by `swarm.tree` and rendered in CLI/TUI/WebUI (ADR 0014, `[D45]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmTreeNode {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub depth: u32,
    pub state: MemberState,
    pub model: String,
    pub workspace_mode: WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub session_id: SessionId,
    #[serde(default)]
    pub children: Vec<SwarmTreeNode>,
}

/// Totally ordered message persisted to a swarm's durable JSONL board (ADR 0007, PR-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardMessage {
    pub seq: u64,
    pub swarm_id: SwarmId,
    pub from: String,
    #[serde(default)]
    pub mentions: Vec<String>,
    pub body: String,
    pub ts_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_roster_and_member_deserialize_backwards_compatibly() {
        let legacy = r#"{
            "swarm_id": "sw-1",
            "title": "Legacy",
            "base_repo_path": "/repo",
            "members": {
                "coordinator": {
                    "name": "coordinator",
                    "session_id": "sess-1",
                    "state": "waiting",
                    "model": {"model": "gemini-4-neon"},
                    "workspace_mode": "inherit",
                    "workspace_path": "/repo"
                }
            },
            "created_at_ms": 42
        }"#;
        let roster: SwarmRoster = serde_json::from_str(legacy).expect("legacy roster parses");
        assert!(roster.project.is_none());
        let coord = roster.members.get("coordinator").expect("coordinator");
        assert!(coord.parent.is_none());
        assert_eq!(coord.depth, 0);
    }
}
