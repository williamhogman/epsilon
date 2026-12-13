use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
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
///
/// `seq` is strictly monotonic per local `board.jsonl` append log (`PR-05`/`PR-06`). Optional
/// causal metadata (`op_id`, `origin_peer`, `lamport_ts`) provides a deterministic global order
/// across offline multi-master sync (`[D40]` `[D71]`, ADR 0016, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardMessage {
    pub seq: u64,
    pub swarm_id: SwarmId,
    pub from: String,
    #[serde(default)]
    pub mentions: Vec<String>,
    pub body: String,
    pub ts_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lamport_ts: Option<u64>,
}

impl BoardMessage {
    /// Deterministic global causal sort key `(lamport_ts, origin_peer, op_id, seq)` (`[D40]`,
    /// `[D71]`, `PR-01`).
    ///
    /// Synced messages (`lamport_ts >= 1`) sort strictly by `(lamport_ts, origin_peer, op_id)`
    /// identically on every peer regardless of local `seq`; legacy local-only messages without
    /// causal metadata sort before synced messages in monotonic local `seq` order.
    pub fn canonical_sort_key(&self) -> (u64, &str, &str, u64) {
        (
            self.lamport_ts.unwrap_or(0),
            self.origin_peer.as_ref().map_or("", PeerId::as_str),
            self.op_id.as_deref().unwrap_or(""),
            self.seq,
        )
    }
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
        assert!(coord.host_peer.is_none());
        let wire = serde_json::to_string(coord).expect("serialize member");
        assert!(!wire.contains("host_peer"));
    }

    #[test]
    fn legacy_board_message_deserializes_and_canonical_sort_orders_globally() {
        let legacy = r#"{
            "seq": 1,
            "swarm_id": "sw-1",
            "from": "coordinator",
            "mentions": ["worker"],
            "body": "@worker hi",
            "ts_ms": 100
        }"#;
        let legacy_msg: BoardMessage = serde_json::from_str(legacy).expect("legacy parses");
        assert!(legacy_msg.op_id.is_none());
        assert!(legacy_msg.origin_peer.is_none());
        assert!(legacy_msg.lamport_ts.is_none());
        let reserialized = serde_json::to_string(&legacy_msg).expect("reserialize");
        assert!(!reserialized.contains("op_id"));
        assert!(!reserialized.contains("origin_peer"));
        assert!(!reserialized.contains("lamport_ts"));

        let m_b = BoardMessage {
            seq: 2,
            swarm_id: SwarmId::from("sw-1"),
            from: "worker-b".to_owned(),
            mentions: vec![],
            body: "from b".to_owned(),
            ts_ms: 200,
            op_id: Some("op-2".to_owned()),
            origin_peer: Some(PeerId::from("peer-b")),
            lamport_ts: Some(5),
        };
        let m_a = BoardMessage {
            seq: 9,
            swarm_id: SwarmId::from("sw-1"),
            from: "worker-a".to_owned(),
            mentions: vec![],
            body: "from a".to_owned(),
            ts_ms: 205,
            op_id: Some("op-1".to_owned()),
            origin_peer: Some(PeerId::from("peer-a")),
            lamport_ts: Some(5),
        };
        let mut list = [m_b, m_a, legacy_msg];
        list.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
        assert_eq!(list[0].seq, 1);
        assert_eq!(list[1].origin_peer.as_ref().unwrap().as_str(), "peer-a");
        assert_eq!(list[2].origin_peer.as_ref().unwrap().as_str(), "peer-b");
    }
}
