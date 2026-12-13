use serde::{Deserialize, Serialize};

use crate::model::ModelConfig;
use crate::session::SessionId;

/// Placement strategy for the persistent singleton User Agent (ADR 0014, `[D56]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UserAgentPlacement {
    /// Pinned to a single chosen home server with monotonic `epoch` fencing against split-brain writes.
    Pinned { server_id: String },
}

/// Persistent metadata for the singleton User Agent (`<home>/user-agent/meta.json`, ADR 0014, `[D56]`, `[D57]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserAgentRecord {
    pub session_id: SessionId,
    pub placement: UserAgentPlacement,
    pub epoch: u64,
    pub home_dir: String,
    pub model: ModelConfig,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_record_roundtrips_json() {
        let rec = UserAgentRecord {
            session_id: SessionId::from("ua-sess-1"),
            placement: UserAgentPlacement::Pinned {
                server_id: "home-box-1".to_owned(),
            },
            epoch: 3,
            home_dir: "/home/user/.epsilon/user-agent".to_owned(),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1000,
            updated_at_ms: 2000,
        };
        let json = serde_json::to_string(&rec).expect("serialize");
        assert!(json.contains("\"kind\":\"pinned\""));
        let back: UserAgentRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, rec);
    }
}
