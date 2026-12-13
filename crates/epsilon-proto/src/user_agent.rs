use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::model::ModelConfig;
use crate::session::{SessionEntry, SessionId};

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

/// Signed monotonic epoch fence notice broadcast when migrating the persistent User Agent to a
/// new pinned home server (`[D56]`, `[D71]`, `PR-08`, ADR 0014, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochFenceNotice {
    pub session_id: SessionId,
    pub new_home_peer: PeerId,
    pub new_epoch: u64,
    pub previous_epoch: u64,
    pub issued_at_ms: u64,
    pub issuer_public_key_hex: String,
    pub signature_hex: String,
}

impl EpochFenceNotice {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering every
    /// field except `signature_hex` (`PR-01`, `PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon.user_agent.epoch_fence.v1\0");
        write_len_prefixed_str(&mut buf, self.session_id.as_str());
        write_len_prefixed_str(&mut buf, self.new_home_peer.as_str());
        buf.extend_from_slice(&self.new_epoch.to_be_bytes());
        buf.extend_from_slice(&self.previous_epoch.to_be_bytes());
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.issuer_public_key_hex);
        buf
    }
}

/// Signed read-only backup snapshot of the persistent User Agent's lossless JSONL `SessionTree`
/// replicated asynchronously from the active pinned home (`[D56]`, `[D71]`, `PR-02`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserAgentBackupSnapshot {
    pub session_id: SessionId,
    pub home_peer: PeerId,
    pub epoch: u64,
    pub entries_sha256_hex: String,
    pub entries: Vec<SessionEntry>,
    pub created_at_ms: u64,
    pub issuer_public_key_hex: String,
    pub signature_hex: String,
}

impl UserAgentBackupSnapshot {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// metadata, `entries_sha256_hex`, entry count, and `issuer_public_key_hex` (excluding
    /// `signature_hex`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon.user_agent.backup_snapshot.v1\0");
        write_len_prefixed_str(&mut buf, self.session_id.as_str());
        write_len_prefixed_str(&mut buf, self.home_peer.as_str());
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.entries_sha256_hex);
        buf.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.issuer_public_key_hex);
        buf
    }
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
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

    #[test]
    fn epoch_fence_and_backup_canonical_bytes_are_domain_separated_and_injective() {
        let a = EpochFenceNotice {
            session_id: SessionId::from("ua|1"),
            new_home_peer: PeerId::from("peer-b"),
            new_epoch: 2,
            previous_epoch: 1,
            issued_at_ms: 500,
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "sig-a".to_owned(),
        };
        let b = EpochFenceNotice {
            session_id: SessionId::from("ua"),
            new_home_peer: PeerId::from("1|peer-b"),
            new_epoch: 2,
            previous_epoch: 1,
            issued_at_ms: 500,
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "sig-a".to_owned(),
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());

        let mut a_other_sig = a.clone();
        a_other_sig.signature_hex = "sig-other".to_owned();
        assert_eq!(a.canonical_bytes(), a_other_sig.canonical_bytes());

        let snap = UserAgentBackupSnapshot {
            session_id: SessionId::from("ua|1"),
            home_peer: PeerId::from("peer-b"),
            epoch: 2,
            entries_sha256_hex: "bb".repeat(32),
            entries: Vec::new(),
            created_at_ms: 600,
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "sig-snap".to_owned(),
        };
        assert_ne!(a.canonical_bytes(), snap.canonical_bytes());
    }
}
