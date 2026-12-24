use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::model::ModelConfig;
use crate::project::{CosBoundaryPolicy, ProjectKind, ProjectSlug, ReplicationScope};
use crate::scope::ScopeId;
use crate::session::{SessionEntry, SessionId};

/// Wire scope identifier for the Mesh-scoped Chief of Staff (`PR-02` compatible).
pub const MESH_COS_SCOPE_ID: &str = "user-agent";

/// JSON-RPC parameter key carrying daemon-verified cross-node Chief of Staff caller provenance
/// paired with `"_must_understand": ["_mesh_cos_provenance"]` (`PR-08`, ADR 0024).
pub const MESH_COS_PROVENANCE_PARAM_KEY: &str = "_mesh_cos_provenance";

/// Authenticated cross-node Chief of Staff caller provenance stamped by the authoritative pinned
/// home daemon over mTLS `/epsilon/rpc/1` and verified zero-trust by the receiving daemon (`PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshCosCallerProvenance {
    pub cos_id: ScopeId,
    pub session_id: SessionId,
    pub home_peer_id: PeerId,
    pub epoch: u64,
    pub member_name: String,
    pub role_or_skill: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_chain: Option<Vec<String>>,
}

fn default_cos_enabled() -> bool {
    true
}

/// Placement strategy for a persistent Chief of Staff / User Agent (ADR 0014, `[D56]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UserAgentPlacement {
    /// Pinned to a single chosen home server with monotonic `epoch` fencing against split-brain writes.
    Pinned { server_id: String },
}

/// Persistent metadata for the singleton Mesh User Agent (`<home>/user-agent/meta.json`,
/// ADR 0014, `[D56]`, `[D57]`). Kept losslessly compatible with [`CosRecord`] (`PR-02`).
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

/// Persistent metadata for any Chief of Staff instance — either the Mesh CoS
/// (`cos_id = "user-agent"`, `project = None`) or an opt-in Project/Area CoS
/// (`cos_id = "cos.<slug>"`, `project = Some(slug)`).
///
/// Strict superset of [`UserAgentRecord`] with lossless `PR-02` shims for `"user-agent"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CosRecord {
    pub cos_id: ScopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub label: String,
    #[serde(default)]
    pub boundary: CosBoundaryPolicy,
    #[serde(default)]
    pub replication_scope: ReplicationScope,
    #[serde(default = "default_cos_enabled")]
    pub enabled: bool,
    pub session_id: SessionId,
    pub placement: UserAgentPlacement,
    pub epoch: u64,
    pub home_dir: String,
    pub model: ModelConfig,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl CosRecord {
    /// Lift a legacy singleton Mesh [`UserAgentRecord`] into a [`CosRecord`] losslessly (`PR-02`).
    pub fn from_mesh_user_agent(record: UserAgentRecord) -> Self {
        Self {
            cos_id: ScopeId::from(MESH_COS_SCOPE_ID),
            project: None,
            label: "Chief of Staff".to_owned(),
            boundary: CosBoundaryPolicy::Standard,
            replication_scope: ReplicationScope::MeshWide,
            enabled: true,
            session_id: record.session_id,
            placement: record.placement,
            epoch: record.epoch,
            home_dir: record.home_dir,
            model: record.model,
            created_at_ms: record.created_at_ms,
            updated_at_ms: record.updated_at_ms,
        }
    }

    /// Project this [`CosRecord`] into the legacy [`UserAgentRecord`] wire/storage shim (`PR-02`).
    pub fn to_user_agent_record(&self) -> UserAgentRecord {
        UserAgentRecord {
            session_id: self.session_id.clone(),
            placement: self.placement.clone(),
            epoch: self.epoch,
            home_dir: self.home_dir.clone(),
            model: self.model.clone(),
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }

    /// Return `true` iff this record represents the Mesh-scoped Chief of Staff (`"user-agent"`).
    pub fn is_mesh_cos(&self) -> bool {
        self.cos_id.as_str() == MESH_COS_SCOPE_ID && self.project.is_none()
    }
}

impl From<UserAgentRecord> for CosRecord {
    fn from(value: UserAgentRecord) -> Self {
        Self::from_mesh_user_agent(value)
    }
}

impl From<&CosRecord> for UserAgentRecord {
    fn from(value: &CosRecord) -> Self {
        value.to_user_agent_record()
    }
}

/// Signed monotonic epoch fence notice broadcast when migrating a persistent Chief of Staff /
/// User Agent to a new pinned home server (`[D56]`, `[D71]`, `PR-08`, ADR 0014, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochFenceNotice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos_id: Option<ScopeId>,
    pub session_id: SessionId,
    pub new_home_peer: PeerId,
    pub new_epoch: u64,
    pub previous_epoch: u64,
    pub issued_at_ms: u64,
    pub issuer_public_key_hex: String,
    pub signature_hex: String,
}

impl EpochFenceNotice {
    /// Target CoS `ScopeId` string (`"user-agent"` when `cos_id` is `None`).
    pub fn effective_cos_id(&self) -> &str {
        self.cos_id
            .as_ref()
            .map_or(MESH_COS_SCOPE_ID, ScopeId::as_str)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering every
    /// field except `signature_hex` (`PR-01`, `PR-02`, `PR-08`).
    ///
    /// - When `cos_id` is `None` or `Some("user-agent")`, emits the exact **v1** domain bytes
    ///   (`"epsilon.user_agent.epoch_fence.v1\0"`) for bit-for-bit `PR-02` compatibility.
    /// - For any Project/Area CoS (`cos.<slug>`), emits domain-separated **v2** bytes
    ///   (`"epsilon.cos.epoch_fence.v2\0"` + length-prefixed `cos_id`), preventing cross-CoS
    ///   fence replay (`PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(288);
        match self.cos_id.as_ref() {
            None => {
                buf.extend_from_slice(b"epsilon.user_agent.epoch_fence.v1\0");
            }
            Some(id) if id.as_str() == MESH_COS_SCOPE_ID => {
                buf.extend_from_slice(b"epsilon.user_agent.epoch_fence.v1\0");
            }
            Some(id) => {
                buf.extend_from_slice(b"epsilon.cos.epoch_fence.v2\0");
                write_len_prefixed_str(&mut buf, id.as_str());
            }
        }
        write_len_prefixed_str(&mut buf, self.session_id.as_str());
        write_len_prefixed_str(&mut buf, self.new_home_peer.as_str());
        buf.extend_from_slice(&self.new_epoch.to_be_bytes());
        buf.extend_from_slice(&self.previous_epoch.to_be_bytes());
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.issuer_public_key_hex);
        buf
    }
}

/// Signed read-only backup snapshot of a persistent Chief of Staff / User Agent's lossless JSONL
/// `SessionTree` (and optional `memory/MEMORY.md`) replicated asynchronously from the active
/// pinned home (`[D56]`, `[D71]`, `PR-02`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserAgentBackupSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos_id: Option<ScopeId>,
    pub session_id: SessionId,
    pub home_peer: PeerId,
    pub epoch: u64,
    pub entries_sha256_hex: String,
    pub entries: Vec<SessionEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_markdown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_sha256_hex: Option<String>,
    pub created_at_ms: u64,
    pub issuer_public_key_hex: String,
    pub signature_hex: String,
}

/// Multi-CoS alias for [`UserAgentBackupSnapshot`] (`PR-02`).
pub type CosBackupSnapshot = UserAgentBackupSnapshot;

/// Deterministic zero-LLM cross-project status digest returned by `cos.digest` (`PR-01`, `PR-02`).
///
/// Entries in `projects` are strictly sorted by `slug` ASC. When invoked by the Global CoS
/// (`"user-agent"`), `Sealed` projects are omitted with zero existence oracle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosDigestSnapshot {
    #[serde(default)]
    pub generated_at_ms: u64,
    #[serde(default)]
    pub projects: Vec<ProjectCosDigest>,
}

/// Live deterministic status & bounded memory summary for one project in [`CosDigestSnapshot`]
/// (`PR-01`, `PR-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectCosDigest {
    pub slug: ProjectSlug,
    pub title: String,
    #[serde(default)]
    pub kind: ProjectKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos_id: Option<ScopeId>,
    #[serde(default)]
    pub cos_enabled: bool,
    #[serde(default)]
    pub boundary: CosBoundaryPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    #[serde(default)]
    pub pinned_node_online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(default)]
    pub active_swarms: usize,
    #[serde(default)]
    pub working_members: usize,
    #[serde(default)]
    pub blocked_or_stalled_members: usize,
    #[serde(default)]
    pub open_approvals: usize,
    #[serde(default)]
    pub open_questions: usize,
    #[serde(default)]
    pub open_alerts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_activity_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_summary: Option<String>,
    #[serde(default)]
    pub memory_stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_updated_at_ms: Option<u64>,
}

impl UserAgentBackupSnapshot {
    /// Target CoS `ScopeId` string (`"user-agent"` when `cos_id` is `None`).
    pub fn effective_cos_id(&self) -> &str {
        self.cos_id
            .as_ref()
            .map_or(MESH_COS_SCOPE_ID, ScopeId::as_str)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// metadata, `entries_sha256_hex`, entry count, optional `cos_id` & `memory_sha256_hex`, and
    /// `issuer_public_key_hex` (excluding `signature_hex`).
    ///
    /// Preserves exact **v1** canonical bytes (`"epsilon.user_agent.backup_snapshot.v1\0"`) when
    /// `cos_id` is `None` or `Some("user-agent")` and `memory_markdown`/`memory_sha256_hex` are
    /// both `None` (`PR-02`), and uses domain-separated **v2** bytes
    /// (`"epsilon.cos.backup_snapshot.v2\0"`) otherwise (`PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(320);
        let use_v1 = self
            .cos_id
            .as_ref()
            .is_none_or(|id| id.as_str() == MESH_COS_SCOPE_ID)
            && self.memory_markdown.is_none()
            && self.memory_sha256_hex.is_none();
        if use_v1 {
            buf.extend_from_slice(b"epsilon.user_agent.backup_snapshot.v1\0");
            write_len_prefixed_str(&mut buf, self.session_id.as_str());
            write_len_prefixed_str(&mut buf, self.home_peer.as_str());
            buf.extend_from_slice(&self.epoch.to_be_bytes());
            write_len_prefixed_str(&mut buf, &self.entries_sha256_hex);
            buf.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
            buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
            write_len_prefixed_str(&mut buf, &self.issuer_public_key_hex);
            return buf;
        }

        buf.extend_from_slice(b"epsilon.cos.backup_snapshot.v2\0");
        write_len_prefixed_str(&mut buf, self.effective_cos_id());
        write_len_prefixed_str(&mut buf, self.session_id.as_str());
        write_len_prefixed_str(&mut buf, self.home_peer.as_str());
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.entries_sha256_hex);
        buf.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        match self.memory_sha256_hex.as_deref() {
            Some(digest) => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, digest);
            }
            None => {
                buf.push(0);
            }
        }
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
    fn cos_record_roundtrips_and_bridges_user_agent_record_losslessly() {
        let ua = UserAgentRecord {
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
        let mesh_cos = CosRecord::from_mesh_user_agent(ua.clone());
        assert!(mesh_cos.is_mesh_cos());
        assert_eq!(mesh_cos.cos_id.as_str(), MESH_COS_SCOPE_ID);
        assert_eq!(mesh_cos.to_user_agent_record(), ua);

        let proj_cos = CosRecord {
            cos_id: ScopeId::from("cos.finances"),
            project: Some(ProjectSlug::from("finances")),
            label: "Finances CoS".to_owned(),
            boundary: CosBoundaryPolicy::Sealed,
            replication_scope: ReplicationScope::OwnerDevicesOnly,
            enabled: true,
            session_id: SessionId::from("cos-sess-1"),
            placement: UserAgentPlacement::Pinned {
                server_id: "mac-local".to_owned(),
            },
            epoch: 1,
            home_dir: "/home/user/.epsilon/projects/finances/cos".to_owned(),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1500,
            updated_at_ms: 1500,
        };
        assert!(!proj_cos.is_mesh_cos());
        let json = serde_json::to_string(&proj_cos).expect("serialize CosRecord");
        let back: CosRecord = serde_json::from_str(&json).expect("deserialize CosRecord");
        assert_eq!(back, proj_cos);
    }

    #[test]
    fn epoch_fence_and_backup_canonical_bytes_are_domain_separated_and_injective() {
        let a = EpochFenceNotice {
            cos_id: None,
            session_id: SessionId::from("ua|1"),
            new_home_peer: PeerId::from("peer-b"),
            new_epoch: 2,
            previous_epoch: 1,
            issued_at_ms: 500,
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "sig-a".to_owned(),
        };
        let b = EpochFenceNotice {
            cos_id: None,
            session_id: SessionId::from("ua"),
            new_home_peer: PeerId::from("1|peer-b"),
            new_epoch: 2,
            previous_epoch: 1,
            issued_at_ms: 500,
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "sig-a".to_owned(),
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());

        // `cos_id = Some("user-agent")` preserves exact v1 canonical bytes.
        let mut a_explicit_mesh = a.clone();
        a_explicit_mesh.cos_id = Some(ScopeId::from(MESH_COS_SCOPE_ID));
        assert_eq!(a.canonical_bytes(), a_explicit_mesh.canonical_bytes());
        assert!(
            a.canonical_bytes()
                .starts_with(b"epsilon.user_agent.epoch_fence.v1\0")
        );

        // Project CoS uses domain-separated v2 bytes and cannot collide with v1 or another CoS.
        let mut proj_a = a.clone();
        proj_a.cos_id = Some(ScopeId::from("cos.alpha"));
        let mut proj_b = a.clone();
        proj_b.cos_id = Some(ScopeId::from("cos.beta"));
        assert!(
            proj_a
                .canonical_bytes()
                .starts_with(b"epsilon.cos.epoch_fence.v2\0")
        );
        assert_ne!(a.canonical_bytes(), proj_a.canonical_bytes());
        assert_ne!(proj_a.canonical_bytes(), proj_b.canonical_bytes());

        let mut a_other_sig = a.clone();
        a_other_sig.signature_hex = "sig-other".to_owned();
        assert_eq!(a.canonical_bytes(), a_other_sig.canonical_bytes());

        let snap_v1 = UserAgentBackupSnapshot {
            cos_id: None,
            session_id: SessionId::from("ua|1"),
            home_peer: PeerId::from("peer-b"),
            epoch: 2,
            entries_sha256_hex: "bb".repeat(32),
            entries: Vec::new(),
            memory_markdown: None,
            memory_sha256_hex: None,
            created_at_ms: 600,
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "sig-snap".to_owned(),
        };
        assert!(
            snap_v1
                .canonical_bytes()
                .starts_with(b"epsilon.user_agent.backup_snapshot.v1\0")
        );
        assert_ne!(a.canonical_bytes(), snap_v1.canonical_bytes());

        // `cos_id = Some("user-agent")` with no memory preserves exact v1 canonical bytes.
        let mut snap_v1_explicit_mesh = snap_v1.clone();
        snap_v1_explicit_mesh.cos_id = Some(ScopeId::from(MESH_COS_SCOPE_ID));
        assert_eq!(
            snap_v1.canonical_bytes(),
            snap_v1_explicit_mesh.canonical_bytes()
        );

        // Adding memory_markdown or a Project cos_id switches to domain-separated v2 bytes.
        let mut snap_v2_mem = snap_v1.clone();
        snap_v2_mem.memory_markdown = Some("# Memory\n- item".to_owned());
        snap_v2_mem.memory_sha256_hex = Some("cc".repeat(32));
        assert!(
            snap_v2_mem
                .canonical_bytes()
                .starts_with(b"epsilon.cos.backup_snapshot.v2\0")
        );
        assert_ne!(snap_v1.canonical_bytes(), snap_v2_mem.canonical_bytes());

        let mut snap_v2_proj = snap_v2_mem.clone();
        snap_v2_proj.cos_id = Some(ScopeId::from("cos.lovable"));
        assert_ne!(
            snap_v2_mem.canonical_bytes(),
            snap_v2_proj.canonical_bytes()
        );

        // Legacy v1 JSON without cos_id / memory_* deserializes losslessly (`PR-02`).
        let legacy_fence_json = r#"{
            "session_id": "ua-1",
            "new_home_peer": "peer-b",
            "new_epoch": 2,
            "previous_epoch": 1,
            "issued_at_ms": 500,
            "issuer_public_key_hex": "aa",
            "signature_hex": "sig"
        }"#;
        let parsed_fence: EpochFenceNotice =
            serde_json::from_str(legacy_fence_json).expect("legacy fence");
        assert_eq!(parsed_fence.cos_id, None);
        assert_eq!(parsed_fence.effective_cos_id(), MESH_COS_SCOPE_ID);

        let legacy_snap_json = r#"{
            "session_id": "ua-1",
            "home_peer": "peer-b",
            "epoch": 2,
            "entries_sha256_hex": "bb",
            "entries": [],
            "created_at_ms": 600,
            "issuer_public_key_hex": "aa",
            "signature_hex": "sig"
        }"#;
        let parsed_snap: UserAgentBackupSnapshot =
            serde_json::from_str(legacy_snap_json).expect("legacy snap");
        assert_eq!(parsed_snap.cos_id, None);
        assert_eq!(parsed_snap.memory_markdown, None);
        assert_eq!(parsed_snap.memory_sha256_hex, None);
    }

    #[test]
    fn cos_digest_snapshot_roundtrips_and_handles_minimal_pr02_json() {
        let digest = CosDigestSnapshot {
            generated_at_ms: 42_000,
            projects: vec![
                ProjectCosDigest {
                    slug: ProjectSlug::from("alpha"),
                    title: "Alpha".to_owned(),
                    kind: ProjectKind::Repo,
                    cos_id: Some(ScopeId::from("cos.alpha")),
                    cos_enabled: true,
                    boundary: CosBoundaryPolicy::Standard,
                    pinned_node: Some(PeerId::from("local")),
                    pinned_node_online: true,
                    epoch: Some(1),
                    active_swarms: 2,
                    working_members: 3,
                    blocked_or_stalled_members: 1,
                    open_approvals: 1,
                    open_questions: 2,
                    open_alerts: 0,
                    latest_activity_ms: Some(41_500),
                    memory_summary: Some("Shipping Slice A1".to_owned()),
                    memory_stale: false,
                    memory_updated_at_ms: Some(41_000),
                },
                ProjectCosDigest {
                    slug: ProjectSlug::from("finances"),
                    title: "Finances".to_owned(),
                    kind: ProjectKind::Area,
                    cos_id: None,
                    cos_enabled: false,
                    boundary: CosBoundaryPolicy::Sealed,
                    pinned_node: None,
                    pinned_node_online: false,
                    epoch: None,
                    active_swarms: 0,
                    working_members: 0,
                    blocked_or_stalled_members: 0,
                    open_approvals: 0,
                    open_questions: 0,
                    open_alerts: 0,
                    latest_activity_ms: None,
                    memory_summary: None,
                    memory_stale: false,
                    memory_updated_at_ms: None,
                },
            ],
        };
        let wire = serde_json::to_string(&digest).expect("serialize CosDigestSnapshot");
        assert!(!wire.contains("\"memory_summary\":null"));
        let back: CosDigestSnapshot =
            serde_json::from_str(&wire).expect("deserialize CosDigestSnapshot");
        assert_eq!(back, digest);

        // Minimal PR-02 forward-compatible payload with defaults.
        let minimal = r#"{"projects":[{"slug":"beta","title":"Beta"}]}"#;
        let parsed: CosDigestSnapshot =
            serde_json::from_str(minimal).expect("deserialize minimal CosDigestSnapshot");
        assert_eq!(parsed.generated_at_ms, 0);
        assert_eq!(parsed.projects.len(), 1);
        assert_eq!(parsed.projects[0].kind, ProjectKind::Repo);
        assert_eq!(parsed.projects[0].boundary, CosBoundaryPolicy::Standard);
        assert!(!parsed.projects[0].cos_enabled);
        assert!(!parsed.projects[0].memory_stale);
    }
}
