//! Pure protocol types for fail-closed receiver-side inbound execution policy,
//! signed remote dispatch (`epsilon/dispatch/1`), and local attention-inbox approvals
//! (`[D68]`, `[D70]`, `PR-08`, `PR-09`, ADR 0019).
//!
//! Performs zero OS or network I/O, strictly uses `BTreeMap` (ADR 0011), and compiles cleanly on
//! `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::mesh::NodeTrustTier;
use crate::model::{ModelConfig, ThinkingLevel};
use crate::project::ProjectSlug;
use crate::session::SessionId;
use crate::swarm::{SwarmId, WorkspaceMode};

/// Default maximum permitted TTL for a signed remote dispatch request (5 minutes, proposed).
pub const DEFAULT_MAX_DISPATCH_TTL_MS: u64 = 300_000;

/// Default maximum concurrent remote-dispatched workers admitted on a receiving node (proposed).
pub const DEFAULT_MAX_CONCURRENT_REMOTE_WORKERS: usize = 8;

/// Maximum length in bytes for a validated `dispatch_id` or `approval_id` (`PR-08`).
pub const MAX_DISPATCH_ID_LEN: usize = 128;

/// Receiver-side inbound execution admission mode (`[D68]`, ADR 0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundPolicyMode {
    Off,
    Ask,
    Auto,
}

impl InboundPolicyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Ask => "ask",
            Self::Auto => "auto",
        }
    }
}

impl fmt::Display for InboundPolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-project inbound dispatch override (`[D68]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInboundPolicy {
    pub mode: InboundPolicyMode,
    #[serde(default)]
    pub allowed_peers: Vec<PeerId>,
}

fn default_off_mode() -> InboundPolicyMode {
    InboundPolicyMode::Off
}

fn default_ask_mode() -> InboundPolicyMode {
    InboundPolicyMode::Ask
}

fn default_max_dispatch_ttl_ms() -> u64 {
    DEFAULT_MAX_DISPATCH_TTL_MS
}

fn default_max_concurrent_remote_workers() -> usize {
    DEFAULT_MAX_CONCURRENT_REMOTE_WORKERS
}

/// Local-only, mesh-immutable receiver-side inbound execution policy (`<home>/inbound-policy.json`,
/// mode `0600`, `[D68]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundPolicyConfig {
    #[serde(default = "default_off_mode")]
    pub default_unknown: InboundPolicyMode,
    #[serde(default = "default_ask_mode")]
    pub default_dev_server: InboundPolicyMode,
    #[serde(default = "default_off_mode")]
    pub default_ephemeral_vm: InboundPolicyMode,
    #[serde(default)]
    pub per_project: BTreeMap<ProjectSlug, ProjectInboundPolicy>,
    #[serde(default)]
    pub per_peer: BTreeMap<PeerId, InboundPolicyMode>,
    #[serde(default = "default_max_dispatch_ttl_ms")]
    pub max_dispatch_ttl_ms: u64,
    #[serde(default = "default_max_concurrent_remote_workers")]
    pub max_concurrent_remote_workers: usize,
}

impl Default for InboundPolicyConfig {
    fn default() -> Self {
        Self {
            default_unknown: InboundPolicyMode::Off,
            default_dev_server: InboundPolicyMode::Ask,
            default_ephemeral_vm: InboundPolicyMode::Off,
            per_project: BTreeMap::new(),
            per_peer: BTreeMap::new(),
            max_dispatch_ttl_ms: DEFAULT_MAX_DISPATCH_TTL_MS,
            max_concurrent_remote_workers: DEFAULT_MAX_CONCURRENT_REMOTE_WORKERS,
        }
    }
}

/// Remote swarm operation dispatched over `ALPN_DISPATCH` (`epsilon/dispatch/1`, `[D68]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RemoteDispatchOp {
    SpawnMember {
        swarm_id: SwarmId,
        project: ProjectSlug,
        member_name: String,
        brief: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<ModelConfig>,
        workspace_mode: WorkspaceMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_bundle_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
    },
    KillMember {
        swarm_id: SwarmId,
        member_name: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        recursive: bool,
    },
    CancelTurn {
        swarm_id: SwarmId,
        member_name: String,
    },
}

impl RemoteDispatchOp {
    pub fn swarm_id(&self) -> &SwarmId {
        match self {
            Self::SpawnMember { swarm_id, .. }
            | Self::KillMember { swarm_id, .. }
            | Self::CancelTurn { swarm_id, .. } => swarm_id,
        }
    }

    pub fn member_name(&self) -> &str {
        match self {
            Self::SpawnMember { member_name, .. }
            | Self::KillMember { member_name, .. }
            | Self::CancelTurn { member_name, .. } => member_name,
        }
    }

    /// Deterministic human-readable summary displayed in the Attention Inbox (`[D70]`).
    pub fn op_summary(&self) -> String {
        match self {
            Self::SpawnMember {
                member_name,
                workspace_mode,
                ..
            } => format!(
                "spawn_member:{member_name} ({})",
                workspace_mode_str(*workspace_mode)
            ),
            Self::KillMember {
                member_name,
                force,
                recursive,
                ..
            } => format!("kill_member:{member_name} (force={force}, recursive={recursive})"),
            Self::CancelTurn { member_name, .. } => format!("cancel_turn:{member_name}"),
        }
    }
}

/// Cryptographically signed remote dispatch request (`ALPN_DISPATCH`, `[D68]`, `[D70]`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteDispatchRequest {
    pub dispatch_id: String,
    pub requester_peer: PeerId,
    pub target_peer: PeerId,
    pub swarm_id: SwarmId,
    pub project: ProjectSlug,
    pub op: RemoteDispatchOp,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub payload_sha256_hex: String,
    pub signature_hex: String,
}

impl RemoteDispatchRequest {
    /// Deterministic, length-prefixed, domain-separated canonical bytes of the dispatch payload
    /// hashed into `payload_sha256_hex` (`PR-01`, `PR-08`).
    pub fn canonical_payload_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-dispatch-payload-v1\0");
        write_len_prefixed_str(&mut buf, self.swarm_id.as_str());
        write_len_prefixed_str(&mut buf, self.project.as_str());
        match &self.op {
            RemoteDispatchOp::SpawnMember {
                swarm_id,
                project,
                member_name,
                brief,
                model,
                workspace_mode,
                git_bundle_b64,
                git_ref,
            } => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, swarm_id.as_str());
                write_len_prefixed_str(&mut buf, project.as_str());
                write_len_prefixed_str(&mut buf, member_name);
                write_len_prefixed_str(&mut buf, brief);
                write_opt_model_config(&mut buf, model.as_ref());
                buf.push(workspace_mode_tag(*workspace_mode));
                write_opt_str(&mut buf, git_bundle_b64.as_deref());
                write_opt_str(&mut buf, git_ref.as_deref());
            }
            RemoteDispatchOp::KillMember {
                swarm_id,
                member_name,
                force,
                recursive,
            } => {
                buf.push(2);
                write_len_prefixed_str(&mut buf, swarm_id.as_str());
                write_len_prefixed_str(&mut buf, member_name);
                buf.push(u8::from(*force));
                buf.push(u8::from(*recursive));
            }
            RemoteDispatchOp::CancelTurn {
                swarm_id,
                member_name,
            } => {
                buf.push(3);
                write_len_prefixed_str(&mut buf, swarm_id.as_str());
                write_len_prefixed_str(&mut buf, member_name);
            }
        }
        buf
    }

    /// Deterministic, length-prefixed, domain-separated canonical signing bytes signed by
    /// `requester_peer`'s Ed25519 identity key (`PR-08`).
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-dispatch-req-v1\0");
        write_len_prefixed_str(&mut buf, &self.dispatch_id);
        write_len_prefixed_str(&mut buf, self.requester_peer.as_str());
        write_len_prefixed_str(&mut buf, self.target_peer.as_str());
        write_len_prefixed_str(&mut buf, self.swarm_id.as_str());
        write_len_prefixed_str(&mut buf, self.project.as_str());
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.payload_sha256_hex);
        buf
    }
}

/// Terminal or pending status returned inside a signed [`DispatchAck`] (`[D68]`, `PR-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DispatchAckStatus {
    Admitted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
        member_name: String,
    },
    PendingApproval {
        approval_id: String,
        expires_at_ms: u64,
    },
    Denied {
        reason: String,
    },
    Expired {
        reason: String,
    },
    DirtyWorktreeBlocked {
        member_name: String,
        dirty_summary: String,
    },
    Killed {
        member_name: String,
    },
}

impl DispatchAckStatus {
    /// Returns `true` iff this status represents a final, cacheable outcome in
    /// `dispatch_dedup.jsonl` (i.e. anything other than `PendingApproval`).
    pub fn is_final(&self) -> bool {
        !matches!(self, Self::PendingApproval { .. })
    }
}

/// Signed acknowledgement returned by the receiving node on `ALPN_DISPATCH` (`[D68]`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchAck {
    pub dispatch_id: String,
    pub status: DispatchAckStatus,
    pub responder_peer: PeerId,
    pub handled_at_ms: u64,
    pub signature_hex: String,
}

impl DispatchAck {
    /// Deterministic, length-prefixed, domain-separated canonical signing payload (`PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(192);
        buf.extend_from_slice(b"epsilon-dispatch-ack-v1\0");
        write_len_prefixed_str(&mut buf, &self.dispatch_id);
        write_len_prefixed_str(&mut buf, self.responder_peer.as_str());
        buf.extend_from_slice(&self.handled_at_ms.to_be_bytes());
        match &self.status {
            DispatchAckStatus::Admitted {
                session_id,
                member_name,
            } => {
                buf.push(1);
                write_opt_str(&mut buf, session_id.as_ref().map(SessionId::as_str));
                write_len_prefixed_str(&mut buf, member_name);
            }
            DispatchAckStatus::PendingApproval {
                approval_id,
                expires_at_ms,
            } => {
                buf.push(2);
                write_len_prefixed_str(&mut buf, approval_id);
                buf.extend_from_slice(&expires_at_ms.to_be_bytes());
            }
            DispatchAckStatus::Denied { reason } => {
                buf.push(3);
                write_len_prefixed_str(&mut buf, reason);
            }
            DispatchAckStatus::Expired { reason } => {
                buf.push(4);
                write_len_prefixed_str(&mut buf, reason);
            }
            DispatchAckStatus::DirtyWorktreeBlocked {
                member_name,
                dirty_summary,
            } => {
                buf.push(5);
                write_len_prefixed_str(&mut buf, member_name);
                write_len_prefixed_str(&mut buf, dirty_summary);
            }
            DispatchAckStatus::Killed { member_name } => {
                buf.push(6);
                write_len_prefixed_str(&mut buf, member_name);
            }
        }
        buf
    }
}

/// Wire frame multiplexed on `ALPN_DISPATCH` (`epsilon/dispatch/1`, `[D68]`, ADR 0019).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum DispatchWireFrame {
    Request(RemoteDispatchRequest),
    Ack(DispatchAck),
}

/// Lifecycle state of a local Attention Inbox approval record (`[D70]`, ADR 0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    ApprovedOnce,
    ApprovedForSwarm,
    Denied,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ApprovedOnce => "approved_once",
            Self::ApprovedForSwarm => "approved_for_swarm",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for ApprovalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Owner decision applied to a pending [`ApprovalRecord`] (`[D70]`, ADR 0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    ApproveOnce,
    ApproveForSwarm,
    Deny,
}

/// Durable Attention Inbox approval item persisted in `<home>/mesh/approvals.jsonl` (`[D70]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub dispatch_id: String,
    pub requester_peer: PeerId,
    pub requester_label: String,
    pub requester_tier: NodeTrustTier,
    pub swarm_id: SwarmId,
    pub project: ProjectSlug,
    pub op_summary: String,
    pub payload_sha256_hex: String,
    pub request: RemoteDispatchRequest,
    pub status: ApprovalStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => buf.push(0),
        Some(v) => {
            buf.push(1);
            write_len_prefixed_str(buf, v);
        }
    }
}

fn write_opt_u32(buf: &mut Vec<u8>, v: Option<u32>) {
    match v {
        None => buf.push(0),
        Some(n) => {
            buf.push(1);
            buf.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn write_opt_model_config(buf: &mut Vec<u8>, model: Option<&ModelConfig>) {
    match model {
        None => buf.push(0),
        Some(cfg) => {
            buf.push(1);
            write_len_prefixed_str(buf, &cfg.model);
            buf.push(thinking_level_tag(cfg.thinking_level));
            write_opt_u32(buf, cfg.thinking_budget);
            match cfg.temperature {
                None => buf.push(0),
                Some(t) => {
                    buf.push(1);
                    let normalized = if t == 0.0 {
                        0.0f32.to_bits()
                    } else {
                        t.to_bits()
                    };
                    buf.extend_from_slice(&normalized.to_be_bytes());
                }
            }
            write_opt_u32(buf, cfg.max_output_tokens);
            write_opt_str(buf, cfg.cached_content.as_deref());
            buf.push(u8::from(cfg.google_search));
            buf.push(u8::from(cfg.url_context));
            buf.push(u8::from(cfg.code_execution));
            buf.push(u8::from(cfg.persistent_mode));
        }
    }
}

fn thinking_level_tag(level: ThinkingLevel) -> u8 {
    match level {
        ThinkingLevel::Off => 0,
        ThinkingLevel::Minimal => 1,
        ThinkingLevel::Low => 2,
        ThinkingLevel::Medium => 3,
        ThinkingLevel::High => 4,
        ThinkingLevel::XHigh => 5,
        ThinkingLevel::Max => 6,
    }
}

fn workspace_mode_tag(mode: WorkspaceMode) -> u8 {
    match mode {
        WorkspaceMode::Inherit => 1,
        WorkspaceMode::Worktree => 2,
        WorkspaceMode::Fork => 3,
    }
}

fn workspace_mode_str(mode: WorkspaceMode) -> &'static str {
    match mode {
        WorkspaceMode::Inherit => "inherit",
        WorkspaceMode::Worktree => "worktree",
        WorkspaceMode::Fork => "fork",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(dispatch_id: &str, brief: &str) -> RemoteDispatchRequest {
        RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: PeerId::from("peer-dev"),
            target_peer: PeerId::from("peer-laptop"),
            swarm_id: SwarmId::from("sw-1"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-1"),
                project: ProjectSlug::from("epsilon"),
                member_name: "worker-1".to_owned(),
                brief: brief.to_owned(),
                model: Some(ModelConfig::new("gemini-4-neon")),
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: 1_000,
            expires_at_ms: 61_000,
            payload_sha256_hex: "aa".repeat(32),
            signature_hex: "bb".repeat(64),
        }
    }

    #[test]
    fn canonical_bytes_are_domain_separated_and_injective() {
        let req_a = sample_req("disp-1|x", "hello");
        let mut req_b = sample_req("disp-1", "hello");
        req_b.requester_peer = PeerId::from("x|peer-dev");
        assert_ne!(
            req_a.canonical_signing_bytes(),
            req_b.canonical_signing_bytes()
        );
        assert_ne!(
            req_a.canonical_payload_bytes(),
            req_a.canonical_signing_bytes()
        );

        let req_diff_brief = sample_req("disp-1|x", "hello!");
        assert_ne!(
            req_a.canonical_payload_bytes(),
            req_diff_brief.canonical_payload_bytes()
        );

        let ack_a = DispatchAck {
            dispatch_id: "disp-1".to_owned(),
            status: DispatchAckStatus::DirtyWorktreeBlocked {
                member_name: "worker-1".to_owned(),
                dirty_summary: "2 uncommitted file(s)".to_owned(),
            },
            responder_peer: PeerId::from("peer-laptop"),
            handled_at_ms: 2_000,
            signature_hex: String::new(),
        };
        let ack_b = DispatchAck {
            dispatch_id: "disp-1".to_owned(),
            status: DispatchAckStatus::Killed {
                member_name: "worker-1".to_owned(),
            },
            responder_peer: PeerId::from("peer-laptop"),
            handled_at_ms: 2_000,
            signature_hex: String::new(),
        };
        assert_ne!(ack_a.canonical_bytes(), ack_b.canonical_bytes());
        assert_ne!(ack_a.canonical_bytes(), req_a.canonical_signing_bytes());
    }

    #[test]
    fn policy_config_default_and_wire_frame_roundtrip() {
        let cfg = InboundPolicyConfig::default();
        assert_eq!(cfg.default_unknown, InboundPolicyMode::Off);
        assert_eq!(cfg.default_dev_server, InboundPolicyMode::Ask);
        assert_eq!(cfg.default_ephemeral_vm, InboundPolicyMode::Off);
        assert_eq!(cfg.max_dispatch_ttl_ms, DEFAULT_MAX_DISPATCH_TTL_MS);
        assert_eq!(
            cfg.max_concurrent_remote_workers,
            DEFAULT_MAX_CONCURRENT_REMOTE_WORKERS
        );

        let frame = DispatchWireFrame::Request(sample_req("disp-9", "run checks"));
        let wire = serde_json::to_string(&frame).expect("serialize frame");
        let parsed: DispatchWireFrame = serde_json::from_str(&wire).expect("parse frame");
        assert_eq!(parsed, frame);
    }
}
