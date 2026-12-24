//! Pure protocol types for fail-closed receiver-side inbound execution policy,
//! signed remote dispatch (`epsilon/dispatch/1`), and local attention-inbox approvals
//! (`[D68]`, `[D70]`, `PR-08`, `PR-09`, ADR 0019).
//!
//! Performs zero OS or network I/O, strictly uses `BTreeMap` (ADR 0011), and compiles cleanly on
//! `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::mesh::NodeTrustTier;
use crate::model::{ModelConfig, ThinkingLevel};
use crate::project::ProjectSlug;
use crate::rpc::{RpcRequest, ServerFrame};
use crate::session::SessionId;
use crate::swarm::{MemberState, SwarmId, WorkspaceMode};

/// Default maximum permitted TTL for a signed remote dispatch request (5 minutes, proposed).
pub const DEFAULT_MAX_DISPATCH_TTL_MS: u64 = 300_000;

/// Maximum permitted TTL for an owner-signed mobile approval decision (5 minutes, proposed).
pub const MAX_MOBILE_APPROVAL_TTL_MS: u64 = DEFAULT_MAX_DISPATCH_TTL_MS;

/// Current wire schema version for [`MobilePairingBundle`] `#fragment` URIs (`[D52]`).
pub const MOBILE_PAIRING_BUNDLE_VERSION: u32 = 1;

/// Canonical `#fragment`-only scheme prefix for zero-knowledge mobile pairing URIs (`[D52]`).
pub const MOBILE_PAIRING_URI_PREFIX: &str = "epsilon-pair://v1#";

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
    /// Spawn a remote worker without starting its initial turn (`--no-start` / `start: false`).
    SpawnMemberNoStart {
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
            | Self::SpawnMemberNoStart { swarm_id, .. }
            | Self::KillMember { swarm_id, .. }
            | Self::CancelTurn { swarm_id, .. } => swarm_id,
        }
    }

    pub fn member_name(&self) -> &str {
        match self {
            Self::SpawnMember { member_name, .. }
            | Self::SpawnMemberNoStart { member_name, .. }
            | Self::KillMember { member_name, .. }
            | Self::CancelTurn { member_name, .. } => member_name,
        }
    }

    /// Returns the requested [`WorkspaceMode`] when this operation spawns a remote worker.
    pub fn spawn_workspace_mode(&self) -> Option<WorkspaceMode> {
        match self {
            Self::SpawnMember { workspace_mode, .. }
            | Self::SpawnMemberNoStart { workspace_mode, .. } => Some(*workspace_mode),
            Self::KillMember { .. } | Self::CancelTurn { .. } => None,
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
            Self::SpawnMemberNoStart {
                member_name,
                workspace_mode,
                ..
            } => format!(
                "spawn_member:{member_name} ({}, no_start)",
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
            RemoteDispatchOp::SpawnMemberNoStart {
                swarm_id,
                project,
                member_name,
                brief,
                model,
                workspace_mode,
                git_bundle_b64,
                git_ref,
            } => {
                buf.push(4);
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_state: Option<MemberState>,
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
                initial_state,
            } => {
                buf.push(1);
                write_opt_str(&mut buf, session_id.as_ref().map(SessionId::as_str));
                write_len_prefixed_str(&mut buf, member_name);
                if let Some(state) = initial_state {
                    buf.push(1);
                    buf.push(member_state_tag(*state));
                }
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

/// Owner-signed mobile/browser Attention Inbox approval decision bound strictly to
/// `(approval_id, dispatch_id, payload_sha256_hex, target_peer_id, expires_at_ms)`
/// (`[D49]`, `[D52]`, `[D70]`, `PR-08`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMobileApprovalDecision {
    pub approval_id: String,
    pub dispatch_id: String,
    pub payload_sha256_hex: String,
    pub target_peer_id: PeerId,
    pub decision: ApprovalDecisionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub owner_public_key_hex: String,
    pub signature_hex: String,
}

impl SignedMobileApprovalDecision {
    /// Deterministic, length-prefixed, domain-separated canonical signing bytes covering
    /// every field except `signature_hex` (`PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(b"epsilon-mobile-approval-decision-v1\0");
        write_len_prefixed_str(&mut buf, &self.approval_id);
        write_len_prefixed_str(&mut buf, &self.dispatch_id);
        write_len_prefixed_str(&mut buf, &self.payload_sha256_hex);
        write_len_prefixed_str(&mut buf, self.target_peer_id.as_str());
        buf.push(approval_decision_kind_tag(self.decision));
        write_opt_str(&mut buf, self.reason.as_deref());
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.owner_public_key_hex);
        buf
    }
}

/// Encrypted application payload exchanged over a zero-knowledge `RendezvousServer`
/// (`[D49]`, `[D52]`, `[D70]`, ADR 0016, ADR 0017, ADR 0019).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MobileRendezvousMessage {
    RpcRequest(RpcRequest),
    ServerFrame(ServerFrame),
    ApprovalDecision(SignedMobileApprovalDecision),
    PendingApprovalNotice(ApprovalRecord),
}

/// Zero-knowledge mobile/browser QR pairing bundle carrying `SwarmKey` strictly in the
/// URI `#fragment` (never in `?query`) so secrets never reach server logs or `Referer`
/// headers (`[D49]`, `[D52]`, `PR-08`).
///
/// Redacts `swarm_key_hex` in [`fmt::Debug`] and scrubs `swarm_key_hex` bytes in [`Drop`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilePairingBundle {
    pub version: u32,
    pub rendezvous_url: String,
    pub swarm_id: SwarmId,
    pub target_peer_id: PeerId,
    pub swarm_key_hex: String,
}

impl fmt::Debug for MobilePairingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobilePairingBundle")
            .field("version", &self.version)
            .field("rendezvous_url", &self.rendezvous_url)
            .field("swarm_id", &self.swarm_id)
            .field("target_peer_id", &self.target_peer_id)
            .field("swarm_key_hex", &"<redacted>")
            .finish()
    }
}

impl Drop for MobilePairingBundle {
    fn drop(&mut self) {
        // SAFETY: overwriting every initialized byte of `String` with `0u8` keeps it valid UTF-8.
        let bytes = unsafe { self.swarm_key_hex.as_bytes_mut() };
        for b in bytes.iter_mut() {
            // SAFETY: `b` is a valid, aligned, writable pointer to a byte inside `swarm_key_hex`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
        self.swarm_key_hex.clear();
    }
}

impl MobilePairingBundle {
    /// Validate every field of this pairing bundle fail-closed (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        if self.version != MOBILE_PAIRING_BUNDLE_VERSION {
            return Err(format!(
                "unsupported mobile pairing bundle version {} (expected {MOBILE_PAIRING_BUNDLE_VERSION})",
                self.version
            ));
        }
        validate_pairing_rendezvous_url(&self.rendezvous_url)?;
        validate_pairing_swarm_id(self.swarm_id.as_str())?;
        PeerId::parse(self.target_peer_id.as_str())
            .map_err(|_| "invalid target_peer_id in pairing bundle".to_owned())?;
        if !is_strict_64_lower_hex(&self.swarm_key_hex) {
            return Err(
                "invalid swarm_key_hex: must be exactly 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Serialize into a strict `#fragment`-only pairing URI:
    /// `epsilon-pair://v1#url=...&swarm=...&target=...&key=...`
    pub fn to_pairing_uri(&self) -> Result<String, String> {
        self.validate()?;
        let url_enc = percent_encode_component(&self.rendezvous_url);
        let swarm_enc = percent_encode_component(self.swarm_id.as_str());
        let target_enc = percent_encode_component(self.target_peer_id.as_str());
        Ok(format!(
            "{MOBILE_PAIRING_URI_PREFIX}url={url_enc}&swarm={swarm_enc}&target={target_enc}&key={}",
            self.swarm_key_hex
        ))
    }

    /// Parse and validate a strict `#fragment`-only `epsilon-pair://v1#...` pairing URI.
    ///
    /// Rejects any `?query` component, missing `#fragment`, duplicate/unknown keys,
    /// non-64-lowercase-hex keys, invalid URLs, or invalid `SwarmId`/`PeerId` fail-closed.
    pub fn from_pairing_uri(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("pairing URI must not be empty".to_owned());
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("pairing URI must not contain control characters".to_owned());
        }
        let Some((before_hash, fragment)) = trimmed.split_once('#') else {
            return Err(
                "pairing URI must place parameters strictly in the '#fragment' (missing '#')"
                    .to_owned(),
            );
        };
        if before_hash.contains('?') {
            return Err(
                "pairing URI forbids '?query' parameters; secrets must live strictly in '#fragment'"
                    .to_owned(),
            );
        }
        if before_hash != "epsilon-pair://v1" {
            return Err("invalid pairing URI prefix: expected 'epsilon-pair://v1'".to_owned());
        }
        if fragment.is_empty() || fragment.contains('#') || fragment.contains('?') {
            return Err(
                "invalid pairing URI fragment: must be non-empty key=value pairs without nested '#' or '?'"
                    .to_owned(),
            );
        }

        struct SecretSlot(Option<String>);
        impl Drop for SecretSlot {
            fn drop(&mut self) {
                if let Some(ref mut s) = self.0 {
                    // SAFETY: overwriting every initialized byte with 0u8 preserves valid UTF-8.
                    let bytes = unsafe { s.as_bytes_mut() };
                    for b in bytes.iter_mut() {
                        // SAFETY: `b` is a valid, aligned, writable byte inside `s`.
                        unsafe { std::ptr::write_volatile(b, 0) };
                    }
                    compiler_fence(Ordering::SeqCst);
                    s.clear();
                }
            }
        }

        let mut url_val: Option<String> = None;
        let mut swarm_val: Option<String> = None;
        let mut target_val: Option<String> = None;
        let mut key_val = SecretSlot(None);

        for part in fragment.split('&') {
            let Some((k, v)) = part.split_once('=') else {
                return Err("malformed pairing URI fragment segment: expected key=value".to_owned());
            };
            let decoded = percent_decode_component(v)?;
            match k {
                "url" => {
                    if url_val.replace(decoded).is_some() {
                        return Err("duplicate 'url' in pairing URI fragment".to_owned());
                    }
                }
                "swarm" => {
                    if swarm_val.replace(decoded).is_some() {
                        return Err("duplicate 'swarm' in pairing URI fragment".to_owned());
                    }
                }
                "target" => {
                    if target_val.replace(decoded).is_some() {
                        return Err("duplicate 'target' in pairing URI fragment".to_owned());
                    }
                }
                "key" => {
                    if let Some(mut old) = key_val.0.replace(decoded) {
                        let _scrub = SecretSlot(Some(std::mem::take(&mut old)));
                        return Err("duplicate 'key' in pairing URI fragment".to_owned());
                    }
                }
                _ => {
                    return Err("unknown parameter in pairing URI fragment".to_owned());
                }
            }
        }

        let bundle =
            Self {
                version: MOBILE_PAIRING_BUNDLE_VERSION,
                rendezvous_url: url_val
                    .ok_or_else(|| "missing 'url' parameter in pairing URI fragment".to_owned())?,
                swarm_id: SwarmId::from(swarm_val.ok_or_else(|| {
                    "missing 'swarm' parameter in pairing URI fragment".to_owned()
                })?),
                target_peer_id: PeerId::from(target_val.ok_or_else(|| {
                    "missing 'target' parameter in pairing URI fragment".to_owned()
                })?),
                swarm_key_hex: key_val
                    .0
                    .take()
                    .ok_or_else(|| "missing 'key' parameter in pairing URI fragment".to_owned())?,
            };
        bundle.validate()?;
        Ok(bundle)
    }
}

fn approval_decision_kind_tag(kind: ApprovalDecisionKind) -> u8 {
    match kind {
        ApprovalDecisionKind::ApproveOnce => 1,
        ApprovalDecisionKind::ApproveForSwarm => 2,
        ApprovalDecisionKind::Deny => 3,
    }
}

fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_pairing_swarm_id(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_DISPATCH_ID_LEN {
        return Err(format!(
            "invalid swarm_id: must be 1..={MAX_DISPATCH_ID_LEN} bytes"
        ));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(
            "invalid swarm_id: must not contain whitespace, control chars, or path separators"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_pairing_rendezvous_url(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err("invalid rendezvous_url: must be 1..=2048 bytes".to_owned());
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(
            "invalid rendezvous_url: must not contain whitespace or control characters".to_owned(),
        );
    }
    if raw.contains('?') || raw.contains('#') {
        return Err(
            "invalid rendezvous_url: must not contain '?' query or '#' fragment".to_owned(),
        );
    }
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(
            "invalid rendezvous_url: scheme must be 'https://' or loopback 'http://'".to_owned(),
        );
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("invalid rendezvous_url: missing host".to_owned());
    }
    if authority.contains('@') {
        return Err("invalid rendezvous_url: embedded credentials are forbidden".to_owned());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return Err("invalid rendezvous_url: malformed IPv6 host".to_owned());
        };
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return Err("invalid rendezvous_url: malformed port suffix".to_owned());
            };
            validate_url_port(port)?;
        }
        ipv6
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(
                "invalid rendezvous_url: unbracketed IPv6 or duplicate ':' in host".to_owned(),
            );
        }
        validate_url_port(port)?;
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err("invalid rendezvous_url: empty host".to_owned());
    }
    let is_loopback =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    if !is_https && !is_loopback {
        return Err(
            "invalid rendezvous_url: plaintext 'http://' is only permitted for loopback hosts"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_url_port(port: &str) -> Result<(), String> {
    let parsed: u16 = port
        .parse()
        .map_err(|_| "invalid rendezvous_url port".to_owned())?;
    if parsed == 0 {
        return Err("invalid rendezvous_url port '0'".to_owned());
    }
    Ok(())
}

fn percent_encode_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn percent_decode_component(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in pairing URI".to_owned());
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| "invalid hex digit in pairing URI percent-encoding".to_owned())?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| "invalid hex digit in pairing URI percent-encoding".to_owned())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in pairing URI parameter".to_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

fn member_state_tag(state: MemberState) -> u8 {
    match state {
        MemberState::Working => 1,
        MemberState::Waiting => 2,
        MemberState::Stopped => 3,
        MemberState::Killed => 4,
    }
}

fn workspace_mode_tag(mode: WorkspaceMode) -> u8 {
    match mode {
        WorkspaceMode::Inherit => 1,
        WorkspaceMode::Worktree => 2,
        WorkspaceMode::Fork => 3,
        WorkspaceMode::None => 4,
        WorkspaceMode::Isolated => 5,
    }
}

fn workspace_mode_str(mode: WorkspaceMode) -> &'static str {
    match mode {
        WorkspaceMode::None => "none",
        WorkspaceMode::Isolated => "isolated",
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

    #[test]
    fn signed_mobile_approval_canonical_bytes_bind_every_field() {
        let base = SignedMobileApprovalDecision {
            approval_id: "appr-1".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            payload_sha256_hex: "aa".repeat(32),
            target_peer_id: PeerId::from("peer-laptop"),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: 1_000,
            expires_at_ms: 61_000,
            owner_public_key_hex: "11".repeat(32),
            signature_hex: "22".repeat(64),
        };
        let mut diff_sig = base.clone();
        diff_sig.signature_hex = "33".repeat(64);
        assert_eq!(base.canonical_bytes(), diff_sig.canonical_bytes());

        let mut diff_appr = base.clone();
        diff_appr.approval_id = "appr-2".to_owned();
        assert_ne!(base.canonical_bytes(), diff_appr.canonical_bytes());

        let mut diff_disp = base.clone();
        diff_disp.dispatch_id = "disp-2".to_owned();
        assert_ne!(base.canonical_bytes(), diff_disp.canonical_bytes());

        let mut diff_sha = base.clone();
        diff_sha.payload_sha256_hex = "ab".repeat(32);
        assert_ne!(base.canonical_bytes(), diff_sha.canonical_bytes());

        let mut diff_target = base.clone();
        diff_target.target_peer_id = PeerId::from("peer-other");
        assert_ne!(base.canonical_bytes(), diff_target.canonical_bytes());

        let mut diff_decision = base.clone();
        diff_decision.decision = ApprovalDecisionKind::Deny;
        assert_ne!(base.canonical_bytes(), diff_decision.canonical_bytes());

        let mut diff_reason = base.clone();
        diff_reason.reason = Some("nope".to_owned());
        assert_ne!(base.canonical_bytes(), diff_reason.canonical_bytes());

        let mut diff_issued = base.clone();
        diff_issued.issued_at_ms = 1_001;
        assert_ne!(base.canonical_bytes(), diff_issued.canonical_bytes());

        let mut diff_expires = base.clone();
        diff_expires.expires_at_ms = 61_001;
        assert_ne!(base.canonical_bytes(), diff_expires.canonical_bytes());

        let mut diff_owner = base.clone();
        diff_owner.owner_public_key_hex = "44".repeat(32);
        assert_ne!(base.canonical_bytes(), diff_owner.canonical_bytes());
    }

    #[test]
    fn mobile_rendezvous_message_roundtrips_all_variants() {
        use crate::event::DaemonEvent;
        use crate::rpc::{EventEnvelope, EventScope, RpcResponse};
        use crate::session::SessionState;

        let req_msg = MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            1u64,
            "inbox.list",
            serde_json::json!({"pending_only": true}),
        ));
        let resp_msg = MobileRendezvousMessage::ServerFrame(ServerFrame::Response(
            RpcResponse::ok(1u64, serde_json::Value::Null),
        ));
        let ev_msg = MobileRendezvousMessage::ServerFrame(ServerFrame::event(EventEnvelope {
            seq: 7,
            scope: EventScope::Global,
            event: DaemonEvent::SessionStateChanged {
                session_id: SessionId::from("sess-1"),
                state: SessionState::Idle,
            },
        }));
        let decision_msg =
            MobileRendezvousMessage::ApprovalDecision(SignedMobileApprovalDecision {
                approval_id: "appr-1".to_owned(),
                dispatch_id: "disp-1".to_owned(),
                payload_sha256_hex: "aa".repeat(32),
                target_peer_id: PeerId::from("peer-laptop"),
                decision: ApprovalDecisionKind::ApproveOnce,
                reason: None,
                issued_at_ms: 1_000,
                expires_at_ms: 61_000,
                owner_public_key_hex: "11".repeat(32),
                signature_hex: "22".repeat(64),
            });
        let notice_msg = MobileRendezvousMessage::PendingApprovalNotice(ApprovalRecord {
            approval_id: "appr-1".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            requester_peer: PeerId::from("peer-dev"),
            requester_label: "dev-server".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id: SwarmId::from("sw-1"),
            project: ProjectSlug::from("epsilon"),
            op_summary: "spawn_member worker-1".to_owned(),
            payload_sha256_hex: "aa".repeat(32),
            request: sample_req("disp-1", "brief"),
            status: ApprovalStatus::Pending,
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            decided_at_ms: None,
            decided_by: None,
        });

        for msg in [req_msg, resp_msg, ev_msg, decision_msg, notice_msg] {
            let wire = serde_json::to_string(&msg).expect("serialize MobileRendezvousMessage");
            let decoded: MobileRendezvousMessage =
                serde_json::from_str(&wire).expect("deserialize MobileRendezvousMessage");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn mobile_pairing_bundle_fragment_uri_roundtrips_and_rejects_query_leaks() {
        let key = "0123456789abcdef".repeat(4);
        let bundle = MobilePairingBundle {
            version: MOBILE_PAIRING_BUNDLE_VERSION,
            rendezvous_url: "https://rendezvous.example.invalid:8443/api".to_owned(),
            swarm_id: SwarmId::from("sw-alpha"),
            target_peer_id: PeerId::from("peer_laptop_01"),
            swarm_key_hex: key.clone(),
        };
        let dbg = format!("{bundle:?}");
        assert!(!dbg.contains(&key));
        assert!(dbg.contains("<redacted>"));

        let uri = bundle.to_pairing_uri().expect("serialize pairing URI");
        assert!(uri.starts_with(MOBILE_PAIRING_URI_PREFIX));
        assert!(!uri.contains('?'));

        let parsed = MobilePairingBundle::from_pairing_uri(&uri).expect("parse pairing URI");
        assert_eq!(parsed, bundle);

        // Reject key in ?query
        let query_uri = format!(
            "epsilon-pair://v1?key={key}#url=https%3A%2F%2Frendezvous.example.invalid&swarm=sw-1&target=peer-1&key={key}"
        );
        assert!(MobilePairingBundle::from_pairing_uri(&query_uri).is_err());

        // Reject missing #fragment
        assert!(
            MobilePairingBundle::from_pairing_uri(
                "epsilon-pair://v1?url=https://rendezvous.example.invalid"
            )
            .is_err()
        );

        // Reject non-64-lower-hex key (uppercase / short)
        let upper_uri = uri.replace(&key, &"A".repeat(64));
        assert!(MobilePairingBundle::from_pairing_uri(&upper_uri).is_err());
        let short_uri = uri.replace(&key, "abcd");
        assert!(MobilePairingBundle::from_pairing_uri(&short_uri).is_err());

        // Reject plaintext http on non-loopback
        let plain_remote = MobilePairingBundle {
            version: 1,
            rendezvous_url: "http://rendezvous.example.invalid".to_owned(),
            swarm_id: SwarmId::from("sw-1"),
            target_peer_id: PeerId::from("peer-1"),
            swarm_key_hex: key.clone(),
        };
        assert!(plain_remote.to_pairing_uri().is_err());

        // Loopback http is permitted
        let loopback = MobilePairingBundle {
            version: 1,
            rendezvous_url: "http://127.0.0.1:8080".to_owned(),
            swarm_id: SwarmId::from("sw-1"),
            target_peer_id: PeerId::from("peer-1"),
            swarm_key_hex: key,
        };
        let loopback_uri = loopback.to_pairing_uri().expect("loopback http allowed");
        assert_eq!(
            MobilePairingBundle::from_pairing_uri(&loopback_uri).expect("parse loopback"),
            loopback
        );
    }

    #[test]
    fn dispatch_workspace_mode_tags_preserve_legacy_and_distinguish_all_five_modes() {
        assert_eq!(workspace_mode_tag(WorkspaceMode::Inherit), 1);
        assert_eq!(workspace_mode_tag(WorkspaceMode::Worktree), 2);
        assert_eq!(workspace_mode_tag(WorkspaceMode::Fork), 3);
        assert_eq!(workspace_mode_tag(WorkspaceMode::None), 4);
        assert_eq!(workspace_mode_tag(WorkspaceMode::Isolated), 5);

        let mut tags = std::collections::BTreeSet::new();
        let mut strs = std::collections::BTreeSet::new();
        for mode in [
            WorkspaceMode::None,
            WorkspaceMode::Isolated,
            WorkspaceMode::Inherit,
            WorkspaceMode::Worktree,
            WorkspaceMode::Fork,
        ] {
            assert!(tags.insert(workspace_mode_tag(mode)));
            assert!(strs.insert(workspace_mode_str(mode)));
            assert_eq!(workspace_mode_str(mode), mode.as_str());
        }
    }

    #[test]
    fn mesh_04_spawn_member_no_start_and_admitted_initial_state_canonical_bytes_and_serde() {
        let start_req = sample_req("disp-1", "hello");
        let mut no_start_req = sample_req("disp-1", "hello");
        no_start_req.op = RemoteDispatchOp::SpawnMemberNoStart {
            swarm_id: SwarmId::from("sw-1"),
            project: ProjectSlug::from("epsilon"),
            member_name: "worker-1".to_owned(),
            brief: "hello".to_owned(),
            model: Some(ModelConfig::new("gemini-4-neon")),
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        };
        assert_ne!(
            start_req.canonical_payload_bytes(),
            no_start_req.canonical_payload_bytes(),
            "SpawnMember and SpawnMemberNoStart must have distinct canonical payload hashes"
        );
        assert_eq!(
            no_start_req.op.spawn_workspace_mode(),
            Some(WorkspaceMode::Worktree)
        );

        let ack_legacy = DispatchAck {
            dispatch_id: "disp-1".to_owned(),
            status: DispatchAckStatus::Admitted {
                session_id: Some(SessionId::from("sess-1")),
                member_name: "worker-1".to_owned(),
                initial_state: None,
            },
            responder_peer: PeerId::from("peer-laptop"),
            handled_at_ms: 2_000,
            signature_hex: String::new(),
        };
        let ack_waiting = DispatchAck {
            status: DispatchAckStatus::Admitted {
                session_id: Some(SessionId::from("sess-1")),
                member_name: "worker-1".to_owned(),
                initial_state: Some(MemberState::Waiting),
            },
            ..ack_legacy.clone()
        };
        let ack_working = DispatchAck {
            status: DispatchAckStatus::Admitted {
                session_id: Some(SessionId::from("sess-1")),
                member_name: "worker-1".to_owned(),
                initial_state: Some(MemberState::Working),
            },
            ..ack_legacy.clone()
        };
        assert_ne!(ack_legacy.canonical_bytes(), ack_waiting.canonical_bytes());
        assert_ne!(ack_waiting.canonical_bytes(), ack_working.canonical_bytes());

        // Legacy JSON omitting `initial_state` deserializes cleanly with `None`.
        let legacy_json = r#"{"status":"admitted","session_id":"sess-1","member_name":"worker-1"}"#;
        let decoded: DispatchAckStatus = serde_json::from_str(legacy_json).expect("legacy decode");
        assert_eq!(decoded, ack_legacy.status);
    }
}
