use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::agent::AgentDisposition;
use crate::bus::PeerId;
use crate::card::{CardPayload, CardResponsePayload};
use crate::model::ModelConfig;
use crate::project::ProjectSlug;
use crate::session::SessionId;

/// Unique identifier for a coordinated multi-agent swarm (ADR 0007).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

/// Workspace isolation mode assigned to an agent or scope (`OPP-03`, `[D80]`, `[D85]`, ADR 0008, ADR 0021).
///
/// Five orthogonal modes:
/// - `None`: no repository checkout; clean read-only or scratch `cwd`.
/// - `Isolated`: private `0700` non-git state directory (`<home>/scopes/<scope_id>/workspace/`)
///   holding durable `memory/MEMORY.md` and notes without touching any project repository.
/// - `Inherit` (default for `PR-02` backwards compatibility): share parent/base checkout.
/// - `Worktree`: isolated git worktree / `hyperrepo` workspace on its own branch.
/// - `Fork`: isolated workspace cloned/forked from a sibling agent's workspace.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    None,
    Isolated,
    #[default]
    Inherit,
    Worktree,
    Fork,
}

impl WorkspaceMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Isolated => "isolated",
            Self::Inherit => "inherit",
            Self::Worktree => "worktree",
            Self::Fork => "fork",
        }
    }
}

impl fmt::Display for WorkspaceMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WorkspaceMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "isolated" => Ok(Self::Isolated),
            "inherit" => Ok(Self::Inherit),
            "worktree" => Ok(Self::Worktree),
            "fork" => Ok(Self::Fork),
            other => Err(format!(
                "unknown workspace mode '{other}' (expected none, isolated, inherit, worktree, or fork)"
            )),
        }
    }
}

/// Durable per-member monotonic fault & block delivery counters persisted in `ScopeSyncLog` and
/// `roster.json` (`#7 §3.1`, `F2-H1`). Eliminates ephemeral RAM fault coalescer queues so pending
/// unsubscribed faults are derived purely from `fault_acked_epoch < fault_epoch`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MemberFaultCounters {
    /// Monotonically incremented each time the member enters `AgentDisposition::Faulted`.
    #[serde(default)]
    pub fault_epoch: u64,
    /// Highest `fault_epoch` durably delivered to a live parent/ancestor via `SessionAppend`.
    #[serde(default)]
    pub fault_acked_epoch: u64,
    /// Monotonically incremented each time the member enters `Blocked` requiring parent triage.
    #[serde(default)]
    pub block_epoch: u64,
    /// Highest `block_epoch` durably acknowledged to a live parent/ancestor.
    #[serde(default)]
    pub block_acked_epoch: u64,
}

impl MemberFaultCounters {
    pub const fn is_zero(&self) -> bool {
        self.fault_epoch == 0
            && self.fault_acked_epoch == 0
            && self.block_epoch == 0
            && self.block_acked_epoch == 0
    }

    pub const fn has_unacked_fault(&self) -> bool {
        self.fault_acked_epoch < self.fault_epoch
    }

    pub const fn has_unacked_block(&self) -> bool {
        self.block_acked_epoch < self.block_epoch
    }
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
    /// Monotonic dispatch epoch incremented on every transition into `AgentDisposition::Working`
    /// (`#7 §1.2B`, `F2-C2`, `PR-02` additive).
    #[serde(default)]
    pub dispatch_epoch: u64,
    /// Durable unsubscribed fault/block delivery counters (`#7 §3.1`, `F2-H1`, `PR-02` additive).
    #[serde(default, skip_serializing_if = "MemberFaultCounters::is_zero")]
    pub fault_counters: MemberFaultCounters,
    /// Canonical Wait/Block/Yield FSM disposition (`#7 §1.4`, `PR-02` additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<AgentDisposition>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at_ms: Option<u64>,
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
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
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

/// Typed entry kind for structured Board v2 coordination (`[D75]`, ADR 0020).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BoardEntryKind {
    #[default]
    Message,
    DecisionRequest,
    Handoff,
    TaskCard,
    ReviewVerdict,
    SystemAlert,
    Card,
    CardResponse,
}

impl BoardEntryKind {
    /// Returns `true` for the legacy default `Message` kind so plain v1 entries omit `"kind"` on
    /// serialization (`PR-02`).
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Message)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::DecisionRequest => "decision_request",
            Self::Handoff => "handoff",
            Self::TaskCard => "task_card",
            Self::ReviewVerdict => "review_verdict",
            Self::SystemAlert => "system_alert",
            Self::Card => "card",
            Self::CardResponse => "card_response",
        }
    }

    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::Message => 1,
            Self::DecisionRequest => 2,
            Self::Handoff => 3,
            Self::TaskCard => 4,
            Self::ReviewVerdict => 5,
            Self::SystemAlert => 6,
            Self::Card => 7,
            Self::CardResponse => 8,
        }
    }
}

impl fmt::Display for BoardEntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BoardEntryKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "message" | "msg" => Ok(Self::Message),
            "decision_request" | "decision-request" | "decision" => Ok(Self::DecisionRequest),
            "handoff" => Ok(Self::Handoff),
            "task_card" | "task-card" | "task" => Ok(Self::TaskCard),
            "review_verdict" | "review-verdict" | "review" | "verdict" => Ok(Self::ReviewVerdict),
            "system_alert" | "system-alert" | "alert" => Ok(Self::SystemAlert),
            "card" => Ok(Self::Card),
            "card_response" | "card-response" => Ok(Self::CardResponse),
            other => Err(format!(
                "unknown board entry kind '{other}' (expected message, decision_request, handoff, task_card, review_verdict, system_alert, card, or card_response)"
            )),
        }
    }
}

/// Canonical typed system event emitted on a Scope's unified causal Board (`OPP-05`, `OPP-09`,
/// `[D80]`, `[D85]`, ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoardEventKind {
    SessionCompleted,
    AnomalyDetected,
    ScheduleFired,
    StallDetected,
    MemberStateChanged,
    LeaseGranted,
    External,
    CardUpdated,
    BubbleEscalated,
}

impl BoardEventKind {
    pub const ALL: &'static [Self] = &[
        Self::SessionCompleted,
        Self::AnomalyDetected,
        Self::ScheduleFired,
        Self::StallDetected,
        Self::MemberStateChanged,
        Self::LeaseGranted,
        Self::External,
        Self::CardUpdated,
        Self::BubbleEscalated,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionCompleted => "session_completed",
            Self::AnomalyDetected => "anomaly_detected",
            Self::ScheduleFired => "schedule_fired",
            Self::StallDetected => "stall_detected",
            Self::MemberStateChanged => "member_state_changed",
            Self::LeaseGranted => "lease_granted",
            Self::External => "external",
            Self::CardUpdated => "card_updated",
            Self::BubbleEscalated => "bubble_escalated",
        }
    }

    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::SessionCompleted => 1,
            Self::AnomalyDetected => 2,
            Self::ScheduleFired => 3,
            Self::StallDetected => 4,
            Self::MemberStateChanged => 5,
            Self::LeaseGranted => 6,
            Self::External => 7,
            Self::CardUpdated => 8,
            Self::BubbleEscalated => 9,
        }
    }
}

impl fmt::Display for BoardEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BoardEventKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "session_completed" => Ok(Self::SessionCompleted),
            "anomaly_detected" => Ok(Self::AnomalyDetected),
            "schedule_fired" => Ok(Self::ScheduleFired),
            "stall_detected" => Ok(Self::StallDetected),
            "member_state_changed" => Ok(Self::MemberStateChanged),
            "lease_granted" => Ok(Self::LeaseGranted),
            "external" => Ok(Self::External),
            "card_updated" => Ok(Self::CardUpdated),
            "bubble_escalated" => Ok(Self::BubbleEscalated),
            other => Err(format!(
                "unknown board event kind '{other}' (expected session_completed, anomaly_detected, schedule_fired, stall_detected, member_state_changed, lease_granted, external, card_updated, or bubble_escalated)"
            )),
        }
    }
}

/// Resolution outcome carried by an append-only causal `Resolve` op (`[D75]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoardResolutionStatus {
    Resolved,
    Approved,
    Rejected,
    Superseded,
    Dismissed,
}

impl BoardResolutionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Superseded => "superseded",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::Resolved => 1,
            Self::Approved => 2,
            Self::Rejected => 3,
            Self::Superseded => 4,
            Self::Dismissed => 5,
        }
    }
}

impl fmt::Display for BoardResolutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BoardResolutionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "resolved" => Ok(Self::Resolved),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "superseded" => Ok(Self::Superseded),
            "dismissed" => Ok(Self::Dismissed),
            other => Err(format!(
                "unknown resolution status '{other}' (expected resolved, approved, rejected, superseded, or dismissed)"
            )),
        }
    }
}

/// Causal resolution metadata applied to a prior Board v2 entry (`[D75]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardResolution {
    pub status: BoardResolutionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_option: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_op_id: Option<String>,
}

impl BoardResolution {
    /// Deterministic length-prefixed canonical encoding for signed `SyncEnvelope`s (`PR-01`, `PR-08`).
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        buf.push(self.status.tag_byte());
        write_opt_str(buf, self.chosen_option.as_deref());
        write_opt_str(buf, self.rationale.as_deref());
        write_opt_str(buf, self.resolved_by.as_deref());
        write_opt_u64(buf, self.resolved_at_ms);
        write_opt_str(buf, self.resolver_op_id.as_deref());
    }
}

/// Verdict outcome for a `ReviewVerdict` Board v2 entry (`[D75]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOutcome {
    Approve,
    RequestChanges,
    Refuted,
    NoRefutation,
}

impl ReviewOutcome {
    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::Approve => 1,
            Self::RequestChanges => 2,
            Self::Refuted => 3,
            Self::NoRefutation => 4,
        }
    }
}

/// Severity for a `SystemAlert` Board v2 entry (`[D75]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

impl AlertSeverity {
    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
            Self::Critical => 4,
        }
    }
}

/// Optional structured payload attached to typed Board v2 entries (`[D75]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BoardPayload {
    DecisionRequest {
        question: String,
        #[serde(default)]
        options: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recommended: Option<String>,
        #[serde(default)]
        blocking: bool,
    },
    Handoff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tree: Option<String>,
        #[serde(default)]
        artifacts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_owner: Option<String>,
    },
    TaskCard {
        task_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default)]
        acceptance: Vec<String>,
    },
    ReviewVerdict {
        outcome: ReviewOutcome,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_commit: Option<String>,
        #[serde(default)]
        findings: Vec<String>,
    },
    SystemAlert {
        severity: AlertSeverity,
        code: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        details: BTreeMap<String, String>,
    },
    Card(Box<CardPayload>),
    CardResponse(Box<CardResponsePayload>),
}

impl BoardPayload {
    /// Returns the [`BoardEntryKind`] matching this structured payload.
    pub fn kind(&self) -> BoardEntryKind {
        match self {
            Self::DecisionRequest { .. } => BoardEntryKind::DecisionRequest,
            Self::Handoff { .. } => BoardEntryKind::Handoff,
            Self::TaskCard { .. } => BoardEntryKind::TaskCard,
            Self::ReviewVerdict { .. } => BoardEntryKind::ReviewVerdict,
            Self::SystemAlert { .. } => BoardEntryKind::SystemAlert,
            Self::Card(_) => BoardEntryKind::Card,
            Self::CardResponse(_) => BoardEntryKind::CardResponse,
        }
    }

    /// Deterministic length-prefixed canonical encoding for signed `SyncEnvelope`s (`PR-01`, `PR-08`).
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::DecisionRequest {
                question,
                options,
                recommended,
                blocking,
            } => {
                buf.push(1);
                write_len_prefixed_str(buf, question);
                write_str_vec(buf, options);
                write_opt_str(buf, recommended.as_deref());
                buf.push(u8::from(*blocking));
            }
            Self::Handoff {
                branch,
                commit,
                tree,
                artifacts,
                next_owner,
            } => {
                buf.push(2);
                write_opt_str(buf, branch.as_deref());
                write_opt_str(buf, commit.as_deref());
                write_opt_str(buf, tree.as_deref());
                write_str_vec(buf, artifacts);
                write_opt_str(buf, next_owner.as_deref());
            }
            Self::TaskCard {
                task_id,
                title,
                owner,
                status,
                acceptance,
            } => {
                buf.push(3);
                write_len_prefixed_str(buf, task_id);
                write_len_prefixed_str(buf, title);
                write_opt_str(buf, owner.as_deref());
                write_opt_str(buf, status.as_deref());
                write_str_vec(buf, acceptance);
            }
            Self::ReviewVerdict {
                outcome,
                target_commit,
                findings,
            } => {
                buf.push(4);
                buf.push(outcome.tag_byte());
                write_opt_str(buf, target_commit.as_deref());
                write_str_vec(buf, findings);
            }
            Self::SystemAlert {
                severity,
                code,
                details,
            } => {
                buf.push(5);
                buf.push(severity.tag_byte());
                write_len_prefixed_str(buf, code);
                buf.extend_from_slice(&(details.len() as u64).to_be_bytes());
                for (k, v) in details {
                    write_len_prefixed_str(buf, k);
                    write_len_prefixed_str(buf, v);
                }
            }
            Self::Card(card) => {
                buf.push(6);
                card.write_canonical_into(buf);
            }
            Self::CardResponse(resp) => {
                buf.push(7);
                resp.write_canonical_into(buf);
            }
        }
    }
}

/// Lossless Board v2 superset of [`BoardMessage`] (`[D75]`, `PR-02`, `PR-06`, ADR 0020).
///
/// Shares the exact top-level JSON schema of [`BoardMessage`] with strictly additive
/// `#[serde(default)]` Board v2 fields, so legacy v1 `board.jsonl` lines deserialize losslessly
/// and v2 JSON lines remain readable by legacy [`BoardMessage`] clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardEntry {
    pub seq: u64,
    pub swarm_id: SwarmId,
    pub from: String,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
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
    #[serde(default, skip_serializing_if = "BoardEntryKind::is_default")]
    pub kind: BoardEntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<BoardPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolves_op_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<BoardResolution>,
}

impl BoardEntry {
    /// Upgrade a legacy [`BoardMessage`] into a [`BoardEntry`] with default v2 fields (`PR-02`).
    pub fn from_message(msg: BoardMessage) -> Self {
        Self {
            seq: msg.seq,
            swarm_id: msg.swarm_id,
            from: msg.from,
            delegated_by: msg.delegated_by,
            mentions: msg.mentions,
            body: msg.body,
            ts_ms: msg.ts_ms,
            op_id: msg.op_id,
            origin_peer: msg.origin_peer,
            lamport_ts: msg.lamport_ts,
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        }
    }

    /// Project this v2 entry down to a backwards-compatible [`BoardMessage`] for legacy consumers.
    pub fn to_board_message(&self) -> BoardMessage {
        BoardMessage {
            seq: self.seq,
            swarm_id: self.swarm_id.clone(),
            from: self.from.clone(),
            delegated_by: self.delegated_by.clone(),
            mentions: self.mentions.clone(),
            body: self.body.clone(),
            ts_ms: self.ts_ms,
            op_id: self.op_id.clone(),
            origin_peer: self.origin_peer.clone(),
            lamport_ts: self.lamport_ts,
        }
    }

    /// Deterministic global causal sort key `(lamport_ts, origin_peer, op_id, seq)` (`PR-01`).
    pub fn canonical_sort_key(&self) -> (u64, &str, &str, u64) {
        (
            self.lamport_ts.unwrap_or(0),
            self.origin_peer.as_ref().map_or("", PeerId::as_str),
            self.op_id.as_deref().unwrap_or(""),
            self.seq,
        )
    }

    /// Returns `true` if this entry is an append-only causal `Resolve` operation.
    pub fn is_resolution_op(&self) -> bool {
        self.resolves_op_id.is_some()
    }

    /// Effective thread identifier for grouping threaded board conversations.
    pub fn effective_thread_id(&self) -> Option<&str> {
        self.thread_id
            .as_deref()
            .or(self.reply_to.as_deref())
            .or(self.resolves_op_id.as_deref())
    }
}

/// Read-view of a [`BoardEntry`] enriched with its deterministic causal resolution state (`[D75]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBoardEntry {
    #[serde(flatten)]
    pub entry: BoardEntry,
    #[serde(default)]
    pub is_resolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_resolution: Option<BoardResolution>,
}

/// Summary of one threaded conversation on a swarm board (`[D75]`, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardThreadSummary {
    pub thread_id: String,
    pub root_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_op_id: Option<String>,
    pub root_kind: BoardEntryKind,
    pub root_from: String,
    pub root_body_preview: String,
    pub entry_count: u64,
    pub latest_seq: u64,
    pub latest_ts_ms: u64,
    #[serde(default)]
    pub participants: Vec<String>,
    #[serde(default)]
    pub open_decision_count: u64,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<BoardResolution>,
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.push(1);
            write_len_prefixed_str(buf, v);
        }
        None => buf.push(0),
    }
}

fn write_opt_u64(buf: &mut Vec<u8>, val: Option<u64>) {
    match val {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        None => buf.push(0),
    }
}

fn write_str_vec(buf: &mut Vec<u8>, items: &[String]) {
    buf.extend_from_slice(&(items.len() as u64).to_be_bytes());
    for item in items {
        write_len_prefixed_str(buf, item);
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
        assert!(!roster.archived);
        assert!(roster.archived_at_ms.is_none());
        let roster_wire = serde_json::to_string(&roster).expect("serialize roster");
        assert!(!roster_wire.contains("archived"));
        let mut archived_roster = roster.clone();
        archived_roster.archived = true;
        archived_roster.archived_at_ms = Some(999);
        let archived_wire = serde_json::to_string(&archived_roster).expect("serialize archived");
        assert!(archived_wire.contains("\"archived\":true"));
        assert!(archived_wire.contains("\"archived_at_ms\":999"));
        let roundtrip: SwarmRoster =
            serde_json::from_str(&archived_wire).expect("deserialize archived roster");
        assert!(roundtrip.archived);
        assert_eq!(roundtrip.archived_at_ms, Some(999));

        let coord = roster.members.get("coordinator").expect("coordinator");
        assert!(coord.parent.is_none());
        assert_eq!(coord.depth, 0);
        assert!(coord.host_peer.is_none());
        assert!(!coord.ephemeral);
        let wire = serde_json::to_string(coord).expect("serialize member");
        assert!(!wire.contains("host_peer"));
        assert!(!wire.contains("ephemeral"));
    }

    #[test]
    fn swarm_member_ephemeral_serde_roundtrip_and_legacy_compat() {
        let legacy = r#"{
            "name": "worker-1",
            "session_id": "sess-1",
            "state": "working",
            "model": {"model": "gemini-4-neon"},
            "workspace_mode": "inherit",
            "workspace_path": "/repo"
        }"#;
        let parsed: SwarmMember = serde_json::from_str(legacy).expect("legacy member parses");
        assert!(!parsed.ephemeral);
        let wire_false = serde_json::to_string(&parsed).expect("serialize non-ephemeral");
        assert!(!wire_false.contains("ephemeral"));

        let mut eph = parsed;
        eph.ephemeral = true;
        let wire_true = serde_json::to_string(&eph).expect("serialize ephemeral");
        assert!(wire_true.contains("\"ephemeral\":true"));
        let roundtrip: SwarmMember =
            serde_json::from_str(&wire_true).expect("deserialize ephemeral");
        assert_eq!(roundtrip, eph);
        assert!(roundtrip.ephemeral);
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
            delegated_by: None,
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
            delegated_by: None,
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

    #[test]
    fn board_entry_v2_is_losslessly_backwards_compatible_with_v1() {
        let legacy = r#"{
            "seq": 1,
            "swarm_id": "sw-1",
            "from": "coordinator",
            "mentions": ["worker"],
            "body": "@worker hi",
            "ts_ms": 100
        }"#;
        let entry: BoardEntry = serde_json::from_str(legacy).expect("v1 parses as BoardEntry");
        assert_eq!(entry.kind, BoardEntryKind::Message);
        assert!(entry.thread_id.is_none());
        assert!(entry.reply_to.is_none());
        assert!(entry.payload.is_none());
        assert!(entry.resolves_op_id.is_none());
        assert!(entry.resolution.is_none());
        let reserialized = serde_json::to_string(&entry).expect("reserialize");
        assert!(!reserialized.contains("\"kind\""));
        assert!(!reserialized.contains("thread_id"));
        assert!(!reserialized.contains("resolves_op_id"));

        assert!(entry.delegated_by.is_none());
        assert!(!reserialized.contains("delegated_by"));

        // Rich v2 entry deserializes cleanly into legacy BoardMessage.
        let v2 = BoardEntry {
            seq: 2,
            swarm_id: SwarmId::from("sw-1"),
            from: "chief-of-staff".to_owned(),
            delegated_by: Some("user".to_owned()),
            mentions: vec!["worker".to_owned()],
            body: "Pick backend".to_owned(),
            ts_ms: 200,
            op_id: Some("op-2".to_owned()),
            origin_peer: Some(PeerId::from("peer-a")),
            lamport_ts: Some(3),
            kind: BoardEntryKind::DecisionRequest,
            thread_id: Some("thr-1".to_owned()),
            reply_to: None,
            payload: Some(BoardPayload::DecisionRequest {
                question: "Pick backend".to_owned(),
                options: vec!["git".to_owned(), "hyperrepo".to_owned()],
                recommended: Some("hyperrepo".to_owned()),
                blocking: true,
            }),
            resolves_op_id: None,
            resolution: None,
        };
        let v2_json = serde_json::to_string(&v2).expect("serialize v2");
        assert!(v2_json.contains("\"delegated_by\":\"user\""));
        let back_v2: BoardEntry = serde_json::from_str(&v2_json).expect("deserialize v2");
        assert_eq!(back_v2, v2);
        let back_legacy: BoardMessage =
            serde_json::from_str(&v2_json).expect("v2 readable by legacy BoardMessage");
        assert_eq!(back_legacy, v2.to_board_message());
        assert_eq!(back_legacy.delegated_by.as_deref(), Some("user"));
        let upgraded = BoardEntry::from_message(back_legacy);
        assert_eq!(upgraded.delegated_by.as_deref(), Some("user"));
    }

    #[test]
    fn workspace_mode_five_variants_roundtrip_and_default_is_inherit() {
        assert_eq!(WorkspaceMode::default(), WorkspaceMode::Inherit);
        for (mode, wire) in [
            (WorkspaceMode::None, "none"),
            (WorkspaceMode::Isolated, "isolated"),
            (WorkspaceMode::Inherit, "inherit"),
            (WorkspaceMode::Worktree, "worktree"),
            (WorkspaceMode::Fork, "fork"),
        ] {
            assert_eq!(mode.as_str(), wire);
            assert_eq!(mode.to_string(), wire);
            assert_eq!(wire.parse::<WorkspaceMode>().unwrap(), mode);
            let json = serde_json::to_string(&mode).expect("serialize WorkspaceMode");
            assert_eq!(json, format!("\"{wire}\""));
            let back: WorkspaceMode = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, mode);
        }
        assert!("unknown".parse::<WorkspaceMode>().is_err());
    }

    #[test]
    fn board_event_kind_all_nine_variants_roundtrip_with_distinct_tags() {
        let expected = [
            (BoardEventKind::SessionCompleted, "session_completed"),
            (BoardEventKind::AnomalyDetected, "anomaly_detected"),
            (BoardEventKind::ScheduleFired, "schedule_fired"),
            (BoardEventKind::StallDetected, "stall_detected"),
            (BoardEventKind::MemberStateChanged, "member_state_changed"),
            (BoardEventKind::LeaseGranted, "lease_granted"),
            (BoardEventKind::External, "external"),
            (BoardEventKind::CardUpdated, "card_updated"),
            (BoardEventKind::BubbleEscalated, "bubble_escalated"),
        ];
        assert_eq!(BoardEventKind::ALL.len(), 9);
        let mut tags = std::collections::BTreeSet::new();
        for (idx, (kind, wire)) in expected.into_iter().enumerate() {
            assert_eq!(BoardEventKind::ALL[idx], kind);
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.to_string(), wire);
            assert_eq!(wire.parse::<BoardEventKind>().unwrap(), kind);
            assert!(tags.insert(kind.tag_byte()), "duplicate tag_byte");
            let json = serde_json::to_string(&kind).expect("serialize BoardEventKind");
            assert_eq!(json, format!("\"{wire}\""));
            let back: BoardEventKind = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, kind);
        }
        assert!("other".parse::<BoardEventKind>().is_err());
    }
}
