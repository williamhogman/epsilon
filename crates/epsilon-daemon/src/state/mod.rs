//! Multi-workspace daemon state, injectable seams, reactive supervisors, and fail-closed
//! JSON-RPC method dispatch (ADR 0005, ADR 0006, ADR 0007, PR-03..PR-09).

mod compaction;
mod config;
mod drain;
mod driver;
pub(crate) mod params;
mod rpc_gemini;
mod rpc_project;
mod rpc_session;
mod rpc_swarm;
mod rpc_transfer;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;

use epsilon_bus::{Ed25519KeyPair, Ed25519KeyPairExt, IrohBusTransport};
use epsilon_core::{
    ActiveWriterLease, AgentControlHandle, AgentLoop, AgentRuntimeDeps, BarrierStatus, BranchKey,
    BranchLatch, CausalSnapshot, Clock, CoreError, CoreResult, CosRegistryStore,
    DEFAULT_MESH_SCOPE_ID, JoinPredicate, McpClient, ModelClient, NonHumanWaitTimeoutPolicy,
    ProcessRunner, ProjectStore, ProviderCircuitBreaker, QueuedSystemNotice, RngSource,
    RpcReplayCache, SafeFileReader, Scheduler, SchedulerTrigger, ScopeRecoveryBudgetConfig,
    ScopeRecoveryBudgetState, ScopeStore, ScopeSyncLog, SessionTree, StreamWatchdogConfig,
    SwarmManager, TurnRunSummary, USER_AGENT_AGENT_ID, USER_AGENT_SCOPE_ID, VictimRank,
    WorkspaceBackend, WorkspaceFs, chief_of_staff_boot_snapshot, cos_to_agent_record,
    cos_to_scope_node, is_cos_agent_id, is_ed25519_peer_id_hex, join_posix_path,
    normalize_posix_path, parse_project_cos_scope_id, project_cos_agent_id,
    project_cos_boot_snapshot, sha256_hex,
};

use epsilon_mcp::{McpConfig, McpPool};
use epsilon_proto::{
    AgentDisposition, BoardMessage, CardRefRole, CausalProvenance, CosBoundaryPolicy, CosRecord,
    DEFAULT_MAX_ARTIFACT_BYTES, DaemonEvent, DaemonRpcMethod, DirenvMode, DispatchAck, EntryId,
    EntryKind, EventEnvelope, EventScope, FaultClass, GatewayNodeSnapshot,
    MESH_COS_PROVENANCE_PARAM_KEY, McpServerInfo, MemberState, MeshCosCallerProvenance,
    ModelConfig, PeerId, ProjectRecord, ProjectSlug, ProjectSpendReport, PromptMode, RpcError,
    RpcProxyResponse, RpcRequest, RpcResponse, ScheduleId, ScopeId, SessionId, SessionState,
    SwarmId, SwarmRoster, SystemNoticeKind, TaskId, TaskInfo, UserAgentPlacement, WaitReason,
};
use epsilon_workspace::CompositeWorkspaceBackend;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::blob_store::BlobStore;
use crate::env_file::{daemon_env_path, load_daemon_env_file};
use crate::events::{EventHub, EventSubscription};
use crate::layers_rpc::LegacyShimCounters;
use crate::mesh_authz::{RemoteSubscriptionTracker, RpcCallerContext};
use crate::mesh_dispatch::OutboundDispatchTarget;
use crate::mesh_sync::{InboundBusDemux, SwarmSyncRuntime};
use crate::os_seams::{OsProcessRunner, OsWorkspaceFs, SystemClock, SystemRng};
use crate::provider::{
    EnvOverlay, ModelProvider, MultiProviderModelClient, ProviderRuntimeState,
    ReloadableModelClient, WatchdogModelClient, provider_for_model, resolve_provider_readiness,
};
use crate::transfer::ActiveTransfer;
use crate::workspace_file::OsSafeFileReader;

pub use config::{
    DEFAULT_LOOPBACK_WS_HANDSHAKE_TIMEOUT_MS, DEFAULT_LOOPBACK_WS_PORTS, DaemonConfig,
};
pub use drain::{
    DEFAULT_SHUTDOWN_DRAIN_BUDGET_MS, DrainController, DrainEvictionSummary, DrainReviveEntry,
    DrainReviveManifest, DrainReviveWork, ScopeSyncReviveOutcome,
};
pub use driver::is_transient_model_error;
pub use params::{error_codes, map_core_err, mesh_rpc_error};
pub(crate) use params::{map_serde_err, parse_optional_params, parse_params, validate_id_slug};
pub(crate) use rpc_swarm::WakeupGuard;

/// Retained strictly to avoid `dead_code` on `rpc_session.rs::extract_last_assistant_text`
/// while `rpc_session.rs` remains untouched in this slice.
#[doc(hidden)]
pub fn _legacy_extract_last_assistant_text_unused(tree: &SessionTree) -> String {
    rpc_session::extract_last_assistant_text(tree)
}

/// Environment variable name carrying a daemon-minted 32-byte CSPRNG hex caller token for
/// server-side agent provenance authentication (`#7 §3.2`, `F2-C4`).
pub const ENV_EPSILON_CALLER_TOKEN: &str = "EPSILON_CALLER_TOKEN";

/// Ownership and ACL metadata tracked for an active `artifact.put_begin`/`put_chunk` upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveArtifactUploadAuth {
    pub(crate) owner_peer: Option<PeerId>,
    pub(crate) owner_project: Option<ProjectSlug>,
    pub(crate) is_user_agent: bool,
}

/// RAII guard clearing `DaemonState::active_turn_delegation` unconditionally when a CoS turn
/// finishes, cancels, errors, or panics (`PR-08`, Slice A2).
pub(crate) struct ActiveTurnDelegationGuard {
    state: Arc<DaemonState>,
    session_id: SessionId,
}

impl Drop for ActiveTurnDelegationGuard {
    fn drop(&mut self) {
        self.state
            .active_turn_delegation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.session_id);
    }
}

/// Server-side authenticated identity bound to a minted `EPSILON_CALLER_TOKEN` (`#7 §3.2`, `F2-C4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub session_id: SessionId,
    pub scope_id: ScopeId,
    pub swarm_id: Option<SwarmId>,
    pub member_name: Option<String>,
    pub role_or_skill: String,
}

/// Authenticated caller classification for mutating agent/swarm/wait RPCs (`#7 §3.2`, `F2-C4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerKind {
    /// Authenticated local Unix socket UID or `[D70]` mTLS human operator.
    HumanOperator,
    /// Authenticated agent subprocess presenting a valid daemon-minted `EPSILON_CALLER_TOKEN`
    /// or receiver-verified cross-node Chief of Staff mTLS provenance.
    Agent(CallerIdentity),
}

/// Receiver-verified cross-node Chief of Staff caller provenance scoped strictly to one
/// authenticated mTLS `/epsilon/rpc/1` RPC dispatch (`PR-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedRemoteCosCaller {
    pub identity: CallerIdentity,
    pub delegation_chain: Option<Vec<String>>,
}

tokio::task_local! {
    pub(crate) static VERIFIED_MESH_COS_CALLER: Option<VerifiedRemoteCosCaller>;
}

pub(crate) fn current_verified_mesh_cos_caller() -> Option<VerifiedRemoteCosCaller> {
    VERIFIED_MESH_COS_CALLER
        .try_with(|opt| opt.clone())
        .ok()
        .flatten()
}

/// Inject daemon-verified [`MeshCosCallerProvenance`] and merge `"_mesh_cos_provenance"` into
/// `"_must_understand"` on an outbound JSON-RPC params object (`PR-08`, ADR 0024).
pub(crate) fn inject_mesh_cos_provenance_into_params(
    params: &mut Value,
    provenance: &MeshCosCallerProvenance,
) -> Result<(), RpcError> {
    if params.is_null() {
        *params = json!({});
    }
    let Some(map) = params.as_object_mut() else {
        return Err(RpcError::new(
            error_codes::INVALID_STATE,
            "mesh CoS provenance requires a JSON object RPC params payload",
        ));
    };
    let prov_val = serde_json::to_value(provenance)
        .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?;
    map.insert(MESH_COS_PROVENANCE_PARAM_KEY.to_owned(), prov_val);

    let mut must_understand: Vec<String> = match map.get("_must_understand") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut keys = Vec::with_capacity(arr.len() + 1);
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "invalid '_must_understand': expected array of strings",
                    ));
                };
                keys.push(s.to_owned());
            }
            keys
        }
        Some(_) => {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "invalid '_must_understand': expected array of strings",
            ));
        }
    };
    if !must_understand
        .iter()
        .any(|k| k == MESH_COS_PROVENANCE_PARAM_KEY)
    {
        must_understand.push(MESH_COS_PROVENANCE_PARAM_KEY.to_owned());
    }
    map.insert("_must_understand".to_owned(), json!(must_understand));
    Ok(())
}

/// Daemon-tracked armed barrier subscription record (`#7 §1.2–§1.4`, `§2.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmedBarrierRecord {
    pub subscription_id: String,
    pub scope_id: ScopeId,
    pub owner_session_id: SessionId,
    pub owner_member: Option<String>,
    pub wait_reason: WaitReason,
    pub wait_rank: VictimRank,
    pub predicate: JoinPredicate,
    pub latches: BTreeMap<BranchKey, BranchLatch>,
    pub human_card_ids: BTreeSet<String>,
    pub armed_snapshot: CausalSnapshot,
    pub armed_lamport_ts: u64,
    pub armed_author_peer: PeerId,
    pub expires_at_ms: Option<u64>,
    pub once: bool,
    pub status: BarrierStatus,
}

use rpc_session::{build_session_catchup_snapshot, build_summary_from_agent};

/// Default Gemini model for new sessions when unspecified (`[D37]`).
pub const DEFAULT_MODEL_NAME: &str = "gemini-4-neon";

/// Proposed default scheduler evaluation tick interval in milliseconds.
pub const DEFAULT_SCHEDULER_TICK_MS: u64 = 250;

/// Proposed maximum local file size accepted by `gemini.file.upload` (50 MiB, bounded read `[D29]`).
pub const MAX_GEMINI_FILE_UPLOAD_BYTES: usize = 50 * 1024 * 1024;

/// Proposed default timeout for `daemon.drain` waiting for in-flight turns and tasks (`[D63]`).
pub const DEFAULT_DRAIN_TIMEOUT_MS: u64 = 30_000;

/// Filename inside `DaemonConfig::home_dir` storing pending queued work across graceful upgrades (`[D63]`).
pub const DRAIN_REVIVE_FILENAME: &str = "drain_revive.json";

/// Default number of most recent active-branch entries kept verbatim by manual lossless compaction.
pub const DEFAULT_COMPACT_KEEP_RECENT: usize = 16;

/// Default prompt-token threshold triggering between-turn lossless auto-compaction (`ADR 0004`).
pub const DEFAULT_AUTO_COMPACT_PROMPT_TOKENS: u64 = 350_000;

/// Default number of most recent active-branch entries kept verbatim by between-turn auto-compaction.
pub const DEFAULT_AUTO_COMPACT_KEEP_RECENT: usize = 24;

/// Proposed default retry cap for transient model transport failures (TBD, measure first).
pub const MAX_TRANSIENT_TURN_RETRIES: usize = 3;

/// Proposed base exponential backoff in milliseconds (`1s`, `2s`, `4s`) for transient model
/// transport retries (TBD, measure first).
pub const DEFAULT_TRANSIENT_RETRY_BASE_BACKOFF_MS: u64 = 1_000;

/// Summary metadata returned by `session.list` and snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: SessionId,
    pub project_key: String,
    pub workspace_path: String,
    pub session_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub model: ModelConfig,
    pub state: SessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_reflector: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
    pub created_at_ms: u64,
    pub entries_count: usize,
}

/// Deduplication filter for events already reflected in a `SnapshotCatchUp` payload.
#[derive(Debug, Default)]
pub(crate) struct SnapshotDedupFilter {
    pub(crate) entry_ids: HashSet<EntryId>,
    pub(crate) swarm_board_seqs: BTreeMap<SwarmId, u64>,
}

impl SnapshotDedupFilter {
    pub(crate) fn is_duplicate(&self, event: &DaemonEvent) -> bool {
        match event {
            DaemonEvent::SessionEntryAppended { entry, .. } => self.entry_ids.contains(&entry.id),
            DaemonEvent::TurnCompleted { entry_id, .. } => self.entry_ids.contains(entry_id),
            DaemonEvent::BoardPosted { message } => self
                .swarm_board_seqs
                .get(&message.swarm_id)
                .is_some_and(|&max_seq| message.seq <= max_seq),
            _ => false,
        }
    }
}

/// Prepared subscription bundle returned to `serve_stream` with consistent `latest_seq`.
pub(crate) struct PreparedSubscription {
    pub(crate) scope: EventScope,
    pub(crate) latest_seq: u64,
    pub(crate) replay_events: Vec<EventEnvelope>,
    pub(crate) snapshot: Option<Value>,
    pub(crate) dedup: SnapshotDedupFilter,
    pub(crate) rx: broadcast::Receiver<EventEnvelope>,
}

/// Prepared catch-up bundle returned to `serve_stream` after a lagged broadcast receive.
pub(crate) struct PreparedCatchUp {
    pub(crate) latest_seq: u64,
    pub(crate) snapshot: Value,
    pub(crate) dedup: SnapshotDedupFilter,
    pub(crate) rx: broadcast::Receiver<EventEnvelope>,
}

#[derive(Debug, Clone)]
struct SessionSnapshot {
    summary: SessionSummary,
    /// Populated lazily right before an active turn holds `record.agent` so cold opens pay
    /// zero eager `SessionTree::clone()` while active-turn reads never block or touch disk.
    tree: Option<SessionTree>,
}

#[derive(Debug, Clone)]
pub(super) struct CachedDiskSessionSummary {
    pub(super) file_len: u64,
    pub(super) modified_ns: u128,
    pub(super) summary: SessionSummary,
}

#[derive(Debug, Clone)]
pub(crate) struct TurnWaitOutcome {
    pub(crate) summary: TurnRunSummary,
    pub(crate) end_entry_id: Option<EntryId>,
    pub(crate) reply: String,
}

impl std::ops::Deref for TurnWaitOutcome {
    type Target = TurnRunSummary;

    fn deref(&self) -> &Self::Target {
        &self.summary
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettledTurnOutcome {
    Completed,
    Faulted,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledTurnFault {
    pub session_id: SessionId,
    pub turn_seq: u64,
    pub turn_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_entry_id: Option<EntryId>,
    pub error: String,
    pub settled_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledTurnResult {
    pub session_id: SessionId,
    pub turn_seq: u64,
    pub turn_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_entry_id: Option<EntryId>,
    pub outcome: SettledTurnOutcome,
    pub faulted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub settled_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fault: Option<SettledTurnFault>,
}

/// Structured salvage record emitted by `swarm.kill` / subtree kill after durably persisting a
/// dirty compute sandbox's salvage archive under `<home>/salvage/` (`[D35]`, `PR-09`, `BOX-01`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SandboxSalvageRecord {
    pub sandbox_id: String,
    pub provider: String,
    pub saved_path: String,
    pub summary: String,
    pub bytes: usize,
    pub format: epsilon_proto::SandboxSalvageFormat,
}

pub(crate) enum PendingSessionWork {
    Prompt {
        text: String,
        mode: PromptMode,
        prompt_id: Option<String>,
        expected_epoch: Option<u64>,
        from: Option<String>,
        delegated_by: Option<String>,
        done_tx: Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
        idempotency_key: Option<String>,
    },
    Notice {
        notice: QueuedSystemNotice,
        done_tx: Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
        idempotency_key: Option<String>,
    },
    SwarmMention {
        swarm_id: SwarmId,
        from: String,
        board_seq: u64,
        unread_messages: Vec<BoardMessage>,
        idempotency_key: Option<String>,
    },
    TaskCompleted {
        task: TaskInfo,
        idempotency_key: Option<String>,
    },
    TaskCompletedBatch(Vec<TaskInfo>),
    Compact {
        summary: Option<String>,
        keep_recent: Option<usize>,
        focus: Option<String>,
    },
    RunExistingHead {
        /// Optional atomic CAS guard against `session.tree().head_id()` (`#7 §4.2`, `F2-C8`).
        expected_head_id: Option<EntryId>,
    },
    ConsumeCancel,
}

const MAX_SPARSE_TAILED_BOARD_SEQS: usize = 4096;

/// Bounded per-swarm tracker of exact board message `seq`s already returned to a session via
/// `board.tail`, closing the in-flight race window between `board.post` releasing the swarm lock
/// and enqueuing `PendingSessionWork::SwarmMention` into `DispatchState::inbox` (`PR-06`).
#[derive(Default)]
pub(super) struct BoardTailReadTracker {
    /// Highest `seq` such that every deliverable board message `1..=contiguous_seq` was returned
    /// contiguously to this session via `board.tail`.
    contiguous_seq: u64,
    /// Exact `seq`s strictly above `contiguous_seq` returned by partial `board.tail` calls
    /// (e.g. `since_seq > contiguous_seq` or `limit`-truncated reads).
    sparse_seqs: BTreeSet<u64>,
}

impl BoardTailReadTracker {
    pub(super) fn record_read(
        &mut self,
        contiguous_read_since: Option<u64>,
        last_seq: u64,
        returned_seqs: &BTreeSet<u64>,
    ) {
        if let Some(effective_since) = contiguous_read_since
            && effective_since <= self.contiguous_seq
            && last_seq > self.contiguous_seq
        {
            self.contiguous_seq = last_seq;
            self.sparse_seqs.retain(|seq| *seq > self.contiguous_seq);
        }
        for &seq in returned_seqs {
            if seq > self.contiguous_seq {
                self.sparse_seqs.insert(seq);
            }
        }
        while self.sparse_seqs.len() > MAX_SPARSE_TAILED_BOARD_SEQS {
            let _ = self.sparse_seqs.pop_first();
        }
    }

    pub(super) fn contains(&self, seq: u64) -> bool {
        seq <= self.contiguous_seq || self.sparse_seqs.contains(&seq)
    }
}

#[derive(Default)]
struct DispatchState {
    running: bool,
    pending_turn: bool,
    in_turn: bool,
    in_compact: bool,
    /// Count of live `run_session_driver` tasks for this session (including post-loop
    /// swarm state teardown). Incremented alongside `running = true` in `begin_driver`
    /// and decremented in `SessionDriverGuard::drop`.
    active_drivers: usize,
    terminating: bool,
    killed: bool,
    pending_cancel_reason: Option<String>,
    inbox: VecDeque<PendingSessionWork>,
    control_waiters: Vec<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    tailed_board_reads: BTreeMap<SwarmId, BoardTailReadTracker>,
}

impl DispatchState {
    fn begin_driver(&mut self) {
        self.running = true;
        self.active_drivers = self.active_drivers.saturating_add(1);
    }
}

pub(crate) struct SessionRecord {
    session_id: SessionId,
    swarm_id: Option<SwarmId>,
    agent_name: Option<String>,
    project_slug: Option<ProjectSlug>,
    cos_id: Option<ScopeId>,
    control: StdMutex<AgentControlHandle>,
    cancel_notify: Arc<Notify>,
    event_tx: futures::channel::mpsc::UnboundedSender<DaemonEvent>,
    flush_events_tx: mpsc::UnboundedSender<oneshot::Sender<()>>,
    dispatch: StdMutex<DispatchState>,
    snapshot: StdMutex<SessionSnapshot>,
    agent: AsyncMutex<AgentLoop>,
}

impl SessionRecord {
    fn control(&self) -> AgentControlHandle {
        self.control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_control(&self, handle: AgentControlHandle) {
        *self
            .control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = handle;
    }

    fn summary(&self) -> SessionSummary {
        self.snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .summary
            .clone()
    }

    pub(super) fn snapshot_head_id(&self) -> Option<EntryId> {
        let guard = self
            .snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .tree
            .as_ref()
            .and_then(|t| t.head_id().cloned())
            .or_else(|| guard.summary.head_id.clone())
    }
}

/// Core multi-workspace daemon state shared across all RPC connections and supervisors.
pub struct DaemonState {
    config: DaemonConfig,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    fs: Arc<dyn WorkspaceFs>,
    process: Arc<dyn ProcessRunner>,
    os_process: Option<Arc<OsProcessRunner>>,
    model: Arc<dyn ModelClient>,
    provider_runtime: Arc<StdRwLock<ProviderRuntimeState>>,
    workspace: Arc<dyn WorkspaceBackend>,
    injected_mcp: Option<Arc<dyn McpClient>>,
    global_mcp_reload_lock: AsyncMutex<()>,
    global_mcp_pool: AsyncMutex<Option<Arc<McpPool>>>,
    workspace_mcp_pools: AsyncMutex<BTreeMap<String, Arc<McpPool>>>,
    workspace_mcp_locks: StdMutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
    events: Arc<EventHub>,
    sessions: AsyncMutex<BTreeMap<SessionId, Arc<SessionRecord>>>,
    /// Read/write barrier for session loading: concurrent cold per-session loads take read() +
    /// per-session mutex; cross-session mutations (create/promote/migrate/model rewrite) take write().
    session_load_lock: tokio::sync::RwLock<()>,
    session_load_locks: StdMutex<BTreeMap<SessionId, Arc<AsyncMutex<()>>>>,
    session_summary_cache: StdMutex<BTreeMap<String, CachedDiskSessionSummary>>,
    project_store: AsyncMutex<ProjectStore<dyn WorkspaceFs>>,
    /// Synchronous in-memory index of registered `project_slug -> canonical repo_path`
    /// kept in sync with `project_store` so solo-session budget resolution does zero disk I/O
    /// or async yields on the `session.prompt` hot path.
    project_repo_index: StdMutex<BTreeMap<ProjectSlug, std::path::PathBuf>>,
    cos_registry: AsyncMutex<CosRegistryStore<dyn WorkspaceFs>>,
    /// Per-project-slug async mutex serializing `cos.enable`, `cos.disable`, `project.update` CoS
    /// sync, and `project.delete` cleanup. Strict lock hierarchy:
    /// `cos_init_lock(slug) -> per_session_load_lock -> record.agent -> cos_registry`.
    cos_init_locks: StdMutex<BTreeMap<ProjectSlug, Arc<AsyncMutex<()>>>>,
    scope_store: AsyncMutex<ScopeStore>,
    swarms: AsyncMutex<BTreeMap<SwarmId, Arc<AsyncMutex<SwarmManager>>>>,
    swarm_event_flushers: StdMutex<BTreeMap<SwarmId, mpsc::UnboundedSender<oneshot::Sender<()>>>>,
    swarm_workspace_overrides: StdMutex<BTreeMap<SwarmId, Arc<StdMutex<Option<String>>>>>,
    killed_sessions: StdMutex<BTreeSet<SessionId>>,
    waking_sessions: StdMutex<BTreeMap<SessionId, usize>>,
    scheduler: AsyncMutex<Scheduler>,
    tasks: StdMutex<BTreeMap<TaskId, TaskInfo>>,
    claimed_external_kills: StdMutex<BTreeSet<TaskId>>,
    suppressed_task_wakeups: StdMutex<BTreeSet<TaskId>>,
    draining: AtomicBool,
    drain_notify: Arc<Notify>,
    /// Single-flight graceful drain controller (`#7 §4.1`, `F2-C7`), awaited by `SIGTERM`.
    pub(crate) drain: Arc<DrainController>,
    revive_temp_seq: AtomicU64,
    active_transfers: AsyncMutex<BTreeMap<String, ActiveTransfer>>,
    transfer_temp_seq: AtomicU64,
    bus_key_lock: AsyncMutex<()>,
    tunnel_key_lock: AsyncMutex<()>,
    mesh_lock: AsyncMutex<()>,
    /// Daemon-wide shared Noise_IK Flight 1 initiator ephemeral (`e_c`) replay cache (240s window).
    flight1_replay_cache: StdMutex<epsilon_crypto::Flight1ReplayCache>,
    /// Actual bound loopback WebSocket listener port (if enabled and successfully bound).
    loopback_ws_port: StdRwLock<Option<u16>>,
    dispatch_lock: AsyncMutex<()>,
    telemetry_lock: AsyncMutex<()>,
    reflection_tracker: StdMutex<crate::reflection::ReflectionSessionTracker>,
    synthesis_in_flight: AtomicBool,
    reflector_done_notify: Arc<Notify>,
    iroh_transport: AsyncMutex<Option<Arc<IrohBusTransport>>>,
    /// Daemon-wide Personal Mesh revocation epoch broadcast (independent of `IrohBusTransport`,
    /// so Noise_IK relay and in-process mesh streams terminate immediately on `mesh.revoke`).
    mesh_revocation_tx: tokio::sync::watch::Sender<u64>,
    iroh_inbound_supervisor: StdMutex<Option<JoinHandle<()>>>,
    iroh_inbound_supervisor_active_gen: Arc<AtomicU64>,
    iroh_inbound_supervisor_next_gen: AtomicU64,
    iroh_rpc_stream_acceptor: StdMutex<Option<JoinHandle<()>>>,
    iroh_pair_stream_acceptor: StdMutex<Option<JoinHandle<()>>>,
    iroh_endpoint_tasks: StdMutex<Vec<JoinHandle<()>>>,
    /// Idempotent guard ensuring `cancel_drain` / bind NEVER double-spawns iroh supervisors (`LB-5`).
    iroh_supervisors_active: AtomicBool,
    iroh_supervisors_lock: StdMutex<()>,
    iroh_supervisor_spawn_count: AtomicU64,
    swarm_syncs: AsyncMutex<BTreeMap<SwarmId, SwarmSyncRuntime>>,
    /// Mesh-replicated drain revive entries held behind `ActiveWriterLease::mark_sync_ready()`
    /// (`AgentDisposition::Blocked(SyncPending)`, `#7 §4.2 #2`, `F2-C8`).
    pending_sync_revives: AsyncMutex<BTreeMap<ScopeId, Vec<DrainReviveEntry>>>,
    /// Per-scope monotonic active-writer leases (`#7 §4.2 #2`, `F2-C8`).
    scope_leases: StdMutex<BTreeMap<ScopeId, ActiveWriterLease>>,
    /// Per-scope causal sync logs for replicated `ScopeSyncOpKind::SessionAppend` commits.
    scope_sync_logs: AsyncMutex<BTreeMap<ScopeId, ScopeSyncLog>>,
    inbound_bus_demux: AsyncMutex<InboundBusDemux>,
    received_dispatch_acks: AsyncMutex<BTreeMap<(PeerId, String), DispatchAck>>,
    dispatch_ack_notify: Arc<Notify>,
    remote_dispatched_workers: AsyncMutex<BTreeSet<(SwarmId, String)>>,
    outbound_dispatch_targets: AsyncMutex<BTreeMap<String, OutboundDispatchTarget>>,
    outbound_proxy_requests: StdMutex<BTreeMap<String, PeerId>>,
    received_proxy_responses: AsyncMutex<BTreeMap<(PeerId, String), RpcProxyResponse>>,
    proxy_response_notify: Arc<Notify>,
    rpc_replay_cache: AsyncMutex<RpcReplayCache>,
    remote_sub_tracker: Arc<StdMutex<RemoteSubscriptionTracker>>,
    peer_endpoint_epochs: AsyncMutex<BTreeMap<PeerId, u64>>,
    local_endpoint_epoch: AtomicU64,
    remote_budget_reports: AsyncMutex<BTreeMap<(PeerId, ProjectSlug), ProjectSpendReport>>,
    remote_gateway_snapshots: AsyncMutex<BTreeMap<PeerId, GatewayNodeSnapshot>>,
    rendezvous_lock: AsyncMutex<()>,
    rendezvous_service: StdMutex<crate::rendezvous_service::RendezvousServiceController>,
    relay_tunnels: AsyncMutex<crate::mesh_infra::RelayTunnelLifecycle>,
    pairing_service: Arc<crate::pairing_service::PairingServiceController>,
    legacy_shim_counters: LegacyShimCounters,
    /// Server-side `SHA-256(token) -> CallerIdentity` registry (`#7 §3.2`, `F2-C4`).
    caller_tokens: StdMutex<BTreeMap<String, CallerIdentity>>,
    /// Server-derived active turn delegation hops for currently executing CoS turns (Slice A2,
    /// `PR-08`): direct owner turn => `["user"]`, cascaded turn from Global CoS =>
    /// `["user", "chief-of-staff"]`. Cleared unconditionally by [`ActiveTurnDelegationGuard`].
    active_turn_delegation: StdMutex<BTreeMap<SessionId, Vec<String>>>,
    /// Per-scope cumulative recovery & agent-spawn budget breakers (`#7 §3.2`, `F2-C4`).
    scope_recovery_budgets: StdMutex<BTreeMap<ScopeId, ScopeRecoveryBudgetState>>,
    recovery_budget_config: StdMutex<ScopeRecoveryBudgetConfig>,
    /// Daemon-tracked armed/suspended one-shot barrier subscriptions (`#7 §1.2`, `§1.4`, `§2.2`).
    active_barriers: StdMutex<BTreeMap<String, ArmedBarrierRecord>>,
    /// Canonical Wait/Block/Yield FSM disposition cache per session (`#7 §1.4`, `F2-H2`).
    session_dispositions: StdMutex<BTreeMap<SessionId, AgentDisposition>>,
    /// Mandatory finite timeout policy for non-human waits (`#7 §2.2 #3`, `F2-C6`).
    non_human_wait_timeout_policy: StdMutex<NonHumanWaitTimeoutPolicy>,
    /// Scoped `(provider, credential_fingerprint, model_key)` circuit breaker (`#7 §3.3`, `F2-H4`).
    provider_circuit_breaker: StdMutex<ProviderCircuitBreaker>,
    /// Pure-filesystem L1 SHA-256 CAS store rooted at `<home>/blobs/` (ADR 0021).
    blob_store: Arc<BlobStore>,
    /// Containment-enforcing live workspace file reader (`GAP-1`, `GAP-2`).
    safe_file_reader: Arc<dyn SafeFileReader>,
    /// Serializes append-only non-swarm `<home>/scopes/<scope_id>/board.jsonl` writes.
    scope_board_lock: AsyncMutex<()>,
    /// Per-upload ownership & project authz metadata for streaming `artifact.put_chunk`.
    active_artifact_uploads: AsyncMutex<BTreeMap<String, ActiveArtifactUploadAuth>>,
    /// Vendor-neutral compute provider registry loaded from `<global_config_dir>/compute.json`.
    compute_registry: Arc<epsilon_compute::ComputeRegistry>,
    /// Per-session `RemoteExec` sandbox bindings (`state_fs` stays host-local, `workspace_fs` +
    /// `ProcessRunner` route to the bound sandbox), durably persisted across restarts at
    /// `<home>/compute/session_sandboxes.json`.
    session_sandboxes: StdMutex<BTreeMap<SessionId, crate::compute_rpc::SessionSandboxEntry>>,
    /// Most recent settled turn outcome per session (`EPS-TRIAGE-002`), strictly distinct from
    /// live `MemberState` / `SessionState`.
    session_last_settled: StdMutex<BTreeMap<SessionId, SettledTurnResult>>,
    /// Sender for reactive exit wake-ups emitted by remote sandbox background tasks (`BOX-04`).
    remote_task_exit_tx: mpsc::UnboundedSender<TaskInfo>,
    /// Receiver consumed by `start_background_supervisors` to route remote task exits (`BOX-04`).
    remote_task_exit_rx: StdMutex<Option<mpsc::UnboundedReceiver<TaskInfo>>>,
}

impl DaemonState {
    /// Initialize daemon state from `config`, loading persisted scheduler and swarm state.
    ///
    /// Returns the shared `Arc<DaemonState>` plus an optional background-task exit receiver
    /// (present whenever backed by `OsProcessRunner`) to drive reactive wake-ups.
    pub async fn initialize(
        config: DaemonConfig,
    ) -> CoreResult<(Arc<Self>, Option<mpsc::UnboundedReceiver<TaskInfo>>)> {
        config.validate()?;

        let clock: Arc<dyn Clock> = config
            .clock
            .clone()
            .unwrap_or_else(|| Arc::new(SystemClock));
        let rng: Arc<dyn RngSource> = config.rng.clone().unwrap_or_else(|| Arc::new(SystemRng));
        let fs: Arc<dyn WorkspaceFs> = config
            .fs
            .clone()
            .unwrap_or_else(|| Arc::new(OsWorkspaceFs::new()));

        let (process, os_process, task_exit_rx) = if let Some(runner) = config.os_process.clone() {
            let rx = runner.on_task_exit();
            let dyn_runner: Arc<dyn ProcessRunner> = runner.clone();
            (dyn_runner, Some(runner), Some(rx))
        } else if let Some(proc_runner) = config.process.clone() {
            (proc_runner, None, None)
        } else {
            let runner = Arc::new(
                OsProcessRunner::new(&config.logs_dir, Arc::clone(&clock), Arc::clone(&rng))
                    .with_direnv_mode(config.direnv_mode)
                    .with_tmp_root(config.home_dir.join("tmp"))
                    .with_home_dir(config.home_dir.clone()),
            );
            let _ = runner.reap_orphaned_tasks_on_boot().await;
            let rx = runner.on_task_exit();
            let dyn_runner: Arc<dyn ProcessRunner> = runner.clone();
            (dyn_runner, Some(runner), Some(rx))
        };

        let initial_runtime = match (
            config.model.clone(),
            config.gemini_client.clone(),
            config.openai_client.clone(),
        ) {
            (Some(m), g, o) => {
                let default_provider = provider_for_model(&config.default_model.model);
                ProviderRuntimeState {
                    model: Arc::new(WatchdogModelClient::new(
                        m,
                        config.stream_watchdog_config.clone(),
                    )),
                    gemini_configured: g.is_some() || default_provider == ModelProvider::Gemini,
                    openai_configured: o.is_some() || default_provider == ModelProvider::OpenAi,
                    gemini_client: g,
                    openai_client: o,
                    gemini_error: None,
                    openai_error: None,
                    default_model: config.default_model.clone(),
                    model_auth_error: None,
                    env_file_loaded: false,
                    custom_model_override: true,
                }
            }
            (None, None, None) => {
                let env_path = daemon_env_path(&config.home_dir);
                let loaded_env = load_daemon_env_file(&env_path).map_err(|err| {
                    CoreError::InvalidState(format!(
                        "failed to load daemon environment file '{}': {err}",
                        env_path.display()
                    ))
                })?;
                let env_file_loaded = loaded_env.is_some();
                let file_env = loaded_env.unwrap_or_default();
                let overlay = EnvOverlay::new(&file_env, false);
                let watchdog_config = if config.stream_watchdog_config_explicit {
                    config.stream_watchdog_config.clone()
                } else {
                    StreamWatchdogConfig::from_env_lookup(|k| overlay.lookup(k))
                };
                let init = MultiProviderModelClient::from_env_with_overlay(
                    &file_env,
                    false,
                    Some(&config.home_dir),
                    watchdog_config.clone(),
                );
                let env_model_override = overlay.model_override();
                let readiness = resolve_provider_readiness(
                    &config.default_model,
                    config.default_model_explicit,
                    env_model_override.as_deref(),
                    init.gemini_client.is_some(),
                    init.gemini_error.as_deref(),
                    init.openai_client.is_some(),
                    init.openai_error.as_deref(),
                );
                if let Some(ref reason) = readiness.model_auth_error {
                    warn!("Model provider readiness warning: {reason}");
                }
                let gemini_configured = init.gemini_client.is_some();
                let openai_configured = init.openai_client.is_some();
                ProviderRuntimeState {
                    model: Arc::new(WatchdogModelClient::new(
                        Arc::new(init.router),
                        watchdog_config,
                    )),
                    gemini_client: init.gemini_client,
                    openai_client: init.openai_client,
                    gemini_configured,
                    openai_configured,
                    gemini_error: init.gemini_error,
                    openai_error: init.openai_error,
                    default_model: readiness.default_model,
                    model_auth_error: readiness.model_auth_error,
                    env_file_loaded,
                    custom_model_override: false,
                }
            }
            (None, g, o) => {
                let gemini_configured = g.is_some();
                let openai_configured = o.is_some();
                let gemini_error = if gemini_configured {
                    None
                } else {
                    Some("set GEMINI_API_KEY or GOOGLE_API_KEY, or configure gcloud ADC".to_owned())
                };
                let openai_error = if openai_configured {
                    None
                } else {
                    Some("set OPENAI_API_KEY".to_owned())
                };
                let readiness = resolve_provider_readiness(
                    &config.default_model,
                    config.default_model_explicit,
                    None,
                    gemini_configured,
                    gemini_error.as_deref(),
                    openai_configured,
                    openai_error.as_deref(),
                );
                let gemini_dyn = g.as_ref().map(|c| Arc::clone(c) as Arc<dyn ModelClient>);
                let openai_dyn = o.as_ref().map(|c| Arc::clone(c) as Arc<dyn ModelClient>);
                let router = MultiProviderModelClient::with_errors(
                    gemini_dyn,
                    gemini_error.clone(),
                    openai_dyn,
                    openai_error.clone(),
                );
                ProviderRuntimeState {
                    model: Arc::new(WatchdogModelClient::new(
                        Arc::new(router),
                        config.stream_watchdog_config.clone(),
                    )),
                    gemini_client: g,
                    openai_client: o,
                    gemini_configured,
                    openai_configured,
                    gemini_error,
                    openai_error,
                    default_model: readiness.default_model,
                    model_auth_error: readiness.model_auth_error,
                    env_file_loaded: false,
                    custom_model_override: false,
                }
            }
        };
        let provider_runtime = Arc::new(StdRwLock::new(initial_runtime));
        let model: Arc<dyn ModelClient> =
            Arc::new(ReloadableModelClient::new(Arc::clone(&provider_runtime)));

        let workspace: Arc<dyn WorkspaceBackend> = config
            .workspace
            .clone()
            .unwrap_or_else(|| Arc::new(CompositeWorkspaceBackend::new()));

        let (injected_mcp, global_mcp_pool) = if let Some(client) = config.mcp.clone() {
            (Some(client), None)
        } else {
            let global_mcp_path = config.global_config_dir.join("mcp.json");
            let mcp_cfg =
                McpConfig::load_merged_async(Some(global_mcp_path.as_path()), None).await?;
            (None, Some(Arc::new(McpPool::from_config(mcp_cfg))))
        };

        let scheduler_path = config.scheduler_path.to_string_lossy().into_owned();
        let scheduler = if fs.exists(&scheduler_path).await? {
            Scheduler::load(
                Arc::clone(&clock),
                Arc::clone(&rng),
                fs.as_ref(),
                &scheduler_path,
            )
            .await?
        } else {
            Scheduler::new(Arc::clone(&clock), Arc::clone(&rng))
        };

        let events = Arc::new(EventHub::new(config.event_ring_capacity));
        let home_str = config.home_dir.to_string_lossy().into_owned();
        let project_store =
            ProjectStore::new(home_str.clone(), Arc::clone(&fs), Arc::clone(&clock));
        let mut initial_project_repo_index = BTreeMap::new();
        if let Ok(existing_projects) = project_store.list().await {
            for proj in existing_projects {
                if !proj.repo_path.trim().is_empty() {
                    let canon = std::fs::canonicalize(&proj.repo_path)
                        .unwrap_or_else(|_| std::path::PathBuf::from(&proj.repo_path));
                    initial_project_repo_index.insert(proj.slug, canon);
                }
            }
        }
        let scope_store_path = ScopeStore::store_path(&home_str);
        let mut scope_store = ScopeStore::load_or_new(fs.as_ref(), &scope_store_path).await?;
        scope_store.ensure_mesh_root(clock.now_ms());
        let cos_registry = CosRegistryStore::new(
            home_str,
            Arc::clone(&fs),
            Arc::clone(&clock),
            Arc::clone(&rng),
        );

        let blob_store = Arc::new(BlobStore::new(
            config.home_dir.clone(),
            DEFAULT_MAX_ARTIFACT_BYTES,
            Arc::clone(&clock),
        ));
        let safe_file_reader: Arc<dyn SafeFileReader> =
            Arc::new(OsSafeFileReader::new(Some(config.home_dir.clone())));
        let compute_config_path = config.global_config_dir.join("compute.json");
        let compute_registry = Arc::new(epsilon_compute::ComputeRegistry::load_from_path_or_error(
            &compute_config_path,
            Arc::clone(&clock),
            Arc::clone(&rng),
        ));
        if compute_registry.config_error().is_none()
            && !compute_registry.is_empty()
            && let Err(err) = compute_registry.reconcile_all().await
        {
            // Never block daemon startup or unrelated non-compute operations when a compute
            // provider is unavailable; allocations will retry reconciliation and fail closed (`[D8]`).
            warn!("compute provider startup reconciliation incomplete: {err}");
        }

        let (remote_task_exit_tx, remote_task_exit_rx) = mpsc::unbounded_channel::<TaskInfo>();
        let session_sandboxes_path = config
            .home_dir
            .join("compute")
            .join("session_sandboxes.json");
        let persisted_session_sandboxes = load_persisted_session_sandboxes(
            &session_sandboxes_path,
            &compute_registry,
            &config.logs_dir,
            remote_task_exit_tx.clone(),
        )
        .await?;

        let state = Arc::new(Self {
            config,
            clock,
            rng,
            fs,
            process,
            os_process,
            model,
            provider_runtime,
            workspace,
            injected_mcp,
            global_mcp_reload_lock: AsyncMutex::new(()),
            global_mcp_pool: AsyncMutex::new(global_mcp_pool),
            workspace_mcp_pools: AsyncMutex::new(BTreeMap::new()),
            workspace_mcp_locks: StdMutex::new(BTreeMap::new()),
            events,
            sessions: AsyncMutex::new(BTreeMap::new()),
            session_load_lock: tokio::sync::RwLock::new(()),
            session_load_locks: StdMutex::new(BTreeMap::new()),
            session_summary_cache: StdMutex::new(BTreeMap::new()),
            project_store: AsyncMutex::new(project_store),
            project_repo_index: StdMutex::new(initial_project_repo_index),
            cos_registry: AsyncMutex::new(cos_registry),
            cos_init_locks: StdMutex::new(BTreeMap::new()),
            scope_store: AsyncMutex::new(scope_store),
            swarms: AsyncMutex::new(BTreeMap::new()),
            swarm_event_flushers: StdMutex::new(BTreeMap::new()),
            swarm_workspace_overrides: StdMutex::new(BTreeMap::new()),
            killed_sessions: StdMutex::new(BTreeSet::new()),
            waking_sessions: StdMutex::new(BTreeMap::new()),
            scheduler: AsyncMutex::new(scheduler),
            tasks: StdMutex::new(BTreeMap::new()),
            claimed_external_kills: StdMutex::new(BTreeSet::new()),
            suppressed_task_wakeups: StdMutex::new(BTreeSet::new()),
            draining: AtomicBool::new(false),
            drain_notify: Arc::new(Notify::new()),
            drain: Arc::new(DrainController::new()),
            revive_temp_seq: AtomicU64::new(0),
            active_transfers: AsyncMutex::new(BTreeMap::new()),
            transfer_temp_seq: AtomicU64::new(0),
            bus_key_lock: AsyncMutex::new(()),
            tunnel_key_lock: AsyncMutex::new(()),
            mesh_lock: AsyncMutex::new(()),
            flight1_replay_cache: StdMutex::new(
                epsilon_crypto::Flight1ReplayCache::with_default_window(4096),
            ),
            loopback_ws_port: StdRwLock::new(None),
            dispatch_lock: AsyncMutex::new(()),
            telemetry_lock: AsyncMutex::new(()),
            reflection_tracker: StdMutex::new(
                crate::reflection::ReflectionSessionTracker::default(),
            ),
            synthesis_in_flight: AtomicBool::new(false),
            reflector_done_notify: Arc::new(Notify::new()),
            iroh_transport: AsyncMutex::new(None),
            mesh_revocation_tx: tokio::sync::watch::channel(0u64).0,
            iroh_inbound_supervisor: StdMutex::new(None),
            iroh_inbound_supervisor_active_gen: Arc::new(AtomicU64::new(0)),
            iroh_inbound_supervisor_next_gen: AtomicU64::new(1),
            iroh_rpc_stream_acceptor: StdMutex::new(None),
            iroh_pair_stream_acceptor: StdMutex::new(None),
            iroh_endpoint_tasks: StdMutex::new(Vec::new()),
            iroh_supervisors_active: AtomicBool::new(false),
            iroh_supervisors_lock: StdMutex::new(()),
            iroh_supervisor_spawn_count: AtomicU64::new(0),
            swarm_syncs: AsyncMutex::new(BTreeMap::new()),
            pending_sync_revives: AsyncMutex::new(BTreeMap::new()),
            scope_leases: StdMutex::new(BTreeMap::new()),
            scope_sync_logs: AsyncMutex::new(BTreeMap::new()),
            inbound_bus_demux: AsyncMutex::new(InboundBusDemux::default()),
            received_dispatch_acks: AsyncMutex::new(BTreeMap::new()),
            dispatch_ack_notify: Arc::new(Notify::new()),
            remote_dispatched_workers: AsyncMutex::new(BTreeSet::new()),
            outbound_dispatch_targets: AsyncMutex::new(BTreeMap::new()),
            outbound_proxy_requests: StdMutex::new(BTreeMap::new()),
            received_proxy_responses: AsyncMutex::new(BTreeMap::new()),
            proxy_response_notify: Arc::new(Notify::new()),
            rpc_replay_cache: AsyncMutex::new(RpcReplayCache::new()),
            remote_sub_tracker: Arc::new(StdMutex::new(RemoteSubscriptionTracker::default())),
            peer_endpoint_epochs: AsyncMutex::new(BTreeMap::new()),
            local_endpoint_epoch: AtomicU64::new(0),
            remote_budget_reports: AsyncMutex::new(BTreeMap::new()),
            remote_gateway_snapshots: AsyncMutex::new(BTreeMap::new()),
            rendezvous_lock: AsyncMutex::new(()),
            rendezvous_service: StdMutex::new(
                crate::rendezvous_service::RendezvousServiceController::default(),
            ),
            relay_tunnels: AsyncMutex::new(crate::mesh_infra::RelayTunnelLifecycle::default()),
            pairing_service: Arc::new(crate::pairing_service::PairingServiceController::new()),
            legacy_shim_counters: LegacyShimCounters::new(),
            caller_tokens: StdMutex::new(BTreeMap::new()),
            active_turn_delegation: StdMutex::new(BTreeMap::new()),
            scope_recovery_budgets: StdMutex::new(BTreeMap::new()),
            recovery_budget_config: StdMutex::new(ScopeRecoveryBudgetConfig::default()),
            active_barriers: StdMutex::new(BTreeMap::new()),
            session_dispositions: StdMutex::new(BTreeMap::new()),
            non_human_wait_timeout_policy: StdMutex::new(NonHumanWaitTimeoutPolicy::default()),
            provider_circuit_breaker: StdMutex::new(ProviderCircuitBreaker::default()),
            blob_store,
            safe_file_reader,
            scope_board_lock: AsyncMutex::new(()),
            active_artifact_uploads: AsyncMutex::new(BTreeMap::new()),
            compute_registry,
            session_sandboxes: StdMutex::new(persisted_session_sandboxes),
            session_last_settled: StdMutex::new(BTreeMap::new()),
            remote_task_exit_tx,
            remote_task_exit_rx: StdMutex::new(Some(remote_task_exit_rx)),
        });

        state.hydrate_reflection_tracker_from_telemetry();
        state.hydrate_scope_store().await?;
        let reviving_sessions = state.peek_reviving_session_ids().await;
        state.reload_persisted_swarms(&reviving_sessions).await?;
        state.reload_persisted_mesh().await?;
        state.autostart_rendezvous_service_if_configured().await;
        state.revive_from_drain_manifest().await;
        Ok((state, task_exit_rx))
    }

    pub(super) fn record_session_last_settled(
        &self,
        session_id: &SessionId,
        end_entry_id: Option<EntryId>,
        outcome: SettledTurnOutcome,
        faulted: bool,
        error: Option<String>,
    ) {
        let settled_at_ms = self.clock.now_ms();
        let mut guard = self
            .session_last_settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = guard.get(session_id);
        let turn_seq = prev.map_or(1, |p| p.turn_seq.saturating_add(1));
        let turn_id = format!("{session_id}:turn-{turn_seq}");
        let last_fault = if faulted {
            Some(SettledTurnFault {
                session_id: session_id.clone(),
                turn_seq,
                turn_id: turn_id.clone(),
                end_entry_id: end_entry_id.clone(),
                error: error.clone().unwrap_or_else(|| "turn faulted".to_owned()),
                settled_at_ms,
            })
        } else {
            prev.and_then(|p| p.last_fault.clone())
        };
        guard.insert(
            session_id.clone(),
            SettledTurnResult {
                session_id: session_id.clone(),
                turn_seq,
                turn_id,
                end_entry_id,
                outcome,
                faulted,
                error,
                settled_at_ms,
                last_fault,
            },
        );
    }

    pub(super) fn session_last_settled(&self, session_id: &SessionId) -> Option<SettledTurnResult> {
        self.session_last_settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(session_id)
            .cloned()
    }

    async fn reload_persisted_swarms(
        self: &Arc<Self>,
        reviving_sessions: &BTreeSet<SessionId>,
    ) -> CoreResult<()> {
        let swarms_root = self.config.swarms_dir.to_string_lossy().into_owned();
        if !self.fs.exists(&swarms_root).await? {
            return Ok(());
        }
        let entries = match self.fs.list_dir(&swarms_root).await {
            Ok(list) => list,
            Err(CoreError::NotFound(_)) => return Ok(()),
            Err(err) => return Err(err),
        };
        for name in entries {
            let swarm_dir = join_posix_path(&swarms_root, &name);
            let roster_path = join_posix_path(&swarm_dir, "roster.json");
            if !self.fs.exists(&roster_path).await? {
                continue;
            }
            let override_slot = Arc::new(StdMutex::new(None));
            let mut manager = SwarmManager::load(
                self.swarm_deps_with_override(Arc::clone(&override_slot)),
                &swarm_dir,
            )
            .await?;
            // Disposition-preserving crash/restart recovery (`#7 §1.4` T14, `#7 §4.2 #1`):
            // preserves persisted Waiting/Blocked/Idle/Faulted/Stopped/Killed dispositions while
            // transitioning persisted Working members to Faulted(RuntimeDaemonCrash) and keeping
            // legacy MemberState backwards-compatible.
            manager
                .reload_recover_dispositions_with_reviving(reviving_sessions)
                .await?;
            for member in manager.roster().members.values() {
                if let Some(ref disp) = member.disposition {
                    self.set_session_disposition(&member.session_id, disp.clone());
                }
                if member.state == MemberState::Killed
                    || member
                        .disposition
                        .as_ref()
                        .is_some_and(AgentDisposition::is_terminal)
                {
                    self.mark_session_provenance_terminal(&member.session_id);
                }
                if member.state == MemberState::Killed {
                    self.mark_session_killed(&member.session_id);
                }
            }
            let swarm_id = manager.swarm_id().clone();
            {
                let mut tracked = self.remote_dispatched_workers.lock().await;
                for member_name in manager.remote_dispatched_members() {
                    if manager
                        .member(member_name)
                        .is_some_and(|m| m.state != MemberState::Killed && m.host_peer.is_none())
                    {
                        tracked.insert((swarm_id.clone(), member_name.clone()));
                    }
                }
            }
            let is_archived = manager.roster().archived;
            let is_exempt = manager.is_stall_exempt();
            self.register_swarm_workspace_override(swarm_id.clone(), override_slot);
            self.wire_swarm_events(&mut manager, swarm_id.clone());
            self.swarms
                .lock()
                .await
                .insert(swarm_id.clone(), Arc::new(AsyncMutex::new(manager)));
            if is_archived {
                self.scheduler.lock().await.remove_stall_monitor(&swarm_id);
            } else {
                // Crash/restart durability: preserve an in-flight unescalated 2nd-tier stall
                // episode across daemon restart (unless the swarm is now exempt) so the next
                // scheduler tick completes or idempotently dedupes the escalation Card instead
                // of wiping `coordinator_notified_at_ms` when members reload as `Stopped`.
                let preserve_pending = !is_exempt
                    && self
                        .scheduler
                        .lock()
                        .await
                        .has_pending_stall_escalation(&swarm_id);
                if !preserve_pending {
                    self.sync_swarm_stall_status(&swarm_id).await;
                }
            }
        }
        Ok(())
    }

    /// Spawn background supervisor tasks (scheduler tick loop + background task exit router).
    pub fn start_background_supervisors(
        self: &Arc<Self>,
        task_exit_rx: Option<mpsc::UnboundedReceiver<TaskInfo>>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();

        // 1. Scheduler tick loop.
        {
            let state = Arc::clone(self);
            let mut stop = shutdown_rx.clone();
            let tick_ms = self.config.scheduler_tick_ms.max(10);
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(tick_ms));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = ticker.tick() => {
                            let _ = state.tick_scheduler().await;
                        }
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                break;
                            }
                        }
                    }
                }
            }));
        }

        // 2. Mobile bridge shutdown watcher so shutdown signal halts the bridge immediately.
        {
            let state = Arc::clone(self);
            let mut stop = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                while !*stop.borrow() {
                    if stop.changed().await.is_err() {
                        break;
                    }
                }
                state.shutdown_rendezvous_service().await;
            }));
        }

        // 3. Host OS background task exit reactive wake-up supervisor.
        if let Some(mut rx) = task_exit_rx {
            let state = Arc::clone(self);
            let mut stop = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    tokio::select! {
                        maybe_task = rx.recv() => {
                            let Some(task) = maybe_task else {
                                return;
                            };
                            state.handle_os_task_exited(task).await;
                        }
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                break;
                            }
                        }
                    }
                }
                // Drain any already-buffered background task exits cleanly before exiting so
                // `DaemonState::shutdown` persists them into `drain_revive.json`.
                while let Ok(task) = rx.try_recv() {
                    state.handle_os_task_exited(task).await;
                }
            }));
        }

        // 4. Remote sandbox background task exit reactive wake-up supervisor (`BOX-04`, `PR-03`).
        let remote_rx = self
            .remote_task_exit_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(mut rx) = remote_rx {
            let state = Arc::clone(self);
            let mut stop = shutdown_rx;
            handles.push(tokio::spawn(async move {
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    tokio::select! {
                        maybe_task = rx.recv() => {
                            let Some(task) = maybe_task else {
                                return;
                            };
                            state.handle_task_exited(task).await;
                        }
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                break;
                            }
                        }
                    }
                }
                while let Ok(task) = rx.try_recv() {
                    state.handle_task_exited(task).await;
                }
            }));
        }

        handles
    }

    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub(crate) fn os_process(&self) -> Option<&Arc<OsProcessRunner>> {
        self.os_process.as_ref()
    }

    pub(crate) fn workspace_backend(&self) -> &Arc<dyn WorkspaceBackend> {
        &self.workspace
    }

    pub(crate) fn events_hub(&self) -> &Arc<EventHub> {
        &self.events
    }

    pub(crate) async fn session_workspace_path(&self, session_id: &SessionId) -> Option<String> {
        let guard = self.sessions.lock().await;
        guard
            .get(session_id)
            .map(|rec| rec.summary().workspace_path)
    }

    pub(crate) fn bus_key_lock(&self) -> &AsyncMutex<()> {
        &self.bus_key_lock
    }

    pub(crate) fn tunnel_key_lock(&self) -> &AsyncMutex<()> {
        &self.tunnel_key_lock
    }

    /// Atomically reject or record a Noise_IK Flight 1 initiator ephemeral key (`e_c`) against
    /// the daemon-wide bounded 240s replay protection window.
    pub fn check_and_insert_flight1_replay(
        &self,
        ephemeral_pub: [u8; epsilon_crypto::X25519_KEY_LEN],
        now_ms: u64,
    ) -> Result<(), epsilon_crypto::CryptoError> {
        let mut cache = self
            .flight1_replay_cache
            .lock()
            .expect("flight1_replay_cache lock poisoned");
        cache.check_and_insert(ephemeral_pub, now_ms)
    }

    /// Return the actual bound loopback WebSocket port if the listener is active.
    pub fn loopback_ws_port(&self) -> Option<u16> {
        *self
            .loopback_ws_port
            .read()
            .expect("loopback_ws_port lock poisoned")
    }

    pub(crate) fn set_loopback_ws_port(&self, port: Option<u16>) {
        *self
            .loopback_ws_port
            .write()
            .expect("loopback_ws_port lock poisoned") = port;
    }

    pub(crate) fn mesh_lock(&self) -> &AsyncMutex<()> {
        &self.mesh_lock
    }

    pub(crate) fn dispatch_lock(&self) -> &AsyncMutex<()> {
        &self.dispatch_lock
    }

    pub(crate) fn rendezvous_lock(&self) -> &AsyncMutex<()> {
        &self.rendezvous_lock
    }

    pub(crate) fn rendezvous_controller(
        &self,
    ) -> &StdMutex<crate::rendezvous_service::RendezvousServiceController> {
        &self.rendezvous_service
    }

    pub(crate) fn pairing_controller(
        &self,
    ) -> &Arc<crate::pairing_service::PairingServiceController> {
        &self.pairing_service
    }

    pub(crate) fn telemetry_lock(&self) -> &AsyncMutex<()> {
        &self.telemetry_lock
    }

    pub(crate) fn reflection_tracker(
        &self,
    ) -> &StdMutex<crate::reflection::ReflectionSessionTracker> {
        &self.reflection_tracker
    }

    pub(crate) fn scheduler_lock(&self) -> &AsyncMutex<Scheduler> {
        &self.scheduler
    }

    pub(crate) fn hydrate_reflection_tracker_entries(
        &self,
        reflections: &[epsilon_proto::ReflectionRecord],
        sessions: &[epsilon_proto::SessionMetrics],
    ) -> usize {
        self.reflection_tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .hydrate_from_telemetry(reflections, sessions)
    }

    pub(crate) fn try_begin_session_reflection(
        &self,
        session_id: &SessionId,
        policy: epsilon_proto::ReflectionPolicy,
        metrics: &epsilon_proto::SessionMetrics,
    ) -> bool {
        self.reflection_tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_begin_reflection(session_id, policy, metrics)
    }

    pub(crate) fn finish_session_reflection(&self, session_id: &SessionId) {
        self.reflection_tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .finish_reflection(session_id);
        self.reflector_done_notify.notify_waiters();
    }

    pub(crate) fn try_begin_synthesis_reflection(&self) -> bool {
        self.synthesis_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    pub(crate) fn finish_synthesis_reflection(&self) {
        self.synthesis_in_flight.store(false, Ordering::SeqCst);
        self.reflector_done_notify.notify_waiters();
    }

    pub(crate) fn in_flight_reflectors_count(&self) -> usize {
        let session_active = self
            .reflection_tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .in_flight_count();
        session_active + usize::from(self.synthesis_in_flight.load(Ordering::SeqCst))
    }

    /// Deterministically await completion of all currently in-flight background reflector tasks
    /// (zero polling / zero sleeps).
    pub async fn wait_for_idle_reflectors(&self) {
        loop {
            let notified = self.reflector_done_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = self.in_flight_reflectors_count();
            if active == 0 {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn is_session_killed_pub(&self, session_id: &SessionId) -> bool {
        self.is_session_killed(session_id)
    }

    /// Resolve `(scope_id, reply_to_member)` for a top-level session (swarm coordinator or
    /// unparented/CoS session) when surfacing structured hard blockers via `agent.set_disposition`.
    pub(crate) async fn top_level_session_escalation_target(
        &self,
        session_id: &SessionId,
    ) -> Option<(ScopeId, Option<String>)> {
        if let Some(rec) = self.sessions.lock().await.get(session_id).cloned() {
            let is_top_level = rec
                .agent_name
                .as_deref()
                .is_none_or(|n| n == epsilon_core::COORDINATOR_NAME);
            if !is_top_level {
                return None;
            }
            let target_scope = rec
                .swarm_id
                .as_ref()
                .and_then(|sw| ScopeId::new(sw.as_str()).ok())
                .or_else(|| rec.cos_id.clone());
            return target_scope.map(|sc| (sc, rec.agent_name.clone()));
        }
        let swarm_arcs: Vec<(SwarmId, Arc<AsyncMutex<SwarmManager>>)> = self
            .swarms
            .lock()
            .await
            .iter()
            .map(|(id, sw)| (id.clone(), Arc::clone(sw)))
            .collect();
        for (swarm_id, swarm_arc) in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            if swarm.roster().archived {
                continue;
            }
            if let Some(coord) = swarm.member(epsilon_core::COORDINATOR_NAME)
                && &coord.session_id == session_id
                && let Ok(sc) = ScopeId::new(swarm_id.as_str())
            {
                return Some((sc, Some(epsilon_core::COORDINATOR_NAME.to_owned())));
            }
        }
        None
    }

    /// Return `true` iff a usable `direnv` executable is currently available to the daemon.
    pub(super) fn direnv_available(&self) -> bool {
        self.os_process
            .as_ref()
            .map_or_else(crate::direnv::is_direnv_on_path, |p| p.direnv_available())
    }

    /// Resolve effective `direnv` mode following strict precedence:
    /// `reflector (Off) > session > swarm > project > daemon`.
    ///
    /// Returns `None` when no override is set and the daemon default is `DirenvMode::Auto`,
    /// preserving omission of `direnv_mode` in default `SessionMeta` JSON (`PR-01`/`PR-02`).
    pub(super) async fn resolve_effective_direnv_mode(
        &self,
        session_override: Option<DirenvMode>,
        swarm_override: Option<DirenvMode>,
        project_slug: Option<&ProjectSlug>,
        workspace_path: &str,
        is_reflector: bool,
    ) -> Option<DirenvMode> {
        if is_reflector {
            return Some(DirenvMode::Off);
        }
        if let Some(mode) = session_override {
            return Some(mode);
        }
        if let Some(mode) = swarm_override {
            return Some(mode);
        }
        let project_mode = {
            let store = self.project_store.lock().await;
            if let Some(slug) = project_slug {
                store
                    .get(slug.as_str())
                    .await
                    .ok()
                    .and_then(|proj| proj.direnv_mode)
            } else {
                let norm_ws = normalize_posix_path(workspace_path);
                store.list().await.ok().and_then(|projects| {
                    projects
                        .into_iter()
                        .find(|p| normalize_posix_path(&p.repo_path) == norm_ws)
                        .and_then(|p| p.direnv_mode)
                })
            }
        };
        if let Some(mode) = project_mode {
            return Some(mode);
        }
        if self.config.direnv_mode != DirenvMode::Auto {
            return Some(self.config.direnv_mode);
        }
        None
    }

    pub(crate) fn agent_deps_pub(&self) -> AgentRuntimeDeps {
        self.agent_deps()
    }

    pub(crate) fn compute_registry(&self) -> &Arc<epsilon_compute::ComputeRegistry> {
        &self.compute_registry
    }

    pub(crate) fn bind_session_sandbox(
        &self,
        session_id: SessionId,
        binding: crate::compute_rpc::SandboxSessionBinding,
    ) -> CoreResult<()> {
        let path = self
            .config
            .home_dir
            .join("compute")
            .join("session_sandboxes.json");
        let mut guard = self
            .session_sandboxes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut snapshot: BTreeMap<String, epsilon_proto::SandboxHandle> = guard
            .iter()
            .map(|(sid, entry)| (sid.as_str().to_owned(), entry.handle().clone()))
            .collect();
        snapshot.insert(session_id.as_str().to_owned(), binding.handle.clone());
        // Hold `session_sandboxes` lock across atomic write+rename so concurrent bindings can
        // never race on temp files or overwrite a newer snapshot with a stale one.
        persist_session_sandboxes_atomic(&path, &snapshot)?;
        guard.insert(
            session_id,
            crate::compute_rpc::SessionSandboxEntry::Bound(binding),
        );
        Ok(())
    }

    pub(crate) fn session_sandbox_entry(
        &self,
        session_id: &SessionId,
    ) -> Option<crate::compute_rpc::SessionSandboxEntry> {
        self.session_sandboxes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(session_id)
            .cloned()
    }

    pub(crate) fn build_sandbox_binding(
        &self,
        handle: epsilon_proto::SandboxHandle,
    ) -> CoreResult<crate::compute_rpc::SandboxSessionBinding> {
        let tx = self.remote_task_exit_tx.clone();
        let exit_cb: epsilon_compute::TaskExitCallback = Arc::new(move |task| {
            let _ = tx.send(task);
        });
        let runner = self.compute_registry().remote_runner_for_with_options(
            &handle,
            Some(self.config.logs_dir.clone()),
            Some(exit_cb),
        )?;
        let workspace_fs = self.compute_registry().remote_fs_for(&handle)?;
        Ok(crate::compute_rpc::SandboxSessionBinding {
            handle,
            runner,
            workspace_fs,
        })
    }

    pub(crate) fn unbind_session_sandbox(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<Option<crate::compute_rpc::SessionSandboxEntry>> {
        let path = self
            .config
            .home_dir
            .join("compute")
            .join("session_sandboxes.json");
        let mut guard = self
            .session_sandboxes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let removed = guard.remove(session_id);
        if removed.is_some() {
            let snapshot: BTreeMap<String, epsilon_proto::SandboxHandle> = guard
                .iter()
                .map(|(sid, entry)| (sid.as_str().to_owned(), entry.handle().clone()))
                .collect();
            persist_session_sandboxes_atomic(&path, &snapshot)?;
        }
        Ok(removed)
    }

    pub(crate) fn bound_sandbox_runners(&self) -> Vec<Arc<dyn ProcessRunner>> {
        self.session_sandboxes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter_map(|entry| match entry {
                crate::compute_rpc::SessionSandboxEntry::Bound(b) => Some(Arc::clone(&b.runner)),
                crate::compute_rpc::SessionSandboxEntry::Unavailable { .. } => None,
            })
            .collect()
    }

    /// Resolve a task across both the host `ProcessRunner` and all bound session sandbox runners
    /// (`BOX-04`). Returns `(TaskInfo, None)` when owned by `self.process` or `(TaskInfo, Some(runner))`
    /// when owned by a sandbox `RemoteProcessRunner`.
    pub(crate) async fn resolve_task_runner(
        &self,
        task_id: &TaskId,
    ) -> CoreResult<(TaskInfo, Option<Arc<dyn ProcessRunner>>)> {
        if let Ok(info) = self.process.task_status(task_id).await {
            return Ok((info, None));
        }
        for runner in self.bound_sandbox_runners() {
            if let Ok(info) = runner.task_status(task_id).await {
                return Ok((info, Some(runner)));
            }
        }
        Err(CoreError::NotFound(format!("task '{task_id}'")))
    }

    pub(crate) async fn lookup_task_status(&self, task_id: &TaskId) -> CoreResult<TaskInfo> {
        let (info, _) = self.resolve_task_runner(task_id).await?;
        Ok(info)
    }

    pub(crate) async fn cancel_session_foreground(
        &self,
        session_id: &SessionId,
    ) -> CoreResult<bool> {
        let host_cancelled = self.process.cancel_foreground(session_id).await?;
        let remote_cancelled = if let Some(crate::compute_rpc::SessionSandboxEntry::Bound(b)) =
            self.session_sandbox_entry(session_id)
        {
            b.runner.cancel_foreground(session_id).await?
        } else {
            false
        };
        Ok(host_cancelled || remote_cancelled)
    }

    pub(crate) async fn kill_session_running_tasks(&self, session_id: &SessionId) {
        let member_tasks = self.list_all_tasks(Some(session_id)).await;
        for task in member_tasks {
            if task.state == epsilon_proto::TaskState::Running {
                match self.resolve_task_runner(&task.id).await {
                    Ok((_, Some(remote_runner))) => {
                        let _ = remote_runner.kill_task(&task.id).await;
                        if let Ok(updated) = remote_runner.task_status(&task.id).await {
                            self.record_task(updated);
                        }
                    }
                    Ok((_, None)) => {
                        let _ = self.process.kill_task(&task.id).await;
                        if let Ok(updated) = self.process.task_status(&task.id).await {
                            self.record_task(updated);
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }

    /// Inspect and (when `salvage == true`) durably persist uncommitted work from a session's bound
    /// compute sandbox BEFORE irreversible kill/teardown (`[D35]`, `PR-09`, `BOX-01`, `BOX-03`).
    ///
    /// - `force && !salvage`: skips inspection/salvage (`Ok(None)`).
    /// - `salvage == true` (both `force == false` and `force == true`): invokes provider `salvage`,
    ///   validates `artifact_b64` fail-closed via `decode_verified_salvage_artifact`, atomically
    ///   persists (`0600`, `O_NOFOLLOW`, `sync_all`, rename) under
    ///   `<home>/salvage/sandbox-<sanitized_id>-<timestamp_ms>.bundle`, and returns the structured
    ///   [`SandboxSalvageRecord`]. Fails closed on ANY provider, validation, or disk error.
    /// - `!force && !salvage`: inspects dirty state via `salvage` when the provider advertises
    ///   `salvage_export`; refuses with `CoreError::DirtyWorkspace` if dirty, tolerates
    ///   `CoreError::NotFound` (already gone), and fails closed on ANY other provider/IO error.
    pub(crate) async fn prepare_session_sandbox_for_kill(
        &self,
        session_id: &SessionId,
        force: bool,
        salvage: bool,
    ) -> CoreResult<Option<SandboxSalvageRecord>> {
        let Some(entry) = self.session_sandbox_entry(session_id) else {
            return Ok(None);
        };
        let binding = match entry {
            crate::compute_rpc::SessionSandboxEntry::Bound(binding) => binding,
            crate::compute_rpc::SessionSandboxEntry::Unavailable { handle, error } => {
                if salvage {
                    return Err(CoreError::ComputeProviderUnavailable(format!(
                        "cannot salvage unavailable sandbox '{}': {error}",
                        handle.id
                    )));
                }
                if !force {
                    return Err(CoreError::ComputeProviderUnavailable(format!(
                        "cannot verify dirty state of unavailable sandbox '{}': {error}; pass force=true to kill anyway",
                        handle.id
                    )));
                }
                return Ok(None);
            }
        };

        if force && !salvage {
            return Ok(None);
        }

        if salvage {
            let format = epsilon_proto::SandboxSalvageFormat::GitBundle;
            let res = self
                .compute_registry()
                .salvage(Some(&binding.handle.provider), &binding.handle.id, format)
                .await?;
            if !res.dirty {
                return Ok(None);
            }
            let decoded = epsilon_core::decode_verified_salvage_artifact(
                &binding.handle.workspace_path,
                &res,
            )?;
            let saved_path =
                self.persist_sandbox_salvage_artifact(&binding.handle.id, format, &decoded)?;
            return Ok(Some(SandboxSalvageRecord {
                sandbox_id: binding.handle.id,
                provider: binding.handle.provider,
                saved_path: saved_path.to_string_lossy().into_owned(),
                summary: res.summary,
                bytes: decoded.len(),
                format,
            }));
        }

        // `!force && !salvage`: verify clean state fail-closed.
        let caps = self
            .compute_registry()
            .capabilities(Some(&binding.handle.provider))
            .await?;
        if !caps.salvage_export {
            return Ok(None);
        }
        match self
            .compute_registry()
            .salvage(
                Some(&binding.handle.provider),
                &binding.handle.id,
                epsilon_proto::SandboxSalvageFormat::GitBundle,
            )
            .await
        {
            Ok(res) if res.dirty => Err(CoreError::DirtyWorkspace {
                path: binding.handle.workspace_path,
                reason: if res.summary.trim().is_empty() {
                    "uncommitted sandbox changes detected; pass salvage=true or force=true"
                        .to_owned()
                } else {
                    res.summary
                },
            }),
            Ok(_) => Ok(None),
            Err(CoreError::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn persist_sandbox_salvage_artifact(
        &self,
        sandbox_id: &str,
        format: epsilon_proto::SandboxSalvageFormat,
        bytes: &[u8],
    ) -> CoreResult<std::path::PathBuf> {
        let salvage_dir = self.config.home_dir.join("salvage");
        std::fs::create_dir_all(&salvage_dir).map_err(|err| {
            CoreError::Io(format!(
                "failed creating salvage directory '{}': {err}",
                salvage_dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&salvage_dir, std::fs::Permissions::from_mode(0o700));
        }

        let safe_id: String = sandbox_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .take(64)
            .collect();
        let safe_id = if safe_id.is_empty() {
            "sandbox".to_owned()
        } else {
            safe_id
        };
        let ext = match format {
            epsilon_proto::SandboxSalvageFormat::GitBundle => "bundle",
            epsilon_proto::SandboxSalvageFormat::TarZst => "tar.zst",
        };
        let ts_ms = self.clock.now_ms();
        let seq = self.transfer_temp_seq.fetch_add(1, Ordering::Relaxed);
        let file_name = format!("sandbox-{safe_id}-{ts_ms}.{ext}");
        let mut target_path = salvage_dir.join(&file_name);
        if target_path.exists() {
            target_path = salvage_dir.join(format!("sandbox-{safe_id}-{ts_ms}-{seq}.{ext}"));
        }
        let tmp_path = salvage_dir.join(format!(
            ".sandbox-{safe_id}-{ts_ms}.tmp-{}-{seq}",
            std::process::id()
        ));

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp_path).map_err(|err| {
            CoreError::Io(format!(
                "failed creating temp salvage artifact '{}': {err}",
                tmp_path.display()
            ))
        })?;
        let write_res = (|| -> std::io::Result<()> {
            use std::io::Write;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CoreError::Io(format!(
                "failed writing salvage artifact '{}': {err}",
                tmp_path.display()
            )));
        }
        if let Err(err) = std::fs::rename(&tmp_path, &target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CoreError::Io(format!(
                "failed committing salvage artifact '{}': {err}",
                target_path.display()
            )));
        }
        Ok(target_path)
    }

    pub(crate) async fn teardown_session_sandbox(&self, session_id: &SessionId, force: bool) {
        let Some(entry) = self.session_sandbox_entry(session_id) else {
            return;
        };
        if let crate::compute_rpc::SessionSandboxEntry::Bound(binding) = entry
            && let Err(err) = self
                .compute_registry()
                .destroy(Some(&binding.handle.provider), &binding.handle.id, force)
                .await
            && !matches!(err, CoreError::NotFound(_))
        {
            warn!(
                session_id = %session_id,
                provider = %binding.handle.provider,
                sandbox_id = %binding.handle.id,
                "failed destroying killed worker sandbox: {err}"
            );
        }
        if let Err(err) = self.unbind_session_sandbox(session_id) {
            warn!(
                session_id = %session_id,
                "failed persisting unbound session sandbox removal: {err}"
            );
        }
    }

    pub(crate) fn session_path_for_pub(&self, project_key: &str, session_id: &SessionId) -> String {
        self.session_path_for(project_key, session_id)
    }

    pub(crate) fn rng(&self) -> &Arc<dyn RngSource> {
        &self.rng
    }

    pub(crate) fn transfer_temp_seq(&self) -> &AtomicU64 {
        &self.transfer_temp_seq
    }

    pub(crate) fn received_dispatch_acks(
        &self,
    ) -> &AsyncMutex<BTreeMap<(PeerId, String), DispatchAck>> {
        &self.received_dispatch_acks
    }

    pub(crate) fn dispatch_ack_notify(&self) -> &Arc<Notify> {
        &self.dispatch_ack_notify
    }

    pub(crate) fn iroh_inbound_supervisor_slot(&self) -> &StdMutex<Option<JoinHandle<()>>> {
        &self.iroh_inbound_supervisor
    }

    pub(crate) fn iroh_inbound_supervisor_active_gen(&self) -> &Arc<AtomicU64> {
        &self.iroh_inbound_supervisor_active_gen
    }

    pub(crate) fn next_iroh_inbound_supervisor_gen(&self) -> u64 {
        loop {
            let gen_id = self
                .iroh_inbound_supervisor_next_gen
                .fetch_add(1, Ordering::SeqCst);
            if gen_id != 0 {
                return gen_id;
            }
        }
    }

    /// Return `true` while the background `iroh` inbound frame dispatcher task is active.
    pub fn is_iroh_inbound_supervisor_active(&self) -> bool {
        self.iroh_inbound_supervisor_active_gen
            .load(Ordering::SeqCst)
            != 0
    }

    /// Abort and clear the background `iroh` inbound supervisor task (if running) and wake any
    /// pending response/ack waiters.
    pub fn stop_iroh_inbound_supervisor(&self) -> Option<JoinHandle<()>> {
        self.iroh_supervisors_active.store(false, Ordering::SeqCst);
        let handle = {
            let mut slot = self
                .iroh_inbound_supervisor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.iroh_inbound_supervisor_active_gen
                .store(0, Ordering::SeqCst);
            slot.take()
        };
        if let Some(ref h) = handle {
            h.abort();
        }
        self.proxy_response_notify.notify_waiters();
        self.dispatch_ack_notify.notify_waiters();
        handle
    }

    /// Idempotently ensure the `iroh` inbound dispatcher, `/epsilon/rpc/1` stream acceptor, and
    /// endpoint refresh supervisors are running when an `iroh` transport is bound (`#7 §4.1 #2`,
    /// Live Bug `LB-5`).
    pub async fn ensure_iroh_supervisors_running(self: &Arc<Self>) {
        if self.is_draining() {
            return;
        }
        let Some(transport) = self.iroh_transport().await else {
            return;
        };
        let _guard = self
            .iroh_supervisors_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let inbound_running = !self.config.enable_iroh_inbound_supervisor
            || self
                .iroh_inbound_supervisor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|h| !h.is_finished());
        let acceptor_running = self
            .iroh_rpc_stream_acceptor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|h| !h.is_finished());
        let pair_acceptor_running = self
            .iroh_pair_stream_acceptor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|h| !h.is_finished());
        let endpoints_running = {
            let mut slot = self
                .iroh_endpoint_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.retain(|h| !h.is_finished());
            !slot.is_empty()
        };
        if self.iroh_supervisors_active.load(Ordering::SeqCst)
            && inbound_running
            && acceptor_running
            && pair_acceptor_running
            && endpoints_running
        {
            return;
        }
        let mut spawned_any = false;
        if !inbound_running {
            self.spawn_iroh_inbound_supervisor(Arc::clone(&transport));
            spawned_any = true;
        }
        if !acceptor_running {
            self.spawn_iroh_rpc_stream_acceptor(Arc::clone(&transport));
            spawned_any = true;
        }
        if !pair_acceptor_running {
            self.spawn_iroh_pair_stream_acceptor(Arc::clone(&transport));
            spawned_any = true;
        }
        if !endpoints_running {
            self.spawn_iroh_endpoint_refresh_tasks(transport);
            spawned_any = true;
        }
        if spawned_any {
            self.iroh_supervisor_spawn_count
                .fetch_add(1, Ordering::SeqCst);
        }
        self.iroh_supervisors_active.store(true, Ordering::SeqCst);
    }

    /// Count of supervisor spawn passes executed by [`Self::ensure_iroh_supervisors_running`]
    /// (diagnostic & `INT-F2-05` `LB-5` idempotency assertion).
    pub fn iroh_supervisor_spawn_count(&self) -> u64 {
        self.iroh_supervisor_spawn_count.load(Ordering::SeqCst)
    }

    /// Access the single-flight [`DrainController`] owned by this daemon (`#7 §4.1`, `F2-C7`).
    pub fn drain_controller(&self) -> &Arc<DrainController> {
        &self.drain
    }

    /// Register or update a monotonic [`ActiveWriterLease`] for `scope_id` (`#7 §4.2 #2`).
    pub fn register_scope_lease(&self, scope_id: ScopeId, lease: ActiveWriterLease) {
        self.scope_leases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(scope_id, lease);
    }

    /// Register a [`ScopeSyncLog`] for `scope_id` so mesh boot revives commit
    /// `ScopeSyncOpKind::SessionAppend` (`#7 §4.2 #4`).
    pub async fn register_scope_sync_log(&self, scope_id: ScopeId, log: ScopeSyncLog) {
        self.scope_sync_logs.lock().await.insert(scope_id, log);
    }

    /// Snapshot the registered [`ScopeSyncLog`] for `scope_id` (diagnostics & tests).
    pub async fn scope_sync_log_snapshot(&self, scope_id: &ScopeId) -> Option<ScopeSyncLog> {
        self.scope_sync_logs.lock().await.get(scope_id).cloned()
    }

    /// Snapshot all mesh drain revive entries currently held in `SyncPendingHold` (`#7 §4.2 #2`).
    pub async fn pending_sync_revives_snapshot(&self) -> BTreeMap<ScopeId, Vec<DrainReviveEntry>> {
        self.pending_sync_revives.lock().await.clone()
    }

    /// Abort the background `iroh` inbound supervisor task and await clean termination.
    pub async fn shutdown_iroh_inbound_supervisor(&self) {
        if let Some(handle) = self.stop_iroh_inbound_supervisor() {
            let _ = handle.await;
        }
        self.shutdown_iroh_aux_tasks().await;
    }

    pub(crate) fn iroh_rpc_stream_acceptor_slot(&self) -> &StdMutex<Option<JoinHandle<()>>> {
        &self.iroh_rpc_stream_acceptor
    }

    pub(crate) fn iroh_pair_stream_acceptor_slot(&self) -> &StdMutex<Option<JoinHandle<()>>> {
        &self.iroh_pair_stream_acceptor
    }

    pub(crate) fn iroh_endpoint_tasks_slot(&self) -> &StdMutex<Vec<JoinHandle<()>>> {
        &self.iroh_endpoint_tasks
    }

    pub(crate) fn relay_tunnels_slot(
        &self,
    ) -> &AsyncMutex<crate::mesh_infra::RelayTunnelLifecycle> {
        &self.relay_tunnels
    }

    /// Abort and await the `/epsilon/rpc/1` + `/epsilon/pair/1` stream acceptors and Layer A/C endpoint refresh tasks.
    pub(crate) async fn shutdown_iroh_aux_tasks(&self) {
        let rpc_handle = self
            .iroh_rpc_stream_acceptor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(h) = rpc_handle {
            h.abort();
            let _ = h.await;
        }
        let pair_handle = self
            .iroh_pair_stream_acceptor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(h) = pair_handle {
            h.abort();
            let _ = h.await;
        }
        let endpoint_handles = {
            let mut slot = self
                .iroh_endpoint_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *slot)
        };
        for h in endpoint_handles {
            h.abort();
            let _ = h.await;
        }
    }

    pub(crate) fn rpc_replay_cache(&self) -> &AsyncMutex<RpcReplayCache> {
        &self.rpc_replay_cache
    }

    pub(crate) fn remote_sub_tracker(&self) -> &Arc<StdMutex<RemoteSubscriptionTracker>> {
        &self.remote_sub_tracker
    }

    pub(crate) fn active_transfers_map(&self) -> &AsyncMutex<BTreeMap<String, ActiveTransfer>> {
        &self.active_transfers
    }

    pub(crate) fn peer_endpoint_epochs(&self) -> &AsyncMutex<BTreeMap<PeerId, u64>> {
        &self.peer_endpoint_epochs
    }

    pub(crate) fn next_local_endpoint_epoch(&self) -> u64 {
        let now_ms = self.clock.now_ms().max(1);
        let mut prev = self.local_endpoint_epoch.load(Ordering::SeqCst);
        loop {
            let next = now_ms.max(prev.saturating_add(1));
            match self.local_endpoint_epoch.compare_exchange(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    pub(crate) async fn schedule_session_id(&self, schedule_id: &ScheduleId) -> Option<SessionId> {
        self.scheduler
            .lock()
            .await
            .list(None)
            .into_iter()
            .find(|s| &s.id == schedule_id)
            .map(|s| s.session_id)
    }

    pub(crate) async fn session_workspace_path_for(
        &self,
        session_id: &SessionId,
    ) -> Option<String> {
        if let Some(rec) = self.sessions.lock().await.get(session_id) {
            return Some(rec.summary().workspace_path);
        }
        self.collect_session_summaries(None)
            .await
            .ok()?
            .into_iter()
            .find(|s| &s.session_id == session_id)
            .map(|s| s.workspace_path)
    }

    pub(crate) fn remote_dispatched_workers(&self) -> &AsyncMutex<BTreeSet<(SwarmId, String)>> {
        &self.remote_dispatched_workers
    }

    pub(crate) fn outbound_dispatch_targets(
        &self,
    ) -> &AsyncMutex<BTreeMap<String, OutboundDispatchTarget>> {
        &self.outbound_dispatch_targets
    }

    pub(crate) fn outbound_proxy_requests(&self) -> &StdMutex<BTreeMap<String, PeerId>> {
        &self.outbound_proxy_requests
    }

    pub(crate) fn received_proxy_responses(
        &self,
    ) -> &AsyncMutex<BTreeMap<(PeerId, String), RpcProxyResponse>> {
        &self.received_proxy_responses
    }

    pub(crate) fn proxy_response_notify(&self) -> &Arc<Notify> {
        &self.proxy_response_notify
    }

    pub(crate) fn remote_budget_reports(
        &self,
    ) -> &AsyncMutex<BTreeMap<(PeerId, ProjectSlug), ProjectSpendReport>> {
        &self.remote_budget_reports
    }

    pub(crate) fn remote_gateway_snapshots(
        &self,
    ) -> &AsyncMutex<BTreeMap<PeerId, GatewayNodeSnapshot>> {
        &self.remote_gateway_snapshots
    }

    pub(crate) fn legacy_shim_counters(&self) -> &LegacyShimCounters {
        &self.legacy_shim_counters
    }

    pub(crate) async fn rpc_daemon_info_with_shims(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let mut info = self.rpc_daemon_info(params).await?;
        if let Some(obj) = info.as_object_mut() {
            obj.insert(
                "legacy_shim_usage".to_owned(),
                self.legacy_shim_counters.to_json(),
            );
        }
        Ok(info)
    }

    /// Deprecated `session.set_tools` alias routed directly onto canonical `session.set_model`
    /// (ADR 0021 OPP-13).
    async fn rpc_session_set_tools_alias(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_session_set_model(params).await
    }

    /// Retained strictly to avoid `dead_code` on `rpc_session.rs::rpc_session_set_tools` until
    /// Wave 2A removes the obsolete duplicate handler.
    #[doc(hidden)]
    pub async fn _legacy_session_set_tools_unused(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_session_set_tools(params).await
    }

    /// Exhaustive read-only dispatcher exclusively backing `ALPN_RPC_PROXY` (`[D68]`, `PR-08`,
    /// ADR 0021 OPP-12).
    ///
    /// Matches every [`ReadOnlyProxyMethod`] variant exhaustively at compile time with zero
    /// catch-all arms.
    #[cfg(test)]
    pub(crate) async fn dispatch_read_only_rpc_proxy(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        use epsilon_proto::ReadOnlyProxyMethod;
        let parsed = ReadOnlyProxyMethod::from_method_name(method).ok_or_else(|| {
            RpcError::new(
                error_codes::INVALID_STATE,
                format!("method '{method}' is blocked on epsilon/rpc-proxy/1"),
            )
        })?;
        match parsed {
            ReadOnlyProxyMethod::DaemonInfo => self.rpc_daemon_info_with_shims(params).await,
            ReadOnlyProxyMethod::ProjectList => self.rpc_project_list(params).await,
            ReadOnlyProxyMethod::ProjectGet => self.rpc_project_get(params).await,
            ReadOnlyProxyMethod::SwarmList => self.rpc_swarm_list(params).await,
            ReadOnlyProxyMethod::SwarmStatus => self.rpc_swarm_status(params).await,
            ReadOnlyProxyMethod::SwarmTree => self.rpc_swarm_tree(params).await,
            ReadOnlyProxyMethod::AgentList => self.rpc_agent_list(params).await,
            ReadOnlyProxyMethod::AgentGet => self.rpc_agent_get(params).await,
            ReadOnlyProxyMethod::AgentTree => self.rpc_agent_tree(params).await,
            ReadOnlyProxyMethod::BoardTail => self.rpc_board_tail(params).await,
            ReadOnlyProxyMethod::BoardList => self.rpc_board_list(params).await,
            ReadOnlyProxyMethod::BoardThreads => self.rpc_board_threads(params).await,
            ReadOnlyProxyMethod::CardList => self.rpc_card_list(params).await,
            ReadOnlyProxyMethod::CardShow => self.rpc_card_show(params).await,
            ReadOnlyProxyMethod::SessionList => self.rpc_session_list(params).await,
            ReadOnlyProxyMethod::SessionOpen => self.rpc_session_open(params).await,
            ReadOnlyProxyMethod::SessionTree => self.rpc_session_tree(params).await,
            ReadOnlyProxyMethod::TaskList => self.rpc_task_list(params).await,
            ReadOnlyProxyMethod::TaskStatus => self.rpc_task_status(params).await,
            ReadOnlyProxyMethod::InboxList => {
                let mut map = match params {
                    Value::Null => serde_json::Map::new(),
                    Value::Object(map) => map,
                    _ => {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "inbox.list params must be a JSON object or null",
                        ));
                    }
                };
                map.insert("include_remote".to_owned(), Value::Bool(false));
                Box::pin(self.rpc_inbox_list_local(Value::Object(map))).await
            }
            ReadOnlyProxyMethod::TelemetryStatus => self.rpc_telemetry_status(params).await,
            ReadOnlyProxyMethod::ArtifactStat => {
                let mut params = params;
                if let Some(map) = params.as_object_mut() {
                    map.remove("origin_peer");
                }
                Box::pin(self.rpc_artifact_stat(&RpcCallerContext::LocalUnix, params)).await
            }
            ReadOnlyProxyMethod::ArtifactGet => {
                let mut params = params;
                if let Some(map) = params.as_object_mut() {
                    map.remove("origin_peer");
                }
                Box::pin(self.rpc_artifact_get(&RpcCallerContext::LocalUnix, params)).await
            }
            ReadOnlyProxyMethod::ArtifactRead => {
                let mut params = params;
                if let Some(map) = params.as_object_mut() {
                    map.remove("origin_peer");
                }
                Box::pin(self.rpc_artifact_read(&RpcCallerContext::LocalUnix, params)).await
            }
            ReadOnlyProxyMethod::ArtifactList => {
                Box::pin(self.rpc_artifact_list(&RpcCallerContext::LocalUnix, params)).await
            }
            ReadOnlyProxyMethod::FileStat => {
                Box::pin(self.rpc_file_stat(&RpcCallerContext::LocalUnix, params)).await
            }
            ReadOnlyProxyMethod::FileRead => {
                Box::pin(self.rpc_file_read(&RpcCallerContext::LocalUnix, params)).await
            }
            ReadOnlyProxyMethod::FileDiff => {
                Box::pin(self.rpc_file_diff(&RpcCallerContext::LocalUnix, params)).await
            }
        }
    }

    /// Collect local projects, swarms, and serialized session summaries for `mesh.gateway.snapshot`.
    pub(crate) async fn local_gateway_node_data(
        &self,
    ) -> CoreResult<(Vec<ProjectRecord>, Vec<SwarmRoster>, Vec<Value>)> {
        let projects = self.project_store.lock().await.list().await?;
        let swarms = {
            let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
                self.swarms.lock().await.values().cloned().collect();
            let mut out = Vec::with_capacity(arcs.len());
            for swarm_arc in arcs {
                let roster = swarm_arc.lock().await.roster().clone();
                if !roster.archived {
                    out.push(roster);
                }
            }
            out
        };
        let summaries = self.collect_session_summaries(None).await?;
        let sessions: Vec<Value> = summaries
            .into_iter()
            .filter(|s| !rpc_session::is_background_system_session(s))
            .filter_map(|s| serde_json::to_value(s).ok())
            .collect();
        Ok((projects, swarms, sessions))
    }

    /// Look up the registered `ProjectSlug` for a local swarm, if any.
    pub(crate) async fn swarm_project_for(&self, swarm_id: &SwarmId) -> Option<ProjectSlug> {
        let swarm_arc = self.swarms.lock().await.get(swarm_id).cloned()?;
        swarm_arc.lock().await.roster().project.clone()
    }

    /// Return `true` iff `session_id` belongs strictly to a swarm whose registered `ProjectSlug` is
    /// in `allowed` (and is NOT any persistent Chief of Staff session, `SEC-11`).
    pub(crate) async fn is_session_in_allowed_projects(
        &self,
        session_id: &SessionId,
        allowed: &BTreeSet<ProjectSlug>,
    ) -> bool {
        if self.all_cos_session_ids().await.contains(session_id) {
            return false;
        }
        let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        for swarm_arc in arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.members.values().any(|m| &m.session_id == session_id) {
                return roster
                    .project
                    .as_ref()
                    .is_some_and(|proj| allowed.contains(proj));
            }
        }
        if let Some(ws) = self.session_workspace_path_for(session_id).await {
            return self
                .resolve_project_for_canonical_path(&ws, Some(allowed))
                .await
                .is_ok();
        }
        false
    }

    /// Look up the owning `SessionId` of a background task for scoped `task.status` authorization.
    pub(crate) async fn task_session_id(&self, task_id: &TaskId) -> CoreResult<SessionId> {
        let info = self.lookup_task_status(task_id).await?;
        Ok(info.session_id)
    }

    pub(crate) async fn cancel_session_for_dispatch(
        self: &Arc<Self>,
        session_id: &SessionId,
        reason: &str,
    ) -> Result<Value, RpcError> {
        self.rpc_session_cancel(json!({
            "session_id": session_id,
            "reason": reason,
        }))
        .await
    }

    pub(crate) fn fs(&self) -> &Arc<dyn WorkspaceFs> {
        &self.fs
    }

    pub fn blob_store(&self) -> &Arc<BlobStore> {
        &self.blob_store
    }

    pub fn safe_file_reader(&self) -> &Arc<dyn SafeFileReader> {
        &self.safe_file_reader
    }

    pub(crate) fn scope_board_lock(&self) -> &AsyncMutex<()> {
        &self.scope_board_lock
    }

    pub(crate) fn active_artifact_uploads_map(
        &self,
    ) -> &AsyncMutex<BTreeMap<String, ActiveArtifactUploadAuth>> {
        &self.active_artifact_uploads
    }

    /// Append a pointer-only `EntryKind::CardRef` to `session_id` without deadlocking if the
    /// session is actively executing a tool call (`epsilon show` inside `bash`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_card_ref_to_session(
        self: &Arc<Self>,
        session_id: &SessionId,
        scope_id: ScopeId,
        card_id: String,
        role: CardRefRole,
        tool_call_id: Option<String>,
        title: Option<String>,
        media_type: Option<String>,
        file_count: Option<u32>,
    ) -> Result<EntryId, RpcError> {
        let record = self
            .ensure_session_loaded(session_id)
            .await
            .map_err(map_core_err)?;
        let entry_id = EntryId::from(self.rng.next_id("ent"));
        let kind = EntryKind::CardRef {
            scope_id,
            card_id,
            role,
            tool_call_id,
            title,
            media_type,
            file_count,
        };

        if let Ok(mut agent) = record.agent.try_lock() {
            let entry = agent
                .append_card_ref(Some(entry_id.clone()), kind)
                .await
                .map_err(map_core_err)?;
            let summary = build_summary_from_agent(&agent);
            let tree = agent.tree().clone();
            {
                let mut snap = record
                    .snapshot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                snap.summary = summary;
                snap.tree = Some(tree);
            }
            drop(agent);
            self.flush_session_events(&record).await;
            return Ok(entry.id);
        }

        // Session is actively inside a turn (e.g. `bash` invoking `epsilon show`): enqueue on
        // `AgentControlHandle` so `AgentLoop` appends it linearly immediately after `ToolResult`.
        record
            .control()
            .enqueue_card_ref(Some(entry_id.clone()), kind);
        Ok(entry_id)
    }

    pub(crate) fn project_store(&self) -> &AsyncMutex<ProjectStore<dyn WorkspaceFs>> {
        &self.project_store
    }

    pub(crate) fn cos_registry(&self) -> &AsyncMutex<CosRegistryStore<dyn WorkspaceFs>> {
        &self.cos_registry
    }

    pub(crate) fn cos_init_lock(&self, slug: &ProjectSlug) -> Arc<AsyncMutex<()>> {
        let mut guard = self
            .cos_init_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry(slug.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Return all persisted CoS records (Mesh CoS + every live Project/Area CoS).
    pub(crate) async fn all_cos_records(&self) -> Vec<CosRecord> {
        self.cos_registry
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default()
    }

    /// Return the set of ALL Chief of Staff `SessionId`s (both persisted in `CosRegistryStore`
    /// and loaded in memory with a CoS `agent_name`), used for `SEC-11` containment.
    pub(crate) async fn all_cos_session_ids(&self) -> BTreeSet<SessionId> {
        let mut ids: BTreeSet<SessionId> = self
            .all_cos_records()
            .await
            .into_iter()
            .map(|rec| rec.session_id)
            .collect();
        {
            let map = self.sessions.lock().await;
            for (sid, rec) in map.iter() {
                if rec.cos_id.is_some()
                    || (rec.swarm_id.is_none()
                        && rec.agent_name.as_deref().is_some_and(is_cos_agent_id))
                {
                    ids.insert(sid.clone());
                }
            }
        }
        ids
    }

    /// Look up the owning [`CosRecord`] for a given `session_id`, if any.
    pub(crate) async fn find_cos_by_session_id(&self, session_id: &SessionId) -> Option<CosRecord> {
        self.all_cos_records()
            .await
            .into_iter()
            .find(|rec| &rec.session_id == session_id)
    }

    /// Resolve the owning CoS [`ScopeId`] for `session_id`, if any.
    pub(crate) async fn cos_id_for_session(&self, session_id: &SessionId) -> Option<ScopeId> {
        if let Some(rec) = self.sessions.lock().await.get(session_id)
            && let Some(ref cid) = rec.cos_id
        {
            return Some(cid.clone());
        }
        self.find_cos_by_session_id(session_id)
            .await
            .map(|r| r.cos_id)
    }

    /// Return `true` iff `slug` belongs to a `Sealed` project boundary (`PR-08`).
    pub(crate) async fn is_project_sealed(&self, slug: &ProjectSlug) -> bool {
        if let Ok(proj) = self.project_store.lock().await.get(slug.as_str()).await
            && proj.is_sealed()
        {
            return true;
        }
        if let Ok(cid) = epsilon_core::project_cos_scope_id(slug)
            && let Ok(Some(cos)) = self.cos_registry.lock().await.get(&cid).await
            && cos.boundary == CosBoundaryPolicy::Sealed
        {
            return true;
        }
        false
    }

    /// Return the deterministic set of all `Sealed` project slugs registered on this daemon.
    pub(crate) async fn sealed_project_slugs(&self) -> BTreeSet<ProjectSlug> {
        let mut sealed = BTreeSet::new();
        if let Ok(projects) = self.project_store.lock().await.list().await {
            for proj in projects {
                if proj.is_sealed() {
                    sealed.insert(proj.slug);
                }
            }
        }
        for cos in self.all_cos_records().await {
            if cos.boundary == CosBoundaryPolicy::Sealed
                && let Some(slug) = cos.project
            {
                sealed.insert(slug);
            }
        }
        sealed
    }

    /// Return the set of projects affirmatively verified in `project_store` as `Standard`
    /// (non-`Sealed`), failing closed (empty set) if `project_store` cannot be read.
    pub(crate) async fn standard_project_slugs(&self) -> BTreeSet<ProjectSlug> {
        let sealed = self.sealed_project_slugs().await;
        let mut standard = BTreeSet::new();
        if let Ok(projects) = self.project_store.lock().await.list().await {
            for proj in projects {
                if !proj.is_sealed() && !sealed.contains(&proj.slug) {
                    standard.insert(proj.slug);
                }
            }
        }
        standard
    }

    /// Resolve the owning [`ProjectSlug`] for `scope_id`, INCLUDING `cos.<slug>` scopes, project
    /// scopes (`<slug>` / `project-<slug>`), swarm scopes, and CoS session IDs.
    ///
    /// Note: unlike [`Self::scope_project_for`] (which returns `None` for CoS scopes so `DevServer`
    /// peers can never access `cos.<slug>` even when `<slug>` is in `allowed_projects`), this
    /// helper is used for `Sealed` boundary enforcement (`card.promote`, Global CoS isolation).
    pub(crate) async fn scope_owning_project_including_cos(
        &self,
        scope_id: &ScopeId,
    ) -> Option<ProjectSlug> {
        if scope_id.as_str() == USER_AGENT_SCOPE_ID {
            return None;
        }
        if let Some(slug) = parse_project_cos_scope_id(scope_id) {
            return Some(slug);
        }
        let as_sid = SessionId::from(scope_id.as_str());
        if let Some(cos_rec) = self.find_cos_by_session_id(&as_sid).await {
            return cos_rec.project;
        }
        if let Some(slug) = self.scope_project_for(scope_id).await {
            return Some(slug);
        }
        if let Ok(slug) = ProjectSlug::parse(scope_id.as_str())
            && self
                .project_store
                .lock()
                .await
                .get(slug.as_str())
                .await
                .is_ok()
        {
            return Some(slug);
        }
        None
    }

    /// Return `true` iff `scope_id` belongs to a `Sealed` project boundary.
    pub(crate) async fn is_scope_in_sealed_project(&self, scope_id: &ScopeId) -> bool {
        if let Some(slug) = self.scope_owning_project_including_cos(scope_id).await {
            return self.is_project_sealed(&slug).await;
        }
        false
    }

    /// Return `true` iff `caller` is the Global CoS (`"user-agent"`) authenticating via a
    /// daemon-minted `caller_token`.
    pub(crate) fn is_global_cos_caller(caller: &CallerKind) -> bool {
        matches!(caller, CallerKind::Agent(id) if id.scope_id.as_str() == USER_AGENT_SCOPE_ID)
    }

    /// Return the owning [`ProjectSlug`] iff `caller` is a Project CoS (`cos.<slug>`)
    /// authenticating via a daemon-minted `caller_token`.
    pub(crate) fn caller_project_cos_slug(caller: &CallerKind) -> Option<ProjectSlug> {
        match caller {
            CallerKind::Agent(id) => epsilon_core::parse_project_cos_scope_id(&id.scope_id),
            CallerKind::HumanOperator => None,
        }
    }

    /// Resolve the owning [`ProjectSlug`] for ANY `CallerKind::Agent(id)` (via `cos.<slug>`,
    /// `id.swarm_id`, `id.scope_id` via `scope_owning_project_including_cos`, or the loaded
    /// `SessionRecord`'s `project_slug`).
    ///
    /// Returns `None` for `HumanOperator`, `user-agent`, or unscoped solo sessions (`SEC-11`, `[D58]`).
    pub(crate) async fn caller_owning_project(&self, caller: &CallerKind) -> Option<ProjectSlug> {
        let CallerKind::Agent(id) = caller else {
            return None;
        };
        if id.scope_id.as_str() == USER_AGENT_SCOPE_ID {
            return None;
        }
        if let Some(slug) = epsilon_core::parse_project_cos_scope_id(&id.scope_id) {
            return Some(slug);
        }
        if let Some(ref swarm_id) = id.swarm_id
            && let Some(slug) = self.swarm_owning_project(swarm_id).await
        {
            return Some(slug);
        }
        if let Some(slug) = self.scope_owning_project_including_cos(&id.scope_id).await {
            return Some(slug);
        }
        let session_project = self
            .sessions
            .lock()
            .await
            .get(&id.session_id)
            .and_then(|rec| rec.project_slug.clone());
        if session_project.is_some() {
            return session_project;
        }
        None
    }

    /// Return `true` iff `caller` is permitted to see or access `slug` given the daemon's
    /// `sealed` project set (`SEC-11`, `[D58]`, `PR-08`):
    /// - `HumanOperator`: `true`
    /// - `cos.<owner>`: `slug == owner`
    /// - Any other `CallerKind::Agent`: if `sealed.contains(slug)`, `true` ONLY iff
    ///   `caller_owning_project(caller) == Some(slug)`.
    pub(crate) async fn caller_can_access_project(
        &self,
        caller: &CallerKind,
        slug: &ProjectSlug,
        sealed: &BTreeSet<ProjectSlug>,
    ) -> bool {
        match caller {
            CallerKind::HumanOperator => true,
            CallerKind::Agent(id) => {
                if let Some(owner) = epsilon_core::parse_project_cos_scope_id(&id.scope_id) {
                    return slug == &owner;
                }
                if sealed.contains(slug) {
                    return self.caller_owning_project(caller).await.as_ref() == Some(slug);
                }
                true
            }
        }
    }

    /// Enforce Phase-1 anti-suppression and authentic advisory-only CoS triage policy (`[D68]`,
    /// `[D70]`, `[D58]`):
    /// - Snooze (`has_snooze`) and unsnooze (`!has_recommendation`) are strictly human-only; ANY
    ///   `CallerKind::Agent` fails closed with `INVALID_STATE`.
    /// - Advisory `recommendation` (`has_recommendation`) from a `CallerKind::Agent` is permitted
    ///   ONLY for:
    ///   1. Authenticated owning `cos.<slug>` (`caller_project_cos_slug == target_project`, with
    ///      `target_project.is_some()`), OR
    ///   2. Authenticated `user-agent` (`is_global_cos_caller`) ONLY when `target_project` is NOT
    ///      `Sealed` AND does NOT have an enabled `cos.<slug>`.
    /// - `HumanOperator` remains permitted.
    pub(crate) async fn enforce_card_triage_policy(
        &self,
        caller: &CallerKind,
        target_project: Option<&ProjectSlug>,
        has_recommendation: bool,
        has_snooze: bool,
        not_found_msg: &str,
    ) -> Result<(), RpcError> {
        let CallerKind::Agent(_) = caller else {
            return Ok(());
        };
        if has_snooze || !has_recommendation {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "agents cannot snooze or unsnooze owner attention items; only the human operator may snooze or unsnooze",
            ));
        }
        if let Some(owner_slug) = Self::caller_project_cos_slug(caller) {
            if target_project == Some(&owner_slug) {
                return Ok(());
            }
            if let Some(slug) = target_project
                && self.is_project_sealed(slug).await
            {
                return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
            }
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "project CoS 'cos.{owner_slug}' can only attach advisory recommendations within project '{owner_slug}' ([D58])"
                ),
            ));
        }
        if Self::is_global_cos_caller(caller) {
            if let Some(slug) = target_project {
                if self.is_project_sealed(slug).await {
                    return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
                }
                if self.is_project_cos_enabled(slug).await {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "project '{slug}' has an enabled Project CoS ('cos.{slug}'); Global CoS cannot attach advisory triage recommendations directly"
                        ),
                    ));
                }
            }
            return Ok(());
        }
        if let Some(slug) = target_project
            && self.is_project_sealed(slug).await
            && self.caller_owning_project(caller).await.as_ref() != Some(slug)
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
        }
        Err(RpcError::new(
            error_codes::INVALID_STATE,
            "only an authenticated owning Project CoS or eligible Global CoS may attach advisory triage recommendations",
        ))
    }

    /// Deterministically emit 1 deduplicated `@user` `CardKind::Alert` on `scope_id` (swarm or
    /// standalone scope) keyed by `dedup_key` (Phase 1 Upward Escalation — zero automatic upward
    /// LLM wakes).
    ///
    /// Returns `Ok(Some((card, newly_emitted)))` (or `Ok(None)` if the swarm is archived).
    /// If an `Open` Card with the same `dedup_key` already exists in `scope_id`, returns
    /// `Ok(Some((existing, false)))` idempotently without creating a duplicate Card or emitting a
    /// duplicate event. Never calls `notify_swarm_activity` so stall escalation cannot re-arm stall timers.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn emit_deduplicated_escalation_card(
        &self,
        scope_id: &ScopeId,
        dedup_key: &str,
        code: &str,
        severity: epsilon_proto::AlertSeverity,
        title: Option<String>,
        summary: String,
        details: BTreeMap<String, String>,
        reply_to_member: Option<String>,
    ) -> Result<Option<(epsilon_proto::Card, bool)>, RpcError> {
        let now_ms = self.clock.now_ms();
        let payload = epsilon_proto::CardPayload {
            title,
            parent_card_id: None,
            to: vec!["user".to_owned()],
            expires_at_ms: None,
            dedup_key: Some(dedup_key.to_owned()),
            reply_to_member,
            kind: epsilon_proto::CardKind::Alert {
                severity,
                code: code.to_owned(),
                summary: summary.clone(),
                details,
            },
        };
        payload
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let body = if let Some(ref t) = payload.title
            && !t.trim().is_empty()
        {
            format!("[card:alert] {t} - {summary}")
        } else {
            format!("[card:alert] {summary}")
        };

        let candidate_swarm_id = SwarmId::from(scope_id.as_str());
        let existing_swarm = self.swarms.lock().await.get(&candidate_swarm_id).cloned();

        if let Some(swarm_arc) = existing_swarm {
            let bus_kp = self.load_or_generate_bus_identity_key().await?;
            let author_peer = bus_kp.peer_id();
            let card_opt = {
                let mut swarm = swarm_arc.lock().await;
                if swarm.roster().archived {
                    return Ok(None);
                }
                if let Some(existing) = swarm.find_open_card_by_dedup_key(
                    dedup_key,
                    epsilon_core::SYSTEM_ACTOR_NAME,
                    &payload.kind,
                    &payload.to,
                    now_ms,
                ) {
                    return Ok(Some((existing, false)));
                }
                let (entry, _env, _wakes) = swarm
                    .post_board_v2_signed(
                        epsilon_core::SYSTEM_ACTOR_NAME,
                        body,
                        &["user".to_owned()],
                        false,
                        epsilon_proto::BoardEntryKind::Card,
                        None,
                        None,
                        Some(epsilon_proto::BoardPayload::Card(Box::new(payload))),
                        author_peer,
                        &bus_kp,
                        &epsilon_bus::Ed25519Verifier,
                    )
                    .await
                    .map_err(map_core_err)?;
                let card_id = entry
                    .op_id
                    .clone()
                    .unwrap_or_else(|| format!("seq-{}", entry.seq));
                swarm.project_card(&card_id, now_ms)
            };
            if let Some(ref card) = card_opt {
                self.events.publish(
                    EventScope::Scope(scope_id.clone()),
                    DaemonEvent::CardUpserted {
                        scope_id: scope_id.clone(),
                        card: Box::new(card.clone()),
                    },
                );
            }
            return Ok(card_opt.map(|c| (c, true)));
        }

        // Non-swarm scope board fallback.
        let author_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .ok()
            .map(|kp| kp.peer_id());
        let card = {
            let _lock = self.scope_board_lock().lock().await;
            let mut entries = self.load_scope_board_entries(scope_id).await?;
            let (existing_cards, _) =
                crate::card_rpc::project_scope_cards(scope_id, &entries, now_ms);
            if let Some(existing) = existing_cards.into_iter().find(|c| {
                epsilon_core::card_matches_scoped_dedup(
                    c,
                    dedup_key,
                    epsilon_core::SYSTEM_ACTOR_NAME,
                    &payload.kind,
                    &payload.to,
                )
            }) {
                return Ok(Some((existing, false)));
            }
            let next_seq = entries
                .iter()
                .map(|e| e.seq)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let op_id = self.rng.next_id("card");
            let entry = epsilon_proto::BoardEntry {
                seq: next_seq,
                swarm_id: SwarmId::default(),
                from: epsilon_core::SYSTEM_ACTOR_NAME.to_owned(),
                delegated_by: None,
                mentions: vec!["user".to_owned()],
                body,
                ts_ms: now_ms,
                op_id: Some(op_id.clone()),
                origin_peer: author_peer,
                lamport_ts: Some(next_seq),
                kind: epsilon_proto::BoardEntryKind::Card,
                thread_id: Some(op_id.clone()),
                reply_to: None,
                payload: Some(epsilon_proto::BoardPayload::Card(Box::new(payload))),
                resolves_op_id: None,
                resolution: None,
            };
            self.append_scope_board_entry_unlocked(scope_id, &entry)
                .await?;
            entries.push(entry);
            let (cards, _) = crate::card_rpc::project_scope_cards(scope_id, &entries, now_ms);
            cards.into_iter().find(|c| c.card_id == op_id)
        };
        if let Some(ref c) = card {
            self.events.publish(
                EventScope::Scope(scope_id.clone()),
                DaemonEvent::CardUpserted {
                    scope_id: scope_id.clone(),
                    card: Box::new(c.clone()),
                },
            );
        }
        Ok(card.map(|c| (c, true)))
    }

    /// Return `true` iff `project` currently has an enabled Project CoS (`cos.<project>`).
    pub(crate) async fn is_project_cos_enabled(&self, project: &ProjectSlug) -> bool {
        let Ok(cos_id) = epsilon_core::project_cos_scope_id(project) else {
            return false;
        };
        let Ok(store) = self.cos_registry.lock().await.instance(&cos_id) else {
            return false;
        };
        store
            .status()
            .await
            .ok()
            .flatten()
            .is_some_and(|rec| rec.enabled)
    }

    /// Centralized Strict Single-Voice Delegation Gate & `[D58]` Project Boundary Enforcement
    /// (Slice A2):
    /// - `HumanOperator`: always permitted.
    /// - Global CoS (`user-agent`):
    ///   - Any `Sealed` project target fails closed with uniform `NOT_FOUND` anti-oracle.
    ///   - Any mutating RPC targeting a project with `cos.<slug>` enabled fails closed with
    ///     `INVALID_STATE` (must delegate via `cos.prompt` / `epsilon cos ask --project <slug>`).
    /// - Project CoS (`cos.<slug_a>`):
    ///   - Fails closed on ANY read or mutation targeting a project other than `Some(slug_a)`
    ///     (returning uniform `NOT_FOUND` if target is `Sealed`, else `INVALID_STATE`).
    ///
    /// When `sealed_not_found_msg` is `Some(msg)` (for RPCs addressing a `swarm_id`, `scope_id`,
    /// or `card_id` rather than an explicit project slug), `Sealed` rejections return `msg` so
    /// confidential `Sealed` project slugs are NEVER leaked and the error is indistinguishable
    /// from a missing target resource.
    /// Return true if a project with `slug` is currently registered in `project_store`.
    pub(crate) async fn project_exists(&self, slug: &ProjectSlug) -> bool {
        self.project_store
            .lock()
            .await
            .get(slug.as_str())
            .await
            .is_ok()
    }

    /// Return true if `session_id` exists in memory, in any swarm roster, in `cos_registry`, or
    /// on disk (`<sessions_dir>/<session_id>.jsonl`). Used to eliminate missing-vs-Sealed
    /// existence oracles (`PR-08`).
    pub(crate) async fn session_exists(&self, session_id: &SessionId) -> bool {
        if self.sessions.lock().await.contains_key(session_id) {
            return true;
        }
        if self.session_workspace_path(session_id).await.is_some() {
            return true;
        }
        let session_path = join_posix_path(
            self.config.sessions_dir.to_string_lossy().as_ref(),
            &format!("{}.jsonl", session_id.as_str()),
        );
        if self.fs.exists(&session_path).await.unwrap_or(false) {
            return true;
        }
        if let Ok(records) = self.cos_registry.lock().await.list().await
            && records.iter().any(|r| &r.session_id == session_id)
        {
            return true;
        }
        false
    }

    pub(crate) async fn enforce_single_voice_and_project_boundary(
        &self,
        caller: &CallerKind,
        target_project: Option<&ProjectSlug>,
        is_mutating: bool,
        op_name: &str,
        sealed_not_found_msg: Option<&str>,
    ) -> Result<(), RpcError> {
        let sealed_not_found = |slug: &ProjectSlug| {
            let msg = sealed_not_found_msg
                .map(str::to_owned)
                .unwrap_or_else(|| format!("project '{slug}' not found"));
            RpcError::new(error_codes::NOT_FOUND, msg)
        };
        match caller {
            CallerKind::HumanOperator => Ok(()),
            CallerKind::Agent(id) if id.scope_id.as_str() == USER_AGENT_SCOPE_ID => {
                if let Some(slug) = target_project {
                    if self.is_project_sealed(slug).await {
                        return Err(sealed_not_found(slug));
                    }
                    if is_mutating && self.is_project_cos_enabled(slug).await {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "project '{slug}' has an enabled Project CoS ('cos.{slug}'); Global CoS must delegate via 'cos.prompt' (epsilon cos ask --project {slug}) instead of invoking '{op_name}' directly"
                            ),
                        ));
                    }
                }
                Ok(())
            }
            CallerKind::Agent(id) => {
                if let Some(owner_slug) = epsilon_core::parse_project_cos_scope_id(&id.scope_id) {
                    let matches_owner = target_project == Some(&owner_slug);
                    if !matches_owner {
                        // Must-Fix #3 (anti-oracle): missing and `Sealed` projects MUST both
                        // return uniform `NOT_FOUND`, while existing non-Sealed other projects
                        // return `INVALID_STATE` (`-32010`).
                        if let Some(slug) = target_project
                            && (self.is_project_sealed(slug).await
                                || !self.project_exists(slug).await)
                        {
                            return Err(sealed_not_found(slug));
                        }
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "project CoS 'cos.{owner_slug}' cannot invoke '{op_name}' outside project '{owner_slug}' ([D58])"
                            ),
                        ));
                    }
                } else if let Some(slug) = target_project
                    && self.is_project_sealed(slug).await
                    && self.caller_owning_project(caller).await.as_ref() != Some(slug)
                {
                    return Err(sealed_not_found(slug));
                }
                Ok(())
            }
        }
    }

    /// Resolve a swarm's owning project (if loaded).
    pub(crate) async fn swarm_owning_project(&self, swarm_id: &SwarmId) -> Option<ProjectSlug> {
        let swarm_arc = self.swarms.lock().await.get(swarm_id).cloned()?;
        let swarm = swarm_arc.lock().await;
        swarm.roster().project.clone()
    }

    /// Authenticate & bind `from`/`actor` and enforce server-derived active-turn delegation
    /// provenance (`PR-08`, Slice A2):
    /// - Any sender starting with `"cos/"` (case-insensitive) REQUIRES a matching daemon-minted
    ///   `caller_token` bound to `cos.<slug>` / `cos/<slug>` AND matching `target_project`.
    /// - When ANY `caller_token` (`CallerKind::Agent(id)`) is present, strictly binds `from` to
    ///   `id.member_name` (or `id.scope_id` if `allow_scope_id_as_actor` for `card.triage`) and
    ///   unconditionally forbids `from == "user"`.
    /// - During an active CoS turn tracked in `active_turn_delegation`, auto-fills `delegated_by`
    ///   when omitted and rejects any attempt to strip or alter the active delegation chain.
    pub(crate) fn authorize_and_bind_actor_and_delegation(
        &self,
        caller: &CallerKind,
        claimed_from: &str,
        claimed_delegated_by: Option<&str>,
        target_project: Option<&ProjectSlug>,
        allow_scope_id_as_actor: bool,
    ) -> Result<(String, Option<String>), RpcError> {
        let from_norm = claimed_from.trim().trim_start_matches('@');
        if from_norm.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "sender 'from' must not be empty",
            ));
        }

        // Hard `cos/*` and `cos.*` authentication gate: never allow unauthenticated spoofing of
        // `cos/<slug>` or `cos.<slug>`.
        let from_lower = from_norm.to_ascii_lowercase();
        if from_lower.starts_with("cos/") || from_lower.starts_with("cos.") {
            let CallerKind::Agent(id) = caller else {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("sender '{from_norm}' requires a matching daemon-minted caller_token"),
                ));
            };
            let Some(expected_slug) = epsilon_core::parse_project_cos_scope_id(&id.scope_id) else {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "caller_token for scope '{}' is not authorized to act as '{from_norm}'",
                        id.scope_id
                    ),
                ));
            };
            let expected_actor = format!("cos/{expected_slug}");
            let expected_scope = format!("cos.{expected_slug}");
            let matches_actor = from_norm == expected_actor
                || (allow_scope_id_as_actor && from_norm == expected_scope);
            if !matches_actor {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("caller_token for '{expected_actor}' cannot impersonate '{from_norm}'"),
                ));
            }
            if target_project != Some(&expected_slug) {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "project CoS '{expected_actor}' cannot act outside project '{expected_slug}'"
                    ),
                ));
            }
        }

        // Strict identity binding whenever any `caller_token` is present.
        if let CallerKind::Agent(id) = caller {
            if from_norm.eq_ignore_ascii_case("user") {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "authenticated agent '{}' cannot impersonate 'user' (PR-08)",
                        id.scope_id
                    ),
                ));
            }
            if let Some(ref expected_member) = id.member_name {
                let matches_member = from_norm == expected_member;
                let matches_scope = allow_scope_id_as_actor && from_norm == id.scope_id.as_str();
                if !matches_member && !matches_scope {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "authenticated agent '{expected_member}' (scope '{}') cannot act as '{from_norm}'",
                            id.scope_id
                        ),
                    ));
                }
            }
        }

        // Server-derived active-turn delegation chain enforcement (`PR-08`).
        let delegated_by = if let CallerKind::Agent(id) = caller
            && let Some(expected_hops) = self.active_turn_delegation_chain(&id.session_id)
        {
            let expected_chain = epsilon_core::DelegationChain::from_hops(expected_hops)
                .map_err(map_core_err)?
                .to_canonical_string();
            match claimed_delegated_by
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => Some(expected_chain),
                Some(raw) => {
                    let parsed = epsilon_core::DelegationChain::validate_for_sender(from_norm, raw)
                        .map_err(map_core_err)?;
                    let got = parsed.to_canonical_string();
                    if !got.eq_ignore_ascii_case(&expected_chain) {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "active turn provenance requires delegated_by='{expected_chain}', got '{got}' (stripping or forging delegation hops is forbidden)"
                            ),
                        ));
                    }
                    Some(expected_chain)
                }
            }
        } else {
            epsilon_core::swarm::validate_delegated_by(from_norm, claimed_delegated_by)
                .map_err(map_core_err)?
        };

        Ok((from_norm.to_owned(), delegated_by))
    }

    /// Return the active server-derived delegation hop chain for `session_id`, if any.
    pub fn active_turn_delegation_chain(&self, session_id: &SessionId) -> Option<Vec<String>> {
        if let Some(remote) = current_verified_mesh_cos_caller()
            && remote.identity.session_id == *session_id
        {
            return remote.delegation_chain;
        }
        self.active_turn_delegation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(session_id)
            .cloned()
    }

    /// Enter a scoped RAII guard setting the active server-derived delegation chain for
    /// `session_id` (cleared unconditionally when the guard drops).
    pub(crate) fn enter_active_turn_delegation(
        self: &Arc<Self>,
        session_id: SessionId,
        chain: Vec<String>,
    ) -> ActiveTurnDelegationGuard {
        self.active_turn_delegation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session_id.clone(), chain);
        ActiveTurnDelegationGuard {
            state: Arc::clone(self),
            session_id,
        }
    }

    /// Revoke stale tokens for `identity.session_id` (if any) and mint a fresh
    /// `EPSILON_CALLER_TOKEN` bound to `identity`.
    pub(super) fn mint_session_caller_token(&self, identity: CallerIdentity) -> String {
        self.revoke_caller_tokens_for_session(&identity.session_id);
        self.mint_caller_token(identity)
    }

    /// Extract optional `"caller_token"` from a JSON-RPC `Value` parameter payload before
    /// `#[serde(deny_unknown_fields)]` deserialization (`F2-C4`, `Sealed` read isolation).
    pub(crate) fn extract_caller_kind_from_params(
        &self,
        params: &mut Value,
    ) -> Result<CallerKind, RpcError> {
        match params {
            Value::Object(map) => self.resolve_caller_kind(map),
            _ => {
                if let Some(remote) = current_verified_mesh_cos_caller() {
                    Ok(CallerKind::Agent(remote.identity))
                } else {
                    Ok(CallerKind::HumanOperator)
                }
            }
        }
    }

    /// Resolve the owning [`ProjectSlug`] for `session_id`, checking Project CoS sessions first
    /// and falling back to [`Self::session_project_for`] for swarm/workspace sessions.
    pub(crate) async fn resolve_session_owning_project_including_cos(
        &self,
        session_id: &SessionId,
    ) -> Option<ProjectSlug> {
        if let Ok(records) = self.cos_registry.lock().await.list().await {
            for rec in records {
                if &rec.session_id == session_id {
                    return rec.project;
                }
            }
        }
        self.session_project_for(session_id).await
    }

    /// Build authoritative sender-side [`MeshCosCallerProvenance`] for a local active pinned CoS
    /// (`"user-agent"` or `"cos.<slug>"`). Fails closed with `INVALID_STATE` (`-32010`) for any
    /// non-CoS worker agent, disabled CoS, or non-home/fenced CoS (`PR-08`).
    pub(crate) async fn build_local_cos_mesh_provenance(
        &self,
        identity: &CallerIdentity,
    ) -> Result<MeshCosCallerProvenance, RpcError> {
        let (expected_member, expected_role) = if identity.scope_id.as_str() == USER_AGENT_SCOPE_ID
        {
            ("chief-of-staff".to_owned(), "chief-of-staff".to_owned())
        } else if let Some(slug) = parse_project_cos_scope_id(&identity.scope_id) {
            (format!("cos/{slug}"), "project-cos".to_owned())
        } else {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "non-CoS agent '{}' is forbidden from opening remote mesh CoS provenance channels (PR-08)",
                    identity.scope_id
                ),
            ));
        };

        if identity.member_name.as_deref() != Some(expected_member.as_str())
            || identity.role_or_skill != expected_role
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "CoS caller identity '{}' has non-canonical member/role binding (expected '{expected_member}'/'{expected_role}')",
                    identity.scope_id
                ),
            ));
        }

        let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
        let record = self
            .cos_registry
            .lock()
            .await
            .get(&identity.scope_id)
            .await
            .map_err(map_core_err)?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "CoS '{}' is not initialized on local peer '{local_peer}'",
                        identity.scope_id
                    ),
                )
            })?;

        if !record.enabled {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "CoS '{}' is disabled on local peer '{local_peer}' and cannot coordinate remotely",
                    identity.scope_id
                ),
            ));
        }

        if record.session_id != identity.session_id {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "caller session '{}' does not match active CoS '{}' session '{}'",
                    identity.session_id, identity.scope_id, record.session_id
                ),
            ));
        }

        let UserAgentPlacement::Pinned { ref server_id } = record.placement;
        if server_id != local_peer.as_str() {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "CoS '{}' is fenced on local peer '{local_peer}' (active pinned home is '{server_id}' at epoch {})",
                    identity.scope_id, record.epoch
                ),
            ));
        }

        let delegation_chain = self.active_turn_delegation_chain(&identity.session_id);
        Ok(MeshCosCallerProvenance {
            cos_id: identity.scope_id.clone(),
            session_id: identity.session_id.clone(),
            home_peer_id: local_peer,
            epoch: record.epoch,
            member_name: expected_member,
            role_or_skill: expected_role,
            delegation_chain,
        })
    }

    /// Attach authoritative `_mesh_cos_provenance` + `_must_understand` to outbound daemon-to-daemon
    /// RPC params whenever `caller` is a `CallerKind::Agent(_)` (`PR-08`).
    pub(crate) async fn attach_mesh_cos_provenance(
        &self,
        params: &mut Value,
        caller: &CallerKind,
    ) -> Result<(), RpcError> {
        let CallerKind::Agent(identity) = caller else {
            return Ok(());
        };
        let prov = self.build_local_cos_mesh_provenance(identity).await?;
        inject_mesh_cos_provenance_into_params(params, &prov)
    }

    pub(crate) fn scope_store(&self) -> &AsyncMutex<ScopeStore> {
        &self.scope_store
    }

    pub(crate) async fn persist_scope_store(&self) -> CoreResult<()> {
        let home_str = self.config.home_dir.to_string_lossy().into_owned();
        let path = ScopeStore::store_path(&home_str);
        let snapshot = self.scope_store.lock().await.clone();
        snapshot.save(self.fs.as_ref(), &path).await
    }

    /// Return whether `cos` is locally owned as an active home writer for startup/cold-load model
    /// reconciliation (`PR-08`):
    /// - Non-hex logical `server_id` (e.g. `"local"`, `"srv-a"`): locally writable (`true`).
    /// - 64-hex Ed25519 `PeerId`: `true` strictly if `<home>/bus.key` already exists on disk and
    ///   its `peer_id()` equals `server_id` (never generates a key during hydration, and never
    ///   reconciles a fenced standby's stale pre-fence `session.jsonl` over a newer backup).
    pub(super) async fn is_cos_local_home_for_reconcile(&self, cos: &CosRecord) -> bool {
        let pinned_server = match &cos.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        if !is_ed25519_peer_id_hex(pinned_server) {
            return true;
        }
        let key_path = self.config.home_dir.join("bus.key");
        let _guard = self.bus_key_lock.lock().await;
        tokio::task::spawn_blocking(move || Ed25519KeyPair::load_from_file(&key_path))
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|kp| kp.peer_id().as_str() == pinned_server)
    }

    pub(crate) async fn hydrate_scope_store(&self) -> CoreResult<()> {
        let mut projects = self.project_store.lock().await.list().await?;
        let raw_cos_list = self.cos_registry.lock().await.list().await?;
        let mut reconciled_cos: Vec<CosRecord> = Vec::with_capacity(raw_cos_list.len());
        for cos in raw_cos_list {
            let final_rec = if self.is_cos_local_home_for_reconcile(&cos).await {
                self.cos_registry
                    .lock()
                    .await
                    .instance(&cos.cos_id)?
                    .reconcile_model_from_session()
                    .await?
                    .unwrap_or(cos)
            } else {
                cos
            };
            reconciled_cos.push(final_rec);
        }

        // Crash-recovery reconciliation (`cos/meta.json` -> `project.json`):
        // `cos/meta.json` is written first on `cos.enable` / `cos.disable` / `project.update`.
        // Reconcile `project.json`'s `cos` block (and `inherit_global_mcp = Some(false)` when
        // `Sealed`) from `cos/meta.json` on startup so an interrupted dual-write can never fail
        // open on `Sealed` boundaries.
        for cos in &reconciled_cos {
            let Some(ref slug) = cos.project else {
                continue;
            };
            let Some(proj) = projects.iter_mut().find(|p| &p.slug == slug) else {
                continue;
            };
            let expected_cos = epsilon_proto::ProjectCosConfig {
                enabled: cos.enabled,
                boundary: cos.boundary,
                replication_scope: cos.replication_scope,
                pinned_node: match &cos.placement {
                    epsilon_proto::UserAgentPlacement::Pinned { server_id } => {
                        epsilon_proto::PeerId::parse(server_id.clone()).ok()
                    }
                },
                model: Some(cos.model.clone()),
                schedule_model: proj.cos.as_ref().and_then(|c| c.schedule_model.clone()),
            };
            let desired_inherit = if cos.boundary == epsilon_proto::CosBoundaryPolicy::Sealed
                && proj.inherit_global_mcp != Some(false)
            {
                Some(Some(false))
            } else {
                None
            };
            if (proj.cos.as_ref() != Some(&expected_cos) || desired_inherit.is_some())
                && let Ok(updated) = self
                    .project_store
                    .lock()
                    .await
                    .update(
                        slug.as_str(),
                        epsilon_core::UpdateProjectRequest {
                            cos: Some(Some(expected_cos)),
                            inherit_global_mcp: desired_inherit,
                            ..epsilon_core::UpdateProjectRequest::default()
                        },
                    )
                    .await
            {
                *proj = updated;
            }
        }

        let now_ms = self.clock.now_ms();
        {
            let mut scopes = self.scope_store.lock().await;
            scopes.ensure_mesh_root(now_ms);
            for proj in projects {
                let Ok(scope_id) = epsilon_proto::ScopeId::new(proj.slug.as_str()) else {
                    continue;
                };
                let existing_policy = scopes
                    .get_scope(&scope_id)
                    .map(|n| n.policy.clone())
                    .unwrap_or_default();
                let mut policy = existing_policy;
                policy.default_model = proj.default_model.clone();
                policy.token_budget = proj.token_budget.clone();
                policy.reflection_policy = Some(proj.reflection_policy);
                policy.mcp_config_path = proj.mcp_config_path.clone();
                let _ = scopes.upsert_scope(epsilon_proto::ScopeNode {
                    scope_id,
                    parent_id: Some(epsilon_proto::ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                    kind: epsilon_proto::ScopeKind::Project,
                    label: proj.title,
                    policy,
                    workspace_mode: epsilon_proto::WorkspaceMode::Inherit,
                    pinned_node: None,
                    created_at_ms: proj.created_at_ms,
                });
            }
            for cos in reconciled_cos {
                let agent_id = match &cos.project {
                    Some(slug) => project_cos_agent_id(slug)
                        .unwrap_or_else(|_| format!("cos/{}", slug.as_str())),
                    None => USER_AGENT_AGENT_ID.to_owned(),
                };
                let mut cos_node = cos_to_scope_node(&cos);
                if let Some(existing) = scopes.get_scope(&cos.cos_id) {
                    let mut merged = existing.policy.clone();
                    merged.default_model = cos_node.policy.default_model;
                    merged.allow_repo_skills = cos_node.policy.allow_repo_skills;
                    merged.persistent = cos_node.policy.persistent;
                    cos_node.policy = merged;
                }
                let _ = scopes.upsert_scope(cos_node);
                let _ = scopes.upsert_agent(cos_to_agent_record(
                    &cos,
                    epsilon_proto::AgentLifecycleState::Idle,
                ));
                let _ = scopes.set_agent_scope(&agent_id, cos.cos_id.clone());
                if scopes.agent_boot_skills(&agent_id).is_empty() {
                    let boot = if cos.is_mesh_cos() {
                        chief_of_staff_boot_snapshot()
                    } else {
                        project_cos_boot_snapshot()
                    };
                    let _ = scopes.set_agent_boot_skills(&agent_id, vec![boot]);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn swarms_map(
        &self,
    ) -> &AsyncMutex<BTreeMap<SwarmId, Arc<AsyncMutex<SwarmManager>>>> {
        &self.swarms
    }

    pub(crate) fn swarm_syncs_map(&self) -> &AsyncMutex<BTreeMap<SwarmId, SwarmSyncRuntime>> {
        &self.swarm_syncs
    }

    pub(crate) fn inbound_bus_demux(&self) -> &AsyncMutex<InboundBusDemux> {
        &self.inbound_bus_demux
    }

    pub(crate) fn iroh_transport_slot(&self) -> &AsyncMutex<Option<Arc<IrohBusTransport>>> {
        &self.iroh_transport
    }

    /// Return the live `IrohBusTransport` listener if currently started.
    pub async fn iroh_transport(&self) -> Option<Arc<IrohBusTransport>> {
        self.iroh_transport.lock().await.clone()
    }

    /// Subscribe to daemon-wide Personal Mesh revocation epoch updates.
    ///
    /// Fires immediately whenever `mesh.revoke` persists a peer or certificate revocation,
    /// even when no `IrohBusTransport` is active.
    pub fn subscribe_mesh_revocations(&self) -> tokio::sync::watch::Receiver<u64> {
        self.mesh_revocation_tx.subscribe()
    }

    /// Increment the daemon-wide Personal Mesh revocation epoch so all live remote RPC
    /// streams immediately re-verify their peer against persisted revocations.
    pub(crate) fn bump_mesh_revocation_epoch(&self) {
        self.mesh_revocation_tx
            .send_modify(|epoch| *epoch = epoch.saturating_add(1));
    }

    pub fn events(&self) -> &Arc<EventHub> {
        &self.events
    }

    /// Return the current number of queued work items waiting in `session_id`'s driver inbox.
    pub async fn session_pending_inbox_len(&self, session_id: &SessionId) -> usize {
        let record = {
            let guard = self.sessions.lock().await;
            guard.get(session_id).cloned()
        };
        let Some(record) = record else {
            return 0;
        };
        let dispatch = record
            .dispatch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dispatch.inbox.len()
    }

    /// Return a cloned snapshot of the hot-reloadable provider & default-model runtime.
    pub fn provider_runtime_snapshot(&self) -> ProviderRuntimeState {
        self.provider_runtime
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Return the currently active effective default model (reflecting OpenAI fallback and any
    /// `daemon.reload_config` updates).
    pub fn default_model(&self) -> ModelConfig {
        self.provider_runtime
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .default_model
            .clone()
    }

    /// Return the current default-model readiness error, if `default_model`'s provider is not ready.
    pub fn model_auth_error(&self) -> Option<String> {
        self.provider_runtime
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .model_auth_error
            .clone()
    }

    /// Fail closed if the model's provider is not configured on this daemon.
    ///
    /// Preserves unit and simulation tests that inject a custom/mock `ModelClient` via
    /// `DaemonConfig::with_model(...)` (`custom_model_override == true`).
    pub(crate) fn ensure_provider_configured_for_model(
        &self,
        model: &ModelConfig,
    ) -> Result<(), RpcError> {
        let runtime = self.provider_runtime_snapshot();
        if runtime.custom_model_override {
            return Ok(());
        }
        match provider_for_model(&model.model) {
            ModelProvider::Gemini => {
                if runtime.gemini_configured {
                    return Ok(());
                }
                let detail = runtime
                    .gemini_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains("GEMINI_API_KEY"));
                let auth_detail = match detail {
                    Some(d) => format!("GEMINI_API_KEY / GOOGLE_API_KEY / gcloud ADC ({d})"),
                    None => "GEMINI_API_KEY / GOOGLE_API_KEY / gcloud ADC".to_owned(),
                };
                Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "model '{}' requires Gemini credentials ({auth_detail} is not configured); run 'epsilon setup'",
                        model.model
                    ),
                ))
            }
            ModelProvider::OpenAi => {
                if runtime.openai_configured {
                    return Ok(());
                }
                let detail = runtime
                    .openai_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains("OPENAI_API_KEY"));
                let auth_detail = match detail {
                    Some(d) => format!("OPENAI_API_KEY ({d})"),
                    None => "OPENAI_API_KEY".to_owned(),
                };
                Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "model '{}' requires OpenAI credentials ({auth_detail} is not configured); run 'epsilon setup --provider openai'",
                        model.model
                    ),
                ))
            }
        }
    }

    /// Validate and hot-reload `<home_dir>/daemon.env`, rebuilding native Gemini/OpenAI clients
    /// and recomputing effective `default_model` & readiness atomically.
    ///
    /// Fails closed on bad permissions, symlinks, or parse errors WITHOUT modifying the previous
    /// working runtime.
    pub(crate) fn reload_provider_runtime(&self) -> Result<ProviderRuntimeState, String> {
        self.reload_provider_runtime_with_lookup(|k| std::env::var(k).ok(), true)
    }

    pub(crate) fn reload_provider_runtime_with_lookup<F>(
        &self,
        process_lookup: F,
        use_default_gcloud_dir: bool,
    ) -> Result<ProviderRuntimeState, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let env_path = daemon_env_path(&self.config.home_dir);
        let loaded_env = load_daemon_env_file(&env_path)?;
        let env_file_loaded = loaded_env.is_some();
        let file_env = loaded_env.unwrap_or_default();

        let overlay = EnvOverlay::new(&file_env, false);
        let default_gcloud_dir = if use_default_gcloud_dir {
            overlay.lookup_with("HOME", &process_lookup).map(|home| {
                std::path::PathBuf::from(home)
                    .join(".config")
                    .join("gcloud")
            })
        } else {
            None
        };
        let pending_responses_path = Some(
            self.config
                .home_dir
                .join("openai_background_responses.json"),
        );
        let watchdog_config = if self.config.stream_watchdog_config_explicit {
            self.config.stream_watchdog_config.clone()
        } else {
            StreamWatchdogConfig::from_env_lookup(|k| overlay.lookup_with(k, &process_lookup))
        };
        let init = MultiProviderModelClient::from_lookup_for_daemon(
            |k| overlay.lookup_with(k, &process_lookup),
            default_gcloud_dir.as_deref(),
            pending_responses_path,
            watchdog_config.clone(),
        );
        let env_model_override = overlay.model_override_with(&process_lookup);
        let gemini_configured = init.gemini_client.is_some();
        let openai_configured = init.openai_client.is_some();
        let readiness = resolve_provider_readiness(
            &self.config.default_model,
            self.config.default_model_explicit,
            env_model_override.as_deref(),
            gemini_configured,
            init.gemini_error.as_deref(),
            openai_configured,
            init.openai_error.as_deref(),
        );

        let new_state = ProviderRuntimeState {
            model: Arc::new(WatchdogModelClient::new(
                Arc::new(init.router),
                watchdog_config,
            )),
            gemini_client: init.gemini_client,
            openai_client: init.openai_client,
            gemini_configured,
            openai_configured,
            gemini_error: init.gemini_error,
            openai_error: init.openai_error,
            default_model: readiness.default_model,
            model_auth_error: readiness.model_auth_error,
            env_file_loaded,
            custom_model_override: false,
        };

        let mut guard = self
            .provider_runtime
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = new_state.clone();
        Ok(new_state)
    }

    pub fn subscribe_events(&self, scope: EventScope, after_seq: Option<u64>) -> EventSubscription {
        self.events.subscribe(scope, after_seq)
    }

    /// Evaluate due schedules and swarm stall monitors, persisting updates and waking target
    /// sessions reactively (`ADR 0007`, `PR-06`).
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    pub async fn tick_scheduler(self: &Arc<Self>) -> Vec<SchedulerTrigger> {
        if self.is_draining() {
            return Vec::new();
        }
        let triggers = {
            let mut sched = self.scheduler.lock().await;
            let fired = sched.tick();
            if !fired.is_empty() {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                if let Err(err) = sched.save(self.fs.as_ref(), &path).await {
                    warn!("failed to persist scheduler state: {err}");
                }
            }
            fired
        };

        for trigger in &triggers {
            match trigger {
                SchedulerTrigger::ScheduleFired {
                    schedule_id,
                    session_id,
                    prompt,
                    fired_at_ms,
                } => {
                    self.events.publish(
                        EventScope::Session(session_id.clone()),
                        DaemonEvent::ScheduleFired {
                            schedule_id: schedule_id.clone(),
                            session_id: session_id.clone(),
                            prompt: prompt.clone(),
                        },
                    );
                    if epsilon_core::reflection::is_synthesis_trigger_id(session_id.as_str()) {
                        self.handle_scheduled_synthesis_trigger(schedule_id, prompt, *fired_at_ms)
                            .await;
                        continue;
                    }
                    if self.is_session_killed(session_id) {
                        continue;
                    }
                    if let Some(swarm_id) = self.find_swarm_id_for_session(session_id).await {
                        let (ev_kind, summary, details) = trigger.to_board_event();
                        self.emit_swarm_board_event(&swarm_id, ev_kind, summary, details)
                            .await;
                    }
                    match self.ensure_session_loaded(session_id).await {
                        Ok(record) => {
                            let mut metadata = BTreeMap::new();
                            metadata
                                .insert("schedule_id".to_owned(), schedule_id.as_str().to_owned());
                            metadata.insert("fired_at_ms".to_owned(), fired_at_ms.to_string());
                            let notice = QueuedSystemNotice {
                                kind: SystemNoticeKind::ScheduleTriggered,
                                source: format!("schedule:{schedule_id}"),
                                body: prompt.clone(),
                                metadata,
                            };
                            self.enqueue_session_work(
                                record,
                                PendingSessionWork::Notice {
                                    notice,
                                    done_tx: None,
                                    idempotency_key: None,
                                },
                                false,
                            );
                        }
                        Err(err) => {
                            warn!(
                                "failed to deliver scheduled trigger '{}' to session '{}': {err}",
                                schedule_id, session_id
                            );
                            {
                                let mut sched = self.scheduler.lock().await;
                                if sched.rollback_undelivered_run(schedule_id) {
                                    let path =
                                        self.config.scheduler_path.to_string_lossy().into_owned();
                                    if let Err(save_err) = sched.save(self.fs.as_ref(), &path).await
                                    {
                                        warn!(
                                            "failed to persist scheduler state after undelivered run rollback: {save_err}"
                                        );
                                    }
                                }
                            }
                            self.events.publish(
                                EventScope::Session(session_id.clone()),
                                DaemonEvent::TurnError {
                                    session_id: session_id.clone(),
                                    message: format!(
                                        "failed to deliver schedule '{schedule_id}' to session '{session_id}': {err}"
                                    ),
                                },
                            );
                        }
                    }
                }
                SchedulerTrigger::SwarmStallCheck {
                    swarm_id,
                    coordinator_session_id,
                    stalled_for_ms,
                    fired_at_ms,
                } => {
                    let waiting_since = fired_at_ms.saturating_sub(*stalled_for_ms);
                    let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                    if let Some(ref swarm_arc) = swarm_opt {
                        let (still_stalled, has_active_workers) =
                            swarm_arc.lock().await.stall_readiness();
                        if !still_stalled {
                            self.scheduler.lock().await.report_swarm_waiting(
                                swarm_id,
                                false,
                                has_active_workers,
                            );
                            continue;
                        }
                    }
                    let coordinator_record = if self.is_session_killed(coordinator_session_id) {
                        None
                    } else {
                        self.ensure_session_loaded(coordinator_session_id)
                            .await
                            .ok()
                    };
                    if let Some(record) = coordinator_record {
                        let wakeup = self.begin_session_wakeup(coordinator_session_id);
                        if let Some(swarm_arc) = swarm_opt {
                            let mut swarm = swarm_arc.lock().await;
                            let _ = swarm
                                .set_member_state(
                                    epsilon_core::COORDINATOR_NAME,
                                    MemberState::Working,
                                )
                                .await;
                        }
                        self.sync_swarm_stall_status(swarm_id).await;
                        let (ev_kind, summary, details) = trigger.to_board_event();
                        self.emit_swarm_board_event(swarm_id, ev_kind, summary, details)
                            .await;
                        let mut metadata = BTreeMap::new();
                        metadata.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
                        metadata.insert("stalled_for_ms".to_owned(), stalled_for_ms.to_string());
                        metadata.insert("fired_at_ms".to_owned(), fired_at_ms.to_string());
                        let notice = QueuedSystemNotice {
                            kind: SystemNoticeKind::StallCheck,
                            source: format!("swarm:{swarm_id}"),
                            body: format!(
                                "Swarm '{swarm_id}' has had all active members waiting for {stalled_for_ms}ms. Review open work and unblock or conclude."
                            ),
                            metadata,
                        };
                        self.enqueue_session_work_with_wakeup(
                            record,
                            PendingSessionWork::Notice {
                                notice,
                                done_tx: None,
                                idempotency_key: None,
                            },
                            false,
                            Some(wakeup),
                        );
                    } else {
                        // Coordinator session is killed/unavailable on 1st stall check: require
                        // genuine unresolved work and non-exempt state (matching
                        // `SwarmStallEscalation`) before emitting an `@user` Alert Card so
                        // unstarted/idle workers never cause false-positive stall alerts.
                        let should_escalate = if let Some(ref swarm_arc) = swarm_opt {
                            let sw = swarm_arc.lock().await;
                            !sw.is_stall_exempt() && sw.has_unresolved_work_for_escalation()
                        } else {
                            false
                        };
                        if !should_escalate {
                            self.scheduler
                                .lock()
                                .await
                                .report_swarm_waiting_with_escalation(
                                    swarm_id, false, false, false,
                                );
                            continue;
                        }
                        // Append 1 durable deduplicated @user escalation Card FIRST, and ONLY
                        // mark/persist escalated_to_user = true AFTER the durable Card append succeeds.
                        if let Ok(scope_id) = ScopeId::new(swarm_id.as_str()) {
                            let dedup_key = format!("stall:{swarm_id}:{waiting_since}");
                            let mut details = BTreeMap::new();
                            details.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
                            details.insert("stalled_for_ms".to_owned(), stalled_for_ms.to_string());
                            details
                                .insert("waiting_since_ms".to_owned(), waiting_since.to_string());
                            details
                                .insert("reason".to_owned(), "coordinator_unavailable".to_owned());
                            match self
                                .emit_deduplicated_escalation_card(
                                    &scope_id,
                                    &dedup_key,
                                    "swarm_stall_unrecovered",
                                    epsilon_proto::AlertSeverity::Warning,
                                    Some(format!(
                                        "Swarm '{swarm_id}' stalled (coordinator unavailable)"
                                    )),
                                    format!(
                                        "Swarm '{swarm_id}' has been stalled for {stalled_for_ms}ms and coordinator session '{coordinator_session_id}' is unavailable."
                                    ),
                                    details,
                                    Some(epsilon_core::COORDINATOR_NAME.to_owned()),
                                )
                                .await
                            {
                                Ok(Some((_card, newly_emitted))) => {
                                    if newly_emitted {
                                        let (ev_kind, summary, ev_details) =
                                            trigger.to_board_event();
                                        self.emit_swarm_board_event(
                                            swarm_id, ev_kind, summary, ev_details,
                                        )
                                        .await;
                                    }
                                    let mut sched = self.scheduler.lock().await;
                                    sched.mark_stall_escalated(swarm_id);
                                    let path =
                                        self.config.scheduler_path.to_string_lossy().into_owned();
                                    if let Err(save_err) = sched.save(self.fs.as_ref(), &path).await
                                    {
                                        warn!(
                                            "failed to persist stall escalation latch for '{swarm_id}': {save_err}"
                                        );
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    warn!(
                                        "failed to append durable stall escalation card for '{swarm_id}': {}",
                                        err.message
                                    );
                                }
                            }
                        }
                    }
                }
                SchedulerTrigger::SwarmStallEscalation {
                    swarm_id,
                    coordinator_session_id,
                    waiting_since_ms,
                    stalled_for_ms,
                    fired_at_ms,
                } => {
                    let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                    if let Some(ref swarm_arc) = swarm_opt {
                        let (is_exempt, has_work) = {
                            let sw = swarm_arc.lock().await;
                            (
                                sw.is_stall_exempt(),
                                sw.has_unresolved_work_for_escalation(),
                            )
                        };
                        if is_exempt || !has_work {
                            self.scheduler
                                .lock()
                                .await
                                .report_swarm_waiting_with_escalation(
                                    swarm_id, false, false, false,
                                );
                            continue;
                        }
                    }
                    // Crash/restart ordering: append durable deduplicated @user Alert Card FIRST,
                    // and ONLY mark/persist escalated_to_user = true AFTER durable append succeeds.
                    if let Ok(scope_id) = ScopeId::new(swarm_id.as_str()) {
                        let dedup_key = format!("stall:{swarm_id}:{waiting_since_ms}");
                        let mut card_details = BTreeMap::new();
                        card_details.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
                        card_details.insert(
                            "coordinator_session_id".to_owned(),
                            coordinator_session_id.as_str().to_owned(),
                        );
                        card_details
                            .insert("waiting_since_ms".to_owned(), waiting_since_ms.to_string());
                        card_details
                            .insert("stalled_for_ms".to_owned(), stalled_for_ms.to_string());
                        card_details.insert("fired_at_ms".to_owned(), fired_at_ms.to_string());
                        match self
                            .emit_deduplicated_escalation_card(
                                &scope_id,
                                &dedup_key,
                                "swarm_stall_unrecovered",
                                epsilon_proto::AlertSeverity::Warning,
                                Some(format!("Swarm '{swarm_id}' unrecovered stall")),
                                format!(
                                    "Swarm '{swarm_id}' remained stalled for {stalled_for_ms}ms after coordinator recovery check; owner attention required."
                                ),
                                card_details,
                                Some(epsilon_core::COORDINATOR_NAME.to_owned()),
                            )
                            .await
                        {
                            Ok(Some((_card, newly_emitted))) => {
                                if newly_emitted {
                                    let (ev_kind, summary, ev_details) = trigger.to_board_event();
                                    self.emit_swarm_board_event(
                                        swarm_id, ev_kind, summary, ev_details,
                                    )
                                    .await;
                                }
                                let mut sched = self.scheduler.lock().await;
                                sched.mark_stall_escalated(swarm_id);
                                let path =
                                    self.config.scheduler_path.to_string_lossy().into_owned();
                                if let Err(save_err) = sched.save(self.fs.as_ref(), &path).await {
                                    warn!(
                                        "failed to persist stall escalation latch for '{swarm_id}': {save_err}"
                                    );
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                warn!(
                                    "failed to append durable stall escalation card for '{swarm_id}': {}",
                                    err.message
                                );
                            }
                        }
                    }
                }
            }
        }

        triggers
    }

    /// Route a background `bash` task exit received from `OsProcessRunner::on_task_exit` and
    /// acknowledge its pending delivery count ONLY after `enqueue_session_work` finishes (or
    /// on panic via a drop guard) before waking `daemon.drain` waiters.
    async fn handle_os_task_exited(self: &Arc<Self>, task: TaskInfo) {
        struct OsTaskExitAckGuard<'a> {
            state: &'a DaemonState,
        }
        impl Drop for OsTaskExitAckGuard<'_> {
            fn drop(&mut self) {
                if let Some(os_runner) = &self.state.os_process {
                    os_runner.ack_task_exit_handled();
                }
                self.state.drain_notify.notify_waiters();
            }
        }
        let _ack_guard = OsTaskExitAckGuard { state: self };
        self.handle_task_exited(task).await;
    }

    /// Route a completed background `bash` task to its owning session reactively (`PR-03`).
    pub async fn handle_task_exited(self: &Arc<Self>, task: TaskInfo) {
        self.handle_task_exited_with_wakeup(task, None).await;
    }

    /// Route a completed background `bash` task to its owning session reactively (`PR-03`),
    /// atomically handing off an optional [`WakeupGuard`] into `enqueue_session_work_with_wakeup`
    /// and suppressing obsoleted `swarm wait` wakeups while still publishing honest `TaskExited`.
    pub(crate) async fn handle_task_exited_with_wakeup(
        self: &Arc<Self>,
        task: TaskInfo,
        wakeup_guard: Option<WakeupGuard>,
    ) {
        self.record_task(task.clone());
        let suppressed = self
            .suppressed_task_wakeups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&task.id);
        if suppressed || self.is_session_killed(&task.session_id) {
            drop(wakeup_guard);
            self.events.publish(
                EventScope::Session(task.session_id.clone()),
                DaemonEvent::TaskExited { task },
            );
        } else {
            match self.ensure_session_loaded(&task.session_id).await {
                Ok(record) => {
                    self.enqueue_session_work_with_wakeup(
                        record,
                        PendingSessionWork::TaskCompleted {
                            task,
                            idempotency_key: None,
                        },
                        false,
                        wakeup_guard,
                    );
                }
                Err(_) => {
                    drop(wakeup_guard);
                    self.events.publish(
                        EventScope::Session(task.session_id.clone()),
                        DaemonEvent::TaskExited { task },
                    );
                }
            }
        }
        // Wake `daemon.drain` strictly AFTER `enqueue_session_work` finishes.
        self.drain_notify.notify_waiters();
    }

    /// Subscribe to `scope` and build a consistent catch-up snapshot if required (`PR-05`).
    pub(crate) async fn subscribe_with_snapshot(
        self: &Arc<Self>,
        scope: EventScope,
        after_seq: Option<u64>,
    ) -> PreparedSubscription {
        self.flush_scope_events(&scope).await;
        let sub = self.events.subscribe(scope.clone(), after_seq);
        if !sub.snapshot_required {
            return PreparedSubscription {
                scope: sub.scope,
                latest_seq: sub.latest_seq,
                replay_events: sub.replay_events,
                snapshot: None,
                dedup: SnapshotDedupFilter::default(),
                rx: sub.rx,
            };
        }

        let (snapshot, latest_seq, dedup) = self
            .build_snapshot_consistent(&sub.scope, sub.latest_seq)
            .await;
        PreparedSubscription {
            scope: sub.scope,
            latest_seq,
            replay_events: Vec::new(),
            snapshot: Some(snapshot),
            dedup,
            rx: sub.rx,
        }
    }

    /// Build a fresh consistent snapshot + live receiver after a broadcast lag (`PR-05`).
    pub(crate) async fn catch_up_snapshot(self: &Arc<Self>, scope: &EventScope) -> PreparedCatchUp {
        self.flush_scope_events(scope).await;
        let sub = self.events.subscribe(scope.clone(), None);
        let (snapshot, latest_seq, dedup) =
            self.build_snapshot_consistent(scope, sub.latest_seq).await;
        PreparedCatchUp {
            latest_seq,
            snapshot,
            dedup,
            rx: sub.rx,
        }
    }

    /// Build a full catch-up state snapshot for `scope` when a reconnecting subscriber falls
    /// behind the replay ring (`PR-05`).
    pub async fn build_snapshot(self: &Arc<Self>, scope: &EventScope) -> Value {
        let sub_seq = self.events.latest_seq();
        self.build_snapshot_consistent(scope, sub_seq).await.0
    }

    async fn build_snapshot_consistent(
        self: &Arc<Self>,
        scope: &EventScope,
        sub_seq: u64,
    ) -> (Value, u64, SnapshotDedupFilter) {
        match scope {
            EventScope::Session(session_id) => match self.ensure_session_loaded(session_id).await {
                Ok(record) => {
                    if let Ok(agent) = record.agent.try_lock() {
                        // Holding `agent` lock guarantees no concurrent turn commits while we flush
                        // its event forwarder and read the exact post-snapshot `latest_seq`.
                        self.flush_session_events(&record).await;
                        let summary = build_summary_from_agent(&agent);
                        let exact_seq = self.events.latest_seq();
                        let payload =
                            build_session_catchup_snapshot(summary, agent.tree(), exact_seq);
                        drop(agent);
                        (payload, exact_seq, SnapshotDedupFilter::default())
                    } else {
                        let (summary, maybe_from_snap) = {
                            let snap = record
                                .snapshot
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            let summary = snap.summary.clone();
                            let from_snap = snap.tree.as_ref().map(|tree| {
                                let payload =
                                    build_session_catchup_snapshot(summary.clone(), tree, sub_seq);
                                // `PR-05`: populate dedup filter from the FULL tree (server-side
                                // only) so byte-clamping never leaks duplicate live entries.
                                let entry_ids: HashSet<EntryId> =
                                    tree.entry_ids().iter().cloned().collect();
                                (payload, entry_ids)
                            });
                            (summary, from_snap)
                        };
                        let (payload, entry_ids) = match maybe_from_snap {
                            Some(pair) => pair,
                            None => {
                                let raw = self
                                    .fs
                                    .read_to_string(&summary.session_path)
                                    .await
                                    .unwrap_or_default();
                                match SessionTree::from_jsonl(&raw) {
                                    Ok(mut tree) => {
                                        if let Some(head) = summary.head_id.as_ref() {
                                            let _ = tree.switch_branch(head);
                                        }
                                        let payload =
                                            build_session_catchup_snapshot(summary, &tree, sub_seq);
                                        let entry_ids: HashSet<EntryId> =
                                            tree.entry_ids().iter().cloned().collect();
                                        (payload, entry_ids)
                                    }
                                    Err(_) => (
                                        json!({
                                            "found": true,
                                            "session": summary,
                                            "meta": Value::Null,
                                            "entries": [],
                                            "active_branch_ids": [],
                                            "total_entries": 0,
                                            "returned_entries": 0,
                                            "has_more": false,
                                            "truncated_by_bytes": false,
                                            "latest_seq": sub_seq,
                                        }),
                                        HashSet::new(),
                                    ),
                                }
                            }
                        };
                        (
                            payload,
                            sub_seq,
                            SnapshotDedupFilter {
                                entry_ids,
                                swarm_board_seqs: BTreeMap::new(),
                            },
                        )
                    }
                }
                Err(_) => (
                    json!({
                        "found": false,
                        "session_id": session_id,
                    }),
                    self.events.latest_seq(),
                    SnapshotDedupFilter::default(),
                ),
            },
            EventScope::Swarm(swarm_id) => {
                let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                match swarm_opt {
                    Some(swarm_arc) => {
                        let swarm = swarm_arc.lock().await;
                        self.flush_swarm_events(swarm_id).await;
                        let payload = json!({
                            "found": true,
                            "roster": swarm.roster(),
                            "last_board_seq": swarm.last_board_seq(),
                            "board": swarm.board_tail(0),
                        });
                        let exact_seq = self.events.latest_seq();
                        drop(swarm);
                        (payload, exact_seq, SnapshotDedupFilter::default())
                    }
                    None => (
                        json!({
                            "found": false,
                            "swarm_id": swarm_id,
                        }),
                        self.events.latest_seq(),
                        SnapshotDedupFilter::default(),
                    ),
                }
            }
            EventScope::Scope(scope_id) => (
                json!({
                    "found": true,
                    "scope_id": scope_id,
                }),
                self.events.latest_seq(),
                SnapshotDedupFilter::default(),
            ),
            EventScope::Global => {
                self.flush_scope_events(&EventScope::Global).await;
                let sessions: Vec<SessionSummary> = self
                    .collect_session_summaries(None)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| !rpc_session::is_background_system_session(s))
                    .collect();
                let mut swarm_board_seqs = BTreeMap::new();
                let swarms: Vec<SwarmRoster> = {
                    let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
                        self.swarms.lock().await.values().cloned().collect();
                    let mut out = Vec::with_capacity(arcs.len());
                    for swarm_arc in arcs {
                        let swarm = swarm_arc.lock().await;
                        swarm_board_seqs.insert(swarm.swarm_id().clone(), swarm.last_board_seq());
                        if !swarm.roster().archived {
                            out.push(swarm.roster().clone());
                        }
                    }
                    out
                };
                let tasks = self.list_all_tasks(None).await;
                let schedules = self.scheduler.lock().await.list(None);
                self.flush_scope_events(&EventScope::Global).await;
                (
                    json!({
                        "sessions": sessions,
                        "swarms": swarms,
                        "tasks": tasks,
                        "schedules": schedules,
                    }),
                    sub_seq,
                    SnapshotDedupFilter {
                        entry_ids: HashSet::new(),
                        swarm_board_seqs,
                    },
                )
            }
        }
    }

    /// Dispatch one validated JSON-RPC request fail-closed across the 5 orthogonal layers
    /// (`[D74]`, ADR 0020, `PR-05`, `PR-08`) as a trusted local Unix socket caller.
    pub async fn handle_request(self: &Arc<Self>, req: RpcRequest) -> RpcResponse {
        // Local Slice 2B RPCs (kept disjoint from mesh.rs/mesh_authz.rs during Slice 2A/2B
        // parallel landing; MF-8).
        if let Some(res) = self
            .try_dispatch_local_s2b_rpc(&req.method, req.params.clone())
            .await
        {
            return match res {
                Ok(val) => RpcResponse::ok(req.id, val),
                Err(err) => RpcResponse::err(req.id, err),
            };
        }
        self.handle_request_with_caller(&RpcCallerContext::LocalUnix, req)
            .await
    }

    pub(crate) async fn try_dispatch_local_s2b_rpc(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Option<Result<Value, RpcError>> {
        match method {
            "daemon.reload_config" => Some(self.rpc_daemon_reload_config(params).await),
            "daemon.configure_provider" => Some(self.rpc_daemon_configure_provider(params).await),
            "wait.arm" => Some(Box::pin(self.rpc_wait_arm(params)).await),
            "wait.resume" => Some(Box::pin(self.rpc_wait_resume_rpc(params)).await),
            "wait.cancel" => Some(Box::pin(self.rpc_wait_cancel_rpc(params)).await),
            "agent.set_disposition" => {
                Some(Box::pin(self.rpc_agent_set_disposition_rpc(params)).await)
            }
            "swarm.spawn" => Some(Box::pin(self.rpc_swarm_spawn(params)).await),
            _ => None,
        }
    }

    /// Exhaustive compile-time dispatcher for every [`DaemonRpcMethod`] variant (`SEC-01`,
    /// ADR 0024).
    ///
    /// Each sub-dispatcher is heap-pinned via `Box::pin` so the async frame stays bounded even in
    /// unoptimized debug builds.
    pub(crate) fn dispatch_parsed_rpc_method<'a>(
        self: &'a Arc<Self>,
        caller: &'a RpcCallerContext,
        method: DaemonRpcMethod,
        params: Value,
        owner_peer: Option<PeerId>,
        owner_project: Option<ProjectSlug>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, RpcError>> + Send + 'a>>
    {
        Box::pin(async move {
            let name = method.as_method_name();
            match method {
                DaemonRpcMethod::DaemonPing
                | DaemonRpcMethod::DaemonInfo
                | DaemonRpcMethod::DaemonDrain
                | DaemonRpcMethod::LayersInfo => {
                    Box::pin(self.dispatch_daemon_rpc(name, params)).await
                }

                DaemonRpcMethod::SessionCreate
                | DaemonRpcMethod::SessionList
                | DaemonRpcMethod::SessionOpen
                | DaemonRpcMethod::SessionTree
                | DaemonRpcMethod::SessionPrompt
                | DaemonRpcMethod::SessionCancel
                | DaemonRpcMethod::SessionSwitchBranch
                | DaemonRpcMethod::SessionCompact
                | DaemonRpcMethod::SessionPromote
                | DaemonRpcMethod::SessionSetModel
                | DaemonRpcMethod::SessionSetTools
                | DaemonRpcMethod::AgentSpawn
                | DaemonRpcMethod::AgentList
                | DaemonRpcMethod::AgentGet
                | DaemonRpcMethod::AgentTree
                | DaemonRpcMethod::AgentHealth
                | DaemonRpcMethod::AgentForensics
                | DaemonRpcMethod::AgentSnoozeGrace
                | DaemonRpcMethod::AgentNudge
                | DaemonRpcMethod::AgentUnstick
                | DaemonRpcMethod::AgentSalvage
                | DaemonRpcMethod::ProjectCreate
                | DaemonRpcMethod::ProjectList
                | DaemonRpcMethod::ProjectGet
                | DaemonRpcMethod::ProjectUpdate
                | DaemonRpcMethod::ProjectDelete
                | DaemonRpcMethod::ProjectResolveSlug
                | DaemonRpcMethod::UserAgentInit
                | DaemonRpcMethod::UserAgentStatus
                | DaemonRpcMethod::UserAgentMigrate
                | DaemonRpcMethod::UserAgentPrompt
                | DaemonRpcMethod::UserAgentFence
                | DaemonRpcMethod::UserAgentBackupExport
                | DaemonRpcMethod::UserAgentBackupApply
                | DaemonRpcMethod::CosList
                | DaemonRpcMethod::CosEnable
                | DaemonRpcMethod::CosDisable
                | DaemonRpcMethod::CosStatus
                | DaemonRpcMethod::CosDigest
                | DaemonRpcMethod::CosPrompt
                | DaemonRpcMethod::CosMigrate
                | DaemonRpcMethod::CosFence
                | DaemonRpcMethod::CosBackupExport
                | DaemonRpcMethod::CosBackupApply
                | DaemonRpcMethod::ModelsList
                | DaemonRpcMethod::ModelsCacheCreate
                | DaemonRpcMethod::ModelsCacheGet
                | DaemonRpcMethod::ModelsCacheList
                | DaemonRpcMethod::ModelsCacheUpdateTtl
                | DaemonRpcMethod::ModelsCacheDelete
                | DaemonRpcMethod::ModelsFilesUpload
                | DaemonRpcMethod::ModelsFilesGet
                | DaemonRpcMethod::ModelsFilesList
                | DaemonRpcMethod::ModelsFilesDelete
                | DaemonRpcMethod::GeminiCacheCreate
                | DaemonRpcMethod::GeminiCacheGet
                | DaemonRpcMethod::GeminiCacheList
                | DaemonRpcMethod::GeminiCacheUpdateTtl
                | DaemonRpcMethod::GeminiCacheDelete
                | DaemonRpcMethod::GeminiFileUpload
                | DaemonRpcMethod::GeminiFileGet
                | DaemonRpcMethod::GeminiFileList
                | DaemonRpcMethod::GeminiFileDelete
                | DaemonRpcMethod::McpServers
                | DaemonRpcMethod::McpTools
                | DaemonRpcMethod::McpCall
                | DaemonRpcMethod::McpRestart
                | DaemonRpcMethod::ComputeProviders
                | DaemonRpcMethod::ComputeProvision
                | DaemonRpcMethod::ComputeList
                | DaemonRpcMethod::ComputeStatus
                | DaemonRpcMethod::ComputeDestroy
                | DaemonRpcMethod::TaskList
                | DaemonRpcMethod::TaskStatus
                | DaemonRpcMethod::TaskInput
                | DaemonRpcMethod::TaskKill
                | DaemonRpcMethod::TelemetrySessions
                | DaemonRpcMethod::TelemetryReflections
                | DaemonRpcMethod::TelemetryRecordReflection
                | DaemonRpcMethod::TelemetrySynthesize
                | DaemonRpcMethod::TelemetryMarkResolved
                | DaemonRpcMethod::TelemetryVerifyOutcomes
                | DaemonRpcMethod::TelemetryScheduleSynthesis
                | DaemonRpcMethod::TelemetryStatus
                | DaemonRpcMethod::TelemetryCalibrate => {
                    Box::pin(self.dispatch_execution_rpc(name, params)).await
                }

                DaemonRpcMethod::SwarmCreate
                | DaemonRpcMethod::SwarmList
                | DaemonRpcMethod::SwarmStatus
                | DaemonRpcMethod::SwarmTree
                | DaemonRpcMethod::SwarmAdd
                | DaemonRpcMethod::SwarmModel
                | DaemonRpcMethod::SwarmSetModel
                | DaemonRpcMethod::SwarmKill
                | DaemonRpcMethod::SwarmArchive
                | DaemonRpcMethod::SwarmSyncConfigure
                | DaemonRpcMethod::SwarmSyncPush
                | DaemonRpcMethod::SwarmSyncPull
                | DaemonRpcMethod::SwarmSyncStatus
                | DaemonRpcMethod::BoardPost
                | DaemonRpcMethod::BoardTail
                | DaemonRpcMethod::BoardList
                | DaemonRpcMethod::BoardResolve
                | DaemonRpcMethod::BoardThreads
                | DaemonRpcMethod::CardAsk
                | DaemonRpcMethod::CardPost
                | DaemonRpcMethod::CardRespond
                | DaemonRpcMethod::CardResolve
                | DaemonRpcMethod::CardCancel
                | DaemonRpcMethod::CardTriage
                | DaemonRpcMethod::CardList
                | DaemonRpcMethod::CardShow
                | DaemonRpcMethod::CardGet
                | DaemonRpcMethod::ScheduleCreate
                | DaemonRpcMethod::ScheduleList
                | DaemonRpcMethod::ScheduleCancel => {
                    Box::pin(self.dispatch_coordination_rpc(caller, name, params)).await
                }

                DaemonRpcMethod::TransferBegin => {
                    self.rpc_transfer_begin_owned(params, owner_peer, owner_project)
                        .await
                }
                DaemonRpcMethod::TransferChunk => {
                    self.rpc_transfer_chunk_owned(params, owner_peer.as_ref())
                        .await
                }
                DaemonRpcMethod::TransferAbort => {
                    self.rpc_transfer_abort_owned(params, owner_peer.as_ref())
                        .await
                }

                DaemonRpcMethod::ArtifactPublish => {
                    Box::pin(self.rpc_artifact_publish(caller, params)).await
                }
                DaemonRpcMethod::ArtifactPutBegin => {
                    Box::pin(self.rpc_artifact_put_begin(caller, params)).await
                }
                DaemonRpcMethod::ArtifactPutChunk => {
                    Box::pin(self.rpc_artifact_put_chunk(caller, params)).await
                }
                DaemonRpcMethod::ArtifactStat => {
                    Box::pin(self.rpc_artifact_stat(caller, params)).await
                }
                DaemonRpcMethod::ArtifactGet => {
                    Box::pin(self.rpc_artifact_get(caller, params)).await
                }
                DaemonRpcMethod::ArtifactRead => {
                    Box::pin(self.rpc_artifact_read(caller, params)).await
                }
                DaemonRpcMethod::ArtifactList => {
                    Box::pin(self.rpc_artifact_list(caller, params)).await
                }
                DaemonRpcMethod::ArtifactPin => {
                    Box::pin(self.rpc_artifact_pin(caller, params)).await
                }
                DaemonRpcMethod::ArtifactUnpin => {
                    Box::pin(self.rpc_artifact_unpin(caller, params)).await
                }
                DaemonRpcMethod::ArtifactGc => Box::pin(self.rpc_artifact_gc(caller, params)).await,
                DaemonRpcMethod::FileStat => Box::pin(self.rpc_file_stat(caller, params)).await,
                DaemonRpcMethod::FileRead => Box::pin(self.rpc_file_read(caller, params)).await,
                DaemonRpcMethod::FileDiff => Box::pin(self.rpc_file_diff(caller, params)).await,
                DaemonRpcMethod::CardPromote => {
                    Box::pin(self.rpc_card_promote(caller, params)).await
                }
                DaemonRpcMethod::CardCite => Box::pin(self.rpc_card_cite(caller, params)).await,

                DaemonRpcMethod::TransferGet
                | DaemonRpcMethod::GitBundleApply
                | DaemonRpcMethod::GitBundleCreate
                | DaemonRpcMethod::GitBundleCleanup
                | DaemonRpcMethod::BusId
                | DaemonRpcMethod::BusCertIssue
                | DaemonRpcMethod::BusCertVerify
                | DaemonRpcMethod::BusRendezvousAnnounce
                | DaemonRpcMethod::BusRendezvousDiscover
                | DaemonRpcMethod::BusRendezvousPost
                | DaemonRpcMethod::MeshBusId
                | DaemonRpcMethod::MeshCertIssue
                | DaemonRpcMethod::MeshCertVerify
                | DaemonRpcMethod::MeshRendezvousAnnounce
                | DaemonRpcMethod::MeshRendezvousDiscover
                | DaemonRpcMethod::MeshRendezvousPost
                | DaemonRpcMethod::MeshRendezvousPoll
                | DaemonRpcMethod::MeshInit
                | DaemonRpcMethod::MeshStatus
                | DaemonRpcMethod::MeshInvite
                | DaemonRpcMethod::MeshJoin
                | DaemonRpcMethod::MeshPair
                | DaemonRpcMethod::MeshPairStart
                | DaemonRpcMethod::MeshPairStatus
                | DaemonRpcMethod::MeshPairConfirm
                | DaemonRpcMethod::MeshPairCancel
                | DaemonRpcMethod::MeshPairJoin
                | DaemonRpcMethod::MeshRelayGet
                | DaemonRpcMethod::MeshRelaySet
                | DaemonRpcMethod::MeshRelayClear
                | DaemonRpcMethod::MeshList
                | DaemonRpcMethod::MeshRevoke
                | DaemonRpcMethod::MeshCaExport
                | DaemonRpcMethod::MeshRendezvousConfigure
                | DaemonRpcMethod::MeshRendezvousStatus
                | DaemonRpcMethod::MeshRendezvousResolveContact
                | DaemonRpcMethod::MeshRendezvousDrainNotes
                | DaemonRpcMethod::MeshGatewayProxy
                | DaemonRpcMethod::MeshGatewaySnapshot
                | DaemonRpcMethod::MeshBudgetSummary
                | DaemonRpcMethod::MeshNodeSummary => {
                    Box::pin(self.dispatch_transport_rpc(name, params)).await
                }
                DaemonRpcMethod::MeshWebauthnEnroll => {
                    Box::pin(self.rpc_mesh_webauthn_enroll(caller, params)).await
                }

                DaemonRpcMethod::PolicyGet
                | DaemonRpcMethod::PolicySet
                | DaemonRpcMethod::InboxList
                | DaemonRpcMethod::InboxTriage
                | DaemonRpcMethod::InboxRespond
                | DaemonRpcMethod::InboxApprove
                | DaemonRpcMethod::InboxApproveSigned
                | DaemonRpcMethod::InboxPairingUri
                | DaemonRpcMethod::InboxDeny => {
                    Box::pin(self.dispatch_governance_view_rpc(caller, name, params)).await
                }

                DaemonRpcMethod::MeshTunnelOpen => Err(RpcError::new(
                    RpcError::INVALID_REQUEST,
                    "mesh.tunnel.open must be invoked directly on a local streaming daemon socket",
                )),
                DaemonRpcMethod::EventsSubscribe => Err(RpcError::new(
                    RpcError::INVALID_REQUEST,
                    "events.subscribe must be invoked over a streaming RPC connection",
                )),
            }
        })
    }

    async fn dispatch_daemon_rpc(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        match method {
            "daemon.ping" => self.rpc_daemon_ping(params).await,
            "daemon.info" => self.rpc_daemon_info_with_shims(params).await,
            "daemon.reload_config" => self.rpc_daemon_reload_config(params).await,
            "daemon.drain" => self.rpc_daemon_drain(params).await,
            "layers.info" => self.rpc_layers_info(params).await,
            other => Err(RpcError::new(
                RpcError::METHOD_NOT_FOUND,
                format!("unknown RPC method '{other}'"),
            )),
        }
    }

    async fn dispatch_execution_rpc(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        match method {
            "session.create" => Box::pin(self.rpc_session_create(params)).await,
            "session.list" => self.rpc_session_list(params).await,
            "session.open" => Box::pin(self.rpc_session_open(params)).await,
            "session.prompt" => Box::pin(self.rpc_session_prompt(params)).await,
            "session.cancel" => self.rpc_session_cancel(params).await,
            "session.tree" => self.rpc_session_tree(params).await,
            "session.switch_branch" => self.rpc_session_switch_branch(params).await,
            "session.compact" => Box::pin(self.rpc_session_compact(params)).await,
            "session.promote" => Box::pin(self.rpc_session_promote(params)).await,
            "session.set_model" => self.rpc_session_set_model(params).await,
            "session.set_tools" => self.rpc_session_set_tools_alias(params).await,
            "agent.list" => self.rpc_agent_list(params).await,
            "agent.get" => self.rpc_agent_get(params).await,
            "agent.tree" => self.rpc_agent_tree(params).await,
            "agent.spawn" => Box::pin(self.rpc_agent_spawn(params)).await,
            "agent.health" | "agent.forensics" | "agent.snooze_grace" | "agent.nudge"
            | "agent.unstick" | "agent.salvage" => {
                crate::liveness::rpc::dispatch_liveness_rpc(self, method, params).await
            }
            "agent.set_disposition" => Box::pin(self.rpc_agent_set_disposition_rpc(params)).await,
            "wait.arm" => Box::pin(self.rpc_wait_arm(params)).await,
            "wait.resume" => Box::pin(self.rpc_wait_resume_rpc(params)).await,
            "wait.cancel" => Box::pin(self.rpc_wait_cancel_rpc(params)).await,
            "models.list" => self.rpc_models_list(params).await,
            "models.cache.create" => self.rpc_models_cache_create(params).await,
            "models.cache.get" => self.rpc_models_cache_get(params).await,
            "models.cache.list" => self.rpc_models_cache_list(params).await,
            "models.cache.update_ttl" => self.rpc_models_cache_update_ttl(params).await,
            "models.cache.delete" => self.rpc_models_cache_delete(params).await,
            "models.files.upload" => self.rpc_models_files_upload(params).await,
            "models.files.get" => self.rpc_models_files_get(params).await,
            "models.files.list" => self.rpc_models_files_list(params).await,
            "models.files.delete" => self.rpc_models_files_delete(params).await,
            "gemini.cache.create" => self.rpc_gemini_cache_create(params).await,
            "gemini.cache.get" => self.rpc_gemini_cache_get(params).await,
            "gemini.cache.list" => self.rpc_gemini_cache_list(params).await,
            "gemini.cache.update_ttl" => self.rpc_gemini_cache_update_ttl(params).await,
            "gemini.cache.delete" => self.rpc_gemini_cache_delete(params).await,
            "gemini.file.upload" => self.rpc_gemini_file_upload(params).await,
            "gemini.file.get" => self.rpc_gemini_file_get(params).await,
            "gemini.file.list" => self.rpc_gemini_file_list(params).await,
            "gemini.file.delete" => self.rpc_gemini_file_delete(params).await,
            "task.list" => self.rpc_task_list(params).await,
            "task.status" => self.rpc_task_status(params).await,
            "task.input" => self.rpc_task_input(params).await,
            "task.kill" => self.rpc_task_kill(params).await,
            "project.create" => self.rpc_project_create(params).await,
            "project.list" => self.rpc_project_list(params).await,
            "project.get" => self.rpc_project_get(params).await,
            "project.update" => self.rpc_project_update(params).await,
            "project.delete" => self.rpc_project_delete(params).await,
            "project.resolve_slug" => self.rpc_project_resolve_slug(params).await,
            "user_agent.init" => self.rpc_user_agent_init(params).await,
            "user_agent.status" => self.rpc_user_agent_status(params).await,
            "user_agent.migrate" => Box::pin(self.rpc_user_agent_migrate(params)).await,
            "user_agent.prompt" => Box::pin(self.rpc_user_agent_prompt(params)).await,
            "user_agent.fence" => self.rpc_user_agent_fence(params).await,
            "user_agent.backup.export" => self.rpc_user_agent_backup_export(params).await,
            "user_agent.backup.apply" => self.rpc_user_agent_backup_apply(params).await,
            "cos.list" => self.rpc_cos_list(params).await,
            "cos.enable" => self.rpc_cos_enable(params).await,
            "cos.disable" => self.rpc_cos_disable(params).await,
            "cos.status" => self.rpc_cos_status(params).await,
            "cos.digest" => self.rpc_cos_digest(params).await,
            "cos.prompt" => Box::pin(self.rpc_cos_prompt(params)).await,
            "cos.migrate" => Box::pin(self.rpc_cos_migrate(params)).await,
            "cos.fence" => self.rpc_cos_fence(params).await,
            "cos.backup.export" => self.rpc_cos_backup_export(params).await,
            "cos.backup.apply" => self.rpc_cos_backup_apply(params).await,
            "mcp.servers" => self.rpc_mcp_servers(params).await,
            "mcp.tools" => self.rpc_mcp_tools(params).await,
            "mcp.call" => self.rpc_mcp_call(params).await,
            "mcp.restart" => self.rpc_mcp_restart(params).await,
            "compute.providers" => self.rpc_compute_providers(params).await,
            "compute.provision" => self.rpc_compute_provision(params).await,
            "compute.list" => self.rpc_compute_list(params).await,
            "compute.status" => self.rpc_compute_status(params).await,
            "compute.destroy" => self.rpc_compute_destroy(params).await,
            "telemetry.sessions" => self.rpc_telemetry_sessions(params).await,
            "telemetry.reflections" => self.rpc_telemetry_reflections(params).await,
            "telemetry.record_reflection" => {
                Box::pin(self.rpc_telemetry_record_reflection(params)).await
            }
            "telemetry.synthesize" => self.rpc_telemetry_synthesize(params).await,
            "telemetry.mark_resolved" => self.rpc_telemetry_mark_resolved(params).await,
            "telemetry.verify_outcomes" => self.rpc_telemetry_verify_outcomes(params).await,
            "telemetry.schedule_synthesis" => self.rpc_telemetry_schedule_synthesis(params).await,
            "telemetry.status" => self.rpc_telemetry_status(params).await,
            "telemetry.calibrate" => self.rpc_telemetry_calibrate(params).await,
            other => Err(RpcError::new(
                RpcError::METHOD_NOT_FOUND,
                format!("unknown RPC method '{other}'"),
            )),
        }
    }

    async fn dispatch_coordination_rpc(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        match method {
            "swarm.create" => Box::pin(self.rpc_swarm_create(params)).await,
            "swarm.list" => self.rpc_swarm_list(params).await,
            "swarm.status" => self.rpc_swarm_status(params).await,
            "swarm.tree" => self.rpc_swarm_tree(params).await,
            "swarm.add" => Box::pin(self.rpc_swarm_add(params)).await,
            "swarm.spawn" => Box::pin(self.rpc_swarm_spawn(params)).await,
            "swarm.model" | "swarm.set_model" => self.rpc_swarm_model(params).await,
            "swarm.kill" => Box::pin(self.rpc_swarm_kill(params)).await,
            "swarm.archive" => self.rpc_swarm_archive(params).await,
            "swarm.sync.configure" => self.rpc_swarm_sync_configure(params).await,
            "swarm.sync.push" => Box::pin(self.rpc_swarm_sync_push(params)).await,
            "swarm.sync.pull" => Box::pin(self.rpc_swarm_sync_pull(params)).await,
            "swarm.sync.status" => self.rpc_swarm_sync_status(params).await,
            "board.post" => Box::pin(self.rpc_board_post_v2(params)).await,
            "board.tail" => self.rpc_board_tail(params).await,
            "board.list" => self.rpc_board_list(params).await,
            "board.resolve" => Box::pin(self.rpc_board_resolve(params)).await,
            "board.threads" => self.rpc_board_threads(params).await,
            "card.ask" => Box::pin(self.rpc_card_ask(params)).await,
            "card.post" => Box::pin(self.rpc_card_post(params)).await,
            "card.respond" => Box::pin(self.rpc_card_respond(caller, params)).await,
            "card.resolve" => Box::pin(self.rpc_card_resolve(params)).await,
            "card.cancel" => Box::pin(self.rpc_card_cancel(params)).await,
            "card.triage" => {
                if params.get("swarm_id").and_then(Value::as_str).is_some()
                    || params.get("scope_id").and_then(Value::as_str).is_some()
                {
                    Box::pin(self.rpc_card_triage(params)).await
                } else if params
                    .get("recommendation")
                    .and_then(Value::as_str)
                    .is_some()
                {
                    // Route advisory recommendation to swarm/scope board if card exists there,
                    // otherwise fall back to `rpc_inbox_triage` (e.g. ApprovalStore-backed cards).
                    let card_id = params
                        .get("card_id")
                        .or_else(|| params.get("item_id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let (bare_id, inferred_scope) =
                        crate::card_rpc::parse_qualified_card_id(card_id);
                    let on_local_board = inferred_scope.is_some()
                        || (!bare_id.is_empty()
                            && self.find_local_scope_for_card(&bare_id).await.is_ok());
                    if on_local_board {
                        Box::pin(self.rpc_card_triage(params)).await
                    } else {
                        Box::pin(self.rpc_inbox_triage(params)).await
                    }
                } else {
                    Box::pin(self.rpc_inbox_triage(params)).await
                }
            }
            "card.list" => self.rpc_card_list(params).await,
            "card.show" | "card.get" => self.rpc_card_show(params).await,
            "schedule.create" => self.rpc_schedule_create(params).await,
            "schedule.list" => self.rpc_schedule_list(params).await,
            "schedule.cancel" => self.rpc_schedule_cancel(params).await,
            other => Err(RpcError::new(
                RpcError::METHOD_NOT_FOUND,
                format!("unknown RPC method '{other}'"),
            )),
        }
    }

    async fn dispatch_transport_rpc(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        match method {
            "transfer.begin" => self.rpc_transfer_begin(params).await,
            "transfer.chunk" => self.rpc_transfer_chunk(params).await,
            "transfer.get" => self.rpc_transfer_get(params).await,
            "transfer.abort" => self.rpc_transfer_abort(params).await,
            "git.bundle_apply" => Box::pin(self.rpc_git_bundle_apply(params)).await,
            "git.bundle_create" => self.rpc_git_bundle_create(params).await,
            "git.bundle_cleanup" => self.rpc_git_bundle_cleanup(params).await,
            "bus.id" => self.rpc_bus_id(params).await,
            "bus.cert.issue" => self.rpc_bus_cert_issue(params).await,
            "bus.cert.verify" => self.rpc_bus_cert_verify(params).await,
            "bus.rendezvous.announce" => self.rpc_bus_rendezvous_announce(params).await,
            "bus.rendezvous.discover" => self.rpc_bus_rendezvous_discover(params).await,
            "bus.rendezvous.post" => self.rpc_bus_rendezvous_post(params).await,
            "mesh.bus.id" => self.rpc_mesh_bus_id(params).await,
            "mesh.cert.issue" => self.rpc_mesh_cert_issue(params).await,
            "mesh.cert.verify" => self.rpc_mesh_cert_verify(params).await,
            "mesh.rendezvous.announce" => self.rpc_mesh_rendezvous_announce(params).await,
            "mesh.rendezvous.discover" => self.rpc_mesh_rendezvous_discover(params).await,
            "mesh.rendezvous.post" => self.rpc_mesh_rendezvous_post(params).await,
            // Tracked deprecated shim pending Wave 2C removal of `epsilon bus rendezvous poll`
            // (`crates/epsilon-cli/src/bus.rs:947`, `crates/epsilon-cli/tests/bus_cli_e2e.rs:1022`).
            "mesh.rendezvous.poll" => self.rpc_mesh_rendezvous_poll(params).await,
            "mesh.rendezvous.configure" => {
                Box::pin(self.rpc_mesh_rendezvous_configure(params)).await
            }
            "mesh.rendezvous.status" => self.rpc_mesh_rendezvous_status(params).await,
            "mesh.rendezvous.resolve_contact" => {
                Box::pin(self.rpc_mesh_rendezvous_resolve_contact(params)).await
            }
            "mesh.rendezvous.drain_notes" => {
                Box::pin(self.rpc_mesh_rendezvous_drain_notes(params)).await
            }
            "mesh.init" => self.rpc_mesh_init(params).await,
            "mesh.status" => self.rpc_mesh_status(params).await,
            "mesh.invite" => self.rpc_mesh_invite(params).await,
            "mesh.join" => self.rpc_mesh_join(params).await,
            "mesh.pair" => Box::pin(self.rpc_mesh_pair(params)).await,
            "mesh.pair.start" => Box::pin(self.rpc_mesh_pair_start(params)).await,
            "mesh.pair.status" => self.rpc_mesh_pair_status(params).await,
            "mesh.pair.confirm" => Box::pin(self.rpc_mesh_pair_confirm(params)).await,
            "mesh.pair.cancel" => self.rpc_mesh_pair_cancel(params).await,
            "mesh.pair.join" => Box::pin(self.rpc_mesh_pair_join(params)).await,
            "mesh.relay.get" => self.rpc_mesh_relay_get(params).await,
            "mesh.relay.set" => Box::pin(self.rpc_mesh_relay_set(params)).await,
            "mesh.relay.clear" => Box::pin(self.rpc_mesh_relay_clear(params)).await,
            "mesh.list" => self.rpc_mesh_list(params).await,
            "mesh.revoke" => self.rpc_mesh_revoke(params).await,
            "mesh.ca.export" => self.rpc_mesh_ca_export(params).await,
            "mesh.gateway.proxy" => Box::pin(self.rpc_mesh_gateway_proxy(params)).await,
            "mesh.gateway.snapshot" => Box::pin(self.rpc_mesh_gateway_snapshot(params)).await,
            "mesh.budget.summary" => self.rpc_mesh_budget_summary(params).await,
            "mesh.node.summary" => Box::pin(self.rpc_mesh_node_summary(params)).await,
            other => Err(RpcError::new(
                RpcError::METHOD_NOT_FOUND,
                format!("unknown RPC method '{other}'"),
            )),
        }
    }

    async fn dispatch_governance_view_rpc(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        match method {
            "policy.get" => self.rpc_policy_get(params).await,
            "policy.set" => self.rpc_policy_set(params).await,
            "inbox.list" => Box::pin(self.rpc_inbox_list_rpc(params)).await,
            "inbox.triage" => Box::pin(self.rpc_inbox_triage(params)).await,
            "inbox.respond" => Box::pin(self.rpc_inbox_respond(caller, params)).await,
            "inbox.approve" => Box::pin(self.rpc_inbox_approve(caller, params)).await,
            "inbox.approve_signed" => {
                if let RpcCallerContext::MeshPeer(peer) = caller
                    && self.is_browser_bound_peer(&peer.auth_node.peer_id).await?
                {
                    return Err(mesh_rpc_error(
                        epsilon_proto::MeshErrorKind::AuthDenied,
                        format!(
                            "browser peer '{}' must decide approvals via 'card.respond' with a mandatory WebAuthn UV=1 hardware assertion",
                            peer.auth_node.peer_id
                        ),
                    ));
                }
                Box::pin(self.rpc_inbox_approve_signed(params)).await
            }
            "inbox.pairing_uri" => self.rpc_inbox_pairing_uri(params).await,
            "inbox.deny" => Box::pin(self.rpc_inbox_deny(caller, params)).await,
            other => Err(RpcError::new(
                RpcError::METHOD_NOT_FOUND,
                format!("unknown RPC method '{other}'"),
            )),
        }
    }

    /// Gracefully flush pending drain state (if draining) and shut down all daemon-owned MCP pools.
    pub async fn shutdown(&self) {
        self.drain_notify.notify_waiters();
        if self.is_draining() {
            // F2-C7 (`#7 §4.1 #3`): NEVER overwrite a Phase-3-written `drain_revive.json` with a
            // partial inbox-only manifest! Only merge/write if Phase 3 did not write yet OR if
            // post-Phase-3 buffered task exits added new inbox items.
            if self.drain.has_completed_phase3() {
                let current = self.collect_drain_revive_entries().await;
                let phase3_entries = self.drain.last_phase3_entries_snapshot();
                let current_work_total: usize = current.iter().map(|e| e.pending_work.len()).sum();
                let phase3_work_total: usize =
                    phase3_entries.iter().map(|e| e.pending_work.len()).sum();
                if current_work_total > phase3_work_total
                    && let Err(err) = self.write_drain_revive_manifest(&current)
                {
                    warn!("failed to flush merged drain revive manifest during shutdown: {err}");
                }
            } else {
                let entries = self.collect_drain_revive_entries().await;
                if let Err(err) = self.write_drain_revive_manifest(&entries) {
                    warn!("failed to flush final drain revive manifest during shutdown: {err}");
                }
            }
        }
        if let Some(os_runner) = &self.os_process {
            os_runner.terminate_all_active_tasks_on_shutdown().await;
        }
        let global_pool = self.global_mcp_pool.lock().await.take();
        if let Some(pool) = global_pool {
            pool.shutdown().await;
        }
        let pools: Vec<Arc<McpPool>> = {
            let mut guard = self.workspace_mcp_pools.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for pool in pools {
            pool.shutdown().await;
        }
        self.shutdown_relay_tunnels().await;
        self.shutdown_rendezvous_service().await;
        self.shutdown_iroh_inbound_supervisor().await;
        self.shutdown_sync_supervisors().await;
        let transport = self.iroh_transport.lock().await.take();
        if let Some(transport) = transport
            && let Err(err) = transport.shutdown().await
        {
            warn!("failed to shut down live iroh bus transport cleanly: {err}");
        }
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    fn agent_deps(&self) -> AgentRuntimeDeps {
        AgentRuntimeDeps {
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
            fs: Arc::clone(&self.fs),
            process: Arc::clone(&self.process),
            model: Arc::clone(&self.model),
        }
    }

    fn session_path_for(&self, project_key: &str, session_id: &SessionId) -> String {
        let safe_id = sanitize_id_component(session_id.as_str());
        join_posix_path(
            &join_posix_path(
                self.config.sessions_dir.to_string_lossy().as_ref(),
                project_key,
            ),
            &format!("{safe_id}.jsonl"),
        )
    }

    pub(super) fn workspace_matches_repo(norm_workspace: &str, repo_path: &str) -> bool {
        if repo_path.trim().is_empty() {
            return false;
        }
        let repo = normalize_posix_path(repo_path);
        norm_workspace == repo
            || (repo == "/" && norm_workspace.starts_with('/'))
            || norm_workspace
                .strip_prefix(&repo)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn workspace_mcp_lock(&self, norm_workspace: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .workspace_mcp_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            locks
                .entry(norm_workspace.to_owned())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    pub(super) async fn invalidate_workspace_mcp_pools_for_repo(&self, repo_path: &str) {
        let mut keys = BTreeSet::new();
        {
            let pools = self.workspace_mcp_pools.lock().await;
            for key in pools.keys() {
                if Self::workspace_matches_repo(key, repo_path) {
                    keys.insert(key.clone());
                }
            }
        }
        {
            let locks = self
                .workspace_mcp_locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for key in locks.keys() {
                if Self::workspace_matches_repo(key, repo_path) {
                    keys.insert(key.clone());
                }
            }
        }

        for key in keys {
            let ws_lock = self.workspace_mcp_lock(&key);
            let _ws_guard = ws_lock.lock().await;
            let removed = self.workspace_mcp_pools.lock().await.remove(&key);
            if let Some(pool) = removed {
                pool.shutdown().await;
            }
        }
    }

    pub(super) fn project_cos_workspace_dir(&self, slug: &ProjectSlug) -> String {
        let home_str = normalize_posix_path(self.config.home_dir.to_string_lossy().as_ref());
        join_posix_path(
            &join_posix_path(&join_posix_path(&home_str, "projects"), slug.as_str()),
            "cos",
        )
    }

    pub(super) async fn invalidate_workspace_mcp_pools_for_project(
        &self,
        slug: &ProjectSlug,
        repo_path: &str,
    ) {
        self.invalidate_workspace_mcp_pools_for_repo(repo_path)
            .await;
        let cos_dir = self.project_cos_workspace_dir(slug);
        self.invalidate_workspace_mcp_pools_for_repo(&cos_dir).await;
        // Also invalidate any active swarm worktree pools belonging to this project (e.g.,
        // `<parent>/.epsilon-worktrees/<repo>/<worker>` outside `repo_path`).
        let swarm_arcs: Vec<_> = self.swarms.lock().await.values().cloned().collect();
        let mut worktree_paths: Vec<String> = Vec::new();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.project.as_ref() == Some(slug) {
                for member in roster.members.values() {
                    if !member.workspace_path.trim().is_empty() {
                        worktree_paths.push(member.workspace_path.clone());
                    }
                }
            }
        }
        for wt_path in worktree_paths {
            self.invalidate_workspace_mcp_pools_for_repo(&wt_path).await;
        }
    }

    /// Resolve the registered [`ProjectRecord`] owning `norm_workspace`, matching:
    /// 1. Isolated project CoS workspaces `<home>/projects/<slug>/cos` (and descendants),
    /// 2. Active swarm member worktrees (`.epsilon-worktrees/...` or custom worktree roots)
    ///    bound to `roster.project`, and
    /// 3. Registered project `repo_path` (or Area `<home>/projects/<slug>/workspace`) by longest
    ///    prefix match.
    async fn resolve_workspace_project(&self, norm_workspace: &str) -> Option<ProjectRecord> {
        let projects = self.project_store.lock().await.list().await.ok()?;
        // 1. Direct match against `<home>/projects/<slug>/cos` so Sealed Project CoS workspaces
        //    always enforce `effective_inherit_global_mcp()`.
        for proj in &projects {
            let cos_dir = self.project_cos_workspace_dir(&proj.slug);
            if Self::workspace_matches_repo(norm_workspace, &cos_dir) {
                return Some(proj.clone());
            }
        }
        // 2. Active swarm member worktree match (worktrees live outside `proj.repo_path`, e.g.,
        //    `<parent>/.epsilon-worktrees/<repo>/<worker>`).
        let swarm_arcs: Vec<_> = self.swarms.lock().await.values().cloned().collect();
        let mut best_swarm_match: Option<(usize, ProjectSlug)> = None;
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            let Some(ref proj_slug) = roster.project else {
                continue;
            };
            for member in roster.members.values() {
                if !member.workspace_path.trim().is_empty()
                    && Self::workspace_matches_repo(norm_workspace, &member.workspace_path)
                {
                    let len = normalize_posix_path(&member.workspace_path).len();
                    if best_swarm_match
                        .as_ref()
                        .is_none_or(|(best_len, _)| len > *best_len)
                    {
                        best_swarm_match = Some((len, proj_slug.clone()));
                    }
                }
            }
        }
        if let Some((_, matched_slug)) = best_swarm_match
            && let Some(proj) = projects.iter().find(|p| p.slug == matched_slug)
        {
            return Some(proj.clone());
        }
        // 3. Longest ancestor `repo_path` match.
        projects
            .into_iter()
            .filter(|p| Self::workspace_matches_repo(norm_workspace, &p.repo_path))
            .max_by_key(|p| normalize_posix_path(&p.repo_path).len())
    }

    async fn resolve_workspace_mcp_config_path(
        &self,
        norm_workspace: &str,
        matched_project: Option<&ProjectRecord>,
    ) -> CoreResult<std::path::PathBuf> {
        // 1. Check registered ProjectRecord matching this workspace (including `<home>/projects/<slug>/cos`).
        if let Some(proj) = matched_project
            && let Some(raw_mcp) = proj.mcp_config_path.as_deref()
        {
            let trimmed = raw_mcp.trim();
            if !trimmed.is_empty() {
                let p = std::path::Path::new(trimmed);
                if p.is_absolute() {
                    return Ok(p.to_path_buf());
                }
                let rel = epsilon_core::validate_repo_rel_path(trimmed, "mcp_config_path")?;
                return verify_repo_relative_path_contained(
                    std::path::Path::new(&proj.repo_path),
                    &rel,
                    "mcp_config_path",
                    false,
                );
            }
        }

        // 2. Check `<workspace>/epsilon.toml` `[mcp].config_path` (fail-closed on symlink escape,
        //    schema errors, secret leaks, or path traversal).
        let ws_path = std::path::Path::new(norm_workspace);
        verify_repo_relative_path_contained(
            ws_path,
            epsilon_core::PROJECT_CONFIG_FILENAME,
            epsilon_core::PROJECT_CONFIG_FILENAME,
            true,
        )?;
        let eff =
            epsilon_core::load_effective_project_config(self.fs.as_ref(), norm_workspace).await?;
        if let Some(rel) = eff.mcp_config_path {
            return verify_repo_relative_path_contained(ws_path, &rel, "mcp.config_path", false);
        }

        // 3. Default `.epsilon/mcp.json` fallback.
        Ok(McpConfig::project_path(norm_workspace))
    }

    async fn mcp_client_for(&self, workspace_path: Option<&str>) -> CoreResult<Arc<dyn McpClient>> {
        if let Some(client) = &self.injected_mcp {
            return Ok(Arc::clone(client));
        }

        if let Some(ws) = workspace_path.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = normalize_posix_path(ws);
            if let Some(existing) = self.workspace_mcp_pools.lock().await.get(&norm).cloned() {
                let dyn_client: Arc<dyn McpClient> = existing;
                return Ok(dyn_client);
            }
            let ws_lock = self.workspace_mcp_lock(&norm);
            let _ws_guard = ws_lock.lock().await;
            if let Some(existing) = self.workspace_mcp_pools.lock().await.get(&norm).cloned() {
                let dyn_client: Arc<dyn McpClient> = existing;
                return Ok(dyn_client);
            }
            let matched_project = self.resolve_workspace_project(&norm).await;
            let inherit_global = match matched_project.as_ref() {
                Some(proj) => {
                    if self.is_project_sealed(&proj.slug).await {
                        proj.inherit_global_mcp.unwrap_or(false)
                    } else {
                        proj.effective_inherit_global_mcp()
                    }
                }
                None => true,
            };
            let global_path =
                inherit_global.then(|| self.config.global_config_dir.join("mcp.json"));
            let project_path = self
                .resolve_workspace_mcp_config_path(&norm, matched_project.as_ref())
                .await?;
            let cfg =
                McpConfig::load_merged_async(global_path.as_deref(), Some(project_path.as_path()))
                    .await?;
            let pool = Arc::new(McpPool::from_config_for_workspace(
                cfg,
                std::path::PathBuf::from(&norm),
            ));
            self.workspace_mcp_pools
                .lock()
                .await
                .insert(norm, Arc::clone(&pool));
            let dyn_client: Arc<dyn McpClient> = pool;
            return Ok(dyn_client);
        }

        let pool = self
            .global_mcp_pool
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| Arc::new(McpPool::new()));
        let dyn_client: Arc<dyn McpClient> = pool;
        Ok(dyn_client)
    }

    pub(super) async fn restart_mcp_server(
        &self,
        workspace_path: Option<&str>,
        server: &str,
    ) -> CoreResult<McpServerInfo> {
        if let Some(client) = &self.injected_mcp {
            return client.restart_server(server).await;
        }

        if let Some(ws) = workspace_path.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = normalize_posix_path(ws);
            let ws_lock = self.workspace_mcp_lock(&norm);
            let new_pool = {
                let _ws_guard = ws_lock.lock().await;
                let matched_project = self.resolve_workspace_project(&norm).await;
                let inherit_global = match matched_project.as_ref() {
                    Some(proj) => {
                        if self.is_project_sealed(&proj.slug).await {
                            proj.inherit_global_mcp.unwrap_or(false)
                        } else {
                            proj.effective_inherit_global_mcp()
                        }
                    }
                    None => true,
                };
                let global_path =
                    inherit_global.then(|| self.config.global_config_dir.join("mcp.json"));
                let project_path = self
                    .resolve_workspace_mcp_config_path(&norm, matched_project.as_ref())
                    .await?;
                let new_cfg = McpConfig::load_merged_async(
                    global_path.as_deref(),
                    Some(project_path.as_path()),
                )
                .await?;
                let old_pool = self.workspace_mcp_pools.lock().await.get(&norm).cloned();
                let new_pool = match old_pool {
                    Some(old) => Arc::new(old.rebuild_with_config(new_cfg, Some(server)).await),
                    None => Arc::new(McpPool::from_config_for_workspace(
                        new_cfg,
                        std::path::PathBuf::from(&norm),
                    )),
                };
                self.workspace_mcp_pools
                    .lock()
                    .await
                    .insert(norm, Arc::clone(&new_pool));
                new_pool
            };
            return new_pool.restart_server(server).await;
        }

        let new_pool = {
            let _global_guard = self.global_mcp_reload_lock.lock().await;
            let global_path = self.config.global_config_dir.join("mcp.json");
            let new_cfg = McpConfig::load_merged_async(Some(global_path.as_path()), None).await?;
            let old_pool = self.global_mcp_pool.lock().await.clone();
            let new_pool = match old_pool {
                Some(old) => Arc::new(old.rebuild_with_config(new_cfg, Some(server)).await),
                None => Arc::new(McpPool::from_config(new_cfg)),
            };
            *self.global_mcp_pool.lock().await = Some(Arc::clone(&new_pool));
            new_pool
        };
        new_pool.restart_server(server).await
    }

    async fn flush_session_events(&self, record: &SessionRecord) {
        let (tx, rx) = oneshot::channel();
        if record.flush_events_tx.send(tx).is_ok() {
            let _ = rx.await;
        }
    }

    pub(crate) async fn flush_swarm_events(&self, swarm_id: &SwarmId) {
        let flusher = {
            let guard = self
                .swarm_event_flushers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.get(swarm_id).cloned()
        };
        if let Some(tx_chan) = flusher {
            let (tx, rx) = oneshot::channel();
            if tx_chan.send(tx).is_ok() {
                let _ = rx.await;
            }
        }
    }

    async fn flush_scope_events(&self, scope: &EventScope) {
        match scope {
            EventScope::Session(sid) => {
                let rec = self.sessions.lock().await.get(sid).cloned();
                if let Some(record) = rec {
                    self.flush_session_events(&record).await;
                }
            }
            EventScope::Swarm(swid) => {
                self.flush_swarm_events(swid).await;
            }
            EventScope::Scope(_) => {}
            EventScope::Global => {
                let recs: Vec<Arc<SessionRecord>> =
                    self.sessions.lock().await.values().cloned().collect();
                for rec in recs {
                    self.flush_session_events(&rec).await;
                }
                let swarm_ids: Vec<SwarmId> = self.swarms.lock().await.keys().cloned().collect();
                for swid in swarm_ids {
                    self.flush_swarm_events(&swid).await;
                }
            }
        }
    }

    pub(crate) fn mark_session_killed(&self, session_id: &SessionId) {
        self.killed_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session_id.clone());
        self.mark_session_provenance_terminal(session_id);
        self.revoke_caller_tokens_for_session(session_id);
    }

    /// Mint a 32-byte CSPRNG hex `EPSILON_CALLER_TOKEN` bound to `identity` (`#7 §3.2`, `F2-C4`).
    /// Only the SHA-256 hex digest is stored in `caller_tokens`.
    pub fn mint_caller_token(&self, identity: CallerIdentity) -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let mut raw_hex = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut raw_hex, "{b:02x}");
        }
        let hash = sha256_hex(raw_hex.as_bytes());
        self.caller_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(hash, identity);
        raw_hex
    }

    /// Verify a raw `EPSILON_CALLER_TOKEN` against the daemon-side token registry (`F2-C4`).
    pub fn authenticate_caller_token(&self, raw_token: &str) -> Option<CallerIdentity> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return None;
        }
        let hash = sha256_hex(trimmed.as_bytes());
        self.caller_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&hash)
            .cloned()
    }

    /// Revoke all caller tokens associated with `session_id` (on session kill/stop).
    pub fn revoke_caller_tokens_for_session(&self, session_id: &SessionId) {
        self.caller_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, id| &id.session_id != session_id);
    }

    /// Extract optional `"caller_token"` from an RPC param map and resolve [`CallerKind`]
    /// fail-closed (`#7 §3.2`, `F2-C4`, cross-node CoS provenance).
    pub(crate) fn resolve_caller_kind(
        &self,
        map: &mut serde_json::Map<String, Value>,
    ) -> Result<CallerKind, RpcError> {
        if map.contains_key(MESH_COS_PROVENANCE_PARAM_KEY) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "unexpected unverified '{MESH_COS_PROVENANCE_PARAM_KEY}' reached RPC handler (PR-08 fail-closed)"
                ),
            ));
        }
        if let Some(remote) = current_verified_mesh_cos_caller() {
            if let Some(val) = map.remove("caller_token")
                && !val.is_null()
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    "cannot combine remote mesh CoS provenance with local 'caller_token' (PR-08 fail-closed)",
                ));
            }
            return Ok(CallerKind::Agent(remote.identity));
        }
        let Some(val) = map.remove("caller_token") else {
            return Ok(CallerKind::HumanOperator);
        };
        if val.is_null() {
            return Ok(CallerKind::HumanOperator);
        }
        let Some(raw) = val.as_str() else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid 'caller_token': expected string",
            ));
        };
        match self.authenticate_caller_token(raw) {
            Some(identity) => Ok(CallerKind::Agent(identity)),
            None => Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid or expired 'caller_token' (F2-C4 fail-closed)",
            )),
        }
    }

    /// Resolve authoritative server-side [`CausalProvenance`] for `session_id` across
    /// `reflection_tracker` and `scope_store` (`#7 §3.2`, `F2-C4`).
    pub async fn resolve_authoritative_provenance(
        &self,
        session_id: &SessionId,
    ) -> Option<CausalProvenance> {
        if let Some(prov) = self
            .reflection_tracker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry()
            .get(session_id)
            .cloned()
        {
            return Some(prov);
        }
        let scopes = self.scope_store.lock().await;
        if let Some(prov) = scopes.agent_provenance(session_id.as_str()) {
            return Some(prov.clone());
        }
        if let Some(agent) = scopes.get_agent_by_session(session_id)
            && let Some(prov) = scopes.agent_provenance(&agent.agent_id)
        {
            return Some(prov.clone());
        }
        None
    }

    /// Register child provenance in the daemon's in-memory registry (used for high-throughput
    /// lifecycle tracking and tests; call `register_and_persist_session_provenance` to flush to disk).
    pub fn register_child_provenance_in_memory(
        &self,
        parent_session_id: &SessionId,
        child_session_id: SessionId,
        child_trigger_id: &str,
        client_requested_no_recurse: bool,
    ) -> CausalProvenance {
        self.reflection_tracker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry_mut()
            .register_child_from_parent(
                parent_session_id,
                child_session_id,
                child_trigger_id,
                client_requested_no_recurse,
            )
    }

    /// Move a terminal (`Stopped` / `Killed`) session out of `active_sessions` into the bounded
    /// `archived_terminal_sessions` provenance archive (`#7 §3.2`, `F2-C4`).
    pub fn mark_session_provenance_terminal(&self, session_id: &SessionId) {
        self.reflection_tracker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry_mut()
            .mark_session_terminal(session_id);
    }

    /// Read a snapshot of the daemon's server-side [`CausalProvenanceRegistry`] (for tests &
    /// diagnostics).
    pub fn provenance_registry_snapshot(&self) -> epsilon_core::CausalProvenanceRegistry {
        self.reflection_tracker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry()
            .clone()
    }

    pub fn set_session_disposition(&self, session_id: &SessionId, disposition: AgentDisposition) {
        if disposition.is_terminal() {
            self.mark_session_provenance_terminal(session_id);
        }
        self.session_dispositions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(session_id.clone(), disposition);
    }

    pub fn session_disposition(&self, session_id: &SessionId) -> Option<AgentDisposition> {
        self.session_dispositions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(session_id)
            .cloned()
    }

    pub fn set_recovery_budget_config(&self, cfg: ScopeRecoveryBudgetConfig) {
        *self
            .recovery_budget_config
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = cfg;
    }

    pub fn set_non_human_wait_timeout_policy(&self, policy: NonHumanWaitTimeoutPolicy) {
        *self
            .non_human_wait_timeout_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = policy;
    }

    pub fn non_human_wait_timeout_policy(&self) -> NonHumanWaitTimeoutPolicy {
        *self
            .non_human_wait_timeout_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    pub fn check_and_record_scope_spawn_budget(
        &self,
        scope_id: &ScopeId,
        root_trigger_id: &str,
    ) -> CoreResult<()> {
        self.check_and_record_scope_spawn_budget_n(scope_id, 1, root_trigger_id)
    }

    pub fn check_and_record_scope_spawn_budget_n(
        &self,
        scope_id: &ScopeId,
        count: usize,
        root_trigger_id: &str,
    ) -> CoreResult<()> {
        let cfg = *self
            .recovery_budget_config
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now_ms = self.clock.now_ms();
        let mut budgets = self
            .scope_recovery_budgets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        budgets
            .entry(scope_id.clone())
            .or_default()
            .check_and_record_spawns(count, now_ms, &cfg, root_trigger_id)
    }

    pub fn check_and_record_scope_recovery_budget(
        &self,
        scope_id: &ScopeId,
        child_name: &str,
        fault_class: FaultClass,
        root_trigger_id: &str,
    ) -> CoreResult<()> {
        let cfg = *self
            .recovery_budget_config
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now_ms = self.clock.now_ms();
        let mut budgets = self
            .scope_recovery_budgets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        budgets
            .entry(scope_id.clone())
            .or_default()
            .check_and_record_recovery(child_name, fault_class, now_ms, &cfg, root_trigger_id)
    }

    pub fn active_barriers_snapshot(&self) -> BTreeMap<String, ArmedBarrierRecord> {
        self.active_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn active_barriers_mutex(&self) -> &StdMutex<BTreeMap<String, ArmedBarrierRecord>> {
        &self.active_barriers
    }

    pub(crate) fn resume_suspended_barrier(&self, subscription_id: &str) -> bool {
        let mut guard = self
            .active_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(record) = guard.get_mut(subscription_id)
            && matches!(record.status, BarrierStatus::SuspendedBySteer { .. })
        {
            record.status = BarrierStatus::Armed;
            return true;
        }
        false
    }

    pub(crate) fn disarm_barrier(
        &self,
        subscription_id: &str,
        reason: epsilon_core::DisarmReason,
    ) -> bool {
        let mut guard = self
            .active_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(record) = guard.get_mut(subscription_id) {
            record.status = BarrierStatus::Disarmed { reason };
            return true;
        }
        false
    }

    /// Disarm every armed/suspended barrier subscription owned by `session_id` (`#7 §4.3 #4`,
    /// `INV-W2`). Returns the number of subscriptions disarmed.
    pub(crate) fn disarm_barriers_for_session(
        &self,
        session_id: &SessionId,
        reason: epsilon_core::DisarmReason,
    ) -> usize {
        let mut guard = self
            .active_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut count = 0usize;
        for record in guard.values_mut() {
            if &record.owner_session_id == session_id
                && !matches!(record.status, BarrierStatus::Disarmed { .. })
            {
                record.status = BarrierStatus::Disarmed { reason };
                count += 1;
            }
        }
        count
    }

    /// Transition all armed one-shot barriers owned by `session_id` to
    /// `BarrierStatus::SuspendedBySteer` (`#7 §1.4` T12, `F2-H2`), returning `(sub_id, remaining_branches)`.
    pub(crate) fn suspend_barriers_for_steer(
        &self,
        session_id: &SessionId,
        now_ms: u64,
    ) -> Vec<(String, Vec<String>)> {
        let mut guard = self
            .active_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut suspended = Vec::new();
        for record in guard.values_mut() {
            if &record.owner_session_id == session_id && record.once && record.status.is_armed() {
                let latched_snapshot = record
                    .latches
                    .iter()
                    .filter_map(|(k, v)| v.outcome().map(|o| (k.clone(), o.clone())))
                    .collect();
                let remaining: Vec<String> = record
                    .predicate
                    .branches()
                    .iter()
                    .filter(|b| !record.latches.get(*b).is_some_and(BranchLatch::is_settled))
                    .map(BranchKey::canonical_label)
                    .collect();
                record.status = BarrierStatus::SuspendedBySteer {
                    suspended_at_ms: now_ms,
                    latched_snapshot,
                };
                suspended.push((record.subscription_id.clone(), remaining));
            }
        }
        suspended
    }

    pub fn provider_circuit_breaker(&self) -> &StdMutex<ProviderCircuitBreaker> {
        &self.provider_circuit_breaker
    }

    pub(crate) fn cleanup_session_tmp(&self, session_id: &SessionId) {
        if let Some(os_process) = &self.os_process {
            os_process.cleanup_session_tmp(session_id);
        }
    }

    fn is_session_killed(&self, session_id: &SessionId) -> bool {
        self.killed_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(session_id)
    }

    fn record_task(&self, info: TaskInfo) {
        let mut guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(info.id.clone(), info);
    }
}

/// Deterministic 64-bit FNV-1a hash formatted as 16 lowercase hex chars for per-project session
/// directories (`~/.epsilon/sessions/<project-hash>/<session-id>.jsonl`).
pub fn project_key_for_workspace(workspace_path: &str) -> String {
    let norm = normalize_posix_path(workspace_path);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in norm.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn clone_core_error(err: &CoreError) -> CoreError {
    match err {
        CoreError::UnknownTool(s) => CoreError::UnknownTool(s.clone()),
        CoreError::InvalidToolArguments { tool, message } => CoreError::InvalidToolArguments {
            tool: *tool,
            message: message.clone(),
        },
        CoreError::InvalidEntry(s) => CoreError::InvalidEntry(s.clone()),
        CoreError::EntryNotFound(id) => CoreError::EntryNotFound(id.clone()),
        CoreError::DuplicateEntry(id) => CoreError::DuplicateEntry(id.clone()),
        CoreError::CorruptSessionLog { line, message } => CoreError::CorruptSessionLog {
            line: *line,
            message: message.clone(),
        },
        CoreError::NotFound(s) => CoreError::NotFound(s.clone()),
        CoreError::Io(s) => CoreError::Io(s.clone()),
        CoreError::Process(s) => CoreError::Process(s.clone()),
        CoreError::Model(s) => CoreError::Model(s.clone()),
        CoreError::Workspace(s) => CoreError::Workspace(s.clone()),
        CoreError::DirtyWorkspace { path, reason } => CoreError::DirtyWorkspace {
            path: path.clone(),
            reason: reason.clone(),
        },
        CoreError::Mcp(s) => CoreError::Mcp(s.clone()),
        CoreError::InvalidState(s) => CoreError::InvalidState(s.clone()),
        CoreError::ComputeProviderUnavailable(s) => {
            CoreError::ComputeProviderUnavailable(s.clone())
        }
        CoreError::AuthRequired(s) => CoreError::AuthRequired(s.clone()),
        CoreError::Cancelled => CoreError::Cancelled,
    }
}

impl Drop for DaemonState {
    fn drop(&mut self) {
        let _ = self.stop_iroh_inbound_supervisor();
    }
}

fn sanitize_id_component(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "session".to_owned()
    } else {
        out
    }
}

/// Verify a repository-relative path stays strictly contained inside `repo_root`, rejecting
/// path traversal, escaping symlinks (on both the leaf and any existing ancestor directory),
/// and optionally rejecting leaf symlinks (e.g. for `epsilon.toml`).
pub(super) fn verify_repo_relative_path_contained(
    repo_root: &std::path::Path,
    rel: &str,
    label: &str,
    reject_leaf_symlink: bool,
) -> CoreResult<std::path::PathBuf> {
    let norm_rel = epsilon_core::validate_repo_rel_path(rel, label)?;
    let candidate = repo_root.join(&norm_rel);

    if let Ok(canon_repo) = std::fs::canonicalize(repo_root) {
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if reject_leaf_symlink && meta.file_type().is_symlink() {
                    return Err(CoreError::InvalidEntry(format!(
                        "refusing symlink '{}' for '{label}'",
                        candidate.display()
                    )));
                }
                let canon_target = std::fs::canonicalize(&candidate).map_err(|err| {
                    CoreError::InvalidEntry(format!(
                        "failed to resolve '{label}' path '{}': {err}",
                        candidate.display()
                    ))
                })?;
                if !canon_target.starts_with(&canon_repo) {
                    return Err(CoreError::InvalidEntry(format!(
                        "'{label}' path '{norm_rel}' escapes repository root '{}' via symlink",
                        canon_repo.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Walk existing ancestors down to `repo_root` so a symlinked parent dir escaping
                // the repository fails closed even before the target file exists.
                let mut ancestor = candidate.parent();
                while let Some(dir) = ancestor {
                    if dir == repo_root {
                        break;
                    }
                    if let Ok(canon_dir) = std::fs::canonicalize(dir) {
                        if !canon_dir.starts_with(&canon_repo) {
                            return Err(CoreError::InvalidEntry(format!(
                                "'{label}' parent directory '{}' escapes repository root '{}' via symlink",
                                dir.display(),
                                canon_repo.display()
                            )));
                        }
                        break;
                    }
                    ancestor = dir.parent();
                }
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to inspect '{label}' path '{}': {err}",
                    candidate.display()
                )));
            }
        }
    }

    Ok(candidate)
}

/// Validate caller-supplied `mcp_config_path` / `skills_paths` RPC parameters fail-closed.
///
/// - Rejects NUL and control characters everywhere.
/// - For absolute paths (`/...`), rejects `..` and `.` segments.
/// - For relative paths, enforces `validate_repo_rel_path` and (when `repo_root` exists on disk)
///   verifies symlink containment inside `repo_root`.
pub(super) fn validate_project_config_path_param(
    raw: &str,
    field: &str,
    repo_root: Option<&std::path::Path>,
) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path contains disallowed control or NUL characters"
        )));
    }
    if trimmed.starts_with('/') {
        for seg in trimmed.split('/') {
            if seg == ".." || seg == "." {
                return Err(CoreError::InvalidEntry(format!(
                    "'{field}' path '{trimmed}' contains disallowed segment '{seg}'"
                )));
            }
        }
        return Ok(trimmed.to_owned());
    }
    let norm = epsilon_core::validate_repo_rel_path(trimmed, field)?;
    if let Some(root) = repo_root {
        verify_repo_relative_path_contained(root, &norm, field, false)?;
    }
    Ok(norm)
}

async fn load_persisted_session_sandboxes(
    path: &std::path::Path,
    compute_registry: &epsilon_compute::ComputeRegistry,
    logs_dir: &std::path::Path,
    remote_task_exit_tx: mpsc::UnboundedSender<TaskInfo>,
) -> CoreResult<BTreeMap<SessionId, crate::compute_rpc::SessionSandboxEntry>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed inspecting persisted session sandbox bindings '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(CoreError::InvalidEntry(format!(
            "persisted session sandbox bindings '{}' must not be a symlink",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CoreError::InvalidEntry(format!(
                "persisted session sandbox bindings '{}' has insecure permissions {:04o}; expected 0600",
                path.display(),
                mode
            )));
        }
    }
    let raw = std::fs::read_to_string(path).map_err(|err| {
        CoreError::Io(format!(
            "failed reading persisted session sandbox bindings '{}': {err}",
            path.display()
        ))
    })?;
    let parsed: BTreeMap<String, epsilon_proto::SandboxHandle> = serde_json::from_str(&raw)
        .map_err(|err| {
            CoreError::InvalidEntry(format!(
                "malformed persisted session sandbox bindings '{}': {err}",
                path.display()
            ))
        })?;
    let mut restored = BTreeMap::new();
    for (sid_str, handle) in parsed {
        epsilon_core::validate_sandbox_handle(&handle, &handle.provider, None, None)?;
        let sid = SessionId::from(sid_str);
        // Verify live sandbox availability on startup (`BOX-09`): if the sandbox survived and is
        // Running, re-bind it with full logs_dir + exit callback; if missing or non-running, mark
        // `Unavailable` so `session.open` fails closed immediately instead of failing later on bash.
        let live_status = compute_registry
            .status(Some(&handle.provider), &handle.id)
            .await;
        let entry = match live_status {
            Ok(live_handle) if live_handle.state == epsilon_proto::SandboxState::Running => {
                let tx = remote_task_exit_tx.clone();
                let exit_cb: epsilon_compute::TaskExitCallback = Arc::new(move |task| {
                    let _ = tx.send(task);
                });
                match (
                    compute_registry.remote_runner_for_with_options(
                        &live_handle,
                        Some(logs_dir.to_path_buf()),
                        Some(exit_cb),
                    ),
                    compute_registry.remote_fs_for(&live_handle),
                ) {
                    (Ok(runner), Ok(workspace_fs)) => {
                        crate::compute_rpc::SessionSandboxEntry::Bound(
                            crate::compute_rpc::SandboxSessionBinding {
                                handle: live_handle,
                                runner,
                                workspace_fs,
                            },
                        )
                    }
                    (Err(err), _) | (_, Err(err)) => {
                        warn!(
                            session_id = %sid,
                            provider = %live_handle.provider,
                            sandbox_id = %live_handle.id,
                            "persisted sandbox transport unavailable after restart; session will fail closed: {err}"
                        );
                        crate::compute_rpc::SessionSandboxEntry::Unavailable {
                            handle: live_handle,
                            error: err.to_string(),
                        }
                    }
                }
            }
            Ok(live_handle) => {
                let msg = format!(
                    "sandbox '{}' is not running after restart (state: {:?})",
                    live_handle.id, live_handle.state
                );
                warn!(
                    session_id = %sid,
                    provider = %live_handle.provider,
                    sandbox_id = %live_handle.id,
                    "{msg}"
                );
                crate::compute_rpc::SessionSandboxEntry::Unavailable {
                    handle: live_handle,
                    error: msg,
                }
            }
            Err(err) => {
                warn!(
                    session_id = %sid,
                    provider = %handle.provider,
                    sandbox_id = %handle.id,
                    "persisted sandbox unavailable after restart; session will fail closed: {err}"
                );
                crate::compute_rpc::SessionSandboxEntry::Unavailable {
                    handle,
                    error: err.to_string(),
                }
            }
        };
        restored.insert(sid, entry);
    }
    Ok(restored)
}

fn persist_session_sandboxes_atomic(
    path: &std::path::Path,
    bindings: &BTreeMap<String, epsilon_proto::SandboxHandle>,
) -> CoreResult<()> {
    use std::io::Write as _;
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            CoreError::Io(format!(
                "failed creating directory '{}' for session sandbox bindings: {err}",
                parent.display()
            ))
        })?;
    }
    let payload = serde_json::to_string_pretty(bindings).map_err(|err| {
        CoreError::InvalidEntry(format!(
            "failed serializing session sandbox bindings: {err}"
        ))
    })?;
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|err| {
        CoreError::Io(format!(
            "failed creating temp session sandbox bindings '{}': {err}",
            tmp_path.display()
        ))
    })?;
    if let Err(err) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed writing temp session sandbox bindings '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);
    std::fs::rename(&tmp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_path);
        CoreError::Io(format!(
            "failed committing session sandbox bindings '{}': {err}",
            path.display()
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod project_config_containment_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn symlink_escape_and_traversal_on_repo_config_paths_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::fs::write(outside.join("evil.toml"), "schema_version = 1\n").expect("write evil");
        std::fs::write(outside.join("evil-mcp.json"), "{}").expect("write evil mcp");

        // 1. Leaf symlink on epsilon.toml fails closed.
        std::os::unix::fs::symlink(outside.join("evil.toml"), repo.join("epsilon.toml"))
            .expect("symlink epsilon.toml");
        let err = verify_repo_relative_path_contained(&repo, "epsilon.toml", "epsilon.toml", true)
            .expect_err("symlink epsilon.toml must fail closed");
        assert!(err.to_string().contains("symlink"), "err={err}");

        // 2. Symlinked mcp.json pointing outside repo fails closed.
        std::fs::create_dir_all(repo.join(".epsilon")).expect("mkdir .epsilon");
        std::os::unix::fs::symlink(
            outside.join("evil-mcp.json"),
            repo.join(".epsilon/mcp.json"),
        )
        .expect("symlink mcp.json");
        let err = verify_repo_relative_path_contained(
            &repo,
            ".epsilon/mcp.json",
            "mcp.config_path",
            false,
        )
        .expect_err("escaping mcp.json symlink must fail closed");
        assert!(err.to_string().contains("escapes"), "err={err}");

        // 3. Symlinked parent directory escaping repo fails closed even for nonexistent leaf.
        std::os::unix::fs::symlink(&outside, repo.join("escape-dir")).expect("symlink parent");
        let err = verify_repo_relative_path_contained(
            &repo,
            "escape-dir/future.json",
            "mcp.config_path",
            false,
        )
        .expect_err("escaping parent dir symlink must fail closed");
        assert!(err.to_string().contains("escapes"), "err={err}");

        // 4. RPC param validation rejects traversal and NUL bytes.
        assert!(
            validate_project_config_path_param("../escape.json", "mcp_config_path", Some(&repo))
                .is_err()
        );
        assert!(
            validate_project_config_path_param("skills\0bad", "skills_paths", Some(&repo)).is_err()
        );
        assert!(
            validate_project_config_path_param("/etc/../passwd", "mcp_config_path", Some(&repo))
                .is_err()
        );
        assert_eq!(
            validate_project_config_path_param("skills/custom", "skills_paths", Some(&repo))
                .expect("valid relative path"),
            "skills/custom"
        );
    }
}
