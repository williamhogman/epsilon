//! Multi-workspace daemon state, injectable seams, reactive supervisors, and fail-closed
//! JSON-RPC method dispatch (ADR 0005, ADR 0006, ADR 0007, PR-03..PR-09).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    AddWorkerRequest, AgentControlHandle, AgentLoop, AgentLoopConfig, AgentRuntimeDeps, Clock,
    CoreError, CoreResult, CreateProjectRequest, CreateSwarmConfig, DirtyStatus, DiscoveryConfig,
    FileTransferReceiver, McpClient, ModelClient, ProcessRunner, ProjectStore, QueuedSystemNotice,
    RngSource, SalvageReport, Scheduler, SchedulerTrigger, SessionTree, SwarmDeps, SwarmManager,
    SwarmPromptContext, SystemPromptInput, TurnRunSummary, UpdateProjectRequest, UserAgentStore,
    WakeUpDelivery, WakeUpMode, WorkspaceBackend, WorkspaceFs, WorkspaceHandle,
    build_system_prompt, build_user_agent_system_prompt, discover_context, encode_base64,
    join_posix_path, normalize_posix_path, sha256_hex, validate_project_slug,
    validate_transfer_rel_path,
};
use epsilon_gemini::{
    CreateCachedContentRequest, GeminiAuth, GeminiClient, WireContent, WirePart, WireTool,
};
use epsilon_mcp::{McpConfig, McpPool};
use epsilon_openai::OpenAiClient;
use epsilon_proto::{
    AssistantPart, BoardMessage, DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope,
    FileTransferChunk, FileTransferHeader, McpServerInfo, MemberState, ModelConfig, ProjectSlug,
    PromptMode, RpcError, RpcRequest, RpcResponse, ScheduleId, SessionEntry, SessionId,
    SessionState, SwarmId, SwarmRoster, SystemNoticeKind, TaskId, TaskInfo, TaskState,
    ThinkingLevel, TokenBudget, TokenUsage, UserAgentRecord, WorkspaceMode,
};
use epsilon_workspace::CompositeWorkspaceBackend;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::events::{DEFAULT_EVENT_RING_CAPACITY, EventHub, EventSubscription};
use crate::os_seams::{OsProcessRunner, OsWorkspaceFs, SystemClock, SystemRng};
use crate::provider::MultiProviderModelClient;
use crate::transfer::{
    ActiveTransfer, DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES,
    DEFAULT_TRANSFER_IDLE_TIMEOUT_MS, GIT_SYNC_STAGING_DIR, MAX_CONCURRENT_TRANSFERS,
    MAX_TRANSFER_CHUNK_BYTES, canonicalize_existing_workspace, cleanup_staging_bundle,
    ensure_git_repo, ensure_staging_dir, normalize_and_validate_git_branch,
    parse_single_bundle_head, precheck_transfer_upload_path, read_workspace_transfer_file, run_git,
    validate_git_ref, validate_git_sync_staging_rel_path, validate_transfer_id,
    write_transfer_file_atomic,
};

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

const DRAIN_REVIVE_SCHEMA_VERSION: u32 = 1;

/// Default number of most recent active-branch entries kept verbatim by manual lossless compaction.
pub const DEFAULT_COMPACT_KEEP_RECENT: usize = 16;

/// Default prompt-token threshold triggering between-turn lossless auto-compaction (`ADR 0004`).
pub const DEFAULT_AUTO_COMPACT_PROMPT_TOKENS: u64 = 350_000;

/// Default number of most recent active-branch entries kept verbatim by between-turn auto-compaction.
pub const DEFAULT_AUTO_COMPACT_KEEP_RECENT: usize = 24;

const MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES: usize = 6_000;

/// Domain JSON-RPC error codes (`-32000..-32099`, `PR-08`, `PR-09`).
pub mod error_codes {
    pub const NOT_FOUND: i32 = -32004;
    pub const DIRTY_WORKSPACE: i32 = -32009;
    pub const INVALID_STATE: i32 = -32010;
    pub const CORRUPT_LOG: i32 = -32011;
    pub const MCP_ERROR: i32 = -32012;
    pub const WORKSPACE_ERROR: i32 = -32013;
    pub const PROCESS_ERROR: i32 = -32014;
    pub const MODEL_ERROR: i32 = -32015;
    pub const IO_ERROR: i32 = -32016;
    pub const CANCELLED: i32 = -32017;
}

/// Configuration for the per-user Unix-socket daemon (`~/.epsilon/daemon.sock`, ADR 0005).
///
/// Supports both real OS defaults and full seam injection for deterministic end-to-end tests.
#[derive(Clone)]
pub struct DaemonConfig {
    pub home_dir: PathBuf,
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub sessions_dir: PathBuf,
    pub swarms_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub scheduler_path: PathBuf,
    pub global_config_dir: PathBuf,
    pub default_model: ModelConfig,
    pub event_ring_capacity: usize,
    pub scheduler_tick_ms: u64,
    pub max_file_upload_bytes: usize,
    pub max_transfer_bytes: u64,
    pub max_concurrent_transfers: usize,
    pub transfer_idle_timeout_ms: u64,
    pub auto_compact_prompt_tokens: Option<u64>,
    pub auto_compact_keep_recent: usize,
    pub model: Option<Arc<dyn ModelClient>>,
    pub gemini_client: Option<Arc<GeminiClient>>,
    pub openai_client: Option<Arc<OpenAiClient>>,
    pub workspace: Option<Arc<dyn WorkspaceBackend>>,
    pub mcp: Option<Arc<dyn McpClient>>,
    pub process: Option<Arc<dyn ProcessRunner>>,
    pub os_process: Option<Arc<OsProcessRunner>>,
    pub clock: Option<Arc<dyn Clock>>,
    pub rng: Option<Arc<dyn RngSource>>,
    pub fs: Option<Arc<dyn WorkspaceFs>>,
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("home_dir", &self.home_dir)
            .field("socket_path", &self.socket_path)
            .field("lock_path", &self.lock_path)
            .field("sessions_dir", &self.sessions_dir)
            .field("swarms_dir", &self.swarms_dir)
            .field("logs_dir", &self.logs_dir)
            .field("scheduler_path", &self.scheduler_path)
            .field("global_config_dir", &self.global_config_dir)
            .field("default_model", &self.default_model)
            .field("event_ring_capacity", &self.event_ring_capacity)
            .field("scheduler_tick_ms", &self.scheduler_tick_ms)
            .field("max_file_upload_bytes", &self.max_file_upload_bytes)
            .field("max_transfer_bytes", &self.max_transfer_bytes)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("transfer_idle_timeout_ms", &self.transfer_idle_timeout_ms)
            .field(
                "auto_compact_prompt_tokens",
                &self.auto_compact_prompt_tokens,
            )
            .field("auto_compact_keep_recent", &self.auto_compact_keep_recent)
            .finish_non_exhaustive()
    }
}

impl DaemonConfig {
    /// Resolve default per-user paths under `~/.epsilon` and `~/.config/epsilon` (`[D36]`).
    pub fn default_paths() -> Self {
        let user_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mut cfg = Self::for_home_dir(user_home.join(".epsilon"));
        cfg.global_config_dir = user_home.join(".config").join("epsilon");
        cfg
    }

    /// Build a self-contained daemon configuration rooted inside `home_dir` (ideal for tests
    /// or isolated VM instances).
    pub fn for_home_dir(home_dir: impl Into<PathBuf>) -> Self {
        let home_dir = home_dir.into();
        let socket_path = home_dir.join("daemon.sock");
        let lock_path = home_dir.join("daemon.pid");
        let sessions_dir = home_dir.join("sessions");
        let swarms_dir = home_dir.join("swarms");
        let logs_dir = home_dir.join("logs");
        let scheduler_path = home_dir.join("scheduler.json");
        let global_config_dir = home_dir.join("config");
        Self {
            home_dir,
            socket_path,
            lock_path,
            sessions_dir,
            swarms_dir,
            logs_dir,
            scheduler_path,
            global_config_dir,
            default_model: ModelConfig::new(DEFAULT_MODEL_NAME),
            event_ring_capacity: DEFAULT_EVENT_RING_CAPACITY,
            scheduler_tick_ms: DEFAULT_SCHEDULER_TICK_MS,
            max_file_upload_bytes: MAX_GEMINI_FILE_UPLOAD_BYTES,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            max_concurrent_transfers: MAX_CONCURRENT_TRANSFERS,
            transfer_idle_timeout_ms: DEFAULT_TRANSFER_IDLE_TIMEOUT_MS,
            auto_compact_prompt_tokens: Some(DEFAULT_AUTO_COMPACT_PROMPT_TOKENS),
            auto_compact_keep_recent: DEFAULT_AUTO_COMPACT_KEEP_RECENT,
            model: None,
            gemini_client: None,
            openai_client: None,
            workspace: None,
            mcp: None,
            process: None,
            os_process: None,
            clock: None,
            rng: None,
            fs: None,
        }
    }

    /// Return the daemon's primary state directory (`home_dir`).
    pub fn state_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn with_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.socket_path = path.into();
        self
    }

    pub fn with_global_config_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.global_config_dir = path.into();
        self
    }

    pub fn with_default_model(mut self, model: ModelConfig) -> Self {
        self.default_model = model;
        self
    }

    pub fn with_event_ring_capacity(mut self, capacity: usize) -> Self {
        self.event_ring_capacity = capacity;
        self
    }

    pub fn with_scheduler_tick_ms(mut self, tick_ms: u64) -> Self {
        self.scheduler_tick_ms = tick_ms;
        self
    }

    pub fn with_auto_compact_prompt_tokens(mut self, threshold: Option<u64>) -> Self {
        self.auto_compact_prompt_tokens = threshold;
        self
    }

    pub fn with_auto_compact_keep_recent(mut self, keep_recent: usize) -> Self {
        self.auto_compact_keep_recent = keep_recent;
        self
    }

    pub fn with_model(mut self, model: Arc<dyn ModelClient>) -> Self {
        self.model = Some(model);
        self
    }

    pub fn with_gemini_client(mut self, client: Arc<GeminiClient>) -> Self {
        self.gemini_client = Some(client);
        self
    }

    pub fn with_openai_client(mut self, client: Arc<OpenAiClient>) -> Self {
        self.openai_client = Some(client);
        self
    }

    pub fn with_max_file_upload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_upload_bytes = max_bytes;
        self
    }

    pub fn with_max_transfer_bytes(mut self, max_bytes: u64) -> Self {
        self.max_transfer_bytes = max_bytes;
        self
    }

    pub fn with_max_concurrent_transfers(mut self, max_concurrent: usize) -> Self {
        self.max_concurrent_transfers = max_concurrent;
        self
    }

    pub fn with_transfer_idle_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.transfer_idle_timeout_ms = timeout_ms;
        self
    }

    pub fn with_workspace(mut self, workspace: Arc<dyn WorkspaceBackend>) -> Self {
        self.workspace = Some(workspace);
        self
    }

    pub fn with_mcp(mut self, mcp: Arc<dyn McpClient>) -> Self {
        self.mcp = Some(mcp);
        self
    }

    pub fn with_process(mut self, process: Arc<dyn ProcessRunner>) -> Self {
        self.process = Some(process);
        self
    }

    pub fn with_os_process(mut self, runner: Arc<OsProcessRunner>) -> Self {
        self.os_process = Some(runner);
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn with_rng(mut self, rng: Arc<dyn RngSource>) -> Self {
        self.rng = Some(rng);
        self
    }

    pub fn with_fs(mut self, fs: Arc<dyn WorkspaceFs>) -> Self {
        self.fs = Some(fs);
        self
    }

    /// Validate daemon configuration fail-closed (`PR-08`).
    pub fn validate(&self) -> CoreResult<()> {
        if self.home_dir.as_os_str().is_empty() {
            return Err(CoreError::InvalidState(
                "daemon home_dir must not be empty".to_owned(),
            ));
        }
        if self.socket_path.as_os_str().is_empty() {
            return Err(CoreError::InvalidState(
                "daemon socket_path must not be empty".to_owned(),
            ));
        }
        if self.default_model.model.trim().is_empty() {
            return Err(CoreError::InvalidState(
                "daemon default_model must not be empty".to_owned(),
            ));
        }
        if self.event_ring_capacity == 0 {
            return Err(CoreError::InvalidState(
                "daemon event_ring_capacity must be >= 1".to_owned(),
            ));
        }
        if self.scheduler_tick_ms == 0 {
            return Err(CoreError::InvalidState(
                "daemon scheduler_tick_ms must be >= 1".to_owned(),
            ));
        }
        if self.max_file_upload_bytes == 0 {
            return Err(CoreError::InvalidState(
                "daemon max_file_upload_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_transfer_bytes == 0 {
            return Err(CoreError::InvalidState(
                "daemon max_transfer_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_concurrent_transfers == 0 {
            return Err(CoreError::InvalidState(
                "daemon max_concurrent_transfers must be >= 1".to_owned(),
            ));
        }
        if self.transfer_idle_timeout_ms == 0 {
            return Err(CoreError::InvalidState(
                "daemon transfer_idle_timeout_ms must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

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
}

/// One typed pending work item persisted in `drain_revive.json` across graceful daemon restart (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DrainReviveWork {
    Prompt {
        text: String,
        mode: PromptMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_epoch: Option<u64>,
    },
    Notice {
        notice_kind: SystemNoticeKind,
        source: String,
        body: String,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
    },
    SwarmMention {
        swarm_id: SwarmId,
        from: String,
        board_seq: u64,
        #[serde(default)]
        unread_messages: Vec<BoardMessage>,
    },
    TaskCompleted {
        task: TaskInfo,
    },
    Compact {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
        keep_recent: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focus: Option<String>,
    },
    RunExistingHead,
}

/// Per-session queued work entry recorded by `daemon.drain` for startup auto-revival (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainReviveEntry {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default)]
    pub queued_prompts: Vec<String>,
    #[serde(default)]
    pub pending_work: Vec<DrainReviveWork>,
}

/// Versioned manifest atomically written to `<home_dir>/drain_revive.json` during drain (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainReviveManifest {
    pub version: u32,
    pub created_at_ms: u64,
    pub entries: Vec<DrainReviveEntry>,
}

enum PendingSessionWork {
    Prompt {
        text: String,
        mode: PromptMode,
        expected_epoch: Option<u64>,
        done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    },
    Notice {
        notice: QueuedSystemNotice,
        done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    },
    SwarmMention {
        swarm_id: SwarmId,
        from: String,
        board_seq: u64,
        unread_messages: Vec<BoardMessage>,
    },
    TaskCompleted(TaskInfo),
    TaskCompletedBatch(Vec<TaskInfo>),
    Compact {
        summary: Option<String>,
        keep_recent: usize,
        focus: Option<String>,
    },
    RunExistingHead,
    ConsumeCancel,
}

#[derive(Default)]
struct DispatchState {
    running: bool,
    in_turn: bool,
    /// Count of live `run_session_driver` tasks for this session (including post-loop
    /// swarm state teardown). Incremented alongside `running = true` in `begin_driver`
    /// and decremented in `SessionDriverGuard::drop`.
    active_drivers: usize,
    terminating: bool,
    killed: bool,
    pending_cancel_reason: Option<String>,
    inbox: VecDeque<PendingSessionWork>,
    control_waiters: Vec<oneshot::Sender<CoreResult<TurnRunSummary>>>,
}

impl DispatchState {
    fn begin_driver(&mut self) {
        self.running = true;
        self.active_drivers = self.active_drivers.saturating_add(1);
    }
}

/// Panic-safe RAII guard ensuring every `run_session_driver` exit path (normal return,
/// cancellation, or panic) clears dispatch flags when needed, decrements `active_drivers`,
/// and wakes `daemon.drain` waiters.
struct SessionDriverGuard {
    state: Arc<DaemonState>,
    record: Arc<SessionRecord>,
    loop_exited: bool,
}

impl SessionDriverGuard {
    fn new(state: Arc<DaemonState>, record: Arc<SessionRecord>) -> Self {
        Self {
            state,
            record,
            loop_exited: false,
        }
    }

    /// Record that the driver loop already cleared `dispatch.running = false` and
    /// `dispatch.in_turn = false` cleanly so `Drop` only decrements `active_drivers`
    /// without clobbering any newer driver spawned concurrently.
    fn mark_loop_exited(&mut self) {
        self.loop_exited = true;
    }
}

impl Drop for SessionDriverGuard {
    fn drop(&mut self) {
        {
            let mut dispatch = self
                .record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !self.loop_exited {
                dispatch.in_turn = false;
                dispatch.running = false;
                dispatch.pending_cancel_reason = None;
            }
            dispatch.active_drivers = dispatch.active_drivers.saturating_sub(1);
        }
        self.state.drain_notify.notify_waiters();
    }
}

struct SessionRecord {
    session_id: SessionId,
    swarm_id: Option<SwarmId>,
    agent_name: Option<String>,
    control: StdMutex<AgentControlHandle>,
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
}

/// RAII guard tracking an in-flight swarm member wake-up between `SwarmManager` transition and
/// `enqueue_session_work` so a draining driver cannot clobber `Working` back to `Waiting`.
struct WakeupGuard {
    state: Arc<DaemonState>,
    session_id: SessionId,
}

impl Drop for WakeupGuard {
    fn drop(&mut self) {
        self.state.end_session_wakeup(&self.session_id);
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
    gemini_client: Option<Arc<GeminiClient>>,
    gemini_auth_error: Option<String>,
    model_auth_error: Option<String>,
    workspace: Arc<dyn WorkspaceBackend>,
    injected_mcp: Option<Arc<dyn McpClient>>,
    global_mcp_pool: Option<Arc<McpPool>>,
    workspace_mcp_pools: AsyncMutex<BTreeMap<String, Arc<McpPool>>>,
    events: Arc<EventHub>,
    sessions: AsyncMutex<BTreeMap<SessionId, Arc<SessionRecord>>>,
    session_load_lock: AsyncMutex<()>,
    project_store: AsyncMutex<ProjectStore<dyn WorkspaceFs>>,
    user_agent_store: AsyncMutex<UserAgentStore<dyn WorkspaceFs>>,
    swarms: AsyncMutex<BTreeMap<SwarmId, Arc<AsyncMutex<SwarmManager>>>>,
    swarm_event_flushers: StdMutex<BTreeMap<SwarmId, mpsc::UnboundedSender<oneshot::Sender<()>>>>,
    swarm_workspace_overrides: StdMutex<BTreeMap<SwarmId, Arc<StdMutex<Option<String>>>>>,
    killed_sessions: StdMutex<BTreeSet<SessionId>>,
    waking_sessions: StdMutex<BTreeMap<SessionId, usize>>,
    scheduler: AsyncMutex<Scheduler>,
    tasks: StdMutex<BTreeMap<TaskId, TaskInfo>>,
    draining: AtomicBool,
    drain_notify: Arc<Notify>,
    revive_temp_seq: AtomicU64,
    active_transfers: AsyncMutex<BTreeMap<String, ActiveTransfer>>,
    transfer_temp_seq: AtomicU64,
    bus_key_lock: AsyncMutex<()>,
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
            let runner = Arc::new(OsProcessRunner::new(
                &config.logs_dir,
                Arc::clone(&clock),
                Arc::clone(&rng),
            ));
            let rx = runner.on_task_exit();
            let dyn_runner: Arc<dyn ProcessRunner> = runner.clone();
            (dyn_runner, Some(runner), Some(rx))
        };

        let (model, gemini_client, gemini_auth_error, model_auth_error) = match (
            config.model.clone(),
            config.gemini_client.clone(),
            config.openai_client.clone(),
        ) {
            (Some(m), g, _o) => (m, g, None, None),
            (None, None, None) => {
                let init = MultiProviderModelClient::from_env();
                let combined_err = init.combined_auth_error();
                if let Some(ref reason) = combined_err {
                    warn!("No model provider clients are configured: {reason}");
                }
                let model: Arc<dyn ModelClient> = Arc::new(init.router);
                (model, init.gemini_client, init.gemini_error, combined_err)
            }
            (None, g, o) => {
                let gemini_dyn = g.as_ref().map(|c| Arc::clone(c) as Arc<dyn ModelClient>);
                let openai_dyn = o.as_ref().map(|c| Arc::clone(c) as Arc<dyn ModelClient>);
                let model: Arc<dyn ModelClient> =
                    Arc::new(MultiProviderModelClient::new(gemini_dyn, openai_dyn));
                (model, g, None, None)
            }
        };

        let workspace: Arc<dyn WorkspaceBackend> = config
            .workspace
            .clone()
            .unwrap_or_else(|| Arc::new(CompositeWorkspaceBackend::new()));

        let (injected_mcp, global_mcp_pool) = if let Some(client) = config.mcp.clone() {
            (Some(client), None)
        } else {
            let global_mcp_path = config.global_config_dir.join("mcp.json");
            let mcp_cfg = McpConfig::load_merged(Some(global_mcp_path.as_path()), None)?;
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
        let user_agent_store = UserAgentStore::new(
            home_str,
            Arc::clone(&fs),
            Arc::clone(&clock),
            Arc::clone(&rng),
        );

        let state = Arc::new(Self {
            config,
            clock,
            rng,
            fs,
            process,
            os_process,
            model,
            gemini_client,
            gemini_auth_error,
            model_auth_error,
            workspace,
            injected_mcp,
            global_mcp_pool,
            workspace_mcp_pools: AsyncMutex::new(BTreeMap::new()),
            events,
            sessions: AsyncMutex::new(BTreeMap::new()),
            session_load_lock: AsyncMutex::new(()),
            project_store: AsyncMutex::new(project_store),
            user_agent_store: AsyncMutex::new(user_agent_store),
            swarms: AsyncMutex::new(BTreeMap::new()),
            swarm_event_flushers: StdMutex::new(BTreeMap::new()),
            swarm_workspace_overrides: StdMutex::new(BTreeMap::new()),
            killed_sessions: StdMutex::new(BTreeSet::new()),
            waking_sessions: StdMutex::new(BTreeMap::new()),
            scheduler: AsyncMutex::new(scheduler),
            tasks: StdMutex::new(BTreeMap::new()),
            draining: AtomicBool::new(false),
            drain_notify: Arc::new(Notify::new()),
            revive_temp_seq: AtomicU64::new(0),
            active_transfers: AsyncMutex::new(BTreeMap::new()),
            transfer_temp_seq: AtomicU64::new(0),
            bus_key_lock: AsyncMutex::new(()),
        });

        state.reload_persisted_swarms().await?;
        state.revive_from_drain_manifest().await;
        Ok((state, task_exit_rx))
    }

    async fn reload_persisted_swarms(self: &Arc<Self>) -> CoreResult<()> {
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
            // Crash/restart recovery (ADR 0007): mark all previously-running non-killed members
            // `Stopped` so dead workers never falsely report `MemberState::Working`.
            manager.mark_all_stopped().await?;
            for member in manager.roster().members.values() {
                if member.state == MemberState::Killed {
                    self.mark_session_killed(&member.session_id);
                }
            }
            let swarm_id = manager.swarm_id().clone();
            self.register_swarm_workspace_override(swarm_id.clone(), override_slot);
            self.wire_swarm_events(&mut manager, swarm_id.clone());
            self.swarms
                .lock()
                .await
                .insert(swarm_id.clone(), Arc::new(AsyncMutex::new(manager)));
            self.sync_swarm_stall_status(&swarm_id).await;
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

        // 2. Background task exit reactive wake-up supervisor.
        if let Some(mut rx) = task_exit_rx {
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

        handles
    }

    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub(crate) fn bus_key_lock(&self) -> &AsyncMutex<()> {
        &self.bus_key_lock
    }

    pub fn events(&self) -> &Arc<EventHub> {
        &self.events
    }

    pub fn model_auth_error(&self) -> Option<&str> {
        self.model_auth_error.as_deref()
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
                    if self.is_session_killed(session_id) {
                        continue;
                    }
                    if let Ok(record) = self.ensure_session_loaded(session_id).await {
                        let mut metadata = BTreeMap::new();
                        metadata.insert("schedule_id".to_owned(), schedule_id.as_str().to_owned());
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
                            },
                            false,
                        );
                    }
                }
                SchedulerTrigger::SwarmStallCheck {
                    swarm_id,
                    coordinator_session_id,
                    stalled_for_ms,
                    fired_at_ms,
                } => {
                    if self.is_session_killed(coordinator_session_id) {
                        continue;
                    }
                    let _wakeup = self.begin_session_wakeup(coordinator_session_id);
                    // Transition coordinator back to Working if swarm is loaded.
                    let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                    if let Some(swarm_arc) = swarm_opt {
                        let mut swarm = swarm_arc.lock().await;
                        let _ = swarm
                            .set_member_state(epsilon_core::COORDINATOR_NAME, MemberState::Working)
                            .await;
                    }
                    if let Ok(record) = self.ensure_session_loaded(coordinator_session_id).await {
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
                        self.enqueue_session_work(
                            record,
                            PendingSessionWork::Notice {
                                notice,
                                done_tx: None,
                            },
                            false,
                        );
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
        self.record_task(task.clone());
        if self.is_session_killed(&task.session_id) {
            self.events.publish(
                EventScope::Session(task.session_id.clone()),
                DaemonEvent::TaskExited { task },
            );
        } else {
            match self.ensure_session_loaded(&task.session_id).await {
                Ok(record) => {
                    self.enqueue_session_work(
                        record,
                        PendingSessionWork::TaskCompleted(task),
                        false,
                    );
                }
                Err(_) => {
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
                        let entries = collect_tree_entries(agent.tree());
                        let active_branch_ids = agent
                            .tree()
                            .active_branch()
                            .map(|b| b.into_iter().map(|e| e.id.clone()).collect::<Vec<_>>())
                            .unwrap_or_default();
                        let exact_seq = self.events.latest_seq();
                        drop(agent);
                        (
                            json!({
                                "found": true,
                                "session": summary,
                                "entries": entries,
                                "active_branch_ids": active_branch_ids,
                            }),
                            exact_seq,
                            SnapshotDedupFilter::default(),
                        )
                    } else {
                        let summary = record.summary();
                        let raw = self
                            .fs
                            .read_to_string(&summary.session_path)
                            .await
                            .unwrap_or_default();
                        let (entries, active_branch_ids) = match SessionTree::from_jsonl(&raw) {
                            Ok(tree) => {
                                let all = collect_tree_entries(&tree);
                                let branch = tree
                                    .active_branch()
                                    .map(|b| {
                                        b.into_iter().map(|e| e.id.clone()).collect::<Vec<_>>()
                                    })
                                    .unwrap_or_default();
                                (all, branch)
                            }
                            Err(_) => (Vec::new(), Vec::new()),
                        };
                        let entry_ids: HashSet<EntryId> =
                            entries.iter().map(|e| e.id.clone()).collect();
                        (
                            json!({
                                "found": true,
                                "session": summary,
                                "entries": entries,
                                "active_branch_ids": active_branch_ids,
                            }),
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
            EventScope::Global => {
                self.flush_scope_events(&EventScope::Global).await;
                let sessions = self
                    .collect_session_summaries(None)
                    .await
                    .unwrap_or_default();
                let mut swarm_board_seqs = BTreeMap::new();
                let swarms: Vec<SwarmRoster> = {
                    let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
                        self.swarms.lock().await.values().cloned().collect();
                    let mut out = Vec::with_capacity(arcs.len());
                    for swarm_arc in arcs {
                        let swarm = swarm_arc.lock().await;
                        swarm_board_seqs.insert(swarm.swarm_id().clone(), swarm.last_board_seq());
                        out.push(swarm.roster().clone());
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

    /// Dispatch one validated JSON-RPC request fail-closed (`PR-05`, `PR-08`).
    pub async fn handle_request(self: &Arc<Self>, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        let outcome = match req.method.as_str() {
            "daemon.ping" => self.rpc_daemon_ping(req.params).await,
            "daemon.info" => self.rpc_daemon_info(req.params).await,
            "daemon.drain" => self.rpc_daemon_drain(req.params).await,
            "session.create" => self.rpc_session_create(req.params).await,
            "session.list" => self.rpc_session_list(req.params).await,
            "session.open" => self.rpc_session_open(req.params).await,
            "session.prompt" => self.rpc_session_prompt(req.params).await,
            "session.cancel" => self.rpc_session_cancel(req.params).await,
            "session.tree" => self.rpc_session_tree(req.params).await,
            "session.switch_branch" => self.rpc_session_switch_branch(req.params).await,
            "session.compact" => self.rpc_session_compact(req.params).await,
            "session.set_model" => self.rpc_session_set_model(req.params).await,
            "session.set_tools" => self.rpc_session_set_tools(req.params).await,
            "models.list" => self.rpc_models_list(req.params).await,
            "gemini.cache.create" => self.rpc_gemini_cache_create(req.params).await,
            "gemini.cache.get" => self.rpc_gemini_cache_get(req.params).await,
            "gemini.cache.list" => self.rpc_gemini_cache_list(req.params).await,
            "gemini.cache.update_ttl" => self.rpc_gemini_cache_update_ttl(req.params).await,
            "gemini.cache.delete" => self.rpc_gemini_cache_delete(req.params).await,
            "gemini.file.upload" => self.rpc_gemini_file_upload(req.params).await,
            "gemini.file.get" => self.rpc_gemini_file_get(req.params).await,
            "gemini.file.list" => self.rpc_gemini_file_list(req.params).await,
            "gemini.file.delete" => self.rpc_gemini_file_delete(req.params).await,
            "task.list" => self.rpc_task_list(req.params).await,
            "task.status" => self.rpc_task_status(req.params).await,
            "task.input" => self.rpc_task_input(req.params).await,
            "task.kill" => self.rpc_task_kill(req.params).await,
            "schedule.create" => self.rpc_schedule_create(req.params).await,
            "schedule.list" => self.rpc_schedule_list(req.params).await,
            "schedule.cancel" => self.rpc_schedule_cancel(req.params).await,
            "project.create" => self.rpc_project_create(req.params).await,
            "project.list" => self.rpc_project_list(req.params).await,
            "project.get" => self.rpc_project_get(req.params).await,
            "project.update" => self.rpc_project_update(req.params).await,
            "project.delete" => self.rpc_project_delete(req.params).await,
            "swarm.create" => self.rpc_swarm_create(req.params).await,
            "swarm.list" => self.rpc_swarm_list(req.params).await,
            "swarm.status" => self.rpc_swarm_status(req.params).await,
            "swarm.tree" => self.rpc_swarm_tree(req.params).await,
            "swarm.add" => self.rpc_swarm_add(req.params).await,
            "swarm.model" | "swarm.set_model" => self.rpc_swarm_model(req.params).await,
            "swarm.kill" => self.rpc_swarm_kill(req.params).await,
            "user_agent.init" => self.rpc_user_agent_init(req.params).await,
            "user_agent.status" => self.rpc_user_agent_status(req.params).await,
            "user_agent.migrate" => self.rpc_user_agent_migrate(req.params).await,
            "user_agent.prompt" => self.rpc_user_agent_prompt(req.params).await,
            "board.post" => self.rpc_board_post(req.params).await,
            "board.tail" => self.rpc_board_tail(req.params).await,
            "mcp.servers" => self.rpc_mcp_servers(req.params).await,
            "mcp.tools" => self.rpc_mcp_tools(req.params).await,
            "mcp.call" => self.rpc_mcp_call(req.params).await,
            "mcp.restart" => self.rpc_mcp_restart(req.params).await,
            "transfer.begin" => self.rpc_transfer_begin(req.params).await,
            "transfer.chunk" => self.rpc_transfer_chunk(req.params).await,
            "transfer.get" => self.rpc_transfer_get(req.params).await,
            "transfer.abort" => self.rpc_transfer_abort(req.params).await,
            "git.bundle_apply" => self.rpc_git_bundle_apply(req.params).await,
            "git.bundle_create" => self.rpc_git_bundle_create(req.params).await,
            "git.bundle_cleanup" => self.rpc_git_bundle_cleanup(req.params).await,
            "bus.id" => self.rpc_bus_id(req.params).await,
            "bus.cert.issue" => self.rpc_bus_cert_issue(req.params).await,
            "bus.cert.verify" => self.rpc_bus_cert_verify(req.params).await,
            "bus.rendezvous.announce" => self.rpc_bus_rendezvous_announce(req.params).await,
            "bus.rendezvous.discover" => self.rpc_bus_rendezvous_discover(req.params).await,
            "bus.rendezvous.post" => self.rpc_bus_rendezvous_post(req.params).await,
            "bus.rendezvous.poll" => self.rpc_bus_rendezvous_poll(req.params).await,
            "events.subscribe" => Err(RpcError::new(
                RpcError::INVALID_REQUEST,
                "events.subscribe must be invoked over a streaming RPC connection",
            )),
            other => Err(RpcError::new(
                RpcError::METHOD_NOT_FOUND,
                format!("unknown RPC method '{other}'"),
            )),
        };

        match outcome {
            Ok(val) => RpcResponse::ok(id, val),
            Err(err) => RpcResponse::err(id, err),
        }
    }

    /// Gracefully flush pending drain state (if draining) and shut down all daemon-owned MCP pools.
    pub async fn shutdown(&self) {
        if self.is_draining() {
            let entries = self.collect_drain_revive_entries().await;
            if let Err(err) = self.write_drain_revive_manifest(&entries) {
                warn!("failed to flush final drain revive manifest during shutdown: {err}");
            }
        }
        if let Some(pool) = &self.global_mcp_pool {
            pool.shutdown().await;
        }
        let pools: Vec<Arc<McpPool>> = {
            let mut guard = self.workspace_mcp_pools.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for pool in pools {
            pool.shutdown().await;
        }
    }

    // -------------------------------------------------------------------------
    // RPC Handlers
    // -------------------------------------------------------------------------

    async fn rpc_daemon_ping(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        Ok(json!({
            "ok": true,
            "ts_ms": self.clock.now_ms(),
            "latest_seq": self.events.latest_seq(),
        }))
    }

    async fn rpc_daemon_info(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let sessions_count = self.sessions.lock().await.len();
        let swarms_count = self.swarms.lock().await.len();
        let all_tasks = self.list_all_tasks(None).await;
        let tasks_count = all_tasks.len();
        let running_tasks = self.running_tasks_count().await;
        let active_turns = self.active_drivers_count().await;
        let schedules_count = self.scheduler.lock().await.list(None).len();
        Ok(json!({
            "pid": std::process::id(),
            "home_dir": self.config.home_dir.to_string_lossy(),
            "socket_path": self.config.socket_path.to_string_lossy(),
            "sessions_count": sessions_count,
            "swarms_count": swarms_count,
            "tasks_count": tasks_count,
            "schedules_count": schedules_count,
            "latest_seq": self.events.latest_seq(),
            "default_model": self.config.default_model,
            "model_configured": self.model_auth_error.is_none(),
            "model_auth_error": self.model_auth_error,
            "draining": self.is_draining(),
            "active_turns": active_turns,
            "running_tasks": running_tasks,
        }))
    }

    async fn rpc_daemon_drain(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: DaemonDrainParams = parse_optional_params(params)?;
        if params.cancel_drain == Some(true) {
            self.draining.store(false, Ordering::SeqCst);
            let revive_path = self.drain_revive_path();
            if let Err(err) = std::fs::remove_file(&revive_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(
                    "failed to remove '{}' during cancel_drain: {err}",
                    revive_path.display()
                );
            }
            self.resume_paused_sessions().await;
            self.drain_notify.notify_waiters();
            let active_turns = self.active_drivers_count().await;
            let running_tasks = self.running_tasks_count().await;
            return Ok(json!({
                "drained": false,
                "timed_out": false,
                "cancelled": true,
                "draining": false,
                "active_turns": active_turns,
                "running_tasks": running_tasks,
                "revive_count": 0,
            }));
        }

        self.draining.store(true, Ordering::SeqCst);
        let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_DRAIN_TIMEOUT_MS);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

        let mut timed_out = false;
        let mut cancelled = false;
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if !self.is_draining() {
                cancelled = true;
                break;
            }

            let active_turns = self.active_drivers_count().await;
            let running_tasks = self.running_tasks_count().await;
            if active_turns == 0 && running_tasks == 0 {
                break;
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                timed_out = true;
                break;
            }

            let poll_sleep = Duration::from_millis(25).min(deadline.saturating_duration_since(now));
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(poll_sleep) => {}
            }
        }

        let active_turns = self.active_drivers_count().await;
        let running_tasks = self.running_tasks_count().await;

        if cancelled || !self.is_draining() {
            return Ok(json!({
                "drained": false,
                "timed_out": false,
                "cancelled": true,
                "draining": false,
                "active_turns": active_turns,
                "running_tasks": running_tasks,
                "revive_count": 0,
            }));
        }

        let entries = self.collect_drain_revive_entries().await;
        let revive_count = entries.len();
        self.write_drain_revive_manifest(&entries).map_err(|err| {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to persist drain revive manifest: {err}"),
            )
        })?;

        let drained = !timed_out && active_turns == 0 && running_tasks == 0;
        Ok(json!({
            "drained": drained,
            "timed_out": timed_out,
            "active_turns": active_turns,
            "running_tasks": running_tasks,
            "revive_count": revive_count,
        }))
    }

    async fn rpc_session_create(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionCreateParams = parse_params(params)?;
        if params.workspace_path.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "workspace_path must not be empty",
            ));
        }
        if let Some(ref sid) = params.session_id {
            validate_id_slug("session_id", sid.as_str())?;
        }
        if let Some(ref swid) = params.swarm_id {
            validate_id_slug("swarm_id", swid.as_str())?;
        }

        let norm_ws = normalize_posix_path(&params.workspace_path);
        let project_key = project_key_for_workspace(&norm_ws);
        let session_id = params
            .session_id
            .unwrap_or_else(|| SessionId::from(self.rng.next_id("sess")));

        let _load_guard = self.session_load_lock.lock().await;
        if self.sessions.lock().await.contains_key(&session_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("session '{session_id}' already exists"),
            ));
        }

        let session_path = self.session_path_for(&project_key, &session_id);
        if self.fs.exists(&session_path).await.map_err(map_core_err)? {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("session file '{session_path}' already exists"),
            ));
        }

        let mut model = params
            .model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.config.default_model.clone());
        apply_model_tool_overrides(
            &mut model,
            params.google_search,
            params.url_context,
            params.code_execution,
            params.cached_content.map(Some),
            params.persistent_mode,
        )?;
        validate_model_config_rpc(&model)?;
        let agent_name = params.agent_name.unwrap_or_else(|| "solo".to_owned());

        let system_instruction = self
            .build_session_system_prompt(
                &norm_ws,
                params.swarm_id.as_ref(),
                &agent_name,
                params.extra_instructions.as_deref(),
            )
            .await;

        let mut loop_cfg = AgentLoopConfig::new(
            &session_path,
            &norm_ws,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = agent_name;
        loop_cfg.swarm_id = params.swarm_id;
        loop_cfg.system_instruction = Some(system_instruction);

        let agent = AgentLoop::create(
            self.agent_deps(),
            loop_cfg,
            Some(session_id.clone()),
            project_key,
            model,
            params.title,
        )
        .await
        .map_err(map_core_err)?;

        let record = self.register_agent_loop(agent).await;
        let summary = record.summary();
        serde_json::to_value(summary).map_err(map_serde_err)
    }

    async fn rpc_session_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: SessionListParams = parse_optional_params(params)?;
        let ws_filter = params.workspace_path.as_deref().map(normalize_posix_path);
        let sessions = self
            .collect_session_summaries(ws_filter.as_deref())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "sessions": sessions }))
    }

    async fn rpc_session_open(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionIdParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;
        let summary = record.summary();
        let (entries, active_branch, meta) = {
            let agent = record.agent.lock().await;
            let entries = collect_tree_entries(agent.tree());
            let active_branch: Vec<SessionEntry> = agent
                .tree()
                .active_branch()
                .map_err(map_core_err)?
                .into_iter()
                .cloned()
                .collect();
            let meta = active_branch.first().and_then(|e| match &e.kind {
                EntryKind::SessionMeta(m) => Some(m.clone()),
                _ => None,
            });
            (entries, active_branch, meta)
        };
        Ok(json!({
            "session": summary,
            "meta": meta,
            "entries": entries,
            "active_branch": active_branch,
            "latest_seq": self.events.latest_seq(),
        }))
    }

    async fn rpc_session_prompt(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionPromptParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        if params.text.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "prompt text must not be empty",
            ));
        }
        if self.is_session_killed(&params.session_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' belongs to a killed worker and cannot accept prompts",
                    params.session_id
                ),
            ));
        }
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        // Fail closed on exhausted project token budgets before enqueuing a turn ([D62]).
        self.check_session_project_budget(&record)
            .await
            .map_err(map_core_err)?;

        if let Some(ref swid) = record.swarm_id {
            self.notify_swarm_activity(swid).await;
        }

        // Cancel any matching `Once` timers with `cancel_on: "any" | "user"`.
        {
            let mut sched = self.scheduler.lock().await;
            let cancelled = sched.notify_message(&params.session_id, "user");
            if !cancelled.is_empty() {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }

        let mode = params.mode.unwrap_or(PromptMode::Normal);
        let wait = params.wait.unwrap_or(false);

        let (done_tx, done_rx) = if wait {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let was_running = self.enqueue_session_work(
            record,
            PendingSessionWork::Prompt {
                text: params.text,
                mode,
                expected_epoch: None,
                done_tx,
            },
            mode == PromptMode::Steer,
        );

        if let Some(rx) = done_rx {
            let summary = rx
                .await
                .map_err(|_| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "session turn runner dropped before completing",
                    )
                })?
                .map_err(map_core_err)?;
            return Ok(json!({
                "session_id": params.session_id,
                "accepted": true,
                "mode": mode,
                "was_running": was_running,
                "summary": {
                    "model_turns": summary.model_turns,
                    "tool_calls_executed": summary.tool_calls_executed,
                    "tool_calls_skipped": summary.tool_calls_skipped,
                    "cancelled": summary.cancelled,
                    "total_usage": summary.total_usage,
                    "final_state": summary.final_state,
                }
            }));
        }

        Ok(json!({
            "session_id": params.session_id,
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
        }))
    }

    async fn rpc_session_cancel(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionCancelParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        // Arm `control.request_cancel` ONLY while a turn is genuinely executing (`in_turn == true`)
        // under the dispatch lock so an unconsumed cancel can never poison a future prompt.
        let armed_in_turn = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.in_turn {
                record.control().request_cancel(params.reason.clone());
                dispatch.pending_cancel_reason = params.reason.clone();
                true
            } else {
                false
            }
        };

        let killed_fg = self
            .process
            .cancel_foreground(&params.session_id)
            .await
            .map_err(map_core_err)?;

        if !armed_in_turn {
            let mut agent = record.agent.lock().await;
            agent.cancel(params.reason).await.map_err(map_core_err)?;
            self.flush_session_events(&record).await;
        }

        Ok(json!({
            "session_id": params.session_id,
            "cancelled": true,
            "foreground_process_cancelled": killed_fg,
        }))
    }

    async fn rpc_session_tree(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionIdParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let (head_id, entries, active_branch_ids) = if let Ok(agent) = record.agent.try_lock() {
            let head = agent.tree().head_id().cloned();
            let entries = collect_tree_entries(agent.tree());
            let branch_ids: Vec<EntryId> = agent
                .tree()
                .active_branch()
                .map_err(map_core_err)?
                .into_iter()
                .map(|e| e.id.clone())
                .collect();
            (head, entries, branch_ids)
        } else {
            let summary = record.summary();
            let raw = self
                .fs
                .read_to_string(&summary.session_path)
                .await
                .map_err(map_core_err)?;
            let tree = SessionTree::from_jsonl(&raw).map_err(map_core_err)?;
            let head = summary.head_id.or_else(|| tree.head_id().cloned());
            let entries = collect_tree_entries(&tree);
            let branch_ids: Vec<EntryId> = tree
                .active_branch()
                .map_err(map_core_err)?
                .into_iter()
                .map(|e| e.id.clone())
                .collect();
            (head, entries, branch_ids)
        };

        Ok(json!({
            "session_id": params.session_id,
            "head_id": head_id,
            "entries": entries,
            "active_branch_ids": active_branch_ids,
        }))
    }

    async fn rpc_session_switch_branch(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionSwitchBranchParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = record.agent.lock().await;
        let previous = agent
            .switch_branch(&params.target_id, params.summary)
            .await
            .map_err(map_core_err)?;
        let new_head = agent.tree().head_id().cloned();
        let active_model = agent.model_config().clone();
        self.flush_session_events(&record).await;
        drop(agent);

        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary.head_id = new_head.clone();
            snap.summary.model = active_model;
        }

        Ok(json!({
            "session_id": params.session_id,
            "previous_head_id": previous,
            "new_head_id": new_head,
        }))
    }

    async fn rpc_session_compact(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionCompactParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut explicit_summary = params
            .summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut focus = params
            .focus
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let keep_recent_opt = params.keep_recent;

        // Deadlock elimination (`#192` P0 #2) + TOCTOU closure (`#203` MUST #2):
        // inspect `dispatch` BEFORE awaiting `record.agent.lock().await`. Fail closed on
        // `killed` or `terminating`; defer onto `dispatch.inbox` when a turn/driver is
        // active or the daemon is draining; otherwise atomically claim a panic-safe
        // `SessionDriverGuard` via `dispatch.begin_driver()` before releasing `dispatch`.
        let (deferred, driver_guard) = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || self.is_session_killed(&record.session_id) {
                dispatch.killed = true;
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "session '{}' is killed and cannot compact",
                        record.session_id
                    ),
                ));
            }
            if dispatch.terminating {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "session '{}' is terminating and cannot compact",
                        record.session_id
                    ),
                ));
            }
            if dispatch.in_turn || dispatch.running || self.is_draining() {
                dispatch.inbox.push_back(PendingSessionWork::Compact {
                    summary: explicit_summary.take(),
                    keep_recent: keep_recent_opt.unwrap_or(DEFAULT_COMPACT_KEEP_RECENT),
                    focus: focus.take(),
                });
                (true, None)
            } else {
                dispatch.begin_driver();
                (
                    false,
                    Some(SessionDriverGuard::new(
                        Arc::clone(self),
                        Arc::clone(&record),
                    )),
                )
            }
        };

        if deferred {
            return Ok(json!({
                "session_id": params.session_id,
                "deferred": true,
            }));
        }

        let mut driver_guard = driver_guard.expect("idle compact acquired driver guard");
        let compact_result: Result<Option<SessionEntry>, RpcError> = async {
            let mut agent = record.agent.lock().await;
            {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed || self.is_session_killed(&record.session_id) {
                    dispatch.killed = true;
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "session '{}' is killed and cannot compact",
                            record.session_id
                        ),
                    ));
                }
                if dispatch.terminating {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "session '{}' is terminating and cannot compact",
                            record.session_id
                        ),
                    ));
                }
            }

            if explicit_summary.is_none() && keep_recent_opt.is_none() {
                let entry = agent
                    .compact(focus.as_deref())
                    .await
                    .map_err(map_core_err)?;
                self.flush_session_events(&record).await;
                Ok(Some(entry))
            } else {
                let keep_recent = keep_recent_opt.unwrap_or(DEFAULT_COMPACT_KEEP_RECENT);
                self.append_lossless_compaction(
                    &record,
                    &mut agent,
                    explicit_summary.as_deref(),
                    keep_recent,
                    focus.as_deref(),
                    false,
                )
                .await
                .map_err(map_core_err)
            }
        }
        .await;

        // Release `dispatch.running` atomically or hand off to a driver if concurrent work
        // was enqueued while idle compaction held the driver slot (never strand inbox work).
        let should_spawn = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let ctrl = record.control();
            let has_more_work = !dispatch.inbox.is_empty()
                || ctrl.has_pending_steer()
                || ctrl.has_pending_follow_up()
                || ctrl.is_cancel_requested();
            if !dispatch.terminating && !dispatch.killed && !self.is_draining() && has_more_work {
                dispatch.begin_driver();
                driver_guard.mark_loop_exited();
                true
            } else {
                dispatch.running = false;
                driver_guard.mark_loop_exited();
                false
            }
        };
        if should_spawn {
            self.spawn_session_driver(Arc::clone(&record));
        }
        drop(driver_guard);

        match compact_result? {
            Some(entry) => Ok(json!({
                "session_id": params.session_id,
                "deferred": false,
                "compacted": true,
                "entry": entry,
                "compaction": entry,
            })),
            None => Ok(json!({
                "session_id": params.session_id,
                "deferred": false,
                "compacted": false,
                "noop": true,
                "entry": Value::Null,
                "compaction": Value::Null,
            })),
        }
    }

    async fn rpc_session_set_model(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionSetModelParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        if params.model.is_none()
            && params.google_search.is_none()
            && params.url_context.is_none()
            && params.code_execution.is_none()
            && params.cached_content.is_none()
            && params.persistent_mode.is_none()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "session.set_model requires 'model' or at least one tool / cached_content / persistent_mode field",
            ));
        }

        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = record.agent.lock().await;
        let model = resolve_updated_model_config(
            agent.model_config(),
            params.model,
            params.google_search,
            params.url_context,
            params.code_execution,
            params.cached_content,
            params.persistent_mode,
        )?;
        let entry = agent.set_model(model.clone()).await.map_err(map_core_err)?;
        self.flush_session_events(&record).await;
        drop(agent);

        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary.model = model.clone();
        }

        Ok(json!({
            "session_id": params.session_id,
            "model": model,
            "entry": entry,
        }))
    }

    async fn rpc_session_set_tools(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionSetToolsParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        if params.google_search.is_none()
            && params.url_context.is_none()
            && params.code_execution.is_none()
            && params.cached_content.is_none()
            && params.persistent_mode.is_none()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "session.set_tools requires at least one of google_search, url_context, code_execution, cached_content, or persistent_mode",
            ));
        }

        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = record.agent.lock().await;
        let model = resolve_updated_model_config(
            agent.model_config(),
            None,
            params.google_search,
            params.url_context,
            params.code_execution,
            params.cached_content,
            params.persistent_mode,
        )?;
        let entry = agent.set_model(model.clone()).await.map_err(map_core_err)?;
        self.flush_session_events(&record).await;
        drop(agent);

        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary.model = model.clone();
        }

        Ok(json!({
            "session_id": params.session_id,
            "model": model,
            "entry": entry,
        }))
    }

    async fn rpc_task_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: OptionalSessionIdParams = parse_optional_params(params)?;
        let tasks = self.list_all_tasks(params.session_id.as_ref()).await;
        Ok(json!({ "tasks": tasks }))
    }

    async fn rpc_task_status(&self, params: Value) -> Result<Value, RpcError> {
        let params: TaskIdParams = parse_params(params)?;
        let info = self
            .process
            .task_status(&params.task_id)
            .await
            .map_err(map_core_err)?;
        self.record_task(info.clone());
        Ok(json!({ "task": info }))
    }

    async fn rpc_task_input(&self, params: Value) -> Result<Value, RpcError> {
        let params: TaskInputParams = parse_params(params)?;
        self.process
            .send_input(&params.task_id, &params.input)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "task_id": params.task_id,
            "sent": true,
        }))
    }

    async fn rpc_task_kill(&self, params: Value) -> Result<Value, RpcError> {
        let params: TaskIdParams = parse_params(params)?;
        self.process
            .kill_task(&params.task_id)
            .await
            .map_err(map_core_err)?;
        let updated_session = if let Ok(updated) = self.process.task_status(&params.task_id).await {
            let sid = updated.session_id.clone();
            self.record_task(updated);
            Some(sid)
        } else {
            None
        };
        self.drain_notify.notify_waiters();
        if let Some(sid) = updated_session {
            let record_opt = self.sessions.lock().await.get(&sid).cloned();
            if let Some(record) = record_opt {
                self.maybe_transition_swarm_member_to_waiting(&record).await;
            }
        }
        Ok(json!({
            "task_id": params.task_id,
            "killed": true,
        }))
    }

    async fn rpc_schedule_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: ScheduleCreateParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let info = {
            let mut sched = self.scheduler.lock().await;
            let info = match params.kind.as_str() {
                "once" => {
                    if params.expression.is_some() || params.max_runs.is_some() {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "once schedule must not specify expression or max_runs",
                        ));
                    }
                    let duration_ms = params.duration_ms.ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "once schedule requires duration_ms",
                        )
                    })?;
                    sched
                        .schedule_once(
                            params.session_id,
                            duration_ms,
                            params.prompt,
                            params.cancel_on,
                        )
                        .map_err(map_core_err)?
                }
                "cron" => {
                    if params.duration_ms.is_some() || params.cancel_on.is_some() {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "cron schedule must not specify duration_ms or cancel_on",
                        ));
                    }
                    let expression = params.expression.ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "cron schedule requires expression",
                        )
                    })?;
                    sched
                        .schedule_cron(
                            params.session_id,
                            expression,
                            params.prompt,
                            params.max_runs,
                        )
                        .map_err(map_core_err)?
                }
                other => {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("invalid schedule kind '{other}' (expected 'once' or 'cron')"),
                    ));
                }
            };
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            sched
                .save(self.fs.as_ref(), &path)
                .await
                .map_err(map_core_err)?;
            info
        };

        Ok(json!({ "schedule": info }))
    }

    async fn rpc_schedule_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: OptionalSessionIdParams = parse_optional_params(params)?;
        let schedules = self.scheduler.lock().await.list(params.session_id.as_ref());
        Ok(json!({ "schedules": schedules }))
    }

    async fn rpc_schedule_cancel(&self, params: Value) -> Result<Value, RpcError> {
        let params: ScheduleCancelParams = parse_params(params)?;
        let info = {
            let mut sched = self.scheduler.lock().await;
            let info = sched.cancel(&params.schedule_id).map_err(map_core_err)?;
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            sched
                .save(self.fs.as_ref(), &path)
                .await
                .map_err(map_core_err)?;
            info
        };
        Ok(json!({ "schedule": info }))
    }

    async fn rpc_swarm_create(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmCreateParams = parse_params(params)?;
        if params.title.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm title must not be empty",
            ));
        }
        if params.base_repo_path.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm base_repo_path must not be empty",
            ));
        }
        if let Some(ref swid) = params.swarm_id {
            validate_id_slug("swarm_id", swid.as_str())?;
        }

        let swarm_id = params
            .swarm_id
            .unwrap_or_else(|| SwarmId::from(self.rng.next_id("swarm")));
        if self.swarms.lock().await.contains_key(&swarm_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("swarm '{swarm_id}' already exists"),
            ));
        }

        let swarm_dir = join_posix_path(
            self.config.swarms_dir.to_string_lossy().as_ref(),
            swarm_id.as_str(),
        );
        let project_record = if let Some(ref slug) = params.project {
            validate_project_slug(slug.as_str()).map_err(map_core_err)?;
            Some(
                self.project_store
                    .lock()
                    .await
                    .get(slug.as_str())
                    .await
                    .map_err(map_core_err)?,
            )
        } else {
            None
        };

        let shared_cached_content = normalize_rpc_cached_content(params.shared_cached_content)?;
        let mut coordinator_model = params
            .coordinator_model
            .map(ModelInput::into_config)
            .or_else(|| {
                project_record
                    .as_ref()
                    .and_then(|proj| proj.default_model.clone())
            })
            .unwrap_or_else(|| self.config.default_model.clone());
        apply_model_tool_overrides(
            &mut coordinator_model,
            params.google_search,
            params.url_context,
            params.code_execution,
            None,
            params.persistent_mode,
        )?;
        validate_model_config_rpc(&coordinator_model)?;

        let override_slot = Arc::new(StdMutex::new(None));
        self.register_swarm_workspace_override(swarm_id.clone(), Arc::clone(&override_slot));
        let mut manager = SwarmManager::create_with_shared_cache(
            self.swarm_deps_with_override(override_slot),
            CreateSwarmConfig {
                swarm_id: Some(swarm_id.clone()),
                title: params.title,
                base_repo_path: params.base_repo_path,
                swarm_dir,
                coordinator_model,
                stall_timeout_ms: params.stall_timeout_ms,
                project: params.project,
            },
            shared_cached_content.clone(),
        )
        .await
        .map_err(map_core_err)?;

        // A newly created swarm coordinator has no active turn yet; start truthfully in `Waiting`
        // until a turn actually begins (`run_session_driver` transitions it to `Working`).
        manager
            .set_member_state(epsilon_core::COORDINATOR_NAME, MemberState::Waiting)
            .await
            .map_err(map_core_err)?;

        self.wire_swarm_events(&mut manager, swarm_id.clone());
        let roster = manager.roster().clone();
        let coord_session_path = manager.member_session_path(epsilon_core::COORDINATOR_NAME);
        let coord_member = roster.members.get(epsilon_core::COORDINATOR_NAME).cloned();

        if let Some(timeout_ms) = params.stall_timeout_ms
            && let Some(ref coord) = coord_member
        {
            let mut sched = self.scheduler.lock().await;
            sched
                .register_stall_monitor(swarm_id.clone(), coord.session_id.clone(), timeout_ms)
                .map_err(map_core_err)?;
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            sched
                .save(self.fs.as_ref(), &path)
                .await
                .map_err(map_core_err)?;
        }

        self.swarms
            .lock()
            .await
            .insert(swarm_id.clone(), Arc::new(AsyncMutex::new(manager)));

        if let Some(coord) = coord_member {
            let _ = self
                .load_swarm_member_session(
                    &swarm_id,
                    epsilon_core::COORDINATOR_NAME,
                    &coord.workspace_path,
                    &coord_session_path,
                )
                .await
                .map_err(map_core_err)?;
        }

        self.flush_swarm_events(&swarm_id).await;
        Ok(json!({
            "roster": roster,
            "shared_cached_content": shared_cached_content,
        }))
    }

    async fn rpc_project_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectCreateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        let title = match params.title {
            Some(t) => t,
            None => params.slug.as_str().to_owned(),
        };
        let default_model = match params.default_model {
            Some(m) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                Some(cfg)
            }
            None => None,
        };
        let token_budget = match (
            params.token_budget,
            params.max_total_tokens,
            params.max_prompt_tokens,
            params.max_output_tokens,
        ) {
            (Some(mut b), max_total, max_prompt, max_output) => {
                if let Some(v) = max_total {
                    b.max_total_tokens = Some(v);
                }
                if let Some(v) = max_prompt {
                    b.max_prompt_tokens = Some(v);
                }
                if let Some(v) = max_output {
                    b.max_output_tokens = Some(v);
                }
                Some(b)
            }
            (None, None, None, None) => None,
            (None, max_total_tokens, max_prompt_tokens, max_output_tokens) => Some(TokenBudget {
                max_total_tokens,
                max_prompt_tokens,
                max_output_tokens,
                ..TokenBudget::default()
            }),
        };

        let record = self
            .project_store
            .lock()
            .await
            .create(CreateProjectRequest {
                slug: params.slug,
                title,
                repo_path: params.repo_path,
                default_model,
                token_budget,
                mcp_config_path: params.mcp_config_path,
                skills_paths: params.skills_paths.unwrap_or_default(),
            })
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": record }))
    }

    async fn rpc_project_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let projects = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "projects": projects }))
    }

    async fn rpc_project_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectSlugParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        let project = self
            .project_store
            .lock()
            .await
            .get(params.slug.as_str())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": project }))
    }

    async fn rpc_project_update(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectUpdateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        let default_model = match params.default_model {
            Some(Some(m)) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                Some(Some(cfg))
            }
            Some(None) => Some(None),
            None => None,
        };
        let record = self
            .project_store
            .lock()
            .await
            .update(
                params.slug.as_str(),
                UpdateProjectRequest {
                    title: params.title,
                    repo_path: params.repo_path,
                    default_model,
                    token_budget: params.token_budget,
                    mcp_config_path: params.mcp_config_path,
                    skills_paths: params.skills_paths,
                },
            )
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": record }))
    }

    async fn rpc_project_delete(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectSlugParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;

        // Fail closed if any active swarm still references this project (`[D62]`, ADR 0014):
        // refuse deletion when any referencing swarm has a `Working` member or any
        // non-coordinator worker in `Working` or `Waiting`.
        let swarm_arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.project.as_ref() != Some(&params.slug) {
                continue;
            }
            let active_members: Vec<&str> = roster
                .members
                .values()
                .filter(|m| {
                    m.state == MemberState::Working
                        || (m.name != epsilon_core::COORDINATOR_NAME
                            && m.state == MemberState::Waiting)
                })
                .map(|m| m.name.as_str())
                .collect();
            if !active_members.is_empty() {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "cannot delete project '{}': active swarm '{}' still references it (active members: {})",
                    params.slug,
                    roster.swarm_id,
                    active_members.join(", ")
                ))));
            }
        }

        let project = self
            .project_store
            .lock()
            .await
            .delete(params.slug.as_str())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": project }))
    }

    async fn rpc_swarm_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: SwarmListParams = parse_optional_params(params)?;
        if let Some(ref slug) = params.project {
            validate_project_slug(slug.as_str()).map_err(map_core_err)?;
        }
        let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        let mut rosters = Vec::with_capacity(arcs.len());
        for swarm_arc in arcs {
            let roster = swarm_arc.lock().await.roster().clone();
            if params
                .project
                .as_ref()
                .is_none_or(|slug| roster.project.as_ref() == Some(slug))
            {
                rosters.push(roster);
            }
        }
        Ok(json!({ "swarms": rosters }))
    }

    async fn rpc_swarm_status(&self, params: Value) -> Result<Value, RpcError> {
        let params: SwarmIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let swarm = swarm_arc.lock().await;
        Ok(json!({
            "roster": swarm.roster(),
            "last_board_seq": swarm.last_board_seq(),
            "shared_cached_content": swarm.shared_cached_content(),
        }))
    }

    async fn rpc_swarm_tree(&self, params: Value) -> Result<Value, RpcError> {
        let params: SwarmIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let swarm = swarm_arc.lock().await;
        let tree = swarm.build_tree();
        Ok(json!({
            "swarm_id": params.swarm_id,
            "tree": tree,
        }))
    }

    async fn rpc_swarm_add(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmAddParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;

        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let brief = params.brief.unwrap_or_default();
        let start = params.start.unwrap_or(true);
        let workspace_mode = params.workspace_mode.unwrap_or(WorkspaceMode::Inherit);

        let validated_workspace_dir = match params.workspace_dir {
            None => None,
            Some(raw_dir) => {
                if workspace_mode != WorkspaceMode::Inherit {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "workspace_dir is only allowed with workspace_mode 'inherit'",
                    ));
                }
                let trimmed = raw_dir.trim();
                if trimmed.is_empty() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "workspace_dir must not be empty",
                    ));
                }
                let meta = tokio::fs::metadata(trimmed).await.map_err(|_| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("workspace_dir '{trimmed}' does not exist"),
                    )
                })?;
                if !meta.is_dir() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("workspace_dir '{trimmed}' is not a directory"),
                    ));
                }
                let resolved = tokio::fs::canonicalize(trimmed)
                    .await
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| normalize_posix_path(trimmed));
                Some(resolved)
            }
        };

        let cached_content_override = match params.cached_content {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) => Some(normalize_rpc_cached_content(Some(raw))?),
        };

        let (spawned, session_paths, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            let _workspace_dir_guard = validated_workspace_dir
                .as_ref()
                .map(|dir| self.activate_swarm_workspace_override(&params.swarm_id, dir.clone()));
            let has_tool_override = params.google_search.is_some()
                || params.url_context.is_some()
                || params.code_execution.is_some()
                || params.persistent_mode.is_some();
            let resolved_model = match params.model {
                Some(model_input) => {
                    let mut cfg = model_input.into_config();
                    apply_model_tool_overrides(
                        &mut cfg,
                        params.google_search,
                        params.url_context,
                        params.code_execution,
                        None,
                        params.persistent_mode,
                    )?;
                    validate_model_config_rpc(&cfg)?;
                    Some(cfg)
                }
                None if has_tool_override => {
                    if let Some(req_member) = swarm.member(&requester) {
                        let mut cfg = req_member.model.clone();
                        apply_model_tool_overrides(
                            &mut cfg,
                            params.google_search,
                            params.url_context,
                            params.code_execution,
                            None,
                            params.persistent_mode,
                        )?;
                        validate_model_config_rpc(&cfg)?;
                        Some(cfg)
                    } else {
                        None
                    }
                }
                None => None,
            };
            let members = swarm
                .add_worker_with_cache_override(
                    AddWorkerRequest {
                        requester,
                        name: params.name,
                        workspace_mode,
                        fork_from_member: params.fork_from_member,
                        model: resolved_model,
                        shards: params.shards,
                        brief: brief.clone(),
                    },
                    cached_content_override,
                )
                .await
                .map_err(map_core_err)?;
            let mut guards = Vec::new();
            let paths: Vec<(String, String, String)> = members
                .iter()
                .map(|m| {
                    if start && !brief.trim().is_empty() {
                        guards.push(self.begin_session_wakeup(&m.session_id));
                    }
                    (
                        m.name.clone(),
                        m.workspace_path.clone(),
                        swarm.member_session_path(&m.name),
                    )
                })
                .collect();
            (members, paths, guards)
        };

        for (name, workspace_path, session_path) in session_paths {
            let record = self
                .load_swarm_member_session(&params.swarm_id, &name, &workspace_path, &session_path)
                .await
                .map_err(map_core_err)?;
            if start && !brief.trim().is_empty() {
                self.enqueue_session_work(record, PendingSessionWork::RunExistingHead, false);
            }
        }
        drop(wakeup_guards);

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({ "members": spawned }))
    }

    async fn rpc_swarm_model(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmModelParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if params.model.is_none()
            && params.google_search.is_none()
            && params.url_context.is_none()
            && params.code_execution.is_none()
            && params.cached_content.is_none()
            && params.persistent_mode.is_none()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm.model requires 'model' or at least one tool / cached_content / persistent_mode field",
            ));
        }

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());

        let SwarmModelParams {
            swarm_id,
            member,
            model: model_input,
            google_search,
            url_context,
            code_execution,
            cached_content,
            persistent_mode,
            ..
        } = params;

        // Resolve target member's session_id so we can serialize cleanly with any loaded AgentLoop
        // and write exactly ONE canonical `ModelChange` entry to JSONL without sibling forks.
        let target_session_id = {
            let swarm = swarm_arc.lock().await;
            swarm.member(&member).map(|m| m.session_id.clone())
        };

        let existing_record = match target_session_id {
            Some(ref sid) => {
                if let Some(rec) = self.sessions.lock().await.get(sid).cloned() {
                    Some(rec)
                } else {
                    // Hold `session_load_lock` so no concurrent RPC can load this session while
                    // `SwarmManager::set_member_model` updates its JSONL on disk.
                    let _load_guard = self.session_load_lock.lock().await;
                    if let Some(rec) = self.sessions.lock().await.get(sid).cloned() {
                        Some(rec)
                    } else {
                        let updated = {
                            let mut swarm = swarm_arc.lock().await;
                            let current = swarm
                                .member(&member)
                                .ok_or_else(|| {
                                    map_core_err(CoreError::NotFound(format!(
                                        "swarm member '{member}'"
                                    )))
                                })?
                                .model
                                .clone();
                            let next = resolve_updated_model_config(
                                &current,
                                model_input,
                                google_search,
                                url_context,
                                code_execution,
                                cached_content,
                                persistent_mode,
                            )?;
                            swarm
                                .set_member_model(&requester, &member, next)
                                .await
                                .map_err(map_core_err)?
                        };
                        drop(_load_guard);
                        self.flush_swarm_events(&swarm_id).await;
                        return Ok(json!({ "member": updated }));
                    }
                }
            }
            None => {
                // Unknown member: fail closed with canonical NotFound error.
                return Err(map_core_err(CoreError::NotFound(format!(
                    "swarm member '{member}'"
                ))));
            }
        };

        let record = existing_record.expect("resolved existing session record");
        // Acquire `record.agent` BEFORE `swarm_arc` (consistent lock hierarchy) to guarantee no
        // active turn or concurrent JSONL write can race with `SwarmManager::set_member_model`.
        let mut agent = record.agent.lock().await;
        let updated = {
            let mut swarm = swarm_arc.lock().await;
            let current = swarm
                .member(&member)
                .ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!("swarm member '{member}'")))
                })?
                .model
                .clone();
            let next = resolve_updated_model_config(
                &current,
                model_input,
                google_search,
                url_context,
                code_execution,
                cached_content,
                persistent_mode,
            )?;
            swarm
                .set_member_model(&requester, &member, next)
                .await
                .map_err(map_core_err)?
        };

        // Reload the `AgentLoop` cleanly from disk so in-memory `tree` and `model_config` match
        // `roster.json` and the single `ModelChange` written by `SwarmManager::set_member_model`.
        let mut reloaded = AgentLoop::load(self.agent_deps(), agent.config().clone())
            .await
            .map_err(map_core_err)?;
        reloaded.set_event_sink(Some(record.event_tx.clone()));
        let new_summary = build_summary_from_agent(&reloaded);
        let new_head_entry = reloaded
            .tree()
            .head_id()
            .and_then(|id| reloaded.tree().get(id))
            .cloned();
        {
            let _dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            record.set_control(reloaded.control_handle());
        }
        *agent = reloaded;
        self.flush_session_events(&record).await;
        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary = new_summary;
        }
        if let Some(entry) = new_head_entry {
            self.events.publish(
                EventScope::Session(updated.session_id.clone()),
                DaemonEvent::SessionEntryAppended {
                    session_id: updated.session_id.clone(),
                    entry,
                },
            );
        }
        drop(agent);

        self.flush_swarm_events(&swarm_id).await;
        Ok(json!({ "member": updated }))
    }

    async fn rpc_swarm_kill(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmKillParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let force = params.force.unwrap_or(false);
        if params.recursive.unwrap_or(false) {
            return self
                .rpc_swarm_kill_recursive(
                    &params.swarm_id,
                    &swarm_arc,
                    &requester,
                    &params.member,
                    force,
                )
                .await;
        }

        // 1. Validate member existence, non-coordinator, non-killed, and helper ownership BEFORE
        //    disturbing any running turn or workspace.
        let (target_session_id, isolated_handle) = {
            let swarm = swarm_arc.lock().await;
            if params.member == epsilon_core::COORDINATOR_NAME {
                return Err(map_core_err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                )));
            }
            let req_member = swarm.member(&requester).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!("swarm member '{requester}'")))
            })?;
            if req_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "killed member '{requester}' cannot kill other workers"
                ))));
            }
            let target_member = swarm.member(&params.member).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!(
                    "swarm member '{}'",
                    params.member
                )))
            })?;
            if target_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "swarm member '{}' is already killed",
                    params.member
                ))));
            }
            if requester != epsilon_core::COORDINATOR_NAME
                && target_member.spawned_by.as_deref() != Some(requester.as_str())
            {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "worker '{requester}' may only kill helpers it added (not '{}')",
                    params.member
                ))));
            }
            let handle = if target_member.workspace_mode != WorkspaceMode::Inherit {
                Some(
                    swarm
                        .workspace_handle(&params.member)
                        .cloned()
                        .unwrap_or_else(|| WorkspaceHandle {
                            name: params.member.clone(),
                            path: target_member.workspace_path.clone(),
                            branch: target_member.branch.clone(),
                            mode: target_member.workspace_mode,
                            backend: self.workspace.name().to_owned(),
                        }),
                )
            } else {
                None
            };
            (target_member.session_id.clone(), handle)
        };

        // 2. Fast-fail on an already-dirty worktree when `!force` so uncommitted changes and any
        //    live worker session remain completely untouched.
        if !force && let Some(ref handle) = isolated_handle {
            let dirty = self
                .workspace
                .is_dirty(handle)
                .await
                .map_err(map_core_err)?;
            if dirty.has_uncommitted_work() {
                return Err(map_core_err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: format!(
                        "{} uncommitted file(s), {} unmerged commit(s)",
                        dirty.uncommitted_files.len(),
                        dirty.unmerged_commits
                    ),
                }));
            }
        }

        // 3. Stop the worker cleanly BEFORE removing its worktree: pause new dispatch, cancel any
        //    running foreground turn/bash, wait for `record.agent` lock to prove the turn stopped,
        //    and kill all running background bash tasks owned by this session.
        let existing_record = self.sessions.lock().await.get(&target_session_id).cloned();
        let cancel_reason = format!("worker '{}' killed", params.member);
        if let Some(ref record) = existing_record {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dispatch.terminating = true;
            if dispatch.in_turn {
                record.control().request_cancel(Some(cancel_reason.clone()));
                dispatch.pending_cancel_reason = Some(cancel_reason.clone());
            }
        }
        let _ = self.process.cancel_foreground(&target_session_id).await;

        let agent_guard = if let Some(ref record) = existing_record {
            Some(record.agent.lock().await)
        } else {
            None
        };

        let member_tasks = self.list_all_tasks(Some(&target_session_id)).await;
        for task in member_tasks {
            if task.state == TaskState::Running {
                let _ = self.process.kill_task(&task.id).await;
                if let Ok(updated) = self.process.task_status(&task.id).await {
                    self.record_task(updated);
                }
            }
        }
        self.drain_notify.notify_waiters();

        // 4. Execute `SwarmManager::kill_worker` (re-checking `is_dirty` unless `force` and
        //    removing the worktree safely now that no process in this worker is running).
        let kill_result = {
            let mut swarm = swarm_arc.lock().await;
            swarm.kill_worker(&requester, &params.member, force).await
        };

        let killed = match kill_result {
            Ok(killed) => killed,
            Err(err) => {
                // Kill was refused (e.g. worker dirtied the worktree right before stopping):
                // restore session dispatch cleanly so the worker is NOT marked permanently dead.
                if let Some(ref record) = existing_record {
                    let should_resume = {
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.terminating = false;
                        if !dispatch.running
                            && !dispatch.inbox.is_empty()
                            && !dispatch.killed
                            && !self.is_draining()
                        {
                            dispatch.begin_driver();
                            true
                        } else {
                            false
                        }
                    };
                    drop(agent_guard);
                    if should_resume {
                        self.spawn_session_driver(Arc::clone(record));
                    }
                } else {
                    drop(agent_guard);
                }
                return Err(map_core_err(err));
            }
        };

        // 5. Permanently mark this session killed so no late task-exit, scheduler trigger, or
        //    prompt can ever revive the dead worker.
        self.mark_session_killed(&killed.session_id);
        if let Some(ref record) = existing_record {
            let (drained_inbox, drained_waiters) = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.killed = true;
                dispatch.terminating = false;
                (
                    std::mem::take(&mut dispatch.inbox),
                    std::mem::take(&mut dispatch.control_waiters),
                )
            };
            for item in drained_inbox {
                fail_pending_work(item, CoreError::InvalidState(cancel_reason.clone()));
            }
            for tx in drained_waiters {
                let _ = tx.send(Err(CoreError::InvalidState(cancel_reason.clone())));
            }
        }
        drop(agent_guard);

        // Cancel any pre-existing active schedules owned by the killed member.
        {
            let mut sched = self.scheduler.lock().await;
            let active_ids: Vec<ScheduleId> = sched
                .list(Some(&killed.session_id))
                .into_iter()
                .filter(|s| s.active)
                .map(|s| s.id)
                .collect();
            if !active_ids.is_empty() {
                for id in active_ids {
                    let _ = sched.cancel(&id);
                }
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({ "member": killed }))
    }

    fn collect_live_subtree_targets(
        swarm: &SwarmManager,
        root_member: &str,
        backend_name: &str,
    ) -> Result<Vec<(String, SessionId, Option<WorkspaceHandle>)>, RpcError> {
        let postorder = swarm.subtree_postorder(root_member).map_err(map_core_err)?;
        let mut out = Vec::with_capacity(postorder.len());
        for name in postorder {
            if name == epsilon_core::COORDINATOR_NAME {
                return Err(map_core_err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                )));
            }
            if let Some(m) = swarm.member(&name)
                && m.state != MemberState::Killed
            {
                let handle = if m.workspace_mode != WorkspaceMode::Inherit {
                    Some(swarm.workspace_handle(&name).cloned().unwrap_or_else(|| {
                        WorkspaceHandle {
                            name: name.clone(),
                            path: m.workspace_path.clone(),
                            branch: m.branch.clone(),
                            mode: m.workspace_mode,
                            backend: backend_name.to_owned(),
                        }
                    }))
                } else {
                    None
                };
                out.push((name, m.session_id.clone(), handle));
            }
        }
        Ok(out)
    }

    fn prepare_rollback_paused_records(
        paused_records: &BTreeMap<SessionId, (String, Arc<SessionRecord>)>,
        is_draining: bool,
    ) -> Vec<Arc<SessionRecord>> {
        let mut to_resume = Vec::new();
        for (_name, record) in paused_records.values() {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dispatch.terminating = false;
            if !dispatch.running && !dispatch.inbox.is_empty() && !dispatch.killed && !is_draining {
                dispatch.begin_driver();
                to_resume.push(Arc::clone(record));
            }
        }
        to_resume
    }

    async fn rpc_swarm_kill_recursive(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        swarm_arc: &Arc<AsyncMutex<SwarmManager>>,
        requester: &str,
        root_member: &str,
        force: bool,
    ) -> Result<Value, RpcError> {
        const MAX_CONVERGENCE_ITERS: usize = 16;

        // 1. Validate requester, root target, ownership, and resolve live post-order targets
        //    BEFORE pausing or cancelling any running turns or touching any worktree.
        let mut targets: Vec<(String, SessionId, Option<WorkspaceHandle>)> = {
            let swarm = swarm_arc.lock().await;
            if root_member == epsilon_core::COORDINATOR_NAME {
                return Err(map_core_err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                )));
            }
            let req_member = swarm.member(requester).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!("swarm member '{requester}'")))
            })?;
            if req_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "killed member '{requester}' cannot kill other workers"
                ))));
            }
            let target_member = swarm.member(root_member).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!("swarm member '{root_member}'")))
            })?;
            if target_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "swarm member '{root_member}' is already killed"
                ))));
            }
            if requester != epsilon_core::COORDINATOR_NAME
                && !swarm.is_strict_ancestor(requester, root_member)
            {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "worker '{requester}' may only kill subtrees it owns (not '{root_member}')"
                ))));
            }
            Self::collect_live_subtree_targets(&swarm, root_member, self.workspace.name())?
        };

        // Track every loaded session paused (`dispatch.terminating = true`) across convergence
        // iterations so any error exit cleanly restores dispatch state and resumes drivers.
        let mut paused_records: BTreeMap<SessionId, (String, Arc<SessionRecord>)> = BTreeMap::new();

        // Bounded convergence loop over Steps 2-4: if any live descendant is spawned or any
        // target session is loaded between Step 1 and Step 4, drop locks, adopt the updated
        // live subtree, and re-run dirty checks, cancellation, sorted `agent` locking, and
        // background task teardown until the entire subtree is frozen and converged.
        let mut converged: Option<Vec<epsilon_proto::SwarmMember>> = None;

        for _iter in 0..MAX_CONVERGENCE_ITERS {
            // 2. Fast-fail atomic PR-09 dirty check across EVERY target before cancelling new turns.
            if !force {
                for (name, _sid, handle_opt) in &targets {
                    if let Some(handle) = handle_opt {
                        let dirty = match self.workspace.is_dirty(handle).await {
                            Ok(d) => d,
                            Err(err) => {
                                let to_resume = Self::prepare_rollback_paused_records(
                                    &paused_records,
                                    self.is_draining(),
                                );
                                for record in to_resume {
                                    self.spawn_session_driver(record);
                                }
                                return Err(map_core_err(err));
                            }
                        };
                        if dirty.has_uncommitted_work() {
                            let to_resume = Self::prepare_rollback_paused_records(
                                &paused_records,
                                self.is_draining(),
                            );
                            for record in to_resume {
                                self.spawn_session_driver(record);
                            }
                            return Err(map_core_err(CoreError::DirtyWorkspace {
                                path: handle.path.clone(),
                                reason: format!(
                                    "subtree member '{name}' has {} uncommitted file(s), {} unmerged commit(s)",
                                    dirty.uncommitted_files.len(),
                                    dirty.unmerged_commits
                                ),
                            }));
                        }
                    }
                }
            }

            // 3. Stop ALL target sessions cleanly and kill ALL their running background tasks BEFORE
            //    removing ANY worktree. Acquire `record.agent` locks in sorted `SessionId` order to
            //    prevent any lock-order inversion.
            let mut loaded_records: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                BTreeMap::new();
            {
                let sessions = self.sessions.lock().await;
                for (name, sid, _) in &targets {
                    if let Some(rec) = sessions.get(sid).cloned() {
                        loaded_records.insert(sid.clone(), (name.clone(), rec));
                    }
                }
            }

            for (sid, (name, record)) in &loaded_records {
                paused_records
                    .entry(sid.clone())
                    .or_insert_with(|| (name.clone(), Arc::clone(record)));
                let cancel_reason =
                    format!("worker '{name}' killed (recursive from '{root_member}')");
                {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    dispatch.terminating = true;
                    if dispatch.in_turn {
                        record.control().request_cancel(Some(cancel_reason.clone()));
                        dispatch.pending_cancel_reason = Some(cancel_reason);
                    }
                }
                let _ = self.process.cancel_foreground(sid).await;
            }
            // Cancel foreground on any target session not currently loaded in `self.sessions`.
            for (_name, sid, _) in &targets {
                if !loaded_records.contains_key(sid) {
                    let _ = self.process.cancel_foreground(sid).await;
                }
            }

            // Acquire `agent` guards in deterministic sorted `SessionId` order (`BTreeMap` order).
            let mut agent_guards = Vec::with_capacity(loaded_records.len());
            for (_name, record) in loaded_records.values() {
                agent_guards.push(record.agent.lock().await);
            }

            for (_name, sid, _) in &targets {
                let member_tasks = self.list_all_tasks(Some(sid)).await;
                for task in member_tasks {
                    if task.state == TaskState::Running {
                        let _ = self.process.kill_task(&task.id).await;
                        if let Ok(updated) = self.process.task_status(&task.id).await {
                            self.record_task(updated);
                        }
                    }
                }
            }
            self.drain_notify.notify_waiters();

            // 4. Acquire `swarm_arc` and verify the live subtree is 100% frozen & converged before
            //    executing atomic `SwarmManager::kill_worker_subtree`.
            let mut swarm = swarm_arc.lock().await;
            let fresh_targets = match Self::collect_live_subtree_targets(
                &swarm,
                root_member,
                self.workspace.name(),
            ) {
                Ok(list) => list,
                Err(err) => {
                    drop(swarm);
                    let to_resume =
                        Self::prepare_rollback_paused_records(&paused_records, self.is_draining());
                    drop(agent_guards);
                    for record in to_resume {
                        self.spawn_session_driver(record);
                    }
                    return Err(err);
                }
            };

            let target_sids: BTreeSet<&SessionId> = targets.iter().map(|(_, sid, _)| sid).collect();
            let missing_descendant = fresh_targets
                .iter()
                .any(|(_, sid, _)| !target_sids.contains(sid));
            let newly_loaded_unlocked = {
                let sessions = self.sessions.lock().await;
                fresh_targets.iter().any(|(_, sid, _)| {
                    sessions.contains_key(sid) && !loaded_records.contains_key(sid)
                })
            };

            if missing_descendant || newly_loaded_unlocked {
                drop(swarm);
                drop(agent_guards);
                targets = fresh_targets;
                continue;
            }

            let kill_result = swarm
                .kill_worker_subtree(requester, root_member, force)
                .await;
            drop(swarm);

            match kill_result {
                Ok(list) => {
                    // 5. Permanently mark all killed sessions dead and drain their inboxes/waiters
                    //    while still holding `agent_guards`.
                    for member in &list {
                        self.mark_session_killed(&member.session_id);
                        let record_opt = loaded_records
                            .get(&member.session_id)
                            .map(|(_, rec)| Arc::clone(rec));
                        let record_opt = match record_opt {
                            Some(rec) => Some(rec),
                            None => self.sessions.lock().await.get(&member.session_id).cloned(),
                        };
                        if let Some(record) = record_opt {
                            let name = &member.name;
                            let cancel_reason = format!("worker '{name}' killed");
                            let (drained_inbox, drained_waiters) = {
                                let mut dispatch = record
                                    .dispatch
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                dispatch.killed = true;
                                dispatch.terminating = false;
                                (
                                    std::mem::take(&mut dispatch.inbox),
                                    std::mem::take(&mut dispatch.control_waiters),
                                )
                            };
                            for item in drained_inbox {
                                fail_pending_work(
                                    item,
                                    CoreError::InvalidState(cancel_reason.clone()),
                                );
                            }
                            for tx in drained_waiters {
                                let _ =
                                    tx.send(Err(CoreError::InvalidState(cancel_reason.clone())));
                            }
                        }
                    }

                    // Safety net: ensure any record paused in an earlier iteration that was not
                    // killed by `kill_worker_subtree` does not remain stuck in `terminating`.
                    let killed_sids: BTreeSet<&SessionId> =
                        list.iter().map(|m| &m.session_id).collect();
                    let leftover: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                        paused_records
                            .iter()
                            .filter(|(sid, _)| !killed_sids.contains(sid))
                            .map(|(sid, v)| (sid.clone(), v.clone()))
                            .collect();
                    let leftover_to_resume = if leftover.is_empty() {
                        Vec::new()
                    } else {
                        Self::prepare_rollback_paused_records(&leftover, self.is_draining())
                    };
                    drop(agent_guards);
                    for record in leftover_to_resume {
                        self.spawn_session_driver(record);
                    }
                    converged = Some(list);
                    break;
                }
                Err(err) => {
                    let to_resume =
                        Self::prepare_rollback_paused_records(&paused_records, self.is_draining());
                    drop(agent_guards);
                    for record in to_resume {
                        self.spawn_session_driver(record);
                    }
                    return Err(map_core_err(err));
                }
            }
        }

        let Some(killed_members) = converged else {
            let to_resume =
                Self::prepare_rollback_paused_records(&paused_records, self.is_draining());
            for record in to_resume {
                self.spawn_session_driver(record);
            }
            return Err(map_core_err(CoreError::InvalidState(format!(
                "recursive kill of '{root_member}' failed to converge after {MAX_CONVERGENCE_ITERS} iterations due to concurrent subtree changes"
            ))));
        };

        // Cancel active schedules owned by any killed member.
        {
            let mut sched = self.scheduler.lock().await;
            let mut changed = false;
            for member in &killed_members {
                let active_ids: Vec<ScheduleId> = sched
                    .list(Some(&member.session_id))
                    .into_iter()
                    .filter(|s| s.active)
                    .map(|s| s.id)
                    .collect();
                for id in active_ids {
                    let _ = sched.cancel(&id);
                    changed = true;
                }
            }
            if changed {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }

        self.flush_swarm_events(swarm_id).await;
        self.notify_swarm_activity(swarm_id).await;
        self.sync_swarm_stall_status(swarm_id).await;

        let root_killed = killed_members
            .iter()
            .find(|m| m.name == root_member)
            .cloned();
        Ok(json!({
            "member": root_killed,
            "killed_members": killed_members,
        }))
    }

    async fn rpc_user_agent_init(&self, params: Value) -> Result<Value, RpcError> {
        let params: UserAgentInitParams = parse_params(params)?;
        let model = params
            .model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.config.default_model.clone());
        validate_model_config_rpc(&model)?;
        let record = self
            .user_agent_store
            .lock()
            .await
            .init_pinned(params.server_id, model)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "user_agent": record }))
    }

    async fn rpc_user_agent_status(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let record = self
            .user_agent_store
            .lock()
            .await
            .status()
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "initialized": record.is_some(),
            "user_agent": record,
        }))
    }

    async fn rpc_user_agent_migrate(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: UserAgentMigrateParams = parse_params(params)?;

        // Hold `session_load_lock` across checking `self.sessions` and migrating `user_agent_store`
        // so a concurrent `ensure_user_agent_session_loaded` can never load a stale pre-migration
        // epoch system prompt. Lock hierarchy: `session_load_lock` -> `record.agent` -> `user_agent_store`.
        let _load_guard = self.session_load_lock.lock().await;

        // Check if the User Agent session is currently loaded so we can serialize with any active
        // turn and refresh its system instruction atomically on migration.
        let current_sid = self
            .user_agent_store
            .lock()
            .await
            .status()
            .await
            .map_err(map_core_err)?
            .map(|r| r.session_id);

        let existing_record = match current_sid {
            Some(ref sid) => self.sessions.lock().await.get(sid).cloned(),
            None => None,
        };

        let mut agent_guard = if let Some(ref rec) = existing_record {
            Some(rec.agent.lock().await)
        } else {
            None
        };

        let (updated, session_path) = {
            let store = self.user_agent_store.lock().await;
            let rec = store
                .migrate_home(params.expected_epoch, params.server_id)
                .await
                .map_err(map_core_err)?;
            (rec, store.session_path())
        };

        if let (Some(rec), Some(agent)) = (existing_record.as_ref(), agent_guard.as_mut()) {
            let mut loop_cfg = AgentLoopConfig::new(
                &session_path,
                &updated.home_dir,
                self.config.logs_dir.to_string_lossy().as_ref(),
                self.config.socket_path.to_string_lossy().as_ref(),
            );
            loop_cfg.agent_name = "user-agent".to_owned();
            loop_cfg.swarm_id = None;
            loop_cfg.system_instruction = Some(build_user_agent_system_prompt(&updated));
            let mut reloaded = AgentLoop::load(self.agent_deps(), loop_cfg)
                .await
                .map_err(map_core_err)?;
            reloaded.set_event_sink(Some(rec.event_tx.clone()));
            {
                let _dispatch = rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                rec.set_control(reloaded.control_handle());
            }
            **agent = reloaded;
        }
        drop(agent_guard);

        Ok(json!({ "user_agent": updated }))
    }

    async fn rpc_user_agent_prompt(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: UserAgentPromptParams = parse_params(params)?;
        if params.prompt.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "user_agent.prompt 'prompt' must not be empty",
            ));
        }

        let (ua_record, session_path) = {
            let store = self.user_agent_store.lock().await;
            let rec = match params.expected_epoch {
                Some(expected) => store.assert_epoch(expected).await.map_err(map_core_err)?,
                None => store.require_record().await.map_err(map_core_err)?,
            };
            (rec, store.session_path())
        };

        let record = self
            .ensure_user_agent_session_loaded(&ua_record, &session_path)
            .await
            .map_err(map_core_err)?;

        // Re-verify epoch fence immediately before enqueuing if caller supplied one.
        if let Some(expected) = params.expected_epoch {
            self.user_agent_store
                .lock()
                .await
                .assert_epoch(expected)
                .await
                .map_err(map_core_err)?;
        }

        let mode = params.mode.unwrap_or(PromptMode::Normal);
        let wait = params.wait.unwrap_or(true);
        let (done_tx, done_rx) = if wait {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let was_running = self.enqueue_session_work(
            Arc::clone(&record),
            PendingSessionWork::Prompt {
                text: params.prompt,
                mode,
                expected_epoch: params.expected_epoch,
                done_tx,
            },
            mode == PromptMode::Steer,
        );

        if let Some(rx) = done_rx {
            let summary = rx
                .await
                .map_err(|_| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "user-agent turn runner dropped before completing",
                    )
                })?
                .map_err(map_core_err)?;
            let reply = {
                let agent = record.agent.lock().await;
                extract_last_assistant_text(agent.tree())
            };
            return Ok(json!({
                "session_id": ua_record.session_id,
                "epoch": ua_record.epoch,
                "accepted": true,
                "mode": mode,
                "was_running": was_running,
                "reply": reply,
                "summary": {
                    "model_turns": summary.model_turns,
                    "tool_calls_executed": summary.tool_calls_executed,
                    "tool_calls_skipped": summary.tool_calls_skipped,
                    "cancelled": summary.cancelled,
                    "total_usage": summary.total_usage,
                    "final_state": summary.final_state,
                }
            }));
        }

        Ok(json!({
            "session_id": ua_record.session_id,
            "epoch": ua_record.epoch,
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
        }))
    }

    async fn rpc_board_post(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: BoardPostParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "board.post 'from' must not be empty",
            ));
        }
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let explicit_to = params.to.unwrap_or_default();
        let urgent = params.urgent.unwrap_or(false);

        let (message, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            let (msg, wakes) = swarm
                .post_board(&params.from, params.body, &explicit_to, urgent)
                .await
                .map_err(map_core_err)?;
            let mut meta = BTreeMap::new();
            let mut guards = Vec::with_capacity(wakes.len());
            for w in &wakes {
                guards.push(self.begin_session_wakeup(&w.session_id));
                if let Some(m) = swarm.member(&w.member) {
                    meta.insert(
                        w.member.clone(),
                        (
                            m.workspace_path.clone(),
                            swarm.member_session_path(&w.member),
                        ),
                    );
                }
            }
            (msg, wakes, meta, guards)
        };

        self.deliver_board_wakeups(
            &params.swarm_id,
            &params.from,
            message.seq,
            &wake_ups,
            &member_meta,
        )
        .await
        .map_err(map_core_err)?;
        drop(wakeup_guards);

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({
            "message": message,
            "wake_ups": wake_ups,
        }))
    }

    async fn rpc_board_tail(&self, params: Value) -> Result<Value, RpcError> {
        let params: BoardTailParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let swarm = swarm_arc.lock().await;
        let since_seq = params.since_seq.unwrap_or(0);
        let messages = swarm.board_tail(since_seq);
        Ok(json!({
            "swarm_id": params.swarm_id,
            "last_seq": swarm.last_board_seq(),
            "messages": messages,
        }))
    }

    async fn rpc_mcp_servers(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpServersParams = parse_optional_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let servers = client.list_servers().await.map_err(map_core_err)?;
        Ok(json!({ "servers": servers }))
    }

    async fn rpc_mcp_tools(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpToolsParams = parse_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let tools = client
            .list_tools(&params.server, params.filter.as_deref())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "tools": tools }))
    }

    async fn rpc_mcp_call(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpCallParams = parse_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let args = params.arguments.unwrap_or_else(|| json!({}));
        let result = client
            .call_tool(&params.server, &params.tool, args)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "result": result }))
    }

    async fn rpc_mcp_restart(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpRestartParams = parse_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let server = client
            .restart_server(&params.server)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "server": server }))
    }

    // -------------------------------------------------------------------------
    // Chunked Peer File Transfer & Git-Bundle Sync RPCs (`[D61]`, ADR 0016)
    // -------------------------------------------------------------------------

    async fn rpc_transfer_begin(&self, params: Value) -> Result<Value, RpcError> {
        let params: TransferBeginParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        let receiver = FileTransferReceiver::new(params.header, self.config.max_transfer_bytes)
            .map_err(map_core_err)?;
        let transfer_id = receiver.header().transfer_id.clone();
        let rel_path = receiver.header().rel_path.clone();
        let total_bytes = receiver.header().total_bytes;

        precheck_transfer_upload_path(&canon_workspace, &rel_path).await?;

        let now_ms = self.clock.now_ms();
        let mut transfers = self.active_transfers.lock().await;
        transfers.retain(|_, entry| {
            now_ms.saturating_sub(entry.last_activity_ms) < self.config.transfer_idle_timeout_ms
        });
        if transfers.contains_key(&transfer_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("file transfer '{transfer_id}' is already active"),
            ));
        }
        if transfers.len() >= self.config.max_concurrent_transfers {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "concurrent file transfer limit ({}) reached",
                    self.config.max_concurrent_transfers
                ),
            ));
        }
        transfers.insert(
            transfer_id.clone(),
            ActiveTransfer {
                canon_workspace,
                receiver,
                last_activity_ms: now_ms,
            },
        );
        drop(transfers);

        Ok(json!({
            "transfer_id": transfer_id,
            "rel_path": rel_path,
            "total_bytes": total_bytes,
            "max_bytes": self.config.max_transfer_bytes,
        }))
    }

    async fn rpc_transfer_chunk(&self, params: Value) -> Result<Value, RpcError> {
        let params: TransferChunkParams = parse_params(params)?;
        validate_transfer_id(&params.transfer_id)?;
        if params.transfer_id != params.chunk.transfer_id {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "transfer_id '{}' does not match chunk.transfer_id '{}'",
                    params.transfer_id, params.chunk.transfer_id
                ),
            ));
        }

        let now_ms = self.clock.now_ms();
        let completed_transfer = {
            let mut transfers = self.active_transfers.lock().await;
            let Some(active) = transfers.get_mut(&params.transfer_id) else {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("file transfer '{}' not found", params.transfer_id),
                ));
            };
            match active.receiver.push_chunk(&params.chunk) {
                Ok(false) => {
                    active.last_activity_ms = now_ms;
                    let received_bytes = active.receiver.received_bytes();
                    let total_bytes = active.receiver.header().total_bytes;
                    return Ok(json!({
                        "transfer_id": params.transfer_id,
                        "received_bytes": received_bytes,
                        "total_bytes": total_bytes,
                        "complete": false,
                    }));
                }
                Ok(true) => transfers.remove(&params.transfer_id).ok_or_else(|| {
                    RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("file transfer '{}' disappeared on EOF", params.transfer_id),
                    )
                })?,
                Err(err) => {
                    // Drop failed transfer immediately on any fatal push_chunk error so slots
                    // and buffered memory never leak.
                    transfers.remove(&params.transfer_id);
                    return Err(map_core_err(err));
                }
            }
        };

        let rel_path = completed_transfer.receiver.header().rel_path.clone();
        let sha256_hex_expected = completed_transfer.receiver.header().sha256_hex.clone();
        let total_bytes = completed_transfer.receiver.header().total_bytes;
        let canon_workspace = completed_transfer.canon_workspace;
        let payload = completed_transfer.receiver.finish().map_err(map_core_err)?;
        if payload.len() as u64 != total_bytes {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "file transfer '{}' payload length {} does not match declared total_bytes {total_bytes}",
                    params.transfer_id,
                    payload.len()
                ),
            ));
        }

        write_transfer_file_atomic(
            &canon_workspace,
            &rel_path,
            &payload,
            &self.transfer_temp_seq,
        )
        .await?;

        Ok(json!({
            "transfer_id": params.transfer_id,
            "rel_path": rel_path,
            "received_bytes": total_bytes,
            "total_bytes": total_bytes,
            "sha256_hex": sha256_hex_expected,
            "complete": true,
        }))
    }

    async fn rpc_transfer_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: TransferGetParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_transfer_rel_path(&params.rel_path).map_err(map_core_err)?;

        let chunk_size = params.chunk_size.unwrap_or(DEFAULT_TRANSFER_CHUNK_BYTES);
        if chunk_size == 0 || chunk_size > MAX_TRANSFER_CHUNK_BYTES {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "chunk_size must be between 1 and {MAX_TRANSFER_CHUNK_BYTES} bytes, got {chunk_size}"
                ),
            ));
        }

        let transfer_id = match params.transfer_id {
            Some(id) => {
                validate_transfer_id(&id)?;
                id
            }
            None => format!(
                "get-{}-{}",
                std::process::id(),
                self.transfer_temp_seq.fetch_add(1, Ordering::Relaxed)
            ),
        };

        let bytes = read_workspace_transfer_file(
            &canon_workspace,
            &params.rel_path,
            self.config.max_transfer_bytes,
        )
        .await?;

        let total_bytes = bytes.len() as u64;
        if params.offset > total_bytes {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "transfer offset {} exceeds file size {total_bytes} for '{}'",
                    params.offset, params.rel_path
                ),
            ));
        }

        let start = usize::try_from(params.offset)
            .map_err(|_| RpcError::new(RpcError::INVALID_PARAMS, "transfer offset out of range"))?;
        let end = start.saturating_add(chunk_size).min(bytes.len());
        let eof = end == bytes.len();
        let data_b64 = encode_base64(&bytes[start..end]);

        let header = FileTransferHeader {
            transfer_id: transfer_id.clone(),
            rel_path: params.rel_path,
            total_bytes,
            sha256_hex: sha256_hex(&bytes),
        };
        let chunk = FileTransferChunk {
            transfer_id,
            offset: params.offset,
            data_b64,
            eof,
        };

        Ok(json!({
            "header": header,
            "chunk": chunk,
        }))
    }

    async fn rpc_transfer_abort(&self, params: Value) -> Result<Value, RpcError> {
        let params: TransferAbortParams = parse_params(params)?;
        validate_transfer_id(&params.transfer_id)?;
        let removed = self
            .active_transfers
            .lock()
            .await
            .remove(&params.transfer_id);
        Ok(json!({
            "transfer_id": params.transfer_id,
            "aborted": removed.is_some(),
        }))
    }

    async fn rpc_git_bundle_apply(&self, params: Value) -> Result<Value, RpcError> {
        let params: GitBundleApplyParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_git_sync_staging_rel_path(&params.bundle_rel_path)?;
        let target_branch = normalize_and_validate_git_branch(&params.target_branch)?;

        let apply_res: Result<Value, RpcError> = async {
            ensure_git_repo(&canon_workspace).await?;

            // Verify staging directory itself is a real (non-symlink) directory inside workspace.
            let staging_dir = canon_workspace.join(GIT_SYNC_STAGING_DIR);
            let staging_meta = tokio::fs::symlink_metadata(&staging_dir)
                .await
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("staging bundle '{}' not found", params.bundle_rel_path),
                        )
                    } else {
                        RpcError::new(
                            error_codes::IO_ERROR,
                            format!("failed to stat staging directory: {err}"),
                        )
                    }
                })?;
            if staging_meta.file_type().is_symlink() || !staging_meta.is_dir() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "git-sync staging directory '{GIT_SYNC_STAGING_DIR}' must not be a symlink"
                    ),
                ));
            }

            // Validate bundle file containment, non-symlink, regular file (FIFO-safe).
            let candidate = canon_workspace.join(&params.bundle_rel_path);
            let meta = tokio::fs::symlink_metadata(&candidate)
                .await
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("staging bundle '{}' not found", params.bundle_rel_path),
                        )
                    } else {
                        RpcError::new(
                            error_codes::IO_ERROR,
                            format!(
                                "failed to stat staging bundle '{}': {err}",
                                params.bundle_rel_path
                            ),
                        )
                    }
                })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "staging bundle '{}' must be a regular non-symlink file",
                        params.bundle_rel_path
                    ),
                ));
            }
            let canon_bundle = tokio::fs::canonicalize(&candidate).await.map_err(|err| {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to canonicalize staging bundle: {err}"),
                )
            })?;
            if !canon_bundle.starts_with(&canon_workspace) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "staging bundle escapes workspace",
                ));
            }
            let bundle_str = canon_bundle.to_str().ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "staging bundle path is not valid UTF-8",
                )
            })?;

            // 1. Verify bundle packfile integrity and prerequisites inside target repo.
            let verify_out = run_git(&canon_workspace, &["bundle", "verify", bundle_str]).await?;
            if !verify_out.status.success() {
                let stderr = String::from_utf8_lossy(&verify_out.stderr)
                    .trim()
                    .to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git bundle verify failed: {stderr}"),
                ));
            }

            // 2. Inspect bundled ref head and validate refname fail-closed before fetching.
            let heads_out =
                run_git(&canon_workspace, &["bundle", "list-heads", bundle_str]).await?;
            if !heads_out.status.success() {
                let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git bundle list-heads failed: {stderr}"),
                ));
            }
            let (commit_oid, source_ref) = parse_single_bundle_head(&heads_out.stdout)?;

            // 3. Fetch into target branch (fast-forward/create only; never corrupt checked-out branch).
            let refspec = format!("{source_ref}:refs/heads/{target_branch}");
            let fetch_out = run_git(
                &canon_workspace,
                &["fetch", "--no-tags", "--", bundle_str, &refspec],
            )
            .await?;
            if !fetch_out.status.success() {
                let stderr = String::from_utf8_lossy(&fetch_out.stderr).trim().to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git fetch from bundle failed: {stderr}"),
                ));
            }

            Ok(json!({
                "workspace": canon_workspace.to_string_lossy(),
                "target_branch": target_branch,
                "source_ref": source_ref,
                "commit": commit_oid,
                "cleaned_up": true,
            }))
        }
        .await;

        // Always remove staging bundle and empty staging dir regardless of apply outcome.
        cleanup_staging_bundle(&canon_workspace, &params.bundle_rel_path).await;
        apply_res
    }

    async fn rpc_git_bundle_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: GitBundleCreateParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_git_ref(&params.git_ref)?;
        ensure_git_repo(&canon_workspace).await?;

        let canon_staging = ensure_staging_dir(&canon_workspace).await?;
        let seq = self.transfer_temp_seq.fetch_add(1, Ordering::Relaxed);
        let file_name = format!("pull-{}-{seq}.bundle", std::process::id());
        let bundle_rel_path = format!("{GIT_SYNC_STAGING_DIR}/{file_name}");
        let bundle_abs = canon_staging.join(&file_name);
        let bundle_str = bundle_abs.to_str().ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "staging bundle path is not valid UTF-8",
            )
        })?;

        let create_out = run_git(
            &canon_workspace,
            &["bundle", "create", bundle_str, &params.git_ref],
        )
        .await?;
        if !create_out.status.success() {
            cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
            let stderr = String::from_utf8_lossy(&create_out.stderr)
                .trim()
                .to_owned();
            return Err(RpcError::new(
                error_codes::PROCESS_ERROR,
                format!(
                    "git bundle create failed for '{}': {stderr}",
                    params.git_ref
                ),
            ));
        }

        let heads_out = run_git(&canon_workspace, &["bundle", "list-heads", bundle_str]).await?;
        if !heads_out.status.success() {
            cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
            let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
            return Err(RpcError::new(
                error_codes::PROCESS_ERROR,
                format!("git bundle list-heads failed: {stderr}"),
            ));
        }
        let (resolved_oid, bundled_ref) = match parse_single_bundle_head(&heads_out.stdout) {
            Ok(pair) => pair,
            Err(err) => {
                cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
                return Err(err);
            }
        };

        let bytes = match read_workspace_transfer_file(
            &canon_workspace,
            &bundle_rel_path,
            self.config.max_transfer_bytes,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
                return Err(err);
            }
        };

        Ok(json!({
            "workspace": canon_workspace.to_string_lossy(),
            "bundle_rel_path": bundle_rel_path,
            "total_bytes": bytes.len() as u64,
            "sha256_hex": sha256_hex(&bytes),
            "git_ref": params.git_ref,
            "bundled_ref": bundled_ref,
            "commit": resolved_oid,
        }))
    }

    async fn rpc_git_bundle_cleanup(&self, params: Value) -> Result<Value, RpcError> {
        let params: GitBundleCleanupParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_git_sync_staging_rel_path(&params.bundle_rel_path)?;
        cleanup_staging_bundle(&canon_workspace, &params.bundle_rel_path).await;
        Ok(json!({
            "bundle_rel_path": params.bundle_rel_path,
            "cleaned_up": true,
        }))
    }

    // -------------------------------------------------------------------------
    // Native Gemini REST API RPCs (`models.list`, `gemini.cache.*`, `gemini.file.*`, `[D29]`)
    // -------------------------------------------------------------------------

    fn require_gemini_client(&self) -> Result<&Arc<GeminiClient>, RpcError> {
        self.gemini_client.as_ref().ok_or_else(|| {
            let detail = self
                .gemini_auth_error
                .as_deref()
                .or(self.model_auth_error.as_deref())
                .unwrap_or("no native Gemini client is configured on this daemon");
            RpcError::new(
                error_codes::MODEL_ERROR,
                format!("Gemini REST API unavailable: {detail}"),
            )
        })
    }

    async fn rpc_models_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let client = self.require_gemini_client()?;
        let models = client.list_all_models().await.map_err(map_core_err)?;
        Ok(json!({ "models": models }))
    }

    async fn rpc_gemini_cache_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiCacheCreateParams = parse_params(params)?;
        let client = self.require_gemini_client()?;

        let raw_model = params
            .model
            .unwrap_or_else(|| self.config.default_model.model.clone());
        let normalized_model = normalize_cached_content_model(&raw_model, client.auth())?;

        let system_instruction = params
            .system_instruction
            .map(|item| item.into_wire_content(None));
        let contents = params
            .contents
            .into_iter()
            .map(|item| item.into_wire_content(Some("user")))
            .collect();

        let req = CreateCachedContentRequest {
            model: normalized_model,
            display_name: params
                .display_name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            system_instruction,
            contents,
            tools: params.tools,
            ttl: params.ttl,
            expire_time: params.expire_time,
        };
        let created = client
            .create_cached_content(&req)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(created).map_err(map_serde_err)
    }

    async fn rpc_gemini_cache_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        let cached = client
            .get_cached_content(name)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(cached).map_err(map_serde_err)
    }

    async fn rpc_gemini_cache_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiListParams = parse_optional_params(params)?;
        let client = self.require_gemini_client()?;
        let listed = client
            .list_cached_contents(params.page_size, params.page_token.as_deref())
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(listed).map_err(map_serde_err)
    }

    async fn rpc_gemini_cache_update_ttl(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiCacheUpdateTtlParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let ttl = validate_non_empty_param("ttl", &params.ttl)?;
        let client = self.require_gemini_client()?;
        let updated = client
            .update_cached_content_ttl(name, ttl)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(updated).map_err(map_serde_err)
    }

    async fn rpc_gemini_cache_delete(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        client
            .delete_cached_content(name)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "name": name,
            "deleted": true,
        }))
    }

    async fn rpc_gemini_file_upload(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiFileUploadParams = parse_params(params)?;
        let client = self.require_gemini_client()?;
        let path_str = validate_non_empty_param("path", &params.path)?;
        let path = Path::new(path_str);

        let bytes = read_bounded_upload_file(path, self.config.max_file_upload_bytes).await?;

        let mime_type = match params.mime_type {
            Some(explicit) => validate_non_empty_param("mime_type", &explicit)?.to_owned(),
            None => detect_upload_mime_type(path, &bytes)
                .ok_or_else(|| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "could not auto-detect MIME type for '{}'; specify explicit 'mime_type'",
                            path.display()
                        ),
                    )
                })?
                .to_owned(),
        };

        let display_name = params
            .display_name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned)
            });

        let uploaded = client
            .upload_file(&mime_type, display_name.as_deref(), bytes)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(uploaded).map_err(map_serde_err)
    }

    async fn rpc_gemini_file_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        let file = client.get_file(name).await.map_err(map_core_err)?;
        serde_json::to_value(file).map_err(map_serde_err)
    }

    async fn rpc_gemini_file_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiListParams = parse_optional_params(params)?;
        let client = self.require_gemini_client()?;
        let listed = client
            .list_files(params.page_size, params.page_token.as_deref())
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(listed).map_err(map_serde_err)
    }

    async fn rpc_gemini_file_delete(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        client.delete_file(name).await.map_err(map_core_err)?;
        Ok(json!({
            "name": name,
            "deleted": true,
        }))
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

    fn swarm_deps_with_override(&self, override_slot: Arc<StdMutex<Option<String>>>) -> SwarmDeps {
        SwarmDeps {
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
            fs: Arc::clone(&self.fs),
            workspace: Arc::new(InheritOverrideWorkspaceBackend {
                inner: Arc::clone(&self.workspace),
                override_dir: override_slot,
            }),
        }
    }

    fn register_swarm_workspace_override(
        &self,
        swarm_id: SwarmId,
        slot: Arc<StdMutex<Option<String>>>,
    ) {
        self.swarm_workspace_overrides
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(swarm_id, slot);
    }

    fn activate_swarm_workspace_override(
        &self,
        swarm_id: &SwarmId,
        dir: String,
    ) -> Option<WorkspaceOverrideGuard> {
        let slot = self
            .swarm_workspace_overrides
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(swarm_id)
            .cloned()?;
        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(dir);
        Some(WorkspaceOverrideGuard { slot })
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

    async fn mcp_client_for(&self, workspace_path: Option<&str>) -> CoreResult<Arc<dyn McpClient>> {
        if let Some(client) = &self.injected_mcp {
            return Ok(Arc::clone(client));
        }

        if let Some(ws) = workspace_path.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = normalize_posix_path(ws);
            let mut pools = self.workspace_mcp_pools.lock().await;
            if let Some(existing) = pools.get(&norm) {
                let dyn_client: Arc<dyn McpClient> = existing.clone();
                return Ok(dyn_client);
            }
            let global_path = self.config.global_config_dir.join("mcp.json");
            let project_path = McpConfig::project_path(&norm);
            let cfg =
                McpConfig::load_merged(Some(global_path.as_path()), Some(project_path.as_path()))?;
            let pool = Arc::new(McpPool::from_config(cfg));
            pools.insert(norm, Arc::clone(&pool));
            let dyn_client: Arc<dyn McpClient> = pool;
            return Ok(dyn_client);
        }

        let pool = self
            .global_mcp_pool
            .clone()
            .unwrap_or_else(|| Arc::new(McpPool::new()));
        let dyn_client: Arc<dyn McpClient> = pool;
        Ok(dyn_client)
    }

    async fn build_session_system_prompt(
        &self,
        workspace_path: &str,
        swarm_id: Option<&SwarmId>,
        agent_name: &str,
        extra_instructions: Option<&str>,
    ) -> String {
        let discovery_cfg = DiscoveryConfig::new(
            self.config.global_config_dir.to_string_lossy().as_ref(),
            workspace_path,
        );
        let discovery = discover_context(self.fs.as_ref(), &discovery_cfg)
            .await
            .unwrap_or_default();

        let mcp_servers: Vec<McpServerInfo> = match self.mcp_client_for(Some(workspace_path)).await
        {
            Ok(client) => client.list_servers().await.unwrap_or_default(),
            Err(_) => Vec::new(),
        };

        let swarm_ctx = swarm_id.map(|sid| SwarmPromptContext {
            swarm_id: sid.clone(),
            agent_name: agent_name.to_owned(),
        });

        build_system_prompt(&SystemPromptInput {
            workspace_path,
            discovery: &discovery,
            mcp_servers: &mcp_servers,
            swarm: swarm_ctx.as_ref(),
            extra_instructions,
        })
    }

    async fn register_agent_loop(self: &Arc<Self>, mut agent: AgentLoop) -> Arc<SessionRecord> {
        let session_id = agent.session_id().clone();
        // Fast check + atomic `entry()` insertion so two concurrent callers can NEVER overwrite
        // an existing live `AgentLoop` or spawn duplicate event forwarders.
        let mut sessions = self.sessions.lock().await;
        if let Some(existing) = sessions.get(&session_id) {
            return Arc::clone(existing);
        }

        let control = agent.control_handle();
        let summary = build_summary_from_agent(&agent);
        let swarm_id = summary.swarm_id.clone();
        let agent_name = summary.agent_name.clone();

        let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded::<DaemonEvent>();
        let (flush_tx, mut flush_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        agent.set_event_sink(Some(ev_tx.clone()));

        let mut dispatch_state = DispatchState::default();
        if self.is_session_killed(&session_id) {
            dispatch_state.killed = true;
        }

        let record = Arc::new(SessionRecord {
            session_id: session_id.clone(),
            swarm_id,
            agent_name,
            control: StdMutex::new(control),
            event_tx: ev_tx,
            flush_events_tx: flush_tx,
            dispatch: StdMutex::new(dispatch_state),
            snapshot: StdMutex::new(SessionSnapshot { summary }),
            agent: AsyncMutex::new(agent),
        });

        // Spawn flushable event forwarder updating snapshot/tasks and publishing to EventHub.
        let state = Arc::clone(self);
        let rec_weak = Arc::downgrade(&record);
        let sid_clone = session_id.clone();
        tokio::spawn(async move {
            let apply_event = |event: DaemonEvent| {
                if let Some(rec) = rec_weak.upgrade() {
                    let mut snap = rec
                        .snapshot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match &event {
                        DaemonEvent::SessionStateChanged { state: st, .. } => {
                            snap.summary.state = *st;
                        }
                        DaemonEvent::SessionEntryAppended { entry, .. } => {
                            snap.summary.head_id = Some(entry.id.clone());
                            snap.summary.entries_count =
                                snap.summary.entries_count.saturating_add(1);
                            if let EntryKind::ModelChange { model } = &entry.kind {
                                snap.summary.model = model.clone();
                            }
                        }
                        DaemonEvent::BranchSwitched { new_head_id, .. } => {
                            snap.summary.head_id = Some(new_head_id.clone());
                        }
                        DaemonEvent::ToolCompleted { result, .. } => {
                            if let Some(ref tid) = result.task_id {
                                let state_for_lookup = Arc::clone(&state);
                                let tid_clone = tid.clone();
                                tokio::spawn(async move {
                                    if let Ok(info) =
                                        state_for_lookup.process.task_status(&tid_clone).await
                                    {
                                        state_for_lookup.record_task(info);
                                    }
                                });
                            }
                        }
                        DaemonEvent::TaskExited { task } => {
                            state.record_task(task.clone());
                        }
                        _ => {}
                    }
                }
                state
                    .events
                    .publish(EventScope::Session(sid_clone.clone()), event);
            };

            loop {
                tokio::select! {
                    biased;
                    maybe_event = ev_rx.next() => {
                        match maybe_event {
                            Some(event) => apply_event(event),
                            None => break,
                        }
                    }
                    maybe_ack = flush_rx.recv() => {
                        while let Ok(event) = ev_rx.try_recv() {
                            apply_event(event);
                        }
                        if let Some(ack) = maybe_ack {
                            let _ = ack.send(());
                        }
                    }
                }
            }
        });

        sessions.insert(session_id, Arc::clone(&record));
        record
    }

    fn wire_swarm_events(self: &Arc<Self>, manager: &mut SwarmManager, swarm_id: SwarmId) {
        let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded::<DaemonEvent>();
        let (flush_tx, mut flush_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        manager.set_event_sink(Some(ev_tx));
        {
            let mut flushers = self
                .swarm_event_flushers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            flushers.insert(swarm_id.clone(), flush_tx);
        }
        let events = Arc::clone(&self.events);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    maybe_event = ev_rx.next() => {
                        match maybe_event {
                            Some(event) => {
                                events.publish(EventScope::Swarm(swarm_id.clone()), event);
                            }
                            None => break,
                        }
                    }
                    maybe_ack = flush_rx.recv() => {
                        while let Ok(event) = ev_rx.try_recv() {
                            events.publish(EventScope::Swarm(swarm_id.clone()), event);
                        }
                        if let Some(ack) = maybe_ack {
                            let _ = ack.send(());
                        }
                    }
                }
            }
        });
    }

    async fn flush_session_events(&self, record: &SessionRecord) {
        let (tx, rx) = oneshot::channel();
        if record.flush_events_tx.send(tx).is_ok() {
            let _ = rx.await;
        }
    }

    async fn flush_swarm_events(&self, swarm_id: &SwarmId) {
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

    fn mark_session_killed(&self, session_id: &SessionId) {
        self.killed_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session_id.clone());
    }

    fn is_session_killed(&self, session_id: &SessionId) -> bool {
        self.killed_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(session_id)
    }

    fn begin_session_wakeup(self: &Arc<Self>, session_id: &SessionId) -> WakeupGuard {
        let mut map = self
            .waking_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *map.entry(session_id.clone()).or_insert(0) += 1;
        WakeupGuard {
            state: Arc::clone(self),
            session_id: session_id.clone(),
        }
    }

    fn end_session_wakeup(&self, session_id: &SessionId) {
        let mut map = self
            .waking_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = map.get_mut(session_id) {
            if *count <= 1 {
                map.remove(session_id);
            } else {
                *count -= 1;
            }
        }
    }

    fn is_session_waking(&self, session_id: &SessionId) -> bool {
        self.waking_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(session_id)
    }

    async fn load_swarm_member_session(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        member_name: &str,
        workspace_path: &str,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let _load_guard = self.session_load_lock.lock().await;
        self.load_swarm_member_session_unlocked(swarm_id, member_name, workspace_path, session_path)
            .await
    }

    async fn load_swarm_member_session_unlocked(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        member_name: &str,
        workspace_path: &str,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let system_instruction = self
            .build_session_system_prompt(workspace_path, Some(swarm_id), member_name, None)
            .await;

        let mut loop_cfg = AgentLoopConfig::new(
            session_path,
            workspace_path,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = member_name.to_owned();
        loop_cfg.swarm_id = Some(swarm_id.clone());
        loop_cfg.system_instruction = Some(system_instruction);

        let agent = AgentLoop::load(self.agent_deps(), loop_cfg).await?;
        let sid = agent.session_id().clone();
        if let Some(existing) = self.sessions.lock().await.get(&sid).cloned() {
            return Ok(existing);
        }
        Ok(self.register_agent_loop(agent).await)
    }

    async fn ensure_session_loaded(
        self: &Arc<Self>,
        session_id: &SessionId,
    ) -> CoreResult<Arc<SessionRecord>> {
        if let Some(record) = self.sessions.lock().await.get(session_id).cloned() {
            return Ok(record);
        }

        // Serialize loading of unloaded sessions so concurrent RPCs never create split-brain
        // `AgentLoop` instances over the same JSONL file.
        let _load_guard = self.session_load_lock.lock().await;
        if let Some(record) = self.sessions.lock().await.get(session_id).cloned() {
            return Ok(record);
        }

        // Check persisted solo sessions under `sessions_dir/<project_key>/<session_id>.jsonl`.
        let sessions_root = self.config.sessions_dir.to_string_lossy().into_owned();
        if self.fs.exists(&sessions_root).await? {
            let project_dirs = self.fs.list_dir(&sessions_root).await.unwrap_or_default();
            for proj in project_dirs {
                let candidate = join_posix_path(
                    &join_posix_path(&sessions_root, &proj),
                    &format!("{}.jsonl", sanitize_id_component(session_id.as_str())),
                );
                if self.fs.exists(&candidate).await? {
                    return self.load_solo_session_from_disk_unlocked(&candidate).await;
                }
            }
        }

        // Check persisted swarm member sessions.
        let swarm_arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let found = {
                let swarm = swarm_arc.lock().await;
                swarm.roster().members.values().find_map(|m| {
                    if &m.session_id == session_id {
                        Some((
                            swarm.swarm_id().clone(),
                            m.name.clone(),
                            m.workspace_path.clone(),
                            swarm.member_session_path(&m.name),
                        ))
                    } else {
                        None
                    }
                })
            };
            if let Some((swid, name, ws_path, sess_path)) = found {
                return self
                    .load_swarm_member_session_unlocked(&swid, &name, &ws_path, &sess_path)
                    .await;
            }
        }

        // Check persisted User Agent session under `<home>/user-agent/session.jsonl`.
        let ua_match = {
            let store = self.user_agent_store.lock().await;
            match store.status().await? {
                Some(rec) if &rec.session_id == session_id => Some((rec, store.session_path())),
                _ => None,
            }
        };
        if let Some((ua_rec, sess_path)) = ua_match {
            return self
                .load_user_agent_session_unlocked(&ua_rec, &sess_path)
                .await;
        }

        Err(CoreError::NotFound(format!("session '{session_id}'")))
    }

    async fn ensure_user_agent_session_loaded(
        self: &Arc<Self>,
        ua_record: &UserAgentRecord,
        _session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        if let Some(record) = self
            .sessions
            .lock()
            .await
            .get(&ua_record.session_id)
            .cloned()
        {
            return Ok(record);
        }
        let _load_guard = self.session_load_lock.lock().await;
        if let Some(record) = self
            .sessions
            .lock()
            .await
            .get(&ua_record.session_id)
            .cloned()
        {
            return Ok(record);
        }
        // Re-read the latest persisted `UserAgentRecord` under `session_load_lock` so a concurrent
        // `user_agent.migrate` cannot leave us loading a stale pre-migration epoch system prompt.
        let (fresh_ua, fresh_session_path) = {
            let store = self.user_agent_store.lock().await;
            let rec = store.require_record().await?;
            (rec, store.session_path())
        };
        self.load_user_agent_session_unlocked(&fresh_ua, &fresh_session_path)
            .await
    }

    async fn load_user_agent_session_unlocked(
        self: &Arc<Self>,
        ua_record: &UserAgentRecord,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let mut loop_cfg = AgentLoopConfig::new(
            session_path,
            &ua_record.home_dir,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = "user-agent".to_owned();
        loop_cfg.swarm_id = None;
        loop_cfg.system_instruction = Some(build_user_agent_system_prompt(ua_record));
        let agent = AgentLoop::load(self.agent_deps(), loop_cfg).await?;
        let sid = agent.session_id().clone();
        if let Some(existing) = self.sessions.lock().await.get(&sid).cloned() {
            return Ok(existing);
        }
        Ok(self.register_agent_loop(agent).await)
    }

    async fn load_solo_session_from_disk_unlocked(
        self: &Arc<Self>,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let raw = self.fs.read_to_string(session_path).await?;
        let tree = SessionTree::from_jsonl(&raw)?;
        let branch = tree.active_branch()?;
        let meta = match branch.first().map(|e| &e.kind) {
            Some(EntryKind::SessionMeta(meta)) => meta.clone(),
            _ => {
                return Err(CoreError::InvalidState(format!(
                    "session '{session_path}' missing SessionMeta root"
                )));
            }
        };

        let agent_name = meta.agent_name.clone().unwrap_or_else(|| "solo".to_owned());
        let system_instruction = self
            .build_session_system_prompt(
                &meta.workspace_path,
                meta.swarm_id.as_ref(),
                &agent_name,
                None,
            )
            .await;

        let mut loop_cfg = AgentLoopConfig::new(
            session_path,
            &meta.workspace_path,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = agent_name;
        loop_cfg.swarm_id = meta.swarm_id;
        loop_cfg.system_instruction = Some(system_instruction);

        let agent = AgentLoop::load(self.agent_deps(), loop_cfg).await?;
        Ok(self.register_agent_loop(agent).await)
    }

    async fn collect_session_summaries(
        &self,
        workspace_filter: Option<&str>,
    ) -> CoreResult<Vec<SessionSummary>> {
        let mut by_id: BTreeMap<SessionId, SessionSummary> = BTreeMap::new();

        // 1. In-memory active sessions take precedence.
        {
            let map = self.sessions.lock().await;
            for (sid, rec) in map.iter() {
                let summary = rec.summary();
                if workspace_filter.is_none_or(|w| summary.workspace_path == w) {
                    by_id.insert(sid.clone(), summary);
                }
            }
        }

        // 2. Discover any persisted solo sessions not yet loaded in memory.
        let sessions_root = self.config.sessions_dir.to_string_lossy().into_owned();
        if self.fs.exists(&sessions_root).await? {
            for proj in self.fs.list_dir(&sessions_root).await.unwrap_or_default() {
                let proj_dir = join_posix_path(&sessions_root, &proj);
                let files = self.fs.list_dir(&proj_dir).await.unwrap_or_default();
                for file in files {
                    if !file.ends_with(".jsonl") {
                        continue;
                    }
                    let path = join_posix_path(&proj_dir, &file);
                    let Ok(raw) = self.fs.read_to_string(&path).await else {
                        continue;
                    };
                    let Ok(tree) = SessionTree::from_jsonl(&raw) else {
                        continue;
                    };
                    let Ok(branch) = tree.active_branch() else {
                        continue;
                    };
                    let Some(EntryKind::SessionMeta(meta)) = branch.first().map(|e| &e.kind) else {
                        continue;
                    };
                    if by_id.contains_key(&meta.session_id) {
                        continue;
                    }
                    if workspace_filter.is_some_and(|w| meta.workspace_path != w) {
                        continue;
                    }
                    let mut active_model = meta.model.clone();
                    for entry in &branch {
                        if let EntryKind::ModelChange { model } = &entry.kind {
                            active_model = model.clone();
                        }
                    }
                    by_id.insert(
                        meta.session_id.clone(),
                        SessionSummary {
                            session_id: meta.session_id.clone(),
                            project_key: meta.project_key.clone(),
                            workspace_path: meta.workspace_path.clone(),
                            session_path: path,
                            title: meta.title.clone(),
                            model: active_model,
                            state: SessionState::Idle,
                            head_id: tree.head_id().cloned(),
                            swarm_id: meta.swarm_id.clone(),
                            agent_name: meta.agent_name.clone(),
                            created_at_ms: meta.created_at_ms,
                            entries_count: tree.len(),
                        },
                    );
                }
            }
        }

        Ok(by_id.into_values().collect())
    }

    async fn deliver_board_wakeups(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        from: &str,
        message_seq: u64,
        wake_ups: &[WakeUpDelivery],
        member_meta: &BTreeMap<String, (String, String)>,
    ) -> CoreResult<()> {
        for delivery in wake_ups {
            if self.is_session_killed(&delivery.session_id) {
                continue;
            }
            {
                let mut sched = self.scheduler.lock().await;
                let cancelled = sched.notify_message(&delivery.session_id, from);
                if !cancelled.is_empty() {
                    let path = self.config.scheduler_path.to_string_lossy().into_owned();
                    let _ = sched.save(self.fs.as_ref(), &path).await;
                }
            }

            let existing_record = self
                .sessions
                .lock()
                .await
                .get(&delivery.session_id)
                .cloned();
            let record = match existing_record {
                Some(r) => r,
                None => {
                    if let Some((ws_path, sess_path)) = member_meta.get(&delivery.member) {
                        self.load_swarm_member_session(
                            swarm_id,
                            &delivery.member,
                            ws_path,
                            sess_path,
                        )
                        .await?
                    } else {
                        continue;
                    }
                }
            };

            self.enqueue_session_work(
                record,
                PendingSessionWork::SwarmMention {
                    swarm_id: swarm_id.clone(),
                    from: from.to_owned(),
                    board_seq: message_seq,
                    unread_messages: delivery.unread_messages.clone(),
                },
                delivery.delivery_mode == WakeUpMode::QueueSteer,
            );
        }
        Ok(())
    }

    /// Count sessions with an active session driver (`dispatch.running`, `dispatch.in_turn`,
    /// or post-loop teardown still executing).
    ///
    /// Reported as `active_turns` in `daemon.info` / `daemon.drain` and awaited by
    /// `daemon.drain` so draining strictly waits until pre-turn popped work, active turns,
    /// post-turn event flushes, P0.4 fault alerts, and `Working -> Waiting` transitions finish.
    async fn active_drivers_count(&self) -> usize {
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        records
            .iter()
            .filter(|rec| {
                let dispatch = rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.running || dispatch.in_turn || dispatch.active_drivers > 0
            })
            .count()
    }

    async fn running_tasks_count(&self) -> usize {
        if let Some(os_runner) = &self.os_process {
            return os_runner.running_or_pending_tasks_count();
        }
        self.list_all_tasks(None)
            .await
            .into_iter()
            .filter(|t| t.state == TaskState::Running)
            .count()
    }

    fn has_running_tasks_for_session(&self, session_id: &SessionId) -> bool {
        if let Some(os_runner) = &self.os_process {
            return os_runner
                .list_tasks(Some(session_id))
                .iter()
                .any(|t| t.state == TaskState::Running);
        }
        let guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .any(|t| &t.session_id == session_id && t.state == TaskState::Running)
    }

    fn drain_revive_path(&self) -> PathBuf {
        self.config.home_dir.join(DRAIN_REVIVE_FILENAME)
    }

    async fn collect_drain_revive_entries(&self) -> Vec<DrainReviveEntry> {
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        let mut entries = Vec::new();
        for record in records {
            if self.is_session_killed(&record.session_id) {
                continue;
            }
            let (queued_prompts, pending_work) = {
                let dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed {
                    continue;
                }
                let mut prompts = Vec::new();
                let mut work_items = Vec::new();
                for item in &dispatch.inbox {
                    match item {
                        PendingSessionWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                            ..
                        } => {
                            prompts.push(text.clone());
                            work_items.push(DrainReviveWork::Prompt {
                                text: text.clone(),
                                mode: *mode,
                                expected_epoch: *expected_epoch,
                            });
                        }
                        PendingSessionWork::Notice { notice, .. } => {
                            prompts.push(notice.body.clone());
                            work_items.push(DrainReviveWork::Notice {
                                notice_kind: notice.kind,
                                source: notice.source.clone(),
                                body: notice.body.clone(),
                                metadata: notice.metadata.clone(),
                            });
                        }
                        PendingSessionWork::SwarmMention {
                            swarm_id,
                            from,
                            board_seq,
                            unread_messages,
                        } => {
                            let notice = build_swarm_mention_notice(
                                swarm_id,
                                from,
                                *board_seq,
                                unread_messages,
                                1,
                            );
                            prompts.push(notice.body);
                            work_items.push(DrainReviveWork::SwarmMention {
                                swarm_id: swarm_id.clone(),
                                from: from.clone(),
                                board_seq: *board_seq,
                                unread_messages: unread_messages.clone(),
                            });
                        }
                        PendingSessionWork::TaskCompleted(task) => {
                            prompts.push(format!("task:{}", task.id));
                            work_items.push(DrainReviveWork::TaskCompleted { task: task.clone() });
                        }
                        PendingSessionWork::TaskCompletedBatch(tasks) => {
                            for task in tasks {
                                prompts.push(format!("task:{}", task.id));
                                work_items
                                    .push(DrainReviveWork::TaskCompleted { task: task.clone() });
                            }
                        }
                        PendingSessionWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        } => {
                            work_items.push(DrainReviveWork::Compact {
                                summary: summary.clone(),
                                keep_recent: *keep_recent,
                                focus: focus.clone(),
                            });
                        }
                        PendingSessionWork::RunExistingHead => {
                            work_items.push(DrainReviveWork::RunExistingHead);
                        }
                        PendingSessionWork::ConsumeCancel => {}
                    }
                }
                let ctrl = record.control();
                if work_items.is_empty()
                    && (ctrl.has_pending_steer() || ctrl.has_pending_follow_up())
                {
                    work_items.push(DrainReviveWork::RunExistingHead);
                }
                (prompts, work_items)
            };

            if !pending_work.is_empty() {
                entries.push(DrainReviveEntry {
                    session_id: record.session_id.clone(),
                    swarm_id: record.swarm_id.clone(),
                    member: record.agent_name.clone(),
                    queued_prompts,
                    pending_work,
                });
            }
        }
        entries
    }

    fn write_drain_revive_manifest(&self, entries: &[DrainReviveEntry]) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.config.home_dir)?;
        let manifest = DrainReviveManifest {
            version: DRAIN_REVIVE_SCHEMA_VERSION,
            created_at_ms: self.clock.now_ms(),
            entries: entries.to_vec(),
        };
        let payload = serde_json::to_vec_pretty(&manifest)
            .map_err(|err| std::io::Error::other(format!("serialize drain manifest: {err}")))?;

        let final_path = self.drain_revive_path();
        let seq = self.revive_temp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{DRAIN_REVIVE_FILENAME}.tmp.{}.{seq}", std::process::id());
        let tmp_path = self.config.home_dir.join(tmp_name);

        let write_result = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)?;
                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
                f
            };
            #[cfg(not(unix))]
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;

            file.write_all(&payload)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_result
    }

    async fn revive_from_drain_manifest(self: &Arc<Self>) {
        let revive_path = self.drain_revive_path();
        let raw = match std::fs::read_to_string(&revive_path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                warn!(
                    "failed to read drain revive manifest '{}': {err}",
                    revive_path.display()
                );
                self.quarantine_corrupt_revive_manifest(&revive_path);
                return;
            }
        };

        let manifest = match serde_json::from_str::<DrainReviveManifest>(&raw) {
            Ok(parsed) if parsed.version == DRAIN_REVIVE_SCHEMA_VERSION => parsed,
            Ok(parsed) => {
                warn!(
                    "ignoring drain revive manifest '{}' with unsupported version {}",
                    revive_path.display(),
                    parsed.version
                );
                self.quarantine_corrupt_revive_manifest(&revive_path);
                return;
            }
            Err(err) => {
                warn!(
                    "ignoring corrupt drain revive manifest '{}': {err}",
                    revive_path.display()
                );
                self.quarantine_corrupt_revive_manifest(&revive_path);
                return;
            }
        };

        // Fail-closed validation of all slugs before queueing anything.
        for entry in &manifest.entries {
            if validate_id_slug("session_id", entry.session_id.as_str()).is_err() {
                warn!(
                    "ignoring corrupt drain revive manifest '{}' with invalid session_id '{}'",
                    revive_path.display(),
                    entry.session_id
                );
                self.quarantine_corrupt_revive_manifest(&revive_path);
                return;
            }
            if let Some(ref swid) = entry.swarm_id
                && validate_id_slug("swarm_id", swid.as_str()).is_err()
            {
                warn!(
                    "ignoring corrupt drain revive manifest '{}' with invalid swarm_id '{}'",
                    revive_path.display(),
                    swid
                );
                self.quarantine_corrupt_revive_manifest(&revive_path);
                return;
            }
        }

        for entry in manifest.entries {
            if self.is_session_killed(&entry.session_id) {
                continue;
            }

            let mut wakeup_guard = None;
            let record_res = if let (Some(swarm_id), Some(member_name)) =
                (&entry.swarm_id, &entry.member)
            {
                let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                let Some(swarm_arc) = swarm_opt else {
                    warn!(
                        "skipping drain revive for session '{}': swarm '{}' not found",
                        entry.session_id, swarm_id
                    );
                    continue;
                };
                let member_info = {
                    let mut swarm = swarm_arc.lock().await;
                    let Some(m) = swarm.member(member_name) else {
                        warn!(
                            "skipping drain revive for session '{}': member '{}' not found in swarm '{}'",
                            entry.session_id, member_name, swarm_id
                        );
                        continue;
                    };
                    if m.state == MemberState::Killed || m.session_id != entry.session_id {
                        continue;
                    }
                    let workspace_path = m.workspace_path.clone();
                    wakeup_guard = Some(self.begin_session_wakeup(&entry.session_id));
                    let _ = swarm
                        .set_member_state(member_name, MemberState::Working)
                        .await;
                    (workspace_path, swarm.member_session_path(member_name))
                };
                self.load_swarm_member_session(
                    swarm_id,
                    member_name,
                    &member_info.0,
                    &member_info.1,
                )
                .await
            } else {
                self.ensure_session_loaded(&entry.session_id).await
            };

            let record = match record_res {
                Ok(rec) => rec,
                Err(err) => {
                    warn!(
                        "skipping drain revive for session '{}': failed to load session: {err}",
                        entry.session_id
                    );
                    drop(wakeup_guard);
                    continue;
                }
            };

            if !entry.pending_work.is_empty() {
                for item in entry.pending_work {
                    let (work, urgent) = match item {
                        DrainReviveWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                        } => (
                            PendingSessionWork::Prompt {
                                text,
                                mode,
                                expected_epoch,
                                done_tx: None,
                            },
                            mode == PromptMode::Steer,
                        ),
                        DrainReviveWork::Notice {
                            notice_kind,
                            source,
                            body,
                            metadata,
                        } => (
                            PendingSessionWork::Notice {
                                notice: QueuedSystemNotice {
                                    kind: notice_kind,
                                    source,
                                    body,
                                    metadata,
                                },
                                done_tx: None,
                            },
                            false,
                        ),
                        DrainReviveWork::SwarmMention {
                            swarm_id,
                            from,
                            board_seq,
                            unread_messages,
                        } => (
                            PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                            },
                            false,
                        ),
                        DrainReviveWork::TaskCompleted { task } => {
                            (PendingSessionWork::TaskCompleted(task), false)
                        }
                        DrainReviveWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        } => (
                            PendingSessionWork::Compact {
                                summary,
                                keep_recent,
                                focus,
                            },
                            false,
                        ),
                        DrainReviveWork::RunExistingHead => {
                            (PendingSessionWork::RunExistingHead, false)
                        }
                    };
                    self.enqueue_session_work(Arc::clone(&record), work, urgent);
                }
            } else if !entry.queued_prompts.is_empty() {
                for text in entry.queued_prompts {
                    self.enqueue_session_work(
                        Arc::clone(&record),
                        PendingSessionWork::Prompt {
                            text,
                            mode: PromptMode::FollowUp,
                            expected_epoch: None,
                            done_tx: None,
                        },
                        false,
                    );
                }
            } else {
                self.enqueue_session_work(
                    Arc::clone(&record),
                    PendingSessionWork::RunExistingHead,
                    false,
                );
            }

            drop(wakeup_guard);
        }

        // Consume manifest cleanly after queueing all entries so it cannot replay twice.
        if let Err(err) = std::fs::remove_file(&revive_path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            warn!(
                "failed to remove consumed drain revive manifest '{}': {err}",
                revive_path.display()
            );
        }
    }

    fn quarantine_corrupt_revive_manifest(&self, path: &Path) {
        let corrupt_path = self
            .config
            .home_dir
            .join(format!("{DRAIN_REVIVE_FILENAME}.corrupt"));
        if std::fs::rename(path, &corrupt_path).is_err() {
            let _ = std::fs::remove_file(path);
        }
    }

    async fn resume_paused_sessions(self: &Arc<Self>) {
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        for record in records {
            if self.is_session_killed(&record.session_id) {
                continue;
            }
            let should_spawn = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let ctrl = record.control();
                let has_work = !dispatch.inbox.is_empty()
                    || ctrl.has_pending_steer()
                    || ctrl.has_pending_follow_up()
                    || ctrl.is_cancel_requested();
                if !dispatch.running
                    && !dispatch.killed
                    && !dispatch.terminating
                    && has_work
                    && !self.is_draining()
                {
                    dispatch.begin_driver();
                    true
                } else {
                    false
                }
            };
            if should_spawn {
                self.spawn_session_driver(record);
            }
        }
    }

    /// Enqueue work onto a session's deterministic runner. Returns `true` if a turn was already
    /// actively running (urgent steers interrupt mid-turn via `AgentControlHandle`; follow-ups
    /// and non-urgent work queue in `dispatch.inbox` with honest `done_tx` completion semantics).
    fn enqueue_session_work(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        work: PendingSessionWork,
        urgent: bool,
    ) -> bool {
        let draining = self.is_draining();
        let should_spawn = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || self.is_session_killed(&record.session_id) {
                dispatch.killed = true;
                fail_pending_work(
                    work,
                    CoreError::InvalidState(format!(
                        "session '{}' is killed and cannot run new turns",
                        record.session_id
                    )),
                );
                return false;
            }
            if dispatch.running {
                match work {
                    PendingSessionWork::Prompt {
                        text,
                        mode: PromptMode::Steer,
                        expected_epoch,
                        done_tx,
                    } => {
                        if !draining && dispatch.in_turn && expected_epoch.is_none() {
                            record.control().enqueue_steer(text);
                            if let Some(tx) = done_tx {
                                dispatch.control_waiters.push(tx);
                            }
                        } else {
                            dispatch.inbox.push_front(PendingSessionWork::Prompt {
                                text,
                                mode: PromptMode::Steer,
                                expected_epoch,
                                done_tx,
                            });
                        }
                    }
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        expected_epoch,
                        done_tx,
                    } => {
                        // Queue non-urgent prompts (`Normal` / `FollowUp`) onto `dispatch.inbox` so
                        // they execute right after the active turn settles to `Idle` AND `done_tx`
                        // receives the real `TurnRunSummary`!
                        dispatch.inbox.push_back(PendingSessionWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                            done_tx,
                        });
                    }
                    PendingSessionWork::Notice { notice, done_tx } => {
                        if !draining && urgent && dispatch.in_turn {
                            record.control().enqueue_system_notice(notice, true);
                            if let Some(tx) = done_tx {
                                dispatch.control_waiters.push(tx);
                            }
                        } else if urgent {
                            dispatch
                                .inbox
                                .push_front(PendingSessionWork::Notice { notice, done_tx });
                        } else {
                            dispatch
                                .inbox
                                .push_back(PendingSessionWork::Notice { notice, done_tx });
                        }
                    }
                    PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                    } => {
                        if !draining && urgent && dispatch.in_turn {
                            let notice = build_swarm_mention_notice(
                                &swarm_id,
                                &from,
                                board_seq,
                                &unread_messages,
                                1,
                            );
                            record.control().enqueue_system_notice(notice, true);
                        } else if urgent {
                            dispatch.inbox.push_front(PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                            });
                        } else {
                            dispatch.inbox.push_back(PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                            });
                        }
                    }
                    PendingSessionWork::TaskCompleted(task) => {
                        dispatch
                            .inbox
                            .push_back(PendingSessionWork::TaskCompleted(task));
                    }
                    PendingSessionWork::TaskCompletedBatch(tasks) => {
                        dispatch
                            .inbox
                            .push_back(PendingSessionWork::TaskCompletedBatch(tasks));
                    }
                    PendingSessionWork::Compact {
                        summary,
                        keep_recent,
                        focus,
                    } => {
                        dispatch.inbox.push_back(PendingSessionWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        });
                    }
                    PendingSessionWork::RunExistingHead | PendingSessionWork::ConsumeCancel => {}
                }
                return true;
            } else if dispatch.terminating || draining {
                // Hold work cleanly in `dispatch.inbox` without starting new LLM turns while
                // `rpc_swarm_kill` is stopping the worker OR while daemon drain mode is active.
                if urgent {
                    dispatch.inbox.push_front(work);
                } else {
                    dispatch.inbox.push_back(work);
                }
                return false;
            } else {
                dispatch.begin_driver();
                if urgent {
                    dispatch.inbox.push_front(work);
                } else {
                    dispatch.inbox.push_back(work);
                }
                true
            }
        };

        if should_spawn {
            self.spawn_session_driver(record);
        }
        false
    }

    /// Spawn `run_session_driver` paired with a panic-safe `SessionDriverGuard`.
    ///
    /// Caller must have already called `dispatch.begin_driver()` under `record.dispatch` lock.
    fn spawn_session_driver(self: &Arc<Self>, record: Arc<SessionRecord>) {
        let state = Arc::clone(self);
        let guard = SessionDriverGuard::new(Arc::clone(self), Arc::clone(&record));
        tokio::spawn(async move {
            state.run_session_driver(record, guard).await;
        });
    }

    async fn run_session_driver(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        mut driver_guard: SessionDriverGuard,
    ) {
        let mut final_waiters: Option<FinalTurnWaiters> = None;

        loop {
            let next_work = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.terminating || dispatch.killed || self.is_draining() {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    break;
                }
                match dispatch.inbox.pop_front() {
                    Some(item) => coalesce_next_work(item, &mut dispatch.inbox),
                    None => {
                        let ctrl = record.control();
                        if ctrl.has_pending_steer() || ctrl.has_pending_follow_up() {
                            PendingSessionWork::RunExistingHead
                        } else if ctrl.is_cancel_requested() {
                            PendingSessionWork::ConsumeCancel
                        } else {
                            dispatch.running = false;
                            driver_guard.mark_loop_exited();
                            break;
                        }
                    }
                }
            };

            let mut agent = record.agent.lock().await;

            {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    fail_pending_work(
                        next_work,
                        CoreError::InvalidState(format!(
                            "session '{}' was killed",
                            record.session_id
                        )),
                    );
                    break;
                }
                if dispatch.terminating || self.is_draining() {
                    dispatch.inbox.push_front(next_work);
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    break;
                }
                if !matches!(next_work, PendingSessionWork::Compact { .. }) {
                    dispatch.in_turn = true;
                }
            }

            if let PendingSessionWork::Compact {
                summary,
                keep_recent,
                focus,
            } = next_work
            {
                if let Err(err) = self
                    .append_lossless_compaction(
                        &record,
                        &mut agent,
                        summary.as_deref(),
                        keep_recent,
                        focus.as_deref(),
                        false,
                    )
                    .await
                {
                    warn!(
                        "deferred compaction failed for session '{}': {err}",
                        record.session_id
                    );
                }
                drop(agent);
                let exiting = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let ctrl = record.control();
                    let has_more_work = !dispatch.inbox.is_empty()
                        || ctrl.has_pending_steer()
                        || ctrl.has_pending_follow_up()
                        || ctrl.is_cancel_requested();
                    let exiting = dispatch.terminating
                        || dispatch.killed
                        || self.is_draining()
                        || !has_more_work;
                    if exiting {
                        dispatch.running = false;
                        driver_guard.mark_loop_exited();
                    }
                    exiting
                };
                if exiting {
                    break;
                }
                continue;
            }

            let was_run_existing_head = matches!(next_work, PendingSessionWork::RunExistingHead);
            let preflight = if matches!(next_work, PendingSessionWork::ConsumeCancel) {
                Ok(())
            } else {
                // Re-verify monotonic User Agent epoch fence AFTER acquiring `record.agent` and
                // BEFORE executing the prompt so a concurrent `user_agent.migrate` fails closed
                // without mutating `session.jsonl`.
                let epoch_res = match &next_work {
                    PendingSessionWork::Prompt {
                        expected_epoch: Some(expected),
                        ..
                    } => self
                        .user_agent_store
                        .lock()
                        .await
                        .assert_epoch(*expected)
                        .await
                        .map(|_| ()),
                    _ => Ok(()),
                };
                match epoch_res {
                    Ok(()) => self.check_session_project_budget(&record).await.map(|_| ()),
                    Err(err) => Err(err),
                }
            };

            let mut budget_blocked_control = preflight.is_err() && was_run_existing_head;

            if preflight.is_ok()
                && !matches!(next_work, PendingSessionWork::ConsumeCancel)
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
                && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
            {
                let mut swarm = swarm_arc.lock().await;
                if swarm.member(member_name).is_some_and(|m| {
                    m.state != MemberState::Working && m.state != MemberState::Killed
                }) {
                    let _ = swarm
                        .set_member_state(member_name, MemberState::Working)
                        .await;
                }
            }

            let (mut result, done_tx) = match preflight {
                Err(preflight_err) => {
                    let done_tx = match next_work {
                        PendingSessionWork::Prompt { done_tx, .. }
                        | PendingSessionWork::Notice { done_tx, .. } => done_tx,
                        _ => None,
                    };
                    (Err(preflight_err), done_tx)
                }
                Ok(()) => match next_work {
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        expected_epoch: _,
                        done_tx,
                    } => (agent.submit_prompt(text, mode).await, done_tx),
                    PendingSessionWork::Notice { notice, done_tx } => {
                        let res = match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, done_tx)
                    }
                    PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                    } => {
                        let notice = build_swarm_mention_notice(
                            &swarm_id,
                            &from,
                            board_seq,
                            &unread_messages,
                            unread_messages.len().max(1),
                        );
                        let res = match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::TaskCompleted(task) => {
                        let res = match agent.deliver_task_completed(&task).await {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::TaskCompletedBatch(tasks) => {
                        for task in &tasks {
                            let _ = record
                                .event_tx
                                .unbounded_send(DaemonEvent::TaskExited { task: task.clone() });
                        }
                        let notice = build_task_completed_batch_notice(&tasks);
                        let res = match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::Compact { .. } => {
                        unreachable!("PendingSessionWork::Compact handled before turn dispatch")
                    }
                    PendingSessionWork::RunExistingHead => (agent.run_pending().await, None),
                    PendingSessionWork::ConsumeCancel => {
                        let reason = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .pending_cancel_reason
                            .take();
                        let _ = agent.cancel(reason).await;
                        (
                            Ok(TurnRunSummary {
                                cancelled: true,
                                final_state: agent.state(),
                                ..TurnRunSummary::default()
                            }),
                            None,
                        )
                    }
                },
            };

            // Record turn 1's token usage IMMEDIATELY before entering the steer/follow-up drain
            // loop so subsequent `check_session_project_budget` checks observe turn 1's spend AND
            // turn 1's usage is never lost if a follow-up hits the budget cap or errors (`[D62]`).
            if let Ok(ref summary) = result
                && summary.total_usage != TokenUsage::default()
            {
                self.record_session_project_usage(&record, summary.total_usage)
                    .await;
            }

            // Before setting `in_turn = false` and releasing `agent`, drain any steer/follow-up
            // or unconsumed cancel that arrived right as `agent` finished its turn!
            loop {
                let ctrl = record.control();
                if ctrl.is_cancel_requested() {
                    let reason = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pending_cancel_reason
                        .take();
                    let _ = agent.cancel(reason).await;
                    if let Ok(ref mut summary) = result {
                        summary.cancelled = true;
                        summary.final_state = agent.state();
                    }
                    continue;
                }
                if ctrl.has_pending_steer() || ctrl.has_pending_follow_up() {
                    if let Err(budget_err) = self.check_session_project_budget(&record).await {
                        budget_blocked_control = true;
                        result = Err(budget_err);
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.in_turn = false;
                        dispatch.pending_cancel_reason = None;
                        break;
                    }
                    match agent.run_pending().await {
                        Ok(extra) => {
                            if extra.total_usage != TokenUsage::default() {
                                self.record_session_project_usage(&record, extra.total_usage)
                                    .await;
                            }
                            if let Ok(ref mut summary) = result {
                                merge_turn_summaries(summary, extra);
                            } else {
                                result = Ok(extra);
                            }
                        }
                        Err(err) => {
                            result = Err(err);
                            let mut dispatch = record
                                .dispatch
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            dispatch.in_turn = false;
                            dispatch.pending_cancel_reason = None;
                            break;
                        }
                    }
                    continue;
                }

                // Atomically verify under `dispatch` lock before clearing `in_turn` so no
                // concurrent steer or cancel can slip into `control` unnoticed.
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let ctrl_again = record.control();
                if ctrl_again.is_cancel_requested()
                    || ctrl_again.has_pending_steer()
                    || ctrl_again.has_pending_follow_up()
                {
                    continue;
                }
                dispatch.in_turn = false;
                dispatch.pending_cancel_reason = None;
                break;
            }

            // Between-turn lossless auto-compaction (`#192` P0 #2, ADR 0004): after the turn
            // completes and `dispatch.in_turn` is cleared, compact earlier entries into a single
            // lossless `EntryKind::Compaction` node when prompt tokens reach the configured
            // threshold and enough entries exist beyond `auto_compact_keep_recent`.
            if let Ok(ref summary) = result
                && !summary.cancelled
                && summary.model_turns > 0
                && !self.is_draining()
                && let Some(threshold) = self.config.auto_compact_prompt_tokens
            {
                let observed_prompt_tokens = last_assistant_prompt_tokens(&agent)
                    .unwrap_or(summary.total_usage.prompt_tokens);
                if observed_prompt_tokens >= threshold {
                    match self
                        .append_lossless_compaction(
                            &record,
                            &mut agent,
                            None,
                            self.config.auto_compact_keep_recent,
                            Some("between-turn auto-compaction"),
                            true,
                        )
                        .await
                    {
                        Ok(Some(entry)) => {
                            info!(
                                "auto-compacted session '{}' at prompt_tokens={} (threshold={}, entry={})",
                                record.session_id, observed_prompt_tokens, threshold, entry.id
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(
                                "auto-compaction failed for session '{}': {err}",
                                record.session_id
                            );
                        }
                    }
                }
            }

            // Flush session event forwarder BEFORE resolving waiters or releasing `agent` so
            // `EventHub` and `record.snapshot` reflect the finished turn immediately and cannot
            // race with another `record.agent` holder (such as `rpc_session_compact`).
            self.flush_session_events(&record).await;

            let mut turn_err_msg: Option<String> = None;
            if let Err(ref err) = result {
                warn!("session '{}' turn error: {err}", record.session_id);
                let msg = err.to_string();
                turn_err_msg = Some(msg.clone());
                let was_idle = {
                    let mut snap = record
                        .snapshot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let was_idle = snap.summary.state == SessionState::Idle;
                    snap.summary.state = SessionState::Idle;
                    was_idle
                };
                let scope = EventScope::Session(record.session_id.clone());
                self.events.publish(
                    scope.clone(),
                    DaemonEvent::TurnError {
                        session_id: record.session_id.clone(),
                        message: msg,
                    },
                );
                if !was_idle {
                    self.events.publish(
                        scope,
                        DaemonEvent::SessionStateChanged {
                            session_id: record.session_id.clone(),
                            state: SessionState::Idle,
                        },
                    );
                }
            }

            drop(agent);

            // P0.4: Surface unrecoverable non-coordinator worker turn errors to `@coordinator`
            // on the swarm's durable board so crashed workers never silently hang in `waiting`.
            if let Some(err_text) = turn_err_msg
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
                && member_name != epsilon_core::COORDINATOR_NAME
            {
                let should_alert = {
                    let dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    !dispatch.killed
                        && !dispatch.terminating
                        && !self.is_session_killed(&record.session_id)
                };
                if should_alert {
                    self.post_worker_turn_error_alert(
                        swarm_id,
                        member_name,
                        &record.session_id,
                        &err_text,
                    )
                    .await;
                }
            }

            let (control_waiters, exiting) = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let waiters = std::mem::take(&mut dispatch.control_waiters);
                let ctrl = record.control();
                let has_more_work = !dispatch.inbox.is_empty()
                    || (!budget_blocked_control
                        && (ctrl.has_pending_steer() || ctrl.has_pending_follow_up()))
                    || ctrl.is_cancel_requested();
                let exiting =
                    dispatch.terminating || dispatch.killed || self.is_draining() || !has_more_work;
                if exiting {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                }
                (waiters, exiting)
            };
            if exiting {
                final_waiters = Some(FinalTurnWaiters {
                    control_waiters,
                    done_tx,
                    result,
                });
                break;
            }
            resolve_turn_waiters(control_waiters, done_tx, result);
        }

        // Driver exited (`dispatch.running == false`). Transition non-killed swarm member from
        // `Working` -> `Waiting` ONLY if no new work, running background tasks, or concurrent
        // board/stall wake-up arrived (P0.3).
        self.maybe_transition_swarm_member_to_waiting(&record).await;
        // Drop `driver_guard` BEFORE resolving final waiters so both `daemon.drain` waiters
        // and `session.prompt(wait: true)` callers observe `active_drivers == 0` immediately.
        drop(driver_guard);
        if let Some(waiters) = final_waiters {
            resolve_turn_waiters(waiters.control_waiters, waiters.done_tx, waiters.result);
        }
    }

    async fn append_lossless_compaction(
        self: &Arc<Self>,
        record: &Arc<SessionRecord>,
        agent: &mut AgentLoop,
        explicit_summary: Option<&str>,
        keep_recent: usize,
        focus: Option<&str>,
        auto_mode: bool,
    ) -> CoreResult<Option<SessionEntry>> {
        let branch = agent.tree().active_branch()?;
        if branch.is_empty() {
            if auto_mode {
                return Ok(None);
            }
            return Err(CoreError::InvalidState(
                "cannot compact an empty session tree".to_owned(),
            ));
        }

        let projected = agent.tree().project_context()?;
        if auto_mode && projected.len() <= keep_recent.saturating_add(1) {
            return Ok(None);
        }

        let Some(replaces_idx) = select_lossless_compaction_replaces_idx(&branch, keep_recent)
        else {
            return Ok(None);
        };

        let replaces_through_id = branch[replaces_idx].id.clone();
        let kept_ids: HashSet<&EntryId> = branch
            .iter()
            .skip(replaces_idx + 1)
            .map(|entry| &entry.id)
            .collect();
        let compacted_entries: Vec<&SessionEntry> = projected
            .iter()
            .copied()
            .filter(|entry| !kept_ids.contains(&entry.id))
            .collect();

        if auto_mode && compacted_entries.is_empty() {
            return Ok(None);
        }

        let summary = match explicit_summary.map(str::trim).filter(|s| !s.is_empty()) {
            Some(text) => text.to_owned(),
            None => synthesize_lossless_compaction_summary(
                &compacted_entries,
                &replaces_through_id,
                focus,
            ),
        };

        let entry = SessionEntry {
            id: EntryId::from(self.rng.next_id("ent")),
            parent_id: agent.tree().head_id().cloned(),
            ts_ms: self.clock.now_ms(),
            kind: EntryKind::Compaction {
                summary,
                replaces_through_id,
            },
        };

        agent.tree().validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs
            .append_line(&agent.config().session_path, &line)
            .await?;

        let mut reloaded = AgentLoop::load(self.agent_deps(), agent.config().clone()).await?;
        let post_projected = reloaded.tree().project_context()?;
        if has_orphaned_tool_result(&post_projected) {
            return Err(CoreError::InvalidState(
                "lossless compaction invariant violated: orphaned ToolResult in projected context"
                    .to_owned(),
            ));
        }
        reloaded.set_event_sink(Some(record.event_tx.clone()));
        {
            let _dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            record.set_control(reloaded.control_handle());
        }
        *agent = reloaded;

        let _ = record
            .event_tx
            .unbounded_send(DaemonEvent::SessionEntryAppended {
                session_id: record.session_id.clone(),
                entry: entry.clone(),
            });
        self.flush_session_events(record).await;

        Ok(Some(entry))
    }

    async fn post_worker_turn_error_alert(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        member_name: &str,
        session_id: &SessionId,
        err_text: &str,
    ) {
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };

        let sanitized = sanitize_fault_alert_text(err_text, 400);
        let body = format!(
            "[daemon fault alert] @coordinator worker '{member_name}' (session '{session_id}') hit an unrecoverable turn error: {sanitized}"
        );
        let explicit_to = vec![epsilon_core::COORDINATOR_NAME.to_owned()];

        let post_outcome = {
            let mut swarm = swarm_arc.lock().await;
            let res = swarm
                .post_board(member_name, body, &explicit_to, false)
                .await;
            match res {
                Ok((msg, wakes)) => {
                    let mut meta = BTreeMap::new();
                    let mut guards = Vec::with_capacity(wakes.len());
                    for w in &wakes {
                        guards.push(self.begin_session_wakeup(&w.session_id));
                        if let Some(m) = swarm.member(&w.member) {
                            meta.insert(
                                w.member.clone(),
                                (
                                    m.workspace_path.clone(),
                                    swarm.member_session_path(&w.member),
                                ),
                            );
                        }
                    }
                    Ok((msg, wakes, meta, guards))
                }
                Err(err) => Err(err),
            }
        };

        match post_outcome {
            Ok((msg, wakes, meta, guards)) => {
                if let Err(err) = self
                    .deliver_board_wakeups(swarm_id, member_name, msg.seq, &wakes, &meta)
                    .await
                {
                    warn!(
                        "failed to wake coordinator for worker '{member_name}' turn error in swarm '{swarm_id}': {err}"
                    );
                }
                drop(guards);
                self.flush_swarm_events(swarm_id).await;
                self.notify_swarm_activity(swarm_id).await;
                self.sync_swarm_stall_status(swarm_id).await;
            }
            Err(err) => {
                warn!(
                    "failed to post worker fault alert for '{member_name}' in swarm '{swarm_id}': {err}"
                );
            }
        }
    }

    async fn maybe_transition_swarm_member_to_waiting(&self, record: &SessionRecord) {
        if let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name) {
            let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
            if let Some(swarm_arc) = swarm_opt {
                let transitioned = {
                    let mut swarm = swarm_arc.lock().await;
                    let still_idle = {
                        let dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let ctrl = record.control();
                        !dispatch.running
                            && !dispatch.killed
                            && !dispatch.terminating
                            && dispatch.inbox.is_empty()
                            && !ctrl.has_pending_steer()
                            && !ctrl.has_pending_follow_up()
                            && !self.is_session_waking(&record.session_id)
                            && !self.has_running_tasks_for_session(&record.session_id)
                    };
                    if still_idle
                        && let Some(m) = swarm.member(member_name)
                        && m.state == MemberState::Working
                    {
                        let _ = swarm
                            .set_member_state(member_name, MemberState::Waiting)
                            .await;
                        true
                    } else {
                        false
                    }
                };
                if transitioned {
                    self.flush_swarm_events(swarm_id).await;
                    if member_name != epsilon_core::COORDINATOR_NAME {
                        self.notify_swarm_activity(swarm_id).await;
                    }
                    self.sync_swarm_stall_status(swarm_id).await;
                }
            }
        }
    }

    async fn notify_swarm_activity(&self, swarm_id: &SwarmId) {
        self.scheduler.lock().await.notify_swarm_activity(swarm_id);
    }

    async fn sync_swarm_stall_status(&self, swarm_id: &SwarmId) {
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };
        let (all_waiting, has_active_workers) = {
            let swarm = swarm_arc.lock().await;
            let mut has_active_workers = false;
            let mut all_wait = true;
            for (name, member) in &swarm.roster().members {
                if member.state == MemberState::Killed {
                    continue;
                }
                if name != epsilon_core::COORDINATOR_NAME
                    && matches!(member.state, MemberState::Working | MemberState::Waiting)
                {
                    has_active_workers = true;
                }
                if member.state != MemberState::Waiting {
                    all_wait = false;
                }
            }
            (has_active_workers && all_wait, has_active_workers)
        };
        self.scheduler
            .lock()
            .await
            .report_swarm_waiting(swarm_id, all_waiting, has_active_workers);
    }

    async fn swarm_project_slug(&self, swarm_id: &SwarmId) -> Option<ProjectSlug> {
        let swarm_arc = self.swarms.lock().await.get(swarm_id).cloned()?;
        let swarm = swarm_arc.lock().await;
        swarm.roster().project.clone()
    }

    async fn check_session_project_budget(
        &self,
        record: &SessionRecord,
    ) -> CoreResult<Option<ProjectSlug>> {
        let Some(ref swarm_id) = record.swarm_id else {
            return Ok(None);
        };
        let Some(project_slug) = self.swarm_project_slug(swarm_id).await else {
            return Ok(None);
        };
        self.project_store
            .lock()
            .await
            .check_budget(project_slug.as_str())
            .await?;
        Ok(Some(project_slug))
    }

    async fn record_session_project_usage(&self, record: &SessionRecord, usage: TokenUsage) {
        let Some(ref swarm_id) = record.swarm_id else {
            return;
        };
        let Some(project_slug) = self.swarm_project_slug(swarm_id).await else {
            return;
        };
        if let Err(err) = self
            .project_store
            .lock()
            .await
            .record_usage(project_slug.as_str(), usage)
            .await
        {
            warn!(
                "failed to record token usage for project '{}' (swarm '{}'): {err}",
                project_slug, swarm_id
            );
        }
    }

    async fn get_swarm(
        &self,
        swarm_id: &SwarmId,
    ) -> Result<Arc<AsyncMutex<SwarmManager>>, RpcError> {
        self.swarms
            .lock()
            .await
            .get(swarm_id)
            .cloned()
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{swarm_id}' not found"),
                )
            })
    }

    fn record_task(&self, info: TaskInfo) {
        let mut guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(info.id.clone(), info);
    }

    async fn list_all_tasks(&self, session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        if let Some(os_runner) = &self.os_process {
            for info in os_runner.list_tasks(None) {
                self.record_task(info);
            }
        }

        let ids: Vec<TaskId> = {
            let guard = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.keys().cloned().collect()
        };

        for id in ids {
            if let Ok(fresh) = self.process.task_status(&id).await {
                self.record_task(fresh);
            }
        }

        let guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .filter(|t| session_id.is_none_or(|sid| &t.session_id == sid))
            .cloned()
            .collect()
    }
}

fn build_summary_from_agent(agent: &AgentLoop) -> SessionSummary {
    let branch = agent.tree().active_branch().unwrap_or_default();
    let meta = branch.first().and_then(|e| match &e.kind {
        EntryKind::SessionMeta(m) => Some(m),
        _ => None,
    });
    SessionSummary {
        session_id: agent.session_id().clone(),
        project_key: meta.map(|m| m.project_key.clone()).unwrap_or_default(),
        workspace_path: meta
            .map(|m| m.workspace_path.clone())
            .unwrap_or_else(|| agent.config().workspace_path.clone()),
        session_path: agent.config().session_path.clone(),
        title: meta.and_then(|m| m.title.clone()),
        model: agent.model_config().clone(),
        state: agent.state(),
        head_id: agent.tree().head_id().cloned(),
        swarm_id: agent.config().swarm_id.clone(),
        agent_name: Some(agent.config().agent_name.clone()),
        created_at_ms: meta.map(|m| m.created_at_ms).unwrap_or(0),
        entries_count: agent.tree().len(),
    }
}

fn collect_tree_entries(tree: &SessionTree) -> Vec<SessionEntry> {
    tree.entry_ids()
        .iter()
        .filter_map(|id| tree.get(id).cloned())
        .collect()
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

pub(crate) fn validate_id_slug(kind: &str, raw: &str) -> Result<(), RpcError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "{kind} must be 1..=64 ASCII characters matching ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$"
            ),
        ));
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "{kind} '{raw}' contains invalid characters (expected ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$)"
            ),
        ));
    }
    Ok(())
}

/// Coalesce consecutive queued `TaskCompleted` or `SwarmMention` follow-up items for the same
/// session into a single turn (`#57` P0.1 / P1.3).
fn coalesce_next_work(
    first: PendingSessionWork,
    inbox: &mut VecDeque<PendingSessionWork>,
) -> PendingSessionWork {
    match first {
        PendingSessionWork::TaskCompleted(first_task) => {
            let mut batch = vec![first_task];
            while matches!(
                inbox.front(),
                Some(
                    PendingSessionWork::TaskCompleted(_)
                        | PendingSessionWork::TaskCompletedBatch(_)
                )
            ) {
                match inbox.pop_front() {
                    Some(PendingSessionWork::TaskCompleted(task)) => batch.push(task),
                    Some(PendingSessionWork::TaskCompletedBatch(tasks)) => batch.extend(tasks),
                    _ => break,
                }
            }
            if batch.len() == 1 {
                PendingSessionWork::TaskCompleted(batch.pop().expect("single task"))
            } else {
                PendingSessionWork::TaskCompletedBatch(batch)
            }
        }
        PendingSessionWork::TaskCompletedBatch(mut batch) => {
            while matches!(
                inbox.front(),
                Some(
                    PendingSessionWork::TaskCompleted(_)
                        | PendingSessionWork::TaskCompletedBatch(_)
                )
            ) {
                match inbox.pop_front() {
                    Some(PendingSessionWork::TaskCompleted(task)) => batch.push(task),
                    Some(PendingSessionWork::TaskCompletedBatch(tasks)) => batch.extend(tasks),
                    _ => break,
                }
            }
            if batch.len() == 1 {
                PendingSessionWork::TaskCompleted(batch.pop().expect("single task"))
            } else {
                PendingSessionWork::TaskCompletedBatch(batch)
            }
        }
        PendingSessionWork::SwarmMention {
            swarm_id,
            mut from,
            mut board_seq,
            unread_messages,
        } => {
            let mut by_seq: BTreeMap<u64, BoardMessage> = BTreeMap::new();
            for msg in unread_messages {
                by_seq.insert(msg.seq, msg);
            }
            let mut senders: Vec<String> = vec![from.clone()];
            while let Some(PendingSessionWork::SwarmMention {
                swarm_id: next_swarm,
                ..
            }) = inbox.front()
            {
                if next_swarm != &swarm_id {
                    break;
                }
                if let Some(PendingSessionWork::SwarmMention {
                    from: next_from,
                    board_seq: next_seq,
                    unread_messages: next_unread,
                    ..
                }) = inbox.pop_front()
                {
                    if next_seq >= board_seq {
                        board_seq = next_seq;
                    }
                    if !senders.contains(&next_from) {
                        senders.push(next_from);
                    }
                    for msg in next_unread {
                        by_seq.insert(msg.seq, msg);
                    }
                }
            }
            if senders.len() > 1 {
                from = senders.join(",");
            }
            let merged_unread: Vec<BoardMessage> = by_seq.into_values().collect();
            if let Some(last) = merged_unread.last()
                && last.seq > board_seq
            {
                board_seq = last.seq;
            }
            PendingSessionWork::SwarmMention {
                swarm_id,
                from,
                board_seq,
                unread_messages: merged_unread,
            }
        }
        other => other,
    }
}

fn build_swarm_mention_notice(
    swarm_id: &SwarmId,
    from: &str,
    board_seq: u64,
    unread_messages: &[BoardMessage],
    coalesced_count: usize,
) -> QueuedSystemNotice {
    let mut by_seq: BTreeMap<u64, &BoardMessage> = BTreeMap::new();
    for unread in unread_messages {
        by_seq.insert(unread.seq, unread);
    }
    let mut body_lines = Vec::with_capacity(by_seq.len());
    for unread in by_seq.values() {
        body_lines.push(format!(
            "[#{} from @{}] {}",
            unread.seq, unread.from, unread.body
        ));
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
    metadata.insert("from".to_owned(), from.to_owned());
    metadata.insert("board_seq".to_owned(), board_seq.to_string());
    if coalesced_count > 1 {
        metadata.insert("coalesced_count".to_owned(), coalesced_count.to_string());
    }
    QueuedSystemNotice {
        kind: SystemNoticeKind::SwarmMention,
        source: format!("swarm:{swarm_id}/{from}"),
        body: body_lines.join("\n"),
        metadata,
    }
}

fn build_task_completed_batch_notice(tasks: &[TaskInfo]) -> QueuedSystemNotice {
    let mut lines = Vec::with_capacity(tasks.len() + 1);
    lines.push(format!("{} background tasks finished:", tasks.len()));
    let mut ids = Vec::with_capacity(tasks.len());
    for task in tasks {
        ids.push(task.id.as_str().to_owned());
        lines.push(format!(
            "- Background task {} (`{}`) finished with state {:?}. Log: {}",
            task.id,
            task.command,
            task.state,
            task.log_path.as_deref().unwrap_or("none")
        ));
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("count".to_owned(), tasks.len().to_string());
    metadata.insert("task_ids".to_owned(), ids.join(","));
    if let Some(last) = tasks.last() {
        metadata.insert("task_id".to_owned(), last.id.as_str().to_owned());
        if let Some(log_path) = &last.log_path {
            metadata.insert("log_path".to_owned(), log_path.clone());
        }
    }
    QueuedSystemNotice {
        kind: SystemNoticeKind::TaskCompleted,
        source: "tasks:batch".to_owned(),
        body: lines.join("\n"),
        metadata,
    }
}

fn sanitize_fault_alert_text(raw: &str, max_chars: usize) -> String {
    let normalized = raw.replace('@', "(at)").replace(['\r', '\n'], " ");
    let trimmed = normalized.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_owned()
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

fn merge_turn_summaries(base: &mut TurnRunSummary, extra: TurnRunSummary) {
    base.model_turns = base.model_turns.saturating_add(extra.model_turns);
    base.tool_calls_executed = base
        .tool_calls_executed
        .saturating_add(extra.tool_calls_executed);
    base.tool_calls_skipped = base
        .tool_calls_skipped
        .saturating_add(extra.tool_calls_skipped);
    base.cancelled |= extra.cancelled;
    base.total_usage = base.total_usage.saturating_add(extra.total_usage);
    base.final_state = extra.final_state;
}

struct FinalTurnWaiters {
    control_waiters: Vec<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    result: CoreResult<TurnRunSummary>,
}

fn resolve_turn_waiters(
    control_waiters: Vec<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    result: CoreResult<TurnRunSummary>,
) {
    for waiter in control_waiters {
        let cloned = match &result {
            Ok(summary) => Ok(summary.clone()),
            Err(err) => Err(clone_core_error(err)),
        };
        let _ = waiter.send(cloned);
    }
    if let Some(tx) = done_tx {
        let _ = tx.send(result);
    }
}

fn fail_pending_work(work: PendingSessionWork, err: CoreError) {
    match work {
        PendingSessionWork::Prompt {
            done_tx: Some(tx), ..
        }
        | PendingSessionWork::Notice {
            done_tx: Some(tx), ..
        } => {
            let _ = tx.send(Err(err));
        }
        _ => {}
    }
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
        CoreError::Cancelled => CoreError::Cancelled,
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

/// Map a `CoreError` to a structured fail-closed `RpcError` (`PR-08`, `PR-09`).
pub fn map_core_err(err: CoreError) -> RpcError {
    let code = match &err {
        CoreError::NotFound(_) | CoreError::EntryNotFound(_) => error_codes::NOT_FOUND,
        CoreError::DirtyWorkspace { .. } => error_codes::DIRTY_WORKSPACE,
        CoreError::InvalidState(_) | CoreError::InvalidEntry(_) | CoreError::DuplicateEntry(_) => {
            error_codes::INVALID_STATE
        }
        CoreError::CorruptSessionLog { .. } => error_codes::CORRUPT_LOG,
        CoreError::Mcp(_) => error_codes::MCP_ERROR,
        CoreError::Workspace(_) => error_codes::WORKSPACE_ERROR,
        CoreError::Process(_) => error_codes::PROCESS_ERROR,
        CoreError::Model(_) => error_codes::MODEL_ERROR,
        CoreError::Io(_) => error_codes::IO_ERROR,
        CoreError::Cancelled => error_codes::CANCELLED,
        CoreError::UnknownTool(_) | CoreError::InvalidToolArguments { .. } => {
            RpcError::INVALID_PARAMS
        }
    };
    RpcError::new(code, err.to_string())
}

pub(crate) fn map_serde_err(err: serde_json::Error) -> RpcError {
    RpcError::new(
        RpcError::INTERNAL_ERROR,
        format!("failed to serialize RPC result: {err}"),
    )
}

pub(crate) fn parse_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, RpcError> {
    serde_json::from_value(params)
        .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, format!("invalid params: {err}")))
}

pub(crate) fn parse_optional_params<T: for<'de> Deserialize<'de>>(
    params: Value,
) -> Result<T, RpcError> {
    let normalized = if params.is_null() { json!({}) } else { params };
    parse_params(normalized)
}

// -----------------------------------------------------------------------------
// Typed fail-closed RPC parameter structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelConfigInput {
    model: String,
    #[serde(default)]
    thinking_level: ThinkingLevel,
    #[serde(default)]
    thinking_budget: Option<u32>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    max_output_tokens: Option<u32>,
    #[serde(default)]
    cached_content: Option<String>,
    #[serde(default)]
    google_search: bool,
    #[serde(default)]
    url_context: bool,
    #[serde(default)]
    code_execution: bool,
    #[serde(default)]
    persistent_mode: Option<bool>,
}

impl ModelConfigInput {
    fn into_config(self, fallback_persistent_mode: bool) -> ModelConfig {
        ModelConfig {
            model: self.model,
            thinking_level: self.thinking_level,
            thinking_budget: self.thinking_budget,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            cached_content: self.cached_content,
            google_search: self.google_search,
            url_context: self.url_context,
            code_execution: self.code_execution,
            persistent_mode: self.persistent_mode.unwrap_or(fallback_persistent_mode),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ModelInput {
    Name(String),
    Config(ModelConfigInput),
}

impl ModelInput {
    fn into_config(self) -> ModelConfig {
        match self {
            Self::Name(name) => ModelConfig::new(name),
            Self::Config(cfg) => cfg.into_config(false),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonDrainParams {
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    cancel_drain: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCreateParams {
    workspace_path: String,
    #[serde(default)]
    session_id: Option<SessionId>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    model: Option<ModelInput>,
    #[serde(default)]
    google_search: Option<bool>,
    #[serde(default)]
    url_context: Option<bool>,
    #[serde(default)]
    code_execution: Option<bool>,
    #[serde(default)]
    cached_content: Option<String>,
    #[serde(default)]
    persistent_mode: Option<bool>,
    #[serde(default)]
    agent_name: Option<String>,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    extra_instructions: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionListParams {
    #[serde(default)]
    workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionIdParams {
    session_id: SessionId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionalSessionIdParams {
    #[serde(default)]
    session_id: Option<SessionId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPromptParams {
    session_id: SessionId,
    text: String,
    #[serde(default)]
    mode: Option<PromptMode>,
    #[serde(default)]
    wait: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCancelParams {
    session_id: SessionId,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSwitchBranchParams {
    session_id: SessionId,
    target_id: EntryId,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCompactParams {
    session_id: SessionId,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    keep_recent: Option<usize>,
    #[serde(default)]
    focus: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSetModelParams {
    session_id: SessionId,
    #[serde(default)]
    model: Option<ModelInput>,
    #[serde(default)]
    google_search: Option<bool>,
    #[serde(default)]
    url_context: Option<bool>,
    #[serde(default)]
    code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cached_content: Option<Option<String>>,
    #[serde(default)]
    persistent_mode: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSetToolsParams {
    session_id: SessionId,
    #[serde(default)]
    google_search: Option<bool>,
    #[serde(default)]
    url_context: Option<bool>,
    #[serde(default)]
    code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cached_content: Option<Option<String>>,
    #[serde(default)]
    persistent_mode: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskIdParams {
    task_id: TaskId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskInputParams {
    task_id: TaskId,
    input: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleCreateParams {
    session_id: SessionId,
    kind: String,
    prompt: String,
    #[serde(default)]
    duration_ms: Option<u64>,
    #[serde(default)]
    cancel_on: Option<String>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    max_runs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleCancelParams {
    schedule_id: ScheduleId,
}

fn extract_last_assistant_text(tree: &SessionTree) -> String {
    let Ok(branch) = tree.active_branch() else {
        return String::new();
    };
    for entry in branch.iter().rev() {
        if let EntryKind::AssistantTurn { parts, .. } = &entry.kind {
            let mut out = String::new();
            for part in parts {
                if let AssistantPart::Text { text, .. } = part {
                    out.push_str(text);
                }
            }
            return out;
        }
    }
    String::new()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectCreateParams {
    slug: ProjectSlug,
    #[serde(default)]
    title: Option<String>,
    repo_path: String,
    #[serde(default)]
    default_model: Option<ModelInput>,
    #[serde(default)]
    token_budget: Option<TokenBudget>,
    #[serde(default)]
    max_total_tokens: Option<u64>,
    #[serde(default)]
    max_prompt_tokens: Option<u64>,
    #[serde(default)]
    max_output_tokens: Option<u64>,
    #[serde(default)]
    mcp_config_path: Option<String>,
    #[serde(default)]
    skills_paths: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectSlugParams {
    slug: ProjectSlug,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectUpdateParams {
    slug: ProjectSlug,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    default_model: Option<Option<ModelInput>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    token_budget: Option<Option<TokenBudget>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    mcp_config_path: Option<Option<String>>,
    #[serde(default)]
    skills_paths: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserAgentInitParams {
    server_id: String,
    #[serde(default)]
    model: Option<ModelInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserAgentMigrateParams {
    expected_epoch: u64,
    server_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserAgentPromptParams {
    prompt: String,
    #[serde(default)]
    expected_epoch: Option<u64>,
    #[serde(default)]
    mode: Option<PromptMode>,
    #[serde(default)]
    wait: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmListParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmCreateParams {
    title: String,
    base_repo_path: String,
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    coordinator_model: Option<ModelInput>,
    #[serde(default, alias = "cached_content")]
    shared_cached_content: Option<String>,
    #[serde(default)]
    google_search: Option<bool>,
    #[serde(default)]
    url_context: Option<bool>,
    #[serde(default)]
    code_execution: Option<bool>,
    #[serde(default)]
    persistent_mode: Option<bool>,
    #[serde(default)]
    stall_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmIdParams {
    swarm_id: SwarmId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmAddParams {
    swarm_id: SwarmId,
    #[serde(default)]
    requester: Option<String>,
    name: String,
    #[serde(default)]
    workspace_mode: Option<WorkspaceMode>,
    #[serde(default)]
    workspace_dir: Option<String>,
    #[serde(default)]
    fork_from_member: Option<String>,
    #[serde(default)]
    model: Option<ModelInput>,
    #[serde(default)]
    google_search: Option<bool>,
    #[serde(default)]
    url_context: Option<bool>,
    #[serde(default)]
    code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cached_content: Option<Option<String>>,
    #[serde(default)]
    persistent_mode: Option<bool>,
    #[serde(default)]
    shards: Option<u32>,
    #[serde(default)]
    brief: Option<String>,
    #[serde(default)]
    start: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmModelParams {
    swarm_id: SwarmId,
    #[serde(default)]
    requester: Option<String>,
    member: String,
    #[serde(default)]
    model: Option<ModelInput>,
    #[serde(default)]
    google_search: Option<bool>,
    #[serde(default)]
    url_context: Option<bool>,
    #[serde(default)]
    code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cached_content: Option<Option<String>>,
    #[serde(default)]
    persistent_mode: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmKillParams {
    swarm_id: SwarmId,
    #[serde(default)]
    requester: Option<String>,
    member: String,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    recursive: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardPostParams {
    swarm_id: SwarmId,
    from: String,
    body: String,
    #[serde(default)]
    to: Option<Vec<String>>,
    #[serde(default)]
    urgent: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardTailParams {
    swarm_id: SwarmId,
    #[serde(default)]
    since_seq: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpServersParams {
    #[serde(default)]
    workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpToolsParams {
    server: String,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpCallParams {
    server: String,
    tool: String,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(default)]
    workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpRestartParams {
    server: String,
    #[serde(default)]
    workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CacheTextOrContent {
    Text(String),
    Content(WireContent),
}

impl CacheTextOrContent {
    fn into_wire_content(self, default_role: Option<&str>) -> WireContent {
        match self {
            Self::Text(text) => WireContent {
                role: default_role.map(ToOwned::to_owned),
                parts: vec![WirePart::text(text)],
            },
            Self::Content(content) => content,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeminiCacheCreateParams {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    system_instruction: Option<CacheTextOrContent>,
    #[serde(default)]
    contents: Vec<CacheTextOrContent>,
    #[serde(default)]
    tools: Vec<WireTool>,
    #[serde(default)]
    ttl: Option<String>,
    #[serde(default)]
    expire_time: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeminiResourceNameParams {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeminiListParams {
    #[serde(default)]
    page_size: Option<u32>,
    #[serde(default)]
    page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeminiCacheUpdateTtlParams {
    name: String,
    ttl: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeminiFileUploadParams {
    path: String,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

fn validate_non_empty_param<'a>(field: &str, value: &'a str) -> Result<&'a str, RpcError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("{field} must not be empty"),
        ));
    }
    Ok(trimmed)
}

fn normalize_rpc_cached_content(raw: Option<String>) -> Result<Option<String>, RpcError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let trimmed = validate_non_empty_param("cached_content", &value)?;
            Ok(Some(trimmed.to_owned()))
        }
    }
}

fn validate_model_config_rpc(model: &ModelConfig) -> Result<(), RpcError> {
    if model.model.trim().is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "model name must not be empty",
        ));
    }
    if let Some(ref cached) = model.cached_content {
        validate_non_empty_param("cached_content", cached)?;
    }
    Ok(())
}

fn apply_model_tool_overrides(
    model: &mut ModelConfig,
    google_search: Option<bool>,
    url_context: Option<bool>,
    code_execution: Option<bool>,
    cached_content: Option<Option<String>>,
    persistent_mode: Option<bool>,
) -> Result<(), RpcError> {
    if let Some(enabled) = google_search {
        model.google_search = enabled;
    }
    if let Some(enabled) = url_context {
        model.url_context = enabled;
    }
    if let Some(enabled) = code_execution {
        model.code_execution = enabled;
    }
    if let Some(cache_opt) = cached_content {
        model.cached_content = normalize_rpc_cached_content(cache_opt)?;
    } else {
        model.cached_content = normalize_rpc_cached_content(model.cached_content.take())?;
    }
    if let Some(enabled) = persistent_mode {
        model.persistent_mode = enabled;
    }
    Ok(())
}

fn resolve_updated_model_config(
    current: &ModelConfig,
    model_input: Option<ModelInput>,
    google_search: Option<bool>,
    url_context: Option<bool>,
    code_execution: Option<bool>,
    cached_content: Option<Option<String>>,
    persistent_mode: Option<bool>,
) -> Result<ModelConfig, RpcError> {
    let mut next = match model_input {
        Some(ModelInput::Config(cfg)) => cfg.into_config(current.persistent_mode),
        Some(ModelInput::Name(name)) => {
            let mut updated = current.clone();
            updated.model = name;
            updated
        }
        None => current.clone(),
    };
    apply_model_tool_overrides(
        &mut next,
        google_search,
        url_context,
        code_execution,
        cached_content,
        persistent_mode,
    )?;
    validate_model_config_rpc(&next)?;
    Ok(next)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferBeginParams {
    workspace: String,
    header: FileTransferHeader,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferChunkParams {
    transfer_id: String,
    chunk: FileTransferChunk,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferGetParams {
    workspace: String,
    rel_path: String,
    #[serde(default)]
    offset: u64,
    chunk_size: Option<usize>,
    transfer_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferAbortParams {
    transfer_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitBundleApplyParams {
    workspace: String,
    bundle_rel_path: String,
    target_branch: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitBundleCreateParams {
    workspace: String,
    git_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitBundleCleanupParams {
    workspace: String,
    bundle_rel_path: String,
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn validate_model_path_segment(label: &str, value: &str) -> Result<(), RpcError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid {label} '{value}'"),
        ));
    }
    Ok(())
}

fn normalize_cached_content_model(raw: &str, auth: &GeminiAuth) -> Result<String, RpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "model name must not be empty",
        ));
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    match auth {
        GeminiAuth::ApiKey { .. } => match segments.as_slice() {
            [id] | ["models", id] => {
                validate_model_path_segment("Gemini model identifier", id)?;
                Ok(format!("models/{id}"))
            }
            _ => Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "invalid AI Studio CachedContent model '{trimmed}': expected '<id>' or 'models/<id>'"
                ),
            )),
        },
        GeminiAuth::VertexAi {
            project, location, ..
        } => match segments.as_slice() {
            [id] | ["models", id] | ["publishers", "google", "models", id] => {
                validate_model_path_segment("Vertex AI model identifier", id)?;
                Ok(format!(
                    "projects/{project}/locations/{location}/publishers/google/models/{id}"
                ))
            }
            [
                "projects",
                resource_project,
                "locations",
                resource_location,
                "publishers",
                "google",
                "models",
                id,
            ] => {
                validate_model_path_segment("Vertex AI project", resource_project)?;
                validate_model_path_segment("Vertex AI location", resource_location)?;
                validate_model_path_segment("Vertex AI model identifier", id)?;

                if *resource_location != location.as_str() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "invalid Vertex AI CachedContent model '{trimmed}': location '{resource_location}' does not match configured location '{location}'"
                        ),
                    ));
                }

                // Match epsilon-gemini's real-GCP numeric project number rule: allow a strictly
                // numeric project number ONLY when the configured project is a non-numeric string
                // project ID; fail closed on mismatched string project IDs or mismatched numeric
                // project numbers.
                let project_matches = *resource_project == project.as_str()
                    || (!is_ascii_digits(project) && is_ascii_digits(resource_project));
                if !project_matches {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "invalid Vertex AI CachedContent model '{trimmed}': project '{resource_project}' does not match configured project '{project}'"
                        ),
                    ));
                }

                Ok(format!(
                    "projects/{resource_project}/locations/{resource_location}/publishers/google/models/{id}"
                ))
            }
            _ => Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "invalid Vertex AI CachedContent model '{trimmed}': expected '<id>', 'models/<id>', 'publishers/google/models/<id>', or 'projects/{project}/locations/{location}/publishers/google/models/<id>'"
                ),
            )),
        },
    }
}

async fn read_bounded_upload_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, RpcError> {
    // 1. Stat before opening (follows symlinks cleanly) so FIFOs, sockets, devices, directories,
    //    and oversized files fail closed without ever invoking `open(2)`.
    let pre_meta = tokio::fs::metadata(path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("upload file '{}' not found", path.display()),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to stat upload file '{}': {err}", path.display()),
            )
        }
    })?;
    if !pre_meta.is_file() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("upload path '{}' must be a regular file", path.display()),
        ));
    }
    if pre_meta.len() > max_bytes as u64 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "upload file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                path.display(),
                pre_meta.len()
            ),
        ));
    }

    // 2. Open with O_NONBLOCK on Unix so even a TOCTOU swap to a FIFO/device cannot block `open(2)`.
    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    let file = opts.open(path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("upload file '{}' not found", path.display()),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to open upload file '{}': {err}", path.display()),
            )
        }
    })?;

    // 3. Re-verify via fstat on the opened file descriptor before reading.
    let fmeta = file.metadata().await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!("failed to stat upload file '{}': {err}", path.display()),
        )
    })?;
    if !fmeta.is_file() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("upload path '{}' must be a regular file", path.display()),
        ));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "upload file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                path.display(),
                fmeta.len()
            ),
        ));
    }

    // 4. Read strictly bounded bytes so a concurrently growing file cannot exceed `max_bytes`.
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(
        usize::try_from(fmeta.len())
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    file.take(limit)
        .read_to_end(&mut buf)
        .await
        .map_err(|err| {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to read upload file '{}': {err}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "upload file '{}' exceeded maximum allowed size ({max_bytes} bytes) while reading",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

fn detect_upload_mime_type(path: &Path, bytes: &[u8]) -> Option<&'static str> {
    // 1. Magic-byte detection for binary multimodal formats.
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if bytes.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    if bytes.starts_with(b"OggS") {
        return Some("audio/ogg");
    }
    if bytes.starts_with(b"fLaC") {
        return Some("audio/flac");
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2 && bytes[0] == 0xFF && matches!(bytes[1], 0xFB | 0xF3 | 0xF2))
    {
        return Some("audio/mpeg");
    }
    if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        return Some("video/mp4");
    }

    // 2. File extension fallback.
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "png" => return Some("image/png"),
            "jpg" | "jpeg" => return Some("image/jpeg"),
            "gif" => return Some("image/gif"),
            "webp" => return Some("image/webp"),
            "heic" => return Some("image/heic"),
            "heif" => return Some("image/heif"),
            "pdf" => return Some("application/pdf"),
            "json" => return Some("application/json"),
            "xml" => return Some("application/xml"),
            "csv" => return Some("text/csv"),
            "html" | "htm" => return Some("text/html"),
            "css" => return Some("text/css"),
            "md" | "markdown" => return Some("text/markdown"),
            "txt" | "log" | "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "toml" | "yaml" | "yml"
            | "sh" | "c" | "h" | "cpp" | "go" | "java" => return Some("text/plain"),
            "mp3" => return Some("audio/mpeg"),
            "wav" => return Some("audio/wav"),
            "ogg" => return Some("audio/ogg"),
            "flac" => return Some("audio/flac"),
            "aac" => return Some("audio/aac"),
            "m4a" => return Some("audio/mp4"),
            "mp4" => return Some("video/mp4"),
            "webm" => return Some("video/webm"),
            "mov" => return Some("video/quicktime"),
            "avi" => return Some("video/x-msvideo"),
            _ => {}
        }
    }

    // 3. UTF-8 text fallback (no NUL bytes).
    if !bytes.is_empty() && !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
        return Some("text/plain");
    }

    None
}

struct WorkspaceOverrideGuard {
    slot: Arc<StdMutex<Option<String>>>,
}

impl Drop for WorkspaceOverrideGuard {
    fn drop(&mut self) {
        *self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

struct InheritOverrideWorkspaceBackend {
    inner: Arc<dyn WorkspaceBackend>,
    override_dir: Arc<StdMutex<Option<String>>>,
}

#[async_trait]
impl WorkspaceBackend for InheritOverrideWorkspaceBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        self.inner.detect(repo_path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        if mode == WorkspaceMode::Inherit {
            let override_path = self
                .override_dir
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(path) = override_path {
                return Ok(WorkspaceHandle {
                    name: name.to_owned(),
                    path,
                    branch: None,
                    mode: WorkspaceMode::Inherit,
                    backend: self.inner.name().to_owned(),
                });
            }
        }
        self.inner.create(repo_path, name, mode).await
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, new_name).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.inner.is_dirty(handle).await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.inner.remove(handle, force).await
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        self.inner.salvage(handle).await
    }
}

fn has_orphaned_tool_result(entries: &[&SessionEntry]) -> bool {
    let mut seen_call_ids: HashSet<&str> = HashSet::new();
    for entry in entries {
        match &entry.kind {
            EntryKind::AssistantTurn { parts, .. } => {
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        seen_call_ids.insert(call.id.as_str());
                    }
                }
            }
            EntryKind::ToolCall(call) => {
                seen_call_ids.insert(call.id.as_str());
            }
            EntryKind::ToolResult(result) if !seen_call_ids.contains(result.call_id.as_str()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_unsafe_compaction_cut(branch: &[&SessionEntry], replaces_idx: usize) -> bool {
    let kept_start = replaces_idx + 1;
    kept_start < branch.len()
        && (matches!(branch[kept_start].kind, EntryKind::ToolResult(_))
            || has_orphaned_tool_result(&branch[kept_start..]))
}

/// Choose a safe lossless compaction cut index `replaces_idx` on `branch` (`#203` MUST #1 & #3).
///
/// - Counts entries strictly after `last_compaction_idx` (`new_since_last`). When
///   `new_since_last <= effective_keep`, returns `None` (clean no-op) so consecutive
///   compactions never advance `replaces_through_id` past/over the previous compaction node
///   and wipe `keep_recent` verbatim entries.
/// - Ensures `branch[replaces_idx + 1..]` NEVER starts with or contains an orphaned
///   `EntryKind::ToolResult` whose owning `AssistantTurn(ToolCall)` was compacted away:
///   prefers stepping `replaces_idx` backward while staying strictly after `SessionMeta`
///   (index `0`) and any prior compaction node (`prev_idx`), or advances forward past the
///   orphaned `ToolResult` run (stopping strictly before `branch.len() - 1`, or returning
///   `None` if no safe compaction boundary exists).
fn select_lossless_compaction_replaces_idx(
    branch: &[&SessionEntry],
    keep_recent: usize,
) -> Option<usize> {
    if branch.is_empty() {
        return None;
    }

    let last_compaction_idx = branch
        .iter()
        .rposition(|entry| matches!(entry.kind, EntryKind::Compaction { .. }));

    let effective_keep = keep_recent.min(branch.len().saturating_sub(1));
    let new_since_last = match last_compaction_idx {
        Some(prev) => branch.len().saturating_sub(1).saturating_sub(prev),
        None => branch.len().saturating_sub(1),
    };
    if new_since_last <= effective_keep {
        return None;
    }

    let min_replaces_idx = last_compaction_idx.map_or(1, |prev| prev + 1);
    let mut replaces_idx = branch
        .len()
        .saturating_sub(1)
        .saturating_sub(effective_keep);
    debug_assert!(replaces_idx >= min_replaces_idx);

    if is_unsafe_compaction_cut(branch, replaces_idx) {
        let mut back_idx = replaces_idx;
        let mut found_back = false;
        while back_idx > min_replaces_idx {
            back_idx -= 1;
            if !is_unsafe_compaction_cut(branch, back_idx) {
                replaces_idx = back_idx;
                found_back = true;
                break;
            }
        }
        if !found_back {
            let mut fwd_idx = replaces_idx;
            let last_idx = branch.len().saturating_sub(1);
            let mut found_fwd = false;
            while fwd_idx + 1 < last_idx {
                fwd_idx += 1;
                if !is_unsafe_compaction_cut(branch, fwd_idx) {
                    replaces_idx = fwd_idx;
                    found_fwd = true;
                    break;
                }
            }
            if !found_fwd {
                return None;
            }
        }
    }

    if is_unsafe_compaction_cut(branch, replaces_idx) {
        return None;
    }

    Some(replaces_idx)
}

fn last_assistant_prompt_tokens(agent: &AgentLoop) -> Option<u64> {
    let branch = agent.tree().active_branch().ok()?;
    for entry in branch.iter().rev() {
        match &entry.kind {
            EntryKind::Compaction { .. } => return None,
            EntryKind::AssistantTurn {
                usage: Some(usage), ..
            } => return Some(usage.prompt_tokens),
            _ => {}
        }
    }
    None
}

fn truncate_utf8_chars(text: &str, max_bytes: usize) -> String {
    let compact: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() <= max_bytes {
        return compact;
    }
    let mut end = max_bytes;
    while end > 0 && !compact.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &compact[..end])
}

fn synthesize_lossless_compaction_summary(
    entries: &[&SessionEntry],
    replaces_through_id: &EntryId,
    focus: Option<&str>,
) -> String {
    let mut out = format!(
        "Lossless compaction of {} earlier entry(s) through {replaces_through_id}.",
        entries.len()
    );
    if let Some(focus_text) = focus.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("\nFocus: {focus_text}"));
    }

    let mut lines = Vec::new();
    for entry in entries {
        let item = match &entry.kind {
            EntryKind::SessionMeta(meta) => Some(format!(
                "- [meta] workspace={} model={}",
                meta.workspace_path, meta.model.model
            )),
            EntryKind::Compaction { summary, .. } => Some(format!(
                "- [prior-compaction] {}",
                truncate_utf8_chars(summary, 1_500)
            )),
            EntryKind::UserMessage { text, .. } => {
                Some(format!("- [user] {}", truncate_utf8_chars(text, 240)))
            }
            EntryKind::AssistantTurn { parts, .. } => {
                let mut text_buf = String::new();
                let mut tools = Vec::new();
                for part in parts {
                    match part {
                        AssistantPart::Text { text, .. } => {
                            if !text_buf.is_empty() {
                                text_buf.push(' ');
                            }
                            text_buf.push_str(text);
                        }
                        AssistantPart::ToolCall(call) => {
                            tools.push(format!("{:?}", call.tool));
                        }
                        AssistantPart::Thought { .. } => {}
                    }
                }
                let excerpt = if !text_buf.trim().is_empty() {
                    truncate_utf8_chars(&text_buf, 240)
                } else if !tools.is_empty() {
                    format!("invoked tools: {}", tools.join(", "))
                } else {
                    "assistant turn".to_owned()
                };
                Some(format!("- [assistant] {excerpt}"))
            }
            EntryKind::ToolCall(call) => {
                Some(format!("- [tool-call] {:?} ({})", call.tool, call.id))
            }
            EntryKind::ToolResult(res) => Some(format!(
                "- [tool-result] {:?} error={} {}",
                res.tool,
                res.is_error,
                truncate_utf8_chars(&res.output, 160)
            )),
            EntryKind::SystemNotice {
                kind, source, body, ..
            } => Some(format!(
                "- [notice:{kind:?}] {source}: {}",
                truncate_utf8_chars(body, 200)
            )),
            EntryKind::BranchSummary { summary, .. } => Some(format!(
                "- [branch-summary] {}",
                truncate_utf8_chars(summary, 240)
            )),
            EntryKind::ModelChange { model } => Some(format!("- [model-change] {}", model.model)),
            EntryKind::Cancelled { reason } => Some(format!(
                "- [cancelled] {}",
                reason.as_deref().unwrap_or("cancelled")
            )),
        };
        if let Some(line) = item {
            lines.push(line);
        }
    }

    if !lines.is_empty() {
        out.push_str("\nSummary:\n");
        for line in lines {
            if out.len() + line.len() + 1 > MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES {
                out.push_str("- [truncated additional compacted entries; full raw history preserved in JSONL]\n");
                break;
            }
            out.push_str(&line);
            out.push('\n');
        }
    }

    out.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cached_content_model_ai_studio_accepts_short_and_prefixed_and_rejects_invalid() {
        let auth = GeminiAuth::api_key("test-key");

        assert_eq!(
            normalize_cached_content_model("gemini-2.5-pro", &auth).unwrap(),
            "models/gemini-2.5-pro"
        );
        assert_eq!(
            normalize_cached_content_model("  gemini-2.5-flash  ", &auth).unwrap(),
            "models/gemini-2.5-flash"
        );
        assert_eq!(
            normalize_cached_content_model("models/gemini-2.5-pro", &auth).unwrap(),
            "models/gemini-2.5-pro"
        );
        assert_eq!(
            normalize_cached_content_model("  models/gemini-2.5-pro  ", &auth).unwrap(),
            "models/gemini-2.5-pro"
        );

        for bad in [
            "",
            "   ",
            ".",
            "..",
            "models/",
            "models/.",
            "models/..",
            "/gemini-2.5-pro",
            "/models/gemini-2.5-pro",
            "../gemini-2.5-pro",
            "foo/bar",
            "models/a/b",
            "publishers/google/models/gemini-2.5-pro",
            "projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro",
            "gemini-2.5-pro?alt=json",
            "gemini-2.5-pro#frag",
            "gemini-2.5-pro%2fextra",
            "gemini 2.5 pro",
            r"gemini\2.5",
            "models/gemini\tpro",
            "models/gemini\npro",
            "models/gemini\x00pro",
        ] {
            let err = normalize_cached_content_model(bad, &auth)
                .expect_err(&format!("expected AI Studio to reject '{bad:?}'"));
            assert_eq!(
                err.code,
                RpcError::INVALID_PARAMS,
                "unexpected error code for '{bad:?}': {err:?}"
            );
        }
    }

    #[test]
    fn normalize_cached_content_model_vertex_ai_enforces_scope_and_numeric_project_rule() {
        let string_proj_auth = GeminiAuth::vertex_adc("my-gcp-project", "us-central1");

        // Short, models/, publishers/google/models/, exact project, and numeric project number
        assert_eq!(
            normalize_cached_content_model("gemini-2.5-pro", &string_proj_auth).unwrap(),
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
        );
        assert_eq!(
            normalize_cached_content_model("models/gemini-2.5-pro", &string_proj_auth).unwrap(),
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
        );
        assert_eq!(
            normalize_cached_content_model(
                "publishers/google/models/gemini-2.5-pro",
                &string_proj_auth
            )
            .unwrap(),
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
        );
        assert_eq!(
            normalize_cached_content_model(
                "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro",
                &string_proj_auth
            )
            .unwrap(),
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
        );
        // Real GCP numeric project number allowed when configured project is a non-numeric string ID
        assert_eq!(
            normalize_cached_content_model(
                "projects/123456789012/locations/us-central1/publishers/google/models/gemini-2.5-pro",
                &string_proj_auth
            )
            .unwrap(),
            "projects/123456789012/locations/us-central1/publishers/google/models/gemini-2.5-pro"
        );

        for bad in [
            "",
            "   ",
            ".",
            "..",
            "models/",
            "publishers/google/models/",
            "publishers/other/models/gemini-2.5-pro",
            "projects/other-project/locations/us-central1/publishers/google/models/gemini-2.5-pro",
            "projects/my-gcp-project/locations/europe-west4/publishers/google/models/gemini-2.5-pro",
            "projects/123456789012/locations/europe-west4/publishers/google/models/gemini-2.5-pro",
            "projects/my-gcp-project/locations/us-central1/publishers/other/models/gemini-2.5-pro",
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/",
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/..",
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro/extra",
            "../gemini-2.5-pro",
            "foo/bar",
            "models/gemini-2.5-pro?x=1",
            "models/gemini-2.5-pro#frag",
            "models/gemini-2.5-pro%2f",
            "models/gemini 2.5",
            r"models/gemini\pro",
            "models/gemini\x00pro",
        ] {
            let err = normalize_cached_content_model(bad, &string_proj_auth)
                .expect_err(&format!("expected Vertex AI to reject '{bad:?}'"));
            assert_eq!(
                err.code,
                RpcError::INVALID_PARAMS,
                "unexpected error code for '{bad:?}': {err:?}"
            );
        }

        // Configured numeric project number must reject any DIFFERENT numeric project number
        let numeric_proj_auth = GeminiAuth::vertex_adc("111111111111", "us-central1");
        assert_eq!(
            normalize_cached_content_model(
                "projects/111111111111/locations/us-central1/publishers/google/models/gemini-2.5-pro",
                &numeric_proj_auth
            )
            .unwrap(),
            "projects/111111111111/locations/us-central1/publishers/google/models/gemini-2.5-pro"
        );
        let mismatched = normalize_cached_content_model(
            "projects/222222222222/locations/us-central1/publishers/google/models/gemini-2.5-pro",
            &numeric_proj_auth,
        )
        .expect_err("mismatched numeric project must fail closed");
        assert_eq!(mismatched.code, RpcError::INVALID_PARAMS);
    }

    /// `[MUST-1]` Unit regression directly exercising the inner steer/follow-up drain loop:
    /// when turn 1 exhausts the project `TokenBudget` and a follow-up arrives on `record.control()`
    /// right before the drain loop, the drain loop MUST observe turn 1's already-recorded spend,
    /// reject the follow-up fail-closed (`[D62]`), preserve turn 1's tokens in `project.json`,
    /// and exit cleanly without spinning.
    #[tokio::test]
    async fn drain_loop_rejects_control_followup_and_preserves_turn1_budget_spend() {
        use async_trait::async_trait;
        use epsilon_core::{ModelEventStream, ModelRequest, ModelStreamEvent};
        use epsilon_proto::{ProjectRecord, RpcId, RpcOutcome};
        use futures::stream;
        use tempfile::TempDir;

        struct OneTurnModel {
            calls: AtomicU64,
        }

        #[async_trait]
        impl ModelClient for OneTurnModel {
            async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let events = vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "Turn 1 exhausted budget".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        finish_reason: Some("STOP".to_owned()),
                        usage: Some(TokenUsage {
                            prompt_tokens: 60,
                            cached_tokens: 0,
                            thought_tokens: 0,
                            output_tokens: 40,
                            total_tokens: 100,
                        }),
                    }),
                ];
                Ok(Box::pin(stream::iter(events)))
            }
        }

        struct InjectControlOnProjectWriteFs {
            inner: crate::os_seams::OsWorkspaceFs,
            armed: AtomicBool,
            injected: AtomicBool,
            control_slot: StdMutex<Option<AgentControlHandle>>,
        }

        #[async_trait]
        impl WorkspaceFs for InjectControlOnProjectWriteFs {
            async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
                self.inner.read_bytes(path).await
            }
            async fn read_to_string(&self, path: &str) -> CoreResult<String> {
                self.inner.read_to_string(path).await
            }
            async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
                self.inner.write_bytes(path, data).await?;
                if path.ends_with("project.json")
                    && self.armed.load(Ordering::SeqCst)
                    && !self.injected.swap(true, Ordering::SeqCst)
                    && let Some(ctrl) = self
                        .control_slot
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone()
                {
                    ctrl.enqueue_follow_up("late control follow-up");
                }
                Ok(())
            }
            async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
                self.inner.append_line(path, line).await
            }
            async fn exists(&self, path: &str) -> CoreResult<bool> {
                self.inner.exists(path).await
            }
            async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
                self.inner.list_dir(path).await
            }
            async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
                self.inner.create_dir_all(path).await
            }
            async fn remove_file(&self, path: &str) -> CoreResult<()> {
                self.inner.remove_file(path).await
            }
        }

        let tmp = TempDir::new().unwrap();
        let model = Arc::new(OneTurnModel {
            calls: AtomicU64::new(0),
        });
        let fs = Arc::new(InjectControlOnProjectWriteFs {
            inner: crate::os_seams::OsWorkspaceFs::new(),
            armed: AtomicBool::new(false),
            injected: AtomicBool::new(false),
            control_slot: StdMutex::new(None),
        });
        let cfg = DaemonConfig::for_home_dir(tmp.path())
            .with_model(model.clone())
            .with_fs(fs.clone());
        let (state, _) = DaemonState::initialize(cfg).await.unwrap();

        let create_proj = state
            .handle_request(RpcRequest::new(
                RpcId::from(1u64),
                "project.create",
                json!({
                    "slug": "drain-cap",
                    "repo_path": tmp.path().to_string_lossy(),
                    "max_total_tokens": 100,
                }),
            ))
            .await;
        assert!(matches!(create_proj.outcome, RpcOutcome::Ok(_)));

        let create_sw = state
            .handle_request(RpcRequest::new(
                RpcId::from(2u64),
                "swarm.create",
                json!({
                    "swarm_id": "sw-drain-cap",
                    "title": "Drain Cap Swarm",
                    "base_repo_path": tmp.path().to_string_lossy(),
                    "project": "drain-cap",
                }),
            ))
            .await;
        let RpcOutcome::Ok(sw_val) = create_sw.outcome else {
            panic!("swarm.create failed");
        };
        let coord_sid = SessionId::from(
            sw_val["roster"]["members"]["coordinator"]["session_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );

        let record = state.ensure_session_loaded(&coord_sid).await.unwrap();
        *fs.control_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(record.control());
        fs.armed.store(true, Ordering::SeqCst);

        // Run turn 1: spends 100/100, writes project.json -> hook enqueues control follow-up ->
        // inner drain loop rejects follow-up fail-closed and exits cleanly.
        let prompt_resp = state
            .handle_request(RpcRequest::new(
                RpcId::from(3u64),
                "session.prompt",
                json!({ "session_id": coord_sid, "text": "Turn 1", "wait": true }),
            ))
            .await;
        match prompt_resp.outcome {
            RpcOutcome::Err(err) => {
                assert_eq!(err.code, error_codes::INVALID_STATE);
                assert!(
                    err.message.contains("total token budget exceeded"),
                    "unexpected err: {}",
                    err.message
                );
            }
            RpcOutcome::Ok(val) => panic!("expected drain-loop budget failure, got: {val}"),
        }

        assert!(fs.injected.load(Ordering::SeqCst));
        assert_eq!(
            model.calls.load(Ordering::SeqCst),
            1,
            "control follow-up must not invoke ModelClient after turn 1 exhausted budget"
        );

        // Driver MUST have exited cleanly (not spinning on the budget-blocked control queue).
        let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        assert!(!dispatch.running);
        assert_eq!(dispatch.active_drivers, 0);
        drop(dispatch);

        // Turn 1's spent tokens MUST remain durably recorded in `project.json` on disk.
        let raw = std::fs::read_to_string(
            tmp.path()
                .join("projects")
                .join("drain-cap")
                .join("project.json"),
        )
        .expect("project.json must exist");
        let persisted: ProjectRecord = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            persisted.token_budget.as_ref().unwrap().spent_total_tokens,
            100
        );
    }

    #[test]
    fn select_lossless_compaction_replaces_idx_forward_advances_or_noops_when_cannot_step_back() {
        use epsilon_proto::{CoreTool, SessionMeta, ToolCall, ToolResult};

        let mk = |id: &str, parent: Option<&str>, kind: EntryKind| SessionEntry {
            id: EntryId::from(id),
            parent_id: parent.map(EntryId::from),
            ts_ms: 1,
            kind,
        };
        let meta = || {
            EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-cut"),
                project_key: "proj".to_owned(),
                workspace_path: "/tmp".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-3-flash-preview"),
                created_at_ms: 1,
                head_id: None,
                swarm_id: None,
                agent_name: None,
            })
        };
        let call_part = |cid: &str| {
            AssistantPart::ToolCall(ToolCall {
                id: cid.to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({ "command": "echo hi" }),
                thought_signature: None,
            })
        };
        let tr = |cid: &str| {
            EntryKind::ToolResult(ToolResult {
                call_id: cid.to_owned(),
                tool: CoreTool::Bash,
                output: "hi".to_owned(),
                is_error: false,
                skipped: false,
                exit_code: Some(0),
                spilled_log_path: None,
                task_id: None,
                image: None,
            })
        };
        let text_asst = |t: &str| EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: t.to_owned(),
                thought_signature: None,
            }],
            finish_reason: Some("STOP".to_owned()),
            usage: None,
        };

        // Case 1: [Meta, Asst(ToolCall c1), TR(c1), Asst(text)] with keep_recent = 2.
        // Stepping backward from index 1 would cross index 0 -> advances forward to index 2,
        // keeping only [Asst(text)] with zero orphaned ToolResults.
        let entries_fwd = [
            mk("e0", None, meta()),
            mk(
                "e1",
                Some("e0"),
                EntryKind::AssistantTurn {
                    parts: vec![call_part("c1")],
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ),
            mk("e2", Some("e1"), tr("c1")),
            mk("e3", Some("e2"), text_asst("done")),
        ];
        let refs_fwd: Vec<&SessionEntry> = entries_fwd.iter().collect();
        assert_eq!(
            select_lossless_compaction_replaces_idx(&refs_fwd, 2),
            Some(2)
        );
        assert!(!has_orphaned_tool_result(&refs_fwd[3..]));

        // Case 2: [Meta, Asst(ToolCall c1, c2), TR(c1), TR(c2)] with keep_recent = 2.
        // Backward crosses 0 and forward hits branch.len() - 1 -> clean no-op (None).
        let entries_noop = [
            mk("e0", None, meta()),
            mk(
                "e1",
                Some("e0"),
                EntryKind::AssistantTurn {
                    parts: vec![call_part("c1"), call_part("c2")],
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ),
            mk("e2", Some("e1"), tr("c1")),
            mk("e3", Some("e2"), tr("c2")),
        ];
        let refs_noop: Vec<&SessionEntry> = entries_noop.iter().collect();
        assert_eq!(select_lossless_compaction_replaces_idx(&refs_noop, 2), None);

        // Case 3: Prior compaction node at index 3:
        // [Meta, U1, A1, Compaction(replaces=e1), Asst(ToolCall c1), TR(c1), Asst(text)]
        // keep_recent = 2 -> backward cannot cross prev_idx = 3 -> advances forward to index 5.
        let entries_prior = [
            mk("e0", None, meta()),
            mk(
                "e1",
                Some("e0"),
                EntryKind::UserMessage {
                    text: "u1".to_owned(),
                    mode: PromptMode::Normal,
                },
            ),
            mk("e2", Some("e1"), text_asst("a1")),
            mk(
                "e3",
                Some("e2"),
                EntryKind::Compaction {
                    summary: "prior".to_owned(),
                    replaces_through_id: EntryId::from("e1"),
                },
            ),
            mk(
                "e4",
                Some("e3"),
                EntryKind::AssistantTurn {
                    parts: vec![call_part("c1")],
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ),
            mk("e5", Some("e4"), tr("c1")),
            mk("e6", Some("e5"), text_asst("done")),
        ];
        let refs_prior: Vec<&SessionEntry> = entries_prior.iter().collect();
        assert_eq!(
            select_lossless_compaction_replaces_idx(&refs_prior, 2),
            Some(5)
        );
        assert!(!has_orphaned_tool_result(&refs_prior[6..]));
    }

    #[tokio::test]
    async fn last_assistant_prompt_tokens_stops_scanning_at_compaction_node() {
        use epsilon_proto::{RpcId, RpcOutcome, TokenUsage};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let cfg = DaemonConfig::for_home_dir(tmp.path()).with_auto_compact_prompt_tokens(None);
        let (state, _) = DaemonState::initialize(cfg).await.unwrap();
        let created = state
            .handle_request(RpcRequest::new(
                RpcId::from(1u64),
                "session.create",
                json!({ "workspace_path": tmp.path().to_string_lossy() }),
            ))
            .await;
        let RpcOutcome::Ok(val) = created.outcome else {
            panic!("session.create failed");
        };
        let sid = SessionId::from(val["session_id"].as_str().unwrap().to_owned());
        let session_path = val["session_path"].as_str().unwrap().to_owned();
        let record = state.ensure_session_loaded(&sid).await.unwrap();

        // Append a high-token AssistantTurn followed by a Compaction node directly to JSONL.
        let root_id = {
            let agent = record.agent.lock().await;
            agent.tree().head_id().unwrap().clone()
        };
        let u1 = SessionEntry {
            id: EntryId::from("ent-u1"),
            parent_id: Some(root_id),
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "hi".to_owned(),
                mode: PromptMode::Normal,
            },
        };
        let a1 = SessionEntry {
            id: EntryId::from("ent-a1"),
            parent_id: Some(u1.id.clone()),
            ts_ms: 11,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "hello".to_owned(),
                    thought_signature: None,
                }],
                finish_reason: Some("STOP".to_owned()),
                usage: Some(TokenUsage {
                    prompt_tokens: 450_000,
                    output_tokens: 100,
                    total_tokens: 450_100,
                    ..TokenUsage::default()
                }),
            },
        };
        let c1 = SessionEntry {
            id: EntryId::from("ent-c1"),
            parent_id: Some(a1.id.clone()),
            ts_ms: 12,
            kind: EntryKind::Compaction {
                summary: "compacted".to_owned(),
                replaces_through_id: u1.id.clone(),
            },
        };
        for entry in [&u1, &a1, &c1] {
            let line = serde_json::to_string(entry).unwrap();
            state.fs.append_line(&session_path, &line).await.unwrap();
        }
        let reloaded = AgentLoop::load(
            state.agent_deps(),
            record.agent.lock().await.config().clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            last_assistant_prompt_tokens(&reloaded),
            None,
            "last_assistant_prompt_tokens must stop scanning at EntryKind::Compaction"
        );

        // After a post-compaction AssistantTurn, scanning returns its fresh prompt_tokens.
        let a2 = SessionEntry {
            id: EntryId::from("ent-a2"),
            parent_id: Some(c1.id.clone()),
            ts_ms: 13,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "fresh".to_owned(),
                    thought_signature: None,
                }],
                finish_reason: Some("STOP".to_owned()),
                usage: Some(TokenUsage {
                    prompt_tokens: 250,
                    output_tokens: 20,
                    total_tokens: 270,
                    ..TokenUsage::default()
                }),
            },
        };
        state
            .fs
            .append_line(&session_path, &serde_json::to_string(&a2).unwrap())
            .await
            .unwrap();
        let reloaded2 = AgentLoop::load(
            state.agent_deps(),
            record.agent.lock().await.config().clone(),
        )
        .await
        .unwrap();
        assert_eq!(last_assistant_prompt_tokens(&reloaded2), Some(250));
    }

    #[tokio::test]
    async fn rpc_session_compact_fails_closed_when_terminating_and_closes_toctou() {
        use epsilon_proto::{RpcId, RpcOutcome};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let cfg = DaemonConfig::for_home_dir(tmp.path()).with_auto_compact_prompt_tokens(None);
        let (state, _) = DaemonState::initialize(cfg).await.unwrap();

        let created = state
            .handle_request(RpcRequest::new(
                RpcId::from(1u64),
                "session.create",
                json!({ "workspace_path": tmp.path().to_string_lossy() }),
            ))
            .await;
        let RpcOutcome::Ok(val) = created.outcome else {
            panic!("session.create failed");
        };
        let sid = SessionId::from(val["session_id"].as_str().unwrap().to_owned());
        let session_path = val["session_path"].as_str().unwrap().to_owned();
        let record = state.ensure_session_loaded(&sid).await.unwrap();
        let raw_before = std::fs::read_to_string(&session_path).unwrap();

        // Part A: terminating while idle -> fail closed with INVALID_STATE, never enqueue/defer.
        {
            let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            dispatch.terminating = true;
        }
        let err_idle = state
            .rpc_session_compact(json!({
                "session_id": sid,
                "keep_recent": 2,
                "summary": "must-fail",
            }))
            .await
            .expect_err("terminating idle session must fail closed");
        assert_eq!(err_idle.code, error_codes::INVALID_STATE);
        {
            let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            assert!(
                dispatch.inbox.is_empty(),
                "terminating session must never enqueue PendingSessionWork::Compact"
            );
            assert_eq!(dispatch.active_drivers, 0);
            assert!(!dispatch.running);
        }

        // Part B: terminating while in_turn -> still fail closed (never defer).
        {
            let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            dispatch.in_turn = true;
        }
        let err_in_turn = state
            .rpc_session_compact(json!({
                "session_id": sid,
                "keep_recent": 2,
            }))
            .await
            .expect_err("terminating in-turn session must fail closed");
        assert_eq!(err_in_turn.code, error_codes::INVALID_STATE);
        {
            let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            assert!(dispatch.inbox.is_empty());
            dispatch.in_turn = false;
            dispatch.terminating = false;
        }

        // Part C: TOCTOU window closure. Hold `record.agent` lock so `rpc_session_compact`
        // claims `begin_driver()` (`running = true, active_drivers = 1`) and blocks on
        // `record.agent.lock().await`; flip `dispatch.terminating = true` before releasing
        // `record.agent` and verify it fails closed without mutating JSONL and drops its guard.
        let agent_guard = record.agent.lock().await;
        let state_bg = Arc::clone(&state);
        let sid_bg = sid.clone();
        let compact_handle = tokio::spawn(async move {
            state_bg
                .rpc_session_compact(json!({
                    "session_id": sid_bg,
                    "keep_recent": 0,
                    "summary": "toctou-must-not-write",
                }))
                .await
        });

        // Wait deterministically until `rpc_session_compact` has claimed `begin_driver()`.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let claimed = {
                let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
                dispatch.running && dispatch.active_drivers == 1
            };
            if claimed {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for rpc_session_compact to call begin_driver()"
            );
            tokio::task::yield_now().await;
        }

        // Flip terminating while compact is blocked on `record.agent`, then release `agent_guard`.
        {
            let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            dispatch.terminating = true;
        }
        drop(agent_guard);

        let err_toctou = compact_handle
            .await
            .expect("join compact task")
            .expect_err("compact must re-check terminating after acquiring agent lock");
        assert_eq!(err_toctou.code, error_codes::INVALID_STATE);
        assert_eq!(
            std::fs::read_to_string(&session_path).unwrap(),
            raw_before,
            "failed compact must not mutate session JSONL"
        );
        let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        assert!(!dispatch.running);
        assert_eq!(dispatch.active_drivers, 0);
    }
}
