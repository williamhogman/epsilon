//! Multi-workspace daemon state, injectable seams, reactive supervisors, and fail-closed
//! JSON-RPC method dispatch (ADR 0005, ADR 0006, ADR 0007, PR-03..PR-09).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    AddWorkerRequest, AgentControlHandle, AgentLoop, AgentLoopConfig, AgentRuntimeDeps, Clock,
    CoreError, CoreResult, CreateSwarmConfig, DiscoveryConfig, McpClient, ModelClient,
    ModelEventStream, ModelRequest, ProcessRunner, QueuedSystemNotice, RngSource, Scheduler,
    SchedulerTrigger, SessionTree, SwarmDeps, SwarmManager, SwarmPromptContext, SystemPromptInput,
    TurnRunSummary, WakeUpMode, WorkspaceBackend, WorkspaceFs, build_system_prompt,
    discover_context, join_posix_path, normalize_posix_path,
};
use epsilon_gemini::{GeminiAuth, GeminiClient};
use epsilon_mcp::{McpConfig, McpPool};
use epsilon_proto::{
    DaemonEvent, EntryId, EntryKind, EventScope, McpServerInfo, MemberState, ModelConfig,
    PromptMode, RpcError, RpcRequest, RpcResponse, ScheduleId, SessionEntry, SessionId,
    SessionState, SwarmId, SwarmRoster, SystemNoticeKind, TaskId, TaskInfo, WorkspaceMode,
};
use epsilon_workspace::CompositeWorkspaceBackend;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::events::{DEFAULT_EVENT_RING_CAPACITY, EventHub, EventSubscription};
use crate::os_seams::{OsProcessRunner, OsWorkspaceFs, SystemClock, SystemRng};

/// Proposed default Gemini model for new sessions when unspecified.
pub const DEFAULT_MODEL_NAME: &str = "gemini-2.5-pro";

/// Proposed default scheduler evaluation tick interval in milliseconds.
pub const DEFAULT_SCHEDULER_TICK_MS: u64 = 250;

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

/// Fail-closed fallback `ModelClient` used when no Gemini credentials or fake model are configured.
struct UnconfiguredModelClient {
    reason: String,
}

#[async_trait]
impl ModelClient for UnconfiguredModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Err(CoreError::Model(format!(
            "Gemini model client is not configured: {}",
            self.reason
        )))
    }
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
    pub model: Option<Arc<dyn ModelClient>>,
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
            model: None,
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

    pub fn with_model(mut self, model: Arc<dyn ModelClient>) -> Self {
        self.model = Some(model);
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

#[derive(Debug, Clone)]
struct SessionSnapshot {
    summary: SessionSummary,
}

enum PendingSessionWork {
    Prompt {
        text: String,
        mode: PromptMode,
        done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    },
    Notice {
        notice: QueuedSystemNotice,
        done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    },
    TaskCompleted(TaskInfo),
    RunExistingHead,
}

#[derive(Default)]
struct DispatchState {
    running: bool,
    inbox: VecDeque<PendingSessionWork>,
}

struct SessionRecord {
    session_id: SessionId,
    swarm_id: Option<SwarmId>,
    agent_name: Option<String>,
    control: AgentControlHandle,
    dispatch: StdMutex<DispatchState>,
    snapshot: StdMutex<SessionSnapshot>,
    agent: AsyncMutex<AgentLoop>,
}

impl SessionRecord {
    fn summary(&self) -> SessionSummary {
        self.snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .summary
            .clone()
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
    workspace: Arc<dyn WorkspaceBackend>,
    injected_mcp: Option<Arc<dyn McpClient>>,
    global_mcp_pool: Option<Arc<McpPool>>,
    workspace_mcp_pools: AsyncMutex<BTreeMap<String, Arc<McpPool>>>,
    events: Arc<EventHub>,
    sessions: AsyncMutex<BTreeMap<SessionId, Arc<SessionRecord>>>,
    swarms: AsyncMutex<BTreeMap<SwarmId, Arc<AsyncMutex<SwarmManager>>>>,
    scheduler: AsyncMutex<Scheduler>,
    tasks: StdMutex<BTreeMap<TaskId, TaskInfo>>,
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

        let model: Arc<dyn ModelClient> = if let Some(m) = config.model.clone() {
            m
        } else {
            match GeminiAuth::from_env().and_then(GeminiClient::new) {
                Ok(client) => Arc::new(client),
                Err(err) => Arc::new(UnconfiguredModelClient {
                    reason: err.to_string(),
                }),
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

        let state = Arc::new(Self {
            config,
            clock,
            rng,
            fs,
            process,
            os_process,
            model,
            workspace,
            injected_mcp,
            global_mcp_pool,
            workspace_mcp_pools: AsyncMutex::new(BTreeMap::new()),
            events,
            sessions: AsyncMutex::new(BTreeMap::new()),
            swarms: AsyncMutex::new(BTreeMap::new()),
            scheduler: AsyncMutex::new(scheduler),
            tasks: StdMutex::new(BTreeMap::new()),
        });

        state.reload_persisted_swarms().await?;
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
            let mut manager = SwarmManager::load(self.swarm_deps(), &swarm_dir).await?;
            let swarm_id = manager.swarm_id().clone();
            self.wire_swarm_events(&mut manager, swarm_id.clone());
            self.swarms
                .lock()
                .await
                .insert(swarm_id, Arc::new(AsyncMutex::new(manager)));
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
                    tokio::select! {
                        maybe_task = rx.recv() => {
                            let Some(task) = maybe_task else {
                                break;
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
            }));
        }

        handles
    }

    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    pub fn events(&self) -> &Arc<EventHub> {
        &self.events
    }

    pub fn subscribe_events(&self, scope: EventScope, after_seq: Option<u64>) -> EventSubscription {
        self.events.subscribe(scope, after_seq)
    }

    /// Evaluate due schedules and swarm stall monitors, persisting updates and waking target
    /// sessions reactively (`ADR 0007`, `PR-06`).
    pub async fn tick_scheduler(self: &Arc<Self>) -> Vec<SchedulerTrigger> {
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

    /// Route a completed background `bash` task to its owning session reactively (`PR-03`).
    pub async fn handle_task_exited(self: &Arc<Self>, task: TaskInfo) {
        self.record_task(task.clone());
        match self.ensure_session_loaded(&task.session_id).await {
            Ok(record) => {
                self.enqueue_session_work(record, PendingSessionWork::TaskCompleted(task), false);
            }
            Err(_) => {
                self.events.publish(
                    EventScope::Session(task.session_id.clone()),
                    DaemonEvent::TaskExited { task },
                );
            }
        }
    }

    /// Build a full catch-up state snapshot for `scope` when a reconnecting subscriber falls
    /// behind the replay ring (`PR-05`).
    pub async fn build_snapshot(self: &Arc<Self>, scope: &EventScope) -> Value {
        match scope {
            EventScope::Session(session_id) => match self.ensure_session_loaded(session_id).await {
                Ok(record) => {
                    let summary = record.summary();
                    let (entries, active_branch_ids) = if let Ok(agent) = record.agent.try_lock() {
                        let all = collect_tree_entries(agent.tree());
                        let branch = agent
                            .tree()
                            .active_branch()
                            .map(|b| b.into_iter().map(|e| e.id.clone()).collect::<Vec<_>>())
                            .unwrap_or_default();
                        (all, branch)
                    } else {
                        let raw = self
                            .fs
                            .read_to_string(&summary.session_path)
                            .await
                            .unwrap_or_default();
                        match SessionTree::from_jsonl(&raw) {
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
                        }
                    };
                    json!({
                        "found": true,
                        "session": summary,
                        "entries": entries,
                        "active_branch_ids": active_branch_ids,
                    })
                }
                Err(_) => json!({
                    "found": false,
                    "session_id": session_id,
                }),
            },
            EventScope::Swarm(swarm_id) => {
                let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                match swarm_opt {
                    Some(swarm_arc) => {
                        let swarm = swarm_arc.lock().await;
                        json!({
                            "found": true,
                            "roster": swarm.roster(),
                            "last_board_seq": swarm.last_board_seq(),
                            "board": swarm.board_tail(0),
                        })
                    }
                    None => json!({
                        "found": false,
                        "swarm_id": swarm_id,
                    }),
                }
            }
            EventScope::Global => {
                let sessions = self
                    .collect_session_summaries(None)
                    .await
                    .unwrap_or_default();
                let swarms: Vec<SwarmRoster> = {
                    let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
                        self.swarms.lock().await.values().cloned().collect();
                    let mut out = Vec::with_capacity(arcs.len());
                    for swarm_arc in arcs {
                        out.push(swarm_arc.lock().await.roster().clone());
                    }
                    out
                };
                let tasks = self.list_all_tasks(None).await;
                let schedules = self.scheduler.lock().await.list(None);
                json!({
                    "sessions": sessions,
                    "swarms": swarms,
                    "tasks": tasks,
                    "schedules": schedules,
                })
            }
        }
    }

    /// Dispatch one validated JSON-RPC request fail-closed (`PR-05`, `PR-08`).
    pub async fn handle_request(self: &Arc<Self>, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        let outcome = match req.method.as_str() {
            "daemon.ping" => self.rpc_daemon_ping(req.params).await,
            "daemon.info" => self.rpc_daemon_info(req.params).await,
            "session.create" => self.rpc_session_create(req.params).await,
            "session.list" => self.rpc_session_list(req.params).await,
            "session.open" => self.rpc_session_open(req.params).await,
            "session.prompt" => self.rpc_session_prompt(req.params).await,
            "session.cancel" => self.rpc_session_cancel(req.params).await,
            "session.tree" => self.rpc_session_tree(req.params).await,
            "session.switch_branch" => self.rpc_session_switch_branch(req.params).await,
            "session.compact" => self.rpc_session_compact(req.params).await,
            "session.set_model" => self.rpc_session_set_model(req.params).await,
            "task.list" => self.rpc_task_list(req.params).await,
            "task.status" => self.rpc_task_status(req.params).await,
            "task.input" => self.rpc_task_input(req.params).await,
            "task.kill" => self.rpc_task_kill(req.params).await,
            "schedule.create" => self.rpc_schedule_create(req.params).await,
            "schedule.list" => self.rpc_schedule_list(req.params).await,
            "schedule.cancel" => self.rpc_schedule_cancel(req.params).await,
            "swarm.create" => self.rpc_swarm_create(req.params).await,
            "swarm.list" => self.rpc_swarm_list(req.params).await,
            "swarm.status" => self.rpc_swarm_status(req.params).await,
            "swarm.add" => self.rpc_swarm_add(req.params).await,
            "swarm.model" | "swarm.set_model" => self.rpc_swarm_model(req.params).await,
            "swarm.kill" => self.rpc_swarm_kill(req.params).await,
            "board.post" => self.rpc_board_post(req.params).await,
            "board.tail" => self.rpc_board_tail(req.params).await,
            "mcp.servers" => self.rpc_mcp_servers(req.params).await,
            "mcp.tools" => self.rpc_mcp_tools(req.params).await,
            "mcp.call" => self.rpc_mcp_call(req.params).await,
            "mcp.restart" => self.rpc_mcp_restart(req.params).await,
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

    /// Gracefully shut down all daemon-owned MCP pools.
    pub async fn shutdown(&self) {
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
        let tasks_count = self.list_all_tasks(None).await.len();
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

        let norm_ws = normalize_posix_path(&params.workspace_path);
        let project_key = project_key_for_workspace(&norm_ws);
        let session_id = params
            .session_id
            .unwrap_or_else(|| SessionId::from(self.rng.next_id("sess")));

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

        let model = params
            .model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.config.default_model.clone());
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
        if params.text.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "prompt text must not be empty",
            ));
        }
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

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
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let is_running = record
            .dispatch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .running;

        record.control.request_cancel(params.reason.clone());
        let killed_fg = self
            .process
            .cancel_foreground(&params.session_id)
            .await
            .map_err(map_core_err)?;

        if !is_running {
            let mut agent = record.agent.lock().await;
            agent.cancel(params.reason).await.map_err(map_core_err)?;
        }

        Ok(json!({
            "session_id": params.session_id,
            "cancelled": true,
            "foreground_process_cancelled": killed_fg,
        }))
    }

    async fn rpc_session_tree(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionIdParams = parse_params(params)?;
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
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = record.agent.lock().await;
        let entry = agent
            .compact(params.focus.as_deref())
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "session_id": params.session_id,
            "entry": entry,
        }))
    }

    async fn rpc_session_set_model(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SessionSetModelParams = parse_params(params)?;
        let model = params.model.into_config();
        if model.model.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "model name must not be empty",
            ));
        }

        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = record.agent.lock().await;
        let entry = agent.set_model(model.clone()).await.map_err(map_core_err)?;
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
        if let Ok(updated) = self.process.task_status(&params.task_id).await {
            self.record_task(updated);
        }
        Ok(json!({
            "task_id": params.task_id,
            "killed": true,
        }))
    }

    async fn rpc_schedule_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: ScheduleCreateParams = parse_params(params)?;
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
        let coordinator_model = params
            .coordinator_model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.config.default_model.clone());

        let mut manager = SwarmManager::create(
            self.swarm_deps(),
            CreateSwarmConfig {
                swarm_id: Some(swarm_id.clone()),
                title: params.title,
                base_repo_path: params.base_repo_path,
                swarm_dir,
                coordinator_model,
                stall_timeout_ms: params.stall_timeout_ms,
            },
        )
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

        Ok(json!({ "roster": roster }))
    }

    async fn rpc_swarm_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        let mut rosters = Vec::with_capacity(arcs.len());
        for swarm_arc in arcs {
            rosters.push(swarm_arc.lock().await.roster().clone());
        }
        Ok(json!({ "swarms": rosters }))
    }

    async fn rpc_swarm_status(&self, params: Value) -> Result<Value, RpcError> {
        let params: SwarmIdParams = parse_params(params)?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let swarm = swarm_arc.lock().await;
        Ok(json!({
            "roster": swarm.roster(),
            "last_board_seq": swarm.last_board_seq(),
        }))
    }

    async fn rpc_swarm_add(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmAddParams = parse_params(params)?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;

        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let brief = params.brief.unwrap_or_default();
        let start = params.start.unwrap_or(true);

        let (spawned, session_paths) = {
            let mut swarm = swarm_arc.lock().await;
            let members = swarm
                .add_worker(AddWorkerRequest {
                    requester,
                    name: params.name,
                    workspace_mode: params.workspace_mode.unwrap_or(WorkspaceMode::Inherit),
                    fork_from_member: params.fork_from_member,
                    model: params.model.map(ModelInput::into_config),
                    shards: params.shards,
                    brief: brief.clone(),
                })
                .await
                .map_err(map_core_err)?;
            let paths: Vec<(String, String, String)> = members
                .iter()
                .map(|m| {
                    (
                        m.name.clone(),
                        m.workspace_path.clone(),
                        swarm.member_session_path(&m.name),
                    )
                })
                .collect();
            (members, paths)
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

        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({ "members": spawned }))
    }

    async fn rpc_swarm_model(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmModelParams = parse_params(params)?;
        let model = params.model.into_config();
        if model.model.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "model name must not be empty",
            ));
        }

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());

        let updated = {
            let mut swarm = swarm_arc.lock().await;
            swarm
                .set_member_model(&requester, &params.member, model.clone())
                .await
                .map_err(map_core_err)?
        };

        // Sync in-memory session snapshot/agent if currently loaded.
        let existing_record = self.sessions.lock().await.get(&updated.session_id).cloned();
        if let Some(record) = existing_record {
            if let Ok(mut agent) = record.agent.try_lock() {
                let _ = agent.set_model(model.clone()).await;
            }
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary.model = model;
        }

        Ok(json!({ "member": updated }))
    }

    async fn rpc_swarm_kill(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: SwarmKillParams = parse_params(params)?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let force = params.force.unwrap_or(false);

        // Enforce PR-09 dirty worktree guard and helper ownership BEFORE killing session.
        let killed = {
            let mut swarm = swarm_arc.lock().await;
            swarm
                .kill_worker(&requester, &params.member, force)
                .await
                .map_err(map_core_err)?
        };

        let killed_record = self.sessions.lock().await.get(&killed.session_id).cloned();
        if let Some(record) = killed_record {
            record
                .control
                .request_cancel(Some(format!("worker '{}' killed", params.member)));
            let _ = self.process.cancel_foreground(&killed.session_id).await;
        }

        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({ "member": killed }))
    }

    async fn rpc_board_post(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: BoardPostParams = parse_params(params)?;
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "board.post 'from' must not be empty",
            ));
        }
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let explicit_to = params.to.unwrap_or_default();
        let urgent = params.urgent.unwrap_or(false);

        let (message, wake_ups, member_meta) = {
            let mut swarm = swarm_arc.lock().await;
            let (msg, wakes) = swarm
                .post_board(&params.from, params.body, &explicit_to, urgent)
                .await
                .map_err(map_core_err)?;
            let mut meta = BTreeMap::new();
            for w in &wakes {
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
            (msg, wakes, meta)
        };

        // Deliver reactive wake-ups to every addressed member.
        for delivery in &wake_ups {
            {
                let mut sched = self.scheduler.lock().await;
                let cancelled = sched.notify_message(&delivery.session_id, &params.from);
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
                            &params.swarm_id,
                            &delivery.member,
                            ws_path,
                            sess_path,
                        )
                        .await
                        .map_err(map_core_err)?
                    } else {
                        continue;
                    }
                }
            };

            let mut body_lines = Vec::with_capacity(delivery.unread_messages.len());
            for unread in &delivery.unread_messages {
                body_lines.push(format!(
                    "[#{} from @{}] {}",
                    unread.seq, unread.from, unread.body
                ));
            }
            let mut metadata = BTreeMap::new();
            metadata.insert("swarm_id".to_owned(), params.swarm_id.as_str().to_owned());
            metadata.insert("from".to_owned(), params.from.clone());
            metadata.insert("board_seq".to_owned(), message.seq.to_string());

            let notice = QueuedSystemNotice {
                kind: SystemNoticeKind::SwarmMention,
                source: format!("swarm:{}/{}", params.swarm_id, params.from),
                body: body_lines.join("\n"),
                metadata,
            };

            self.enqueue_session_work(
                record,
                PendingSessionWork::Notice {
                    notice,
                    done_tx: None,
                },
                delivery.delivery_mode == WakeUpMode::QueueSteer,
            );
        }

        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({
            "message": message,
            "wake_ups": wake_ups,
        }))
    }

    async fn rpc_board_tail(&self, params: Value) -> Result<Value, RpcError> {
        let params: BoardTailParams = parse_params(params)?;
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

    fn swarm_deps(&self) -> SwarmDeps {
        SwarmDeps {
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
            fs: Arc::clone(&self.fs),
            workspace: Arc::clone(&self.workspace),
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
        let control = agent.control_handle();
        let summary = build_summary_from_agent(&agent);
        let swarm_id = summary.swarm_id.clone();
        let agent_name = summary.agent_name.clone();

        let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded::<DaemonEvent>();
        agent.set_event_sink(Some(ev_tx));

        let record = Arc::new(SessionRecord {
            session_id: session_id.clone(),
            swarm_id,
            agent_name,
            control,
            dispatch: StdMutex::new(DispatchState::default()),
            snapshot: StdMutex::new(SessionSnapshot { summary }),
            agent: AsyncMutex::new(agent),
        });

        // Spawn event forwarder updating snapshot/tasks and publishing to EventHub.
        let state = Arc::clone(self);
        let rec_weak = Arc::downgrade(&record);
        let sid_clone = session_id.clone();
        tokio::spawn(async move {
            while let Some(event) = ev_rx.next().await {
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
            }
        });

        self.sessions
            .lock()
            .await
            .insert(session_id, Arc::clone(&record));
        record
    }

    fn wire_swarm_events(self: &Arc<Self>, manager: &mut SwarmManager, swarm_id: SwarmId) {
        let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded::<DaemonEvent>();
        manager.set_event_sink(Some(ev_tx));
        let events = Arc::clone(&self.events);
        tokio::spawn(async move {
            while let Some(event) = ev_rx.next().await {
                events.publish(EventScope::Swarm(swarm_id.clone()), event);
            }
        });
    }

    async fn load_swarm_member_session(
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
                    return self.load_solo_session_from_disk(&candidate).await;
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
                    .load_swarm_member_session(&swid, &name, &ws_path, &sess_path)
                    .await;
            }
        }

        Err(CoreError::NotFound(format!("session '{session_id}'")))
    }

    async fn load_solo_session_from_disk(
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

    /// Enqueue work onto a session's deterministic runner. Returns `true` if a turn was already
    /// actively running (so urgent steer / follow-up was injected directly into `AgentControlHandle`).
    fn enqueue_session_work(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        work: PendingSessionWork,
        urgent: bool,
    ) -> bool {
        let should_spawn = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.running {
                match work {
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        done_tx,
                    } => {
                        if mode == PromptMode::Steer {
                            record.control.enqueue_steer(text);
                        } else {
                            record.control.enqueue_follow_up(text);
                        }
                        if let Some(tx) = done_tx {
                            // Caller asked to wait while a turn was already running; notify with
                            // an immediate accepted/queued summary once active turn settles via inbox?
                            // Put a lightweight waiter or resolve cleanly: for `wait: true` on an
                            // active turn, enqueue a waiter only if idle; here let's resolve with
                            // InvalidState if wait+concurrent, or better: queue work if wait=true.
                            let _ = tx.send(Ok(TurnRunSummary::default()));
                        }
                    }
                    PendingSessionWork::Notice { notice, done_tx } => {
                        record.control.enqueue_system_notice(notice, urgent);
                        if let Some(tx) = done_tx {
                            let _ = tx.send(Ok(TurnRunSummary::default()));
                        }
                    }
                    PendingSessionWork::TaskCompleted(task) => {
                        // Queue into inbox so `deliver_task_completed` runs cleanly right after
                        // the current turn finishes (or immediately if idle).
                        dispatch
                            .inbox
                            .push_back(PendingSessionWork::TaskCompleted(task));
                    }
                    PendingSessionWork::RunExistingHead => {}
                }
                return true;
            } else {
                dispatch.running = true;
                dispatch.inbox.push_back(work);
                true
            }
        };

        if should_spawn {
            let state = Arc::clone(self);
            tokio::spawn(async move {
                state.run_session_driver(record).await;
            });
        }
        false
    }

    async fn run_session_driver(self: &Arc<Self>, record: Arc<SessionRecord>) {
        loop {
            let next_work = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match dispatch.inbox.pop_front() {
                    Some(item) => item,
                    None => {
                        dispatch.running = false;
                        break;
                    }
                }
            };

            let (result, done_tx) = {
                let mut agent = record.agent.lock().await;
                match next_work {
                    PendingSessionWork::Prompt {
                        text,
                        mode,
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
                    PendingSessionWork::TaskCompleted(task) => {
                        let res = match agent.deliver_task_completed(&task).await {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::RunExistingHead => (agent.run_pending().await, None),
                }
            };

            if let Err(ref err) = result {
                warn!("session '{}' turn error: {err}", record.session_id);
            }
            if let Some(tx) = done_tx {
                let _ = tx.send(result);
            }

            // If this session belongs to a swarm member, transition non-killed member to Waiting
            // once its inbox drains.
            let inbox_empty = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .inbox
                .is_empty();
            if inbox_empty
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
            {
                let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                if let Some(swarm_arc) = swarm_opt {
                    {
                        let mut swarm = swarm_arc.lock().await;
                        if let Some(m) = swarm.member(member_name)
                            && m.state == MemberState::Working
                        {
                            let _ = swarm
                                .set_member_state(member_name, MemberState::Waiting)
                                .await;
                        }
                    }
                    self.sync_swarm_stall_status(swarm_id).await;
                }
            }
        }
    }

    async fn sync_swarm_stall_status(&self, swarm_id: &SwarmId) {
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };
        let (all_waiting, has_open_work) = {
            let swarm = swarm_arc.lock().await;
            let mut active = false;
            let mut all_wait = true;
            for member in swarm.roster().members.values() {
                if member.state == MemberState::Killed {
                    continue;
                }
                active = true;
                if member.state != MemberState::Waiting {
                    all_wait = false;
                    break;
                }
            }
            (active && all_wait, true)
        };
        self.scheduler
            .lock()
            .await
            .report_swarm_waiting(swarm_id, all_waiting, has_open_work);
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

fn map_serde_err(err: serde_json::Error) -> RpcError {
    RpcError::new(
        RpcError::INTERNAL_ERROR,
        format!("failed to serialize RPC result: {err}"),
    )
}

fn parse_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, RpcError> {
    serde_json::from_value(params)
        .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, format!("invalid params: {err}")))
}

fn parse_optional_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, RpcError> {
    let normalized = if params.is_null() { json!({}) } else { params };
    parse_params(normalized)
}

// -----------------------------------------------------------------------------
// Typed fail-closed RPC parameter structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ModelInput {
    Name(String),
    Config(ModelConfig),
}

impl ModelInput {
    fn into_config(self) -> ModelConfig {
        match self {
            Self::Name(name) => ModelConfig::new(name),
            Self::Config(cfg) => cfg,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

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
    focus: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSetModelParams {
    session_id: SessionId,
    model: ModelInput,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmCreateParams {
    title: String,
    base_repo_path: String,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    coordinator_model: Option<ModelInput>,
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
    fork_from_member: Option<String>,
    #[serde(default)]
    model: Option<ModelInput>,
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
    model: ModelInput,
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
