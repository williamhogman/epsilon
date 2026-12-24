use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use epsilon_proto::{
    AssistantPart, AttachmentMode, BashArgs, CoreTool, DaemonEvent, DirenvMode,
    DrainInterruptPhase, EntryId, EntryKind, ImageAttachment, ModelConfig, ModelProvider,
    PromptMode, ScopeId, SessionEntry, SessionId, SessionMeta, SessionState, SwarmId,
    SystemNoticeKind, TaskInfo, TaskState, TokenUsage, ToolCall, ToolResult, ViewImageArgs,
    render_code_execution_result_display, render_executable_code_display,
};
use futures::channel::mpsc::UnboundedSender;
use futures::future::FusedFuture;
use futures::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};

pub use crate::base64::encode_base64;
use crate::bus::{ActiveWriterLease, LeaseGuardDecision};
use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::seams::{
    BashOutputEvent, BashRunRequest, Clock, ModelClient, ModelMessage, ModelMessageRole, ModelPart,
    ModelRequest, ModelStreamEvent, ProcessRunner, RngSource, WorkspaceFs,
};
use crate::session_tree::SessionTree;
use crate::tools::ToolRegistry;

/// Proposed default bounded tail size returned to the model from `bash` (16 KiB; north-star TBD).
pub const DEFAULT_BASH_TAIL_MAX_BYTES: usize = 16 * 1024;

/// Proposed default maximum image byte size accepted by `view_image` (10 MiB; north-star TBD).
pub const DEFAULT_VIEW_IMAGE_MAX_BYTES: usize = 10 * 1024 * 1024;

/// Proposed default upper bound on consecutive model+tool turn iterations per invocation.
pub const DEFAULT_MAX_TURN_ITERATIONS: usize = 128;

/// Environment variable naming an ambient remote Personal Mesh node selector (ADR 0024).
///
/// Always cleared in spawned agent `bash` child environments so in-session CLI invocations
/// (`epsilon board post`, `epsilon swarm status`, etc.) target the local daemon rather than
/// accidentally misrouting to a remote peer.
pub const ENV_EPSILON_NODE: &str = "EPSILON_NODE";

/// Default maximum character length of a single-line command preview in `TaskCompleted` notices
/// and CLI task summaries before truncation.
pub const DEFAULT_COMMAND_SUMMARY_MAX_CHARS: usize = 200;

/// Compute the deterministic 80% soft budget warning iteration threshold for `max_turn_iterations`.
///
/// Returns `None` when `max_turn_iterations < 5`.
pub(crate) fn soft_budget_warning_threshold(max_turn_iterations: usize) -> Option<usize> {
    if max_turn_iterations < 5 {
        return None;
    }
    Some((max_turn_iterations / 5) * 4 + ((max_turn_iterations % 5) * 4) / 5)
}

/// Optional async project token budget enforcement and usage accounting hook attached to
/// [`AgentLoop`] so multi-turn loops and model-backed compactions enforce caps before every
/// model request and persist usage immediately after each completed model call (`[D62]`, `PR-08`).
#[async_trait]
pub trait TokenBudgetHook: Send + Sync {
    /// Verify a new model request may start; must fail closed (`Err`) when the cap is exhausted
    /// or prior token usage accounting failed to persist.
    async fn check_budget(&self) -> CoreResult<()>;

    /// Persist token usage emitted by a completed model request; must surface accounting failures
    /// (`Err`) so callers never continue silently on stale totals.
    async fn record_usage(&self, usage: TokenUsage) -> CoreResult<()>;
}

/// Shared deterministic seam dependencies injected into `AgentLoop`.
#[derive(Clone)]
pub struct AgentRuntimeDeps {
    pub clock: Arc<dyn Clock>,
    pub rng: Arc<dyn RngSource>,
    pub fs: Arc<dyn WorkspaceFs>,
    pub process: Arc<dyn ProcessRunner>,
    pub model: Arc<dyn ModelClient>,
}

/// Configuration for a single `AgentLoop` session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLoopConfig {
    /// Path in `WorkspaceFs` where this session's append-only JSONL log is stored.
    pub session_path: String,
    /// Root working directory of this session.
    pub workspace_path: String,
    /// Directory in `WorkspaceFs` used for spilled full `bash` logs when truncated.
    pub spilled_log_dir: String,
    /// Daemon Unix socket path injected into `bash` as `$EPSILON_SOCK`.
    pub socket_path: String,
    /// Agent identity injected into `bash` as `$EPSILON_AGENT`.
    pub agent_name: String,
    /// Optional swarm ID injected into `bash` as `$EPSILON_SWARM`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    /// Optional scope ID injected into `bash` as `$EPSILON_SCOPE` (Spec §4.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    /// Optional daemon-minted caller token injected into `bash` as `$EPSILON_CALLER_TOKEN`
    /// (`#7 §3.2`, `F2-C4`, Slice A2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_token: Option<String>,
    /// Optional system instruction sent with every `ModelRequest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_instruction: Option<String>,
    /// Maximum tail bytes returned inline for `bash` tool output before spilling (proposed default).
    pub bash_tail_max_bytes: usize,
    /// Maximum image payload size accepted by `view_image` (proposed default).
    pub view_image_max_bytes: usize,
    /// Safety cap on turn iterations in a single run loop (proposed default).
    pub max_turn_iterations: usize,
    /// Hard zero-recursion marker persisted in `SessionMeta.is_reflector` (`[D79]`, `PR-08`).
    #[serde(default)]
    pub is_reflector: bool,
    /// Optional `direnv` mode override forwarded into `BashRunRequest.direnv_mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
    /// Optional remote sandbox attachment mode (`RemoteExec` splits host `state_fs` from
    /// sandbox `workspace_fs` and exports `EPSILON_SANDBOX_MODE=remote_exec` into `bash`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mode: Option<AttachmentMode>,
    /// Optional prompt-token threshold triggering automatic lossless compaction before the next
    /// model request (including mid-tool-loop requests, `COMPACT-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_compact_prompt_tokens: Option<u64>,
    /// Number of recent entries kept verbatim by automatic lossless compaction (`COMPACT-02`).
    #[serde(default = "default_auto_compact_keep_recent")]
    pub auto_compact_keep_recent: usize,
}

fn default_auto_compact_keep_recent() -> usize {
    crate::compaction::DEFAULT_AUTO_COMPACT_KEEP_RECENT
}

impl AgentLoopConfig {
    pub fn new(
        session_path: impl Into<String>,
        workspace_path: impl Into<String>,
        spilled_log_dir: impl Into<String>,
        socket_path: impl Into<String>,
    ) -> Self {
        Self {
            session_path: session_path.into(),
            workspace_path: workspace_path.into(),
            spilled_log_dir: spilled_log_dir.into(),
            socket_path: socket_path.into(),
            agent_name: "solo".to_owned(),
            swarm_id: None,
            scope_id: None,
            caller_token: None,
            system_instruction: None,
            bash_tail_max_bytes: DEFAULT_BASH_TAIL_MAX_BYTES,
            view_image_max_bytes: DEFAULT_VIEW_IMAGE_MAX_BYTES,
            max_turn_iterations: DEFAULT_MAX_TURN_ITERATIONS,
            is_reflector: false,
            direnv_mode: None,
            sandbox_mode: None,
            auto_compact_prompt_tokens: None,
            auto_compact_keep_recent: crate::compaction::DEFAULT_AUTO_COMPACT_KEEP_RECENT,
        }
    }

    /// Builder helper setting `scope_id` injected into `bash` as `$EPSILON_SCOPE`.
    pub fn with_scope_id(mut self, scope_id: ScopeId) -> Self {
        self.scope_id = Some(scope_id);
        self
    }

    /// Builder helper setting `caller_token` injected into `bash` as `$EPSILON_CALLER_TOKEN`.
    pub fn with_caller_token(mut self, token: impl Into<String>) -> Self {
        self.caller_token = Some(token.into());
        self
    }
}

/// Queued system notice waiting to be injected into an agent loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedSystemNotice {
    pub kind: SystemNoticeKind,
    pub source: String,
    pub body: String,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QueuedInput {
    User {
        text: String,
        mode: PromptMode,
        idempotency_key: Option<String>,
    },
    Notice(QueuedSystemNotice),
}

#[derive(Debug, Default)]
struct ControlState {
    steer_queue: VecDeque<QueuedInput>,
    follow_up_queue: VecDeque<QueuedInput>,
    pending_card_refs: VecDeque<(Option<EntryId>, EntryKind)>,
    cancel_requested: bool,
    cancel_reason: Option<String>,
    /// True when cancellation is a Phase-2 drain interrupt (`F2-C8` Trace D): MUST NOT append
    /// `EntryKind::Cancelled` to `session.jsonl` on pre-tool / committed-prev-tool / drain interrupts.
    drain_interrupt: bool,
    next_waiter_id: u64,
    cancel_wakers: BTreeMap<u64, Waker>,
    steer_wakers: BTreeMap<u64, Waker>,
}

/// Pure `futures`-only cancellation future returned by [`AgentControlHandle::cancelled`].
///
/// Resolves as soon as [`AgentControlHandle::request_cancel`] flips `cancel_requested` to `true`,
/// supporting multiple concurrent or sequential waiters without lost wakeups or `tokio`
/// dependencies (ADR 0011).
pub struct CancelFuture {
    inner: Arc<Mutex<ControlState>>,
    waiter_id: Option<u64>,
    completed: bool,
}

impl Future for CancelFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut guard = this
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.cancel_requested {
            if let Some(id) = this.waiter_id.take() {
                guard.cancel_wakers.remove(&id);
            }
            this.completed = true;
            return Poll::Ready(());
        }

        let id = match this.waiter_id {
            Some(id) => id,
            None => {
                let id = guard.next_waiter_id;
                guard.next_waiter_id = guard.next_waiter_id.wrapping_add(1);
                this.waiter_id = Some(id);
                id
            }
        };
        match guard.cancel_wakers.get(&id) {
            Some(existing) if existing.will_wake(cx.waker()) => {}
            _ => {
                guard.cancel_wakers.insert(id, cx.waker().clone());
            }
        }
        Poll::Pending
    }
}

impl FusedFuture for CancelFuture {
    fn is_terminated(&self) -> bool {
        self.completed
    }
}

impl Drop for CancelFuture {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.cancel_wakers.remove(&id);
        }
    }
}

/// Pure `futures`-only steering future returned by [`AgentControlHandle::steered`].
///
/// Resolves as soon as [`AgentControlHandle::enqueue_steer`] or an urgent
/// [`AgentControlHandle::enqueue_system_notice`] populates `steer_queue`, supporting multiple
/// concurrent or sequential waiters without lost wakeups or `tokio` dependencies (ADR 0011).
pub struct SteerFuture {
    inner: Arc<Mutex<ControlState>>,
    waiter_id: Option<u64>,
    completed: bool,
}

impl Future for SteerFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut guard = this
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.steer_queue.is_empty() {
            if let Some(id) = this.waiter_id.take() {
                guard.steer_wakers.remove(&id);
            }
            this.completed = true;
            return Poll::Ready(());
        }

        let id = match this.waiter_id {
            Some(id) => id,
            None => {
                let id = guard.next_waiter_id;
                guard.next_waiter_id = guard.next_waiter_id.wrapping_add(1);
                this.waiter_id = Some(id);
                id
            }
        };
        match guard.steer_wakers.get(&id) {
            Some(existing) if existing.will_wake(cx.waker()) => {}
            _ => {
                guard.steer_wakers.insert(id, cx.waker().clone());
            }
        }
        Poll::Pending
    }
}

impl FusedFuture for SteerFuture {
    fn is_terminated(&self) -> bool {
        self.completed
    }
}

impl Drop for SteerFuture {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.steer_wakers.remove(&id);
        }
    }
}

/// Thread-safe control handle allowing concurrent callers (RPC handlers, swarm coordinator, or
/// deterministic sim hooks) to enqueue `steer` / `follow_up` messages or request cancellation
/// while a turn is actively running (`PR-10`, ADR 0004).
#[derive(Debug, Clone, Default)]
pub struct AgentControlHandle {
    inner: Arc<Mutex<ControlState>>,
}

impl AgentControlHandle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueue an urgent `steer` message (`PR-10`).
    pub fn enqueue_steer(&self, text: impl Into<String>) {
        self.enqueue_steer_with_key(text, None);
    }

    /// Enqueue an urgent `steer` message carrying an optional correlation `idempotency_key` (`PR-10`).
    pub fn enqueue_steer_with_key(&self, text: impl Into<String>, idempotency_key: Option<String>) {
        let wakers: Vec<Waker> = {
            let mut guard = self.lock();
            guard.steer_queue.push_back(QueuedInput::User {
                text: text.into(),
                mode: PromptMode::Steer,
                idempotency_key,
            });
            std::mem::take(&mut guard.steer_wakers)
                .into_values()
                .collect()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Enqueue a `follow_up` message that waits for `SessionState::Idle` (`PR-10`).
    pub fn enqueue_follow_up(&self, text: impl Into<String>) {
        self.enqueue_follow_up_with_key(text, None);
    }

    /// Enqueue a `follow_up` message carrying an optional correlation `idempotency_key` (`PR-10`).
    pub fn enqueue_follow_up_with_key(
        &self,
        text: impl Into<String>,
        idempotency_key: Option<String>,
    ) {
        self.lock().follow_up_queue.push_back(QueuedInput::User {
            text: text.into(),
            mode: PromptMode::FollowUp,
            idempotency_key,
        });
    }

    /// Enqueue a reactive `SystemNotice` either urgently (steer queue) or normally (follow-up queue).
    pub fn enqueue_system_notice(&self, notice: QueuedSystemNotice, urgent: bool) {
        let wakers: Vec<Waker> = {
            let mut guard = self.lock();
            if urgent {
                guard.steer_queue.push_back(QueuedInput::Notice(notice));
                std::mem::take(&mut guard.steer_wakers)
                    .into_values()
                    .collect()
            } else {
                guard.follow_up_queue.push_back(QueuedInput::Notice(notice));
                Vec::new()
            }
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Enqueue a pointer-only `EntryKind::CardRef` to be appended by `AgentLoop` without
    /// deadlocking while a tool call holds the session's agent mutex.
    pub fn enqueue_card_ref(&self, entry_id: Option<EntryId>, kind: EntryKind) {
        debug_assert!(matches!(kind, EntryKind::CardRef { .. }));
        self.lock().pending_card_refs.push_back((entry_id, kind));
    }

    /// Request explicit cancellation of the active turn / foreground tool, immediately waking
    /// any async waiters registered via [`Self::cancelled`].
    pub fn request_cancel(&self, reason: Option<String>) {
        let wakers: Vec<Waker> = {
            let mut guard = self.lock();
            guard.cancel_requested = true;
            guard.cancel_reason = reason;
            guard.drain_interrupt = false;
            std::mem::take(&mut guard.cancel_wakers)
                .into_values()
                .collect()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Request a Phase-2 graceful drain interrupt (`#7 §4.2`, `F2-C8` Trace D): interrupts active
    /// streaming or tool execution WITHOUT appending `EntryKind::Cancelled` to `session.jsonl`,
    /// recording [`DrainInterruptPhase`] on [`TurnRunSummary`].
    pub fn request_drain_interrupt(&self) {
        let wakers: Vec<Waker> = {
            let mut guard = self.lock();
            guard.cancel_requested = true;
            guard.cancel_reason = Some("daemon_drain".to_owned());
            guard.drain_interrupt = true;
            std::mem::take(&mut guard.cancel_wakers)
                .into_values()
                .collect()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Returns `true` iff the pending cancellation is a Phase-2 drain interrupt.
    pub fn is_drain_interrupt_requested(&self) -> bool {
        let guard = self.lock();
        guard.cancel_requested && guard.drain_interrupt
    }

    /// Return a `futures`-only future that resolves when cancellation is requested.
    pub fn cancelled(&self) -> CancelFuture {
        CancelFuture {
            inner: Arc::clone(&self.inner),
            waiter_id: None,
            completed: false,
        }
    }

    /// Return a `futures`-only future that resolves when an urgent `steer` item is queued.
    pub fn steered(&self) -> SteerFuture {
        SteerFuture {
            inner: Arc::clone(&self.inner),
            waiter_id: None,
            completed: false,
        }
    }

    /// Discard any queued `follow_up` items without touching urgent steers or cancellation flags
    /// (`QUEUE-03`, `[D14]`).
    pub fn clear_pending_follow_ups(&self) {
        self.lock().follow_up_queue.clear();
    }

    /// Discard both queued `steer` and `follow_up` items (`QUEUE-02`).
    pub fn clear_pending_queues(&self) {
        let mut guard = self.lock();
        guard.steer_queue.clear();
        guard.follow_up_queue.clear();
    }

    /// Returns true if at least one urgent `steer` item is queued.
    pub fn has_pending_steer(&self) -> bool {
        !self.lock().steer_queue.is_empty()
    }

    /// Returns true if at least one `follow_up` item is queued.
    pub fn has_pending_follow_up(&self) -> bool {
        !self.lock().follow_up_queue.is_empty()
    }

    /// Returns true if explicit cancellation has been requested.
    pub fn is_cancel_requested(&self) -> bool {
        self.lock().cancel_requested
    }

    fn drain_steer(&self) -> Vec<QueuedInput> {
        let mut guard = self.lock();
        guard.steer_queue.drain(..).collect()
    }

    fn drain_card_refs(&self) -> Vec<(Option<EntryId>, EntryKind)> {
        let mut guard = self.lock();
        guard.pending_card_refs.drain(..).collect()
    }

    fn pop_follow_up(&self) -> Option<QueuedInput> {
        self.lock().follow_up_queue.pop_front()
    }

    fn take_cancel(&self) -> Option<Option<String>> {
        self.take_cancel_with_kind().map(|(reason, _)| reason)
    }

    fn take_cancel_with_kind(&self) -> Option<(Option<String>, bool)> {
        let mut guard = self.lock();
        if guard.cancel_requested {
            guard.cancel_requested = false;
            let drain_interrupt = guard.drain_interrupt;
            guard.drain_interrupt = false;
            Some((guard.cancel_reason.take(), drain_interrupt))
        } else {
            None
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControlState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Normalize a single model attempt's `TokenUsage` so `total_tokens` applies the same effective
/// `total_tokens.max(prompt_tokens + output_tokens)` fallback used by persisted session metrics.
fn normalize_attempt_usage_total(mut u: TokenUsage) -> TokenUsage {
    u.total_tokens = u
        .total_tokens
        .max(u.prompt_tokens.saturating_add(u.output_tokens));
    u
}

/// Account for a failed or cancelled stream that produced no `AssistantTurn`.
fn record_unpersisted_stream_usage(summary: &mut TurnRunSummary, usage: Option<TokenUsage>) {
    if let Some(u) = usage {
        let normalized = normalize_attempt_usage_total(u);
        summary.total_usage = summary.total_usage.saturating_add(normalized);
        summary.unpersisted_usage = summary.unpersisted_usage.saturating_add(normalized);
    }
}

/// Summary returned after an `AgentLoop` run cycle settles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TurnRunSummary {
    pub model_turns: usize,
    pub tool_calls_executed: usize,
    pub tool_calls_skipped: usize,
    pub cancelled: bool,
    pub total_usage: TokenUsage,
    /// Cumulative token usage from model attempts in this run that did NOT persist an
    /// `EntryKind::AssistantTurn` to `session.jsonl` (e.g., stream errors, blocked/malformed
    /// terminal outcomes, failed attempts prior to a transient retry, or mid-stream user/drain
    /// cancellations). Strictly excludes persisted `AssistantTurn` attempts so telemetry never
    /// double-counts them.
    pub unpersisted_usage: TokenUsage,
    pub final_state: SessionState,
    /// Set when the turn was interrupted by `DrainController` Phase-1 early eviction or Phase-2
    /// interrupt (`#7 §4.2`, `F2-C8` Trace D) without appending `EntryKind::Cancelled`.
    pub drain_interrupt_phase: Option<DrainInterruptPhase>,
}

/// Pure deterministic agent loop state machine over `Clock`, `RngSource`, `WorkspaceFs`,
/// `ProcessRunner`, and `ModelClient` (ADR 0003, ADR 0004, PR-01, PR-02, PR-03, PR-10).
pub struct AgentLoop {
    deps: AgentRuntimeDeps,
    /// Workspace-tree filesystem seam used for `view_image` and remote workspace operations,
    /// isolated from host-local `deps.fs` (`state_fs`) in `RemoteExec` sandbox sessions.
    workspace_fs: Arc<dyn WorkspaceFs>,
    config: AgentLoopConfig,
    session_id: SessionId,
    model_config: ModelConfig,
    state: SessionState,
    tree: SessionTree,
    control: AgentControlHandle,
    event_tx: Option<UnboundedSender<DaemonEvent>>,
    needs_peer_resync: bool,
    quarantined_tail: Option<String>,
    active_writer_lease: Option<ActiveWriterLease>,
    seen_direnv_notices: BTreeSet<String>,
    token_budget_hook: Option<Arc<dyn TokenBudgetHook>>,
}

impl AgentLoop {
    /// Create a brand-new session, persist its root `SessionMeta` entry to `WorkspaceFs`,
    /// and initialize the deterministic `AgentLoop` in `SessionState::Idle`.
    pub async fn create(
        deps: AgentRuntimeDeps,
        config: AgentLoopConfig,
        session_id: Option<SessionId>,
        project_key: impl Into<String>,
        model: ModelConfig,
        title: Option<String>,
    ) -> CoreResult<Self> {
        let session_id = session_id.unwrap_or_else(|| SessionId::from(deps.rng.next_id("sess")));
        let root_id = EntryId::from(deps.rng.next_id("ent"));
        let now_ms = deps.clock.now_ms();
        let meta = SessionMeta {
            session_id: session_id.clone(),
            project_key: project_key.into(),
            workspace_path: normalize_posix_path(&config.workspace_path),
            title,
            model: model.clone(),
            created_at_ms: now_ms,
            head_id: Some(root_id.clone()),
            swarm_id: config.swarm_id.clone(),
            agent_name: Some(config.agent_name.clone()),
            is_reflector: config.is_reflector,
            direnv_mode: config.direnv_mode,
        };

        let workspace_fs = Arc::clone(&deps.fs);
        let mut agent = Self {
            deps,
            workspace_fs,
            config,
            session_id,
            model_config: model,
            state: SessionState::Idle,
            tree: SessionTree::new(),
            control: AgentControlHandle::new(),
            event_tx: None,
            needs_peer_resync: false,
            quarantined_tail: None,
            active_writer_lease: None,
            seen_direnv_notices: BTreeSet::new(),
            token_budget_hook: None,
        };

        agent
            .append_entry_with_id(root_id, None, now_ms, EntryKind::SessionMeta(meta))
            .await?;
        Ok(agent)
    }

    /// Reload an existing durable session JSONL tree from `WorkspaceFs` (PR-02, PR-08, ADR 0021).
    ///
    /// Quarantines strictly an incomplete trailing partial JSONL line (setting
    /// `needs_peer_resync = true` and rewriting the clean valid prefix atomically before
    /// appending), fails closed on any interior malformed line or missing `SessionMeta` root,
    /// and deterministically appends synthetic interrupted `ToolResult` crash-repair entries
    /// for any trailing unmatched `FunctionCall` / `ToolCall`.
    pub async fn load(deps: AgentRuntimeDeps, config: AgentLoopConfig) -> CoreResult<Self> {
        let raw = deps.fs.read_bytes(&config.session_path).await?;
        Self::load_from_raw_bytes(deps, config, &raw).await
    }

    /// Reload an existing durable session JSONL tree from already-read raw bytes, avoiding
    /// redundant double disk reads + double JSONL parses on cold session open.
    pub async fn load_from_raw_bytes(
        deps: AgentRuntimeDeps,
        mut config: AgentLoopConfig,
        raw: &[u8],
    ) -> CoreResult<Self> {
        let report = parse_jsonl_bytes_with_tail_quarantine(raw)?;
        let tree = report.tree;
        let branch = tree.active_branch()?;
        let root = branch.first().ok_or_else(|| {
            CoreError::InvalidState(format!(
                "session '{}' is empty and has no SessionMeta root",
                config.session_path
            ))
        })?;
        let EntryKind::SessionMeta(meta) = &root.kind else {
            return Err(CoreError::InvalidState(
                "session root entry must be SessionMeta".to_owned(),
            ));
        };

        // Respect the most recent ModelChange along the active branch.
        let mut active_model = meta.model.clone();
        for entry in &branch {
            if let EntryKind::ModelChange { model } = &entry.kind {
                active_model = model.clone();
            }
        }

        let active_entries: Vec<SessionEntry> = branch.iter().map(|e| (*e).clone()).collect();
        let session_id = meta.session_id.clone();
        if meta.is_reflector || config.is_reflector {
            config.direnv_mode = Some(DirenvMode::Off);
        } else if let Some(session_mode) = meta.direnv_mode {
            config.direnv_mode = Some(session_mode);
        }

        // If a torn trailing partial line was quarantined OR a torn write dropped only the
        // trailing `\n`, atomically rewrite the clean newline-terminated prefix so future
        // `append_line` writes (including crash-repair ToolResult appends) never produce `}{`.
        if report.quarantined_tail.is_some() || (!raw.is_empty() && !raw.ends_with(b"\n")) {
            let clean_jsonl = tree.to_jsonl()?;
            deps.fs
                .write_bytes(&config.session_path, clean_jsonl.as_bytes())
                .await?;
        }

        let workspace_fs = Arc::clone(&deps.fs);
        let mut agent = Self {
            deps,
            workspace_fs,
            config,
            session_id,
            model_config: active_model,
            state: SessionState::Idle,
            tree,
            control: AgentControlHandle::new(),
            event_tx: None,
            needs_peer_resync: report.needs_peer_resync,
            quarantined_tail: report.quarantined_tail,
            active_writer_lease: None,
            seen_direnv_notices: BTreeSet::new(),
            token_budget_hook: None,
        };

        // Deterministic crash repair: close any trailing unmatched FunctionCall/ToolCall
        // with a durable synthetic interrupted ToolResult (`is_error = true`) so reloaded
        // sessions never deadlock with provider HTTP 400 tool-pairing errors (ADR 0021).
        let now_ms = agent.deps.clock.now_ms();
        let rng = Arc::clone(&agent.deps.rng);
        let repairs = repair_unmatched_tool_calls(&active_entries, now_ms, || {
            EntryId::from(rng.next_id("ent"))
        });
        for repair in repairs {
            agent
                .append_entry_with_id(repair.id, repair.parent_id, repair.ts_ms, repair.kind)
                .await?;
        }

        Ok(agent)
    }

    /// Attach an event sink to observe all `DaemonEvent` emissions in exact deterministic order.
    pub fn set_event_sink(&mut self, tx: Option<UnboundedSender<DaemonEvent>>) {
        self.event_tx = tx;
    }

    /// Attach or clear an optional async project token budget enforcement & usage accounting hook.
    pub fn set_token_budget_hook(&mut self, hook: Option<Arc<dyn TokenBudgetHook>>) {
        self.token_budget_hook = hook;
    }

    /// Clone the currently attached token budget hook, if any.
    pub fn token_budget_hook(&self) -> Option<Arc<dyn TokenBudgetHook>> {
        self.token_budget_hook.clone()
    }

    async fn check_token_budget(&self) -> CoreResult<()> {
        if let Some(ref hook) = self.token_budget_hook {
            hook.check_budget().await?;
        }
        Ok(())
    }

    async fn record_token_budget_usage(&self, usage: TokenUsage) -> CoreResult<()> {
        if usage != TokenUsage::default()
            && let Some(ref hook) = self.token_budget_hook
        {
            hook.record_usage(usage).await?;
        }
        Ok(())
    }

    /// Bind an explicit workspace filesystem seam (such as `RemoteWorkspaceFs` for `RemoteExec`
    /// sandboxes), keeping daemon session logs and metadata strictly on host `state_fs`.
    pub fn with_workspace_fs(mut self, workspace_fs: Arc<dyn WorkspaceFs>) -> Self {
        self.workspace_fs = workspace_fs;
        self
    }

    /// Replace the workspace filesystem seam bound to this `AgentLoop`.
    pub fn set_workspace_fs(&mut self, workspace_fs: Arc<dyn WorkspaceFs>) {
        self.workspace_fs = workspace_fs;
    }

    /// Host-local state filesystem seam used for session JSONL logs and daemon metadata.
    pub fn state_fs(&self) -> &Arc<dyn WorkspaceFs> {
        &self.deps.fs
    }

    /// Workspace-tree filesystem seam used for `view_image` and sandbox workspace I/O.
    pub fn workspace_fs(&self) -> &Arc<dyn WorkspaceFs> {
        &self.workspace_fs
    }

    /// Obtain a clone of the shared control handle for mid-turn steering, follow-ups, and cancel.
    pub fn control_handle(&self) -> AgentControlHandle {
        self.control.clone()
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn model_config(&self) -> &ModelConfig {
        &self.model_config
    }

    pub fn config(&self) -> &AgentLoopConfig {
        &self.config
    }

    pub fn tree(&self) -> &SessionTree {
        &self.tree
    }

    /// Returns `true` if reload quarantined a torn trailing JSONL line and peer anti-entropy
    /// resync should run (`ADR 0021`).
    pub fn needs_peer_resync(&self) -> bool {
        self.needs_peer_resync
    }

    /// Returns the quarantined incomplete trailing JSONL fragment observed at reload, if any.
    pub fn quarantined_tail(&self) -> Option<&str> {
        self.quarantined_tail.as_deref()
    }

    /// Clear `needs_peer_resync` once peer anti-entropy catch-up completes.
    pub fn clear_needs_peer_resync(&mut self) {
        self.needs_peer_resync = false;
    }

    /// Attach or detach a monotonic [`ActiveWriterLease`] guarding autonomous turns and
    /// side-effecting commits (`ADR 0021`).
    pub fn set_active_writer_lease(&mut self, lease: Option<ActiveWriterLease>) {
        self.active_writer_lease = lease;
    }

    pub fn active_writer_lease(&self) -> Option<&ActiveWriterLease> {
        self.active_writer_lease.as_ref()
    }

    pub fn active_writer_lease_mut(&mut self) -> Option<&mut ActiveWriterLease> {
        self.active_writer_lease.as_mut()
    }

    /// Enforce the attached monotonic [`ActiveWriterLease`] at `now_mono_ms` (`ADR 0021`, `PR-08`).
    ///
    /// - Returns `Ok(None)` when no lease is attached.
    /// - Returns `Ok(Some(LeaseGuardDecision::Active { .. }))` when the lease is sync-ready and
    ///   outside the pre-expiry `killpg` margin.
    /// - Refuses to start/commit (`Err(CoreError::InvalidState)`) when in `SyncPendingHold`.
    /// - Invokes `ProcessRunner::cancel_foreground` (`killpg`), flags cancellation on the control
    ///   handle, and fails closed when `PreExpiryKillpg` or `Expired` triggers.
    pub async fn enforce_active_writer_lease(
        &mut self,
        now_mono_ms: u64,
    ) -> CoreResult<Option<LeaseGuardDecision>> {
        let Some(ref mut lease) = self.active_writer_lease else {
            return Ok(None);
        };
        let decision = enforce_active_writer_lease(
            lease,
            now_mono_ms,
            &self.session_id,
            self.deps.process.as_ref(),
            Some(&self.control),
        )
        .await?;
        Ok(Some(decision))
    }

    async fn check_attached_lease_state(&self) -> CoreResult<()> {
        let Some(ref lease) = self.active_writer_lease else {
            return Ok(());
        };
        if lease.is_expired() {
            let _ = self.deps.process.cancel_foreground(&self.session_id).await;
            return Err(CoreError::InvalidState(format!(
                "active-writer lease at epoch {} is expired; refusing to start or commit",
                lease.epoch()
            )));
        }
        if !lease.is_sync_ready() {
            return Err(CoreError::InvalidState(
                "active-writer lease is in post-boot SyncPending hold; refusing to start or commit until anti-entropy completes"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn has_system_instruction(&self) -> bool {
        self.config.system_instruction.is_some()
    }

    pub fn set_system_instruction(&mut self, instruction: Option<String>) {
        self.config.system_instruction = instruction;
    }

    /// Enqueue a `steer` message directly on this session's control handle (`PR-10`).
    pub fn enqueue_steer(&self, text: impl Into<String>) {
        self.control.enqueue_steer(text);
    }

    /// Enqueue a `follow_up` message directly on this session's control handle (`PR-10`).
    pub fn enqueue_follow_up(&self, text: impl Into<String>) {
        self.control.enqueue_follow_up(text);
    }

    /// Request cancellation on this session's control handle.
    pub fn request_cancel(&self, reason: Option<String>) {
        self.control.request_cancel(reason);
    }

    /// Transition the session to `SessionState::Waiting` (for example sleeping on a swarm board).
    pub fn set_waiting(&mut self) {
        self.transition_state(SessionState::Waiting);
    }

    /// Transition the session to `SessionState::Idle`.
    pub fn set_idle(&mut self) {
        self.transition_state(SessionState::Idle);
    }

    /// Record a `ModelChange` entry durably and switch the active `ModelConfig`.
    pub async fn set_model(&mut self, model: ModelConfig) -> CoreResult<SessionEntry> {
        let entry = self
            .append_entry(EntryKind::ModelChange {
                model: model.clone(),
            })
            .await?;
        self.model_config = model;
        Ok(entry)
    }

    /// Validate whether `mode` is permitted on this session (reflector sessions stay `off`).
    pub fn validate_direnv_mode(&self, mode: DirenvMode) -> CoreResult<()> {
        let is_reflector =
            self.config.is_reflector || self.tree.root_meta().is_some_and(|meta| meta.is_reflector);
        if is_reflector && mode != DirenvMode::Off {
            return Err(CoreError::InvalidState(
                "reflector sessions must keep direnv_mode=off".to_owned(),
            ));
        }
        Ok(())
    }

    /// Update the effective `direnv` mode override for subsequent `bash` calls on this session.
    pub fn set_direnv_mode(&mut self, mode: DirenvMode) -> CoreResult<()> {
        self.validate_direnv_mode(mode)?;
        self.config.direnv_mode = Some(mode);
        Ok(())
    }

    /// Switch the active branch pointer (`/tree`) without mutating prior history (`PR-02`).
    ///
    /// Optionally appends a `BranchSummary` entry documenting the abandoned head. When no
    /// `BranchSummary` is appended, durably appends a `branch_head` metadata record so the
    /// selected head survives cold reload (`TREE-01`).
    pub async fn switch_branch(
        &mut self,
        target_id: &EntryId,
        summary: Option<String>,
    ) -> CoreResult<Option<EntryId>> {
        self.check_attached_lease_state().await?;
        let previous = self.tree.switch_branch(target_id)?;
        let previous_model = self.model_config.clone();

        // Recompute active model along the new branch.
        let new_model = {
            let branch = self.tree.active_branch()?;
            if let Some(EntryKind::SessionMeta(meta)) = branch.first().map(|e| &e.kind) {
                let mut active = meta.model.clone();
                for entry in &branch {
                    if let EntryKind::ModelChange { model } = &entry.kind {
                        active = model.clone();
                    }
                }
                active
            } else {
                previous_model.clone()
            }
        };

        if let (Some(summary_text), Some(abandoned_head_id)) = (summary, previous.clone()) {
            let entry = SessionEntry {
                id: EntryId::from(self.deps.rng.next_id("ent")),
                parent_id: Some(target_id.clone()),
                ts_ms: self.deps.clock.now_ms(),
                kind: EntryKind::BranchSummary {
                    summary: summary_text,
                    abandoned_head_id,
                },
                idempotency_key: None,
            };
            let persist_res: CoreResult<()> = async {
                self.tree.validate_append(&entry)?;
                let line = serde_json::to_string(&entry)
                    .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
                self.deps
                    .fs
                    .append_line(&self.config.session_path, &line)
                    .await?;
                self.tree.append(entry.clone())?;
                Ok(())
            }
            .await;
            if let Err(err) = persist_res {
                if let Some(prev) = previous.as_ref() {
                    let _ = self.tree.switch_branch(prev);
                }
                self.model_config = previous_model;
                return Err(err);
            }
            self.model_config = new_model;
            self.emit(DaemonEvent::BranchSwitched {
                session_id: self.session_id.clone(),
                previous_head_id: previous.clone(),
                new_head_id: target_id.clone(),
            });
            self.emit(DaemonEvent::SessionEntryAppended {
                session_id: self.session_id.clone(),
                entry,
            });
        } else {
            let line = SessionTree::encode_branch_head_line(target_id)?;
            if let Err(err) = self
                .deps
                .fs
                .append_line(&self.config.session_path, &line)
                .await
            {
                if let Some(prev) = previous.as_ref() {
                    let _ = self.tree.switch_branch(prev);
                }
                self.model_config = previous_model;
                return Err(err);
            }
            self.model_config = new_model;
            self.emit(DaemonEvent::BranchSwitched {
                session_id: self.session_id.clone(),
                previous_head_id: previous.clone(),
                new_head_id: target_id.clone(),
            });
        }
        Ok(previous)
    }

    /// Append a `SystemNotice` entry durably (used for background task completions, schedule
    /// triggers, swarm `@mentions`, and stall checks).
    pub async fn deliver_system_notice(
        &mut self,
        kind: SystemNoticeKind,
        source: impl Into<String>,
        body: impl Into<String>,
        metadata: BTreeMap<String, String>,
    ) -> CoreResult<SessionEntry> {
        self.append_entry(EntryKind::SystemNotice {
            kind,
            source: source.into(),
            body: body.into(),
            metadata,
        })
        .await
    }

    /// Append a structured `SystemNoticeKind::TaskCompleted` entry when a background `bash` task
    /// finishes or is externally cancelled so the agent wakes reactively without polling
    /// (`PR-03`, ADR 0003, ADR 0007).
    pub async fn deliver_task_completed(&mut self, task: &TaskInfo) -> CoreResult<SessionEntry> {
        let (body, metadata) = format_task_exit_notice(task);
        self.emit(DaemonEvent::TaskExited { task: task.clone() });
        self.deliver_system_notice(
            SystemNoticeKind::TaskCompleted,
            format!("task:{}", task.id),
            body,
            metadata,
        )
        .await
    }

    /// Idempotent variant of [`Self::deliver_task_completed`] carrying a deterministic
    /// `idempotency_key` (`#7 §4.2`, `F2-C8`). Returns `Ok(None)` without writing if already committed.
    pub async fn deliver_idempotent_task_completed(
        &mut self,
        task: &TaskInfo,
        idempotency_key: impl Into<String>,
    ) -> CoreResult<Option<SessionEntry>> {
        let key = idempotency_key.into();
        if self.tree.contains_idempotency_key(&key) {
            return Ok(None);
        }
        let (body, metadata) = format_task_exit_notice(task);
        self.emit(DaemonEvent::TaskExited { task: task.clone() });
        self.append_idempotent_system_notice(
            SystemNoticeKind::TaskCompleted,
            format!("task:{}", task.id),
            body,
            metadata,
            key,
        )
        .await
    }

    /// Explicitly cancel any active foreground process and append a durable `Cancelled` entry.
    pub async fn cancel(&mut self, reason: Option<String>) -> CoreResult<SessionEntry> {
        let _ = self.deps.process.cancel_foreground(&self.session_id).await;
        let _ = self.control.take_cancel();
        self.control.clear_pending_follow_ups();
        let entry = self.append_entry(EntryKind::Cancelled { reason }).await?;
        self.transition_state(SessionState::Idle);
        Ok(entry)
    }

    /// Interrupt active foreground execution for `daemon.drain` Phase 2 WITHOUT writing
    /// `EntryKind::Cancelled` to `session.jsonl` (`#7 §4.2`, `F2-C8` Trace D).
    pub async fn cancel_for_drain_without_entry(&mut self) {
        let _ = self.deps.process.cancel_foreground(&self.session_id).await;
        let _ = self.control.take_cancel();
        self.transition_state(SessionState::Idle);
    }

    fn classify_pre_tool_drain_phase(&self) -> DrainInterruptPhase {
        if self
            .tree
            .head_id()
            .and_then(|id| self.tree.get(id))
            .is_some_and(|e| matches!(e.kind, EntryKind::ToolResult(_)))
        {
            DrainInterruptPhase::CommittedPrevToolOnly
        } else {
            DrainInterruptPhase::PurePreTool
        }
    }

    /// Run lossless compaction (`PR-02`, ADR 0004): invoke `ModelClient` with an optional focus
    /// prompt to summarize active context and append a `Compaction` node without mutating history.
    pub async fn compact(&mut self, focus: Option<&str>) -> CoreResult<SessionEntry> {
        let replaces_through_id = self.tree.head_id().cloned().ok_or_else(|| {
            CoreError::InvalidState("cannot compact an empty session tree".to_owned())
        })?;

        self.transition_state(SessionState::Compacting);

        let result = async {
            if let Some(reason) = self.control.take_cancel() {
                let _ = self.cancel(reason).await?;
                return Err(CoreError::InvalidState("compaction cancelled".to_owned()));
            }

            self.check_token_budget().await?;

            let mut req = self.project_model_request()?;
            req.tools = Vec::new();
            let focus_clause = match focus.map(str::trim).filter(|s| !s.is_empty()) {
                Some(f) => format!(" Pay special attention to: {f}"),
                None => String::new(),
            };
            req.system_instruction = Some(format!(
                "Produce a concise, structured compaction summary covering goals, key decisions, touched files, open work, and verification state.{focus_clause}"
            ));
            req.contents.push(ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![ModelPart::Text {
                    text: format!(
                        "Summarize the conversation so far for lossless compaction.{focus_clause}"
                    ),
                    thought_signature: None,
                }],
            });

            let stream_res = {
                let stream_fut = self.deps.model.stream_turn(req).fuse();
                let cancel_fut = self.control.cancelled();
                futures::pin_mut!(stream_fut, cancel_fut);
                futures::select_biased! {
                    () = cancel_fut => None,
                    res = stream_fut => Some(res),
                }
            };
            let mut stream = match stream_res {
                Some(res) => res?,
                None => {
                    let reason = self.control.take_cancel().flatten();
                    let _ = self.cancel(reason).await?;
                    return Err(CoreError::InvalidState("compaction cancelled".to_owned()));
                }
            };

            let mut summary = String::new();
            let mut usage: Option<TokenUsage> = None;
            let mut finish_reason: Option<String> = None;
            let mut received_done = false;
            loop {
                let next_item = {
                    let next_fut = stream.next().fuse();
                    let cancel_fut = self.control.cancelled();
                    futures::pin_mut!(next_fut, cancel_fut);
                    futures::select_biased! {
                        () = cancel_fut => None,
                        item = next_fut => Some(item),
                    }
                };
                let Some(item_opt) = next_item else {
                    drop(stream);
                    if let Some(u) = usage {
                        let _ = self.record_token_budget_usage(u).await;
                    }
                    let reason = self.control.take_cancel().flatten();
                    let _ = self.cancel(reason).await?;
                    return Err(CoreError::InvalidState("compaction cancelled".to_owned()));
                };
                let Some(item) = item_opt else {
                    break;
                };
                if let Some(reason) = self.control.take_cancel() {
                    drop(stream);
                    if let Some(u) = usage {
                        let _ = self.record_token_budget_usage(u).await;
                    }
                    let _ = self.cancel(reason).await?;
                    return Err(CoreError::InvalidState("compaction cancelled".to_owned()));
                }
                let event = match item {
                    Ok(ev) => ev,
                    Err(err) => {
                        if let Some(u) = usage {
                            let _ = self.record_token_budget_usage(u).await;
                        }
                        return Err(err);
                    }
                };
                match event {
                    ModelStreamEvent::TextDelta { text, .. } => summary.push_str(&text),
                    ModelStreamEvent::ExecutableCode { language, code, .. } => {
                        summary.push_str(&render_executable_code_display(&language, &code));
                    }
                    ModelStreamEvent::CodeExecutionResult {
                        outcome, output, ..
                    } => {
                        summary.push_str(&render_code_execution_result_display(
                            &outcome,
                            output.as_deref(),
                        ));
                    }
                    ModelStreamEvent::Usage(u) => {
                        usage = Some(u);
                    }
                    ModelStreamEvent::Done {
                        usage: done_usage,
                        finish_reason: done_reason,
                    } => {
                        if done_usage.is_some() {
                            usage = done_usage;
                        }
                        finish_reason = done_reason;
                        received_done = true;
                        break;
                    }
                    ModelStreamEvent::ThoughtDelta { .. }
                    | ModelStreamEvent::ToolCall(_)
                    | ModelStreamEvent::StreamProgress { .. } => {}
                }
            }

            if let Some(u) = usage {
                self.record_token_budget_usage(u).await?;
            }

            // Fail closed on truncated/incomplete compaction summaries (`COMPACT-01`) so
            // existing model context is never replaced by a partial fragment.
            if !received_done {
                return Err(CoreError::Model(
                    "compaction summary incomplete (stream ended before Done); existing context preserved"
                        .to_owned(),
                ));
            }
            if let Some(reason) = finish_reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !is_normal_compaction_finish_reason(reason)
            {
                return Err(CoreError::Model(format!(
                    "compaction summary incomplete (finish_reason={reason}); existing context preserved"
                )));
            }

            if summary.trim().is_empty() {
                return Err(CoreError::Model(
                    "compaction model returned an empty summary".to_owned(),
                ));
            }

            self.append_entry(EntryKind::Compaction {
                summary: summary.trim().to_owned(),
                replaces_through_id,
            })
            .await
        }
        .await;

        self.transition_state(SessionState::Idle);
        result
    }

    /// Submit a user prompt and run the deterministic agent loop until it settles (`Idle`) or is
    /// cancelled, honoring both `steer` and `follow_up` queues (`PR-10`).
    pub async fn submit_prompt(
        &mut self,
        text: impl Into<String>,
        mode: PromptMode,
    ) -> CoreResult<TurnRunSummary> {
        let mut summary = TurnRunSummary::default();
        self.submit_prompt_into(text, mode, &mut summary).await?;
        Ok(summary)
    }

    /// Submit a user prompt and accumulate turn progress/usage into caller-owned `summary` so
    /// partial token spend and iteration counts survive transient model retries (`[D62]`).
    pub async fn submit_prompt_into(
        &mut self,
        text: impl Into<String>,
        mode: PromptMode,
        summary: &mut TurnRunSummary,
    ) -> CoreResult<()> {
        self.submit_prompt_with_key_into(text, mode, None, summary)
            .await
    }

    /// Set or replace the daemon-minted `$EPSILON_CALLER_TOKEN` injected into `bash` subprocesses.
    pub fn set_caller_token(&mut self, token: Option<String>) {
        self.config.caller_token = token;
    }

    /// Submit a user prompt with an optional `idempotency_key` stamped onto the `UserMessage`
    /// entry so concurrent headless CLI callers can correlate their own turn events (`CLI-04`).
    pub async fn submit_prompt_with_key_into(
        &mut self,
        text: impl Into<String>,
        mode: PromptMode,
        idempotency_key: Option<String>,
        summary: &mut TurnRunSummary,
    ) -> CoreResult<()> {
        self.submit_prompt_with_provenance_into(text, mode, idempotency_key, None, None, summary)
            .await
    }

    /// Submit a user prompt with optional `idempotency_key` and explicit `UserMessage` provenance
    /// (`from` / `delegated_by`, `PR-08` Slice A2).
    pub async fn submit_prompt_with_provenance_into(
        &mut self,
        text: impl Into<String>,
        mode: PromptMode,
        idempotency_key: Option<String>,
        from: Option<String>,
        delegated_by: Option<String>,
        summary: &mut TurnRunSummary,
    ) -> CoreResult<()> {
        self.append_entry_with_key(
            EntryKind::UserMessage {
                text: text.into(),
                mode,
                from,
                delegated_by,
            },
            idempotency_key,
        )
        .await?;
        self.run_pending_into(summary).await
    }

    /// Execute model/tool turns from the current `head_id` until no further tool calls, `steer`
    /// items, or `follow_up` items remain (or until explicitly cancelled).
    ///
    /// Always restores `SessionState::Idle` on error paths so the session never stays stuck in
    /// `Streaming` or `RunningTool`.
    pub async fn run_pending(&mut self) -> CoreResult<TurnRunSummary> {
        let mut summary = TurnRunSummary::default();
        self.run_pending_into(&mut summary).await?;
        Ok(summary)
    }

    /// Execute model/tool turns from the current `head_id`, accumulating `model_turns`,
    /// `tool_calls_executed`, `tool_calls_skipped`, `cancelled`, `total_usage`, and `final_state`
    /// into caller-owned `summary` so prior iterations' progress and `[D62]` usage are preserved
    /// across mid-turn transient retries.
    ///
    /// Always restores `SessionState::Idle` and updates `summary.final_state` on error paths.
    pub async fn run_pending_into(&mut self, summary: &mut TurnRunSummary) -> CoreResult<()> {
        let result = self.run_pending_inner(summary).await;
        if result.is_err() {
            self.transition_state(SessionState::Idle);
            summary.final_state = self.state;
        }
        result
    }

    async fn run_pending_inner(&mut self, summary: &mut TurnRunSummary) -> CoreResult<()> {
        self.check_attached_lease_state().await?;
        let max_turns = self.config.max_turn_iterations;
        let soft_warning_at = soft_budget_warning_threshold(max_turns);
        let mut budget_warning_emitted = self
            .tree
            .head_id()
            .and_then(|id| self.tree.get(id))
            .is_some_and(|entry| {
                matches!(
                    &entry.kind,
                    EntryKind::SystemNotice { source, .. } if source == "agent_loop:turn_budget"
                )
            });

        loop {
            if let Some((reason, is_drain)) = self.control.take_cancel_with_kind() {
                if is_drain {
                    let phase = self.classify_pre_tool_drain_phase();
                    self.cancel_for_drain_without_entry().await;
                    summary.drain_interrupt_phase = Some(phase);
                } else {
                    let _ = self.cancel(reason).await?;
                }
                summary.cancelled = true;
                summary.final_state = self.state;
                return Ok(());
            }

            if summary.model_turns >= max_turns {
                self.transition_state(SessionState::Idle);
                return Err(CoreError::InvalidState(format!(
                    "exceeded max_turn_iterations ({max_turns})"
                )));
            }

            // Enforce project token budget before EVERY model request inside multi-turn loops
            // (`CAP-01`, `CAP-03`, `[D62]`).
            self.check_token_budget().await?;

            if !budget_warning_emitted
                && let Some(threshold) = soft_warning_at
                && summary.model_turns == threshold
            {
                budget_warning_emitted = true;
                let remaining = max_turns.saturating_sub(summary.model_turns);
                let mut metadata = BTreeMap::new();
                metadata.insert("iteration".to_owned(), summary.model_turns.to_string());
                metadata.insert("max_turn_iterations".to_owned(), max_turns.to_string());
                metadata.insert("remaining_iterations".to_owned(), remaining.to_string());
                self.deliver_system_notice(
                    SystemNoticeKind::Info,
                    "agent_loop:turn_budget",
                    format!(
                        "Turn iteration budget warning: {}/{max_turns} iterations used ({remaining} remaining before hard cap). Finish edits, verify, and commit or summarize cleanly now.",
                        summary.model_turns,
                    ),
                    metadata,
                )
                .await?;
            }

            // 1. Streaming phase: check prompt-token auto-compaction threshold BEFORE projecting
            // the next model request so tool loops and retry/continue turns compact prior history
            // while keeping the active tool-call/tool-result pair intact (`COMPACT-02`).
            self.maybe_auto_compact_before_request().await?;

            self.transition_state(SessionState::Streaming);
            self.emit(DaemonEvent::TurnStarted {
                session_id: self.session_id.clone(),
                turn_entry_id: self.tree.head_id().cloned(),
            });

            let request = self.project_model_request()?;
            let stream_res = {
                let stream_fut = self.deps.model.stream_turn(request).fuse();
                let cancel_fut = self.control.cancelled();
                futures::pin_mut!(stream_fut, cancel_fut);
                futures::select_biased! {
                    () = cancel_fut => None,
                    res = stream_fut => Some(res),
                }
            };
            let mut stream = match stream_res {
                Some(res) => res?,
                None => {
                    let (reason, is_drain) = self
                        .control
                        .take_cancel_with_kind()
                        .unwrap_or((None, false));
                    if is_drain {
                        let phase = self.classify_pre_tool_drain_phase();
                        self.cancel_for_drain_without_entry().await;
                        summary.drain_interrupt_phase = Some(phase);
                    } else {
                        let _ = self.cancel(reason).await?;
                    }
                    summary.cancelled = true;
                    summary.final_state = self.state;
                    return Ok(());
                }
            };
            let mut parts: Vec<AssistantPart> = Vec::new();
            let mut usage: Option<TokenUsage> = None;
            let mut finish_reason: Option<String> = None;
            let mut steered_mid_stream = false;

            enum StreamPollOutcome {
                Cancelled,
                Steered,
                Item(Option<CoreResult<ModelStreamEvent>>),
            }
            loop {
                let next_item = {
                    let next_fut = stream.next().fuse();
                    let cancel_fut = self.control.cancelled();
                    let steer_fut = self.control.steered();
                    futures::pin_mut!(next_fut, cancel_fut, steer_fut);
                    futures::select_biased! {
                        () = cancel_fut => StreamPollOutcome::Cancelled,
                        () = steer_fut => StreamPollOutcome::Steered,
                        item = next_fut => StreamPollOutcome::Item(item),
                    }
                };
                let item_opt = match next_item {
                    StreamPollOutcome::Cancelled => {
                        // Cancelled mid-stream: drop stream immediately without committing any
                        // partial AssistantTurn or executing buffered tool calls (`PR-02`, `PR-07`),
                        // while accounting any already-observed cumulative usage (`[D62]`, `[D79]`).
                        drop(stream);
                        record_unpersisted_stream_usage(summary, usage);
                        if let Some(u) = usage {
                            let _ = self.record_token_budget_usage(u).await;
                        }
                        let (reason, is_drain) = self
                            .control
                            .take_cancel_with_kind()
                            .unwrap_or((None, false));
                        if is_drain {
                            let phase = self.classify_pre_tool_drain_phase();
                            self.cancel_for_drain_without_entry().await;
                            summary.drain_interrupt_phase = Some(phase);
                        } else {
                            let _ = self.cancel(reason).await?;
                        }
                        summary.cancelled = true;
                        summary.final_state = self.state;
                        return Ok(());
                    }
                    StreamPollOutcome::Steered => {
                        // Immediate mid-stream steering redirection on silent/open streams (`QUEUE-05`, `[D14]`).
                        drop(stream);
                        steered_mid_stream = true;
                        break;
                    }
                    StreamPollOutcome::Item(item_opt) => item_opt,
                };
                let Some(item) = item_opt else {
                    break;
                };

                if let Some((reason, is_drain)) = self.control.take_cancel_with_kind() {
                    // Cancellation can become ready inside the winning stream poll. Its
                    // cumulative usage replaces the previous frame, even on a terminal item.
                    let observed = match item {
                        Ok(
                            ModelStreamEvent::Usage(u)
                            | ModelStreamEvent::Done { usage: Some(u), .. },
                        ) => Some(u),
                        _ => usage,
                    };
                    drop(stream);
                    record_unpersisted_stream_usage(summary, observed);
                    if let Some(u) = observed {
                        let _ = self.record_token_budget_usage(u).await;
                    }
                    if is_drain {
                        let phase = self.classify_pre_tool_drain_phase();
                        self.cancel_for_drain_without_entry().await;
                        summary.drain_interrupt_phase = Some(phase);
                    } else {
                        let _ = self.cancel(reason).await?;
                    }
                    summary.cancelled = true;
                    summary.final_state = self.state;
                    return Ok(());
                }

                if self.control.has_pending_steer() {
                    steered_mid_stream = true;
                    break;
                }

                let event = match item {
                    Ok(ev) => ev,
                    Err(err) => {
                        record_unpersisted_stream_usage(summary, usage);
                        if let Some(u) = usage {
                            let _ = self.record_token_budget_usage(u).await;
                        }
                        return Err(err);
                    }
                };

                match event {
                    ModelStreamEvent::ThoughtDelta {
                        text,
                        thought_signature,
                    } => {
                        self.emit(DaemonEvent::ThoughtDelta {
                            session_id: self.session_id.clone(),
                            delta: text.clone(),
                        });
                        push_thought_delta(&mut parts, text, thought_signature);
                    }
                    ModelStreamEvent::TextDelta {
                        text,
                        thought_signature,
                    } => {
                        self.emit(DaemonEvent::TurnTextDelta {
                            session_id: self.session_id.clone(),
                            delta: text.clone(),
                        });
                        push_text_delta(&mut parts, text, thought_signature);
                    }
                    ModelStreamEvent::ToolCall(call) => {
                        parts.push(AssistantPart::ToolCall(call));
                    }
                    ModelStreamEvent::ExecutableCode {
                        language,
                        code,
                        thought_signature,
                    } => {
                        let display = render_executable_code_display(&language, &code);
                        self.emit(DaemonEvent::TurnTextDelta {
                            session_id: self.session_id.clone(),
                            delta: display,
                        });
                        parts.push(AssistantPart::ExecutableCode {
                            language,
                            code,
                            thought_signature,
                        });
                    }
                    ModelStreamEvent::CodeExecutionResult {
                        outcome,
                        output,
                        thought_signature,
                    } => {
                        let display =
                            render_code_execution_result_display(&outcome, output.as_deref());
                        self.emit(DaemonEvent::TurnTextDelta {
                            session_id: self.session_id.clone(),
                            delta: display,
                        });
                        parts.push(AssistantPart::CodeExecutionResult {
                            outcome,
                            output,
                            thought_signature,
                        });
                    }
                    ModelStreamEvent::Usage(u) => {
                        usage = Some(u);
                    }
                    ModelStreamEvent::StreamProgress { .. } => {}
                    ModelStreamEvent::Done {
                        usage: done_usage,
                        finish_reason: done_reason,
                    } => {
                        if done_usage.is_some() {
                            usage = done_usage;
                        }
                        finish_reason = done_reason;
                        break;
                    }
                }
            }

            summary.model_turns += 1;
            if let Some(u) = usage {
                // Normalize before summing attempts. Keep the provider's raw metadata in
                // the transcript and TurnCompleted event (PR-07).
                summary.total_usage = summary
                    .total_usage
                    .saturating_add(normalize_attempt_usage_total(u));
            }

            let tool_calls: Vec<ToolCall> = parts
                .iter()
                .filter_map(|part| match part {
                    AssistantPart::ToolCall(call) => Some(call.clone()),
                    AssistantPart::Text { .. }
                    | AssistantPart::Thought { .. }
                    | AssistantPart::ExecutableCode { .. }
                    | AssistantPart::CodeExecutionResult { .. } => None,
                })
                .collect();

            let has_visible_output = parts.iter().any(|part| match part {
                AssistantPart::Text { text, .. } => !text.is_empty(),
                AssistantPart::ToolCall(_)
                | AssistantPart::ExecutableCode { .. }
                | AssistantPart::CodeExecutionResult { .. } => true,
                AssistantPart::Thought { .. } => false,
            });

            // Persist canonical AssistantTurn unless a mid-stream steer aborted it before any
            // non-empty Text or ToolCall part was received (preventing empty or thought-only
            // partial turns from corrupting the JSONL session tree).
            let persisted_assistant_turn = has_visible_output || !steered_mid_stream;
            if persisted_assistant_turn {
                let turn_entry = match self
                    .append_entry(EntryKind::AssistantTurn {
                        parts,
                        usage,
                        finish_reason,
                    })
                    .await
                {
                    Ok(entry) => entry,
                    Err(err) => {
                        if let Some(u) = usage {
                            summary.unpersisted_usage = summary
                                .unpersisted_usage
                                .saturating_add(normalize_attempt_usage_total(u));
                            let _ = self.record_token_budget_usage(u).await;
                        }
                        return Err(err);
                    }
                };
                self.emit(DaemonEvent::TurnCompleted {
                    session_id: self.session_id.clone(),
                    entry_id: turn_entry.id,
                    usage,
                });
            } else if let Some(u) = usage {
                summary.unpersisted_usage = summary
                    .unpersisted_usage
                    .saturating_add(normalize_attempt_usage_total(u));
            }

            // Persist model turn token usage immediately so multi-turn loops enforce project caps
            // before the next model request and surface accounting failures (`CAP-01`, `CAP-03`).
            if let Some(u) = usage {
                self.record_token_budget_usage(u).await?;
            }

            // 2. Tool execution phase (if any tool calls were emitted).
            if !tool_calls.is_empty() {
                self.transition_state(SessionState::RunningTool);
                let mut steered = steered_mid_stream || self.control.has_pending_steer();

                for (idx, call) in tool_calls.iter().enumerate() {
                    if let Some((reason, is_drain)) = self.control.take_cancel_with_kind() {
                        self.append_cancelled_skipped_results(&tool_calls[idx..], summary)
                            .await?;
                        if is_drain {
                            self.cancel_for_drain_without_entry().await;
                            summary.drain_interrupt_phase =
                                Some(DrainInterruptPhase::MidToolInterrupted);
                        } else {
                            let _ = self.cancel(reason).await?;
                        }
                        summary.cancelled = true;
                        summary.final_state = self.state;
                        return Ok(());
                    }

                    if steered {
                        let skipped_result = ToolResult {
                            call_id: call.id.clone(),
                            tool: call.tool,
                            output: "Skipped due to mid-turn steering message.".to_owned(),
                            is_error: false,
                            skipped: true,
                            exit_code: None,
                            spilled_log_path: None,
                            task_id: None,
                            image: None,
                        };
                        self.append_entry(EntryKind::ToolResult(skipped_result.clone()))
                            .await?;
                        self.emit(DaemonEvent::ToolCompleted {
                            session_id: self.session_id.clone(),
                            result: skipped_result,
                        });
                        summary.tool_calls_skipped += 1;
                        continue;
                    }

                    self.emit(DaemonEvent::ToolStarted {
                        session_id: self.session_id.clone(),
                        call: call.clone(),
                    });

                    let (tool_result, bash_cancelled) = self.execute_tool_call(call).await?;
                    summary.tool_calls_executed += 1;

                    self.append_entry(EntryKind::ToolResult(tool_result.clone()))
                        .await?;
                    self.emit(DaemonEvent::ToolCompleted {
                        session_id: self.session_id.clone(),
                        result: tool_result,
                    });
                    self.flush_pending_card_refs().await?;

                    if bash_cancelled || self.control.is_cancel_requested() {
                        let (reason, is_drain) = self
                            .control
                            .take_cancel_with_kind()
                            .unwrap_or((None, false));
                        self.append_cancelled_skipped_results(&tool_calls[idx + 1..], summary)
                            .await?;
                        if is_drain {
                            self.cancel_for_drain_without_entry().await;
                            summary.drain_interrupt_phase =
                                Some(DrainInterruptPhase::MidToolInterrupted);
                        } else {
                            let _ = self.cancel(reason).await?;
                        }
                        summary.cancelled = true;
                        summary.final_state = self.state;
                        return Ok(());
                    }

                    // If a steer arrived while this tool call ran, skip all remaining unstarted
                    // tool calls in this batch (PR-10).
                    if self.control.has_pending_steer() {
                        steered = true;
                    }
                }

                // Inject any pending steering messages immediately before the next model turn.
                let steers = self.control.drain_steer();
                for item in steers {
                    self.append_queued_input(item).await?;
                }
                continue;
            }

            self.flush_pending_card_refs().await?;

            // 3. No tool calls in this turn. Check steer queue first (urgent), else settle to Idle
            // and drain follow-up queue in FIFO order (PR-10).
            //
            // If this turn already persisted its final non-tool `AssistantTurn` and the project
            // token budget is now exhausted, leave any newly queued steer/follow-up untouched in
            // `self.control` so the daemon driver's post-turn drain loop rejects the control input
            // fail-closed without clobbering this completed turn's outcome (`CAP-01`,
            // `EPS-TRIAGE-007`).
            if self.control.has_pending_steer() {
                if persisted_assistant_turn && self.check_token_budget().await.is_err() {
                    self.transition_state(SessionState::Idle);
                    summary.final_state = self.state;
                    return Ok(());
                }
                let steers = self.control.drain_steer();
                if !steers.is_empty() {
                    for item in steers {
                        self.append_queued_input(item).await?;
                    }
                    continue;
                }
            }

            self.transition_state(SessionState::Idle);

            if self.control.has_pending_follow_up() {
                if persisted_assistant_turn && self.check_token_budget().await.is_err() {
                    summary.final_state = self.state;
                    return Ok(());
                }
                if let Some(follow_up) = self.control.pop_follow_up() {
                    self.append_queued_input(follow_up).await?;
                    continue;
                }
            }

            summary.final_state = self.state;
            return Ok(());
        }
    }

    /// Project the active session context into a canonical `ModelRequest` (`PR-02`, `PR-07`).
    ///
    /// Preserves verbatim per-part `thought_signature` and part ordering from `AssistantTurn`,
    /// exposes strictly the two core tools from `ToolRegistry`, attaches `ModelPart::InlineImage`
    /// for `view_image` results, and synthesizes deterministic interrupted `FunctionResponse`
    /// entries for any unmatched `ToolCall` left behind by a mid-turn crash so reloaded sessions
    /// never violate provider tool-pairing invariants.
    pub fn project_model_request(&self) -> CoreResult<ModelRequest> {
        let branch = self.tree.active_branch()?;
        let mut entry_providers = BTreeMap::new();
        let mut current_provider = self.model_config.provider();
        for entry in &branch {
            match &entry.kind {
                EntryKind::SessionMeta(meta) => {
                    current_provider = meta.model.provider();
                }
                EntryKind::ModelChange { model } => {
                    current_provider = model.provider();
                }
                _ => {}
            }
            entry_providers.insert(entry.id.clone(), current_provider);
        }

        let projected = self.tree.project_context()?;
        let target_provider = self.model_config.provider();
        let contents = project_session_entries(&projected, &entry_providers, target_provider);

        Ok(ModelRequest {
            model: self.model_config.clone(),
            system_instruction: self.config.system_instruction.clone(),
            contents,
            tools: ToolRegistry::tool_definitions(),
        })
    }

    async fn execute_tool_call(&mut self, call: &ToolCall) -> CoreResult<(ToolResult, bool)> {
        let validated = match ToolRegistry::validate_tool_call(call.tool.as_str(), &call.arguments)
        {
            Ok(tool) => tool,
            Err(err) => {
                return Ok((
                    ToolResult {
                        call_id: call.id.clone(),
                        tool: call.tool,
                        output: err.to_string(),
                        is_error: true,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    },
                    false,
                ));
            }
        };

        match validated {
            CoreTool::Bash => self.execute_bash(call).await,
            CoreTool::ViewImage => Ok((self.execute_view_image(call).await, false)),
        }
    }

    async fn execute_bash(&mut self, call: &ToolCall) -> CoreResult<(ToolResult, bool)> {
        let args: BashArgs = match serde_json::from_value(call.arguments.clone()) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Ok((
                    ToolResult {
                        call_id: call.id.clone(),
                        tool: CoreTool::Bash,
                        output: format!("invalid bash arguments: {err}"),
                        is_error: true,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    },
                    false,
                ));
            }
        };

        let cwd = match args.cwd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(rel) => join_posix_path(&self.config.workspace_path, rel),
            None => normalize_posix_path(&self.config.workspace_path),
        };

        let mut env = BTreeMap::new();
        env.insert("EPSILON_SOCK".to_owned(), self.config.socket_path.clone());
        env.insert("EPSILON_AGENT".to_owned(), self.config.agent_name.clone());
        env.insert(
            "EPSILON_SESSION".to_owned(),
            self.session_id.as_str().to_owned(),
        );
        env.insert(ENV_EPSILON_NODE.to_owned(), String::new());
        env.insert(
            "EPSILON_WORKSPACE_PATH".to_owned(),
            normalize_posix_path(&self.config.workspace_path),
        );
        if let Some(swarm_id) = &self.config.swarm_id {
            env.insert("EPSILON_SWARM".to_owned(), swarm_id.as_str().to_owned());
        }
        env.insert("EPSILON_TOOL_CALL_ID".to_owned(), call.id.clone());
        if let Some(scope_id) = &self.config.scope_id {
            env.insert("EPSILON_SCOPE".to_owned(), scope_id.as_str().to_owned());
        }
        if let Some(token) = &self.config.caller_token {
            env.insert("EPSILON_CALLER_TOKEN".to_owned(), token.clone());
        }
        if let Some(mode) = self.config.sandbox_mode {
            let mode_str = match mode {
                AttachmentMode::RemoteExec => "remote_exec",
                AttachmentMode::MeshPeer => "mesh_peer",
            };
            env.insert("EPSILON_SANDBOX_MODE".to_owned(), mode_str.to_owned());
        }

        let is_background = args.background.unwrap_or(false);
        let req = BashRunRequest {
            session_id: self.session_id.clone(),
            call_id: call.id.clone(),
            command: args.command,
            cwd,
            env,
            wait_ms: args.wait_ms,
            background: is_background,
            direnv_mode: self.config.direnv_mode,
            stdin_open: args.stdin_open,
        };

        if is_background {
            return match self.deps.process.spawn_background(req).await {
                Ok(task) => {
                    let log_desc = task.log_path.as_deref().unwrap_or("none");
                    let output = format!(
                        "Started background task {} (log: {}). Do NOT poll with `sleep`; end your turn without further tool calls to receive the automatic completion wake-up.",
                        task.id, log_desc
                    );
                    Ok((
                        ToolResult {
                            call_id: call.id.clone(),
                            tool: CoreTool::Bash,
                            output,
                            is_error: false,
                            skipped: false,
                            exit_code: None,
                            spilled_log_path: task.log_path,
                            task_id: Some(task.id),
                            image: None,
                        },
                        false,
                    ))
                }
                Err(err) => Ok((
                    ToolResult {
                        call_id: call.id.clone(),
                        tool: CoreTool::Bash,
                        output: err.to_string(),
                        is_error: true,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    },
                    false,
                )),
            };
        }

        let segment_cap = self
            .config
            .bash_tail_max_bytes
            .min(MAX_STREAMED_SEGMENT_BYTES);
        let (out_tx, mut out_rx) = futures::channel::mpsc::unbounded::<BashOutputEvent>();
        let run_fut = async {
            let tx = out_tx;
            self.deps.process.run_bash(req, Some(tx)).await
        };
        let drain_fut = async {
            let mut streamed = BoundedStreamAccumulator::new(segment_cap, segment_cap);
            while let Some(ev) = out_rx.next().await {
                streamed.push_chunk(&ev.chunk);
                self.emit(DaemonEvent::BashOutputChunk {
                    session_id: self.session_id.clone(),
                    call_id: call.id.clone(),
                    task_id: None,
                    channel: ev.channel,
                    chunk: ev.chunk,
                });
            }
            streamed.finalize();
            streamed
        };
        let (run_res, streamed) = futures::future::join(run_fut, drain_fut).await;

        let res = match run_res {
            Ok(res) => res,
            Err(err) => {
                return Ok((
                    ToolResult {
                        call_id: call.id.clone(),
                        tool: CoreTool::Bash,
                        output: err.to_string(),
                        is_error: true,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    },
                    false,
                ));
            }
        };

        let fresh_direnv_notice = res
            .direnv_notice
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|notice| {
                let owned = notice.to_owned();
                if self.seen_direnv_notices.insert(owned.clone()) {
                    Some(owned)
                } else {
                    None
                }
            });

        if let Some(task) = res.backgrounded_task {
            let log_path = res.spilled_log_path.or(task.log_path.clone());
            let (bounded_tail, _) =
                truncate_tail_utf8(&res.tail_output, self.config.bash_tail_max_bytes);
            let mut output = format!(
                "Command exceeded wait threshold and was backgrounded as task {} (log: {}). Do NOT poll with `sleep`; end your turn without further tool calls to receive the automatic completion wake-up (or pass a larger `wait_ms` if waiting inline).",
                task.id,
                log_path.as_deref().unwrap_or("none")
            );
            if !bounded_tail.is_empty() {
                output.push_str("\n--- tail ---\n");
                output.push_str(bounded_tail);
            }
            let output = match fresh_direnv_notice {
                Some(notice) => format!("{notice}\n{output}"),
                None => output,
            };
            return Ok((
                ToolResult {
                    call_id: call.id.clone(),
                    tool: CoreTool::Bash,
                    output,
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: log_path,
                    task_id: Some(task.id),
                    image: None,
                },
                res.cancelled,
            ));
        }

        let use_streamed = streamed.total_bytes() > res.tail_output.len();
        let total_output_len = if use_streamed {
            streamed.total_bytes()
        } else {
            res.tail_output.len()
        };
        let exceeded_cap = total_output_len > self.config.bash_tail_max_bytes;
        let was_truncated = res.truncated || exceeded_cap || streamed.dropped_middle();

        let (spilled_log_path, bounded_output, used_head_tail) = if use_streamed
            && streamed.dropped_middle()
        {
            // Never fabricate a truncated head+tail file and advertise it as a "full log"
            // (`BOX-07`, `PR-03`): rely on the runner's untruncated spill file when present, and
            // omit the `full log:` pointer otherwise so callers are never misled.
            let spilled_log_path = res.spilled_log_path;
            let (bounded, used_ht) = streamed
                .format_head_tail(self.config.bash_tail_max_bytes, spilled_log_path.as_deref());
            (spilled_log_path, bounded, used_ht)
        } else {
            let full_output = if use_streamed {
                streamed.into_contiguous()
            } else {
                res.tail_output.clone()
            };

            let spilled_log_path = if was_truncated {
                match res.spilled_log_path {
                    Some(existing) => Some(existing),
                    None => {
                        let safe_session = sanitize_filename_component(self.session_id.as_str());
                        let safe_call = sanitize_filename_component(&call.id);
                        let path = join_posix_path(
                            &self.config.spilled_log_dir,
                            &format!("{safe_session}-{safe_call}.log"),
                        );
                        self.deps
                            .fs
                            .write_bytes(&path, full_output.as_bytes())
                            .await?;
                        if self.config.sandbox_mode == Some(AttachmentMode::RemoteExec) {
                            let mirror_path =
                                format!("/tmp/epsilon-logs/{safe_session}-{safe_call}.log");
                            let _ = self
                                .workspace_fs
                                .write_bytes(&mirror_path, full_output.as_bytes())
                                .await;
                        }
                        Some(path)
                    }
                }
            } else {
                res.spilled_log_path
            };

            let (bounded, _, used_ht) = truncate_head_tail_utf8_inner(
                &full_output,
                self.config.bash_tail_max_bytes,
                spilled_log_path.as_deref(),
            );
            (spilled_log_path, bounded, used_ht)
        };

        let already_has_head_tail_marker = bounded_output.contains(
            "
... [",
        ) && bounded_output.contains(" bytes omitted");

        let base_output = if used_head_tail || already_has_head_tail_marker {
            bounded_output
        } else if let Some(ref spill) = spilled_log_path {
            format!(
                "[output truncated to last {} bytes; full log: {spill}]\n{bounded_output}",
                bounded_output.len()
            )
        } else {
            bounded_output
        };

        let output = match fresh_direnv_notice {
            Some(notice) if base_output.is_empty() => notice,
            Some(notice) => format!(
                "{notice}
{base_output}"
            ),
            None => base_output,
        };

        // Fail closed: any foreground command that was cancelled, exited with a non-zero
        // status, or terminated without an exit code (e.g. killed by a signal) is an error.
        let is_error = res.cancelled || res.exit_code != Some(0);

        Ok((
            ToolResult {
                call_id: call.id.clone(),
                tool: CoreTool::Bash,
                output,
                is_error,
                skipped: false,
                exit_code: res.exit_code,
                spilled_log_path,
                task_id: None,
                image: None,
            },
            res.cancelled,
        ))
    }

    async fn execute_view_image(&self, call: &ToolCall) -> ToolResult {
        let args: ViewImageArgs = match serde_json::from_value(call.arguments.clone()) {
            Ok(parsed) => parsed,
            Err(err) => {
                return ToolResult {
                    call_id: call.id.clone(),
                    tool: CoreTool::ViewImage,
                    output: format!("invalid view_image arguments: {err}"),
                    is_error: true,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                };
            }
        };

        let resolved_path = join_posix_path(&self.config.workspace_path, &args.path);
        let bytes = match self.workspace_fs.read_bytes(&resolved_path).await {
            Ok(b) => b,
            Err(err) => {
                return ToolResult {
                    call_id: call.id.clone(),
                    tool: CoreTool::ViewImage,
                    output: format!("failed to read image '{resolved_path}': {err}"),
                    is_error: true,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                };
            }
        };

        if bytes.is_empty() {
            return ToolResult {
                call_id: call.id.clone(),
                tool: CoreTool::ViewImage,
                output: format!("image '{resolved_path}' is empty"),
                is_error: true,
                skipped: false,
                exit_code: None,
                spilled_log_path: None,
                task_id: None,
                image: None,
            };
        }

        if bytes.len() > self.config.view_image_max_bytes {
            return ToolResult {
                call_id: call.id.clone(),
                tool: CoreTool::ViewImage,
                output: format!(
                    "image '{resolved_path}' size ({} bytes) exceeds maximum allowed ({} bytes)",
                    bytes.len(),
                    self.config.view_image_max_bytes
                ),
                is_error: true,
                skipped: false,
                exit_code: None,
                spilled_log_path: None,
                task_id: None,
                image: None,
            };
        }

        let Some(mime_type) = detect_image_mime(&bytes) else {
            return ToolResult {
                call_id: call.id.clone(),
                tool: CoreTool::ViewImage,
                output: format!(
                    "unsupported or invalid image format for '{resolved_path}' (expected PNG, JPEG, WebP, or GIF magic bytes)"
                ),
                is_error: true,
                skipped: false,
                exit_code: None,
                spilled_log_path: None,
                task_id: None,
                image: None,
            };
        };

        let base64_data = encode_base64(&bytes);
        let attachment = ImageAttachment {
            mime_type: mime_type.to_owned(),
            base64_data,
            path: Some(resolved_path.clone()),
            artifact_sha256: None,
        };

        ToolResult {
            call_id: call.id.clone(),
            tool: CoreTool::ViewImage,
            output: format!(
                "Loaded image '{resolved_path}' ({mime_type}, {} bytes).",
                bytes.len()
            ),
            is_error: false,
            skipped: false,
            exit_code: None,
            spilled_log_path: None,
            task_id: None,
            image: Some(attachment),
        }
    }

    async fn append_queued_input(&mut self, item: QueuedInput) -> CoreResult<SessionEntry> {
        match item {
            QueuedInput::User {
                text,
                mode,
                idempotency_key,
            } => {
                self.append_entry_with_key(
                    EntryKind::UserMessage {
                        text,
                        mode,
                        from: None,
                        delegated_by: None,
                    },
                    idempotency_key,
                )
                .await
            }
            QueuedInput::Notice(notice) => {
                self.append_entry(EntryKind::SystemNotice {
                    kind: notice.kind,
                    source: notice.source,
                    body: notice.body,
                    metadata: notice.metadata,
                })
                .await
            }
        }
    }

    async fn append_cancelled_skipped_results(
        &mut self,
        unstarted: &[ToolCall],
        summary: &mut TurnRunSummary,
    ) -> CoreResult<()> {
        for call in unstarted {
            let skipped_result = ToolResult {
                call_id: call.id.clone(),
                tool: call.tool,
                output: "Skipped due to cancellation".to_owned(),
                is_error: false,
                skipped: true,
                exit_code: None,
                spilled_log_path: None,
                task_id: None,
                image: None,
            };
            self.append_entry(EntryKind::ToolResult(skipped_result.clone()))
                .await?;
            self.emit(DaemonEvent::ToolCompleted {
                session_id: self.session_id.clone(),
                result: skipped_result,
            });
            summary.tool_calls_skipped += 1;
        }
        Ok(())
    }

    async fn append_entry(&mut self, kind: EntryKind) -> CoreResult<SessionEntry> {
        self.append_entry_with_key(kind, None).await
    }

    async fn append_entry_with_key(
        &mut self,
        kind: EntryKind,
        idempotency_key: Option<String>,
    ) -> CoreResult<SessionEntry> {
        let id = EntryId::from(self.deps.rng.next_id("ent"));
        let parent_id = self.tree.head_id().cloned();
        let ts_ms = self.deps.clock.now_ms();
        self.append_entry_with_id_and_key(id, parent_id, ts_ms, kind, idempotency_key)
            .await
    }

    /// Append a `UserMessage` entry carrying a deterministic `idempotency_key` (`#7 §4.2`, `F2-C8`).
    ///
    /// Returns `Ok(None)` without writing to disk if `idempotency_key` is already committed in
    /// `self.tree`. Otherwise appends & fsyncs to `session.jsonl` BEFORE returning `Ok(Some(entry))`.
    pub async fn append_idempotent_user_message(
        &mut self,
        text: impl Into<String>,
        mode: PromptMode,
        idempotency_key: impl Into<String>,
    ) -> CoreResult<Option<SessionEntry>> {
        let key = idempotency_key.into();
        if key.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "idempotency_key must not be empty".to_owned(),
            ));
        }
        if self.tree.contains_idempotency_key(&key) {
            return Ok(None);
        }
        self.check_attached_lease_state().await?;
        let id = EntryId::from(self.deps.rng.next_id("ent"));
        let parent_id = self.tree.head_id().cloned();
        let ts_ms = self.deps.clock.now_ms();
        let entry = SessionEntry {
            id,
            parent_id,
            ts_ms,
            kind: EntryKind::UserMessage {
                text: text.into(),
                mode,
                from: None,
                delegated_by: None,
            },
            idempotency_key: Some(key),
        };
        self.tree.validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.deps
            .fs
            .append_line(&self.config.session_path, &line)
            .await?;
        self.tree.append(entry.clone())?;
        self.emit(DaemonEvent::SessionEntryAppended {
            session_id: self.session_id.clone(),
            entry: entry.clone(),
        });
        Ok(Some(entry))
    }

    /// Append a `SystemNotice` entry carrying a deterministic `idempotency_key` (`F2-C3`, `F2-C8`).
    ///
    /// Returns `Ok(None)` without writing to disk if `idempotency_key` is already committed in
    /// `self.tree`. Otherwise appends & fsyncs to `session.jsonl` BEFORE returning `Ok(Some(entry))`.
    pub async fn append_idempotent_system_notice(
        &mut self,
        kind: epsilon_proto::SystemNoticeKind,
        source: impl Into<String>,
        body: impl Into<String>,
        metadata: BTreeMap<String, String>,
        idempotency_key: impl Into<String>,
    ) -> CoreResult<Option<SessionEntry>> {
        let key = idempotency_key.into();
        if key.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "idempotency_key must not be empty".to_owned(),
            ));
        }
        if self.tree.contains_idempotency_key(&key) {
            return Ok(None);
        }
        self.check_attached_lease_state().await?;
        let id = EntryId::from(self.deps.rng.next_id("ent"));
        let parent_id = self.tree.head_id().cloned();
        let ts_ms = self.deps.clock.now_ms();
        let entry = SessionEntry {
            id,
            parent_id,
            ts_ms,
            kind: EntryKind::SystemNotice {
                kind,
                source: source.into(),
                body: body.into(),
                metadata,
            },
            idempotency_key: Some(key),
        };
        self.tree.validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.deps
            .fs
            .append_line(&self.config.session_path, &line)
            .await?;
        self.tree.append(entry.clone())?;
        self.emit(DaemonEvent::SessionEntryAppended {
            session_id: self.session_id.clone(),
            entry: entry.clone(),
        });
        Ok(Some(entry))
    }

    /// Append a pointer-only `EntryKind::CardRef` directly to `session.jsonl` and `SessionTree`.
    pub async fn append_card_ref(
        &mut self,
        entry_id: Option<EntryId>,
        kind: EntryKind,
    ) -> CoreResult<SessionEntry> {
        if !matches!(kind, EntryKind::CardRef { .. }) {
            return Err(CoreError::InvalidEntry(
                "append_card_ref requires EntryKind::CardRef".to_owned(),
            ));
        }
        let id = entry_id.unwrap_or_else(|| EntryId::from(self.deps.rng.next_id("ent")));
        let parent_id = self.tree.head_id().cloned();
        let ts_ms = self.deps.clock.now_ms();
        self.append_entry_with_id(id, parent_id, ts_ms, kind).await
    }

    /// Drain any `EntryKind::CardRef` pointers queued on `AgentControlHandle` while a tool call
    /// was running and persist them linearly onto the active branch.
    pub async fn flush_pending_card_refs(&mut self) -> CoreResult<()> {
        for (entry_id, kind) in self.control.drain_card_refs() {
            self.append_card_ref(entry_id, kind).await?;
        }
        Ok(())
    }

    async fn append_entry_with_id(
        &mut self,
        id: EntryId,
        parent_id: Option<EntryId>,
        ts_ms: u64,
        kind: EntryKind,
    ) -> CoreResult<SessionEntry> {
        self.append_entry_with_id_and_key(id, parent_id, ts_ms, kind, None)
            .await
    }

    async fn append_entry_with_id_and_key(
        &mut self,
        id: EntryId,
        parent_id: Option<EntryId>,
        ts_ms: u64,
        kind: EntryKind,
        idempotency_key: Option<String>,
    ) -> CoreResult<SessionEntry> {
        self.check_attached_lease_state().await?;
        let entry = SessionEntry {
            id,
            parent_id,
            ts_ms,
            kind,
            idempotency_key,
        };
        // Validate against the tree before writing, then persist to disk, and only commit
        // in-memory state after persistence succeeds so head_id never desyncs from disk.
        self.tree.validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.deps
            .fs
            .append_line(&self.config.session_path, &line)
            .await?;
        self.tree.append(entry.clone())?;
        self.emit(DaemonEvent::SessionEntryAppended {
            session_id: self.session_id.clone(),
            entry: entry.clone(),
        });
        Ok(entry)
    }

    async fn maybe_auto_compact_before_request(&mut self) -> CoreResult<Option<SessionEntry>> {
        let Some(threshold) = self.config.auto_compact_prompt_tokens else {
            return Ok(None);
        };
        let Some(observed) = crate::compaction::last_assistant_prompt_tokens(&self.tree) else {
            return Ok(None);
        };
        if observed < threshold {
            return Ok(None);
        }
        let Some(plan) = crate::compaction::plan_lossless_compaction(
            &self.tree,
            None,
            self.config.auto_compact_keep_recent,
            Some("in-turn auto-compaction"),
            true,
        )?
        else {
            return Ok(None);
        };

        let id = EntryId::from(self.deps.rng.next_id("ent"));
        let parent_id = self.tree.head_id().cloned();
        let ts_ms = self.deps.clock.now_ms();
        let kind = EntryKind::Compaction {
            summary: plan.summary,
            replaces_through_id: plan.replaces_through_id,
        };
        let trial_entry = SessionEntry {
            id: id.clone(),
            parent_id: parent_id.clone(),
            ts_ms,
            kind: kind.clone(),
            idempotency_key: None,
        };
        let mut trial_tree = self.tree.clone();
        trial_tree.append(trial_entry)?;
        let trial_projected = trial_tree.project_context()?;
        if crate::compaction::has_orphaned_tool_result(&trial_projected) {
            return Ok(None);
        }

        self.transition_state(SessionState::Compacting);
        let entry = self
            .append_entry_with_id(id, parent_id, ts_ms, kind)
            .await?;
        Ok(Some(entry))
    }

    fn transition_state(&mut self, next: SessionState) {
        if self.state != next {
            self.state = next;
            self.emit(DaemonEvent::SessionStateChanged {
                session_id: self.session_id.clone(),
                state: next,
            });
        }
    }

    fn emit(&self, event: DaemonEvent) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.unbounded_send(event);
        }
    }
}

fn is_normal_compaction_finish_reason(reason: &str) -> bool {
    matches!(
        reason.to_ascii_uppercase().as_str(),
        "STOP" | "END_TURN" | "COMPLETE" | "COMPLETED"
    )
}

/// Coalesce streaming `ThoughtDelta` while preserving exact `thought_signature` boundaries (`PR-07`).
fn push_thought_delta(
    parts: &mut Vec<AssistantPart>,
    text: String,
    thought_signature: Option<String>,
) {
    if thought_signature.is_none()
        && let Some(AssistantPart::Thought {
            text: prev_text,
            thought_signature: prev_sig,
        }) = parts.last_mut()
        && prev_sig.is_none()
    {
        prev_text.push_str(&text);
        return;
    }
    parts.push(AssistantPart::Thought {
        text,
        thought_signature,
    });
}

/// Coalesce streaming `TextDelta` while preserving exact `thought_signature` boundaries (`PR-07`).
fn push_text_delta(
    parts: &mut Vec<AssistantPart>,
    text: String,
    thought_signature: Option<String>,
) {
    if thought_signature.is_none()
        && let Some(AssistantPart::Text {
            text: prev_text,
            thought_signature: prev_sig,
        }) = parts.last_mut()
        && prev_sig.is_none()
    {
        prev_text.push_str(&text);
        return;
    }
    parts.push(AssistantPart::Text {
        text,
        thought_signature,
    });
}

/// Restrict filename components (e.g. model-supplied `call.id`) to `[A-Za-z0-9_-]`.
fn sanitize_filename_component(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "unknown".to_owned()
    } else {
        sanitized
    }
}

/// Detect supported multimodal image MIME types strictly from magic bytes (`PR-03`).
pub fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes[0..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 6 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Return a UTF-8-safe suffix of `text` of at most `max_bytes`, plus a flag indicating truncation.
pub fn truncate_tail_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    (&text[start..], true)
}

/// Return a UTF-8-safe head+tail truncated view of `text` strictly within `max_bytes`, plus a flag
/// indicating whether truncation occurred.
///
/// When `text.len() > max_bytes` and `max_bytes` can fit a non-empty head (~25%), an inline
/// omission marker (`\n... [<N> bytes omitted; full log: <path>] ...\n` or
/// `\n... [<N> bytes omitted] ...\n`), and a non-empty tail (~75%), returns the combined
/// head+tail string on valid UTF-8 boundaries with `output.len() <= max_bytes`.
/// When `max_bytes` is too small for a meaningful head+marker+tail split, falls back cleanly to
/// [`truncate_tail_utf8`].
pub fn truncate_head_tail_utf8(
    text: &str,
    max_bytes: usize,
    spilled_log_path: Option<&str>,
) -> (String, bool) {
    let (out, truncated, _) = truncate_head_tail_utf8_inner(text, max_bytes, spilled_log_path);
    (out, truncated)
}

fn truncate_head_tail_utf8_inner(
    text: &str,
    max_bytes: usize,
    spilled_log_path: Option<&str>,
) -> (String, bool, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false, false);
    }

    let format_marker = |omitted: usize| -> String {
        match spilled_log_path {
            Some(path) => format!("\n... [{omitted} bytes omitted; full log: {path}] ...\n"),
            None => format!("\n... [{omitted} bytes omitted] ...\n"),
        }
    };

    // Since `omitted < text.len()`, formatting `text.len()` gives an exact upper bound on marker length.
    let max_marker_len = format_marker(text.len()).len();
    if max_bytes <= max_marker_len {
        let (tail, truncated) = truncate_tail_utf8(text, max_bytes);
        return (tail.to_owned(), truncated, false);
    }

    let content_budget = max_bytes - max_marker_len;
    let head_budget = content_budget / 4;
    let tail_budget = content_budget - head_budget;

    let mut head_end = head_budget.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let head_floor = head_end.saturating_sub(head_budget / 4);
    if let Some(rel) = text.as_bytes()[head_floor..head_end]
        .iter()
        .rposition(|&b| b == b'\n')
    {
        let snapped = head_floor + rel;
        if snapped > 0 {
            head_end = snapped;
        }
    }

    let mut tail_start = text.len().saturating_sub(tail_budget).max(head_end);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let at_line_start = tail_start > 0 && text.as_bytes()[tail_start - 1] == b'\n';
    if !at_line_start {
        let tail_snap_limit = tail_start.saturating_add(tail_budget / 4).min(text.len());
        if let Some(rel) = text.as_bytes()[tail_start..tail_snap_limit]
            .iter()
            .position(|&b| b == b'\n')
        {
            let snapped = tail_start + rel + 1;
            if snapped < text.len() {
                tail_start = snapped;
            }
        }
    }

    if head_end == 0 || tail_start >= text.len() || tail_start <= head_end {
        let (tail, truncated) = truncate_tail_utf8(text, max_bytes);
        return (tail.to_owned(), truncated, false);
    }

    let omitted = tail_start - head_end;
    let marker = format_marker(omitted);
    let mut out = String::with_capacity(head_end + marker.len() + (text.len() - tail_start));
    out.push_str(&text[..head_end]);
    out.push_str(&marker);
    out.push_str(&text[tail_start..]);
    debug_assert!(out.len() <= max_bytes);
    (out, true, true)
}

/// Produce a single-line bounded command summary for `TaskCompleted` notices and CLI status output.
///
/// Collapses `\r`, `\n`, `\t`, and runs of whitespace to single spaces, trims outer whitespace,
/// and when over `max_chars` returns `<prefix>... (<total_bytes> bytes total)`.
pub fn truncate_command_summary(cmd: &str, max_chars: usize) -> String {
    let normalized = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.chars().count() <= max_chars {
        return normalized;
    }
    let prefix: String = normalized.chars().take(max_chars).collect();
    format!("{prefix}... ({} bytes total)", cmd.len())
}

/// Format a single background task completion result line, pairing `task.id` with exact
/// `finished_at_ms=<ms>` when supplied (and omitting `finished_at_ms` when `None`).
pub fn format_task_exit_line(task: &TaskInfo, command_summary: &str) -> String {
    let finished_part = match task.finished_at_ms {
        Some(ms) => format!(" finished_at_ms={ms}"),
        None => String::new(),
    };
    if task.state == TaskState::Killed {
        format!(
            "Background task {}{} (`{}`) was cancelled externally (state {:?}). Log: {}",
            task.id,
            finished_part,
            command_summary,
            task.state,
            task.log_path.as_deref().unwrap_or("none")
        )
    } else {
        format!(
            "Background task {}{} (`{}`) finished with state {:?}. Log: {}",
            task.id,
            finished_part,
            command_summary,
            task.state,
            task.log_path.as_deref().unwrap_or("none")
        )
    }
}

fn format_task_exit_notice(task: &TaskInfo) -> (String, BTreeMap<String, String>) {
    let command_summary =
        truncate_command_summary(&task.command, DEFAULT_COMMAND_SUMMARY_MAX_CHARS);
    let mut metadata = BTreeMap::new();
    metadata.insert("task_id".to_owned(), task.id.as_str().to_owned());
    metadata.insert("command".to_owned(), command_summary.clone());
    if let Some(finished_at_ms) = task.finished_at_ms {
        metadata.insert("finished_at_ms".to_owned(), finished_at_ms.to_string());
    }
    if let Some(log_path) = &task.log_path {
        metadata.insert("log_path".to_owned(), log_path.clone());
    }
    if task.state == TaskState::Killed {
        metadata.insert("task_state".to_owned(), "killed".to_owned());
        metadata.insert("cancelled_externally".to_owned(), "true".to_owned());
    }
    let line = format_task_exit_line(task, &command_summary);
    let body = format!(
        "Queued task completion result (only this task ID, not other running tasks):\n{line}"
    );
    (body, metadata)
}

/// Upper bound on each head/tail segment buffered in memory while draining live foreground
/// `bash` output chunks (`S0.2`), preventing noisy subprocesses from OOMing the daemon while
/// `OsProcessRunner` spills the full lossless log to disk.
const MAX_STREAMED_SEGMENT_BYTES: usize = 256 * 1024;

/// Memory-bounded head+tail accumulator for live foreground `bash` chunks.
///
/// Guarantees total in-memory bytes stay strictly `O(head_cap + tail_cap)` regardless of how
/// many megabytes a subprocess streams, while preserving exact lossless output when small and
/// exact head + omitted byte count + tail when truncated.
struct BoundedStreamAccumulator {
    head_cap: usize,
    tail_cap: usize,
    head: String,
    head_complete: bool,
    tail: String,
    total_bytes: usize,
    dropped_middle: bool,
}

impl BoundedStreamAccumulator {
    fn new(head_cap: usize, tail_cap: usize) -> Self {
        Self {
            head_cap,
            tail_cap,
            head: String::new(),
            head_complete: head_cap == 0,
            tail: String::new(),
            total_bytes: 0,
            dropped_middle: false,
        }
    }

    fn push_chunk(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());

        if !self.head_complete {
            let remaining = self.head_cap.saturating_sub(self.head.len());
            if chunk.len() <= remaining {
                self.head.push_str(chunk);
                if self.head.len() == self.head_cap {
                    self.head_complete = true;
                }
                return;
            }
            let mut split = remaining;
            while split > 0 && !chunk.is_char_boundary(split) {
                split -= 1;
            }
            self.head.push_str(&chunk[..split]);
            self.head_complete = true;
            self.push_tail(&chunk[split..]);
            return;
        }

        self.push_tail(chunk);
    }

    fn push_tail(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if self.tail_cap == 0 {
            self.dropped_middle = true;
            return;
        }
        if s.len() >= self.tail_cap {
            if !self.tail.is_empty() || s.len() > self.tail_cap {
                self.dropped_middle = true;
            }
            let (suffix, _) = truncate_tail_utf8(s, self.tail_cap);
            self.tail.clear();
            self.tail.push_str(suffix);
            return;
        }
        self.tail.push_str(s);
        if self.tail.len() > self.tail_cap {
            self.dropped_middle = true;
            if self.tail.len() > self.tail_cap.saturating_mul(2) {
                self.compact_tail();
            }
        }
    }

    fn compact_tail(&mut self) {
        if self.tail.len() > self.tail_cap {
            let mut start = self.tail.len() - self.tail_cap;
            while start < self.tail.len() && !self.tail.is_char_boundary(start) {
                start += 1;
            }
            self.tail.drain(..start);
        }
    }

    fn finalize(&mut self) {
        self.compact_tail();
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(test)]
    fn buffered_bytes(&self) -> usize {
        self.head.len().saturating_add(self.tail.len())
    }

    fn dropped_middle(&self) -> bool {
        self.dropped_middle
    }

    fn into_contiguous(mut self) -> String {
        self.head.push_str(&self.tail);
        self.head
    }

    fn format_head_tail(&self, max_bytes: usize, spilled_log_path: Option<&str>) -> (String, bool) {
        let format_marker = |omitted: usize| -> String {
            match spilled_log_path {
                Some(path) => format!("\n... [{omitted} bytes omitted; full log: {path}] ...\n"),
                None => format!("\n... [{omitted} bytes omitted] ...\n"),
            }
        };

        let max_marker_len = format_marker(self.total_bytes).len();
        if max_bytes <= max_marker_len {
            let (tail, _) = truncate_tail_utf8(&self.tail, max_bytes);
            return (tail.to_owned(), false);
        }

        let content_budget = max_bytes - max_marker_len;
        let head_budget = content_budget / 4;
        let tail_budget = content_budget - head_budget;

        let mut head_end = head_budget.min(self.head.len());
        while head_end > 0 && !self.head.is_char_boundary(head_end) {
            head_end -= 1;
        }

        let (tail_slice, _) = truncate_tail_utf8(&self.tail, tail_budget);

        if head_end == 0 || tail_slice.is_empty() {
            let (tail, _) = truncate_tail_utf8(&self.tail, max_bytes);
            return (tail.to_owned(), false);
        }

        let omitted = self
            .total_bytes
            .saturating_sub(head_end)
            .saturating_sub(tail_slice.len());
        let marker = format_marker(omitted);
        let mut out = String::with_capacity(head_end + marker.len() + tail_slice.len());
        out.push_str(&self.head[..head_end]);
        out.push_str(&marker);
        out.push_str(tail_slice);
        debug_assert!(out.len() <= max_bytes);
        (out, true)
    }
}

/// Result of loading an append-only session JSONL log with trailing-line quarantine
/// (`PR-08`, ADR 0021).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonlLoadReport {
    pub tree: SessionTree,
    /// Quarantined incomplete trailing partial JSONL line (strictly an unterminated final line
    /// that failed JSON parsing at EOF). `None` for clean logs.
    pub quarantined_tail: Option<String>,
    /// Set to `true` whenever a torn trailing partial line was quarantined so the caller triggers
    /// peer anti-entropy resync (`ADR 0021`).
    pub needs_peer_resync: bool,
}

/// Parse an append-only session JSONL log while quarantining ONLY an incomplete trailing partial
/// line (no terminating `\n` and incomplete JSON at EOF) and setting `needs_peer_resync = true`
/// (`PR-08`, ADR 0021).
///
/// Any interior malformed line, any newline-terminated malformed line, or any line violating
/// `SessionTree` structural invariants fails closed with [`CoreError::CorruptSessionLog`].
pub fn parse_jsonl_with_tail_quarantine(raw: &str) -> CoreResult<JsonlLoadReport> {
    parse_jsonl_bytes_with_tail_quarantine(raw.as_bytes())
}

/// Byte-level variant of [`parse_jsonl_with_tail_quarantine`] that also safely quarantines a torn
/// mid-codepoint UTF-8 fragment at EOF while failing closed on invalid UTF-8 on any interior or
/// newline-terminated line (`PR-08`, ADR 0021).
pub fn parse_jsonl_bytes_with_tail_quarantine(raw: &[u8]) -> CoreResult<JsonlLoadReport> {
    let mut tree = SessionTree::new();
    if raw.is_empty() {
        return Ok(JsonlLoadReport {
            tree,
            quarantined_tail: None,
            needs_peer_resync: false,
        });
    }

    let ends_with_newline = raw.ends_with(b"\n");
    let segments: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    let last_idx = segments.len().saturating_sub(1);

    for (idx, segment_bytes) in segments.iter().enumerate() {
        let line_no = idx + 1;
        let is_unterminated_tail = !ends_with_newline && idx == last_idx;
        let segment = match std::str::from_utf8(segment_bytes) {
            Ok(s) => s,
            Err(err) => {
                if is_unterminated_tail {
                    return Ok(JsonlLoadReport {
                        tree,
                        quarantined_tail: Some(String::from_utf8_lossy(segment_bytes).into_owned()),
                        needs_peer_resync: true,
                    });
                }
                return Err(CoreError::CorruptSessionLog {
                    line: line_no,
                    message: format!("invalid UTF-8 on line {line_no}: {err}"),
                });
            }
        };
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }

        match SessionTree::parse_jsonl_line(trimmed) {
            Ok(parsed) => {
                tree.apply_parsed_jsonl_line(parsed).map_err(|err| {
                    CoreError::CorruptSessionLog {
                        line: line_no,
                        message: err.to_string(),
                    }
                })?;
            }
            Err(err) => {
                if is_unterminated_tail {
                    return Ok(JsonlLoadReport {
                        tree,
                        quarantined_tail: Some(segment.to_owned()),
                        needs_peer_resync: true,
                    });
                }
                return Err(CoreError::CorruptSessionLog {
                    line: line_no,
                    message: err.to_string(),
                });
            }
        }
    }

    Ok(JsonlLoadReport {
        tree,
        quarantined_tail: None,
        needs_peer_resync: false,
    })
}

/// Deterministically synthesize interrupted `ToolResult` crash-repair entries (`is_error: true`)
/// for any trailing unmatched `FunctionCall` / `ToolCall` at the tip of `entries` (`ADR 0021`,
/// `PR-01`, `PR-02`).
///
/// Chaining these entries onto `entries.last()` repairs mid-tool crashes durably on session
/// reload so provider APIs never reject subsequent turns with HTTP 400 tool-pairing errors.
/// Returns an empty `Vec` when all trailing tool calls already have matching `ToolResult`s or
/// when a subsequent non-tool entry already closed the turn.
pub fn repair_unmatched_tool_calls(
    entries: &[SessionEntry],
    clock_ms: u64,
    mut next_id: impl FnMut() -> EntryId,
) -> Vec<SessionEntry> {
    let mut pending_calls: Vec<ToolCall> = Vec::new();

    for entry in entries {
        match &entry.kind {
            EntryKind::SessionMeta(_) | EntryKind::ModelChange { .. } => {}
            EntryKind::AssistantTurn { parts, .. } => {
                pending_calls.clear();
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        pending_calls.push(call.clone());
                    }
                }
            }
            EntryKind::ToolCall(call) => {
                pending_calls.push(call.clone());
            }
            EntryKind::ToolResult(result) => {
                if let Some(pos) = pending_calls.iter().position(|c| c.id == result.call_id) {
                    pending_calls.remove(pos);
                }
            }
            EntryKind::UserMessage { .. }
            | EntryKind::SystemNotice { .. }
            | EntryKind::Compaction { .. }
            | EntryKind::BranchSummary { .. }
            | EntryKind::Cancelled { .. } => {
                pending_calls.clear();
            }
            EntryKind::CardRef { .. } => {
                // Pointer-only artifact card anchor does not reset pending tool calls.
            }
        }
    }

    if pending_calls.is_empty() {
        return Vec::new();
    }

    let mut parent_id = entries.last().map(|e| e.id.clone());
    let mut repairs = Vec::with_capacity(pending_calls.len());
    for call in pending_calls {
        let id = next_id();
        repairs.push(SessionEntry {
            id: id.clone(),
            parent_id,
            ts_ms: clock_ms,
            kind: EntryKind::ToolResult(synthetic_interrupted_tool_result(&call)),
            idempotency_key: None,
        });
        parent_id = Some(id);
    }
    repairs
}

/// Enforce monotonic [`ActiveWriterLease`] guardrails against a `ProcessRunner` (`ADR 0021`, `PR-08`).
///
/// - `Active`: returns `Ok(decision)`.
/// - `SyncPendingHold`: fails closed refusing to start or commit without cancelling foreground work.
/// - `PreExpiryKillpg` / `Expired`: immediately invokes `process.cancel_foreground(session_id)`
///   (foreground `killpg`), flags cancellation on `control` if provided, and fails closed.
pub async fn enforce_active_writer_lease(
    lease: &mut ActiveWriterLease,
    now_mono_ms: u64,
    session_id: &SessionId,
    process: &dyn ProcessRunner,
    control: Option<&AgentControlHandle>,
) -> CoreResult<LeaseGuardDecision> {
    let decision = lease.observe_clock(now_mono_ms);
    match decision {
        LeaseGuardDecision::Active { .. } => Ok(decision),
        LeaseGuardDecision::SyncPendingHold => Err(CoreError::InvalidState(
            "active-writer lease is in post-boot SyncPending hold; refusing to start or commit until anti-entropy completes"
                .to_owned(),
        )),
        LeaseGuardDecision::PreExpiryKillpg { remaining_ms } => {
            let _ = process.cancel_foreground(session_id).await?;
            if let Some(ctrl) = control {
                ctrl.request_cancel(Some(format!(
                    "pre-expiry active-writer lease killpg ({remaining_ms}ms remaining)"
                )));
            }
            Err(CoreError::InvalidState(format!(
                "active-writer lease within pre-expiry killpg margin ({remaining_ms}ms remaining); foreground process group cancelled"
            )))
        }
        LeaseGuardDecision::Expired { sleep_gap_detected } => {
            let _ = process.cancel_foreground(session_id).await?;
            if let Some(ctrl) = control {
                ctrl.request_cancel(Some(format!(
                    "active-writer lease expired (sleep_gap_detected={sleep_gap_detected})"
                )));
            }
            Err(CoreError::InvalidState(format!(
                "active-writer lease at epoch {} expired (sleep_gap_detected={sleep_gap_detected}); foreground process group cancelled",
                lease.epoch()
            )))
        }
    }
}

const INTERRUPTED_TOOL_OUTPUT: &str =
    "Tool execution interrupted before a result was recorded (session crashed or restarted).";

fn synthetic_interrupted_tool_result(call: &ToolCall) -> ToolResult {
    ToolResult {
        call_id: call.id.clone(),
        tool: call.tool,
        output: INTERRUPTED_TOOL_OUTPUT.to_owned(),
        is_error: true,
        skipped: false,
        exit_code: None,
        spilled_log_path: None,
        task_id: None,
        image: None,
    }
}

fn project_assistant_part(part: &AssistantPart, preserve_signature: bool) -> Option<ModelPart> {
    if preserve_signature {
        return Some(ModelPart::from(part));
    }
    match part {
        AssistantPart::Text {
            text,
            thought_signature,
        } => {
            if text.is_empty() && thought_signature.is_some() {
                None
            } else {
                Some(ModelPart::Text {
                    text: text.clone(),
                    thought_signature: None,
                })
            }
        }
        AssistantPart::Thought {
            text,
            thought_signature,
        } => {
            if text.is_empty() && thought_signature.is_some() {
                None
            } else {
                Some(ModelPart::Thought {
                    text: text.clone(),
                    thought_signature: None,
                })
            }
        }
        AssistantPart::ToolCall(call) => {
            let mut stripped = call.clone();
            stripped.thought_signature = None;
            Some(ModelPart::FunctionCall(stripped))
        }
        AssistantPart::ExecutableCode { language, code, .. } => Some(ModelPart::ExecutableCode {
            language: language.clone(),
            code: code.clone(),
            thought_signature: None,
        }),
        AssistantPart::CodeExecutionResult {
            outcome, output, ..
        } => Some(ModelPart::CodeExecutionResult {
            outcome: outcome.clone(),
            output: output.clone(),
            thought_signature: None,
        }),
    }
}

fn project_session_entries(
    projected: &[&SessionEntry],
    entry_providers: &BTreeMap<EntryId, ModelProvider>,
    target_provider: ModelProvider,
) -> Vec<ModelMessage> {
    let mut contents: Vec<ModelMessage> = Vec::new();
    let mut pending_calls: Vec<ToolCall> = Vec::new();
    let mut pending_tool_parts: Vec<ModelPart> = Vec::new();

    let flush_tool_parts = |pending_calls: &mut Vec<ToolCall>,
                            pending_parts: &mut Vec<ModelPart>,
                            contents: &mut Vec<ModelMessage>| {
        for call in pending_calls.drain(..) {
            pending_parts.push(ModelPart::FunctionResponse(
                synthetic_interrupted_tool_result(&call),
            ));
        }
        if !pending_parts.is_empty() {
            contents.push(ModelMessage {
                role: ModelMessageRole::Tool,
                parts: std::mem::take(pending_parts),
            });
        }
    };

    for entry in projected {
        match &entry.kind {
            EntryKind::SessionMeta(_) | EntryKind::ModelChange { .. } => {}
            EntryKind::ToolResult(result) => {
                if let Some(pos) = pending_calls.iter().position(|c| c.id == result.call_id) {
                    pending_calls.remove(pos);
                }
                pending_tool_parts.push(ModelPart::FunctionResponse(result.clone()));
                if let Some(image) = &result.image {
                    pending_tool_parts.push(ModelPart::InlineImage(image.clone()));
                }
            }
            EntryKind::Compaction { summary, .. } => {
                flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                contents.push(ModelMessage {
                    role: ModelMessageRole::User,
                    parts: vec![ModelPart::Text {
                        text: format!("[Compaction Summary]\n{summary}"),
                        thought_signature: None,
                    }],
                });
            }
            EntryKind::BranchSummary { summary, .. } => {
                flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                contents.push(ModelMessage {
                    role: ModelMessageRole::User,
                    parts: vec![ModelPart::Text {
                        text: format!("[Branch Summary]\n{summary}"),
                        thought_signature: None,
                    }],
                });
            }
            EntryKind::UserMessage { text, .. } => {
                flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                contents.push(ModelMessage {
                    role: ModelMessageRole::User,
                    parts: vec![ModelPart::Text {
                        text: text.clone(),
                        thought_signature: None,
                    }],
                });
            }
            EntryKind::SystemNotice {
                kind, source, body, ..
            } => {
                flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                contents.push(ModelMessage {
                    role: ModelMessageRole::User,
                    parts: vec![ModelPart::Text {
                        text: format!("[System Notice ({kind:?}) from {source}]\n{body}"),
                        thought_signature: None,
                    }],
                });
            }
            EntryKind::AssistantTurn { parts, .. } => {
                flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                let preserve_signature = entry_providers
                    .get(&entry.id)
                    .copied()
                    .unwrap_or(target_provider)
                    == target_provider;
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        pending_calls.push(call.clone());
                    }
                }
                let projected_parts: Vec<ModelPart> = parts
                    .iter()
                    .filter_map(|part| project_assistant_part(part, preserve_signature))
                    .collect();
                if !projected_parts.is_empty() || parts.is_empty() {
                    contents.push(ModelMessage {
                        role: ModelMessageRole::Model,
                        parts: projected_parts,
                    });
                }
            }
            EntryKind::ToolCall(call) => {
                if !pending_tool_parts.is_empty() {
                    flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                }
                let preserve_signature = entry_providers
                    .get(&entry.id)
                    .copied()
                    .unwrap_or(target_provider)
                    == target_provider;
                pending_calls.push(call.clone());
                let mut projected_call = call.clone();
                if !preserve_signature {
                    projected_call.thought_signature = None;
                }
                contents.push(ModelMessage {
                    role: ModelMessageRole::Model,
                    parts: vec![ModelPart::FunctionCall(projected_call)],
                });
            }
            EntryKind::Cancelled { reason } => {
                flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                let detail = reason.as_deref().unwrap_or("cancelled by user");
                contents.push(ModelMessage {
                    role: ModelMessageRole::User,
                    parts: vec![ModelPart::Text {
                        text: format!("[Cancelled: {detail}]"),
                        thought_signature: None,
                    }],
                });
            }
            EntryKind::CardRef { .. } => {
                // Pointer-only UI/session anchor; omitted from raw LLM prompt replay
                // because the model already saw `epsilon show`'s stdout in `ToolResult`.
            }
        }
    }
    flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);

    contents
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_head_tail_utf8_within_budget_is_unchanged() {
        let text = "hello world";
        let (out, truncated) = truncate_head_tail_utf8(text, text.len(), Some("/tmp/full.log"));
        assert!(!truncated);
        assert_eq!(out, text);

        let (out2, truncated2) = truncate_head_tail_utf8(text, 1024, None);
        assert!(!truncated2);
        assert_eq!(out2, text);
    }

    #[test]
    fn truncate_head_tail_utf8_ascii_preserves_head_marker_tail_within_exact_bound() {
        let text = format!("HEAD_START_{}_TAIL_FINISH", "m".repeat(500));
        let log_path = "/state/logs/sess-call.log";
        let max_bytes = 200;

        let (out, truncated) = truncate_head_tail_utf8(&text, max_bytes, Some(log_path));
        assert!(truncated);
        assert!(
            out.len() <= max_bytes,
            "output length {} exceeded max_bytes {max_bytes}",
            out.len()
        );
        assert!(
            out.starts_with("HEAD_START_"),
            "expected head prefix: {out}"
        );
        assert!(out.ends_with("_TAIL_FINISH"), "expected tail suffix: {out}");
        assert!(
            out.contains(&format!("bytes omitted; full log: {log_path}] ...")),
            "expected inline omission marker with log path: {out}"
        );

        // Verify omitted byte count matches exact dropped bytes: head + omitted + tail == text.len().
        let marker_start = out.find("\n... [").expect("marker start");
        let omitted_end = out[marker_start + 6..]
            .find(" bytes omitted")
            .expect("omitted end");
        let omitted: usize = out[marker_start + 6..marker_start + 6 + omitted_end]
            .parse()
            .expect("parse omitted count");
        let marker_end = out.find("] ...\n").expect("marker end") + "] ...\n".len();
        let kept_head = marker_start;
        let kept_tail = out.len() - marker_end;
        assert_eq!(kept_head + omitted + kept_tail, text.len());

        // Without log path, marker omits full-log suffix and remains strictly bounded.
        let (out_no_path, truncated_no_path) = truncate_head_tail_utf8(&text, 120, None);
        assert!(truncated_no_path);
        assert!(out_no_path.len() <= 120);
        assert!(out_no_path.starts_with("HEAD_START_"));
        assert!(out_no_path.ends_with("_TAIL_FINISH"));
        assert!(out_no_path.contains("bytes omitted] ..."));
    }

    #[test]
    fn truncate_head_tail_utf8_respects_multibyte_boundaries_across_all_budgets() {
        // Mix 2-byte ('é'), 3-byte ('中'), and 4-byte ('🦀') UTF-8 characters across boundaries.
        let text = format!(
            "🦀é中{}{}{}中é🦀",
            "🦀".repeat(25),
            "中".repeat(40),
            "é".repeat(50)
        );
        for max_bytes in 0..=text.len() + 8 {
            let (out, truncated) = truncate_head_tail_utf8(&text, max_bytes, Some("/tmp/u.log"));
            assert_eq!(truncated, text.len() > max_bytes, "max_bytes={max_bytes}");
            assert!(
                out.len() <= max_bytes,
                "max_bytes={max_bytes}, out.len()={}",
                out.len()
            );
            assert!(std::str::from_utf8(out.as_bytes()).is_ok());

            let (out_plain, truncated_plain) = truncate_head_tail_utf8(&text, max_bytes, None);
            assert_eq!(
                truncated_plain,
                text.len() > max_bytes,
                "plain max_bytes={max_bytes}"
            );
            assert!(
                out_plain.len() <= max_bytes,
                "plain max_bytes={max_bytes}, out.len()={}",
                out_plain.len()
            );
        }

        // With sufficient budget, head starts with leading multi-byte prefix and tail ends with suffix.
        let (out, truncated) = truncate_head_tail_utf8(&text, 140, Some("/tmp/u.log"));
        assert!(truncated);
        assert!(out.len() <= 140);
        assert!(out.starts_with("🦀é中"));
        assert!(out.ends_with("中é🦀"));
        assert!(out.contains("bytes omitted; full log: /tmp/u.log] ..."));
    }

    #[test]
    fn truncate_head_tail_utf8_small_budget_falls_back_to_pure_tail() {
        let text = "HEADER-0123456789abcdefghijklmnopqrstuvwxyz-TAIL";
        for max_bytes in [0usize, 1, 8, 16, 32] {
            let (out, truncated) =
                truncate_head_tail_utf8(text, max_bytes, Some("/state/spilled/long-path.log"));
            let (expected_tail, expected_trunc) = truncate_tail_utf8(text, max_bytes);
            assert_eq!(truncated, expected_trunc, "max_bytes={max_bytes}");
            assert_eq!(out, expected_tail, "max_bytes={max_bytes}");
            assert!(out.len() <= max_bytes);
        }

        // Leading 4-byte char where head_budget < 4 falls back cleanly to pure tail (no empty head).
        let emoji_text = "🦀".repeat(30); // 120 bytes
        let (out, truncated) = truncate_head_tail_utf8(&emoji_text, 40, None);
        let (expected_tail, _) = truncate_tail_utf8(&emoji_text, 40);
        assert!(truncated);
        assert_eq!(out, expected_tail);
        assert_eq!(out.len(), 40);
    }

    #[test]
    fn default_turn_limit_and_soft_budget_threshold_are_exact_and_overflow_safe() {
        assert_eq!(DEFAULT_MAX_TURN_ITERATIONS, 128);
        assert_eq!(soft_budget_warning_threshold(0), None);
        assert_eq!(soft_budget_warning_threshold(4), None);
        assert_eq!(soft_budget_warning_threshold(5), Some(4));
        assert_eq!(soft_budget_warning_threshold(10), Some(8));
        assert_eq!(soft_budget_warning_threshold(64), Some(51));
        assert_eq!(
            soft_budget_warning_threshold(DEFAULT_MAX_TURN_ITERATIONS),
            Some(102)
        );
        // Overflow-safe even at `usize::MAX`.
        let max_threshold = soft_budget_warning_threshold(usize::MAX).expect("threshold");
        assert!(max_threshold < usize::MAX);
    }

    struct StubClock;
    impl Clock for StubClock {
        fn now_ms(&self) -> u64 {
            1_000
        }
    }

    struct StubRng(std::sync::atomic::AtomicU64);
    impl RngSource for StubRng {
        fn next_u64(&self) -> u64 {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct StubFs(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

    #[async_trait::async_trait]
    impl WorkspaceFs for StubFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::NotFound(path.to_owned()))
        }
        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
        }
        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.0
                .lock()
                .unwrap()
                .insert(path.to_owned(), data.to_vec());
            Ok(())
        }
        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.0.lock().unwrap();
            let entry = guard.entry(path.to_owned()).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }
        async fn exists(&self, path: &str) -> CoreResult<bool> {
            Ok(self.0.lock().unwrap().contains_key(path))
        }
        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }
        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
    }

    struct StubProcess;
    #[async_trait::async_trait]
    impl ProcessRunner for StubProcess {
        async fn run_bash(
            &self,
            _req: crate::seams::BashRunRequest,
            _events: Option<futures::channel::mpsc::UnboundedSender<crate::seams::BashOutputEvent>>,
        ) -> CoreResult<crate::seams::BashRunResult> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn spawn_background(
            &self,
            _req: crate::seams::BashRunRequest,
        ) -> CoreResult<epsilon_proto::TaskInfo> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn task_status(
            &self,
            _task_id: &epsilon_proto::TaskId,
        ) -> CoreResult<epsilon_proto::TaskInfo> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn send_input(
            &self,
            _task_id: &epsilon_proto::TaskId,
            _input: &str,
        ) -> CoreResult<()> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn kill_task(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<()> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
    }

    struct StubModel;
    #[async_trait::async_trait]
    impl ModelClient for StubModel {
        async fn stream_turn(
            &self,
            _req: ModelRequest,
        ) -> CoreResult<crate::seams::ModelEventStream> {
            Err(CoreError::Model("stub model".to_owned()))
        }
    }

    fn make_session_meta_entry(id: &str) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: None,
            ts_ms: 1,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-crash-test"),
                project_key: "proj".to_owned(),
                workspace_path: "/work".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-3.1-pro-preview"),
                created_at_ms: 1,
                head_id: None,
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        }
    }

    fn make_bash_call(id: &str, cmd: &str) -> ToolCall {
        ToolCall {
            id: id.to_owned(),
            tool: CoreTool::Bash,
            arguments: serde_json::json!({ "command": cmd }),
            thought_signature: None,
        }
    }

    fn make_bash_result(id: &str, output: &str) -> ToolResult {
        ToolResult {
            call_id: id.to_owned(),
            tool: CoreTool::Bash,
            output: output.to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        }
    }

    fn load_loop_from_entries(entries: Vec<SessionEntry>) -> AgentLoop {
        let mut tree = SessionTree::new();
        for e in entries {
            tree.append(e).expect("append test entry");
        }
        let jsonl = tree.to_jsonl().expect("serialize jsonl");
        let fs = Arc::new(StubFs::default());
        let session_path = "/state/sessions/crash.jsonl";
        futures::executor::block_on(fs.write_bytes(session_path, jsonl.as_bytes()))
            .expect("seed jsonl");
        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs,
            process: Arc::new(StubProcess),
            model: Arc::new(StubModel),
        };
        let config =
            AgentLoopConfig::new(session_path, "/work", "/state/logs", "/state/daemon.sock");
        futures::executor::block_on(AgentLoop::load(deps, config)).expect("load crashed session")
    }

    #[test]
    fn project_model_request_synthesizes_interrupted_tool_results_for_trailing_crash() {
        let c1 = make_bash_call("call_1", "cargo test");
        let c2 = make_bash_call("call_2", "git status");
        let agent = load_loop_from_entries(vec![
            make_session_meta_entry("e0"),
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "run checks".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 3,
                kind: EntryKind::AssistantTurn {
                    parts: vec![
                        AssistantPart::Text {
                            text: "Running commands".to_owned(),
                            thought_signature: None,
                        },
                        AssistantPart::ToolCall(c1.clone()),
                        AssistantPart::ToolCall(c2.clone()),
                    ],
                    usage: None,
                    finish_reason: None,
                },
                idempotency_key: None,
            },
        ]);

        let req = agent.project_model_request().expect("project");
        assert_eq!(req.contents.len(), 3);
        assert_eq!(req.contents[0].role, ModelMessageRole::User);
        assert_eq!(req.contents[1].role, ModelMessageRole::Model);
        assert_eq!(req.contents[2].role, ModelMessageRole::Tool);
        assert_eq!(req.contents[2].parts.len(), 2);

        match &req.contents[2].parts[0] {
            ModelPart::FunctionResponse(res) => {
                assert_eq!(res.call_id, "call_1");
                assert_eq!(res.tool, CoreTool::Bash);
                assert!(res.is_error);
                assert!(!res.skipped);
                assert_eq!(res.output, INTERRUPTED_TOOL_OUTPUT);
            }
            other => panic!("expected synthetic FunctionResponse, got {other:?}"),
        }
        match &req.contents[2].parts[1] {
            ModelPart::FunctionResponse(res) => {
                assert_eq!(res.call_id, "call_2");
                assert_eq!(res.tool, CoreTool::Bash);
                assert!(res.is_error);
                assert!(!res.skipped);
                assert_eq!(res.output, INTERRUPTED_TOOL_OUTPUT);
            }
            other => panic!("expected synthetic FunctionResponse, got {other:?}"),
        }
    }

    #[test]
    fn project_model_request_fills_partial_mid_history_crash_before_next_user_turn() {
        let c1 = make_bash_call("call_1", "echo ok");
        let c2 = make_bash_call("call_2", "sleep 999");
        let r1 = make_bash_result("call_1", "ok\n");
        let agent = load_loop_from_entries(vec![
            make_session_meta_entry("e0"),
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "first".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 3,
                kind: EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::ToolCall(c1), AssistantPart::ToolCall(c2)],
                    usage: None,
                    finish_reason: None,
                },
                idempotency_key: None,
            },
            // c1 finished and persisted, then process crashed before c2 wrote a result.
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e2")),
                ts_ms: 4,
                kind: EntryKind::ToolResult(r1.clone()),
                idempotency_key: None,
            },
            // After reload, user sends a follow-up message.
            SessionEntry {
                id: EntryId::from("e4"),
                parent_id: Some(EntryId::from("e3")),
                ts_ms: 5,
                kind: EntryKind::UserMessage {
                    text: "continue".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
        ]);

        let req = agent.project_model_request().expect("project");
        assert_eq!(req.contents.len(), 4);
        assert_eq!(req.contents[0].role, ModelMessageRole::User);
        assert_eq!(req.contents[1].role, ModelMessageRole::Model);
        assert_eq!(req.contents[2].role, ModelMessageRole::Tool);
        assert_eq!(req.contents[3].role, ModelMessageRole::User);

        // Real result for call_1 is preserved verbatim; synthetic interrupted result closes call_2.
        assert_eq!(req.contents[2].parts.len(), 2);
        assert_eq!(req.contents[2].parts[0], ModelPart::FunctionResponse(r1));
        match &req.contents[2].parts[1] {
            ModelPart::FunctionResponse(res) => {
                assert_eq!(res.call_id, "call_2");
                assert!(res.is_error);
                assert!(!res.skipped);
                assert_eq!(res.output, INTERRUPTED_TOOL_OUTPUT);
            }
            other => panic!("expected synthetic FunctionResponse, got {other:?}"),
        }
    }

    #[test]
    fn project_model_request_leaves_normal_matched_histories_and_legacy_tool_calls_untouched() {
        let c1 = make_bash_call("call_a", "echo a");
        let c2 = make_bash_call("call_b", "echo b");
        let r1 = make_bash_result("call_a", "a\n");
        let r2 = make_bash_result("call_b", "b\n");

        // 1. Standard matched AssistantTurn history must remain byte-for-byte unchanged.
        let matched = load_loop_from_entries(vec![
            make_session_meta_entry("e0"),
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "hi".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 3,
                kind: EntryKind::AssistantTurn {
                    parts: vec![
                        AssistantPart::ToolCall(c1.clone()),
                        AssistantPart::ToolCall(c2.clone()),
                    ],
                    usage: None,
                    finish_reason: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e2")),
                ts_ms: 4,
                kind: EntryKind::ToolResult(r1.clone()),
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e4"),
                parent_id: Some(EntryId::from("e3")),
                ts_ms: 5,
                kind: EntryKind::ToolResult(r2.clone()),
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e5"),
                parent_id: Some(EntryId::from("e4")),
                ts_ms: 6,
                kind: EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::Text {
                        text: "done".to_owned(),
                        thought_signature: None,
                    }],
                    usage: None,
                    finish_reason: None,
                },
                idempotency_key: None,
            },
        ]);
        let req = matched.project_model_request().expect("project matched");
        assert_eq!(req.contents.len(), 4);
        assert_eq!(req.contents[2].role, ModelMessageRole::Tool);
        assert_eq!(
            req.contents[2].parts,
            vec![
                ModelPart::FunctionResponse(r1),
                ModelPart::FunctionResponse(r2),
            ]
        );

        // 2. Standalone trailing EntryKind::ToolCall also receives a synthetic interrupted response.
        let standalone = load_loop_from_entries(vec![
            make_session_meta_entry("e0"),
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::ToolCall(c1),
                idempotency_key: None,
            },
        ]);
        let standalone_req = standalone
            .project_model_request()
            .expect("project standalone");
        assert_eq!(standalone_req.contents.len(), 2);
        assert_eq!(standalone_req.contents[0].role, ModelMessageRole::Model);
        assert_eq!(standalone_req.contents[1].role, ModelMessageRole::Tool);
        assert_eq!(standalone_req.contents[1].parts.len(), 1);
        match &standalone_req.contents[1].parts[0] {
            ModelPart::FunctionResponse(res) => {
                assert_eq!(res.call_id, "call_a");
                assert!(res.is_error);
                assert_eq!(res.output, INTERRUPTED_TOOL_OUTPUT);
            }
            other => panic!("expected synthetic FunctionResponse, got {other:?}"),
        }
    }

    struct RecordingCancelProcess {
        cancel_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ProcessRunner for RecordingCancelProcess {
        async fn run_bash(
            &self,
            _req: crate::seams::BashRunRequest,
            _events: Option<futures::channel::mpsc::UnboundedSender<crate::seams::BashOutputEvent>>,
        ) -> CoreResult<crate::seams::BashRunResult> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn spawn_background(
            &self,
            _req: crate::seams::BashRunRequest,
        ) -> CoreResult<epsilon_proto::TaskInfo> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn task_status(
            &self,
            _task_id: &epsilon_proto::TaskId,
        ) -> CoreResult<epsilon_proto::TaskInfo> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn send_input(
            &self,
            _task_id: &epsilon_proto::TaskId,
            _input: &str,
        ) -> CoreResult<()> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn kill_task(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<()> {
            Err(CoreError::Io("stub process".to_owned()))
        }
        async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
            self.cancel_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(true)
        }
    }

    #[test]
    fn parse_jsonl_with_tail_quarantine_isolates_torn_tail_and_rejects_interior_corruption() {
        let mut tree = SessionTree::new();
        tree.append(make_session_meta_entry("e0")).unwrap();
        tree.append(SessionEntry {
            id: EntryId::from("e1"),
            parent_id: Some(EntryId::from("e0")),
            ts_ms: 2,
            kind: EntryKind::UserMessage {
                text: "hello".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .unwrap();
        let valid_jsonl = tree.to_jsonl().unwrap();

        // 1. Clean JSONL -> no quarantine, no resync needed.
        let clean = parse_jsonl_with_tail_quarantine(&valid_jsonl).expect("clean jsonl");
        assert_eq!(clean.tree.len(), 2);
        assert!(clean.quarantined_tail.is_none());
        assert!(!clean.needs_peer_resync);

        // 2. Torn incomplete trailing line (no newline) -> quarantined + needs_peer_resync = true.
        let torn = format!("{valid_jsonl}{{\"id\":\"e2\",\"parent_id\":\"e1\",\"ts_ms\":");
        let report = parse_jsonl_with_tail_quarantine(&torn).expect("quarantine torn tail");
        assert_eq!(report.tree.len(), 2);
        assert!(report.needs_peer_resync);
        assert_eq!(
            report.quarantined_tail.as_deref(),
            Some("{\"id\":\"e2\",\"parent_id\":\"e1\",\"ts_ms\":")
        );

        // 3. Interior malformed line -> fails closed with CorruptSessionLog (PR-08).
        let lines: Vec<&str> = valid_jsonl.lines().collect();
        let interior = format!("{}\n{{corrupt_mid_line\n{}\n", lines[0], lines[1]);
        let err = parse_jsonl_with_tail_quarantine(&interior)
            .expect_err("interior corrupt line must fail closed");
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 2, .. }));

        // 4. Terminated malformed trailing line (ends with '\n') -> fails closed (not a partial write).
        let terminated_bad = format!("{valid_jsonl}{{corrupt_terminated\n");
        let err2 = parse_jsonl_with_tail_quarantine(&terminated_bad)
            .expect_err("newline-terminated corrupt line must fail closed");
        assert!(matches!(err2, CoreError::CorruptSessionLog { line: 3, .. }));
    }

    #[test]
    fn reload_quarantines_torn_tail_and_durably_repairs_unmatched_tool_calls() {
        let c1 = make_bash_call("call_1", "cargo test");
        let c2 = make_bash_call("call_2", "git diff");
        let r1 = make_bash_result("call_1", "ok\n");

        let mut tree = SessionTree::new();
        tree.append(make_session_meta_entry("e0")).unwrap();
        tree.append(SessionEntry {
            id: EntryId::from("e1"),
            parent_id: Some(EntryId::from("e0")),
            ts_ms: 2,
            kind: EntryKind::UserMessage {
                text: "run".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .unwrap();
        tree.append(SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 3,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::ToolCall(c1), AssistantPart::ToolCall(c2)],
                usage: None,
                finish_reason: None,
            },
            idempotency_key: None,
        })
        .unwrap();
        tree.append(SessionEntry {
            id: EntryId::from("e3"),
            parent_id: Some(EntryId::from("e2")),
            ts_ms: 4,
            kind: EntryKind::ToolResult(r1),
            idempotency_key: None,
        })
        .unwrap();

        // Simulate mid-tool crash leaving call_2 unmatched AND a torn trailing partial JSONL line!
        let torn_disk = format!(
            "{}{{\"id\":\"e4\",\"parent_id\":\"e3\",",
            tree.to_jsonl().unwrap()
        );
        let fs = Arc::new(StubFs::default());
        let session_path = "/state/sessions/crash_repair.jsonl";
        futures::executor::block_on(fs.write_bytes(session_path, torn_disk.as_bytes())).unwrap();

        let make_deps = |fs: Arc<StubFs>| AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(100))),
            fs,
            process: Arc::new(StubProcess),
            model: Arc::new(StubModel),
        };
        let config =
            AgentLoopConfig::new(session_path, "/work", "/state/logs", "/state/daemon.sock");

        let reloaded = futures::executor::block_on(AgentLoop::load(
            make_deps(Arc::clone(&fs)),
            config.clone(),
        ))
        .expect("reload crashed session with torn tail");

        assert!(reloaded.needs_peer_resync());
        assert!(reloaded.quarantined_tail().is_some());
        // 4 original entries + 1 durably appended synthetic interrupted ToolResult for call_2.
        assert_eq!(reloaded.tree().len(), 5);
        let head = reloaded
            .tree()
            .get(reloaded.tree().head_id().unwrap())
            .unwrap();
        match &head.kind {
            EntryKind::ToolResult(res) => {
                assert_eq!(res.call_id, "call_2");
                assert!(res.is_error);
                assert_eq!(res.output, INTERRUPTED_TOOL_OUTPUT);
            }
            other => panic!("expected durable synthetic ToolResult at head, got {other:?}"),
        }

        // Second reload reads clean repaired JSONL with zero further repairs or resync flags!
        let reloaded_again = futures::executor::block_on(AgentLoop::load(make_deps(fs), config))
            .expect("second reload must be clean and idempotent");
        assert!(!reloaded_again.needs_peer_resync());
        assert_eq!(reloaded_again.tree().len(), 5);
    }

    #[test]
    fn enforce_active_writer_lease_blocks_sync_pending_and_triggers_killpg_on_margin_or_expiry() {
        let fs = Arc::new(StubFs::default());
        let cancel_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let process = Arc::new(RecordingCancelProcess {
            cancel_calls: Arc::clone(&cancel_calls),
        });
        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs,
            process,
            model: Arc::new(StubModel),
        };
        let config = AgentLoopConfig::new(
            "/state/sessions/leased.jsonl",
            "/work",
            "/state/logs",
            "/state/daemon.sock",
        );

        let mut agent = futures::executor::block_on(AgentLoop::create(
            deps,
            config,
            Some(SessionId::from("sess-leased")),
            "proj",
            ModelConfig::new("gemini-3.1-pro-preview"),
            None,
        ))
        .expect("create session");

        let peer = epsilon_proto::PeerId::from("node-a");
        let mut lease = ActiveWriterLease::new_default(1, peer, 1_000).unwrap();
        agent.set_active_writer_lease(Some(lease.clone()));

        // 1. SyncPendingHold refuses to start/commit without cancelling foreground work.
        let err_pending = futures::executor::block_on(agent.enforce_active_writer_lease(5_000))
            .expect_err("SyncPendingHold must fail closed");
        assert!(err_pending.to_string().contains("SyncPending"));
        assert_eq!(cancel_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            futures::executor::block_on(agent.submit_prompt("blocked", PromptMode::Normal))
                .is_err()
        );

        // 2. Lift SyncPending hold -> Active decision succeeds.
        lease.mark_sync_ready();
        agent.set_active_writer_lease(Some(lease));
        let ok_decision = futures::executor::block_on(agent.enforce_active_writer_lease(10_000))
            .expect("active lease")
            .expect("attached lease");
        assert!(matches!(
            ok_decision,
            LeaseGuardDecision::Active { epoch: 1, .. }
        ));

        // 3. Entering pre-expiry killpg margin triggers ProcessRunner::cancel_foreground!
        let err_margin = futures::executor::block_on(agent.enforce_active_writer_lease(46_000))
            .expect_err("PreExpiryKillpg must fail closed");
        assert!(err_margin.to_string().contains("killpg"));
        assert_eq!(cancel_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(agent.control_handle().is_cancel_requested());

        // 4. Sleep-gap expiry triggers cancel_foreground and latches expired state.
        let err_expired = futures::executor::block_on(agent.enforce_active_writer_lease(120_000))
            .expect_err("Expired lease must fail closed");
        assert!(err_expired.to_string().contains("expired"));
        assert_eq!(cancel_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(agent.active_writer_lease().unwrap().is_expired());
    }

    #[test]
    fn reload_normalizes_missing_trailing_newline_before_appending_crash_repair() {
        let mut tree = SessionTree::new();
        tree.append(make_session_meta_entry("e0")).unwrap();
        tree.append(SessionEntry {
            id: EntryId::from("e1"),
            parent_id: Some(EntryId::from("e0")),
            ts_ms: 2,
            kind: EntryKind::UserMessage {
                text: "run tool".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .unwrap();
        tree.append(SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 3,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::ToolCall(make_bash_call(
                    "call_no_nl",
                    "echo hi",
                ))],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
            idempotency_key: None,
        })
        .unwrap();

        // Simulate a crash that dropped ONLY the trailing `\n` after valid JSON entry `e2`.
        let jsonl = tree.to_jsonl().unwrap();
        let no_trailing_nl = jsonl.strip_suffix('\n').expect("ends with newline");
        let fs = Arc::new(StubFs::default());
        futures::executor::block_on(fs.write_bytes("/sess.jsonl", no_trailing_nl.as_bytes()))
            .unwrap();

        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs: fs.clone(),
            process: Arc::new(RecordingCancelProcess {
                cancel_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }),
            model: Arc::new(StubModel),
        };
        let cfg = AgentLoopConfig::new("/sess.jsonl", "/repo", "/state/logs", "/state/daemon.sock");
        let agent = futures::executor::block_on(AgentLoop::load(deps, cfg))
            .expect("load session missing trailing newline");

        assert!(!agent.needs_peer_resync());
        assert!(agent.quarantined_tail().is_none());

        // Persisted JSONL must parse cleanly with ZERO `}{` concatenation and contain the repair.
        let persisted = futures::executor::block_on(fs.read_to_string("/sess.jsonl")).unwrap();
        assert!(
            !persisted.contains("}{"),
            "must not concatenate adjacent JSONL objects"
        );
        assert!(persisted.ends_with('\n'));
        let reparsed = SessionTree::from_jsonl(&persisted)
            .expect("reloaded + repaired JSONL must parse cleanly");
        assert_eq!(reparsed.len(), 4);
    }

    #[test]
    fn truncate_command_summary_collapses_whitespace_and_bounds_heredocs() {
        assert_eq!(
            truncate_command_summary("  echo\thello\r\n  world \n", 200),
            "echo hello world"
        );

        let heredoc = format!(
            "cat <<'EOF' > out.txt\n{}\nEOF\n",
            "line_payload_0123456789\n".repeat(400)
        );
        let summary = truncate_command_summary(&heredoc, 200);
        assert!(!summary.contains('\n'));
        assert!(!summary.contains('\r'));
        assert!(!summary.contains('\t'));
        assert!(summary.starts_with("cat <<'EOF' > out.txt line_payload_"));
        assert!(summary.ends_with(&format!("... ({} bytes total)", heredoc.len())));
        assert!(summary.len() < 260, "summary too long: {}", summary.len());

        // Multi-byte UTF-8 boundary safety.
        let utf8_cmd = "🦀".repeat(300);
        let utf8_summary = truncate_command_summary(&utf8_cmd, 50);
        assert!(utf8_summary.starts_with(&"🦀".repeat(50)));
        assert!(utf8_summary.ends_with(&format!("... ({} bytes total)", utf8_cmd.len())));
    }

    #[test]
    fn deliver_task_completed_bounds_command_echo_in_body_and_metadata() {
        let fs = Arc::new(StubFs::default());
        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs,
            process: Arc::new(StubProcess),
            model: Arc::new(StubModel),
        };
        let cfg = AgentLoopConfig::new("/sess.jsonl", "/repo", "/state/logs", "/state/daemon.sock");
        let mut agent = futures::executor::block_on(AgentLoop::create(
            deps,
            cfg,
            Some(SessionId::from("sess-task-echo")),
            "proj",
            ModelConfig::new("gemini-4-neon"),
            None,
        ))
        .unwrap();

        let big_cmd = format!(
            "python3 - <<'PY'\n{}\nPY",
            "print('hello world from heredoc')\n".repeat(500)
        );
        assert!(big_cmd.len() > 10_000);

        let task = TaskInfo {
            id: epsilon_proto::TaskId::from("task-big"),
            session_id: agent.session_id().clone(),
            command: big_cmd.clone(),
            cwd: "/repo".to_owned(),
            state: epsilon_proto::TaskState::Exited { exit_code: 0 },
            started_at_ms: 10,
            finished_at_ms: Some(20),
            log_path: Some("/state/logs/task-big.log".to_owned()),
        };

        let entry = futures::executor::block_on(agent.deliver_task_completed(&task)).unwrap();
        match entry.kind {
            EntryKind::SystemNotice {
                kind,
                body,
                metadata,
                ..
            } => {
                assert_eq!(kind, SystemNoticeKind::TaskCompleted);
                assert!(
                    body.len() < 450,
                    "TaskCompleted body must be bounded, got {} bytes",
                    body.len()
                );
                let meta_cmd = metadata.get("command").expect("command metadata");
                assert!(
                    meta_cmd.len() < 260,
                    "TaskCompleted metadata[command] must be bounded, got {} bytes",
                    meta_cmd.len()
                );
                assert!(meta_cmd.ends_with(&format!("... ({} bytes total)", big_cmd.len())));
                assert!(!meta_cmd.contains('\n'));
                assert_eq!(
                    metadata.get("finished_at_ms").map(String::as_str),
                    Some("20")
                );
                assert!(body.contains("task-big finished_at_ms=20"));
            }
            other => panic!("expected SystemNotice, got {other:?}"),
        }
    }

    #[test]
    fn format_task_exit_notice_preserves_identity_and_optional_finished_at_ms() {
        let exited = TaskInfo {
            id: epsilon_proto::TaskId::from("task-ok"),
            session_id: SessionId::from("sess-fmt"),
            command: "echo ok".to_owned(),
            cwd: "/repo".to_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 100,
            finished_at_ms: Some(1_735_000_000_456),
            log_path: Some("/logs/ok.log".to_owned()),
        };
        let (body, meta) = format_task_exit_notice(&exited);
        assert!(body.contains("Queued task completion result"));
        assert!(body.contains("not other running tasks"));
        assert!(body.contains("Background task task-ok finished_at_ms=1735000000456"));
        assert_eq!(
            meta.get("finished_at_ms").map(String::as_str),
            Some("1735000000456")
        );

        let killed_no_ts = TaskInfo {
            id: epsilon_proto::TaskId::from("task-kill-nots"),
            session_id: SessionId::from("sess-fmt"),
            command: "sleep 10".to_owned(),
            cwd: "/repo".to_owned(),
            state: TaskState::Killed,
            started_at_ms: 100,
            finished_at_ms: None,
            log_path: None,
        };
        let (killed_body, killed_meta) = format_task_exit_notice(&killed_no_ts);
        assert!(killed_body.contains("Queued task completion result"));
        assert!(killed_body.contains("cancelled externally"));
        assert!(!killed_body.contains("finished_at_ms"));
        assert!(!killed_meta.contains_key("finished_at_ms"));
        assert_eq!(
            killed_meta.get("cancelled_externally").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            killed_meta.get("task_state").map(String::as_str),
            Some("killed")
        );
    }

    #[test]
    fn truncate_head_tail_utf8_snaps_to_newlines_and_falls_back_on_single_line() {
        let mut lines = Vec::new();
        for idx in 0..80usize {
            lines.push(format!("line_{idx:03}_payload_abcdefghij"));
        }
        let multiline = lines.join("\n");
        let max_bytes = 420;
        let (out, truncated) =
            truncate_head_tail_utf8(&multiline, max_bytes, Some("/tmp/build.log"));
        assert!(truncated);
        assert!(out.len() <= max_bytes);

        let marker_start = out.find("\n... [").expect("marker start");
        let marker_end = out.find("] ...\n").expect("marker end") + "] ...\n".len();
        let head = &out[..marker_start];
        let tail = &out[marker_end..];

        // Head must end at a full line boundary (not chopped mid-line) and tail must start on a
        // full line boundary (`line_XXX_...`).
        let last_head_line = head.lines().last().expect("head line");
        assert!(
            last_head_line.ends_with("_payload_abcdefghij"),
            "head was chopped mid-line: {last_head_line:?}"
        );
        let first_tail_line = tail.lines().next().expect("tail line");
        assert!(
            first_tail_line.starts_with("line_")
                && first_tail_line.ends_with("_payload_abcdefghij"),
            "tail did not snap to line start: {first_tail_line:?}"
        );

        // Minified single-line output has no newlines and falls back cleanly on UTF-8 boundaries.
        let minified = format!("HEAD_{}_TAIL", "é".repeat(400));
        let (out_min, truncated_min) = truncate_head_tail_utf8(&minified, 200, None);
        assert!(truncated_min);
        assert!(out_min.len() <= 200);
        assert!(out_min.starts_with("HEAD_"));
        assert!(out_min.ends_with("_TAIL"));
    }

    #[test]
    fn execute_bash_fails_closed_on_missing_or_signal_exit_code_and_exports_workspace_path() {
        struct FixedExitProcess {
            exit_code: Option<i32>,
            recorded_env: Arc<std::sync::Mutex<Option<BTreeMap<String, String>>>>,
        }

        #[async_trait::async_trait]
        impl ProcessRunner for FixedExitProcess {
            async fn run_bash(
                &self,
                req: BashRunRequest,
                _output_tx: Option<UnboundedSender<BashOutputEvent>>,
            ) -> CoreResult<crate::seams::BashRunResult> {
                *self.recorded_env.lock().unwrap() = Some(req.env);
                Ok(crate::seams::BashRunResult {
                    exit_code: self.exit_code,
                    tail_output: "terminated\n".to_owned(),
                    truncated: false,
                    spilled_log_path: None,
                    backgrounded_task: None,
                    cancelled: false,
                    direnv_notice: None,
                })
            }

            async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
                unreachable!()
            }

            async fn task_status(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<TaskInfo> {
                unreachable!()
            }

            async fn send_input(
                &self,
                _task_id: &epsilon_proto::TaskId,
                _input: &str,
            ) -> CoreResult<()> {
                unreachable!()
            }

            async fn kill_task(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<()> {
                unreachable!()
            }

            async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
                Ok(false)
            }
        }

        for (exit_code, expected_error) in [(Some(0), false), (Some(137), true), (None, true)] {
            let recorded_env = Arc::new(std::sync::Mutex::new(None));
            let deps = AgentRuntimeDeps {
                clock: Arc::new(StubClock),
                rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
                fs: Arc::new(StubFs::default()),
                process: Arc::new(FixedExitProcess {
                    exit_code,
                    recorded_env: Arc::clone(&recorded_env),
                }),
                model: Arc::new(StubModel),
            };
            let cfg = AgentLoopConfig::new(
                "/sess.jsonl",
                "/repo/worktree-1",
                "/state/logs",
                "/state/daemon.sock",
            );
            let mut agent = futures::executor::block_on(AgentLoop::create(
                deps,
                cfg,
                Some(SessionId::from("sess-exit-check")),
                "proj",
                ModelConfig::new("gemini-4-neon"),
                None,
            ))
            .unwrap();
            let call = make_bash_call("call-exit", "echo test");
            let (res, cancelled) = futures::executor::block_on(agent.execute_bash(&call)).unwrap();
            assert!(!cancelled);
            assert_eq!(
                res.is_error, expected_error,
                "exit_code={exit_code:?} expected is_error={expected_error}"
            );
            assert_eq!(res.exit_code, exit_code);
            let env = recorded_env
                .lock()
                .unwrap()
                .clone()
                .expect("bash request env recorded");
            assert_eq!(
                env.get("EPSILON_WORKSPACE_PATH").map(String::as_str),
                Some("/repo/worktree-1")
            );
        }
    }

    #[test]
    fn bounded_stream_accumulator_caps_ram_and_preserves_head_tail_and_utf8() {
        let cap = 1024;
        let mut acc = BoundedStreamAccumulator::new(cap, cap);

        // Head with multi-byte UTF-8 characters.
        acc.push_chunk("HEAD_🦀_START\n");
        // Stream 4 MiB of noisy middle chunks (1024 chunks of 4 KiB each).
        let mid_chunk = "M".repeat(4096);
        for _ in 0..1024 {
            acc.push_chunk(&mid_chunk);
            assert!(
                acc.buffered_bytes() <= cap * 3,
                "in-memory buffer must stay strictly bounded during streaming, got {}",
                acc.buffered_bytes()
            );
        }
        // Tail with multi-byte UTF-8 characters.
        acc.push_chunk("\nTAIL_中_END");
        acc.finalize();

        let expected_total = "HEAD_🦀_START\n".len() + 1024 * 4096 + "\nTAIL_中_END".len();
        assert_eq!(acc.total_bytes(), expected_total);
        assert!(acc.dropped_middle());
        assert!(
            acc.buffered_bytes() <= cap * 2,
            "finalized buffer must stay <= 2*cap, got {}",
            acc.buffered_bytes()
        );

        let (formatted, used_head_tail) = acc.format_head_tail(512, Some("/logs/huge.log"));
        assert!(used_head_tail);
        assert!(formatted.len() <= 512);
        assert!(formatted.starts_with("HEAD_🦀_START\n"));
        assert!(formatted.ends_with("\nTAIL_中_END"));
        assert!(formatted.contains("bytes omitted; full log: /logs/huge.log] ..."));
    }

    #[test]
    fn execute_bash_bounds_streamed_output_and_marks_signal_or_missing_exit_as_error() {
        use std::collections::VecDeque;

        struct ScriptedModel(std::sync::Mutex<VecDeque<Vec<CoreResult<ModelStreamEvent>>>>);
        #[async_trait::async_trait]
        impl ModelClient for ScriptedModel {
            async fn stream_turn(
                &self,
                _req: crate::seams::ModelRequest,
            ) -> CoreResult<crate::seams::ModelEventStream> {
                let events = self.0.lock().unwrap().pop_front().unwrap_or_else(|| {
                    vec![Ok(ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    })]
                });
                Ok(Box::pin(futures::stream::iter(events)))
            }
        }

        struct ScriptedProcess(
            std::sync::Mutex<VecDeque<(Vec<String>, crate::seams::BashRunResult)>>,
        );
        #[async_trait::async_trait]
        impl ProcessRunner for ScriptedProcess {
            async fn run_bash(
                &self,
                _req: crate::seams::BashRunRequest,
                output_tx: Option<futures::channel::mpsc::UnboundedSender<BashOutputEvent>>,
            ) -> CoreResult<crate::seams::BashRunResult> {
                let (chunks, res) = self.0.lock().unwrap().pop_front().expect("scripted run");
                if let Some(tx) = output_tx {
                    for chunk in chunks {
                        let _ = tx.unbounded_send(BashOutputEvent {
                            channel: epsilon_proto::StreamChannel::Stdout,
                            chunk,
                        });
                    }
                }
                Ok(res)
            }
            async fn spawn_background(
                &self,
                _req: crate::seams::BashRunRequest,
            ) -> CoreResult<epsilon_proto::TaskInfo> {
                Err(CoreError::Io("unused".to_owned()))
            }
            async fn task_status(
                &self,
                _task_id: &epsilon_proto::TaskId,
            ) -> CoreResult<epsilon_proto::TaskInfo> {
                Err(CoreError::Io("unused".to_owned()))
            }
            async fn send_input(
                &self,
                _task_id: &epsilon_proto::TaskId,
                _input: &str,
            ) -> CoreResult<()> {
                Err(CoreError::Io("unused".to_owned()))
            }
            async fn kill_task(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<()> {
                Err(CoreError::Io("unused".to_owned()))
            }
            async fn cancel_foreground(
                &self,
                _session_id: &epsilon_proto::SessionId,
            ) -> CoreResult<bool> {
                Ok(false)
            }
        }

        // 4 bash calls: huge streamed output (exit 0), SIGKILL (137), missing exit_code (None), exit 2.
        let mut huge_chunks = Vec::with_capacity(514);
        huge_chunks.push("HUGE_HEAD_MARKER\n".to_owned());
        let filler = "x".repeat(4096);
        for _ in 0..512 {
            huge_chunks.push(filler.clone());
        }
        huge_chunks.push("\nHUGE_TAIL_MARKER".to_owned());

        let process = Arc::new(ScriptedProcess(std::sync::Mutex::new(VecDeque::from([
            (
                huge_chunks,
                crate::seams::BashRunResult {
                    exit_code: Some(0),
                    tail_output: "\nHUGE_TAIL_MARKER".to_owned(),
                    truncated: true,
                    spilled_log_path: Some("/logs/os-spilled-huge.log".to_owned()),
                    backgrounded_task: None,
                    cancelled: false,
                    direnv_notice: None,
                },
            ),
            (
                vec!["[process terminated by signal 9 (SIGKILL); exit code 137]\n".to_owned()],
                crate::seams::BashRunResult {
                    exit_code: Some(137),
                    tail_output: "[process terminated by signal 9 (SIGKILL); exit code 137]\n"
                        .to_owned(),
                    truncated: false,
                    spilled_log_path: None,
                    backgrounded_task: None,
                    cancelled: false,
                    direnv_notice: None,
                },
            ),
            (
                vec![],
                crate::seams::BashRunResult {
                    exit_code: None,
                    tail_output: "terminated by signal".to_owned(),
                    truncated: false,
                    spilled_log_path: None,
                    backgrounded_task: None,
                    cancelled: false,
                    direnv_notice: None,
                },
            ),
            (
                vec![],
                crate::seams::BashRunResult {
                    exit_code: Some(2),
                    tail_output: "bad arg".to_owned(),
                    truncated: false,
                    spilled_log_path: None,
                    backgrounded_task: None,
                    cancelled: false,
                    direnv_notice: None,
                },
            ),
        ]))));

        let model = Arc::new(ScriptedModel(std::sync::Mutex::new(VecDeque::from([
            vec![
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call-huge".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: serde_json::json!({ "command": "cat huge" }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call-sigkill".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: serde_json::json!({ "command": "kill -9 $$" }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call-none-exit".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: serde_json::json!({ "command": "sig-none" }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call-exit2".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: serde_json::json!({ "command": "exit 2" }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ],
            vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "done".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ],
        ]))));

        let fs = Arc::new(StubFs::default());
        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs,
            process,
            model,
        };
        let mut cfg =
            AgentLoopConfig::new("/sess.jsonl", "/repo", "/state/logs", "/state/daemon.sock");
        cfg.bash_tail_max_bytes = 512;

        let mut agent = futures::executor::block_on(AgentLoop::create(
            deps,
            cfg,
            Some(epsilon_proto::SessionId::from("sess-s02")),
            "proj-s02",
            epsilon_proto::ModelConfig::new("gemini-3.1-pro-preview"),
            None,
        ))
        .expect("create agent");

        futures::executor::block_on(
            agent.submit_prompt("run checks", epsilon_proto::PromptMode::Normal),
        )
        .expect("submit prompt");

        let results: Vec<ToolResult> = agent
            .tree()
            .active_branch()
            .unwrap()
            .into_iter()
            .filter_map(|e| match &e.kind {
                EntryKind::ToolResult(r) => Some(r.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(results.len(), 4);

        // 0: Huge streamed output (exit 0) preserves head, tail, and OS spilled log path.
        assert!(!results[0].is_error);
        assert_eq!(results[0].exit_code, Some(0));
        assert_eq!(
            results[0].spilled_log_path.as_deref(),
            Some("/logs/os-spilled-huge.log")
        );
        assert!(results[0].output.len() <= 512);
        assert!(results[0].output.starts_with("HUGE_HEAD_MARKER\n"));
        assert!(results[0].output.ends_with("\nHUGE_TAIL_MARKER"));
        assert!(
            results[0]
                .output
                .contains("bytes omitted; full log: /logs/os-spilled-huge.log] ...")
        );

        // 1: SIGKILL (137) -> is_error = true.
        assert!(results[1].is_error);
        assert_eq!(results[1].exit_code, Some(137));

        // 2: Missing exit code (None, non-backgrounded, non-cancelled) -> fail-closed is_error = true.
        assert!(results[2].is_error);
        assert_eq!(results[2].exit_code, None);

        // 3: Non-zero exit code (2) -> is_error = true.
        assert!(results[3].is_error);
        assert_eq!(results[3].exit_code, Some(2));
    }

    struct HungStreamTurnModel {
        entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for HungStreamTurnModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<crate::ModelEventStream> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            futures::future::pending::<CoreResult<crate::ModelEventStream>>().await
        }
    }

    struct HungStreamNextModel {
        prefix: Mutex<Vec<CoreResult<ModelStreamEvent>>>,
        entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for HungStreamNextModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<crate::ModelEventStream> {
            let prefix = std::mem::take(&mut *self.prefix.lock().unwrap());
            let entered_tx = self.entered_tx.lock().unwrap().take();
            let stream = futures::stream::iter(prefix).chain(futures::stream::once(async move {
                if let Some(tx) = entered_tx {
                    let _ = tx.send(());
                }
                futures::future::pending::<CoreResult<ModelStreamEvent>>().await
            }));
            Ok(Box::pin(stream))
        }
    }

    struct ScriptedModel {
        turns: Mutex<VecDeque<Vec<CoreResult<ModelStreamEvent>>>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for ScriptedModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<crate::ModelEventStream> {
            let events = self
                .turns
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted turn available");
            Ok(Box::pin(futures::stream::iter(events)))
        }
    }

    struct CountingBashProcess {
        run_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ProcessRunner for CountingBashProcess {
        async fn run_bash(
            &self,
            _req: BashRunRequest,
            _output_tx: Option<UnboundedSender<BashOutputEvent>>,
        ) -> CoreResult<crate::BashRunResult> {
            self.run_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(crate::BashRunResult {
                exit_code: Some(0),
                tail_output: "ok\n".to_owned(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: false,
                direnv_notice: None,
            })
        }

        async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
            unreachable!()
        }

        async fn task_status(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<TaskInfo> {
            unreachable!()
        }

        async fn send_input(
            &self,
            _task_id: &epsilon_proto::TaskId,
            _input: &str,
        ) -> CoreResult<()> {
            unreachable!()
        }

        async fn kill_task(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<()> {
            unreachable!()
        }

        async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
    }

    fn make_test_agent(model: Arc<dyn ModelClient>, process: Arc<dyn ProcessRunner>) -> AgentLoop {
        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs: Arc::new(StubFs::default()),
            process,
            model,
        };
        let cfg = AgentLoopConfig::new("/sess.jsonl", "/repo", "/state/logs", "/state/daemon.sock");
        futures::executor::block_on(AgentLoop::create(
            deps,
            cfg,
            Some(SessionId::from("sess-cancel-test")),
            "proj",
            ModelConfig::new("gemini-4-neon"),
            None,
        ))
        .expect("create agent")
    }

    #[test]
    fn cancel_wakes_multiple_concurrent_and_sequential_waiters_without_lost_wakeups() {
        let handle = AgentControlHandle::new();

        // 1. Multiple concurrent waiters all wake promptly.
        let (done_tx1, done_rx1) = std::sync::mpsc::channel();
        let (done_tx2, done_rx2) = std::sync::mpsc::channel();
        let h1 = handle.clone();
        let h2 = handle.clone();
        let t1 = std::thread::spawn(move || {
            futures::executor::block_on(h1.cancelled());
            let _ = done_tx1.send(());
        });
        let t2 = std::thread::spawn(move || {
            futures::executor::block_on(h2.cancelled());
            let _ = done_tx2.send(());
        });

        handle.request_cancel(Some("multi".to_owned()));
        done_rx1
            .recv_timeout(std::time::Duration::from_millis(100))
            .expect("waiter 1 woken in <100ms");
        done_rx2
            .recv_timeout(std::time::Duration::from_millis(100))
            .expect("waiter 2 woken in <100ms");
        t1.join().unwrap();
        t2.join().unwrap();

        // 2. Late waiter created after request_cancel resolves immediately.
        futures::executor::block_on(handle.cancelled());

        // 3. Clearing cancel via take_cancel allows a subsequent sequential waiter to block until next cancel.
        assert_eq!(handle.take_cancel(), Some(Some("multi".to_owned())));
        let (done_tx3, done_rx3) = std::sync::mpsc::channel();
        let h3 = handle.clone();
        let t3 = std::thread::spawn(move || {
            futures::executor::block_on(h3.cancelled());
            let _ = done_tx3.send(());
        });
        handle.request_cancel(Some("second".to_owned()));
        done_rx3
            .recv_timeout(std::time::Duration::from_millis(100))
            .expect("sequential waiter woken in <100ms");
        t3.join().unwrap();
    }

    #[test]
    fn cancel_hung_stream_turn_returns_in_under_100ms_with_clean_tree() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let model = Arc::new(HungStreamTurnModel {
            entered_tx: Mutex::new(Some(entered_tx)),
        });
        let process = Arc::new(CountingBashProcess {
            run_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let mut agent = make_test_agent(model, process);
        let control = agent.control_handle();

        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let res = futures::executor::block_on(agent.submit_prompt("hello", PromptMode::Normal));
            let _ = result_tx.send((res, agent));
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("stream_turn entered");
        control.request_cancel(Some("user_abort".to_owned()));

        let (res, agent) = result_rx
            .recv_timeout(std::time::Duration::from_millis(100))
            .expect("hung stream_turn must cancel in <100ms");
        worker.join().unwrap();

        let summary = res.expect("cancel returns Ok summary");
        assert!(summary.cancelled);
        assert_eq!(summary.model_turns, 0);
        assert_eq!(summary.tool_calls_executed, 0);
        assert_eq!(summary.final_state, SessionState::Idle);
        assert_eq!(agent.state(), SessionState::Idle);

        let branch = agent.tree().active_branch().unwrap();
        assert!(
            !branch
                .iter()
                .any(|e| matches!(e.kind, EntryKind::AssistantTurn { .. })),
            "must not commit partial AssistantTurn on cancel"
        );
        assert!(matches!(
            branch.last().map(|e| &e.kind),
            Some(EntryKind::Cancelled { reason }) if reason.as_deref() == Some("user_abort")
        ));
    }

    #[test]
    fn cancel_hung_stream_next_drops_partial_turn_and_tool_calls_in_under_100ms() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let run_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let model = Arc::new(HungStreamNextModel {
            prefix: Mutex::new(vec![
                Ok(ModelStreamEvent::ThoughtDelta {
                    text: "thinking...".to_owned(),
                    thought_signature: Some("sig-1".to_owned()),
                }),
                Ok(ModelStreamEvent::TextDelta {
                    text: "half-written answer".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::ToolCall(make_bash_call(
                    "call_partial",
                    "rm -rf /should-never-run",
                ))),
            ]),
            entered_tx: Mutex::new(Some(entered_tx)),
        });
        let process = Arc::new(CountingBashProcess {
            run_calls: Arc::clone(&run_calls),
        });
        let mut agent = make_test_agent(model, process);
        let control = agent.control_handle();

        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let res = futures::executor::block_on(
                agent.submit_prompt("run something", PromptMode::Normal),
            );
            let _ = result_tx.send((res, agent));
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("stream.next hung after partial deltas");
        control.request_cancel(Some("hung_sse".to_owned()));

        let (res, agent) = result_rx
            .recv_timeout(std::time::Duration::from_millis(100))
            .expect("hung stream.next must cancel in <100ms");
        worker.join().unwrap();

        let summary = res.expect("cancel returns Ok summary");
        assert!(summary.cancelled);
        assert_eq!(summary.model_turns, 0);
        assert_eq!(summary.tool_calls_executed, 0);
        assert_eq!(summary.final_state, SessionState::Idle);
        assert_eq!(run_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let branch = agent.tree().active_branch().unwrap();
        assert!(
            !branch
                .iter()
                .any(|e| matches!(e.kind, EntryKind::AssistantTurn { .. })),
            "PR-02/PR-07: must never commit half-finished AssistantTurn on stream cancel"
        );
        assert!(
            !branch
                .iter()
                .any(|e| matches!(e.kind, EntryKind::ToolResult(_))),
            "must never execute or commit partial tool calls on stream cancel"
        );
        assert!(matches!(
            branch.last().map(|e| &e.kind),
            Some(EntryKind::Cancelled { reason }) if reason.as_deref() == Some("hung_sse")
        ));
    }

    #[test]
    fn cancel_hung_compact_in_stream_turn_and_stream_next_returns_in_under_100ms() {
        // Case 1: hung in compact()'s stream_turn().
        {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let model = Arc::new(HungStreamTurnModel {
                entered_tx: Mutex::new(Some(entered_tx)),
            });
            let process = Arc::new(CountingBashProcess {
                run_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            });
            let mut agent = make_test_agent(model, process);
            let control = agent.control_handle();

            let (result_tx, result_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let res = futures::executor::block_on(agent.compact(Some("focus")));
                let _ = result_tx.send((res, agent));
            });

            entered_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("compact stream_turn entered");
            control.request_cancel(Some("cancel_compact_1".to_owned()));

            let (res, agent) = result_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .expect("hung compact stream_turn must cancel in <100ms");
            worker.join().unwrap();

            assert!(matches!(res, Err(CoreError::InvalidState(ref m)) if m.contains("cancelled")));
            assert_eq!(agent.state(), SessionState::Idle);
            let branch = agent.tree().active_branch().unwrap();
            assert!(
                !branch
                    .iter()
                    .any(|e| matches!(e.kind, EntryKind::Compaction { .. }))
            );
        }

        // Case 2: hung in compact()'s stream.next() after partial text.
        {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let model = Arc::new(HungStreamNextModel {
                prefix: Mutex::new(vec![Ok(ModelStreamEvent::TextDelta {
                    text: "partial compaction".to_owned(),
                    thought_signature: None,
                })]),
                entered_tx: Mutex::new(Some(entered_tx)),
            });
            let process = Arc::new(CountingBashProcess {
                run_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            });
            let mut agent = make_test_agent(model, process);
            let control = agent.control_handle();

            let (result_tx, result_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let res = futures::executor::block_on(agent.compact(None));
                let _ = result_tx.send((res, agent));
            });

            entered_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("compact stream.next entered");
            control.request_cancel(Some("cancel_compact_2".to_owned()));

            let (res, agent) = result_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .expect("hung compact stream.next must cancel in <100ms");
            worker.join().unwrap();

            assert!(matches!(res, Err(CoreError::InvalidState(ref m)) if m.contains("cancelled")));
            assert_eq!(agent.state(), SessionState::Idle);
            let branch = agent.tree().active_branch().unwrap();
            assert!(
                !branch
                    .iter()
                    .any(|e| matches!(e.kind, EntryKind::Compaction { .. }))
            );
        }
    }

    #[test]
    fn turn_run_summary_preserves_and_accumulates_usage_and_counts_across_retries() {
        let run_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let u1 = TokenUsage {
            prompt_tokens: 100,
            cached_tokens: 20,
            thought_tokens: 10,
            output_tokens: 30,
            total_tokens: 160,
        };
        let u_partial = TokenUsage {
            prompt_tokens: 50,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 10,
            total_tokens: 60,
        };
        let u2 = TokenUsage {
            prompt_tokens: 200,
            cached_tokens: 50,
            thought_tokens: 15,
            output_tokens: 40,
            total_tokens: 305,
        };

        let model = Arc::new(ScriptedModel {
            turns: Mutex::new(VecDeque::from(vec![
                // Iteration 1 succeeds with a tool call.
                vec![
                    Ok(ModelStreamEvent::ToolCall(make_bash_call(
                        "call_1", "echo ok",
                    ))),
                    Ok(ModelStreamEvent::Done {
                        usage: Some(u1),
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ],
                // Iteration 2 emits partial Usage then fails transiently before Done.
                vec![
                    Ok(ModelStreamEvent::Usage(u_partial)),
                    Err(CoreError::Model("HTTP 503 transient outage".to_owned())),
                ],
                // Retry of Iteration 2 succeeds cleanly.
                vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "recovered cleanly".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        usage: Some(u2),
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ],
            ])),
        });
        let process = Arc::new(CountingBashProcess {
            run_calls: Arc::clone(&run_calls),
        });
        let mut agent = make_test_agent(model, process);

        let mut summary = TurnRunSummary::default();
        let first_attempt = futures::executor::block_on(agent.submit_prompt_into(
            "run echo",
            PromptMode::Normal,
            &mut summary,
        ));
        assert!(
            matches!(first_attempt, Err(CoreError::Model(ref m)) if m.contains("503")),
            "expected transient error on iteration 2, got {first_attempt:?}"
        );
        // Iteration 1 progress + partial iteration 2 usage must survive the error!
        assert_eq!(summary.model_turns, 1);
        assert_eq!(summary.tool_calls_executed, 1);
        assert_eq!(summary.total_usage, u1.saturating_add(u_partial));
        assert_eq!(
            summary.unpersisted_usage,
            normalize_attempt_usage_total(u_partial),
            "only the failed unpersisted attempt's usage may be counted in unpersisted_usage"
        );
        assert_eq!(summary.final_state, SessionState::Idle);
        assert_eq!(run_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Retry on the existing head accumulates cleanly into the same TurnRunSummary without
        // re-executing iteration 1's bash tool call.
        futures::executor::block_on(agent.run_pending_into(&mut summary)).expect("retry succeeds");
        assert_eq!(summary.model_turns, 2);
        assert_eq!(summary.tool_calls_executed, 1);
        assert_eq!(
            summary.total_usage,
            u1.saturating_add(u_partial).saturating_add(u2)
        );
        assert_eq!(
            summary.unpersisted_usage,
            normalize_attempt_usage_total(u_partial),
            "persisted retry attempt u2 must NOT be added to unpersisted_usage"
        );
        assert_eq!(summary.final_state, SessionState::Idle);
        assert_eq!(
            run_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "iteration 1 tool call must NOT re-execute on retry"
        );
    }

    #[test]
    fn ready_usage_or_done_racing_cancel_or_drain_closes_the_cap_without_another_poll() {
        struct CancelOnReady {
            control: AgentControlHandle,
            drain: bool,
            event: ModelStreamEvent,
        }

        #[async_trait::async_trait]
        impl ModelClient for CancelOnReady {
            async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<crate::ModelEventStream> {
                let prefix = futures::stream::iter([
                    Ok(ModelStreamEvent::Usage(TokenUsage {
                        prompt_tokens: 13,
                        output_tokens: 4,
                        total_tokens: 17,
                        ..TokenUsage::default()
                    })),
                    Ok(ModelStreamEvent::ToolCall(make_bash_call(
                        "buffered", "false",
                    ))),
                ]);
                let control = self.control.clone();
                let drain = self.drain;
                let mut event = Some(self.event.clone());
                Ok(Box::pin(prefix.chain(futures::stream::poll_fn(
                    move |_| {
                        let item = event.take().expect("polled after cancellation");
                        if drain {
                            control.request_drain_interrupt();
                        } else {
                            control.request_cancel(None);
                        }
                        std::task::Poll::Ready(Some(Ok(item)))
                    },
                ))))
            }
        }

        let expected = TokenUsage {
            prompt_tokens: 15,
            output_tokens: 6,
            cached_tokens: 3,
            total_tokens: 21,
            ..TokenUsage::default()
        };
        for drain in [false, true] {
            for event in [
                ModelStreamEvent::Usage(expected),
                ModelStreamEvent::Done {
                    usage: Some(expected),
                    finish_reason: Some("STOP".to_owned()),
                },
            ] {
                let mut agent = make_test_agent(Arc::new(StubModel), Arc::new(StubProcess));
                agent.deps.model = Arc::new(CancelOnReady {
                    control: agent.control_handle(),
                    drain,
                    event,
                });
                let summary = futures::executor::block_on(
                    agent.submit_prompt("cancel on usage", PromptMode::Normal),
                )
                .unwrap();
                assert!(summary.cancelled);
                assert_eq!(summary.total_usage, expected);
                assert_eq!(summary.unpersisted_usage, expected);
                assert_eq!(summary.tool_calls_executed, 0);
                assert_eq!(
                    summary.drain_interrupt_phase,
                    drain.then_some(DrainInterruptPhase::PurePreTool)
                );
                let branch = agent.tree().active_branch().unwrap();
                assert!(
                    !branch
                        .iter()
                        .any(|e| matches!(e.kind, EntryKind::AssistantTurn { .. }))
                );
                assert_eq!(
                    branch
                        .iter()
                        .any(|e| matches!(e.kind, EntryKind::Cancelled { .. })),
                    !drain
                );
                let mut budget = epsilon_proto::TokenBudget {
                    max_total_tokens: Some(21),
                    ..Default::default()
                };
                budget.saturating_record(summary.total_usage);
                assert!(budget.exceeded().is_some());
            }
        }
    }

    #[test]
    fn mid_stream_cancel_and_drain_interrupt_account_observed_usage_on_both_exits() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        #[derive(Clone, Copy)]
        enum CancelExitMode {
            /// Arm cancel and return `Poll::Pending` so `select_biased!` takes Exit (a).
            BeforeNextPoll,
            /// Arm cancel and return `Poll::Ready(Some(Ok(...)))` so post-item check takes Exit (b).
            AfterNextItem,
        }

        struct DeterministicCancelStream {
            step: usize,
            control: AgentControlHandle,
            exit_mode: CancelExitMode,
            is_drain: bool,
            emit_usage: bool,
        }

        impl futures::Stream for DeterministicCancelStream {
            type Item = CoreResult<ModelStreamEvent>;

            fn poll_next(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                let step = self.step;
                self.step += 1;
                if self.emit_usage {
                    match step {
                        0 => {
                            return Poll::Ready(Some(Ok(ModelStreamEvent::Usage(TokenUsage {
                                prompt_tokens: 13,
                                cached_tokens: 2,
                                thought_tokens: 0,
                                output_tokens: 4,
                                total_tokens: 17,
                            }))));
                        }
                        1 => {
                            // Latest cumulative frame with `total_tokens: 0` to verify normalization.
                            return Poll::Ready(Some(Ok(ModelStreamEvent::Usage(TokenUsage {
                                prompt_tokens: 15,
                                cached_tokens: 3,
                                thought_tokens: 0,
                                output_tokens: 6,
                                total_tokens: 0,
                            }))));
                        }
                        2 => {
                            if self.is_drain {
                                self.control.request_drain_interrupt();
                            } else {
                                self.control.request_cancel(Some("unit-cancel".to_owned()));
                            }
                            return match self.exit_mode {
                                CancelExitMode::BeforeNextPoll => Poll::Pending,
                                CancelExitMode::AfterNextItem => {
                                    Poll::Ready(Some(Ok(ModelStreamEvent::TextDelta {
                                        text: "ignored-after-cancel".to_owned(),
                                        thought_signature: None,
                                    })))
                                }
                            };
                        }
                        _ => return Poll::Pending,
                    }
                } else if step == 0 {
                    if self.is_drain {
                        self.control.request_drain_interrupt();
                    } else {
                        self.control
                            .request_cancel(Some("unit-cancel-zero".to_owned()));
                    }
                    return match self.exit_mode {
                        CancelExitMode::BeforeNextPoll => Poll::Pending,
                        CancelExitMode::AfterNextItem => {
                            Poll::Ready(Some(Ok(ModelStreamEvent::TextDelta {
                                text: "ignored-zero".to_owned(),
                                thought_signature: None,
                            })))
                        }
                    };
                }
                Poll::Pending
            }
        }

        struct DeterministicCancelModel {
            control: Mutex<Option<AgentControlHandle>>,
            exit_mode: CancelExitMode,
            is_drain: bool,
            emit_usage: bool,
        }

        #[async_trait::async_trait]
        impl ModelClient for DeterministicCancelModel {
            async fn stream_turn(
                &self,
                _req: ModelRequest,
            ) -> CoreResult<crate::seams::ModelEventStream> {
                let control = self
                    .control
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .expect("control wired");
                Ok(Box::pin(DeterministicCancelStream {
                    step: 0,
                    control,
                    exit_mode: self.exit_mode,
                    is_drain: self.is_drain,
                    emit_usage: self.emit_usage,
                }))
            }
        }

        for exit_mode in [
            CancelExitMode::BeforeNextPoll,
            CancelExitMode::AfterNextItem,
        ] {
            for is_drain in [false, true] {
                for emit_usage in [true, false] {
                    let model = Arc::new(DeterministicCancelModel {
                        control: Mutex::new(None),
                        exit_mode,
                        is_drain,
                        emit_usage,
                    });
                    let process = Arc::new(CountingBashProcess {
                        run_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    });
                    let mut agent = make_test_agent(model.clone(), process);
                    *model.control.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(agent.control_handle());

                    let summary = futures::executor::block_on(
                        agent.submit_prompt("cancel test", PromptMode::Normal),
                    )
                    .expect("cancelled cleanly");

                    assert!(summary.cancelled);
                    assert_eq!(summary.final_state, SessionState::Idle);
                    let expected = if emit_usage {
                        TokenUsage {
                            prompt_tokens: 15,
                            cached_tokens: 3,
                            thought_tokens: 0,
                            output_tokens: 6,
                            total_tokens: 21,
                        }
                    } else {
                        TokenUsage::default()
                    };
                    assert_eq!(summary.total_usage, expected);
                    assert_eq!(summary.unpersisted_usage, expected);

                    let branch = agent.tree().active_branch().unwrap();
                    assert!(
                        !branch
                            .iter()
                            .any(|e| matches!(e.kind, EntryKind::AssistantTurn { .. }))
                    );
                    if is_drain {
                        assert_eq!(
                            summary.drain_interrupt_phase,
                            Some(DrainInterruptPhase::PurePreTool)
                        );
                        assert!(
                            !branch
                                .iter()
                                .any(|e| matches!(e.kind, EntryKind::Cancelled { .. }))
                        );
                    } else {
                        assert_eq!(summary.drain_interrupt_phase, None);
                        assert!(
                            branch
                                .iter()
                                .any(|e| matches!(e.kind, EntryKind::Cancelled { .. }))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bash_tool_injects_tool_call_id_and_scope_env_vars_and_flushes_card_refs() {
        use epsilon_proto::CardRefRole;

        let captured_env: Arc<Mutex<Option<BTreeMap<String, String>>>> = Arc::new(Mutex::new(None));
        let control_slot: Arc<Mutex<Option<AgentControlHandle>>> = Arc::new(Mutex::new(None));

        struct EnvCapturingProcess {
            captured_env: Arc<Mutex<Option<BTreeMap<String, String>>>>,
            control_slot: Arc<Mutex<Option<AgentControlHandle>>>,
        }

        #[async_trait::async_trait]
        impl ProcessRunner for EnvCapturingProcess {
            async fn run_bash(
                &self,
                req: BashRunRequest,
                _on_output: Option<UnboundedSender<BashOutputEvent>>,
            ) -> CoreResult<crate::BashRunResult> {
                *self.captured_env.lock().unwrap() = Some(req.env.clone());
                if let Some(ctrl) = self.control_slot.lock().unwrap().as_ref() {
                    ctrl.enqueue_card_ref(
                        Some(EntryId::from("ent_cardref_1")),
                        EntryKind::CardRef {
                            scope_id: ScopeId::new("scope-alpha").unwrap(),
                            card_id: "art_123".to_owned(),
                            role: CardRefRole::Produced,
                            tool_call_id: req.env.get("EPSILON_TOOL_CALL_ID").cloned(),
                            title: Some("report.md".to_owned()),
                            media_type: Some("text/markdown".to_owned()),
                            file_count: Some(1),
                        },
                    );
                }
                Ok(crate::BashRunResult {
                    exit_code: Some(0),
                    tail_output: "shown: art_123\n".to_owned(),
                    truncated: false,
                    spilled_log_path: None,
                    backgrounded_task: None,
                    cancelled: false,
                    direnv_notice: None,
                })
            }

            async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
                unreachable!()
            }
            async fn task_status(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<TaskInfo> {
                unreachable!()
            }
            async fn send_input(
                &self,
                _task_id: &epsilon_proto::TaskId,
                _input: &str,
            ) -> CoreResult<()> {
                unreachable!()
            }
            async fn kill_task(&self, _task_id: &epsilon_proto::TaskId) -> CoreResult<()> {
                unreachable!()
            }
            async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
                Ok(false)
            }
        }

        let model = Arc::new(ScriptedModel {
            turns: Mutex::new(VecDeque::from(vec![
                vec![
                    Ok(ModelStreamEvent::ToolCall(make_bash_call(
                        "call_show_42",
                        "epsilon show report.md",
                    ))),
                    Ok(ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ],
                vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "Done".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ],
            ])),
        });
        let process = Arc::new(EnvCapturingProcess {
            captured_env: Arc::clone(&captured_env),
            control_slot: Arc::clone(&control_slot),
        });
        let deps = AgentRuntimeDeps {
            clock: Arc::new(StubClock),
            rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
            fs: Arc::new(StubFs::default()),
            process,
            model,
        };
        let cfg = AgentLoopConfig::new("/sess.jsonl", "/repo", "/state/logs", "/state/daemon.sock")
            .with_scope_id(ScopeId::new("scope-alpha").unwrap());
        let mut agent = futures::executor::block_on(AgentLoop::create(
            deps,
            cfg,
            Some(SessionId::from("sess_env_test")),
            "proj",
            ModelConfig::new("gemini-2.5-pro"),
            None,
        ))
        .expect("create agent");
        *control_slot.lock().unwrap() = Some(agent.control_handle());

        futures::executor::block_on(agent.submit_prompt("show report", PromptMode::Normal))
            .expect("turn succeeds");

        let env = captured_env.lock().unwrap().clone().expect("bash invoked");
        assert_eq!(
            env.get("EPSILON_TOOL_CALL_ID").map(String::as_str),
            Some("call_show_42")
        );
        assert_eq!(
            env.get("EPSILON_SCOPE").map(String::as_str),
            Some("scope-alpha")
        );
        let branch = agent.tree().active_branch().expect("active branch");
        let card_refs: Vec<_> = branch
            .into_iter()
            .filter(|e| matches!(e.kind, EntryKind::CardRef { .. }))
            .collect();
        assert_eq!(card_refs.len(), 1);
        assert_eq!(card_refs[0].id.as_str(), "ent_cardref_1");
        if let EntryKind::CardRef {
            scope_id,
            card_id,
            tool_call_id,
            ..
        } = &card_refs[0].kind
        {
            assert_eq!(scope_id.as_str(), "scope-alpha");
            assert_eq!(card_id, "art_123");
            assert_eq!(tool_call_id.as_deref(), Some("call_show_42"));
        } else {
            panic!("expected CardRef");
        }
    }
}
