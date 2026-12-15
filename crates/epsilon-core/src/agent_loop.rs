use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use epsilon_proto::{
    AssistantPart, BashArgs, CoreTool, DaemonEvent, EntryId, EntryKind, ImageAttachment,
    ModelConfig, PromptMode, SessionEntry, SessionId, SessionMeta, SessionState, SwarmId,
    SystemNoticeKind, TaskInfo, TokenUsage, ToolCall, ToolResult, ViewImageArgs,
};
use futures::StreamExt;
use futures::channel::mpsc::UnboundedSender;
use serde::{Deserialize, Serialize};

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

/// Compute the deterministic 80% soft budget warning iteration threshold for `max_turn_iterations`.
///
/// Returns `None` when `max_turn_iterations < 5`.
pub(crate) fn soft_budget_warning_threshold(max_turn_iterations: usize) -> Option<usize> {
    if max_turn_iterations < 5 {
        return None;
    }
    Some((max_turn_iterations / 5) * 4 + ((max_turn_iterations % 5) * 4) / 5)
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
            system_instruction: None,
            bash_tail_max_bytes: DEFAULT_BASH_TAIL_MAX_BYTES,
            view_image_max_bytes: DEFAULT_VIEW_IMAGE_MAX_BYTES,
            max_turn_iterations: DEFAULT_MAX_TURN_ITERATIONS,
            is_reflector: false,
        }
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
    User { text: String, mode: PromptMode },
    Notice(QueuedSystemNotice),
}

#[derive(Debug, Default)]
struct ControlState {
    steer_queue: VecDeque<QueuedInput>,
    follow_up_queue: VecDeque<QueuedInput>,
    cancel_requested: bool,
    cancel_reason: Option<String>,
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
        self.lock().steer_queue.push_back(QueuedInput::User {
            text: text.into(),
            mode: PromptMode::Steer,
        });
    }

    /// Enqueue a `follow_up` message that waits for `SessionState::Idle` (`PR-10`).
    pub fn enqueue_follow_up(&self, text: impl Into<String>) {
        self.lock().follow_up_queue.push_back(QueuedInput::User {
            text: text.into(),
            mode: PromptMode::FollowUp,
        });
    }

    /// Enqueue a reactive `SystemNotice` either urgently (steer queue) or normally (follow-up queue).
    pub fn enqueue_system_notice(&self, notice: QueuedSystemNotice, urgent: bool) {
        let mut guard = self.lock();
        if urgent {
            guard.steer_queue.push_back(QueuedInput::Notice(notice));
        } else {
            guard.follow_up_queue.push_back(QueuedInput::Notice(notice));
        }
    }

    /// Request explicit cancellation of the active turn / foreground tool.
    pub fn request_cancel(&self, reason: Option<String>) {
        let mut guard = self.lock();
        guard.cancel_requested = true;
        guard.cancel_reason = reason;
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

    fn pop_follow_up(&self) -> Option<QueuedInput> {
        self.lock().follow_up_queue.pop_front()
    }

    fn take_cancel(&self) -> Option<Option<String>> {
        let mut guard = self.lock();
        if guard.cancel_requested {
            guard.cancel_requested = false;
            Some(guard.cancel_reason.take())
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

/// Summary returned after an `AgentLoop` run cycle settles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TurnRunSummary {
    pub model_turns: usize,
    pub tool_calls_executed: usize,
    pub tool_calls_skipped: usize,
    pub cancelled: bool,
    pub total_usage: TokenUsage,
    pub final_state: SessionState,
}

/// Pure deterministic agent loop state machine over `Clock`, `RngSource`, `WorkspaceFs`,
/// `ProcessRunner`, and `ModelClient` (ADR 0003, ADR 0004, PR-01, PR-02, PR-03, PR-10).
pub struct AgentLoop {
    deps: AgentRuntimeDeps,
    config: AgentLoopConfig,
    session_id: SessionId,
    model_config: ModelConfig,
    state: SessionState,
    tree: SessionTree,
    control: AgentControlHandle,
    event_tx: Option<UnboundedSender<DaemonEvent>>,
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
        };

        let mut agent = Self {
            deps,
            config,
            session_id,
            model_config: model,
            state: SessionState::Idle,
            tree: SessionTree::new(),
            control: AgentControlHandle::new(),
            event_tx: None,
        };

        agent
            .append_entry_with_id(root_id, None, now_ms, EntryKind::SessionMeta(meta))
            .await?;
        Ok(agent)
    }

    /// Reload an existing durable session JSONL tree from `WorkspaceFs` (PR-02, PR-08).
    ///
    /// Fails closed on corrupt JSONL lines or missing `SessionMeta` root.
    pub async fn load(deps: AgentRuntimeDeps, config: AgentLoopConfig) -> CoreResult<Self> {
        let raw = deps.fs.read_to_string(&config.session_path).await?;
        let tree = SessionTree::from_jsonl(&raw)?;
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

        Ok(Self {
            deps,
            config,
            session_id: meta.session_id.clone(),
            model_config: active_model,
            state: SessionState::Idle,
            tree,
            control: AgentControlHandle::new(),
            event_tx: None,
        })
    }

    /// Attach an event sink to observe all `DaemonEvent` emissions in exact deterministic order.
    pub fn set_event_sink(&mut self, tx: Option<UnboundedSender<DaemonEvent>>) {
        self.event_tx = tx;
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

    /// Switch the active branch pointer (`/tree`) without mutating prior history (`PR-02`).
    ///
    /// Optionally appends a `BranchSummary` entry documenting the abandoned head.
    pub async fn switch_branch(
        &mut self,
        target_id: &EntryId,
        summary: Option<String>,
    ) -> CoreResult<Option<EntryId>> {
        let previous = self.tree.switch_branch(target_id)?;
        self.emit(DaemonEvent::BranchSwitched {
            session_id: self.session_id.clone(),
            previous_head_id: previous.clone(),
            new_head_id: target_id.clone(),
        });

        // Recompute active model along the new branch.
        let branch = self.tree.active_branch()?;
        if let Some(EntryKind::SessionMeta(meta)) = branch.first().map(|e| &e.kind) {
            let mut active = meta.model.clone();
            for entry in &branch {
                if let EntryKind::ModelChange { model } = &entry.kind {
                    active = model.clone();
                }
            }
            self.model_config = active;
        }

        if let (Some(summary_text), Some(abandoned_head_id)) = (summary, previous.clone()) {
            self.append_entry(EntryKind::BranchSummary {
                summary: summary_text,
                abandoned_head_id,
            })
            .await?;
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
    /// finishes so the agent wakes reactively without polling (`PR-03`, ADR 0003, ADR 0007).
    pub async fn deliver_task_completed(&mut self, task: &TaskInfo) -> CoreResult<SessionEntry> {
        let mut metadata = BTreeMap::new();
        metadata.insert("task_id".to_owned(), task.id.as_str().to_owned());
        metadata.insert("command".to_owned(), task.command.clone());
        if let Some(log_path) = &task.log_path {
            metadata.insert("log_path".to_owned(), log_path.clone());
        }
        let body = format!(
            "Background task {} (`{}`) finished with state {:?}. Log: {}",
            task.id,
            task.command,
            task.state,
            task.log_path.as_deref().unwrap_or("none")
        );
        self.emit(DaemonEvent::TaskExited { task: task.clone() });
        self.deliver_system_notice(
            SystemNoticeKind::TaskCompleted,
            format!("task:{}", task.id),
            body,
            metadata,
        )
        .await
    }

    /// Explicitly cancel any active foreground process and append a durable `Cancelled` entry.
    pub async fn cancel(&mut self, reason: Option<String>) -> CoreResult<SessionEntry> {
        let _ = self.deps.process.cancel_foreground(&self.session_id).await;
        let _ = self.control.take_cancel();
        let entry = self.append_entry(EntryKind::Cancelled { reason }).await?;
        self.transition_state(SessionState::Idle);
        Ok(entry)
    }

    /// Run lossless compaction (`PR-02`, ADR 0004): invoke `ModelClient` with an optional focus
    /// prompt to summarize active context and append a `Compaction` node without mutating history.
    pub async fn compact(&mut self, focus: Option<&str>) -> CoreResult<SessionEntry> {
        let replaces_through_id = self.tree.head_id().cloned().ok_or_else(|| {
            CoreError::InvalidState("cannot compact an empty session tree".to_owned())
        })?;

        self.transition_state(SessionState::Compacting);

        let result = async {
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

            let mut stream = self.deps.model.stream_turn(req).await?;
            let mut summary = String::new();
            while let Some(item) = stream.next().await {
                match item? {
                    ModelStreamEvent::TextDelta { text, .. } => summary.push_str(&text),
                    ModelStreamEvent::Done { .. } => break,
                    ModelStreamEvent::ThoughtDelta { .. }
                    | ModelStreamEvent::ToolCall(_)
                    | ModelStreamEvent::Usage(_) => {}
                }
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
        self.append_entry(EntryKind::UserMessage {
            text: text.into(),
            mode,
        })
        .await?;
        self.run_pending().await
    }

    /// Execute model/tool turns from the current `head_id` until no further tool calls, `steer`
    /// items, or `follow_up` items remain (or until explicitly cancelled).
    ///
    /// Always restores `SessionState::Idle` on error paths so the session never stays stuck in
    /// `Streaming` or `RunningTool`.
    pub async fn run_pending(&mut self) -> CoreResult<TurnRunSummary> {
        let result = self.run_pending_inner().await;
        if result.is_err() {
            self.transition_state(SessionState::Idle);
        }
        result
    }

    async fn run_pending_inner(&mut self) -> CoreResult<TurnRunSummary> {
        let mut summary = TurnRunSummary::default();
        let max_turns = self.config.max_turn_iterations;
        let soft_warning_at = soft_budget_warning_threshold(max_turns);
        let mut budget_warning_emitted = false;

        loop {
            if let Some(reason) = self.control.take_cancel() {
                let _ = self.cancel(reason).await?;
                summary.cancelled = true;
                summary.final_state = self.state;
                return Ok(summary);
            }

            if summary.model_turns >= max_turns {
                self.transition_state(SessionState::Idle);
                return Err(CoreError::InvalidState(format!(
                    "exceeded max_turn_iterations ({max_turns})"
                )));
            }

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

            // 1. Streaming phase.
            self.transition_state(SessionState::Streaming);
            self.emit(DaemonEvent::TurnStarted {
                session_id: self.session_id.clone(),
                turn_entry_id: self.tree.head_id().cloned(),
            });

            let request = self.project_model_request()?;
            let mut stream = self.deps.model.stream_turn(request).await?;
            let mut parts: Vec<AssistantPart> = Vec::new();
            let mut usage: Option<TokenUsage> = None;
            let mut finish_reason: Option<String> = None;
            let mut steered_mid_stream = false;

            while let Some(item) = stream.next().await {
                if let Some(reason) = self.control.take_cancel() {
                    let _ = self.cancel(reason).await?;
                    summary.cancelled = true;
                    summary.final_state = self.state;
                    return Ok(summary);
                }

                if self.control.has_pending_steer() {
                    steered_mid_stream = true;
                    break;
                }

                match item? {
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
                        break;
                    }
                }
            }

            summary.model_turns += 1;
            if let Some(u) = usage {
                summary.total_usage = summary.total_usage.saturating_add(u);
            }

            let tool_calls: Vec<ToolCall> = parts
                .iter()
                .filter_map(|part| match part {
                    AssistantPart::ToolCall(call) => Some(call.clone()),
                    AssistantPart::Text { .. } | AssistantPart::Thought { .. } => None,
                })
                .collect();

            let has_visible_output = parts.iter().any(|part| match part {
                AssistantPart::Text { text, .. } => !text.is_empty(),
                AssistantPart::ToolCall(_) => true,
                AssistantPart::Thought { .. } => false,
            });

            // Persist canonical AssistantTurn unless a mid-stream steer aborted it before any
            // non-empty Text or ToolCall part was received (preventing empty or thought-only
            // partial turns from corrupting the JSONL session tree).
            if has_visible_output || !steered_mid_stream {
                let turn_entry = self
                    .append_entry(EntryKind::AssistantTurn {
                        parts,
                        usage,
                        finish_reason,
                    })
                    .await?;
                self.emit(DaemonEvent::TurnCompleted {
                    session_id: self.session_id.clone(),
                    entry_id: turn_entry.id,
                    usage,
                });
            }

            // 2. Tool execution phase (if any tool calls were emitted).
            if !tool_calls.is_empty() {
                self.transition_state(SessionState::RunningTool);
                let mut steered = steered_mid_stream || self.control.has_pending_steer();

                for (idx, call) in tool_calls.iter().enumerate() {
                    if let Some(reason) = self.control.take_cancel() {
                        self.append_cancelled_skipped_results(&tool_calls[idx..], &mut summary)
                            .await?;
                        let _ = self.cancel(reason).await?;
                        summary.cancelled = true;
                        summary.final_state = self.state;
                        return Ok(summary);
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

                    if bash_cancelled || self.control.is_cancel_requested() {
                        let reason = self.control.take_cancel().flatten();
                        self.append_cancelled_skipped_results(&tool_calls[idx + 1..], &mut summary)
                            .await?;
                        let _ = self.cancel(reason).await?;
                        summary.cancelled = true;
                        summary.final_state = self.state;
                        return Ok(summary);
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

            // 3. No tool calls in this turn. Check steer queue first (urgent), else settle to Idle
            // and drain follow-up queue in FIFO order (PR-10).
            let steers = self.control.drain_steer();
            if !steers.is_empty() {
                for item in steers {
                    self.append_queued_input(item).await?;
                }
                continue;
            }

            self.transition_state(SessionState::Idle);

            if let Some(follow_up) = self.control.pop_follow_up() {
                self.append_queued_input(follow_up).await?;
                continue;
            }

            summary.final_state = self.state;
            return Ok(summary);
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
        let projected = self.tree.project_context()?;
        let contents = project_session_entries(&projected);

        Ok(ModelRequest {
            model: self.model_config.clone(),
            system_instruction: self.config.system_instruction.clone(),
            contents,
            tools: ToolRegistry::tool_definitions(),
        })
    }

    async fn execute_tool_call(&self, call: &ToolCall) -> CoreResult<(ToolResult, bool)> {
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

    async fn execute_bash(&self, call: &ToolCall) -> CoreResult<(ToolResult, bool)> {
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
        if let Some(swarm_id) = &self.config.swarm_id {
            env.insert("EPSILON_SWARM".to_owned(), swarm_id.as_str().to_owned());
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

        let (out_tx, mut out_rx) = futures::channel::mpsc::unbounded::<BashOutputEvent>();
        let run_fut = async {
            let tx = out_tx;
            self.deps.process.run_bash(req, Some(tx)).await
        };
        let drain_fut = async {
            let mut streamed = String::new();
            while let Some(ev) = out_rx.next().await {
                streamed.push_str(&ev.chunk);
                self.emit(DaemonEvent::BashOutputChunk {
                    session_id: self.session_id.clone(),
                    call_id: call.id.clone(),
                    task_id: None,
                    channel: ev.channel,
                    chunk: ev.chunk,
                });
            }
            streamed
        };
        let (run_res, streamed_full) = futures::future::join(run_fut, drain_fut).await;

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

        let full_output = if streamed_full.len() > res.tail_output.len() {
            streamed_full
        } else {
            res.tail_output.clone()
        };

        let exceeded_cap = full_output.len() > self.config.bash_tail_max_bytes;
        let was_truncated = res.truncated || exceeded_cap;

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
                    Some(path)
                }
            }
        } else {
            res.spilled_log_path
        };

        let (bounded_output, _, used_head_tail) = truncate_head_tail_utf8_inner(
            &full_output,
            self.config.bash_tail_max_bytes,
            spilled_log_path.as_deref(),
        );

        let output = if used_head_tail {
            bounded_output
        } else if let Some(ref spill) = spilled_log_path {
            format!(
                "[output truncated to last {} bytes; full log: {spill}]\n{bounded_output}",
                bounded_output.len()
            )
        } else {
            bounded_output
        };

        let is_error = res.cancelled || res.exit_code.is_some_and(|code| code != 0);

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
        let bytes = match self.deps.fs.read_bytes(&resolved_path).await {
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
            QueuedInput::User { text, mode } => {
                self.append_entry(EntryKind::UserMessage { text, mode })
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
        let id = EntryId::from(self.deps.rng.next_id("ent"));
        let parent_id = self.tree.head_id().cloned();
        let ts_ms = self.deps.clock.now_ms();
        self.append_entry_with_id(id, parent_id, ts_ms, kind).await
    }

    async fn append_entry_with_id(
        &mut self,
        id: EntryId,
        parent_id: Option<EntryId>,
        ts_ms: u64,
        kind: EntryKind,
    ) -> CoreResult<SessionEntry> {
        let entry = SessionEntry {
            id,
            parent_id,
            ts_ms,
            kind,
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

/// Coalesce streaming `ThoughtDelta` while preserving exact `thought_signature` boundaries (`PR-07`).
fn push_thought_delta(
    parts: &mut Vec<AssistantPart>,
    text: String,
    thought_signature: Option<String>,
) {
    if let Some(AssistantPart::Thought {
        text: prev_text,
        thought_signature: prev_sig,
    }) = parts.last_mut()
        && prev_sig.is_none()
    {
        prev_text.push_str(&text);
        *prev_sig = thought_signature;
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
    if let Some(AssistantPart::Text {
        text: prev_text,
        thought_signature: prev_sig,
    }) = parts.last_mut()
        && prev_sig.is_none()
    {
        prev_text.push_str(&text);
        *prev_sig = thought_signature;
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

    let mut tail_start = text.len().saturating_sub(tail_budget).max(head_end);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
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

/// Pure-Rust standard RFC 4648 base64 encoder (zero extra dependencies).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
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

fn project_session_entries(projected: &[&SessionEntry]) -> Vec<ModelMessage> {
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
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        pending_calls.push(call.clone());
                    }
                }
                contents.push(ModelMessage {
                    role: ModelMessageRole::Model,
                    parts: parts.iter().map(ModelPart::from).collect(),
                });
            }
            EntryKind::ToolCall(call) => {
                if !pending_tool_parts.is_empty() {
                    flush_tool_parts(&mut pending_calls, &mut pending_tool_parts, &mut contents);
                }
                pending_calls.push(call.clone());
                contents.push(ModelMessage {
                    role: ModelMessageRole::Model,
                    parts: vec![ModelPart::FunctionCall(call.clone())],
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
            }),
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
                },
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
                },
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
            },
            // c1 finished and persisted, then process crashed before c2 wrote a result.
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e2")),
                ts_ms: 4,
                kind: EntryKind::ToolResult(r1.clone()),
            },
            // After reload, user sends a follow-up message.
            SessionEntry {
                id: EntryId::from("e4"),
                parent_id: Some(EntryId::from("e3")),
                ts_ms: 5,
                kind: EntryKind::UserMessage {
                    text: "continue".to_owned(),
                    mode: PromptMode::Normal,
                },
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
                },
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
            },
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e2")),
                ts_ms: 4,
                kind: EntryKind::ToolResult(r1.clone()),
            },
            SessionEntry {
                id: EntryId::from("e4"),
                parent_id: Some(EntryId::from("e3")),
                ts_ms: 5,
                kind: EntryKind::ToolResult(r2.clone()),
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
}
