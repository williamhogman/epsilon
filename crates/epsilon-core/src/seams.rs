use std::collections::BTreeMap;
use std::pin::Pin;

use async_trait::async_trait;
use epsilon_proto::{
    AssistantPart, DirenvMode, ImageAttachment, McpCallResult, McpServerInfo, McpToolInfo,
    ModelConfig, SessionId, StreamChannel, StreamWatchdogPhase, TaskId, TaskInfo, TokenUsage,
    ToolCall, ToolDefinition, ToolResult, WorkspaceMode,
};
use futures::Stream;
use futures::channel::mpsc::UnboundedSender;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreResult;
pub use crate::liveness::WorktreeLivenessInspector;

pub use epsilon_crypto::Clock;

/// Deterministic or OS-backed randomness source for IDs and backoff jitter (`PR-01`).
pub trait RngSource: Send + Sync {
    /// Next 64-bit random integer.
    fn next_u64(&self) -> u64;

    /// Generate a prefixed identifier using `next_u64`.
    fn next_id(&self, prefix: &str) -> String {
        format!("{prefix}-{:016x}", self.next_u64())
    }
}

/// Filesystem seam for JSONL session logs, skills/AGENTS discovery, images, and spilled logs.
#[async_trait]
pub trait WorkspaceFs: Send + Sync {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>>;
    async fn read_to_string(&self, path: &str) -> CoreResult<String>;
    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()>;
    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()>;
    async fn exists(&self, path: &str) -> CoreResult<bool>;
    /// List directory entry names in deterministic sorted order.
    async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>>;
    async fn create_dir_all(&self, path: &str) -> CoreResult<()>;
    async fn remove_file(&self, path: &str) -> CoreResult<()>;
}

/// Request payload passed to `ProcessRunner::run_bash` and `spawn_background`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashRunRequest {
    pub session_id: SessionId,
    pub call_id: String,
    pub command: String,
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub background: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
}

/// One live output chunk emitted while a `bash` invocation is running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashOutputEvent {
    pub channel: StreamChannel,
    pub chunk: String,
}

/// Completion or background-handoff summary returned by `ProcessRunner::run_bash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashRunResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub tail_output: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spilled_log_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backgrounded_task: Option<TaskInfo>,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_notice: Option<String>,
}

/// Process execution seam for fresh `bash` commands and daemon-supervised background tasks (ADR 0003).
#[async_trait]
pub trait ProcessRunner: Send + Sync {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult>;

    async fn spawn_background(&self, req: BashRunRequest) -> CoreResult<TaskInfo>;
    async fn task_status(&self, task_id: &TaskId) -> CoreResult<TaskInfo>;
    async fn send_input(&self, task_id: &TaskId, input: &str) -> CoreResult<()>;
    async fn kill_task(&self, task_id: &TaskId) -> CoreResult<()>;
    async fn cancel_foreground(&self, session_id: &SessionId) -> CoreResult<bool>;
}

/// Message role in a projected Gemini conversation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelMessageRole {
    User,
    Model,
    Tool,
}

/// Structured content part inside a projected Gemini turn message (ADR 0009, PR-07).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModelPart {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    Thought {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    FunctionCall(ToolCall),
    FunctionResponse(ToolResult),
    InlineImage(ImageAttachment),
}

impl From<AssistantPart> for ModelPart {
    fn from(part: AssistantPart) -> Self {
        match part {
            AssistantPart::Text {
                text,
                thought_signature,
            } => Self::Text {
                text,
                thought_signature,
            },
            AssistantPart::Thought {
                text,
                thought_signature,
            } => Self::Thought {
                text,
                thought_signature,
            },
            AssistantPart::ToolCall(call) => Self::FunctionCall(call),
        }
    }
}

impl From<&AssistantPart> for ModelPart {
    fn from(part: &AssistantPart) -> Self {
        part.clone().into()
    }
}

/// One projected conversation turn sent to `ModelClient::stream_turn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelMessage {
    pub role: ModelMessageRole,
    pub parts: Vec<ModelPart>,
}

/// Full native Gemini turn request passed across the `ModelClient` seam (ADR 0009).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRequest {
    pub model: ModelConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_instruction: Option<String>,
    pub contents: Vec<ModelMessage>,
    pub tools: Vec<ToolDefinition>,
}

/// Native streaming events emitted by `ModelClient::stream_turn` (ADR 0009, PR-07).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ModelStreamEvent {
    TextDelta {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    ThoughtDelta {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    ToolCall(ToolCall),
    Usage(TokenUsage),
    /// Wire-liveness and phase progress update emitted by streaming providers when buffered
    /// deltas, server-tool phases, or SSE `:` keepalive comments arrive without emitting a
    /// semantic content delta (Proposed ADR 0026).
    StreamProgress {
        phase: StreamWatchdogPhase,
        wire_bytes_received: u64,
        #[serde(default)]
        is_comment_only: bool,
    },
    Done {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<TokenUsage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_reason: Option<String>,
    },
}

/// Boxed async stream of native model events.
pub type ModelEventStream = Pin<Box<dyn Stream<Item = CoreResult<ModelStreamEvent>> + Send>>;

/// Provider seam implemented by `epsilon-gemini` (REST/SSE) and `epsilon-sim` (scripted replay).
#[async_trait]
pub trait ModelClient: Send + Sync {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream>;
}

/// Handle representing a provisioned swarm worker workspace (ADR 0008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceHandle {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub mode: WorkspaceMode,
    pub backend: String,
}

/// Dirty-state report returned by `WorkspaceBackend::is_dirty` (`PR-09`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyStatus {
    pub is_dirty: bool,
    #[serde(default)]
    pub uncommitted_files: Vec<String>,
    #[serde(default)]
    pub unmerged_commits: usize,
}

impl DirtyStatus {
    /// Returns true if any dirty indicator, uncommitted file, or unmerged commit is present (`PR-09`).
    pub fn has_uncommitted_work(&self) -> bool {
        self.is_dirty || !self.uncommitted_files.is_empty() || self.unmerged_commits > 0
    }
}

/// Salvage summary produced when preserving uncommitted worker state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SalvageReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_path: Option<String>,
    #[serde(default)]
    pub preserved_files: Vec<String>,
    pub notes: String,
}

/// Workspace isolation seam implemented by `HyperrepoBackend`, `GitWorktreeBackend`, and `FakeWorkspaceBackend` (ADR 0008).
#[async_trait]
pub trait WorkspaceBackend: Send + Sync {
    fn name(&self) -> &'static str;
    async fn detect(&self, repo_path: &str) -> CoreResult<bool>;
    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle>;
    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle>;
    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus>;
    /// Inspect dirty status while treating commits reachable from `extra_merged_refs` (in
    /// addition to the main repository HEAD) as merged (`PR-09`, Card #166).
    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        _extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        self.is_dirty(handle).await
    }
    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()>;
    /// Remove a workspace while treating commits reachable from `extra_merged_refs` (in
    /// addition to the main repository HEAD) as merged during the `PR-09` guard (Card #166).
    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        _extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        self.remove(handle, force).await
    }
    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport>;
}

/// Fault-isolated MCP bridge seam implemented by `epsilon-mcp` and `FakeMcpClient` (ADR 0006, PR-04).
#[async_trait]
pub trait McpClient: Send + Sync {
    async fn list_servers(&self) -> CoreResult<Vec<McpServerInfo>>;
    async fn list_tools(&self, server: &str, filter: Option<&str>) -> CoreResult<Vec<McpToolInfo>>;
    async fn call_tool(
        &self,
        server: &str,
        tool: &str,
        arguments: Value,
    ) -> CoreResult<McpCallResult>;
    async fn restart_server(&self, server: &str) -> CoreResult<McpServerInfo>;
}

/// Verified descendant signal target ordered deepest-leaf-first for graduated teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SignalTarget {
    pub identity: crate::liveness::ProcessIdentity,
    pub pgid: i32,
    pub depth: u32,
}

/// Outcome of a verified `SIGTERM` or `SIGKILL` tree signaling pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalDeliveryOutcome {
    #[serde(default)]
    pub signaled_pids: Vec<u32>,
    /// PIDs skipped because kernel `start_token` changed (PID reuse prevented!).
    #[serde(default)]
    pub skipped_reused_pids: Vec<u32>,
    #[serde(default)]
    pub surviving_pids: Vec<u32>,
    /// Subset of `surviving_pids` stuck in uninterruptible kernel sleep (`STAT D`, **F1-H6**).
    #[serde(default)]
    pub d_state_survivor_pids: Vec<u32>,
}

/// Outcome of Level-4 post-kill stdout/stderr pipe-leak check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeLeakCheckOutcome {
    pub drained_cleanly: bool,
    #[serde(default)]
    pub leaked_pipe_pids: Vec<u32>,
}

/// Cross-platform OS process-tree telemetry sampler seam (Proposed ADR 0026, `PR-01`).
///
/// Implemented by OS samplers in `epsilon-daemon` and `FakeProcessTelemetrySampler` in
/// `epsilon-sim`. `epsilon-core` never performs direct `/proc` or `libproc` I/O.
#[async_trait]
pub trait ProcessTelemetrySampler: Send + Sync {
    async fn sample_tree(
        &self,
        session_id: &SessionId,
        root: crate::liveness::ProcessIdentity,
        tier2_deep: bool,
    ) -> CoreResult<crate::liveness::ProcessTreeSample>;
}

/// Pre-interrupt forensic capture and graduated signal-delivery seam (Proposed ADR 0026, `PR-01`).
#[async_trait]
pub trait ProcessInspector: Send + Sync {
    async fn capture_forensics(
        &self,
        session_id: &SessionId,
        root: crate::liveness::ProcessIdentity,
        fault_class: epsilon_proto::FaultClass,
        deduplicated_tail: &str,
    ) -> CoreResult<epsilon_proto::ForensicBundle>;

    async fn send_sigterm_tree(
        &self,
        root: crate::liveness::ProcessIdentity,
        targets: &[SignalTarget],
        send_sigcont: bool,
    ) -> CoreResult<SignalDeliveryOutcome>;

    async fn send_sigkill_tree(
        &self,
        root: crate::liveness::ProcessIdentity,
        targets: &[SignalTarget],
    ) -> CoreResult<SignalDeliveryOutcome>;

    async fn check_pipe_leak(
        &self,
        session_id: &SessionId,
        root: crate::liveness::ProcessIdentity,
    ) -> CoreResult<PipeLeakCheckOutcome>;
}
