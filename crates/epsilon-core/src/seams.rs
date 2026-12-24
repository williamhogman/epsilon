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
    /// Optional explicit override for whether `fd 0` (`stdin`) stays open as a daemon-held pipe
    /// (`Some(true)`) or is attached to `/dev/null` (`Some(false)`). When `None`, search CLIs
    /// that sniff `fd 0` (`rg`, `ag`, `ack`, `ugrep`, `grep`, etc.) receive `/dev/null` in both
    /// foreground and background so they never hang on an open pipe, while all other commands
    /// keep `stdin` piped so existing auto-backgrounded and background `task.input` workflows
    /// work with zero new parameter required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_open: Option<bool>,
}

/// Returns `true` when `command` invokes a search CLI tool (such as `rg`, `ag`, `ack`, `ugrep`,
/// or `grep`) as the leading command of a shell segment without an explicit shell `read` stage.
///
/// Search tools inspect `fstat(0)`: when `fd 0` is a pipe (`S_ISFIFO`) rather than `/dev/null`
/// (`S_ISCHR`), they read stdin until EOF instead of searching the working directory and hang
/// indefinitely when `fd 0` is an open daemon-held pipe.
pub fn command_sniffs_fd0_non_interactively(command: &str) -> bool {
    let mut saw_search_tool = false;
    let mut saw_interactive_read = false;
    scan_fd0_command(command, 0, &mut saw_search_tool, &mut saw_interactive_read);
    saw_search_tool && !saw_interactive_read
}

fn scan_fd0_command(
    command: &str,
    depth: u8,
    saw_search_tool: &mut bool,
    saw_interactive_read: &mut bool,
) {
    if depth > 4 {
        return;
    }
    for segment in split_shell_list_segments(command) {
        // Only inspect the first stage of each pipeline (downstream pipeline stages receive their
        // `fd 0` from the upstream pipe regardless of outer bash `fd 0`).
        let first_stage = first_pipeline_stage(segment);
        if let Some(cmd_name) = leading_command_basename(first_stage) {
            if cmd_name == "read" {
                *saw_interactive_read = true;
            } else if matches!(
                cmd_name,
                "rg" | "ag"
                    | "ack"
                    | "ack-grep"
                    | "ug"
                    | "ugrep"
                    | "pt"
                    | "sift"
                    | "ucg"
                    | "grep"
                    | "egrep"
                    | "fgrep"
                    | "ggrep"
            ) {
                *saw_search_tool = true;
            }
        }
        // Also inspect bare subshells `(cd /tmp && rg)` whose body was preserved by paren tracking.
        let trimmed_stage = first_stage.trim();
        if trimmed_stage.starts_with('(')
            && trimmed_stage.ends_with(')')
            && trimmed_stage.len() >= 2
        {
            scan_fd0_command(
                &trimmed_stage[1..trimmed_stage.len() - 1],
                depth + 1,
                saw_search_tool,
                saw_interactive_read,
            );
        }
        // Also inspect `$(...)` command substitutions inside the first stage (e.g. `out=$(rg pat)`).
        for inner in extract_command_substitutions(first_stage) {
            scan_fd0_command(inner, depth + 1, saw_search_tool, saw_interactive_read);
        }
    }
}

fn extract_command_substitutions(stage: &str) -> Vec<&str> {
    let bytes = stage.as_bytes();
    let mut subs = Vec::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if !in_single && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            // Skip arithmetic expansion `$((...))`.
            if i + 2 < bytes.len() && bytes[i + 2] == b'(' {
                i += 3;
                continue;
            }
            let content_start = i + 2;
            let mut j = content_start;
            let mut paren_depth = 1usize;
            let mut sub_single = false;
            let mut sub_double = false;
            let mut sub_escaped = false;
            while j < bytes.len() && paren_depth > 0 {
                let c = bytes[j];
                if sub_escaped {
                    sub_escaped = false;
                    j += 1;
                    continue;
                }
                if !sub_single && c == b'\\' {
                    sub_escaped = true;
                    j += 1;
                    continue;
                }
                if !sub_double && c == b'\'' {
                    sub_single = !sub_single;
                } else if !sub_single && c == b'"' {
                    sub_double = !sub_double;
                } else if !sub_single && !sub_double {
                    if c == b'(' {
                        paren_depth += 1;
                    } else if c == b')' {
                        paren_depth -= 1;
                        if paren_depth == 0 {
                            subs.push(&stage[content_start..j]);
                            break;
                        }
                    }
                }
                j += 1;
            }
            i = j.saturating_add(1);
            continue;
        }
        i += 1;
    }
    subs
}

/// Canonical `fd 0` (`stdin`) policy shared across `OsProcessRunner` and background remote exec:
/// - Explicit `req.stdin_open == Some(true)` -> open pipe (`Stdio::piped()`) for `task.input`.
/// - Explicit `req.stdin_open == Some(false)` -> `/dev/null` (`Stdio::null()`).
/// - Unspecified (`None`):
///   - Search/CLI commands that sniff `fd 0` (`rg`, `ag`, `ack`, `ugrep`, `grep`, etc.) receive
///     `/dev/null` (`Stdio::null()`) in both foreground and background so they search `.` and
///     never hang indefinitely on an open daemon-held pipe.
///   - All other commands keep `fd 0` piped (`Stdio::piped()`), preserving 100% backward
///     compatibility for existing `background: true` and auto-backgrounded `wait_ms` interactive
///     `task.input` workflows without requiring any opt-in parameter.
pub fn should_open_bash_stdin(req: &BashRunRequest) -> bool {
    if let Some(explicit) = req.stdin_open {
        return explicit;
    }
    !command_sniffs_fd0_non_interactively(&req.command)
}

fn split_shell_list_segments(command: &str) -> Vec<&str> {
    let bytes = command.as_bytes();
    let mut segments = Vec::new();
    let mut pending_heredocs: Vec<(String, bool)> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if !in_single && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b'(' {
                paren_depth = paren_depth.saturating_add(1);
                i += 1;
                continue;
            }
            if b == b')' {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            // Detect unquoted heredoc operator `<<` / `<<-` (excluding herestring `<<<`) so
            // literal heredoc body lines are never misparsed as executable shell segments.
            if b == b'<'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'<'
                && bytes.get(i + 2) != Some(&b'<')
                && let Some((delim, strip_tabs, next_i)) = parse_heredoc_delimiter(command, i + 2)
            {
                pending_heredocs.push((delim, strip_tabs));
                i = next_i;
                continue;
            }
            if b == b'\n' {
                if paren_depth == 0 {
                    segments.push(&command[start..i]);
                    i += 1;
                    if !pending_heredocs.is_empty() {
                        for (delim, strip_tabs) in pending_heredocs.drain(..) {
                            i = skip_heredoc_body(command, i, &delim, strip_tabs);
                        }
                    }
                    start = i;
                    continue;
                } else if !pending_heredocs.is_empty() {
                    i += 1;
                    for (delim, strip_tabs) in pending_heredocs.drain(..) {
                        i = skip_heredoc_body(command, i, &delim, strip_tabs);
                    }
                    continue;
                }
            }
            if paren_depth == 0 {
                let split_len = if b == b';' {
                    1
                } else if i + 1 < bytes.len()
                    && ((b == b'&' && bytes[i + 1] == b'&') || (b == b'|' && bytes[i + 1] == b'|'))
                {
                    2
                } else {
                    0
                };
                if split_len > 0 {
                    segments.push(&command[start..i]);
                    i += split_len;
                    start = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    if start < command.len() {
        segments.push(&command[start..]);
    }
    segments
}

fn parse_heredoc_delimiter(command: &str, mut i: usize) -> Option<(String, bool, usize)> {
    let bytes = command.as_bytes();
    let strip_tabs = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    let mut delim = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut consumed_any = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            let ch = command[i..].chars().next()?;
            delim.push(ch);
            escaped = false;
            consumed_any = true;
            i += ch.len_utf8();
            continue;
        }
        if !in_single && b == b'\\' {
            escaped = true;
            consumed_any = true;
            i += 1;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            consumed_any = true;
            i += 1;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            consumed_any = true;
            i += 1;
            continue;
        }
        if !in_single
            && !in_double
            && matches!(
                b,
                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
            )
        {
            break;
        }
        let ch = command[i..].chars().next()?;
        delim.push(ch);
        consumed_any = true;
        i += ch.len_utf8();
    }
    if consumed_any && !delim.is_empty() {
        Some((delim, strip_tabs, i))
    } else {
        None
    }
}

fn skip_heredoc_body(command: &str, mut i: usize, delim: &str, strip_tabs: bool) -> usize {
    let bytes = command.as_bytes();
    while i < bytes.len() {
        let line_start = i;
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        let raw_line = &command[line_start..i];
        let trimmed_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let candidate = if strip_tabs {
            trimmed_cr.trim_start_matches('\t')
        } else {
            trimmed_cr
        };
        if i < bytes.len() && bytes[i] == b'\n' {
            i += 1;
        }
        if candidate == delim {
            break;
        }
    }
    i
}

fn first_pipeline_stage(segment: &str) -> &str {
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if !in_single && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b'(' {
                paren_depth = paren_depth.saturating_add(1);
                i += 1;
                continue;
            }
            if b == b')' {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            if paren_depth == 0 && b == b'|' {
                return &segment[..i];
            }
        }
        i += 1;
    }
    segment
}

fn is_shell_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn leading_command_basename(stage: &str) -> Option<&str> {
    let mut tokens = stage.split_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        let cleaned = tok.trim_matches(|c| matches!(c, '(' | ')' | '{' | '}' | '!' | '"' | '\''));
        if cleaned.is_empty() || is_shell_env_assignment(cleaned) {
            continue;
        }
        let base = cleaned.rsplit('/').next().unwrap_or(cleaned);
        match base {
            "if" | "then" | "elif" | "else" | "do" | "while" | "until" => {
                continue;
            }
            "env" | "command" | "exec" | "time" | "nohup" => {
                // Skip leading flags (e.g. `env -i`, `command -p`, `exec --`).
                while let Some(&next) = tokens.peek() {
                    if next == "--" {
                        tokens.next();
                        break;
                    }
                    if next.starts_with('-') || is_shell_env_assignment(next) {
                        tokens.next();
                    } else {
                        break;
                    }
                }
                continue;
            }
            "nice" | "stdbuf" => {
                while let Some(&next) = tokens.peek() {
                    if next == "--" {
                        tokens.next();
                        break;
                    }
                    if next.starts_with('-') {
                        let takes_val = matches!(next, "-n" | "-i" | "-o" | "-e");
                        tokens.next();
                        if takes_val {
                            let _ = tokens.next();
                        }
                    } else {
                        break;
                    }
                }
                continue;
            }
            "timeout" => {
                while let Some(&next) = tokens.peek() {
                    if next == "--" {
                        tokens.next();
                        break;
                    }
                    if next.starts_with('-') {
                        let takes_val = matches!(next, "-k" | "-s" | "--kill-after" | "--signal");
                        tokens.next();
                        if takes_val {
                            let _ = tokens.next();
                        }
                    } else if next.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        tokens.next();
                        break;
                    } else {
                        break;
                    }
                }
                continue;
            }
            _ => return Some(base),
        }
    }
    None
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

    /// List daemon-supervised background tasks managed by this runner (optionally filtered by session).
    async fn list_tasks(&self, _session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        Vec::new()
    }

    /// Synchronously check whether this runner currently has any `TaskState::Running` background
    /// task for `session_id` (or any session when `session_id` is `None`).
    fn has_running_tasks_sync(&self, _session_id: Option<&SessionId>) -> bool {
        false
    }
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
    ExecutableCode {
        language: String,
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    CodeExecutionResult {
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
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
            AssistantPart::ExecutableCode {
                language,
                code,
                thought_signature,
            } => Self::ExecutableCode {
                language,
                code,
                thought_signature,
            },
            AssistantPart::CodeExecutionResult {
                outcome,
                output,
                thought_signature,
            } => Self::CodeExecutionResult {
                outcome,
                output,
                thought_signature,
            },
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
    ExecutableCode {
        language: String,
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    CodeExecutionResult {
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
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

#[cfg(test)]
mod tests {
    use super::*;

    fn req(
        command: &str,
        background: bool,
        wait_ms: Option<u64>,
        stdin_open: Option<bool>,
    ) -> BashRunRequest {
        BashRunRequest {
            session_id: SessionId::from("sess-test"),
            call_id: "call-1".to_owned(),
            command: command.to_owned(),
            cwd: "/tmp".to_owned(),
            env: BTreeMap::new(),
            wait_ms,
            background,
            direnv_mode: None,
            stdin_open,
        }
    }

    #[test]
    fn search_commands_default_to_null_stdin_in_foreground_and_background() {
        for cmd in [
            "rg --no-config needle",
            "cd /tmp/ws && rg --no-config needle",
            "rg needle | head -n 5",
            "FOO=1 /usr/bin/rg needle",
            "env -i PATH=/usr/bin rg needle",
            "timeout -k 2 10 rg needle",
            "if rg -q needle; then echo found; fi",
            "(rg needle)",
            "(rg)",
            "(cd /tmp && rg)",
            "out=$(rg --no-config needle)",
            "v=$(rg needle)",
            "count=$(rg -l needle | wc -l)",
            "out=$(cd /tmp && rg)",
            "echo \"don't fail: $(rg needle)\"",
            "cat <<'EOF'\nhello\nEOF\nrg needle",
            "grep needle",
            "ag needle",
            "ack needle",
            "ugrep needle",
        ] {
            assert!(
                command_sniffs_fd0_non_interactively(cmd),
                "expected search command to be detected: {cmd}"
            );
            assert!(
                !should_open_bash_stdin(&req(cmd, false, Some(1200), None)),
                "foreground search must use /dev/null: {cmd}"
            );
            assert!(
                !should_open_bash_stdin(&req(cmd, true, None, None)),
                "background search must use /dev/null: {cmd}"
            );
        }
    }

    #[test]
    fn interactive_and_pipeline_commands_preserve_backward_compatible_stdin() {
        for cmd in [
            "cd /tmp/ws && read -r -t 45 answer && printf 'got-%s\\n' \"$answer\"",
            "read -r line && echo \"got:$line\"",
            "read -r pat && rg \"$pat\" .",
            "printf 'needle-on-stream\\n' | rg --no-config needle",
            "cat <<'EOF'\nfrom-heredoc\nEOF",
            "cat <<'EOF'\nrg needle\nEOF",
            "cat <<-'END'\n\trg needle\n\tEND",
            "cat <<EOF | grep needle\nrg needle\nEOF",
            "cat <<\\é\nrg needle\né",
            "printf \"don't %s\\n\" '$(rg needle)' && cat",
            "echo $$ > /tmp/pid; exec sleep 30",
            "echo \"rg needle\"",
        ] {
            assert!(
                !command_sniffs_fd0_non_interactively(cmd),
                "command must preserve open stdin pipe: {cmd}"
            );
            assert!(
                should_open_bash_stdin(&req(cmd, false, Some(1200), None)),
                "promoted foreground wait_ms=1200 must keep stdin piped: {cmd}"
            );
            assert!(
                should_open_bash_stdin(&req(cmd, true, None, None)),
                "background task must keep stdin piped without opt-in flag: {cmd}"
            );
        }
    }

    #[test]
    fn explicit_stdin_open_overrides_default_policy() {
        assert!(should_open_bash_stdin(&req(
            "rg --no-config needle",
            true,
            None,
            Some(true)
        )));
        assert!(!should_open_bash_stdin(&req(
            "read -r line",
            true,
            None,
            Some(false)
        )));
    }
}
