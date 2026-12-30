//! Pure, deterministic TUI view model driven strictly by RPC snapshots and
//! sequenced [`EventEnvelope`] streams (ADR 0004, ADR 0005, ADR 0010, PR-05, PR-10).
//!
//! Zero authoritative session state lives here: detaching, crashing, or
//! reconnecting the TUI never interrupts work running on the daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use epsilon_proto::{
    AgentDisposition, AgentId, AgentKind, AgentNode, AgentRecord, AgentTreeNode, ApprovalRecord,
    ApprovalStatus, AssistantPart, BashArgs, BoardBinding, BoardMessage, BoardThreadSummary, Card,
    CardKind, CardLifecycleState, CardRefRole, CoreTool, CrossNodeBudgetSummary, DaemonEvent,
    EntryId, EntryKind, EpsilonUri, EventEnvelope, EventScope, FileAnchor, FilePresentationRef,
    GatewayNodeSnapshot, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
    MESH_COS_SCOPE_ID, MemberFaultCounters, MemberState, MeshGatewaySnapshot, ModelConfig, PeerId,
    PrivacyBoundary, ProjectRecord, ProjectSlug, PromptMode, ReplicationScope, ResolvedBoardEntry,
    RpcId, RpcResponse, ScopeId, ScopePolicy, ServerFrame, SessionEntry, SessionId, SessionMeta,
    SessionState, SkillRef, StreamChannel, SwarmId, SwarmMember, SwarmRoster, SystemNoticeKind,
    TaskId, TaskInfo, TaskState, ThinkingLevel, TokenUsage, ToolCall, ToolResult,
    UserAgentPlacement, UserAgentRecord, ViewImageArgs, WaitReason, WorkspaceMode,
    cmp_inbox_projection_items, parse_epsilon_uri,
};
pub use epsilon_ui_model::RemoteInboxNodeStatus;
pub use epsilon_ui_model::thinking_level_label;
use epsilon_ui_model::{
    AgentTreeNodeView, ArtifactFormatKind, ArtifactTabItem, DIRTY_TRANSCRIPT, DaemonInfoSnapshot,
    DirtySections, OnboardingStage, OnboardingView, ParsedSlashCommand, PeerSubscriptionKey,
    RpcAccessClass, SidebarFilterMode, SidebarProjectGroup, SidebarSwarmNode, SurfaceCapabilities,
    SwarmKey, TargetNode, TreeNodeRow, UiEffect, UiIntent, UiModel, UiWireInput, WebSessionSummary,
    WebSwarmSummary, WebUiState, WritabilityCheck, detect_preview_kind, parse_slash_command,
    sort_inbox_snapshot,
    transport::{ConnectionStatus as ModelConnectionStatus, UiEvent},
    truncate_single_line, validate_artifact_rel_path,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::iui_render::{
    FocusableIuiControl, TuiPrimitiveKind, collapsible_key, collect_focusable_controls,
};
use crate::transport::{ConnectionStatus, ConnectionTarget};

/// Default placeholder Gemini model identifier shown before a session snapshot arrives (`[D37]`).
pub const DEFAULT_MODEL_LABEL: &str = "gemini-4-neon";

/// Active top-level view or modal overlay displayed by the renderer (ADR 0010, ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveView {
    #[default]
    Transcript,
    TreeOverlay,
    SwarmOverlay,
    SessionsOverlay,
    InboxOverlay,
    ArtifactsOverlay,
    OnboardingOverlay,
}

/// Discovered `.epsilon/prompts/*.md` template invoked via `/<name>` (ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptTemplate {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub body: String,
}

/// Discovered Gemini model metadata returned by daemon `models.list` RPC (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredModel {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_token_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_token_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<bool>,
}

impl DiscoveredModel {
    /// Short model ID with leading `models/` prefix stripped when present.
    pub fn short_id(&self) -> &str {
        self.name.strip_prefix("models/").unwrap_or(&self.name)
    }
}

/// Summary row shown in the `/sessions` picker overlay (ADR 0005, ADR 0010).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub meta: SessionMeta,
    #[serde(default)]
    pub state: SessionState,
}

/// Wire representation of daemon `SessionSummary` embedded in `session.open` and
/// `SnapshotCatchUp` payloads.
#[derive(Debug, Clone, Deserialize)]
struct DaemonSessionSummaryWire {
    session_id: SessionId,
    #[serde(default)]
    project_key: String,
    #[serde(default)]
    workspace_path: String,
    #[serde(default)]
    title: Option<String>,
    model: ModelConfig,
    #[serde(default)]
    state: SessionState,
    #[serde(default)]
    head_id: Option<EntryId>,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    agent_name: Option<String>,
    #[serde(default)]
    is_reflector: bool,
    #[serde(default)]
    direnv_mode: Option<epsilon_proto::DirenvMode>,
    #[serde(default)]
    created_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum SessionSummaryWire {
    Tui(Box<SessionSummary>),
    Daemon(Box<DaemonSessionSummaryWire>),
}

impl SessionSummaryWire {
    fn state(&self) -> SessionState {
        match self {
            Self::Tui(s) => s.state,
            Self::Daemon(s) => s.state,
        }
    }

    fn head_id(&self) -> Option<EntryId> {
        match self {
            Self::Tui(s) => s.meta.head_id.clone(),
            Self::Daemon(s) => s.head_id.clone(),
        }
    }

    fn model(&self) -> ModelConfig {
        match self {
            Self::Tui(s) => s.meta.model.clone(),
            Self::Daemon(s) => s.model.clone(),
        }
    }

    fn into_session_meta(self) -> SessionMeta {
        match self {
            Self::Tui(s) => s.meta,
            Self::Daemon(s) => SessionMeta {
                session_id: s.session_id,
                project_key: s.project_key,
                workspace_path: s.workspace_path,
                title: s.title,
                model: s.model,
                created_at_ms: s.created_at_ms,
                head_id: s.head_id,
                swarm_id: s.swarm_id,
                agent_name: s.agent_name,
                is_reflector: s.is_reflector,
                direnv_mode: s.direnv_mode,
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct SessionSnapshotWire {
    #[serde(default)]
    found: Option<bool>,
    #[serde(default)]
    meta: Option<SessionMeta>,
    #[serde(default)]
    session: Option<SessionSummaryWire>,
    #[serde(default)]
    state: Option<SessionState>,
    #[serde(default)]
    entries: Vec<SessionEntry>,
    #[serde(default)]
    tree_entries: Vec<SessionEntry>,
    #[serde(default)]
    running_tasks: Vec<TaskInfo>,
    #[serde(default, alias = "latest_seq")]
    last_seq: u64,
    #[serde(default)]
    prompt_templates: Vec<PromptTemplate>,
}

/// Session snapshot returned by `session.open` or `SnapshotCatchUp` (PR-05).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SessionSnapshotWire")]
pub struct SessionSnapshot {
    pub meta: SessionMeta,
    #[serde(default)]
    pub state: SessionState,
    /// Ordered entries on the active branch, or a full session tree (projected via `meta.head_id`).
    #[serde(default)]
    pub entries: Vec<SessionEntry>,
    /// Optional full session tree entries for `/tree`; falls back to `entries` if empty.
    #[serde(default)]
    pub tree_entries: Vec<SessionEntry>,
    #[serde(default)]
    pub running_tasks: Vec<TaskInfo>,
    #[serde(default, alias = "latest_seq")]
    pub last_seq: u64,
    #[serde(default)]
    pub prompt_templates: Vec<PromptTemplate>,
}

impl TryFrom<SessionSnapshotWire> for SessionSnapshot {
    type Error = String;

    fn try_from(wire: SessionSnapshotWire) -> Result<Self, Self::Error> {
        if wire.found == Some(false) {
            return Err("session snapshot marked found=false".to_owned());
        }
        let state = wire
            .session
            .as_ref()
            .map(SessionSummaryWire::state)
            .or(wire.state)
            .unwrap_or(SessionState::Idle);
        let session_head = wire.session.as_ref().and_then(SessionSummaryWire::head_id);
        let session_model = wire.session.as_ref().map(SessionSummaryWire::model);

        let mut meta = if let Some(meta) = wire.meta {
            meta
        } else if let Some(root_meta) = wire.entries.iter().find_map(|entry| match &entry.kind {
            EntryKind::SessionMeta(meta) => Some(meta.clone()),
            _ => None,
        }) {
            root_meta
        } else if let Some(summary) = wire.session {
            summary.into_session_meta()
        } else {
            return Err("missing field `meta` or `session`".to_owned());
        };

        if let Some(head_id) = session_head {
            meta.head_id = Some(head_id);
        }
        if let Some(model) = session_model {
            meta.model = model;
        }

        Ok(Self {
            meta,
            state,
            entries: wire.entries,
            tree_entries: wire.tree_entries,
            running_tasks: wire.running_tasks,
            last_seq: wire.last_seq,
            prompt_templates: wire.prompt_templates,
        })
    }
}

/// Swarm roster + board snapshot returned by `swarm.status` / `board.tail` or `SnapshotCatchUp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmSnapshot {
    pub roster: SwarmRoster,
    #[serde(default)]
    pub board: Vec<BoardMessage>,
    #[serde(default)]
    pub last_seq: u64,
}

/// Combined initial or catch-up snapshot that can hydrate any subset of TUI views.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TuiSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm: Option<SwarmSnapshot>,
    #[serde(default)]
    pub sessions: Vec<SessionSummary>,
    #[serde(default)]
    pub prompt_templates: Vec<PromptTemplate>,
}

/// Collapsible Gemini thought block nested inside an assistant turn (ADR 0009, ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThoughtBlock {
    pub text: String,
    pub collapsed: bool,
}

/// Rendered assistant turn with optional collapsible thought summary and streamed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantTurnItem {
    pub id: Option<EntryId>,
    pub thought: Option<ThoughtBlock>,
    pub text: String,
    pub streaming: bool,
    pub usage: Option<TokenUsage>,
    pub finish_reason: Option<String>,
}

/// Collapsible live `bash` execution block with stdout/stderr preview, exit badge, and spill path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashBlockItem {
    pub call_id: String,
    pub task_id: Option<TaskId>,
    pub command: String,
    pub cwd: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub output_summary: Option<String>,
    pub collapsed: bool,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub is_error: bool,
    pub skipped: bool,
    pub spilled_log_path: Option<String>,
}

impl BashBlockItem {
    /// Combined preview text for rendering when expanded or computing line counts.
    pub fn display_output(&self) -> String {
        let mut combined = String::new();
        if !self.stdout.is_empty() {
            combined.push_str(&self.stdout);
        }
        if !self.stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&self.stderr);
        }
        if combined.is_empty()
            && let Some(summary) = &self.output_summary
        {
            combined.push_str(summary);
        }
        combined
    }

    /// Count of non-empty output lines available in this block.
    pub fn output_line_count(&self) -> usize {
        let output = self.display_output();
        if output.is_empty() {
            0
        } else {
            output.lines().count()
        }
    }
}

/// Lightweight view marker for a `view_image` attachment (omitting raw base64 payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMarkerItem {
    pub call_id: String,
    pub path: Option<String>,
    pub mime_type: String,
    pub byte_len: usize,
    pub is_error: bool,
    pub skipped: bool,
    pub error_message: Option<String>,
}

/// One item in the single-column streaming transcript (ADR 0010).
#[derive(Debug, Clone, PartialEq)]
pub enum TranscriptItem {
    UserMessage {
        id: Option<EntryId>,
        text: String,
        mode: PromptMode,
    },
    AssistantTurn(AssistantTurnItem),
    BashBlock(BashBlockItem),
    ImageAttachment(ImageMarkerItem),
    SystemNotice {
        id: Option<EntryId>,
        kind: SystemNoticeKind,
        source: String,
        body: String,
    },
    Compaction {
        id: Option<EntryId>,
        summary: String,
        replaces_through_id: EntryId,
    },
    BranchSummary {
        id: Option<EntryId>,
        summary: String,
        abandoned_head_id: EntryId,
    },
    ModelChange {
        id: Option<EntryId>,
        model: ModelConfig,
    },
    Cancelled {
        id: Option<EntryId>,
        reason: Option<String>,
    },
    CardRef {
        id: Option<EntryId>,
        scope_id: ScopeId,
        card_id: String,
        role: CardRefRole,
        tool_call_id: Option<String>,
        title: Option<String>,
        media_type: Option<String>,
        file_count: Option<u32>,
    },
    Error {
        message: String,
    },
}

/// External tool invoked for an artifact inside [`ArtifactsOverlayState`] via suspendable `TerminalGuard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalArtifactTool {
    Pager,
    Editor,
}

/// Typed user-intent actions returned by [`AppState::handle_key`] for deterministic testing.
#[derive(Clone, PartialEq)]
pub enum TuiAction {
    SendPrompt {
        session_id: Option<SessionId>,
        mode: PromptMode,
        text: String,
    },
    Cancel {
        session_id: Option<SessionId>,
    },
    SwitchBranch {
        session_id: Option<SessionId>,
        target_entry_id: EntryId,
    },
    Compact {
        session_id: Option<SessionId>,
        focus: Option<String>,
    },
    SetModel {
        session_id: Option<SessionId>,
        model: ModelConfig,
    },
    ListModels,
    ListProjects,
    GetProject {
        slug: ProjectSlug,
    },
    UserAgentStatus {
        open: bool,
    },
    SwitchSession {
        session_id: SessionId,
    },
    OpenTree {
        session_id: Option<SessionId>,
    },
    OpenSwarm {
        swarm_id: Option<SwarmId>,
    },
    OpenSessions,
    PostBoard {
        swarm_id: SwarmId,
        body: String,
    },
    RefreshGateway {
        refresh_remote: bool,
    },
    ListInbox,
    ApproveInbox {
        approval_id: String,
        for_swarm: bool,
        peer_id: Option<PeerId>,
    },
    DenyInbox {
        approval_id: String,
        reason: Option<String>,
        peer_id: Option<PeerId>,
    },
    PromoteSession {
        session_id: Option<SessionId>,
        swarm_id: SwarmId,
        project: Option<ProjectSlug>,
    },
    ListAgents {
        kind: Option<String>,
        swarm_id: Option<SwarmId>,
        project: Option<ProjectSlug>,
    },
    GetAgent {
        agent_id: String,
    },
    AgentTree {
        swarm_id: Option<SwarmId>,
    },
    SpawnAgent {
        parent: Option<String>,
        name: Option<String>,
        kind: AgentKind,
        swarm_id: Option<SwarmId>,
        project: Option<ProjectSlug>,
        workspace_mode: WorkspaceMode,
        skills: Vec<String>,
        has_memory: bool,
        privacy: PrivacyBoundary,
        model: Option<String>,
        pin: Option<String>,
        brief: Option<String>,
        persistent: bool,
        new_board: bool,
    },
    /// Canonical ADR 0028 `agent.send` action (`/send <target> [--no-wait] <message>`).
    SendToAgent {
        target: String,
        prompt: String,
        mode: Option<String>,
        wait: bool,
    },
    /// Canonical ADR 0028 `agent.digest` action (`/digest [target] [--project <slug>]`).
    RequestAgentDigest {
        target: Option<String>,
        project: Option<ProjectSlug>,
    },
    /// Canonical ADR 0028 `agent.branches` action (`/branches` for intra-session JSONL history).
    AgentBranches {
        target: Option<String>,
    },
    ListCards {
        swarm_id: Option<SwarmId>,
        open_only: bool,
    },
    ShowCard {
        card_id: String,
        swarm_id: Option<SwarmId>,
    },
    AskCard {
        swarm_id: SwarmId,
        prompt: String,
        choices: Vec<String>,
        to: Vec<String>,
    },
    RespondCard {
        card_id: String,
        swarm_id: SwarmId,
        text: Option<String>,
        selected_choices: Vec<String>,
        action: Option<String>,
    },
    RespondInbox {
        card_id: String,
        swarm_id: Option<SwarmId>,
        peer_id: Option<PeerId>,
        selected_choice: Option<String>,
        answer: Option<String>,
        action: Option<String>,
        body: Option<String>,
        from: Option<String>,
        delegated_by: Option<String>,
    },
    TriageInbox {
        card_id: String,
        snoozed_until_ms: Option<u64>,
        wake_on_activity: bool,
        peer_id: Option<PeerId>,
    },
    ListBoardThreads {
        swarm_id: SwarmId,
        open_only: bool,
    },
    ListBoardEntries {
        swarm_id: SwarmId,
        thread_id: Option<String>,
        open_only: bool,
    },
    CopyText {
        text: String,
        label: String,
    },
    OpenArtifactExternal {
        item: Box<TuiArtifactItem>,
        tool: ExternalArtifactTool,
        read_only: bool,
    },
    /// Execute a `UiModel`-owned RPC effect (`daemon.configure_provider`, `daemon.reload_config`,
    /// `project.create`, `mesh.pair.*`, `user_agent.init`, etc.) and feed its response back into
    /// `AppState::apply_model_rpc_result`.
    ModelRpc {
        id: u64,
        method: String,
        params: Value,
    },
    /// Subscribe to sequenced daemon events for `scope` resuming after `after_seq`.
    SubscribeEvents {
        scope: EventScope,
        after_seq: u64,
    },
    /// Unsubscribe from sequenced daemon events for `scope`.
    UnsubscribeEvents {
        scope: EventScope,
    },
    /// Refresh `daemon.info` readiness snapshot into `ui_model`.
    FetchDaemonInfo,
    Quit,
}

fn redact_sensitive_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if matches!(k.as_str(), "gemini_api_key" | "openai_api_key") {
                    out.insert(k.clone(), Value::String("<redacted>".to_owned()));
                } else {
                    out.insert(k.clone(), redact_sensitive_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_sensitive_json).collect()),
        other => other.clone(),
    }
}

impl std::fmt::Debug for TuiAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SendPrompt {
                session_id,
                mode,
                text,
            } => f
                .debug_struct("SendPrompt")
                .field("session_id", session_id)
                .field("mode", mode)
                .field("text", text)
                .finish(),
            Self::Cancel { session_id } => f
                .debug_struct("Cancel")
                .field("session_id", session_id)
                .finish(),
            Self::SwitchBranch {
                session_id,
                target_entry_id,
            } => f
                .debug_struct("SwitchBranch")
                .field("session_id", session_id)
                .field("target_entry_id", target_entry_id)
                .finish(),
            Self::Compact { session_id, focus } => f
                .debug_struct("Compact")
                .field("session_id", session_id)
                .field("focus", focus)
                .finish(),
            Self::SetModel { session_id, model } => f
                .debug_struct("SetModel")
                .field("session_id", session_id)
                .field("model", model)
                .finish(),
            Self::ListModels => f.write_str("ListModels"),
            Self::ListProjects => f.write_str("ListProjects"),
            Self::GetProject { slug } => f.debug_struct("GetProject").field("slug", slug).finish(),
            Self::UserAgentStatus { open } => f
                .debug_struct("UserAgentStatus")
                .field("open", open)
                .finish(),
            Self::SwitchSession { session_id } => f
                .debug_struct("SwitchSession")
                .field("session_id", session_id)
                .finish(),
            Self::OpenTree { session_id } => f
                .debug_struct("OpenTree")
                .field("session_id", session_id)
                .finish(),
            Self::OpenSwarm { swarm_id } => f
                .debug_struct("OpenSwarm")
                .field("swarm_id", swarm_id)
                .finish(),
            Self::OpenSessions => f.write_str("OpenSessions"),
            Self::PostBoard { swarm_id, body } => f
                .debug_struct("PostBoard")
                .field("swarm_id", swarm_id)
                .field("body", body)
                .finish(),
            Self::RefreshGateway { refresh_remote } => f
                .debug_struct("RefreshGateway")
                .field("refresh_remote", refresh_remote)
                .finish(),
            Self::ListInbox => f.write_str("ListInbox"),
            Self::ApproveInbox {
                approval_id,
                for_swarm,
                peer_id,
            } => f
                .debug_struct("ApproveInbox")
                .field("approval_id", approval_id)
                .field("for_swarm", for_swarm)
                .field("peer_id", peer_id)
                .finish(),
            Self::DenyInbox {
                approval_id,
                reason,
                peer_id,
            } => f
                .debug_struct("DenyInbox")
                .field("approval_id", approval_id)
                .field("reason", reason)
                .field("peer_id", peer_id)
                .finish(),
            Self::PromoteSession {
                session_id,
                swarm_id,
                project,
            } => f
                .debug_struct("PromoteSession")
                .field("session_id", session_id)
                .field("swarm_id", swarm_id)
                .field("project", project)
                .finish(),
            Self::ListAgents {
                kind,
                swarm_id,
                project,
            } => f
                .debug_struct("ListAgents")
                .field("kind", kind)
                .field("swarm_id", swarm_id)
                .field("project", project)
                .finish(),
            Self::GetAgent { agent_id } => f
                .debug_struct("GetAgent")
                .field("agent_id", agent_id)
                .finish(),
            Self::AgentTree { swarm_id } => f
                .debug_struct("AgentTree")
                .field("swarm_id", swarm_id)
                .finish(),
            Self::SpawnAgent {
                parent,
                name,
                kind,
                swarm_id,
                project,
                workspace_mode,
                skills,
                has_memory,
                privacy,
                model,
                pin,
                brief,
                persistent,
                new_board,
            } => f
                .debug_struct("SpawnAgent")
                .field("parent", parent)
                .field("name", name)
                .field("kind", kind)
                .field("swarm_id", swarm_id)
                .field("project", project)
                .field("workspace_mode", workspace_mode)
                .field("skills", skills)
                .field("has_memory", has_memory)
                .field("privacy", privacy)
                .field("model", model)
                .field("pin", pin)
                .field("brief", brief)
                .field("persistent", persistent)
                .field("new_board", new_board)
                .finish(),
            Self::SendToAgent {
                target,
                prompt,
                mode,
                wait,
            } => f
                .debug_struct("SendToAgent")
                .field("target", target)
                .field("prompt", &format!("<{} bytes>", prompt.len()))
                .field("mode", mode)
                .field("wait", wait)
                .finish(),
            Self::RequestAgentDigest { target, project } => f
                .debug_struct("RequestAgentDigest")
                .field("target", target)
                .field("project", project)
                .finish(),
            Self::AgentBranches { target } => f
                .debug_struct("AgentBranches")
                .field("target", target)
                .finish(),
            Self::ListCards {
                swarm_id,
                open_only,
            } => f
                .debug_struct("ListCards")
                .field("swarm_id", swarm_id)
                .field("open_only", open_only)
                .finish(),
            Self::ShowCard { card_id, swarm_id } => f
                .debug_struct("ShowCard")
                .field("card_id", card_id)
                .field("swarm_id", swarm_id)
                .finish(),
            Self::AskCard {
                swarm_id,
                prompt,
                choices,
                to,
            } => f
                .debug_struct("AskCard")
                .field("swarm_id", swarm_id)
                .field("prompt", prompt)
                .field("choices", choices)
                .field("to", to)
                .finish(),
            Self::RespondCard {
                card_id,
                swarm_id,
                text,
                selected_choices,
                action,
            } => f
                .debug_struct("RespondCard")
                .field("card_id", card_id)
                .field("swarm_id", swarm_id)
                .field("text", text)
                .field("selected_choices", selected_choices)
                .field("action", action)
                .finish(),
            Self::RespondInbox {
                card_id,
                swarm_id,
                peer_id,
                selected_choice,
                answer,
                action,
                body,
                from,
                delegated_by,
            } => f
                .debug_struct("RespondInbox")
                .field("card_id", card_id)
                .field("swarm_id", swarm_id)
                .field("peer_id", peer_id)
                .field("selected_choice", selected_choice)
                .field("answer", answer)
                .field("action", action)
                .field("body", body)
                .field("from", from)
                .field("delegated_by", delegated_by)
                .finish(),
            Self::TriageInbox {
                card_id,
                snoozed_until_ms,
                wake_on_activity,
                peer_id,
            } => f
                .debug_struct("TriageInbox")
                .field("card_id", card_id)
                .field("snoozed_until_ms", snoozed_until_ms)
                .field("wake_on_activity", wake_on_activity)
                .field("peer_id", peer_id)
                .finish(),
            Self::ListBoardThreads {
                swarm_id,
                open_only,
            } => f
                .debug_struct("ListBoardThreads")
                .field("swarm_id", swarm_id)
                .field("open_only", open_only)
                .finish(),
            Self::ListBoardEntries {
                swarm_id,
                thread_id,
                open_only,
            } => f
                .debug_struct("ListBoardEntries")
                .field("swarm_id", swarm_id)
                .field("thread_id", thread_id)
                .field("open_only", open_only)
                .finish(),
            Self::CopyText { text, label } => f
                .debug_struct("CopyText")
                .field("text", text)
                .field("label", label)
                .finish(),
            Self::OpenArtifactExternal {
                item,
                tool,
                read_only,
            } => f
                .debug_struct("OpenArtifactExternal")
                .field("item", item)
                .field("tool", tool)
                .field("read_only", read_only)
                .finish(),
            Self::ModelRpc { id, method, params } => f
                .debug_struct("ModelRpc")
                .field("id", id)
                .field("method", method)
                .field("params", &redact_sensitive_json(params))
                .finish(),
            Self::SubscribeEvents { scope, after_seq } => f
                .debug_struct("SubscribeEvents")
                .field("scope", scope)
                .field("after_seq", after_seq)
                .finish(),
            Self::UnsubscribeEvents { scope } => f
                .debug_struct("UnsubscribeEvents")
                .field("scope", scope)
                .finish(),
            Self::FetchDaemonInfo => f.write_str("FetchDaemonInfo"),
            Self::Quit => f.write_str("Quit"),
        }
    }
}

/// UTF-8-safe multi-line composer buffer with cursor navigation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComposerState {
    text: String,
    cursor: usize,
}

impl ComposerState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn cursor_byte(&self) -> usize {
        self.cursor
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn line_count(&self) -> usize {
        self.text.bytes().filter(|&b| b == b'\n').count() + 1
    }

    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = text.into();
        self.cursor = self.text.len();
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }

    pub fn take(&mut self) -> String {
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }

    pub fn insert_char(&mut self, c: char) {
        self.text.insert(self.cursor, c);
        self.cursor += c.len_utf8();
    }

    pub fn insert_newline(&mut self) {
        self.insert_char('\n');
    }

    pub fn insert_str(&mut self, s: &str) {
        self.text.insert_str(self.cursor, s);
        self.cursor += s.len();
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let prev = self.prev_char_boundary(self.cursor);
        self.text.drain(prev..self.cursor);
        self.cursor = prev;
    }

    pub fn delete(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        let next = self.next_char_boundary(self.cursor);
        self.text.drain(self.cursor..next);
    }

    pub fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor = self.prev_char_boundary(self.cursor);
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor < self.text.len() {
            self.cursor = self.next_char_boundary(self.cursor);
        }
    }

    pub fn move_home(&mut self) {
        let line_start = self.text[..self.cursor]
            .rfind('\n')
            .map_or(0, |idx| idx + 1);
        self.cursor = line_start;
    }

    pub fn move_end(&mut self) {
        let line_end = self.text[self.cursor..]
            .find('\n')
            .map_or(self.text.len(), |rel| self.cursor + rel);
        self.cursor = line_end;
    }

    pub fn move_up(&mut self) {
        let (row, col) = self.cursor_row_col();
        if row == 0 {
            self.cursor = 0;
            return;
        }
        self.cursor = self.byte_index_for_row_col(row - 1, col);
    }

    pub fn move_down(&mut self) {
        let (row, col) = self.cursor_row_col();
        let total = self.line_count();
        if row + 1 >= total {
            self.cursor = self.text.len();
            return;
        }
        self.cursor = self.byte_index_for_row_col(row + 1, col);
    }

    /// 0-based `(row, char_col)` of the cursor for logical line/column navigation.
    pub fn cursor_row_col(&self) -> (usize, usize) {
        let prefix = &self.text[..self.cursor];
        let row = prefix.bytes().filter(|&b| b == b'\n').count();
        let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
        let col = prefix[line_start..].chars().count();
        (row, col)
    }

    /// Substring of the current composer line strictly before the cursor,
    /// used to compute exact terminal display-cell column width for wide chars.
    pub fn cursor_line_prefix(&self) -> &str {
        let prefix = &self.text[..self.cursor];
        let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
        &prefix[line_start..]
    }

    fn prev_char_boundary(&self, idx: usize) -> usize {
        self.text[..idx]
            .char_indices()
            .next_back()
            .map_or(0, |(pos, _)| pos)
    }

    fn next_char_boundary(&self, idx: usize) -> usize {
        self.text[idx..]
            .chars()
            .next()
            .map_or(self.text.len(), |c| idx + c.len_utf8())
    }

    fn byte_index_for_row_col(&self, target_row: usize, target_col: usize) -> usize {
        let mut current_row = 0usize;
        let mut line_start = 0usize;
        for (idx, ch) in self.text.char_indices() {
            if current_row == target_row {
                line_start = idx;
                break;
            }
            if ch == '\n' {
                current_row += 1;
                line_start = idx + 1;
            }
        }
        let line_end = self.text[line_start..]
            .find('\n')
            .map_or(self.text.len(), |rel| line_start + rel);
        let line = &self.text[line_start..line_end];
        let mut offset = 0usize;
        for (col, (byte_pos, ch)) in line.char_indices().enumerate() {
            if col == target_col {
                return line_start + byte_pos;
            }
            offset = byte_pos + ch.len_utf8();
        }
        line_start + offset
    }
}

/// One flattened visual row in the `/tree` branch navigator (ADR 0004, ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRow {
    pub entry_id: EntryId,
    pub depth: usize,
    pub prefix: String,
    pub is_active_head: bool,
    pub is_on_active_branch: bool,
    pub is_branch_point: bool,
    pub label: String,
}

/// Interactive `/tree` overlay view state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeOverlayState {
    pub rows: Vec<TreeRow>,
    pub selected: usize,
}

impl TreeOverlayState {
    /// Rebuild flattened tree rows deterministically by delegating to `epsilon_ui_model`'s
    /// canonical [`WebUiState::build_tree_rows`].
    pub fn rebuild(&mut self, entries: &[SessionEntry], active_head_id: Option<&EntryId>) {
        if entries.is_empty() {
            self.rows.clear();
            self.selected = 0;
            return;
        }
        let mut tmp = WebUiState::new();
        tmp.tree_entries = entries.to_vec();
        if let Some(head) = active_head_id {
            tmp.session_meta = Some(SessionMeta {
                session_id: SessionId::from("tui-tree"),
                project_key: ".".to_owned(),
                workspace_path: ".".to_owned(),
                title: None,
                model: ModelConfig::new(DEFAULT_MODEL_LABEL),
                created_at_ms: 0,
                head_id: Some(head.clone()),
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            });
        }
        self.rebuild_from_model_rows(tmp.build_tree_rows());
    }

    /// Hydrate `/tree` rows directly from [`WebUiState::build_tree_rows`] output.
    pub fn rebuild_from_model_rows(&mut self, model_rows: Vec<TreeNodeRow>) {
        self.rows = model_rows.into_iter().map(tree_row_from_model).collect();
        if let Some(head_idx) = self.rows.iter().position(|row| row.is_active_head) {
            self.selected = head_idx;
        } else {
            self.selected = self.rows.len().saturating_sub(1);
        }
    }

    pub fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn select_next(&mut self) {
        if !self.rows.is_empty() {
            self.selected = (self.selected + 1).min(self.rows.len() - 1);
        }
    }

    pub fn select_first(&mut self) {
        self.selected = 0;
    }

    pub fn select_last(&mut self) {
        self.selected = self.rows.len().saturating_sub(1);
    }

    pub fn selected_entry_id(&self) -> Option<&EntryId> {
        self.rows.get(self.selected).map(|row| &row.entry_id)
    }
}

/// One flattened visible row in the Swarm hierarchical agent tree (ADR 0014, `[D45]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmTreeRow {
    pub name: String,
    pub depth: usize,
    /// Box-drawing tree connector prefix (e.g. `""`, `"├─ "`, `"│ └─ "`).
    pub prefix: String,
    pub has_children: bool,
    pub collapsed: bool,
    /// Direct child count in the cycle-broken agent tree.
    pub child_count: usize,
    /// Total hidden/nested descendant count beneath this node.
    pub descendant_count: usize,
}

/// Active board pane tab inside the Swarm overlay (`[D75]`, `[D78]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwarmBoardTab {
    #[default]
    Messages,
    Threads,
    Cards,
}

impl SwarmBoardTab {
    pub const fn next(self) -> Self {
        match self {
            Self::Messages => Self::Threads,
            Self::Threads => Self::Cards,
            Self::Cards => Self::Messages,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Messages => "Messages",
            Self::Threads => "Threads",
            Self::Cards => "Cards",
        }
    }
}

/// Canonical 5-tier Attention Inbox overlay view state (`OPP-07`, `[D83]`, ADR 0021).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboxOverlayState {
    pub snapshot: InboxProjectionSnapshot,
    pub remote_nodes: Vec<RemoteInboxNodeStatus>,
    pub selected: usize,
    pub replying: bool,
    pub reply_composer: ComposerState,
    /// Optional project filter toggled via `p` (`None` = All Projects, `Some(slug)` = Project: `<slug>`).
    pub project_scope: Option<ProjectSlug>,
    /// Remembered project slug so pressing `p` toggles cleanly between All Projects and Project: `<slug>`.
    pub last_project_scope: Option<ProjectSlug>,
}

impl InboxOverlayState {
    /// Replace the canonical projection snapshot (sorted via L0 `cmp_inbox_projection_items`)
    /// and clamp selection.
    pub fn apply_projection(
        &mut self,
        mut snapshot: InboxProjectionSnapshot,
        remote_nodes: Vec<RemoteInboxNodeStatus>,
    ) {
        sort_inbox_snapshot(&mut snapshot);
        self.snapshot = snapshot;
        self.remote_nodes = remote_nodes;
        self.clamp_selection();
    }

    /// Return all items in strict L0 canonical 5-tier order (`epsilon_proto::cmp_inbox_projection_items`):
    /// `NeedsApproval` (`expires_at_ms` ASC -> `created_at_ms` ASC), `Questions`/`AlertsAndUpdates`
    /// (`created_at_ms` ASC), `Snoozed` (`snoozed_until_ms` ASC), `Resolved` (`updated_at_ms` DESC).
    pub fn visible_items(&self) -> Vec<&InboxProjectionItem> {
        let mut out: Vec<&InboxProjectionItem> = self.snapshot.items.iter().collect();
        out.sort_by(|a, b| cmp_inbox_projection_items(a, b));
        out
    }

    pub fn selected_item(&self) -> Option<&InboxProjectionItem> {
        let items = self.visible_items();
        items.get(self.selected).copied()
    }

    pub fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn select_next(&mut self) {
        let len = self.snapshot.items.len();
        if len > 0 {
            self.selected = (self.selected + 1).min(len - 1);
        }
    }

    pub fn clamp_selection(&mut self) {
        let len = self.snapshot.items.len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }
}

/// Default snooze window (1 hour in milliseconds) for keyboard triage (`s`).
pub const DEFAULT_SNOOZE_DURATION_MS: u64 = 60 * 60 * 1000;

/// Interactive Swarm overlay view state: worker roster + live durable board tail, Board v2
/// threads, and causal Cards (ADR 0010, ADR 0014, ADR 0020).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SwarmOverlayState {
    pub roster: Option<SwarmRoster>,
    pub board: Vec<BoardMessage>,
    pub threads: Vec<BoardThreadSummary>,
    pub entries: Vec<ResolvedBoardEntry>,
    pub cards: Vec<Card>,
    pub board_tab: SwarmBoardTab,
    pub selected_thread: usize,
    pub active_thread_id: Option<String>,
    pub selected_member: usize,
    pub board_scroll_from_bottom: usize,
    pub composing_board: bool,
    pub board_composer: ComposerState,
}

impl SwarmOverlayState {
    /// Build deterministic, cycle-safe visible tree rows from `roster.members` delegating to
    /// `epsilon_ui_model`'s canonical [`WebUiState::build_swarm_tree_rows_for`]
    /// (`coordinator` pinned first -> active-first -> name ASC; ADR 0014, ADR 0025).
    pub fn visible_tree_rows(&self, collapsed_nodes: &BTreeSet<String>) -> Vec<SwarmTreeRow> {
        let Some(roster) = &self.roster else {
            return Vec::new();
        };
        let canonical = WebUiState::new().build_swarm_tree_rows_for(roster);
        project_tui_swarm_tree_rows(&canonical, collapsed_nodes)
    }

    /// Deterministic tree-ordered member list (all nodes expanded).
    pub fn ordered_members(&self) -> Vec<&SwarmMember> {
        let Some(roster) = &self.roster else {
            return Vec::new();
        };
        let canonical = WebUiState::new().build_swarm_tree_rows_for(roster);
        canonical
            .into_iter()
            .filter_map(|row| roster.members.get(&row.name))
            .collect()
    }

    pub fn selected_tree_row(&self, collapsed_nodes: &BTreeSet<String>) -> Option<SwarmTreeRow> {
        let rows = self.visible_tree_rows(collapsed_nodes);
        rows.into_iter().nth(self.selected_member)
    }

    pub fn selected_member(&self) -> Option<&SwarmMember> {
        let members = self.ordered_members();
        members.get(self.selected_member).copied()
    }

    pub fn selected_member_in_tree(
        &self,
        collapsed_nodes: &BTreeSet<String>,
    ) -> Option<&SwarmMember> {
        let roster = self.roster.as_ref()?;
        let row = self.selected_tree_row(collapsed_nodes)?;
        roster.members.get(&row.name)
    }

    pub fn select_prev(&mut self) {
        self.selected_member = self.selected_member.saturating_sub(1);
    }

    pub fn select_next(&mut self) {
        let count = self.ordered_members().len();
        if count > 0 {
            self.selected_member = (self.selected_member + 1).min(count - 1);
        }
    }

    pub fn select_next_in_tree(&mut self, collapsed_nodes: &BTreeSet<String>) {
        let count = self.visible_tree_rows(collapsed_nodes).len();
        if count > 0 {
            self.selected_member = (self.selected_member + 1).min(count - 1);
        }
    }

    pub fn clamp_selection(&mut self) {
        let count = self.ordered_members().len();
        if count == 0 {
            self.selected_member = 0;
        } else if self.selected_member >= count {
            self.selected_member = count - 1;
        }
    }

    pub fn clamp_selection_in_tree(&mut self, collapsed_nodes: &BTreeSet<String>) {
        let count = self.visible_tree_rows(collapsed_nodes).len();
        if count == 0 {
            self.selected_member = 0;
        } else if self.selected_member >= count {
            self.selected_member = count - 1;
        }
    }

    /// Append or deduplicate a board message while maintaining total `seq` order (`PR-06`).
    pub fn push_board_message(&mut self, msg: BoardMessage) {
        if self.board.iter().any(|existing| existing.seq == msg.seq) {
            return;
        }
        self.board.push(msg);
        self.board.sort_by_key(|m| m.seq);
    }

    pub fn update_member_state(&mut self, swarm_id: &SwarmId, member: &str, state: MemberState) {
        if let Some(roster) = &mut self.roster
            && &roster.swarm_id == swarm_id
            && let Some(record) = roster.members.get_mut(member)
        {
            record.state = state;
        }
    }

    pub fn active_worker_count(&self) -> usize {
        self.roster.as_ref().map_or(0, |roster| {
            roster
                .members
                .values()
                .filter(|m| matches!(m.state, MemberState::Working | MemberState::Waiting))
                .count()
        })
    }

    pub fn total_member_count(&self) -> usize {
        self.roster.as_ref().map_or(0, |r| r.members.len())
    }

    pub fn select_prev_thread(&mut self) {
        self.selected_thread = self.selected_thread.saturating_sub(1);
    }

    pub fn select_next_thread(&mut self) {
        if !self.threads.is_empty() {
            self.selected_thread = (self.selected_thread + 1).min(self.threads.len() - 1);
        }
    }

    pub fn selected_thread(&self) -> Option<&BoardThreadSummary> {
        self.threads.get(self.selected_thread)
    }

    pub fn set_threads(&mut self, threads: Vec<BoardThreadSummary>) {
        self.threads = threads;
        if self.threads.is_empty() {
            self.selected_thread = 0;
        } else {
            self.selected_thread = self.selected_thread.min(self.threads.len() - 1);
        }
    }
}

/// Display mode inside [`ActiveView::SessionsOverlay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionsNavigatorMode {
    /// Unified recursive `AgentTree` navigator projected from hydrated `AgentNode`s /
    /// `AgentTreeNode`s (ADR 0028, retiring the legacy `FlatSessions` fallback).
    #[default]
    AgentTree,
    /// Project-grouped hierarchical tree rendered directly from [`UiModel::sidebar_tree_view`].
    ProjectTree,
}

/// One flattened navigable row projected recursively from [`UiModel::agent_tree_sidebar_view`]
/// (ADR 0028).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentTreeNavRow {
    Node {
        view: Box<AgentTreeNodeView>,
        rail_prefix: String,
        is_last_sibling: bool,
        has_children: bool,
        is_active_session: bool,
    },
    AttentionInbox {
        badge_count: usize,
    },
}

/// One flattened navigable row projected deterministically from [`UiModel::sidebar_tree_view`].
#[derive(Debug, Clone, PartialEq)]
pub enum ProjectTreeNavRow {
    ChiefOfStaff {
        active: bool,
        session_id: Option<SessionId>,
    },
    AttentionInbox {
        badge_count: usize,
    },
    ProjectHeader {
        slug: ProjectSlug,
        name: String,
        active_agent_count: usize,
        total_agent_count: usize,
        active_swarm_count: usize,
        idle_swarm_count: usize,
        is_idle: bool,
        is_remote_only: bool,
        host_label: Option<String>,
        collapsed: bool,
        cos_enabled: bool,
        cos_session_id: Option<SessionId>,
        boundary: epsilon_proto::CosBoundaryPolicy,
        pinned_node_label: Option<String>,
        pinned_node_online: bool,
        inbox_badge_count: usize,
    },
    ProjectIdleSwarmsToggle {
        slug: ProjectSlug,
        count: usize,
        expanded: bool,
        connector: &'static str,
    },
    SwarmHeader {
        swarm_id: SwarmId,
        host_peer: Option<PeerId>,
        host_label: Option<String>,
        title: String,
        active_member_count: usize,
        total_member_count: usize,
        working_count: usize,
        waiting_count: usize,
        retired_count: usize,
        is_active: bool,
        unread_mentions: usize,
        collapsed: bool,
        show_retired_workers: bool,
        connector: &'static str,
        has_killed_member: bool,
    },
    SwarmAgent {
        swarm_id: SwarmId,
        host_peer: Option<PeerId>,
        row: epsilon_ui_model::SwarmTreeRow,
        rail_prefix: String,
    },
    RetiredWorkersToggle {
        swarm_id: SwarmId,
        host_peer: Option<PeerId>,
        hidden_count: usize,
        rail_prefix: String,
    },
    DirectSession {
        session: WebSessionSummary,
        is_active_session: bool,
        connector: &'static str,
    },
    IdleProjectsToggle {
        count: usize,
        expanded: bool,
        filter_mode: SidebarFilterMode,
    },
}

/// Interactive `/sessions` & `Ctrl+P` Project-Grouped Tree navigator overlay state across
/// daemon projects, swarms, agents, and direct sessions.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionsOverlayState {
    pub mode: SessionsNavigatorMode,
    pub sessions: Vec<SessionSummary>,
    pub selected: usize,
    pub tree_selected: usize,
}

impl SessionsOverlayState {
    pub fn set_sessions(
        &mut self,
        sessions: Vec<SessionSummary>,
        active_session_id: Option<&SessionId>,
    ) {
        self.sessions = sessions;
        if let Some(active) = active_session_id
            && let Some(idx) = self
                .sessions
                .iter()
                .position(|s| &s.meta.session_id == active)
        {
            self.selected = idx;
            return;
        }
        if self.sessions.is_empty() {
            self.selected = 0;
        } else {
            self.selected = self.selected.min(self.sessions.len() - 1);
        }
    }

    pub fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn select_next(&mut self) {
        if !self.sessions.is_empty() {
            self.selected = (self.selected + 1).min(self.sessions.len() - 1);
        }
    }

    pub fn selected_session(&self) -> Option<&SessionSummary> {
        self.sessions.get(self.selected)
    }

    pub fn select_prev_tree(&mut self) {
        self.tree_selected = self.tree_selected.saturating_sub(1);
    }

    pub fn select_next_tree(&mut self, row_count: usize) {
        if row_count > 0 {
            self.tree_selected = (self.tree_selected + 1).min(row_count - 1);
        }
    }

    pub fn clamp_tree_selection(&mut self, row_count: usize) {
        if row_count == 0 {
            self.tree_selected = 0;
        } else if self.tree_selected >= row_count {
            self.tree_selected = row_count - 1;
        }
    }
}

/// One numbered artifact or `epsilon://` citation indexed in [`ArtifactsOverlayState`] (`[1]`..`[N]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiArtifactItem {
    /// 1-based badge number (`[1]`..`[N]`) kept in sync with transcript badges.
    pub index: usize,
    pub title: String,
    pub filename: String,
    pub uri: String,
    pub rel_path: Option<String>,
    pub card_id: Option<String>,
    pub media_type: String,
    pub size_bytes: Option<u64>,
    pub is_snapshot: bool,
    pub short_sha: Option<String>,
    pub node_label: Option<String>,
    pub read_only_cache_path: Option<String>,
    pub preview_text: Option<String>,
    pub line_start: Option<u32>,
    pub line_end: Option<u32>,
    pub provenance_badge: String,
}

impl TuiArtifactItem {
    /// Compute canonical human-readable provenance badge (`local · live`, `orcrist · live`, `snap · 8a3f1c`).
    pub fn compute_provenance_badge(
        is_snapshot: bool,
        node_label: Option<&str>,
        short_sha: Option<&str>,
    ) -> String {
        match (is_snapshot, node_label, short_sha) {
            (true, Some(node), Some(sha)) => format!("snap · {node} · {sha}"),
            (true, None, Some(sha)) => format!("snap · {sha}"),
            (true, Some(node), None) => format!("snap · {node}"),
            (true, None, None) => "snap".to_owned(),
            (false, Some(node), _) => format!("{node} · live"),
            (false, None, _) => "local · live".to_owned(),
        }
    }

    /// Returns `true` whenever editing in-place MUST be disallowed (remote peer or immutable snapshot).
    pub fn is_read_only(&self) -> bool {
        self.is_snapshot || self.node_label.is_some()
    }

    /// Explicit read-only honesty banner for remote `[orcrist]` and immutable snapshot items.
    pub fn read_only_banner(&self) -> Option<String> {
        if self.is_snapshot {
            if let Some(node) = &self.node_label {
                Some(format!("Immutable snapshot from [{node}] (0400)"))
            } else {
                Some("Immutable snapshot (0400)".to_owned())
            }
        } else {
            self.node_label
                .as_ref()
                .map(|node| format!("Read-only from [{node}] (0400 cache)"))
        }
    }

    /// Canonical copyable path respecting remote `[orcrist]` and immutable snapshot honesty rules.
    pub fn copyable_path(&self) -> String {
        if self.is_snapshot
            && let Some(sha) = &self.short_sha
        {
            return format!("snapshot:{sha} ({})", self.filename);
        }
        if let Some(rel) = &self.rel_path {
            let suffix = match (self.line_start, self.line_end) {
                (Some(s), Some(e)) if s == e => format!(":L{s}"),
                (Some(s), Some(e)) => format!(":L{s}-L{e}"),
                (Some(s), None) => format!(":L{s}"),
                _ => String::new(),
            };
            if let Some(node) = &self.node_label {
                format!("{node}:{rel}{suffix}")
            } else {
                format!("{rel}{suffix}")
            }
        } else if let Some(sha) = &self.short_sha {
            format!("snapshot:{sha} ({})", self.filename)
        } else {
            self.filename.clone()
        }
    }

    /// Classify the artifact preview format using canonical `epsilon_ui_model::detect_preview_kind`.
    pub fn format_kind(&self) -> ArtifactFormatKind {
        detect_preview_kind(&self.media_type, &self.filename)
    }

    /// Return a fail-closed validated workspace-relative path via `epsilon_ui_model::validate_artifact_rel_path`.
    pub fn validated_rel_path(&self) -> Option<String> {
        self.rel_path
            .as_deref()
            .and_then(|raw| validate_artifact_rel_path(raw).ok())
    }

    /// Convert this TUI artifact item into a shared `epsilon_ui_model::ArtifactTabItem`.
    pub fn to_tab_item(&self) -> ArtifactTabItem {
        ArtifactTabItem {
            title: self.title.clone(),
            filename: self.filename.clone(),
            media_type: self.media_type.clone(),
            size_bytes: self.size_bytes,
            sha256: self.short_sha.clone(),
            rel_path: self.validated_rel_path(),
            node_label: self.node_label.clone(),
            is_snapshot: self.is_snapshot,
            line_start: self.line_start,
            line_end: self.line_end,
            preview_url: None,
            download_url: None,
            raw_url: None,
        }
    }

    /// Compact badge label for inline transcript rendering (e.g. `card.rs:444-455` or `report.md · snap`).
    pub fn compact_badge_label(&self) -> String {
        let mut label = if !self.filename.is_empty() {
            self.filename.clone()
        } else {
            self.title.clone()
        };
        match (self.line_start, self.line_end) {
            (Some(s), Some(e)) if s == e => label.push_str(&format!(":{s}")),
            (Some(s), Some(e)) => label.push_str(&format!(":{s}-{e}")),
            (Some(s), None) => label.push_str(&format!(":{s}")),
            _ => {}
        }
        if self.is_snapshot {
            label.push_str(" · snap");
        } else if let Some(node) = &self.node_label {
            label.push_str(&format!(" · {node}"));
        }
        label
    }
}

/// Interactive `Ctrl+F` / `/files` / `/open N` artifact & citation browser overlay state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactsOverlayState {
    pub items: Vec<TuiArtifactItem>,
    pub selected: usize,
    pub scroll_offset: usize,
    pub status_message: Option<String>,
}

/// Convenience alias matching the presentation specification (`ArtifactsOverlay`).
pub type ArtifactsOverlay = ArtifactsOverlayState;

impl ArtifactsOverlayState {
    pub fn selected_item(&self) -> Option<&TuiArtifactItem> {
        self.items.get(self.selected)
    }

    pub fn select_prev(&mut self) {
        let prev = self.selected.saturating_sub(1);
        if prev != self.selected {
            self.selected = prev;
            self.scroll_offset = 0;
        }
    }

    pub fn select_next(&mut self) {
        if !self.items.is_empty() {
            let next = (self.selected + 1).min(self.items.len() - 1);
            if next != self.selected {
                self.selected = next;
                self.scroll_offset = 0;
            }
        }
    }

    pub fn select_first(&mut self) {
        if self.selected != 0 {
            self.selected = 0;
            self.scroll_offset = 0;
        }
    }

    pub fn select_last(&mut self) {
        if !self.items.is_empty() {
            let last = self.items.len() - 1;
            if self.selected != last {
                self.selected = last;
                self.scroll_offset = 0;
            }
        }
    }

    pub fn scroll_preview_down(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_add(lines);
    }

    pub fn scroll_preview_up(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_sub(lines);
    }

    pub fn clamp_selection(&mut self) {
        if self.items.is_empty() {
            self.selected = 0;
            self.scroll_offset = 0;
        } else {
            self.selected = self.selected.min(self.items.len() - 1);
        }
    }

    pub fn renumber(&mut self) {
        for (i, item) in self.items.iter_mut().enumerate() {
            item.index = i + 1;
        }
        self.clamp_selection();
    }

    pub fn set_items(&mut self, mut items: Vec<TuiArtifactItem>) {
        for (i, item) in items.iter_mut().enumerate() {
            item.index = i + 1;
        }
        self.items = items;
        self.clamp_selection();
    }

    pub fn select_by_number(&mut self, one_based: usize) -> Result<&TuiArtifactItem, String> {
        if one_based == 0 || one_based > self.items.len() {
            if self.items.is_empty() {
                return Err(format!(
                    "No artifacts available to open (requested [{one_based}])"
                ));
            }
            return Err(format!(
                "Artifact [{one_based}] out of range (valid: 1..={})",
                self.items.len()
            ));
        }
        self.selected = one_based - 1;
        self.scroll_offset = 0;
        Ok(&self.items[self.selected])
    }

    pub fn find_by_uri(&self, canonical_uri: &str) -> Option<&TuiArtifactItem> {
        self.items.iter().find(|item| item.uri == canonical_uri)
    }

    pub fn find_by_card_id(&self, card_id: &str) -> Option<&TuiArtifactItem> {
        self.items
            .iter()
            .find(|item| item.card_id.as_deref() == Some(card_id))
    }
}

/// Strictly extract RFC 3986 validated `epsilon://` citations from prose or Markdown links.
///
/// Zero regex bare-path guessing: every candidate MUST pass [`epsilon_proto::parse_epsilon_uri`].
pub fn extract_epsilon_uris(text: &str) -> Vec<EpsilonUri> {
    let mut out = Vec::new();
    let mut search_from = 0usize;

    while let Some(rel_idx) = text[search_from..].find("epsilon://") {
        let start = search_from + rel_idx;
        let tail = &text[start..];

        let mut end_rel = tail.len();
        for (byte_idx, ch) in tail.char_indices() {
            if ch.is_whitespace()
                || matches!(
                    ch,
                    ')' | ']' | '>' | '"' | '\'' | '`' | ',' | ';' | '<' | '(' | '[' | '{' | '}'
                )
            {
                end_rel = byte_idx;
                break;
            }
        }

        let raw_candidate = &tail[..end_rel];
        let trimmed = raw_candidate.trim_end_matches('.');
        if let Ok(parsed) = parse_epsilon_uri(raw_candidate) {
            out.push(parsed);
        } else if !trimmed.is_empty()
            && trimmed.len() != raw_candidate.len()
            && let Ok(parsed) = parse_epsilon_uri(trimmed)
        {
            out.push(parsed);
        }

        search_from = start + "epsilon://".len();
    }

    out
}

/// Non-breaking keyboard focus state for interactive `:::ui` controls in the transcript (`ADR 0026`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IuiFocusState {
    pub active: bool,
    pub selected_index: usize,
    pub focused_block_id: Option<String>,
    pub focused_node_id: Option<String>,
    pub editing_input: bool,
    pub input_buffer: String,
    pub collapsible_overrides: BTreeMap<String, bool>,
}

impl IuiFocusState {
    pub fn exit(&mut self) {
        self.active = false;
        self.focused_block_id = None;
        self.focused_node_id = None;
        self.editing_input = false;
        self.input_buffer.clear();
    }
}

/// Provider choice inside the Stage 1 onboarding form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnboardingProviderChoice {
    #[default]
    Gemini,
    OpenAi,
}

/// Active stage tab inside [`ActiveView::OnboardingOverlay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnboardingSection {
    #[default]
    Auto,
    Stage0Health,
    Stage1Provider,
    Stage2Project,
    Stage3Pairing,
}

/// Focused interactive field inside [`ActiveView::OnboardingOverlay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnboardingFocusField {
    #[default]
    ProviderToggle,
    ApiKeyInput,
    DefaultModelInput,
    SaveVerifyButton,
    ReloadConfigButton,
    ProjectSlugInput,
    ProjectPathInput,
    ProjectTitleInput,
    RegisterProjectButton,
    LaunchCosButton,
}

/// Transient, zero-persistence form state for the Stage 0–3 Onboarding & Pairing overlay.
///
/// SECURITY: `api_key_input` is redacted in `Debug`, rendered strictly as `*`, NEVER copied
/// into `UiModel`, transcript, or logs, and cleared immediately on submit or overlay close.
#[derive(Clone, Default)]
pub struct OnboardingOverlayState {
    pub section: OnboardingSection,
    pub focus: OnboardingFocusField,
    pub provider: OnboardingProviderChoice,
    api_key_input: Vec<char>,
    pub default_model_input: String,
    pub project_slug_input: String,
    pub project_path_input: String,
    pub project_title_input: String,
    pub status_note: Option<String>,
}

impl std::fmt::Debug for OnboardingOverlayState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnboardingOverlayState")
            .field("section", &self.section)
            .field("focus", &self.focus)
            .field("provider", &self.provider)
            .field("api_key_input", &"<redacted>")
            .field("default_model_input", &self.default_model_input)
            .field("project_slug_input", &self.project_slug_input)
            .field("project_path_input", &self.project_path_input)
            .field("project_title_input", &self.project_title_input)
            .field("status_note", &self.status_note)
            .finish()
    }
}

impl Drop for OnboardingOverlayState {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

impl OnboardingOverlayState {
    #[must_use]
    pub fn api_key_char_len(&self) -> usize {
        self.api_key_input.len()
    }

    pub fn push_api_key_char(&mut self, c: char) {
        self.api_key_input.push(c);
    }

    pub fn pop_api_key_char(&mut self) {
        if let Some(last) = self.api_key_input.last_mut() {
            *last = '\0';
            std::hint::black_box(last as *mut char);
        }
        self.api_key_input.pop();
    }

    pub fn clear_sensitive(&mut self) {
        self.api_key_input.fill('\0');
        std::hint::black_box(self.api_key_input.as_slice());
        self.api_key_input.clear();
    }

    fn take_api_key(&mut self) -> String {
        let slice = self.api_key_input.as_slice();
        let start = slice
            .iter()
            .position(|c| !c.is_whitespace())
            .unwrap_or(slice.len());
        let end = slice
            .iter()
            .rposition(|c| !c.is_whitespace())
            .map_or(start, |idx| idx + 1);
        let out: String = slice[start..end].iter().copied().collect();
        self.clear_sensitive();
        out
    }

    #[must_use]
    pub fn is_text_input_focused(&self) -> bool {
        matches!(
            self.focus,
            OnboardingFocusField::ApiKeyInput
                | OnboardingFocusField::DefaultModelInput
                | OnboardingFocusField::ProjectSlugInput
                | OnboardingFocusField::ProjectPathInput
                | OnboardingFocusField::ProjectTitleInput
        )
    }
}

/// Thin client view model holding zero authoritative session state (ADR 0010, ADR 0025).
///
/// Embeds the canonical cross-surface [`UiModel`] (`SurfaceCapabilities::tui()`) so Inbox ranking,
/// snooze timestamps, writable-peer enforcement, active-agent counting, agent/session tree order,
/// and reconnect catch-up execute one unified pure-Rust state machine shared with Web, macOS, and iOS.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Unified pure-Rust logical UI model shared across all 4 client surfaces (ADR 0025).
    pub ui_model: UiModel,
    pub connection_status: ConnectionStatus,
    pub active_view: ActiveView,
    pub active_session_id: Option<SessionId>,
    pub session_meta: Option<SessionMeta>,
    pub model_config: ModelConfig,
    pub token_usage: TokenUsage,
    pub session_state: SessionState,
    pub running_tasks: BTreeMap<TaskId, TaskInfo>,
    pub transcript: Vec<TranscriptItem>,
    pub tree_entries: Vec<SessionEntry>,
    pub composer: ComposerState,
    pub tree_overlay: TreeOverlayState,
    pub swarm_overlay: SwarmOverlayState,
    pub sessions_overlay: SessionsOverlayState,
    pub inbox_overlay: InboxOverlayState,
    pub artifacts_overlay: ArtifactsOverlayState,
    pub iui_focus: IuiFocusState,
    pub onboarding_overlay: OnboardingOverlayState,
    pub collapsed_tree_nodes: BTreeSet<String>,
    pub active_project: Option<ProjectRecord>,
    pub projects: Vec<ProjectRecord>,
    pub projects_loading: bool,
    pub user_agent: Option<UserAgentRecord>,
    pub user_agent_loading: bool,
    pub agents: Vec<AgentRecord>,
    pub agent_tree: Vec<AgentTreeNode>,
    pub cards: Vec<Card>,
    pub selected_card: Option<Card>,
    pub mesh_nodes: Vec<GatewayNodeSnapshot>,
    pub peer_labels: BTreeMap<PeerId, String>,
    pub cross_node_budgets: Vec<CrossNodeBudgetSummary>,
    pub inbox_approvals: Vec<ApprovalRecord>,
    pub pending_approvals_count: usize,
    pub prompt_templates: Vec<PromptTemplate>,
    pub discovered_models: Vec<DiscoveredModel>,
    pub models_loading: bool,
    pub transcript_scroll_from_bottom: usize,
    pub default_thoughts_collapsed: bool,
    pub default_bash_collapsed: bool,
    pub status_message: Option<String>,
    pub jumped_from_swarm: bool,
    last_seq_by_scope: BTreeMap<EventScope, u64>,
    counted_usage_entries: BTreeSet<EntryId>,
    seen_entry_ids: BTreeSet<EntryId>,
    active_streaming_turn_index: Option<usize>,
    pending_unreconciled_turn_index: Option<usize>,
    last_triage_rpc_id: Option<u64>,
    wall_clock_enabled: bool,
}

impl AppState {
    /// Construct a fresh view model for a connected target.
    pub fn new(target: ConnectionTarget) -> Self {
        Self::with_connection_status(ConnectionStatus::connected(target))
    }

    /// Construct a fresh view model with an explicit initial [`ConnectionStatus`].
    pub fn with_connection_status(connection_status: ConnectionStatus) -> Self {
        let mut ui_model = UiModel::new(SurfaceCapabilities::tui(), 0);
        ui_model.state_mut().connection = to_model_connection_status(&connection_status);
        Self {
            ui_model,
            connection_status,
            active_view: ActiveView::Transcript,
            active_session_id: None,
            session_meta: None,
            model_config: ModelConfig::new(DEFAULT_MODEL_LABEL),
            token_usage: TokenUsage::default(),
            session_state: SessionState::Idle,
            running_tasks: BTreeMap::new(),
            transcript: Vec::new(),
            tree_entries: Vec::new(),
            composer: ComposerState::new(),
            tree_overlay: TreeOverlayState::default(),
            swarm_overlay: SwarmOverlayState::default(),
            sessions_overlay: SessionsOverlayState::default(),
            inbox_overlay: InboxOverlayState::default(),
            artifacts_overlay: ArtifactsOverlayState::default(),
            iui_focus: IuiFocusState::default(),
            onboarding_overlay: OnboardingOverlayState::default(),
            collapsed_tree_nodes: BTreeSet::new(),
            active_project: None,
            projects: Vec::new(),
            projects_loading: false,
            user_agent: None,
            user_agent_loading: false,
            agents: Vec::new(),
            agent_tree: Vec::new(),
            cards: Vec::new(),
            selected_card: None,
            mesh_nodes: Vec::new(),
            peer_labels: BTreeMap::new(),
            cross_node_budgets: Vec::new(),
            inbox_approvals: Vec::new(),
            pending_approvals_count: 0,
            prompt_templates: Vec::new(),
            discovered_models: Vec::new(),
            models_loading: false,
            transcript_scroll_from_bottom: 0,
            default_thoughts_collapsed: true,
            default_bash_collapsed: true,
            status_message: None,
            jumped_from_swarm: false,
            last_seq_by_scope: BTreeMap::new(),
            counted_usage_entries: BTreeSet::new(),
            seen_entry_ids: BTreeSet::new(),
            active_streaming_turn_index: None,
            pending_unreconciled_turn_index: None,
            last_triage_rpc_id: None,
            wall_clock_enabled: false,
        }
    }

    /// Advance the embedded [`UiModel`]'s deterministic logical clock (`PR-01`, ADR 0011).
    pub fn tick(&mut self, now_ms: u64) {
        let _ = self.ui_model.apply_wire(UiWireInput::Tick { now_ms });
    }

    /// Return the embedded [`UiModel`]'s current logical clock in epoch milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.ui_model.now_ms()
    }

    /// Mark that the interactive runner should inject live wall-clock ticks into `ui_model`.
    pub(crate) fn enable_wall_clock(&mut self) {
        self.wall_clock_enabled = true;
    }

    pub(crate) fn wall_clock_enabled(&self) -> bool {
        self.wall_clock_enabled
    }

    /// Unified fail-closed writability check delegating to `ui_model` (`ADR 0024`, `ADR 0025`).
    pub fn check_peer_writability(
        &self,
        peer_id: Option<&PeerId>,
        access: RpcAccessClass,
    ) -> WritabilityCheck {
        let target = match peer_id {
            Some(peer) => TargetNode::Remote(peer.clone()),
            None => TargetNode::Local,
        };
        self.ui_model.state().check_writability(&target, access)
    }

    /// Convenience boolean wrapper around [`Self::check_peer_writability`] (`ADR 0024`).
    pub fn is_peer_writable(&self, peer_id: &PeerId) -> bool {
        self.ui_model.state().is_peer_writable(peer_id)
    }

    /// Enforce fail-closed peer writability for mutating operations; sets `status_message` on denial.
    pub(crate) fn guard_peer_write(&mut self, peer_id: Option<&PeerId>) -> bool {
        match self.check_peer_writability(peer_id, RpcAccessClass::LocalOrWritablePeer) {
            WritabilityCheck::Writable => true,
            WritabilityCheck::ReadOnly { reason } => {
                self.set_status_message(reason.user_message());
                false
            }
        }
    }

    /// Connection target (`Local`, `Mesh`, or `Ssh(host)`).
    pub fn target(&self) -> &ConnectionTarget {
        self.connection_status.target()
    }

    /// Whether the active session is currently running a turn, tool, or compaction.
    pub fn is_busy(&self) -> bool {
        matches!(
            self.session_state,
            SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting
        )
    }

    /// Number of currently running daemon-supervised background `bash` tasks.
    pub fn running_task_count(&self) -> usize {
        self.running_tasks
            .values()
            .filter(|task| matches!(task.state, TaskState::Running))
            .count()
    }

    /// Last applied sequence number for a given [`EventScope`], for `events.subscribe(after_seq)`.
    pub fn last_seq(&self, scope: &EventScope) -> u64 {
        self.last_seq_by_scope.get(scope).copied().unwrap_or(0)
    }

    /// Last applied sequence number for the currently active session scope.
    pub fn active_session_last_seq(&self) -> u64 {
        self.active_session_id
            .as_ref()
            .map_or(0, |id| self.last_seq(&EventScope::Session(id.clone())))
    }

    /// Last applied sequence number for the currently loaded swarm scope, if any.
    pub fn active_swarm_last_seq(&self) -> u64 {
        self.active_swarm_id()
            .map_or(0, |id| self.last_seq(&EventScope::Swarm(id)))
    }

    /// Resolve a crisp display label for `peer_id` delegating to `ui_model`'s canonical resolver.
    pub fn peer_label(&self, peer_id: &PeerId) -> String {
        if let Some(lbl) = self.peer_labels.get(peer_id)
            && !lbl.is_empty()
        {
            return lbl.clone();
        }
        self.ui_model.state().peer_label(peer_id)
    }

    /// Feed a synthetic RPC response into `self.ui_model` by dispatching `trigger_event`,
    /// locating the emitted `UiEffect::RpcCall` matching `expected_method`, and applying
    /// `ServerFrame::Response(RpcResponse::ok(..))` cleanly without leaving stray pending RPCs.
    fn feed_model_rpc_response(
        &mut self,
        trigger_event: UiEvent,
        expected_method: &str,
        payload: Value,
    ) -> bool {
        let update = self.ui_model.dispatch(UiIntent::Ui(trigger_event));
        let mut target_req_id = None;
        let mut extra_effects = Vec::new();
        for eff in update.effects {
            match eff {
                UiEffect::RpcCall { id, method, .. }
                    if method == expected_method && target_req_id.is_none() =>
                {
                    target_req_id = Some(id);
                }
                other => extra_effects.push(other),
            }
        }
        self.retire_unexecuted_model_effects(extra_effects);
        let Some(req_id) = target_req_id else {
            return false;
        };
        let wire_update = self.ui_model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(RpcId::from(req_id), payload)),
        });
        self.retire_unexecuted_model_effects(wire_update.effects);
        true
    }

    /// Hydrate mesh nodes, peer labels, projects, swarms, sessions, cross-node budgets, local peer
    /// id, swarm rosters, and pending inbox count from `mesh.gateway.snapshot` into both `AppState`
    /// and `ui_model` so `sidebar_tree_view()` reflects the full multi-project, multi-node tree.
    pub fn apply_gateway_snapshot(&mut self, snapshot: MeshGatewaySnapshot) {
        if let Ok(payload) = serde_json::to_value(&snapshot) {
            let _ = self.feed_model_rpc_response(
                UiEvent::RefreshGateway {
                    refresh_remote: false,
                },
                "mesh.gateway.snapshot",
                payload,
            );
        }
        let model_state = self.ui_model.state_mut();
        for node in &snapshot.nodes {
            if !node.label.is_empty() {
                model_state
                    .peer_labels
                    .insert(node.peer_id.clone(), node.label.clone());
                self.peer_labels
                    .insert(node.peer_id.clone(), node.label.clone());
            }
        }
        if model_state.inbox_projection.items.is_empty() {
            model_state.inbox_pending_count = snapshot.pending_approvals_count;
        }
        self.projects = model_state.projects.clone();
        self.mesh_nodes = snapshot.nodes;
        self.cross_node_budgets = snapshot.budgets;
        self.pending_approvals_count = snapshot.pending_approvals_count;
    }

    /// Hydrate Attention Inbox approval records and pending count from legacy `inbox.list` (`PR-02`)
    /// by routing through `ui_model`'s canonical `inbox.list` projection builder.
    pub fn apply_inbox_list(&mut self, approvals: Vec<ApprovalRecord>, pending_count: usize) {
        let payload = json!({
            "approvals": approvals,
            "pending_count": pending_count,
        });
        let _ = self.apply_inbox_list_value(payload);
    }

    /// Hydrate Attention Inbox from a raw `inbox.list` RPC JSON response by feeding it directly
    /// through `ui_model` (canonical 5-tier projection + PR-02 legacy fallback + L0 sorting).
    pub fn apply_inbox_list_value(&mut self, val: Value) -> bool {
        let has_projection = val
            .get("projection")
            .and_then(|v| serde_json::from_value::<InboxProjectionSnapshot>(v.clone()).ok())
            .is_some();
        let has_approvals = val
            .get("approvals")
            .and_then(|v| serde_json::from_value::<Vec<ApprovalRecord>>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<Vec<ApprovalRecord>>(val.clone()).ok())
            .is_some();
        if !has_projection && !has_approvals {
            return false;
        }

        let explicit_pending = val
            .get("pending_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize);

        let update = self.ui_model.dispatch(UiIntent::Ui(UiEvent::RefreshInbox));
        let mut inbox_list_req_id = None;
        let mut extra_effects = Vec::new();
        for eff in update.effects {
            match eff {
                UiEffect::RpcCall { id, method, .. }
                    if method == "inbox.list" && inbox_list_req_id.is_none() =>
                {
                    inbox_list_req_id = Some(id);
                }
                other => extra_effects.push(other),
            }
        }
        self.retire_unexecuted_model_effects(extra_effects);
        if let Some(req_id) = inbox_list_req_id {
            let wire_update = self.ui_model.apply_wire(UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse::ok(RpcId::from(req_id), val)),
            });
            self.retire_unexecuted_model_effects(wire_update.effects);
        }

        sort_inbox_snapshot(&mut self.ui_model.state_mut().inbox_projection);
        self.ui_model.state_mut().recompute_inbox_pending_count();

        let snapshot = self.ui_model.state().inbox_projection.clone();
        let remote_nodes = self.ui_model.state().inbox_remote_nodes.clone();
        let approvals = self.ui_model.state().inbox_approvals.clone();
        let derived_pending = approvals
            .iter()
            .filter(|a| a.status == ApprovalStatus::Pending)
            .count();
        let pending_count = explicit_pending.unwrap_or(derived_pending);

        for item in &snapshot.items {
            if let (Some(peer), Some(label)) = (&item.peer_id, &item.node_label)
                && !label.is_empty()
            {
                self.ui_model
                    .state_mut()
                    .peer_labels
                    .insert(peer.clone(), label.clone());
                self.peer_labels.insert(peer.clone(), label.clone());
            }
        }
        for node in &remote_nodes {
            if !node.node_label.is_empty() {
                self.ui_model
                    .state_mut()
                    .peer_labels
                    .insert(node.peer_id.clone(), node.node_label.clone());
                self.peer_labels
                    .insert(node.peer_id.clone(), node.node_label.clone());
            }
        }

        self.inbox_approvals = approvals;
        self.pending_approvals_count = pending_count;
        self.inbox_overlay.apply_projection(snapshot, remote_nodes);
        true
    }

    /// Hydrate the canonical 5-tier [`InboxProjectionSnapshot`] (plus legacy approvals and remote
    /// node health) into both `ui_model` and `inbox_overlay` (`OPP-07`, `[D83]`, ADR 0021).
    pub fn apply_inbox_projection(
        &mut self,
        mut snapshot: InboxProjectionSnapshot,
        remote_nodes: Vec<RemoteInboxNodeStatus>,
        approvals: Vec<ApprovalRecord>,
        pending_count: usize,
    ) {
        sort_inbox_snapshot(&mut snapshot);
        for item in &snapshot.items {
            if let (Some(peer), Some(label)) = (&item.peer_id, &item.node_label)
                && !label.is_empty()
            {
                self.ui_model
                    .state_mut()
                    .peer_labels
                    .insert(peer.clone(), label.clone());
                self.peer_labels.insert(peer.clone(), label.clone());
            }
        }
        for node in &remote_nodes {
            if !node.node_label.is_empty() {
                self.ui_model
                    .state_mut()
                    .peer_labels
                    .insert(node.peer_id.clone(), node.node_label.clone());
                self.peer_labels
                    .insert(node.peer_id.clone(), node.node_label.clone());
            }
        }
        {
            let model_state = self.ui_model.state_mut();
            model_state.inbox_projection = snapshot.clone();
            model_state.inbox_remote_nodes = remote_nodes.clone();
            model_state.inbox_approvals = approvals.clone();
            model_state.recompute_inbox_pending_count();
            if model_state.inbox_projection.items.is_empty() {
                model_state.inbox_pending_count = pending_count;
            }
            model_state.clamp_inbox_selection();
        }
        self.inbox_approvals = approvals;
        self.pending_approvals_count = pending_count;
        self.inbox_overlay.apply_projection(snapshot, remote_nodes);
    }

    /// Resolve the last `inbox.triage` RPC dispatched through `ui_model` so `ui_model` updates
    /// its projection cleanly and never retains dangling pending request entries (`PR-08`).
    pub fn apply_inbox_triage_response(&mut self, response: Result<Value, String>) {
        if let Some(req_id) = self.last_triage_rpc_id.take() {
            match response {
                Ok(val) => {
                    let wire_update = self.ui_model.apply_wire(UiWireInput::ServerFrame {
                        peer_id: None,
                        frame: ServerFrame::Response(RpcResponse::ok(RpcId::from(req_id), val)),
                    });
                    self.retire_unexecuted_model_effects(wire_update.effects);
                    sort_inbox_snapshot(&mut self.ui_model.state_mut().inbox_projection);
                    self.ui_model.state_mut().recompute_inbox_pending_count();
                    let snap = self.ui_model.state().inbox_projection.clone();
                    let remote = self.ui_model.state().inbox_remote_nodes.clone();
                    self.inbox_overlay.apply_projection(snap, remote);
                }
                Err(message) => {
                    let wire_update = self.ui_model.apply_wire(UiWireInput::RpcTransportError {
                        id: req_id,
                        peer_id: None,
                        code: -32000,
                        message,
                    });
                    self.retire_unexecuted_model_effects(wire_update.effects);
                }
            }
        }
    }

    /// Count of active non-snoozed Attention Inbox items for the status bar badge.
    /// Return InboxOverlay items filtered by the active `project_scope` (when set via `p` or `i`).
    pub fn visible_inbox_overlay_items(&self) -> Vec<InboxProjectionItem> {
        let all = self.inbox_overlay.visible_items();
        let Some(ref scope) = self.inbox_overlay.project_scope else {
            return all.into_iter().cloned().collect();
        };
        let ui_state = self.ui_model.state();
        all.into_iter()
            .filter(|item| ui_state.inbox_item_project_slug(item).as_ref() == Some(scope))
            .cloned()
            .collect()
    }

    /// Return the currently selected item from `visible_inbox_overlay_items()`, respecting
    /// `inbox_overlay.project_scope` so `a`/`d`/`r`/`s`/`c` always act on the visible card.
    pub fn selected_inbox_overlay_item(&self) -> Option<InboxProjectionItem> {
        let items = self.visible_inbox_overlay_items();
        if items.is_empty() {
            return None;
        }
        let idx = self.inbox_overlay.selected.min(items.len() - 1);
        items.into_iter().nth(idx)
    }

    pub fn inbox_active_count(&self) -> usize {
        let proj_open = self.ui_model.state().inbox_projection.counts.all_open();
        if proj_open > 0 || !self.ui_model.state().inbox_projection.items.is_empty() {
            proj_open
        } else {
            self.pending_approvals_count
        }
    }

    /// Canonical deduplicated count of active (`Working | Waiting`) swarm members across local +
    /// remote rosters plus active solo sessions (`[D83]`), delegating strictly to `ui_model`.
    pub fn active_agents_count(&self) -> usize {
        self.ui_model.state().total_active_agents_count()
    }

    /// Apply a `agent.list` response.
    pub fn apply_agents_list(&mut self, agents: Vec<AgentRecord>) {
        self.agents = agents;
        if self.agents.is_empty() {
            self.set_status_message("Agents: none");
        } else {
            let preview: Vec<String> = self
                .agents
                .iter()
                .take(5)
                .map(|a| format!("{} ({:?})", a.agent_id, a.state))
                .collect();
            let more = self.agents.len().saturating_sub(preview.len());
            let suffix = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            self.set_status_message(format!(
                "Agents ({}): {}{suffix}",
                self.agents.len(),
                preview.join(", ")
            ));
        }
    }

    /// Apply an `agent.get` or `agent.spawn` response.
    pub fn apply_agent_record(&mut self, agent: AgentRecord, label: &str) {
        if let Some(existing) = self
            .agents
            .iter_mut()
            .find(|a| a.agent_id == agent.agent_id)
        {
            *existing = agent.clone();
        } else {
            self.agents.push(agent.clone());
        }
        let ws = agent
            .workspace_mode
            .map(|m| m.as_str())
            .unwrap_or("inherit");
        self.set_status_message(format!(
            "{label}: {} ({:?}, model={}, workspace={ws})",
            agent.agent_id, agent.state, agent.model.model
        ));
    }

    /// Apply an `agent.tree` response (`roots` only, backwards-compatible helper).
    pub fn apply_agent_tree(&mut self, roots: Vec<AgentTreeNode>) {
        self.apply_agent_tree_payload(roots, &Value::Null);
    }

    /// Apply a canonical ADR 0028 `agent.tree` response, hydrating canonical [`AgentNode`]s from
    /// `"nodes"` alongside legacy [`AgentTreeNode`] `"roots"` into `ui_model`.
    pub fn apply_agent_tree_payload(&mut self, roots: Vec<AgentTreeNode>, raw_payload: &Value) {
        let mut hydrated_nodes: BTreeMap<AgentId, AgentNode> = BTreeMap::new();
        let mut hydrated_paths: BTreeMap<AgentId, String> = BTreeMap::new();

        if let Some(raw_nodes) = raw_payload.get("nodes") {
            match raw_nodes {
                Value::Array(items) => {
                    for item in items {
                        if let Some(node_val) = item.get("node")
                            && let Ok(node) = serde_json::from_value::<AgentNode>(node_val.clone())
                        {
                            if let Some(p) = item.get("path").and_then(Value::as_str)
                                && !p.trim().is_empty()
                            {
                                hydrated_paths.insert(node.id.clone(), p.trim().to_owned());
                            }
                            hydrated_nodes.insert(node.id.clone(), node);
                        } else if let Ok(node) = serde_json::from_value::<AgentNode>(item.clone()) {
                            hydrated_nodes.insert(node.id.clone(), node);
                        }
                    }
                }
                Value::Object(map) => {
                    for node_val in map.values() {
                        if let Ok(node) = serde_json::from_value::<AgentNode>(node_val.clone()) {
                            hydrated_nodes.insert(node.id.clone(), node);
                        }
                    }
                }
                _ => {}
            }
        }

        if hydrated_nodes.is_empty() && !roots.is_empty() {
            synthesize_nodes_from_agent_tree_roots(&roots, None, &mut hydrated_nodes);
        }

        if !hydrated_nodes.is_empty() {
            let ms = self.ui_model.state_mut();
            ms.agent_nodes = hydrated_nodes;
            ms.agent_node_paths = hydrated_paths;
            ms.collapsed_agent_nodes
                .retain(|id| ms.agent_nodes.contains_key(id));
        }

        let total = if !self.ui_model.state().agent_nodes.is_empty() {
            self.ui_model.state().agent_nodes.len()
        } else {
            count_agent_tree_nodes(&roots)
        };
        self.agent_tree = roots;
        if self.sessions_overlay.mode == SessionsNavigatorMode::AgentTree {
            let count = self.agent_tree_nav_rows().len();
            self.sessions_overlay.clamp_tree_selection(count);
        }
        self.set_status_message(format!("Agent tree: {total} agent(s)"));
    }

    /// Apply a canonical `agent.send` response (ADR 0028).
    pub fn apply_agent_send_result(&mut self, target: &str, val: Value) {
        let route = val
            .get("route")
            .or_else(|| val.get("delivery"))
            .and_then(Value::as_str)
            .unwrap_or("direct");
        let reply_preview = val
            .get("reply")
            .or_else(|| val.get("assistant_text"))
            .or_else(|| val.get("text"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(reply) = reply_preview {
            let snippet = truncate_single_line(reply, 120);
            self.set_status_message(format!("[{target}] ({route}): {snippet}"));
        } else if let Some(path) = val.get("path").and_then(Value::as_str) {
            self.set_status_message(format!("Sent to {path} ({route})"));
        } else {
            self.set_status_message(format!("Sent to {target} ({route})"));
        }
    }

    /// Apply a canonical `agent.digest` response (ADR 0028).
    pub fn apply_agent_digest_result(&mut self, target: Option<&str>, val: Value) {
        let scope = target
            .or_else(|| val.get("path").and_then(Value::as_str))
            .unwrap_or("/");
        if let Some(summary) = val
            .get("summary")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.set_status_message(format!(
                "Digest [{scope}]: {}",
                truncate_single_line(summary, 140)
            ));
            return;
        }
        let total = val
            .get("nodes")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .or_else(|| {
                val.get("counts")
                    .and_then(|c| c.get("total"))
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
            })
            .unwrap_or(0);
        let working = val
            .get("counts")
            .and_then(|c| c.get("working"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let approvals = val
            .get("open_approvals")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let questions = val
            .get("open_questions")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.set_status_message(format!(
            "Digest [{scope}]: {total} node(s), {working} working, {approvals} approval(s), {questions} question(s)"
        ));
    }

    /// Apply a canonical `agent.branches` response (ADR 0004, ADR 0028) into the intra-session
    /// JSONL branches overlay (`TreeOverlay`).
    pub fn apply_agent_branches_result(&mut self, val: Value) {
        let entries: Vec<SessionEntry> = val
            .get("entries")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let head_id: Option<EntryId> = val
            .get("head_id")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());
        self.tree_entries = entries;
        let effective_head = head_id
            .as_ref()
            .or_else(|| self.session_meta.as_ref().and_then(|m| m.head_id.as_ref()));
        self.tree_overlay
            .rebuild(&self.tree_entries, effective_head);
        self.active_view = ActiveView::TreeOverlay;
        if let Some(path) = val.get("path").and_then(Value::as_str) {
            self.set_status_message(format!(
                "Branches for {path}: {} entries",
                self.tree_overlay.rows.len()
            ));
        }
    }

    /// Apply a `card.list` response.
    pub fn apply_cards_list(&mut self, cards: Vec<Card>) {
        self.swarm_overlay.cards = cards.clone();
        self.cards = cards;
        self.sync_artifacts_from_sources();
        let open = self
            .cards
            .iter()
            .filter(|c| c.state == CardLifecycleState::Open)
            .count();
        self.set_status_message(format!("Cards: {} total ({open} open)", self.cards.len()));
    }

    /// Apply a `card.show` response.
    pub fn apply_card_detail(&mut self, card: Card) {
        let delegated = card
            .delegated_by
            .as_deref()
            .map(|d| format!(" (delegated by {d})"))
            .unwrap_or_default();
        let msg = format!(
            "Card {} [{}|{}] {}{delegated}: {}",
            card.card_id,
            card.kind.kind_name(),
            card.state,
            card.from,
            card.kind.summary_text()
        );
        self.selected_card = Some(card);
        self.sync_artifacts_from_sources();
        self.set_status_message(msg);
    }

    /// Apply a `board.threads` response (`[D75]`, ADR 0020).
    pub fn apply_board_threads(&mut self, threads: Vec<BoardThreadSummary>) {
        let count = threads.len();
        let open = threads.iter().filter(|t| !t.resolved).count();
        self.swarm_overlay.set_threads(threads);
        self.set_status_message(format!("Board threads: {count} ({open} open)"));
    }

    /// Apply a `board.list` response (`[D75]`, ADR 0020).
    pub fn apply_board_entries(
        &mut self,
        entries: Vec<ResolvedBoardEntry>,
        thread_id: Option<String>,
    ) {
        let count = entries.len();
        self.swarm_overlay.entries = entries;
        self.swarm_overlay.active_thread_id = thread_id.clone();
        if let Some(tid) = thread_id {
            self.set_status_message(format!("Thread '{tid}': {count} entry/entries"));
        } else {
            self.set_status_message(format!("Board entries: {count}"));
        }
    }

    /// Update a single [`ApprovalRecord`] after `inbox.approve` or `inbox.deny`.
    pub fn apply_inbox_decision(&mut self, record: ApprovalRecord) {
        let approval_id = record.approval_id.clone();
        let next_status = record.status;
        if let Some(existing) = self
            .inbox_approvals
            .iter_mut()
            .find(|a| a.approval_id == record.approval_id)
        {
            *existing = record;
        } else {
            self.inbox_approvals.insert(0, record);
        }
        self.pending_approvals_count = self
            .inbox_approvals
            .iter()
            .filter(|a| a.status == ApprovalStatus::Pending)
            .count();
        if next_status != ApprovalStatus::Pending {
            for item in &mut self.inbox_overlay.snapshot.items {
                if item.approval_id.as_deref() == Some(approval_id.as_str())
                    || item.id == approval_id
                {
                    item.tier = InboxTier::Resolved;
                    item.status = next_status.to_string();
                }
            }
            sort_inbox_snapshot(&mut self.inbox_overlay.snapshot);
            self.inbox_overlay.clamp_selection();
        }
        {
            let model_state = self.ui_model.state_mut();
            model_state.inbox_approvals = self.inbox_approvals.clone();
            model_state.inbox_projection = self.inbox_overlay.snapshot.clone();
            model_state.recompute_inbox_pending_count();
            model_state.clamp_inbox_selection();
        }
    }

    /// Look up cross-node budget summary for `slug` if present.
    pub fn cross_node_budget(&self, slug: &ProjectSlug) -> Option<&CrossNodeBudgetSummary> {
        self.cross_node_budgets.iter().find(|b| &b.project == slug)
    }

    /// Active swarm identifier, derived from either the loaded swarm roster or active session meta.
    pub fn active_swarm_id(&self) -> Option<SwarmId> {
        self.swarm_overlay
            .roster
            .as_ref()
            .map(|r| r.swarm_id.clone())
            .or_else(|| self.session_meta.as_ref().and_then(|m| m.swarm_id.clone()))
    }

    pub fn set_connection_status(&mut self, status: ConnectionStatus) {
        let model_status = to_model_connection_status(&status);
        if matches!(
            model_status,
            ModelConnectionStatus::Reconnecting { .. } | ModelConnectionStatus::Disconnected { .. }
        ) {
            // Route disconnect transitions through `UiEvent::TransportStatusChanged` so `ui_model`
            // clears private `global_subscribed` and re-emits `EventScope::Global` on 2nd+ reconnects.
            let update = self
                .ui_model
                .dispatch(UiIntent::Ui(UiEvent::ConnectionChanged {
                    status: model_status,
                }));
            self.retire_unexecuted_model_effects(update.effects);
        } else {
            self.ui_model.state_mut().connection = model_status;
        }
        self.connection_status = status;
    }

    pub fn set_status_message(&mut self, msg: impl Into<String>) {
        self.status_message = Some(msg.into());
    }

    pub fn clear_status_message(&mut self) {
        self.status_message = None;
    }

    pub fn set_prompt_templates(&mut self, templates: Vec<PromptTemplate>) {
        self.prompt_templates = templates;
    }

    /// Toggle collapse state across all thought blocks and update the default for new thoughts.
    pub fn toggle_thoughts(&mut self) {
        self.default_thoughts_collapsed = !self.default_thoughts_collapsed;
        for item in &mut self.transcript {
            if let TranscriptItem::AssistantTurn(turn) = item
                && let Some(thought) = &mut turn.thought
            {
                thought.collapsed = self.default_thoughts_collapsed;
            }
        }
    }

    /// Toggle collapse state across all `bash` blocks and update the default for new blocks.
    pub fn toggle_bash_blocks(&mut self) {
        self.default_bash_collapsed = !self.default_bash_collapsed;
        for item in &mut self.transcript {
            if let TranscriptItem::BashBlock(block) = item {
                block.collapsed = self.default_bash_collapsed;
            }
        }
    }

    /// Apply a combined [`TuiSnapshot`] cleanly.
    pub fn apply_snapshot(&mut self, snapshot: TuiSnapshot) {
        if !snapshot.prompt_templates.is_empty() {
            self.prompt_templates = snapshot.prompt_templates;
        }
        if let Some(session) = snapshot.session {
            self.apply_session_snapshot(session);
        }
        if let Some(swarm) = snapshot.swarm {
            self.apply_swarm_snapshot(swarm);
        }
        if !snapshot.sessions.is_empty() {
            self.apply_sessions_list(snapshot.sessions);
        }
    }

    /// Hydrate active session transcript, model, tasks, and `/tree` state from a [`SessionSnapshot`].
    pub fn apply_session_snapshot(&mut self, snapshot: SessionSnapshot) {
        let session_id = snapshot.meta.session_id.clone();
        self.active_session_id = Some(session_id.clone());
        self.model_config = snapshot.meta.model.clone();
        self.session_state = snapshot.state;

        let tree_source = if snapshot.tree_entries.is_empty() {
            snapshot.entries.clone()
        } else {
            snapshot.tree_entries.clone()
        };
        self.tree_entries = tree_source;

        let active_head = snapshot.meta.head_id.clone();
        self.session_meta = Some(snapshot.meta);

        let active_entries = project_active_branch(&snapshot.entries, active_head.as_ref())
            .or_else(|| project_active_branch(&self.tree_entries, active_head.as_ref()))
            .unwrap_or_else(|| snapshot.entries.clone());
        self.rebuild_transcript_from_entries(&active_entries);

        if matches!(snapshot.state, SessionState::Idle | SessionState::Waiting) {
            self.finish_active_streaming_turn_if_open();
        }

        if let Some(meta) = self.session_meta.clone() {
            self.ui_model.state_mut().hydrate_session(
                meta,
                snapshot.state,
                self.tree_entries.clone(),
                snapshot.last_seq,
            );
            if matches!(snapshot.state, SessionState::Idle | SessionState::Waiting) {
                self.ui_model.state_mut().clear_active_turn_indicators();
                self.ui_model.state_mut().session_state = snapshot.state;
            }
            self.flush_ui_model_transcript_sync();
        }
        self.rebuild_tree_overlay_from_model();

        self.running_tasks.clear();
        for task in snapshot.running_tasks {
            if matches!(task.state, TaskState::Running) {
                self.running_tasks.insert(task.id.clone(), task);
            }
        }

        if !snapshot.prompt_templates.is_empty() {
            self.prompt_templates = snapshot.prompt_templates;
        }

        let scope = EventScope::Session(session_id);
        self.set_scope_last_seq(scope, snapshot.last_seq);
        self.transcript_scroll_from_bottom = 0;
        self.rebuild_artifacts_index();
    }

    /// Hydrate `/tree` entries from `session.tree`, mirroring into `ui_model` and rebuilding via
    /// [`WebUiState::build_tree_rows`].
    pub fn apply_tree_entries(&mut self, entries: Vec<SessionEntry>) {
        self.tree_entries = entries.clone();
        let model_state = self.ui_model.state_mut();
        model_state.tree_entries = entries;
        if let Some(meta) = &self.session_meta {
            model_state.session_meta = Some(meta.clone());
        }
        self.rebuild_tree_overlay_from_model();
    }

    fn rebuild_tree_overlay_from_model(&mut self) {
        let model_state = self.ui_model.state_mut();
        model_state.tree_entries = self.tree_entries.clone();
        if let Some(meta) = &self.session_meta {
            model_state.session_meta = Some(meta.clone());
        }
        let rows = self.ui_model.state().build_tree_rows();
        self.tree_overlay.rebuild_from_model_rows(rows);
    }

    /// Replace the loaded swarm roster while preserving fold state for the same swarm and
    /// clearing it when switching to a different swarm.
    pub fn set_swarm_roster(&mut self, roster: SwarmRoster) {
        self.set_swarm_roster_for_host(roster, None);
    }

    /// Replace the loaded swarm roster for an optional remote `host_peer`, mirroring into
    /// `ui_model` (`swarm_rosters`, `swarms`, `swarm_roster`, `active_swarm_id`) so both
    /// `agents_roster_view()` and `sidebar_tree_view()` stay in lockstep.
    pub fn set_swarm_roster_for_host(&mut self, roster: SwarmRoster, host_peer: Option<PeerId>) {
        let same_swarm = self
            .swarm_overlay
            .roster
            .as_ref()
            .is_some_and(|existing| existing.swarm_id == roster.swarm_id)
            && self.ui_model.state().active_swarm_host_peer == host_peer;
        let key = SwarmKey {
            host_peer: host_peer.clone(),
            swarm_id: roster.swarm_id.clone(),
        };
        {
            let model_state = self.ui_model.state_mut();
            if !same_swarm {
                self.collapsed_tree_nodes = model_state
                    .collapsed_swarm_nodes
                    .get(&key)
                    .cloned()
                    .unwrap_or_default();
            }
            let summary = WebSwarmSummary {
                swarm_id: roster.swarm_id.clone(),
                title: roster.title.clone(),
                member_count: roster.members.len(),
                project: roster.project.clone(),
                host_peer: host_peer.clone(),
            };
            if let Some(existing) = model_state.swarms.iter_mut().find(|s| s.key() == key) {
                *existing = summary;
            } else {
                model_state.swarms.push(summary);
            }
            model_state.swarm_rosters.insert(key, roster.clone());
            model_state.swarm_roster = Some(roster.clone());
            model_state.active_swarm_id = Some(roster.swarm_id.clone());
            model_state.active_swarm_host_peer = host_peer;
        }
        self.swarm_overlay.roster = Some(roster);
        self.clamp_swarm_roster_selection();
    }

    fn clamp_swarm_roster_selection(&mut self) {
        let count = self.ui_model.agents_roster_view().rows.len();
        if count == 0 {
            self.swarm_overlay.selected_member = 0;
        } else if self.swarm_overlay.selected_member >= count {
            self.swarm_overlay.selected_member = count - 1;
        }
    }

    fn sync_collapsed_tree_nodes_from_model(&mut self) {
        if let Some(key) = self.ui_model.state().active_swarm_key() {
            self.collapsed_tree_nodes = self
                .ui_model
                .state()
                .collapsed_swarm_nodes
                .get(&key)
                .cloned()
                .unwrap_or_default();
        }
    }

    /// Return the visible hierarchical Swarm tree rows respecting `collapsed_tree_nodes` (`[D45]`),
    /// delegating ordering and cycle safety strictly to `ui_model.state().build_swarm_tree_rows_for`.
    pub fn swarm_tree_rows(&self) -> Vec<SwarmTreeRow> {
        let Some(roster) = &self.swarm_overlay.roster else {
            return Vec::new();
        };
        let canonical = self.ui_model.state().build_swarm_tree_rows_for(roster);
        project_tui_swarm_tree_rows(&canonical, &self.collapsed_tree_nodes)
    }

    /// Collapse or expand the currently selected Swarm tree node if it has children (`[D45]`),
    /// dispatching [`UiIntent::ToggleSwarmTreeNode`] through `ui_model`.
    /// Returns `true` if fold state changed.
    pub fn toggle_swarm_node_collapse(&mut self) -> bool {
        let view = self.ui_model.agents_roster_view();
        let Some(key) = view.swarm_key else {
            return false;
        };
        let Some(row) = view.rows.get(self.swarm_overlay.selected_member) else {
            return false;
        };
        if !row.has_children {
            return false;
        }
        let _ = self.ui_model.dispatch(UiIntent::ToggleSwarmTreeNode {
            swarm_id: key.swarm_id.as_str().to_owned(),
            host_peer: key.host_peer,
            member_name: row.name.clone(),
        });
        self.sync_collapsed_tree_nodes_from_model();
        self.clamp_swarm_roster_selection();
        true
    }

    /// Hydrate Swarm view roster and durable message board from a [`SwarmSnapshot`].
    pub fn apply_swarm_snapshot(&mut self, snapshot: SwarmSnapshot) {
        let swarm_id = snapshot.roster.swarm_id.clone();
        self.set_swarm_roster(snapshot.roster);
        self.swarm_overlay.board.clear();
        for msg in snapshot.board {
            self.swarm_overlay.push_board_message(msg);
        }

        let scope = EventScope::Swarm(swarm_id);
        self.set_scope_last_seq(scope, snapshot.last_seq);
    }

    /// Synchronize active session/swarm/busy state into `ui_model` and emit canonical reconnect
    /// catch-up effects (`EventScope::Session`, `EventScope::Swarm`, `EventScope::Global`, plus
    /// `session.open` reload when busy for `#242`; `PR-05`, ADR 0025).
    pub fn reconnect_catch_up_effects(&mut self) -> Vec<UiEffect> {
        let active_swarm = self.active_swarm_id();
        {
            let model_state = self.ui_model.state_mut();
            model_state.active_session_id = self.active_session_id.clone();
            model_state.session_state = self.session_state;
            model_state.session_meta = self.session_meta.clone();
            model_state.active_swarm_id = active_swarm;
            model_state.active_swarm_host_peer = None;
            if let Some(roster) = &self.swarm_overlay.roster {
                model_state.swarm_roster = Some(roster.clone());
                model_state
                    .swarm_rosters
                    .insert(SwarmKey::local(roster.swarm_id.clone()), roster.clone());
            }
        }
        let update = self.ui_model.dispatch(UiIntent::ReconnectCatchUp);
        // Resolve non-TUI pending RPCs (like `swarm.list` / `session.list`) inside `ui_model`
        // quietly so `pending_requests` stays bounded (`PR-08`) without polluting `status_banner`.
        let mut out = Vec::with_capacity(update.effects.len());
        let mut unexecuted = Vec::new();
        for eff in update.effects {
            match eff {
                UiEffect::SubscribeEvents {
                    target_peer, scope, ..
                } => {
                    let after_seq = self.last_seq(&scope);
                    out.push(UiEffect::SubscribeEvents {
                        target_peer,
                        scope,
                        after_seq,
                    });
                }
                UiEffect::RpcCall {
                    id,
                    target_peer,
                    method,
                    params,
                    timeout_ms,
                } if method == "session.open" => {
                    out.push(UiEffect::RpcCall {
                        id,
                        target_peer,
                        method,
                        params,
                        timeout_ms,
                    });
                }
                other => unexecuted.push(other),
            }
        }
        self.retire_unexecuted_model_effects(unexecuted);
        out
    }

    /// Reconcile a `#242` busy-session `session.open` reload during reconnect without discarding
    /// already-streamed in-flight deltas or rolling back `last_seq` (`PR-05`).
    pub fn apply_reconnect_session_reload(&mut self, rpc_id: u64, snapshot: SessionSnapshot) {
        self.retire_model_rpc_quietly(rpc_id, "reconciled by TUI");
        let session_id = snapshot.meta.session_id.clone();
        if self.active_session_id.as_ref() != Some(&session_id) {
            return;
        }
        let scope = EventScope::Session(session_id.clone());
        let prev_seq = self.last_seq(&scope);
        let prev_head = self.session_meta.as_ref().and_then(|m| m.head_id.clone());
        let prev_entries_len = self.tree_entries.len();
        let incoming_entries_len = if snapshot.tree_entries.is_empty() {
            snapshot.entries.len()
        } else {
            snapshot.tree_entries.len()
        };
        let has_new_persisted_entries =
            snapshot.meta.head_id != prev_head || incoming_entries_len > prev_entries_len;

        if has_new_persisted_entries {
            let merged_seq = prev_seq.max(snapshot.last_seq);
            self.apply_session_snapshot(snapshot);
            self.set_scope_last_seq(scope, merged_seq);
        } else if snapshot.state == SessionState::Idle {
            // Turn finished/cancelled/errored during disconnect without adding entries: clear
            // stuck busy spinner while preserving any partial streamed transcript text (#242).
            self.session_state = SessionState::Idle;
            self.finish_active_streaming_turn_if_open();
            for item in &mut self.transcript {
                if let TranscriptItem::BashBlock(block) = item {
                    block.running = false;
                }
            }
            self.ui_model.state_mut().clear_active_turn_indicators();
        } else {
            self.session_state = snapshot.state;
            self.ui_model.state_mut().session_state = snapshot.state;
        }
    }

    /// Cleanly retire a pending `ui_model` RPC id if a reconnect `session.open` call failed,
    /// without polluting `ui_model.state.status_banner` or `diagnostic_errors`.
    pub fn cancel_model_rpc(&mut self, rpc_id: u64, message: impl Into<String>) {
        self.retire_model_rpc_quietly(rpc_id, &message.into());
    }

    fn retire_model_rpc_quietly(&mut self, rpc_id: u64, reason: &str) {
        let prev_banner = self.ui_model.state().status_banner.clone();
        let prev_is_err = self.ui_model.state().status_banner_is_error;
        let prev_diag_len = self.ui_model.state().recent_rpc_errors.len();
        let _ = self.ui_model.apply_wire(UiWireInput::RpcTransportError {
            id: rpc_id,
            peer_id: None,
            code: -32001,
            message: reason.to_owned(),
        });
        let ms = self.ui_model.state_mut();
        ms.status_banner = prev_banner;
        ms.status_banner_is_error = prev_is_err;
        ms.recent_rpc_errors.truncate(prev_diag_len);
    }

    fn retire_unexecuted_model_effects(&mut self, effects: Vec<UiEffect>) {
        for eff in effects {
            if let UiEffect::RpcCall { id, .. } = eff {
                self.retire_model_rpc_quietly(id, "not executed by TUI");
            }
        }
    }

    fn set_scope_last_seq(&mut self, scope: EventScope, seq: u64) {
        self.last_seq_by_scope.insert(scope.clone(), seq);
        let key = PeerSubscriptionKey {
            peer_id: None,
            scope,
        };
        self.ui_model
            .state_mut()
            .peer_subscriptions
            .entry(key)
            .or_default()
            .last_seen_seq = seq;
    }

    /// Explicitly set or clear the active [`ProjectRecord`] displayed in the status bar (`[D58]`).
    pub fn set_active_project(&mut self, project: Option<ProjectRecord>) {
        self.active_project = project;
    }

    /// Quietly hydrate `project.list` results into `AppState` and `ui_model` (preserving remote
    /// mesh projects) without overwriting the status banner.
    pub fn apply_projects_list_quiet(&mut self, projects: Vec<ProjectRecord>) {
        self.projects_loading = false;
        if let Some(active_slug) = self.active_project.as_ref().map(|p| p.slug.clone())
            && let Some(updated) = projects.iter().find(|p| p.slug == active_slug).cloned()
        {
            self.active_project = Some(updated);
        }
        let fed = serde_json::to_value(&projects).ok().is_some_and(|payload| {
            self.feed_model_rpc_response(
                UiEvent::RefreshProjects,
                "project.list",
                json!({ "projects": payload }),
            )
        });
        if fed {
            self.projects = self.ui_model.state().projects.clone();
        } else {
            self.ui_model.state_mut().projects = projects.clone();
            self.projects = projects;
        }
    }

    /// Apply a completed `project.list` RPC response (`[D58]`).
    pub fn apply_projects_list(&mut self, projects: Vec<ProjectRecord>) {
        self.apply_projects_list_quiet(projects);
        if self.projects.is_empty() {
            self.set_status_message("Projects: none");
        } else {
            let active_slug = self.active_project.as_ref().map(|p| p.slug.as_str());
            let preview: Vec<String> = self
                .projects
                .iter()
                .take(8)
                .map(|p| {
                    if active_slug == Some(p.slug.as_str()) {
                        format!("*{}", p.slug)
                    } else {
                        p.slug.as_str().to_owned()
                    }
                })
                .collect();
            let more = self.projects.len().saturating_sub(preview.len());
            let suffix = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            self.set_status_message(format!(
                "Projects ({}): {}{suffix} (use /project <slug>)",
                self.projects.len(),
                preview.join(", ")
            ));
        }
    }

    /// Record a failed `project.list` RPC attempt cleanly.
    pub fn apply_projects_list_error(&mut self, error: impl Into<String>) {
        self.projects_loading = false;
        self.set_status_message(format!("project.list failed: {}", error.into()));
    }

    /// Apply a completed `project.get` RPC response and select the project (`[D58]`, `[D62]`).
    pub fn apply_project_record(&mut self, project: ProjectRecord) {
        self.projects_loading = false;
        if let Some(existing) = self.projects.iter_mut().find(|p| p.slug == project.slug) {
            *existing = project.clone();
        } else {
            self.projects.push(project.clone());
            self.projects.sort_by(|a, b| a.slug.cmp(&b.slug));
        }
        let budget_suffix = project
            .token_budget
            .as_ref()
            .and_then(|b| {
                b.max_total_tokens
                    .map(|max| format!(" | [budget: {}/{}]", b.spent_total_tokens, max))
            })
            .unwrap_or_default();
        self.set_status_message(format!(
            "Project: {} ({}) | repo: {}{budget_suffix}",
            project.slug, project.title, project.repo_path
        ));
        self.ui_model.state_mut().projects = self.projects.clone();
        self.active_project = Some(project);
    }

    /// Quietly hydrate `user_agent.status` into `AppState` and `ui_model` without appending a
    /// transcript system notice.
    pub fn apply_user_agent_status_quiet(&mut self, record: Option<UserAgentRecord>) {
        self.user_agent_loading = false;
        self.ui_model.state_mut().user_agent = record.clone();
        self.user_agent = record;
    }

    /// Hydrate local swarms from a typed `swarm.list` summary list into `ui_model` while
    /// preserving any already-discovered remote swarms from gateway snapshots.
    pub fn apply_swarms_list(&mut self, swarms: Vec<WebSwarmSummary>) {
        let model_state = self.ui_model.state_mut();
        let mut merged = Vec::with_capacity(swarms.len() + model_state.swarms.len());
        for mut sw in swarms {
            sw.host_peer = None;
            merged.push(sw);
        }
        for existing in &model_state.swarms {
            if existing.host_peer.is_some() {
                merged.push(existing.clone());
            }
        }
        model_state.swarms = merged;
    }

    /// Hydrate a raw `swarm.list` JSON payload (either `Vec<SwarmRoster>` or `Vec<WebSwarmSummary>`
    /// directly or under `"swarms"`) into `ui_model`.
    pub fn apply_swarms_list_value(&mut self, val: Value) -> bool {
        let Some(arr) = val
            .get("swarms")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        else {
            return false;
        };
        let model_state = self.ui_model.state_mut();
        let mut parsed = Vec::with_capacity(arr.len());
        for item in arr {
            if let Ok(roster) = serde_json::from_value::<SwarmRoster>(item.clone()) {
                let sw_key = SwarmKey::local(roster.swarm_id.clone());
                parsed.push(WebSwarmSummary {
                    swarm_id: roster.swarm_id.clone(),
                    title: roster.title.clone(),
                    member_count: roster.members.len(),
                    project: roster.project.clone(),
                    host_peer: None,
                });
                model_state.swarm_rosters.insert(sw_key, roster);
            } else if let Ok(mut summary) = serde_json::from_value::<WebSwarmSummary>(item.clone())
            {
                summary.host_peer = None;
                parsed.push(summary);
            }
        }
        for existing in &model_state.swarms {
            if existing.host_peer.is_some() {
                parsed.push(existing.clone());
            }
        }
        model_state.swarms = parsed;
        true
    }

    /// Record a failed `project.get` RPC attempt cleanly.
    pub fn apply_project_get_error(&mut self, slug: &str, error: impl Into<String>) {
        self.projects_loading = false;
        self.set_status_message(format!("project.get '{slug}' failed: {}", error.into()));
    }

    /// Apply a completed `user_agent.status` RPC response (`[D56]`, `[D57]`).
    ///
    /// Displays placement `Pinned(server_id)`, `epoch`, `session_id`, and `model` cleanly in
    /// the transcript and status line. Returns `Some(session_id)` when `open` is `true` and
    /// the User Agent is initialized so the runner can switch to its session.
    pub fn apply_user_agent_status(
        &mut self,
        record: Option<UserAgentRecord>,
        open: bool,
    ) -> Option<SessionId> {
        self.user_agent_loading = false;
        self.ui_model.state_mut().user_agent = record.clone();
        self.user_agent = record.clone();
        match record {
            Some(rec) => {
                let placement = match &rec.placement {
                    UserAgentPlacement::Pinned { server_id } => format!("Pinned({server_id})"),
                };
                let summary = format!(
                    "placement={placement} epoch={} session_id={} model={}",
                    rec.epoch, rec.session_id, rec.model.model
                );
                self.transcript.push(TranscriptItem::SystemNotice {
                    id: None,
                    kind: SystemNoticeKind::Info,
                    source: "user-agent".to_owned(),
                    body: summary.clone(),
                });
                if open {
                    self.set_status_message(format!("Opening User Agent: {summary}"));
                    Some(rec.session_id)
                } else {
                    self.set_status_message(format!("User Agent: {summary}"));
                    None
                }
            }
            None => {
                let msg = "User Agent not initialized (run `epsilon user-agent init`)".to_owned();
                self.transcript.push(TranscriptItem::SystemNotice {
                    id: None,
                    kind: SystemNoticeKind::Info,
                    source: "user-agent".to_owned(),
                    body: msg.clone(),
                });
                self.set_status_message(msg);
                None
            }
        }
    }

    /// Record a failed `user_agent.status` RPC attempt cleanly.
    pub fn apply_user_agent_status_error(&mut self, error: impl Into<String>) {
        self.user_agent_loading = false;
        self.set_status_message(format!("user_agent.status failed: {}", error.into()));
    }

    /// Update the `/sessions` picker list and mirror into `ui_model` (preserving remote sessions
    /// hydrated from `mesh.gateway.snapshot`) so `total_active_agents_count()` and
    /// `sidebar_tree_view()` stay accurate (`[D83]`).
    pub fn apply_sessions_list(&mut self, sessions: Vec<SessionSummary>) {
        let mut merged: Vec<WebSessionSummary> =
            sessions.iter().map(session_summary_to_web).collect();
        for existing in &self.ui_model.state().sessions {
            if existing.host_peer.is_some() {
                merged.push(existing.clone());
            }
        }
        self.ui_model.state_mut().sessions = merged;
        self.sessions_overlay
            .set_sessions(sessions, self.active_session_id.as_ref());
    }

    /// Returns `true` when `ui_model` has project, swarm, user-agent, or inbox data warranting
    /// the hierarchical Project-Grouped Tree navigator on `/sessions`.
    pub fn has_project_tree_data(&self) -> bool {
        let ms = self.ui_model.state();
        !ms.projects.is_empty()
            || !ms.swarms.is_empty()
            || !ms.swarm_rosters.is_empty()
            || ms.user_agent.is_some()
            || ms.inbox_projection.counts.all_open() > 0
    }

    /// Open [`ActiveView::SessionsOverlay`] directly into the Project-Grouped Tree Navigator
    /// (`Ctrl+P`, `/nav`, `/workspaces`).
    pub fn open_project_tree(&mut self) -> Vec<TuiAction> {
        self.sessions_overlay.mode = SessionsNavigatorMode::ProjectTree;
        let count = self.project_tree_nav_rows().len();
        self.sessions_overlay.clamp_tree_selection(count);
        self.set_active_view(ActiveView::SessionsOverlay);
        vec![TuiAction::OpenSessions]
    }

    /// Open [`ActiveView::SessionsOverlay`] in the canonical recursive `AgentTree` navigator
    /// (`/tree`, ADR 0028).
    pub fn open_agent_tree(&mut self) -> Vec<TuiAction> {
        self.sessions_overlay.mode = SessionsNavigatorMode::AgentTree;
        let count = self.agent_tree_nav_rows().len();
        self.sessions_overlay.clamp_tree_selection(count);
        self.set_active_view(ActiveView::SessionsOverlay);
        vec![TuiAction::AgentTree { swarm_id: None }]
    }

    /// Flatten [`UiModel::agent_tree_sidebar_view`] recursively into deterministic navigable
    /// [`AgentTreeNavRow`] entries with Unicode box-drawing rail prefixes (ADR 0028).
    pub fn agent_tree_nav_rows(&self) -> Vec<AgentTreeNavRow> {
        let sidebar = self.ui_model.sidebar_tree_view();
        let active_only = sidebar.filter_mode == SidebarFilterMode::Active;
        let agent_tree = &sidebar.agent_tree;

        fn subtree_is_active(node: &AgentTreeNodeView) -> bool {
            node.is_active
                || node.disposition.is_working()
                || node.children.iter().any(subtree_is_active)
        }

        fn push_recursive(
            nodes: &[AgentTreeNodeView],
            ancestor_continuations: &[bool],
            active_only: bool,
            active_sid: Option<&SessionId>,
            out: &mut Vec<AgentTreeNavRow>,
        ) {
            let visible: Vec<&AgentTreeNodeView> = nodes
                .iter()
                .filter(|n| !active_only || subtree_is_active(n))
                .collect();
            let total = visible.len();
            for (idx, node) in visible.into_iter().enumerate() {
                let is_last = idx + 1 == total;
                let mut rail = String::new();
                if !ancestor_continuations.is_empty() {
                    for &cont in &ancestor_continuations[..ancestor_continuations.len() - 1] {
                        rail.push_str(if cont { "│  " } else { "   " });
                    }
                    rail.push_str(if is_last { "└─ " } else { "├─ " });
                }
                let has_children = !node.children.is_empty();
                let is_active_session = active_sid == Some(&node.session_id);
                out.push(AgentTreeNavRow::Node {
                    view: Box::new(node.clone()),
                    rail_prefix: rail,
                    is_last_sibling: is_last,
                    has_children,
                    is_active_session,
                });
                if has_children && !node.collapsed {
                    let mut next_ancestors = ancestor_continuations.to_vec();
                    next_ancestors.push(!is_last);
                    push_recursive(
                        &node.children,
                        &next_ancestors,
                        active_only,
                        active_sid,
                        out,
                    );
                }
            }
        }

        let mut rows = Vec::new();
        push_recursive(
            &agent_tree.roots,
            &[],
            active_only,
            self.active_session_id.as_ref(),
            &mut rows,
        );
        // When canonical `agent_nodes` have not yet been hydrated from `agent.tree`, ensure any
        // raw `session.list` entries (including swarm-scoped sessions whose roster was not yet
        // fetched) remain reachable inside the unified `AgentTree` navigator without needing the
        // retired `FlatSessions` fallback.
        if self.ui_model.state().agent_nodes.is_empty() {
            let mut seen_sessions: BTreeSet<SessionId> = rows
                .iter()
                .filter_map(|r| match r {
                    AgentTreeNavRow::Node { view, .. } => Some(view.session_id.clone()),
                    AgentTreeNavRow::AttentionInbox { .. } => None,
                })
                .collect();
            for summary in &self.sessions_overlay.sessions {
                if !seen_sessions.insert(summary.meta.session_id.clone()) {
                    continue;
                }
                let is_working = matches!(
                    summary.state,
                    SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting
                );
                if active_only && !is_working {
                    continue;
                }
                let disp = match summary.state {
                    SessionState::Streaming
                    | SessionState::RunningTool
                    | SessionState::Compacting => AgentDisposition::Working,
                    SessionState::Waiting => AgentDisposition::Waiting {
                        reason: WaitReason::ExternalEvent,
                    },
                    SessionState::Idle => AgentDisposition::Idle {
                        implicit: false,
                        summary: None,
                    },
                };
                let slug = summary
                    .meta
                    .agent_name
                    .as_deref()
                    .unwrap_or(summary.meta.session_id.as_str())
                    .to_owned();
                let label = summary
                    .meta
                    .title
                    .as_deref()
                    .filter(|t| !t.trim().is_empty())
                    .or(summary.meta.agent_name.as_deref())
                    .unwrap_or(summary.meta.session_id.as_str())
                    .to_owned();
                let path = match &summary.meta.swarm_id {
                    Some(sw) => format!("/{}/{}", sw.as_str(), slug),
                    None => format!("/{slug}"),
                };
                let id_raw: String = summary
                    .meta
                    .session_id
                    .as_str()
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let Ok(id) = AgentId::new(&id_raw) else {
                    continue;
                };
                let board_scope_id = summary
                    .meta
                    .swarm_id
                    .as_ref()
                    .and_then(|sw| ScopeId::new(sw.as_str()).ok());
                let is_active_session =
                    self.active_session_id.as_ref() == Some(&summary.meta.session_id);
                rows.push(AgentTreeNavRow::Node {
                    view: Box::new(AgentTreeNodeView {
                        id,
                        path,
                        slug: slug.clone(),
                        label,
                        session_id: summary.meta.session_id.clone(),
                        parent_id: None,
                        project: None,
                        privacy: PrivacyBoundary::Standard,
                        disposition: disp,
                        model_id: summary.meta.model.model.clone(),
                        workspace_mode: WorkspaceMode::Inherit,
                        has_memory: false,
                        board_scope_id,
                        board_handle: summary.meta.swarm_id.as_ref().map(|_| slug),
                        pinned_node: None,
                        unread_mentions: 0,
                        depth: 0,
                        collapsed: false,
                        is_active: is_working,
                        is_root: false,
                        is_persistent: false,
                        archived: false,
                        children: Vec::new(),
                    }),
                    rail_prefix: String::new(),
                    is_last_sibling: true,
                    has_children: false,
                    is_active_session,
                });
            }
        }
        if agent_tree.unread_inbox_count > 0 || !rows.is_empty() {
            rows.push(AgentTreeNavRow::AttentionInbox {
                badge_count: agent_tree.unread_inbox_count,
            });
        }
        rows
    }

    /// Flatten [`UiModel::sidebar_tree_view`] into deterministic navigable rows with crisp Unicode
    /// box-drawing rail prefixes (`├─`, `└─`, `│`). All grouping, sorting, folding, and tree
    /// topology are delegated strictly to `epsilon_ui_model::UiModel`.
    pub fn project_tree_nav_rows(&self) -> Vec<ProjectTreeNavRow> {
        let view = self.ui_model.sidebar_tree_view();
        let active_sid = self.active_session_id.as_ref();
        let mut rows = Vec::new();

        // 1. Pinned Top Items
        rows.push(ProjectTreeNavRow::ChiefOfStaff {
            active: view.chief_of_staff_active,
            session_id: view.user_agent.as_ref().map(|ua| ua.session_id.clone()),
        });
        rows.push(ProjectTreeNavRow::AttentionInbox {
            badge_count: view.inbox_badge_count,
        });

        // 2. Active Projects Tree
        for project in &view.active_projects {
            push_project_group_nav_rows(&mut rows, project, view.filter_mode, active_sid);
        }

        // 3. Standalone Swarms (not assigned to a project)
        let standalone_active = &view.standalone_active_swarms;
        let standalone_idle = if view.filter_mode == SidebarFilterMode::All {
            &view.standalone_idle_swarms[..]
        } else {
            &[]
        };
        for sw in standalone_active.iter().chain(standalone_idle.iter()) {
            push_swarm_node_nav_rows(&mut rows, sw, "", "  ");
        }

        // 4. Unassigned Direct / Solo Sessions
        let visible_solo = if view.filter_mode == SidebarFilterMode::Active {
            &view.active_solo_sessions[..]
        } else {
            &view.solo_sessions[..]
        };
        for session in visible_solo {
            rows.push(ProjectTreeNavRow::DirectSession {
                is_active_session: active_sid == Some(&session.session_id),
                session: session.clone(),
                connector: "",
            });
        }

        // 5. Smart Idle-Project Folding
        if view.idle_projects_count > 0 {
            rows.push(ProjectTreeNavRow::IdleProjectsToggle {
                count: view.idle_projects_count,
                expanded: view.show_idle_projects,
                filter_mode: view.filter_mode,
            });
            if view.show_idle_projects {
                for project in &view.idle_projects {
                    push_project_group_nav_rows(&mut rows, project, view.filter_mode, active_sid);
                }
            }
        }

        rows
    }

    /// Apply a completed `models.list` discovery result and format a concise status summary (`[D29]`).
    pub fn apply_models_list(&mut self, models: Vec<DiscoveredModel>) {
        self.models_loading = false;
        self.discovered_models = models;
        let current = format!(
            "{} ({})",
            self.model_config.model,
            thinking_level_label(self.model_config.thinking_level)
        );
        if self.discovered_models.is_empty() {
            self.set_status_message(format!("Model: {current} | no models discovered"));
        } else {
            let preview: Vec<&str> = self
                .discovered_models
                .iter()
                .take(8)
                .map(DiscoveredModel::short_id)
                .collect();
            let more = self.discovered_models.len().saturating_sub(preview.len());
            let suffix = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            self.set_status_message(format!(
                "Model: {current} | Available ({}): {}{suffix} (use /model <id>)",
                self.discovered_models.len(),
                preview.join(", ")
            ));
        }
    }

    /// Record a failed `models.list` discovery attempt cleanly without crashing or blocking.
    pub fn apply_models_list_error(&mut self, error: impl Into<String>) {
        self.models_loading = false;
        self.set_status_message(format!("models.list failed: {}", error.into()));
    }

    /// Pure event reducer with per-scope `seq <= last_seq` deduplication for reconnect replay (`PR-05`).
    ///
    /// Returns `true` if the event was applied, or `false` if it was deduplicated, ignored for an
    /// inactive session/swarm, or failed closed on a malformed catch-up snapshot.
    pub fn apply_event(&mut self, env: EventEnvelope) -> bool {
        if let DaemonEvent::SnapshotCatchUp {
            scope,
            latest_seq,
            snapshot,
        } = env.event
        {
            if !self.apply_snapshot_catch_up(&scope, snapshot) {
                return false;
            }
            if env.scope != scope && env.seq > 0 {
                self.set_scope_last_seq(env.scope, env.seq);
            }
            self.set_scope_last_seq(scope, latest_seq);
            return true;
        }

        if !self.event_targets_active_context(&env.scope, &env.event) {
            return false;
        }

        let last = self.last_seq(&env.scope);
        if env.seq > 0 && env.seq <= last {
            return false;
        }
        if env.seq > 0 {
            self.set_scope_last_seq(env.scope.clone(), env.seq);
        }

        // Adopt session into `ui_model` if this is the first session event arriving before `session.open`
        // so `UiModel::iui_view()` captures streaming `:::ui` deltas immediately.
        if self.ui_model.state().active_session_id.is_none()
            && let EventScope::Session(ref sid) = env.scope
        {
            self.ui_model.state_mut().active_session_id = Some(sid.clone());
        }

        // Mirror sequenced event into embedded `ui_model` so unified views/counts stay in lockstep.
        // Deduplication was already enforced authoritatively above (including daemon-restart resets),
        // so pass `seq: 0` to `ui_model` to avoid dropping lower post-restart sequences and drain
        // any follow-up `RpcCall` effects quietly so `pending_requests` stays bounded (`PR-08`).
        {
            let mut mirrored = env.clone();
            mirrored.seq = 0;
            let wire_update = self.ui_model.apply_wire(UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Event(Box::new(mirrored)),
            });
            self.retire_unexecuted_model_effects(wire_update.effects);
        }

        match env.event {
            DaemonEvent::TurnStarted {
                session_id,
                turn_entry_id,
            } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                self.session_state = SessionState::Streaming;
                self.start_or_update_streaming_turn(turn_entry_id);
            }
            DaemonEvent::ThoughtDelta { session_id, delta } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                self.session_state = SessionState::Streaming;
                let idx = self.ensure_active_streaming_turn();
                let default_collapsed = self.default_thoughts_collapsed;
                if let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx) {
                    match &mut turn.thought {
                        Some(block) => block.text.push_str(&delta),
                        None => {
                            turn.thought = Some(ThoughtBlock {
                                text: delta,
                                collapsed: default_collapsed,
                            });
                        }
                    }
                }
            }
            DaemonEvent::TurnTextDelta { session_id, delta } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                self.session_state = SessionState::Streaming;
                let idx = self.ensure_active_streaming_turn();
                if let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx) {
                    turn.text.push_str(&delta);
                }
                if delta.contains("epsilon://") {
                    self.sync_artifacts_from_sources();
                }
            }
            DaemonEvent::TurnCompleted {
                session_id,
                entry_id,
                usage,
            } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                let target_idx = self
                    .transcript
                    .iter()
                    .rposition(|item| match item {
                        TranscriptItem::AssistantTurn(turn) => turn.id.as_ref() == Some(&entry_id),
                        _ => false,
                    })
                    .or_else(|| {
                        self.active_streaming_turn_index
                            .or(self.pending_unreconciled_turn_index)
                            .filter(|&idx| {
                                matches!(
                                    self.transcript.get(idx),
                                    Some(TranscriptItem::AssistantTurn(turn))
                                        if turn.id.is_none() || turn.id.as_ref() == Some(&entry_id)
                                )
                            })
                    });
                if let Some(idx) = target_idx {
                    if self.active_streaming_turn_index == Some(idx) {
                        self.active_streaming_turn_index = None;
                    }
                    if self.pending_unreconciled_turn_index == Some(idx) {
                        self.pending_unreconciled_turn_index = None;
                    }
                    if let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx)
                    {
                        turn.streaming = false;
                        turn.id = Some(entry_id.clone());
                        if usage.is_some() {
                            turn.usage = usage;
                        }
                    }
                }
                if let Some(turn_usage) = usage {
                    self.record_usage_once(&entry_id, turn_usage);
                }
                self.seen_entry_ids.insert(entry_id);
                self.sync_artifacts_from_sources();
            }
            DaemonEvent::TurnError {
                session_id,
                message,
            } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                self.finish_active_streaming_turn_if_open();
                self.pending_unreconciled_turn_index = None;
                self.session_state = SessionState::Idle;
                for summary in &mut self.sessions_overlay.sessions {
                    if summary.meta.session_id == session_id {
                        summary.state = SessionState::Idle;
                    }
                }
                self.status_message = Some(format!("turn error: {message}"));
                self.transcript.push(TranscriptItem::Error { message });
            }
            DaemonEvent::ToolStarted { session_id, call } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                self.session_state = SessionState::RunningTool;
                self.finish_active_streaming_turn_if_open();
                self.upsert_tool_call(&call, true);
            }
            DaemonEvent::BashOutputChunk {
                session_id,
                call_id,
                task_id,
                channel,
                chunk,
            } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                let default_collapsed = self.default_bash_collapsed;
                if let Some(block) = self.find_bash_block_mut(&call_id) {
                    if task_id.is_some() {
                        block.task_id = task_id;
                    }
                    match channel {
                        StreamChannel::Stdout => block.stdout.push_str(&chunk),
                        StreamChannel::Stderr => block.stderr.push_str(&chunk),
                    }
                } else {
                    let mut block = BashBlockItem {
                        call_id,
                        task_id,
                        command: "(bash)".to_owned(),
                        cwd: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        output_summary: None,
                        collapsed: default_collapsed,
                        running: true,
                        exit_code: None,
                        is_error: false,
                        skipped: false,
                        spilled_log_path: None,
                    };
                    match channel {
                        StreamChannel::Stdout => block.stdout.push_str(&chunk),
                        StreamChannel::Stderr => block.stderr.push_str(&chunk),
                    }
                    self.transcript.push(TranscriptItem::BashBlock(block));
                }
            }
            DaemonEvent::ToolCompleted { session_id, result } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                self.apply_tool_result(&result);
            }
            DaemonEvent::TaskExited { task } => {
                if matches!(task.state, TaskState::Running) {
                    self.running_tasks.insert(task.id.clone(), task);
                } else {
                    self.running_tasks.remove(&task.id);
                }
            }
            DaemonEvent::ScheduleFired {
                schedule_id,
                session_id,
                prompt,
            } => {
                if self.matches_or_adopts_session(&session_id) {
                    self.transcript.push(TranscriptItem::SystemNotice {
                        id: None,
                        kind: SystemNoticeKind::ScheduleTriggered,
                        source: format!("schedule:{schedule_id}"),
                        body: prompt,
                    });
                }
            }
            DaemonEvent::BoardPosted { message } => {
                let matches_swarm = self
                    .swarm_overlay
                    .roster
                    .as_ref()
                    .is_none_or(|r| r.swarm_id == message.swarm_id);
                if matches_swarm {
                    self.swarm_overlay.push_board_message(message);
                }
            }
            DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } => {
                self.swarm_overlay
                    .update_member_state(&swarm_id, &member, state);
                let model_state = self.ui_model.state_mut();
                if let Some(roster) = &mut model_state.swarm_roster
                    && roster.swarm_id == swarm_id
                    && let Some(rec) = roster.members.get_mut(&member)
                {
                    rec.state = state;
                }
                if let Some(roster) = model_state
                    .swarm_rosters
                    .get_mut(&SwarmKey::local(swarm_id))
                    && let Some(rec) = roster.members.get_mut(&member)
                {
                    rec.state = state;
                }
            }
            DaemonEvent::BranchSwitched {
                session_id,
                new_head_id,
                ..
            } => {
                if self.matches_or_adopts_session(&session_id) {
                    if let Some(meta) = &mut self.session_meta {
                        meta.head_id = Some(new_head_id.clone());
                    }
                    if let Some(projected) =
                        project_active_branch(&self.tree_entries, Some(&new_head_id))
                    {
                        self.rebuild_transcript_from_entries(&projected);
                    }
                    self.rebuild_tree_overlay_from_model();
                }
            }
            DaemonEvent::SessionStateChanged { session_id, state } => {
                for summary in &mut self.sessions_overlay.sessions {
                    if summary.meta.session_id == session_id {
                        summary.state = state;
                    }
                }
                for summary in &mut self.ui_model.state_mut().sessions {
                    if summary.session_id == session_id {
                        summary.state = state;
                    }
                }
                if self.matches_or_adopts_session(&session_id) {
                    self.session_state = state;
                    self.ui_model.state_mut().session_state = state;
                    if matches!(state, SessionState::Idle | SessionState::Waiting) {
                        self.finish_active_streaming_turn_if_open();
                    }
                }
            }
            DaemonEvent::SessionEntryAppended { session_id, entry } => {
                if !self.matches_or_adopts_session(&session_id) {
                    return false;
                }
                if !self.tree_entries.iter().any(|e| e.id == entry.id) {
                    self.tree_entries.push(entry.clone());
                }
                if let Some(meta) = &mut self.session_meta {
                    meta.head_id = Some(entry.id.clone());
                }
                self.apply_session_entry(&entry);
                self.rebuild_tree_overlay_from_model();
            }
            DaemonEvent::SnapshotCatchUp { .. } => unreachable!("handled above"),
            DaemonEvent::CardUpserted { card, .. } => {
                let card = *card;
                if let Some(existing) = self.cards.iter_mut().find(|c| c.card_id == card.card_id) {
                    *existing = card.clone();
                } else {
                    self.cards.push(card.clone());
                }
                if let Some(existing) = self
                    .swarm_overlay
                    .cards
                    .iter_mut()
                    .find(|c| c.card_id == card.card_id)
                {
                    *existing = card;
                } else {
                    self.swarm_overlay.cards.push(card);
                }
                self.sync_artifacts_from_sources();
            }
            DaemonEvent::TurnRetryScheduled {
                session_id,
                clear_partial_draft,
                ..
            } => {
                if clear_partial_draft
                    && self.matches_or_adopts_session(&session_id)
                    && let Some(idx) = self
                        .active_streaming_turn_index
                        .or(self.pending_unreconciled_turn_index)
                    && let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx)
                {
                    turn.text.clear();
                    turn.thought = None;
                }
            }
            DaemonEvent::AgentHealthUpdated { .. }
            | DaemonEvent::ForensicCaptured { .. }
            | DaemonEvent::SubprocessStuckDetected { .. }
            | DaemonEvent::StuckRecoveryStageChanged { .. }
            | DaemonEvent::Unknown { .. } => {}
        }

        true
    }

    /// Pure key-event reducer returning typed [`TuiAction`] commands for the runner/tests.
    pub fn handle_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }

        // Global quit shortcut.
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q'))
        {
            self.onboarding_overlay.clear_sensitive();
            return vec![TuiAction::Quit];
        }

        // Global Ctrl+F toggle for the File & Artifact Presentation overlay.
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('f') | KeyCode::Char('F'))
        {
            if self.active_view == ActiveView::ArtifactsOverlay {
                self.set_active_view(ActiveView::Transcript);
            } else {
                self.sync_artifacts_from_sources();
                self.artifacts_overlay.status_message = None;
                self.set_active_view(ActiveView::ArtifactsOverlay);
            }
            return Vec::new();
        }

        // Global Ctrl+P toggle for the Project-Grouped Hierarchical Tree Navigator.
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('p') | KeyCode::Char('P'))
        {
            if self.active_view == ActiveView::SessionsOverlay {
                self.set_active_view(ActiveView::Transcript);
                return Vec::new();
            }
            return self.open_project_tree();
        }

        match self.active_view {
            ActiveView::Transcript => self.handle_transcript_key(key),
            ActiveView::TreeOverlay => self.handle_tree_key(key),
            ActiveView::SwarmOverlay => self.handle_swarm_key(key),
            ActiveView::SessionsOverlay => self.handle_sessions_key(key),
            ActiveView::InboxOverlay => self.handle_inbox_key(key),
            ActiveView::ArtifactsOverlay => self.handle_artifacts_key(key),
            ActiveView::OnboardingOverlay => self.handle_onboarding_key(key),
        }
    }

    fn handle_transcript_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        // Non-breaking IUI interactive focus entry / cycling (`Alt+G` or `F6`).
        if (alt && matches!(key.code, KeyCode::Char('g') | KeyCode::Char('G')))
            || key.code == KeyCode::F(6)
        {
            self.enter_or_cycle_iui_focus();
            return Vec::new();
        }

        if self.iui_focus.active {
            return self.handle_iui_focus_key(key);
        }

        match key.code {
            KeyCode::Char('c') if ctrl => {
                if self.is_busy() {
                    vec![TuiAction::Cancel {
                        session_id: self.active_session_id.clone(),
                    }]
                } else {
                    vec![TuiAction::Quit]
                }
            }
            KeyCode::Char('t') if ctrl => {
                self.toggle_thoughts();
                Vec::new()
            }
            KeyCode::Char('o') if ctrl => {
                self.toggle_bash_blocks();
                Vec::new()
            }
            KeyCode::Char('s') if ctrl => self.submit_composer(true),
            KeyCode::Char('j') if ctrl => {
                self.composer.insert_newline();
                Vec::new()
            }
            KeyCode::Char('i') if alt => {
                self.active_view = ActiveView::InboxOverlay;
                vec![TuiAction::ListInbox]
            }
            KeyCode::Char('n') if ctrl => {
                self.active_view = ActiveView::InboxOverlay;
                vec![TuiAction::ListInbox]
            }
            KeyCode::Tab => {
                self.active_view = ActiveView::SwarmOverlay;
                vec![TuiAction::OpenSwarm {
                    swarm_id: self.active_swarm_id(),
                }]
            }
            KeyCode::Esc => {
                if self.is_busy() {
                    vec![TuiAction::Cancel {
                        session_id: self.active_session_id.clone(),
                    }]
                } else if self.jumped_from_swarm {
                    self.active_view = ActiveView::SwarmOverlay;
                    vec![TuiAction::OpenSwarm {
                        swarm_id: self.active_swarm_id(),
                    }]
                } else {
                    self.clear_status_message();
                    Vec::new()
                }
            }
            KeyCode::Enter if shift => {
                self.composer.insert_newline();
                Vec::new()
            }
            KeyCode::Enter if alt => self.submit_composer(true),
            KeyCode::Enter => self.submit_composer(false),
            KeyCode::PageUp => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_add(10);
                Vec::new()
            }
            KeyCode::PageDown => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_sub(10);
                Vec::new()
            }
            KeyCode::Up if ctrl => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_add(1);
                Vec::new()
            }
            KeyCode::Down if ctrl => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Backspace => {
                self.composer.backspace();
                Vec::new()
            }
            KeyCode::Delete => {
                self.composer.delete();
                Vec::new()
            }
            KeyCode::Left => {
                self.composer.move_left();
                Vec::new()
            }
            KeyCode::Right => {
                self.composer.move_right();
                Vec::new()
            }
            KeyCode::Home => {
                self.composer.move_home();
                Vec::new()
            }
            KeyCode::End => {
                self.composer.move_end();
                Vec::new()
            }
            KeyCode::Up => {
                self.composer.move_up();
                Vec::new()
            }
            KeyCode::Down => {
                self.composer.move_down();
                Vec::new()
            }
            KeyCode::Char(c) if !ctrl && !alt => {
                self.composer.insert_char(c);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn handle_tree_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.active_view = ActiveView::Transcript;
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.tree_overlay.select_prev();
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.tree_overlay.select_next();
                Vec::new()
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.tree_overlay.select_first();
                Vec::new()
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.tree_overlay.select_last();
                Vec::new()
            }
            KeyCode::Enter => {
                if let Some(target_entry_id) = self.tree_overlay.selected_entry_id().cloned() {
                    self.active_view = ActiveView::Transcript;
                    vec![TuiAction::SwitchBranch {
                        session_id: self.active_session_id.clone(),
                        target_entry_id,
                    }]
                } else {
                    self.active_view = ActiveView::Transcript;
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn handle_swarm_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        if self.swarm_overlay.composing_board {
            return match key.code {
                KeyCode::Esc => {
                    self.swarm_overlay.composing_board = false;
                    Vec::new()
                }
                KeyCode::Enter => {
                    let body = self.swarm_overlay.board_composer.take();
                    let trimmed = body.trim();
                    self.swarm_overlay.composing_board = false;
                    if trimmed.is_empty() {
                        Vec::new()
                    } else if let Some(swarm_id) = self.active_swarm_id() {
                        vec![TuiAction::PostBoard {
                            swarm_id,
                            body: trimmed.to_owned(),
                        }]
                    } else {
                        self.set_status_message("No active swarm for board post");
                        Vec::new()
                    }
                }
                KeyCode::Backspace => {
                    self.swarm_overlay.board_composer.backspace();
                    Vec::new()
                }
                KeyCode::Left => {
                    self.swarm_overlay.board_composer.move_left();
                    Vec::new()
                }
                KeyCode::Right => {
                    self.swarm_overlay.board_composer.move_right();
                    Vec::new()
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    self.swarm_overlay.board_composer.insert_char(c);
                    Vec::new()
                }
                _ => Vec::new(),
            };
        }

        match key.code {
            KeyCode::Esc | KeyCode::Tab | KeyCode::Char('q') => {
                self.active_view = ActiveView::Transcript;
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.swarm_overlay.select_prev();
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let count = self.ui_model.agents_roster_view().rows.len();
                if count > 0 {
                    self.swarm_overlay.selected_member =
                        (self.swarm_overlay.selected_member + 1).min(count - 1);
                }
                Vec::new()
            }
            KeyCode::Char(' ') => {
                self.toggle_swarm_node_collapse();
                Vec::new()
            }
            KeyCode::Left => {
                let view = self.ui_model.agents_roster_view();
                if let (Some(key), Some(row)) = (
                    view.swarm_key,
                    view.rows.get(self.swarm_overlay.selected_member),
                ) && row.has_children
                    && !row.is_collapsed
                {
                    let _ = self.ui_model.dispatch(UiIntent::ToggleSwarmTreeNode {
                        swarm_id: key.swarm_id.as_str().to_owned(),
                        host_peer: key.host_peer,
                        member_name: row.name.clone(),
                    });
                    self.sync_collapsed_tree_nodes_from_model();
                    self.clamp_swarm_roster_selection();
                }
                Vec::new()
            }
            KeyCode::Right => {
                let view = self.ui_model.agents_roster_view();
                if let (Some(key), Some(row)) = (
                    view.swarm_key,
                    view.rows.get(self.swarm_overlay.selected_member),
                ) && row.has_children
                    && row.is_collapsed
                {
                    let _ = self.ui_model.dispatch(UiIntent::ToggleSwarmTreeNode {
                        swarm_id: key.swarm_id.as_str().to_owned(),
                        host_peer: key.host_peer,
                        member_name: row.name.clone(),
                    });
                    self.sync_collapsed_tree_nodes_from_model();
                    self.clamp_swarm_roster_selection();
                }
                Vec::new()
            }
            KeyCode::Char('r') => {
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::Ui(UiEvent::ToggleAgentsRetired));
                self.clamp_swarm_roster_selection();
                Vec::new()
            }
            KeyCode::PageUp | KeyCode::Char('K') => {
                self.swarm_overlay.board_scroll_from_bottom = self
                    .swarm_overlay
                    .board_scroll_from_bottom
                    .saturating_add(5);
                Vec::new()
            }
            KeyCode::PageDown | KeyCode::Char('J') => {
                self.swarm_overlay.board_scroll_from_bottom = self
                    .swarm_overlay
                    .board_scroll_from_bottom
                    .saturating_sub(5);
                Vec::new()
            }
            KeyCode::Char('m') | KeyCode::Char('i') => {
                self.swarm_overlay.composing_board = true;
                Vec::new()
            }
            KeyCode::Char('t') => {
                let next_tab = self.swarm_overlay.board_tab.next();
                self.swarm_overlay.board_tab = next_tab;
                self.swarm_overlay.board_scroll_from_bottom = 0;
                match (next_tab, self.active_swarm_id()) {
                    (SwarmBoardTab::Threads, Some(swarm_id)) => {
                        vec![TuiAction::ListBoardThreads {
                            swarm_id,
                            open_only: false,
                        }]
                    }
                    (SwarmBoardTab::Cards, swarm_id) => vec![TuiAction::ListCards {
                        swarm_id,
                        open_only: false,
                    }],
                    _ => Vec::new(),
                }
            }
            KeyCode::Char('[') if self.swarm_overlay.board_tab == SwarmBoardTab::Threads => {
                self.swarm_overlay.select_prev_thread();
                Vec::new()
            }
            KeyCode::Char(']') if self.swarm_overlay.board_tab == SwarmBoardTab::Threads => {
                self.swarm_overlay.select_next_thread();
                Vec::new()
            }
            KeyCode::Char('o') if self.swarm_overlay.board_tab == SwarmBoardTab::Threads => {
                if let (Some(swarm_id), Some(thread)) = (
                    self.active_swarm_id(),
                    self.swarm_overlay.selected_thread().cloned(),
                ) {
                    vec![TuiAction::ListBoardEntries {
                        swarm_id,
                        thread_id: Some(thread.thread_id),
                        open_only: false,
                    }]
                } else {
                    Vec::new()
                }
            }
            KeyCode::Char('c') => {
                if let Some(coord) = self
                    .swarm_overlay
                    .roster
                    .as_ref()
                    .and_then(|r| r.members.get("coordinator"))
                    .cloned()
                {
                    self.active_view = ActiveView::Transcript;
                    self.jumped_from_swarm = false;
                    vec![TuiAction::SwitchSession {
                        session_id: coord.session_id,
                    }]
                } else {
                    Vec::new()
                }
            }
            KeyCode::Enter => {
                let view = self.ui_model.agents_roster_view();
                if let Some(row) = view.rows.get(self.swarm_overlay.selected_member) {
                    self.active_view = ActiveView::Transcript;
                    self.jumped_from_swarm = row.name != "coordinator";
                    vec![TuiAction::SwitchSession {
                        session_id: row.session_id.clone(),
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn handle_artifacts_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.active_view = ActiveView::Transcript;
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.artifacts_overlay.select_prev();
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.artifacts_overlay.select_next();
                Vec::new()
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.artifacts_overlay.select_first();
                Vec::new()
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.artifacts_overlay.select_last();
                Vec::new()
            }
            KeyCode::PageDown => {
                self.artifacts_overlay.scroll_preview_down(10);
                Vec::new()
            }
            KeyCode::Char('J') => {
                self.artifacts_overlay.scroll_preview_down(5);
                Vec::new()
            }
            KeyCode::PageUp => {
                self.artifacts_overlay.scroll_preview_up(10);
                Vec::new()
            }
            KeyCode::Char('K') => {
                self.artifacts_overlay.scroll_preview_up(5);
                Vec::new()
            }
            KeyCode::Char('y') => {
                let Some(item) = self.artifacts_overlay.selected_item().cloned() else {
                    self.artifacts_overlay.status_message =
                        Some("No artifact selected to copy".to_owned());
                    return Vec::new();
                };
                let copy_text = item.copyable_path();
                let status = format!("Copied: {copy_text}");
                self.artifacts_overlay.status_message = Some(status.clone());
                self.set_status_message(status);
                vec![TuiAction::CopyText {
                    text: copy_text,
                    label: format!("[{}] {}", item.index, item.filename),
                }]
            }
            KeyCode::Char('o') => {
                let Some(item) = self.artifacts_overlay.selected_item().cloned() else {
                    self.artifacts_overlay.status_message =
                        Some("No artifact selected to open in $PAGER".to_owned());
                    return Vec::new();
                };
                let read_only = item.is_read_only();
                let status = if let Some(banner) = item.read_only_banner() {
                    format!("Opening in $PAGER — {banner}")
                } else {
                    format!("Opening {} in $PAGER", item.filename)
                };
                self.artifacts_overlay.status_message = Some(status.clone());
                self.set_status_message(status);
                vec![TuiAction::OpenArtifactExternal {
                    item: Box::new(item),
                    tool: ExternalArtifactTool::Pager,
                    read_only,
                }]
            }
            KeyCode::Char('e') => {
                let Some(item) = self.artifacts_overlay.selected_item().cloned() else {
                    self.artifacts_overlay.status_message =
                        Some("No artifact selected to open in $EDITOR".to_owned());
                    return Vec::new();
                };
                let read_only = item.is_read_only();
                let status = if item.is_snapshot {
                    if let Some(node) = &item.node_label {
                        format!(
                            "Immutable snapshot from [{node}] (0400) — opening read-only in $EDITOR"
                        )
                    } else {
                        "Immutable snapshot (0400) — opening read-only in $EDITOR".to_owned()
                    }
                } else if let Some(node) = &item.node_label {
                    format!(
                        "Read-only [{node}] (0400) — opening read-only cache in $EDITOR (remote file)"
                    )
                } else {
                    format!("Opening {} in $EDITOR", item.filename)
                };
                self.artifacts_overlay.status_message = Some(status.clone());
                self.set_status_message(status);
                vec![TuiAction::OpenArtifactExternal {
                    item: Box::new(item),
                    tool: ExternalArtifactTool::Editor,
                    read_only,
                }]
            }
            _ => Vec::new(),
        }
    }

    fn handle_sessions_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        match self.sessions_overlay.mode {
            SessionsNavigatorMode::AgentTree => self.handle_agent_tree_key(key),
            SessionsNavigatorMode::ProjectTree => self.handle_project_tree_key(key),
        }
    }

    fn handle_agent_tree_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let rows = self.agent_tree_nav_rows();
        self.sessions_overlay.clamp_tree_selection(rows.len());

        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.active_view = ActiveView::Transcript;
                Vec::new()
            }
            KeyCode::Tab | KeyCode::Char('v') => {
                self.sessions_overlay.mode = SessionsNavigatorMode::ProjectTree;
                let count = self.project_tree_nav_rows().len();
                self.sessions_overlay.clamp_tree_selection(count);
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.sessions_overlay.select_prev_tree();
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.sessions_overlay.select_next_tree(rows.len());
                Vec::new()
            }
            KeyCode::Char('a') => {
                let next_mode = match self.ui_model.sidebar_tree_view().filter_mode {
                    SidebarFilterMode::Active => SidebarFilterMode::All,
                    SidebarFilterMode::All => SidebarFilterMode::Active,
                };
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::SetSidebarFilterMode { mode: next_mode });
                let count = self.agent_tree_nav_rows().len();
                self.sessions_overlay.clamp_tree_selection(count);
                Vec::new()
            }
            KeyCode::Char('i') => {
                self.inbox_overlay.project_scope = None;
                self.inbox_overlay.selected = 0;
                self.active_view = ActiveView::InboxOverlay;
                vec![TuiAction::ListInbox]
            }
            KeyCode::Char(' ') => {
                if let Some(AgentTreeNavRow::Node {
                    view,
                    has_children: true,
                    ..
                }) = rows.get(self.sessions_overlay.tree_selected).cloned()
                {
                    let _ =
                        self.ui_model
                            .dispatch(UiIntent::Ui(UiEvent::ToggleAgentNodeCollapsed {
                                node_id: view.id,
                            }));
                    let count = self.agent_tree_nav_rows().len();
                    self.sessions_overlay.clamp_tree_selection(count);
                }
                Vec::new()
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if let Some(AgentTreeNavRow::Node {
                    view,
                    has_children: true,
                    ..
                }) = rows.get(self.sessions_overlay.tree_selected).cloned()
                    && !view.collapsed
                {
                    let _ =
                        self.ui_model
                            .dispatch(UiIntent::Ui(UiEvent::ToggleAgentNodeCollapsed {
                                node_id: view.id,
                            }));
                    let count = self.agent_tree_nav_rows().len();
                    self.sessions_overlay.clamp_tree_selection(count);
                }
                Vec::new()
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if let Some(AgentTreeNavRow::Node {
                    view,
                    has_children: true,
                    ..
                }) = rows.get(self.sessions_overlay.tree_selected).cloned()
                    && view.collapsed
                {
                    let _ =
                        self.ui_model
                            .dispatch(UiIntent::Ui(UiEvent::ToggleAgentNodeCollapsed {
                                node_id: view.id,
                            }));
                    let count = self.agent_tree_nav_rows().len();
                    self.sessions_overlay.clamp_tree_selection(count);
                }
                Vec::new()
            }
            KeyCode::Enter => {
                let Some(selected) = rows.get(self.sessions_overlay.tree_selected).cloned() else {
                    self.active_view = ActiveView::Transcript;
                    return Vec::new();
                };
                match selected {
                    AgentTreeNavRow::AttentionInbox { .. } => {
                        self.inbox_overlay.project_scope = None;
                        self.inbox_overlay.selected = 0;
                        self.active_view = ActiveView::InboxOverlay;
                        vec![TuiAction::ListInbox]
                    }
                    AgentTreeNavRow::Node { view, .. } => {
                        let _ = self
                            .ui_model
                            .dispatch(UiIntent::Ui(UiEvent::SelectAgentNode {
                                node_id: view.id.clone(),
                                tab: None,
                            }));
                        self.active_view = ActiveView::Transcript;
                        self.jumped_from_swarm = false;
                        vec![TuiAction::SwitchSession {
                            session_id: view.session_id,
                        }]
                    }
                }
            }
            _ => Vec::new(),
        }
    }

    fn handle_project_tree_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let rows = self.project_tree_nav_rows();
        self.sessions_overlay.clamp_tree_selection(rows.len());

        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.active_view = ActiveView::Transcript;
                Vec::new()
            }
            KeyCode::Tab | KeyCode::Char('v') => {
                self.sessions_overlay.mode = SessionsNavigatorMode::AgentTree;
                let count = self.agent_tree_nav_rows().len();
                self.sessions_overlay.clamp_tree_selection(count);
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.sessions_overlay.select_prev_tree();
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.sessions_overlay.select_next_tree(rows.len());
                Vec::new()
            }
            KeyCode::Char('a') => {
                let next_mode = match self.ui_model.sidebar_tree_view().filter_mode {
                    SidebarFilterMode::Active => SidebarFilterMode::All,
                    SidebarFilterMode::All => SidebarFilterMode::Active,
                };
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::SetSidebarFilterMode { mode: next_mode });
                let count = self.project_tree_nav_rows().len();
                self.sessions_overlay.clamp_tree_selection(count);
                Vec::new()
            }
            KeyCode::Char('i') => {
                if let Some(ProjectTreeNavRow::ProjectHeader { slug, .. }) =
                    rows.get(self.sessions_overlay.tree_selected).cloned()
                {
                    self.inbox_overlay.project_scope = Some(slug.clone());
                    self.inbox_overlay.last_project_scope = Some(slug.clone());
                    self.inbox_overlay.selected = 0;
                    self.active_view = ActiveView::InboxOverlay;
                    self.set_status_message(format!("Inbox scoped to project '{}'", slug.as_str()));
                    return vec![TuiAction::ListInbox];
                }
                let _ = self.ui_model.dispatch(UiIntent::ToggleIdleProjects);
                let count = self.project_tree_nav_rows().len();
                self.sessions_overlay.clamp_tree_selection(count);
                Vec::new()
            }
            KeyCode::Char('r') => {
                if let Some(selected) = rows.get(self.sessions_overlay.tree_selected) {
                    let target = match selected {
                        ProjectTreeNavRow::SwarmHeader {
                            swarm_id,
                            host_peer,
                            ..
                        }
                        | ProjectTreeNavRow::SwarmAgent {
                            swarm_id,
                            host_peer,
                            ..
                        }
                        | ProjectTreeNavRow::RetiredWorkersToggle {
                            swarm_id,
                            host_peer,
                            ..
                        } => Some((swarm_id.clone(), host_peer.clone())),
                        _ => None,
                    };
                    if let Some((swarm_id, host_peer)) = target {
                        let _ =
                            self.ui_model
                                .dispatch(UiIntent::Ui(UiEvent::ToggleRetiredWorkers {
                                    swarm_id: swarm_id.as_str().to_owned(),
                                    host_peer,
                                }));
                        let count = self.project_tree_nav_rows().len();
                        self.sessions_overlay.clamp_tree_selection(count);
                    }
                }
                Vec::new()
            }
            KeyCode::Char(' ') => {
                if let Some(selected) = rows.get(self.sessions_overlay.tree_selected) {
                    self.toggle_project_tree_row(selected, None);
                }
                Vec::new()
            }
            KeyCode::Left => {
                if let Some(selected) = rows.get(self.sessions_overlay.tree_selected) {
                    self.toggle_project_tree_row(selected, Some(false));
                }
                Vec::new()
            }
            KeyCode::Right => {
                if let Some(selected) = rows.get(self.sessions_overlay.tree_selected) {
                    self.toggle_project_tree_row(selected, Some(true));
                }
                Vec::new()
            }
            KeyCode::Char('e') => {
                if let Some(ProjectTreeNavRow::ProjectHeader {
                    slug, cos_enabled, ..
                }) = rows.get(self.sessions_overlay.tree_selected).cloned()
                    && !cos_enabled
                {
                    self.set_status_message(format!("Enabling cos.{}...", slug.as_str()));
                    return self.dispatch_ui_intent(UiIntent::Ui(UiEvent::EnableProjectCos {
                        slug,
                        boundary: None,
                    }));
                }
                Vec::new()
            }
            KeyCode::Enter => {
                let Some(selected) = rows.get(self.sessions_overlay.tree_selected).cloned() else {
                    self.active_view = ActiveView::Transcript;
                    return Vec::new();
                };
                match selected {
                    ProjectTreeNavRow::ChiefOfStaff { session_id, .. } => {
                        self.active_view = ActiveView::Transcript;
                        self.jumped_from_swarm = false;
                        self.ui_model.state_mut().active_project_slug = None;
                        self.ui_model.state_mut().active_view =
                            epsilon_ui_model::WebView::Transcript;
                        match session_id {
                            Some(sid) => vec![TuiAction::SwitchSession { session_id: sid }],
                            None => vec![TuiAction::UserAgentStatus { open: true }],
                        }
                    }
                    ProjectTreeNavRow::AttentionInbox { .. } => {
                        self.inbox_overlay.project_scope = None;
                        self.active_view = ActiveView::InboxOverlay;
                        vec![TuiAction::ListInbox]
                    }
                    ProjectTreeNavRow::SwarmHeader {
                        swarm_id,
                        host_peer,
                        ..
                    } => {
                        let key = SwarmKey {
                            host_peer: host_peer.clone(),
                            swarm_id: swarm_id.clone(),
                        };
                        if let Some(roster) = self.ui_model.state().swarm_rosters.get(&key).cloned()
                        {
                            self.set_swarm_roster_for_host(roster, host_peer);
                        }
                        self.active_view = ActiveView::SwarmOverlay;
                        vec![TuiAction::OpenSwarm {
                            swarm_id: Some(swarm_id),
                        }]
                    }
                    ProjectTreeNavRow::SwarmAgent { row, .. } => {
                        self.active_view = ActiveView::Transcript;
                        self.jumped_from_swarm = false;
                        vec![TuiAction::SwitchSession {
                            session_id: row.session_id,
                        }]
                    }
                    ProjectTreeNavRow::DirectSession { session, .. } => {
                        self.active_view = ActiveView::Transcript;
                        self.jumped_from_swarm = false;
                        vec![TuiAction::SwitchSession {
                            session_id: session.session_id,
                        }]
                    }
                    ProjectTreeNavRow::ProjectHeader {
                        slug,
                        cos_enabled,
                        cos_session_id,
                        ..
                    } => {
                        self.inbox_overlay.last_project_scope = Some(slug.clone());
                        if cos_enabled {
                            self.active_view = ActiveView::Transcript;
                            self.jumped_from_swarm = false;
                            let mut actions =
                                self.dispatch_ui_intent(UiIntent::Ui(UiEvent::OpenProject {
                                    slug: slug.clone(),
                                }));
                            if let Some(sid) = cos_session_id {
                                self.active_session_id = Some(sid.clone());
                                if !actions.iter().any(|a| {
                                    matches!(a, TuiAction::SwitchSession { session_id } if session_id == &sid)
                                }) {
                                    actions.push(TuiAction::SwitchSession { session_id: sid });
                                }
                            }
                            actions
                        } else {
                            self.set_status_message(format!(
                                "cos.{} is disabled — press [e] or run /cos {} enable (Space to fold, i for Project Inbox)",
                                slug.as_str(),
                                slug.as_str()
                            ));
                            Vec::new()
                        }
                    }
                    ProjectTreeNavRow::ProjectIdleSwarmsToggle { .. }
                    | ProjectTreeNavRow::RetiredWorkersToggle { .. }
                    | ProjectTreeNavRow::IdleProjectsToggle { .. } => {
                        self.toggle_project_tree_row(&selected, None);
                        Vec::new()
                    }
                }
            }
            _ => Vec::new(),
        }
    }

    /// Expand (`want_expanded == Some(true)`), collapse (`Some(false)`), or toggle (`None`) a
    /// collapsible row inside the Project-Grouped Tree Navigator by dispatching canonical
    /// `UiIntent`s to `ui_model`.
    fn toggle_project_tree_row(&mut self, row: &ProjectTreeNavRow, want_expanded: Option<bool>) {
        let should_dispatch = |currently_expanded: bool| match want_expanded {
            None => true,
            Some(target) => currently_expanded != target,
        };
        let mut dispatched = false;
        match row {
            ProjectTreeNavRow::ProjectHeader {
                slug, collapsed, ..
            } if should_dispatch(!*collapsed) => {
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::ToggleProjectGroup { slug: slug.clone() });
                dispatched = true;
            }
            ProjectTreeNavRow::ProjectIdleSwarmsToggle { slug, expanded, .. }
                if should_dispatch(*expanded) =>
            {
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::ToggleProjectIdleSwarms { slug: slug.clone() });
                dispatched = true;
            }
            ProjectTreeNavRow::SwarmHeader {
                swarm_id,
                host_peer,
                collapsed,
                ..
            } if should_dispatch(!*collapsed) => {
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::Ui(UiEvent::ToggleSwarmGroup {
                        swarm_id: swarm_id.as_str().to_owned(),
                        host_peer: host_peer.clone(),
                    }));
                dispatched = true;
            }
            ProjectTreeNavRow::SwarmAgent {
                swarm_id,
                host_peer,
                row: agent_row,
                ..
            } if agent_row.has_children && should_dispatch(!agent_row.is_collapsed) => {
                let _ = self.ui_model.dispatch(UiIntent::ToggleSwarmTreeNode {
                    swarm_id: swarm_id.as_str().to_owned(),
                    host_peer: host_peer.clone(),
                    member_name: agent_row.name.clone(),
                });
                self.sync_collapsed_tree_nodes_from_model();
                dispatched = true;
            }
            ProjectTreeNavRow::RetiredWorkersToggle {
                swarm_id,
                host_peer,
                ..
            } if should_dispatch(false) => {
                let _ = self
                    .ui_model
                    .dispatch(UiIntent::Ui(UiEvent::ToggleRetiredWorkers {
                        swarm_id: swarm_id.as_str().to_owned(),
                        host_peer: host_peer.clone(),
                    }));
                dispatched = true;
            }
            ProjectTreeNavRow::IdleProjectsToggle { expanded, .. }
                if should_dispatch(*expanded) =>
            {
                let _ = self.ui_model.dispatch(UiIntent::ToggleIdleProjects);
                dispatched = true;
            }
            _ => {}
        }
        if dispatched {
            let count = self.project_tree_nav_rows().len();
            self.sessions_overlay.clamp_tree_selection(count);
        }
    }

    fn handle_inbox_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        if self.inbox_overlay.replying {
            return match key.code {
                KeyCode::Esc => {
                    self.inbox_overlay.replying = false;
                    self.inbox_overlay.reply_composer.clear();
                    Vec::new()
                }
                KeyCode::Enter => {
                    let reply_text = self.inbox_overlay.reply_composer.take();
                    let trimmed = reply_text.trim().to_owned();
                    self.inbox_overlay.replying = false;
                    if trimmed.is_empty() {
                        return Vec::new();
                    }
                    let Some(item) = self.selected_inbox_overlay_item() else {
                        return Vec::new();
                    };
                    if !self.guard_peer_write(item.peer_id.as_ref()) {
                        return Vec::new();
                    }
                    let card_id = item.card_id.unwrap_or(item.id);
                    vec![TuiAction::RespondInbox {
                        card_id,
                        swarm_id: item.swarm_id,
                        peer_id: item.peer_id,
                        selected_choice: None,
                        answer: Some(trimmed.clone()),
                        action: None,
                        body: Some(trimmed),
                        from: Some("user".to_owned()),
                        delegated_by: None,
                    }]
                }
                KeyCode::Backspace => {
                    self.inbox_overlay.reply_composer.backspace();
                    Vec::new()
                }
                KeyCode::Delete => {
                    self.inbox_overlay.reply_composer.delete();
                    Vec::new()
                }
                KeyCode::Left => {
                    self.inbox_overlay.reply_composer.move_left();
                    Vec::new()
                }
                KeyCode::Right => {
                    self.inbox_overlay.reply_composer.move_right();
                    Vec::new()
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    self.inbox_overlay.reply_composer.insert_char(c);
                    Vec::new()
                }
                _ => Vec::new(),
            };
        }

        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.active_view = ActiveView::Transcript;
                Vec::new()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let len = self.visible_inbox_overlay_items().len();
                if len == 0 {
                    self.inbox_overlay.selected = 0;
                } else {
                    self.inbox_overlay.selected =
                        self.inbox_overlay.selected.min(len - 1).saturating_sub(1);
                }
                Vec::new()
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let len = self.visible_inbox_overlay_items().len();
                if len == 0 {
                    self.inbox_overlay.selected = 0;
                } else {
                    self.inbox_overlay.selected = (self.inbox_overlay.selected + 1).min(len - 1);
                }
                Vec::new()
            }
            KeyCode::Char('a') => {
                let Some(item) = self.selected_inbox_overlay_item() else {
                    return Vec::new();
                };
                if !self.guard_peer_write(item.peer_id.as_ref()) {
                    return Vec::new();
                }
                if let Some(approval_id) = item.approval_id {
                    return vec![TuiAction::ApproveInbox {
                        approval_id,
                        for_swarm: false,
                        peer_id: item.peer_id,
                    }];
                }
                let card_id = item.card_id.unwrap_or(item.id);
                vec![TuiAction::RespondInbox {
                    card_id,
                    swarm_id: item.swarm_id,
                    peer_id: item.peer_id,
                    selected_choice: None,
                    answer: None,
                    action: Some("approve_once".to_owned()),
                    body: Some("Approved".to_owned()),
                    from: Some("user".to_owned()),
                    delegated_by: None,
                }]
            }
            KeyCode::Char('d') => {
                let Some(item) = self.selected_inbox_overlay_item() else {
                    return Vec::new();
                };
                if !self.guard_peer_write(item.peer_id.as_ref()) {
                    return Vec::new();
                }
                if let Some(approval_id) = item.approval_id {
                    return vec![TuiAction::DenyInbox {
                        approval_id,
                        reason: None,
                        peer_id: item.peer_id,
                    }];
                }
                let card_id = item.card_id.unwrap_or(item.id);
                vec![TuiAction::RespondInbox {
                    card_id,
                    swarm_id: item.swarm_id,
                    peer_id: item.peer_id,
                    selected_choice: None,
                    answer: None,
                    action: Some("deny".to_owned()),
                    body: Some("Denied".to_owned()),
                    from: Some("user".to_owned()),
                    delegated_by: None,
                }]
            }
            KeyCode::Char('r') if ctrl => {
                self.set_status_message("Refreshing Attention Inbox...");
                vec![TuiAction::ListInbox]
            }
            KeyCode::Char('r') | KeyCode::Enter => {
                if let Some(item) = self.selected_inbox_overlay_item() {
                    if !self.guard_peer_write(item.peer_id.as_ref()) {
                        return Vec::new();
                    }
                    self.inbox_overlay.replying = true;
                    self.inbox_overlay.reply_composer.clear();
                }
                Vec::new()
            }
            KeyCode::Char('s') => {
                let Some(item) = self.selected_inbox_overlay_item() else {
                    return Vec::new();
                };
                let card_id = item.card_id.unwrap_or(item.id);
                let is_snoozed = item.tier == InboxTier::Snoozed || item.snoozed_until_ms.is_some();
                if is_snoozed {
                    self.triage_inbox_via_model(card_id, None, item.peer_id)
                } else {
                    self.triage_inbox_via_model(
                        card_id,
                        Some(DEFAULT_SNOOZE_DURATION_MS),
                        item.peer_id,
                    )
                }
            }
            KeyCode::Char('p') => {
                if self.inbox_overlay.project_scope.is_some() {
                    self.inbox_overlay.project_scope = None;
                    self.inbox_overlay.selected = 0;
                    self.set_status_message("Inbox scope: All Projects");
                } else {
                    let target = self
                        .inbox_overlay
                        .last_project_scope
                        .clone()
                        .or_else(|| self.ui_model.state().active_project_slug.clone())
                        .or_else(|| self.active_project.as_ref().map(|p| p.slug.clone()))
                        .or_else(|| self.projects.first().map(|p| p.slug.clone()));
                    if let Some(slug) = target {
                        self.inbox_overlay.project_scope = Some(slug.clone());
                        self.inbox_overlay.last_project_scope = Some(slug.clone());
                        self.inbox_overlay.selected = 0;
                        self.set_status_message(format!("Inbox scope: Project {}", slug.as_str()));
                    } else {
                        self.set_status_message("No project available to scope Inbox.");
                    }
                }
                Vec::new()
            }
            KeyCode::Char('c') => {
                let Some(item) = self.selected_inbox_overlay_item() else {
                    return Vec::new();
                };
                let is_approval = item.item_kind == Some(epsilon_proto::InboxItemKind::Approval)
                    || item.card_kind.as_deref() == Some("approval")
                    || item.approval_id.is_some();
                let card_id = item.card_id.clone().unwrap_or_else(|| item.id.clone());
                // Sync snapshot into ui_model so DiscussCardWithCos runs the exact L5 Sealed guard.
                self.ui_model.state_mut().inbox_projection = self.inbox_overlay.snapshot.clone();
                self.ui_model.state_mut().active_view = epsilon_ui_model::WebView::Inbox;
                let prev_banner = self.ui_model.state().status_banner.clone();
                let mut actions =
                    self.dispatch_ui_intent(UiIntent::Ui(UiEvent::DiscussCardWithCos {
                        card_id,
                        is_approval,
                    }));
                if self.ui_model.state().active_view != epsilon_ui_model::WebView::Inbox {
                    self.active_view = ActiveView::Transcript;
                    if let Some(sid) = self.ui_model.state().active_session_id.clone() {
                        self.active_session_id = Some(sid.clone());
                        if !actions.iter().any(|a| {
                            matches!(a, TuiAction::SwitchSession { session_id } if session_id == &sid)
                        }) {
                            actions.push(TuiAction::SwitchSession { session_id: sid });
                        }
                    }
                } else if self.ui_model.state().status_banner != prev_banner
                    && let Some(msg) = self.ui_model.state().status_banner.clone()
                {
                    self.set_status_message(msg);
                }
                actions
            }
            KeyCode::Char('R') | KeyCode::F(5) => {
                self.set_status_message("Refreshing Attention Inbox...");
                vec![TuiAction::ListInbox]
            }
            _ => Vec::new(),
        }
    }

    fn submit_composer(&mut self, force_steer: bool) -> Vec<TuiAction> {
        let raw = self.composer.take();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        self.clear_status_message();

        if let Some(rest) = trimmed.strip_prefix('/') {
            return self.dispatch_slash_command(rest, force_steer);
        }

        // Fail-closed guard for offline pinned Project CoS nodes: preserve draft and refuse send.
        if let epsilon_ui_model::WritabilityCheck::ReadOnly {
            reason: epsilon_ui_model::ReadOnlyReason::PinnedNodeOffline { node_label },
        } = self.ui_model.state().active_project_cos_writability()
        {
            let slug = self
                .ui_model
                .state()
                .active_project_slug
                .as_ref()
                .map(|s| s.as_str().to_owned())
                .unwrap_or_else(|| "project".to_owned());
            self.composer.set_text(raw);
            self.set_status_message(format!(
                "Pinned to offline node '{node_label}' — cos.{slug} is read-only. Draft preserved."
            ));
            return Vec::new();
        }

        // Fail-closed guard for disabled Project CoS (especially Sealed projects): never fall
        // through into Global CoS `LaunchChiefOfStaff` or send to a stale session.
        if self.ui_model.state().active_view == epsilon_ui_model::WebView::Project
            && self.ui_model.state().active_session_id.is_none()
        {
            let slug = self
                .ui_model
                .state()
                .active_project_slug
                .as_ref()
                .map(|s| s.as_str().to_owned())
                .unwrap_or_else(|| "project".to_owned());
            self.composer.set_text(raw);
            self.set_status_message(format!(
                "cos.{slug} is disabled — run /cos {slug} enable to activate it. Draft preserved."
            ));
            return Vec::new();
        }

        // Day-1 CoS composer fix: when no active session exists yet, typing a prompt immediately
        // auto-initializes Chief of Staff via `UiIntent::LaunchChiefOfStaff` instead of failing.
        if self.active_session_id.is_none() {
            self.set_status_message("Initializing Chief of Staff...");
            return self.dispatch_ui_intent(UiIntent::LaunchChiefOfStaff {
                initial_prompt: Some(raw),
            });
        }

        let mode = if force_steer {
            PromptMode::Steer
        } else if self.is_busy() {
            PromptMode::FollowUp
        } else {
            PromptMode::Normal
        };

        vec![TuiAction::SendPrompt {
            session_id: self.active_session_id.clone(),
            mode,
            text: raw,
        }]
    }

    fn dispatch_slash_command(&mut self, rest: &str, force_steer: bool) -> Vec<TuiAction> {
        // Canonical ADR 0028 slash commands parsed identically to `epsilon-ui-model/src/commands.rs`:
        // `/send`, `/tree`, `/spawn`, `/digest`, `/branches`.
        match parse_slash_command(&format!("/{rest}")) {
            Ok(Some(ParsedSlashCommand::Send {
                target,
                prompt,
                mode,
                wait,
            })) => {
                self.set_status_message(format!("Sending to {target}..."));
                return vec![TuiAction::SendToAgent {
                    target,
                    prompt,
                    mode,
                    wait,
                }];
            }
            Ok(Some(ParsedSlashCommand::Digest { target, project })) => {
                let scope = target.as_deref().unwrap_or("/");
                self.set_status_message(format!("Fetching digest for {scope}..."));
                return vec![TuiAction::RequestAgentDigest { target, project }];
            }
            Ok(Some(ParsedSlashCommand::Branches)) => {
                let head = self.session_meta.as_ref().and_then(|m| m.head_id.as_ref());
                self.tree_overlay.rebuild(&self.tree_entries, head);
                self.active_view = ActiveView::TreeOverlay;
                if let Some(node_id) = self.ui_model.state().active_agent_id.clone() {
                    let nodes = self.ui_model.state().effective_agent_nodes();
                    let target = self.ui_model.state().canonical_agent_path(&node_id, &nodes);
                    return vec![TuiAction::AgentBranches {
                        target: Some(target),
                    }];
                }
                return vec![TuiAction::OpenTree {
                    session_id: self.active_session_id.clone(),
                }];
            }
            Ok(Some(ParsedSlashCommand::Tree { target })) => {
                if let Some(raw_target) = target {
                    let trimmed = raw_target.trim();
                    let nodes = self.ui_model.state().effective_agent_nodes();
                    if let Some((node_id, node)) = nodes.iter().find(|(id, n)| {
                        let path = self.ui_model.state().canonical_agent_path(id, &nodes);
                        path == trimmed
                            || id.as_str() == trimmed
                            || n.slug == trimmed
                            || trimmed.strip_prefix("id:") == Some(id.as_str())
                    }) {
                        let _ = self
                            .ui_model
                            .dispatch(UiIntent::Ui(UiEvent::SelectAgentNode {
                                node_id: node_id.clone(),
                                tab: None,
                            }));
                        self.active_view = ActiveView::Transcript;
                        self.set_status_message(format!(
                            "Switched to {}",
                            self.ui_model.state().canonical_agent_path(node_id, &nodes)
                        ));
                        return vec![TuiAction::SwitchSession {
                            session_id: node.session_id.clone(),
                        }];
                    }
                    self.set_status_message(format!(
                        "Agent '{trimmed}' not cached; refreshing AgentTree..."
                    ));
                }
                return self.open_agent_tree();
            }
            Ok(Some(ParsedSlashCommand::Spawn { args })) => {
                let Some(args) = args else {
                    self.set_status_message(
                        "Usage: /spawn <name> [--parent <path>] [--project <slug>] [--workspace <mode>] [--skill <ns:name>] [--memory] [--privacy <standard|owner_private|sealed>] [--new-board] [--persistent] [--brief ...]",
                    );
                    return Vec::new();
                };
                self.set_status_message(format!("Spawning agent '{}'...", args.name));
                return vec![TuiAction::SpawnAgent {
                    parent: args.parent,
                    name: Some(args.name),
                    kind: AgentKind::Solo,
                    swarm_id: None,
                    project: args
                        .project
                        .or_else(|| self.active_project.as_ref().map(|p| p.slug.clone())),
                    workspace_mode: args.workspace_mode,
                    skills: args.skills,
                    has_memory: args.has_memory,
                    privacy: args.privacy,
                    model: args.model,
                    pin: None,
                    brief: args.brief,
                    persistent: args.persistent,
                    new_board: args.new_board,
                }];
            }
            Ok(None) => {}
            Err(err) => {
                self.set_status_message(err);
                return Vec::new();
            }
        }

        let mut parts = rest.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("").trim();
        let arg = parts.next().map(str::trim).unwrap_or("");

        match cmd {
            "compact" => {
                let focus = if arg.is_empty() {
                    None
                } else {
                    Some(arg.to_owned())
                };
                vec![TuiAction::Compact {
                    session_id: self.active_session_id.clone(),
                    focus,
                }]
            }
            "model" => {
                if arg.is_empty() {
                    self.models_loading = true;
                    let current = format!(
                        "{} ({})",
                        self.model_config.model,
                        thinking_level_label(self.model_config.thinking_level)
                    );
                    if self.discovered_models.is_empty() {
                        self.set_status_message(format!(
                            "Model: {current} — fetching available models... (Usage: /model <model-id>)"
                        ));
                    } else {
                        let preview: Vec<&str> = self
                            .discovered_models
                            .iter()
                            .take(6)
                            .map(DiscoveredModel::short_id)
                            .collect();
                        self.set_status_message(format!(
                            "Model: {current} | Available: {} — refreshing... (Usage: /model <model-id>)",
                            preview.join(", ")
                        ));
                    }
                    vec![TuiAction::ListModels]
                } else {
                    let mut next = self.model_config.clone();
                    next.model = arg.to_owned();
                    vec![TuiAction::SetModel {
                        session_id: self.active_session_id.clone(),
                        model: next,
                    }]
                }
            }
            "models" => {
                self.models_loading = true;
                let current = format!(
                    "{} ({})",
                    self.model_config.model,
                    thinking_level_label(self.model_config.thinking_level)
                );
                if self.discovered_models.is_empty() {
                    self.set_status_message(format!(
                        "Model: {current} — fetching available models..."
                    ));
                } else {
                    let preview: Vec<&str> = self
                        .discovered_models
                        .iter()
                        .take(6)
                        .map(DiscoveredModel::short_id)
                        .collect();
                    self.set_status_message(format!(
                        "Model: {current} | Available: {} (refreshing...)",
                        preview.join(", ")
                    ));
                }
                vec![TuiAction::ListModels]
            }
            "thinking" => match parse_thinking_level(arg) {
                Some(level) => {
                    let mut next = self.model_config.clone();
                    next.thinking_level = level;
                    vec![TuiAction::SetModel {
                        session_id: self.active_session_id.clone(),
                        model: next,
                    }]
                }
                None => {
                    self.set_status_message(
                        "Usage: /thinking <off|minimal|low|medium|high|xhigh|max>",
                    );
                    Vec::new()
                }
            },
            "search" => match parse_tool_toggle(arg, self.model_config.google_search) {
                Some(enabled) => {
                    let mut next = self.model_config.clone();
                    next.google_search = enabled;
                    self.set_status_message(format!(
                        "Google Search grounding: {}",
                        if enabled { "on" } else { "off" }
                    ));
                    vec![TuiAction::SetModel {
                        session_id: self.active_session_id.clone(),
                        model: next,
                    }]
                }
                None => {
                    self.set_status_message("Usage: /search [on|off]");
                    Vec::new()
                }
            },
            "url-context" | "url_context" => {
                match parse_tool_toggle(arg, self.model_config.url_context) {
                    Some(enabled) => {
                        let mut next = self.model_config.clone();
                        next.url_context = enabled;
                        self.set_status_message(format!(
                            "URL Context tool: {}",
                            if enabled { "on" } else { "off" }
                        ));
                        vec![TuiAction::SetModel {
                            session_id: self.active_session_id.clone(),
                            model: next,
                        }]
                    }
                    None => {
                        self.set_status_message("Usage: /url-context [on|off]");
                        Vec::new()
                    }
                }
            }
            "code-exec" | "code_exec" | "code-execution" => {
                match parse_tool_toggle(arg, self.model_config.code_execution) {
                    Some(enabled) => {
                        let mut next = self.model_config.clone();
                        next.code_execution = enabled;
                        self.set_status_message(format!(
                            "Code Execution tool: {}",
                            if enabled { "on" } else { "off" }
                        ));
                        vec![TuiAction::SetModel {
                            session_id: self.active_session_id.clone(),
                            model: next,
                        }]
                    }
                    None => {
                        self.set_status_message("Usage: /code-exec [on|off]");
                        Vec::new()
                    }
                }
            }
            "persistent" | "persistent-mode" | "persistent_mode" => {
                match parse_tool_toggle(arg, self.model_config.persistent_mode) {
                    Some(enabled) => {
                        let mut next = self.model_config.clone();
                        next.persistent_mode = enabled;
                        self.set_status_message(format!(
                            "Persistent mode: {}",
                            if enabled { "on" } else { "off" }
                        ));
                        vec![TuiAction::SetModel {
                            session_id: self.active_session_id.clone(),
                            model: next,
                        }]
                    }
                    None => {
                        self.set_status_message("Usage: /persistent [on|off]");
                        Vec::new()
                    }
                }
            }
            "swarm" => {
                if self.active_view == ActiveView::SwarmOverlay {
                    self.active_view = ActiveView::Transcript;
                    Vec::new()
                } else {
                    self.active_view = ActiveView::SwarmOverlay;
                    vec![TuiAction::OpenSwarm {
                        swarm_id: self.active_swarm_id(),
                    }]
                }
            }
            "sessions" => {
                self.sessions_overlay.mode = if !self.ui_model.state().agent_nodes.is_empty()
                    || !self.has_project_tree_data()
                {
                    SessionsNavigatorMode::AgentTree
                } else {
                    SessionsNavigatorMode::ProjectTree
                };
                let count = match self.sessions_overlay.mode {
                    SessionsNavigatorMode::AgentTree => self.agent_tree_nav_rows().len(),
                    SessionsNavigatorMode::ProjectTree => self.project_tree_nav_rows().len(),
                };
                self.sessions_overlay.clamp_tree_selection(count);
                self.active_view = ActiveView::SessionsOverlay;
                vec![TuiAction::OpenSessions]
            }
            "nav" | "workspaces" => self.open_project_tree(),
            "files" => {
                self.sync_artifacts_from_sources();
                if self.artifacts_overlay.items.is_empty() {
                    self.artifacts_overlay.status_message =
                        Some("No artifacts or epsilon:// citations in this session".to_owned());
                } else {
                    self.artifacts_overlay.status_message = None;
                }
                self.active_view = ActiveView::ArtifactsOverlay;
                Vec::new()
            }
            "open" => {
                self.sync_artifacts_from_sources();
                let parsed_num = arg.trim().parse::<usize>().ok().filter(|&n| n >= 1);
                let Some(num) = parsed_num else {
                    self.set_status_message("Usage: /open <N> (1-based artifact number)");
                    return Vec::new();
                };
                match self.artifacts_overlay.select_by_number(num) {
                    Ok(item) => {
                        let msg = format!("Opened [{}] {}", item.index, item.title);
                        self.artifacts_overlay.status_message = Some(msg.clone());
                        self.set_status_message(msg);
                        self.active_view = ActiveView::ArtifactsOverlay;
                    }
                    Err(err) => {
                        self.set_status_message(err);
                    }
                }
                Vec::new()
            }
            "board" => {
                if arg.is_empty() {
                    self.set_status_message("Usage: /board <message>");
                    Vec::new()
                } else if let Some(swarm_id) = self.active_swarm_id() {
                    vec![TuiAction::PostBoard {
                        swarm_id,
                        body: arg.to_owned(),
                    }]
                } else {
                    self.set_status_message("No active swarm for /board");
                    Vec::new()
                }
            }
            "projects" => {
                self.projects_loading = true;
                if self.projects.is_empty() {
                    self.set_status_message("Fetching projects...");
                } else {
                    let preview: Vec<&str> = self
                        .projects
                        .iter()
                        .take(6)
                        .map(|p| p.slug.as_str())
                        .collect();
                    self.set_status_message(format!(
                        "Projects: {} (refreshing...)",
                        preview.join(", ")
                    ));
                }
                vec![TuiAction::ListProjects]
            }
            "project" => {
                if arg.is_empty() {
                    self.projects_loading = true;
                    match &self.active_project {
                        Some(active) => {
                            self.set_status_message(format!(
                                "Project: {} ({}) — fetching projects... (Usage: /project <slug>)",
                                active.slug, active.title
                            ));
                        }
                        None => {
                            self.set_status_message(
                                "No active project — fetching projects... (Usage: /project <slug>)",
                            );
                        }
                    }
                    vec![TuiAction::ListProjects]
                } else {
                    match ProjectSlug::parse(arg) {
                        Ok(slug) => {
                            self.projects_loading = true;
                            self.set_status_message(format!("Loading project '{slug}'..."));
                            vec![TuiAction::GetProject { slug }]
                        }
                        Err(err) => {
                            self.set_status_message(err);
                            Vec::new()
                        }
                    }
                }
            }
            "onboarding" | "setup" => {
                self.onboarding_overlay.section = OnboardingSection::Auto;
                self.onboarding_overlay.status_note = None;
                self.sync_onboarding_default_focus();
                self.active_view = ActiveView::OnboardingOverlay;
                let mut actions = self.dispatch_ui_intent(UiIntent::ReopenOnboarding);
                if self.ui_model.state().daemon_info.is_none()
                    && self.connection_status.is_connected()
                {
                    actions.push(TuiAction::FetchDaemonInfo);
                }
                actions
            }
            "reload-config" | "reload_config" => {
                self.set_status_message("Reloading daemon config...");
                self.dispatch_ui_intent(UiIntent::ReloadDaemonConfig)
            }
            "pair" => {
                let label = if arg.is_empty() {
                    None
                } else {
                    Some(arg.to_owned())
                };
                self.onboarding_overlay.section = OnboardingSection::Stage3Pairing;
                self.onboarding_overlay.status_note = None;
                self.active_view = ActiveView::OnboardingOverlay;
                self.dispatch_ui_intent(UiIntent::StartMobilePairingV3 {
                    label,
                    include_qr_svg: false,
                    include_qr_utf8: true,
                })
            }
            "cos" => {
                let trimmed = arg.trim();
                self.active_view = ActiveView::Transcript;
                if trimmed.is_empty() || trimmed == "open" {
                    let nodes = self.ui_model.state().effective_agent_nodes();
                    if let Ok(root_id) = AgentId::new(MESH_COS_SCOPE_ID)
                        && let Some(root) = nodes.get(&root_id).cloned()
                    {
                        if let Some(rec) = &self.user_agent {
                            let placement = match &rec.placement {
                                UserAgentPlacement::Pinned { server_id } => {
                                    format!("Pinned({server_id})")
                                }
                            };
                            self.set_status_message(format!(
                                "Opening Root Agent (/): placement={placement} epoch={} session_id={} model={}",
                                rec.epoch, rec.session_id, rec.model.model
                            ));
                        } else {
                            self.set_status_message("Opening Root Agent (/)...");
                        }
                        let _ = self
                            .ui_model
                            .dispatch(UiIntent::Ui(UiEvent::SelectAgentNode {
                                node_id: root_id,
                                tab: None,
                            }));
                        return vec![TuiAction::SwitchSession {
                            session_id: root.session_id,
                        }];
                    }
                    self.set_status_message("Opening Root Agent (/)...");
                    self.dispatch_ui_intent(UiIntent::Ui(UiEvent::OpenUserAgent))
                } else if trimmed == "status" {
                    self.user_agent_loading = true;
                    self.set_status_message("Fetching Root Agent (/) status...");
                    vec![TuiAction::UserAgentStatus { open: false }]
                } else {
                    let mut parts = trimmed.split_whitespace();
                    let first = parts.next().unwrap_or("");
                    let second = parts.next();
                    let third = parts.next();
                    let slug_str = first.strip_prefix("cos.").unwrap_or(first);
                    let matches_project = self
                        .ui_model
                        .state()
                        .projects
                        .iter()
                        .any(|p| p.slug.as_str() == slug_str)
                        || self
                            .ui_model
                            .state()
                            .project_cos(&ProjectSlug::from(slug_str))
                            .is_some()
                        || first.starts_with("cos.")
                        || matches!(second, Some("enable"));
                    if matches_project {
                        let slug = ProjectSlug::from(slug_str);
                        if second == Some("enable") {
                            let boundary =
                                if third.is_some_and(|t| t.eq_ignore_ascii_case("sealed")) {
                                    Some(epsilon_proto::CosBoundaryPolicy::Sealed)
                                } else {
                                    Some(epsilon_proto::CosBoundaryPolicy::Standard)
                                };
                            self.set_status_message(format!("Enabling cos.{}...", slug.as_str()));
                            self.dispatch_ui_intent(UiIntent::Ui(UiEvent::EnableProjectCos {
                                slug,
                                boundary,
                            }))
                        } else {
                            self.inbox_overlay.last_project_scope = Some(slug.clone());
                            let enabled = self
                                .ui_model
                                .state()
                                .project_cos(&slug)
                                .is_some_and(|c| c.enabled);
                            if enabled {
                                self.set_status_message(format!(
                                    "Opening cos.{}...",
                                    slug.as_str()
                                ));
                            } else {
                                self.set_status_message(format!(
                                    "cos.{} is disabled — run /cos {} enable to activate it",
                                    slug.as_str(),
                                    slug.as_str()
                                ));
                            }
                            let mut actions =
                                self.dispatch_ui_intent(UiIntent::Ui(UiEvent::OpenProject {
                                    slug: slug.clone(),
                                }));
                            if let Some(sid) = self
                                .ui_model
                                .state()
                                .project_cos(&slug)
                                .filter(|c| c.enabled)
                                .map(|c| c.session_id.clone())
                            {
                                self.active_session_id = Some(sid.clone());
                                if !actions.iter().any(|a| {
                                    matches!(a, TuiAction::SwitchSession { session_id } if session_id == &sid)
                                }) {
                                    actions.push(TuiAction::SwitchSession { session_id: sid });
                                }
                            } else {
                                self.active_session_id = None;
                            }
                            actions
                        }
                    } else {
                        self.set_status_message("Launching Chief of Staff...");
                        self.dispatch_ui_intent(UiIntent::LaunchChiefOfStaff {
                            initial_prompt: Some(trimmed.to_owned()),
                        })
                    }
                }
            }
            "project-add" | "project_add" => {
                let mut tokens = arg.splitn(3, char::is_whitespace);
                let slug = tokens.next().unwrap_or("").trim();
                let repo_path = tokens.next().unwrap_or("").trim();
                let title = tokens
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if slug.is_empty() || repo_path.is_empty() {
                    self.set_status_message("Usage: /project-add <slug> <repo_path> [title]");
                    Vec::new()
                } else {
                    self.set_status_message(format!("Registering project '{slug}'..."));
                    self.dispatch_ui_intent(UiIntent::RegisterFirstProject {
                        slug: slug.to_owned(),
                        repo_path: repo_path.to_owned(),
                        title,
                    })
                }
            }

            "inbox" => {
                if matches!(arg, "open" | "view" | "ui") {
                    self.active_view = ActiveView::InboxOverlay;
                    self.set_status_message("Opening Attention Inbox...");
                    return vec![TuiAction::ListInbox];
                }
                let pending: Vec<String> = self
                    .inbox_approvals
                    .iter()
                    .filter(|a| a.status == ApprovalStatus::Pending)
                    .take(4)
                    .map(|a| {
                        format!(
                            "{} ({}: {})",
                            a.approval_id, a.requester_label, a.op_summary
                        )
                    })
                    .collect();
                if pending.is_empty() {
                    self.set_status_message("Fetching Attention Inbox...");
                } else {
                    self.set_status_message(format!(
                        "Pending approvals ({}): {} (refreshing...)",
                        self.pending_approvals_count,
                        pending.join("; ")
                    ));
                }
                vec![TuiAction::ListInbox]
            }
            "snooze" => {
                let mut parts = arg.split_whitespace();
                let Some(card_id) = parts.next() else {
                    self.set_status_message("Usage: /snooze <card-id> [30m|1h|4h|1d|off]");
                    return Vec::new();
                };
                let duration_ms = match parts.next() {
                    Some("off" | "none" | "unsnooze") => None,
                    Some(dur_raw) => match parse_tui_duration_ms(dur_raw) {
                        Ok(ms) => Some(ms),
                        Err(err) => {
                            self.set_status_message(err);
                            return Vec::new();
                        }
                    },
                    None => Some(DEFAULT_SNOOZE_DURATION_MS),
                };
                let peer_id = self
                    .ui_model
                    .state()
                    .find_projection_item(card_id)
                    .and_then(|i| i.peer_id.clone());
                self.triage_inbox_via_model(card_id.to_owned(), duration_ms, peer_id)
            }
            "agents" | "agent" => self.dispatch_agent_slash_command(arg),
            "cards" | "card" => self.dispatch_card_slash_command(arg),
            "threads" => {
                let Some(swarm_id) = self.active_swarm_id() else {
                    self.set_status_message("No active swarm for /threads");
                    return Vec::new();
                };
                let open_only = matches!(arg, "open" | "--open-only");
                self.swarm_overlay.board_tab = SwarmBoardTab::Threads;
                self.active_view = ActiveView::SwarmOverlay;
                vec![TuiAction::ListBoardThreads {
                    swarm_id,
                    open_only,
                }]
            }
            "approve" => {
                let mut parts = arg.split_whitespace();
                let Some(approval_id) = parts.next() else {
                    self.set_status_message("Usage: /approve <approval-id> [swarm]");
                    return Vec::new();
                };
                let mode_arg = parts.next();
                let for_swarm = match mode_arg {
                    None | Some("once") => false,
                    Some("swarm") => true,
                    Some(other) => {
                        self.set_status_message(format!(
                            "Invalid approval mode '{other}' (expected 'once' or 'swarm')"
                        ));
                        return Vec::new();
                    }
                };
                let peer_id = self
                    .ui_model
                    .state()
                    .find_projection_item(approval_id)
                    .and_then(|it| it.peer_id.clone());
                if !self.guard_peer_write(peer_id.as_ref()) {
                    return Vec::new();
                }
                self.set_status_message(format!(
                    "Approving '{approval_id}' ({})...",
                    if for_swarm { "swarm" } else { "once" }
                ));
                vec![TuiAction::ApproveInbox {
                    approval_id: approval_id.to_owned(),
                    for_swarm,
                    peer_id,
                }]
            }
            "deny" => {
                let mut parts = arg.splitn(2, char::is_whitespace);
                let Some(approval_id) = parts.next().filter(|s| !s.is_empty()) else {
                    self.set_status_message("Usage: /deny <approval-id> [reason]");
                    return Vec::new();
                };
                let reason = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let peer_id = self
                    .ui_model
                    .state()
                    .find_projection_item(approval_id)
                    .and_then(|it| it.peer_id.clone());
                if !self.guard_peer_write(peer_id.as_ref()) {
                    return Vec::new();
                }
                self.set_status_message(format!("Denying '{approval_id}'..."));
                vec![TuiAction::DenyInbox {
                    approval_id: approval_id.to_owned(),
                    reason,
                    peer_id,
                }]
            }
            "promote" => {
                let mut parts = arg.split_whitespace();
                let Some(swarm_id_raw) = parts.next() else {
                    self.set_status_message("Usage: /promote <swarm-id> [project]");
                    return Vec::new();
                };
                let project = match parts.next() {
                    Some(proj_raw) => match ProjectSlug::parse(proj_raw) {
                        Ok(slug) => Some(slug),
                        Err(err) => {
                            self.set_status_message(err);
                            return Vec::new();
                        }
                    },
                    None => None,
                };
                self.set_status_message(format!("Promoting session to swarm '{swarm_id_raw}'..."));
                vec![TuiAction::PromoteSession {
                    session_id: self.active_session_id.clone(),
                    swarm_id: SwarmId::from(swarm_id_raw),
                    project,
                }]
            }
            "mesh" => {
                let refresh_remote = arg == "refresh";
                self.set_status_message(if refresh_remote {
                    "Refreshing remote mesh nodes..."
                } else {
                    "Fetching mesh gateway snapshot..."
                });
                vec![TuiAction::RefreshGateway { refresh_remote }]
            }
            "quit" | "exit" => vec![TuiAction::Quit],
            other => {
                if let Some(template) = self
                    .prompt_templates
                    .iter()
                    .find(|tpl| tpl.name == other)
                    .cloned()
                {
                    let expanded = expand_prompt_template(&template.body, arg);
                    let mode = if force_steer {
                        PromptMode::Steer
                    } else if self.is_busy() {
                        PromptMode::FollowUp
                    } else {
                        PromptMode::Normal
                    };
                    vec![TuiAction::SendPrompt {
                        session_id: self.active_session_id.clone(),
                        mode,
                        text: expanded,
                    }]
                } else {
                    self.set_status_message(format!("Unknown slash command: /{other}"));
                    Vec::new()
                }
            }
        }
    }

    fn dispatch_agent_slash_command(&mut self, arg: &str) -> Vec<TuiAction> {
        let mut parts = arg.split_whitespace();
        match parts.next() {
            None | Some("list") => {
                self.set_status_message("Fetching agents...");
                vec![TuiAction::ListAgents {
                    kind: None,
                    swarm_id: self.active_swarm_id(),
                    project: self.active_project.as_ref().map(|p| p.slug.clone()),
                }]
            }
            Some("tree") => {
                self.set_status_message("Fetching agent tree...");
                vec![TuiAction::AgentTree {
                    swarm_id: self.active_swarm_id(),
                }]
            }
            Some("get") => {
                let Some(agent_id) = parts.next() else {
                    self.set_status_message("Usage: /agent get <agent-id>");
                    return Vec::new();
                };
                self.set_status_message(format!("Fetching agent '{agent_id}'..."));
                vec![TuiAction::GetAgent {
                    agent_id: agent_id.to_owned(),
                }]
            }
            Some("spawn") => {
                let tokens: Vec<&str> = parts.collect();
                let mut name: Option<String> = None;
                let mut swarm_id = self.active_swarm_id();
                let mut project = self.active_project.as_ref().map(|p| p.slug.clone());
                let mut workspace_mode = WorkspaceMode::Inherit;
                let mut skills: Vec<String> = Vec::new();
                let mut model: Option<String> = None;
                let mut pin: Option<String> = None;
                let mut brief_parts: Vec<&str> = Vec::new();
                let mut persistent = false;
                let mut i = 0usize;
                while i < tokens.len() {
                    match tokens[i] {
                        "--skill" => {
                            let Some(raw) = tokens.get(i + 1) else {
                                self.set_status_message("--skill requires <ns:name>");
                                return Vec::new();
                            };
                            match SkillRef::from_str(raw) {
                                Ok(parsed) => skills.push(parsed.to_string()),
                                Err(err) => {
                                    self.set_status_message(err);
                                    return Vec::new();
                                }
                            }
                            i += 2;
                        }
                        "--workspace" => {
                            let Some(raw) = tokens.get(i + 1) else {
                                self.set_status_message(
                                    "--workspace requires none|isolated|inherit|worktree|fork",
                                );
                                return Vec::new();
                            };
                            match parse_workspace_mode_str(raw) {
                                Some(mode) => workspace_mode = mode,
                                None => {
                                    self.set_status_message(format!(
                                        "Invalid workspace mode '{raw}' (expected none|isolated|inherit|worktree|fork)"
                                    ));
                                    return Vec::new();
                                }
                            }
                            i += 2;
                        }
                        "--pin" => {
                            let Some(raw) = tokens.get(i + 1) else {
                                self.set_status_message("--pin requires <node>");
                                return Vec::new();
                            };
                            pin = Some((*raw).to_owned());
                            i += 2;
                        }
                        "--swarm" => {
                            let Some(raw) = tokens.get(i + 1) else {
                                self.set_status_message("--swarm requires <id>");
                                return Vec::new();
                            };
                            swarm_id = Some(SwarmId::from(*raw));
                            i += 2;
                        }
                        "--project" => {
                            let Some(raw) = tokens.get(i + 1) else {
                                self.set_status_message("--project requires <slug>");
                                return Vec::new();
                            };
                            match ProjectSlug::parse(*raw) {
                                Ok(slug) => project = Some(slug),
                                Err(err) => {
                                    self.set_status_message(err);
                                    return Vec::new();
                                }
                            }
                            i += 2;
                        }
                        "--model" => {
                            let Some(raw) = tokens.get(i + 1) else {
                                self.set_status_message("--model requires <model>");
                                return Vec::new();
                            };
                            model = Some((*raw).to_owned());
                            i += 2;
                        }
                        "--persistent" => {
                            persistent = true;
                            i += 1;
                        }
                        "--brief" => {
                            if i + 1 < tokens.len() {
                                brief_parts.extend_from_slice(&tokens[i + 1..]);
                            }
                            break;
                        }
                        tok if name.is_none() && !tok.starts_with('-') => {
                            name = Some(tok.to_owned());
                            i += 1;
                        }
                        other => {
                            self.set_status_message(format!("Unknown /agent spawn flag '{other}'"));
                            return Vec::new();
                        }
                    }
                }
                let kind = if swarm_id.is_some() {
                    AgentKind::SwarmMember
                } else {
                    AgentKind::Solo
                };
                let brief = if brief_parts.is_empty() {
                    None
                } else {
                    Some(brief_parts.join(" "))
                };
                self.set_status_message("Spawning agent...");
                vec![TuiAction::SpawnAgent {
                    parent: None,
                    name,
                    kind,
                    swarm_id,
                    project,
                    workspace_mode,
                    skills,
                    has_memory: false,
                    privacy: PrivacyBoundary::Standard,
                    model,
                    pin,
                    brief,
                    persistent,
                    new_board: false,
                }]
            }
            _ => {
                self.set_status_message(
                    "Usage: /agents [list|tree|get <id>|spawn <name> [--skill <ns:name>] [--workspace <mode>] [--pin <node>]]",
                );
                Vec::new()
            }
        }
    }

    fn dispatch_card_slash_command(&mut self, arg: &str) -> Vec<TuiAction> {
        let mut parts = arg.split_whitespace();
        match parts.next() {
            None | Some("list") => {
                self.set_status_message("Fetching cards...");
                vec![TuiAction::ListCards {
                    swarm_id: self.active_swarm_id(),
                    open_only: false,
                }]
            }
            Some("open") => {
                self.set_status_message("Fetching open cards...");
                vec![TuiAction::ListCards {
                    swarm_id: self.active_swarm_id(),
                    open_only: true,
                }]
            }
            Some("show") | Some("get") => {
                let Some(card_id) = parts.next() else {
                    self.set_status_message("Usage: /card show <card-id>");
                    return Vec::new();
                };
                vec![TuiAction::ShowCard {
                    card_id: card_id.to_owned(),
                    swarm_id: self.active_swarm_id(),
                }]
            }
            Some("ask") => {
                let Some(swarm_id) = self.active_swarm_id() else {
                    self.set_status_message("No active swarm for /card ask");
                    return Vec::new();
                };
                let prompt = parts.collect::<Vec<_>>().join(" ");
                if prompt.trim().is_empty() {
                    self.set_status_message("Usage: /card ask <question prompt>");
                    return Vec::new();
                }
                vec![TuiAction::AskCard {
                    swarm_id,
                    prompt,
                    choices: Vec::new(),
                    to: vec!["user".to_owned()],
                }]
            }
            Some("respond") | Some("reply") => {
                let Some(card_id) = parts.next() else {
                    self.set_status_message("Usage: /card respond <card-id> <text>");
                    return Vec::new();
                };
                let text = parts.collect::<Vec<_>>().join(" ");
                if text.trim().is_empty() {
                    self.set_status_message("Usage: /card respond <card-id> <text>");
                    return Vec::new();
                }
                let inbox_match = self
                    .inbox_overlay
                    .snapshot
                    .items
                    .iter()
                    .find(|i| i.card_id.as_deref() == Some(card_id) || i.id == card_id)
                    .cloned();
                if let Some(item) = inbox_match
                    && item.peer_id.is_some()
                {
                    if !self.guard_peer_write(item.peer_id.as_ref()) {
                        return Vec::new();
                    }
                    return vec![TuiAction::RespondInbox {
                        card_id: item.card_id.unwrap_or(item.id),
                        swarm_id: item.swarm_id,
                        peer_id: item.peer_id,
                        selected_choice: None,
                        answer: Some(text.clone()),
                        action: None,
                        body: Some(text),
                        from: Some("user".to_owned()),
                        delegated_by: None,
                    }];
                }
                if let Some(swarm_id) = self.active_swarm_id() {
                    vec![TuiAction::RespondCard {
                        card_id: card_id.to_owned(),
                        swarm_id,
                        text: Some(text),
                        selected_choices: Vec::new(),
                        action: None,
                    }]
                } else {
                    vec![TuiAction::RespondInbox {
                        card_id: card_id.to_owned(),
                        swarm_id: None,
                        peer_id: None,
                        selected_choice: None,
                        answer: Some(text.clone()),
                        action: None,
                        body: Some(text),
                        from: Some("user".to_owned()),
                        delegated_by: None,
                    }]
                }
            }
            _ => {
                self.set_status_message(
                    "Usage: /cards [list|open|show <id>|ask <prompt>|respond <id> <text>]",
                );
                Vec::new()
            }
        }
    }

    fn session_matches_or_unassigned(&self, session_id: &SessionId) -> bool {
        self.active_session_id
            .as_ref()
            .is_none_or(|active| active == session_id)
    }

    fn swarm_matches_or_unassigned(&self, swarm_id: &SwarmId) -> bool {
        self.active_swarm_id()
            .as_ref()
            .is_none_or(|active| active == swarm_id)
    }

    fn event_targets_active_context(&self, env_scope: &EventScope, event: &DaemonEvent) -> bool {
        match env_scope {
            EventScope::Session(sid) if !self.session_matches_or_unassigned(sid) => {
                return false;
            }
            EventScope::Swarm(swid) if !self.swarm_matches_or_unassigned(swid) => {
                return false;
            }
            _ => {}
        }

        match event {
            DaemonEvent::TurnStarted { session_id, .. }
            | DaemonEvent::ThoughtDelta { session_id, .. }
            | DaemonEvent::TurnTextDelta { session_id, .. }
            | DaemonEvent::TurnCompleted { session_id, .. }
            | DaemonEvent::TurnError { session_id, .. }
            | DaemonEvent::ToolStarted { session_id, .. }
            | DaemonEvent::BashOutputChunk { session_id, .. }
            | DaemonEvent::ToolCompleted { session_id, .. }
            | DaemonEvent::ScheduleFired { session_id, .. }
            | DaemonEvent::BranchSwitched { session_id, .. }
            | DaemonEvent::SessionEntryAppended { session_id, .. }
            | DaemonEvent::AgentHealthUpdated { session_id, .. }
            | DaemonEvent::ForensicCaptured { session_id, .. }
            | DaemonEvent::SubprocessStuckDetected { session_id, .. }
            | DaemonEvent::StuckRecoveryStageChanged { session_id, .. }
            | DaemonEvent::TurnRetryScheduled { session_id, .. } => {
                self.session_matches_or_unassigned(session_id)
            }
            DaemonEvent::TaskExited { task } => {
                self.session_matches_or_unassigned(&task.session_id)
            }
            DaemonEvent::CardUpserted { .. } => true,
            DaemonEvent::SessionStateChanged { session_id, .. } => {
                self.session_matches_or_unassigned(session_id)
                    || matches!(env_scope, EventScope::Global)
            }
            DaemonEvent::BoardPosted { message } => {
                self.swarm_matches_or_unassigned(&message.swarm_id)
            }
            DaemonEvent::MemberStateChanged { swarm_id, .. } => self
                .swarm_overlay
                .roster
                .as_ref()
                .is_some_and(|r| &r.swarm_id == swarm_id),
            DaemonEvent::SnapshotCatchUp { .. } => true,
            DaemonEvent::Unknown { .. } => false,
        }
    }

    fn matches_or_adopts_session(&mut self, session_id: &SessionId) -> bool {
        match &self.active_session_id {
            Some(active) => active == session_id,
            None => {
                self.active_session_id = Some(session_id.clone());
                true
            }
        }
    }

    fn start_or_update_streaming_turn(&mut self, turn_entry_id: Option<EntryId>) {
        if let Some(idx) = self.active_streaming_turn_index
            && let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx)
        {
            turn.streaming = true;
            if turn_entry_id.is_some() {
                turn.id = turn_entry_id;
                if self.pending_unreconciled_turn_index == Some(idx) {
                    self.pending_unreconciled_turn_index = None;
                }
            }
            return;
        }
        let is_unreconciled = turn_entry_id.is_none();
        let idx = self.transcript.len();
        self.transcript
            .push(TranscriptItem::AssistantTurn(AssistantTurnItem {
                id: turn_entry_id,
                thought: None,
                text: String::new(),
                streaming: true,
                usage: None,
                finish_reason: None,
            }));
        self.active_streaming_turn_index = Some(idx);
        self.pending_unreconciled_turn_index = is_unreconciled.then_some(idx);
    }

    fn ensure_active_streaming_turn(&mut self) -> usize {
        if let Some(idx) = self.active_streaming_turn_index
            && matches!(
                self.transcript.get(idx),
                Some(TranscriptItem::AssistantTurn(_))
            )
        {
            return idx;
        }
        self.start_or_update_streaming_turn(None);
        self.active_streaming_turn_index
            .expect("streaming turn just inserted")
    }

    fn finish_active_streaming_turn_if_open(&mut self) {
        if let Some(idx) = self.active_streaming_turn_index.take()
            && let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx)
        {
            turn.streaming = false;
            if turn.id.is_none() {
                self.pending_unreconciled_turn_index = Some(idx);
            }
        }
    }

    fn record_usage_once(&mut self, entry_id: &EntryId, usage: TokenUsage) {
        if self.counted_usage_entries.insert(entry_id.clone()) {
            self.token_usage = self.token_usage.saturating_add(usage);
        }
    }

    fn find_bash_block_mut(&mut self, call_id: &str) -> Option<&mut BashBlockItem> {
        self.transcript
            .iter_mut()
            .rev()
            .find_map(|item| match item {
                TranscriptItem::BashBlock(block) if block.call_id == call_id => Some(block),
                _ => None,
            })
    }

    fn find_image_marker_mut(&mut self, call_id: &str) -> Option<&mut ImageMarkerItem> {
        self.transcript
            .iter_mut()
            .rev()
            .find_map(|item| match item {
                TranscriptItem::ImageAttachment(marker) if marker.call_id == call_id => {
                    Some(marker)
                }
                _ => None,
            })
    }

    fn upsert_tool_call(&mut self, call: &ToolCall, running: bool) {
        match call.tool {
            CoreTool::Bash => {
                let (command, cwd) = parse_bash_args(&call.arguments);
                if let Some(existing) = self.find_bash_block_mut(&call.id) {
                    if !command.is_empty() {
                        existing.command = command;
                    }
                    if cwd.is_some() {
                        existing.cwd = cwd;
                    }
                    if running {
                        existing.running = true;
                    }
                    return;
                }
                self.transcript
                    .push(TranscriptItem::BashBlock(BashBlockItem {
                        call_id: call.id.clone(),
                        task_id: None,
                        command,
                        cwd,
                        stdout: String::new(),
                        stderr: String::new(),
                        output_summary: None,
                        collapsed: self.default_bash_collapsed,
                        running,
                        exit_code: None,
                        is_error: false,
                        skipped: false,
                        spilled_log_path: None,
                    }));
            }
            CoreTool::ViewImage => {
                let path = parse_view_image_path(&call.arguments);
                if let Some(existing) = self.find_image_marker_mut(&call.id) {
                    if path.is_some() {
                        existing.path = path;
                    }
                    return;
                }
                self.transcript
                    .push(TranscriptItem::ImageAttachment(ImageMarkerItem {
                        call_id: call.id.clone(),
                        path,
                        mime_type: "image/*".to_owned(),
                        byte_len: 0,
                        is_error: false,
                        skipped: false,
                        error_message: None,
                    }));
            }
        }
    }

    fn apply_tool_result(&mut self, result: &ToolResult) {
        match result.tool {
            CoreTool::Bash => {
                let default_collapsed = self.default_bash_collapsed;
                if let Some(block) = self.find_bash_block_mut(&result.call_id) {
                    block.running = false;
                    block.exit_code = result.exit_code;
                    block.is_error = result.is_error;
                    block.skipped = result.skipped;
                    if result.spilled_log_path.is_some() {
                        block.spilled_log_path = result.spilled_log_path.clone();
                    }
                    if result.task_id.is_some() {
                        block.task_id = result.task_id.clone();
                    }
                    if block.stdout.is_empty()
                        && block.stderr.is_empty()
                        && !result.output.is_empty()
                    {
                        block.output_summary = Some(result.output.clone());
                    }
                } else {
                    self.transcript
                        .push(TranscriptItem::BashBlock(BashBlockItem {
                            call_id: result.call_id.clone(),
                            task_id: result.task_id.clone(),
                            command: "(bash)".to_owned(),
                            cwd: None,
                            stdout: String::new(),
                            stderr: String::new(),
                            output_summary: if result.output.is_empty() {
                                None
                            } else {
                                Some(result.output.clone())
                            },
                            collapsed: default_collapsed,
                            running: false,
                            exit_code: result.exit_code,
                            is_error: result.is_error,
                            skipped: result.skipped,
                            spilled_log_path: result.spilled_log_path.clone(),
                        }));
                }
            }
            CoreTool::ViewImage => {
                let (path, mime_type, byte_len) = match &result.image {
                    Some(img) => (
                        img.path.clone(),
                        img.mime_type.clone(),
                        img.base64_data.len(),
                    ),
                    None => (None, "image/*".to_owned(), 0),
                };
                let err_msg = if result.is_error && !result.output.is_empty() {
                    Some(result.output.clone())
                } else {
                    None
                };
                if let Some(marker) = self.find_image_marker_mut(&result.call_id) {
                    if path.is_some() {
                        marker.path = path;
                    }
                    if result.image.is_some() {
                        marker.mime_type = mime_type;
                        marker.byte_len = byte_len;
                    }
                    marker.is_error = result.is_error;
                    marker.skipped = result.skipped;
                    marker.error_message = err_msg;
                } else {
                    self.transcript
                        .push(TranscriptItem::ImageAttachment(ImageMarkerItem {
                            call_id: result.call_id.clone(),
                            path,
                            mime_type,
                            byte_len,
                            is_error: result.is_error,
                            skipped: result.skipped,
                            error_message: err_msg,
                        }));
                }
            }
        }
    }

    fn rebuild_transcript_from_entries(&mut self, entries: &[SessionEntry]) {
        self.transcript.clear();
        self.token_usage = TokenUsage::default();
        self.counted_usage_entries.clear();
        self.seen_entry_ids.clear();
        self.active_streaming_turn_index = None;
        self.pending_unreconciled_turn_index = None;

        for entry in entries {
            self.apply_session_entry(entry);
        }
        self.rebuild_artifacts_index();
    }

    fn apply_session_entry(&mut self, entry: &SessionEntry) {
        match &entry.kind {
            EntryKind::SessionMeta(meta) => {
                self.active_session_id = Some(meta.session_id.clone());
                self.model_config = meta.model.clone();
                self.session_meta = Some(meta.clone());
                self.seen_entry_ids.insert(entry.id.clone());
            }
            EntryKind::UserMessage { text, mode, .. } => {
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::UserMessage {
                        id: Some(entry.id.clone()),
                        text: text.clone(),
                        mode: *mode,
                    });
                }
            }
            EntryKind::AssistantTurn {
                parts,
                usage,
                finish_reason,
            } => {
                let mut thought_buf = String::new();
                let mut text_buf = String::new();
                let mut calls: Vec<&ToolCall> = Vec::new();
                for part in parts {
                    match part {
                        AssistantPart::Thought { text, .. } => {
                            if !thought_buf.is_empty() {
                                thought_buf.push('\n');
                            }
                            thought_buf.push_str(text);
                        }
                        AssistantPart::Text { text, .. } => {
                            text_buf.push_str(text);
                        }
                        AssistantPart::ExecutableCode { language, code, .. } => {
                            text_buf.push_str(&epsilon_proto::render_executable_code_display(
                                language, code,
                            ));
                        }
                        AssistantPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            text_buf.push_str(
                                &epsilon_proto::render_code_execution_result_display(
                                    outcome,
                                    output.as_deref(),
                                ),
                            );
                        }
                        AssistantPart::ToolCall(call) => calls.push(call),
                    }
                }

                // Reconcile against an existing turn with the same entry_id or an unreconciled streaming turn.
                let unreconciled_idx = self
                    .active_streaming_turn_index
                    .or(self.pending_unreconciled_turn_index)
                    .filter(|&idx| {
                        matches!(
                            self.transcript.get(idx),
                            Some(TranscriptItem::AssistantTurn(turn))
                                if turn.id.is_none() || turn.id.as_ref() == Some(&entry.id)
                        )
                    });
                let existing_idx = self
                    .transcript
                    .iter()
                    .rposition(|item| match item {
                        TranscriptItem::AssistantTurn(turn) => turn.id.as_ref() == Some(&entry.id),
                        _ => false,
                    })
                    .or(unreconciled_idx);

                let default_thoughts_collapsed = self.default_thoughts_collapsed;
                if let Some(idx) = existing_idx
                    && let Some(TranscriptItem::AssistantTurn(turn)) = self.transcript.get_mut(idx)
                {
                    turn.id = Some(entry.id.clone());
                    turn.streaming = false;
                    if !thought_buf.is_empty() {
                        match &mut turn.thought {
                            Some(block) if block.text.is_empty() => block.text = thought_buf,
                            None => {
                                turn.thought = Some(ThoughtBlock {
                                    text: thought_buf,
                                    collapsed: default_thoughts_collapsed,
                                });
                            }
                            _ => {}
                        }
                    }
                    if turn.text.is_empty() && !text_buf.is_empty() {
                        turn.text = text_buf;
                    }
                    if usage.is_some() {
                        turn.usage = *usage;
                    }
                    if finish_reason.is_some() {
                        turn.finish_reason = finish_reason.clone();
                    }
                    if self.active_streaming_turn_index == Some(idx) {
                        self.active_streaming_turn_index = None;
                    }
                    if self.pending_unreconciled_turn_index == Some(idx) {
                        self.pending_unreconciled_turn_index = None;
                    }
                } else if self.seen_entry_ids.insert(entry.id.clone()) {
                    let thought = if thought_buf.is_empty() {
                        None
                    } else {
                        Some(ThoughtBlock {
                            text: thought_buf,
                            collapsed: default_thoughts_collapsed,
                        })
                    };
                    if thought.is_some() || !text_buf.is_empty() || calls.is_empty() {
                        self.transcript
                            .push(TranscriptItem::AssistantTurn(AssistantTurnItem {
                                id: Some(entry.id.clone()),
                                thought,
                                text: text_buf,
                                streaming: false,
                                usage: *usage,
                                finish_reason: finish_reason.clone(),
                            }));
                    }
                }

                if let Some(turn_usage) = *usage {
                    self.record_usage_once(&entry.id, turn_usage);
                }
                self.seen_entry_ids.insert(entry.id.clone());
                for call in calls {
                    self.upsert_tool_call(call, false);
                }
            }
            EntryKind::ToolCall(call) => {
                self.seen_entry_ids.insert(entry.id.clone());
                self.upsert_tool_call(call, false);
            }
            EntryKind::ToolResult(result) => {
                self.seen_entry_ids.insert(entry.id.clone());
                self.apply_tool_result(result);
            }
            EntryKind::SystemNotice {
                kind, source, body, ..
            } => {
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::SystemNotice {
                        id: Some(entry.id.clone()),
                        kind: *kind,
                        source: source.clone(),
                        body: body.clone(),
                    });
                }
            }
            EntryKind::Compaction {
                summary,
                replaces_through_id,
            } => {
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::Compaction {
                        id: Some(entry.id.clone()),
                        summary: summary.clone(),
                        replaces_through_id: replaces_through_id.clone(),
                    });
                }
            }
            EntryKind::BranchSummary {
                summary,
                abandoned_head_id,
            } => {
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::BranchSummary {
                        id: Some(entry.id.clone()),
                        summary: summary.clone(),
                        abandoned_head_id: abandoned_head_id.clone(),
                    });
                }
            }
            EntryKind::ModelChange { model } => {
                self.model_config = model.clone();
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::ModelChange {
                        id: Some(entry.id.clone()),
                        model: model.clone(),
                    });
                }
            }
            EntryKind::Cancelled { reason } => {
                self.finish_active_streaming_turn_if_open();
                self.pending_unreconciled_turn_index = None;
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::Cancelled {
                        id: Some(entry.id.clone()),
                        reason: reason.clone(),
                    });
                }
            }
            EntryKind::CardRef {
                scope_id,
                card_id,
                role,
                tool_call_id,
                title,
                media_type,
                file_count,
            } => {
                if self.seen_entry_ids.insert(entry.id.clone()) {
                    self.transcript.push(TranscriptItem::CardRef {
                        id: Some(entry.id.clone()),
                        scope_id: scope_id.clone(),
                        card_id: card_id.clone(),
                        role: *role,
                        tool_call_id: tool_call_id.clone(),
                        title: title.clone(),
                        media_type: media_type.clone(),
                        file_count: *file_count,
                    });
                    self.sync_artifacts_from_sources();
                }
            }
        }
    }

    /// Rebuild `artifacts_overlay.items` from scratch from current transcript citations,
    /// `EntryKind::CardRef` pointers, and `CardKind::Artifact` cards (preserving any cached
    /// preview text or `0400` cache paths already loaded for matching URIs).
    pub fn rebuild_artifacts_index(&mut self) {
        let prev_by_uri: BTreeMap<String, (Option<String>, Option<String>)> = self
            .artifacts_overlay
            .items
            .iter()
            .map(|it| {
                (
                    it.uri.clone(),
                    (it.preview_text.clone(), it.read_only_cache_path.clone()),
                )
            })
            .collect();

        let mut items = self.collect_artifacts_from_sources();
        for item in &mut items {
            if let Some((prev_preview, prev_cache)) = prev_by_uri.get(&item.uri) {
                if item.preview_text.is_none() {
                    item.preview_text = prev_preview.clone();
                }
                if item.read_only_cache_path.is_none() {
                    item.read_only_cache_path = prev_cache.clone();
                }
            }
        }
        self.artifacts_overlay.set_items(items);
    }

    /// Incrementally merge any newly discovered transcript `epsilon://` citations, `CardRef`
    /// pointers, and `CardKind::Artifact` cards into `artifacts_overlay.items` while preserving
    /// any existing items and numbering (`[1]`..`[N]`).
    pub fn sync_artifacts_from_sources(&mut self) {
        let discovered = self.collect_artifacts_from_sources();
        for cand in discovered {
            if let Some(existing) = self
                .artifacts_overlay
                .items
                .iter_mut()
                .find(|it| it.uri == cand.uri)
            {
                merge_artifact_item(existing, cand);
            } else {
                self.artifacts_overlay.items.push(cand);
            }
        }
        self.artifacts_overlay.renumber();
    }

    /// Return numbered inline badge descriptors `(index, compact_label, is_snapshot)` for all
    /// validated `epsilon://` citations found in `text`, in citation order (deduplicated).
    pub fn inline_badges_for_text(&self, text: &str) -> Vec<(usize, String, bool)> {
        let mut seen = BTreeSet::new();
        let mut badges = Vec::new();
        for uri in extract_epsilon_uris(text) {
            let canonical = uri.to_canonical_uri();
            if !seen.insert(canonical.clone()) {
                continue;
            }
            if let Some(item) = self.artifacts_overlay.find_by_uri(&canonical) {
                badges.push((item.index, item.compact_badge_label(), item.is_snapshot));
            } else {
                let fallback = artifact_item_from_uri(&uri, None);
                badges.push((
                    self.artifacts_overlay.items.len() + badges.len() + 1,
                    fallback.compact_badge_label(),
                    fallback.is_snapshot,
                ));
            }
        }
        badges
    }

    /// Look up the `[index]` badge descriptor for a `CardRef` card ID if indexed.
    pub fn badge_for_card_id(&self, card_id: &str) -> Option<(usize, String, bool)> {
        self.artifacts_overlay
            .find_by_card_id(card_id)
            .map(|item| (item.index, item.compact_badge_label(), item.is_snapshot))
    }

    fn collect_artifacts_from_sources(&self) -> Vec<TuiArtifactItem> {
        let mut items: Vec<TuiArtifactItem> = Vec::new();
        let mut card_map: BTreeMap<&str, &Card> = BTreeMap::new();
        for card in &self.cards {
            if matches!(card.kind, CardKind::Artifact { .. }) {
                card_map.insert(card.card_id.as_str(), card);
            }
        }
        if let Some(card) = &self.selected_card
            && matches!(card.kind, CardKind::Artifact { .. })
        {
            card_map.insert(card.card_id.as_str(), card);
        }

        let upsert = |list: &mut Vec<TuiArtifactItem>, cand: TuiArtifactItem| {
            if let Some(existing) = list.iter_mut().find(|it| it.uri == cand.uri) {
                merge_artifact_item(existing, cand);
            } else {
                list.push(cand);
            }
        };

        // 1. Collect from transcript items in chronological order.
        for item in &self.transcript {
            match item {
                TranscriptItem::AssistantTurn(turn) => {
                    for uri in extract_epsilon_uris(&turn.text) {
                        let card = match &uri {
                            EpsilonUri::Artifact { card_id, .. } => {
                                card_map.get(card_id.as_str()).copied()
                            }
                            EpsilonUri::Workspace { .. } => None,
                        };
                        upsert(&mut items, artifact_item_from_uri(&uri, card));
                    }
                }
                TranscriptItem::UserMessage { text, .. } => {
                    for uri in extract_epsilon_uris(text) {
                        let card = match &uri {
                            EpsilonUri::Artifact { card_id, .. } => {
                                card_map.get(card_id.as_str()).copied()
                            }
                            EpsilonUri::Workspace { .. } => None,
                        };
                        upsert(&mut items, artifact_item_from_uri(&uri, card));
                    }
                }
                TranscriptItem::CardRef {
                    card_id,
                    title,
                    media_type,
                    ..
                } => {
                    if let Some(card) = card_map.get(card_id.as_str()).copied() {
                        for card_item in artifact_items_from_card(card) {
                            upsert(&mut items, card_item);
                        }
                    } else {
                        let uri = format!("epsilon://artifact/{card_id}");
                        let display_title = title.clone().unwrap_or_else(|| card_id.clone());
                        let media = media_type
                            .clone()
                            .unwrap_or_else(|| "application/octet-stream".to_owned());
                        let provenance =
                            TuiArtifactItem::compute_provenance_badge(true, None, None);
                        upsert(
                            &mut items,
                            TuiArtifactItem {
                                index: 0,
                                title: display_title.clone(),
                                filename: display_title,
                                uri,
                                rel_path: None,
                                card_id: Some(card_id.clone()),
                                media_type: media,
                                size_bytes: None,
                                is_snapshot: true,
                                short_sha: None,
                                node_label: None,
                                read_only_cache_path: None,
                                preview_text: None,
                                line_start: None,
                                line_end: None,
                                provenance_badge: provenance,
                            },
                        );
                    }
                }
                _ => {}
            }
        }

        // 2. Collect from board / session `CardKind::Artifact` cards.
        for card in self.cards.iter().chain(self.selected_card.iter()) {
            if matches!(card.kind, CardKind::Artifact { .. }) {
                for card_item in artifact_items_from_card(card) {
                    upsert(&mut items, card_item);
                }
            }
        }

        for (i, item) in items.iter_mut().enumerate() {
            item.index = i + 1;
        }
        items
    }

    fn apply_snapshot_catch_up(&mut self, scope: &EventScope, snapshot: Value) -> bool {
        match scope {
            EventScope::Session(sid) => {
                if !self.session_matches_or_unassigned(sid) {
                    return false;
                }
                match serde_json::from_value::<SessionSnapshot>(snapshot) {
                    Ok(session_snap) if &session_snap.meta.session_id == sid => {
                        self.apply_session_snapshot(session_snap);
                        true
                    }
                    Ok(session_snap) => {
                        self.set_status_message(format!(
                            "Ignored mismatched session catch-up snapshot ({} != {sid})",
                            session_snap.meta.session_id
                        ));
                        false
                    }
                    Err(err) => {
                        self.set_status_message(format!(
                            "Malformed session catch-up snapshot: {err}"
                        ));
                        false
                    }
                }
            }
            EventScope::Swarm(swid) => {
                if !self.swarm_matches_or_unassigned(swid) {
                    return false;
                }
                match serde_json::from_value::<SwarmSnapshot>(snapshot) {
                    Ok(swarm_snap) if &swarm_snap.roster.swarm_id == swid => {
                        self.apply_swarm_snapshot(swarm_snap);
                        true
                    }
                    Ok(swarm_snap) => {
                        self.set_status_message(format!(
                            "Ignored mismatched swarm catch-up snapshot ({} != {swid})",
                            swarm_snap.roster.swarm_id
                        ));
                        false
                    }
                    Err(err) => {
                        self.set_status_message(format!(
                            "Malformed swarm catch-up snapshot: {err}"
                        ));
                        false
                    }
                }
            }
            EventScope::Global => match serde_json::from_value::<TuiSnapshot>(snapshot) {
                Ok(mut tui_snap) => {
                    if let Some(ref session) = tui_snap.session
                        && !self.session_matches_or_unassigned(&session.meta.session_id)
                    {
                        tui_snap.session = None;
                    }
                    if let Some(ref swarm) = tui_snap.swarm
                        && !self.swarm_matches_or_unassigned(&swarm.roster.swarm_id)
                    {
                        tui_snap.swarm = None;
                    }
                    self.apply_snapshot(tui_snap);
                    true
                }
                Err(err) => {
                    self.set_status_message(format!("Malformed global catch-up snapshot: {err}"));
                    false
                }
            },
            EventScope::Scope(_) => false,
        }
    }

    /// Delegate inbox snooze/unsnooze strictly through `ui_model` (`UiIntent::SnoozeInboxItem` /
    /// `UiIntent::UnsnoozeInboxItem`) so logical clock `now_ms`, resolved-item refusal, and
    /// fail-closed peer writability execute one canonical cross-surface state machine.
    fn triage_inbox_via_model(
        &mut self,
        card_id: String,
        duration_ms: Option<u64>,
        peer_id: Option<PeerId>,
    ) -> Vec<TuiAction> {
        // Clear any prior `ui_model` banner before dispatching so refusal reasons are never masked
        // by a stale banner from an earlier snooze or reconnect.
        {
            let ms = self.ui_model.state_mut();
            ms.status_banner = None;
            ms.status_banner_is_error = false;
        }
        let intent = match duration_ms {
            Some(dur) => UiIntent::SnoozeInboxItem {
                card_id: card_id.clone(),
                duration_ms: dur,
                peer_id: peer_id.clone(),
            },
            None => UiIntent::UnsnoozeInboxItem {
                card_id: card_id.clone(),
                peer_id: peer_id.clone(),
            },
        };
        let update = self.ui_model.dispatch(intent);
        if let Some((rpc_id, params)) = update.effects.into_iter().find_map(|eff| match eff {
            UiEffect::RpcCall {
                id, method, params, ..
            } if method == "inbox.triage" => Some((id, params)),
            _ => None,
        }) {
            if let Some(prev_id) = self.last_triage_rpc_id.replace(rpc_id) {
                self.cancel_model_rpc(prev_id, "superseded triage request");
            }
            let target_card = params
                .get("card_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or(card_id);
            let snoozed_until_ms = params.get("snoozed_until_ms").and_then(Value::as_u64);
            let wake_on_activity = params
                .get("wake_on_activity")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let resolved_peer = params
                .get("peer_id")
                .and_then(Value::as_str)
                .map(PeerId::from)
                .or(peer_id);
            return vec![TuiAction::TriageInbox {
                card_id: target_card,
                snoozed_until_ms,
                wake_on_activity,
                peer_id: resolved_peer,
            }];
        }

        if let Some(banner) = self.ui_model.state().status_banner.clone() {
            self.set_status_message(banner);
        } else if duration_ms.is_some()
            && self
                .ui_model
                .state()
                .find_projection_item(&card_id)
                .is_some_and(|it| it.tier == InboxTier::Resolved)
        {
            self.set_status_message("Cannot snooze a resolved inbox item.");
        }
        Vec::new()
    }

    /// Ensure `UiModel::iui_view()` is synchronized after direct transcript hydration.
    pub fn flush_ui_model_transcript_sync(&mut self) {
        self.ui_model.state_mut().dirty_mask |= DIRTY_TRANSCRIPT;
        let _ = self.ui_model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(RpcId::from(0u64), json!({}))),
        });
    }

    /// Hydrate a `daemon.info` JSON payload into `ui_model` so `onboarding_view()` reflects live
    /// provider readiness without storing any secrets.
    pub fn apply_daemon_info_json(&mut self, val: Value) {
        if let Ok(snapshot) = serde_json::from_value::<DaemonInfoSnapshot>(val.clone()) {
            self.ui_model.state_mut().daemon_info = Some(snapshot);
            return;
        }
        // Graceful fallback for partial test/legacy payloads.
        let mut info = DaemonInfoSnapshot::default();
        if let Some(m) = val.get("default_model").and_then(Value::as_str) {
            info.default_model = m.to_owned();
        }
        if let Some(m) = val.get("default_model_name").and_then(Value::as_str) {
            info.default_model_name = m.to_owned();
        }
        if let Some(p) = val.get("default_provider").and_then(Value::as_str) {
            info.default_provider = p.to_owned();
        }
        if let Some(c) = val.get("model_configured").and_then(Value::as_bool) {
            info.model_configured = c;
        }
        if let Some(e) = val.get("model_auth_error").and_then(Value::as_str) {
            info.model_auth_error = Some(e.to_owned());
        }
        if let Some(p) = val.get("env_file_path").and_then(Value::as_str) {
            info.env_file_path = p.to_owned();
        }
        if let Some(l) = val.get("env_file_loaded").and_then(Value::as_bool) {
            info.env_file_loaded = l;
        }
        if let Some(s) = val.get("socket_path").and_then(Value::as_str) {
            info.socket_path = s.to_owned();
        }
        if let Some(n) = val.get("projects_count").and_then(Value::as_u64) {
            info.projects_count = n as usize;
        }
        if let Some(n) = val.get("swarms_count").and_then(Value::as_u64) {
            info.swarms_count = n as usize;
        }
        if let Some(providers) = val.get("providers") {
            if let Some(gem) = providers.get("gemini") {
                info.providers.gemini.configured = gem
                    .get("configured")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                info.providers.gemini.error =
                    gem.get("error").and_then(Value::as_str).map(str::to_owned);
            }
            if let Some(oai) = providers.get("openai") {
                info.providers.openai.configured = oai
                    .get("configured")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                info.providers.openai.error =
                    oai.get("error").and_then(Value::as_str).map(str::to_owned);
            }
        }
        self.ui_model.state_mut().daemon_info = Some(info);
    }

    /// Dispatch a canonical [`UiIntent`] through `ui_model` and convert any emitted [`UiEffect`]s
    /// into typed [`TuiAction`]s.
    pub fn dispatch_ui_intent(&mut self, intent: UiIntent) -> Vec<TuiAction> {
        {
            let ms = self.ui_model.state_mut();
            ms.status_banner = None;
            ms.status_banner_is_error = false;
        }
        let update = self.ui_model.dispatch(intent);
        self.translate_model_update(update)
    }

    /// Feed a completed [`TuiAction::ModelRpc`] result back into `ui_model`, mirror authoritative
    /// state back into `AppState`, and return any follow-up `UiEffect` actions.
    pub fn apply_model_rpc_result(
        &mut self,
        id: u64,
        method: &str,
        result: Result<Value, String>,
    ) -> Vec<TuiAction> {
        if method == "session.open"
            && let Ok(ref val) = result
            && let Ok(snap) = serde_json::from_value::<SessionSnapshot>(val.clone())
        {
            self.apply_session_snapshot(snap);
        }

        let update = match result {
            Ok(val) => self.ui_model.apply_wire(UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse::ok(RpcId::from(id), val)),
            }),
            Err(message) => self.ui_model.apply_wire(UiWireInput::RpcTransportError {
                id,
                peer_id: None,
                code: -32000,
                message,
            }),
        };

        // Mirror updated projects / user_agent / active session into AppState.
        if !self.ui_model.state().projects.is_empty() {
            self.projects = self.ui_model.state().projects.clone();
        }
        if let Some(ua) = self.ui_model.state().user_agent.clone() {
            self.user_agent = Some(ua);
        }
        if self.active_session_id.is_none()
            && let Some(sid) = self.ui_model.state().active_session_id.clone()
        {
            self.active_session_id = Some(sid);
        }

        self.translate_model_update(update)
    }

    fn translate_model_update(&mut self, update: epsilon_ui_model::UiUpdate) -> Vec<TuiAction> {
        if update.dirty.contains(DirtySections::COMPOSER) {
            let text = self.ui_model.state().composer_text.clone();
            self.composer.set_text(text);
        }
        if update.dirty.contains(DirtySections::FILE_DRAWER)
            && self.ui_model.state().artifact_drawer.open
        {
            self.sync_artifacts_from_sources();
            self.set_active_view(ActiveView::ArtifactsOverlay);
        }
        if let Some(banner) = self.ui_model.state().status_banner.clone() {
            self.set_status_message(banner.clone());
            if self.active_view == ActiveView::OnboardingOverlay {
                self.onboarding_overlay.status_note = Some(banner);
            }
        }

        let mut actions = Vec::new();
        for eff in update.effects {
            match eff {
                UiEffect::RpcCall {
                    id, method, params, ..
                } => {
                    actions.push(TuiAction::ModelRpc { id, method, params });
                }
                UiEffect::SubscribeEvents {
                    scope, after_seq, ..
                } => {
                    actions.push(TuiAction::SubscribeEvents { scope, after_seq });
                }
                UiEffect::UnsubscribeEvents { scope, .. } => {
                    actions.push(TuiAction::UnsubscribeEvents { scope });
                }
                UiEffect::CopyToClipboard { text } => {
                    actions.push(TuiAction::CopyText {
                        text,
                        label: "clipboard".to_owned(),
                    });
                }
                UiEffect::RequestFilePreview { .. } => {
                    self.sync_artifacts_from_sources();
                    self.set_active_view(ActiveView::ArtifactsOverlay);
                }
                _ => {}
            }
        }
        actions
    }

    /// Transition `active_view` to `next`, always clearing sensitive onboarding inputs
    /// whenever leaving [`ActiveView::OnboardingOverlay`] (`[D59]`).
    pub fn set_active_view(&mut self, next: ActiveView) {
        if self.active_view == ActiveView::OnboardingOverlay
            && next != ActiveView::OnboardingOverlay
        {
            self.onboarding_overlay.clear_sensitive();
        }
        self.active_view = next;
    }

    /// Close [`ActiveView::OnboardingOverlay`] back to [`ActiveView::Transcript`], always
    /// zeroing and clearing any sensitive onboarding credentials (`[D59]`).
    fn close_onboarding_overlay(&mut self) {
        self.onboarding_overlay.clear_sensitive();
        self.active_view = ActiveView::Transcript;
    }

    /// Resolve the active onboarding tab from `onboarding_overlay.section` and `onboarding.stage`.
    #[must_use]
    pub fn effective_onboarding_section(&self, onboarding: &OnboardingView) -> OnboardingSection {
        match self.onboarding_overlay.section {
            OnboardingSection::Auto => match onboarding.stage {
                OnboardingStage::Stage0ConnectionHealth => OnboardingSection::Stage0Health,
                OnboardingStage::Stage1ProviderSetup => OnboardingSection::Stage1Provider,
                OnboardingStage::Stage2FirstWorkspace => OnboardingSection::Stage2Project,
                OnboardingStage::Stage3PairAndLaunch => OnboardingSection::Stage3Pairing,
            },
            explicit => explicit,
        }
    }

    fn sync_onboarding_default_focus(&mut self) {
        let onboarding = self.ui_model.onboarding_view();
        match self.effective_onboarding_section(&onboarding) {
            OnboardingSection::Stage1Provider => {
                self.onboarding_overlay.focus = OnboardingFocusField::ApiKeyInput;
            }
            OnboardingSection::Stage2Project => {
                self.onboarding_overlay.focus = OnboardingFocusField::ProjectSlugInput;
            }
            OnboardingSection::Stage0Health
            | OnboardingSection::Stage3Pairing
            | OnboardingSection::Auto => {
                self.onboarding_overlay.focus = OnboardingFocusField::LaunchCosButton;
            }
        }
    }

    /// Enter IUI keyboard focus mode (or advance to the next focusable widget if already active).
    pub fn enter_or_cycle_iui_focus(&mut self) {
        let controls = collect_focusable_controls(
            &self.ui_model.iui_view(),
            &self.iui_focus.collapsible_overrides,
        );
        if controls.is_empty() {
            self.iui_focus.exit();
            self.set_status_message("No interactive UI controls in transcript");
            return;
        }
        if !self.iui_focus.active {
            self.iui_focus.active = true;
            self.iui_focus.selected_index = 0;
        } else {
            self.iui_focus.selected_index = (self.iui_focus.selected_index + 1) % controls.len();
        }
        self.iui_focus.editing_input = false;
        self.iui_focus.input_buffer.clear();
        let ctrl = &controls[self.iui_focus.selected_index];
        self.iui_focus.focused_block_id = Some(ctrl.block_id.clone());
        self.iui_focus.focused_node_id = Some(ctrl.node_id.clone());
    }

    /// Returns `(focused_index_1based, total_controls)` while IUI keyboard focus is active.
    #[must_use]
    pub fn iui_focus_progress(&self) -> Option<(usize, usize)> {
        if !self.iui_focus.active {
            return None;
        }
        let controls = collect_focusable_controls(
            &self.ui_model.iui_view(),
            &self.iui_focus.collapsible_overrides,
        );
        if controls.is_empty() {
            return None;
        }
        let idx = self.iui_focus.selected_index.min(controls.len() - 1);
        Some((idx + 1, controls.len()))
    }

    fn handle_iui_focus_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        let controls = collect_focusable_controls(
            &self.ui_model.iui_view(),
            &self.iui_focus.collapsible_overrides,
        );
        if controls.is_empty() {
            self.iui_focus.exit();
            return Vec::new();
        }

        let current_idx = self
            .iui_focus
            .focused_block_id
            .as_deref()
            .zip(self.iui_focus.focused_node_id.as_deref())
            .and_then(|(bid, nid)| {
                controls
                    .iter()
                    .position(|c| c.block_id == bid && c.node_id == nid)
            })
            .unwrap_or_else(|| self.iui_focus.selected_index.min(controls.len() - 1));
        self.iui_focus.selected_index = current_idx;
        let focused = controls[current_idx].clone();
        self.iui_focus.focused_block_id = Some(focused.block_id.clone());
        self.iui_focus.focused_node_id = Some(focused.node_id.clone());

        if self.iui_focus.editing_input {
            return match key.code {
                KeyCode::Esc => {
                    self.iui_focus.editing_input = false;
                    self.iui_focus.input_buffer.clear();
                    Vec::new()
                }
                KeyCode::Enter => {
                    let val = std::mem::take(&mut self.iui_focus.input_buffer);
                    self.iui_focus.editing_input = false;
                    if let Some(handler) = focused
                        .on_submit
                        .as_ref()
                        .or(focused.on_change.as_ref())
                        .cloned()
                    {
                        self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                            block_id: focused.block_id,
                            handler_name: handler,
                            arg: Some(Value::String(val)),
                        })
                    } else if let Some(slot) = focused.resolved_state_key().map(str::to_owned) {
                        self.dispatch_ui_intent(UiIntent::IuiSetState {
                            block_id: focused.block_id,
                            key: slot,
                            value: Value::String(val),
                        })
                    } else {
                        Vec::new()
                    }
                }
                KeyCode::Backspace => {
                    self.iui_focus.input_buffer.pop();
                    let val = self.iui_focus.input_buffer.clone();
                    if let Some(handler) = focused.on_change {
                        self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                            block_id: focused.block_id,
                            handler_name: handler,
                            arg: Some(Value::String(val)),
                        })
                    } else {
                        Vec::new()
                    }
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    self.iui_focus.input_buffer.push(c);
                    let val = self.iui_focus.input_buffer.clone();
                    if let Some(handler) = focused.on_change {
                        self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                            block_id: focused.block_id,
                            handler_name: handler,
                            arg: Some(Value::String(val)),
                        })
                    } else {
                        Vec::new()
                    }
                }
                _ => Vec::new(),
            };
        }

        match key.code {
            // Esc cleanly exits IUI focus WITHOUT canceling an active turn!
            KeyCode::Esc => {
                self.iui_focus.exit();
                Vec::new()
            }
            KeyCode::Tab => {
                let next = (current_idx + 1) % controls.len();
                self.iui_focus.selected_index = next;
                self.iui_focus.focused_block_id = Some(controls[next].block_id.clone());
                self.iui_focus.focused_node_id = Some(controls[next].node_id.clone());
                Vec::new()
            }
            KeyCode::BackTab => {
                let prev = if current_idx == 0 {
                    controls.len() - 1
                } else {
                    current_idx - 1
                };
                self.iui_focus.selected_index = prev;
                self.iui_focus.focused_block_id = Some(controls[prev].block_id.clone());
                self.iui_focus.focused_node_id = Some(controls[prev].node_id.clone());
                Vec::new()
            }
            KeyCode::PageUp => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_add(10);
                Vec::new()
            }
            KeyCode::PageDown => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_sub(10);
                Vec::new()
            }
            KeyCode::Up if ctrl => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_add(1);
                Vec::new()
            }
            KeyCode::Down if ctrl => {
                self.transcript_scroll_from_bottom =
                    self.transcript_scroll_from_bottom.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Enter | KeyCode::Char(' ') => self.activate_focused_iui_control(focused),
            KeyCode::Left => self.adjust_focused_iui_control(focused, -1),
            KeyCode::Right => self.adjust_focused_iui_control(focused, 1),
            _ => Vec::new(),
        }
    }

    fn activate_focused_iui_control(&mut self, control: FocusableIuiControl) -> Vec<TuiAction> {
        match control.kind {
            TuiPrimitiveKind::Button => {
                if let Some(handler) = control.on_click {
                    self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: None,
                    })
                } else if let Some(uri) = control.file_uri {
                    self.open_iui_file_chip(control.file_path.as_deref(), Some(uri.as_str()));
                    Vec::new()
                } else {
                    Vec::new()
                }
            }
            TuiPrimitiveKind::Toggle | TuiPrimitiveKind::Checkbox => {
                let next = !control.checked;
                if let Some(handler) = control
                    .on_change
                    .as_ref()
                    .or(control.on_click.as_ref())
                    .cloned()
                {
                    self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: Some(Value::Bool(next)),
                    })
                } else if let Some(slot) = control.resolved_state_key().map(str::to_owned) {
                    self.dispatch_ui_intent(UiIntent::IuiSetState {
                        block_id: control.block_id,
                        key: slot,
                        value: Value::Bool(next),
                    })
                } else {
                    Vec::new()
                }
            }
            TuiPrimitiveKind::Tabs | TuiPrimitiveKind::Select => {
                self.adjust_focused_iui_control(control, 1)
            }
            TuiPrimitiveKind::Collapsible => {
                let key = collapsible_key(&control.block_id, &control.node_id);
                let next = !control.checked;
                self.iui_focus.collapsible_overrides.insert(key, next);
                if let Some(handler) = control.on_click.or(control.on_change) {
                    self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: Some(Value::Bool(next)),
                    })
                } else {
                    Vec::new()
                }
            }
            TuiPrimitiveKind::Input => {
                self.iui_focus.editing_input = true;
                self.iui_focus.input_buffer = control.input_value;
                Vec::new()
            }
            TuiPrimitiveKind::FileChip => {
                let mut actions = Vec::new();
                if let Some(handler) = control.on_click {
                    actions.extend(self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: None,
                    }));
                }
                self.open_iui_file_chip(control.file_path.as_deref(), control.file_uri.as_deref());
                actions
            }
            _ => Vec::new(),
        }
    }

    fn adjust_focused_iui_control(
        &mut self,
        control: FocusableIuiControl,
        delta: i32,
    ) -> Vec<TuiAction> {
        match control.kind {
            TuiPrimitiveKind::Slider => {
                let next = (control.slider_value + f64::from(delta) * control.slider_step)
                    .clamp(control.slider_min, control.slider_max);
                let json_val = json!(next);
                if let Some(handler) = control.on_change.clone() {
                    self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: Some(json_val),
                    })
                } else if let Some(slot) = control.resolved_state_key().map(str::to_owned) {
                    self.dispatch_ui_intent(UiIntent::IuiSetState {
                        block_id: control.block_id,
                        key: slot,
                        value: json_val,
                    })
                } else {
                    Vec::new()
                }
            }
            TuiPrimitiveKind::Select | TuiPrimitiveKind::Tabs => {
                if control.options.is_empty() {
                    return Vec::new();
                }
                let len = control.options.len();
                let next_idx = if delta >= 0 {
                    (control.selected_index + 1) % len
                } else if control.selected_index == 0 {
                    len - 1
                } else {
                    control.selected_index - 1
                };
                let next_val = Value::String(control.options[next_idx].clone());
                if let Some(handler) = control
                    .on_change
                    .as_ref()
                    .or(control.on_click.as_ref())
                    .cloned()
                {
                    self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: Some(next_val),
                    })
                } else if let Some(slot) = control.resolved_state_key().map(str::to_owned) {
                    self.dispatch_ui_intent(UiIntent::IuiSetState {
                        block_id: control.block_id,
                        key: slot,
                        value: next_val,
                    })
                } else {
                    Vec::new()
                }
            }
            TuiPrimitiveKind::Toggle | TuiPrimitiveKind::Checkbox => {
                let next = delta > 0;
                if next == control.checked {
                    return Vec::new();
                }
                if let Some(handler) = control
                    .on_change
                    .as_ref()
                    .or(control.on_click.as_ref())
                    .cloned()
                {
                    self.dispatch_ui_intent(UiIntent::IuiDispatchEvent {
                        block_id: control.block_id,
                        handler_name: handler,
                        arg: Some(Value::Bool(next)),
                    })
                } else if let Some(slot) = control.resolved_state_key().map(str::to_owned) {
                    self.dispatch_ui_intent(UiIntent::IuiSetState {
                        block_id: control.block_id,
                        key: slot,
                        value: Value::Bool(next),
                    })
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn open_iui_file_chip(&mut self, path: Option<&str>, uri: Option<&str>) {
        let validated_uri = match uri {
            Some(raw_uri) => match parse_epsilon_uri(raw_uri) {
                Ok(_) => Some(raw_uri),
                Err(reason) => {
                    self.set_status_message(format!("Rejected unsafe file chip URI: {reason}"));
                    return;
                }
            },
            None => None,
        };
        let validated_path = match path {
            Some(raw_path) => match validate_artifact_rel_path(raw_path) {
                Ok(clean) => Some(clean),
                Err(reason) => {
                    self.set_status_message(format!("Rejected unsafe file chip path: {reason}"));
                    return;
                }
            },
            None => None,
        };
        if validated_uri.is_none() && validated_path.is_none() {
            self.set_status_message("Rejected file chip: missing path and URI");
            return;
        }

        self.sync_artifacts_from_sources();
        if let Some(target) = validated_uri.or(validated_path.as_deref())
            && let Some(pos) = self.artifacts_overlay.items.iter().position(|item| {
                item.uri == target
                    || item.filename == target
                    || item.title == target
                    || item.rel_path.as_deref() == Some(target)
            })
        {
            self.artifacts_overlay.selected = pos;
        } else if let Some(target_path) = validated_path {
            let next_idx = self.artifacts_overlay.items.len() + 1;
            let filename = target_path
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&target_path)
                .to_owned();
            let resolved_uri = validated_uri
                .map(str::to_owned)
                .unwrap_or_else(|| format!("epsilon://workspace/local/{target_path}"));
            self.artifacts_overlay.items.push(TuiArtifactItem {
                index: next_idx,
                uri: resolved_uri,
                title: filename.clone(),
                filename,
                rel_path: Some(target_path),
                media_type: "text/plain".to_owned(),
                size_bytes: None,
                line_start: None,
                line_end: None,
                is_snapshot: false,
                short_sha: None,
                card_id: None,
                node_label: None,
                provenance_badge: "local · live".to_owned(),
                preview_text: None,
                read_only_cache_path: None,
            });
            self.artifacts_overlay.selected = self.artifacts_overlay.items.len() - 1;
        }
        self.iui_focus.exit();
        self.set_active_view(ActiveView::ArtifactsOverlay);
    }

    fn handle_onboarding_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let onboarding = self.ui_model.onboarding_view();
        let section = self.effective_onboarding_section(&onboarding);
        let typing = self.onboarding_overlay.is_text_input_focused()
            && matches!(
                section,
                OnboardingSection::Stage1Provider | OnboardingSection::Stage2Project
            );

        // Esc always closes the onboarding overlay cleanly and clears any buffered API key.
        if key.code == KeyCode::Esc {
            self.close_onboarding_overlay();
            return Vec::new();
        }

        // Direct stage jumps via F1–F4 (always) or 1–4 (when not typing in a text field).
        match key.code {
            KeyCode::F(1) => {
                self.onboarding_overlay.section = OnboardingSection::Stage0Health;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::F(2) => {
                self.onboarding_overlay.section = OnboardingSection::Stage1Provider;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::F(3) => {
                self.onboarding_overlay.section = OnboardingSection::Stage2Project;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::F(4) => {
                self.onboarding_overlay.section = OnboardingSection::Stage3Pairing;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::Char('1') if !typing && !ctrl && !alt => {
                self.onboarding_overlay.section = OnboardingSection::Stage0Health;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::Char('2') if !typing && !ctrl && !alt => {
                self.onboarding_overlay.section = OnboardingSection::Stage1Provider;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::Char('3') if !typing && !ctrl && !alt => {
                self.onboarding_overlay.section = OnboardingSection::Stage2Project;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            KeyCode::Char('4') if !typing && !ctrl && !alt => {
                self.onboarding_overlay.section = OnboardingSection::Stage3Pairing;
                self.sync_onboarding_default_focus();
                return Vec::new();
            }
            _ => {}
        }

        match section {
            OnboardingSection::Stage0Health => match key.code {
                KeyCode::Char('r') | KeyCode::Enter => {
                    self.onboarding_overlay.status_note =
                        Some("Checking daemon readiness...".to_owned());
                    let mut actions = self.dispatch_ui_intent(UiIntent::ReloadDaemonConfig);
                    actions.push(TuiAction::FetchDaemonInfo);
                    actions
                }
                KeyCode::Char('d') => {
                    self.close_onboarding_overlay();
                    self.dispatch_ui_intent(UiIntent::DismissOnboarding)
                }
                _ => Vec::new(),
            },
            OnboardingSection::Stage1Provider => self.handle_onboarding_stage1_key(key),
            OnboardingSection::Stage2Project => self.handle_onboarding_stage2_key(key),
            OnboardingSection::Stage3Pairing | OnboardingSection::Auto => {
                self.handle_onboarding_stage3_key(key, &onboarding)
            }
        }
    }

    fn handle_onboarding_stage1_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        const FIELDS: [OnboardingFocusField; 5] = [
            OnboardingFocusField::ProviderToggle,
            OnboardingFocusField::ApiKeyInput,
            OnboardingFocusField::DefaultModelInput,
            OnboardingFocusField::SaveVerifyButton,
            OnboardingFocusField::ReloadConfigButton,
        ];
        let idx = FIELDS
            .iter()
            .position(|f| *f == self.onboarding_overlay.focus)
            .unwrap_or(1);

        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                self.onboarding_overlay.focus = FIELDS[(idx + 1) % FIELDS.len()];
                Vec::new()
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.onboarding_overlay.focus = FIELDS[(idx + FIELDS.len() - 1) % FIELDS.len()];
                Vec::new()
            }
            _ => match self.onboarding_overlay.focus {
                OnboardingFocusField::ProviderToggle => match key.code {
                    KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right | KeyCode::Enter => {
                        self.onboarding_overlay.provider = match self.onboarding_overlay.provider {
                            OnboardingProviderChoice::Gemini => OnboardingProviderChoice::OpenAi,
                            OnboardingProviderChoice::OpenAi => OnboardingProviderChoice::Gemini,
                        };
                        Vec::new()
                    }
                    KeyCode::Char('r') if !ctrl && !alt => {
                        self.onboarding_overlay.status_note =
                            Some("Reloading daemon config...".to_owned());
                        self.dispatch_ui_intent(UiIntent::ReloadDaemonConfig)
                    }
                    KeyCode::Char('d') if !ctrl && !alt => {
                        self.close_onboarding_overlay();
                        self.dispatch_ui_intent(UiIntent::DismissOnboarding)
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::ApiKeyInput => match key.code {
                    KeyCode::Backspace => {
                        self.onboarding_overlay.pop_api_key_char();
                        Vec::new()
                    }
                    KeyCode::Enter => self.submit_onboarding_provider_keys(),
                    KeyCode::Char(c) if !ctrl && !alt => {
                        self.onboarding_overlay.push_api_key_char(c);
                        Vec::new()
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::DefaultModelInput => match key.code {
                    KeyCode::Backspace => {
                        self.onboarding_overlay.default_model_input.pop();
                        Vec::new()
                    }
                    KeyCode::Enter => self.submit_onboarding_provider_keys(),
                    KeyCode::Char(c) if !ctrl && !alt => {
                        self.onboarding_overlay.default_model_input.push(c);
                        Vec::new()
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::SaveVerifyButton => match key.code {
                    KeyCode::Enter | KeyCode::Char(' ') => self.submit_onboarding_provider_keys(),
                    KeyCode::Char('r') if !ctrl && !alt => {
                        self.onboarding_overlay.status_note =
                            Some("Reloading daemon config...".to_owned());
                        self.dispatch_ui_intent(UiIntent::ReloadDaemonConfig)
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::ReloadConfigButton => match key.code {
                    KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Char('r') if !ctrl && !alt => {
                        self.onboarding_overlay.status_note =
                            Some("Reloading daemon config...".to_owned());
                        self.dispatch_ui_intent(UiIntent::ReloadDaemonConfig)
                    }
                    KeyCode::Char('d') if !ctrl && !alt => {
                        self.close_onboarding_overlay();
                        self.dispatch_ui_intent(UiIntent::DismissOnboarding)
                    }
                    _ => Vec::new(),
                },
                _ => {
                    self.onboarding_overlay.focus = OnboardingFocusField::ApiKeyInput;
                    Vec::new()
                }
            },
        }
    }

    fn submit_onboarding_provider_keys(&mut self) -> Vec<TuiAction> {
        let trimmed_key = self.onboarding_overlay.take_api_key();
        let model = self
            .onboarding_overlay
            .default_model_input
            .trim()
            .to_owned();
        let default_model = if model.is_empty() { None } else { Some(model) };

        let (gemini_api_key, openai_api_key) = if trimmed_key.is_empty() {
            (None, None)
        } else {
            match self.onboarding_overlay.provider {
                OnboardingProviderChoice::Gemini => (Some(trimmed_key), None),
                OnboardingProviderChoice::OpenAi => (None, Some(trimmed_key)),
            }
        };

        self.onboarding_overlay.status_note =
            Some("Saving & verifying provider credentials...".to_owned());
        self.dispatch_ui_intent(UiIntent::ConfigureProviderKeys {
            gemini_api_key,
            openai_api_key,
            default_model,
        })
    }

    fn handle_onboarding_stage2_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        const FIELDS: [OnboardingFocusField; 5] = [
            OnboardingFocusField::ProjectSlugInput,
            OnboardingFocusField::ProjectPathInput,
            OnboardingFocusField::ProjectTitleInput,
            OnboardingFocusField::RegisterProjectButton,
            OnboardingFocusField::LaunchCosButton,
        ];
        let idx = FIELDS
            .iter()
            .position(|f| *f == self.onboarding_overlay.focus)
            .unwrap_or(0);

        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                self.onboarding_overlay.focus = FIELDS[(idx + 1) % FIELDS.len()];
                Vec::new()
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.onboarding_overlay.focus = FIELDS[(idx + FIELDS.len() - 1) % FIELDS.len()];
                Vec::new()
            }
            _ => match self.onboarding_overlay.focus {
                OnboardingFocusField::ProjectSlugInput => match key.code {
                    KeyCode::Backspace => {
                        self.onboarding_overlay.project_slug_input.pop();
                        Vec::new()
                    }
                    KeyCode::Enter => {
                        self.onboarding_overlay.focus = OnboardingFocusField::ProjectPathInput;
                        Vec::new()
                    }
                    KeyCode::Char(c) if !ctrl && !alt => {
                        self.onboarding_overlay.project_slug_input.push(c);
                        Vec::new()
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::ProjectPathInput => match key.code {
                    KeyCode::Backspace => {
                        self.onboarding_overlay.project_path_input.pop();
                        Vec::new()
                    }
                    KeyCode::Enter => self.submit_onboarding_register_project(),
                    KeyCode::Char(c) if !ctrl && !alt => {
                        self.onboarding_overlay.project_path_input.push(c);
                        Vec::new()
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::ProjectTitleInput => match key.code {
                    KeyCode::Backspace => {
                        self.onboarding_overlay.project_title_input.pop();
                        Vec::new()
                    }
                    KeyCode::Enter => self.submit_onboarding_register_project(),
                    KeyCode::Char(c) if !ctrl && !alt => {
                        self.onboarding_overlay.project_title_input.push(c);
                        Vec::new()
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::RegisterProjectButton => match key.code {
                    KeyCode::Enter | KeyCode::Char(' ') => {
                        self.submit_onboarding_register_project()
                    }
                    _ => Vec::new(),
                },
                OnboardingFocusField::LaunchCosButton => match key.code {
                    KeyCode::Enter | KeyCode::Char(' ') => {
                        self.close_onboarding_overlay();
                        self.set_status_message("Launching Chief of Staff...");
                        self.dispatch_ui_intent(UiIntent::LaunchChiefOfStaff {
                            initial_prompt: None,
                        })
                    }
                    KeyCode::Char('d') if !ctrl && !alt => {
                        self.close_onboarding_overlay();
                        self.dispatch_ui_intent(UiIntent::DismissOnboarding)
                    }
                    _ => Vec::new(),
                },
                _ => {
                    self.onboarding_overlay.focus = OnboardingFocusField::ProjectSlugInput;
                    Vec::new()
                }
            },
        }
    }

    fn submit_onboarding_register_project(&mut self) -> Vec<TuiAction> {
        let slug = self.onboarding_overlay.project_slug_input.trim().to_owned();
        let repo_path = self.onboarding_overlay.project_path_input.trim().to_owned();
        let title_raw = self
            .onboarding_overlay
            .project_title_input
            .trim()
            .to_owned();
        let title = if title_raw.is_empty() {
            None
        } else {
            Some(title_raw)
        };
        self.onboarding_overlay.status_note = Some(format!("Registering project '{slug}'..."));
        self.dispatch_ui_intent(UiIntent::RegisterFirstProject {
            slug,
            repo_path,
            title,
        })
    }

    fn handle_onboarding_stage3_key(
        &mut self,
        key: KeyEvent,
        onboarding: &OnboardingView,
    ) -> Vec<TuiAction> {
        match key.code {
            KeyCode::Char('r') | KeyCode::Enter => {
                self.onboarding_overlay.status_note =
                    Some("Generating ephemeral v3 pairing QR...".to_owned());
                self.dispatch_ui_intent(UiIntent::StartMobilePairingV3 {
                    label: None,
                    include_qr_svg: false,
                    include_qr_utf8: true,
                })
            }
            KeyCode::Char('p') => {
                if let Some(sid) = onboarding.pairing.session_id.clone() {
                    self.onboarding_overlay.status_note =
                        Some("Polling pairing status...".to_owned());
                    self.dispatch_ui_intent(UiIntent::PollMobilePairingV3 { session_id: sid })
                } else {
                    Vec::new()
                }
            }
            KeyCode::Char('c') => {
                let sid = onboarding.pairing.session_id.clone().unwrap_or_default();
                self.onboarding_overlay.status_note = Some("Cancelled pairing session.".to_owned());
                self.dispatch_ui_intent(UiIntent::CancelMobilePairingV3 { session_id: sid })
            }
            KeyCode::Char('l') => {
                self.close_onboarding_overlay();
                self.set_status_message("Launching Chief of Staff...");
                self.dispatch_ui_intent(UiIntent::LaunchChiefOfStaff {
                    initial_prompt: None,
                })
            }
            KeyCode::Char('d') => {
                self.close_onboarding_overlay();
                self.dispatch_ui_intent(UiIntent::DismissOnboarding)
            }
            _ => Vec::new(),
        }
    }
}

/// Parse a user-supplied thinking level string strictly, delegating to `epsilon_ui_model`.
pub fn parse_thinking_level(raw: &str) -> Option<ThinkingLevel> {
    epsilon_ui_model::parse_thinking_level(raw).or_else(|| {
        raw.trim()
            .eq_ignore_ascii_case("none")
            .then_some(ThinkingLevel::Off)
    })
}

/// Canonical display label for a [`MemberState`].
pub const fn member_state_label(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "working",
        MemberState::Waiting => "waiting",
        MemberState::Stopped => "stopped",
        MemberState::Killed => "killed",
    }
}

/// Canonical display label for a [`SessionState`].
pub const fn session_state_label(state: SessionState) -> &'static str {
    match state {
        SessionState::Idle => "idle",
        SessionState::Streaming => "streaming",
        SessionState::RunningTool => "tool",
        SessionState::Compacting => "compacting",
        SessionState::Waiting => "waiting",
    }
}

fn expand_prompt_template(body: &str, args: &str) -> String {
    if body.contains("$ARGUMENTS") {
        body.replace("$ARGUMENTS", args)
    } else if args.is_empty() {
        body.to_owned()
    } else {
        format!("{body}\n\n{args}")
    }
}

fn parse_bash_args(arguments: &Value) -> (String, Option<String>) {
    if let Ok(parsed) = serde_json::from_value::<BashArgs>(arguments.clone()) {
        return (parsed.command, parsed.cwd);
    }
    let cmd = arguments
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("(bash)")
        .to_owned();
    let cwd = arguments
        .get("cwd")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (cmd, cwd)
}

fn parse_view_image_path(arguments: &Value) -> Option<String> {
    if let Ok(parsed) = serde_json::from_value::<ViewImageArgs>(arguments.clone()) {
        return Some(parsed.path);
    }
    arguments
        .get("path")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn project_active_branch(
    entries: &[SessionEntry],
    head_id: Option<&EntryId>,
) -> Option<Vec<SessionEntry>> {
    let Some(head) = head_id else {
        return Some(entries.to_vec());
    };
    let by_id: BTreeMap<&EntryId, &SessionEntry> =
        entries.iter().map(|entry| (&entry.id, entry)).collect();
    if !by_id.contains_key(head) {
        return None;
    }

    let mut chain: Vec<SessionEntry> = Vec::new();
    let mut visited: BTreeSet<&EntryId> = BTreeSet::new();
    let mut cursor = Some(head);
    while let Some(id) = cursor {
        if !visited.insert(id) {
            break;
        }
        if let Some(entry) = by_id.get(id) {
            chain.push((*entry).clone());
            cursor = entry.parent_id.as_ref();
        } else {
            break;
        }
    }
    chain.reverse();
    Some(chain)
}

fn to_model_connection_status(status: &ConnectionStatus) -> ModelConnectionStatus {
    match status {
        ConnectionStatus::Connected { .. } => ModelConnectionStatus::Connected,
        ConnectionStatus::Reconnecting { attempt, .. } => {
            ModelConnectionStatus::Reconnecting { attempt: *attempt }
        }
        ConnectionStatus::Disconnected { reason, .. } => ModelConnectionStatus::Disconnected {
            reason: reason.clone().unwrap_or_default(),
        },
    }
}

fn session_summary_to_web(s: &SessionSummary) -> WebSessionSummary {
    let project_key = if s.meta.project_key.trim().is_empty() {
        None
    } else {
        Some(s.meta.project_key.clone())
    };
    WebSessionSummary {
        session_id: s.meta.session_id.clone(),
        title: s.meta.title.clone(),
        workspace_path: s.meta.workspace_path.clone(),
        state: s.state,
        model: Some(s.meta.model.clone()),
        swarm_id: s.meta.swarm_id.clone(),
        agent_name: s.meta.agent_name.clone(),
        project_key,
        host_peer: None,
    }
}

fn push_project_group_nav_rows(
    out: &mut Vec<ProjectTreeNavRow>,
    project: &SidebarProjectGroup,
    filter_mode: SidebarFilterMode,
    active_sid: Option<&SessionId>,
) {
    out.push(ProjectTreeNavRow::ProjectHeader {
        slug: project.slug.clone(),
        name: project.name.clone(),
        active_agent_count: project.active_agent_count,
        total_agent_count: project.total_agent_count,
        active_swarm_count: project.active_swarm_count,
        idle_swarm_count: project.idle_swarm_count,
        is_idle: project.is_idle,
        is_remote_only: project.is_remote_only,
        host_label: project.host_label.clone(),
        collapsed: project.collapsed,
        cos_enabled: project.cos_enabled,
        cos_session_id: project.cos_session_id.clone(),
        boundary: project.boundary,
        pinned_node_label: project.pinned_node_label.clone(),
        pinned_node_online: project.pinned_node_online,
        inbox_badge_count: project.inbox_badge_count,
    });
    if project.collapsed {
        return;
    }

    let show_idle_toggle =
        !project.idle_swarms.is_empty() && filter_mode == SidebarFilterMode::Active;
    let expand_idle_swarms = !project.idle_swarms.is_empty()
        && (project.show_idle_swarms || filter_mode == SidebarFilterMode::All);

    // Build ordered project child entries so branch connectors (`├─ `, `└─ `, `│  `, `   `)
    // never dangle across swarms, idle-swarm toggles, and direct sessions.
    enum ProjectChild<'a> {
        Swarm(&'a SidebarSwarmNode),
        IdleSwarmsToggle,
        Session(&'a WebSessionSummary),
    }

    let mut children: Vec<ProjectChild<'_>> = Vec::new();
    for sw in &project.active_swarms {
        children.push(ProjectChild::Swarm(sw));
    }
    if show_idle_toggle {
        children.push(ProjectChild::IdleSwarmsToggle);
    }
    if expand_idle_swarms {
        for sw in &project.idle_swarms {
            children.push(ProjectChild::Swarm(sw));
        }
    }
    for session in &project.sessions {
        children.push(ProjectChild::Session(session));
    }

    let total = children.len();
    for (idx, child) in children.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let connector = if is_last { "└─ " } else { "├─ " };
        let continuation = if is_last { "   " } else { "│  " };
        match child {
            ProjectChild::Swarm(sw) => {
                push_swarm_node_nav_rows(out, sw, connector, continuation);
            }
            ProjectChild::IdleSwarmsToggle => {
                out.push(ProjectTreeNavRow::ProjectIdleSwarmsToggle {
                    slug: project.slug.clone(),
                    count: project.idle_swarms.len(),
                    expanded: project.show_idle_swarms,
                    connector,
                });
            }
            ProjectChild::Session(session) => {
                out.push(ProjectTreeNavRow::DirectSession {
                    is_active_session: active_sid == Some(&session.session_id),
                    session: session.clone(),
                    connector,
                });
            }
        }
    }
}

fn push_swarm_node_nav_rows(
    out: &mut Vec<ProjectTreeNavRow>,
    sw: &SidebarSwarmNode,
    connector: &'static str,
    child_continuation: &'static str,
) {
    let has_killed_member = sw
        .visible_rows
        .iter()
        .any(|r| r.state == MemberState::Killed);
    out.push(ProjectTreeNavRow::SwarmHeader {
        swarm_id: sw.swarm_id.clone(),
        host_peer: sw.host_peer.clone(),
        host_label: sw.host_label.clone(),
        title: sw.title.clone(),
        active_member_count: sw.active_member_count,
        total_member_count: sw.total_member_count,
        working_count: sw.working_count,
        waiting_count: sw.waiting_count,
        retired_count: sw.retired_count,
        is_active: sw.is_active,
        unread_mentions: sw.unread_mentions,
        collapsed: sw.collapsed,
        show_retired_workers: sw.show_retired_workers,
        connector,
        has_killed_member,
    });
    if sw.collapsed {
        return;
    }

    let has_retired_tail = sw.hidden_retired_count > 0;
    let mut current_root_continuation = "   ";

    for (idx, row) in sw.visible_rows.iter().enumerate() {
        let rail_prefix = if row.depth == 0 {
            let has_following_root = sw.visible_rows[(idx + 1)..]
                .iter()
                .any(|later| later.depth == 0);
            let has_following_sibling = has_following_root || has_retired_tail;
            let root_connector = if has_following_sibling {
                "├─ "
            } else {
                "└─ "
            };
            current_root_continuation = if has_following_sibling {
                "│  "
            } else {
                "   "
            };
            format!("{child_continuation}{root_connector}")
        } else {
            format!(
                "{child_continuation}{current_root_continuation}{}",
                row.prefix
            )
        };
        out.push(ProjectTreeNavRow::SwarmAgent {
            swarm_id: sw.swarm_id.clone(),
            host_peer: sw.host_peer.clone(),
            row: row.clone(),
            rail_prefix,
        });
    }

    if has_retired_tail {
        out.push(ProjectTreeNavRow::RetiredWorkersToggle {
            swarm_id: sw.swarm_id.clone(),
            host_peer: sw.host_peer.clone(),
            hidden_count: sw.hidden_retired_count,
            rail_prefix: format!("{child_continuation}└─ "),
        });
    }
}

fn tree_row_from_model(row: TreeNodeRow) -> TreeRow {
    let label = if row.label.is_empty() {
        format!("[{}]", row.kind_badge)
    } else {
        format!("[{}] {}", row.kind_badge, row.label)
    };
    TreeRow {
        entry_id: row.entry_id,
        depth: row.depth,
        prefix: row.prefix,
        is_active_head: row.is_head,
        is_on_active_branch: row.is_active_branch,
        is_branch_point: row.is_fork_point,
        label,
    }
}

/// Project canonical pre-order DFS rows from [`WebUiState::build_swarm_tree_rows_for`]
/// (`coordinator` pinned first -> active-first -> name ASC, cycle-safe) into TUI's collapsible
/// [`SwarmTreeRow`] list.
fn project_tui_swarm_tree_rows(
    canonical: &[epsilon_ui_model::SwarmTreeRow],
    collapsed_nodes: &BTreeSet<String>,
) -> Vec<SwarmTreeRow> {
    if canonical.is_empty() {
        return Vec::new();
    }
    let n = canonical.len();
    let mut child_counts = vec![0usize; n];
    let mut descendant_counts = vec![0usize; n];
    for i in 0..n {
        let base_depth = canonical[i].depth;
        for row in &canonical[(i + 1)..] {
            if row.depth <= base_depth {
                break;
            }
            descendant_counts[i] = descendant_counts[i].saturating_add(1);
            if row.depth == base_depth + 1 {
                child_counts[i] = child_counts[i].saturating_add(1);
            }
        }
    }

    let mut out = Vec::with_capacity(n);
    let mut skip_above_depth: Option<usize> = None;
    for (i, row) in canonical.iter().enumerate() {
        if let Some(min_depth) = skip_above_depth {
            if row.depth > min_depth {
                continue;
            }
            skip_above_depth = None;
        }
        let has_children = row.has_children || child_counts[i] > 0;
        let collapsed = row.is_collapsed || (has_children && collapsed_nodes.contains(&row.name));
        if collapsed {
            skip_above_depth = Some(row.depth);
        }
        out.push(SwarmTreeRow {
            name: row.name.clone(),
            depth: row.depth,
            prefix: row.prefix.clone(),
            has_children,
            collapsed,
            child_count: child_counts[i],
            descendant_count: row.total_descendant_count.max(descendant_counts[i]),
        });
    }
    out
}

/// Parse an optional `[on|off]` server-side tool toggle argument, flipping `current` when empty (`[D29]`).
pub fn parse_tool_toggle(raw: &str, current: bool) -> Option<bool> {
    epsilon_ui_model::parse_toggle_arg(raw, current).or_else(|| {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enabled" => Some(true),
            "disabled" => Some(false),
            _ => None,
        }
    })
}

fn count_agent_tree_nodes(roots: &[AgentTreeNode]) -> usize {
    roots
        .iter()
        .map(|node| 1 + count_agent_tree_nodes(&node.children))
        .sum()
}

fn lifecycle_to_disposition(state: epsilon_proto::AgentLifecycleState) -> AgentDisposition {
    match state {
        epsilon_proto::AgentLifecycleState::Working
        | epsilon_proto::AgentLifecycleState::Streaming
        | epsilon_proto::AgentLifecycleState::RunningTool
        | epsilon_proto::AgentLifecycleState::Compacting => AgentDisposition::Working,
        epsilon_proto::AgentLifecycleState::Waiting => AgentDisposition::Waiting {
            reason: WaitReason::ExternalEvent,
        },
        epsilon_proto::AgentLifecycleState::Idle => AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
        epsilon_proto::AgentLifecycleState::Stopped => AgentDisposition::Stopped {
            reason: "stopped".to_owned(),
        },
        epsilon_proto::AgentLifecycleState::Killed => AgentDisposition::Killed {
            reason: "killed".to_owned(),
        },
    }
}

fn synthesize_nodes_from_agent_tree_roots(
    roots: &[AgentTreeNode],
    parent_id: Option<&AgentId>,
    out: &mut BTreeMap<AgentId, AgentNode>,
) {
    for tree_node in roots {
        let rec = &tree_node.agent;
        let sanitized_id = if rec.kind == AgentKind::UserAgent {
            MESH_COS_SCOPE_ID.to_owned()
        } else {
            rec.agent_id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect()
        };
        let Ok(id) = AgentId::new(&sanitized_id) else {
            continue;
        };
        let slug = if rec.kind == AgentKind::UserAgent {
            "root".to_owned()
        } else if !rec.name.trim().is_empty() {
            rec.name.trim().to_owned()
        } else {
            sanitized_id.clone()
        };
        let label = if rec.kind == AgentKind::UserAgent {
            "Chief of Staff".to_owned()
        } else if !rec.name.trim().is_empty() {
            rec.name.clone()
        } else {
            rec.agent_id.clone()
        };
        let board = rec.swarm_id.as_ref().and_then(|sw| {
            ScopeId::new(sw.as_str())
                .ok()
                .map(|board_scope_id| BoardBinding {
                    board_scope_id,
                    handle: slug.clone(),
                    last_board_seq: 0,
                })
        });
        let node = AgentNode {
            id: id.clone(),
            slug,
            parent_id: parent_id.cloned(),
            session_id: rec.session_id.clone(),
            label,
            project: rec.project.clone(),
            privacy: PrivacyBoundary::Standard,
            replication: ReplicationScope::default(),
            single_voice: rec.kind == AgentKind::UserAgent,
            policy: ScopePolicy::default(),
            model: rec.model.clone(),
            workspace_mode: rec.workspace_mode.unwrap_or(WorkspaceMode::Inherit),
            workspace_path: rec.workspace_path.clone(),
            branch: rec.branch.clone(),
            direnv_mode: None,
            shared_cached_content: None,
            has_memory: rec.kind == AgentKind::UserAgent,
            boot_skills: Vec::new(),
            board,
            disposition: lifecycle_to_disposition(rec.state),
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            ephemeral: false,
            enabled: true,
            archived: false,
            archived_at_ms: None,
            provenance: None,
            pinned_node: rec.host_peer.clone(),
            lease_epoch: rec.epoch.unwrap_or(0),
            remote_dispatched: false,
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.created_at_ms,
        };
        out.insert(id.clone(), node);
        synthesize_nodes_from_agent_tree_roots(&tree_node.children, Some(&id), out);
    }
}

fn parse_workspace_mode_str(raw: &str) -> Option<WorkspaceMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Some(WorkspaceMode::None),
        "isolated" => Some(WorkspaceMode::Isolated),
        "inherit" => Some(WorkspaceMode::Inherit),
        "worktree" => Some(WorkspaceMode::Worktree),
        "fork" => Some(WorkspaceMode::Fork),
        _ => None,
    }
}

fn parse_tui_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("snooze duration must not be empty".to_owned());
    }
    let ms = if let Some(num) = s.strip_suffix("ms") {
        num.parse::<u64>().ok()
    } else if let Some(num) = s.strip_suffix('s') {
        num.parse::<u64>().ok().and_then(|v| v.checked_mul(1_000))
    } else if let Some(num) = s.strip_suffix('m') {
        num.parse::<u64>().ok().and_then(|v| v.checked_mul(60_000))
    } else if let Some(num) = s.strip_suffix('h') {
        num.parse::<u64>()
            .ok()
            .and_then(|v| v.checked_mul(3_600_000))
    } else if let Some(num) = s.strip_suffix('d') {
        num.parse::<u64>()
            .ok()
            .and_then(|v| v.checked_mul(86_400_000))
    } else {
        s.parse::<u64>().ok()
    };
    match ms {
        Some(v) if v > 0 => Ok(v),
        _ => Err(format!(
            "Invalid duration '{raw}' (use e.g. 30m, 1h, 4h, 1d, or off)"
        )),
    }
}

fn basename_from_rel_path(rel_path: &str) -> String {
    rel_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(rel_path)
        .to_owned()
}

fn anchor_lines(anchor: Option<&FileAnchor>) -> (Option<u32>, Option<u32>) {
    match anchor {
        Some(FileAnchor::LineRange {
            start_line,
            end_line,
            ..
        }) => (Some(*start_line), Some(*end_line)),
        _ => (None, None),
    }
}

struct ExtractedRefMeta {
    filename: Option<String>,
    rel_path: Option<String>,
    size_bytes: Option<u64>,
    is_snapshot: bool,
    short_sha: Option<String>,
    node_label: Option<String>,
    line_start: Option<u32>,
    line_end: Option<u32>,
    excerpt: Option<String>,
}

fn extract_ref_metadata(reference: &FilePresentationRef) -> ExtractedRefMeta {
    match reference {
        FilePresentationRef::Live(file) => {
            let (line_start, line_end) = anchor_lines(file.anchor.as_ref());
            let excerpt = file
                .snapshot_hint
                .as_ref()
                .and_then(|h| h.anchor_excerpt.clone());
            ExtractedRefMeta {
                filename: Some(basename_from_rel_path(&file.rel_path)),
                rel_path: validate_artifact_rel_path(&file.rel_path).ok(),
                size_bytes: None,
                is_snapshot: false,
                short_sha: None,
                node_label: file.node_label.clone(),
                line_start,
                line_end,
                excerpt,
            }
        }
        FilePresentationRef::Artifact(art) => ExtractedRefMeta {
            filename: Some(art.filename.clone()),
            rel_path: None,
            size_bytes: Some(art.size_bytes),
            is_snapshot: true,
            short_sha: Some(art.sha256.short_prefix().to_owned()),
            node_label: None,
            line_start: None,
            line_end: None,
            excerpt: None,
        },
        FilePresentationRef::Hybrid { live, snapshot } => {
            let (line_start, line_end) = anchor_lines(live.anchor.as_ref());
            let excerpt = live
                .snapshot_hint
                .as_ref()
                .and_then(|h| h.anchor_excerpt.clone());
            ExtractedRefMeta {
                filename: Some(snapshot.filename.clone()),
                rel_path: validate_artifact_rel_path(&live.rel_path).ok(),
                size_bytes: Some(snapshot.size_bytes),
                is_snapshot: true,
                short_sha: Some(snapshot.sha256.short_prefix().to_owned()),
                node_label: live.node_label.clone(),
                line_start,
                line_end,
                excerpt,
            }
        }
    }
}

fn artifact_item_from_uri(uri: &EpsilonUri, card: Option<&Card>) -> TuiArtifactItem {
    let canonical = uri.to_canonical_uri();
    match uri {
        EpsilonUri::Workspace {
            rel_path, anchor, ..
        } => {
            let (line_start, line_end) = anchor_lines(anchor.as_ref());
            let filename = basename_from_rel_path(rel_path);
            let provenance_badge = TuiArtifactItem::compute_provenance_badge(false, None, None);
            TuiArtifactItem {
                index: 0,
                title: filename.clone(),
                filename,
                uri: canonical,
                rel_path: validate_artifact_rel_path(rel_path).ok(),
                card_id: None,
                media_type: "text/plain".to_owned(),
                size_bytes: None,
                is_snapshot: false,
                short_sha: None,
                node_label: None,
                read_only_cache_path: None,
                preview_text: None,
                line_start,
                line_end,
                provenance_badge,
            }
        }
        EpsilonUri::Artifact {
            card_id,
            item_idx,
            anchor,
            ..
        } => {
            let (line_start, line_end) = anchor_lines(anchor.as_ref());
            if let Some(card) = card
                && let CardKind::Artifact {
                    title,
                    media_type,
                    path,
                    preview,
                    reference,
                    files,
                    ..
                } = &card.kind
            {
                if let Some(idx) = item_idx
                    && let Some(presented) = files.get(idx.saturating_sub(1) as usize)
                {
                    let meta = extract_ref_metadata(&presented.reference);
                    let filename = meta.filename.unwrap_or_else(|| presented.title.clone());
                    let ls = line_start.or(meta.line_start);
                    let le = line_end.or(meta.line_end);
                    let provenance_badge = TuiArtifactItem::compute_provenance_badge(
                        meta.is_snapshot,
                        meta.node_label.as_deref(),
                        meta.short_sha.as_deref(),
                    );
                    return TuiArtifactItem {
                        index: 0,
                        title: presented.title.clone(),
                        filename,
                        uri: canonical,
                        rel_path: meta.rel_path,
                        card_id: Some(card_id.clone()),
                        media_type: presented.media_type.clone(),
                        size_bytes: meta.size_bytes,
                        is_snapshot: meta.is_snapshot,
                        short_sha: meta.short_sha,
                        node_label: meta.node_label,
                        read_only_cache_path: None,
                        preview_text: meta.excerpt.or_else(|| presented.description.clone()),
                        line_start: ls,
                        line_end: le,
                        provenance_badge,
                    };
                }
                if let Some(ref_val) = reference {
                    let meta = extract_ref_metadata(ref_val);
                    let filename = meta
                        .filename
                        .or_else(|| path.as_deref().map(basename_from_rel_path))
                        .unwrap_or_else(|| title.clone());
                    let ls = line_start.or(meta.line_start);
                    let le = line_end.or(meta.line_end);
                    let provenance_badge = TuiArtifactItem::compute_provenance_badge(
                        meta.is_snapshot,
                        meta.node_label.as_deref(),
                        meta.short_sha.as_deref(),
                    );
                    return TuiArtifactItem {
                        index: 0,
                        title: title.clone(),
                        filename,
                        uri: canonical,
                        rel_path: meta.rel_path.or_else(|| path.clone()),
                        card_id: Some(card_id.clone()),
                        media_type: media_type.clone(),
                        size_bytes: meta.size_bytes,
                        is_snapshot: meta.is_snapshot,
                        short_sha: meta.short_sha,
                        node_label: meta.node_label,
                        read_only_cache_path: None,
                        preview_text: preview.clone().or(meta.excerpt),
                        line_start: ls,
                        line_end: le,
                        provenance_badge,
                    };
                }
                let filename = path
                    .as_deref()
                    .map(basename_from_rel_path)
                    .unwrap_or_else(|| title.clone());
                let provenance_badge = TuiArtifactItem::compute_provenance_badge(true, None, None);
                return TuiArtifactItem {
                    index: 0,
                    title: title.clone(),
                    filename,
                    uri: canonical,
                    rel_path: path.clone(),
                    card_id: Some(card_id.clone()),
                    media_type: media_type.clone(),
                    size_bytes: None,
                    is_snapshot: true,
                    short_sha: None,
                    node_label: None,
                    read_only_cache_path: None,
                    preview_text: preview.clone(),
                    line_start,
                    line_end,
                    provenance_badge,
                };
            }

            let label = match item_idx {
                Some(idx) => format!("{card_id}/{idx}"),
                None => card_id.clone(),
            };
            let provenance_badge = TuiArtifactItem::compute_provenance_badge(true, None, None);
            TuiArtifactItem {
                index: 0,
                title: label.clone(),
                filename: label,
                uri: canonical,
                rel_path: None,
                card_id: Some(card_id.clone()),
                media_type: "application/octet-stream".to_owned(),
                size_bytes: None,
                is_snapshot: true,
                short_sha: None,
                node_label: None,
                read_only_cache_path: None,
                preview_text: None,
                line_start,
                line_end,
                provenance_badge,
            }
        }
    }
}

fn artifact_items_from_card(card: &Card) -> Vec<TuiArtifactItem> {
    let CardKind::Artifact {
        title,
        media_type,
        path,
        preview,
        reference,
        files,
        ..
    } = &card.kind
    else {
        return Vec::new();
    };

    if !files.is_empty() {
        let mut out = Vec::with_capacity(files.len());
        for (idx, presented) in files.iter().enumerate() {
            let one_based = idx + 1;
            let meta = extract_ref_metadata(&presented.reference);
            let mut uri = format!("epsilon://artifact/{}/{}", card.card_id, one_based);
            if let (Some(s), Some(e)) = (meta.line_start, meta.line_end) {
                if s == e {
                    uri.push_str(&format!("#L{s}"));
                } else {
                    uri.push_str(&format!("#L{s}-L{e}"));
                }
            }
            let filename = meta.filename.unwrap_or_else(|| presented.title.clone());
            let provenance_badge = TuiArtifactItem::compute_provenance_badge(
                meta.is_snapshot,
                meta.node_label.as_deref(),
                meta.short_sha.as_deref(),
            );
            out.push(TuiArtifactItem {
                index: 0,
                title: presented.title.clone(),
                filename,
                uri,
                rel_path: meta.rel_path,
                card_id: Some(card.card_id.clone()),
                media_type: presented.media_type.clone(),
                size_bytes: meta.size_bytes,
                is_snapshot: meta.is_snapshot,
                short_sha: meta.short_sha,
                node_label: meta.node_label,
                read_only_cache_path: None,
                preview_text: meta
                    .excerpt
                    .or_else(|| presented.description.clone())
                    .or_else(|| if idx == 0 { preview.clone() } else { None }),
                line_start: meta.line_start,
                line_end: meta.line_end,
                provenance_badge,
            });
        }
        return out;
    }

    let uri = format!("epsilon://artifact/{}", card.card_id);
    if let Some(ref_val) = reference {
        let meta = extract_ref_metadata(ref_val);
        let filename = meta
            .filename
            .or_else(|| path.as_deref().map(basename_from_rel_path))
            .unwrap_or_else(|| title.clone());
        let provenance_badge = TuiArtifactItem::compute_provenance_badge(
            meta.is_snapshot,
            meta.node_label.as_deref(),
            meta.short_sha.as_deref(),
        );
        return vec![TuiArtifactItem {
            index: 0,
            title: title.clone(),
            filename,
            uri,
            rel_path: meta.rel_path.or_else(|| path.clone()),
            card_id: Some(card.card_id.clone()),
            media_type: media_type.clone(),
            size_bytes: meta.size_bytes,
            is_snapshot: meta.is_snapshot,
            short_sha: meta.short_sha,
            node_label: meta.node_label,
            read_only_cache_path: None,
            preview_text: preview.clone().or(meta.excerpt),
            line_start: meta.line_start,
            line_end: meta.line_end,
            provenance_badge,
        }];
    }

    let filename = path
        .as_deref()
        .map(basename_from_rel_path)
        .unwrap_or_else(|| title.clone());
    let provenance_badge = TuiArtifactItem::compute_provenance_badge(true, None, None);
    vec![TuiArtifactItem {
        index: 0,
        title: title.clone(),
        filename,
        uri,
        rel_path: path.clone(),
        card_id: Some(card.card_id.clone()),
        media_type: media_type.clone(),
        size_bytes: None,
        is_snapshot: true,
        short_sha: None,
        node_label: None,
        read_only_cache_path: None,
        preview_text: preview.clone(),
        line_start: None,
        line_end: None,
        provenance_badge,
    }]
}

fn merge_artifact_item(existing: &mut TuiArtifactItem, incoming: TuiArtifactItem) {
    let existing_was_placeholder = existing.short_sha.is_none()
        && existing.size_bytes.is_none()
        && existing.rel_path.is_none();
    let incoming_has_metadata = incoming.rel_path.is_some()
        || incoming.size_bytes.is_some()
        || incoming.short_sha.is_some()
        || incoming.node_label.is_some();

    if existing.title == existing.uri
        || existing.card_id.as_deref() == Some(existing.title.as_str())
    {
        existing.title = incoming.title;
    }
    if existing.filename == existing.uri
        || existing.card_id.as_deref() == Some(existing.filename.as_str())
    {
        existing.filename = incoming.filename;
    }
    if existing.rel_path.is_none() {
        existing.rel_path = incoming.rel_path;
    }
    if existing.card_id.is_none() {
        existing.card_id = incoming.card_id;
    }
    if existing.media_type == "application/octet-stream"
        && incoming.media_type != "application/octet-stream"
    {
        existing.media_type = incoming.media_type;
    }
    if existing.size_bytes.is_none() {
        existing.size_bytes = incoming.size_bytes;
    }
    if existing.short_sha.is_none() {
        existing.short_sha = incoming.short_sha;
    }
    if existing.node_label.is_none() {
        existing.node_label = incoming.node_label;
    }
    if existing.read_only_cache_path.is_none() {
        existing.read_only_cache_path = incoming.read_only_cache_path;
    }
    if existing.preview_text.is_none() {
        existing.preview_text = incoming.preview_text;
    }
    if existing.line_start.is_none() {
        existing.line_start = incoming.line_start;
    }
    if existing.line_end.is_none() {
        existing.line_end = incoming.line_end;
    }
    if existing_was_placeholder && incoming_has_metadata {
        existing.is_snapshot = incoming.is_snapshot;
    } else {
        existing.is_snapshot = existing.is_snapshot || incoming.is_snapshot;
    }
    existing.provenance_badge = TuiArtifactItem::compute_provenance_badge(
        existing.is_snapshot,
        existing.node_label.as_deref(),
        existing.short_sha.as_deref(),
    );
}
