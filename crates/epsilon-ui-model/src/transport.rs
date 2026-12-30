//! Transport and envelope seams for the Rust/WASM WebUI (`[D49]`, `[D52]`, `[D55]`).
//!
//! `epsilon-web-ui` performs zero network or DOM I/O directly. Instead, UI actions
//! emit typed [`RpcRequest`] frames through [`WebTransport`] and incoming
//! [`ServerFrame`] envelopes drive pure state transitions. The same client can
//! therefore run over:
//! - the local authenticated WebSocket bridge (`epsilon web`, `[D55]`), and
//! - future zero-knowledge E2E encrypted rendezvous channels (`[D49]`, `[D52]`).

use std::collections::VecDeque;
use std::fmt;

use epsilon_proto::{
    AgentId, AgentKind, CosBoundaryPolicy, EntryId, EventScope, ModelConfig, PeerId,
    PrivacyBoundary, ProjectSlug, PromptMode, RpcRequest, ScopeId, ServerFrame, SessionId, SwarmId,
    TaskId, ThinkingLevel, WorkspaceMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Underlying wire transport class backing a [`WebTransport`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// Local fail-closed HTTP/WebSocket bridge bound to `127.0.0.1` (`[D55]`).
    LocalWebSocket,
    /// Future zero-knowledge E2E encrypted rendezvous relay (`[D49]`, `[D52]`).
    EncryptedRendezvous,
    /// Deterministic in-memory mock transport for native tests.
    InMemory,
}

/// Live connectivity status reported by the host transport layer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnectionStatus {
    #[default]
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
    },
    Disconnected {
        reason: String,
    },
}

/// Fail-closed transport or envelope codec error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    EncodeFailed(String),
    DecodeFailed(String),
    QueueFull,
    ChannelClosed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncodeFailed(msg) => write!(f, "failed to encode RPC frame: {msg}"),
            Self::DecodeFailed(msg) => write!(f, "failed to decode server frame: {msg}"),
            Self::QueueFull => write!(f, "outgoing transport queue is full"),
            Self::ChannelClosed => write!(f, "transport channel is closed"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Symmetric wire codec seam so plaintext local WebSocket JSON frames (`[D55]`)
/// and future E2E AEAD rendezvous envelopes (`[D52]`) share the exact same
/// `WebUiState` state machine.
pub trait EnvelopeCodec {
    /// Encode a typed JSON-RPC request into a wire text payload.
    fn encode_request(&self, request: &RpcRequest) -> Result<String, TransportError>;

    /// Decode a wire text payload into a typed [`ServerFrame`].
    fn decode_server_frame(&self, wire: &str) -> Result<ServerFrame, TransportError>;
}

/// Default plaintext JSON codec used over the local authenticated WebSocket bridge.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlaintextJsonCodec;

impl EnvelopeCodec for PlaintextJsonCodec {
    fn encode_request(&self, request: &RpcRequest) -> Result<String, TransportError> {
        serde_json::to_string(request).map_err(|err| TransportError::EncodeFailed(err.to_string()))
    }

    fn decode_server_frame(&self, wire: &str) -> Result<ServerFrame, TransportError> {
        serde_json::from_str(wire).map_err(|err| TransportError::DecodeFailed(err.to_string()))
    }
}

/// Message-passing transport seam between `epsilon-web-ui` and its host environment.
pub trait WebTransport {
    /// Transport flavor for status display and diagnostics.
    fn kind(&self) -> TransportKind;

    /// Queue an outgoing JSON-RPC request frame for delivery to the daemon.
    fn enqueue_request(&mut self, request: RpcRequest) -> Result<(), TransportError>;

    /// Drain all queued outgoing requests as wire-encoded strings.
    fn drain_outgoing_wire(&mut self) -> Result<Vec<String>, TransportError>;

    /// Decode and queue an incoming wire frame from the host.
    fn push_incoming_wire(&mut self, wire: &str) -> Result<(), TransportError>;

    /// Pop the next decoded [`ServerFrame`] for state transition processing.
    fn pop_incoming_frame(&mut self) -> Option<ServerFrame>;
}

/// Deterministic in-memory queue transport parameterized by [`EnvelopeCodec`].
#[derive(Debug, Clone)]
pub struct QueueTransport<C = PlaintextJsonCodec> {
    kind: TransportKind,
    codec: C,
    outgoing: VecDeque<RpcRequest>,
    incoming: VecDeque<ServerFrame>,
}

impl Default for QueueTransport<PlaintextJsonCodec> {
    fn default() -> Self {
        Self::new(TransportKind::LocalWebSocket, PlaintextJsonCodec)
    }
}

impl<C: EnvelopeCodec> QueueTransport<C> {
    /// Construct a new queue transport with an explicit transport kind and codec.
    pub fn new(kind: TransportKind, codec: C) -> Self {
        Self {
            kind,
            codec,
            outgoing: VecDeque::new(),
            incoming: VecDeque::new(),
        }
    }

    /// Number of currently queued outgoing requests.
    pub fn outgoing_len(&self) -> usize {
        self.outgoing.len()
    }

    /// Drain typed outgoing requests directly (useful in native unit tests).
    pub fn drain_outgoing_requests(&mut self) -> Vec<RpcRequest> {
        self.outgoing.drain(..).collect()
    }
}

impl<C: EnvelopeCodec> WebTransport for QueueTransport<C> {
    fn kind(&self) -> TransportKind {
        self.kind
    }

    fn enqueue_request(&mut self, request: RpcRequest) -> Result<(), TransportError> {
        self.outgoing.push_back(request);
        Ok(())
    }

    fn drain_outgoing_wire(&mut self) -> Result<Vec<String>, TransportError> {
        let mut out = Vec::with_capacity(self.outgoing.len());
        while let Some(req) = self.outgoing.pop_front() {
            out.push(self.codec.encode_request(&req)?);
        }
        Ok(out)
    }

    fn push_incoming_wire(&mut self, wire: &str) -> Result<(), TransportError> {
        let frame = self.codec.decode_server_frame(wire)?;
        self.incoming.push_back(frame);
        Ok(())
    }

    fn pop_incoming_frame(&mut self) -> Option<ServerFrame> {
        self.incoming.pop_front()
    }
}

/// Top-level center workspace view (`#235`, `[D72]`, `[D83]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebView {
    #[default]
    Transcript,
    /// Legacy alias: opens the on-demand Branches modal.
    Tree,
    /// Full-width Swarm workspace (`Chat` | `Board` | `Agents`).
    Swarm,
    Sessions,
    /// Full-width global mesh-wide Attention Inbox workspace.
    Inbox,
    /// Full-width Project workspace (`Chat` for `cos.<slug>` | `Inbox` scoped to `<slug>`).
    Project,
}

/// First-class center tab inside a Project workspace (`Chat` | `Inbox`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProjectTab {
    #[default]
    Chat,
    Inbox,
}

/// First-class center tab inside a Swarm workspace (`#235`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SwarmTab {
    #[default]
    Chat,
    Board,
    Agents,
}

/// First-class center tab inside a unified Agent workspace (`Chat` | `Board`, ADR 0028).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AgentTab {
    #[default]
    Chat,
    Board,
}

/// Unified `ActiveModal::SpawnAgent` form state (ADR 0028) supporting parented tree spawning,
/// skills, memory, privacy boundary narrowing, and lazy board creation so PR 5 can delete
/// `NewSession`, `NewSwarm`, and `PromoteSession` cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpawnAgentModalState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub has_memory: bool,
    #[serde(default)]
    pub privacy: PrivacyBoundary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brief: Option<String>,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub new_board: bool,
}

/// Legacy inspector tab enum retained for backwards-compatible UI event routing.
/// The permanent right-hand inspector sidebar is retired (`#235`); tabs route to
/// full-width center views (`Inbox`, `Swarm::Board`) or on-demand modals (`Branches`, `Tasks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectorTab {
    #[default]
    Board,
    Tree,
    Tasks,
    Inbox,
}

/// Calm Attention Inbox filter pill selection (`[D83]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxFilter {
    #[default]
    AllOpen,
    Approvals,
    Questions,
    Snoozed,
    Resolved,
}

/// Active overlay modal dialog (`[D65]`, `[D71]`, `#235`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveModal {
    #[default]
    None,
    NewSession,
    NewSwarm,
    PromoteSession,
    PairMobile,
    CommandPalette,
    /// On-demand Session Tree visual timeline modal (`Cmd+T` / `Ctrl+T`).
    Branches,
    /// On-demand Background Tasks log modal triggered from workspace header pill.
    Tasks,
    /// Unified `agent.spawn` modal with `--skill` and 5 `WorkspaceMode`s.
    SpawnAgent,
    /// Offline-branch reconciliation comparison modal.
    ReconcileBranch,
    /// Register-first-project modal (`project.create`).
    RegisterProject,
    /// Interactive Stage 0–3 onboarding & provider setup modal.
    Onboarding,
    /// Connected mesh nodes, devices, and mobile pairing launcher modal.
    Nodes,
}

/// Visual color theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

/// Sidebar project/swarm visibility filter mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarFilterMode {
    Active,
    #[default]
    All,
}

/// High-level semantic action emitted by UI interactions before wire serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WebAction {
    SendPrompt {
        session_id: SessionId,
        text: String,
        #[serde(default)]
        mode: PromptMode,
    },
    CancelTurn {
        session_id: SessionId,
    },
    ListSessions,
    CreateSession {
        workspace_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    OpenSession {
        session_id: SessionId,
    },
    PrefetchSession {
        session_id: SessionId,
    },
    LoadOlderEntries {
        session_id: SessionId,
        before_entry_id: EntryId,
    },
    OpenTree {
        session_id: SessionId,
    },
    SwitchBranch {
        session_id: SessionId,
        target_id: EntryId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    CompactSession {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focus: Option<String>,
    },
    SetModel {
        session_id: SessionId,
        model: ModelConfig,
    },
    SetTools {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        google_search: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url_context: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code_execution: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persistent_mode: Option<bool>,
    },
    ListModels,
    ListProjects,
    UserAgentStatus,
    UserAgentInit {
        server_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<ModelConfig>,
    },
    ListCos {
        #[serde(default)]
        include_disabled: bool,
    },
    EnableCos {
        project: ProjectSlug,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        boundary: Option<CosBoundaryPolicy>,
    },
    DisableCos {
        project: ProjectSlug,
    },
    CosStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cos_id: Option<ScopeId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
    ListSwarms,
    CreateSwarm {
        title: String,
        base_repo_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swarm_id: Option<SwarmId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
    OpenSwarm {
        swarm_id: SwarmId,
    },
    ListBoard {
        swarm_id: SwarmId,
        #[serde(default)]
        since_seq: u64,
    },
    TailBoard {
        swarm_id: SwarmId,
        #[serde(default)]
        since_seq: u64,
    },
    PostBoard {
        swarm_id: SwarmId,
        from: String,
        body: String,
        #[serde(default)]
        to: Vec<String>,
        #[serde(default)]
        urgent: bool,
    },
    ListTasks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
    },
    KillTask {
        task_id: TaskId,
    },
    Subscribe {
        scope: EventScope,
        after_seq: Option<u64>,
    },
    RefreshGateway {
        #[serde(default)]
        refresh_remote: bool,
    },
    ListMeshPeers,
    ProxyRemoteRpc {
        peer_id: PeerId,
        method: String,
        #[serde(default)]
        params: Value,
    },
    RefreshInbox,
    ApproveInbox {
        approval_id: String,
        #[serde(default)]
        for_swarm: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    DenyInbox {
        approval_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    PromoteSession {
        session_id: SessionId,
        swarm_id: SwarmId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
    /// Fetch on-demand diagnostics (`daemon.info`, `mesh.status`, `policy.get`, `mesh.budget.summary`).
    FetchDiagnostics,
    /// Respond to an interactive local or remote paired-node Card (`inbox.respond`, PR-02 fallback `card.respond`).
    RespondCard {
        card_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swarm_id: Option<SwarmId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        choice: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        card_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegated_by: Option<String>,
    },
    /// Persist durable Card triage snooze/unsnooze (`inbox.triage`, ADR 0021).
    TriageInbox {
        card_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snoozed_until_ms: Option<u64>,
        #[serde(default)]
        wake_on_activity: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    /// Unified Layer-2 agent listing (`agent.list`, PR-02 graceful fallback).
    ListAgents {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swarm_id: Option<SwarmId>,
    },
    /// Unified Layer-2 agent hierarchy (`agent.tree`, PR-02 graceful fallback).
    AgentTree {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swarm_id: Option<SwarmId>,
    },
    /// Unified Layer-2 agent spawn (`agent.spawn` with `--skill` and 5 `WorkspaceMode`s).
    SpawnAgent {
        kind: AgentKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swarm_id: Option<SwarmId>,
        workspace_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_mode: Option<WorkspaceMode>,
        #[serde(default)]
        skills: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    /// Canonical ADR 0028 `agent.send` RPC targeting any node by `/` path, `@sibling`, or `id:<id>`.
    SendToAgent {
        target: String,
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        #[serde(default)]
        wait: bool,
    },
    /// Canonical ADR 0028 `agent.spawn` RPC creating a child or solo `AgentNode`.
    SpawnAgentNode {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
        #[serde(default)]
        workspace_mode: WorkspaceMode,
        #[serde(default)]
        skills: Vec<String>,
        #[serde(default)]
        has_memory: bool,
        #[serde(default)]
        privacy: PrivacyBoundary,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brief: Option<String>,
        #[serde(default)]
        persistent: bool,
        #[serde(default)]
        new_board: bool,
    },
    /// Canonical ADR 0028 `agent.digest` RPC summarizing an agent subtree.
    RequestAgentDigest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
}

/// DOM / host event deserialized by the WASM module via `handle_ui_event`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    SwitchView {
        view: WebView,
    },
    ToggleTheme,
    SetTheme {
        theme: ThemeMode,
    },
    ToggleSidebar,
    SetSidebarOpen {
        open: bool,
    },
    ToggleInspector,
    SetInspectorOpen {
        open: bool,
    },
    SwitchInspectorTab {
        tab: InspectorTab,
    },
    ToggleSwarmGroup {
        swarm_id: String,
        #[serde(default)]
        host_peer: Option<PeerId>,
    },
    ToggleProjectGroup {
        slug: ProjectSlug,
    },
    ToggleIdleProjects,
    SetSidebarFilterMode {
        mode: SidebarFilterMode,
    },
    SetSidebarQuery {
        query: String,
    },
    ToggleProjectIdleSwarms {
        slug: ProjectSlug,
    },
    ToggleSwarmTreeNode {
        swarm_id: String,
        #[serde(default)]
        host_peer: Option<PeerId>,
        member_name: String,
    },
    OpenUserAgent,
    OpenProject {
        slug: ProjectSlug,
    },
    SwitchProjectTab {
        tab: ProjectTab,
    },
    EnableProjectCos {
        slug: ProjectSlug,
        #[serde(default)]
        boundary: Option<CosBoundaryPolicy>,
    },
    OpenProjectCos {
        slug: ProjectSlug,
        #[serde(default)]
        focus_entry_id: Option<EntryId>,
    },
    RefreshProjects,
    RefreshTasks,
    KillTask {
        task_id: String,
    },
    SetModelName {
        model: String,
    },
    SetThinkingLevel {
        level: ThinkingLevel,
    },
    ToggleToolFlag {
        tool: String,
    },
    CompactSession {
        #[serde(default)]
        focus: Option<String>,
    },
    OpenModal {
        modal: ActiveModal,
        #[serde(default)]
        project: Option<String>,
    },
    CloseModal,
    CreateSession {
        workspace_path: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        skills: Vec<String>,
        #[serde(default)]
        workspace_mode: Option<WorkspaceMode>,
        #[serde(default)]
        project: Option<String>,
    },
    CreateSwarm {
        title: String,
        base_repo_path: String,
        #[serde(default)]
        swarm_id: Option<String>,
        #[serde(default)]
        project: Option<String>,
    },
    UpdatePaletteQuery {
        query: String,
    },
    PaletteMove {
        delta: i32,
    },
    PaletteSelect {
        #[serde(default)]
        index: Option<usize>,
    },
    SlashMove {
        delta: i32,
    },
    SlashSelect {
        #[serde(default)]
        index: Option<usize>,
    },
    DismissBanner,
    UpdateComposer {
        text: String,
    },
    SetPromptMode {
        mode: PromptMode,
    },
    SubmitPrompt {
        text: String,
        #[serde(default)]
        mode: PromptMode,
    },
    CancelTurn,
    ToggleBashBlock {
        call_id: String,
    },
    ToggleThought {
        turn_index: usize,
    },
    SelectTreeNode {
        entry_id: String,
    },
    SwitchBranch {
        target_id: String,
    },
    RefreshTree,
    OpenSession {
        session_id: String,
    },
    RefreshSessions,
    OpenSwarm {
        swarm_id: String,
        #[serde(default)]
        host_peer: Option<PeerId>,
    },
    RefreshSwarm,
    SelectSwarmMember {
        name: String,
    },
    JumpToWorker {
        name: String,
        #[serde(default)]
        swarm_id: Option<String>,
        #[serde(default)]
        host_peer: Option<PeerId>,
    },
    PostBoard {
        #[serde(default)]
        from: String,
        body: String,
        #[serde(default)]
        urgent: bool,
    },
    RefreshGateway {
        #[serde(default)]
        refresh_remote: bool,
    },
    ProxyRemoteRpc {
        peer_id: PeerId,
        method: String,
        #[serde(default)]
        params: Value,
    },
    RefreshInbox,
    OpenInbox,
    SwitchSwarmTab {
        tab: SwarmTab,
    },
    OpenBranchesModal,
    ForkBranch {
        target_id: String,
    },
    OpenTasksModal,
    ApproveInbox {
        approval_id: String,
        #[serde(default)]
        for_swarm: bool,
        #[serde(default)]
        peer_id: Option<PeerId>,
        #[serde(default)]
        card_id: Option<String>,
    },
    DenyInbox {
        approval_id: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        peer_id: Option<PeerId>,
        #[serde(default)]
        card_id: Option<String>,
    },
    OpenPromoteModal {
        #[serde(default)]
        session_id: Option<String>,
    },
    PromoteSession {
        session_id: SessionId,
        swarm_id: SwarmId,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        project: Option<ProjectSlug>,
    },
    ToggleDiagnostics,
    OpenDiagnostics,
    CloseDiagnostics,
    RefreshDiagnostics,
    CopyDiagnosticSnapshot,
    ClearDiagnosticErrors,
    ToggleTrace,
    SetTraceVisible {
        visible: bool,
    },
    RespondCard {
        card_id: String,
        #[serde(default)]
        swarm_id: Option<String>,
        #[serde(default)]
        peer_id: Option<PeerId>,
        #[serde(default)]
        choice: Option<String>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        text: Option<String>,
    },
    SetInboxFilter {
        filter: InboxFilter,
    },
    InboxMove {
        delta: i32,
    },
    InboxToggleExpand {
        #[serde(default)]
        item_id: Option<String>,
    },
    InboxQuickApprove,
    InboxQuickDeny,
    SnoozeCard {
        card_id: String,
        #[serde(default)]
        duration_ms: Option<u64>,
        #[serde(default)]
        now_ms: Option<u64>,
        #[serde(default)]
        peer_id: Option<PeerId>,
    },
    UnsnoozeCard {
        card_id: String,
        #[serde(default)]
        peer_id: Option<PeerId>,
    },
    InboxQuickSnooze {
        #[serde(default)]
        now_ms: Option<u64>,
    },
    RefreshAgents,
    SpawnAgent {
        kind: AgentKind,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        swarm_id: Option<String>,
        workspace_path: String,
        #[serde(default)]
        workspace_mode: Option<WorkspaceMode>,
        #[serde(default)]
        skills: Vec<String>,
        #[serde(default)]
        title: Option<String>,
    },
    ReconcileBranch {
        strategy: String,
    },
    DiscussCardWithCos {
        card_id: String,
        #[serde(default)]
        is_approval: bool,
    },
    ToggleRetiredWorkers {
        swarm_id: String,
        #[serde(default)]
        host_peer: Option<PeerId>,
    },
    PrefetchSession {
        session_id: String,
        #[serde(default)]
        host_peer: Option<PeerId>,
    },
    LoadOlderEntries,
    LoadMoreBoard,
    ToggleReflections,
    ToggleAgentsRetired,
    SetAgentsFilter {
        query: String,
    },
    SetAgentsStatusFilter {
        status: String,
    },
    SetBoardUrgent {
        urgent: bool,
    },
    SetModelPopoverOpen {
        open: bool,
    },
    DismissCompletedTasks,
    SetTasksFilter {
        filter: String,
    },
    ToggleTaskLog {
        task_id: String,
    },
    OpenFileRef {
        uri: String,
        #[serde(default)]
        title: Option<String>,
    },
    OpenArtifactCard {
        card_id: String,
        #[serde(default)]
        scope_id: Option<String>,
        #[serde(default)]
        item_idx: Option<usize>,
    },
    CloseArtifactDrawer,
    SelectArtifactTab {
        index: usize,
    },
    SetArtifactPreviewMode {
        mode: String,
    },
    SetBoardArtifactFilter {
        filter: String,
    },
    DisconnectRendezvous,
    ConnectionChanged {
        status: ConnectionStatus,
    },
    /// Select a canonical `AgentNode` in the unified 2-route `AgentTree` UI (ADR 0028).
    SelectAgentNode {
        node_id: AgentId,
        #[serde(default)]
        tab: Option<AgentTab>,
    },
    /// Collapse or expand a node's subtree in the unified `AgentTree` sidebar (ADR 0028).
    ToggleAgentNodeCollapsed {
        node_id: AgentId,
    },
    /// Send a prompt to any agent target via canonical `agent.send` (ADR 0028).
    SendToAgent {
        target: String,
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        #[serde(default)]
        wait: bool,
    },
    /// Spawn a child or solo `AgentNode` via canonical `agent.spawn` (ADR 0028).
    SpawnAgentNode {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
        #[serde(default)]
        workspace_mode: WorkspaceMode,
        #[serde(default)]
        skills: Vec<String>,
        #[serde(default)]
        has_memory: bool,
        #[serde(default)]
        privacy: PrivacyBoundary,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brief: Option<String>,
        #[serde(default)]
        persistent: bool,
        #[serde(default)]
        new_board: bool,
    },
    /// Request a structured status digest for an agent subtree via `agent.digest` (ADR 0028).
    RequestAgentDigest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
    /// Update the unified `ActiveModal::SpawnAgent` form state (ADR 0028).
    UpdateSpawnAgentModal {
        form: SpawnAgentModalState,
    },
}
