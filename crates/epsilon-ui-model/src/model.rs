//! Canonical cross-surface [`UiModel`] reducer, [`DirtySections`] bitmask, 60fps
//! [`UiHotPatch`] streaming delta queue, and 17 sectional pull projections (ADR 0025).
//!
//! All four surfaces (Web, macOS, iOS, TUI) drive this exact pure-Rust state machine:
//! - Web (WASM) and TUI link directly with zero FFI and zero JSON overhead.
//! - macOS and iOS link via `crates/epsilon-mobile-ffi` using sectional JSON pulls
//!   (`read_section_json`) plus zero-JSON binary [`UiHotPatch`] slices.

use std::collections::{BTreeMap, BTreeSet};

use epsilon_iui::{HostAction, HostBridgeValidator};
use epsilon_proto::artifact::{EpsilonUri, parse_epsilon_uri};
use epsilon_proto::card::CardKind;
use epsilon_proto::{
    ApprovalDecisionKind, BoardMessage, CrossNodeBudgetSummary, DaemonEvent, EventScope,
    InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier, InboxTierCounts,
    ModelConfig, PeerId, ProjectRecord, ProjectSlug, PromptMode, RpcId, RpcOutcome, RpcRequest,
    ServerFrame, SessionId, SessionState, SwarmId, SwarmMember, SwarmRoster, TaskInfo, TokenUsage,
    TransportPath, UserAgentRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::artifact_state::{
    ArtifactBoardFilter, ArtifactDrawerState, ArtifactSource, FilePreviewContent, TurnArtifactItem,
    validate_artifact_rel_path,
};
use crate::capabilities::{CompactTab, LayoutMode, SurfaceCapabilities};
use crate::commands::{
    PaletteItem, SlashCommandSpec, build_palette_items, filter_slash_commands,
    is_reflection_session,
};
use crate::diagnostics::{JoinedPeerSummary, collect_joined_peers};
use crate::iui::{IuiManager, IuiView};
use crate::markdown_split::{MarkdownSplit, StreamingMarkdownSplitter};
use crate::onboarding::{
    OnboardingState, OnboardingView, PairingV3View, derive_onboarding_view, is_surface_healthy,
};
use crate::remote_stream::{
    PeerStreamPhase, PeerSubscriptionKey, PeerSubscriptionRecord, RpcAccessClass, TargetNode,
    WritabilityCheck,
};
use crate::state::{
    AssistantTurnView, BoardMessageView, BudgetSummarySnapshot, DIRTY_AGENTS_ROSTER, DIRTY_ALL,
    DIRTY_ALL_SECTIONS, DIRTY_COMPOSER, DIRTY_DIAGNOSTICS, DIRTY_FILE_DRAWER, DIRTY_HEADER,
    DIRTY_INBOX, DIRTY_INSPECTOR, DIRTY_IUI, DIRTY_MODAL, DIRTY_NONE, DIRTY_ONBOARDING,
    DIRTY_PALETTE_LIST, DIRTY_SHELL, DIRTY_SIDEBAR, DIRTY_SLASH_MENU, DIRTY_STREAM_TAIL,
    DIRTY_TOASTS, DIRTY_TRANSCRIPT, DIRTY_VOICE_BAR, DIRTY_WORKSPACE, DaemonInfoSnapshot,
    DaemonProvidersSnapshot, DiagnosticErrorEntry, DivergentBranchNotice, InboundPolicySnapshot,
    InboxFilterCounts, MeshStatusSnapshot, ProviderReadinessSnapshot, QueuedPromptChip,
    RemoteInboxNodeStatus, SwarmKey, SwarmTreeRow, TreeNodeRow, WebCardKind, WebCardView,
    WebSessionSummary, WebTranscriptItem, WebUiState,
};
use crate::transport::{
    ActiveModal, ConnectionStatus, InboxFilter, InspectorTab, PlaintextJsonCodec, QueueTransport,
    SwarmTab, ThemeMode, TransportKind, UiEvent, WebAction, WebTransport, WebView,
};
use crate::voice::{VoiceBarView, VoiceEffect, VoiceHostEvent, VoiceTarget};

/// Unified navigation route across Desktop, Compact Mobile, and Keyboard Terminal surfaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum UiRoute {
    Inbox,
    ChiefOfStaff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    Project {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        slug: ProjectSlug,
    },
    Swarm {
        key: SwarmKey,
        tab: SwarmTab,
    },
    Session {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        session_id: SessionId,
    },
}

/// 32-bit dirty-section bitmask (bits `0..=10` preserve WebUI `DIRTY_*` compatibility).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DirtySections(pub u32);

impl DirtySections {
    pub const NONE: Self = Self(DIRTY_NONE);
    pub const STREAMING_TAIL: Self = Self(DIRTY_STREAM_TAIL);
    pub const PALETTE: Self = Self(DIRTY_PALETTE_LIST);
    pub const SLASH_MENU: Self = Self(DIRTY_SLASH_MENU);
    pub const TRANSCRIPT_FULL: Self = Self(DIRTY_TRANSCRIPT);
    pub const CONVERSATION_HEADER: Self = Self(DIRTY_HEADER);
    pub const BOARD: Self = Self(DIRTY_WORKSPACE);
    pub const SIDEBAR_TREE: Self = Self(DIRTY_SIDEBAR);
    pub const MODAL: Self = Self(DIRTY_MODAL);
    pub const DIAGNOSTICS: Self = Self(DIRTY_DIAGNOSTICS);
    pub const SHELL_CHROME: Self = Self(DIRTY_SHELL);
    pub const COMPOSER: Self = Self(DIRTY_COMPOSER);
    pub const INBOX: Self = Self(DIRTY_INBOX);
    pub const AGENTS_ROSTER: Self = Self(DIRTY_AGENTS_ROSTER);
    pub const INSPECTOR: Self = Self(DIRTY_INSPECTOR);
    pub const FILE_DRAWER: Self = Self(DIRTY_FILE_DRAWER);
    pub const VOICE_BAR: Self = Self(DIRTY_VOICE_BAR);
    pub const TOASTS: Self = Self(DIRTY_TOASTS);
    pub const IUI: Self = Self(DIRTY_IUI);
    pub const ONBOARDING: Self = Self(DIRTY_ONBOARDING);
    pub const ALL: Self = Self(DIRTY_ALL_SECTIONS);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Discriminant for zero-JSON 60fps binary hot patches (`EpsilonHotPatchHeader::kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
#[serde(rename_all = "snake_case")]
pub enum UiHotPatchKind {
    AssistantText = 1,
    AssistantThought = 2,
    BashStdout = 3,
    BashStderr = 4,
    ResetDraft = 5,
    IuiPatch = 6,
}

/// One coalesced 60fps streaming delta chunk emitted without full-tree re-serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiHotPatch {
    pub kind: UiHotPatchKind,
    pub target_id: String,
    pub chunk: String,
    pub seq: u64,
}

/// Typed user / host intent dispatched into [`UiModel::dispatch`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum UiIntent {
    /// Forward any canonical [`UiEvent`] directly into the shared reducer.
    Ui(UiEvent),
    /// Select a root tab on compact mobile layouts (`LayoutMode::CompactTabs`).
    SelectCompactTab { tab: CompactTab },
    /// Pop one level from the compact mobile navigation stack.
    PopCompactRoute,
    /// Open a workspace file, artifact card, spilled log, or git diff in the File Drawer.
    OpenArtifactSource { source: ArtifactSource },
    /// Close the File/Artifact Drawer.
    CloseFileDrawer,
    /// Start a full-duplex realtime audio voice session (`[Q-VOICE-PROVIDER-BOUNDARY]`).
    StartVoiceSession {
        target: VoiceTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_hint: Option<String>,
    },
    /// End the active full-duplex realtime audio voice session.
    StopVoiceSession,
    /// Toggle microphone mute while a duplex voice session is live.
    SetVoiceMicMuted { muted: bool },
    /// Trigger immediate user barge-in interruption of active model audio.
    VoiceBargeIn,
    /// Send a text turn into the active duplex voice session.
    VoiceSendText { text: String },
    /// Approve or deny a pending voice-initiated mutating tool confirmation.
    ResolveVoiceToolConfirmation { call_id: String, approved: bool },
    /// Snooze an inbox card deterministically using `UiModel`'s logical clock `now_ms`.
    SnoozeInboxItem {
        card_id: String,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    /// Unsnooze an inbox card cleanly.
    UnsnoozeInboxItem {
        card_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    /// Trigger an explicit reconnect + catch-up resubscribe sequence (`PR-05`, `#242`).
    ReconnectCatchUp,
    /// Dismiss the active status/error toast banner.
    DismissToast,
    /// Mutate a reactive `useState` slot inside an IUI block (`user_dirty = true`).
    IuiSetState {
        block_id: String,
        key: String,
        value: Value,
    },
    /// Dispatch a bounded event handler on an IUI block runtime (validating emitted `HostAction`s).
    IuiDispatchEvent {
        block_id: String,
        handler_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arg: Option<Value>,
    },
    /// Explicit per-block user opt-in toggle for Tier-3 `<HtmlSandbox>` execution (default `false`).
    IuiSetHtmlSandboxOptIn { block_id: String, opted_in: bool },
    /// Configure local daemon provider keys via strictly local-Unix `daemon.configure_provider`.
    /// Raw API keys are NEVER stored in `UiModel` state, section JSON, toasts, or diagnostics.
    ConfigureProviderKeys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gemini_api_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        openai_api_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default_model: Option<String>,
    },
    /// Hot-reload `<home_dir>/daemon.env` via `daemon.reload_config` (`{}`) and refresh readiness.
    ReloadDaemonConfig,
    /// Register the first project workspace (`project.create`) and refresh projects & readiness.
    RegisterFirstProject {
        slug: String,
        repo_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    /// Start a single-use 1-way ephemeral v3 mobile pairing session (`mesh.pair.start`).
    StartMobilePairingV3 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default)]
        include_qr_svg: bool,
        #[serde(default)]
        include_qr_utf8: bool,
    },
    /// Poll status & 6-digit SAS for an active v3 pairing session (`mesh.pair.status`).
    PollMobilePairingV3 { session_id: String },
    /// Cancel an active v3 pairing session (`mesh.pair.cancel`) and clear pairing state.
    CancelMobilePairingV3 { session_id: String },
    /// Open or initialize Chief of Staff, navigate to `UiRoute::ChiefOfStaff`, and optionally send `initial_prompt`.
    LaunchChiefOfStaff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_prompt: Option<String>,
    },
    /// Dismiss the progressive onboarding guide cleanly.
    DismissOnboarding,
    /// Reopen the progressive onboarding guide.
    ReopenOnboarding,
}

/// Typed wire / host input fed into [`UiModel::apply_wire`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "input", rename_all = "snake_case")]
pub enum UiWireInput {
    /// Inbound `ServerFrame` (`RpcResponse` or `EventEnvelope`) from local daemon or remote peer.
    ServerFrame {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        frame: ServerFrame,
    },
    /// Transport-level RPC failure for an in-flight request `id`.
    RpcTransportError {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        code: i32,
        message: String,
    },
    /// Local daemon or remote peer transport connection lifecycle change.
    ConnectionChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        status: ConnectionStatus,
    },
    /// Monotonic logical clock tick injected by the platform shell (`PR-01`, ADR 0011).
    Tick { now_ms: u64 },
    /// Loaded file/artifact preview payload from platform executor.
    FilePreviewLoaded {
        uri: String,
        content: FilePreviewContent,
    },
    /// Inbound full-duplex realtime audio provider event (`[Q-VOICE-PROVIDER-BOUNDARY]`).
    VoiceHost { event: VoiceHostEvent },
    /// Restored persisted preference (theme, sidebar open, show trace).
    PrefLoaded { key: String, value: String },
}

/// Ordered side-effect commands emitted by [`UiModel`] for thin platform shells to execute.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum UiEffect {
    /// Send a JSON-RPC request to the local daemon (`target_peer == None`) or remote peer.
    RpcCall {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_peer: Option<PeerId>,
        method: String,
        params: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Subscribe to live events for `(target_peer, scope)` resuming after `after_seq`.
    SubscribeEvents {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_peer: Option<PeerId>,
        scope: EventScope,
        after_seq: u64,
    },
    /// Unsubscribe from an inactive remote or local event scope.
    UnsubscribeEvents {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_peer: Option<PeerId>,
        scope: EventScope,
    },
    /// Request on-device Ed25519 owner-key signing of an approval decision (`[D70]`).
    SignApprovalDecision {
        approval_id: String,
        dispatch_id: String,
        payload_sha256_hex: String,
        target_peer: PeerId,
        decision: ApprovalDecisionKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Request platform executor to fetch a file or artifact preview.
    RequestFilePreview { source: ArtifactSource },
    /// Persist a lightweight non-sensitive UI preference.
    PersistPref { key: String, value: String },
    /// Copy text to the platform clipboard.
    CopyToClipboard { text: String },
    /// Display a native OS notification for newly arrived urgent items.
    NotifyUser {
        id: String,
        title: String,
        body: String,
        urgent: bool,
    },
    /// Trigger subtle tactile feedback on mobile surfaces supporting haptics.
    HapticFeedback { style: String },
    /// Full-duplex realtime audio voice provider command (`[Q-VOICE-PROVIDER-BOUNDARY]`).
    Voice { command: VoiceEffect },
}

/// Deterministic output returned by every [`UiModel`] transition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UiUpdate {
    pub dirty: DirtySections,
    pub patches: Vec<UiHotPatch>,
    pub effects: Vec<UiEffect>,
}

// ---------------------------------------------------------------------------
// 17 Sectional Pull Projections (Serializable for FFI + Zero-Copy for Rust)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellChromeView {
    pub revision: u64,
    pub layout_mode: LayoutMode,
    pub route: UiRoute,
    pub compact_tab: CompactTab,
    pub can_pop_compact_route: bool,
    pub theme: ThemeMode,
    pub sidebar_open: bool,
    pub inspector_open: bool,
    pub diagnostics_open: bool,
    pub file_drawer_open: bool,
    pub connection: ConnectionStatus,
    pub daemon_connected: bool,
    pub healthy: bool,
    pub inbox_badge_count: usize,
    pub active_agents_count: usize,
    pub total_unread_mentions: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SidebarSwarmNode {
    pub key: SwarmKey,
    pub swarm_id: SwarmId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub active_member_count: usize,
    pub total_member_count: usize,
    pub unread_mentions: usize,
    pub collapsed: bool,
    pub show_retired_workers: bool,
    pub visible_rows: Vec<SwarmTreeRow>,
    pub hidden_retired_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SidebarProjectGroup {
    pub slug: ProjectSlug,
    pub name: String,
    pub is_remote_only: bool,
    pub swarms: Vec<SidebarSwarmNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_node_budget: Option<CrossNodeBudgetSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SidebarTreeView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<UserAgentRecord>,
    pub projects: Vec<SidebarProjectGroup>,
    pub standalone_swarms: Vec<SidebarSwarmNode>,
    pub solo_sessions: Vec<WebSessionSummary>,
    pub reflection_sessions: Vec<WebSessionSummary>,
    pub show_reflections: bool,
    pub active_agents_count: usize,
    pub inbox_badge_count: usize,
    pub mesh_nodes_online: usize,
    pub mesh_nodes_total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxView {
    pub filter: InboxFilter,
    pub loading: bool,
    pub daemon_connected: bool,
    pub healthy: bool,
    pub counts: InboxTierCounts,
    pub filter_counts: InboxFilterCounts,
    pub badge_count: usize,
    pub visible_items: Vec<InboxProjectionItem>,
    pub snoozed_items: Vec<InboxProjectionItem>,
    pub selected_index: usize,
    pub expanded_ids: BTreeSet<String>,
    pub card_errors: BTreeMap<String, String>,
    pub remote_nodes: Vec<RemoteInboxNodeStatus>,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationHeaderView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    pub title: String,
    pub session_state: SessionState,
    pub model_config: ModelConfig,
    pub available_models: Vec<String>,
    pub total_usage: TokenUsage,
    pub target_node: TargetNode,
    pub writability: WritabilityCheck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_peer_label: Option<String>,
    pub transport_path: TransportPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub stream_phase: PeerStreamPhase,
    pub show_trace: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergent_branch: Option<DivergentBranchNotice>,
    pub session_loading: bool,
}

/// Zero-copy borrowed transcript projection for Rust consumers (Web WASM & TUI).
#[derive(Debug)]
pub struct TranscriptView<'a> {
    pub session_id: Option<&'a SessionId>,
    pub items: &'a [WebTranscriptItem],
    pub turn_artifacts: &'a [TurnArtifactItem],
    pub show_trace: bool,
    pub has_older_entries: bool,
    pub loading_older_entries: bool,
    pub session_loading: bool,
    pub transcript_version: u64,
}

/// Owned serializable transcript snapshot for Apple FFI / JSON consumers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    pub items: Vec<WebTranscriptItem>,
    pub turn_artifacts: Vec<TurnArtifactItem>,
    pub show_trace: bool,
    pub has_older_entries: bool,
    pub loading_older_entries: bool,
    pub session_loading: bool,
    pub transcript_version: u64,
}

/// Minimal active-turn streaming tail view (`DirtySections::STREAMING_TAIL`, 60fps hot path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingTailView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    pub streaming: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<AssistantTurnView>,
    pub markdown_split: MarkdownSplit,
    pub transcript_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposerView {
    pub text: String,
    pub text_version: u64,
    pub mode: PromptMode,
    pub busy: bool,
    pub writability: WritabilityCheck,
    pub queued_prompts: Vec<QueuedPromptChip>,
    pub board_urgent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashCommandItemView {
    pub name: String,
    pub usage: String,
    pub description: String,
    pub takes_arg: bool,
}

impl From<&SlashCommandSpec> for SlashCommandItemView {
    fn from(spec: &SlashCommandSpec) -> Self {
        Self {
            name: spec.name.to_owned(),
            usage: spec.usage.to_owned(),
            description: spec.description.to_owned(),
            takes_arg: spec.takes_arg,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashMenuView {
    pub visible: bool,
    pub selected_index: usize,
    pub items: Vec<SlashCommandItemView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_key: Option<SwarmKey>,
    pub messages: Vec<BoardMessage>,
    pub message_views: BTreeMap<u64, BoardMessageView>,
    pub visible_limit: usize,
    pub cards: Vec<WebCardView>,
    pub artifact_filter: ArtifactBoardFilter,
    pub loading: bool,
    pub writability: WritabilityCheck,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentsRosterView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_key: Option<SwarmKey>,
    pub rows: Vec<SwarmTreeRow>,
    pub show_retired: bool,
    pub query: String,
    pub status_filter: String,
    pub active_count: usize,
    pub total_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNodeRowView {
    pub entry_id: epsilon_proto::EntryId,
    pub parent_id: Option<epsilon_proto::EntryId>,
    pub depth: usize,
    pub prefix: String,
    pub kind_badge: String,
    pub label: String,
    pub is_active_branch: bool,
    pub is_head: bool,
    pub is_selected: bool,
    pub is_fork_point: bool,
}

impl From<TreeNodeRow> for TreeNodeRowView {
    fn from(r: TreeNodeRow) -> Self {
        Self {
            entry_id: r.entry_id,
            parent_id: r.parent_id,
            depth: r.depth,
            prefix: r.prefix,
            kind_badge: r.kind_badge.to_owned(),
            label: r.label,
            is_active_branch: r.is_active_branch,
            is_head: r.is_head,
            is_selected: r.is_selected,
            is_fork_point: r.is_fork_point,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectorView {
    pub open: bool,
    pub tab: InspectorTab,
    pub tasks: Vec<TaskInfo>,
    pub tree_rows: Vec<TreeNodeRowView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDrawerView {
    pub drawer: ArtifactDrawerState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaletteView {
    pub open: bool,
    pub query: String,
    pub selected_index: usize,
    pub items: Vec<PaletteItemView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaletteItemView {
    pub category: String,
    pub title: String,
    pub subtitle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
}

impl From<PaletteItem> for PaletteItemView {
    fn from(item: PaletteItem) -> Self {
        Self {
            category: item.category.to_owned(),
            title: item.title,
            subtitle: item.subtitle,
            badge: item.badge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModalView {
    pub active_modal: ActiveModal,
    pub slug: String,
    pub tasks: Vec<TaskInfo>,
    pub tasks_filter: String,
    pub tree_rows: Vec<TreeNodeRowView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsView {
    pub open: bool,
    pub loading: bool,
    pub refresh_count: u64,
    pub connection: ConnectionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_info: Option<DaemonInfoSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_status: Option<MeshStatusSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_policy: Option<InboundPolicySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_summary: Option<BudgetSummarySnapshot>,
    pub peers: Vec<JoinedPeerSummary>,
    pub recent_errors: Vec<DiagnosticErrorEntry>,
    pub snapshot_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastItem {
    pub message: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ToastsView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<ToastItem>,
}

// ---------------------------------------------------------------------------
// Unified Pure-Rust UiModel State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingModelRpc {
    ConfigureProvider,
    ReloadDaemonConfig,
    RegisterFirstProject,
    StartMobilePairingV3,
    PollMobilePairingV3 {
        session_id: String,
    },
    CancelMobilePairingV3 {
        session_id: String,
    },
    RespondToCard {
        card_id: String,
        target_peer: Option<PeerId>,
    },
}

/// Single authoritative cross-client logical UI model (`ADR 0025`).
#[derive(Debug, Clone)]
pub struct UiModel {
    state: WebUiState,
    capabilities: SurfaceCapabilities,
    compact_tab: CompactTab,
    compact_nav_stack: Vec<UiRoute>,
    revision: u64,
    known_urgent_inbox_ids: BTreeSet<String>,
    iui: IuiManager,
    onboarding: OnboardingState,
    pending_model_rpcs: BTreeMap<u64, PendingModelRpc>,
}

impl UiModel {
    /// Construct a fresh deterministic `UiModel` for `surface` at logical timestamp `now_ms`.
    pub fn new(surface: SurfaceCapabilities, now_ms: u64) -> Self {
        let mut state = WebUiState::new();
        state.now_ms = now_ms;
        let _ = state.take_dirty_mask();
        Self {
            state,
            capabilities: surface,
            compact_tab: CompactTab::Inbox,
            compact_nav_stack: Vec::new(),
            revision: 0,
            known_urgent_inbox_ids: BTreeSet::new(),
            iui: IuiManager::new(),
            onboarding: OnboardingState::default(),
            pending_model_rpcs: BTreeMap::new(),
        }
    }

    /// Borrow the underlying canonical [`WebUiState`] for direct Rust surface access (Web/TUI).
    pub fn state(&self) -> &WebUiState {
        &self.state
    }

    /// Mutably borrow the underlying [`WebUiState`] when thin Rust shells perform local adjustments.
    pub fn state_mut(&mut self) -> &mut WebUiState {
        &mut self.state
    }

    /// Current surface capabilities.
    pub fn capabilities(&self) -> SurfaceCapabilities {
        self.capabilities
    }

    /// Current derived [`LayoutMode`].
    pub fn layout_mode(&self) -> LayoutMode {
        self.capabilities.layout_mode()
    }

    /// Monotonic state revision incremented on every non-empty update.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Current logical clock (`now_ms`) injected via [`UiModel::new`] and [`UiWireInput::Tick`].
    pub fn now_ms(&self) -> u64 {
        self.state.now_ms
    }

    /// Update injected surface capabilities (startup, resize, rotation).
    pub fn set_capabilities(&mut self, caps: SurfaceCapabilities) -> UiUpdate {
        if self.capabilities == caps {
            return UiUpdate::default();
        }
        self.capabilities = caps;
        self.revision = self.revision.saturating_add(1);
        UiUpdate {
            dirty: DirtySections::SHELL_CHROME
                .union(DirtySections::FILE_DRAWER)
                .union(DirtySections::VOICE_BAR),
            patches: Vec::new(),
            effects: Vec::new(),
        }
    }

    /// Bootstrap initial daemon snapshots & global event subscription (`UiModel::bootstrap`).
    pub fn bootstrap(&mut self) -> UiUpdate {
        let mut transport = QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
        self.state.bootstrap(&mut transport);
        let mut effects = drain_transport_effects(&mut transport, None);
        // Ensure canonical Global subscription is tracked in multi-node watermark map.
        let global_key = PeerSubscriptionKey {
            peer_id: None,
            scope: EventScope::Global,
        };
        let after_seq = self
            .state
            .peer_subscriptions
            .get(&global_key)
            .map(|r| r.last_seen_seq)
            .unwrap_or(0);
        self.state.peer_subscriptions.insert(
            global_key,
            PeerSubscriptionRecord {
                last_seen_seq: after_seq,
                active: true,
                phase: PeerStreamPhase::Live {
                    transport_path: TransportPath::Local,
                    rtt_ms: Some(0),
                    last_seen_seq: after_seq,
                },
            },
        );
        if !effects.iter().any(|e| {
            matches!(
                e,
                UiEffect::SubscribeEvents {
                    scope: EventScope::Global,
                    ..
                }
            )
        }) {
            effects.push(UiEffect::SubscribeEvents {
                target_peer: None,
                scope: EventScope::Global,
                after_seq,
            });
        }
        self.finish_update(DirtySections::ALL, effects)
    }

    /// Dispatch a user or host [`UiIntent`] and return dirty sections, hot patches, and ordered effects.
    pub fn dispatch(&mut self, intent: UiIntent) -> UiUpdate {
        match intent {
            UiIntent::Ui(ev) => {
                let before_route = self.current_route();
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                self.state.handle_ui_event(ev, &mut transport);
                let after_route = self.current_route();
                if self.layout_mode() == LayoutMode::CompactTabs && before_route != after_route {
                    self.compact_nav_stack.push(before_route);
                    if self.compact_nav_stack.len() > 16 {
                        self.compact_nav_stack.remove(0);
                    }
                    self.compact_tab = Self::compact_tab_for_route(&after_route);
                }
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty);
                self.finish_update(dirty, effects)
            }
            UiIntent::SelectCompactTab { tab } => {
                self.compact_tab = tab;
                self.compact_nav_stack.clear();
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                match tab {
                    CompactTab::Inbox => {
                        self.state
                            .handle_ui_event(UiEvent::OpenInbox, &mut transport);
                    }
                    CompactTab::Swarms => {
                        self.state.active_view = WebView::Swarm;
                    }
                    CompactTab::Chat => {
                        self.state.active_view = WebView::Transcript;
                    }
                    CompactTab::Voice => {}
                }
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty)
                    .union(DirtySections::SHELL_CHROME)
                    .union(DirtySections::VOICE_BAR);
                self.finish_update(dirty, effects)
            }
            UiIntent::PopCompactRoute => {
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                if let Some(prev) = self.compact_nav_stack.pop() {
                    self.apply_route(prev, &mut transport);
                }
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty).union(DirtySections::SHELL_CHROME);
                self.finish_update(dirty, effects)
            }
            UiIntent::OpenArtifactSource { source } => {
                match &source {
                    ArtifactSource::WorkspaceFile { path, .. }
                    | ArtifactSource::SpilledLog { path, .. } => {
                        if let Err(err) = validate_artifact_rel_path(path) {
                            self.state.artifact_drawer.open = true;
                            self.state.artifact_drawer.loading = false;
                            self.state.artifact_drawer.error = Some(err.to_owned());
                            self.state.status_banner = Some(format!("Blocked invalid path: {err}"));
                            self.state.status_banner_is_error = true;
                            return self.finish_update(
                                DirtySections::FILE_DRAWER.union(DirtySections::TOASTS),
                                Vec::new(),
                            );
                        }
                    }
                    ArtifactSource::BoardArtifactCard { .. } | ArtifactSource::GitDiff { .. } => {}
                }
                self.state.artifact_drawer.open = true;
                self.state.artifact_drawer.loading = true;
                self.state.artifact_drawer.error = None;
                self.state.artifact_drawer.enforce_tab_bound();
                self.finish_update(
                    DirtySections::FILE_DRAWER.union(DirtySections::SHELL_CHROME),
                    vec![UiEffect::RequestFilePreview { source }],
                )
            }
            UiIntent::CloseFileDrawer => {
                self.state.artifact_drawer.close();
                self.finish_update(
                    DirtySections::FILE_DRAWER.union(DirtySections::SHELL_CHROME),
                    Vec::new(),
                )
            }
            UiIntent::StartVoiceSession {
                target,
                provider_hint,
            } => {
                // Fail-closed ADR 0024 writable-peer enforcement on voice targets!
                let resolved_peer = target
                    .peer_id()
                    .cloned()
                    .or_else(|| self.state.active_target_node().peer_id().cloned());
                let target_node = match &resolved_peer {
                    Some(p) => TargetNode::Remote(p.clone()),
                    None => TargetNode::Local,
                };
                if let WritabilityCheck::ReadOnly { reason } = self
                    .state
                    .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer)
                {
                    self.state.status_banner = Some(reason.user_message().to_owned());
                    self.state.status_banner_is_error = true;
                    return self.finish_update(
                        DirtySections::VOICE_BAR.union(DirtySections::TOASTS),
                        Vec::new(),
                    );
                }
                let session_ctx = self
                    .state
                    .active_session_id
                    .as_ref()
                    .map(|s| s.as_str().to_owned());
                let now_ms = self.state.now_ms;
                let voice_effects = self.state.voice_bar.start_session(
                    target,
                    session_ctx,
                    resolved_peer,
                    provider_hint,
                    now_ms,
                );
                let effects = voice_effects
                    .into_iter()
                    .map(|command| UiEffect::Voice { command })
                    .collect();
                self.finish_update(DirtySections::VOICE_BAR, effects)
            }
            UiIntent::StopVoiceSession => {
                let effects = self
                    .state
                    .voice_bar
                    .stop_session()
                    .into_iter()
                    .map(|command| UiEffect::Voice { command })
                    .collect();
                self.finish_update(DirtySections::VOICE_BAR, effects)
            }
            UiIntent::SetVoiceMicMuted { muted } => {
                let effects = self
                    .state
                    .voice_bar
                    .set_mic_muted(muted)
                    .into_iter()
                    .map(|command| UiEffect::Voice { command })
                    .collect();
                self.finish_update(DirtySections::VOICE_BAR, effects)
            }
            UiIntent::VoiceBargeIn => {
                let effects = self
                    .state
                    .voice_bar
                    .barge_in()
                    .into_iter()
                    .map(|command| UiEffect::Voice { command })
                    .collect();
                self.finish_update(DirtySections::VOICE_BAR, effects)
            }
            UiIntent::VoiceSendText { text } => {
                if text.trim().is_empty() || !self.state.voice_bar.is_active() {
                    return UiUpdate::default();
                }
                self.finish_update(
                    DirtySections::VOICE_BAR,
                    vec![UiEffect::Voice {
                        command: VoiceEffect::SendTextTurn { text },
                    }],
                )
            }
            UiIntent::ResolveVoiceToolConfirmation { call_id, approved } => {
                let now_ms = self.state.now_ms;
                let effects = self
                    .state
                    .voice_bar
                    .resolve_tool_confirmation(&call_id, approved, now_ms)
                    .into_iter()
                    .map(|command| UiEffect::Voice { command })
                    .collect();
                self.finish_update(DirtySections::VOICE_BAR, effects)
            }
            UiIntent::SnoozeInboxItem {
                card_id,
                duration_ms,
                peer_id,
            } => {
                // Uses injected logical clock `self.state.now_ms` (fixes TUI stale-snapshot snooze bug #8!)
                let target_node = match &peer_id {
                    Some(p) => TargetNode::Remote(p.clone()),
                    None => TargetNode::Local,
                };
                if let WritabilityCheck::ReadOnly { reason } = self
                    .state
                    .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer)
                {
                    self.state.status_banner = Some(reason.user_message().to_owned());
                    self.state.status_banner_is_error = true;
                    return self.finish_update(
                        DirtySections::INBOX.union(DirtySections::TOASTS),
                        Vec::new(),
                    );
                }
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                self.state.handle_ui_event(
                    UiEvent::SnoozeCard {
                        card_id,
                        duration_ms: Some(duration_ms),
                        now_ms: Some(self.state.now_ms),
                        peer_id,
                    },
                    &mut transport,
                );
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty)
                    .union(DirtySections::INBOX)
                    .union(DirtySections::SHELL_CHROME);
                self.finish_update(dirty, effects)
            }
            UiIntent::UnsnoozeInboxItem { card_id, peer_id } => {
                let target_node = match &peer_id {
                    Some(p) => TargetNode::Remote(p.clone()),
                    None => TargetNode::Local,
                };
                if let WritabilityCheck::ReadOnly { reason } = self
                    .state
                    .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer)
                {
                    self.state.status_banner = Some(reason.user_message().to_owned());
                    self.state.status_banner_is_error = true;
                    return self.finish_update(
                        DirtySections::INBOX.union(DirtySections::TOASTS),
                        Vec::new(),
                    );
                }
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                self.state
                    .handle_ui_event(UiEvent::UnsnoozeCard { card_id, peer_id }, &mut transport);
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty)
                    .union(DirtySections::INBOX)
                    .union(DirtySections::SHELL_CHROME);
                self.finish_update(dirty, effects)
            }
            UiIntent::ReconnectCatchUp => {
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                self.state.connection = ConnectionStatus::Connected;
                self.state.resubscribe_after_reconnect(&mut transport);
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty)
                    .union(DirtySections::SHELL_CHROME)
                    .union(DirtySections::CONVERSATION_HEADER);
                self.finish_update(dirty, effects)
            }
            UiIntent::DismissToast => {
                self.state.status_banner = None;
                self.state.status_banner_is_error = false;
                self.finish_update(
                    DirtySections::TOASTS.union(DirtySections::SHELL_CHROME),
                    Vec::new(),
                )
            }
            UiIntent::IuiSetState {
                block_id,
                key,
                value,
            } => match self.iui.set_state(&block_id, &key, value) {
                Ok(()) => self.finish_update(DirtySections::IUI, Vec::new()),
                Err(err) => {
                    self.state.set_error_banner(err);
                    self.finish_update(DirtySections::IUI.union(DirtySections::TOASTS), Vec::new())
                }
            },
            UiIntent::IuiDispatchEvent {
                block_id,
                handler_name,
                arg,
            } => match self.iui.dispatch_event(&block_id, &handler_name, arg) {
                Ok(actions) => {
                    let mut dirty = DirtySections::IUI;
                    let mut effects = Vec::new();
                    for action in actions {
                        self.apply_validated_iui_host_action(action, &mut dirty, &mut effects);
                    }
                    self.finish_update(dirty, effects)
                }
                Err(err) => {
                    self.state.set_error_banner(err);
                    self.finish_update(DirtySections::IUI.union(DirtySections::TOASTS), Vec::new())
                }
            },
            UiIntent::IuiSetHtmlSandboxOptIn { block_id, opted_in } => {
                match self.iui.set_html_sandbox_opt_in(&block_id, opted_in) {
                    Ok(()) => self.finish_update(DirtySections::IUI, Vec::new()),
                    Err(err) => {
                        self.state.set_error_banner(err);
                        self.finish_update(
                            DirtySections::IUI.union(DirtySections::TOASTS),
                            Vec::new(),
                        )
                    }
                }
            }
            UiIntent::ConfigureProviderKeys {
                gemini_api_key,
                openai_api_key,
                default_model,
            } => {
                // CRITICAL SECURITY: NEVER store raw API keys in UiModel state, toasts, or diagnostics!
                let mut params = serde_json::Map::new();
                if let Some(k) = gemini_api_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    params.insert("gemini_api_key".to_owned(), Value::String(k.to_owned()));
                }
                if let Some(k) = openai_api_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    params.insert("openai_api_key".to_owned(), Value::String(k.to_owned()));
                }
                if let Some(m) = default_model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    params.insert("default_model".to_owned(), Value::String(m.to_owned()));
                }
                if params.is_empty() {
                    self.state
                        .set_error_banner("Enter a Gemini or OpenAI API key, or a default model.");
                    return self.finish_update(
                        DirtySections::ONBOARDING.union(DirtySections::TOASTS),
                        Vec::new(),
                    );
                }
                let id = self.state.alloc_ui_model_rpc_id();
                self.pending_model_rpcs
                    .insert(id, PendingModelRpc::ConfigureProvider);
                self.onboarding.reload_in_flight = true;
                self.onboarding.last_reload_error = None;
                self.finish_update(
                    DirtySections::ONBOARDING,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: None,
                        method: "daemon.configure_provider".to_owned(),
                        params: Value::Object(params),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::ReloadDaemonConfig => {
                let id = self.state.alloc_ui_model_rpc_id();
                self.pending_model_rpcs
                    .insert(id, PendingModelRpc::ReloadDaemonConfig);
                self.onboarding.reload_in_flight = true;
                self.onboarding.last_reload_error = None;
                self.finish_update(
                    DirtySections::ONBOARDING,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: None,
                        method: "daemon.reload_config".to_owned(),
                        params: json!({}),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::RegisterFirstProject {
                slug,
                repo_path,
                title,
            } => {
                let slug_t = slug.trim();
                let path_t = repo_path.trim();
                if slug_t.is_empty() || path_t.is_empty() {
                    self.state
                        .set_error_banner("Project slug and repository path are required.");
                    return self.finish_update(
                        DirtySections::ONBOARDING.union(DirtySections::TOASTS),
                        Vec::new(),
                    );
                }
                let mut params = serde_json::Map::new();
                params.insert("slug".to_owned(), Value::String(slug_t.to_owned()));
                params.insert("repo_path".to_owned(), Value::String(path_t.to_owned()));
                if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    params.insert("title".to_owned(), Value::String(t.to_owned()));
                }
                let id = self.state.alloc_ui_model_rpc_id();
                self.pending_model_rpcs
                    .insert(id, PendingModelRpc::RegisterFirstProject);
                self.finish_update(
                    DirtySections::ONBOARDING,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: None,
                        method: "project.create".to_owned(),
                        params: Value::Object(params),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::StartMobilePairingV3 {
                label,
                include_qr_svg,
                include_qr_utf8,
            } => {
                let mut params = serde_json::Map::new();
                if let Some(lbl) = label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    params.insert("label".to_owned(), Value::String(lbl.to_owned()));
                }
                params.insert("include_qr_svg".to_owned(), Value::Bool(include_qr_svg));
                params.insert("include_qr_utf8".to_owned(), Value::Bool(include_qr_utf8));
                let id = self.state.alloc_ui_model_rpc_id();
                self.pending_model_rpcs
                    .insert(id, PendingModelRpc::StartMobilePairingV3);
                self.onboarding.pairing.in_flight = true;
                self.onboarding.pairing.error = None;
                self.finish_update(
                    DirtySections::ONBOARDING,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: None,
                        method: "mesh.pair.start".to_owned(),
                        params: Value::Object(params),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::PollMobilePairingV3 { session_id } => {
                let sid = session_id.trim().to_owned();
                if sid.is_empty() {
                    return UiUpdate::default();
                }
                let id = self.state.alloc_ui_model_rpc_id();
                self.pending_model_rpcs.insert(
                    id,
                    PendingModelRpc::PollMobilePairingV3 {
                        session_id: sid.clone(),
                    },
                );
                self.finish_update(
                    DirtySections::ONBOARDING,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: None,
                        method: "mesh.pair.status".to_owned(),
                        params: json!({ "session_id": sid }),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::CancelMobilePairingV3 { session_id } => {
                let sid = session_id.trim().to_owned();
                self.onboarding.pairing = PairingV3View::default();
                if sid.is_empty() {
                    return self.finish_update(DirtySections::ONBOARDING, Vec::new());
                }
                let id = self.state.alloc_ui_model_rpc_id();
                self.pending_model_rpcs.insert(
                    id,
                    PendingModelRpc::CancelMobilePairingV3 {
                        session_id: sid.clone(),
                    },
                );
                self.finish_update(
                    DirtySections::ONBOARDING,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: None,
                        method: "mesh.pair.cancel".to_owned(),
                        params: json!({ "session_id": sid }),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::LaunchChiefOfStaff { initial_prompt } => {
                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                self.state.active_view = WebView::Transcript;
                let prompt_opt = initial_prompt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if let Some(ua) = self.state.user_agent.clone() {
                    let sid = ua.session_id.clone();
                    self.state.active_session_id = Some(sid.clone());
                    let _ = self.state.dispatch_action(
                        WebAction::OpenSession {
                            session_id: sid.clone(),
                        },
                        &mut transport,
                    );
                    if let Some(prompt) = prompt_opt {
                        let _ = self.state.dispatch_action(
                            WebAction::SendPrompt {
                                session_id: sid,
                                text: prompt,
                                mode: PromptMode::Normal,
                            },
                            &mut transport,
                        );
                    }
                } else {
                    if let Some(prompt) = prompt_opt {
                        self.state
                            .enqueue_pending_cos_prompt(prompt, PromptMode::Normal);
                    }
                    if !self.state.has_in_flight_user_agent_init() {
                        let server_id = self
                            .state
                            .local_peer_id
                            .as_ref()
                            .map(|p| p.as_str().to_owned())
                            .unwrap_or_else(|| "local".to_owned());
                        let _ = self.state.dispatch_action(
                            WebAction::UserAgentInit {
                                server_id,
                                model: None,
                            },
                            &mut transport,
                        );
                    }
                }
                let effects = drain_transport_effects(&mut transport, None);
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty)
                    .union(DirtySections::SHELL_CHROME)
                    .union(DirtySections::ONBOARDING);
                self.finish_update(dirty, effects)
            }
            UiIntent::DismissOnboarding => {
                self.onboarding.dismissed = true;
                if self.state.active_modal == ActiveModal::Onboarding {
                    self.state.active_modal = ActiveModal::None;
                }
                self.finish_update(
                    DirtySections::ONBOARDING
                        .union(DirtySections::MODAL)
                        .union(DirtySections::SHELL_CHROME),
                    Vec::new(),
                )
            }
            UiIntent::ReopenOnboarding => {
                self.onboarding.dismissed = false;
                self.finish_update(
                    DirtySections::ONBOARDING.union(DirtySections::SHELL_CHROME),
                    Vec::new(),
                )
            }
        }
    }

    /// Apply an inbound wire frame, transport status, logical clock tick, or host event.
    pub fn apply_wire(&mut self, input: UiWireInput) -> UiUpdate {
        match input {
            UiWireInput::ServerFrame { peer_id, frame } => {
                // Intercept responses to UiModel-owned onboarding & IUI RPCs first.
                if let ServerFrame::Response(ref resp) = frame
                    && let RpcId::Number(req_id) = resp.id
                    && let Some(pending) = self.pending_model_rpcs.remove(&req_id)
                {
                    return self.handle_model_rpc_response(pending, &resp.outcome);
                }

                // Multi-node watermark deduplication (`PR-05`, ADR 0024):
                if let ServerFrame::Event(env) = &frame {
                    let key = PeerSubscriptionKey {
                        peer_id: peer_id.clone(),
                        scope: env.scope.clone(),
                    };
                    let rec = self.state.peer_subscriptions.entry(key).or_default();
                    if env.seq > 0 && env.seq <= rec.last_seen_seq {
                        return UiUpdate::default();
                    }
                    if env.seq > rec.last_seen_seq {
                        rec.last_seen_seq = env.seq;
                    }
                    rec.active = true;
                    let prev_live = matches!(rec.phase, PeerStreamPhase::Live { .. });
                    rec.phase = PeerStreamPhase::Live {
                        transport_path: if peer_id.is_some() {
                            TransportPath::DirectQuic
                        } else {
                            TransportPath::Local
                        },
                        rtt_ms: None,
                        last_seen_seq: rec.last_seen_seq,
                    };
                    if !prev_live {
                        self.state.dirty_mask |= DIRTY_HEADER;
                    }
                }

                // Capture IUI streaming event metadata before WebUiState consumes `frame`.
                let iui_event = match &frame {
                    ServerFrame::Event(env) => match &env.event {
                        DaemonEvent::TurnTextDelta { session_id, delta } => {
                            Some((0u8, session_id.clone(), delta.clone()))
                        }
                        DaemonEvent::TurnCompleted {
                            session_id,
                            entry_id,
                            ..
                        } => Some((1u8, session_id.clone(), entry_id.as_str().to_owned())),
                        DaemonEvent::TurnError { session_id, .. } => {
                            Some((2u8, session_id.clone(), String::new()))
                        }
                        _ => None,
                    },
                    _ => None,
                };

                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                self.state.apply_server_frame(frame);
                self.state.flush_followups(&mut transport);
                let mut effects = drain_transport_effects(&mut transport, peer_id);

                let mut extra_dirty = DirtySections::NONE;
                if let Some((kind, sid, payload)) = iui_event
                    && self.state.is_active_session(&sid)
                {
                    match kind {
                        0 => {
                            let updated = self.iui.push_streaming_delta(sid.as_str(), &payload);
                            if !updated.is_empty() {
                                for bid in &updated {
                                    self.state.push_iui_hot_patch(bid, bid);
                                }
                                extra_dirty = extra_dirty
                                    .union(DirtySections::IUI)
                                    .union(DirtySections::STREAMING_TAIL);
                            }
                        }
                        1 => {
                            let full_text = self
                                .state
                                .transcript
                                .iter()
                                .rev()
                                .find_map(|item| match item {
                                    WebTranscriptItem::AssistantTurn(t)
                                        if t.id.as_ref().map(|id| id.as_str())
                                            == Some(payload.as_str()) =>
                                    {
                                        Some(t.text.clone())
                                    }
                                    _ => None,
                                })
                                .unwrap_or_default();
                            if self
                                .iui
                                .finalize_streaming_turn(sid.as_str(), &payload, &full_text)
                            {
                                extra_dirty = extra_dirty.union(DirtySections::IUI);
                            }
                        }
                        2 => {
                            self.iui.clear_streaming_turn(sid.as_str());
                            extra_dirty = extra_dirty.union(DirtySections::IUI);
                        }
                        _ => {}
                    }
                }

                // Emit NotifyUser effects for newly arrived urgent inbox approvals (`OPP-07`).
                for item in &self.state.inbox_projection.items {
                    if item.tier == epsilon_proto::InboxTier::NeedsApproval
                        && self.known_urgent_inbox_ids.insert(item.id.clone())
                    {
                        effects.push(UiEffect::NotifyUser {
                            id: item.id.clone(),
                            title: item.title.clone(),
                            body: item.summary.clone(),
                            urgent: true,
                        });
                    }
                }

                let raw_dirty = self.state.take_dirty_mask();
                if (raw_dirty & DIRTY_TRANSCRIPT) != 0 {
                    let active_sid = self.state.active_session_id.as_ref().map(|s| s.as_str());
                    if self.iui.sync_transcript(active_sid, &self.state.transcript) {
                        extra_dirty = extra_dirty.union(DirtySections::IUI);
                    }
                }
                if (raw_dirty & (DIRTY_SIDEBAR | DIRTY_DIAGNOSTICS | DIRTY_SHELL)) != 0 {
                    extra_dirty = extra_dirty.union(DirtySections::ONBOARDING);
                }
                let dirty = Self::expand_dirty_mask(raw_dirty).union(extra_dirty);
                self.finish_update(dirty, effects)
            }
            UiWireInput::RpcTransportError {
                id,
                peer_id: _,
                code,
                message,
            } => {
                let frame = ServerFrame::Response(epsilon_proto::RpcResponse::err(
                    epsilon_proto::RpcId::from(id),
                    epsilon_proto::RpcError::new(code, message),
                ));
                self.apply_wire(UiWireInput::ServerFrame {
                    peer_id: None,
                    frame,
                })
            }
            UiWireInput::ConnectionChanged { peer_id, status } => {
                let mut effects = Vec::new();
                if peer_id.is_none() {
                    let prev = self.state.connection.clone();
                    self.state.connection = status.clone();
                    if matches!(status, ConnectionStatus::Disconnected { .. }) {
                        self.state.on_local_disconnect();
                        self.onboarding.reload_in_flight = false;
                        self.onboarding.pairing.in_flight = false;
                        self.pending_model_rpcs.retain(|_, rpc| {
                            matches!(
                                rpc,
                                PendingModelRpc::RespondToCard {
                                    target_peer: Some(_),
                                    ..
                                }
                            )
                        });
                    } else if status == ConnectionStatus::Connected
                        && prev != ConnectionStatus::Connected
                    {
                        let mut transport =
                            QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                        self.state.resubscribe_after_reconnect(&mut transport);
                        effects.extend(drain_transport_effects(&mut transport, None));
                    }
                } else if let Some(pid) = peer_id {
                    for (k, rec) in &mut self.state.peer_subscriptions {
                        if k.peer_id.as_ref() == Some(&pid) {
                            rec.phase = match &status {
                                ConnectionStatus::Connected => PeerStreamPhase::Live {
                                    transport_path: TransportPath::DirectQuic,
                                    rtt_ms: None,
                                    last_seen_seq: rec.last_seen_seq,
                                },
                                ConnectionStatus::Connecting => {
                                    PeerStreamPhase::Connecting { attempt: 1 }
                                }
                                ConnectionStatus::Reconnecting { attempt } => {
                                    PeerStreamPhase::Connecting { attempt: *attempt }
                                }
                                ConnectionStatus::Disconnected { reason } => {
                                    PeerStreamPhase::PollingFallback {
                                        reason: reason.clone(),
                                        poll_interval_ms: 5_000,
                                        next_poll_at_ms: self.state.now_ms.saturating_add(5_000),
                                    }
                                }
                            };
                        }
                    }
                }
                let raw_dirty = self.state.take_dirty_mask();
                let dirty = Self::expand_dirty_mask(raw_dirty)
                    .union(DirtySections::SHELL_CHROME)
                    .union(DirtySections::CONVERSATION_HEADER)
                    .union(DirtySections::DIAGNOSTICS)
                    .union(DirtySections::ONBOARDING)
                    .union(DirtySections::INBOX);
                self.finish_update(dirty, effects)
            }
            UiWireInput::Tick { now_ms } => {
                if now_ms > self.state.now_ms {
                    self.state.now_ms = now_ms;
                }
                UiUpdate::default()
            }
            UiWireInput::FilePreviewLoaded { uri, content } => {
                self.state.artifact_drawer.open = true;
                self.state.artifact_drawer.loading = false;
                self.state.artifact_drawer.uri = Some(uri);
                match content {
                    FilePreviewContent::Loading => {
                        self.state.artifact_drawer.loading = true;
                    }
                    FilePreviewContent::Text {
                        text, truncated, ..
                    } => {
                        let clipped = if text.len() > crate::artifact_state::MAX_TEXT_PREVIEW_BYTES
                        {
                            let mut end = crate::artifact_state::MAX_TEXT_PREVIEW_BYTES;
                            while !text.is_char_boundary(end) && end > 0 {
                                end -= 1;
                            }
                            self.state.artifact_drawer.truncated = true;
                            text[..end].to_owned()
                        } else {
                            self.state.artifact_drawer.truncated = truncated;
                            text
                        };
                        self.state.artifact_drawer.total_lines =
                            Some(clipped.lines().count() as u32);
                        self.state.artifact_drawer.content_text = Some(clipped);
                        self.state.artifact_drawer.content_data_uri = None;
                        self.state.artifact_drawer.error = None;
                    }
                    FilePreviewContent::Image {
                        mime_type,
                        base64_data,
                    } => {
                        if let Some(uri) =
                            crate::sanitize::build_safe_image_data_uri(&mime_type, &base64_data)
                        {
                            self.state.artifact_drawer.content_data_uri = Some(uri);
                            self.state.artifact_drawer.content_text = None;
                            self.state.artifact_drawer.error = None;
                        } else {
                            self.state.artifact_drawer.content_data_uri = None;
                            self.state.artifact_drawer.error =
                                Some("Rejected unsafe or malformed raster image".to_owned());
                        }
                    }
                    FilePreviewContent::BinaryMeta {
                        mime_type,
                        byte_len,
                        sha256_prefix,
                    } => {
                        self.state.artifact_drawer.content_text = Some(format!(
                            "Binary artifact ({mime_type}, {byte_len} bytes{})",
                            sha256_prefix
                                .as_deref()
                                .map(|s| format!(", sha256:{s}"))
                                .unwrap_or_default()
                        ));
                        self.state.artifact_drawer.content_data_uri = None;
                        self.state.artifact_drawer.error = None;
                    }
                    FilePreviewContent::Error { message } => {
                        self.state.artifact_drawer.error = Some(message);
                    }
                }
                self.finish_update(DirtySections::FILE_DRAWER, Vec::new())
            }
            UiWireInput::VoiceHost { event } => {
                let now_ms = self.state.now_ms;
                let effects = self
                    .state
                    .voice_bar
                    .apply_host_event(event, now_ms)
                    .into_iter()
                    .map(|command| UiEffect::Voice { command })
                    .collect();
                self.finish_update(DirtySections::VOICE_BAR, effects)
            }
            UiWireInput::PrefLoaded { key, value } => {
                match key.as_str() {
                    "theme" => {
                        self.state.theme = if value.eq_ignore_ascii_case("light") {
                            ThemeMode::Light
                        } else {
                            ThemeMode::Dark
                        };
                    }
                    "sidebar_open" => {
                        self.state.sidebar_open = value != "false" && value != "0";
                    }
                    "show_trace" => {
                        self.state.show_trace = value == "true" || value == "1";
                    }
                    _ => return UiUpdate::default(),
                }
                self.finish_update(
                    DirtySections::SHELL_CHROME.union(DirtySections::TRANSCRIPT_FULL),
                    Vec::new(),
                )
            }
        }
    }

    /// Derive the current canonical [`UiRoute`].
    pub fn current_route(&self) -> UiRoute {
        match self.state.active_view {
            WebView::Inbox => UiRoute::Inbox,
            WebView::Swarm => {
                if let Some(key) = self.state.active_swarm_key() {
                    UiRoute::Swarm {
                        key,
                        tab: self.state.swarm_tab,
                    }
                } else {
                    UiRoute::Inbox
                }
            }
            WebView::Transcript => {
                if let Some(sid) = &self.state.active_session_id {
                    if self.state.is_user_agent_session(sid) {
                        UiRoute::ChiefOfStaff {
                            peer_id: self
                                .state
                                .remote_session_view
                                .as_ref()
                                .map(|r| r.peer_id.clone()),
                        }
                    } else if let Some(key) = self.state.active_swarm_key()
                        && self.state.swarm_tab == SwarmTab::Chat
                    {
                        UiRoute::Swarm {
                            key,
                            tab: SwarmTab::Chat,
                        }
                    } else {
                        UiRoute::Session {
                            peer_id: self
                                .state
                                .remote_session_view
                                .as_ref()
                                .map(|r| r.peer_id.clone()),
                            session_id: sid.clone(),
                        }
                    }
                } else {
                    UiRoute::ChiefOfStaff { peer_id: None }
                }
            }
            WebView::Tree | WebView::Sessions => {
                if let Some(sid) = &self.state.active_session_id {
                    UiRoute::Session {
                        peer_id: self
                            .state
                            .remote_session_view
                            .as_ref()
                            .map(|r| r.peer_id.clone()),
                        session_id: sid.clone(),
                    }
                } else {
                    UiRoute::ChiefOfStaff { peer_id: None }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // 17 Sectional Pull Projections
    // -----------------------------------------------------------------------

    pub fn shell_chrome_view(&self) -> ShellChromeView {
        let total_unread_mentions: usize = self
            .state
            .unread_mentions_by_swarm
            .values()
            .flat_map(|m| m.values().copied())
            .sum();
        let daemon_connected = matches!(self.state.connection, ConnectionStatus::Connected);
        let healthy = is_surface_healthy(&self.state, self.capabilities);
        ShellChromeView {
            revision: self.revision,
            layout_mode: self.layout_mode(),
            route: self.current_route(),
            compact_tab: self.compact_tab,
            can_pop_compact_route: !self.compact_nav_stack.is_empty(),
            theme: self.state.theme,
            sidebar_open: self.state.sidebar_open,
            inspector_open: self.state.inspector_open,
            diagnostics_open: self.state.diagnostics_open,
            file_drawer_open: self.state.artifact_drawer.open,
            connection: self.state.connection.clone(),
            daemon_connected,
            healthy,
            inbox_badge_count: self.state.inbox_projection.counts.all_open(),
            active_agents_count: self.state.total_active_agents_count(),
            total_unread_mentions,
        }
    }

    pub fn sidebar_tree_view(&self) -> SidebarTreeView {
        let mut swarm_by_project: BTreeMap<ProjectSlug, Vec<SidebarSwarmNode>> = BTreeMap::new();
        let mut standalone_swarms = Vec::new();

        for sw in &self.state.swarms {
            let key = sw.key();
            let roster = self.state.swarm_rosters.get(&key).or_else(|| {
                self.state.swarm_roster.as_ref().filter(|r| {
                    r.swarm_id == key.swarm_id
                        && self.state.active_swarm_key().as_ref() == Some(&key)
                })
            });
            let (visible_rows, hidden_retired_count) = if let Some(r) = roster {
                let all_rows = self.state.build_swarm_tree_rows_for(r);
                let (vis, retired) = self.state.partition_swarm_tree_rows(&all_rows);
                if self.state.show_retired_workers.contains(&key) {
                    (all_rows, 0)
                } else {
                    (vis.into_iter().cloned().collect::<Vec<_>>(), retired.len())
                }
            } else {
                (Vec::new(), 0)
            };
            let host_label = key
                .host_peer
                .as_ref()
                .and_then(|p| self.state.peer_labels.get(p).cloned());
            let node = SidebarSwarmNode {
                key: key.clone(),
                swarm_id: sw.swarm_id.clone(),
                host_peer: key.host_peer.clone(),
                host_label,
                title: if sw.title.trim().is_empty() {
                    sw.swarm_id.as_str().to_owned()
                } else {
                    sw.title.clone()
                },
                project: sw.project.clone(),
                active_member_count: self.state.swarm_active_member_count(&key),
                total_member_count: sw.member_count,
                unread_mentions: self
                    .state
                    .unread_mentions_by_swarm
                    .get(&key)
                    .map(|m| m.values().copied().sum())
                    .unwrap_or(0),
                collapsed: self.state.collapsed_swarms.contains(&key),
                show_retired_workers: self.state.show_retired_workers.contains(&key),
                visible_rows,
                hidden_retired_count,
            };
            if let Some(proj) = &sw.project {
                swarm_by_project.entry(proj.clone()).or_default().push(node);
            } else {
                standalone_swarms.push(node);
            }
        }

        let mut projects = Vec::new();
        let mut seen_slugs = BTreeSet::new();
        for p in &self.state.projects {
            seen_slugs.insert(p.slug.clone());
            let swarms = swarm_by_project.remove(&p.slug).unwrap_or_default();
            projects.push(SidebarProjectGroup {
                slug: p.slug.clone(),
                name: p.slug.as_str().to_owned(),
                is_remote_only: false,
                swarms,
                cross_node_budget: self.state.cross_node_budget(&p.slug).cloned(),
            });
        }
        for slug in &self.state.remote_project_slugs {
            if seen_slugs.insert(slug.clone()) {
                let swarms = swarm_by_project.remove(slug).unwrap_or_default();
                projects.push(SidebarProjectGroup {
                    slug: slug.clone(),
                    name: slug.as_str().to_owned(),
                    is_remote_only: true,
                    swarms,
                    cross_node_budget: self.state.cross_node_budget(slug).cloned(),
                });
            }
        }
        for (slug, swarms) in swarm_by_project {
            if seen_slugs.insert(slug.clone()) {
                projects.push(SidebarProjectGroup {
                    slug: slug.clone(),
                    name: slug.as_str().to_owned(),
                    is_remote_only: true,
                    swarms,
                    cross_node_budget: self.state.cross_node_budget(&slug).cloned(),
                });
            }
        }

        let mut worker_sids: BTreeSet<&str> = BTreeSet::new();
        if let Some(ua) = &self.state.user_agent {
            worker_sids.insert(ua.session_id.as_str());
        }
        for roster in self.state.swarm_rosters.values() {
            for m in roster.members.values() {
                worker_sids.insert(m.session_id.as_str());
            }
        }

        let mut solo_sessions = Vec::new();
        let mut reflection_sessions = Vec::new();
        for s in &self.state.sessions {
            if worker_sids.contains(s.session_id.as_str()) {
                continue;
            }
            if is_reflection_session(s) {
                reflection_sessions.push(s.clone());
            } else {
                solo_sessions.push(s.clone());
            }
        }

        let mesh_nodes_online = self.state.mesh_nodes.iter().filter(|n| n.online).count();
        SidebarTreeView {
            user_agent: self.state.user_agent.clone(),
            projects,
            standalone_swarms,
            solo_sessions,
            reflection_sessions,
            show_reflections: self.state.show_reflections,
            active_agents_count: self.state.total_active_agents_count(),
            inbox_badge_count: self.state.inbox_projection.counts.all_open(),
            mesh_nodes_online,
            mesh_nodes_total: self.state.mesh_nodes.len(),
        }
    }

    pub fn inbox_view(&self) -> InboxView {
        let visible_items: Vec<InboxProjectionItem> = self
            .state
            .visible_inbox_items()
            .into_iter()
            .cloned()
            .collect();
        let snoozed_items: Vec<InboxProjectionItem> = self
            .state
            .snoozed_inbox_items()
            .into_iter()
            .cloned()
            .collect();
        let daemon_connected = matches!(self.state.connection, ConnectionStatus::Connected);
        let healthy = is_surface_healthy(&self.state, self.capabilities);
        InboxView {
            filter: self.state.inbox_filter,
            loading: self.state.inbox_loading,
            daemon_connected,
            healthy,
            counts: self.state.inbox_projection.counts,
            filter_counts: self.state.inbox_filter_counts(),
            badge_count: self.state.inbox_projection.counts.all_open(),
            visible_items,
            snoozed_items,
            selected_index: self.state.inbox_selected_index,
            expanded_ids: self.state.inbox_expanded_ids.clone(),
            card_errors: self.state.inbox_card_errors.clone(),
            remote_nodes: self.state.inbox_remote_nodes.clone(),
            revision: self.state.inbox_projection.revision,
        }
    }

    pub fn conversation_header_view(&self) -> ConversationHeaderView {
        let target_node = self.state.active_target_node();
        let writability = self
            .state
            .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer);
        let (transport_path, rtt_ms) = match &target_node {
            TargetNode::Local => (TransportPath::Local, Some(0)),
            TargetNode::Remote(pid) => {
                let (tp, rtt, _) = self.state.peer_transport_telemetry(pid);
                (tp, rtt)
            }
        };
        let remote_peer_label = match &target_node {
            TargetNode::Local => None,
            TargetNode::Remote(pid) => self
                .state
                .peer_labels
                .get(pid)
                .cloned()
                .or_else(|| self.state.mesh_node(pid).map(|n| n.label.clone())),
        };
        let title = self
            .state
            .session_meta
            .as_ref()
            .and_then(|m| m.title.clone())
            .filter(|t| !t.trim().is_empty())
            .or_else(|| self.state.pending_session_title.clone())
            .or_else(|| {
                self.state
                    .active_session_id
                    .as_ref()
                    .map(|s| s.as_str().to_owned())
            })
            .unwrap_or_else(|| "Chief of Staff".to_owned());

        let stream_phase = self
            .state
            .active_session_id
            .as_ref()
            .and_then(|sid| {
                let key = PeerSubscriptionKey {
                    peer_id: target_node.peer_id().cloned(),
                    scope: EventScope::Session(sid.clone()),
                };
                self.state
                    .peer_subscriptions
                    .get(&key)
                    .map(|r| match &r.phase {
                        // Normalize `last_seen_seq` in header projection so 60fps token deltas
                        // do not invalidate CONVERSATION_HEADER on every sequence tick.
                        PeerStreamPhase::Live {
                            transport_path,
                            rtt_ms,
                            ..
                        } => PeerStreamPhase::Live {
                            transport_path: *transport_path,
                            rtt_ms: *rtt_ms,
                            last_seen_seq: 0,
                        },
                        other => other.clone(),
                    })
            })
            .unwrap_or(PeerStreamPhase::Idle);

        ConversationHeaderView {
            session_id: self.state.active_session_id.clone(),
            title,
            session_state: self.state.session_state,
            model_config: self.state.model_config.clone(),
            available_models: self.state.available_models.clone(),
            total_usage: self.state.total_usage,
            target_node,
            writability,
            remote_peer_label,
            transport_path,
            rtt_ms,
            stream_phase,
            show_trace: self.state.show_trace,
            divergent_branch: self.state.divergent_branch.clone(),
            session_loading: self.state.session_loading,
        }
    }

    pub fn transcript_view(&self) -> TranscriptView<'_> {
        TranscriptView {
            session_id: self.state.active_session_id.as_ref(),
            items: &self.state.transcript,
            turn_artifacts: &self.state.turn_artifacts,
            show_trace: self.state.show_trace,
            has_older_entries: self.state.has_older_entries,
            loading_older_entries: self.state.loading_older_entries,
            session_loading: self.state.session_loading,
            transcript_version: self.state.transcript_version,
        }
    }

    pub fn transcript_snapshot(&self) -> TranscriptSnapshot {
        TranscriptSnapshot {
            session_id: self.state.active_session_id.clone(),
            items: self.state.transcript.clone(),
            turn_artifacts: self.state.turn_artifacts.clone(),
            show_trace: self.state.show_trace,
            has_older_entries: self.state.has_older_entries,
            loading_older_entries: self.state.loading_older_entries,
            session_loading: self.state.session_loading,
            transcript_version: self.state.transcript_version,
        }
    }

    pub fn streaming_tail_view(&self) -> StreamingTailView {
        let turn = self
            .state
            .transcript
            .iter()
            .rev()
            .find_map(|item| match item {
                WebTranscriptItem::AssistantTurn(t) if t.streaming => Some(t.clone()),
                _ => None,
            });
        let markdown_split = turn
            .as_ref()
            .map(|t| StreamingMarkdownSplitter::split(&t.text))
            .unwrap_or_default();
        StreamingTailView {
            session_id: self.state.active_session_id.clone(),
            streaming: turn.is_some(),
            turn,
            markdown_split,
            transcript_version: self.state.transcript_version,
        }
    }

    pub fn composer_view(&self) -> ComposerView {
        let target_node = self.state.active_target_node();
        ComposerView {
            text: self.state.composer_text.clone(),
            text_version: self.state.composer_text_version,
            mode: self.state.composer_mode,
            busy: self.state.is_session_busy(),
            writability: self
                .state
                .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer),
            queued_prompts: self.state.queued_prompts.clone(),
            board_urgent: self.state.board_urgent,
        }
    }

    pub fn slash_menu_view(&self) -> SlashMenuView {
        let specs = filter_slash_commands(&self.state.composer_text);
        SlashMenuView {
            visible: !specs.is_empty(),
            selected_index: self.state.slash_selected_index,
            items: specs.into_iter().map(SlashCommandItemView::from).collect(),
        }
    }

    pub fn board_view(&self) -> BoardView {
        let target_node = self.state.active_target_node();
        BoardView {
            swarm_key: self.state.active_swarm_key(),
            messages: self.state.board_messages.clone(),
            message_views: self.state.board_message_views.clone(),
            visible_limit: self.state.board_visible_limit,
            cards: self.state.board_cards.clone(),
            artifact_filter: self.state.board_artifact_filter,
            loading: self.state.swarm_loading,
            writability: self
                .state
                .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer),
        }
    }

    pub fn agents_roster_view(&self) -> AgentsRosterView {
        let rows = self.state.build_swarm_tree_rows();
        let active_count = rows
            .iter()
            .filter(|r| {
                matches!(
                    r.state,
                    epsilon_proto::MemberState::Working | epsilon_proto::MemberState::Waiting
                )
            })
            .count();
        let total_count = rows.len();
        let query_lower = self.state.agents_filter.trim().to_ascii_lowercase();
        let filtered: Vec<SwarmTreeRow> = rows
            .into_iter()
            .filter(|r| {
                if !self.state.agents_show_retired
                    && matches!(
                        r.state,
                        epsilon_proto::MemberState::Stopped | epsilon_proto::MemberState::Killed
                    )
                {
                    return false;
                }
                if !query_lower.is_empty()
                    && !r.name.to_ascii_lowercase().contains(&query_lower)
                    && !r.model.model.to_ascii_lowercase().contains(&query_lower)
                {
                    return false;
                }
                match self.state.agents_status_filter.as_str() {
                    "working" => r.state == epsilon_proto::MemberState::Working,
                    "waiting" => r.state == epsilon_proto::MemberState::Waiting,
                    "retired" => matches!(
                        r.state,
                        epsilon_proto::MemberState::Stopped | epsilon_proto::MemberState::Killed
                    ),
                    _ => true,
                }
            })
            .collect();

        AgentsRosterView {
            swarm_key: self.state.active_swarm_key(),
            rows: filtered,
            show_retired: self.state.agents_show_retired,
            query: self.state.agents_filter.clone(),
            status_filter: self.state.agents_status_filter.clone(),
            active_count,
            total_count,
        }
    }

    pub fn inspector_view(&self) -> InspectorView {
        InspectorView {
            open: self.state.inspector_open,
            tab: self.state.inspector_tab,
            tasks: self.state.tasks.clone(),
            tree_rows: self
                .state
                .build_tree_rows()
                .into_iter()
                .map(TreeNodeRowView::from)
                .collect(),
        }
    }

    pub fn file_drawer_view(&self) -> FileDrawerView {
        FileDrawerView {
            drawer: self.state.artifact_drawer.clone(),
        }
    }

    pub fn palette_view(&self) -> PaletteView {
        let open = self.state.active_modal == ActiveModal::CommandPalette;
        let items = if open {
            build_palette_items(&self.state, &self.state.palette_query)
                .into_iter()
                .map(PaletteItemView::from)
                .collect()
        } else {
            Vec::new()
        };
        PaletteView {
            open,
            query: self.state.palette_query.clone(),
            selected_index: self.state.palette_selected_index,
            items,
        }
    }

    pub fn modal_view(&self) -> ModalView {
        ModalView {
            active_modal: self.state.active_modal,
            slug: self.state.active_modal_slug().to_owned(),
            tasks: self.state.tasks.clone(),
            tasks_filter: self.state.tasks_filter.clone(),
            tree_rows: self
                .state
                .build_tree_rows()
                .into_iter()
                .map(TreeNodeRowView::from)
                .collect(),
        }
    }

    pub fn diagnostics_view(&self) -> DiagnosticsView {
        let peers = collect_joined_peers(&self.state)
            .into_iter()
            .map(|p| {
                let writable = self.state.is_peer_writable(p.peer_id);
                p.to_summary(writable)
            })
            .collect();
        DiagnosticsView {
            open: self.state.diagnostics_open,
            loading: self.state.diagnostics_loading,
            refresh_count: self.state.diagnostics_refresh_count,
            connection: self.state.connection.clone(),
            daemon_info: self.state.daemon_info.clone(),
            mesh_status: self.state.mesh_status.clone(),
            inbound_policy: self.state.inbound_policy.clone(),
            budget_summary: self.state.budget_summary.clone(),
            peers,
            recent_errors: self.state.recent_rpc_errors.iter().cloned().collect(),
            snapshot_json: self.state.format_diagnostic_snapshot(),
        }
    }

    pub fn voice_bar_view(&self) -> VoiceBarView {
        VoiceBarView {
            visible: self.capabilities.supports_native_voice,
            active: self.state.voice_bar.is_active(),
            phase: self.state.voice_bar.phase.clone(),
        }
    }

    pub fn toasts_view(&self) -> ToastsView {
        ToastsView {
            active: self.state.status_banner.as_ref().map(|msg| ToastItem {
                message: msg.clone(),
                is_error: self.state.status_banner_is_error,
            }),
        }
    }

    pub fn iui_view(&self) -> IuiView {
        let active_sid = self.state.active_session_id.as_ref().map(|s| s.as_str());
        self.iui
            .view_for_session(active_sid, &self.state.transcript)
    }

    pub fn onboarding_view(&self) -> OnboardingView {
        derive_onboarding_view(&self.state, self.capabilities, &self.onboarding)
    }

    /// Drain all coalesced 60fps streaming hot patches (used by zero-JSON Apple C-ABI & renderers).
    pub fn drain_hot_patches(&mut self) -> Vec<UiHotPatch> {
        self.state.drain_hot_patches()
    }

    /// Serialize any single [`DirtySections`] bit into canonical JSON for FFI sectional pulls (`epsilon_ui_read_section`).
    pub fn read_section_json(&self, section_bit: u32) -> Result<String, String> {
        let res = match DirtySections(section_bit) {
            DirtySections::STREAMING_TAIL => serde_json::to_string(&self.streaming_tail_view()),
            DirtySections::PALETTE => serde_json::to_string(&self.palette_view()),
            DirtySections::SLASH_MENU => serde_json::to_string(&self.slash_menu_view()),
            DirtySections::TRANSCRIPT_FULL => serde_json::to_string(&self.transcript_snapshot()),
            DirtySections::CONVERSATION_HEADER => {
                serde_json::to_string(&self.conversation_header_view())
            }
            DirtySections::BOARD => serde_json::to_string(&self.board_view()),
            DirtySections::SIDEBAR_TREE => serde_json::to_string(&self.sidebar_tree_view()),
            DirtySections::MODAL => serde_json::to_string(&self.modal_view()),
            DirtySections::DIAGNOSTICS => serde_json::to_string(&self.diagnostics_view()),
            DirtySections::SHELL_CHROME => serde_json::to_string(&self.shell_chrome_view()),
            DirtySections::COMPOSER => serde_json::to_string(&self.composer_view()),
            DirtySections::INBOX => serde_json::to_string(&self.inbox_view()),
            DirtySections::AGENTS_ROSTER => serde_json::to_string(&self.agents_roster_view()),
            DirtySections::INSPECTOR => serde_json::to_string(&self.inspector_view()),
            DirtySections::FILE_DRAWER => serde_json::to_string(&self.file_drawer_view()),
            DirtySections::VOICE_BAR => serde_json::to_string(&self.voice_bar_view()),
            DirtySections::TOASTS => serde_json::to_string(&self.toasts_view()),
            DirtySections::IUI => serde_json::to_string(&self.iui_view()),
            DirtySections::ONBOARDING => serde_json::to_string(&self.onboarding_view()),
            _ => return Err(format!("unknown section bit 0x{section_bit:x}")),
        };
        res.map_err(|e| format!("failed to serialize section 0x{section_bit:x}: {e}"))
    }

    fn apply_validated_iui_host_action(
        &mut self,
        action: HostAction,
        dirty: &mut DirtySections,
        effects: &mut Vec<UiEffect>,
    ) {
        if let Err(err) = HostBridgeValidator::validate_action(&action) {
            self.state
                .set_error_banner(format!("Blocked IUI action: {err}"));
            *dirty = dirty.union(DirtySections::TOASTS);
            return;
        }
        match action {
            HostAction::SetState { .. } => {
                *dirty = dirty.union(DirtySections::IUI);
            }
            HostAction::PrefillPrompt { text } => {
                self.state.composer_text = text;
                self.state.composer_text_version =
                    self.state.composer_text_version.saturating_add(1);
                *dirty = dirty.union(DirtySections::COMPOSER);
            }
            HostAction::CopyToClipboard { text } => {
                effects.push(UiEffect::CopyToClipboard { text });
            }
            HostAction::OpenFileRef { uri } => match parse_epsilon_uri(&uri) {
                Ok(EpsilonUri::Workspace {
                    rel_path, anchor, ..
                }) => {
                    if let Err(err) = validate_artifact_rel_path(&rel_path) {
                        self.state
                            .set_error_banner(format!("Blocked invalid path: {err}"));
                        *dirty = dirty.union(DirtySections::TOASTS);
                        return;
                    }
                    let line_anchor = match anchor {
                        Some(epsilon_proto::artifact::FileAnchor::LineRange {
                            start_line, ..
                        }) => Some(start_line),
                        _ => None,
                    };
                    self.state.artifact_drawer.open = true;
                    self.state.artifact_drawer.loading = true;
                    self.state.artifact_drawer.error = None;
                    self.state.artifact_drawer.enforce_tab_bound();
                    effects.push(UiEffect::RequestFilePreview {
                        source: ArtifactSource::WorkspaceFile {
                            path: rel_path,
                            project: None,
                            line_anchor,
                        },
                    });
                    *dirty = dirty
                        .union(DirtySections::FILE_DRAWER)
                        .union(DirtySections::SHELL_CHROME);
                }
                Ok(EpsilonUri::Artifact { card_id, .. }) => {
                    self.state.artifact_drawer.open = true;
                    self.state.artifact_drawer.loading = true;
                    self.state.artifact_drawer.error = None;
                    self.state.artifact_drawer.enforce_tab_bound();
                    effects.push(UiEffect::RequestFilePreview {
                        source: ArtifactSource::BoardArtifactCard {
                            card_id: card_id.clone(),
                            title: card_id,
                            media_type: "application/octet-stream".to_owned(),
                            uri,
                            inline_preview: None,
                        },
                    });
                    *dirty = dirty
                        .union(DirtySections::FILE_DRAWER)
                        .union(DirtySections::SHELL_CHROME);
                }
                Err(err) => {
                    self.state
                        .set_error_banner(format!("Blocked invalid epsilon:// URI: {err}"));
                    *dirty = dirty.union(DirtySections::TOASTS);
                }
            },
            HostAction::RespondToCard {
                ref card_id,
                ref action,
                ref selected_choices,
                ref text,
                ref data_json,
            } => {
                // 1. Fail-closed read-only peer guard (ADR 0024).
                let target_node = self.state.active_target_node();
                if let WritabilityCheck::ReadOnly { reason } = self
                    .state
                    .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer)
                {
                    self.state.set_error_banner(reason.user_message());
                    *dirty = dirty.union(DirtySections::TOASTS);
                    return;
                }

                // 2. Resolve `card_id` strictly against local state (`inbox_cards`, `board_cards`,
                //    `inbox_projection.items`, and `inbox_approvals`). Fail closed on unknown cards.
                let matching_cards: Vec<&WebCardView> = self
                    .state
                    .inbox_cards
                    .iter()
                    .chain(self.state.board_cards.iter())
                    .filter(|c| {
                        c.card_id == *card_id
                            || matches!(
                                &c.kind,
                                WebCardKind::Approval { approval_id, .. } if approval_id == card_id
                            )
                    })
                    .collect();
                let matching_proj: Vec<&InboxProjectionItem> = self
                    .state
                    .inbox_projection
                    .items
                    .iter()
                    .filter(|it| {
                        it.id == *card_id
                            || it.card_id.as_deref() == Some(card_id.as_str())
                            || it.approval_id.as_deref() == Some(card_id.as_str())
                    })
                    .collect();
                let matched_approval_record = self
                    .state
                    .inbox_approvals
                    .iter()
                    .any(|a| a.approval_id == *card_id);

                if matching_cards.is_empty() && matching_proj.is_empty() && !matched_approval_record
                {
                    let msg = format!(
                        "Blocked IUI card response: unknown card_id '{card_id}' in local state"
                    );
                    self.state.set_error_banner(msg.clone());
                    self.state.record_diagnostic_error("iui", None, msg);
                    *dirty = dirty
                        .union(DirtySections::TOASTS)
                        .union(DirtySections::DIAGNOSTICS);
                    return;
                }

                // 3. Mechanically forbid ANY approval (`CardKind::Approval`) via
                //    `HostBridgeValidator::validate_respond_to_card`.
                let is_approval = matched_approval_record
                    || matching_cards
                        .iter()
                        .any(|c| matches!(c.kind, WebCardKind::Approval { .. }))
                    || matching_proj.iter().any(|it| {
                        it.tier == InboxTier::NeedsApproval
                            || it.item_kind == Some(InboxItemKind::Approval)
                            || it
                                .card_kind
                                .as_deref()
                                .is_some_and(|k| k.eq_ignore_ascii_case("approval"))
                            || it.approval_id.is_some()
                    });

                let target_kind = if is_approval {
                    CardKind::Approval {
                        approval_id: card_id.clone(),
                        dispatch_id: String::new(),
                        payload_sha256: String::new(),
                        target_peer_id: Some(PeerId::from("local")),
                        summary: String::new(),
                        expires_at_ms: 0,
                    }
                } else {
                    CardKind::Question {
                        prompt: String::new(),
                        choices: Vec::new(),
                        allow_freeform: true,
                        multi_select: false,
                    }
                };

                if let Err(err) = HostBridgeValidator::validate_respond_to_card(
                    &HostAction::RespondToCard {
                        card_id: card_id.clone(),
                        action: action.clone(),
                        selected_choices: selected_choices.clone(),
                        text: text.clone(),
                        data_json: data_json.clone(),
                    },
                    &target_kind,
                ) {
                    let msg = format!("Blocked IUI card response: {err}");
                    self.state.set_error_banner(msg.clone());
                    self.state.record_diagnostic_error("iui", None, msg);
                    *dirty = dirty
                        .union(DirtySections::TOASTS)
                        .union(DirtySections::DIAGNOSTICS);
                    return;
                }

                // 4. Resolve canonical card_id and `swarm_id`/`scope_id`; fail closed with zero RPC
                //    if neither scope nor swarm can be resolved.
                let resolved_swarm_id = matching_cards
                    .iter()
                    .find_map(|c| c.swarm_id.as_ref())
                    .or_else(|| matching_proj.iter().find_map(|it| it.swarm_id.as_ref()))
                    .map(|s| s.as_str().trim().to_owned())
                    .filter(|s| !s.is_empty());
                let resolved_scope_id = matching_proj
                    .iter()
                    .find_map(|it| it.scope_id.as_ref())
                    .map(|s| s.as_str().trim().to_owned())
                    .filter(|s| !s.is_empty());

                if resolved_swarm_id.is_none() && resolved_scope_id.is_none() {
                    let msg = format!(
                        "Blocked IUI card response: missing swarm_id/scope_id for card '{card_id}'"
                    );
                    self.state.set_error_banner(msg.clone());
                    self.state.record_diagnostic_error("iui", None, msg);
                    *dirty = dirty
                        .union(DirtySections::TOASTS)
                        .union(DirtySections::DIAGNOSTICS);
                    return;
                }

                let canonical_card_id = matching_cards
                    .first()
                    .map(|c| c.card_id.clone())
                    .or_else(|| {
                        matching_proj
                            .iter()
                            .find_map(|it| it.card_id.clone())
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| card_id.clone());

                let mut params = serde_json::Map::new();
                params.insert(
                    "card_id".to_owned(),
                    Value::String(canonical_card_id.clone()),
                );
                params.insert("from".to_owned(), Value::String("user".to_owned()));
                if let Some(sw) = resolved_swarm_id {
                    params.insert("swarm_id".to_owned(), Value::String(sw));
                } else if let Some(sc) = resolved_scope_id {
                    params.insert("scope_id".to_owned(), Value::String(sc));
                }
                if let Some(a) = action {
                    params.insert("action".to_owned(), Value::String(a.clone()));
                }
                if !selected_choices.is_empty() {
                    params.insert("selected_choices".to_owned(), json!(selected_choices));
                }
                if let Some(t) = text {
                    params.insert("text".to_owned(), Value::String(t.clone()));
                }
                if let Some(dj) = data_json {
                    params.insert("data_json".to_owned(), dj.clone());
                }
                let id = self.state.alloc_ui_model_rpc_id();
                let target_peer = target_node.peer_id().cloned();
                self.pending_model_rpcs.insert(
                    id,
                    PendingModelRpc::RespondToCard {
                        card_id: canonical_card_id,
                        target_peer: target_peer.clone(),
                    },
                );
                effects.push(UiEffect::RpcCall {
                    id,
                    target_peer,
                    method: "card.respond".to_owned(),
                    params: Value::Object(params),
                    timeout_ms: None,
                });
            }
        }
    }

    fn handle_model_rpc_response(
        &mut self,
        pending: PendingModelRpc,
        outcome: &RpcOutcome,
    ) -> UiUpdate {
        let mut transport = QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
        let mut dirty = DirtySections::ONBOARDING;
        match pending {
            PendingModelRpc::ConfigureProvider | PendingModelRpc::ReloadDaemonConfig => {
                self.onboarding.reload_in_flight = false;
                match outcome {
                    RpcOutcome::Ok(val) => {
                        self.apply_provider_reload_readiness(val);
                        self.onboarding.last_reload_status = Some("ok".to_owned());
                        self.onboarding.last_reload_error = None;
                        self.state.enqueue_daemon_info(&mut transport);
                        dirty = dirty
                            .union(DirtySections::SHELL_CHROME)
                            .union(DirtySections::DIAGNOSTICS);
                    }
                    RpcOutcome::Err(err) => {
                        self.onboarding.last_reload_status = Some("error".to_owned());
                        self.onboarding.last_reload_error = Some(err.message.clone());
                        self.state.set_error_banner(err.message.clone());
                        dirty = dirty.union(DirtySections::TOASTS);
                    }
                }
            }
            PendingModelRpc::RegisterFirstProject => match outcome {
                RpcOutcome::Ok(val) => {
                    if let Some(proj) = val
                        .get("project")
                        .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
                    {
                        if let Some(existing) =
                            self.state.projects.iter_mut().find(|p| p.slug == proj.slug)
                        {
                            *existing = proj;
                        } else {
                            self.state.projects.push(proj);
                        }
                    }
                    if self.state.active_modal == ActiveModal::RegisterProject {
                        self.state.active_modal = ActiveModal::None;
                    }
                    let _ = self
                        .state
                        .dispatch_action(WebAction::ListProjects, &mut transport);
                    self.state.enqueue_daemon_info(&mut transport);
                    dirty = dirty
                        .union(DirtySections::SIDEBAR_TREE)
                        .union(DirtySections::MODAL)
                        .union(DirtySections::SHELL_CHROME);
                }
                RpcOutcome::Err(err) => {
                    self.state.set_error_banner(err.message.clone());
                    dirty = dirty.union(DirtySections::TOASTS);
                }
            },
            PendingModelRpc::StartMobilePairingV3 => {
                self.onboarding.pairing.in_flight = false;
                match outcome {
                    RpcOutcome::Ok(val) => {
                        self.onboarding.pairing = PairingV3View {
                            in_flight: false,
                            session_id: val
                                .get("session_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            pairing_uri: val
                                .get("pairing_uri")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            qr_svg: val.get("qr_svg").and_then(Value::as_str).map(str::to_owned),
                            qr_utf8: val
                                .get("qr_utf8")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            host_peer_id: val
                                .get("host_peer_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            expires_at_ms: val.get("expires_at_ms").and_then(Value::as_u64),
                            state: val.get("state").and_then(Value::as_str).map(str::to_owned),
                            sas_code: val
                                .get("sas_code")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            error: None,
                        };
                    }
                    RpcOutcome::Err(err) => {
                        self.onboarding.pairing.error = Some(err.message.clone());
                        self.state.set_error_banner(err.message.clone());
                        dirty = dirty.union(DirtySections::TOASTS);
                    }
                }
            }
            PendingModelRpc::PollMobilePairingV3 { session_id } => match outcome {
                RpcOutcome::Ok(val) => {
                    let state_str = val.get("state").and_then(Value::as_str).map(str::to_owned);
                    self.onboarding.pairing.session_id = Some(session_id);
                    if let Some(st) = &state_str {
                        self.onboarding.pairing.state = Some(st.clone());
                    }
                    if let Some(sas) = val.get("sas_code").and_then(Value::as_str) {
                        self.onboarding.pairing.sas_code = Some(sas.to_owned());
                    }
                    if let Some(exp) = val.get("expires_at_ms").and_then(Value::as_u64) {
                        self.onboarding.pairing.expires_at_ms = Some(exp);
                    }
                    if matches!(
                        state_str.as_deref(),
                        Some("completed" | "expired" | "cancelled" | "rejected")
                    ) {
                        self.onboarding.pairing.pairing_uri = None;
                        self.onboarding.pairing.qr_svg = None;
                        self.onboarding.pairing.qr_utf8 = None;
                    }
                    if state_str.as_deref() == Some("completed") {
                        let _ = self
                            .state
                            .dispatch_action(WebAction::ListMeshPeers, &mut transport);
                        self.state.enqueue_daemon_info(&mut transport);
                    }
                }
                RpcOutcome::Err(err) => {
                    self.onboarding.pairing.error = Some(err.message.clone());
                }
            },
            PendingModelRpc::CancelMobilePairingV3 { .. } => {
                self.onboarding.pairing = PairingV3View::default();
            }
            PendingModelRpc::RespondToCard { .. } => match outcome {
                RpcOutcome::Ok(_) => {
                    let _ = self
                        .state
                        .dispatch_action(WebAction::RefreshInbox, &mut transport);
                    dirty = DirtySections::INBOX.union(DirtySections::IUI);
                }
                RpcOutcome::Err(err) => {
                    self.state.set_error_banner(err.message.clone());
                    dirty = DirtySections::TOASTS.union(DirtySections::IUI);
                }
            },
        }
        let effects = drain_transport_effects(&mut transport, None);
        let raw_dirty = self.state.take_dirty_mask();
        self.finish_update(Self::expand_dirty_mask(raw_dirty).union(dirty), effects)
    }

    fn apply_provider_reload_readiness(&mut self, val: &Value) {
        let info = self
            .state
            .daemon_info
            .get_or_insert_with(DaemonInfoSnapshot::default);
        if let Some(m) = val.get("default_model").and_then(Value::as_str) {
            info.default_model = m.to_owned();
            info.default_model_name = m.to_owned();
        }
        if let Some(p) = val.get("default_provider").and_then(Value::as_str) {
            info.default_provider = p.to_owned();
        }
        if let Some(cfg) = val.get("model_configured").and_then(Value::as_bool) {
            info.model_configured = cfg;
        }
        info.model_auth_error = val
            .get("model_auth_error")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(env_file) = val.get("env_file").and_then(Value::as_str) {
            info.env_file_path = env_file.to_owned();
        }
        if let Some(loaded) = val.get("env_file_loaded").and_then(Value::as_bool) {
            info.env_file_loaded = loaded;
        }
        if let Some(providers) = val.get("providers").and_then(Value::as_object) {
            let parse_prov = |key: &str| -> ProviderReadinessSnapshot {
                providers
                    .get(key)
                    .and_then(Value::as_object)
                    .map(|p| ProviderReadinessSnapshot {
                        configured: p
                            .get("configured")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        error: p.get("error").and_then(Value::as_str).map(str::to_owned),
                    })
                    .unwrap_or_default()
            };
            info.providers = DaemonProvidersSnapshot {
                gemini: parse_prov("gemini"),
                openai: parse_prov("openai"),
            };
        }
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn compact_tab_for_route(route: &UiRoute) -> CompactTab {
        match route {
            UiRoute::Inbox => CompactTab::Inbox,
            UiRoute::Swarm { .. } | UiRoute::Project { .. } => CompactTab::Swarms,
            UiRoute::ChiefOfStaff { .. } | UiRoute::Session { .. } => CompactTab::Chat,
        }
    }

    fn apply_route(&mut self, route: UiRoute, transport: &mut QueueTransport<PlaintextJsonCodec>) {
        match route {
            UiRoute::Inbox => {
                self.state.handle_ui_event(UiEvent::OpenInbox, transport);
            }
            UiRoute::ChiefOfStaff { .. } => {
                self.state
                    .handle_ui_event(UiEvent::OpenUserAgent, transport);
            }
            UiRoute::Project { .. } => {
                self.state.active_view = WebView::Swarm;
            }
            UiRoute::Swarm { key, tab } => {
                self.state.swarm_tab = tab;
                self.state.handle_ui_event(
                    UiEvent::OpenSwarm {
                        swarm_id: key.swarm_id.as_str().to_owned(),
                        host_peer: key.host_peer,
                    },
                    transport,
                );
            }
            UiRoute::Session {
                peer_id: _,
                session_id,
            } => {
                self.state.handle_ui_event(
                    UiEvent::OpenSession {
                        session_id: session_id.as_str().to_owned(),
                    },
                    transport,
                );
            }
        }
    }

    fn expand_dirty_mask(raw: u32) -> DirtySections {
        let mut bits = raw;
        if (raw & DIRTY_WORKSPACE) != 0 {
            bits |= DIRTY_INBOX | DIRTY_AGENTS_ROSTER | DIRTY_FILE_DRAWER;
        }
        if (raw & DIRTY_SHELL) != 0 {
            bits |= DIRTY_TOASTS | DIRTY_INSPECTOR;
        }
        if raw == DIRTY_ALL {
            bits = DIRTY_ALL_SECTIONS;
        }
        DirtySections(bits)
    }

    fn finish_update(&mut self, dirty: DirtySections, effects: Vec<UiEffect>) -> UiUpdate {
        let patches = self.state.drain_hot_patches();
        if !dirty.is_empty() || !patches.is_empty() || !effects.is_empty() {
            self.revision = self.revision.saturating_add(1);
        }
        UiUpdate {
            dirty,
            patches,
            effects,
        }
    }
}

/// Convert queued [`RpcRequest`] frames emitted by `WebUiState` into typed [`UiEffect`]s.
fn drain_transport_effects(
    transport: &mut QueueTransport<PlaintextJsonCodec>,
    default_peer: Option<PeerId>,
) -> Vec<UiEffect> {
    let mut effects = Vec::new();
    for raw in transport.drain_outgoing_wire().unwrap_or_default() {
        if let Ok(req) = serde_json::from_str::<RpcRequest>(&raw) {
            if req.method == "events.subscribe" {
                if let Some(scope) = req
                    .params
                    .get("scope")
                    .and_then(|v| serde_json::from_value::<EventScope>(v.clone()).ok())
                {
                    let after_seq = req
                        .params
                        .get("after_seq")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    effects.push(UiEffect::SubscribeEvents {
                        target_peer: default_peer.clone(),
                        scope,
                        after_seq,
                    });
                }
            } else if req.method == "events.unsubscribe" {
                if let Some(scope) = req
                    .params
                    .get("scope")
                    .and_then(|v| serde_json::from_value::<EventScope>(v.clone()).ok())
                {
                    effects.push(UiEffect::UnsubscribeEvents {
                        target_peer: default_peer.clone(),
                        scope,
                    });
                }
            } else {
                let id = match req.id {
                    epsilon_proto::RpcId::Number(n) => n,
                    epsilon_proto::RpcId::String(_) => 0,
                };
                effects.push(UiEffect::RpcCall {
                    id,
                    target_peer: default_peer.clone(),
                    method: req.method,
                    params: req.params,
                    timeout_ms: None,
                });
            }
        }
    }
    effects
}

/// Pure helper: canonical `SwarmRoster` member lookup helper used across clients.
pub fn find_swarm_member<'a>(roster: &'a SwarmRoster, name: &str) -> Option<&'a SwarmMember> {
    roster.members.get(name)
}

/// Pure helper: build a minimal [`ProjectRecord`] list from slugs (used by golden fixtures & tests).
pub fn sort_inbox_snapshot(snapshot: &mut InboxProjectionSnapshot) {
    snapshot
        .items
        .sort_by(epsilon_proto::cmp_inbox_projection_items);
    snapshot.counts = InboxTierCounts::from_items(&snapshot.items);
}

#[allow(dead_code)]
fn _assert_project_record_imported(_: &ProjectRecord) {}

#[cfg(test)]
mod tests {
    use epsilon_proto::{
        DaemonEvent, EntryId, EventEnvelope, EventScope, GatewayNodeSnapshot, InboxProjectionItem,
        InboxProjectionSnapshot, InboxTier, MemberState, ModelConfig, NodeCapabilities,
        NodeHealthState, NodeTrustTier, PeerId, PeerRecord, ProjectSlug, RpcId, RpcResponse,
        ServerFrame, SessionId, SwarmId, SwarmMember, SwarmRoster, TransportPath,
    };
    use serde_json::json;

    use super::*;
    use crate::capabilities::{SurfaceCapabilities, SurfaceKind};
    use crate::remote_stream::{ReadOnlyReason, RpcAccessClass, TargetNode, WritabilityCheck};
    use crate::voice::{VoiceEffect, VoiceHostEvent, VoiceSessionPhase, VoiceTarget};

    #[test]
    fn ui_model_all_17_sections_serialize_and_bootstrap_emits_global_subscription() {
        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        let boot = model.bootstrap();
        assert!(!boot.dirty.is_empty());
        assert!(boot.effects.iter().any(|e| matches!(
            e,
            UiEffect::SubscribeEvents {
                target_peer: None,
                scope: EventScope::Global,
                after_seq: 0
            }
        )));

        let all_bits = [
            DirtySections::STREAMING_TAIL,
            DirtySections::PALETTE,
            DirtySections::SLASH_MENU,
            DirtySections::TRANSCRIPT_FULL,
            DirtySections::CONVERSATION_HEADER,
            DirtySections::BOARD,
            DirtySections::SIDEBAR_TREE,
            DirtySections::MODAL,
            DirtySections::DIAGNOSTICS,
            DirtySections::SHELL_CHROME,
            DirtySections::COMPOSER,
            DirtySections::INBOX,
            DirtySections::AGENTS_ROSTER,
            DirtySections::INSPECTOR,
            DirtySections::FILE_DRAWER,
            DirtySections::VOICE_BAR,
            DirtySections::TOASTS,
            DirtySections::IUI,
            DirtySections::ONBOARDING,
        ];
        for sec in all_bits {
            let json = model
                .read_section_json(sec.bits())
                .expect("every section bit must serialize to valid JSON");
            let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON output");
            assert!(
                parsed.is_object(),
                "section 0x{:x} must serialize as object",
                sec.bits()
            );
        }
        assert!(model.read_section_json(0).is_err());
    }

    #[test]
    fn ui_model_fail_closed_target_node_writability_and_ephemeral_vm_blocked() {
        let mut model = UiModel::new(SurfaceCapabilities::ios(), 5_000);
        let local_pid = PeerId::from("peer-local");
        let dev_pid = PeerId::from("peer-dev");
        let vm_pid = PeerId::from("peer-vm");
        let revoked_pid = PeerId::from("peer-revoked");

        model.state_mut().local_peer_id = Some(local_pid.clone());
        let mk_node = |peer_id: PeerId,
                       label: &str,
                       trust_tier: NodeTrustTier,
                       is_local: bool,
                       health_state: Option<NodeHealthState>,
                       transport_path: TransportPath,
                       rtt_ms: Option<u32>| GatewayNodeSnapshot {
            peer_id,
            label: label.to_owned(),
            trust_tier,
            is_local,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: Vec::new(),
            swarms: Vec::new(),
            sessions: Vec::new(),
            last_refreshed_ms: Some(5_000),
            health_state,
            transport_path,
            rtt_ms,
            active_addr: None,
            daemon_version: None,
            protocol_version: Some(1),
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        };
        model.state_mut().mesh_nodes = vec![
            mk_node(
                local_pid.clone(),
                "mac",
                NodeTrustTier::OwnerDevice,
                true,
                Some(NodeHealthState::Online),
                TransportPath::Local,
                Some(0),
            ),
            mk_node(
                dev_pid.clone(),
                "devbox",
                NodeTrustTier::DevServer,
                false,
                Some(NodeHealthState::Online),
                TransportPath::DirectQuic,
                Some(14),
            ),
            mk_node(
                vm_pid.clone(),
                "ephem-vm",
                NodeTrustTier::EphemeralVm,
                false,
                Some(NodeHealthState::Online),
                TransportPath::Relay,
                Some(42),
            ),
            mk_node(
                revoked_pid.clone(),
                "revoked",
                NodeTrustTier::OwnerDevice,
                false,
                Some(NodeHealthState::Revoked),
                TransportPath::DirectQuic,
                Some(18),
            ),
        ];
        model.state_mut().mesh_peers = vec![PeerRecord {
            peer_id: revoked_pid.clone(),
            label: "revoked".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            cert: epsilon_proto::SignedNodeCert {
                claims: epsilon_proto::NodeCertClaims {
                    cert_id: "cert-rev".to_owned(),
                    peer_id: revoked_pid.clone(),
                    label: "revoked".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    can_enroll_ephemeral: false,
                    allowed_projects: Vec::new(),
                    issued_at_ms: 1,
                    expires_at_ms: 99_999,
                    delegation_depth: 0,
                    issuer_cert_id: None,
                },
                issuer_public_key_hex: "00".repeat(32),
                signature_hex: "00".repeat(64),
                delegation_chain: None,
            },
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked: true,
            enrolled_by_cert_id: None,
            paired_at_ms: 1,
            last_seen_ms: Some(5_000),
        }];

        assert_eq!(
            model
                .state()
                .check_writability(&TargetNode::Local, RpcAccessClass::LocalOrWritablePeer),
            WritabilityCheck::Writable
        );
        assert_eq!(
            model.state().check_writability(
                &TargetNode::Remote(dev_pid.clone()),
                RpcAccessClass::LocalOrWritablePeer
            ),
            WritabilityCheck::Writable
        );
        assert_eq!(
            model.state().check_writability(
                &TargetNode::Remote(dev_pid.clone()),
                RpcAccessClass::LocalOnly
            ),
            WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::MethodLocalOnly
            }
        );
        assert_eq!(
            model.state().check_writability(
                &TargetNode::Remote(vm_pid.clone()),
                RpcAccessClass::LocalOrWritablePeer
            ),
            WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::EphemeralVmReadOnly
            }
        );
        assert_eq!(
            model.state().check_writability(
                &TargetNode::Remote(revoked_pid.clone()),
                RpcAccessClass::LocalOrWritablePeer
            ),
            WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PeerRevoked
            }
        );
        assert_eq!(
            model.state().check_writability(
                &TargetNode::Remote(PeerId::from("peer-unknown")),
                RpcAccessClass::LocalOrWritablePeer
            ),
            WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PeerUnknown
            }
        );

        // Fail-closed voice session start against EphemeralVm must be blocked with zero Voice effects.
        let blocked = model.dispatch(UiIntent::StartVoiceSession {
            target: VoiceTarget::ChiefOfStaff {
                peer_id: Some(vm_pid),
            },
            provider_hint: Some("gemini-live".to_owned()),
        });
        assert!(blocked.effects.is_empty());
        assert!(!model.voice_bar_view().active);
    }

    #[test]
    fn ui_model_hot_patches_coalesce_and_markdown_splitter_freezes_closed_blocks() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 10_000);
        let sid = SessionId::from("sess-stream");
        model.state_mut().active_session_id = Some(sid.clone());

        let u1 = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 1,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "First paragraph\n\n".to_owned(),
                },
            }),
        });
        assert!(u1.dirty.contains(DirtySections::STREAMING_TAIL));
        assert!(!u1.dirty.contains(DirtySections::TRANSCRIPT_FULL));
        assert_eq!(u1.patches.len(), 1);
        assert_eq!(u1.patches[0].kind, UiHotPatchKind::AssistantText);

        // Duplicate seq <= 1 must be deduplicated (`PR-05`).
        let dup = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 1,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "DUPLICATE".to_owned(),
                },
            }),
        });
        assert!(dup.dirty.is_empty());
        assert!(dup.patches.is_empty());

        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 2,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "```rust\nfn main() {}\n```\nActive tail".to_owned(),
                },
            }),
        });
        let tail = model.streaming_tail_view();
        assert!(tail.streaming);
        assert_eq!(tail.markdown_split.frozen_blocks.len(), 2);
        assert_eq!(tail.markdown_split.active_tail, "Active tail");
        assert!(!tail.markdown_split.active_tail_is_oversized);
    }

    #[test]
    fn ui_model_duplex_voice_seam_handles_barge_in_and_tool_confirmation() {
        let mut model = UiModel::new(SurfaceCapabilities::ios(), 50_000);
        let start = model.dispatch(UiIntent::StartVoiceSession {
            target: VoiceTarget::ChiefOfStaff { peer_id: None },
            provider_hint: Some("openai-realtime".to_owned()),
        });
        assert!(matches!(
            start.effects.as_slice(),
            [UiEffect::Voice {
                command: VoiceEffect::OpenDuplexSession { .. }
            }]
        ));

        let _ = model.apply_wire(UiWireInput::VoiceHost {
            event: VoiceHostEvent::SessionReady {
                session_id: "vs-1".to_owned(),
                sample_rate_hz: 24_000,
                provider: "openai-realtime".to_owned(),
            },
        });
        let _ = model.apply_wire(UiWireInput::VoiceHost {
            event: VoiceHostEvent::ModelAudioStarted {
                response_id: "resp-1".to_owned(),
            },
        });
        let _ = model.apply_wire(UiWireInput::VoiceHost {
            event: VoiceHostEvent::AudioLevels {
                input_level: 140, // clamped to 100
                output_level: 72,
            },
        });
        match model.voice_bar_view().phase {
            VoiceSessionPhase::Live {
                input_level,
                output_level,
                model_speaking,
                ..
            } => {
                assert_eq!(input_level, 100);
                assert_eq!(output_level, 72);
                assert!(model_speaking);
            }
            other => panic!("expected Live phase, got {other:?}"),
        }

        // User starts speaking while model is speaking -> automatic duplex barge-in interrupt!
        let barge = model.apply_wire(UiWireInput::VoiceHost {
            event: VoiceHostEvent::UserSpeechStarted,
        });
        assert_eq!(
            barge.effects,
            vec![UiEffect::Voice {
                command: VoiceEffect::InterruptModelAudio {
                    response_id: Some("resp-1".to_owned()),
                }
            }]
        );

        // Tool call requires explicit confirmation before execution.
        let _ = model.apply_wire(UiWireInput::VoiceHost {
            event: VoiceHostEvent::ToolCallPendingConfirmation {
                call_id: "call-42".to_owned(),
                summary: "Approve deploy?".to_owned(),
                expires_at_ms: Some(90_000),
            },
        });
        assert!(matches!(
            model.voice_bar_view().phase,
            VoiceSessionPhase::AwaitingToolConfirmation { .. }
        ));

        let resolved = model.dispatch(UiIntent::ResolveVoiceToolConfirmation {
            call_id: "call-42".to_owned(),
            approved: true,
        });
        assert_eq!(
            resolved.effects,
            vec![UiEffect::Voice {
                command: VoiceEffect::ResolveToolConfirmation {
                    call_id: "call-42".to_owned(),
                    approved: true,
                }
            }]
        );
    }

    #[test]
    fn ui_model_artifact_path_traversal_rejected_and_snooze_uses_logical_clock() {
        let mut model = UiModel::new(SurfaceCapabilities::tui(), 100_000);
        let bad = model.dispatch(UiIntent::OpenArtifactSource {
            source: ArtifactSource::WorkspaceFile {
                path: "../../etc/passwd".to_owned(),
                project: None,
                line_anchor: None,
            },
        });
        assert!(bad.effects.is_empty());
        assert!(model.file_drawer_view().drawer.error.is_some());

        // Advance logical clock via Tick and verify Snooze uses injected clock (`now_ms = 250_000`).
        let _ = model.apply_wire(UiWireInput::Tick { now_ms: 250_000 });
        assert_eq!(model.now_ms(), 250_000);

        let mut snap = InboxProjectionSnapshot::from_items(
            vec![InboxProjectionItem {
                id: "card-1".to_owned(),
                card_id: Some("card-1".to_owned()),
                tier: InboxTier::Questions,
                title: "Need input".to_owned(),
                created_at_ms: 1_000,
                updated_at_ms: 1_000,
                ..InboxProjectionItem::default()
            }],
            50_000, // stale snapshot timestamp!
            1,
            None,
        );
        sort_inbox_snapshot(&mut snap);
        model.state_mut().inbox_projection = snap;

        let snz = model.dispatch(UiIntent::SnoozeInboxItem {
            card_id: "card-1".to_owned(),
            duration_ms: 3_600_000,
            peer_id: None,
        });
        let triage_rpc = snz.effects.iter().find_map(|e| match e {
            UiEffect::RpcCall { method, params, .. } if method == "inbox.triage" => Some(params),
            _ => None,
        });
        let params = triage_rpc.expect("SnoozeInboxItem must emit inbox.triage RPC");
        assert_eq!(
            params.get("snoozed_until_ms").and_then(Value::as_u64),
            Some(250_000 + 3_600_000),
            "snooze must use logical now_ms, never stale snapshot.generated_at_ms"
        );
    }

    #[test]
    fn four_surface_parity_produces_identical_inbox_and_sidebar_ordering() {
        let surfaces = [
            SurfaceCapabilities::web(),
            SurfaceCapabilities::macos(),
            SurfaceCapabilities::ios(),
            SurfaceCapabilities::tui(),
        ];
        assert_eq!(surfaces[0].surface, SurfaceKind::Web);

        let mut models: Vec<UiModel> = surfaces
            .into_iter()
            .map(|caps| UiModel::new(caps, 500_000))
            .collect();

        let mut members = BTreeMap::new();
        for (name, st, parent) in [
            ("coordinator", MemberState::Waiting, None),
            ("z-active", MemberState::Working, Some("coordinator")),
            ("a-waiting", MemberState::Waiting, Some("coordinator")),
            ("b-stopped", MemberState::Stopped, Some("coordinator")),
        ] {
            members.insert(
                name.to_owned(),
                SwarmMember {
                    name: name.to_owned(),
                    session_id: SessionId::from(format!("s-{name}")),
                    state: st,
                    model: ModelConfig::new("gemini-2.5-pro"),
                    workspace_path: "/tmp/ws".to_owned(),
                    workspace_mode: epsilon_proto::WorkspaceMode::Inherit,
                    branch: None,
                    parent: parent.map(str::to_owned),
                    spawned_by: parent.map(str::to_owned),
                    depth: if parent.is_some() { 1 } else { 0 },
                    last_board_seq: 0,
                    host_peer: None,
                    dispatch_epoch: 0,
                    ephemeral: false,
                    fault_counters: Default::default(),
                    disposition: None,
                },
            );
        }
        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-parity"),
            title: "Parity Swarm".to_owned(),
            base_repo_path: "/tmp/ws".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };

        let mut snap = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "res-old".to_owned(),
                    tier: InboxTier::Resolved,
                    created_at_ms: 1,
                    updated_at_ms: 100,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "res-new".to_owned(),
                    tier: InboxTier::Resolved,
                    created_at_ms: 1,
                    updated_at_ms: 500,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "q-old".to_owned(),
                    tier: InboxTier::Questions,
                    created_at_ms: 10,
                    updated_at_ms: 10,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "appr-urgent".to_owned(),
                    tier: InboxTier::NeedsApproval,
                    created_at_ms: 50,
                    expires_at_ms: Some(600_000),
                    ..InboxProjectionItem::default()
                },
            ],
            500_000,
            1,
            None,
        );
        sort_inbox_snapshot(&mut snap);

        for m in &mut models {
            m.state_mut().hydrate_swarm(roster.clone(), vec![], 0);
            m.state_mut().inbox_projection = snap.clone();
        }

        let baseline_inbox = models[0].inbox_view();
        let baseline_roster = models[0].agents_roster_view();
        let names: Vec<&str> = baseline_roster
            .rows
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        // Coordinator pinned first, then Working ("z-active") before Waiting ("a-waiting"), Stopped hidden by default
        assert_eq!(names, vec!["coordinator", "z-active", "a-waiting"]);
        assert_eq!(baseline_inbox.visible_items[0].id, "appr-urgent");
        assert_eq!(baseline_inbox.visible_items[1].id, "q-old");

        for m in &models[1..] {
            assert_eq!(m.inbox_view(), baseline_inbox);
            assert_eq!(m.agents_roster_view(), baseline_roster);
        }

        let _ = (
            EntryId::from("e-1"),
            NodeCapabilities::default(),
            RpcResponse::ok(RpcId::from(1), json!({})),
        );
    }

    fn seed_iui_respond_block(model: &mut UiModel, sid: &str, msg_id: &str, card_id: &str) {
        let src = format!(
            ":::ui id=\"card-ui\" title=\"Card\"\n---js\nfunction send() {{ respondToCard(\"{card_id}\", \"confirm\"); }}\n---\n<Button label=\"Confirm\" onClick={{send}} />\n:::"
        );
        model.state_mut().active_session_id = Some(SessionId::from(sid));
        model
            .state_mut()
            .transcript
            .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from(msg_id)),
                thought: None,
                text: src.clone(),
                streaming: false,
                usage: None,
                finish_reason: Some("stop".to_owned()),
            }));
        assert!(model.iui.sync_finalized_message(sid, msg_id, &src));
    }

    #[test]
    fn iui_respond_to_card_fails_closed_for_unknown_and_approval_and_emits_valid_rpc() {
        use crate::state::WebCardStatus;
        use epsilon_proto::ScopeId;

        // (a) Unknown card_id MUST fail closed with zero RPC, error toast, and diagnostic error.
        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        model.state_mut().connection = ConnectionStatus::Connected;
        seed_iui_respond_block(&mut model, "sess-1", "m-unk", "card-does-not-exist");

        let upd = model.dispatch(UiIntent::IuiDispatchEvent {
            block_id: "msg:m-unk:b0".to_owned(),
            handler_name: "send".to_owned(),
            arg: None,
        });
        assert!(
            !upd.effects.iter().any(|e| matches!(
                e,
                UiEffect::RpcCall { method, .. } if method == "card.respond"
            )),
            "unknown card_id must emit ZERO card.respond RPC"
        );
        assert!(upd.dirty.contains(DirtySections::TOASTS));
        assert!(upd.dirty.contains(DirtySections::DIAGNOSTICS));
        assert!(
            model
                .toasts_view()
                .active
                .as_ref()
                .is_some_and(|t| t.is_error && t.message.contains("unknown card_id")),
            "unknown card_id must emit error toast"
        );

        // (b) Approvals matched via `card_id`, `approval_id`, `item_kind`, or `card_kind`
        //     MUST ALL fail closed with zero RPC!
        let approval_cases: Vec<(&str, InboxProjectionItem)> = vec![
            (
                "card-via-card-id",
                InboxProjectionItem {
                    id: "proj-1".to_owned(),
                    card_id: Some("card-via-card-id".to_owned()),
                    tier: InboxTier::Questions,
                    card_kind: Some("approval".to_owned()),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    ..InboxProjectionItem::default()
                },
            ),
            (
                "appr-via-approval-id",
                InboxProjectionItem {
                    id: "proj-2".to_owned(),
                    approval_id: Some("appr-via-approval-id".to_owned()),
                    tier: InboxTier::Questions,
                    swarm_id: Some(SwarmId::from("sw-1")),
                    ..InboxProjectionItem::default()
                },
            ),
            (
                "card-via-item-kind",
                InboxProjectionItem {
                    id: "card-via-item-kind".to_owned(),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Approval),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    ..InboxProjectionItem::default()
                },
            ),
        ];
        for (idx, (cid, item)) in approval_cases.into_iter().enumerate() {
            let mut m = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
            m.state_mut().connection = ConnectionStatus::Connected;
            m.state_mut().inbox_projection.items.push(item);
            let mid = format!("m-appr-{idx}");
            seed_iui_respond_block(&mut m, "sess-1", &mid, cid);
            let u = m.dispatch(UiIntent::IuiDispatchEvent {
                block_id: format!("msg:{mid}:b0"),
                handler_name: "send".to_owned(),
                arg: None,
            });
            assert!(
                !u.effects.iter().any(|e| matches!(
                    e,
                    UiEffect::RpcCall { method, .. } if method == "card.respond"
                )),
                "approval '{cid}' must fail closed with zero RPC"
            );
            assert!(
                m.toasts_view()
                    .active
                    .as_ref()
                    .is_some_and(|t| t.is_error && t.message.contains("approval")),
                "approval '{cid}' must report approval-forbidden error toast"
            );
        }

        // (c1) Known non-approval card with `swarm_id` emits valid `card.respond` with `from: "user"` + `swarm_id`.
        let mut m_swarm = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        m_swarm.state_mut().connection = ConnectionStatus::Connected;
        m_swarm.state_mut().inbox_cards.push(WebCardView {
            card_id: "q-card-1".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("sw-alpha")),
            peer_id: None,
            node_label: None,
            author: "worker-1".to_owned(),
            delegated_by: None,
            title: "Pick target".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Proceed?".to_owned(),
                choices: Vec::new(),
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        seed_iui_respond_block(&mut m_swarm, "sess-1", "m-q1", "q-card-1");
        let u_swarm = m_swarm.dispatch(UiIntent::IuiDispatchEvent {
            block_id: "msg:m-q1:b0".to_owned(),
            handler_name: "send".to_owned(),
            arg: None,
        });
        let rpc_params = u_swarm
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { method, params, .. } if method == "card.respond" => {
                    Some(params)
                }
                _ => None,
            })
            .expect("known non-approval card with swarm_id must emit card.respond RPC");
        assert_eq!(rpc_params.get("card_id"), Some(&json!("q-card-1")));
        assert_eq!(rpc_params.get("from"), Some(&json!("user")));
        assert_eq!(rpc_params.get("swarm_id"), Some(&json!("sw-alpha")));
        assert_eq!(rpc_params.get("action"), Some(&json!("confirm")));

        // (c2) Known non-approval projection item with `scope_id` (no `swarm_id`) emits `from: "user"` + `scope_id`.
        let mut m_scope = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        m_scope.state_mut().connection = ConnectionStatus::Connected;
        m_scope
            .state_mut()
            .inbox_projection
            .items
            .push(InboxProjectionItem {
                id: "proj-q2".to_owned(),
                card_id: Some("q-card-2".to_owned()),
                tier: InboxTier::Questions,
                item_kind: Some(InboxItemKind::Card),
                card_kind: Some("question".to_owned()),
                scope_id: Some(ScopeId::new("sess-scope-2").expect("valid scope")),
                swarm_id: None,
                ..InboxProjectionItem::default()
            });
        seed_iui_respond_block(&mut m_scope, "sess-1", "m-q2", "q-card-2");
        let u_scope = m_scope.dispatch(UiIntent::IuiDispatchEvent {
            block_id: "msg:m-q2:b0".to_owned(),
            handler_name: "send".to_owned(),
            arg: None,
        });
        let scope_params = u_scope
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { method, params, .. } if method == "card.respond" => {
                    Some(params)
                }
                _ => None,
            })
            .expect("known non-approval card with scope_id must emit card.respond RPC");
        assert_eq!(scope_params.get("card_id"), Some(&json!("q-card-2")));
        assert_eq!(scope_params.get("from"), Some(&json!("user")));
        assert_eq!(scope_params.get("scope_id"), Some(&json!("sess-scope-2")));
        assert!(scope_params.get("swarm_id").is_none());

        // (c3) Known non-approval card missing BOTH `swarm_id` and `scope_id` fails closed with zero RPC.
        let mut m_noscope = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        m_noscope.state_mut().connection = ConnectionStatus::Connected;
        m_noscope
            .state_mut()
            .inbox_projection
            .items
            .push(InboxProjectionItem {
                id: "q-no-scope".to_owned(),
                card_id: Some("q-no-scope".to_owned()),
                tier: InboxTier::Questions,
                item_kind: Some(InboxItemKind::Card),
                scope_id: None,
                swarm_id: None,
                ..InboxProjectionItem::default()
            });
        seed_iui_respond_block(&mut m_noscope, "sess-1", "m-q3", "q-no-scope");
        let u_noscope = m_noscope.dispatch(UiIntent::IuiDispatchEvent {
            block_id: "msg:m-q3:b0".to_owned(),
            handler_name: "send".to_owned(),
            arg: None,
        });
        assert!(
            !u_noscope.effects.iter().any(|e| matches!(
                e,
                UiEffect::RpcCall { method, .. } if method == "card.respond"
            )),
            "card without swarm_id or scope_id must fail closed with zero RPC"
        );
    }

    #[test]
    fn day1_cos_prompt_queue_dedupes_init_clears_on_error_and_resets_on_disconnect() {
        // (a) 2 rapid Day-1 prompts queue both in FIFO order & emit only 1 `user_agent.init`.
        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        model.state_mut().connection = ConnectionStatus::Connected;

        let u1 = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
            text: "First Day-1 prompt".to_owned(),
            mode: PromptMode::Normal,
        }));
        let init_id = u1
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { id, method, .. } if method == "user_agent.init" => Some(*id),
                _ => None,
            })
            .expect("first Day-1 prompt must emit user_agent.init");

        let u2 = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
            text: "Second Day-1 prompt".to_owned(),
            mode: PromptMode::Normal,
        }));
        assert!(
            !u2.effects.iter().any(|e| matches!(
                e,
                UiEffect::RpcCall { method, .. } if method == "user_agent.init"
            )),
            "second Day-1 prompt while user_agent.init is in-flight must NOT emit duplicate init"
        );
        assert_eq!(model.state().pending_cos_prompts.len(), 2);

        // Responding to `user_agent.init` drains BOTH prompts in FIFO order!
        let ua_rec = UserAgentRecord {
            session_id: SessionId::from("ua-sess-1"),
            placement: epsilon_proto::UserAgentPlacement::Pinned {
                server_id: "local".to_owned(),
            },
            epoch: 1,
            home_dir: "/tmp/ua".to_owned(),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: 1_700_000_000_001,
            updated_at_ms: 1_700_000_000_001,
        };
        let ua_resp = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::from(init_id),
                json!({ "user_agent": ua_rec }),
            )),
        });
        let sent_prompts: Vec<&str> = ua_resp
            .effects
            .iter()
            .filter_map(|e| match e {
                UiEffect::RpcCall { method, params, .. } if method == "session.prompt" => {
                    params.get("text").and_then(Value::as_str)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            sent_prompts,
            vec!["First Day-1 prompt", "Second Day-1 prompt"],
            "queued Day-1 prompts must drain in exact FIFO order"
        );
        assert!(model.state().pending_cos_prompts.is_empty());

        // (b1) `user_agent.init` RPC error clears `pending_cos_prompts`.
        let mut m_err = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        m_err.state_mut().connection = ConnectionStatus::Connected;
        let ue = m_err.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
            text: "Will fail init".to_owned(),
            mode: PromptMode::Normal,
        }));
        let err_init_id = ue
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { id, method, .. } if method == "user_agent.init" => Some(*id),
                _ => None,
            })
            .expect("user_agent.init id");
        assert_eq!(m_err.state().pending_cos_prompts.len(), 1);
        let _ = m_err.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::err(
                RpcId::from(err_init_id),
                epsilon_proto::RpcError::new(-32000, "provider unconfigured"),
            )),
        });
        assert!(
            m_err.state().pending_cos_prompts.is_empty(),
            "user_agent.init RPC error must clear pending_cos_prompts"
        );

        // (b2) `user_agent.init` returning `user_agent: null` (`rec == None`) clears `pending_cos_prompts`.
        let mut m_none = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        m_none.state_mut().connection = ConnectionStatus::Connected;
        let un = m_none.dispatch(UiIntent::LaunchChiefOfStaff {
            initial_prompt: Some("Stale prompt".to_owned()),
        });
        let none_init_id = un
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { id, method, .. } if method == "user_agent.init" => Some(*id),
                _ => None,
            })
            .expect("user_agent.init id");
        assert_eq!(m_none.state().pending_cos_prompts.len(), 1);
        let _ = m_none.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::from(none_init_id),
                json!({ "user_agent": null }),
            )),
        });
        assert!(
            m_none.state().pending_cos_prompts.is_empty(),
            "rec == None in apply_user_agent_payload must clear pending_cos_prompts"
        );

        // (c) Local disconnect clears `pending_cos_prompts`, `reload_in_flight`, `pairing.in_flight`,
        //     and stale local `pending_model_rpcs`, and lets reconnect dispatch a fresh init.
        let mut m_disc = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        m_disc.state_mut().connection = ConnectionStatus::Connected;
        let _ = m_disc.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
            text: "Before disconnect".to_owned(),
            mode: PromptMode::Normal,
        }));
        let _ = m_disc.dispatch(UiIntent::ReloadDaemonConfig);
        let _ = m_disc.dispatch(UiIntent::StartMobilePairingV3 {
            label: Some("iPhone".to_owned()),
            include_qr_svg: true,
            include_qr_utf8: true,
        });
        assert_eq!(m_disc.state().pending_cos_prompts.len(), 1);
        assert!(m_disc.onboarding_view().readiness.reload_in_flight);
        assert!(m_disc.onboarding_view().pairing.in_flight);
        assert!(!m_disc.pending_model_rpcs.is_empty());

        let _ = m_disc.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Disconnected {
                reason: "daemon restarted".to_owned(),
            },
        });
        assert!(m_disc.state().pending_cos_prompts.is_empty());
        assert!(!m_disc.onboarding_view().readiness.reload_in_flight);
        assert!(!m_disc.onboarding_view().pairing.in_flight);
        assert!(m_disc.pending_model_rpcs.is_empty());

        // After reconnect, a new Day-1 prompt can emit a fresh `user_agent.init`!
        let _ = m_disc.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Connected,
        });
        let after_reconn = m_disc.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
            text: "After reconnect".to_owned(),
            mode: PromptMode::Normal,
        }));
        assert!(
            after_reconn.effects.iter().any(|e| matches!(
                e,
                UiEffect::RpcCall { method, .. } if method == "user_agent.init"
            )),
            "fresh Day-1 prompt after reconnect must emit user_agent.init"
        );
    }

    #[test]
    fn poll_mobile_pairing_v3_clears_sensitive_uri_and_qr_on_all_terminal_states() {
        for terminal_state in ["completed", "expired", "cancelled", "rejected"] {
            let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
            model.state_mut().connection = ConnectionStatus::Connected;
            let start = model.dispatch(UiIntent::StartMobilePairingV3 {
                label: Some("iPhone".to_owned()),
                include_qr_svg: true,
                include_qr_utf8: true,
            });
            let start_id = start
                .effects
                .iter()
                .find_map(|e| match e {
                    UiEffect::RpcCall { id, method, .. } if method == "mesh.pair.start" => {
                        Some(*id)
                    }
                    _ => None,
                })
                .expect("mesh.pair.start id");
            let _ = model.apply_wire(UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse::ok(
                    RpcId::from(start_id),
                    json!({
                        "session_id": "pair-term-1",
                        "pairing_uri": "epsilon-pair://v3#secret-payload",
                        "qr_svg": "<svg>qr</svg>",
                        "qr_utf8": "██",
                        "host_peer_id": "peer-host",
                        "expires_at_ms": 1_700_000_300_000u64,
                        "state": "waiting",
                        "sas_code": "123456"
                    }),
                )),
            });
            assert!(model.onboarding_view().pairing.pairing_uri.is_some());
            assert!(model.onboarding_view().pairing.qr_svg.is_some());
            assert!(model.onboarding_view().pairing.qr_utf8.is_some());

            let poll = model.dispatch(UiIntent::PollMobilePairingV3 {
                session_id: "pair-term-1".to_owned(),
            });
            let poll_id = poll
                .effects
                .iter()
                .find_map(|e| match e {
                    UiEffect::RpcCall { id, method, .. } if method == "mesh.pair.status" => {
                        Some(*id)
                    }
                    _ => None,
                })
                .expect("mesh.pair.status id");
            let _ = model.apply_wire(UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse::ok(
                    RpcId::from(poll_id),
                    json!({
                        "session_id": "pair-term-1",
                        "state": terminal_state,
                        "sas_code": "123456"
                    }),
                )),
            });
            let p = model.onboarding_view().pairing;
            assert_eq!(p.state.as_deref(), Some(terminal_state));
            assert!(
                p.pairing_uri.is_none(),
                "pairing_uri must be cleared on terminal state '{terminal_state}'"
            );
            assert!(
                p.qr_svg.is_none(),
                "qr_svg must be cleared on terminal state '{terminal_state}'"
            );
            assert!(
                p.qr_utf8.is_none(),
                "qr_utf8 must be cleared on terminal state '{terminal_state}'"
            );
        }
    }
}
