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
    AgentDisposition, AgentId, AgentNode, ApprovalDecisionKind, BoardMessage, CosBoundaryPolicy,
    CrossNodeBudgetSummary, DaemonEvent, EventScope, InboxItemKind, InboxProjectionItem,
    InboxProjectionSnapshot, InboxTier, InboxTierCounts, MESH_COS_SCOPE_ID, ModelConfig, PeerId,
    PrivacyBoundary, ProjectKind, ProjectRecord, ProjectSlug, PromptMode, RpcId, RpcOutcome,
    RpcRequest, ScopeId, ServerFrame, SessionId, SessionState, SignedMobileApprovalDecision,
    SwarmId, SwarmMember, SwarmRoster, TaskInfo, TokenUsage, TransportPath, UserAgentRecord,
    WorkspaceMode,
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
    InboxFilterCounts, MeshStatusSnapshot, ProviderReadinessSnapshot, PwaPendingUpdate,
    PwaReleaseVerification, QueuedPromptChip, RelayFailoverState, RemoteInboxNodeStatus, SwarmKey,
    SwarmTreeRow, TreeNodeRow, UiTrustMode, WebCardKind, WebCardView, WebSessionSummary,
    WebTranscriptItem, WebUiState, finalize_visible_tree_topology, is_session_active,
    match_session_to_project, sanitize_fallback_agent_id,
};
use crate::transport::{
    ActiveModal, AgentTab, ConnectionStatus, InboxFilter, InspectorTab, PlaintextJsonCodec,
    QueueTransport, SidebarFilterMode, SpawnAgentModalState, SwarmTab, ThemeMode, TransportKind,
    UiEvent, WebAction, WebTransport, WebView,
};
use crate::voice::{VoiceBarView, VoiceEffect, VoiceHostEvent, VoiceTarget};

/// Unified navigation route across Desktop, Compact Mobile, and Keyboard Terminal surfaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum UiRoute {
    Inbox,
    /// Canonical ADR 0028 route targeting any node in the unified `AgentTree` (`Chat` | `Board`).
    Agent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        node_id: AgentId,
        #[serde(default)]
        tab: AgentTab,
    },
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

/// Canonical 2-route ADR 0028 navigation target (`Inbox | Agent`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum CanonicalRoute {
    Inbox,
    Agent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        node_id: AgentId,
        #[serde(default)]
        tab: AgentTab,
    },
}

impl UiRoute {
    /// Collapse any legacy or canonical [`UiRoute`] onto the canonical 2-route [`CanonicalRoute`]
    /// (`Inbox | Agent`, ADR 0028) without breaking existing TUI/WebUI/Mobile callers.
    pub fn to_canonical(&self, state: &WebUiState) -> CanonicalRoute {
        let root_id = || AgentId::new(MESH_COS_SCOPE_ID).expect("valid root scope id");
        match self {
            Self::Inbox => CanonicalRoute::Inbox,
            Self::Agent {
                peer_id,
                node_id,
                tab,
            } => CanonicalRoute::Agent {
                peer_id: peer_id.clone(),
                node_id: node_id.clone(),
                tab: *tab,
            },
            Self::ChiefOfStaff { peer_id } => CanonicalRoute::Agent {
                peer_id: peer_id.clone(),
                node_id: root_id(),
                tab: AgentTab::Chat,
            },
            Self::Project { peer_id, slug } => {
                let nodes = state.effective_agent_nodes();
                let expected_cos_id = format!("cos.{}", slug.as_str());
                let node_id = nodes
                    .values()
                    .find(|n| {
                        n.id.as_str() == expected_cos_id
                            || (n.project.as_ref() == Some(slug)
                                && n.parent_id
                                    .as_ref()
                                    .is_none_or(|p| p.as_str() == MESH_COS_SCOPE_ID)
                                && n.has_memory)
                    })
                    .map(|n| n.id.clone())
                    .unwrap_or_else(|| sanitize_fallback_agent_id(&expected_cos_id, "cos"));
                CanonicalRoute::Agent {
                    peer_id: peer_id.clone(),
                    node_id,
                    tab: AgentTab::Chat,
                }
            }
            Self::Swarm { key, tab } => {
                let nodes = state.effective_agent_nodes();
                let board_id = sanitize_fallback_agent_id(key.swarm_id.as_str(), "swarm");
                let node_id = state
                    .active_session_id
                    .as_ref()
                    .and_then(|sid| {
                        nodes
                            .values()
                            .find(|n| {
                                n.session_id == *sid
                                    && n.board
                                        .as_ref()
                                        .is_some_and(|b| b.board_scope_id == board_id)
                            })
                            .map(|n| n.id.clone())
                    })
                    .or_else(|| {
                        nodes
                            .values()
                            .find(|n| {
                                n.id == board_id
                                    || n.board.as_ref().is_some_and(|b| {
                                        b.board_scope_id == board_id && b.handle == "coordinator"
                                    })
                            })
                            .map(|n| n.id.clone())
                    })
                    .unwrap_or(board_id);
                let agent_tab = match tab {
                    SwarmTab::Board => AgentTab::Board,
                    SwarmTab::Chat | SwarmTab::Agents => AgentTab::Chat,
                };
                CanonicalRoute::Agent {
                    peer_id: key.host_peer.clone(),
                    node_id,
                    tab: agent_tab,
                }
            }
            Self::Session {
                peer_id,
                session_id,
            } => {
                let node_id = state
                    .agent_node_for_session(session_id)
                    .unwrap_or_else(|| sanitize_fallback_agent_id(session_id.as_str(), "solo"));
                CanonicalRoute::Agent {
                    peer_id: peer_id.clone(),
                    node_id,
                    tab: AgentTab::Chat,
                }
            }
        }
    }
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
    /// Toggle project expand/collapse in the sidebar (active projects default expanded; idle default collapsed).
    ToggleProjectGroup { slug: ProjectSlug },
    /// Toggle visibility of folded idle projects in the sidebar.
    ToggleIdleProjects,
    /// Switch sidebar filter mode (`active` vs `all`).
    SetSidebarFilterMode { mode: SidebarFilterMode },
    /// Set deterministic client-side sidebar search filter query.
    SetSidebarQuery { query: String },
    /// Toggle visibility of idle swarms within a project group.
    ToggleProjectIdleSwarms { slug: ProjectSlug },
    /// Toggle node-level collapse inside the hierarchical Swarm Org-Tree visualization.
    ToggleSwarmTreeNode {
        swarm_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_peer: Option<PeerId>,
        member_name: String,
    },
    /// Set the active honest trust posture (and optionally enable direct per-peer `Noise_IK` mode).
    SetTrustMode {
        trust_mode: UiTrustMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direct_multi_peer_mode: Option<bool>,
    },
    /// Update TOFU-pinned PWA release manifest verification state and optional staged update banner.
    SetPwaReleaseStatus {
        release: PwaReleaseVerification,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_update: Option<PwaPendingUpdate>,
    },
    /// Update ordered `[coordA, coordB]` blind relay failover telemetry and active relay label.
    SetRelayFailoverStatus { relay_failover: RelayFailoverState },
    /// Submit an Ed25519-signed approval decision (`inbox.approve_signed`) directly to `target_peer`
    /// with zero forwarding parameters (`[D68]`/`[D70]`/`SEC-10`).
    SubmitSignedApproval {
        target_peer: PeerId,
        decision: SignedMobileApprovalDecision,
    },
    /// Select a canonical `AgentNode` in the unified 2-route `AgentTree` UI (ADR 0028).
    SelectAgentNode {
        node_id: AgentId,
        #[serde(default)]
        tab: Option<AgentTab>,
    },
    /// Collapse or expand a node's subtree in the unified `AgentTree` sidebar (ADR 0028).
    ToggleAgentNodeCollapsed { node_id: AgentId },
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
    UpdateSpawnAgentModal { form: SpawnAgentModalState },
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport_path: Option<TransportPath>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_mode: Option<UiTrustMode>,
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
    /// Number of hidden inactive agents (`Waiting`, `Stopped`, or `Killed` without active focus or
    /// blocking attention) folded behind the `"Show N inactive agents"` disclosure.
    pub hidden_retired_count: usize,
    /// Number of non-coordinator child workers in the swarm roster (or `member_count.saturating_sub(1)`
    /// before the roster loads), used by sidebars to decide whether to show an expand chevron.
    #[serde(default)]
    pub child_worker_count: usize,
    #[serde(default)]
    pub working_count: usize,
    #[serde(default)]
    pub waiting_count: usize,
    #[serde(default)]
    pub retired_count: usize,
    #[serde(default)]
    pub is_active: bool,
    #[serde(default)]
    pub board_seq: u64,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

fn is_default_project_kind(k: &ProjectKind) -> bool {
    *k == ProjectKind::Repo
}

fn is_default_boundary(b: &CosBoundaryPolicy) -> bool {
    *b == CosBoundaryPolicy::Standard
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SidebarProjectGroup {
    pub slug: ProjectSlug,
    pub name: String,
    pub is_remote_only: bool,
    pub swarms: Vec<SidebarSwarmNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_node_budget: Option<CrossNodeBudgetSummary>,
    #[serde(default)]
    pub repo_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
    #[serde(default)]
    pub sessions: Vec<WebSessionSummary>,
    #[serde(default)]
    pub active_swarms: Vec<SidebarSwarmNode>,
    #[serde(default)]
    pub idle_swarms: Vec<SidebarSwarmNode>,
    #[serde(default)]
    pub active_agent_count: usize,
    #[serde(default)]
    pub total_agent_count: usize,
    #[serde(default)]
    pub active_swarm_count: usize,
    #[serde(default)]
    pub idle_swarm_count: usize,
    #[serde(default)]
    pub active_session_count: usize,
    #[serde(default)]
    pub is_idle: bool,
    #[serde(default)]
    pub collapsed: bool,
    #[serde(default)]
    pub show_idle_swarms: bool,
    #[serde(default, skip_serializing_if = "is_default_project_kind")]
    pub kind: ProjectKind,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cos_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cos_active: bool,
    #[serde(default, skip_serializing_if = "is_default_boundary")]
    pub boundary: CosBoundaryPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node_label: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pinned_node_online: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub inbox_badge_count: usize,
}

/// Recursive ViewModel node for the unified `AgentTree` sidebar (ADR 0028).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTreeNodeView {
    pub id: AgentId,
    pub path: String,
    pub slug: String,
    pub label: String,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<AgentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub privacy: PrivacyBoundary,
    pub disposition: AgentDisposition,
    pub model_id: String,
    pub workspace_mode: WorkspaceMode,
    pub has_memory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    pub unread_mentions: usize,
    pub depth: usize,
    pub collapsed: bool,
    pub is_active: bool,
    pub is_root: bool,
    pub is_persistent: bool,
    pub archived: bool,
    #[serde(default)]
    pub children: Vec<AgentTreeNodeView>,
}

/// Unified recursive `AgentTree` sidebar projection (ADR 0028).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTreeSidebarView {
    #[serde(default)]
    pub roots: Vec<AgentTreeNodeView>,
    #[serde(default)]
    pub total_nodes: usize,
    #[serde(default)]
    pub active_nodes: usize,
    #[serde(default)]
    pub unread_inbox_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_node_id: Option<AgentId>,
}

impl AgentTreeSidebarView {
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.total_nodes == 0 && self.selected_node_id.is_none()
    }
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
    #[serde(default)]
    pub active_projects: Vec<SidebarProjectGroup>,
    #[serde(default)]
    pub idle_projects: Vec<SidebarProjectGroup>,
    #[serde(default)]
    pub idle_projects_count: usize,
    #[serde(default)]
    pub show_idle_projects: bool,
    #[serde(default)]
    pub filter_mode: SidebarFilterMode,
    #[serde(default)]
    pub sidebar_query: String,
    #[serde(default)]
    pub chief_of_staff_active: bool,
    #[serde(default)]
    pub standalone_active_swarms: Vec<SidebarSwarmNode>,
    #[serde(default)]
    pub standalone_idle_swarms: Vec<SidebarSwarmNode>,
    /// Running standalone solo sessions (`Streaming | RunningTool | Compacting`) for `"Active only"` mode.
    #[serde(default)]
    pub active_solo_sessions: Vec<WebSessionSummary>,
    /// Total currently running agents across Chief of Staff, all projects/swarms, and solo chats.
    #[serde(default)]
    pub running_agents_total: usize,
    /// Unified recursive `AgentTree` sidebar projection (ADR 0028, additive).
    #[serde(default, skip_serializing_if = "AgentTreeSidebarView::is_empty")]
    pub agent_tree: AgentTreeSidebarView,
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
    #[serde(default)]
    pub swarm_title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
    #[serde(default)]
    pub working_count: usize,
    #[serde(default)]
    pub waiting_count: usize,
    #[serde(default)]
    pub stopped_count: usize,
    #[serde(default)]
    pub killed_count: usize,
    #[serde(default)]
    pub hidden_retired_count: usize,
    #[serde(default)]
    pub max_depth: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_member: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    pub tasks: Vec<TaskInfo>,
    pub tasks_filter: String,
    pub tree_rows: Vec<TreeNodeRowView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_agent: Option<SpawnAgentModalState>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_mode: Option<UiTrustMode>,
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
    inbox_hydration_seeded: bool,
    awaiting_reconnect_inbox_seed: bool,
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
            inbox_hydration_seeded: false,
            awaiting_reconnect_inbox_seed: false,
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
        let mut effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
            UiIntent::Ui(ev) => self.dispatch_ui_event(ev),
            UiIntent::ToggleProjectGroup { slug } => {
                self.dispatch_ui_event(UiEvent::ToggleProjectGroup { slug })
            }
            UiIntent::ToggleIdleProjects => self.dispatch_ui_event(UiEvent::ToggleIdleProjects),
            UiIntent::SetSidebarFilterMode { mode } => {
                self.dispatch_ui_event(UiEvent::SetSidebarFilterMode { mode })
            }
            UiIntent::SetSidebarQuery { query } => {
                self.dispatch_ui_event(UiEvent::SetSidebarQuery { query })
            }
            UiIntent::ToggleProjectIdleSwarms { slug } => {
                self.dispatch_ui_event(UiEvent::ToggleProjectIdleSwarms { slug })
            }
            UiIntent::ToggleSwarmTreeNode {
                swarm_id,
                host_peer,
                member_name,
            } => self.dispatch_ui_event(UiEvent::ToggleSwarmTreeNode {
                swarm_id,
                host_peer,
                member_name,
            }),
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
                let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
                let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
                    self.state.status_banner = Some(reason.user_message().into_owned());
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
                    self.state.status_banner = Some(reason.user_message().into_owned());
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
                let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
                    self.state.status_banner = Some(reason.user_message().into_owned());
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
                let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
                let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
                let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
            UiIntent::SetTrustMode {
                trust_mode,
                direct_multi_peer_mode,
            } => {
                self.state.trust_mode = Some(trust_mode);
                if let Some(enabled) = direct_multi_peer_mode {
                    self.state.direct_multi_peer_mode = enabled;
                }
                self.finish_update(
                    DirtySections::SHELL_CHROME
                        .union(DirtySections::CONVERSATION_HEADER)
                        .union(DirtySections::DIAGNOSTICS)
                        .union(DirtySections::ONBOARDING)
                        .union(DirtySections::MODAL),
                    Vec::new(),
                )
            }
            UiIntent::SetPwaReleaseStatus {
                release,
                pending_update,
            } => {
                self.state.pwa_release = release;
                if pending_update.is_some() {
                    self.state.pending_pwa_update = pending_update;
                }
                self.finish_update(
                    DirtySections::SHELL_CHROME
                        .union(DirtySections::CONVERSATION_HEADER)
                        .union(DirtySections::DIAGNOSTICS)
                        .union(DirtySections::MODAL),
                    Vec::new(),
                )
            }
            UiIntent::SetRelayFailoverStatus { relay_failover } => {
                if let Some(UiTrustMode::BlindRelayOnly {
                    ref mut relay_label,
                }) = self.state.trust_mode
                    && let Some(ref active) = relay_failover.active_relay
                    && !active.trim().is_empty()
                {
                    *relay_label = active.trim().to_owned();
                }
                self.state.relay_failover = relay_failover;
                self.finish_update(
                    DirtySections::SHELL_CHROME
                        .union(DirtySections::CONVERSATION_HEADER)
                        .union(DirtySections::DIAGNOSTICS)
                        .union(DirtySections::ONBOARDING)
                        .union(DirtySections::MODAL),
                    Vec::new(),
                )
            }
            UiIntent::SubmitSignedApproval {
                target_peer,
                decision,
            } => {
                let id = self.state.alloc_ui_model_rpc_id();
                self.finish_update(
                    DirtySections::INBOX,
                    vec![UiEffect::RpcCall {
                        id,
                        target_peer: Some(target_peer),
                        method: "inbox.approve_signed".to_owned(),
                        params: json!({ "decision": decision }),
                        timeout_ms: None,
                    }],
                )
            }
            UiIntent::SelectAgentNode { node_id, tab } => {
                self.dispatch_ui_event(UiEvent::SelectAgentNode { node_id, tab })
            }
            UiIntent::ToggleAgentNodeCollapsed { node_id } => {
                self.dispatch_ui_event(UiEvent::ToggleAgentNodeCollapsed { node_id })
            }
            UiIntent::SendToAgent {
                target,
                prompt,
                mode,
                wait,
            } => self.dispatch_ui_event(UiEvent::SendToAgent {
                target,
                prompt,
                mode,
                wait,
            }),
            UiIntent::SpawnAgentNode {
                parent,
                name,
                project,
                workspace_mode,
                skills,
                has_memory,
                privacy,
                model,
                brief,
                persistent,
                new_board,
            } => self.dispatch_ui_event(UiEvent::SpawnAgentNode {
                parent,
                name,
                project,
                workspace_mode,
                skills,
                has_memory,
                privacy,
                model,
                brief,
                persistent,
                new_board,
            }),
            UiIntent::RequestAgentDigest { target, project } => {
                self.dispatch_ui_event(UiEvent::RequestAgentDigest { target, project })
            }
            UiIntent::UpdateSpawnAgentModal { form } => {
                self.dispatch_ui_event(UiEvent::UpdateSpawnAgentModal { form })
            }
        }
    }

    /// Set the active honest [`UiTrustMode`] programmatically.
    pub fn set_trust_mode(&mut self, trust_mode: UiTrustMode) -> UiUpdate {
        self.dispatch(UiIntent::SetTrustMode {
            trust_mode,
            direct_multi_peer_mode: None,
        })
    }

    /// Enable or disable direct per-peer `Noise_IK` multi-peer fan-out mode.
    pub fn set_direct_multi_peer_mode(&mut self, enabled: bool) {
        self.state.direct_multi_peer_mode = enabled;
    }

    fn dispatch_ui_event(&mut self, ev: UiEvent) -> UiUpdate {
        // In direct_multi_peer_mode, route approval decisions via Ed25519 signing
        // (`UiEffect::SignApprovalDecision`) whenever the approval record is present locally,
        // avoiding unsigned `inbox.approve` / `inbox.deny` on MeshPeer transports ([D68]/[D70]).
        if self.state.direct_multi_peer_mode {
            match &ev {
                UiEvent::ApproveInbox {
                    approval_id,
                    for_swarm,
                    peer_id,
                    ..
                } => {
                    if let Some(rec) = self
                        .state
                        .inbox_approvals
                        .iter()
                        .find(|a| a.approval_id == *approval_id)
                        && let Some(target_peer) =
                            peer_id.clone().or_else(|| self.state.primary_direct_peer())
                    {
                        let decision = if *for_swarm {
                            ApprovalDecisionKind::ApproveForSwarm
                        } else {
                            ApprovalDecisionKind::ApproveOnce
                        };
                        return self.finish_update(
                            DirtySections::INBOX,
                            vec![UiEffect::SignApprovalDecision {
                                approval_id: rec.approval_id.clone(),
                                dispatch_id: rec.dispatch_id.clone(),
                                payload_sha256_hex: rec.payload_sha256_hex.clone(),
                                target_peer,
                                decision,
                                reason: None,
                            }],
                        );
                    }
                }
                UiEvent::DenyInbox {
                    approval_id,
                    reason,
                    peer_id,
                    ..
                } => {
                    if let Some(rec) = self
                        .state
                        .inbox_approvals
                        .iter()
                        .find(|a| a.approval_id == *approval_id)
                        && let Some(target_peer) =
                            peer_id.clone().or_else(|| self.state.primary_direct_peer())
                    {
                        return self.finish_update(
                            DirtySections::INBOX,
                            vec![UiEffect::SignApprovalDecision {
                                approval_id: rec.approval_id.clone(),
                                dispatch_id: rec.dispatch_id.clone(),
                                payload_sha256_hex: rec.payload_sha256_hex.clone(),
                                target_peer,
                                decision: ApprovalDecisionKind::Deny,
                                reason: reason.clone(),
                            }],
                        );
                    }
                }
                _ => {}
            }
        }

        let before_route = self.current_route();
        let mut transport = QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
        self.state.handle_ui_event(ev, &mut transport);
        let after_route = self.current_route();
        if self.layout_mode() == LayoutMode::CompactTabs && before_route != after_route {
            self.compact_nav_stack.push(before_route);
            if self.compact_nav_stack.len() > 16 {
                self.compact_nav_stack.remove(0);
            }
            self.compact_tab = Self::compact_tab_for_route(&after_route);
        }
        let effects = drain_transport_effects(&mut self.state, &mut transport, None);
        let raw_dirty = self.state.take_dirty_mask();
        let dirty = Self::expand_dirty_mask(raw_dirty);
        self.finish_update(dirty, effects)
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
                    let transport_path = match &peer_id {
                        Some(pid) => self
                            .state
                            .connected_direct_peers
                            .get(pid)
                            .copied()
                            .unwrap_or(TransportPath::DirectQuic),
                        None => TransportPath::Local,
                    };
                    if let DaemonEvent::SnapshotCatchUp {
                        scope, latest_seq, ..
                    } = &env.event
                    {
                        // `SnapshotCatchUp` bypasses `env.seq <= last_seen_seq` dedup and
                        // unconditionally resets the subscription watermark so daemon restarts
                        // (which lower sequence numbers) never drop catch-up or subsequent deltas.
                        if env.scope != *scope && env.seq > 0 {
                            let env_key = PeerSubscriptionKey {
                                peer_id: peer_id.clone(),
                                scope: env.scope.clone(),
                            };
                            let env_rec = self.state.peer_subscriptions.entry(env_key).or_default();
                            env_rec.last_seen_seq = env.seq;
                            env_rec.active = true;
                            env_rec.phase = PeerStreamPhase::Live {
                                transport_path,
                                rtt_ms: None,
                                last_seen_seq: env.seq,
                            };
                        }
                        let key = PeerSubscriptionKey {
                            peer_id: peer_id.clone(),
                            scope: scope.clone(),
                        };
                        let rec = self.state.peer_subscriptions.entry(key).or_default();
                        rec.last_seen_seq = *latest_seq;
                        rec.active = true;
                        let prev_live = matches!(rec.phase, PeerStreamPhase::Live { .. });
                        rec.phase = PeerStreamPhase::Live {
                            transport_path,
                            rtt_ms: None,
                            last_seen_seq: *latest_seq,
                        };
                        if !prev_live {
                            self.state.dirty_mask |= DIRTY_HEADER;
                        }
                    } else {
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
                            transport_path,
                            rtt_ms: None,
                            last_seen_seq: rec.last_seen_seq,
                        };
                        if !prev_live {
                            self.state.dirty_mask |= DIRTY_HEADER;
                        }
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
                        DaemonEvent::SessionStateChanged {
                            session_id,
                            state: SessionState::Idle | SessionState::Waiting,
                        } => Some((2u8, session_id.clone(), String::new())),
                        DaemonEvent::TurnRetryScheduled {
                            session_id,
                            clear_partial_draft: true,
                            ..
                        } => Some((2u8, session_id.clone(), String::new())),
                        DaemonEvent::SnapshotCatchUp {
                            scope: EventScope::Session(sid),
                            ..
                        } => Some((3u8, sid.clone(), String::new())),
                        _ => None,
                    },
                    _ => None,
                };

                let is_inbox_list_ok_response = matches!(
                    &frame,
                    ServerFrame::Response(resp)
                        if matches!(resp.outcome, epsilon_proto::RpcOutcome::Ok(_))
                            && self.state.is_pending_inbox_list(&resp.id)
                );

                let mut transport =
                    QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
                let frame_applied = self.state.apply_server_frame(frame);
                self.state.flush_followups(&mut transport);
                let mut effects = drain_transport_effects(&mut self.state, &mut transport, peer_id);

                let mut extra_dirty = DirtySections::NONE;
                if frame_applied
                    && let Some((kind, sid, payload)) = iui_event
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
                        2 | 3 => {
                            // Clear streaming IUI state unconditionally on TurnError/Retry/Cancel (2)
                            // and SnapshotCatchUp (3) because `apply_session_open_payload` always
                            // rebuilds `transcript` strictly from committed entries.
                            self.iui.clear_streaming_turn(sid.as_str());
                            extra_dirty = extra_dirty.union(DirtySections::IUI);
                        }
                        _ => {}
                    }
                }

                // Quietly seed `known_urgent_inbox_ids` on first `inbox.list` hydration and on
                // reconnect catch-up so pre-existing/offline items never trigger a notification
                // burst (`Upward Escalation P1`, iOS/macOS/Web parity). Live `ServerFrame::Event`
                // updates and subsequent post-hydration `inbox.list` snapshots continue to emit
                // `UiEffect::NotifyUser` for genuinely new urgent items.
                let seed_inbox_quietly = frame_applied
                    && is_inbox_list_ok_response
                    && (!self.inbox_hydration_seeded || self.awaiting_reconnect_inbox_seed);
                if seed_inbox_quietly {
                    for item in &self.state.inbox_projection.items {
                        if classify_notification_urgency(item).is_some() {
                            self.known_urgent_inbox_ids
                                .insert(crate::state::notification_dedup_key(item));
                        }
                    }
                    self.inbox_hydration_seeded = true;
                    self.awaiting_reconnect_inbox_seed = false;
                } else {
                    // Emit NotifyUser effects for newly arrived urgent/actionable inbox items
                    // (Approvals, Questions, and non-quiet Alerts), suppressing quiet Handoffs,
                    // Snoozed, and Resolved items, deduplicating by `dedup_key ?? item.id`, and
                    // enforcing fail-closed Sealed/unknown-project redaction (`Upward Escalation P1`).
                    for item in &self.state.inbox_projection.items {
                        let Some(urgent) = classify_notification_urgency(item) else {
                            continue;
                        };
                        let dedup_id = crate::state::notification_dedup_key(item);
                        if !self.known_urgent_inbox_ids.insert(dedup_id.clone()) {
                            continue;
                        }
                        let boundary = self.state.classify_item_boundary(item);
                        let (public_id, title, body) = if boundary.must_fail_closed() {
                            (
                                crate::state::opaque_redacted_notification_id(&dedup_id),
                                crate::state::REDACTED_NOTIFICATION_TITLE.to_owned(),
                                crate::state::REDACTED_NOTIFICATION_BODY.to_owned(),
                            )
                        } else {
                            let t = if !item.title.trim().is_empty() {
                                item.title.clone()
                            } else {
                                item.id.clone()
                            };
                            (dedup_id, t, item.summary.clone())
                        };
                        effects.push(UiEffect::NotifyUser {
                            id: public_id,
                            title,
                            body,
                            urgent,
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
            UiWireInput::ConnectionChanged {
                peer_id,
                status,
                transport_path,
            } => {
                if matches!(
                    status,
                    ConnectionStatus::Disconnected { .. } | ConnectionStatus::Reconnecting { .. }
                ) {
                    self.awaiting_reconnect_inbox_seed = true;
                }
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
                        effects.extend(drain_transport_effects(
                            &mut self.state,
                            &mut transport,
                            None,
                        ));
                    }
                } else if let Some(pid) = peer_id {
                    let resolved_path = transport_path.unwrap_or_else(|| {
                        self.state
                            .connected_direct_peers
                            .get(&pid)
                            .copied()
                            .unwrap_or(TransportPath::DirectQuic)
                    });
                    match &status {
                        ConnectionStatus::Connected => {
                            self.state
                                .connected_direct_peers
                                .insert(pid.clone(), resolved_path);
                            if self.state.direct_multi_peer_mode {
                                self.state.connection = ConnectionStatus::Connected;
                            }
                        }
                        ConnectionStatus::Disconnected { .. } => {
                            self.state.connected_direct_peers.remove(&pid);
                            if self.state.direct_multi_peer_mode
                                && self.state.connected_direct_peers.is_empty()
                            {
                                self.state.connection = status.clone();
                            }
                        }
                        ConnectionStatus::Connecting | ConnectionStatus::Reconnecting { .. } => {
                            if let Some(tp) = transport_path {
                                self.state.connected_direct_peers.insert(pid.clone(), tp);
                            }
                        }
                    }
                    for (k, rec) in &mut self.state.peer_subscriptions {
                        if k.peer_id.as_ref() == Some(&pid) {
                            rec.phase = match &status {
                                ConnectionStatus::Connected => PeerStreamPhase::Live {
                                    transport_path: resolved_path,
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

    /// Derive the current [`UiRoute`] (emitting [`UiRoute::Agent`] when an `AgentNode` was
    /// explicitly selected via [`UiIntent::SelectAgentNode`], and preserving legacy routes
    /// otherwise for zero-breakage PR 4 compatibility).
    pub fn current_route(&self) -> UiRoute {
        if self.state.active_view != WebView::Inbox
            && let Some(node_id) = &self.state.active_agent_id
        {
            return UiRoute::Agent {
                peer_id: self
                    .state
                    .remote_session_view
                    .as_ref()
                    .map(|r| r.peer_id.clone()),
                node_id: node_id.clone(),
                tab: self.state.active_agent_tab,
            };
        }
        match self.state.active_view {
            WebView::Inbox => UiRoute::Inbox,
            WebView::Project => {
                if let Some(slug) = &self.state.active_project_slug {
                    UiRoute::Project {
                        peer_id: self
                            .state
                            .remote_session_view
                            .as_ref()
                            .map(|r| r.peer_id.clone()),
                        slug: slug.clone(),
                    }
                } else {
                    UiRoute::ChiefOfStaff { peer_id: None }
                }
            }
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

    /// Derive the canonical 2-route ADR 0028 target (`Inbox | Agent`).
    pub fn canonical_route(&self) -> CanonicalRoute {
        self.current_route().to_canonical(&self.state)
    }

    /// Project the unified recursive [`AgentTreeSidebarView`] from hydrated `AgentNode`s
    /// (with deterministic legacy fallback synthesis when connected to an older daemon, ADR 0028).
    pub fn agent_tree_sidebar_view(&self) -> AgentTreeSidebarView {
        let nodes = self.state.effective_agent_nodes();
        let selected_node_id = self.state.selected_agent_node_id();
        let unread_inbox_count = self.state.inbox_projection.counts.all_open();

        let is_node_active = |node: &AgentNode| -> bool {
            if node.archived || node.disposition.is_terminal() {
                return false;
            }
            if node.disposition.is_working() {
                return true;
            }
            if self.state.active_session_id.as_ref() == Some(&node.session_id)
                && is_session_active(self.state.session_state)
            {
                return true;
            }
            self.state
                .sessions
                .iter()
                .any(|s| s.session_id == node.session_id && is_session_active(s.state))
        };

        let is_node_persistent = |node: &AgentNode| -> bool {
            let is_root = node.id.as_str() == MESH_COS_SCOPE_ID;
            node.policy.persistent.unwrap_or(false)
                || (!node.ephemeral && (node.has_memory || is_root))
        };

        let unread_mentions_for = |node: &AgentNode| -> usize {
            let Some(board) = &node.board else {
                return 0;
            };
            let sw_id = SwarmId::from(board.board_scope_id.as_str());
            let key_with_peer = SwarmKey {
                host_peer: node.pinned_node.clone(),
                swarm_id: sw_id.clone(),
            };
            let local_key = SwarmKey::local(sw_id);
            let map = self
                .state
                .unread_mentions_by_swarm
                .get(&key_with_peer)
                .or_else(|| self.state.unread_mentions_by_swarm.get(&local_key));
            map.and_then(|m| m.get(&board.handle).or_else(|| m.get(&node.slug)))
                .copied()
                .unwrap_or(0)
        };

        // Group children by effective parent (missing parents become roots).
        let mut children_by_parent: BTreeMap<Option<AgentId>, Vec<AgentId>> = BTreeMap::new();
        let mut total_nodes = 0usize;
        let mut active_nodes = 0usize;
        for (id, node) in &nodes {
            total_nodes += 1;
            if is_node_active(node) {
                active_nodes += 1;
            }
            let effective_parent = node
                .parent_id
                .as_ref()
                .filter(|pid| *pid != id && nodes.contains_key(*pid))
                .cloned();
            children_by_parent
                .entry(effective_parent)
                .or_default()
                .push(id.clone());
        }

        let sort_ids = |ids: &mut Vec<AgentId>| {
            ids.sort_by(|a, b| {
                let na = &nodes[a];
                let nb = &nodes[b];
                let a_root = na.id.as_str() == MESH_COS_SCOPE_ID;
                let b_root = nb.id.as_str() == MESH_COS_SCOPE_ID;
                let a_active = is_node_active(na);
                let b_active = is_node_active(nb);
                let a_persistent = is_node_persistent(na);
                let b_persistent = is_node_persistent(nb);
                (!a_root)
                    .cmp(&(!b_root))
                    .then_with(|| na.archived.cmp(&nb.archived))
                    .then_with(|| (!a_active).cmp(&(!b_active)))
                    .then_with(|| (!a_persistent).cmp(&(!b_persistent)))
                    .then_with(|| na.slug.cmp(&nb.slug))
                    .then_with(|| na.id.cmp(&nb.id))
            });
        };

        #[allow(clippy::too_many_arguments)]
        fn build_view_subtree(
            state: &WebUiState,
            id: &AgentId,
            depth: usize,
            nodes: &BTreeMap<AgentId, AgentNode>,
            children_by_parent: &BTreeMap<Option<AgentId>, Vec<AgentId>>,
            visited: &mut BTreeSet<AgentId>,
            sort_ids: &dyn Fn(&mut Vec<AgentId>),
            is_node_active: &dyn Fn(&AgentNode) -> bool,
            is_node_persistent: &dyn Fn(&AgentNode) -> bool,
            unread_mentions_for: &dyn Fn(&AgentNode) -> usize,
        ) -> AgentTreeNodeView {
            let node = &nodes[id];
            let is_root = node.id.as_str() == MESH_COS_SCOPE_ID;
            let mut child_ids = if depth < 32 {
                children_by_parent
                    .get(&Some(id.clone()))
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            sort_ids(&mut child_ids);
            let mut children = Vec::with_capacity(child_ids.len());
            for cid in child_ids {
                if visited.insert(cid.clone()) {
                    children.push(build_view_subtree(
                        state,
                        &cid,
                        depth + 1,
                        nodes,
                        children_by_parent,
                        visited,
                        sort_ids,
                        is_node_active,
                        is_node_persistent,
                        unread_mentions_for,
                    ));
                }
            }
            AgentTreeNodeView {
                id: node.id.clone(),
                path: state.canonical_agent_path(id, nodes),
                slug: node.slug.clone(),
                label: node.label.clone(),
                session_id: node.session_id.clone(),
                parent_id: node.parent_id.clone(),
                project: node.project.clone(),
                privacy: node.privacy,
                disposition: node.disposition.clone(),
                model_id: node.model.model.clone(),
                workspace_mode: node.workspace_mode,
                has_memory: node.has_memory,
                board_scope_id: node.board.as_ref().map(|b| b.board_scope_id.clone()),
                board_handle: node.board.as_ref().map(|b| b.handle.clone()),
                pinned_node: node.pinned_node.clone(),
                unread_mentions: unread_mentions_for(node),
                depth,
                collapsed: state.collapsed_agent_nodes.contains(id),
                is_active: is_node_active(node),
                is_root,
                is_persistent: is_node_persistent(node),
                archived: node.archived,
                children,
            }
        }

        let mut root_ids = children_by_parent.get(&None).cloned().unwrap_or_default();
        sort_ids(&mut root_ids);
        let mut visited = BTreeSet::new();
        let mut roots = Vec::with_capacity(root_ids.len());
        for rid in root_ids {
            if visited.insert(rid.clone()) {
                roots.push(build_view_subtree(
                    &self.state,
                    &rid,
                    0,
                    &nodes,
                    &children_by_parent,
                    &mut visited,
                    &sort_ids,
                    &is_node_active,
                    &is_node_persistent,
                    &unread_mentions_for,
                ));
            }
        }

        // Guard against disconnected cycles: surface any unvisited nodes deterministically as roots.
        let mut remaining: Vec<AgentId> = nodes
            .keys()
            .filter(|id| !visited.contains(*id))
            .cloned()
            .collect();
        sort_ids(&mut remaining);
        for rid in remaining {
            if visited.insert(rid.clone()) {
                roots.push(build_view_subtree(
                    &self.state,
                    &rid,
                    0,
                    &nodes,
                    &children_by_parent,
                    &mut visited,
                    &sort_ids,
                    &is_node_active,
                    &is_node_persistent,
                    &unread_mentions_for,
                ));
            }
        }

        AgentTreeSidebarView {
            roots,
            total_nodes,
            active_nodes,
            unread_inbox_count,
            selected_node_id,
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
            trust_mode: self.state.trust_mode.clone(),
        }
    }

    pub fn sidebar_tree_view(&self) -> SidebarTreeView {
        let query_lower = self.state.sidebar_query.trim().to_ascii_lowercase();
        let has_query = !query_lower.is_empty();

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
            let (
                working_count,
                waiting_count,
                retired_count,
                total_member_count,
                child_worker_count,
            ) = if let Some(r) = roster {
                let mut working = 0usize;
                let mut waiting = 0usize;
                let mut retired = 0usize;
                let mut child_workers = 0usize;
                for m in r.members.values() {
                    if m.name != "coordinator" {
                        child_workers += 1;
                    }
                    match m.state {
                        epsilon_proto::MemberState::Working => working += 1,
                        epsilon_proto::MemberState::Waiting => waiting += 1,
                        epsilon_proto::MemberState::Stopped
                        | epsilon_proto::MemberState::Killed => retired += 1,
                    }
                }
                (working, waiting, retired, r.members.len(), child_workers)
            } else {
                (0, 0, 0, sw.member_count, sw.member_count.saturating_sub(1))
            };
            let active_member_count = if roster.is_some() {
                working_count
            } else {
                self.state.swarm_active_member_count(&key)
            };
            let is_active = working_count > 0;
            let board_seq = self.state.swarm_board_seq(&key, roster);

            let (visible_rows, hidden_retired_count) = if let Some(r) = roster {
                let all_rows = self.state.build_swarm_tree_rows_for_key(&key, r);
                if self.state.show_retired_workers.contains(&key) {
                    (all_rows, 0)
                } else {
                    let (vis, hidden) = self
                        .state
                        .partition_swarm_tree_rows_for_key(&key, &all_rows);
                    let mut vis_owned: Vec<SwarmTreeRow> = vis.into_iter().cloned().collect();
                    finalize_visible_tree_topology(&mut vis_owned);
                    (vis_owned, hidden.len())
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
                active_member_count,
                total_member_count,
                unread_mentions: self
                    .state
                    .unread_mentions_by_swarm
                    .get(&key)
                    .map(|m| m.values().copied().sum())
                    .unwrap_or(0),
                collapsed: self.state.is_swarm_collapsed(&key),
                show_retired_workers: self.state.show_retired_workers.contains(&key),
                visible_rows,
                hidden_retired_count,
                child_worker_count,
                working_count,
                waiting_count,
                retired_count,
                is_active,
                board_seq,
            };
            if let Some(proj) = &sw.project {
                swarm_by_project.entry(proj.clone()).or_default().push(node);
            } else {
                standalone_swarms.push(node);
            }
        }

        // Partition direct sessions: assign project-matched direct sessions into their
        // `SidebarProjectGroup.sessions`, leaving ONLY unassigned direct sessions in `solo_sessions`.
        // Deduplicate every known CoS session (`user-agent` + all `cos.<slug>`) so Project CoS
        // NEVER creates a duplicate row or extra tree level.
        let mut worker_sids: BTreeSet<&str> = BTreeSet::new();
        if let Some(ua) = &self.state.user_agent {
            worker_sids.insert(ua.session_id.as_str());
        }
        for cos in self.state.cos_instances.values() {
            worker_sids.insert(cos.session_id.as_str());
        }
        for roster in self.state.swarm_rosters.values() {
            for m in roster.members.values() {
                worker_sids.insert(m.session_id.as_str());
            }
        }
        if let Some(roster) = &self.state.swarm_roster {
            for m in roster.members.values() {
                worker_sids.insert(m.session_id.as_str());
            }
        }

        let mut known_project_slugs: BTreeSet<ProjectSlug> =
            self.state.projects.iter().map(|p| p.slug.clone()).collect();
        for slug in &self.state.remote_project_slugs {
            known_project_slugs.insert(slug.clone());
        }
        for slug in swarm_by_project.keys() {
            known_project_slugs.insert(slug.clone());
        }

        let mut sessions_by_project: BTreeMap<ProjectSlug, Vec<WebSessionSummary>> =
            BTreeMap::new();
        let mut solo_sessions = Vec::new();
        let mut reflection_sessions = Vec::new();
        for s in &self.state.sessions {
            let is_cos_agent = s.agent_name.as_deref().is_some_and(|a| {
                a == "user-agent" || a.starts_with("cos/") || a.starts_with("cos.")
            });
            if s.swarm_id.is_some() || worker_sids.contains(s.session_id.as_str()) || is_cos_agent {
                continue;
            }
            if is_reflection_session(s) {
                reflection_sessions.push(s.clone());
                continue;
            }
            if let Some(matched_slug) = match_session_to_project(s, &self.state.projects)
                && known_project_slugs.contains(&matched_slug)
            {
                sessions_by_project
                    .entry(matched_slug)
                    .or_default()
                    .push(s.clone());
            } else {
                solo_sessions.push(s.clone());
            }
        }
        sort_sessions_canonical(&mut solo_sessions);
        sort_sessions_canonical(&mut reflection_sessions);

        // Helper to resolve remote host label for a remote-only project slug.
        let remote_host_label_for_project =
            |slug: &ProjectSlug, swarms: &[SidebarSwarmNode]| -> Option<String> {
                for node in &self.state.mesh_nodes {
                    if !node.is_local && node.projects.iter().any(|p| &p.slug == slug) {
                        if !node.label.trim().is_empty() {
                            return Some(node.label.clone());
                        }
                        if let Some(lbl) = self.state.peer_labels.get(&node.peer_id) {
                            return Some(lbl.clone());
                        }
                    }
                }
                swarms.iter().find_map(|sw| sw.host_label.clone())
            };

        let build_project_group = |slug: ProjectSlug,
                                   name: String,
                                   repo_path: String,
                                   is_remote_only: bool,
                                   mut swarms: Vec<SidebarSwarmNode>,
                                   mut sessions: Vec<WebSessionSummary>|
         -> SidebarProjectGroup {
            sort_swarm_nodes_canonical(&mut swarms);
            sort_sessions_canonical(&mut sessions);

            let host_label = if is_remote_only {
                remote_host_label_for_project(&slug, &swarms)
            } else {
                None
            };
            let active_swarms: Vec<SidebarSwarmNode> =
                swarms.iter().filter(|sw| sw.is_active).cloned().collect();
            let idle_swarms: Vec<SidebarSwarmNode> =
                swarms.iter().filter(|sw| !sw.is_active).cloned().collect();
            let mut combined_swarms = Vec::with_capacity(active_swarms.len() + idle_swarms.len());
            combined_swarms.extend(active_swarms.iter().cloned());
            combined_swarms.extend(idle_swarms.iter().cloned());

            let active_session_count = sessions
                .iter()
                .filter(|s| is_session_active(s.state))
                .count();
            let active_swarm_count = active_swarms.len();
            let idle_swarm_count = idle_swarms.len();
            let active_agent_count = combined_swarms
                .iter()
                .map(|sw| sw.active_member_count)
                .sum::<usize>()
                + active_session_count;
            let total_agent_count = combined_swarms
                .iter()
                .map(|sw| sw.total_member_count)
                .sum::<usize>()
                + sessions.len();
            let proj_rec = self.state.project_record(&slug);
            let kind = proj_rec.map(|p| p.kind).unwrap_or(ProjectKind::Repo);
            let cos_summary = self.state.project_cos(&slug);
            let cos_enabled = cos_summary
                .map(|c| c.enabled)
                .or_else(|| proj_rec.and_then(|p| p.cos.as_ref().map(|c| c.enabled)))
                .unwrap_or(false);
            let cos_session_id = cos_summary.map(|c| c.session_id.clone());
            let cos_active = cos_enabled
                && cos_session_id.as_ref().is_some_and(|sid| {
                    (self.state.active_session_id.as_ref() == Some(sid)
                        && self.state.is_session_busy())
                        || self
                            .state
                            .sessions
                            .iter()
                            .any(|s| &s.session_id == sid && is_session_active(s.state))
                });
            let boundary = cos_summary
                .map(|c| c.boundary)
                .or_else(|| proj_rec.and_then(|p| p.cos.as_ref().map(|c| c.boundary)))
                .unwrap_or(CosBoundaryPolicy::Standard);
            let (pinned_node_label, pinned_node_online) = if let Some(cos) = cos_summary {
                self.state.cos_pinned_node_status(cos)
            } else {
                (None, false)
            };
            let inbox_badge_count = self.state.project_inbox_open_count(&slug);
            let is_selected_project = self.state.active_project_slug.as_ref() == Some(&slug);
            // A project with an active/busy `cos.<slug>` OR currently selected `active_project_slug`
            // is treated as active (never hidden under Idle Projects).
            let is_idle = active_agent_count == 0
                && active_swarm_count == 0
                && active_session_count == 0
                && !cos_active
                && !is_selected_project;
            // All projects default to EXPANDED (regardless of idle/active); only explicit user
            // collapse hides a project's children.
            let collapsed = self.state.collapsed_projects.contains(&slug);
            let show_idle_swarms = self.state.show_idle_swarms.contains(&slug);

            SidebarProjectGroup {
                cross_node_budget: self.state.cross_node_budget(&slug).cloned(),
                slug,
                name,
                is_remote_only,
                swarms: combined_swarms,
                repo_path,
                host_label,
                sessions,
                active_swarms,
                idle_swarms,
                active_agent_count,
                total_agent_count,
                active_swarm_count,
                idle_swarm_count,
                active_session_count,
                is_idle,
                collapsed,
                show_idle_swarms,
                kind,
                cos_enabled,
                cos_session_id,
                cos_active,
                boundary,
                pinned_node_label,
                pinned_node_online,
                inbox_badge_count,
            }
        };

        let mut all_projects = Vec::new();
        let mut seen_slugs = BTreeSet::new();
        for p in &self.state.projects {
            if !seen_slugs.insert(p.slug.clone()) {
                continue;
            }
            let swarms = swarm_by_project.remove(&p.slug).unwrap_or_default();
            let sessions = sessions_by_project.remove(&p.slug).unwrap_or_default();
            let is_remote_only = self.state.remote_project_slugs.contains(&p.slug)
                && !self.state.local_project_slugs.contains(&p.slug);
            let name = if p.title.trim().is_empty() {
                p.slug.as_str().to_owned()
            } else {
                p.title.clone()
            };
            all_projects.push(build_project_group(
                p.slug.clone(),
                name,
                p.repo_path.clone(),
                is_remote_only,
                swarms,
                sessions,
            ));
        }
        for slug in &self.state.remote_project_slugs {
            if seen_slugs.insert(slug.clone()) {
                let swarms = swarm_by_project.remove(slug).unwrap_or_default();
                let sessions = sessions_by_project.remove(slug).unwrap_or_default();
                all_projects.push(build_project_group(
                    slug.clone(),
                    slug.as_str().to_owned(),
                    String::new(),
                    true,
                    swarms,
                    sessions,
                ));
            }
        }
        for (slug, swarms) in swarm_by_project {
            if seen_slugs.insert(slug.clone()) {
                let sessions = sessions_by_project.remove(&slug).unwrap_or_default();
                all_projects.push(build_project_group(
                    slug.clone(),
                    slug.as_str().to_owned(),
                    String::new(),
                    true,
                    swarms,
                    sessions,
                ));
            }
        }

        // Apply deterministic client-side sidebar search filter when `sidebar_query` is non-empty,
        // auto-expanding matching projects and swarms so search finds idle projects & agents immediately.
        let filter_swarm_for_query = |mut node: SidebarSwarmNode| -> Option<SidebarSwarmNode> {
            if swarm_node_matches_header(&node, &query_lower) {
                node.collapsed = false;
                return Some(node);
            }
            let roster = self.state.swarm_rosters.get(&node.key).or_else(|| {
                self.state.swarm_roster.as_ref().filter(|r| {
                    r.swarm_id == node.key.swarm_id
                        && self.state.active_swarm_key().as_ref() == Some(&node.key)
                })
            });
            let full_rows = if let Some(r) = roster {
                self.state
                    .build_swarm_tree_rows_with_depth(&node.key, r, false)
                    .0
            } else {
                node.visible_rows.clone()
            };
            let matched_rows = filter_rows_preserving_ancestors(&full_rows, &query_lower);
            if matched_rows.is_empty() {
                None
            } else {
                node.visible_rows = matched_rows;
                node.hidden_retired_count = 0;
                node.collapsed = false;
                Some(node)
            }
        };

        if has_query {
            all_projects = all_projects
                .into_iter()
                .filter_map(|mut group| {
                    if project_group_matches_header(&group, &query_lower) {
                        group.collapsed = false;
                        group.show_idle_swarms = true;
                        for sw in &mut group.swarms {
                            sw.collapsed = false;
                        }
                        for sw in &mut group.active_swarms {
                            sw.collapsed = false;
                        }
                        for sw in &mut group.idle_swarms {
                            sw.collapsed = false;
                        }
                        return Some(group);
                    }
                    let matched_swarms: Vec<SidebarSwarmNode> = group
                        .swarms
                        .into_iter()
                        .filter_map(&filter_swarm_for_query)
                        .collect();
                    let matched_sessions: Vec<WebSessionSummary> = group
                        .sessions
                        .into_iter()
                        .filter(|s| session_matches_query(s, &query_lower))
                        .collect();
                    if matched_swarms.is_empty() && matched_sessions.is_empty() {
                        return None;
                    }
                    group.active_swarms = matched_swarms
                        .iter()
                        .filter(|sw| sw.is_active)
                        .cloned()
                        .collect();
                    group.idle_swarms = matched_swarms
                        .iter()
                        .filter(|sw| !sw.is_active)
                        .cloned()
                        .collect();
                    group.active_swarm_count = group.active_swarms.len();
                    group.idle_swarm_count = group.idle_swarms.len();
                    group.swarms = matched_swarms;
                    group.sessions = matched_sessions;
                    group.collapsed = false;
                    group.show_idle_swarms = true;
                    Some(group)
                })
                .collect();

            standalone_swarms = standalone_swarms
                .into_iter()
                .filter_map(&filter_swarm_for_query)
                .collect();
            solo_sessions.retain(|s| session_matches_query(s, &query_lower));
            reflection_sessions.retain(|s| session_matches_query(s, &query_lower));
        }

        let active_only = self.state.sidebar_filter_mode == SidebarFilterMode::Active && !has_query;
        let mut active_projects: Vec<SidebarProjectGroup> = all_projects
            .iter()
            .filter(|g| !g.is_idle)
            .cloned()
            .map(|mut g| {
                if active_only {
                    g.sessions.retain(|s| is_session_active(s.state));
                }
                g
            })
            .collect();
        let mut idle_projects: Vec<SidebarProjectGroup> =
            all_projects.iter().filter(|g| g.is_idle).cloned().collect();

        active_projects.sort_by(|a, b| {
            b.active_agent_count
                .cmp(&a.active_agent_count)
                .then_with(|| b.active_swarm_count.cmp(&a.active_swarm_count))
                .then_with(|| b.active_session_count.cmp(&a.active_session_count))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.slug.cmp(&b.slug))
        });
        idle_projects.sort_by(|a, b| {
            (b.swarms.len() + b.sessions.len())
                .cmp(&(a.swarms.len() + a.sessions.len()))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.slug.cmp(&b.slug))
        });

        let mut projects = Vec::with_capacity(active_projects.len() + idle_projects.len());
        projects.extend(active_projects.iter().cloned());
        projects.extend(idle_projects.iter().cloned());
        let idle_projects_count = idle_projects.len();

        sort_swarm_nodes_canonical(&mut standalone_swarms);
        let standalone_active_swarms: Vec<SidebarSwarmNode> = standalone_swarms
            .iter()
            .filter(|sw| sw.is_active)
            .cloned()
            .collect();
        let standalone_idle_swarms: Vec<SidebarSwarmNode> = standalone_swarms
            .iter()
            .filter(|sw| !sw.is_active)
            .cloned()
            .collect();
        let mut ordered_standalone =
            Vec::with_capacity(standalone_active_swarms.len() + standalone_idle_swarms.len());
        ordered_standalone.extend(standalone_active_swarms.iter().cloned());
        ordered_standalone.extend(standalone_idle_swarms.iter().cloned());

        let chief_of_staff_active = self.state.user_agent.as_ref().is_some_and(|ua| {
            let active_is_ua = self.state.active_session_id.as_ref() == Some(&ua.session_id);
            let active_busy = active_is_ua
                && matches!(
                    self.state.session_state,
                    SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting
                );
            let summary_busy = self.state.sessions.iter().any(|s| {
                s.session_id == ua.session_id
                    && matches!(
                        s.state,
                        SessionState::Streaming
                            | SessionState::RunningTool
                            | SessionState::Compacting
                    )
            });
            active_busy || summary_busy
        });

        let active_solo_sessions: Vec<WebSessionSummary> = solo_sessions
            .iter()
            .filter(|s| is_session_active(s.state))
            .cloned()
            .collect();
        let running_agents_total = self.state.total_active_agents_count();
        let mesh_nodes_online = self.state.mesh_nodes.iter().filter(|n| n.online).count();
        let show_idle_projects = self.state.show_idle_projects
            || self.state.sidebar_filter_mode == SidebarFilterMode::All
            || has_query;
        SidebarTreeView {
            user_agent: self.state.user_agent.clone(),
            projects,
            standalone_swarms: ordered_standalone,
            solo_sessions,
            reflection_sessions,
            show_reflections: self.state.show_reflections,
            active_agents_count: running_agents_total,
            inbox_badge_count: self.state.inbox_projection.counts.all_open(),
            mesh_nodes_online,
            mesh_nodes_total: self.state.mesh_nodes.len(),
            active_projects,
            idle_projects,
            idle_projects_count,
            show_idle_projects,
            filter_mode: self.state.sidebar_filter_mode,
            sidebar_query: self.state.sidebar_query.clone(),
            chief_of_staff_active,
            standalone_active_swarms,
            standalone_idle_swarms,
            active_solo_sessions,
            running_agents_total,
            agent_tree: self.agent_tree_sidebar_view(),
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
        let writability = match self.state.active_project_cos_writability() {
            ro @ WritabilityCheck::ReadOnly { .. } => ro,
            WritabilityCheck::Writable => self
                .state
                .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer),
        };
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
        let writability = match self.state.active_project_cos_writability() {
            ro @ WritabilityCheck::ReadOnly { .. } => ro,
            WritabilityCheck::Writable => self
                .state
                .check_writability(&target_node, RpcAccessClass::LocalOrWritablePeer),
        };
        ComposerView {
            text: self.state.composer_text.clone(),
            text_version: self.state.composer_text_version,
            mode: self.state.composer_mode,
            busy: self.state.is_session_busy(),
            writability,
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
        let swarm_key = self.state.active_swarm_key();
        let roster = self.state.swarm_roster.as_ref().or_else(|| {
            swarm_key
                .as_ref()
                .and_then(|k| self.state.swarm_rosters.get(k))
        });

        let summary_match = swarm_key
            .as_ref()
            .and_then(|k| self.state.swarms.iter().find(|s| s.key() == *k));

        let swarm_title = roster
            .filter(|r| !r.title.trim().is_empty())
            .map(|r| r.title.clone())
            .or_else(|| {
                summary_match
                    .filter(|s| !s.title.trim().is_empty())
                    .map(|s| s.title.clone())
            })
            .or_else(|| swarm_key.as_ref().map(|k| k.swarm_id.as_str().to_owned()))
            .unwrap_or_default();

        let project_slug = roster
            .and_then(|r| r.project.clone())
            .or_else(|| summary_match.and_then(|s| s.project.clone()));

        let host_label = swarm_key
            .as_ref()
            .and_then(|k| k.host_peer.as_ref())
            .and_then(|p| self.state.peer_labels.get(p).cloned());

        let mut working_count = 0usize;
        let mut waiting_count = 0usize;
        let mut stopped_count = 0usize;
        let mut killed_count = 0usize;
        if let Some(r) = roster {
            for m in r.members.values() {
                match m.state {
                    epsilon_proto::MemberState::Working => working_count += 1,
                    epsilon_proto::MemberState::Waiting => waiting_count += 1,
                    epsilon_proto::MemberState::Stopped => stopped_count += 1,
                    epsilon_proto::MemberState::Killed => killed_count += 1,
                }
            }
        }
        let active_count = working_count;
        let total_count = roster.map(|r| r.members.len()).unwrap_or(0);

        let effective_key = roster.map(|r| {
            swarm_key
                .clone()
                .unwrap_or_else(|| SwarmKey::local(r.swarm_id.clone()))
        });
        let (rows, max_depth) = if let (Some(r), Some(key)) = (roster, effective_key.as_ref()) {
            self.state.build_swarm_tree_rows_with_depth(key, r, true)
        } else {
            (Vec::new(), 0)
        };

        let status_filter = self.state.agents_status_filter.as_str();
        let (retired_filtered, hidden_retired_count) = if self.state.agents_show_retired
            || status_filter == "retired"
            || status_filter == "waiting"
        {
            (rows, 0)
        } else if let Some(key) = effective_key.as_ref() {
            let (vis, hidden) = self.state.partition_swarm_tree_rows_for_key(key, &rows);
            (vis.into_iter().cloned().collect::<Vec<_>>(), hidden.len())
        } else {
            let (vis, hidden) = self.state.partition_swarm_tree_rows(&rows);
            (vis.into_iter().cloned().collect::<Vec<_>>(), hidden.len())
        };

        let query_lower = self.state.agents_filter.trim().to_ascii_lowercase();
        let mut filtered: Vec<SwarmTreeRow> = retired_filtered
            .into_iter()
            .filter(|r| {
                if !query_lower.is_empty() && !swarm_row_matches_query(r, &query_lower) {
                    return false;
                }
                match status_filter {
                    "active" => r.state == epsilon_proto::MemberState::Working,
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
        finalize_visible_tree_topology(&mut filtered);

        AgentsRosterView {
            swarm_key,
            rows: filtered,
            show_retired: self.state.agents_show_retired,
            query: self.state.agents_filter.clone(),
            status_filter: self.state.agents_status_filter.clone(),
            active_count,
            total_count,
            swarm_title,
            project_slug,
            host_label,
            working_count,
            waiting_count,
            stopped_count,
            killed_count,
            hidden_retired_count,
            max_depth,
            selected_member: self.state.selected_swarm_member.clone(),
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
            project_slug: self.state.modal_project_slug.clone(),
            tasks: self.state.tasks.clone(),
            tasks_filter: self.state.tasks_filter.clone(),
            tree_rows: self
                .state
                .build_tree_rows()
                .into_iter()
                .map(TreeNodeRowView::from)
                .collect(),
            spawn_agent: (self.state.active_modal == ActiveModal::SpawnAgent)
                .then(|| self.state.spawn_agent_modal.clone()),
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
            trust_mode: self.state.trust_mode.clone(),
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
        let effects = drain_transport_effects(&mut self.state, &mut transport, None);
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
            UiRoute::Agent {
                tab: AgentTab::Board,
                ..
            } => CompactTab::Swarms,
            UiRoute::Agent {
                tab: AgentTab::Chat,
                ..
            } => CompactTab::Chat,
            UiRoute::Swarm { .. } | UiRoute::Project { .. } => CompactTab::Swarms,
            UiRoute::ChiefOfStaff { .. } | UiRoute::Session { .. } => CompactTab::Chat,
        }
    }

    fn apply_route(&mut self, route: UiRoute, transport: &mut QueueTransport<PlaintextJsonCodec>) {
        match route {
            UiRoute::Inbox => {
                self.state.handle_ui_event(UiEvent::OpenInbox, transport);
            }
            UiRoute::Agent {
                peer_id: _,
                node_id,
                tab,
            } => {
                self.state.handle_ui_event(
                    UiEvent::SelectAgentNode {
                        node_id,
                        tab: Some(tab),
                    },
                    transport,
                );
            }
            UiRoute::ChiefOfStaff { .. } => {
                self.state
                    .handle_ui_event(UiEvent::OpenUserAgent, transport);
            }
            UiRoute::Project { slug, .. } => {
                self.state
                    .handle_ui_event(UiEvent::OpenProject { slug }, transport);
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
    state: &mut WebUiState,
    transport: &mut QueueTransport<PlaintextJsonCodec>,
    default_peer: Option<PeerId>,
) -> Vec<UiEffect> {
    let mut effects = Vec::new();
    for raw in transport.drain_outgoing_wire().unwrap_or_default() {
        if let Ok(req) = serde_json::from_str::<RpcRequest>(&raw) {
            let id_opt = match req.id {
                epsilon_proto::RpcId::Number(n) => Some(n),
                epsilon_proto::RpcId::String(_) => None,
            };
            let explicit_peer = id_opt.and_then(|id| state.pending_request_targets.remove(&id));
            let target_peer = explicit_peer.or_else(|| default_peer.clone());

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
                        target_peer,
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
                    effects.push(UiEffect::UnsubscribeEvents { target_peer, scope });
                }
            } else {
                effects.push(UiEffect::RpcCall {
                    id: id_opt.unwrap_or(0),
                    target_peer,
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

/// Classify whether an [`InboxProjectionItem`] should emit [`UiEffect::NotifyUser`], returning
/// `Some(urgent)` if eligible or `None` if suppressed (quiet handoffs, snoozed, resolved,
/// non-alert updates).
fn classify_notification_urgency(item: &InboxProjectionItem) -> Option<bool> {
    if !item.tier.is_active() || crate::state::is_quiet_handoff_item(item) {
        return None;
    }
    match item.tier {
        epsilon_proto::InboxTier::NeedsApproval | epsilon_proto::InboxTier::Questions => Some(true),
        epsilon_proto::InboxTier::AlertsAndUpdates => {
            let is_alert = item
                .card_kind
                .as_deref()
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("alert"))
                || item.item_kind == Some(epsilon_proto::InboxItemKind::Alert);
            if !is_alert {
                return None;
            }
            if item
                .metadata
                .get("quiet")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
            {
                return None;
            }
            let severity = item
                .metadata
                .get("alert_severity")
                .or_else(|| item.metadata.get("severity"))
                .map(|s| s.trim().to_ascii_lowercase());
            match severity.as_deref() {
                Some("quiet") => None,
                Some("error") | Some("critical") => Some(true),
                _ => Some(false),
            }
        }
        epsilon_proto::InboxTier::Snoozed | epsilon_proto::InboxTier::Resolved => None,
    }
}

fn session_state_rank(state: SessionState) -> u8 {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => 0,
        SessionState::Waiting => 1,
        SessionState::Idle => 2,
    }
}

fn sort_sessions_canonical(sessions: &mut [WebSessionSummary]) {
    sessions.sort_by(|a, b| {
        let a_label = a
            .title
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(a.session_id.as_str())
            .to_ascii_lowercase();
        let b_label = b
            .title
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(b.session_id.as_str())
            .to_ascii_lowercase();
        session_state_rank(a.state)
            .cmp(&session_state_rank(b.state))
            .then_with(|| a_label.cmp(&b_label))
            .then_with(|| a.session_id.cmp(&b.session_id))
            .then_with(|| a.host_peer.cmp(&b.host_peer))
    });
}

fn sort_swarm_nodes_canonical(nodes: &mut [SidebarSwarmNode]) {
    nodes.sort_by(|a, b| {
        b.is_active
            .cmp(&a.is_active)
            .then_with(|| b.active_member_count.cmp(&a.active_member_count))
            .then_with(|| b.working_count.cmp(&a.working_count))
            .then_with(|| b.unread_mentions.cmp(&a.unread_mentions))
            .then_with(|| {
                a.title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase())
            })
            .then_with(|| a.swarm_id.cmp(&b.swarm_id))
            .then_with(|| a.host_peer.cmp(&b.host_peer))
    });
}

fn member_state_str(state: epsilon_proto::MemberState) -> &'static str {
    match state {
        epsilon_proto::MemberState::Working => "working",
        epsilon_proto::MemberState::Waiting => "waiting",
        epsilon_proto::MemberState::Stopped => "stopped",
        epsilon_proto::MemberState::Killed => "killed",
    }
}

fn swarm_row_matches_query(row: &SwarmTreeRow, query_lower: &str) -> bool {
    row.name.to_ascii_lowercase().contains(query_lower)
        || member_state_str(row.state).contains(query_lower)
        || row.model.model.to_ascii_lowercase().contains(query_lower)
        || row.role_label.to_ascii_lowercase().contains(query_lower)
        || row
            .branch
            .as_deref()
            .is_some_and(|b| b.to_ascii_lowercase().contains(query_lower))
}

fn filter_rows_preserving_ancestors(rows: &[SwarmTreeRow], query_lower: &str) -> Vec<SwarmTreeRow> {
    if rows.is_empty() {
        return Vec::new();
    }
    let mut keep = vec![false; rows.len()];
    let mut ancestors: Vec<(usize, usize)> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        while ancestors.last().is_some_and(|&(_, d)| d >= row.depth) {
            ancestors.pop();
        }
        if swarm_row_matches_query(row, query_lower) {
            keep[i] = true;
            for &(anc_idx, _) in &ancestors {
                keep[anc_idx] = true;
            }
        }
        ancestors.push((i, row.depth));
    }
    let mut out: Vec<SwarmTreeRow> = rows
        .iter()
        .enumerate()
        .filter(|(i, _)| keep[*i])
        .map(|(_, r)| r.clone())
        .collect();
    finalize_visible_tree_topology(&mut out);
    out
}

fn swarm_node_matches_header(node: &SidebarSwarmNode, query_lower: &str) -> bool {
    node.title.to_ascii_lowercase().contains(query_lower)
        || node
            .swarm_id
            .as_str()
            .to_ascii_lowercase()
            .contains(query_lower)
        || node
            .host_label
            .as_deref()
            .is_some_and(|l| l.to_ascii_lowercase().contains(query_lower))
        || node
            .project
            .as_ref()
            .is_some_and(|p| p.as_str().to_ascii_lowercase().contains(query_lower))
}

fn session_matches_query(s: &WebSessionSummary, query_lower: &str) -> bool {
    s.title
        .as_deref()
        .is_some_and(|t| t.to_ascii_lowercase().contains(query_lower))
        || s.session_id
            .as_str()
            .to_ascii_lowercase()
            .contains(query_lower)
        || s.workspace_path.to_ascii_lowercase().contains(query_lower)
        || s.project_key
            .as_deref()
            .is_some_and(|k| k.to_ascii_lowercase().contains(query_lower))
}

fn project_group_matches_header(g: &SidebarProjectGroup, query_lower: &str) -> bool {
    g.name.to_ascii_lowercase().contains(query_lower)
        || g.slug.as_str().to_ascii_lowercase().contains(query_lower)
        || g.repo_path.to_ascii_lowercase().contains(query_lower)
        || g.host_label
            .as_deref()
            .is_some_and(|l| l.to_ascii_lowercase().contains(query_lower))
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
            cos_agents: Vec::new(),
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
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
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
        // Coordinator omitted from worker tree (Swarm row IS coordinator chat); only running ("z-active") visible by default
        assert_eq!(names, vec!["z-active"]);
        assert_eq!(baseline_roster.hidden_retired_count, 2); // a-waiting + b-stopped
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
            transport_path: None,
        });
        assert!(m_disc.state().pending_cos_prompts.is_empty());
        assert!(!m_disc.onboarding_view().readiness.reload_in_flight);
        assert!(!m_disc.onboarding_view().pairing.in_flight);
        assert!(m_disc.pending_model_rpcs.is_empty());

        // After reconnect, a new Day-1 prompt can emit a fresh `user_agent.init`!
        let _ = m_disc.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Connected,
            transport_path: None,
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

    fn make_test_project(slug: &str, title: &str, repo_path: &str) -> ProjectRecord {
        ProjectRecord {
            slug: ProjectSlug::from(slug),
            title: title.to_owned(),
            repo_path: repo_path.to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        }
    }

    fn make_test_member(
        name: &str,
        sid: &str,
        state: MemberState,
        parent: Option<&str>,
        depth: u32,
        host_peer: Option<PeerId>,
    ) -> SwarmMember {
        SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(sid),
            state,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: epsilon_proto::WorkspaceMode::Worktree,
            workspace_path: format!("/tmp/work/{name}"),
            branch: Some(format!("epsilon/{name}")),
            spawned_by: parent.map(str::to_owned),
            parent: parent.map(str::to_owned),
            host_peer,
            ephemeral: false,
            depth,
            last_board_seq: 0,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        }
    }

    #[test]
    fn match_session_to_project_prefers_slug_then_longest_repo_path_with_tie_break() {
        let projects = vec![
            make_test_project("root-ws", "Root WS", "/Users/owner/code/"),
            make_test_project("epsilon", "Epsilon", "/Users/owner/code/epsilon"),
            make_test_project("epsilon-z", "Epsilon Z", "/Users/owner/code/epsilon"),
            make_test_project("alpha", "Alpha", "/Users/owner/code/epsilon-other"),
        ];

        // 1. Exact project_key match
        let s_key = WebSessionSummary {
            session_id: SessionId::from("s1"),
            title: Some("By key".to_owned()),
            workspace_path: "/unrelated/path".to_owned(),
            state: SessionState::Idle,
            model: None,
            swarm_id: None,
            agent_name: None,
            project_key: Some("alpha".to_owned()),
            host_peer: None,
        };
        assert_eq!(
            match_session_to_project(&s_key, &projects),
            Some(ProjectSlug::from("alpha"))
        );

        // 2. Case-insensitive project_key match
        let s_ci = WebSessionSummary {
            project_key: Some("EPSILON".to_owned()),
            ..s_key.clone()
        };
        assert_eq!(
            match_session_to_project(&s_ci, &projects),
            Some(ProjectSlug::from("epsilon"))
        );

        // 3. Longest repo_path prefix match + slug asc tie-break
        let s_path = WebSessionSummary {
            project_key: None,
            workspace_path: "/Users/owner/code/epsilon/crates/epsilon-ui-model/".to_owned(),
            ..s_key.clone()
        };
        assert_eq!(
            match_session_to_project(&s_path, &projects),
            Some(ProjectSlug::from("epsilon"))
        );

        // 4. Path boundary guard: `/Users/owner/code/epsilon-other` must NOT match `/Users/owner/code/epsilon`
        let s_boundary = WebSessionSummary {
            project_key: None,
            workspace_path: "/Users/owner/code/epsilon-other/src".to_owned(),
            ..s_key.clone()
        };
        assert_eq!(
            match_session_to_project(&s_boundary, &projects),
            Some(ProjectSlug::from("alpha"))
        );

        // 5. Unmatched returns None
        let s_none = WebSessionSummary {
            project_key: None,
            workspace_path: "/var/tmp/scratch".to_owned(),
            ..s_key
        };
        assert_eq!(match_session_to_project(&s_none, &projects), None);
    }

    #[test]
    fn sidebar_project_first_hierarchy_filtering_folding_and_gateway_session_hydration() {
        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        let boot = model.bootstrap();
        let gw_id = boot
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { id, method, .. } if method == "mesh.gateway.snapshot" => {
                    Some(*id)
                }
                _ => None,
            })
            .expect("mesh.gateway.snapshot effect");

        let local_peer = PeerId::from("peer-local");
        let remote_peer = PeerId::from("peer-dev");

        // Active local swarm on project `epsilon`
        let mut active_members = BTreeMap::new();
        active_members.insert(
            "coordinator".to_owned(),
            make_test_member(
                "coordinator",
                "s-coord",
                MemberState::Waiting,
                None,
                0,
                None,
            ),
        );
        active_members.insert(
            "dir-core".to_owned(),
            make_test_member(
                "dir-core",
                "s-dir-core",
                MemberState::Working,
                Some("coordinator"),
                1,
                None,
            ),
        );
        active_members.insert(
            "eng-1".to_owned(),
            make_test_member(
                "eng-1",
                "s-eng-1",
                MemberState::Working,
                Some("dir-core"),
                2,
                None,
            ),
        );
        active_members.insert(
            "eng-old".to_owned(),
            make_test_member(
                "eng-old",
                "s-eng-old",
                MemberState::Stopped,
                Some("dir-core"),
                2,
                None,
            ),
        );
        let local_active_swarm = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Self Host Live".to_owned(),
            base_repo_path: "/code/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members: active_members,
            stall_timeout_ms: None,
            created_at_ms: 10,
            archived: false,
            archived_at_ms: None,
        };

        // Idle local swarm on project `epsilon`
        let mut idle_members = BTreeMap::new();
        idle_members.insert(
            "coordinator".to_owned(),
            make_test_member(
                "coordinator",
                "s-idle-coord",
                MemberState::Stopped,
                None,
                0,
                None,
            ),
        );
        let local_idle_swarm = SwarmRoster {
            swarm_id: SwarmId::from("old-sprint"),
            title: "Old Sprint".to_owned(),
            base_repo_path: "/code/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members: idle_members,
            stall_timeout_ms: None,
            created_at_ms: 5,
            archived: false,
            archived_at_ms: None,
        };

        // Remote swarm sharing identical SwarmId `self-host` on remote-only project `remote-proj`
        let mut remote_members = BTreeMap::new();
        remote_members.insert(
            "coordinator".to_owned(),
            make_test_member(
                "coordinator",
                "s-rem-coord",
                MemberState::Working,
                None,
                0,
                Some(remote_peer.clone()),
            ),
        );
        let remote_swarm = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Remote Self Host".to_owned(),
            base_repo_path: "/srv/remote-proj".to_owned(),
            project: Some(ProjectSlug::from("remote-proj")),
            members: remote_members,
            stall_timeout_ms: None,
            created_at_ms: 20,
            archived: false,
            archived_at_ms: None,
        };

        let snapshot = epsilon_proto::MeshGatewaySnapshot {
            local_peer_id: local_peer.clone(),
            nodes: vec![
                GatewayNodeSnapshot {
                    peer_id: local_peer,
                    label: "MacBook".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: true,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![
                        make_test_project("epsilon", "Epsilon Core", "/code/epsilon"),
                        make_test_project("dormant", "Dormant Lab", "/code/dormant"),
                    ],
                    swarms: vec![local_active_swarm, local_idle_swarm],
                    sessions: vec![
                        json!({
                            "session_id": "sess-proj-direct",
                            "title": "Direct Epsilon Debug",
                            "workspace_path": "/code/epsilon/crates",
                            "state": "streaming",
                            "project_key": "epsilon"
                        }),
                        json!({
                            "session_id": "sess-dormant-idle",
                            "title": "Old Notes",
                            "workspace_path": "/code/dormant",
                            "state": "idle"
                        }),
                        json!({
                            "session_id": "sess-unassigned",
                            "title": "Scratchpad",
                            "workspace_path": "/tmp/scratch",
                            "state": "idle"
                        }),
                    ],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(100),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
                GatewayNodeSnapshot {
                    peer_id: remote_peer.clone(),
                    label: "dev-box".to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    is_local: false,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![make_test_project(
                        "remote-proj",
                        "Remote Engine",
                        "/srv/remote-proj",
                    )],
                    swarms: vec![remote_swarm],
                    sessions: vec![json!({
                        "session_id": "sess-rem-direct",
                        "title": "Remote Direct",
                        "workspace_path": "/srv/remote-proj",
                        "state": "idle",
                        "project_key": "remote-proj"
                    })],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(200),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
            ],
            budgets: vec![],
            pending_approvals_count: 0,
            relay: None,
        };

        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::from(gw_id),
                serde_json::to_value(snapshot).unwrap(),
            )),
        });

        // Re-applying gateway snapshot must NOT duplicate sessions!
        let count_before = model.state().sessions.len();
        assert_eq!(count_before, 4);

        let sb = model.sidebar_tree_view();
        // Default sidebar filter mode is All (showing full calm workspace with projects expanded, swarms collapsed).
        assert_eq!(sb.filter_mode, SidebarFilterMode::All);
        assert!(sb.show_idle_projects);
        assert_eq!(sb.active_projects.len(), 2);
        assert_eq!(sb.idle_projects.len(), 1);
        assert_eq!(sb.idle_projects_count, 1);

        // Active projects sorted by running active_agent_count desc:
        // epsilon (2 Working swarm members + 1 RunningTool direct = 3; Waiting coordinator excluded!) > remote-proj (1)
        assert_eq!(sb.active_projects[0].slug, ProjectSlug::from("epsilon"));
        assert_eq!(sb.active_projects[0].name, "Epsilon Core");
        assert_eq!(sb.active_projects[0].repo_path, "/code/epsilon");
        assert_eq!(sb.active_projects[0].active_agent_count, 3);
        assert_eq!(sb.active_projects[0].active_swarm_count, 1);
        assert_eq!(sb.active_projects[0].idle_swarm_count, 1);
        assert_eq!(sb.active_projects[0].active_session_count, 1);
        assert!(!sb.active_projects[0].is_idle);
        assert!(!sb.active_projects[0].collapsed);
        assert_eq!(sb.active_projects[0].sessions.len(), 1);
        assert_eq!(
            sb.active_projects[0].sessions[0].session_id,
            SessionId::from("sess-proj-direct")
        );

        // ALL swarms default to collapsed (both active and idle) until user clicks expand chevron!
        assert_eq!(sb.active_projects[0].idle_swarms.len(), 1);
        assert!(sb.active_projects[0].idle_swarms[0].collapsed);
        assert!(sb.active_projects[0].active_swarms[0].collapsed);
        assert_eq!(sb.active_projects[0].active_swarms[0].child_worker_count, 3);

        // Remote-only project has is_remote_only == true and host_label == "dev-box"
        assert_eq!(sb.active_projects[1].slug, ProjectSlug::from("remote-proj"));
        assert!(sb.active_projects[1].is_remote_only);
        assert_eq!(sb.active_projects[1].host_label.as_deref(), Some("dev-box"));
        assert_eq!(sb.active_projects[1].sessions.len(), 1);

        // ALL projects default to EXPANDED (including idle projects, Owner Clarification #3).
        assert_eq!(sb.idle_projects[0].slug, ProjectSlug::from("dormant"));
        assert!(sb.idle_projects[0].is_idle);
        assert!(!sb.idle_projects[0].collapsed);

        // solo_sessions contains ONLY unassigned direct sessions; active_solo_sessions has running only
        assert_eq!(sb.solo_sessions.len(), 1);
        assert_eq!(
            sb.solo_sessions[0].session_id,
            SessionId::from("sess-unassigned")
        );
        assert!(sb.active_solo_sessions.is_empty());
        assert_eq!(sb.running_agents_total, 4);

        // ToggleProjectGroup toggles collapse uniformly on both active and idle projects!
        let u1 = model.dispatch(UiIntent::ToggleProjectGroup {
            slug: ProjectSlug::from("epsilon"),
        });
        assert!(u1.dirty.contains(DirtySections::SIDEBAR_TREE));
        assert!(model.sidebar_tree_view().active_projects[0].collapsed);

        let _ = model.dispatch(UiIntent::ToggleProjectGroup {
            slug: ProjectSlug::from("dormant"),
        });
        assert!(model.sidebar_tree_view().idle_projects[0].collapsed);

        // SetSidebarFilterMode toggles Active <-> All cleanly
        let _ = model.dispatch(UiIntent::SetSidebarFilterMode {
            mode: SidebarFilterMode::Active,
        });
        assert_eq!(
            model.sidebar_tree_view().filter_mode,
            SidebarFilterMode::Active
        );
        assert!(!model.sidebar_tree_view().show_idle_projects);
        let _ = model.dispatch(UiIntent::ToggleIdleProjects);
        assert!(model.sidebar_tree_view().show_idle_projects);
        let _ = model.dispatch(UiIntent::SetSidebarFilterMode {
            mode: SidebarFilterMode::All,
        });
        assert_eq!(
            model.sidebar_tree_view().filter_mode,
            SidebarFilterMode::All
        );
        assert!(model.sidebar_tree_view().show_idle_projects);
        let _ = model.dispatch(UiIntent::SetSidebarFilterMode {
            mode: SidebarFilterMode::Active,
        });
        assert_eq!(
            model.sidebar_tree_view().filter_mode,
            SidebarFilterMode::Active
        );

        // ToggleProjectIdleSwarms
        let _ = model.dispatch(UiIntent::ToggleProjectIdleSwarms {
            slug: ProjectSlug::from("epsilon"),
        });
        assert!(model.sidebar_tree_view().active_projects[0].show_idle_swarms);

        // SetSidebarQuery finds idle project & auto-expands it
        let _ = model.dispatch(UiIntent::SetSidebarQuery {
            query: "old notes".to_owned(),
        });
        let searched = model.sidebar_tree_view();
        assert_eq!(searched.idle_projects.len(), 1);
        assert_eq!(searched.idle_projects[0].slug, ProjectSlug::from("dormant"));
        assert!(!searched.idle_projects[0].collapsed);
        assert!(searched.show_idle_projects);
        assert!(searched.active_projects.is_empty());
        assert!(searched.solo_sessions.is_empty());

        // Query matching only an active swarm inside `epsilon` must recompute `idle_swarm_count == 0`
        let _ = model.dispatch(UiIntent::SetSidebarQuery {
            query: "self-host".to_owned(),
        });
        let matched_active = model.sidebar_tree_view();
        let eps_group = matched_active
            .active_projects
            .iter()
            .find(|g| g.slug == ProjectSlug::from("epsilon"))
            .expect("epsilon group must match self-host swarm");
        assert_eq!(eps_group.active_swarm_count, 1);
        assert_eq!(eps_group.idle_swarm_count, 0);
        assert!(eps_group.idle_swarms.is_empty());

        // Clear query restores previous view
        let _ = model.dispatch(UiIntent::SetSidebarQuery {
            query: String::new(),
        });
        assert_eq!(model.sidebar_tree_view().active_projects.len(), 2);
    }

    #[test]
    fn swarm_tree_topology_retired_hiding_node_collapse_and_enriched_agents_roster() {
        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            make_test_member("coordinator", "s0", MemberState::Waiting, None, 0, None),
        );
        members.insert(
            "dir-a".to_owned(),
            make_test_member(
                "dir-a",
                "s1",
                MemberState::Working,
                Some("coordinator"),
                1,
                None,
            ),
        );
        members.insert(
            "eng-1".to_owned(),
            make_test_member("eng-1", "s2", MemberState::Working, Some("dir-a"), 2, None),
        );
        members.insert(
            "eng-2-ret".to_owned(),
            make_test_member(
                "eng-2-ret",
                "s3",
                MemberState::Stopped,
                Some("dir-a"),
                2,
                None,
            ),
        );
        members.insert(
            "dir-b-ret".to_owned(),
            make_test_member(
                "dir-b-ret",
                "s4",
                MemberState::Killed,
                Some("coordinator"),
                1,
                None,
            ),
        );
        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-tree"),
            title: "Org Tree Craft".to_owned(),
            base_repo_path: "/code/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };
        model.state_mut().hydrate_swarm(roster, Vec::new(), 42);
        model.state_mut().selected_swarm_member = Some("dir-a".to_owned());
        model
            .state_mut()
            .unread_mentions_by_swarm
            .entry(SwarmKey::local(SwarmId::from("sw-tree")))
            .or_default()
            .insert("dir-a".to_owned(), 3);

        // Default AgentsRosterView flattens `coordinator` (reclaiming 1 depth level), counts ONLY
        // running (`Working`) agents as `active_count`, hides inactive workers, and keeps rails unbroken!
        let roster_view = model.agents_roster_view();
        assert_eq!(roster_view.swarm_title, "Org Tree Craft");
        assert_eq!(roster_view.project_slug, Some(ProjectSlug::from("epsilon")));
        assert_eq!(roster_view.working_count, 2);
        assert_eq!(roster_view.waiting_count, 1);
        assert_eq!(roster_view.stopped_count, 1);
        assert_eq!(roster_view.killed_count, 1);
        assert_eq!(roster_view.active_count, 2); // Working ONLY (Waiting coordinator excluded)
        assert_eq!(roster_view.total_count, 5); // coordinator still counted in roster total
        assert_eq!(roster_view.hidden_retired_count, 2); // eng-2-ret + dir-b-ret
        assert_eq!(roster_view.max_depth, 1); // shifted up from 2 -> 1!
        assert_eq!(roster_view.selected_member.as_deref(), Some("dir-a"));

        // Visible rows: [dir-a (depth 0), eng-1 (depth 1)] — coordinator omitted, no dangling rails!
        let names: Vec<&str> = roster_view.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["dir-a", "eng-1"]);

        assert_eq!(roster_view.rows[0].depth, 0);
        assert_eq!(roster_view.rows[0].role_label, "Director");
        assert_eq!(roster_view.rows[0].unread_mentions, 3);
        assert!(roster_view.rows[0].is_last_sibling); // dir-b-ret is hidden!
        assert_eq!(roster_view.rows[0].prefix, "");
        assert_eq!(
            roster_view.rows[0].ancestor_continuations,
            Vec::<bool>::new()
        );
        assert_eq!(roster_view.rows[0].total_descendant_count, 2);
        assert_eq!(roster_view.rows[0].active_descendant_count, 1);

        assert_eq!(roster_view.rows[1].depth, 1);
        assert_eq!(roster_view.rows[1].role_label, "Worker");
        assert!(roster_view.rows[1].is_last_sibling); // eng-2-ret is hidden!
        assert_eq!(roster_view.rows[1].ancestor_continuations, vec![false]);
        assert_eq!(roster_view.rows[1].prefix, "└─ ");

        // Collapse `dir-a` via ToggleSwarmTreeNode: hides eng-1, sets is_collapsed, keeps counts accurate!
        let upd = model.dispatch(UiIntent::ToggleSwarmTreeNode {
            swarm_id: "sw-tree".to_owned(),
            host_peer: None,
            member_name: "dir-a".to_owned(),
        });
        assert!(upd.dirty.contains(DirtySections::SIDEBAR_TREE));
        assert!(upd.dirty.contains(DirtySections::AGENTS_ROSTER));

        let collapsed_view = model.agents_roster_view();
        let c_names: Vec<&str> = collapsed_view
            .rows
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(c_names, vec!["dir-a"]);
        assert!(collapsed_view.rows[0].is_collapsed);
        assert!(collapsed_view.rows[0].has_children);
        assert_eq!(collapsed_view.rows[0].total_descendant_count, 2);
        assert_eq!(collapsed_view.rows[0].active_descendant_count, 1);

        // Uncollapse `dir-a` and show inactive/retired: all 4 non-coordinator workers appear cleanly!
        let _ = model.dispatch(UiIntent::ToggleSwarmTreeNode {
            swarm_id: "sw-tree".to_owned(),
            host_peer: None,
            member_name: "dir-a".to_owned(),
        });
        let _ = model.dispatch(UiIntent::Ui(UiEvent::ToggleAgentsRetired));
        let full_view = model.agents_roster_view();
        assert_eq!(full_view.hidden_retired_count, 0);
        let f_names: Vec<&str> = full_view.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(f_names, vec!["dir-a", "eng-1", "eng-2-ret", "dir-b-ret"]);
        assert!(!full_view.rows[0].is_last_sibling);
        assert_eq!(full_view.rows[0].prefix, "");
        assert_eq!(full_view.rows[1].ancestor_continuations, vec![true]);
        assert_eq!(full_view.rows[1].prefix, "├─ ");
        assert_eq!(full_view.rows[2].ancestor_continuations, vec![true]);
        assert_eq!(full_view.rows[2].prefix, "└─ ");
        assert!(full_view.rows[3].is_last_sibling);
        assert_eq!(full_view.rows[3].depth, 0);
        assert_eq!(full_view.rows[3].prefix, "");
    }

    #[test]
    fn snapshot_catch_up_with_lower_seq_resets_cursor_clears_streaming_and_accepts_new_deltas() {
        use epsilon_proto::{AssistantPart, EntryKind, SessionEntry, SessionMeta};

        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        let sid = SessionId::from("sess-restart");
        let scope = EventScope::Session(sid.clone());
        model.state_mut().active_session_id = Some(sid.clone());

        // Advance active session to seq=250 with active streaming text + live IUI streaming block.
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 249,
                scope: scope.clone(),
                event: DaemonEvent::TurnStarted {
                    session_id: sid.clone(),
                    turn_entry_id: None,
                },
            })),
        });
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 250,
                scope: scope.clone(),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta:
                        "Stale draft\n:::ui title=\"Stale\"\n<Metric label=\"X\" value=\"1\" />\n"
                            .to_owned(),
                },
            })),
        });
        assert_eq!(model.state().after_seq(&scope), 250);
        assert_eq!(model.state().session_state, SessionState::Streaming);
        assert!(
            model
                .iui_view()
                .blocks
                .iter()
                .any(|b| b.block_id == "stream:sess-restart:b0"),
            "streaming IUI block must exist before catch-up"
        );

        // Simulate daemon restart: SnapshotCatchUp arrives with `latest_seq = 5` (< 250) and Idle state.
        let meta_entry = SessionEntry {
            id: EntryId::from("e-meta"),
            parent_id: None,
            ts_ms: 1_000,
            idempotency_key: None,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: sid.clone(),
                project_key: "proj-r".to_owned(),
                workspace_path: "/tmp/ws".to_owned(),
                title: Some("Restarted".to_owned()),
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 1_000,
                head_id: Some(EntryId::from("e-committed")),
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
        };
        let committed_entry = SessionEntry {
            id: EntryId::from("e-committed"),
            parent_id: Some(EntryId::from("e-meta")),
            ts_ms: 2_000,
            idempotency_key: None,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Committed before restart".to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        };
        let upd = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 5,
                scope: scope.clone(),
                event: DaemonEvent::SnapshotCatchUp {
                    scope: scope.clone(),
                    latest_seq: 5,
                    snapshot: json!({
                        "found": true,
                        "session": {
                            "session_id": sid.as_str(),
                            "project_key": "proj-r",
                            "workspace_path": "/tmp/ws",
                            "title": "Restarted",
                            "model": ModelConfig::new("gemini-4-neon"),
                            "state": "idle",
                            "head_id": "e-committed",
                            "created_at_ms": 1_000
                        },
                        "entries": [meta_entry, committed_entry],
                        "active_branch_ids": ["e-meta", "e-committed"]
                    }),
                },
            })),
        });
        assert!(upd.dirty.contains(DirtySections::IUI));
        assert_eq!(
            model.state().after_seq(&scope),
            5,
            "SnapshotCatchUp must reset last_seq downward on daemon restart"
        );
        assert_eq!(model.state().session_state, SessionState::Idle);
        assert!(
            !model
                .iui_view()
                .blocks
                .iter()
                .any(|b| b.block_id.starts_with("stream:")),
            "stale streaming IUI parser state must be cleared on Idle catch-up"
        );
        assert!(
            !model.state().transcript.iter().any(|item| matches!(
                item,
                WebTranscriptItem::AssistantTurn(t) if t.streaming || t.text.contains("Stale draft")
            )),
            "stale streaming text must be cleared on catch-up"
        );

        // Subsequent lower-sequence streaming deltas (seq=6, seq=7 < old 250) MUST now process!
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 6,
                scope: scope.clone(),
                event: DaemonEvent::TurnStarted {
                    session_id: sid.clone(),
                    turn_entry_id: None,
                },
            })),
        });
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 7,
                scope: scope.clone(),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "Fresh post-restart delta".to_owned(),
                },
            })),
        });
        assert_eq!(model.state().after_seq(&scope), 7);
        assert!(model.state().transcript.iter().any(|item| matches!(
            item,
            WebTranscriptItem::AssistantTurn(t)
                if t.streaming && t.text == "Fresh post-restart delta"
        )));
    }

    #[test]
    fn session_state_changed_waiting_clears_active_streaming_and_iui_turn() {
        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        let sid = SessionId::from("sess-wait");
        let scope = EventScope::Session(sid.clone());
        model.state_mut().active_session_id = Some(sid.clone());

        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 1,
                scope: scope.clone(),
                event: DaemonEvent::TurnStarted {
                    session_id: sid.clone(),
                    turn_entry_id: None,
                },
            })),
        });
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 2,
                scope: scope.clone(),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "Working\n:::ui title=\"Live\"\n<Metric label=\"A\" value=\"1\" />\n"
                        .to_owned(),
                },
            })),
        });
        assert!(
            model
                .iui_view()
                .blocks
                .iter()
                .any(|b| b.block_id == "stream:sess-wait:b0")
        );

        let upd = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 3,
                scope,
                event: DaemonEvent::SessionStateChanged {
                    session_id: sid,
                    state: SessionState::Waiting,
                },
            })),
        });
        assert!(upd.dirty.contains(DirtySections::IUI));
        assert_eq!(model.state().session_state, SessionState::Waiting);
        assert!(
            !model
                .state()
                .transcript
                .iter()
                .any(|item| matches!(item, WebTranscriptItem::AssistantTurn(t) if t.streaming)),
            "SessionStateChanged(Waiting) must clear active streaming turn indicators"
        );
        assert!(
            !model
                .iui_view()
                .blocks
                .iter()
                .any(|b| b.block_id.starts_with("stream:")),
            "SessionStateChanged(Waiting) must clear streaming IUI turn"
        );
    }

    #[test]
    fn turn_retry_scheduled_clear_partial_draft_clears_partial_tokens_and_iui_turn() {
        use epsilon_proto::FaultClass;

        let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
        let sid = SessionId::from("sess-retry-ui");
        let scope = EventScope::Session(sid.clone());
        model.state_mut().active_session_id = Some(sid.clone());

        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 1,
                scope: scope.clone(),
                event: DaemonEvent::TurnStarted {
                    session_id: sid.clone(),
                    turn_entry_id: None,
                },
            })),
        });
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 2,
                scope: scope.clone(),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "Partial attempt 1\n:::ui title=\"Broken\"\n<Metric label=\"B\" value=\"2\" />\n"
                        .to_owned(),
                },
            })),
        });
        assert!(
            model
                .iui_view()
                .blocks
                .iter()
                .any(|b| b.block_id == "stream:sess-retry-ui:b0")
        );

        let upd = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 3,
                scope: scope.clone(),
                event: DaemonEvent::TurnRetryScheduled {
                    session_id: sid.clone(),
                    fault_class: FaultClass::ProviderStreamStalled,
                    attempt: 1,
                    backoff_ms: 500,
                    clear_partial_draft: true,
                },
            })),
        });
        assert!(upd.dirty.contains(DirtySections::IUI));
        assert!(
            !model
                .iui_view()
                .blocks
                .iter()
                .any(|b| b.block_id.starts_with("stream:")),
            "TurnRetryScheduled(clear_partial_draft=true) must clear streaming IUI turn"
        );

        // Attempt 2 emits clean text; verify attempt-1 partial tokens are completely gone.
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 4,
                scope,
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid,
                    delta: "Clean attempt 2".to_owned(),
                },
            })),
        });
        let streaming_turns: Vec<_> = model
            .state()
            .transcript
            .iter()
            .filter_map(|item| match item {
                WebTranscriptItem::AssistantTurn(t) if t.streaming => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(streaming_turns.len(), 1);
        assert_eq!(streaming_turns[0].text, "Clean attempt 2");
        assert!(streaming_turns[0].thought.is_none());
    }

    #[test]
    fn viewing_and_dismissing_branches_preserves_transcript_pagination_and_branch_switch_resets() {
        use epsilon_proto::{EntryKind, PromptMode, SessionEntry, SessionMeta};

        use crate::state::WebUiState;
        use crate::transport::{ActiveModal, QueueTransport, UiEvent};

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Build a 35-entry linear session where newest 32 (e4..=e35) are loaded initially.
        let mut all_entries = Vec::with_capacity(35);
        for i in 1..=35u64 {
            all_entries.push(SessionEntry {
                id: EntryId::from(format!("e{i}")),
                parent_id: if i == 1 {
                    None
                } else {
                    Some(EntryId::from(format!("e{}", i - 1)))
                },
                ts_ms: 1_000 + i,
                kind: EntryKind::UserMessage {
                    text: format!("msg {i}"),
                    mode: PromptMode::Normal,
                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            });
        }
        let meta = SessionMeta {
            session_id: SessionId::from("sess-paginated"),
            project_key: "proj-a".to_owned(),
            workspace_path: "/tmp/proj-a".to_owned(),
            title: Some("Paginated".to_owned()),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: 1_000,
            head_id: Some(EntryId::from("e35")),
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        };

        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-paginated".to_owned(),
            },
            &mut transport,
        );
        let open_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("initial session.open");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            open_req.id,
            json!({
                "session": meta,
                "meta": meta,
                "entries": &all_entries[3..],
                "total_entries": 35,
                "has_more": true,
                "next_before_id": "e4",
                "latest_seq": 35
            }),
        )));

        assert!(state.has_older_entries);
        assert_eq!(state.oldest_entry_id, Some(EntryId::from("e4")));
        assert_eq!(state.loaded_transcript_entry_count(), 32);
        assert_eq!(state.transcript.len(), 32);

        // Open Branches modal -> receives full 35-entry session.tree -> dismiss without switching.
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::Branches,
                project: None,
            },
            &mut transport,
        );
        let tree_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.tree")
            .expect("opening Branches requests session.tree");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            tree_req.id,
            json!({
                "session_id": "sess-paginated",
                "head_id": "e35",
                "entries": &all_entries,
            }),
        )));
        state.handle_ui_event(UiEvent::CloseModal, &mut transport);

        // Pagination MUST remain intact after viewing & dismissing Branches!
        assert!(
            state.has_older_entries,
            "viewing Branches must not clear has_older_entries"
        );
        assert_eq!(
            state.oldest_entry_id,
            Some(EntryId::from("e4")),
            "viewing Branches must preserve oldest_entry_id"
        );
        assert_eq!(state.tree_entries.len(), 35);
        assert_eq!(state.loaded_transcript_entry_count(), 32);
        assert_eq!(state.transcript.len(), 32);

        // Clicking LoadOlderEntries still dispatches session.open with before_entry_id = "e4".
        state.handle_ui_event(UiEvent::LoadOlderEntries, &mut transport);
        let older_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("LoadOlderEntries must still dispatch session.open after viewing Branches");
        assert_eq!(older_req.params["before_entry_id"], json!("e4"));

        // Apply older entries (e1..=e3) -> transcript now renders all 35 entries and clears pagination.
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            older_req.id,
            json!({
                "entries": &all_entries[..3],
                "total_entries": 35,
                "has_more": false,
            }),
        )));
        assert!(!state.has_older_entries);
        assert_eq!(state.oldest_entry_id, None);
        assert_eq!(state.loaded_transcript_entry_count(), 35);
        assert_eq!(state.transcript.len(), 35);

        // Also verify actually switching to another branch on a paginated session resets cleanly.
        state.has_older_entries = true;
        state.oldest_entry_id = Some(EntryId::from("e4"));
        state.handle_ui_event(
            UiEvent::SwitchBranch {
                target_id: "e10".to_owned(),
            },
            &mut transport,
        );
        let switch_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.switch_branch")
            .expect("switch_branch RPC");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            switch_req.id,
            json!({ "new_head_id": "e10" }),
        )));
        state.flush_followups(&mut transport);
        let reload_reqs = transport.drain_outgoing_requests();
        assert!(
            reload_reqs.iter().any(|r| r.method == "session.open"),
            "switching branch on a paginated session must trigger a fresh session.open"
        );
        assert!(!state.has_older_entries);
        assert_eq!(state.oldest_entry_id, None);
    }

    #[test]
    fn direct_multi_peer_mode_fans_out_directly_without_gateway_proxy_or_forwarding_params() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 10_000);
        model.set_direct_multi_peer_mode(true);
        let peer_local = PeerId::from("peer_local_mac");
        let peer_remote = PeerId::from("peer_remote_linux");

        // Connect peer_local over TransportPath::Local and peer_remote over TransportPath::Relay.
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: Some(peer_local.clone()),
            status: ConnectionStatus::Connected,
            transport_path: Some(TransportPath::Local),
        });
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: Some(peer_remote.clone()),
            status: ConnectionStatus::Connected,
            transport_path: Some(TransportPath::Relay),
        });

        // Verify accurate per-peer TransportPath telemetry (NOT hardcoded DirectQuic!).
        assert_eq!(
            model.state().peer_transport_telemetry(&peer_local).0,
            TransportPath::Local
        );
        assert_eq!(
            model.state().peer_transport_telemetry(&peer_remote).0,
            TransportPath::Relay
        );

        // Verify ServerFrame event watermark also records peer_remote's actual Relay path!
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: Some(peer_remote.clone()),
            frame: ServerFrame::event(epsilon_proto::EventEnvelope {
                seq: 3,
                scope: EventScope::Global,
                event: DaemonEvent::SnapshotCatchUp {
                    scope: EventScope::Global,
                    latest_seq: 3,
                    snapshot: json!({}),
                },
            }),
        });
        let sub_rec = model
            .state()
            .peer_subscriptions
            .get(&PeerSubscriptionKey {
                peer_id: Some(peer_remote.clone()),
                scope: EventScope::Global,
            })
            .expect("remote sub watermark");
        assert!(matches!(
            sub_rec.phase,
            PeerStreamPhase::Live {
                transport_path: TransportPath::Relay,
                ..
            }
        ));

        // 1. RefreshInbox fans out inbox.list { include_remote: false } per connected peer.
        let inbox_upd = model.dispatch(UiIntent::Ui(UiEvent::RefreshInbox));
        let inbox_calls: Vec<_> = inbox_upd
            .effects
            .iter()
            .filter_map(|e| match e {
                UiEffect::RpcCall {
                    target_peer,
                    method,
                    params,
                    ..
                } if method == "inbox.list" => Some((target_peer.clone(), params.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(inbox_calls.len(), 2);
        for (tp, params) in &inbox_calls {
            assert!(tp.is_some());
            assert_eq!(params["include_remote"], json!(false));
        }

        // 2. RefreshGateway fans out mesh.gateway.snapshot { refresh_remote: false } per connected peer.
        let gw_upd = model.dispatch(UiIntent::Ui(UiEvent::RefreshGateway {
            refresh_remote: true,
        }));
        let gw_calls: Vec<_> = gw_upd
            .effects
            .iter()
            .filter_map(|e| match e {
                UiEffect::RpcCall {
                    target_peer,
                    method,
                    params,
                    ..
                } if method == "mesh.gateway.snapshot" => {
                    Some((target_peer.clone(), params.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(gw_calls.len(), 2);
        for (tp, params) in &gw_calls {
            assert!(tp.is_some());
            assert_eq!(params["refresh_remote"], json!(false));
        }

        // 3. ProxyRemoteRpc dispatches directly to target_peer WITHOUT mesh.gateway.proxy!
        let rpc_upd = model.dispatch(UiIntent::Ui(UiEvent::ProxyRemoteRpc {
            peer_id: peer_remote.clone(),
            method: "session.open".to_owned(),
            params: json!({ "session_id": "sess-remote-1" }),
        }));
        assert!(
            rpc_upd.effects.iter().all(
                |e| !matches!(e, UiEffect::RpcCall { method, .. } if method == "mesh.gateway.proxy")
            ),
            "direct_multi_peer_mode MUST NEVER emit mesh.gateway.proxy"
        );
        assert!(rpc_upd.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall {
                target_peer: Some(tp),
                method,
                ..
            } if tp == &peer_remote && method == "session.open"
        )));

        // 4. RespondCard sends card.respond directly to target_peer with ZERO peer_id forwarding param!
        let card_upd = model.dispatch(UiIntent::Ui(UiEvent::RespondCard {
            card_id: "card-1".to_owned(),
            swarm_id: Some("sw-1".to_owned()),
            peer_id: Some(peer_remote.clone()),
            choice: Some("approve".to_owned()),
            action: None,
            text: None,
        }));
        let card_rpc = card_upd
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall {
                    target_peer,
                    method,
                    params,
                    ..
                } => Some((target_peer.clone(), method.clone(), params.clone())),
                _ => None,
            })
            .expect("card.respond effect");
        assert_eq!(card_rpc.0, Some(peer_remote.clone()));
        assert_eq!(card_rpc.1, "card.respond");
        assert!(
            card_rpc.2.get("peer_id").is_none(),
            "SEC-10: card.respond MUST NOT carry forwarding peer_id param"
        );

        // 5. SubmitSignedApproval sends inbox.approve_signed directly to target_peer with ZERO forwarding params!
        let signed_upd = model.dispatch(UiIntent::SubmitSignedApproval {
            target_peer: peer_remote.clone(),
            decision: epsilon_proto::SignedMobileApprovalDecision {
                approval_id: "appr-1".to_owned(),
                dispatch_id: "disp-1".to_owned(),
                payload_sha256_hex: "00".repeat(32),
                target_peer_id: peer_remote.clone(),
                decision: ApprovalDecisionKind::ApproveOnce,
                reason: None,
                issued_at_ms: 10_000,
                expires_at_ms: 70_000,
                owner_public_key_hex: "11".repeat(32),
                signature_hex: "22".repeat(64),
            },
        });
        assert!(signed_upd.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall {
                target_peer: Some(tp),
                method,
                params,
                ..
            } if tp == &peer_remote
                && method == "inbox.approve_signed"
                && params.get("peer_id").is_none()
        )));
    }

    #[test]
    fn upward_p1_live_card_upserted_notify_parity_dedup_reconnect_and_fail_closed_redaction() {
        use epsilon_proto::{
            AlertSeverity, Card, CardKind, CardLifecycleState, CardResponse, CosBoundaryPolicy,
            DaemonEvent, EventEnvelope, EventScope, ProjectCosConfig, ProjectKind, ProjectRecord,
            ProjectSlug, ScopeId, SwarmId,
        };

        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        // Load one known Standard project (`atlas`) and one known Sealed project (`vault`).
        // Deliberately leave `unloaded-proj` ABSENT to test fail-closed unknown-project redaction!
        model.state_mut().projects = vec![
            ProjectRecord {
                slug: ProjectSlug::from("atlas"),
                title: "Atlas".to_owned(),
                repo_path: "/atlas".to_owned(),
                kind: ProjectKind::Repo,
                area_uuid: None,
                canonical_git_remote: None,
                default_model: None,
                token_budget: None,
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: vec![],
                reflection_policy: Default::default(),
                direnv_mode: None,
                cos: Some(ProjectCosConfig {
                    enabled: false,
                    boundary: CosBoundaryPolicy::Standard,
                    ..Default::default()
                }),
                created_at_ms: 1,
                updated_at_ms: 1,
            },
            ProjectRecord {
                slug: ProjectSlug::from("vault"),
                title: "Vault".to_owned(),
                repo_path: "/vault".to_owned(),
                kind: ProjectKind::Area,
                area_uuid: None,
                canonical_git_remote: None,
                default_model: None,
                token_budget: None,
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: vec![],
                reflection_policy: Default::default(),
                direnv_mode: None,
                cos: Some(ProjectCosConfig {
                    enabled: false,
                    boundary: CosBoundaryPolicy::Sealed,
                    ..Default::default()
                }),
                created_at_ms: 1,
                updated_at_ms: 1,
            },
        ];

        // 1. Live CardUpserted targeting @user updates inbox_projection in place, marks DIRTY_INBOX,
        //    and emits UiEffect::NotifyUser immediately!
        let make_card_event = |seq: u64, scope: &str, card: Card| UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                scope: EventScope::Global,
                seq,
                event: DaemonEvent::CardUpserted {
                    scope_id: ScopeId::from(scope),
                    card: Box::new(card),
                },
            })),
        };

        let atlas_q = Card {
            card_id: "card-atlas-q".to_owned(),
            swarm_id: SwarmId::from(""),
            scope_id: Some(ScopeId::from("project:atlas")),
            seq: 1,
            from: "maker-1".to_owned(),
            delegated_by: None,
            to: vec!["@user".to_owned()],
            parent_card_id: None,
            thread_id: None,
            title: Some("Pick API shape".to_owned()),
            kind: CardKind::Question {
                prompt: "REST or RPC?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            state: CardLifecycleState::Open,
            created_at_ms: 100,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        };
        let upd1 = model.apply_wire(make_card_event(1, "project:atlas", atlas_q.clone()));
        assert!(upd1.dirty.contains(DirtySections::INBOX));
        assert!(
            model
                .state()
                .inbox_projection
                .items
                .iter()
                .any(|it| it.id == "card-atlas-q" && it.tier == InboxTier::Questions)
        );
        assert!(upd1.effects.iter().any(|e| matches!(
            e,
            UiEffect::NotifyUser { id, title, body, urgent }
            if id == "card-atlas-q" && title == "Pick API shape" && body == "REST or RPC?" && *urgent
        )));

        // 2. Quiet Handoff card updates inbox_projection but emits ZERO NotifyUser!
        let quiet_handoff = Card {
            card_id: "card-handoff-1".to_owned(),
            swarm_id: SwarmId::from(""),
            scope_id: Some(ScopeId::from("project:atlas")),
            seq: 2,
            from: "maker-1".to_owned(),
            delegated_by: None,
            to: vec!["@user".to_owned()],
            parent_card_id: None,
            thread_id: None,
            title: Some("Slice finished".to_owned()),
            kind: CardKind::Handoff {
                branch: Some("feat/p1".to_owned()),
                commit: Some("abc1234".to_owned()),
                tree: None,
                checks: vec!["nextest".to_owned()],
                summary: "All green".to_owned(),
            },
            state: CardLifecycleState::Open,
            created_at_ms: 101,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        };
        let upd2 = model.apply_wire(make_card_event(2, "project:atlas", quiet_handoff));
        assert!(upd2.dirty.contains(DirtySections::INBOX));
        assert!(
            !upd2
                .effects
                .iter()
                .any(|e| matches!(e, UiEffect::NotifyUser { .. }))
        );

        // 3. Sealed project live Alert card -> REDACTED notification + dedup_key respected!
        let mut vault_details = BTreeMap::new();
        vault_details.insert("dedup_key".to_owned(), "inc:vault:99".to_owned());
        let vault_alert = Card {
            card_id: "card-vault-alert".to_owned(),
            swarm_id: SwarmId::from(""),
            scope_id: Some(ScopeId::from("project:vault")),
            seq: 3,
            from: "cos.vault".to_owned(),
            delegated_by: None,
            to: vec!["@user".to_owned()],
            parent_card_id: None,
            thread_id: None,
            title: Some("Private bank token expired".to_owned()),
            kind: CardKind::Alert {
                severity: AlertSeverity::Error,
                code: "token_expired".to_owned(),
                summary: "Vault credentials need renewal".to_owned(),
                details: vault_details,
            },
            state: CardLifecycleState::Open,
            created_at_ms: 102,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        };
        let upd3 = model.apply_wire(make_card_event(3, "project:vault", vault_alert.clone()));
        let expected_vault_opaque = crate::state::opaque_redacted_notification_id("inc:vault:99");
        assert!(!expected_vault_opaque.contains("vault"));
        assert!(upd3.effects.iter().any(|e| matches!(
            e,
            UiEffect::NotifyUser { id, title, body, urgent }
            if id == &expected_vault_opaque
                && !id.contains("vault")
                && title == crate::state::REDACTED_NOTIFICATION_TITLE
                && body == crate::state::REDACTED_NOTIFICATION_BODY
                && *urgent
        )));

        // 4. Unknown/unloaded project (absent project_sealed!) -> FAIL CLOSED redacted + opaque ID!
        let unknown_q = Card {
            card_id: "card-unknown-q".to_owned(),
            swarm_id: SwarmId::from(""),
            scope_id: Some(ScopeId::from("project:unloaded-proj")),
            seq: 4,
            from: "worker".to_owned(),
            delegated_by: None,
            to: vec!["@user".to_owned()],
            parent_card_id: None,
            thread_id: None,
            title: Some("Secret unloaded project title".to_owned()),
            kind: CardKind::Question {
                prompt: "Confidential details".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            state: CardLifecycleState::Open,
            created_at_ms: 103,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        };
        let upd4 = model.apply_wire(make_card_event(4, "project:unloaded-proj", unknown_q));
        let expected_unknown_opaque =
            crate::state::opaque_redacted_notification_id("card-unknown-q");
        assert!(upd4.effects.iter().any(|e| matches!(
            e,
            UiEffect::NotifyUser { id, title, body, urgent }
            if id == &expected_unknown_opaque
                && !id.contains("unknown")
                && title == crate::state::REDACTED_NOTIFICATION_TITLE
                && body == crate::state::REDACTED_NOTIFICATION_BODY
                && *urgent
        )));

        // 5. Disconnect + reconnect + replay of same dedup_key (even with new card_id) -> ZERO duplicate NotifyUser!
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Disconnected {
                reason: "network drop".to_owned(),
            },
            transport_path: Some(TransportPath::Local),
        });
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Connected,
            transport_path: Some(TransportPath::Local),
        });
        let mut replayed_vault = vault_alert;
        replayed_vault.card_id = "card-vault-alert-replay".to_owned();
        let upd5 = model.apply_wire(make_card_event(5, "project:vault", replayed_vault));
        assert!(
            !upd5
                .effects
                .iter()
                .any(|e| matches!(e, UiEffect::NotifyUser { .. }))
        );

        // 6. CardUpserted with Responded + delivery_status="recorded" keeps card ACTIVE in Inbox!
        let mut recorded_card = atlas_q;
        recorded_card.state = CardLifecycleState::Responded;
        recorded_card.responses.push(CardResponse {
            response_id: "resp-1".to_owned(),
            card_id: "card-atlas-q".to_owned(),
            from: "user".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("Use RPC".to_owned()),
            data_json: Some(json!({ "delivery_status": "recorded" })),
            next_state: Some(CardLifecycleState::Responded),
            delivery_status: Some(epsilon_proto::CardAnswerDeliveryStatus::Recorded),
            resumed_targets: Vec::new(),
            created_at_ms: 200,
        });
        let _ = model.apply_wire(make_card_event(6, "project:atlas", recorded_card));
        let updated_atlas = model
            .state()
            .inbox_projection
            .items
            .iter()
            .find(|it| it.id == "card-atlas-q")
            .expect("atlas card present");
        assert_eq!(updated_atlas.tier, InboxTier::Questions);
        assert_eq!(
            updated_atlas
                .metadata
                .get("answer_delivery_status")
                .map(String::as_str),
            Some("recorded")
        );

        // 7. Fail-closed DiscussCardWithCos on unknown/unloaded project NEVER opens Global CoS!
        model.state_mut().active_view = WebView::Inbox;
        model.state_mut().composer_text = "keep-clean".to_owned();
        let discuss_upd = model.dispatch(UiIntent::Ui(UiEvent::DiscussCardWithCos {
            card_id: "card-unknown-q".to_owned(),
            is_approval: false,
        }));
        assert_eq!(model.state().active_view, WebView::Inbox);
        assert_eq!(model.state().composer_text, "keep-clean");
        assert!(
            model
                .state()
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("privacy boundary"))
        );
        assert!(!discuss_upd.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall { method, .. } if method == "user_agent.init" || method == "session.open"
        )));

        // 8. Defect #1 regression: Known Standard project with enabled OFFLINE pinned cos.<slug>
        //    MUST block with calm offline banner and ZERO Global CoS fallback!
        let offline_peer = PeerId::from("peer-offline");
        model.state_mut().local_peer_id = Some(PeerId::from("peer-local"));
        model.state_mut().cos_instances.insert(
            ScopeId::from("cos.atlas"),
            epsilon_proto::CosSummary {
                cos_id: ScopeId::from("cos.atlas"),
                project: Some(ProjectSlug::from("atlas")),
                label: "Atlas CoS".to_owned(),
                boundary: CosBoundaryPolicy::Standard,
                replication_scope: epsilon_proto::ReplicationScope::MeshWide,
                enabled: true,
                session_id: SessionId::from("sess-cos-atlas"),
                pinned_node: Some(offline_peer.clone()),
                epoch: 1,
            },
        );
        let offline_discuss = model.dispatch(UiIntent::Ui(UiEvent::DiscussCardWithCos {
            card_id: "card-atlas-q".to_owned(),
            is_approval: false,
        }));
        assert_eq!(model.state().active_view, WebView::Inbox);
        assert_eq!(model.state().composer_text, "keep-clean");
        assert!(
            model
                .state()
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("offline"))
        );
        assert!(!offline_discuss.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall { method, .. } if method == "user_agent.init" || method == "session.open"
        )));

        // 9. Defect #3 regression: Remote item with node + swarm and project_slug == None
        //    MUST NOT cross-match a local Standard swarm with the same bare swarm_id,
        //    MUST emit a redacted notification with an opaque ID, and MUST fail closed on Discuss!
        model
            .state_mut()
            .swarms
            .push(crate::state::WebSwarmSummary {
                swarm_id: SwarmId::from("shared-swarm"),
                title: "Local Atlas".to_owned(),
                member_count: 1,
                project: Some(ProjectSlug::from("atlas")),
                host_peer: None,
            });
        let remote_item = InboxProjectionItem {
            id: "card-remote-bare".to_owned(),
            card_id: Some("card-remote-bare".to_owned()),
            tier: InboxTier::Questions,
            card_kind: Some("question".to_owned()),
            swarm_id: Some(SwarmId::from("shared-swarm")),
            project_slug: None,
            peer_id: Some(offline_peer),
            node_label: Some("glamdring".to_owned()),
            title: "Remote private title".to_owned(),
            summary: "Remote private summary".to_owned(),
            status: "open".to_owned(),
            metadata: BTreeMap::from([(
                "dedup_key".to_owned(),
                "swarm:secret-remote-slug:q1".to_owned(),
            )]),
            ..InboxProjectionItem::default()
        };
        assert_eq!(model.state().inbox_item_project_slug(&remote_item), None);
        assert!(
            model
                .state()
                .classify_item_boundary(&remote_item)
                .must_fail_closed()
        );

        model.state_mut().inbox_projection.items.push(remote_item);
        let remote_discuss = model.dispatch(UiIntent::Ui(UiEvent::DiscussCardWithCos {
            card_id: "card-remote-bare".to_owned(),
            is_approval: false,
        }));
        assert_eq!(model.state().active_view, WebView::Inbox);
        assert_eq!(model.state().composer_text, "keep-clean");
        assert!(!remote_discuss.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall { method, .. } if method == "user_agent.init" || method == "session.open"
        )));

        // 10. Unverified local swarm-scoped item with project_slug == None (e.g. unassigned or
        //     unhydrated swarm) MUST ALSO fail closed on Discuss (matching classify_item_boundary)!
        let local_unverified_swarm = InboxProjectionItem {
            id: "card-local-unverified".to_owned(),
            card_id: Some("card-local-unverified".to_owned()),
            tier: InboxTier::Questions,
            card_kind: Some("question".to_owned()),
            swarm_id: Some(SwarmId::from("unhydrated-swarm")),
            project_slug: None,
            peer_id: None,
            node_label: None,
            title: "Unverified local swarm card".to_owned(),
            summary: "Must fail closed on Discuss too".to_owned(),
            status: "open".to_owned(),
            ..InboxProjectionItem::default()
        };
        assert!(
            model
                .state()
                .classify_item_boundary(&local_unverified_swarm)
                .must_fail_closed()
        );
        model
            .state_mut()
            .inbox_projection
            .items
            .push(local_unverified_swarm);
        let unverified_discuss = model.dispatch(UiIntent::Ui(UiEvent::DiscussCardWithCos {
            card_id: "card-local-unverified".to_owned(),
            is_approval: false,
        }));
        assert_eq!(model.state().active_view, WebView::Inbox);
        assert_eq!(model.state().composer_text, "keep-clean");
        assert!(!unverified_discuss.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall { method, .. } if method == "user_agent.init" || method == "session.open"
        )));
    }

    #[test]
    fn phase1_inbox_hydration_and_reconnect_seed_quietly_while_live_events_notify() {
        use epsilon_proto::{
            Card, CardAnswerDeliveryStatus, CardKind, CardLifecycleState, CardResponse,
            CosBoundaryPolicy, DaemonEvent, EventEnvelope, EventScope, ProjectCosConfig,
            ProjectKind, ProjectRecord, ProjectSlug, RpcId, RpcResponse, ScopeId, ServerFrame,
            SwarmId,
        };

        let make_standard_atlas_project = || ProjectRecord {
            slug: ProjectSlug::from("atlas"),
            title: "Atlas".to_owned(),
            repo_path: "/tmp/atlas".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: vec![],
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: Some(ProjectCosConfig {
                enabled: false,
                boundary: CosBoundaryPolicy::Standard,
                ..Default::default()
            }),
            created_at_ms: 1,
            updated_at_ms: 1,
        };

        let issue_inbox_list = |model: &mut UiModel| -> u64 {
            let upd = model.dispatch(UiIntent::Ui(UiEvent::RefreshInbox));
            upd.effects
                .into_iter()
                .find_map(|eff| match eff {
                    UiEffect::RpcCall { id, method, .. } if method == "inbox.list" => Some(id),
                    _ => None,
                })
                .expect("RefreshInbox must emit an inbox.list RpcCall")
        };

        let make_inbox_item = |id: &str, title: &str, dedup_key: Option<&str>| {
            let mut metadata = BTreeMap::new();
            if let Some(dk) = dedup_key {
                metadata.insert("dedup_key".to_owned(), dk.to_owned());
            }
            InboxProjectionItem {
                id: id.to_owned(),
                card_id: Some(id.to_owned()),
                tier: InboxTier::Questions,
                card_kind: Some("question".to_owned()),
                project_slug: Some(ProjectSlug::from("atlas")),
                title: title.to_owned(),
                summary: format!("Summary for {id}"),
                status: "open".to_owned(),
                metadata,
                ..InboxProjectionItem::default()
            }
        };

        let make_inbox_response = |req_id: u64, items: Vec<InboxProjectionItem>, rev: u64| {
            let snap = InboxProjectionSnapshot::from_items(items, 1_000 + rev, rev, None);
            UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse::ok(
                    RpcId::from(req_id),
                    json!({ "projection": snap }),
                )),
            }
        };

        let make_card_event = |seq: u64, scope: &str, card: Card| UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                scope: EventScope::Global,
                seq,
                event: DaemonEvent::CardUpserted {
                    scope_id: ScopeId::from(scope),
                    card: Box::new(card),
                },
            })),
        };

        // --- Part A: Hydrated model lifecycle ---
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_000);
        model.state_mut().projects = vec![make_standard_atlas_project()];

        // 1. First inbox.list hydration with pre-existing urgent items seeds quietly -> ZERO NotifyUser!
        let req1 = issue_inbox_list(&mut model);
        let init_items = vec![
            make_inbox_item("card-old-1", "Existing Q1", Some("dk:old:1")),
            make_inbox_item("card-old-2", "Existing Q2", None),
        ];
        let upd_init = model.apply_wire(make_inbox_response(req1, init_items.clone(), 1));
        assert!(
            !upd_init
                .effects
                .iter()
                .any(|e| matches!(e, UiEffect::NotifyUser { .. })),
            "first inbox.list hydration must seed quietly with zero NotifyUser burst"
        );
        assert_eq!(model.state().inbox_projection.items.len(), 2);

        // 2a. Subsequent live CardUpserted with typed Card.dedup_key -> emits NotifyUser immediately!
        let live_card = Card {
            card_id: "card-live-1".to_owned(),
            swarm_id: SwarmId::from(""),
            scope_id: Some(ScopeId::from("project:atlas")),
            seq: 10,
            from: "maker-1".to_owned(),
            delegated_by: None,
            to: vec!["@user".to_owned()],
            parent_card_id: None,
            thread_id: None,
            title: Some("Live Question".to_owned()),
            kind: CardKind::Question {
                prompt: "Approve rollout?".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            state: CardLifecycleState::Open,
            created_at_ms: 1_100,
            expires_at_ms: None,
            dedup_key: Some("dk:live:1".to_owned()),
            reply_to_member: None,
            responses: vec![],
        };
        let upd_live = model.apply_wire(make_card_event(1, "project:atlas", live_card.clone()));
        assert!(upd_live.effects.iter().any(|e| matches!(
            e,
            UiEffect::NotifyUser { id, title, body, urgent }
            if id == "dk:live:1" && title == "Live Question" && body == "Approve rollout?" && *urgent
        )));
        let projected_live = model
            .state()
            .inbox_projection
            .items
            .iter()
            .find(|it| it.id == "card-live-1")
            .expect("live card projected");
        assert_eq!(
            projected_live.metadata.get("dedup_key").map(String::as_str),
            Some("dk:live:1")
        );

        // 2b. Typed CardResponse delivery_status / resumed_targets project cleanly on live CardUpserted!
        let mut resumed_card = live_card;
        resumed_card.state = CardLifecycleState::Responded;
        resumed_card.responses.push(CardResponse {
            response_id: "resp-live-1".to_owned(),
            card_id: "card-live-1".to_owned(),
            from: "user".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("Ship it".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Responded),
            delivery_status: Some(CardAnswerDeliveryStatus::Resumed),
            resumed_targets: vec!["coordinator".to_owned(), "maker-1".to_owned()],
            created_at_ms: 1_200,
        });
        let _ = model.apply_wire(make_card_event(2, "project:atlas", resumed_card));
        let projected_resumed = model
            .state()
            .inbox_projection
            .items
            .iter()
            .find(|it| it.id == "card-live-1")
            .expect("resumed card projected");
        assert_eq!(
            projected_resumed
                .metadata
                .get("answer_delivery_status")
                .map(String::as_str),
            Some("resumed")
        );
        assert_eq!(
            projected_resumed
                .metadata
                .get("answer_resumed_targets")
                .map(String::as_str),
            Some("coordinator,maker-1")
        );

        // 2c. Subsequent post-hydration inbox.list with a genuinely NEW item -> emits NotifyUser ONCE!
        let req2 = issue_inbox_list(&mut model);
        let mut post_items = init_items.clone();
        post_items.push(make_inbox_item(
            "card-poll-new",
            "Post-hydration Question",
            None,
        ));
        let upd_post = model.apply_wire(make_inbox_response(req2, post_items.clone(), 2));
        let post_notifies: Vec<_> = upd_post
            .effects
            .iter()
            .filter(|e| matches!(e, UiEffect::NotifyUser { .. }))
            .collect();
        assert_eq!(post_notifies.len(), 1);
        assert!(matches!(
            post_notifies[0],
            UiEffect::NotifyUser { id, title, .. }
            if id == "card-poll-new" && title == "Post-hydration Question"
        ));

        // 3. Disconnect -> reconnect -> inbox.list catchup (including offline items) seeds quietly -> ZERO NotifyUser burst!
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Disconnected {
                reason: "wifi drop".to_owned(),
            },
            transport_path: Some(TransportPath::Local),
        });
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Connected,
            transport_path: Some(TransportPath::Local),
        });
        let req3 = issue_inbox_list(&mut model);
        let mut catchup_items = post_items;
        catchup_items.push(make_inbox_item(
            "card-missed-offline",
            "Missed While Disconnected",
            Some("dk:offline:1"),
        ));
        let upd_catchup = model.apply_wire(make_inbox_response(req3, catchup_items.clone(), 3));
        assert!(
            !upd_catchup
                .effects
                .iter()
                .any(|e| matches!(e, UiEffect::NotifyUser { .. })),
            "reconnect inbox.list catchup must seed quietly with zero NotifyUser burst"
        );

        // After reconnect catchup, another normal inbox.list with a new item resumes notifying.
        let req4 = issue_inbox_list(&mut model);
        let mut after_reconnect_items = catchup_items;
        after_reconnect_items.push(make_inbox_item(
            "card-after-reconnect",
            "Fresh After Reconnect",
            None,
        ));
        let upd_after = model.apply_wire(make_inbox_response(req4, after_reconnect_items, 4));
        assert!(upd_after.effects.iter().any(|e| matches!(
            e,
            UiEffect::NotifyUser { id, .. } if id == "card-after-reconnect"
        )));

        // --- Part B: Fresh UiModel receiving a live CardUpserted BEFORE any inbox.list ---
        // 4. First live CardUpserted on a fresh UiModel MUST STILL emit NotifyUser immediately!
        let mut fresh_model = UiModel::new(SurfaceCapabilities::web(), 2_000);
        fresh_model.state_mut().projects = vec![make_standard_atlas_project()];
        let first_live = Card {
            card_id: "card-first-live".to_owned(),
            swarm_id: SwarmId::from(""),
            scope_id: Some(ScopeId::from("project:atlas")),
            seq: 1,
            from: "maker-1".to_owned(),
            delegated_by: None,
            to: vec!["@user".to_owned()],
            parent_card_id: None,
            thread_id: None,
            title: Some("Immediate Live Question".to_owned()),
            kind: CardKind::Question {
                prompt: "Need answer now".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            state: CardLifecycleState::Open,
            created_at_ms: 2_010,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        };
        let upd_fresh_live =
            fresh_model.apply_wire(make_card_event(1, "project:atlas", first_live));
        assert!(
            upd_fresh_live.effects.iter().any(|e| matches!(
                e,
                UiEffect::NotifyUser { id, title, body, urgent }
                if id == "card-first-live"
                    && title == "Immediate Live Question"
                    && body == "Need answer now"
                    && *urgent
            )),
            "live CardUpserted before any inbox.list must still emit NotifyUser immediately"
        );
    }
}
