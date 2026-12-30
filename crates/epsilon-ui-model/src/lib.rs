//! Unified pure-Rust logical UI state machine shared by Web (WASM), macOS (SwiftUI),
//! iOS (SwiftUI), and TUI (`ratatui`) (`[D4]`, ADR 0011, ADR 0025).
//!
//! Strictly positioned at Layer 5 Pure ViewModel:
//! - `#![forbid(unsafe_code)]`
//! - ADR 0011 compile-time determinism lints (`clippy.toml` banning `HashMap`, `HashSet`,
//!   wall clocks, and ambient RNG)
//! - Dependencies strictly `epsilon-proto`, `epsilon-iui`, `serde`, and `serde_json` (zero I/O,
//!   zero async, zero DOM/HTML/SwiftUI/ratatui, zero secret crypto material).

#![forbid(unsafe_code)]

pub mod artifact_state;
pub mod calm_mode;
pub mod capabilities;
pub mod commands;
pub mod diagnostics;
pub mod iui;
pub mod markdown_split;
pub mod model;
pub mod onboarding;
pub mod remote_stream;
pub mod sanitize;
pub mod state;
pub mod transport;
pub mod voice;

pub use artifact_state::{
    ArtifactBoardFilter, ArtifactDrawerState, ArtifactFormatKind, ArtifactPreviewMode,
    ArtifactSource, ArtifactTabItem, FilePreviewContent, MAX_DRAWER_TABS, MAX_IMAGE_PREVIEW_BYTES,
    MAX_TEXT_PREVIEW_BYTES, TurnArtifactItem, WebArtifactFileSummary, detect_preview_kind,
    validate_artifact_rel_path,
};
pub use calm_mode::{
    ActivityPillView, ActivitySummary, DelegationHandoffPill, DelegationPillStatus, UserPromptKind,
    build_turn_artifact_map, classify_user_message, classify_user_prompt,
    extract_delegation_pill_from_bash, extract_delegation_pill_from_notice,
    format_delegation_chain_display, has_trace_items, is_internal_wakeup_prompt, item_entry_id,
    push_dedup_delegation_pill,
};
pub use capabilities::{CompactTab, LayoutMode, SurfaceCapabilities, SurfaceKind};
pub use commands::{
    PALETTE_MAX_ITEMS, PaletteAction, PaletteItem, ParsedSlashCommand, SLASH_COMMANDS,
    SlashCommandSpec, SpawnSlashArgs, build_palette_items, filter_slash_commands,
    is_reflection_session, parse_slash_command, parse_thinking_level, parse_toggle_arg,
};
pub use diagnostics::{
    JoinedPeer, JoinedPeerSummary, budget_bar_bucket, collect_joined_peers,
    extract_projection_actions, extract_projection_choices, find_peer_record, join_node_and_peer,
    resolve_local_node_label,
};
pub use iui::{
    IuiBlockView, IuiManager, IuiTextSegment, IuiView, MAX_IUI_INSTANCES, split_iui_segments,
};
pub use markdown_split::{MAX_RICH_TAIL_BYTES, MarkdownSplit, StreamingMarkdownSplitter};
pub use model::{
    AgentTreeNodeView, AgentTreeSidebarView, AgentsRosterView, BoardView, CanonicalRoute,
    ComposerView, ConversationHeaderView, DiagnosticsView, DirtySections, FileDrawerView,
    InboxView, InspectorView, ModalView, PaletteItemView, PaletteView, ShellChromeView,
    SidebarProjectGroup, SidebarSwarmNode, SidebarTreeView, SlashCommandItemView, SlashMenuView,
    StreamingTailView, ToastItem, ToastsView, TranscriptSnapshot, TranscriptView, UiEffect,
    UiHotPatch, UiHotPatchKind, UiIntent, UiModel, UiRoute, UiUpdate, UiWireInput,
    find_swarm_member, sort_inbox_snapshot,
};
pub use onboarding::{
    DaemonOfflineRecoveryView, EmptyStateKind, EmptyStateView, ONBOARDING_TOTAL_STEPS,
    OnboardingReadinessView, OnboardingStage, OnboardingState, OnboardingStepStatus,
    OnboardingStepView, OnboardingView, PairingV3View, StarterAction, derive_onboarding_view,
    has_paired_device, is_surface_healthy,
};
pub use remote_stream::{
    PeerStreamPhase, PeerSubscriptionKey, PeerSubscriptionRecord, ReadOnlyReason, RpcAccessClass,
    TargetNode, WritabilityCheck,
};
pub use sanitize::{
    MAX_INLINE_IMAGE_BASE64_BYTES, allowlisted_raster_mime, build_safe_image_data_uri,
    civil_from_days, format_duration_ms, format_timestamp_ms, is_bidi_control, is_raw_hex_id,
    is_safe_href, sanitize_human_label, sanitize_inline_image_base64,
};
pub use state::{
    ALL_THINKING_LEVELS, AnswerDeliveryInfo, AssistantTurnView, BashBlockView, BoardMessageView,
    BudgetSummarySnapshot, CosTriageNote, DEFAULT_MODEL_NAME, DIRTY_AGENTS_ROSTER, DIRTY_ALL,
    DIRTY_ALL_SECTIONS, DIRTY_COMPOSER, DIRTY_DIAGNOSTICS, DIRTY_FILE_DRAWER, DIRTY_HEADER,
    DIRTY_INBOX, DIRTY_INSPECTOR, DIRTY_IUI, DIRTY_MODAL, DIRTY_NONE, DIRTY_ONBOARDING,
    DIRTY_PALETTE_LIST, DIRTY_SHELL, DIRTY_SIDEBAR, DIRTY_SLASH_MENU, DIRTY_STREAM_TAIL,
    DIRTY_TOASTS, DIRTY_TRANSCRIPT, DIRTY_VOICE_BAR, DIRTY_WORKSPACE, DaemonInfoSnapshot,
    DaemonProvidersSnapshot, DiagnosticErrorEntry, DivergentBranchNotice, FALLBACK_MODELS,
    ImageMarkerView, InboundPolicySnapshot, InboxFilterCounts, MAX_DIAGNOSTIC_ERRORS,
    MeshStatusSnapshot, ProjectBoundaryResolution, ProviderReadinessSnapshot, PwaPendingUpdate,
    PwaReleaseVerification, QueuedPromptChip, REDACTED_NOTIFICATION_BODY,
    REDACTED_NOTIFICATION_TITLE, RelayFailoverState, RemoteInboxNodeStatus, RemoteSessionContext,
    RendezvousPairingView, SwarmKey, SwarmTreeRow, ThoughtBlockState, TreeNodeRow, UiTrustMode,
    WebCardChoice, WebCardKind, WebCardStatus, WebCardView, WebSessionSummary, WebSwarmSummary,
    WebTranscriptItem, WebUiState, extract_answer_delivery, extract_cos_triage, extract_mentions,
    finalize_visible_tree_topology, is_quiet_handoff_item, is_sealed_hint_metadata,
    is_session_active, match_session_to_project, model_badges, notification_dedup_key,
    opaque_redacted_notification_id, thinking_level_label, truncate_single_line,
};
pub use transport::{
    ActiveModal, AgentTab, ConnectionStatus, EnvelopeCodec, InboxFilter, InspectorTab,
    PlaintextJsonCodec, ProjectTab, QueueTransport, SidebarFilterMode, SpawnAgentModalState,
    SwarmTab, ThemeMode, TransportError, TransportKind, UiEvent, WebAction, WebTransport, WebView,
};
pub use voice::{
    VoiceBarState, VoiceBarView, VoiceEffect, VoiceHostEvent, VoiceSessionPhase, VoiceTarget,
};
