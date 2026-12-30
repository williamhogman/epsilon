//! Thin `ratatui` RPC client for solo transcript, `/tree`, Swarm view, and `/sessions`
//! (ADR 0005, ADR 0010, PR-05, PR-10).
//!
//! This crate holds zero authoritative session state: every view is derived deterministically
//! from daemon RPC snapshots and sequenced [`epsilon_proto::EventEnvelope`] streams.

pub mod iui_render;
pub mod onboarding_render;
pub mod render;
pub mod runner;
pub mod state;
pub mod transport;

pub use epsilon_ui_model::{
    ArtifactFormatKind, AssistantTurnView, BashBlockView, ImageMarkerView, RpcAccessClass,
    SidebarFilterMode, SurfaceCapabilities, TargetNode, ThoughtBlockState, UiEffect, UiIntent,
    UiModel, UiWireInput, WebTranscriptItem, WritabilityCheck, detect_preview_kind,
    validate_artifact_rel_path,
};
pub use render::{render, sanitize_tui_text};
pub use runner::{
    InputThreadGuard, RunnerError, TerminalGuard, build_external_artifact_command, dispatch_action,
    run_suspended_external_command, run_tui, run_tui_loop, write_read_only_cache_file,
};
pub use state::{
    ActiveView, AgentTreeNavRow, AppState, ArtifactsOverlay, ArtifactsOverlayState, ComposerState,
    DEFAULT_SNOOZE_DURATION_MS, DiscoveredModel, ExternalArtifactTool, InboxOverlayState,
    IuiFocusState, OnboardingFocusField, OnboardingOverlayState, OnboardingProviderChoice,
    OnboardingSection, ProjectTreeNavRow, PromptTemplate, RemoteInboxNodeStatus, SessionSnapshot,
    SessionSummary, SessionsNavigatorMode, SessionsOverlayState, SwarmBoardTab, SwarmOverlayState,
    SwarmSnapshot, SwarmTreeRow, TreeOverlayState, TreeRow, TuiAction, TuiArtifactItem,
    TuiSnapshot, extract_epsilon_uris, parse_thinking_level, parse_tool_toggle,
};
pub use transport::{
    BoxFuture, ChannelTransport, ChannelTransportHandle, ConnectionStatus, ConnectionTarget,
    PendingRpcCall, RpcCallRx, RpcCallTx, TransportError, TransportEvent, TransportEventRx,
    TransportEventTx, TuiTransport,
};
