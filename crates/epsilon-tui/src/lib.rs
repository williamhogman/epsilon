//! Thin `ratatui` RPC client for solo transcript, `/tree`, Swarm view, and `/sessions`
//! (ADR 0005, ADR 0010, PR-05, PR-10).
//!
//! This crate holds zero authoritative session state: every view is derived deterministically
//! from daemon RPC snapshots and sequenced [`epsilon_proto::EventEnvelope`] streams.

pub mod render;
pub mod runner;
pub mod state;
pub mod transport;

pub use render::render;
pub use runner::{
    InputThreadGuard, RunnerError, TerminalGuard, dispatch_action, run_tui, run_tui_loop,
};
pub use state::{
    ActiveView, AppState, AssistantTurnItem, BashBlockItem, ComposerState,
    DEFAULT_SNOOZE_DURATION_MS, DiscoveredModel, ImageMarkerItem, InboxOverlayState,
    PromptTemplate, RemoteInboxNodeStatus, SessionSnapshot, SessionSummary, SessionsOverlayState,
    SwarmBoardTab, SwarmOverlayState, SwarmSnapshot, SwarmTreeRow, ThoughtBlock, TranscriptItem,
    TreeOverlayState, TreeRow, TuiAction, TuiSnapshot, parse_thinking_level, parse_tool_toggle,
    project_legacy_inbox_snapshot,
};
pub use transport::{
    BoxFuture, ChannelTransport, ChannelTransportHandle, ConnectionStatus, ConnectionTarget,
    PendingRpcCall, RpcCallRx, RpcCallTx, TransportError, TransportEvent, TransportEventRx,
    TransportEventTx, TuiTransport,
};
