//! Thin `ratatui` RPC client for solo transcript, `/tree`, and Swarm view (ADR 0010).

use epsilon_proto::SessionState;

/// Connection target displayed in the TUI status bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionTarget {
    Local,
    Ssh(String),
}

/// Minimal TUI view-model stub holding zero authoritative session state (ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiApp {
    pub target: ConnectionTarget,
    pub session_state: SessionState,
    pub reconnecting: bool,
}

impl TuiApp {
    pub fn new(target: ConnectionTarget) -> Self {
        Self {
            target,
            session_state: SessionState::Idle,
            reconnecting: false,
        }
    }
}
