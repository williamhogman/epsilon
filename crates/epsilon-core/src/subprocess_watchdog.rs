//! Pure deterministic subprocess watchdog state machine, wrapper-heartbeat output
//! filter, and structured `SubprocessStuckReport` formatter (Proposed ADR 0026).
//!
//! Thin backwards-compatible adapter binding `proc_liveness::watchdog` to Epsilon identity keys.

use epsilon_proto::{PeerId, ProjectSlug, SessionId, TaskId};

pub use proc_liveness::watchdog::{
    OutputActivityTracker, SubprocessWatchdogConfig, WatchdogState, format_compact_duration_ms,
    format_subprocess_stuck_report, is_pure_cr_spinner_line, is_wrapper_heartbeat_line,
    parse_nextest_slow_heartbeat,
};

/// Typed side-effect commands emitted by [`SubprocessWatchdogFsm`] for the daemon/sim driver.
pub type WatchdogAction = proc_liveness::watchdog::WatchdogAction<SessionId, TaskId>;

/// Pure deterministic watchdog FSM supervising a single foreground or background `bash` tree.
pub type SubprocessWatchdogFsm =
    proc_liveness::watchdog::SubprocessWatchdogFsm<SessionId, TaskId, PeerId, ProjectSlug>;
