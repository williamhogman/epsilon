//! Wire and domain types for agent liveness classification, subprocess watchdog
//! forensics, and the 8-stage stuck-recovery playbook (Proposed ADR 0026).
//!
//! Thin Epsilon adapter binding `proc-liveness` generic telemetry/liveness DTOs to
//! [`SessionId`], [`TaskId`], [`PeerId`], and [`ProjectSlug`]. All types remain
//! pure, deterministic (`BTreeMap` only, `PR-01`), and `PR-02` backward-compatible.

use crate::bus::PeerId;
use crate::project::ProjectSlug;
use crate::session::SessionId;
use crate::task::TaskId;

pub use proc_liveness::{
    AgentStatusBadge, BadgeTone, DescendantForensicRow, EnforcementMode, EscalationLevel,
    ExplicitWaitHint, FaultClass, FaultEnforcementTrack, ForensicCaptureStatus, GraceSnooze,
    LivenessConfidence, LivenessTier, ProcessWorktreeHold, Sampled, SignalCompleteness,
    StuckRecoveryStage, SubprocessStuckCause, SubprocessStuckReport, UnavailableReason,
    WatchdogMode, WorktreeHoldKind, WorktreeLivenessCheck,
};

/// Pre-interrupt immutable forensic bundle bound to Epsilon identity keys (`INV-S1`).
pub type ForensicBundle = proc_liveness::ForensicBundle<SessionId, PeerId, ProjectSlug>;

/// Outcome of evicting a stuck/active subprocess during `daemon.drain` (`#6 §6.1`).
pub type DrainEvictOutcome =
    proc_liveness::DrainEvictOutcome<SessionId, TaskId, PeerId, ProjectSlug>;

/// Compact live health snapshot for an Epsilon agent session, projected identically across
/// TUI, WebUI, and iOS surfaces.
pub type AgentHealthSnapshot = proc_liveness::AgentHealthSnapshot<SessionId, TaskId>;
