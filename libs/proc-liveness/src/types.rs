//! Wire and domain types for agent liveness classification, subprocess watchdog
//! forensics, and the 8-stage stuck-recovery playbook (Proposed ADR 0026).
//!
//! All types are pure, deterministic (`BTreeMap` only, `PR-01`), and `PR-02`
//! backward-compatible.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Pure deterministic error type returned by `proc-liveness` operations and traits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LivenessError {
    Process(String),
    Io(String),
}

impl fmt::Display for LivenessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process(msg) => f.write_str(msg),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for LivenessError {}

impl From<std::io::Error> for LivenessError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Stable process identity anchor preventing PID-reuse mistakes (`[D4]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// Kernel start-time token (Linux `/proc/<pid>/stat` field 22; macOS `(tvsec, tvusec)` hash).
    pub start_token: u64,
}

/// Verified descendant signal target ordered deepest-leaf-first for graduated teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SignalTarget {
    pub identity: ProcessIdentity,
    pub pgid: i32,
    pub depth: u32,
}

/// Outcome of a verified `SIGTERM` or `SIGKILL` tree signaling pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalDeliveryOutcome {
    #[serde(default)]
    pub signaled_pids: Vec<u32>,
    /// PIDs skipped because kernel `start_token` changed (PID reuse prevented!).
    #[serde(default)]
    pub skipped_reused_pids: Vec<u32>,
    #[serde(default)]
    pub surviving_pids: Vec<u32>,
    /// Subset of `surviving_pids` stuck in uninterruptible kernel sleep (`STAT D`, **F1-H6**).
    #[serde(default)]
    pub d_state_survivor_pids: Vec<u32>,
}

/// Outcome of Level-4 post-kill stdout/stderr pipe-leak check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeLeakCheckOutcome {
    pub drained_cleanly: bool,
    #[serde(default)]
    pub leaked_pipe_pids: Vec<u32>,
}

const fn default_true() -> bool {
    true
}

fn default_none<T>() -> Option<T> {
    None
}

/// Six-tier live health classification for an in-flight agent or subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivenessTier {
    /// Normal active progress (meaningful output, CPU, disk I/O, or child churn).
    Active,
    /// Quiet stdout/stderr, but OS telemetry confirms active CPU/I/O/child progress.
    SlowActive,
    /// Process tree is experiencing resource pressure (`STAT D`, PSI, swap, CFS throttle).
    ResourceStarved,
    /// Process tree is legitimately waiting on an external peer, daemon, lock, debugger,
    /// or explicit harness/operator wait hint.
    WaitingExternal,
    /// Sustained quiescence observed; awaiting confirmation or capped by degraded visibility.
    SuspectedQuiescent,
    /// All safety interlocks satisfied: process or turn is mechanically confirmed wedged.
    ConfirmedWedged,
}

/// Confidence attached to a [`LivenessTier`] verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivenessConfidence {
    Low,
    Medium,
    High,
}

/// Completeness of OS-level observability for a sampled process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalCompleteness {
    /// Full telemetry parity (e.g., Linux `/proc` + cgroup v2 + `wchan` + `/proc/locks`).
    Full,
    /// Partial parity (e.g., macOS `libproc` lacking symbolic `wchan` or `/proc/locks`).
    Partial,
    /// Critical observability blocked (`EACCES`/`EPERM`, `hidepid`, or truncated walk).
    Opaque,
}

/// Reason a permission- or platform-sensitive OS telemetry signal could not be sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    Eacces,
    Eperm,
    UnsupportedOs,
    KernelHidden,
    StatDSkipped,
    Truncated,
    NotFound,
}

/// Two-track enforcement split shared between liveness classification and calibration
/// (`#11 §1`, `#6 §2.1`, Proposed Rev-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultEnforcementTrack {
    /// Track A: Deterministic physical faults (`StoppedProcess`, verified foreground
    /// `StdinBlocked`, verified `DeadPipeRead`, explicit `max_wall_ms` policy ceiling).
    DeterministicPhysical,
    /// Track B: Statistical quiescence heuristics (`DeadlockFutex`, `NextestWrapperStall`,
    /// `ZeroSocketPoll`) gated by calibration + holdout + auto-demotion breaker.
    StatisticalHeuristic,
}

/// Canonical 5-state enforcement mode (`#11 §1`, Proposed Rev-2).
///
/// Defaults strictly to [`EnforcementMode::Observe`] — zero auto-kills until explicitly armed.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// Counterfactual silent observer (zero user-facing alerts, zero auto-kills).
    ShadowSilent,
    /// Observe, classify, emit health events, and capture forensics with zero auto-kills.
    #[default]
    Observe,
    /// Canary enforcement on an explicitly opted-in subset.
    CanaryEnforce,
    /// Full enforcement after calibration interlocks pass.
    Enforce,
    /// Automatically demoted from `CanaryEnforce`/`Enforce` back to observe-only by the
    /// continuous error-budget breaker; requires explicit manual `watchdog.rearm`.
    DemotedObserve,
}

impl EnforcementMode {
    /// True iff this mode is armed to execute destructive Stage-5 kills.
    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::CanaryEnforce | Self::Enforce)
    }
}

impl From<WatchdogMode> for EnforcementMode {
    fn from(mode: WatchdogMode) -> Self {
        match mode {
            WatchdogMode::Observe => Self::Observe,
            WatchdogMode::Enforce => Self::Enforce,
        }
    }
}

/// Explicit harness or operator wait hint that suppresses deadlock confirmation (Rule 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplicitWaitHint {
    SwarmYieldWait,
    InboxCardBlocked,
    GraceSnoozeActive,
}

/// Fail-safe wrapper around any permission-sensitive OS signal (`[D4]`).
///
/// `Unavailable` MUST NEVER be coerced to `0` so degraded observability cannot
/// trigger false-positive deadlock kills.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Sampled<T> {
    Available(T),
    Unavailable(UnavailableReason),
}

impl<T> Sampled<T> {
    /// Return a reference to the sampled value when available.
    pub fn as_available(&self) -> Option<&T> {
        match self {
            Self::Available(v) => Some(v),
            Self::Unavailable(_) => None,
        }
    }

    /// True if the signal could not be sampled.
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }

    /// True if sampling failed due to OS permissions (`EACCES` or `EPERM`).
    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(UnavailableReason::Eacces | UnavailableReason::Eperm)
        )
    }
}

/// Rollout mode for liveness and stuck-recovery watchdogs.
///
/// Defaults strictly to [`WatchdogMode::Observe`] until empirical calibration
/// demonstrates 0.00% false positives on healthy corpora.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogMode {
    /// Observe, classify, emit health events, and capture forensics with zero auto-kills.
    #[default]
    Observe,
    /// Armed to execute graduated interrupt and recovery actions after interlocks pass.
    Enforce,
}

/// Canonical operational fault classes aligned across Proposed ADR 0025 and ADR 0026.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    ProviderStreamStalled,
    ProviderStreamDropped,
    ProviderPersistentPollTimeout,
    SessionModelLoop,
    ToolOomKilled,
    ToolSpawnE2Big,
    ToolSubprocessWedged,
    ToolStdinBlocked,
    ToolUnkillableDState,
    ToolResourceStarved,
    ToolWallCeilingExceeded,
    SwarmWaitDeadlock,
    SwarmCoordinatorStalled,
    DaemonLockOrIpcStuck,
    RuntimeDaemonCrash,
    RuntimeDrainInterrupted,
    MeshPeerUnreachable,
}

impl FaultClass {
    /// Whether this fault class is eligible for bounded Stage-7 contextual retry.
    ///
    /// Per red-team patch **F1-H6**, [`FaultClass::ToolUnkillableDState`] is strictly
    /// non-retryable so uninterruptible kernel-sleep orphans are never multiplied by retries.
    pub fn is_retryable(&self) -> bool {
        !matches!(
            self,
            Self::ToolUnkillableDState
                | Self::ToolSpawnE2Big
                | Self::ToolResourceStarved
                | Self::SessionModelLoop
                | Self::SwarmWaitDeadlock
        )
    }

    /// Short canonical snake_case tag for compact UI badges and reports.
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::ProviderStreamStalled => "stream_stalled",
            Self::ProviderStreamDropped => "stream_dropped",
            Self::ProviderPersistentPollTimeout => "poll_timeout",
            Self::SessionModelLoop => "model_loop",
            Self::ToolOomKilled => "oom_killed",
            Self::ToolSpawnE2Big => "spawn_e2big",
            Self::ToolSubprocessWedged => "subproc_wedged",
            Self::ToolStdinBlocked => "stdin_blocked",
            Self::ToolUnkillableDState => "unkillable_d_state",
            Self::ToolResourceStarved => "resource_starved",
            Self::ToolWallCeilingExceeded => "wall_ceiling",
            Self::SwarmWaitDeadlock => "swarm_deadlock",
            Self::SwarmCoordinatorStalled => "coord_stalled",
            Self::DaemonLockOrIpcStuck => "daemon_lock_stuck",
            Self::RuntimeDaemonCrash => "daemon_crash",
            Self::RuntimeDrainInterrupted => "drain_interrupted",
            Self::MeshPeerUnreachable => "peer_unreachable",
        }
    }
}

/// Persistence outcome for a Stage-3 pre-interrupt forensic capture (**F1-C5**).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ForensicCaptureStatus {
    /// Bundle was written and durably fsynced to disk (`0600` + `O_NOFOLLOW`).
    Committed,
    /// On-disk persistence failed (e.g., `ENOSPC` or capture timeout); an in-memory
    /// summary was retained so Stage-5 interrupt is NOT deadlocked by a disk-filling process.
    Degraded { reason: String },
}

/// One process row in a captured DFS forensic forest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescendantForensicRow {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: i32,
    /// Kernel start-time identity token guarding against PID reuse.
    pub start_time_ticks: u64,
    pub state: String,
    pub elapsed_ms: u64,
    pub cpu_delta_us: u64,
    pub disk_io_delta_bytes: u64,
    pub rss_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wchan: Option<String>,
    pub cmdline_redacted: String,
    #[serde(default)]
    pub is_leaf: bool,
    #[serde(default)]
    pub holds_stdio_pipe: bool,
}

/// Pre-interrupt immutable forensic bundle captured before Stage-5 mutation (`INV-S1`).
///
/// Field order and `BTreeMap` usage make `serde_json::to_vec` canonical for `forensics_sha256`
/// (`#11 §1.4`, `F4-H1`). Identity fields use `#[serde(default)]` for `PR-02` compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundle<SessionKey = String, PeerKey = String, ProjectKey = String> {
    pub bundle_id: String,
    pub session_id: SessionKey,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub target_peer_id: Option<PeerKey>,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectKey>,
    #[serde(default)]
    pub incident_epoch: u64,
    pub captured_at_ms: u64,
    pub status: ForensicCaptureStatus,
    pub fault_class: FaultClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement_track: Option<FaultEnforcementTrack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
    pub summary: String,
    #[serde(default)]
    pub process_tree: Vec<DescendantForensicRow>,
    #[serde(default)]
    pub deduplicated_tail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_holder_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_tracking_mode: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_notes: BTreeMap<String, String>,
}

/// Root-cause taxonomy for subprocess stuck detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubprocessStuckCause {
    DeadlockFutex,
    StdinBlocked,
    DeadPipeRead,
    LockContention,
    PipeLeak,
    ResourceStarved,
    NextestWrapperStall,
    UnkillableDState,
    StoppedProcess,
    WallClockCeiling,
    TimerSleep,
    UnknownQuiescent,
}

impl SubprocessStuckCause {
    /// Map subprocess root cause to the canonical [`FaultClass`].
    pub fn to_fault_class(&self) -> FaultClass {
        match self {
            Self::StdinBlocked => FaultClass::ToolStdinBlocked,
            Self::ResourceStarved => FaultClass::ToolResourceStarved,
            Self::UnkillableDState => FaultClass::ToolUnkillableDState,
            Self::WallClockCeiling => FaultClass::ToolWallCeilingExceeded,
            Self::DeadlockFutex
            | Self::DeadPipeRead
            | Self::LockContention
            | Self::PipeLeak
            | Self::NextestWrapperStall
            | Self::StoppedProcess
            | Self::TimerSleep
            | Self::UnknownQuiescent => FaultClass::ToolSubprocessWedged,
        }
    }

    /// Map subprocess root cause to its canonical [`FaultEnforcementTrack`] (`#6 §2.1`).
    pub const fn enforcement_track(&self) -> FaultEnforcementTrack {
        match self {
            Self::StoppedProcess
            | Self::StdinBlocked
            | Self::DeadPipeRead
            | Self::WallClockCeiling
            | Self::PipeLeak
            | Self::UnkillableDState => FaultEnforcementTrack::DeterministicPhysical,
            Self::DeadlockFutex
            | Self::LockContention
            | Self::ResourceStarved
            | Self::NextestWrapperStall
            | Self::TimerSleep
            | Self::UnknownQuiescent => FaultEnforcementTrack::StatisticalHeuristic,
        }
    }

    /// Short snake_case tag for formatted tool results.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DeadlockFutex => "deadlock_futex",
            Self::StdinBlocked => "stdin_blocked",
            Self::DeadPipeRead => "dead_pipe_read",
            Self::LockContention => "lock_contention",
            Self::PipeLeak => "pipe_leak",
            Self::ResourceStarved => "resource_starved",
            Self::NextestWrapperStall => "nextest_wrapper_stall",
            Self::UnkillableDState => "unkillable_d_state",
            Self::StoppedProcess => "stopped_process",
            Self::WallClockCeiling => "wall_clock_ceiling",
            Self::TimerSleep => "timer_sleep",
            Self::UnknownQuiescent => "unknown_quiescent",
        }
    }
}

/// Five-level graduated interrupt ladder reached by `SubprocessWatchdogFsm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationLevel {
    Observe,
    SoftWarn,
    SigTerm,
    SigKill,
    PipeLeakCheck,
}

impl EscalationLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::SoftWarn => "soft_warn",
            Self::SigTerm => "sigterm",
            Self::SigKill => "sigkill",
            Self::PipeLeakCheck => "pipe_leak_check",
        }
    }
}

/// Structured report attached to an interrupted or wedged `bash` tool result / task notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubprocessStuckReport {
    pub cause: SubprocessStuckCause,
    pub quiescent_ms: u64,
    pub total_elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_hung_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_hung_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_wchan: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_holder_summary: Option<String>,
    pub escalation_reached: EscalationLevel,
    #[serde(default)]
    pub surviving_pids: Vec<u32>,
    #[serde(default)]
    pub leaked_pipe_pids: Vec<u32>,
    pub forensic_bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensic_bundle_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensic_bundle_sha256: Option<String>,
    pub forensic_status: ForensicCaptureStatus,
    #[serde(default)]
    pub deduplicated_tail: String,
    pub suggested_next_step: String,
    pub worktree_preserved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement_track: Option<FaultEnforcementTrack>,
    #[serde(default = "default_true")]
    pub retryable: bool,
}

/// Reason a live process is holding a worktree directory open (`#11 §1.2`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorktreeHoldKind {
    DaemonTask { task_id: String },
    CgroupMember,
    Cwd,
    OpenFd,
}

/// Single live process holding a worktree path (`#11 §1.2`, `#6 §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessWorktreeHold {
    pub pid: u32,
    pub start_token: u64,
    pub comm: String,
    pub hold_kind: WorktreeHoldKind,
    pub matched_path: String,
}

/// Result of a fail-closed worktree liveness pre-check before disk restore (`#11 §1.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WorktreeLivenessCheck {
    /// Proven zero own-UID processes or tracked tasks hold `cwd`/FDs under `worktree_root`.
    Clear,
    /// At least one live process or daemon task is using `worktree_root`.
    InUse { holders: Vec<ProcessWorktreeHold> },
    /// Fail-closed: inspection hit `EACCES`/`EPERM`/`Truncated` on one or more own-UID PIDs.
    Indeterminate {
        opaque_pids: Vec<u32>,
        reason: String,
    },
}

/// Outcome of evicting a stuck/active subprocess during `daemon.drain` (`#6 §6.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainEvictOutcome<
    SessionKey = String,
    TaskKey = String,
    PeerKey = String,
    ProjectKey = String,
> {
    pub session_id: SessionKey,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskKey>,
    pub evicted: bool,
    pub teardown_outcome: String,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub forensic: Option<ForensicBundle<SessionKey, PeerKey, ProjectKey>>,
    #[serde(default)]
    pub d_state_survivor_pids: Vec<u32>,
}

/// The 8 canonical stages of the unified graduated stuck-recovery playbook (`#12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StuckRecoveryStage {
    /// Stage 1: raw anomaly observed (zero mutation).
    Observe,
    /// Stage 2: liveness tier, fault class, and confidence determined.
    Classify,
    /// Stage 3: immutable pre-mutation forensic bundle captured.
    ForensicCapture,
    /// Stage 4: non-destructive soft nudge / confirmation window.
    SoftNudge,
    /// Stage 5: graduated interrupt / unstick action.
    Interrupt,
    /// Stage 6: `[D35]`/`PR-09` dirty-worktree salvage verification.
    Salvage,
    /// Stage 7: bounded contextual retry with injected forensic summary.
    ContextualRetry,
    /// Stage 8: 1-hop bubble escalation or forced `daemon.drain` eviction.
    BubbleEscalate,
    /// Recovery concluded cleanly (agent resumed or handoff settled).
    Resolved,
}

impl StuckRecoveryStage {
    /// Canonical stage ordinal (`1..=8`, or `0` for [`Self::Resolved`]).
    pub fn stage_number(&self) -> u8 {
        match self {
            Self::Observe => 1,
            Self::Classify => 2,
            Self::ForensicCapture => 3,
            Self::SoftNudge => 4,
            Self::Interrupt => 5,
            Self::Salvage => 6,
            Self::ContextualRetry => 7,
            Self::BubbleEscalate => 8,
            Self::Resolved => 0,
        }
    }
}

/// Operator grace-snooze state attached to an active session/tool call (`INV-S4`).
///
/// Strictly separate from Attention Inbox `CardTriage` snoozing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraceSnooze {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snooze_until_ms: Option<u64>,
    #[serde(default)]
    pub until_tool_exit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GraceSnooze {
    /// True if grace snooze suppresses automatic Stages 4–5 escalation at `now_ms`.
    pub fn is_active(&self, now_ms: u64) -> bool {
        self.until_tool_exit || self.snooze_until_ms.is_some_and(|until| now_ms < until)
    }

    /// Remaining snooze duration in milliseconds when bounded by `snooze_until_ms`.
    pub fn remaining_ms(&self, now_ms: u64) -> Option<u64> {
        self.snooze_until_ms
            .filter(|until| now_ms < *until)
            .map(|until| until.saturating_sub(now_ms))
    }
}

/// Compact live health snapshot for an agent session, projected identically across
/// TUI, WebUI, and iOS surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHealthSnapshot<SessionKey = String, TaskKey = String> {
    pub session_id: SessionKey,
    pub tier: LivenessTier,
    pub confidence: LivenessConfidence,
    pub completeness: SignalCompleteness,
    pub updated_at_ms: u64,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub quiescent_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_proc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wchan: Option<String>,
    /// CPU utilization in tenths of a percent (`3800` == `380.0%`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pct_x10: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_io_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_or_block_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_class: Option<FaultClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_snooze: Option<GraceSnooze>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_forensic_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_stage: Option<StuckRecoveryStage>,
    #[serde(default)]
    pub is_blocked_human_or_cap: bool,
    #[serde(default)]
    pub is_idle_or_stopped: bool,
    #[serde(default)]
    pub is_faulted: bool,
    #[serde(default)]
    pub salvaged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_or_phase: Option<String>,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement_track: Option<FaultEnforcementTrack>,
}

/// Canonical 9-state surface visual tone shared across TUI, WebUI, and iOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeTone {
    Working,
    SlowActive,
    Starved,
    Waiting,
    Blocked,
    GraceSnoozed,
    Suspected,
    Stuck,
    IdleOrStopped,
}

/// Pure status badge projection rendered identically across all surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatusBadge {
    pub tone: BadgeTone,
    pub dot: String,
    pub css_class: String,
    pub label: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_mode_defaults_to_observe() {
        assert_eq!(WatchdogMode::default(), WatchdogMode::Observe);
        assert_eq!(EnforcementMode::default(), EnforcementMode::Observe);
        assert!(!EnforcementMode::Observe.is_enforcing());
        assert!(!EnforcementMode::ShadowSilent.is_enforcing());
        assert!(!EnforcementMode::DemotedObserve.is_enforcing());
        assert!(EnforcementMode::CanaryEnforce.is_enforcing());
        assert!(EnforcementMode::Enforce.is_enforcing());
    }

    #[test]
    fn track_a_and_track_b_classification_and_wall_ceiling_fault_class() {
        assert_eq!(
            SubprocessStuckCause::WallClockCeiling.to_fault_class(),
            FaultClass::ToolWallCeilingExceeded
        );
        assert_eq!(
            SubprocessStuckCause::StoppedProcess.enforcement_track(),
            FaultEnforcementTrack::DeterministicPhysical
        );
        assert_eq!(
            SubprocessStuckCause::StdinBlocked.enforcement_track(),
            FaultEnforcementTrack::DeterministicPhysical
        );
        assert_eq!(
            SubprocessStuckCause::DeadPipeRead.enforcement_track(),
            FaultEnforcementTrack::DeterministicPhysical
        );
        assert_eq!(
            SubprocessStuckCause::WallClockCeiling.enforcement_track(),
            FaultEnforcementTrack::DeterministicPhysical
        );
        assert_eq!(
            SubprocessStuckCause::DeadlockFutex.enforcement_track(),
            FaultEnforcementTrack::StatisticalHeuristic
        );
        assert!(FaultClass::ToolWallCeilingExceeded.is_retryable());
    }

    #[test]
    fn f1_h6_unkillable_d_state_is_strictly_non_retryable() {
        assert!(!FaultClass::ToolUnkillableDState.is_retryable());
        assert!(FaultClass::ToolSubprocessWedged.is_retryable());
        assert!(FaultClass::ToolStdinBlocked.is_retryable());
        assert!(FaultClass::ProviderStreamStalled.is_retryable());
    }

    #[test]
    fn sampled_unavailable_never_coerces_to_zero() {
        let u: Sampled<u64> = Sampled::Unavailable(UnavailableReason::Eacces);
        assert!(u.is_unavailable());
        assert!(u.is_permission_denied());
        assert_eq!(u.as_available(), None);
        let roundtrip: Sampled<u64> =
            serde_json::from_str(&serde_json::to_string(&u).unwrap()).unwrap();
        assert_eq!(roundtrip, u);
    }

    #[test]
    fn forensic_capture_status_degraded_roundtrips() {
        let degraded = ForensicCaptureStatus::Degraded {
            reason: "ENOSPC".to_owned(),
        };
        let json = serde_json::to_string(&degraded).unwrap();
        let decoded: ForensicCaptureStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, degraded);
    }
}
