//! Pure deterministic zero-false-positive OS liveness classifier (Proposed ADR 0026).
//!
//! Operates strictly on immutable [`ProcessTreeSample`] snapshots over `BTreeMap`/`BTreeSet`
//! with zero ambient OS calls, zero floats, and zero wall-clock reads (`PR-01`, ADR 0011).
//!
//! Incorporates all mandatory red-team hardening patches:
//! - **F1-C1**: Per-leaf progress evaluation without raw `rchar`/`wchar > 0` bypass;
//!   separates physical disk I/O from `eventfd`/wrapper-polluted syscall counters.
//! - **F1-C6**: Strict priority order moving `StdinPipeStarvation` (Rule 4) strictly
//!   AFTER `ActiveProgress` (Rule 1), `ResourceStarved` (Rule 2), and `WaitingExternal`
//!   (Rule 3), with non-zero cross-platform pipe peer matching.
//! - **F1-H3**: Per-leaf scoping of `OpaqueDescendant` (Rule 5) and treating ANY external
//!   file-lock holder (including `EACCES`/`PID 0`) as `WaitingExternal(OpaqueExternalLock)`.
//! - **F1-H4**: macOS `SignalCompleteness::Partial` hard-capped at `Observe`/`SoftWarn`
//!   unless explicit snoozeable `max_wall_ms` is configured.
//! - **F1-H5**: Excludes internal in-tree loopback socket pairs from Rule 3, requires a
//!   leaf thread actually blocked in socket wait, and provides a snoozeable `max_wall_ms`
//!   ceiling for 100% CPU infinite spinlocks.
//! - **F1-M2**: Requires process-local corroboration (`Δmajflt`, `Δswap`, or `STAT D`)
//!   whenever falling back to host-wide PSI or macOS VM pressure.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::sha256::sha256_hex;
use crate::types::{
    AgentHealthSnapshot, EnforcementMode, FaultClass, FaultEnforcementTrack, ForensicBundle,
    GraceSnooze, LivenessConfidence, LivenessTier, Sampled, SignalCompleteness,
    SubprocessStuckCause, UnavailableReason, WatchdogMode, WorktreeLivenessCheck,
};
pub use crate::types::{ExplicitWaitHint, ProcessIdentity};

/// Canonical compact JSON bytes for a [`ForensicBundle`] (`#11 §1.4`, `F4-H1`).
///
/// Field order + `BTreeMap` fields make `serde_json::to_vec` deterministic across all platforms
/// so `forensics_sha256_hex` matches byte-for-byte.
pub fn canonical_forensic_json_bytes<S, P, Pr>(bundle: &ForensicBundle<S, P, Pr>) -> Vec<u8>
where
    S: Serialize,
    P: Serialize,
    Pr: Serialize,
{
    serde_json::to_vec(bundle).unwrap_or_default()
}

/// Compute lowercase hex SHA-256 over [`canonical_forensic_json_bytes`].
pub fn forensic_bundle_sha256_hex<S, P, Pr>(bundle: &ForensicBundle<S, P, Pr>) -> String
where
    S: Serialize,
    P: Serialize,
    Pr: Serialize,
{
    sha256_hex(&canonical_forensic_json_bytes(bundle))
}

/// Unified fail-closed worktree liveness inspector seam (`#11 §1.2`, `#6 §6.2`).
///
/// Dispatched onto `DedicatedSamplerThread` in OS supervisors (zero Tokio blocking).
/// Workspace restore paths fail closed on both `InUse` and `Indeterminate`.
pub trait WorktreeLivenessInspector: Send + Sync {
    type Error;

    fn check_worktree_in_use_str(
        &self,
        worktree_root: &str,
        session_id: &str,
    ) -> Result<WorktreeLivenessCheck, Self::Error>;

    fn check_worktree_in_use<S: AsRef<str> + ?Sized>(
        &self,
        worktree_root: &str,
        session_id: &S,
    ) -> Result<WorktreeLivenessCheck, Self::Error>
    where
        Self: Sized,
    {
        self.check_worktree_in_use_str(worktree_root, session_id.as_ref())
    }
}

/// Cross-platform pipe endpoint handle (**F1-C6**).
///
/// - On Linux: `id` is the pipe inode (`st_ino`), `peer_id` is `None`.
/// - On macOS: `id` is `pipe_handle`, `peer_id` is `Some(pipe_peerhandle)`.
///
/// Zero IDs (`0`) NEVER match to prevent macOS XNU `st_ino == 0` false positives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PipeEndpoint {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<u64>,
}

impl PipeEndpoint {
    /// Linux inode pipe endpoint (`id != 0`).
    pub fn linux_inode(inode: u64) -> Self {
        Self {
            id: inode,
            peer_id: None,
        }
    }

    /// macOS `PROC_PIDFDPIPEINFO` handle pair (`pipe_handle`, `pipe_peerhandle`).
    pub fn macos_handles(pipe_handle: u64, pipe_peerhandle: u64) -> Self {
        Self {
            id: pipe_handle,
            peer_id: Some(pipe_peerhandle),
        }
    }

    /// Returns `true` iff this child fd-0 pipe endpoint is mechanically paired with
    /// `daemon_stdin`, strictly rejecting `0 == 0` collisions (**F1-C6**).
    pub fn matches_stdin_peer(&self, daemon_stdin: &Self) -> bool {
        if self.id == 0 || daemon_stdin.id == 0 {
            return false;
        }
        match (self.peer_id, daemon_stdin.peer_id) {
            // macOS cross-handle match: child read-end handle equals daemon write-end peer handle
            // (and symmetrically daemon write-end handle equals child peer handle when available).
            (Some(child_peer), Some(daemon_peer)) => {
                daemon_peer != 0
                    && child_peer != 0
                    && self.id == daemon_peer
                    && child_peer == daemon_stdin.id
            }
            (None, Some(daemon_peer)) => daemon_peer != 0 && self.id == daemon_peer,
            (Some(child_peer), None) => child_peer != 0 && child_peer == daemon_stdin.id,
            // Linux shared pipe inode match.
            (None, None) => self.id == daemon_stdin.id,
        }
    }
}

/// TCP/UDP socket observed on a sampled process (Tier-2 probe).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SocketEndpoint {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    #[serde(default)]
    pub is_loopback: bool,
    #[serde(default)]
    pub is_established_or_syn: bool,
    #[serde(default)]
    pub tx_queue_bytes: u64,
    #[serde(default)]
    pub rx_queue_bytes: u64,
}

/// Connected Unix domain socket pointing to a daemon IPC peer (e.g. `nix-daemon`, `docker.sock`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExternalUnixIpc {
    pub socket_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_pid: Option<u32>,
    pub peer_outside_tree: bool,
}

/// Liveness state of an OS file-lock holder resolved via `/proc/locks` or sibling inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockHolderState {
    /// Lock is held by another process inside the same tracked tree $T_k$ (self-deadlock!).
    InTree,
    /// Lock is held by a live external process making active progress.
    ExternalActive,
    /// Lock is held by an external process experiencing resource starvation.
    ExternalStarved,
    /// Lock is held by an unreadable external process (`EACCES`, `hidepid`, cross-UID, `PID 0`) (**F1-H3**).
    ExternalOpaque,
    /// Lock is held by an external process that is itself quiescent.
    ExternalQuiescent,
}

/// OS file lock contention observed on a sampled leaf process.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileLockWait {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_pid: Option<u32>,
    pub holder_state: LockHolderState,
}

/// Normalized OS thread run state across Linux (`/proc/*/task/*/stat`) and macOS (`PROC_PIDTHREADINFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadRunState {
    Running,
    Sleeping,
    UninterruptibleD,
    StoppedT,
    Zombie,
    Idle,
    Unknown,
}

/// Per-thread kernel wait state observed for a process node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSample {
    pub tid: u32,
    pub state: ThreadRunState,
    pub wchan: Sampled<String>,
    /// Populated when this thread is blocked reading FD 0 on the given pipe endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_on_stdin_pipe: Option<PipeEndpoint>,
    /// True when this thread is actively blocked in socket/network/Unix-IPC wait (**F1-H5**).
    #[serde(default)]
    pub blocked_on_socket_wait: bool,
}

impl ThreadSample {
    fn is_non_idle(&self) -> bool {
        !matches!(self.state, ThreadRunState::Idle | ThreadRunState::Zombie)
    }

    fn wchan_str(&self) -> Option<&str> {
        self.wchan.as_available().map(String::as_str)
    }

    fn is_socket_wait_wchan(&self) -> bool {
        if self.blocked_on_socket_wait {
            return true;
        }
        matches!(
            self.wchan_str(),
            Some(
                "ep_poll"
                    | "do_poll"
                    | "do_sys_poll"
                    | "do_select"
                    | "tcp_recvmsg"
                    | "sk_wait_data"
                    | "wait_woken"
                    | "inet_csk_accept"
                    | "unix_stream_read_generic"
                    | "unix_dgram_recvmsg"
                    | "io_uring_enter"
            )
        )
    }
}

/// Per-process telemetry snapshot inside the process-tree closure $T_k$.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessNodeSample {
    pub identity: ProcessIdentity,
    pub ppid: u32,
    pub pgid: i32,
    pub comm: String,
    pub cmdline_redacted: String,
    /// True if this node has no live child processes inside $T_k$.
    pub is_leaf: bool,
    /// Linux `TracerPid` / macOS `P_TRACED != 0`; non-zero indicates an attached debugger.
    pub tracer_pid: Sampled<u32>,
    pub cpu_user_us: Sampled<u64>,
    pub cpu_system_us: Sampled<u64>,
    /// Reaped-child CPU time (`cutime` / `ri_child_user_time`) catching short-lived `cc`/`sh` churn.
    pub child_cpu_user_us: Sampled<u64>,
    pub child_cpu_system_us: Sampled<u64>,
    /// Physical disk read bytes (`read_bytes` / `ri_diskio_bytesread`) (**F1-C1**).
    pub disk_read_bytes: Sampled<u64>,
    /// Physical disk write bytes (`write_bytes` / `ri_diskio_byteswritten`) (**F1-C1**).
    pub disk_write_bytes: Sampled<u64>,
    /// Syscall `rchar` — separated from physical disk I/O so `eventfd`/wrapper heartbeats
    /// NEVER bypass `min_cpu_us_delta` (**F1-C1**).
    pub syscall_rchar: Sampled<u64>,
    /// Syscall `wchar` — separated from physical disk I/O (**F1-C1**).
    pub syscall_wchar: Sampled<u64>,
    pub syscall_read_ops: Sampled<u64>,
    pub syscall_write_ops: Sampled<u64>,
    pub majflt: Sampled<u64>,
    pub swap_bytes: Sampled<u64>,
    pub rss_bytes: Sampled<u64>,
    pub threads: Sampled<Vec<ThreadSample>>,
    pub sockets: Sampled<Vec<SocketEndpoint>>,
    pub external_unix_ipc: Sampled<Vec<ExternalUnixIpc>>,
    pub file_locks: Sampled<Vec<FileLockWait>>,
    #[serde(default)]
    pub holds_stdio_pipe: bool,
    /// True when this leaf is blocked reading a pipe whose write-end has 0 live writers
    /// among readable peers (`DeadPipeRead`, Track A; downgraded if an opaque sibling exists).
    #[serde(default)]
    pub has_dead_pipe_read: bool,
}

impl ProcessNodeSample {
    fn total_cpu_us(&self) -> Option<u64> {
        let u = *self.cpu_user_us.as_available()?;
        let s = *self.cpu_system_us.as_available()?;
        let cu = self.child_cpu_user_us.as_available().copied().unwrap_or(0);
        let cs = self
            .child_cpu_system_us
            .as_available()
            .copied()
            .unwrap_or(0);
        Some(u.saturating_add(s).saturating_add(cu).saturating_add(cs))
    }

    fn total_disk_io_bytes(&self) -> Option<u64> {
        let r = *self.disk_read_bytes.as_available()?;
        let w = *self.disk_write_bytes.as_available()?;
        Some(r.saturating_add(w))
    }

    fn total_syscall_io_bytes(&self) -> Option<u64> {
        let r = *self.syscall_rchar.as_available()?;
        let w = *self.syscall_wchar.as_available()?;
        Some(r.saturating_add(w))
    }

    fn total_syscall_io_ops(&self) -> Option<u64> {
        let r = *self.syscall_read_ops.as_available()?;
        let w = *self.syscall_write_ops.as_available()?;
        Some(r.saturating_add(w))
    }

    fn is_opaque_leaf(&self) -> bool {
        fn is_opaque_sample<T>(s: &Sampled<T>) -> bool {
            matches!(
                s,
                Sampled::Unavailable(
                    UnavailableReason::Eacces
                        | UnavailableReason::Eperm
                        | UnavailableReason::Truncated
                )
            )
        }
        is_opaque_sample(&self.cpu_user_us)
            || is_opaque_sample(&self.cpu_system_us)
            || is_opaque_sample(&self.disk_read_bytes)
            || is_opaque_sample(&self.disk_write_bytes)
            || is_opaque_sample(&self.threads)
            || is_opaque_sample(&self.tracer_pid)
            || is_opaque_sample(&self.sockets)
            || is_opaque_sample(&self.external_unix_ipc)
            || is_opaque_sample(&self.file_locks)
            || self
                .threads
                .as_available()
                .is_some_and(|ts| ts.iter().any(|t| is_opaque_sample(&t.wchan)))
    }

    fn has_opaque_fds(&self) -> bool {
        matches!(
            self.sockets,
            Sampled::Unavailable(
                UnavailableReason::Eacces | UnavailableReason::Eperm | UnavailableReason::Truncated
            )
        ) || matches!(
            self.external_unix_ipc,
            Sampled::Unavailable(
                UnavailableReason::Eacces | UnavailableReason::Eperm | UnavailableReason::Truncated
            )
        )
    }
}

/// Scope of OS resource pressure telemetry (**F1-M2**).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureScope {
    /// Scoped strictly to the command's delegated cgroup v2 subtree.
    CgroupLocal,
    /// Host-wide pressure (`/proc/pressure/*` or macOS VM pressure); requires process-local
    /// corroboration (`Δmajflt`, `Δswap`, or `STAT D`) before triggering `ResourceStarved`.
    HostWide,
}

/// Resource pressure snapshot sampled alongside the process tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PressureSample {
    pub scope: PressureScope,
    /// Memory PSI `some avg10` in hundredths of a percent (`8250` == `82.50%`, zero floats).
    pub psi_mem_some_avg10_x100: Sampled<u32>,
    /// I/O PSI `some avg10` in hundredths of a percent.
    pub psi_io_some_avg10_x100: Sampled<u32>,
    /// CPU PSI `some avg10` in hundredths of a percent.
    pub psi_cpu_some_avg10_x100: Sampled<u32>,
    /// Cumulative cgroup CFS throttled time in microseconds (`cpu.stat` `throttled_usec`).
    pub cgroup_throttled_usec: Sampled<u64>,
    /// macOS `kern.memorystatus_vm_pressure_level` (`1 = normal`, `2 = warn`, `4 = critical`).
    pub macos_vm_pressure_level: Sampled<u8>,
}

impl Default for PressureSample {
    fn default() -> Self {
        Self {
            scope: PressureScope::CgroupLocal,
            psi_mem_some_avg10_x100: Sampled::Available(0),
            psi_io_some_avg10_x100: Sampled::Available(0),
            psi_cpu_some_avg10_x100: Sampled::Available(0),
            cgroup_throttled_usec: Sampled::Available(0),
            macos_vm_pressure_level: Sampled::Available(1),
        }
    }
}

/// Complete immutable snapshot of a supervised process tree at `sampled_at_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTreeSample {
    pub sampled_at_ms: u64,
    pub root: ProcessIdentity,
    #[serde(default)]
    pub root_exited: bool,
    pub completeness: SignalCompleteness,
    #[serde(default)]
    pub tree_truncated: bool,
    #[serde(default)]
    pub foreground_non_interactive: bool,
    /// Optional requested foreground `wait_ms` used to distinguish short interactive probes
    /// (`wait_ms <= fg_stdin_probe_ms` -> `AwaitingTaskInput`) from long foreground hangs
    /// (`F1-C6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreground_wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_stdin_pipe: Option<PipeEndpoint>,
    #[serde(default)]
    pub raw_output_bytes: u64,
    /// Output bytes after filtering repetitive wrapper heartbeats (`SLOW [> Ns]`, `\r` spinners).
    #[serde(default)]
    pub meaningful_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_wait_hint: Option<ExplicitWaitHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_snooze: Option<GraceSnooze>,
    pub nodes: BTreeMap<ProcessIdentity, ProcessNodeSample>,
    #[serde(default)]
    pub pressure: PressureSample,
}

/// Typed configuration for [`LivenessClassifier`].
///
/// Every operational threshold is `"TBD, measure first"` and defaults strictly to
/// [`WatchdogMode::Observe`] until empirical calibration confirms 0.00% false positives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessConfig {
    /// Rollout mode; defaults strictly to [`WatchdogMode::Observe`].
    pub watchdog_mode: WatchdogMode,
    /// Canonical 5-state enforcement mode; defaults strictly to [`EnforcementMode::Observe`].
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    /// Minimum per-leaf CPU delta (µs/window) above idle Tokio/Go/JVM timer noise (`ε_cpu`, TBD, measure first).
    pub min_cpu_us_delta: u64,
    /// Minimum non-leaf parent CPU delta (µs/window) proving real parent work (`F1-C1`, TBD, measure first).
    #[serde(default = "default_min_parent_cpu_us_delta")]
    pub min_parent_cpu_us_delta: u64,
    /// Minimum per-leaf physical disk I/O delta (bytes/window, TBD, measure first).
    pub min_disk_io_bytes_delta: u64,
    /// Optional calibrated floor for per-leaf syscall `rchar+wchar` delta (TBD, measure first).
    /// Defaults to `None` per **F1-C1** so `eventfd` (+8B) and wrapper heartbeats NEVER clear quiescence.
    pub min_syscall_io_bytes_delta: Option<u64>,
    /// Optional calibrated floor for per-leaf syscall `syscr+syscw` delta (TBD, measure first).
    /// Defaults to `None` per **F1-C1**.
    pub min_syscall_io_ops_delta: Option<u64>,
    /// Consecutive windows confirming foreground `StdinPipeStarvation` (`N_stdin_confirm`, TBD, measure first).
    pub stdin_confirm_windows: u32,
    /// Consecutive quiescent windows to enter `SuspectedQuiescent` (`N_suspect`, TBD, measure first).
    pub suspect_windows: u32,
    /// Minimum quiescent duration (ms) to enter `SuspectedQuiescent` (`T_suspect`, TBD, measure first).
    pub suspect_duration_ms: u64,
    /// Consecutive quiescent windows required for `ConfirmedWedged` (`N_confirm`, TBD, measure first).
    pub confirm_windows: u32,
    /// Minimum quiescent duration (ms) required for `ConfirmedWedged` (`T_confirm`, TBD, measure first).
    pub confirm_duration_ms: u64,
    /// Conservative multiplier on confirmation thresholds when `SignalCompleteness::Partial` (TBD, measure first).
    pub partial_completeness_multiplier: u32,
    /// Whether `SignalCompleteness::Partial` (e.g., macOS without `wchan`/`/proc/locks`) may
    /// auto-promote to `ConfirmedWedged` heuristically. Defaults to `false` (**F1-H4**).
    pub allow_partial_auto_confirm: bool,
    /// Quiet-stdout duration (ms) after which healthy progress renders as `SlowActive` (TBD, measure first).
    pub slow_active_promote_ms: u64,
    /// Advisory warning duration (ms) for stalled `WaitingExternal` remote peers (TBD, measure first).
    pub external_wait_warn_ms: u64,
    /// Memory PSI threshold in hundredths of a percent (`TH_PSI_MEM`, TBD, measure first).
    pub psi_mem_threshold_x100: u32,
    /// I/O PSI threshold in hundredths of a percent (`TH_PSI_IO`, TBD, measure first).
    pub psi_io_threshold_x100: u32,
    /// CPU PSI threshold in hundredths of a percent (`TH_PSI_CPU`, TBD, measure first).
    pub psi_cpu_threshold_x100: u32,
    /// Major page-fault delta threshold per window (`TH_MAJFLT`, TBD, measure first).
    pub majflt_threshold: u64,
    /// Cgroup CFS throttle delta threshold in microseconds (`TH_CFS_THROTTLE`, TBD, measure first).
    pub cfs_throttle_threshold_usec: u64,
    /// Optional snoozeable hard wall-clock ceiling (ms) catching 100% CPU infinite spinlocks (**F1-H5**).
    /// Defaults to `None` (TBD, measure first).
    pub max_wall_ms: Option<u64>,
    /// Fixed-point ratio in permille (`800` = 80%) of `max_wall_ms` at which SoftWarn fires (`F1-H5`, TBD, measure first).
    #[serde(default = "default_wall_soft_warn_ratio_milli")]
    pub wall_soft_warn_ratio_milli: u32,
    /// Foreground `wait_ms` threshold at or below which stdin reads classify as `AwaitingTaskInput`
    /// so auto-backgrounded `task.input` workflows are preserved (`F1-C6`, TBD, measure first).
    #[serde(default)]
    pub fg_stdin_probe_ms: u64,
}

const fn default_min_parent_cpu_us_delta() -> u64 {
    20_000
}

const fn default_wall_soft_warn_ratio_milli() -> u32 {
    800
}

impl Default for LivenessConfig {
    fn default() -> Self {
        Self {
            watchdog_mode: WatchdogMode::Observe,
            enforcement_mode: EnforcementMode::Observe,
            // All values below are "TBD, measure first" uncalibrated defaults for Observe mode.
            min_cpu_us_delta: 2_000,
            min_parent_cpu_us_delta: default_min_parent_cpu_us_delta(),
            min_disk_io_bytes_delta: 4_096,
            min_syscall_io_bytes_delta: None,
            min_syscall_io_ops_delta: None,
            stdin_confirm_windows: 2,
            suspect_windows: 2,
            suspect_duration_ms: 10_000,
            confirm_windows: 4,
            confirm_duration_ms: 20_000,
            partial_completeness_multiplier: 3,
            allow_partial_auto_confirm: false,
            slow_active_promote_ms: 15_000,
            external_wait_warn_ms: 300_000,
            psi_mem_threshold_x100: 2_500,
            psi_io_threshold_x100: 2_500,
            psi_cpu_threshold_x100: 5_000,
            majflt_threshold: 8,
            cfs_throttle_threshold_usec: 250_000,
            max_wall_ms: None,
            wall_soft_warn_ratio_milli: default_wall_soft_warn_ratio_milli(),
            fg_stdin_probe_ms: 0,
        }
    }
}

/// Specific reason for a `WaitingExternal` classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExternalWaitReason {
    ExplicitHint {
        hint: ExplicitWaitHint,
    },
    GraceSnooze,
    DebuggerAttached {
        pid: u32,
        tracer_pid: u32,
    },
    ActiveRemoteSocket {
        remote_addr: String,
        remote_port: u16,
    },
    ExternalDaemonIpc {
        socket_path: String,
    },
    LiveLockContention {
        holder_pid: Option<u32>,
        path: Option<String>,
    },
    OpaqueExternalLock {
        path: Option<String>,
    },
    /// Background task or short foreground probe awaiting `task.input` (`F1-C6`).
    AwaitingTaskInput,
}

/// Specific cause for a `ResourceStarved` classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStarvationCause {
    UninterruptibleDState,
    MemoryPsi,
    IoPsi,
    CpuPsi,
    CfsThrottled,
    SwapOrMajorFaults,
    MacosVmPressure,
}

/// High-level lifecycle outcome from one tick of [`LivenessClassifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum LivenessVerdict {
    /// Root process exited cleanly or was reaped.
    RootExited,
    /// Root PID start-time token changed — PID was reused; abort all confirmation immediately!
    PidReused {
        expected: ProcessIdentity,
        observed: ProcessIdentity,
    },
    /// Process tree classified into one of the 6 canonical [`LivenessTier`]s.
    Classified(Box<LivenessClassification>),
}

/// Detailed classification metadata returned on every active sample tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessClassification {
    pub tier: LivenessTier,
    pub confidence: LivenessConfidence,
    pub completeness: SignalCompleteness,
    pub winning_rule: u8,
    pub elapsed_ms: u64,
    pub quiescent_ms: u64,
    pub quiescent_windows: u32,
    pub needs_tier2_probe: bool,
    pub primary_leaf: Option<ProcessIdentity>,
    pub primary_comm: Option<String>,
    pub primary_cmdline: Option<String>,
    pub primary_wchan: Option<String>,
    pub cpu_pct_x10: Option<u32>,
    pub disk_io_bps: Option<u64>,
    pub wait_reason: Option<ExternalWaitReason>,
    pub advisory_stalled_external: bool,
    pub starvation_cause: Option<ResourceStarvationCause>,
    pub psi_summary: Option<String>,
    pub stuck_cause: Option<SubprocessStuckCause>,
    pub fault_class: Option<FaultClass>,
    pub enforcement_track: Option<FaultEnforcementTrack>,
    pub lock_holder_summary: Option<String>,
}

impl LivenessClassification {
    /// Project this classification into a canonical surface [`AgentHealthSnapshot`].
    pub fn to_health_snapshot<SessionKey, TaskKey>(
        &self,
        session_id: SessionKey,
        now_ms: u64,
        grace_snooze: Option<GraceSnooze>,
        tool_or_phase: Option<String>,
    ) -> AgentHealthSnapshot<SessionKey, TaskKey> {
        let wait_or_block_reason = self.wait_reason.as_ref().map(|r| match r {
            ExternalWaitReason::ExplicitHint {
                hint: ExplicitWaitHint::SwarmYieldWait,
            } => "swarm yield".to_owned(),
            ExternalWaitReason::ExplicitHint {
                hint: ExplicitWaitHint::InboxCardBlocked,
            } => "Inbox Card".to_owned(),
            ExternalWaitReason::ExplicitHint {
                hint: ExplicitWaitHint::GraceSnoozeActive,
            }
            | ExternalWaitReason::GraceSnooze => "snoozed".to_owned(),
            ExternalWaitReason::DebuggerAttached { tracer_pid, .. } => {
                format!("debugger PID {tracer_pid}")
            }
            ExternalWaitReason::ActiveRemoteSocket {
                remote_addr,
                remote_port,
            } => format!("remote {remote_addr}:{remote_port}"),
            ExternalWaitReason::ExternalDaemonIpc { socket_path } => {
                let short = socket_path.rsplit('/').next().unwrap_or(socket_path);
                format!("daemon {short}")
            }
            ExternalWaitReason::LiveLockContention { holder_pid, .. } => match holder_pid {
                Some(pid) => format!("lock PID {pid}"),
                None => "external lock".to_owned(),
            },
            ExternalWaitReason::OpaqueExternalLock { .. } => "external lock".to_owned(),
            ExternalWaitReason::AwaitingTaskInput => "awaiting input".to_owned(),
        });

        let is_blocked_human_or_cap = matches!(
            self.wait_reason,
            Some(ExternalWaitReason::ExplicitHint {
                hint: ExplicitWaitHint::InboxCardBlocked
            })
        );

        AgentHealthSnapshot {
            session_id,
            tier: self.tier,
            confidence: self.confidence,
            completeness: self.completeness,
            updated_at_ms: now_ms,
            elapsed_ms: self.elapsed_ms,
            quiescent_ms: self.quiescent_ms,
            active_proc: self.primary_comm.clone(),
            active_pid: self.primary_leaf.map(|id| id.pid),
            wchan: self.primary_wchan.clone(),
            cpu_pct_x10: self.cpu_pct_x10,
            disk_io_bps: self.disk_io_bps,
            psi_summary: self.psi_summary.clone(),
            wait_or_block_reason,
            fault_class: self.fault_class,
            grace_snooze,
            latest_forensic_id: None,
            recovery_stage: None,
            is_blocked_human_or_cap,
            is_idle_or_stopped: false,
            is_faulted: false,
            salvaged: false,
            tool_or_phase,
            task_id: None,
            containment: None,
            max_wall_ms: None,
            enforcement_track: self.enforcement_track,
        }
    }
}

/// Pure deterministic cross-platform liveness classifier state machine (`PR-01`).
#[derive(Debug, Clone)]
pub struct LivenessClassifier {
    config: LivenessConfig,
    anchor: Option<ProcessIdentity>,
    started_at_ms: Option<u64>,
    last_meaningful_output_at_ms: Option<u64>,
    quiescent_since_ms: Option<u64>,
    quiescent_windows: u32,
    stdin_quiescent_since_ms: Option<u64>,
    stdin_quiescent_windows: u32,
    timer_sleep_since_ms: Option<u64>,
    timer_sleep_windows: u32,
    external_wait_since_ms: Option<u64>,
    last_sample: Option<ProcessTreeSample>,
}

impl LivenessClassifier {
    pub fn new(config: LivenessConfig) -> Self {
        Self {
            config,
            anchor: None,
            started_at_ms: None,
            last_meaningful_output_at_ms: None,
            quiescent_since_ms: None,
            quiescent_windows: 0,
            stdin_quiescent_since_ms: None,
            stdin_quiescent_windows: 0,
            timer_sleep_since_ms: None,
            timer_sleep_windows: 0,
            external_wait_since_ms: None,
            last_sample: None,
        }
    }

    pub fn config(&self) -> &LivenessConfig {
        &self.config
    }

    pub fn anchor(&self) -> Option<ProcessIdentity> {
        self.anchor
    }

    pub fn quiescent_windows(&self) -> u32 {
        self.quiescent_windows
    }

    fn reset_rule6_quiescence(&mut self) {
        self.quiescent_windows = 0;
        self.quiescent_since_ms = None;
    }

    fn reset_timer_sleep(&mut self) {
        self.timer_sleep_windows = 0;
        self.timer_sleep_since_ms = None;
    }

    fn reset_quiescence(&mut self) {
        self.reset_rule6_quiescence();
        self.stdin_quiescent_windows = 0;
        self.stdin_quiescent_since_ms = None;
        self.reset_timer_sleep();
    }

    /// Evaluate the next [`ProcessTreeSample`] in strict top-to-bottom rule priority order:
    ///
    /// - Pre-check: `RootExited` / `PidReused`
    /// - Rule 0: `ExplicitWaitHint` / `GraceSnooze` / attached debugger (`tracer_pid != 0`)
    /// - Ceiling: Snoozeable `max_wall_ms` (**F1-H5**)
    /// - Rule 1: `ActiveProgress` (per-leaf without raw `rchar`/`wchar > 0` bypass, **F1-C1**)
    /// - Rule 2: `ResourceStarved` (with host-wide local corroboration, **F1-M2**)
    /// - Rule 3: `WaitingExternal` (excluding in-tree loopback pairs + requiring socket wait **F1-H5**,
    ///   plus `OpaqueExternalLock` **F1-H3**)
    /// - Rule 4: `StdinPipeStarvation` (moved strictly after Rules 1–3, all non-idle leaf threads
    ///   blocked on verified non-zero daemon stdin pipe, **F1-C6**)
    /// - Rule 5: `OpaqueDescendant` (scoped per candidate leaf, **F1-H3**)
    /// - Rule 6: `ConfirmedWedged` 4-Key Interlock (with `TimerSleep` soft-nudge and macOS `Partial` cap **F1-H4**)
    pub fn classify(&mut self, sample: &ProcessTreeSample) -> LivenessVerdict {
        let now = sample.sampled_at_ms;

        // Pre-check: Root exited or PID recycled.
        if sample.root_exited {
            self.reset_quiescence();
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::RootExited;
        }
        if let Some(expected) = self.anchor
            && expected != sample.root
        {
            self.reset_quiescence();
            self.last_sample = None;
            return LivenessVerdict::PidReused {
                expected,
                observed: sample.root,
            };
        }

        self.anchor = Some(sample.root);
        let started = *self.started_at_ms.get_or_insert(now);
        let elapsed_ms = now.saturating_sub(started);
        self.last_meaningful_output_at_ms.get_or_insert(now);

        let prev = self.last_sample.clone();
        let leaves = select_candidate_leaves(&sample.nodes);
        let primary_leaf_node = leaves.first().copied();

        // ------------------------------------------------------------------
        // Rule 0: ExplicitWaitHint / GraceSnooze / Attached Debugger
        // ------------------------------------------------------------------
        if let Some(hint) = sample.explicit_wait_hint {
            self.reset_quiescence();
            self.external_wait_since_ms.get_or_insert(now);
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::WaitingExternal,
                LivenessConfidence::High,
                sample.completeness,
                0,
                elapsed_ms,
                0,
                0,
                primary_leaf_node,
                Some(ExternalWaitReason::ExplicitHint { hint }),
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )));
        }

        if sample
            .grace_snooze
            .as_ref()
            .is_some_and(|snooze| snooze.is_active(now))
        {
            self.reset_quiescence();
            self.external_wait_since_ms.get_or_insert(now);
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::WaitingExternal,
                LivenessConfidence::High,
                sample.completeness,
                0,
                elapsed_ms,
                0,
                0,
                primary_leaf_node,
                Some(ExternalWaitReason::GraceSnooze),
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )));
        }

        if let Some((traced_pid, tracer_pid)) = find_attached_debugger(&sample.nodes) {
            self.reset_quiescence();
            self.external_wait_since_ms.get_or_insert(now);
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::WaitingExternal,
                LivenessConfidence::High,
                sample.completeness,
                0,
                elapsed_ms,
                0,
                0,
                primary_leaf_node,
                Some(ExternalWaitReason::DebuggerAttached {
                    pid: traced_pid,
                    tracer_pid,
                }),
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )));
        }

        // ------------------------------------------------------------------
        // F1-H5: Snoozeable hard wall-clock ceiling (catches 100% CPU spinlocks!)
        // Evaluated AFTER Rule 0 so GraceSnooze cleanly extends the deadline.
        // ------------------------------------------------------------------
        if let Some(max_wall_ms) = self.config.max_wall_ms
            && elapsed_ms >= max_wall_ms
        {
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::ConfirmedWedged,
                LivenessConfidence::High,
                sample.completeness,
                6,
                elapsed_ms,
                self.quiescent_since_ms
                    .map_or(0, |since| now.saturating_sub(since)),
                self.quiescent_windows,
                primary_leaf_node,
                None,
                false,
                None,
                None,
                Some(SubprocessStuckCause::WallClockCeiling),
                Some(FaultClass::ToolWallCeilingExceeded),
                None,
                None,
                None,
            )));
        }

        // Compute window delta interval (ms) against previous sample.
        let window_ms = prev
            .as_ref()
            .map(|p| now.saturating_sub(p.sampled_at_ms))
            .unwrap_or(0);

        let delta_meaningful_out = prev
            .as_ref()
            .map(|p| {
                sample
                    .meaningful_output_bytes
                    .saturating_sub(p.meaningful_output_bytes)
            })
            .unwrap_or(0);

        if delta_meaningful_out > 0 {
            self.last_meaningful_output_at_ms = Some(now);
        }

        let delta_raw_out = prev
            .as_ref()
            .map(|p| sample.raw_output_bytes.saturating_sub(p.raw_output_bytes))
            .unwrap_or(0);

        // Build set of all local socket endpoints owned by processes inside T_k (F1-H5).
        let in_tree_endpoints = collect_in_tree_socket_endpoints(&sample.nodes);

        // ------------------------------------------------------------------
        // Rule 1: ActiveProgress (Per-Leaf, F1-C1!)
        // ------------------------------------------------------------------
        let tree_changed = prev.as_ref().is_some_and(|p| {
            let prev_keys: BTreeSet<ProcessIdentity> = p.nodes.keys().copied().collect();
            let curr_keys: BTreeSet<ProcessIdentity> = sample.nodes.keys().copied().collect();
            prev_keys != curr_keys
        });

        let mut best_active_leaf: Option<&ProcessNodeSample> = None;
        let mut best_cpu_delta_us: u64 = 0;
        let mut total_leaf_disk_io_delta: u64 = 0;
        let mut any_leaf_active = false;

        for leaf in &leaves {
            let prev_leaf = prev.as_ref().and_then(|p| p.nodes.get(&leaf.identity));

            let cpu_delta_us = match (
                leaf.total_cpu_us(),
                prev_leaf.and_then(|p| p.total_cpu_us()),
            ) {
                (Some(curr), Some(prev_c)) => curr.saturating_sub(prev_c),
                (Some(curr), None) if prev.is_some() => curr,
                _ => 0,
            };

            let disk_io_delta = match (
                leaf.total_disk_io_bytes(),
                prev_leaf.and_then(|p| p.total_disk_io_bytes()),
            ) {
                (Some(curr), Some(prev_d)) => curr.saturating_sub(prev_d),
                (Some(curr), None) if prev.is_some() => curr,
                _ => 0,
            };

            // F1-C1: Optional calibrated syscall I/O check — NEVER triggers on raw > 0!
            let calibrated_syscall_io = match (
                self.config.min_syscall_io_bytes_delta,
                self.config.min_syscall_io_ops_delta,
            ) {
                (Some(min_bytes), min_ops_opt) => {
                    let bytes_delta = match (
                        leaf.total_syscall_io_bytes(),
                        prev_leaf.and_then(|p| p.total_syscall_io_bytes()),
                    ) {
                        (Some(curr), Some(prev_s)) => curr.saturating_sub(prev_s),
                        _ => 0,
                    };
                    let ops_ok = match min_ops_opt {
                        Some(min_ops) => {
                            let ops_delta = match (
                                leaf.total_syscall_io_ops(),
                                prev_leaf.and_then(|p| p.total_syscall_io_ops()),
                            ) {
                                (Some(curr), Some(prev_o)) => curr.saturating_sub(prev_o),
                                _ => 0,
                            };
                            ops_delta >= min_ops
                        }
                        None => true,
                    };
                    bytes_delta >= min_bytes && ops_ok
                }
                _ => false,
            };

            let leaf_runnable = leaf.threads.as_available().is_some_and(|threads| {
                threads
                    .iter()
                    .any(|t| matches!(t.state, ThreadRunState::Running))
            });

            let ext_sock_queue_delta =
                external_socket_queue_delta(leaf, prev_leaf, &in_tree_endpoints);

            total_leaf_disk_io_delta = total_leaf_disk_io_delta.saturating_add(disk_io_delta);

            let leaf_progress = cpu_delta_us >= self.config.min_cpu_us_delta
                || disk_io_delta >= self.config.min_disk_io_bytes_delta
                || calibrated_syscall_io
                || leaf_runnable
                || ext_sock_queue_delta > 0;

            if leaf_progress {
                any_leaf_active = true;
                if best_active_leaf.is_none() || cpu_delta_us >= best_cpu_delta_us {
                    best_cpu_delta_us = cpu_delta_us;
                    best_active_leaf = Some(leaf);
                }
            }
        }

        // F1-C1: Non-leaf parent real work (`Δcpu_us >= min_parent_cpu_us_delta || Δdisk_io > 0`),
        // NEVER raw `rchar`/`wchar` so `cargo-nextest` `SLOW [> 60s]` lines do NOT clear quiescence.
        let parent_real_work = sample.nodes.values().filter(|n| !n.is_leaf).any(|parent| {
            let prev_parent = prev.as_ref().and_then(|p| p.nodes.get(&parent.identity));
            let cpu_delta = match (
                parent.total_cpu_us(),
                prev_parent.and_then(|p| p.total_cpu_us()),
            ) {
                (Some(curr), Some(prev_c)) => curr.saturating_sub(prev_c),
                _ => 0,
            };
            let disk_delta = match (
                parent.total_disk_io_bytes(),
                prev_parent.and_then(|p| p.total_disk_io_bytes()),
            ) {
                (Some(curr), Some(prev_d)) => curr.saturating_sub(prev_d),
                _ => 0,
            };
            cpu_delta >= self.config.min_parent_cpu_us_delta
                || disk_delta >= self.config.min_disk_io_bytes_delta
        });

        if delta_meaningful_out > 0 || tree_changed || any_leaf_active || parent_real_work {
            self.reset_quiescence();
            self.external_wait_since_ms = None;
            let quiet_ms = now.saturating_sub(self.last_meaningful_output_at_ms.unwrap_or(started));
            let tier =
                if delta_meaningful_out == 0 && quiet_ms >= self.config.slow_active_promote_ms {
                    LivenessTier::SlowActive
                } else {
                    LivenessTier::Active
                };
            let cpu_pct_x10 = compute_cpu_pct_x10(best_cpu_delta_us, window_ms);
            let disk_io_bps = compute_rate_bps(total_leaf_disk_io_delta, window_ms);
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                tier,
                LivenessConfidence::High,
                sample.completeness,
                1,
                elapsed_ms,
                0,
                0,
                best_active_leaf.or(primary_leaf_node),
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                cpu_pct_x10,
                disk_io_bps,
            )));
        }

        // ------------------------------------------------------------------
        // Rule 2: ResourceStarved (MUST precede Quiescence! + F1-M2 corroboration)
        // ------------------------------------------------------------------
        if let Some((cause, psi_summary)) =
            detect_resource_starvation(sample, prev.as_ref(), &self.config)
        {
            self.external_wait_since_ms = None;
            // Rule 6 Key-3: any Rule 2 firing resets deadlock confirmation counters!
            self.reset_quiescence();
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::ResourceStarved,
                LivenessConfidence::High,
                sample.completeness,
                2,
                elapsed_ms,
                0,
                0,
                primary_leaf_node,
                None,
                false,
                Some(cause),
                Some(psi_summary),
                Some(SubprocessStuckCause::ResourceStarved),
                Some(FaultClass::ToolResourceStarved),
                None,
                None,
                None,
            )));
        }

        // ------------------------------------------------------------------
        // Rule 3: WaitingExternal (F1-H5 socket-wait & loopback filter + F1-H3 opaque locks)
        // ------------------------------------------------------------------
        if let Some((wait_reason, lock_summary, waiting_leaf)) =
            detect_waiting_external(&leaves, &in_tree_endpoints, sample.completeness)
        {
            self.reset_quiescence();
            let ext_since = *self.external_wait_since_ms.get_or_insert(now);
            let advisory_stalled =
                now.saturating_sub(ext_since) >= self.config.external_wait_warn_ms;
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::WaitingExternal,
                LivenessConfidence::High,
                sample.completeness,
                3,
                elapsed_ms,
                0,
                0,
                Some(waiting_leaf),
                Some(wait_reason),
                advisory_stalled,
                None,
                None,
                None,
                None,
                lock_summary,
                None,
                None,
            )));
        }

        self.external_wait_since_ms = None;

        // Baseline sample (prev == None): record baseline before incrementing zero-delta windows.
        let Some(prev_sample) = prev else {
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::Active,
                LivenessConfidence::Medium,
                sample.completeness,
                1,
                elapsed_ms,
                0,
                0,
                primary_leaf_node,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )));
        };

        // ------------------------------------------------------------------
        // Rule 4: StdinPipeStarvation (STRICTLY AFTER Rules 1–3 per F1-C6!)
        // ------------------------------------------------------------------
        if let Some((stdin_leaf, is_foreground_starvation)) =
            detect_stdin_pipe_wait(sample, &leaves, &in_tree_endpoints, &self.config)
        {
            if !is_foreground_starvation {
                // Background task or short foreground wait_ms probe -> WaitingExternal(AwaitingTaskInput)
                // preserving interactive `task.input` workflows (`daemon_integration.rs:1396`, F1-C6).
                self.reset_quiescence();
                self.external_wait_since_ms.get_or_insert(now);
                self.last_sample = Some(sample.clone());
                return LivenessVerdict::Classified(Box::new(base_classification(
                    LivenessTier::WaitingExternal,
                    LivenessConfidence::High,
                    sample.completeness,
                    4,
                    elapsed_ms,
                    0,
                    0,
                    Some(stdin_leaf),
                    Some(ExternalWaitReason::AwaitingTaskInput),
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )));
            }

            // Rule 6 Key-3: Rule 4 uses dedicated stdin counters and resets Rule 6 counters!
            self.reset_rule6_quiescence();
            self.reset_timer_sleep();
            self.stdin_quiescent_windows = self.stdin_quiescent_windows.saturating_add(1);
            let stdin_since = *self
                .stdin_quiescent_since_ms
                .get_or_insert(prev_sample.sampled_at_ms);
            let stdin_quiescent_ms = now.saturating_sub(stdin_since);
            let confirmed = self.stdin_quiescent_windows >= self.config.stdin_confirm_windows;
            let (tier, confidence) = if confirmed {
                (LivenessTier::ConfirmedWedged, LivenessConfidence::High)
            } else {
                (LivenessTier::SuspectedQuiescent, LivenessConfidence::Medium)
            };
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                tier,
                confidence,
                sample.completeness,
                4,
                elapsed_ms,
                stdin_quiescent_ms,
                self.stdin_quiescent_windows,
                Some(stdin_leaf),
                None,
                false,
                None,
                None,
                Some(SubprocessStuckCause::StdinBlocked),
                confirmed.then_some(FaultClass::ToolStdinBlocked),
                None,
                None,
                None,
            )));
        } else {
            self.stdin_quiescent_windows = 0;
            self.stdin_quiescent_since_ms = None;
        }

        // ------------------------------------------------------------------
        // Rule 5: OpaqueDescendant (Strictly Per-Leaf per F1-H3!)
        //
        // Partition leaves into readable vs opaque. An opaque sibling (`PR_SET_DUMPABLE=0`,
        // `EACCES`, `Truncated`) caps ONLY that leaf — never blinding a readable deadlocked
        // sibling leaf — EXCEPT for `DeadPipeRead`, where an opaque sibling triggers a
        // fail-closed downgrade to `SuspectedQuiescent(Low)` in Step D below!
        // ------------------------------------------------------------------
        let readable_leaves: Vec<&ProcessNodeSample> = leaves
            .iter()
            .copied()
            .filter(|leaf| !leaf.is_opaque_leaf())
            .collect();
        let has_opaque_fd_sibling = leaves.iter().any(|leaf| leaf.has_opaque_fds());
        if sample.tree_truncated
            || sample.completeness == SignalCompleteness::Opaque
            || readable_leaves.is_empty()
        {
            // Rule 6 Key-3: Rule 5 resets Rule 6 confirmation counters so degraded windows
            // can NEVER accumulate toward ConfirmedWedged!
            self.reset_quiescence();
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::SuspectedQuiescent,
                LivenessConfidence::Low,
                SignalCompleteness::Opaque,
                5,
                elapsed_ms,
                0,
                0,
                primary_leaf_node,
                None,
                false,
                None,
                None,
                Some(SubprocessStuckCause::UnknownQuiescent),
                None,
                None,
                None,
                None,
            )));
        }

        // ------------------------------------------------------------------
        // Rule 6: Quiescence -> 4-Key Safety Interlock for ConfirmedWedged
        // ------------------------------------------------------------------

        // Special tag: explicit `sleep` in `hrtimer_nanosleep` routes to Soft Nudge,
        // never falsely promoted to `DeadlockFutex` and never accumulating toward Rule 6!
        if let Some(sleep_leaf) = detect_timer_sleep_leaf(&readable_leaves) {
            self.reset_rule6_quiescence();
            let sleep_since = *self
                .timer_sleep_since_ms
                .get_or_insert(prev_sample.sampled_at_ms);
            let sleep_ms = now.saturating_sub(sleep_since);
            self.timer_sleep_windows = self.timer_sleep_windows.saturating_add(1);
            let needs_probe = self.timer_sleep_windows >= self.config.suspect_windows;
            let mut cls = base_classification(
                LivenessTier::SuspectedQuiescent,
                LivenessConfidence::Medium,
                sample.completeness,
                6,
                elapsed_ms,
                sleep_ms,
                self.timer_sleep_windows,
                Some(sleep_leaf),
                None,
                false,
                None,
                None,
                Some(SubprocessStuckCause::TimerSleep),
                None,
                None,
                None,
                None,
            );
            cls.needs_tier2_probe = needs_probe;
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(cls));
        }
        self.reset_timer_sleep();

        let q_since = *self
            .quiescent_since_ms
            .get_or_insert(prev_sample.sampled_at_ms);
        let quiescent_ms = now.saturating_sub(q_since);
        self.quiescent_windows = self.quiescent_windows.saturating_add(1);

        let mult = if sample.completeness == SignalCompleteness::Partial {
            self.config.partial_completeness_multiplier.max(1)
        } else {
            1
        };
        let eff_confirm_windows = self.config.confirm_windows.saturating_mul(mult);
        let eff_confirm_ms = self
            .config
            .confirm_duration_ms
            .saturating_mul(u64::from(mult));

        // Key 1: sustained quiescence
        let key1_sustained =
            self.quiescent_windows >= eff_confirm_windows && quiescent_ms >= eff_confirm_ms;
        // Key 2: forensic corroboration on a readable quiescent leaf
        let corroboration = find_forensic_corroboration(
            &readable_leaves,
            delta_raw_out > 0 && delta_meaningful_out == 0,
            &in_tree_endpoints,
        );
        // Key 3: zero Rules 1–5 fired across the confirmation window (guaranteed by reaching here).
        // Key 4: unchanged `(root_pid, root_start_token)` anchor.
        let key4_anchor_intact = self.anchor == Some(sample.root);

        // Step D (F1-H3): Fail-closed `DeadPipeRead` check when an opaque sibling could hold
        // the pipe write-end -> downgrade to `SuspectedQuiescent(Low)`.
        if let Some((dead_pipe_leaf, SubprocessStuckCause::DeadPipeRead)) = corroboration
            && has_opaque_fd_sibling
        {
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::SuspectedQuiescent,
                LivenessConfidence::Low,
                sample.completeness,
                5,
                elapsed_ms,
                quiescent_ms,
                self.quiescent_windows,
                Some(dead_pipe_leaf),
                None,
                false,
                None,
                None,
                Some(SubprocessStuckCause::DeadPipeRead),
                None,
                None,
                None,
                None,
            )));
        }

        // F1-H4: On macOS `SignalCompleteness::Partial`, ONLY deterministic Track-A
        // `StoppedProcess` (`STAT T`, `TracerPid == 0`) may confirm; all Track-B heuristics
        // hard-cap at `SuspectedQuiescent(Low)` unless `allow_partial_auto_confirm` is set.
        let partial_cap_blocks_confirm = |cause: SubprocessStuckCause| {
            sample.completeness == SignalCompleteness::Partial
                && cause != SubprocessStuckCause::StoppedProcess
                && !self.config.allow_partial_auto_confirm
        };

        if key1_sustained
            && key4_anchor_intact
            && let Some((wedged_leaf, cause)) = corroboration
            && !partial_cap_blocks_confirm(cause)
        {
            self.last_sample = Some(sample.clone());
            return LivenessVerdict::Classified(Box::new(base_classification(
                LivenessTier::ConfirmedWedged,
                LivenessConfidence::High,
                sample.completeness,
                6,
                elapsed_ms,
                quiescent_ms,
                self.quiescent_windows,
                Some(wedged_leaf),
                None,
                false,
                None,
                None,
                Some(cause),
                Some(cause.to_fault_class()),
                None,
                None,
                None,
            )));
        }

        let suspect_reached = self.quiescent_windows >= self.config.suspect_windows
            && quiescent_ms >= self.config.suspect_duration_ms;

        let (tier, confidence, cause_hint) = if suspect_reached {
            let hint = corroboration
                .map(|(_, c)| c)
                .unwrap_or(SubprocessStuckCause::UnknownQuiescent);
            (
                LivenessTier::SuspectedQuiescent,
                if sample.completeness == SignalCompleteness::Partial {
                    LivenessConfidence::Low
                } else {
                    LivenessConfidence::Medium
                },
                Some(hint),
            )
        } else {
            (LivenessTier::Active, LivenessConfidence::Medium, None)
        };

        let mut cls = base_classification(
            tier,
            confidence,
            sample.completeness,
            6,
            elapsed_ms,
            quiescent_ms,
            self.quiescent_windows,
            corroboration.map(|(l, _)| l).or(primary_leaf_node),
            None,
            false,
            None,
            None,
            cause_hint,
            None,
            None,
            None,
            None,
        );
        cls.needs_tier2_probe = suspect_reached;
        self.last_sample = Some(sample.clone());
        LivenessVerdict::Classified(Box::new(cls))
    }
}

fn select_candidate_leaves(
    nodes: &BTreeMap<ProcessIdentity, ProcessNodeSample>,
) -> Vec<&ProcessNodeSample> {
    let leaves: Vec<&ProcessNodeSample> = nodes.values().filter(|n| n.is_leaf).collect();
    if leaves.is_empty() {
        nodes.values().collect()
    } else {
        leaves
    }
}

fn find_attached_debugger(
    nodes: &BTreeMap<ProcessIdentity, ProcessNodeSample>,
) -> Option<(u32, u32)> {
    for node in nodes.values() {
        if let Some(&tracer) = node.tracer_pid.as_available()
            && tracer != 0
        {
            return Some((node.identity.pid, tracer));
        }
    }
    None
}

fn collect_in_tree_socket_endpoints(
    nodes: &BTreeMap<ProcessIdentity, ProcessNodeSample>,
) -> BTreeSet<(String, u16)> {
    let mut set = BTreeSet::new();
    for node in nodes.values() {
        if let Some(sockets) = node.sockets.as_available() {
            for sock in sockets {
                if sock.local_port != 0 {
                    set.insert((sock.local_addr.clone(), sock.local_port));
                }
            }
        }
    }
    set
}

fn is_internal_loopback_socket(
    sock: &SocketEndpoint,
    in_tree_endpoints: &BTreeSet<(String, u16)>,
) -> bool {
    sock.is_loopback
        && sock.remote_port != 0
        && in_tree_endpoints.contains(&(sock.remote_addr.clone(), sock.remote_port))
}

fn external_socket_queue_delta(
    leaf: &ProcessNodeSample,
    prev_leaf: Option<&ProcessNodeSample>,
    in_tree_endpoints: &BTreeSet<(String, u16)>,
) -> u64 {
    let Some(curr_socks) = leaf.sockets.as_available() else {
        return 0;
    };
    let Some(prev_socks) = prev_leaf.and_then(|p| p.sockets.as_available()) else {
        return 0;
    };
    let curr_q: u64 = curr_socks
        .iter()
        .filter(|s| !is_internal_loopback_socket(s, in_tree_endpoints))
        .map(|s| s.tx_queue_bytes.saturating_add(s.rx_queue_bytes))
        .sum();
    let prev_q: u64 = prev_socks
        .iter()
        .filter(|s| !is_internal_loopback_socket(s, in_tree_endpoints))
        .map(|s| s.tx_queue_bytes.saturating_add(s.rx_queue_bytes))
        .sum();
    curr_q.abs_diff(prev_q)
}

fn detect_resource_starvation(
    sample: &ProcessTreeSample,
    prev: Option<&ProcessTreeSample>,
    config: &LivenessConfig,
) -> Option<(ResourceStarvationCause, String)> {
    // Process-local corroboration signals across the entire tree T_k.
    let mut any_d_state = false;
    let mut max_majflt_delta: u64 = 0;
    let mut any_swap_growth = false;

    for (id, node) in &sample.nodes {
        if let Some(threads) = node.threads.as_available()
            && threads
                .iter()
                .any(|t| matches!(t.state, ThreadRunState::UninterruptibleD))
        {
            any_d_state = true;
        }
        if let Some(prev_node) = prev.and_then(|p| p.nodes.get(id)) {
            if let (Some(&curr_f), Some(&prev_f)) =
                (node.majflt.as_available(), prev_node.majflt.as_available())
            {
                max_majflt_delta = max_majflt_delta.max(curr_f.saturating_sub(prev_f));
            }
            if let (Some(&curr_sw), Some(&prev_sw)) = (
                node.swap_bytes.as_available(),
                prev_node.swap_bytes.as_available(),
            ) && curr_sw > prev_sw
            {
                any_swap_growth = true;
            }
        }
    }

    let local_corroborated =
        any_d_state || max_majflt_delta >= config.majflt_threshold || any_swap_growth;

    if any_d_state {
        return Some((
            ResourceStarvationCause::UninterruptibleDState,
            "STAT D".to_owned(),
        ));
    }

    let pressure = &sample.pressure;
    let allow_pressure_signal = match pressure.scope {
        PressureScope::CgroupLocal => true,
        // F1-M2: Host-wide pressure requires process-local corroboration!
        PressureScope::HostWide => local_corroborated,
    };

    if allow_pressure_signal {
        if let Some(&mem_psi) = pressure.psi_mem_some_avg10_x100.as_available()
            && mem_psi >= config.psi_mem_threshold_x100
        {
            return Some((
                ResourceStarvationCause::MemoryPsi,
                format!("mem PSI {}%", mem_psi / 100),
            ));
        }
        if let Some(&io_psi) = pressure.psi_io_some_avg10_x100.as_available()
            && io_psi >= config.psi_io_threshold_x100
        {
            return Some((
                ResourceStarvationCause::IoPsi,
                format!("io PSI {}%", io_psi / 100),
            ));
        }
        if let Some(&cpu_psi) = pressure.psi_cpu_some_avg10_x100.as_available()
            && cpu_psi >= config.psi_cpu_threshold_x100
        {
            return Some((
                ResourceStarvationCause::CpuPsi,
                format!("cpu PSI {}%", cpu_psi / 100),
            ));
        }
        if let Some(&vm_lvl) = pressure.macos_vm_pressure_level.as_available()
            && vm_lvl >= 2
        {
            return Some((
                ResourceStarvationCause::MacosVmPressure,
                format!("VM pressure lvl {vm_lvl}"),
            ));
        }
    }

    if pressure.scope == PressureScope::CgroupLocal
        && let (Some(&curr_th), Some(&prev_th)) = (
            pressure.cgroup_throttled_usec.as_available(),
            prev.and_then(|p| p.pressure.cgroup_throttled_usec.as_available()),
        )
        && curr_th.saturating_sub(prev_th) >= config.cfs_throttle_threshold_usec
    {
        return Some((
            ResourceStarvationCause::CfsThrottled,
            "CFS throttled".to_owned(),
        ));
    }

    if max_majflt_delta >= config.majflt_threshold || any_swap_growth {
        return Some((
            ResourceStarvationCause::SwapOrMajorFaults,
            format!("majflt +{max_majflt_delta}"),
        ));
    }

    None
}

fn detect_waiting_external<'a>(
    leaves: &[&'a ProcessNodeSample],
    in_tree_endpoints: &BTreeSet<(String, u16)>,
    completeness: SignalCompleteness,
) -> Option<(ExternalWaitReason, Option<String>, &'a ProcessNodeSample)> {
    // 1. External file locks (F1-H3: ANY external holder including EACCES / PID 0 -> OpaqueExternalLock!)
    for &leaf in leaves {
        if let Some(locks) = leaf.file_locks.as_available() {
            for lock in locks {
                match lock.holder_state {
                    LockHolderState::InTree => {
                        // Self-deadlock inside T_k is NOT exempted!
                    }
                    LockHolderState::ExternalActive | LockHolderState::ExternalStarved => {
                        let summary = format!(
                            "lock held by external live PID {}",
                            lock.holder_pid
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "unknown".to_owned())
                        );
                        return Some((
                            ExternalWaitReason::LiveLockContention {
                                holder_pid: lock.holder_pid,
                                path: lock.path.clone(),
                            },
                            Some(summary),
                            leaf,
                        ));
                    }
                    LockHolderState::ExternalOpaque => {
                        let summary =
                            "lock held by opaque external process (cross-UID/EACCES)".to_owned();
                        return Some((
                            ExternalWaitReason::OpaqueExternalLock {
                                path: lock.path.clone(),
                            },
                            Some(summary),
                            leaf,
                        ));
                    }
                    LockHolderState::ExternalQuiescent => {
                        let summary = format!(
                            "lock held by external PID {} (quiescent)",
                            lock.holder_pid
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "unknown".to_owned())
                        );
                        return Some((
                            ExternalWaitReason::LiveLockContention {
                                holder_pid: lock.holder_pid,
                                path: lock.path.clone(),
                            },
                            Some(summary),
                            leaf,
                        ));
                    }
                }
            }
        }
    }

    // 2. External Unix daemon IPC (e.g. nix-daemon, docker.sock, podman.sock).
    //    On `SignalCompleteness::Partial` (e.g. macOS without `wchan`), allow `ExternalDaemonIpc`
    //    when `peer_outside_tree == true` and at least one thread is sleeping.
    for &leaf in leaves {
        let leaf_waiting_on_socket = leaf.threads.as_available().is_some_and(|threads| {
            threads.iter().any(ThreadSample::is_socket_wait_wchan)
                || (completeness == SignalCompleteness::Partial
                    && threads.iter().any(|t| t.state == ThreadRunState::Sleeping))
        });
        if !leaf_waiting_on_socket {
            continue;
        }
        if let Some(ipcs) = leaf.external_unix_ipc.as_available() {
            for ipc in ipcs {
                if ipc.peer_outside_tree {
                    return Some((
                        ExternalWaitReason::ExternalDaemonIpc {
                            socket_path: ipc.socket_path.clone(),
                        },
                        None,
                        leaf,
                    ));
                }
            }
        }
    }

    // 3. Remote TCP/UDP socket (F1-H5: exclude internal in-tree loopback pairs AND require a
    //    leaf thread actually blocked in socket wait!)
    for &leaf in leaves {
        let leaf_waiting_on_socket = leaf
            .threads
            .as_available()
            .is_some_and(|threads| threads.iter().any(ThreadSample::is_socket_wait_wchan));
        if !leaf_waiting_on_socket {
            continue;
        }
        if let Some(sockets) = leaf.sockets.as_available() {
            for sock in sockets {
                if sock.is_established_or_syn
                    && !is_internal_loopback_socket(sock, in_tree_endpoints)
                {
                    return Some((
                        ExternalWaitReason::ActiveRemoteSocket {
                            remote_addr: sock.remote_addr.clone(),
                            remote_port: sock.remote_port,
                        },
                        None,
                        leaf,
                    ));
                }
            }
        }
    }

    None
}

/// Returns `true` if any leaf holds an active external socket/IPC OR if socket/IPC telemetry
/// is [`Sampled::Unavailable`] (fail-closed negative proof: `Unavailable` MUST NEVER be
/// coerced to "0 external sockets").
fn has_any_external_socket_or_ipc(
    leaves: &[&ProcessNodeSample],
    in_tree_endpoints: &BTreeSet<(String, u16)>,
) -> bool {
    for leaf in leaves {
        if leaf.sockets.is_unavailable() || leaf.external_unix_ipc.is_unavailable() {
            return true;
        }
        if let Some(socks) = leaf.sockets.as_available()
            && socks.iter().any(|s| {
                s.is_established_or_syn && !is_internal_loopback_socket(s, in_tree_endpoints)
            })
        {
            return true;
        }
        if let Some(ipcs) = leaf.external_unix_ipc.as_available()
            && ipcs.iter().any(|ipc| ipc.peer_outside_tree)
        {
            return true;
        }
    }
    false
}

/// Rule 4 (**F1-C6**): Stdin pipe wait detection.
///
/// Requires ALL non-idle threads across all candidate leaves to be blocked on a verified
/// non-zero daemon stdin pipe endpoint AND zero external sockets/IPC.
///
/// Returns `Some((leaf, true))` for foreground non-interactive starvation (`wait_ms > fg_stdin_probe_ms`)
/// and `Some((leaf, false))` for background tasks or short foreground probes (`AwaitingTaskInput`).
fn detect_stdin_pipe_wait<'a>(
    sample: &ProcessTreeSample,
    leaves: &[&'a ProcessNodeSample],
    in_tree_endpoints: &BTreeSet<(String, u16)>,
    config: &LivenessConfig,
) -> Option<(&'a ProcessNodeSample, bool)> {
    let daemon_stdin = sample.daemon_stdin_pipe.as_ref()?;
    if daemon_stdin.id == 0 {
        return None;
    }
    if has_any_external_socket_or_ipc(leaves, in_tree_endpoints) {
        return None;
    }

    let mut total_non_idle_threads = 0usize;
    let mut stdin_blocked_leaf: Option<&ProcessNodeSample> = None;

    for &leaf in leaves {
        let threads = leaf.threads.as_available()?;
        for thread in threads {
            if !thread.is_non_idle() {
                continue;
            }
            total_non_idle_threads += 1;
            let matches_stdin = thread
                .blocked_on_stdin_pipe
                .as_ref()
                .is_some_and(|p| p.matches_stdin_peer(daemon_stdin));
            if !matches_stdin {
                return None;
            }
            stdin_blocked_leaf.get_or_insert(leaf);
        }
    }

    if total_non_idle_threads == 0 {
        return None;
    }
    let leaf = stdin_blocked_leaf?;
    let is_short_probe = sample
        .foreground_wait_ms
        .is_some_and(|wait_ms| wait_ms <= config.fg_stdin_probe_ms);
    let is_foreground_starvation = sample.foreground_non_interactive && !is_short_probe;
    Some((leaf, is_foreground_starvation))
}

fn detect_timer_sleep_leaf<'a>(leaves: &[&'a ProcessNodeSample]) -> Option<&'a ProcessNodeSample> {
    for &leaf in leaves {
        let is_sleep_comm = leaf.comm == "sleep";
        let is_nanosleep_wchan = leaf.threads.as_available().is_some_and(|threads| {
            let mut non_idle = threads.iter().filter(|t| t.is_non_idle()).peekable();
            non_idle.peek().is_some()
                && non_idle.all(|t| {
                    matches!(
                        t.wchan_str(),
                        Some("hrtimer_nanosleep" | "do_nanosleep" | "clock_nanosleep")
                    )
                })
        });
        if is_sleep_comm || is_nanosleep_wchan {
            return Some(leaf);
        }
    }
    None
}

fn find_forensic_corroboration<'a>(
    leaves: &[&'a ProcessNodeSample],
    wrapper_heartbeat_only: bool,
    in_tree_endpoints: &BTreeSet<(String, u16)>,
) -> Option<(&'a ProcessNodeSample, SubprocessStuckCause)> {
    let has_ext_sockets = has_any_external_socket_or_ipc(leaves, in_tree_endpoints);
    for &leaf in leaves {
        let Some(threads) = leaf.threads.as_available() else {
            continue;
        };
        let non_idle: Vec<&ThreadSample> = threads.iter().filter(|t| t.is_non_idle()).collect();
        if non_idle.is_empty() {
            continue;
        }

        // Orphaned SIGSTOP (`STAT T` with `tracer_pid == 0`).
        if non_idle
            .iter()
            .all(|t| matches!(t.state, ThreadRunState::StoppedT))
            && leaf.tracer_pid == Sampled::Available(0)
        {
            return Some((leaf, SubprocessStuckCause::StoppedProcess));
        }

        // Futex / mutex / condvar deadlock (including Smoking Gun PID 786906).
        if non_idle.iter().any(|t| {
            matches!(
                t.wchan_str(),
                Some("futex_do_wait" | "futex_wait_queue" | "psynch_cvwait" | "psynch_mutexwait")
            )
        }) {
            let cause = if wrapper_heartbeat_only {
                SubprocessStuckCause::NextestWrapperStall
            } else {
                SubprocessStuckCause::DeadlockFutex
            };
            return Some((leaf, cause));
        }

        // Internal in-tree self-lock contention (`LockHolderState::InTree`).
        if let Some(locks) = leaf.file_locks.as_available()
            && locks
                .iter()
                .any(|l| matches!(l.holder_state, LockHolderState::InTree))
        {
            return Some((leaf, SubprocessStuckCause::LockContention));
        }

        // Dead/quiescent internal pipe producer (`pipe_read` / Linux 6.18+ `anon_pipe_read`).
        if leaf.has_dead_pipe_read
            && non_idle
                .iter()
                .any(|t| matches!(t.wchan_str(), Some("pipe_read" | "anon_pipe_read")))
        {
            return Some((leaf, SubprocessStuckCause::DeadPipeRead));
        }
        if non_idle
            .iter()
            .any(|t| matches!(t.wchan_str(), Some("pipe_read" | "anon_pipe_read")))
        {
            return Some((leaf, SubprocessStuckCause::DeadlockFutex));
        }

        // Zero-external-socket poll/epoll wait (including internal loopback deadlock!).
        if !has_ext_sockets
            && non_idle.iter().any(|t| {
                matches!(
                    t.wchan_str(),
                    Some(
                        "ep_poll"
                            | "do_poll"
                            | "do_sys_poll"
                            | "do_select"
                            | "tcp_recvmsg"
                            | "sk_wait_data"
                            | "wait_woken"
                            | "io_uring_enter"
                    )
                )
            })
        {
            let cause = if wrapper_heartbeat_only {
                SubprocessStuckCause::NextestWrapperStall
            } else {
                SubprocessStuckCause::DeadlockFutex
            };
            return Some((leaf, cause));
        }
    }
    None
}

fn compute_cpu_pct_x10(cpu_delta_us: u64, window_ms: u64) -> Option<u32> {
    if window_ms == 0 || cpu_delta_us == 0 {
        return None;
    }
    // cpu_pct_x10 = (cpu_delta_us * 1000) / (window_ms * 1000) = cpu_delta_us / window_ms
    // Example: 3_800_000 us over 1_000 ms => 3800 => 380.0% CPU!
    let pct_x10 = cpu_delta_us / window_ms;
    u32::try_from(pct_x10).ok().or(Some(u32::MAX))
}

fn compute_rate_bps(bytes_delta: u64, window_ms: u64) -> Option<u64> {
    if window_ms == 0 || bytes_delta == 0 {
        return None;
    }
    Some(bytes_delta.saturating_mul(1_000) / window_ms)
}

#[allow(clippy::too_many_arguments)]
fn base_classification(
    tier: LivenessTier,
    confidence: LivenessConfidence,
    completeness: SignalCompleteness,
    winning_rule: u8,
    elapsed_ms: u64,
    quiescent_ms: u64,
    quiescent_windows: u32,
    primary_leaf: Option<&ProcessNodeSample>,
    wait_reason: Option<ExternalWaitReason>,
    advisory_stalled_external: bool,
    starvation_cause: Option<ResourceStarvationCause>,
    psi_summary: Option<String>,
    stuck_cause: Option<SubprocessStuckCause>,
    fault_class: Option<FaultClass>,
    lock_holder_summary: Option<String>,
    cpu_pct_x10: Option<u32>,
    disk_io_bps: Option<u64>,
) -> LivenessClassification {
    let primary_wchan = primary_leaf.and_then(|leaf| {
        leaf.threads
            .as_available()
            .and_then(|ts| ts.iter().find_map(|t| t.wchan_str().map(str::to_owned)))
    });
    LivenessClassification {
        tier,
        confidence,
        completeness,
        winning_rule,
        elapsed_ms,
        quiescent_ms,
        quiescent_windows,
        needs_tier2_probe: false,
        primary_leaf: primary_leaf.map(|l| l.identity),
        primary_comm: primary_leaf.map(|l| l.comm.clone()),
        primary_cmdline: primary_leaf.map(|l| l.cmdline_redacted.clone()),
        primary_wchan,
        cpu_pct_x10,
        disk_io_bps,
        wait_reason,
        advisory_stalled_external,
        starvation_cause,
        psi_summary,
        stuck_cause,
        fault_class,
        enforcement_track: stuck_cause.map(|c| c.enforcement_track()),
        lock_holder_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_endpoint_never_matches_zero_macos_inode_f1_c6() {
        let zero_a = PipeEndpoint::linux_inode(0);
        let zero_b = PipeEndpoint::linux_inode(0);
        assert!(!zero_a.matches_stdin_peer(&zero_b));

        let mac_child = PipeEndpoint::macos_handles(101, 202);
        let mac_daemon = PipeEndpoint::macos_handles(202, 101);
        assert!(mac_child.matches_stdin_peer(&mac_daemon));

        let mac_other_pipe = PipeEndpoint::macos_handles(303, 404);
        assert!(!mac_other_pipe.matches_stdin_peer(&mac_daemon));
    }

    #[test]
    fn default_config_uses_observe_mode_and_disables_raw_rchar_bypass() {
        let cfg = LivenessConfig::default();
        assert_eq!(cfg.watchdog_mode, WatchdogMode::Observe);
        assert_eq!(cfg.min_syscall_io_bytes_delta, None);
        assert_eq!(cfg.min_syscall_io_ops_delta, None);
        assert!(!cfg.allow_partial_auto_confirm);
    }
}
