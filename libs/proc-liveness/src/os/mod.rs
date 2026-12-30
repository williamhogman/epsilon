//! Real OS process containment, dedicated sampler thread, forensic capture, graduated
//! teardown, and watchdog registry (`#6`, `#11`, Proposed ADR 0026 Rev-2).
//!
//! Hard bans (`[D4]`):
//! - ZERO `prctl(PR_SET_CHILD_SUBREAPER, 1)` on `epsilon-daemon` (`F1-C4`).
//! - ZERO host-wide `/proc/*/environ` scans (`F1-C3`, `F1-C5`).
//! - ZERO macOS `kqueue NOTE_TRACK`, ZERO `lsof`, ZERO macOS heuristic auto-kill (`F1-H4`).
//! - Ships strictly in [`WatchdogMode::Observe`] / [`EnforcementMode::Observe`].

pub mod cgroup_v2;
pub mod forensics;
#[cfg(target_os = "linux")]
pub mod linux_proc;
#[cfg(target_os = "macos")]
pub mod macos_libproc;
pub mod teardown;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::classifier::{
    PipeEndpoint, ProcessIdentity, ProcessTreeSample, WorktreeLivenessInspector,
};
use crate::types::{
    AgentHealthSnapshot, DrainEvictOutcome, EnforcementMode, ExplicitWaitHint, FaultClass,
    ForensicBundle, ForensicCaptureStatus, GraceSnooze, LivenessError, Sampled, WatchdogMode,
    WorktreeLivenessCheck,
};
use crate::watchdog::{SubprocessWatchdogConfig, SubprocessWatchdogFsm, WatchdogAction};

pub use cgroup_v2::{CgroupV2Manager, ContainmentMode, EnabledControllers, PreExecCgroupTarget};
pub use forensics::{
    DEFAULT_FORENSIC_CAPTURE_TIMEOUT_MS, DEFAULT_FORENSIC_MAX_BYTES,
    build_forensic_bundle_in_memory, load_forensic_bundle, persist_forensic_bundle_or_degrade,
    redact_secrets,
};
pub use teardown::{
    ACTIVE_TASKS_FILENAME, ActiveTaskRecord, ActiveTasksStore, BootReapReport,
    GraduatedTeardownEngine, TeardownOutcome,
};

/// Default sampling period for `DedicatedSamplerThread` (TBD, measure first).
pub const DEFAULT_SAMPLER_TICK_MS: u64 = 1_000;

/// 64-byte aligned lock-free telemetry slot written by `DedicatedSamplerThread` on every tick
/// (`#11 §1.3`, `F4-C5`, zero alloc, zero `fsync`, zero syscalls).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SamplerShmSlot {
    pub sampler_heartbeat_ms: AtomicU64,
    pub sampler_last_tick_duration_us: AtomicU64,
    pub sampler_stat_d_skipped_total: AtomicU64,
    pub sampler_active_tasks: AtomicU32,
    pub _pad: [u8; 36],
}

const _: () = assert!(std::mem::size_of::<SamplerShmSlot>() == 64);

impl Default for SamplerShmSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl SamplerShmSlot {
    pub const fn new() -> Self {
        Self {
            sampler_heartbeat_ms: AtomicU64::new(0),
            sampler_last_tick_duration_us: AtomicU64::new(0),
            sampler_stat_d_skipped_total: AtomicU64::new(0),
            sampler_active_tasks: AtomicU32::new(0),
            _pad: [0u8; 36],
        }
    }
}

// ---------------------------------------------------------------------------
// KillSafetyGuard (`#6 §3.2`, `F1-C3`)
// ---------------------------------------------------------------------------

/// Reasons [`KillSafetyGuard`] refused a destructive signal or cgroup teardown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillGuardRefused {
    ProtectedPidInCgroup { pids: Vec<u32> },
    SelfCgroupProtected { path: String },
    ProtectedPgid { pgid: i32 },
    ProtectedRootPid { pid: u32 },
}

/// Mandatory self-kill protection gate consulted before EVERY cgroup kill, `-pgid` signal,
/// or individual PID signal (`F1-C3`).
#[derive(Debug, Clone)]
pub struct KillSafetyGuard {
    self_pid: u32,
    self_pgid: i32,
    daemon_pid_file: Option<PathBuf>,
    extra_protected_pids: BTreeSet<u32>,
}

impl KillSafetyGuard {
    pub fn for_current_process(daemon_pid_file: Option<PathBuf>) -> Self {
        let self_pid = std::process::id();
        #[cfg(unix)]
        let self_pgid = unsafe { libc::getpgrp() };
        #[cfg(not(unix))]
        let self_pgid = self_pid as i32;
        Self {
            self_pid,
            self_pgid,
            daemon_pid_file,
            extra_protected_pids: BTreeSet::new(),
        }
    }

    /// Construct a guard with explicit protected PIDs (for deterministic tests `SIM-04`).
    pub fn with_extra_protected_pids(mut self, pids: impl IntoIterator<Item = u32>) -> Self {
        self.extra_protected_pids.extend(pids);
        self
    }

    /// Compute the full protected PID set:
    /// 1. `self_pid`
    /// 2. Passive lock-holder of `<home>/daemon.pid` (NEVER `LOCK_EX`!)
    /// 3. Ancestor chain of `self_pid` up to PID 1 (bounded at 64 hops)
    /// 4. Any explicitly injected protected PIDs
    pub fn protected_pids(&self) -> BTreeSet<u32> {
        let mut set = self.extra_protected_pids.clone();
        set.insert(self.self_pid);

        if let Some(pid_file) = &self.daemon_pid_file {
            #[cfg(target_os = "linux")]
            if let Some(lock_pid) = linux_proc::passive_find_pid_file_lock_holder(pid_file) {
                set.insert(lock_pid);
            }
            #[cfg(target_os = "macos")]
            if let Some(lock_pid) = macos_libproc::passive_find_pid_file_lock_holder(pid_file) {
                set.insert(lock_pid);
            }
        }

        #[cfg(target_os = "linux")]
        set.extend(linux_proc::collect_ancestor_pids(self.self_pid));
        #[cfg(target_os = "macos")]
        set.extend(macos_libproc::collect_ancestor_pids(self.self_pid));

        set
    }

    /// Fail closed if `cgroup_path` contains our own cgroup or ANY protected PID (`F1-C3`).
    pub fn verify_cgroup_safe(&self, cgroup_path: &Path) -> Result<(), KillGuardRefused> {
        #[cfg(target_os = "linux")]
        if let Some(self_rel) = cgroup_v2::read_self_cgroup_v2_rel_path() {
            let canon_target =
                std::fs::canonicalize(cgroup_path).unwrap_or_else(|_| cgroup_path.to_path_buf());
            let self_cg = PathBuf::from("/sys/fs/cgroup").join(self_rel.trim_start_matches('/'));
            let canon_self = std::fs::canonicalize(&self_cg).unwrap_or(self_cg);
            if canon_self == canon_target || canon_self.starts_with(&canon_target) {
                return Err(KillGuardRefused::SelfCgroupProtected {
                    path: canon_target.to_string_lossy().into_owned(),
                });
            }
        }

        let protected = self.protected_pids();
        let mut offending = Vec::new();
        for pid in CgroupV2Manager::read_cgroup_pids(cgroup_path) {
            if protected.contains(&pid) {
                offending.push(pid);
            }
        }
        if !offending.is_empty() {
            offending.sort_unstable();
            offending.dedup();
            return Err(KillGuardRefused::ProtectedPidInCgroup { pids: offending });
        }
        Ok(())
    }

    /// Fail closed if `pgid <= 0`, `pgid == self_pgid`, or any protected PID has `pgid(p) == pgid`.
    pub fn verify_pgid_safe(&self, pgid: i32) -> Result<(), KillGuardRefused> {
        if pgid <= 0 || pgid == self.self_pgid {
            return Err(KillGuardRefused::ProtectedPgid { pgid });
        }
        let protected = self.protected_pids();
        for p in protected {
            if p as i32 == pgid {
                return Err(KillGuardRefused::ProtectedPgid { pgid });
            }
            #[cfg(unix)]
            {
                let p_pgid = unsafe { libc::getpgid(p as libc::pid_t) };
                if p_pgid == pgid {
                    return Err(KillGuardRefused::ProtectedPgid { pgid });
                }
            }
        }
        Ok(())
    }

    /// Remove protected PIDs from individual signal lists, failing closed if `root_pid` is protected.
    pub fn filter_safe_pids(
        &self,
        root_pid: Option<u32>,
        pids: &[u32],
    ) -> Result<Vec<u32>, KillGuardRefused> {
        let protected = self.protected_pids();
        if let Some(root) = root_pid
            && protected.contains(&root)
        {
            return Err(KillGuardRefused::ProtectedRootPid { pid: root });
        }
        Ok(pids
            .iter()
            .copied()
            .filter(|pid| !protected.contains(pid))
            .collect())
    }
}

/// Read current kernel `start_token` for `pid` (Linux `starttime` ticks / macOS `pbi_start_*`).
pub fn read_process_start_token(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux_proc::read_proc_stat(pid).ok().map(|s| s.starttime)
    }
    #[cfg(target_os = "macos")]
    {
        macos_libproc::read_bsdinfo(pid).map(|i| i.start_token)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// Query exact cross-platform daemon stdin pipe endpoint (`F1-C6`).
pub fn query_daemon_stdin_pipe_endpoint(raw_fd: libc::c_int) -> Option<PipeEndpoint> {
    #[cfg(target_os = "linux")]
    {
        linux_proc::query_daemon_stdin_pipe_endpoint(raw_fd)
    }
    #[cfg(target_os = "macos")]
    {
        macos_libproc::query_daemon_stdin_pipe_endpoint(raw_fd)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = raw_fd;
        None
    }
}

// ---------------------------------------------------------------------------
// DedicatedSamplerThread (`#6 §4.1`, `F1-C5`, `F1-M1`)
// ---------------------------------------------------------------------------

/// Registration metadata for one supervised foreground/background subprocess.
#[derive(Debug, Clone)]
pub struct SupervisedTaskRegistration<SessionKey = String, TaskKey = String> {
    pub task_key: String,
    pub session_id: SessionKey,
    pub task_id: Option<TaskKey>,
    pub root: ProcessIdentity,
    pub root_pgid: i32,
    pub cwd: String,
    pub proc_tag: String,
    pub cgroup_path: Option<PathBuf>,
    pub foreground_non_interactive: bool,
    pub foreground_wait_ms: Option<u64>,
    pub daemon_stdin_pipe: Option<PipeEndpoint>,
    pub started_at_ms: u64,
    pub max_wall_ms: Option<u64>,
}

enum ForensicReply<SessionKey, PeerKey, ProjectKey> {
    Sync(mpsc::SyncSender<ForensicBundle<SessionKey, PeerKey, ProjectKey>>),
    Async(tokio::sync::oneshot::Sender<ForensicBundle<SessionKey, PeerKey, ProjectKey>>),
}

impl<SessionKey, PeerKey, ProjectKey> ForensicReply<SessionKey, PeerKey, ProjectKey> {
    fn send(self, bundle: ForensicBundle<SessionKey, PeerKey, ProjectKey>) {
        match self {
            Self::Sync(tx) => {
                let _ = tx.send(bundle);
            }
            Self::Async(tx) => {
                let _ = tx.send(bundle);
            }
        }
    }
}

enum SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey> {
    RegisterTask(
        Box<SupervisedTaskRegistration<SessionKey, TaskKey>>,
        Arc<str>,
    ),
    UnregisterTask {
        task_key: String,
        cgroup_path: Option<PathBuf>,
    },
    PromoteToBackground {
        task_key: String,
        task_id: TaskKey,
    },
    UpdateOutput {
        task_key: String,
        raw_bytes_total: u64,
        meaningful_bytes_total: u64,
        tail_excerpt: String,
    },
    SetExplicitWaitHint {
        session_id: SessionKey,
        hint: Option<ExplicitWaitHint>,
    },
    SetGraceSnooze {
        session_id: SessionKey,
        snooze: Option<GraceSnooze>,
    },
    CaptureForensics {
        session_id: SessionKey,
        fault_class: FaultClass,
        summary: String,
        reply_tx: ForensicReply<SessionKey, PeerKey, ProjectKey>,
    },
    CheckWorktreeInUse {
        worktree_root: String,
        session_id: String,
        reply_tx: mpsc::SyncSender<Result<WorktreeLivenessCheck, LivenessError>>,
    },
    SampleNow {
        reply_tx: mpsc::SyncSender<()>,
    },
    Shutdown,
}

struct TrackedSamplerTask<SessionKey, TaskKey, PeerKey, ProjectKey> {
    reg: SupervisedTaskRegistration<SessionKey, TaskKey>,
    registration: Arc<str>,
    fsm: SubprocessWatchdogFsm<SessionKey, TaskKey, PeerKey, ProjectKey>,
    raw_output_bytes: u64,
    meaningful_output_bytes: u64,
    tail_excerpt: String,
    last_sample: Option<ProcessTreeSample>,
    last_escaped: Vec<ProcessIdentity>,
}

#[derive(Debug)]
struct CachedHealth<SessionKey, TaskKey> {
    registration: Arc<str>,
    snapshot: Box<AgentHealthSnapshot<SessionKey, TaskKey>>,
}

/// Shared lock-free / fast-mutex snapshot state written by `DedicatedSamplerThread` and read
/// by Tokio RPC handlers & `DrainController` without ever blocking Tokio (`F1-C5`).
#[derive(Debug)]
struct WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey> {
    // One sample per live registration in publication order. The last sample represents
    // the session, even when several tasks were sampled on the same tick.
    health_by_session: BTreeMap<SessionKey, Vec<CachedHealth<SessionKey, TaskKey>>>,
    forensics_by_session:
        BTreeMap<SessionKey, Vec<ForensicBundle<SessionKey, PeerKey, ProjectKey>>>,
    explicit_hints: BTreeMap<SessionKey, ExplicitWaitHint>,
    grace_snoozes: BTreeMap<SessionKey, GraceSnooze>,
    snooze_extensions: BTreeMap<SessionKey, u32>,
    /// Keyed by `task_key` so multiple concurrent tasks per session (e.g. background task +
    /// foreground command) are all tracked independently for shutdown, drain, and teardown (`MF-4`).
    active_by_task: BTreeMap<Arc<str>, SupervisedTaskRegistration<SessionKey, TaskKey>>,
    escaped_by_task: BTreeMap<String, Vec<ProcessIdentity>>,
    incident_epoch: u64,
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey> Default
    for WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>
{
    fn default() -> Self {
        Self {
            health_by_session: BTreeMap::new(),
            forensics_by_session: BTreeMap::new(),
            explicit_hints: BTreeMap::new(),
            grace_snoozes: BTreeMap::new(),
            snooze_extensions: BTreeMap::new(),
            active_by_task: BTreeMap::new(),
            escaped_by_task: BTreeMap::new(),
            incident_epoch: 0,
        }
    }
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey>
    WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>
where
    SessionKey: Clone + Ord,
{
    fn register(&mut self, reg: SupervisedTaskRegistration<SessionKey, TaskKey>) -> Arc<str> {
        // A fresh allocation distinguishes registrations even if a key is reused.
        // BTreeMap::insert alone would keep the previous key allocation.
        self.unregister(&reg.task_key);
        let registration: Arc<str> = Arc::from(reg.task_key.as_str());
        self.active_by_task.insert(Arc::clone(&registration), reg);
        registration
    }

    fn unregister(&mut self, task_key: &str) {
        if let Some(reg) = self.active_by_task.remove(task_key)
            && let Some(samples) = self.health_by_session.get_mut(&reg.session_id)
        {
            samples.retain(|sample| sample.registration.as_ref() != task_key);
            if samples.is_empty() {
                self.health_by_session.remove(&reg.session_id);
            }
        }
    }

    fn publish_health(
        &mut self,
        registration: &Arc<str>,
        snapshot: Box<AgentHealthSnapshot<SessionKey, TaskKey>>,
    ) {
        // Sampling happens outside the lock. A reap can win even if the sampler's
        // unregister command is still queued or the queue was full.
        let Some((current, reg)) = self.active_by_task.get_key_value(registration) else {
            return;
        };
        if !Arc::ptr_eq(current, registration) {
            return;
        }
        let samples = self
            .health_by_session
            .entry(reg.session_id.clone())
            .or_default();
        samples.retain(|sample| !Arc::ptr_eq(&sample.registration, registration));
        samples.push(CachedHealth {
            registration: Arc::clone(registration),
            snapshot,
        });
    }
}

/// Dedicated OS sampling thread (1 thread outside Tokio's runtime & blocking pool, `F1-C5`).
struct DedicatedSamplerThread<SessionKey, TaskKey, PeerKey, ProjectKey> {
    cmd_tx: mpsc::SyncSender<SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey>>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey>
    DedicatedSamplerThread<SessionKey, TaskKey, PeerKey, ProjectKey>
where
    SessionKey: Clone + Ord + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    TaskKey: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    PeerKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    ProjectKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn spawn(
        tick_ms: u64,
        forensics_dir: PathBuf,
        shared: Arc<Mutex<WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>>>,
        shm_slot: Arc<SamplerShmSlot>,
        cgroup_mgr: Arc<CgroupV2Manager>,
        active_tasks: Arc<ActiveTasksStore<SessionKey, TaskKey>>,
        watchdog_config: SubprocessWatchdogConfig,
    ) -> Self {
        let (cmd_tx, cmd_rx) =
            mpsc::sync_channel::<SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey>>(256);
        let handle = std::thread::Builder::new()
            .name("proc-liveness-sampler".to_owned())
            .spawn(move || {
                run_sampler_loop(
                    cmd_rx,
                    Duration::from_millis(tick_ms.max(50)),
                    forensics_dir,
                    shared,
                    shm_slot,
                    cgroup_mgr,
                    active_tasks,
                    watchdog_config,
                );
            })
            .expect("spawn proc-liveness-sampler thread");
        Self {
            cmd_tx,
            handle: Mutex::new(Some(handle)),
        }
    }

    fn try_send(&self, cmd: SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey>) {
        let _ = self.cmd_tx.try_send(cmd);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_sampler_loop<SessionKey, TaskKey, PeerKey, ProjectKey>(
    cmd_rx: mpsc::Receiver<SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey>>,
    tick_interval: Duration,
    forensics_dir: PathBuf,
    shared: Arc<Mutex<WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>>>,
    shm_slot: Arc<SamplerShmSlot>,
    cgroup_mgr: Arc<CgroupV2Manager>,
    active_tasks: Arc<ActiveTasksStore<SessionKey, TaskKey>>,
    base_config: SubprocessWatchdogConfig,
) where
    SessionKey: Clone + Ord + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    TaskKey: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    PeerKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    ProjectKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let mut tasks: BTreeMap<String, TrackedSamplerTask<SessionKey, TaskKey, PeerKey, ProjectKey>> =
        BTreeMap::new();
    #[cfg(target_os = "linux")]
    let linux_sampler = linux_proc::LinuxProcSampler::new();
    #[cfg(target_os = "linux")]
    let mut linux_caches = linux_proc::LinuxTickCaches::default();
    #[cfg(target_os = "linux")]
    let worktree_inspector = linux_proc::LinuxWorktreeLivenessInspector::new();

    #[cfg(target_os = "macos")]
    let macos_sampler = macos_libproc::MacosLibprocSampler::new();
    #[cfg(target_os = "macos")]
    let mut macos_caches = macos_libproc::MacosTickCaches::default();
    #[cfg(target_os = "macos")]
    let worktree_inspector = macos_libproc::MacosWorktreeLivenessInspector::new();

    let mut last_tick = Instant::now();

    loop {
        let wait = tick_interval.saturating_sub(last_tick.elapsed());
        let recv_res = cmd_rx.recv_timeout(wait);
        let mut sample_now_waiters: Vec<mpsc::SyncSender<()>> = Vec::new();

        match recv_res {
            Ok(cmd) => {
                if handle_sampler_cmd(
                    cmd,
                    &mut tasks,
                    &forensics_dir,
                    &shared,
                    &cgroup_mgr,
                    &active_tasks,
                    &base_config,
                    #[cfg(target_os = "linux")]
                    &worktree_inspector,
                    #[cfg(target_os = "macos")]
                    &worktree_inspector,
                    &mut sample_now_waiters,
                ) {
                    break;
                }
                // Drain any additional queued commands before sampling.
                let mut should_exit = false;
                while let Ok(more) = cmd_rx.try_recv() {
                    if handle_sampler_cmd(
                        more,
                        &mut tasks,
                        &forensics_dir,
                        &shared,
                        &cgroup_mgr,
                        &active_tasks,
                        &base_config,
                        #[cfg(target_os = "linux")]
                        &worktree_inspector,
                        #[cfg(target_os = "macos")]
                        &worktree_inspector,
                        &mut sample_now_waiters,
                    ) {
                        should_exit = true;
                        break;
                    }
                }
                if should_exit {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        if sample_now_waiters.is_empty() && last_tick.elapsed() < tick_interval {
            continue;
        }

        let tick_start = Instant::now();
        let now_ms = unix_now_ms();
        shm_slot
            .sampler_heartbeat_ms
            .store(now_ms, Ordering::Release);
        shm_slot
            .sampler_active_tasks
            .store(tasks.len() as u32, Ordering::Release);

        // Lazily sweep any deferred cgroup `rmdir` directories (`F1-H2`).
        let _ = cgroup_mgr.sweep_pending_rmdirs();

        #[cfg(target_os = "linux")]
        linux_caches.clear_for_tick();
        #[cfg(target_os = "macos")]
        macos_caches.clear_for_tick();

        let (hints_snap, snoozes_snap) = {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            (guard.explicit_hints.clone(), guard.grace_snoozes.clone())
        };

        for (task_key, tracked) in &mut tasks {
            let hint = hints_snap.get(&tracked.reg.session_id).copied();
            let snooze = snoozes_snap.get(&tracked.reg.session_id).cloned();

            #[cfg(target_os = "linux")]
            let (sample, escaped) = {
                let req = linux_proc::LinuxSampleRequest {
                    root: tracked.reg.root,
                    root_pgid: tracked.reg.root_pgid,
                    cgroup_path: tracked.reg.cgroup_path.clone(),
                    foreground_non_interactive: tracked.reg.foreground_non_interactive,
                    foreground_wait_ms: tracked.reg.foreground_wait_ms,
                    daemon_stdin_pipe: tracked.reg.daemon_stdin_pipe,
                    raw_output_bytes: tracked.raw_output_bytes,
                    meaningful_output_bytes: tracked.meaningful_output_bytes,
                    explicit_wait_hint: hint,
                    grace_snooze: snooze,
                    now_ms,
                };
                linux_sampler.sample_tree(
                    &req,
                    &mut linux_caches,
                    Some(&shm_slot.sampler_stat_d_skipped_total),
                )
            };

            #[cfg(target_os = "macos")]
            let (sample, escaped) = {
                let req = macos_libproc::MacosSampleRequest {
                    root: tracked.reg.root,
                    root_pgid: tracked.reg.root_pgid,
                    foreground_non_interactive: tracked.reg.foreground_non_interactive,
                    foreground_wait_ms: tracked.reg.foreground_wait_ms,
                    daemon_stdin_pipe: tracked.reg.daemon_stdin_pipe,
                    raw_output_bytes: tracked.raw_output_bytes,
                    meaningful_output_bytes: tracked.meaningful_output_bytes,
                    explicit_wait_hint: hint,
                    grace_snooze: snooze,
                    now_ms,
                };
                macos_sampler.sample_tree(&req, &mut macos_caches)
            };

            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let (sample, escaped): (ProcessTreeSample, Vec<ProcessIdentity>) = (
                ProcessTreeSample {
                    sampled_at_ms: now_ms,
                    root: tracked.reg.root,
                    root_exited: false,
                    completeness: crate::types::SignalCompleteness::Partial,
                    tree_truncated: false,
                    foreground_non_interactive: tracked.reg.foreground_non_interactive,
                    foreground_wait_ms: tracked.reg.foreground_wait_ms,
                    daemon_stdin_pipe: tracked.reg.daemon_stdin_pipe,
                    raw_output_bytes: tracked.raw_output_bytes,
                    meaningful_output_bytes: tracked.meaningful_output_bytes,
                    explicit_wait_hint: hint,
                    grace_snooze: snooze,
                    nodes: BTreeMap::new(),
                    pressure: crate::classifier::PressureSample::default(),
                },
                Vec::new(),
            );

            if escaped != tracked.last_escaped {
                tracked.last_escaped = escaped.clone();
                let _ = active_tasks.update_escaped_descendants(task_key, escaped.clone());
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                guard.escaped_by_task.insert(task_key.clone(), escaped);
            }

            let actions = tracked.fsm.on_sample(&sample);
            tracked.last_sample = Some(sample);

            for action in actions {
                match action {
                    WatchdogAction::EmitHealth(mut health) => {
                        health.containment = Some(cgroup_mgr.mode().as_str().to_owned());
                        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                        guard.publish_health(&tracked.registration, health);
                    }
                    WatchdogAction::CaptureForensics {
                        cause,
                        fault_class,
                        deduplicated_tail,
                    } => {
                        let epoch = {
                            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                            guard.incident_epoch = guard.incident_epoch.saturating_add(1);
                            guard.incident_epoch
                        };
                        let bundle_id = format!("for-{}-{}", tracked.reg.task_key, epoch);
                        let tail = if deduplicated_tail.is_empty() {
                            tracked.tail_excerpt.as_str()
                        } else {
                            deduplicated_tail.as_str()
                        };
                        let mem_bundle = build_forensic_bundle_in_memory(
                            bundle_id,
                            tracked.reg.session_id.clone(),
                            None,
                            None,
                            epoch,
                            now_ms,
                            fault_class,
                            Some(cause.enforcement_track()),
                            format!(
                                "watchdog detected {} ({})",
                                cause.as_str(),
                                fault_class.short_label()
                            ),
                            tracked.last_sample.as_ref(),
                            tail,
                            cgroup_mgr.mode().as_str(),
                            DEFAULT_FORENSIC_MAX_BYTES,
                        );
                        let persisted =
                            persist_forensic_bundle_or_degrade(&forensics_dir, mem_bundle);
                        tracked.fsm.on_forensics_captured(persisted.clone());
                        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                        let list = guard
                            .forensics_by_session
                            .entry(tracked.reg.session_id.clone())
                            .or_default();
                        list.push(persisted);
                        if list.len() > 16 {
                            list.remove(0);
                        }
                    }
                    _ => {
                        // Strictly Observe mode by default; destructive teardown only via explicit
                        // RPC (`agent.unstick`), `daemon.drain` eviction, or explicit Enforce arming.
                    }
                }
            }
        }

        let elapsed_us = tick_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        shm_slot
            .sampler_last_tick_duration_us
            .store(elapsed_us, Ordering::Release);
        shm_slot
            .sampler_heartbeat_ms
            .store(unix_now_ms(), Ordering::Release);
        for tx in sample_now_waiters {
            let _ = tx.send(());
        }
        last_tick = Instant::now();
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_sampler_cmd<SessionKey, TaskKey, PeerKey, ProjectKey>(
    cmd: SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey>,
    tasks: &mut BTreeMap<String, TrackedSamplerTask<SessionKey, TaskKey, PeerKey, ProjectKey>>,
    forensics_dir: &Path,
    shared: &Arc<Mutex<WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>>>,
    cgroup_mgr: &Arc<CgroupV2Manager>,
    active_tasks: &Arc<ActiveTasksStore<SessionKey, TaskKey>>,
    base_config: &SubprocessWatchdogConfig,
    #[cfg(target_os = "linux")] worktree_inspector: &linux_proc::LinuxWorktreeLivenessInspector,
    #[cfg(target_os = "macos")] worktree_inspector: &macos_libproc::MacosWorktreeLivenessInspector,
    sample_now_waiters: &mut Vec<mpsc::SyncSender<()>>,
) -> bool
where
    SessionKey: Clone + Ord + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    TaskKey: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    PeerKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    ProjectKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    match cmd {
        SamplerCommand::Shutdown => return true,
        SamplerCommand::RegisterTask(reg, registration) => {
            let record = ActiveTaskRecord {
                task_key: reg.task_key.clone(),
                session_id: reg.session_id.clone(),
                task_id: reg.task_id.clone(),
                root: reg.root,
                root_pgid: reg.root_pgid,
                proc_tag: reg.proc_tag.clone(),
                cgroup_path: reg
                    .cgroup_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                escaped_descendants: Vec::new(),
                started_at_ms: reg.started_at_ms,
            };
            let _ = active_tasks.upsert(record);
            let mut cfg = base_config.clone();
            if reg.max_wall_ms.is_some() {
                cfg.liveness.max_wall_ms = reg.max_wall_ms;
            }
            let mut fsm =
                SubprocessWatchdogFsm::new(reg.session_id.clone(), reg.started_at_ms, cfg);
            if let Some(tid) = reg.task_id.clone() {
                fsm.promote_to_background(tid);
            }
            let key = reg.task_key.clone();
            tasks.insert(
                key,
                TrackedSamplerTask {
                    reg: *reg,
                    registration,
                    fsm,
                    raw_output_bytes: 0,
                    meaningful_output_bytes: 0,
                    tail_excerpt: String::new(),
                    last_sample: None,
                    last_escaped: Vec::new(),
                },
            );
        }
        SamplerCommand::UnregisterTask {
            task_key,
            cgroup_path,
        } => {
            tasks.remove(&task_key);
            let _ = active_tasks.remove(&task_key);
            if let Some(cg) = cgroup_path {
                let _ = cgroup_mgr.poll_populated_zero_and_rmdir(&cg, 100);
            }
        }
        SamplerCommand::PromoteToBackground { task_key, task_id } => {
            if let Some(t) = tasks.get_mut(&task_key) {
                t.reg.foreground_non_interactive = false;
                t.reg.task_id = Some(task_id.clone());
                t.fsm.promote_to_background(task_id);
            }
        }
        SamplerCommand::UpdateOutput {
            task_key,
            raw_bytes_total,
            meaningful_bytes_total,
            tail_excerpt,
        } => {
            if let Some(t) = tasks.get_mut(&task_key) {
                t.raw_output_bytes = raw_bytes_total;
                t.meaningful_output_bytes = meaningful_bytes_total;
                t.tail_excerpt = tail_excerpt;
            }
        }
        SamplerCommand::SetExplicitWaitHint { session_id, hint } => {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            match hint {
                Some(h) => {
                    guard.explicit_hints.insert(session_id, h);
                }
                None => {
                    guard.explicit_hints.remove(&session_id);
                }
            }
        }
        SamplerCommand::SetGraceSnooze { session_id, snooze } => {
            for t in tasks.values_mut() {
                if t.reg.session_id == session_id {
                    t.fsm.set_grace_snooze(snooze.clone());
                }
            }
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            match snooze {
                Some(s) => {
                    guard.grace_snoozes.insert(session_id, s);
                }
                None => {
                    guard.grace_snoozes.remove(&session_id);
                }
            }
        }
        SamplerCommand::CaptureForensics {
            session_id,
            fault_class,
            summary,
            reply_tx,
        } => {
            let tracked = tasks.values().find(|t| t.reg.session_id == session_id);
            let now_ms = unix_now_ms();
            let epoch = {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                guard.incident_epoch = guard.incident_epoch.saturating_add(1);
                guard.incident_epoch
            };
            let bundle_id = format!("for-{}-{}", session_id.as_ref(), epoch);
            let tail = tracked.map(|t| t.tail_excerpt.as_str()).unwrap_or_default();
            let mem_bundle = build_forensic_bundle_in_memory(
                bundle_id,
                session_id.clone(),
                None,
                None,
                epoch,
                now_ms,
                fault_class,
                None,
                summary,
                tracked.and_then(|t| t.last_sample.as_ref()),
                tail,
                cgroup_mgr.mode().as_str(),
                DEFAULT_FORENSIC_MAX_BYTES,
            );
            let persisted = persist_forensic_bundle_or_degrade(forensics_dir, mem_bundle);
            {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let list = guard.forensics_by_session.entry(session_id).or_default();
                list.push(persisted.clone());
                if list.len() > 16 {
                    list.remove(0);
                }
            }
            reply_tx.send(persisted);
        }
        SamplerCommand::CheckWorktreeInUse {
            worktree_root,
            session_id,
            reply_tx,
        } => {
            #[cfg(target_os = "linux")]
            {
                let tracked_list: Vec<linux_proc::TrackedWorktreeTask> = tasks
                    .values()
                    .map(|t| linux_proc::TrackedWorktreeTask {
                        task_id: t
                            .reg
                            .task_id
                            .as_ref()
                            .map(|id| id.as_ref().to_owned())
                            .unwrap_or_else(|| t.reg.task_key.clone()),
                        pid: t.reg.root.pid,
                        start_token: t.reg.root.start_token,
                        comm: "bash".to_owned(),
                        cwd: t.reg.cwd.clone(),
                        cgroup_path: t.reg.cgroup_path.clone(),
                    })
                    .collect();
                worktree_inspector.set_tracked_tasks(tracked_list);
                let res = worktree_inspector.check_worktree_in_use(&worktree_root, &session_id);
                let _ = reply_tx.send(res);
            }
            #[cfg(target_os = "macos")]
            {
                let tracked_list: Vec<macos_libproc::MacosTrackedWorktreeTask> = tasks
                    .values()
                    .map(|t| macos_libproc::MacosTrackedWorktreeTask {
                        task_id: t
                            .reg
                            .task_id
                            .as_ref()
                            .map(|id| id.as_ref().to_owned())
                            .unwrap_or_else(|| t.reg.task_key.clone()),
                        pid: t.reg.root.pid,
                        start_token: t.reg.root.start_token,
                        comm: "bash".to_owned(),
                        cwd: t.reg.cwd.clone(),
                    })
                    .collect();
                worktree_inspector.set_tracked_tasks(tracked_list);
                let res = worktree_inspector.check_worktree_in_use(&worktree_root, &session_id);
                let _ = reply_tx.send(res);
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                let _ = (worktree_root, session_id);
                let _ = reply_tx.send(Ok(WorktreeLivenessCheck::Clear));
            }
        }
        SamplerCommand::SampleNow { reply_tx } => {
            sample_now_waiters.push(reply_tx);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// ProcessWatchdogRegistry (`#6 §6.1`, owned by `OsProcessRunner`)
// ---------------------------------------------------------------------------

/// Registry coordinating OS containment, `DedicatedSamplerThread`, `ActiveTasksStore`,
/// `ForensicWriter`, and `GraduatedTeardownEngine` for all active daemon subprocesses.
///
/// Strictly defaults to [`WatchdogMode::Observe`] / [`EnforcementMode::Observe`].
pub struct ProcessWatchdogRegistry<
    SessionKey = String,
    TaskKey = String,
    PeerKey = String,
    ProjectKey = String,
> {
    home_dir: PathBuf,
    forensics_dir: PathBuf,
    guard: KillSafetyGuard,
    cgroup_mgr: Arc<CgroupV2Manager>,
    active_tasks: Arc<ActiveTasksStore<SessionKey, TaskKey>>,
    shm_slot: Arc<SamplerShmSlot>,
    shared: Arc<Mutex<WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>>>,
    sampler: DedicatedSamplerThread<SessionKey, TaskKey, PeerKey, ProjectKey>,
    watchdog_mode: WatchdogMode,
    enforcement_mode: EnforcementMode,
    max_snooze_extensions: u32,
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey> std::fmt::Debug
    for ProcessWatchdogRegistry<SessionKey, TaskKey, PeerKey, ProjectKey>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessWatchdogRegistry")
            .field("home_dir", &self.home_dir)
            .field("containment", &self.cgroup_mgr.mode())
            .field("watchdog_mode", &self.watchdog_mode)
            .field("enforcement_mode", &self.enforcement_mode)
            .finish()
    }
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey> Drop
    for ProcessWatchdogRegistry<SessionKey, TaskKey, PeerKey, ProjectKey>
{
    fn drop(&mut self) {
        let _ = self.sampler.cmd_tx.send(SamplerCommand::Shutdown);
        if let Some(h) = self
            .sampler
            .handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = h.join();
        }
    }
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey>
    ProcessWatchdogRegistry<SessionKey, TaskKey, PeerKey, ProjectKey>
where
    SessionKey: Clone + Ord + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    TaskKey: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    PeerKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    ProjectKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    /// Initialize a real OS watchdog registry rooted at `home_dir` (strictly `Observe` mode).
    pub fn new(home_dir: PathBuf) -> Self {
        let cfg = SubprocessWatchdogConfig::default();
        assert_eq!(cfg.watchdog_mode, WatchdogMode::Observe);
        assert_eq!(cfg.enforcement_mode, EnforcementMode::Observe);
        Self::new_with_config(home_dir, cfg, DEFAULT_SAMPLER_TICK_MS)
    }

    /// Initialize a real OS watchdog registry with an explicit [`SubprocessWatchdogConfig`] and
    /// sampler tick interval (ms).
    pub fn new_with_config(home_dir: PathBuf, cfg: SubprocessWatchdogConfig, tick_ms: u64) -> Self {
        let forensics_dir = home_dir.join("forensics");
        let daemon_pid_file = Some(home_dir.join("daemon.pid"));
        let guard = KillSafetyGuard::for_current_process(daemon_pid_file);
        let cgroup_mgr = Arc::new(CgroupV2Manager::probe_and_init());
        let active_tasks = Arc::new(ActiveTasksStore::new(&home_dir));
        let shm_slot = Arc::new(SamplerShmSlot::new());
        let shared = Arc::new(Mutex::new(WatchdogSharedState::default()));

        let sampler = DedicatedSamplerThread::spawn(
            tick_ms.max(10),
            forensics_dir.clone(),
            Arc::clone(&shared),
            Arc::clone(&shm_slot),
            Arc::clone(&cgroup_mgr),
            Arc::clone(&active_tasks),
            cfg.clone(),
        );

        Self {
            home_dir,
            forensics_dir,
            guard,
            cgroup_mgr,
            active_tasks,
            shm_slot,
            shared,
            sampler,
            watchdog_mode: cfg.watchdog_mode,
            enforcement_mode: cfg.enforcement_mode,
            max_snooze_extensions: cfg.max_snooze_extensions,
        }
    }

    pub fn cgroup_manager(&self) -> &CgroupV2Manager {
        &self.cgroup_mgr
    }

    pub fn kill_safety_guard(&self) -> &KillSafetyGuard {
        &self.guard
    }

    pub fn shm_slot(&self) -> Arc<SamplerShmSlot> {
        Arc::clone(&self.shm_slot)
    }

    pub fn active_tasks_store(&self) -> &ActiveTasksStore<SessionKey, TaskKey> {
        &self.active_tasks
    }

    pub fn forensics_dir(&self) -> &Path {
        &self.forensics_dir
    }

    pub fn watchdog_mode(&self) -> WatchdogMode {
        self.watchdog_mode
    }

    pub fn enforcement_mode(&self) -> EnforcementMode {
        self.enforcement_mode
    }

    /// Cold-boot orphan reaper (`DaemonState::initialize`, `F1-H7`).
    pub fn reap_active_tasks_on_boot(&self) -> BootReapReport {
        GraduatedTeardownEngine::reap_active_tasks_on_boot(
            &self.active_tasks,
            &self.guard,
            &self.cgroup_mgr,
        )
    }

    /// Register a newly spawned `bash` child for containment, sampling, and `active_tasks.json`.
    /// Persists `active_tasks.json` off Tokio worker threads (`DedicatedSamplerThread`, `MF-5`).
    pub fn register_task(&self, reg: SupervisedTaskRegistration<SessionKey, TaskKey>) {
        let registration = self
            .shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .register(reg.clone());
        if let Err(mpsc::TrySendError::Full(SamplerCommand::RegisterTask(reg, _))) = self
            .sampler
            .cmd_tx
            .try_send(SamplerCommand::RegisterTask(Box::new(reg), registration))
        {
            let active_tasks = Arc::clone(&self.active_tasks);
            let record = ActiveTaskRecord {
                task_key: reg.task_key.clone(),
                session_id: reg.session_id.clone(),
                task_id: reg.task_id.clone(),
                root: reg.root,
                root_pgid: reg.root_pgid,
                proc_tag: reg.proc_tag.clone(),
                cgroup_path: reg
                    .cgroup_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                escaped_descendants: Vec::new(),
                started_at_ms: reg.started_at_ms,
            };
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn_blocking(move || {
                    let _ = active_tasks.upsert(record);
                });
            } else {
                let _ = active_tasks.upsert(record);
            }
        }
    }

    /// Return tracked escaped descendants (`setsid()`/`setpgid()`) for `task_key` (`MF-3`).
    pub fn escaped_descendants_for_task(&self, task_key: &str) -> Vec<ProcessIdentity> {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .escaped_by_task
            .get(task_key)
            .cloned()
            .unwrap_or_default()
    }

    /// Return all active supervised task registrations for `session_id` (`MF-4`).
    pub fn active_tasks_for_session(
        &self,
        session_id: &SessionKey,
    ) -> Vec<SupervisedTaskRegistration<SessionKey, TaskKey>> {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active_by_task
            .values()
            .filter(|r| &r.session_id == session_id)
            .cloned()
            .collect()
    }

    /// Promote an existing foreground supervised task to a background `TaskKey`.
    pub fn promote_task_to_background(&self, task_key: &str, task_id: TaskKey) {
        {
            let mut guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(reg) = guard.active_by_task.get_mut(task_key) {
                reg.task_id = Some(task_id.clone());
                reg.foreground_non_interactive = false;
            }
        }
        self.sampler.try_send(SamplerCommand::PromoteToBackground {
            task_key: task_key.to_owned(),
            task_id,
        });
    }

    /// Update live output counters (`raw_bytes_total` vs `meaningful_bytes_total`, `F1-C1`).
    pub fn update_task_output(
        &self,
        task_key: &str,
        raw_bytes_total: u64,
        meaningful_bytes_total: u64,
        tail_excerpt: String,
    ) {
        self.sampler.try_send(SamplerCommand::UpdateOutput {
            task_key: task_key.to_owned(),
            raw_bytes_total,
            meaningful_bytes_total,
            tail_excerpt,
        });
    }

    /// Unregister a reaped subprocess and dispatch `active_tasks.json` removal + cgroup cleanup
    /// onto `DedicatedSamplerThread` so Tokio worker threads NEVER block (`MF-5`). Also clears
    /// `until_tool_exit` grace snoozes and resets `snooze_extensions` on tool exit (`MF-4`).
    pub fn unregister_task(
        &self,
        task_key: &str,
        session_id: &SessionKey,
        cgroup_path: Option<&Path>,
    ) {
        let cleared_until_exit = {
            let mut guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            guard.unregister(task_key);
            guard.escaped_by_task.remove(task_key);
            guard.snooze_extensions.remove(session_id);
            let had_until_exit = guard
                .grace_snoozes
                .get(session_id)
                .is_some_and(|s| s.until_tool_exit);
            if had_until_exit {
                guard.grace_snoozes.remove(session_id);
            }
            had_until_exit
        };
        if cleared_until_exit {
            self.sampler.try_send(SamplerCommand::SetGraceSnooze {
                session_id: session_id.clone(),
                snooze: None,
            });
        }
        let cg_owned = cgroup_path.map(Path::to_path_buf);
        if let Err(mpsc::TrySendError::Full(_)) =
            self.sampler
                .cmd_tx
                .try_send(SamplerCommand::UnregisterTask {
                    task_key: task_key.to_owned(),
                    cgroup_path: cg_owned.clone(),
                })
        {
            let active_tasks = Arc::clone(&self.active_tasks);
            let cgroup_mgr = Arc::clone(&self.cgroup_mgr);
            let tk = task_key.to_owned();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn_blocking(move || {
                    let _ = active_tasks.remove(&tk);
                    if let Some(cg) = cg_owned {
                        let _ = cgroup_mgr.poll_populated_zero_and_rmdir(&cg, 100);
                    }
                });
            } else {
                let _ = active_tasks.remove(&tk);
                if let Some(cg) = cg_owned {
                    let _ = cgroup_mgr.poll_populated_zero_and_rmdir(&cg, 100);
                }
            }
        }
    }

    /// Lock-free / non-blocking health snapshot read for `DrainController` & `agent.health`.
    pub fn snapshot_health(
        &self,
        session_id: &SessionKey,
    ) -> Option<AgentHealthSnapshot<SessionKey, TaskKey>> {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .health_by_session
            .get(session_id)
            .and_then(|samples| samples.last())
            .map(|sample| (*sample.snapshot).clone())
    }

    /// Return all tracked session health snapshots.
    pub fn list_health(&self) -> Vec<AgentHealthSnapshot<SessionKey, TaskKey>> {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .health_by_session
            .values()
            .filter_map(|samples| samples.last())
            .map(|sample| (*sample.snapshot).clone())
            .collect()
    }

    /// Look up the latest (or specific `bundle_id`) [`ForensicBundle`] from memory or disk.
    pub fn latest_forensic(
        &self,
        session_id: &SessionKey,
        bundle_id: Option<&str>,
    ) -> Option<ForensicBundle<SessionKey, PeerKey, ProjectKey>> {
        {
            let guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(list) = guard.forensics_by_session.get(session_id) {
                if let Some(id) = bundle_id {
                    if let Some(found) = list.iter().find(|b| b.bundle_id == id) {
                        return Some(found.clone());
                    }
                } else if let Some(last) = list.last() {
                    return Some(last.clone());
                }
            }
        }
        load_forensic_bundle(&self.forensics_dir, session_id, bundle_id)
            .ok()
            .flatten()
    }

    /// Arm or clear Rule 0 [`ExplicitWaitHint`] (`SwarmYieldWait`, `InboxCardBlocked`, `GraceSnoozeActive`).
    pub fn set_explicit_wait_hint(&self, session_id: &SessionKey, hint: Option<ExplicitWaitHint>) {
        self.sampler.try_send(SamplerCommand::SetExplicitWaitHint {
            session_id: session_id.clone(),
            hint,
        });
    }

    /// Apply a bounded operator `GraceSnooze` extension (`agent.snooze_grace`, `F1-H5`).
    pub fn snooze_grace(
        &self,
        session_id: &SessionKey,
        duration_ms: Option<u64>,
        until_tool_exit: bool,
        reason: Option<String>,
        now_ms: u64,
    ) -> Result<GraceSnooze, String> {
        let snooze = {
            let mut guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            let used = guard
                .snooze_extensions
                .get(session_id)
                .copied()
                .unwrap_or(0);
            if used >= self.max_snooze_extensions {
                return Err(format!(
                    "grace snooze extension cap ({}) exhausted for session '{}'",
                    self.max_snooze_extensions,
                    session_id.as_ref()
                ));
            }
            let snooze_until_ms = if until_tool_exit {
                None
            } else {
                let delta = duration_ms.unwrap_or(60_000);
                let base = guard
                    .grace_snoozes
                    .get(session_id)
                    .and_then(|s| s.snooze_until_ms)
                    .map_or(now_ms, |prev| prev.max(now_ms));
                Some(base.saturating_add(delta))
            };
            let s = GraceSnooze {
                snooze_until_ms,
                until_tool_exit,
                reason,
            };
            guard
                .snooze_extensions
                .insert(session_id.clone(), used.saturating_add(1));
            guard.grace_snoozes.insert(session_id.clone(), s.clone());
            s
        };
        self.sampler.try_send(SamplerCommand::SetGraceSnooze {
            session_id: session_id.clone(),
            snooze: Some(snooze.clone()),
        });
        Ok(snooze)
    }

    fn degraded_timeout_bundle(
        &self,
        session_id: &SessionKey,
        fault_class: FaultClass,
        summary: String,
    ) -> ForensicBundle<SessionKey, PeerKey, ProjectKey> {
        let now_ms = unix_now_ms();
        let mut degraded = build_forensic_bundle_in_memory(
            format!("for-timeout-{}-{now_ms}", session_id.as_ref()),
            session_id.clone(),
            None,
            None,
            0,
            now_ms,
            fault_class,
            None,
            summary,
            None,
            "",
            self.cgroup_mgr.mode().as_str(),
            DEFAULT_FORENSIC_MAX_BYTES,
        );
        degraded.status = ForensicCaptureStatus::Degraded {
            reason: format!(
                "forensic capture timed out after {}ms",
                DEFAULT_FORENSIC_CAPTURE_TIMEOUT_MS
            ),
        };
        degraded
    }

    /// Trigger an immediate forensic capture on `DedicatedSamplerThread` with bounded timeout (`F1-C5`).
    pub fn capture_forensics_bounded(
        &self,
        session_id: &SessionKey,
        fault_class: FaultClass,
        summary: String,
    ) -> ForensicBundle<SessionKey, PeerKey, ProjectKey> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let sent = self
            .sampler
            .cmd_tx
            .try_send(SamplerCommand::CaptureForensics {
                session_id: session_id.clone(),
                fault_class,
                summary: summary.clone(),
                reply_tx: ForensicReply::Sync(reply_tx),
            })
            .is_ok();
        if sent
            && let Ok(bundle) =
                reply_rx.recv_timeout(Duration::from_millis(DEFAULT_FORENSIC_CAPTURE_TIMEOUT_MS))
        {
            return bundle;
        }
        self.degraded_timeout_bundle(session_id, fault_class, summary)
    }

    /// Async non-blocking variant of [`Self::capture_forensics_bounded`] using `tokio::sync::oneshot`
    /// + `tokio::time::timeout` so Tokio worker threads NEVER block (`MF-5`).
    pub async fn capture_forensics_bounded_async(
        &self,
        session_id: &SessionKey,
        fault_class: FaultClass,
        summary: String,
    ) -> ForensicBundle<SessionKey, PeerKey, ProjectKey> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let sent = self
            .sampler
            .cmd_tx
            .try_send(SamplerCommand::CaptureForensics {
                session_id: session_id.clone(),
                fault_class,
                summary: summary.clone(),
                reply_tx: ForensicReply::Async(reply_tx),
            })
            .is_ok();
        if sent
            && let Ok(Ok(bundle)) = tokio::time::timeout(
                Duration::from_millis(DEFAULT_FORENSIC_CAPTURE_TIMEOUT_MS),
                reply_rx,
            )
            .await
        {
            return bundle;
        }
        self.degraded_timeout_bundle(session_id, fault_class, summary)
    }

    /// Non-destructive Stage-4 nudge: sends `SIGCONT` if target is untraced `STAT T`, triggers a
    /// fresh sampler tick, and returns a status summary (`agent.nudge`).
    pub fn nudge_session_subprocess(
        &self,
        session_id: &SessionKey,
    ) -> Result<String, LivenessError> {
        let active: Vec<SupervisedTaskRegistration<SessionKey, TaskKey>> = self
            .shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active_by_task
            .values()
            .filter(|r| &r.session_id == session_id)
            .cloned()
            .collect();
        if active.is_empty() {
            return Ok("no_active_subprocess".to_owned());
        }
        #[cfg(target_os = "linux")]
        let woke_stopped = {
            let mut woke = false;
            for reg in &active {
                if let Ok(st) = linux_proc::read_proc_stat(reg.root.pid)
                    && st.state_char == 'T'
                {
                    let (tracer, _) = linux_proc::read_proc_status_fields(reg.root.pid);
                    if tracer == Sampled::Available(0)
                        && self.guard.verify_pgid_safe(reg.root_pgid).is_ok()
                    {
                        let own_uid = unsafe { libc::geteuid() };
                        let _ = linux_proc::pidfd_send_verified_signal(
                            reg.root.pid,
                            reg.root.start_token,
                            own_uid,
                            libc::SIGCONT,
                        );
                        woke = true;
                    }
                }
            }
            woke
        };
        #[cfg(not(target_os = "linux"))]
        let woke_stopped = false;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let _ = self
            .sampler
            .cmd_tx
            .try_send(SamplerCommand::SampleNow { reply_tx });
        let _ = reply_rx.recv_timeout(Duration::from_millis(250));
        if woke_stopped {
            Ok("sigcont_woke_stopped_process".to_owned())
        } else {
            Ok("soft_nudge_recorded".to_owned())
        }
    }

    /// Stage-3 Forensics (with `Degraded` fallback) -> Stage-5 `GraduatedTeardownEngine` eviction
    /// for ALL active supervised tasks belonging to `session_id` (`MF-4`, `MF-5`).
    pub async fn evict_task_for_drain(
        &self,
        session_id: &SessionKey,
        grace_ms: u64,
    ) -> Result<DrainEvictOutcome<SessionKey, TaskKey, PeerKey, ProjectKey>, LivenessError> {
        let active_list: Vec<(
            SupervisedTaskRegistration<SessionKey, TaskKey>,
            Vec<ProcessIdentity>,
        )> = {
            let guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .active_by_task
                .values()
                .filter(|r| &r.session_id == session_id)
                .map(|r| {
                    let esc = guard
                        .escaped_by_task
                        .get(&r.task_key)
                        .cloned()
                        .unwrap_or_default();
                    (r.clone(), esc)
                })
                .collect()
        };

        if active_list.is_empty() {
            return Ok(DrainEvictOutcome {
                session_id: session_id.clone(),
                task_id: None,
                evicted: false,
                teardown_outcome: "no_active_task".to_owned(),
                forensic: None,
                d_state_survivor_pids: Vec::new(),
            });
        }

        let summary_keys: Vec<String> = active_list
            .iter()
            .map(|(r, _)| r.task_key.clone())
            .collect();

        // Stage 3: Pre-kill forensic capture off Tokio worker thread (`oneshot` + timeout, `MF-5`).
        let forensic = self
            .capture_forensics_bounded_async(
                session_id,
                FaultClass::ToolSubprocessWedged,
                format!("evicting subprocess task(s) [{}]", summary_keys.join(", ")),
            )
            .await;

        let mut any_evicted = false;
        let mut last_task_id = None;
        let mut summaries = Vec::new();
        let mut d_state_survivor_pids = Vec::new();

        for (reg, escaped) in active_list {
            let guard_clone = self.guard.clone();
            let cgroup_mgr = Arc::clone(&self.cgroup_mgr);
            let root = reg.root;
            let root_pgid = reg.root_pgid;
            let cg_path = reg.cgroup_path.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                GraduatedTeardownEngine::terminate_tree_blocking(
                    root,
                    root_pgid,
                    cg_path.as_deref(),
                    &escaped,
                    grace_ms,
                    &guard_clone,
                    &cgroup_mgr,
                )
            })
            .await
            .map_err(|err| LivenessError::Process(format!("teardown join failed: {err}")))?;

            d_state_survivor_pids.extend(outcome.d_state_survivors());
            let evicted = !matches!(outcome, TeardownOutcome::GuardRefused(_));
            if evicted {
                any_evicted = true;
                self.unregister_task(&reg.task_key, session_id, reg.cgroup_path.as_deref());
            }
            if reg.task_id.is_some() {
                last_task_id = reg.task_id;
            }
            summaries.push(outcome.as_summary());
        }

        Ok(DrainEvictOutcome {
            session_id: session_id.clone(),
            task_id: last_task_id,
            evicted: any_evicted,
            teardown_outcome: summaries.join("; "),
            forensic: Some(forensic),
            d_state_survivor_pids,
        })
    }

    /// Terminate all active supervised tasks during `DaemonState::shutdown()` (guarded by
    /// `KillSafetyGuard` so detached upgrade workers & replacement daemons are immune, `F1-C3`).
    pub async fn terminate_all_active_tasks_on_shutdown(&self, grace_ms: u64) {
        let active_list: Vec<(
            SupervisedTaskRegistration<SessionKey, TaskKey>,
            Vec<ProcessIdentity>,
        )> = {
            let guard = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .active_by_task
                .values()
                .map(|r| {
                    let esc = guard
                        .escaped_by_task
                        .get(&r.task_key)
                        .cloned()
                        .unwrap_or_default();
                    (r.clone(), esc)
                })
                .collect()
        };

        for (reg, escaped) in active_list {
            let guard_clone = self.guard.clone();
            let cgroup_mgr = Arc::clone(&self.cgroup_mgr);
            let cg_path = reg.cgroup_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                GraduatedTeardownEngine::terminate_tree_blocking(
                    reg.root,
                    reg.root_pgid,
                    cg_path.as_deref(),
                    &escaped,
                    grace_ms,
                    &guard_clone,
                    &cgroup_mgr,
                )
            })
            .await;
            self.unregister_task(&reg.task_key, &reg.session_id, reg.cgroup_path.as_deref());
        }
    }

    /// Dispatch a fail-closed worktree liveness check onto `DedicatedSamplerThread` (`#11 §1.2`).
    pub fn check_worktree_in_use_sync<S: AsRef<str> + ?Sized>(
        &self,
        worktree_root: &str,
        session_id: &S,
    ) -> Result<WorktreeLivenessCheck, LivenessError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.sampler
            .cmd_tx
            .send(SamplerCommand::CheckWorktreeInUse {
                worktree_root: worktree_root.to_owned(),
                session_id: session_id.as_ref().to_owned(),
                reply_tx,
            })
            .map_err(|_| {
                LivenessError::Process("liveness sampler thread disconnected".to_owned())
            })?;
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| LivenessError::Process("worktree liveness check timed out".to_owned()))?
    }

    /// Force one synchronous sampler tick (useful in tests & `agent.health --refresh`).
    pub fn sample_now_sync(&self) {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self
            .sampler
            .cmd_tx
            .send(SamplerCommand::SampleNow { reply_tx })
            .is_ok()
        {
            let _ = reply_rx.recv_timeout(Duration::from_secs(2));
        }
    }

    /// Construct a detached registry with a single-slot command receiver for deterministic
    /// registration/health-publication fencing tests.
    #[doc(hidden)]
    pub fn new_detached_for_test(
        home_dir: &Path,
    ) -> (
        Self,
        DetachedSamplerHarness<SessionKey, TaskKey, PeerKey, ProjectKey>,
    ) {
        let (cmd_tx, commands) = mpsc::sync_channel(1);
        let shared = Arc::new(Mutex::new(WatchdogSharedState::default()));
        let registry = Self {
            home_dir: home_dir.to_owned(),
            forensics_dir: home_dir.join("forensics"),
            guard: KillSafetyGuard::for_current_process(None),
            cgroup_mgr: Arc::new(CgroupV2Manager::non_cgroup()),
            active_tasks: Arc::new(ActiveTasksStore::new(home_dir)),
            shm_slot: Arc::default(),
            shared: Arc::clone(&shared),
            sampler: DedicatedSamplerThread {
                cmd_tx,
                handle: Mutex::new(None),
            },
            watchdog_mode: WatchdogMode::Observe,
            enforcement_mode: EnforcementMode::Observe,
            max_snooze_extensions: SubprocessWatchdogConfig::default().max_snooze_extensions,
        };
        (registry, DetachedSamplerHarness { commands, shared })
    }
}

/// Deterministic test harness for inspecting queued sampler commands and publishing fenced
/// health snapshots against a detached [`ProcessWatchdogRegistry`].
#[doc(hidden)]
pub struct DetachedSamplerHarness<SessionKey, TaskKey, PeerKey, ProjectKey> {
    commands: mpsc::Receiver<SamplerCommand<SessionKey, TaskKey, PeerKey, ProjectKey>>,
    shared: Arc<Mutex<WatchdogSharedState<SessionKey, TaskKey, PeerKey, ProjectKey>>>,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplerCommandKind {
    RegisterTask,
    UnregisterTask,
    PromoteToBackground,
    UpdateOutput,
    SetExplicitWaitHint,
    SetGraceSnooze,
    CaptureForensics,
    CheckWorktreeInUse,
    SampleNow,
    Shutdown,
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey>
    DetachedSamplerHarness<SessionKey, TaskKey, PeerKey, ProjectKey>
where
    SessionKey: Clone + Ord,
{
    pub fn recv_registration(&self) -> Arc<str> {
        let SamplerCommand::RegisterTask(_, registration) = self
            .commands
            .try_recv()
            .expect("expected queued RegisterTask command")
        else {
            panic!("expected RegisterTask command");
        };
        registration
    }

    pub fn try_recv_kind(&self) -> Option<SamplerCommandKind> {
        self.commands.try_recv().ok().map(|cmd| match cmd {
            SamplerCommand::RegisterTask(..) => SamplerCommandKind::RegisterTask,
            SamplerCommand::UnregisterTask { .. } => SamplerCommandKind::UnregisterTask,
            SamplerCommand::PromoteToBackground { .. } => SamplerCommandKind::PromoteToBackground,
            SamplerCommand::UpdateOutput { .. } => SamplerCommandKind::UpdateOutput,
            SamplerCommand::SetExplicitWaitHint { .. } => SamplerCommandKind::SetExplicitWaitHint,
            SamplerCommand::SetGraceSnooze { .. } => SamplerCommandKind::SetGraceSnooze,
            SamplerCommand::CaptureForensics { .. } => SamplerCommandKind::CaptureForensics,
            SamplerCommand::CheckWorktreeInUse { .. } => SamplerCommandKind::CheckWorktreeInUse,
            SamplerCommand::SampleNow { .. } => SamplerCommandKind::SampleNow,
            SamplerCommand::Shutdown => SamplerCommandKind::Shutdown,
        })
    }

    pub fn publish_health(
        &self,
        registration: &Arc<str>,
        snapshot: AgentHealthSnapshot<SessionKey, TaskKey>,
    ) {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .publish_health(registration, Box::new(snapshot));
    }
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey> WorktreeLivenessInspector
    for ProcessWatchdogRegistry<SessionKey, TaskKey, PeerKey, ProjectKey>
where
    SessionKey: Clone + Ord + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    TaskKey: Clone + AsRef<str> + Serialize + DeserializeOwned + Send + Sync + 'static,
    PeerKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    ProjectKey: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    type Error = LivenessError;

    fn check_worktree_in_use_str(
        &self,
        worktree_root: &str,
        session_id: &str,
    ) -> Result<WorktreeLivenessCheck, LivenessError> {
        self.check_worktree_in_use_sync(worktree_root, session_id)
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}
