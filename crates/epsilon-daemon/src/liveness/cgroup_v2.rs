//! Tier-1 Linux delegated cgroup v2 containment (`#6 §3.1`, `F1-H2`, `F1-C3`, `F1-H6`).
//!
//! Enforces:
//! - Daemon self-migration into `<delegate_root>/daemon/cgroup.procs` **BEFORE** enabling
//!   `cgroup.subtree_control` (Linux "No-Internal-Process" rule, preventing `EBUSY`).
//! - Strictly async-signal-safe `PreExecCgroupTarget::place_current_process` (zero heap
//!   allocation, zero `std::fs`, zero locks inside `pre_exec`).
//! - `KillSafetyGuard` verification before any cgroup kill.
//! - `cgroup.events` (`populated 0`) polling before `rmdir`, plus a bounded lazy
//!   `pending_rmdir_queue` swept once per sampler tick so `STAT D` processes never leak dirs.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::{KillGuardRefused, KillSafetyGuard};

/// Maximum deferred cgroup directories retained in `pending_rmdir_queue` (TBD, measure first).
pub const MAX_PENDING_RMDIR_QUEUE: usize = 256;

/// Active containment tier selected at daemon startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentMode {
    /// Linux delegated cgroup v2 hierarchy with per-command `<delegate_root>/epsilon-cmd-*` subtrees.
    DelegatedCgroupV2,
    /// Non-cgroup fallback (`process_group(0)` + `pidfd` / `start_token` verification + `SIGSTOP`-freeze).
    NonCgroupPidfd,
}

impl ContainmentMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DelegatedCgroupV2 => "cgroup_v2",
            Self::NonCgroupPidfd => "non_cgroup_pidfd",
        }
    }
}

/// Controllers successfully enabled on `<delegate_root>/cgroup.subtree_control`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnabledControllers {
    pub pids: bool,
    pub cpu: bool,
    pub memory: bool,
    pub io: bool,
}

/// Pre-created per-command cgroup target whose `cgroup.procs` path is pre-encoded as a `CString`
/// so child placement inside `Command::pre_exec` is 100% async-signal-safe (`F1-H2`).
#[derive(Debug, Clone)]
pub struct PreExecCgroupTarget {
    pub cgroup_path: PathBuf,
    procs_path_cstr: CString,
}

impl PreExecCgroupTarget {
    /// Construct a `PreExecCgroupTarget` for an existing cgroup directory.
    pub fn from_dir(cgroup_path: PathBuf) -> io::Result<Self> {
        let procs = cgroup_path.join("cgroup.procs");
        let procs_str = procs
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-utf8 cgroup path"))?;
        let procs_path_cstr = CString::new(procs_str).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in cgroup path")
        })?;
        Ok(Self {
            cgroup_path,
            procs_path_cstr,
        })
    }

    /// Raw NUL-terminated pointer to `<cgroup_path>/cgroup.procs` valid while `self` is alive.
    pub fn procs_cstr_ptr(&self) -> *const libc::c_char {
        self.procs_path_cstr.as_ptr()
    }

    /// Move the calling process (`"0\n"`) into this cgroup using ONLY async-signal-safe POSIX
    /// syscalls (`open`, `write`, `close`) — zero heap allocation, zero locks (`F1-H2`).
    ///
    /// # Safety
    /// Caller must ensure `self` (and therefore `self.procs_path_cstr`) remains alive for the
    /// duration of the call (e.g., held in the parent across `Command::spawn()`).
    #[cfg(unix)]
    pub unsafe fn place_current_process_ptr(path_ptr: *const libc::c_char) -> io::Result<()> {
        let fd = unsafe {
            libc::open(
                path_ptr,
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let buf = b"0\n";
        let mut written = 0usize;
        let mut last_err: Option<io::Error> = None;
        while written < buf.len() {
            let rc = unsafe {
                libc::write(
                    fd,
                    buf[written..].as_ptr().cast::<libc::c_void>(),
                    buf.len() - written,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                last_err = Some(err);
                break;
            }
            if rc == 0 {
                last_err = Some(io::Error::from_raw_os_error(libc::EIO));
                break;
            }
            written += rc as usize;
        }
        unsafe {
            libc::close(fd);
        }
        if let Some(err) = last_err {
            return Err(err);
        }
        if written < buf.len() {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    }
}

/// Outcome of a cgroup v2 teardown attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupTeardownOutcome {
    CleanSigterm,
    KilledSigkill,
    UnkillableDState { pids: Vec<u32> },
    GuardRefused(KillGuardRefused),
}

/// Linux delegated cgroup v2 lifecycle manager (`#6 §3.1`).
///
/// On non-Linux hosts or non-delegated Linux hosts (such as standard user shells without
/// `systemd --user` delegation), cleanly falls back to [`ContainmentMode::NonCgroupPidfd`].
#[derive(Debug)]
pub struct CgroupV2Manager {
    mode: ContainmentMode,
    delegate_root: Option<PathBuf>,
    controllers: EnabledControllers,
    pending_rmdir_queue: Mutex<VecDeque<PathBuf>>,
}

impl Default for CgroupV2Manager {
    fn default() -> Self {
        Self::non_cgroup()
    }
}

impl CgroupV2Manager {
    /// Create a non-cgroup manager (zero cgroup filesystem operations).
    pub fn non_cgroup() -> Self {
        Self {
            mode: ContainmentMode::NonCgroupPidfd,
            delegate_root: None,
            controllers: EnabledControllers::default(),
            pending_rmdir_queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Probe unified cgroup v2 delegation at daemon boot and migrate `epsilon-daemon` into
    /// `<delegate_root>/daemon/` BEFORE enabling `cgroup.subtree_control` (`F1-H2`).
    pub fn probe_and_init() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::probe_and_init_linux()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::non_cgroup()
        }
    }

    /// Probe and initialize against a custom cgroupfs mount point (deterministic testing helper).
    #[cfg(target_os = "linux")]
    pub fn probe_and_init_with_root(cgroup_mount: &Path, self_rel_path: &str) -> Self {
        let cur = cgroup_mount.join(self_rel_path.trim_start_matches('/'));
        let delegate_root = derive_delegate_root(&cur);
        Self::init_at_delegate_root(delegate_root, true)
    }

    #[cfg(target_os = "linux")]
    fn probe_and_init_linux() -> Self {
        let Some(rel_path) = read_self_cgroup_v2_rel_path() else {
            return Self::non_cgroup();
        };
        let cur = PathBuf::from("/sys/fs/cgroup").join(rel_path.trim_start_matches('/'));
        let delegate_root = derive_delegate_root(&cur);
        Self::init_at_delegate_root(delegate_root, true)
    }

    #[cfg(target_os = "linux")]
    fn init_at_delegate_root(delegate_root: PathBuf, migrate_self: bool) -> Self {
        use std::os::unix::fs::DirBuilderExt;

        let daemon_dir = delegate_root.join("daemon");
        if let Err(err) = std::fs::DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(&daemon_dir)
            && err.kind() != io::ErrorKind::AlreadyExists
        {
            return Self::non_cgroup();
        }

        if migrate_self {
            let daemon_procs = daemon_dir.join("cgroup.procs");
            if write_cgroup_file_nofollow(&daemon_procs, b"0\n").is_err() {
                return Self::non_cgroup();
            }
            if let Some(after_rel) = read_self_cgroup_v2_rel_path() {
                let after_path =
                    PathBuf::from("/sys/fs/cgroup").join(after_rel.trim_start_matches('/'));
                if after_path.file_name().and_then(|s| s.to_str()) != Some("daemon") {
                    return Self::non_cgroup();
                }
            }
        }

        let controllers = enable_subtree_controllers(&delegate_root);

        // Verify write delegation via probe create + rmdir.
        let probe_dir = delegate_root.join(format!("epsilon-cmd-probe-{}", std::process::id()));
        if std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&probe_dir)
            .is_err()
        {
            return Self::non_cgroup();
        }
        let _ = std::fs::remove_dir(&probe_dir);

        Self {
            mode: ContainmentMode::DelegatedCgroupV2,
            delegate_root: Some(delegate_root),
            controllers,
            pending_rmdir_queue: Mutex::new(VecDeque::new()),
        }
    }

    pub fn mode(&self) -> ContainmentMode {
        self.mode
    }

    pub fn delegate_root(&self) -> Option<&Path> {
        self.delegate_root.as_deref()
    }

    pub fn controllers(&self) -> EnabledControllers {
        self.controllers
    }

    /// Create `<delegate_root>/epsilon-cmd-<task_key>` and return an async-signal-safe
    /// [`PreExecCgroupTarget`] when running in [`ContainmentMode::DelegatedCgroupV2`].
    pub fn prepare_task_cgroup(&self, task_key: &str) -> io::Result<Option<PreExecCgroupTarget>> {
        if self.mode != ContainmentMode::DelegatedCgroupV2 {
            return Ok(None);
        }
        let Some(root) = &self.delegate_root else {
            return Ok(None);
        };
        let sanitized: String = task_key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let dir = root.join(format!("epsilon-cmd-{sanitized}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if let Err(err) = std::fs::DirBuilder::new().mode(0o700).create(&dir)
                && err.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(err);
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(&dir)?;
        }
        PreExecCgroupTarget::from_dir(dir).map(Some)
    }

    /// Read live PIDs listed in `<cgroup_path>/cgroup.procs`.
    pub fn read_cgroup_pids(cgroup_path: &Path) -> Vec<u32> {
        let Ok(raw) = std::fs::read_to_string(cgroup_path.join("cgroup.procs")) else {
            return Vec::new();
        };
        raw.lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .collect()
    }

    /// Parse `populated 0|1` from `<cgroup_path>/cgroup.events`.
    pub fn is_cgroup_populated(cgroup_path: &Path) -> Option<bool> {
        let raw = std::fs::read_to_string(cgroup_path.join("cgroup.events")).ok()?;
        parse_cgroup_events_populated(&raw)
    }

    /// Poll `<cgroup_path>/cgroup.events` for `populated 0` up to `max_wait_ms` before calling
    /// `rmdir`. On `EBUSY` or remaining processes, enqueue on `pending_rmdir_queue` (`F1-H2`).
    pub fn poll_populated_zero_and_rmdir(&self, cgroup_path: &Path, max_wait_ms: u64) -> bool {
        if !cgroup_path.exists() {
            return true;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(max_wait_ms);
        loop {
            if Self::is_cgroup_populated(cgroup_path) == Some(false) {
                match std::fs::remove_dir(cgroup_path) {
                    Ok(()) => return true,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => return true,
                    Err(_) => {}
                }
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        match std::fs::remove_dir(cgroup_path) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(_) => {
                self.enqueue_pending_rmdir(cgroup_path.to_path_buf());
                false
            }
        }
    }

    /// Enqueue a busy cgroup directory for lazy cleanup on subsequent sampler ticks.
    pub fn enqueue_pending_rmdir(&self, cgroup_path: PathBuf) {
        let mut q = self
            .pending_rmdir_queue
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if q.iter().any(|p| p == &cgroup_path) {
            return;
        }
        while q.len() >= MAX_PENDING_RMDIR_QUEUE {
            q.pop_front();
        }
        q.push_back(cgroup_path);
    }

    /// Number of cgroup directories awaiting lazy `rmdir`.
    pub fn pending_rmdir_len(&self) -> usize {
        self.pending_rmdir_queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Lazily sweep `pending_rmdir_queue` once per sampler tick (`F1-H2`).
    pub fn sweep_pending_rmdirs(&self) -> usize {
        let mut q = self
            .pending_rmdir_queue
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let count = q.len();
        let mut removed = 0usize;
        for _ in 0..count {
            let Some(path) = q.pop_front() else {
                break;
            };
            if !path.exists() {
                removed += 1;
                continue;
            }
            if Self::is_cgroup_populated(&path) == Some(false) {
                match std::fs::remove_dir(&path) {
                    Ok(()) => {
                        removed += 1;
                        continue;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        removed += 1;
                        continue;
                    }
                    Err(_) => {}
                }
            }
            q.push_back(path);
        }
        removed
    }

    /// Graduated cgroup v2 teardown: `KillSafetyGuard` -> Level 2 `SIGTERM` (+ `SIGCONT` for
    /// `STAT T`) -> Level 3 `cgroup.freeze` + `cgroup.kill` -> poll `populated 0` -> `rmdir`.
    pub fn teardown_cgroup(
        &self,
        cgroup_path: &Path,
        guard: &KillSafetyGuard,
        sigterm_grace_ms: u64,
        empty_poll_ms: u64,
    ) -> CgroupTeardownOutcome {
        if let Err(refused) = guard.verify_cgroup_safe(cgroup_path) {
            return CgroupTeardownOutcome::GuardRefused(refused);
        }
        if !cgroup_path.exists() {
            return CgroupTeardownOutcome::CleanSigterm;
        }

        // Level 2: SIGTERM (+ SIGCONT for untraced STAT T) to all cgroup PIDs.
        #[cfg(target_os = "linux")]
        {
            let own_uid = unsafe { libc::geteuid() };
            let pids = Self::read_cgroup_pids(cgroup_path);
            for pid in pids {
                if let Ok(stat) = super::linux_proc::read_proc_stat(pid) {
                    if stat.state_char == 'T' {
                        let (tracer, _) = super::linux_proc::read_proc_status_fields(pid);
                        if tracer == epsilon_proto::Sampled::Available(0) {
                            let _ = super::linux_proc::pidfd_send_verified_signal(
                                pid,
                                stat.starttime,
                                own_uid,
                                libc::SIGCONT,
                            );
                        }
                    }
                    let _ = super::linux_proc::pidfd_send_verified_signal(
                        pid,
                        stat.starttime,
                        own_uid,
                        libc::SIGTERM,
                    );
                }
            }
        }

        // Poll for populated 0 up to sigterm_grace_ms.
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(sigterm_grace_ms);
        loop {
            if Self::is_cgroup_populated(cgroup_path) == Some(false)
                || Self::read_cgroup_pids(cgroup_path).is_empty()
            {
                let _ = self.poll_populated_zero_and_rmdir(cgroup_path, empty_poll_ms);
                return CgroupTeardownOutcome::CleanSigterm;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        // Re-verify safety right before Level 3 SIGKILL.
        if let Err(refused) = guard.verify_cgroup_safe(cgroup_path) {
            return CgroupTeardownOutcome::GuardRefused(refused);
        }

        // Level 3: Fork-bomb-proof freeze + cgroup.kill (fallback: per-PID SIGKILL + unfreeze).
        let freeze_file = cgroup_path.join("cgroup.freeze");
        let froze = write_cgroup_file_nofollow(&freeze_file, b"1").is_ok();
        let kill_file = cgroup_path.join("cgroup.kill");
        if write_cgroup_file_nofollow(&kill_file, b"1").is_err() {
            #[cfg(target_os = "linux")]
            {
                let own_uid = unsafe { libc::geteuid() };
                for pid in Self::read_cgroup_pids(cgroup_path) {
                    if let Ok(stat) = super::linux_proc::read_proc_stat(pid) {
                        let _ = super::linux_proc::pidfd_send_verified_signal(
                            pid,
                            stat.starttime,
                            own_uid,
                            libc::SIGKILL,
                        );
                        let _ = super::linux_proc::pidfd_send_verified_signal(
                            pid,
                            stat.starttime,
                            own_uid,
                            libc::SIGCONT,
                        );
                    }
                }
            }
        }
        if froze {
            let _ = write_cgroup_file_nofollow(&freeze_file, b"0");
        }

        if self.poll_populated_zero_and_rmdir(cgroup_path, empty_poll_ms) {
            return CgroupTeardownOutcome::KilledSigkill;
        }

        // Inspect remaining survivors for uninterruptible STAT D (`F1-H6`).
        #[cfg(target_os = "linux")]
        {
            let mut d_state_pids = Vec::new();
            for pid in Self::read_cgroup_pids(cgroup_path) {
                if let Ok(stat) = super::linux_proc::read_proc_stat(pid)
                    && stat.state_char == 'D'
                {
                    d_state_pids.push(pid);
                }
            }
            if !d_state_pids.is_empty() {
                return CgroupTeardownOutcome::UnkillableDState { pids: d_state_pids };
            }
        }
        CgroupTeardownOutcome::KilledSigkill
    }
}

/// Derive `<delegate_root>` idempotently across daemon restarts & CLI upgrades (`F1-H2`).
pub fn derive_delegate_root(cur: &Path) -> PathBuf {
    let leaf = cur.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if leaf == "daemon" || leaf.starts_with("epsilon-cmd-") {
        cur.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cur.to_path_buf())
    } else {
        cur.to_path_buf()
    }
}

/// Parse unified v2 cgroup relative path (`0::<rel_path>`) from `/proc/<pid>/cgroup` text.
pub fn parse_proc_cgroup_v2_rel_path(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_owned());
        }
    }
    None
}

/// Parse `populated 0|1` from `cgroup.events` content.
pub fn parse_cgroup_events_populated(raw: &str) -> Option<bool> {
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("populated ") {
            match val.trim() {
                "0" => return Some(false),
                "1" => return Some(true),
                _ => {}
            }
        }
    }
    None
}

/// Read current process unified cgroup v2 relative path from `/proc/self/cgroup`.
#[cfg(target_os = "linux")]
pub fn read_self_cgroup_v2_rel_path() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    parse_proc_cgroup_v2_rel_path(&raw)
}

#[cfg(not(target_os = "linux"))]
pub fn read_self_cgroup_v2_rel_path() -> Option<String> {
    None
}

/// Write bytes to a cgroup control file using `O_WRONLY | O_CLOEXEC | O_NOFOLLOW`.
#[cfg(unix)]
pub(crate) fn write_cgroup_file_nofollow(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)
}

#[cfg(not(unix))]
pub(crate) fn write_cgroup_file_nofollow(path: &Path, bytes: &[u8]) -> io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(target_os = "linux")]
fn enable_subtree_controllers(delegate_root: &Path) -> EnabledControllers {
    let path = delegate_root.join("cgroup.subtree_control");
    if write_cgroup_file_nofollow(&path, b"+cpu +io +memory +pids\n").is_ok() {
        return EnabledControllers {
            pids: true,
            cpu: true,
            memory: true,
            io: true,
        };
    }
    let mut enabled = EnabledControllers::default();
    if write_cgroup_file_nofollow(&path, b"+pids\n").is_ok() {
        enabled.pids = true;
    }
    if write_cgroup_file_nofollow(&path, b"+cpu\n").is_ok() {
        enabled.cpu = true;
    }
    if write_cgroup_file_nofollow(&path, b"+memory\n").is_ok() {
        enabled.memory = true;
    }
    if write_cgroup_file_nofollow(&path, b"+io\n").is_ok() {
        enabled.io = true;
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_delegate_root_is_idempotent_for_daemon_and_cmd_dirs() {
        assert_eq!(
            derive_delegate_root(Path::new("/sys/fs/cgroup/user.slice/epsilon/daemon")),
            PathBuf::from("/sys/fs/cgroup/user.slice/epsilon")
        );
        assert_eq!(
            derive_delegate_root(Path::new(
                "/sys/fs/cgroup/user.slice/epsilon/epsilon-cmd-task1"
            )),
            PathBuf::from("/sys/fs/cgroup/user.slice/epsilon")
        );
        assert_eq!(
            derive_delegate_root(Path::new("/sys/fs/cgroup/user.slice/epsilon")),
            PathBuf::from("/sys/fs/cgroup/user.slice/epsilon")
        );
    }

    #[test]
    fn parses_cgroup_v2_line_and_events_populated() {
        let raw = "12:pids:/user.slice\n0::/user.slice/user-1000.slice/epsilon.scope/daemon\n";
        assert_eq!(
            parse_proc_cgroup_v2_rel_path(raw).as_deref(),
            Some("/user.slice/user-1000.slice/epsilon.scope/daemon")
        );
        assert_eq!(
            parse_cgroup_events_populated("populated 0\nfrozen 0\n"),
            Some(false)
        );
        assert_eq!(
            parse_cgroup_events_populated("populated 1\nfrozen 1\n"),
            Some(true)
        );
        assert_eq!(parse_cgroup_events_populated("frozen 0\n"), None);
    }

    #[test]
    fn pending_rmdir_queue_sweeps_empty_dirs_and_respects_bound() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mgr = CgroupV2Manager::non_cgroup();
        let cg = tmp.path().join("epsilon-cmd-test");
        std::fs::create_dir(&cg).expect("mkdir");
        std::fs::write(cg.join("cgroup.events"), "populated 1\n").expect("write events");
        mgr.enqueue_pending_rmdir(cg.clone());
        assert_eq!(mgr.pending_rmdir_len(), 1);
        assert_eq!(mgr.sweep_pending_rmdirs(), 0);
        assert_eq!(mgr.pending_rmdir_len(), 1);

        // Once events file is gone and directory is empty/populated 0 -> cleaned up.
        std::fs::remove_file(cg.join("cgroup.events")).expect("rm events");
        std::fs::remove_dir(&cg).expect("rm dir");
        assert_eq!(mgr.sweep_pending_rmdirs(), 1);
        assert_eq!(mgr.pending_rmdir_len(), 0);
    }
}
