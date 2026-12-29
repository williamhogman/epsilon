//! Graduated OS process-tree teardown, anti-fork-bomb `SIGSTOP`-freeze convergence,
//! and cold-boot `active_tasks.json` orphan recovery (`#6 §3.3, §3.4`, `F1-H1`, `F1-H6`, `F1-H7`).
//!
//! Hard invariants:
//! - Every destructive operation is gated by [`KillSafetyGuard`] (`F1-C3`).
//! - **NEVER** calls `kill(-escaped_pgid, ...)` (`F1-H1`).
//! - **NEVER** reaps `root_pid` before `-root_pgid` signaling completes (`INV-PGID-PIN`).
//! - On Linux, signals escaped descendants strictly via `pidfd_open` + `(starttime, uid)`
//!   verification + `pidfd_send_signal` (`F1-H1`).
//! - Sends `SIGCONT` alongside `SIGTERM` for untraced `STAT T` processes (`F1-H6`).
//! - Runs a bounded `SIGSTOP`-freeze convergence loop before `SIGKILL` + `SIGCONT` so
//!   fork-spawners cannot outrun teardown (`F1-H6`).
//! - Persists `escaped_descendants` in `<home>/active_tasks.json` and cleans them up on
//!   cold boot even when `root` is already dead (`F1-H7`).

use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::types::ProcessIdentity;

use super::cgroup_v2::{CgroupTeardownOutcome, CgroupV2Manager};
use super::{KillGuardRefused, KillSafetyGuard};

/// Filename inside `<home>` storing active supervised subprocess records (`F1-H7`).
pub const ACTIVE_TASKS_FILENAME: &str = "active_tasks.json";

/// Bounded convergence budget for anti-fork-bomb `SIGSTOP`-freeze loop (`F1-H6`, TBD, measure first).
pub const DEFAULT_SIGSTOP_FREEZE_MAX_MS: u64 = 1_000;

/// Brief post-`SIGKILL` settle poll to distinguish exited vs `STAT D` survivors (TBD, measure first).
pub const DEFAULT_SIGKILL_REAP_POLL_MS: u64 = 150;

/// Cgroup `populated 0` poll budget before deferring `rmdir` (TBD, measure first).
pub const DEFAULT_CGROUP_EMPTY_POLL_MS: u64 = 250;

fn default_none<T>() -> Option<T> {
    None
}

/// Persisted record for one live supervised `bash` process tree (`#6 §3.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTaskRecord<SessionKey = String, TaskKey = String> {
    pub task_key: String,
    pub session_id: SessionKey,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskKey>,
    pub root: ProcessIdentity,
    pub root_pgid: i32,
    pub proc_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<String>,
    /// Descendants whose `pgid != root_pgid` (e.g., `cargo-nextest` test binaries, `setsid()`).
    #[serde(default)]
    pub escaped_descendants: Vec<ProcessIdentity>,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveTasksManifest<SessionKey = String, TaskKey = String> {
    schema_version: u32,
    tasks: BTreeMap<String, ActiveTaskRecord<SessionKey, TaskKey>>,
}

/// Atomic `<home>/active_tasks.json` persistence store (`0600` + `O_NOFOLLOW` + rename + `fsync`).
#[derive(Debug)]
pub struct ActiveTasksStore<SessionKey = String, TaskKey = String> {
    path: PathBuf,
    records: Mutex<BTreeMap<String, ActiveTaskRecord<SessionKey, TaskKey>>>,
}

impl<SessionKey, TaskKey> ActiveTasksStore<SessionKey, TaskKey>
where
    SessionKey: Clone + Serialize + DeserializeOwned,
    TaskKey: Clone + Serialize + DeserializeOwned,
{
    pub fn new(home_dir: &Path) -> Self {
        let path = home_dir.join(ACTIVE_TASKS_FILENAME);
        let initial = load_active_tasks_file(&path).unwrap_or_default();
        Self {
            path,
            records: Mutex::new(initial),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn upsert(&self, record: ActiveTaskRecord<SessionKey, TaskKey>) -> io::Result<()> {
        let snapshot = {
            let mut guard = self.records.lock().unwrap_or_else(|p| p.into_inner());
            guard.insert(record.task_key.clone(), record);
            guard.clone()
        };
        persist_active_tasks_file(&self.path, &snapshot)
    }

    pub fn update_escaped_descendants(
        &self,
        task_key: &str,
        escaped: Vec<ProcessIdentity>,
    ) -> io::Result<()> {
        let snapshot = {
            let mut guard = self.records.lock().unwrap_or_else(|p| p.into_inner());
            let Some(rec) = guard.get_mut(task_key) else {
                return Ok(());
            };
            if rec.escaped_descendants == escaped {
                return Ok(());
            }
            rec.escaped_descendants = escaped;
            guard.clone()
        };
        persist_active_tasks_file(&self.path, &snapshot)
    }

    pub fn remove(&self, task_key: &str) -> io::Result<()> {
        let snapshot = {
            let mut guard = self.records.lock().unwrap_or_else(|p| p.into_inner());
            if guard.remove(task_key).is_none() {
                return Ok(());
            }
            guard.clone()
        };
        persist_active_tasks_file(&self.path, &snapshot)
    }

    pub fn list(&self) -> Vec<ActiveTaskRecord<SessionKey, TaskKey>> {
        self.records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

/// Outcome of a graduated process-tree teardown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TeardownOutcome {
    CleanSigterm,
    KilledSigkill,
    UnkillableDState { pids: Vec<u32> },
    GuardRefused(KillGuardRefused),
}

impl TeardownOutcome {
    pub fn as_summary(&self) -> String {
        match self {
            Self::CleanSigterm => "clean_sigterm".to_owned(),
            Self::KilledSigkill => "killed_sigkill".to_owned(),
            Self::UnkillableDState { pids } => format!("unkillable_d_state:{pids:?}"),
            Self::GuardRefused(reason) => format!("guard_refused:{reason:?}"),
        }
    }

    pub fn d_state_survivors(&self) -> Vec<u32> {
        match self {
            Self::UnkillableDState { pids } => pids.clone(),
            _ => Vec::new(),
        }
    }
}

/// Summary of cold-boot orphan reaping from `active_tasks.json` (`F1-H7`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BootReapReport {
    pub records_inspected: usize,
    pub live_roots_terminated: usize,
    pub dead_root_escaped_terminated: usize,
    pub cgroups_cleaned: usize,
    pub unkillable_d_state_pids: Vec<u32>,
    pub guard_refusals: usize,
}

/// Graduated teardown engine handling both cgroup v2 and non-cgroup `pidfd`/`SIGSTOP`-freeze.
pub struct GraduatedTeardownEngine;

impl GraduatedTeardownEngine {
    /// Terminate a supervised process tree while `root_pid` is still unreaped (`INV-PGID-PIN`).
    pub fn terminate_tree_blocking(
        root: ProcessIdentity,
        root_pgid: i32,
        cgroup_path: Option<&Path>,
        known_escaped: &[ProcessIdentity],
        sigterm_grace_ms: u64,
        guard: &KillSafetyGuard,
        cgroup_mgr: &CgroupV2Manager,
    ) -> TeardownOutcome {
        // Tier-1 cgroup v2 path when available.
        if let Some(cg) = cgroup_path
            && cg.exists()
        {
            let cg_out = cgroup_mgr.teardown_cgroup(
                cg,
                guard,
                sigterm_grace_ms,
                DEFAULT_CGROUP_EMPTY_POLL_MS,
            );
            // Also clean any known escaped descendants outside the cgroup (defensive).
            let _ = Self::kill_escaped_descendants_blocking(known_escaped, guard);
            return match cg_out {
                CgroupTeardownOutcome::CleanSigterm => TeardownOutcome::CleanSigterm,
                CgroupTeardownOutcome::KilledSigkill => TeardownOutcome::KilledSigkill,
                CgroupTeardownOutcome::UnkillableDState { pids } => {
                    TeardownOutcome::UnkillableDState { pids }
                }
                CgroupTeardownOutcome::GuardRefused(r) => TeardownOutcome::GuardRefused(r),
            };
        }

        // Non-cgroup fallback: KillSafetyGuard -> Level 2 SIGTERM (+ SIGCONT for STAT T) ->
        // Level 3 SIGSTOP-freeze convergence loop -> SIGKILL + SIGCONT (`F1-H1`, `F1-H6`).
        Self::terminate_non_cgroup_blocking(root, root_pgid, known_escaped, sigterm_grace_ms, guard)
    }

    /// Non-cgroup graduated teardown (`F1-H1`, `F1-H6`).
    pub fn terminate_non_cgroup_blocking(
        root: ProcessIdentity,
        root_pgid: i32,
        known_escaped: &[ProcessIdentity],
        sigterm_grace_ms: u64,
        guard: &KillSafetyGuard,
    ) -> TeardownOutcome {
        if let Err(refused) = guard.verify_pgid_safe(root_pgid) {
            return TeardownOutcome::GuardRefused(refused);
        }
        let discovered = discover_live_tree_identities(root, root_pgid, known_escaped);
        let raw_pids: Vec<u32> = discovered.iter().map(|id| id.pid).collect();
        if let Err(refused) = guard.filter_safe_pids(Some(root.pid), &raw_pids) {
            return TeardownOutcome::GuardRefused(refused);
        }

        // Level 2: Wake untraced STAT T processes with SIGCONT, then send SIGTERM.
        #[cfg(unix)]
        {
            let own_uid = unsafe { libc::geteuid() };
            let protected = guard.protected_pids();
            for &ident in &discovered {
                if protected.contains(&ident.pid) {
                    continue;
                }
                if is_untraced_stopped_t(ident.pid) {
                    send_verified_signal(ident, own_uid, libc::SIGCONT);
                }
            }
            // Safe to signal `-root_pgid` because `root_pid` is still unreaped (`INV-PGID-PIN`)
            // and `guard.verify_pgid_safe(root_pgid)` passed!
            let _ = unsafe { libc::kill(-root_pgid, libc::SIGTERM) };
            for &ident in &discovered {
                if !protected.contains(&ident.pid) {
                    send_verified_signal(ident, own_uid, libc::SIGTERM);
                }
            }
        }

        // Poll liveness up to `sigterm_grace_ms`.
        let term_deadline = Instant::now() + Duration::from_millis(sigterm_grace_ms);
        loop {
            let alive = discover_live_tree_identities(root, root_pgid, known_escaped);
            let non_zombie_alive: Vec<ProcessIdentity> = alive
                .into_iter()
                .filter(|id| !is_zombie_or_gone(id.pid))
                .collect();
            if non_zombie_alive.is_empty() && !pgid_has_live_non_zombie(root_pgid, root.pid) {
                return TeardownOutcome::CleanSigterm;
            }
            if Instant::now() >= term_deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        // Level 3: Anti-fork-bomb SIGSTOP-freeze convergence loop (`F1-H6`).
        let frozen_targets = Self::freeze_tree_sigstop_loop(
            root,
            root_pgid,
            known_escaped,
            guard,
            DEFAULT_SIGSTOP_FREEZE_MAX_MS,
        );

        // Deliver SIGKILL + SIGCONT to `-root_pgid` and every frozen verified descendant!
        #[cfg(unix)]
        {
            if guard.verify_pgid_safe(root_pgid).is_ok() {
                let _ = unsafe { libc::kill(-root_pgid, libc::SIGKILL) };
                let _ = unsafe { libc::kill(-root_pgid, libc::SIGCONT) };
            }
            let own_uid = unsafe { libc::geteuid() };
            let protected = guard.protected_pids();
            for &ident in &frozen_targets {
                if !protected.contains(&ident.pid) {
                    send_verified_signal(ident, own_uid, libc::SIGKILL);
                    send_verified_signal(ident, own_uid, libc::SIGCONT);
                }
            }
        }

        // Briefly settle and inspect survivors for uninterruptible STAT D (`F1-H6`).
        let settle_deadline = Instant::now() + Duration::from_millis(DEFAULT_SIGKILL_REAP_POLL_MS);
        let mut d_state_pids = Vec::new();
        loop {
            let survivors = discover_live_tree_identities(root, root_pgid, &frozen_targets);
            let non_zombie: Vec<ProcessIdentity> = survivors
                .into_iter()
                .filter(|id| !is_zombie_or_gone(id.pid))
                .collect();
            if non_zombie.is_empty() {
                d_state_pids.clear();
                break;
            }
            d_state_pids = non_zombie
                .iter()
                .filter(|id| is_uninterruptible_d(id.pid))
                .map(|id| id.pid)
                .collect();
            if Instant::now() >= settle_deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        if !d_state_pids.is_empty() {
            d_state_pids.sort_unstable();
            d_state_pids.dedup();
            TeardownOutcome::UnkillableDState { pids: d_state_pids }
        } else {
            TeardownOutcome::KilledSigkill
        }
    }

    /// Anti-fork-bomb `SIGSTOP`-freeze convergence loop (`F1-H6`).
    ///
    /// Repeatedly sends `SIGSTOP` to `-root_pgid` and every discovered non-stopped descendant
    /// until a full rescan finds ZERO new unfrozen (non-`T`, non-`D`, non-`Z`) PIDs or the
    /// bounded convergence budget expires.
    pub fn freeze_tree_sigstop_loop(
        root: ProcessIdentity,
        root_pgid: i32,
        known_escaped: &[ProcessIdentity],
        guard: &KillSafetyGuard,
        max_freeze_ms: u64,
    ) -> Vec<ProcessIdentity> {
        let mut all_seen: BTreeMap<u32, ProcessIdentity> = BTreeMap::new();
        for &id in known_escaped {
            all_seen.insert(id.pid, id);
        }
        #[cfg(unix)]
        {
            let own_uid = unsafe { libc::geteuid() };
            let protected = guard.protected_pids();
            let deadline = Instant::now() + Duration::from_millis(max_freeze_ms);

            for _pass in 0..32 {
                if guard.verify_pgid_safe(root_pgid).is_ok() {
                    let _ = unsafe { libc::kill(-root_pgid, libc::SIGSTOP) };
                }
                let known_vec: Vec<ProcessIdentity> = all_seen.values().copied().collect();
                let current = discover_live_tree_identities(root, root_pgid, &known_vec);
                let mut unfrozen_found = false;
                for ident in current {
                    if protected.contains(&ident.pid) {
                        continue;
                    }
                    all_seen.insert(ident.pid, ident);
                    if !is_stopped_or_d_or_z(ident.pid) {
                        unfrozen_found = true;
                        send_verified_signal(ident, own_uid, libc::SIGSTOP);
                    }
                }
                if !unfrozen_found || Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        all_seen.into_values().collect()
    }

    /// Safely terminate a list of escaped descendants (`SIGSTOP` -> `SIGKILL` + `SIGCONT`),
    /// strictly verified by `KillSafetyGuard` + `(pid, start_token, uid)` (`F1-H1`, `F1-H7`).
    pub fn kill_escaped_descendants_blocking(
        escaped: &[ProcessIdentity],
        guard: &KillSafetyGuard,
    ) -> (usize, Vec<u32>) {
        if escaped.is_empty() {
            return (0, Vec::new());
        }
        let protected = guard.protected_pids();
        let mut killed = 0usize;
        let mut d_state = Vec::new();
        #[cfg(unix)]
        {
            let own_uid = unsafe { libc::geteuid() };
            let mut active = Vec::new();
            for &ident in escaped {
                if protected.contains(&ident.pid) {
                    continue;
                }
                if process_matches_identity(ident) && !is_zombie_or_gone(ident.pid) {
                    send_verified_signal(ident, own_uid, libc::SIGSTOP);
                    active.push(ident);
                }
            }
            for ident in active {
                if send_verified_signal(ident, own_uid, libc::SIGKILL) {
                    send_verified_signal(ident, own_uid, libc::SIGCONT);
                    killed += 1;
                }
                std::thread::sleep(Duration::from_millis(5));
                if process_matches_identity(ident) && is_uninterruptible_d(ident.pid) {
                    d_state.push(ident.pid);
                }
            }
        }
        (killed, d_state)
    }

    /// Cold-boot orphan reaper run at `DaemonState::initialize` (`#6 §3.4`, `F1-H7`).
    ///
    /// Handles BOTH live-root entries AND dead-root entries whose cgroup or
    /// `escaped_descendants` survived daemon crash!
    pub fn reap_active_tasks_on_boot<SessionKey, TaskKey>(
        store: &ActiveTasksStore<SessionKey, TaskKey>,
        guard: &KillSafetyGuard,
        cgroup_mgr: &CgroupV2Manager,
    ) -> BootReapReport
    where
        SessionKey: Clone + Serialize + DeserializeOwned,
        TaskKey: Clone + Serialize + DeserializeOwned,
    {
        let mut report = BootReapReport::default();
        let records = store.list();
        report.records_inspected = records.len();

        for rec in records {
            let root_alive = process_matches_identity(rec.root) && !is_zombie_or_gone(rec.root.pid);
            let cg_path = rec.cgroup_path.as_deref().map(Path::new);

            if root_alive {
                let outcome = Self::terminate_tree_blocking(
                    rec.root,
                    rec.root_pgid,
                    cg_path,
                    &rec.escaped_descendants,
                    1_000,
                    guard,
                    cgroup_mgr,
                );
                match outcome {
                    TeardownOutcome::CleanSigterm | TeardownOutcome::KilledSigkill => {
                        report.live_roots_terminated += 1;
                        if cg_path.is_some() {
                            report.cgroups_cleaned += 1;
                        }
                    }
                    TeardownOutcome::UnkillableDState { pids } => {
                        report.live_roots_terminated += 1;
                        report.unkillable_d_state_pids.extend(pids);
                    }
                    TeardownOutcome::GuardRefused(_) => {
                        report.guard_refusals += 1;
                        continue;
                    }
                }
            } else {
                // Dead root (`ESRCH` or recycled `start_token`) -> STILL clean cgroup AND escaped descendants!
                if let Some(cg) = cg_path
                    && cg.exists()
                {
                    match cgroup_mgr.teardown_cgroup(cg, guard, 500, DEFAULT_CGROUP_EMPTY_POLL_MS) {
                        CgroupTeardownOutcome::GuardRefused(_) => {
                            report.guard_refusals += 1;
                            continue;
                        }
                        CgroupTeardownOutcome::UnkillableDState { pids } => {
                            report.unkillable_d_state_pids.extend(pids);
                        }
                        _ => {
                            report.cgroups_cleaned += 1;
                        }
                    }
                }
                let (killed, d_pids) =
                    Self::kill_escaped_descendants_blocking(&rec.escaped_descendants, guard);
                report.dead_root_escaped_terminated += killed;
                report.unkillable_d_state_pids.extend(d_pids);
            }

            let _ = store.remove(&rec.task_key);
        }

        report.unkillable_d_state_pids.sort_unstable();
        report.unkillable_d_state_pids.dedup();
        report
    }
}

// ---------------------------------------------------------------------------
// Platform helpers
// ---------------------------------------------------------------------------

fn send_verified_signal(ident: ProcessIdentity, own_uid: u32, sig: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(
            super::linux_proc::pidfd_send_verified_signal(
                ident.pid,
                ident.start_token,
                own_uid,
                sig,
            ),
            super::linux_proc::VerifiedSignalResult::Sent
        )
    }
    #[cfg(target_os = "macos")]
    {
        super::macos_libproc::verified_send_signal(ident.pid, ident.start_token, own_uid, sig)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (ident, own_uid, sig);
        false
    }
}

fn process_matches_identity(ident: ProcessIdentity) -> bool {
    #[cfg(target_os = "linux")]
    {
        super::linux_proc::read_proc_stat(ident.pid)
            .is_ok_and(|st| st.starttime == ident.start_token)
    }
    #[cfg(target_os = "macos")]
    {
        super::macos_libproc::read_bsdinfo(ident.pid)
            .is_some_and(|info| info.start_token == ident.start_token)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = ident;
        false
    }
}

fn is_zombie_or_gone(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        match super::linux_proc::read_proc_stat(pid) {
            Ok(st) => st.state_char == 'Z',
            Err(_) => true,
        }
    }
    #[cfg(target_os = "macos")]
    {
        match super::macos_libproc::read_bsdinfo(pid) {
            Some(info) => info.is_zombie(),
            None => true,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        true
    }
}

fn is_uninterruptible_d(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        super::linux_proc::read_proc_stat(pid).is_ok_and(|st| st.state_char == 'D')
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

fn is_untraced_stopped_t(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(st) = super::linux_proc::read_proc_stat(pid)
            && st.state_char == 'T'
        {
            let (tracer, _) = super::linux_proc::read_proc_status_fields(pid);
            return tracer == crate::types::Sampled::Available(0);
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        super::macos_libproc::read_bsdinfo(pid)
            .is_some_and(|info| info.is_stopped() && !info.is_traced())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        false
    }
}

fn is_stopped_or_d_or_z(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        match super::linux_proc::read_proc_stat(pid) {
            Ok(st) => matches!(st.state_char, 'T' | 't' | 'D' | 'Z'),
            Err(_) => true,
        }
    }
    #[cfg(target_os = "macos")]
    {
        match super::macos_libproc::read_bsdinfo(pid) {
            Some(info) => info.is_stopped() || info.is_zombie(),
            None => true,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        true
    }
}

fn pgid_has_live_non_zombie(pgid: i32, root_pid: u32) -> bool {
    if pgid <= 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return false;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if let Ok(st) = super::linux_proc::read_proc_stat(pid)
                && st.pgrp == pgid
                && st.state_char != 'Z'
            {
                let _ = root_pid;
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        for pid in super::macos_libproc::list_all_pids() {
            if let Some(info) = super::macos_libproc::read_bsdinfo(pid)
                && info.pgid == pgid
                && !info.is_zombie()
            {
                let _ = root_pid;
                return true;
            }
        }
        false
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (pgid, root_pid);
        false
    }
}

fn discover_live_tree_identities(
    root: ProcessIdentity,
    root_pgid: i32,
    known_escaped: &[ProcessIdentity],
) -> Vec<ProcessIdentity> {
    let mut found: BTreeMap<u32, ProcessIdentity> = BTreeMap::new();
    for &esc in known_escaped {
        if process_matches_identity(esc) {
            found.insert(esc.pid, esc);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let mut caches = super::linux_proc::LinuxTickCaches::default();
        let all = caches.ensure_all_stats();
        let mut children_by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for st in all.values() {
            children_by_ppid.entry(st.ppid).or_default().push(st.pid);
        }
        let mut q = std::collections::VecDeque::new();
        if all
            .get(&root.pid)
            .is_some_and(|st| st.starttime == root.start_token)
        {
            q.push_back(root.pid);
        }
        for st in all.values() {
            if st.pgrp == root_pgid && root_pgid > 0 {
                q.push_back(st.pid);
            }
        }
        for &pid in found.keys() {
            q.push_back(pid);
        }
        let mut visited = BTreeSet::new();
        while let Some(pid) = q.pop_front() {
            if !visited.insert(pid) {
                continue;
            }
            if let Some(st) = all.get(&pid) {
                found.insert(
                    pid,
                    ProcessIdentity {
                        pid,
                        start_token: st.starttime,
                    },
                );
                if let Some(kids) = children_by_ppid.get(&pid) {
                    for &kid in kids {
                        q.push_back(kid);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut caches = super::macos_libproc::MacosTickCaches::default();
        let sampler = super::macos_libproc::MacosLibprocSampler::new();
        let (infos, _, _) = sampler.discover_tree_pids(root, root_pgid, &mut caches);
        for info in infos {
            found.insert(
                info.pid,
                ProcessIdentity {
                    pid: info.pid,
                    start_token: info.start_token,
                },
            );
        }
    }

    found.into_values().collect()
}

fn load_active_tasks_file<SessionKey, TaskKey>(
    path: &Path,
) -> io::Result<BTreeMap<String, ActiveTaskRecord<SessionKey, TaskKey>>>
where
    SessionKey: DeserializeOwned,
    TaskKey: DeserializeOwned,
{
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read(path)?;
    let parsed: ActiveTasksManifest<SessionKey, TaskKey> = serde_json::from_slice(&raw)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    Ok(parsed.tasks)
}

fn persist_active_tasks_file<SessionKey, TaskKey>(
    path: &Path,
    records: &BTreeMap<String, ActiveTaskRecord<SessionKey, TaskKey>>,
) -> io::Result<()>
where
    SessionKey: Clone + Serialize,
    TaskKey: Clone + Serialize,
{
    let dir = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "active_tasks path has no parent",
        )
    })?;
    let manifest = ActiveTasksManifest {
        schema_version: 1,
        tasks: records.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let tmp_path = dir.join(format!(
        "{ACTIVE_TASKS_FILENAME}.tmp.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::create_dir_all(dir)?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_data()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        std::fs::write(&tmp_path, &bytes)?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }
}
