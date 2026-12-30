//! Real macOS `libproc` sampler, `PROC_PIDFDPIPEINFO` / `PROC_PIDFDSOCKETINFO` resolver,
//! single-PID `NOTE_EXIT` watcher, and worktree inspector (`#6 §5`).
//!
//! Hard safety invariants (`[D4]`, `F1-H4`, `F1-C6`):
//! - **ZERO** `kqueue(EVFILT_PROC, NOTE_FORK | NOTE_TRACK)`.
//! - **ZERO** `lsof` invocations.
//! - **ZERO** heuristic auto-kill: ALWAYS tags snapshots [`SignalCompleteness::Partial`].
//! - Compile-time ABI sizes & offsets generated from Apple SDK `<libproc.h>` &
//!   `<sys/proc_info.h>` by `libs/proc-liveness/build.rs` (zero external crates).

#![cfg(target_os = "macos")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::classifier::{
    ExternalUnixIpc, PipeEndpoint, PressureSample, PressureScope, ProcessIdentity,
    ProcessNodeSample, ProcessTreeSample, ThreadRunState, ThreadSample, WorktreeLivenessInspector,
};
use crate::types::{
    ExplicitWaitHint, GraceSnooze, LivenessError, ProcessWorktreeHold, Sampled, SignalCompleteness,
    UnavailableReason, WorktreeHoldKind, WorktreeLivenessCheck,
};

#[allow(dead_code)]
mod abi {
    include!(concat!(env!("OUT_DIR"), "/macos_libproc_abi.rs"));
}

// Compile-time ABI bounds assertions against Apple SDK headers (`F1-H4`).
const _: () = {
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_FLAGS + 4 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_STATUS + 4 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_PID + 4 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_PPID + 4 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_UID + 4 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_PGID + 4 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_START_TVSEC + 8 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_BSDINFO_START_TVUSEC + 8 <= abi::EXPECTED_SIZE_PROC_BSDINFO);
    assert!(abi::EXPECTED_OFFSET_PIPE_FDINFO_HANDLE + 8 <= abi::EXPECTED_SIZE_PIPE_FDINFO);
    assert!(abi::EXPECTED_OFFSET_PIPE_FDINFO_PEERHANDLE + 8 <= abi::EXPECTED_SIZE_PIPE_FDINFO);
    assert!(abi::EXPECTED_OFFSET_SOCKET_FDINFO_FAMILY + 4 <= abi::EXPECTED_SIZE_SOCKET_FDINFO);
    assert!(abi::EXPECTED_OFFSET_SOCKET_FDINFO_SOI_PCB + 8 <= abi::EXPECTED_SIZE_SOCKET_FDINFO);
    assert!(
        abi::EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CONN_PCB + 8 <= abi::EXPECTED_SIZE_SOCKET_FDINFO
    );
    assert!(
        abi::EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CADDR_SUN_PATH + 104
            <= abi::EXPECTED_SIZE_SOCKET_FDINFO
    );
    assert!(abi::EXPECTED_OFFSET_PROC_FDINFO_FD + 4 <= abi::EXPECTED_SIZE_PROC_FDINFO);
    assert!(abi::EXPECTED_OFFSET_PROC_FDINFO_FDTYPE + 4 <= abi::EXPECTED_SIZE_PROC_FDINFO);
};

const PROC_PIDLISTFDS: libc::c_int = 1;
const PROC_PIDTBSDINFO: libc::c_int = 3;
const PROC_PIDLISTTHREADS: libc::c_int = 6;
const PROC_PIDVNODEPATHINFO: libc::c_int = 9;
const PROC_PIDTHREADINFO: libc::c_int = 5;

const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
const PROC_PIDFDPIPEINFO: libc::c_int = 6;

const PROX_FDTYPE_VNODE: u32 = 1;
const PROX_FDTYPE_SOCKET: u32 = 2;

const RUSAGE_INFO_V4: libc::c_int = 4;
const PROC_FLAG_TRACED: u32 = 2;
const MAXCOMLEN: usize = 16;
const SSTOP: u32 = 4;
const SZOMB: u32 = 5;

const TH_STATE_RUNNING: i32 = 1;
const TH_STATE_STOPPED: i32 = 2;
const TH_STATE_WAITING: i32 = 3;
const TH_STATE_UNINTERRUPTIBLE: i32 = 4;

pub const MAX_FDS_PER_PID: usize = 512;
pub const MAX_THREADS_PER_PID: usize = 256;
pub const MAX_TREE_PIDS: usize = 1024;

unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidfdinfo(
        pid: libc::c_int,
        fd: libc::c_int,
        flavor: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pid_rusage(
        pid: libc::c_int,
        flavor: libc::c_int,
        buffer: *mut libc::c_void,
    ) -> libc::c_int;
}

fn read_u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_i32_at(buf: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_at(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_cstr_at(buf: &[u8], off: usize, max_len: usize) -> String {
    let slice = &buf[off..(off + max_len).min(buf.len())];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

#[derive(Debug, Clone)]
pub struct MacosBsdInfo {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: i32,
    pub uid: u32,
    pub flags: u32,
    pub status: u32,
    pub comm: String,
    pub start_token: u64,
}

impl MacosBsdInfo {
    pub fn is_traced(&self) -> bool {
        (self.flags & PROC_FLAG_TRACED) != 0
    }

    pub fn is_stopped(&self) -> bool {
        self.status == SSTOP
    }

    pub fn is_zombie(&self) -> bool {
        self.status == SZOMB
    }
}

/// Read `proc_bsdinfo` for `pid`.
pub fn read_bsdinfo(pid: u32) -> Option<MacosBsdInfo> {
    let mut buf = vec![0u8; abi::EXPECTED_SIZE_PROC_BSDINFO];
    let rc = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDTBSDINFO,
            0,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as libc::c_int,
        )
    };
    if rc < buf.len() as libc::c_int {
        return None;
    }
    let tvsec = read_u64_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_START_TVSEC);
    let tvusec = read_u64_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_START_TVUSEC);
    Some(MacosBsdInfo {
        pid: read_u32_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_PID),
        ppid: read_u32_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_PPID),
        pgid: read_i32_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_PGID),
        uid: read_u32_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_UID),
        flags: read_u32_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_FLAGS),
        status: read_u32_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_STATUS),
        comm: read_cstr_at(&buf, abi::EXPECTED_OFFSET_PROC_BSDINFO_COMM, MAXCOMLEN),
        start_token: tvsec.saturating_mul(1_000_000).saturating_add(tvusec),
    })
}

/// Query exact macOS `PROC_PIDFDPIPEINFO` handles (`pipe_handle`, `pipe_peerhandle`) for a pipe FD
/// (`F1-C6`: NEVER uses `fstat().st_ino`, which is `0` on XNU!).
pub fn query_pipe_endpoint(pid: u32, raw_fd: libc::c_int) -> Option<PipeEndpoint> {
    let mut buf = vec![0u8; abi::EXPECTED_SIZE_PIPE_FDINFO];
    let rc = unsafe {
        proc_pidfdinfo(
            pid as libc::c_int,
            raw_fd,
            PROC_PIDFDPIPEINFO,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as libc::c_int,
        )
    };
    if rc < buf.len() as libc::c_int {
        return None;
    }
    let handle = read_u64_at(&buf, abi::EXPECTED_OFFSET_PIPE_FDINFO_HANDLE);
    let peer = read_u64_at(&buf, abi::EXPECTED_OFFSET_PIPE_FDINFO_PEERHANDLE);
    if handle == 0 {
        return None;
    }
    Some(PipeEndpoint::macos_handles(handle, peer))
}

/// Query the daemon's own stdin write-end pipe handle pair (`F1-C6`).
pub fn query_daemon_stdin_pipe_endpoint(raw_fd: libc::c_int) -> Option<PipeEndpoint> {
    query_pipe_endpoint(std::process::id(), raw_fd)
}

/// Enumerate all live PIDs via `proc_listallpids` (ZERO `kqueue NOTE_TRACK`, ZERO `lsof`).
pub fn list_all_pids() -> Vec<u32> {
    let count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Vec::new();
    }
    let cap = (count as usize).saturating_add(64);
    let mut pids = vec![0 as libc::pid_t; cap];
    let bytes = (cap * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    let filled = unsafe { proc_listallpids(pids.as_mut_ptr().cast::<libc::c_void>(), bytes) };
    if filled <= 0 {
        return Vec::new();
    }
    pids.truncate((filled as usize).min(cap));
    pids.into_iter()
        .filter(|&p| p > 0)
        .map(|p| p as u32)
        .collect()
}

/// Create a single-PID `kqueue(EVFILT_PROC, NOTE_EXIT)` watcher on `root_pid` ONLY
/// (ZERO `NOTE_FORK`/`NOTE_TRACK`!) so `root_pid` exit is detected WITHOUT premature reaping
/// (`INV-PGID-PIN`, `OS-MAC-03`).
pub fn create_single_pid_exit_kqueue(root_pid: u32) -> io::Result<OwnedFd> {
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(kq) };
    let kev = libc::kevent {
        ident: root_pid as usize,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let rc = unsafe {
        libc::kevent(
            owned.as_raw_fd(),
            &kev,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Walk ancestor chain of `start_pid` via `proc_pidinfo(PROC_PIDTBSDINFO)` (bounded at 64 hops).
pub fn collect_ancestor_pids(start_pid: u32) -> BTreeSet<u32> {
    let mut ancestors = BTreeSet::new();
    let mut cur = start_pid;
    for _ in 0..64 {
        let Some(info) = read_bsdinfo(cur) else {
            break;
        };
        if info.ppid <= 1 || !ancestors.insert(info.ppid) {
            break;
        }
        cur = info.ppid;
    }
    ancestors
}

/// Passive lock-holder check for `<home>/daemon.pid` via `fcntl(F_GETLK)` (NEVER `LOCK_EX`!).
pub fn passive_find_pid_file_lock_holder(pid_file: &Path) -> Option<u32> {
    let file = std::fs::File::open(pid_file).ok()?;
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK;
    fl.l_whence = libc::SEEK_SET as i16;
    fl.l_start = 0;
    fl.l_len = 0;
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) };
    if rc == 0 && fl.l_type != libc::F_UNLCK && fl.l_pid > 0 {
        return Some(fl.l_pid as u32);
    }
    let raw = std::fs::read_to_string(pid_file).ok()?;
    let pid = raw.trim().parse::<u32>().ok()?;
    if pid != 0 && read_bsdinfo(pid).is_some() {
        Some(pid)
    } else {
        None
    }
}

/// Send signal to `pid` ONLY after verifying `(start_token, uid)` matches (`F1-H1`).
pub fn verified_send_signal(pid: u32, expected_start_token: u64, own_uid: u32, sig: i32) -> bool {
    let Some(info) = read_bsdinfo(pid) else {
        return false;
    };
    if info.start_token != expected_start_token || info.uid != own_uid {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

/// Per-tick snapshot cache for macOS `proc_listallpids` + `proc_bsdinfo`.
#[derive(Debug, Default)]
pub struct MacosTickCaches {
    pub bsd_map: Option<BTreeMap<u32, MacosBsdInfo>>,
}

impl MacosTickCaches {
    pub fn clear_for_tick(&mut self) {
        self.bsd_map = None;
    }

    pub fn ensure_bsd_map(&mut self) -> &BTreeMap<u32, MacosBsdInfo> {
        if self.bsd_map.is_none() {
            let mut map = BTreeMap::new();
            for pid in list_all_pids() {
                if let Some(info) = read_bsdinfo(pid) {
                    map.insert(pid, info);
                }
            }
            self.bsd_map = Some(map);
        }
        self.bsd_map.as_ref().expect("initialized above")
    }
}

/// Input metadata for a macOS sample tick.
#[derive(Debug, Clone)]
pub struct MacosSampleRequest {
    pub root: ProcessIdentity,
    pub root_pgid: i32,
    pub foreground_non_interactive: bool,
    pub foreground_wait_ms: Option<u64>,
    pub daemon_stdin_pipe: Option<PipeEndpoint>,
    pub raw_output_bytes: u64,
    pub meaningful_output_bytes: u64,
    pub explicit_wait_hint: Option<ExplicitWaitHint>,
    pub grace_snooze: Option<GraceSnooze>,
    pub now_ms: u64,
}

#[derive(Debug, Default)]
pub struct MacosLibprocSampler;

impl MacosLibprocSampler {
    pub fn new() -> Self {
        Self
    }

    pub fn discover_tree_pids(
        &self,
        root: ProcessIdentity,
        root_pgid: i32,
        caches: &mut MacosTickCaches,
    ) -> (Vec<MacosBsdInfo>, bool, Vec<ProcessIdentity>) {
        let all = caches.ensure_bsd_map();
        let mut children_by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for info in all.values() {
            children_by_ppid
                .entry(info.ppid)
                .or_default()
                .push(info.pid);
        }
        let mut selected: BTreeMap<u32, MacosBsdInfo> = BTreeMap::new();
        let mut truncated = false;
        let mut queue = VecDeque::new();
        if let Some(r) = all.get(&root.pid)
            && r.start_token == root.start_token
        {
            queue.push_back(root.pid);
        }
        for info in all.values() {
            if info.pgid == root_pgid && root_pgid > 0 {
                queue.push_back(info.pid);
            }
        }
        while let Some(pid) = queue.pop_front() {
            if selected.contains_key(&pid) {
                continue;
            }
            if selected.len() >= MAX_TREE_PIDS {
                truncated = true;
                break;
            }
            if let Some(info) = all.get(&pid) {
                selected.insert(pid, info.clone());
                if let Some(kids) = children_by_ppid.get(&pid) {
                    for &kid in kids {
                        queue.push_back(kid);
                    }
                }
            }
        }
        let escaped: Vec<ProcessIdentity> = selected
            .values()
            .filter(|i| i.pid != root.pid && i.pgid != root_pgid && !i.is_zombie())
            .map(|i| ProcessIdentity {
                pid: i.pid,
                start_token: i.start_token,
            })
            .collect();
        (selected.into_values().collect(), truncated, escaped)
    }

    pub fn sample_tree(
        &self,
        req: &MacosSampleRequest,
        caches: &mut MacosTickCaches,
    ) -> (ProcessTreeSample, Vec<ProcessIdentity>) {
        let (infos, tree_truncated, escaped) =
            self.discover_tree_pids(req.root, req.root_pgid, caches);
        let root_info = infos.iter().find(|i| i.pid == req.root.pid);
        let root_exited = root_info.is_none() || root_info.is_some_and(|i| i.is_zombie());
        let observed_root = root_info
            .map(|i| ProcessIdentity {
                pid: i.pid,
                start_token: i.start_token,
            })
            .unwrap_or(req.root);
        if root_exited {
            return (
                ProcessTreeSample {
                    sampled_at_ms: req.now_ms,
                    root: observed_root,
                    root_exited: true,
                    completeness: SignalCompleteness::Partial,
                    tree_truncated: false,
                    foreground_non_interactive: req.foreground_non_interactive,
                    foreground_wait_ms: req.foreground_wait_ms,
                    daemon_stdin_pipe: req.daemon_stdin_pipe,
                    raw_output_bytes: req.raw_output_bytes,
                    meaningful_output_bytes: req.meaningful_output_bytes,
                    explicit_wait_hint: req.explicit_wait_hint,
                    grace_snooze: req.grace_snooze.clone(),
                    nodes: BTreeMap::new(),
                    pressure: PressureSample::default(),
                },
                escaped,
            );
        }

        let non_zombie_ppids: BTreeSet<u32> = infos
            .iter()
            .filter(|i| !i.is_zombie())
            .map(|i| i.ppid)
            .collect();

        // Collect all AF_UNIX PCBs inside the tree for external peer exclusion (`F1-C2`).
        type UnixSocketInfo = (u64, u64, String);
        let mut raw_unix_by_pid: BTreeMap<u32, Sampled<Vec<UnixSocketInfo>>> = BTreeMap::new();
        let mut tree_unix_pcbs: BTreeSet<u64> = BTreeSet::new();
        let mut fd0_pipe_by_pid: BTreeMap<u32, Option<PipeEndpoint>> = BTreeMap::new();

        for info in &infos {
            if info.is_zombie() {
                continue;
            }
            fd0_pipe_by_pid.insert(info.pid, query_pipe_endpoint(info.pid, 0));
            let unix_socks = list_unix_sockets_bounded(info.pid);
            if let Sampled::Available(ref list) = unix_socks {
                for &(pcb, _, _) in list {
                    if pcb != 0 {
                        tree_unix_pcbs.insert(pcb);
                    }
                }
            }
            raw_unix_by_pid.insert(info.pid, unix_socks);
        }

        let mut nodes = BTreeMap::new();
        for info in &infos {
            if info.is_zombie() {
                continue;
            }
            let identity = ProcessIdentity {
                pid: info.pid,
                start_token: info.start_token,
            };
            let is_leaf = !non_zombie_ppids.contains(&info.pid);
            let rusage = read_rusage_v4(info.pid);
            let fd0_pipe = fd0_pipe_by_pid.remove(&info.pid).flatten();
            let threads = read_threads_bounded(info, fd0_pipe);

            let external_unix_ipc = match raw_unix_by_pid.remove(&info.pid) {
                Some(Sampled::Available(list)) => {
                    let ipcs = list
                        .into_iter()
                        .filter(|&(_, conn, _)| conn != 0)
                        .map(|(_, conn, path)| ExternalUnixIpc {
                            socket_path: if path.is_empty() {
                                format!("unix:[{conn:x}]")
                            } else {
                                path
                            },
                            peer_pid: None,
                            peer_outside_tree: !tree_unix_pcbs.contains(&conn),
                        })
                        .collect();
                    Sampled::Available(ipcs)
                }
                Some(Sampled::Unavailable(r)) => Sampled::Unavailable(r),
                None => Sampled::Available(Vec::new()),
            };

            let tracer_pid = Sampled::Available(if info.is_traced() { 1 } else { 0 });
            nodes.insert(
                identity,
                ProcessNodeSample {
                    identity,
                    ppid: info.ppid,
                    pgid: info.pgid,
                    comm: info.comm.clone(),
                    cmdline_redacted: info.comm.clone(),
                    is_leaf,
                    tracer_pid,
                    cpu_user_us: rusage.user_us,
                    cpu_system_us: rusage.system_us,
                    child_cpu_user_us: rusage.child_user_us,
                    child_cpu_system_us: rusage.child_system_us,
                    disk_read_bytes: rusage.disk_read,
                    disk_write_bytes: rusage.disk_write,
                    syscall_rchar: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    syscall_wchar: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    syscall_read_ops: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    syscall_write_ops: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    majflt: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    swap_bytes: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    rss_bytes: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    threads,
                    // Unprobed AF_INET/AF_INET6 sockets MUST fail closed as `Unavailable` so
                    // Rule 4 never falsely concludes "0 external sockets" on macOS (`F1-H4`).
                    sockets: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                    external_unix_ipc,
                    file_locks: Sampled::Available(Vec::new()),
                    holds_stdio_pipe: fd0_pipe.is_some(),
                    has_dead_pipe_read: false,
                },
            );
        }

        (
            ProcessTreeSample {
                sampled_at_ms: req.now_ms,
                root: observed_root,
                root_exited: false,
                // F1-H4: macOS ALWAYS tags Partial completeness -> zero heuristic auto-kills!
                completeness: SignalCompleteness::Partial,
                tree_truncated,
                foreground_non_interactive: req.foreground_non_interactive,
                foreground_wait_ms: req.foreground_wait_ms,
                daemon_stdin_pipe: req.daemon_stdin_pipe,
                raw_output_bytes: req.raw_output_bytes,
                meaningful_output_bytes: req.meaningful_output_bytes,
                explicit_wait_hint: req.explicit_wait_hint,
                grace_snooze: req.grace_snooze.clone(),
                nodes,
                pressure: PressureSample {
                    scope: PressureScope::HostWide,
                    ..Default::default()
                },
            },
            escaped,
        )
    }
}

struct MacosRusage {
    user_us: Sampled<u64>,
    system_us: Sampled<u64>,
    child_user_us: Sampled<u64>,
    child_system_us: Sampled<u64>,
    disk_read: Sampled<u64>,
    disk_write: Sampled<u64>,
}

fn read_rusage_v4(pid: u32) -> MacosRusage {
    let mut buf = vec![0u8; abi::EXPECTED_SIZE_RUSAGE_INFO_V4];
    let rc = unsafe {
        proc_pid_rusage(
            pid as libc::c_int,
            RUSAGE_INFO_V4,
            buf.as_mut_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 {
        let reason = match io::Error::last_os_error().raw_os_error() {
            Some(libc::EPERM) => UnavailableReason::Eperm,
            Some(libc::EACCES) => UnavailableReason::Eacces,
            Some(libc::ESRCH) => UnavailableReason::NotFound,
            _ => UnavailableReason::KernelHidden,
        };
        return MacosRusage {
            user_us: Sampled::Unavailable(reason),
            system_us: Sampled::Unavailable(reason),
            child_user_us: Sampled::Unavailable(reason),
            child_system_us: Sampled::Unavailable(reason),
            disk_read: Sampled::Unavailable(reason),
            disk_write: Sampled::Unavailable(reason),
        };
    }
    // Note: mach timebase approx ns -> us (divide by 1000).
    let to_us = |ns: u64| ns / 1_000;
    MacosRusage {
        user_us: Sampled::Available(to_us(read_u64_at(
            &buf,
            abi::EXPECTED_OFFSET_RUSAGE_INFO_V4_USER_TIME,
        ))),
        system_us: Sampled::Available(to_us(read_u64_at(
            &buf,
            abi::EXPECTED_OFFSET_RUSAGE_INFO_V4_SYSTEM_TIME,
        ))),
        child_user_us: Sampled::Available(to_us(read_u64_at(
            &buf,
            abi::EXPECTED_OFFSET_RUSAGE_INFO_V4_CHILD_USER_TIME,
        ))),
        child_system_us: Sampled::Available(to_us(read_u64_at(
            &buf,
            abi::EXPECTED_OFFSET_RUSAGE_INFO_V4_CHILD_SYSTEM_TIME,
        ))),
        disk_read: Sampled::Available(read_u64_at(
            &buf,
            abi::EXPECTED_OFFSET_RUSAGE_INFO_V4_DISKIO_READ,
        )),
        disk_write: Sampled::Available(read_u64_at(
            &buf,
            abi::EXPECTED_OFFSET_RUSAGE_INFO_V4_DISKIO_WRITE,
        )),
    }
}

fn read_threads_bounded(
    info: &MacosBsdInfo,
    fd0_pipe: Option<PipeEndpoint>,
) -> Sampled<Vec<ThreadSample>> {
    let mut tids = vec![0u64; MAX_THREADS_PER_PID + 1];
    let bytes = (tids.len() * std::mem::size_of::<u64>()) as libc::c_int;
    let rc = unsafe {
        proc_pidinfo(
            info.pid as libc::c_int,
            PROC_PIDLISTTHREADS,
            0,
            tids.as_mut_ptr().cast::<libc::c_void>(),
            bytes,
        )
    };
    if rc < 0 {
        return Sampled::Unavailable(UnavailableReason::Eperm);
    }
    let count = (rc as usize) / std::mem::size_of::<u64>();
    if count > MAX_THREADS_PER_PID {
        return Sampled::Unavailable(UnavailableReason::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    for &tid in tids.iter().take(count) {
        let mut tbuf = vec![0u8; abi::EXPECTED_SIZE_PROC_THREADINFO];
        let trc = unsafe {
            proc_pidinfo(
                info.pid as libc::c_int,
                PROC_PIDTHREADINFO,
                tid,
                tbuf.as_mut_ptr().cast::<libc::c_void>(),
                tbuf.len() as libc::c_int,
            )
        };
        let state = if info.is_stopped() {
            ThreadRunState::StoppedT
        } else if trc >= tbuf.len() as libc::c_int {
            match read_i32_at(&tbuf, abi::EXPECTED_OFFSET_PROC_THREADINFO_RUN_STATE) {
                TH_STATE_RUNNING => ThreadRunState::Running,
                TH_STATE_STOPPED => ThreadRunState::StoppedT,
                TH_STATE_UNINTERRUPTIBLE => ThreadRunState::UninterruptibleD,
                TH_STATE_WAITING => ThreadRunState::Sleeping,
                _ => ThreadRunState::Unknown,
            }
        } else {
            ThreadRunState::Sleeping
        };
        // macOS `PROC_PIDTHREADINFO` does not expose Linux `wchan`, so never tag arbitrary
        // sleeping threads as `blocked_on_stdin_pipe` (prevents false `StdinBlocked` kills of
        // `sleep`/`curl`/`cargo test` under `F1-C6` / `F1-H4`).
        let _ = fd0_pipe;
        out.push(ThreadSample {
            tid: tid as u32,
            state,
            wchan: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
            blocked_on_stdin_pipe: None,
            blocked_on_socket_wait: false,
        });
    }
    Sampled::Available(out)
}

fn list_fds_bounded(pid: u32) -> Sampled<Vec<(i32, u32)>> {
    let elem = abi::EXPECTED_SIZE_PROC_FDINFO;
    let max_bytes = ((MAX_FDS_PER_PID + 1) * elem) as libc::c_int;
    let mut buf = vec![0u8; max_bytes as usize];
    let rc = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDLISTFDS,
            0,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            max_bytes,
        )
    };
    if rc < 0 {
        return Sampled::Unavailable(UnavailableReason::Eperm);
    }
    let count = (rc as usize) / elem;
    if count > MAX_FDS_PER_PID {
        return Sampled::Unavailable(UnavailableReason::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = i * elem;
        let fd = read_i32_at(&buf, off + abi::EXPECTED_OFFSET_PROC_FDINFO_FD);
        let fdtype = read_u32_at(&buf, off + abi::EXPECTED_OFFSET_PROC_FDINFO_FDTYPE);
        out.push((fd, fdtype));
    }
    Sampled::Available(out)
}

fn list_unix_sockets_bounded(pid: u32) -> Sampled<Vec<(u64, u64, String)>> {
    let fds = match list_fds_bounded(pid) {
        Sampled::Available(v) => v,
        Sampled::Unavailable(r) => return Sampled::Unavailable(r),
    };
    let mut out = Vec::new();
    let mut sbuf = vec![0u8; abi::EXPECTED_SIZE_SOCKET_FDINFO];
    for (fd, fdtype) in fds {
        if fdtype != PROX_FDTYPE_SOCKET {
            continue;
        }
        let rc = unsafe {
            proc_pidfdinfo(
                pid as libc::c_int,
                fd,
                PROC_PIDFDSOCKETINFO,
                sbuf.as_mut_ptr().cast::<libc::c_void>(),
                sbuf.len() as libc::c_int,
            )
        };
        if rc < sbuf.len() as libc::c_int {
            continue;
        }
        let family = read_i32_at(&sbuf, abi::EXPECTED_OFFSET_SOCKET_FDINFO_FAMILY);
        if family != libc::AF_UNIX {
            continue;
        }
        let pcb = read_u64_at(&sbuf, abi::EXPECTED_OFFSET_SOCKET_FDINFO_SOI_PCB);
        let conn = read_u64_at(&sbuf, abi::EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CONN_PCB);
        let path = read_cstr_at(
            &sbuf,
            abi::EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CADDR_SUN_PATH,
            104,
        );
        out.push((pcb, conn, path));
    }
    Sampled::Available(out)
}

#[derive(Debug, Clone)]
pub struct MacosTrackedWorktreeTask {
    pub task_id: String,
    pub pid: u32,
    pub start_token: u64,
    pub comm: String,
    pub cwd: String,
}

/// macOS [`WorktreeLivenessInspector`] via `PROC_PIDVNODEPATHINFO` + `PROC_PIDFDVNODEPATHINFO`.
#[derive(Debug, Default)]
pub struct MacosWorktreeLivenessInspector {
    tracked_tasks: std::sync::Mutex<Vec<MacosTrackedWorktreeTask>>,
}

impl MacosWorktreeLivenessInspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_tracked_tasks(&self, tasks: Vec<MacosTrackedWorktreeTask>) {
        *self.tracked_tasks.lock().unwrap_or_else(|p| p.into_inner()) = tasks;
    }

    pub fn check_path(&self, worktree_root: &str) -> Result<WorktreeLivenessCheck, LivenessError> {
        let root_path = Path::new(worktree_root);
        let canonical_root =
            std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
        let own_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();

        let mut holders = Vec::new();
        let mut opaque_pids = Vec::new();

        // 1. Check tracked daemon tasks.
        let tracked = self
            .tracked_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for task in &tracked {
            let task_cwd =
                std::fs::canonicalize(&task.cwd).unwrap_or_else(|_| PathBuf::from(&task.cwd));
            if task_cwd == canonical_root || task_cwd.starts_with(&canonical_root) {
                holders.push(ProcessWorktreeHold {
                    pid: task.pid,
                    start_token: task.start_token,
                    comm: task.comm.clone(),
                    hold_kind: WorktreeHoldKind::DaemonTask {
                        task_id: task.task_id.clone(),
                    },
                    matched_path: task_cwd.to_string_lossy().into_owned(),
                });
            }
        }

        // 2. Scan own-UID non-zombie processes and compute tracked-task ancestry/PGID closure
        //    (mirrors Linux MF-1 so unrelated macOS desktop apps with >MAX_FDS_PER_PID or SIP
        //    EPERM do not poison `agent.salvage` with false `Indeterminate`).
        let mut own_infos: BTreeMap<u32, MacosBsdInfo> = BTreeMap::new();
        for pid in list_all_pids() {
            if pid == self_pid {
                continue;
            }
            let Some(info) = read_bsdinfo(pid) else {
                continue;
            };
            if info.uid != own_uid || info.is_zombie() {
                continue;
            }
            own_infos.insert(pid, info);
        }

        let mut epsilon_associated: BTreeSet<u32> = BTreeSet::new();
        let mut tracked_pgids: BTreeSet<i32> = BTreeSet::new();
        let mut children_by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (&pid, info) in &own_infos {
            children_by_ppid.entry(info.ppid).or_default().push(pid);
        }
        let mut queue: VecDeque<u32> = VecDeque::new();
        for task in &tracked {
            if let Some(info) = own_infos.get(&task.pid)
                && info.pgid > 0
            {
                tracked_pgids.insert(info.pgid);
            }
            if task.pid > 0 {
                tracked_pgids.insert(task.pid as i32);
                if epsilon_associated.insert(task.pid) {
                    queue.push_back(task.pid);
                }
            }
        }
        for (&pid, info) in &own_infos {
            if tracked_pgids.contains(&info.pgid) && epsilon_associated.insert(pid) {
                queue.push_back(pid);
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = children_by_ppid.get(&cur) {
                for &kid in kids {
                    if epsilon_associated.insert(kid) {
                        queue.push_back(kid);
                    }
                }
            }
        }

        for (&pid, info) in &own_infos {
            let is_epsilon_associated = epsilon_associated.contains(&pid);

            // Check CWD via PROC_PIDVNODEPATHINFO.
            let mut cwd_inside = false;
            let mut vbuf = vec![0u8; abi::EXPECTED_SIZE_PROC_VNODEPATHINFO];
            let vrc = unsafe {
                proc_pidinfo(
                    pid as libc::c_int,
                    PROC_PIDVNODEPATHINFO,
                    0,
                    vbuf.as_mut_ptr().cast::<libc::c_void>(),
                    vbuf.len() as libc::c_int,
                )
            };
            if vrc >= vbuf.len() as libc::c_int {
                let cwd = read_cstr_at(
                    &vbuf,
                    abi::EXPECTED_OFFSET_PROC_VNODEPATHINFO_CWD_PATH,
                    1024,
                );
                let cwd_path = PathBuf::from(&cwd);
                if cwd_path == canonical_root || cwd_path.starts_with(&canonical_root) {
                    cwd_inside = true;
                    holders.push(ProcessWorktreeHold {
                        pid,
                        start_token: info.start_token,
                        comm: info.comm.clone(),
                        hold_kind: WorktreeHoldKind::Cwd,
                        matched_path: cwd,
                    });
                }
            } else if is_epsilon_associated
                && matches!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM | libc::EACCES)
                )
            {
                opaque_pids.push(pid);
            }

            // Check open VNODE FDs via PROC_PIDFDVNODEPATHINFO (bounded).
            match list_fds_bounded(pid) {
                Sampled::Unavailable(_) => {
                    if is_epsilon_associated || cwd_inside {
                        opaque_pids.push(pid);
                    }
                }
                Sampled::Available(fds) => {
                    let mut fbuf = vec![0u8; abi::EXPECTED_SIZE_VNODE_FDINFOWITHPATH];
                    for (fd, fdtype) in fds {
                        if fdtype != PROX_FDTYPE_VNODE {
                            continue;
                        }
                        let frc = unsafe {
                            proc_pidfdinfo(
                                pid as libc::c_int,
                                fd,
                                PROC_PIDFDVNODEPATHINFO,
                                fbuf.as_mut_ptr().cast::<libc::c_void>(),
                                fbuf.len() as libc::c_int,
                            )
                        };
                        if frc >= fbuf.len() as libc::c_int {
                            let path_str = read_cstr_at(
                                &fbuf,
                                abi::EXPECTED_OFFSET_VNODE_FDINFOWITHPATH_PATH,
                                1024,
                            );
                            let p = PathBuf::from(&path_str);
                            if p == canonical_root || p.starts_with(&canonical_root) {
                                holders.push(ProcessWorktreeHold {
                                    pid,
                                    start_token: info.start_token,
                                    comm: info.comm.clone(),
                                    hold_kind: WorktreeHoldKind::OpenFd,
                                    matched_path: path_str,
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }

        if !holders.is_empty() {
            return Ok(WorktreeLivenessCheck::InUse { holders });
        }
        opaque_pids.sort_unstable();
        opaque_pids.dedup();
        if !opaque_pids.is_empty() {
            return Ok(WorktreeLivenessCheck::Indeterminate {
                opaque_pids,
                reason: "SIP/EPERM or FD table truncation prevented complete macOS inspection"
                    .to_owned(),
            });
        }
        Ok(WorktreeLivenessCheck::Clear)
    }
}

impl WorktreeLivenessInspector for MacosWorktreeLivenessInspector {
    type Error = LivenessError;

    fn check_worktree_in_use_str(
        &self,
        worktree_root: &str,
        _session_id: &str,
    ) -> Result<WorktreeLivenessCheck, LivenessError> {
        self.check_path(worktree_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn unix_socket_abi_pairs_soi_pcb_with_unsi_conn_pcb_and_reads_caddr() {
        // 1. Connected socketpair inside the same process: own `soi_pcb` MUST match peer `unsi_conn_pcb`.
        let (a, b) = UnixStream::pair().expect("unix socketpair");
        let list = match list_unix_sockets_bounded(std::process::id()) {
            Sampled::Available(v) => v,
            other => panic!("expected Available unix socket list, got {other:?}"),
        };
        let pcbs: BTreeSet<u64> = list
            .iter()
            .map(|&(pcb, _, _)| pcb)
            .filter(|&p| p != 0)
            .collect();
        let paired_inside = list
            .iter()
            .any(|&(pcb, conn, _)| pcb != 0 && conn != 0 && pcbs.contains(&conn));
        assert!(
            paired_inside,
            "expected socketpair endpoints to cross-match soi_pcb <-> unsi_conn_pcb: {list:?}"
        );
        drop((a, b));

        // 2. Client connected to a bound UnixListener: `unsi_caddr.ua_sun.sun_path` MUST carry the socket path.
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("abi_probe.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind listener");
        let client = UnixStream::connect(&sock_path).expect("connect client");
        let _accepted = listener.accept().expect("accept");
        let list2 = match list_unix_sockets_bounded(std::process::id()) {
            Sampled::Available(v) => v,
            other => panic!("expected Available unix socket list, got {other:?}"),
        };
        let expected_suffix = "abi_probe.sock";
        assert!(
            list2
                .iter()
                .any(|&(_, conn, ref path)| conn != 0 && path.ends_with(expected_suffix)),
            "expected connected AF_UNIX socket to expose caddr sun_path ending with {expected_suffix}, got {list2:?}"
        );
        drop((client, listener));
    }
}
