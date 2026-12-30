//! Real Linux `/proc` + `NETLINK_SOCK_DIAG` + `pidfd` sampler & worktree inspector
//! (`#6 §3.3, §4.1, §4.2, §6.2`).
//!
//! Hard safety invariants (`[D4]`):
//! - **ZERO** `prctl(PR_SET_CHILD_SUBREAPER, 1)` anywhere.
//! - **ZERO** host-wide `/proc/*/environ` scans.
//! - Always read `/proc/<pid>/stat` **FIRST**; if `state_char == 'D'`, **NEVER** open
//!   `/proc/<pid>/cmdline`, `/proc/<pid>/environ`, or `/proc/<pid>/maps` (`F1-C5`).
//! - Stream `/proc/<pid>/task` and `/proc/<pid>/fd` with `.take(MAX_* + 1)` — never `.collect()`
//!   unbounded `read_dir` (`F1-M1`).
//! - Cache `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` and `NETLINK_SOCK_DIAG` (`AF_UNIX`) per-`netns`
//!   at most ONCE per sampler tick (`F1-C2`, `F1-M1`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::classifier::{
    ExternalUnixIpc, FileLockWait, LockHolderState, PipeEndpoint, PressureSample, PressureScope,
    ProcessIdentity, ProcessNodeSample, ProcessTreeSample, SocketEndpoint, ThreadRunState,
    ThreadSample, WorktreeLivenessInspector,
};
use crate::types::{
    ExplicitWaitHint, GraceSnooze, LivenessError, ProcessWorktreeHold, Sampled, SignalCompleteness,
    UnavailableReason, WorktreeHoldKind, WorktreeLivenessCheck,
};

/// Maximum threads sampled per PID per tick (`F1-M1`, TBD, measure first).
pub const MAX_THREADS_PER_PID: usize = 256;

/// Maximum FDs sampled per PID per tick (`F1-M1`, TBD, measure first).
pub const MAX_FDS_PER_PID: usize = 512;

/// Maximum total PIDs included in a single process tree closure (`F1-M1`, TBD, measure first).
pub const MAX_TREE_PIDS: usize = 1024;

/// Bounded `SO_RCVTIMEO` for `NETLINK_SOCK_DIAG` dump queries (`F1-C2`, TBD, measure first).
pub const NETLINK_SOCK_DIAG_TIMEOUT_MS: i64 = 200;

/// Parsed lock-free `/proc/<pid>/stat` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatInfo {
    pub pid: u32,
    pub comm: String,
    pub state_char: char,
    pub ppid: u32,
    pub pgrp: i32,
    pub minflt: u64,
    pub majflt: u64,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub cutime_ticks: u64,
    pub cstime_ticks: u64,
    pub starttime: u64,
    pub rss_pages: u64,
}

/// Outcome of a `pidfd_open` + `starttime`/UID-verified signal delivery (`F1-H1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedSignalResult {
    Sent,
    AlreadyExited,
    IdentityMismatch,
    PermissionDenied,
    Error(i32),
}

/// Single `AF_UNIX` entry resolved via `NETLINK_SOCK_DIAG` (`F1-C2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixDiagEntry {
    pub ino: u64,
    pub peer_ino: Option<u64>,
    pub name: Option<String>,
}

/// Parsed socket entry from `/proc/<pid>/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetSocketEntry {
    pub inode: u64,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub is_established_or_syn: bool,
    pub is_loopback: bool,
    pub rx_queue: u64,
    pub tx_queue: u64,
}

/// Parsed `/proc/locks` line (`F1-H3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcLockRecord {
    pub kind: String,
    pub mode: String,
    pub pid: u32,
    pub dev_ino: String,
    pub is_blocked: bool,
}

/// Per-tick shared caches owned by `DedicatedSamplerThread` (`F1-M1`).
#[derive(Debug, Default)]
pub struct LinuxTickCaches {
    pub netns_tcp_udp: BTreeMap<u64, BTreeMap<u64, ProcNetSocketEntry>>,
    pub netns_unix_diag: BTreeMap<u64, Sampled<BTreeMap<u64, UnixDiagEntry>>>,
    pub proc_locks: Option<Sampled<Vec<ProcLockRecord>>>,
    pub netns_parse_count: u64,
    pub unix_diag_query_count: u64,
    pub proc_locks_parse_count: u64,
    /// Snapshot of all live own-UID `/proc/<pid>/stat` entries parsed once per tick.
    pub all_stats: Option<BTreeMap<u32, ProcStatInfo>>,
}

impl LinuxTickCaches {
    pub fn clear_for_tick(&mut self) {
        self.netns_tcp_udp.clear();
        self.netns_unix_diag.clear();
        self.proc_locks = None;
        self.all_stats = None;
    }

    pub fn ensure_all_stats(&mut self) -> &BTreeMap<u32, ProcStatInfo> {
        if self.all_stats.is_none() {
            let mut map = BTreeMap::new();
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                        continue;
                    };
                    if let Ok(stat) = read_proc_stat(pid) {
                        map.insert(pid, stat);
                    }
                }
            }
            self.all_stats = Some(map);
        }
        self.all_stats.as_ref().expect("initialized above")
    }

    pub fn get_or_parse_netns_sockets(
        &mut self,
        netns_ino: u64,
        pid: u32,
    ) -> &BTreeMap<u64, ProcNetSocketEntry> {
        if !self.netns_tcp_udp.contains_key(&netns_ino) {
            self.netns_parse_count = self.netns_parse_count.saturating_add(1);
            let table = parse_proc_net_tables_for_pid(pid);
            self.netns_tcp_udp.insert(netns_ino, table);
        }
        self.netns_tcp_udp.get(&netns_ino).expect("inserted above")
    }

    pub fn get_or_query_unix_diag(
        &mut self,
        netns_ino: u64,
        self_netns_ino: Option<u64>,
    ) -> &Sampled<BTreeMap<u64, UnixDiagEntry>> {
        if !self.netns_unix_diag.contains_key(&netns_ino) {
            self.unix_diag_query_count = self.unix_diag_query_count.saturating_add(1);
            let res = if self_netns_ino.is_none_or(|s| s == netns_ino) {
                query_unix_sock_diag_netlink()
            } else {
                // Cross-netns sockets cannot be queried from daemon's netns without setns.
                Sampled::Unavailable(UnavailableReason::Eperm)
            };
            self.netns_unix_diag.insert(netns_ino, res);
        }
        self.netns_unix_diag
            .get(&netns_ino)
            .expect("inserted above")
    }

    pub fn get_or_parse_proc_locks(&mut self) -> &Sampled<Vec<ProcLockRecord>> {
        if self.proc_locks.is_none() {
            self.proc_locks_parse_count = self.proc_locks_parse_count.saturating_add(1);
            self.proc_locks = Some(read_proc_locks());
        }
        self.proc_locks.as_ref().expect("initialized above")
    }
}

/// Parse `/proc/<pid>/stat` text (handles arbitrary `comm` containing spaces or `)`!).
pub fn parse_proc_stat_str(raw: &str) -> Option<ProcStatInfo> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = raw[..open].trim().parse().ok()?;
    let comm = raw[open + 1..close].to_owned();
    let rest = raw.get(close + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] = field 3 (state), fields[1] = field 4 (ppid), fields[2] = field 5 (pgrp),
    // fields[7] = field 10 (minflt), fields[9] = field 12 (majflt),
    // fields[11] = field 14 (utime), fields[12] = field 15 (stime),
    // fields[13] = field 16 (cutime), fields[14] = field 17 (cstime),
    // fields[19] = field 22 (starttime), fields[21] = field 24 (rss).
    if fields.len() < 22 {
        return None;
    }
    let state_char = fields[0].chars().next()?;
    let ppid = fields[1].parse::<u32>().ok()?;
    let pgrp = fields[2].parse::<i32>().ok()?;
    let minflt = fields[7].parse::<u64>().ok()?;
    let majflt = fields[9].parse::<u64>().ok()?;
    let utime_ticks = fields[11].parse::<u64>().ok()?;
    let stime_ticks = fields[12].parse::<u64>().ok()?;
    let cutime_ticks = fields[13].parse::<i64>().ok().unwrap_or(0).max(0) as u64;
    let cstime_ticks = fields[14].parse::<i64>().ok().unwrap_or(0).max(0) as u64;
    let starttime = fields[19].parse::<u64>().ok()?;
    let rss_pages = fields[21].parse::<i64>().ok().unwrap_or(0).max(0) as u64;

    Some(ProcStatInfo {
        pid,
        comm,
        state_char,
        ppid,
        pgrp,
        minflt,
        majflt,
        utime_ticks,
        stime_ticks,
        cutime_ticks,
        cstime_ticks,
        starttime,
        rss_pages,
    })
}

/// Read `/proc/<pid>/stat` lock-free (never acquires `mm->mmap_lock`, safe on `STAT D`!).
pub fn read_proc_stat(pid: u32) -> io::Result<ProcStatInfo> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_stat_str(&raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed /proc/<pid>/stat"))
}

/// Read `/proc/<pid>/stat` starttime and directory owner UID (`st_uid`) for `pidfd` verification.
pub fn read_proc_stat_starttime_and_uid(pid: u32) -> Option<(u64, u32)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(format!("/proc/{pid}")).ok()?;
    let stat = read_proc_stat(pid).ok()?;
    Some((stat.starttime, meta.uid()))
}

/// Read lock-free `/proc/<pid>/comm`.
pub fn read_proc_comm(pid: u32) -> Option<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(raw.trim_end_matches('\n').to_owned())
}

/// Read lock-free `TracerPid` and `VmSwap` (bytes) from `/proc/<pid>/status`.
pub fn read_proc_status_fields(pid: u32) -> (Sampled<u32>, Sampled<u64>) {
    let raw = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(s) => s,
        Err(err) => {
            let r = map_io_unavailable(&err);
            return (Sampled::Unavailable(r), Sampled::Unavailable(r));
        }
    };
    let mut tracer = Sampled::Available(0u32);
    let mut vm_swap_bytes = Sampled::Available(0u64);
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("TracerPid:") {
            if let Ok(t) = val.trim().parse::<u32>() {
                tracer = Sampled::Available(t);
            }
        } else if let Some(val) = line.strip_prefix("VmSwap:")
            && let Some(kb_str) = val.split_whitespace().next()
            && let Ok(kb) = kb_str.parse::<u64>()
        {
            vm_swap_bytes = Sampled::Available(kb.saturating_mul(1024));
        }
    }
    (tracer, vm_swap_bytes)
}

/// Read `/proc/<pid>/cmdline` ONLY when `state_char != 'D'` (`F1-C5`).
///
/// Strictly returns `Sampled::Unavailable(UnavailableReason::StatDSkipped)` when `state_char == 'D'`
/// without ever opening `/proc/<pid>/cmdline`!
pub fn read_proc_cmdline_stat_d_safe(pid: u32, state_char: char) -> Sampled<String> {
    if state_char == 'D' {
        return Sampled::Unavailable(UnavailableReason::StatDSkipped);
    }
    match std::fs::read(format!("/proc/{pid}/cmdline")) {
        Ok(bytes) => {
            let joined = bytes
                .split(|&b| b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            Sampled::Available(joined)
        }
        Err(err) => Sampled::Unavailable(map_io_unavailable(&err)),
    }
}

/// Open a non-blocking Linux `pidfd` (`SYS_pidfd_open`, `PIDFD_NONBLOCK`) (`INV-PGID-PIN`).
pub fn pidfd_open_nonblock(pid: u32) -> io::Result<OwnedFd> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            pid as libc::pid_t,
            libc::PIDFD_NONBLOCK as libc::c_uint,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(rc as libc::c_int) })
    }
}

/// Open `pidfd` FIRST, verify `(starttime, uid)` WHILE holding `pidfd`, then deliver `sig`
/// atomically via `SYS_pidfd_send_signal` (`F1-H1`). Eliminates PID-reuse TOCTOU!
pub fn pidfd_send_verified_signal(
    pid: u32,
    expected_start_token: u64,
    own_uid: u32,
    sig: i32,
) -> VerifiedSignalResult {
    let pfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
    if pfd < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ESRCH) => VerifiedSignalResult::AlreadyExited,
            Some(libc::EPERM | libc::EACCES) => VerifiedSignalResult::PermissionDenied,
            Some(libc::ENOSYS) => {
                // Fallback for kernels < 5.3: verify immediately before kill.
                if read_proc_stat_starttime_and_uid(pid) != Some((expected_start_token, own_uid)) {
                    return VerifiedSignalResult::IdentityMismatch;
                }
                let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
                if rc == 0 {
                    VerifiedSignalResult::Sent
                } else {
                    match io::Error::last_os_error().raw_os_error() {
                        Some(libc::ESRCH) => VerifiedSignalResult::AlreadyExited,
                        Some(libc::EPERM | libc::EACCES) => VerifiedSignalResult::PermissionDenied,
                        Some(code) => VerifiedSignalResult::Error(code),
                        None => VerifiedSignalResult::Error(libc::EIO),
                    }
                }
            }
            Some(code) => VerifiedSignalResult::Error(code),
            None => VerifiedSignalResult::Error(libc::EIO),
        };
    }
    let owned = unsafe { OwnedFd::from_raw_fd(pfd as libc::c_int) };
    if read_proc_stat_starttime_and_uid(pid) != Some((expected_start_token, own_uid)) {
        return VerifiedSignalResult::IdentityMismatch;
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            owned.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if rc == 0 {
        VerifiedSignalResult::Sent
    } else {
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => VerifiedSignalResult::AlreadyExited,
            Some(libc::EPERM | libc::EACCES) => VerifiedSignalResult::PermissionDenied,
            Some(code) => VerifiedSignalResult::Error(code),
            None => VerifiedSignalResult::Error(libc::EIO),
        }
    }
}

/// Query the Linux pipe inode of a daemon-owned stdin write-end raw FD (`F1-C6`).
pub fn query_daemon_stdin_pipe_endpoint(raw_fd: libc::c_int) -> Option<PipeEndpoint> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(raw_fd, &mut st) };
    if rc != 0 || st.st_ino == 0 {
        return None;
    }
    Some(PipeEndpoint::linux_inode(st.st_ino))
}

/// Query `/proc/<pid>/ns/net` inode for per-`netns` socket caching (`F1-M1`).
pub fn read_netns_inode(pid: u32) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(format!("/proc/{pid}/ns/net"))
        .ok()
        .map(|m| m.ino())
}

/// Query `/proc/self/ns/net` inode.
pub fn read_self_netns_inode() -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self/ns/net").ok().map(|m| m.ino())
}

// ---------------------------------------------------------------------------
// NETLINK_SOCK_DIAG (AF_UNIX) Resolver (F1-C2)
// ---------------------------------------------------------------------------

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const UDIAG_SHOW_NAME: u32 = 0x01;
const UDIAG_SHOW_PEER: u32 = 0x04;
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_PEER: u16 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct UnixDiagReq {
    sdiag_family: u8,
    sdiag_protocol: u8,
    pad: u16,
    udiag_states: u32,
    udiag_ino: u32,
    udiag_show: u32,
    udiag_cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnixDiagMsg {
    udiag_family: u8,
    udiag_type: u8,
    udiag_state: u8,
    pad: u8,
    udiag_ino: u32,
    udiag_cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetlinkUnixDumpReq {
    nlh: libc::nlmsghdr,
    req: UnixDiagReq,
}

/// Query all `AF_UNIX` sockets in the current network namespace via `NETLINK_SOCK_DIAG` (`F1-C2`).
///
/// Unprivileged on Linux; resolves `udiag_ino -> { peer_ino, name }` for `nix-daemon`,
/// `docker.sock`, `podman.sock`, and excludes in-tree `socketpair()` peers!
pub fn query_unix_sock_diag_netlink() -> Sampled<BTreeMap<u64, UnixDiagEntry>> {
    let fd_raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if fd_raw < 0 {
        return Sampled::Unavailable(map_io_unavailable(&io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd_raw) };

    let tv = libc::timeval {
        tv_sec: NETLINK_SOCK_DIAG_TIMEOUT_MS / 1_000,
        tv_usec: (NETLINK_SOCK_DIAG_TIMEOUT_MS % 1_000) * 1_000,
    };
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };

    let packet = NetlinkUnixDumpReq {
        nlh: libc::nlmsghdr {
            nlmsg_len: std::mem::size_of::<NetlinkUnixDumpReq>() as u32,
            nlmsg_type: SOCK_DIAG_BY_FAMILY,
            nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        },
        req: UnixDiagReq {
            sdiag_family: libc::AF_UNIX as u8,
            sdiag_protocol: 0,
            pad: 0,
            udiag_states: 0xFFFF_FFFF,
            udiag_ino: 0,
            udiag_show: UDIAG_SHOW_NAME | UDIAG_SHOW_PEER,
            udiag_cookie: [0, 0],
        },
    };

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            (&packet as *const NetlinkUnixDumpReq).cast::<libc::c_void>(),
            std::mem::size_of::<NetlinkUnixDumpReq>(),
            0,
            (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Sampled::Unavailable(map_io_unavailable(&io::Error::last_os_error()));
    }

    let mut map = BTreeMap::new();
    let mut buf = vec![0u8; 32 * 1024];
    for _ in 0..256 {
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Sampled::Unavailable(map_io_unavailable(&err));
        }
        if n == 0 {
            break;
        }
        let n = n as usize;
        let mut offset = 0usize;
        let hdr_size = std::mem::size_of::<libc::nlmsghdr>();
        let msg_size = std::mem::size_of::<UnixDiagMsg>();
        while offset + hdr_size <= n {
            let mut nlh: libc::nlmsghdr = unsafe { std::mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    buf.as_ptr().add(offset),
                    (&mut nlh as *mut libc::nlmsghdr).cast::<u8>(),
                    hdr_size,
                );
            }
            let msg_len = nlh.nlmsg_len as usize;
            if msg_len < hdr_size || offset + msg_len > n {
                break;
            }
            if nlh.nlmsg_type == libc::NLMSG_DONE as u16 {
                return Sampled::Available(map);
            }
            if nlh.nlmsg_type == libc::NLMSG_ERROR as u16 {
                return Sampled::Unavailable(UnavailableReason::Eperm);
            }
            if nlh.nlmsg_type == SOCK_DIAG_BY_FAMILY && msg_len >= hdr_size + msg_size {
                let mut umsg: UnixDiagMsg = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        buf.as_ptr().add(offset + hdr_size),
                        (&mut umsg as *mut UnixDiagMsg).cast::<u8>(),
                        msg_size,
                    );
                }
                let attrs_start = offset + nlmsg_align(hdr_size + msg_size);
                let attrs_end = offset + msg_len;
                let (name, peer_ino) =
                    parse_unix_diag_attrs(&buf[attrs_start.min(attrs_end)..attrs_end]);
                let ino = u64::from(umsg.udiag_ino);
                map.insert(
                    ino,
                    UnixDiagEntry {
                        ino,
                        peer_ino,
                        name,
                    },
                );
            }
            let step = nlmsg_align(msg_len);
            if step == 0 {
                break;
            }
            offset = offset.saturating_add(step);
        }
    }

    Sampled::Available(map)
}

const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn parse_unix_diag_attrs(attrs: &[u8]) -> (Option<String>, Option<u64>) {
    let mut name = None;
    let mut peer_ino = None;
    let mut pos = 0usize;
    while pos + 4 <= attrs.len() {
        let rta_len = u16::from_ne_bytes([attrs[pos], attrs[pos + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([attrs[pos + 2], attrs[pos + 3]]);
        if rta_len < 4 || pos + rta_len > attrs.len() {
            break;
        }
        let payload = &attrs[pos + 4..pos + rta_len];
        match rta_type {
            UNIX_DIAG_NAME if !payload.is_empty() => {
                if payload[0] == 0 {
                    // Abstract namespace socket (@name).
                    let rest = &payload[1..];
                    let trimmed = rest.split(|&b| b == 0).next().unwrap_or(rest);
                    name = Some(format!("@{}", String::from_utf8_lossy(trimmed)));
                } else {
                    let trimmed = payload.split(|&b| b == 0).next().unwrap_or(payload);
                    name = Some(String::from_utf8_lossy(trimmed).into_owned());
                }
            }
            UNIX_DIAG_PEER if payload.len() >= 4 => {
                let p = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if p != 0 {
                    peer_ino = Some(u64::from(p));
                }
            }
            _ => {}
        }
        let step = nlmsg_align(rta_len);
        if step == 0 {
            break;
        }
        pos = pos.saturating_add(step);
    }
    (name, peer_ino)
}

// ---------------------------------------------------------------------------
// /proc/<pid>/net/{tcp,tcp6,udp,udp6} & /proc/locks parsers
// ---------------------------------------------------------------------------

fn parse_proc_net_tables_for_pid(pid: u32) -> BTreeMap<u64, ProcNetSocketEntry> {
    let mut out = BTreeMap::new();
    for (file, is_v6, is_tcp) in [
        ("tcp", false, true),
        ("tcp6", true, true),
        ("udp", false, false),
        ("udp6", true, false),
    ] {
        if let Ok(raw) = std::fs::read_to_string(format!("/proc/{pid}/net/{file}")) {
            parse_proc_net_file(&raw, is_v6, is_tcp, &mut out);
        }
    }
    out
}

pub fn parse_proc_net_file(
    raw: &str,
    is_v6: bool,
    is_tcp: bool,
    out: &mut BTreeMap<u64, ProcNetSocketEntry>,
) {
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port, local_lo)) = parse_hex_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_addr, remote_port, remote_lo)) = parse_hex_endpoint(cols[2], is_v6) else {
            continue;
        };
        let state_hex = u8::from_str_radix(cols[3], 16).unwrap_or(0);
        // TCP: 0x01 ESTABLISHED, 0x02 SYN_SENT; UDP connected: 0x01 ESTABLISHED.
        let is_established_or_syn = if is_tcp {
            matches!(state_hex, 0x01 | 0x02)
        } else {
            state_hex == 0x01 && remote_port != 0
        };
        let (tx_queue, rx_queue) = cols[4]
            .split_once(':')
            .map(|(tx, rx)| {
                (
                    u64::from_str_radix(tx, 16).unwrap_or(0),
                    u64::from_str_radix(rx, 16).unwrap_or(0),
                )
            })
            .unwrap_or((0, 0));
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.insert(
            inode,
            ProcNetSocketEntry {
                inode,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                is_established_or_syn,
                is_loopback: local_lo && remote_lo,
                rx_queue,
                tx_queue,
            },
        );
    }
}

fn parse_hex_endpoint(raw: &str, is_v6: bool) -> Option<(String, u16, bool)> {
    let (addr_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        let octets = word.to_le_bytes();
        let ip = std::net::Ipv4Addr::from(octets);
        Some((ip.to_string(), port, ip.is_loopback()))
    } else if addr_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            let le = chunk.to_le_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&le);
        }
        let ip = std::net::Ipv6Addr::from(bytes);
        let is_lo = ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
        Some((ip.to_string(), port, is_lo))
    } else {
        None
    }
}

/// Parse `/proc/locks` (`F1-H3`: preserves `PID 0` cross-ns entries and maps `EACCES` cleanly).
pub fn read_proc_locks() -> Sampled<Vec<ProcLockRecord>> {
    match std::fs::read_to_string("/proc/locks") {
        Ok(raw) => Sampled::Available(parse_proc_locks_str(&raw)),
        Err(err) => Sampled::Unavailable(map_io_unavailable(&err)),
    }
}

pub fn parse_proc_locks_str(raw: &str) -> Vec<ProcLockRecord> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Format:
        //   "1: FLOCK  ADVISORY  WRITE 12345 fd:01:987654 0 EOF"
        //   "1: -> FLOCK  ADVISORY  WRITE 12346 fd:01:987654 0 EOF"
        let (is_blocked, idx) = if parts.get(1) == Some(&"->") {
            (true, 2usize)
        } else {
            (false, 1usize)
        };
        if parts.len() < idx + 5 {
            continue;
        }
        let kind = parts[idx].to_owned();
        let mode = parts[idx + 2].to_owned();
        let pid = parts[idx + 3].parse::<u32>().unwrap_or(0);
        let dev_ino = parts[idx + 4].to_owned();
        out.push(ProcLockRecord {
            kind,
            mode,
            pid,
            dev_ino,
            is_blocked,
        });
    }
    out
}

/// Passive lock-holder check for `<home>/daemon.pid` via `/proc/locks` (NEVER `LOCK_EX`!, `F1-C3`).
pub fn passive_find_pid_file_lock_holder(pid_file: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(pid_file).ok()?;
    let target_ino = meta.ino();
    if let Sampled::Available(locks) = read_proc_locks() {
        for lock in locks {
            if !lock.is_blocked
                && lock.pid != 0
                && lock
                    .dev_ino
                    .rsplit(':')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    == Some(target_ino)
            {
                return Some(lock.pid);
            }
        }
    }
    // Fallback: passive read of numeric PID text inside `daemon.pid` if process is still alive.
    let raw = std::fs::read_to_string(pid_file).ok()?;
    let pid = raw.trim().parse::<u32>().ok()?;
    if pid != 0 && Path::new(&format!("/proc/{pid}")).exists() {
        Some(pid)
    } else {
        None
    }
}

/// Walk ancestor chain of `pid` via `/proc/<p>/stat` (bounded at 64 hops, `F1-C3`).
pub fn collect_ancestor_pids(start_pid: u32) -> BTreeSet<u32> {
    let mut ancestors = BTreeSet::new();
    let mut cur = start_pid;
    for _ in 0..64 {
        let Ok(stat) = read_proc_stat(cur) else {
            break;
        };
        if stat.ppid <= 1 || !ancestors.insert(stat.ppid) {
            break;
        }
        cur = stat.ppid;
    }
    ancestors
}

// ---------------------------------------------------------------------------
// Real Linux Process-Tree Sampler (`LinuxProcSampler`)
// ---------------------------------------------------------------------------

/// Input metadata describing a supervised task for one Linux sample tick.
#[derive(Debug, Clone)]
pub struct LinuxSampleRequest {
    pub root: ProcessIdentity,
    pub root_pgid: i32,
    pub cgroup_path: Option<PathBuf>,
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
struct RawPidFds {
    socket_inodes: Vec<u64>,
    pipe_inodes: Vec<(u32, u64, bool)>, // (fd, ino, is_write_end)
    fd0_pipe_inode: Option<u64>,
    holds_stdio_pipe: bool,
    unavailable: Option<UnavailableReason>,
}

/// Real Linux process-tree sampler running strictly on `DedicatedSamplerThread`.
#[derive(Debug)]
pub struct LinuxProcSampler {
    clk_tck: u64,
    page_size: u64,
    self_netns_ino: Option<u64>,
}

impl Default for LinuxProcSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxProcSampler {
    pub fn new() -> Self {
        let clk = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let clk_tck = if clk > 0 { clk as u64 } else { 100 };
        let pg = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = if pg > 0 { pg as u64 } else { 4096 };
        Self {
            clk_tck,
            page_size,
            self_netns_ino: read_self_netns_inode(),
        }
    }

    /// Discover all live PIDs belonging to `req`'s process tree closure $T_k$
    /// (cgroup members if cgroup v2 is active, else BFS from `root_pid` union `pgrp == root_pgid`).
    ///
    /// Returns `(pid_set, tree_truncated, escaped_descendants)`.
    pub fn discover_tree_pids(
        &self,
        req: &LinuxSampleRequest,
        caches: &mut LinuxTickCaches,
    ) -> (Vec<ProcStatInfo>, bool, Vec<ProcessIdentity>) {
        let mut selected: BTreeMap<u32, ProcStatInfo> = BTreeMap::new();
        let mut truncated = false;

        // Tier-1 cgroup v2 membership when available.
        if let Some(cg_path) = &req.cgroup_path {
            for pid in super::cgroup_v2::CgroupV2Manager::read_cgroup_pids(cg_path) {
                if selected.len() >= MAX_TREE_PIDS {
                    truncated = true;
                    break;
                }
                if let Ok(stat) = read_proc_stat(pid) {
                    selected.insert(pid, stat);
                }
            }
        }

        // BFS from root_pid union pgid == root_pgid (catches non-cgroup trees & escaped setsid).
        let all_stats = caches.ensure_all_stats();
        let mut children_by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for stat in all_stats.values() {
            children_by_ppid
                .entry(stat.ppid)
                .or_default()
                .push(stat.pid);
        }

        let mut queue = VecDeque::new();
        if let Some(root_stat) = all_stats.get(&req.root.pid)
            && root_stat.starttime == req.root.start_token
        {
            queue.push_back(req.root.pid);
        }
        for stat in all_stats.values() {
            if stat.pgrp == req.root_pgid && req.root_pgid > 0 {
                queue.push_back(stat.pid);
            }
        }
        for &pid in selected.keys() {
            queue.push_back(pid);
        }

        while let Some(pid) = queue.pop_front() {
            if selected.contains_key(&pid) {
                if let Some(kids) = children_by_ppid.get(&pid) {
                    for &kid in kids {
                        if !selected.contains_key(&kid) {
                            queue.push_back(kid);
                        }
                    }
                }
                continue;
            }
            if selected.len() >= MAX_TREE_PIDS {
                truncated = true;
                break;
            }
            if let Some(stat) = all_stats.get(&pid) {
                selected.insert(pid, stat.clone());
                if let Some(kids) = children_by_ppid.get(&pid) {
                    for &kid in kids {
                        queue.push_back(kid);
                    }
                }
            }
        }

        let escaped: Vec<ProcessIdentity> = selected
            .values()
            .filter(|s| s.pid != req.root.pid && s.pgrp != req.root_pgid && s.state_char != 'Z')
            .map(|s| ProcessIdentity {
                pid: s.pid,
                start_token: s.starttime,
            })
            .collect();

        (selected.into_values().collect(), truncated, escaped)
    }

    /// Sample one complete deterministic [`ProcessTreeSample`] for `req`.
    pub fn sample_tree(
        &self,
        req: &LinuxSampleRequest,
        caches: &mut LinuxTickCaches,
        stat_d_skipped_counter: Option<&AtomicU64>,
    ) -> (ProcessTreeSample, Vec<ProcessIdentity>) {
        let (stats, tree_truncated, escaped) = self.discover_tree_pids(req, caches);
        let root_stat = stats.iter().find(|s| s.pid == req.root.pid);
        let root_exited = root_stat.is_none() || root_stat.is_some_and(|s| s.state_char == 'Z');
        let observed_root = root_stat
            .map(|s| ProcessIdentity {
                pid: s.pid,
                start_token: s.starttime,
            })
            .unwrap_or(req.root);

        if root_exited {
            return (
                ProcessTreeSample {
                    sampled_at_ms: req.now_ms,
                    root: observed_root,
                    root_exited: true,
                    completeness: SignalCompleteness::Full,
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

        // Determine non-zombie parent PIDs so we compute exact `is_leaf` per node.
        let non_zombie_ppids: BTreeSet<u32> = stats
            .iter()
            .filter(|s| s.state_char != 'Z')
            .map(|s| s.ppid)
            .collect();
        let tree_pids: BTreeSet<u32> = stats.iter().map(|s| s.pid).collect();

        // First pass: scan FDs (bounded by MAX_FDS_PER_PID) to build tree-wide socket & pipe-writer sets.
        let mut fds_by_pid: BTreeMap<u32, RawPidFds> = BTreeMap::new();
        let mut tree_socket_inodes: BTreeSet<u64> = BTreeSet::new();
        let mut tree_pipe_writer_inodes: BTreeSet<u64> = BTreeSet::new();
        for stat in &stats {
            if stat.state_char == 'Z' {
                continue;
            }
            let raw_fds = read_proc_fds_bounded(stat.pid, req.daemon_stdin_pipe);
            for &ino in &raw_fds.socket_inodes {
                tree_socket_inodes.insert(ino);
            }
            for &(_, ino, is_writer) in &raw_fds.pipe_inodes {
                if is_writer {
                    tree_pipe_writer_inodes.insert(ino);
                }
            }
            fds_by_pid.insert(stat.pid, raw_fds);
        }

        let mut nodes: BTreeMap<ProcessIdentity, ProcessNodeSample> = BTreeMap::new();
        for stat in &stats {
            if stat.state_char == 'Z' {
                continue;
            }
            let identity = ProcessIdentity {
                pid: stat.pid,
                start_token: stat.starttime,
            };
            let is_leaf = !non_zombie_ppids.contains(&stat.pid);
            let comm = read_proc_comm(stat.pid).unwrap_or_else(|| stat.comm.clone());

            // F1-C5: NEVER open cmdline/environ/maps on STAT D!
            let cmdline_redacted = match read_proc_cmdline_stat_d_safe(stat.pid, stat.state_char) {
                Sampled::Available(s) if !s.is_empty() => super::forensics::redact_secrets(&s),
                Sampled::Available(_) => comm.clone(),
                Sampled::Unavailable(UnavailableReason::StatDSkipped) => {
                    if let Some(c) = stat_d_skipped_counter {
                        c.fetch_add(1, Ordering::Relaxed);
                    }
                    "<stat-d-skipped>".to_owned()
                }
                Sampled::Unavailable(_) => comm.clone(),
            };

            let (tracer_pid, swap_bytes) = read_proc_status_fields(stat.pid);
            let io_stats = read_proc_io(stat.pid);
            let raw_fds = fds_by_pid.remove(&stat.pid).unwrap_or_default();
            let threads = read_proc_threads_bounded(stat.pid, raw_fds.fd0_pipe_inode);

            // Resolve TCP/UDP sockets & AF_UNIX external peers via per-tick netns caches.
            let (sockets, external_unix_ipc) = if let Some(reason) = raw_fds.unavailable {
                (Sampled::Unavailable(reason), Sampled::Unavailable(reason))
            } else if raw_fds.socket_inodes.is_empty() {
                (
                    Sampled::Available(Vec::new()),
                    Sampled::Available(Vec::new()),
                )
            } else {
                let netns_ino = read_netns_inode(stat.pid).unwrap_or(0);
                let tcp_table = caches.get_or_parse_netns_sockets(netns_ino, stat.pid);
                let mut sock_vec = Vec::new();
                for &ino in &raw_fds.socket_inodes {
                    if let Some(e) = tcp_table.get(&ino) {
                        sock_vec.push(SocketEndpoint {
                            local_addr: e.local_addr.clone(),
                            local_port: e.local_port,
                            remote_addr: e.remote_addr.clone(),
                            remote_port: e.remote_port,
                            is_established_or_syn: e.is_established_or_syn,
                            is_loopback: e.is_loopback,
                            rx_queue_bytes: e.rx_queue,
                            tx_queue_bytes: e.tx_queue,
                        });
                    }
                }
                let unix_diag = caches.get_or_query_unix_diag(netns_ino, self.self_netns_ino);
                let ext_unix = match unix_diag {
                    Sampled::Unavailable(r) => Sampled::Unavailable(*r),
                    Sampled::Available(diag_map) => {
                        let mut ipcs = Vec::new();
                        for &ino in &raw_fds.socket_inodes {
                            if let Some(entry) = diag_map.get(&ino)
                                && let Some(peer_ino) = entry.peer_ino
                            {
                                let peer_outside_tree = !tree_socket_inodes.contains(&peer_ino);
                                let socket_path = diag_map
                                    .get(&peer_ino)
                                    .and_then(|p| p.name.clone())
                                    .or_else(|| entry.name.clone())
                                    .unwrap_or_else(|| format!("unix:[{peer_ino}]"));
                                ipcs.push(ExternalUnixIpc {
                                    socket_path,
                                    peer_pid: None,
                                    peer_outside_tree,
                                });
                            }
                        }
                        Sampled::Available(ipcs)
                    }
                };
                (Sampled::Available(sock_vec), ext_unix)
            };

            // Detect DeadPipeRead: leaf has a non-stdin read-end pipe whose inode has 0 writers
            // anywhere in the readable tree (downgraded in core if an opaque sibling exists!).
            let has_dead_pipe_read = raw_fds.unavailable.is_none()
                && raw_fds.pipe_inodes.iter().any(|&(fd, ino, is_writer)| {
                    if is_writer || ino == 0 {
                        return false;
                    }
                    let is_daemon_stdin = fd == 0
                        && req
                            .daemon_stdin_pipe
                            .is_some_and(|d| d.id != 0 && d.id == ino);
                    !is_daemon_stdin && !tree_pipe_writer_inodes.contains(&ino)
                });

            // Lazily parse /proc/locks ONLY if a thread is in a lock-wait wchan (`F1-H3`, `F1-M1`).
            let has_lock_wchan = threads.as_available().is_some_and(|ts| {
                ts.iter().any(|t| {
                    matches!(
                        t.wchan.as_available().map(String::as_str),
                        Some(
                            "flock_lock_inode_wait"
                                | "posix_lock_inode_wait"
                                | "locks_lock_inode_wait"
                        )
                    )
                })
            });
            let file_locks = if has_lock_wchan {
                resolve_file_lock_waits(stat.pid, &tree_pids, caches)
            } else {
                Sampled::Available(Vec::new())
            };

            let ticks_to_us = |t: u64| t.saturating_mul(1_000_000) / self.clk_tck.max(1);
            nodes.insert(
                identity,
                ProcessNodeSample {
                    identity,
                    ppid: stat.ppid,
                    pgid: stat.pgrp,
                    comm,
                    cmdline_redacted,
                    is_leaf,
                    tracer_pid,
                    cpu_user_us: Sampled::Available(ticks_to_us(stat.utime_ticks)),
                    cpu_system_us: Sampled::Available(ticks_to_us(stat.stime_ticks)),
                    child_cpu_user_us: Sampled::Available(ticks_to_us(stat.cutime_ticks)),
                    child_cpu_system_us: Sampled::Available(ticks_to_us(stat.cstime_ticks)),
                    disk_read_bytes: io_stats.read_bytes,
                    disk_write_bytes: io_stats.write_bytes,
                    syscall_rchar: io_stats.rchar,
                    syscall_wchar: io_stats.wchar,
                    syscall_read_ops: io_stats.syscr,
                    syscall_write_ops: io_stats.syscw,
                    majflt: Sampled::Available(stat.majflt),
                    swap_bytes,
                    rss_bytes: Sampled::Available(stat.rss_pages.saturating_mul(self.page_size)),
                    threads,
                    sockets,
                    external_unix_ipc,
                    file_locks,
                    holds_stdio_pipe: raw_fds.holds_stdio_pipe,
                    has_dead_pipe_read,
                },
            );
        }

        let pressure = read_pressure_sample(req.cgroup_path.as_deref());

        (
            ProcessTreeSample {
                sampled_at_ms: req.now_ms,
                root: observed_root,
                root_exited: false,
                completeness: SignalCompleteness::Full,
                tree_truncated,
                foreground_non_interactive: req.foreground_non_interactive,
                foreground_wait_ms: req.foreground_wait_ms,
                daemon_stdin_pipe: req.daemon_stdin_pipe,
                raw_output_bytes: req.raw_output_bytes,
                meaningful_output_bytes: req.meaningful_output_bytes,
                explicit_wait_hint: req.explicit_wait_hint,
                grace_snooze: req.grace_snooze.clone(),
                nodes,
                pressure,
            },
            escaped,
        )
    }
}

struct ProcIoStats {
    rchar: Sampled<u64>,
    wchar: Sampled<u64>,
    syscr: Sampled<u64>,
    syscw: Sampled<u64>,
    read_bytes: Sampled<u64>,
    write_bytes: Sampled<u64>,
}

fn read_proc_io(pid: u32) -> ProcIoStats {
    match std::fs::read_to_string(format!("/proc/{pid}/io")) {
        Ok(raw) => {
            let mut rchar = 0u64;
            let mut wchar = 0u64;
            let mut syscr = 0u64;
            let mut syscw = 0u64;
            let mut read_bytes = 0u64;
            let mut write_bytes = 0u64;
            for line in raw.lines() {
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let Ok(num) = v.trim().parse::<u64>() else {
                    continue;
                };
                match k.trim() {
                    "rchar" => rchar = num,
                    "wchar" => wchar = num,
                    "syscr" => syscr = num,
                    "syscw" => syscw = num,
                    "read_bytes" => read_bytes = num,
                    "write_bytes" => write_bytes = num,
                    _ => {}
                }
            }
            ProcIoStats {
                rchar: Sampled::Available(rchar),
                wchar: Sampled::Available(wchar),
                syscr: Sampled::Available(syscr),
                syscw: Sampled::Available(syscw),
                read_bytes: Sampled::Available(read_bytes),
                write_bytes: Sampled::Available(write_bytes),
            }
        }
        Err(err) => {
            let r = map_io_unavailable(&err);
            ProcIoStats {
                rchar: Sampled::Unavailable(r),
                wchar: Sampled::Unavailable(r),
                syscr: Sampled::Unavailable(r),
                syscw: Sampled::Unavailable(r),
                read_bytes: Sampled::Unavailable(r),
                write_bytes: Sampled::Unavailable(r),
            }
        }
    }
}

fn read_proc_threads_bounded(pid: u32, fd0_pipe_inode: Option<u64>) -> Sampled<Vec<ThreadSample>> {
    let dir = match std::fs::read_dir(format!("/proc/{pid}/task")) {
        Ok(d) => d,
        Err(err) => return Sampled::Unavailable(map_io_unavailable(&err)),
    };

    let mut threads = Vec::new();
    for (idx, entry) in dir.take(MAX_THREADS_PER_PID + 1).enumerate() {
        if idx >= MAX_THREADS_PER_PID {
            return Sampled::Unavailable(UnavailableReason::Truncated);
        }
        let Ok(entry) = entry else { continue };
        let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let stat_raw = match std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let Some(tstat) = parse_proc_stat_str(&stat_raw) else {
            continue;
        };
        let state = match tstat.state_char {
            'R' => ThreadRunState::Running,
            'D' => ThreadRunState::UninterruptibleD,
            'T' | 't' => ThreadRunState::StoppedT,
            'Z' => ThreadRunState::Zombie,
            'S' | 'I' => ThreadRunState::Sleeping,
            _ => ThreadRunState::Unknown,
        };
        let wchan = match std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/wchan")) {
            Ok(w) => Sampled::Available(w.trim().to_owned()),
            Err(err) => Sampled::Unavailable(map_io_unavailable(&err)),
        };
        let wchan_str = wchan.as_available().map(String::as_str);
        let blocked_on_stdin_pipe = if matches!(
            wchan_str,
            Some("pipe_read" | "anon_pipe_read" | "n_tty_read")
        ) {
            fd0_pipe_inode
                .filter(|&ino| ino != 0)
                .map(PipeEndpoint::linux_inode)
        } else {
            None
        };
        let blocked_on_socket_wait = matches!(
            wchan_str,
            Some(
                "unix_stream_read_generic"
                    | "unix_stream_data_wait"
                    | "unix_dgram_recvmsg"
                    | "tcp_recvmsg"
                    | "sk_wait_data"
                    | "wait_woken"
                    | "ep_poll"
                    | "do_sys_poll"
                    | "do_poll"
                    | "do_select"
                    | "io_uring_enter"
            )
        );
        threads.push(ThreadSample {
            tid,
            state,
            wchan,
            blocked_on_stdin_pipe,
            blocked_on_socket_wait,
        });
    }
    Sampled::Available(threads)
}

fn read_proc_fds_bounded(pid: u32, daemon_stdin_pipe: Option<PipeEndpoint>) -> RawPidFds {
    let dir = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
        Ok(d) => d,
        Err(err) => {
            return RawPidFds {
                unavailable: Some(map_io_unavailable(&err)),
                ..Default::default()
            };
        }
    };

    let mut out = RawPidFds::default();
    for (idx, entry) in dir.take(MAX_FDS_PER_PID + 1).enumerate() {
        if idx >= MAX_FDS_PER_PID {
            out.unavailable = Some(UnavailableReason::Truncated);
            return out;
        }
        let Ok(entry) = entry else { continue };
        let Some(fd_num) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target_str = target.to_string_lossy();
        if let Some(ino) = parse_bracket_inode(&target_str, "socket:[") {
            out.socket_inodes.push(ino);
        } else if let Some(ino) = parse_bracket_inode(&target_str, "pipe:[") {
            let is_write = is_fd_write_end(pid, fd_num);
            out.pipe_inodes.push((fd_num, ino, is_write));
            if fd_num == 0 {
                out.fd0_pipe_inode = Some(ino);
                if daemon_stdin_pipe.is_some_and(|d| d.id != 0 && d.id == ino) {
                    out.holds_stdio_pipe = true;
                }
            } else if fd_num == 1 || fd_num == 2 {
                out.holds_stdio_pipe = true;
            }
        }
    }
    out
}

fn is_fd_write_end(pid: u32, fd_num: u32) -> bool {
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd_num}")) else {
        return false;
    };
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("flags:")
            && let Ok(flags) = u32::from_str_radix(val.trim(), 8)
        {
            let accmode = flags & (libc::O_ACCMODE as u32);
            return accmode == (libc::O_WRONLY as u32) || accmode == (libc::O_RDWR as u32);
        }
    }
    false
}

fn parse_bracket_inode(target: &str, prefix: &str) -> Option<u64> {
    let rest = target.strip_prefix(prefix)?;
    let num = rest.strip_suffix(']')?;
    num.parse::<u64>().ok()
}

fn resolve_file_lock_waits(
    waiter_pid: u32,
    tree_pids: &BTreeSet<u32>,
    caches: &mut LinuxTickCaches,
) -> Sampled<Vec<FileLockWait>> {
    let locks = match caches.get_or_parse_proc_locks() {
        Sampled::Available(v) => v.clone(),
        Sampled::Unavailable(_) => {
            // F1-H3: EACCES/ENOENT on /proc/locks while a leaf is in lock-wait wchan ->
            // treat fail-closed as ExternalOpaque so we NEVER false-kill cargo/git!
            return Sampled::Available(vec![FileLockWait {
                path: None,
                inode: 0,
                holder_pid: None,
                holder_state: LockHolderState::ExternalOpaque,
            }]);
        }
    };

    let blocked_dev_inos: BTreeSet<String> = locks
        .iter()
        .filter(|l| l.is_blocked && l.pid == waiter_pid)
        .map(|l| l.dev_ino.clone())
        .collect();

    if blocked_dev_inos.is_empty() {
        // Leaf has a lock-wait wchan but /proc/locks hid the blocked entry (hidepid/ns) -> fail closed!
        return Sampled::Available(vec![FileLockWait {
            path: None,
            inode: 0,
            holder_pid: None,
            holder_state: LockHolderState::ExternalOpaque,
        }]);
    }

    let mut waits = Vec::new();
    for dev_ino in blocked_dev_inos {
        let inode = dev_ino
            .rsplit(':')
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mut matched_holder = false;
        for holder in locks
            .iter()
            .filter(|l| !l.is_blocked && l.dev_ino == dev_ino)
        {
            matched_holder = true;
            if holder.pid == 0 {
                // F1-H3: Cross-namespace PID 0 -> ExternalOpaque!
                waits.push(FileLockWait {
                    path: Some(dev_ino.clone()),
                    inode,
                    holder_pid: None,
                    holder_state: LockHolderState::ExternalOpaque,
                });
            } else if tree_pids.contains(&holder.pid) {
                waits.push(FileLockWait {
                    path: Some(dev_ino.clone()),
                    inode,
                    holder_pid: Some(holder.pid),
                    holder_state: LockHolderState::InTree,
                });
            } else {
                // External holder outside T_k: probe whether alive/readable or opaque.
                let state = match read_proc_stat(holder.pid) {
                    Ok(st) if st.state_char == 'R' => LockHolderState::ExternalActive,
                    Ok(_) => LockHolderState::ExternalQuiescent,
                    Err(_) => LockHolderState::ExternalOpaque,
                };
                waits.push(FileLockWait {
                    path: Some(dev_ino.clone()),
                    inode,
                    holder_pid: Some(holder.pid),
                    holder_state: state,
                });
            }
        }
        if !matched_holder {
            waits.push(FileLockWait {
                path: Some(dev_ino),
                inode,
                holder_pid: None,
                holder_state: LockHolderState::ExternalOpaque,
            });
        }
    }
    Sampled::Available(waits)
}

fn read_pressure_sample(cgroup_path: Option<&Path>) -> PressureSample {
    let (scope, base_dir) = match cgroup_path {
        Some(cg) if cg.join("memory.pressure").exists() => {
            (PressureScope::CgroupLocal, cg.to_path_buf())
        }
        _ => (PressureScope::HostWide, PathBuf::from("/proc/pressure")),
    };

    let mem_file = if scope == PressureScope::CgroupLocal {
        base_dir.join("memory.pressure")
    } else {
        base_dir.join("memory")
    };
    let io_file = if scope == PressureScope::CgroupLocal {
        base_dir.join("io.pressure")
    } else {
        base_dir.join("io")
    };
    let cpu_file = if scope == PressureScope::CgroupLocal {
        base_dir.join("cpu.pressure")
    } else {
        base_dir.join("cpu")
    };

    let cgroup_throttled_usec = cgroup_path
        .and_then(|cg| std::fs::read_to_string(cg.join("cpu.stat")).ok())
        .and_then(|raw| {
            raw.lines().find_map(|line| {
                line.strip_prefix("throttled_usec ")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            })
        })
        .map(Sampled::Available)
        .unwrap_or(Sampled::Unavailable(UnavailableReason::NotFound));

    PressureSample {
        scope,
        psi_mem_some_avg10_x100: parse_psi_some_avg10_x100(&mem_file),
        psi_io_some_avg10_x100: parse_psi_some_avg10_x100(&io_file),
        psi_cpu_some_avg10_x100: parse_psi_some_avg10_x100(&cpu_file),
        cgroup_throttled_usec,
        macos_vm_pressure_level: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
    }
}

fn parse_psi_some_avg10_x100(path: &Path) -> Sampled<u32> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => return Sampled::Unavailable(map_io_unavailable(&err)),
    };
    for line in raw.lines() {
        if line.starts_with("some ") {
            for token in line.split_whitespace() {
                if let Some(val) = token.strip_prefix("avg10=")
                    && let Some(parsed) = parse_fixed_point_x100(val)
                {
                    return Sampled::Available(parsed);
                }
            }
        }
    }
    Sampled::Unavailable(UnavailableReason::NotFound)
}

/// Deterministic zero-float decimal parser (`"12.34"` -> `1234`, `PR-01`).
pub fn parse_fixed_point_x100(s: &str) -> Option<u32> {
    if let Some((whole, frac)) = s.split_once('.') {
        let w = whole.parse::<u32>().ok()?;
        let f_bytes = frac.as_bytes();
        let d1 = f_bytes
            .first()
            .and_then(|b| (*b as char).to_digit(10))
            .unwrap_or(0);
        let d2 = f_bytes
            .get(1)
            .and_then(|b| (*b as char).to_digit(10))
            .unwrap_or(0);
        Some(w.saturating_mul(100).saturating_add(d1 * 10 + d2))
    } else {
        s.parse::<u32>().ok().map(|w| w.saturating_mul(100))
    }
}

pub(crate) fn map_io_unavailable(err: &io::Error) -> UnavailableReason {
    match err.raw_os_error() {
        Some(libc::EACCES) => UnavailableReason::Eacces,
        Some(libc::EPERM) => UnavailableReason::Eperm,
        Some(libc::ENOENT | libc::ESRCH) => UnavailableReason::NotFound,
        _ => UnavailableReason::KernelHidden,
    }
}

// ---------------------------------------------------------------------------
// Linux WorktreeLivenessInspector (`#11 §1.2`, `#6 §6.2`)
// ---------------------------------------------------------------------------

/// Linux implementation of [`WorktreeLivenessInspector`].
///
/// Inspects tracked daemon tasks/cgroups plus own-UID `/proc/<pid>/{cwd,fd}` while:
/// - Skipping `/proc/<pid>/cmdline` and `/proc/<pid>/environ` on `STAT D` PIDs (`F1-C5`).
/// - Capping FD scans at `MAX_FDS_PER_PID` (`F1-M1`).
/// - Failing closed to [`WorktreeLivenessCheck::Indeterminate`] on `EACCES`/`EPERM`/`Truncated`.
#[derive(Debug, Default)]
pub struct LinuxWorktreeLivenessInspector {
    /// Optional callback returning `(task_id, root_pid, start_token, cwd, cgroup_path)` for
    /// daemon-owned active tasks so `DaemonTask` & `CgroupMember` holds are reported too.
    tracked_tasks: std::sync::Mutex<Vec<TrackedWorktreeTask>>,
}

#[derive(Debug, Clone)]
pub struct TrackedWorktreeTask {
    pub task_id: String,
    pub pid: u32,
    pub start_token: u64,
    pub comm: String,
    pub cwd: String,
    pub cgroup_path: Option<PathBuf>,
}

impl LinuxWorktreeLivenessInspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_tracked_tasks(&self, tasks: Vec<TrackedWorktreeTask>) {
        *self.tracked_tasks.lock().unwrap_or_else(|p| p.into_inner()) = tasks;
    }

    pub fn check_path(&self, worktree_root: &str) -> Result<WorktreeLivenessCheck, LivenessError> {
        use std::os::unix::fs::MetadataExt;

        let root_path = Path::new(worktree_root);
        let canonical_root =
            std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
        let own_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();

        let mut holders = Vec::new();
        let mut opaque_pids = Vec::new();

        // 1. Check tracked daemon tasks & cgroup members.
        let tracked = self
            .tracked_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for task in &tracked {
            let task_cwd =
                std::fs::canonicalize(&task.cwd).unwrap_or_else(|_| PathBuf::from(&task.cwd));
            if path_is_inside(&task_cwd, &canonical_root) {
                holders.push(ProcessWorktreeHold {
                    pid: task.pid,
                    start_token: task.start_token,
                    comm: task.comm.clone(),
                    hold_kind: WorktreeHoldKind::DaemonTask {
                        task_id: task.task_id.clone(),
                    },
                    matched_path: task_cwd.to_string_lossy().into_owned(),
                });
                if let Some(cg) = &task.cgroup_path {
                    for cg_pid in super::cgroup_v2::CgroupV2Manager::read_cgroup_pids(cg) {
                        if cg_pid == task.pid || cg_pid == self_pid {
                            continue;
                        }
                        if let Ok(st) = read_proc_stat(cg_pid) {
                            holders.push(ProcessWorktreeHold {
                                pid: cg_pid,
                                start_token: st.starttime,
                                comm: read_proc_comm(cg_pid).unwrap_or(st.comm),
                                hold_kind: WorktreeHoldKind::CgroupMember,
                                matched_path: cg.to_string_lossy().into_owned(),
                            });
                        }
                    }
                }
            }
        }

        // 2. Scan own-UID /proc/<pid>/{cwd,fd} (lock-free `/proc/<pid>/stat` FIRST; strictly ZERO
        //    `/proc/*/environ` or `/proc/*/cmdline` reads per `#11 §0 #1` & `F1-C5`!).
        let mut own_stats = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                else {
                    continue;
                };
                if pid == self_pid {
                    continue;
                }
                let Ok(meta) = std::fs::metadata(entry.path()) else {
                    continue;
                };
                if meta.uid() != own_uid {
                    continue;
                }
                let Ok(stat) = read_proc_stat(pid) else {
                    continue;
                };
                if stat.state_char == 'Z' {
                    continue;
                }
                own_stats.insert(pid, stat);
            }
        }

        // Compute lock-free tracked-task ancestry + PGID closure from `read_proc_stat` (`ppid`/`pgrp`)
        // so `PR_SET_DUMPABLE=0` or >512-FD descendants of tracked daemon tasks still fail closed
        // to `Indeterminate` on non-cgroup hosts without ever touching `/proc/*/environ`.
        let mut epsilon_associated: BTreeSet<u32> = BTreeSet::new();
        let mut tracked_pgids: BTreeSet<i32> = BTreeSet::new();
        let mut children_by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (&pid, stat) in &own_stats {
            children_by_ppid.entry(stat.ppid).or_default().push(pid);
        }
        let mut queue: VecDeque<u32> = VecDeque::new();
        for task in &tracked {
            if let Some(st) = own_stats.get(&task.pid)
                && st.pgrp > 0
            {
                tracked_pgids.insert(st.pgrp);
            }
            if task.pid > 0 {
                tracked_pgids.insert(task.pid as i32);
                if epsilon_associated.insert(task.pid) {
                    queue.push_back(task.pid);
                }
            }
        }
        for (&pid, stat) in &own_stats {
            if tracked_pgids.contains(&stat.pgrp) && epsilon_associated.insert(pid) {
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

        for (&pid, stat) in &own_stats {
            let comm = read_proc_comm(pid).unwrap_or_else(|| stat.comm.clone());

            // Always inspect every own-UID process for readable CWD and open FDs inside
            // `worktree_root` so external shells/editors holding the worktree are caught as
            // `InUse`. For fail-closed `Indeterminate` on `EACCES` (`PR_SET_DUMPABLE=0`) or
            // `>MAX_FDS_PER_PID` truncation, scope strictly via lock-free tracked-task
            // ancestry/PGID closure and `"epsilon-cmd-"` cgroup membership (ZERO `environ` reads).
            let is_epsilon_associated = epsilon_associated.contains(&pid)
                || std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .map(|cg| cg.contains("epsilon-cmd-"))
                    .unwrap_or(false);

            let mut cwd_inside = false;
            match std::fs::read_link(format!("/proc/{pid}/cwd")) {
                Ok(cwd) => {
                    if path_is_inside(&cwd, &canonical_root) {
                        cwd_inside = true;
                        holders.push(ProcessWorktreeHold {
                            pid,
                            start_token: stat.starttime,
                            comm: comm.clone(),
                            hold_kind: WorktreeHoldKind::Cwd,
                            matched_path: cwd.to_string_lossy().into_owned(),
                        });
                    }
                }
                Err(err)
                    if matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
                        && is_epsilon_associated =>
                {
                    opaque_pids.push(pid);
                }
                Err(_) => {}
            }

            match std::fs::read_dir(format!("/proc/{pid}/fd")) {
                Ok(fd_dir) => {
                    for (idx, fd_entry) in fd_dir.take(MAX_FDS_PER_PID + 1).enumerate() {
                        if idx >= MAX_FDS_PER_PID {
                            if is_epsilon_associated || cwd_inside {
                                opaque_pids.push(pid);
                            }
                            break;
                        }
                        let Ok(fd_entry) = fd_entry else { continue };
                        if let Ok(target) = std::fs::read_link(fd_entry.path())
                            && path_is_inside(&target, &canonical_root)
                        {
                            holders.push(ProcessWorktreeHold {
                                pid,
                                start_token: stat.starttime,
                                comm: comm.clone(),
                                hold_kind: WorktreeHoldKind::OpenFd,
                                matched_path: target.to_string_lossy().into_owned(),
                            });
                            break;
                        }
                    }
                }
                Err(err)
                    if matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
                        && (is_epsilon_associated || cwd_inside) =>
                {
                    opaque_pids.push(pid);
                }
                Err(_) => {}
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
                reason:
                    "permission denied or FD table truncated while inspecting own-UID processes"
                        .to_owned(),
            });
        }
        Ok(WorktreeLivenessCheck::Clear)
    }
}

impl WorktreeLivenessInspector for LinuxWorktreeLivenessInspector {
    type Error = LivenessError;

    fn check_worktree_in_use_str(
        &self,
        worktree_root: &str,
        _session_id: &str,
    ) -> Result<WorktreeLivenessCheck, LivenessError> {
        self.check_path(worktree_root)
    }
}

fn path_is_inside(candidate: &Path, root: &Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let raw = "4242 (my (weird) proc) D 100 4242 100 0 -1 4194304 12 0 7 0 50 25 3 4 20 0 1 0 987654 100000 128 18446744073709551615\n";
        let st = parse_proc_stat_str(raw).expect("parse stat");
        assert_eq!(st.pid, 4242);
        assert_eq!(st.comm, "my (weird) proc");
        assert_eq!(st.state_char, 'D');
        assert_eq!(st.ppid, 100);
        assert_eq!(st.pgrp, 4242);
        assert_eq!(st.majflt, 7);
        assert_eq!(st.utime_ticks, 50);
        assert_eq!(st.stime_ticks, 25);
        assert_eq!(st.cutime_ticks, 3);
        assert_eq!(st.cstime_ticks, 4);
        assert_eq!(st.starttime, 987654);
        assert_eq!(st.rss_pages, 128);
    }

    #[test]
    fn stat_d_cmdline_guard_never_opens_proc_cmdline() {
        // Even for self PID where /proc/self/cmdline is readable, state 'D' MUST skip it!
        let res = read_proc_cmdline_stat_d_safe(std::process::id(), 'D');
        assert_eq!(res, Sampled::Unavailable(UnavailableReason::StatDSkipped));
    }

    #[test]
    fn parse_proc_locks_handles_cross_ns_pid_zero_and_blocked_waiters() {
        let raw = "\
1: FLOCK  ADVISORY  WRITE 0 fd:01:55555 0 EOF
1: -> FLOCK  ADVISORY  WRITE 9999 fd:01:55555 0 EOF
2: POSIX  ADVISORY  WRITE 1234 00:1a:77777 0 EOF
";
        let locks = parse_proc_locks_str(raw);
        assert_eq!(locks.len(), 3);
        assert_eq!(locks[0].pid, 0);
        assert!(!locks[0].is_blocked);
        assert_eq!(locks[1].pid, 9999);
        assert!(locks[1].is_blocked);
        assert_eq!(locks[1].dev_ino, "fd:01:55555");
    }

    #[test]
    fn parse_fixed_point_x100_is_exact_zero_float() {
        assert_eq!(parse_fixed_point_x100("0.00"), Some(0));
        assert_eq!(parse_fixed_point_x100("25.50"), Some(2550));
        assert_eq!(parse_fixed_point_x100("100.00"), Some(10000));
        assert_eq!(parse_fixed_point_x100("7.5"), Some(750));
    }
}
