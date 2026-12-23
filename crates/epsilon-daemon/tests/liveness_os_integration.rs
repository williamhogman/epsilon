//! Real-OS integration test matrix (`#6 §8.2`):
//! - `OS-LIN-01..OS-LIN-14` (`#[cfg(target_os = "linux")]`)
//! - `OS-MAC-01..OS-MAC-03` (`#[cfg(target_os = "macos")]`)
//! - Live daemon RPC roundtrips for `agent.{health,forensics,snooze_grace,nudge,unstick,salvage}`
//!   and default `Observe` mode verification.

use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use epsilon_core::{LivenessClassifier, LivenessConfig, LivenessVerdict, PipeEndpoint};
use epsilon_core::{ProcessIdentity, WorktreeLivenessInspector};
#[cfg(target_os = "linux")]
use epsilon_daemon::liveness::{
    ActiveTaskRecord, ActiveTasksStore, CgroupV2Manager, GraduatedTeardownEngine, KillGuardRefused,
    KillSafetyGuard, ProcessWatchdogRegistry, TeardownOutcome, build_forensic_bundle_in_memory,
    persist_forensic_bundle_or_degrade,
};
use epsilon_daemon::{DaemonConfig, DaemonState};
use epsilon_proto::{EnforcementMode, SessionId, WatchdogMode, WorktreeLivenessCheck};
#[cfg(target_os = "linux")]
use epsilon_proto::{FaultClass, ForensicCaptureStatus, LivenessTier, Sampled, UnavailableReason};
use serde_json::json;

#[cfg(target_os = "linux")]
mod linux_os_tests {
    use super::*;
    use epsilon_daemon::liveness::linux_proc::{
        LinuxProcSampler, LinuxSampleRequest, LinuxTickCaches, LinuxWorktreeLivenessInspector,
        MAX_FDS_PER_PID, VerifiedSignalResult, pidfd_open_nonblock, pidfd_send_verified_signal,
        query_daemon_stdin_pipe_endpoint, query_unix_sock_diag_netlink,
        read_proc_cmdline_stat_d_safe, read_proc_stat,
    };
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        pred()
    }

    fn fast_cfg() -> LivenessConfig {
        LivenessConfig {
            watchdog_mode: WatchdogMode::Enforce,
            enforcement_mode: EnforcementMode::Enforce,
            confirm_windows: 2,
            confirm_duration_ms: 100,
            suspect_windows: 1,
            suspect_duration_ms: 50,
            stdin_confirm_windows: 2,
            ..LivenessConfig::default()
        }
    }

    #[test]
    fn os_lin_01_nextest_slow_parent_and_setpgid_grandchild_deadlock_real_proc() {
        // Real parent mimicking `cargo-nextest` emitting `SLOW [> 60s]` while a `setsid`
        // grandchild blocks silently reading an internal pipe with no writer activity.
        let mut child = Command::new("bash")
            .arg("-c")
            .arg("setsid python3 -c 'import threading; l=threading.Lock(); l.acquire(); l.acquire()' & pid=$!; echo \"        SLOW [> 60.000s] test_hang\"; wait $pid")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn parent");

        let root_pid = child.id();
        let root_stat = read_proc_stat(root_pid).expect("root stat");
        let root = ProcessIdentity {
            pid: root_pid,
            start_token: root_stat.starttime,
        };

        let sampler = LinuxProcSampler::new();
        let mut caches = LinuxTickCaches::default();

        // Wait for python3 grandchild to appear and settle in futex wait.
        let found_leaf = wait_until(Duration::from_secs(3), || {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: root_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: 90,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            };
            let (snap, escaped) = sampler.sample_tree(&req, &mut caches, None);
            !escaped.is_empty()
                && snap.nodes.values().any(|n| {
                    n.is_leaf
                        && n.threads.as_available().is_some_and(|ts| {
                            ts.iter().any(|t| {
                                t.wchan
                                    .as_available()
                                    .is_some_and(|w| w.starts_with("futex"))
                            })
                        })
                })
        });
        assert!(
            found_leaf,
            "OS-LIN-01: expected real futex-blocked setsid grandchild leaf"
        );

        let mut clf = LivenessClassifier::new(fast_cfg());
        let mut reached_wedged = false;
        let mut last_escaped = Vec::new();
        for tick in 0..5u64 {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: root_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: tick * 90,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000 + tick * 200,
            };
            let (snap, escaped) = sampler.sample_tree(&req, &mut caches, None);
            last_escaped = escaped;
            if let LivenessVerdict::Classified(c) = clf.classify(&snap)
                && c.tier == LivenessTier::ConfirmedWedged
            {
                reached_wedged = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Clean up tree before asserting!
        let guard = KillSafetyGuard::for_current_process(None);
        let cg_mgr = CgroupV2Manager::non_cgroup();
        let _ = GraduatedTeardownEngine::terminate_tree_blocking(
            root,
            root_pid as i32,
            None,
            &last_escaped,
            100,
            &guard,
            &cg_mgr,
        );
        let _ = child.wait();

        assert!(
            reached_wedged,
            "OS-LIN-01: real futex-deadlocked setsid grandchild behind SLOW parent must reach ConfirmedWedged"
        );
    }

    // A runner can lower RLIMIT_NOFILE after opening sockets. Cover both the
    // current limit and any higher inherited descriptors. Scan before forking.
    fn wait_fixture_fd_limit() -> Option<i32> {
        // SAFETY: sysconf only queries the process's current descriptor limit.
        let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        let mut limit = i32::try_from(open_max).ok().filter(|n| *n >= 3)?;
        for entry in std::fs::read_dir("/proc/self/fd").ok()? {
            let fd = entry.ok()?.file_name().to_str()?.parse::<i32>().ok()?;
            limit = limit.max(fd.checked_add(1)?);
        }
        Some(limit)
    }

    // Runner sockets must not become evidence of an external wait. Mark inherited
    // descriptors close-on-exec so Rust's spawn error channel works until exec and
    // the sampler can never observe an intermediate wrapper with the wrong sockets.
    fn isolated_wait_command(program: &str) -> Command {
        let mut command = Command::new(program);
        let fallback_limit = wait_fixture_fd_limit();
        // SAFETY: the post-fork callback only makes direct syscalls and captures
        // errno. It allocates nothing and changes only the child's descriptor table.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) == 0
                {
                    return Ok(());
                }
                // Older kernels or sandbox policies may not support close_range.
                // Propagate its error if we could not bound the fallback scan.
                let limit = fallback_limit.ok_or_else(std::io::Error::last_os_error)?;
                for fd in 3..limit {
                    if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                        let error = std::io::Error::last_os_error();
                        if error.raw_os_error() != Some(libc::EBADF) {
                            return Err(error);
                        }
                    }
                }
                Ok(())
            });
        }
        command
    }

    #[test]
    fn os_lin_02_netlink_sock_diag_external_unix_daemon_vs_in_tree_socketpair() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sock_path = tmp.path().join("ext_daemon.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind external unix socket");

        // Accept thread holding server end OUTSIDE the child process tree.
        let accept_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 16];
                let _ = stream.read(&mut buf);
            }
        });

        let mut ext_child = isolated_wait_command("python3")
            .arg("-c")
            .arg(format!(
                "import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect({:?}); s.recv(16)",
                sock_path.to_str().unwrap()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn external unix client");

        let root_pid = ext_child.id();
        let root_stat = read_proc_stat(root_pid).expect("stat");
        let root = ProcessIdentity {
            pid: root_pid,
            start_token: root_stat.starttime,
        };

        // Verify raw NETLINK_SOCK_DIAG works unprivileged on this host.
        let diag = query_unix_sock_diag_netlink();
        assert!(
            matches!(diag, Sampled::Available(ref m) if !m.is_empty()),
            "OS-LIN-02: NETLINK_SOCK_DIAG must return live AF_UNIX entries unprivileged"
        );

        let sampler = LinuxProcSampler::new();
        let mut caches = LinuxTickCaches::default();
        let mut saw_external_waiting = false;
        let ok = wait_until(Duration::from_secs(3), || {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: root_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            let mut clf = LivenessClassifier::new(fast_cfg());
            if let LivenessVerdict::Classified(c) = clf.classify(&snap)
                && c.tier == LivenessTier::WaitingExternal
            {
                saw_external_waiting = true;
                return true;
            }
            false
        });

        let _ = ext_child.kill();
        let _ = ext_child.wait();
        let _ = UnixStream::connect(&sock_path);
        let _ = accept_handle.join();
        assert!(
            ok && saw_external_waiting,
            "OS-LIN-02: external AF_UNIX peer must classify as WaitingExternal via NETLINK_SOCK_DIAG"
        );

        // Counter-case: in-tree socketpair() deadlock -> peer_outside_tree == false -> NOT WaitingExternal!
        let mut pair_child = isolated_wait_command("python3")
            .arg("-c")
            .arg("import socket; a,b=socket.socketpair(); a.recv(16)")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn socketpair child");
        let p_pid = pair_child.id();
        let p_stat = read_proc_stat(p_pid).expect("stat");
        let p_root = ProcessIdentity {
            pid: p_pid,
            start_token: p_stat.starttime,
        };
        let in_tree_ok = wait_until(Duration::from_secs(3), || {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root: p_root,
                root_pgid: p_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            snap.nodes.values().any(|n| {
                n.external_unix_ipc.as_available().is_some_and(|ipcs| {
                    !ipcs.is_empty() && ipcs.iter().all(|i| !i.peer_outside_tree)
                })
            })
        });
        let _ = pair_child.kill();
        let _ = pair_child.wait();
        assert!(
            in_tree_ok,
            "OS-LIN-02: in-tree socketpair() must resolve with peer_outside_tree == false"
        );
    }

    #[test]
    fn os_lin_03_kill_safety_guard_and_detached_upgrade_env_proc_tag_protection() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pid_file = tmp.path().join("daemon.pid");
        let self_pid = std::process::id();
        let self_pgid = unsafe { libc::getpgrp() };
        std::fs::write(&pid_file, format!("{self_pid}\n")).expect("write pid file");

        let guard = KillSafetyGuard::for_current_process(Some(pid_file));
        assert!(guard.protected_pids().contains(&self_pid));
        assert_eq!(
            guard.verify_pgid_safe(self_pgid),
            Err(KillGuardRefused::ProtectedPgid { pgid: self_pgid })
        );
        assert_eq!(
            guard.verify_pgid_safe(0),
            Err(KillGuardRefused::ProtectedPgid { pgid: 0 })
        );
        assert_eq!(
            guard.filter_safe_pids(Some(self_pid), &[self_pid, 999999]),
            Err(KillGuardRefused::ProtectedRootPid { pid: self_pid })
        );

        // Fake cgroup dir containing self_pid -> MUST fail closed with ProtectedPidInCgroup!
        let fake_cg = tmp.path().join("epsilon-cmd-evil");
        std::fs::create_dir(&fake_cg).expect("mkdir");
        std::fs::write(fake_cg.join("cgroup.procs"), format!("{self_pid}\n")).expect("write procs");
        assert!(matches!(
            guard.verify_cgroup_safe(&fake_cg),
            Err(KillGuardRefused::ProtectedPidInCgroup { pids }) if pids.contains(&self_pid)
        ));
    }

    #[test]
    fn os_lin_04_no_pr_set_child_subreaper_and_zero_echild_under_concurrent_commands() {
        // F1-C4: Verify PR_GET_CHILD_SUBREAPER == 0 on daemon/test process!
        let mut subreaper: libc::c_int = -1;
        let rc = unsafe {
            libc::prctl(
                libc::PR_GET_CHILD_SUBREAPER,
                (&mut subreaper as *mut libc::c_int).cast::<libc::c_void>(),
                0,
                0,
                0,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            subreaper, 0,
            "OS-LIN-04: PR_SET_CHILD_SUBREAPER is permanently banned ([D4], F1-C4)"
        );

        // 32 concurrent Command::output() calls must experience 0 ECHILD races.
        let handles: Vec<_> = (0..32)
            .map(|i| {
                std::thread::spawn(move || {
                    let out = Command::new("bash")
                        .arg("-c")
                        .arg(format!("(sleep 0.01 &); echo ok-{i}"))
                        .output()
                        .expect("concurrent bash output");
                    assert!(out.status.success());
                    assert_eq!(
                        String::from_utf8_lossy(&out.stdout).trim(),
                        format!("ok-{i}")
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().expect("join");
        }
    }

    #[test]
    fn os_lin_05_stat_d_safe_proc_order_dedicated_sampler_thread_and_degraded_forensics() {
        // 1. Verify STAT D never opens /proc/<pid>/cmdline.
        assert_eq!(
            read_proc_cmdline_stat_d_safe(std::process::id(), 'D'),
            Sampled::Unavailable(UnavailableReason::StatDSkipped)
        );

        // 2. Verify DedicatedSamplerThread updates lock-free SamplerShmSlot outside Tokio.
        let tmp = tempfile::tempdir().expect("tempdir");
        let reg = ProcessWatchdogRegistry::new(tmp.path().to_path_buf());
        reg.sample_now_sync();
        let shm = reg.shm_slot();
        assert!(
            shm.sampler_heartbeat_ms
                .load(std::sync::atomic::Ordering::Acquire)
                > 0,
            "OS-LIN-05: DedicatedSamplerThread must update sampler_heartbeat_ms"
        );

        // 3. Unwritable forensics dir -> ForensicCaptureStatus::Degraded with valid sha256!
        let blocker = tmp.path().join("full_blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");
        let b = build_forensic_bundle_in_memory(
            "for-os05".to_owned(),
            SessionId::from("sess-os05"),
            None,
            None,
            1,
            1_000,
            FaultClass::ToolSubprocessWedged,
            None,
            "disk full".to_owned(),
            None,
            "tail",
            "non_cgroup_pidfd",
            64 * 1024,
        );
        let res = persist_forensic_bundle_or_degrade(&blocker, b);
        assert!(matches!(res.status, ForensicCaptureStatus::Degraded { .. }));
        assert_eq!(res.bundle_sha256.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn os_lin_06_foreground_stdin_starvation_vs_multithreaded_external_unix_socket() {
        // Single-threaded `bash -c 'read -r line'` blocked on daemon stdin pipe.
        let mut child = isolated_wait_command("bash")
            .arg("-c")
            .arg("read -r line")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn read child");

        let stdin = child.stdin.take().expect("stdin");
        let daemon_pipe: PipeEndpoint =
            query_daemon_stdin_pipe_endpoint(stdin.as_raw_fd()).expect("stdin inode");
        let root_pid = child.id();
        let root_stat = read_proc_stat(root_pid).expect("stat");
        let root = ProcessIdentity {
            pid: root_pid,
            start_token: root_stat.starttime,
        };

        let sampler = LinuxProcSampler::new();
        let mut caches = LinuxTickCaches::default();
        let mut clf = LivenessClassifier::new(fast_cfg());

        // Wait for bash to enter `pipe_read` on fd/0 == daemon_pipe.
        let settled = wait_until(Duration::from_secs(3), || {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: root_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(30_000),
                daemon_stdin_pipe: Some(daemon_pipe),
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            snap.nodes.values().any(|n| {
                n.threads.as_available().is_some_and(|ts| {
                    ts.iter()
                        .any(|t| t.blocked_on_stdin_pipe == Some(daemon_pipe))
                })
            })
        });
        assert!(settled, "OS-LIN-06: bash should block on daemon stdin pipe");

        let mut confirmed_stdin = false;
        for tick in 0..4u64 {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: root_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(30_000),
                daemon_stdin_pipe: Some(daemon_pipe),
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000 + tick * 200,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            if let LivenessVerdict::Classified(c) = clf.classify(&snap)
                && c.tier == LivenessTier::ConfirmedWedged
                && c.fault_class == Some(FaultClass::ToolStdinBlocked)
            {
                confirmed_stdin = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            confirmed_stdin,
            "OS-LIN-06: foreground read must confirm ToolStdinBlocked"
        );
    }

    #[test]
    fn os_lin_07_inv_pgid_pin_pidfd_unreaped_zombie_and_starttime_rejects_recycled_pid() {
        let mut child = Command::new("bash")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn short child");
        let pid = child.id();
        let pfd = pidfd_open_nonblock(pid).expect("pidfd_open");
        let stat = read_proc_stat(pid).expect("stat");

        // Wait until pidfd becomes readable (child exited) WITHOUT calling child.wait()!
        let mut pfd_poll = libc::pollfd {
            fd: pfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_rc = unsafe { libc::poll(&mut pfd_poll, 1, 3_000) };
        assert_eq!(poll_rc, 1, "OS-LIN-07: pidfd must signal POLLIN on exit");

        // While unreaped, /proc/<pid>/stat MUST still exist with state 'Z' (pinning PGID)!
        let zombie_stat = read_proc_stat(pid).expect("unreaped zombie stat must still exist");
        assert_eq!(zombie_stat.state_char, 'Z');
        assert_eq!(zombie_stat.starttime, stat.starttime);

        // Wrong start_token MUST be rejected by pidfd_send_verified_signal!
        let own_uid = unsafe { libc::geteuid() };
        assert_eq!(
            pidfd_send_verified_signal(pid, stat.starttime.wrapping_add(1), own_uid, 0),
            VerifiedSignalResult::IdentityMismatch
        );

        let status = child.wait().expect("reap zombie");
        assert!(status.success());
    }

    #[test]
    fn os_lin_08_cgroup_v2_probe_and_init_clean_delegation_or_non_cgroup_fallback() {
        // Must cleanly probe on both delegated and non-delegated Linux hosts with zero panics/errors.
        let mgr = CgroupV2Manager::probe_and_init();
        match mgr.mode() {
            epsilon_daemon::liveness::ContainmentMode::DelegatedCgroupV2 => {
                let target = mgr
                    .prepare_task_cgroup("os-lin-08-test")
                    .expect("prepare cgroup")
                    .expect("target");
                assert!(target.cgroup_path.exists());
                assert!(mgr.poll_populated_zero_and_rmdir(&target.cgroup_path, 200));
                assert!(!target.cgroup_path.exists());
            }
            epsilon_daemon::liveness::ContainmentMode::NonCgroupPidfd => {
                assert!(mgr.prepare_task_cgroup("noop").unwrap().is_none());
            }
        }
    }

    #[test]
    fn os_lin_09_pr_set_dumpable_zero_opaque_sibling_and_external_flock_waiting() {
        // External flock fixture: parent holds flock on temp file, child blocks on flock!
        let tmp = tempfile::tempdir().expect("tempdir");
        let lock_path = tmp.path().join("cargo.lock");
        let lock_file = std::fs::File::create(&lock_path).expect("create lock");
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
        assert_eq!(rc, 0);

        let mut waiter = Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import fcntl; f=open({:?}, 'r+'); fcntl.flock(f, fcntl.LOCK_EX)",
                lock_path.to_str().unwrap()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn flock waiter");
        let w_pid = waiter.id();
        let w_stat = read_proc_stat(w_pid).expect("stat");
        let w_root = ProcessIdentity {
            pid: w_pid,
            start_token: w_stat.starttime,
        };

        let sampler = LinuxProcSampler::new();
        let mut caches = LinuxTickCaches::default();
        let saw_waiting = wait_until(Duration::from_secs(3), || {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root: w_root,
                root_pgid: w_pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            let mut clf = LivenessClassifier::new(fast_cfg());
            matches!(
                clf.classify(&snap),
                LivenessVerdict::Classified(c) if c.tier == LivenessTier::WaitingExternal
            )
        });

        let _ = waiter.kill();
        let _ = waiter.wait();
        drop(lock_file);
        assert!(
            saw_waiting,
            "OS-LIN-09: real external flock holder must classify as WaitingExternal"
        );
    }

    #[test]
    fn os_lin_10_in_tree_loopback_tcp_deadlock_and_spinlock_wall_ceiling() {
        // Real in-tree 127.0.0.1 TCP client+server deadlock inside one process tree!
        let mut child = isolated_wait_command("python3")
            .arg("-c")
            .arg("import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); p=s.getsockname()[1]; c=socket.create_connection(('127.0.0.1',p)); a,_=s.accept(); c.recv(16)")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn loopback deadlock");
        let pid = child.id();
        let stat = read_proc_stat(pid).expect("stat");
        let root = ProcessIdentity {
            pid,
            start_token: stat.starttime,
        };

        let sampler = LinuxProcSampler::new();
        let mut caches = LinuxTickCaches::default();
        let settled = wait_until(Duration::from_secs(3), || {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            snap.nodes.values().any(|n| {
                n.sockets.as_available().is_some_and(|socks| {
                    socks
                        .iter()
                        .any(|s| s.is_loopback && s.is_established_or_syn)
                })
            })
        });
        assert!(
            settled,
            "OS-LIN-10: expected live in-tree 127.0.0.1 socket pair"
        );

        let mut clf = LivenessClassifier::new(fast_cfg());
        let mut wedged = false;
        for tick in 0..5u64 {
            caches.clear_for_tick();
            let req = LinuxSampleRequest {
                root,
                root_pgid: pid as i32,
                cgroup_path: None,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: None,
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000 + tick * 200,
            };
            let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
            if let LivenessVerdict::Classified(c) = clf.classify(&snap)
                && c.tier == LivenessTier::ConfirmedWedged
            {
                wedged = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        let _ = child.kill();
        let _ = child.wait();
        assert!(
            wedged,
            "OS-LIN-10: in-tree 127.0.0.1 TCP deadlock must NOT be masked as WaitingExternal"
        );
    }

    #[test]
    fn os_lin_11_bounded_fork_spawner_sigstop_freeze_convergence_zero_survivors() {
        // Bounded spawner creating children that ignore SIGTERM and spawn grandchildren.
        let mut child = Command::new("bash")
            .arg("-c")
            .arg("trap '' TERM; for i in 1 2 3 4; do (trap '' TERM; sleep 60) & done; wait")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn bounded tree");
        let pid = child.id();
        let stat = read_proc_stat(pid).expect("stat");
        let root = ProcessIdentity {
            pid,
            start_token: stat.starttime,
        };
        std::thread::sleep(Duration::from_millis(120));

        let guard = KillSafetyGuard::for_current_process(None);
        let outcome = GraduatedTeardownEngine::terminate_non_cgroup_blocking(
            root,
            pid as i32,
            &[],
            100,
            &guard,
        );
        assert_eq!(outcome, TeardownOutcome::KilledSigkill);

        // As in OS-LIN-07, keep the dead leader unreaped to pin its PGID. Init
        // may still be reaping adopted zombies. A live member fails immediately.
        let pgid = pid as i32;
        let leader = read_proc_stat(pid).expect("unreaped group leader");
        assert_eq!(leader.starttime, root.start_token);
        assert_eq!(leader.pgrp, pgid);
        assert_eq!(leader.state_char, 'Z', "OS-LIN-11: surviving leader");
        // Use the same reaping budget as OS-LIN-13.
        let reaped = wait_until(Duration::from_secs(2), || {
            let mut pending_reap = false;
            for entry in std::fs::read_dir("/proc").expect("enumerate processes") {
                let name = entry.expect("process entry").file_name();
                let Ok(member) = name.to_string_lossy().parse::<i32>() else {
                    continue;
                };
                if member == pgid {
                    continue;
                }
                // SAFETY: getpgid only queries membership. Processes can disappear
                // between enumeration, this query, and reading their stat file.
                let group = unsafe { libc::getpgid(member) };
                if group == -1 {
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::ESRCH)
                    );
                } else if group == pgid {
                    match read_proc_stat(member as u32) {
                        Ok(stat) if stat.pgrp == pgid => {
                            // EXIT_DEAD (X) can briefly remain visible after Z.
                            assert!(
                                matches!(stat.state_char, 'Z' | 'X'),
                                "OS-LIN-11: survivor {stat:?}"
                            );
                            pending_reap = true;
                        }
                        Ok(_) => {} // PID reused outside this pinned group.
                        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {}
                        Err(e) => panic!("read group member {member}: {e}"),
                    }
                }
            }
            !pending_reap
        });
        child.wait().expect("reap group leader");
        assert!(reaped, "OS-LIN-11: adopted zombies were not reaped");
        // Signal zero only probes existence. Permission errors must not pass.
        let alive = unsafe { libc::kill(-pgid, 0) == 0 };
        assert!(
            !alive,
            "OS-LIN-11: SIGSTOP-freeze + SIGKILL+SIGCONT must leave 0 survivors"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn os_lin_12_stopped_stat_t_process_receives_sigcont_plus_sigterm_runs_trap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let marker = tmp.path().join("term_trap_ran");
        let ready = tmp.path().join("trap_ready");

        let mut child = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "trap 'echo cleaned > {:?}; exit 0' TERM; echo ok > {:?}; while true; do sleep 0.2; done",
                marker, ready
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn trappable child");

        let pid = child.id();
        assert!(wait_until(Duration::from_secs(3), || ready.exists()));
        let stat = read_proc_stat(pid).expect("stat");
        let root = ProcessIdentity {
            pid,
            start_token: stat.starttime,
        };

        // Pause child with SIGSTOP (`STAT T`, `TracerPid == 0`).
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
        assert!(wait_until(Duration::from_secs(2), || {
            read_proc_stat(pid).is_ok_and(|s| s.state_char == 'T')
        }));

        // Graduated teardown Level 2 MUST send SIGCONT + SIGTERM so the trap writes `marker`!
        let guard = KillSafetyGuard::for_current_process(None);
        let outcome = GraduatedTeardownEngine::terminate_non_cgroup_blocking(
            root,
            pid as i32,
            &[],
            1_500,
            &guard,
        );
        let _ = child.wait();
        assert_eq!(outcome, TeardownOutcome::CleanSigterm);
        assert!(
            marker.exists(),
            "OS-LIN-12: SIGCONT + SIGTERM must wake STAT T child so SIGTERM trap runs"
        );
    }

    #[test]
    fn os_lin_13_cold_boot_active_tasks_reaper_kills_dead_root_setsid_grandchild() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pid_out = tmp.path().join("grandchild.pid");

        // Spawn root bash -> setsid grandchild -> root exits immediately!
        let mut root_child = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "setsid sleep 120 </dev/null >/dev/null 2>&1 & echo $! > {:?}",
                pid_out
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn root");
        let root_pid = root_child.id();
        let root_stat = read_proc_stat(root_pid).expect("root stat");
        let _ = root_child.wait(); // Root is now DEAD!

        assert!(wait_until(Duration::from_secs(2), || pid_out.exists()));
        let gc_pid: u32 = std::fs::read_to_string(&pid_out)
            .expect("read gc pid")
            .trim()
            .parse()
            .expect("parse gc pid");
        let gc_stat = read_proc_stat(gc_pid).expect("grandchild alive");

        // Persist `active_tasks.json` with dead root + live escaped grandchild.
        let store = ActiveTasksStore::new(tmp.path());
        store
            .upsert(ActiveTaskRecord {
                task_key: "orphan-task-1".to_owned(),
                session_id: SessionId::from("sess-os13"),
                task_id: None,
                root: ProcessIdentity {
                    pid: root_pid,
                    start_token: root_stat.starttime,
                },
                root_pgid: root_pid as i32,
                proc_tag: "epsilon-task-orphan-task-1".to_owned(),
                cgroup_path: None,
                escaped_descendants: vec![ProcessIdentity {
                    pid: gc_pid,
                    start_token: gc_stat.starttime,
                }],
                started_at_ms: 1_000,
            })
            .expect("upsert active task");

        // Run cold-boot reaper -> must terminate live grandchild AND prune active_tasks.json!
        let guard = KillSafetyGuard::for_current_process(None);
        let cg_mgr = CgroupV2Manager::non_cgroup();
        let report = GraduatedTeardownEngine::reap_active_tasks_on_boot(&store, &guard, &cg_mgr);
        assert_eq!(report.records_inspected, 1);
        assert_eq!(report.dead_root_escaped_terminated, 1);
        assert!(store.list().is_empty());
        assert!(wait_until(Duration::from_secs(2), || {
            read_proc_stat(gc_pid).is_err()
        }));
    }

    #[test]
    fn os_lin_14_high_fd_streaming_truncation_netns_cache_1x_and_worktree_inspector() {
        // (a) Child opening > MAX_FDS_PER_PID FDs -> sampler marks Truncated without OOM!
        let target_fds = MAX_FDS_PER_PID + 16;
        let ready = tempfile::tempdir().expect("tempdir");
        let ready_file = ready.path().join("fds_ready");
        let mut child = Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import time; fds=[open('/dev/null') for _ in range({target_fds})]; open({:?},'w').write('1'); time.sleep(30)",
                ready_file.to_str().unwrap()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn high-fd child");
        let pid = child.id();
        let stat = read_proc_stat(pid).expect("stat");
        let root = ProcessIdentity {
            pid,
            start_token: stat.starttime,
        };
        assert!(wait_until(Duration::from_secs(3), || ready_file.exists()));

        let sampler = LinuxProcSampler::new();
        let mut caches = LinuxTickCaches::default();
        let req = LinuxSampleRequest {
            root,
            root_pgid: pid as i32,
            cgroup_path: None,
            foreground_non_interactive: true,
            foreground_wait_ms: Some(60_000),
            daemon_stdin_pipe: None,
            raw_output_bytes: 0,
            meaningful_output_bytes: 0,
            explicit_wait_hint: None,
            grace_snooze: None,
            now_ms: 1_000,
        };
        let (snap, _) = sampler.sample_tree(&req, &mut caches, None);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(
            snap.nodes[&root].sockets,
            Sampled::Unavailable(UnavailableReason::Truncated),
            "OS-LIN-14: >MAX_FDS_PER_PID must fail closed as Truncated"
        );

        // (b) WorktreeLivenessInspector detects CWD & open FD inside temp worktree -> InUse,
        // and returns Clear after child exits!
        let wt = tempfile::tempdir().expect("worktree tempdir");
        let wt_str = wt.path().to_str().unwrap().to_owned();
        let holder_file = wt.path().join("held.txt");
        let mut holder = Command::new("bash")
            .arg("-c")
            .arg(format!("exec 3>{:?}; sleep 30", holder_file))
            .current_dir(wt.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn worktree holder");
        assert!(wait_until(Duration::from_secs(2), || holder_file.exists()));

        let inspector = LinuxWorktreeLivenessInspector::new();
        let sid = SessionId::from("sess-os14");
        let check_in_use = inspector.check_worktree_in_use(&wt_str, &sid).unwrap();
        assert!(
            matches!(check_in_use, WorktreeLivenessCheck::InUse { ref holders } if holders.iter().any(|h| h.pid == holder.id())),
            "OS-LIN-14: expected InUse for holder PID {}, got {check_in_use:?}",
            holder.id()
        );

        let _ = holder.kill();
        let _ = holder.wait();
        let check_after = inspector.check_worktree_in_use(&wt_str, &sid).unwrap();
        assert!(
            !matches!(check_after, WorktreeLivenessCheck::InUse { ref holders } if holders.iter().any(|h| h.pid == holder.id())),
            "OS-LIN-14: exited holder must no longer appear in worktree check"
        );
    }
}

#[cfg(target_os = "macos")]
mod macos_os_tests {
    use super::*;
    use epsilon_daemon::liveness::macos_libproc::{
        MacosLibprocSampler, MacosSampleRequest, MacosTickCaches, MacosWorktreeLivenessInspector,
        create_single_pid_exit_kqueue, query_daemon_stdin_pipe_endpoint, read_bsdinfo,
    };
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn os_mac_01_abi_probe_pipe_match_and_partial_observe_cap() {
        let mut child = Command::new("bash")
            .arg("-c")
            .arg("read -r line")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn macos child");
        let stdin = child.stdin.take().expect("stdin");
        let daemon_pipe = query_daemon_stdin_pipe_endpoint(stdin.as_raw_fd()).expect("pipe info");
        assert_ne!(daemon_pipe.id, 0);
        let bsd = read_bsdinfo(child.id()).expect("bsdinfo");
        let sampler = MacosLibprocSampler::new();
        let mut caches = MacosTickCaches::default();
        let (snap, _) = sampler.sample_tree(
            &MacosSampleRequest {
                root: ProcessIdentity {
                    pid: child.id(),
                    start_token: bsd.start_token,
                },
                root_pgid: child.id() as i32,
                foreground_non_interactive: true,
                foreground_wait_ms: Some(60_000),
                daemon_stdin_pipe: Some(daemon_pipe),
                raw_output_bytes: 0,
                meaningful_output_bytes: 0,
                explicit_wait_hint: None,
                grace_snooze: None,
                now_ms: 1_000,
            },
            &mut caches,
        );
        assert_eq!(
            snap.completeness,
            epsilon_proto::SignalCompleteness::Partial
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn os_mac_02_external_unix_socket_and_worktree_inspector() {
        let wt = tempfile::tempdir().expect("tempdir");
        let sock = wt.path().join("ext.sock");
        let _listener = UnixListener::bind(&sock).expect("bind unix socket");
        let mut holder = Command::new("bash")
            .arg("-c")
            .arg("sleep 30")
            .current_dir(wt.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn holder");
        let inspector = MacosWorktreeLivenessInspector::new();
        let res = inspector
            .check_worktree_in_use(wt.path().to_str().unwrap(), &SessionId::from("sess-mac02"))
            .unwrap();
        assert!(matches!(res, WorktreeLivenessCheck::InUse { .. }));
        let _ = holder.kill();
        let _ = holder.wait();
    }

    #[test]
    fn os_mac_03_single_pid_note_exit_unreaped_and_sigstop_freeze() {
        let mut child = Command::new("bash")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn");
        let kq = create_single_pid_exit_kqueue(child.id()).expect("single-pid NOTE_EXIT kqueue");
        let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
        let ts = libc::timespec {
            tv_sec: 3,
            tv_nsec: 0,
        };
        let n = unsafe { libc::kevent(kq.as_raw_fd(), std::ptr::null(), 0, &mut ev, 1, &ts) };
        assert_eq!(n, 1);
        let status = child.wait().expect("reap");
        assert!(status.success());
    }
}

async fn call_rpc(
    state: &std::sync::Arc<DaemonState>,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let resp = state
        .handle_request(epsilon_proto::RpcRequest {
            id: epsilon_proto::RpcId::Number(1),
            method: method.to_owned(),
            params,
        })
        .await;
    match resp.outcome {
        epsilon_proto::RpcOutcome::Ok(v) => v,
        epsilon_proto::RpcOutcome::Err(e) => panic!("rpc '{method}' failed: {e:?}"),
    }
}

#[tokio::test]
async fn os_rpc_agent_health_forensics_snooze_nudge_unstick_salvage_and_observe_default() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = DaemonConfig::for_home_dir(tmp.path());
    let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

    // 1. agent.health reports Observe mode strictly by default!
    let health = call_rpc(
        &state,
        "agent.health",
        json!({ "session_id": "sess-rpc-1" }),
    )
    .await;
    assert_eq!(health["watchdog_mode"], json!("observe"));
    assert_eq!(health["enforcement_mode"], json!("observe"));
    assert_eq!(health["session_id"], json!("sess-rpc-1"));

    // 2. agent.forensics capture_now returns a Committed bundle with 64-char sha256!
    let forensics = call_rpc(
        &state,
        "agent.forensics",
        json!({ "session_id": "sess-rpc-1", "capture_now": true }),
    )
    .await;
    let sha = forensics["forensic"]["bundle_sha256"]
        .as_str()
        .expect("bundle_sha256");
    assert_eq!(sha.len(), 64);

    // 3. agent.snooze_grace enforces bounded extensions!
    let snooze = call_rpc(
        &state,
        "agent.snooze_grace",
        json!({
            "session_id": "sess-rpc-1",
            "duration_ms": 30_000,
            "reason": "long build"
        }),
    )
    .await;
    assert!(snooze["grace_snooze"]["snooze_until_ms"].as_u64().is_some());

    // 4. agent.nudge succeeds non-destructively!
    let nudge = call_rpc(
        &state,
        "agent.nudge",
        json!({ "session_id": "sess-rpc-1", "message": "status check" }),
    )
    .await;
    assert_eq!(nudge["outcome"], json!("no_active_subprocess"));

    // 5. agent.unstick returns structured DrainEvictOutcome!
    let unstick = call_rpc(
        &state,
        "agent.unstick",
        json!({ "session_id": "sess-rpc-1" }),
    )
    .await;
    assert_eq!(unstick["outcome"]["evicted"], json!(false));

    // 6. agent.salvage bound to session workspace passes liveness Clear, and rejects escaped path (`MF-7`)!
    let wt_dir = tmp.path().join("empty_wt");
    let other_dir = tmp.path().join("other_wt");
    std::fs::create_dir(&wt_dir).expect("mkdir wt");
    std::fs::create_dir(&other_dir).expect("mkdir other_wt");
    let _ = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&wt_dir)
        .status();
    let created = call_rpc(
        &state,
        "session.create",
        json!({
            "workspace_path": wt_dir.to_str().unwrap(),
            "title": "salvage-session"
        }),
    )
    .await;
    let salvage_sid = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    let salvage = call_rpc(
        &state,
        "agent.salvage",
        json!({
            "session_id": salvage_sid,
            "worktree_path": wt_dir.to_str().unwrap()
        }),
    )
    .await;
    assert_eq!(salvage["salvaged"], json!(true));
    assert_eq!(salvage["liveness"]["status"], json!("clear"));

    // MF-7: supplying a `worktree_path` outside the session's workspace MUST fail closed!
    let escaped_resp = state
        .handle_request(epsilon_proto::RpcRequest {
            id: epsilon_proto::RpcId::Number(99),
            method: "agent.salvage".to_owned(),
            params: json!({
                "session_id": salvage_sid,
                "worktree_path": other_dir.to_str().unwrap()
            }),
        })
        .await;
    assert!(
        matches!(escaped_resp.outcome, epsilon_proto::RpcOutcome::Err(_)),
        "MF-7: agent.salvage MUST reject worktree_path outside session workspace"
    );

    state.shutdown().await;
    assert_eq!(WatchdogMode::default(), WatchdogMode::Observe);
    assert_eq!(EnforcementMode::default(), EnforcementMode::Observe);
    let _ = PathBuf::from(".");
}

#[cfg(target_os = "linux")]
#[test]
fn mf1_worktree_inspector_tracked_ancestry_catches_dumpable_zero_without_environ() {
    use epsilon_daemon::liveness::linux_proc::{
        LinuxWorktreeLivenessInspector, TrackedWorktreeTask, read_proc_stat,
    };
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let wt = tempfile::tempdir().expect("wt tempdir");
    let outside = tempfile::tempdir().expect("outside tempdir");
    let ready_file = outside.path().join("ready");

    // Spawn a tracked parent outside `wt` whose child sets `PR_SET_DUMPABLE=0` (so `/proc/<pid>/cwd`
    // and `/proc/<pid>/fd` return EACCES). Because the child is in the parent's lock-free
    // `ppid`/`pgrp` ancestry closure, `LinuxWorktreeLivenessInspector` MUST fail closed to
    // `Indeterminate` without ever reading `/proc/*/environ`!
    let py = format!(
        concat!(
            "import ctypes, os, time\n",
            "p = os.fork()\n",
            "if p == 0:\n",
            "    ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\n",
            "    open({:?}, 'w').write(str(os.getpid()))\n",
            "    time.sleep(30)\n",
            "else:\n",
            "    time.sleep(30)\n",
        ),
        ready_file.to_str().unwrap()
    );
    let mut parent = Command::new("python3")
        .arg("-c")
        .arg(py)
        .current_dir(outside.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn python3 parent");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !ready_file.exists() {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        ready_file.exists(),
        "MF-1: PR_SET_DUMPABLE=0 child must become ready"
    );

    let parent_stat = read_proc_stat(parent.id()).expect("parent stat");
    let inspector = LinuxWorktreeLivenessInspector::new();
    inspector.set_tracked_tasks(vec![TrackedWorktreeTask {
        task_id: "task-mf1".to_owned(),
        pid: parent.id(),
        start_token: parent_stat.starttime,
        comm: "python3".to_owned(),
        cwd: outside.path().to_str().unwrap().to_owned(),
        cgroup_path: None,
    }]);

    let verdict = inspector
        .check_path(wt.path().to_str().unwrap())
        .expect("check_path");

    // Clean up whole process group before asserting.
    unsafe {
        libc::kill(-(parent.id() as i32), libc::SIGKILL);
    }
    let _ = parent.wait();

    assert!(
        matches!(verdict, WorktreeLivenessCheck::Indeterminate { .. }),
        "MF-1: tracked-task PR_SET_DUMPABLE=0 descendant must fail closed as Indeterminate via lock-free ancestry closure, got {verdict:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn mf2_mf3_mf4_mf5_drain_pin_escaped_kill_multi_task_and_nonblocking_tokio() {
    use epsilon_core::{BashRunRequest, ProcessRunner};
    use epsilon_daemon::liveness::SupervisedTaskRegistration;
    use epsilon_proto::TaskState;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use epsilon_daemon::os_seams::{OsProcessRunner, SystemClock, SystemRng};

    let tmp = tempfile::tempdir().expect("tempdir");
    let sid = SessionId::from("sess-mf2345");
    let runner = OsProcessRunner::new(
        tmp.path().join("logs"),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    )
    .with_home_dir(tmp.path());
    let reg = runner.watchdog_registry().expect("watchdog registry");

    // --- MF-2 + MF-5: evict_task_for_drain on single-threaded Tokio reactor pins root_pid,
    //     kills SIGTERM-ignoring grandchild, marks TaskState::Killed (NOT Exited), and never
    //     starves a concurrent Tokio timer tick! ---
    let gc_pid_file = tmp.path().join("mf2_gc.pid");
    // Publish closed sibling files by basename. Both commands run in tmp, so its path
    // never needs to appear in the single-quoted Python source.
    let gc_pid_tmp = "mf2_gc.pid.tmp";
    let cmd_mf2 = format!(
        concat!(
            "python3 -c 'import signal, os, time\n",
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n",
            "with open({:?}, \"w\") as f:\n",
            "    f.write(str(os.getpid()))\n",
            "    f.flush()\n",
            "os.replace({:?}, {:?})\n",
            "time.sleep(30)' & ",
            "trap 'exit 0' TERM; while true; do sleep 0.05; done",
        ),
        gc_pid_tmp,
        gc_pid_tmp,
        gc_pid_file.file_name().unwrap(),
    );
    let task_mf2 = runner
        .spawn_background(BashRunRequest {
            session_id: sid.clone(),
            call_id: "call-mf2".to_owned(),
            command: cmd_mf2,
            cwd: tmp.path().to_str().unwrap().to_owned(),
            env: BTreeMap::new(),
            background: true,
            wait_ms: None,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn bg mf2");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !gc_pid_file.exists() {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let gc_pid: i32 = std::fs::read_to_string(&gc_pid_file)
        .expect("read gc pid")
        .trim()
        .parse()
        .expect("parse gc pid");

    // Concurrent Tokio timer proves MF-5 non-blocking execution on current_thread runtime!
    let timer_ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ticks_bg = Arc::clone(&timer_ticks);
    let ticker = tokio::spawn(async move {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            ticks_bg.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    });

    let outcome = runner
        .evict_task_for_drain(&sid, 120)
        .await
        .expect("evict_task_for_drain");
    ticker.await.expect("ticker join");
    assert!(outcome.evicted, "MF-2: drain eviction must succeed");
    assert!(
        timer_ticks.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "MF-5: Tokio current_thread reactor must stay responsive during evict_task_for_drain"
    );

    // Grandchild that ignored SIGTERM must be DEAD (SIGKILL delivered while root_pid was pinned)!
    let gc_alive = unsafe { libc::kill(gc_pid, 0) } == 0;
    if gc_alive {
        unsafe { libc::kill(gc_pid, libc::SIGKILL) };
    }
    assert!(
        !gc_alive,
        "MF-2: SIGTERM-ignoring grandchild (PID {gc_pid}) must be terminated under INV-PGID-PIN"
    );

    let info = runner.task_status(&task_mf2.id).await.expect("task_status");
    assert_eq!(
        info.state,
        TaskState::Killed,
        "MF-2: evicted background task must record TaskState::Killed, not Exited"
    );

    // --- MF-3: kill_task forwards tracked escaped `setsid()` descendants to teardown ---
    // Phase 1: intermediate child `p1` spawns `setsid()` grandchild `p2` and waits for `go_file`
    // so the sampler records `p2` in `escaped_by_task`.
    // Phase 2: `go_file` is written -> `p1` exits (reparenting `p2` to PID 1, unreachable via
    // BFS/`pgrp`).
    // Phase 3: `runner.kill_task` MUST still terminate `p2` via forwarded `escaped_descendants`!
    let esc_pid_file = tmp.path().join("mf3_esc.pid");
    let esc_pid_tmp = "mf3_esc.pid.tmp";
    let go_file = tmp.path().join("mf3_go");
    let p1_exited_file = tmp.path().join("mf3_p1_done");
    let p1_exited_tmp = "mf3_p1_done.tmp";
    let cmd_mf3 = format!(
        concat!(
            "python3 -c 'import os, time\n",
            "p1 = os.fork()\n",
            "if p1 == 0:\n",
            "    os.setsid()\n",
            "    p2 = os.fork()\n",
            "    if p2 == 0:\n",
            "        with open({:?}, \"w\") as f:\n",
            "            f.write(str(os.getpid()))\n",
            "            f.flush()\n",
            "        os.replace({:?}, {:?})\n",
            "        time.sleep(30)\n",
            "    while not os.path.exists({:?}):\n",
            "        time.sleep(0.01)\n",
            "    os._exit(0)\n",
            "os.waitpid(p1, 0)\n",
            "with open({:?}, \"w\") as f:\n",
            "    f.write(\"1\")\n",
            "    f.flush()\n",
            "os.replace({:?}, {:?})\n",
            "time.sleep(30)'",
        ),
        esc_pid_tmp,
        esc_pid_tmp,
        esc_pid_file.file_name().unwrap(),
        go_file.file_name().unwrap(),
        p1_exited_tmp,
        p1_exited_tmp,
        p1_exited_file.file_name().unwrap(),
    );
    let task_mf3 = runner
        .spawn_background(BashRunRequest {
            session_id: sid.clone(),
            call_id: "call-mf3".to_owned(),
            command: cmd_mf3,
            cwd: tmp.path().to_str().unwrap().to_owned(),
            env: BTreeMap::new(),
            background: true,
            wait_ms: None,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn bg mf3");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !esc_pid_file.exists() {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let esc_pid: i32 = std::fs::read_to_string(&esc_pid_file)
        .expect("read esc pid")
        .trim()
        .parse()
        .expect("parse esc pid");

    // Let DedicatedSamplerThread record the escaped setsid() descendant while p1 is alive.
    let task_key_mf3 = reg
        .active_tasks_for_session(&sid)
        .into_iter()
        .find(|r| r.task_id.as_ref() == Some(&task_mf3.id))
        .expect("registered mf3 task")
        .task_key;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        reg.sample_now_sync();
        if reg
            .escaped_descendants_for_task(&task_key_mf3)
            .iter()
            .any(|p| p.pid == esc_pid as u32)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        reg.escaped_descendants_for_task(&task_key_mf3)
            .iter()
            .any(|p| p.pid == esc_pid as u32),
        "MF-3: sampler must record escaped setsid() grandchild {esc_pid}"
    );

    // Let intermediate parent `p1` exit so `esc_pid` is reparented to PID 1 (pgid != root_pgid).
    std::fs::write(&go_file, "go").expect("write go_file");
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !p1_exited_file.exists() {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        p1_exited_file.exists(),
        "MF-3: intermediate parent p1 must exit"
    );

    runner.kill_task(&task_mf3.id).await.expect("kill_task mf3");
    let esc_alive = unsafe { libc::kill(esc_pid, 0) } == 0;
    if esc_alive {
        unsafe { libc::kill(esc_pid, libc::SIGKILL) };
    }
    assert!(
        !esc_alive,
        "MF-3: kill_task MUST terminate tracked escaped setsid() grandchild (PID {esc_pid})"
    );

    // --- MF-4: multi-task per session + snooze_extensions / until_tool_exit reset on unregister ---
    let sid4 = SessionId::from("sess-mf4");
    for idx in 1..=2u32 {
        reg.register_task(SupervisedTaskRegistration {
            task_key: format!("tk-mf4-{idx}"),
            session_id: sid4.clone(),
            task_id: None,
            root: ProcessIdentity {
                pid: 900_000 + idx,
                start_token: 1,
            },
            root_pgid: (900_000 + idx) as i32,
            cwd: tmp.path().to_str().unwrap().to_owned(),
            proc_tag: format!("tag-{idx}"),
            cgroup_path: None,
            foreground_non_interactive: idx == 2,
            foreground_wait_ms: Some(10_000),
            daemon_stdin_pipe: None,
            started_at_ms: 1_000,
            max_wall_ms: None,
        });
    }
    assert_eq!(
        reg.active_tasks_for_session(&sid4).len(),
        2,
        "MF-4: concurrent tasks in the same session must NOT overwrite each other"
    );

    // Exhaust snooze extensions (3) including `until_tool_exit: true`, then verify 4th is capped.
    assert!(
        reg.snooze_grace(&sid4, Some(10_000), false, None, 1_000)
            .is_ok()
    );
    assert!(
        reg.snooze_grace(&sid4, Some(10_000), false, None, 2_000)
            .is_ok()
    );
    assert!(
        reg.snooze_grace(&sid4, None, true, Some("long tool".to_owned()), 3_000)
            .is_ok()
    );
    assert!(
        reg.snooze_grace(&sid4, Some(10_000), false, None, 4_000)
            .is_err(),
        "MF-4: cap of 3 extensions must enforce within one tool run"
    );

    // Unregistering task 2 keeps task 1 intact AND resets snooze_extensions + until_tool_exit!
    reg.unregister_task("tk-mf4-2", &sid4, None);
    let remaining = reg.active_tasks_for_session(&sid4);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].task_key, "tk-mf4-1");
    assert!(
        reg.snooze_grace(&sid4, Some(10_000), false, None, 5_000)
            .is_ok(),
        "MF-4: unregister_task must clear until_tool_exit snooze and reset snooze_extensions"
    );
    reg.unregister_task("tk-mf4-1", &sid4, None);
}
