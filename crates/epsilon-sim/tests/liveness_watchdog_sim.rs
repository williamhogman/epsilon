//! Seeded deterministic `epsilon-sim` proofs for Slice S1.1 (`PR-01`, Proposed ADR 0026 +
//! all mandatory red-team hardening patches: F1-C1, F1-C5, F1-C6, F1-H3, F1-H4, F1-H5,
//! F1-H6, F1-M2, F2-C1).

use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_core::{
    ExplicitWaitHint, ExternalUnixIpc, ExternalWaitReason, FileLockWait, LivenessClassifier,
    LivenessConfig, LivenessVerdict, LockHolderState, MobileInterventionKind, PipeEndpoint,
    PipeLeakCheckOutcome, PlaybookGuardViolation, PlaybookRetryDecision as RetryDecision,
    PressureSample, PressureScope, ProcessIdentity, ProcessInspector, ProcessNodeSample,
    ProcessTelemetrySampler, ProcessTreeSample, SalvageReport, SignalDeliveryOutcome,
    SocketEndpoint, StuckRecoveryConfig, StuckRecoveryEngine, SubprocessWatchdogConfig,
    SubprocessWatchdogFsm, ThreadRunState, ThreadSample, WatchdogAction, WatchdogState,
    format_subprocess_stuck_report, project_agent_status_badge,
};
use epsilon_proto::{
    AgentHealthSnapshot, BadgeTone, DaemonEvent, EscalationLevel, FaultClass, ForensicBundle,
    ForensicCaptureStatus, GraceSnooze, LivenessConfidence, LivenessTier, Sampled, SessionId,
    SignalCompleteness, StuckRecoveryStage, SubprocessStuckCause, TaskId, UnavailableReason,
    WatchdogMode,
};
use epsilon_sim::{FakeProcessInspector, FakeProcessTelemetrySampler, SeededRng, VirtualClock};

fn id(pid: u32, start: u64) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        start_token: start,
    }
}

fn thread(tid: u32, state: ThreadRunState, wchan: &str) -> ThreadSample {
    ThreadSample {
        tid,
        state,
        wchan: Sampled::Available(wchan.to_owned()),
        blocked_on_stdin_pipe: None,
        blocked_on_socket_wait: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn node(
    identity: ProcessIdentity,
    ppid: u32,
    pgid: i32,
    comm: &str,
    cmdline: &str,
    is_leaf: bool,
    cpu_us: u64,
    disk_bytes: u64,
    threads: Vec<ThreadSample>,
) -> ProcessNodeSample {
    ProcessNodeSample {
        identity,
        ppid,
        pgid,
        comm: comm.to_owned(),
        cmdline_redacted: cmdline.to_owned(),
        is_leaf,
        tracer_pid: Sampled::Available(0),
        cpu_user_us: Sampled::Available(cpu_us),
        cpu_system_us: Sampled::Available(0),
        child_cpu_user_us: Sampled::Available(0),
        child_cpu_system_us: Sampled::Available(0),
        disk_read_bytes: Sampled::Available(disk_bytes),
        disk_write_bytes: Sampled::Available(0),
        syscall_rchar: Sampled::Available(0),
        syscall_wchar: Sampled::Available(0),
        syscall_read_ops: Sampled::Available(0),
        syscall_write_ops: Sampled::Available(0),
        majflt: Sampled::Available(0),
        swap_bytes: Sampled::Available(0),
        rss_bytes: Sampled::Available(64 * 1024 * 1024),
        threads: Sampled::Available(threads),
        sockets: Sampled::Available(Vec::new()),
        external_unix_ipc: Sampled::Available(Vec::new()),
        file_locks: Sampled::Available(Vec::new()),
        holds_stdio_pipe: true,
    }
}

fn sample(ts: u64, root: ProcessIdentity, nodes_vec: Vec<ProcessNodeSample>) -> ProcessTreeSample {
    let mut nodes = BTreeMap::new();
    for n in nodes_vec {
        nodes.insert(n.identity, n);
    }
    ProcessTreeSample {
        sampled_at_ms: ts,
        root,
        root_exited: false,
        completeness: SignalCompleteness::Full,
        tree_truncated: false,
        foreground_non_interactive: false,
        daemon_stdin_pipe: None,
        raw_output_bytes: 0,
        meaningful_output_bytes: 0,
        explicit_wait_hint: None,
        grace_snooze: None,
        nodes,
        pressure: PressureSample::default(),
    }
}

fn fast_liveness_config() -> LivenessConfig {
    LivenessConfig {
        watchdog_mode: WatchdogMode::Enforce,
        min_cpu_us_delta: 2_000,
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
        external_wait_warn_ms: 60_000,
        psi_mem_threshold_x100: 2_500,
        psi_io_threshold_x100: 2_500,
        psi_cpu_threshold_x100: 5_000,
        majflt_threshold: 8,
        cfs_throttle_threshold_usec: 250_000,
        max_wall_ms: None,
    }
}

fn expect_classified(verdict: LivenessVerdict) -> epsilon_core::LivenessClassification {
    match verdict {
        LivenessVerdict::Classified(c) => *c,
        other => panic!("expected Classified, got {other:?}"),
    }
}

// =========================================================================
// PR-01: Deterministic Replay Proof
// =========================================================================

async fn run_seeded_smoking_gun_replay(seed: u64) -> String {
    let clock = Arc::new(VirtualClock::new(1_000_000));
    let rng = Arc::new(SeededRng::new(seed));
    let sampler = FakeProcessTelemetrySampler::new();
    let inspector = FakeProcessInspector::new(clock.clone(), rng.clone());
    let sid = SessionId::from("sess-smoking-gun");
    let root = id(786100, 42);
    let nextest = id(786412, 43);
    let leaf = id(786906, 44);

    let mut cfg = SubprocessWatchdogConfig {
        watchdog_mode: WatchdogMode::Enforce,
        soft_warn_to_sigterm_ms: 5_000,
        sigterm_grace_ms: 5_000,
        pipe_leak_grace_ms: 2_000,
        liveness: fast_liveness_config(),
        ..SubprocessWatchdogConfig::default()
    };
    cfg.liveness.confirm_windows = 3;
    cfg.liveness.confirm_duration_ms = 15_000;

    let mut fsm = SubprocessWatchdogFsm::new(sid.clone(), 1_000_000, cfg);
    fsm.on_output_chunk(
        "PASS [0.294s] (1/4) reactive_swarm_events\nPASS [0.696s] (3/4) ephemeral_worktree_dirty\n",
        1_000_500,
    );

    // 7 ticks of parent emitting `SLOW` + `wchar+=90, syscw+=1` and leaf in `futex_do_wait`
    // with `eventfd` `+8` + 80us idle timer wakeup.
    for tick in 0..7u64 {
        let ts = 1_000_000 + tick * 5_000;
        let mut p_root = node(
            root,
            1,
            786100,
            "bash",
            "bash -c tools/dev cargo nextest",
            false,
            1_000,
            0,
            vec![thread(786100, ThreadRunState::Sleeping, "do_wait")],
        );
        p_root.syscall_wchar = Sampled::Available(tick * 90);
        let mut p_nextest = node(
            nextest,
            786100,
            786100,
            "cargo-nextest",
            "cargo-nextest run",
            false,
            5_000 + tick * 15_000, // Parent CPU ticks while formatting SLOW warnings!
            0,
            vec![thread(786412, ThreadRunState::Sleeping, "ep_poll")],
        );
        p_nextest.syscall_wchar = Sampled::Available(tick * 90);
        p_nextest.syscall_write_ops = Sampled::Available(tick);

        // Leaf test binary in its own setpgid (`pgid = 786906`)!
        let mut p_leaf = node(
            leaf,
            786412,
            786906,
            "swarm_wait_ephe",
            "swarm_wait_ephemeral_integration --exact hung_test --nocapture",
            true,
            10_000 + tick * 80, // 80us < 2000us min_cpu_us_delta (1 Hz idle Tokio timer!)
            0,
            vec![thread(786906, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        // F1-C1: eventfd wakeup adds rchar+=8, wchar+=8, syscr+=1, syscw+=1!
        p_leaf.syscall_rchar = Sampled::Available(tick * 8);
        p_leaf.syscall_wchar = Sampled::Available(tick * 8);
        p_leaf.syscall_read_ops = Sampled::Available(tick);
        p_leaf.syscall_write_ops = Sampled::Available(tick);

        sampler.push_sample(
            sid.clone(),
            root,
            sample(ts, root, vec![p_root, p_nextest, p_leaf]),
        );
    }

    // SIGTERM leaves leaf alive; SIGKILL kills cleanly; pipe drains cleanly.
    inspector.push_sigterm_outcome(SignalDeliveryOutcome {
        signaled_pids: vec![786906, 786412, 786100],
        skipped_reused_pids: Vec::new(),
        surviving_pids: vec![786906],
        d_state_survivor_pids: Vec::new(),
    });
    inspector.push_sigkill_outcome(SignalDeliveryOutcome {
        signaled_pids: vec![786906, 786412, 786100],
        skipped_reused_pids: Vec::new(),
        surviving_pids: Vec::new(),
        d_state_survivor_pids: Vec::new(),
    });
    inspector.push_pipe_leak_outcome(PipeLeakCheckOutcome {
        drained_cleanly: true,
        leaked_pipe_pids: Vec::new(),
    });

    let mut trace = Vec::new();
    for tick in 0..7u64 {
        let ts = 1_000_000 + tick * 5_000;
        clock.set(ts);
        if tick > 0 {
            fsm.on_output_chunk(
                &format!(
                    "        SLOW [> {}.000s] epsilon-daemon hung_test\n",
                    tick * 60
                ),
                ts,
            );
        }
        let s = sampler.sample_tree(&sid, root, tick >= 2).await.unwrap();
        let actions = fsm.on_sample(&s);
        for action in actions {
            trace.push(format!("tick={tick}: {action:?}"));
            match action {
                WatchdogAction::CaptureForensics {
                    fault_class,
                    deduplicated_tail,
                    ..
                } => {
                    let bundle = inspector
                        .capture_forensics(&sid, root, fault_class, &deduplicated_tail)
                        .await
                        .unwrap();
                    fsm.on_forensics_captured(bundle);
                }
                WatchdogAction::SendSigTerm {
                    targets,
                    send_sigcont,
                } => {
                    let out = inspector
                        .send_sigterm_tree(root, &targets, send_sigcont)
                        .await
                        .unwrap();
                    let next = fsm.on_signal_outcome(EscalationLevel::SigTerm, &out, ts);
                    for na in next {
                        trace.push(format!("tick={tick} post-term: {na:?}"));
                    }
                }
                WatchdogAction::SendSigKill { targets } => {
                    let out = inspector.send_sigkill_tree(root, &targets).await.unwrap();
                    let next = fsm.on_signal_outcome(EscalationLevel::SigKill, &out, ts);
                    for na in next {
                        trace.push(format!("tick={tick} post-kill: {na:?}"));
                        if matches!(na, WatchdogAction::CheckPipeLeakAndAbortReaders) {
                            let pipe_out = inspector.check_pipe_leak(&sid, root).await.unwrap();
                            let fin = fsm.on_pipe_leak_checked(&pipe_out);
                            for fa in fin {
                                trace.push(format!("tick={tick} final: {fa:?}"));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    assert!(matches!(fsm.state(), WatchdogState::Terminated { .. }));
    if let WatchdogState::Terminated { report } = fsm.state() {
        assert_eq!(report.cause, SubprocessStuckCause::NextestWrapperStall);
        assert_eq!(report.primary_hung_pid, Some(786906));
        assert_eq!(report.primary_wchan.as_deref(), Some("futex_do_wait"));
        assert!(report.worktree_preserved);
        assert!(report.deduplicated_tail.contains("reactive_swarm_events"));
        assert!(report.deduplicated_tail.contains("folded"));
        let formatted = format_subprocess_stuck_report(report);
        assert!(formatted.contains("[SUBPROCESS_STUCK cause=nextest_wrapper_stall"));
        assert!(formatted.contains("PID 786906"));
        trace.push(formatted);
    }

    trace.join("\n")
}

#[tokio::test]
async fn pr01_deterministic_replay_identical_seed_produces_byte_identical_verdicts_and_events() {
    let run_a = run_seeded_smoking_gun_replay(0xDEAD_BEEF_CAFE_0011).await;
    let run_b = run_seeded_smoking_gun_replay(0xDEAD_BEEF_CAFE_0011).await;
    assert_eq!(run_a, run_b, "PR-01 violation: identical seed diverged!");
}

// =========================================================================
// 12-Row False-Positive Matrix (`/tmp/stuck-spec/14_.md` §3) + Red-Team Patches
// =========================================================================

#[test]
fn fp_row01_rustc_lto_silent_stdout_high_cpu_is_slow_active_never_killed() {
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(100, 1);
    let rustc = id(101, 2);

    let mut saw_slow_active = false;
    for tick in 0..8u64 {
        let ts = tick * 5_000;
        let bash = node(
            root,
            1,
            100,
            "bash",
            "cargo build --release",
            false,
            1_000,
            0,
            vec![thread(100, ThreadRunState::Sleeping, "do_wait")],
        );
        // Silent stdout, but leaf `rustc` burns 380% CPU across 5s windows.
        let r = node(
            rustc,
            100,
            100,
            "rustc",
            "rustc --crate-name epsilon_daemon -C lto=fat",
            true,
            tick * 19_000_000,
            tick * 100_000,
            vec![thread(101, ThreadRunState::Running, "0")],
        );
        let c = expect_classified(clf.classify(&sample(ts, root, vec![bash, r])));
        assert!(matches!(
            c.tier,
            LivenessTier::Active | LivenessTier::SlowActive
        ));
        if c.tier == LivenessTier::SlowActive {
            saw_slow_active = true;
            assert_eq!(c.cpu_pct_x10, Some(3_800));
        }
    }
    assert!(
        saw_slow_active,
        "long silent CPU-burning rustc should promote to SlowActive"
    );
}

#[test]
fn fp_row02_nix_build_remote_substituter_socket_is_waiting_external() {
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(200, 1);
    for tick in 0..6u64 {
        let mut nix = node(
            root,
            1,
            200,
            "nix",
            "nix build .#epsilon",
            true,
            1_000,
            0,
            vec![ThreadSample {
                tid: 200,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("ep_poll".to_owned()),
                blocked_on_stdin_pipe: None,
                blocked_on_socket_wait: true,
            }],
        );
        nix.sockets = Sampled::Available(vec![SocketEndpoint {
            local_addr: "10.0.0.2".to_owned(),
            local_port: 54321,
            remote_addr: "151.101.1.69".to_owned(),
            remote_port: 443,
            is_loopback: false,
            is_established_or_syn: true,
            tx_queue_bytes: 0,
            rx_queue_bytes: 0,
        }]);
        let c = expect_classified(clf.classify(&sample(tick * 15_000, root, vec![nix])));
        assert_eq!(c.tier, LivenessTier::WaitingExternal);
        assert_eq!(c.winning_rule, 3);
        if tick >= 4 {
            assert!(c.advisory_stalled_external);
        }
    }
}

#[test]
fn fp_row03_nix_build_external_unix_daemon_ipc_is_waiting_external() {
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(300, 1);
    for tick in 0..6u64 {
        let mut nix = node(
            root,
            1,
            300,
            "nix",
            "nix build .#llvm",
            true,
            500,
            0,
            vec![ThreadSample {
                tid: 300,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("unix_stream_read_generic".to_owned()),
                blocked_on_stdin_pipe: None,
                blocked_on_socket_wait: true,
            }],
        );
        nix.external_unix_ipc = Sampled::Available(vec![ExternalUnixIpc {
            socket_path: "/nix/var/nix/daemon-socket/socket".to_owned(),
            peer_pid: Some(999),
            peer_outside_tree: true,
        }]);
        let c = expect_classified(clf.classify(&sample(tick * 5_000, root, vec![nix])));
        assert_eq!(c.tier, LivenessTier::WaitingExternal);
        assert!(matches!(
            c.wait_reason,
            Some(ExternalWaitReason::ExternalDaemonIpc { .. })
        ));
    }
}

#[test]
fn fp_row04_cargo_file_lock_live_external_and_opaque_pid0_f1_h3_vs_in_tree_self_lock() {
    // (a) Live external holder -> WaitingExternal
    let mut clf_live = LivenessClassifier::new(fast_liveness_config());
    let root = id(400, 1);
    for tick in 0..6u64 {
        let mut cargo = node(
            root,
            1,
            400,
            "cargo",
            "cargo build",
            true,
            100,
            0,
            vec![thread(
                400,
                ThreadRunState::Sleeping,
                "flock_lock_inode_wait",
            )],
        );
        cargo.file_locks = Sampled::Available(vec![FileLockWait {
            path: Some("/target/.cargo-lock".to_owned()),
            inode: 7777,
            holder_pid: Some(9999),
            holder_state: LockHolderState::ExternalActive,
        }]);
        let c = expect_classified(clf_live.classify(&sample(tick * 5_000, root, vec![cargo])));
        assert_eq!(c.tier, LivenessTier::WaitingExternal);
    }

    // (b) F1-H3: Opaque cross-UID / EACCES / PID 0 external lock -> WaitingExternal(OpaqueExternalLock)
    let mut clf_opaque = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..6u64 {
        let mut cargo = node(
            root,
            1,
            400,
            "cargo",
            "cargo build",
            true,
            100,
            0,
            vec![thread(
                400,
                ThreadRunState::Sleeping,
                "flock_lock_inode_wait",
            )],
        );
        cargo.file_locks = Sampled::Available(vec![FileLockWait {
            path: Some("/shared/.cargo-lock".to_owned()),
            inode: 8888,
            holder_pid: None, // PID 0 / hidepid / cross-UID
            holder_state: LockHolderState::ExternalOpaque,
        }]);
        let c = expect_classified(clf_opaque.classify(&sample(tick * 5_000, root, vec![cargo])));
        assert_eq!(c.tier, LivenessTier::WaitingExternal);
        assert!(matches!(
            c.wait_reason,
            Some(ExternalWaitReason::OpaqueExternalLock { .. })
        ));
    }

    // (c) Self-lock inside T_k (`LockHolderState::InTree`) is NOT exempted -> ConfirmedWedged!
    let mut clf_self = LivenessClassifier::new(fast_liveness_config());
    let mut last_tier = LivenessTier::Active;
    for tick in 0..6u64 {
        let mut cargo = node(
            root,
            1,
            400,
            "cargo",
            "cargo self-lock",
            true,
            100,
            0,
            vec![thread(
                400,
                ThreadRunState::Sleeping,
                "flock_lock_inode_wait",
            )],
        );
        cargo.file_locks = Sampled::Available(vec![FileLockWait {
            path: Some("/work/.lock".to_owned()),
            inode: 9999,
            holder_pid: Some(400),
            holder_state: LockHolderState::InTree,
        }]);
        let c = expect_classified(clf_self.classify(&sample(tick * 5_000, root, vec![cargo])));
        last_tier = c.tier;
    }
    assert_eq!(last_tier, LivenessTier::ConfirmedWedged);
}

#[test]
fn fp_row05_tar_zstd_silent_disk_io_pipeline_is_active_never_killed() {
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(500, 1);
    let tar = id(501, 2);
    let zstd = id(502, 3);
    for tick in 0..6u64 {
        let sh = node(
            root,
            1,
            500,
            "bash",
            "tar cf - big/ | zstd -19 -o out.tar.zst",
            false,
            100,
            0,
            vec![thread(500, ThreadRunState::Sleeping, "do_wait")],
        );
        let n_tar = node(
            tar,
            500,
            500,
            "tar",
            "tar cf - big/",
            true,
            500,                    // low CPU
            tick * 8 * 1024 * 1024, // 8 MiB/tick physical disk read!
            vec![thread(501, ThreadRunState::Sleeping, "pipe_write")],
        );
        let n_zstd = node(
            zstd,
            500,
            500,
            "zstd",
            "zstd -19",
            true,
            500,
            0,
            vec![thread(502, ThreadRunState::Sleeping, "pipe_read")],
        );
        let c =
            expect_classified(clf.classify(&sample(tick * 5_000, root, vec![sh, n_tar, n_zstd])));
        assert!(matches!(
            c.tier,
            LivenessTier::Active | LivenessTier::SlowActive
        ));
    }
}

#[test]
fn fp_row06_sleep_300_timer_sleep_is_soft_nudge_not_futex_deadlock() {
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(600, 1);
    let sleep_id = id(601, 2);
    for tick in 0..8u64 {
        let sh = node(
            root,
            1,
            600,
            "bash",
            "sleep 300",
            false,
            100,
            0,
            vec![thread(600, ThreadRunState::Sleeping, "do_wait")],
        );
        let sl = node(
            sleep_id,
            600,
            600,
            "sleep",
            "sleep 300",
            true,
            100,
            0,
            vec![thread(601, ThreadRunState::Sleeping, "hrtimer_nanosleep")],
        );
        let c = expect_classified(clf.classify(&sample(tick * 5_000, root, vec![sh, sl])));
        assert_ne!(c.tier, LivenessTier::ConfirmedWedged);
        if tick >= 1 {
            assert_eq!(c.tier, LivenessTier::SuspectedQuiescent);
            assert_eq!(c.stuck_cause, Some(SubprocessStuckCause::TimerSleep));
        }
    }
}

#[test]
fn fp_row07_nextest_slow_integration_test_cross_pgid_with_cutime_child_churn_is_active() {
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(700, 1);
    let test_leaf = id(701, 2);
    for tick in 0..6u64 {
        let parent = node(
            root,
            1,
            700,
            "cargo-nextest",
            "cargo-nextest run",
            false,
            100,
            0,
            vec![thread(700, ThreadRunState::Sleeping, "ep_poll")],
        );
        // Short-lived `cc`/`git` children spawned & reaped between samples show up in `cutime`!
        let mut child = node(
            test_leaf,
            700,
            701, // separate setpgid!
            "integration_test",
            "integration_test --nocapture",
            true,
            100,
            0,
            vec![thread(701, ThreadRunState::Sleeping, "do_wait")],
        );
        child.child_cpu_user_us = Sampled::Available(tick * 250_000);
        let c = expect_classified(clf.classify(&sample(tick * 5_000, root, vec![parent, child])));
        assert!(matches!(
            c.tier,
            LivenessTier::Active | LivenessTier::SlowActive
        ));
    }
}

#[test]
fn fp_row09_foreground_stdin_starvation_vs_docker_run_i_f1_c6_and_macos_zero_pipe_guard() {
    // (a) F1-C6: `docker run -i make` — Thread A parked on stdin, Thread B on docker.sock -> WaitingExternal!
    let mut clf_docker = LivenessClassifier::new(fast_liveness_config());
    let root = id(900, 1);
    let daemon_pipe = PipeEndpoint::linux_inode(55_555);
    for tick in 0..6u64 {
        let mut docker = node(
            root,
            1,
            900,
            "docker",
            "docker run -i builder make",
            true,
            100,
            0,
            vec![
                ThreadSample {
                    tid: 900,
                    state: ThreadRunState::Sleeping,
                    wchan: Sampled::Available("pipe_read".to_owned()),
                    blocked_on_stdin_pipe: Some(daemon_pipe),
                    blocked_on_socket_wait: false,
                },
                ThreadSample {
                    tid: 901,
                    state: ThreadRunState::Sleeping,
                    wchan: Sampled::Available("ep_poll".to_owned()),
                    blocked_on_stdin_pipe: None,
                    blocked_on_socket_wait: true,
                },
            ],
        );
        docker.external_unix_ipc = Sampled::Available(vec![ExternalUnixIpc {
            socket_path: "/var/run/docker.sock".to_owned(),
            peer_pid: Some(12),
            peer_outside_tree: true,
        }]);
        let mut s = sample(tick * 2_000, root, vec![docker]);
        s.foreground_non_interactive = true;
        s.daemon_stdin_pipe = Some(daemon_pipe);
        let c = expect_classified(clf_docker.classify(&s));
        assert_eq!(
            c.tier,
            LivenessTier::WaitingExternal,
            "F1-C6: docker run -i MUST hit Rule 3 WaitingExternal, never Rule 4 StdinPipeStarvation!"
        );
    }

    // (b) True foreground `read -r line` with ALL non-idle leaf threads blocked on exact daemon stdin pipe -> ConfirmedWedged(StdinBlocked)!
    let mut clf_read = LivenessClassifier::new(fast_liveness_config());
    let mac_daemon = PipeEndpoint::macos_handles(1001, 2002);
    let mac_child = PipeEndpoint::macos_handles(2002, 1001);
    let mut final_cls = None;
    for tick in 0..3u64 {
        let reader = node(
            root,
            1,
            900,
            "bash",
            "read -r answer",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 900,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("pipe_read".to_owned()),
                blocked_on_stdin_pipe: Some(mac_child),
                blocked_on_socket_wait: false,
            }],
        );
        let mut s = sample(tick * 1_000, root, vec![reader]);
        s.foreground_non_interactive = true;
        s.daemon_stdin_pipe = Some(mac_daemon);
        final_cls = Some(expect_classified(clf_read.classify(&s)));
    }
    let final_cls = final_cls.unwrap();
    assert_eq!(final_cls.tier, LivenessTier::ConfirmedWedged);
    assert_eq!(final_cls.winning_rule, 4);
    assert_eq!(
        final_cls.stuck_cause,
        Some(SubprocessStuckCause::StdinBlocked)
    );

    // (c) F1-C6 macOS `0 == 0` guard: zero pipe IDs MUST NEVER trigger Rule 4!
    let mut clf_zero = LivenessClassifier::new(fast_liveness_config());
    let zero_pipe = PipeEndpoint::linux_inode(0);
    for tick in 0..3u64 {
        let reader = node(
            root,
            1,
            900,
            "grep",
            "slow_cmd | grep foo",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 900,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("pipe_read".to_owned()),
                blocked_on_stdin_pipe: Some(zero_pipe),
                blocked_on_socket_wait: false,
            }],
        );
        let mut s = sample(tick * 1_000, root, vec![reader]);
        s.foreground_non_interactive = true;
        s.daemon_stdin_pipe = Some(zero_pipe);
        let c = expect_classified(clf_zero.classify(&s));
        assert_ne!(
            c.winning_rule, 4,
            "F1-C6: 0 == 0 pipe IDs must NEVER match!"
        );
    }
}

#[test]
fn fp_row10_memory_starved_psi_and_d_state_plus_f1_m2_host_wide_corroboration() {
    let root = id(1000, 1);

    // (a) Cgroup-local high memory PSI -> ResourceStarved (never killed!)
    let mut clf_cg = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..6u64 {
        let ld = node(
            root,
            1,
            1000,
            "ld.lld",
            "ld.lld ...",
            true,
            100,
            0,
            vec![thread(1000, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        let mut s = sample(tick * 5_000, root, vec![ld]);
        s.pressure = PressureSample {
            scope: PressureScope::CgroupLocal,
            psi_mem_some_avg10_x100: Sampled::Available(8_200),
            ..PressureSample::default()
        };
        let c = expect_classified(clf_cg.classify(&s));
        assert_eq!(c.tier, LivenessTier::ResourceStarved);
        assert_eq!(c.winning_rule, 2);
    }

    // (b) F1-M2: Host-wide high PSI WITHOUT local corroboration (Δmajflt=0, Δswap=0, no STAT D)
    // MUST NOT disarm the watchdog on a truly deadlocked futex process!
    let mut clf_host_uncorroborated = LivenessClassifier::new(fast_liveness_config());
    let mut last_tier = LivenessTier::Active;
    for tick in 0..6u64 {
        let dead = node(
            root,
            1,
            1000,
            "deadlocked_test",
            "deadlocked_test",
            true,
            100,
            0,
            vec![thread(1000, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        let mut s = sample(tick * 5_000, root, vec![dead]);
        s.pressure = PressureSample {
            scope: PressureScope::HostWide,
            psi_mem_some_avg10_x100: Sampled::Available(8_500),
            macos_vm_pressure_level: Sampled::Available(4),
            ..PressureSample::default()
        };
        let c = expect_classified(clf_host_uncorroborated.classify(&s));
        last_tier = c.tier;
    }
    assert_eq!(
        last_tier,
        LivenessTier::ConfirmedWedged,
        "F1-M2: unrelated host-wide pressure without local corroboration must NOT disarm watchdog!"
    );

    // (c) F1-M2: Host-wide high PSI WITH local corroboration (`Δmajflt` or `STAT D`) -> ResourceStarved!
    let mut clf_host_corr = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..6u64 {
        let mut thrashing = node(
            root,
            1,
            1000,
            "ld.lld",
            "ld.lld",
            true,
            100,
            0,
            vec![thread(
                1000,
                ThreadRunState::UninterruptibleD,
                "folio_wait_bit_common",
            )],
        );
        thrashing.majflt = Sampled::Available(tick * 25);
        let mut s = sample(tick * 5_000, root, vec![thrashing]);
        s.pressure = PressureSample {
            scope: PressureScope::HostWide,
            psi_mem_some_avg10_x100: Sampled::Available(8_500),
            ..PressureSample::default()
        };
        let c = expect_classified(clf_host_corr.classify(&s));
        assert_eq!(c.tier, LivenessTier::ResourceStarved);
    }
}

#[test]
fn fp_row11_attached_debugger_vs_orphaned_sigstop_and_f1_h6_sigcont() {
    let root = id(1100, 1);

    // (a) Attached debugger (`TracerPid != 0`) -> Rule 0 WaitingExternal!
    let mut clf_dbg = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..6u64 {
        let mut traced = node(
            root,
            1,
            1100,
            "test_bin",
            "test_bin",
            true,
            100,
            0,
            vec![thread(1100, ThreadRunState::StoppedT, "do_signal_stop")],
        );
        traced.tracer_pid = Sampled::Available(4242);
        let c = expect_classified(clf_dbg.classify(&sample(tick * 5_000, root, vec![traced])));
        assert_eq!(c.tier, LivenessTier::WaitingExternal);
        assert_eq!(c.winning_rule, 0);
    }

    // (b) Orphaned SIGSTOP (`TracerPid == 0`) -> ConfirmedWedged(StoppedProcess) + SIGCONT with SIGTERM (F1-H6)!
    let mut cfg = SubprocessWatchdogConfig {
        watchdog_mode: WatchdogMode::Enforce,
        soft_warn_to_sigterm_ms: 5_000,
        liveness: fast_liveness_config(),
        ..SubprocessWatchdogConfig::default()
    };
    cfg.liveness.confirm_windows = 2;
    cfg.liveness.confirm_duration_ms = 10_000;
    let sid = SessionId::from("sess-sigstop");
    let mut fsm = SubprocessWatchdogFsm::new(sid.clone(), 0, cfg);
    let mut saw_sigterm_with_sigcont = false;
    for tick in 0..6u64 {
        let ts = tick * 5_000;
        let stopped = node(
            root,
            1,
            1100,
            "frozen_bin",
            "frozen_bin",
            true,
            100,
            0,
            vec![thread(1100, ThreadRunState::StoppedT, "do_signal_stop")],
        );
        let actions = fsm.on_sample(&sample(ts, root, vec![stopped]));
        for a in actions {
            match a {
                WatchdogAction::CaptureForensics { fault_class, .. } => {
                    fsm.on_forensics_captured(ForensicBundle {
                        bundle_id: "for-stop".to_owned(),
                        session_id: sid.clone(),
                        captured_at_ms: ts,
                        status: ForensicCaptureStatus::Committed,
                        fault_class,
                        bundle_path: Some("/sim/for-stop.json".to_owned()),
                        bundle_sha256: Some("abc".to_owned()),
                        summary: "stopped".to_owned(),
                        process_tree: Vec::new(),
                        deduplicated_tail: String::new(),
                        lock_holder_summary: None,
                        pressure_summary: None,
                        platform_tracking_mode: None,
                        extra_notes: BTreeMap::new(),
                    });
                }
                WatchdogAction::SendSigTerm { send_sigcont, .. } => {
                    saw_sigterm_with_sigcont = send_sigcont;
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_sigterm_with_sigcont,
        "F1-H6: STAT T tree MUST send SIGCONT alongside SIGTERM!"
    );
}

#[test]
fn fp_row12_pid_reuse_aborts_and_opaque_per_leaf_f1_h3_and_macos_partial_cap_f1_h4() {
    // (a) PID reuse immediately aborts confirmation!
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let orig_root = id(1200, 100);
    let reused_root = id(1200, 999); // Same PID, different kernel start_token!
    let n1 = node(
        orig_root,
        1,
        1200,
        "hung",
        "hung",
        true,
        100,
        0,
        vec![thread(1200, ThreadRunState::Sleeping, "futex_do_wait")],
    );
    let _ = clf.classify(&sample(0, orig_root, vec![n1.clone()]));
    let _ = clf.classify(&sample(5_000, orig_root, vec![n1]));
    let n_reused = node(
        reused_root,
        1,
        1200,
        "unrelated_daemon",
        "unrelated_daemon",
        true,
        100,
        0,
        vec![thread(1200, ThreadRunState::Sleeping, "futex_do_wait")],
    );
    assert_eq!(
        clf.classify(&sample(10_000, reused_root, vec![n_reused])),
        LivenessVerdict::PidReused {
            expected: orig_root,
            observed: reused_root,
        }
    );

    // (b) Opaque candidate leaf (`EACCES`) hard-caps at SuspectedQuiescent(Low), never ConfirmedWedged!
    let mut clf_op = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..8u64 {
        let mut setuid_leaf = node(
            orig_root,
            1,
            1200,
            "sudo_helper",
            "sudo_helper",
            true,
            0,
            0,
            vec![thread(1200, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        setuid_leaf.disk_read_bytes = Sampled::Unavailable(UnavailableReason::Eacces);
        let c =
            expect_classified(clf_op.classify(&sample(tick * 5_000, orig_root, vec![setuid_leaf])));
        assert_ne!(c.tier, LivenessTier::ConfirmedWedged);
        if tick >= 1 {
            assert_eq!(c.tier, LivenessTier::SuspectedQuiescent);
            assert_eq!(c.confidence, LivenessConfidence::Low);
        }
    }

    // (c) F1-H3: Opaque NON-leaf parent (`ssh-agent` / `bwrap` `EACCES`) does NOT blind a
    // fully readable deadlocked leaf!
    let mut clf_scoped = LivenessClassifier::new(fast_liveness_config());
    let leaf = id(1201, 101);
    let mut last_tier = LivenessTier::Active;
    for tick in 0..6u64 {
        let mut opaque_parent = node(
            orig_root,
            1,
            1200,
            "bwrap",
            "bwrap",
            false,
            0,
            0,
            vec![thread(1200, ThreadRunState::Sleeping, "do_wait")],
        );
        opaque_parent.disk_read_bytes = Sampled::Unavailable(UnavailableReason::Eacces);
        let readable_leaf = node(
            leaf,
            1200,
            1200,
            "deadlocked_test",
            "deadlocked_test",
            true,
            100,
            0,
            vec![thread(1201, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        let c = expect_classified(clf_scoped.classify(&sample(
            tick * 5_000,
            orig_root,
            vec![opaque_parent, readable_leaf],
        )));
        last_tier = c.tier;
    }
    assert_eq!(last_tier, LivenessTier::ConfirmedWedged);

    // (d) F1-H4: macOS `SignalCompleteness::Partial` hard-caps at SuspectedQuiescent (no heuristic auto-kill)!
    let mut clf_mac = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..20u64 {
        let leaf_mac = node(
            orig_root,
            1,
            1200,
            "mystery_bin",
            "mystery_bin",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 1200,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Unavailable(UnavailableReason::UnsupportedOs),
                blocked_on_stdin_pipe: None,
                blocked_on_socket_wait: false,
            }],
        );
        let mut s = sample(tick * 5_000, orig_root, vec![leaf_mac]);
        s.completeness = SignalCompleteness::Partial;
        let c = expect_classified(clf_mac.classify(&s));
        assert_ne!(
            c.tier,
            LivenessTier::ConfirmedWedged,
            "F1-H4: macOS Partial completeness must NEVER heuristically auto-confirm!"
        );
    }
}

#[test]
fn rule0_explicit_wait_hints_and_grace_snooze_never_escalate() {
    let root = id(1300, 1);
    for hint in [
        ExplicitWaitHint::SwarmYieldWait,
        ExplicitWaitHint::InboxCardBlocked,
        ExplicitWaitHint::GraceSnoozeActive,
    ] {
        let mut clf = LivenessClassifier::new(fast_liveness_config());
        for tick in 0..6u64 {
            let n = node(
                root,
                1,
                1300,
                "agent",
                "agent",
                true,
                100,
                0,
                vec![thread(1300, ThreadRunState::Sleeping, "futex_do_wait")],
            );
            let mut s = sample(tick * 5_000, root, vec![n]);
            s.explicit_wait_hint = Some(hint);
            let c = expect_classified(clf.classify(&s));
            assert_eq!(c.tier, LivenessTier::WaitingExternal);
            assert_eq!(c.winning_rule, 0);
        }
    }
}

// =========================================================================
// F1-H5: Internal Loopback Socket Deadlock & 100% CPU Spinlock Ceiling
// =========================================================================

#[test]
fn f1_h5_internal_loopback_socket_deadlock_and_idle_remote_socket_in_futex_caught() {
    // (a) Internal loopback socket pair where BOTH endpoints belong to T_k -> NOT exempted!
    let mut clf_lb = LivenessClassifier::new(fast_liveness_config());
    let root = id(1400, 1);
    let client = id(1401, 2);
    let server = id(1402, 3);
    let mut last_tier = LivenessTier::Active;
    for tick in 0..6u64 {
        let sh = node(
            root,
            1,
            1400,
            "bash",
            "test",
            false,
            100,
            0,
            vec![thread(1400, ThreadRunState::Sleeping, "do_wait")],
        );
        let mut c_node = node(
            client,
            1400,
            1400,
            "mesh_test",
            "mesh_test client",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 1401,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("ep_poll".to_owned()),
                blocked_on_stdin_pipe: None,
                blocked_on_socket_wait: true,
            }],
        );
        c_node.sockets = Sampled::Available(vec![SocketEndpoint {
            local_addr: "127.0.0.1".to_owned(),
            local_port: 40001,
            remote_addr: "127.0.0.1".to_owned(),
            remote_port: 40002,
            is_loopback: true,
            is_established_or_syn: true,
            tx_queue_bytes: 0,
            rx_queue_bytes: 0,
        }]);
        let mut s_node = node(
            server,
            1400,
            1400,
            "mesh_test",
            "mesh_test server",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 1402,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("ep_poll".to_owned()),
                blocked_on_stdin_pipe: None,
                blocked_on_socket_wait: true,
            }],
        );
        s_node.sockets = Sampled::Available(vec![SocketEndpoint {
            local_addr: "127.0.0.1".to_owned(),
            local_port: 40002,
            remote_addr: "127.0.0.1".to_owned(),
            remote_port: 40001,
            is_loopback: true,
            is_established_or_syn: true,
            tx_queue_bytes: 0,
            rx_queue_bytes: 0,
        }]);
        let c = expect_classified(clf_lb.classify(&sample(
            tick * 5_000,
            root,
            vec![sh, c_node, s_node],
        )));
        last_tier = c.tier;
    }
    assert_eq!(
        last_tier,
        LivenessTier::ConfirmedWedged,
        "F1-H5: in-tree loopback socket deadlock must NOT be exempted by Rule 3!"
    );

    // (b) Leaf deadlocked in `futex_do_wait` holding an IDLE remote socket (no thread blocked on socket!) -> ConfirmedWedged!
    let mut clf_idle = LivenessClassifier::new(fast_liveness_config());
    let mut last_idle_tier = LivenessTier::Active;
    for tick in 0..6u64 {
        let mut n = node(
            root,
            1,
            1400,
            "test_bin",
            "test_bin",
            true,
            100,
            0,
            vec![thread(1400, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        n.sockets = Sampled::Available(vec![SocketEndpoint {
            local_addr: "10.0.0.2".to_owned(),
            local_port: 50000,
            remote_addr: "93.184.216.34".to_owned(),
            remote_port: 443,
            is_loopback: false,
            is_established_or_syn: true,
            tx_queue_bytes: 0,
            rx_queue_bytes: 0,
        }]);
        let c = expect_classified(clf_idle.classify(&sample(tick * 5_000, root, vec![n])));
        last_idle_tier = c.tier;
    }
    assert_eq!(last_idle_tier, LivenessTier::ConfirmedWedged);
}

#[test]
fn f1_h5_cpu_infinite_spinlock_caught_by_snoozeable_max_wall_ms_ceiling() {
    let mut cfg = fast_liveness_config();
    cfg.max_wall_ms = Some(30_000);
    let mut clf = LivenessClassifier::new(cfg);
    let root = id(1500, 1);

    // Burning 100% CPU from t=0..25s -> Active/SlowActive.
    for tick in 0..6u64 {
        let ts = tick * 5_000;
        let spin = node(
            root,
            1,
            1500,
            "spinlock",
            "spinlock",
            true,
            tick * 5_000_000,
            0,
            vec![thread(1500, ThreadRunState::Running, "0")],
        );
        let c = expect_classified(clf.classify(&sample(ts, root, vec![spin])));
        assert!(matches!(
            c.tier,
            LivenessTier::Active | LivenessTier::SlowActive
        ));
    }

    // At t=30s WITH active GraceSnooze -> deferred cleanly (Rule 0 wins!).
    let spin_snoozed = node(
        root,
        1,
        1500,
        "spinlock",
        "spinlock",
        true,
        30_000_000,
        0,
        vec![thread(1500, ThreadRunState::Running, "0")],
    );
    let mut s_snooze = sample(30_000, root, vec![spin_snoozed]);
    s_snooze.grace_snooze = Some(GraceSnooze {
        snooze_until_ms: Some(45_000),
        until_tool_exit: false,
        reason: Some("legit long compute".to_owned()),
    });
    let c_snoozed = expect_classified(clf.classify(&s_snooze));
    assert_eq!(c_snoozed.tier, LivenessTier::WaitingExternal);

    // At t=45s after snooze expires -> caught by max_wall_ms ceiling!
    let spin_expired = node(
        root,
        1,
        1500,
        "spinlock",
        "spinlock",
        true,
        45_000_000,
        0,
        vec![thread(1500, ThreadRunState::Running, "0")],
    );
    let c_caught = expect_classified(clf.classify(&sample(45_000, root, vec![spin_expired])));
    assert_eq!(c_caught.tier, LivenessTier::ConfirmedWedged);
    assert_eq!(
        c_caught.stuck_cause,
        Some(SubprocessStuckCause::WallClockCeiling)
    );
}

// =========================================================================
// Foreground -> Background Promotion Preserving Quiescence History
// =========================================================================

#[test]
fn watchdog_foreground_to_background_promotion_preserves_quiescence_history() {
    let mut cfg = SubprocessWatchdogConfig {
        watchdog_mode: WatchdogMode::Observe,
        max_foreground_wait_ms: 120_000,
        liveness: fast_liveness_config(),
        ..SubprocessWatchdogConfig::default()
    };
    cfg.liveness.confirm_windows = 4;
    cfg.liveness.confirm_duration_ms = 20_000;

    let sid = SessionId::from("sess-bg-handoff");
    let root = id(1600, 1);
    let mut fsm = SubprocessWatchdogFsm::new(sid, 0, cfg);
    assert_eq!(fsm.clamp_foreground_wait_ms(Some(999_999)), 120_000);

    let hung = || {
        node(
            root,
            1,
            1600,
            "hung_test",
            "hung_test",
            true,
            100,
            0,
            vec![thread(1600, ThreadRunState::Sleeping, "futex_do_wait")],
        )
    };

    // Foreground: baseline + 2 quiescent windows -> SuspectedQuiescent.
    let _ = fsm.on_sample(&sample(0, root, vec![hung()]));
    let _ = fsm.on_sample(&sample(5_000, root, vec![hung()]));
    let _ = fsm.on_sample(&sample(10_000, root, vec![hung()]));
    assert!(matches!(
        fsm.state(),
        WatchdogState::SuspectedQuiescent {
            consecutive_windows: 2,
            ..
        }
    ));

    // Promote to background task: quiescence history MUST NOT reset!
    fsm.promote_to_background(TaskId::from("task-869f97badb136ca2"));
    assert!(fsm.is_background());
    assert_eq!(fsm.classifier().quiescent_windows(), 2);

    // Next 2 windows reach confirm_windows=4 seamlessly!
    let _ = fsm.on_sample(&sample(15_000, root, vec![hung()]));
    let actions = fsm.on_sample(&sample(20_000, root, vec![hung()]));
    assert!(matches!(fsm.state(), WatchdogState::SoftWarned { .. }));
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, WatchdogAction::CaptureForensics { .. }))
    );
    // Observe mode MUST NOT emit SIGTERM!
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, WatchdogAction::SendSigTerm { .. }))
    );
}

// =========================================================================
// 8-Stage Playbook Invariants (INV-S1..INV-S6) + F1-C5 + F1-H6 + F2-C1
// =========================================================================

fn base_health(tier: LivenessTier, fault: Option<FaultClass>) -> AgentHealthSnapshot {
    AgentHealthSnapshot {
        session_id: SessionId::from("sess-playbook"),
        tier,
        confidence: LivenessConfidence::High,
        completeness: SignalCompleteness::Full,
        updated_at_ms: 10_000,
        elapsed_ms: 60_000,
        quiescent_ms: 25_000,
        active_proc: Some("cargo-nextest".to_owned()),
        active_pid: Some(786906),
        wchan: Some("futex_do_wait".to_owned()),
        cpu_pct_x10: None,
        disk_io_bps: None,
        psi_summary: None,
        wait_or_block_reason: None,
        fault_class: fault,
        grace_snooze: None,
        latest_forensic_id: None,
        recovery_stage: None,
        is_blocked_human_or_cap: false,
        is_idle_or_stopped: false,
        is_faulted: false,
        salvaged: false,
        tool_or_phase: Some("bash".to_owned()),
    }
}

#[test]
fn playbook_inv_s1_to_s6_including_f1_c5_enospc_f1_h6_unkillable_d_state_and_f2_c1_op_id() {
    let sid = SessionId::from("sess-playbook");

    // (1) INV-S3: SlowActive & Blocked(Human) exit immediately at Stage 2 with 0 nudge, 0 kill.
    let mut eng_immune = StuckRecoveryEngine::new(
        "peer-alpha",
        sid.clone(),
        "rec-immune",
        StuckRecoveryConfig::default(),
    );
    let slow = base_health(LivenessTier::SlowActive, None);
    let ev = eng_immune.observe_and_classify(&slow, 10_000);
    assert_eq!(eng_immune.stage(), StuckRecoveryStage::Resolved);
    assert!(matches!(
        ev,
        DaemonEvent::StuckRecoveryStageChanged {
            stage: StuckRecoveryStage::Resolved,
            ..
        }
    ));
    assert_eq!(
        eng_immune
            .enter_stage4_soft_nudge(&slow, 10_000)
            .unwrap_err(),
        PlaybookGuardViolation::HealthyOrHumanBlockedImmune
    );

    // (2) INV-S1: Observe mode & missing forensics both block Stage 5 fail-closed!
    let wedged = base_health(
        LivenessTier::ConfirmedWedged,
        Some(FaultClass::ToolSubprocessWedged),
    );
    let mut eng_obs = StuckRecoveryEngine::new(
        "peer-alpha",
        sid.clone(),
        "rec-obs",
        StuckRecoveryConfig::default(), // Observe by default!
    );
    assert_eq!(
        eng_obs
            .enter_stage5_interrupt(&wedged, 10_000, false)
            .unwrap_err(),
        PlaybookGuardViolation::ObserveModeBlocksInterrupt
    );

    let enforce_cfg = StuckRecoveryConfig {
        watchdog_mode: WatchdogMode::Enforce,
        max_contextual_retries: 2,
        stage4_nudge_grace_ms: 5_000,
        allow_degraded_forensics_kill: true,
    };
    let mut eng = StuckRecoveryEngine::new("peer-alpha", sid.clone(), "rec-1", enforce_cfg.clone());
    eng.set_worktree_dirty(true);
    assert_eq!(
        eng.enter_stage5_interrupt(&wedged, 10_000, false)
            .unwrap_err(),
        PlaybookGuardViolation::ForensicsMissing
    );

    // (3) INV-S4: Active GraceSnooze blocks Stage 4 & Stage 5, then expires cleanly on tool exit.
    eng.set_grace_snooze(Some(GraceSnooze {
        snooze_until_ms: None,
        until_tool_exit: true,
        reason: Some("known slow build".to_owned()),
    }));
    assert_eq!(
        eng.enter_stage4_soft_nudge(&wedged, 10_000).unwrap_err(),
        PlaybookGuardViolation::GraceSnoozeActive
    );
    assert_eq!(
        eng.enter_stage5_interrupt(&wedged, 10_000, false)
            .unwrap_err(),
        PlaybookGuardViolation::GraceSnoozeActive
    );
    eng.clear_grace_snooze_on_tool_exit();

    // (4) F1-C5: ENOSPC ForensicCaptureStatus::Degraded STILL permits Stage 5 kill so a
    // disk-filling process can be killed!
    let degraded_bundle = ForensicBundle {
        bundle_id: "for-enospc".to_owned(),
        session_id: sid.clone(),
        captured_at_ms: 10_000,
        status: ForensicCaptureStatus::Degraded {
            reason: "ENOSPC: disk full".to_owned(),
        },
        fault_class: FaultClass::ToolSubprocessWedged,
        bundle_path: None,
        bundle_sha256: None,
        summary: "in-memory summary: PID 786906 filling disk".to_owned(),
        process_tree: Vec::new(),
        deduplicated_tail: String::new(),
        lock_holder_summary: None,
        pressure_summary: None,
        platform_tracking_mode: None,
        extra_notes: BTreeMap::new(),
    };
    let cap_evs = eng.record_forensic_capture(degraded_bundle);
    assert_eq!(cap_evs.len(), 2);
    assert!(eng.enter_stage5_interrupt(&wedged, 12_000, false).is_ok());

    // (5) INV-S2 ([D35]/PR-09): Dirty worktree removal blocked until Stage 6 salvage!
    assert_eq!(
        eng.check_worktree_removal_allowed(false).unwrap_err(),
        PlaybookGuardViolation::DirtyWorktreeUnsalvaged
    );
    let _ = eng.record_stage6_salvage(SalvageReport {
        patch_path: Some("/salvage/changes.patch".to_owned()),
        preserved_files: vec!["src/lib.rs".to_owned()],
        notes: "salvaged dirty worktree [D35]".to_owned(),
    });
    assert!(eng.check_worktree_removal_allowed(false).is_ok());

    // (6) F1-H6: ToolUnkillableDState is strictly non-retryable -> skips Stage 7 to Stage 8!
    let d_decision = eng.plan_contextual_retry(FaultClass::ToolUnkillableDState);
    assert!(matches!(d_decision, RetryDecision::EscalateToStage8 { .. }));
    assert_eq!(eng.stage(), StuckRecoveryStage::BubbleEscalate);
    assert_eq!(eng.retry_count(), 0);

    // Retryable fault uses bounded Stage 7 retries then escalates to Stage 8 on exhaustion.
    let mut eng_retry =
        StuckRecoveryEngine::new("peer-alpha", sid.clone(), "rec-2", enforce_cfg.clone());
    assert!(matches!(
        eng_retry.plan_contextual_retry(FaultClass::ToolSubprocessWedged),
        RetryDecision::ContextualRetry { attempt: 1, .. }
    ));
    assert!(matches!(
        eng_retry.plan_contextual_retry(FaultClass::ToolSubprocessWedged),
        RetryDecision::ContextualRetry { attempt: 2, .. }
    ));
    assert!(matches!(
        eng_retry.plan_contextual_retry(FaultClass::ToolSubprocessWedged),
        RetryDecision::EscalateToStage8 { .. }
    ));

    // (7) F2-C1: Two peers recording the same logical recovery stage emit DISTINCT per-author
    // `op_id = "{peer}:{seq}"` values and IDENTICAL typed payload `dedup_key`s!
    let mut peer_a =
        StuckRecoveryEngine::new("peer-a", sid.clone(), "rec-shared", enforce_cfg.clone());
    let mut peer_b = StuckRecoveryEngine::new("peer-b", sid, "rec-shared", enforce_cfg);
    let ev_a = peer_a.observe_and_classify(&wedged, 10_000);
    let ev_b = peer_b.observe_and_classify(&wedged, 10_000);
    let (
        DaemonEvent::StuckRecoveryStageChanged {
            op_id: op_a,
            dedup_key: key_a,
            ..
        },
        DaemonEvent::StuckRecoveryStageChanged {
            op_id: op_b,
            dedup_key: key_b,
            ..
        },
    ) = (ev_a, ev_b)
    else {
        panic!("expected StuckRecoveryStageChanged");
    };
    assert_eq!(op_a, "peer-a:1");
    assert_eq!(op_b, "peer-b:1");
    assert_ne!(op_a, op_b, "F2-C1: cross-peer op_id collision forbidden!");
    assert_eq!(
        key_a, key_b,
        "F2-C1: payload dedup_key folds deterministically!"
    );

    // (8) INV-S6: Mobile security classification fail-closed.
    assert!(!MobileInterventionKind::InspectForensics.requires_ed25519_signature());
    assert!(!MobileInterventionKind::SnoozeGrace.requires_ed25519_signature());
    assert!(MobileInterventionKind::Nudge.requires_ed25519_signature());
    assert!(MobileInterventionKind::Unstick.requires_ed25519_signature());
    assert!(MobileInterventionKind::KillAndSalvage.requires_ed25519_signature());
}

// =========================================================================
// All 9 Canonical Surface States of `project_agent_status_badge`
// =========================================================================

#[test]
fn project_agent_status_badge_covers_all_9_canonical_surface_states() {
    let now = 100_000;

    // 1. Working
    let mut s1 = base_health(LivenessTier::Active, None);
    s1.elapsed_ms = 18_000;
    s1.tool_or_phase = Some("streaming".to_owned());
    let b1 = project_agent_status_badge(&s1, now);
    assert_eq!(b1.tone, BadgeTone::Working);
    assert_eq!(b1.label, "Working (18s, streaming)");

    // 2. Slow-Active
    let mut s2 = base_health(LivenessTier::SlowActive, None);
    s2.elapsed_ms = 360_000;
    s2.active_proc = Some("rustc".to_owned());
    s2.cpu_pct_x10 = Some(3_800);
    let b2 = project_agent_status_badge(&s2, now);
    assert_eq!(b2.tone, BadgeTone::SlowActive);
    assert_eq!(b2.label, "Slow-Active (6m, rustc 380% CPU)");

    // 3. Starved
    let mut s3 = base_health(
        LivenessTier::ResourceStarved,
        Some(FaultClass::ToolResourceStarved),
    );
    s3.elapsed_ms = 180_000;
    s3.active_proc = Some("ld.lld".to_owned());
    s3.psi_summary = Some("mem PSI 82%".to_owned());
    let b3 = project_agent_status_badge(&s3, now);
    assert_eq!(b3.tone, BadgeTone::Starved);
    assert_eq!(b3.label, "Starved (3m, mem PSI 82% in ld.lld)");

    // 4. Waiting
    let mut s4 = base_health(LivenessTier::WaitingExternal, None);
    s4.wait_or_block_reason = Some("3/4 children".to_owned());
    let b4 = project_agent_status_badge(&s4, now);
    assert_eq!(b4.tone, BadgeTone::Waiting);
    assert_eq!(b4.label, "Waiting (3/4 children)");

    // 5. Blocked
    let mut s5 = base_health(LivenessTier::WaitingExternal, None);
    s5.is_blocked_human_or_cap = true;
    s5.wait_or_block_reason = Some("Inbox Card".to_owned());
    let b5 = project_agent_status_badge(&s5, now);
    assert_eq!(b5.tone, BadgeTone::Blocked);
    assert_eq!(b5.label, "Blocked (Inbox Card)");

    // 6. Grace+Nm
    let mut s6 = base_health(LivenessTier::SlowActive, None);
    s6.active_proc = Some("nix-build".to_owned());
    s6.grace_snooze = Some(GraceSnooze {
        snooze_until_ms: Some(now + 25 * 60_000),
        until_tool_exit: false,
        reason: None,
    });
    let b6 = project_agent_status_badge(&s6, now);
    assert_eq!(b6.tone, BadgeTone::GraceSnoozed);
    assert_eq!(b6.label, "Grace +25m (nix-build, snoozed)");

    // 7. Suspected
    let mut s7 = base_health(LivenessTier::SuspectedQuiescent, None);
    s7.quiescent_ms = 240_000;
    s7.wchan = Some("futex_do_wait".to_owned());
    s7.active_proc = Some("nextest".to_owned());
    let b7 = project_agent_status_badge(&s7, now);
    assert_eq!(b7.tone, BadgeTone::Suspected);
    assert_eq!(b7.label, "Suspected (4m, futex_do_wait in nextest)");

    // 8. Stuck
    let mut s8 = base_health(
        LivenessTier::ConfirmedWedged,
        Some(FaultClass::ToolSubprocessWedged),
    );
    s8.quiescent_ms = 840_000;
    s8.wchan = Some("futex_do_wait".to_owned());
    s8.active_proc = Some("cargo-nextest".to_owned());
    let b8 = project_agent_status_badge(&s8, now);
    assert_eq!(b8.tone, BadgeTone::Stuck);
    assert_eq!(b8.label, "Stuck (14m, futex_do_wait in cargo-nextest)");

    // 9. Idle / Stopped
    let mut s9 = base_health(LivenessTier::Active, None);
    s9.is_idle_or_stopped = true;
    s9.tool_or_phase = Some("Idle".to_owned());
    let b9 = project_agent_status_badge(&s9, now);
    assert_eq!(b9.tone, BadgeTone::IdleOrStopped);
    assert_eq!(b9.label, "Idle");
}

// =========================================================================
// PR-02: Wire Round-Trip of Additive DaemonEvents
// =========================================================================

#[test]
fn proto_pr02_additive_daemon_events_roundtrip_cleanly() {
    let sid = SessionId::from("sess-wire");
    let health = base_health(LivenessTier::SlowActive, None);
    let events = vec![
        DaemonEvent::AgentHealthUpdated {
            session_id: sid.clone(),
            swarm_id: None,
            member: Some("maker-1".to_owned()),
            health,
        },
        DaemonEvent::ForensicCaptured {
            session_id: sid.clone(),
            bundle_id: "for-1".to_owned(),
            status: ForensicCaptureStatus::Degraded {
                reason: "ENOSPC".to_owned(),
            },
            bundle_path: None,
            bundle_sha256: None,
            fault_class: FaultClass::ToolSubprocessWedged,
            summary: "summary".to_owned(),
        },
        DaemonEvent::StuckRecoveryStageChanged {
            session_id: sid.clone(),
            recovery_id: "rec-1".to_owned(),
            op_id: "peer-1:1".to_owned(),
            dedup_key: Some("stuck:sess-wire:rec-1:s3:forensics".to_owned()),
            stage: StuckRecoveryStage::ForensicCapture,
            outcome: "degraded".to_owned(),
        },
        DaemonEvent::SubprocessStuckDetected {
            session_id: sid.clone(),
            task_id: Some(TaskId::from("task-786906")),
            report: epsilon_proto::SubprocessStuckReport {
                cause: SubprocessStuckCause::NextestWrapperStall,
                quiescent_ms: 20_000,
                total_elapsed_ms: 30_000,
                primary_hung_pid: Some(786906),
                primary_hung_cmdline: Some("swarm_wait_ephemeral_integration".to_owned()),
                primary_wchan: Some("futex_do_wait".to_owned()),
                lock_holder_summary: None,
                escalation_reached: EscalationLevel::PipeLeakCheck,
                surviving_pids: Vec::new(),
                leaked_pipe_pids: Vec::new(),
                forensic_bundle_id: "for-1".to_owned(),
                forensic_bundle_path: Some("/sim/for-1.json".to_owned()),
                forensic_bundle_sha256: Some("abc".to_owned()),
                forensic_status: ForensicCaptureStatus::Committed,
                deduplicated_tail: "[folded 610 identical nextest SLOW warnings]".to_owned(),
                suggested_next_step: "inspect deadlock".to_owned(),
                worktree_preserved: true,
            },
        },
        DaemonEvent::TurnRetryScheduled {
            session_id: sid,
            fault_class: FaultClass::ProviderStreamStalled,
            attempt: 1,
            backoff_ms: 2_500,
            clear_partial_draft: true,
        },
    ];

    for ev in events {
        let json = serde_json::to_string(&ev).expect("serialize additive DaemonEvent");
        let decoded: DaemonEvent =
            serde_json::from_str(&json).expect("deserialize additive DaemonEvent");
        assert_eq!(decoded, ev);
    }
}

#[tokio::test]
async fn f1_c5_and_f1_h6_watchdog_kills_under_enospc_degraded_forensics_and_bails_on_d_state_survivor()
 {
    let clock = Arc::new(VirtualClock::new(10_000));
    let rng = Arc::new(SeededRng::new(0xF1C5));
    let inspector = FakeProcessInspector::new(clock.clone(), rng);
    inspector.inject_forensic_degraded(Some("ENOSPC".to_owned()));
    inspector.push_sigterm_outcome(SignalDeliveryOutcome {
        signaled_pids: vec![2000],
        skipped_reused_pids: Vec::new(),
        surviving_pids: vec![2000],
        d_state_survivor_pids: Vec::new(),
    });
    inspector.push_sigkill_outcome(SignalDeliveryOutcome {
        signaled_pids: vec![2000],
        skipped_reused_pids: Vec::new(),
        surviving_pids: vec![2000],
        d_state_survivor_pids: vec![2000],
    });
    inspector.push_pipe_leak_outcome(PipeLeakCheckOutcome {
        drained_cleanly: false,
        leaked_pipe_pids: vec![2000],
    });

    let sid = SessionId::from("sess-enospc-dstate");
    let root = id(2000, 1);
    let mut cfg = SubprocessWatchdogConfig {
        watchdog_mode: WatchdogMode::Enforce,
        soft_warn_to_sigterm_ms: 5_000,
        sigterm_grace_ms: 5_000,
        liveness: fast_liveness_config(),
        ..SubprocessWatchdogConfig::default()
    };
    cfg.liveness.confirm_windows = 2;
    cfg.liveness.confirm_duration_ms = 10_000;
    let mut fsm = SubprocessWatchdogFsm::new(sid.clone(), 10_000, cfg);

    for tick in 0..7u64 {
        let ts = 10_000 + tick * 5_000;
        clock.set(ts);
        let n = node(
            root,
            1,
            2000,
            "disk_filler",
            "disk_filler",
            true,
            100,
            0,
            vec![thread(2000, ThreadRunState::Sleeping, "futex_do_wait")],
        );
        for action in fsm.on_sample(&sample(ts, root, vec![n])) {
            match action {
                WatchdogAction::CaptureForensics {
                    fault_class,
                    deduplicated_tail,
                    ..
                } => {
                    let b = inspector
                        .capture_forensics(&sid, root, fault_class, &deduplicated_tail)
                        .await
                        .unwrap();
                    assert!(matches!(b.status, ForensicCaptureStatus::Degraded { .. }));
                    fsm.on_forensics_captured(b);
                }
                WatchdogAction::SendSigTerm {
                    targets,
                    send_sigcont,
                } => {
                    let out = inspector
                        .send_sigterm_tree(root, &targets, send_sigcont)
                        .await
                        .unwrap();
                    let _ = fsm.on_signal_outcome(EscalationLevel::SigTerm, &out, ts);
                }
                WatchdogAction::SendSigKill { targets } => {
                    let out = inspector.send_sigkill_tree(root, &targets).await.unwrap();
                    for na in fsm.on_signal_outcome(EscalationLevel::SigKill, &out, ts) {
                        if matches!(na, WatchdogAction::CheckPipeLeakAndAbortReaders) {
                            let pipe = inspector.check_pipe_leak(&sid, root).await.unwrap();
                            let _ = fsm.on_pipe_leak_checked(&pipe);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let WatchdogState::Terminated { report } = fsm.state() else {
        panic!("expected Terminated, got {:?}", fsm.state());
    };
    assert_eq!(report.cause, SubprocessStuckCause::UnkillableDState);
    assert!(!report.cause.to_fault_class().is_retryable());
    assert!(matches!(
        report.forensic_status,
        ForensicCaptureStatus::Degraded { .. }
    ));
    assert_eq!(report.surviving_pids, vec![2000]);
    assert_eq!(report.leaked_pipe_pids, vec![2000]);
}

// =========================================================================
// ADR 0015 Review MUST-FIX 1..4 Regression Proofs
// =========================================================================

#[test]
fn must_fix_1_unavailable_sockets_fail_closed_and_full_is_opaque_leaf_coverage() {
    let root = id(3100, 1);
    let daemon_pipe = PipeEndpoint::linux_inode(77_777);

    // (a) Unavailable(Truncated) sockets MUST NOT be coerced to "0 external sockets" in Rule 4!
    let mut clf_r4 = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..4u64 {
        let mut reader = node(
            root,
            1,
            3100,
            "cli",
            "cli",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 3100,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("pipe_read".to_owned()),
                blocked_on_stdin_pipe: Some(daemon_pipe),
                blocked_on_socket_wait: false,
            }],
        );
        reader.sockets = Sampled::Unavailable(UnavailableReason::Truncated);
        let mut s = sample(tick * 1_000, root, vec![reader]);
        s.foreground_non_interactive = true;
        s.daemon_stdin_pipe = Some(daemon_pipe);
        let c = expect_classified(clf_r4.classify(&s));
        assert_ne!(
            c.winning_rule, 4,
            "Unavailable sockets must NEVER satisfy Rule 4 zero-external-socket negative proof!"
        );
        assert_ne!(c.fault_class, Some(FaultClass::ToolStdinBlocked));
    }

    // (b) Unavailable(NotFound) external_unix_ipc MUST NOT satisfy Rule 6 zero-external-socket ep_poll!
    let mut clf_r6 = LivenessClassifier::new(fast_liveness_config());
    for tick in 0..8u64 {
        let mut poller = node(
            root,
            1,
            3100,
            "poller",
            "poller",
            true,
            100,
            0,
            vec![thread(3100, ThreadRunState::Sleeping, "ep_poll")],
        );
        poller.external_unix_ipc = Sampled::Unavailable(UnavailableReason::NotFound);
        let c = expect_classified(clf_r6.classify(&sample(tick * 5_000, root, vec![poller])));
        assert_ne!(
            c.tier,
            LivenessTier::ConfirmedWedged,
            "Unavailable external_unix_ipc must NEVER satisfy Rule 6 zero-external-socket ep_poll!"
        );
    }

    // (c) Permission denied on tracer_pid / sockets / external_unix_ipc / file_locks / thread wchan
    // MUST trigger Rule 5 OpaqueDescendant cap at SuspectedQuiescent(Low)!
    for case in 0..5u8 {
        let mut clf_op = LivenessClassifier::new(fast_liveness_config());
        for tick in 0..6u64 {
            let mut leaf = node(
                root,
                1,
                3100,
                "restricted",
                "restricted",
                true,
                100,
                0,
                vec![thread(3100, ThreadRunState::Sleeping, "futex_do_wait")],
            );
            match case {
                0 => leaf.tracer_pid = Sampled::Unavailable(UnavailableReason::Eperm),
                1 => leaf.sockets = Sampled::Unavailable(UnavailableReason::Eacces),
                2 => leaf.external_unix_ipc = Sampled::Unavailable(UnavailableReason::Eacces),
                3 => leaf.file_locks = Sampled::Unavailable(UnavailableReason::Eperm),
                _ => {
                    leaf.threads = Sampled::Available(vec![ThreadSample {
                        tid: 3100,
                        state: ThreadRunState::Sleeping,
                        wchan: Sampled::Unavailable(UnavailableReason::Eacces),
                        blocked_on_stdin_pipe: None,
                        blocked_on_socket_wait: false,
                    }]);
                }
            }
            let c = expect_classified(clf_op.classify(&sample(tick * 5_000, root, vec![leaf])));
            assert_ne!(c.tier, LivenessTier::ConfirmedWedged);
            if tick >= 1 {
                assert_eq!(
                    c.winning_rule, 5,
                    "case {case} must hit Rule 5 OpaqueDescendant"
                );
                assert_eq!(c.tier, LivenessTier::SuspectedQuiescent);
                assert_eq!(c.confidence, LivenessConfidence::Low);
            }
        }
    }
}

#[test]
fn must_fix_2_rule6_key3_resets_counters_across_rules_2_4_5_and_timer_sleep() {
    let root = id(3200, 1);
    let mut cfg = fast_liveness_config();
    cfg.confirm_windows = 3;
    cfg.confirm_duration_ms = 15_000;

    let futex_leaf = || {
        node(
            root,
            1,
            3200,
            "worker",
            "worker",
            true,
            100,
            0,
            vec![thread(3200, ThreadRunState::Sleeping, "futex_do_wait")],
        )
    };

    // (a) Rule 2 (ResourceStarved) MUST reset Rule 6 counters!
    let mut clf_r2 = LivenessClassifier::new(cfg.clone());
    let _ = clf_r2.classify(&sample(0, root, vec![futex_leaf()]));
    let _ = clf_r2.classify(&sample(5_000, root, vec![futex_leaf()]));
    let _ = clf_r2.classify(&sample(10_000, root, vec![futex_leaf()]));
    assert_eq!(clf_r2.quiescent_windows(), 2);
    let mut s_starved = sample(15_000, root, vec![futex_leaf()]);
    s_starved.pressure.psi_mem_some_avg10_x100 = Sampled::Available(8_000);
    let c_starved = expect_classified(clf_r2.classify(&s_starved));
    assert_eq!(c_starved.tier, LivenessTier::ResourceStarved);
    assert_eq!(clf_r2.quiescent_windows(), 0);
    let c_after = expect_classified(clf_r2.classify(&sample(20_000, root, vec![futex_leaf()])));
    assert_ne!(c_after.tier, LivenessTier::ConfirmedWedged);
    assert_eq!(c_after.quiescent_windows, 1);

    // (b) Rule 5 (OpaqueDescendant) MUST NOT accumulate toward Rule 6!
    let mut clf_r5 = LivenessClassifier::new(cfg.clone());
    let _ = clf_r5.classify(&sample(0, root, vec![futex_leaf()]));
    for tick in 1..=3u64 {
        let mut op = futex_leaf();
        op.sockets = Sampled::Unavailable(UnavailableReason::Eacces);
        let c = expect_classified(clf_r5.classify(&sample(tick * 5_000, root, vec![op])));
        assert_eq!(c.winning_rule, 5);
        assert_eq!(clf_r5.quiescent_windows(), 0);
    }
    let c_recover = expect_classified(clf_r5.classify(&sample(20_000, root, vec![futex_leaf()])));
    assert_ne!(c_recover.tier, LivenessTier::ConfirmedWedged);
    assert_eq!(c_recover.quiescent_windows, 1);

    // (c) Rule 4 (StdinPipeStarvation) and TimerSleep MUST NOT accumulate toward Rule 6!
    let mut clf_r4 = LivenessClassifier::new(cfg.clone());
    let pipe = PipeEndpoint::linux_inode(99_999);
    let _ = clf_r4.classify(&sample(0, root, vec![futex_leaf()]));
    let stdin_node = node(
        root,
        1,
        3200,
        "worker",
        "worker",
        true,
        100,
        0,
        vec![ThreadSample {
            tid: 3200,
            state: ThreadRunState::Sleeping,
            wchan: Sampled::Available("pipe_read".to_owned()),
            blocked_on_stdin_pipe: Some(pipe),
            blocked_on_socket_wait: false,
        }],
    );
    let mut s_stdin = sample(5_000, root, vec![stdin_node]);
    s_stdin.foreground_non_interactive = true;
    s_stdin.daemon_stdin_pipe = Some(pipe);
    let c_stdin = expect_classified(clf_r4.classify(&s_stdin));
    assert_eq!(c_stdin.winning_rule, 4);
    assert_eq!(clf_r4.quiescent_windows(), 0);

    let sleep_node = node(
        root,
        1,
        3200,
        "worker",
        "worker",
        true,
        100,
        0,
        vec![thread(3200, ThreadRunState::Sleeping, "hrtimer_nanosleep")],
    );
    for tick in 2..=4u64 {
        let c_sl = expect_classified(clf_r4.classify(&sample(
            tick * 5_000,
            root,
            vec![sleep_node.clone()],
        )));
        assert_eq!(c_sl.stuck_cause, Some(SubprocessStuckCause::TimerSleep));
        assert_eq!(clf_r4.quiescent_windows(), 0);
    }
    let c_futex = expect_classified(clf_r4.classify(&sample(25_000, root, vec![futex_leaf()])));
    assert_ne!(c_futex.tier, LivenessTier::ConfirmedWedged);
    assert_eq!(c_futex.quiescent_windows, 1);
}

#[test]
fn must_fix_3_unconfirmed_stdin_has_no_fault_class_and_stage5_enforces_inv_s3_without_stale_fault()
{
    // (a) Unconfirmed Rule 4 tick 1 emits `fault_class == None`!
    let mut cfg = fast_liveness_config();
    cfg.stdin_confirm_windows = 2;
    let mut clf = LivenessClassifier::new(cfg);
    let root = id(3300, 1);
    let pipe = PipeEndpoint::linux_inode(44_444);
    let make_stdin = |ts: u64| {
        let n = node(
            root,
            1,
            3300,
            "bash",
            "read -r x",
            true,
            100,
            0,
            vec![ThreadSample {
                tid: 3300,
                state: ThreadRunState::Sleeping,
                wchan: Sampled::Available("pipe_read".to_owned()),
                blocked_on_stdin_pipe: Some(pipe),
                blocked_on_socket_wait: false,
            }],
        );
        let mut s = sample(ts, root, vec![n]);
        s.foreground_non_interactive = true;
        s.daemon_stdin_pipe = Some(pipe);
        s
    };
    let _ = clf.classify(&make_stdin(0)); // baseline
    let tick1 = expect_classified(clf.classify(&make_stdin(1_000)));
    assert_eq!(tick1.tier, LivenessTier::SuspectedQuiescent);
    assert_eq!(tick1.fault_class, None);
    let tick2 = expect_classified(clf.classify(&make_stdin(2_000)));
    assert_eq!(tick2.tier, LivenessTier::ConfirmedWedged);
    assert_eq!(tick2.fault_class, Some(FaultClass::ToolStdinBlocked));

    // (b) enter_stage5_interrupt enforces INV-S3 first and NEVER falls back to stale `self.fault_class`!
    let sid = SessionId::from("sess-mf3");
    let mut eng = StuckRecoveryEngine::new(
        "peer-1",
        sid.clone(),
        "rec-mf3",
        StuckRecoveryConfig {
            watchdog_mode: WatchdogMode::Enforce,
            ..StuckRecoveryConfig::default()
        },
    );
    // Record forensics with ProviderStreamStalled -> sets stale self.fault_class!
    let _ = eng.record_forensic_capture(ForensicBundle {
        bundle_id: "for-mf3".to_owned(),
        session_id: sid,
        captured_at_ms: 1_000,
        status: ForensicCaptureStatus::Committed,
        fault_class: FaultClass::ProviderStreamStalled,
        bundle_path: Some("/sim/for-mf3.json".to_owned()),
        bundle_sha256: Some("abc".to_owned()),
        summary: "prior stream stall".to_owned(),
        process_tree: Vec::new(),
        deduplicated_tail: String::new(),
        lock_holder_summary: None,
        pressure_summary: None,
        platform_tracking_mode: None,
        extra_notes: BTreeMap::new(),
    });

    // Agent recovered to SlowActive -> MUST reject with HealthyOrHumanBlockedImmune!
    let slow = base_health(LivenessTier::SlowActive, None);
    assert_eq!(
        eng.enter_stage5_interrupt(&slow, 2_000, false).unwrap_err(),
        PlaybookGuardViolation::HealthyOrHumanBlockedImmune
    );

    // Agent blocked on human Inbox Card -> MUST reject with HealthyOrHumanBlockedImmune!
    let mut human_blocked = base_health(
        LivenessTier::SuspectedQuiescent,
        Some(FaultClass::ProviderStreamStalled),
    );
    human_blocked.is_blocked_human_or_cap = true;
    assert_eq!(
        eng.enter_stage5_interrupt(&human_blocked, 2_000, false)
            .unwrap_err(),
        PlaybookGuardViolation::HealthyOrHumanBlockedImmune
    );

    // Unconfirmed SuspectedQuiescent (even with stale self.fault_class = ProviderStreamStalled!)
    // MUST reject with NotConfirmedWedged!
    let suspected = base_health(LivenessTier::SuspectedQuiescent, None);
    assert_eq!(
        eng.enter_stage5_interrupt(&suspected, 2_000, false)
            .unwrap_err(),
        PlaybookGuardViolation::NotConfirmedWedged {
            observed_tier: LivenessTier::SuspectedQuiescent,
        }
    );

    // Unconfirmed SuspectedQuiescent with ToolStdinBlocked MUST also reject (must be ConfirmedWedged)!
    let suspected_stdin = base_health(
        LivenessTier::SuspectedQuiescent,
        Some(FaultClass::ToolStdinBlocked),
    );
    assert_eq!(
        eng.enter_stage5_interrupt(&suspected_stdin, 2_000, false)
            .unwrap_err(),
        PlaybookGuardViolation::NotConfirmedWedged {
            observed_tier: LivenessTier::SuspectedQuiescent,
        }
    );
}

#[test]
fn must_fix_4_split_pipe_slow_ansi_heartbeat_and_non_vacuous_timer_sleep() {
    use epsilon_core::{OutputActivityTracker, parse_nextest_slow_heartbeat};

    // (a) ANSI escapes inside duration token still match!
    assert_eq!(
        parse_nextest_slow_heartbeat(
            "        \x1b[33mSLOW\x1b[0m [> \x1b[1m60.000\x1b[0ms] epsilon-daemon hung_test"
        )
        .as_deref(),
        Some("60.000s")
    );

    // (b) Split pipe chunks for `SLOW [> Ns]` MUST NOT advance meaningful output, and split
    // meaningful chunks MUST NOT double-count bytes!
    let mut tracker = OutputActivityTracker::new(1_000, 64);
    tracker.ingest_chunk("        SLOW ", 2_000);
    assert_eq!(tracker.meaningful_bytes_total, 0);
    assert_eq!(tracker.last_meaningful_output_ms, 1_000);
    tracker.ingest_chunk("[> \x1b[33m60.000\x1b[0ms] test_a\n", 3_000);
    assert_eq!(tracker.meaningful_bytes_total, 0);
    assert_eq!(tracker.last_meaningful_output_ms, 1_000);
    assert_eq!(tracker.wrapper_heartbeat_lines, 1);

    tracker.ingest_chunk("PASS [0.1s] ", 4_000);
    assert_eq!(tracker.meaningful_bytes_total, 12);
    assert_eq!(tracker.last_meaningful_output_ms, 4_000);
    tracker.ingest_chunk("test_a\n", 5_000);
    assert_eq!(
        tracker.meaningful_bytes_total, 19,
        "split meaningful line must not double-count bytes"
    );
    assert_eq!(tracker.last_meaningful_output_ms, 5_000);

    // (c) Zombie/idle-only leaf (0 non-idle threads) MUST NOT vacuously classify as TimerSleep!
    let mut clf = LivenessClassifier::new(fast_liveness_config());
    let root = id(3400, 1);
    let zombie_leaf = || {
        node(
            root,
            1,
            3400,
            "defunct_proc",
            "defunct_proc",
            true,
            100,
            0,
            vec![
                thread(3400, ThreadRunState::Zombie, "do_exit"),
                thread(3401, ThreadRunState::Idle, "worker_thread"),
            ],
        )
    };
    let _ = clf.classify(&sample(0, root, vec![zombie_leaf()]));
    let c = expect_classified(clf.classify(&sample(5_000, root, vec![zombie_leaf()])));
    assert_ne!(
        c.stuck_cause,
        Some(SubprocessStuckCause::TimerSleep),
        "zombie/idle-only leaf must NOT vacuously match TimerSleep!"
    );
}
