//! Deterministic Slice 2C integration tests (`INT-F2-05..INT-F2-11` + E2E wedged-eviction
//! drain-upgrade scenario) verifying:
//! - Single-flight `DrainController` overlap (`ALREADY_DRAINING` vs `attach_wait: true`),
//!   `cancel_drain` (`INVALID_DRAIN_ID`, `DRAIN_PAST_POINT_OF_NO_RETURN`, `ensure_iroh_supervisors_running()` `LB-5`)
//! - `SIGTERM` awaiting active Phase-2 salvage through Phase 3 without overwriting `drain_revive.json`
//! - `RetryWaitOutcome::Draining` (`LB-4`) + clean-drain completion wake preservation
//! - Single-truth `session.jsonl` CAS (`expected_head_id`) + `idempotency_key` crash-mid-revive
//!   idempotency, ZERO `drain_revive_applied.json`, ZERO `EntryKind::Cancelled` on `PurePreTool`
//! - Mesh `SyncPendingHold` + `ActiveWriterLease` gate (discard remote holder vs apply local holder)
//! - Terminal (`Stopped`/`Killed`) member never resurrected on boot (`LB-5`, `INV-W2`)
//! - `rpc_swarm_kill_recursive(force=false)` fail-closed `ERR_SUBTREE_ACTIVE` + `INV-W5` dirty
//!   rollback preserving 100% byte-identical pre-call state (subscriptions, Cards, dispositions)
//! - End-to-End `EvictStuckThenInterruptActive` (wire alias `"evict_stuck_then_wait"`) with 1 real
//!   `ConfirmedWedged` subprocess worker (dirty worktree) + 1 healthy active worker.
//!
//! Zero live API calls (`[D8]`); 100% generic fixtures (`[D59]`).

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
#[cfg(target_os = "linux")]
use epsilon_core::SubprocessWatchdogConfig;
use epsilon_core::{
    ActiveWriterLease, BarrierStatus, BashOutputEvent, BashRunRequest, BashRunResult, CoreError,
    CoreResult, DirtyStatus, DisarmReason, ModelClient, ModelEventStream, ModelMessageRole,
    ModelRequest, ModelStreamEvent, ProcessRunner, SalvageReport, ScopeSyncLog, ScopeSyncOpKind,
    WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonServer, DrainReviveEntry, DrainReviveManifest,
    DrainReviveWork, RpcClient, ScopeSyncReviveOutcome, error_codes,
};
#[cfg(target_os = "linux")]
use epsilon_daemon::{OsProcessRunner, SystemClock, SystemRng};
#[cfg(target_os = "linux")]
use epsilon_proto::LivenessTier;
use epsilon_proto::{
    AgentDisposition, BlockReason, CardLifecycleState, CoreTool, DrainInterruptPhase, DrainPhase,
    DrainPolicy, EntryId, EntryKind, MemberState, PeerId, PromptMode, ScopeId, SessionEntry,
    SessionId, SwarmId, SystemNoticeKind, TaskId, TaskInfo, TaskState, TokenUsage, ToolCall,
    WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@epsilon.local"]);
    run(&["config", "user.name", "Epsilon Test"]);
    run(&["commit", "--allow-empty", "-q", "-m", "initial commit"]);
}

fn ok_text_events(text: &str) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 10,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 5,
                total_tokens: 15,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

fn tool_call_events(call_id: &str, args: Value) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: args,
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 10,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 5,
                total_tokens: 15,
            }),
            finish_reason: Some("TOOL_CALLS".to_owned()),
        }),
    ]
}

type ScriptedTurnEvents = Vec<CoreResult<ModelStreamEvent>>;
type ScriptedTurnQueue = VecDeque<CoreResult<ScriptedTurnEvents>>;
type ScriptedTurnMap = Vec<(String, ScriptedTurnQueue)>;

/// Deterministic gated model client holding a specific turn on a `Notify` barrier without sleeps.
struct GatedModelClient {
    entered_notify: Arc<Notify>,
    release_notify: Arc<Notify>,
    gate_first_turn_for_substring: Option<String>,
    gate_triggered: Mutex<bool>,
    scripted_by_substring: Mutex<ScriptedTurnMap>,
    recorded: Mutex<Vec<ModelRequest>>,
}

impl GatedModelClient {
    fn new(gate_substring: Option<&str>) -> Self {
        Self {
            entered_notify: Arc::new(Notify::new()),
            release_notify: Arc::new(Notify::new()),
            gate_first_turn_for_substring: gate_substring.map(str::to_owned),
            gate_triggered: Mutex::new(false),
            scripted_by_substring: Mutex::new(Vec::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn push_script(
        &self,
        match_substring: &str,
        response: CoreResult<Vec<CoreResult<ModelStreamEvent>>>,
    ) {
        let mut guard = self.scripted_by_substring.lock().unwrap();
        if let Some((_, queue)) = guard.iter_mut().find(|(k, _)| k == match_substring) {
            queue.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((match_substring.to_owned(), q));
        }
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.recorded.lock().unwrap().clone()
    }

    fn request_text(req: &ModelRequest) -> String {
        req.contents
            .iter()
            .flat_map(|m| m.parts.iter())
            .filter_map(|p| match p {
                epsilon_core::ModelPart::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[async_trait]
impl ModelClient for GatedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let text = Self::request_text(&req);
        self.recorded.lock().unwrap().push(req);

        let should_gate = if let Some(ref substr) = self.gate_first_turn_for_substring {
            if text.contains(substr) {
                let mut triggered = self.gate_triggered.lock().unwrap();
                if !*triggered {
                    *triggered = true;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if should_gate {
            self.entered_notify.notify_waiters();
            self.release_notify.notified().await;
        }

        let scripted = {
            let mut guard = self.scripted_by_substring.lock().unwrap();
            let mut found = None;
            for (substr, queue) in guard.iter_mut() {
                if text.contains(substr.as_str()) && !queue.is_empty() {
                    found = queue.pop_front();
                    break;
                }
            }
            found
        };

        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("ok")))),
        }
    }
}

async fn wait_for_condition<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn read_session_jsonl(path: &Path) -> Vec<SessionEntry> {
    let raw = std::fs::read_to_string(path).expect("read session.jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<SessionEntry>(l).expect("parse SessionEntry"))
        .collect()
}

// =============================================================================
// INT-F2-05: Single-flight overlap (`ALREADY_DRAINING` vs `attach_wait: true`),
// `cancel_drain` (`INVALID_DRAIN_ID`, Phase-1 cancel + LB-5 supervisor guard,
// Phase-2 `DRAIN_PAST_POINT_OF_NO_RETURN`).
// =============================================================================

#[tokio::test]
async fn int_f2_05_single_flight_overlap_attach_wait_and_cancel_drain_rules() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("hold-in-phase1")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "s-overlap" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Hold a turn in-flight so drain stays in Phase1Cooperative.
    let entered = model.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "hold-in-phase1", "wait": false }),
        )
        .await
        .expect("prompt");
    tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("turn entered gate");

    // 1. Start drain #1 on a separate connection.
    let sock = running.socket_path().to_path_buf();
    let drain1_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect d1");
        c.call(
            "daemon.drain",
            json!({ "policy": "strict_wait", "timeout_ms": 15_000 }),
        )
        .await
    });

    wait_for_condition(Duration::from_secs(5), || {
        let st = running.state();
        async move { st.drain_controller().snapshot().phase == DrainPhase::Phase1Cooperative }
    })
    .await;

    let active_snap = running.state().drain_controller().snapshot();
    assert_eq!(active_snap.drain_id, 1);

    // 2. Concurrent `daemon.drain` WITHOUT `attach_wait: true` MUST fail closed with ALREADY_DRAINING!
    let overlap_err = client
        .call(
            "daemon.drain",
            json!({ "policy": "evict_stuck_then_interrupt_active", "timeout_ms": 5_000 }),
        )
        .await
        .expect_err("concurrent drain must fail closed");
    assert!(
        overlap_err.to_string().contains("ALREADY_DRAINING"),
        "expected ALREADY_DRAINING, got: {overlap_err}"
    );
    // Policy MUST NOT have been mutated!
    assert_eq!(
        running.state().drain_controller().snapshot().policy,
        Some(DrainPolicy::StrictWait)
    );

    // 3. Concurrent `daemon.drain` WITH `attach_wait: true` subscribes read-only!
    let sock2 = running.socket_path().to_path_buf();
    let attach_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2).await.expect("connect d2");
        c.call("daemon.drain", json!({ "attach_wait": true })).await
    });

    // 4. `cancel_drain` with missing or wrong `drain_id` MUST fail closed (`INVALID_DRAIN_ID`)!
    let missing_err = client
        .call("daemon.drain", json!({ "cancel_drain": true }))
        .await
        .expect_err("missing drain_id must fail");
    assert!(missing_err.to_string().contains("INVALID_DRAIN_ID"));

    let wrong_err = client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": 999 }),
        )
        .await
        .expect_err("mismatched drain_id must fail");
    assert!(wrong_err.to_string().contains("INVALID_DRAIN_ID"));

    // 5. `cancel_drain` with matching `drain_id` in Phase 1 succeeds cleanly, wakes BOTH drain #1
    //    and attach_wait, and `ensure_iroh_supervisors_running()` is idempotent (LB-5)!
    let spawns_before = running.state().iroh_supervisor_spawn_count();
    let cancel_ok = client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": active_snap.drain_id }),
        )
        .await
        .expect("cancel_drain in Phase 1");
    assert_eq!(cancel_ok["cancelled"], json!(true));
    assert_eq!(cancel_ok["draining"], json!(false));

    // Repeated `ensure_iroh_supervisors_running()` never double-spawns supervisors (LB-5).
    running.state().ensure_iroh_supervisors_running().await;
    running.state().ensure_iroh_supervisors_running().await;
    assert_eq!(
        running.state().iroh_supervisor_spawn_count(),
        spawns_before,
        "cancel_drain + ensure_iroh_supervisors_running must never double-spawn supervisors"
    );

    let d1_res = tokio::time::timeout(Duration::from_secs(5), drain1_task)
        .await
        .expect("d1 join")
        .expect("d1 task")
        .expect("d1 rpc");
    assert_eq!(d1_res["cancelled"], json!(true));

    let att_res = tokio::time::timeout(Duration::from_secs(5), attach_task)
        .await
        .expect("attach join")
        .expect("attach task")
        .expect("attach rpc");
    assert_eq!(att_res["cancelled"], json!(true));
    assert_eq!(att_res["drain_id"], json!(active_snap.drain_id));

    // 6. Now start drain #2 with `EvictStuckThenInterruptActive` (short Phase-1 timeout) and arm
    //    deterministic Phase-2 barrier -> `cancel_drain` in Phase 2 MUST fail closed with
    //    `DRAIN_PAST_POINT_OF_NO_RETURN`!
    let (p2_entered, p2_release) = running.state().drain_controller().arm_phase2_hold();
    let p2_wait = p2_entered.notified();
    tokio::pin!(p2_wait);
    p2_wait.as_mut().enable();

    let sock3 = running.socket_path().to_path_buf();
    let drain2_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock3).await.expect("connect d3");
        c.call(
            "daemon.drain",
            json!({
                "policy": "evict_stuck_then_interrupt_active",
                "timeout_ms": 30
            }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), p2_wait)
        .await
        .expect("entered Phase2InterruptAndSalvage");

    let p2_snap = running.state().drain_controller().snapshot();
    assert_eq!(p2_snap.phase, DrainPhase::Phase2InterruptAndSalvage);

    let ponr_err = client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": p2_snap.drain_id }),
        )
        .await
        .expect_err("cancel_drain in Phase 2 MUST fail closed");
    assert!(
        ponr_err
            .to_string()
            .contains("DRAIN_PAST_POINT_OF_NO_RETURN"),
        "expected DRAIN_PAST_POINT_OF_NO_RETURN, got: {ponr_err}"
    );

    // Release Phase 2 and model gate so drain #2 completes cleanly through Phase 3!
    p2_release.notify_waiters();
    model.release_notify.notify_waiters();

    let d2_res = tokio::time::timeout(Duration::from_secs(5), drain2_task)
        .await
        .expect("d2 join")
        .expect("d2 task")
        .expect("d2 rpc");
    assert_eq!(d2_res["phase"], json!("complete"));
    assert_eq!(d2_res["drained"], json!(true));

    // Even AFTER Phase 2+3 completes, `cancel_drain` MUST STILL fail closed with
    // `DRAIN_PAST_POINT_OF_NO_RETURN`!
    let ponr_after = client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": p2_snap.drain_id }),
        )
        .await
        .expect_err("cancel_drain after Phase 2+3 must fail closed");
    assert!(
        ponr_after
            .to_string()
            .contains("DRAIN_PAST_POINT_OF_NO_RETURN")
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

// =============================================================================
// INT-F2-06: `SIGTERM` awaits active Phase-2 salvage through Phase 3 without
// aborting salvage or overwriting `drain_revive.json`.
// =============================================================================

#[tokio::test]
async fn int_f2_06_sigterm_awaits_active_phase2_salvage_through_phase3() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(None));
    // Worker runs a real sleeping bash tool so it is mid-tool during Phase 2!
    let pid_file = home.path().join("sigterm_worker.pid");
    let cmd = format!(
        "echo $$ > '{}'; echo dirty-work > dirty_sigterm.txt; sleep 60",
        pid_file.display()
    );
    model.push_script(
        "run-mid-tool-sigterm",
        Ok(tool_call_events(
            "call-sigterm-1",
            json!({ "command": cmd, "wait_ms": 60_000 }),
        )),
    );

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "SIGTERM Salvage Swarm",
                "swarm_id": "sw-sigterm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-sigterm",
                "name": "worker-dirty",
                "workspace_mode": "worktree",
                "brief": "run-mid-tool-sigterm",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let worker_wt = std::path::PathBuf::from(
        add_resp["members"][0]["workspace_path"]
            .as_str()
            .unwrap()
            .to_owned(),
    );

    // Wait until the real bash process wrote its PID and dirty file inside its worktree.
    wait_for_condition(Duration::from_secs(10), || {
        let pf = pid_file.clone();
        let df = worker_wt.join("dirty_sigterm.txt");
        async move { pf.exists() && df.exists() }
    })
    .await;
    let worker_pid: i32 = std::fs::read_to_string(&pid_file)
        .expect("read pid")
        .trim()
        .parse()
        .expect("parse pid");

    // Arm Phase-2 hold so we deterministically deliver SIGTERM (`shutdown`) right in Phase 2!
    let (p2_entered, p2_release) = running.state().drain_controller().arm_phase2_hold();
    let p2_wait = p2_entered.notified();
    tokio::pin!(p2_wait);
    p2_wait.as_mut().enable();

    let sock = running.socket_path().to_path_buf();
    let _drain_rpc = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect drain");
        c.call(
            "daemon.drain",
            json!({ "policy": "evict_stuck_then_interrupt_active", "timeout_ms": 30 }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), p2_wait)
        .await
        .expect("drain entered Phase 2");

    // Deliver daemon shutdown (same path as SIGTERM/SIGINT in `server.rs`) while Phase 2 is held!
    let state_ref = running.state();
    let shutdown_task = tokio::spawn(async move { running.shutdown().await });

    // Release Phase 2 slightly after triggering shutdown so `server.rs` proves it awaits Phase 2 -> 3.
    tokio::task::yield_now().await;
    p2_release.notify_waiters();

    tokio::time::timeout(Duration::from_secs(10), shutdown_task)
        .await
        .expect("shutdown completes cleanly after Phase 3")
        .expect("join shutdown")
        .expect("shutdown ok");

    // Verify Phase 3 completed, `drain_revive.json` is intact with `DrainResumed` + `[D35]`
    // salvage ref, dirty file in worktree is preserved untouched, ZERO `drain_revive_applied.json`,
    // and ZERO orphan subprocesses remain!
    assert!(
        state_ref.drain_controller().has_completed_phase3(),
        "Phase 3 must complete before shutdown exits"
    );
    assert!(
        !home.path().join("drain_revive_applied.json").exists(),
        "drain_revive_applied.json MUST NEVER exist"
    );
    assert!(
        worker_wt.join("dirty_sigterm.txt").exists(),
        "[D35] dirty worktree file must be preserved untouched"
    );

    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    let manifest: DrainReviveManifest =
        serde_json::from_str(&std::fs::read_to_string(&revive_path).expect("read drain_revive"))
            .expect("parse drain_revive");
    assert_eq!(manifest.version, 2);
    let worker_entry = manifest
        .entries
        .iter()
        .find(|e| e.session_id.as_str() == worker_sid)
        .expect("worker-dirty entry in drain_revive.json");
    let has_salvaged_resumed = worker_entry.pending_work.iter().any(|w| {
        matches!(
            w,
            DrainReviveWork::DrainResumed {
                phase: DrainInterruptPhase::MidToolInterrupted,
                salvage_ref: Some(_),
                ..
            }
        )
    });
    assert!(
        has_salvaged_resumed,
        "Phase-3 drain_revive.json must preserve DrainResumed + [D35] salvage_ref (never clobbered by shutdown()): {:?}",
        worker_entry.pending_work
    );

    // Confirm OS subprocess is dead (0 orphan processes).
    #[cfg(unix)]
    {
        let alive = unsafe { libc::kill(worker_pid, 0) } == 0;
        assert!(
            !alive,
            "worker bash PID {worker_pid} must be reaped by Phase 3 (0 orphan processes)"
        );
    }
    let _ = client;
}

// =============================================================================
// INT-F2-07: `RetryWaitOutcome::Draining` preserves `RunExistingHead { expected_head_id }`
// (`LB-4`) AND clean worker completion during Phase 1 preserves parent wake!
// =============================================================================

#[tokio::test]
async fn int_f2_07_retry_draining_preserves_cas_head_and_clean_phase1_wakes_parent() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(Some("worker-b-clean-phase1")));
    // Worker A hits HTTP 429 transient error and enters retry backoff!
    model1.push_script(
        "worker-a-transient-429",
        Err(CoreError::Model("HTTP 429 Too Many Requests".to_owned())),
    );
    // Worker B completes cleanly once released during Phase 1!
    model1.push_script(
        "worker-b-clean-phase1",
        Ok(ok_text_events("Worker B finished cleanly during Phase 1!")),
    );

    let mut cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    cfg1.transient_retry_base_backoff_ms = 5_000;
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon #1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    client1
        .call(
            "swarm.create",
            json!({
                "title": "LB4 + Clean Phase1 Swarm",
                "swarm_id": "sw-int07",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_a = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-int07",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "brief": "worker-a-transient-429",
                "start": true,
            }),
        )
        .await
        .expect("add worker-a");
    let sid_a = add_a["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let entered_b = model1.entered_notify.notified();
    tokio::pin!(entered_b);
    entered_b.as_mut().enable();

    client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-int07",
                "name": "worker-b",
                "workspace_mode": "inherit",
                "brief": "worker-b-clean-phase1",
                "start": true,
            }),
        )
        .await
        .expect("add worker-b");

    // Wait until Worker A made its 1st (429) attempt and Worker B is active in-turn.
    wait_for_condition(Duration::from_secs(5), || {
        let m = model1.clone();
        async move {
            m.requests()
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("worker-a-transient-429"))
        }
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), entered_b)
        .await
        .expect("worker-b entered turn");

    // Start Phase-1 drain -> Worker A aborts retry backoff with `RunExistingHead { expected_head_id }`;
    // release Worker B so it completes cleanly during Phase 1 and posts completion wake for coordinator!
    let sock = running1.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect drain");
        c.call(
            "daemon.drain",
            json!({ "policy": "strict_wait", "timeout_ms": 15_000 }),
        )
        .await
    });

    wait_for_condition(Duration::from_secs(5), || {
        let st = running1.state();
        async move { st.drain_controller().snapshot().phase == DrainPhase::Phase1Cooperative }
    })
    .await;
    model1.release_notify.notify_waiters();

    let drain_resp = tokio::time::timeout(Duration::from_secs(10), drain_task)
        .await
        .expect("drain join")
        .expect("drain task")
        .expect("drain rpc");
    assert_eq!(drain_resp["drained"], json!(true));

    // Verify `drain_revive.json` v2 contains BOTH:
    // 1. Worker A's `RunExistingHead { expected_head_id: Some(...) }` (LB-4), AND
    // 2. Coordinator's `SwarmMention` wake from Worker B's clean Phase-1 completion!
    let manifest: DrainReviveManifest = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME)).expect("read manifest"),
    )
    .expect("parse manifest");
    assert_eq!(manifest.version, 2);

    let a_has_cas_head = manifest.entries.iter().any(|e| {
        e.session_id.as_str() == sid_a
            && e.pending_work.iter().any(|w| {
                matches!(
                    w,
                    DrainReviveWork::RunExistingHead {
                        expected_head_id: Some(_),
                        revive_op_id,
                    } if !revive_op_id.is_empty()
                )
            })
    });
    assert!(
        a_has_cas_head,
        "Worker A must persist RunExistingHead with Some(expected_head_id): {:?}",
        manifest.entries
    );

    let coord_has_wake = manifest.entries.iter().any(|e| {
        e.member.as_deref() == Some("coordinator")
            && e.pending_work
                .iter()
                .any(|w| matches!(w, DrainReviveWork::SwarmMention { .. }))
    });
    assert!(
        coord_has_wake,
        "Coordinator must receive Worker B's clean-drain completion wake in drain_revive.json: {:?}",
        manifest.entries
    );

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    // Reboot daemon #2 -> BOTH Worker A (via RunExistingHead CAS) and Coordinator (with Worker B's
    // completion notice) execute cleanly!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon #2")
        .spawn();

    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        async move {
            let reqs = m.requests();
            let a_ran = reqs
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("worker-a-transient-429"));
            let coord_ran = reqs
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("worker-b"));
            a_ran && coord_ran
        }
    })
    .await;

    running2.shutdown().await.expect("shutdown #2");
}

// =============================================================================
// INT-F2-08: Crash-Mid-Revive Double-Boot Idempotency (ZERO `drain_revive_applied.json`,
// `session.jsonl` `expected_head_id` CAS + `idempotency_key`) AND `PurePreTool` Drain
// ZERO `EntryKind::Cancelled` / Strict User-Model Role Alternation!
// =============================================================================

#[tokio::test]
async fn int_f2_08_crash_mid_revive_idempotency_and_pure_pre_tool_zero_cancelled() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Part A: `PurePreTool` Phase-2 drain interrupt -> ZERO `EntryKind::Cancelled`, strict
    // User/Model alternation on reboot!
    let model1 = Arc::new(GatedModelClient::new(Some("pure-pre-tool-prompt")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    let sid_pre = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "s-pretool" }),
        )
        .await
        .expect("create s-pretool")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let sid_prompt = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "s-prompt" }),
        )
        .await
        .expect("create s-prompt")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let entered = model1.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid_pre, "text": "pure-pre-tool-prompt", "wait": false }),
        )
        .await
        .expect("prompt s-pretool");
    tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("s-pretool entered streaming");

    // Drain with `EvictStuckThenInterruptActive` (short Phase-1 timeout) -> Phase 2 interrupts
    // `s-pretool` mid-stream (`PurePreTool`) WITHOUT writing `EntryKind::Cancelled`!
    let drain_resp = client1
        .call(
            "daemon.drain",
            json!({ "policy": "evict_stuck_then_interrupt_active", "timeout_ms": 30 }),
        )
        .await
        .expect("phase-2 drain");
    assert_eq!(drain_resp["drained"], json!(true));

    // Also queue a Prompt on `s-prompt` while draining and re-persist manifest so we test BOTH
    // `RunExistingHead(expected_head_id)` AND `Prompt(revive_op_id)` under double-boot crash replay!
    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid_prompt, "text": "idempotent-revive-prompt", "wait": false }),
        )
        .await
        .expect("queue s-prompt");
    // Re-run a quick drain so `s-prompt` is also written into `drain_revive.json`.
    client1
        .call(
            "daemon.drain",
            json!({ "policy": "strict_wait", "timeout_ms": 1_000 }),
        )
        .await
        .expect("persist s-prompt");

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    // Inspect `s-pretool`'s `session.jsonl`: MUST have ZERO `EntryKind::Cancelled`!
    let project_key = epsilon_daemon::project_key_for_workspace(&repo.path().to_string_lossy());
    let pre_jsonl_path = home
        .path()
        .join("sessions")
        .join(&project_key)
        .join(format!("{sid_pre}.jsonl"));
    let pre_entries = read_session_jsonl(&pre_jsonl_path);
    assert!(
        !pre_entries
            .iter()
            .any(|e| matches!(e.kind, EntryKind::Cancelled { .. })),
        "F2-C8 Trace D: PurePreTool drain MUST NOT append EntryKind::Cancelled: {pre_entries:?}"
    );
    assert!(
        !home.path().join("drain_revive_applied.json").exists(),
        "drain_revive_applied.json MUST NOT exist"
    );

    // Save an exact copy of `drain_revive.json` to simulate `SIGKILL` after JSONL commit BEFORE
    // manifest unlink!
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    let saved_manifest_raw = std::fs::read_to_string(&revive_path).expect("read manifest");

    // Boot #2: revives both sessions cleanly.
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        let c = &client2;
        async move {
            let reqs = m.requests();
            let got_pre = reqs
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("pure-pre-tool-prompt"));
            let got_prompt = reqs
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("idempotent-revive-prompt"));
            let idle = c
                .call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0);
            got_pre && got_prompt && idle
        }
    })
    .await;

    // Verify strict User/Model role alternation (NO two consecutive User messages!) on `s-pretool`.
    let pre_req = model2
        .requests()
        .into_iter()
        .find(|r| GatedModelClient::request_text(r).contains("pure-pre-tool-prompt"))
        .expect("pretool model request");
    for win in pre_req.contents.windows(2) {
        assert!(
            !(win[0].role == ModelMessageRole::User && win[1].role == ModelMessageRole::User),
            "PurePreTool revive must never send consecutive User messages: {:?}",
            pre_req.contents
        );
    }

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");

    let prompt_jsonl_path = home
        .path()
        .join("sessions")
        .join(&project_key)
        .join(format!("{sid_prompt}.jsonl"));
    let pre_count_after_boot2 = read_session_jsonl(&pre_jsonl_path).len();
    let prompt_count_after_boot2 = read_session_jsonl(&prompt_jsonl_path).len();

    // Simulate `SIGKILL` mid-boot right BEFORE `drain_revive.json` was unlinked by putting the
    // EXACT same `drain_revive.json` back on disk and booting Daemon #3!
    std::fs::write(&revive_path, &saved_manifest_raw).expect("replay manifest");

    let model3 = Arc::new(GatedModelClient::new(None));
    let cfg3 = DaemonConfig::for_home_dir(home.path()).with_model(model3.clone());
    let running3 = DaemonServer::bind(cfg3).await.expect("bind #3").spawn();
    let client3 = RpcClient::connect_unix(running3.socket_path())
        .await
        .expect("connect #3");

    // Wait for boot #3 to finish consuming manifest.
    wait_for_condition(Duration::from_secs(5), || {
        let p = revive_path.clone();
        async move { !p.exists() }
    })
    .await;
    let info3 = client3
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info #3");
    assert_eq!(info3["active_turns"], json!(0));

    // ZERO duplicate turns AND ZERO duplicate JSONL entries AND ZERO `drain_revive_applied.json`!
    assert_eq!(
        model3.requests().len(),
        0,
        "crash-mid-revive replay MUST execute 0 duplicate turns, got: {:?}",
        model3.requests()
    );
    assert_eq!(
        read_session_jsonl(&pre_jsonl_path).len(),
        pre_count_after_boot2,
        "0 duplicate JSONL entries in s-pretool"
    );
    assert_eq!(
        read_session_jsonl(&prompt_jsonl_path).len(),
        prompt_count_after_boot2,
        "0 duplicate JSONL entries in s-prompt"
    );
    assert!(
        !home.path().join("drain_revive_applied.json").exists(),
        "drain_revive_applied.json MUST NEVER exist"
    );

    drop(client3);
    running3.shutdown().await.expect("shutdown #3");
}

// =============================================================================
// INT-F2-09: Mesh `SyncPendingHold` + `ActiveWriterLease` gate (discard if
// remote peer took over `epoch+1`; apply + `ScopeSyncOpKind::SessionAppend` if
// local peer holds lease!).
// =============================================================================

#[tokio::test]
async fn int_f2_09_mesh_sync_pending_hold_and_active_writer_lease_gate() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Boot #1: create two solo sessions representing mesh-replicated scopes A & B.
    let model1 = Arc::new(GatedModelClient::new(None));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1);
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    let sid_remote = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "mesh-remote" }),
        )
        .await
        .expect("create remote")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sid_local = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "mesh-local" }),
        )
        .await
        .expect("create local")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    let scope_remote = ScopeId::new("scope-remote-lease").unwrap();
    let scope_local = ScopeId::new("scope-local-lease").unwrap();

    // Write a v2 `drain_revive.json` containing TWO mesh-replicated entries.
    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 100,
        entries: vec![
            DrainReviveEntry {
                session_id: SessionId::from(sid_remote.as_str()),
                swarm_id: None,
                member: None,
                member_state: None,
                scope_id: Some(scope_remote.clone()),
                mesh_replicated: true,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:mesh:remote:0".to_owned(),
                    text: "must-discard-remote-holder".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
            DrainReviveEntry {
                session_id: SessionId::from(sid_local.as_str()),
                swarm_id: None,
                member: None,
                member_state: None,
                scope_id: Some(scope_local.clone()),
                mesh_replicated: true,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:mesh:local:0".to_owned(),
                    text: "must-apply-local-holder".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
        ],
    };
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    std::fs::write(&revive_path, serde_json::to_vec_pretty(&manifest).unwrap())
        .expect("write mesh manifest");

    // Boot #2: BOTH mesh entries MUST be held in `pending_sync_revives` (`Blocked(SyncPending)`)
    // and ZERO turns may execute before anti-entropy + `mark_sync_ready()`!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let state2 = running2.state();

    assert_eq!(
        model2.requests().len(),
        0,
        "mesh entries MUST NOT execute during DaemonState::initialize before SyncPendingHold clears"
    );
    let pending = state2.pending_sync_revives_snapshot().await;
    assert_eq!(pending.len(), 2);
    assert_eq!(
        state2.session_disposition(&SessionId::from(sid_remote.as_str())),
        Some(AgentDisposition::Blocked {
            reason: BlockReason::SyncPending
        })
    );
    assert_eq!(
        state2.session_disposition(&SessionId::from(sid_local.as_str())),
        Some(AgentDisposition::Blocked {
            reason: BlockReason::SyncPending
        })
    );
    assert!(
        revive_path.exists(),
        "drain_revive.json must remain on disk while pending_sync_revives is non-empty"
    );

    let local_peer = PeerId::from("peer-node-a");
    let remote_peer = PeerId::from("peer-node-b");

    // Calling `complete_scope_anti_entropy_and_revive` BEFORE `mark_sync_ready()` MUST fail closed!
    let unready_lease = ActiveWriterLease::new_default(2, local_peer.clone(), 1_000).unwrap();
    let unready_err = state2
        .complete_scope_anti_entropy_and_revive(&scope_local, unready_lease, &local_peer)
        .await
        .expect_err("unready SyncPendingHold lease MUST fail closed");
    assert!(unready_err.to_string().contains("SyncPendingHold"));

    // Scenario A: Remote peer holds lease for `scope_remote` -> discard cleanly (0 turns)!
    let mut remote_lease = ActiveWriterLease::new_default(2, remote_peer.clone(), 1_000).unwrap();
    remote_lease.mark_sync_ready();
    let outcome_remote = state2
        .complete_scope_anti_entropy_and_revive(&scope_remote, remote_lease, &local_peer)
        .await
        .expect("complete remote scope");
    assert_eq!(
        outcome_remote,
        ScopeSyncReviveOutcome::DiscardedRemoteLeaseHolder {
            holder_peer: remote_peer.clone(),
            discarded_count: 1,
        }
    );
    // Manifest must shrink to ONLY `scope_local`!
    let shrunk: DrainReviveManifest =
        serde_json::from_str(&std::fs::read_to_string(&revive_path).expect("read shrunk"))
            .expect("parse shrunk");
    assert_eq!(shrunk.entries.len(), 1);
    assert_eq!(shrunk.entries[0].scope_id, Some(scope_local.clone()));

    // Scenario B: Local peer holds lease for `scope_local` -> apply + commit `SessionAppend`!
    state2
        .register_scope_sync_log(scope_local.clone(), ScopeSyncLog::new(scope_local.clone()))
        .await;
    let mut local_lease = ActiveWriterLease::new_default(2, local_peer.clone(), 1_000).unwrap();
    local_lease.mark_sync_ready();
    let outcome_local = state2
        .complete_scope_anti_entropy_and_revive(&scope_local, local_lease, &local_peer)
        .await
        .expect("complete local scope");
    assert_eq!(
        outcome_local,
        ScopeSyncReviveOutcome::AppliedLocalLeaseHolder {
            applied_count: 1,
            skipped_count: 0,
        }
    );

    // Wait for local session to finish its revived turn.
    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        async move {
            m.requests()
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("must-apply-local-holder"))
        }
    })
    .await;

    // Verify ZERO turns ran for `scope_remote`, manifest is unlinked, and `ScopeSyncLog` received
    // `ScopeSyncOpKind::SessionAppend` carrying `idempotency_key = Some("revive:mesh:local:0")`!
    assert!(
        !model2
            .requests()
            .iter()
            .any(|r| GatedModelClient::request_text(r).contains("must-discard-remote-holder")),
        "discarded remote scope MUST NEVER execute locally"
    );
    assert!(
        !revive_path.exists(),
        "drain_revive.json must be unlinked once pending_sync_revives is empty"
    );
    let log = state2
        .scope_sync_log_snapshot(&scope_local)
        .await
        .expect("scope sync log");
    assert!(
        log.ops().values().any(|env| matches!(
            &env.kind,
            ScopeSyncOpKind::SessionAppend { session_id, entry }
                if session_id.as_str() == sid_local
                    && entry.idempotency_key.as_deref() == Some("revive:mesh:local:0")
        )),
        "mesh revive must replicate ScopeSyncOpKind::SessionAppend with idempotency_key"
    );

    running2.shutdown().await.expect("shutdown #2");
}

#[tokio::test]
async fn int_f2_09_expired_lease_preserves_pending_revive_for_either_holder() {
    use epsilon_daemon::{DaemonState, SessionSummary};
    use epsilon_proto::{RpcId, RpcOutcome, RpcRequest};

    let home = TempDir::new().unwrap();
    let workspace = TempDir::new().unwrap();
    let model = Arc::new(GatedModelClient::new(None));
    let config = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let (initial, _) = DaemonState::initialize(config.clone()).await.unwrap();
    let response = initial
        .handle_request(RpcRequest::new(
            RpcId::Number(1),
            "session.create",
            json!({ "workspace_path": workspace.path() }),
        ))
        .await;
    let RpcOutcome::Ok(created) = response.outcome else {
        panic!("session.create failed");
    };
    let session: SessionSummary = serde_json::from_value(created).unwrap();
    initial.shutdown().await;
    drop(initial);

    let scope = ScopeId::new("scope-expired-lease").unwrap();
    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 0,
        entries: vec![DrainReviveEntry {
            session_id: session.session_id.clone(),
            swarm_id: None,
            member: None,
            member_state: None,
            scope_id: Some(scope.clone()),
            mesh_replicated: true,
            queued_prompts: vec![],
            pending_work: vec![DrainReviveWork::Prompt {
                revive_op_id: "revive:mesh:expired".to_owned(),
                text: "keep this prompt pending".to_owned(),
                mode: PromptMode::FollowUp,
                expected_epoch: None,
            }],
        }],
    };
    let path = home.path().join(DRAIN_REVIVE_FILENAME);
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let (state, _) = DaemonState::initialize(config).await.unwrap();
    let held = std::fs::read(&path).unwrap();
    let log = std::fs::read(&session.session_path).unwrap();
    let pending = state.pending_sync_revives_snapshot().await;
    assert_eq!(pending[&scope].len(), 1);

    let local = PeerId::from("peer-local");
    let remote = PeerId::from("peer-remote");
    for holder in [&local, &remote] {
        let mut lease = ActiveWriterLease::new_default(1, holder.clone(), 0).unwrap();
        lease.mark_sync_ready();
        lease.observe_clock(lease.expires_at_mono_ms());
        assert!(lease.is_sync_ready() && lease.is_expired());

        let err = state
            .complete_scope_anti_entropy_and_revive(&scope, lease, &local)
            .await
            .expect_err("expired lease must neither apply nor discard queued work");
        assert!(matches!(err, CoreError::InvalidState(msg) if msg.contains("expired")));
        assert_eq!(
            serde_json::to_value(state.pending_sync_revives_snapshot().await).unwrap(),
            serde_json::to_value(&pending).unwrap()
        );
        assert_eq!(
            state.session_disposition(&session.session_id),
            Some(AgentDisposition::Blocked {
                reason: BlockReason::SyncPending
            })
        );
        assert_eq!(std::fs::read(&path).unwrap(), held);
        assert_eq!(std::fs::read(&session.session_path).unwrap(), log);
        assert!(model.requests().is_empty());
    }

    let mut fresh = ActiveWriterLease::new_default(2, remote.clone(), 0).unwrap();
    fresh.mark_sync_ready();
    assert_eq!(
        state
            .complete_scope_anti_entropy_and_revive(&scope, fresh, &local)
            .await
            .unwrap(),
        ScopeSyncReviveOutcome::DiscardedRemoteLeaseHolder {
            holder_peer: remote,
            discarded_count: 1,
        }
    );
    assert!(state.pending_sync_revives_snapshot().await.is_empty());
    assert!(!path.exists());
    assert_eq!(std::fs::read(&session.session_path).unwrap(), log);
    assert!(model.requests().is_empty());
    state.shutdown().await;
}

// =============================================================================
// INT-F2-10: Terminal member (`Stopped`/`Killed`) NEVER resurrected on boot
// even when stale `drain_revive.json` claims `member_state: Some(Working)` (`LB-5`)!
// =============================================================================

#[tokio::test]
async fn int_f2_10_terminal_stopped_member_never_resurrected_even_with_stale_working_manifest() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(None));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1);
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    client1
        .call(
            "swarm.create",
            json!({
                "title": "Terminal Skip Swarm",
                "swarm_id": "sw-int10",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let stopped_sid = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-int10",
                "name": "worker-stopped",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-stopped")["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let killed_sid = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-int10",
                "name": "worker-killed",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-killed")["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client1
        .call(
            "swarm.kill",
            json!({ "swarm_id": "sw-int10", "member": "worker-killed", "force": true }),
        )
        .await
        .expect("kill worker-killed");

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    // Persist `worker-stopped` with terminal `Stopped` state & disposition on disk, while writing
    // a STALE `drain_revive.json` that claims `member_state: Some(Working)` for both!
    let roster_path = home.path().join("swarms/sw-int10/roster.json");
    let mut roster_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&roster_path).expect("read roster"))
            .expect("parse roster");
    roster_json["members"]["worker-stopped"]["state"] = json!("stopped");
    roster_json["members"]["worker-stopped"]["disposition"] =
        json!({ "disposition": "stopped", "reason": "owner stopped" });
    std::fs::write(
        &roster_path,
        serde_json::to_vec_pretty(&roster_json).unwrap(),
    )
    .expect("write roster");

    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 1,
        entries: vec![
            DrainReviveEntry {
                session_id: SessionId::from(stopped_sid.as_str()),
                swarm_id: Some(SwarmId::from("sw-int10")),
                member: Some("worker-stopped".to_owned()),
                member_state: Some(MemberState::Working), // stale lie!
                scope_id: None,
                mesh_replicated: false,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:stale:stopped:0".to_owned(),
                    text: "must-never-resurrect-stopped".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
            DrainReviveEntry {
                session_id: SessionId::from(killed_sid.as_str()),
                swarm_id: Some(SwarmId::from("sw-int10")),
                member: Some("worker-killed".to_owned()),
                member_state: Some(MemberState::Working), // stale lie!
                scope_id: None,
                mesh_replicated: false,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:stale:killed:0".to_owned(),
                    text: "must-never-resurrect-killed".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
        ],
    };
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    std::fs::write(&revive_path, serde_json::to_vec_pretty(&manifest).unwrap())
        .expect("write stale manifest");

    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    wait_for_condition(Duration::from_secs(5), || {
        let p = revive_path.clone();
        async move { !p.exists() }
    })
    .await;

    assert_eq!(
        model2.requests().len(),
        0,
        "LB-5 / INV-W2: Stopped & Killed members MUST NEVER be resurrected on boot"
    );
    let status = client2
        .call("swarm.status", json!({ "swarm_id": "sw-int10" }))
        .await
        .expect("swarm.status");
    assert_eq!(
        status["roster"]["members"]["worker-stopped"]["state"],
        json!("stopped")
    );
    assert_eq!(
        status["roster"]["members"]["worker-killed"]["state"],
        json!("killed")
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");
}

// =============================================================================
// INT-F2-11: `rpc_swarm_kill_recursive(force=false)` `INV-W5` Atomicity
// (`ERR_SUBTREE_ACTIVE` on active turn/task, `DIRTY_WORKSPACE` byte-identical
// rollback of subscriptions, Cards, and dispositions, and clean Step-4 teardown).
// =============================================================================

#[tokio::test]
async fn int_f2_11_recursive_kill_force_false_quiescence_pre_gate_and_inv_w5_rollback() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("active-in-turn-child")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "INV-W5 Swarm",
                "swarm_id": "sw-inv-w5",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let parent_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-inv-w5",
                "requester": "coordinator",
                "name": "lead-a",
                "workspace_mode": "worktree",
                "start": false,
            }),
        )
        .await
        .expect("add lead-a");
    let lead_sid = parent_resp["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let entered = model.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    let child_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-inv-w5",
                "requester": "lead-a",
                "name": "child-1",
                "workspace_mode": "fork",
                "brief": "active-in-turn-child",
                "start": true,
            }),
        )
        .await
        .expect("add child-1");
    let child_sid = child_resp["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let child_wt = std::path::PathBuf::from(
        child_resp["members"][0]["workspace_path"]
            .as_str()
            .unwrap()
            .to_owned(),
    );

    tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("child-1 entered active turn");

    // Arm a barrier subscription on `lead-a` AND post an open Question Card from `child-1` so we
    // can assert 100% byte-identical state across failed `force=false` kills (`INV-W5`)!
    let wait_resp = client
        .call(
            "wait.arm",
            json!({
                "subscription_id": "sub-inv-w5",
                "scope_id": "sw-inv-w5",
                "owner_session_id": lead_sid,
                "owner_member": "lead-a",
                "wait_reason": { "wait_kind": "children" },
                "predicate": {
                    "join": "all_of",
                    "branches": [
                        { "branch_kind": "child", "member": "child-1", "dispatch_epoch": 1 }
                    ],
                    "policy": { "policy": "wait_all_settled" }
                },
                "expires_at_ms": u64::MAX / 2,
            }),
        )
        .await
        .expect("arm barrier on lead-a");
    let sub_id = wait_resp["subscription_id"]
        .as_str()
        .expect("subscription_id")
        .to_owned();

    let card_resp = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-inv-w5",
                "from": "child-1",
                "to": ["user"],
                "title": "Need decision",
                "body": "Pick A or B",
                "kind": { "card_kind": "question", "prompt": "Pick A or B", "allow_freeform": true },
            }),
        )
        .await
        .expect("post open Question Card from child-1");
    let card_id = card_resp["card"]["card_id"]
        .as_str()
        .expect("card_id")
        .to_owned();

    // (a) `swarm.kill(recursive=true, force=false)` while `child-1` is `in_turn`:
    //     MUST fail closed with `ERR_SUBTREE_ACTIVE`, ZERO `Cancelled` entries, ZERO disarmed
    //     subscriptions, ZERO dismissed Cards!
    let active_err = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-inv-w5",
                "requester": "coordinator",
                "member": "lead-a",
                "recursive": true,
                "force": false,
            }),
        )
        .await
        .expect_err("force=false on active subtree must fail closed");
    assert!(
        active_err.to_string().contains("ERR_SUBTREE_ACTIVE"),
        "expected ERR_SUBTREE_ACTIVE, got: {active_err}"
    );

    // Release `child-1`'s turn cleanly -> verify it was NOT cancelled (ZERO `EntryKind::Cancelled`)!
    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(5), || {
        let c = &client;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0)
        }
    })
    .await;

    let child_jsonl_path = home.path().join("swarms/sw-inv-w5/sessions/child-1.jsonl");
    let child_entries = read_session_jsonl(&child_jsonl_path);
    assert!(
        !child_entries
            .iter()
            .any(|e| matches!(e.kind, EntryKind::Cancelled { .. })),
        "ERR_SUBTREE_ACTIVE must write ZERO EntryKind::Cancelled entries: {child_entries:?}"
    );

    // (b) Now subtree is quiescent. Dirty `child-1`'s worktree -> `kill(recursive=true, force=false)`
    //     MUST fail closed with `DIRTY_WORKSPACE` and leave barriers, Cards, and dispositions 100%
    //     byte-identical (`INV-W5`)!
    std::fs::write(child_wt.join("uncommitted.txt"), "precious work\n").expect("dirty child-1");

    let barriers_before = running.state().active_barriers_snapshot();
    let cards_before = client
        .call("card.list", json!({ "swarm_id": "sw-inv-w5" }))
        .await
        .expect("card.list before");
    let disp_lead_before = running
        .state()
        .session_disposition(&SessionId::from(lead_sid.as_str()));
    let disp_child_before = running
        .state()
        .session_disposition(&SessionId::from(child_sid.as_str()));

    let dirty_err = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-inv-w5",
                "requester": "coordinator",
                "member": "lead-a",
                "recursive": true,
                "force": false,
            }),
        )
        .await
        .expect_err("dirty child must fail closed with DIRTY_WORKSPACE");
    assert!(
        dirty_err.to_string().contains("uncommitted")
            || dirty_err
                .to_string()
                .contains(&error_codes::DIRTY_WORKSPACE.to_string()),
        "expected dirty workspace error, got: {dirty_err}"
    );

    assert_eq!(
        running.state().active_barriers_snapshot(),
        barriers_before,
        "INV-W5: barriers must be 100% identical after dirty rollback"
    );
    let cards_after_dirty = client
        .call("card.list", json!({ "swarm_id": "sw-inv-w5" }))
        .await
        .expect("card.list after dirty");
    assert_eq!(
        cards_after_dirty, cards_before,
        "INV-W5: open Cards must be 100% identical after dirty rollback"
    );
    assert_eq!(
        running
            .state()
            .session_disposition(&SessionId::from(lead_sid.as_str())),
        disp_lead_before
    );
    assert_eq!(
        running
            .state()
            .session_disposition(&SessionId::from(child_sid.as_str())),
        disp_child_before
    );

    // Verify `terminating` was cleanly rolled back (we can still run a prompt on `lead-a`!).
    client
        .call(
            "session.prompt",
            json!({ "session_id": lead_sid, "text": "still alive after rollback", "wait": true }),
        )
        .await
        .expect("lead-a must remain usable after dirty rollback");

    // (c) Clean `child-1` and re-run `kill(recursive=true, force=false)` -> Step 4 succeeds,
    //     disarms `lead-a`'s barrier (`DisarmReason::Teardown`), and dismisses `child-1`'s orphaned
    //     Question Card!
    std::fs::remove_file(child_wt.join("uncommitted.txt")).expect("clean child-1");
    let kill_ok = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-inv-w5",
                "requester": "coordinator",
                "member": "lead-a",
                "recursive": true,
                "force": false,
            }),
        )
        .await
        .expect("clean recursive kill ok");
    assert_eq!(kill_ok["killed_members"].as_array().unwrap().len(), 2);

    let barriers_after_kill = running.state().active_barriers_snapshot();
    assert_eq!(
        barriers_after_kill.get(&sub_id).map(|b| &b.status),
        Some(&BarrierStatus::Disarmed {
            reason: DisarmReason::Teardown
        }),
        "Step 4 must disarm killed member's barrier subscription with DisarmReason::Teardown"
    );

    let card_after = client
        .call(
            "card.get",
            json!({ "swarm_id": "sw-inv-w5", "card_id": card_id }),
        )
        .await
        .expect("card.get");
    let card_state: CardLifecycleState =
        serde_json::from_value(card_after["card"]["state"].clone()).expect("parse card state");
    assert_ne!(
        card_state,
        CardLifecycleState::Open,
        "Step 4 must dismiss orphaned Question Card authored by killed member"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

// =============================================================================
// End-to-End `drain_upgrade_integration` Scenario:
// 1 real `ConfirmedWedged` subprocess worker (dirty worktree) + 1 healthy active
// worker under `DrainPolicy::EvictStuckThenInterruptActive` (testing wire alias
// `"evict_stuck_then_wait"`) -> wedged worker evicted EARLY in Phase 1 with
// captured `ForensicBundle` & non-mutating `[D35]` salvage ref, healthy worker
// finishes cleanly in Phase 1, 0 orphan OS processes, 0 duplicate revives after
// daemon restart!
// =============================================================================

#[cfg(target_os = "linux")]
#[tokio::test]
async fn e2e_drain_evict_stuck_then_interrupt_active_wedged_and_healthy_workers() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Configure fast real-OS watchdog thresholds strictly for this test so a real stdin-blocked
    // subprocess (`cat`) reaches `ConfirmedWedged` deterministically in <1s.
    let mut wd_cfg = SubprocessWatchdogConfig::default();
    wd_cfg.liveness.stdin_confirm_windows = 2;
    wd_cfg.liveness.suspect_windows = 1;
    wd_cfg.liveness.suspect_duration_ms = 50;
    wd_cfg.liveness.confirm_windows = 2;
    wd_cfg.liveness.confirm_duration_ms = 100;

    let clock = Arc::new(SystemClock);
    let rng = Arc::new(SystemRng);
    let os_runner = Arc::new(
        OsProcessRunner::new(home.path().join("logs"), clock, rng).with_watchdog_config(
            home.path(),
            wd_cfg,
            50,
        ),
    );

    let model1 = Arc::new(GatedModelClient::new(Some("healthy-worker-turn")));
    let pid_file = home.path().join("wedged_worker.pid");
    // Real futex-deadlocked subprocess writing a dirty file then deadlocking on a non-reentrant
    // mutex (`futex_wait_queue` -> real Linux `/proc` sampler classifies `ConfirmedWedged`)!
    let wedged_cmd = format!(
        "echo $$ > '{}'; echo important-wedged-wip > wedged_wip.txt; exec python3 -c 'import threading; l=threading.Lock(); l.acquire(); l.acquire()'",
        pid_file.display()
    );
    model1.push_script(
        "wedged-worker-turn",
        Ok(tool_call_events(
            "call-wedged-cat",
            json!({ "command": wedged_cmd, "wait_ms": 60_000 }),
        )),
    );
    model1.push_script(
        "healthy-worker-turn",
        Ok(ok_text_events("healthy worker finished cleanly in Phase 1")),
    );

    let cfg1 = DaemonConfig::for_home_dir(home.path())
        .with_model(model1.clone())
        .with_os_process(Arc::clone(&os_runner));
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    client1
        .call(
            "swarm.create",
            json!({
                "title": "E2E Two-Tier Drain Swarm",
                "swarm_id": "sw-e2e-drain",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    // 1. Spawn `worker-wedged` in an isolated git worktree.
    let wedged_add = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-e2e-drain",
                "name": "worker-wedged",
                "workspace_mode": "worktree",
                "brief": "wedged-worker-turn",
                "start": true,
            }),
        )
        .await
        .expect("add worker-wedged");
    let wedged_sid = SessionId::from(wedged_add["members"][0]["session_id"].as_str().unwrap());
    let wedged_wt = std::path::PathBuf::from(
        wedged_add["members"][0]["workspace_path"]
            .as_str()
            .unwrap()
            .to_owned(),
    );

    // 2. Spawn `worker-healthy` held in an active model turn.
    let healthy_entered = model1.entered_notify.notified();
    tokio::pin!(healthy_entered);
    healthy_entered.as_mut().enable();

    client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-e2e-drain",
                "name": "worker-healthy",
                "workspace_mode": "inherit",
                "brief": "healthy-worker-turn",
                "start": true,
            }),
        )
        .await
        .expect("add worker-healthy");

    tokio::time::timeout(Duration::from_secs(5), healthy_entered)
        .await
        .expect("worker-healthy entered turn");

    // Wait until `worker-wedged`'s real OS subprocess wrote its PID & dirty file AND the real
    // `/proc` sampler classified it as `ConfirmedWedged`!
    let wedged_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if pid_file.exists() && wedged_wt.join("wedged_wip.txt").exists() {
            if let Some(reg) = os_runner.watchdog_registry() {
                reg.sample_now_sync();
            }
            if os_runner
                .snapshot_health(&wedged_sid)
                .is_some_and(|h| h.tier == LivenessTier::ConfirmedWedged)
            {
                break;
            }
        }
        if tokio::time::Instant::now() >= wedged_deadline {
            panic!(
                "timed out waiting for ConfirmedWedged: pid_exists={} dirty_exists={} health={:?}",
                pid_file.exists(),
                wedged_wt.join("wedged_wip.txt").exists(),
                os_runner.snapshot_health(&wedged_sid),
            );
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let wedged_pid: i32 = std::fs::read_to_string(&pid_file)
        .expect("read wedged pid")
        .trim()
        .parse()
        .expect("parse wedged pid");

    // 3. Invoke `daemon.drain` using the wire alias `"evict_stuck_then_wait"` (resolving to
    //    `DrainPolicy::EvictStuckThenInterruptActive`).
    let sock = running1.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect drain");
        c.call(
            "daemon.drain",
            json!({ "policy": "evict_stuck_then_wait", "timeout_ms": 15_000 }),
        )
        .await
    });

    // WHILE `worker-healthy` is STILL held in Phase 1, `worker-wedged` MUST be evicted EARLY
    // with captured `ForensicBundle` and non-mutating `[D35]` salvage ref!
    wait_for_condition(Duration::from_secs(10), || {
        let st = running1.state();
        let sid = wedged_sid.clone();
        async move {
            st.drain_controller()
                .evicted_sessions_snapshot()
                .get(&sid)
                .is_some_and(|ev| ev.evicted)
        }
    })
    .await;

    let ev_snap = running1
        .state()
        .drain_controller()
        .evicted_sessions_snapshot();
    let wedged_ev = ev_snap.get(&wedged_sid).expect("wedged eviction record");
    assert!(wedged_ev.evicted, "wedged worker must be evicted early");
    assert!(
        wedged_ev.forensic.is_some(),
        "wedged worker early eviction must capture immutable ForensicBundle"
    );
    assert!(
        wedged_ev.salvage_ref.is_some(),
        "wedged worker early eviction must capture non-mutating [D35] salvage_ref"
    );
    assert!(
        wedged_wt.join("wedged_wip.txt").exists(),
        "[D35] dirty file in wedged worker's worktree must remain untouched"
    );
    assert_eq!(
        running1.state().drain_controller().snapshot().phase,
        DrainPhase::Phase1Cooperative,
        "drain must still be in Phase1Cooperative letting worker-healthy finish cleanly"
    );
    // Confirm wedged OS PID is already dead!
    let wedged_still_alive = unsafe { libc::kill(wedged_pid, 0) } == 0;
    assert!(
        !wedged_still_alive,
        "wedged subprocess PID {wedged_pid} must be dead (0 orphan processes)"
    );

    // 4. Release `worker-healthy` so it finishes cleanly in Phase 1!
    model1.release_notify.notify_waiters();

    let drain_resp = tokio::time::timeout(Duration::from_secs(10), drain_task)
        .await
        .expect("drain join")
        .expect("drain task")
        .expect("drain rpc");
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(
        drain_resp["policy"],
        json!("evict_stuck_then_interrupt_active")
    );
    assert_eq!(drain_resp["active_turns"], json!(0));
    assert_eq!(drain_resp["running_tasks"], json!(0));

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    // Verify `drain_revive.json` v2 has `DrainResumed` with `[D35]` salvage ref for `worker-wedged`
    // and ZERO `drain_revive_applied.json`.
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    let saved_manifest = std::fs::read_to_string(&revive_path).expect("read drain_revive.json");
    let manifest: DrainReviveManifest =
        serde_json::from_str(&saved_manifest).expect("parse drain_revive.json");
    assert_eq!(manifest.version, 2);
    assert!(
        manifest.entries.iter().any(|e| {
            e.session_id == wedged_sid
                && e.pending_work.iter().any(|w| {
                    matches!(
                        w,
                        DrainReviveWork::DrainResumed {
                            phase: DrainInterruptPhase::MidToolInterrupted,
                            salvage_ref: Some(_),
                            ..
                        }
                    )
                })
        }),
        "drain_revive.json must record DrainResumed + salvage_ref for evicted wedged worker: {:?}",
        manifest.entries
    );
    assert!(!home.path().join("drain_revive_applied.json").exists());

    // 5. Boot Daemon #2 -> `worker-wedged` revives with its `DrainResumed` notice!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        let c = &client2;
        async move {
            let revived = m.requests().iter().any(|r| {
                let txt = GatedModelClient::request_text(r);
                txt.contains("Wedged subprocess evicted early") && txt.contains("[D35] salvage")
            });
            let idle = c
                .call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0);
            revived && idle
        }
    })
    .await;

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");

    // 6. Replay `drain_revive.json` on Daemon #3 -> 0 duplicate revives!
    std::fs::write(&revive_path, &saved_manifest).expect("replay manifest");
    let model3 = Arc::new(GatedModelClient::new(None));
    let cfg3 = DaemonConfig::for_home_dir(home.path()).with_model(model3.clone());
    let running3 = DaemonServer::bind(cfg3).await.expect("bind #3").spawn();

    wait_for_condition(Duration::from_secs(5), || {
        let p = revive_path.clone();
        async move { !p.exists() }
    })
    .await;

    assert_eq!(
        model3.requests().len(),
        0,
        "0 duplicate revives on post-restart manifest replay"
    );
    running3.shutdown().await.expect("shutdown #3");
}

// ============================================================================
// ADR 0015 Review Fix-Round Regressions (MF-1, MF-2, MF-3, MF-4)
// ============================================================================

/// `ProcessRunner` simulating an unkillable D-state background task whose `kill_task` returns
/// `Ok(())` while its `TaskState` stays `Running`, proving MF-1 (`begin_or_await_for_shutdown`
/// MUST NOT overwrite an already-persisted Phase-3 `drain_revive.json` or wipe `salvage_refs`).
struct DStateStragglerProcessRunner {
    tasks: Mutex<BTreeMap<TaskId, TaskInfo>>,
}

impl DStateStragglerProcessRunner {
    fn new() -> Self {
        Self {
            tasks: Mutex::new(BTreeMap::new()),
        }
    }
}

#[async_trait]
impl ProcessRunner for DStateStragglerProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        _output_tx: Option<futures::channel::mpsc::UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        if req.background {
            let info = self.spawn_background(req).await?;
            return Ok(BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: info.log_path.clone(),
                backgrounded_task: Some(info),
                cancelled: false,
                direnv_notice: None,
            });
        }
        Ok(BashRunResult {
            exit_code: Some(0),
            tail_output: "ok".to_string(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        })
    }

    async fn spawn_background(&self, req: BashRunRequest) -> CoreResult<TaskInfo> {
        let task_id = TaskId::from("task-dstate-straggler");
        let info = TaskInfo {
            id: task_id.clone(),
            session_id: req.session_id,
            command: req.command,
            cwd: req.cwd,
            state: TaskState::Running,
            started_at_ms: 1,
            finished_at_ms: None,
            log_path: Some("/tmp/dstate-straggler.log".to_string()),
        };
        self.tasks.lock().unwrap().insert(task_id, info.clone());
        Ok(info)
    }

    async fn task_status(&self, task_id: &TaskId) -> CoreResult<TaskInfo> {
        self.tasks
            .lock()
            .unwrap()
            .get(task_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}' not found")))
    }

    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
        // Deliberately leave `TaskState::Running` to simulate an unkillable D-state survivor.
        Ok(())
    }

    async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }
}

/// Regression MF-1: `begin_or_await_for_shutdown` MUST return the completed Phase-3 snapshot
/// verbatim without re-running drain or overwriting `drain_revive.json` / `salvage_refs` even
/// when a D-state/straggler survivor leaves `running_tasks > 0`.
#[tokio::test]
async fn reg_mf1_shutdown_preserves_phase3_manifest_and_salvage_on_straggler() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("gated-mf1-turn")));
    model.push_script(
        "spawn-dstate-bg",
        Ok(tool_call_events(
            "call-dstate-bg",
            json!({ "command": "dstate-io", "background": true }),
        )),
    );
    model.push_script("spawn-dstate-bg", Ok(ok_text_events("bg spawned")));

    let straggler_runner = Arc::new(DStateStragglerProcessRunner::new());
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_process(straggler_runner);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "mf1",
                "swarm_id": "sw-mf1",
                "base_repo_path": repo.path().display().to_string(),
            }),
        )
        .await
        .expect("create swarm");
    let spawned = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mf1",
                "requester": "coordinator",
                "name": "worker-1",
                "workspace_mode": "worktree",
                "start": false,
            }),
        )
        .await
        .expect("add worker-1");
    let worker_sid = spawned["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let wt_path = PathBuf::from(spawned["members"][0]["workspace_path"].as_str().unwrap());

    // First turn spawns the unkillable D-state background task.
    client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "spawn-dstate-bg",
            }),
        )
        .await
        .expect("send bg spawn turn");
    wait_for_condition(Duration::from_secs(5), || {
        let c = &client;
        async move {
            let info = c.call("daemon.info", json!({})).await.ok();
            info.as_ref().and_then(|v| v["active_turns"].as_u64()) == Some(0)
                && info
                    .as_ref()
                    .and_then(|v| v["running_tasks"].as_u64())
                    .unwrap_or(0)
                    >= 1
        }
    })
    .await;

    // Dirty the worktree and start a gated active turn so Phase 2 interrupts + salvages it!
    std::fs::write(wt_path.join("wip_mf1.txt"), "precious-wip\n").expect("write dirty file");
    let entered = model.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "gated-mf1-turn",
            }),
        )
        .await
        .expect("send gated turn");
    entered.await;

    let drain_resp = client
        .call(
            "daemon.drain",
            json!({
                "policy": "evict_stuck_then_interrupt_active",
                "timeout_ms": 50,
            }),
        )
        .await
        .expect("drain phase 3");
    let state = running.state();
    let orig_drain_id = drain_resp["drain_id"].as_u64().unwrap();
    let orig_revive_count = drain_resp["revive_count"].as_u64().unwrap();
    let orig_salvage_refs = state.drain_controller().salvage_refs_snapshot();
    assert!(orig_revive_count >= 1, "expected >=1 revive entry");
    assert!(
        !orig_salvage_refs.is_empty(),
        "expected [D35] salvage ref from Phase 2"
    );
    assert!(
        drain_resp["running_tasks"].as_u64().unwrap_or(0) >= 1,
        "expected D-state straggler task to remain Running after Phase 3"
    );

    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    let manifest_bytes_before = std::fs::read(&revive_path).expect("read Phase-3 manifest");

    // Trigger SIGTERM shutdown coordination AFTER Phase 3 completed with `running_tasks >= 1`!
    let shutdown_snap = state
        .drain_controller()
        .begin_or_await_for_shutdown(
            Arc::clone(&state),
            DrainPolicy::EvictStuckThenInterruptActive,
            250,
        )
        .await;

    assert_eq!(
        shutdown_snap.drain_id, orig_drain_id,
        "MF-1: shutdown MUST NOT start a second drain after Phase 3 already completed"
    );
    assert_eq!(
        shutdown_snap.revive_count as u64, orig_revive_count,
        "MF-1: revive_count must be preserved"
    );
    let after_salvage_refs = state.drain_controller().salvage_refs_snapshot();
    assert_eq!(
        after_salvage_refs, orig_salvage_refs,
        "MF-1: salvage_refs must NOT be wiped"
    );
    let manifest_bytes_after = std::fs::read(&revive_path).expect("manifest still present");
    assert_eq!(
        manifest_bytes_before, manifest_bytes_after,
        "MF-1: drain_revive.json must remain byte-identical"
    );

    model.release_notify.notify_waiters();
    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Regression MF-2: `cancel_drain` awaits the in-flight drain task in `task_slot` before
/// unlinking `drain_revive.json` (and `StrictWait` re-checks cancellation before writing),
/// and a subsequent `start_or_attach` acquires `task_slot` before mutating `inner`.
#[tokio::test]
async fn reg_mf2_cancel_drain_awaits_task_slot_and_blocks_late_manifest_write() {
    let home = tempfile::tempdir().expect("home tempdir");
    let ws = tempfile::tempdir().expect("ws tempdir");

    let model = Arc::new(GatedModelClient::new(Some("in-flight turn for MF-2")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client1 = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect #1");
    let client2 = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect #2");

    let created = client1
        .call(
            "session.create",
            json!({ "workspace_path": ws.path().display().to_string() }),
        )
        .await
        .expect("create session");
    let sid = created["session_id"].as_str().unwrap().to_string();

    let entered = model.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "in-flight turn for MF-2" }),
        )
        .await
        .expect("send turn");
    entered.await;

    // Start StrictWait drain (waiting in Phase 1).
    let sock = running.socket_path().to_path_buf();
    let drain1_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("c");
        c.call(
            "daemon.drain",
            json!({ "policy": "strict_wait", "timeout_ms": 10_000 }),
        )
        .await
    });

    wait_for_condition(Duration::from_secs(3), || {
        let st = running.state();
        async move { st.drain_controller().snapshot().phase == DrainPhase::Phase1Cooperative }
    })
    .await;

    // Release the turn AND cancel drain #1 simultaneously (the exact MF-2 race window!).
    model.release_notify.notify_waiters();
    let cancel_resp = client2
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": 1 }),
        )
        .await
        .expect("cancel_drain");
    assert_eq!(cancel_resp["cancelled"].as_bool(), Some(true));

    let drain1_snap = drain1_task.await.expect("join drain1").expect("drain1 rpc");
    assert_eq!(drain1_snap["phase"].as_str(), Some("cancelled"));

    // Even after letting any stray scheduled tasks run, `drain_revive.json` MUST NOT exist!
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !home.path().join("drain_revive.json").exists(),
        "MF-2: cancelled StrictWait task must never write a late drain_revive.json"
    );

    // Immediately starting drain #2 must cleanly succeed with `drain_id == 2`.
    let drain2_snap = client2
        .call(
            "daemon.drain",
            json!({ "policy": "strict_wait", "timeout_ms": 2_000 }),
        )
        .await
        .expect("drain #2");
    assert_eq!(drain2_snap["drain_id"].as_u64(), Some(2));
    assert_eq!(drain2_snap["phase"].as_str(), Some("complete"));

    drop(client1);
    drop(client2);
    running.shutdown().await.expect("shutdown");
}

/// Regression MF-3: Once scope anti-entropy completes, `Blocked(SyncPending)` MUST be cleared to
/// `Idle { implicit: true, .. }` in BOTH `session_dispositions` AND persisted `swarm.json` member
/// disposition — both when discarded for a remote lease holder AND when local CAS is a no-op!
#[tokio::test]
async fn reg_mf3_anti_entropy_clears_sync_pending_on_discard_and_local_noop() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Boot #1: create swarm with two members and commit a completed turn on `m-local-noop` so
    // its stale `expected_head_id` will be a CAS no-op on boot #2.
    let model1 = Arc::new(GatedModelClient::new(None));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1);
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    client1
        .call(
            "swarm.create",
            json!({
                "title": "mf3",
                "swarm_id": "sw-mf3",
                "base_repo_path": repo.path().display().to_string(),
            }),
        )
        .await
        .expect("create swarm");
    let s_remote = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mf3",
                "requester": "coordinator",
                "name": "m-remote",
                "workspace_mode": "worktree",
                "start": false,
            }),
        )
        .await
        .expect("add m-remote");
    let sid_remote = SessionId::from(s_remote["members"][0]["session_id"].as_str().unwrap());

    let s_noop = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mf3",
                "requester": "coordinator",
                "name": "m-local-noop",
                "workspace_mode": "worktree",
                "start": false,
            }),
        )
        .await
        .expect("add m-local-noop");
    let sid_noop = SessionId::from(s_noop["members"][0]["session_id"].as_str().unwrap());

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid_noop, "text": "already finished turn" }),
        )
        .await
        .expect("send m-local-noop");
    wait_for_condition(Duration::from_secs(5), || {
        let c = &client1;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0)
        }
    })
    .await;

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    // Persist a mesh-replicated `drain_revive.json` with BOTH members.
    let scope_remote = ScopeId::new("scope-mf3-remote").unwrap();
    let scope_local = ScopeId::new("scope-mf3-local").unwrap();
    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 1_700_000_000_000,
        entries: vec![
            DrainReviveEntry {
                session_id: sid_remote.clone(),
                swarm_id: Some(SwarmId::from("sw-mf3")),
                member: Some("m-remote".to_string()),
                member_state: Some(MemberState::Working),
                mesh_replicated: true,
                scope_id: Some(scope_remote.clone()),
                queued_prompts: Vec::new(),
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "mf3-remote-op-1".to_string(),
                    text: "would run on remote lease holder".to_string(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
            DrainReviveEntry {
                session_id: sid_noop.clone(),
                swarm_id: Some(SwarmId::from("sw-mf3")),
                member: Some("m-local-noop".to_string()),
                member_state: Some(MemberState::Working),
                mesh_replicated: true,
                scope_id: Some(scope_local.clone()),
                queued_prompts: Vec::new(),
                pending_work: vec![DrainReviveWork::RunExistingHead {
                    // Superseded head id -> CAS will cleanly skip dispatch!
                    expected_head_id: Some(EntryId::from("ent-superseded-head")),
                    revive_op_id: "mf3-local-noop-op-1".to_string(),
                }],
            },
        ],
    };
    std::fs::write(
        home.path().join("drain_revive.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");

    // Boot #2: `DaemonServer::bind` runs `apply_drain_revive_manifest()` -> both members held in
    // `Blocked(SyncPending)`.
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2);
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let state2 = running2.state();

    assert_eq!(
        state2.session_disposition(&sid_remote),
        Some(AgentDisposition::Blocked {
            reason: BlockReason::SyncPending
        })
    );
    assert_eq!(
        state2.session_disposition(&sid_noop),
        Some(AgentDisposition::Blocked {
            reason: BlockReason::SyncPending
        })
    );

    let local_peer = PeerId::parse("peer-local-mf3").unwrap();
    let remote_peer = PeerId::parse("peer-remote-mf3").unwrap();

    // 1. Remote lease holder -> discarded, BOTH session + persisted swarm disposition cleared!
    let mut remote_lease = ActiveWriterLease::new_default(1, remote_peer.clone(), 100).unwrap();
    remote_lease.enter_sync_pending();
    remote_lease.mark_sync_ready();
    let out_remote = state2
        .complete_scope_anti_entropy_and_revive(&scope_remote, remote_lease, &local_peer)
        .await
        .expect("complete remote scope");
    assert_eq!(
        out_remote,
        ScopeSyncReviveOutcome::DiscardedRemoteLeaseHolder {
            holder_peer: remote_peer,
            discarded_count: 1,
        }
    );
    assert!(
        matches!(
            state2.session_disposition(&sid_remote),
            Some(AgentDisposition::Idle { implicit: true, .. })
        ),
        "MF-3: session disposition must clear SyncPending on remote discard, got {:?}",
        state2.session_disposition(&sid_remote)
    );

    // 2. Local lease holder with CAS no-op -> skipped, BOTH session + persisted swarm disposition cleared!
    let mut local_lease = ActiveWriterLease::new_default(1, local_peer.clone(), 100).unwrap();
    local_lease.enter_sync_pending();
    local_lease.mark_sync_ready();
    let out_local = state2
        .complete_scope_anti_entropy_and_revive(&scope_local, local_lease, &local_peer)
        .await
        .expect("complete local scope");
    assert_eq!(
        out_local,
        ScopeSyncReviveOutcome::AppliedLocalLeaseHolder {
            applied_count: 0,
            skipped_count: 1,
        }
    );
    assert!(
        matches!(
            state2.session_disposition(&sid_noop),
            Some(AgentDisposition::Idle { implicit: true, .. })
        ),
        "MF-3: session disposition must clear SyncPending on CAS no-op, got {:?}",
        state2.session_disposition(&sid_noop)
    );

    // Verify persisted `roster.json` on disk ALSO cleared BOTH members out of `Blocked(SyncPending)`!
    let roster_json: Value = serde_json::from_str(
        &std::fs::read_to_string(
            home.path()
                .join("swarms")
                .join("sw-mf3")
                .join("roster.json"),
        )
        .expect("read roster.json"),
    )
    .expect("parse roster.json");
    for member_name in ["m-remote", "m-local-noop"] {
        let disp = &roster_json["members"][member_name]["disposition"];
        assert_eq!(
            disp["disposition"].as_str(),
            Some("idle"),
            "MF-3: persisted roster.json disposition for '{member_name}' must be cleared to idle, got {disp}"
        );
    }

    running2.shutdown().await.expect("shutdown #2");
}

/// Deterministic `WorkspaceBackend` wrapper that invokes a one-shot hook inside
/// `is_dirty_with_merged_refs` (Step 3c of `rpc_swarm_kill_recursive(force=false)`) to simulate
/// an initially-unloaded descendant session being concurrently loaded before Step 3d (`MF-4`).
type AsyncHook =
    Box<dyn FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

struct HookWorkspaceBackend {
    inner: Arc<dyn WorkspaceBackend>,
    on_dirty_check: Arc<Mutex<Option<AsyncHook>>>,
}

#[async_trait]
impl WorkspaceBackend for HookWorkspaceBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        self.inner.detect(repo_path).await
    }
    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner.create(repo_path, name, mode).await
    }
    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, new_name).await
    }
    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.inner.is_dirty(handle).await
    }
    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        let cb = self
            .on_dirty_check
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(f) = cb {
            f().await;
        }
        self.inner
            .is_dirty_with_merged_refs(handle, extra_merged_refs)
            .await
    }
    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.inner.remove(handle, force).await
    }
    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        self.inner
            .remove_with_merged_refs(handle, force, extra_merged_refs)
            .await
    }
    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        self.inner.salvage(handle).await
    }
}

/// Regression MF-4: `swarm.kill(recursive=true, force=false)` MUST fail closed with
/// `ERR_SUBTREE_ACTIVE` (and roll back `terminating = false` on already-frozen targets) if an
/// initially-unloaded descendant session is concurrently loaded into `self.sessions` between
/// Step 2 and Step 3d.
#[tokio::test]
async fn reg_mf4_recursive_kill_force_false_rejects_concurrently_loaded_unloaded_target() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Boot #1: create `sw-mf4` with `lead` -> `child-unloaded`, then shut down so NEITHER is in
    // `self.sessions` on boot #2.
    {
        let model1 = Arc::new(GatedModelClient::new(None));
        let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1);
        let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
        let c1 = RpcClient::connect_unix(running1.socket_path())
            .await
            .expect("connect #1");
        c1.call(
            "swarm.create",
            json!({
                "title": "mf4",
                "swarm_id": "sw-mf4",
                "base_repo_path": repo.path().display().to_string(),
            }),
        )
        .await
        .expect("create swarm");
        c1.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mf4",
                "requester": "coordinator",
                "name": "lead",
                "workspace_mode": "worktree",
                "start": false,
            }),
        )
        .await
        .expect("add lead");
        c1.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mf4",
                "requester": "lead",
                "name": "child-unloaded",
                "workspace_mode": "fork",
                "start": false,
            }),
        )
        .await
        .expect("add child-unloaded");
        drop(c1);
        running1.shutdown().await.expect("shutdown #1");
    }

    // Boot #2 with `HookWorkspaceBackend`: load ONLY `lead` (leaving `child-unloaded` unloaded!),
    // and arm the Step-3c dirty-check hook to concurrently load `child-unloaded` via `swarm.send`!
    let hook_slot: Arc<Mutex<Option<AsyncHook>>> = Arc::new(Mutex::new(None));
    let hook_ws = Arc::new(HookWorkspaceBackend {
        inner: Arc::new(epsilon_workspace::GitWorktreeBackend::new()),
        on_dirty_check: Arc::clone(&hook_slot),
    });

    let model2 = Arc::new(GatedModelClient::new(Some(
        "concurrent wake during kill pre-gate",
    )));
    let cfg2 = DaemonConfig::for_home_dir(home.path())
        .with_model(model2.clone())
        .with_workspace(hook_ws);
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    // Discover `child-unloaded`'s session_id from `swarm.status` WITHOUT loading it into `sessions`.
    let info_before = client
        .call("swarm.status", json!({ "swarm_id": "sw-mf4" }))
        .await
        .expect("swarm.status");
    let child_sid = info_before["roster"]["members"]["child-unloaded"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Arm Step-3c hook: right after Step 3a freezes loaded targets (`child-unloaded` is NOT yet in
    // `sessions`), concurrently prompt `child-unloaded` so it loads into `self.sessions`!
    let sock_for_hook = running2.socket_path().to_path_buf();
    let entered_for_hook = Arc::clone(&model2.entered_notify);
    *hook_slot.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            let entered = entered_for_hook.notified();
            tokio::pin!(entered);
            entered.as_mut().enable();
            let c = RpcClient::connect_unix(&sock_for_hook)
                .await
                .expect("hook connect");
            c.call(
                "session.prompt",
                json!({
                    "session_id": child_sid,
                    "text": "concurrent wake during kill pre-gate",
                }),
            )
            .await
            .expect("hook session.prompt");
            entered.await;
        })
    }));

    // Attempt non-force recursive kill of `lead` -> MUST fail closed with `ERR_SUBTREE_ACTIVE`!
    let kill_err = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-mf4",
                "member": "lead",
                "requester": "coordinator",
                "recursive": true,
                "force": false,
            }),
        )
        .await
        .expect_err("MF-4: non-force kill must reject concurrently loaded unloaded target");
    assert!(
        kill_err.to_string().contains("ERR_SUBTREE_ACTIVE"),
        "expected ERR_SUBTREE_ACTIVE, got: {kill_err}"
    );

    // Release the concurrent turn and verify BOTH `lead` and `child-unloaded` remain alive & usable!
    model2.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(5), || {
        let c = &client;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0)
        }
    })
    .await;

    let status = client
        .call("swarm.status", json!({ "swarm_id": "sw-mf4" }))
        .await
        .expect("swarm.status");
    for name in ["lead", "child-unloaded"] {
        let m = &status["roster"]["members"][name];
        assert!(
            !matches!(m["state"].as_str(), Some("killed") | Some("stopped")),
            "MF-4: '{name}' must remain alive after rollback, got state {:?}",
            m["state"]
        );
        assert!(
            PathBuf::from(m["workspace_path"].as_str().unwrap()).exists(),
            "MF-4: '{name}' worktree must remain intact"
        );
    }

    drop(client);
    running2.shutdown().await.expect("shutdown #2");
}

/// QUEUE-06 regression: graceful drain + restart with two pending follow-ups `F1` and `F2`
/// MUST dispatch them as two separate turns (`F1 -> reply1 -> F2 -> reply2`), matching an
/// uninterrupted run rather than appending both before running only the last head.
#[tokio::test]
async fn regression_queue06_graceful_restart_dispatches_queued_followups_individually() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Boot #1: start a gated turn, queue F1 and F2 as follow-ups, begin graceful drain,
    // release the active turn so it finishes cleanly while F1 & F2 stay queued for revive.
    let model1 = Arc::new(GatedModelClient::new(Some("seed-turn")));
    model1.push_script("seed-turn", Ok(ok_text_events("reply-seed")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    let sid = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "queue06" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let entered = model1.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-turn", "wait": false }),
        )
        .await
        .expect("submit seed-turn");
    tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("seed-turn entered streaming");

    // Enqueue two separate follow-ups F1 and F2 while seed-turn is active.
    client1
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "followup-one",
                "mode": "follow_up",
                "wait": false,
            }),
        )
        .await
        .expect("queue F1");
    client1
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "followup-two",
                "mode": "follow_up",
                "wait": false,
            }),
        )
        .await
        .expect("queue F2");

    // Start strict_wait drain concurrently, wait until daemon reports draining, then release seed-turn.
    let sock1 = running1.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock1).await.expect("drain client");
        c.call(
            "daemon.drain",
            json!({ "policy": "strict_wait", "timeout_ms": 5_000 }),
        )
        .await
        .expect("daemon.drain")
    });
    wait_for_condition(Duration::from_secs(5), || {
        let c = &client1;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["draining"].as_bool())
                == Some(true)
        }
    })
    .await;

    model1.release_notify.notify_waiters();
    let drain_resp = drain_task.await.expect("join drain");
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(
        model1.requests().len(),
        1,
        "boot #1 must only execute seed-turn before draining"
    );

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    // Boot #2: revive pending follow-ups F1 and F2 with distinct scripted replies.
    let model2 = Arc::new(GatedModelClient::new(None));
    model2.push_script("followup-one", Ok(ok_text_events("reply-one")));
    model2.push_script("followup-two", Ok(ok_text_events("reply-two")));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    // Wait for revive to settle completely.
    wait_for_condition(Duration::from_secs(5), || {
        let m = model2.clone();
        let c = &client2;
        async move {
            !m.requests().is_empty()
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let reqs2 = model2.requests();
    assert_eq!(
        reqs2.len(),
        2,
        "QUEUE-06: revive must dispatch F1 and F2 as two separate model turns, got {} request(s)",
        reqs2.len()
    );
    let req0_text = GatedModelClient::request_text(&reqs2[0]);
    let req1_text = GatedModelClient::request_text(&reqs2[1]);
    assert!(
        req0_text.contains("followup-one") && !req0_text.contains("followup-two"),
        "QUEUE-06: turn 1 must contain F1 without F2, got:\n{req0_text}"
    );
    assert!(
        req1_text.contains("followup-one")
            && req1_text.contains("reply-one")
            && req1_text.contains("followup-two"),
        "QUEUE-06: turn 2 must contain F1, reply-one, and F2, got:\n{req1_text}"
    );

    // Inspect persisted JSONL order: seed -> reply-seed -> F1 -> reply-one -> F2 -> reply-two.
    let project_key = epsilon_daemon::project_key_for_workspace(&repo.path().to_string_lossy());
    let jsonl_path = home
        .path()
        .join("sessions")
        .join(&project_key)
        .join(format!("{sid}.jsonl"));
    let entries = read_session_jsonl(&jsonl_path);
    let sequence: Vec<String> = entries
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::UserMessage { text, .. } => Some(format!("U:{text}")),
            EntryKind::AssistantTurn { parts, .. } => {
                let text = parts
                    .iter()
                    .filter_map(|p| match p {
                        epsilon_proto::AssistantPart::Text { text, .. } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<String>();
                Some(format!("A:{text}"))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        sequence,
        vec![
            "U:seed-turn",
            "A:reply-seed",
            "U:followup-one",
            "A:reply-one",
            "U:followup-two",
            "A:reply-two",
        ],
        "QUEUE-06: JSONL must record strict alternating F1 -> reply1 -> F2 -> reply2"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");
}

fn summarize_session_entries(entries: &[SessionEntry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::UserMessage { text, .. } => Some(format!("U:{text}")),
            EntryKind::SystemNotice { body, .. } => Some(format!("N:{body}")),
            EntryKind::Compaction { summary, .. } => Some(format!("C:{summary}")),
            EntryKind::AssistantTurn { parts, .. } => {
                let text = parts
                    .iter()
                    .filter_map(|p| match p {
                        epsilon_proto::AssistantPart::Text { text, .. } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<String>();
                Some(format!("A:{text}"))
            }
            _ => None,
        })
        .collect()
}

/// QUEUE-06 regression (Scenario A): reviving `[Prompt(F1), Compact, Notice(N)]` MUST NOT
/// pre-commit `Notice(N)` before `F1` and `Compact` run (which would advance `head_id` and
/// invalidate `RunExistingHead` CAS guards, silently dropping turns). All items execute in
/// exact FIFO order: `F1 -> reply1 -> Compact -> Notice(N) -> replyN`.
#[tokio::test]
async fn regression_queue06_revive_prompt_compact_notice_preserves_all_turns_in_order() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(None));
    model1.push_script("seed-one", Ok(ok_text_events("reply-seed-one")));
    model1.push_script("seed-two", Ok(ok_text_events("reply-seed-two")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    let sid = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "queue06-a" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-one", "wait": true }),
        )
        .await
        .expect("seed-one");
    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-two", "wait": true }),
        )
        .await
        .expect("seed-two");

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 100,
        entries: vec![DrainReviveEntry {
            session_id: SessionId::from(sid.as_str()),
            swarm_id: None,
            member: None,
            member_state: None,
            scope_id: None,
            mesh_replicated: false,
            queued_prompts: vec![],
            pending_work: vec![
                DrainReviveWork::Prompt {
                    revive_op_id: "revive:q6a:prompt:0".to_owned(),
                    text: "followup-one".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                },
                DrainReviveWork::Compact {
                    revive_op_id: "revive:q6a:compact:1".to_owned(),
                    summary: Some("compact summary after f1".to_owned()),
                    keep_recent: Some(1),
                    focus: None,
                },
                DrainReviveWork::Notice {
                    revive_op_id: "revive:q6a:notice:2".to_owned(),
                    notice_kind: SystemNoticeKind::ScheduleTriggered,
                    source: "schedule:q6a".to_owned(),
                    body: "notice-after-compact".to_owned(),
                    metadata: BTreeMap::new(),
                },
            ],
        }],
    };
    std::fs::write(
        home.path().join(DRAIN_REVIVE_FILENAME),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write drain_revive.json");

    let model2 = Arc::new(GatedModelClient::new(None));
    model2.push_script("followup-one", Ok(ok_text_events("reply-one")));
    model2.push_script("notice-after-compact", Ok(ok_text_events("reply-notice")));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    wait_for_condition(Duration::from_secs(5), || {
        let m = model2.clone();
        let c = &client2;
        async move {
            m.requests().len() >= 2
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let reqs2 = model2.requests();
    assert_eq!(
        reqs2.len(),
        2,
        "QUEUE-06 Scenario A: revive must run both F1 and Notice(N) as separate turns, got {}",
        reqs2.len()
    );
    let req0 = GatedModelClient::request_text(&reqs2[0]);
    let req1 = GatedModelClient::request_text(&reqs2[1]);
    assert!(
        req0.contains("followup-one") && !req0.contains("notice-after-compact"),
        "turn 1 must contain F1 without deferred Notice(N), got:\n{req0}"
    );
    assert!(
        req1.contains("compact summary after f1") && req1.contains("notice-after-compact"),
        "turn 2 must observe Compact summary and Notice(N), got:\n{req1}"
    );

    let project_key = epsilon_daemon::project_key_for_workspace(&repo.path().to_string_lossy());
    let jsonl_path = home
        .path()
        .join("sessions")
        .join(&project_key)
        .join(format!("{sid}.jsonl"));
    let sequence = summarize_session_entries(&read_session_jsonl(&jsonl_path));
    assert_eq!(
        sequence,
        vec![
            "U:seed-one",
            "A:reply-seed-one",
            "U:seed-two",
            "A:reply-seed-two",
            "U:followup-one",
            "A:reply-one",
            "C:compact summary after f1",
            "N:notice-after-compact",
            "A:reply-notice",
        ],
        "QUEUE-06 Scenario A: JSONL must preserve strict FIFO F1 -> reply1 -> Compact -> Notice -> replyN"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");
}

/// QUEUE-06 regression (Scenario B): reviving `[Prompt(F1), Prompt(F2), Notice(N)]` MUST
/// dispatch three separate model turns in strict order (`F1 -> reply1 -> F2 -> reply2 -> N -> replyN`),
/// never pre-committing `N` on top of `F1` and merging turns.
#[tokio::test]
async fn regression_queue06_revive_followups_and_notice_dispatches_three_separate_turns() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(None));
    model1.push_script("seed-turn", Ok(ok_text_events("reply-seed")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    let sid = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "queue06-b" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-turn", "wait": true }),
        )
        .await
        .expect("seed-turn");

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 100,
        entries: vec![DrainReviveEntry {
            session_id: SessionId::from(sid.as_str()),
            swarm_id: None,
            member: None,
            member_state: None,
            scope_id: None,
            mesh_replicated: false,
            queued_prompts: vec![],
            pending_work: vec![
                DrainReviveWork::Prompt {
                    revive_op_id: "revive:q6b:prompt:0".to_owned(),
                    text: "followup-one".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                },
                DrainReviveWork::Prompt {
                    revive_op_id: "revive:q6b:prompt:1".to_owned(),
                    text: "followup-two".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                },
                DrainReviveWork::Notice {
                    revive_op_id: "revive:q6b:notice:2".to_owned(),
                    notice_kind: SystemNoticeKind::ScheduleTriggered,
                    source: "schedule:q6b".to_owned(),
                    body: "notice-three".to_owned(),
                    metadata: BTreeMap::new(),
                },
            ],
        }],
    };
    std::fs::write(
        home.path().join(DRAIN_REVIVE_FILENAME),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write drain_revive.json");

    let model2 = Arc::new(GatedModelClient::new(None));
    model2.push_script("followup-one", Ok(ok_text_events("reply-one")));
    model2.push_script("followup-two", Ok(ok_text_events("reply-two")));
    model2.push_script("notice-three", Ok(ok_text_events("reply-notice")));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    wait_for_condition(Duration::from_secs(5), || {
        let m = model2.clone();
        let c = &client2;
        async move {
            m.requests().len() >= 3
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let reqs2 = model2.requests();
    assert_eq!(
        reqs2.len(),
        3,
        "QUEUE-06 Scenario B: revive must dispatch 3 distinct turns, got {}",
        reqs2.len()
    );
    let req0 = GatedModelClient::request_text(&reqs2[0]);
    let req1 = GatedModelClient::request_text(&reqs2[1]);
    let req2 = GatedModelClient::request_text(&reqs2[2]);
    assert!(
        req0.contains("followup-one")
            && !req0.contains("followup-two")
            && !req0.contains("notice-three"),
        "turn 1 must contain only F1, got:\n{req0}"
    );
    assert!(
        req1.contains("followup-one")
            && req1.contains("reply-one")
            && req1.contains("followup-two")
            && !req1.contains("notice-three"),
        "turn 2 must contain F1 -> reply1 -> F2 without Notice(N), got:\n{req1}"
    );
    assert!(
        req2.contains("followup-two")
            && req2.contains("reply-two")
            && req2.contains("notice-three"),
        "turn 3 must contain F2 -> reply2 -> Notice(N), got:\n{req2}"
    );

    let project_key = epsilon_daemon::project_key_for_workspace(&repo.path().to_string_lossy());
    let jsonl_path = home
        .path()
        .join("sessions")
        .join(&project_key)
        .join(format!("{sid}.jsonl"));
    let sequence = summarize_session_entries(&read_session_jsonl(&jsonl_path));
    assert_eq!(
        sequence,
        vec![
            "U:seed-turn",
            "A:reply-seed",
            "U:followup-one",
            "A:reply-one",
            "U:followup-two",
            "A:reply-two",
            "N:notice-three",
            "A:reply-notice",
        ],
        "QUEUE-06 Scenario B: JSONL must record 3 separate turns in strict order"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");
}

/// QUEUE-06 regression (Scenario C): reviving `[Compact, Prompt(F1)]` MUST defer `Prompt(F1)`
/// behind `Compact` rather than pre-committing `F1` before `Compact` advances `head_id` and
/// invalidates `RunExistingHead(f1_id)` CAS.
#[tokio::test]
async fn regression_queue06_revive_compact_before_prompt_does_not_drop_prompt() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(None));
    model1.push_script("seed-one", Ok(ok_text_events("reply-seed-one")));
    model1.push_script("seed-two", Ok(ok_text_events("reply-seed-two")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1).await.expect("bind #1").spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect #1");

    let sid = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "queue06-c" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-one", "wait": true }),
        )
        .await
        .expect("seed-one");
    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-two", "wait": true }),
        )
        .await
        .expect("seed-two");

    drop(client1);
    running1.shutdown().await.expect("shutdown #1");

    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 100,
        entries: vec![DrainReviveEntry {
            session_id: SessionId::from(sid.as_str()),
            swarm_id: None,
            member: None,
            member_state: None,
            scope_id: None,
            mesh_replicated: false,
            queued_prompts: vec![],
            pending_work: vec![
                DrainReviveWork::Compact {
                    revive_op_id: "revive:q6c:compact:0".to_owned(),
                    summary: Some("compact before prompt".to_owned()),
                    keep_recent: Some(1),
                    focus: None,
                },
                DrainReviveWork::Prompt {
                    revive_op_id: "revive:q6c:prompt:1".to_owned(),
                    text: "followup-after-compact".to_owned(),
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                },
            ],
        }],
    };
    std::fs::write(
        home.path().join(DRAIN_REVIVE_FILENAME),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write drain_revive.json");

    let model2 = Arc::new(GatedModelClient::new(None));
    model2.push_script(
        "followup-after-compact",
        Ok(ok_text_events("reply-after-compact")),
    );
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2).await.expect("bind #2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect #2");

    wait_for_condition(Duration::from_secs(5), || {
        let m = model2.clone();
        let c = &client2;
        async move {
            !m.requests().is_empty()
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let reqs2 = model2.requests();
    assert_eq!(
        reqs2.len(),
        1,
        "QUEUE-06 Scenario C: F1 after Compact must execute as 1 model turn, got {}",
        reqs2.len()
    );
    let req0 = GatedModelClient::request_text(&reqs2[0]);
    assert!(
        req0.contains("compact before prompt") && req0.contains("followup-after-compact"),
        "turn 1 must observe prior Compact summary and execute F1, got:\n{req0}"
    );

    let project_key = epsilon_daemon::project_key_for_workspace(&repo.path().to_string_lossy());
    let jsonl_path = home
        .path()
        .join("sessions")
        .join(&project_key)
        .join(format!("{sid}.jsonl"));
    let sequence = summarize_session_entries(&read_session_jsonl(&jsonl_path));
    assert_eq!(
        sequence,
        vec![
            "U:seed-one",
            "A:reply-seed-one",
            "U:seed-two",
            "A:reply-seed-two",
            "C:compact before prompt",
            "U:followup-after-compact",
            "A:reply-after-compact",
        ],
        "QUEUE-06 Scenario C: JSONL must record Compact followed by F1 -> reply1"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown #2");
}
