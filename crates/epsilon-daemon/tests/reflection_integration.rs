//! Offline integration tests for `[D79]` / `[D82]` zero-token telemetry (`sessions.jsonl`),
//! canonical RPCs (`telemetry.sessions`, `telemetry.status`), gated `builtin:self-reflect`
//! reflector spawning, hard `PR-08` zero-recursion, and fail-closed retirement of legacy
//! `telemetry.*` RPCs.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::reflection::TelemetryStatus;
use epsilon_proto::{
    CoreTool, ProjectRecord, ReflectionPolicy, RpcError, SessionMetrics, TokenUsage, ToolCall,
};
use futures::stream;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::Notify;

type ScriptedTurn = Vec<CoreResult<ModelStreamEvent>>;

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct ScriptedModelClient {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    call_count: AtomicUsize,
    call_notify: Arc<Notify>,
}

impl ScriptedModelClient {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(VecDeque::from(turns)),
            call_count: AtomicUsize::new(0),
            call_notify: Arc::new(Notify::new()),
        }
    }

    fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.call_notify)
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let events = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| text_turn_with_usage("NothingNotable: clean session.", 200, 0, 20));
        self.call_notify.notify_waiters();
        Ok(Box::pin(stream::iter(events)))
    }
}

fn text_turn_with_usage(
    text: &str,
    prompt_tokens: u64,
    cached_tokens: u64,
    output_tokens: u64,
) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens,
                cached_tokens,
                thought_tokens: 0,
                output_tokens,
                total_tokens: prompt_tokens + output_tokens,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

fn bash_call_turn(call_id: &str, command: &str, prompt: u64, cached: u64) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": command }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: prompt,
                cached_tokens: cached,
                thought_tokens: 0,
                output_tokens: 40,
                total_tokens: prompt + 40,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["commit", "--allow-empty", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }
}

#[tokio::test]
async fn zero_token_telemetry_persists_only_sessions_jsonl_and_retires_legacy_rpcs() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(10_000));
    let model = Arc::new(ScriptedModelClient::new(vec![text_turn_with_usage(
        "All checks green.",
        1_000,
        800,
        100,
    )]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    let proj_res = client
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create");
    let proj: ProjectRecord =
        serde_json::from_value(proj_res["project"].clone()).expect("ProjectRecord");
    assert_eq!(proj.reflection_policy, ReflectionPolicy::OnAnomaly);

    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-clean-1",
            }),
        )
        .await
        .expect("session.create");

    clock.advance(500);
    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-clean-1",
                "text": "check status",
                "wait": true,
            }),
        )
        .await
        .expect("session.prompt");

    // Clean session under OnAnomaly spawns ZERO reflector calls.
    assert_eq!(model.calls(), 1);

    // Only `sessions.jsonl` exists under `<home>/telemetry/` (`0700`/`0600`).
    let telemetry_dir = home_dir.join("telemetry");
    let files: Vec<String> = fs::read_dir(&telemetry_dir)
        .expect("read telemetry dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, vec!["sessions.jsonl".to_owned()]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&telemetry_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(telemetry_dir.join("sessions.jsonl"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // `telemetry.sessions` returns our deterministic SessionMetrics.
    let listed = client
        .call(
            "telemetry.sessions",
            json!({ "project": "alpha", "limit": 10 }),
        )
        .await
        .expect("telemetry.sessions");
    let sessions: Vec<SessionMetrics> =
        serde_json::from_value(listed["sessions"].clone()).expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session_id.as_str(), "sess-clean-1");
    assert_eq!(sessions[0].turns, 1);

    // `telemetry.status` returns zero-token TelemetryStatus.
    let status_val = client
        .call("telemetry.status", json!({ "project": "alpha" }))
        .await
        .expect("telemetry.status");
    let status: TelemetryStatus =
        serde_json::from_value(status_val["status"].clone()).expect("TelemetryStatus");
    assert_eq!(status.total_unique_sessions_audited, 1);
    assert_eq!(status.anomalous_sessions, 0);
    assert!(status.auto_reflection_enabled);
    assert_eq!(status.in_flight_reflectors, 0);

    // Retired legacy telemetry.* RPCs fail closed with METHOD_NOT_FOUND (`PR-08`).
    for retired in [
        "telemetry.reflections",
        "telemetry.record_reflection",
        "telemetry.synthesize",
        "telemetry.mark_resolved",
        "telemetry.verify_outcomes",
        "telemetry.schedule_synthesis",
        "telemetry.calibrate",
    ] {
        let err = client
            .call(retired, json!({}))
            .await
            .expect_err("retired RPC must fail closed");
        assert!(
            err.to_string()
                .contains(&RpcError::METHOD_NOT_FOUND.to_string())
                || err.to_string().to_lowercase().contains("unknown method")
                || err.to_string().to_lowercase().contains("not found"),
            "unexpected error for retired {retired}: {err}"
        );
    }

    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn anomalous_session_spawns_builtin_self_reflect_with_hard_zero_recursion() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(20_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Source turn 1: `sleep 0` flags anomaly
        bash_call_turn("c-sleep", "sleep 0", 1_000, 0),
        // Source turn 2: completion
        text_turn_with_usage("Done sleeping.", 1_200, 800, 60),
        // Reflector turn 3: `builtin:self-reflect` exits with NothingNotable; MUST NOT recurse!
        text_turn_with_usage("NothingNotable: harmless test sleep.", 400, 0, 30),
    ]));
    let notify = model.notify_handle();

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "beta",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-anom-1",
            }),
        )
        .await
        .expect("session.create");

    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-anom-1",
                "text": "run sleep",
                "wait": true,
            }),
        )
        .await
        .expect("session.prompt");

    // Wait for the spawned read-only reflector turn (call #3) to execute and drain.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while model.calls() < 3 && tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout(Duration::from_millis(200), notify.notified()).await;
    }
    while tokio::time::Instant::now() < deadline {
        let st = client
            .call("telemetry.status", json!({ "project": "beta" }))
            .await
            .expect("telemetry.status");
        if st["status"]["in_flight_reflectors"].as_u64() == Some(0) && model.calls() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Exactly 2 source turns + 1 reflector turn = 3 calls (ZERO recursive reflection!).
    assert_eq!(model.calls(), 3);

    // Reflector session itself is NOT persisted to `sessions.jsonl`.
    let listed = client
        .call(
            "telemetry.sessions",
            json!({ "project": "beta", "anomalous_only": true }),
        )
        .await
        .expect("telemetry.sessions");
    let sessions: Vec<SessionMetrics> =
        serde_json::from_value(listed["sessions"].clone()).expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session_id.as_str(), "sess-anom-1");
    assert_eq!(sessions[0].sleep_calls, 1);

    // Default `session.list` hides background reflector sessions; `include_system: true` reveals
    // the spawned reflector with `is_reflector = true`.
    let default_sessions = client
        .call("session.list", json!({}))
        .await
        .expect("session.list");
    let visible_refl = default_sessions["sessions"]
        .as_array()
        .expect("sessions array")
        .iter()
        .filter(|s| s["is_reflector"].as_bool() == Some(true))
        .count();
    assert_eq!(visible_refl, 0);

    let all_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list include_system");
    let refl_count = all_sessions["sessions"]
        .as_array()
        .expect("sessions array")
        .iter()
        .filter(|s| s["is_reflector"].as_bool() == Some(true))
        .count();
    assert_eq!(refl_count, 1);

    running.shutdown().await.expect("shutdown daemon");
}
