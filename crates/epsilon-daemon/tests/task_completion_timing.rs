//! Focused deterministic tests for P13: queued `TaskCompleted` timestamp (`finished_at_ms`) and
//! task-identity clarity across single, batched, killed, absent-timestamp, end-to-end running-task,
//! `task.status` lookup (non-suppression), and idempotent / drain-revive delivery paths.
//!
//! Zero live API calls (`[D8]`); 100% generic fixtures (`[D59]`).

#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashOutputEvent, BashRunRequest, BashRunResult,
    Clock, CoreResult, ModelClient, ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent,
    ProcessRunner, RngSource, SessionTree, WorkspaceFs,
};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonServer, DrainReviveManifest, DrainReviveWork,
    OsProcessRunner, RpcClient, SystemRng,
};
use epsilon_proto::{
    EntryKind, ModelConfig, SessionEntry, SessionId, SystemNoticeKind, TaskId, TaskInfo, TaskState,
    TokenUsage,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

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

struct GateState {
    armed: bool,
    entered_tx: watch::Sender<bool>,
    _entered_rx: watch::Receiver<bool>,
    release_tx: watch::Sender<bool>,
    _release_rx: watch::Receiver<bool>,
}

/// Deterministic gated model client that holds one armed turn matching `gate_substring` using
/// level-triggered `watch` channels with retained receivers and `send_replace` so early signals
/// are unconditionally stored and lost wakeups are impossible.
struct GatedModelClient {
    gate_substring: Option<String>,
    gate: Mutex<GateState>,
    recorded: Mutex<Vec<ModelRequest>>,
}

impl GatedModelClient {
    fn new(gate_substring: Option<&str>) -> Self {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        Self {
            gate_substring: gate_substring.map(str::to_owned),
            gate: Mutex::new(GateState {
                armed: gate_substring.is_some(),
                entered_tx,
                _entered_rx: entered_rx,
                release_tx,
                _release_rx: release_rx,
            }),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn arm_gate(&self) {
        let mut guard = self.gate.lock().unwrap_or_else(|p| p.into_inner());
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        guard.armed = true;
        guard.entered_tx = entered_tx;
        guard._entered_rx = entered_rx;
        guard.release_tx = release_tx;
        guard._release_rx = release_rx;
    }

    async fn wait_until_gated(&self, timeout: Duration) {
        let mut entered_rx = {
            let guard = self.gate.lock().unwrap_or_else(|p| p.into_inner());
            guard.entered_tx.subscribe()
        };
        tokio::time::timeout(timeout, entered_rx.wait_for(|&entered| entered))
            .await
            .expect("timed out waiting for gated model turn to enter")
            .expect("gate entered channel closed");
    }

    fn release_gate(&self) {
        let guard = self.gate.lock().unwrap_or_else(|p| p.into_inner());
        let _ = guard.release_tx.send_replace(true);
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn request_text(req: &ModelRequest) -> String {
        let mut parts = Vec::new();
        for msg in &req.contents {
            for part in &msg.parts {
                if let ModelPart::Text { text, .. } = part {
                    parts.push(text.as_str());
                }
            }
        }
        parts.join("\n")
    }
}

#[async_trait]
impl ModelClient for GatedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let req_text = Self::request_text(&req);
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);

        let should_gate = self
            .gate_substring
            .as_deref()
            .is_some_and(|needle| req_text.contains(needle));
        let release_rx = if should_gate {
            let mut guard = self.gate.lock().unwrap_or_else(|p| p.into_inner());
            if guard.armed {
                guard.armed = false;
                // Subscribe to `release_tx` BEFORE signaling `entered_tx` via `send_replace` so
                // both an early `entered` signal (before `wait_until_gated` subscribes) and an
                // immediate `release_gate()` call are unconditionally retained.
                let rx = guard.release_tx.subscribe();
                let _ = guard.entered_tx.send_replace(true);
                Some(rx)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(mut rx) = release_rx {
            let _ = rx.wait_for(|&released| released).await;
        }

        Ok(Box::pin(stream::iter(ok_text_events("acknowledged"))))
    }
}

struct StubClock(u64);

impl Clock for StubClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct AdvancingTestClock(std::sync::atomic::AtomicU64);

impl AdvancingTestClock {
    fn new(initial_ms: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(initial_ms))
    }

    fn advance(&self, delta_ms: u64) -> u64 {
        self.0
            .fetch_add(delta_ms, std::sync::atomic::Ordering::SeqCst)
            + delta_ms
    }
}

impl Clock for AdvancingTestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct StubRng(std::sync::atomic::AtomicU64);

impl RngSource for StubRng {
    fn next_u64(&self) -> u64 {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(Default)]
struct InMemoryFs {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
}

#[async_trait]
impl WorkspaceFs for InMemoryFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        self.files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(path)
            .cloned()
            .ok_or_else(|| epsilon_core::CoreError::NotFound(path.to_owned()))
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        let bytes = self.read_bytes(path).await?;
        String::from_utf8(bytes).map_err(|e| epsilon_core::CoreError::Io(e.to_string()))
    }

    async fn write_bytes(&self, path: &str, bytes: &[u8]) -> CoreResult<()> {
        self.files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(path.to_owned(), bytes.to_vec());
        Ok(())
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        let mut guard = self.files.lock().unwrap_or_else(|p| p.into_inner());
        let entry = guard.entry(path.to_owned()).or_default();
        entry.extend_from_slice(line.as_bytes());
        entry.push(b'\n');
        Ok(())
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        Ok(self
            .files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(path))
    }

    async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
        Ok(Vec::new())
    }

    async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        self.files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(path);
        Ok(())
    }
}

struct StubProcess;

#[async_trait]
impl ProcessRunner for StubProcess {
    async fn run_bash(
        &self,
        _req: BashRunRequest,
        _events: Option<futures::channel::mpsc::UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        unreachable!("not used in unit-style AgentLoop delivery tests")
    }

    async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
        unreachable!("not used in unit-style AgentLoop delivery tests")
    }

    async fn task_status(&self, _task_id: &TaskId) -> CoreResult<TaskInfo> {
        unreachable!("not used in unit-style AgentLoop delivery tests")
    }

    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
        Ok(())
    }

    async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }
}

async fn make_test_agent(fs: Arc<InMemoryFs>, session_id: &str) -> AgentLoop {
    let deps = AgentRuntimeDeps {
        clock: Arc::new(StubClock(1_700_000_000_000)),
        rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
        fs,
        process: Arc::new(StubProcess),
        model: Arc::new(GatedModelClient::new(None)),
    };
    let cfg = AgentLoopConfig::new("/sess.jsonl", "/repo", "/state/logs", "/state/daemon.sock");
    AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from(session_id)),
        "proj",
        ModelConfig::new("gemini-2.5-flash"),
        None,
    )
    .await
    .expect("create AgentLoop")
}

async fn wait_for_condition<F, Fut>(timeout: Duration, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn fetch_task_completed_notices(
    client: &RpcClient,
    session_id: &str,
) -> Vec<(String, String, BTreeMap<String, String>)> {
    let resp: Value = client
        .call("session.tree", json!({ "session_id": session_id }))
        .await
        .expect("session.tree");
    let entries: Vec<SessionEntry> =
        serde_json::from_value(resp["entries"].clone()).expect("deserialize session entries");
    entries
        .into_iter()
        .filter_map(|entry| match entry.kind {
            EntryKind::SystemNotice {
                kind: SystemNoticeKind::TaskCompleted,
                source,
                body,
                metadata,
            } => Some((source, body, metadata)),
            _ => None,
        })
        .collect()
}

fn find_line_for_task<'a>(body: &'a str, task_id: &str) -> &'a str {
    body.lines()
        .find(|line| line.contains(task_id))
        .unwrap_or_else(|| panic!("expected line containing {task_id:?} in notice body:\n{body}"))
}

#[tokio::test]
async fn gated_model_client_retains_early_entered_and_release_signals() {
    let model = Arc::new(GatedModelClient::new(Some("early-gate")));
    let req = ModelRequest {
        model: ModelConfig::new("gemini-2.5-flash"),
        system_instruction: None,
        contents: vec![epsilon_core::ModelMessage {
            role: epsilon_core::ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "early-gate".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: Vec::new(),
    };

    // Start the gated turn and wait until `stream_turn` has already disarmed the gate and called
    // `entered_tx.send_replace(true)` BEFORE calling `wait_until_gated`.
    let m1 = Arc::clone(&model);
    let r1 = req.clone();
    let h1 = tokio::spawn(async move { m1.stream_turn(r1).await.expect("stream_turn 1") });
    wait_for_condition(Duration::from_secs(5), || {
        let m = Arc::clone(&model);
        async move { !m.gate.lock().unwrap_or_else(|p| p.into_inner()).armed }
    })
    .await;

    model.wait_until_gated(Duration::from_secs(5)).await;
    model.release_gate();
    let _ = tokio::time::timeout(Duration::from_secs(5), h1)
        .await
        .expect("stream_turn 1 must finish after release_gate")
        .expect("join h1");

    // Re-arm and verify early release before `stream_turn` enters is also retained.
    model.arm_gate();
    model.release_gate();
    let _ = tokio::time::timeout(Duration::from_secs(5), model.stream_turn(req))
        .await
        .expect("re-armed stream_turn must observe pre-stored release")
        .expect("stream_turn 2");
    model.wait_until_gated(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn single_task_completion_includes_queued_framing_and_exact_finished_at_ms() {
    let fs = Arc::new(InMemoryFs::default());
    let mut agent = make_test_agent(fs, "sess-p13-single").await;

    let task = TaskInfo {
        id: TaskId::from("task-ord-1"),
        session_id: agent.session_id().clone(),
        command: "echo ordinary_done".to_owned(),
        cwd: "/repo".to_owned(),
        state: TaskState::Exited { exit_code: 0 },
        started_at_ms: 1_735_000_100_000,
        finished_at_ms: Some(1_735_000_123_456),
        log_path: Some("/state/logs/task-ord-1.log".to_owned()),
    };

    let entry = agent
        .deliver_task_completed(&task)
        .await
        .expect("deliver_task_completed");

    let EntryKind::SystemNotice {
        kind,
        source,
        body,
        metadata,
    } = entry.kind
    else {
        panic!("expected SystemNotice");
    };

    assert_eq!(kind, SystemNoticeKind::TaskCompleted);
    assert_eq!(source, "task:task-ord-1");
    assert!(
        body.to_ascii_lowercase().contains("queued"),
        "single notice must explicitly identify itself as a queued task result:\n{body}"
    );
    assert!(
        body.to_ascii_lowercase().contains("not other running"),
        "single notice must explicitly clarify it does not refer to other running tasks:\n{body}"
    );

    let result_line = find_line_for_task(&body, "task-ord-1");
    assert!(
        result_line.contains("finished_at_ms=1735000123456"),
        "task result line must carry exact finished_at_ms alongside task ID:\n{result_line}"
    );
    assert!(result_line.contains("echo ordinary_done"));
    assert!(result_line.contains("Exited { exit_code: 0 }"));
    assert!(result_line.contains("/state/logs/task-ord-1.log"));

    assert_eq!(
        metadata.get("finished_at_ms").map(String::as_str),
        Some("1735000123456")
    );
    assert_eq!(
        metadata.get("task_id").map(String::as_str),
        Some("task-ord-1")
    );
    assert_eq!(
        metadata.get("command").map(String::as_str),
        Some("echo ordinary_done")
    );
    assert_eq!(
        metadata.get("log_path").map(String::as_str),
        Some("/state/logs/task-ord-1.log")
    );
}

#[tokio::test]
async fn cancelled_killed_task_preserves_cancelled_wording_and_finished_at_ms() {
    let fs = Arc::new(InMemoryFs::default());
    let mut agent = make_test_agent(fs, "sess-p13-killed").await;

    let task = TaskInfo {
        id: TaskId::from("task-killed-1"),
        session_id: agent.session_id().clone(),
        command: "sleep 60".to_owned(),
        cwd: "/repo".to_owned(),
        state: TaskState::Killed,
        started_at_ms: 1_735_000_200_000,
        finished_at_ms: Some(1_735_000_222_333),
        log_path: Some("/state/logs/task-killed-1.log".to_owned()),
    };

    let entry = agent
        .deliver_task_completed(&task)
        .await
        .expect("deliver_task_completed");

    let EntryKind::SystemNotice {
        kind,
        source,
        body,
        metadata,
    } = entry.kind
    else {
        panic!("expected SystemNotice");
    };

    assert_eq!(kind, SystemNoticeKind::TaskCompleted);
    assert_eq!(source, "task:task-killed-1");
    assert!(body.to_ascii_lowercase().contains("queued"));
    assert!(body.to_ascii_lowercase().contains("not other running"));

    let result_line = find_line_for_task(&body, "task-killed-1");
    assert!(
        result_line.contains("finished_at_ms=1735000222333"),
        "killed task result line must include exact finished_at_ms alongside task ID:\n{result_line}"
    );
    assert!(result_line.contains("cancelled externally"));
    assert!(result_line.contains("Killed"));
    assert!(result_line.contains("/state/logs/task-killed-1.log"));

    assert_eq!(
        metadata.get("finished_at_ms").map(String::as_str),
        Some("1735000222333")
    );
    assert_eq!(
        metadata.get("cancelled_externally").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        metadata.get("task_state").map(String::as_str),
        Some("killed")
    );
    assert_eq!(
        metadata.get("task_id").map(String::as_str),
        Some("task-killed-1")
    );
}

#[tokio::test]
async fn absent_finished_at_ms_never_fabricates_timestamp_single_and_mixed_batch() {
    // Part A: Single task with `finished_at_ms: None`.
    let fs = Arc::new(InMemoryFs::default());
    let mut agent = make_test_agent(fs, "sess-p13-none").await;

    let single_none = TaskInfo {
        id: TaskId::from("task-no-ts"),
        session_id: agent.session_id().clone(),
        command: "echo no_ts".to_owned(),
        cwd: "/repo".to_owned(),
        state: TaskState::Exited { exit_code: 0 },
        started_at_ms: 1_735_000_300_000,
        finished_at_ms: None,
        log_path: None,
    };

    let entry = agent
        .deliver_task_completed(&single_none)
        .await
        .expect("deliver_task_completed");

    let EntryKind::SystemNotice { body, metadata, .. } = entry.kind else {
        panic!("expected SystemNotice");
    };
    assert!(body.to_ascii_lowercase().contains("queued"));
    assert!(body.to_ascii_lowercase().contains("not other running"));
    assert!(
        !body.contains("finished_at_ms"),
        "absent finished_at_ms must NEVER be fabricated in single notice body:\n{body}"
    );
    assert!(
        !metadata.contains_key("finished_at_ms"),
        "absent finished_at_ms must NEVER be fabricated in single metadata: {metadata:?}"
    );

    // Part B: Mixed batch (`Some`, `None`, `Some`) + all-`None` batch through daemon coalescing.
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("hold-mixed-batch")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "p13-mixed-batch",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "hold-mixed-batch",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt");

    model.wait_until_gated(Duration::from_secs(10)).await;

    let mixed_tasks = [
        TaskInfo {
            id: TaskId::from("task-mix-a"),
            session_id: SessionId::from(sid.as_str()),
            command: "echo mix-a".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 1_700_000_000_100,
            finished_at_ms: Some(1_700_000_001_000),
            log_path: Some("/tmp/mix-a.log".to_owned()),
        },
        TaskInfo {
            id: TaskId::from("task-mix-b"),
            session_id: SessionId::from(sid.as_str()),
            command: "echo mix-b".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 1_700_000_000_200,
            finished_at_ms: None,
            log_path: Some("/tmp/mix-b.log".to_owned()),
        },
        TaskInfo {
            id: TaskId::from("task-mix-c"),
            session_id: SessionId::from(sid.as_str()),
            command: "echo mix-c".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 1_700_000_000_300,
            finished_at_ms: Some(1_700_000_003_000),
            log_path: Some("/tmp/mix-c.log".to_owned()),
        },
    ];
    for info in mixed_tasks {
        state.handle_task_exited(info).await;
    }

    model.release_gate();
    wait_for_condition(Duration::from_secs(10), || {
        let m = Arc::clone(&model);
        let c = &client;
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

    let notices = fetch_task_completed_notices(&client, &sid).await;
    assert_eq!(notices.len(), 1, "expected 1 coalesced batch notice");
    let (source, batch_body, batch_meta) = &notices[0];
    assert_eq!(source, "tasks:batch");
    assert!(batch_body.to_ascii_lowercase().contains("queued"));
    assert!(
        batch_body
            .to_ascii_lowercase()
            .contains("not other running")
    );

    let line_a = find_line_for_task(batch_body, "task-mix-a");
    let line_b = find_line_for_task(batch_body, "task-mix-b");
    let line_c = find_line_for_task(batch_body, "task-mix-c");
    assert!(
        line_a.contains("finished_at_ms=1700000001000"),
        "task-mix-a line missing exact finished_at_ms:\n{line_a}"
    );
    assert!(
        !line_b.contains("finished_at_ms"),
        "task-mix-b (None) must NEVER fabricate finished_at_ms:\n{line_b}"
    );
    assert!(
        line_c.contains("finished_at_ms=1700000003000"),
        "task-mix-c line missing exact finished_at_ms:\n{line_c}"
    );

    let pos_a = batch_body.find("task-mix-a").unwrap();
    let pos_b = batch_body.find("task-mix-b").unwrap();
    let pos_c = batch_body.find("task-mix-c").unwrap();
    assert!(
        pos_a < pos_b && pos_b < pos_c,
        "batch ordering must be preserved"
    );

    assert_eq!(batch_meta.get("count").map(String::as_str), Some("3"));
    assert_eq!(
        batch_meta.get("task_ids").map(String::as_str),
        Some("task-mix-a,task-mix-b,task-mix-c")
    );
    assert_eq!(
        batch_meta.get("task_id").map(String::as_str),
        Some("task-mix-c")
    );
    let raw_map = batch_meta
        .get("finished_at_ms_by_task_id")
        .expect("mixed batch metadata must include finished_at_ms_by_task_id");
    let parsed_map: BTreeMap<String, u64> =
        serde_json::from_str(raw_map).expect("parse finished_at_ms_by_task_id JSON");
    assert_eq!(
        parsed_map,
        BTreeMap::from([
            ("task-mix-a".to_owned(), 1_700_000_001_000),
            ("task-mix-c".to_owned(), 1_700_000_003_000),
        ])
    );

    // Part C: All-`None` batch must omit `finished_at_ms` from body and omit `finished_at_ms_by_task_id`.
    let sid_all_none = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "p13-all-none-batch",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Re-arm gate cleanly to hold turn on `sid_all_none`.
    model.arm_gate();
    client
        .call(
            "session.prompt",
            json!({
                "session_id": sid_all_none,
                "text": "hold-mixed-batch",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt all-none");

    model.wait_until_gated(Duration::from_secs(10)).await;

    for idx in 1..=2 {
        state
            .handle_task_exited(TaskInfo {
                id: TaskId::from(format!("task-none-{idx}")),
                session_id: SessionId::from(sid_all_none.as_str()),
                command: format!("echo none-{idx}"),
                cwd: repo.path().to_string_lossy().into_owned(),
                state: TaskState::Exited { exit_code: 0 },
                started_at_ms: 1_700_000_010_000 + idx,
                finished_at_ms: None,
                log_path: None,
            })
            .await;
    }

    model.release_gate();
    wait_for_condition(Duration::from_secs(10), || {
        let m = Arc::clone(&model);
        let c = &client;
        async move {
            m.requests().len() >= 4
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let all_none_notices = fetch_task_completed_notices(&client, &sid_all_none).await;
    assert_eq!(all_none_notices.len(), 1);
    let (_, none_body, none_meta) = &all_none_notices[0];
    assert!(
        !none_body.contains("finished_at_ms"),
        "all-None batch must not fabricate finished_at_ms in body:\n{none_body}"
    );
    assert!(
        !none_meta.contains_key("finished_at_ms_by_task_id"),
        "all-None batch must omit finished_at_ms_by_task_id metadata: {none_meta:?}"
    );
    assert!(
        !none_meta.contains_key("finished_at_ms"),
        "all-None batch must omit finished_at_ms metadata: {none_meta:?}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn batched_distinct_exit_times_and_killed_preserve_per_id_association_and_bounds() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("hold-distinct-batch")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "p13-distinct-batch",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "hold-distinct-batch",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt");

    model.wait_until_gated(Duration::from_secs(10)).await;

    let huge_command = format!("python3 -c '{}'", "x".repeat(12_000));
    let batch = [
        TaskInfo {
            id: TaskId::from("task-batch-early"),
            session_id: SessionId::from(sid.as_str()),
            command: huge_command,
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 1_710_000_000_000,
            finished_at_ms: Some(1_710_000_011_111),
            log_path: Some("/tmp/early.log".to_owned()),
        },
        TaskInfo {
            id: TaskId::from("task-batch-killed"),
            session_id: SessionId::from(sid.as_str()),
            command: "sleep 99".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Killed,
            started_at_ms: 1_710_000_000_500,
            finished_at_ms: Some(1_710_000_022_222),
            log_path: Some("/tmp/killed.log".to_owned()),
        },
        TaskInfo {
            id: TaskId::from("task-batch-late"),
            session_id: SessionId::from(sid.as_str()),
            command: "echo late".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Exited { exit_code: 7 },
            started_at_ms: 1_710_000_000_900,
            finished_at_ms: Some(1_710_000_033_333),
            log_path: Some("/tmp/late.log".to_owned()),
        },
    ];
    for task in batch {
        state.handle_task_exited(task).await;
    }

    model.release_gate();
    wait_for_condition(Duration::from_secs(10), || {
        let m = Arc::clone(&model);
        let c = &client;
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

    let reqs = model.requests();
    assert_eq!(
        reqs.len(),
        2,
        "3 tasks must coalesce into 1 continuation turn"
    );
    let model_text = GatedModelClient::request_text(&reqs[1]);

    let notices = fetch_task_completed_notices(&client, &sid).await;
    assert_eq!(notices.len(), 1);
    let (source, body, meta) = &notices[0];
    assert_eq!(source, "tasks:batch");
    assert!(
        body.len() < 1_500,
        "batched notice body must remain bounded despite 12 KB command, got {} bytes",
        body.len()
    );
    assert!(body.contains("bytes total)"));

    let line1 = find_line_for_task(body, "task-batch-early");
    let line2 = find_line_for_task(body, "task-batch-killed");
    let line3 = find_line_for_task(body, "task-batch-late");
    assert!(line1.contains("finished_at_ms=1710000011111"));
    assert!(line2.contains("finished_at_ms=1710000022222"));
    assert!(line2.contains("cancelled externally"));
    assert!(line3.contains("finished_at_ms=1710000033333"));
    assert!(line3.contains("Exited { exit_code: 7 }"));

    // Verify the model-visible prompt carries all three exact task ID + timestamp pairings.
    assert!(model_text.contains("task-batch-early finished_at_ms=1710000011111"));
    assert!(model_text.contains("task-batch-killed finished_at_ms=1710000022222"));
    assert!(model_text.contains("task-batch-late finished_at_ms=1710000033333"));

    assert_eq!(meta.get("count").map(String::as_str), Some("3"));
    assert_eq!(
        meta.get("task_ids").map(String::as_str),
        Some("task-batch-early,task-batch-killed,task-batch-late")
    );
    assert_eq!(
        meta.get("cancelled_externally").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        meta.get("task_id").map(String::as_str),
        Some("task-batch-late")
    );
    assert_eq!(
        meta.get("log_path").map(String::as_str),
        Some("/tmp/late.log")
    );
    let parsed_map: BTreeMap<String, u64> = serde_json::from_str(
        meta.get("finished_at_ms_by_task_id")
            .expect("finished_at_ms_by_task_id"),
    )
    .expect("parse finished_at_ms_by_task_id");
    assert_eq!(
        parsed_map,
        BTreeMap::from([
            ("task-batch-early".to_owned(), 1_710_000_011_111),
            ("task-batch-killed".to_owned(), 1_710_000_022_222),
            ("task-batch-late".to_owned(), 1_710_000_033_333),
        ])
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn end_to_end_queued_results_with_newer_running_task_and_optional_task_status_lookup() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("hold-e2e-turn")));
    let test_clock = Arc::new(AdvancingTestClock::new(1_740_000_000_000));
    let os_runner = Arc::new(OsProcessRunner::new(
        home.path().join("logs"),
        test_clock.clone(),
        Arc::new(SystemRng),
    ));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_os_process(Arc::clone(&os_runner))
        .with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // ── Scenario A: single earlier task + in-turn `task.status` lookup + newer running task ──
    let sid_a = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "p13-e2e-single-with-status",
            }),
        )
        .await
        .expect("session.create A")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "session.prompt",
            json!({
                "session_id": sid_a,
                "text": "hold-e2e-turn",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt A");

    model.wait_until_gated(Duration::from_secs(10)).await;

    // Earlier task starts and finishes while Turn 1 is still active.
    let early_task = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid_a.as_str()),
            call_id: "call-early-a".to_owned(),
            command: "echo early_a_complete".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn early task A");

    // Wait deterministically until the earlier task has exited AND `handle_os_task_exited` has
    // finished enqueuing `PendingSessionWork::TaskCompleted` into the session inbox.
    wait_for_condition(Duration::from_secs(10), || {
        let runner = Arc::clone(&os_runner);
        async move { runner.running_or_pending_tasks_count() == 0 }
    })
    .await;

    // Now read `task.status` via RPC during the active turn to obtain the real `finished_at_ms`.
    // Reading `task.status` MUST NOT suppress reactive `TaskCompleted` delivery at Idle!
    let early_status = client
        .call("task.status", json!({ "task_id": early_task.id.as_str() }))
        .await
        .expect("task.status early A");
    let early_finished_ms = early_status["task"]["finished_at_ms"]
        .as_u64()
        .expect("real finished_at_ms from task.status");

    // Start a newer unrelated background task that remains Running while Turn 1 finishes.
    let newer_running_a = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid_a.as_str()),
            call_id: "call-newer-a".to_owned(),
            command: "sleep 30".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn newer running task A");

    // Release Turn 1 -> daemon must deliver the queued TaskCompleted for `early_task` at Idle
    // even though `task.status` was already read and `newer_running_a` is still Running.
    model.release_gate();
    wait_for_condition(Duration::from_secs(10), || {
        let m = Arc::clone(&model);
        let c = &client;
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

    let reqs_a = model.requests();
    assert_eq!(
        reqs_a.len(),
        2,
        "reading task.status must NOT suppress TaskCompleted wake turn"
    );
    let model_text_a = GatedModelClient::request_text(&reqs_a[1]);
    let notices_a = fetch_task_completed_notices(&client, &sid_a).await;
    assert_eq!(notices_a.len(), 1);
    let (source_a, body_a, meta_a) = &notices_a[0];
    assert_eq!(source_a, &format!("task:{}", early_task.id));
    assert!(body_a.to_ascii_lowercase().contains("queued"));
    assert!(body_a.to_ascii_lowercase().contains("not other running"));

    let expected_tag_a = format!("{} finished_at_ms={early_finished_ms}", early_task.id);
    let line_a = find_line_for_task(body_a, early_task.id.as_str());
    assert!(
        line_a.contains(&expected_tag_a),
        "result line must pair earlier task ID with exact finished_at_ms:\n{line_a}"
    );
    assert!(
        model_text_a.contains(&expected_tag_a),
        "model request must contain exact task ID + finished_at_ms:\n{model_text_a}"
    );
    assert!(
        !body_a.contains(newer_running_a.id.as_str()),
        "queued notice must NOT mention the newer still-running task ID:\n{body_a}"
    );
    assert_eq!(
        meta_a.get("finished_at_ms").map(String::as_str),
        Some(early_finished_ms.to_string().as_str())
    );

    // Confirm newer task is still Running, then clean it up before Scenario B.
    let newer_status_a = client
        .call(
            "task.status",
            json!({ "task_id": newer_running_a.id.as_str() }),
        )
        .await
        .expect("task.status newer A");
    assert_eq!(
        newer_status_a["task"]["state"],
        json!({ "state": "running" })
    );
    let _ = client
        .call(
            "task.kill",
            json!({ "task_id": newer_running_a.id.as_str() }),
        )
        .await;
    wait_for_condition(Duration::from_secs(10), || {
        let runner = Arc::clone(&os_runner);
        let c = &client;
        async move {
            runner.running_or_pending_tasks_count() == 0
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    // ── Scenario B: 2-task earlier batch (no `task.status` lookup) + newer running task ──
    let sid_b = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "p13-e2e-batch-no-status",
            }),
        )
        .await
        .expect("session.create B")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let reqs_before_b = model.requests().len();
    model.arm_gate();
    client
        .call(
            "session.prompt",
            json!({
                "session_id": sid_b,
                "text": "hold-e2e-turn",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt B");

    model.wait_until_gated(Duration::from_secs(10)).await;

    // Spawn two earlier tasks with deterministically distinct timestamps via `test_clock`
    // (without calling RPC `task.status` and without wall-clock sleeps).
    let expected_ts_b1 = test_clock.advance(5_000);
    let early_b1 = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid_b.as_str()),
            call_id: "call-early-b1".to_owned(),
            command: "echo early_b1".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn early b1");

    // Wait deterministically until b1 exits and is enqueued before advancing the test clock and
    // spawning b2.
    wait_for_condition(Duration::from_secs(10), || {
        let runner = Arc::clone(&os_runner);
        async move { runner.running_or_pending_tasks_count() == 0 }
    })
    .await;

    let expected_ts_b2 = test_clock.advance(5_000);
    let early_b2 = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid_b.as_str()),
            call_id: "call-early-b2".to_owned(),
            command: "echo early_b2".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn early b2");

    // Wait deterministically until b2 has exited AND been enqueued into `dispatch.inbox`
    // (without calling RPC `task.status`).
    wait_for_condition(Duration::from_secs(10), || {
        let runner = Arc::clone(&os_runner);
        async move { runner.running_or_pending_tasks_count() == 0 }
    })
    .await;

    let ts_b1 = os_runner
        .task_status(&early_b1.id)
        .await
        .expect("runner status b1")
        .finished_at_ms
        .expect("b1 finished_at_ms");
    let ts_b2 = os_runner
        .task_status(&early_b2.id)
        .await
        .expect("runner status b2")
        .finished_at_ms
        .expect("b2 finished_at_ms");
    assert_eq!(ts_b1, expected_ts_b1);
    assert_eq!(ts_b2, expected_ts_b2);
    assert!(
        ts_b2 > ts_b1,
        "b2 must record a strictly later exit timestamp than b1 ({ts_b1} vs {ts_b2})"
    );

    // Now start a newer unrelated running task before Turn 1 finishes.
    let newer_running_b = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid_b.as_str()),
            call_id: "call-newer-b".to_owned(),
            command: "sleep 30".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn newer running task B");
    assert_eq!(os_runner.running_or_pending_tasks_count(), 1);

    model.release_gate();
    wait_for_condition(Duration::from_secs(10), || {
        let m = Arc::clone(&model);
        let c = &client;
        async move {
            m.requests().len() >= reqs_before_b + 2
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let notices_b = fetch_task_completed_notices(&client, &sid_b).await;
    assert_eq!(
        notices_b.len(),
        1,
        "both earlier tasks should coalesce into one batch notice"
    );
    let (source_b, body_b, meta_b) = &notices_b[0];
    assert_eq!(source_b, "tasks:batch");
    assert!(body_b.to_ascii_lowercase().contains("queued"));
    assert!(body_b.to_ascii_lowercase().contains("not other running"));
    assert!(
        !body_b.contains(newer_running_b.id.as_str()),
        "batch notice must NOT mention newer running task ID:\n{body_b}"
    );

    let line_b1 = find_line_for_task(body_b, early_b1.id.as_str());
    let line_b2 = find_line_for_task(body_b, early_b2.id.as_str());
    assert!(line_b1.contains(&format!("{} finished_at_ms={ts_b1}", early_b1.id)));
    assert!(line_b2.contains(&format!("{} finished_at_ms={ts_b2}", early_b2.id)));

    let parsed_b: BTreeMap<String, u64> = serde_json::from_str(
        meta_b
            .get("finished_at_ms_by_task_id")
            .expect("batch finished_at_ms_by_task_id"),
    )
    .expect("parse batch finished_at_ms_by_task_id");
    assert_eq!(
        parsed_b,
        BTreeMap::from([
            (early_b1.id.as_str().to_owned(), ts_b1),
            (early_b2.id.as_str().to_owned(), ts_b2),
        ])
    );

    let _ = client
        .call(
            "task.kill",
            json!({ "task_id": newer_running_b.id.as_str() }),
        )
        .await;
    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn idempotent_and_drain_revive_delivery_preserves_finished_at_ms_without_duplication() {
    // Part A: Direct `deliver_idempotent_task_completed` dedup + JSONL reload check.
    let fs = Arc::new(InMemoryFs::default());
    let mut agent = make_test_agent(Arc::clone(&fs), "sess-p13-idemp").await;
    let task = TaskInfo {
        id: TaskId::from("task-idemp-1"),
        session_id: agent.session_id().clone(),
        command: "echo idemp_ok".to_owned(),
        cwd: "/repo".to_owned(),
        state: TaskState::Exited { exit_code: 0 },
        started_at_ms: 1_720_000_000_000,
        finished_at_ms: Some(1_720_000_055_555),
        log_path: Some("/state/logs/task-idemp-1.log".to_owned()),
    };

    let first = agent
        .deliver_idempotent_task_completed(&task, "revive:task-idemp-1")
        .await
        .expect("first idempotent delivery")
        .expect("first delivery must commit");
    let second = agent
        .deliver_idempotent_task_completed(&task, "revive:task-idemp-1")
        .await
        .expect("second idempotent delivery");
    assert!(
        second.is_none(),
        "duplicate idempotency key must be skipped"
    );

    let raw_jsonl = fs.read_to_string("/sess.jsonl").await.expect("read jsonl");
    let reloaded = SessionTree::from_jsonl(&raw_jsonl).expect("reload SessionTree");
    let notices: Vec<_> = reloaded
        .entry_ids()
        .iter()
        .filter_map(|id| reloaded.get(id))
        .filter_map(|entry| match &entry.kind {
            EntryKind::SystemNotice {
                kind: SystemNoticeKind::TaskCompleted,
                body,
                metadata,
                ..
            } => Some((entry.id.clone(), body.clone(), metadata.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(notices.len(), 1, "reloaded tree must have exactly 1 notice");
    assert_eq!(notices[0].0, first.id);
    assert!(notices[0].1.to_ascii_lowercase().contains("queued"));
    assert!(
        find_line_for_task(&notices[0].1, "task-idemp-1").contains("finished_at_ms=1720000055555")
    );
    assert_eq!(
        notices[0].2.get("finished_at_ms").map(String::as_str),
        Some("1720000055555")
    );

    // Part B: End-to-end daemon drain -> restart revival preserves `finished_at_ms` without dupes.
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(Some("hold-drain-revive-turn")));
    let revive_clock = Arc::new(AdvancingTestClock::new(1_750_000_042_000));
    let os_runner1 = Arc::new(OsProcessRunner::new(
        home.path().join("logs"),
        revive_clock.clone(),
        Arc::new(SystemRng),
    ));
    let cfg1 = DaemonConfig::for_home_dir(home.path())
        .with_os_process(Arc::clone(&os_runner1))
        .with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon 1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect 1");
    let drain_client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect drain client 1");

    let sid = client1
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "p13-drain-revive",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Hold Turn 1 on the deterministic watch gate so `bg_task` finishes and queues its
    // `TaskCompleted` item while Turn 1 is still active (zero reliance on wall-clock sleeps).
    client1
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "hold-drain-revive-turn",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt hold-drain-revive-turn");
    model1.wait_until_gated(Duration::from_secs(10)).await;

    let bg_task = os_runner1
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid.as_str()),
            call_id: "call-revive-bg".to_owned(),
            command: "echo revive_done".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn revive bg task");

    // Wait deterministically until `bg_task` exits AND `handle_os_task_exited` finishes enqueuing
    // `PendingSessionWork::TaskCompleted` into `sid`'s inbox behind the active Turn 1.
    wait_for_condition(Duration::from_secs(10), || {
        let runner = Arc::clone(&os_runner1);
        async move { runner.running_or_pending_tasks_count() == 0 }
    })
    .await;

    // Enter draining mode while Turn 1 is still held so the queued `TaskCompleted` cannot execute
    // during drain and is guaranteed to flush into `drain_revive.json`.
    let drain_handle = tokio::spawn(async move {
        drain_client1
            .call("daemon.drain", json!({ "timeout_ms": 15_000 }))
            .await
            .expect("daemon.drain")
    });
    wait_for_condition(Duration::from_secs(10), || {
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

    // Release Turn 1 -> daemon drains cleanly and persists the queued `TaskCompleted` for revival.
    model1.release_gate();
    let drain = drain_handle.await.expect("join drain task");
    assert_eq!(drain["drained"], json!(true));
    assert_eq!(drain["active_turns"], json!(0));
    assert_eq!(drain["running_tasks"], json!(0));
    assert_eq!(drain["revive_count"], json!(1));

    let manifest: DrainReviveManifest = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
            .expect("read drain_revive.json"),
    )
    .expect("parse drain_revive.json");
    let expected_finished_ms = manifest
        .entries
        .iter()
        .flat_map(|e| &e.pending_work)
        .find_map(|w| match w {
            DrainReviveWork::TaskCompleted { task: t, .. } if t.id == bg_task.id => {
                t.finished_at_ms
            }
            _ => None,
        })
        .expect("revive manifest must carry exact finished_at_ms");

    drop(client1);
    running1.shutdown().await.expect("shutdown daemon 1");

    // Boot daemon 2 on the same home dir; it revives `drain_revive.json` via
    // `deliver_idempotent_task_completed` and delivers the notice ONCE.
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon 2")
        .spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect 2");

    wait_for_condition(Duration::from_secs(10), || {
        let m = Arc::clone(&model2);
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

    let revived_notices = fetch_task_completed_notices(&client2, &sid).await;
    assert_eq!(
        revived_notices.len(),
        1,
        "revival must deliver notice exactly once"
    );
    let (revived_source, revived_body, revived_meta) = &revived_notices[0];
    assert_eq!(revived_source, &format!("task:{}", bg_task.id));
    assert!(revived_body.to_ascii_lowercase().contains("queued"));
    assert!(
        find_line_for_task(revived_body, bg_task.id.as_str())
            .contains(&format!("finished_at_ms={expected_finished_ms}")),
        "revived notice line must preserve exact finished_at_ms:\n{revived_body}"
    );
    assert_eq!(
        revived_meta.get("finished_at_ms").map(String::as_str),
        Some(expected_finished_ms.to_string().as_str())
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown daemon 2");
}
