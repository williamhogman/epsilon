//! Deterministic zero-sleep integration tests for turn reply attribution (`EPS-TRIAGE-007`),
//! primary-vs-steer waiter separation, and cancel-vs-append persistence consistency.
//!
//! Zero live API calls (`[D8]`); zero `tokio::time::sleep` calls; 100% deterministic barriers.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelMessageRole, ModelRequest,
    ModelStreamEvent, WorkspaceFs,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, DaemonState, OsWorkspaceFs, RpcClient};
use epsilon_proto::{
    AssistantPart, DaemonEvent, EntryKind, EventScope, RpcId, RpcRequest, RpcResponse,
    SessionEntry, SessionId, TokenUsage,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

type ScriptedEvents = Vec<CoreResult<ModelStreamEvent>>;
type ScriptQueue = VecDeque<CoreResult<ScriptedEvents>>;

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@epsilon.local"][..],
        &["config", "user.name", "Epsilon Test"][..],
        &["commit", "--allow-empty", "-q", "-m", "initial commit"][..],
    ] {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn thought_only_events(thought: &str) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::ThoughtDelta {
            text: thought.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 10,
                cached_tokens: 0,
                thought_tokens: 7,
                output_tokens: 0,
                total_tokens: 17,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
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

struct Gate {
    entered_tx: watch::Sender<bool>,
    release_rx: watch::Receiver<bool>,
    triggered: bool,
}

struct GateHandle {
    entered_rx: watch::Receiver<bool>,
    release_tx: watch::Sender<bool>,
}

impl GateHandle {
    fn new_pair() -> (Gate, Self) {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        (
            Gate {
                entered_tx,
                release_rx,
                triggered: false,
            },
            Self {
                entered_rx,
                release_tx,
            },
        )
    }

    async fn wait_entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(15), self.entered_rx.wait_for(|&v| v))
            .await
            .expect("timed out waiting for barrier gate to be entered")
            .expect("entered watch closed");
    }

    fn release(&self) {
        self.release_tx.send_replace(true);
    }
}

struct BarrierModelClient {
    gates: Mutex<BTreeMap<String, Gate>>,
    scripts: Mutex<Vec<(String, ScriptQueue)>>,
}

impl BarrierModelClient {
    fn new() -> Self {
        Self {
            gates: Mutex::new(BTreeMap::new()),
            scripts: Mutex::new(Vec::new()),
        }
    }

    fn add_gate(&self, needle: &str) -> GateHandle {
        let (gate, handle) = GateHandle::new_pair();
        self.gates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(needle.to_owned(), gate);
        handle
    }

    fn push_script(&self, needle: &str, response: CoreResult<ScriptedEvents>) {
        let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, queue)) = guard.iter_mut().find(|(k, _)| k == needle) {
            queue.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((needle.to_owned(), q));
        }
    }

    fn latest_user_text(request: &ModelRequest) -> String {
        for msg in request.contents.iter().rev() {
            if msg.role == ModelMessageRole::User {
                let mut out = String::new();
                for part in &msg.parts {
                    if let epsilon_core::ModelPart::Text { text, .. } = part {
                        out.push_str(text);
                    }
                }
                return out;
            }
        }
        String::new()
    }
}

#[async_trait]
impl ModelClient for BarrierModelClient {
    async fn stream_turn(&self, request: ModelRequest) -> CoreResult<ModelEventStream> {
        let user_text = Self::latest_user_text(&request);

        let release_rx = {
            let mut guard = self.gates.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, gate) in guard.iter_mut() {
                if user_text.contains(needle.as_str()) && !gate.triggered {
                    gate.triggered = true;
                    gate.entered_tx.send_replace(true);
                    found = Some(gate.release_rx.clone());
                    break;
                }
            }
            found
        };

        if let Some(mut rx) = release_rx {
            tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|&v| v))
                .await
                .expect("timed out waiting for model gate release")
                .expect("model gate release watch closed");
        }

        let scripted = {
            let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, queue) in guard.iter_mut() {
                if user_text.contains(needle.as_str())
                    && let Some(item) = queue.pop_front()
                {
                    found = Some(item);
                    break;
                }
            }
            found
        };

        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("default-ok")))),
        }
    }
}

struct AppendBarrier {
    needles: Vec<String>,
    gate: Gate,
}

struct BarrierFs {
    inner: OsWorkspaceFs,
    append_barriers: Mutex<Vec<AppendBarrier>>,
    meta_reads: AtomicUsize,
}

impl BarrierFs {
    fn new() -> Self {
        Self {
            inner: OsWorkspaceFs::new(),
            append_barriers: Mutex::new(Vec::new()),
            meta_reads: AtomicUsize::new(0),
        }
    }

    fn add_append_barrier(&self, needles: &[&str]) -> GateHandle {
        let (gate, handle) = GateHandle::new_pair();
        self.append_barriers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(AppendBarrier {
                needles: needles.iter().map(|s| (*s).to_owned()).collect(),
                gate,
            });
        handle
    }

    fn meta_read_count(&self) -> usize {
        self.meta_reads.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl WorkspaceFs for BarrierFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        self.inner.read_bytes(path).await
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        let res = self.inner.read_to_string(path).await;
        if path.ends_with("/user-agent/meta.json") {
            self.meta_reads.fetch_add(1, Ordering::SeqCst);
        }
        res
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        self.inner.write_bytes(path, data).await
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        self.inner.append_line(path, line).await?;
        let release_rx = {
            let mut guard = self
                .append_barriers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for barrier in guard.iter_mut() {
                if !barrier.gate.triggered
                    && barrier.needles.iter().all(|n| line.contains(n.as_str()))
                {
                    barrier.gate.triggered = true;
                    barrier.gate.entered_tx.send_replace(true);
                    found = Some(barrier.gate.release_rx.clone());
                    break;
                }
            }
            found
        };
        if let Some(mut rx) = release_rx {
            tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|&v| v))
                .await
                .expect("timed out waiting for append_line barrier release")
                .expect("append_line barrier release watch closed");
        }
        Ok(())
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        self.inner.exists(path).await
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
        self.inner.create_dir_all(path).await
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        self.inner.remove_file(path).await
    }
}

fn load_jsonl_entries(path: &Path) -> Vec<SessionEntry> {
    let raw = std::fs::read_to_string(path).expect("read session.jsonl");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<SessionEntry>(l).expect("parse SessionEntry"))
        .collect()
}

fn assistant_text(parts: &[AssistantPart]) -> String {
    let mut out = String::new();
    for part in parts {
        if let AssistantPart::Text { text, .. } = part {
            out.push_str(text);
        }
    }
    out
}

fn replay_turn_errors(state: &DaemonState, sid: &str) -> Vec<String> {
    let sub = state.subscribe_events(EventScope::Session(SessionId::from(sid)), Some(0));
    sub.replay_events
        .iter()
        .filter_map(|env| match &env.event {
            DaemonEvent::TurnError {
                session_id,
                message,
            } if session_id.as_str() == sid => Some(message.clone()),
            _ => None,
        })
        .collect()
}

fn rpc_req(id: u64, method: &str, params: Value) -> RpcRequest {
    RpcRequest::new(RpcId::from(id), method, params)
}

async fn drive_until_suspended<F, P>(
    fut: &mut std::pin::Pin<Box<F>>,
    is_enqueued: P,
) -> Option<RpcResponse>
where
    F: Future<Output = RpcResponse>,
    P: Fn() -> bool,
{
    futures::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        Poll::Ready(resp) => Poll::Ready(Some(resp)),
        Poll::Pending => {
            if is_enqueued() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        }
    })
    .await
}

#[tokio::test]
async fn overlapping_user_agent_prompt_wait_returns_each_requests_own_reply() {
    let home = TempDir::new().expect("home tempdir");
    let model = Arc::new(BarrierModelClient::new());
    let fs = Arc::new(BarrierFs::new());

    let mut gate1 = model.add_gate("prompt-one");
    model.push_script("prompt-one", Ok(ok_text_events("reply-1")));
    model.push_script("prompt-two", Ok(ok_text_events("reply-2")));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_fs(fs.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let init = client
        .call(
            "user_agent.init",
            json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
        )
        .await
        .expect("user_agent.init");
    assert_eq!(init["user_agent"]["epoch"], json!(1));

    let sock = running.socket_path().to_path_buf();
    let req1_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect req1");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "prompt-one",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("req1 ok")
    });

    gate1.wait_entered().await;

    // Deterministically drive Request 2 through both `assert_epoch` meta reads into
    // `enqueue_session_work` and verify it suspends on `rx.await` BEFORE releasing Request 1.
    let meta_before = fs.meta_read_count();
    let mut req2_fut = Box::pin(state.handle_request(rpc_req(
        2,
        "user_agent.prompt",
        json!({
            "prompt": "prompt-two",
            "expected_epoch": 1,
            "wait": true,
        }),
    )));
    let early = tokio::time::timeout(
        Duration::from_secs(10),
        drive_until_suspended(&mut req2_fut, || fs.meta_read_count() >= meta_before + 2),
    )
    .await
    .expect("req2 reached dispatch.inbox before gate1 release");
    assert!(
        early.is_none(),
        "req2 must suspend waiting for req1 instead of completing early"
    );

    gate1.release();

    let (resp1, resp2_rpc) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(15), req1_task)
                .await
                .expect("req1 timeout")
                .expect("req1 join")
        },
        async {
            tokio::time::timeout(Duration::from_secs(15), req2_fut)
                .await
                .expect("req2 timeout")
        }
    );

    assert!(
        resp2_rpc.error().is_none(),
        "req2 must succeed: {:?}",
        resp2_rpc.error()
    );
    let resp2 = resp2_rpc.result().expect("req2 result");

    assert_eq!(resp1["reply"].as_str(), Some("reply-1"));
    assert_eq!(resp2["reply"].as_str(), Some("reply-2"));
    assert_eq!(resp2["was_running"], json!(true));

    let end1 = resp1["end_entry_id"]
        .as_str()
        .expect("req1 end_entry_id")
        .to_owned();
    let end2 = resp2["end_entry_id"]
        .as_str()
        .expect("req2 end_entry_id")
        .to_owned();
    assert_ne!(end1, end2, "req1 and req2 must have distinct end_entry_ids");

    let entries = load_jsonl_entries(&home.path().join("user-agent").join("session.jsonl"));
    let assistants: Vec<(String, String)> = entries
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::AssistantTurn { parts, .. } => {
                Some((e.id.as_str().to_owned(), assistant_text(parts)))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        assistants,
        vec![(end1, "reply-1".to_owned()), (end2, "reply-2".to_owned())]
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn failing_primary_turn_a_with_succeeding_steer_b_returns_a_error_never_b_reply() {
    let home = TempDir::new().expect("home tempdir");
    let ws = TempDir::new().expect("ws tempdir");
    let model = Arc::new(BarrierModelClient::new());

    let mut gate_ua_a = model.add_gate("ua-fail-a");
    model.push_script(
        "ua-fail-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): ua-primary-a-400".to_owned(),
        )),
    );
    model.push_script("ua-steer-b", Ok(ok_text_events("steer-b-ok")));

    let mut gate_sess_a = model.add_gate("sess-fail-a");
    model.push_script(
        "sess-fail-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): sess-primary-a-400".to_owned(),
        )),
    );
    model.push_script("sess-steer-b", Ok(ok_text_events("steer-b-ok")));

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // --- Subcase 1: user_agent.prompt (A wait:true fails HTTP 400 + Steer B wait:false ok) ---
    let ua_init = client
        .call(
            "user_agent.init",
            json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
        )
        .await
        .expect("user_agent.init");
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();

    let sock1 = running.socket_path().to_path_buf();
    let ua_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock1).await.expect("connect ua A");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "ua-fail-a",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
    });

    gate_ua_a.wait_entered().await;

    let ua_steer_ack = client
        .call(
            "user_agent.prompt",
            json!({
                "prompt": "ua-steer-b",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("ua steer B accepted");
    assert_eq!(ua_steer_ack["accepted"], json!(true));
    assert_eq!(ua_steer_ack["was_running"], json!(true));

    gate_ua_a.release();

    let ua_a_res = tokio::time::timeout(Duration::from_secs(15), ua_a_task)
        .await
        .expect("ua A timeout")
        .expect("ua A join");
    let ua_a_err = ua_a_res.expect_err("caller A MUST strictly receive Err, never steer B's reply");
    assert!(
        ua_a_err.to_string().contains("ua-primary-a-400"),
        "expected A's HTTP 400 error, got: {ua_a_err}"
    );
    assert!(
        !ua_a_err.to_string().contains("steer-b-ok"),
        "caller A must never see B's reply: {ua_a_err}"
    );

    let ua_errors = replay_turn_errors(&state, &ua_sid);
    assert_eq!(
        ua_errors.len(),
        1,
        "F5 TurnError count for UA must be 1, got: {ua_errors:?}"
    );
    assert!(ua_errors[0].contains("ua-primary-a-400"));

    let ua_entries = load_jsonl_entries(&home.path().join("user-agent").join("session.jsonl"));
    assert!(
        ua_entries.iter().any(|e| match &e.kind {
            EntryKind::AssistantTurn { parts, .. } => assistant_text(parts) == "steer-b-ok",
            _ => false,
        }),
        "steer B must still have completed and persisted to session.jsonl"
    );

    // --- Subcase 2: session.prompt (A wait:true fails HTTP 400 + Steer B wait:true ok) ---
    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws.path().to_string_lossy(),
                "title": "F5 attribution session",
            }),
        )
        .await
        .expect("session.create");
    let sess_id = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let sess_path = created["session_path"]
        .as_str()
        .expect("session_path")
        .to_owned();

    let sock2 = running.socket_path().to_path_buf();
    let sess_id_a = sess_id.clone();
    let sess_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2)
            .await
            .expect("connect sess A");
        c.call(
            "session.prompt",
            json!({
                "session_id": sess_id_a,
                "text": "sess-fail-a",
                "wait": true,
            }),
        )
        .await
    });

    gate_sess_a.wait_entered().await;

    // Drive Steer B (`wait: true`) via `handle_request` until it suspends on `rx.await`,
    // proving B's steer is queued in `control` and B's waiter is registered in `control_waiters`.
    let mut sess_b_fut = Box::pin(state.handle_request(rpc_req(
        20,
        "session.prompt",
        json!({
            "session_id": sess_id,
            "text": "sess-steer-b",
            "mode": "steer",
            "wait": true,
        }),
    )));
    let early_b = tokio::time::timeout(
        Duration::from_secs(10),
        drive_until_suspended(&mut sess_b_fut, || true),
    )
    .await
    .expect("sess steer B suspended waiting");
    assert!(
        early_b.is_none(),
        "steer B must wait for active turn + control drain"
    );

    gate_sess_a.release();

    let (sess_a_res, sess_b_rpc) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(15), sess_a_task)
                .await
                .expect("sess A timeout")
                .expect("sess A join")
        },
        async {
            tokio::time::timeout(Duration::from_secs(15), sess_b_fut)
                .await
                .expect("sess B timeout")
        }
    );

    let sess_a_err = sess_a_res.expect_err("session caller A MUST strictly receive Err");
    assert!(
        sess_a_err.to_string().contains("sess-primary-a-400"),
        "expected A's HTTP 400 error, got: {sess_a_err}"
    );

    assert!(
        sess_b_rpc.error().is_none(),
        "steer waiter B MUST strictly receive Ok, got: {:?}",
        sess_b_rpc.error()
    );
    let sess_b_val = sess_b_rpc.result().expect("steer B result");
    assert_eq!(sess_b_val["was_running"], json!(true));
    assert!(
        sess_b_val["summary"]["model_turns"].as_u64().unwrap_or(0) >= 1,
        "steer B must run at least 1 model turn, got: {sess_b_val}"
    );
    assert_eq!(sess_b_val["summary"]["cancelled"], json!(false));

    let sess_entries = load_jsonl_entries(Path::new(&sess_path));
    assert!(
        sess_entries.iter().any(|e| match &e.kind {
            EntryKind::AssistantTurn { parts, .. } => assistant_text(parts) == "steer-b-ok",
            _ => false,
        }),
        "session steer B must have persisted 'steer-b-ok' to session.jsonl"
    );

    let sess_errors = replay_turn_errors(&state, &sess_id);
    assert_eq!(
        sess_errors.len(),
        1,
        "F5 TurnError count for session must be 1, got: {sess_errors:?}"
    );
    assert!(sess_errors[0].contains("sess-primary-a-400"));

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cancel_during_assistant_turn_append_preserves_consistency_between_disk_and_result() {
    let home = TempDir::new().expect("home tempdir");
    let model = Arc::new(BarrierModelClient::new());
    let fs = Arc::new(BarrierFs::new());

    model.push_script("prompt-save-a", Ok(ok_text_events("reply-a-saved")));
    model.push_script("prompt-c", Ok(ok_text_events("reply-c")));

    let mut append_gate = fs.add_append_barrier(&["\"type\":\"assistant_turn\"", "reply-a-saved"]);

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_fs(fs.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let ua_init = client
        .call(
            "user_agent.init",
            json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
        )
        .await
        .expect("user_agent.init");
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();

    let sock = running.socket_path().to_path_buf();
    let turn_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect A");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "prompt-save-a",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("turn A ok")
    });

    // Pause strictly inside `append_line` while persisting `AssistantTurn("reply-a-saved")`.
    append_gate.wait_entered().await;

    // Issue `session.cancel` while paused in `append_line` and await its RPC response.
    let cancel_ack = client
        .call(
            "session.cancel",
            json!({
                "session_id": ua_sid,
                "reason": "cancel-during-append",
            }),
        )
        .await
        .expect("session.cancel ack");
    assert_eq!(cancel_ack["cancelled"], json!(true));

    append_gate.release();

    let resp_a = tokio::time::timeout(Duration::from_secs(15), turn_a_task)
        .await
        .expect("turn A timeout")
        .expect("turn A join");

    assert_eq!(resp_a["summary"]["cancelled"], json!(false));
    assert_eq!(resp_a["summary"]["model_turns"], json!(1));
    assert_eq!(resp_a["reply"].as_str(), Some("reply-a-saved"));
    let end_id_a = resp_a["end_entry_id"]
        .as_str()
        .expect("end_entry_id for saved turn A")
        .to_owned();

    let entries = load_jsonl_entries(&home.path().join("user-agent").join("session.jsonl"));
    let persisted_a = entries
        .iter()
        .find(|e| e.id.as_str() == end_id_a)
        .expect("persisted AssistantTurn matching end_entry_id must exist on disk");
    match &persisted_a.kind {
        EntryKind::AssistantTurn { parts, .. } => {
            assert_eq!(assistant_text(parts), "reply-a-saved");
        }
        other => panic!("expected AssistantTurn at end_entry_id, got: {other:?}"),
    }

    // Subsequent Turn C MUST succeed cleanly, proving zero stale cancel flag leaked.
    let resp_c = client
        .call(
            "user_agent.prompt",
            json!({
                "prompt": "prompt-c",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("turn C ok");
    assert_eq!(resp_c["summary"]["cancelled"], json!(false));
    assert_eq!(resp_c["summary"]["model_turns"], json!(1));
    assert_eq!(resp_c["reply"].as_str(), Some("reply-c"));

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cancel_during_user_message_append_returns_empty_cancelled_never_prior_reply() {
    let home = TempDir::new().expect("home tempdir");
    let model = Arc::new(BarrierModelClient::new());
    let fs = Arc::new(BarrierFs::new());

    model.push_script("turn-0-prior", Ok(ok_text_events("prior-turn-reply")));

    let mut append_gate =
        fs.add_append_barrier(&["\"type\":\"user_message\"", "cancel-before-model"]);

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_fs(fs.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let ua_init = client
        .call(
            "user_agent.init",
            json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
        )
        .await
        .expect("user_agent.init");
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();

    // Turn 0 completes cleanly with "prior-turn-reply".
    let resp0 = client
        .call(
            "user_agent.prompt",
            json!({
                "prompt": "turn-0-prior",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("turn 0 ok");
    assert_eq!(resp0["reply"].as_str(), Some("prior-turn-reply"));

    // Start Turn A; pause inside `append_line` while writing `UserMessage("cancel-before-model")`.
    let sock = running.socket_path().to_path_buf();
    let turn_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect A");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "cancel-before-model",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("turn A ok")
    });

    append_gate.wait_entered().await;

    let cancel_ack = client
        .call(
            "session.cancel",
            json!({
                "session_id": ua_sid,
                "reason": "cancel-before-model-reason",
            }),
        )
        .await
        .expect("session.cancel ack");
    assert_eq!(cancel_ack["cancelled"], json!(true));

    append_gate.release();

    let resp_a = tokio::time::timeout(Duration::from_secs(15), turn_a_task)
        .await
        .expect("turn A timeout")
        .expect("turn A join");

    assert_eq!(resp_a["summary"]["cancelled"], json!(true));
    assert_eq!(resp_a["summary"]["model_turns"], json!(0));
    assert_eq!(
        resp_a["reply"].as_str(),
        Some(""),
        "cancelled turn MUST return empty reply, NEVER prior turn's reply"
    );

    let entries = load_jsonl_entries(&home.path().join("user-agent").join("session.jsonl"));
    let user_a_idx = entries
        .iter()
        .position(|e| {
            matches!(
                &e.kind,
                EntryKind::UserMessage { text, .. } if text == "cancel-before-model"
            )
        })
        .expect("UserMessage('cancel-before-model') must be persisted");
    let after_a = &entries[user_a_idx + 1..];
    assert!(
        after_a
            .iter()
            .any(|e| matches!(&e.kind, EntryKind::Cancelled { .. })),
        "expected Cancelled entry after UserMessage('cancel-before-model'), got: {after_a:?}"
    );
    assert!(
        !after_a
            .iter()
            .any(|e| matches!(&e.kind, EntryKind::AssistantTurn { .. })),
        "expected ZERO AssistantTurn entries for cancelled turn A, got: {after_a:?}"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn succeeding_primary_turn_a_with_in_loop_steer_b_wait_true_attributes_both_and_updates_last_settled()
 {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    let fs = Arc::new(BarrierFs::new());

    // Part 1: user_agent primary A ("reply-a-primary") + in-loop steer B ("reply-b-steer")
    model.push_script("prompt-a", Ok(ok_text_events("reply-a-primary")));
    model.push_script("steer-b", Ok(ok_text_events("reply-b-steer")));
    let mut append_a_gate =
        fs.add_append_barrier(&["\"type\":\"assistant_turn\"", "reply-a-primary"]);

    // Part 2: thought-only / empty-text primary A + in-loop steer B
    model.push_script(
        "prompt-thought-only",
        Ok(thought_only_events("internal-reasoning-only")),
    );
    model.push_script(
        "steer-after-thought",
        Ok(ok_text_events("reply-after-thought")),
    );
    let mut append_thought_gate =
        fs.add_append_barrier(&["\"type\":\"assistant_turn\"", "internal-reasoning-only"]);

    // Part 3: swarm worker primary A + in-loop steer B verifying last_settled.end_entry_id == ent_b
    model.push_script("worker-prompt-a", Ok(ok_text_events("worker-reply-a")));
    model.push_script("worker-steer-b", Ok(ok_text_events("worker-reply-b")));
    let mut append_worker_gate =
        fs.add_append_barrier(&["\"type\":\"assistant_turn\"", "worker-reply-a"]);

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_fs(fs.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "user_agent.init",
            json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
        )
        .await
        .expect("user_agent.init");

    // --- Part 1: user_agent primary A + in-loop steer B (wait: true) ---
    let sock1 = running.socket_path().to_path_buf();
    let turn_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock1).await.expect("connect A");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "prompt-a",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("turn A ok")
    });

    // Pause strictly inside `append_line` of `AssistantTurn("reply-a-primary")`.
    append_a_gate.wait_entered().await;

    // Enqueue overlapping `steer-b` (`wait: true`, no `expected_epoch`) onto `control.steer_queue`
    // + `dispatch.control_waiters` so `agent_loop.rs:1352` drains it right after `append_line`.
    let meta_before_1 = fs.meta_read_count();
    let mut steer_b_fut = Box::pin(state.handle_request(rpc_req(
        101,
        "user_agent.prompt",
        json!({
            "prompt": "steer-b",
            "mode": "steer",
            "wait": true,
        }),
    )));
    let early_b = tokio::time::timeout(
        Duration::from_secs(10),
        drive_until_suspended(&mut steer_b_fut, || fs.meta_read_count() > meta_before_1),
    )
    .await
    .expect("steer B queued in control before append_line release");
    assert!(
        early_b.is_none(),
        "steer B must suspend waiting on control_waiters"
    );

    append_a_gate.release();

    let (resp_a, resp_b_rpc) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(15), turn_a_task)
                .await
                .expect("turn A timeout")
                .expect("turn A join")
        },
        async {
            tokio::time::timeout(Duration::from_secs(15), steer_b_fut)
                .await
                .expect("steer B timeout")
        }
    );

    assert!(
        resp_b_rpc.error().is_none(),
        "steer B must succeed: {:?}",
        resp_b_rpc.error()
    );
    let resp_b = resp_b_rpc.result().expect("steer B result");

    assert_eq!(resp_a["reply"].as_str(), Some("reply-a-primary"));
    assert_eq!(resp_b["reply"].as_str(), Some("reply-b-steer"));
    assert_eq!(resp_b["was_running"], json!(true));
    let ent_a = resp_a["end_entry_id"]
        .as_str()
        .expect("ent_a present")
        .to_owned();
    let ent_b = resp_b["end_entry_id"]
        .as_str()
        .expect("ent_b present")
        .to_owned();
    assert_ne!(
        ent_a, ent_b,
        "caller A and steer B must have distinct end_entry_ids"
    );

    let ua_entries = load_jsonl_entries(&home.path().join("user-agent").join("session.jsonl"));
    let persisted_a = ua_entries
        .iter()
        .find(|e| e.id.as_str() == ent_a)
        .expect("ent_a on disk");
    let persisted_b = ua_entries
        .iter()
        .find(|e| e.id.as_str() == ent_b)
        .expect("ent_b on disk");
    match (&persisted_a.kind, &persisted_b.kind) {
        (
            EntryKind::AssistantTurn { parts: pa, .. },
            EntryKind::AssistantTurn { parts: pb, .. },
        ) => {
            assert_eq!(assistant_text(pa), "reply-a-primary");
            assert_eq!(assistant_text(pb), "reply-b-steer");
        }
        other => panic!("expected AssistantTurn entries for A and B, got: {other:?}"),
    }

    // --- Part 2: thought-only / empty-text AssistantTurn(A) before in-loop Steer B ---
    let sock2 = running.socket_path().to_path_buf();
    let thought_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2)
            .await
            .expect("connect thought A");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "prompt-thought-only",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
        .expect("thought A ok")
    });

    append_thought_gate.wait_entered().await;

    let meta_before_2 = fs.meta_read_count();
    let mut after_thought_fut = Box::pin(state.handle_request(rpc_req(
        102,
        "user_agent.prompt",
        json!({
            "prompt": "steer-after-thought",
            "mode": "steer",
            "wait": true,
        }),
    )));
    let early_after = tokio::time::timeout(
        Duration::from_secs(10),
        drive_until_suspended(&mut after_thought_fut, || {
            fs.meta_read_count() > meta_before_2
        }),
    )
    .await
    .expect("steer-after-thought queued before release");
    assert!(early_after.is_none());

    append_thought_gate.release();

    let (thought_resp, after_rpc) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(15), thought_a_task)
                .await
                .expect("thought A timeout")
                .expect("thought A join")
        },
        async {
            tokio::time::timeout(Duration::from_secs(15), after_thought_fut)
                .await
                .expect("after-thought timeout")
        }
    );

    assert!(after_rpc.error().is_none(), "{:?}", after_rpc.error());
    let after_resp = after_rpc.result().expect("after_resp result");
    assert_eq!(
        thought_resp["reply"].as_str(),
        Some(""),
        "empty-text/thought-only turn A MUST NOT leak steer B's reply"
    );
    assert_eq!(after_resp["reply"].as_str(), Some("reply-after-thought"));
    let ent_thought = thought_resp["end_entry_id"]
        .as_str()
        .expect("ent_thought present");
    let ent_after = after_resp["end_entry_id"]
        .as_str()
        .expect("ent_after present");
    assert_ne!(ent_thought, ent_after);

    // --- Part 3: swarm worker verifies `last_settled.end_entry_id` reflects `ent_b` (not `ent_a`) ---
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-in-loop-steer",
                "title": "In-loop steer last_settled",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-in-loop-steer",
                "name": "w-attr",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");
    let w_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    let sock3 = running.socket_path().to_path_buf();
    let w_sid_a = w_sid.clone();
    let worker_a_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock3).await.expect("connect w A");
        c.call(
            "session.prompt",
            json!({
                "session_id": w_sid_a,
                "text": "worker-prompt-a",
                "wait": true,
            }),
        )
        .await
        .expect("worker A ok")
    });

    append_worker_gate.wait_entered().await;

    let mut worker_b_fut = Box::pin(state.handle_request(rpc_req(
        103,
        "session.prompt",
        json!({
            "session_id": w_sid,
            "text": "worker-steer-b",
            "mode": "steer",
            "wait": true,
        }),
    )));
    let early_wb = tokio::time::timeout(
        Duration::from_secs(10),
        drive_until_suspended(&mut worker_b_fut, || true),
    )
    .await
    .expect("worker steer B queued before release");
    assert!(early_wb.is_none());

    append_worker_gate.release();

    let (w_a_resp, w_b_rpc) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(15), worker_a_task)
                .await
                .expect("worker A timeout")
                .expect("worker A join")
        },
        async {
            tokio::time::timeout(Duration::from_secs(15), worker_b_fut)
                .await
                .expect("worker B timeout")
        }
    );
    assert_eq!(w_a_resp["accepted"], json!(true));
    assert!(w_b_rpc.error().is_none(), "{:?}", w_b_rpc.error());

    let worker_jsonl = home
        .path()
        .join("swarms")
        .join("sw-in-loop-steer")
        .join("sessions")
        .join("w-attr.jsonl");
    let worker_entries = load_jsonl_entries(&worker_jsonl);
    let ent_w_a = worker_entries
        .iter()
        .find_map(|e| match &e.kind {
            EntryKind::AssistantTurn { parts, .. } if assistant_text(parts) == "worker-reply-a" => {
                Some(e.id.as_str().to_owned())
            }
            _ => None,
        })
        .expect("worker-reply-a entry");
    let ent_w_b = worker_entries
        .iter()
        .find_map(|e| match &e.kind {
            EntryKind::AssistantTurn { parts, .. } if assistant_text(parts) == "worker-reply-b" => {
                Some(e.id.as_str().to_owned())
            }
            _ => None,
        })
        .expect("worker-reply-b entry");
    assert_ne!(ent_w_a, ent_w_b);

    let status = client
        .call("swarm.status", json!({ "swarm_id": "sw-in-loop-steer" }))
        .await
        .expect("swarm.status");
    let w_ls = &status["last_settled"]["w-attr"];
    assert_eq!(w_ls["outcome"], json!("completed"));
    assert_eq!(w_ls["turn_seq"], json!(1));
    assert_eq!(
        w_ls["end_entry_id"].as_str(),
        Some(ent_w_b.as_str()),
        "last_settled.end_entry_id must reflect post-steer ent_b, not pre-steer ent_a"
    );

    running.shutdown().await.expect("shutdown");
}
