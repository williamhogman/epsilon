//! Deterministic offline E2E regression tests for headless `epsilon run` (`CLI-01`..`CLI-04`).
//!
//! - `CLI-01`: Transient retry discards partial draft text from plain `epsilon run` stdout.
//! - `CLI-02`: Cancelled `epsilon run` (plain and `--json`) exits non-zero with clear diagnostic.
//! - `CLI-03`: `epsilon run --session ID --direnv <mode>` updates existing session's `direnv_mode`
//!   and fails closed on reflector sessions requesting non-`off`.
//! - `CLI-04`: Concurrent `epsilon run --session ID --mode follow-up` isolates each caller's
//!   stdout strictly to its own prompt's response.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{SessionId, TokenUsage};
use futures::Stream;
use serde_json::{Value, json};
use tokio::process::Command as TokioCommand;
use tokio::sync::Notify;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

const HERMETIC_STRIP_ENV_VARS: &[&str] = &[
    "EPSILON_SOCK",
    "EPSILON_HOME",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_SSH_BIN",
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
];

fn epsilon_tokio_cmd() -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd
}

fn text_done_stream(text: &'static str) -> ModelEventStream {
    let events: Vec<CoreResult<ModelStreamEvent>> = vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 10,
                output_tokens: 5,
                cached_tokens: 0,
                thought_tokens: 0,
                total_tokens: 15,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ];
    Box::pin(futures::stream::iter(events))
}

// -----------------------------------------------------------------------------
// CLI-01: Retry discards partial draft text from plain stdout
// -----------------------------------------------------------------------------

struct RetryDraftModel {
    calls: AtomicUsize,
}

#[async_trait]
impl ModelClient for RetryDraftModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
        if attempt == 0 {
            let events: Vec<CoreResult<ModelStreamEvent>> = vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "discarded".to_owned(),
                    thought_signature: None,
                }),
                Err(CoreError::Model(
                    "HTTP 503 Service Unavailable (simulated transient fault)".to_owned(),
                )),
            ];
            Ok(Box::pin(futures::stream::iter(events)))
        } else {
            Ok(text_done_stream("final"))
        }
    }
}

#[tokio::test]
async fn cli01_retry_discards_partial_draft_from_plain_stdout() {
    let home = tempfile::tempdir().expect("tempdir home");
    let ws = tempfile::tempdir().expect("tempdir ws");

    let model = Arc::new(RetryDraftModel {
        calls: AtomicUsize::new(0),
    });
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_transient_retry_base_backoff_ms(5)
        .with_enable_iroh_listener(false)
        .with_enable_auto_reflection(false);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect rpc");
    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": ws.path().to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    let out = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &sid,
            "give final answer",
        ])
        .output()
        .await
        .expect("run epsilon");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "epsilon run should succeed after retry; stderr={stderr:?}"
    );
    assert_eq!(
        stdout, "final\n",
        "plain stdout must contain ONLY committed final text, never discarded retry draft; got {stdout:?}"
    );
    assert!(!stdout.contains("discarded"));
    assert_eq!(model.calls.load(Ordering::SeqCst), 2);

    // Verify session tree agrees with stdout: only "final", zero "discarded".
    let tree = client
        .call("session.tree", json!({ "session_id": sid }))
        .await
        .expect("session.tree");
    let tree_str = tree.to_string();
    assert!(tree_str.contains("final"));
    assert!(!tree_str.contains("discarded"));

    running.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// CLI-02: Cancelled headless prompt exits non-zero with diagnostic
// -----------------------------------------------------------------------------

/// Stream that emits one text delta, notifies `delta_sent`, and then stays pending forever until
/// cancelled and dropped by `AgentLoop`.
struct PartialThenParkStream {
    first: Option<String>,
    delta_sent: Arc<Notify>,
}

impl Stream for PartialThenParkStream {
    type Item = CoreResult<ModelStreamEvent>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(delta) = self.first.take() {
            self.delta_sent.notify_waiters();
            return Poll::Ready(Some(Ok(ModelStreamEvent::TextDelta {
                text: delta,
                thought_signature: None,
            })));
        }
        Poll::Pending
    }
}

struct CancelParkingModel {
    delta_sent: Arc<Notify>,
}

#[async_trait]
impl ModelClient for CancelParkingModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Ok(Box::pin(PartialThenParkStream {
            first: Some("before".to_owned()),
            delta_sent: Arc::clone(&self.delta_sent),
        }))
    }
}

#[tokio::test]
async fn cli02_cancelled_headless_prompt_exits_nonzero_with_diagnostic() {
    let home = tempfile::tempdir().expect("tempdir home");
    let ws = tempfile::tempdir().expect("tempdir ws");

    let delta_sent = Arc::new(Notify::new());
    let model = Arc::new(CancelParkingModel {
        delta_sent: Arc::clone(&delta_sent),
    });
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_enable_iroh_listener(false)
        .with_enable_auto_reflection(false);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect rpc");

    // Part A: plain mode cancellation -> non-zero exit code + diagnostic on stderr + no partial leak.
    let created_plain = client
        .call(
            "session.create",
            json!({ "workspace_path": ws.path().to_string_lossy() }),
        )
        .await
        .expect("session.create plain");
    let sid_plain = created_plain["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    let notified = delta_sent.notified();
    tokio::pin!(notified);
    let child_plain = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &sid_plain,
            "stream and wait",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epsilon run plain");

    tokio::time::timeout(Duration::from_secs(10), notified)
        .await
        .expect("model stream should start and emit partial delta");

    client
        .call(
            "session.cancel",
            json!({ "session_id": sid_plain, "reason": "test cancel" }),
        )
        .await
        .expect("session.cancel plain");

    let plain_out = tokio::time::timeout(Duration::from_secs(10), child_plain.wait_with_output())
        .await
        .expect("plain epsilon run should exit promptly after cancel")
        .expect("wait plain");
    let plain_stdout = String::from_utf8_lossy(&plain_out.stdout);
    let plain_stderr = String::from_utf8_lossy(&plain_out.stderr);
    assert!(
        !plain_out.status.success(),
        "cancelled plain `epsilon run` MUST exit non-zero; stdout={plain_stdout:?} stderr={plain_stderr:?}"
    );
    assert!(
        plain_stderr.to_lowercase().contains("cancel"),
        "cancelled plain `epsilon run` MUST print clear cancellation diagnostic on stderr; got {plain_stderr:?}"
    );
    assert!(
        !plain_stdout.contains("before"),
        "uncommitted partial draft must not be printed on cancellation; got {plain_stdout:?}"
    );

    // Part B: `--json` mode cancellation -> still outputs JSON summary with `cancelled: true` AND exits non-zero.
    let created_json = client
        .call(
            "session.create",
            json!({ "workspace_path": ws.path().to_string_lossy() }),
        )
        .await
        .expect("session.create json");
    let sid_json = created_json["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    let notified_json = delta_sent.notified();
    tokio::pin!(notified_json);
    let child_json = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &sid_json,
            "--json",
            "stream and wait json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epsilon run json");

    tokio::time::timeout(Duration::from_secs(10), notified_json)
        .await
        .expect("json model stream should start");

    client
        .call(
            "session.cancel",
            json!({ "session_id": sid_json, "reason": "test cancel json" }),
        )
        .await
        .expect("session.cancel json");

    let json_out = tokio::time::timeout(Duration::from_secs(10), child_json.wait_with_output())
        .await
        .expect("json epsilon run should exit promptly after cancel")
        .expect("wait json");
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert!(
        !json_out.status.success(),
        "cancelled `epsilon run --json` MUST exit non-zero; stdout={json_stdout:?} stderr={json_stderr:?}"
    );
    let parsed_lines: Vec<Value> = json_stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).expect("every stdout line in --json must be valid JSON")
        })
        .collect();
    let final_line = parsed_lines
        .last()
        .expect("expected final JSON summary line");
    assert_eq!(
        final_line["summary"]["cancelled"],
        json!(true),
        "final JSON summary must report cancelled: true; got {final_line}"
    );

    running.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// CLI-03: Existing session applies `run --direnv` (and reflector rejects non-off)
// -----------------------------------------------------------------------------

struct FixedReplyModel(&'static str);

#[async_trait]
impl ModelClient for FixedReplyModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Ok(text_done_stream(self.0))
    }
}

#[tokio::test]
async fn cli03_existing_session_applies_direnv_override_and_rejects_reflector() {
    let home = tempfile::tempdir().expect("tempdir home");
    let ws = tempfile::tempdir().expect("tempdir ws");

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(Arc::new(FixedReplyModel("checked")))
        .with_enable_iroh_listener(false)
        .with_enable_auto_reflection(false);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect rpc");
    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws.path().to_string_lossy(),
                "direnv_mode": "off",
            }),
        )
        .await
        .expect("session.create off");
    let sid = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    // Confirm initial session.list shows direnv_mode == "off".
    let list_before = client
        .call("session.list", json!({}))
        .await
        .expect("session.list before");
    let entry_before = list_before["sessions"]
        .as_array()
        .expect("sessions array")
        .iter()
        .find(|s| s["session_id"].as_str() == Some(sid.as_str()))
        .expect("created session in list");
    assert_eq!(entry_before["direnv_mode"], json!("off"));

    // Run headless CLI with `--session ID --direnv auto`.
    let out = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &sid,
            "--direnv",
            "auto",
            "check",
        ])
        .output()
        .await
        .expect("epsilon run --direnv auto");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "epsilon run --session ID --direnv auto must succeed; stderr={stderr:?}"
    );
    assert_eq!(stdout, "checked\n");

    // Verify `session.list` now reports `direnv_mode == "auto"`.
    let list_after = client
        .call("session.list", json!({}))
        .await
        .expect("session.list after");
    let entry_after = list_after["sessions"]
        .as_array()
        .expect("sessions array")
        .iter()
        .find(|s| s["session_id"].as_str() == Some(sid.as_str()))
        .expect("updated session in list");
    assert_eq!(
        entry_after["direnv_mode"],
        json!("auto"),
        "existing session direnv_mode MUST update to auto"
    );

    // Reflector session MUST reject non-`off` direnv_mode fail-closed while permitting `off`.
    let refl = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws.path().to_string_lossy(),
                "is_reflector": true,
            }),
        )
        .await
        .expect("session.create reflector");
    let refl_sid = refl["session_id"].as_str().expect("refl sid").to_owned();

    let bad_out = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &refl_sid,
            "--direnv",
            "auto",
            "should fail",
        ])
        .output()
        .await
        .expect("epsilon run reflector --direnv auto");
    assert!(
        !bad_out.status.success(),
        "reflector session MUST reject --direnv auto fail-closed"
    );
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("reflector") && bad_stderr.contains("direnv_mode=off"),
        "expected clear reflector direnv rejection, got {bad_stderr:?}"
    );

    let ok_refl_set = client
        .call(
            "session.set_model",
            json!({ "session_id": refl_sid, "direnv_mode": "off" }),
        )
        .await
        .expect("reflector session allows direnv_mode=off");
    assert_eq!(ok_refl_set["direnv_mode"], json!("off"));

    running.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// CLI-04: Concurrent follow-up isolates each caller's stdout
// -----------------------------------------------------------------------------

struct GatedFollowUpModel {
    turn1_entered: Arc<Notify>,
    turn1_release: Arc<Notify>,
    replies: Mutex<VecDeque<&'static str>>,
}

#[async_trait]
impl ModelClient for GatedFollowUpModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let reply = {
            let mut guard = self.replies.lock().unwrap();
            guard.pop_front().expect("unexpected extra model call")
        };
        if reply == "answerFirst" {
            self.turn1_entered.notify_waiters();
            self.turn1_release.notified().await;
        }
        Ok(text_done_stream(reply))
    }
}

#[tokio::test]
async fn cli04_concurrent_follow_up_isolates_caller_outputs() {
    let home = tempfile::tempdir().expect("tempdir home");
    let ws = tempfile::tempdir().expect("tempdir ws");

    let turn1_entered = Arc::new(Notify::new());
    let turn1_release = Arc::new(Notify::new());
    let model = Arc::new(GatedFollowUpModel {
        turn1_entered: Arc::clone(&turn1_entered),
        turn1_release: Arc::clone(&turn1_release),
        replies: Mutex::new(VecDeque::from(["answerFirst", "answerSecond"])),
    });

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_enable_iroh_listener(false)
        .with_enable_auto_reflection(false);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect rpc");
    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": ws.path().to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let sid_typed = SessionId::from(sid.clone());

    // Start Caller 1 and wait until it is paused inside the scripted model.
    let turn1_wait = turn1_entered.notified();
    tokio::pin!(turn1_wait);
    let caller1 = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &sid,
            "askFirst",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn caller1");

    tokio::time::timeout(Duration::from_secs(10), turn1_wait)
        .await
        .expect("caller1 should enter scripted model");

    // Start Caller 2 (`--mode follow-up`) while Caller 1 is paused in the model.
    let caller2 = epsilon_tokio_cmd()
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "run",
            "--session",
            &sid,
            "--mode",
            "follow-up",
            "askSecond",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn caller2");

    // Deterministically wait until Caller 2 is subscribed AND queued in `dispatch.inbox`
    // BEFORE releasing Caller 1's reply so Caller 2 is guaranteed to observe Caller 1's events.
    let queue_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while running.state().session_pending_inbox_len(&sid_typed).await == 0 {
        assert!(
            tokio::time::Instant::now() < queue_deadline,
            "caller2 follow-up prompt did not enqueue onto session inbox"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Release Caller 1 -> emits "answerFirst", then Caller 2 runs -> emits "answerSecond".
    turn1_release.notify_one();

    let (out1, out2) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(caller1.wait_with_output(), caller2.wait_with_output())
    })
    .await
    .expect("both callers should complete promptly");
    let out1 = out1.expect("wait caller1");
    let out2 = out2.expect("wait caller2");

    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);

    assert!(out1.status.success(), "caller1 failed: stderr={stderr1:?}");
    assert!(out2.status.success(), "caller2 failed: stderr={stderr2:?}");
    assert_eq!(
        stdout1, "answerFirst\n",
        "caller1 must receive ONLY answerFirst; got {stdout1:?}"
    );
    assert_eq!(
        stdout2, "answerSecond\n",
        "caller2 must receive ONLY answerSecond (never answerFirst); got {stdout2:?}"
    );

    running.shutdown().await.expect("shutdown");
}
