//! End-to-end deterministic fault-injection tests for `WatchdogModelClient`, transient stall retry
//! (`TurnRetryScheduled { clear_partial_draft: true }`), retry exhaustion (`TurnError` + `Idle`),
//! `is_transient_model_error`, and `SessionDriverGuard::drop` panic cleanup.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelMessage, ModelMessageRole,
    ModelPart, ModelRequest, ModelStreamEvent, StreamWatchdogConfig,
};
use epsilon_daemon::{DaemonConfig, DaemonState, WatchdogModelClient, is_transient_model_error};
use epsilon_proto::{
    DaemonEvent, EventScope, FaultClass, MemberState, ModelConfig, RpcError, RpcId, RpcOutcome,
    RpcRequest, SessionId, SessionState, SwarmId, ThinkingLevel,
};
use futures::{StreamExt, stream};
use serde_json::{Value, json};
use tempfile::TempDir;

async fn rpc_call(
    state: &Arc<DaemonState>,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Ok(val) => Ok(val),
        RpcOutcome::Err(err) => Err(err),
    }
}

fn fast_watchdog_config() -> StreamWatchdogConfig {
    let mut cfg = StreamWatchdogConfig::enforced_default();
    cfg.connect_timeout_ms = 2_000;
    cfg.ttft_base_ms = 200;
    cfg.ttft_per_100k_prompt_tokens_ms = 0;
    cfg.ttft_reasoning_bonus_ms.clear();
    cfg.think_wire_idle_ms = 300;
    cfg.content_idle_ms = 80;
    cfg.tool_args_idle_ms = 80;
    cfg.server_tool_idle_ms = 200;
    cfg.await_done_idle_ms = 80;
    cfg.comment_only_cap_ms = 140;
    cfg
}

/// Model client where the first `stall_attempts` emit partial tokens then stall forever,
/// and subsequent attempts succeed cleanly.
struct StallThenSucceedClient {
    attempts: AtomicUsize,
    stall_attempts: usize,
}

#[async_trait]
impl ModelClient for StallThenSucceedClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        if attempt < self.stall_attempts {
            let s = stream::unfold(0u8, |step| async move {
                match step {
                    0 => Some((
                        Ok(ModelStreamEvent::TextDelta {
                            text: "Stale partial ".to_owned(),
                            thought_signature: None,
                        }),
                        1,
                    )),
                    1 => {
                        // Stall silently forever; WatchdogModelClient must abort us.
                        std::future::pending::<()>().await;
                        None
                    }
                    _ => None,
                }
            });
            Ok(Box::pin(s))
        } else {
            Ok(Box::pin(stream::iter(vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "Clean attempt 2".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }
}

#[tokio::test]
async fn daemon_mid_stream_stall_retries_with_clear_partial_draft_and_succeeds() {
    let tmp = TempDir::new().expect("tempdir");
    let workspace = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace).expect("ws");

    let model = Arc::new(StallThenSucceedClient {
        attempts: AtomicUsize::new(0),
        stall_attempts: 1,
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home"))
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_transient_retry_base_backoff_ms(10)
        .with_stream_watchdog_config(fast_watchdog_config());
    let (state, _hub) = DaemonState::initialize(cfg).await.expect("daemon state");

    let created = rpc_call(
        &state,
        "session.create",
        json!({ "workspace_path": workspace.to_string_lossy() }),
    )
    .await
    .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().expect("session_id"));

    let mut sub = state.subscribe_events(EventScope::Session(sid.clone()), Some(0));

    let prompt_res = tokio::time::timeout(
        Duration::from_secs(5),
        rpc_call(
            &state,
            "session.prompt",
            json!({ "session_id": sid.as_str(), "text": "hello", "wait": true }),
        ),
    )
    .await
    .expect("prompt must not hang")
    .expect("retry should succeed on attempt 2");
    assert_eq!(prompt_res["summary"]["final_state"], "idle");
    assert_eq!(model.attempts.load(Ordering::SeqCst), 2);

    // Collect published session events.
    let mut events = Vec::new();
    while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(50), sub.rx.recv()).await {
        events.push(env.event);
    }

    assert!(
        events.iter().any(|ev| matches!(
            ev,
            DaemonEvent::TurnRetryScheduled {
                session_id,
                fault_class: FaultClass::ProviderStreamStalled,
                attempt: 1,
                clear_partial_draft: true,
                ..
            } if *session_id == sid
        )),
        "expected TurnRetryScheduled {{ clear_partial_draft: true }} before attempt 2, got: {events:?}"
    );

    // Verify persisted session tree contains ONLY clean attempt 2 text (no stale partial prefix).
    let opened = rpc_call(
        &state,
        "session.open",
        json!({ "session_id": sid.as_str() }),
    )
    .await
    .expect("session.open");
    assert_eq!(opened["session"]["state"], "idle");
    let entries_str = opened["entries"].to_string();
    assert!(
        entries_str.contains("Clean attempt 2"),
        "expected clean attempt 2 text in entries: {entries_str}"
    );
    assert!(
        !entries_str.contains("Stale partial"),
        "stale partial draft from stalled attempt 1 must NOT be committed: {entries_str}"
    );
}

#[tokio::test]
async fn daemon_mid_stream_stall_exhausting_retries_emits_turn_error_and_idle() {
    let tmp = TempDir::new().expect("tempdir");
    let workspace = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace).expect("ws");

    let model = Arc::new(StallThenSucceedClient {
        attempts: AtomicUsize::new(0),
        stall_attempts: 99,
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home"))
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_transient_retry_base_backoff_ms(5)
        .with_stream_watchdog_config(fast_watchdog_config());
    let (state, _hub) = DaemonState::initialize(cfg).await.expect("daemon state");

    let created = rpc_call(
        &state,
        "session.create",
        json!({ "workspace_path": workspace.to_string_lossy() }),
    )
    .await
    .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().expect("session_id"));

    let mut sub = state.subscribe_events(EventScope::Session(sid.clone()), Some(0));

    let prompt_err = tokio::time::timeout(
        Duration::from_secs(5),
        rpc_call(
            &state,
            "session.prompt",
            json!({ "session_id": sid.as_str(), "text": "hello", "wait": true }),
        ),
    )
    .await
    .expect("exhausted stall retries must return promptly")
    .expect_err("all attempts stalled so prompt must fail");
    assert!(
        prompt_err.message.contains("stalled"),
        "expected stall error message, got: {}",
        prompt_err.message
    );

    let mut events = Vec::new();
    while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(50), sub.rx.recv()).await {
        events.push(env.event);
    }

    assert!(
        events.iter().any(
            |ev| matches!(ev, DaemonEvent::TurnError { session_id, .. } if *session_id == sid)
        ),
        "expected TurnError on retry exhaustion, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            DaemonEvent::SessionStateChanged {
                session_id,
                state: SessionState::Idle,
            } if *session_id == sid
        )),
        "expected SessionStateChanged(Idle) on retry exhaustion, got: {events:?}"
    );

    let opened = rpc_call(
        &state,
        "session.open",
        json!({ "session_id": sid.as_str() }),
    )
    .await
    .expect("session.open");
    assert_eq!(opened["session"]["state"], "idle");
}

struct PauseThenThinkClient;

#[async_trait]
impl ModelClient for PauseThenThinkClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        // Pause 150ms before headers (> content_idle_ms=50ms, < ttft_base_ms=300ms).
        tokio::time::sleep(Duration::from_millis(150)).await;
        let s = stream::unfold(0u8, |step| async move {
            match step {
                0 => Some((
                    Ok(ModelStreamEvent::ThoughtDelta {
                        text: "deep thought 1".to_owned(),
                        thought_signature: None,
                    }),
                    1,
                )),
                1 => {
                    // Pause 180ms between thinking chunks (> content_idle_ms=50ms, < think_wire_idle_ms=300ms).
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    Some((
                        Ok(ModelStreamEvent::ThoughtDelta {
                            text: " deep thought 2".to_owned(),
                            thought_signature: None,
                        }),
                        2,
                    ))
                }
                2 => Some((
                    Ok(ModelStreamEvent::TextDelta {
                        text: "final answer".to_owned(),
                        thought_signature: None,
                    }),
                    3,
                )),
                3 => Some((
                    Ok(ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    }),
                    4,
                )),
                _ => None,
            }
        });
        Ok(Box::pin(s))
    }
}

#[tokio::test(start_paused = true)]
async fn watchdog_model_client_allows_pre_first_token_and_thinking_pauses_deterministically() {
    let mut cfg = StreamWatchdogConfig::enforced_default();
    cfg.ttft_base_ms = 300;
    cfg.ttft_per_100k_prompt_tokens_ms = 0;
    cfg.ttft_reasoning_bonus_ms.clear();
    cfg.think_wire_idle_ms = 300;
    cfg.content_idle_ms = 50;

    let wd_client = WatchdogModelClient::new(Arc::new(PauseThenThinkClient), cfg);
    let mut model = ModelConfig::new("gemini-4-neon");
    model.thinking_level = ThinkingLevel::High;
    let req = ModelRequest {
        model,
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "solve".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: Vec::new(),
    };

    let events: Vec<ModelStreamEvent> = wd_client
        .stream_turn(req)
        .await
        .expect("stream must open")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("must not false-abort"))
        .collect();

    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::TextDelta { text, .. } if text == "final answer"
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );
}

#[test]
fn transient_model_error_classifier_covers_stalls_truncated_eof_and_h2_resets() {
    let retryable_cases = [
        "Gemini provider stream stalled in StreamingContent after 45000ms wire silence (budget 45000ms)",
        "OpenAI provider stream stalled in StreamingContent (comment-only keepalive cap 120000ms exceeded)",
        "provider_stream_stalled in AwaitingDone",
        "Gemini truncated stream without finishReason",
        "Gemini SSE stream ended prematurely without finishReason",
        "OpenAI SSE stream ended unexpectedly without terminal response.completed",
        "OpenAI SSE stream ended without any response events",
        "OpenAI SSE stream ended with [DONE] before terminal response.completed",
        "OpenAI incomplete function call arguments at EOF",
        "http2 error: stream error received: RST_STREAM",
        "upstream sent GOAWAY frame",
    ];
    for msg in retryable_cases {
        assert!(
            is_transient_model_error(&CoreError::Model(msg.to_owned())),
            "expected retryable transient error for: {msg}"
        );
    }

    let non_retryable_cases = [
        "Gemini API bad request (HTTP 400): INVALID_ARGUMENT",
        "OpenAI API unauthorized (HTTP 401): invalid api key",
        "Gemini API forbidden (HTTP 403): PERMISSION_DENIED",
        "OpenAI API not found (HTTP 404): model not found",
        "project token budget exhausted",
        "configuration error: missing key",
    ];
    for msg in non_retryable_cases {
        assert!(
            !is_transient_model_error(&CoreError::Model(msg.to_owned())),
            "expected fail-closed non-retryable error for: {msg}"
        );
    }
    assert!(!is_transient_model_error(&CoreError::Cancelled));
}

struct PanickingModelClient;

#[async_trait]
impl ModelClient for PanickingModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        panic!("simulated unexpected panic inside session driver");
    }
}

#[tokio::test]
async fn session_driver_guard_drop_recovers_session_and_swarm_member_on_panic() {
    let tmp = TempDir::new().expect("tempdir");
    let workspace = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace).expect("ws");

    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home"))
        .with_model(Arc::new(PanickingModelClient) as Arc<dyn ModelClient>)
        .with_stream_watchdog_config(fast_watchdog_config());
    let (state, _hub) = DaemonState::initialize(cfg).await.expect("daemon state");

    // 1. Standalone session: driver panic must transition session back to Idle, resolve `wait: true`
    //    caller cleanly with an error, and publish `TurnError` + `SessionStateChanged { Idle }`.
    let created = rpc_call(
        &state,
        "session.create",
        json!({ "workspace_path": workspace.to_string_lossy() }),
    )
    .await
    .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().expect("session_id"));

    let mut sub = state.subscribe_events(EventScope::Session(sid.clone()), Some(0));

    let prompt_err = tokio::time::timeout(
        Duration::from_secs(3),
        rpc_call(
            &state,
            "session.prompt",
            json!({ "session_id": sid.as_str(), "text": "trigger panic", "wait": true }),
        ),
    )
    .await
    .expect("waiter must be resolved on driver panic, never hung")
    .expect_err("panicking driver must return error to waiter");
    assert!(
        prompt_err
            .message
            .contains("session driver terminated unexpectedly"),
        "unexpected panic cleanup error: {}",
        prompt_err.message
    );

    let mut events = Vec::new();
    while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(50), sub.rx.recv()).await {
        events.push(env.event);
    }
    assert!(
        events.iter().any(
            |ev| matches!(ev, DaemonEvent::TurnError { session_id, .. } if *session_id == sid)
        ),
        "expected TurnError on driver panic, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            DaemonEvent::SessionStateChanged {
                session_id,
                state: SessionState::Idle,
            } if *session_id == sid
        )),
        "expected SessionStateChanged(Idle) on driver panic, got: {events:?}"
    );

    let opened = rpc_call(
        &state,
        "session.open",
        json!({ "session_id": sid.as_str() }),
    )
    .await
    .expect("session.open");
    assert_eq!(opened["session"]["state"], "idle");

    // 2. Swarm member session: driver panic must transition member out of `Working` to `Waiting`.
    let swarm_resp = rpc_call(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": workspace.to_string_lossy(),
            "title": "panic-cleanup-swarm",
        }),
    )
    .await
    .expect("swarm.create");
    let swarm_id = SwarmId::from(swarm_resp["roster"]["swarm_id"].as_str().expect("swarm_id"));
    let coord_sid = SessionId::from(
        swarm_resp["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .expect("coord_sid"),
    );

    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        rpc_call(
            &state,
            "session.prompt",
            json!({ "session_id": coord_sid.as_str(), "text": "panic coord", "wait": true }),
        ),
    )
    .await
    .expect("swarm member waiter must resolve on panic");

    // Give the spawned swarm cleanup task a brief moment to transition Working -> Waiting.
    let mut member_state = MemberState::Working;
    for _ in 0..40 {
        let status = rpc_call(
            &state,
            "swarm.status",
            json!({ "swarm_id": swarm_id.as_str() }),
        )
        .await
        .expect("swarm.status");
        if let Some(coord) = status["roster"]["members"].get("coordinator")
            && let Ok(st) = serde_json::from_value::<MemberState>(coord["state"].clone())
        {
            member_state = st;
            if member_state != MemberState::Working {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        member_state,
        MemberState::Waiting,
        "swarm member must not remain wedged in Working after driver panic"
    );
}
