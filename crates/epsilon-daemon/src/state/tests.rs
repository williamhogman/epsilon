//! Unit tests for `crate::state` (model normalization, compaction cut safety, drain budget safety).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use epsilon_core::{CoreResult, ModelClient, WorkspaceFs};
use epsilon_gemini::GeminiAuth;
use epsilon_proto::{
    AssistantPart, EntryId, EntryKind, ModelConfig, RpcId, RpcOutcome, RpcRequest, SessionEntry,
    SessionId, TokenUsage,
};
use serde_json::json;

use super::compaction::{
    has_orphaned_tool_result, last_assistant_prompt_tokens, select_lossless_compaction_replaces_idx,
};
use super::rpc_gemini::normalize_cached_content_model;
use super::*;

#[test]
fn normalize_cached_content_model_ai_studio_accepts_short_and_prefixed_and_rejects_invalid() {
    let auth = GeminiAuth::api_key("test-key");

    assert_eq!(
        normalize_cached_content_model("gemini-2.5-pro", &auth).unwrap(),
        "models/gemini-2.5-pro"
    );
    assert_eq!(
        normalize_cached_content_model("  gemini-2.5-flash  ", &auth).unwrap(),
        "models/gemini-2.5-flash"
    );
    assert_eq!(
        normalize_cached_content_model("models/gemini-2.5-pro", &auth).unwrap(),
        "models/gemini-2.5-pro"
    );
    assert_eq!(
        normalize_cached_content_model("  models/gemini-2.5-pro  ", &auth).unwrap(),
        "models/gemini-2.5-pro"
    );

    for bad in [
        "",
        "   ",
        ".",
        "..",
        "models/",
        "models/.",
        "models/..",
        "/gemini-2.5-pro",
        "/models/gemini-2.5-pro",
        "../gemini-2.5-pro",
        "foo/bar",
        "models/a/b",
        "publishers/google/models/gemini-2.5-pro",
        "projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro",
        "gemini-2.5-pro?alt=json",
        "gemini-2.5-pro#frag",
        "gemini-2.5-pro%2fextra",
        "gemini 2.5 pro",
        r"gemini\2.5",
        "models/gemini\tpro",
        "models/gemini\npro",
        "models/gemini\x00pro",
    ] {
        let err = normalize_cached_content_model(bad, &auth)
            .expect_err(&format!("expected AI Studio to reject '{bad:?}'"));
        assert_eq!(
            err.code,
            RpcError::INVALID_PARAMS,
            "unexpected error code for '{bad:?}': {err:?}"
        );
    }
}

#[test]
fn normalize_cached_content_model_vertex_ai_enforces_scope_and_numeric_project_rule() {
    let string_proj_auth = GeminiAuth::vertex_adc("my-gcp-project", "us-central1");

    // Short, models/, publishers/google/models/, exact project, and numeric project number
    assert_eq!(
        normalize_cached_content_model("gemini-2.5-pro", &string_proj_auth).unwrap(),
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
    );
    assert_eq!(
        normalize_cached_content_model("models/gemini-2.5-pro", &string_proj_auth).unwrap(),
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
    );
    assert_eq!(
        normalize_cached_content_model(
            "publishers/google/models/gemini-2.5-pro",
            &string_proj_auth
        )
        .unwrap(),
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
    );
    assert_eq!(
        normalize_cached_content_model(
            "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro",
            &string_proj_auth
        )
        .unwrap(),
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro"
    );
    // Real GCP numeric project number allowed when configured project is a non-numeric string ID
    assert_eq!(
        normalize_cached_content_model(
            "projects/123456789012/locations/us-central1/publishers/google/models/gemini-2.5-pro",
            &string_proj_auth
        )
        .unwrap(),
        "projects/123456789012/locations/us-central1/publishers/google/models/gemini-2.5-pro"
    );

    for bad in [
        "",
        "   ",
        ".",
        "..",
        "models/",
        "publishers/google/models/",
        "publishers/other/models/gemini-2.5-pro",
        "projects/other-project/locations/us-central1/publishers/google/models/gemini-2.5-pro",
        "projects/my-gcp-project/locations/europe-west4/publishers/google/models/gemini-2.5-pro",
        "projects/123456789012/locations/europe-west4/publishers/google/models/gemini-2.5-pro",
        "projects/my-gcp-project/locations/us-central1/publishers/other/models/gemini-2.5-pro",
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/",
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/..",
        "projects/my-gcp-project/locations/us-central1/publishers/google/models/gemini-2.5-pro/extra",
        "../gemini-2.5-pro",
        "foo/bar",
        "models/gemini-2.5-pro?x=1",
        "models/gemini-2.5-pro#frag",
        "models/gemini-2.5-pro%2f",
        "models/gemini 2.5",
        r"models/gemini\pro",
        "models/gemini\x00pro",
    ] {
        let err = normalize_cached_content_model(bad, &string_proj_auth)
            .expect_err(&format!("expected Vertex AI to reject '{bad:?}'"));
        assert_eq!(
            err.code,
            RpcError::INVALID_PARAMS,
            "unexpected error code for '{bad:?}': {err:?}"
        );
    }

    // Configured numeric project number must reject any DIFFERENT numeric project number
    let numeric_proj_auth = GeminiAuth::vertex_adc("111111111111", "us-central1");
    assert_eq!(
        normalize_cached_content_model(
            "projects/111111111111/locations/us-central1/publishers/google/models/gemini-2.5-pro",
            &numeric_proj_auth
        )
        .unwrap(),
        "projects/111111111111/locations/us-central1/publishers/google/models/gemini-2.5-pro"
    );
    let mismatched = normalize_cached_content_model(
        "projects/222222222222/locations/us-central1/publishers/google/models/gemini-2.5-pro",
        &numeric_proj_auth,
    )
    .expect_err("mismatched numeric project must fail closed");
    assert_eq!(mismatched.code, RpcError::INVALID_PARAMS);
}

/// `[MUST-1]` Unit regression directly exercising the inner steer/follow-up drain loop:
/// when turn 1 exhausts the project `TokenBudget` and a follow-up arrives on `record.control()`
/// right before the drain loop, turn 1's own `session.prompt(wait: true)` caller MUST preserve
/// turn 1's completed `Ok` summary (`EPS-TRIAGE-007`), while the drain loop MUST observe turn 1's
/// already-recorded spend, reject the control follow-up fail-closed (`[D62]`) with `TurnError`,
/// `last_settled` fault attribution, and `INVALID_STATE` on any control waiter, preserve turn 1's
/// tokens in `project.json`, reject subsequent prompts fail-closed, and exit cleanly without
/// spinning.
#[tokio::test]
async fn drain_loop_rejects_control_followup_and_preserves_turn1_budget_spend() {
    use async_trait::async_trait;
    use epsilon_core::{ModelEventStream, ModelRequest, ModelStreamEvent};
    use epsilon_proto::{DaemonEvent, EventScope, ProjectRecord, RpcId, RpcOutcome};
    use futures::stream;
    use tempfile::TempDir;
    use tokio::sync::oneshot;

    struct OneTurnModel {
        calls: AtomicU64,
    }

    #[async_trait]
    impl ModelClient for OneTurnModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let events = vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "Turn 1 exhausted budget".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    finish_reason: Some("STOP".to_owned()),
                    usage: Some(TokenUsage {
                        prompt_tokens: 60,
                        cached_tokens: 0,
                        thought_tokens: 0,
                        output_tokens: 40,
                        total_tokens: 100,
                    }),
                }),
            ];
            Ok(Box::pin(stream::iter(events)))
        }
    }

    struct InjectControlOnProjectWriteFs {
        inner: crate::os_seams::OsWorkspaceFs,
        armed: AtomicBool,
        injected: AtomicBool,
        record_slot: StdMutex<Option<Arc<SessionRecord>>>,
        control_waiter_tx: StdMutex<Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>>,
    }

    #[async_trait]
    impl WorkspaceFs for InjectControlOnProjectWriteFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.inner.read_bytes(path).await
        }
        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            self.inner.read_to_string(path).await
        }
        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.inner.write_bytes(path, data).await?;
            if path.ends_with("project.json")
                && self.armed.load(Ordering::SeqCst)
                && !self.injected.swap(true, Ordering::SeqCst)
                && let Some(record) = self
                    .record_slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
            {
                record.control().enqueue_follow_up("late control follow-up");
                if let Some(tx) = self
                    .control_waiter_tx
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .control_waiters
                        .push(tx);
                }
            }
            Ok(())
        }
        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            self.inner.append_line(path, line).await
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

    let tmp = TempDir::new().unwrap();
    let model = Arc::new(OneTurnModel {
        calls: AtomicU64::new(0),
    });
    let (ctrl_waiter_tx, ctrl_waiter_rx) = oneshot::channel();
    let fs = Arc::new(InjectControlOnProjectWriteFs {
        inner: crate::os_seams::OsWorkspaceFs::new(),
        armed: AtomicBool::new(false),
        injected: AtomicBool::new(false),
        record_slot: StdMutex::new(None),
        control_waiter_tx: StdMutex::new(Some(ctrl_waiter_tx)),
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model.clone())
        .with_fs(fs.clone());
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let create_proj = state
        .handle_request(RpcRequest::new(
            RpcId::from(1u64),
            "project.create",
            json!({
                "slug": "drain-cap",
                "repo_path": tmp.path().to_string_lossy(),
                "max_total_tokens": 100,
            }),
        ))
        .await;
    assert!(matches!(create_proj.outcome, RpcOutcome::Ok(_)));

    let create_sw = state
        .handle_request(RpcRequest::new(
            RpcId::from(2u64),
            "swarm.create",
            json!({
                "swarm_id": "sw-drain-cap",
                "title": "Drain Cap Swarm",
                "base_repo_path": tmp.path().to_string_lossy(),
                "project": "drain-cap",
            }),
        ))
        .await;
    let RpcOutcome::Ok(sw_val) = create_sw.outcome else {
        panic!("swarm.create failed");
    };
    let coord_sid = SessionId::from(
        sw_val["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .unwrap()
            .to_owned(),
    );

    let mut session_events = state
        .events
        .subscribe(EventScope::Session(coord_sid.clone()), None);

    let record = state.ensure_session_loaded(&coord_sid).await.unwrap();
    *fs.record_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(record.clone());
    fs.armed.store(true, Ordering::SeqCst);

    // Run turn 1: spends 100/100, writes project.json -> hook enqueues control follow-up ->
    // inner drain loop rejects follow-up fail-closed while preserving turn 1's own completed
    // outcome for caller 1 (`EPS-TRIAGE-007`).
    let prompt_resp = state
        .handle_request(RpcRequest::new(
            RpcId::from(3u64),
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Turn 1", "wait": true }),
        ))
        .await;
    match prompt_resp.outcome {
        RpcOutcome::Ok(val) => {
            assert_eq!(val["accepted"], json!(true));
            assert_eq!(val["summary"]["model_turns"], json!(1));
            assert_eq!(val["summary"]["cancelled"], json!(false));
            assert_eq!(val["summary"]["total_usage"]["total_tokens"], json!(100));
        }
        RpcOutcome::Err(err) => {
            panic!("turn 1 completed before late control follow-up; expected Ok, got: {err:?}")
        }
    }

    assert!(fs.injected.load(Ordering::SeqCst));
    assert_eq!(
        model.calls.load(Ordering::SeqCst),
        1,
        "control follow-up must not invoke ModelClient after turn 1 exhausted budget"
    );

    // Any control waiter attached to the rejected control follow-up MUST receive INVALID_STATE.
    let ctrl_err = ctrl_waiter_rx
        .await
        .expect("control waiter must be resolved")
        .expect_err("control follow-up must be rejected for exceeding token budget");
    let ctrl_rpc_err = map_core_err(ctrl_err);
    assert_eq!(ctrl_rpc_err.code, error_codes::INVALID_STATE);
    assert!(
        ctrl_rpc_err.message.contains("total token budget exceeded"),
        "unexpected control waiter err: {}",
        ctrl_rpc_err.message
    );

    // `DaemonEvent::TurnError` MUST be emitted for the rejected control follow-up.
    let mut saw_budget_turn_error = false;
    while let Ok(env) = session_events.rx.try_recv() {
        if let DaemonEvent::TurnError {
            session_id,
            message,
        } = env.event
            && session_id == coord_sid
            && message.contains("total token budget exceeded")
        {
            saw_budget_turn_error = true;
        }
    }
    assert!(
        saw_budget_turn_error,
        "expected DaemonEvent::TurnError for budget-rejected control follow-up"
    );

    // `session_last_settled` MUST record `faulted: true` with the budget error.
    let settled = state
        .session_last_settled(&coord_sid)
        .expect("session_last_settled must be recorded");
    assert_eq!(settled.outcome, SettledTurnOutcome::Faulted);
    assert!(settled.faulted);
    assert!(
        settled
            .error
            .as_deref()
            .is_some_and(|m| m.contains("total token budget exceeded")),
        "unexpected last_settled error: {:?}",
        settled.error
    );

    // Driver MUST have exited cleanly (not spinning on the budget-blocked control queue).
    {
        let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        assert!(!dispatch.running);
        assert_eq!(dispatch.active_drivers, 0);
    }

    // Subsequent `session.prompt` MUST fail closed with `INVALID_STATE: total token budget exceeded`.
    let followup_resp = state
        .handle_request(RpcRequest::new(
            RpcId::from(4u64),
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Turn 2", "wait": true }),
        ))
        .await;
    match followup_resp.outcome {
        RpcOutcome::Err(err) => {
            assert_eq!(err.code, error_codes::INVALID_STATE);
            assert!(
                err.message.contains("total token budget exceeded"),
                "unexpected subsequent prompt err: {}",
                err.message
            );
        }
        RpcOutcome::Ok(val) => {
            panic!("expected subsequent session.prompt budget failure, got: {val}")
        }
    }
    assert_eq!(
        model.calls.load(Ordering::SeqCst),
        1,
        "subsequent over-budget prompt must not invoke ModelClient"
    );

    // Turn 1's spent tokens MUST remain durably recorded in `project.json` on disk.
    let raw = std::fs::read_to_string(
        tmp.path()
            .join("projects")
            .join("drain-cap")
            .join("project.json"),
    )
    .expect("project.json must exist");
    let persisted: ProjectRecord = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        persisted.token_budget.as_ref().unwrap().spent_total_tokens,
        100
    );
}

#[test]
fn select_lossless_compaction_replaces_idx_forward_advances_or_noops_when_cannot_step_back() {
    use epsilon_proto::{CoreTool, SessionMeta, ToolCall, ToolResult};

    let mk = |id: &str, parent: Option<&str>, kind: EntryKind| SessionEntry {
        id: EntryId::from(id),
        parent_id: parent.map(EntryId::from),
        ts_ms: 1,
        kind,
        idempotency_key: None,
    };
    let meta = || {
        EntryKind::SessionMeta(SessionMeta {
            session_id: SessionId::from("sess-cut"),
            project_key: "proj".to_owned(),
            workspace_path: "/tmp".to_owned(),
            title: None,
            model: ModelConfig::new("gemini-3-flash-preview"),
            created_at_ms: 1,
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        })
    };
    let call_part = |cid: &str| {
        AssistantPart::ToolCall(ToolCall {
            id: cid.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo hi" }),
            thought_signature: None,
        })
    };
    let tr = |cid: &str| {
        EntryKind::ToolResult(ToolResult {
            call_id: cid.to_owned(),
            tool: CoreTool::Bash,
            output: "hi".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        })
    };
    let text_asst = |t: &str| EntryKind::AssistantTurn {
        parts: vec![AssistantPart::Text {
            text: t.to_owned(),
            thought_signature: None,
        }],
        finish_reason: Some("STOP".to_owned()),
        usage: None,
    };

    // Case 1: [Meta, Asst(ToolCall c1), TR(c1), Asst(text)] with keep_recent = 2.
    // Stepping backward from index 1 would cross index 0 -> advances forward to index 2,
    // keeping only [Asst(text)] with zero orphaned ToolResults.
    let entries_fwd = [
        mk("e0", None, meta()),
        mk(
            "e1",
            Some("e0"),
            EntryKind::AssistantTurn {
                parts: vec![call_part("c1")],
                finish_reason: Some("TOOL_CALLS".to_owned()),
                usage: None,
            },
        ),
        mk("e2", Some("e1"), tr("c1")),
        mk("e3", Some("e2"), text_asst("done")),
    ];
    let refs_fwd: Vec<&SessionEntry> = entries_fwd.iter().collect();
    assert_eq!(
        select_lossless_compaction_replaces_idx(&refs_fwd, 2),
        Some(2)
    );
    assert!(!has_orphaned_tool_result(&refs_fwd[3..]));

    // Case 2: [Meta, Asst(ToolCall c1, c2), TR(c1), TR(c2)] with keep_recent = 2.
    // Backward crosses 0 and forward hits branch.len() - 1 -> clean no-op (None).
    let entries_noop = [
        mk("e0", None, meta()),
        mk(
            "e1",
            Some("e0"),
            EntryKind::AssistantTurn {
                parts: vec![call_part("c1"), call_part("c2")],
                finish_reason: Some("TOOL_CALLS".to_owned()),
                usage: None,
            },
        ),
        mk("e2", Some("e1"), tr("c1")),
        mk("e3", Some("e2"), tr("c2")),
    ];
    let refs_noop: Vec<&SessionEntry> = entries_noop.iter().collect();
    assert_eq!(select_lossless_compaction_replaces_idx(&refs_noop, 2), None);

    // Case 3: Prior compaction node at index 3:
    // [Meta, U1, A1, Compaction(replaces=e1), Asst(ToolCall c1), TR(c1), Asst(text)]
    // keep_recent = 2 -> backward cannot cross prev_idx = 3 -> advances forward to index 5.
    let entries_prior = [
        mk("e0", None, meta()),
        mk(
            "e1",
            Some("e0"),
            EntryKind::UserMessage {
                text: "u1".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
        ),
        mk("e2", Some("e1"), text_asst("a1")),
        mk(
            "e3",
            Some("e2"),
            EntryKind::Compaction {
                summary: "prior".to_owned(),
                replaces_through_id: EntryId::from("e1"),
            },
        ),
        mk(
            "e4",
            Some("e3"),
            EntryKind::AssistantTurn {
                parts: vec![call_part("c1")],
                finish_reason: Some("TOOL_CALLS".to_owned()),
                usage: None,
            },
        ),
        mk("e5", Some("e4"), tr("c1")),
        mk("e6", Some("e5"), text_asst("done")),
    ];
    let refs_prior: Vec<&SessionEntry> = entries_prior.iter().collect();
    assert_eq!(
        select_lossless_compaction_replaces_idx(&refs_prior, 2),
        Some(5)
    );
    assert!(!has_orphaned_tool_result(&refs_prior[6..]));
}

#[tokio::test]
async fn last_assistant_prompt_tokens_stops_scanning_at_compaction_node() {
    use epsilon_proto::{RpcId, RpcOutcome, TokenUsage};
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cfg = DaemonConfig::for_home_dir(tmp.path()).with_auto_compact_prompt_tokens(None);
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();
    let created = state
        .handle_request(RpcRequest::new(
            RpcId::from(1u64),
            "session.create",
            json!({ "workspace_path": tmp.path().to_string_lossy() }),
        ))
        .await;
    let RpcOutcome::Ok(val) = created.outcome else {
        panic!("session.create failed");
    };
    let sid = SessionId::from(val["session_id"].as_str().unwrap().to_owned());
    let session_path = val["session_path"].as_str().unwrap().to_owned();
    let record = state.ensure_session_loaded(&sid).await.unwrap();

    // Append a high-token AssistantTurn followed by a Compaction node directly to JSONL.
    let root_id = {
        let agent = record.agent.lock().await;
        agent.tree().head_id().unwrap().clone()
    };
    let u1 = SessionEntry {
        id: EntryId::from("ent-u1"),
        parent_id: Some(root_id),
        ts_ms: 10,
        kind: EntryKind::UserMessage {
            text: "hi".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    };
    let a1 = SessionEntry {
        id: EntryId::from("ent-a1"),
        parent_id: Some(u1.id.clone()),
        ts_ms: 11,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: "hello".to_owned(),
                thought_signature: None,
            }],
            finish_reason: Some("STOP".to_owned()),
            usage: Some(TokenUsage {
                prompt_tokens: 450_000,
                output_tokens: 100,
                total_tokens: 450_100,
                ..TokenUsage::default()
            }),
        },
        idempotency_key: None,
    };
    let c1 = SessionEntry {
        id: EntryId::from("ent-c1"),
        parent_id: Some(a1.id.clone()),
        ts_ms: 12,
        kind: EntryKind::Compaction {
            summary: "compacted".to_owned(),
            replaces_through_id: u1.id.clone(),
        },
        idempotency_key: None,
    };
    for entry in [&u1, &a1, &c1] {
        let line = serde_json::to_string(entry).unwrap();
        state.fs.append_line(&session_path, &line).await.unwrap();
    }
    let reloaded = AgentLoop::load(
        state.agent_deps(),
        record.agent.lock().await.config().clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        last_assistant_prompt_tokens(&reloaded),
        None,
        "last_assistant_prompt_tokens must stop scanning at EntryKind::Compaction"
    );

    // After a post-compaction AssistantTurn, scanning returns its fresh prompt_tokens.
    let a2 = SessionEntry {
        id: EntryId::from("ent-a2"),
        parent_id: Some(c1.id.clone()),
        ts_ms: 13,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: "fresh".to_owned(),
                thought_signature: None,
            }],
            finish_reason: Some("STOP".to_owned()),
            usage: Some(TokenUsage {
                prompt_tokens: 250,
                output_tokens: 20,
                total_tokens: 270,
                ..TokenUsage::default()
            }),
        },
        idempotency_key: None,
    };
    state
        .fs
        .append_line(&session_path, &serde_json::to_string(&a2).unwrap())
        .await
        .unwrap();
    let reloaded2 = AgentLoop::load(
        state.agent_deps(),
        record.agent.lock().await.config().clone(),
    )
    .await
    .unwrap();
    assert_eq!(last_assistant_prompt_tokens(&reloaded2), Some(250));
}

#[tokio::test]
async fn rpc_session_compact_fails_closed_when_terminating_and_closes_toctou() {
    use epsilon_proto::{RpcId, RpcOutcome};
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cfg = DaemonConfig::for_home_dir(tmp.path()).with_auto_compact_prompt_tokens(None);
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let created = state
        .handle_request(RpcRequest::new(
            RpcId::from(1u64),
            "session.create",
            json!({ "workspace_path": tmp.path().to_string_lossy() }),
        ))
        .await;
    let RpcOutcome::Ok(val) = created.outcome else {
        panic!("session.create failed");
    };
    let sid = SessionId::from(val["session_id"].as_str().unwrap().to_owned());
    let session_path = val["session_path"].as_str().unwrap().to_owned();
    let record = state.ensure_session_loaded(&sid).await.unwrap();
    let raw_before = std::fs::read_to_string(&session_path).unwrap();

    // Part A: terminating while idle -> fail closed with INVALID_STATE, never enqueue/defer.
    {
        let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        dispatch.terminating = true;
    }
    let err_idle = state
        .rpc_session_compact(json!({
            "session_id": sid,
            "keep_recent": 2,
            "summary": "must-fail",
        }))
        .await
        .expect_err("terminating idle session must fail closed");
    assert_eq!(err_idle.code, error_codes::INVALID_STATE);
    {
        let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        assert!(
            dispatch.inbox.is_empty(),
            "terminating session must never enqueue PendingSessionWork::Compact"
        );
        assert_eq!(dispatch.active_drivers, 0);
        assert!(!dispatch.running);
    }

    // Part B: terminating while in_turn -> still fail closed (never defer).
    {
        let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        dispatch.in_turn = true;
    }
    let err_in_turn = state
        .rpc_session_compact(json!({
            "session_id": sid,
            "keep_recent": 2,
        }))
        .await
        .expect_err("terminating in-turn session must fail closed");
    assert_eq!(err_in_turn.code, error_codes::INVALID_STATE);
    {
        let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        assert!(dispatch.inbox.is_empty());
        dispatch.in_turn = false;
        dispatch.terminating = false;
    }

    // Part C: TOCTOU window closure. Hold `record.agent` lock so `rpc_session_compact`
    // claims `begin_driver()` (`running = true, active_drivers = 1`) and blocks on
    // `record.agent.lock().await`; flip `dispatch.terminating = true` before releasing
    // `record.agent` and verify it fails closed without mutating JSONL and drops its guard.
    let agent_guard = record.agent.lock().await;
    let state_bg = Arc::clone(&state);
    let sid_bg = sid.clone();
    let compact_handle = tokio::spawn(async move {
        state_bg
            .rpc_session_compact(json!({
                "session_id": sid_bg,
                "keep_recent": 0,
                "summary": "toctou-must-not-write",
            }))
            .await
    });

    // Wait deterministically until `rpc_session_compact` has claimed `begin_driver()`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let claimed = {
            let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            dispatch.running && dispatch.active_drivers == 1
        };
        if claimed {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for rpc_session_compact to call begin_driver()"
        );
        tokio::task::yield_now().await;
    }

    // Flip terminating while compact is blocked on `record.agent`, then release `agent_guard`.
    {
        let mut dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        dispatch.terminating = true;
    }
    drop(agent_guard);

    let err_toctou = compact_handle
        .await
        .expect("join compact task")
        .expect_err("compact must re-check terminating after acquiring agent lock");
    assert_eq!(err_toctou.code, error_codes::INVALID_STATE);
    assert_eq!(
        std::fs::read_to_string(&session_path).unwrap(),
        raw_before,
        "failed compact must not mutate session JSONL"
    );
    let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
    assert!(!dispatch.running);
    assert_eq!(dispatch.active_drivers, 0);
}

struct StubInheritWorkspace;

#[async_trait::async_trait]
impl epsilon_core::WorkspaceBackend for StubInheritWorkspace {
    fn name(&self) -> &'static str {
        "stub-inherit"
    }

    async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
        Ok(true)
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: epsilon_proto::WorkspaceMode,
    ) -> CoreResult<epsilon_core::WorkspaceHandle> {
        Ok(epsilon_core::WorkspaceHandle {
            name: name.to_owned(),
            path: repo_path.to_owned(),
            branch: None,
            mode,
            backend: self.name().to_owned(),
        })
    }

    async fn fork(
        &self,
        source: &epsilon_core::WorkspaceHandle,
        new_name: &str,
    ) -> CoreResult<epsilon_core::WorkspaceHandle> {
        Ok(epsilon_core::WorkspaceHandle {
            name: new_name.to_owned(),
            path: source.path.clone(),
            branch: None,
            mode: source.mode,
            backend: self.name().to_owned(),
        })
    }

    async fn is_dirty(
        &self,
        _handle: &epsilon_core::WorkspaceHandle,
    ) -> CoreResult<epsilon_core::DirtyStatus> {
        Ok(epsilon_core::DirtyStatus::default())
    }

    async fn remove(
        &self,
        _handle: &epsilon_core::WorkspaceHandle,
        _force: bool,
    ) -> CoreResult<()> {
        Ok(())
    }

    async fn salvage(
        &self,
        _handle: &epsilon_core::WorkspaceHandle,
    ) -> CoreResult<epsilon_core::SalvageReport> {
        Ok(epsilon_core::SalvageReport::default())
    }
}

struct StubDoneModelClient;

#[async_trait::async_trait]
impl ModelClient for StubDoneModelClient {
    async fn stream_turn(
        &self,
        _req: epsilon_core::ModelRequest,
    ) -> CoreResult<epsilon_core::ModelEventStream> {
        Ok(Box::pin(futures::stream::iter(vec![Ok(
            epsilon_core::ModelStreamEvent::Done {
                usage: Some(TokenUsage::default()),
                finish_reason: Some("STOP".to_owned()),
            },
        )])))
    }
}

async fn test_rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Ok(val) => val,
        RpcOutcome::Err(err) => panic!("expected {method} ok, got error: {err:?}"),
    }
}

#[tokio::test]
async fn user_agent_migrate_and_epoch_fence_never_deadlock_concurrent_session_loads() {
    use epsilon_core::sign_epoch_fence;
    use epsilon_proto::PeerId;

    let tmp = tempfile::TempDir::new().unwrap();
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(epsilon_workspace::CompositeWorkspaceBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    // 1. Initialize User Agent and load its session into memory.
    let init_val = state
        .rpc_user_agent_init(json!({
            "server_id": "srv-a",
            "model": "gemini-4-neon",
        }))
        .await
        .expect("user_agent.init");
    let ua_sid = SessionId::from(
        init_val["user_agent"]["session_id"]
            .as_str()
            .expect("ua session_id"),
    );
    let ua_record = state
        .ensure_session_loaded(&ua_sid)
        .await
        .expect("load user-agent session");

    // 2. Create a second solo session on disk and evict it from `self.sessions` so
    //    `ensure_session_loaded(&cold_sid)` MUST acquire `session_load_lock.read()`.
    let ws = tmp.path().join("ws-cold");
    std::fs::create_dir_all(&ws).unwrap();
    let created = test_rpc_ok(
        &state,
        "session.create",
        json!({
            "workspace_path": ws.to_string_lossy(),
            "workspace_mode": "inherit",
        }),
    )
    .await;
    let cold_sid = SessionId::from(created["session_id"].as_str().expect("cold session_id"));
    state.sessions.lock().await.remove(&cold_sid);

    // 3. Hold `ua_record.agent` (simulating an active User Agent turn whose `bash` child calls
    //    back into the daemon) while `rpc_user_agent_migrate` is running concurrently.
    let ua_agent_guard = ua_record.agent.lock().await;
    let state_mig = Arc::clone(&state);
    let mig_handle = tokio::spawn(async move {
        state_mig
            .rpc_user_agent_migrate(json!({
                "expected_epoch": 1,
                "server_id": "srv-b",
            }))
            .await
    });

    // Wait deterministically until `rpc_user_agent_migrate` holds `per_session_load_lock(ua_sid)`
    // and is parked waiting on `ua_record.agent.lock()`.
    let ua_load_lock = state.per_session_load_lock(&ua_sid);
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while ua_load_lock.try_lock().is_ok() {
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for rpc_user_agent_migrate to park on ua_record.agent"
        );
        tokio::task::yield_now().await;
    }

    // 4. Child RPCs calling `ensure_session_loaded` (`session_load_lock.read()`) and
    //    `session.create` (`session_load_lock.write()`) MUST complete promptly without deadlock!
    let loaded_cold = tokio::time::timeout(
        Duration::from_secs(15),
        state.ensure_session_loaded(&cold_sid),
    )
    .await
    .expect("ensure_session_loaded(cold_sid) must not AB-BA deadlock during user_agent.migrate")
    .expect("cold session load succeeds");
    assert_eq!(loaded_cold.session_id, cold_sid);

    let loaded_ua = tokio::time::timeout(
        Duration::from_secs(15),
        state.ensure_session_loaded(&ua_sid),
    )
    .await
    .expect("ensure_session_loaded(ua_sid) fast path must not deadlock during migrate")
    .expect("ua session load succeeds");
    assert_eq!(loaded_ua.session_id, ua_sid);

    let ws_new = tmp.path().join("ws-child-create");
    std::fs::create_dir_all(&ws_new).unwrap();
    let child_create = tokio::time::timeout(
        Duration::from_secs(15),
        state.handle_request(RpcRequest::new(
            RpcId::from(2u64),
            "session.create",
            json!({
                "workspace_path": ws_new.to_string_lossy(),
                "workspace_mode": "inherit",
            }),
        )),
    )
    .await
    .expect("session.create must not AB-BA deadlock during user_agent.migrate");
    assert!(
        matches!(child_create.outcome, RpcOutcome::Ok(_)),
        "child session.create should succeed: {:?}",
        child_create.outcome
    );

    // Release active turn -> migration finishes cleanly at epoch 2.
    drop(ua_agent_guard);
    let mig_val = tokio::time::timeout(Duration::from_secs(15), mig_handle)
        .await
        .expect("migrate completes once turn finishes")
        .expect("join migrate task")
        .expect("migrate ok");
    assert_eq!(mig_val["user_agent"]["epoch"], json!(2));

    // 5. Repeat exact non-deadlock proof for `apply_epoch_fence_notice` (epoch 2 -> 3).
    state.sessions.lock().await.remove(&cold_sid);
    let bus_kp = state
        .load_or_generate_bus_identity_key()
        .await
        .expect("bus key");
    let local_peer = bus_kp.peer_id();
    let fence_notice = sign_epoch_fence(
        ua_sid.clone(),
        PeerId::from(local_peer.as_str()),
        3,
        2,
        state.clock.now_ms(),
        &bus_kp,
    )
    .expect("sign epoch fence");

    let ua_agent_guard = ua_record.agent.lock().await;
    let state_fence = Arc::clone(&state);
    let fence_handle =
        tokio::spawn(async move { state_fence.apply_epoch_fence_notice(fence_notice).await });

    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while ua_load_lock.try_lock().is_ok() {
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for apply_epoch_fence_notice to park on ua_record.agent"
        );
        tokio::task::yield_now().await;
    }

    let loaded_cold_again = tokio::time::timeout(
        Duration::from_secs(15),
        state.ensure_session_loaded(&cold_sid),
    )
    .await
    .expect("ensure_session_loaded must not AB-BA deadlock during apply_epoch_fence_notice")
    .expect("cold session load succeeds");
    assert_eq!(loaded_cold_again.session_id, cold_sid);

    drop(ua_agent_guard);
    let fence_val = tokio::time::timeout(Duration::from_secs(15), fence_handle)
        .await
        .expect("epoch fence completes once turn finishes")
        .expect("join fence task")
        .expect("epoch fence ok");
    assert_eq!(fence_val["user_agent"]["epoch"], json!(3));
}

#[tokio::test]
async fn self_referential_mutating_agent_rpcs_fail_closed_during_active_turn() {
    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();

    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(StubInheritWorkspace));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    // 1. Create a solo session and grab its root entry_id for `session.switch_branch`.
    let created = test_rpc_ok(
        &state,
        "session.create",
        json!({
            "workspace_path": ws.to_string_lossy(),
            "workspace_mode": "inherit",
        }),
    )
    .await;
    let solo_sid = SessionId::from(created["session_id"].as_str().expect("solo sid"));
    let solo_record = state
        .ensure_session_loaded(&solo_sid)
        .await
        .expect("solo record");
    let root_entry_id = {
        let agent = solo_record.agent.lock().await;
        agent
            .tree()
            .head_id()
            .cloned()
            .expect("session root entry_id")
    };

    // 2. Create a swarm + worker-a and load worker-a's session.
    let swarm_val = test_rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": ws.to_string_lossy(),
            "title": "self-deadlock-test",
        }),
    )
    .await;
    let swarm_id = swarm_val["roster"]["swarm_id"]
        .as_str()
        .expect("swarm_id")
        .to_owned();
    let add_val = test_rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-a",
            "workspace_mode": "inherit",
        }),
    )
    .await;
    let worker_sid = SessionId::from(
        add_val["members"][0]["session_id"]
            .as_str()
            .expect("worker sid"),
    );
    let worker_record = state
        .ensure_session_loaded(&worker_sid)
        .await
        .expect("worker record");

    // 3. Simulate active foreground turns holding `record.agent` on both sessions.
    let solo_guard = solo_record.agent.lock().await;
    {
        let mut d = solo_record.dispatch.lock().unwrap();
        d.in_turn = true;
        d.running = true;
    }
    let worker_guard = worker_record.agent.lock().await;
    {
        let mut d = worker_record.dispatch.lock().unwrap();
        d.in_turn = true;
        d.running = true;
    }

    // All 4 mutating RPCs MUST fail closed immediately with INVALID_STATE (zero deadlock).
    let switch_err = tokio::time::timeout(
        Duration::from_secs(1),
        state.rpc_session_switch_branch(json!({
            "session_id": solo_sid,
            "target_id": root_entry_id,
        })),
    )
    .await
    .expect("session.switch_branch must not deadlock during active turn")
    .expect_err("session.switch_branch must fail closed during active turn");
    assert_eq!(switch_err.code, error_codes::INVALID_STATE);

    let set_model_err = tokio::time::timeout(
        Duration::from_secs(1),
        state.rpc_session_set_model(json!({
            "session_id": solo_sid,
            "model": "gemini-4-neon",
        })),
    )
    .await
    .expect("session.set_model must not deadlock during active turn")
    .expect_err("session.set_model must fail closed during active turn");
    assert_eq!(set_model_err.code, error_codes::INVALID_STATE);

    let set_tools_err = tokio::time::timeout(
        Duration::from_secs(1),
        state.rpc_session_set_tools_alias(json!({
            "session_id": solo_sid,
            "google_search": true,
        })),
    )
    .await
    .expect("session.set_tools must not deadlock during active turn")
    .expect_err("session.set_tools must fail closed during active turn");
    assert_eq!(set_tools_err.code, error_codes::INVALID_STATE);

    let swarm_model_err = tokio::time::timeout(
        Duration::from_secs(1),
        state.rpc_swarm_model(json!({
            "swarm_id": swarm_id,
            "member": "worker-a",
            "model": "gemini-4-neon",
        })),
    )
    .await
    .expect("swarm.model must not deadlock during active turn")
    .expect_err("swarm.model must fail closed during active turn");
    assert_eq!(swarm_model_err.code, error_codes::INVALID_STATE);

    // Also verify the `try_lock()` fallback when `dispatch` flags are false but `agent` is held.
    {
        let mut d = solo_record.dispatch.lock().unwrap();
        d.in_turn = false;
        d.running = false;
    }
    let busy_err = tokio::time::timeout(
        Duration::from_secs(1),
        state.rpc_session_set_model(json!({
            "session_id": solo_sid,
            "model": "gemini-4-neon",
        })),
    )
    .await
    .expect("session.set_model must not block when agent mutex is held")
    .expect_err("session.set_model must fail closed when agent mutex is held");
    assert_eq!(busy_err.code, error_codes::INVALID_STATE);

    // 4. Release active turns -> idle mutations succeed cleanly.
    drop(solo_guard);
    {
        let mut d = worker_record.dispatch.lock().unwrap();
        d.in_turn = false;
        d.running = false;
    }
    drop(worker_guard);

    state
        .rpc_session_set_model(json!({
            "session_id": solo_sid,
            "model": "gemini-4-neon",
        }))
        .await
        .expect("session.set_model succeeds once idle");
    state
        .rpc_session_switch_branch(json!({
            "session_id": solo_sid,
            "target_id": root_entry_id,
        }))
        .await
        .expect("session.switch_branch succeeds once idle");
    state
        .rpc_swarm_model(json!({
            "swarm_id": swarm_id,
            "member": "worker-a",
            "model": "gemini-4-neon",
        }))
        .await
        .expect("swarm.model succeeds once idle");
}

#[tokio::test(start_paused = true)]
async fn swarm_kill_agent_lock_wait_is_bounded_and_preserves_worktree() {
    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();

    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(StubInheritWorkspace));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let swarm_val = test_rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": ws.to_string_lossy(),
            "title": "bounded-kill-test",
        }),
    )
    .await;
    let swarm_id = swarm_val["roster"]["swarm_id"]
        .as_str()
        .expect("swarm_id")
        .to_owned();

    let add_val = test_rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "wedged-worker",
            "workspace_mode": "inherit",
        }),
    )
    .await;
    let worker_sid = SessionId::from(
        add_val["members"][0]["session_id"]
            .as_str()
            .expect("worker sid"),
    );
    let worker_record = state
        .ensure_session_loaded(&worker_sid)
        .await
        .expect("worker record");

    // Hold `worker_record.agent` indefinitely (simulating a wedged turn that ignores cancel).
    let _wedged_guard = worker_record.agent.lock().await;
    {
        let mut d = worker_record.dispatch.lock().unwrap();
        d.in_turn = true;
        d.running = true;
    }

    // Single `swarm.kill` MUST time out after `SWARM_KILL_AGENT_LOCK_TIMEOUT` instead of hanging,
    // preserve the worker & worktree untouched, and clear `dispatch.terminating`.
    let kill_err = state
        .rpc_swarm_kill(json!({
            "swarm_id": swarm_id,
            "member": "wedged-worker",
            "force": true,
            "salvage": true,
        }))
        .await
        .expect_err("swarm.kill must fail closed on bounded agent-lock timeout");
    assert_eq!(kill_err.code, error_codes::INVALID_STATE);
    assert!(
        kill_err.message.contains("timed out") && kill_err.message.contains("preserved"),
        "unexpected error: {}",
        kill_err.message
    );
    {
        let d = worker_record.dispatch.lock().unwrap();
        assert!(!d.terminating, "terminating flag must roll back on timeout");
        assert!(!d.killed, "worker must not be marked killed on timeout");
    }

    // Recursive `swarm.kill` MUST likewise time out cleanly without hanging.
    let rec_err = state
        .rpc_swarm_kill(json!({
            "swarm_id": swarm_id,
            "member": "wedged-worker",
            "recursive": true,
            "force": true,
        }))
        .await
        .expect_err("recursive swarm.kill must fail closed on bounded agent-lock timeout");
    assert_eq!(rec_err.code, error_codes::INVALID_STATE);
    assert!(
        rec_err.message.contains("timed out") && rec_err.message.contains("preserved"),
        "unexpected recursive error: {}",
        rec_err.message
    );
    {
        let d = worker_record.dispatch.lock().unwrap();
        assert!(
            !d.terminating,
            "terminating flag must roll back on recursive timeout"
        );
        assert!(
            !d.killed,
            "worker must not be marked killed on recursive timeout"
        );
    }
}

#[tokio::test]
async fn inbound_dispatch_ack_offloaded_does_not_block_iroh_supervisor() {
    use crate::mesh_dispatch::{OutboundDispatchKind, OutboundDispatchTarget};
    use epsilon_core::{BusTransport, sign_dispatch_ack, sign_rpc_proxy_request};
    use epsilon_proto::{
        ALPN_DISPATCH, ALPN_RPC_PROXY, DispatchAck, DispatchAckStatus, DispatchWireFrame,
        MemberState, NodeCapabilities, PeerId, RpcProxyRequest, RpcProxyWireFrame, SignedNodeCert,
        SwarmId, WorkspaceMode,
    };

    let tmp_a = tempfile::TempDir::new().unwrap();
    let tmp_b = tempfile::TempDir::new().unwrap();
    let ws_a = tmp_a.path().join("repo");
    std::fs::create_dir_all(&ws_a).unwrap();

    let cfg_a = DaemonConfig::for_home_dir(tmp_a.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(epsilon_workspace::CompositeWorkspaceBackend::new()))
        .with_enable_iroh_inbound_supervisor(true);
    let cfg_b = DaemonConfig::for_home_dir(tmp_b.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(epsilon_workspace::CompositeWorkspaceBackend::new()))
        .with_enable_iroh_inbound_supervisor(true);
    let (state_a, _) = DaemonState::initialize(cfg_a).await.unwrap();
    let (state_b, _) = DaemonState::initialize(cfg_b).await.unwrap();

    // Pair node A (CA owner) and node B over live loopback iroh QUIC with inbound supervisors active.
    let init_a = test_rpc_ok(
        &state_a,
        "mesh.init",
        json!({
            "label": "node-a",
            "capabilities": NodeCapabilities::default(),
        }),
    )
    .await;
    let peer_a = PeerId::from(init_a["peer_id"].as_str().expect("peer_a"));
    let addrs_a: Vec<String> = serde_json::from_value(init_a["bound_addrs"].clone()).unwrap();
    let cert_a: SignedNodeCert = serde_json::from_value(init_a["node_cert"].clone()).unwrap();

    let peer_b = PeerId::from(
        test_rpc_ok(&state_b, "bus.id", json!({})).await["peer_id"]
            .as_str()
            .expect("peer_b"),
    );

    let inv_b = test_rpc_ok(
        &state_a,
        "mesh.invite",
        json!({
            "peer_id": peer_b,
            "label": "node-b",
            "trust_tier": "dev_server",
            "ttl_ms": 3_600_000,
        }),
    )
    .await;
    let joined_b = test_rpc_ok(&state_b, "mesh.join", json!({ "token": inv_b["token"] })).await;
    let addrs_b: Vec<String> = serde_json::from_value(joined_b["bound_addrs"].clone()).unwrap();
    let cert_b: SignedNodeCert =
        serde_json::from_value(inv_b["token"]["issued_cert"].clone()).unwrap();

    test_rpc_ok(
        &state_a,
        "mesh.pair",
        json!({ "cert": cert_b, "direct_addrs": addrs_b }),
    )
    .await;
    test_rpc_ok(
        &state_b,
        "mesh.pair",
        json!({ "cert": cert_a, "direct_addrs": addrs_a }),
    )
    .await;

    // Create a swarm on node A with a remote proxy member hosted on node B, and bind an
    // expected outbound dispatch target so `handle_inbound_dispatch_ack` MUST lock `swarm_arc`.
    let swarm_val = test_rpc_ok(
        &state_a,
        "swarm.create",
        json!({
            "base_repo_path": ws_a.to_string_lossy(),
            "title": "ack-offload-test",
        }),
    )
    .await;
    let swarm_id = SwarmId::from(swarm_val["roster"]["swarm_id"].as_str().unwrap());
    let swarm_arc = state_a.get_swarm(&swarm_id).await.expect("get_swarm");
    {
        let mut swarm = swarm_arc.lock().await;
        swarm
            .register_remote_proxy_member(
                epsilon_core::COORDINATOR_NAME,
                "worker-remote",
                peer_b.clone(),
                WorkspaceMode::Worktree,
                None,
                MemberState::Waiting,
                None,
            )
            .await
            .expect("register remote proxy");
    }

    let dispatch_id = "disp-offload-test-1".to_owned();
    state_a.outbound_dispatch_targets().lock().await.insert(
        dispatch_id.clone(),
        OutboundDispatchTarget {
            target_peer: peer_b.clone(),
            swarm_id: swarm_id.clone(),
            member_name: "worker-remote".to_owned(),
            kind: OutboundDispatchKind::Spawn {
                expected_initial_state: MemberState::Working,
            },
        },
    );

    // Hold `swarm_arc.lock()` on node A (simulating a slow `git worktree` / `hr` operation).
    let swarm_guard = swarm_arc.lock().await;

    // Send a signed `DispatchAck(Admitted)` from node B -> node A over live `ALPN_DISPATCH`.
    let kp_b = state_b
        .load_or_generate_bus_identity_key()
        .await
        .expect("node B key");
    let transport_b = state_b.iroh_transport().await.expect("node B transport");
    let signed_ack = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: dispatch_id.clone(),
            responder_peer: peer_b.clone(),
            status: DispatchAckStatus::Admitted {
                session_id: Some(SessionId::from("remote-sess-offload")),
                member_name: "worker-remote".to_owned(),
                initial_state: Some(MemberState::Working),
            },
            handled_at_ms: state_b.clock.now_ms(),
            signature_hex: String::new(),
        },
        &kp_b,
    )
    .expect("sign dispatch ack");
    let ack_bytes = serde_json::to_vec(&DispatchWireFrame::Ack(signed_ack)).unwrap();
    transport_b
        .send_frame(&peer_a, ALPN_DISPATCH, ack_bytes)
        .await
        .expect("send dispatch ack");

    // Wait deterministically until node A's offloaded ACK handler has removed the target from
    // `outbound_dispatch_targets` and is now blocked awaiting `swarm_arc.lock()`!
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if !state_a
            .outbound_dispatch_targets()
            .lock()
            .await
            .contains_key(&dispatch_id)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for offloaded handle_inbound_dispatch_ack to reach swarm_arc.lock()"
        );
        tokio::task::yield_now().await;
    }

    // WHILE `swarm_arc` IS STILL HELD (blocking `handle_inbound_dispatch_ack`), send a live
    // `ALPN_RPC_PROXY` (`daemon.ping`) request from node B -> node A and prove node A's
    // iroh inbound supervisor is NOT stalled and responds promptly!
    let req_id = "proxy-ping-while-ack-blocked".to_owned();
    let now_ms = state_b.clock.now_ms();
    let signed_req = sign_rpc_proxy_request(
        RpcProxyRequest {
            request_id: req_id.clone(),
            requester_peer: peer_b.clone(),
            target_peer: peer_a.clone(),
            method: "daemon.info".to_owned(),
            params: json!({}),
            hop_count: 0,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 30_000,
            signature_hex: String::new(),
        },
        &kp_b,
    )
    .expect("sign rpc proxy request");
    state_b
        .outbound_proxy_requests()
        .lock()
        .unwrap()
        .insert(req_id.clone(), peer_a.clone());
    let req_bytes = serde_json::to_vec(&RpcProxyWireFrame::Request(signed_req)).unwrap();
    transport_b
        .send_frame(&peer_a, ALPN_RPC_PROXY, req_bytes)
        .await
        .expect("send rpc proxy ping");

    let ping_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let proxy_resp = loop {
        if let Some(resp) = state_b
            .received_proxy_responses()
            .lock()
            .await
            .remove(&(peer_a.clone(), req_id.clone()))
        {
            break resp;
        }
        assert!(
            tokio::time::Instant::now() < ping_deadline,
            "iroh inbound supervisor stalled behind blocked handle_inbound_dispatch_ack!"
        );
        tokio::task::yield_now().await;
    };
    assert!(
        proxy_resp.error.is_none(),
        "daemon.ping over ALPN_RPC_PROXY must succeed while ACK awaits swarm_arc: {:?}",
        proxy_resp.error
    );

    // Release `swarm_arc` -> offloaded `handle_inbound_dispatch_ack` finishes reconciling state!
    drop(swarm_guard);
    let ack_done_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if state_a
            .received_dispatch_acks()
            .lock()
            .await
            .contains_key(&(peer_b.clone(), dispatch_id.clone()))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < ack_done_deadline,
            "offloaded handle_inbound_dispatch_ack did not complete after swarm_arc release"
        );
        tokio::task::yield_now().await;
    }
    let final_state = swarm_arc
        .lock()
        .await
        .member("worker-remote")
        .expect("proxy member")
        .state;
    assert_eq!(final_state, MemberState::Working);

    state_a.shutdown().await;
    state_b.shutdown().await;
}

#[tokio::test]
async fn late_spawn_dispatch_ack_never_resurrects_killed_proxy_or_overwrites_final_ack() {
    use crate::mesh_dispatch::{OutboundDispatchKind, OutboundDispatchTarget};
    use epsilon_core::sign_dispatch_ack;
    use epsilon_proto::{
        DispatchAck, DispatchAckStatus, MemberState, NodeCapabilities, PeerId, SignedNodeCert,
        SwarmId, WorkspaceMode,
    };

    let tmp_a = tempfile::TempDir::new().unwrap();
    let tmp_b = tempfile::TempDir::new().unwrap();
    let ws_a = tmp_a.path().join("repo");
    std::fs::create_dir_all(&ws_a).unwrap();

    let cfg_a = DaemonConfig::for_home_dir(tmp_a.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(StubInheritWorkspace))
        .with_enable_iroh_inbound_supervisor(false);
    let cfg_b = DaemonConfig::for_home_dir(tmp_b.path())
        .with_model(Arc::new(StubDoneModelClient))
        .with_workspace(Arc::new(StubInheritWorkspace))
        .with_enable_iroh_inbound_supervisor(false);
    let (state_a, _) = DaemonState::initialize(cfg_a).await.unwrap();
    let (state_b, _) = DaemonState::initialize(cfg_b).await.unwrap();

    let init_a = test_rpc_ok(
        &state_a,
        "mesh.init",
        json!({
            "label": "node-a",
            "capabilities": NodeCapabilities::default(),
        }),
    )
    .await;
    let peer_b = PeerId::from(
        test_rpc_ok(&state_b, "bus.id", json!({})).await["peer_id"]
            .as_str()
            .expect("peer_b"),
    );
    let inv_b = test_rpc_ok(
        &state_a,
        "mesh.invite",
        json!({
            "peer_id": peer_b,
            "label": "node-b",
            "trust_tier": "dev_server",
            "ttl_ms": 3_600_000,
        }),
    )
    .await;
    let cert_b: SignedNodeCert =
        serde_json::from_value(inv_b["token"]["issued_cert"].clone()).unwrap();
    test_rpc_ok(
        &state_a,
        "mesh.pair",
        json!({
            "cert": cert_b,
            "direct_addrs": init_a["bound_addrs"],
        }),
    )
    .await;

    let swarm_val = test_rpc_ok(
        &state_a,
        "swarm.create",
        json!({
            "base_repo_path": ws_a.to_string_lossy(),
            "title": "killed-proxy-ack-guard-test",
        }),
    )
    .await;
    let swarm_id = SwarmId::from(swarm_val["roster"]["swarm_id"].as_str().unwrap());
    let swarm_arc = state_a.get_swarm(&swarm_id).await.expect("get_swarm");
    {
        let mut swarm = swarm_arc.lock().await;
        swarm
            .register_remote_proxy_member(
                epsilon_core::COORDINATOR_NAME,
                "worker-killed",
                peer_b.clone(),
                WorkspaceMode::Worktree,
                None,
                MemberState::Waiting,
                None,
            )
            .await
            .expect("register remote proxy");
        swarm
            .mark_remote_member_killed(epsilon_core::COORDINATOR_NAME, "worker-killed")
            .await
            .expect("mark remote proxy killed");
    }

    let kp_b = state_b
        .load_or_generate_bus_identity_key()
        .await
        .expect("node B key");

    // 1. Late `Spawn` ACKs (`Admitted`, `Denied`, `Expired`, `PendingApproval`) arriving AFTER
    //    `worker-killed` reached `MemberState::Killed` MUST NOT resurrect the proxy member.
    for (idx, status) in [
        DispatchAckStatus::Admitted {
            session_id: Some(SessionId::from("remote-sess-late-admit")),
            member_name: "worker-killed".to_owned(),
            initial_state: Some(MemberState::Working),
        },
        DispatchAckStatus::Denied {
            reason: "late deny".to_owned(),
        },
        DispatchAckStatus::Expired {
            reason: "late expire".to_owned(),
        },
        DispatchAckStatus::PendingApproval {
            approval_id: "appr-late".to_owned(),
            expires_at_ms: state_b.clock.now_ms() + 60_000,
        },
    ]
    .into_iter()
    .enumerate()
    {
        let disp_id = format!("disp-late-spawn-{idx}");
        state_a.outbound_dispatch_targets().lock().await.insert(
            disp_id.clone(),
            OutboundDispatchTarget {
                target_peer: peer_b.clone(),
                swarm_id: swarm_id.clone(),
                member_name: "worker-killed".to_owned(),
                kind: OutboundDispatchKind::Spawn {
                    expected_initial_state: MemberState::Working,
                },
            },
        );
        let ack = sign_dispatch_ack(
            DispatchAck {
                dispatch_id: disp_id,
                responder_peer: peer_b.clone(),
                status,
                handled_at_ms: state_b.clock.now_ms(),
                signature_hex: String::new(),
            },
            &kp_b,
        )
        .expect("sign late spawn ack");
        state_a
            .handle_inbound_dispatch_ack(&peer_b, ack)
            .await
            .expect("handle late spawn ack");

        let state_after = swarm_arc
            .lock()
            .await
            .member("worker-killed")
            .expect("member present")
            .state;
        assert_eq!(
            state_after,
            MemberState::Killed,
            "late Spawn ACK #{idx} must never resurrect Killed remote proxy member"
        );
    }

    // 2. Once a final ACK is cached for `(peer_b, dispatch_id)`, neither a late non-final ACK nor
    //    a conflicting second final ACK may overwrite the finalized `received_dispatch_acks` entry.
    let final_disp_id = "disp-final-immutable".to_owned();
    let first_final = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: final_disp_id.clone(),
            responder_peer: peer_b.clone(),
            status: DispatchAckStatus::Admitted {
                session_id: Some(SessionId::from("remote-sess-first")),
                member_name: "worker-killed".to_owned(),
                initial_state: Some(MemberState::Working),
            },
            handled_at_ms: state_b.clock.now_ms(),
            signature_hex: String::new(),
        },
        &kp_b,
    )
    .expect("sign first final ack");
    state_a
        .handle_inbound_dispatch_ack(&peer_b, first_final.clone())
        .await
        .expect("cache first final ack");

    let late_non_final = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: final_disp_id.clone(),
            responder_peer: peer_b.clone(),
            status: DispatchAckStatus::PendingApproval {
                approval_id: "appr-overwrite".to_owned(),
                expires_at_ms: state_b.clock.now_ms() + 60_000,
            },
            handled_at_ms: state_b.clock.now_ms() + 1,
            signature_hex: String::new(),
        },
        &kp_b,
    )
    .expect("sign late non-final ack");
    state_a
        .handle_inbound_dispatch_ack(&peer_b, late_non_final)
        .await
        .expect("ignore late non-final overwrite");

    let second_final = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: final_disp_id.clone(),
            responder_peer: peer_b.clone(),
            status: DispatchAckStatus::Denied {
                reason: "conflicting late final ack".to_owned(),
            },
            handled_at_ms: state_b.clock.now_ms() + 2,
            signature_hex: String::new(),
        },
        &kp_b,
    )
    .expect("sign second final ack");
    state_a
        .handle_inbound_dispatch_ack(&peer_b, second_final)
        .await
        .expect("ignore conflicting second final overwrite");

    let cached = state_a
        .received_dispatch_acks()
        .lock()
        .await
        .get(&(peer_b.clone(), final_disp_id))
        .cloned()
        .expect("final ack cached");
    assert_eq!(
        cached.status, first_final.status,
        "finalized cached DispatchAck must never be overwritten"
    );

    state_a.shutdown().await;
    state_b.shutdown().await;
}

#[tokio::test]
async fn daemon_env_startup_fail_closed_and_hot_reload_config_end_to_end() {
    use std::collections::BTreeMap;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Startup fails closed when daemon.env exists with insecure 0644 permissions.
    #[cfg(unix)]
    {
        let bad_home = tmp.path().join("bad-startup-home");
        std::fs::create_dir_all(&bad_home).expect("mkdir bad home");
        let bad_env = crate::env_file::daemon_env_path(&bad_home);
        std::fs::write(&bad_env, "OPENAI_API_KEY=sk-test\n").expect("write bad env");
        std::fs::set_permissions(&bad_env, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let err = match DaemonState::initialize(DaemonConfig::for_home_dir(&bad_home)).await {
            Ok(_) => panic!("startup must fail closed on 0644 daemon.env"),
            Err(err) => err.to_string(),
        };
        assert!(
            err.contains("chmod 0600"),
            "startup error must include chmod 0600 remediation, got: {err}"
        );
    }

    // 2. Spin up a tiny loopback mock OpenAI server serving GET /v1/models and POST /v1/responses.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        let n = socket.read(&mut buf).await.unwrap_or(0);
                        let req_text = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_text.lines().next().unwrap_or("");
                        if first_line.starts_with("GET /v1/models") {
                            let body = r#"{"object":"list","data":[{"id":"gpt-5","owned_by":"openai"},{"id":"o3","owned_by":"openai"}]}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                        } else if first_line.starts_with("POST /v1/responses") {
                            let sse = concat!(
                                "event: response.output_text.delta\n",
                                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"reloaded-ok\"}\n\n",
                                "event: response.completed\n",
                                "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_reload_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":5,\"output_tokens\":2,\"total_tokens\":7}}}\n\n"
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                sse.len(),
                                sse
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                        } else {
                            let body = r#"{"error":{"message":"not found"}}"#;
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                        }
                        let _ = socket.shutdown().await;
                    });
                }
            }
        }
    });

    // 3. Start daemon cleanly with absent daemon.env and hermetic empty process lookup.
    let home = tmp.path().join("live-home");
    let ws = tmp.path().join("ws");
    let empty_gcloud = tmp.path().join("empty-gcloud");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&empty_gcloud).expect("mkdir empty gcloud");
    let (state, _rx) = DaemonState::initialize(DaemonConfig::for_home_dir(&home))
        .await
        .expect("daemon state with absent daemon.env");

    // Force deterministic unconfigured baseline regardless of host shell env vars.
    let baseline = state
        .reload_provider_runtime_with_lookup(|_| None, false)
        .expect("baseline reload");
    assert!(!baseline.env_file_loaded);
    assert!(baseline.model_auth_error.is_some());

    // 4. daemon.reload_config rejects non-object and unknown params fail-closed.
    let bad_arr = state
        .handle_request(RpcRequest::new(1u64, "daemon.reload_config", json!([1, 2])))
        .await;
    assert_eq!(bad_arr.error().expect("err").code, RpcError::INVALID_PARAMS);

    let bad_key = state
        .handle_request(RpcRequest::new(
            2u64,
            "daemon.reload_config",
            json!({ "unexpected": true }),
        ))
        .await;
    assert_eq!(bad_key.error().expect("err").code, RpcError::INVALID_PARAMS);

    // 5. Explicit unconfigured model fails closed BEFORE reload; omitted-model session creation
    //    stays allowed (bare TUI startup) and picks up hot reload with zero daemon restart.
    let rejected = state
        .handle_request(RpcRequest::new(
            30u64,
            "session.create",
            json!({
                "session_id": "sess-pre-reload-rejected",
                "workspace_path": ws.to_string_lossy(),
                "model": "gpt-5",
            }),
        ))
        .await;
    let rej_err = rejected
        .error()
        .expect("explicit unconfigured gpt-5 must fail closed");
    assert_eq!(rej_err.code, error_codes::INVALID_STATE);
    assert!(
        rej_err.message.contains("OPENAI_API_KEY") && rej_err.message.contains("epsilon setup"),
        "unexpected error: {}",
        rej_err.message
    );

    let created = state
        .handle_request(RpcRequest::new(
            3u64,
            "session.create",
            json!({
                "session_id": "sess-pre-reload",
                "workspace_path": ws.to_string_lossy(),
            }),
        ))
        .await;
    assert!(
        created.error().is_none(),
        "session.create: {:?}",
        created.error()
    );

    // 6. Insecure 0644 daemon.env fails daemon.reload_config closed with chmod 0600 guidance.
    let env_path = crate::env_file::daemon_env_path(&home);
    #[cfg(unix)]
    {
        std::fs::write(&env_path, "OPENAI_API_KEY=sk-insecure\n").expect("write 0644");
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let resp = state
            .handle_request(RpcRequest::new(4u64, "daemon.reload_config", json!({})))
            .await;
        let err = resp.error().expect("0644 reload must fail closed");
        assert!(err.message.contains("chmod 0600"), "err={}", err.message);
        std::fs::remove_file(&env_path).expect("remove insecure env");
    }

    // 7. Write atomic 0600 daemon.env pointing OpenAI at loopback server + isolate gcloud dir.
    let mut entries = BTreeMap::new();
    entries.insert("OPENAI_API_KEY".to_owned(), "sk-hot-reload-test".to_owned());
    entries.insert("OPENAI_BASE_URL".to_owned(), base_url.clone());
    entries.insert(
        "CLOUDSDK_CONFIG".to_owned(),
        empty_gcloud.to_string_lossy().into_owned(),
    );
    crate::env_file::write_daemon_env_file_atomic(&env_path, &entries).expect("write 0600 env");

    let reload_resp = state
        .handle_request(RpcRequest::new(5u64, "daemon.reload_config", json!({})))
        .await;
    assert!(
        reload_resp.error().is_none(),
        "reload failed: {:?}",
        reload_resp.error()
    );
    let reload_val = reload_resp.result().expect("reload result");
    assert_eq!(reload_val["reloaded"], json!(true));
    assert_eq!(reload_val["env_file_loaded"], json!(true));
    assert_eq!(reload_val["providers"]["openai"]["configured"], json!(true));

    // Also verify hermetic OpenAI-only reload flips default_model -> gpt-5 cleanly.
    let hermetic = state
        .reload_provider_runtime_with_lookup(|_| None, false)
        .expect("hermetic reload");
    assert_eq!(
        hermetic.default_model.model,
        crate::provider::DEFAULT_OPENAI_FALLBACK_MODEL
    );
    assert!(hermetic.model_auth_error.is_none());
    assert!(hermetic.openai_configured);
    assert!(!hermetic.gemini_configured);

    let info_resp = state
        .handle_request(RpcRequest::new(6u64, "daemon.info", json!({})))
        .await;
    let info = info_resp.result().expect("daemon.info");
    assert_eq!(
        info["default_model"]["model"],
        json!(crate::provider::DEFAULT_OPENAI_FALLBACK_MODEL)
    );
    assert_eq!(info["default_provider"], json!("openai"));
    assert_eq!(info["model_configured"], json!(true));
    assert_eq!(info["env_file_loaded"], json!(true));
    assert_eq!(info["providers"]["openai"]["configured"], json!(true));
    assert_eq!(info["providers"]["gemini"]["configured"], json!(false));

    // 8. Existing session created BEFORE reload immediately succeeds with zero daemon restart!
    let switched = state
        .handle_request(RpcRequest::new(
            61u64,
            "session.set_model",
            json!({
                "session_id": "sess-pre-reload",
                "model": "gpt-5",
            }),
        ))
        .await;
    assert!(
        switched.error().is_none(),
        "post-reload session.set_model must succeed: {:?}",
        switched.error()
    );

    let turn1 = state
        .handle_request(RpcRequest::new(
            7u64,
            "session.prompt",
            json!({
                "session_id": "sess-pre-reload",
                "text": "hello after hot reload",
                "wait": true,
            }),
        ))
        .await;
    assert!(
        turn1.error().is_none(),
        "pre-reload session turn must succeed: {:?}",
        turn1.error()
    );

    // 9. models.list hits live OpenAI GET /v1/models and tags provider = "openai".
    let models_resp = state
        .handle_request(RpcRequest::new(8u64, "models.list", json!({})))
        .await;
    let models = models_resp.result().expect("models.list");
    let arr = models["models"].as_array().expect("models array");
    let names: Vec<&str> = arr.iter().filter_map(|m| m["name"].as_str()).collect();
    assert_eq!(names, vec!["gpt-5", "o3"]);
    assert!(arr.iter().all(|m| m["provider"] == json!("openai")));

    // 10. Malformed daemon.env fails daemon.reload_config closed WITHOUT disturbing working runtime.
    std::fs::write(&env_path, "OPENAI_API_KEY=\"unclosed\n").expect("write malformed");
    #[cfg(unix)]
    std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let bad_parse = state
        .handle_request(RpcRequest::new(9u64, "daemon.reload_config", json!({})))
        .await;
    assert!(
        bad_parse.error().is_some(),
        "malformed env must fail closed"
    );

    let turn2 = state
        .handle_request(RpcRequest::new(
            10u64,
            "session.prompt",
            json!({
                "session_id": "sess-pre-reload",
                "text": "still works after failed reload",
                "wait": true,
            }),
        ))
        .await;
    assert!(
        turn2.error().is_none(),
        "previous working runtime must stay intact after failed reload: {:?}",
        turn2.error()
    );

    let _ = stop_tx.send(());
    let _ = server_task.await;
    state.shutdown().await;
}

#[tokio::test]
async fn openai_only_with_explicit_gemini_pin_reports_false_model_configured_in_daemon_info() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let openai_auth =
        epsilon_openai::OpenAiAuth::with_base_url("sk-test-pin", "http://127.0.0.1:9")
            .expect("auth");
    let openai_client = Arc::new(epsilon_openai::OpenAiClient::new(openai_auth).expect("client"));
    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home"))
        .with_default_model(ModelConfig::new("gemini-4-neon"))
        .with_openai_client(openai_client);
    let (state, _rx) = DaemonState::initialize(cfg).await.expect("state");

    let resp = state
        .handle_request(RpcRequest::new(1u64, "daemon.info", json!({})))
        .await;
    let info = resp.result().expect("daemon.info");
    assert_eq!(info["default_model"]["model"], json!("gemini-4-neon"));
    assert_eq!(info["default_provider"], json!("gemini"));
    assert_eq!(info["model_configured"], json!(false));
    assert_eq!(info["providers"]["openai"]["configured"], json!(true));
    assert_eq!(info["providers"]["gemini"]["configured"], json!(false));
    let auth_err = info["model_auth_error"].as_str().expect("error string");
    assert!(auth_err.contains("gemini-4-neon"), "auth_err={auth_err}");
    assert!(
        auth_err.contains("OpenAI is configured"),
        "auth_err={auth_err}"
    );
    assert!(auth_err.contains("gpt-5"), "auth_err={auth_err}");

    state.shutdown().await;
}

#[tokio::test]
async fn chief_of_staff_receives_real_skill_and_live_workspace_project_ground_truth() {
    use epsilon_core::{ModelEventStream, ModelRequest, ModelStreamEvent};
    use epsilon_proto::TokenUsage;
    use futures::stream;

    struct CapturingModelClient {
        system_prompts: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for CapturingModelClient {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            self.system_prompts
                .lock()
                .unwrap()
                .push(req.system_instruction.unwrap_or_default());
            let events = vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "ack".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("stop".to_owned()),
                }),
            ];
            Ok(Box::pin(stream::iter(events)))
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("my-repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");

    let capturing = Arc::new(CapturingModelClient {
        system_prompts: StdMutex::new(Vec::new()),
    });
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::clone(&capturing) as Arc<dyn ModelClient>);
    let (state, _rx) = DaemonState::initialize(cfg).await.expect("state");

    // Init Chief of Staff with 0 registered projects.
    let init_resp = state
        .handle_request(RpcRequest::new(
            1u64,
            "user_agent.init",
            json!({ "server_id": "local-test" }),
        ))
        .await;
    assert!(init_resp.error().is_none(), "init: {:?}", init_resp.error());

    let turn1 = state
        .handle_request(RpcRequest::new(
            2u64,
            "user_agent.prompt",
            json!({ "prompt": "What projects do I have?", "wait": true }),
        ))
        .await;
    assert!(turn1.error().is_none(), "turn1: {:?}", turn1.error());

    // Register a project and send a second turn to the same live CoS session.
    let proj_resp = state
        .handle_request(RpcRequest::new(
            3u64,
            "project.create",
            json!({
                "slug": "alpha-app",
                "title": "Alpha App",
                "repo_path": repo.to_string_lossy(),
            }),
        ))
        .await;
    assert!(
        proj_resp.error().is_none(),
        "project.create: {:?}",
        proj_resp.error()
    );

    let turn2 = state
        .handle_request(RpcRequest::new(
            4u64,
            "user_agent.prompt",
            json!({ "prompt": "Check my projects now", "wait": true }),
        ))
        .await;
    assert!(turn2.error().is_none(), "turn2: {:?}", turn2.error());

    let captured = capturing.system_prompts.lock().unwrap().clone();
    assert_eq!(captured.len(), 2);

    // Turn 1: real SKILL.md + Day-1 0-project onboarding guidance.
    assert!(captured[0].contains("# Chief of Staff Meta-Agent"));
    assert!(!captured[0].contains("\n---\nname: chief-of-staff"));
    assert!(captured[0].contains("Registered projects: **0**"));
    assert!(captured[0].contains("epsilon project add <path>"));
    assert!(captured[0].contains("epsilon setup"));
    assert!(captured[0].contains("epsilon doctor"));

    // Turn 2: automatically updated with the newly registered project ground truth!
    assert!(captured[1].contains("# Chief of Staff Meta-Agent"));
    assert!(captured[1].contains("Registered projects: **1**"));
    assert!(captured[1].contains("`alpha-app`"));
    assert!(captured[1].contains(&repo.to_string_lossy().to_string()));

    state.shutdown().await;
}

#[tokio::test]
async fn daemon_configure_provider_is_local_only_atomic_0600_redacted_and_fails_closed() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("proj-a");
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&repo).expect("mkdir repo");

    let (state, _rx) = DaemonState::initialize(DaemonConfig::for_home_dir(&home))
        .await
        .expect("init daemon");

    // 1. daemon.info reports projects_count = 0 initially, then 1 after project.create.
    let info0 = state
        .handle_request(RpcRequest::new(1u64, "daemon.info", json!({})))
        .await;
    assert_eq!(info0.result().expect("info0")["projects_count"], json!(0));

    let proj_resp = state
        .handle_request(RpcRequest::new(
            2u64,
            "project.create",
            json!({
                "slug": "wave2-proj",
                "repo_path": repo.to_string_lossy(),
            }),
        ))
        .await;
    assert!(proj_resp.error().is_none(), "{:?}", proj_resp.error());

    let info1 = state
        .handle_request(RpcRequest::new(3u64, "daemon.info", json!({})))
        .await;
    assert_eq!(info1.result().expect("info1")["projects_count"], json!(1));

    // 2. Remote mesh callers CANNOT invoke daemon.configure_provider (never in DaemonRpcMethod).
    assert!(
        epsilon_proto::DaemonRpcMethod::from_method_name("daemon.configure_provider").is_none(),
        "daemon.configure_provider must never be registered in DaemonRpcMethod"
    );
    let remote_caller =
        crate::mesh_authz::RpcCallerContext::MeshPeer(crate::mesh_authz::VerifiedMeshPeer {
            auth_node: epsilon_bus::AuthorizedNode {
                cert_id: "cert-remote".to_owned(),
                peer_id: epsilon_proto::PeerId::from("peer-remote-owner"),
                label: "ios".to_owned(),
                trust_tier: epsilon_proto::NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: 1,
                expires_at_ms: u64::MAX,
                delegation_depth: 0,
                enrolled_by_cert_id: None,
                enrolled_by_peer_id: None,
            },
            hop_count: 0,
            negotiated_protocol: epsilon_proto::RPC_PROTOCOL_VERSION_CURRENT,
            remote_daemon_version: None,
        });
    let remote_resp = state
        .handle_request_with_caller(
            &remote_caller,
            RpcRequest::new(
                4u64,
                "daemon.configure_provider",
                json!({ "openai_api_key": "sk-remote-blocked" }),
            ),
        )
        .await;
    assert_eq!(
        remote_resp.error().expect("remote must fail").code,
        super::params::error_codes::MESH_AUTH_DENIED
    );

    // 3. Input validation failures fail closed without echoing secrets.
    let bad_non_obj = state
        .handle_request(RpcRequest::new(
            5u64,
            "daemon.configure_provider",
            json!([]),
        ))
        .await;
    assert_eq!(
        bad_non_obj.error().expect("non-obj").code,
        RpcError::INVALID_PARAMS
    );

    let bad_empty = state
        .handle_request(RpcRequest::new(
            6u64,
            "daemon.configure_provider",
            json!({}),
        ))
        .await;
    assert_eq!(
        bad_empty.error().expect("empty").code,
        RpcError::INVALID_PARAMS
    );

    let bad_unknown = state
        .handle_request(RpcRequest::new(
            7u64,
            "daemon.configure_provider",
            json!({ "anthropic_api_key": "sk-ant-nope" }),
        ))
        .await;
    let unknown_err = bad_unknown.error().expect("unknown field");
    assert_eq!(unknown_err.code, RpcError::INVALID_PARAMS);
    assert!(!unknown_err.message.contains("sk-ant-nope"));

    let bad_ctrl = state
        .handle_request(RpcRequest::new(
            8u64,
            "daemon.configure_provider",
            json!({ "openai_api_key": "sk-bad\nINJECTED=1" }),
        ))
        .await;
    let ctrl_err = bad_ctrl.error().expect("newline must fail");
    assert_eq!(ctrl_err.code, RpcError::INVALID_PARAMS);
    assert!(!ctrl_err.message.contains("sk-bad"));
    assert!(!ctrl_err.message.contains("INJECTED"));

    let huge = "s".repeat(4097);
    let bad_len = state
        .handle_request(RpcRequest::new(
            9u64,
            "daemon.configure_provider",
            json!({ "gemini_api_key": huge }),
        ))
        .await;
    assert_eq!(
        bad_len.error().expect("oversized").code,
        RpcError::INVALID_PARAMS
    );

    // 4. Preserve unrelated entries in daemon.env, merge keys atomically with 0600, and hot-reload.
    let env_path = crate::env_file::daemon_env_path(&home);
    let mut seed_entries = std::collections::BTreeMap::new();
    seed_entries.insert("CUSTOM_FLAG".to_owned(), "keep_me".to_owned());
    crate::env_file::write_daemon_env_file_atomic(&env_path, &seed_entries).expect("seed env");

    let secret_openai = "sk-local-super-secret-999";
    let ok_resp = state
        .handle_request(RpcRequest::new(
            10u64,
            "daemon.configure_provider",
            json!({
                "openai_api_key": secret_openai,
                "default_model": "gpt-5",
            }),
        ))
        .await;
    assert!(ok_resp.error().is_none(), "{:?}", ok_resp.error());
    let ok_json = serde_json::to_string(ok_resp.result().expect("ok result")).expect("json");
    assert!(
        !ok_json.contains(secret_openai),
        "secret leaked in response!"
    );
    let ok_val = ok_resp.result().expect("ok val");
    assert_eq!(ok_val["reloaded"], json!(true));
    assert_eq!(ok_val["env_file_loaded"], json!(true));
    assert_eq!(ok_val["default_model"], json!("gpt-5"));
    assert_eq!(ok_val["default_provider"], json!("openai"));
    assert_eq!(ok_val["model_configured"], json!(true));
    assert_eq!(ok_val["providers"]["openai"]["configured"], json!(true));

    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&env_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "daemon.env must be strictly mode 0600");
    }
    let loaded = crate::env_file::load_daemon_env_file(&env_path)
        .expect("load env")
        .expect("some env");
    assert_eq!(loaded["CUSTOM_FLAG"], "keep_me");
    assert_eq!(loaded["OPENAI_API_KEY"], secret_openai);
    assert_eq!(loaded["EPSILON_DEFAULT_MODEL"], "gpt-5");

    // 5. Symlink daemon.env fails closed on daemon.configure_provider.
    #[cfg(unix)]
    {
        std::fs::remove_file(&env_path).expect("rm env");
        let target = tmp.path().join("other.env");
        std::fs::write(&target, "OPENAI_API_KEY=sk-other\n").expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::os::unix::fs::symlink(&target, &env_path).expect("symlink");

        let sym_resp = state
            .handle_request(RpcRequest::new(
                11u64,
                "daemon.configure_provider",
                json!({ "gemini_api_key": "AIza-never-write-symlink" }),
            ))
            .await;
        let sym_err = sym_resp.error().expect("symlink must fail closed");
        assert!(
            sym_err.message.contains("symlink"),
            "err={}",
            sym_err.message
        );
        assert!(!sym_err.message.contains("AIza-never-write-symlink"));
    }

    // 6. daemon.reload_config remains untouched and still rejects params fail-closed.
    let reload_bad = state
        .handle_request(RpcRequest::new(
            12u64,
            "daemon.reload_config",
            json!({ "openai_api_key": "sk-nope" }),
        ))
        .await;
    assert_eq!(
        reload_bad.error().expect("reload rejects params").code,
        RpcError::INVALID_PARAMS
    );

    state.shutdown().await;
}

#[tokio::test]
async fn b4_rollback_failed_swarm_add_sandboxes_unbinds_earlier_shards_and_cleans_roster() {
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let global_cfg = tmp.path().join("config");
    let sandbox_root = tmp.path().join("sandboxes");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
    ] {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }
    std::fs::write(repo_dir.join("README.md"), "hello\n").expect("write");
    for args in [&["add", "README.md"][..], &["commit", "-qm", "init"][..]] {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }

    std::fs::create_dir_all(&global_cfg).expect("mkdir config");
    let cfg_path = global_cfg.join("compute.json");
    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "local",
        "budget": {
            "owner_approved": true,
            "max_instances": 4,
            "max_spend_cents": 1000
        },
        "providers": {
            "local": {
                "kind": "local",
                "root_dir": sandbox_root.to_string_lossy(),
                "default_attachment": "remote_exec",
                "default_profile": "local"
            }
        }
    });
    std::fs::write(&cfg_path, cfg_json.to_string()).expect("write compute.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    let mut config = DaemonConfig::for_home_dir(&home).with_model(Arc::new(StubDoneModelClient));
    config.global_config_dir = global_cfg;
    config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
    let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

    let create = state
        .handle_request(RpcRequest::new(
            1u64,
            "swarm.create",
            json!({
                "swarm_id": "b4-unit-swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "b4 unit",
            }),
        ))
        .await;
    assert!(
        create.error().is_none(),
        "swarm.create: {:?}",
        create.error()
    );
    let swarm_id = SwarmId::from("b4-unit-swarm".to_owned());
    let swarm_arc = state.get_swarm(&swarm_id).await.expect("get swarm");

    // Provision 2 local sandboxes (simulating shards 1 and 2).
    let spec1 = epsilon_proto::SandboxSpec {
        name: "shard-1".to_owned(),
        provider: "local".to_owned(),
        profile: Some("local".to_owned()),
        attachment: Some(epsilon_proto::AttachmentMode::RemoteExec),
        image: None,
        workdir: None,
        env: Default::default(),
        ttl_secs: None,
        idle_timeout_secs: None,
        estimated_cost_cents: 0,
        provider_options: Default::default(),
    };
    let spec2 = epsilon_proto::SandboxSpec {
        name: "shard-2".to_owned(),
        provider: "local".to_owned(),
        profile: Some("local".to_owned()),
        attachment: Some(epsilon_proto::AttachmentMode::RemoteExec),
        image: None,
        workdir: None,
        env: Default::default(),
        ttl_secs: None,
        idle_timeout_secs: None,
        estimated_cost_cents: 0,
        provider_options: Default::default(),
    };
    let h1 = state
        .compute_registry()
        .provision(spec1, true)
        .await
        .expect("provision shard 1");
    let h2 = state
        .compute_registry()
        .provision(spec2, true)
        .await
        .expect("provision shard 2");
    let b1 = state.build_sandbox_binding(h1.clone()).expect("binding 1");
    let b2 = state.build_sandbox_binding(h2.clone()).expect("binding 2");

    // Add both workers to SwarmManager (committing roster + worktrees + branches + session JSONL).
    let spawned = {
        let mut swarm = swarm_arc.lock().await;
        swarm
            .add_worker(epsilon_core::AddWorkerRequest {
                requester: epsilon_core::COORDINATOR_NAME.to_owned(),
                name: "sharded".to_owned(),
                workspace_mode: epsilon_proto::WorkspaceMode::Worktree,
                fork_from_member: None,
                model: None,
                shards: Some(2),
                brief: String::new(),
                ephemeral: false,
            })
            .await
            .expect("add 2 shards")
    };
    assert_eq!(spawned.len(), 2);

    // Bind shard 1 (simulating shard 1 succeeding before shard 2 fails seeding!).
    state
        .bind_session_sandbox(spawned[0].session_id.clone(), b1)
        .expect("bind shard 1");
    assert!(
        state
            .session_sandbox_entry(&spawned[0].session_id)
            .is_some()
    );

    let mut remaining = BTreeMap::new();
    remaining.insert(spawned[1].name.clone(), b2);
    let bound_so_far = vec![(spawned[0].session_id.clone(), h1)];

    // Invoke rollback and verify complete cleanup of shard 1 (already bound) + shard 2 + roster!
    state
        .rollback_failed_swarm_add_sandboxes(
            &swarm_arc,
            &spawned,
            Vec::new(),
            remaining,
            bound_so_far,
        )
        .await;

    // 1. ZERO workers remain in SwarmManager roster.
    {
        let swarm = swarm_arc.lock().await;
        assert_eq!(
            swarm.roster().members.len(),
            1,
            "only coordinator must remain in roster: {:?}",
            swarm.roster().members.keys().collect::<Vec<_>>()
        );
        assert!(swarm.member("sharded-1").is_none());
        assert!(swarm.member("sharded-2").is_none());
    }

    // 2. ZERO session_sandboxes bindings remain in memory or persisted file.
    assert!(
        state
            .session_sandbox_entry(&spawned[0].session_id)
            .is_none()
    );
    assert!(
        state
            .session_sandbox_entry(&spawned[1].session_id)
            .is_none()
    );
    let persisted_raw =
        std::fs::read_to_string(home.join("compute").join("session_sandboxes.json"))
            .expect("read persisted session_sandboxes.json");
    let persisted: BTreeMap<String, epsilon_proto::SandboxHandle> =
        serde_json::from_str(&persisted_raw).expect("parse session_sandboxes.json");
    assert!(
        persisted.is_empty(),
        "persisted session_sandboxes.json must be empty after rollback, got: {persisted:?}"
    );

    // 3. ZERO compute budget slots leaked!
    let budget = state.compute_registry().budget();
    assert_eq!(
        budget.active_instances, 0,
        "rollback MUST release every earlier shard's compute slot"
    );
    let list = state
        .compute_registry()
        .list(Some("local"), false)
        .await
        .expect("list sandboxes");
    assert!(
        list.iter()
            .all(|h| h.state == epsilon_proto::SandboxState::Destroyed),
        "zero sandboxes must remain live: {list:?}"
    );

    state.shutdown().await;
}

/// QUEUE-02 regression: calling `session.cancel` after `session.prompt(wait=false)` is accepted
/// and BEFORE the session driver enters the turn (both Window A in `dispatch.inbox` and Window B
/// popped while awaiting `record.agent.lock()`) MUST stop the accepted prompt(s) completely so
/// the model NEVER receives them and JSONL NEVER records `Cancelled` before `UserMessage`, while
/// leaving subsequent prompts unpoisoned.
#[tokio::test]
async fn regression_queue02_cancel_before_driver_enters_turn_stops_queued_prompt() {
    use epsilon_core::{ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent};
    use futures::stream;
    use tempfile::TempDir;
    use tokio::time::Duration;

    struct RecordingModel {
        requests: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for RecordingModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let joined = req
                .contents
                .iter()
                .flat_map(|m| m.parts.iter())
                .filter_map(|p| match p {
                    ModelPart::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            self.requests.lock().unwrap().push(joined);
            Ok(Box::pin(stream::iter(vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "clean-reply".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }

    let tmp = TempDir::new().unwrap();
    let model = Arc::new(RecordingModel {
        requests: StdMutex::new(Vec::new()),
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_auto_compact_prompt_tokens(None)
        .with_model(model.clone());
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let created = state
        .handle_request(RpcRequest::new(
            RpcId::from(1u64),
            "session.create",
            json!({ "workspace_path": tmp.path().to_string_lossy() }),
        ))
        .await;
    let RpcOutcome::Ok(val) = created.outcome else {
        panic!("session.create failed");
    };
    let sid = SessionId::from(val["session_id"].as_str().unwrap().to_owned());
    let session_path = val["session_path"].as_str().unwrap().to_owned();
    let record = state.ensure_session_loaded(&sid).await.unwrap();

    // Hold `record.agent` lock so the spawned driver cannot enter the turn yet.
    let agent_guard = record.agent.lock().await;

    // Prompt 1 (wait=false) will be popped by driver into Window B (`pending_turn == true`).
    let p1 = state
        .handle_request(RpcRequest::new(
            RpcId::from(2u64),
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "must-never-run-window-b",
                "wait": false,
            }),
        ))
        .await;
    assert!(matches!(p1.outcome, RpcOutcome::Ok(_)));

    // Wait deterministically until the driver has popped Prompt 1 and is blocked on `record.agent`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let ready = {
            let d = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            d.running && d.pending_turn && !d.in_turn
        };
        if ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for driver to enter pending_turn (Window B)"
        );
        tokio::task::yield_now().await;
    }

    // Prompt 2 (wait=true) sits in `dispatch.inbox` (Window A).
    let state_p2 = Arc::clone(&state);
    let sid_p2 = sid.clone();
    let p2_task = tokio::spawn(async move {
        state_p2
            .handle_request(RpcRequest::new(
                RpcId::from(3u64),
                "session.prompt",
                json!({
                    "session_id": sid_p2,
                    "text": "must-never-run-window-a",
                    "wait": true,
                }),
            ))
            .await
    });
    let deadline_p2 = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let queued = {
            let d = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            !d.inbox.is_empty()
        };
        if queued {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline_p2,
            "timed out waiting for Prompt 2 to queue in inbox (Window A)"
        );
        tokio::task::yield_now().await;
    }

    // Call `session.cancel` BEFORE the driver enters either turn.
    let cancel_resp = state
        .handle_request(RpcRequest::new(
            RpcId::from(4u64),
            "session.cancel",
            json!({ "session_id": sid, "reason": "pre-turn-cancel" }),
        ))
        .await;
    let RpcOutcome::Ok(cancel_val) = cancel_resp.outcome else {
        panic!("session.cancel failed: {:?}", cancel_resp.outcome);
    };
    assert_eq!(cancel_val["cancelled"], json!(true));

    // Prompt 2 (Window A) must resolve immediately as cancelled without waiting on the model.
    let p2_resp = tokio::time::timeout(Duration::from_secs(5), p2_task)
        .await
        .expect("Prompt 2 wait=true resolved")
        .expect("join p2_task");
    let RpcOutcome::Ok(p2_val) = p2_resp.outcome else {
        panic!("Prompt 2 returned unexpected error: {:?}", p2_resp.outcome);
    };
    assert_eq!(p2_val["summary"]["cancelled"], json!(true));
    assert_eq!(p2_val["summary"]["model_turns"], json!(0));

    // Release `record.agent` so the driver runs its Window B intercept and exits.
    drop(agent_guard);
    let deadline_idle = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let idle = {
            let d = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            !d.running && !d.in_turn && !d.pending_turn && d.active_drivers == 0
        };
        if idle {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline_idle,
            "timed out waiting for driver to settle after cancel"
        );
        tokio::task::yield_now().await;
    }

    // Neither cancelled prompt may reach the model or appear in JSONL.
    assert!(
        model.requests.lock().unwrap().is_empty(),
        "QUEUE-02: cancelled pre-turn prompts must NEVER reach the model, got: {:?}",
        *model.requests.lock().unwrap()
    );
    let entries: Vec<SessionEntry> = std::fs::read_to_string(&session_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        entries
            .iter()
            .any(|e| matches!(e.kind, EntryKind::Cancelled { .. })),
        "JSONL must record Cancelled entry"
    );
    assert!(
        !entries.iter().any(|e| matches!(
            &e.kind,
            EntryKind::UserMessage { text, .. }
                if text.contains("must-never-run")
        )),
        "QUEUE-02: JSONL must NEVER record UserMessage for pre-turn cancelled prompts: {entries:?}"
    );

    // Subsequent prompt submitted AFTER the pre-turn cancel must still run cleanly (never poisoned).
    let after = state
        .handle_request(RpcRequest::new(
            RpcId::from(5u64),
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "after-cancel-ok",
                "wait": true,
            }),
        ))
        .await;
    let RpcOutcome::Ok(after_val) = after.outcome else {
        panic!("post-cancel prompt failed: {:?}", after.outcome);
    };
    assert_eq!(after_val["summary"]["cancelled"], json!(false));
    assert_eq!(after_val["summary"]["model_turns"], json!(1));
    assert_eq!(model.requests.lock().unwrap().len(), 1);
    assert!(model.requests.lock().unwrap()[0].contains("after-cancel-ok"));

    state.shutdown().await;
}

/// QUEUE-04 regression: queued steers outside an active turn MUST preserve FIFO arrival order
/// (`S1` then `S2`) and follow a not-yet-started target prompt rather than jumping ahead of it.
#[tokio::test]
async fn regression_queue04_queued_steers_preserve_arrival_order_and_follow_target() {
    use epsilon_core::{ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent};
    use futures::stream;
    use tempfile::TempDir;
    use tokio::sync::Notify;
    use tokio::time::Duration;

    struct CompactionGatedModel {
        compact_entered: Arc<Notify>,
        compact_release: Arc<Notify>,
        requests: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for CompactionGatedModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let joined = req
                .contents
                .iter()
                .flat_map(|m| m.parts.iter())
                .filter_map(|p| match p {
                    ModelPart::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            // Only AgentLoop::compact clears the core tools. Ordinary turns can
            // mention compaction in the workspace path and projected summary.
            if req.tools.is_empty() {
                self.compact_entered.notify_waiters();
                self.compact_release.notified().await;
                return Ok(Box::pin(stream::iter(vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "Next, compact the following logs.".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ])));
            }
            self.requests.lock().unwrap().push(joined);
            Ok(Box::pin(stream::iter(vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "ack".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }

    let tmp = TempDir::new().unwrap();
    let compact_entered = Arc::new(Notify::new());
    let compact_release = Arc::new(Notify::new());
    let model = Arc::new(CompactionGatedModel {
        compact_entered: Arc::clone(&compact_entered),
        compact_release: Arc::clone(&compact_release),
        requests: StdMutex::new(Vec::new()),
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_auto_compact_prompt_tokens(None)
        .with_model(model.clone());
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    // Part A: Steer submitted between prompt acceptance and turn start follows its target.
    let workspace = tmp.path().join("compaction");
    std::fs::create_dir(&workspace).unwrap();
    let created_a = state
        .handle_request(RpcRequest::new(
            RpcId::from(1u64),
            "session.create",
            json!({ "workspace_path": workspace.to_string_lossy() }),
        ))
        .await;
    let RpcOutcome::Ok(val_a) = created_a.outcome else {
        panic!("session.create A failed");
    };
    let sid_a = SessionId::from(val_a["session_id"].as_str().unwrap().to_owned());
    let path_a = val_a["session_path"].as_str().unwrap().to_owned();
    let record_a = state.ensure_session_loaded(&sid_a).await.unwrap();

    // Simulate driver claimed (`running = true, !in_turn`) with target not yet popped, then
    // enqueue target (`Normal`) + steer (`Steer`) directly through `enqueue_session_work`
    // while `agent` is held so we verify inbox order deterministically before turn execution.
    {
        let mut d = record_a.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        d.begin_driver();
    }
    state.enqueue_session_work(
        Arc::clone(&record_a),
        PendingSessionWork::Prompt {
            text: "ORIGINAL_TARGET".to_owned(),
            mode: PromptMode::Normal,
            prompt_id: None,
            expected_epoch: None,
            from: None,
            delegated_by: None,
            done_tx: None,
            idempotency_key: None,
        },
        false,
    );
    state.enqueue_session_work(
        Arc::clone(&record_a),
        PendingSessionWork::Prompt {
            text: "CORRECTION_STEER".to_owned(),
            mode: PromptMode::Steer,
            prompt_id: None,
            expected_epoch: None,
            from: None,
            delegated_by: None,
            done_tx: None,
            idempotency_key: None,
        },
        true,
    );
    {
        let d = record_a.dispatch.lock().unwrap_or_else(|p| p.into_inner());
        let order: Vec<&str> = d
            .inbox
            .iter()
            .filter_map(|w| match w {
                PendingSessionWork::Prompt { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            order,
            vec!["ORIGINAL_TARGET", "CORRECTION_STEER"],
            "QUEUE-04 Part A: queued steer must follow its not-yet-started target"
        );
    }
    state.spawn_session_driver(Arc::clone(&record_a));

    let deadline_a = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let idle = {
            let d = record_a.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            !d.running && d.active_drivers == 0 && d.inbox.is_empty()
        };
        if idle {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline_a,
            "timed out waiting for Part A driver"
        );
        tokio::task::yield_now().await;
    }

    let entries_a: Vec<String> = std::fs::read_to_string(&path_a)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<SessionEntry>(l).unwrap())
        .filter_map(|e| match e.kind {
            EntryKind::UserMessage { text, .. } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        entries_a,
        vec!["ORIGINAL_TARGET", "CORRECTION_STEER"],
        "QUEUE-04 Part A: JSONL must execute target before steer"
    );

    // Part B: S1 then S2 submitted during active compaction retain arrival order S1 -> S2.
    model.requests.lock().unwrap().clear();
    let entered_fut = compact_entered.notified();
    tokio::pin!(entered_fut);
    entered_fut.as_mut().enable();

    let state_compact = Arc::clone(&state);
    let sid_compact = sid_a.clone();
    let compact_task = tokio::spawn(async move {
        state_compact
            .handle_request(RpcRequest::new(
                RpcId::from(10u64),
                "session.compact",
                json!({ "session_id": sid_compact }),
            ))
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_fut)
        .await
        .expect("compaction entered model stream");

    // Submit S1 then S2 as steers while compaction is active (`in_compact == true, !in_turn`).
    let s1 = state
        .handle_request(RpcRequest::new(
            RpcId::from(11u64),
            "session.prompt",
            json!({
                "session_id": sid_a,
                "text": "STEER_S1",
                "mode": "steer",
                "wait": false,
            }),
        ))
        .await;
    assert!(matches!(s1.outcome, RpcOutcome::Ok(_)));
    let s2 = state
        .handle_request(RpcRequest::new(
            RpcId::from(12u64),
            "session.prompt",
            json!({
                "session_id": sid_a,
                "text": "STEER_S2",
                "mode": "steer",
                "wait": false,
            }),
        ))
        .await;
    assert!(matches!(s2.outcome, RpcOutcome::Ok(_)));

    // Release compaction and wait for both steers to complete.
    compact_release.notify_waiters();
    let compact_resp = tokio::time::timeout(Duration::from_secs(5), compact_task)
        .await
        .expect("compaction finished")
        .expect("join compact");
    assert!(matches!(compact_resp.outcome, RpcOutcome::Ok(_)));

    let deadline_b = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let done = {
            let d = record_a.dispatch.lock().unwrap_or_else(|p| p.into_inner());
            !d.running
                && d.active_drivers == 0
                && d.inbox.is_empty()
                && model.requests.lock().unwrap().len() >= 2
        };
        if done {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline_b,
            "timed out waiting for S1 and S2 to finish after compaction"
        );
        tokio::task::yield_now().await;
    }

    let reqs_b = model.requests.lock().unwrap().clone();
    assert_eq!(
        reqs_b.len(),
        2,
        "expected 2 separate steer turns: {reqs_b:?}"
    );
    assert!(
        reqs_b[0].contains("STEER_S1") && !reqs_b[0].contains("STEER_S2"),
        "QUEUE-04 Part B: first model request must be S1 before S2, got: {:?}",
        reqs_b[0]
    );
    assert!(
        reqs_b[1].contains("STEER_S1") && reqs_b[1].contains("STEER_S2"),
        "QUEUE-04 Part B: second model request must include S2 after S1, got: {:?}",
        reqs_b[1]
    );

    let entries_b: Vec<String> = std::fs::read_to_string(&path_a)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<SessionEntry>(l).unwrap())
        .filter_map(|e| match e.kind {
            EntryKind::UserMessage { text, .. } if text.starts_with("STEER_") => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        entries_b,
        vec!["STEER_S1", "STEER_S2"],
        "QUEUE-04 Part B: JSONL must record S1 then S2, never reversed"
    );

    state.shutdown().await;
}

#[tokio::test]
async fn enqueue_already_tailed_swarm_mention_handles_turn_exit_and_drain_races_cleanly() {
    struct CountingModel(Arc<AtomicU64>);

    #[async_trait::async_trait]
    impl ModelClient for CountingModel {
        async fn stream_turn(
            &self,
            _req: epsilon_core::ModelRequest,
        ) -> CoreResult<epsilon_core::ModelEventStream> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Box::pin(futures::stream::iter(vec![
                Ok(epsilon_core::ModelStreamEvent::TextDelta {
                    text: "ok".to_owned(),
                    thought_signature: None,
                }),
                Ok(epsilon_core::ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let call_count = Arc::new(AtomicU64::new(0));

    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(Arc::new(CountingModel(Arc::clone(&call_count))))
        .with_workspace(Arc::new(StubInheritWorkspace));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let swarm_val = test_rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-race",
            "title": "Turn-Exit & Drain Race",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    let coord_sid = SessionId::from(
        swarm_val["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .expect("coord sid"),
    );
    let record = state
        .ensure_session_loaded(&coord_sid)
        .await
        .expect("load coord session");
    let swarm_id = SwarmId::from("sw-race");

    // Record that coordinator already tailed board seq 1 contiguously from seq 0.
    let returned = BTreeSet::from([1u64]);
    state
        .record_board_tail_read(&coord_sid, &swarm_id, Some(0), 1, &returned)
        .await;

    // Trigger Sequence A (turn-exit race): driver has exited (`!dispatch.running`),
    // `SwarmManager` left coordinator in `MemberState::Working`, and `board.post` holds
    // a `WakeupGuard` while arriving late with the already-tailed `SwarmMention(seq = 1)`.
    {
        let swarm_arc = state.get_swarm(&swarm_id).await.expect("get swarm");
        let mut swarm = swarm_arc.lock().await;
        swarm
            .set_member_state(epsilon_core::COORDINATOR_NAME, MemberState::Working)
            .await
            .expect("set Working");
    }
    let wakeup_guard = state.begin_session_wakeup(&coord_sid);
    let stale_msg = epsilon_proto::BoardMessage {
        seq: 1,
        swarm_id: swarm_id.clone(),
        from: "worker-a".to_owned(),
        delegated_by: None,
        mentions: vec![epsilon_core::COORDINATOR_NAME.to_owned()],
        body: "@coordinator already-tailed-1".to_owned(),
        ts_ms: 1,
        op_id: None,
        origin_peer: None,
        lamport_ts: None,
    };
    state.enqueue_session_work_with_wakeup(
        Arc::clone(&record),
        PendingSessionWork::SwarmMention {
            swarm_id: swarm_id.clone(),
            from: "worker-a".to_owned(),
            board_seq: 1,
            unread_messages: vec![stale_msg.clone()],
            idempotency_key: None,
        },
        false,
        Some(wakeup_guard),
    );

    // Zero-turn driver MUST transition coordinator from `Working` -> `Waiting` without
    // making any LLM call or stranding `MemberState::Working`!
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let st = test_rpc_ok(&state, "swarm.status", json!({ "swarm_id": "sw-race" })).await;
        let member_st: MemberState =
            serde_json::from_value(st["roster"]["members"]["coordinator"]["state"].clone())
                .unwrap();
        if member_st == MemberState::Waiting && !state.is_session_waking(&coord_sid) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "coordinator remained stranded in {member_st:?} (waking={})",
            state.is_session_waking(&coord_sid)
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        call_count.load(Ordering::SeqCst),
        0,
        "already-tailed SwarmMention must trigger ZERO LLM calls on turn-exit race"
    );

    // Trigger Sequence B (drain race): while `draining == true` and `!dispatch.running`,
    // late `enqueue_session_work_with_wakeup` for already-tailed seq 1 MUST NOT queue it
    // into `dispatch.inbox` (so `drain_revive.json` never persists stale redelivery).
    state.draining.store(true, Ordering::SeqCst);
    let drain_guard = state.begin_session_wakeup(&coord_sid);
    state.enqueue_session_work_with_wakeup(
        Arc::clone(&record),
        PendingSessionWork::SwarmMention {
            swarm_id: swarm_id.clone(),
            from: "worker-a".to_owned(),
            board_seq: 1,
            unread_messages: vec![stale_msg],
            idempotency_key: None,
        },
        false,
        Some(drain_guard),
    );
    assert!(
        !state.is_session_waking(&coord_sid),
        "wakeup_guard must be released cleanly during drain"
    );
    let inbox_len = record
        .dispatch
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .inbox
        .len();
    assert_eq!(
        inbox_len, 0,
        "already-tailed SwarmMention must NOT be queued into dispatch.inbox during drain"
    );
    assert_eq!(call_count.load(Ordering::SeqCst), 0);

    state.shutdown().await;
}

fn make_test_board_message(
    swarm_id: &SwarmId,
    seq: u64,
    from: &str,
    body: impl Into<String>,
    op_id: Option<&str>,
) -> BoardMessage {
    BoardMessage {
        seq,
        swarm_id: swarm_id.clone(),
        from: from.to_owned(),
        delegated_by: None,
        mentions: vec!["worker-a".to_owned()],
        body: body.into(),
        ts_ms: 1_700_000_000_000 + seq,
        op_id: op_id.map(str::to_owned),
        origin_peer: None,
        lamport_ts: None,
    }
}

fn parse_entry_excerpt_and_omitted<'a>(line: &'a str, header: &str) -> (&'a str, usize, &'a str) {
    let rest = line
        .strip_prefix(header)
        .unwrap_or_else(|| panic!("line missing expected header {header:?}: {line:?}"));
    let marker_pos = rest
        .rfind("... [")
        .unwrap_or_else(|| panic!("line missing truncation marker: {line:?}"));
    let excerpt = rest[..marker_pos]
        .strip_suffix(' ')
        .unwrap_or(&rest[..marker_pos]);
    let marker = &rest[marker_pos..];
    let after_bracket = marker
        .strip_prefix("... [")
        .expect("marker starts with ... [");
    let bytes_end = after_bracket
        .find(" bytes omitted;")
        .unwrap_or_else(|| panic!("marker missing bytes omitted count: {marker:?}"));
    let omitted: usize = after_bracket[..bytes_end]
        .parse()
        .expect("parse omitted byte count");
    (excerpt, omitted, marker)
}

#[test]
fn build_swarm_mention_notice_preserves_short_notices_byte_for_byte() {
    let swarm_id = SwarmId::from("eps-build");

    let empty = driver::build_swarm_mention_notice(&swarm_id, "coordinator", 0, &[], 1);
    assert_eq!(empty.kind, SystemNoticeKind::SwarmMention);
    assert_eq!(empty.source, "swarm:eps-build/coordinator");
    assert_eq!(empty.body, "");
    assert_eq!(
        empty.metadata.get("swarm_id").map(String::as_str),
        Some("eps-build")
    );
    assert_eq!(
        empty.metadata.get("from").map(String::as_str),
        Some("coordinator")
    );
    assert_eq!(
        empty.metadata.get("board_seq").map(String::as_str),
        Some("0")
    );
    assert!(!empty.metadata.contains_key("coalesced_count"));
    assert!(!empty.metadata.contains_key("truncated"));

    let msg2 = make_test_board_message(&swarm_id, 5, "reviewer", "@worker-a LGTM", Some("op-5"));
    let msg1 =
        make_test_board_message(&swarm_id, 3, "coordinator", "@worker-a please verify", None);
    let dup1 = make_test_board_message(
        &swarm_id,
        3,
        "coordinator",
        "@worker-a updated prompt",
        None,
    );
    let notice = driver::build_swarm_mention_notice(
        &swarm_id,
        "coordinator,reviewer",
        5,
        &[msg2, msg1, dup1],
        2,
    );
    assert_eq!(
        notice.body,
        "[#3 from @coordinator] @worker-a updated prompt\n[#5 from @reviewer] @worker-a LGTM"
    );
    assert_eq!(
        notice.metadata.get("coalesced_count").map(String::as_str),
        Some("2")
    );
    assert!(!notice.metadata.contains_key("truncated"));

    // Exact per-entry cap boundary remains 100% verbatim without truncation.
    let header = "[#9 from @coordinator] ";
    let exact_body = "x".repeat(driver::SWARM_MENTION_ENTRY_MAX_BYTES - header.len());
    let exact_msg = make_test_board_message(&swarm_id, 9, "coordinator", exact_body.clone(), None);
    let exact_notice =
        driver::build_swarm_mention_notice(&swarm_id, "coordinator", 9, &[exact_msg], 1);
    assert_eq!(
        exact_notice.body.len(),
        driver::SWARM_MENTION_ENTRY_MAX_BYTES
    );
    assert_eq!(exact_notice.body, format!("{header}{exact_body}"));
    assert!(!exact_notice.metadata.contains_key("truncated"));
}

#[test]
fn build_swarm_mention_notice_truncates_oversized_single_entry_with_exact_evidence_pointer() {
    let swarm_id = SwarmId::from("eps-build");
    let leading_card = "[Card: approval card-ops-42] Summary: deploy release candidate.\n";
    let body = format!("{leading_card}{}", "A".repeat(40_000));
    let mut msg =
        make_test_board_message(&swarm_id, 17, "worker-a", body.clone(), Some("card-ops-42"));
    msg.delegated_by = Some("owner".to_owned());

    let notice = driver::build_swarm_mention_notice(&swarm_id, "worker-a", 17, &[msg], 1);

    assert!(
        notice.body.len() <= driver::SWARM_MENTION_ENTRY_MAX_BYTES,
        "single oversized entry must fit per-entry cap: {} > {}",
        notice.body.len(),
        driver::SWARM_MENTION_ENTRY_MAX_BYTES
    );
    assert_eq!(
        notice.metadata.get("truncated").map(String::as_str),
        Some("true")
    );

    let header = "[#17 from @worker-a] ";
    let (excerpt, omitted, marker) = parse_entry_excerpt_and_omitted(&notice.body, header);
    assert!(
        excerpt.starts_with(leading_card),
        "leading card metadata must be preserved in excerpt: {excerpt:?}"
    );
    assert_eq!(
        excerpt.len() + omitted,
        body.len(),
        "kept excerpt + omitted bytes must equal exact original body byte length"
    );
    assert!(omitted > 0);
    assert!(marker.contains("seq=#17"));
    assert!(marker.contains("op_id=card-ops-42"));
    assert!(marker.contains("delegated_by=owner"));
    assert!(marker.contains("epsilon board tail --swarm eps-build --since 16"));

    // seq == 0 must use saturating_sub(1) == 0 without underflow.
    let seq0 = make_test_board_message(&swarm_id, 0, "coordinator", "B".repeat(5_000), None);
    let notice0 = driver::build_swarm_mention_notice(&swarm_id, "coordinator", 0, &[seq0], 1);
    assert!(notice0.body.len() <= driver::SWARM_MENTION_ENTRY_MAX_BYTES);
    assert!(
        notice0
            .body
            .contains("epsilon board tail --swarm eps-build --since 0")
    );
}

#[test]
fn build_swarm_mention_notice_bounds_oversized_multi_message_batches() {
    let swarm_id = SwarmId::from("eps-swarm");

    // 1. Moderate oversized batch (6 messages x 2,000 bytes = 12 KiB > 8 KiB cap):
    // fair-share tightening preserves every message header, excerpt, omitted byte count, and pointer.
    let moderate_msgs: Vec<BoardMessage> = (1..=6u64)
        .map(|seq| {
            make_test_board_message(
                &swarm_id,
                seq,
                &format!("worker-{seq}"),
                format!("msg-{seq}-lead: {}", "D".repeat(1_950)),
                Some(&format!("op-{seq}")),
            )
        })
        .collect();
    let moderate = driver::build_swarm_mention_notice(
        &swarm_id,
        "worker-6",
        6,
        &moderate_msgs,
        moderate_msgs.len(),
    );
    assert!(
        moderate.body.len() <= driver::SWARM_MENTION_NOTICE_MAX_BYTES,
        "moderate batch must stay within aggregate cap: {} > {}",
        moderate.body.len(),
        driver::SWARM_MENTION_NOTICE_MAX_BYTES
    );
    assert_eq!(
        moderate.metadata.get("truncated").map(String::as_str),
        Some("true")
    );
    let moderate_lines: Vec<&str> = moderate.body.lines().collect();
    assert_eq!(moderate_lines.len(), 6);
    for (idx, line) in moderate_lines.iter().enumerate() {
        let seq = (idx + 1) as u64;
        let header = format!("[#{seq} from @worker-{seq}] ");
        let (excerpt, omitted, marker) = parse_entry_excerpt_and_omitted(line, &header);
        assert!(excerpt.starts_with(&format!("msg-{seq}-lead: ")));
        assert_eq!(excerpt.len() + omitted, moderate_msgs[idx].body.len());
        assert!(marker.contains(&format!("seq=#{seq} op_id=op-{seq}")));
        assert!(marker.contains(&format!(
            "epsilon board tail --swarm eps-swarm --since {}",
            seq - 1
        )));
    }

    // 2. Large unread flood (60 messages x 500 bytes = 30 KiB >> 8 KiB cap):
    // rolls earlier messages into an explicit aggregate omission header while preserving the
    // newest mentions in chronological order.
    let flood_msgs: Vec<BoardMessage> = (1..=60u64)
        .map(|seq| {
            make_test_board_message(
                &swarm_id,
                seq,
                "coordinator",
                format!("flood-{seq:02}: {}", "E".repeat(480)),
                Some(&format!("flood-op-{seq}")),
            )
        })
        .collect();
    let flood = driver::build_swarm_mention_notice(
        &swarm_id,
        "coordinator",
        60,
        &flood_msgs,
        flood_msgs.len(),
    );
    assert!(
        flood.body.len() <= driver::SWARM_MENTION_NOTICE_MAX_BYTES,
        "flood batch must stay within aggregate cap: {} > {}",
        flood.body.len(),
        driver::SWARM_MENTION_NOTICE_MAX_BYTES
    );
    assert_eq!(
        flood.metadata.get("truncated").map(String::as_str),
        Some("true")
    );
    let flood_lines: Vec<&str> = flood.body.lines().collect();
    assert!(
        flood_lines.len() >= 2,
        "expected aggregate omission header plus newest mentions: {:?}",
        flood_lines
    );
    let agg_header = flood_lines[0];
    let kept_count = flood_lines.len() - 1;
    let omitted_count = flood_msgs.len() - kept_count;
    let expected_omitted_bytes: usize = flood_msgs[..omitted_count]
        .iter()
        .map(|m| m.body.len())
        .sum();
    assert!(
        agg_header.contains(&format!("{omitted_count} earlier unread messages omitted")),
        "missing exact omitted message count in header: {agg_header:?}"
    );
    assert!(
        agg_header.contains(&format!("({expected_omitted_bytes} bytes omitted;")),
        "missing exact omitted byte count in header: {agg_header:?}"
    );
    assert!(
        agg_header.contains(&format!("seq=#1..=#{omitted_count})")),
        "missing exact omitted seq range in header: {agg_header:?}"
    );
    assert!(
        agg_header.contains("epsilon board tail --swarm eps-swarm --since 0"),
        "missing exact retrieval command in header: {agg_header:?}"
    );
    assert!(
        flood_lines
            .last()
            .unwrap()
            .starts_with("[#60 from @coordinator] flood-60: "),
        "newest triggering mention must remain visible at the end: {:?}",
        flood_lines.last()
    );
}

#[test]
fn build_swarm_mention_notice_handles_multibyte_utf8_boundaries_safely() {
    let swarm_id = SwarmId::from("eps-utf8");
    // Sweep ASCII prefix lengths 0..4 before repeating 4-byte (`🦀`), 3-byte (`中`), and 2-byte (`é`)
    // codepoints so every possible mid-codepoint byte offset is exercised deterministically.
    for pad in 0..4usize {
        for (label, glyph) in [("4byte", "🦀"), ("3byte", "中"), ("2byte", "é")] {
            let body = format!("{}{}", "p".repeat(pad), glyph.repeat(1_200));
            let msg = make_test_board_message(
                &swarm_id,
                42,
                "worker-utf8",
                body.clone(),
                Some("op-utf8"),
            );
            let notice =
                driver::build_swarm_mention_notice(&swarm_id, "worker-utf8", 42, &[msg], 1);
            assert!(
                notice.body.len() <= driver::SWARM_MENTION_ENTRY_MAX_BYTES,
                "pad={pad} {label}: exceeded entry cap ({} > {})",
                notice.body.len(),
                driver::SWARM_MENTION_ENTRY_MAX_BYTES
            );
            let header = "[#42 from @worker-utf8] ";
            let (excerpt, omitted, marker) = parse_entry_excerpt_and_omitted(&notice.body, header);
            assert!(
                body.starts_with(excerpt),
                "pad={pad} {label}: excerpt must be an exact valid UTF-8 prefix of body"
            );
            assert_eq!(
                excerpt.len() + omitted,
                body.len(),
                "pad={pad} {label}: exact byte conservation failed"
            );
            assert!(marker.contains("seq=#42 op_id=op-utf8"));
            assert!(marker.contains("epsilon board tail --swarm eps-utf8 --since 41"));
        }
    }
}

#[tokio::test]
async fn provider_readiness_fails_closed_for_swarm_and_explicit_session_rpcs() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    let empty_gcloud = tmp.path().join("empty-gcloud");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&empty_gcloud).expect("mkdir empty gcloud");
    let git_ok = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&ws)
        .status()
        .expect("git init")
        .success();
    assert!(git_ok, "git init ws");

    let (state, _rx) = DaemonState::initialize(DaemonConfig::for_home_dir(&home))
        .await
        .expect("init daemon");

    // 1. Force deterministic zero-provider state regardless of host env.
    let unconfigured = state
        .reload_provider_runtime_with_lookup(|_| None, false)
        .expect("unconfigured reload");
    assert!(!unconfigured.custom_model_override);
    assert!(!unconfigured.gemini_configured);
    assert!(!unconfigured.openai_configured);

    // `swarm.create` fails closed for BOTH default (Gemini) and explicit OpenAI models.
    let sw_default = state
        .handle_request(RpcRequest::new(
            1u64,
            "swarm.create",
            json!({
                "swarm_id": "sw-unconfigured-default",
                "title": "Unconfigured Default",
                "base_repo_path": ws.to_string_lossy(),
            }),
        ))
        .await;
    let sw_default_err = sw_default.error().expect("swarm.create default must fail");
    assert_eq!(sw_default_err.code, error_codes::INVALID_STATE);
    assert!(
        sw_default_err.message.contains("Gemini")
            && sw_default_err.message.contains("GEMINI_API_KEY")
            && sw_default_err.message.contains("epsilon setup"),
        "unexpected error: {}",
        sw_default_err.message
    );

    let sw_openai = state
        .handle_request(RpcRequest::new(
            2u64,
            "swarm.create",
            json!({
                "swarm_id": "sw-unconfigured-openai",
                "title": "Unconfigured OpenAI",
                "base_repo_path": ws.to_string_lossy(),
                "coordinator_model": "gpt-6.3-astra",
            }),
        ))
        .await;
    let sw_openai_err = sw_openai.error().expect("swarm.create openai must fail");
    assert_eq!(sw_openai_err.code, error_codes::INVALID_STATE);
    assert!(
        sw_openai_err.message.contains("gpt-6.3-astra")
            && sw_openai_err.message.contains("OpenAI")
            && sw_openai_err.message.contains("OPENAI_API_KEY")
            && sw_openai_err
                .message
                .contains("epsilon setup --provider openai"),
        "unexpected error: {}",
        sw_openai_err.message
    );

    // Zero swarms persisted!
    let listed = state
        .handle_request(RpcRequest::new(3u64, "swarm.list", json!({})))
        .await;
    assert_eq!(
        listed.result().expect("swarm.list")["swarms"]
            .as_array()
            .expect("swarms array")
            .len(),
        0
    );

    // `session.create` with explicit model fails closed; omitted model succeeds (bare TUI).
    let sess_explicit = state
        .handle_request(RpcRequest::new(
            4u64,
            "session.create",
            json!({
                "session_id": "sess-explicit-fail",
                "workspace_path": ws.to_string_lossy(),
                "model": "gpt-5",
            }),
        ))
        .await;
    assert_eq!(
        sess_explicit
            .error()
            .expect("explicit session.create must fail")
            .code,
        error_codes::INVALID_STATE
    );

    let sess_omitted = state
        .handle_request(RpcRequest::new(
            5u64,
            "session.create",
            json!({
                "session_id": "sess-omitted-ok",
                "workspace_path": ws.to_string_lossy(),
            }),
        ))
        .await;
    assert!(
        sess_omitted.error().is_none(),
        "omitted-model session.create must stay allowed for TUI: {:?}",
        sess_omitted.error()
    );

    // `session.set_model` with explicit unconfigured model fails closed.
    let set_model_fail = state
        .handle_request(RpcRequest::new(
            6u64,
            "session.set_model",
            json!({
                "session_id": "sess-omitted-ok",
                "model": "gpt-5",
            }),
        ))
        .await;
    assert_eq!(
        set_model_fail
            .error()
            .expect("explicit session.set_model must fail")
            .code,
        error_codes::INVALID_STATE
    );

    // 2. Configure OpenAI-only via atomic 0600 daemon.env + hermetic reload.
    let env_path = crate::env_file::daemon_env_path(&home);
    let mut entries = BTreeMap::new();
    entries.insert("OPENAI_API_KEY".to_owned(), "sk-test-readiness".to_owned());
    entries.insert(
        "CLOUDSDK_CONFIG".to_owned(),
        empty_gcloud.to_string_lossy().into_owned(),
    );
    crate::env_file::write_daemon_env_file_atomic(&env_path, &entries).expect("write env");
    let openai_only = state
        .reload_provider_runtime_with_lookup(|_| None, false)
        .expect("openai-only reload");
    assert!(openai_only.openai_configured);
    assert!(!openai_only.gemini_configured);

    // `swarm.create` with OpenAI model succeeds!
    let sw_ok = state
        .handle_request(RpcRequest::new(
            7u64,
            "swarm.create",
            json!({
                "swarm_id": "sw-openai-ok",
                "title": "OpenAI Ready",
                "base_repo_path": ws.to_string_lossy(),
                "coordinator_model": "gpt-5",
            }),
        ))
        .await;
    assert!(
        sw_ok.error().is_none(),
        "swarm.create with configured OpenAI must succeed: {:?}",
        sw_ok.error()
    );

    // `swarm.add` (single & sharded) with unconfigured Gemini fails closed, persisting 0 workers.
    for (req_id, name, shards) in [
        (8u64, "w-gem-single", json!(null)),
        (9u64, "w-gem-shard", json!(2)),
    ] {
        let mut params = json!({
            "swarm_id": "sw-openai-ok",
            "name": name,
            "workspace_mode": "inherit",
            "model": "gemini-4-neon",
            "start": false,
        });
        if !shards.is_null() {
            params["shards"] = shards;
        }
        let resp = state
            .handle_request(RpcRequest::new(req_id, "swarm.add", params))
            .await;
        let err = resp.error().expect("unconfigured Gemini spawn must fail");
        assert_eq!(err.code, error_codes::INVALID_STATE);
        assert!(
            err.message.contains("Gemini") && err.message.contains("epsilon setup"),
            "unexpected error: {}",
            err.message
        );
    }

    // `swarm.add` with configured OpenAI (inherited from coordinator) succeeds.
    let spawn_ok = state
        .handle_request(RpcRequest::new(
            10u64,
            "swarm.add",
            json!({
                "swarm_id": "sw-openai-ok",
                "name": "w-openai",
                "workspace_mode": "inherit",
                "start": false,
            }),
        ))
        .await;
    assert!(
        spawn_ok.error().is_none(),
        "swarm.add with configured OpenAI must succeed: {:?}",
        spawn_ok.error()
    );

    // `swarm.model` switching to unconfigured Gemini fails closed without mutating roster.
    let sw_model_fail = state
        .handle_request(RpcRequest::new(
            11u64,
            "swarm.model",
            json!({
                "swarm_id": "sw-openai-ok",
                "member": "w-openai",
                "model": "gemini-4-neon",
            }),
        ))
        .await;
    let sw_model_err = sw_model_fail
        .error()
        .expect("swarm.model to unconfigured Gemini must fail");
    assert_eq!(sw_model_err.code, error_codes::INVALID_STATE);
    assert!(sw_model_err.message.contains("GEMINI_API_KEY"));

    // `swarm.model` switching to configured OpenAI succeeds.
    let sw_model_ok = state
        .handle_request(RpcRequest::new(
            12u64,
            "swarm.model",
            json!({
                "swarm_id": "sw-openai-ok",
                "member": "w-openai",
                "model": "gpt-5-mini",
            }),
        ))
        .await;
    assert!(
        sw_model_ok.error().is_none(),
        "swarm.model to configured OpenAI must succeed: {:?}",
        sw_model_ok.error()
    );
    assert_eq!(
        sw_model_ok.result().expect("member")["member"]["model"]["model"],
        json!("gpt-5-mini")
    );

    // 3. Custom mock `ModelClient` (`DaemonConfig::with_model`) bypasses provider checks.
    let mock_home = tmp.path().join("mock-home");
    let mock_cfg = DaemonConfig::for_home_dir(&mock_home).with_model(Arc::new(StubDoneModelClient));
    let (mock_state, _rx2) = DaemonState::initialize(mock_cfg)
        .await
        .expect("init mock daemon");
    assert!(mock_state.provider_runtime_snapshot().custom_model_override);
    let mock_sw = mock_state
        .handle_request(RpcRequest::new(
            13u64,
            "swarm.create",
            json!({
                "swarm_id": "sw-mock-openai",
                "title": "Mock OpenAI",
                "base_repo_path": ws.to_string_lossy(),
                "coordinator_model": "gpt-6.3-astra",
            }),
        ))
        .await;
    assert!(
        mock_sw.error().is_none(),
        "custom mock client must stay allowed: {:?}",
        mock_sw.error()
    );
}
