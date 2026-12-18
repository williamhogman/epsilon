//! Unit tests for `crate::state` (model normalization, compaction cut safety, drain budget safety).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use epsilon_core::{AgentControlHandle, CoreResult, ModelClient, WorkspaceFs};
use epsilon_gemini::GeminiAuth;
use epsilon_proto::{
    AssistantPart, EntryId, EntryKind, ModelConfig, RpcRequest, SessionEntry, SessionId, TokenUsage,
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
/// right before the drain loop, the drain loop MUST observe turn 1's already-recorded spend,
/// reject the follow-up fail-closed (`[D62]`), preserve turn 1's tokens in `project.json`,
/// and exit cleanly without spinning.
#[tokio::test]
async fn drain_loop_rejects_control_followup_and_preserves_turn1_budget_spend() {
    use async_trait::async_trait;
    use epsilon_core::{ModelEventStream, ModelRequest, ModelStreamEvent};
    use epsilon_proto::{ProjectRecord, RpcId, RpcOutcome};
    use futures::stream;
    use tempfile::TempDir;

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
        control_slot: StdMutex<Option<AgentControlHandle>>,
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
                && let Some(ctrl) = self
                    .control_slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
            {
                ctrl.enqueue_follow_up("late control follow-up");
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
    let fs = Arc::new(InjectControlOnProjectWriteFs {
        inner: crate::os_seams::OsWorkspaceFs::new(),
        armed: AtomicBool::new(false),
        injected: AtomicBool::new(false),
        control_slot: StdMutex::new(None),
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

    let record = state.ensure_session_loaded(&coord_sid).await.unwrap();
    *fs.control_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(record.control());
    fs.armed.store(true, Ordering::SeqCst);

    // Run turn 1: spends 100/100, writes project.json -> hook enqueues control follow-up ->
    // inner drain loop rejects follow-up fail-closed and exits cleanly.
    let prompt_resp = state
        .handle_request(RpcRequest::new(
            RpcId::from(3u64),
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Turn 1", "wait": true }),
        ))
        .await;
    match prompt_resp.outcome {
        RpcOutcome::Err(err) => {
            assert_eq!(err.code, error_codes::INVALID_STATE);
            assert!(
                err.message.contains("total token budget exceeded"),
                "unexpected err: {}",
                err.message
            );
        }
        RpcOutcome::Ok(val) => panic!("expected drain-loop budget failure, got: {val}"),
    }

    assert!(fs.injected.load(Ordering::SeqCst));
    assert_eq!(
        model.calls.load(Ordering::SeqCst),
        1,
        "control follow-up must not invoke ModelClient after turn 1 exhausted budget"
    );

    // Driver MUST have exited cleanly (not spinning on the budget-blocked control queue).
    let dispatch = record.dispatch.lock().unwrap_or_else(|p| p.into_inner());
    assert!(!dispatch.running);
    assert_eq!(dispatch.active_drivers, 0);
    drop(dispatch);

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
        },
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
    };
    let c1 = SessionEntry {
        id: EntryId::from("ent-c1"),
        parent_id: Some(a1.id.clone()),
        ts_ms: 12,
        kind: EntryKind::Compaction {
            summary: "compacted".to_owned(),
            replaces_through_id: u1.id.clone(),
        },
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
