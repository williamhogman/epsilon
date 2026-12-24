//! Deterministic simulation and replay harness implementing every `epsilon-core` seam (`PR-01`).

pub mod bus;
pub mod canary;
pub mod clock;
pub mod compute;
pub mod fs;
pub mod liveness;
pub mod mcp;
pub mod model;
pub mod process;
pub mod workspace;

pub use bus::{
    FakeBusNetwork, FakeBusStats, FakeBusTransport, FakeEd25519Signer, FakeEd25519Verifier,
    FakeEnvelopeCipher, FaultProfile,
};
pub use canary::{
    CanaryCase, CanaryCaseReport, CanaryDomain, CanaryMutation, CanaryResult, CanarySuite,
    CanarySuiteReport, CanaryVerifierFn,
};
pub use clock::{SeededRng, SleepGapEvent, VirtualClock};
pub use compute::{FakeComputeProvider, FakeSandboxProvider};
pub use fs::FakeFs;
pub use liveness::{
    FakeProcessInspector, FakeProcessTelemetrySampler, FakeWorktreeLivenessInspector,
    RecordedSignalCall, SampleCallRecord,
};
pub use mcp::FakeMcpClient;
pub use model::FakeModelClient;
pub use process::{FakeProcessRunner, ForegroundKillEvent, ScriptedBashOutcome};
pub use workspace::FakeWorkspaceBackend;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_core::{
        BashOutputEvent, BashRunRequest, BashRunResult, Clock, CoreError, DirtyStatus, McpClient,
        ModelClient, ModelPart, ModelRequest, ModelStreamEvent, ProcessRunner, RngSource,
        SessionTree, ToolRegistry, WorkspaceBackend, WorkspaceFs,
    };
    use epsilon_proto::{
        AssistantPart, CoreTool, EntryId, EntryKind, McpCallResult, McpServerHealth, McpServerInfo,
        McpToolInfo, McpTransportKind, ModelConfig, PromptMode, SessionEntry, SessionId,
        SessionMeta, StreamChannel, TokenUsage, ToolCall, ToolResult, WorkspaceMode,
    };
    use futures::StreamExt;
    use serde_json::json;

    use super::*;

    fn build_deterministic_session(seed: u64) -> (SessionTree, String) {
        let clock = VirtualClock::new(1_700_000_000_000);
        let rng = SeededRng::new(seed);
        let mut tree = SessionTree::new();

        let session_id = SessionId::from(rng.next_id("sess"));
        let root_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: root_id.clone(),
            parent_id: None,
            ts_ms: clock.now_ms(),
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: session_id.clone(),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: Some("deterministic-run".to_owned()),
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: clock.now_ms(),
                head_id: Some(root_id.clone()),
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        })
        .expect("append root meta");

        clock.advance(250);
        let user_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: user_id.clone(),
            parent_id: Some(root_id),
            ts_ms: clock.now_ms(),
            kind: EntryKind::UserMessage {
                text: "Run cargo test".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .expect("append user message");

        clock.advance(500);
        let call_id = rng.next_id("call");
        let call = ToolCall {
            id: call_id.clone(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test" }),
            thought_signature: Some("sig_opaque_call_001".to_owned()),
        };
        let turn_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: turn_id.clone(),
            parent_id: Some(user_id),
            ts_ms: clock.now_ms(),
            kind: EntryKind::AssistantTurn {
                parts: vec![
                    AssistantPart::Thought {
                        text: "Check test suite first.".to_owned(),
                        thought_signature: Some("sig_opaque_001".to_owned()),
                    },
                    AssistantPart::Text {
                        text: "Running tests now.".to_owned(),
                        thought_signature: None,
                    },
                    AssistantPart::ToolCall(call),
                ],
                usage: Some(TokenUsage {
                    prompt_tokens: 120,
                    cached_tokens: 40,
                    thought_tokens: 30,
                    output_tokens: 15,
                    total_tokens: 205,
                }),
                finish_reason: Some("STOP".to_owned()),
            },
            idempotency_key: None,
        })
        .expect("append assistant turn");

        clock.advance(1_000);
        let tool_res_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: tool_res_id.clone(),
            parent_id: Some(turn_id),
            ts_ms: clock.now_ms(),
            kind: EntryKind::ToolResult(ToolResult {
                call_id,
                tool: CoreTool::Bash,
                output: "test result: ok.".to_owned(),
                is_error: false,
                skipped: false,
                exit_code: Some(0),
                spilled_log_path: None,
                task_id: None,
                image: None,
            }),
            idempotency_key: None,
        })
        .expect("append tool result");

        clock.advance(200);
        let compact_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: compact_id.clone(),
            parent_id: Some(tool_res_id.clone()),
            ts_ms: clock.now_ms(),
            kind: EntryKind::Compaction {
                summary: "Tests passed on branch.".to_owned(),
                replaces_through_id: tool_res_id,
            },
            idempotency_key: None,
        })
        .expect("append compaction");

        clock.advance(100);
        let followup_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: followup_id,
            parent_id: Some(compact_id),
            ts_ms: clock.now_ms(),
            kind: EntryKind::UserMessage {
                text: "Summarize results.".to_owned(),
                mode: PromptMode::FollowUp,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .expect("append follow-up");

        let jsonl = tree.to_jsonl().expect("serialize tree to jsonl");
        (tree, jsonl)
    }

    #[test]
    fn pr01_double_run_deterministic_session_tree_and_ids() {
        let (tree_a, jsonl_a) = build_deterministic_session(42);
        let (tree_b, jsonl_b) = build_deterministic_session(42);

        assert_eq!(
            jsonl_a, jsonl_b,
            "PR-01: identical seed must yield byte-identical JSONL"
        );
        assert_eq!(
            tree_a, tree_b,
            "PR-01: identical seed must yield identical SessionTree"
        );

        // Reload from JSONL and verify lossless round-trip + compaction projection.
        let reloaded = SessionTree::from_jsonl(&jsonl_a).expect("reload JSONL");
        assert_eq!(reloaded, tree_a);

        let full_branch = reloaded.active_branch().expect("active branch");
        assert_eq!(full_branch.len(), 6);

        let projected = reloaded.project_context().expect("projected context");
        assert_eq!(
            projected.len(),
            2,
            "context projection must start at the latest Compaction node"
        );
        assert!(matches!(projected[0].kind, EntryKind::Compaction { .. }));
        assert!(matches!(projected[1].kind, EntryKind::UserMessage { .. }));

        // Different seed produces distinct IDs.
        let (_tree_c, jsonl_c) = build_deterministic_session(99);
        assert_ne!(jsonl_a, jsonl_c);
    }

    #[test]
    fn pr03_strict_two_tool_contract_and_fail_closed_validation() {
        assert_eq!(
            ToolRegistry::core_tools(),
            [CoreTool::Bash, CoreTool::ViewImage]
        );

        let defs = ToolRegistry::tool_definitions();
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["bash", "view_image"]);

        assert_eq!(
            ToolRegistry::validate_tool_name("bash").unwrap(),
            CoreTool::Bash
        );
        assert_eq!(
            ToolRegistry::validate_tool_name("view_image").unwrap(),
            CoreTool::ViewImage
        );

        for forbidden in [
            "read",
            "write",
            "edit",
            "grep",
            "glob",
            "swarm_post",
            "mcp_call",
            "",
        ] {
            let err = ToolRegistry::validate_tool_name(forbidden).unwrap_err();
            assert!(
                matches!(err, CoreError::UnknownTool(ref name) if name == forbidden),
                "expected UnknownTool for '{forbidden}', got {err:?}"
            );
        }

        // Valid arguments pass.
        assert_eq!(
            ToolRegistry::validate_tool_call("bash", &json!({ "command": "ls -la" })).unwrap(),
            CoreTool::Bash
        );
        assert_eq!(
            ToolRegistry::validate_tool_call("view_image", &json!({ "path": "shot.png" })).unwrap(),
            CoreTool::ViewImage
        );

        // Missing, empty, or unknown arguments fail closed.
        assert!(matches!(
            ToolRegistry::validate_tool_call("bash", &json!({ "command": "   " })),
            Err(CoreError::InvalidToolArguments {
                tool: CoreTool::Bash,
                ..
            })
        ));
        assert!(matches!(
            ToolRegistry::validate_tool_call(
                "bash",
                &json!({ "command": "ls", "unexpected": true })
            ),
            Err(CoreError::InvalidToolArguments {
                tool: CoreTool::Bash,
                ..
            })
        ));
        assert!(matches!(
            ToolRegistry::validate_tool_call("view_image", &json!({})),
            Err(CoreError::InvalidToolArguments {
                tool: CoreTool::ViewImage,
                ..
            })
        ));
        assert!(matches!(
            ToolRegistry::validate_tool_call(
                "view_image",
                &json!({ "path": "shot.png", "extra": 1 })
            ),
            Err(CoreError::InvalidToolArguments {
                tool: CoreTool::ViewImage,
                ..
            })
        ));
    }

    #[test]
    fn pr08_corrupt_jsonl_fails_closed() {
        let err = SessionTree::from_jsonl("{not valid json\n").unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 1, .. }));
    }

    #[test]
    fn session_tree_branch_switch_preserves_history_and_projects_branch() {
        let (mut tree, _jsonl) = build_deterministic_session(7);
        let original_ids = tree.entry_ids().to_vec();
        let user_entry_id = original_ids[1].clone();
        let old_head = tree.head_id().cloned();

        let prev = tree
            .switch_branch(&user_entry_id)
            .expect("switch to user entry");
        assert_eq!(prev, old_head);

        let alt_id = EntryId::from("ent-alt-branch");
        tree.append(SessionEntry {
            id: alt_id.clone(),
            parent_id: Some(user_entry_id),
            ts_ms: 1_700_000_005_000,
            kind: EntryKind::BranchSummary {
                summary: "Trying alternate approach.".to_owned(),
                abandoned_head_id: old_head.unwrap(),
            },
            idempotency_key: None,
        })
        .expect("append branch summary");

        let branch = tree.active_branch().expect("active branch on fork");
        assert_eq!(branch.len(), 3);
        assert_eq!(branch[2].id, alt_id);
        // No compaction exists on the forked branch, so projection returns all 3 entries.
        let projected = tree.project_context().expect("project forked branch");
        assert_eq!(projected.len(), 3);
    }

    #[tokio::test]
    async fn fake_seams_round_trip() {
        // FakeFs
        let fs = FakeFs::new();
        fs.create_dir_all("/work/sessions").await.unwrap();
        fs.append_line("/work/sessions/s1.jsonl", "{\"a\":1}")
            .await
            .unwrap();
        assert!(fs.exists("/work/sessions/s1.jsonl").await.unwrap());
        assert_eq!(
            fs.read_to_string("/work/sessions/s1.jsonl").await.unwrap(),
            "{\"a\":1}\n"
        );
        assert_eq!(
            fs.list_dir("/work/sessions").await.unwrap(),
            vec!["s1.jsonl"]
        );

        // FakeProcessRunner
        let proc = FakeProcessRunner::new();
        proc.push_outcome(ScriptedBashOutcome {
            chunks: vec![BashOutputEvent {
                channel: StreamChannel::Stdout,
                chunk: "ok\n".to_owned(),
            }],
            result: BashRunResult {
                exit_code: Some(0),
                tail_output: "ok\n".to_owned(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: false,
                direnv_notice: None,
            },
        });
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        let res = proc
            .run_bash(
                BashRunRequest {
                    session_id: SessionId::from("s1"),
                    call_id: "c1".to_owned(),
                    command: "echo ok".to_owned(),
                    cwd: "/work".to_owned(),
                    env: BTreeMap::new(),
                    wait_ms: None,
                    background: false,
                    direnv_mode: None,
                    stdin_open: None,
                },
                Some(tx),
            )
            .await
            .unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(rx.next().await.unwrap().chunk, "ok\n");

        // FakeModelClient
        let model = FakeModelClient::new();
        model.push_turn(vec![
            Ok(ModelStreamEvent::ThoughtDelta {
                text: "thinking".to_owned(),
                thought_signature: Some("sig-1".to_owned()),
            }),
            Ok(ModelStreamEvent::TextDelta {
                text: "done".to_owned(),
                thought_signature: Some("sig-2".to_owned()),
            }),
            Ok(ModelStreamEvent::ToolCall(ToolCall {
                id: "call-1".to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({ "command": "echo hi" }),
                thought_signature: Some("sig-call-1".to_owned()),
            })),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 5,
                    output_tokens: 4,
                    total_tokens: 19,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]);
        let stream = model
            .stream_turn(ModelRequest {
                model: ModelConfig::new("gemini-2.5-pro"),
                system_instruction: None,
                contents: Vec::new(),
                tools: ToolRegistry::tool_definitions(),
            })
            .await
            .unwrap();
        let events: Vec<_> = stream.collect::<Vec<_>>().await;
        assert_eq!(events.len(), 4);

        // FakeWorkspaceBackend + PR-09 dirty guard (including unmerged commits)
        let ws = FakeWorkspaceBackend::new();
        let handle = ws
            .create("/repo", "worker-1", WorkspaceMode::Worktree)
            .await
            .unwrap();
        ws.set_dirty(
            "worker-1",
            DirtyStatus {
                is_dirty: false,
                uncommitted_files: Vec::new(),
                unmerged_commits: 2,
            },
        )
        .unwrap();
        assert!(ws.is_dirty(&handle).await.unwrap().has_uncommitted_work());
        assert!(matches!(
            ws.remove(&handle, false).await,
            Err(CoreError::DirtyWorkspace { .. })
        ));
        ws.remove(&handle, true).await.unwrap();

        // FakeMcpClient
        let mcp = FakeMcpClient::new();
        mcp.register_server(
            McpServerInfo {
                name: "docs".to_owned(),
                description: "Docs lookup".to_owned(),
                transport: McpTransportKind::Stdio,
                health: McpServerHealth::Healthy,
            },
            vec![McpToolInfo {
                server: "docs".to_owned(),
                name: "search".to_owned(),
                description: "Search docs".to_owned(),
                input_schema: json!({ "type": "object" }),
            }],
        );
        mcp.set_call_result(
            "docs",
            "search",
            Ok(McpCallResult {
                server: "docs".to_owned(),
                tool: "search".to_owned(),
                content: json!({ "hits": 1 }),
                is_error: false,
            }),
        );
        assert_eq!(mcp.list_servers().await.unwrap().len(), 1);
        let call_res = mcp.call_tool("docs", "search", json!({})).await.unwrap();
        assert!(!call_res.is_error);
    }

    #[test]
    fn pr07_interleaved_assistant_parts_and_per_part_thought_signatures_round_trip() {
        let mut tree = SessionTree::new();
        let root_id = EntryId::from("e0");
        tree.append(SessionEntry {
            id: root_id.clone(),
            parent_id: None,
            ts_ms: 1_000,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-pr07"),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: 1_000,
                head_id: Some(root_id.clone()),
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        })
        .expect("append root");

        let call_1 = ToolCall {
            id: "call-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "git status" }),
            thought_signature: Some("sig-call-1-opaque==".to_owned()),
        };
        let call_2 = ToolCall {
            id: "call-2".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "ui.png" }),
            thought_signature: Some("sig-call-2-opaque==".to_owned()),
        };
        let expected_parts = vec![
            AssistantPart::Thought {
                text: "Inspect workspace and UI screenshot in parallel.".to_owned(),
                thought_signature: Some("sig-thought-1==".to_owned()),
            },
            AssistantPart::Text {
                text: "Checking status and screenshot now.".to_owned(),
                thought_signature: Some("sig-text-1==".to_owned()),
            },
            AssistantPart::ToolCall(call_1.clone()),
            AssistantPart::ToolCall(call_2.clone()),
            AssistantPart::Thought {
                text: "Ready to wait for tool responses.".to_owned(),
                thought_signature: None,
            },
            AssistantPart::Text {
                text: "Invoked both tools.".to_owned(),
                thought_signature: Some("sig-text-final==".to_owned()),
            },
        ];

        let turn_id = EntryId::from("e1");
        tree.append(SessionEntry {
            id: turn_id.clone(),
            parent_id: Some(root_id),
            ts_ms: 2_000,
            kind: EntryKind::AssistantTurn {
                parts: expected_parts.clone(),
                usage: Some(TokenUsage {
                    prompt_tokens: 50,
                    cached_tokens: 10,
                    thought_tokens: 25,
                    output_tokens: 18,
                    total_tokens: 103,
                }),
                finish_reason: Some("STOP".to_owned()),
            },
            idempotency_key: None,
        })
        .expect("append assistant turn");

        let jsonl = tree.to_jsonl().expect("serialize");
        let reloaded = SessionTree::from_jsonl(&jsonl).expect("reload");
        assert_eq!(reloaded, tree);
        assert_eq!(reloaded.to_jsonl().expect("re-serialize"), jsonl);

        let entry = reloaded.get(&turn_id).expect("assistant turn exists");
        let EntryKind::AssistantTurn {
            parts,
            usage,
            finish_reason,
        } = &entry.kind
        else {
            panic!("expected AssistantTurn");
        };
        assert_eq!(parts, &expected_parts);
        assert_eq!(finish_reason.as_deref(), Some("STOP"));
        assert_eq!(usage.as_ref().unwrap().total_tokens, 103);

        // Verify exact ordered ModelPart projection preserves every part and thought_signature verbatim.
        let projected: Vec<ModelPart> = parts.iter().map(ModelPart::from).collect();
        assert_eq!(
            projected,
            vec![
                ModelPart::Thought {
                    text: "Inspect workspace and UI screenshot in parallel.".to_owned(),
                    thought_signature: Some("sig-thought-1==".to_owned()),
                },
                ModelPart::Text {
                    text: "Checking status and screenshot now.".to_owned(),
                    thought_signature: Some("sig-text-1==".to_owned()),
                },
                ModelPart::FunctionCall(call_1),
                ModelPart::FunctionCall(call_2),
                ModelPart::Thought {
                    text: "Ready to wait for tool responses.".to_owned(),
                    thought_signature: None,
                },
                ModelPart::Text {
                    text: "Invoked both tools.".to_owned(),
                    thought_signature: Some("sig-text-final==".to_owned()),
                },
            ]
        );
    }

    fn make_user_entry(id: &str, parent_id: &str, ts_ms: u64, text: &str) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: Some(EntryId::from(parent_id)),
            ts_ms,
            kind: EntryKind::UserMessage {
                text: text.to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        }
    }

    fn make_root_entry(id: &str) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: None,
            ts_ms: 100,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-tree-test"),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: 100,
                head_id: Some(EntryId::from(id)),
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        }
    }

    #[test]
    fn pr02_compaction_projection_retains_unreplaced_entries_strictly_after_boundary() {
        let mut tree = SessionTree::new();
        tree.append(make_root_entry("e0")).unwrap();
        tree.append(make_user_entry("e1", "e0", 200, "turn 1"))
            .unwrap();
        tree.append(make_user_entry("e2", "e1", 300, "turn 2"))
            .unwrap();
        tree.append(make_user_entry("e3", "e2", 400, "turn 3 (kept)"))
            .unwrap();
        tree.append(make_user_entry("e4", "e3", 500, "turn 4 (kept)"))
            .unwrap();
        // Compaction e5 hangs off e4, but only replaces through e2.
        tree.append(SessionEntry {
            id: EntryId::from("e5"),
            parent_id: Some(EntryId::from("e4")),
            ts_ms: 600,
            kind: EntryKind::Compaction {
                summary: "Summary of e0..=e2".to_owned(),
                replaces_through_id: EntryId::from("e2"),
            },
            idempotency_key: None,
        })
        .unwrap();
        tree.append(make_user_entry("e6", "e5", 700, "turn 6 (after)"))
            .unwrap();

        let projected_ids: Vec<&str> = tree
            .project_context()
            .expect("project context")
            .into_iter()
            .map(|entry| entry.id.as_str())
            .collect();
        assert_eq!(projected_ids, vec!["e5", "e3", "e4", "e6"]);

        // Survives JSONL round-trip identically.
        let reloaded = SessionTree::from_jsonl(&tree.to_jsonl().unwrap()).unwrap();
        let reloaded_ids: Vec<&str> = reloaded
            .project_context()
            .expect("reloaded project context")
            .into_iter()
            .map(|entry| entry.id.as_str())
            .collect();
        assert_eq!(reloaded_ids, vec!["e5", "e3", "e4", "e6"]);
    }

    #[test]
    fn pr08_invalid_entry_id_compaction_and_branch_summary_fail_closed_in_from_jsonl() {
        // 1. Empty entry ID fails closed.
        let empty_id_line = serde_json::to_string(&make_root_entry("   ")).unwrap();
        let err = SessionTree::from_jsonl(&format!("{empty_id_line}\n")).unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 1, .. }));

        // Build valid base tree with two sibling branches:
        // e0 -> e1 -> e2 (branch A)
        //          -> s1 (branch B)
        let mut base = SessionTree::new();
        base.append(make_root_entry("e0")).unwrap();
        base.append(make_user_entry("e1", "e0", 200, "shared"))
            .unwrap();
        base.append(make_user_entry("e2", "e1", 300, "branch A"))
            .unwrap();
        base.switch_branch(&EntryId::from("e1")).unwrap();
        base.append(make_user_entry("s1", "e1", 350, "branch B"))
            .unwrap();
        let base_jsonl = base.to_jsonl().unwrap();

        // 2. Nonexistent replaces_through_id fails closed at line 5.
        let bad_missing_compaction = serde_json::to_string(&SessionEntry {
            id: EntryId::from("c-missing"),
            parent_id: Some(EntryId::from("e2")),
            ts_ms: 400,
            kind: EntryKind::Compaction {
                summary: "bad".to_owned(),
                replaces_through_id: EntryId::from("does-not-exist"),
            },
            idempotency_key: None,
        })
        .unwrap();
        let err = SessionTree::from_jsonl(&format!("{base_jsonl}{bad_missing_compaction}\n"))
            .unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 5, .. }));

        // 3. Sibling-branch replaces_through_id (s1 is NOT an ancestor of e2!) fails closed at line 5.
        let bad_sibling_compaction = serde_json::to_string(&SessionEntry {
            id: EntryId::from("c-sibling"),
            parent_id: Some(EntryId::from("e2")),
            ts_ms: 400,
            kind: EntryKind::Compaction {
                summary: "bad sibling pointer".to_owned(),
                replaces_through_id: EntryId::from("s1"),
            },
            idempotency_key: None,
        })
        .unwrap();
        let err = SessionTree::from_jsonl(&format!("{base_jsonl}{bad_sibling_compaction}\n"))
            .unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 5, .. }));

        // 4. Nonexistent BranchSummary::abandoned_head_id fails closed at line 5.
        let bad_branch_summary = serde_json::to_string(&SessionEntry {
            id: EntryId::from("bs-missing"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 400,
            kind: EntryKind::BranchSummary {
                summary: "bad abandoned head".to_owned(),
                abandoned_head_id: EntryId::from("ghost-head"),
            },
            idempotency_key: None,
        })
        .unwrap();
        let err =
            SessionTree::from_jsonl(&format!("{base_jsonl}{bad_branch_summary}\n")).unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 5, .. }));
    }

    #[tokio::test]
    async fn adr0021_fault_injection_helpers_are_deterministic_and_fail_closed() {
        use std::sync::Arc;

        use epsilon_core::BusTransport;
        use epsilon_proto::{PeerId, TransportLayer};

        // (1) VirtualClock sleep-gap monotonic jump recording.
        let clock = Arc::new(VirtualClock::new(10_000));
        let after = clock.simulate_sleep_gap(120_000);
        assert_eq!(after, 130_000);
        assert_eq!(clock.now_ms(), 130_000);
        assert_eq!(
            clock.sleep_gaps(),
            vec![SleepGapEvent {
                from_ms: 10_000,
                to_ms: 130_000,
                gap_ms: 120_000,
            }]
        );

        // (2) FakeProcessRunner killpg event recording with VirtualClock timestamp.
        let runner = FakeProcessRunner::with_clock(clock.clone());
        let sid = SessionId::from("sess-killpg");
        assert!(runner.cancel_foreground(&sid).await.unwrap());
        clock.advance(500);
        assert!(
            runner
                .cancel_foreground_with_reason(&sid, "pre_expiry_margin")
                .unwrap()
        );
        let events = runner.killpg_events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[0].timestamp_ms, Some(130_000));
        assert_eq!(events[0].reason, None);
        assert_eq!(events[1].seq, 2);
        assert_eq!(events[1].timestamp_ms, Some(130_500));
        assert_eq!(events[1].reason.as_deref(), Some("pre_expiry_margin"));

        // (3) FakeFs torn trailing line, interior corruption, and atomic rename crash fault.
        let fs = FakeFs::new();
        fs.write_bytes("/log.jsonl", b"line0\nline1\nline2\n")
            .await
            .unwrap();
        fs.inject_torn_trailing_line("/log.jsonl", "{\"partial\":");
        let raw = fs.raw_bytes("/log.jsonl").unwrap();
        assert!(raw.ends_with(b"{\"partial\":"));
        fs.corrupt_interior_line("/log.jsonl", 1, "CORRUPT")
            .unwrap();
        let corrupted = fs.read_to_string("/log.jsonl").await.unwrap();
        assert!(corrupted.starts_with("line0\nCORRUPT\nline2\n"));

        fs.write_atomic_with_fault("/m.tmp", "/m.json", b"v1")
            .unwrap();
        assert_eq!(fs.durable_sync_count(), 1);
        fs.fail_next_atomic_rename("power loss");
        assert!(
            fs.write_atomic_with_fault("/m.tmp", "/m.json", b"v2")
                .is_err()
        );
        assert_eq!(fs.raw_bytes("/m.json").as_deref(), Some(b"v1".as_slice()));
        assert_eq!(fs.durable_sync_count(), 1);

        // (4) FakeBusNetwork isolate/rejoin, group partition/heal, forced drops & duplicates.
        let rng = Arc::new(SeededRng::new(0x51A0));
        let net = FakeBusNetwork::new(clock.clone(), rng);
        let p1 = PeerId::parse("peer-1").unwrap();
        let p2 = PeerId::parse("peer-2").unwrap();
        let p3 = PeerId::parse("peer-3").unwrap();
        let t1 = net
            .register_peer(p1.clone(), TransportLayer::IrohQuic)
            .unwrap();
        let t2 = net
            .register_peer(p2.clone(), TransportLayer::IrohQuic)
            .unwrap();
        let _t3 = net
            .register_peer(p3.clone(), TransportLayer::IrohQuic)
            .unwrap();

        net.partition_group(std::slice::from_ref(&p1), &[p2.clone(), p3.clone()]);
        assert!(net.is_partitioned(&p1, &p2));
        assert!(net.is_partitioned(&p1, &p3));
        assert!(!net.is_partitioned(&p2, &p3));
        net.heal_group(std::slice::from_ref(&p1), &[p2.clone(), p3.clone()]);
        assert!(!net.is_partitioned(&p1, &p2));

        net.isolate_peer(&p1);
        assert!(net.is_partitioned(&p1, &p2));
        net.rejoin_peer(&p1);
        assert!(!net.is_partitioned(&p1, &p2));

        net.drop_next_frames(&p2, 1);
        net.duplicate_next_frames(&p2, 1);
        t1.send_frame(&p2, "epsilon/test/1", b"dropped".to_vec())
            .await
            .unwrap();
        assert_eq!(net.stats().dropped_frames, 1);
        assert!(t2.recv_frame().await.unwrap().is_none());

        t1.send_frame(&p2, "epsilon/test/1", b"duplicated".to_vec())
            .await
            .unwrap();
        net.shuffle_all_inboxes();
        assert_eq!(net.stats().duplicated_frames, 1);
        assert!(t2.recv_frame().await.unwrap().is_some());
        assert!(t2.recv_frame().await.unwrap().is_some());
        assert!(t2.recv_frame().await.unwrap().is_none());
    }
}
