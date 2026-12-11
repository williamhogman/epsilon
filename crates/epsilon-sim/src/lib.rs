//! Deterministic simulation and replay harness implementing every `epsilon-core` seam (`PR-01`).

pub mod clock;
pub mod fs;
pub mod mcp;
pub mod model;
pub mod process;
pub mod workspace;

pub use clock::{SeededRng, VirtualClock};
pub use fs::FakeFs;
pub use mcp::FakeMcpClient;
pub use model::FakeModelClient;
pub use process::{FakeProcessRunner, ScriptedBashOutcome};
pub use workspace::FakeWorkspaceBackend;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_core::{
        BashOutputEvent, BashRunRequest, BashRunResult, Clock, CoreError, DirtyStatus, McpClient,
        ModelClient, ModelRequest, ModelStreamEvent, ProcessRunner, RngSource, SessionTree,
        ToolRegistry, WorkspaceBackend, WorkspaceFs,
    };
    use epsilon_proto::{
        CoreTool, EntryId, EntryKind, McpCallResult, McpServerHealth, McpServerInfo, McpToolInfo,
        McpTransportKind, ModelConfig, PromptMode, SessionEntry, SessionId, SessionMeta,
        StreamChannel, TokenUsage, ToolCall, ToolResult, WorkspaceMode,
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
            }),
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
            },
        })
        .expect("append user message");

        clock.advance(500);
        let call_id = rng.next_id("call");
        let call = ToolCall {
            id: call_id.clone(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test" }),
        };
        let turn_id = EntryId::from(rng.next_id("ent"));
        tree.append(SessionEntry {
            id: turn_id.clone(),
            parent_id: Some(user_id),
            ts_ms: clock.now_ms(),
            kind: EntryKind::AssistantTurn {
                text: "Running tests now.".to_owned(),
                thoughts: vec!["Check test suite first.".to_owned()],
                thought_signatures: vec!["sig_opaque_001".to_owned()],
                tool_calls: vec![call],
                usage: Some(TokenUsage {
                    prompt_tokens: 120,
                    cached_tokens: 40,
                    thought_tokens: 30,
                    output_tokens: 15,
                    total_tokens: 205,
                }),
            },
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
            },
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

        // Missing or empty arguments fail closed.
        assert!(matches!(
            ToolRegistry::validate_tool_call("bash", &json!({ "command": "   " })),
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
            Ok(ModelStreamEvent::ThoughtDelta("thinking".to_owned())),
            Ok(ModelStreamEvent::ThoughtSignature("sig-1".to_owned())),
            Ok(ModelStreamEvent::TextDelta("done".to_owned())),
            Ok(ModelStreamEvent::Done),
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

        // FakeWorkspaceBackend + PR-09 dirty guard
        let ws = FakeWorkspaceBackend::new();
        let handle = ws
            .create("/repo", "worker-1", WorkspaceMode::Worktree)
            .await
            .unwrap();
        ws.set_dirty(
            "worker-1",
            DirtyStatus {
                is_dirty: true,
                uncommitted_files: vec!["src/main.rs".to_owned()],
                unmerged_commits: 0,
            },
        )
        .unwrap();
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
}
