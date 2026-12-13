//! Pure Rust UI state machine and XSS-safe HTML renderer for the `epsilon` WebUI (`[D55]`).
//!
//! Compiles cleanly to both native Rust (for deterministic unit/simulation tests)
//! and `wasm32-unknown-unknown` (with zero JS framework or `wasm-bindgen-cli`
//! dependencies). Reuses `epsilon-proto` wire types directly with zero schema
//! duplication and abstracts transport framing behind [`WebTransport`] /
//! [`EnvelopeCodec`] so both local WebSocket bridges (`[D55]`) and future
//! zero-knowledge E2E encrypted rendezvous channels (`[D49]`, `[D52]`) share
//! one client implementation.

pub mod html;
pub mod state;
pub mod transport;
pub mod wasm_abi;

pub use html::{escape_html, render_app_html};
pub use state::{
    AssistantTurnView, BashBlockView, DEFAULT_MODEL_NAME, ImageMarkerView, SwarmTreeRow,
    ThoughtBlockState, TreeNodeRow, WebSessionSummary, WebSwarmSummary, WebTranscriptItem,
    WebUiState, extract_mentions, model_badges, thinking_level_label,
};
pub use transport::{
    ConnectionStatus, EnvelopeCodec, PlaintextJsonCodec, QueueTransport, ThemeMode, TransportError,
    TransportKind, UiEvent, WebAction, WebTransport, WebView,
};
pub use wasm_abi::{ABI_ERR_JSON, ABI_ERR_UNINITIALIZED, ABI_ERR_UTF8, ABI_OK, WasmHostBridge};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        AssistantPart, BoardMessage, CoreTool, DaemonEvent, EntryId, EntryKind, EventEnvelope,
        EventScope, MemberState, ModelConfig, ProjectSlug, PromptMode, RpcError, RpcRequest,
        RpcResponse, ServerFrame, SessionEntry, SessionId, SessionMeta, SessionState,
        StreamChannel, SwarmId, SwarmMember, SwarmRoster, ThinkingLevel, TokenUsage, ToolCall,
        ToolResult, WorkspaceMode,
    };
    use serde_json::json;

    use super::*;

    fn sample_meta(session_id: &str, head: Option<&str>) -> SessionMeta {
        SessionMeta {
            session_id: SessionId::from(session_id),
            project_key: "proj-test".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            title: Some("Test Session".to_owned()),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1_000,
            head_id: head.map(EntryId::from),
            swarm_id: None,
            agent_name: None,
        }
    }

    fn event_frame(seq: u64, scope: EventScope, event: DaemonEvent) -> ServerFrame {
        ServerFrame::event(EventEnvelope { seq, scope, event })
    }

    #[test]
    fn xss_escape_html_neutralizes_all_special_characters() {
        let raw = r#"<script>alert("xss" & 'evil')</script>"#;
        let escaped = escape_html(raw);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;evil&#39;)&lt;/script&gt;"
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
    }

    #[test]
    fn render_html_escapes_untrusted_transcript_bash_error_and_board_inputs() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-<img src=x onerror=alert(1)>");
        state.hydrate_session(
            sample_meta(sid.as_str(), None),
            SessionState::Idle,
            vec![],
            0,
        );
        let scope = EventScope::Session(sid.clone());

        state.apply_server_frame(event_frame(
            1,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "<script>steal()</script>".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-\"1\"".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "echo '<b>hi</b>'" }),
                    thought_signature: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            3,
            scope.clone(),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-\"1\"".to_owned(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: "<svg onload=alert(1)>".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            4,
            scope,
            DaemonEvent::TurnError {
                session_id: sid,
                message: "<iframe src=evil>".to_owned(),
            },
        ));

        let html = state.render_app_html();
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<svg "));
        assert!(!html.contains("<iframe "));
        assert!(!html.contains("<img "));
        assert!(html.contains("&lt;script&gt;steal()&lt;/script&gt;"));
        assert!(html.contains("&lt;svg onload=alert(1)&gt;"));
        assert!(html.contains("&lt;iframe src=evil&gt;"));
    }

    #[test]
    fn streaming_thought_text_bash_and_token_usage_accumulate_cleanly() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-stream");
        state.hydrate_session(
            sample_meta("sess-stream", None),
            SessionState::Idle,
            vec![],
            0,
        );
        let scope = EventScope::Session(sid.clone());

        state.apply_server_frame(event_frame(
            1,
            scope.clone(),
            DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: None,
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: "Checking cargo tests...".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            3,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "Running ".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            4,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "nextest.".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            5,
            scope.clone(),
            DaemonEvent::TurnCompleted {
                session_id: sid.clone(),
                entry_id: EntryId::from("e-turn-1"),
                usage: Some(TokenUsage {
                    prompt_tokens: 100,
                    cached_tokens: 40,
                    thought_tokens: 25,
                    output_tokens: 15,
                    total_tokens: 180,
                }),
            },
        ));

        assert_eq!(state.session_state, SessionState::Idle);
        assert_eq!(state.total_usage.total_tokens, 180);
        assert_eq!(state.transcript.len(), 1);
        match &state.transcript[0] {
            WebTranscriptItem::AssistantTurn(turn) => {
                assert!(!turn.streaming);
                assert_eq!(turn.text, "Running nextest.");
                let thought = turn.thought.as_ref().expect("thought present");
                assert_eq!(thought.text, "Checking cargo tests...");
                assert!(thought.collapsed, "thought collapses on TurnCompleted");
            }
            other => panic!("unexpected transcript item: {other:?}"),
        }

        // Toggle thought open and verify it renders.
        let mut transport = QueueTransport::default();
        state.handle_ui_event(UiEvent::ToggleThought { turn_index: 0 }, &mut transport);
        let html = state.render_app_html();
        assert!(html.contains("Checking cargo tests..."));
        assert!(html.contains("180 total"));
    }

    #[test]
    fn collapsible_bash_block_streams_stdout_stderr_and_toggles() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-bash");
        state.hydrate_session(
            sample_meta("sess-bash", None),
            SessionState::Idle,
            vec![],
            0,
        );
        let scope = EventScope::Session(sid.clone());

        state.apply_server_frame(event_frame(
            1,
            scope.clone(),
            DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-42".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "cargo test" }),
                    thought_signature: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-42".to_owned(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: "ok line 1\n".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            3,
            scope.clone(),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-42".to_owned(),
                task_id: None,
                channel: StreamChannel::Stderr,
                chunk: "warn line 2\n".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            4,
            scope,
            DaemonEvent::ToolCompleted {
                session_id: sid,
                result: ToolResult {
                    call_id: "call-42".to_owned(),
                    tool: CoreTool::Bash,
                    output: "done".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: Some("/tmp/spill.log".to_owned()),
                    task_id: None,
                    image: None,
                },
            },
        ));

        // Successful bash block collapses by default after completion.
        let collapsed_html = state.render_app_html();
        assert!(collapsed_html.contains("$ cargo test"));
        assert!(collapsed_html.contains("exit 0"));
        assert!(!collapsed_html.contains("ok line 1"));

        // Expanding reveals stdout, stderr, and spilled log path.
        let mut transport = QueueTransport::default();
        state.handle_ui_event(
            UiEvent::ToggleBashBlock {
                call_id: "call-42".to_owned(),
            },
            &mut transport,
        );
        let expanded_html = state.render_app_html();
        assert!(expanded_html.contains("ok line 1"));
        assert!(expanded_html.contains("warn line 2"));
        assert!(expanded_html.contains("/tmp/spill.log"));
    }

    #[test]
    fn model_change_and_header_render_all_four_capability_badges() {
        let mut cfg = ModelConfig::new("gpt-6.3-astra");
        cfg.thinking_level = ThinkingLevel::Max;
        cfg.google_search = true;
        cfg.url_context = true;
        cfg.code_execution = true;
        cfg.persistent_mode = true;
        assert_eq!(
            model_badges(&cfg),
            vec!["[search]", "[url]", "[code]", "[persistent]"]
        );

        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-model");
        state.hydrate_session(
            sample_meta("sess-model", None),
            SessionState::Idle,
            vec![],
            0,
        );
        let entry = SessionEntry {
            id: EntryId::from("e-mc"),
            parent_id: None,
            ts_ms: 2_000,
            kind: EntryKind::ModelChange { model: cfg },
        };
        state.apply_server_frame(event_frame(
            1,
            EventScope::Session(sid.clone()),
            DaemonEvent::SessionEntryAppended {
                session_id: sid,
                entry,
            },
        ));

        let html = state.render_app_html();
        assert!(html.contains("gpt-6.3-astra"));
        assert!(html.contains("(max)"));
        assert!(html.contains("[search]"));
        assert!(html.contains("[url]"));
        assert!(html.contains("[code]"));
        assert!(html.contains("[persistent]"));
    }

    #[test]
    fn reconnect_replay_tracks_after_seq_deduplicates_and_shows_banner_pr05() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let sid = SessionId::from("sess-replay");
        let scope = EventScope::Session(sid.clone());
        state.hydrate_session(
            sample_meta("sess-replay", None),
            SessionState::Idle,
            vec![],
            10,
        );

        // Event seq 11 accepted, seq 10 and 11 duplicates ignored (PR-05).
        assert!(state.apply_server_frame(event_frame(
            11,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "hello ".to_owned(),
            },
        )));
        assert!(!state.apply_server_frame(event_frame(
            10,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "STALE".to_owned(),
            },
        )));
        assert!(!state.apply_server_frame(event_frame(
            11,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "DUP".to_owned(),
            },
        )));
        assert_eq!(state.after_seq(&scope), 11);

        // Connection drops -> Reconnecting banner rendered.
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Reconnecting { attempt: 2 },
            },
            &mut transport,
        );
        let banner_html = state.render_app_html();
        assert!(banner_html.contains("Reconnecting to daemon (attempt 2)"));

        // Reconnect succeeds -> emits events.subscribe with after_seq = 11!
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "events.subscribe");
        assert_eq!(reqs[0].params["after_seq"], json!(11));

        // Missed event seq 12 arrives and appends cleanly without duplicating seq 11.
        assert!(state.apply_server_frame(event_frame(
            12,
            scope,
            DaemonEvent::TurnTextDelta {
                session_id: sid,
                delta: "world".to_owned(),
            },
        )));
        match &state.transcript[0] {
            WebTranscriptItem::AssistantTurn(turn) => assert_eq!(turn.text, "hello world"),
            other => panic!("unexpected item: {other:?}"),
        }
    }

    #[test]
    fn tree_view_builds_deterministic_branches_and_emits_switch_branch_rpc() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let meta = sample_meta("sess-tree", Some("e3"));
        let entries = vec![
            SessionEntry {
                id: EntryId::from("e0"),
                parent_id: None,
                ts_ms: 1,
                kind: EntryKind::SessionMeta(meta.clone()),
            },
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "Root prompt".to_owned(),
                    mode: PromptMode::Normal,
                },
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 3,
                kind: EntryKind::UserMessage {
                    text: "Branch A".to_owned(),
                    mode: PromptMode::Normal,
                },
            },
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 4,
                kind: EntryKind::UserMessage {
                    text: "Branch B".to_owned(),
                    mode: PromptMode::Normal,
                },
            },
        ];
        state.hydrate_session(meta, SessionState::Idle, entries, 0);

        let rows = state.build_tree_rows();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].entry_id.as_str(), "e0");
        assert!(rows[0].is_active_branch);
        assert_eq!(rows[2].entry_id.as_str(), "e2");
        assert!(!rows[2].is_active_branch);
        assert_eq!(rows[3].entry_id.as_str(), "e3");
        assert!(rows[3].is_head);
        assert!(rows[3].is_active_branch);

        // Select and switch to Branch A (e2).
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Tree,
            },
            &mut transport,
        );
        let _ = transport.drain_outgoing_requests();
        state.handle_ui_event(
            UiEvent::SwitchBranch {
                target_id: "e2".to_owned(),
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "session.switch_branch");
        assert_eq!(reqs[0].params["session_id"], json!("sess-tree"));
        assert_eq!(reqs[0].params["target_id"], json!("e2"));

        // Daemon responds with new_head_id = e2 -> active transcript switches to Branch A!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({ "session_id": "sess-tree", "new_head_id": "e2" }),
        )));
        assert_eq!(state.head_id().map(EntryId::as_str), Some("e2"));
        let html = state.render_app_html();
        assert!(html.contains("Branch A"));
        assert!(html.contains("HEAD"));
    }

    #[test]
    fn swarm_hierarchy_uses_spawned_by_and_supports_mentions_and_worker_jump() {
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-coord"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/tmp/repo".to_owned(),
                branch: Some("main".to_owned()),
                spawned_by: None,
                last_board_seq: 0,
                parent: None,
                depth: 0,
            },
        );
        members.insert(
            "maker-a".to_owned(),
            SwarmMember {
                name: "maker-a".to_owned(),
                session_id: SessionId::from("sess-maker-a"),
                state: MemberState::Working,
                model: ModelConfig::new("gpt-6.3-astra"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/wt-a".to_owned(),
                branch: Some("epsilon/maker-a".to_owned()),
                spawned_by: Some("coordinator".to_owned()),
                last_board_seq: 0,
                parent: None,
                depth: 0,
            },
        );
        members.insert(
            "sub-checker".to_owned(),
            SwarmMember {
                name: "sub-checker".to_owned(),
                session_id: SessionId::from("sess-sub"),
                state: MemberState::Waiting,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/wt-sub".to_owned(),
                branch: Some("epsilon/sub".to_owned()),
                spawned_by: Some("maker-a".to_owned()),
                last_board_seq: 0,
                parent: None,
                depth: 0,
            },
        );

        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-1"),
            title: "Wave 2 Swarm".to_owned(),
            base_repo_path: "/tmp/repo".to_owned(),
            members,
            stall_timeout_ms: None,
            project: None,
            created_at_ms: 100,
        };

        let mut state = WebUiState::new();
        state.hydrate_swarm(
            roster,
            vec![BoardMessage {
                seq: 1,
                swarm_id: SwarmId::from("sw-1"),
                from: "coordinator".to_owned(),
                mentions: vec!["maker-a".to_owned()],
                body: "@maker-a start Wave 2b".to_owned(),
                ts_ms: 200,
            }],
            1,
        );
        state.active_view = WebView::Swarm;

        let rows = state.build_swarm_tree_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].name.as_str(), rows[0].depth), ("coordinator", 0));
        assert_eq!((rows[1].name.as_str(), rows[1].depth), ("maker-a", 1));
        assert_eq!((rows[2].name.as_str(), rows[2].depth), ("sub-checker", 2));

        let html = state.render_app_html();
        assert!(html.contains("Wave 2 Swarm"));
        assert!(html.contains("sub-checker"));
        assert!(html.contains("@maker-a"));

        // Post board message with @mentions extracts targets cleanly.
        let mut transport = QueueTransport::default();
        state.handle_ui_event(
            UiEvent::PostBoard {
                from: "owner".to_owned(),
                body: "@maker-a and @sub-checker please sync with @maker-a".to_owned(),
                urgent: false,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "board.post");
        assert_eq!(reqs[0].params["to"], json!(["maker-a", "sub-checker"]));

        // Jump to worker emits session.open + events.subscribe and switches to Transcript.
        state.handle_ui_event(
            UiEvent::JumpToWorker {
                name: "sub-checker".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Transcript);
        let jump_reqs = transport.drain_outgoing_requests();
        assert_eq!(jump_reqs.len(), 2);
        assert_eq!(jump_reqs[0].method, "session.open");
        assert_eq!(jump_reqs[0].params["session_id"], json!("sess-sub"));
        assert_eq!(jump_reqs[1].method, "events.subscribe");
    }

    #[test]
    fn swarm_tree_builder_handles_cyclic_spawned_by_without_infinite_loop() {
        let mut members = BTreeMap::new();
        for (name, parent) in [("a", "b"), ("b", "a")] {
            members.insert(
                name.to_owned(),
                SwarmMember {
                    name: name.to_owned(),
                    session_id: SessionId::from(format!("sess-{name}")),
                    state: MemberState::Working,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/tmp".to_owned(),
                    branch: None,
                    spawned_by: Some(parent.to_owned()),
                    last_board_seq: 0,
                    parent: None,
                    depth: 0,
                },
            );
        }
        let mut state = WebUiState::new();
        state.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("sw-cycle"),
                title: "Cycle Guard".to_owned(),
                base_repo_path: "/tmp".to_owned(),
                members,
                stall_timeout_ms: None,
                project: None,
                created_at_ms: 0,
            },
            vec![],
            0,
        );
        let rows = state.build_swarm_tree_rows();
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn extract_mentions_ignores_emails_and_deduplicates_deterministically() {
        assert_eq!(
            extract_mentions("ping @worker-1, ignore test@example.com, cc @worker_2 @worker-1!"),
            vec!["worker-1".to_owned(), "worker_2".to_owned()]
        );
    }

    #[test]
    fn board_events_deduplicate_by_seq_and_member_state_updates_live() {
        let mut members = BTreeMap::new();
        members.insert(
            "worker-1".to_owned(),
            SwarmMember {
                name: "worker-1".to_owned(),
                session_id: SessionId::from("s1"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/tmp".to_owned(),
                branch: None,
                spawned_by: None,
                last_board_seq: 0,
                parent: None,
                depth: 0,
            },
        );
        let mut state = WebUiState::new();
        state.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("sw-live"),
                title: "Live".to_owned(),
                base_repo_path: "/tmp".to_owned(),
                members,
                stall_timeout_ms: None,
                project: None,
                created_at_ms: 0,
            },
            vec![],
            0,
        );
        let scope = EventScope::Swarm(SwarmId::from("sw-live"));
        let msg = BoardMessage {
            seq: 5,
            swarm_id: SwarmId::from("sw-live"),
            from: "worker-1".to_owned(),
            mentions: vec![],
            body: "done".to_owned(),
            ts_ms: 10,
        };
        state.apply_server_frame(event_frame(
            1,
            scope.clone(),
            DaemonEvent::BoardPosted {
                message: msg.clone(),
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::BoardPosted { message: msg },
        ));
        assert_eq!(state.board_messages.len(), 1);

        state.apply_server_frame(event_frame(
            3,
            scope,
            DaemonEvent::MemberStateChanged {
                swarm_id: SwarmId::from("sw-live"),
                member: "worker-1".to_owned(),
                state: MemberState::Waiting,
            },
        ));
        assert_eq!(
            state.swarm_roster.as_ref().unwrap().members["worker-1"].state,
            MemberState::Waiting
        );
    }

    #[test]
    fn snapshot_catchup_hydrates_session_and_advances_cursor() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-snap");
        let meta = sample_meta("sess-snap", Some("e1"));
        let entry = SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 100,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Caught up cleanly!".to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        };
        state.apply_server_frame(event_frame(
            50,
            EventScope::Session(sid.clone()),
            DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Session(sid.clone()),
                latest_seq: 50,
                snapshot: json!({
                    "meta": meta,
                    "entries": [entry],
                    "state": "idle",
                    "latest_seq": 50,
                }),
            },
        ));
        assert_eq!(state.after_seq(&EventScope::Session(sid)), 50);
        assert!(state.render_app_html().contains("Caught up cleanly!"));
    }

    #[test]
    fn rpc_error_response_sets_status_banner() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            reqs[0].id.clone(),
            RpcError::new(RpcError::INTERNAL_ERROR, "daemon busy"),
        )));
        assert!(
            state
                .status_banner
                .as_deref()
                .unwrap_or("")
                .contains("daemon busy")
        );
    }

    #[test]
    fn submit_prompt_emits_exact_daemon_rpc_and_clears_composer() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.hydrate_session(sample_meta("sess-1", None), SessionState::Idle, vec![], 0);
        state.handle_ui_event(
            UiEvent::UpdateComposer {
                text: "check tests".to_owned(),
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "  check tests  ".to_owned(),
                mode: PromptMode::Steer,
            },
            &mut transport,
        );
        assert!(state.composer_text.is_empty());
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "session.prompt");
        assert_eq!(reqs[0].params["session_id"], json!("sess-1"));
        assert_eq!(reqs[0].params["text"], json!("check tests"));
        assert_eq!(reqs[0].params["mode"], json!("steer"));
    }

    #[test]
    fn theme_toggle_and_view_switching_render_expected_classes() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        assert!(state.render_app_html().contains("theme-dark"));
        state.handle_ui_event(UiEvent::ToggleTheme, &mut transport);
        assert!(state.render_app_html().contains("theme-light"));
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Sessions,
            },
            &mut transport,
        );
        assert!(state.render_app_html().contains("eps-sessions"));
    }

    #[test]
    fn custom_envelope_codec_supports_future_e2e_encrypted_rendezvous_seam() {
        struct PrefixCodec;
        impl EnvelopeCodec for PrefixCodec {
            fn encode_request(&self, request: &RpcRequest) -> Result<String, TransportError> {
                let inner = PlaintextJsonCodec.encode_request(request)?;
                Ok(format!("E2E:{inner}"))
            }
            fn decode_server_frame(&self, wire: &str) -> Result<ServerFrame, TransportError> {
                let inner = wire
                    .strip_prefix("E2E:")
                    .ok_or_else(|| TransportError::DecodeFailed("missing E2E prefix".to_owned()))?;
                PlaintextJsonCodec.decode_server_frame(inner)
            }
        }

        let mut transport = QueueTransport::new(TransportKind::EncryptedRendezvous, PrefixCodec);
        assert_eq!(transport.kind(), TransportKind::EncryptedRendezvous);
        let mut state = WebUiState::new();
        state
            .dispatch_action(WebAction::ListSessions, &mut transport)
            .expect("enqueue");
        let wire_frames = transport.drain_outgoing_wire().expect("encode");
        assert_eq!(wire_frames.len(), 1);
        assert!(wire_frames[0].starts_with("E2E:"));

        // Reject plaintext frame fail-closed under E2E codec.
        assert!(
            transport
                .push_incoming_wire(r#"{"frame":"response","id":1,"result":{"sessions":[]}}"#)
                .is_err()
        );
        // Accept wrapped E2E frame.
        transport
            .push_incoming_wire(r#"E2E:{"frame":"response","id":1,"result":{"sessions":[]}}"#)
            .expect("decode wrapped");
        let frame = transport.pop_incoming_frame().expect("frame");
        assert!(state.apply_server_frame(frame));
    }

    #[test]
    fn wasm_host_bridge_round_trips_bootstrap_events_and_html_deterministically() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();

        let bootstrap_json = bridge.take_outgoing_json_buf().to_owned();
        let reqs: Vec<RpcRequest> = serde_json::from_str(&bootstrap_json).expect("valid req array");
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, "session.list");
        assert_eq!(reqs[1].method, "swarm.list");

        // Second drain is empty.
        assert_eq!(bridge.take_outgoing_json_buf(), "[]");

        // Invalid JSON fails closed with ABI_ERR_JSON.
        assert_eq!(
            bridge.handle_server_frame_str("{not json"),
            Err(ABI_ERR_JSON)
        );
        assert_eq!(bridge.handle_ui_event_str("{not json"), Err(ABI_ERR_JSON));

        // Valid session.list response hydrates sessions tab and renders HTML.
        let resp = ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({
                "sessions": [{
                    "session_id": "sess-alpha",
                    "title": "Alpha",
                    "workspace_path": "/repo",
                    "state": "idle"
                }]
            }),
        ));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&resp).unwrap())
            .expect("apply response");
        bridge
            .handle_ui_event_str(r#"{"type":"switch_view","view":"sessions"}"#)
            .expect("switch view");
        let html = bridge.render_html_buf();
        assert!(html.contains("sess-alpha"));
        assert!(html.contains("Alpha"));
    }

    #[test]
    fn session_open_response_hydrates_daemon_wire_shape() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-daemon".to_owned(),
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs[0].method, "session.open");
        assert_eq!(reqs[1].method, "events.subscribe");

        let meta = sample_meta("sess-daemon", Some("e1"));
        let entry = SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "Hello daemon".to_owned(),
                mode: PromptMode::Normal,
            },
        };
        let resp = ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({
                "session": { "state": "waiting", "head_id": "e1" },
                "meta": meta,
                "entries": [entry],
                "latest_seq": 7,
            }),
        ));
        state.apply_server_frame(resp);
        assert_eq!(state.session_state, SessionState::Waiting);
        assert_eq!(
            state.after_seq(&EventScope::Session(SessionId::from("sess-daemon"))),
            7
        );
        assert!(state.render_app_html().contains("Hello daemon"));
    }

    #[test]
    fn app_js_every_dispatched_ui_event_type_deserializes_into_ui_event() {
        const APP_JS: &str = include_str!("../../epsilon-web/assets/app.js");

        // Regression guard for Finding #2 (null-pointer check + unsigned >>> 0) and #3.
        assert!(
            APP_JS.contains("bytes.length > 0 && ptr === 0"),
            "app.js must guard against null WASM allocation before writing memory"
        );
        assert!(
            APP_JS.contains("ptr >>> 0") && APP_JS.contains("len >>> 0"),
            "app.js must coerce WASM linear-memory offsets/lengths with >>> 0"
        );
        assert!(
            !APP_JS.contains(r#""jump_worker""#),
            "app.js must not use mismatched jump_worker tag"
        );

        // Extract every `type: "..."` literal from `app.js`.
        let mut extracted_types = std::collections::BTreeSet::new();
        let mut rest = APP_JS;
        while let Some(pos) = rest.find("type: \"") {
            let after = &rest[pos + "type: \"".len()..];
            let end = after
                .find('"')
                .expect("unterminated type literal in app.js");
            extracted_types.insert(after[..end].to_owned());
            rest = &after[end + 1..];
        }
        assert!(
            extracted_types.len() >= 15,
            "expected all dispatched UiEvent tags from app.js, found {extracted_types:?}"
        );
        assert!(extracted_types.contains("jump_to_worker"));

        // Construct a sample payload matching app.js's exact field names for each extracted tag
        // and assert every single one deserializes cleanly into `UiEvent`.
        for tag in &extracted_types {
            let sample = match tag.as_str() {
                "connection_changed" => json!({
                    "type": tag,
                    "status": { "state": "reconnecting", "attempt": 2 }
                }),
                "switch_view" => json!({ "type": tag, "view": "swarm" }),
                "toggle_theme" | "refresh_tree" | "refresh_sessions" | "refresh_swarm"
                | "cancel_turn" => json!({ "type": tag }),
                "toggle_bash_block" => json!({ "type": tag, "call_id": "call-1" }),
                "toggle_thought" => json!({ "type": tag, "turn_index": 0 }),
                "select_tree_node" => json!({ "type": tag, "entry_id": "e1" }),
                "switch_branch" => json!({ "type": tag, "target_id": "e1" }),
                "open_session" => json!({ "type": tag, "session_id": "sess-1" }),
                "open_swarm" => json!({ "type": tag, "swarm_id": "swarm-1" }),
                "select_swarm_member" | "jump_to_worker" => {
                    json!({ "type": tag, "name": "worker-1" })
                }
                "submit_prompt" => {
                    json!({ "type": tag, "text": "hello", "mode": "normal" })
                }
                "post_board" => {
                    json!({ "type": tag, "from": "owner", "body": "@worker-1 hi", "urgent": false })
                }
                other => {
                    // Any newly added tag in app.js still gets deserialized (and fails loudly
                    // here if it has required fields or doesn't match a UiEvent variant).
                    json!({ "type": other })
                }
            };
            let decoded: UiEvent = serde_json::from_value(sample.clone()).unwrap_or_else(|err| {
                panic!("app.js UiEvent tag '{tag}' failed to deserialize ({sample}): {err}")
            });
            // Verify round-trip preserves the exact tag.
            let round_tripped = serde_json::to_value(&decoded).expect("serialize UiEvent");
            assert_eq!(round_tripped["type"].as_str(), Some(tag.as_str()));
        }
    }

    #[test]
    fn snapshot_catchup_without_top_level_meta_hydrates_summary_advances_head_and_keeps_post_disconnect_entries()
     {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-reconnect");

        // Pre-disconnect hydrated session at head `e2`.
        let initial_meta = sample_meta("sess-reconnect", Some("e2"));
        let e1 = SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 100,
            kind: EntryKind::SessionMeta(SessionMeta {
                head_id: None,
                ..initial_meta.clone()
            }),
        };
        let e2 = SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 200,
            kind: EntryKind::UserMessage {
                text: "Before disconnect".to_owned(),
                mode: PromptMode::Normal,
            },
        };
        state.hydrate_session(
            initial_meta,
            SessionState::Idle,
            vec![e1.clone(), e2.clone()],
            10,
        );
        assert_eq!(state.head_id(), Some(&EntryId::from("e2")));
        assert_eq!(state.transcript.len(), 1);

        // Post-disconnect entries appended on daemon while client was offline.
        let e3 = SessionEntry {
            id: EntryId::from("e3"),
            parent_id: Some(EntryId::from("e2")),
            ts_ms: 300,
            kind: EntryKind::UserMessage {
                text: "Queued during disconnect".to_owned(),
                mode: PromptMode::FollowUp,
            },
        };
        let e4 = SessionEntry {
            id: EntryId::from("e4"),
            parent_id: Some(EntryId::from("e3")),
            ts_ms: 400,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Post-disconnect reply".to_owned(),
                    thought_signature: None,
                }],
                usage: Some(TokenUsage {
                    prompt_tokens: 42,
                    output_tokens: 18,
                    total_tokens: 60,
                    ..TokenUsage::default()
                }),
                finish_reason: Some("STOP".to_owned()),
            },
        };

        // Feed the EXACT `epsilon-daemon` `build_snapshot_consistent` JSON shape: NO `"meta"` key!
        let mut updated_model = ModelConfig::new("gemini-4-neon");
        updated_model.google_search = true;
        state.apply_server_frame(event_frame(
            95,
            EventScope::Session(sid.clone()),
            DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Session(sid.clone()),
                latest_seq: 95,
                snapshot: json!({
                    "found": true,
                    "session": {
                        "session_id": "sess-reconnect",
                        "project_key": "proj-test",
                        "workspace_path": "/tmp/ws-reconnected",
                        "session_path": "/tmp/ws-reconnected/sess-reconnect.jsonl",
                        "title": "Reconnected Session",
                        "model": updated_model,
                        "state": "waiting",
                        "head_id": "e4",
                        "created_at_ms": 1000,
                        "entries_count": 4
                    },
                    "entries": [e1, e2, e3, e4],
                    "active_branch_ids": ["e1", "e2", "e3", "e4"]
                }),
            },
        ));

        // `head_id`, `session_meta`, `session_state`, and transcript MUST all advance!
        assert_eq!(state.head_id(), Some(&EntryId::from("e4")));
        assert_eq!(state.session_state, SessionState::Waiting);
        assert_eq!(state.after_seq(&EventScope::Session(sid)), 95);
        let meta = state.session_meta.as_ref().expect("session_meta hydrated");
        assert_eq!(meta.title.as_deref(), Some("Reconnected Session"));
        assert_eq!(meta.workspace_path, "/tmp/ws-reconnected");
        assert!(state.model_config.google_search);

        // Post-disconnect entries e3 and e4 MUST be present in rebuilt transcript & HTML!
        assert_eq!(state.transcript.len(), 3);
        let html = state.render_app_html();
        assert!(html.contains("Before disconnect"));
        assert!(html.contains("Queued during disconnect"));
        assert!(html.contains("Post-disconnect reply"));
    }

    #[test]
    fn switching_swarms_resets_board_roster_selection_and_requests_since_seq_zero() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Hydrate Swarm A with roster, selected member, and board messages seq 1..=50.
        let swarm_a = SwarmId::from("swarm-a");
        let mut members_a = BTreeMap::new();
        members_a.insert(
            "coord-a".to_owned(),
            SwarmMember {
                name: "coord-a".to_owned(),
                session_id: SessionId::from("sess-coord-a"),
                workspace_path: "/tmp/a".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                branch: None,
                model: ModelConfig::new("gemini-4-neon"),
                state: MemberState::Working,
                spawned_by: None,
                last_board_seq: 50,
                parent: None,
                depth: 0,
            },
        );
        let roster_a = SwarmRoster {
            swarm_id: swarm_a.clone(),
            title: "Swarm A".to_owned(),
            base_repo_path: "/tmp/a".to_owned(),
            members: members_a,
            stall_timeout_ms: None,
            project: None,
            created_at_ms: 100,
        };
        let board_a: Vec<BoardMessage> = (1..=50)
            .map(|seq| BoardMessage {
                seq,
                swarm_id: swarm_a.clone(),
                from: "coord-a".to_owned(),
                mentions: Vec::new(),
                body: format!("Swarm A message #{seq}"),
                ts_ms: seq * 10,
            })
            .collect();
        state.hydrate_swarm(roster_a, board_a, 50);
        state.handle_ui_event(
            UiEvent::SelectSwarmMember {
                name: "coord-a".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.board_messages.len(), 50);
        assert_eq!(state.selected_swarm_member.as_deref(), Some("coord-a"));

        // Refreshing the SAME Swarm A should preserve board messages and tail from seq 50.
        state.handle_ui_event(UiEvent::RefreshSwarm, &mut transport);
        let refresh_reqs = transport.drain_outgoing_requests();
        let refresh_tail = refresh_reqs
            .iter()
            .find(|r| r.method == "board.tail")
            .expect("board.tail on refresh");
        assert_eq!(refresh_tail.params["since_seq"], json!(50));
        assert_eq!(state.board_messages.len(), 50);

        // Switching to Swarm B MUST clear board_messages, swarm_roster, and selected_swarm_member,
        // and request `board.tail` with `since_seq: 0`.
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "swarm-b".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.active_swarm_id, Some(SwarmId::from("swarm-b")));
        assert!(state.board_messages.is_empty());
        assert!(state.swarm_roster.is_none());
        assert!(state.selected_swarm_member.is_none());

        let switch_reqs = transport.drain_outgoing_requests();
        let tail_req = switch_reqs
            .iter()
            .find(|r| r.method == "board.tail")
            .expect("board.tail on switch");
        assert_eq!(tail_req.params["swarm_id"], json!("swarm-b"));
        assert_eq!(tail_req.params["since_seq"], json!(0));
        assert!(!state.render_app_html().contains("Swarm A message #1"));
    }

    #[test]
    fn live_agent_loop_event_order_counts_usage_once_and_produces_single_finished_bash_block() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-live-order");
        let scope = EventScope::Session(sid.clone());
        state.hydrate_session(
            sample_meta("sess-live-order", None),
            SessionState::Idle,
            vec![],
            0,
        );

        let entry_id = EntryId::from("turn-entry-1");
        let call_id = "call-bash-live-1".to_owned();
        let tool_call = ToolCall {
            id: call_id.clone(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test -p epsilon-web-ui" }),
            thought_signature: None,
        };
        let usage = TokenUsage {
            prompt_tokens: 1_000,
            output_tokens: 250,
            thought_tokens: 100,
            cached_tokens: 50,
            total_tokens: 1_400,
        };

        // Exact live `AgentLoop` event sequence:
        // 1. Streaming start + text delta
        state.apply_server_frame(event_frame(
            1,
            scope.clone(),
            DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: None,
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "Running tests now.".to_owned(),
            },
        ));

        // 2. SessionEntryAppended(AssistantTurn with ToolCall + usage)
        state.apply_server_frame(event_frame(
            3,
            scope.clone(),
            DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: SessionEntry {
                    id: entry_id.clone(),
                    parent_id: None,
                    ts_ms: 1_000,
                    kind: EntryKind::AssistantTurn {
                        parts: vec![
                            AssistantPart::Text {
                                text: "Running tests now.".to_owned(),
                                thought_signature: None,
                            },
                            AssistantPart::ToolCall(tool_call.clone()),
                        ],
                        usage: Some(usage),
                        finish_reason: Some("STOP".to_owned()),
                    },
                },
            },
        ));

        // 3. TurnCompleted(same entry_id + usage) -> MUST NOT double-count total_usage!
        state.apply_server_frame(event_frame(
            4,
            scope.clone(),
            DaemonEvent::TurnCompleted {
                session_id: sid.clone(),
                entry_id: entry_id.clone(),
                usage: Some(usage),
            },
        ));

        // 4. ToolStarted(same call_id) -> MUST upsert existing BashBlock, not push a duplicate!
        state.apply_server_frame(event_frame(
            5,
            scope.clone(),
            DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: tool_call,
            },
        ));

        // 5. BashOutputChunk + SessionEntryAppended(ToolResult) + ToolCompleted(same call_id)
        state.apply_server_frame(event_frame(
            6,
            scope.clone(),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: call_id.clone(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: "all tests passed\n".to_owned(),
            },
        ));
        let tool_result = ToolResult {
            call_id: call_id.clone(),
            tool: CoreTool::Bash,
            output: "all tests passed\n".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        };
        state.apply_server_frame(event_frame(
            7,
            scope.clone(),
            DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: SessionEntry {
                    id: EntryId::from("tool-res-1"),
                    parent_id: Some(entry_id),
                    ts_ms: 1_100,
                    kind: EntryKind::ToolResult(tool_result.clone()),
                },
            },
        ));
        state.apply_server_frame(event_frame(
            8,
            scope,
            DaemonEvent::ToolCompleted {
                session_id: sid,
                result: tool_result,
            },
        ));

        // Assert total_usage counted ONCE (never doubled!).
        assert_eq!(state.total_usage, usage);

        // Assert strictly ONE BashBlock exists and it is in finished state (no stuck running duplicate!).
        let bash_blocks: Vec<&BashBlockView> = state
            .transcript
            .iter()
            .filter_map(|item| match item {
                WebTranscriptItem::BashBlock(b) => Some(b),
                _ => None,
            })
            .collect();
        assert_eq!(
            bash_blocks.len(),
            1,
            "expected strictly one BashBlock, got {bash_blocks:?}"
        );
        assert_eq!(bash_blocks[0].call_id, call_id);
        assert!(!bash_blocks[0].running);
        assert_eq!(bash_blocks[0].exit_code, Some(0));
        assert!(!bash_blocks[0].is_error);
        assert_eq!(bash_blocks[0].command, "cargo test -p epsilon-web-ui");
        assert!(bash_blocks[0].stdout.contains("all tests passed"));
    }

    #[test]
    fn swarm_tree_prefers_member_parent_over_spawned_by_and_falls_back() {
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-coord"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/tmp/repo".to_owned(),
                branch: None,
                spawned_by: None,
                parent: None,
                depth: 0,
                last_board_seq: 0,
            },
        );
        members.insert(
            "lead".to_owned(),
            SwarmMember {
                name: "lead".to_owned(),
                session_id: SessionId::from("sess-lead"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/wt-lead".to_owned(),
                branch: Some("epsilon/lead".to_owned()),
                spawned_by: Some("coordinator".to_owned()),
                parent: Some("coordinator".to_owned()),
                depth: 1,
                last_board_seq: 0,
            },
        );
        // `parent` explicitly differs from `spawned_by`: `parent` MUST win.
        members.insert(
            "worker-reparented".to_owned(),
            SwarmMember {
                name: "worker-reparented".to_owned(),
                session_id: SessionId::from("sess-reparented"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/wt-rep".to_owned(),
                branch: None,
                spawned_by: Some("coordinator".to_owned()),
                parent: Some("lead".to_owned()),
                depth: 2,
                last_board_seq: 0,
            },
        );
        // Legacy member without `parent`: MUST fall back to `spawned_by`.
        members.insert(
            "worker-legacy".to_owned(),
            SwarmMember {
                name: "worker-legacy".to_owned(),
                session_id: SessionId::from("sess-legacy"),
                state: MemberState::Waiting,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/wt-leg".to_owned(),
                branch: None,
                spawned_by: Some("lead".to_owned()),
                parent: None,
                depth: 0,
                last_board_seq: 0,
            },
        );

        let mut state = WebUiState::new();
        state.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("sw-parent"),
                title: "Parent Priority Swarm".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                project: Some(ProjectSlug::from("mesh-core")),
                members,
                stall_timeout_ms: None,
                created_at_ms: 100,
            },
            vec![],
            0,
        );
        state.active_view = WebView::Swarm;

        let rows = state.build_swarm_tree_rows();
        let summary: Vec<(&str, usize, Option<&str>)> = rows
            .iter()
            .map(|r| (r.name.as_str(), r.depth, r.parent.as_deref()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("coordinator", 0, None),
                ("lead", 1, Some("coordinator")),
                ("worker-legacy", 2, Some("lead")),
                ("worker-reparented", 2, Some("lead")),
            ]
        );

        let html = state.render_app_html();
        assert!(html.contains("[proj:mesh-core]"));
    }

    #[test]
    fn swarm_header_escapes_project_badge_and_omits_when_absent() {
        let mut state = WebUiState::new();
        state.active_view = WebView::Swarm;

        // Absent project -> no [proj:...] badge.
        state.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("sw-no-proj"),
                title: "No Project Swarm".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                project: None,
                members: BTreeMap::new(),
                stall_timeout_ms: None,
                created_at_ms: 100,
            },
            vec![],
            0,
        );
        let html_no_proj = state.render_app_html();
        assert!(!html_no_proj.contains("[proj:"));

        // Adversarial project slug -> strictly XSS-escaped.
        state.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("sw-xss-proj"),
                title: "XSS Project Swarm".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                project: Some(ProjectSlug::from("<script>alert(1)</script>")),
                members: BTreeMap::new(),
                stall_timeout_ms: None,
                created_at_ms: 100,
            },
            vec![],
            0,
        );
        let html_xss = state.render_app_html();
        assert!(!html_xss.contains("<script>alert(1)</script>"));
        assert!(html_xss.contains("[proj:&lt;script&gt;alert(1)&lt;/script&gt;]"));
    }
}
