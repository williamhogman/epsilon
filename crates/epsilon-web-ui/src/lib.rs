//! Pure Rust UI state machine and XSS-safe HTML renderer for the `epsilon` WebUI (`[D55]`).
//!
//! Compiles cleanly to both native Rust (for deterministic unit/simulation tests)
//! and `wasm32-unknown-unknown` (with zero JS framework or `wasm-bindgen-cli`
//! dependencies). Reuses `epsilon-proto` wire types directly with zero schema
//! duplication and abstracts transport framing behind [`WebTransport`] /
//! [`EnvelopeCodec`] so both local WebSocket bridges (`[D55]`) and future
//! zero-knowledge E2E encrypted rendezvous channels (`[D49]`, `[D52]`) share
//! one client implementation.

pub mod commands;
pub mod html;
pub mod icons;
pub mod markdown;
pub mod rendezvous_crypto;
pub mod state;
pub mod transport;
pub mod wasm_abi;

pub use commands::{
    PaletteAction, PaletteItem, SLASH_COMMANDS, SlashCommandSpec, build_palette_items,
    filter_slash_commands,
};
pub use html::{escape_html, render_app_html};
pub use markdown::{
    MAX_INLINE_IMAGE_BASE64_BYTES, allowlisted_raster_mime, build_safe_image_data_uri,
    highlight_code, is_safe_href, render_markdown, sanitize_inline_image_base64,
};
pub use rendezvous_crypto::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadRendezvousCodec, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN,
    MAX_NONCE_QUEUE_LEN, NonceProvider, QueuedNonceProvider, RendezvousWebTransport, SWARM_KEY_LEN,
    WasmOwnerKeyPair, WasmSwarmKey, hash_swarm_id, new_rendezvous_web_transport, parse_pairing_uri,
    render_pairing_qr_svg, rendezvous_aad,
};
pub use state::{
    ALL_THINKING_LEVELS, AssistantTurnView, BashBlockView, BudgetSummarySnapshot,
    DEFAULT_MODEL_NAME, DaemonInfoSnapshot, DiagnosticErrorEntry, FALLBACK_MODELS, ImageMarkerView,
    InboundPolicySnapshot, InboxFilterCounts, InboxItemKind, InboxTriageRow, MAX_DIAGNOSTIC_ERRORS,
    MeshStatusSnapshot, QueuedPromptChip, RemoteSessionContext, RendezvousPairingView, SwarmKey,
    SwarmTreeRow, ThoughtBlockState, TreeNodeRow, WebCardChoice, WebCardKind, WebCardStatus,
    WebCardView, WebSessionSummary, WebSwarmSummary, WebTranscriptItem, WebUiState,
    extract_mentions, model_badges, thinking_level_label,
};
pub use transport::{
    ActiveModal, ConnectionStatus, EnvelopeCodec, InboxFilter, InspectorTab, PlaintextJsonCodec,
    QueueTransport, ThemeMode, TransportError, TransportKind, UiEvent, WebAction, WebTransport,
    WebView,
};
pub use wasm_abi::{
    ABI_ERR_CRYPTO, ABI_ERR_JSON, ABI_ERR_UNINITIALIZED, ABI_ERR_UTF8, ABI_OK, WasmHostBridge,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        ApprovalRecord, ApprovalStatus, AssistantPart, BoardMessage, CoreTool,
        CrossNodeBudgetSummary, DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope,
        GatewayNodeSnapshot, ImageAttachment, MemberState, MeshGatewaySnapshot, ModelConfig,
        NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, ProjectRecord,
        ProjectSlug, ProjectSpendReport, PromptMode, RemoteDispatchOp, RemoteDispatchRequest,
        RpcError, RpcRequest, RpcResponse, ServerFrame, SessionEntry, SessionId, SessionMeta,
        SessionState, SignedNodeCert, StreamChannel, SwarmId, SwarmMember, SwarmRoster, TaskId,
        TaskInfo, TaskState, ThinkingLevel, TokenBudget, TokenUsage, ToolCall, ToolResult,
        UserAgentPlacement, UserAgentRecord, WorkspaceMode,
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
            is_reflector: false,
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

        // Default calm mode ([D77]) escapes assistant prose + errors without dumping raw bash stdout.
        let calm_html = state.render_app_html();
        assert!(!calm_html.contains("<script>"));
        assert!(!calm_html.contains("<svg onload"));
        assert!(!calm_html.contains("<iframe "));
        assert!(!calm_html.contains("<img "));
        assert!(calm_html.contains("&lt;script&gt;steal()&lt;/script&gt;"));
        assert!(calm_html.contains("&lt;iframe src=evil&gt;"));

        // Opt-in trace mode also strictly escapes raw bash command & stdout/stderr chunks.
        state.show_trace = true;
        let html = state.render_app_html();
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<svg onload"));
        assert!(!html.contains("<svg onload="));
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

        // Opt into trace mode, toggle thought open, and verify thought + token usage render.
        let mut transport = QueueTransport::default();
        state.handle_ui_event(UiEvent::SetTraceVisible { visible: true }, &mut transport);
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

        // In opt-in trace mode, right after completion (newest item), successful bash block stays visible.
        state.show_trace = true;
        let fresh_html = state.render_app_html();
        assert!(fresh_html.contains("$ cargo test"));
        assert!(fresh_html.contains("exit 0"));
        assert!(fresh_html.contains("ok line 1"));

        // Once a newer transcript step appears, completed exit-0 bash block auto-collapses.
        state.apply_server_frame(event_frame(
            5,
            EventScope::Session(SessionId::from("sess-bash")),
            DaemonEvent::TurnTextDelta {
                session_id: SessionId::from("sess-bash"),
                delta: "All tests passed.".to_owned(),
            },
        ));
        let collapsed_html = state.render_app_html();
        assert!(collapsed_html.contains("$ cargo test"));
        assert!(collapsed_html.contains("exit 0"));
        assert!(!collapsed_html.contains("ok line 1"));

        // Explicit user toggle expands it and sets user_toggled so future items never re-collapse it.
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

        state.apply_server_frame(event_frame(
            6,
            EventScope::Session(SessionId::from("sess-bash")),
            DaemonEvent::TurnError {
                session_id: SessionId::from("sess-bash"),
                message: "later step".to_owned(),
            },
        ));
        assert!(state.render_app_html().contains("ok line 1"));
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
                host_peer: None,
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
                host_peer: None,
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
                host_peer: None,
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
                delegated_by: None,
                mentions: vec!["maker-a".to_owned()],
                body: "@maker-a start Wave 2b".to_owned(),
                ts_ms: 200,
                op_id: None,
                origin_peer: None,
                lamport_ts: None,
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
                swarm_id: None,
                host_peer: None,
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
                    host_peer: None,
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
                host_peer: None,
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
            delegated_by: None,
            mentions: vec![],
            body: "done".to_owned(),
            ts_ms: 10,
            op_id: None,
            origin_peer: None,
            lamport_ts: None,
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
        assert_eq!(reqs.len(), 9);
        assert_eq!(reqs[0].method, "session.list");
        assert_eq!(reqs[1].method, "swarm.list");
        assert_eq!(reqs[2].method, "project.list");
        assert_eq!(reqs[3].method, "user_agent.status");
        assert_eq!(reqs[4].method, "models.list");
        assert_eq!(reqs[5].method, "task.list");
        assert_eq!(reqs[6].method, "mesh.gateway.snapshot");
        assert_eq!(reqs[6].params, json!({ "refresh_remote": false }));
        assert_eq!(reqs[7].method, "inbox.list");
        assert_eq!(reqs[7].params, json!({ "pending_only": false }));
        assert_eq!(reqs[8].method, "mesh.list");
        assert_eq!(reqs[8].params, json!({}));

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
                "toggle_theme" | "toggle_sidebar" | "toggle_inspector" | "open_user_agent"
                | "refresh_projects" | "refresh_tasks" | "close_modal" | "dismiss_banner"
                | "refresh_tree" | "refresh_sessions" | "refresh_swarm" | "cancel_turn" => {
                    json!({ "type": tag })
                }
                "set_theme" => json!({ "type": tag, "theme": "dark" }),
                "set_sidebar_open" | "set_inspector_open" => json!({ "type": tag, "open": true }),
                "switch_inspector_tab" => json!({ "type": tag, "tab": "board" }),
                "toggle_swarm_group" | "open_swarm" => {
                    json!({ "type": tag, "swarm_id": "swarm-1" })
                }
                "kill_task" => json!({ "type": tag, "task_id": "task-1" }),
                "set_model_name" => json!({ "type": tag, "model": "gemini-4-neon" }),
                "set_thinking_level" => json!({ "type": tag, "level": "high" }),
                "toggle_tool_flag" => json!({ "type": tag, "tool": "search" }),
                "compact_session" => json!({ "type": tag, "focus": null }),
                "open_modal" => json!({ "type": tag, "modal": "command_palette" }),
                "create_session" => json!({ "type": tag, "workspace_path": "/repo", "title": "T" }),
                "create_swarm" => json!({
                    "type": tag,
                    "title": "Swarm",
                    "base_repo_path": "/repo",
                    "swarm_id": null,
                    "project": null
                }),
                "update_palette_query" => json!({ "type": tag, "query": "test" }),
                "palette_move" | "slash_move" => json!({ "type": tag, "delta": 1 }),
                "palette_select" | "slash_select" => json!({ "type": tag, "index": 0 }),
                "update_composer" => json!({ "type": tag, "text": "/model" }),
                "set_prompt_mode" => json!({ "type": tag, "mode": "steer" }),
                "toggle_bash_block" => json!({ "type": tag, "call_id": "call-1" }),
                "toggle_thought" => json!({ "type": tag, "turn_index": 0 }),
                "select_tree_node" => json!({ "type": tag, "entry_id": "e1" }),
                "switch_branch" => json!({ "type": tag, "target_id": "e1" }),
                "open_session" => json!({ "type": tag, "session_id": "sess-1" }),
                "select_swarm_member" => {
                    json!({ "type": tag, "name": "worker-1" })
                }
                "jump_to_worker" => {
                    json!({ "type": tag, "name": "worker-1", "swarm_id": "swarm-1" })
                }
                "submit_prompt" => {
                    json!({ "type": tag, "text": "hello", "mode": "normal" })
                }
                "post_board" => {
                    json!({ "type": tag, "from": "owner", "body": "@worker-1 hi", "urgent": false })
                }
                "refresh_gateway" => json!({ "type": tag, "refresh_remote": true }),
                "refresh_inbox" => json!({ "type": tag }),
                "approve_inbox" => {
                    json!({ "type": tag, "approval_id": "appr-1", "for_swarm": false })
                }
                "deny_inbox" => {
                    json!({ "type": tag, "approval_id": "appr-1", "reason": null })
                }
                "open_promote_modal" => {
                    json!({ "type": tag, "session_id": "sess-1" })
                }
                "promote_session" => json!({
                    "type": tag,
                    "session_id": "sess-1",
                    "swarm_id": "sw-1",
                    "title": "Promoted",
                    "project": "epsilon"
                }),
                "respond_card" => json!({
                    "type": tag,
                    "card_id": "card-1",
                    "swarm_id": "sw-1",
                    "choice": "Approve",
                    "text": null
                }),
                "set_inbox_filter" => json!({ "type": tag, "filter": "approvals" }),
                "inbox_move" => json!({ "type": tag, "delta": 1 }),
                "inbox_toggle_expand" => json!({ "type": tag, "item_id": "card-1" }),
                "inbox_quick_approve" | "inbox_quick_deny" | "inbox_quick_snooze" => {
                    json!({ "type": tag })
                }
                "snooze_card" | "unsnooze_card" => {
                    json!({ "type": tag, "card_id": "card-1" })
                }
                "discuss_card_with_cos" => json!({
                    "type": tag,
                    "card_id": "card-1",
                    "is_approval": false
                }),
                "toggle_retired_workers" => json!({
                    "type": tag,
                    "swarm_id": "sw-1",
                    "host_peer": null
                }),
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
                host_peer: None,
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
                delegated_by: None,
                mentions: Vec::new(),
                body: format!("Swarm A message #{seq}"),
                ts_ms: seq * 10,
                op_id: None,
                origin_peer: None,
                lamport_ts: None,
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
                host_peer: None,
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
                host_peer: None,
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
                host_peer: None,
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
                host_peer: None,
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
                host_peer: None,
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

    // =========================================================================
    // [D65] Rich Markdown, Zero-XSS, Image Allowlist, 3-Pane UX, Slash & Palette
    // =========================================================================

    #[test]
    fn markdown_renders_rich_blocks_tables_syntax_highlighting_and_copy_buttons() {
        let md = concat!(
            "# Overview\n\n",
            "A **bold**, *italic*, ~~strike~~, `inline_code`, and snake_case_ident paragraph.\n",
            "Visit [Docs](https://example.com/docs) or [Mail](mailto:dev@example.com).\n\n",
            "- First item\n- Second item\n\n",
            "1. Step one\n2. Step two\n\n",
            "> Quoted wisdom\n\n",
            "---\n\n",
            "| Name | Score |\n",
            "| :--- | ---: |\n",
            "| alpha | 99 |\n\n",
            "```rust\n",
            "// comment\n",
            "pub fn answer() -> usize { 42 }\n",
            "```\n"
        );
        let html = render_markdown(md);
        assert!(html.contains(r#"<h1 class="eps-md-h eps-md-h1">Overview</h1>"#));
        assert!(html.contains("<strong>bold</strong>"));
        assert!(html.contains("<em>italic</em>"));
        assert!(html.contains("<del>strike</del>"));
        assert!(html.contains(r#"<code class="eps-inline-code">inline_code</code>"#));
        assert!(
            html.contains("snake_case_ident"),
            "underscores inside identifiers must not italicize"
        );
        assert!(html.contains(
            r#"href="https://example.com/docs" target="_blank" rel="noopener noreferrer""#
        ));
        assert!(html.contains(
            r#"href="mailto:dev@example.com" target="_blank" rel="noopener noreferrer""#
        ));
        assert!(html.contains(r#"<ul class="eps-md-ul">"#));
        assert!(html.contains(r#"<ol class="eps-md-ol">"#));
        assert!(html.contains(r#"<blockquote class="eps-md-quote">"#));
        assert!(html.contains(r#"<hr class="eps-md-hr" />"#));
        assert!(html.contains(r#"<table class="eps-md-table">"#));
        assert!(html.contains(r#"<td class="is-right">99</td>"#));
        assert!(html.contains(r#"<span class="eps-code-lang">rust</span>"#));
        assert!(html.contains(r#"data-action="copy-text" data-copy-target="code""#));
        assert!(html.contains(r#"<span class="tok-comment">// comment</span>"#));
        assert!(html.contains(r#"<span class="tok-kw">pub</span>"#));
        assert!(html.contains(r#"<span class="tok-kw">fn</span>"#));
        assert!(html.contains(r#"<span class="tok-num">42</span>"#));
    }

    #[test]
    fn markdown_blocks_all_xss_vectors_and_unsafe_link_schemes() {
        let evil = concat!(
            "<script>alert(1)</script>\n\n",
            "<img src=x onerror=alert(1)>\n\n",
            "<svg onload=alert(1)></svg>\n\n",
            "[js](javascript:alert(1)) ",
            "[JS](JaVaScRiPt:alert(2)) ",
            "[data](data:text/html,<script>alert(3)</script>) ",
            "[vb](vbscript:msgbox(4)) ",
            "[space](https://evil.com\" onclick=\"alert(1))\n\n",
            "```js\nconst s = \"<script>x</script>\";\n```\n"
        );
        let html = render_markdown(evil);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(!html.contains("<svg "));
        // Verify zero raw HTML tags carry event-handler attributes.
        for tag_part in html.split('<').skip(1) {
            let tag_end = tag_part.find('>').unwrap_or(tag_part.len());
            let tag = &tag_part[..tag_end];
            assert!(
                !tag.contains("onerror="),
                "event handler leaked into tag: <{tag}>"
            );
            assert!(
                !tag.contains("onload="),
                "event handler leaked into tag: <{tag}>"
            );
            assert!(
                !tag.contains("onclick="),
                "event handler leaked into tag: <{tag}>"
            );
        }
        assert!(
            !html.contains("<a "),
            "no unsafe link scheme may emit an <a> tag: {html}"
        );
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));

        // Pathological nesting and repeated delimiters remain bounded and terminate immediately.
        let deep_quotes = format!("{} nested", "> ".repeat(64));
        let deep_html = render_markdown(&deep_quotes);
        assert!(deep_html.contains("nested"));
        let many_stars = "*".repeat(4096);
        let stars_html = render_markdown(&many_stars);
        assert!(!stars_html.is_empty());
    }

    #[test]
    fn view_image_previews_allowlist_rasters_and_reject_svg_invalid_and_oversized_base64() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-img");
        state.hydrate_session(sample_meta("sess-img", None), SessionState::Idle, vec![], 0);
        let scope = EventScope::Session(sid.clone());

        // 1. Safe PNG preview
        state.apply_server_frame(event_frame(
            1,
            scope.clone(),
            DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "img-png".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: "ok".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: Some(ImageAttachment {
                        mime_type: "image/png".to_owned(),
                        base64_data: "iVBORw0K".to_owned(),
                        path: Some("shots/ui.png".to_owned()),
                    }),
                },
            },
        ));

        // 2. SVG must NEVER render inline <img>
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "img-svg".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: "ok".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: Some(ImageAttachment {
                        mime_type: "image/svg+xml".to_owned(),
                        base64_data: "PHN2Zz48L3N2Zz4=".to_owned(),
                        path: Some("evil.svg".to_owned()),
                    }),
                },
            },
        ));

        // 3. XSS injection in base64 payload rejected fail-closed
        state.apply_server_frame(event_frame(
            3,
            scope,
            DaemonEvent::ToolCompleted {
                session_id: sid,
                result: ToolResult {
                    call_id: "img-bad-b64".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: "ok".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: Some(ImageAttachment {
                        mime_type: "image/png".to_owned(),
                        base64_data: r#"AAAA" onerror="alert(1)"#.to_owned(),
                        path: Some("bad.png".to_owned()),
                    }),
                },
            },
        ));

        let html = state.render_app_html();
        assert!(html.contains(r#"src="data:image/png;base64,iVBORw0K""#));
        assert!(!html.contains("data:image/svg+xml"));
        assert!(!html.contains("onerror="));
        assert!(html.contains("evil.svg"));
        assert!(html.contains("bad.png"));

        // 4. Oversized > 4 MiB rejected
        assert!(allowlisted_raster_mime("image/svg+xml").is_none());
        assert_eq!(allowlisted_raster_mime("IMAGE/WEBP"), Some("image/webp"));
        let huge = "A".repeat(MAX_INLINE_IMAGE_BASE64_BYTES + 4);
        assert!(build_safe_image_data_uri("image/png", &huge).is_none());
    }

    #[test]
    fn failed_bash_block_stays_expanded_even_after_newer_transcript_items() {
        let mut state = WebUiState::new();
        let sid = SessionId::from("sess-fail-bash");
        state.hydrate_session(
            sample_meta("sess-fail-bash", None),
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
                    id: "call-fail".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "cargo check" }),
                    thought_signature: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            scope.clone(),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-fail".to_owned(),
                task_id: None,
                channel: StreamChannel::Stderr,
                chunk: "error[E0308]: mismatched types\n".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            3,
            scope.clone(),
            DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-fail".to_owned(),
                    tool: CoreTool::Bash,
                    output: "failed".to_owned(),
                    is_error: true,
                    skipped: false,
                    exit_code: Some(101),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            4,
            scope,
            DaemonEvent::TurnTextDelta {
                session_id: sid,
                delta: "Fixing the compile error now.".to_owned(),
            },
        ));
        state.show_trace = true;
        let html = state.render_app_html();
        assert!(html.contains("exit 101"));
        assert!(html.contains("mismatched types"));
    }

    #[test]
    fn three_pane_layout_projects_user_agent_tasks_and_zero_inline_styles() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Hydrate User Agent + Project with TokenBudget + Swarm + Tasks
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        // project.list
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[2].id.clone(),
            json!({
                "projects": [ProjectRecord {
                    slug: ProjectSlug::from("epsilon"),
                    title: "Epsilon Core".to_owned(),
                    repo_path: "/home/dev/epsilon".to_owned(),
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: Some(TokenBudget {
                        max_total_tokens: Some(100_000),
                        max_prompt_tokens: None,
                        max_output_tokens: None,
                        spent_prompt_tokens: 50_000,
                        spent_output_tokens: 35_000,
                        spent_total_tokens: 85_000,
                    }),
                    mcp_config_path: None,
                    skills_paths: vec![],
                    reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                    created_at_ms: 1,
                    updated_at_ms: 2,
                }]
            }),
        )));
        // user_agent.status -> initialized
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[3].id.clone(),
            json!({
                "initialized": true,
                "user_agent": UserAgentRecord {
                    session_id: SessionId::from("ua-sess"),
                    placement: UserAgentPlacement::Pinned { server_id: "home-box".to_owned() },
                    epoch: 4,
                    home_dir: "/home/dev/.epsilon/user-agent".to_owned(),
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 1,
                    updated_at_ms: 2,
                }
            }),
        )));
        // models.list
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[4].id.clone(),
            json!({
                "models": [
                    { "name": "models/gemini-4-neon", "displayName": "Gemini 4 Neon" },
                    { "name": "models/gemini-2.5-pro", "displayName": "Gemini 2.5 Pro" }
                ]
            }),
        )));
        // task.list
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[5].id.clone(),
            json!({
                "tasks": [TaskInfo {
                    id: TaskId::from("task-bg-1"),
                    session_id: SessionId::from("sess-1"),
                    command: "cargo test --workspace".to_owned(),
                    cwd: "/home/dev/epsilon".to_owned(),
                    state: TaskState::Running,
                    started_at_ms: 10,
                    finished_at_ms: None,
                    log_path: Some("/tmp/task-bg-1.log".to_owned()),
                }]
            }),
        )));

        // Switch inspector to Tasks tab and verify rendering + zero inline style="..."
        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Tasks,
            },
            &mut transport,
        );
        let html = state.render_app_html();
        assert!(html.contains("User Agent"));
        assert!(html.contains("home-box"));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("85%"));
        assert!(html.contains("is-warn"));
        assert!(html.contains("task-bg-1"));
        assert!(html.contains("cargo test --workspace"));
        assert!(html.contains(r#"data-action="kill-task""#));
        assert!(
            !html.contains("style=\""),
            "rendered HTML must never emit inline style attributes under strict CSP style-src 'self'"
        );

        // Kill task emits exact `task.kill` RPC
        let _ = transport.drain_outgoing_requests();
        state.handle_ui_event(
            UiEvent::KillTask {
                task_id: "task-bg-1".to_owned(),
            },
            &mut transport,
        );
        let kill_reqs = transport.drain_outgoing_requests();
        assert_eq!(kill_reqs.len(), 1);
        assert_eq!(kill_reqs[0].method, "task.kill");
        assert_eq!(kill_reqs[0].params["task_id"], json!("task-bg-1"));

        // Sidebar and inspector collapse toggles work cleanly
        state.handle_ui_event(UiEvent::ToggleSidebar, &mut transport);
        assert!(!state.sidebar_open);
        assert!(state.render_app_html().contains("is-sidebar-collapsed"));
        state.handle_ui_event(UiEvent::ToggleInspector, &mut transport);
        assert!(!state.inspector_open);
        assert!(state.render_app_html().contains("is-inspector-collapsed"));
    }

    #[test]
    fn slash_commands_command_palette_and_queued_steer_chips_work_end_to_end() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.hydrate_session(
            sample_meta("sess-cmd", None),
            SessionState::Streaming,
            vec![],
            0,
        );

        // 1. Queued Steer chip while streaming
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "focus on tests".to_owned(),
                mode: PromptMode::Steer,
            },
            &mut transport,
        );
        assert_eq!(state.queued_prompts.len(), 1);
        assert_eq!(state.queued_prompts[0].mode, PromptMode::Steer);
        let html = state.render_app_html();
        assert!(html.contains("eps-queued-chip"));
        assert!(html.contains("focus on tests"));
        let _ = transport.drain_outgoing_requests();

        // 2. Slash autocomplete filtering
        state.handle_ui_event(
            UiEvent::UpdateComposer {
                text: "/th".to_owned(),
            },
            &mut transport,
        );
        let matches = filter_slash_commands(&state.composer_text);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "/thinking");
        assert!(state.render_app_html().contains("eps-slash-menu"));

        // 3. Direct slash-command execution -> exact daemon RPCs
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "/thinking max".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "/search on".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "/compact keep decisions".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs[0].method, "session.set_model");
        assert_eq!(reqs[0].params["model"]["thinking_level"], json!("max"));
        assert_eq!(reqs[1].method, "session.set_tools");
        assert_eq!(reqs[1].params["google_search"], json!(true));
        assert_eq!(reqs[2].method, "session.compact");
        assert_eq!(reqs[2].params["focus"], json!("keep decisions"));

        // 4. Command Palette open, filter, move, select
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::CommandPalette,
            },
            &mut transport,
        );
        assert!(state.render_app_html().contains("eps-palette"));
        state.handle_ui_event(
            UiEvent::UpdatePaletteQuery {
                query: "toggle theme".to_owned(),
            },
            &mut transport,
        );
        let items = build_palette_items(&state, &state.palette_query);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].action, PaletteAction::ToggleTheme);
        state.handle_ui_event(UiEvent::PaletteSelect { index: None }, &mut transport);
        assert_eq!(state.active_modal, ActiveModal::None);
        assert_eq!(state.theme, ThemeMode::Light);

        // 5. Uninitialized User Agent click dispatches `user_agent.init` with required `server_id`
        state.handle_ui_event(UiEvent::OpenUserAgent, &mut transport);
        let ua_reqs = transport.drain_outgoing_requests();
        assert_eq!(ua_reqs.len(), 1);
        assert_eq!(ua_reqs[0].method, "user_agent.init");
        assert_eq!(ua_reqs[0].params["server_id"], json!("local"));
    }

    #[test]
    fn wasm_bridge_auto_subscribes_after_session_create_and_user_agent_init() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();

        bridge
            .handle_ui_event_str(
                r#"{"type":"create_session","workspace_path":"/tmp/new-ws","title":"Fresh"}"#,
            )
            .expect("create_session event");
        let reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).expect("reqs");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "session.create");
        assert_eq!(reqs[0].params["workspace_path"], json!("/tmp/new-ws"));

        let resp = ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({
                "session_id": "sess-fresh",
                "title": "Fresh",
                "workspace_path": "/tmp/new-ws",
                "state": "idle"
            }),
        ));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&resp).unwrap())
            .expect("apply session.create response");

        let followups: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).expect("followups");
        assert_eq!(followups.len(), 1);
        assert_eq!(followups[0].method, "events.subscribe");
        assert_eq!(
            followups[0].params["scope"],
            json!(EventScope::Session(SessionId::from("sess-fresh")))
        );
        assert_eq!(
            bridge.state.active_session_id,
            Some(SessionId::from("sess-fresh"))
        );
    }

    // =========================================================================
    // Correctness Review Fix Round Regression Tests (MUST #1, #2, #3)
    // =========================================================================

    #[test]
    fn busy_submit_prompt_sends_effective_mode_steer_and_follow_up() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.hydrate_session(
            sample_meta("sess-busy", None),
            SessionState::Streaming,
            vec![],
            0,
        );

        // Selecting Steer mode while busy and submitting with Normal emits "steer" on the wire.
        state.handle_ui_event(
            UiEvent::SetPromptMode {
                mode: PromptMode::Steer,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "pivot immediately".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        let steer_reqs = transport.drain_outgoing_requests();
        assert_eq!(steer_reqs.len(), 1);
        assert_eq!(steer_reqs[0].method, "session.prompt");
        assert_eq!(steer_reqs[0].params["mode"], json!("steer"));
        assert_eq!(state.queued_prompts.last().unwrap().mode, PromptMode::Steer);

        // Selecting FollowUp (or Normal while busy) and submitting with Normal emits "follow_up".
        state.handle_ui_event(
            UiEvent::SetPromptMode {
                mode: PromptMode::FollowUp,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "run clippy next".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        let fu_reqs = transport.drain_outgoing_requests();
        assert_eq!(fu_reqs.len(), 1);
        assert_eq!(fu_reqs[0].method, "session.prompt");
        assert_eq!(fu_reqs[0].params["mode"], json!("follow_up"));
        assert_eq!(
            state.queued_prompts.last().unwrap().mode,
            PromptMode::FollowUp
        );
    }

    #[test]
    fn multi_swarm_jump_to_worker_and_palette_open_exact_swarm_coordinator() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        let make_roster = |sw: &str, sess: &str| {
            let mut members = BTreeMap::new();
            members.insert(
                "coordinator".to_owned(),
                SwarmMember {
                    name: "coordinator".to_owned(),
                    session_id: SessionId::from(sess),
                    state: MemberState::Working,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: format!("/tmp/{sw}"),
                    branch: Some("main".to_owned()),
                    parent: None,
                    spawned_by: None,
                    last_board_seq: 0,
                    depth: 0,
                    host_peer: None,
                },
            );
            SwarmRoster {
                swarm_id: SwarmId::from(sw),
                title: format!("Swarm {sw}"),
                base_repo_path: format!("/tmp/{sw}"),
                project: None,
                members,
                stall_timeout_ms: None,
                created_at_ms: 100,
            }
        };

        let roster_a = make_roster("swarm-a", "sess-coord-a");
        let roster_b = make_roster("swarm-b", "sess-coord-b");

        // Hydrate both swarms via swarm.list, with swarm-a active.
        state.bootstrap(&mut transport);
        let boot_reqs = transport.drain_outgoing_requests();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            boot_reqs[1].id.clone(),
            json!({ "swarms": [roster_a.clone(), roster_b.clone()] }),
        )));
        state.hydrate_swarm(roster_a, vec![], 0);
        assert_eq!(state.active_swarm_id, Some(SwarmId::from("swarm-a")));

        // Verify sidebar jump buttons include explicit data-swarm-id for both swarms.
        let html = state.render_app_html();
        assert!(html.contains(
            r#"data-action="jump-worker" data-swarm-id="swarm-a" data-member="coordinator""#
        ));
        assert!(html.contains(
            r#"data-action="jump-worker" data-swarm-id="swarm-b" data-member="coordinator""#
        ));

        // 1. Direct JumpToWorker specifying swarm-b opens sess-coord-b (NOT sess-coord-a).
        state.handle_ui_event(
            UiEvent::JumpToWorker {
                name: "coordinator".to_owned(),
                swarm_id: Some("swarm-b".to_owned()),
                host_peer: None,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        let opened: Vec<&RpcRequest> = reqs.iter().filter(|r| r.method == "session.open").collect();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].params["session_id"], json!("sess-coord-b"));

        // 2. Switch active swarm back to swarm-a and jump via Command Palette to swarm-b / coordinator.
        state.hydrate_swarm(make_roster("swarm-a", "sess-coord-a"), vec![], 0);
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::CommandPalette,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::UpdatePaletteQuery {
                query: "swarm-b / coordinator".to_owned(),
            },
            &mut transport,
        );
        let items = build_palette_items(&state, &state.palette_query);
        assert_eq!(items.len(), 1);
        state.handle_ui_event(UiEvent::PaletteSelect { index: None }, &mut transport);
        let pal_reqs = transport.drain_outgoing_requests();
        let pal_opened: Vec<&RpcRequest> = pal_reqs
            .iter()
            .filter(|r| r.method == "session.open")
            .collect();
        assert_eq!(pal_opened.len(), 1);
        assert_eq!(pal_opened[0].params["session_id"], json!("sess-coord-b"));
    }

    #[test]
    fn inspector_drawer_closes_cleanly_after_open_swarm_or_tree_view() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // OpenSwarm opens inspector with active_view == WebView::Swarm.
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-1".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let open_html = state.render_app_html();
        assert!(open_html.contains(r#"data-inspector-open="1""#));
        assert!(open_html.contains(r#"<aside class="eps-inspector""#));

        // ToggleInspector must actually close the drawer and reset active_view.
        state.handle_ui_event(UiEvent::ToggleInspector, &mut transport);
        assert!(!state.inspector_open);
        assert_eq!(state.active_view, WebView::Transcript);
        let closed_html = state.render_app_html();
        assert!(closed_html.contains(r#"data-inspector-open="0""#));
        assert!(closed_html.contains("is-inspector-collapsed"));
        assert!(!closed_html.contains(r#"<aside class="eps-inspector""#));

        // SwitchView(Tree) followed by SetInspectorOpen { open: false } also closes cleanly.
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Tree,
            },
            &mut transport,
        );
        assert!(
            state
                .render_app_html()
                .contains(r#"data-inspector-open="1""#)
        );
        state.handle_ui_event(UiEvent::SetInspectorOpen { open: false }, &mut transport);
        assert!(!state.inspector_open);
        assert_eq!(state.active_view, WebView::Transcript);
        let tree_closed_html = state.render_app_html();
        assert!(tree_closed_html.contains(r#"data-inspector-open="0""#));
        assert!(!tree_closed_html.contains(r#"<aside class="eps-inspector""#));
    }

    fn sample_approval(
        id: &str,
        requester_label: &str,
        op_summary: &str,
        tier: NodeTrustTier,
        status: ApprovalStatus,
    ) -> ApprovalRecord {
        let req = RemoteDispatchRequest {
            dispatch_id: format!("disp-{id}"),
            requester_peer: PeerId::from("peer-dev-1"),
            target_peer: PeerId::from("peer-laptop"),
            swarm_id: SwarmId::from("sw-mesh"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-mesh"),
                project: ProjectSlug::from("epsilon"),
                member_name: "remote-worker".to_owned(),
                brief: "Run verification suite".to_owned(),
                model: Some(ModelConfig::new("gemini-4-neon")),
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: 10_000,
            expires_at_ms: 310_000,
            payload_sha256_hex: "aa".repeat(32),
            signature_hex: "bb".repeat(64),
        };
        ApprovalRecord {
            approval_id: id.to_owned(),
            dispatch_id: req.dispatch_id.clone(),
            requester_peer: req.requester_peer.clone(),
            requester_label: requester_label.to_owned(),
            requester_tier: tier,
            swarm_id: req.swarm_id.clone(),
            project: req.project.clone(),
            op_summary: op_summary.to_owned(),
            payload_sha256_hex: req.payload_sha256_hex.clone(),
            request: req,
            status,
            created_at_ms: 10_000,
            expires_at_ms: 310_000,
            decided_at_ms: None,
            decided_by: None,
        }
    }

    #[test]
    fn mesh_gateway_snapshot_hydrates_multi_node_projects_node_pills_and_remote_proxy_session_open()
    {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs[6].method, "mesh.gateway.snapshot");

        let mut local_members = BTreeMap::new();
        local_members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-local-coord"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/repo".to_owned(),
                branch: Some("main".to_owned()),
                spawned_by: None,
                parent: None,
                depth: 0,
                last_board_seq: 1,
                host_peer: None,
            },
        );
        local_members.insert(
            "gpu-worker".to_owned(),
            SwarmMember {
                name: "gpu-worker".to_owned(),
                session_id: SessionId::from("sess-remote-gpu"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/srv/repo".to_owned(),
                branch: Some("feat/gpu".to_owned()),
                spawned_by: Some("coordinator".to_owned()),
                parent: Some("coordinator".to_owned()),
                depth: 1,
                last_board_seq: 1,
                host_peer: Some(PeerId::from("peer-dev")),
            },
        );
        let local_swarm = SwarmRoster {
            swarm_id: SwarmId::from("sw-hybrid"),
            title: "Hybrid Mesh Swarm".to_owned(),
            base_repo_path: "/repo".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members: local_members,
            stall_timeout_ms: None,
            created_at_ms: 100,
        };

        let mut remote_members = BTreeMap::new();
        remote_members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-dev-only"),
                state: MemberState::Waiting,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/srv/other".to_owned(),
                branch: None,
                spawned_by: None,
                parent: None,
                depth: 0,
                last_board_seq: 0,
                host_peer: None,
            },
        );
        let remote_swarm = SwarmRoster {
            swarm_id: SwarmId::from("sw-remote-only"),
            title: "Remote Build Swarm".to_owned(),
            base_repo_path: "/srv/other".to_owned(),
            project: Some(ProjectSlug::from("infra")),
            members: remote_members,
            stall_timeout_ms: None,
            created_at_ms: 200,
        };

        let snapshot = MeshGatewaySnapshot {
            local_peer_id: PeerId::from("peer-laptop"),
            nodes: vec![
                GatewayNodeSnapshot {
                    peer_id: PeerId::from("peer-laptop"),
                    label: "laptop".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: true,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![ProjectRecord {
                        slug: ProjectSlug::from("epsilon"),
                        title: "Epsilon Core".to_owned(),
                        repo_path: "/repo".to_owned(),
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: Some(TokenBudget {
                            max_total_tokens: Some(100_000),
                            max_prompt_tokens: None,
                            max_output_tokens: None,
                            spent_prompt_tokens: 15_000,
                            spent_output_tokens: 10_000,
                            spent_total_tokens: 25_000,
                        }),
                        mcp_config_path: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        created_at_ms: 1,
                        updated_at_ms: 2,
                    }],
                    swarms: vec![local_swarm],
                    sessions: vec![],
                    last_refreshed_ms: Some(1_000),
                },
                GatewayNodeSnapshot {
                    peer_id: PeerId::from("peer-dev"),
                    label: "dev-server".to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    is_local: false,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![ProjectRecord {
                        slug: ProjectSlug::from("infra"),
                        title: "Infra Tools".to_owned(),
                        repo_path: "/srv/other".to_owned(),
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        created_at_ms: 1,
                        updated_at_ms: 2,
                    }],
                    swarms: vec![remote_swarm],
                    sessions: vec![],
                    last_refreshed_ms: Some(1_000),
                },
            ],
            budgets: vec![CrossNodeBudgetSummary {
                project: ProjectSlug::from("epsilon"),
                local_spent_total: 25_000,
                local_cap_total: Some(100_000),
                aggregate_spent_total: 62_000,
                per_node: vec![
                    ProjectSpendReport {
                        peer_id: PeerId::from("peer-laptop"),
                        peer_label: "laptop".to_owned(),
                        project: ProjectSlug::from("epsilon"),
                        spent_prompt_tokens: 15_000,
                        spent_output_tokens: 10_000,
                        spent_total_tokens: 25_000,
                        local_cap_total_tokens: Some(100_000),
                        reported_at_ms: 1_000,
                    },
                    ProjectSpendReport {
                        peer_id: PeerId::from("peer-dev"),
                        peer_label: "dev-server".to_owned(),
                        project: ProjectSlug::from("epsilon"),
                        spent_prompt_tokens: 20_000,
                        spent_output_tokens: 17_000,
                        spent_total_tokens: 37_000,
                        local_cap_total_tokens: None,
                        reported_at_ms: 1_000,
                    },
                ],
            }],
            pending_approvals_count: 1,
        };

        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[6].id.clone(),
            serde_json::to_value(snapshot).unwrap(),
        )));

        let html = state.render_app_html();
        assert!(
            !html.contains(r#"style=""#),
            "zero inline style= attributes"
        );
        assert!(html.contains("laptop"));
        assert!(html.contains("dev-server"));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("Infra Tools"));
        assert!(html.contains("25.0k / 100.0k (25%)"));
        assert!(html.contains("mesh total: 62.0k"));
        assert!(html.contains(r#"class="eps-node-pill""#));
        assert!(html.contains("gpu-worker"));

        // Clicking remote proxy worker emits `mesh.gateway.proxy` (`session.open`) instead of local `session.open`.
        state.handle_ui_event(
            UiEvent::JumpToWorker {
                name: "gpu-worker".to_owned(),
                swarm_id: Some("sw-hybrid".to_owned()),
                host_peer: None,
            },
            &mut transport,
        );
        let jump_reqs = transport.drain_outgoing_requests();
        let proxy_req = jump_reqs
            .iter()
            .find(|r| r.method == "mesh.gateway.proxy")
            .expect("must emit mesh.gateway.proxy for remote proxy worker");
        assert!(
            !jump_reqs.iter().any(|r| r.method == "session.open"),
            "must NOT send local session.open for remote worker"
        );
        assert_eq!(proxy_req.params["peer_id"], "peer-dev");
        assert_eq!(proxy_req.params["method"], "session.open");
        assert_eq!(proxy_req.params["params"]["session_id"], "sess-remote-gpu");

        // Hydrate proxy response -> read-only banner + remote transcript rendered.
        let remote_entry = SessionEntry {
            id: EntryId::from("e-rem-1"),
            parent_id: None,
            ts_ms: 1_500,
            kind: EntryKind::UserMessage {
                text: "Remote GPU benchmark".to_owned(),
                mode: PromptMode::Normal,
            },
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            proxy_req.id.clone(),
            json!({
                "peer_id": "peer-dev",
                "method": "session.open",
                "result": {
                    "meta": sample_meta("sess-remote-gpu", Some("e-rem-1")),
                    "state": "idle",
                    "entries": [remote_entry],
                    "latest_seq": 3
                }
            }),
        )));

        let remote_html = state.render_app_html();
        assert!(remote_html.contains("Viewing remote session on <strong>dev-server</strong>"));
        assert!(remote_html.contains("read-only"));
        assert!(remote_html.contains("Remote GPU benchmark"));
        assert!(!remote_html.contains(r#"style=""#));

        // Submitting a normal prompt on a remote read-only view fails closed without sending local session.prompt.
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "should not send".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        assert!(transport.drain_outgoing_requests().is_empty());
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("read-only"))
        );

        // Switching back to a local session clears the read-only banner.
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-local-coord".to_owned(),
            },
            &mut transport,
        );
        assert!(state.remote_session_view.is_none());
        let local_html = state.render_app_html();
        assert!(!local_html.contains("Viewing remote session on"));
    }

    #[test]
    fn attention_inbox_tab_approval_cards_decisions_and_strict_xss_escaping() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs[7].method, "inbox.list");

        let xss_pending = sample_approval(
            "appr-xss-1",
            r#"dev"><script>alert(1)</script>"#,
            r#"spawn_member:<img src=x onerror=alert(2)>"#,
            NodeTrustTier::DevServer,
            ApprovalStatus::Pending,
        );
        let denied_rec = sample_approval(
            "appr-done-2",
            "ephemeral-vm",
            "kill_member:worker-9",
            NodeTrustTier::EphemeralVm,
            ApprovalStatus::Denied,
        );
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[7].id.clone(),
            json!({
                "approvals": [xss_pending, denied_rec],
                "pending_count": 1
            }),
        )));

        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Inbox,
            },
            &mut transport,
        );
        let tab_reqs = transport.drain_outgoing_requests();
        assert_eq!(tab_reqs.len(), 1);
        assert_eq!(tab_reqs[0].method, "inbox.list");

        let html = state.render_app_html();
        assert!(!html.contains(r#"style=""#));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(2)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(2)&gt;"));
        assert!(html.contains("Attention Inbox"));
        assert!(html.contains("is-amber"));
        assert!(html.contains("DevServer"));
        assert!(html.contains("Approve Once"));
        // Decided approvals (`ApprovalStatus::Denied`) live under the Resolved filter ([D83]).
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Resolved,
            },
            &mut transport,
        );
        let resolved_html = state.render_app_html();
        assert!(resolved_html.contains("EphemeralVm"));
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::AllOpen,
            },
            &mut transport,
        );
        assert!(html.contains("Approve for Swarm"));
        assert!(html.contains("Deny"));

        // Approve Once -> emits `inbox.approve` with `mode: "once"`
        state.handle_ui_event(
            UiEvent::ApproveInbox {
                approval_id: "appr-xss-1".to_owned(),
                for_swarm: false,
            },
            &mut transport,
        );
        let once_reqs = transport.drain_outgoing_requests();
        assert_eq!(once_reqs.len(), 1);
        assert_eq!(once_reqs[0].method, "inbox.approve");
        assert_eq!(
            once_reqs[0].params,
            json!({ "approval_id": "appr-xss-1", "mode": "once" })
        );

        // Approve for Swarm -> emits `inbox.approve` with `mode: "swarm"`
        state.handle_ui_event(
            UiEvent::ApproveInbox {
                approval_id: "appr-xss-1".to_owned(),
                for_swarm: true,
            },
            &mut transport,
        );
        let swarm_reqs = transport.drain_outgoing_requests();
        assert_eq!(swarm_reqs.len(), 1);
        assert_eq!(swarm_reqs[0].method, "inbox.approve");
        assert_eq!(
            swarm_reqs[0].params,
            json!({ "approval_id": "appr-xss-1", "mode": "swarm" })
        );

        // Deny -> emits `inbox.deny` and triggers follow-up inbox + swarm + gateway refresh on response
        state.handle_ui_event(
            UiEvent::DenyInbox {
                approval_id: "appr-xss-1".to_owned(),
                reason: Some("unexpected host".to_owned()),
            },
            &mut transport,
        );
        let deny_reqs = transport.drain_outgoing_requests();
        assert_eq!(deny_reqs.len(), 1);
        assert_eq!(deny_reqs[0].method, "inbox.deny");
        assert_eq!(
            deny_reqs[0].params,
            json!({ "approval_id": "appr-xss-1", "reason": "unexpected host" })
        );

        let mut updated = sample_approval(
            "appr-xss-1",
            "dev-server",
            "spawn_member:remote-worker",
            NodeTrustTier::DevServer,
            ApprovalStatus::Denied,
        );
        updated.decided_at_ms = Some(15_000);
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            deny_reqs[0].id.clone(),
            json!({ "approval": updated }),
        )));
        assert_eq!(state.inbox_pending_count, 0);
        state.flush_followups(&mut transport);
        let followups: Vec<String> = transport
            .drain_outgoing_requests()
            .into_iter()
            .map(|r| r.method)
            .collect();
        assert_eq!(
            followups,
            vec!["inbox.list", "swarm.list", "mesh.gateway.snapshot"]
        );
    }

    #[test]
    fn solo_to_swarm_promotion_via_modal_slash_command_and_palette() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-7"),
            title: Some("Solo Spike".to_owned()),
            workspace_path: "/repo".to_owned(),
            state: SessionState::Idle,
            model: Some(ModelConfig::new("gemini-4-neon")),
            swarm_id: None,
            agent_name: None,
        });
        state.hydrate_session(
            sample_meta("sess-solo-7", None),
            SessionState::Idle,
            vec![],
            0,
        );

        // Sidebar renders subtle Promote button on solo session.
        let sidebar_html = state.render_app_html();
        assert!(sidebar_html.contains(r#"data-action="open-promote-modal""#));
        assert!(sidebar_html.contains(r#"data-session-id="sess-solo-7""#));
        assert!(!sidebar_html.contains(r#"style=""#));

        // Command Palette includes Attention Inbox, Refresh Mesh Nodes, and Promote Session to Swarm.
        let palette = build_palette_items(&state, "");
        assert!(palette.iter().any(|p| p.title == "Open Attention Inbox"));
        assert!(palette.iter().any(|p| p.title == "Refresh Mesh Nodes"));
        assert!(
            palette
                .iter()
                .any(|p| p.title == "Promote Session to Swarm")
        );

        // Open Promote modal -> renders PromoteSession modal form.
        state.handle_ui_event(
            UiEvent::OpenPromoteModal {
                session_id: Some("sess-solo-7".to_owned()),
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::PromoteSession);
        let modal_html = state.render_app_html();
        assert!(modal_html.contains("Promote Solo Session to Swarm"));
        assert!(modal_html.contains(r#"data-action="promote-session""#));
        assert!(modal_html.contains("sess-solo-7"));

        // Submit PromoteSession modal -> emits exact `session.promote` RPC.
        state.handle_ui_event(
            UiEvent::PromoteSession {
                session_id: SessionId::from("sess-solo-7"),
                swarm_id: SwarmId::from("sw-promoted"),
                title: Some("Promoted Spike".to_owned()),
                project: Some(ProjectSlug::from("epsilon")),
            },
            &mut transport,
        );
        let promote_reqs = transport.drain_outgoing_requests();
        assert_eq!(promote_reqs.len(), 1);
        assert_eq!(promote_reqs[0].method, "session.promote");
        assert_eq!(
            promote_reqs[0].params,
            json!({
                "session_id": "sess-solo-7",
                "swarm_id": "sw-promoted",
                "title": "Promoted Spike",
                "project": "epsilon"
            })
        );

        // Response hydrates promoted swarm, retires solo session, and opens coordinator.
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-solo-7"),
                state: MemberState::Waiting,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/repo".to_owned(),
                branch: None,
                spawned_by: None,
                parent: None,
                depth: 0,
                last_board_seq: 0,
                host_peer: None,
            },
        );
        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-promoted"),
            title: "Promoted Spike".to_owned(),
            base_repo_path: "/repo".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members,
            stall_timeout_ms: None,
            created_at_ms: 500,
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            promote_reqs[0].id.clone(),
            json!({
                "swarm_id": "sw-promoted",
                "coordinator_session_id": "sess-solo-7",
                "preserved_entries": 4,
                "roster": roster
            }),
        )));
        assert_eq!(state.active_swarm_id, Some(SwarmId::from("sw-promoted")));
        assert!(state.sessions.is_empty());
        state.flush_followups(&mut transport);
        let follow_methods: Vec<String> = transport
            .drain_outgoing_requests()
            .into_iter()
            .map(|r| r.method)
            .collect();
        assert!(follow_methods.contains(&"swarm.status".to_owned()));
        assert!(follow_methods.contains(&"session.open".to_owned()));

        // `/promote <swarm-id> [title]` composer slash command also emits `session.promote`.
        state.hydrate_session(
            sample_meta("sess-solo-8", None),
            SessionState::Idle,
            vec![],
            0,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "/promote sw-slash Delivery Swarm".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        let slash_reqs = transport.drain_outgoing_requests();
        assert_eq!(slash_reqs.len(), 1);
        assert_eq!(slash_reqs[0].method, "session.promote");
        assert_eq!(
            slash_reqs[0].params,
            json!({
                "session_id": "sess-solo-8",
                "swarm_id": "sw-slash",
                "title": "Delivery Swarm"
            })
        );
    }

    #[test]
    fn wasm_host_bridge_pairs_rendezvous_without_dom_secret_echo_and_seals_signed_approval() {
        use epsilon_proto::{
            ApprovalDecisionKind, MobilePairingBundle, MobileRendezvousMessage, RendezvousEnvelope,
        };

        let mut bridge = WasmHostBridge::default();
        bridge.init();

        let key_hex = "0123456789abcdef".repeat(4);
        let owner_seed_hex = "de".repeat(32);
        let bundle = MobilePairingBundle {
            version: 1,
            rendezvous_url: "https://rendezvous.example.invalid".to_owned(),
            swarm_id: SwarmId::from("sw-mobile-1"),
            target_peer_id: PeerId::from("peer_laptop_01"),
            swarm_key_hex: key_hex.clone(),
        };
        let uri = bundle.to_pairing_uri().expect("pairing uri");

        // Pairing via #fragment URI succeeds and closes modal.
        bridge
            .configure_rendezvous_pairing_str(&uri)
            .expect("configure pairing");
        let html = bridge.render_html_buf().to_owned();
        assert!(html.contains("Zero-Knowledge Rendezvous"));
        assert!(!html.contains(&key_hex));
        assert!(!html.contains("style="));

        // Opening PairMobile modal renders offline SVG QR card with ZERO secret echo or inline styles.
        bridge
            .handle_ui_event_str(r#"{"type":"open_modal","modal":"pair_mobile"}"#)
            .expect("open pair_mobile modal");
        let modal_html = bridge.render_html_buf().to_owned();
        assert!(modal_html.contains("Pair Mobile / Rendezvous"));
        assert!(modal_html.contains(r#"<svg class="eps-pair-qr""#));
        assert!(!modal_html.contains(&key_hex));
        assert!(!modal_html.contains("style="));

        // Sealing without fresh nonce fails closed.
        let seal_req = json!({
            "owner_secret_key_hex": owner_seed_hex,
            "approval_id": "appr-99",
            "dispatch_id": "disp-99",
            "payload_sha256_hex": "aa".repeat(32),
            "target_peer_id": "peer_laptop_01",
            "decision": "approve_once",
            "issued_at_ms": 10_000,
            "expires_at_ms": 70_000,
            "now_ms": 12_000
        })
        .to_string();
        assert_eq!(
            bridge.seal_mobile_approval_decision_str(&seal_req),
            Err(ABI_ERR_CRYPTO)
        );

        // Push bad-length nonce fails closed; valid 12-byte nonce succeeds.
        assert_eq!(bridge.push_entropy_nonce(&[1, 2, 3]), Err(ABI_ERR_CRYPTO));
        bridge
            .push_entropy_nonce(&[11, 22, 33, 44, 55, 66, 77, 88, 99, 100, 111, 122])
            .expect("push 12-byte nonce");

        let sealed = bridge
            .seal_mobile_approval_decision_str(&seal_req)
            .expect("seal approval")
            .to_owned();
        assert!(!sealed.contains("appr-99"));
        assert!(!sealed.contains("disp-99"));
        assert!(!sealed.contains(&owner_seed_hex));
        assert!(!sealed.contains(&key_hex));

        // Decrypting via active codec recovers the signed decision verbatim.
        let env: RendezvousEnvelope = serde_json::from_str(&sealed).expect("parse sealed env");
        let opened = bridge
            .rendezvous_codec()
            .expect("active codec")
            .open_message(&env)
            .expect("open sealed message");
        match opened {
            MobileRendezvousMessage::ApprovalDecision(dec) => {
                assert_eq!(dec.approval_id, "appr-99");
                assert_eq!(dec.dispatch_id, "disp-99");
                assert_eq!(dec.decision, ApprovalDecisionKind::ApproveOnce);
                assert!(WasmOwnerKeyPair::verify_signature(
                    &dec.owner_public_key_hex,
                    &dec.canonical_bytes(),
                    &dec.signature_hex
                ));
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // Disconnect clears pairing and drops codec.
        bridge
            .handle_ui_event_str(r#"{"type":"disconnect_rendezvous"}"#)
            .expect("disconnect");
        assert!(bridge.rendezvous_codec().is_none());
        assert!(bridge.state.rendezvous_pairing.is_none());
    }

    #[test]
    fn malformed_pairing_uris_never_echo_secrets_in_errors_or_rendered_dom() {
        use epsilon_proto::MobilePairingBundle;

        let key_hex = "9a8b7c6d5e4f3021".repeat(4);
        let malformed_inputs = [
            // Missing `=` in fragment segment carrying secret key
            format!("epsilon-pair://v1#url=https%3A%2F%2Frendezvous.example.invalid&{key_hex}"),
            // Transposed key_hex=key (unknown parameter name is the secret!)
            format!(
                "epsilon-pair://v1#url=https%3A%2F%2Frendezvous.example.invalid&swarm=sw&target=peer&{key_hex}=key"
            ),
            // Bad prefix containing secret
            format!("epsilon-pair://v2/{key_hex}#url=https%3A%2F%2Frendezvous.example.invalid"),
            // Secret pasted into target_peer_id with invalid char
            format!(
                "epsilon-pair://v1#url=https%3A%2F%2Frendezvous.example.invalid&swarm=sw&target={key_hex}!&key={key_hex}"
            ),
        ];

        let mut bridge = WasmHostBridge::default();
        bridge.init();

        for bad in &malformed_inputs {
            let err = MobilePairingBundle::from_pairing_uri(bad)
                .expect_err("malformed pairing URI must fail closed");
            assert!(
                !err.contains(&key_hex),
                "from_pairing_uri error leaked secret key: {err}"
            );

            assert!(bridge.configure_rendezvous_pairing_str(bad).is_err());
            let html = bridge.render_html_buf().to_owned();
            assert!(
                !html.contains(&key_hex),
                "rendered DOM echoed secret key on malformed raw URI"
            );

            let wrapped_json = json!({ "pairing_uri": bad }).to_string();
            assert!(
                bridge
                    .configure_rendezvous_pairing_str(&wrapped_json)
                    .is_err()
            );
            let html_json = bridge.render_html_buf().to_owned();
            assert!(
                !html_json.contains(&key_hex),
                "rendered DOM echoed secret key on malformed JSON pairing_uri"
            );
        }
    }

    #[test]
    fn mesh_list_triggers_initial_remote_gateway_refresh_only_when_active_peers_exist() {
        let make_peer = |peer_id: &str, label: &str, revoked: bool| PeerRecord {
            peer_id: PeerId::from(peer_id),
            label: label.to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            cert: SignedNodeCert {
                claims: NodeCertClaims {
                    cert_id: format!("cert-{label}"),
                    peer_id: PeerId::from(peer_id),
                    label: label.to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    can_enroll_ephemeral: false,
                    allowed_projects: Vec::new(),
                    issued_at_ms: 1_000,
                    expires_at_ms: 9_000_000,
                    delegation_depth: 0,
                    issuer_cert_id: None,
                },
                issuer_public_key_hex: "aa".repeat(32),
                signature_hex: "bb".repeat(64),
                delegation_chain: None,
            },
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked,
            enrolled_by_cert_id: None,
            paired_at_ms: 1_000,
            last_seen_ms: Some(2_000),
        };

        // 1. Solo node (`mesh.list` returns 0 active peers) must NOT enqueue `refresh_remote: true`.
        let mut solo_state = WebUiState::new();
        let mut solo_tx = QueueTransport::default();
        solo_state.bootstrap(&mut solo_tx);
        let solo_boot = solo_tx.drain_outgoing_requests();
        assert_eq!(solo_boot[8].method, "mesh.list");
        solo_state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            solo_boot[8].id.clone(),
            json!({ "peers": [] }),
        )));
        solo_state.flush_followups(&mut solo_tx);
        assert!(
            solo_tx.drain_outgoing_requests().is_empty(),
            "solo node must not enqueue refresh_remote: true"
        );

        // 2. Revoked-only peer must also NOT enqueue `refresh_remote: true`.
        let mut revoked_state = WebUiState::new();
        let mut revoked_tx = QueueTransport::default();
        revoked_state.bootstrap(&mut revoked_tx);
        let revoked_boot = revoked_tx.drain_outgoing_requests();
        revoked_state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            revoked_boot[8].id.clone(),
            json!({ "peers": [make_peer(&"cc".repeat(32), "revoked-dev", true)] }),
        )));
        revoked_state.flush_followups(&mut revoked_tx);
        assert!(
            revoked_tx.drain_outgoing_requests().is_empty(),
            "revoked peers must not trigger remote gateway refresh"
        );

        // 3. Paired node (`mesh.list` returns 1 active remote peer) MUST enqueue
        //    `mesh.gateway.snapshot { refresh_remote: true }` ONCE automatically on connect.
        let mut paired_state = WebUiState::new();
        let mut paired_tx = QueueTransport::default();
        paired_state.bootstrap(&mut paired_tx);
        let paired_boot = paired_tx.drain_outgoing_requests();
        assert_eq!(paired_boot[6].method, "mesh.gateway.snapshot");
        assert_eq!(paired_boot[6].params, json!({ "refresh_remote": false }));
        assert_eq!(paired_boot[8].method, "mesh.list");

        let active_peer = make_peer(&"dd".repeat(32), "studio-dev", false);
        paired_state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            paired_boot[8].id.clone(),
            json!({ "peers": [active_peer.clone()] }),
        )));
        paired_state.flush_followups(&mut paired_tx);
        let followups = paired_tx.drain_outgoing_requests();
        assert_eq!(followups.len(), 1);
        assert_eq!(followups[0].method, "mesh.gateway.snapshot");
        assert_eq!(followups[0].params, json!({ "refresh_remote": true }));

        // 4. Subsequent `mesh.list` on the SAME connection must NOT duplicate the auto-refresh.
        paired_state
            .dispatch_action(WebAction::ListMeshPeers, &mut paired_tx)
            .expect("list mesh peers");
        let second_list = paired_tx.drain_outgoing_requests();
        paired_state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            second_list[0].id.clone(),
            json!({ "peers": [active_peer.clone()] }),
        )));
        paired_state.flush_followups(&mut paired_tx);
        assert!(
            paired_tx.drain_outgoing_requests().is_empty(),
            "subsequent mesh.list on same connection must not re-trigger initial auto-refresh"
        );

        // 5. After disconnect + reconnect, the guard resets so the next `mesh.list` refreshes once.
        paired_state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Disconnected {
                    reason: "network drop".to_owned(),
                },
            },
            &mut paired_tx,
        );
        paired_state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut paired_tx,
        );
        let _ = paired_tx.drain_outgoing_requests();
        paired_state
            .dispatch_action(WebAction::ListMeshPeers, &mut paired_tx)
            .expect("list mesh peers after reconnect");
        let after_reconnect = paired_tx.drain_outgoing_requests();
        paired_state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            after_reconnect[0].id.clone(),
            json!({ "peers": [active_peer] }),
        )));
        paired_state.flush_followups(&mut paired_tx);
        let reconnect_followups = paired_tx.drain_outgoing_requests();
        assert_eq!(reconnect_followups.len(), 1);
        assert_eq!(reconnect_followups[0].method, "mesh.gateway.snapshot");
        assert_eq!(
            reconnect_followups[0].params,
            json!({ "refresh_remote": true })
        );
    }

    #[test]
    fn d72_light_dark_theme_data_attr_and_zero_raw_hex_peer_ids_in_default_ui() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let raw_hex_peer = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

        let dark_html = state.render_app_html();
        assert!(dark_html.contains(r#"data-theme="dark""#));
        assert!(dark_html.contains("theme-dark"));
        assert!(dark_html.contains(r#"data-diagnostics-open="0""#));
        assert!(!dark_html.contains("eps-diagnostics-drawer"));
        assert!(!dark_html.contains(r#"style=""#));

        state.handle_ui_event(UiEvent::ToggleTheme, &mut transport);
        let light_html = state.render_app_html();
        assert!(light_html.contains(r#"data-theme="light""#));
        assert!(light_html.contains("theme-light"));

        // Hydrate a gateway snapshot with a raw 64-char hex PeerId; default UI must never leak it.
        state.local_peer_id = Some(PeerId::from("local-peer"));
        state.mesh_nodes.push(GatewayNodeSnapshot {
            peer_id: PeerId::from(raw_hex_peer),
            label: "build-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            is_local: false,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: vec![],
            swarms: vec![],
            sessions: vec![],
            last_refreshed_ms: Some(1_000),
        });
        state
            .peer_labels
            .insert(PeerId::from(raw_hex_peer), "build-server".to_owned());

        let default_html = state.render_app_html();
        assert!(default_html.contains("build-server"));
        assert!(
            !default_html.contains(raw_hex_peer),
            "default UI must never expose raw 64-char hex PeerIds"
        );
        assert!(!default_html.contains(r#"style=""#));
    }

    #[test]
    fn d72_diagnostics_drawer_hidden_by_default_opens_via_ui_slash_palette_and_escapes_xss() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Boot must NOT emit diagnostics RPCs and drawer is strictly hidden.
        state.bootstrap(&mut transport);
        let boot_reqs = transport.drain_outgoing_requests();
        assert!(!boot_reqs.iter().any(|r| r.method == "daemon.info"));
        assert!(!boot_reqs.iter().any(|r| r.method == "mesh.status"));
        assert!(!boot_reqs.iter().any(|r| r.method == "policy.get"));
        assert!(!boot_reqs.iter().any(|r| r.method == "mesh.budget.summary"));
        assert!(!state.diagnostics_open);
        assert!(!state.render_app_html().contains("eps-diagnostics-drawer"));

        // Open via /diagnostics slash command -> emits exact 4 diagnostics RPCs.
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "/diagnostics".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        assert!(state.diagnostics_open);
        let diag_reqs = transport.drain_outgoing_requests();
        let methods: Vec<&str> = diag_reqs.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(
            methods,
            vec![
                "daemon.info",
                "mesh.status",
                "policy.get",
                "mesh.budget.summary"
            ]
        );

        // Hydrate responses with XSS payloads and verify strict escaping + zero inline styles.
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            diag_reqs[0].id.clone(),
            json!({
                "pid": 4242,
                "home_dir": "/home/owner/.epsilon",
                "socket_path": "/home/owner/.epsilon/daemon.sock",
                "sessions_count": 3,
                "swarms_count": 2,
                "tasks_count": 1,
                "schedules_count": 0,
                "latest_seq": 99,
                "default_model": "gemini-4-neon<script>bad()</script>",
                "model_configured": true,
                "model_auth_error": null,
                "draining": false,
                "active_turns": 1,
                "running_tasks": 1,
                "iroh_relay_mode": "default"
            }),
        )));
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            diag_reqs[1].id.clone(),
            json!({
                "peer_id": "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
                "initialized": true,
                "has_root_ca": true,
                "iroh_listening": true,
                "iroh_relay_mode": "custom",
                "relay_url": "https://relay.example/<img src=x onerror=alert(1)>",
                "bound_addrs": ["127.0.0.1:4433"],
                "peer_count": 2,
                "revoked_count": 0
            }),
        )));
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            diag_reqs[2].id.clone(),
            json!({
                "policy": {
                    "default_unknown": "off",
                    "default_dev_server": "ask",
                    "default_ephemeral_vm": "off",
                    "per_project": {},
                    "per_peer": {},
                    "max_dispatch_ttl_ms": 600000,
                    "max_concurrent_remote_workers": 4
                },
                "local_tier": "owner_device",
                "path": "/home/owner/.epsilon/policy.json"
            }),
        )));
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            diag_reqs[3].id.clone(),
            json!({ "budgets": [] }),
        )));
        state.record_diagnostic_error("mesh.status", Some(-32001), "<b>relay timeout</b>");

        let html = state.render_app_html();
        assert!(html.contains("eps-diagnostics-drawer"));
        assert!(html.contains("4242"));
        assert!(html.contains("abcd1234…1234"));
        assert!(!html.contains("<script>bad()"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>relay timeout</b>"));
        assert!(html.contains("&lt;b&gt;relay timeout&lt;/b&gt;"));
        assert!(!html.contains(r#"style=""#));

        // Clear diagnostic errors works cleanly.
        state.handle_ui_event(UiEvent::ClearDiagnosticErrors, &mut transport);
        assert!(state.recent_rpc_errors.is_empty());

        // Close & reopen via Command Palette "Diagnostics" item.
        state.handle_ui_event(UiEvent::CloseDiagnostics, &mut transport);
        assert!(!state.diagnostics_open);
        let palette = build_palette_items(&state, "diagnostics");
        assert!(
            palette
                .iter()
                .any(|item| item.action == PaletteAction::OpenDiagnostics)
        );
    }

    #[test]
    fn bug83_node_scoped_swarm_key_keeps_duplicate_local_and_remote_self_host_swarms_independent() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let boot_reqs = transport.drain_outgoing_requests();
        let gw_req = boot_reqs
            .iter()
            .find(|r| r.method == "mesh.gateway.snapshot")
            .expect("bootstrap emits mesh.gateway.snapshot");

        let local_peer = PeerId::from("peer-laptop-local");
        let remote_peer = PeerId::from("peer-server-remote");

        // Local node has an old paused swarm named `self-host` (unassigned project)
        let mut local_members = BTreeMap::new();
        local_members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-local-old"),
                state: MemberState::Stopped,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/Users/owner/src/epsilon".to_owned(),
                branch: None,
                spawned_by: None,
                parent: None,
                host_peer: None,
                depth: 0,
                last_board_seq: 0,
            },
        );
        let local_self_host = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Local Old Self-Host".to_owned(),
            base_repo_path: "/Users/owner/src/epsilon".to_owned(),
            project: None,
            created_at_ms: 1,
            stall_timeout_ms: None,
            members: local_members,
        };

        // Remote node has the LIVE running swarm ALSO named `self-host` under project `epsilon`!
        let mut remote_members = BTreeMap::new();
        remote_members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-remote-live"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/home/owner/src/epsilon".to_owned(),
                branch: None,
                spawned_by: None,
                parent: None,
                host_peer: Some(remote_peer.clone()),
                depth: 0,
                last_board_seq: 0,
            },
        );
        remote_members.insert(
            "ui-director".to_owned(),
            SwarmMember {
                name: "ui-director".to_owned(),
                session_id: SessionId::from("sess-remote-ui"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/home/owner/src/.epsilon-worktrees/epsilon/ui-director".to_owned(),
                branch: Some("epsilon/ui-director".to_owned()),
                spawned_by: Some("coordinator".to_owned()),
                parent: Some("coordinator".to_owned()),
                host_peer: Some(remote_peer.clone()),
                depth: 1,
                last_board_seq: 0,
            },
        );
        let remote_self_host = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Live Server Self-Host".to_owned(),
            base_repo_path: "/home/owner/src/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            created_at_ms: 10,
            stall_timeout_ms: None,
            members: remote_members,
        };

        let snapshot = MeshGatewaySnapshot {
            local_peer_id: local_peer.clone(),
            nodes: vec![
                GatewayNodeSnapshot {
                    peer_id: local_peer,
                    label: "laptop".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: true,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![],
                    swarms: vec![local_self_host],
                    sessions: vec![],
                    last_refreshed_ms: Some(100),
                },
                GatewayNodeSnapshot {
                    peer_id: remote_peer.clone(),
                    label: "dev-server".to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    is_local: false,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![ProjectRecord {
                        slug: ProjectSlug::from("epsilon"),
                        title: "Epsilon Core".to_owned(),
                        repo_path: "/home/owner/src/epsilon".to_owned(),
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        created_at_ms: 10,
                        updated_at_ms: 20,
                    }],
                    swarms: vec![remote_self_host],
                    sessions: vec![],
                    last_refreshed_ms: Some(200),
                },
            ],
            budgets: vec![],
            pending_approvals_count: 0,
        };

        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            gw_req.id.clone(),
            serde_json::to_value(snapshot).unwrap(),
        )));

        // BOTH swarms must exist independently without shadowing!
        assert_eq!(state.swarms.len(), 2);
        assert!(
            state
                .swarm_rosters
                .contains_key(&SwarmKey::local(SwarmId::from("self-host")))
        );
        assert!(state.swarm_rosters.contains_key(&SwarmKey::remote(
            remote_peer.clone(),
            SwarmId::from("self-host")
        )));

        let html = state.render_app_html();
        assert!(html.contains("Local Old Self-Host"));
        assert!(html.contains("Live Server Self-Host"));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("ui-director"));
        assert!(html.contains(r#"data-host-peer="peer-server-remote""#));

        // Collapsing local self-host does NOT collapse remote self-host!
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "self-host".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(
            state
                .collapsed_swarms
                .contains(&SwarmKey::local(SwarmId::from("self-host")))
        );
        assert!(!state.collapsed_swarms.contains(&SwarmKey::remote(
            remote_peer.clone(),
            SwarmId::from("self-host")
        )));

        // Opening remote self-host dispatches mesh.gateway.proxy (NOT local swarm.status)!
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "self-host".to_owned(),
                host_peer: Some(remote_peer.clone()),
            },
            &mut transport,
        );
        let remote_reqs = transport.drain_outgoing_requests();
        assert!(
            remote_reqs
                .iter()
                .any(|r| r.method == "mesh.gateway.proxy"
                    && r.params["peer_id"] == "peer-server-remote"),
            "opening remote self-host must proxy to remote peer"
        );
        assert!(!remote_reqs.iter().any(|r| r.method == "swarm.status"));

        // MUST #1: Switching Inspector tab & SwitchView::Swarm preserve remote host_peer (zero local clobber!).
        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Tasks,
            },
            &mut transport,
        );
        let _ = transport.drain_outgoing_requests();
        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Board,
            },
            &mut transport,
        );
        let tab_reqs = transport.drain_outgoing_requests();
        assert!(tab_reqs.iter().any(|r| r.method == "mesh.gateway.proxy"));
        assert!(!tab_reqs.iter().any(|r| r.method == "swarm.status"));
        assert_eq!(
            state.active_swarm_key(),
            Some(SwarmKey::remote(
                remote_peer.clone(),
                SwarmId::from("self-host")
            ))
        );

        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Swarm,
            },
            &mut transport,
        );
        let view_reqs = transport.drain_outgoing_requests();
        assert!(view_reqs.iter().any(|r| r.method == "mesh.gateway.proxy"));
        assert!(!view_reqs.iter().any(|r| r.method == "swarm.status"));

        // MUST #2: PostBoard & remote board RespondCard fail closed on read-only remote swarm!
        state.board_cards.push(WebCardView {
            card_id: "remote-card-1".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("self-host")),
            author: "ui-director".to_owned(),
            title: "Remote question".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Pick one".to_owned(),
                choices: vec![WebCardChoice::new("A", "A")],
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
        });
        let remote_board_html = state.render_app_html();
        assert!(remote_board_html.contains("Viewing remote board on <strong>dev-server</strong>"));
        assert!(remote_board_html.contains("read-only"));
        assert!(!remote_board_html.contains(r#"data-action="post-board""#));
        assert!(!remote_board_html.contains(r#"data-action="respond-card""#));
        assert!(!remote_board_html.contains(r#"style=""#));

        state.handle_ui_event(
            UiEvent::PostBoard {
                from: "owner".to_owned(),
                body: "should not post locally".to_owned(),
                urgent: false,
            },
            &mut transport,
        );
        assert!(transport.drain_outgoing_requests().is_empty());
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("read-only"))
        );

        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "remote-card-1".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                choice: Some("A".to_owned()),
                text: None,
            },
            &mut transport,
        );
        assert!(transport.drain_outgoing_requests().is_empty());

        // Local inbox cards remain interactive even while viewing a remote swarm!
        state.inbox_cards.push(WebCardView {
            card_id: "local-inbox-card-1".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("self-host")),
            author: "coordinator".to_owned(),
            title: "Local inbox question".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Proceed?".to_owned(),
                choices: vec![WebCardChoice::new("Yes", "Yes")],
                multi_select: false,
                allow_freeform: false,
            },
            response_summary: None,
        });
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "local-inbox-card-1".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                choice: Some("Yes".to_owned()),
                text: None,
            },
            &mut transport,
        );
        let inbox_resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(inbox_resp_reqs.len(), 1);
        assert_eq!(inbox_resp_reqs[0].method, "card.respond");

        // MUST #3a: Local BoardPosted while viewing remote self-host increments local unread mentions
        // and does NOT append into the remote board feed!
        state.apply_server_frame(event_frame(
            1,
            EventScope::Swarm(SwarmId::from("self-host")),
            DaemonEvent::BoardPosted {
                message: BoardMessage {
                    seq: 1,
                    ts_ms: 500,
                    swarm_id: SwarmId::from("self-host"),
                    from: "coordinator".to_owned(),
                    delegated_by: None,
                    mentions: vec!["owner".to_owned()],
                    body: "@owner local ping".to_owned(),
                    op_id: None,
                    origin_peer: None,
                    lamport_ts: None,
                },
            },
        ));
        assert!(
            state.board_messages.is_empty(),
            "local BoardPosted must not leak into remote board view"
        );
        assert_eq!(
            state.swarm_unread_mentions_for_key(&SwarmKey::local(SwarmId::from("self-host"))),
            1
        );

        // MUST #3c: resubscribe_after_reconnect while viewing remote self-host must NOT subscribe
        // to local EventScope::Swarm("self-host")!
        state.resubscribe_after_reconnect(&mut transport);
        let resub_reqs = transport.drain_outgoing_requests();
        assert!(
            !resub_reqs
                .iter()
                .any(|r| r.method == "events.subscribe" && r.params["scope"]["type"] == "swarm"),
            "must not subscribe local daemon to a remote active swarm on reconnect"
        );

        // MUST #3b: hydrate_swarm for local self-host preserves remote self-host when remote-only existed first.
        let mut isolated = WebUiState::new();
        isolated.local_peer_id = Some(PeerId::from("peer-laptop-local"));
        isolated.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("self-host"),
            title: "Live Server Self-Host".to_owned(),
            member_count: 2,
            project: Some(ProjectSlug::from("epsilon")),
            host_peer: Some(remote_peer.clone()),
        });
        isolated.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("self-host"),
                title: "Local Hydrated Self-Host".to_owned(),
                base_repo_path: "/Users/owner/src/epsilon".to_owned(),
                project: None,
                created_at_ms: 1,
                stall_timeout_ms: None,
                members: BTreeMap::new(),
            },
            vec![],
            1,
        );
        assert_eq!(isolated.swarms.len(), 2);
        assert!(
            isolated
                .swarms
                .iter()
                .any(|s| s.key() == SwarmKey::local(SwarmId::from("self-host")))
        );
        assert!(isolated.swarms.iter().any(|s| {
            s.key() == SwarmKey::remote(remote_peer.clone(), SwarmId::from("self-host"))
        }));

        // Opening local self-host dispatches local swarm.status!
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "self-host".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let local_reqs = transport.drain_outgoing_requests();
        assert!(local_reqs.iter().any(|r| r.method == "swarm.status"));
        assert!(!local_reqs.iter().any(|r| r.method == "mesh.gateway.proxy"));
    }

    #[test]
    fn d77_hides_raw_agent_trajectory_by_default_and_toggles_trace_on_demand() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let sid = SessionId::from("sess-d77");
        state.hydrate_session(
            sample_meta("sess-d77", None),
            SessionState::Idle,
            vec![
                SessionEntry {
                    id: EntryId::from("e-1"),
                    parent_id: None,
                    ts_ms: 1,
                    kind: EntryKind::UserMessage {
                        text: "Build the minimalist UI.".to_owned(),
                        mode: PromptMode::Normal,
                    },
                },
                SessionEntry {
                    id: EntryId::from("e-2"),
                    parent_id: Some(EntryId::from("e-1")),
                    ts_ms: 2,
                    kind: EntryKind::UserMessage {
                        text: "[System Notice (SwarmMention) from swarm:self-host/coordinator]\ninternal wakeup".to_owned(),
                        mode: PromptMode::Normal,
                    },
                },
            ],
            2,
        );
        let scope = EventScope::Session(sid.clone());
        state.apply_server_frame(event_frame(
            3,
            scope.clone(),
            DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: "Internal secret reasoning trajectory...".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            4,
            scope.clone(),
            DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-d77".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "cargo nextest run --workspace" }),
                    thought_signature: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            5,
            scope.clone(),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-d77".to_owned(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: "raw stdout noise line 12345\n".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            6,
            scope.clone(),
            DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-d77".to_owned(),
                    tool: CoreTool::Bash,
                    output: "ok".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            7,
            scope,
            DaemonEvent::TurnTextDelta {
                session_id: sid,
                delta: "The minimalist UI is ready and verified.".to_owned(),
            },
        ));

        // Default view (`show_trace == false`): calm human outcomes + collapsed activity pill ONLY!
        assert!(!state.show_trace);
        let default_html = state.render_app_html();
        assert!(default_html.contains("Build the minimalist UI."));
        assert!(default_html.contains("The minimalist UI is ready and verified."));
        assert!(default_html.contains("eps-activity-pill"));
        assert!(default_html.contains("Completed in 3 steps"));
        assert!(!default_html.contains("cargo nextest run --workspace"));
        assert!(!default_html.contains("raw stdout noise line 12345"));
        assert!(!default_html.contains("Internal secret reasoning trajectory"));
        assert!(!default_html.contains("internal wakeup"));
        assert!(!default_html.contains(r#"style=""#));

        // Toggling trace on (via /trace on) reveals full trajectory cleanly.
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "/trace on".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        assert!(state.show_trace);
        let trace_html = state.render_app_html();
        assert!(trace_html.contains("cargo nextest run --workspace"));
        assert!(trace_html.contains("Hide trace"));
        assert!(!trace_html.contains(r#"style=""#));
    }

    #[test]
    fn d78_interactive_cards_render_in_inbox_and_board_and_emit_card_respond_rpc() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        let inbox_req = reqs
            .iter()
            .find(|r| r.method == "inbox.list")
            .expect("bootstrap emits inbox.list");

        // Hydrate additive [D78] interactive cards (Question + nested Handoff + Review with XSS attempt)
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            inbox_req.id.clone(),
            json!({
                "approvals": [],
                "pending_count": 1,
                "cards": [
                    {
                        "card_id": "card-q-1",
                        "swarm_id": "self-host",
                        "author": "ui-director",
                        "title": "Theme Default <script>xss()</script>",
                        "status": "open",
                        "kind": {
                            "type": "question",
                            "prompt": "Prefer Warm Paper Light or Deep Obsidian Dark?",
                            "choices": ["Warm Paper Light", "Deep Obsidian Dark"],
                            "allow_freeform": true
                        }
                    },
                    {
                        "card_id": "card-h-2",
                        "parent_card_id": "card-q-1",
                        "author": "ui-diagnostics",
                        "title": "Diagnostics Slice",
                        "status": "resolved",
                        "kind": {
                            "type": "handoff",
                            "branch": "epsilon/ui-diagnostics",
                            "commit": "5b685fc",
                            "checks": "62/62 passed",
                            "summary": "Delivered 5 structured diagnostics cards."
                        }
                    },
                    {
                        "card_id": "card-r-3",
                        "author": "reviewer",
                        "title": "Security Audit",
                        "status": "resolved",
                        "kind": {
                            "type": "review",
                            "verdict": "NO REFUTATION",
                            "findings": ["Zero inline styles verified."]
                        }
                    }
                ]
            }),
        )));

        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Inbox,
            },
            &mut transport,
        );
        let _ = transport.drain_outgoing_requests();

        let html = state.render_app_html();
        assert!(html.contains("eps-card-question"));
        assert!(html.contains("Warm Paper Light"));
        assert!(html.contains("Deep Obsidian Dark"));
        assert!(html.contains(r#"data-action="respond-card""#));
        assert!(html.contains(r#"data-action="respond-card-form""#));
        assert!(!html.contains("<script>xss()</script>"));
        assert!(html.contains("&lt;script&gt;xss()&lt;/script&gt;"));
        assert!(!html.contains(r#"style=""#));

        // Resolved cards live under the Resolved filter pill ([D83]).
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Resolved,
            },
            &mut transport,
        );
        let resolved_html = state.render_app_html();
        assert!(resolved_html.contains("eps-card-handoff"));
        assert!(resolved_html.contains("epsilon/ui-diagnostics"));
        assert!(resolved_html.contains("NO REFUTATION"));
        assert!(resolved_html.contains("eps-depth-1"));
        assert!(!resolved_html.contains(r#"style=""#));

        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::AllOpen,
            },
            &mut transport,
        );

        // Clicking a choice emits canonical `card.respond` RPC (`from: "user"`, `selected_choices`, no `"choice"`).
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-q-1".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                choice: Some("Warm Paper Light".to_owned()),
                text: None,
            },
            &mut transport,
        );
        let resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(resp_reqs.len(), 1);
        assert_eq!(resp_reqs[0].method, "card.respond");
        assert_eq!(resp_reqs[0].params["card_id"], "card-q-1");
        assert_eq!(resp_reqs[0].params["from"], "user");
        assert_eq!(resp_reqs[0].params["swarm_id"], "self-host");
        assert_eq!(
            resp_reqs[0].params["selected_choices"],
            json!(["Warm Paper Light"])
        );
        assert!(resp_reqs[0].params.get("choice").is_none());

        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            resp_reqs[0].id.clone(),
            json!({ "status": "responded", "selected_choices": ["Warm Paper Light"] }),
        )));
        assert_eq!(state.inbox_cards[0].status, WebCardStatus::Responded);
        assert_eq!(
            state.inbox_cards[0].response_summary.as_deref(),
            Some("Warm Paper Light")
        );
    }

    fn make_sample_approval(id: &str, status: ApprovalStatus) -> ApprovalRecord {
        ApprovalRecord {
            approval_id: id.to_owned(),
            dispatch_id: format!("disp-{id}"),
            requester_peer: PeerId::from("d".repeat(64)),
            requester_label: "dev-server".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id: SwarmId::from("self-host"),
            project: ProjectSlug::from("epsilon"),
            op_summary: format!("spawn_member:{id}"),
            payload_sha256_hex: "e".repeat(64),
            request: RemoteDispatchRequest {
                dispatch_id: format!("disp-{id}"),
                requester_peer: PeerId::from("d".repeat(64)),
                target_peer: PeerId::from("local"),
                swarm_id: SwarmId::from("self-host"),
                project: ProjectSlug::from("epsilon"),
                op: RemoteDispatchOp::SpawnMember {
                    swarm_id: SwarmId::from("self-host"),
                    project: ProjectSlug::from("epsilon"),
                    member_name: format!("worker-{id}"),
                    brief: "Run checks".to_owned(),
                    model: Some(ModelConfig::new("gemini-4-neon")),
                    workspace_mode: WorkspaceMode::Worktree,
                    git_bundle_b64: None,
                    git_ref: None,
                },
                issued_at_ms: 1,
                expires_at_ms: 60_001,
                payload_sha256_hex: "e".repeat(64),
                signature_hex: "f".repeat(128),
            },
            status,
            created_at_ms: 1,
            expires_at_ms: 60_001,
            decided_at_ms: None,
            decided_by: None,
        }
    }

    #[test]
    fn d83_live_open_cards_wire_schema_and_respond_card_payload() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        assert_eq!(state.board_author, "user");

        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        let inbox_req = reqs
            .iter()
            .find(|r| r.method == "inbox.list")
            .expect("inbox.list");

        // Canonical `epsilon_proto::Card` JSON inside `"open_cards"` as returned by daemon `rpc_inbox_list`.
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            inbox_req.id.clone(),
            json!({
                "approvals": [],
                "pending_count": 0,
                "open_cards_count": 2,
                "open_cards": [
                    {
                        "card_id": "card-live-q1",
                        "swarm_id": "self-host",
                        "seq": 42,
                        "from": "inbox-cos-director",
                        "to": ["user"],
                        "title": "Rollout Cadence",
                        "state": "open",
                        "created_at_ms": 1000,
                        "kind": {
                            "card_kind": "question",
                            "prompt": "Which rollout track?",
                            "choices": [
                                { "id": "opt_canary", "label": "Canary First", "description": "10% traffic" },
                                { "id": "opt_full", "label": "Full Rollout" }
                            ],
                            "multi_select": false,
                            "allow_freeform": true
                        }
                    },
                    {
                        "card_id": "card-live-a1",
                        "swarm_id": "self-host",
                        "seq": 43,
                        "from": "daemon",
                        "to": ["user"],
                        "title": "Dirty Worktree",
                        "state": "open",
                        "created_at_ms": 1001,
                        "kind": {
                            "card_kind": "alert",
                            "severity": "warn",
                            "code": "dirty_worktree",
                            "summary": "Uncommitted edits detected in worker branch."
                        }
                    }
                ],
                "items": []
            }),
        )));

        assert_eq!(state.inbox_cards.len(), 2);
        assert_eq!(state.inbox_pending_count, 2);

        // Verify choice id vs label preservation and Alert summary parsing.
        match &state.inbox_cards[0].kind {
            WebCardKind::Question { choices, .. } => {
                assert_eq!(choices.len(), 2);
                assert_eq!(choices[0].id, "opt_canary");
                assert_eq!(choices[0].label, "Canary First");
                assert_eq!(choices[0].description.as_deref(), Some("10% traffic"));
                assert_eq!(choices[1].id, "opt_full");
                assert_eq!(choices[1].label, "Full Rollout");
            }
            other => panic!("expected Question card, got {other:?}"),
        }
        match &state.inbox_cards[1].kind {
            WebCardKind::Alert { message, .. } => {
                assert_eq!(message, "Uncommitted edits detected in worker branch.");
            }
            other => panic!("expected Alert card, got {other:?}"),
        }

        // Gateway snapshot with 0 approvals must NOT clobber the 2 open cards in pending badge!
        let gw_req = reqs
            .iter()
            .find(|r| r.method == "mesh.gateway.snapshot")
            .expect("gateway snapshot");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            gw_req.id.clone(),
            serde_json::to_value(MeshGatewaySnapshot {
                local_peer_id: PeerId::from("local-peer"),
                nodes: Vec::new(),
                budgets: Vec::new(),
                pending_approvals_count: 0,
            })
            .expect("snapshot json"),
        )));
        assert_eq!(state.inbox_pending_count, 2);

        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Inbox,
            },
            &mut transport,
        );
        let _ = transport.drain_outgoing_requests();
        let html = state.render_app_html();
        assert!(html.contains(r#"data-choice="opt_canary""#));
        assert!(html.contains(">Canary First</button>"));
        assert!(html.contains("Uncommitted edits detected in worker branch."));
        assert!(!html.contains(r#"style=""#));

        // RespondCard submits `from: "user"`, `swarm_id`, `selected_choices: ["opt_canary"]`, and NO `"choice"`.
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-live-q1".to_owned(),
                swarm_id: None,
                choice: Some("opt_canary".to_owned()),
                text: None,
            },
            &mut transport,
        );
        let resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(resp_reqs.len(), 1);
        assert_eq!(resp_reqs[0].method, "card.respond");
        assert_eq!(resp_reqs[0].params["from"], "user");
        assert_eq!(resp_reqs[0].params["swarm_id"], "self-host");
        assert_eq!(resp_reqs[0].params["card_id"], "card-live-q1");
        assert_eq!(
            resp_reqs[0].params["selected_choices"],
            json!(["opt_canary"])
        );
        assert!(resp_reqs[0].params.get("choice").is_none());
    }

    #[test]
    fn d83_priority_grouping_and_all_five_filter_pills() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        state.inbox_approvals = vec![
            make_sample_approval("appr-pending", ApprovalStatus::Pending),
            make_sample_approval("appr-decided", ApprovalStatus::ApprovedOnce),
        ];
        state.inbox_cards = vec![
            WebCardView {
                card_id: "card-alert".to_owned(),
                parent_card_id: None,
                thread_id: None,
                swarm_id: Some(SwarmId::from("self-host")),
                author: "daemon".to_owned(),
                title: "Stall Warning".to_owned(),
                status: WebCardStatus::Open,
                kind: WebCardKind::Alert {
                    severity: "warn".to_owned(),
                    message: "Worker stalled".to_owned(),
                },
                response_summary: None,
            },
            WebCardView {
                card_id: "card-question".to_owned(),
                parent_card_id: None,
                thread_id: None,
                swarm_id: Some(SwarmId::from("self-host")),
                author: "director".to_owned(),
                title: "Design Choice".to_owned(),
                status: WebCardStatus::Open,
                kind: WebCardKind::Question {
                    prompt: "Proceed with A?".to_owned(),
                    choices: vec![WebCardChoice::new("a", "Option A")],
                    multi_select: false,
                    allow_freeform: true,
                },
                response_summary: None,
            },
            WebCardView {
                card_id: "card-resolved".to_owned(),
                parent_card_id: None,
                thread_id: None,
                swarm_id: Some(SwarmId::from("self-host")),
                author: "builder".to_owned(),
                title: "Done".to_owned(),
                status: WebCardStatus::Resolved,
                kind: WebCardKind::Handoff {
                    branch: Some("epsilon/done".to_owned()),
                    commit: Some("abc1234".to_owned()),
                    tree: None,
                    checks: Some("ok".to_owned()),
                    summary: "Finished".to_owned(),
                },
                response_summary: None,
            },
        ];
        state.recompute_inbox_pending_count();
        assert_eq!(state.inbox_pending_count, 3);

        // Deterministic priority order under AllOpen: Tier 0 (Approval) -> Tier 1 (Question) -> Tier 2 (Alert).
        let open_rows = state.build_inbox_triage_rows();
        let open_ids: Vec<&str> = open_rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            open_ids,
            vec!["appr-pending", "card-question", "card-alert"]
        );
        assert_eq!(
            open_rows.iter().map(|r| r.tier).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );

        // Snooze card-alert so all 5 tiers are populated!
        state.handle_ui_event(
            UiEvent::SnoozeCard {
                card_id: "card-alert".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.inbox_pending_count, 2);

        let counts = state.inbox_filter_counts();
        assert_eq!(counts.all_open, 2);
        assert_eq!(counts.approvals, 1);
        assert_eq!(counts.questions, 1);
        assert_eq!(counts.snoozed, 1);
        assert_eq!(counts.resolved, 2);

        // AllOpen HTML renders Tier 0, Tier 1, and collapsible `<details class="eps-inbox-snoozed">`.
        state.inspector_tab = InspectorTab::Inbox;
        let all_open_html = state.render_app_html();
        let pos_appr = all_open_html.find("appr-pending").expect("appr-pending");
        let pos_q = all_open_html.find("card-question").expect("card-question");
        let pos_snz = all_open_html
            .find(r#"<details class="eps-inbox-snoozed">"#)
            .expect("snoozed details");
        assert!(pos_appr < pos_q && pos_q < pos_snz);
        assert!(!all_open_html.contains("card-resolved"));
        assert!(!all_open_html.contains(r#"style=""#));

        // Filter: Approvals
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Approvals,
            },
            &mut transport,
        );
        assert_eq!(
            state
                .build_inbox_triage_rows()
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["appr-pending"]
        );

        // Filter: Questions
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Questions,
            },
            &mut transport,
        );
        assert_eq!(
            state
                .build_inbox_triage_rows()
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["card-question"]
        );

        // Filter: Snoozed (expanded directly without closed <details>)
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Snoozed,
            },
            &mut transport,
        );
        assert_eq!(
            state
                .build_inbox_triage_rows()
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["card-alert"]
        );
        let snoozed_html = state.render_app_html();
        assert!(snoozed_html.contains("card-alert"));
        assert!(!snoozed_html.contains(r#"<details class="eps-inbox-snoozed">"#));
        assert!(snoozed_html.contains(r#"data-action="unsnooze-card""#));

        // Filter: Resolved
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Resolved,
            },
            &mut transport,
        );
        let resolved_ids: Vec<String> = state
            .build_inbox_triage_rows()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(resolved_ids, vec!["appr-decided", "card-resolved"]);
    }

    #[test]
    fn d83_keyboard_triage_navigation_expand_approve_deny_and_snooze() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.inspector_tab = InspectorTab::Inbox;
        state.inbox_approvals = vec![make_sample_approval("appr-1", ApprovalStatus::Pending)];
        state.inbox_cards = vec![WebCardView {
            card_id: "card-q-1".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("self-host")),
            author: "director".to_owned(),
            title: "Question 1".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Ship it?".to_owned(),
                choices: vec![WebCardChoice::new("yes", "Yes")],
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
        }];
        state.recompute_inbox_pending_count();

        // j/k navigation with deterministic clamping.
        assert_eq!(state.inbox_selected_index, 0);
        state.handle_ui_event(UiEvent::InboxMove { delta: -1 }, &mut transport);
        assert_eq!(state.inbox_selected_index, 0);
        state.handle_ui_event(UiEvent::InboxMove { delta: 1 }, &mut transport);
        assert_eq!(state.inbox_selected_index, 1);
        state.handle_ui_event(UiEvent::InboxMove { delta: 5 }, &mut transport);
        assert_eq!(state.inbox_selected_index, 1);

        // Enter toggles expand on focused row (card-q-1).
        state.handle_ui_event(UiEvent::InboxToggleExpand { item_id: None }, &mut transport);
        assert!(state.inbox_expanded_ids.contains("card-q-1"));
        let html = state.render_app_html();
        assert!(html.contains("eps-triage-focused is-expanded"));
        assert!(html.contains("j/k navigate"));

        // Quick approve (`a`) on non-approval shows quiet hint and emits no RPC.
        state.handle_ui_event(UiEvent::InboxQuickApprove, &mut transport);
        assert!(transport.drain_outgoing_requests().is_empty());
        assert!(state.status_banner.is_some());

        // Quick deny (`d`) on non-approval is a no-op.
        state.handle_ui_event(UiEvent::InboxQuickDeny, &mut transport);
        assert!(transport.drain_outgoing_requests().is_empty());

        // Quick snooze (`s`) snoozes focused card-q-1, decrements badge, clamps index to 0.
        state.handle_ui_event(UiEvent::InboxQuickSnooze, &mut transport);
        assert!(state.snoozed_card_ids.contains("card-q-1"));
        assert_eq!(state.inbox_pending_count, 1);
        assert_eq!(state.inbox_selected_index, 0);

        // Quick approve (`a`) on focused pending approval emits inbox.approve once!
        state.handle_ui_event(UiEvent::InboxQuickApprove, &mut transport);
        let appr_reqs = transport.drain_outgoing_requests();
        assert_eq!(appr_reqs.len(), 1);
        assert_eq!(appr_reqs[0].method, "inbox.approve");
        assert_eq!(appr_reqs[0].params["approval_id"], "appr-1");
        assert_eq!(appr_reqs[0].params["mode"], "once");

        // Quick deny (`d`) on focused pending approval emits inbox.deny!
        state.handle_ui_event(UiEvent::InboxQuickDeny, &mut transport);
        let deny_reqs = transport.drain_outgoing_requests();
        assert_eq!(deny_reqs.len(), 1);
        assert_eq!(deny_reqs[0].method, "inbox.deny");
        assert_eq!(deny_reqs[0].params["approval_id"], "appr-1");

        // Switch to Snoozed filter and press `s` to unsnooze card-q-1.
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Snoozed,
            },
            &mut transport,
        );
        state.handle_ui_event(UiEvent::InboxQuickSnooze, &mut transport);
        assert!(!state.snoozed_card_ids.contains("card-q-1"));
        assert_eq!(state.inbox_pending_count, 2);
    }

    #[test]
    fn d83_snooze_badge_decrement_and_auto_prune_on_resolution_and_decision() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.inbox_approvals = vec![make_sample_approval("appr-snz", ApprovalStatus::Pending)];
        state.inbox_cards = vec![WebCardView {
            card_id: "card-snz".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("self-host")),
            author: "builder".to_owned(),
            title: "Check".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Ok?".to_owned(),
                choices: vec![WebCardChoice::new("ok", "OK")],
                multi_select: false,
                allow_freeform: false,
            },
            response_summary: None,
        }];
        state.recompute_inbox_pending_count();
        assert_eq!(state.inbox_pending_count, 2);

        state.handle_ui_event(
            UiEvent::SnoozeCard {
                card_id: "card-snz".to_owned(),
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SnoozeCard {
                card_id: "appr-snz".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.inbox_pending_count, 0);
        assert_eq!(state.snoozed_card_ids.len(), 2);

        // Responding to snoozed card auto-prunes it from `snoozed_card_ids`.
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-snz".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                choice: Some("ok".to_owned()),
                text: None,
            },
            &mut transport,
        );
        let card_req = transport.drain_outgoing_requests().pop().expect("card req");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            card_req.id,
            json!({ "status": "responded", "selected_choices": ["ok"] }),
        )));
        assert!(!state.snoozed_card_ids.contains("card-snz"));
        assert!(state.snoozed_card_ids.contains("appr-snz"));

        // Deciding the snoozed approval auto-prunes it from `snoozed_card_ids`.
        state.handle_ui_event(
            UiEvent::ApproveInbox {
                approval_id: "appr-snz".to_owned(),
                for_swarm: false,
            },
            &mut transport,
        );
        let appr_req = transport.drain_outgoing_requests().pop().expect("appr req");
        let decided = make_sample_approval("appr-snz", ApprovalStatus::ApprovedOnce);
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            appr_req.id,
            json!({ "approval": decided }),
        )));
        assert!(state.snoozed_card_ids.is_empty());
        assert_eq!(state.inbox_pending_count, 0);
    }

    #[test]
    fn d83_discuss_with_chief_of_staff_handoff_for_card_and_approval() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.user_agent = Some(UserAgentRecord {
            session_id: SessionId::from("sess-cos"),
            home_dir: "/home/user/.epsilon/user-agent".to_owned(),
            placement: UserAgentPlacement::Pinned {
                server_id: "local".to_owned(),
            },
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1,
            updated_at_ms: 1,
            epoch: 1,
        });
        state.inbox_approvals = vec![make_sample_approval("appr-cos", ApprovalStatus::Pending)];
        state.inbox_cards = vec![WebCardView {
            card_id: "card-cos".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("self-host")),
            author: "inbox-cos-director".to_owned(),
            title: "Priority Triage".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Approve schema v2?".to_owned(),
                choices: vec![
                    WebCardChoice::new("yes_v2", "Yes, ship v2"),
                    WebCardChoice::new("hold", "Hold"),
                ],
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
        }];
        state.inspector_tab = InspectorTab::Inbox;

        let inbox_html = state.render_app_html();
        assert!(inbox_html.contains("Chief of Staff"));
        assert!(inbox_html.contains("User Agent"));
        assert!(inbox_html.contains(
            r#"data-action="discuss-with-cos" data-card-id="card-cos" data-is-approval="false""#
        ));
        assert!(inbox_html.contains(
            r#"data-action="discuss-with-cos" data-card-id="appr-cos" data-is-approval="true""#
        ));

        // 1. Card handoff preloads structured context and routes to Chief of Staff session.
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "card-cos".to_owned(),
                is_approval: false,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Transcript);
        assert!(state.composer_text.contains("[Card Context]"));
        assert!(state.composer_text.contains("ID: card-cos"));
        assert!(state.composer_text.contains("Kind: Question"));
        assert!(state.composer_text.contains("From: inbox-cos-director"));
        assert!(state.composer_text.contains("Swarm: self-host"));
        assert!(state.composer_text.contains("Approve schema v2?"));
        assert!(state.composer_text.contains("Yes, ship v2 (yes_v2)"));
        assert!(
            state
                .composer_text
                .contains("Please review this item, inspect relevant context, and recommend how to respond before taking action.")
        );
        let reqs = transport.drain_outgoing_requests();
        let open_req = reqs
            .iter()
            .find(|r| r.method == "session.open")
            .expect("session.open request");
        assert_eq!(open_req.params["session_id"], "sess-cos");

        // Composer brief survives `session.open` hydration roundtrip!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            open_req.id.clone(),
            json!({
                "meta": sample_meta("sess-cos", None),
                "state": "idle",
                "entries": [],
                "latest_seq": 0
            }),
        )));
        assert!(state.composer_text.contains("ID: card-cos"));

        // 2. Approval handoff when User Agent not yet initialized dispatches `user_agent.init`.
        state.user_agent = None;
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "appr-cos".to_owned(),
                is_approval: true,
            },
            &mut transport,
        );
        assert!(state.composer_text.contains("[Card Context]"));
        assert!(state.composer_text.contains("ID: appr-cos"));
        assert!(state.composer_text.contains("Kind: Approval"));
        assert!(state.composer_text.contains("spawn_member:appr-cos"));
        let init_reqs = transport.drain_outgoing_requests();
        assert_eq!(init_reqs.len(), 1);
        assert_eq!(init_reqs[0].method, "user_agent.init");
    }

    #[test]
    fn d83_calm_empty_state_counts_active_agents_across_local_remote_and_solo_deduplicated() {
        let mut state = WebUiState::new();
        state.inspector_tab = InspectorTab::Inbox;

        // 0 active agents -> "All clear"
        assert_eq!(state.total_active_agents_count(), 0);
        let html0 = state.render_app_html();
        assert!(html0.contains(r#"<p class="eps-empty-title">All clear</p>"#));

        // 1 active local swarm member -> "All clear — 1 agent active"
        let mut local_members = BTreeMap::new();
        local_members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-shared"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/coord".to_owned(),
                branch: None,
                spawned_by: None,
                last_board_seq: 0,
                parent: None,
                depth: 0,
                host_peer: None,
            },
        );
        local_members.insert(
            "retired-w".to_owned(),
            SwarmMember {
                name: "retired-w".to_owned(),
                session_id: SessionId::from("sess-retired"),
                state: MemberState::Stopped,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/ret".to_owned(),
                branch: None,
                spawned_by: Some("coordinator".to_owned()),
                last_board_seq: 0,
                parent: Some("coordinator".to_owned()),
                depth: 1,
                host_peer: None,
            },
        );
        state.swarm_rosters.insert(
            SwarmKey::local(SwarmId::from("sw-local")),
            SwarmRoster {
                swarm_id: SwarmId::from("sw-local"),
                title: "Local".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                members: local_members,
                stall_timeout_ms: None,
                project: None,
                created_at_ms: 1,
            },
        );
        assert_eq!(state.total_active_agents_count(), 1);
        let html1 = state.render_app_html();
        assert!(html1.contains("All clear — 1 agent active"));

        // Add remote roster (1 duplicate SessionId + 1 new Waiting member) + 1 active solo session + 1 idle solo session -> total 3!
        let remote_peer = PeerId::from("r".repeat(64));
        let mut remote_members = BTreeMap::new();
        remote_members.insert(
            "dup".to_owned(),
            SwarmMember {
                name: "dup".to_owned(),
                session_id: SessionId::from("sess-shared"),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/dup".to_owned(),
                branch: None,
                spawned_by: None,
                last_board_seq: 0,
                parent: None,
                depth: 0,
                host_peer: Some(remote_peer.clone()),
            },
        );
        remote_members.insert(
            "remote-waiter".to_owned(),
            SwarmMember {
                name: "remote-waiter".to_owned(),
                session_id: SessionId::from("sess-remote-2"),
                state: MemberState::Waiting,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/r2".to_owned(),
                branch: None,
                spawned_by: None,
                last_board_seq: 0,
                parent: None,
                depth: 0,
                host_peer: Some(remote_peer.clone()),
            },
        );
        state.swarm_rosters.insert(
            SwarmKey::remote(remote_peer, SwarmId::from("sw-remote")),
            SwarmRoster {
                swarm_id: SwarmId::from("sw-remote"),
                title: "Remote".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                members: remote_members,
                stall_timeout_ms: None,
                project: None,
                created_at_ms: 2,
            },
        );
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-active"),
            title: Some("Solo Active".to_owned()),
            workspace_path: "/tmp/solo".to_owned(),
            model: Some(ModelConfig::new("gemini-4-neon")),
            state: SessionState::Streaming,
            swarm_id: None,
            agent_name: None,
        });
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-idle"),
            title: Some("Solo Idle".to_owned()),
            workspace_path: "/tmp/solo2".to_owned(),
            model: Some(ModelConfig::new("gemini-4-neon")),
            state: SessionState::Idle,
            swarm_id: None,
            agent_name: None,
        });
        assert_eq!(state.total_active_agents_count(), 3);
        let html3 = state.render_app_html();
        assert!(html3.contains("All clear — 3 agents active"));
    }

    #[test]
    fn d83_retired_workers_hidden_by_default_and_toggled_cleanly_in_sidebar_and_inspector() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        let mk = |name: &str, parent: Option<&str>, st: MemberState| SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(format!("sess-{name}")),
            state: st,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: format!("/tmp/{name}"),
            branch: None,
            spawned_by: parent.map(str::to_owned),
            last_board_seq: 0,
            parent: parent.map(str::to_owned),
            depth: 0,
            host_peer: None,
        };
        let mut members = BTreeMap::new();
        for m in [
            mk("coordinator", None, MemberState::Working),
            mk("retired-parent", Some("coordinator"), MemberState::Stopped),
            mk("live-child", Some("retired-parent"), MemberState::Waiting),
            mk("old-worker-1", Some("coordinator"), MemberState::Stopped),
            mk("old-worker-2", Some("coordinator"), MemberState::Killed),
        ] {
            members.insert(m.name.clone(), m);
        }
        state.hydrate_swarm(
            SwarmRoster {
                swarm_id: SwarmId::from("sw-calm"),
                title: "Calm Swarm".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                members,
                stall_timeout_ms: None,
                project: None,
                created_at_ms: 1,
            },
            Vec::new(),
            1,
        );
        state.inspector_tab = InspectorTab::Board;

        // By default: `retired-parent` stays visible (has active descendant `live-child`),
        // while `old-worker-1` and `old-worker-2` are collapsed behind `"Show 2 retired"`.
        let collapsed_html = state.render_app_html();
        assert!(collapsed_html.contains("coordinator"));
        assert!(collapsed_html.contains("retired-parent"));
        assert!(collapsed_html.contains("live-child"));
        assert!(!collapsed_html.contains("old-worker-1"));
        assert!(!collapsed_html.contains("old-worker-2"));
        assert!(collapsed_html.contains("Show 2 retired"));
        assert!(collapsed_html.contains(r#"data-action="toggle-retired-workers""#));
        assert!(!collapsed_html.contains(r#"style=""#));

        // Chrome deduplication checks:
        // - sidebar_open == true -> no header eps-theme-btn, no duplicate Pair Mobile in popover, no eps-swarm-picker
        assert!(!collapsed_html.contains("eps-theme-btn"));
        assert!(!collapsed_html.contains("eps-swarm-picker"));
        assert!(!collapsed_html.contains(
            r#"class="eps-popover-action" data-action="open-modal" data-modal="pair_mobile""#
        ));

        // Toggle retired workers on -> reveals both retired workers with `"Hide 2 retired"`.
        state.handle_ui_event(
            UiEvent::ToggleRetiredWorkers {
                swarm_id: "sw-calm".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let expanded_html = state.render_app_html();
        assert!(expanded_html.contains("old-worker-1"));
        assert!(expanded_html.contains("old-worker-2"));
        assert!(expanded_html.contains("Hide 2 retired"));
        assert!(!expanded_html.contains(r#"style=""#));

        // Toggle retired workers off again -> hidden again.
        state.handle_ui_event(
            UiEvent::ToggleRetiredWorkers {
                swarm_id: "sw-calm".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let recollapsed_html = state.render_app_html();
        assert!(!recollapsed_html.contains("old-worker-1"));
        assert!(recollapsed_html.contains("Show 2 retired"));
    }

    #[test]
    fn d83_xss_escaping_and_zero_inline_styles_across_all_new_views() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let xss = r#"<script>alert(1)</script>"><img src=x onerror=alert(2)>"#;

        state.inbox_cards = vec![WebCardView {
            card_id: format!("card-{xss}"),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from(format!("sw-{xss}"))),
            author: xss.to_owned(),
            title: xss.to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: xss.to_owned(),
                choices: vec![WebCardChoice {
                    id: format!("id-{xss}"),
                    label: format!("lbl-{xss}"),
                    description: Some(xss.to_owned()),
                }],
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
        }];
        state.recompute_inbox_pending_count();
        state.inspector_tab = InspectorTab::Inbox;

        for filter in [
            InboxFilter::AllOpen,
            InboxFilter::Approvals,
            InboxFilter::Questions,
            InboxFilter::Snoozed,
            InboxFilter::Resolved,
        ] {
            state.handle_ui_event(UiEvent::SetInboxFilter { filter }, &mut transport);
            let html = state.render_app_html();
            assert!(
                !html.contains("style=\""),
                "inline style attribute forbidden by ADR 0017 CSP (filter={filter:?})"
            );
            assert!(
                !html.contains("<script>alert(1)</script>"),
                "raw <script> must be escaped (filter={filter:?})"
            );
            assert!(
                !html.contains("<img src=x onerror=alert(2)>"),
                "raw <img> injection must be escaped (filter={filter:?})"
            );
        }

        // CoS handoff HTML rendering also escapes XSS cleanly in textarea with zero inline styles.
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: format!("card-{xss}"),
                is_approval: false,
            },
            &mut transport,
        );
        let cos_html = state.render_app_html();
        assert!(!cos_html.contains("style=\""));
        assert!(!cos_html.contains("<script>alert(1)</script>"));
        assert!(!cos_html.contains("<img src=x onerror=alert(2)>"));
    }
}
