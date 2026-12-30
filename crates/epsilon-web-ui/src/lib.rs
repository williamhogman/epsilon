//! Pure Rust UI state machine and XSS-safe HTML renderer for the `epsilon` WebUI (`[D55]`).
//!
//! Compiles cleanly to both native Rust (for deterministic unit/simulation tests)
//! and `wasm32-unknown-unknown` (with zero JS framework or `wasm-bindgen-cli`
//! dependencies). Reuses `epsilon-proto` wire types directly with zero schema
//! duplication and abstracts transport framing behind [`WebTransport`] /
//! [`EnvelopeCodec`] so both local WebSocket bridges (`[D55]`) and future
//! zero-knowledge E2E encrypted rendezvous channels (`[D49]`, `[D52]`) share
//! one client implementation.

pub mod artifact_render;
pub mod csv;
pub mod html;
pub mod icons;
pub mod iui_render;
pub mod markdown;
pub mod noise_client;
pub mod rendezvous_crypto;
pub mod state;
pub mod wasm_abi;

pub use epsilon_ui_model::{artifact_state, commands, transport};
pub use state::WebUiRenderExt;

pub use artifact_render::{ArtifactFormatKind, detect_preview_kind, render_artifact_preview_html};
pub use artifact_state::{
    ArtifactBoardFilter, ArtifactDrawerState, ArtifactPreviewMode, ArtifactTabItem,
    TurnArtifactItem, WebArtifactFileSummary,
};
pub use commands::{
    PaletteAction, PaletteItem, SLASH_COMMANDS, SlashCommandSpec, build_palette_items,
    filter_slash_commands,
};
pub use csv::{
    CsvTable, MAX_CSV_CELL_BYTES, MAX_CSV_COLS, MAX_CSV_INPUT_BYTES, MAX_CSV_ROWS,
    is_cwe1236_formula_cell, parse_delimited, render_csv_html,
};
pub use html::{
    REGION_IUI, escape_html, render_app_html, render_model_app_html, render_model_region_html,
};
pub use iui_render::{
    DEFAULT_HTML_SANDBOX_OPT_IN_LABEL, render_iui_block, render_iui_block_html,
    render_iui_blocks_json,
};
pub use markdown::{
    MAX_INLINE_IMAGE_BASE64_BYTES, allowlisted_raster_mime, build_safe_image_data_uri,
    highlight_code, is_bidi_control, is_safe_href, render_markdown, sanitize_inline_image_base64,
};
pub use noise_client::{
    NoiseBeginHandshakeRequest, NoiseBeginHandshakeResponse, NoiseClientManager,
    NoiseDecryptFrameRequest, NoiseDecryptFrameResponse, NoiseEncryptRpcRequest,
    NoiseEncryptRpcResponse, NoiseFinishHandshakeRequest, NoiseFinishHandshakeResponse,
    PeerRouteKind, PromotionScopeWatermark, Spake2BeginWebPairRequest, Spake2BeginWebPairResponse,
    Spake2FinishWebPairRequest, Spake2FinishWebPairResponse, WebPairIssuedBundle,
};
pub use rendezvous_crypto::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadRendezvousCodec, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN,
    MAX_NONCE_QUEUE_LEN, NonceProvider, QueuedNonceProvider, RendezvousWebTransport, SWARM_KEY_LEN,
    WasmOwnerKeyPair, WasmSwarmKey, hash_swarm_id, new_rendezvous_web_transport, parse_pairing_uri,
    render_pairing_qr_svg, rendezvous_aad,
};
pub use state::{
    ALL_THINKING_LEVELS, AssistantTurnView, BashBlockView, BudgetSummarySnapshot,
    DEFAULT_MODEL_NAME, DaemonInfoSnapshot, DiagnosticErrorEntry, DivergentBranchNotice,
    FALLBACK_MODELS, ImageMarkerView, InboundPolicySnapshot, InboxFilterCounts,
    MAX_DIAGNOSTIC_ERRORS, MeshStatusSnapshot, PwaPendingUpdate, PwaReleaseVerification,
    QueuedPromptChip, RelayFailoverState, RemoteInboxNodeStatus, RemoteSessionContext,
    RendezvousPairingView, SwarmKey, SwarmTreeRow, ThoughtBlockState, TreeNodeRow, UiTrustMode,
    WebCardChoice, WebCardKind, WebCardStatus, WebCardView, WebSessionSummary, WebSwarmSummary,
    WebTranscriptItem, WebUiState, extract_mentions, model_badges, thinking_level_label,
};
pub use transport::{
    ActiveModal, ConnectionStatus, EnvelopeCodec, InboxFilter, InspectorTab, PlaintextJsonCodec,
    QueueTransport, SwarmTab, ThemeMode, TransportError, TransportKind, UiEvent, WebTransport,
    WebView,
};
pub use wasm_abi::{
    ABI_ERR_CRYPTO, ABI_ERR_JSON, ABI_ERR_UNINITIALIZED, ABI_ERR_UTF8, ABI_OK, RoutedOutgoingRpc,
    WasmHostBridge,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        ApprovalRecord, ApprovalStatus, AssistantPart, BoardEntry, CoreTool,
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
            direnv_mode: None,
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
            idempotency_key: None,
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

        // Reconnect succeeds -> emits session events.subscribe with after_seq = 11,
        // plus busy-session refresh (#242), global events.subscribe, and swarm.list (#264)!
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 5);
        assert_eq!(reqs[0].method, "events.subscribe");
        assert_eq!(reqs[0].params["after_seq"], json!(11));
        assert_eq!(reqs[1].method, "session.open");
        assert_eq!(reqs[2].method, "events.subscribe");
        assert_eq!(reqs[3].method, "swarm.list");
        assert_eq!(reqs[4].method, "daemon.info");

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
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "Root prompt".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 3,
                kind: EntryKind::UserMessage {
                    text: "Branch A".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 4,
                kind: EntryKind::UserMessage {
                    text: "Branch B".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
        };

        let mut state = WebUiState::new();
        state.hydrate_swarm(
            roster,
            vec![BoardEntry {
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
                kind: epsilon_proto::BoardEntryKind::Message,
                thread_id: None,
                reply_to: None,
                payload: None,
                resolves_op_id: None,
                resolution: None,
            }],
            1,
        );
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;
        state
            .expanded_swarms
            .insert(SwarmKey::local(SwarmId::from("sw-wave2")));

        // Coordinator is flattened out of worker tree (Swarm row IS coordinator chat).
        let rows = state.build_swarm_tree_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].name.as_str(), rows[0].depth), ("maker-a", 0));
        assert_eq!((rows[1].name.as_str(), rows[1].depth), ("sub-checker", 1));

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
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: Default::default(),
                    disposition: None,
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
                archived: false,
                archived_at_ms: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                archived: false,
                archived_at_ms: None,
            },
            vec![],
            0,
        );
        let scope = EventScope::Swarm(SwarmId::from("sw-live"));
        let msg = BoardEntry {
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
            kind: epsilon_proto::BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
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
            idempotency_key: None,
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
    fn rpc_error_response_logs_quietly_to_diagnostics_without_banner_shouting() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            reqs[0].id.clone(),
            RpcError::new(RpcError::INTERNAL_ERROR, "daemon busy"),
        )));
        assert!(state.status_banner.is_none());
        assert!(
            state
                .recent_rpc_errors
                .back()
                .is_some_and(|e| e.message.contains("daemon busy"))
        );
        let html = state.render_app_html();
        assert!(!html.contains("eps-banner-error"));
        assert!(html.contains("eps-status-diag-dot"));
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
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-theme"),
            title: Some("Solo Thread".to_owned()),
            workspace_path: "/tmp/solo".to_owned(),
            state: SessionState::Idle,
            model: None,
            swarm_id: None,
            agent_name: None,
            project_key: None,
            host_peer: None,
        });
        assert!(state.render_app_html().contains("theme-dark"));
        state.handle_ui_event(UiEvent::ToggleTheme, &mut transport);
        assert!(state.render_app_html().contains("theme-light"));
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Sessions,
            },
            &mut transport,
        );
        let html = state.render_app_html();
        assert!(html.contains("eps-sidebar-top-chats"));
        assert!(html.contains("Solo Thread"));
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
            .enqueue_list_sessions(&mut transport)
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
        assert_eq!(reqs.len(), 13);
        assert_eq!(reqs[11].method, "daemon.info");
        assert_eq!(reqs[12].method, "cos.list");
        assert_eq!(reqs[12].params, json!({ "include_disabled": true }));
        assert_eq!(reqs[0].method, "session.list");
        assert_eq!(reqs[1].method, "swarm.list");
        assert_eq!(reqs[2].method, "project.list");
        assert_eq!(reqs[3].method, "user_agent.status");
        assert_eq!(reqs[4].method, "models.list");
        assert_eq!(reqs[5].method, "task.list");
        assert_eq!(reqs[6].method, "mesh.gateway.snapshot");
        assert_eq!(reqs[6].params, json!({ "refresh_remote": false }));
        assert_eq!(reqs[7].method, "inbox.list");
        assert_eq!(
            reqs[7].params,
            json!({
                "pending_only": false,
                "include_remote": true,
                "include_snoozed": true,
                "include_resolved": true
            })
        );
        assert_eq!(reqs[8].method, "mesh.list");
        assert_eq!(reqs[8].params, json!({}));
        assert_eq!(reqs[9].method, "agent.list");
        assert_eq!(reqs[9].params, json!({}));
        assert_eq!(reqs[10].method, "events.subscribe");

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

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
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
                "toggle_project_group" | "toggle_project_idle_swarms" => {
                    json!({ "type": tag, "slug": "epsilon" })
                }
                "toggle_idle_projects" => json!({ "type": tag }),
                "set_sidebar_filter_mode" => json!({ "type": tag, "mode": "active" }),
                "set_sidebar_query" => json!({ "type": tag, "query": "epsilon" }),
                "toggle_swarm_tree_node" => json!({
                    "type": tag,
                    "swarm_id": "swarm-1",
                    "host_peer": null,
                    "member_name": "coordinator"
                }),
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
                "open_inbox"
                | "open_branches_modal"
                | "open_tasks_modal"
                | "refresh_agents"
                | "load_older_entries"
                | "load_more_board"
                | "toggle_reflections"
                | "toggle_agents_retired"
                | "dismiss_completed_tasks" => {
                    json!({ "type": tag })
                }
                "set_agents_filter" => json!({ "type": tag, "query": "coord" }),
                "set_agents_status_filter" => json!({ "type": tag, "status": "active" }),
                "set_board_urgent" => json!({ "type": tag, "urgent": true }),
                "set_model_popover_open" => json!({ "type": tag, "open": true }),
                "set_tasks_filter" => json!({ "type": tag, "filter": "failed" }),
                "toggle_task_log" => json!({ "type": tag, "task_id": "task-1" }),
                "open_file_ref" => {
                    json!({ "type": tag, "uri": "epsilon://ws/README.md", "title": "README.md" })
                }
                "open_artifact_card" => {
                    json!({ "type": tag, "card_id": "art-1", "scope_id": "scope-1", "item_idx": 0 })
                }
                "close_artifact_drawer" => json!({ "type": tag }),
                "select_artifact_tab" => json!({ "type": tag, "index": 0 }),
                "set_artifact_preview_mode" => json!({ "type": tag, "mode": "rendered" }),
                "set_board_artifact_filter" => json!({ "type": tag, "filter": "artifacts" }),
                "prefetch_session" => json!({ "type": tag, "session_id": "sess-1" }),
                "switch_swarm_tab" => json!({ "type": tag, "tab": "board" }),
                "open_project" => json!({ "type": tag, "slug": "atlas" }),
                "switch_project_tab" => json!({ "type": tag, "tab": "inbox" }),
                "enable_project_cos" => {
                    json!({ "type": tag, "slug": "atlas", "boundary": "standard" })
                }
                "open_project_cos" => {
                    json!({ "type": tag, "slug": "atlas", "focus_entry_id": "e-1" })
                }
                "fork_branch" => json!({ "type": tag, "target_id": "e1" }),
                "reconcile_branch" => json!({ "type": tag, "strategy": "keep_separate" }),
                "spawn_agent" => json!({
                    "type": tag,
                    "kind": "solo",
                    "name": "worker-1",
                    "swarm_id": null,
                    "workspace_path": "/repo",
                    "workspace_mode": "worktree",
                    "skills": ["builtin:chief-of-staff"],
                    "title": "Worker"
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
            idempotency_key: None,
        };
        let e2 = SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 200,
            kind: EntryKind::UserMessage {
                text: "Before disconnect".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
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

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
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
            idempotency_key: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
        };
        let board_a: Vec<BoardEntry> = (1..=50)
            .map(|seq| BoardEntry {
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
                kind: epsilon_proto::BoardEntryKind::Message,
                thread_id: None,
                reply_to: None,
                payload: None,
                resolves_op_id: None,
                resolution: None,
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

        // Refreshing the SAME Swarm A should preserve board messages and list from seq 50.
        state.handle_ui_event(UiEvent::RefreshSwarm, &mut transport);
        let refresh_reqs = transport.drain_outgoing_requests();
        let refresh_tail = refresh_reqs
            .iter()
            .find(|r| r.method == "board.list")
            .expect("board.list on refresh");
        assert_eq!(refresh_tail.params["since_seq"], json!(50));
        assert_eq!(state.board_messages.len(), 50);

        // Switching to Swarm B MUST clear board_messages, swarm_roster, and selected_swarm_member,
        // and request `board.list` with `since_seq: 0`.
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
            .find(|r| r.method == "board.list")
            .expect("board.list on switch");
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
                    idempotency_key: None,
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
                    idempotency_key: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                archived: false,
                archived_at_ms: None,
            },
            vec![],
            0,
        );
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;

        // Coordinator is flattened out of worker rows; direct children promoted to depth 0.
        let rows = state.build_swarm_tree_rows();
        let summary: Vec<(&str, usize, Option<&str>)> = rows
            .iter()
            .map(|r| (r.name.as_str(), r.depth, r.parent.as_deref()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("lead", 0, Some("coordinator")),
                ("worker-reparented", 1, Some("lead")),
                ("worker-legacy", 1, Some("lead")),
            ]
        );

        let html = state.render_app_html();
        assert!(html.contains("[proj:mesh-core]"));
    }

    #[test]
    fn swarm_header_escapes_project_badge_and_omits_when_absent() {
        let mut state = WebUiState::new();
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;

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
                archived: false,
                archived_at_ms: None,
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
                archived: false,
                archived_at_ms: None,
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
                        base64_data: "iVBORw0KGgo=".to_owned(),
                        path: Some("shots/ui.png".to_owned()),
                        artifact_sha256: None,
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
                        artifact_sha256: None,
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
                        artifact_sha256: None,
                    }),
                },
            },
        ));

        let html = state.render_app_html();
        assert!(html.contains(r#"src="data:image/png;base64,iVBORw0KGgo=""#));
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
                    kind: epsilon_proto::ProjectKind::Repo,
                    area_uuid: None,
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
                    inherit_global_mcp: None,
                    skills_paths: vec![],
                    reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                    direnv_mode: None,
                    cos: None,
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
        assert!(html.contains("Chief of Staff"));
        assert!(html.contains("home-box"));
        // All projects default expanded in calm All mode (no Idle Projects drawer) and show token budget.
        assert!(!html.contains("Idle Projects"));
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

        // Collapsing project hides its body; toggling again expands it.
        state.handle_ui_event(
            UiEvent::ToggleProjectGroup {
                slug: ProjectSlug::from("epsilon"),
            },
            &mut transport,
        );
        let collapsed_html = state.render_app_html();
        assert!(collapsed_html.contains("Epsilon Core"));
        assert!(!collapsed_html.contains("85%"));
        assert!(!collapsed_html.contains("style=\""));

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

        // Sidebar collapse works cleanly and permanent right-hand inspector is retired (#235)
        state.handle_ui_event(UiEvent::ToggleSidebar, &mut transport);
        assert!(!state.sidebar_open);
        assert!(state.render_app_html().contains("is-sidebar-collapsed"));
        assert!(!state.inspector_open);
        assert!(
            !state
                .render_app_html()
                .contains(r#"<aside class="eps-inspector""#)
        );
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
                project: None,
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
            bridge.state().active_session_id,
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
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: Default::default(),
                    disposition: None,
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
                archived: false,
                archived_at_ms: None,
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

        // Verify sidebar Swarm rows open coordinator chat directly (no redundant coordinator child row).
        let html = state.render_app_html();
        assert!(html.contains(r#"data-action="open-swarm" data-swarm-id="swarm-a""#));
        assert!(html.contains(r#"data-action="open-swarm" data-swarm-id="swarm-b""#));
        assert!(!html.contains(r#"data-member="coordinator""#));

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

        // 2. Switch active swarm back to swarm-a and jump via Command Palette to Swarm B (opens coordinator chat).
        state.hydrate_swarm(make_roster("swarm-a", "sess-coord-a"), vec![], 0);
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::CommandPalette,
                project: None,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::UpdatePaletteQuery {
                query: "Swarm swarm-b".to_owned(),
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
    fn retired_right_inspector_routes_swarm_board_center_tab_and_branches_modal() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Chat-first: OpenSwarm opens coordinator Chat directly with ZERO right-hand inspector sidebar.
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-1".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(state.swarm_tab, SwarmTab::Chat);
        assert!(!state.inspector_open);

        // Switching to Swarm Board tab renders full-width center board with zero right inspector.
        state.handle_ui_event(
            UiEvent::SwitchSwarmTab {
                tab: SwarmTab::Board,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Swarm);
        assert_eq!(state.swarm_tab, SwarmTab::Board);
        let board_html = state.render_app_html();
        assert!(!board_html.contains(r#"<aside class="eps-inspector""#));
        assert!(board_html.contains("eps-board-canvas"));
        assert!(board_html.contains("eps-swarm-tabs"));

        // Cmd+. (ToggleInspector) toggles cleanly back to Chat transcript.
        state.handle_ui_event(UiEvent::ToggleInspector, &mut transport);
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(state.swarm_tab, SwarmTab::Chat);
        assert!(
            !state
                .render_app_html()
                .contains(r#"<aside class="eps-inspector""#)
        );

        // SwitchView(Tree) opens the on-demand Branches modal without any right sidebar.
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Tree,
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::Branches);
        let modal_html = state.render_app_html();
        assert!(modal_html.contains("eps-branches-modal"));
        assert!(!modal_html.contains(r#"<aside class="eps-inspector""#));
        state.handle_ui_event(UiEvent::CloseModal, &mut transport);
        assert_eq!(state.active_modal, ActiveModal::None);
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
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
                        kind: epsilon_proto::ProjectKind::Repo,
                        area_uuid: None,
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
                        inherit_global_mcp: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        direnv_mode: None,
                        cos: None,
                        created_at_ms: 1,
                        updated_at_ms: 2,
                    }],
                    swarms: vec![local_swarm],
                    sessions: vec![],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(1_000),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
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
                        kind: epsilon_proto::ProjectKind::Repo,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        direnv_mode: None,
                        cos: None,
                        created_at_ms: 1,
                        updated_at_ms: 2,
                    }],
                    swarms: vec![remote_swarm],
                    sessions: vec![],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(1_000),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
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
            relay: None,
        };

        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[6].id.clone(),
            serde_json::to_value(snapshot).unwrap(),
        )));

        // Expand hybrid swarm to verify its remote worker pill + open Nodes modal to verify nodes list.
        state
            .expanded_swarms
            .insert(SwarmKey::local(SwarmId::from("sw-hybrid")));
        state.active_modal = ActiveModal::Nodes;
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
        state.active_modal = ActiveModal::None;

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

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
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

        // Online DevServer peer is writable via mesh.gateway.proxy (ADR 0024): no blanket read-only wall!
        let remote_html = state.render_app_html();
        assert!(remote_html.contains("Connected to remote session on <strong>dev-server</strong>"));
        assert!(!remote_html.contains("eps-composer is-readonly"));
        assert!(remote_html.contains("Remote GPU benchmark"));
        assert!(!remote_html.contains(r#"style=""#));

        // Submitting a prompt routes session.prompt to peer-dev via mesh.gateway.proxy (never local session.prompt).
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "run remote gpu step".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        let prompt_reqs = transport.drain_outgoing_requests();
        assert_eq!(prompt_reqs.len(), 1);
        assert_eq!(prompt_reqs[0].method, "mesh.gateway.proxy");
        assert_eq!(prompt_reqs[0].params["peer_id"], "peer-dev");
        assert_eq!(prompt_reqs[0].params["method"], "session.prompt");
        assert_eq!(
            prompt_reqs[0].params["params"]["session_id"],
            "sess-remote-gpu"
        );
        assert_eq!(
            prompt_reqs[0].params["params"]["text"],
            "run remote gpu step"
        );

        // When the peer is non-writable (e.g. EphemeralVm or offline/revoked), calm read-only badge returns
        // and SubmitPrompt fails closed without sending any RPC.
        state
            .mesh_nodes
            .iter_mut()
            .find(|n| n.peer_id == PeerId::from("peer-dev"))
            .expect("peer-dev")
            .trust_tier = NodeTrustTier::EphemeralVm;
        let ro_html = state.render_app_html();
        assert!(ro_html.contains("Viewing remote session on <strong>dev-server</strong>"));
        assert!(ro_html.contains("read-only"));
        assert!(ro_html.contains("eps-composer is-readonly"));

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

        // Switching back to a local session clears the remote session banner.
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-local-coord".to_owned(),
            },
            &mut transport,
        );
        assert!(state.remote_session_view.is_none());
        let local_html = state.render_app_html();
        assert!(!local_html.contains("Viewing remote session on"));
        assert!(!local_html.contains("Connected to remote session on"));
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
        // Inbox lives inside Chief of Staff surface with calm numeric badge pills.
        assert!(html.contains("eps-cos-tabs"));
        assert!(html.contains("eps-inbox-count-pill"));
        assert!(html.contains("eps-tab-badge"));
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
                peer_id: None,
                card_id: None,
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
                peer_id: None,
                card_id: None,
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
                peer_id: None,
                card_id: None,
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
            project_key: None,
            host_peer: None,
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

        // Command Palette includes Attention Inbox, Nodes & Devices, Refresh Mesh Nodes, and Promote Session to Swarm.
        let palette = build_palette_items(&state, "");
        assert!(palette.iter().any(|p| p.title == "Attention Inbox"));
        assert!(palette.iter().any(|p| p.title == "Nodes & Devices"));
        assert!(palette.iter().any(|p| p.title == "Refresh Mesh Nodes"));
        assert!(
            palette
                .iter()
                .any(|p| p.title == "Promote Session to Swarm")
        );

        // Open Promote modal -> collapsed onto unified SpawnAgent modal with new_board checked (ADR 0028).
        state.handle_ui_event(
            UiEvent::OpenPromoteModal {
                session_id: Some("sess-solo-7".to_owned()),
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::PromoteSession);
        let modal_html = state.render_app_html();
        assert!(modal_html.contains("Spawn Agent"));
        assert!(modal_html.contains(r#"data-action="spawn-agent-node""#));
        assert!(modal_html.contains(r#"name="new_board" checked"#));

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
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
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

        // Opening PairMobile modal renders v3 Pair Mobile card with ZERO secret echo or inline styles.
        bridge
            .handle_ui_event_str(r#"{"type":"open_modal","modal":"pair_mobile"}"#)
            .expect("open pair_mobile modal");
        let modal_html = bridge.render_html_buf().to_owned();
        assert!(modal_html.contains("Pair Mobile Device"));
        assert!(modal_html.contains("Zero-Knowledge Rendezvous"));
        assert!(!modal_html.contains("SwarmKey (64 lowercase hex)"));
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
        assert!(bridge.state().rendezvous_pairing.is_none());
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
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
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
            .enqueue_list_mesh_peers(&mut paired_tx)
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
            .enqueue_list_mesh_peers(&mut paired_tx)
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
            cos_agents: Vec::new(),
            last_refreshed_ms: Some(1_000),
            health_state: None,
            transport_path: Default::default(),
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        });
        state
            .peer_labels
            .insert(PeerId::from(raw_hex_peer), "build-server".to_owned());

        let default_html = state.render_app_html();
        assert!(
            !default_html.contains(raw_hex_peer),
            "default UI must never expose raw 64-char hex PeerIds"
        );
        assert!(!default_html.contains(r#"style=""#));

        // Opening Nodes & Devices modal shows human node label with zero raw 64-char hex PeerIds.
        state.active_modal = ActiveModal::Nodes;
        let nodes_html = state.render_app_html();
        assert!(nodes_html.contains("build-server"));
        assert!(!nodes_html.contains(raw_hex_peer));
        assert!(!nodes_html.contains(r#"style=""#));
    }

    #[test]
    fn d72_diagnostics_drawer_hidden_by_default_opens_via_ui_slash_palette_and_escapes_xss() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Boot fetches `daemon.info` for live provider readiness (Stage 1 onboarding),
        // while keeping heavy diagnostics RPCs on-demand and the drawer strictly hidden.
        state.bootstrap(&mut transport);
        let boot_reqs = transport.drain_outgoing_requests();
        assert!(boot_reqs.iter().any(|r| r.method == "daemon.info"));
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
                ephemeral: false,
                depth: 0,
                last_board_seq: 0,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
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
                ephemeral: false,
                depth: 0,
                last_board_seq: 0,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
                ephemeral: false,
                depth: 1,
                last_board_seq: 0,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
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
            archived: false,
            archived_at_ms: None,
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
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(100),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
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
                        kind: epsilon_proto::ProjectKind::Repo,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        direnv_mode: None,
                        cos: None,
                        created_at_ms: 10,
                        updated_at_ms: 20,
                    }],
                    swarms: vec![remote_self_host],
                    sessions: vec![],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(200),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
            ],
            budgets: vec![],
            pending_approvals_count: 0,
            relay: None,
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

        let local_key = SwarmKey::local(SwarmId::from("self-host"));
        let remote_key = SwarmKey::remote(remote_peer.clone(), SwarmId::from("self-host"));

        // Both swarms default collapsed until explicitly expanded!
        assert!(state.is_swarm_collapsed(&local_key));
        assert!(state.is_swarm_collapsed(&remote_key));

        // Expanding remote self-host reveals `ui-director` without affecting local self-host.
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "self-host".to_owned(),
                host_peer: Some(remote_peer.clone()),
            },
            &mut transport,
        );
        assert!(!state.is_swarm_collapsed(&remote_key));
        assert!(state.is_swarm_collapsed(&local_key));

        let html = state.render_app_html();
        assert!(html.contains("Local Old Self-Host"));
        assert!(html.contains("Live Server Self-Host"));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("ui-director"));
        assert!(html.contains(r#"data-host-peer="peer-server-remote""#));

        // Toggling local self-host expands it independently via `expanded_swarms`.
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "self-host".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(state.expanded_swarms.contains(&local_key));
        assert!(!state.is_swarm_collapsed(&local_key));
        assert!(!state.is_swarm_collapsed(&remote_key));
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "self-host".to_owned(),
                host_peer: Some(remote_peer.clone()),
            },
            &mut transport,
        );
        assert!(!state.expanded_swarms.contains(&remote_key));
        assert!(state.is_swarm_collapsed(&remote_key));
        assert!(!state.is_swarm_collapsed(&local_key));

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
            peer_id: None,
            node_label: None,
            author: "ui-director".to_owned(),
            delegated_by: None,
            title: "Remote question".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Pick one".to_owned(),
                choices: vec![WebCardChoice::new("A", "A")],
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        });
        // Online DevServer remote swarm is writable via mesh.gateway.proxy (ADR 0024).
        let writable_board_html = state.render_app_html();
        assert!(writable_board_html.contains("Posting to <strong>dev-server</strong>"));
        assert!(writable_board_html.contains(r#"data-action="post-board""#));
        assert!(writable_board_html.contains(r#"data-action="respond-card""#));
        assert!(!writable_board_html.contains(r#"style=""#));

        state.handle_ui_event(
            UiEvent::PostBoard {
                from: "owner".to_owned(),
                body: "ping @worker on remote".to_owned(),
                urgent: false,
            },
            &mut transport,
        );
        let post_reqs = transport.drain_outgoing_requests();
        assert_eq!(post_reqs.len(), 1);
        assert_eq!(post_reqs[0].method, "mesh.gateway.proxy");
        assert_eq!(post_reqs[0].params["peer_id"], remote_peer.as_str());
        assert_eq!(post_reqs[0].params["method"], "board.post");
        assert_eq!(post_reqs[0].params["params"]["swarm_id"], "self-host");
        assert_eq!(
            post_reqs[0].params["params"]["body"],
            "ping @worker on remote"
        );

        // When remote_peer is non-writable (e.g. Revoked), board falls back to calm read-only mode
        // and PostBoard fails closed without sending any RPC.
        state
            .mesh_nodes
            .iter_mut()
            .find(|n| n.peer_id == remote_peer)
            .expect("remote_peer")
            .health_state = Some(epsilon_proto::NodeHealthState::Revoked);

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
                peer_id: Some(PeerId::from("peer-dev")),
                choice: Some("A".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        let remote_resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(remote_resp_reqs.len(), 1);
        assert_eq!(remote_resp_reqs[0].method, "inbox.respond");
        assert_eq!(remote_resp_reqs[0].params["peer_id"], "peer-dev");

        // Local inbox cards remain interactive even while viewing a remote swarm!
        state.inbox_cards.push(WebCardView {
            card_id: "local-inbox-card-1".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("self-host")),
            peer_id: None,
            node_label: None,
            author: "coordinator".to_owned(),
            delegated_by: None,
            title: "Local inbox question".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Proceed?".to_owned(),
                choices: vec![WebCardChoice::new("Yes", "Yes")],
                multi_select: false,
                allow_freeform: false,
            },
            response_summary: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        });
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "local-inbox-card-1".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                peer_id: None,
                choice: Some("Yes".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        let inbox_resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(inbox_resp_reqs.len(), 1);
        assert_eq!(inbox_resp_reqs[0].method, "inbox.respond");

        // MUST #3a: Local BoardPosted while viewing remote self-host increments local unread mentions
        // and does NOT append into the remote board feed!
        state.apply_server_frame(event_frame(
            1,
            EventScope::Swarm(SwarmId::from("self-host")),
            DaemonEvent::BoardPosted {
                message: BoardEntry {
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
                    kind: epsilon_proto::BoardEntryKind::Message,
                    thread_id: None,
                    reply_to: None,
                    payload: None,
                    resolves_op_id: None,
                    resolution: None,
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
                archived: false,
                archived_at_ms: None,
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

                    from: None,
                    delegated_by: None,
                },
                    idempotency_key: None,
                },
                SessionEntry {
                    id: EntryId::from("e-2"),
                    parent_id: Some(EntryId::from("e-1")),
                    ts_ms: 2,
                    kind: EntryKind::UserMessage {
                        text: "[System Notice (SwarmMention) from swarm:self-host/coordinator]\ninternal wakeup".to_owned(),
                        mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                    idempotency_key: None,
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

        // Clicking a choice emits canonical `inbox.respond` RPC (`from: "user"`, `selected_choice`).
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-q-1".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                peer_id: None,
                choice: Some("Warm Paper Light".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        let resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(resp_reqs.len(), 1);
        assert_eq!(resp_reqs[0].method, "inbox.respond");
        assert_eq!(resp_reqs[0].params["card_id"], "card-q-1");
        assert_eq!(resp_reqs[0].params["from"], "user");
        assert_eq!(resp_reqs[0].params["swarm_id"], "self-host");
        assert_eq!(
            resp_reqs[0].params["selected_choice"],
            json!("Warm Paper Light")
        );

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
                relay: None,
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

        // RespondCard submits `inbox.respond` with `from: "user"`, `swarm_id`, `selected_choice: "opt_canary"`.
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-live-q1".to_owned(),
                swarm_id: None,
                peer_id: None,
                choice: Some("opt_canary".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        let resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(resp_reqs.len(), 1);
        assert_eq!(resp_reqs[0].method, "inbox.respond");
        assert_eq!(resp_reqs[0].params["from"], "user");
        assert_eq!(resp_reqs[0].params["swarm_id"], "self-host");
        assert_eq!(resp_reqs[0].params["card_id"], "card-live-q1");
        assert_eq!(resp_reqs[0].params["selected_choice"], json!("opt_canary"));
    }

    #[test]
    fn d83_canonical_projection_five_tiers_filters_remote_nodes_and_provenance() {
        use epsilon_proto::{
            InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
        };

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        state.handle_ui_event(UiEvent::OpenInbox, &mut transport);
        let list_reqs = transport.drain_outgoing_requests();
        assert_eq!(list_reqs.len(), 1);
        assert_eq!(list_reqs[0].method, "inbox.list");
        assert_eq!(list_reqs[0].params["include_remote"], json!(true));
        assert_eq!(list_reqs[0].params["include_snoozed"], json!(true));

        let snap = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "appr-pending".to_owned(),
                    approval_id: Some("appr-pending".to_owned()),
                    tier: InboxTier::NeedsApproval,
                    item_kind: Some(InboxItemKind::Approval),
                    card_kind: Some("approval".to_owned()),
                    node_label: Some("dev-box".to_owned()),
                    peer_id: Some(PeerId::from("peer-remote-1")),
                    swarm_id: Some(SwarmId::from("self-host")),
                    from: Some("chief-of-staff".to_owned()),
                    delegated_by: Some("user".to_owned()),
                    title: "Approve remote spawn".to_owned(),
                    summary: "Spawn worker on dev-box".to_owned(),
                    status: "pending".to_owned(),
                    created_at_ms: 100,
                    updated_at_ms: 100,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card-question".to_owned(),
                    card_id: Some("card-question".to_owned()),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    node_label: Some("mac".to_owned()),
                    swarm_id: Some(SwarmId::from("self-host")),
                    from: Some("director".to_owned()),
                    title: "Design Choice".to_owned(),
                    summary: "Proceed with A?".to_owned(),
                    status: "open".to_owned(),
                    created_at_ms: 200,
                    updated_at_ms: 200,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card-alert".to_owned(),
                    card_id: Some("card-alert".to_owned()),
                    tier: InboxTier::AlertsAndUpdates,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("alert".to_owned()),
                    node_label: Some("mac".to_owned()),
                    from: Some("daemon".to_owned()),
                    title: "Stall Warning".to_owned(),
                    summary: "Worker stalled".to_owned(),
                    status: "open".to_owned(),
                    created_at_ms: 300,
                    updated_at_ms: 300,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card-snoozed".to_owned(),
                    card_id: Some("card-snoozed".to_owned()),
                    tier: InboxTier::Snoozed,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    node_label: Some("mac".to_owned()),
                    from: Some("builder".to_owned()),
                    title: "Deferred Q".to_owned(),
                    summary: "Later".to_owned(),
                    status: "open".to_owned(),
                    snoozed_until_ms: Some(9_999_999),
                    wake_on_activity: true,
                    created_at_ms: 400,
                    updated_at_ms: 400,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card-resolved".to_owned(),
                    card_id: Some("card-resolved".to_owned()),
                    tier: InboxTier::Resolved,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("handoff".to_owned()),
                    from: Some("builder".to_owned()),
                    title: "Done".to_owned(),
                    summary: "Finished".to_owned(),
                    status: "resolved".to_owned(),
                    created_at_ms: 500,
                    updated_at_ms: 500,
                    ..InboxProjectionItem::default()
                },
            ],
            1_000,
            4,
            None,
        );

        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            list_reqs[0].id.clone(),
            json!({
                "projection": snap,
                "remote_nodes": [
                    { "peer_id": "peer-remote-1", "node_label": "dev-box", "ok": true, "item_count": 1 },
                    { "peer_id": "peer-offline-2", "node_label": "gpu-box", "ok": false, "error": "timeout", "item_count": 0 }
                ],
                "local_peer_id": "peer-local",
                "local_node_label": "mac"
            }),
        )));

        assert_eq!(state.active_view, WebView::Inbox);
        assert_eq!(state.inbox_pending_count, 3);
        let counts = state.inbox_filter_counts();
        assert_eq!(counts.all_open, 3);
        assert_eq!(counts.approvals, 1);
        assert_eq!(counts.questions, 1);
        assert_eq!(counts.snoozed, 1);
        assert_eq!(counts.resolved, 1);

        let all_open_html = state.render_app_html();
        assert!(!all_open_html.contains(r#"<aside class="eps-inspector""#));
        assert!(all_open_html.contains("eps-inbox-canvas"));
        assert!(all_open_html.contains("dev-box"));
        assert!(all_open_html.contains("delegated by user"));
        assert!(all_open_html.contains("gpu-box · offline"));
        let pos_appr = all_open_html.find("appr-pending").expect("appr-pending");
        let pos_q = all_open_html.find("card-question").expect("card-question");
        let pos_alert = all_open_html.find("card-alert").expect("card-alert");
        let pos_snz = all_open_html
            .find(r#"<details class="eps-inbox-snoozed">"#)
            .expect("snoozed details");
        assert!(pos_appr < pos_q && pos_q < pos_alert && pos_alert < pos_snz);
        assert!(!all_open_html.contains("card-resolved"));
        assert!(!all_open_html.contains("style=\""));

        // Filter pills filter canonical projection items cleanly.
        for (filter, expected_ids) in [
            (InboxFilter::Approvals, vec!["appr-pending"]),
            (InboxFilter::Questions, vec!["card-question"]),
            (InboxFilter::Snoozed, vec!["card-snoozed"]),
            (InboxFilter::Resolved, vec!["card-resolved"]),
        ] {
            state.handle_ui_event(UiEvent::SetInboxFilter { filter }, &mut transport);
            let ids: Vec<&str> = state
                .visible_inbox_items()
                .iter()
                .map(|it| it.id.as_str())
                .collect();
            assert_eq!(ids, expected_ids);
        }
    }

    #[test]
    fn d83_keyboard_triage_and_durable_inbox_triage_snooze_and_remote_respond() {
        use epsilon_proto::{
            InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
        };

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.local_peer_id = Some(PeerId::from("peer-local"));
        state.active_view = WebView::Inbox;
        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "appr-1".to_owned(),
                    approval_id: Some("appr-1".to_owned()),
                    tier: InboxTier::NeedsApproval,
                    item_kind: Some(InboxItemKind::Approval),
                    card_kind: Some("approval".to_owned()),
                    title: "Approve".to_owned(),
                    summary: "Spawn".to_owned(),
                    status: "pending".to_owned(),
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card-q-1".to_owned(),
                    card_id: Some("card-q-1".to_owned()),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    peer_id: Some(PeerId::from("peer-remote")),
                    node_label: Some("dev-box".to_owned()),
                    swarm_id: Some(SwarmId::from("self-host")),
                    title: "Question 1".to_owned(),
                    summary: "Ship it?".to_owned(),
                    status: "open".to_owned(),
                    ..InboxProjectionItem::default()
                },
            ],
            10_000,
            2,
            None,
        );
        state.recompute_inbox_pending_count();

        // j/k navigation with deterministic clamping.
        assert_eq!(state.inbox_selected_index, 0);
        state.handle_ui_event(UiEvent::InboxMove { delta: -1 }, &mut transport);
        assert_eq!(state.inbox_selected_index, 0);
        state.handle_ui_event(UiEvent::InboxMove { delta: 1 }, &mut transport);
        assert_eq!(state.inbox_selected_index, 1);

        // Enter toggles expand on focused item.
        state.handle_ui_event(UiEvent::InboxToggleExpand { item_id: None }, &mut transport);
        assert!(state.inbox_expanded_ids.contains("card-q-1"));
        let html = state.render_app_html();
        assert!(html.contains("eps-triage-focused is-expanded"));
        assert!(html.contains("j/k navigate"));

        // Quick snooze (`s`) emits durable `inbox.triage` RPC (ZERO ephemeral RAM snooze state!).
        state.handle_ui_event(
            UiEvent::InboxQuickSnooze {
                now_ms: Some(50_000),
            },
            &mut transport,
        );
        let triage_reqs = transport.drain_outgoing_requests();
        assert_eq!(triage_reqs.len(), 1);
        assert_eq!(triage_reqs[0].method, "inbox.triage");
        assert_eq!(triage_reqs[0].params["card_id"], "card-q-1");
        assert_eq!(triage_reqs[0].params["snoozed_until_ms"], 3_650_000);
        assert_eq!(triage_reqs[0].params["wake_on_activity"], json!(true));
        assert_eq!(triage_reqs[0].params["actor"], "user");
        assert_eq!(triage_reqs[0].params["peer_id"], "peer-remote");

        // Applying triage response updates canonical projection tier & badge count cleanly!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            triage_reqs[0].id.clone(),
            json!({
                "snoozed": true,
                "triage": { "card_id": "card-q-1", "snoozed_until_ms": 3_650_000, "wake_on_activity": true }
            }),
        )));
        assert_eq!(state.inbox_pending_count, 1);
        assert_eq!(state.inbox_projection.counts.snoozed, 1);
        assert_eq!(state.inbox_selected_index, 0);

        // Quick approve (`a`) on local approval emits `inbox.approve`.
        state.handle_ui_event(UiEvent::InboxQuickApprove, &mut transport);
        let appr_reqs = transport.drain_outgoing_requests();
        assert_eq!(appr_reqs.len(), 1);
        assert_eq!(appr_reqs[0].method, "inbox.approve");
        assert_eq!(appr_reqs[0].params["approval_id"], "appr-1");

        // Switch to Snoozed filter and press `s` to emit durable unsnooze (`snoozed_until_ms: null`).
        state.handle_ui_event(
            UiEvent::SetInboxFilter {
                filter: InboxFilter::Snoozed,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::InboxQuickSnooze {
                now_ms: Some(60_000),
            },
            &mut transport,
        );
        let unsnooze_reqs = transport.drain_outgoing_requests();
        assert_eq!(unsnooze_reqs.len(), 1);
        assert_eq!(unsnooze_reqs[0].method, "inbox.triage");
        assert!(unsnooze_reqs[0].params["snoozed_until_ms"].is_null());
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            unsnooze_reqs[0].id.clone(),
            json!({ "snoozed": false, "triage": { "card_id": "card-q-1", "snoozed_until_ms": null, "wake_on_activity": true } }),
        )));
        assert_eq!(state.inbox_pending_count, 2);

        // Remote card response routes via `inbox.respond` with `peer_id`!
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-q-1".to_owned(),
                swarm_id: Some("self-host".to_owned()),
                peer_id: None,
                choice: Some("yes".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        let resp_reqs = transport.drain_outgoing_requests();
        assert_eq!(resp_reqs.len(), 1);
        assert_eq!(resp_reqs[0].method, "inbox.respond");
        assert_eq!(resp_reqs[0].params["peer_id"], "peer-remote");
        assert_eq!(resp_reqs[0].params["selected_choice"], "yes");
    }

    #[test]
    fn d83_discuss_with_chief_of_staff_handoff_for_card_and_approval() {
        let mut state = WebUiState::new();
        state.projects.push(ProjectRecord {
            slug: ProjectSlug::from("self-host"),
            title: "Self Host".to_owned(),
            repo_path: "/work/self-host".to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: vec![],
            reflection_policy: epsilon_proto::ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("self-host"),
            title: "Self Host".to_owned(),
            member_count: 1,
            project: Some(ProjectSlug::from("self-host")),
            host_peer: None,
        });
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
        state.handle_ui_event(UiEvent::OpenInbox, &mut transport);
        let list_req = transport
            .drain_outgoing_requests()
            .pop()
            .expect("inbox.list");
        // PR-02 fallback: older daemon response without `"projection"` still works seamlessly!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            list_req.id,
            json!({
                "approvals": [make_sample_approval("appr-cos", ApprovalStatus::Pending)],
                "open_cards": [{
                    "card_id": "card-cos",
                    "swarm_id": "self-host",
                    "from": "inbox-cos-director",
                    "title": "Priority Triage",
                    "state": "open",
                    "kind": {
                        "card_kind": "question",
                        "prompt": "Approve schema v2?",
                        "choices": [
                            { "id": "yes_v2", "label": "Yes, ship v2" },
                            { "id": "hold", "label": "Hold" }
                        ],
                        "allow_freeform": true
                    }
                }]
            }),
        )));

        let inbox_html = state.render_app_html();
        assert!(inbox_html.contains("Chief of Staff"));
        assert!(inbox_html.contains(
            r#"data-action="discuss-with-cos" data-card-id="card-cos" data-is-approval="false""#
        ));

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
        assert!(state.composer_text.contains("Approve schema v2?"));
        let reqs = transport.drain_outgoing_requests();
        assert!(reqs.iter().any(|r| r.method == "session.open"));
    }

    #[test]
    fn d83_calm_empty_state_shows_active_agents_and_subtle_snoozed_count() {
        use epsilon_proto::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier};

        let mut state = WebUiState::new();
        state.active_view = WebView::Inbox;
        // Must be connected + model configured before InboxAllClear is permitted (ADR 0025).
        state.connection = ConnectionStatus::Connected;
        state.daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: true,
            projects_count: 1,
            ..DaemonInfoSnapshot::default()
        });
        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![InboxProjectionItem {
                id: "snz-1".to_owned(),
                tier: InboxTier::Snoozed,
                title: "Deferred".to_owned(),
                snoozed_until_ms: Some(9_000),
                wake_on_activity: true,
                ..InboxProjectionItem::default()
            }],
            1_000,
            1,
            None,
        );
        state.recompute_inbox_pending_count();
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-active"),
            title: Some("Solo Active".to_owned()),
            workspace_path: "/tmp/solo".to_owned(),
            model: Some(ModelConfig::new("gemini-4-neon")),
            state: SessionState::Streaming,
            swarm_id: None,
            agent_name: None,
            project_key: None,
            host_peer: None,
        });
        let html = state.render_app_html();
        assert!(html.contains("All clear — 1 agent active"));
        assert!(html.contains("1 snoozed"));
        assert!(
            html.contains("Approvals, blocking Questions, and Alerts across your Personal Mesh")
        );
    }

    #[test]
    fn issue242_streaming_tool_heavy_progress_and_guaranteed_turn_clearing() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let sid = SessionId::from("sess-cos-stream");
        state.hydrate_session(
            sample_meta("sess-cos-stream", None),
            SessionState::Idle,
            vec![],
            0,
        );

        // 1. Tool-heavy turn: TurnStarted -> ThoughtDelta -> ToolStarted -> BashOutputChunk -> ToolCompleted -> Compacting
        state.apply_server_frame(event_frame(
            1,
            EventScope::Session(sid.clone()),
            DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: None,
            },
        ));
        state.apply_server_frame(event_frame(
            2,
            EventScope::Session(sid.clone()),
            DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: "Checking all nodes".to_owned(),
            },
        ));
        state.apply_server_frame(event_frame(
            3,
            EventScope::Session(sid.clone()),
            DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-1".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "epsilon status --all-nodes" }),
                    thought_signature: None,
                },
            },
        ));
        state.apply_server_frame(event_frame(
            4,
            EventScope::Session(sid.clone()),
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-1".to_owned(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: "mac: online\ndev: online\n".to_owned(),
            },
        ));

        // Even in default non-trace view, live tool name, command preview, step count, and line count appear!
        assert!(!state.show_trace);
        assert_eq!(state.session_state, SessionState::RunningTool);
        let live_html = state.render_app_html();
        assert!(live_html.contains("Running bash"));
        assert!(live_html.contains("epsilon status --all-nodes"));
        assert!(live_html.contains("is-live"));

        // Completing tool transitions RunningTool -> Streaming (not prematurely "Completed"!).
        state.apply_server_frame(event_frame(
            5,
            EventScope::Session(sid.clone()),
            DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "ok".to_owned(),
                    exit_code: Some(0),
                    is_error: false,
                    skipped: false,
                    task_id: None,
                    spilled_log_path: None,
                    image: None,
                },
            },
        ));
        assert_eq!(state.session_state, SessionState::Streaming);
        let between_tools_html = state.render_app_html();
        assert!(between_tools_html.contains("is-live"));

        // Compacting state renders visible compacting indicator.
        state.apply_server_frame(event_frame(
            6,
            EventScope::Session(sid.clone()),
            DaemonEvent::SessionStateChanged {
                session_id: sid.clone(),
                state: SessionState::Compacting,
            },
        ));
        assert!(
            state
                .render_app_html()
                .contains("Compacting conversation context")
        );

        // TextDelta streams incrementally and renders live prose immediately!
        state.apply_server_frame(event_frame(
            7,
            EventScope::Session(sid.clone()),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "All nodes are healthy.".to_owned(),
            },
        ));
        let streaming_html = state.render_app_html();
        assert!(streaming_html.contains("All nodes are healthy."));
        assert!(streaming_html.contains("is-streaming"));

        // Even if SessionEntryAppended arrives BEFORE TurnCompleted with the same entry_id,
        // TurnCompleted MUST still clear streaming & busy flags cleanly!
        let eid = EntryId::from("e-turn-final");
        state.apply_server_frame(event_frame(
            8,
            EventScope::Session(sid.clone()),
            DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: SessionEntry {
                    id: eid.clone(),
                    parent_id: None,
                    ts_ms: 100,
                    kind: EntryKind::AssistantTurn {
                        parts: vec![AssistantPart::Text {
                            text: "All nodes are healthy.".to_owned(),
                            thought_signature: None,
                        }],
                        usage: None,
                        finish_reason: Some("stop".to_owned()),
                    },
                    idempotency_key: None,
                },
            },
        ));
        state.queued_prompts.push(QueuedPromptChip {
            text: "queued".to_owned(),
            mode: PromptMode::FollowUp,
        });
        state.apply_server_frame(event_frame(
            9,
            EventScope::Session(sid.clone()),
            DaemonEvent::TurnCompleted {
                session_id: sid.clone(),
                entry_id: eid,
                usage: None,
            },
        ));
        assert!(!state.is_session_busy());
        assert_eq!(state.session_state, SessionState::Idle);
        assert!(state.queued_prompts.is_empty());
        assert!(!state.transcript.iter().any(|item| match item {
            WebTranscriptItem::AssistantTurn(t) => t.streaming,
            WebTranscriptItem::BashBlock(b) => b.running,
            _ => false,
        }));

        // TurnError also clears running tools and streaming flags cleanly.
        state.apply_server_frame(event_frame(
            10,
            EventScope::Session(sid.clone()),
            DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-err".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "sleep 10" }),
                    thought_signature: None,
                },
            },
        ));
        assert!(state.is_session_busy());
        state.apply_server_frame(event_frame(
            11,
            EventScope::Session(sid.clone()),
            DaemonEvent::TurnError {
                session_id: sid.clone(),
                message: "provider timeout".to_owned(),
            },
        ));
        assert!(!state.is_session_busy());
        assert!(!state.transcript.iter().any(|item| matches!(
            item,
            WebTranscriptItem::BashBlock(b) if b.running
        )));

        // WS reconnect while busy issues BOTH events.subscribe AND session.open so stale spinners reconcile!
        state.session_state = SessionState::RunningTool;
        state.connection = ConnectionStatus::Reconnecting { attempt: 1 };
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut transport,
        );
        let reconn_reqs = transport.drain_outgoing_requests();
        assert!(reconn_reqs.iter().any(|r| r.method == "events.subscribe"));
        assert!(reconn_reqs.iter().any(|r| r.method == "session.open"));
    }

    #[test]
    fn unified_agent_spawn_with_skills_workspace_modes_and_offline_branch_reconciliation() {
        use epsilon_proto::AgentKind;

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. Unified agent.spawn with repeatable --skill tags and 5 WorkspaceModes
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::SpawnAgent,
                project: None,
            },
            &mut transport,
        );
        let modal_html = state.render_app_html();
        assert!(modal_html.contains("Spawn Agent"));
        for mode in ["none", "isolated", "inherit", "worktree", "fork"] {
            assert!(modal_html.contains(&format!(r#"value="{mode}""#)));
        }
        assert!(modal_html.contains("builtin:chief-of-staff"));
        assert!(!modal_html.contains("style=\""));

        let _ = transport.drain_outgoing_requests();
        state.handle_ui_event(
            UiEvent::SpawnAgent {
                kind: AgentKind::Solo,
                name: Some("reviewer".to_owned()),
                swarm_id: None,
                workspace_path: "/tmp/repo".to_owned(),
                workspace_mode: Some(WorkspaceMode::Isolated),
                skills: vec!["builtin:self-reflect, repo:reviewer".to_owned()],
                title: Some("Reviewer".to_owned()),
            },
            &mut transport,
        );
        let spawn_reqs = transport.drain_outgoing_requests();
        assert_eq!(spawn_reqs.len(), 1);
        assert_eq!(spawn_reqs[0].method, "agent.spawn");
        assert_eq!(spawn_reqs[0].params["workspace_mode"], "isolated");
        assert_eq!(
            spawn_reqs[0].params["skills"],
            json!(["builtin:self-reflect", "repo:reviewer"])
        );

        // PR-02 fallback: MethodNotFound on old daemon queues `session.create` automatically!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            spawn_reqs[0].id.clone(),
            RpcError::new(-32601, "method not found"),
        )));
        state.flush_followups(&mut transport);
        let fallback_reqs = transport.drain_outgoing_requests();
        assert_eq!(fallback_reqs.len(), 1);
        assert_eq!(fallback_reqs[0].method, "session.create");

        // 2. Offline-branch reconciliation pill + modal actions
        let sid = SessionId::from("sess-cos");
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-cos".to_owned(),
            },
            &mut transport,
        );
        let open_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("session.open");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            open_req.id,
            json!({
                "meta": sample_meta("sess-cos", Some("e-local")),
                "state": "idle",
                "entries": [],
                "latest_seq": 1,
                "divergent_branch": {
                    "node_label": "macbook-air",
                    "remote_head_id": "e-remote-7",
                    "remote_turn_count": 3,
                    "summary": "Drafted release checklist offline"
                }
            }),
        )));
        let pill_html = state.render_app_html();
        assert!(pill_html.contains("Also continued offline on macbook-air · Compare"));
        assert!(!pill_html.contains("style=\""));

        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::ReconcileBranch,
                project: None,
            },
            &mut transport,
        );
        let rec_html = state.render_app_html();
        assert!(rec_html.contains("Summarize &amp; fold in"));
        assert!(rec_html.contains("Switch branch"));
        assert!(rec_html.contains("Keep separate"));

        // Switch branch dispatches session.switch_branch to remote_head_id and clears notice.
        state.handle_ui_event(
            UiEvent::ReconcileBranch {
                strategy: "switch_branch".to_owned(),
            },
            &mut transport,
        );
        let sw_reqs = transport.drain_outgoing_requests();
        assert_eq!(sw_reqs.len(), 1);
        assert_eq!(sw_reqs[0].method, "session.switch_branch");
        assert_eq!(sw_reqs[0].params["session_id"], sid.as_str());
        assert_eq!(sw_reqs[0].params["target_id"], "e-remote-7");
        assert!(state.divergent_branch.is_none());
    }

    #[test]
    fn d83_xss_escaping_and_zero_inline_styles_across_all_new_views() {
        use epsilon_proto::{
            InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
        };

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let xss = r#"<script>alert(1)</script>"><img src=x onerror=alert(2)>"#;

        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![InboxProjectionItem {
                id: format!("card-{xss}"),
                card_id: Some(format!("card-{xss}")),
                tier: InboxTier::Questions,
                item_kind: Some(InboxItemKind::Card),
                card_kind: Some("question".to_owned()),
                node_label: Some(xss.to_owned()),
                from: Some(xss.to_owned()),
                delegated_by: Some(xss.to_owned()),
                title: xss.to_owned(),
                summary: xss.to_owned(),
                status: "open".to_owned(),
                ..InboxProjectionItem::default()
            }],
            100,
            1,
            None,
        );
        state.inbox_remote_nodes.push(RemoteInboxNodeStatus {
            peer_id: PeerId::from("p1"),
            node_label: xss.to_owned(),
            ok: false,
            error: Some(xss.to_owned()),
            item_count: 0,
        });
        state.divergent_branch = Some(DivergentBranchNotice {
            node_label: xss.to_owned(),
            peer_id: None,
            local_head_id: None,
            remote_head_id: None,
            summary: Some(xss.to_owned()),
            remote_turn_count: 2,
        });
        state.recompute_inbox_pending_count();
        state.active_view = WebView::Inbox;

        for filter in [
            InboxFilter::AllOpen,
            InboxFilter::Approvals,
            InboxFilter::Questions,
            InboxFilter::Snoozed,
            InboxFilter::Resolved,
        ] {
            state.handle_ui_event(UiEvent::SetInboxFilter { filter }, &mut transport);
            let html = state.render_app_html();
            assert!(!html.contains("style=\""));
            assert!(!html.contains("<script>alert(1)</script>"));
            assert!(!html.contains("<img src=x onerror=alert(2)>"));
        }

        // Check modals too!
        for modal in [
            ActiveModal::Branches,
            ActiveModal::Tasks,
            ActiveModal::SpawnAgent,
            ActiveModal::ReconcileBranch,
        ] {
            state.active_modal = modal;
            let html = state.render_app_html();
            assert!(!html.contains("style=\""));
            assert!(!html.contains("<script>alert(1)</script>"));
            assert!(!html.contains("<img src=x onerror=alert(2)>"));
        }
    }

    #[test]
    fn issue264_project_list_preserves_remote_mesh_projects_and_auto_refreshes_unseen_swarms() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. Gateway snapshot populates one local project and one remote mesh project.
        state.handle_ui_event(
            UiEvent::RefreshGateway {
                refresh_remote: true,
            },
            &mut transport,
        );
        let gw_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "mesh.gateway.snapshot")
            .expect("gateway req");
        let snap = MeshGatewaySnapshot {
            local_peer_id: PeerId::from("peer-local"),
            nodes: vec![
                GatewayNodeSnapshot {
                    peer_id: PeerId::from("peer-local"),
                    label: "mac".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: true,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![ProjectRecord {
                        slug: ProjectSlug::from("local-proj"),
                        title: "Local Project".to_owned(),
                        repo_path: "/tmp/local".to_owned(),
                        kind: epsilon_proto::ProjectKind::Repo,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        direnv_mode: None,
                        cos: None,
                        created_at_ms: 1,
                        updated_at_ms: 1,
                    }],
                    swarms: vec![],
                    sessions: vec![],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(10),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
                GatewayNodeSnapshot {
                    peer_id: PeerId::from("peer-remote"),
                    label: "dev-box".to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    is_local: false,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![ProjectRecord {
                        slug: ProjectSlug::from("remote-proj"),
                        title: "Remote Mesh Project".to_owned(),
                        repo_path: "/srv/remote".to_owned(),
                        kind: epsilon_proto::ProjectKind::Repo,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: None,
                        skills_paths: vec![],
                        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
                        direnv_mode: None,
                        cos: None,
                        created_at_ms: 2,
                        updated_at_ms: 2,
                    }],
                    swarms: vec![],
                    sessions: vec![],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(10),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
            ],
            budgets: vec![],
            pending_approvals_count: 0,
            relay: None,
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            gw_req.id,
            json!(snap),
        )));
        assert_eq!(state.projects.len(), 2);

        // Subsequent local `project.list` MUST merge without wiping `remote-proj`!
        state.handle_ui_event(UiEvent::RefreshProjects, &mut transport);
        let proj_req = transport
            .drain_outgoing_requests()
            .pop()
            .expect("project.list");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            proj_req.id,
            json!({
                "projects": [{
                    "slug": "local-proj",
                    "title": "Local Project Updated",
                    "repo_path": "/tmp/local",
                    "created_at_ms": 1,
                    "updated_at_ms": 1
                }]
            }),
        )));
        let slugs: Vec<&str> = state.projects.iter().map(|p| p.slug.as_str()).collect();
        assert!(slugs.contains(&"local-proj"));
        assert!(slugs.contains(&"remote-proj"));
        assert_eq!(
            state
                .projects
                .iter()
                .find(|p| p.slug.as_str() == "local-proj")
                .unwrap()
                .title,
            "Local Project Updated"
        );

        // 2. Unseen swarm created outside WebUI triggers automatic `swarm.list` follow-up!
        state.apply_server_frame(event_frame(
            1,
            EventScope::Global,
            DaemonEvent::MemberStateChanged {
                swarm_id: SwarmId::from("sw-external-cli"),
                member: "coordinator".to_owned(),
                state: MemberState::Working,
            },
        ));
        state.flush_followups(&mut transport);
        let followups = transport.drain_outgoing_requests();
        assert!(followups.iter().any(|r| r.method == "swarm.list"));
    }

    #[test]
    fn remote_approvals_route_via_inbox_approve_deny_and_projection_choices_expand_work() {
        use epsilon_proto::{
            InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
        };
        use std::collections::BTreeMap;

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.local_peer_id = Some(PeerId::from("peer-local"));

        let mut q_meta = BTreeMap::new();
        q_meta.insert(
            "choices_json".to_owned(),
            r#"[{"id":"opt_fast","label":"Ship fast"},{"id":"opt_safe","label":"Wait for CI"}]"#
                .to_owned(),
        );
        let mut custom_meta = BTreeMap::new();
        custom_meta.insert(
            "actions_json".to_owned(),
            r#"["retry","cancel"]"#.to_owned(),
        );

        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "appr:appr-remote-1".to_owned(),
                    approval_id: Some("appr-remote-1".to_owned()),
                    tier: InboxTier::NeedsApproval,
                    item_kind: Some(InboxItemKind::Approval),
                    card_kind: Some("approval".to_owned()),
                    peer_id: Some(PeerId::from("peer-dev-box")),
                    node_label: Some("dev-box".to_owned()),
                    title: "Approve remote spawn".to_owned(),
                    status: "pending".to_owned(),
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card:sw-1:card-q-9".to_owned(),
                    card_id: Some("card-q-9".to_owned()),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    peer_id: Some(PeerId::from("peer-dev-box")),
                    node_label: Some("dev-box".to_owned()),
                    title: "Pick strategy".to_owned(),
                    summary: "Which rollout?".to_owned(),
                    status: "open".to_owned(),
                    metadata: q_meta,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card:sw-1:card-c-2".to_owned(),
                    card_id: Some("card-c-2".to_owned()),
                    tier: InboxTier::AlertsAndUpdates,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("custom".to_owned()),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    peer_id: Some(PeerId::from("peer-dev-box")),
                    node_label: Some("dev-box".to_owned()),
                    title: "Build action".to_owned(),
                    status: "open".to_owned(),
                    metadata: custom_meta,
                    ..InboxProjectionItem::default()
                },
            ],
            5_000,
            1,
            None,
        );
        state.active_view = WebView::Inbox;

        // 1. Remote approval approve & deny MUST route to `inbox.approve` / `inbox.deny` with `peer_id`.
        state.handle_ui_event(
            UiEvent::ApproveInbox {
                approval_id: "appr-remote-1".to_owned(),
                for_swarm: true,
                peer_id: Some(PeerId::from("peer-dev-box")),
                card_id: None,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::DenyInbox {
                approval_id: "appr-remote-1".to_owned(),
                reason: Some("not now".to_owned()),
                peer_id: Some(PeerId::from("peer-dev-box")),
                card_id: None,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, "inbox.approve");
        assert_eq!(reqs[0].params["approval_id"], "appr-remote-1");
        assert_eq!(reqs[0].params["mode"], "swarm");
        assert_eq!(reqs[0].params["peer_id"], "peer-dev-box");
        assert_eq!(reqs[1].method, "inbox.deny");
        assert_eq!(reqs[1].params["approval_id"], "appr-remote-1");
        assert_eq!(reqs[1].params["reason"], "not now");
        assert_eq!(reqs[1].params["peer_id"], "peer-dev-box");

        // 2. `choices_json` and `actions_json` render clickable choice/action buttons without inline style.
        let html = render_app_html(&state);
        assert!(html.contains(r#"data-choice="opt_fast">Ship fast</button>"#));
        assert!(html.contains(r#"data-choice="opt_safe">Wait for CI</button>"#));
        assert!(html.contains(r#"data-action-name="retry""#));
        assert!(html.contains(r#"data-action-name="cancel""#));
        assert!(!html.contains(r#"style=""#));

        // 3. Consistent expand ID works both for canonical items and rich cached local cards.
        state.inbox_cards.push(WebCardView {
            card_id: "card-q-9".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("sw-1")),
            peer_id: Some(PeerId::from("peer-dev-box")),
            node_label: Some("dev-box".to_owned()),
            author: "coordinator".to_owned(),
            delegated_by: None,
            title: "Pick strategy".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Which rollout?".to_owned(),
                choices: vec![WebCardChoice {
                    id: "opt_fast".to_owned(),
                    label: "Ship fast".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            },
            response_summary: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        });
        let collapsed_html = render_app_html(&state);
        assert!(
            collapsed_html
                .contains(r#"data-action="inbox-toggle-expand" data-item-id="card:sw-1:card-q-9""#)
        );
        state.handle_ui_event(
            UiEvent::InboxToggleExpand {
                item_id: Some("card:sw-1:card-q-9".to_owned()),
            },
            &mut transport,
        );
        let expanded_html = render_app_html(&state);
        assert!(expanded_html.contains("Collapse card"));
    }

    #[test]
    fn warm_cache_switch_and_prefetch_avoid_redundant_session_open_and_stream_delta_is_surgical() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Open sess-a cold -> requests session.open with tail_limit & include_active_branch: false
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-a".to_owned(),
            },
            &mut transport,
        );
        let sent = transport.drain_outgoing_requests();
        let open_a_req = sent
            .iter()
            .find(|req| req.method == "session.open")
            .expect("cold open sends session.open")
            .clone();
        assert_eq!(open_a_req.params["include_active_branch"], json!(false));
        assert!(open_a_req.params["tail_limit"].as_u64().unwrap_or(0) > 0);

        let e_a1 = SessionEntry {
            id: EntryId::from("ea1"),
            parent_id: None,
            ts_ms: 100,
            kind: EntryKind::UserMessage {
                text: "hello A".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };
        let e_a2 = SessionEntry {
            id: EntryId::from("ea2"),
            parent_id: Some(EntryId::from("ea1")),
            ts_ms: 101,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "reply A".to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: None,
            },
            idempotency_key: None,
        };
        let resp_a = RpcResponse::ok(
            open_a_req.id.clone(),
            json!({
                "session": sample_meta("sess-a", Some("ea2")),
                "meta": sample_meta("sess-a", Some("ea2")),
                "entries": [e_a1, e_a2],
                "total_entries": 100,
                "has_more": true,
                "next_before_id": "ea1",
                "latest_seq": 42
            }),
        );
        state.apply_server_frame(ServerFrame::Response(resp_a));
        assert!(state.has_older_entries);
        assert_eq!(
            state.oldest_entry_id.as_ref().map(|e| e.as_str()),
            Some("ea1")
        );

        // Prefetch sess-b while sess-a remains active
        state.handle_ui_event(
            UiEvent::PrefetchSession {
                session_id: "sess-b".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let prefetch_reqs = transport.drain_outgoing_requests();
        let prefetch_b = prefetch_reqs
            .iter()
            .find(|req| req.method == "session.open")
            .expect("prefetch sends session.open")
            .clone();
        let e_b1 = SessionEntry {
            id: EntryId::from("eb1"),
            parent_id: None,
            ts_ms: 200,
            kind: EntryKind::UserMessage {
                text: "hello B".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };
        let resp_b = RpcResponse::ok(
            prefetch_b.id.clone(),
            json!({
                "session": sample_meta("sess-b", Some("eb1")),
                "meta": sample_meta("sess-b", Some("eb1")),
                "entries": [e_b1],
                "total_entries": 1,
                "has_more": false,
                "latest_seq": 50
            }),
        );
        state.apply_server_frame(ServerFrame::Response(resp_b));
        assert_eq!(
            state.active_session_id.as_ref().map(|s| s.as_str()),
            Some("sess-a")
        );

        // Switch to sess-b -> MUST hit LRU cache with ZERO session.open RPCs!
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-b".to_owned(),
            },
            &mut transport,
        );
        let switch_reqs = transport.drain_outgoing_requests();
        assert!(
            !switch_reqs.iter().any(|r| r.method == "session.open"),
            "warm/prefetched switch must not re-fetch session.open"
        );
        assert!(
            switch_reqs
                .iter()
                .any(|r| r.method == "events.subscribe" && r.params["after_seq"] == json!(50)),
            "warm switch must subscribe incrementally with after_seq"
        );
        assert_eq!(
            state.active_session_id.as_ref().map(|s| s.as_str()),
            Some("sess-b")
        );
        assert!(state.transcript.iter().any(|item| matches!(
            item,
            WebTranscriptItem::UserMessage { text, .. } if text == "hello B"
        )));

        // Streaming turn start dirties stream tail + composer busy controls; deltas ONLY dirty DIRTY_STREAM_TAIL
        let _ = state.take_dirty_mask();
        let scope = EventScope::Session(SessionId::from("sess-b"));
        state.apply_server_frame(event_frame(
            51,
            scope.clone(),
            DaemonEvent::TurnStarted {
                session_id: SessionId::from("sess-b"),
                turn_entry_id: None,
            },
        ));
        assert_eq!(
            state.take_dirty_mask(),
            state::DIRTY_STREAM_TAIL | state::DIRTY_COMPOSER
        );

        state.apply_server_frame(event_frame(
            52,
            scope,
            DaemonEvent::TurnTextDelta {
                session_id: SessionId::from("sess-b"),
                delta: "streaming token".to_owned(),
            },
        ));
        assert_eq!(state.take_dirty_mask(), state::DIRTY_STREAM_TAIL);

        // ToggleSidebar must dirty DIRTY_HEADER so the reopen button renders when collapsed
        let _ = state.take_dirty_mask();
        state.handle_ui_event(UiEvent::ToggleSidebar, &mut transport);
        assert_ne!(state.take_dirty_mask() & state::DIRTY_HEADER, 0);
    }

    #[test]
    fn review_regressions_zero_seq_warm_subscribe_stale_cache_guard_and_tail_branch_switch() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. Prefetch sess-zero with latest_seq == 0 (fresh daemon), then switch to it:
        //    warm-cache subscribe MUST explicitly serialize `"after_seq": 0`!
        state.handle_ui_event(
            UiEvent::PrefetchSession {
                session_id: "sess-zero".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let pre_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("prefetch session.open");
        let e0 = SessionEntry {
            id: EntryId::from("e0"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "initial".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            pre_req.id.clone(),
            json!({
                "session": sample_meta("sess-zero", Some("e0")),
                "meta": sample_meta("sess-zero", Some("e0")),
                "entries": [e0],
                "total_entries": 50,
                "has_more": true,
                "next_before_id": "e0",
                "latest_seq": 0
            }),
        )));

        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-zero".to_owned(),
            },
            &mut transport,
        );
        let sub_reqs = transport.drain_outgoing_requests();
        let sub = sub_reqs
            .iter()
            .find(|r| r.method == "events.subscribe")
            .expect("warm subscribe");
        assert_eq!(
            sub.params.get("after_seq"),
            Some(&json!(0)),
            "warm-cache subscribe at latest_seq=0 must explicitly send after_seq: 0"
        );

        // 2. Branch switch on a tail-paginated session where target head is outside tail
        //    must invalidate cache and enqueue a fresh session.open instead of blanking transcript.
        let scope = EventScope::Session(SessionId::from("sess-zero"));
        state.apply_server_frame(event_frame(
            5,
            scope,
            DaemonEvent::BranchSwitched {
                session_id: SessionId::from("sess-zero"),
                previous_head_id: Some(EntryId::from("e0")),
                new_head_id: EntryId::from("e-other-branch"),
            },
        ));
        state.flush_followups(&mut transport);
        let branch_reqs = transport.drain_outgoing_requests();
        assert!(
            branch_reqs.iter().any(|r| r.method == "session.open"),
            "branch switch outside loaded tail must trigger fresh session.open"
        );

        // 3. Stale out-of-order prefetch response (latest_seq=2 < observed scope seq=5)
        //    must NOT overwrite cache for sess-zero.
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-other".to_owned(),
            },
            &mut transport,
        );
        let _ = transport.drain_outgoing_requests();
        state.handle_ui_event(
            UiEvent::PrefetchSession {
                session_id: "sess-zero".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let stale_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("stale prefetch");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            stale_req.id,
            json!({
                "session": sample_meta("sess-zero", Some("e0")),
                "meta": sample_meta("sess-zero", Some("e0")),
                "entries": [],
                "total_entries": 1,
                "has_more": false,
                "latest_seq": 2
            }),
        )));
        // Switching back to sess-zero must miss cache (not hydrate stale seq=2)!
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-zero".to_owned(),
            },
            &mut transport,
        );
        let reopen_reqs = transport.drain_outgoing_requests();
        assert!(
            reopen_reqs.iter().any(|r| r.method == "session.open"),
            "stale seq=2 prefetch must be rejected so open fetches fresh state"
        );
    }

    #[test]
    fn failed_inbox_rpcs_render_inline_and_banner_errors_and_survive_background_refreshes() {
        use epsilon_proto::{
            InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
        };
        use std::collections::BTreeMap;

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.local_peer_id = Some(PeerId::from("peer-local"));

        let mut q_meta = BTreeMap::new();
        q_meta.insert(
            "choices_json".to_owned(),
            r#"[{"id":"yes","label":"Yes"}]"#.to_owned(),
        );
        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "card:sw-1:card-remote-q1".to_owned(),
                    card_id: Some("card-remote-q1".to_owned()),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    peer_id: Some(PeerId::from("peer-dev-box")),
                    node_label: Some("dev-box".to_owned()),
                    title: "Deploy release?".to_owned(),
                    summary: "Choose rollout strategy.".to_owned(),
                    status: "open".to_owned(),
                    metadata: q_meta,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card:sw-1:card-local-q2".to_owned(),
                    card_id: Some("card-local-q2".to_owned()),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    title: "Local follow-up".to_owned(),
                    summary: "Confirm cleanup.".to_owned(),
                    status: "open".to_owned(),
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "appr:appr-remote-3".to_owned(),
                    approval_id: Some("appr-remote-3".to_owned()),
                    tier: InboxTier::NeedsApproval,
                    item_kind: Some(InboxItemKind::Approval),
                    card_kind: Some("approval".to_owned()),
                    swarm_id: Some(SwarmId::from("sw-1")),
                    peer_id: Some(PeerId::from("peer-dev-box")),
                    node_label: Some("dev-box".to_owned()),
                    title: "Approve remote dispatch".to_owned(),
                    status: "pending".to_owned(),
                    ..InboxProjectionItem::default()
                },
            ],
            10_000,
            1,
            None,
        );
        state.inbox_cards.push(WebCardView {
            card_id: "card-local-q2".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("sw-1")),
            peer_id: None,
            node_label: None,
            author: "coordinator".to_owned(),
            delegated_by: None,
            title: "Local follow-up".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Confirm cleanup.".to_owned(),
                choices: vec![WebCardChoice::new("ok", "OK")],
                multi_select: false,
                allow_freeform: false,
            },
            response_summary: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        });
        state.active_view = WebView::Inbox;

        // 1. Failed `inbox.respond` with untrusted error text renders BOTH inline `role="alert"`
        //    on the affected card AND an `eps-banner-error` banner, fully HTML-escaped.
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-remote-q1".to_owned(),
                swarm_id: Some("sw-1".to_owned()),
                peer_id: Some(PeerId::from("peer-dev-box")),
                choice: Some("yes".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        let respond_reqs = transport.drain_outgoing_requests();
        assert_eq!(respond_reqs.len(), 1);
        assert_eq!(respond_reqs[0].method, "inbox.respond");

        let xss_msg = r#"iroh dial failed: <script>alert('xss')</script> & "reset""#;
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            respond_reqs[0].id.clone(),
            RpcError::new(-32000, xss_msg),
        )));

        assert!(!state.status_banner_is_error);
        assert!(
            state
                .inbox_card_errors
                .get("card-remote-q1")
                .is_some_and(|e| e.contains("Failed (-32000):"))
        );
        assert!(
            state
                .recent_rpc_errors
                .back()
                .is_some_and(|e| e.message.contains("iroh dial failed"))
        );

        let err_html = render_app_html(&state);
        assert!(!err_html.contains(r#"<div class="eps-banner eps-banner-error" role="alert">"#));
        assert!(err_html.contains(r#"<div class="eps-card-error" role="alert">Failed (-32000):"#));
        assert!(!err_html.contains("<script>"));
        assert!(err_html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(err_html.contains("&amp; &quot;reset&quot;"));
        assert!(!err_html.contains(r#"style=""#));

        // 2. Subsequent background refresh `Ok` responses (`SwarmList`, `SessionList`, `TaskList`,
        //    `InboxList`, `GatewaySnapshot`) MUST NOT wipe the error banner or inline card error.
        let _ = state.enqueue_list_swarms(&mut transport);
        let _ = state.enqueue_list_sessions(&mut transport);
        let _ = state.enqueue_list_tasks(&mut transport, None);
        let _ = state.enqueue_refresh_inbox(&mut transport);
        let _ = state.enqueue_refresh_gateway(&mut transport, false);
        let current_projection =
            serde_json::to_value(&state.inbox_projection).expect("serialize projection");
        let bg_reqs = transport.drain_outgoing_requests();
        assert_eq!(bg_reqs.len(), 5);
        for req in bg_reqs {
            let payload = if req.method == "inbox.list" {
                json!({ "projection": current_projection })
            } else {
                json!({})
            };
            state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(req.id, payload)));
        }

        assert!(!state.status_banner_is_error);
        assert!(state.inbox_card_errors.contains_key("card-remote-q1"));
        let post_bg_html = render_app_html(&state);
        assert!(
            !post_bg_html.contains(r#"<div class="eps-banner eps-banner-error" role="alert">"#)
        );
        assert!(
            post_bg_html.contains(r#"<div class="eps-card-error" role="alert">Failed (-32000):"#)
        );

        // 3. Subsequent successful `inbox.respond` clears BOTH inline card error and error banner.
        state.handle_ui_event(
            UiEvent::RespondCard {
                card_id: "card-remote-q1".to_owned(),
                swarm_id: Some("sw-1".to_owned()),
                peer_id: Some(PeerId::from("peer-dev-box")),
                choice: Some("yes".to_owned()),
                action: None,
                text: None,
            },
            &mut transport,
        );
        // Submitting a retry immediately clears the stale per-card error.
        assert!(!state.inbox_card_errors.contains_key("card-remote-q1"));
        let retry_reqs = transport.drain_outgoing_requests();
        assert_eq!(retry_reqs.len(), 1);
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            retry_reqs[0].id.clone(),
            json!({ "status": "responded", "choice": "yes" }),
        )));
        assert!(!state.status_banner_is_error);
        assert!(!state.inbox_card_errors.contains_key("card-remote-q1"));
        let recovered_html = render_app_html(&state);
        assert!(
            recovered_html.contains(r#"<div class="eps-banner eps-banner-info" role="status">"#)
        );
        assert!(!recovered_html.contains(r#"<div class="eps-banner eps-banner-error""#));
        assert!(!recovered_html.contains(r#"<div class="eps-card-error""#));

        // 4. Failed `inbox.triage` renders inline `role="alert"` on rich `WebCardView` + error banner,
        //    survives background refreshes, and clears cleanly on `DismissBanner` + triage success.
        state.handle_ui_event(
            UiEvent::SnoozeCard {
                card_id: "card-local-q2".to_owned(),
                duration_ms: Some(3_600_000),
                now_ms: Some(10_000),
                peer_id: None,
            },
            &mut transport,
        );
        let triage_reqs = transport.drain_outgoing_requests();
        assert_eq!(triage_reqs.len(), 1);
        assert_eq!(triage_reqs[0].method, "inbox.triage");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            triage_reqs[0].id.clone(),
            RpcError::new(-32001, "triage rejected <img onerror=1>"),
        )));
        assert!(!state.status_banner_is_error);
        assert!(state.inbox_card_errors.contains_key("card-local-q2"));

        let _ = state.enqueue_list_swarms(&mut transport);
        let _ = state.enqueue_list_sessions(&mut transport);
        for req in transport.drain_outgoing_requests() {
            state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(req.id, json!({}))));
        }
        let triage_err_html = render_app_html(&state);
        assert!(
            !triage_err_html.contains(r#"<div class="eps-banner eps-banner-error" role="alert">"#)
        );
        assert!(triage_err_html.contains(r#"<div class="eps-card-error" role="alert">Failed (-32001): triage rejected &lt;img onerror=1&gt;</div>"#));

        state.handle_ui_event(UiEvent::DismissBanner, &mut transport);
        assert!(state.status_banner.is_none());
        assert!(!state.status_banner_is_error);
        // Inline card error remains until user retries/resolves the card.
        assert!(state.inbox_card_errors.contains_key("card-local-q2"));

        state.handle_ui_event(
            UiEvent::SnoozeCard {
                card_id: "card-local-q2".to_owned(),
                duration_ms: Some(3_600_000),
                now_ms: Some(10_000),
                peer_id: None,
            },
            &mut transport,
        );
        let triage_retry = transport.drain_outgoing_requests();
        assert_eq!(triage_retry.len(), 1);
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            triage_retry[0].id.clone(),
            json!({ "snoozed": true, "snoozed_until_ms": 3_610_000 }),
        )));
        assert!(!state.inbox_card_errors.contains_key("card-local-q2"));
        assert!(!state.status_banner_is_error);

        // 5. Failed `inbox.approve` renders inline error on approval card + error banner and clears on success.
        state.handle_ui_event(
            UiEvent::ApproveInbox {
                approval_id: "appr-remote-3".to_owned(),
                for_swarm: false,
                peer_id: Some(PeerId::from("peer-dev-box")),
                card_id: None,
            },
            &mut transport,
        );
        let appr_reqs = transport.drain_outgoing_requests();
        assert_eq!(appr_reqs.len(), 1);
        assert_eq!(appr_reqs[0].method, "inbox.approve");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            appr_reqs[0].id.clone(),
            RpcError::new(-32002, "peer offline"),
        )));
        assert!(!state.status_banner_is_error);
        assert!(state.inbox_card_errors.contains_key("appr-remote-3"));
        let appr_err_html = render_app_html(&state);
        assert!(appr_err_html.contains(
            r#"<div class="eps-card-error" role="alert">Failed (-32002): peer offline</div>"#
        ));
        assert!(
            !appr_err_html.contains(r#"<div class="eps-banner eps-banner-error" role="alert">"#)
        );

        state.handle_ui_event(
            UiEvent::ApproveInbox {
                approval_id: "appr-remote-3".to_owned(),
                for_swarm: false,
                peer_id: Some(PeerId::from("peer-dev-box")),
                card_id: None,
            },
            &mut transport,
        );
        let appr_retry = transport.drain_outgoing_requests();
        assert_eq!(appr_retry.len(), 1);
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            appr_retry[0].id.clone(),
            json!({ "approved": true }),
        )));
        assert!(!state.inbox_card_errors.contains_key("appr-remote-3"));
        assert!(!state.status_banner_is_error);
    }

    // =========================================================================
    // Wave 2 Web Thin Renderer Tests: Intelligent UI (:::ui) & Onboarding 0-3
    // =========================================================================

    #[test]
    fn app_js_every_dispatched_ui_intent_deserializes_into_ui_intent() {
        const APP_JS: &str = include_str!("../../epsilon-web/assets/app.js");
        let mut extracted = std::collections::BTreeSet::new();
        let mut rest = APP_JS;
        while let Some(pos) = rest.find("intent: \"") {
            let after = &rest[pos + "intent: \"".len()..];
            let end = after
                .find('"')
                .expect("unterminated intent literal in app.js");
            extracted.insert(after[..end].to_owned());
            rest = &after[end + 1..];
        }
        assert!(
            extracted.len() >= 10,
            "expected all Wave 2 UiIntent tags in app.js, found {extracted:?}"
        );
        for tag in &extracted {
            let sample = match tag.as_str() {
                "iui_set_state" => json!({
                    "intent": tag,
                    "block_id": "msg:m1:b0",
                    "key": "count",
                    "value": 5
                }),
                "iui_dispatch_event" => json!({
                    "intent": tag,
                    "block_id": "msg:m1:b0",
                    "handler_name": "bump",
                    "arg": null
                }),
                "iui_set_html_sandbox_opt_in" => json!({
                    "intent": tag,
                    "block_id": "msg:m1:b0",
                    "opted_in": true
                }),
                "configure_provider_keys" => json!({
                    "intent": tag,
                    "gemini_api_key": "AIzaTest",
                    "openai_api_key": null,
                    "default_model": "gemini-2.5-pro"
                }),
                "reload_daemon_config" | "dismiss_onboarding" | "reopen_onboarding" => {
                    json!({ "intent": tag })
                }
                "register_first_project" => json!({
                    "intent": tag,
                    "slug": "epsilon",
                    "repo_path": "/tmp/epsilon",
                    "title": "Epsilon"
                }),
                "start_mobile_pairing_v3" => json!({
                    "intent": tag,
                    "label": "WebUI",
                    "include_qr_svg": true,
                    "include_qr_utf8": false
                }),
                "poll_mobile_pairing_v3" | "cancel_mobile_pairing_v3" => json!({
                    "intent": tag,
                    "session_id": "pair-1"
                }),
                "launch_chief_of_staff" => json!({
                    "intent": tag,
                    "initial_prompt": "Hello"
                }),
                other => panic!("unexpected intent tag in app.js: {other}"),
            };
            let parsed: Result<epsilon_ui_model::UiIntent, _> = serde_json::from_value(sample);
            assert!(
                parsed.is_ok(),
                "app.js intent '{tag}' failed to deserialize into UiIntent: {parsed:?}"
            );
        }
    }

    #[test]
    fn wasm_bridge_iui_streaming_interactive_intents_and_surgical_region_patch() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();

        let sid = SessionId::from("sess-iui-live");
        bridge.state_mut().active_session_id = Some(sid.clone());
        bridge.state_mut().connection = ConnectionStatus::Connected;

        // 1. Stream an assistant message containing markdown prose + reactive :::ui block.
        let delta = "Intro prose.\n\n:::ui id=\"ctr\" title=\"Counter\"\n---js\nconst [count, setCount] = useState(10);\nfunction bump() { setCount(count + 1); copyToClipboard(\"count=\" + (count + 1)); }\n---\n<Card title=\"Live Counter\">\n  <Metric label=\"Value\" value={count} />\n  <Button label=\"+1\" onClick={bump} />\n</Card>\n:::\n\nOutro prose.";
        let turn_start = ServerFrame::Event(Box::new(EventEnvelope {
            seq: 1,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: Some(EntryId::from("u-1")),
            },
        }));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&turn_start).unwrap())
            .unwrap();

        let text_delta = ServerFrame::Event(Box::new(EventEnvelope {
            seq: 2,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: delta.to_owned(),
            },
        }));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&text_delta).unwrap())
            .unwrap();

        // Streaming tail renders clean prose + IUI block with ZERO raw :::ui fence dump!
        let stream_html = bridge
            .render_region_buf(crate::html::REGION_STREAM_TAIL)
            .to_owned();
        assert!(stream_html.contains("Intro prose."));
        assert!(stream_html.contains("Outro prose."));
        assert!(stream_html.contains("Live Counter"));
        assert!(stream_html.contains(r#"data-iui-block-root="stream:sess-iui-live:b0""#));
        assert!(!stream_html.contains(":::ui"));
        assert!(!stream_html.contains("style="));

        // 2. Finalize turn -> promotes block ID to msg:e-iui-1:b0.
        let turn_done = ServerFrame::Event(Box::new(EventEnvelope {
            seq: 3,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnCompleted {
                session_id: sid,
                entry_id: EntryId::from("e-iui-1"),
                usage: None,
            },
        }));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&turn_done).unwrap())
            .unwrap();

        let _ = bridge.take_dirty_mask();

        // 3. Dispatch IuiDispatchEvent via handle_ui_intent_str -> updates reactive state + emits clipboard effect!
        bridge
            .handle_ui_intent_str(
                r#"{"intent":"iui_dispatch_event","block_id":"msg:e-iui-1:b0","handler_name":"bump"}"#,
            )
            .expect("iui_dispatch_event");
        let mask = bridge.take_dirty_mask();
        assert_ne!(mask & crate::state::DIRTY_IUI, 0);

        let region_iui_json = bridge.render_region_buf(crate::REGION_IUI).to_owned();
        let blocks: BTreeMap<String, String> =
            serde_json::from_str(&region_iui_json).expect("valid REGION_IUI JSON map");
        let block_html = blocks.get("msg:e-iui-1:b0").expect("promoted block html");
        assert!(
            block_html.contains(">11<"),
            "updated metric count: {block_html}"
        );

        let effects_json = bridge.take_host_effects_json_buf().to_owned();
        assert!(
            effects_json.contains("copy_to_clipboard") && effects_json.contains("count=11"),
            "expected clipboard host effect: {effects_json}"
        );

        // 4. Direct IuiSetState updates metric cleanly.
        bridge
            .handle_ui_intent_str(
                r#"{"intent":"iui_set_state","block_id":"msg:e-iui-1:b0","key":"count","value":99}"#,
            )
            .expect("iui_set_state");
        let full_html = bridge.render_html_buf().to_owned();
        assert!(full_html.contains(">99<"));
        assert!(!full_html.contains(":::ui"));
        assert!(!full_html.contains("style="));
    }

    #[test]
    fn wasm_bridge_onboarding_stage0_to_3_intents_pairing_v3_and_day1_composer() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();

        // Stage 0: Disconnected -> Inbox MUST NOT say "All clear"!
        bridge
            .handle_ui_event_str(
                r#"{"type":"connection_changed","status":{"state":"disconnected","reason":"daemon down"}}"#,
            )
            .unwrap();
        bridge
            .handle_ui_event_str(r#"{"type":"open_inbox"}"#)
            .unwrap();
        let offline_inbox = bridge.render_html_buf().to_owned();
        assert!(offline_inbox.contains("Daemon offline"));
        assert!(!offline_inbox.contains("All clear"));
        assert!(!offline_inbox.contains("style="));

        // Stage 1: Connected, unconfigured -> ConfigureProviderKeys sends daemon.configure_provider & never echoes secret!
        bridge
            .handle_ui_event_str(r#"{"type":"connection_changed","status":{"state":"connected"}}"#)
            .unwrap();
        let _ = bridge.take_outgoing_json_buf();
        let secret = "AIzaSecretNeverEchoInWebDom";
        bridge
            .handle_ui_intent_str(&format!(
                r#"{{"intent":"configure_provider_keys","gemini_api_key":"{secret}","default_model":"gemini-2.5-pro"}}"#
            ))
            .expect("configure_provider_keys");
        let reqs: Vec<RpcRequest> = serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "daemon.configure_provider");
        let html_s1 = bridge.render_html_buf().to_owned();
        assert!(!html_s1.contains(secret));
        assert!(!html_s1.contains("style="));

        // ReloadDaemonConfig emits daemon.reload_config
        bridge
            .handle_ui_intent_str(r#"{"intent":"reload_daemon_config"}"#)
            .expect("reload_daemon_config");
        let reload_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(reload_reqs[0].method, "daemon.reload_config");

        // Stage 2: RegisterFirstProject emits project.create
        bridge
            .handle_ui_intent_str(
                r#"{"intent":"register_first_project","slug":"epsilon","repo_path":"/tmp/eps","title":"Epsilon"}"#,
            )
            .expect("register_first_project");
        let proj_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(proj_reqs[0].method, "project.create");
        assert_eq!(proj_reqs[0].params["slug"], json!("epsilon"));

        // Stage 3: StartMobilePairingV3 -> mesh.pair.start -> real ISO/IEC 18004 SVG QR in PairMobile modal!
        bridge
            .handle_ui_event_str(r#"{"type":"open_modal","modal":"pair_mobile"}"#)
            .unwrap();
        bridge
            .handle_ui_intent_str(
                r#"{"intent":"start_mobile_pairing_v3","label":"WebUI","include_qr_svg":true,"include_qr_utf8":false}"#,
            )
            .expect("start_mobile_pairing_v3");
        let pair_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(pair_reqs[0].method, "mesh.pair.start");
        assert_eq!(pair_reqs[0].params["include_qr_svg"], json!(true));

        let real_qr = epsilon_proto::qr::QrCode::encode_auto(b"epsilon-pair://v3#s=p1&k=abc")
            .unwrap()
            .to_svg(2);
        let pair_resp = ServerFrame::Response(RpcResponse::ok(
            pair_reqs[0].id.clone(),
            json!({
                "session_id": "p1",
                "pairing_uri": "epsilon-pair://v3#s=p1&k=abc",
                "qr_svg": real_qr,
                "expires_at_ms": 1_750_000_300_000u64,
                "state": "pending"
            }),
        ));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&pair_resp).unwrap())
            .unwrap();

        let pair_modal = bridge
            .render_region_buf(crate::html::REGION_MODAL)
            .to_owned();
        assert!(pair_modal.contains(r#"<svg class="eps-pair-qr""#));
        assert!(pair_modal.contains("eps-pair-layout"));
        assert!(pair_modal.contains("eps-pair-code-box"));
        assert!(pair_modal.contains(r#"data-copy-target="pairing""#));
        assert!(pair_modal.contains("Back to Nodes"));
        assert!(!pair_modal.contains("Launch Chief of Staff"));
        assert!(!pair_modal.contains("SwarmKey (64 lowercase hex)"));
        assert!(!pair_modal.contains("style="));

        // Poll & Cancel Pairing V3 emit exact RPCs
        bridge
            .handle_ui_intent_str(r#"{"intent":"poll_mobile_pairing_v3","session_id":"p1"}"#)
            .unwrap();
        let poll_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(poll_reqs[0].method, "mesh.pair.status");

        bridge
            .handle_ui_intent_str(r#"{"intent":"cancel_mobile_pairing_v3","session_id":"p1"}"#)
            .unwrap();
        let cancel_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(cancel_reqs[0].method, "mesh.pair.cancel");

        // Day-1 LaunchChiefOfStaff & Composer auto-CoS init (never dead-ending!)
        bridge
            .handle_ui_intent_str(
                r#"{"intent":"launch_chief_of_staff","initial_prompt":"Audit my repo"}"#,
            )
            .unwrap();
        let cos_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert!(
            cos_reqs.iter().any(|r| r.method == "user_agent.init"),
            "Day-1 LaunchChiefOfStaff must auto-init CoS: {cos_reqs:?}"
        );
    }

    #[test]
    fn app_js_apply_dirty_regions_mask_is_mutable_and_never_const() {
        const APP_JS: &str = include_str!("../../epsilon-web/assets/app.js");

        assert!(
            APP_JS.contains("let mask = wasm.take_dirty_mask();"),
            "applyDirtyRegions MUST declare `let mask = wasm.take_dirty_mask();` because later dirty-bit expansions mutate `mask |= ...`"
        );
        assert!(
            !APP_JS.contains("const mask = wasm.take_dirty_mask();"),
            "regression guard: `const mask = wasm.take_dirty_mask();` throws `TypeError: Assignment to constant variable.` on every DIRTY_ONBOARDING/DIRTY_IUI/DIRTY_INBOX/DIRTY_TOASTS update"
        );
        assert!(
            APP_JS.contains("mask |= DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_MODAL | DIRTY_COMPOSER;"),
            "expected DIRTY_ONBOARDING expansion in applyDirtyRegions"
        );
        // A missing streaming node now falls through to the Rust-rendered transcript.
        assert!(
            APP_JS.contains("if (mask & (DIRTY_IUI | DIRTY_STREAM_TAIL))")
                && APP_JS
                    .contains(r#"scroller.classList.toggle("is-empty", Boolean(meta.is_empty))"#),
            "Coalesced stream updates must reconcile the placeholder on the transcript scroller"
        );
    }

    #[test]
    fn wasm_bridge_unbound_pinned_chat_preserves_the_source_draft_and_recipient() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();
        bridge.state_mut().hydrate_session(
            sample_meta("source-a", None),
            SessionState::Idle,
            Vec::new(),
            0,
        );
        bridge
            .handle_ui_event_str(r#"{"type":"open_user_agent"}"#)
            .unwrap();
        let requests: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "user_agent.init");
        assert!(
            bridge
                .render_region_buf(crate::html::REGION_HEADER)
                .contains(r#"class="eps-crumb-title">Chief of Staff</span>"#)
        );
        assert!(
            bridge
                .render_region_buf(crate::html::REGION_TRANSCRIPT)
                .contains("eps-transcript-loading")
        );
        bridge
            .handle_ui_event_str(
                r#"{"type":"submit_prompt","text":"Keep this draft","mode":"normal"}"#,
            )
            .unwrap();
        let blocked: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert!(
            blocked.is_empty(),
            "previous session must not receive the draft"
        );
        assert!(
            bridge
                .render_region_buf(crate::html::REGION_COMPOSER)
                .contains("Keep this draft</textarea>")
        );

        bridge
            .handle_ui_event_str(r#"{"type":"open_inbox"}"#)
            .unwrap();
        let _ = bridge.take_outgoing_json_buf();
        let reply = ServerFrame::Response(RpcResponse::ok(
            requests[0].id.clone(),
            json!({
                "user_agent": {
                    "session_id":"cos-live","placement":{"kind":"pinned","server_id":"local"},
                    "model":{"model":"gemini-4-neon"},"epoch":1,"home_dir":"/work/cos",
                    "created_at_ms":1,"updated_at_ms":1
                }
            }),
        ));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&reply).unwrap())
            .unwrap();
        assert_eq!(bridge.state().active_view, WebView::Inbox);
        // Cmd+. returns to the previous conversation, without reviving the pending title.
        bridge
            .handle_ui_event_str(r#"{"type":"toggle_inspector"}"#)
            .unwrap();
        assert_eq!(bridge.state().active_view, WebView::Transcript);
        assert_eq!(
            bridge.state().active_session_id,
            Some(SessionId::from("source-a"))
        );
        assert!(!bridge.state().session_loading);
        assert!(bridge.state().pending_session_title.is_none());
        assert!(
            bridge
                .render_region_buf(crate::html::REGION_HEADER)
                .contains(r#"class="eps-crumb-title">Test Session</span>"#)
        );
        assert!(
            !bridge
                .render_region_buf(crate::html::REGION_TRANSCRIPT)
                .contains("eps-transcript-loading")
        );
        assert!(
            bridge
                .render_region_buf(crate::html::REGION_COMPOSER)
                .contains("Keep this draft</textarea>")
        );
        let nav: Vec<RpcRequest> = serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert!(
            nav.is_empty(),
            "neither open nor send in the background: {nav:?}"
        );

        bridge
            .handle_ui_event_str(
                r#"{"type":"submit_prompt","text":"For session A","mode":"normal"}"#,
            )
            .unwrap();
        let sent: Vec<RpcRequest> = serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].method, "session.prompt");
        assert_eq!(sent[0].params["session_id"], "source-a");
        assert_eq!(sent[0].params["text"], "For session A");
    }

    #[test]
    fn wasm_bridge_consecutive_prompts_across_sessions_swarm_error_and_reconnect() {
        let mut bridge = crate::wasm_abi::WasmHostBridge::default();
        bridge.init();
        let _boot: Vec<RpcRequest> = serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();

        let drive_turn = |bridge: &mut crate::wasm_abi::WasmHostBridge,
                          sid: &str,
                          seq: &mut u64,
                          turn_idx: usize,
                          prompt_text: &str,
                          mode: &str,
                          reply_text: &str| {
            bridge
                .handle_ui_event_str(
                    &json!({
                        "type": "submit_prompt",
                        "text": prompt_text,
                        "mode": mode,
                    })
                    .to_string(),
                )
                .unwrap();
            let reqs: Vec<RpcRequest> =
                serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
            assert_eq!(reqs.len(), 1, "one request per submit: {reqs:?}");
            let prompt_req = &reqs[0];
            assert_eq!(prompt_req.method, "session.prompt");
            assert_eq!(prompt_req.params["mode"], mode);
            assert_eq!(prompt_req.params["session_id"], json!(sid));
            assert_eq!(prompt_req.params["text"], json!(prompt_text));

            // Consume SubmitPrompt dirty mask (includes DIRTY_ONBOARDING via DIRTY_ALL_SECTIONS).
            let submit_mask = bridge.take_dirty_mask();
            assert_ne!(submit_mask & crate::state::DIRTY_COMPOSER, 0);

            // 1. RPC ack
            let ack = ServerFrame::Response(RpcResponse::ok(
                prompt_req.id.clone(),
                json!({ "session_id": sid, "accepted": true, "mode": mode, "was_running": false }),
            ));
            bridge
                .handle_server_frame_str(&serde_json::to_string(&ack).unwrap())
                .unwrap();

            let scope = EventScope::Session(SessionId::from(sid));
            fn send_ev(
                bridge: &mut crate::wasm_abi::WasmHostBridge,
                scope: &EventScope,
                seq: &mut u64,
                event: DaemonEvent,
            ) {
                *seq += 1;
                let frame = ServerFrame::event(EventEnvelope {
                    seq: *seq,
                    scope: scope.clone(),
                    event,
                });
                bridge
                    .handle_server_frame_str(&serde_json::to_string(&frame).unwrap())
                    .unwrap();
            }

            // 2. User entry + TurnStarted + TurnTextDelta
            let user_ts = 1_000 + *seq;
            send_ev(
                bridge,
                &scope,
                seq,
                DaemonEvent::SessionEntryAppended {
                    session_id: SessionId::from(sid),
                    entry: SessionEntry {
                        id: EntryId::from(format!("u-{sid}-{turn_idx}")),
                        parent_id: None,
                        ts_ms: user_ts,
                        kind: EntryKind::UserMessage {
                            text: prompt_text.to_owned(),
                            mode: PromptMode::Normal,

                            from: None,
                            delegated_by: None,
                        },
                        idempotency_key: None,
                    },
                },
            );
            send_ev(
                bridge,
                &scope,
                seq,
                DaemonEvent::TurnStarted {
                    session_id: SessionId::from(sid),
                    turn_entry_id: None,
                },
            );
            assert!(bridge.state().is_session_busy());
            let busy_composer = bridge
                .render_region_buf(crate::html::REGION_COMPOSER)
                .to_owned();
            assert!(busy_composer.contains("eps-stop-btn"));
            assert!(!busy_composer.contains(r#"disabled aria-disabled="true""#));

            send_ev(
                bridge,
                &scope,
                seq,
                DaemonEvent::TurnTextDelta {
                    session_id: SessionId::from(sid),
                    delta: reply_text.to_owned(),
                },
            );

            // 3. Final assistant entry + TurnCompleted + SessionStateChanged(Idle)
            let asst_id = EntryId::from(format!("a-{sid}-{turn_idx}"));
            let asst_ts = 1_100 + *seq;
            send_ev(
                bridge,
                &scope,
                seq,
                DaemonEvent::SessionEntryAppended {
                    session_id: SessionId::from(sid),
                    entry: SessionEntry {
                        id: asst_id.clone(),
                        parent_id: Some(EntryId::from(format!("u-{sid}-{turn_idx}"))),
                        ts_ms: asst_ts,
                        kind: EntryKind::AssistantTurn {
                            parts: vec![AssistantPart::Text {
                                text: reply_text.to_owned(),
                                thought_signature: None,
                            }],
                            usage: None,
                            finish_reason: Some("stop".to_owned()),
                        },
                        idempotency_key: None,
                    },
                },
            );
            send_ev(
                bridge,
                &scope,
                seq,
                DaemonEvent::TurnCompleted {
                    session_id: SessionId::from(sid),
                    entry_id: asst_id,
                    usage: None,
                },
            );
            send_ev(
                bridge,
                &scope,
                seq,
                DaemonEvent::SessionStateChanged {
                    session_id: SessionId::from(sid),
                    state: SessionState::Idle,
                },
            );

            assert!(!bridge.state().is_session_busy());
            let done_mask = bridge.take_dirty_mask();
            assert_ne!(done_mask & crate::state::DIRTY_COMPOSER, 0);
            assert_ne!(done_mask & crate::state::DIRTY_TRANSCRIPT, 0);

            let idle_composer = bridge
                .render_region_buf(crate::html::REGION_COMPOSER)
                .to_owned();
            assert!(!idle_composer.contains("eps-stop-btn"));
            assert!(!idle_composer.contains(r#"disabled aria-disabled="true""#));
            let tx_html = bridge
                .render_region_buf(crate::html::REGION_TRANSCRIPT)
                .to_owned();
            assert!(tx_html.contains(prompt_text));
            assert!(tx_html.contains(reply_text));
            assert!(!tx_html.contains("is-streaming"));
        };

        // 1. Existing project session: 1st -> 2nd -> 3rd consecutive turns.
        let mut seq = 10u64;
        bridge.state_mut().hydrate_session(
            SessionMeta {
                session_id: SessionId::from("sess-proj-1"),
                project_key: "proj-alpha".to_owned(),
                workspace_path: "/tmp/synthetic-proj".to_owned(),
                title: Some("Alpha".to_owned()),
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: 1_000,
                head_id: None,
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            },
            SessionState::Idle,
            Vec::new(),
            seq,
        );
        drive_turn(
            &mut bridge,
            "sess-proj-1",
            &mut seq,
            1,
            "Prompt 1",
            "normal",
            "Answer 1",
        );
        drive_turn(
            &mut bridge,
            "sess-proj-1",
            &mut seq,
            2,
            "Prompt 2",
            "normal",
            "Answer 2",
        );
        drive_turn(
            &mut bridge,
            "sess-proj-1",
            &mut seq,
            3,
            "Prompt 3",
            "normal",
            "Answer 3",
        );

        // 2. Mid-turn Follow-up + Steer while streaming, then clean unlock on TurnCompleted.
        seq += 1;
        bridge
            .handle_server_frame_str(
                &serde_json::to_string(&ServerFrame::event(EventEnvelope {
                    seq,
                    scope: EventScope::Session(SessionId::from("sess-proj-1")),
                    event: DaemonEvent::TurnStarted {
                        session_id: SessionId::from("sess-proj-1"),
                        turn_entry_id: None,
                    },
                }))
                .unwrap(),
            )
            .unwrap();
        bridge
            .handle_ui_event_str(
                r#"{"type":"submit_prompt","text":"Mid-turn followup","mode":"normal"}"#,
            )
            .unwrap();
        let fu_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(fu_reqs[0].params["mode"], json!("follow_up"));

        bridge
            .handle_ui_event_str(
                r#"{"type":"submit_prompt","text":"Mid-turn steer","mode":"steer"}"#,
            )
            .unwrap();
        let st_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        assert_eq!(st_reqs[0].params["mode"], json!("steer"));
        assert_eq!(bridge.state().queued_prompts.len(), 2);

        seq += 1;
        bridge
            .handle_server_frame_str(
                &serde_json::to_string(&ServerFrame::event(EventEnvelope {
                    seq,
                    scope: EventScope::Session(SessionId::from("sess-proj-1")),
                    event: DaemonEvent::TurnCompleted {
                        session_id: SessionId::from("sess-proj-1"),
                        entry_id: EntryId::from("a-mid-turn"),
                        usage: None,
                    },
                }))
                .unwrap(),
            )
            .unwrap();
        assert!(!bridge.state().is_session_busy());
        assert!(bridge.state().queued_prompts.is_empty());

        // 3. RPC error on session.prompt must NOT wedge the composer; next prompt succeeds!
        bridge
            .handle_ui_event_str(
                r#"{"type":"submit_prompt","text":"Failing prompt","mode":"normal"}"#,
            )
            .unwrap();
        let err_reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).unwrap();
        let err_resp = ServerFrame::Response(RpcResponse::err(
            err_reqs[0].id.clone(),
            RpcError::new(-32000, "synthetic transient failure"),
        ));
        bridge
            .handle_server_frame_str(&serde_json::to_string(&err_resp).unwrap())
            .unwrap();
        assert!(!bridge.state().is_session_busy());
        drive_turn(
            &mut bridge,
            "sess-proj-1",
            &mut seq,
            4,
            "Recovered after error",
            "normal",
            "Recovered answer",
        );

        // 4. WebSocket disconnect + reconnect -> subsequent prompt succeeds cleanly.
        bridge
            .handle_ui_event_str(
                r#"{"type":"connection_changed","status":{"state":"reconnecting","attempt":1}}"#,
            )
            .unwrap();
        let _ = bridge.take_outgoing_json_buf();
        bridge
            .handle_ui_event_str(r#"{"type":"connection_changed","status":{"state":"connected"}}"#)
            .unwrap();
        let _ = bridge.take_outgoing_json_buf();
        drive_turn(
            &mut bridge,
            "sess-proj-1",
            &mut seq,
            5,
            "After reconnect",
            "normal",
            "Reconnect answer",
        );

        // 5. Session switch to a swarm worker session -> 1st & 2nd prompts route to swarm session.
        let mut sw_seq = 1u64;
        bridge.state_mut().hydrate_session(
            SessionMeta {
                session_id: SessionId::from("sess-swarm-w1"),
                project_key: "proj-alpha".to_owned(),
                workspace_path: "/tmp/synthetic-swarm-w1".to_owned(),
                title: Some("Worker 1".to_owned()),
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: 2_000,
                head_id: None,
                swarm_id: Some(SwarmId::from("sw-alpha")),
                agent_name: Some("worker-1".to_owned()),
                is_reflector: false,
                direnv_mode: None,
            },
            SessionState::Idle,
            Vec::new(),
            sw_seq,
        );
        drive_turn(
            &mut bridge,
            "sess-swarm-w1",
            &mut sw_seq,
            1,
            "Swarm prompt 1",
            "normal",
            "Swarm reply 1",
        );
        drive_turn(
            &mut bridge,
            "sess-swarm-w1",
            &mut sw_seq,
            2,
            "Swarm prompt 2",
            "normal",
            "Swarm reply 2",
        );
    }

    #[test]
    fn webui_branches_open_dismiss_keeps_load_earlier_button_and_multi_page_pagination() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 35-entry session with newest 32 loaded initially (3 older entries remain).
        let mut entries = Vec::with_capacity(35);
        for i in 1..=35u64 {
            entries.push(SessionEntry {
                id: EntryId::from(format!("e{i}")),
                parent_id: if i == 1 {
                    None
                } else {
                    Some(EntryId::from(format!("e{}", i - 1)))
                },
                ts_ms: 2_000 + i,
                kind: EntryKind::UserMessage {
                    text: format!("turn {i}"),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            });
        }
        let meta = sample_meta("sess-ui01", Some("e35"));

        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-ui01".to_owned(),
            },
            &mut transport,
        );
        let open_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("session.open");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            open_req.id,
            json!({
                "session": meta,
                "meta": meta,
                "entries": &entries[3..],
                "total_entries": 35,
                "has_more": true,
                "next_before_id": "e4",
                "latest_seq": 35
            }),
        )));

        // Open and dismiss Branches without switching.
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::Branches,
                project: None,
            },
            &mut transport,
        );
        let tree_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.tree")
            .expect("session.tree");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            tree_req.id,
            json!({
                "session_id": "sess-ui01",
                "head_id": "e35",
                "entries": &entries,
            }),
        )));
        state.handle_ui_event(UiEvent::CloseModal, &mut transport);

        // Canvas must still render the Load earlier messages button with exact count (3 older entries).
        let html = render_app_html(&state);
        assert!(
            html.contains(r#"data-action="load-older-entries""#),
            "Load earlier messages button must still render after viewing & dismissing Branches"
        );
        assert!(
            html.contains("Load earlier messages (3 older entries)"),
            "Remaining count must reflect loaded transcript entries (35 - 32 = 3), not full tree"
        );

        // Clicking Load earlier messages must emit session.open with before_entry_id = "e4".
        state.handle_ui_event(UiEvent::LoadOlderEntries, &mut transport);
        let load_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .expect("LoadOlderEntries request");
        assert_eq!(load_req.params["before_entry_id"], json!("e4"));

        // Loading a partial page (e2..=e3, has_more: true) must NOT dump e1 from tree_entries!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            load_req.id,
            json!({
                "entries": &entries[1..3],
                "total_entries": 35,
                "has_more": true,
                "next_before_id": "e2",
            }),
        )));
        assert!(state.has_older_entries);
        assert_eq!(state.oldest_entry_id, Some(EntryId::from("e2")));
        assert_eq!(state.loaded_transcript_entry_count(), 34);
        assert_eq!(state.transcript.len(), 34);
        let mid_html = render_app_html(&state);
        assert!(mid_html.contains("Load earlier messages (1 older entries)"));
    }

    #[test]
    fn slice_b_project_view_delegation_pills_reverse_provenance_triage_and_strict_csp() {
        let mut state = WebUiState::new();
        state.projects = serde_json::from_value(json!([
            {
                "slug": "atlas",
                "title": "Atlas",
                "kind": "repo",
                "repo_path": "/work/atlas",
                "created_at_ms": 1,
                "updated_at_ms": 1
            },
            {
                "slug": "finances",
                "title": "Finances",
                "kind": "area",
                "repo_path": "",
                "area_uuid": "area-fin",
                "inherit_global_mcp": false,
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                },
                "created_at_ms": 1,
                "updated_at_ms": 1
            }
        ]))
        .expect("projects");
        state.cos_instances.insert(
            epsilon_proto::ScopeId::from("cos.atlas"),
            epsilon_proto::CosSummary {
                cos_id: epsilon_proto::ScopeId::from("cos.atlas"),
                project: Some(ProjectSlug::from("atlas")),
                label: "Atlas CoS".to_owned(),
                boundary: epsilon_proto::CosBoundaryPolicy::Standard,
                replication_scope: epsilon_proto::ReplicationScope::MeshWide,
                enabled: true,
                session_id: SessionId::from("sess-cos-atlas"),
                pinned_node: None,
                epoch: 1,
            },
        );

        // 1. Global CoS calm mode & trace mode both render clickable DelegationHandoffPill!
        state.active_view = WebView::Transcript;
        state.transcript = vec![
            WebTranscriptItem::BashBlock(BashBlockView {
                call_id: "c1".to_owned(),
                task_id: None,
                command: r#"epsilon cos ask --project atlas --json "Check release""#.to_owned(),
                cwd: None,
                stdout: r#"{"cos_id":"cos.atlas","project":"atlas","session_id":"sess-cos-atlas","end_entry_id":"e-99","status":"completed","reply":"Release green"}"#.to_owned(),
                stderr: String::new(),
                output_summary: None,
                collapsed: true,
                user_toggled: false,
                running: false,
                exit_code: Some(0),
                is_error: false,
                skipped: false,
                spilled_log_path: None,
            }),
            WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from("a-1")),
                thought: None,
                text: "Delegated check to Atlas CoS.".to_owned(),
                streaming: false,
                usage: None,
                finish_reason: None,
            }),
        ];
        for trace in [false, true] {
            state.show_trace = trace;
            let html = render_app_html(&state);
            assert!(html.contains("eps-delegation-strip"));
            assert!(html.contains(r#"data-action="open-project-cos""#));
            assert!(html.contains(r#"data-project-slug="atlas""#));
            assert!(html.contains(r#"data-focus-entry-id="e-99""#));
            assert!(!html.contains("style="), "strict CSP zero inline styles");
        }

        // 2. Project Chat view for cos.atlas: strictly 1 `.is-active` in sidebar + reverse provenance!
        state.active_view = WebView::Project;
        state.active_project_slug = Some(ProjectSlug::from("atlas"));
        state.project_tab = epsilon_ui_model::ProjectTab::Chat;
        state.active_session_id = Some(SessionId::from("sess-cos-atlas"));
        state.transcript = vec![WebTranscriptItem::UserMessage {
            id: Some(EntryId::from("e-99")),
            text: "Check release readiness".to_owned(),
            mode: PromptMode::Normal,
            from: Some("chief-of-staff".to_owned()),
            delegated_by: Some("user".to_owned()),
        }];
        let proj_html = render_app_html(&state);
        assert!(proj_html.contains("From Global CoS · on behalf of you"));
        assert!(proj_html.contains("← Global CoS"));
        assert!(proj_html.contains(r#"data-action="switch-project-tab""#));
        assert!(!proj_html.contains("style="));
        // Strictly 1 `.is-active` inside sidebar!
        let sidebar_start = proj_html.find("<aside class=\"eps-sidebar\"").unwrap();
        let sidebar_end = proj_html[sidebar_start..].find("</aside>").unwrap() + sidebar_start;
        let sidebar_html = &proj_html[sidebar_start..sidebar_end];
        assert_eq!(sidebar_html.matches(" is-active").count(), 1);
        assert!(sidebar_html.contains(r#"class="eps-project-row is-active""#));

        // 3. Project Chat opt-in card when cos.<slug> disabled (Sealed Area `finances`)!
        state.active_project_slug = Some(ProjectSlug::from("finances"));
        state.active_session_id = None;
        state.transcript.clear();
        let optin_html = render_app_html(&state);
        assert!(optin_html.contains("eps-project-optin-card"));
        assert!(optin_html.contains(r#"data-action="enable-project-cos""#));
        assert!(optin_html.contains("eps-pill-sealed"));
        assert!(!optin_html.contains("style="));

        // 4. Pre-triaged approval card in Inbox: triage strip below summary and ABOVE Approve Once!
        let mut meta = BTreeMap::new();
        meta.insert("project".to_owned(), "atlas".to_owned());
        meta.insert("cos_triage_by".to_owned(), "cos.atlas".to_owned());
        meta.insert(
            "cos_triage_recommendation".to_owned(),
            "Approve once; tests green.".to_owned(),
        );
        state.inbox_projection.items = serde_json::from_value(json!([{
            "id": "appr-1",
            "tier": "needs_approval",
            "item_kind": "approval",
            "card_id": "card-appr-1",
            "approval_id": "appr-1",
            "project_slug": "atlas",
            "card_kind": "approval",
            "title": "Ship build",
            "summary": "Summary details",
            "from": "cos/atlas",
            "delegated_by": "user->chief-of-staff",
            "status": "pending",
            "created_at_ms": 1,
            "updated_at_ms": 1,
            "metadata": meta
        }]))
        .expect("inbox items");
        state.recompute_inbox_pending_count();
        state.active_view = WebView::Project;
        state.active_project_slug = Some(ProjectSlug::from("atlas"));
        state.project_tab = epsilon_ui_model::ProjectTab::Inbox;
        let inbox_html = render_app_html(&state);
        let summary_pos = inbox_html.find("Summary details").expect("summary");
        let triage_pos = inbox_html
            .find("cos.atlas recommends")
            .expect("triage strip");
        let approve_pos = inbox_html.find("Approve Once").expect("owner approve btn");
        assert!(summary_pos < triage_pos && triage_pos < approve_pos);
        assert!(inbox_html.contains("via Global CoS · on behalf of you"));
        assert!(inbox_html.contains("Discuss with cos.atlas"));
        assert!(!inbox_html.contains("style="));
    }

    #[allow(clippy::too_many_arguments)]
    fn make_agent_node(
        id: &str,
        parent: Option<&str>,
        slug: &str,
        label: &str,
        session_id: &str,
        project: Option<&str>,
        privacy: epsilon_proto::PrivacyBoundary,
        disposition: epsilon_proto::AgentDisposition,
        has_memory: bool,
        board_scope: Option<&str>,
    ) -> epsilon_proto::AgentNode {
        use epsilon_proto::{
            AgentId, AgentNode, BoardBinding, MemberFaultCounters, ReplicationScope, ScopeId,
            ScopePolicy, SessionId, WorkspaceMode,
        };
        AgentNode {
            id: AgentId::new(id).expect("agent id"),
            parent_id: parent.map(|p| AgentId::new(p).expect("parent id")),
            slug: slug.to_owned(),
            label: label.to_owned(),
            session_id: SessionId::from(session_id),
            project: project.map(ProjectSlug::from),
            privacy,
            replication: ReplicationScope::default(),
            single_voice: false,
            policy: ScopePolicy::default(),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: "/tmp/repo".to_owned(),
            branch: None,
            direnv_mode: None,
            shared_cached_content: None,
            has_memory,
            boot_skills: vec![],
            board: board_scope.map(|scope| BoardBinding {
                board_scope_id: ScopeId::new(scope).expect("scope"),
                handle: slug.to_owned(),
                last_board_seq: 0,
            }),
            model: ModelConfig::new("gemini-2.5-pro"),
            disposition,
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            ephemeral: false,
            enabled: true,
            archived: false,
            archived_at_ms: None,
            provenance: None,
            pinned_node: None,
            lease_epoch: 1,
            remote_dispatched: false,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn pr5_recursive_agent_tree_sidebar_renders_hierarchy_pills_collapse_and_escapes_xss() {
        use crate::state::WebUiDomActionExt;
        use epsilon_proto::{AgentDisposition, AgentId, MESH_COS_SCOPE_ID, PrivacyBoundary};

        let mut state = WebUiState::new();
        let root = make_agent_node(
            MESH_COS_SCOPE_ID,
            None,
            "root",
            "Root CoS",
            "sess-root",
            None,
            PrivacyBoundary::Standard,
            AgentDisposition::Working,
            true,
            None,
        );
        let project = make_agent_node(
            "cos.atlas",
            Some(MESH_COS_SCOPE_ID),
            "atlas",
            "Atlas <script>alert(1)</script>",
            "sess-atlas",
            Some("atlas"),
            PrivacyBoundary::Sealed,
            AgentDisposition::Working,
            true,
            Some("board.atlas"),
        );
        let coord = make_agent_node(
            "ag-coord",
            Some("cos.atlas"),
            "coord",
            "Coordinator \"&\" Lead",
            "sess-coord",
            Some("atlas"),
            PrivacyBoundary::OwnerPrivate,
            AgentDisposition::Working,
            false,
            Some("board.atlas"),
        );
        let worker = make_agent_node(
            "ag-worker",
            Some("ag-coord"),
            "worker-1",
            "Worker <img src=x onerror=alert(2)>",
            "sess-worker",
            Some("atlas"),
            PrivacyBoundary::Sealed,
            AgentDisposition::Idle {
                implicit: false,
                summary: None,
            },
            false,
            None,
        );

        for n in [root, project, coord, worker] {
            state.agent_nodes.insert(n.id.clone(), n);
        }
        state.active_agent_id = Some(AgentId::new("ag-coord").expect("coord id"));

        let html = render_app_html(&state);
        // Replaced 5-bucket legacy sidebar with unified recursive AgentTree.
        assert!(html.contains("eps-agent-tree-section"));
        assert!(!html.contains("eps-sidebar-top-chats"));
        // All 4 levels rendered with canonical paths, badges, and data-action attributes.
        assert!(html.contains(&format!(
            r#"data-action="select-agent-node" data-node-id="{MESH_COS_SCOPE_ID}""#
        )));
        assert!(html.contains(r#"data-action="toggle-agent-node" data-node-id="cos.atlas""#));
        assert!(html.contains(r#"data-agent-path="/atlas/coord/worker-1""#));
        assert!(html.contains(r#"data-privacy="sealed""#));
        assert!(html.contains(r#"data-privacy="owner_private""#));
        assert!(html.contains(r#"data-indicator="memory""#));
        assert!(html.contains(r#"data-indicator="board""#));
        assert!(html.contains(r#"data-disposition="working""#));
        assert!(html.contains(r#"data-disposition="idle""#));
        // Hostile XSS strings are strictly escaped; zero inline style= (CSP clean).
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(2)>"));
        assert!(html.contains("Atlas &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Worker &lt;img src=x onerror=alert(2)&gt;"));
        assert!(!html.contains("style="));

        // Collapsing `ag-coord` via DOM action hides `ag-worker` cleanly.
        let mut transport = QueueTransport::new(TransportKind::InMemory, PlaintextJsonCodec);
        state
            .dispatch_dom_action(
                "toggle-agent-node",
                &json!({ "node_id": "ag-coord" }),
                &mut transport,
            )
            .expect("toggle-agent-node");
        let collapsed_html = render_app_html(&state);
        assert!(collapsed_html.contains(r#"data-node-id="ag-coord""#));
        assert!(!collapsed_html.contains(r#"data-node-id="ag-worker""#));
    }

    #[test]
    fn pr5_ui_route_agent_renders_unified_header_chat_board_tabs_and_spawn_modal() {
        use crate::state::WebUiDomActionExt;
        use epsilon_proto::{AgentDisposition, AgentId, PrivacyBoundary, WorkspaceMode};
        use epsilon_ui_model::{AgentTab, SpawnAgentModalState, SurfaceCapabilities, UiModel};

        let mut model = UiModel::new(SurfaceCapabilities::web(), 100);
        let node = make_agent_node(
            "ag-lead",
            None,
            "lead",
            "Release Lead",
            "sess-lead",
            Some("epsilon"),
            PrivacyBoundary::Sealed,
            AgentDisposition::Working,
            true,
            Some("sw-release"),
        );
        model
            .state_mut()
            .agent_nodes
            .insert(node.id.clone(), node.clone());

        // Select Agent node via DOM action on Chat tab.
        let mut transport = QueueTransport::new(TransportKind::InMemory, PlaintextJsonCodec);
        model
            .state_mut()
            .dispatch_dom_action(
                "select-agent-node",
                &json!({ "node_id": "ag-lead", "tab": "chat" }),
                &mut transport,
            )
            .expect("select-agent-node");
        assert_eq!(
            model.state().active_agent_id,
            Some(AgentId::new("ag-lead").expect("id"))
        );
        assert_eq!(model.state().active_agent_tab, AgentTab::Chat);

        let chat_html = crate::html::render_model_app_html(&model);
        assert!(chat_html.contains("eps-agent-header"));
        assert!(chat_html.contains("/lead"));
        assert!(chat_html.contains("gemini-2.5-pro"));
        assert!(chat_html.contains("worktree"));
        assert!(chat_html.contains(r#"data-privacy="sealed""#));
        assert!(
            chat_html.contains(
                r#"data-action="select-agent-node" data-node-id="ag-lead" data-tab="chat""#
            )
        );
        assert!(chat_html.contains(
            r#"data-action="select-agent-node" data-node-id="ag-lead" data-tab="board""#
        ));
        assert!(chat_html.contains(r#"data-action="open-spawn-child" data-parent-id="/lead""#));
        assert!(chat_html.contains("+ Spawn Child"));
        assert!(!chat_html.contains("style="));

        // Switch to Board tab -> renders Board canvas instead of transcript.
        model
            .state_mut()
            .dispatch_dom_action(
                "select-agent-node",
                &json!({ "node_id": "ag-lead", "tab": "board" }),
                &mut transport,
            )
            .expect("select board tab");
        assert_eq!(model.state().active_agent_tab, AgentTab::Board);
        let board_html = crate::html::render_model_app_html(&model);
        assert!(board_html.contains("eps-board-canvas"));
        assert!(board_html.contains(r#"data-tab="board""#));

        // Open unified SpawnAgent modal backed by ModalView.spawn_agent.
        model.state_mut().active_modal = ActiveModal::SpawnAgent;
        model.state_mut().spawn_agent_modal = SpawnAgentModalState {
            parent_id: Some("/lead".to_owned()),
            name: "audit-worker".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            workspace_mode: WorkspaceMode::Fork,
            skills: vec!["builtin:self-reflect".to_owned()],
            has_memory: true,
            privacy: PrivacyBoundary::Sealed,
            model: Some("gemini-2.5-pro".to_owned()),
            brief: Some("Inspect <script>x</script>".to_owned()),
            persistent: true,
            new_board: true,
        };
        let modal_html = crate::html::render_model_region_html(&model, crate::html::REGION_MODAL);
        assert!(modal_html.contains(r#"data-action="spawn-agent-node""#));
        assert!(modal_html.contains(r#"name="parent""#));
        assert!(modal_html.contains(r#"value="/lead""#));
        assert!(modal_html.contains(r#"value="audit-worker""#));
        assert!(modal_html.contains(r#"value="fork" selected"#));
        assert!(modal_html.contains(r#"value="sealed" selected"#));
        assert!(modal_html.contains(r#"name="has_memory" checked"#));
        assert!(modal_html.contains(r#"name="new_board" checked"#));
        assert!(modal_html.contains(r#"name="persistent" checked"#));
        assert!(modal_html.contains("Inspect &lt;script&gt;x&lt;/script&gt;"));
        assert!(!modal_html.contains("<script>x</script>"));
        assert!(!modal_html.contains("style="));

        // Dispatch unified spawn modal DOM action -> emits canonical `agent.spawn` RPC with parent!
        let _ = transport.drain_outgoing_requests();
        model
            .state_mut()
            .dispatch_dom_action(
                "spawn-agent-node",
                &json!({
                    "parent": "/lead",
                    "name": "audit-worker",
                    "project": "epsilon",
                    "workspace_mode": "fork",
                    "skills": "builtin:self-reflect",
                    "has_memory": true,
                    "privacy": "sealed",
                    "new_board": true,
                    "persistent": true,
                    "brief": "Audit security boundary"
                }),
                &mut transport,
            )
            .expect("spawn-agent-node");
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "agent.spawn");
        assert_eq!(reqs[0].params["parent"], "/lead");
        assert_eq!(reqs[0].params["name"], "audit-worker");
        assert_eq!(reqs[0].params["privacy"], "sealed");
        assert_eq!(reqs[0].params["has_memory"], true);
        assert_eq!(reqs[0].params["new_board"], true);
    }
}
