use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, AssistantPart, BoardEntry, CoreTool, CrossNodeBudgetSummary,
    DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope, GatewayNodeSnapshot,
    ImageAttachment, MemberState, MeshGatewaySnapshot, ModelConfig, NodeCapabilities,
    NodeTrustTier, PeerId, ProjectRecord, ProjectSlug, ProjectSpendReport, PromptMode,
    RemoteDispatchOp, RemoteDispatchRequest, SessionEntry, SessionId, SessionMeta, SessionState,
    StreamChannel, SwarmId, SwarmMember, SwarmRoster, SystemNoticeKind, TaskId, TaskInfo,
    TaskState, ThinkingLevel, TokenBudget, TokenUsage, ToolCall, ToolResult, TransportPath,
    UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use epsilon_tui::state::{DEFAULT_MODEL_LABEL, thinking_level_label};
use epsilon_tui::{
    ActiveView, AppState, ChannelTransport, ConnectionStatus, ConnectionTarget, InputThreadGuard,
    PromptTemplate, SessionSnapshot, SessionSummary, SwarmSnapshot, TuiAction, WebTranscriptItem,
    dispatch_action, parse_thinking_level, render, run_tui_loop,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use tokio::sync::mpsc;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn alt(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::ALT)
}

fn shift(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::SHIFT)
}

fn type_text(state: &mut AppState, text: &str) {
    for ch in text.chars() {
        let actions = state.handle_key(key(KeyCode::Char(ch)));
        assert!(actions.is_empty());
    }
}

fn render_to_string(state: &AppState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| render(frame, state))
        .expect("render frame");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_meta(session_id: &str, head_id: Option<&str>, swarm_id: Option<&str>) -> SessionMeta {
    SessionMeta {
        session_id: SessionId::from(session_id),
        project_key: "epsilon".to_owned(),
        workspace_path: "/work/epsilon".to_owned(),
        title: Some("Main Session".to_owned()),
        model: ModelConfig {
            thinking_level: ThinkingLevel::High,
            ..ModelConfig::new("gemini-2.5-pro")
        },
        created_at_ms: 1_000,
        head_id: head_id.map(EntryId::from),
        swarm_id: swarm_id.map(SwarmId::from),
        agent_name: Some("coordinator".to_owned()),
        is_reflector: false,
        direnv_mode: None,
    }
}

fn sample_swarm_snapshot() -> SwarmSnapshot {
    let swarm_id = SwarmId::from("sw-42");
    let mut members = BTreeMap::new();
    members.insert(
        "coordinator".to_owned(),
        SwarmMember {
            name: "coordinator".to_owned(),
            session_id: SessionId::from("sess-coord"),
            state: MemberState::Waiting,
            model: ModelConfig::new("gemini-2.5-pro"),
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: "/work/epsilon".to_owned(),
            branch: Some("main".to_owned()),
            spawned_by: None,
            parent: None,
            depth: 0,
            last_board_seq: 2,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        },
    );
    members.insert(
        "worker-a".to_owned(),
        SwarmMember {
            name: "worker-a".to_owned(),
            session_id: SessionId::from("sess-worker-a"),
            state: MemberState::Working,
            model: ModelConfig::new("gemini-2.5-flash"),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: "/work/.wt/a".to_owned(),
            branch: Some("feat/tui".to_owned()),
            spawned_by: Some("coordinator".to_owned()),
            parent: Some("coordinator".to_owned()),
            depth: 1,
            last_board_seq: 2,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        },
    );
    members.insert(
        "worker-b".to_owned(),
        SwarmMember {
            name: "worker-b".to_owned(),
            session_id: SessionId::from("sess-worker-b"),
            state: MemberState::Stopped,
            model: ModelConfig::new("gemini-2.5-pro"),
            workspace_mode: WorkspaceMode::Fork,
            workspace_path: "/work/.wt/b".to_owned(),
            branch: Some("feat/tests".to_owned()),
            spawned_by: Some("coordinator".to_owned()),
            parent: Some("coordinator".to_owned()),
            depth: 1,
            last_board_seq: 1,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        },
    );

    SwarmSnapshot {
        roster: SwarmRoster {
            swarm_id: swarm_id.clone(),
            title: "Milestone 1 Build".to_owned(),
            base_repo_path: "/work/epsilon".to_owned(),
            project: None,
            members,
            stall_timeout_ms: Some(300_000),
            created_at_ms: 1_000,
            archived: false,
            archived_at_ms: None,
        },
        board: vec![
            BoardEntry {
                seq: 1,
                swarm_id: swarm_id.clone(),
                from: "coordinator".to_owned(),
                delegated_by: None,
                mentions: vec!["worker-a".to_owned()],
                body: "@worker-a please implement the ratatui renderer".to_owned(),
                ts_ms: 1_100,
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
            BoardEntry {
                seq: 2,
                swarm_id,
                from: "worker-a".to_owned(),
                delegated_by: None,
                mentions: vec!["coordinator".to_owned()],
                body: "@coordinator renderer green on TestBackend".to_owned(),
                ts_ms: 1_200,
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
        ],
        last_seq: 10,
    }
}

#[test]
fn streaming_turn_bash_chunks_thoughts_toggle_and_no_double_count() {
    let mut state = AppState::new(ConnectionTarget::Ssh("dev-vm".to_owned()));
    let sid = SessionId::from("sess-1");
    let scope = EventScope::Session(sid.clone());

    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-1", None, Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![TaskInfo {
            id: TaskId::from("task-bg-1"),
            session_id: sid.clone(),
            command: "cargo watch".to_owned(),
            cwd: "/work/epsilon".to_owned(),
            state: TaskState::Running,
            started_at_ms: 500,
            finished_at_ms: None,
            log_path: Some("/tmp/task-bg-1.log".to_owned()),
        }],
        last_seq: 0,
        prompt_templates: vec![],
    });
    assert_eq!(state.running_task_count(), 1);

    let events = vec![
        EventEnvelope {
            seq: 1,
            scope: scope.clone(),
            event: DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: SessionEntry {
                    id: EntryId::from("e1"),
                    parent_id: None,
                    ts_ms: 1_001,
                    kind: EntryKind::UserMessage {
                        text: "Run cargo test".to_owned(),
                        mode: PromptMode::Normal,

                        from: None,
                        delegated_by: None,
                    },
                    idempotency_key: None,
                },
            },
        },
        EventEnvelope {
            seq: 2,
            scope: scope.clone(),
            event: DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: Some(EntryId::from("e2")),
            },
        },
        EventEnvelope {
            seq: 3,
            scope: scope.clone(),
            event: DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: "Let me run the workspace ".to_owned(),
            },
        },
        EventEnvelope {
            seq: 4,
            scope: scope.clone(),
            event: DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: "test suite first.".to_owned(),
            },
        },
        EventEnvelope {
            seq: 5,
            scope: scope.clone(),
            event: DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "Running `cargo test` now.".to_owned(),
            },
        },
        EventEnvelope {
            seq: 6,
            scope: scope.clone(),
            event: DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-1".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "cargo test -p epsilon-tui" }),
                    thought_signature: None,
                },
            },
        },
        EventEnvelope {
            seq: 7,
            scope: scope.clone(),
            event: DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-1".to_owned(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: "running 4 tests\ntest ok\n".to_owned(),
            },
        },
        EventEnvelope {
            seq: 8,
            scope: scope.clone(),
            event: DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-1".to_owned(),
                task_id: None,
                channel: StreamChannel::Stderr,
                chunk: "warning: minor note\n".to_owned(),
            },
        },
        EventEnvelope {
            seq: 9,
            scope: scope.clone(),
            event: DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "ok".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: Some("/tmp/epsilon-bash-1.log".to_owned()),
                    task_id: None,
                    image: None,
                },
            },
        },
        EventEnvelope {
            seq: 10,
            scope: scope.clone(),
            event: DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-img".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: String::new(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: Some(ImageAttachment {
                        mime_type: "image/png".to_owned(),
                        base64_data: "AAAA".to_owned(),
                        path: Some("docs/diagram.png".to_owned()),
                        artifact_sha256: None,
                    }),
                },
            },
        },
        EventEnvelope {
            seq: 11,
            scope: scope.clone(),
            event: DaemonEvent::TurnCompleted {
                session_id: sid.clone(),
                entry_id: EntryId::from("e2"),
                usage: Some(TokenUsage {
                    prompt_tokens: 100,
                    cached_tokens: 40,
                    thought_tokens: 30,
                    output_tokens: 50,
                    total_tokens: 180,
                }),
            },
        },
        // Appending the durable AssistantTurn entry for the same entry_id must NOT duplicate or double-count tokens.
        EventEnvelope {
            seq: 12,
            scope: scope.clone(),
            event: DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: SessionEntry {
                    id: EntryId::from("e2"),
                    parent_id: Some(EntryId::from("e1")),
                    ts_ms: 1_010,
                    kind: EntryKind::AssistantTurn {
                        parts: vec![
                            AssistantPart::Thought {
                                text: "Let me run the workspace test suite first.".to_owned(),
                                thought_signature: None,
                            },
                            AssistantPart::Text {
                                text: "Running `cargo test` now.".to_owned(),
                                thought_signature: None,
                            },
                        ],
                        usage: Some(TokenUsage {
                            prompt_tokens: 100,
                            cached_tokens: 40,
                            thought_tokens: 30,
                            output_tokens: 50,
                            total_tokens: 180,
                        }),
                        finish_reason: Some("STOP".to_owned()),
                    },
                    idempotency_key: None,
                },
            },
        },
        EventEnvelope {
            seq: 13,
            scope: scope.clone(),
            event: DaemonEvent::SessionStateChanged {
                session_id: sid.clone(),
                state: SessionState::Idle,
            },
        },
    ];

    for env in events {
        assert!(state.apply_event(env));
    }

    // Exactly one AssistantTurn, one UserMessage, one BashBlock, one ImageAttachment.
    assert_eq!(state.transcript().len(), 4);
    assert_eq!(state.token_usage().total_tokens, 180);
    assert_eq!(state.token_usage().cached_tokens, 40);

    // Collapsed by default: bash stdout is hidden, thought text is hidden.
    let collapsed_render = render_to_string(&state, 100, 24);
    assert!(collapsed_render.contains("gemini-2.5-pro"));
    assert!(collapsed_render.contains("think:high"));
    assert!(collapsed_render.contains("tok:180 (cache:40)"));
    assert!(collapsed_render.contains("ssh:dev-vm"));
    assert!(collapsed_render.contains("bg:1"));
    assert!(collapsed_render.contains("swarm:sw-42"));
    assert!(collapsed_render.contains("$ cargo test -p epsilon-tui [exit 0]"));
    assert!(collapsed_render.contains("/tmp/epsilon-bash-1.log"));
    assert!(collapsed_render.contains("[image] docs/diagram.png (image/png)"));
    assert!(!collapsed_render.contains("running 4 tests"));
    assert!(!collapsed_render.contains("Let me run the workspace test suite first."));

    // Expand bash blocks via Ctrl+O and thoughts via Ctrl+T.
    assert!(state.handle_key(ctrl('o')).is_empty());
    assert!(state.handle_key(ctrl('t')).is_empty());

    let expanded_render = render_to_string(&state, 100, 30);
    assert!(expanded_render.contains("running 4 tests"));
    assert!(expanded_render.contains("warning: minor note"));
    assert!(expanded_render.contains("Let me run the workspace test suite first."));

    // Background task exit updates status bar badge to bg:0.
    assert!(state.apply_event(EventEnvelope {
        seq: 14,
        scope,
        event: DaemonEvent::TaskExited {
            task: TaskInfo {
                id: TaskId::from("task-bg-1"),
                session_id: sid,
                command: "cargo watch".to_owned(),
                cwd: "/work/epsilon".to_owned(),
                state: TaskState::Exited { exit_code: 0 },
                started_at_ms: 500,
                finished_at_ms: Some(1_500),
                log_path: Some("/tmp/task-bg-1.log".to_owned()),
            },
        },
    }));
    assert_eq!(state.running_task_count(), 0);
}

#[test]
fn reconnect_replay_deduplicates_seq_and_shows_reconnecting_banner() {
    let mut state = AppState::new(ConnectionTarget::Ssh("prod-vm".to_owned()));
    let sid = SessionId::from("sess-replay");
    let scope = EventScope::Session(sid.clone());

    let ev1 = EventEnvelope {
        seq: 1,
        scope: scope.clone(),
        event: DaemonEvent::TurnStarted {
            session_id: sid.clone(),
            turn_entry_id: None,
        },
    };
    let ev2 = EventEnvelope {
        seq: 2,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "Hello ".to_owned(),
        },
    };
    let ev3 = EventEnvelope {
        seq: 3,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "world!".to_owned(),
        },
    };

    assert!(state.apply_event(ev1.clone()));
    assert!(state.apply_event(ev2.clone()));
    assert_eq!(state.active_session_last_seq(), 2);

    // SSH drops -> explicit Reconnecting banner (ADR 0005, PR-05).
    state.set_connection_status(ConnectionStatus::reconnecting(
        ConnectionTarget::Ssh("prod-vm".to_owned()),
        3,
        Some("ssh exited".to_owned()),
    ));
    let banner_screen = render_to_string(&state, 90, 16);
    assert!(banner_screen.contains("Reconnecting to ssh:prod-vm (attempt 3)"));

    // Reconnect replays seq 1 and 2 (must be deduplicated) followed by missed seq 3.
    assert!(!state.apply_event(ev1));
    assert!(!state.apply_event(ev2));
    assert!(state.apply_event(ev3));
    assert_eq!(state.active_session_last_seq(), 3);

    match &state.transcript()[0] {
        WebTranscriptItem::AssistantTurn(turn) => assert_eq!(turn.text, "Hello world!"),
        other => panic!("expected AssistantTurn, got {other:?}"),
    }

    // Gap exceeds ring -> SnapshotCatchUp hydrates state and advances last_seq cleanly.
    let catchup_snap = SessionSnapshot {
        meta: sample_meta("sess-replay", Some("e-catchup"), None),
        state: SessionState::Idle,
        entries: vec![SessionEntry {
            id: EntryId::from("e-catchup"),
            parent_id: None,
            ts_ms: 9_999,
            kind: EntryKind::UserMessage {
                text: "caught up after long sleep".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        }],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 42,
        prompt_templates: vec![],
    };
    assert!(state.apply_event(EventEnvelope {
        seq: 42,
        scope: scope.clone(),
        event: DaemonEvent::SnapshotCatchUp {
            scope,
            latest_seq: 42,
            snapshot: serde_json::to_value(&catchup_snap).expect("serialize catchup"),
        },
    }));
    assert_eq!(state.active_session_last_seq(), 42);
    assert_eq!(state.transcript().len(), 1);
    assert!(matches!(
        &state.transcript()[0],
        WebTranscriptItem::UserMessage { text, .. } if text == "caught up after long sleep"
    ));
}

#[test]
fn dual_steering_followup_and_multiline_composer_pr10() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.ui_model.state_mut().active_session_id = Some(SessionId::from("sess-steer"));

    // Multi-line editing + cursor navigation.
    type_text(&mut state, "line one");
    state.handle_key(shift(KeyCode::Enter));
    type_text(&mut state, "line two");
    assert_eq!(state.composer.line_count(), 2);
    state.handle_key(key(KeyCode::Up));
    state.handle_key(key(KeyCode::End));
    state.handle_key(key(KeyCode::Char('!')));
    assert_eq!(state.composer.text(), "line one!\nline two");

    // Idle Enter -> PromptMode::Normal.
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-steer")),
            mode: PromptMode::Normal,
            text: "line one!\nline two".to_owned(),
        }]
    );

    // While busy: Enter -> FollowUp; Alt+Enter and Ctrl+S -> Steer (PR-10).
    state.ui_model.state_mut().session_state = SessionState::RunningTool;
    type_text(&mut state, "check docs after");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-steer")),
            mode: PromptMode::FollowUp,
            text: "check docs after".to_owned(),
        }]
    );

    type_text(&mut state, "stop and fix clippy first");
    assert_eq!(
        state.handle_key(alt(KeyCode::Enter)),
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-steer")),
            mode: PromptMode::Steer,
            text: "stop and fix clippy first".to_owned(),
        }]
    );

    type_text(&mut state, "urgent steer via ctrl+s");
    assert_eq!(
        state.handle_key(ctrl('s')),
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-steer")),
            mode: PromptMode::Steer,
            text: "urgent steer via ctrl+s".to_owned(),
        }]
    );

    // Esc while busy cancels; Ctrl+C while idle quits.
    assert_eq!(
        state.handle_key(key(KeyCode::Esc)),
        vec![TuiAction::Cancel {
            session_id: Some(SessionId::from("sess-steer")),
        }]
    );
    state.ui_model.state_mut().session_state = SessionState::Idle;
    assert_eq!(state.handle_key(ctrl('c')), vec![TuiAction::Quit]);
}

#[test]
fn slash_commands_and_prompt_templates() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.ui_model.state_mut().active_session_id = Some(SessionId::from("sess-cmd"));
    state.apply_swarm_snapshot(sample_swarm_snapshot());
    state.set_prompt_templates(vec![
        PromptTemplate {
            name: "review".to_owned(),
            description: Some("Code review".to_owned()),
            body: "Review $ARGUMENTS for correctness.".to_owned(),
        },
        PromptTemplate {
            name: "summary".to_owned(),
            description: None,
            body: "Summarize the diff.".to_owned(),
        },
    ]);

    type_text(&mut state, "/compact keep key decisions");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::Compact {
            session_id: Some(SessionId::from("sess-cmd")),
            focus: Some("keep key decisions".to_owned()),
        }]
    );

    type_text(&mut state, "/model gemini-2.5-flash");
    let model_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(model_actions.len(), 1);
    match &model_actions[0] {
        TuiAction::SetModel { model, .. } => assert_eq!(model.model, "gemini-2.5-flash"),
        other => panic!("expected SetModel, got {other:?}"),
    }

    type_text(&mut state, "/thinking high");
    let think_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(think_actions.len(), 1);
    match &think_actions[0] {
        TuiAction::SetModel { model, .. } => assert_eq!(model.thinking_level, ThinkingLevel::High),
        other => panic!("expected SetModel, got {other:?}"),
    }

    type_text(&mut state, "/thinking xhigh");
    let xhigh_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(xhigh_actions.len(), 1);
    match &xhigh_actions[0] {
        TuiAction::SetModel { model, .. } => {
            assert_eq!(model.thinking_level, ThinkingLevel::XHigh)
        }
        other => panic!("expected SetModel, got {other:?}"),
    }

    // Fail closed on invalid thinking level.
    type_text(&mut state, "/thinking galaxy");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert!(state.status_message.is_some());

    // Discovered prompt templates expand arguments cleanly.
    type_text(&mut state, "/review crates/epsilon-tui");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-cmd")),
            mode: PromptMode::Normal,
            text: "Review crates/epsilon-tui for correctness.".to_owned(),
        }]
    );

    type_text(&mut state, "/summary focus on render.rs");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-cmd")),
            mode: PromptMode::Normal,
            text: "Summarize the diff.\n\nfocus on render.rs".to_owned(),
        }]
    );

    type_text(&mut state, "/board @worker-a please rebase");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::PostBoard {
            swarm_id: SwarmId::from("sw-42"),
            body: "@worker-a please rebase".to_owned(),
        }]
    );

    type_text(&mut state, "/quit");
    assert_eq!(state.handle_key(key(KeyCode::Enter)), vec![TuiAction::Quit]);
}

#[test]
fn tree_overlay_navigation_branch_switch_and_render() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let sid = SessionId::from("sess-tree");

    let entries = vec![
        SessionEntry {
            id: EntryId::from("e0"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "Initial goal".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e1"),
            parent_id: Some(EntryId::from("e0")),
            ts_ms: 20,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Plan ready".to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e2a"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 30,
            kind: EntryKind::UserMessage {
                text: "Try approach A".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e2b"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 40,
            kind: EntryKind::UserMessage {
                text: "Try approach B".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e3b"),
            parent_id: Some(EntryId::from("e2b")),
            ts_ms: 50,
            kind: EntryKind::Compaction {
                summary: "Compacted B".to_owned(),
                replaces_through_id: EntryId::from("e2b"),
            },
            idempotency_key: None,
        },
    ];

    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-tree", Some("e3b"), None),
        state: SessionState::Idle,
        entries: entries.clone(),
        tree_entries: entries,
        running_tasks: vec![],
        last_seq: 5,
        prompt_templates: vec![],
    });

    // Active branch projection has e0 -> e1 -> e2b -> e3b (not e2a).
    assert_eq!(state.transcript().len(), 4);

    // Open intra-session JSONL branches overlay via canonical `/branches` (ADR 0028).
    type_text(&mut state, "/branches");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::OpenTree {
            session_id: Some(sid.clone()),
        }]
    );
    assert_eq!(state.active_view, ActiveView::TreeOverlay);
    assert_eq!(state.tree_overlay.rows.len(), 5);
    assert_eq!(
        state.tree_overlay.selected_entry_id(),
        Some(&EntryId::from("e3b"))
    );

    let tree_screen = render_to_string(&state, 96, 22);
    assert!(tree_screen.contains("Session Branches (/branches)"));
    assert!(tree_screen.contains("Try approach A"));
    assert!(tree_screen.contains("Try approach B"));
    assert!(tree_screen.contains("[fork]"));

    // Navigate up twice from e3b (index 4) -> e2b (3) -> e2a (2), then Enter to switch branch.
    state.handle_key(key(KeyCode::Up));
    state.handle_key(key(KeyCode::Up));
    assert_eq!(
        state.tree_overlay.selected_entry_id(),
        Some(&EntryId::from("e2a"))
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchBranch {
            session_id: Some(sid.clone()),
            target_entry_id: EntryId::from("e2a"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);

    // Applying BranchSwitched updates active transcript projection cleanly.
    assert!(state.apply_event(EventEnvelope {
        seq: 6,
        scope: EventScope::Session(sid),
        event: DaemonEvent::BranchSwitched {
            session_id: SessionId::from("sess-tree"),
            previous_head_id: Some(EntryId::from("e3b")),
            new_head_id: EntryId::from("e2a"),
        },
    }));
    assert_eq!(state.transcript().len(), 3);
}

#[test]
fn swarm_view_roster_board_worker_jump_and_return() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-coord", None, Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(sample_swarm_snapshot());

    // Live MemberStateChanged & BoardPosted events update swarm state.
    assert!(state.apply_event(EventEnvelope {
        seq: 11,
        scope: EventScope::Swarm(SwarmId::from("sw-42")),
        event: DaemonEvent::MemberStateChanged {
            swarm_id: SwarmId::from("sw-42"),
            member: "worker-b".to_owned(),
            state: MemberState::Working,
        },
    }));
    assert!(state.apply_event(EventEnvelope {
        seq: 12,
        scope: EventScope::Swarm(SwarmId::from("sw-42")),
        event: DaemonEvent::BoardPosted {
            message: BoardEntry {
                seq: 3,
                swarm_id: SwarmId::from("sw-42"),
                from: "worker-b".to_owned(),
                delegated_by: None,
                mentions: vec!["worker-a".to_owned()],
                body: "@worker-a integration tests ready".to_owned(),
                ts_ms: 1_300,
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
    }));

    // Toggle Swarm view with Tab.
    assert_eq!(
        state.handle_key(key(KeyCode::Tab)),
        vec![TuiAction::OpenSwarm {
            swarm_id: Some(SwarmId::from("sw-42")),
        }]
    );
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);

    let swarm_screen = render_to_string(&state, 100, 26);
    assert!(swarm_screen.contains("Milestone 1 Build"));
    assert!(swarm_screen.contains("worker-a"));
    assert!(swarm_screen.contains("worktree:feat/tui"));
    assert!(swarm_screen.contains("@worker-a integration tests ready"));

    // Compose a board post directly from Swarm view via `m`.
    state.handle_key(key(KeyCode::Char('m')));
    assert!(state.swarm_overlay.composing_board);
    for ch in "@worker-b ship it".chars() {
        state.handle_key(key(KeyCode::Char(ch)));
    }
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::PostBoard {
            swarm_id: SwarmId::from("sw-42"),
            body: "@worker-b ship it".to_owned(),
        }]
    );
    assert!(!state.swarm_overlay.composing_board);

    // Coordinator is flattened out of the worker tree, so worker-a is index 0; Enter jumps directly to it.
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-worker-a"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(state.jumped_from_swarm);

    // Esc from idle worker transcript jumps back to Swarm view; `c` jumps straight to coordinator.
    assert_eq!(
        state.handle_key(key(KeyCode::Esc)),
        vec![TuiAction::OpenSwarm {
            swarm_id: Some(SwarmId::from("sw-42")),
        }]
    );
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);

    assert_eq!(
        state.handle_key(key(KeyCode::Char('c'))),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-coord"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(!state.jumped_from_swarm);
}

#[test]
fn sessions_overlay_switching_and_render() {
    let mut state = AppState::new(ConnectionTarget::Ssh("vm-box".to_owned()));
    state.ui_model.state_mut().active_session_id = Some(SessionId::from("sess-1"));
    state.apply_sessions_list(vec![
        SessionSummary {
            meta: sample_meta("sess-1", None, None),
            state: SessionState::Idle,
        },
        SessionSummary {
            meta: SessionMeta {
                session_id: SessionId::from("sess-2"),
                project_key: "other-repo".to_owned(),
                workspace_path: "/work/other-repo".to_owned(),
                title: Some("Refactor Daemon".to_owned()),
                model: ModelConfig::new("gemini-2.5-flash"),
                created_at_ms: 2_000,
                head_id: None,
                swarm_id: Some(SwarmId::from("sw-9")),
                agent_name: Some("worker-1".to_owned()),
                is_reflector: false,
                direnv_mode: None,
            },
            state: SessionState::Streaming,
        },
    ]);

    type_text(&mut state, "/sessions");
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::OpenSessions]
    );
    assert_eq!(state.active_view, ActiveView::SessionsOverlay);

    let screen = render_to_string(&state, 110, 20);
    assert!(screen.contains("AgentTree (/tree)"));
    assert!(screen.contains("sess-1"));
    assert!(screen.contains("Refactor Daemon"));
    assert!(screen.contains("[BOARD]"));
    assert!(screen.contains("working"));

    state.handle_key(key(KeyCode::Down));
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-2"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);
}

#[test]
fn zero_panics_on_tiny_and_degenerate_terminal_dimensions() {
    let mut state = AppState::with_connection_status(ConnectionStatus::reconnecting(
        ConnectionTarget::Ssh("tiny-vm".to_owned()),
        2,
        Some("timeout".to_owned()),
    ));
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-tiny", Some("e1"), Some("sw-42")),
        state: SessionState::RunningTool,
        entries: vec![
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: None,
                ts_ms: 1,
                kind: EntryKind::UserMessage {
                    text: "A very long prompt line that wraps across narrow terminals".to_owned(),
                    mode: PromptMode::Steer,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 2,
                kind: EntryKind::Cancelled {
                    reason: Some("user pressed esc".to_owned()),
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e3"),
                parent_id: Some(EntryId::from("e2")),
                ts_ms: 3,
                kind: EntryKind::SystemNotice {
                    kind: SystemNoticeKind::SwarmMention,
                    source: "board".to_owned(),
                    body: "@coordinator ping".to_owned(),
                    metadata: BTreeMap::new(),
                },
                idempotency_key: None,
            },
        ],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 3,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(sample_swarm_snapshot());
    state.apply_sessions_list(vec![SessionSummary {
        meta: sample_meta("sess-tiny", Some("e1"), Some("sw-42")),
        state: SessionState::RunningTool,
    }]);
    state.set_status_message("Transient notice");
    state.swarm_overlay.composing_board = true;

    let views = [
        ActiveView::Transcript,
        ActiveView::TreeOverlay,
        ActiveView::SwarmOverlay,
        ActiveView::SessionsOverlay,
    ];
    let sizes = [(0u16, 0u16), (1, 1), (4, 2), (10, 3), (20, 6), (40, 10)];

    for view in views {
        state.active_view = view;
        for (w, h) in sizes {
            let _ = render_to_string(&state, w, h);
        }
    }
}

#[tokio::test]
async fn runner_loop_dispatches_rpc_streams_events_and_resubscribes_on_reconnect() {
    let target = ConnectionTarget::Ssh("remote-box".to_owned());
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(target.clone()));

    let mut initial = AppState::new(target.clone());
    initial.ui_model.state_mut().active_session_id = Some(SessionId::from("sess-run"));
    initial.ui_model.state_mut().session_meta = Some(sample_meta("sess-run", None, None));

    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let backend = TestBackend::new(80, 20);
    let mut terminal = Terminal::new(backend).expect("test backend terminal");

    let loop_task =
        tokio::spawn(
            async move { run_tui_loop(&mut terminal, transport, initial, input_rx).await },
        );

    // 1. User types "hi" and presses Enter -> runner calls `session.prompt`.
    input_tx
        .send(Event::Key(key(KeyCode::Char('h'))))
        .expect("send h");
    input_tx
        .send(Event::Key(key(KeyCode::Char('i'))))
        .expect("send i");
    input_tx
        .send(Event::Key(key(KeyCode::Enter)))
        .expect("send enter");

    let prompt_call = handle
        .rpc_rx
        .recv()
        .await
        .expect("receive session.prompt call");
    assert_eq!(prompt_call.method, "session.prompt");
    assert_eq!(prompt_call.params["text"], "hi");
    assert_eq!(prompt_call.params["mode"], "normal");
    let _ = prompt_call.reply.send(Ok(json!({ "accepted": true })));

    // 2. Daemon streams sequenced events.
    handle
        .send_event(EventEnvelope {
            seq: 1,
            scope: EventScope::Session(SessionId::from("sess-run")),
            event: DaemonEvent::TurnTextDelta {
                session_id: SessionId::from("sess-run"),
                delta: "pong from daemon".to_owned(),
            },
        })
        .expect("send delta");

    // 3. Simulate SSH drop -> Reconnecting -> Connected; runner must auto-resubscribe Session
    //    with after_seq = 1, reload `session.open` because session is busy (#242), AND subscribe
    //    `EventScope::Global` (Bug #10 / ADR 0025).
    handle.set_status(ConnectionStatus::reconnecting(target.clone(), 1, None));
    handle.set_status(ConnectionStatus::connected(target));

    let sub_call = handle
        .rpc_rx
        .recv()
        .await
        .expect("receive session events.subscribe after reconnect");
    assert_eq!(sub_call.method, "events.subscribe");
    assert_eq!(sub_call.params["after_seq"], 1);
    let _ = sub_call.reply.send(Ok(json!({ "ok": true })));

    let open_call = handle
        .rpc_rx
        .recv()
        .await
        .expect("receive busy session.open reload after reconnect (#242)");
    assert_eq!(open_call.method, "session.open");
    assert_eq!(open_call.params["session_id"], "sess-run");
    let _ = open_call
        .reply
        .send(Ok(serde_json::to_value(SessionSnapshot {
            meta: sample_meta("sess-run", None, None),
            state: SessionState::Streaming,
            entries: vec![],
            tree_entries: vec![],
            running_tasks: vec![],
            last_seq: 1,
            prompt_templates: vec![],
        })
        .unwrap()));

    let global_sub_call = handle
        .rpc_rx
        .recv()
        .await
        .expect("receive EventScope::Global subscribe after reconnect");
    assert_eq!(global_sub_call.method, "events.subscribe");
    assert_eq!(
        global_sub_call.params["scope"],
        serde_json::to_value(EventScope::Global).unwrap()
    );
    let _ = global_sub_call.reply.send(Ok(json!({ "ok": true })));

    // 4. Quit via Ctrl+Q.
    input_tx.send(Event::Key(ctrl('q'))).expect("send ctrl+q");

    let final_state = loop_task
        .await
        .expect("join loop task")
        .expect("run_tui_loop ok");
    assert_eq!(final_state.active_session_last_seq(), 1);
    assert!(final_state.connection_status.is_connected());
    assert!(matches!(
        final_state.transcript().first(),
        Some(WebTranscriptItem::AssistantTurn(turn)) if turn.text == "pong from daemon"
    ));
}

#[test]
fn authoritative_snapshots_and_catchup_reset_seq_after_daemon_restart() {
    let mut state = AppState::new(ConnectionTarget::Ssh("dev-vm".to_owned()));
    let sid = SessionId::from("sess-restart");
    let scope = EventScope::Session(sid.clone());

    // Simulate pre-restart session reaching seq 100.
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-restart", None, Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 100,
        prompt_templates: vec![],
    });
    assert_eq!(state.last_seq(&scope), 100);

    // Daemon restarts and resets its in-memory event ring seq to 0, sending SnapshotCatchUp.
    let restart_snap = SessionSnapshot {
        meta: sample_meta("sess-restart", Some("e-reloaded"), Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![SessionEntry {
            id: EntryId::from("e-reloaded"),
            parent_id: None,
            ts_ms: 2_000,
            kind: EntryKind::UserMessage {
                text: "persisted before restart".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        }],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 0,
        prompt_templates: vec![],
    };
    assert!(state.apply_event(EventEnvelope {
        seq: 0,
        scope: scope.clone(),
        event: DaemonEvent::SnapshotCatchUp {
            scope: scope.clone(),
            latest_seq: 0,
            snapshot: serde_json::to_value(&restart_snap).expect("serialize restart snapshot"),
        },
    }));
    assert_eq!(state.last_seq(&scope), 0);

    // Subsequent live events 1..=20 after restart must all apply cleanly without being dropped.
    for seq in 1..=20u64 {
        assert!(
            state.apply_event(EventEnvelope {
                seq,
                scope: scope.clone(),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: format!("{seq},"),
                },
            }),
            "live event seq={seq} must apply after daemon restart catch-up"
        );
    }
    assert_eq!(state.last_seq(&scope), 20);

    // Direct authoritative apply_session_snapshot with a lower last_seq also resets cursor.
    let mut lower_snap = restart_snap;
    lower_snap.last_seq = 2;
    state.apply_session_snapshot(lower_snap);
    assert_eq!(state.last_seq(&scope), 2);
    assert!(state.apply_event(EventEnvelope {
        seq: 3,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid,
            delta: "post-snapshot".to_owned(),
        },
    }));
    assert_eq!(state.last_seq(&scope), 3);

    // Swarm snapshot also resets seq directly after daemon restart.
    let swarm_scope = EventScope::Swarm(SwarmId::from("sw-42"));
    let mut swarm_high = sample_swarm_snapshot();
    swarm_high.last_seq = 50;
    state.apply_swarm_snapshot(swarm_high);
    assert_eq!(state.last_seq(&swarm_scope), 50);

    let mut swarm_restarted = sample_swarm_snapshot();
    swarm_restarted.last_seq = 0;
    state.apply_swarm_snapshot(swarm_restarted);
    assert_eq!(state.last_seq(&swarm_scope), 0);
    assert!(state.apply_event(EventEnvelope {
        seq: 1,
        scope: swarm_scope.clone(),
        event: DaemonEvent::MemberStateChanged {
            swarm_id: SwarmId::from("sw-42"),
            member: "worker-b".to_owned(),
            state: MemberState::Working,
        },
    }));
    assert_eq!(state.last_seq(&swarm_scope), 1);
}

#[test]
fn cross_session_and_swarm_cursor_isolation_and_fail_closed_catchup() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let sid_a = SessionId::from("sess-a");
    let sid_b = SessionId::from("sess-b");
    let scope_a = EventScope::Session(sid_a.clone());
    let scope_b = EventScope::Session(sid_b.clone());

    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-a", Some("ea1"), Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![SessionEntry {
            id: EntryId::from("ea1"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "session A prompt".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        }],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 5,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(sample_swarm_snapshot());
    let sw_active = EventScope::Swarm(SwarmId::from("sw-42"));
    let sw_other = EventScope::Swarm(SwarmId::from("sw-99"));

    // Background events for inactive session B must NOT advance session B's cursor or mutate A.
    assert!(!state.apply_event(EventEnvelope {
        seq: 1,
        scope: scope_b.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid_b.clone(),
            delta: "background B delta".to_owned(),
        },
    }));
    assert!(!state.apply_event(EventEnvelope {
        seq: 2,
        scope: scope_b.clone(),
        event: DaemonEvent::SessionStateChanged {
            session_id: sid_b.clone(),
            state: SessionState::Streaming,
        },
    }));
    assert!(!state.apply_event(EventEnvelope {
        seq: 3,
        scope: scope_b.clone(),
        event: DaemonEvent::TaskExited {
            task: TaskInfo {
                id: TaskId::from("task-b"),
                session_id: sid_b.clone(),
                command: "sleep 10".to_owned(),
                cwd: "/tmp".to_owned(),
                state: TaskState::Running,
                started_at_ms: 1,
                finished_at_ms: None,
                log_path: None,
            },
        },
    }));
    assert_eq!(state.last_seq(&scope_b), 0);
    assert_eq!(state.active_session_id(), Some(&sid_a));
    assert_eq!(state.transcript().len(), 1);
    assert_eq!(state.running_task_count(), 0);

    // Background events for an inactive swarm must NOT advance that swarm's cursor.
    assert!(!state.apply_event(EventEnvelope {
        seq: 20,
        scope: sw_other.clone(),
        event: DaemonEvent::BoardPosted {
            message: BoardEntry {
                seq: 1,
                swarm_id: SwarmId::from("sw-99"),
                from: "worker-x".to_owned(),
                delegated_by: None,
                mentions: vec![],
                body: "other swarm post".to_owned(),
                ts_ms: 100,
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
    }));
    assert_eq!(state.last_seq(&sw_other), 0);
    assert_eq!(state.last_seq(&sw_active), 10);

    // Background SnapshotCatchUp for inactive session B must NOT hijack active session A or advance B's seq.
    let snap_b = SessionSnapshot {
        meta: sample_meta("sess-b", None, None),
        state: SessionState::Streaming,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 99,
        prompt_templates: vec![],
    };
    assert!(!state.apply_event(EventEnvelope {
        seq: 99,
        scope: scope_b.clone(),
        event: DaemonEvent::SnapshotCatchUp {
            scope: scope_b.clone(),
            latest_seq: 99,
            snapshot: serde_json::to_value(&snap_b).expect("serialize snap_b"),
        },
    }));
    assert_eq!(state.active_session_id(), Some(&sid_a));
    assert_eq!(state.last_seq(&scope_b), 0);
    assert_eq!(state.transcript().len(), 1);

    // Malformed SnapshotCatchUp for active session A must fail closed: surface status notice and NOT advance seq.
    assert!(!state.apply_event(EventEnvelope {
        seq: 88,
        scope: scope_a.clone(),
        event: DaemonEvent::SnapshotCatchUp {
            scope: scope_a.clone(),
            latest_seq: 88,
            snapshot: json!({ "corrupt": true }),
        },
    }));
    assert_eq!(state.last_seq(&scope_a), 5);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|msg| msg.contains("Malformed session catch-up snapshot"))
    );

    // Mismatched session ID inside SnapshotCatchUp must also fail closed without hijacking or advancing seq.
    state.clear_status_message();
    assert!(!state.apply_event(EventEnvelope {
        seq: 89,
        scope: scope_a.clone(),
        event: DaemonEvent::SnapshotCatchUp {
            scope: scope_a.clone(),
            latest_seq: 89,
            snapshot: serde_json::to_value(&snap_b).expect("serialize mismatched snap"),
        },
    }));
    assert_eq!(state.active_session_id(), Some(&sid_a));
    assert_eq!(state.last_seq(&scope_a), 5);
    assert!(state.status_message.is_some());

    // After switching to session B, its events 1..=2 replay cleanly because cursor stayed at 0.
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-b", None, None),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 0,
        prompt_templates: vec![],
    });
    assert!(state.apply_event(EventEnvelope {
        seq: 1,
        scope: scope_b.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid_b,
            delta: "now active B".to_owned(),
        },
    }));
    assert_eq!(state.last_seq(&scope_b), 1);
    assert!(matches!(
        state.transcript().first(),
        Some(WebTranscriptItem::AssistantTurn(turn)) if turn.text == "now active B"
    ));
}

#[tokio::test]
async fn switch_session_fails_closed_on_malformed_session_open_payload() {
    let target = ConnectionTarget::Local;
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(target.clone()));

    let mut state = AppState::new(target);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-a", Some("ea1"), None),
        state: SessionState::Idle,
        entries: vec![SessionEntry {
            id: EntryId::from("ea1"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "keep session A intact".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        }],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 4,
        prompt_templates: vec![],
    });

    let server = tokio::spawn(async move {
        let call = handle.rpc_rx.recv().await.expect("receive session.open");
        assert_eq!(call.method, "session.open");
        assert_eq!(call.params["session_id"], "sess-b");
        let _ = call.reply.send(Ok(json!({ "unexpected": "payload" })));
        handle
    });

    let should_quit = dispatch_action(
        &transport,
        &mut state,
        TuiAction::SwitchSession {
            session_id: SessionId::from("sess-b"),
        },
    )
    .await;
    let mut handle = server.await.expect("join server task");

    assert!(!should_quit);
    // Must stay on sess-a with transcript intact and visible error notice.
    assert_eq!(
        state.active_session_id().cloned(),
        Some(SessionId::from("sess-a"))
    );
    assert_eq!(state.transcript().len(), 1);
    assert!(matches!(
        &state.transcript()[0],
        WebTranscriptItem::UserMessage { text, .. } if text == "keep session A intact"
    ));
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|msg| msg.contains("malformed snapshot"))
    );
    // Must NOT have subscribed to sess-b after failing closed.
    assert!(handle.rpc_rx.try_recv().is_err());
}

#[test]
fn input_thread_guard_stops_and_joins_before_terminal_restore_on_panic_unwind() {
    struct MockTerminalGuard {
        order: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Drop for MockTerminalGuard {
        fn drop(&mut self) {
            self.order
                .lock()
                .expect("lock order")
                .push("terminal-restored");
        }
    }

    let order = Arc::new(Mutex::new(Vec::new()));
    let order_for_terminal = Arc::clone(&order);
    let order_for_thread = Arc::clone(&order);

    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        // Declared in the exact same order as `run_tui`: terminal guard first, input guard second.
        let _terminal_guard = MockTerminalGuard {
            order: order_for_terminal,
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let handle = std::thread::Builder::new()
            .name("test-input-guard".to_owned())
            .spawn(move || {
                while !worker_shutdown.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                order_for_thread
                    .lock()
                    .expect("lock order")
                    .push("input-thread-exited");
            })
            .expect("spawn test input thread");
        let _input_guard = InputThreadGuard::new(shutdown, handle);

        panic!("simulated TUI loop panic");
    }));

    assert!(unwind.is_err());
    assert_eq!(
        *order.lock().expect("lock order"),
        vec!["input-thread-exited", "terminal-restored"]
    );
}

#[test]
fn reconcile_unidentified_streaming_turn_after_tool_calls_without_duplication() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let sid = SessionId::from("sess-reconcile");
    let scope = EventScope::Session(sid.clone());
    let usage1 = TokenUsage {
        prompt_tokens: 50,
        cached_tokens: 10,
        thought_tokens: 20,
        output_tokens: 30,
        total_tokens: 100,
    };

    // Order 1: TurnStarted(None) -> deltas -> ToolStarted -> ToolCompleted -> SessionEntryAppended -> TurnCompleted.
    let order1_events = vec![
        EventEnvelope {
            seq: 1,
            scope: scope.clone(),
            event: DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: None,
            },
        },
        EventEnvelope {
            seq: 2,
            scope: scope.clone(),
            event: DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: "Thinking before tool".to_owned(),
            },
        },
        EventEnvelope {
            seq: 3,
            scope: scope.clone(),
            event: DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "Running tool one.".to_owned(),
            },
        },
        EventEnvelope {
            seq: 4,
            scope: scope.clone(),
            event: DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-r1".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "echo one" }),
                    thought_signature: None,
                },
            },
        },
        EventEnvelope {
            seq: 5,
            scope: scope.clone(),
            event: DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-r1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "one\n".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                },
            },
        },
        EventEnvelope {
            seq: 6,
            scope: scope.clone(),
            event: DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: SessionEntry {
                    id: EntryId::from("e-turn-1"),
                    parent_id: None,
                    ts_ms: 100,
                    kind: EntryKind::AssistantTurn {
                        parts: vec![
                            AssistantPart::Thought {
                                text: "Thinking before tool".to_owned(),
                                thought_signature: None,
                            },
                            AssistantPart::Text {
                                text: "Running tool one.".to_owned(),
                                thought_signature: None,
                            },
                        ],
                        usage: Some(usage1),
                        finish_reason: Some("TOOL_CALL".to_owned()),
                    },
                    idempotency_key: None,
                },
            },
        },
        EventEnvelope {
            seq: 7,
            scope: scope.clone(),
            event: DaemonEvent::TurnCompleted {
                session_id: sid.clone(),
                entry_id: EntryId::from("e-turn-1"),
                usage: Some(usage1),
            },
        },
    ];
    for ev in order1_events {
        assert!(state.apply_event(ev));
    }

    // Must have strictly 1 AssistantTurn + 1 BashBlock (no duplicate AssistantTurn!).
    assert_eq!(state.transcript().len(), 2);
    match &state.transcript()[0] {
        WebTranscriptItem::AssistantTurn(turn) => {
            assert_eq!(turn.id, Some(EntryId::from("e-turn-1")));
            assert!(!turn.streaming);
            assert_eq!(turn.text, "Running tool one.");
            assert_eq!(turn.usage, Some(usage1));
            assert_eq!(turn.finish_reason.as_deref(), Some("TOOL_CALL"));
        }
        other => panic!("expected reconciled AssistantTurn, got {other:?}"),
    }
    assert_eq!(state.token_usage().total_tokens, 100);

    // Order 2: TurnStarted(None) -> delta -> ToolStarted -> ToolCompleted -> TurnCompleted -> SessionEntryAppended.
    let usage2 = TokenUsage {
        prompt_tokens: 60,
        cached_tokens: 20,
        thought_tokens: 0,
        output_tokens: 40,
        total_tokens: 100,
    };
    let order2_events = vec![
        EventEnvelope {
            seq: 8,
            scope: scope.clone(),
            event: DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: None,
            },
        },
        EventEnvelope {
            seq: 9,
            scope: scope.clone(),
            event: DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: "Running tool two.".to_owned(),
            },
        },
        EventEnvelope {
            seq: 10,
            scope: scope.clone(),
            event: DaemonEvent::ToolStarted {
                session_id: sid.clone(),
                call: ToolCall {
                    id: "call-r2".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "echo two" }),
                    thought_signature: None,
                },
            },
        },
        EventEnvelope {
            seq: 11,
            scope: scope.clone(),
            event: DaemonEvent::ToolCompleted {
                session_id: sid.clone(),
                result: ToolResult {
                    call_id: "call-r2".to_owned(),
                    tool: CoreTool::Bash,
                    output: "two\n".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                },
            },
        },
        EventEnvelope {
            seq: 12,
            scope: scope.clone(),
            event: DaemonEvent::TurnCompleted {
                session_id: sid.clone(),
                entry_id: EntryId::from("e-turn-2"),
                usage: Some(usage2),
            },
        },
        EventEnvelope {
            seq: 13,
            scope,
            event: DaemonEvent::SessionEntryAppended {
                session_id: sid,
                entry: SessionEntry {
                    id: EntryId::from("e-turn-2"),
                    parent_id: Some(EntryId::from("e-turn-1")),
                    ts_ms: 200,
                    kind: EntryKind::AssistantTurn {
                        parts: vec![AssistantPart::Text {
                            text: "Running tool two.".to_owned(),
                            thought_signature: None,
                        }],
                        usage: Some(usage2),
                        finish_reason: Some("STOP".to_owned()),
                    },
                    idempotency_key: None,
                },
            },
        },
    ];
    for ev in order2_events {
        assert!(state.apply_event(ev));
    }

    assert_eq!(state.transcript().len(), 4);
    match &state.transcript()[2] {
        WebTranscriptItem::AssistantTurn(turn) => {
            assert_eq!(turn.id, Some(EntryId::from("e-turn-2")));
            assert!(!turn.streaming);
            assert_eq!(turn.text, "Running tool two.");
            assert_eq!(turn.usage, Some(usage2));
            assert_eq!(turn.finish_reason.as_deref(), Some("STOP"));
        }
        other => panic!("expected reconciled second AssistantTurn, got {other:?}"),
    }
    assert_eq!(state.token_usage().total_tokens, 200);
}

#[test]
fn branch_switched_with_unknown_head_id_preserves_transcript_without_merging_branches() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let sid = SessionId::from("sess-branch-unknown");
    let entries = vec![
        SessionEntry {
            id: EntryId::from("e0"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "Root".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e1a"),
            parent_id: Some(EntryId::from("e0")),
            ts_ms: 20,
            kind: EntryKind::UserMessage {
                text: "Branch A".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e1b"),
            parent_id: Some(EntryId::from("e0")),
            ts_ms: 30,
            kind: EntryKind::UserMessage {
                text: "Branch B".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
    ];

    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-branch-unknown", Some("e1b"), None),
        state: SessionState::Idle,
        entries: entries.clone(),
        tree_entries: entries,
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });
    assert_eq!(state.transcript().len(), 2);
    let before = state.transcript().to_vec();

    // BranchSwitched to an unknown head_id must record head_id without merging all branches into transcript.
    assert!(state.apply_event(EventEnvelope {
        seq: 2,
        scope: EventScope::Session(sid.clone()),
        event: DaemonEvent::BranchSwitched {
            session_id: sid.clone(),
            previous_head_id: Some(EntryId::from("e1b")),
            new_head_id: EntryId::from("e-unknown-head"),
        },
    }));
    assert_eq!(
        state.session_meta().and_then(|m| m.head_id.as_ref()),
        Some(&EntryId::from("e-unknown-head"))
    );
    assert_eq!(state.transcript(), before.as_slice());

    // Switching to a known head_id rebuilds transcript to that branch cleanly.
    assert!(state.apply_event(EventEnvelope {
        seq: 3,
        scope: EventScope::Session(sid.clone()),
        event: DaemonEvent::BranchSwitched {
            session_id: sid,
            previous_head_id: Some(EntryId::from("e-unknown-head")),
            new_head_id: EntryId::from("e1a"),
        },
    }));
    assert_eq!(state.transcript().len(), 2);
    assert!(matches!(
        &state.transcript()[1],
        WebTranscriptItem::UserMessage { text, .. } if text == "Branch A"
    ));
}

#[test]
fn tui_defaults_to_gemini_4_neon_high_and_renders_xhigh_thinking() {
    assert_eq!(DEFAULT_MODEL_LABEL, "gemini-4-neon");
    assert_eq!(parse_thinking_level("xhigh"), Some(ThinkingLevel::XHigh));
    assert_eq!(thinking_level_label(ThinkingLevel::XHigh), "xhigh");

    let mut state = AppState::new(ConnectionTarget::Local);
    assert_eq!(state.model_config().model, "gemini-4-neon");
    assert_eq!(state.model_config().thinking_level, ThinkingLevel::High);

    let default_render = render_to_string(&state, 100, 20);
    assert!(default_render.contains("gemini-4-neon"));
    assert!(default_render.contains("think:high"));

    state.ui_model.state_mut().model_config.thinking_level = ThinkingLevel::XHigh;
    let xhigh_render = render_to_string(&state, 100, 20);
    assert!(xhigh_render.contains("think:xhigh"));
}

#[test]
fn turn_error_finishes_streaming_sets_idle_and_renders_red_bold_transcript_and_status() {
    use ratatui::style::{Color, Modifier};

    let mut state = AppState::new(ConnectionTarget::Local);
    let sid = SessionId::from("sess-turn-error");
    let scope = EventScope::Session(sid.clone());

    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-turn-error", None, None),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });

    // Start streaming a turn with partial text.
    assert!(state.apply_event(EventEnvelope {
        seq: 2,
        scope: scope.clone(),
        event: DaemonEvent::TurnStarted {
            session_id: sid.clone(),
            turn_entry_id: None,
        },
    }));
    assert!(state.apply_event(EventEnvelope {
        seq: 3,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "partial reply".to_owned(),
        },
    }));
    assert_eq!(state.session_state(), SessionState::Streaming);

    // Ignore TurnError for a different session.
    assert!(!state.apply_event(EventEnvelope {
        seq: 4,
        scope: EventScope::Session(SessionId::from("sess-other")),
        event: DaemonEvent::TurnError {
            session_id: SessionId::from("sess-other"),
            message: "wrong session error".to_owned(),
        },
    }));
    assert_eq!(state.session_state(), SessionState::Streaming);

    // Apply TurnError for active session.
    let err_msg = "Gemini model client is not configured: set GEMINI_API_KEY";
    assert!(state.apply_event(EventEnvelope {
        seq: 5,
        scope: scope.clone(),
        event: DaemonEvent::TurnError {
            session_id: sid.clone(),
            message: err_msg.to_owned(),
        },
    }));

    assert_eq!(state.session_state(), SessionState::Idle);
    assert!(!state.is_busy());
    assert_eq!(
        state.status_message.as_deref(),
        Some("turn error: Gemini model client is not configured: set GEMINI_API_KEY")
    );

    // Active streaming turn must be finalized (`streaming: false`), followed by `WebTranscriptItem::TurnError`.
    assert_eq!(state.transcript().len(), 2);
    assert!(matches!(
        &state.transcript()[0],
        WebTranscriptItem::AssistantTurn(turn) if !turn.streaming && turn.text == "partial reply"
    ));
    assert!(matches!(
        &state.transcript()[1],
        WebTranscriptItem::TurnError { message } if message == err_msg
    ));

    // Verify rendered output contains exact error in transcript (red + bold) and status notice bar.
    let backend = TestBackend::new(120, 20);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| render(frame, &state))
        .expect("render frame");
    let buf = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..20 {
        for x in 0..120 {
            rendered.push_str(buf[(x, y)].symbol());
        }
        rendered.push('\n');
    }
    assert!(
        rendered.contains(&format!("error: {err_msg}")),
        "transcript must display 'error: {err_msg}':\n{rendered}"
    );
    assert!(
        rendered.contains(&format!("turn error: {err_msg}")),
        "status notice bar must display 'turn error: {err_msg}':\n{rendered}"
    );

    // Find the transcript row containing `error: ` and verify red + bold style.
    let err_row = (0..20)
        .find(|&y| {
            let line: String = (0..120).map(|x| buf[(x, y)].symbol()).collect();
            line.starts_with("error: ")
        })
        .expect("expected a transcript row starting with 'error: '");
    assert_eq!(buf[(0, err_row)].fg, Color::Red);
    assert!(buf[(0, err_row)].modifier.contains(Modifier::BOLD));

    // Duplicate seq must be ignored.
    assert!(!state.apply_event(EventEnvelope {
        seq: 5,
        scope: scope.clone(),
        event: DaemonEvent::TurnError {
            session_id: sid.clone(),
            message: err_msg.to_owned(),
        },
    }));
    assert_eq!(state.transcript().len(), 2);

    // Subsequent TurnCompleted for a later turn must NOT reconcile into the failed partial turn
    // (pending_unreconciled_turn_index was cleared by TurnError).
    assert!(state.apply_event(EventEnvelope {
        seq: 6,
        scope,
        event: DaemonEvent::TurnCompleted {
            session_id: sid,
            entry_id: EntryId::from("e-later"),
            usage: None,
        },
    }));
    assert!(matches!(
        &state.transcript()[0],
        WebTranscriptItem::AssistantTurn(turn) if turn.id.is_none() && turn.text == "partial reply"
    ));
}

#[test]
fn slash_server_side_tools_toggle_preserve_model_config_and_render_status_badges() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let mut meta = sample_meta("sess-tools", None, None);
    meta.model.thinking_level = ThinkingLevel::XHigh;
    meta.model.cached_content = Some("cachedContents/repo-1".to_owned());
    state.apply_session_snapshot(SessionSnapshot {
        meta,
        state: SessionState::Idle,
        entries: Vec::new(),
        tree_entries: Vec::new(),
        running_tasks: Vec::new(),
        last_seq: 0,
        prompt_templates: Vec::new(),
    });

    // Initially only [cache] badge appears (no search/url/code).
    let base_render = render_to_string(&state, 120, 20);
    assert!(base_render.contains("[cache]"));
    assert!(!base_render.contains("[search]"));
    assert!(!base_render.contains("[url]"));
    assert!(!base_render.contains("[code]"));

    // `/search` with no arg toggles google_search from false -> true while preserving thinking & cache.
    type_text(&mut state, "/search");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions.len(), 1);
    let updated = match &actions[0] {
        TuiAction::SetModel { model, .. } => model.clone(),
        other => panic!("expected SetModel, got {other:?}"),
    };
    assert!(updated.google_search);
    assert!(!updated.url_context);
    assert!(!updated.code_execution);
    assert_eq!(updated.thinking_level, ThinkingLevel::XHigh);
    assert_eq!(
        updated.cached_content.as_deref(),
        Some("cachedContents/repo-1")
    );
    state.ui_model.state_mut().model_config = updated;

    // `/url-context on` enables url_context while preserving google_search.
    type_text(&mut state, "/url-context on");
    let actions = state.handle_key(key(KeyCode::Enter));
    let updated = match &actions[0] {
        TuiAction::SetModel { model, .. } => model.clone(),
        other => panic!("expected SetModel, got {other:?}"),
    };
    assert!(updated.google_search);
    assert!(updated.url_context);
    assert!(!updated.code_execution);
    state.ui_model.state_mut().model_config = updated;

    // `/code-exec on` enables code_execution.
    type_text(&mut state, "/code-exec on");
    let actions = state.handle_key(key(KeyCode::Enter));
    let updated = match &actions[0] {
        TuiAction::SetModel { model, .. } => model.clone(),
        other => panic!("expected SetModel, got {other:?}"),
    };
    assert!(updated.google_search);
    assert!(updated.url_context);
    assert!(updated.code_execution);
    state.ui_model.state_mut().model_config = updated;

    // Status bar now renders all active badges cleanly.
    let all_badges_render = render_to_string(&state, 140, 20);
    assert!(all_badges_render.contains("[search]"));
    assert!(all_badges_render.contains("[url]"));
    assert!(all_badges_render.contains("[code]"));
    assert!(all_badges_render.contains("[cache]"));

    // `/search off` explicitly disables google_search; invalid arg fails closed with usage.
    type_text(&mut state, "/search off");
    let actions = state.handle_key(key(KeyCode::Enter));
    match &actions[0] {
        TuiAction::SetModel { model, .. } => {
            assert!(!model.google_search);
            assert!(model.url_context);
            assert!(model.code_execution);
        }
        other => panic!("expected SetModel, got {other:?}"),
    }

    type_text(&mut state, "/search maybe");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(
        state.status_message.as_deref(),
        Some("Usage: /search [on|off]")
    );

    type_text(&mut state, "/url-context bogus");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(
        state.status_message.as_deref(),
        Some("Usage: /url-context [on|off]")
    );

    type_text(&mut state, "/code-exec bogus");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(
        state.status_message.as_deref(),
        Some("Usage: /code-exec [on|off]")
    );
}

#[tokio::test]
async fn slash_models_and_bare_model_fetch_non_blocking_in_event_loop() {
    let mut initial_state = AppState::new(ConnectionTarget::Local);
    initial_state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-models", None, None),
        state: SessionState::Idle,
        entries: Vec::new(),
        tree_entries: Vec::new(),
        running_tasks: Vec::new(),
        last_seq: 0,
        prompt_templates: Vec::new(),
    });

    // Bare `/model` (no args) triggers ListModels cleanly too.
    let mut bare_state = initial_state.clone();
    type_text(&mut bare_state, "/model");
    assert_eq!(
        bare_state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::ListModels]
    );
    assert!(bare_state.models_loading);

    // Run real `run_tui_loop` with ChannelTransport and verify `/models` does NOT block UI input!
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let backend = TestBackend::new(120, 24);
    let mut terminal = Terminal::new(backend).expect("test terminal");

    let loop_task = tokio::spawn(async move {
        run_tui_loop(&mut terminal, transport, initial_state, input_rx)
            .await
            .expect("run_tui_loop")
    });

    // Send `/models` + Enter.
    for ch in "/models".chars() {
        input_tx.send(Event::Key(key(KeyCode::Char(ch)))).unwrap();
    }
    input_tx.send(Event::Key(key(KeyCode::Enter))).unwrap();

    // Receive `models.list` RPC call, but DO NOT reply yet!
    let pending_models_call = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("models.list rpc timeout")
        .expect("models.list rpc call");
    assert_eq!(pending_models_call.method, "models.list");

    // While `models.list` is still in-flight, submit `/search on` to prove the TUI event loop is
    // completely unblocked and immediately dispatches subsequent user commands!
    for ch in "/search on".chars() {
        input_tx.send(Event::Key(key(KeyCode::Char(ch)))).unwrap();
    }
    input_tx.send(Event::Key(key(KeyCode::Enter))).unwrap();

    let search_call = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("session.set_model rpc while models.list in flight must not block")
        .expect("session.set_model call");
    assert_eq!(search_call.method, "session.set_model");
    assert_eq!(search_call.params["model"]["google_search"], json!(true));

    // Complete `models.list` while `run_tui_loop` is parked on `search_call`, then yield on this
    // single-threaded test runtime so the spawned fetch delivers into `models_rx` deterministically.
    let _ = pending_models_call.reply.send(Ok(json!({
        "models": [
            {
                "name": "models/gemini-2.5-pro",
                "displayName": "Gemini 2.5 Pro",
                "inputTokenLimit": 2097152,
                "outputTokenLimit": 65536,
                "thinking": true
            },
            {
                "name": "models/gemini-2.5-flash",
                "displayName": "Gemini 2.5 Flash",
                "inputTokenLimit": 1048576,
                "outputTokenLimit": 65536,
                "thinking": true
            }
        ]
    })));
    tokio::task::yield_now().await;

    // Now complete `search_call` and yield so `run_tui_loop` drains `models_rx` before `/quit`.
    let _ = search_call.reply.send(Ok(json!({
        "session_id": "sess-models",
        "model": search_call.params["model"],
    })));
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    drop(input_tx);

    let final_state = tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .expect("loop task timeout")
        .expect("loop task join");

    assert!(!final_state.models_loading);
    assert_eq!(final_state.discovered_models.len(), 2);
    assert_eq!(
        final_state.discovered_models[0].short_id(),
        "gemini-2.5-pro"
    );
    assert_eq!(
        final_state.discovered_models[1].short_id(),
        "gemini-2.5-flash"
    );
    assert!(final_state.model_config().google_search);
    let status = final_state
        .status_message
        .as_deref()
        .expect("status message with discovered models");
    assert!(status.contains("gemini-2.5-pro"), "status={status}");
    assert!(status.contains("gemini-2.5-flash"), "status={status}");
}

#[test]
fn slash_thinking_max_parses_emits_set_model_and_renders_status_bar() {
    assert_eq!(parse_thinking_level("max"), Some(ThinkingLevel::Max));
    assert_eq!(parse_thinking_level("MAX"), Some(ThinkingLevel::Max));
    assert_eq!(thinking_level_label(ThinkingLevel::Max), "max");

    let mut state = AppState::new(ConnectionTarget::Local);
    let mut meta = sample_meta("sess-thinking-max", None, None);
    meta.model = ModelConfig::new("gpt-6.3-astra");
    meta.model.persistent_mode = true;
    state.apply_session_snapshot(SessionSnapshot {
        meta,
        state: SessionState::Idle,
        entries: Vec::new(),
        tree_entries: Vec::new(),
        running_tasks: Vec::new(),
        last_seq: 0,
        prompt_templates: Vec::new(),
    });

    type_text(&mut state, "/thinking max");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions.len(), 1);
    let updated = match &actions[0] {
        TuiAction::SetModel { session_id, model } => {
            assert_eq!(
                session_id.as_ref().map(SessionId::as_str),
                Some("sess-thinking-max")
            );
            model.clone()
        }
        other => panic!("expected SetModel, got {other:?}"),
    };
    assert_eq!(updated.model, "gpt-6.3-astra");
    assert_eq!(updated.thinking_level, ThinkingLevel::Max);
    assert!(updated.persistent_mode);
    state.ui_model.state_mut().model_config = updated;

    let rendered = render_to_string(&state, 140, 20);
    assert!(rendered.contains("gpt-6.3-astra"), "rendered=\n{rendered}");
    assert!(rendered.contains("think:max"), "rendered=\n{rendered}");
    assert!(rendered.contains("[persistent]"), "rendered=\n{rendered}");

    // Invalid thinking level fails closed and usage mentions `max`.
    type_text(&mut state, "/thinking invalid");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(
        state.status_message.as_deref(),
        Some("Usage: /thinking <off|minimal|low|medium|high|xhigh|max>")
    );
}

#[test]
fn slash_persistent_toggles_preserves_model_fields_and_renders_badge() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let mut meta = sample_meta("sess-persistent", None, None);
    meta.model = ModelConfig::new("gpt-6.3-astra");
    meta.model.thinking_level = ThinkingLevel::Max;
    meta.model.google_search = true;
    meta.model.url_context = true;
    meta.model.code_execution = true;
    meta.model.cached_content = Some("cachedContents/repo-2".to_owned());
    meta.model.persistent_mode = false;
    state.apply_session_snapshot(SessionSnapshot {
        meta,
        state: SessionState::Idle,
        entries: Vec::new(),
        tree_entries: Vec::new(),
        running_tasks: Vec::new(),
        last_seq: 0,
        prompt_templates: Vec::new(),
    });

    // Initially no [persistent] badge appears.
    let base_render = render_to_string(&state, 140, 20);
    assert!(base_render.contains("[search]"));
    assert!(base_render.contains("[url]"));
    assert!(base_render.contains("[code]"));
    assert!(base_render.contains("[cache]"));
    assert!(!base_render.contains("[persistent]"));

    // `/persistent` with no arg toggles false -> true while preserving all other model fields.
    type_text(&mut state, "/persistent");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions.len(), 1);
    let updated = match &actions[0] {
        TuiAction::SetModel { model, .. } => model.clone(),
        other => panic!("expected SetModel, got {other:?}"),
    };
    assert!(updated.persistent_mode);
    assert_eq!(updated.model, "gpt-6.3-astra");
    assert_eq!(updated.thinking_level, ThinkingLevel::Max);
    assert!(updated.google_search);
    assert!(updated.url_context);
    assert!(updated.code_execution);
    assert_eq!(
        updated.cached_content.as_deref(),
        Some("cachedContents/repo-2")
    );
    assert_eq!(state.status_message.as_deref(), Some("Persistent mode: on"));
    state.ui_model.state_mut().model_config = updated.clone();

    // Status bar renders `[persistent]` alongside existing tool badges.
    let active_render = render_to_string(&state, 160, 20);
    assert!(active_render.contains("[search]"));
    assert!(active_render.contains("[url]"));
    assert!(active_render.contains("[code]"));
    assert!(active_render.contains("[cache]"));
    assert!(active_render.contains("[persistent]"));

    // ModelChange transcript divider also renders `[persistent]`.
    state.apply_event(EventEnvelope {
        seq: 1,
        scope: EventScope::Session(SessionId::from("sess-persistent")),
        event: DaemonEvent::SessionEntryAppended {
            session_id: SessionId::from("sess-persistent"),
            entry: SessionEntry {
                id: EntryId::from("e-model-persist"),
                parent_id: None,
                ts_ms: 1_700_000_000_000,
                kind: EntryKind::ModelChange { model: updated },
                idempotency_key: None,
            },
        },
    });
    let with_divider = render_to_string(&state, 160, 20);
    assert!(
        with_divider.contains("── model: gpt-6.3-astra (max)")
            && with_divider.contains("[persistent]"),
        "rendered=\n{with_divider}"
    );

    // `/persistent off` disables persistent_mode while preserving all other fields.
    type_text(&mut state, "/persistent off");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions.len(), 1);
    let disabled = match &actions[0] {
        TuiAction::SetModel { model, .. } => model.clone(),
        other => panic!("expected SetModel, got {other:?}"),
    };
    assert!(!disabled.persistent_mode);
    assert_eq!(disabled.model, "gpt-6.3-astra");
    assert_eq!(disabled.thinking_level, ThinkingLevel::Max);
    assert!(disabled.google_search);
    assert_eq!(
        disabled.cached_content.as_deref(),
        Some("cachedContents/repo-2")
    );
    assert_eq!(
        state.status_message.as_deref(),
        Some("Persistent mode: off")
    );
    state.ui_model.state_mut().model_config = disabled;

    // `/persistent on` explicitly re-enables persistent_mode.
    type_text(&mut state, "/persistent on");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TuiAction::SetModel { model, .. } => assert!(model.persistent_mode),
        other => panic!("expected SetModel, got {other:?}"),
    }

    // Invalid argument fails closed with usage.
    type_text(&mut state, "/persistent maybe");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(
        state.status_message.as_deref(),
        Some("Usage: /persistent [on|off]")
    );
}

fn sample_member(
    name: &str,
    session_id: &str,
    state: MemberState,
    parent: Option<&str>,
    spawned_by: Option<&str>,
    depth: u32,
) -> SwarmMember {
    SwarmMember {
        name: name.to_owned(),
        session_id: SessionId::from(session_id),
        state,
        model: ModelConfig::new("gemini-4-neon"),
        workspace_mode: WorkspaceMode::Worktree,
        workspace_path: format!("/workspace/demo/.wt/{name}"),
        branch: Some(format!("feat/{name}")),
        spawned_by: spawned_by.map(ToOwned::to_owned),
        parent: parent.map(ToOwned::to_owned),
        depth,
        last_board_seq: 0,
        host_peer: None,
        ephemeral: false,
        dispatch_epoch: 0,
        fault_counters: Default::default(),
        disposition: None,
    }
}

fn sample_project_record(slug: &str, max_total: Option<u64>, spent_total: u64) -> ProjectRecord {
    ProjectRecord {
        slug: ProjectSlug::from(slug),
        title: format!("Demo Project {slug}"),
        repo_path: format!("/workspace/{slug}"),
        kind: epsilon_proto::ProjectKind::Repo,
        area_uuid: None,
        canonical_git_remote: None,
        default_model: Some(ModelConfig::new("gemini-4-neon")),
        token_budget: max_total.map(|max| TokenBudget {
            max_total_tokens: Some(max),
            max_prompt_tokens: None,
            max_output_tokens: None,
            spent_prompt_tokens: spent_total / 2,
            spent_output_tokens: spent_total - (spent_total / 2),
            spent_total_tokens: spent_total,
        }),
        mcp_config_path: None,
        inherit_global_mcp: None,
        skills_paths: vec![],
        reflection_policy: epsilon_proto::ReflectionPolicy::default(),
        direnv_mode: None,
        cos: None,
        created_at_ms: 1_000,
        updated_at_ms: 2_000,
    }
}

#[test]
fn swarm_hierarchical_tree_ordering_collapse_expand_and_visible_row_jump() {
    let swarm_id = SwarmId::from("sw-tree");
    let mut members = BTreeMap::new();
    members.insert(
        "coordinator".to_owned(),
        sample_member(
            "coordinator",
            "sess-coord",
            MemberState::Waiting,
            None,
            None,
            0,
        ),
    );
    members.insert(
        "worker-z".to_owned(),
        sample_member(
            "worker-z",
            "sess-worker-z",
            MemberState::Working,
            Some("coordinator"),
            Some("coordinator"),
            1,
        ),
    );
    members.insert(
        "lead-a".to_owned(),
        sample_member(
            "lead-a",
            "sess-lead-a",
            MemberState::Working,
            Some("coordinator"),
            None,
            1,
        ),
    );
    members.insert(
        "sub-1".to_owned(),
        sample_member(
            "sub-1",
            "sess-sub-1",
            MemberState::Waiting,
            Some("lead-a"),
            Some("lead-a"),
            2,
        ),
    );
    // `parent: None` falls back to `spawned_by: Some("lead-a")`.
    members.insert(
        "sub-2".to_owned(),
        sample_member(
            "sub-2",
            "sess-sub-2",
            MemberState::Working,
            None,
            Some("lead-a"),
            2,
        ),
    );
    members.insert(
        "leaf-x".to_owned(),
        sample_member(
            "leaf-x",
            "sess-leaf-x",
            MemberState::Stopped,
            Some("sub-2"),
            Some("sub-2"),
            3,
        ),
    );

    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-coord", None, Some("sw-tree")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(SwarmSnapshot {
        roster: SwarmRoster {
            swarm_id: swarm_id.clone(),
            title: "Tree Swarm".to_owned(),
            base_repo_path: "/workspace/demo".to_owned(),
            project: Some(ProjectSlug::from("demo-proj")),
            members,
            stall_timeout_ms: None,
            created_at_ms: 1_000,
            archived: false,
            archived_at_ms: None,
        },
        board: vec![],
        last_seq: 1,
    });

    // Canonical flattened epsilon-ui-model tree order (`coordinator` omitted; children promoted to depth 0):
    // lead-a (Working) -> sub-2 (Working) -> leaf-x (Stopped) -> sub-1 (Waiting) -> worker-z (Working).
    let rows = state.swarm_tree_rows();
    let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["lead-a", "sub-2", "leaf-x", "sub-1", "worker-z"]
    );
    assert_eq!(rows[0].depth, 0);
    assert_eq!(rows[0].prefix, "");
    assert!(rows[0].has_children);
    assert_eq!(rows[0].descendant_count, 3);
    assert_eq!(rows[1].prefix, "├─ ");
    assert_eq!(rows[2].prefix, "│  └─ ");
    assert_eq!(rows[3].prefix, "└─ ");
    assert_eq!(rows[4].depth, 0);
    assert_eq!(rows[4].prefix, "");

    // Open Swarm overlay: inactive workers (`leaf-x` Stopped + `sub-1` Waiting) are folded by default.
    state.handle_key(key(KeyCode::Tab));
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);
    let folded_retired_screen = render_to_string(&state, 110, 26);
    assert!(folded_retired_screen.contains("Working: 3"));
    assert!(folded_retired_screen.contains("Waiting: 2"));
    assert!(folded_retired_screen.contains("Retired: 1"));
    assert!(folded_retired_screen.contains("[r: show +2 retired]"));
    assert!(!folded_retired_screen.contains("leaf-x"));

    // Press `r` to reveal inactive/retired workers and verify full flattened tree connectors.
    assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
    let expanded_screen = render_to_string(&state, 110, 26);
    assert!(expanded_screen.contains("[r: hide retired]"));
    assert!(!expanded_screen.contains("coordinator"));
    assert!(expanded_screen.contains("▾ lead-a"));
    assert!(expanded_screen.contains("├─ ▾ sub-2"));
    assert!(expanded_screen.contains("│  └─ leaf-x"));
    assert!(expanded_screen.contains("└─ sub-1"));
    assert!(expanded_screen.contains("worker-z"));

    // `lead-a` is at index 0; collapse it via Space.
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    assert!(state.collapsed_tree_nodes().contains("lead-a"));

    let collapsed_rows = state.swarm_tree_rows();
    let collapsed_names: Vec<&str> = collapsed_rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(collapsed_names, vec!["lead-a", "worker-z"]);
    assert!(collapsed_rows[0].collapsed);
    assert_eq!(collapsed_rows[0].descendant_count, 3);

    let collapsed_screen = render_to_string(&state, 110, 26);
    assert!(collapsed_screen.contains("▸ lead-a (+3)"));
    assert!(!collapsed_screen.contains("sub-1"));
    assert!(!collapsed_screen.contains("sub-2"));
    assert!(!collapsed_screen.contains("leaf-x"));
    assert!(collapsed_screen.contains("worker-z"));

    // Move Down once from collapsed `lead-a` -> lands on visible `worker-z`, not hidden `sub-1`.
    state.handle_key(key(KeyCode::Down));
    // Pressing Space on a leaf node (`worker-z`) is a clean no-op.
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    assert!(!state.collapsed_tree_nodes().contains("worker-z"));

    // Enter jumps directly to `worker-z`, and Esc returns to Swarm overlay cleanly.
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-worker-z"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(state.jumped_from_swarm);

    assert_eq!(
        state.handle_key(key(KeyCode::Esc)),
        vec![TuiAction::OpenSwarm {
            swarm_id: Some(swarm_id),
        }]
    );
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);

    // Move Up back to `lead-a` and expand via Right arrow (and Space re-collapses/expands).
    state.handle_key(key(KeyCode::Up));
    state.handle_key(key(KeyCode::Right));
    assert!(!state.collapsed_tree_nodes().contains("lead-a"));
    assert_eq!(state.swarm_tree_rows().len(), 5);

    // Left arrow collapses `lead-a` again, Space expands it back.
    state.handle_key(key(KeyCode::Left));
    assert!(state.collapsed_tree_nodes().contains("lead-a"));
    assert_eq!(state.swarm_tree_rows().len(), 2);
    state.handle_key(key(KeyCode::Char(' ')));
    assert!(!state.collapsed_tree_nodes().contains("lead-a"));
    assert_eq!(state.swarm_tree_rows().len(), 5);
}

#[test]
fn swarm_tree_cycle_safety_handles_self_and_mutual_parent_cycles() {
    let mut members = BTreeMap::new();
    members.insert(
        "coordinator".to_owned(),
        sample_member(
            "coordinator",
            "sess-coord",
            MemberState::Waiting,
            None,
            None,
            0,
        ),
    );
    members.insert(
        "self-loop".to_owned(),
        sample_member(
            "self-loop",
            "sess-self",
            MemberState::Working,
            Some("self-loop"),
            None,
            1,
        ),
    );
    members.insert(
        "cycle-a".to_owned(),
        sample_member(
            "cycle-a",
            "sess-ca",
            MemberState::Working,
            Some("cycle-b"),
            None,
            1,
        ),
    );
    members.insert(
        "cycle-b".to_owned(),
        sample_member(
            "cycle-b",
            "sess-cb",
            MemberState::Working,
            Some("cycle-a"),
            None,
            1,
        ),
    );
    members.insert(
        "orphan".to_owned(),
        sample_member(
            "orphan",
            "sess-orphan",
            MemberState::Stopped,
            Some("does-not-exist"),
            None,
            1,
        ),
    );

    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_swarm_snapshot(SwarmSnapshot {
        roster: SwarmRoster {
            swarm_id: SwarmId::from("sw-cycle"),
            title: "Cycle Safety".to_owned(),
            base_repo_path: "/workspace/demo".to_owned(),
            project: None,
            members,
            stall_timeout_ms: None,
            created_at_ms: 1_000,
            archived: false,
            archived_at_ms: None,
        },
        board: vec![],
        last_seq: 1,
    });

    let rows = state.swarm_tree_rows();
    // Every non-coordinator member visited exactly once despite self-cycle, 2-cycle, and missing parent.
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].depth, 0);
    let mut unique: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
    unique.sort();
    unique.dedup();
    assert_eq!(unique, vec!["cycle-a", "cycle-b", "orphan", "self-loop"]);

    // Rendering in Swarm view does not panic or loop infinitely; press `r` to also show retired `orphan`.
    state.active_view = ActiveView::SwarmOverlay;
    let active_screen = render_to_string(&state, 100, 24);
    assert!(active_screen.contains("cycle-a"));
    assert!(active_screen.contains("cycle-b"));
    assert!(active_screen.contains("self-loop"));
    assert!(!active_screen.contains("orphan"));
    state.handle_key(key(KeyCode::Char('r')));
    let screen = render_to_string(&state, 100, 24);
    assert!(screen.contains("orphan"));
}

#[test]
fn project_status_bar_budget_badge_and_narrow_terminal_zero_panic_render() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-proj", None, Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(sample_swarm_snapshot());

    // Without active project, status bar stays clean.
    let solo_bar = render_to_string(&state, 120, 12);
    assert!(!solo_bar.contains("[proj:"));
    assert!(!solo_bar.contains("[budget:"));

    // Active project with max_total_tokens shows `[proj:<slug>]` and `[budget: spent/max]`.
    state.set_active_project(Some(sample_project_record(
        "demo-proj",
        Some(50_000),
        12_500,
    )));
    let budgeted_screen = render_to_string(&state, 130, 12);
    assert!(budgeted_screen.contains("[proj:demo-proj]"));
    assert!(budgeted_screen.contains("[budget: 12500/50000]"));

    // Active project without max_total_tokens shows `[proj:<slug>]` only.
    state.set_active_project(Some(sample_project_record("demo-proj", None, 0)));
    let unbudgeted_screen = render_to_string(&state, 130, 12);
    assert!(unbudgeted_screen.contains("[proj:demo-proj]"));
    assert!(!unbudgeted_screen.contains("[budget:"));

    // Restore budgeted project and verify narrow terminals (24x8, 40x12, 0x0) render panic-free
    // across Transcript and SwarmOverlay (expanded & collapsed tree).
    state.set_active_project(Some(sample_project_record(
        "demo-proj",
        Some(50_000),
        12_500,
    )));
    for &(w, h) in &[(0, 0), (24, 8), (40, 12), (80, 20)] {
        state.active_view = ActiveView::Transcript;
        let _ = render_to_string(&state, w, h);

        state.active_view = ActiveView::SwarmOverlay;
        if let Some(key) = state.ui_model.state().active_swarm_key() {
            state
                .ui_model
                .state_mut()
                .collapsed_swarm_nodes
                .remove(&key);
        }
        let _ = render_to_string(&state, w, h);

        if let Some(key) = state.ui_model.state().active_swarm_key() {
            state
                .ui_model
                .state_mut()
                .collapsed_swarm_nodes
                .entry(key)
                .or_default()
                .insert("coordinator".to_owned());
        }
        let _ = render_to_string(&state, w, h);
    }

    // Invalid project slug fails closed before dispatching any RPC action.
    state.active_view = ActiveView::Transcript;
    type_text(&mut state, "/project ../escape");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("invalid project slug"))
    );
}

#[tokio::test]
async fn slash_projects_project_get_and_user_agent_non_blocking_in_event_loop() {
    let mut initial_state = AppState::new(ConnectionTarget::Local);
    initial_state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-main", None, None),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });

    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let (input_tx, input_rx) = mpsc::unbounded_channel::<Event>();
    let mut terminal = Terminal::new(TestBackend::new(130, 24)).expect("test backend");

    let loop_task = tokio::spawn(async move {
        run_tui_loop(&mut terminal, transport, initial_state, input_rx).await
    });

    let send_line = |tx: &mpsc::UnboundedSender<Event>, line: &str| {
        for ch in line.chars() {
            tx.send(Event::Key(key(KeyCode::Char(ch)))).unwrap();
        }
        tx.send(Event::Key(key(KeyCode::Enter))).unwrap();
    };

    // 1. Submit `/projects` -> spawns detached `project.list`. Do NOT reply yet!
    send_line(&input_tx, "/projects");
    let pending_list = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("project.list timeout")
        .expect("project.list call");
    assert_eq!(pending_list.method, "project.list");

    // 2. While `project.list` is still in-flight, submit `/project demo-proj` -> proves non-blocking!
    send_line(&input_tx, "/project demo-proj");
    let pending_get = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("project.get while project.list in flight must not block")
        .expect("project.get call");
    assert_eq!(pending_get.method, "project.get");
    assert_eq!(pending_get.params["slug"], "demo-proj");

    let proj_a = sample_project_record("alpha-proj", None, 0);
    let proj_demo = sample_project_record("demo-proj", Some(100_000), 4_200);
    let _ = pending_list.reply.send(Ok(json!({
        "projects": [proj_a, proj_demo.clone()]
    })));
    let _ = pending_get.reply.send(Ok(json!({
        "project": proj_demo
    })));
    tokio::task::yield_now().await;

    // 3. Submit `/cos status` -> spawns detached `user_agent.status` (replacing retired `/user-agent`).
    send_line(&input_tx, "/cos status");
    let pending_ua = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("user_agent.status timeout")
        .expect("user_agent.status call");
    assert_eq!(pending_ua.method, "user_agent.status");

    // 4. While `user_agent.status` is in-flight, submit `/search on` -> proves non-blocking!
    send_line(&input_tx, "/search on");
    let search_call = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("session.set_model while user_agent.status in flight must not block")
        .expect("session.set_model call");
    assert_eq!(search_call.method, "session.set_model");

    let ua_record = UserAgentRecord {
        session_id: SessionId::from("sess-ua-1"),
        placement: UserAgentPlacement::Pinned {
            server_id: "home-node-1".to_owned(),
        },
        epoch: 4,
        home_dir: "/workspace/user-agent".to_owned(),
        model: ModelConfig::new("gemini-4-neon"),
        created_at_ms: 1_000,
        updated_at_ms: 2_000,
    };
    let _ = pending_ua.reply.send(Ok(json!({
        "initialized": true,
        "user_agent": ua_record,
    })));
    tokio::task::yield_now().await;
    let _ = search_call.reply.send(Ok(json!({
        "session_id": "sess-main",
        "model": search_call.params["model"].clone(),
    })));
    tokio::task::yield_now().await;

    // 5. Submit `/cos open` -> forwards cleanly to `/` Root node (`sess-ua-1`).
    send_line(&input_tx, "/cos open");

    let open_call = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("session.open for user agent timeout")
        .expect("session.open call");
    assert_eq!(open_call.method, "session.open");
    assert_eq!(open_call.params["session_id"], "sess-ua-1");
    let ua_snap = SessionSnapshot {
        meta: sample_meta("sess-ua-1", None, None),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 7,
        prompt_templates: vec![],
    };
    let _ = open_call
        .reply
        .send(Ok(serde_json::to_value(&ua_snap).unwrap()));

    let sub_call = tokio::time::timeout(Duration::from_secs(2), handle.rpc_rx.recv())
        .await
        .expect("events.subscribe for user agent timeout")
        .expect("events.subscribe call");
    assert_eq!(sub_call.method, "events.subscribe");
    let _ = sub_call.reply.send(Ok(json!({})));
    tokio::task::yield_now().await;

    // Quit cleanly via Ctrl+Q (preserving status_message) and verify final state + rendered output.
    input_tx.send(Event::Key(ctrl('q'))).unwrap();
    let final_state = loop_task
        .await
        .expect("loop task join")
        .expect("run_tui_loop ok");

    assert!(!final_state.projects_loading);
    assert_eq!(final_state.projects().len(), 2);
    let active_proj = final_state
        .active_project
        .as_ref()
        .expect("active_project populated");
    assert_eq!(active_proj.slug.as_str(), "demo-proj");
    assert_eq!(
        active_proj
            .token_budget
            .as_ref()
            .and_then(|b| b.max_total_tokens),
        Some(100_000)
    );
    assert!(!final_state.user_agent_loading);
    assert_eq!(
        final_state.active_session_id().cloned(),
        Some(SessionId::from("sess-ua-1"))
    );
    let status = final_state
        .status_message
        .as_deref()
        .expect("user agent status line");
    assert!(status.contains("Pinned(home-node-1)"), "got: {status}");
    assert!(status.contains("epoch=4"), "got: {status}");
    assert!(status.contains("session_id=sess-ua-1"), "got: {status}");
    assert!(status.contains("model=gemini-4-neon"), "got: {status}");

    let rendered = render_to_string(&final_state, 130, 20);
    assert!(rendered.contains("[proj:demo-proj]"));
    assert!(rendered.contains("[budget: 4200/100000]"));

    // Verify direct status notice formatting for `/user-agent` (non-open) & uninitialized state.
    let mut ua_state = AppState::new(ConnectionTarget::Local);
    assert_eq!(
        ua_state.apply_user_agent_status(Some(ua_record), false),
        None
    );
    let ua_screen = render_to_string(&ua_state, 130, 14);
    assert!(ua_screen.contains("Pinned(home-node-1)"));
    assert!(ua_screen.contains("epoch=4"));
    assert!(ua_screen.contains("session_id=sess-ua-1"));
    assert!(ua_screen.contains("model=gemini-4-neon"));

    assert_eq!(ua_state.apply_user_agent_status(None, true), None);
    assert!(
        ua_state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("not initialized"))
    );
}

#[test]
fn mesh_node_pills_status_bar_counts_and_cross_node_budget_render() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.active_project = Some(sample_project_record("epsilon", Some(10_000), 1_200));

    let gateway = MeshGatewaySnapshot {
        local_peer_id: PeerId::from("peer-laptop"),
        nodes: vec![
            GatewayNodeSnapshot {
                peer_id: PeerId::from("peer-laptop"),
                label: "laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                is_local: true,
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
            },
            GatewayNodeSnapshot {
                peer_id: PeerId::from("peer-dev"),
                label: "dev-server".to_owned(),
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
            },
        ],
        budgets: vec![CrossNodeBudgetSummary {
            project: ProjectSlug::from("epsilon"),
            local_spent_total: 1_200,
            local_cap_total: Some(10_000),
            aggregate_spent_total: 4_500,
            per_node: vec![
                ProjectSpendReport {
                    peer_id: PeerId::from("peer-laptop"),
                    peer_label: "laptop".to_owned(),
                    project: ProjectSlug::from("epsilon"),
                    spent_prompt_tokens: 700,
                    spent_output_tokens: 500,
                    spent_total_tokens: 1_200,
                    local_cap_total_tokens: Some(10_000),
                    reported_at_ms: 1_000,
                },
                ProjectSpendReport {
                    peer_id: PeerId::from("peer-dev"),
                    peer_label: "dev-server".to_owned(),
                    project: ProjectSlug::from("epsilon"),
                    spent_prompt_tokens: 2_000,
                    spent_output_tokens: 1_300,
                    spent_total_tokens: 3_300,
                    local_cap_total_tokens: None,
                    reported_at_ms: 1_000,
                },
            ],
        }],
        pending_approvals_count: 2,
        relay: None,
    };
    state.apply_gateway_snapshot(gateway);

    let mut members = BTreeMap::new();
    members.insert(
        "coordinator".to_owned(),
        sample_member(
            "coordinator",
            "sess-coord",
            MemberState::Working,
            None,
            None,
            0,
        ),
    );
    let mut remote_worker = sample_member(
        "gpu-worker",
        "sess-remote-gpu",
        MemberState::Working,
        Some("coordinator"),
        Some("coordinator"),
        1,
    );
    remote_worker.host_peer = Some(PeerId::from("peer-dev"));
    members.insert("gpu-worker".to_owned(), remote_worker);

    state.set_swarm_roster(SwarmRoster {
        swarm_id: SwarmId::from("sw-mesh"),
        title: "Mesh Swarm".to_owned(),
        base_repo_path: "/repo".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        members,
        stall_timeout_ms: None,
        created_at_ms: 1_000,
        archived: false,
        archived_at_ms: None,
    });

    // Status bar shows cross-node budget, mesh node count, and pending inbox count.
    let main_screen = render_to_string(&state, 160, 14);
    assert!(
        main_screen.contains("[budget: 1200/10000 mesh:4500]"),
        "expected cross-node budget in status bar:
{main_screen}"
    );
    assert!(
        main_screen.contains("mesh:2 nodes"),
        "expected mesh node count in status bar:
{main_screen}"
    );
    assert!(
        main_screen.contains("inbox:2 pending"),
        "expected pending inbox badge in status bar:
{main_screen}"
    );

    // Swarm overlay renders `[node:dev-server]` next to the remote proxy worker only.
    state.active_view = ActiveView::SwarmOverlay;
    let swarm_screen = render_to_string(&state, 140, 22);
    assert!(
        swarm_screen.contains("gpu-worker [node:dev-server]"),
        "expected remote proxy node pill in swarm roster:
{swarm_screen}"
    );
    assert!(
        !swarm_screen.contains("coordinator [node:"),
        "local coordinator must not render remote node pill:
{swarm_screen}"
    );

    // Zero panics on tiny terminal with mesh state populated.
    let _ = render_to_string(&state, 20, 6);
}

#[tokio::test]
async fn tui_slash_inbox_approve_deny_and_promote_dispatch_exact_rpcs() {
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-solo-9", None, None),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 0,
        prompt_templates: vec![],
    });

    let req = RemoteDispatchRequest {
        dispatch_id: "disp-1".to_owned(),
        requester_peer: PeerId::from("peer-dev"),
        target_peer: PeerId::from("peer-laptop"),
        swarm_id: SwarmId::from("sw-1"),
        project: ProjectSlug::from("epsilon"),
        op: RemoteDispatchOp::SpawnMember {
            swarm_id: SwarmId::from("sw-1"),
            project: ProjectSlug::from("epsilon"),
            member_name: "w1".to_owned(),
            brief: "Run tests".to_owned(),
            model: None,
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        },
        issued_at_ms: 100,
        expires_at_ms: 300_100,
        payload_sha256_hex: "aa".repeat(32),
        signature_hex: "bb".repeat(64),
    };
    let pending_approval = ApprovalRecord {
        approval_id: "appr-1".to_owned(),
        dispatch_id: req.dispatch_id.clone(),
        requester_peer: req.requester_peer.clone(),
        requester_label: "dev-server".to_owned(),
        requester_tier: NodeTrustTier::DevServer,
        swarm_id: req.swarm_id.clone(),
        project: req.project.clone(),
        op_summary: "spawn_member:w1 (worktree)".to_owned(),
        payload_sha256_hex: req.payload_sha256_hex.clone(),
        request: req,
        status: ApprovalStatus::Pending,
        created_at_ms: 100,
        expires_at_ms: 300_100,
        decided_at_ms: None,
        decided_by: None,
    };

    let mut approved_once = pending_approval.clone();
    approved_once.status = ApprovalStatus::ApprovedOnce;

    let mut denied_rec = pending_approval.clone();
    denied_rec.approval_id = "appr-2".to_owned();
    denied_rec.status = ApprovalStatus::Denied;

    let promoted_roster = SwarmRoster {
        swarm_id: SwarmId::from("sw-promoted"),
        title: "Promoted sw-promoted".to_owned(),
        base_repo_path: "/repo".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        members: BTreeMap::from([(
            "coordinator".to_owned(),
            sample_member(
                "coordinator",
                "sess-solo-9",
                MemberState::Waiting,
                None,
                None,
                0,
            ),
        )]),
        stall_timeout_ms: None,
        created_at_ms: 500,
        archived: false,
        archived_at_ms: None,
    };
    let promoted_snap = SessionSnapshot {
        meta: sample_meta("sess-solo-9", None, Some("sw-promoted")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    };

    let pending_for_server = pending_approval.clone();
    let approved_for_server = approved_once.clone();
    let denied_for_server = denied_rec.clone();
    let roster_for_server = promoted_roster.clone();
    let snap_for_server = promoted_snap.clone();

    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(call) = handle.rpc_rx.recv().await {
            seen.push((call.method.clone(), call.params.clone()));
            let resp = match call.method.as_str() {
                "inbox.list" => Ok(json!({
                    "approvals": [pending_for_server],
                    "pending_count": 1
                })),
                "inbox.approve" => Ok(json!({ "approval": approved_for_server })),
                "inbox.deny" => Ok(json!({ "approval": denied_for_server })),
                "session.promote" => Ok(json!({
                    "swarm_id": "sw-promoted",
                    "coordinator_session_id": "sess-solo-9",
                    "preserved_entries": 2,
                    "roster": roster_for_server
                })),
                "session.open" => Ok(serde_json::to_value(&snap_for_server).unwrap()),
                "events.subscribe" => Ok(json!({ "latest_seq": 1 })),
                other => panic!("unexpected RPC method: {other}"),
            };
            let _ = call.reply.send(resp);
        }
        seen
    });

    // 1. `/inbox`
    type_text(&mut state, "/inbox");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions, vec![TuiAction::ListInbox]);
    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.pending_approvals_count(), 1);
    assert_eq!(state.inbox_approvals().len(), 1);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("appr-1") && m.contains("dev-server"))
    );

    // 2. `/approve appr-1` (once) and `/approve appr-1 swarm`
    type_text(&mut state, "/approve appr-1");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::ApproveInbox {
            approval_id: "appr-1".to_owned(),
            for_swarm: false,
            peer_id: None,
        }]
    );
    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.pending_approvals_count(), 0);

    type_text(&mut state, "/approve appr-1 swarm");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::ApproveInbox {
            approval_id: "appr-1".to_owned(),
            for_swarm: true,
            peer_id: None,
        }]
    );
    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    // 3. `/deny appr-2 untrusted node`
    type_text(&mut state, "/deny appr-2 untrusted node");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::DenyInbox {
            approval_id: "appr-2".to_owned(),
            reason: Some("untrusted node".to_owned()),
            peer_id: None,
        }]
    );
    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    // 4. `/promote sw-promoted epsilon`
    type_text(&mut state, "/promote sw-promoted epsilon");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::PromoteSession {
            session_id: Some(SessionId::from("sess-solo-9")),
            swarm_id: SwarmId::from("sw-promoted"),
            project: Some(ProjectSlug::from("epsilon")),
        }]
    );
    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.active_swarm_id(), Some(SwarmId::from("sw-promoted")));
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Promoted session 'sess-solo-9'"))
    );

    drop(transport);
    let seen = server.await.expect("server join");
    assert_eq!(
        seen[0],
        (
            "inbox.list".to_owned(),
            json!({
                "pending_only": false,
                "include_remote": true,
                "include_snoozed": true,
                "include_resolved": true
            })
        )
    );
    assert_eq!(
        seen[1],
        (
            "inbox.approve".to_owned(),
            json!({ "approval_id": "appr-1", "mode": "once" })
        )
    );
    assert_eq!(
        seen[2],
        (
            "inbox.approve".to_owned(),
            json!({ "approval_id": "appr-1", "mode": "swarm" })
        )
    );
    assert_eq!(
        seen[3],
        (
            "inbox.deny".to_owned(),
            json!({ "approval_id": "appr-2", "reason": "untrusted node" })
        )
    );
    assert_eq!(
        seen[4],
        (
            "session.promote".to_owned(),
            json!({
                "session_id": "sess-solo-9",
                "swarm_id": "sw-promoted",
                "project": "epsilon"
            })
        )
    );
}

#[tokio::test]
async fn tui_canonical_inbox_projection_5_tiers_provenance_calm_empty_and_triage_rpcs() {
    use epsilon_proto::{
        InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier, PeerId,
    };
    use epsilon_tui::{ActiveView, DEFAULT_SNOOZE_DURATION_MS, RemoteInboxNodeStatus};

    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-cos", None, Some("sw-main")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 0,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(sample_swarm_snapshot());
    // Hydrate gateway snapshot with `peer-dev-box` as an online writable `DevServer` peer so
    // ADR 0024 fail-closed peer checks permit remote inbox actions on `peer-dev-box`.
    state.apply_gateway_snapshot(MeshGatewaySnapshot {
        local_peer_id: PeerId::from("peer-local"),
        nodes: vec![GatewayNodeSnapshot {
            peer_id: PeerId::from("peer-dev-box"),
            label: "dev-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            is_local: false,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: vec![],
            swarms: vec![],
            sessions: vec![],
            cos_agents: Vec::new(),
            last_refreshed_ms: Some(1_000),
            health_state: Some(epsilon_proto::NodeHealthState::Online),
            transport_path: TransportPath::DirectQuic,
            rtt_ms: Some(4),
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        }],
        budgets: vec![],
        pending_approvals_count: 0,
        relay: None,
    });
    // Inject logical clock `now_ms = 50_000` (distinct from stale `snapshot.generated_at_ms = 1_000`)
    // to verify Bug #8 snooze fix uses `ui_model`'s logical clock rather than stale snapshot timestamps.
    state.tick(50_000);

    // 1. Calm empty state when InboxOverlay opens with 0 items.
    let open_actions = state.handle_key(alt(KeyCode::Char('i')));
    assert_eq!(state.active_view, ActiveView::InboxOverlay);
    assert_eq!(open_actions, vec![TuiAction::ListInbox]);
    let empty_rendered = render_to_string(&state, 100, 28);
    // Running-only active count: 1 Working worker (Waiting coordinator excluded).
    assert!(
        empty_rendered.contains("All clear — 1 agents active"),
        "expected calm empty state with active agents count, got:\n{empty_rendered}"
    );

    // 2. Hydrate canonical 5-tier InboxProjectionSnapshot with node_label + delegated_by.
    let items = vec![
        InboxProjectionItem {
            id: "card-appr-1".to_owned(),
            card_id: Some("card-appr-1".to_owned()),
            approval_id: Some("appr-1".to_owned()),
            tier: InboxTier::NeedsApproval,
            item_kind: Some(InboxItemKind::Approval),
            card_kind: Some("approval".to_owned()),
            swarm_id: Some(SwarmId::from("sw-remote")),
            peer_id: Some(PeerId::from("peer-dev-box")),
            node_label: Some("dev-box".to_owned()),
            title: "Approve prod deploy".to_owned(),
            summary: "Deploy v2".to_owned(),
            from: Some("chief-of-staff".to_owned()),
            delegated_by: Some("user".to_owned()),
            status: "open".to_owned(),
            created_at_ms: 100,
            updated_at_ms: 100,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "card-q-1".to_owned(),
            card_id: Some("card-q-1".to_owned()),
            tier: InboxTier::Questions,
            item_kind: Some(InboxItemKind::Card),
            card_kind: Some("question".to_owned()),
            swarm_id: Some(SwarmId::from("sw-42")),
            node_label: Some("local-box".to_owned()),
            title: "Choose cache strategy".to_owned(),
            from: Some("coordinator".to_owned()),
            status: "open".to_owned(),
            created_at_ms: 200,
            updated_at_ms: 200,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "card-alert-1".to_owned(),
            card_id: Some("card-alert-1".to_owned()),
            tier: InboxTier::AlertsAndUpdates,
            item_kind: Some(InboxItemKind::Alert),
            title: "CI flake detected".to_owned(),
            from: Some("self-reflect".to_owned()),
            status: "open".to_owned(),
            created_at_ms: 300,
            updated_at_ms: 300,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "card-snz-1".to_owned(),
            card_id: Some("card-snz-1".to_owned()),
            tier: InboxTier::Snoozed,
            item_kind: Some(InboxItemKind::Card),
            title: "Deferred upgrade".to_owned(),
            from: Some("director".to_owned()),
            status: "open".to_owned(),
            snoozed_until_ms: Some(9_000),
            wake_on_activity: true,
            created_at_ms: 400,
            updated_at_ms: 400,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "card-res-1".to_owned(),
            card_id: Some("card-res-1".to_owned()),
            tier: InboxTier::Resolved,
            item_kind: Some(InboxItemKind::Card),
            title: "Done handoff".to_owned(),
            from: Some("worker-1".to_owned()),
            status: "resolved".to_owned(),
            created_at_ms: 500,
            updated_at_ms: 500,
            ..InboxProjectionItem::default()
        },
    ];
    let snap = InboxProjectionSnapshot::from_items(items, 1_000, 3, None);
    let remote_nodes = vec![RemoteInboxNodeStatus {
        peer_id: PeerId::from("peer-dev-box"),
        node_label: "dev-box".to_owned(),
        ok: true,
        error: None,
        item_count: 1,
    }];

    let snap_for_server = snap.clone();
    let nodes_for_server = remote_nodes.clone();
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(call) = handle.rpc_rx.recv().await {
            seen.push((call.method.clone(), call.params.clone()));
            let resp = match call.method.as_str() {
                "inbox.list" => Ok(json!({
                    "approvals": [],
                    "pending_count": 0,
                    "projection": snap_for_server,
                    "remote_nodes": nodes_for_server,
                })),
                "inbox.triage" => Ok(json!({ "ok": true })),
                "inbox.respond" => Ok(json!({ "ok": true })),
                "inbox.approve" | "inbox.deny" => Ok(json!({ "ok": true })),
                other => panic!("unexpected RPC method: {other}"),
            };
            let _ = call.reply.send(resp);
        }
        seen
    });

    for act in open_actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.inbox_active_count(), 3);

    let rendered = render_to_string(&state, 120, 32);
    for expected in [
        "Needs Approval",
        "Questions",
        "Alerts & Updates",
        "Snoozed",
        "Resolved",
        "[dev-box] chief-of-staff (delegated by user): Approve prod deploy",
        "Choose cache strategy",
        "CI flake detected",
        "Deferred upgrade",
        "Done handoff",
        "remote:1/1",
    ] {
        assert!(
            rendered.contains(expected),
            "expected '{expected}' in Inbox overlay:\n{rendered}"
        );
    }
    // Zero panics on tiny & degenerate terminals.
    let _ = render_to_string(&state, 20, 6);
    let _ = render_to_string(&state, 0, 0);

    // 3. Keyboard triage: 'a' approves remote approval via inbox.approve (with peer_id).
    let approve_acts = state.handle_key(key(KeyCode::Char('a')));
    for act in approve_acts {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    // 4. Keyboard triage: 's' snoozes selected item (card-appr-1) via durable inbox.triage.
    let snooze_acts = state.handle_key(key(KeyCode::Char('s')));
    for act in snooze_acts {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    // 5. Because `ui_model` optimistically moved `card-appr-1` into Snoozed (after `card-snz-1`
    //    which has earlier `snoozed_until_ms = 9_000`), index 0 is now `card-q-1`, index 1 is
    //    `card-alert-1`, and index 2 is `card-snz-1`. Move down 2 rows and unsnooze `card-snz-1`.
    state.handle_key(key(KeyCode::Char('j')));
    state.handle_key(key(KeyCode::Char('j')));
    let unsnooze_acts = state.handle_key(key(KeyCode::Char('s')));
    for act in unsnooze_acts {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    // 6. Move up to Questions card (index 0) and reply inline via 'r' + text + Enter -> inbox.respond.
    state.handle_key(key(KeyCode::Char('k')));
    state.handle_key(key(KeyCode::Char('k')));
    assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
    assert!(state.inbox_overlay.replying);
    type_text(&mut state, "Use explicit cache");
    let reply_acts = state.handle_key(key(KeyCode::Enter));
    assert!(!state.inbox_overlay.replying);
    for act in reply_acts {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    drop(transport);
    let seen = server.await.expect("server join");
    assert_eq!(seen[0].0, "inbox.list");
    assert_eq!(seen[1].0, "inbox.approve");
    assert_eq!(seen[1].1["approval_id"], "appr-1");
    assert_eq!(seen[1].1["mode"], "once");
    assert_eq!(seen[1].1["peer_id"], "peer-dev-box");

    assert_eq!(seen[2].0, "inbox.triage");
    assert_eq!(seen[2].1["card_id"], "card-appr-1");
    assert_eq!(
        seen[2].1["snoozed_until_ms"],
        json!(50_000 + DEFAULT_SNOOZE_DURATION_MS)
    );
    assert_eq!(seen[2].1["wake_on_activity"], json!(true));
    assert_eq!(seen[2].1["actor"], "user");
    assert_eq!(seen[2].1["peer_id"], "peer-dev-box");

    assert_eq!(seen[3].0, "inbox.triage");
    assert_eq!(seen[3].1["card_id"], "card-snz-1");
    assert_eq!(seen[3].1["snoozed_until_ms"], serde_json::Value::Null);
    assert_eq!(seen[3].1["wake_on_activity"], json!(true));

    assert_eq!(seen[4].0, "inbox.respond");
    assert_eq!(seen[4].1["card_id"], "card-q-1");
    assert_eq!(seen[4].1["answer"], "Use explicit cache");
}

#[tokio::test]
async fn tui_wires_unified_agent_card_and_board_v2_threads_rpcs_and_renders() {
    use epsilon_proto::{
        AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode, BoardEntry, BoardEntryKind,
        BoardThreadSummary, Card, CardKind, CardLifecycleState, ResolvedBoardEntry,
    };
    use epsilon_tui::{ActiveView, SwarmBoardTab};

    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-coord", None, Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 0,
        prompt_templates: vec![],
    });
    state.apply_swarm_snapshot(sample_swarm_snapshot());

    let spawned_agent = AgentRecord {
        agent_id: "sw-42/cos".to_owned(),
        session_id: SessionId::from("sess-cos-1"),
        kind: AgentKind::SwarmMember,
        name: "cos".to_owned(),
        state: AgentLifecycleState::Waiting,
        model: ModelConfig::new("gemini-4-neon"),
        workspace_path: "/home/.epsilon/scopes/cos/workspace".to_owned(),
        workspace_mode: Some(WorkspaceMode::Isolated),
        branch: None,
        project: Some(ProjectSlug::from("epsilon")),
        swarm_id: Some(SwarmId::from("sw-42")),
        host_peer: None,
        parent: None,
        depth: 0,
        epoch: None,
        created_at_ms: 100,
    };
    let tree_root = AgentTreeNode {
        agent: spawned_agent.clone(),
        children: vec![],
    };
    let sample_card = Card {
        card_id: "card-1".to_owned(),
        swarm_id: SwarmId::from("sw-42"),
        scope_id: None,
        seq: 5,
        from: "chief-of-staff".to_owned(),
        delegated_by: Some("user".to_owned()),
        to: vec!["user".to_owned()],
        parent_card_id: None,
        thread_id: Some("thr-1".to_owned()),
        title: Some("Release approval".to_owned()),
        kind: CardKind::Question {
            prompt: "Ship Wave 2?".to_owned(),
            choices: vec![],
            multi_select: false,
            allow_freeform: true,
        },
        state: CardLifecycleState::Open,
        created_at_ms: 200,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let sample_thread = BoardThreadSummary {
        thread_id: "thr-arch".to_owned(),
        root_seq: 3,
        root_op_id: Some("op-3".to_owned()),
        root_kind: BoardEntryKind::DecisionRequest,
        root_from: "coordinator".to_owned(),
        root_body_preview: "Pick workspace backend".to_owned(),
        entry_count: 2,
        latest_seq: 4,
        latest_ts_ms: 250,
        participants: vec!["coordinator".to_owned(), "worker-1".to_owned()],
        open_decision_count: 1,
        resolved: false,
        resolution: None,
    };
    let sample_entry = ResolvedBoardEntry {
        entry: BoardEntry {
            seq: 3,
            swarm_id: SwarmId::from("sw-42"),
            from: "coordinator".to_owned(),
            delegated_by: Some("user".to_owned()),
            mentions: vec![],
            body: "Pick workspace backend".to_owned(),
            ts_ms: 250,
            op_id: Some("op-3".to_owned()),
            origin_peer: None,
            lamport_ts: Some(3),
            kind: BoardEntryKind::DecisionRequest,
            thread_id: Some("thr-arch".to_owned()),
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        },
        is_resolved: false,
        effective_resolution: None,
    };

    let ag_srv = spawned_agent.clone();
    let tree_srv = tree_root.clone();
    let card_srv = sample_card.clone();
    let thread_srv = sample_thread.clone();
    let entry_srv = sample_entry.clone();
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(call) = handle.rpc_rx.recv().await {
            seen.push((call.method.clone(), call.params.clone()));
            let resp = match call.method.as_str() {
                "agent.spawn" => Ok(json!({ "agent": ag_srv })),
                "agent.list" => Ok(json!({ "agents": [ag_srv] })),
                "agent.get" => Ok(json!({ "agent": ag_srv })),
                "agent.tree" => Ok(json!({ "roots": [tree_srv] })),
                "card.list" => Ok(json!({ "cards": [card_srv] })),
                "card.show" => Ok(json!({ "card": card_srv, "children": [] })),
                "card.ask" => Ok(json!({ "card_id": "card-new" })),
                "card.respond" => Ok(json!({ "card": card_srv })),
                "board.threads" => Ok(json!({ "threads": [thread_srv] })),
                "board.list" => Ok(json!({ "entries": [entry_srv] })),
                other => panic!("unexpected RPC method: {other}"),
            };
            let _ = call.reply.send(resp);
        }
        seen
    });

    // 1. Unified agent.* slash commands.
    type_text(
        &mut state,
        "/agent spawn cos --skill builtin:chief-of-staff --workspace isolated --pin dev-box",
    );
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.agents.len(), 1);

    type_text(&mut state, "/agents list");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    type_text(&mut state, "/agent get sw-42/cos");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    type_text(&mut state, "/agents tree");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.agent_tree.len(), 1);

    // 2. Unified card.* slash commands.
    type_text(&mut state, "/cards list");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.cards.len(), 1);
    type_text(&mut state, "/card show card-1");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert!(state.selected_card.is_some());
    type_text(&mut state, "/card ask Ready to merge?");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    type_text(&mut state, "/card respond card-1 Ship it");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    // 3. Board v2 threads + Cards tabs inside SwarmOverlay.
    type_text(&mut state, "/threads");
    for act in state.handle_key(key(KeyCode::Enter)) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);
    assert_eq!(state.swarm_overlay.board_tab, SwarmBoardTab::Threads);
    assert_eq!(state.swarm_overlay.threads.len(), 1);

    // Press 'o' to open selected thread entries via board.list.
    for act in state.handle_key(key(KeyCode::Char('o'))) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.swarm_overlay.entries.len(), 1);
    let threads_rendered = render_to_string(&state, 120, 32);
    assert!(threads_rendered.contains("thr-arch"));
    assert!(threads_rendered.contains("Pick workspace backend"));
    assert!(threads_rendered.contains("(delegated by user)"));

    // Press 't' to switch to Cards tab and render.
    for act in state.handle_key(key(KeyCode::Char('t'))) {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert_eq!(state.swarm_overlay.board_tab, SwarmBoardTab::Cards);
    let cards_rendered = render_to_string(&state, 120, 32);
    assert!(cards_rendered.contains("card-1"));
    assert!(cards_rendered.contains("chief-of-staff (delegated by user)"));
    assert!(cards_rendered.contains("Release approval"));

    drop(transport);
    let seen = server.await.expect("server join");
    assert_eq!(seen[0].0, "agent.spawn");
    assert_eq!(seen[0].1["workspace_mode"], "isolated");
    assert_eq!(seen[0].1["skills"], json!(["builtin:chief-of-staff"]));
    assert_eq!(seen[0].1["pinned_node"], "dev-box");
    assert!(seen.iter().any(|(m, _)| m == "board.threads"));
    assert!(seen.iter().any(|(m, _)| m == "board.list"));
    assert!(seen.iter().any(|(m, _)| m == "card.ask"));
    assert!(seen.iter().any(|(m, _)| m == "card.respond"));
}

#[test]
fn connection_target_mesh_label_display_status_bar_and_writability() {
    let direct = ConnectionTarget::Mesh {
        label: "orcrist".to_owned(),
        peer_id: PeerId::from("peer-orcrist-1"),
        transport_path: TransportPath::DirectQuic,
        rtt_ms: Some(3),
    };
    assert_eq!(direct.label(), "mesh:orcrist · direct 3ms");
    assert_eq!(direct.to_string(), "mesh:orcrist · direct 3ms");
    assert_eq!(direct.short_label(), "mesh:orcrist");

    let relay = ConnectionTarget::Mesh {
        label: "orcrist".to_owned(),
        peer_id: PeerId::from("peer-orcrist-1"),
        transport_path: TransportPath::Relay,
        rtt_ms: Some(35),
    };
    assert_eq!(relay.label(), "mesh:orcrist · relay 35ms");
    assert_eq!(relay.to_string(), "mesh:orcrist · relay 35ms");

    let unknown = ConnectionTarget::Mesh {
        label: "orcrist".to_owned(),
        peer_id: PeerId::from("peer-orcrist-1"),
        transport_path: TransportPath::Unknown,
        rtt_ms: None,
    };
    assert_eq!(unknown.label(), "mesh:orcrist");
    assert_eq!(unknown.to_string(), "mesh:orcrist");

    let fallback_peer = ConnectionTarget::Mesh {
        label: "   ".to_owned(),
        peer_id: PeerId::from("peer-raw-id"),
        transport_path: TransportPath::DirectQuic,
        rtt_ms: None,
    };
    assert_eq!(fallback_peer.label(), "mesh:peer-raw-id · direct");

    assert_eq!(ConnectionTarget::Local.label(), "local");
    assert_eq!(
        ConnectionTarget::Ssh("dev-vm".to_owned()).label(),
        "ssh:dev-vm"
    );

    // Status bar renders direct QUIC path + RTT cleanly.
    let mut state = AppState::new(direct.clone());
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-mesh-1", None, None),
        state: SessionState::Idle,
        entries: Vec::new(),
        tree_entries: Vec::new(),
        running_tasks: Vec::new(),
        last_seq: 0,
        prompt_templates: Vec::new(),
    });
    let direct_screen = render_to_string(&state, 120, 16);
    assert!(
        direct_screen.contains("mesh:orcrist · direct 3ms"),
        "expected direct QUIC telemetry in status bar:\n{direct_screen}"
    );

    // Status bar updates to relay path + RTT when path telemetry shifts.
    state.set_connection_status(ConnectionStatus::connected(relay));
    let relay_screen = render_to_string(&state, 120, 16);
    assert!(
        relay_screen.contains("mesh:orcrist · relay 35ms"),
        "expected relay telemetry in status bar:\n{relay_screen}"
    );

    // Reconnecting renders both top reconnecting banner and reconnecting status bar badge.
    state.set_connection_status(ConnectionStatus::reconnecting(
        direct.clone(),
        2,
        Some("quic idle timeout".to_owned()),
    ));
    let reconnecting_screen = render_to_string(&state, 120, 16);
    assert!(
        reconnecting_screen
            .contains("Reconnecting to mesh:orcrist (attempt 2) (quic idle timeout)"),
        "expected mesh reconnecting banner:\n{reconnecting_screen}"
    );
    assert!(
        reconnecting_screen.contains("mesh:orcrist · reconnecting"),
        "expected reconnecting badge in status bar:\n{reconnecting_screen}"
    );

    // Connected remote Mesh session remains fully writable (never hardcoded read-only).
    state.set_connection_status(ConnectionStatus::connected(direct));
    for ch in "run mesh deploy".chars() {
        assert!(state.handle_key(key(KeyCode::Char(ch))).is_empty());
    }
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-mesh-1")),
            mode: PromptMode::Normal,
            text: "run mesh deploy".to_owned(),
        }]
    );
}

#[test]
fn inbox_5_tier_sorting_delegates_to_l0_comparator_and_snooze_uses_logical_clock_bugs_4_and_8() {
    use epsilon_proto::{InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier};
    use epsilon_tui::{ActiveView, DEFAULT_SNOOZE_DURATION_MS};

    let mut state = AppState::new(ConnectionTarget::Local);
    // Out-of-order items across all 5 tiers specifically exercising:
    // - NeedsApproval: expires_at_ms ASC (Some before None), then created_at_ms ASC
    // - Snoozed: snoozed_until_ms ASC (Some before None)
    // - Resolved: updated_at_ms DESC (newest-first, NOT inverted oldest-first!)
    let items = vec![
        InboxProjectionItem {
            id: "appr-no-exp".to_owned(),
            card_id: Some("appr-no-exp".to_owned()),
            tier: InboxTier::NeedsApproval,
            item_kind: Some(InboxItemKind::Approval),
            title: "No expiry approval".to_owned(),
            created_at_ms: 10,
            updated_at_ms: 10,
            expires_at_ms: None,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "appr-exp-late".to_owned(),
            card_id: Some("appr-exp-late".to_owned()),
            tier: InboxTier::NeedsApproval,
            item_kind: Some(InboxItemKind::Approval),
            title: "Late expiry".to_owned(),
            created_at_ms: 20,
            updated_at_ms: 20,
            expires_at_ms: Some(9_000),
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "appr-exp-soon".to_owned(),
            card_id: Some("appr-exp-soon".to_owned()),
            tier: InboxTier::NeedsApproval,
            item_kind: Some(InboxItemKind::Approval),
            title: "Soon expiry".to_owned(),
            created_at_ms: 30,
            updated_at_ms: 30,
            expires_at_ms: Some(2_000),
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "snz-late".to_owned(),
            card_id: Some("snz-late".to_owned()),
            tier: InboxTier::Snoozed,
            title: "Snoozed late".to_owned(),
            created_at_ms: 10,
            updated_at_ms: 10,
            snoozed_until_ms: Some(80_000),
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "snz-soon".to_owned(),
            card_id: Some("snz-soon".to_owned()),
            tier: InboxTier::Snoozed,
            title: "Snoozed soon".to_owned(),
            created_at_ms: 50,
            updated_at_ms: 50,
            snoozed_until_ms: Some(20_000),
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "res-old".to_owned(),
            card_id: Some("res-old".to_owned()),
            tier: InboxTier::Resolved,
            title: "Resolved old".to_owned(),
            created_at_ms: 100,
            updated_at_ms: 100,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "res-new".to_owned(),
            card_id: Some("res-new".to_owned()),
            tier: InboxTier::Resolved,
            title: "Resolved new".to_owned(),
            created_at_ms: 200,
            updated_at_ms: 5_000,
            ..InboxProjectionItem::default()
        },
    ];
    // Stale generated_at_ms = 1_000; logical clock injected at 9_000_000 (Bug #8!).
    let snap = InboxProjectionSnapshot::from_items(items, 1_000, 1, None);
    state.apply_inbox_projection(snap, vec![], vec![], 0);
    state.tick(9_000_000);

    let ordered_ids: Vec<&str> = state
        .inbox_overlay
        .visible_items()
        .iter()
        .map(|it| it.id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec![
            "appr-exp-soon",
            "appr-exp-late",
            "appr-no-exp",
            "snz-soon",
            "snz-late",
            "res-new",
            "res-old",
        ],
        "Bug #4: TUI Inbox must strictly follow L0 cmp_inbox_projection_items across all 5 tiers"
    );

    // Snoozing first item uses injected logical clock (9_000_000), NOT stale generated_at_ms (1_000).
    state.active_view = ActiveView::InboxOverlay;
    let actions = state.handle_key(key(KeyCode::Char('s')));
    assert_eq!(
        actions,
        vec![TuiAction::TriageInbox {
            card_id: "appr-exp-soon".to_owned(),
            snoozed_until_ms: Some(9_000_000 + DEFAULT_SNOOZE_DURATION_MS),
            wake_on_activity: true,
            peer_id: None,
        }]
    );

    // Attempting to snooze a Resolved item is refused cleanly.
    state.inbox_overlay.selected = 5; // "res-new"
    let resolved_actions = state.handle_key(key(KeyCode::Char('s')));
    assert!(resolved_actions.is_empty());
}

#[tokio::test]
async fn writable_peer_enforcement_fails_closed_for_ephemeral_offline_revoked_and_unknown_bug_2() {
    use epsilon_proto::{
        InboxItemKind, InboxProjectionItem, InboxProjectionSnapshot, InboxTier, NodeHealthState,
    };
    use epsilon_tui::{ActiveView, RpcAccessClass};

    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.tick(100_000);

    let make_node = |id: &str, tier: NodeTrustTier, online: bool, hs: Option<NodeHealthState>| {
        GatewayNodeSnapshot {
            peer_id: PeerId::from(id),
            label: id.to_owned(),
            trust_tier: tier,
            is_local: false,
            online,
            capabilities: NodeCapabilities::default(),
            projects: vec![],
            swarms: vec![],
            sessions: vec![],
            cos_agents: Vec::new(),
            last_refreshed_ms: Some(1_000),
            health_state: hs,
            transport_path: TransportPath::DirectQuic,
            rtt_ms: Some(5),
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        }
    };

    state.apply_gateway_snapshot(MeshGatewaySnapshot {
        local_peer_id: PeerId::from("peer-local"),
        nodes: vec![
            make_node(
                "peer-ephemeral",
                NodeTrustTier::EphemeralVm,
                true,
                Some(NodeHealthState::Online),
            ),
            make_node(
                "peer-offline",
                NodeTrustTier::DevServer,
                false,
                Some(NodeHealthState::Offline),
            ),
            make_node(
                "peer-revoked",
                NodeTrustTier::OwnerDevice,
                true,
                Some(NodeHealthState::Revoked),
            ),
            make_node(
                "peer-writable",
                NodeTrustTier::DevServer,
                true,
                Some(NodeHealthState::Online),
            ),
        ],
        budgets: vec![],
        pending_approvals_count: 0,
        relay: None,
    });

    assert!(!state.is_peer_writable(&PeerId::from("peer-ephemeral")));
    assert!(!state.is_peer_writable(&PeerId::from("peer-offline")));
    assert!(!state.is_peer_writable(&PeerId::from("peer-revoked")));
    assert!(!state.is_peer_writable(&PeerId::from("peer-unknown")));
    assert!(state.is_peer_writable(&PeerId::from("peer-writable")));
    assert!(
        state
            .check_peer_writability(None, RpcAccessClass::LocalOrWritablePeer)
            .is_writable()
    );

    let items: Vec<InboxProjectionItem> = [
        ("c-eph", "peer-ephemeral"),
        ("c-off", "peer-offline"),
        ("c-rev", "peer-revoked"),
        ("c-unk", "peer-unknown"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (cid, pid))| InboxProjectionItem {
        id: cid.to_owned(),
        card_id: Some(cid.to_owned()),
        approval_id: Some(format!("appr-{i}")),
        tier: InboxTier::NeedsApproval,
        item_kind: Some(InboxItemKind::Approval),
        peer_id: Some(PeerId::from(pid)),
        title: format!("Blocked op on {pid}"),
        created_at_ms: (i as u64 + 1) * 100,
        updated_at_ms: (i as u64 + 1) * 100,
        ..InboxProjectionItem::default()
    })
    .collect();
    state.apply_inbox_projection(
        InboxProjectionSnapshot::from_items(items, 1_000, 1, None),
        vec![],
        vec![],
        0,
    );
    state.active_view = ActiveView::InboxOverlay;

    for idx in 0..4 {
        state.inbox_overlay.selected = idx;
        assert!(state.handle_key(key(KeyCode::Char('a'))).is_empty());
        assert!(state.handle_key(key(KeyCode::Char('d'))).is_empty());
        assert!(state.handle_key(key(KeyCode::Char('s'))).is_empty());
        assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
        assert!(!state.inbox_overlay.replying);
        assert!(state.status_message.is_some());
    }

    // Defense-in-depth in runner::dispatch_action blocks read-only peer RPCs without hitting transport.
    assert!(
        !dispatch_action(
            &transport,
            &mut state,
            TuiAction::ApproveInbox {
                approval_id: "appr-0".to_owned(),
                for_swarm: false,
                peer_id: Some(PeerId::from("peer-ephemeral")),
            },
        )
        .await
    );
    assert!(
        handle.rpc_rx.try_recv().is_err(),
        "fail-closed runner must emit zero RPCs for read-only EphemeralVm peer"
    );
}

#[test]
fn unified_active_agents_count_deduplicates_across_rosters_and_solo_sessions_bug_11() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_swarm_snapshot(sample_swarm_snapshot()); // 2 active (sess-coord, sess-a), 1 stopped (sess-b)

    // Gateway snapshot duplicates sw-42 AND adds a remote swarm with 1 active worker.
    let mut remote_members = BTreeMap::new();
    remote_members.insert(
        "gpu-1".to_owned(),
        sample_member("gpu-1", "sess-gpu-1", MemberState::Working, None, None, 0),
    );
    state.apply_gateway_snapshot(MeshGatewaySnapshot {
        local_peer_id: PeerId::from("peer-local"),
        nodes: vec![GatewayNodeSnapshot {
            peer_id: PeerId::from("peer-remote"),
            label: "remote".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            is_local: false,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: vec![],
            swarms: vec![
                sample_swarm_snapshot().roster,
                SwarmRoster {
                    swarm_id: SwarmId::from("sw-remote"),
                    title: "Remote".to_owned(),
                    base_repo_path: "/remote".to_owned(),
                    project: None,
                    members: remote_members,
                    stall_timeout_ms: None,
                    created_at_ms: 1_000,
                    archived: false,
                    archived_at_ms: None,
                },
            ],
            sessions: vec![],
            cos_agents: Vec::new(),
            last_refreshed_ms: Some(1_000),
            health_state: None,
            transport_path: TransportPath::DirectQuic,
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        }],
        budgets: vec![],
        pending_approvals_count: 0,
        relay: None,
    });

    // Add 1 active solo session + 1 idle solo session.
    state.apply_sessions_list(vec![
        SessionSummary {
            meta: sample_meta("sess-solo-busy", None, None),
            state: SessionState::Streaming,
        },
        SessionSummary {
            meta: sample_meta("sess-solo-idle", None, None),
            state: SessionState::Idle,
        },
    ]);

    // Expected deduplicated running active set (`Working` / `Streaming` only; `Waiting` excluded):
    // {sess-a, sess-gpu-1, sess-solo-busy} = 3.
    assert_eq!(state.active_agents_count(), 3);
    assert_eq!(
        state.active_agents_count(),
        state.ui_model.state().total_active_agents_count()
    );
}

#[tokio::test]
async fn busy_reconnect_session_open_reload_clears_stuck_spinner_issue_242_bug_10() {
    let target = ConnectionTarget::Ssh("remote-box".to_owned());
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(target.clone()));

    let mut initial = AppState::new(target.clone());
    initial.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-242", Some("e1"), None),
        state: SessionState::Streaming,
        entries: vec![SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "run build".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        }],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 4,
        prompt_templates: vec![],
    });

    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let mut terminal = Terminal::new(TestBackend::new(80, 20)).expect("test backend");
    let loop_task =
        tokio::spawn(
            async move { run_tui_loop(&mut terminal, transport, initial, input_rx).await },
        );

    // Drop and reconnect while session was busy; daemon completed the turn during disconnect.
    handle.set_status(ConnectionStatus::reconnecting(target.clone(), 1, None));
    handle.set_status(ConnectionStatus::connected(target));

    let sub = handle.rpc_rx.recv().await.expect("session subscribe");
    assert_eq!(sub.method, "events.subscribe");
    assert_eq!(sub.params["after_seq"], 4);
    let _ = sub.reply.send(Ok(json!({ "ok": true })));

    let open = handle
        .rpc_rx
        .recv()
        .await
        .expect("busy session.open reload");
    assert_eq!(open.method, "session.open");
    let completed_entries = vec![
        SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "run build".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 20,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Build finished while disconnected!".to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: None,
            },
            idempotency_key: None,
        },
    ];
    let _ = open.reply.send(Ok(serde_json::to_value(SessionSnapshot {
        meta: sample_meta("sess-242", Some("e2"), None),
        state: SessionState::Idle,
        entries: completed_entries.clone(),
        tree_entries: completed_entries,
        running_tasks: vec![],
        last_seq: 5,
        prompt_templates: vec![],
    })
    .unwrap()));

    let global_sub = handle.rpc_rx.recv().await.expect("global subscribe");
    assert_eq!(global_sub.method, "events.subscribe");
    assert_eq!(
        global_sub.params["scope"],
        serde_json::to_value(EventScope::Global).unwrap()
    );
    let _ = global_sub.reply.send(Ok(json!({ "ok": true })));

    input_tx.send(Event::Key(ctrl('q'))).expect("quit");
    let final_state = loop_task.await.expect("join").expect("loop ok");
    assert_eq!(final_state.session_state(), SessionState::Idle);
    assert!(!final_state.is_busy());
    assert!(final_state.transcript().iter().any(|item| matches!(
        item,
        WebTranscriptItem::AssistantTurn(turn) if turn.text.contains("Build finished while disconnected!")
    )));
}

#[tokio::test]
async fn multi_drop_reconnect_resubscribes_session_swarm_and_global_every_time_pr05() {
    let target = ConnectionTarget::Ssh("multi-drop-vm".to_owned());
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(target.clone()));

    let mut initial = AppState::new(target.clone());
    initial.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-multi", None, Some("sw-42")),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 3,
        prompt_templates: vec![],
    });
    initial.apply_swarm_snapshot(sample_swarm_snapshot()); // last_seq = 10

    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let mut terminal = Terminal::new(TestBackend::new(80, 20)).expect("test backend");
    let loop_task =
        tokio::spawn(
            async move { run_tui_loop(&mut terminal, transport, initial, input_rx).await },
        );

    // Perform TWO full disconnect -> reconnect cycles and verify Session + Swarm + Global
    // are ALL resubscribed on BOTH reconnect #1 and reconnect #2!
    for cycle in 1..=2u32 {
        handle.set_status(ConnectionStatus::reconnecting(target.clone(), cycle, None));
        handle.set_status(ConnectionStatus::connected(target.clone()));

        let sess_sub = handle
            .rpc_rx
            .recv()
            .await
            .expect("session subscribe on reconnect");
        assert_eq!(sess_sub.method, "events.subscribe");
        assert_eq!(
            sess_sub.params["scope"],
            serde_json::to_value(EventScope::Session(SessionId::from("sess-multi"))).unwrap()
        );
        assert_eq!(sess_sub.params["after_seq"], 3);
        let _ = sess_sub.reply.send(Ok(json!({ "ok": true })));

        let swarm_sub = handle
            .rpc_rx
            .recv()
            .await
            .expect("swarm subscribe on reconnect");
        assert_eq!(swarm_sub.method, "events.subscribe");
        assert_eq!(
            swarm_sub.params["scope"],
            serde_json::to_value(EventScope::Swarm(SwarmId::from("sw-42"))).unwrap()
        );
        assert_eq!(swarm_sub.params["after_seq"], 10);
        let _ = swarm_sub.reply.send(Ok(json!({ "ok": true })));

        let global_sub = handle
            .rpc_rx
            .recv()
            .await
            .expect("global subscribe on reconnect");
        assert_eq!(global_sub.method, "events.subscribe");
        assert_eq!(
            global_sub.params["scope"],
            serde_json::to_value(EventScope::Global).unwrap()
        );
        let _ = global_sub.reply.send(Ok(json!({ "ok": true })));
    }

    input_tx.send(Event::Key(ctrl('q'))).expect("quit");
    let final_state = loop_task.await.expect("join").expect("loop ok");
    assert!(final_state.connection_status.is_connected());
    assert!(
        final_state.ui_model.state().status_banner.is_none(),
        "synthetic internal reconnect RPC retirements must never pollute status_banner"
    );
}

#[test]
fn resolved_snooze_refusal_message_is_never_masked_after_reconnect_or_prior_snooze() {
    use epsilon_proto::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier};
    use epsilon_tui::ActiveView;

    let mut state = AppState::new(ConnectionTarget::Ssh("box".to_owned()));
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-res", None, None),
        state: SessionState::Idle,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });
    // Trigger reconnect catch-up (which retires unexecuted `swarm.list` quietly).
    state.set_connection_status(ConnectionStatus::reconnecting(
        ConnectionTarget::Ssh("box".to_owned()),
        1,
        None,
    ));
    state.set_connection_status(ConnectionStatus::connected(ConnectionTarget::Ssh(
        "box".to_owned(),
    )));
    let _ = state.reconnect_catch_up_effects();

    state.apply_inbox_projection(
        InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "q-1".to_owned(),
                    card_id: Some("q-1".to_owned()),
                    tier: InboxTier::Questions,
                    title: "Open question".to_owned(),
                    created_at_ms: 100,
                    updated_at_ms: 100,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "res-1".to_owned(),
                    card_id: Some("res-1".to_owned()),
                    tier: InboxTier::Resolved,
                    title: "Resolved item".to_owned(),
                    created_at_ms: 200,
                    updated_at_ms: 200,
                    ..InboxProjectionItem::default()
                },
            ],
            1_000,
            1,
            None,
        ),
        vec![],
        vec![],
        0,
    );
    state.tick(50_000);
    state.active_view = ActiveView::InboxOverlay;

    // Snooze q-1 and simulate ok response (sets prior ui_model status_banner).
    let acts = state.handle_key(key(KeyCode::Char('s')));
    assert_eq!(acts.len(), 1);
    state.apply_inbox_triage_response(Ok(json!({ "ok": true, "snoozed": true })));

    // Now attempt to snooze the Resolved item -> must show exact refusal message, never masked!
    state.inbox_overlay.selected = 1; // "res-1"
    let resolved_acts = state.handle_key(key(KeyCode::Char('s')));
    assert!(resolved_acts.is_empty());
    assert_eq!(
        state.status_message.as_deref(),
        Some("Cannot snooze a resolved inbox item.")
    );
}

#[test]
fn tui_word_wrapped_transcript_scrolls_to_final_answer_at_80x24() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let words = vec!["w".repeat(41); 42].join(" ");
    let answer = format!("{words}\nFINAL_ANSWER");
    let entry = SessionEntry {
        id: EntryId::from("e-wrap-1"),
        parent_id: None,
        ts_ms: 1_000,
        idempotency_key: None,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: answer,
                thought_signature: None,
            }],
            usage: None,
            finish_reason: Some("stop".to_owned()),
        },
    };
    let meta = sample_meta("sess-wrap", Some("e-wrap-1"), None);
    state.apply_session_snapshot(SessionSnapshot {
        meta,
        state: SessionState::Idle,
        entries: vec![entry.clone()],
        tree_entries: vec![entry],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    });

    // At 80x24 with scroll at bottom (0), FINAL_ANSWER must be visible!
    assert_eq!(state.transcript_scroll_from_bottom, 0);
    let bottom_frame = render_to_string(&state, 80, 24);
    assert!(
        bottom_frame.contains("FINAL_ANSWER"),
        "FINAL_ANSWER must be visible when scrolled to bottom at 80x24:\n{bottom_frame}"
    );

    // Scrolling up moves FINAL_ANSWER out of view and shows earlier wrapped lines without dead space.
    state.transcript_scroll_from_bottom = 25;
    let scrolled_up = render_to_string(&state, 80, 24);
    assert!(
        !scrolled_up.contains("FINAL_ANSWER"),
        "FINAL_ANSWER should scroll off after scrolling up 25 lines:\n{scrolled_up}"
    );
    assert!(
        scrolled_up.contains(&"w".repeat(41)),
        "wrapped answer words must remain visible when scrolled up:\n{scrolled_up}"
    );

    // Overscrolling far past the top clamps cleanly without leaving an empty blank transcript.
    state.transcript_scroll_from_bottom = 500;
    let top_clamped = render_to_string(&state, 80, 24);
    assert!(
        top_clamped.contains(&"w".repeat(41)),
        "clamped top view must still show the beginning of the answer:\n{top_clamped}"
    );

    // Scrolling back to bottom restores FINAL_ANSWER.
    state.transcript_scroll_from_bottom = 0;
    let bottom_again = render_to_string(&state, 80, 24);
    assert!(
        bottom_again.contains("FINAL_ANSWER"),
        "scrolling back to bottom must restore FINAL_ANSWER:\n{bottom_again}"
    );
}

#[test]
fn tui_composer_horizontally_scrolls_long_input_so_tail_and_cursor_stay_visible() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.ui_model.state_mut().active_session_id = Some(SessionId::from("sess-composer"));
    let long_input = format!("{}TAIL", "a".repeat(78));
    for c in long_input.chars() {
        let actions = state.handle_key(key(KeyCode::Char(c)));
        assert!(actions.is_empty());
    }
    let _ = state.handle_key(key(KeyCode::End));

    let render_with_cursor = |st: &AppState| -> (String, Option<(u16, u16)>) {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|frame| render(frame, st))
            .expect("draw frame");
        let cursor = terminal.get_cursor_position().ok().map(|p| (p.x, p.y));
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..24 {
            for x in 0..80 {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        (out, cursor)
    };

    // At End, TAIL and the fixed "› " gutter must both be visible, with cursor at right edge (col 79).
    let (end_frame, end_cursor) = render_with_cursor(&state);
    let composer_line = end_frame
        .lines()
        .find(|line| line.starts_with("› "))
        .expect("composer prompt line with fixed gutter must be rendered");
    assert!(
        composer_line.contains("TAIL"),
        "TAIL suffix must be visible in composer row at End:\n{composer_line}"
    );
    let (cx, _cy) = end_cursor.expect("cursor position should be set");
    assert_eq!(
        cx, 79,
        "cursor should sit on the cell immediately after TAIL within 80-col viewport"
    );

    // At Home, scroll resets to 0 showing the start of the line and cursor at col 2.
    let _ = state.handle_key(key(KeyCode::Home));
    let (home_frame, home_cursor) = render_with_cursor(&state);
    let home_line = home_frame
        .lines()
        .find(|line| line.starts_with("› "))
        .expect("composer prompt line at Home");
    assert!(
        home_line.starts_with(&format!("› {}", "a".repeat(78))),
        "Home must show the beginning of the input:\n{home_line}"
    );
    assert!(
        !home_line.contains("TAIL"),
        "TAIL should be scrolled past the right edge when cursor is at Home:\n{home_line}"
    );
    let (hx, _hy) = home_cursor.expect("cursor position at Home");
    assert_eq!(hx, 2, "cursor at Home must sit immediately after '› '");

    // Multi-line: short line 0 stays visible when editing a long line 1 at End.
    let mut multi = AppState::new(ConnectionTarget::Local);
    for c in "short".chars() {
        let _ = multi.handle_key(key(KeyCode::Char(c)));
    }
    let _ = multi.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::SHIFT));
    for c in long_input.chars() {
        let _ = multi.handle_key(key(KeyCode::Char(c)));
    }
    let _ = multi.handle_key(key(KeyCode::End));
    let (multi_frame, _) = render_with_cursor(&multi);
    assert!(
        multi_frame.contains("› short"),
        "short line 0 must remain visible while scrolling line 1:\n{multi_frame}"
    );
    assert!(
        multi_frame.contains("TAIL"),
        "TAIL on line 1 must be visible at End:\n{multi_frame}"
    );

    // Pressing End then Enter submits the exact visible+scrolled prompt.
    let _ = state.handle_key(key(KeyCode::End));
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        actions,
        vec![TuiAction::SendPrompt {
            session_id: Some(SessionId::from("sess-composer")),
            text: long_input,
            mode: PromptMode::Normal,
        }]
    );
}

#[test]
fn slice_b_tui_slash_cos_status_badges_inbox_scope_triage_and_sealed_discuss_guard() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let sealed_proj: ProjectRecord = serde_json::from_value(json!({
        "slug": "finances",
        "title": "Finances",
        "kind": "area",
        "repo_path": "",
        "area_uuid": "area-fin",
        "inherit_global_mcp": false,
        "cos": {
            "enabled": true,
            "boundary": "sealed",
            "replication_scope": "owner_devices_only",
            "pinned_node": "peer-offline"
        },
        "created_at_ms": 1,
        "updated_at_ms": 1
    }))
    .expect("sealed proj");
    state.ui_model.state_mut().projects.push(sealed_proj);
    state.ui_model.state_mut().cos_instances.insert(
        epsilon_proto::ScopeId::from("cos.finances"),
        epsilon_proto::CosSummary {
            cos_id: epsilon_proto::ScopeId::from("cos.finances"),
            project: Some(ProjectSlug::from("finances")),
            label: "Finances CoS".to_owned(),
            boundary: epsilon_proto::CosBoundaryPolicy::Sealed,
            replication_scope: epsilon_proto::ReplicationScope::OwnerDevicesOnly,
            enabled: true,
            session_id: SessionId::from("sess-cos-fin"),
            pinned_node: Some(PeerId::from("peer-offline")),
            epoch: 1,
        },
    );
    state
        .ui_model
        .state_mut()
        .peer_labels
        .insert(PeerId::from("peer-offline"), "Studio".to_owned());

    // 1. `/cos finances` routes strictly through ui_model and status bar shows badges!
    state.composer.set_text("/cos finances".to_owned());
    let _ = state.handle_key(key(KeyCode::Enter));
    let rendered = render_to_string(&state, 120, 30);
    assert!(
        rendered.contains("[cos.finances]"),
        "status bar missing [cos.finances]:\n{rendered}"
    );
    assert!(
        rendered.contains("[Sealed]"),
        "status bar missing [Sealed]:\n{rendered}"
    );
    assert!(
        rendered.contains("[Studio · offline RO]"),
        "status bar missing offline RO badge:\n{rendered}"
    );

    // 2. InboxOverlay renders advisory pre-triage, `p` toggles project scope, and `c` fails closed on Sealed!
    let mut fin_meta = std::collections::BTreeMap::new();
    fin_meta.insert("project".to_owned(), "finances".to_owned());
    fin_meta.insert("cos_triage_by".to_owned(), "cos.finances".to_owned());
    fin_meta.insert(
        "cos_triage_recommendation".to_owned(),
        "Verify invoice before approving.".to_owned(),
    );
    state.inbox_overlay.apply_projection(
        serde_json::from_value(json!({
            "generated_at_ms": 10,
            "revision": 1,
            "counts": { "needs_approval": 1 },
            "items": [{
                "id": "appr-fin",
                "tier": "needs_approval",
                "item_kind": "approval",
                "card_id": "card-fin",
                "approval_id": "appr-fin",
                "project_slug": "finances",
                "card_kind": "approval",
                "title": "Wire Approval",
                "summary": "Wire funds",
                "from": "cos/finances",
                "delegated_by": "user->chief-of-staff",
                "status": "pending",
                "created_at_ms": 1,
                "updated_at_ms": 1,
                "metadata": fin_meta
            }]
        }))
        .expect("projection"),
        vec![],
    );
    state.active_view = ActiveView::InboxOverlay;
    let inbox_frame = render_to_string(&state, 120, 30);
    assert!(inbox_frame.contains("[All Projects]"));
    assert!(inbox_frame.contains("cos.finances recommends: Verify invoice before approving."));

    // Press `p` -> scopes to Project: finances
    let _ = state.handle_key(key(KeyCode::Char('p')));
    assert_eq!(
        state.inbox_overlay.project_scope,
        Some(ProjectSlug::from("finances"))
    );
    let scoped_frame = render_to_string(&state, 120, 30);
    assert!(scoped_frame.contains("[Project: finances]"));

    // Press `c` ("Discuss") on Sealed offline-pinned card -> MUST fail closed and stay in InboxOverlay!
    let _ = state.handle_key(key(KeyCode::Char('c')));
    assert_eq!(state.active_view, ActiveView::InboxOverlay);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("offline") || m.contains("Sealed"))
    );
}

#[test]
fn tui_project_scoped_inbox_overlay_actions_target_filtered_card_not_unfiltered_index_zero() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let beta = ProjectSlug::from("beta");
    let projects: Vec<epsilon_proto::ProjectRecord> = serde_json::from_value(serde_json::json!([
        {
            "slug": "alpha",
            "title": "Alpha",
            "kind": "repo",
            "repo_path": "/tmp/alpha",
            "created_at_ms": 1,
            "updated_at_ms": 1
        },
        {
            "slug": "beta",
            "title": "Beta",
            "kind": "repo",
            "repo_path": "/tmp/beta",
            "created_at_ms": 1,
            "updated_at_ms": 1
        }
    ]))
    .expect("projects");
    state.ui_model.state_mut().projects = projects;
    let snap: epsilon_proto::InboxProjectionSnapshot = serde_json::from_value(serde_json::json!({
        "items": [
            {
                "id": "appr-alpha-0",
                "approval_id": "appr-alpha-0",
                "project_slug": "alpha",
                "tier": "needs_approval",
                "item_kind": "approval",
                "title": "Alpha approval at unfiltered index 0",
                "summary": "Must NOT be touched when scoped to beta",
                "status": "pending",
                "created_at_ms": 1,
                "updated_at_ms": 1
            },
            {
                "id": "appr-beta-1",
                "approval_id": "appr-beta-1",
                "project_slug": "beta",
                "tier": "needs_approval",
                "item_kind": "approval",
                "title": "Beta approval at unfiltered index 1",
                "summary": "Only visible card when scoped to beta",
                "status": "pending",
                "created_at_ms": 2,
                "updated_at_ms": 2
            }
        ]
    }))
    .expect("projection");
    state.apply_inbox_projection(snap, vec![], vec![], 2);
    state.active_view = ActiveView::InboxOverlay;
    state.inbox_overlay.project_scope = Some(beta);
    state.inbox_overlay.selected = 0;

    // Pressing `a` MUST approve `appr-beta-1` and NEVER `appr-alpha-0`!
    let approve_actions = state.handle_key(key(KeyCode::Char('a')));
    assert!(
        approve_actions.iter().any(|a| matches!(
            a,
            TuiAction::ApproveInbox { approval_id, .. } if approval_id == "appr-beta-1"
        )),
        "expected ApproveInbox for appr-beta-1, got: {approve_actions:?}"
    );
    assert!(
        !approve_actions.iter().any(|a| matches!(
            a,
            TuiAction::ApproveInbox { approval_id, .. } if approval_id == "appr-alpha-0"
        )),
        "must NEVER approve unfiltered index 0 appr-alpha-0"
    );

    // Pressing `d` MUST deny `appr-beta-1` and NEVER `appr-alpha-0`!
    let deny_actions = state.handle_key(key(KeyCode::Char('d')));
    assert!(
        deny_actions.iter().any(|a| matches!(
            a,
            TuiAction::DenyInbox { approval_id, .. } if approval_id == "appr-beta-1"
        )),
        "expected DenyInbox for appr-beta-1, got: {deny_actions:?}"
    );
}

#[test]
fn tui_disabled_sealed_cos_and_offline_pinned_cos_fail_closed_on_submit_composer() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let projects: Vec<epsilon_proto::ProjectRecord> = serde_json::from_value(serde_json::json!([
        {
            "slug": "vault",
            "title": "Vault",
            "kind": "area",
            "repo_path": "",
            "area_uuid": "area-vault",
            "inherit_global_mcp": false,
            "cos": {
                "enabled": false,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only"
            },
            "created_at_ms": 1,
            "updated_at_ms": 1
        },
        {
            "slug": "lab",
            "title": "Lab",
            "kind": "repo",
            "repo_path": "/tmp/lab",
            "cos": {
                "enabled": true,
                "boundary": "standard",
                "replication_scope": "mesh_wide"
            },
            "created_at_ms": 1,
            "updated_at_ms": 1
        }
    ]))
    .expect("projects");
    state.ui_model.state_mut().projects = projects;
    state.ui_model.state_mut().cos_instances.insert(
        epsilon_proto::ScopeId::from("cos.lab"),
        serde_json::from_value(serde_json::json!({
            "cos_id": "cos.lab",
            "project": "lab",
            "label": "Lab CoS",
            "boundary": "standard",
            "replication_scope": "mesh_wide",
            "enabled": true,
            "session_id": "sess-cos-lab",
            "pinned_node": "peer-lab",
            "epoch": 1
        }))
        .expect("cos summary"),
    );
    state.ui_model.state_mut().mesh_nodes = serde_json::from_value(serde_json::json!([{
        "peer_id": "peer-lab",
        "label": "Lab Box",
        "trust_tier": "owner_device",
        "is_local": false,
        "online": false
    }]))
    .expect("mesh nodes");

    // 1. Start with a stale Global CoS session, then run `/cos vault` (disabled Sealed project).
    state.ui_model.state_mut().active_session_id = Some(SessionId::from("sess-global-cos"));
    state.composer.set_text("/cos vault");
    let _ = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        state.active_session_id().cloned(),
        None,
        "/cos <disabled> must clear stale active_session_id"
    );

    // Submitting a Sealed prompt MUST fail closed: preserve draft, emit ZERO actions
    // (never LaunchChiefOfStaff or SendPrompt!).
    state.composer.set_text("Private vault secret");
    let vault_actions = state.handle_key(key(KeyCode::Enter));
    assert!(
        vault_actions.is_empty(),
        "disabled Sealed project must fail closed with zero actions, got: {vault_actions:?}"
    );
    assert_eq!(state.composer.text(), "Private vault secret");
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("/cos vault enable"))
    );

    // 2. Switch to `/cos lab` (enabled, pinned to offline Lab Box) and submit ->
    //    MUST preserve draft and emit ZERO SendPrompt actions!
    state.composer.set_text("/cos lab");
    let _ = state.handle_key(key(KeyCode::Enter));
    state.composer.set_text("Unsent offline lab draft");
    let lab_actions = state.handle_key(key(KeyCode::Enter));
    assert!(
        lab_actions.is_empty(),
        "offline pinned cos.lab must emit zero SendPrompt actions, got: {lab_actions:?}"
    );
    assert_eq!(state.composer.text(), "Unsent offline lab draft");
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("offline") || m.contains("read-only"))
    );
}

#[tokio::test]
async fn pr5_canonical_slash_commands_send_digest_branches_spawn_and_retired_user_agent() {
    use epsilon_proto::{
        AgentDisposition, AgentId, AgentNode, BoardBinding, MESH_COS_SCOPE_ID, MemberFaultCounters,
        PrivacyBoundary, ReplicationScope, ScopeId, ScopePolicy, WorkspaceMode,
    };
    use epsilon_tui::{AgentTreeNavRow, SessionsNavigatorMode, TuiTransport, dispatch_action};

    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::with_connection_status(transport.status());

    // 1. `/user-agent` is retired; `/cos` forwards cleanly to `/` Root node.
    type_text(&mut state, "/user-agent");
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Unknown slash command: /user-agent"))
    );

    // 2. `/send <target> --no-wait --mode steer <msg>` -> `agent.send` RPC.
    type_text(
        &mut state,
        "/send /atlas/coord --no-wait --mode steer Ship PR 5",
    );
    let send_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        send_actions,
        vec![TuiAction::SendToAgent {
            target: "/atlas/coord".to_owned(),
            prompt: "Ship PR 5".to_owned(),
            mode: Some("steer".to_owned()),
            wait: false,
        }]
    );
    let send_fut = dispatch_action(&transport, &mut state, send_actions[0].clone());
    let send_rpc = tokio::spawn(async move {
        let req = handle.rpc_rx.recv().await.expect("agent.send rpc");
        assert_eq!(req.method, "agent.send");
        assert_eq!(req.params["target"], "/atlas/coord");
        assert_eq!(req.params["prompt"], "Ship PR 5");
        assert_eq!(req.params["mode"], "steer");
        assert_eq!(req.params["wait"], false);
        let _ = req
            .reply
            .send(Ok(json!({ "route": "direct", "reply": "Queued PR 5" })));
        handle
    });
    assert!(!send_fut.await);
    let mut handle = send_rpc.await.expect("send_rpc join");
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Queued PR 5"))
    );

    // 3. `/digest /atlas --project atlas` -> `agent.digest` RPC.
    type_text(&mut state, "/digest /atlas --project atlas");
    let digest_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        digest_actions,
        vec![TuiAction::RequestAgentDigest {
            target: Some("/atlas".to_owned()),
            project: Some(ProjectSlug::from("atlas")),
        }]
    );
    let digest_fut = dispatch_action(&transport, &mut state, digest_actions[0].clone());
    let digest_rpc = tokio::spawn(async move {
        let req = handle.rpc_rx.recv().await.expect("agent.digest rpc");
        assert_eq!(req.method, "agent.digest");
        assert_eq!(req.params["target"], "/atlas");
        assert_eq!(req.params["project"], "atlas");
        let _ = req.reply.send(Ok(json!({
            "path": "/atlas",
            "counts": { "total": 3, "working": 2 },
            "open_approvals": 1,
            "open_questions": 0
        })));
        handle
    });
    assert!(!digest_fut.await);
    let mut handle = digest_rpc.await.expect("digest_rpc join");
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("3 node(s)") && m.contains("2 working"))
    );

    // 4. `/spawn` with `--parent`, `--memory`, `--privacy sealed`, `--new-board` -> `agent.spawn`.
    type_text(
        &mut state,
        "/spawn reviewer --parent /atlas --project atlas --workspace worktree --skill builtin:self-reflect --memory --privacy sealed --new-board --persistent --brief Verify tree",
    );
    let spawn_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(spawn_actions.len(), 1);
    let spawn_fut = dispatch_action(&transport, &mut state, spawn_actions[0].clone());
    let spawn_rpc = tokio::spawn(async move {
        let req = handle.rpc_rx.recv().await.expect("agent.spawn rpc");
        assert_eq!(req.method, "agent.spawn");
        assert_eq!(req.params["parent"], "/atlas");
        assert_eq!(req.params["name"], "reviewer");
        assert_eq!(req.params["privacy"], "sealed");
        assert_eq!(req.params["has_memory"], true);
        assert_eq!(req.params["new_board"], true);
        assert_eq!(req.params["persistent"], true);
        let _ = req.reply.send(Ok(json!({ "ok": true })));
        handle
    });
    assert!(!spawn_fut.await);
    let mut handle = spawn_rpc.await.expect("spawn_rpc join");

    // 5. `/tree` -> opens unified recursive `AgentTree` navigator and hydrates canonical `"nodes"`.
    let make_node = |id: &str,
                     parent: Option<&str>,
                     slug: &str,
                     label: &str,
                     sid: &str,
                     privacy: PrivacyBoundary,
                     disp: AgentDisposition,
                     has_memory: bool,
                     board: Option<&str>| AgentNode {
        id: AgentId::new(id).expect("id"),
        slug: slug.to_owned(),
        parent_id: parent.map(|p| AgentId::new(p).expect("pid")),
        session_id: SessionId::from(sid),
        label: label.to_owned(),
        project: Some(ProjectSlug::from("atlas")),
        privacy,
        replication: ReplicationScope::default(),
        single_voice: false,
        policy: ScopePolicy::default(),
        model: ModelConfig::new("gemini-2.5-pro"),
        workspace_mode: WorkspaceMode::Worktree,
        workspace_path: "/tmp/atlas".to_owned(),
        branch: None,
        direnv_mode: None,
        shared_cached_content: None,
        has_memory,
        boot_skills: vec![],
        board: board.map(|b| BoardBinding {
            board_scope_id: ScopeId::new(b).expect("scope"),
            handle: slug.to_owned(),
            last_board_seq: 0,
        }),
        disposition: disp,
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
    };
    let root_node = make_node(
        MESH_COS_SCOPE_ID,
        None,
        "root",
        "Root CoS",
        "sess-root",
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
        true,
        None,
    );
    let child_node = make_node(
        "ag-atlas-coord",
        Some(MESH_COS_SCOPE_ID),
        "atlas",
        "Atlas Lead",
        "sess-atlas",
        PrivacyBoundary::Sealed,
        AgentDisposition::Working,
        true,
        Some("board.atlas"),
    );

    type_text(&mut state, "/tree");
    let tree_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(tree_actions, vec![TuiAction::AgentTree { swarm_id: None }]);
    assert_eq!(state.active_view, ActiveView::SessionsOverlay);
    assert_eq!(
        state.sessions_overlay.mode,
        SessionsNavigatorMode::AgentTree
    );

    let tree_fut = dispatch_action(&transport, &mut state, tree_actions[0].clone());
    let tree_rpc = tokio::spawn(async move {
        let req = handle.rpc_rx.recv().await.expect("agent.tree rpc");
        assert_eq!(req.method, "agent.tree");
        let _ = req.reply.send(Ok(json!({
            "roots": [],
            "nodes": [
                { "node": root_node, "path": "/" },
                { "node": child_node, "path": "/atlas" }
            ]
        })));
        handle
    });
    assert!(!tree_fut.await);
    let mut handle = tree_rpc.await.expect("tree_rpc join");

    let rows = state.agent_tree_nav_rows();
    assert!(matches!(
        &rows[0],
        AgentTreeNavRow::Node { view, .. } if view.path == "/"
    ));
    assert!(matches!(
        &rows[1],
        AgentTreeNavRow::Node { view, .. } if view.path == "/atlas"
    ));

    let screen = render_to_string(&state, 120, 20);
    assert!(screen.contains("AgentTree (/tree)"));
    assert!(screen.contains("Root CoS"));
    assert!(screen.contains("Atlas Lead"));
    assert!(screen.contains("[/atlas]"));
    assert!(screen.contains("[Sealed]"));
    assert!(screen.contains("[MEM]"));
    assert!(screen.contains("[BOARD]"));

    // Collapse root via Space -> hides `/atlas` child!
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    let collapsed_rows = state.agent_tree_nav_rows();
    assert!(
        !collapsed_rows
            .iter()
            .any(|r| matches!(r, AgentTreeNavRow::Node { view, .. } if view.path == "/atlas"))
    );

    // Expand root via Right, navigate Down to `/atlas`, press Enter -> switches session + sets active_agent_id!
    assert!(state.handle_key(key(KeyCode::Right)).is_empty());
    assert!(state.handle_key(key(KeyCode::Down)).is_empty());
    let open_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        open_actions,
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-atlas"),
        }]
    );

    // 6. `/branches` with active AgentNode -> emits canonical `agent.branches` RPC!
    type_text(&mut state, "/branches");
    let branch_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        branch_actions,
        vec![TuiAction::AgentBranches {
            target: Some("/atlas".to_owned()),
        }]
    );
    let br_fut = dispatch_action(&transport, &mut state, branch_actions[0].clone());
    let br_rpc = tokio::spawn(async move {
        let req = handle.rpc_rx.recv().await.expect("agent.branches rpc");
        assert_eq!(req.method, "agent.branches");
        assert_eq!(req.params["target"], "/atlas");
        let _ = req.reply.send(Ok(json!({
            "path": "/atlas",
            "entries": [],
            "head_id": null
        })));
        handle
    });
    assert!(!br_fut.await);
    let _handle = br_rpc.await.expect("br_rpc join");
    assert_eq!(state.active_view, ActiveView::TreeOverlay);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Branches for /atlas"))
    );
}
