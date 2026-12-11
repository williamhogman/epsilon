use std::collections::BTreeMap;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use epsilon_proto::{
    AssistantPart, BoardMessage, CoreTool, DaemonEvent, EntryId, EntryKind, EventEnvelope,
    EventScope, ImageAttachment, MemberState, ModelConfig, PromptMode, SessionEntry, SessionId,
    SessionMeta, SessionState, StreamChannel, SwarmId, SwarmMember, SwarmRoster, SystemNoticeKind,
    TaskId, TaskInfo, TaskState, ThinkingLevel, TokenUsage, ToolCall, ToolResult, WorkspaceMode,
};
use epsilon_tui::{
    ActiveView, AppState, ChannelTransport, ConnectionStatus, ConnectionTarget, PromptTemplate,
    SessionSnapshot, SessionSummary, SwarmSnapshot, TranscriptItem, TuiAction, render,
    run_tui_loop,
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
            last_board_seq: 2,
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
            last_board_seq: 2,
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
            last_board_seq: 1,
        },
    );

    SwarmSnapshot {
        roster: SwarmRoster {
            swarm_id: swarm_id.clone(),
            title: "Milestone 1 Build".to_owned(),
            base_repo_path: "/work/epsilon".to_owned(),
            members,
            stall_timeout_ms: Some(300_000),
            created_at_ms: 1_000,
        },
        board: vec![
            BoardMessage {
                seq: 1,
                swarm_id: swarm_id.clone(),
                from: "coordinator".to_owned(),
                mentions: vec!["worker-a".to_owned()],
                body: "@worker-a please implement the ratatui renderer".to_owned(),
                ts_ms: 1_100,
            },
            BoardMessage {
                seq: 2,
                swarm_id,
                from: "worker-a".to_owned(),
                mentions: vec!["coordinator".to_owned()],
                body: "@coordinator renderer green on TestBackend".to_owned(),
                ts_ms: 1_200,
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
                    },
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
    assert_eq!(state.transcript.len(), 4);
    assert_eq!(state.token_usage.total_tokens, 180);
    assert_eq!(state.token_usage.cached_tokens, 40);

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

    match &state.transcript[0] {
        TranscriptItem::AssistantTurn(turn) => assert_eq!(turn.text, "Hello world!"),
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
            },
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
    assert_eq!(state.transcript.len(), 1);
    assert!(matches!(
        &state.transcript[0],
        TranscriptItem::UserMessage { text, .. } if text == "caught up after long sleep"
    ));
}

#[test]
fn dual_steering_followup_and_multiline_composer_pr10() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.active_session_id = Some(SessionId::from("sess-steer"));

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
    state.session_state = SessionState::RunningTool;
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
    state.session_state = SessionState::Idle;
    assert_eq!(state.handle_key(ctrl('c')), vec![TuiAction::Quit]);
}

#[test]
fn slash_commands_and_prompt_templates() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.active_session_id = Some(SessionId::from("sess-cmd"));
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
            },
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
        },
        SessionEntry {
            id: EntryId::from("e2a"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 30,
            kind: EntryKind::UserMessage {
                text: "Try approach A".to_owned(),
                mode: PromptMode::Normal,
            },
        },
        SessionEntry {
            id: EntryId::from("e2b"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 40,
            kind: EntryKind::UserMessage {
                text: "Try approach B".to_owned(),
                mode: PromptMode::Normal,
            },
        },
        SessionEntry {
            id: EntryId::from("e3b"),
            parent_id: Some(EntryId::from("e2b")),
            ts_ms: 50,
            kind: EntryKind::Compaction {
                summary: "Compacted B".to_owned(),
                replaces_through_id: EntryId::from("e2b"),
            },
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
    assert_eq!(state.transcript.len(), 4);

    // Open /tree overlay.
    type_text(&mut state, "/tree");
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
    assert!(tree_screen.contains("Session Tree (/tree)"));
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
    assert_eq!(state.transcript.len(), 3);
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
            message: BoardMessage {
                seq: 3,
                swarm_id: SwarmId::from("sw-42"),
                from: "worker-b".to_owned(),
                mentions: vec!["worker-a".to_owned()],
                body: "@worker-a integration tests ready".to_owned(),
                ts_ms: 1_300,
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
    assert!(swarm_screen.contains("coordinator"));
    assert!(swarm_screen.contains("worker-a"));
    assert!(swarm_screen.contains("worker-b"));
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

    // Move cursor to worker-a (index 1, after coordinator) and press Enter to jump to worker transcript.
    state.handle_key(key(KeyCode::Down));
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
    state.active_session_id = Some(SessionId::from("sess-1"));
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

    let screen = render_to_string(&state, 100, 20);
    assert!(screen.contains("Sessions (/sessions)"));
    assert!(screen.contains("sess-1"));
    assert!(screen.contains("Refactor Daemon"));
    assert!(screen.contains("[swarm:sw-9]"));
    assert!(screen.contains("[streaming]"));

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
                },
            },
            SessionEntry {
                id: EntryId::from("e2"),
                parent_id: Some(EntryId::from("e1")),
                ts_ms: 2,
                kind: EntryKind::Cancelled {
                    reason: Some("user pressed esc".to_owned()),
                },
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
    initial.active_session_id = Some(SessionId::from("sess-run"));
    initial.session_meta = Some(sample_meta("sess-run", None, None));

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

    // 3. Simulate SSH drop -> Reconnecting -> Connected; runner must auto-resubscribe with after_seq = 1.
    handle.set_status(ConnectionStatus::reconnecting(target.clone(), 1, None));
    handle.set_status(ConnectionStatus::connected(target));

    let sub_call = handle
        .rpc_rx
        .recv()
        .await
        .expect("receive events.subscribe after reconnect");
    assert_eq!(sub_call.method, "events.subscribe");
    assert_eq!(sub_call.params["after_seq"], 1);
    let _ = sub_call.reply.send(Ok(json!({ "ok": true })));

    // 4. Quit via Ctrl+Q.
    input_tx.send(Event::Key(ctrl('q'))).expect("send ctrl+q");

    let final_state = loop_task
        .await
        .expect("join loop task")
        .expect("run_tui_loop ok");
    assert_eq!(final_state.active_session_last_seq(), 1);
    assert!(final_state.connection_status.is_connected());
    assert!(matches!(
        final_state.transcript.first(),
        Some(TranscriptItem::AssistantTurn(turn)) if turn.text == "pong from daemon"
    ));
}
