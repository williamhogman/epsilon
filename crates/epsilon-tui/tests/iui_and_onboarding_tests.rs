//! Wave 2 Thin TUI Renderer tests for Intelligent UI (`:::ui`, ADR 0026) and
//! Onboarding Stage 0–3 + QR Mobile Pairing (`UiModel::onboarding_view()`, ADR 0025).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use epsilon_proto::{
    AssistantPart, DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope,
    InboxProjectionSnapshot, ModelConfig, SessionEntry, SessionId, SessionMeta, SessionState,
    UserAgentPlacement, UserAgentRecord,
};
use epsilon_tui::{
    ActiveView, AppState, AssistantTurnView, ChannelTransport, ConnectionStatus, ConnectionTarget,
    OnboardingFocusField, OnboardingSection, SessionSnapshot, TuiAction, WebTranscriptItem,
    dispatch_action, render,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn alt(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::ALT)
}

fn shift(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::SHIFT)
}

fn ctrl(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::CONTROL)
}

fn type_text(state: &mut AppState, text: &str) {
    for c in text.chars() {
        let actions = state.handle_key(key(KeyCode::Char(c)));
        assert!(
            actions.is_empty(),
            "typing '{c}' should not emit RPC action"
        );
    }
}

fn render_to_string(state: &AppState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| render(frame, state))
        .expect("draw frame");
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

fn assert_panic_free_all_sizes(state: &AppState) {
    for (w, h) in [(0, 0), (20, 6), (80, 24), (160, 50)] {
        let _ = render_to_string(state, w, h);
    }
}

fn sample_meta(session_id: &str) -> SessionMeta {
    SessionMeta {
        session_id: SessionId::from(session_id),
        project_key: "epsilon".to_owned(),
        title: Some("Wave 2 Test".to_owned()),
        workspace_path: "/tmp/epsilon-wave2".to_owned(),
        model: ModelConfig::new("gemini-2.5-pro"),
        created_at_ms: 1_000,
        head_id: Some(EntryId::from("e-1")),
        swarm_id: None,
        agent_name: None,
        is_reflector: false,
        direnv_mode: None,
    }
}

fn assistant_snapshot(session_id: &str, entry_id: &str, text: &str) -> SessionSnapshot {
    let mut meta = sample_meta(session_id);
    meta.head_id = Some(EntryId::from(entry_id));
    let entry = SessionEntry {
        id: EntryId::from(entry_id),
        parent_id: None,
        ts_ms: 1_500,
        idempotency_key: None,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: text.to_owned(),
                thought_signature: None,
            }],
            usage: None,
            finish_reason: Some("stop".to_owned()),
        },
    };
    SessionSnapshot {
        meta,
        state: SessionState::Idle,
        entries: vec![entry.clone()],
        tree_entries: vec![entry],
        running_tasks: vec![],
        last_seq: 1,
        prompt_templates: vec![],
    }
}

#[test]
fn iui_renders_all_primitives_inline_without_raw_fences_and_panic_free_at_all_sizes() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let rich_msg = r#"Here is the deployment report:

:::ui id="dash" title="Release Overview"
---js
const [enabled, setEnabled] = useState(true);
const [level, setLevel] = useState(40);
const [tab, setTab] = useState("Overview");
const [env, setEnv] = useState("prod");
const [note, setNote] = useState("ready");
const [clicks, setClicks] = useState(1);
function bump() { setClicks(clicks + 1); }
---
<Card title="Deploy Dashboard" subtitle="Wave 2 Status" variant="info">
  <Row>
    <Badge label="PASS" variant="success" />
    <Metric label="Clicks" value={clicks} trend="up" delta="+1" />
    <FileChip path="crates/epsilon-tui/src/render.rs" line={42} />
  </Row>
  <Divider label="Details" />
  <Tabs options={["Overview", "Metrics"]} value={tab} onChange={setTab} />
  <Grid columns={2}>
    <Text variant="callout" value="All checks green" />
    <Box title="Progress" progress={75} />
  </Grid>
  <Table columns={["Crate", "Status"]} rows={[["epsilon-tui", "OK"], ["epsilon-ui-model", "OK"]]} />
  <Diff mode="unified" title="render.rs" before="old_line" after="new_line" />
  <Code language="rust" showLineNumbers={true} code="fn ok() -> bool { true }" />
  <Chart type="bar" title="Latency" data={[{label: "p50", value: 12}, {label: "p99", value: 45}]} />
  <Chart type="sparkline" title="Trend" data={[1, 3, 2, 6, 8]} />
  <Tree nodes={[{label: "crates", children: [{label: "epsilon-tui"}]}]} />
  <Timeline items={[{title: "Build", status: "done"}, {title: "Verify", status: "active"}]} />
  <Image alt="Architecture" src="arch.png" />
  <Collapsible title="Extra Controls" defaultOpen={true}>
    <Stack>
      <Button label="Increment" variant="primary" onClick={bump} />
      <Toggle label="Auto-deploy" checked={enabled} onChange={setEnabled} />
      <Checkbox label="Confirm" checked={enabled} onChange={setEnabled} />
      <Slider label="Rollout" min={0} max={100} step={10} value={level} onChange={setLevel} />
      <Select label="Target" options={["dev", "staging", "prod"]} value={env} onChange={setEnv} />
      <Input label="Note" value={note} onChange={setNote} />
    </Stack>
  </Collapsible>
</Card>
:::

Done!"#;

    state.apply_session_snapshot(assistant_snapshot("sess-iui", "e-iui-1", rich_msg));

    // Must render cleanly at all required terminal sizes with zero panics.
    assert_panic_free_all_sizes(&state);

    let out = render_to_string(&state, 160, 60);
    assert!(
        !out.contains(":::ui"),
        "raw :::ui fence must never appear in rendered output:\n{out}"
    );
    assert!(
        !out.contains("---js"),
        "raw ---js fence must never appear in rendered output:\n{out}"
    );
    assert!(
        out.contains("Here is the deployment report:"),
        "intro markdown missing:\n{out}"
    );
    assert!(
        out.contains("Deploy Dashboard"),
        "Card title missing:\n{out}"
    );
    assert!(out.contains("[PASS]"), "Badge missing:\n{out}");
    assert!(out.contains("Clicks: 1"), "Metric value missing:\n{out}");
    assert!(out.contains("render.rs"), "FileChip missing:\n{out}");
    assert!(out.contains("Overview"), "Tabs missing:\n{out}");
    assert!(out.contains("epsilon-tui"), "Table row missing:\n{out}");
    assert!(
        out.contains("- old_line") && out.contains("+ new_line"),
        "Diff missing:\n{out}"
    );
    assert!(
        out.contains("fn ok() -> bool"),
        "Code block missing:\n{out}"
    );
    assert!(
        out.contains("p50") && out.contains("█"),
        "Bar chart missing:\n{out}"
    );
    assert!(
        out.contains("Trend (sparkline)"),
        "Sparkline chart missing:\n{out}"
    );
    assert!(out.contains("Increment"), "Button missing:\n{out}");
    assert!(out.contains("Auto-deploy"), "Toggle missing:\n{out}");
    assert!(out.contains("Rollout"), "Slider missing:\n{out}");
    assert!(out.contains("Target"), "Select missing:\n{out}");
    assert!(out.contains("Note"), "Input missing:\n{out}");
    assert!(out.contains("Done!"), "outro markdown missing:\n{out}");
}

#[test]
fn iui_keyboard_focus_navigation_reactive_updates_filechip_and_non_canceling_esc() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let interactive_msg = r#":::ui id="ctrl" title="Controls"
---js
const [count, setCount] = useState(1);
const [flag, setFlag] = useState(false);
const [sliderVal, setSliderVal] = useState(20);
const [env, setEnv] = useState("dev");
function bump() { setCount(count + 1); }
---
<Card title="Reactive">
  <Metric label="Count" value={count} />
  <Button label="Bump" onClick={bump} />
  <Toggle label="Flag" checked={flag} onChange={setFlag} />
  <Slider label="Scale" min={0} max={100} step={10} value={sliderVal} onChange={setSliderVal} />
  <Select label="Env" options={["dev", "staging", "prod"]} value={env} onChange={setEnv} />
  <FileChip path="crates/epsilon-tui/src/iui_render.rs" />
</Card>
:::"#;

    state.apply_session_snapshot(assistant_snapshot("sess-react", "e-react", interactive_msg));

    // 1. Alt+G enters IUI focus on the first control (Button "Bump").
    assert!(state.handle_key(alt(KeyCode::Char('g'))).is_empty());
    assert!(state.iui_focus.active);
    let focused_render = render_to_string(&state, 100, 30);
    assert!(
        focused_render.contains("▶ [ Bump ] ◀"),
        "expected focus ring around Button:\n{focused_render}"
    );
    assert!(
        focused_render.contains("[IUI Focus 1/5]"),
        "expected IUI focus progress indicator:\n{focused_render}"
    );

    // 2. Enter activates Button -> reactive UiModel state updates Count from 1 -> 2!
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    let after_bump = render_to_string(&state, 100, 30);
    assert!(
        after_bump.contains("Count: 2"),
        "Button Enter must reactively update Metric through UiModel:\n{after_bump}"
    );

    // 3. Tab -> Toggle, Space toggles Flag false -> true!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    let after_toggle = render_to_string(&state, 100, 30);
    assert!(
        after_toggle.contains("[● ON ] Flag"),
        "Toggle Space must flip state to ON:\n{after_toggle}"
    );

    // 4. Tab -> Slider, Right increases 20 -> 30!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Right)).is_empty());
    let after_slider = render_to_string(&state, 100, 30);
    assert!(
        after_slider.contains("30 / 100"),
        "Slider Right must increment value by step:\n{after_slider}"
    );

    // 5. Tab -> Select, Right cycles "dev" -> "staging", Shift+Tab goes back to Slider, F6 advances!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Right)).is_empty());
    let after_select = render_to_string(&state, 100, 30);
    assert!(
        after_select.contains("Env: ‹ staging ›"),
        "Select Right must cycle option:\n{after_select}"
    );
    assert!(state.handle_key(shift(KeyCode::BackTab)).is_empty());
    assert_eq!(state.iui_focus_progress(), Some((3, 5)));
    assert!(state.handle_key(key(KeyCode::F(6))).is_empty());
    assert_eq!(state.iui_focus_progress(), Some((4, 5)));

    // 6. CRITICAL: Esc exits IUI focus WITHOUT canceling an active turn!
    state.ui_model.state_mut().session_state = SessionState::Streaming;
    let esc_actions = state.handle_key(key(KeyCode::Esc));
    assert!(
        esc_actions.is_empty(),
        "Esc in IUI focus must NOT cancel an active turn, got: {esc_actions:?}"
    );
    assert!(!state.iui_focus.active);

    // Now that IUI focus is inactive, Esc DOES cancel the active turn as before!
    let cancel_actions = state.handle_key(key(KeyCode::Esc));
    assert_eq!(
        cancel_actions,
        vec![TuiAction::Cancel {
            session_id: Some(SessionId::from("sess-react")),
        }]
    );
    state.ui_model.state_mut().session_state = SessionState::Idle;

    // 7. Activating FileChip opens ArtifactsOverlay cleanly!
    assert!(state.handle_key(key(KeyCode::F(6))).is_empty());
    for _ in 0..4 {
        assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    }
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(state.active_view, ActiveView::ArtifactsOverlay);
    assert!(
        state
            .artifacts_overlay
            .selected_item()
            .is_some_and(|it| it.filename == "iui_render.rs")
    );
}

#[test]
fn iui_streaming_and_html_sandbox_safe_terminal_notice() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_session_snapshot(SessionSnapshot {
        meta: sample_meta("sess-stream"),
        state: SessionState::Streaming,
        entries: vec![],
        tree_entries: vec![],
        running_tasks: vec![],
        last_seq: 0,
        prompt_templates: vec![],
    });

    // Stream a Tier-3 HtmlSandbox block via TurnTextDelta -> TurnCompleted.
    let sid = SessionId::from("sess-stream");
    let html_block = "Preview:\n:::ui html title=\"Interactive Map\"\n<script>alert('xss')</script><div>Map</div>\n:::";
    state.apply_event(EventEnvelope {
        scope: EventScope::Session(sid.clone()),
        seq: 1,
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: html_block.to_owned(),
        },
    });

    let mid_stream = render_to_string(&state, 90, 24);
    assert!(
        mid_stream.contains("HTML Sandbox · Terminal Safe"),
        "HtmlSandbox must show safe terminal notice during streaming:\n{mid_stream}"
    );
    assert!(
        !mid_stream.contains("<script>"),
        "HtmlSandbox must NEVER execute or render raw script tags:\n{mid_stream}"
    );
    assert!(!mid_stream.contains(":::ui html"));

    state.apply_event(EventEnvelope {
        scope: EventScope::Session(sid.clone()),
        seq: 2,
        event: DaemonEvent::TurnCompleted {
            session_id: sid,
            entry_id: EntryId::from("e-html-1"),
            usage: None,
        },
    });

    assert_panic_free_all_sizes(&state);
    let finalized = render_to_string(&state, 90, 24);
    assert!(finalized.contains("HTML sandbox does not execute in terminal"));
}

#[test]
fn onboarding_stage0_offline_banner_and_never_false_green_all_clear() {
    let mut state = AppState::with_connection_status(ConnectionStatus::disconnected(
        ConnectionTarget::Local,
        Some("socket refused".to_owned()),
    ));

    assert_panic_free_all_sizes(&state);
    let transcript_view = render_to_string(&state, 100, 24);
    assert!(
        transcript_view.contains("Disconnected from local")
            && transcript_view.contains("epsilon daemon"),
        "offline banner must show disconnected status and CLI hint:\n{transcript_view}"
    );
    assert!(
        transcript_view.contains("Daemon offline"),
        "empty transcript must show Daemon offline:\n{transcript_view}"
    );
    assert!(
        !transcript_view.contains("All clear"),
        "offline transcript must NEVER claim All clear:\n{transcript_view}"
    );

    // Open Attention Inbox while offline -> MUST NOT render false-green "All clear"!
    let _ = state.handle_key(alt(KeyCode::Char('i')));
    assert_eq!(state.active_view, ActiveView::InboxOverlay);
    assert_panic_free_all_sizes(&state);
    let inbox_view = render_to_string(&state, 100, 24);
    assert!(
        inbox_view.contains("Daemon offline"),
        "offline Inbox must show Daemon offline:\n{inbox_view}"
    );
    assert!(
        !inbox_view.contains("All clear"),
        "offline Inbox must NEVER show false-green All clear:\n{inbox_view}"
    );
}

#[tokio::test]
async fn onboarding_stage1_masked_api_key_save_verify_and_reload_config() {
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_daemon_info_json(json!({
        "default_model": "gemini-2.5-pro",
        "model_configured": false,
        "model_auth_error": "missing GEMINI_API_KEY",
        "env_file_path": "/tmp/daemon.env",
        "env_file_loaded": false,
        "providers": {
            "gemini": { "configured": false, "error": "missing key" },
            "openai": { "configured": false, "error": "missing key" }
        }
    }));

    // Calm Stage 1 setup hint renders without trapping composer.
    let empty_transcript = render_to_string(&state, 100, 24);
    assert!(
        empty_transcript.contains("Connect a model provider")
            && empty_transcript.contains("/onboarding"),
        "Stage 1 empty transcript must show calm setup hint:\n{empty_transcript}"
    );

    // /onboarding opens OnboardingOverlay on Stage 1.
    type_text(&mut state, "/onboarding");
    let _ = state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::OnboardingOverlay);
    assert_eq!(
        state.onboarding_overlay.focus,
        OnboardingFocusField::ApiKeyInput
    );

    // Type secret API key -> MUST be strictly masked with `*` and NEVER leaked!
    let secret = "sk-top-secret-key-987654";
    type_text(&mut state, secret);
    assert_panic_free_all_sizes(&state);
    let rendered = render_to_string(&state, 100, 28);
    assert!(
        rendered.contains(&"*".repeat(secret.len())),
        "API key input must render '*' masking:\n{rendered}"
    );
    assert!(
        !rendered.contains(secret),
        "plaintext API key must NEVER appear in rendered frame:\n{rendered}"
    );
    assert!(
        !format!("{:?}", state.onboarding_overlay).contains(secret),
        "plaintext API key must NEVER appear in Debug output"
    );

    // Press Enter -> dispatches `daemon.configure_provider` via ModelRpc and immediately clears buffer!
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(
        state.onboarding_overlay.api_key_char_len(),
        0,
        "API key buffer must be cleared immediately on submit"
    );
    assert_eq!(actions.len(), 1);
    let TuiAction::ModelRpc {
        ref method,
        ref params,
        ..
    } = actions[0]
    else {
        panic!("expected ModelRpc for ConfigureProviderKeys, got {actions:?}");
    };
    assert_eq!(method, "daemon.configure_provider");
    assert_eq!(params["gemini_api_key"], secret);

    // Execute RPC + chained daemon.info through dispatch_action!
    let server = tokio::spawn(async move {
        let req1 = handle.rpc_rx.recv().await.expect("configure_provider");
        assert_eq!(req1.method, "daemon.configure_provider");
        let _ = req1.reply.send(Ok(json!({
            "model_configured": true,
            "default_model": "gemini-2.5-pro",
            "providers": {
                "gemini": { "configured": true },
                "openai": { "configured": false }
            }
        })));
        let req2 = handle.rpc_rx.recv().await.expect("follow-up daemon.info");
        assert_eq!(req2.method, "daemon.info");
        let _ = req2.reply.send(Ok(json!({
            "default_model": "gemini-2.5-pro",
            "model_configured": true,
            "env_file_path": "/tmp/daemon.env",
            "env_file_loaded": true,
            "providers": {
                "gemini": { "configured": true },
                "openai": { "configured": false }
            }
        })));
        // Also handle /reload-config below!
        let req3 = handle.rpc_rx.recv().await.expect("reload_config");
        assert_eq!(req3.method, "daemon.reload_config");
        let _ = req3.reply.send(Ok(json!({ "model_configured": true })));
        let req4 = handle
            .rpc_rx
            .recv()
            .await
            .expect("reload follow-up daemon.info");
        assert_eq!(req4.method, "daemon.info");
        let _ = req4.reply.send(Ok(json!({ "model_configured": true })));
    });

    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    assert!(
        state.ui_model.onboarding_view().ready_for_turns,
        "ConfigureProviderKeys response must update UiModel readiness"
    );

    // Close overlay, run /reload-config -> dispatches ReloadDaemonConfig!
    let _ = state.handle_key(key(KeyCode::Esc));
    assert_eq!(state.active_view, ActiveView::Transcript);
    type_text(&mut state, "/reload-config");
    let reload_actions = state.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        reload_actions.first(),
        Some(TuiAction::ModelRpc { method, .. }) if method == "daemon.reload_config"
    ));
    for act in reload_actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    server.await.expect("server task completed");
}

#[tokio::test]
async fn onboarding_stage2_register_project_and_day1_cos_composer_auto_init() {
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_daemon_info_json(json!({
        "default_model": "gemini-2.5-pro",
        "model_configured": true,
        "projects_count": 0
    }));

    // 1. /project-add dispatches project.create via UiIntent::RegisterFirstProject.
    type_text(&mut state, "/project-add demo /tmp/demo DemoRepo");
    let reg_actions = state.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        reg_actions.first(),
        Some(TuiAction::ModelRpc { method, params, .. })
            if method == "project.create"
                && params["slug"] == "demo"
                && params["repo_path"] == "/tmp/demo"
                && params["title"] == "DemoRepo"
    ));

    // 2. Day-1 composer with active_session_id == None auto-initializes Chief of Staff!
    assert!(state.active_session_id().is_none());
    type_text(&mut state, "Plan my Day 1 roadmap");
    let cos_actions = state.handle_key(key(KeyCode::Enter));
    assert!(
        matches!(
            cos_actions.first(),
            Some(TuiAction::ModelRpc { method, .. }) if method == "user_agent.init"
        ),
        "Day-1 prompt with no active session must auto-init Chief of Staff, got: {cos_actions:?}"
    );

    let server = tokio::spawn(async move {
        let init_req = handle.rpc_rx.recv().await.expect("user_agent.init");
        assert_eq!(init_req.method, "user_agent.init");
        let ua_record = UserAgentRecord {
            session_id: SessionId::from("sess-cos-1"),
            placement: UserAgentPlacement::Pinned {
                server_id: "local".to_owned(),
            },
            epoch: 1,
            home_dir: "/tmp/epsilon-wave2".to_owned(),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: 1_000,
            updated_at_ms: 2_000,
        };
        let _ = init_req.reply.send(Ok(json!({
            "initialized": true,
            "user_agent": ua_record,
        })));

        let mut saw_open = false;
        let mut saw_subscribe = false;
        let mut saw_prompt = false;
        while let Some(req) = handle.rpc_rx.recv().await {
            match req.method.as_str() {
                "session.open" => {
                    saw_open = true;
                    let _ = req.reply.send(Ok(json!({
                        "meta": sample_meta("sess-cos-1"),
                        "state": "idle",
                        "entries": [],
                        "tree_entries": [],
                        "running_tasks": [],
                        "last_seq": 0
                    })));
                }
                "events.subscribe" => {
                    if serde_json::from_value::<EventScope>(req.params["scope"].clone()).ok()
                        == Some(EventScope::Session(SessionId::from("sess-cos-1")))
                    {
                        saw_subscribe = true;
                    }
                    let _ = req.reply.send(Ok(json!({ "subscribed": true })));
                }
                "session.prompt" => {
                    saw_prompt = true;
                    assert_eq!(req.params["session_id"], "sess-cos-1");
                    assert_eq!(req.params["text"], "Plan my Day 1 roadmap");
                    let _ = req.reply.send(Ok(json!({ "ok": true })));
                }
                _ => {
                    let _ = req.reply.send(Ok(json!({ "ok": true })));
                }
            }
        }
        assert!(
            saw_open,
            "expected chained session.open after user_agent.init"
        );
        assert!(
            saw_subscribe,
            "expected chained events.subscribe for sess-cos-1 after user_agent.init"
        );
        assert!(
            saw_prompt,
            "expected chained session.prompt with initial Day-1 prompt"
        );
    });

    for act in cos_actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    drop(transport);
    server.await.expect("cos auto-init server ok");
    assert_eq!(
        state.active_session_id().cloned(),
        Some(SessionId::from("sess-cos-1"))
    );
}

#[tokio::test]
async fn onboarding_stage3_pair_command_renders_utf8_qr_and_controls() {
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let mut state = AppState::new(ConnectionTarget::Local);
    state.tick(10_000);

    // /pair opens OnboardingOverlay Stage 3 and dispatches StartMobilePairingV3 with include_qr_utf8: true!
    type_text(&mut state, "/pair iphone-16");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::OnboardingOverlay);
    assert_eq!(
        state.onboarding_overlay.section,
        OnboardingSection::Stage3Pairing
    );
    assert!(matches!(
        actions.first(),
        Some(TuiAction::ModelRpc { method, params, .. })
            if method == "mesh.pair.start"
                && params["include_qr_utf8"] == true
                && params["include_qr_svg"] == false
                && params["label"] == "iphone-16"
    ));

    let sample_qr_utf8 = "█████████\n█ ▄▄▄▄▄ █\n█ █   █ █\n█ ▀▀▀▀▀ █\n█████████";
    let qr_for_task = sample_qr_utf8.to_owned();
    let server = tokio::spawn(async move {
        let start_req = handle.rpc_rx.recv().await.expect("mesh.pair.start");
        assert_eq!(start_req.method, "mesh.pair.start");
        let _ = start_req.reply.send(Ok(json!({
            "session_id": "pair-sess-42",
            "pairing_uri": "epsilon-pair://v3#eyJ0b2tlbiI6ImFiYyJ9",
            "qr_utf8": qr_for_task,
            "host_peer_id": "peer-macbook",
            "expires_at_ms": 130_000,
            "state": "awaiting_scan",
            "sas_code": "482-915"
        })));

        let cancel_req = handle.rpc_rx.recv().await.expect("mesh.pair.cancel");
        assert_eq!(cancel_req.method, "mesh.pair.cancel");
        assert_eq!(cancel_req.params["session_id"], "pair-sess-42");
        let _ = cancel_req.reply.send(Ok(json!({ "ok": true })));
    });

    for act in actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }

    assert_panic_free_all_sizes(&state);
    let rendered = render_to_string(&state, 100, 30);
    assert!(
        rendered.contains("█ ▄▄▄▄▄ █") && rendered.contains("█ ▀▀▀▀▀ █"),
        "Stage 3 pairing view must render real UTF-8 half-block QR:\n{rendered}"
    );
    assert!(
        rendered.contains("awaiting_scan") && rendered.contains("482-915"),
        "Stage 3 pairing view must render status and SAS code:\n{rendered}"
    );
    assert!(
        rendered.contains("expires in 2:00"),
        "Stage 3 pairing view must render expiry countdown:\n{rendered}"
    );
    assert!(
        rendered.contains("epsilon-pair://v3#"),
        "Stage 3 pairing view must display pairing URI:\n{rendered}"
    );

    // Pressing 'c' cancels pairing session cleanly via CancelMobilePairingV3.
    let cancel_actions = state.handle_key(key(KeyCode::Char('c')));
    assert!(matches!(
        cancel_actions.first(),
        Some(TuiAction::ModelRpc { method, .. }) if method == "mesh.pair.cancel"
    ));
    for act in cancel_actions {
        assert!(!dispatch_action(&transport, &mut state, act).await);
    }
    server.await.expect("pairing server ok");
    assert!(state.ui_model.onboarding_view().pairing.qr_utf8.is_none());
}

#[test]
fn iui_input_editing_tabs_collapsible_split_diff_and_hostile_ansi_sanitization() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let msg = r#":::ui id="adv" title="Advanced"
---js
const [tab, setTab] = useState("Alpha");
const [query, setQuery] = useState("init");
---
<Card title="Advanced Controls">
  <Tabs options={["Alpha", "Beta"]} value={tab} onChange={setTab} />
  <Input label="Query" value={query} onChange={setQuery} />
  <Collapsible title="Secret Panel" defaultOpen={false}>
    <Text value="Hidden body" />
  </Collapsible>
  <Diff mode="split" before="left_old" after="right_new" />
  <Text value="Safe \u001b[31mANSI\u001b[0m text" />
</Card>
:::"#;
    state.apply_session_snapshot(assistant_snapshot("sess-adv", "e-adv", msg));

    // Focus Tabs -> Right switches Alpha -> Beta!
    assert!(state.handle_key(alt(KeyCode::Char('g'))).is_empty());
    assert!(state.handle_key(key(KeyCode::Right)).is_empty());
    let after_tab = render_to_string(&state, 100, 28);
    assert!(
        after_tab.contains("[ Beta ]"),
        "Tabs Right must switch active tab to Beta:\n{after_tab}"
    );
    assert!(
        after_tab.contains("left_old") && after_tab.contains("right_new"),
        "Split diff must render both sides:\n{after_tab}"
    );
    assert!(
        !after_tab.contains('\x1b'),
        "ANSI escape sequences must be stripped from IUI text"
    );

    // Tab -> Input, Enter starts inline editing, type "!ok", Enter commits!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert!(state.iui_focus.editing_input);
    for ch in "!ok".chars() {
        assert!(state.handle_key(key(KeyCode::Char(ch))).is_empty());
    }
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert!(!state.iui_focus.editing_input);
    let after_input = render_to_string(&state, 100, 28);
    assert!(
        after_input.contains("init!ok"),
        "Input editing must update reactive UiModel state:\n{after_input}"
    );

    // Tab -> Collapsible ("Secret Panel"), Enter expands hidden body!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    let before_open = render_to_string(&state, 100, 28);
    assert!(!before_open.contains("Hidden body"));
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    let after_open = render_to_string(&state, 100, 28);
    assert!(
        after_open.contains("Hidden body"),
        "Collapsible Enter must expand children:\n{after_open}"
    );
    assert_panic_free_all_sizes(&state);
}

#[test]
fn onboarding_stage2_inline_form_and_slash_cos_dispatch_expected_rpcs() {
    let mut state = AppState::new(ConnectionTarget::Local);
    state.apply_daemon_info_json(json!({
        "default_model": "gemini-2.5-pro",
        "model_configured": true,
        "projects_count": 0
    }));

    // /setup opens OnboardingOverlay on Stage 2 (model already configured, 0 projects).
    type_text(&mut state, "/setup");
    let _ = state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::OnboardingOverlay);
    assert_eq!(
        state.onboarding_overlay.focus,
        OnboardingFocusField::ProjectSlugInput
    );

    type_text(&mut state, "alpha");
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    type_text(&mut state, "/tmp/alpha");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        actions.first(),
        Some(TuiAction::ModelRpc { method, params, .. })
            if method == "project.create"
                && params["slug"] == "alpha"
                && params["repo_path"] == "/tmp/alpha"
    ));

    // Close overlay and run `/cos Audit my setup` -> LaunchChiefOfStaff!
    assert!(state.handle_key(key(KeyCode::Esc)).is_empty());
    assert_eq!(state.active_view, ActiveView::Transcript);
    type_text(&mut state, "/cos Audit my setup");
    let cos_actions = state.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        cos_actions.first(),
        Some(TuiAction::ModelRpc { method, .. }) if method == "user_agent.init"
    ));
    assert_panic_free_all_sizes(&state);
}

#[test]
fn onboarding_secret_hygiene_redacts_tui_action_debug_and_clears_on_all_exits() {
    let gemini_secret = "AIzaSySecretGeminiKey987654321";
    let openai_secret = "sk-proj-SecretOpenAiKey123456789";

    // 1. TuiAction Debug MUST redact gemini_api_key and openai_api_key (never leak raw keys).
    let gemini_action = TuiAction::ModelRpc {
        id: 1,
        method: "daemon.configure_provider".to_owned(),
        params: json!({
            "gemini_api_key": gemini_secret,
            "default_model": "gemini-2.5-pro",
        }),
    };
    let gemini_dbg = format!("{gemini_action:?}");
    assert!(
        !gemini_dbg.contains(gemini_secret),
        "TuiAction Debug leaked gemini_api_key: {gemini_dbg}"
    );
    assert!(
        gemini_dbg.contains("<redacted>"),
        "TuiAction Debug must show <redacted>: {gemini_dbg}"
    );

    let openai_action = TuiAction::ModelRpc {
        id: 2,
        method: "daemon.configure_provider".to_owned(),
        params: json!({
            "openai_api_key": openai_secret,
            "nested": { "gemini_api_key": gemini_secret },
        }),
    };
    let openai_dbg = format!("{openai_action:?}");
    assert!(
        !openai_dbg.contains(openai_secret) && !openai_dbg.contains(gemini_secret),
        "TuiAction Debug leaked secret: {openai_dbg}"
    );

    // Helper: open OnboardingOverlay on Stage 1 and buffer a secret key.
    let buffer_secret = |state: &mut AppState| {
        state.active_view = ActiveView::OnboardingOverlay;
        state.onboarding_overlay.section = OnboardingSection::Stage1Provider;
        state.onboarding_overlay.focus = OnboardingFocusField::ApiKeyInput;
        for ch in gemini_secret.chars() {
            state.onboarding_overlay.push_api_key_char(ch);
        }
        assert_eq!(
            state.onboarding_overlay.api_key_char_len(),
            gemini_secret.len()
        );
    };

    // 2. Exit via Esc.
    let mut state = AppState::new(ConnectionTarget::Local);
    buffer_secret(&mut state);
    assert!(state.handle_key(key(KeyCode::Esc)).is_empty());
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    // 3. Exit via Stage 2 LaunchCosButton Enter.
    buffer_secret(&mut state);
    state.onboarding_overlay.section = OnboardingSection::Stage2Project;
    state.onboarding_overlay.focus = OnboardingFocusField::LaunchCosButton;
    let _ = state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    // 4. Exit via Stage 2 LaunchCosButton 'd'.
    buffer_secret(&mut state);
    state.onboarding_overlay.section = OnboardingSection::Stage2Project;
    state.onboarding_overlay.focus = OnboardingFocusField::LaunchCosButton;
    let _ = state.handle_key(key(KeyCode::Char('d')));
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    // 5. Exit via Stage 3 'l' (launch CoS) and 'd' (dismiss).
    buffer_secret(&mut state);
    state.onboarding_overlay.section = OnboardingSection::Stage3Pairing;
    let _ = state.handle_key(key(KeyCode::Char('l')));
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    buffer_secret(&mut state);
    state.onboarding_overlay.section = OnboardingSection::Stage3Pairing;
    let _ = state.handle_key(key(KeyCode::Char('d')));
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    // 6. Exit via global Ctrl+F (switch to ArtifactsOverlay).
    buffer_secret(&mut state);
    assert!(state.handle_key(ctrl(KeyCode::Char('f'))).is_empty());
    assert_eq!(state.active_view, ActiveView::ArtifactsOverlay);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    // 7. Exit via global Ctrl+Q (quit).
    buffer_secret(&mut state);
    assert_eq!(
        state.handle_key(ctrl(KeyCode::Char('q'))),
        vec![TuiAction::Quit]
    );
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);

    // 8. Exit via set_active_view overlay switch.
    buffer_secret(&mut state);
    state.set_active_view(ActiveView::InboxOverlay);
    assert_eq!(state.active_view, ActiveView::InboxOverlay);
    assert_eq!(state.onboarding_overlay.api_key_char_len(), 0);
}

#[test]
fn iui_turn_matching_never_inherits_another_turns_block() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let turn1_msg = r#":::ui id="t1" title="Turn One Card"
<Card title="Turn One Unique Card">
  <Text value="TURN_ONE_UNIQUE_BODY" />
</Card>
:::"#;
    state.apply_session_snapshot(assistant_snapshot("sess-match", "e1", turn1_msg));

    // Append Turn 2 (`id: Some("e2")`) with a :::ui block whose IuiBlockView is NOT in ui_model
    // (simulating LRU eviction under MAX_IUI_INSTANCES or unmaterialized block).
    let turn2_msg = r#":::ui id="t2" title="Turn Two Missing Block"
<Card title="Should Not Be Rendered From Turn 1">
  <Text value="TURN_TWO_BODY" />
</Card>
:::"#;
    state
        .ui_model
        .state_mut()
        .transcript
        .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
            id: Some(EntryId::from("e2")),
            thought: None,
            text: turn2_msg.to_owned(),
            streaming: false,
            usage: None,
            finish_reason: None,
        }));

    // Also append a streaming Turn 3 before its streaming block materializes in ui_model.
    let turn3_msg = r#":::ui id="t3" title="Turn Three Streaming Placeholder"
<Card title="Streaming Not Ready">
:::"#;
    state
        .ui_model
        .state_mut()
        .transcript
        .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
            id: None,
            thought: None,
            text: turn3_msg.to_owned(),
            streaming: true,
            usage: None,
            finish_reason: None,
        }));

    let rendered = render_to_string(&state, 100, 40);
    assert_eq!(
        rendered.matches("TURN_ONE_UNIQUE_BODY").count(),
        1,
        "Turn 1's IUI block must render strictly ONCE and never be inherited by Turn 2 or Turn 3:\n{rendered}"
    );
    assert!(
        rendered.contains("Turn Two Missing Block"),
        "Turn 2 must render its placeholder title when its block is absent:\n{rendered}"
    );
    assert!(
        rendered.contains("Turn Three Streaming Placeholder"),
        "Streaming Turn 3 must render its placeholder before its streaming block materializes:\n{rendered}"
    );
    assert_panic_free_all_sizes(&state);
}

#[test]
fn iui_file_chip_rejects_traversal_absolute_and_invalid_uri_fail_closed() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let msg = r#":::ui id="chips" title="Hostile Chips"
<Card title="File Chips">
  <FileChip path="../../../etc/passwd" />
  <FileChip path="/etc/shadow" />
  <FileChip path="crates/epsilon-tui/src/state.rs" uri="https://evil.example/passwd" />
  <FileChip path="crates/epsilon-tui/src/state.rs" />
</Card>
:::"#;
    state.apply_session_snapshot(assistant_snapshot("sess-chips", "e-chips", msg));

    // Focus chip 0: traversal path "../../../etc/passwd" -> fail closed!
    assert!(state.handle_key(alt(KeyCode::Char('g'))).is_empty());
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(
        state.artifacts_overlay.items.is_empty(),
        "Traversal path must never be inserted into artifacts_overlay"
    );
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Rejected unsafe file chip path")),
        "Expected rejection status message, got: {:?}",
        state.status_message
    );

    // Tab to chip 1: absolute path "/etc/shadow" -> fail closed!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(
        state.artifacts_overlay.items.is_empty(),
        "Absolute path must never be inserted into artifacts_overlay"
    );
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Rejected unsafe file chip path")),
        "Expected rejection status message, got: {:?}",
        state.status_message
    );

    // Tab to chip 2: invalid non-epsilon:// URI -> fail closed!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(
        state.artifacts_overlay.items.is_empty(),
        "Invalid URI must never insert into artifacts_overlay"
    );
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Rejected unsafe file chip URI")),
        "Expected URI rejection status message, got: {:?}",
        state.status_message
    );

    // Tab to chip 3: valid relative path -> accepted and opens ArtifactsOverlay!
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Enter)).is_empty());
    assert_eq!(state.active_view, ActiveView::ArtifactsOverlay);
    assert_eq!(state.artifacts_overlay.items.len(), 1);
    assert_eq!(
        state.artifacts_overlay.items[0].rel_path.as_deref(),
        Some("crates/epsilon-tui/src/state.rs")
    );
}

#[tokio::test]
async fn inbox_list_status_bar_never_shows_false_green_all_clear_when_unhealthy_or_unconfigured() {
    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let req = handle.rpc_rx.recv().await.expect("inbox.list");
            assert_eq!(req.method, "inbox.list");
            let empty_proj = InboxProjectionSnapshot::from_items(Vec::new(), 1_000, 0, None);
            let _ = req.reply.send(Ok(json!({
                "approvals": [],
                "projection": empty_proj,
            })));
        }
    });

    // 1. Offline / unhealthy: must NOT say "All clear".
    let mut state = AppState::new(ConnectionTarget::Local);
    state.set_connection_status(ConnectionStatus::disconnected(
        ConnectionTarget::Local,
        Some("daemon offline".to_owned()),
    ));
    assert!(!dispatch_action(&transport, &mut state, TuiAction::ListInbox).await);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| !m.contains("All clear") && !m.contains("malformed")),
        "Offline inbox.list must not claim All clear, got: {:?}",
        state.status_message
    );

    // 2. Connected but provider unconfigured (daemon_info loaded): must NOT say "All clear".
    state.set_connection_status(ConnectionStatus::connected(ConnectionTarget::Local));
    state.apply_daemon_info_json(json!({
        "default_model": "",
        "model_configured": false,
        "projects_count": 0
    }));
    assert!(!dispatch_action(&transport, &mut state, TuiAction::ListInbox).await);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| !m.contains("All clear") && !m.contains("malformed")),
        "Unconfigured-provider inbox.list must not claim All clear, got: {:?}",
        state.status_message
    );

    // 3. Connected and healthy + provider configured: shows "All clear".
    state.apply_daemon_info_json(json!({
        "default_model": "gemini-2.5-pro",
        "model_configured": true,
        "projects_count": 1
    }));
    assert!(!dispatch_action(&transport, &mut state, TuiAction::ListInbox).await);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("All clear")),
        "Healthy configured inbox.list should show All clear, got: {:?}",
        state.status_message
    );

    drop(transport);
    server.await.expect("inbox server ok");
}

#[test]
fn iui_state_key_targets_focused_control_not_first_block_slot() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let msg = r#":::ui id="flags" title="Feature Flags"
---js
const [alpha, setAlpha] = useState(false);
const [beta, setBeta] = useState(false);
---
<Card title="Flags">
  <Toggle label="Alpha" checked={alpha} stateKey="alpha" />
  <Toggle label="Beta" checked={beta} stateKey="beta" />
</Card>
:::"#;

    state.apply_session_snapshot(assistant_snapshot("sess-iui-keys", "e-iui-keys", msg));

    // F6 enters IUI focus on Alpha, Tab moves to Beta, Space toggles Beta without onChange.
    assert!(state.handle_key(key(KeyCode::F(6))).is_empty());
    assert!(state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());

    let iui_view = state.ui_model.iui_view();
    assert_eq!(iui_view.blocks.len(), 1);
    let block = iui_view.blocks.first().expect("flags IUI block present");
    let snap = serde_json::to_value(&block.state_snapshot).expect("serialize state snapshot");
    assert_eq!(
        snap["alpha"],
        json!({ "Bool": false }),
        "Alpha must remain false when toggling Beta"
    );
    assert_eq!(
        snap["beta"],
        json!({ "Bool": true }),
        "Beta must become true via its own stateKey"
    );

    let out = render_to_string(&state, 100, 24);
    assert!(
        out.contains("[○ OFF] Alpha"),
        "Alpha must render as OFF:\n{out}"
    );
    assert!(
        out.contains("[● ON ] Beta"),
        "Beta must render as ON:\n{out}"
    );

    // Also verify Left/Right adjustment on a second Slider/Select with explicit stateKey
    // targets that control's own stateKey rather than the alphabetically first slot.
    let mut multi_state = AppState::new(ConnectionTarget::Local);
    let multi_msg = r#":::ui id="multi" title="Multi"
---js
const [aaa, setAaa] = useState(10);
const [zzz, setZzz] = useState("dev");
---
<Card title="Multi">
  <Slider label="Rate" min={0} max={100} step={5} value={aaa} stateKey="aaa" />
  <Select label="Env" options={["dev", "staging", "prod"]} value={zzz} stateKey="zzz" />
</Card>
:::"#;
    multi_state.apply_session_snapshot(assistant_snapshot("sess-iui-multi", "e-iui-m", multi_msg));
    assert!(multi_state.handle_key(key(KeyCode::F(6))).is_empty());
    assert!(multi_state.handle_key(key(KeyCode::Tab)).is_empty());
    assert!(multi_state.handle_key(key(KeyCode::Right)).is_empty());

    let multi_view = multi_state.ui_model.iui_view();
    assert_eq!(multi_view.blocks.len(), 1);
    let multi_block = multi_view.blocks.first().expect("multi IUI block present");
    let multi_snap =
        serde_json::to_value(&multi_block.state_snapshot).expect("serialize multi state snapshot");
    assert_eq!(multi_snap["aaa"], json!({ "Number": 10.0 }));
    assert_eq!(multi_snap["zzz"], json!({ "String": "staging" }));
}
