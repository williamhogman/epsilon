//! Deterministic simulation & 4-surface parity verification for Wave 2 Stage 1
//! (`epsilon-iui` inside `epsilon-ui-model` + Onboarding Stage 0–3 state machine, `PR-01`, `PR-08`).

use std::collections::BTreeMap;

use epsilon_proto::{
    DaemonEvent, EntryId, EventEnvelope, EventScope, GatewayNodeSnapshot, InboxProjectionItem,
    InboxProjectionSnapshot, InboxTier, InboxTierCounts, NodeCapabilities, NodeHealthState,
    NodeTrustTier, PeerId, PromptMode, RpcId, RpcResponse, ServerFrame, SessionId, TransportPath,
};
use epsilon_ui_model::{
    ConnectionStatus, DirtySections, EmptyStateKind, OnboardingStage, SurfaceCapabilities,
    UiEffect, UiEvent, UiHotPatchKind, UiIntent, UiModel, UiWireInput,
};
use serde_json::json;

const ALL_19_SECTIONS: [DirtySections; 19] = [
    DirtySections::STREAMING_TAIL,
    DirtySections::PALETTE,
    DirtySections::SLASH_MENU,
    DirtySections::TRANSCRIPT_FULL,
    DirtySections::CONVERSATION_HEADER,
    DirtySections::BOARD,
    DirtySections::SIDEBAR_TREE,
    DirtySections::MODAL,
    DirtySections::DIAGNOSTICS,
    DirtySections::SHELL_CHROME,
    DirtySections::COMPOSER,
    DirtySections::INBOX,
    DirtySections::AGENTS_ROSTER,
    DirtySections::INSPECTOR,
    DirtySections::FILE_DRAWER,
    DirtySections::VOICE_BAR,
    DirtySections::TOASTS,
    DirtySections::IUI,
    DirtySections::ONBOARDING,
];

fn snapshot_all_19(model: &UiModel) -> BTreeMap<u32, String> {
    ALL_19_SECTIONS
        .iter()
        .map(|s| {
            (
                s.bits(),
                model
                    .read_section_json(s.bits())
                    .expect("all 19 sections must serialize deterministically"),
            )
        })
        .collect()
}

fn run_wave2_scenario(caps: SurfaceCapabilities) -> (BTreeMap<u32, String>, UiModel) {
    let mut model = UiModel::new(caps, 1_700_000_000_000);
    let boot = model.bootstrap();
    assert!(boot.effects.iter().any(|e| matches!(
        e,
        UiEffect::RpcCall { method, .. } if method == "daemon.info"
    )));

    // Stage 0: Offline / connecting MUST NEVER emit false-green "All clear"!
    let _ = model.apply_wire(UiWireInput::ConnectionChanged {
        peer_id: None,
        status: ConnectionStatus::Disconnected {
            reason: "daemon socket not running".to_owned(),
        },
        transport_path: None,
    });
    let s0 = model.onboarding_view();
    assert_eq!(s0.stage, OnboardingStage::Stage0ConnectionHealth);
    assert!(!s0.healthy);
    assert_eq!(s0.empty_state.kind, EmptyStateKind::DaemonOffline);
    assert_ne!(s0.empty_state.title, "All clear");
    assert!(s0.offline_recovery.is_some());
    assert!(!model.inbox_view().healthy);
    assert!(!model.shell_chrome_view().healthy);

    // Connect daemon.
    let conn_u = model.apply_wire(UiWireInput::ConnectionChanged {
        peer_id: None,
        status: ConnectionStatus::Connected,
        transport_path: None,
    });
    // If iOS has 0 paired peers, Stage 0 persists with DeviceUnpaired (NEVER "All clear")!
    if caps.surface == epsilon_ui_model::SurfaceKind::Ios {
        let s0_ios = model.onboarding_view();
        assert_eq!(s0_ios.stage, OnboardingStage::Stage0ConnectionHealth);
        assert!(!s0_ios.healthy);
        assert_eq!(s0_ios.empty_state.kind, EmptyStateKind::DeviceUnpaired);
        assert_ne!(s0_ios.empty_state.title, "All clear");
        // Pair a remote host node so iOS advances cleanly through Stages 1–3!
        model.state_mut().mesh_nodes.push(GatewayNodeSnapshot {
            peer_id: PeerId::from("peer-mac-host"),
            label: "mac-studio".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            is_local: false,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: Vec::new(),
            swarms: Vec::new(),
            sessions: Vec::new(),
            cos_agents: Vec::new(),
            last_refreshed_ms: Some(1_700_000_000_000),
            health_state: Some(NodeHealthState::Online),
            transport_path: TransportPath::DirectQuic,
            rtt_ms: Some(8),
            active_addr: None,
            daemon_version: Some("0.1.0".to_owned()),
            protocol_version: Some(1),
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        });
    }

    // Feed `daemon.info` with object-shaped `default_model: { "model": "..." }` & unconfigured provider.
    let info_id = conn_u
        .effects
        .iter()
        .find_map(|e| match e {
            UiEffect::RpcCall { id, method, .. } if method == "daemon.info" => Some(*id),
            _ => None,
        })
        .expect("reconnect must request daemon.info");
    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::Response(RpcResponse::ok(
            RpcId::Number(info_id),
            json!({
                "pid": 1001,
                "home_dir": "/tmp/eps",
                "socket_path": "/tmp/eps/daemon.sock",
                "projects_count": 0,
                "swarms_count": 0,
                "default_model": { "model": "gemini-2.5-pro" },
                "default_model_name": "gemini-2.5-pro",
                "default_provider": "gemini",
                "model_configured": false,
                "model_auth_error": "missing GEMINI_API_KEY",
                "providers": {
                    "gemini": { "configured": false, "error": "missing key" },
                    "openai": { "configured": false, "error": "missing key" }
                },
                "env_file_path": "/tmp/eps/daemon.env",
                "env_file_loaded": false
            }),
        )),
    });
    let s1 = model.onboarding_view();
    assert_eq!(s1.stage, OnboardingStage::Stage1ProviderSetup);
    assert_eq!(s1.readiness.default_model, "gemini-2.5-pro");
    assert!(!s1.ready_for_turns);

    // Stage 1 -> Stage 2: ConfigureProviderKeys emits local-only RPC & NEVER leaks raw key in any section!
    let secret_key = "sk-never-leak-into-ui-model-987654";
    let cfg_u = model.dispatch(UiIntent::ConfigureProviderKeys {
        gemini_api_key: None,
        openai_api_key: Some(secret_key.to_owned()),
        default_model: Some("gpt-5".to_owned()),
    });
    let cfg_id = cfg_u
        .effects
        .iter()
        .find_map(|e| match e {
            UiEffect::RpcCall {
                id,
                target_peer: None,
                method,
                params,
                ..
            } if method == "daemon.configure_provider" => {
                assert_eq!(params["openai_api_key"], json!(secret_key));
                Some(*id)
            }
            _ => None,
        })
        .expect("must emit local-only daemon.configure_provider RPC");

    // Verify ZERO secret leakage across all 19 serialized sections while in-flight!
    for section_json in snapshot_all_19(&model).values() {
        assert!(
            !section_json.contains(secret_key),
            "raw API key leaked into UiModel section JSON!"
        );
    }

    let cfg_resp_u = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::Response(RpcResponse::ok(
            RpcId::Number(cfg_id),
            json!({
                "reloaded": true,
                "env_file": "/tmp/eps/daemon.env",
                "env_file_loaded": true,
                "default_model": "gpt-5",
                "default_provider": "openai",
                "model_configured": true,
                "model_auth_error": null,
                "providers": {
                    "gemini": { "configured": false, "error": "missing" },
                    "openai": { "configured": true, "error": null }
                }
            }),
        )),
    });
    assert!(cfg_resp_u.effects.iter().any(|e| matches!(
        e,
        UiEffect::RpcCall { method, .. } if method == "daemon.info"
    )));
    let s2 = model.onboarding_view();
    assert_eq!(s2.stage, OnboardingStage::Stage2FirstWorkspace);
    assert!(s2.ready_for_turns);
    assert!(s2.readiness.openai_configured);

    // Day-1 dead composer fix: submitting a prompt with active_session_id == None auto-inits CoS!
    let day1_submit = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "Audit my workspace".to_owned(),
        mode: PromptMode::Normal,
    }));
    let ua_init_id = day1_submit
        .effects
        .iter()
        .find_map(|e| match e {
            UiEffect::RpcCall { id, method, .. } if method == "user_agent.init" => Some(*id),
            _ => None,
        })
        .expect("Day-1 SubmitPrompt with no active session must auto-init Chief of Staff");
    let ua_rec = epsilon_proto::UserAgentRecord {
        session_id: SessionId::from("sess-cos-day1"),
        placement: epsilon_proto::UserAgentPlacement::Pinned {
            server_id: "local".to_owned(),
        },
        epoch: 1,
        home_dir: "/tmp/eps".to_owned(),
        model: epsilon_proto::ModelConfig::new("gpt-5"),
        created_at_ms: 1_700_000_000_001,
        updated_at_ms: 1_700_000_000_001,
    };
    let ua_resp = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::Response(RpcResponse::ok(
            RpcId::Number(ua_init_id),
            json!({ "user_agent": ua_rec }),
        )),
    });
    assert!(
        ua_resp.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall { method, params, .. }
            if method == "session.prompt"
                && params["session_id"] == json!("sess-cos-day1")
                && params["text"] == json!("Audit my workspace")
        )),
        "pending Day-1 prompt must auto-send once CoS initializes!"
    );

    // Register first project -> advances to Stage 3!
    let proj_u = model.dispatch(UiIntent::RegisterFirstProject {
        slug: "epsilon".to_owned(),
        repo_path: "/tmp/epsilon".to_owned(),
        title: Some("Epsilon".to_owned()),
    });
    let proj_id = proj_u
        .effects
        .iter()
        .find_map(|e| match e {
            UiEffect::RpcCall { id, method, .. } if method == "project.create" => Some(*id),
            _ => None,
        })
        .expect("RegisterFirstProject emits project.create");
    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::Response(RpcResponse::ok(
            RpcId::Number(proj_id),
            json!({
                "project": {
                    "slug": "epsilon",
                    "title": "Epsilon",
                    "repo_path": "/tmp/epsilon",
                    "created_at_ms": 1_700_000_000_002u64,
                    "updated_at_ms": 1_700_000_000_002u64
                }
            }),
        )),
    });
    let s3 = model.onboarding_view();
    assert_eq!(s3.stage, OnboardingStage::Stage3PairAndLaunch);
    assert_eq!(s3.empty_state.kind, EmptyStateKind::InboxAllClear);
    assert_eq!(s3.empty_state.title, "All clear");

    // Stage 3: StartMobilePairingV3 stores QR SVG & UTF-8 cleanly.
    let pair_u = model.dispatch(UiIntent::StartMobilePairingV3 {
        label: Some("iphone".to_owned()),
        include_qr_svg: true,
        include_qr_utf8: true,
    });
    let pair_id = pair_u
        .effects
        .iter()
        .find_map(|e| match e {
            UiEffect::RpcCall { id, method, .. } if method == "mesh.pair.start" => Some(*id),
            _ => None,
        })
        .expect("StartMobilePairingV3 emits mesh.pair.start");
    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::Response(RpcResponse::ok(
            RpcId::Number(pair_id),
            json!({
                "session_id": "pair-sess-1",
                "pairing_uri": "epsilon-pair://v3#test",
                "qr_svg": "<svg></svg>",
                "qr_utf8": "██",
                "host_peer_id": "peer-host",
                "expires_at_ms": 1_700_000_120_000u64,
                "state": "awaiting_join"
            }),
        )),
    });
    let ob_pair = model.onboarding_view();
    assert_eq!(ob_pair.pairing.session_id.as_deref(), Some("pair-sess-1"));
    assert_eq!(ob_pair.pairing.qr_svg.as_deref(), Some("<svg></svg>"));
    assert_eq!(ob_pair.pairing.qr_utf8.as_deref(), Some("██"));

    // --- Intelligent UI streaming + mid-stream user_dirty + HostBridgeValidator + HtmlSandbox ---
    let sid = SessionId::from("sess-cos-day1");
    let chunk1 = "Here is a live widget:\n:::ui id=\"dash\" title=\"Metrics\"\n---js\nconst [threshold, setThreshold] = useState(50);\nfunction prefill() { prefillPrompt(\"Raise threshold\"); }\nfunction tryApprove() { respondToCard(\"appr-1\", \"approve\"); }\n---\n<Card title=\"Monitor\">\n  <Metric label=\"Threshold\" value={threshold} />\n  <Button label=\"Prefill\" onClick={prefill} />\n  <Button label=\"Approve\" onClick={tryApprove} />\n";
    let d1 = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::event(EventEnvelope {
            seq: 1,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: chunk1.to_owned(),
            },
        }),
    });
    assert!(d1.dirty.contains(DirtySections::IUI));
    assert!(
        d1.patches
            .iter()
            .any(|p| p.kind == UiHotPatchKind::IuiPatch)
    );

    // User mutates reactive state MID-STREAM -> user_dirty = true!
    let _ = model.dispatch(UiIntent::IuiSetState {
        block_id: "stream:sess-cos-day1:b0".to_owned(),
        key: "threshold".to_owned(),
        value: json!(88),
    });

    // Next streaming chunk arrives -> user_dirty (88) MUST survive!
    let chunk2 = "</Card>\n:::\n\n:::ui html title=\"Sandbox\"\n<div>static</div>\n:::\n";
    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::event(EventEnvelope {
            seq: 2,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: chunk2.to_owned(),
            },
        }),
    });

    // Finalize turn -> user_dirty (88) migrates seamlessly to msg:e-cos-1:b0!
    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::event(EventEnvelope {
            seq: 3,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnCompleted {
                session_id: sid,
                entry_id: EntryId::from("e-cos-1"),
                usage: None,
            },
        }),
    });

    let iui = model.iui_view();
    assert_eq!(iui.blocks.len(), 2);
    assert_eq!(iui.blocks[0].block_id, "msg:e-cos-1:b0");
    assert_eq!(
        iui.blocks[0]
            .state_snapshot
            .get("threshold")
            .map(|v| v.to_json()),
        Some(json!(88))
    );
    // Tier-3 HtmlSandbox defaults to opted_in == false!
    assert_eq!(iui.blocks[1].block_id, "msg:e-cos-1:b1");
    assert_eq!(iui.blocks[1].tier, 3);
    assert!(!iui.blocks[1].html_sandbox_opted_in);

    // Dispatch valid HostAction::PrefillPrompt -> populates composer cleanly.
    let prefill_u = model.dispatch(UiIntent::IuiDispatchEvent {
        block_id: "msg:e-cos-1:b0".to_owned(),
        handler_name: "prefill".to_owned(),
        arg: None,
    });
    assert!(prefill_u.dirty.contains(DirtySections::COMPOSER));
    assert_eq!(model.composer_view().text, "Raise threshold");

    // Seed an approval card in inbox -> IUI attempting RespondToCard on Approval MUST BE BLOCKED!
    let appr_item: InboxProjectionItem = serde_json::from_value(json!({
        "id": "appr-1",
        "approval_id": "appr-1",
        "tier": InboxTier::NeedsApproval,
        "title": "Deploy prod",
        "summary": "Requires owner Ed25519 signature",
        "status": "open",
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "expires_at_ms": 9_999_999,
        "wake_on_activity": false
    }))
    .expect("valid InboxProjectionItem");
    model.state_mut().inbox_projection = InboxProjectionSnapshot {
        items: vec![appr_item],
        counts: InboxTierCounts {
            needs_approval: 1,
            ..InboxTierCounts::default()
        },
        revision: 1,
        generated_at_ms: 1_700_000_000_005,
        cursor: None,
    };
    let blocked_u = model.dispatch(UiIntent::IuiDispatchEvent {
        block_id: "msg:e-cos-1:b0".to_owned(),
        handler_name: "tryApprove".to_owned(),
        arg: None,
    });
    assert!(
        !blocked_u.effects.iter().any(|e| matches!(
            e,
            UiEffect::RpcCall { method, .. } if method == "card.respond"
        )),
        "HostBridgeValidator MUST mechanically block CardKind::Approval!"
    );
    assert!(
        model
            .toasts_view()
            .active
            .as_ref()
            .is_some_and(|t| t.is_error && t.message.contains("approval")),
        "blocked approval auto-sign must emit clear error toast"
    );

    // Explicit opt-in toggles Tier-3 HtmlSandbox cleanly.
    let _ = model.dispatch(UiIntent::IuiSetHtmlSandboxOptIn {
        block_id: "msg:e-cos-1:b1".to_owned(),
        opted_in: true,
    });
    assert!(model.iui_view().blocks[1].html_sandbox_opted_in);

    (snapshot_all_19(&model), model)
}

#[test]
fn wave2_iui_and_onboarding_double_run_pr01_byte_identical_and_four_surface_parity() {
    // 1. Double-run PR-01 byte-identical replay across all 19 sections.
    let (run_a, _) = run_wave2_scenario(SurfaceCapabilities::macos());
    let (run_b, _) = run_wave2_scenario(SurfaceCapabilities::macos());
    assert_eq!(run_a, run_b, "PR-01 violation: double-run replay drifted!");

    // 2. 4-surface parity across Web, macOS, iOS, and TUI.
    let (_, web) = run_wave2_scenario(SurfaceCapabilities::web());
    let (_, mac) = run_wave2_scenario(SurfaceCapabilities::macos());
    let (_, ios) = run_wave2_scenario(SurfaceCapabilities::ios());
    let (_, tui) = run_wave2_scenario(SurfaceCapabilities::tui());

    assert_eq!(web.iui_view(), mac.iui_view());
    assert_eq!(mac.iui_view(), ios.iui_view());
    assert_eq!(ios.iui_view(), tui.iui_view());

    assert_eq!(web.onboarding_view().stage, mac.onboarding_view().stage);
    assert_eq!(mac.onboarding_view().stage, ios.onboarding_view().stage);
    assert_eq!(ios.onboarding_view().stage, tui.onboarding_view().stage);
    assert_eq!(
        web.onboarding_view().readiness,
        tui.onboarding_view().readiness
    );
}
