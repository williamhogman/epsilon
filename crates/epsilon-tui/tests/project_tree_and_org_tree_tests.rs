//! Wave 2 verification tests for the Ratatui TUI Project-Grouped Tree Navigator
//! and enhanced Swarm Org-Tree visualization (ADR 0010, ADR 0014, ADR 0025).

use std::collections::BTreeMap;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use epsilon_proto::{
    CrossNodeBudgetSummary, GatewayNodeSnapshot, MemberState, MeshGatewaySnapshot, ModelConfig,
    NodeCapabilities, NodeTrustTier, PeerId, ProjectRecord, ProjectSlug, ReflectionPolicy,
    SessionId, SessionMeta, SessionState, SwarmId, SwarmMember, SwarmRoster, UserAgentPlacement,
    UserAgentRecord, WorkspaceMode,
};
use epsilon_tui::{
    ActiveView, AppState, ConnectionTarget, ProjectTreeNavRow, SessionSummary,
    SessionsNavigatorMode, SidebarFilterMode, SwarmSnapshot, TuiAction, render,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn render_to_string(state: &AppState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test backend terminal");
    terminal
        .draw(|frame| render(frame, state))
        .expect("panic-free draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        if y + 1 < height {
            out.push('\n');
        }
    }
    out
}

fn make_member(
    name: &str,
    session_id: &str,
    state: MemberState,
    parent: Option<&str>,
    depth: u32,
    model: &str,
    host_peer: Option<PeerId>,
) -> SwarmMember {
    SwarmMember {
        name: name.to_owned(),
        session_id: SessionId::from(session_id),
        state,
        model: ModelConfig::new(model),
        workspace_mode: WorkspaceMode::Worktree,
        workspace_path: format!("/work/.wt/{name}"),
        branch: Some(format!("feat/{name}")),
        spawned_by: parent.map(str::to_owned),
        parent: parent.map(str::to_owned),
        depth,
        last_board_seq: 1,
        host_peer,
        ephemeral: false,
        dispatch_epoch: 0,
        fault_counters: Default::default(),
        disposition: None,
    }
}

fn make_project(slug: &str, title: &str, repo_path: &str) -> ProjectRecord {
    ProjectRecord {
        slug: ProjectSlug::from(slug),
        title: title.to_owned(),
        repo_path: repo_path.to_owned(),
        kind: epsilon_proto::ProjectKind::Repo,
        area_uuid: None,
        canonical_git_remote: None,
        default_model: None,
        token_budget: None,
        mcp_config_path: None,
        inherit_global_mcp: None,
        skills_paths: vec![],
        reflection_policy: ReflectionPolicy::default(),
        direnv_mode: None,
        cos: None,
        created_at_ms: 1_000,
        updated_at_ms: 2_000,
    }
}

fn make_gateway_node(
    peer_id: PeerId,
    label: &str,
    is_local: bool,
    projects: Vec<ProjectRecord>,
    swarms: Vec<SwarmRoster>,
) -> GatewayNodeSnapshot {
    GatewayNodeSnapshot {
        peer_id,
        label: label.to_owned(),
        trust_tier: if is_local {
            NodeTrustTier::OwnerDevice
        } else {
            NodeTrustTier::DevServer
        },
        is_local,
        online: true,
        capabilities: NodeCapabilities::default(),
        projects,
        swarms,
        sessions: vec![],
        cos_agents: Vec::new(),
        last_refreshed_ms: Some(10_000),
        health_state: None,
        transport_path: Default::default(),
        rtt_ms: None,
        active_addr: None,
        daemon_version: None,
        protocol_version: None,
        cert_expires_at_ms: None,
        last_error_code: None,
        last_error: None,
    }
}

fn build_rich_multi_project_state() -> AppState {
    let mut state = AppState::new(ConnectionTarget::Local);

    // 1. Hydrate local projects: one active (`epsilon`), one idle (`legacy-docs`).
    state.apply_projects_list(vec![
        make_project("epsilon", "Epsilon Core", "/work/epsilon"),
        make_project("legacy-docs", "Legacy Docs", "/work/legacy-docs"),
    ]);

    // 2. Hydrate active swarm under `epsilon` with Coordinator -> Director -> Worker + 2 retired.
    let mut build_members = BTreeMap::new();
    build_members.insert(
        "coordinator".to_owned(),
        make_member(
            "coordinator",
            "sess-coord",
            MemberState::Working,
            None,
            0,
            "gemini-2.5-pro",
            None,
        ),
    );
    build_members.insert(
        "director-a".to_owned(),
        make_member(
            "director-a",
            "sess-dir-a",
            MemberState::Working,
            Some("coordinator"),
            1,
            "gemini-2.5-pro",
            None,
        ),
    );
    build_members.insert(
        "worker-1".to_owned(),
        make_member(
            "worker-1",
            "sess-worker-1",
            MemberState::Waiting,
            Some("director-a"),
            2,
            "gemini-2.5-flash",
            None,
        ),
    );
    build_members.insert(
        "worker-old-1".to_owned(),
        make_member(
            "worker-old-1",
            "sess-old-1",
            MemberState::Stopped,
            Some("director-a"),
            2,
            "gemini-2.5-flash",
            None,
        ),
    );
    build_members.insert(
        "worker-old-2".to_owned(),
        make_member(
            "worker-old-2",
            "sess-old-2",
            MemberState::Killed,
            Some("coordinator"),
            1,
            "gemini-2.5-flash",
            None,
        ),
    );
    let active_roster = SwarmRoster {
        swarm_id: SwarmId::from("sw-build"),
        title: "Wave 2 Build".to_owned(),
        base_repo_path: "/work/epsilon".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        members: build_members,
        stall_timeout_ms: None,
        created_at_ms: 2_000,
        archived: false,
        archived_at_ms: None,
    };

    // Idle swarm under `epsilon` (0 active members).
    let mut idle_sw_members = BTreeMap::new();
    idle_sw_members.insert(
        "coordinator".to_owned(),
        make_member(
            "coordinator",
            "sess-idle-coord",
            MemberState::Stopped,
            None,
            0,
            "gemini-2.5-pro",
            None,
        ),
    );
    let idle_roster = SwarmRoster {
        swarm_id: SwarmId::from("sw-archive"),
        title: "Past Release".to_owned(),
        base_repo_path: "/work/epsilon".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        members: idle_sw_members,
        stall_timeout_ms: None,
        created_at_ms: 1_500,
        archived: false,
        archived_at_ms: None,
    };

    assert!(state.apply_swarms_list_value(json!({
        "swarms": [active_roster, idle_roster]
    })));

    // 3. Hydrate remote project + active remote swarm via `mesh.gateway.snapshot`.
    let remote_peer = PeerId::from("peer-orcrist-1");
    let mut remote_members = BTreeMap::new();
    remote_members.insert(
        "coordinator".to_owned(),
        make_member(
            "coordinator",
            "sess-gpu-coord",
            MemberState::Working,
            None,
            0,
            "gemini-2.5-pro",
            Some(remote_peer.clone()),
        ),
    );
    let remote_roster = SwarmRoster {
        swarm_id: SwarmId::from("sw-gpu"),
        title: "GPU Eval".to_owned(),
        base_repo_path: "/srv/gpu-lab".to_owned(),
        project: Some(ProjectSlug::from("gpu-lab")),
        members: remote_members,
        stall_timeout_ms: None,
        created_at_ms: 3_000,
        archived: false,
        archived_at_ms: None,
    };
    state.apply_gateway_snapshot(MeshGatewaySnapshot {
        local_peer_id: PeerId::from("peer-local-1"),
        nodes: vec![
            make_gateway_node(
                PeerId::from("peer-local-1"),
                "macbook",
                true,
                vec![
                    make_project("epsilon", "Epsilon Core", "/work/epsilon"),
                    make_project("legacy-docs", "Legacy Docs", "/work/legacy-docs"),
                ],
                vec![],
            ),
            make_gateway_node(
                remote_peer,
                "orcrist",
                false,
                vec![make_project("gpu-lab", "GPU Lab", "/srv/gpu-lab")],
                vec![remote_roster],
            ),
        ],
        budgets: Vec::<CrossNodeBudgetSummary>::new(),
        pending_approvals_count: 1,
        relay: None,
    });

    // 4. Hydrate Chief of Staff (User Agent) + Direct project session under `epsilon`.
    let ua = UserAgentRecord {
        session_id: SessionId::from("sess-cos"),
        home_dir: "/home/whn/.epsilon/user-agent".to_owned(),
        model: ModelConfig::new("gemini-2.5-pro"),
        placement: UserAgentPlacement::Pinned {
            server_id: "local".to_owned(),
        },
        epoch: 1,
        created_at_ms: 1_000,
        updated_at_ms: 2_000,
    };
    state.apply_user_agent_status_quiet(Some(ua));

    state.apply_sessions_list(vec![
        SessionSummary {
            meta: SessionMeta {
                session_id: SessionId::from("sess-cos"),
                project_key: "user-agent".to_owned(),
                workspace_path: "/home/whn/.epsilon/user-agent".to_owned(),
                title: Some("Chief of Staff".to_owned()),
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: 1_000,
                head_id: None,
                swarm_id: None,
                agent_name: Some("user-agent".to_owned()),
                is_reflector: false,
                direnv_mode: None,
            },
            state: SessionState::Streaming,
        },
        SessionSummary {
            meta: SessionMeta {
                session_id: SessionId::from("sess-direct-1"),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: Some("Direct API Audit".to_owned()),
                model: ModelConfig::new("gemini-2.5-pro"),
                created_at_ms: 2_500,
                head_id: None,
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            },
            state: SessionState::Idle,
        },
    ]);

    // 5. Hydrate Attention Inbox with 1 open question item via canonical `inbox.list` projection.
    assert!(state.apply_inbox_list_value(json!({
        "projection": {
            "items": [
                {
                    "id": "card:c-1",
                    "tier": "questions",
                    "title": "Confirm API rollout",
                    "summary": "worker-1 asked a question",
                    "source_label": "worker-1",
                    "project": "epsilon",
                    "swarm_id": "sw-build",
                    "created_at_ms": 4000,
                    "updated_at_ms": 4000
                }
            ],
            "counts": {
                "needs_approval": 0,
                "questions": 1,
                "alerts_and_updates": 0,
                "snoozed": 0,
                "resolved": 0
            },
            "revision": 1
        },
        "approvals": [],
        "pending_count": 0
    })));

    state
}

#[test]
fn project_tree_renders_pinned_items_active_projects_unicode_org_tree_direct_sessions_and_idle_folding()
 {
    let mut state = build_rich_multi_project_state();

    // Open Project-Grouped Tree via Ctrl+P.
    assert_eq!(state.handle_key(ctrl('p')), vec![TuiAction::OpenSessions]);
    assert_eq!(state.active_view, ActiveView::SessionsOverlay);
    assert_eq!(
        state.sessions_overlay.mode,
        SessionsNavigatorMode::ProjectTree
    );

    let screen = render_to_string(&state, 130, 34);

    // Pinned top items: live Chief of Staff + Attention Inbox with count badge.
    assert!(
        screen.contains("★ Chief of Staff ● active"),
        "expected active Chief of Staff pinned item:\n{screen}"
    );
    assert!(
        screen.contains("▪ Attention Inbox (1)"),
        "expected Attention Inbox badge count:\n{screen}"
    );

    // Default mode is All: Projects EXPANDED by default, Swarms COLLAPSED by default,
    // and running-only active counts (`Working` only: coordinator + director-a = 2).
    // Note: ratatui's TestBackend renders double-width emoji `📁` across 2 cells (`📁 ` + trailing space).
    assert!(
        screen.contains("▾ 📁") && screen.contains("Epsilon Core (2 active)"),
        "expected expanded active project header:\n{screen}"
    );
    assert!(
        screen.contains("├─ ▸ Wave 2 Build ● 2/5"),
        "expected active swarm collapsed by default with running counts:\n{screen}"
    );
    assert!(
        screen.contains("└─ ◇ Direct API Audit ○ [idle]"),
        "expected Codex-style direct project session under Epsilon Core:\n{screen}"
    );

    // Remote project badge from gateway snapshot.
    assert!(
        screen.contains("GPU Lab (1 active) [orcrist]"),
        "expected remote project badge:\n{screen}"
    );

    // Idle project Legacy Docs is visible and expanded by default in All mode!
    assert!(
        screen.contains("▾ 📁") && screen.contains("Legacy Docs (idle)"),
        "expected expanded idle project in All mode:\n{screen}"
    );

    // Expand `Wave 2 Build` swarm via Space -> shows flattened tree (coordinator omitted,
    // director-a promoted to depth 0, waiting/stopped/killed workers folded behind +3 retired).
    let sw_idx = state
        .project_tree_nav_rows()
        .iter()
        .position(|r| matches!(r, ProjectTreeNavRow::SwarmHeader { swarm_id, .. } if swarm_id.as_str() == "sw-build"))
        .expect("Wave 2 Build swarm row");
    state.sessions_overlay.tree_selected = sw_idx;
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    let expanded_swarm_screen = render_to_string(&state, 130, 36);
    assert!(
        expanded_swarm_screen.contains("├─ ▾ Wave 2 Build ● 2/5"),
        "expected expanded swarm header:\n{expanded_swarm_screen}"
    );
    assert!(
        !expanded_swarm_screen.contains("[C] coordinator"),
        "coordinator must be flattened out of worker tree:\n{expanded_swarm_screen}"
    );
    assert!(
        expanded_swarm_screen.contains("[D] director-a  ● working"),
        "expected director-a promoted to depth 0:\n{expanded_swarm_screen}"
    );
    assert!(
        expanded_swarm_screen.contains("▸ +3 retired (r to show)"),
        "expected waiting + retired workers folded by default:\n{expanded_swarm_screen}"
    );

    // Switching to Active-only mode folds idle projects at the bottom!
    assert!(state.handle_key(key(KeyCode::Char('a'))).is_empty());
    let active_screen = render_to_string(&state, 130, 34);
    assert!(
        active_screen.contains("▸ Idle Projects (1) [i: expand | a: active/all]"),
        "expected folded idle projects summary row in Active mode:\n{active_screen}"
    );
    assert!(
        !active_screen.contains("Legacy Docs"),
        "idle project should stay folded in Active mode until expanded:\n{active_screen}"
    );

    // Verify Attention Inbox hides count badge cleanly when count is 0.
    state.apply_inbox_list(vec![], 0);
    let zero_inbox_screen = render_to_string(&state, 130, 34);
    assert!(zero_inbox_screen.contains("▪ Attention Inbox"));
    assert!(
        !zero_inbox_screen.contains("▪ Attention Inbox (0)"),
        "Attention Inbox must not display a noisy (0) badge:\n{zero_inbox_screen}"
    );
}

#[test]
fn project_tree_keybindings_drive_ui_model_intents_and_direct_jumps() {
    let mut state = build_rich_multi_project_state();
    state.handle_key(ctrl('p'));
    assert_eq!(state.active_view, ActiveView::SessionsOverlay);

    // 1. Default is All; `a` toggles SidebarFilterMode::All <-> Active via UiIntent::SetSidebarFilterMode.
    assert_eq!(
        state.ui_model.sidebar_tree_view().filter_mode,
        SidebarFilterMode::All
    );
    let all_screen = render_to_string(&state, 130, 40);
    assert!(all_screen.contains("Workspaces [All]"));
    assert!(all_screen.contains("Legacy Docs"));
    assert!(all_screen.contains("Past Release"));

    assert!(state.handle_key(key(KeyCode::Char('a'))).is_empty());
    assert_eq!(
        state.ui_model.sidebar_tree_view().filter_mode,
        SidebarFilterMode::Active
    );

    // 2. In Active mode, `i` toggles Idle Projects via UiIntent::ToggleIdleProjects.
    assert!(state.handle_key(key(KeyCode::Char('i'))).is_empty());
    let idle_expanded_screen = render_to_string(&state, 130, 36);
    assert!(idle_expanded_screen.contains("▾ Idle Projects (1) [i: collapse | a: active/all]"));
    assert!(
        idle_expanded_screen.contains("▾ 📁")
            && idle_expanded_screen.contains("Legacy Docs (idle)")
    );
    assert!(state.handle_key(key(KeyCode::Char('i'))).is_empty());
    assert!(!render_to_string(&state, 130, 36).contains("Legacy Docs"));

    // 3. Expand Wave 2 Build swarm (swarms default collapsed), then press `r` to show inactive workers
    //    and navigate to `director-a` to collapse/expand via Left/Right.
    let sw_idx = state
        .project_tree_nav_rows()
        .iter()
        .position(|r| matches!(r, ProjectTreeNavRow::SwarmHeader { swarm_id, .. } if swarm_id.as_str() == "sw-build"))
        .expect("Wave 2 Build swarm row");
    state.sessions_overlay.tree_selected = sw_idx;
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());

    let nav_rows = state.project_tree_nav_rows();
    let dir_idx = nav_rows
        .iter()
        .position(
            |r| matches!(r, ProjectTreeNavRow::SwarmAgent { row, .. } if row.name == "director-a"),
        )
        .expect("director-a row");
    state.sessions_overlay.tree_selected = dir_idx;

    // 4. Press `r` while focused on a swarm agent -> reveals waiting + retired workers!
    assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
    let retired_shown_screen = render_to_string(&state, 130, 36);
    assert!(retired_shown_screen.contains("worker-1"));
    assert!(retired_shown_screen.contains("worker-old-1"));
    assert!(retired_shown_screen.contains("○ stopped"));
    assert!(retired_shown_screen.contains("worker-old-2"));
    assert!(retired_shown_screen.contains("✕ killed"));
    assert!(!retired_shown_screen.contains("+3 retired"));

    // Collapse/expand `director-a` via Left/Right (UiIntent::ToggleSwarmTreeNode).
    assert!(state.handle_key(key(KeyCode::Left)).is_empty());
    let dir_collapsed_screen = render_to_string(&state, 130, 36);
    assert!(
        dir_collapsed_screen.contains("▸ [D] director-a (+2)"),
        "expected collapsed director-a badge:\n{dir_collapsed_screen}"
    );
    assert!(!dir_collapsed_screen.contains("worker-1"));

    assert!(state.handle_key(key(KeyCode::Right)).is_empty());
    assert!(render_to_string(&state, 130, 36).contains("worker-1"));

    // Press `r` again to re-fold inactive/retired workers.
    assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
    assert!(render_to_string(&state, 130, 36).contains("+3 retired (r to show)"));

    // 5. Collapse and re-expand Project `epsilon` via Space (UiIntent::ToggleProjectGroup).
    let proj_idx = state
        .project_tree_nav_rows()
        .iter()
        .position(|r| matches!(r, ProjectTreeNavRow::ProjectHeader { slug, .. } if slug.as_str() == "epsilon"))
        .expect("epsilon project row");
    state.sessions_overlay.tree_selected = proj_idx;
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    assert!(!render_to_string(&state, 130, 36).contains("Wave 2 Build"));
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    assert!(render_to_string(&state, 130, 36).contains("Wave 2 Build"));

    // 6. Enter on Chief of Staff -> switches to `sess-cos`.
    state.sessions_overlay.tree_selected = 0;
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-cos"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);

    // 7. Enter on Attention Inbox -> opens InboxOverlay.
    state.handle_key(ctrl('p'));
    state.sessions_overlay.tree_selected = 1;
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::ListInbox]
    );
    assert_eq!(state.active_view, ActiveView::InboxOverlay);

    // 8. Enter on SwarmHeader (`Wave 2 Build`) -> opens SwarmOverlay for `sw-build`.
    state.handle_key(ctrl('p'));
    let sw_idx = state
        .project_tree_nav_rows()
        .iter()
        .position(|r| matches!(r, ProjectTreeNavRow::SwarmHeader { swarm_id, .. } if swarm_id.as_str() == "sw-build"))
        .expect("sw-build row");
    state.sessions_overlay.tree_selected = sw_idx;
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::OpenSwarm {
            swarm_id: Some(SwarmId::from("sw-build")),
        }]
    );
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);

    // 9. Enter on running SwarmAgent (`director-a`) -> switches straight to director-a's transcript.
    state.handle_key(ctrl('p'));
    let worker_idx = state
        .project_tree_nav_rows()
        .iter()
        .position(
            |r| matches!(r, ProjectTreeNavRow::SwarmAgent { row, .. } if row.name == "director-a"),
        )
        .expect("director-a row");
    state.sessions_overlay.tree_selected = worker_idx;
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-dir-a"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);

    // 10. Switch back to All mode (`a`) and Enter on idle DirectSession (`Direct API Audit`) -> `sess-direct-1`.
    state.handle_key(ctrl('p'));
    assert!(state.handle_key(key(KeyCode::Char('a'))).is_empty());
    let direct_idx = state
        .project_tree_nav_rows()
        .iter()
        .position(|r| matches!(r, ProjectTreeNavRow::DirectSession { session, .. } if session.session_id.as_str() == "sess-direct-1"))
        .expect("direct session row");
    state.sessions_overlay.tree_selected = direct_idx;
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        vec![TuiAction::SwitchSession {
            session_id: SessionId::from("sess-direct-1"),
        }]
    );
    assert_eq!(state.active_view, ActiveView::Transcript);

    // 11. Esc closes overlay cleanly.
    state.handle_key(ctrl('p'));
    assert_eq!(state.active_view, ActiveView::SessionsOverlay);
    assert!(state.handle_key(key(KeyCode::Esc)).is_empty());
    assert_eq!(state.active_view, ActiveView::Transcript);
}

#[test]
fn swarm_overlay_org_tree_summary_bar_role_badges_live_glyphs_and_retired_toggle() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let remote_peer = PeerId::from("peer-gpu-9");
    state
        .peer_labels
        .insert(remote_peer.clone(), "gpu-box".to_owned());
    state
        .ui_model
        .state_mut()
        .peer_labels
        .insert(remote_peer.clone(), "gpu-box".to_owned());

    let mut members = BTreeMap::new();
    members.insert(
        "coordinator".to_owned(),
        make_member(
            "coordinator",
            "sess-coord",
            MemberState::Waiting,
            None,
            0,
            "gemini-2.5-pro",
            None,
        ),
    );
    members.insert(
        "director-a".to_owned(),
        make_member(
            "director-a",
            "sess-dir-a",
            MemberState::Working,
            Some("coordinator"),
            1,
            "gemini-2.5-pro",
            None,
        ),
    );
    members.insert(
        "worker-1".to_owned(),
        make_member(
            "worker-1",
            "sess-w1",
            MemberState::Working,
            Some("director-a"),
            2,
            "gemini-2.5-flash",
            Some(remote_peer),
        ),
    );
    members.insert(
        "worker-ret".to_owned(),
        make_member(
            "worker-ret",
            "sess-ret",
            MemberState::Stopped,
            Some("director-a"),
            2,
            "gemini-2.5-flash",
            None,
        ),
    );
    members.insert(
        "worker-kill".to_owned(),
        make_member(
            "worker-kill",
            "sess-kill",
            MemberState::Killed,
            Some("coordinator"),
            1,
            "gemini-2.5-flash",
            None,
        ),
    );

    state.apply_swarm_snapshot(SwarmSnapshot {
        roster: SwarmRoster {
            swarm_id: SwarmId::from("sw-org"),
            title: "Org Tree Swarm".to_owned(),
            base_repo_path: "/work/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members,
            stall_timeout_ms: None,
            created_at_ms: 1_000,
            archived: false,
            archived_at_ms: None,
        },
        board: vec![],
        last_seq: 1,
    });

    state.handle_key(key(KeyCode::Tab));
    assert_eq!(state.active_view, ActiveView::SwarmOverlay);

    // Default: coordinator flattened, retired hidden, crisp summary bar + Unicode rails + role badges + live glyphs + node pill.
    let active_screen = render_to_string(&state, 130, 26);
    assert!(
        active_screen.contains("Working: 2 · ◐ Waiting: 1 · ○ Retired: 2 [r: show +2 retired]"),
        "expected top summary bar:\n{active_screen}"
    );
    assert!(!active_screen.contains("coordinator [C]"));
    assert!(active_screen.contains("▾ director-a [D]"));
    assert!(active_screen.contains("● working"));
    assert!(active_screen.contains("└─ worker-1 [node:gpu-box] [W]"));
    assert!(!active_screen.contains("worker-ret"));
    assert!(!active_screen.contains("worker-kill"));

    // Press `r` -> retired workers appear with `○ stopped` and `✕ killed` glyphs and updated rails.
    assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
    let full_screen = render_to_string(&state, 130, 26);
    assert!(full_screen.contains("[r: hide retired]"));
    assert!(full_screen.contains("▾ director-a [D]"));
    assert!(full_screen.contains("├─ worker-1 [node:gpu-box] [W]"));
    assert!(full_screen.contains("└─ worker-ret [W]"));
    assert!(full_screen.contains("○ stopped"));
    assert!(full_screen.contains("worker-kill [W]"));
    assert!(full_screen.contains("✕ killed"));

    // Collapse `director-a` (already index 0) via Space -> shows `(+2)` descendants, hides children.
    assert!(state.handle_key(key(KeyCode::Char(' '))).is_empty());
    let collapsed_screen = render_to_string(&state, 130, 26);
    assert!(collapsed_screen.contains("▸ director-a (+2) [D]"));
    assert!(!collapsed_screen.contains("worker-1"));
    assert!(!collapsed_screen.contains("worker-ret"));

    // Expand via Right and toggle `r` back to hide retired workers cleanly.
    assert!(state.handle_key(key(KeyCode::Right)).is_empty());
    assert!(state.handle_key(key(KeyCode::Char('r'))).is_empty());
    let refolded_screen = render_to_string(&state, 130, 26);
    assert!(refolded_screen.contains("[r: show +2 retired]"));
    assert!(!refolded_screen.contains("worker-kill"));
}

#[test]
fn panic_free_resize_sweep_across_extreme_terminal_dimensions() {
    let mut state = build_rich_multi_project_state();

    // Inject hostile ANSI/OSC/bidi payloads into a project title and verify sanitization + zero panics.
    state.apply_project_record(make_project(
        "hostile-proj",
        "\x1b[31mEvil\x1b]0;pwn\x07\u{202E}Project",
        "/work/evil",
    ));

    let dimensions = [
        (0, 0),
        (1, 1),
        (2, 2),
        (4, 3),
        (10, 5),
        (20, 8),
        (40, 12),
        (80, 24),
        (160, 48),
        (200, 60),
    ];

    // 1. Project-Grouped Tree Navigator (expanded, idle shown, retired shown).
    state.handle_key(ctrl('p'));
    state.handle_key(key(KeyCode::Char('i')));
    for &(w, h) in &dimensions {
        let rendered = render_to_string(&state, w, h);
        assert!(
            !rendered.contains('\x1b'),
            "raw ANSI escape leaked at {w}x{h}"
        );
        assert!(
            !rendered.contains('\u{202E}'),
            "bidi override leaked at {w}x{h}"
        );
    }

    // 2. Swarm Org-Tree Overlay (both retired hidden and retired shown + board composer active).
    if let Some(roster) = state
        .ui_model
        .state()
        .swarm_rosters
        .values()
        .next()
        .cloned()
    {
        state.set_swarm_roster(roster);
    }
    state.active_view = ActiveView::SwarmOverlay;
    for show_retired in [false, true] {
        if show_retired {
            state.handle_key(key(KeyCode::Char('r')));
        }
        for &(w, h) in &dimensions {
            let rendered = render_to_string(&state, w, h);
            assert!(
                !rendered.contains('\x1b'),
                "raw ANSI escape leaked in SwarmOverlay at {w}x{h}"
            );
        }
    }
}
