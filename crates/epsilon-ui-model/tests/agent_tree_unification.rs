//! Unit & integration tests for ADR 0028 PR 4:
//! Unified 2-route `AgentTree` logical UI model (`crates/epsilon-ui-model`).

use std::collections::BTreeMap;

use epsilon_proto::{
    AgentDisposition, AgentId, AgentNode, BoardBinding, CosBoundaryPolicy, CosSummary,
    MESH_COS_SCOPE_ID, MemberFaultCounters, MemberState, ModelConfig, PeerId, PrivacyBoundary,
    ProjectKind, ProjectRecord, ProjectSlug, PromptMode, ReplicationScope, RpcId, RpcOutcome,
    RpcResponse, ScopeId, ScopePolicy, ServerFrame, SessionId, SessionState, SwarmId, SwarmMember,
    SwarmRoster, UserAgentPlacement, UserAgentRecord, WaitReason, WorkspaceMode,
};
use epsilon_ui_model::{
    ActiveModal, AgentTab, CanonicalRoute, ParsedSlashCommand, RemoteSessionContext,
    SLASH_COMMANDS, SidebarTreeView, SpawnAgentModalState, SurfaceCapabilities, SwarmKey, SwarmTab,
    UiEffect, UiEvent, UiIntent, UiModel, UiRoute, UiWireInput, WebSessionSummary, WebSwarmSummary,
    filter_slash_commands, parse_slash_command,
};
use serde_json::{Value, json};

#[allow(clippy::too_many_arguments)]
fn make_node(
    id: &str,
    slug: &str,
    parent_id: Option<&str>,
    session_id: &str,
    label: &str,
    project: Option<&str>,
    privacy: PrivacyBoundary,
    disposition: AgentDisposition,
) -> AgentNode {
    AgentNode {
        id: AgentId::new(id).expect("valid agent id"),
        slug: slug.to_owned(),
        parent_id: parent_id.map(|p| AgentId::new(p).expect("valid parent id")),
        session_id: SessionId::from(session_id),
        label: label.to_owned(),
        project: project.map(ProjectSlug::from),
        privacy,
        replication: if privacy == PrivacyBoundary::Sealed {
            ReplicationScope::OwnerDevicesOnly
        } else {
            ReplicationScope::MeshWide
        },
        single_voice: false,
        policy: ScopePolicy::default(),
        model: ModelConfig::new("gemini-4-neon"),
        workspace_mode: WorkspaceMode::Worktree,
        workspace_path: format!("/srv/{slug}"),
        branch: None,
        direnv_mode: None,
        shared_cached_content: None,
        has_memory: false,
        boot_skills: Vec::new(),
        board: None,
        disposition,
        dispatch_epoch: 0,
        fault_counters: MemberFaultCounters::default(),
        ephemeral: false,
        enabled: true,
        archived: false,
        archived_at_ms: None,
        provenance: None,
        pinned_node: None,
        lease_epoch: 0,
        remote_dispatched: false,
        created_at_ms: 100,
        updated_at_ms: 200,
    }
}

fn rpc_calls(effects: &[UiEffect]) -> Vec<(u64, String, Value)> {
    effects
        .iter()
        .filter_map(|eff| match eff {
            UiEffect::RpcCall {
                id, method, params, ..
            } => Some((*id, method.clone(), params.clone())),
            _ => None,
        })
        .collect()
}

fn ok_frame(id: u64, result: Value) -> UiWireInput {
    UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::Response(RpcResponse {
            id: RpcId::from(id),
            outcome: RpcOutcome::Ok(result),
        }),
    }
}

#[test]
fn hydrates_agent_nodes_from_pr2_agent_tree_and_agent_list_payloads() {
    let mut model = UiModel::new(SurfaceCapabilities::web(), 1_000);

    let mut root = make_node(
        MESH_COS_SCOPE_ID,
        "root",
        None,
        "sess-root",
        "Chief of Staff",
        None,
        PrivacyBoundary::Standard,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    root.has_memory = true;
    root.policy.persistent = Some(true);

    let mut eps_cos = make_node(
        "cos.epsilon",
        "epsilon",
        Some(MESH_COS_SCOPE_ID),
        "sess-cos-eps",
        "Epsilon CoS",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    eps_cos.has_memory = true;
    eps_cos.policy.persistent = Some(true);

    let mut coord = make_node(
        "sw-1",
        "sw-1",
        Some("cos.epsilon"),
        "sess-coord",
        "Coordinator",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Waiting {
            reason: WaitReason::Children,
        },
    );
    coord.board = Some(BoardBinding {
        board_scope_id: ScopeId::new("sw-1").unwrap(),
        handle: "coordinator".to_owned(),
        last_board_seq: 12,
    });

    let mut worker = make_node(
        "sw-1.maker-1",
        "maker-1",
        Some("sw-1"),
        "sess-maker-1",
        "Maker 1",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    worker.board = Some(BoardBinding {
        board_scope_id: ScopeId::new("sw-1").unwrap(),
        handle: "maker-1".to_owned(),
        last_board_seq: 12,
    });

    let mut sealed_cos = make_node(
        "cos.finances",
        "finances",
        Some(MESH_COS_SCOPE_ID),
        "sess-cos-fin",
        "Finances CoS",
        Some("finances"),
        PrivacyBoundary::Sealed,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    sealed_cos.has_memory = true;

    let solo = make_node(
        "solo-1",
        "solo-1",
        None,
        "sess-solo-1",
        "Quick Scratchpad",
        None,
        PrivacyBoundary::Standard,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );

    // Pre-insert a stale collapsed ID to verify unscoped hydration prunes stale entries.
    model
        .state_mut()
        .collapsed_agent_nodes
        .insert(AgentId::new("stale-node").unwrap());

    let upd = model.dispatch(UiIntent::Ui(UiEvent::RefreshAgents));
    let calls = rpc_calls(&upd.effects);
    let tree_req = calls
        .iter()
        .find(|(_, method, _)| method == "agent.tree")
        .expect("RefreshAgents emits agent.tree");

    let payload = json!({
        "roots": [],
        "total": 6,
        "nodes": [
            { "path": "/", "node": root },
            { "path": "/epsilon", "node": eps_cos },
            { "path": "/epsilon/sw-1", "node": coord },
            { "path": "/epsilon/sw-1/maker-1", "node": worker },
            { "path": "/finances", "node": sealed_cos },
            { "path": "/solo-1", "node": solo },
        ],
    });
    let _ = model.apply_wire(ok_frame(tree_req.0, payload));

    assert_eq!(model.state().agent_nodes.len(), 6);
    assert_eq!(
        model
            .state()
            .agent_node_paths
            .get(&AgentId::new("sw-1.maker-1").unwrap())
            .map(String::as_str),
        Some("/epsilon/sw-1/maker-1")
    );
    assert!(
        !model
            .state()
            .collapsed_agent_nodes
            .contains(&AgentId::new("stale-node").unwrap()),
        "unscoped agent.tree must prune stale collapsed markers"
    );

    // Also verify scoped `agent.list` merges a new node without wiping unrelated nodes.
    model.state_mut().active_swarm_id = Some(SwarmId::from("sw-1"));
    let upd2 = model.dispatch(UiIntent::Ui(UiEvent::RefreshAgents));
    let list_req = rpc_calls(&upd2.effects)
        .into_iter()
        .find(|(_, method, _)| method == "agent.list")
        .expect("RefreshAgents emits agent.list");
    let worker2 = make_node(
        "sw-1.maker-2",
        "maker-2",
        Some("sw-1"),
        "sess-maker-2",
        "Maker 2",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    let _ = model.apply_wire(ok_frame(
        list_req.0,
        json!({
            "agents": [],
            "count": 1,
            "nodes": [
                { "path": "/epsilon/sw-1/maker-2", "node": worker2 },
            ],
        }),
    ));
    assert_eq!(model.state().agent_nodes.len(), 7);
    assert!(
        model
            .state()
            .agent_nodes
            .contains_key(&AgentId::new("cos.finances").unwrap()),
        "scoped agent.list must preserve unrelated nodes"
    );
}

#[test]
fn fallback_synthesizes_agent_tree_from_legacy_state_including_sealed_narrowing() {
    let mut model = UiModel::new(SurfaceCapabilities::web(), 1_000);
    let state = model.state_mut();

    // Populate ONLY legacy state (`agent_nodes` remains empty).
    state.user_agent = Some(UserAgentRecord {
        session_id: SessionId::from("sess-ua"),
        placement: UserAgentPlacement::Pinned {
            server_id: "mac-owner".to_owned(),
        },
        epoch: 3,
        home_dir: "/home/u/.epsilon/user-agent".to_owned(),
        model: ModelConfig::new("gemini-4-neon"),
        created_at_ms: 10,
        updated_at_ms: 20,
    });

    let proj_eps: ProjectRecord = serde_json::from_value(json!({
        "slug": "epsilon",
        "title": "Epsilon Core",
        "repo_path": "/srv/epsilon",
        "created_at_ms": 1,
        "updated_at_ms": 1
    }))
    .unwrap();
    let proj_fin: ProjectRecord = serde_json::from_value(json!({
        "slug": "finances",
        "title": "Finances",
        "kind": "area",
        "repo_path": "/srv/finances",
        "cos": {
            "enabled": true,
            "boundary": "sealed",
            "replication_scope": "owner_devices_only"
        },
        "created_at_ms": 1,
        "updated_at_ms": 1
    }))
    .unwrap();
    assert_eq!(proj_fin.kind, ProjectKind::Area);
    state.projects.push(proj_eps);
    state.projects.push(proj_fin);

    state.cos_instances.insert(
        ScopeId::new("cos.epsilon").unwrap(),
        CosSummary {
            cos_id: ScopeId::new("cos.epsilon").unwrap(),
            project: Some(ProjectSlug::from("epsilon")),
            label: "Epsilon CoS".to_owned(),
            boundary: CosBoundaryPolicy::Standard,
            replication_scope: ReplicationScope::MeshWide,
            enabled: true,
            session_id: SessionId::from("sess-cos-eps"),
            pinned_node: Some(PeerId::from("mac-owner")),
            epoch: 2,
        },
    );
    // Deliberately mark CosSummary boundary Standard while ProjectRecord is Sealed to test OR narrowing!
    state.cos_instances.insert(
        ScopeId::new("cos.finances").unwrap(),
        CosSummary {
            cos_id: ScopeId::new("cos.finances").unwrap(),
            project: Some(ProjectSlug::from("finances")),
            label: "Finances CoS".to_owned(),
            boundary: CosBoundaryPolicy::Standard,
            replication_scope: ReplicationScope::OwnerDevicesOnly,
            enabled: true,
            session_id: SessionId::from("sess-cos-fin"),
            pinned_node: Some(PeerId::from("mac-owner")),
            epoch: 1,
        },
    );

    let sw_id = SwarmId::from("sw-ui");
    let mut members = BTreeMap::new();
    members.insert(
        "coordinator".to_owned(),
        SwarmMember {
            name: "coordinator".to_owned(),
            session_id: SessionId::from("sess-coord"),
            model: ModelConfig::new("gemini-4-neon"),
            state: MemberState::Waiting,
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: "/srv/epsilon".to_owned(),
            branch: Some("main".to_owned()),
            parent: None,
            spawned_by: None,
            depth: 0,
            last_board_seq: 5,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            disposition: None,
        },
    );
    members.insert(
        "maker-1".to_owned(),
        SwarmMember {
            name: "maker-1".to_owned(),
            session_id: SessionId::from("sess-maker-1"),
            model: ModelConfig::new("gemini-4-neon"),
            state: MemberState::Working,
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: "/srv/epsilon/.worktrees/maker-1".to_owned(),
            branch: Some("maker-1".to_owned()),
            parent: Some("coordinator".to_owned()),
            spawned_by: Some("coordinator".to_owned()),
            depth: 1,
            last_board_seq: 5,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            disposition: None,
        },
    );
    state.swarms.push(WebSwarmSummary {
        swarm_id: sw_id.clone(),
        title: "UI Unification".to_owned(),
        member_count: 2,
        project: Some(ProjectSlug::from("epsilon")),
        host_peer: None,
    });
    state.swarm_rosters.insert(
        SwarmKey::local(sw_id.clone()),
        SwarmRoster {
            swarm_id: sw_id,
            title: "UI Unification".to_owned(),
            base_repo_path: "/srv/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            created_at_ms: 50,
            stall_timeout_ms: None,
            archived: false,
            archived_at_ms: None,
            members,
        },
    );
    // Swarm member session in `sessions` MUST NOT be duplicated as a detached solo node.
    state.sessions.push(WebSessionSummary {
        session_id: SessionId::from("sess-maker-1"),
        title: Some("maker-1".to_owned()),
        workspace_path: "/srv/epsilon".to_owned(),
        state: SessionState::Streaming,
        model: None,
        swarm_id: Some(SwarmId::from("sw-ui")),
        agent_name: Some("maker-1".to_owned()),
        project_key: None,
        host_peer: None,
    });
    // Detached solo session.
    state.sessions.push(WebSessionSummary {
        session_id: SessionId::from("sess-solo-notes"),
        title: Some("Solo Scratchpad".to_owned()),
        workspace_path: "/tmp/notes".to_owned(),
        state: SessionState::Idle,
        model: Some(ModelConfig::new("gpt-5.4")),
        swarm_id: None,
        agent_name: None,
        project_key: None,
        host_peer: None,
    });

    assert!(model.state().agent_nodes.is_empty());
    let view = model.agent_tree_sidebar_view();
    assert_eq!(view.total_nodes, 6);
    assert_eq!(view.active_nodes, 1);
    assert_eq!(view.roots.len(), 2);

    // Root 0: Chief of Staff ("/")
    let root = &view.roots[0];
    assert!(root.is_root);
    assert!(root.is_persistent);
    assert_eq!(root.path, "/");
    assert_eq!(root.depth, 0);
    assert_eq!(root.children.len(), 2);

    // Project CoS children: epsilon & finances (both persistent, sorted deterministically by slug).
    let eps = &root.children[0];
    assert_eq!(eps.slug, "epsilon");
    assert_eq!(eps.path, "/epsilon");
    assert_eq!(eps.depth, 1);
    assert_eq!(eps.privacy, PrivacyBoundary::Standard);
    assert_eq!(eps.children.len(), 1);

    // Coordinator -> Worker
    let coord = &eps.children[0];
    assert_eq!(coord.slug, "sw-ui");
    assert_eq!(coord.path, "/epsilon/sw-ui");
    assert_eq!(coord.depth, 2);
    assert_eq!(coord.board_handle.as_deref(), Some("coordinator"));
    assert_eq!(coord.children.len(), 1);

    let worker = &coord.children[0];
    assert_eq!(worker.slug, "maker-1");
    assert_eq!(worker.path, "/epsilon/sw-ui/maker-1");
    assert_eq!(worker.depth, 3);
    assert!(worker.is_active);
    assert_eq!(worker.board_handle.as_deref(), Some("maker-1"));

    // Sealed Finances CoS preserved via OR semantics!
    let fin = &root.children[1];
    assert_eq!(fin.slug, "finances");
    assert_eq!(fin.path, "/finances");
    assert_eq!(fin.privacy, PrivacyBoundary::Sealed);

    // Root 1: Detached Solo
    let solo = &view.roots[1];
    assert!(!solo.is_root);
    assert_eq!(solo.label, "Solo Scratchpad");
    assert_eq!(solo.model_id, "gpt-5.4");
    assert_eq!(solo.depth, 0);
}

#[test]
fn recursive_agent_tree_sidebar_view_sorts_deterministically_tracks_badges_and_toggles_collapse() {
    let mut model = UiModel::new(SurfaceCapabilities::web(), 1_000);

    let mut root = make_node(
        MESH_COS_SCOPE_ID,
        "root",
        None,
        "sess-root",
        "Chief of Staff",
        None,
        PrivacyBoundary::Standard,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    root.has_memory = true;
    root.policy.persistent = Some(true);

    let mut proj_b_idle = make_node(
        "cos.beta",
        "beta",
        Some(MESH_COS_SCOPE_ID),
        "sess-beta",
        "Beta CoS",
        Some("beta"),
        PrivacyBoundary::Sealed,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    proj_b_idle.has_memory = true;

    let mut proj_a_working = make_node(
        "cos.zeta",
        "zeta",
        Some(MESH_COS_SCOPE_ID),
        "sess-zeta",
        "Zeta CoS",
        Some("zeta"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    proj_a_working.has_memory = true;

    let mut coord = make_node(
        "sw-z",
        "sw-z",
        Some("cos.zeta"),
        "sess-sw-z",
        "Zeta Swarm",
        Some("zeta"),
        PrivacyBoundary::Standard,
        AgentDisposition::Waiting {
            reason: WaitReason::Children,
        },
    );
    coord.board = Some(BoardBinding {
        board_scope_id: ScopeId::new("sw-z").unwrap(),
        handle: "coordinator".to_owned(),
        last_board_seq: 9,
    });

    let worker_idle = make_node(
        "sw-z.a-idle",
        "a-idle",
        Some("sw-z"),
        "sess-a-idle",
        "A Idle",
        Some("zeta"),
        PrivacyBoundary::Standard,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    let worker_working = make_node(
        "sw-z.z-working",
        "z-working",
        Some("sw-z"),
        "sess-z-working",
        "Z Working",
        Some("zeta"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    let mut worker_archived = make_node(
        "sw-z.0-archived",
        "0-archived",
        Some("sw-z"),
        "sess-0-archived",
        "Archived Worker",
        Some("zeta"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    worker_archived.archived = true;

    let solo = make_node(
        "solo-free",
        "solo-free",
        None,
        "sess-solo-free",
        "Detached Solo",
        None,
        PrivacyBoundary::OwnerPrivate,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );

    {
        let st = model.state_mut();
        for node in [
            root,
            proj_b_idle,
            proj_a_working,
            coord,
            worker_idle,
            worker_working,
            worker_archived,
            solo,
        ] {
            st.agent_nodes.insert(node.id.clone(), node);
        }
        st.unread_mentions_by_swarm
            .entry(SwarmKey::local(SwarmId::from("sw-z")))
            .or_default()
            .insert("coordinator".to_owned(), 3);
    }

    let sidebar = model.sidebar_tree_view();
    let tree = &sidebar.agent_tree;
    assert_eq!(tree, &model.agent_tree_sidebar_view());
    assert_eq!(tree.total_nodes, 8);
    // Active nodes: cos.zeta + sw-z.z-working (archived node is never active).
    assert_eq!(tree.active_nodes, 2);
    assert_eq!(tree.roots.len(), 2);
    assert_eq!(tree.roots[0].id.as_str(), MESH_COS_SCOPE_ID);
    assert_eq!(tree.roots[1].id.as_str(), "solo-free");
    assert_eq!(tree.roots[1].privacy, PrivacyBoundary::OwnerPrivate);

    // Under Root: active `zeta` sorts before idle `beta` (even though "beta" < "zeta").
    let root_children = &tree.roots[0].children;
    assert_eq!(root_children[0].slug, "zeta");
    assert_eq!(root_children[1].slug, "beta");
    assert_eq!(root_children[1].privacy, PrivacyBoundary::Sealed);

    // Under Coordinator `sw-z`: active `z-working` -> idle `a-idle` -> archived `0-archived`.
    let coord_view = &root_children[0].children[0];
    assert_eq!(coord_view.unread_mentions, 3);
    assert_eq!(coord_view.children.len(), 3);
    assert_eq!(coord_view.children[0].slug, "z-working");
    assert!(coord_view.children[0].is_active);
    assert_eq!(coord_view.children[1].slug, "a-idle");
    assert!(!coord_view.children[1].is_active);
    assert_eq!(coord_view.children[2].slug, "0-archived");
    assert!(coord_view.children[2].archived);
    assert!(!coord_view.children[2].is_active);

    // Toggle collapse/expand cleanly.
    let coord_id = AgentId::new("sw-z").unwrap();
    let _ = model.dispatch(UiIntent::ToggleAgentNodeCollapsed {
        node_id: coord_id.clone(),
    });
    assert!(
        model.agent_tree_sidebar_view().roots[0].children[0].children[0].collapsed,
        "node should be collapsed after first toggle"
    );
    let _ = model.dispatch(UiIntent::ToggleAgentNodeCollapsed { node_id: coord_id });
    assert!(
        !model.agent_tree_sidebar_view().roots[0].children[0].children[0].collapsed,
        "node should expand again after second toggle"
    );

    // Verify SidebarTreeView backwards-compat deserialization when `agent_tree` is omitted.
    let mut val = serde_json::to_value(&sidebar).expect("serialize SidebarTreeView");
    val.as_object_mut().unwrap().remove("agent_tree");
    let decoded: SidebarTreeView =
        serde_json::from_value(val).expect("deserialize legacy SidebarTreeView without agent_tree");
    assert!(decoded.agent_tree.roots.is_empty());
    assert_eq!(decoded.agent_tree.total_nodes, 0);
}

#[test]
fn canonical_two_route_and_agent_tree_actions_emit_canonical_rpcs() {
    let mut model = UiModel::new(SurfaceCapabilities::web(), 1_000);

    let mut coord = make_node(
        "sw-1",
        "sw-1",
        Some("cos.epsilon"),
        "sess-coord",
        "Swarm 1",
        Some("epsilon"),
        PrivacyBoundary::Sealed,
        AgentDisposition::Working,
    );
    coord.board = Some(BoardBinding {
        board_scope_id: ScopeId::new("sw-1").unwrap(),
        handle: "coordinator".to_owned(),
        last_board_seq: 4,
    });
    let mut eps_cos = make_node(
        "cos.epsilon",
        "epsilon",
        None,
        "sess-cos-eps",
        "Epsilon CoS",
        Some("epsilon"),
        PrivacyBoundary::Sealed,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    eps_cos.has_memory = true;
    model
        .state_mut()
        .agent_nodes
        .insert(eps_cos.id.clone(), eps_cos);
    model
        .state_mut()
        .agent_nodes
        .insert(coord.id.clone(), coord.clone());

    // 1. SelectAgentNode -> UiRoute::Agent (Board tab emits board.list + session.open).
    let sel = model.dispatch(UiIntent::SelectAgentNode {
        node_id: coord.id.clone(),
        tab: Some(AgentTab::Board),
    });
    assert_eq!(
        model.current_route(),
        UiRoute::Agent {
            peer_id: None,
            node_id: coord.id.clone(),
            tab: AgentTab::Board,
        }
    );
    assert_eq!(
        model.canonical_route(),
        CanonicalRoute::Agent {
            peer_id: None,
            node_id: coord.id.clone(),
            tab: AgentTab::Board,
        }
    );
    assert_eq!(
        model.agent_tree_sidebar_view().selected_node_id,
        Some(coord.id.clone())
    );
    let sel_methods: Vec<String> = rpc_calls(&sel.effects)
        .into_iter()
        .map(|(_, m, _)| m)
        .collect();
    assert!(sel_methods.contains(&"board.list".to_owned()));
    assert!(sel_methods.contains(&"session.open".to_owned()));

    // Verify UiRoute::to_canonical across all legacy variants.
    assert_eq!(
        UiRoute::Inbox.to_canonical(model.state()),
        CanonicalRoute::Inbox
    );
    assert_eq!(
        UiRoute::ChiefOfStaff { peer_id: None }.to_canonical(model.state()),
        CanonicalRoute::Agent {
            peer_id: None,
            node_id: AgentId::new(MESH_COS_SCOPE_ID).unwrap(),
            tab: AgentTab::Chat,
        }
    );
    assert_eq!(
        UiRoute::Project {
            peer_id: None,
            slug: ProjectSlug::from("epsilon"),
        }
        .to_canonical(model.state()),
        CanonicalRoute::Agent {
            peer_id: None,
            node_id: AgentId::new("cos.epsilon").unwrap(),
            tab: AgentTab::Chat,
        }
    );
    assert_eq!(
        UiRoute::Swarm {
            key: SwarmKey::local(SwarmId::from("sw-1")),
            tab: SwarmTab::Board,
        }
        .to_canonical(model.state()),
        CanonicalRoute::Agent {
            peer_id: None,
            node_id: AgentId::new("sw-1").unwrap(),
            tab: AgentTab::Board,
        }
    );
    assert_eq!(
        UiRoute::Session {
            peer_id: None,
            session_id: SessionId::from("sess-coord"),
        }
        .to_canonical(model.state()),
        CanonicalRoute::Agent {
            peer_id: None,
            node_id: AgentId::new("sw-1").unwrap(),
            tab: AgentTab::Chat,
        }
    );

    // 2. ActiveModal::SpawnAgent pre-populates parent path, project, and Sealed privacy.
    let _ = model.dispatch(UiIntent::Ui(UiEvent::OpenModal {
        modal: ActiveModal::SpawnAgent,
        project: None,
    }));
    let modal = model.modal_view();
    assert_eq!(modal.active_modal, ActiveModal::SpawnAgent);
    let form = modal.spawn_agent.expect("spawn_agent modal form populated");
    assert_eq!(form.parent_id.as_deref(), Some("/epsilon/sw-1"));
    assert_eq!(form.project, Some(ProjectSlug::from("epsilon")));
    assert_eq!(form.privacy, PrivacyBoundary::Sealed);

    let updated_form = SpawnAgentModalState {
        parent_id: Some("/epsilon/sw-1".to_owned()),
        name: "reviewer".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        workspace_mode: WorkspaceMode::Fork,
        skills: vec!["builtin:self-reflect".to_owned()],
        has_memory: true,
        privacy: PrivacyBoundary::Sealed,
        model: Some("gemini-4-neon".to_owned()),
        brief: Some("review PR 4".to_owned()),
        persistent: false,
        new_board: true,
    };
    let _ = model.dispatch(UiIntent::UpdateSpawnAgentModal {
        form: updated_form.clone(),
    });
    assert_eq!(model.modal_view().spawn_agent, Some(updated_form));

    // 3. SendToAgent emits canonical `agent.send`.
    let send_upd = model.dispatch(UiIntent::SendToAgent {
        target: "/epsilon/sw-1".to_owned(),
        prompt: "Report status".to_owned(),
        mode: Some("steer".to_owned()),
        wait: false,
    });
    let send_calls = rpc_calls(&send_upd.effects);
    assert_eq!(send_calls.len(), 1);
    assert_eq!(send_calls[0].1, "agent.send");
    assert_eq!(send_calls[0].2["target"], "/epsilon/sw-1");
    assert_eq!(send_calls[0].2["prompt"], "Report status");
    assert_eq!(send_calls[0].2["mode"], "steer");
    assert_eq!(send_calls[0].2["wait"], false);

    // 4. SpawnAgentNode emits canonical `agent.spawn` with `parent` and all unified fields.
    let spawn_upd = model.dispatch(UiIntent::SpawnAgentNode {
        parent: Some("/epsilon/sw-1".to_owned()),
        name: "reviewer".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        workspace_mode: WorkspaceMode::Fork,
        skills: vec!["builtin:self-reflect".to_owned()],
        has_memory: true,
        privacy: PrivacyBoundary::Sealed,
        model: Some("gemini-4-neon".to_owned()),
        brief: Some("Audit PR 4".to_owned()),
        persistent: true,
        new_board: true,
    });
    let spawn_calls = rpc_calls(&spawn_upd.effects);
    assert_eq!(spawn_calls.len(), 1);
    assert_eq!(spawn_calls[0].1, "agent.spawn");
    assert_eq!(spawn_calls[0].2["parent"], "/epsilon/sw-1");
    assert_eq!(spawn_calls[0].2["name"], "reviewer");
    assert_eq!(spawn_calls[0].2["project"], "epsilon");
    assert_eq!(spawn_calls[0].2["workspace_mode"], "fork");
    assert_eq!(spawn_calls[0].2["skills"], json!(["builtin:self-reflect"]));
    assert_eq!(spawn_calls[0].2["has_memory"], true);
    assert_eq!(spawn_calls[0].2["privacy"], "sealed");
    assert_eq!(spawn_calls[0].2["model"], "gemini-4-neon");
    assert_eq!(spawn_calls[0].2["brief"], "Audit PR 4");
    assert_eq!(spawn_calls[0].2["persistent"], true);
    assert_eq!(spawn_calls[0].2["new_board"], true);

    // Hydrate spawned `AgentNode` directly from daemon `agent.spawn` response!
    let spawned_node = make_node(
        "sw-1.reviewer",
        "reviewer",
        Some("sw-1"),
        "sess-reviewer",
        "Reviewer",
        Some("epsilon"),
        PrivacyBoundary::Sealed,
        AgentDisposition::Working,
    );
    let _ = model.apply_wire(ok_frame(
        spawn_calls[0].0,
        json!({
            "node": spawned_node,
            "path": "/epsilon/sw-1/reviewer",
        }),
    ));
    assert!(
        model
            .state()
            .agent_nodes
            .contains_key(&AgentId::new("sw-1.reviewer").unwrap())
    );
    assert_eq!(
        model.state().active_agent_id,
        Some(AgentId::new("sw-1.reviewer").unwrap())
    );

    // 5. RequestAgentDigest emits canonical `agent.digest` and stores digest snapshot.
    let dig_upd = model.dispatch(UiIntent::RequestAgentDigest {
        target: Some("/epsilon".to_owned()),
        project: Some(ProjectSlug::from("epsilon")),
    });
    let dig_calls = rpc_calls(&dig_upd.effects);
    assert_eq!(dig_calls.len(), 1);
    assert_eq!(dig_calls[0].1, "agent.digest");
    assert_eq!(dig_calls[0].2["target"], "/epsilon");
    assert_eq!(dig_calls[0].2["project"], "epsilon");
    let _ = model.apply_wire(ok_frame(
        dig_calls[0].0,
        json!({
            "target": "/epsilon",
            "total_nodes": 3,
            "working": 2,
            "blocked_or_faulted": 0
        }),
    ));
    assert!(model.state().last_agent_digest.is_some());
    assert!(
        model
            .state()
            .status_banner
            .as_deref()
            .unwrap_or("")
            .contains("Digest for /epsilon: 3 nodes")
    );

    // 6. Fail-closed read-only remote guard blocks SendToAgent & SpawnAgentNode mutations.
    model.state_mut().remote_session_view = Some(RemoteSessionContext {
        peer_id: PeerId::from("remote-readonly"),
        node_label: "mac-remote".to_owned(),
        session_id: SessionId::from("sess-remote"),
    });
    let blocked_send = model.dispatch(UiIntent::SendToAgent {
        target: "/".to_owned(),
        prompt: "should not send".to_owned(),
        mode: None,
        wait: false,
    });
    assert!(rpc_calls(&blocked_send.effects).is_empty());
    let blocked_spawn = model.dispatch(UiIntent::SpawnAgentNode {
        parent: Some("/".to_owned()),
        name: "blocked".to_owned(),
        project: None,
        workspace_mode: WorkspaceMode::None,
        skills: Vec::new(),
        has_memory: false,
        privacy: PrivacyBoundary::Standard,
        model: None,
        brief: None,
        persistent: false,
        new_board: false,
    });
    assert!(rpc_calls(&blocked_spawn.effects).is_empty());
}

#[test]
fn unified_slash_commands_parse_and_execute_canonically() {
    // Canonical ADR 0028 slash commands present; duplicate `/user-agent` removed.
    for cmd in ["/send", "/tree", "/spawn", "/digest", "/branches"] {
        assert!(
            SLASH_COMMANDS.iter().any(|s| s.name == cmd),
            "expected {cmd} in SLASH_COMMANDS"
        );
    }
    assert!(
        !SLASH_COMMANDS.iter().any(|s| s.name == "/user-agent"),
        "duplicate /user-agent must be removed from SLASH_COMMANDS"
    );
    assert!(
        filter_slash_commands("/bra")
            .iter()
            .any(|s| s.name == "/branches")
    );
    assert!(
        filter_slash_commands("/sen")
            .iter()
            .any(|s| s.name == "/send")
    );
    assert!(
        filter_slash_commands("/dig")
            .iter()
            .any(|s| s.name == "/digest")
    );

    // Pure parser checks.
    assert_eq!(
        parse_slash_command("/send /epsilon/sw-1 check status").unwrap(),
        Some(ParsedSlashCommand::Send {
            target: "/epsilon/sw-1".to_owned(),
            prompt: "check status".to_owned(),
            mode: None,
            wait: true,
        })
    );
    assert_eq!(
        parse_slash_command("/send --no-wait --mode steer /epsilon run tests now").unwrap(),
        Some(ParsedSlashCommand::Send {
            target: "/epsilon".to_owned(),
            prompt: "run tests now".to_owned(),
            mode: Some("steer".to_owned()),
            wait: false,
        })
    );
    assert!(parse_slash_command("/send /epsilon").is_err());

    assert_eq!(
        parse_slash_command("/tree").unwrap(),
        Some(ParsedSlashCommand::Tree { target: None })
    );
    assert_eq!(
        parse_slash_command("/tree /epsilon").unwrap(),
        Some(ParsedSlashCommand::Tree {
            target: Some("/epsilon".to_owned()),
        })
    );
    assert_eq!(
        parse_slash_command("/tree branches").unwrap(),
        Some(ParsedSlashCommand::Branches)
    );
    assert_eq!(
        parse_slash_command("/branches").unwrap(),
        Some(ParsedSlashCommand::Branches)
    );

    assert_eq!(
        parse_slash_command("/digest /epsilon --project epsilon").unwrap(),
        Some(ParsedSlashCommand::Digest {
            target: Some("/epsilon".to_owned()),
            project: Some(ProjectSlug::from("epsilon")),
        })
    );

    assert_eq!(
        parse_slash_command("/spawn").unwrap(),
        Some(ParsedSlashCommand::Spawn { args: None })
    );
    let parsed_spawn = parse_slash_command(
        "/spawn maker-2 --parent /epsilon --skill builtin:self-reflect --memory --privacy sealed --workspace-mode worktree --model gemini-4-neon --persistent --new-board --brief ship pr4",
    )
    .unwrap();
    match parsed_spawn {
        Some(ParsedSlashCommand::Spawn { args: Some(args) }) => {
            assert_eq!(args.name, "maker-2");
            assert_eq!(args.parent.as_deref(), Some("/epsilon"));
            assert_eq!(args.skills, vec!["builtin:self-reflect".to_owned()]);
            assert!(args.has_memory);
            assert_eq!(args.privacy, PrivacyBoundary::Sealed);
            assert_eq!(args.workspace_mode, WorkspaceMode::Worktree);
            assert_eq!(args.model.as_deref(), Some("gemini-4-neon"));
            assert!(args.persistent);
            assert!(args.new_board);
            assert_eq!(args.brief.as_deref(), Some("ship pr4"));
        }
        other => panic!("unexpected parsed spawn: {other:?}"),
    }

    // End-to-end composer slash execution via UiModel.
    let mut model = UiModel::new(SurfaceCapabilities::web(), 1_000);
    let eps = make_node(
        "cos.epsilon",
        "epsilon",
        None,
        "sess-cos-eps",
        "Epsilon CoS",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    model.state_mut().agent_nodes.insert(eps.id.clone(), eps);
    model.state_mut().active_session_id = Some(SessionId::from("sess-cos-eps"));

    let u_send = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/send /epsilon --no-wait status please".to_owned(),
        mode: PromptMode::Normal,
    }));
    let send_calls = rpc_calls(&u_send.effects);
    assert_eq!(send_calls.len(), 1);
    assert_eq!(send_calls[0].1, "agent.send");
    assert_eq!(send_calls[0].2["target"], "/epsilon");
    assert_eq!(send_calls[0].2["prompt"], "status please");
    assert_eq!(send_calls[0].2["wait"], false);

    let u_tree = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/tree".to_owned(),
        mode: PromptMode::Normal,
    }));
    assert!(
        rpc_calls(&u_tree.effects)
            .iter()
            .any(|(_, m, _)| m == "agent.tree")
    );

    let u_jump = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/tree /epsilon".to_owned(),
        mode: PromptMode::Normal,
    }));
    assert_eq!(
        model.current_route(),
        UiRoute::Agent {
            peer_id: None,
            node_id: AgentId::new("cos.epsilon").unwrap(),
            tab: AgentTab::Chat,
        }
    );
    assert!(
        rpc_calls(&u_jump.effects)
            .iter()
            .any(|(_, m, _)| m == "session.open")
    );

    let u_branches = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/branches".to_owned(),
        mode: PromptMode::Normal,
    }));
    assert_eq!(model.state().active_modal, ActiveModal::Branches);
    assert!(
        rpc_calls(&u_branches.effects)
            .iter()
            .any(|(_, m, _)| m == "session.tree")
    );

    let _ = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/spawn".to_owned(),
        mode: PromptMode::Normal,
    }));
    assert_eq!(model.state().active_modal, ActiveModal::SpawnAgent);

    let u_spawn_inline = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/spawn worker-3 --parent /epsilon --memory --new-board".to_owned(),
        mode: PromptMode::Normal,
    }));
    let sp_calls = rpc_calls(&u_spawn_inline.effects);
    assert_eq!(sp_calls.len(), 1);
    assert_eq!(sp_calls[0].1, "agent.spawn");
    assert_eq!(sp_calls[0].2["parent"], "/epsilon");
    assert_eq!(sp_calls[0].2["name"], "worker-3");
    assert_eq!(sp_calls[0].2["has_memory"], true);
    assert_eq!(sp_calls[0].2["new_board"], true);

    let u_digest = model.dispatch(UiIntent::Ui(UiEvent::SubmitPrompt {
        text: "/digest /epsilon".to_owned(),
        mode: PromptMode::Normal,
    }));
    let dg_calls = rpc_calls(&u_digest.effects);
    assert_eq!(dg_calls.len(), 1);
    assert_eq!(dg_calls[0].1, "agent.digest");
    assert_eq!(dg_calls[0].2["target"], "/epsilon");
}
