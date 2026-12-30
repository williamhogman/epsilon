//! Deterministic simulation tests for Wave 5 Slice 5d-1:
//! - Strict read-only `RPC_PROXY_READ_ONLY_METHODS` allowlist & signed `RpcProxyRequest`/`Response`
//!   verification (`[D68]`, `PR-08`)
//! - Best-effort `aggregate_cross_node_budgets` across 3 nodes (`laptop`, `dev-server`,
//!   `home-server`) with saturating arithmetic, anti-spoofing, stale-report rejection, and local
//!   fail-closed `TokenBudget` cap preservation (`[D71]`)
//! - Lossless `SwarmManager::promote_solo_session` preserving multi-branch `SessionTree` entries,
//!   compaction nodes, tool results, and `head_id` verbatim (`PR-02`) while failing closed on
//!   corrupt JSONL before touching disk!

use std::sync::Arc;

use epsilon_core::{
    COORDINATOR_NAME, CreateSwarmConfig, DEFAULT_MAX_RPC_PROXY_TTL_MS, MeshNodeAuthorizer,
    RPC_PROXY_READ_ONLY_METHODS, ReadOnlyProxyMethod, SessionTree, SignatureSigner, SwarmDeps,
    SwarmManager, WorkspaceFs, aggregate_cross_node_budgets, is_rpc_proxy_method_allowed,
    issue_delegated_ephemeral_cert, issue_root_node_cert, sign_rpc_proxy_request,
    sign_rpc_proxy_response, verify_rpc_proxy_request, verify_rpc_proxy_response,
};
use epsilon_proto::{
    AssistantPart, CoreTool, EntryId, EntryKind, ModelConfig, NodeCertClaims, NodeTrustTier,
    PeerId, ProjectRecord, ProjectSlug, ProjectSpendReport, PromptMode, RpcProxyRequest,
    RpcProxyResponse, SessionEntry, SessionId, SessionMeta, SwarmId, TokenBudget, ToolResult,
};
use epsilon_sim::{
    FakeEd25519Signer, FakeEd25519Verifier, FakeFs, FakeWorkspaceBackend, SeededRng, VirtualClock,
};
use serde_json::json;

#[test]
fn rpc_proxy_read_only_allowlist_and_signed_wire_verification() {
    let expected_allowed = [
        "daemon.info",
        "project.list",
        "project.get",
        "swarm.list",
        "swarm.status",
        "swarm.tree",
        "agent.list",
        "agent.get",
        "agent.tree",
        "agent.digest",
        "agent.branches",
        "board.tail",
        "board.list",
        "board.threads",
        "card.list",
        "card.show",
        "session.list",
        "session.open",
        "session.tree",
        "task.list",
        "task.status",
        "inbox.list",
        "telemetry.status",
        "artifact.stat",
        "artifact.get",
        "artifact.read",
        "artifact.list",
        "file.stat",
        "file.read",
        "file.diff",
    ];
    assert_eq!(ReadOnlyProxyMethod::ALL.len(), 30);
    assert_eq!(RPC_PROXY_READ_ONLY_METHODS, ReadOnlyProxyMethod::ALL_NAMES);
    assert_eq!(RPC_PROXY_READ_ONLY_METHODS, &expected_allowed);
    for &variant in ReadOnlyProxyMethod::ALL {
        let method = variant.as_method_name();
        assert!(
            is_rpc_proxy_method_allowed(method),
            "read-only method '{method}' must be allowed"
        );
        assert_eq!(ReadOnlyProxyMethod::from_method_name(method), Some(variant));
    }

    let forbidden = [
        "session.prompt",
        "session.create",
        "session.cancel",
        "session.compact",
        "session.promote",
        "session.switch_branch",
        "session.set_model",
        "session.set_tools",
        "swarm.create",
        "swarm.add",
        "swarm.kill",
        "swarm.model",
        "swarm.set_model",
        "swarm.sync.configure",
        "swarm.sync.push",
        "swarm.sync.pull",
        "board.post",
        "board.resolve",
        "card.ask",
        "card.post",
        "card.respond",
        "card.resolve",
        "card.cancel",
        "card.get",
        "agent.spawn",
        "policy.get",
        "policy.set",
        "inbox.approve",
        "inbox.approve_signed",
        "inbox.deny",
        "inbox.poll_remote",
        "dispatch.poll",
        "mesh.init",
        "mesh.invite",
        "mesh.join",
        "mesh.pair",
        "mesh.revoke",
        "mesh.ca.export",
        "mesh.gateway.proxy",
        "mesh.gateway.snapshot",
        "mesh.gateway.poll",
        "mesh.rendezvous.poll",
        "bus.id",
        "bus.cert.issue",
        "bus.rendezvous.post",
        "bus.rendezvous.poll",
        "telemetry.synthesize",
        "telemetry.record_reflection",
        "telemetry.mark_resolved",
        "telemetry.schedule_synthesis",
        "daemon.drain",
        "mcp.call",
        "mcp.restart",
        "transfer.begin",
        "transfer.chunk",
        "git.bundle_apply",
        "git.bundle_create",
        "user_agent.init",
        "user_agent.prompt",
        "user_agent.migrate",
        "user_agent.fence",
        "task.input",
        "task.kill",
        "schedule.create",
        "schedule.cancel",
        "project.create",
        "project.update",
        "project.delete",
        "",
        " project.list",
        "project.list ",
        "PROJECT.LIST",
    ];
    for method in forbidden {
        assert!(
            !is_rpc_proxy_method_allowed(method),
            "mutating/sensitive method '{method}' MUST be hard-blocked"
        );
        assert_eq!(ReadOnlyProxyMethod::from_method_name(method), None);
    }

    // Signed request & response verification checks.
    let laptop = FakeEd25519Signer::from_seed(11);
    let dev = FakeEd25519Signer::from_seed(22);
    let rogue = FakeEd25519Signer::from_seed(33);
    let verifier = FakeEd25519Verifier;

    let now_ms = 1_700_000_000_000;
    let signed_req = sign_rpc_proxy_request(
        RpcProxyRequest {
            request_id: "req-1".to_owned(),
            requester_peer: laptop.peer_id(),
            target_peer: dev.peer_id(),
            method: "project.list".to_owned(),
            params: json!({}),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + DEFAULT_MAX_RPC_PROXY_TTL_MS,
            hop_count: 0,
            signature_hex: String::new(),
        },
        &laptop,
    )
    .expect("sign allowed request");

    verify_rpc_proxy_request(
        &signed_req,
        &laptop.peer_id(),
        &dev.peer_id(),
        now_ms + 1_000,
        DEFAULT_MAX_RPC_PROXY_TTL_MS,
        &verifier,
    )
    .expect("valid request verifies");

    // Exhaustively sign & verify ALL 21 `ReadOnlyProxyMethod` variants (including `inbox.list`
    // and `telemetry.status`) and verify `EphemeralVm` vs `PersonalMesh` cert scoping!
    for (idx, &variant) in ReadOnlyProxyMethod::ALL.iter().enumerate() {
        let sample_params = match variant {
            ReadOnlyProxyMethod::DaemonInfo
            | ReadOnlyProxyMethod::ProjectList
            | ReadOnlyProxyMethod::SwarmList
            | ReadOnlyProxyMethod::AgentList
            | ReadOnlyProxyMethod::AgentTree
            | ReadOnlyProxyMethod::CardList
            | ReadOnlyProxyMethod::SessionList
            | ReadOnlyProxyMethod::TaskList
            | ReadOnlyProxyMethod::InboxList => json!({}),
            ReadOnlyProxyMethod::ProjectGet => json!({ "slug": "proj-a" }),
            ReadOnlyProxyMethod::SwarmStatus
            | ReadOnlyProxyMethod::SwarmTree
            | ReadOnlyProxyMethod::BoardTail
            | ReadOnlyProxyMethod::BoardList
            | ReadOnlyProxyMethod::BoardThreads => json!({ "swarm_id": "sw-a" }),
            ReadOnlyProxyMethod::AgentGet => json!({ "agent_id": "sw-a/coordinator" }),
            ReadOnlyProxyMethod::AgentDigest => json!({ "project": "proj-a" }),
            ReadOnlyProxyMethod::AgentBranches => json!({ "target": "sw-a" }),
            ReadOnlyProxyMethod::CardShow => json!({ "swarm_id": "sw-a", "card_id": "op-1" }),
            ReadOnlyProxyMethod::SessionOpen | ReadOnlyProxyMethod::SessionTree => {
                json!({ "session_id": "sess-1" })
            }
            ReadOnlyProxyMethod::TaskStatus => json!({ "task_id": "task-1" }),
            ReadOnlyProxyMethod::TelemetryStatus => json!({ "project": "proj-a" }),
            ReadOnlyProxyMethod::ArtifactStat
            | ReadOnlyProxyMethod::ArtifactGet
            | ReadOnlyProxyMethod::ArtifactRead => json!({
                "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
            }),
            ReadOnlyProxyMethod::ArtifactList => json!({}),
            ReadOnlyProxyMethod::FileStat
            | ReadOnlyProxyMethod::FileRead
            | ReadOnlyProxyMethod::FileDiff => json!({
                "file": {
                    "root": { "root_kind": "project", "slug": "proj-a" },
                    "rel_path": "README.md"
                }
            }),
        };
        let req = sign_rpc_proxy_request(
            RpcProxyRequest {
                request_id: format!("req-all-{idx}"),
                requester_peer: laptop.peer_id(),
                target_peer: dev.peer_id(),
                method: variant.as_method_name().to_owned(),
                params: sample_params,
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + DEFAULT_MAX_RPC_PROXY_TTL_MS,
                hop_count: 0,
                signature_hex: String::new(),
            },
            &laptop,
        )
        .expect("sign every ReadOnlyProxyMethod variant");
        verify_rpc_proxy_request(
            &req,
            &laptop.peer_id(),
            &dev.peer_id(),
            now_ms + 500,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .expect("verify every ReadOnlyProxyMethod variant");
    }

    // Verify `EphemeralVm` delegated cert scoping vs `PersonalMesh` (`DevServer`) cert claims
    // for `inbox.list` and `telemetry.status` requests.
    let ca = FakeEd25519Signer::from_seed(1);
    let vm = FakeEd25519Signer::from_seed(44);
    let dev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-dev".to_owned(),
            peer_id: dev.peer_id(),
            label: "dev-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 3_600_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &ca,
    )
    .expect("issue dev cert");
    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "cert-vm".to_owned(),
            peer_id: vm.peer_id(),
            label: "ephemeral-vm".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("proj-a")],
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 600_000,
            delegation_depth: 1,
            issuer_cert_id: Some("cert-dev".to_owned()),
        },
        &dev_cert,
        &dev,
        &ca.public_key_hex(),
        now_ms,
        &verifier,
    )
    .expect("issue ephemeral vm cert");
    let authz = MeshNodeAuthorizer::new(ca.public_key_hex());
    let auth_dev = authz
        .authorize(&dev_cert, &dev.peer_id(), now_ms + 100, &verifier)
        .expect("authorize dev");
    let auth_vm = authz
        .authorize(&vm_cert, &vm.peer_id(), now_ms + 100, &verifier)
        .expect("authorize vm");
    assert_eq!(auth_dev.trust_tier, NodeTrustTier::DevServer);
    assert!(auth_dev.allowed_projects.is_empty());
    assert_eq!(auth_vm.trust_tier, NodeTrustTier::EphemeralVm);
    assert_eq!(auth_vm.allowed_projects, vec![ProjectSlug::from("proj-a")]);
    assert!(
        !auth_vm
            .allowed_projects
            .contains(&ProjectSlug::from("proj-b"))
    );

    for method in [
        ReadOnlyProxyMethod::InboxList,
        ReadOnlyProxyMethod::TelemetryStatus,
    ] {
        let vm_req = sign_rpc_proxy_request(
            RpcProxyRequest {
                request_id: format!("vm-req-{}", method.as_method_name()),
                requester_peer: vm.peer_id(),
                target_peer: laptop.peer_id(),
                method: method.as_method_name().to_owned(),
                params: json!({}),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 10_000,
                hop_count: 0,
                signature_hex: String::new(),
            },
            &vm,
        )
        .expect("sign vm inbox/telemetry request");
        verify_rpc_proxy_request(
            &vm_req,
            &vm.peer_id(),
            &laptop.peer_id(),
            now_ms + 50,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .expect("verify vm inbox/telemetry request");
    }

    // Expired request rejected.
    assert!(
        verify_rpc_proxy_request(
            &signed_req,
            &laptop.peer_id(),
            &dev.peer_id(),
            now_ms + DEFAULT_MAX_RPC_PROXY_TTL_MS,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .is_err()
    );

    // Not-yet-valid request rejected.
    assert!(
        verify_rpc_proxy_request(
            &signed_req,
            &laptop.peer_id(),
            &dev.peer_id(),
            now_ms - 1,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .is_err()
    );

    // Wrong target peer rejected.
    assert!(
        verify_rpc_proxy_request(
            &signed_req,
            &laptop.peer_id(),
            &rogue.peer_id(),
            now_ms + 100,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .is_err()
    );

    // Tampered params fail signature check.
    let mut tampered = signed_req.clone();
    tampered.params = json!({ "slug": "other" });
    assert!(
        verify_rpc_proxy_request(
            &tampered,
            &laptop.peer_id(),
            &dev.peer_id(),
            now_ms + 100,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .is_err()
    );

    // Forbidden method fails at both signing AND verification!
    assert!(
        sign_rpc_proxy_request(
            RpcProxyRequest {
                request_id: "req-bad".to_owned(),
                requester_peer: laptop.peer_id(),
                target_peer: dev.peer_id(),
                method: "session.prompt".to_owned(),
                params: json!({ "session_id": "s1", "text": "pwn" }),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 5_000,
                hop_count: 0,
                signature_hex: String::new(),
            },
            &laptop,
        )
        .is_err()
    );

    // Even a manually signed forbidden-method request fails `verify_rpc_proxy_request`.
    let mut forged_forbidden = RpcProxyRequest {
        request_id: "req-forged".to_owned(),
        requester_peer: laptop.peer_id(),
        target_peer: dev.peer_id(),
        method: "policy.set".to_owned(),
        params: json!({}),
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + 5_000,
        hop_count: 0,
        signature_hex: String::new(),
    };
    forged_forbidden.signature_hex = laptop.sign(&forged_forbidden.canonical_bytes());
    assert!(
        verify_rpc_proxy_request(
            &forged_forbidden,
            &laptop.peer_id(),
            &dev.peer_id(),
            now_ms + 100,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .is_err()
    );

    // Oversized TTL (> 60s) fails closed.
    assert!(
        sign_rpc_proxy_request(
            RpcProxyRequest {
                request_id: "req-ttl".to_owned(),
                requester_peer: laptop.peer_id(),
                target_peer: dev.peer_id(),
                method: "project.list".to_owned(),
                params: json!({}),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + DEFAULT_MAX_RPC_PROXY_TTL_MS + 1,
                hop_count: 0,
                signature_hex: String::new(),
            },
            &laptop,
        )
        .is_err()
    );

    // Response signature & request_id/responder binding.
    let signed_resp = sign_rpc_proxy_response(
        RpcProxyResponse {
            request_id: "req-1".to_owned(),
            responder_peer: dev.peer_id(),
            ok: true,
            result: Some(json!({ "projects": [] })),
            error: None,
            handled_at_ms: now_ms + 50,
            signature_hex: String::new(),
        },
        &dev,
    )
    .expect("sign response");

    verify_rpc_proxy_response(&signed_resp, &dev.peer_id(), "req-1", &verifier)
        .expect("valid response verifies");
    assert!(verify_rpc_proxy_response(&signed_resp, &rogue.peer_id(), "req-1", &verifier).is_err());
    assert!(verify_rpc_proxy_response(&signed_resp, &dev.peer_id(), "req-2", &verifier).is_err());
}

#[test]
fn aggregate_cross_node_budgets_across_three_nodes_saturating_and_anti_spoof() {
    let laptop_peer = PeerId::from("11".repeat(32));
    let dev_peer = PeerId::from("22".repeat(32));
    let home_peer = PeerId::from("33".repeat(32));

    let local_projects = vec![
        ProjectRecord {
            slug: ProjectSlug::from("epsilon"),
            title: "Epsilon".to_owned(),
            repo_path: "/work/epsilon".to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: Some("example.com/org/epsilon".to_owned()),
            default_model: None,
            token_budget: Some(TokenBudget {
                max_total_tokens: Some(100_000),
                max_prompt_tokens: None,
                max_output_tokens: None,
                spent_prompt_tokens: 10_000,
                spent_output_tokens: 5_000,
                spent_total_tokens: 15_000,
            }),
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: epsilon_proto::ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1_000,
            updated_at_ms: 2_000,
        },
        ProjectRecord {
            slug: ProjectSlug::from("overflow-test"),
            title: "Overflow".to_owned(),
            repo_path: "/work/overflow".to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: Some(TokenBudget {
                max_total_tokens: Some(500),
                max_prompt_tokens: None,
                max_output_tokens: None,
                spent_prompt_tokens: 0,
                spent_output_tokens: 0,
                spent_total_tokens: u64::MAX - 10,
            }),
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: epsilon_proto::ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1_000,
            updated_at_ms: 2_000,
        },
    ];

    let remote_reports = vec![
        // Fresh report from dev-server
        ProjectSpendReport {
            peer_id: dev_peer.clone(),
            peer_label: "dev-server".to_owned(),
            project: ProjectSlug::from("epsilon"),
            spent_prompt_tokens: 20_000,
            spent_output_tokens: 10_000,
            spent_total_tokens: 30_000,
            local_cap_total_tokens: Some(250_000),
            reported_at_ms: 5_000,
        },
        // Stale older report from dev-server -> MUST be ignored!
        ProjectSpendReport {
            peer_id: dev_peer.clone(),
            peer_label: "dev-server".to_owned(),
            project: ProjectSlug::from("epsilon"),
            spent_prompt_tokens: 999_999,
            spent_output_tokens: 0,
            spent_total_tokens: 999_999,
            local_cap_total_tokens: Some(1),
            reported_at_ms: 4_000,
        },
        // Report from home-server
        ProjectSpendReport {
            peer_id: home_peer.clone(),
            peer_label: "home-server".to_owned(),
            project: ProjectSlug::from("epsilon"),
            spent_prompt_tokens: 4_000,
            spent_output_tokens: 1_000,
            spent_total_tokens: 5_000,
            local_cap_total_tokens: Some(50_000),
            reported_at_ms: 6_000,
        },
        // Spoofed report claiming to be laptop_peer -> MUST be ignored!
        ProjectSpendReport {
            peer_id: laptop_peer.clone(),
            peer_label: "spoofed-laptop".to_owned(),
            project: ProjectSlug::from("epsilon"),
            spent_prompt_tokens: 0,
            spent_output_tokens: 0,
            spent_total_tokens: 0,
            local_cap_total_tokens: Some(999_999_999),
            reported_at_ms: 99_999,
        },
        // Saturating overflow test on `overflow-test`
        ProjectSpendReport {
            peer_id: dev_peer.clone(),
            peer_label: "dev-server".to_owned(),
            project: ProjectSlug::from("overflow-test"),
            spent_prompt_tokens: 50,
            spent_output_tokens: 50,
            spent_total_tokens: 100,
            local_cap_total_tokens: None,
            reported_at_ms: 5_000,
        },
        // Remote-only project on home-server
        ProjectSpendReport {
            peer_id: home_peer.clone(),
            peer_label: "home-server".to_owned(),
            project: ProjectSlug::from("remote-only"),
            spent_prompt_tokens: 700,
            spent_output_tokens: 300,
            spent_total_tokens: 1_000,
            local_cap_total_tokens: Some(10_000),
            reported_at_ms: 6_000,
        },
    ];

    let summaries =
        aggregate_cross_node_budgets(&laptop_peer, "laptop", &local_projects, &remote_reports);
    assert_eq!(summaries.len(), 3);

    // Deterministic BTreeMap order: epsilon, overflow-test, remote-only.
    let eps = &summaries[0];
    assert_eq!(eps.project, ProjectSlug::from("epsilon"));
    assert_eq!(eps.local_spent_total, 15_000);
    assert_eq!(eps.local_cap_total, Some(100_000));
    assert_eq!(eps.aggregate_spent_total, 50_000); // 15_000 + 30_000 + 5_000
    assert_eq!(eps.per_node.len(), 3);
    assert_eq!(eps.per_node[0].peer_label, "laptop");
    assert_eq!(eps.per_node[1].peer_label, "dev-server");
    assert_eq!(eps.per_node[2].peer_label, "home-server");

    let ovf = &summaries[1];
    assert_eq!(ovf.project, ProjectSlug::from("overflow-test"));
    assert_eq!(ovf.local_spent_total, u64::MAX - 10);
    assert_eq!(ovf.local_cap_total, Some(500));
    assert_eq!(ovf.aggregate_spent_total, u64::MAX);

    let rem = &summaries[2];
    assert_eq!(rem.project, ProjectSlug::from("remote-only"));
    assert_eq!(rem.local_spent_total, 0);
    assert_eq!(rem.local_cap_total, None);
    assert_eq!(rem.aggregate_spent_total, 1_000);
    assert_eq!(rem.per_node.len(), 1);
}

#[tokio::test]
async fn promote_solo_session_preserves_multibranch_tree_verbatim_and_fails_closed_on_corrupt_jsonl()
 {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(42));
    let fs = Arc::new(FakeFs::new());
    let workspace = Arc::new(FakeWorkspaceBackend::new());

    let deps = SwarmDeps {
        clock,
        rng,
        fs: Arc::clone(&fs) as Arc<dyn WorkspaceFs>,
        workspace,
    };

    // 1. Corrupt JSONL fails closed BEFORE creating `<swarm_dir>` on disk!
    let bad_dir = "/home/swarms/sw-corrupt";
    let err = SwarmManager::promote_solo_session(
        deps.clone(),
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("sw-corrupt")),
            title: "Corrupt".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: bad_dir.to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: None,
            project: None,
        },
        "{not-valid-json\n",
    )
    .await
    .err()
    .expect("corrupt JSONL must fail closed");
    assert!(
        err.to_string().contains("corrupt"),
        "expected corrupt session error, got: {err}"
    );
    assert!(
        !fs.exists(&format!("{bad_dir}/roster.json"))
            .await
            .expect("exists"),
        "corrupt promote must not write roster.json"
    );
    assert!(
        !fs.exists(&format!("{bad_dir}/sessions/coordinator.jsonl"))
            .await
            .expect("exists"),
        "corrupt promote must not write coordinator.jsonl"
    );

    // 2. Empty JSONL fails closed before touching disk!
    assert!(
        SwarmManager::promote_solo_session(
            deps.clone(),
            CreateSwarmConfig {
                swarm_id: Some(SwarmId::from("sw-empty")),
                title: "Empty".to_owned(),
                base_repo_path: "/work/repo".to_owned(),
                swarm_dir: "/home/swarms/sw-empty".to_owned(),
                coordinator_model: ModelConfig::new("gemini-4-neon"),
                stall_timeout_ms: None,
                project: None,
            },
            "",
        )
        .await
        .is_err()
    );
    assert!(
        !fs.exists("/home/swarms/sw-empty/roster.json")
            .await
            .expect("exists")
    );

    // 3. Build a rich multi-branch solo `SessionTree` with compaction, tool result, and branch summary!
    let solo_sid = SessionId::from("sess-solo-42");
    let mut tree = SessionTree::new();
    let e0 = EntryId::from("ent-0");
    let e1 = EntryId::from("ent-1");
    let e2 = EntryId::from("ent-2");
    let e3 = EntryId::from("ent-3");
    let e4_branch_a = EntryId::from("ent-4a");
    let e5_compact = EntryId::from("ent-5c");
    let e6_branch_b = EntryId::from("ent-6b");

    tree.append(SessionEntry {
        id: e0.clone(),
        parent_id: None,
        ts_ms: 100,
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id: solo_sid.clone(),
            project_key: "repo".to_owned(),
            workspace_path: "/work/repo".to_owned(),
            title: Some("Solo investigation".to_owned()),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 100,
            head_id: Some(e0.clone()),
            swarm_id: None,
            agent_name: Some("solo".to_owned()),
            is_reflector: false,
            direnv_mode: None,
        }),
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: e1.clone(),
        parent_id: Some(e0.clone()),
        ts_ms: 200,
        kind: EntryKind::UserMessage {
            text: "Investigate gateway".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: e2.clone(),
        parent_id: Some(e1.clone()),
        ts_ms: 300,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: "Running checks".to_owned(),
                thought_signature: None,
            }],
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        },
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: e3.clone(),
        parent_id: Some(e2.clone()),
        ts_ms: 400,
        kind: EntryKind::ToolResult(ToolResult {
            call_id: "call-1".to_owned(),
            tool: CoreTool::Bash,
            output: "ok: 12 tests".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        }),
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: e4_branch_a.clone(),
        parent_id: Some(e3.clone()),
        ts_ms: 500,
        kind: EntryKind::UserMessage {
            text: "Branch A idea".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: e5_compact.clone(),
        parent_id: Some(e4_branch_a.clone()),
        ts_ms: 600,
        kind: EntryKind::Compaction {
            summary: "Compacted earlier turns".to_owned(),
            replaces_through_id: e2.clone(),
        },
        idempotency_key: None,
    })
    .unwrap();
    // Create second branch off `e3` with a `BranchSummary` referencing `e5_compact`!
    tree.switch_branch(&e3).unwrap();
    tree.append(SessionEntry {
        id: e6_branch_b.clone(),
        parent_id: Some(e3.clone()),
        ts_ms: 700,
        kind: EntryKind::BranchSummary {
            summary: "Pivoted to clean gateway design".to_owned(),
            abandoned_head_id: e5_compact.clone(),
        },
        idempotency_key: None,
    })
    .unwrap();

    let solo_jsonl = tree.to_jsonl().expect("serialize solo tree");
    let swarm_dir = "/home/swarms/sw-promoted";

    let promoted = SwarmManager::promote_solo_session(
        deps.clone(),
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("sw-promoted")),
            title: "Promoted Gateway".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: swarm_dir.to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: Some(60_000),
            project: Some(ProjectSlug::from("epsilon")),
        },
        &solo_jsonl,
    )
    .await
    .expect("promote solo session");

    let coord = promoted
        .member(COORDINATOR_NAME)
        .expect("coordinator member");
    assert_eq!(coord.session_id, solo_sid);
    assert_eq!(
        promoted.roster().project,
        Some(ProjectSlug::from("epsilon"))
    );

    // Verify `board.jsonl`, `roster.json`, and `sessions/coordinator.jsonl` exist and match verbatim!
    assert!(
        fs.exists(&format!("{swarm_dir}/roster.json"))
            .await
            .unwrap()
    );
    assert!(
        fs.exists(&format!("{swarm_dir}/board.jsonl"))
            .await
            .unwrap()
    );
    let coord_jsonl = fs
        .read_to_string(&promoted.member_session_path(COORDINATOR_NAME))
        .await
        .expect("read coordinator jsonl");
    let restored_tree = SessionTree::from_jsonl(&coord_jsonl).expect("parse promoted tree");

    assert_eq!(
        restored_tree, tree,
        "SessionTree must be 100% lossless (PR-02)"
    );
    assert_eq!(restored_tree.head_id(), Some(&e6_branch_b));
    assert_eq!(restored_tree.entry_ids(), tree.entry_ids());
    assert_eq!(restored_tree.len(), 7);

    // Reload via `SwarmManager::load` to verify durable persistence!
    let reloaded = SwarmManager::load(deps, swarm_dir)
        .await
        .expect("reload promoted swarm");
    assert_eq!(reloaded.swarm_id(), &SwarmId::from("sw-promoted"));
    assert_eq!(
        reloaded.member(COORDINATOR_NAME).unwrap().session_id,
        solo_sid
    );
}
