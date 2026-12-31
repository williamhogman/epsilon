//! Deterministic adversarial simulation tests for Wave 5 Slice 5c:
//! - Fail-closed receiver-side `InboundPolicyEngine` (`[D68]`, `PR-08`)
//! - `EphemeralVm` -> `OwnerDevice` pivot blocking & cert project-scope enforcement
//! - Signed dispatch TTL & clock-window expiry (laptop wake safety)
//! - Workspace escape (`WorkspaceMode::Inherit`, unregistered project, concurrency cap)
//! - Attention Inbox `ask` approval lifecycle (`ApproveOnce`, `ApproveForSwarm`, `Deny`, expiry)
//! - Idempotent `DispatchDedupLog` + `LocalApprovalScope` across duplicate deliveries & restarts
//! - Remote `PR-09` dirty-worktree guard & remote proxy member roster invariants (`[D68]`, `[D70]`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use epsilon_core::{
    AddWorkerRequest, Clock, CoreError, CreateSwarmConfig, DirtyStatus, DispatchDedupLog,
    InboundDecision, InboundEvalContext, InboundPolicyEngine, InboundRequesterInfo,
    LocalApprovalScope, SignatureSigner, SwarmDeps, SwarmManager, WorkspaceFs, sign_dispatch_ack,
    sign_dispatch_request, validate_policy_config, verify_dispatch_ack, verify_dispatch_request,
};
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalStatus, DispatchAck, DispatchAckStatus, InboundPolicyConfig,
    InboundPolicyMode, MemberState, ModelConfig, NodeTrustTier, PeerId, ProjectInboundPolicy,
    ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, SessionId, SwarmId, WorkspaceMode,
};
use epsilon_sim::{
    FakeEd25519Signer, FakeEd25519Verifier, FakeFs, FakeWorkspaceBackend, SeededRng, VirtualClock,
};

#[allow(clippy::too_many_arguments)]
fn build_spawn_req(
    dispatch_id: &str,
    requester: &FakeEd25519Signer,
    target_peer: &PeerId,
    swarm_id: &str,
    project: &str,
    member_name: &str,
    workspace_mode: WorkspaceMode,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> RemoteDispatchRequest {
    sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: requester.peer_id(),
            target_peer: target_peer.clone(),
            swarm_id: SwarmId::from(swarm_id),
            project: ProjectSlug::from(project),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from(swarm_id),
                project: ProjectSlug::from(project),
                member_name: member_name.to_owned(),
                brief: "Run deterministic check".to_owned(),
                model: Some(ModelConfig::new("gemini-4-neon")),
                workspace_mode,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms,
            expires_at_ms,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        requester,
    )
    .expect("sign spawn request")
}

#[test]
fn sim_ephemeral_vm_pivot_and_project_scope_blocked() {
    let laptop = FakeEd25519Signer::from_label("laptop-owner");
    let vm = FakeEd25519Signer::from_label("ephemeral-vm-1");
    let dev = FakeEd25519Signer::from_label("dev-server-1");

    // 1. validate_policy_config rejects default_unknown != Off and default_ephemeral_vm == Auto on OwnerDevice.
    let bad_unknown = InboundPolicyConfig {
        default_unknown: InboundPolicyMode::Ask,
        ..InboundPolicyConfig::default()
    };
    assert!(validate_policy_config(&bad_unknown, NodeTrustTier::OwnerDevice).is_err());

    let bad_vm_auto = InboundPolicyConfig {
        default_ephemeral_vm: InboundPolicyMode::Auto,
        ..InboundPolicyConfig::default()
    };
    assert!(validate_policy_config(&bad_vm_auto, NodeTrustTier::OwnerDevice).is_err());

    let bad_zero_ttl = InboundPolicyConfig {
        max_dispatch_ttl_ms: 0,
        ..InboundPolicyConfig::default()
    };
    assert!(validate_policy_config(&bad_zero_ttl, NodeTrustTier::OwnerDevice).is_err());

    let bad_zero_workers = InboundPolicyConfig {
        max_concurrent_remote_workers: 0,
        ..InboundPolicyConfig::default()
    };
    assert!(validate_policy_config(&bad_zero_workers, NodeTrustTier::OwnerDevice).is_err());

    // 2. Even if per_project["epsilon"] is Auto AND per_peer[vm] is Auto, EphemeralVm is HARD-BLOCKED from Auto on OwnerDevice!
    let mut cfg = InboundPolicyConfig::default();
    cfg.per_project.insert(
        ProjectSlug::from("epsilon"),
        ProjectInboundPolicy {
            mode: InboundPolicyMode::Auto,
            allowed_peers: Vec::new(),
        },
    );
    let engine_proj_auto =
        InboundPolicyEngine::new(cfg.clone(), NodeTrustTier::OwnerDevice).expect("valid cfg");

    let mut registered = BTreeSet::new();
    registered.insert(ProjectSlug::from("epsilon"));
    registered.insert(ProjectSlug::from("secret-proj"));

    let vm_info = InboundRequesterInfo {
        peer_id: vm.peer_id(),
        trust_tier: NodeTrustTier::EphemeralVm,
        allowed_projects: vec![ProjectSlug::from("epsilon")],
        revoked: false,
    };
    let dev_info = InboundRequesterInfo {
        peer_id: dev.peer_id(),
        trust_tier: NodeTrustTier::DevServer,
        allowed_projects: Vec::new(),
        revoked: false,
    };

    // DevServer IS admitted under per_project["epsilon"] = Auto.
    let dev_req = build_spawn_req(
        "disp-dev-1",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "worker-dev",
        WorkspaceMode::Worktree,
        10_000,
        70_000,
    );
    assert_eq!(
        engine_proj_auto.evaluate(&InboundEvalContext {
            request: &dev_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Admit
    );

    // EphemeralVm targeting "epsilon" with default_ephemeral_vm=Off MUST be DENIED despite per_project=Auto!
    let vm_req = build_spawn_req(
        "disp-vm-1",
        &vm,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "worker-vm",
        WorkspaceMode::Worktree,
        10_000,
        70_000,
    );
    assert!(matches!(
        engine_proj_auto.evaluate(&InboundEvalContext {
            request: &vm_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&vm_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: true, // Even ApproveForSwarm MUST NOT admit EphemeralVm!
        }),
        InboundDecision::Deny { .. }
    ));

    // Even if someone tampers per_peer[vm] = Auto, OwnerDevice MUST Deny fail-closed!
    let mut cfg_peer_auto = cfg.clone();
    cfg_peer_auto
        .per_peer
        .insert(vm.peer_id(), InboundPolicyMode::Auto);
    let engine_peer_auto =
        InboundPolicyEngine::new(cfg_peer_auto, NodeTrustTier::OwnerDevice).expect("valid cfg");
    assert!(matches!(
        engine_peer_auto.evaluate(&InboundEvalContext {
            request: &vm_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&vm_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: true,
        }),
        InboundDecision::Deny { .. }
    ));

    // Explicitly configuring default_ephemeral_vm = Ask allows Ask ONLY (still never Auto even with has_swarm_approval=true!).
    let mut cfg_vm_ask = cfg;
    cfg_vm_ask.default_ephemeral_vm = InboundPolicyMode::Ask;
    let engine_vm_ask =
        InboundPolicyEngine::new(cfg_vm_ask, NodeTrustTier::OwnerDevice).expect("valid cfg");
    assert_eq!(
        engine_vm_ask.evaluate(&InboundEvalContext {
            request: &vm_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&vm_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: true,
        }),
        InboundDecision::Ask
    );

    // EphemeralVm targeting a project OUTSIDE its cert's allowed_projects MUST be Denied!
    let vm_oob_req = build_spawn_req(
        "disp-vm-oob",
        &vm,
        &laptop.peer_id(),
        "sw-2",
        "secret-proj",
        "worker-oob",
        WorkspaceMode::Worktree,
        10_000,
        70_000,
    );
    assert!(matches!(
        engine_vm_ask.evaluate(&InboundEvalContext {
            request: &vm_oob_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&vm_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Deny { .. }
    ));
}

#[test]
fn sim_stale_ttl_and_clock_window_expired() {
    let laptop = FakeEd25519Signer::from_label("laptop");
    let dev = FakeEd25519Signer::from_label("dev");
    let cfg = InboundPolicyConfig {
        default_dev_server: InboundPolicyMode::Auto,
        max_dispatch_ttl_ms: 60_000,
        ..InboundPolicyConfig::default()
    };
    let engine = InboundPolicyEngine::new(cfg, NodeTrustTier::OwnerDevice).expect("valid cfg");

    let mut registered = BTreeSet::new();
    registered.insert(ProjectSlug::from("epsilon"));
    let dev_info = InboundRequesterInfo {
        peer_id: dev.peer_id(),
        trust_tier: NodeTrustTier::DevServer,
        allowed_projects: Vec::new(),
        revoked: false,
    };

    // Expired at now_ms == expires_at_ms (sleeping laptop wake safety).
    let req = build_spawn_req(
        "disp-ttl-1",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "w-1",
        WorkspaceMode::Worktree,
        10_000,
        40_000,
    );
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &req,
            now_ms: 40_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Expired { .. }
    ));

    // Not yet valid (now_ms < issued_at_ms).
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &req,
            now_ms: 9_999,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Expired { .. }
    ));

    // Exceeds max_dispatch_ttl_ms (60_000ms).
    let oversized_ttl_req = build_spawn_req(
        "disp-ttl-oversized",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "w-2",
        WorkspaceMode::Worktree,
        10_000,
        10_000 + 60_001,
    );
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &oversized_ttl_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Expired { .. }
    ));
}

#[test]
fn sim_workspace_escape_unknown_peer_and_crypto_tamper_blocked() {
    let laptop = FakeEd25519Signer::from_label("laptop");
    let dev = FakeEd25519Signer::from_label("dev");
    let attacker = FakeEd25519Signer::from_label("attacker");
    let verifier = FakeEd25519Verifier;

    let cfg = InboundPolicyConfig {
        default_dev_server: InboundPolicyMode::Auto,
        max_concurrent_remote_workers: 2,
        ..InboundPolicyConfig::default()
    };
    let engine = InboundPolicyEngine::new(cfg, NodeTrustTier::OwnerDevice).expect("valid cfg");

    let mut registered = BTreeSet::new();
    registered.insert(ProjectSlug::from("epsilon"));
    let dev_info = InboundRequesterInfo {
        peer_id: dev.peer_id(),
        trust_tier: NodeTrustTier::DevServer,
        allowed_projects: Vec::new(),
        revoked: false,
    };

    // 1. WorkspaceMode::Inherit MUST be Denied fail-closed!
    let inherit_req = build_spawn_req(
        "disp-inherit",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "w-inherit",
        WorkspaceMode::Inherit,
        10_000,
        50_000,
    );
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &inherit_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Deny { .. }
    ));

    // 2. Unregistered project MUST be Denied fail-closed!
    let unreg_req = build_spawn_req(
        "disp-unreg",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "not-registered",
        "w-unreg",
        WorkspaceMode::Worktree,
        10_000,
        50_000,
    );
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &unreg_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Deny { .. }
    ));

    // 3. Max concurrent remote workers limit enforced fail-closed!
    let ok_req = build_spawn_req(
        "disp-cap",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "w-cap",
        WorkspaceMode::Fork,
        10_000,
        50_000,
    );
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &ok_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 2,
            has_swarm_approval: false,
        }),
        InboundDecision::Deny { .. }
    ));

    // 4. Unknown or revoked peer fails closed!
    assert!(matches!(
        engine.evaluate(&InboundEvalContext {
            request: &ok_req,
            now_ms: 15_000,
            local_tier: NodeTrustTier::OwnerDevice,
            requester: None,
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: false,
        }),
        InboundDecision::Deny { .. }
    ));

    // 5. Cryptographic verification catches spoofed transport peer, target mismatch, payload tamper, bad sig.
    verify_dispatch_request(
        &ok_req,
        &dev.peer_id(),
        &laptop.peer_id(),
        &dev.public_key_hex(),
        &verifier,
    )
    .expect("valid signed request verifies");

    assert!(
        verify_dispatch_request(
            &ok_req,
            &attacker.peer_id(),
            &laptop.peer_id(),
            &dev.public_key_hex(),
            &verifier,
        )
        .is_err()
    );
    assert!(
        verify_dispatch_request(
            &ok_req,
            &dev.peer_id(),
            &attacker.peer_id(),
            &dev.public_key_hex(),
            &verifier,
        )
        .is_err()
    );
    let mut tampered = ok_req.clone();
    if let RemoteDispatchOp::SpawnMember { ref mut brief, .. } = tampered.op {
        *brief = "rm -rf /".to_owned();
    }
    assert!(
        verify_dispatch_request(
            &tampered,
            &dev.peer_id(),
            &laptop.peer_id(),
            &dev.public_key_hex(),
            &verifier,
        )
        .is_err()
    );
}

#[tokio::test]
async fn sim_ask_approval_lifecycle_once_swarm_deny_and_expiry() {
    let clock = VirtualClock::new(10_000);
    let fs = FakeFs::new();
    let laptop = FakeEd25519Signer::from_label("laptop");
    let dev = FakeEd25519Signer::from_label("dev-server");

    let cfg = InboundPolicyConfig::default(); // DevServer defaults to Ask!
    let engine = InboundPolicyEngine::new(cfg, NodeTrustTier::OwnerDevice).expect("valid cfg");
    let mut registered = BTreeSet::new();
    registered.insert(ProjectSlug::from("epsilon"));
    let dev_info = InboundRequesterInfo {
        peer_id: dev.peer_id(),
        trust_tier: NodeTrustTier::DevServer,
        allowed_projects: Vec::new(),
        revoked: false,
    };

    let approvals_path = "/home/mesh/approvals.jsonl";
    let mut store = LocalApprovalScope::load(&fs, approvals_path)
        .await
        .expect("load empty store");

    // 1. First DevServer dispatch -> Ask -> ApproveOnce admits 1 dispatch, next dispatch still asks!
    let req1 = build_spawn_req(
        "disp-1",
        &dev,
        &laptop.peer_id(),
        "sw-alpha",
        "epsilon",
        "w-1",
        WorkspaceMode::Worktree,
        10_000,
        70_000,
    );
    assert_eq!(
        engine.evaluate(&InboundEvalContext {
            request: &req1,
            now_ms: clock.now_ms(),
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: store.has_swarm_approval(
                &dev.peer_id(),
                &SwarmId::from("sw-alpha"),
                &ProjectSlug::from("epsilon"),
                clock.now_ms(),
            ),
        }),
        InboundDecision::Ask
    );
    let rec1 = store
        .enqueue_pending(
            &fs,
            "appr-1",
            "dev-server",
            NodeTrustTier::DevServer,
            req1.clone(),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue 1");
    let decided1 = store
        .decide(
            &fs,
            &rec1.approval_id,
            ApprovalDecisionKind::ApproveOnce,
            "owner",
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("approve once");
    assert_eq!(decided1.status, ApprovalStatus::ApprovedOnce);
    // Already decided -> cannot decide twice.
    assert!(
        store
            .decide(
                &fs,
                &rec1.approval_id,
                ApprovalDecisionKind::ApproveOnce,
                "owner",
                clock.now_ms(),
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .is_err()
    );

    // Next dispatch for same swarm still Asks (ApproveOnce did NOT grant swarm approval).
    let req2 = build_spawn_req(
        "disp-2",
        &dev,
        &laptop.peer_id(),
        "sw-alpha",
        "epsilon",
        "w-2",
        WorkspaceMode::Worktree,
        12_000,
        72_000,
    );
    clock.advance(2_000);
    assert_eq!(
        engine.evaluate(&InboundEvalContext {
            request: &req2,
            now_ms: clock.now_ms(),
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 0,
            has_swarm_approval: store.has_swarm_approval(
                &dev.peer_id(),
                &SwarmId::from("sw-alpha"),
                &ProjectSlug::from("epsilon"),
                clock.now_ms(),
            ),
        }),
        InboundDecision::Ask
    );

    // 2. ApproveForSwarm admits subsequent dispatches for same (peer, swarm, project) even after restart!
    let rec2 = store
        .enqueue_pending(
            &fs,
            "appr-2",
            "dev-server",
            NodeTrustTier::DevServer,
            req2,
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue 2");
    let decided2 = store
        .decide(
            &fs,
            &rec2.approval_id,
            ApprovalDecisionKind::ApproveForSwarm,
            "owner",
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("approve for swarm");
    assert_eq!(decided2.status, ApprovalStatus::ApprovedForSwarm);

    // Simulate daemon restart by reloading LocalApprovalScope from JSONL.
    let mut reloaded = LocalApprovalScope::load(&fs, approvals_path)
        .await
        .expect("reload approvals");
    clock.advance(5_000);
    let req3 = build_spawn_req(
        "disp-3",
        &dev,
        &laptop.peer_id(),
        "sw-alpha",
        "epsilon",
        "w-3",
        WorkspaceMode::Worktree,
        15_000,
        75_000,
    );
    assert_eq!(
        engine.evaluate(&InboundEvalContext {
            request: &req3,
            now_ms: clock.now_ms(),
            local_tier: NodeTrustTier::OwnerDevice,
            requester: Some(&dev_info),
            registered_projects: &registered,
            active_remote_workers: 1,
            has_swarm_approval: reloaded.has_swarm_approval(
                &dev.peer_id(),
                &SwarmId::from("sw-alpha"),
                &ProjectSlug::from("epsilon"),
                clock.now_ms(),
            ),
        }),
        InboundDecision::Admit
    );
    // Different swarm does NOT inherit sw-alpha's ApproveForSwarm!
    assert!(!reloaded.has_swarm_approval(
        &dev.peer_id(),
        &SwarmId::from("sw-beta"),
        &ProjectSlug::from("epsilon"),
        clock.now_ms(),
    ));

    // 3. Deny blocks cleanly, and expired pending item cannot be approved!
    let req4 = build_spawn_req(
        "disp-4",
        &dev,
        &laptop.peer_id(),
        "sw-beta",
        "epsilon",
        "w-4",
        WorkspaceMode::Worktree,
        17_000,
        30_000,
    );
    let rec4 = reloaded
        .enqueue_pending(
            &fs,
            "appr-4",
            "dev-server",
            NodeTrustTier::DevServer,
            req4,
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue 4");
    let denied4 = reloaded
        .decide(
            &fs,
            &rec4.approval_id,
            ApprovalDecisionKind::Deny,
            "owner",
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("deny 4");
    assert_eq!(denied4.status, ApprovalStatus::Denied);

    let req5 = build_spawn_req(
        "disp-5",
        &dev,
        &laptop.peer_id(),
        "sw-beta",
        "epsilon",
        "w-5",
        WorkspaceMode::Worktree,
        17_000,
        25_000,
    );
    let rec5 = reloaded
        .enqueue_pending(
            &fs,
            "appr-5",
            "dev-server",
            NodeTrustTier::DevServer,
            req5,
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue 5");
    clock.advance(20_000); // now_ms = 37_000 >= 25_000
    assert!(
        reloaded
            .decide(
                &fs,
                &rec5.approval_id,
                ApprovalDecisionKind::ApproveOnce,
                "owner",
                clock.now_ms(),
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .is_err()
    );
    assert_eq!(
        reloaded.get(&rec5.approval_id).unwrap().status,
        ApprovalStatus::Expired
    );
}

#[tokio::test]
async fn sim_idempotent_dedup_across_duplicate_paths_and_restart() {
    let fs = FakeFs::new();
    let laptop = FakeEd25519Signer::from_label("laptop");
    let dev = FakeEd25519Signer::from_label("dev-server");
    let verifier = FakeEd25519Verifier;

    let approvals_path = "/home/mesh/approvals.jsonl";
    let dedup_path = "/home/mesh/dispatch_dedup.jsonl";

    // 1. Duplicate dispatch_id while pending returns identical approval_id and never duplicates inbox row.
    let peer_c = FakeEd25519Signer::from_label("peer-c");
    let mut approvals = LocalApprovalScope::load(&fs, approvals_path).await.unwrap();
    let req = build_spawn_req(
        "disp-dup-1",
        &dev,
        &laptop.peer_id(),
        "sw-1",
        "epsilon",
        "worker-dup",
        WorkspaceMode::Worktree,
        1_000,
        61_000,
    );
    let a1 = approvals
        .enqueue_pending(
            &fs,
            "appr-first",
            "dev-server",
            NodeTrustTier::DevServer,
            req.clone(),
            1_500,
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .unwrap();
    let a2 = approvals
        .enqueue_pending(
            &fs,
            "appr-second-ignored",
            "dev-server",
            NodeTrustTier::DevServer,
            req.clone(),
            1_600,
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .unwrap();
    assert_eq!(a1.approval_id, "appr-first");
    assert_eq!(a2.approval_id, "appr-first");
    assert_eq!(approvals.list(false, 2_000).len(), 1);

    // MUST #1: Same requester reusing `disp-dup-1` with a DIFFERENT payload MUST fail closed!
    let mut req_diff_payload = req.clone();
    if let RemoteDispatchOp::SpawnMember { ref mut brief, .. } = req_diff_payload.op {
        *brief = "tampered brief".to_owned();
    }
    let req_diff_payload = sign_dispatch_request(req_diff_payload, &dev).unwrap();
    assert!(
        approvals
            .lookup_by_dispatch_verified(
                &dev.peer_id(),
                "disp-dup-1",
                &req_diff_payload.payload_sha256_hex
            )
            .is_err()
    );
    assert!(
        approvals
            .enqueue_pending(
                &fs,
                "appr-tampered",
                "dev-server",
                NodeTrustTier::DevServer,
                req_diff_payload.clone(),
                1_700,
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .is_err()
    );

    // MUST #1: Peer C reusing Peer B's `disp-dup-1` NEVER sees Peer B's approval!
    assert!(
        approvals
            .lookup_by_dispatch_verified(&peer_c.peer_id(), "disp-dup-1", &req.payload_sha256_hex)
            .unwrap()
            .is_none()
    );

    // 2. Final DispatchAck recorded in DispatchDedupLog survives simulated restart, rejects
    //    cross-peer leakage/poisoning, and rejects payload_sha256_hex mismatch!
    let mut dedup = DispatchDedupLog::load(&fs, dedup_path).await.unwrap();
    let non_final = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: "disp-dup-1".to_owned(),
            status: DispatchAckStatus::PendingApproval {
                approval_id: "appr-first".to_owned(),
                expires_at_ms: 61_000,
            },
            responder_peer: laptop.peer_id(),
            handled_at_ms: 1_500,
            signature_hex: String::new(),
        },
        &laptop,
    )
    .unwrap();
    assert!(
        dedup
            .record(
                &fs,
                dev.peer_id(),
                req.payload_sha256_hex.clone(),
                non_final
            )
            .await
            .is_err()
    );

    let admitted_ack = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: "disp-dup-1".to_owned(),
            status: DispatchAckStatus::Admitted {
                session_id: Some(SessionId::from("sess-worker-dup")),
                member_name: "worker-dup".to_owned(),
                initial_state: Some(MemberState::Working),
            },
            responder_peer: laptop.peer_id(),
            handled_at_ms: 2_000,
            signature_hex: String::new(),
        },
        &laptop,
    )
    .unwrap();
    verify_dispatch_ack(
        &admitted_ack,
        &laptop.peer_id(),
        &laptop.public_key_hex(),
        &verifier,
    )
    .unwrap();

    let first_recorded = dedup
        .record(
            &fs,
            dev.peer_id(),
            req.payload_sha256_hex.clone(),
            admitted_ack.clone(),
        )
        .await
        .unwrap();
    assert_eq!(first_recorded, admitted_ack);

    // Duplicate delivery over rendezvous after simulated daemon restart returns exact first ack!
    let mut reloaded_dedup = DispatchDedupLog::load(&fs, dedup_path).await.unwrap();
    let conflicting_ack = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: "disp-dup-1".to_owned(),
            status: DispatchAckStatus::Denied {
                reason: "late conflict".to_owned(),
            },
            responder_peer: laptop.peer_id(),
            handled_at_ms: 9_000,
            signature_hex: String::new(),
        },
        &laptop,
    )
    .unwrap();
    let preserved = reloaded_dedup
        .record(
            &fs,
            dev.peer_id(),
            req.payload_sha256_hex.clone(),
            conflicting_ack.clone(),
        )
        .await
        .unwrap();
    assert_eq!(preserved, admitted_ack);
    assert_eq!(
        reloaded_dedup
            .lookup_verified(&dev.peer_id(), "disp-dup-1", &req.payload_sha256_hex)
            .unwrap(),
        Some(&admitted_ack)
    );
    // Same requester with DIFFERENT payload digest fails closed without mutating cached ack!
    assert!(
        reloaded_dedup
            .lookup_verified(
                &dev.peer_id(),
                "disp-dup-1",
                &req_diff_payload.payload_sha256_hex
            )
            .is_err()
    );
    assert!(
        reloaded_dedup
            .record(
                &fs,
                dev.peer_id(),
                req_diff_payload.payload_sha256_hex.clone(),
                conflicting_ack,
            )
            .await
            .is_err()
    );
    // Peer C looking up Peer B's `disp-dup-1` gets None (never leaks Peer B's ack!).
    assert_eq!(
        reloaded_dedup
            .lookup_verified(&peer_c.peer_id(), "disp-dup-1", &req.payload_sha256_hex)
            .unwrap(),
        None
    );
    assert_eq!(
        fs.read_to_string(dedup_path).await.unwrap().lines().count(),
        1
    );
}

#[tokio::test]
async fn sim_remote_pr09_dirty_worktree_guard_and_proxy_member_invariants() {
    let clock = Arc::new(VirtualClock::new(50_000));
    let rng = Arc::new(SeededRng::new(42));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let laptop = FakeEd25519Signer::from_label("laptop");

    // 1. Receiver-side SwarmManager enforces PR-09 dirty-worktree guard on isolated worker.
    let mut receiver_swarm = SwarmManager::create(
        SwarmDeps {
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            rng: Arc::clone(&rng) as Arc<dyn epsilon_core::RngSource>,
            fs: Arc::clone(&fs) as Arc<dyn WorkspaceFs>,
            workspace: Arc::clone(&ws) as Arc<dyn epsilon_core::WorkspaceBackend>,
        },
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("sw-pr09")),
            title: "PR-09 Sim".to_owned(),
            base_repo_path: "/repo".to_owned(),
            swarm_dir: "/receiver/swarms/sw-pr09".to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: None,
            project: Some(ProjectSlug::from("epsilon")),
        },
    )
    .await
    .expect("create receiver swarm");

    let spawned = receiver_swarm
        .add_worker(AddWorkerRequest {
            requester: "coordinator".to_owned(),
            name: "remote-worker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: "edit files".to_owned(),
            ephemeral: false,
        })
        .await
        .expect("spawn isolated worker");
    assert_eq!(spawned.len(), 1);
    assert!(spawned[0].host_peer.is_none());
    receiver_swarm
        .mark_member_remote_dispatched("remote-worker")
        .await
        .expect("mark remote dispatched");
    assert!(
        receiver_swarm
            .remote_dispatched_members()
            .contains("remote-worker")
    );

    // MUST #4: `remote_dispatched_members` survives SwarmManager::load restart!
    let mut receiver_swarm = SwarmManager::load(
        SwarmDeps {
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            rng: Arc::clone(&rng) as Arc<dyn epsilon_core::RngSource>,
            fs: Arc::clone(&fs) as Arc<dyn WorkspaceFs>,
            workspace: Arc::clone(&ws) as Arc<dyn epsilon_core::WorkspaceBackend>,
        },
        "/receiver/swarms/sw-pr09",
    )
    .await
    .expect("reload receiver swarm");
    assert!(
        receiver_swarm
            .remote_dispatched_members()
            .contains("remote-worker")
    );

    // Mark worktree dirty (uncommitted changes).
    ws.set_dirty(
        "remote-worker",
        DirtyStatus {
            is_dirty: true,
            uncommitted_files: vec!["src/lib.rs".to_owned()],
            unmerged_commits: 1,
        },
    )
    .expect("mark dirty");

    // Kill with force=false MUST fail closed with DirtyWorkspace (maps to DirtyWorktreeBlocked)!
    let err = receiver_swarm
        .kill_worker("coordinator", "remote-worker", false)
        .await
        .expect_err("dirty worktree must block non-force kill");
    assert!(matches!(err, CoreError::DirtyWorkspace { .. }));
    assert_ne!(
        receiver_swarm.member("remote-worker").unwrap().state,
        MemberState::Killed
    );

    // Kill with force=true succeeds cleanly and frees the remote-dispatched worker slot!
    let killed = receiver_swarm
        .kill_worker("coordinator", "remote-worker", true)
        .await
        .expect("force kill succeeds");
    assert_eq!(killed.state, MemberState::Killed);
    assert!(receiver_swarm.remote_dispatched_members().is_empty());

    // 2. Requester-side remote proxy member invariants (host_peer = Some(laptop), zero local worktrees!).
    let req_ws = Arc::new(FakeWorkspaceBackend::new());
    let mut requester_swarm = SwarmManager::create(
        SwarmDeps {
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            rng: Arc::clone(&rng) as Arc<dyn epsilon_core::RngSource>,
            fs: Arc::clone(&fs) as Arc<dyn WorkspaceFs>,
            workspace: Arc::clone(&req_ws) as Arc<dyn epsilon_core::WorkspaceBackend>,
        },
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("sw-pr09-req")),
            title: "Requester Proxy Sim".to_owned(),
            base_repo_path: "/dev-repo".to_owned(),
            swarm_dir: "/requester/swarms/sw-pr09-req".to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: None,
            project: Some(ProjectSlug::from("epsilon")),
        },
    )
    .await
    .expect("create requester swarm");

    // Rejects WorkspaceMode::Inherit for remote proxy!
    assert!(
        requester_swarm
            .register_remote_proxy_member(
                "coordinator",
                "proxy-bad",
                laptop.peer_id(),
                WorkspaceMode::Inherit,
                None,
                MemberState::Waiting,
                None,
            )
            .await
            .is_err()
    );

    let proxy = requester_swarm
        .register_remote_proxy_member(
            "coordinator",
            "proxy-1",
            laptop.peer_id(),
            WorkspaceMode::Worktree,
            None,
            MemberState::Waiting,
            None,
        )
        .await
        .expect("register remote proxy");
    assert_eq!(proxy.host_peer, Some(laptop.peer_id()));
    assert!(requester_swarm.workspace_handle("proxy-1").is_none());
    // Local kill_worker refuses remote proxy!
    assert!(
        requester_swarm
            .kill_worker("coordinator", "proxy-1", true)
            .await
            .is_err()
    );
    // mark_remote_member_killed transitions cleanly without touching local WorkspaceBackend!
    let killed_proxy = requester_swarm
        .mark_remote_member_killed("coordinator", "proxy-1")
        .await
        .expect("mark remote proxy killed");
    assert_eq!(killed_proxy.state, MemberState::Killed);

    // Reload preserves host_peer and never synthesizes a local WorkspaceHandle.
    let reloaded = SwarmManager::load(
        SwarmDeps {
            clock,
            rng,
            fs,
            workspace: req_ws,
        },
        "/requester/swarms/sw-pr09-req",
    )
    .await
    .expect("reload requester swarm");
    assert_eq!(
        reloaded.member("proxy-1").unwrap().host_peer,
        Some(laptop.peer_id())
    );
    assert!(reloaded.workspace_handle("proxy-1").is_none());

    // Ensure BTreeMap determinism helper is exercised cleanly.
    let mut dummy = BTreeMap::new();
    dummy.insert("proxy-1", killed_proxy.state);
    assert_eq!(dummy.get("proxy-1"), Some(&MemberState::Killed));
}

struct LocalApprovalTestSigner;
impl epsilon_core::SignatureSigner for LocalApprovalTestSigner {
    fn public_key_hex(&self) -> String {
        "local-approval-test-peer".to_owned()
    }
    fn sign(&self, _payload: &[u8]) -> String {
        "sig-local-approval-test".to_owned()
    }
}
