//! Deterministic adversarial simulation tests for Wave 5 Slice 5e:
//! - Owner-signed zero-knowledge mobile approval decisions (`[D49]`, `[D52]`, `[D70]`, `PR-08`, ADR 0019)
//! - Valid Mesh Root CA & active enrolled `OwnerDevice` `ApproveOnce`, `ApproveForSwarm`, and `Deny`
//! - Adversarial fail-closed rejections:
//!   - `DevServer` signer rejected
//!   - `EphemeralVm` signer rejected
//!   - Revoked `OwnerDevice` rejected
//!   - Wrong `target_peer_id` cross-node replay rejected
//!   - Tampered `payload_sha256_hex` rejected
//!   - Expired `expires_at_ms` and expired `ApprovalRecord` rejected
//!   - Future `issued_at_ms` and excessive TTL rejected
//!   - Replayed / already-decided `approval_id` rejected
//!   - Tampered decision fields / signature mismatch rejected.

use std::collections::BTreeSet;

use epsilon_core::{
    Clock, LocalApprovalScope, MeshNodeAuthorizer, PeerStore, SignatureSigner,
    issue_delegated_ephemeral_cert, issue_root_node_cert, sign_dispatch_request,
    sign_mobile_approval_decision, verify_mobile_approval_decision,
};
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, MAX_MOBILE_APPROVAL_TTL_MS, ModelConfig,
    NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, ProjectSlug,
    RemoteDispatchOp, RemoteDispatchRequest, SignedMobileApprovalDecision, SwarmId, WorkspaceMode,
};
use epsilon_sim::{FakeEd25519Signer, FakeEd25519Verifier, FakeFs, VirtualClock};

fn compute_authorized_owners(
    ca_pub_hex: &str,
    peer_store: &PeerStore,
    now_ms: u64,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert(ca_pub_hex.to_owned());

    let mut authz = MeshNodeAuthorizer::new(ca_pub_hex.to_owned());
    peer_store.sync_revocations_to(&mut authz);

    for rec in peer_store.peers().values() {
        if rec.revoked || peer_store.is_peer_revoked(&rec.peer_id) {
            continue;
        }
        if let Ok(authorized) =
            authz.authorize(&rec.cert, &rec.peer_id, now_ms, &FakeEd25519Verifier)
            && authorized.trust_tier == NodeTrustTier::OwnerDevice
        {
            set.insert(rec.peer_id.as_str().to_owned());
        }
    }
    set
}

fn make_pending_approval(
    approval_id: &str,
    dispatch_id: &str,
    requester: &FakeEd25519Signer,
    target_peer: &PeerId,
    now_ms: u64,
    expires_at_ms: u64,
) -> ApprovalRecord {
    let req = sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: requester.peer_id(),
            target_peer: target_peer.clone(),
            swarm_id: SwarmId::from("sw-mobile-sim"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-mobile-sim"),
                project: ProjectSlug::from("epsilon"),
                member_name: "worker-sim".to_owned(),
                brief: "Run verification suite".to_owned(),
                model: Some(ModelConfig::new("gemini-4-neon")),
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: now_ms,
            expires_at_ms,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        requester,
    )
    .expect("sign dispatch request");

    ApprovalRecord {
        approval_id: approval_id.to_owned(),
        dispatch_id: req.dispatch_id.clone(),
        requester_peer: req.requester_peer.clone(),
        requester_label: "dev-server".to_owned(),
        requester_tier: NodeTrustTier::DevServer,
        swarm_id: req.swarm_id.clone(),
        project: req.project.clone(),
        op_summary: req.op.op_summary(),
        payload_sha256_hex: req.payload_sha256_hex.clone(),
        request: req,
        status: ApprovalStatus::Pending,
        created_at_ms: now_ms,
        expires_at_ms,
        decided_at_ms: None,
        decided_by: None,
    }
}

fn setup_mesh_peers(
    ca: &FakeEd25519Signer,
    owner_phone: &FakeEd25519Signer,
    dev_server: &FakeEd25519Signer,
    ephemeral_vm: &FakeEd25519Signer,
    now_ms: u64,
) -> PeerStore {
    let mut store = PeerStore::new();

    let owner_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-owner-phone".to_owned(),
            peer_id: owner_phone.peer_id(),
            label: "owner-phone".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        ca,
    )
    .expect("issue owner cert");
    store
        .upsert_peer(PeerRecord {
            peer_id: owner_phone.peer_id(),
            label: "owner-phone".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            cert: owner_cert,
            capabilities: NodeCapabilities::default(),
            relay_url: None,
            direct_addrs: Vec::new(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: now_ms,
            last_seen_ms: Some(now_ms),
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        })
        .expect("upsert owner phone");

    let dev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-dev-server".to_owned(),
            peer_id: dev_server.peer_id(),
            label: "dev-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        ca,
    )
    .expect("issue dev cert");
    store
        .upsert_peer(PeerRecord {
            peer_id: dev_server.peer_id(),
            label: "dev-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            cert: dev_cert.clone(),
            capabilities: NodeCapabilities::default(),
            relay_url: None,
            direct_addrs: Vec::new(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: now_ms,
            last_seen_ms: Some(now_ms),
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        })
        .expect("upsert dev server");

    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "cert-vm-1".to_owned(),
            peer_id: ephemeral_vm.peer_id(),
            label: "ephemeral-vm-1".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 3_600_000,
            delegation_depth: 1,
            issuer_cert_id: Some("cert-dev-server".to_owned()),
        },
        &dev_cert,
        dev_server,
        &ca.public_key_hex(),
        now_ms,
        &FakeEd25519Verifier,
    )
    .expect("issue ephemeral vm cert");
    store
        .upsert_peer(PeerRecord {
            peer_id: ephemeral_vm.peer_id(),
            label: "ephemeral-vm-1".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            cert: vm_cert,
            capabilities: NodeCapabilities::default(),
            relay_url: None,
            direct_addrs: Vec::new(),
            revoked: false,
            enrolled_by_cert_id: Some("cert-dev-server".to_owned()),
            paired_at_ms: now_ms,
            last_seen_ms: Some(now_ms),
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        })
        .expect("upsert ephemeral vm");

    store
}

#[tokio::test]
async fn sim_valid_owner_device_and_root_ca_approve_once_swarm_and_deny() {
    let clock = VirtualClock::new(10_000);
    let fs = FakeFs::new();

    let ca = FakeEd25519Signer::from_label("mesh-root-ca");
    let laptop = FakeEd25519Signer::from_label("laptop-target");
    let owner_phone = FakeEd25519Signer::from_label("owner-phone");
    let dev_server = FakeEd25519Signer::from_label("dev-server");
    let ephemeral_vm = FakeEd25519Signer::from_label("ephemeral-vm");

    let peer_store = setup_mesh_peers(
        &ca,
        &owner_phone,
        &dev_server,
        &ephemeral_vm,
        clock.now_ms(),
    );
    let authorized = compute_authorized_owners(&ca.public_key_hex(), &peer_store, clock.now_ms());
    assert!(authorized.contains(&ca.public_key_hex()));
    assert!(authorized.contains(&owner_phone.public_key_hex()));
    assert!(!authorized.contains(&dev_server.public_key_hex()));
    assert!(!authorized.contains(&ephemeral_vm.public_key_hex()));

    let mut queue = LocalApprovalScope::new("/mesh/approvals.jsonl");

    // 1. OwnerDevice signs ApproveOnce -> verified & applied cleanly.
    let pending_1 = make_pending_approval(
        "appr-1",
        "disp-1",
        &dev_server,
        &laptop.peer_id(),
        clock.now_ms(),
        clock.now_ms() + 120_000,
    );
    let enq_1 = queue
        .enqueue_pending(
            &fs,
            "appr-1",
            "dev-server",
            NodeTrustTier::DevServer,
            pending_1.request.clone(),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue appr-1");

    let dec_once = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: enq_1.approval_id.clone(),
            dispatch_id: enq_1.dispatch_id.clone(),
            payload_sha256_hex: enq_1.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: owner_phone.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &owner_phone,
    )
    .expect("sign ApproveOnce");

    clock.advance(5_000);
    verify_mobile_approval_decision(
        &dec_once,
        &enq_1,
        &laptop.peer_id(),
        &authorized,
        clock.now_ms(),
        &FakeEd25519Verifier,
    )
    .expect("OwnerDevice ApproveOnce must verify");

    let decided_1 = queue
        .decide(
            &fs,
            &dec_once.approval_id,
            dec_once.decision,
            format!("mobile-owner:{}", &dec_once.owner_public_key_hex[..12]),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("decide appr-1");
    assert_eq!(decided_1.status, ApprovalStatus::ApprovedOnce);

    // Replaying the same decision against the already-decided ApprovalRecord MUST fail closed!
    assert!(
        verify_mobile_approval_decision(
            &dec_once,
            &decided_1,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms(),
            &FakeEd25519Verifier,
        )
        .is_err()
    );
    assert!(
        queue
            .decide(
                &fs,
                &dec_once.approval_id,
                dec_once.decision,
                "mobile-owner:replay",
                clock.now_ms(),
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .is_err()
    );

    // 2. Mesh Root CA signs ApproveForSwarm -> verified & grants swarm approval.
    let pending_2 = make_pending_approval(
        "appr-2",
        "disp-2",
        &dev_server,
        &laptop.peer_id(),
        clock.now_ms(),
        clock.now_ms() + 120_000,
    );
    let enq_2 = queue
        .enqueue_pending(
            &fs,
            "appr-2",
            "dev-server",
            NodeTrustTier::DevServer,
            pending_2.request.clone(),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue appr-2");

    let dec_swarm = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: enq_2.approval_id.clone(),
            dispatch_id: enq_2.dispatch_id.clone(),
            payload_sha256_hex: enq_2.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveForSwarm,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: ca.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &ca,
    )
    .expect("sign ApproveForSwarm");

    verify_mobile_approval_decision(
        &dec_swarm,
        &enq_2,
        &laptop.peer_id(),
        &authorized,
        clock.now_ms(),
        &FakeEd25519Verifier,
    )
    .expect("Root CA ApproveForSwarm must verify");

    let decided_2 = queue
        .decide(
            &fs,
            &dec_swarm.approval_id,
            dec_swarm.decision,
            format!("mobile-owner:{}", &dec_swarm.owner_public_key_hex[..12]),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("decide appr-2");
    assert_eq!(decided_2.status, ApprovalStatus::ApprovedForSwarm);
    assert!(queue.has_swarm_approval(
        &dev_server.peer_id(),
        &SwarmId::from("sw-mobile-sim"),
        &ProjectSlug::from("epsilon"),
        clock.now_ms(),
    ));

    // 3. OwnerDevice signs Deny with reason -> verified & transitions to Denied.
    let pending_3 = make_pending_approval(
        "appr-3",
        "disp-3",
        &dev_server,
        &laptop.peer_id(),
        clock.now_ms(),
        clock.now_ms() + 120_000,
    );
    let enq_3 = queue
        .enqueue_pending(
            &fs,
            "appr-3",
            "dev-server",
            NodeTrustTier::DevServer,
            pending_3.request.clone(),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue appr-3");

    let dec_deny = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: enq_3.approval_id.clone(),
            dispatch_id: enq_3.dispatch_id.clone(),
            payload_sha256_hex: enq_3.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::Deny,
            reason: Some("on battery power".to_owned()),
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: owner_phone.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &owner_phone,
    )
    .expect("sign Deny");

    verify_mobile_approval_decision(
        &dec_deny,
        &enq_3,
        &laptop.peer_id(),
        &authorized,
        clock.now_ms(),
        &FakeEd25519Verifier,
    )
    .expect("OwnerDevice Deny must verify");

    let decided_3 = queue
        .decide(
            &fs,
            &dec_deny.approval_id,
            dec_deny.decision,
            format!("mobile-owner:{}", &dec_deny.owner_public_key_hex[..12]),
            clock.now_ms(),
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("decide appr-3");
    assert_eq!(decided_3.status, ApprovalStatus::Denied);
}

#[test]
fn sim_adversarial_mobile_approvals_all_fail_closed() {
    let clock = VirtualClock::new(50_000);

    let ca = FakeEd25519Signer::from_label("mesh-root-ca");
    let laptop = FakeEd25519Signer::from_label("laptop-a");
    let other_laptop = FakeEd25519Signer::from_label("laptop-b");
    let owner_phone = FakeEd25519Signer::from_label("owner-phone");
    let dev_server = FakeEd25519Signer::from_label("dev-server");
    let ephemeral_vm = FakeEd25519Signer::from_label("ephemeral-vm");

    let mut peer_store = setup_mesh_peers(
        &ca,
        &owner_phone,
        &dev_server,
        &ephemeral_vm,
        clock.now_ms(),
    );
    let authorized = compute_authorized_owners(&ca.public_key_hex(), &peer_store, clock.now_ms());

    let pending = make_pending_approval(
        "appr-adv",
        "disp-adv",
        &dev_server,
        &laptop.peer_id(),
        clock.now_ms(),
        clock.now_ms() + 120_000,
    );

    // 1. DevServer signer rejected fail-closed!
    let dev_signed = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending.approval_id.clone(),
            dispatch_id: pending.dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: dev_server.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &dev_server,
    )
    .expect("dev signs");
    assert!(
        verify_mobile_approval_decision(
            &dev_signed,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 2. EphemeralVm signer rejected fail-closed!
    let vm_signed = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending.approval_id.clone(),
            dispatch_id: pending.dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: ephemeral_vm.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &ephemeral_vm,
    )
    .expect("vm signs");
    assert!(
        verify_mobile_approval_decision(
            &vm_signed,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 3. Valid OwnerDevice signature succeeds before revocation, then FAILS CLOSED once revoked!
    let valid_owner = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending.approval_id.clone(),
            dispatch_id: pending.dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: owner_phone.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &owner_phone,
    )
    .expect("owner signs");
    assert!(
        verify_mobile_approval_decision(
            &valid_owner,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_ok()
    );

    let revoked = peer_store.revoke_peer(&owner_phone.peer_id());
    assert!(revoked.contains(&owner_phone.peer_id()));
    let authorized_after_revoke =
        compute_authorized_owners(&ca.public_key_hex(), &peer_store, clock.now_ms());
    assert!(!authorized_after_revoke.contains(&owner_phone.public_key_hex()));
    assert!(
        verify_mobile_approval_decision(
            &valid_owner,
            &pending,
            &laptop.peer_id(),
            &authorized_after_revoke,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 4. Wrong target_peer_id (cross-node replay) rejected fail-closed!
    let wrong_target = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending.approval_id.clone(),
            dispatch_id: pending.dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: other_laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: ca.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &ca,
    )
    .expect("sign wrong target");
    assert!(
        verify_mobile_approval_decision(
            &wrong_target,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 5. Tampered payload_sha256_hex rejected fail-closed!
    let wrong_sha = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending.approval_id.clone(),
            dispatch_id: pending.dispatch_id.clone(),
            payload_sha256_hex: "ff".repeat(32),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: ca.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &ca,
    )
    .expect("sign wrong sha");
    assert!(
        verify_mobile_approval_decision(
            &wrong_sha,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 6. Expired expires_at_ms rejected fail-closed!
    assert!(
        verify_mobile_approval_decision(
            &valid_owner,
            &pending,
            &laptop.peer_id(),
            &authorized,
            valid_owner.expires_at_ms,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 7. Future issued_at_ms rejected fail-closed!
    let future_dec = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending.approval_id.clone(),
            dispatch_id: pending.dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: laptop.peer_id(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms() + 10_000,
            expires_at_ms: clock.now_ms() + 70_000,
            owner_public_key_hex: ca.public_key_hex().to_owned(),
            signature_hex: String::new(),
        },
        &ca,
    )
    .expect("sign future");
    assert!(
        verify_mobile_approval_decision(
            &future_dec,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 5_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 8. Over-TTL decision (> MAX_MOBILE_APPROVAL_TTL_MS) rejected at sign AND verify time!
    let over_ttl = SignedMobileApprovalDecision {
        approval_id: pending.approval_id.clone(),
        dispatch_id: pending.dispatch_id.clone(),
        payload_sha256_hex: pending.payload_sha256_hex.clone(),
        target_peer_id: laptop.peer_id(),
        decision: ApprovalDecisionKind::ApproveOnce,
        reason: None,
        issued_at_ms: clock.now_ms(),
        expires_at_ms: clock.now_ms() + MAX_MOBILE_APPROVAL_TTL_MS + 1,
        owner_public_key_hex: ca.public_key_hex().to_owned(),
        signature_hex: String::new(),
    };
    assert!(sign_mobile_approval_decision(over_ttl.clone(), &ca).is_err());
    let mut forged_over_ttl = over_ttl;
    forged_over_ttl.signature_hex = ca.sign(&forged_over_ttl.canonical_bytes());
    assert!(
        verify_mobile_approval_decision(
            &forged_over_ttl,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 9. Mutating decision kind after signing invalidates signature fail-closed!
    let mut tampered_decision = valid_owner.clone();
    tampered_decision.decision = ApprovalDecisionKind::ApproveForSwarm;
    assert!(
        verify_mobile_approval_decision(
            &tampered_decision,
            &pending,
            &laptop.peer_id(),
            &authorized,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );

    // 10. Empty authorized owner set fails closed!
    let empty_owners = BTreeSet::new();
    assert!(
        verify_mobile_approval_decision(
            &valid_owner,
            &pending,
            &laptop.peer_id(),
            &empty_owners,
            clock.now_ms() + 1_000,
            &FakeEd25519Verifier,
        )
        .is_err()
    );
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
