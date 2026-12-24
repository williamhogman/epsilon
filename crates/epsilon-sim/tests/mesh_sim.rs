//! Deterministic simulation tests for Personal Mesh Root CA, constrained depth-2 delegated
//! enrollment, cascading revocation, and `MultiScopeAuthorizer` (`[D66]`, `[D67]`, `PR-01`,
//! `PR-08`, ADR 0019).

use epsilon_core::{
    Clock, JoinCertAuthorizer, MeshNodeAuthorizer, MultiScopeAuthorizer, PeerStore,
    SignatureSigner, issue_delegated_ephemeral_cert, issue_join_cert, issue_root_node_cert,
};
use epsilon_proto::{
    JoinCertClaims, NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, PeerRole,
    ProjectSlug, SignedNodeCert, SwarmId,
};
use epsilon_sim::{FakeEd25519Signer, FakeEd25519Verifier, VirtualClock};

fn make_root_claims(
    cert_id: &str,
    peer_id: PeerId,
    label: &str,
    tier: NodeTrustTier,
    can_enroll_ephemeral: bool,
    projects: &[&str],
    window: (u64, u64),
) -> NodeCertClaims {
    NodeCertClaims {
        cert_id: cert_id.to_owned(),
        peer_id,
        label: label.to_owned(),
        trust_tier: tier,
        can_enroll_ephemeral,
        allowed_projects: projects.iter().map(|s| ProjectSlug::from(*s)).collect(),
        issued_at_ms: window.0,
        expires_at_ms: window.1,
        delegation_depth: 0,
        issuer_cert_id: None,
    }
}

#[test]
fn root_ca_issuance_and_authorization_enforce_strict_invariants() {
    let clock = VirtualClock::new(1_000_000);
    let verifier = FakeEd25519Verifier;
    let root_ca = FakeEd25519Signer::from_label("mesh-root-ca");
    let rogue_ca = FakeEd25519Signer::from_label("rogue-ca");
    let laptop = FakeEd25519Signer::from_label("laptop");
    let dev = FakeEd25519Signer::from_label("dev-server");
    let vm = FakeEd25519Signer::from_label("ephemeral-vm");

    // Reject empty/oversized cert_id & label, bad peer_id, bad depth, bad window, bad tier combos.
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "",
                laptop.peer_id(),
                "laptop",
                NodeTrustTier::OwnerDevice,
                false,
                &[],
                (1_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "c1",
                laptop.peer_id(),
                "   ",
                NodeTrustTier::OwnerDevice,
                false,
                &[],
                (1_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "c1",
                PeerId::from("bad peer/id"),
                "laptop",
                NodeTrustTier::OwnerDevice,
                false,
                &[],
                (1_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "c1",
                laptop.peer_id(),
                "laptop",
                NodeTrustTier::OwnerDevice,
                false,
                &[],
                (2_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "c1",
                laptop.peer_id(),
                "laptop",
                NodeTrustTier::OwnerDevice,
                true,
                &[],
                (1_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    // EphemeralVm must have non-empty allowed_projects and can_enroll_ephemeral == false.
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "c1",
                vm.peer_id(),
                "vm",
                NodeTrustTier::EphemeralVm,
                false,
                &[],
                (1_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    assert!(
        issue_root_node_cert(
            make_root_claims(
                "c1",
                vm.peer_id(),
                "vm",
                NodeTrustTier::EphemeralVm,
                true,
                &["epsilon"],
                (1_000_000, 2_000_000),
            ),
            &root_ca,
        )
        .is_err()
    );
    let mut bad_depth = make_root_claims(
        "c1",
        dev.peer_id(),
        "dev",
        NodeTrustTier::DevServer,
        false,
        &[],
        (1_000_000, 2_000_000),
    );
    bad_depth.delegation_depth = 1;
    assert!(issue_root_node_cert(bad_depth, &root_ca).is_err());

    let mut bad_issuer = make_root_claims(
        "c1",
        dev.peer_id(),
        "dev",
        NodeTrustTier::DevServer,
        false,
        &[],
        (1_000_000, 2_000_000),
    );
    bad_issuer.issuer_cert_id = Some("parent".to_owned());
    assert!(issue_root_node_cert(bad_issuer, &root_ca).is_err());

    // Valid issuance + strict [issued_at_ms, expires_at_ms) window & peer binding checks.
    let laptop_cert = issue_root_node_cert(
        make_root_claims(
            "cert-laptop",
            laptop.peer_id(),
            "laptop",
            NodeTrustTier::OwnerDevice,
            false,
            &[],
            (1_000_000, 1_010_000),
        ),
        &root_ca,
    )
    .expect("valid laptop root cert");

    let authz = MeshNodeAuthorizer::new(root_ca.public_key_hex());

    // Before issued_at_ms -> reject.
    assert!(
        authz
            .authorize(&laptop_cert, &laptop.peer_id(), 999_999, &verifier)
            .is_err()
    );
    // At exact issued_at_ms -> accept.
    let ok = authz
        .authorize(&laptop_cert, &laptop.peer_id(), clock.now_ms(), &verifier)
        .expect("valid at issued_at_ms");
    assert_eq!(ok.trust_tier, NodeTrustTier::OwnerDevice);
    assert_eq!(ok.delegation_depth, 0);
    // At exact expires_at_ms -> reject (strict half-open window).
    assert!(
        authz
            .authorize(&laptop_cert, &laptop.peer_id(), 1_010_000, &verifier)
            .is_err()
    );
    // Stolen cert presented by another transport PeerId -> reject.
    assert!(
        authz
            .authorize(&laptop_cert, &dev.peer_id(), 1_005_000, &verifier)
            .is_err()
    );
    // Tampered claim -> reject.
    let mut tampered = laptop_cert.clone();
    tampered.claims.label = "evil".to_owned();
    assert!(
        authz
            .authorize(&tampered, &laptop.peer_id(), 1_005_000, &verifier)
            .is_err()
    );
    // Untrusted CA -> reject.
    let rogue_cert = issue_root_node_cert(
        make_root_claims(
            "cert-rogue",
            laptop.peer_id(),
            "laptop",
            NodeTrustTier::OwnerDevice,
            false,
            &[],
            (1_000_000, 1_010_000),
        ),
        &rogue_ca,
    )
    .expect("rogue cert");
    assert!(
        authz
            .authorize(&rogue_cert, &laptop.peer_id(), 1_005_000, &verifier)
            .is_err()
    );
}

#[test]
fn delegated_enrollment_enforces_opt_in_project_scoping_ttl_and_no_depth3() {
    let verifier = FakeEd25519Verifier;
    let root_ca = FakeEd25519Signer::from_label("mesh-root-ca");
    let dev_no_opt_in = FakeEd25519Signer::from_label("dev-no-enroll");
    let dev_enrolled = FakeEd25519Signer::from_label("dev-can-enroll");
    let vm1 = FakeEd25519Signer::from_label("ephemeral-vm-1");
    let vm2 = FakeEd25519Signer::from_label("ephemeral-vm-2");

    let dev_no_cert = issue_root_node_cert(
        make_root_claims(
            "cert-dev-no",
            dev_no_opt_in.peer_id(),
            "dev-no",
            NodeTrustTier::DevServer,
            false,
            &["epsilon"],
            (1_000, 10_000),
        ),
        &root_ca,
    )
    .expect("dev without opt-in");

    let dev_yes_cert = issue_root_node_cert(
        make_root_claims(
            "cert-dev-yes",
            dev_enrolled.peer_id(),
            "dev-yes",
            NodeTrustTier::DevServer,
            true,
            &["epsilon", "alpha"],
            (1_000, 10_000),
        ),
        &root_ca,
    )
    .expect("dev with opt-in");

    let base_vm_claims = NodeCertClaims {
        cert_id: "cert-vm-1".to_owned(),
        peer_id: vm1.peer_id(),
        label: "ephemeral-vm-1".to_owned(),
        trust_tier: NodeTrustTier::EphemeralVm,
        can_enroll_ephemeral: false,
        allowed_projects: vec![ProjectSlug::from("epsilon")],
        issued_at_ms: 2_000,
        expires_at_ms: 8_000,
        delegation_depth: 1,
        issuer_cert_id: Some("cert-dev-no".to_owned()),
    };

    // 1. DevServer WITHOUT --can-enroll-ephemeral fails closed ([D67]).
    assert!(
        issue_delegated_ephemeral_cert(
            base_vm_claims.clone(),
            &dev_no_cert,
            &dev_no_opt_in,
            &root_ca.public_key_hex(),
            2_000,
            &verifier,
        )
        .is_err()
    );

    // 2. Wrong signer key fails closed.
    let mut valid_vm_claims = base_vm_claims;
    valid_vm_claims.issuer_cert_id = Some("cert-dev-yes".to_owned());
    assert!(
        issue_delegated_ephemeral_cert(
            valid_vm_claims.clone(),
            &dev_yes_cert,
            &dev_no_opt_in,
            &root_ca.public_key_hex(),
            2_000,
            &verifier,
        )
        .is_err()
    );

    // 3. Project scope escape rejected.
    let mut bad_proj = valid_vm_claims.clone();
    bad_proj.allowed_projects = vec![ProjectSlug::from("forbidden-proj")];
    assert!(
        issue_delegated_ephemeral_cert(
            bad_proj,
            &dev_yes_cert,
            &dev_enrolled,
            &root_ca.public_key_hex(),
            2_000,
            &verifier,
        )
        .is_err()
    );

    // 4. Empty project scope rejected.
    let mut empty_proj = valid_vm_claims.clone();
    empty_proj.allowed_projects.clear();
    assert!(
        issue_delegated_ephemeral_cert(
            empty_proj,
            &dev_yes_cert,
            &dev_enrolled,
            &root_ca.public_key_hex(),
            2_000,
            &verifier,
        )
        .is_err()
    );

    // 5. TTL exceeding delegate's expires_at_ms rejected.
    let mut over_ttl = valid_vm_claims.clone();
    over_ttl.expires_at_ms = 10_001;
    assert!(
        issue_delegated_ephemeral_cert(
            over_ttl,
            &dev_yes_cert,
            &dev_enrolled,
            &root_ca.public_key_hex(),
            2_000,
            &verifier,
        )
        .is_err()
    );

    // 6. Privilege escalation (DevServer / OwnerDevice / can_enroll_ephemeral: true) rejected.
    for tier in [NodeTrustTier::OwnerDevice, NodeTrustTier::DevServer] {
        let mut escalated = valid_vm_claims.clone();
        escalated.trust_tier = tier;
        assert!(
            issue_delegated_ephemeral_cert(
                escalated,
                &dev_yes_cert,
                &dev_enrolled,
                &root_ca.public_key_hex(),
                2_000,
                &verifier,
            )
            .is_err()
        );
    }
    let mut re_delegate_flag = valid_vm_claims.clone();
    re_delegate_flag.can_enroll_ephemeral = true;
    assert!(
        issue_delegated_ephemeral_cert(
            re_delegate_flag,
            &dev_yes_cert,
            &dev_enrolled,
            &root_ca.public_key_hex(),
            2_000,
            &verifier,
        )
        .is_err()
    );

    // 7. Valid depth-1 EphemeralVm issuance succeeds and verifies offline under Root CA!
    let vm1_cert = issue_delegated_ephemeral_cert(
        valid_vm_claims,
        &dev_yes_cert,
        &dev_enrolled,
        &root_ca.public_key_hex(),
        2_000,
        &verifier,
    )
    .expect("valid delegated ephemeral cert");

    let authz = MeshNodeAuthorizer::new(root_ca.public_key_hex());
    let authorized = authz
        .authorize(&vm1_cert, &vm1.peer_id(), 5_000, &verifier)
        .expect("authorize depth-1 ephemeral vm");
    assert_eq!(authorized.trust_tier, NodeTrustTier::EphemeralVm);
    assert_eq!(authorized.delegation_depth, 1);
    assert_eq!(
        authorized.enrolled_by_cert_id.as_deref(),
        Some("cert-dev-yes")
    );
    assert_eq!(authorized.enrolled_by_peer_id, Some(dev_enrolled.peer_id()));

    // 8. Depth-3 re-delegation (vm1 attempting to enroll vm2) fails closed!
    let vm2_claims = NodeCertClaims {
        cert_id: "cert-vm-2".to_owned(),
        peer_id: vm2.peer_id(),
        label: "ephemeral-vm-2".to_owned(),
        trust_tier: NodeTrustTier::EphemeralVm,
        can_enroll_ephemeral: false,
        allowed_projects: vec![ProjectSlug::from("epsilon")],
        issued_at_ms: 3_000,
        expires_at_ms: 7_000,
        delegation_depth: 1,
        issuer_cert_id: Some("cert-vm-1".to_owned()),
    };
    assert!(
        issue_delegated_ephemeral_cert(
            vm2_claims.clone(),
            &vm1_cert,
            &vm1,
            &root_ca.public_key_hex(),
            3_000,
            &verifier,
        )
        .is_err()
    );

    // Manually forged depth-2 cert rejected by authorizer.
    let mut forged_depth2_claims = vm2_claims;
    forged_depth2_claims.delegation_depth = 2;
    let sig = vm1.sign(&forged_depth2_claims.canonical_bytes_for_issuer(&vm1.public_key_hex()));
    let forged_depth2 = SignedNodeCert {
        claims: forged_depth2_claims,
        issuer_public_key_hex: vm1.public_key_hex(),
        signature_hex: sig,
        delegation_chain: Some(Box::new(vm1_cert)),
    };
    assert!(
        authz
            .authorize(&forged_depth2, &vm2.peer_id(), 5_000, &verifier)
            .is_err()
    );
}

#[test]
fn cascading_revocation_invalidates_all_delegated_ephemeral_vms() {
    let verifier = FakeEd25519Verifier;
    let root_ca = FakeEd25519Signer::from_label("mesh-root-ca");
    let dev = FakeEd25519Signer::from_label("dev-server");
    let vm_known = FakeEd25519Signer::from_label("vm-known");
    let vm_unseen = FakeEd25519Signer::from_label("vm-unseen-offline");

    let dev_cert = issue_root_node_cert(
        make_root_claims(
            "cert-dev",
            dev.peer_id(),
            "dev-server",
            NodeTrustTier::DevServer,
            true,
            &[],
            (1_000, 20_000),
        ),
        &root_ca,
    )
    .expect("dev cert");

    let vm_known_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "cert-vm-known".to_owned(),
            peer_id: vm_known.peer_id(),
            label: "vm-known".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 2_000,
            expires_at_ms: 10_000,
            delegation_depth: 1,
            issuer_cert_id: Some("cert-dev".to_owned()),
        },
        &dev_cert,
        &dev,
        &root_ca.public_key_hex(),
        2_000,
        &verifier,
    )
    .expect("vm_known cert");

    let vm_unseen_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "cert-vm-unseen".to_owned(),
            peer_id: vm_unseen.peer_id(),
            label: "vm-unseen".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 2_500,
            expires_at_ms: 10_000,
            delegation_depth: 1,
            issuer_cert_id: Some("cert-dev".to_owned()),
        },
        &dev_cert,
        &dev,
        &root_ca.public_key_hex(),
        2_500,
        &verifier,
    )
    .expect("vm_unseen cert");

    let mut store = PeerStore::new();
    store
        .upsert_peer(PeerRecord {
            peer_id: dev.peer_id(),
            label: "dev-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            cert: dev_cert.clone(),
            direct_addrs: vec![],
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: 1_500,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        })
        .expect("upsert dev");
    store
        .upsert_peer(PeerRecord {
            peer_id: vm_known.peer_id(),
            label: "vm-known".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            cert: vm_known_cert.clone(),
            direct_addrs: vec![],
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: Some("cert-dev".to_owned()),
            paired_at_ms: 2_100,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        })
        .expect("upsert vm_known");

    // Before revocation: all three authorize.
    let mut authz = MeshNodeAuthorizer::new(root_ca.public_key_hex());
    assert!(
        authz
            .authorize(&dev_cert, &dev.peer_id(), 5_000, &verifier)
            .is_ok()
    );
    assert!(
        authz
            .authorize(&vm_known_cert, &vm_known.peer_id(), 5_000, &verifier)
            .is_ok()
    );
    assert!(
        authz
            .authorize(&vm_unseen_cert, &vm_unseen.peer_id(), 5_000, &verifier)
            .is_ok()
    );

    // Revoke dev-server by peer_id -> cascades to vm_known in PeerStore!
    let affected = store.revoke_peer(&dev.peer_id());
    assert!(affected.contains(&dev.peer_id()));
    assert!(affected.contains(&vm_known.peer_id()));
    assert!(store.get_peer(&dev.peer_id()).unwrap().revoked);
    assert!(store.get_peer(&vm_known.peer_id()).unwrap().revoked);
    assert!(store.is_cert_revoked("cert-dev"));
    assert!(store.is_cert_revoked("cert-vm-known"));

    // Syncing revocations immediately blocks dev, vm_known, AND vm_unseen (never seen by store)!
    store.sync_revocations_to(&mut authz);
    assert!(
        authz
            .authorize(&dev_cert, &dev.peer_id(), 5_000, &verifier)
            .is_err()
    );
    assert!(
        authz
            .authorize(&vm_known_cert, &vm_known.peer_id(), 5_000, &verifier)
            .is_err()
    );
    assert!(
        authz
            .authorize(&vm_unseen_cert, &vm_unseen.peer_id(), 5_000, &verifier)
            .is_err()
    );

    // PeerStore refuses to insert vm_unseen after its enrolling dev-server was revoked!
    assert!(
        store
            .upsert_peer(PeerRecord {
                peer_id: vm_unseen.peer_id(),
                label: "vm-unseen".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                cert: vm_unseen_cert,
                direct_addrs: vec![],
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: Some("cert-dev".to_owned()),
                paired_at_ms: 5_000,
                last_seen_ms: None,
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .is_err()
    );
}

#[test]
fn multi_scope_authorizer_multiplexes_mesh_and_distinct_swarms() {
    let verifier = FakeEd25519Verifier;
    let mesh_ca = FakeEd25519Signer::from_label("mesh-ca");
    let swarm_a_ca = FakeEd25519Signer::from_label("swarm-a-ca");
    let swarm_b_ca = FakeEd25519Signer::from_label("swarm-b-ca");
    let peer = FakeEd25519Signer::from_label("worker-node");

    let node_cert = issue_root_node_cert(
        make_root_claims(
            "mcert-1",
            peer.peer_id(),
            "worker",
            NodeTrustTier::DevServer,
            false,
            &[],
            (1_000, 10_000),
        ),
        &mesh_ca,
    )
    .expect("node cert");

    let sw_a = SwarmId::from("swarm-alpha");
    let sw_b = SwarmId::from("swarm-beta");
    let proj_a = ProjectSlug::from("alpha");
    let proj_b = ProjectSlug::from("beta");

    let join_a = issue_join_cert(
        JoinCertClaims {
            cert_id: "jcert-a".to_owned(),
            swarm_id: sw_a.clone(),
            project: Some(proj_a.clone()),
            peer_id: peer.peer_id(),
            role: PeerRole::Worker,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
        },
        &swarm_a_ca,
    )
    .expect("join a");

    let join_b = issue_join_cert(
        JoinCertClaims {
            cert_id: "jcert-b".to_owned(),
            swarm_id: sw_b.clone(),
            project: Some(proj_b.clone()),
            peer_id: peer.peer_id(),
            role: PeerRole::Observer,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
        },
        &swarm_b_ca,
    )
    .expect("join b");

    let mut multi = MultiScopeAuthorizer::new()
        .with_mesh_authorizer(MeshNodeAuthorizer::new(mesh_ca.public_key_hex()))
        .with_swarm_authorizer(JoinCertAuthorizer::new(
            swarm_a_ca.public_key_hex(),
            sw_a.clone(),
            Some(proj_a.clone()),
        ))
        .with_swarm_authorizer(JoinCertAuthorizer::new(
            swarm_b_ca.public_key_hex(),
            sw_b.clone(),
            Some(proj_b.clone()),
        ));

    assert_eq!(
        multi
            .authorize_mesh_control(&node_cert, &peer.peer_id(), 5_000, &verifier)
            .expect("mesh ok")
            .label,
        "worker"
    );
    assert_eq!(
        multi
            .authorize_swarm(
                &sw_a,
                Some(&proj_a),
                &join_a,
                &peer.peer_id(),
                5_000,
                &verifier
            )
            .expect("swarm a ok"),
        PeerRole::Worker
    );
    assert_eq!(
        multi
            .authorize_swarm(
                &sw_b,
                Some(&proj_b),
                &join_b,
                &peer.peer_id(),
                5_000,
                &verifier
            )
            .expect("swarm b ok"),
        PeerRole::Observer
    );

    // Cross-swarm and project mismatches fail closed.
    assert!(
        multi
            .authorize_swarm(
                &sw_b,
                Some(&proj_b),
                &join_a,
                &peer.peer_id(),
                5_000,
                &verifier
            )
            .is_err()
    );
    assert!(
        multi
            .authorize_swarm(
                &sw_a,
                Some(&proj_b),
                &join_a,
                &peer.peer_id(),
                5_000,
                &verifier
            )
            .is_err()
    );

    // Revoking swarm-a cert leaves mesh_control and swarm-b unaffected (least-privilege isolation!).
    multi.revoke_swarm_cert(&sw_a, "jcert-a").expect("revoke a");
    assert!(
        multi
            .authorize_swarm(
                &sw_a,
                Some(&proj_a),
                &join_a,
                &peer.peer_id(),
                5_000,
                &verifier
            )
            .is_err()
    );
    assert!(
        multi
            .authorize_mesh_control(&node_cert, &peer.peer_id(), 5_000, &verifier)
            .is_ok()
    );
    assert!(
        multi
            .authorize_swarm(
                &sw_b,
                Some(&proj_b),
                &join_b,
                &peer.peer_id(),
                5_000,
                &verifier
            )
            .is_ok()
    );
}
