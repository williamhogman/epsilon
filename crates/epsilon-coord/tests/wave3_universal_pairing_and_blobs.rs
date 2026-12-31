//! Wave 3 integration & adversarial security tests for `epsilon-coord` (ADR 0029):
//! - `FleetRosterBundleV1` AEAD seal/open inside SPAKE2 session key + tampered AAD (`slot_id`,
//!   `sas_code`, `joiner_pubkey_hex`) rejection
//! - `SasConfirmationCardPayloadV1` + `SasConfirmationDecisionV1` verification enforcing Tier C:
//!   ONLY a local CA-holding daemon verifies an unscoped `OwnerDevice`'s signed decision and
//!   mints `SignedNodeCert` (coordinators, `DevServer`, `EphemeralVm`, project-scoped devices,
//!   and tampered signatures/SAS fail closed!)
//! - `StagedBlobCapV1` validation & `ensure_blob_allowed_for_tier_a` `SEC-11` `Sealed` +
//!   `UserAgent` exclusion (including case, delimiter, and `..` traversal normalization)

use std::collections::BTreeSet;

use epsilon_coord::relay_ux::{
    FLEET_ROSTER_BUNDLE_VERSION, FleetPeerEntryV1, FleetRosterBundleV1,
    SasConfirmationCardPayloadV1, SasConfirmationDecisionKind, SasMintOutcome,
    ensure_blob_allowed_for_tier_a, open_fleet_roster_bundle, seal_fleet_roster_bundle,
    sign_sas_confirmation_decision, verify_sas_confirmation_decision_and_mint_cert,
};
use epsilon_crypto::authz::{MeshNodeAuthorizer, issue_root_node_cert};
use epsilon_crypto::keys::{Ed25519KeyPair, Ed25519Verifier};
use epsilon_crypto::spake2::{Spake2Host, Spake2Joiner, derive_pair_sas};
use epsilon_proto::{NodeCertClaims, NodeTrustTier, ProjectSlug};

#[test]
fn fleet_roster_bundle_seals_in_spake2_session_and_rejects_tampered_aad() {
    let now_ms = 1_760_000_000_000u64;
    let ca = Ed25519KeyPair::from_secret_bytes(&[0x10; 32]);
    let joiner = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
    let daemon = Ed25519KeyPair::from_secret_bytes(&[0x12; 32]);

    let slot_id = "0123456789abcdef0123456789abcdef";
    let (host_spake, p_a) = Spake2Host::start_with_entropy(slot_id, "482-917", [0x21; 64]).unwrap();
    let (joiner_spake, p_b) =
        Spake2Joiner::start_with_entropy(slot_id, "482-917", [0x22; 64]).unwrap();
    let host_keys = host_spake.derive_keys(&p_b).unwrap();
    let joiner_keys = joiner_spake.finish(&p_a).unwrap();
    let sas = derive_pair_sas(&host_keys.transcript_hash);

    let issued_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-joiner-1".to_owned(),
            peer_id: joiner.peer_id(),
            label: "iphone-owner".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &ca,
    )
    .unwrap();

    let bundle = FleetRosterBundleV1 {
        v: FLEET_ROSTER_BUNDLE_VERSION,
        mesh_ca_pubkey_hex: ca.public_key_hex(),
        issued_node_cert: issued_cert,
        mesh_directory_key_hex: "aa".repeat(32),
        mesh_push_secret_hex: "bb".repeat(32),
        peers: vec![FleetPeerEntryV1 {
            peer_id: daemon.peer_id(),
            label: Some("workstation".to_owned()),
            trust_tier: NodeTrustTier::DevServer,
            daemon_static_x25519_pub: Some("cc".repeat(32)),
            relay_slot_id: Some("dd".repeat(16)),
            direct_addrs: vec!["127.0.0.1:4433".to_owned()],
        }],
        coords: vec!["https://coord.example.com".to_owned()],
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + 600_000,
    };

    let sealed = seal_fleet_roster_bundle(
        &bundle,
        slot_id,
        &sas,
        &joiner.public_key_hex(),
        &host_keys,
        [0x55; 12],
        now_ms,
    )
    .expect("seal fleet roster bundle");

    let opened = open_fleet_roster_bundle(
        &sealed,
        slot_id,
        &sas,
        &joiner.public_key_hex(),
        &joiner_keys,
        now_ms + 500,
    )
    .expect("open fleet roster bundle");
    assert_eq!(opened, bundle);

    // Tampered SAS, slot_id, joiner_pubkey_hex, or wrong SPAKE2 session key MUST fail closed!
    assert!(
        open_fleet_roster_bundle(
            &sealed,
            slot_id,
            "000-000",
            &joiner.public_key_hex(),
            &joiner_keys,
            now_ms + 500,
        )
        .is_err()
    );
    assert!(
        open_fleet_roster_bundle(
            &sealed,
            "fedcba9876543210fedcba9876543210",
            &sas,
            &joiner.public_key_hex(),
            &joiner_keys,
            now_ms + 500,
        )
        .is_err()
    );
    assert!(
        open_fleet_roster_bundle(
            &sealed,
            slot_id,
            &sas,
            &daemon.public_key_hex(),
            &joiner_keys,
            now_ms + 500,
        )
        .is_err()
    );
}

#[test]
fn sas_confirmation_decision_enforces_tier_c_unscoped_owner_device_and_local_ca_mint() {
    let now_ms = 1_760_000_000_000u64;
    let root_ca = Ed25519KeyPair::from_secret_bytes(&[0x30; 32]);
    let rogue_ca = Ed25519KeyPair::from_secret_bytes(&[0x31; 32]);
    let owner_kp = Ed25519KeyPair::from_secret_bytes(&[0x32; 32]);
    let dev_kp = Ed25519KeyPair::from_secret_bytes(&[0x33; 32]);
    let scoped_owner_kp = Ed25519KeyPair::from_secret_bytes(&[0x34; 32]);
    let joiner_kp = Ed25519KeyPair::from_secret_bytes(&[0x35; 32]);

    let owner_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "owner-1".to_owned(),
            peer_id: owner_kp.peer_id(),
            label: "iphone-owner".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &root_ca,
    )
    .unwrap();

    let dev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "dev-1".to_owned(),
            peer_id: dev_kp.peer_id(),
            label: "build-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![],
            issued_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &root_ca,
    )
    .unwrap();

    let scoped_owner_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "owner-scoped".to_owned(),
            peer_id: scoped_owner_kp.peer_id(),
            label: "scoped-tablet".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::parse("alpha").unwrap()],
            issued_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &root_ca,
    )
    .unwrap();

    let rogue_owner_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "rogue-owner".to_owned(),
            peer_id: owner_kp.peer_id(),
            label: "rogue".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: now_ms - 1_000,
            expires_at_ms: now_ms + 86_400_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &rogue_ca,
    )
    .unwrap();

    let card = SasConfirmationCardPayloadV1 {
        pair_session_id: "pair-sess-01".to_owned(),
        joiner_label: Some("new-ipad".to_owned()),
        joiner_pubkey_hex: joiner_kp.public_key_hex(),
        sas_code: "482-917".to_owned(),
        requested_trust_tier: NodeTrustTier::OwnerDevice,
        requested_allowed_projects: vec![],
        expires_at_ms: now_ms + 120_000,
    };

    let authz = MeshNodeAuthorizer::new(root_ca.public_key_hex());

    // 1. Valid unscoped OwnerDevice approval -> local CA-holding daemon mints valid cert!
    let approve = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Approve,
        &owner_kp,
        owner_cert.clone(),
        now_ms,
        now_ms + 60_000,
    )
    .unwrap();
    let outcome = verify_sas_confirmation_decision_and_mint_cert(
        &card,
        &approve,
        &authz,
        &root_ca,
        "joiner-cert-1".to_owned(),
        86_400_000,
        now_ms + 1_000,
    )
    .expect("valid OwnerDevice approval must mint cert");
    let SasMintOutcome::Approved { issued_cert } = outcome else {
        panic!("expected Approved outcome");
    };
    authz
        .authorize(
            &issued_cert,
            &joiner_kp.peer_id(),
            now_ms + 2_000,
            &Ed25519Verifier,
        )
        .expect("minted cert validates against Root CA");

    // 2. Valid unscoped OwnerDevice Deny -> Denied (no cert minted).
    let deny = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Deny,
        &owner_kp,
        owner_cert.clone(),
        now_ms,
        now_ms + 60_000,
    )
    .unwrap();
    assert_eq!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &deny,
            &authz,
            &root_ca,
            "joiner-cert-deny".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .unwrap(),
        SasMintOutcome::Denied
    );

    // 3. Adversarial rejections: DevServer, project-scoped OwnerDevice, rogue CA cert, wrong SAS, tampered sig!
    let dev_decision = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Approve,
        &dev_kp,
        dev_cert,
        now_ms,
        now_ms + 60_000,
    )
    .unwrap();
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &dev_decision,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err()
    );

    let scoped_decision = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Approve,
        &scoped_owner_kp,
        scoped_owner_cert,
        now_ms,
        now_ms + 60_000,
    )
    .unwrap();
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &scoped_decision,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err()
    );

    let rogue_decision = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Approve,
        &owner_kp,
        rogue_owner_cert,
        now_ms,
        now_ms + 60_000,
    )
    .unwrap();
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &rogue_decision,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err()
    );

    let mut tampered_sas = approve.clone();
    tampered_sas.sas_code = "000000".to_owned();
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &tampered_sas,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err()
    );

    let mut forged_sig = approve.clone();
    forged_sig.signature_hex = "00".repeat(64);
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &forged_sig,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err()
    );

    // 4. `SEC-07` Revoked OwnerDevice (by cert_id OR peer_id) MUST fail closed!
    let mut cert_revoked_authz = MeshNodeAuthorizer::new(root_ca.public_key_hex());
    cert_revoked_authz.revoke_cert("owner-1");
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &approve,
            &cert_revoked_authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err(),
        "revoked OwnerDevice cert_id MUST fail closed"
    );

    let mut peer_revoked_authz = MeshNodeAuthorizer::new(root_ca.public_key_hex());
    peer_revoked_authz.revoke_peer(owner_kp.peer_id());
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &approve,
            &peer_revoked_authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err(),
        "revoked OwnerDevice peer_id MUST fail closed"
    );

    // 5. Authorizer CA mismatch MUST fail closed.
    let wrong_ca_authz = MeshNodeAuthorizer::new(rogue_ca.public_key_hex());
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &approve,
            &wrong_ca_authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err(),
        "mismatched authorizer CA pubkey MUST fail closed"
    );

    // 6. `[D90]` Approval TTL > 5 min (MAX_MOBILE_APPROVAL_TTL_MS) and inverted timestamps MUST fail closed.
    let over_ttl = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Approve,
        &owner_kp,
        owner_cert.clone(),
        now_ms,
        now_ms + epsilon_proto::MAX_MOBILE_APPROVAL_TTL_MS + 1,
    )
    .unwrap();
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &over_ttl,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err(),
        "approval TTL > MAX_MOBILE_APPROVAL_TTL_MS MUST fail closed"
    );

    let inverted_ts = sign_sas_confirmation_decision(
        &card,
        SasConfirmationDecisionKind::Approve,
        &owner_kp,
        owner_cert,
        now_ms + 10_000,
        now_ms + 10_000,
    )
    .unwrap();
    assert!(
        verify_sas_confirmation_decision_and_mint_cert(
            &card,
            &inverted_ts,
            &authz,
            &root_ca,
            "c".to_owned(),
            86_400_000,
            now_ms + 1_000,
        )
        .is_err(),
        "decided_at_ms >= expires_at_ms MUST fail closed"
    );
}

#[test]
fn sec11_blob_exclusion_rejects_sealed_projects_case_traversal_and_user_agent() {
    let sealed = BTreeSet::from([ProjectSlug::parse("secret-proj").unwrap()]);
    let empty_sealed: BTreeSet<ProjectSlug> = BTreeSet::new();
    let open_slug = ProjectSlug::parse("public-proj").unwrap();
    let cosmos_slug = ProjectSlug::parse("cosmos").unwrap();
    let sealed_slug = ProjectSlug::parse("secret-proj").unwrap();

    // Open projects (including non-CoS project starting with "cos" like "cosmos") allowed.
    ensure_blob_allowed_for_tier_a(
        Some(&open_slug),
        Some("project:public-proj"),
        Some("/public-proj/agent"),
        false,
        &sealed,
    )
    .expect("open project allowed");
    ensure_blob_allowed_for_tier_a(
        Some(&cosmos_slug),
        Some("project-cosmos"),
        Some("/cosmos/build.log"),
        false,
        &sealed,
    )
    .expect("project named 'cosmos' must not false-positive as CoS");

    // Sealed project rejected across every surface (slug, daemon scope prefixes, path, `..` traversal).
    assert!(
        ensure_blob_allowed_for_tier_a(Some(&sealed_slug), None, None, false, &sealed).is_err()
    );
    for sealed_scope in [
        "SWARM:SECRET-PROJ/s1",
        "project:public-proj/../secret-proj",
        "project:SECRET-PROJ",
        "project-secret-proj",
        "/project-secret-proj",
        "swarm/secret-proj.sub",
        "swarm-secret-proj",
        "cos.secret-proj",
        "cos/secret-proj",
        "cos:secret-proj",
        "session:secret-proj",
        "scope:secret-proj",
        "scope:project-secret-proj",
    ] {
        assert!(
            ensure_blob_allowed_for_tier_a(
                Some(&open_slug),
                Some(sealed_scope),
                None,
                false,
                &sealed,
            )
            .is_err(),
            "sealed scope '{sealed_scope}' MUST fail closed"
        );
    }
    for sealed_path in [
        "/public-proj/../secret-proj/out.png",
        "/cos/secret-proj/brief.md",
        "/project/secret-proj/report.png",
        "/projects/secret-proj/report.png",
        ".\\project\\SECRET-PROJ\\report.png",
    ] {
        assert!(
            ensure_blob_allowed_for_tier_a(
                Some(&open_slug),
                None,
                Some(sealed_path),
                false,
                &sealed,
            )
            .is_err(),
            "sealed path '{sealed_path}' MUST fail closed"
        );
    }
    // UserAgent & CoS rejected across BOTH scope_id and tree_path even when `sealed_projects` is empty!
    assert!(
        ensure_blob_allowed_for_tier_a(Some(&open_slug), None, None, true, &empty_sealed).is_err()
    );
    for forbidden in [
        "user-agent",
        "/user-agent",
        "./user-agent/notes.md",
        "\\user-agent\\memory.md",
        "user-agent:memory",
        "user_agent",
        "/user_agent/scratch.txt",
        "user_agent:memory",
        "cos",
        "/cos/inbox.md",
        "cos.public-proj",
        "cos/public-proj",
        "/cos/public-proj/notes.md",
        "cos:public-proj",
    ] {
        assert!(
            ensure_blob_allowed_for_tier_a(None, Some(forbidden), None, false, &empty_sealed)
                .is_err(),
            "UserAgent/CoS scope '{forbidden}' MUST fail closed"
        );
        assert!(
            ensure_blob_allowed_for_tier_a(None, None, Some(forbidden), false, &empty_sealed)
                .is_err(),
            "UserAgent/CoS path '{forbidden}' MUST fail closed"
        );
    }
}
