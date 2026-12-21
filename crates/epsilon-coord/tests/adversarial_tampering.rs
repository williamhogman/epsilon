//! Adversarial Suite 1: Compromised-coordinator tampering, rollback, forgery,
//! equivocation across `[coordA, coordB]`, membership forgery, and expired cert replay
//! (ADR 0027).

use std::sync::Arc;

use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle,
    DirectoryEpochTracker, HeadChainVerifier, HostingMode, MailboxPayloadKind, ManualClock,
    MultiCoordClient, NodeAnnouncement, OpenModeConfig, PrivateModeConfig, SwarmCapabilityScope,
    SwarmMembershipLog, SwarmRole, X25519KeyPair, open_mailbox_envelope, seal_mailbox_envelope,
};
use epsilon_crypto::{Ed25519KeyPair, SwarmKey, issue_root_node_cert};
use epsilon_proto::{NodeCertClaims, NodeTrustTier, SwarmId};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

fn open_no_pow_config() -> CoordServerConfig {
    CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    }
}

#[tokio::test]
async fn compromised_directory_tampering_rollback_identity_and_expiry_fail_closed() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
    let mallory = Ed25519KeyPair::from_secret_bytes(&[0x99; 32]);
    let alice_id = alice.peer_id();
    let now = 1_700_000_000_000;

    let ann_v2 = NodeAnnouncement::sign(
        alice_id.clone(),
        &alice,
        Some("https://relay.good.test".to_owned()),
        vec!["198.51.100.10:4433".to_owned()],
        2,
        now + 60_000,
    )
    .expect("sign v2");

    // 1. Tampering relay URL invalidates Ed25519 signature fail-closed.
    let mut tampered_relay = ann_v2.clone();
    tampered_relay.iroh_relay_url = Some("https://relay.evil.test".to_owned());
    assert!(matches!(
        tampered_relay.verify(&alice_id, Some(&alice.public_key_hex()), now),
        Err(CoordError::InvalidSignature(_))
    ));

    // 2. Tampering direct_addrs invalidates Ed25519 signature fail-closed.
    let mut tampered_addr = ann_v2.clone();
    tampered_addr
        .direct_addrs
        .push("203.0.113.66:9999".to_owned());
    assert!(matches!(
        tampered_addr.verify(&alice_id, Some(&alice.public_key_hex()), now),
        Err(CoordError::InvalidSignature(_))
    ));

    // 3. Forging node_id with Mallory's key fails closed on identity binding.
    let forged = NodeAnnouncement::sign(alice_id.clone(), &mallory, None, vec![], 3, now + 60_000)
        .expect("mallory signs");
    assert!(matches!(
        forged.verify(&alice_id, None, now),
        Err(CoordError::IdentityMismatch { .. })
    ));
    assert!(matches!(
        forged.verify(&alice_id, Some(&alice.public_key_hex()), now),
        Err(CoordError::IdentityMismatch { .. })
    ));

    // 4. Epoch rollback (v2 -> v1, or replaying v2 on strict tracker) fails closed.
    let mut tracker = DirectoryEpochTracker::new();
    tracker
        .verify_and_record(&ann_v2, &alice_id, Some(&alice.public_key_hex()), now)
        .expect("v2 accepted");

    let ann_v1 = NodeAnnouncement::sign(alice_id.clone(), &alice, None, vec![], 1, now + 60_000)
        .expect("sign v1");
    assert!(matches!(
        tracker.verify_and_record(&ann_v1, &alice_id, Some(&alice.public_key_hex()), now),
        Err(CoordError::EpochRollback {
            last_seen: 2,
            received: 1,
            ..
        })
    ));
    assert!(matches!(
        tracker.verify_and_record(&ann_v2, &alice_id, Some(&alice.public_key_hex()), now),
        Err(CoordError::EpochRollback {
            last_seen: 2,
            received: 2,
            ..
        })
    ));

    // 5. Replaying an expired announcement fails closed.
    clock.advance_ms(60_001);
    assert!(matches!(
        ann_v2.verify(&alice_id, Some(&alice.public_key_hex()), now + 60_001),
        Err(CoordError::Expired { .. })
    ));
}

#[tokio::test]
async fn tampered_mailbox_ciphertext_aad_and_forged_signatures_fail_closed() {
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x21; 32]);
    let mallory = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
    let key = SwarmKey::from_bytes([0xAB; 32]);
    let mbox_id = "0123456789abcdef0123456789abcdef";
    let now = 1_700_000_000_000;

    let env = seal_mailbox_envelope(
        mbox_id,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::ScopeSyncDelta,
        b"sync-op-1",
        now,
        now + 30_000,
        &mut rng,
    )
    .expect("seal");

    // 1. Tampering ciphertext fails closed (AEAD tag verification).
    let mut bad_ct = env.clone();
    bad_ct.ciphertext_b64 = epsilon_crypto::encode_base64(&[0xFF; 48]);
    assert!(open_mailbox_envelope(&bad_ct, key.as_bytes(), mbox_id, None, now).is_err());

    // 2. Tampering AAD (extending expires_at_ms) fails closed.
    let mut bad_exp = env.clone();
    bad_exp.expires_at_ms += 999_999;
    assert!(open_mailbox_envelope(&bad_exp, key.as_bytes(), mbox_id, None, now).is_err());

    // 3. Transplanting envelope to another mailbox_id fails closed.
    assert!(matches!(
        open_mailbox_envelope(
            &env,
            key.as_bytes(),
            "fedcba9876543210fedcba9876543210",
            None,
            now
        ),
        Err(CoordError::IdentityMismatch { .. })
    ));

    // 4. Forging outer signed_head signature fails closed.
    let mut bad_sig = env.clone();
    bad_sig.signed_head.sig_ed25519 = "00".repeat(64);
    assert!(matches!(
        open_mailbox_envelope(&bad_sig, key.as_bytes(), mbox_id, None, now),
        Err(CoordError::InvalidSignature(_))
    ));

    // 5. Wrong expected sender pubkey fails closed.
    assert!(matches!(
        open_mailbox_envelope(
            &env,
            key.as_bytes(),
            mbox_id,
            Some(&mallory.public_key_hex()),
            now,
        ),
        Err(CoordError::IdentityMismatch { .. })
    ));

    // 6. Wrong symmetric key fails closed.
    let wrong_key = SwarmKey::from_bytes([0xCD; 32]);
    assert!(open_mailbox_envelope(&env, wrong_key.as_bytes(), mbox_id, None, now).is_err());
}

#[tokio::test]
async fn equivocating_coordinators_detected_fail_closed_across_coord_a_and_coord_b() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let coord_a = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("coordA");
    let coord_b = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("coordB");

    let client_a = CoordClient::new(coord_a.base_url(), CoordAuth::None, Arc::clone(&clock) as _);
    let client_b = CoordClient::new(coord_b.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut rng = ChaCha20Rng::seed_from_u64(77);
    let sender = Ed25519KeyPair::from_secret_bytes(&[0x33; 32]);
    let key = SwarmKey::from_bytes([0x55; 32]);
    let mbox = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let now = 1_700_000_000_000;

    // Two conflicting envelopes at the SAME (sender_node_id, causal_seq = 1) with different bodies
    // pushed separately to coordA and coordB (split-view / equivocation attack).
    let env_view_a = seal_mailbox_envelope(
        mbox,
        sender.peer_id(),
        &sender,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SwarmPrompt,
        b"view-A-honest",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal A");
    let env_view_b = seal_mailbox_envelope(
        mbox,
        sender.peer_id(),
        &sender,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SwarmPrompt,
        b"view-B-equivocation",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal B");

    client_a
        .push_mailbox(mbox, &env_view_a)
        .await
        .expect("push A");
    client_b
        .push_mailbox(mbox, &env_view_b)
        .await
        .expect("push B");

    let multi = MultiCoordClient::new(vec![client_a, client_b]).expect("multi");
    let mut verifier = HeadChainVerifier::new();
    let res = multi
        .poll_mailbox_verified(mbox, 0, Some(&sender.public_key_hex()), &mut verifier)
        .await;
    assert!(
        matches!(
            res,
            Err(CoordError::EquivocationDetected { causal_seq: 1, .. })
        ),
        "expected EquivocationDetected, got: {res:?}"
    );

    coord_a.shutdown().await;
    coord_b.shutdown().await;
}

#[tokio::test]
async fn forged_membership_log_entries_and_expired_private_cert_replay_fail_closed() {
    let mut rng = ChaCha20Rng::seed_from_u64(101);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x41; 32]);
    let alice_x = X25519KeyPair::generate(&mut rng);
    let bob = Ed25519KeyPair::from_secret_bytes(&[0x42; 32]);
    let bob_x = X25519KeyPair::generate(&mut rng);
    let mallory = Ed25519KeyPair::from_secret_bytes(&[0x43; 32]);
    let mallory_x = X25519KeyPair::generate(&mut rng);

    let key1 = SwarmKey::from_bytes([0x12; 32]);
    let now = 1_700_000_000_000;
    let mut log = SwarmMembershipLog::create(
        SwarmId::from("shared-swarm"),
        alice.peer_id(),
        &alice,
        alice_x.public_key_hex(),
        alice.public_key_hex(),
        &key1,
        now,
        &mut rng,
    )
    .expect("create log");

    log.add_member(
        &alice,
        bob.peer_id(),
        bob.public_key_hex(),
        bob_x.public_key_hex(),
        bob.public_key_hex(),
        SwarmRole::Collaborator,
        SwarmCapabilityScope::collaborator_default(),
        &key1,
        now + 1,
        &mut rng,
    )
    .expect("add bob");

    // 1. Non-owner Bob cannot forge an AddMember entry for Mallory.
    let mut forged_log = log.clone();
    let err = forged_log.add_member(
        &bob,
        mallory.peer_id(),
        mallory.public_key_hex(),
        mallory_x.public_key_hex(),
        mallory.public_key_hex(),
        SwarmRole::Owner,
        SwarmCapabilityScope::collaborator_default(),
        &key1,
        now + 2,
        &mut rng,
    );
    assert!(matches!(err, Err(CoordError::MembershipError(_))));

    // 2. Tampering an existing entry's signature fails closed.
    let mut bad_sig_log = log.clone();
    bad_sig_log.entries[1].sig_ed25519 = "ff".repeat(64);
    assert!(matches!(
        bad_sig_log.verify_and_project(),
        Err(CoordError::InvalidSignature(_))
    ));

    // 3. Replaying an expired Personal Mesh SignedNodeCert against Private mode fails closed (401).
    let root_ca = Ed25519KeyPair::from_secret_bytes(&[0x51; 32]);
    let node_kp = Ed25519KeyPair::from_secret_bytes(&[0x52; 32]);
    let expired_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-expired-1".to_owned(),
            peer_id: node_kp.peer_id(),
            label: "node-a".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: now - 10_000,
            expires_at_ms: now - 1_000, // already expired
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &root_ca,
    )
    .expect("issue expired cert");

    let clock = Arc::new(ManualClock::new(now));
    let mut private_cfg = PrivateModeConfig::default();
    private_cfg.allow_ca_pubkey(root_ca.public_key_hex());
    let server = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(private_cfg),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("private server");

    let client = CoordClient::new(
        server.base_url(),
        CoordAuth::NodeCert {
            cert: expired_cert,
            keypair: node_kp,
        },
        Arc::clone(&clock) as _,
    );
    let probe = client
        .poll_mailbox("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0, 0)
        .await;
    assert!(
        matches!(probe, Err(CoordError::Unauthorized(_))),
        "expired cert must be rejected fail-closed, got: {probe:?}"
    );
    server.shutdown().await;
}
