//! Adversarial Suite 3: Blinded encrypted mailbox (asleep peer offline push/pull,
//! WebSocket live wake notifications, HTTP long-poll wakeup, TTL expiry, ring-buffer
//! quota/byte caps, pure-Rust durable restart persistence, multi-coordinator failover,
//! relay config hook, Private mode auth, and Open/Kind-Soul PoW + rate-limiting) (ADR 0027).

use std::sync::Arc;
use std::time::Duration;

use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle,
    DirectoryEpochTracker, HeadChainVerifier, HostingMode, MailboxLimits, MailboxPayloadKind,
    ManualClock, MultiCoordClient, OpenModeConfig, PrivateModeConfig, RelayConfig,
    derive_blinded_mailbox_id, open_mailbox_envelope, seal_mailbox_envelope,
};
use epsilon_crypto::{Ed25519KeyPair, SwarmKey, decode_base64, issue_root_node_cert};
use epsilon_proto::{NodeCertClaims, NodeTrustTier};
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
async fn asleep_peer_offline_push_pull_ws_live_wakeup_and_http_long_poll() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let server = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let client = CoordClient::new(server.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut rng = ChaCha20Rng::seed_from_u64(5005);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x81; 32]);
    let key = SwarmKey::from_bytes([0x3A; 32]);
    let mbox_id = derive_blinded_mailbox_id(key.as_bytes(), "swarm-offline-wake");
    let now = 1_700_000_000_000;

    // 1. Offline push while mobile peer is asleep.
    let env1 = seal_mailbox_envelope(
        &mbox_id,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::ScopeSyncDelta,
        b"offline-msg-1",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal 1");
    let push1 = client.push_mailbox(&mbox_id, &env1).await.expect("push 1");
    assert_eq!(push1.server_seq, 1);

    // 2. Mobile peer wakes up and connects over WebSocket (`GET /v1/mailbox/{id}/ws?after_seq=0`):
    //    receives backlog msg 1 AND receives msg 2 live immediately upon push!
    let mut ws = client
        .subscribe_mailbox_ws(&mbox_id, 0)
        .await
        .expect("ws connect");
    let first = tokio::time::timeout(
        Duration::from_secs(2),
        CoordClient::next_ws_envelope(&mut ws),
    )
    .await
    .expect("ws timeout 1")
    .expect("ws decode 1")
    .expect("ws item 1");
    assert_eq!(first.server_seq, 1);
    let dec1 = open_mailbox_envelope(&first.envelope, key.as_bytes(), &mbox_id, None, now)
        .expect("open 1");
    assert_eq!(decode_base64(&dec1.body_b64).unwrap(), b"offline-msg-1");

    // Push msg 2 while WS is connected -> arrives live!
    let env2 = seal_mailbox_envelope(
        &mbox_id,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        2,
        Some(env1.signed_head.head_hash_hex.clone()),
        MailboxPayloadKind::SyncWakeup,
        b"live-ws-wakeup-2",
        now + 10,
        now + 60_000,
        &mut rng,
    )
    .expect("seal 2");
    client.push_mailbox(&mbox_id, &env2).await.expect("push 2");

    let second = tokio::time::timeout(
        Duration::from_secs(2),
        CoordClient::next_ws_envelope(&mut ws),
    )
    .await
    .expect("ws timeout 2")
    .expect("ws decode 2")
    .expect("ws item 2");
    assert_eq!(second.server_seq, 2);
    let dec2 = open_mailbox_envelope(&second.envelope, key.as_bytes(), &mbox_id, None, now + 10)
        .expect("open 2");
    assert_eq!(decode_base64(&dec2.body_b64).unwrap(), b"live-ws-wakeup-2");

    // 3. HTTP long-poll (`wait_ms=5000`) wakes up immediately when msg 3 arrives!
    let poll_client = client.clone();
    let poll_mbox = mbox_id.clone();
    let poller = tokio::spawn(async move { poll_client.poll_mailbox(&poll_mbox, 2, 5_000).await });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let env3 = seal_mailbox_envelope(
        &mbox_id,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        3,
        Some(env2.signed_head.head_hash_hex.clone()),
        MailboxPayloadKind::SwarmCard,
        b"long-poll-wakeup-3",
        now + 20,
        now + 60_000,
        &mut rng,
    )
    .expect("seal 3");
    client.push_mailbox(&mbox_id, &env3).await.expect("push 3");

    let polled = tokio::time::timeout(Duration::from_secs(2), poller)
        .await
        .expect("long-poll timeout")
        .expect("join")
        .expect("poll result");
    assert_eq!(polled.envelopes.len(), 1);
    assert_eq!(polled.envelopes[0].server_seq, 3);

    // Verify full causal head chain 1 -> 2 -> 3.
    let mut verifier = HeadChainVerifier::new();
    verifier
        .verify_and_record(&env1.signed_head, Some(&alice.public_key_hex()))
        .unwrap();
    verifier
        .verify_and_record(&env2.signed_head, Some(&alice.public_key_hex()))
        .unwrap();
    verifier
        .verify_and_record(&env3.signed_head, Some(&alice.public_key_hex()))
        .unwrap();
    assert_eq!(
        verifier.latest_head(&mbox_id, &alice.peer_id()),
        Some((3, env3.signed_head.head_hash_hex.as_str()))
    );

    server.shutdown().await;
}

#[tokio::test]
async fn ring_buffer_caps_ttl_expiry_and_durable_file_persistence_across_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let storage_path = tmp.path().join("coord-mailboxes.json");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut rng = ChaCha20Rng::seed_from_u64(6006);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x82; 32]);
    let key = SwarmKey::from_bytes([0x4B; 32]);
    let mbox_id = derive_blinded_mailbox_id(key.as_bytes(), "ring-cap");
    let now = 1_700_000_000_000;

    let make_cfg = || CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        mailbox_limits: MailboxLimits {
            max_envelopes_per_mailbox: 2,
            max_bytes_per_mailbox: 64 * 1024,
            max_mailboxes: 16,
            max_total_bytes: 128 * 1024,
            max_envelope_bytes: 8 * 1024,
            max_ttl_ms: 120_000,
            default_ttl_ms: 60_000,
            ..MailboxLimits::default()
        },
        storage_path: Some(storage_path.clone()),
        ..CoordServerConfig::default()
    };

    // Start instance 1, push 3 envelopes into a ring buffer capped at 2.
    let srv1 = CoordServerHandle::bind(make_cfg(), Arc::clone(&clock) as _)
        .await
        .expect("srv1");
    let c1 = CoordClient::new(srv1.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut prev = None;
    for seq in 1..=3u64 {
        let ttl = if seq == 2 { 5_000 } else { 60_000 };
        let env = seal_mailbox_envelope(
            &mbox_id,
            alice.peer_id(),
            &alice,
            key.as_bytes(),
            seq,
            prev.clone(),
            MailboxPayloadKind::ScopeSyncDelta,
            format!("msg-{seq}").as_bytes(),
            now,
            now + ttl,
            &mut rng,
        )
        .expect("seal");
        prev = Some(env.signed_head.head_hash_hex.clone());
        c1.push_mailbox(&mbox_id, &env).await.expect("push");
    }

    // Envelope 1 was evicted by ring-buffer cap (max 2); only 2 and 3 remain.
    let polled = c1.poll_mailbox(&mbox_id, 0, 0).await.expect("poll");
    let seqs: Vec<u64> = polled
        .envelopes
        .iter()
        .map(|e| e.envelope.signed_head.causal_seq)
        .collect();
    assert_eq!(seqs, vec![2, 3]);

    // Exceeding max_envelope_bytes fails closed with PayloadTooLarge.
    let huge = seal_mailbox_envelope(
        &mbox_id,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        4,
        prev,
        MailboxPayloadKind::Custom("huge".to_owned()),
        &vec![b'X'; 12 * 1024],
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal huge");
    assert!(matches!(
        c1.push_mailbox(&mbox_id, &huge).await,
        Err(CoordError::PayloadTooLarge)
    ));

    srv1.shutdown().await;

    // Advance clock past envelope 2's 5s TTL, restart server from durable file snapshot:
    // envelope 2 is pruned on load, envelope 3 survives restart intact!
    clock.advance_ms(6_000);
    let srv2 = CoordServerHandle::bind(make_cfg(), Arc::clone(&clock) as _)
        .await
        .expect("srv2");
    let c2 = CoordClient::new(srv2.base_url(), CoordAuth::None, Arc::clone(&clock) as _);
    let after_restart = c2.poll_mailbox(&mbox_id, 0, 0).await.expect("poll restart");
    assert_eq!(after_restart.envelopes.len(), 1);
    assert_eq!(
        after_restart.envelopes[0].envelope.signed_head.causal_seq,
        3
    );
    let dec = open_mailbox_envelope(
        &after_restart.envelopes[0].envelope,
        key.as_bytes(),
        &mbox_id,
        None,
        now + 6_000,
    )
    .expect("decrypt survived");
    assert_eq!(decode_base64(&dec.body_b64).unwrap(), b"msg-3");
    srv2.shutdown().await;
}

#[tokio::test]
async fn multi_coordinator_failover_and_relay_info_hook() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut cfg_a = open_no_pow_config();
    cfg_a.relay = RelayConfig {
        iroh_relay_url: Some("https://relay-a.example.test".to_owned()),
        stun_urls: vec!["stun:stun.example.test:3478".to_owned()],
    };
    let cfg_b = open_no_pow_config();

    let coord_a = CoordServerHandle::bind(cfg_a, Arc::clone(&clock) as _)
        .await
        .expect("coordA");
    let coord_b = CoordServerHandle::bind(cfg_b, Arc::clone(&clock) as _)
        .await
        .expect("coordB");

    let client_a = CoordClient::new(coord_a.base_url(), CoordAuth::None, Arc::clone(&clock) as _);
    let client_b = CoordClient::new(coord_b.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    // Relay config hook advertised at /v1/info and wired into announcement publishing.
    let info_a = client_a.info().await.expect("info A");
    assert_eq!(
        info_a.relay.iroh_relay_url.as_deref(),
        Some("https://relay-a.example.test")
    );
    assert_eq!(info_a.relay.stun_urls, vec!["stun:stun.example.test:3478"]);

    let alice = Ed25519KeyPair::from_secret_bytes(&[0x83; 32]);
    let now = 1_700_000_000_000;
    let ann = client_a
        .publish_announcement_with_relay_hint(
            alice.peer_id(),
            &alice,
            "salt-1",
            vec!["198.51.100.2:4433".to_owned()],
            1,
            now + 60_000,
        )
        .await
        .expect("publish with relay hint");
    assert_eq!(
        ann.iroh_relay_url.as_deref(),
        Some("https://relay-a.example.test")
    );

    let multi = MultiCoordClient::new(vec![client_a, client_b]).expect("multi");
    assert_eq!(multi.publish_announcement("salt-1", &ann).await.unwrap(), 2);

    let mut rng = ChaCha20Rng::seed_from_u64(7007);
    let key = SwarmKey::from_bytes([0x6C; 32]);
    let mbox = derive_blinded_mailbox_id(key.as_bytes(), "failover-test");
    let env = seal_mailbox_envelope(
        &mbox,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"survive-coordA-crash",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal");
    assert_eq!(multi.push_mailbox(&mbox, &env).await.unwrap().len(), 2);

    // Shut down coordA completely -> MultiCoordClient fails over cleanly to coordB!
    coord_a.shutdown().await;

    let mut tracker = DirectoryEpochTracker::new();
    let discovered = multi
        .discover_announcement(
            &alice.peer_id(),
            Some(&alice.public_key_hex()),
            "salt-1",
            &mut tracker,
        )
        .await
        .expect("failover discover");
    assert_eq!(discovered.epoch, 1);

    let mut verifier = HeadChainVerifier::new();
    let envs = multi
        .poll_mailbox_verified(&mbox, 0, Some(&alice.public_key_hex()), &mut verifier)
        .await
        .expect("failover mailbox");
    assert_eq!(envs.len(), 1);
    let dec = open_mailbox_envelope(&envs[0], key.as_bytes(), &mbox, None, now).expect("open");
    assert_eq!(
        decode_base64(&dec.body_b64).unwrap(),
        b"survive-coordA-crash"
    );

    coord_b.shutdown().await;
}

#[tokio::test]
async fn private_mode_auth_and_open_kind_soul_pow_and_rate_limits_enforced() {
    let now = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(now));
    let root_ca = Ed25519KeyPair::from_secret_bytes(&[0x91; 32]);
    let allowed_node = Ed25519KeyPair::from_secret_bytes(&[0x92; 32]);
    let certified_node = Ed25519KeyPair::from_secret_bytes(&[0x93; 32]);
    let outsider = Ed25519KeyPair::from_secret_bytes(&[0x94; 32]);

    let cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-valid-1".to_owned(),
            peer_id: certified_node.peer_id(),
            label: "cert-node".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: now - 1_000,
            expires_at_ms: now + 60_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &root_ca,
    )
    .expect("cert");

    // 1. Private mode (token + allowlist + root CA).
    let mut priv_cfg = PrivateModeConfig::with_token("top-secret-operator-token");
    priv_cfg.allow_node_id(allowed_node.peer_id(), allowed_node.public_key_hex());
    priv_cfg.allow_ca_pubkey(root_ca.public_key_hex());
    let priv_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(priv_cfg),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("priv srv");

    let mbox = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    // Unauthenticated rejected.
    let unauth = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::None,
        Arc::clone(&clock) as _,
    );
    assert!(matches!(
        unauth.poll_mailbox(mbox, 0, 0).await,
        Err(CoordError::Unauthorized(_))
    ));
    // Wrong token rejected.
    let bad_tok = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::BearerToken("wrong".to_owned()),
        Arc::clone(&clock) as _,
    );
    assert!(matches!(
        bad_tok.poll_mailbox(mbox, 0, 0).await,
        Err(CoordError::Unauthorized(_))
    ));
    // Outsider node key rejected.
    let bad_node = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::NodeKey {
            node_id: outsider.peer_id(),
            keypair: outsider,
        },
        Arc::clone(&clock) as _,
    );
    assert!(matches!(
        bad_node.poll_mailbox(mbox, 0, 0).await,
        Err(CoordError::Unauthorized(_))
    ));
    // Valid token, valid allowlisted NodeKey, and valid Root CA NodeCert all SUCCEED!
    let ok_tok = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::BearerToken("top-secret-operator-token".to_owned()),
        Arc::clone(&clock) as _,
    );
    assert!(ok_tok.poll_mailbox(mbox, 0, 0).await.is_ok());

    let ok_node = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::NodeKey {
            node_id: allowed_node.peer_id(),
            keypair: allowed_node,
        },
        Arc::clone(&clock) as _,
    );
    assert!(ok_node.poll_mailbox(mbox, 0, 0).await.is_ok());

    let ok_cert = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::NodeCert {
            cert,
            keypair: certified_node,
        },
        Arc::clone(&clock) as _,
    );
    assert!(ok_cert.poll_mailbox(mbox, 0, 0).await.is_ok());
    priv_srv.shutdown().await;

    // 2. Open ("Kind-Soul") mode: PoW + token-bucket rate-limit enforcement.
    let open_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 10,
                pow_ttl_ms: 60_000,
                rate_limit_capacity: 2,
                rate_limit_refill_per_sec: 0.0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("open srv");

    // Missing PoW rejected with InvalidPow (403).
    let no_pow = CoordClient::new(
        open_srv.base_url(),
        CoordAuth::None,
        Arc::clone(&clock) as _,
    );
    assert!(matches!(
        no_pow.poll_mailbox(mbox, 0, 0).await,
        Err(CoordError::InvalidPow(_))
    ));

    // Valid solved PoW succeeds until rate-limit burst (capacity = 2, 1 already consumed above) hits 429!
    let with_pow = CoordClient::new(
        open_srv.base_url(),
        CoordAuth::Pow {
            difficulty_bits: 10,
        },
        Arc::clone(&clock) as _,
    );
    assert!(with_pow.poll_mailbox(mbox, 0, 0).await.is_ok());
    assert!(matches!(
        with_pow.poll_mailbox(mbox, 0, 0).await,
        Err(CoordError::RateLimited)
    ));

    open_srv.shutdown().await;
}
