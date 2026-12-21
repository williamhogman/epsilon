//! Focused regression tests for all 5 reviewer MUST fixes (Commit 5, ADR 0027):
//! - MUST-1: 64-hex PeerId <-> pubkey_hex identity binding & HeadChainVerifier keying
//! - MUST-2: Empty-mailbox HTTP long-poll wakeup & pre-enabled Notify race freedom
//! - MUST-3: Live pairing long-poll `expect=` parameter with concurrent host/joiner
//! - MUST-4: `max_mailboxes` quota enforcement on poll/subscribe_ws & zero-bucket non-waiting polls
//! - MUST-5: `MultiCoordClient::discover_announcement` failover on tampered/expired/corrupt HTTP 200

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle,
    CreatePairSlotRequest, DirectoryEpochTracker, HeadChainVerifier, HostingMode, MailboxLimits,
    MailboxPayloadKind, MailboxStore, ManualClock, MultiCoordClient, NodeAnnouncement,
    OpenModeConfig, PairIdentityProof, PairRole, Spake2Host, X25519KeyPair,
    derive_blinded_mailbox_id, open_mailbox_envelope, seal_mailbox_envelope,
};
use epsilon_crypto::{Ed25519KeyPair, SwarmKey, decode_base64, encode_base64};
use epsilon_proto::PeerId;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::net::TcpListener;

fn open_no_pow_config() -> CoordServerConfig {
    CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    }
}

#[test]
fn must1_64hex_peer_id_binding_in_mailbox_head_and_pair_identity_proof() {
    let mut rng = ChaCha20Rng::seed_from_u64(1111);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
    let bob = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
    let key = SwarmKey::from_bytes([0x33; 32]);
    let mbox = "11112222333344445555666677778888";
    let now = 1_700_000_000_000;

    // 1. Collaborator / hostile coordinator spoofing Alice's 64-hex PeerId while signing with Bob's key
    //    MUST fail closed even when `expected_sender_pubkey_hex == None`!
    let spoofed = seal_mailbox_envelope(
        mbox,
        alice.peer_id(), // 64-hex pubkey of Alice
        &bob,            // signed with Bob's key!
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SwarmPrompt,
        b"poisoned-head",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal succeeds on raw fields");

    assert!(matches!(
        spoofed.signed_head.verify(None),
        Err(CoordError::IdentityMismatch { .. })
    ));
    let mut verifier = HeadChainVerifier::new();
    assert!(matches!(
        verifier.verify_and_record(&spoofed.signed_head, None),
        Err(CoordError::IdentityMismatch { .. })
    ));

    // 2. Non-hex alias used by two distinct keys tracks independent chains without colliding.
    let alias = PeerId::parse("shared-alias").unwrap();
    let alice_alias = seal_mailbox_envelope(
        mbox,
        alias.clone(),
        &alice,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"from-alice",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("alice alias");
    let bob_alias = seal_mailbox_envelope(
        mbox,
        alias.clone(),
        &bob,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"from-bob",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("bob alias");
    verifier
        .verify_and_record(&alice_alias.signed_head, None)
        .expect("alice alias recorded");
    verifier
        .verify_and_record(&bob_alias.signed_head, None)
        .expect("bob alias recorded separately without poisoning alice");
    assert_eq!(
        verifier.latest_head_for_pubkey(mbox, &alias, &alice.public_key_hex()),
        Some((1, alice_alias.signed_head.head_hash_hex.as_str()))
    );
    assert_eq!(
        verifier.latest_head_for_pubkey(mbox, &alias, &bob.public_key_hex()),
        Some((1, bob_alias.signed_head.head_hash_hex.as_str()))
    );

    // 3. PairIdentityProof rejects mismatched 64-hex node_id AND malformed x25519_pubkey_hex.
    let tt = [0xAB; 32];
    let x25519 = X25519KeyPair::generate(&mut rng);
    let spoofed_proof = PairIdentityProof::sign(
        PairRole::Joiner,
        alice.peer_id(), // 64-hex Alice
        &bob,            // signed by Bob!
        x25519.public_key_hex(),
        &tt,
    );
    assert!(matches!(
        spoofed_proof.verify(PairRole::Joiner, &tt),
        Err(CoordError::IdentityMismatch { .. })
    ));

    let bad_x25519_proof = PairIdentityProof::sign(
        PairRole::Joiner,
        bob.peer_id(),
        &bob,
        "not-a-valid-64-hex-x25519-key",
        &tt,
    );
    assert!(matches!(
        bad_x25519_proof.verify(PairRole::Joiner, &tt),
        Err(CoordError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn must2_empty_mailbox_long_poll_wakes_immediately_on_first_push_without_ws() {
    let now = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(now));
    let srv = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let client = CoordClient::new(srv.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut rng = ChaCha20Rng::seed_from_u64(2222);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x44; 32]);
    let key = SwarmKey::from_bytes([0x55; 32]);
    let mbox = derive_blinded_mailbox_id(key.as_bytes(), "brand-new-empty-mbox");

    // Start HTTP long-poll (wait_ms=5000) on a brand-new empty mailbox with ZERO WS subscribers.
    let poll_client = client.clone();
    let poll_mbox = mbox.clone();
    let started = Instant::now();
    let poller = tokio::spawn(async move { poll_client.poll_mailbox(&poll_mbox, 0, 5_000).await });

    // Trigger an unrelated poll (which calls `prune_expired`) while the waiter is parked on the empty bucket.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = client
        .poll_mailbox("99999999999999999999999999999999", 0, 0)
        .await
        .expect("unrelated poll");

    // Push first envelope into the empty mailbox -> parked long-poll MUST wake immediately (< 500ms)!
    let env = seal_mailbox_envelope(
        &mbox,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"first-wake-payload",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal");
    client.push_mailbox(&mbox, &env).await.expect("push");

    let polled = tokio::time::timeout(Duration::from_secs(2), poller)
        .await
        .expect("poller did not hang")
        .expect("join")
        .expect("poll ok");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "expected prompt wakeup (<500ms), took {elapsed:?}"
    );
    assert_eq!(polled.envelopes.len(), 1);
    let dec = open_mailbox_envelope(
        &polled.envelopes[0].envelope,
        key.as_bytes(),
        &mbox,
        None,
        now,
    )
    .expect("decrypt");
    assert_eq!(decode_base64(&dec.body_b64).unwrap(), b"first-wake-payload");

    srv.shutdown().await;
}

#[tokio::test]
async fn must3_concurrent_join_pair_attempt_waits_for_host_confirm_via_expect_param() {
    let now = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(now));
    let srv = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let host_client = CoordClient::new(srv.base_url(), CoordAuth::None, Arc::clone(&clock) as _);
    let joiner_client = CoordClient::new(srv.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut host_rng = ChaCha20Rng::seed_from_u64(3333);
    let mut joiner_rng = ChaCha20Rng::seed_from_u64(3334);
    let host_kp = Ed25519KeyPair::from_secret_bytes(&[0x61; 32]);
    let host_x = X25519KeyPair::generate(&mut host_rng);
    let joiner_kp = Ed25519KeyPair::from_secret_bytes(&[0x62; 32]);
    let joiner_x = X25519KeyPair::generate(&mut joiner_rng);

    let slot_id = "1234567890abcdef1234567890abcdef";
    let pin = "cedar-maple-482";
    let (host_pake, p_a) = Spake2Host::start(slot_id, pin, &mut host_rng).expect("host start");
    host_client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_id.to_owned()),
            host_p_a_b64: encode_base64(&p_a),
            ttl_ms: Some(300_000),
        })
        .await
        .expect("create slot");

    // Invalid expect param fails closed (400 Bad Request).
    assert!(
        host_client
            .poll_pair_slot_expect(slot_id, 0, Some("bogus"))
            .await
            .is_err()
    );

    // Spawn concurrent host task that waits for `expect=joiner_confirm`, sleeps 80ms to simulate
    // human/network latency, and then posts `host_confirm`.
    let host_kp_c = host_kp.clone();
    let host_x_hex = host_x.public_key_hex();
    let host_task = tokio::spawn(async move {
        let poll = host_client
            .poll_pair_slot_expect(slot_id, 5_000, Some("joiner_confirm"))
            .await
            .expect("host poll joiner_confirm");
        tokio::time::sleep(Duration::from_millis(80)).await;
        host_client
            .host_process_attempt(
                slot_id,
                poll.active_attempt_id.as_deref().unwrap(),
                &host_pake,
                poll.joiner_p_b_b64.as_deref().unwrap(),
                poll.joiner_confirm.as_ref().unwrap(),
                host_kp_c.peer_id(),
                &host_kp_c,
                &host_x_hex,
                &mut host_rng,
            )
            .await
            .expect("host completes pairing")
    });

    // Joiner calls high-level `join_pair_attempt` (which uses `expect=host_confirm` internally).
    let (_, _, joiner_completed) = joiner_client
        .join_pair_attempt(
            slot_id,
            pin,
            joiner_kp.peer_id(),
            &joiner_kp,
            &joiner_x.public_key_hex(),
            5_000,
            &mut joiner_rng,
        )
        .await
        .expect("join_pair_attempt succeeds cleanly while waiting for host_confirm");

    let host_completed = host_task.await.expect("host join");
    assert_eq!(
        host_completed.session_key.as_slice(),
        joiner_completed.session_key.as_slice()
    );
    assert_eq!(host_completed.peer_proof.node_id, joiner_kp.peer_id());
    assert_eq!(joiner_completed.peer_proof.node_id, host_kp.peer_id());

    srv.shutdown().await;
}

#[tokio::test]
async fn must4_non_waiting_polls_create_zero_buckets_and_max_mailboxes_enforced_on_waiters() {
    let now = 1_700_000_000_000;

    // 1. Direct unit check on MailboxStore: `poll_with_waiter(..., false)` allocates ZERO buckets.
    let mut store = MailboxStore::open(
        MailboxLimits {
            max_mailboxes: 2,
            ..MailboxLimits::default()
        },
        None,
        now,
    )
    .expect("open store");
    for i in 0..10u32 {
        let id = format!("absent-mailbox-{i:016x}");
        let (resp, notify) = store
            .poll_with_waiter(&id, 0, now, false)
            .expect("readonly poll ok");
        assert!(resp.envelopes.is_empty());
        assert!(notify.is_none());
    }
    assert_eq!(store.mailbox_count(), 0);

    // 2. Live server with `max_mailboxes = 2`: two WS subscriptions occupy the quota; a 3rd distinct
    //    mailbox long-poll or WS fails closed with QuotaExceeded (507) while non-waiting poll still works!
    let clock = Arc::new(ManualClock::new(now));
    let mut cfg = open_no_pow_config();
    cfg.mailbox_limits = MailboxLimits {
        max_mailboxes: 2,
        ..MailboxLimits::default()
    };
    let srv = CoordServerHandle::bind(cfg, Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let client = CoordClient::new(srv.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let m1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1";
    let m2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2";
    let m3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3";

    let _ws1 = client.subscribe_mailbox_ws(m1, 0).await.expect("ws1 ok");
    let _ws2 = client.subscribe_mailbox_ws(m2, 0).await.expect("ws2 ok");

    // 3rd distinct mailbox WS rejected fail-closed!
    assert!(client.subscribe_mailbox_ws(m3, 0).await.is_err());

    // 3rd distinct mailbox waiting long-poll rejected fail-closed with QuotaExceeded (507)!
    assert!(matches!(
        client.poll_mailbox(m3, 0, 1_000).await,
        Err(CoordError::QuotaExceeded(_))
    ));

    // Non-waiting poll (`wait_ms = 0`) on m3 still returns empty OK without allocating a bucket!
    let empty = client
        .poll_mailbox(m3, 0, 0)
        .await
        .expect("non-waiting poll ok");
    assert!(empty.envelopes.is_empty());

    // Legitimate mailbox m1 still accepts pushes cleanly.
    let mut rng = ChaCha20Rng::seed_from_u64(4444);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x77; 32]);
    let key = SwarmKey::from_bytes([0x88; 32]);
    let env = seal_mailbox_envelope(
        m1,
        alice.peer_id(),
        &alice,
        key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"legit",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal");
    assert!(client.push_mailbox(m1, &env).await.is_ok());

    srv.shutdown().await;
}

async fn spawn_mock_http_200_server(body: String) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("mock bind");
    let addr = listener.local_addr().expect("mock addr");
    let body = Arc::new(body);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let b = Arc::clone(&body);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req| {
                    let payload = Bytes::from(b.as_bytes().to_vec());
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(payload))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn must5_multi_coord_discover_fails_over_on_tampered_expired_or_corrupt_http_200() {
    let now = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(now));
    let honest_srv = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("honest coordB");

    let alice = Ed25519KeyPair::from_secret_bytes(&[0x91; 32]);
    let honest_ann = NodeAnnouncement::sign(
        alice.peer_id(),
        &alice,
        Some("https://relay.honest.test".to_owned()),
        vec!["198.51.100.10:4433".to_owned()],
        2,
        now + 60_000,
    )
    .expect("honest ann");

    let client_b = CoordClient::new(
        honest_srv.base_url(),
        CoordAuth::None,
        Arc::clone(&clock) as _,
    );
    client_b
        .publish_announcement("salt-failover", &honest_ann)
        .await
        .expect("publish honest");

    // Case A: hostile coordA returns HTTP 200 with a tampered relay URL (invalid signature).
    let mut tampered = honest_ann.clone();
    tampered.iroh_relay_url = Some("https://relay.evil.test".to_owned());
    let (evil_tampered_url, t1) =
        spawn_mock_http_200_server(serde_json::to_string(&tampered).unwrap()).await;

    // Case B: stale coordA returns HTTP 200 with an expired announcement.
    let expired_ann = NodeAnnouncement::sign(alice.peer_id(), &alice, None, vec![], 1, now - 1_000)
        .expect("expired ann");
    let (evil_expired_url, t2) =
        spawn_mock_http_200_server(serde_json::to_string(&expired_ann).unwrap()).await;

    // Case C: broken coordA returns HTTP 200 with corrupt JSON.
    let (evil_corrupt_url, t3) = spawn_mock_http_200_server("{not-json".to_owned()).await;

    for evil_url in [evil_tampered_url, evil_expired_url, evil_corrupt_url] {
        let client_a = CoordClient::new(evil_url, CoordAuth::None, Arc::clone(&clock) as _);
        let multi = MultiCoordClient::new(vec![client_a, client_b.clone()]).expect("multi");
        let mut tracker = DirectoryEpochTracker::new();
        let discovered = multi
            .discover_announcement(
                &alice.peer_id(),
                Some(&alice.public_key_hex()),
                "salt-failover",
                &mut tracker,
            )
            .await
            .expect("must fail over cleanly to honest coordB");
        assert_eq!(discovered.epoch, 2);
        assert_eq!(
            discovered.iroh_relay_url.as_deref(),
            Some("https://relay.honest.test")
        );
    }

    t1.abort();
    t2.abort();
    t3.abort();
    honest_srv.shutdown().await;
}
