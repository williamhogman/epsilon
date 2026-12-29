//! Wave 1 (ADR 0029) adversarial security & protocol integration tests for `trustless-coord`:
//! 1. Body-bound PoW tamper rejection, `SpentPowCache` replay rejection, & body-size-tiered PoW.
//! 2. Mailbox per-tenant quota isolation (honest mailbox survives Sybil flood!), write-claim
//!    pinning, Mailbox Envelope v2 padded buckets & blinded outer head, and browser WS first-frame Auth.
//! 3. Directory v1 ownership pinning & Sealed Directory v2 (pinned writer, monotonic epoch,
//!    padded buckets, 1-RTT batch <= 32, `[coordA, coordB]` anti-equivocation).
//! 4. Instant Cold-Open `SnapshotSlot + DeltaTail` (claim-token hijack rejection, strict causal
//!    chaining, compaction on `PUT /snapshot`, `304 Not Modified`, per-slot atomic `0600` files,
//!    symlink rejection, rollback & `[coordA, coordB]` equivocation fail-closed detection).
//! 5. Blind Relay `RelayOp::{WatchSlot, SlotStatus, Goodbye}` live edge transitions & cap enforcement.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use mesh_crypto::{Clock, Ed25519KeyPair, decode_base64, sha256};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use trustless_coord::{
    BlindedHeadChainVerifier, CoordAuth, CoordClient, CoordError, CoordServerConfig,
    CoordServerHandle, DirectoryLimits, DirectoryStore, HostingMode, MAX_DIR_BATCH_KEYS,
    MailboxLimits, MailboxPayloadKind, MailboxStore, ManualClock, MultiCoordClient,
    NodeAnnouncement, OpenModeConfig, PrivateModeConfig, RelayAuthFrame, RelayErrorCode,
    RelayFrame, RelayGoodbyeReason, RelayOp, RelaySlotState, RelayStreamLimits,
    SealedDirectoryTracker, SnapshotHeadTracker, SnapshotLimits, SnapshotStore, SpentPowCache,
    SpentPowKey, blinded_directory_key, derive_blinded_mailbox_id, open_directory_record,
    open_mailbox_envelope, open_mailbox_envelope_v2, open_snapshot_record, seal_directory_record,
    seal_mailbox_envelope, seal_mailbox_envelope_v2, seal_snapshot_record, solve_pow,
    verify_pow_header, verify_pow_header_and_spend_with_brand,
};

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
async fn pow_body_tamper_replay_rejection_and_body_size_tiered_difficulty() {
    let now = 1_750_000_000_000u64;
    let cfg = OpenModeConfig {
        pow_difficulty_bits: 8,
        pow_large_body_threshold_bytes: 128,
        pow_large_body_extra_bits: 4,
        pow_ttl_ms: 10_000,
        rate_limit_capacity: 100,
        rate_limit_refill_per_sec: 100.0,
    };

    let body_a = b"{\"msg\":\"honest\"}";
    let body_b = b"{\"msg\":\"tamper\"}";

    // 1. Body-bound PoW rejects body tampering fail-closed.
    let hdr_a = solve_pow("POST", "/v1/mailbox/test", body_a, now, 8).expect("solve pow");
    verify_pow_header(&hdr_a, "POST", "/v1/mailbox/test", body_a, now, &cfg)
        .expect("matching body passes");
    assert!(
        matches!(
            verify_pow_header(&hdr_a, "POST", "/v1/mailbox/test", body_b, now, &cfg),
            Err(CoordError::InvalidPow(_))
        ),
        "tampered body MUST be rejected by body-bound PoW"
    );

    // 2. SpentPowCache rejects replay within pow_ttl_ms and bounds max entries.
    let mut cache = SpentPowCache::new(2);
    verify_pow_header_and_spend_with_brand(
        &hdr_a,
        &trustless_coord::CoordBrandConfig::EPSILON_DEFAULT,
        "POST",
        "/v1/mailbox/test",
        body_a,
        now,
        &cfg,
        &mut cache,
    )
    .expect("first spend succeeds");
    assert!(
        matches!(
            verify_pow_header_and_spend_with_brand(
                &hdr_a,
                &trustless_coord::CoordBrandConfig::EPSILON_DEFAULT,
                "POST",
                "/v1/mailbox/test",
                body_a,
                now + 5_000,
                &cfg,
                &mut cache,
            ),
            Err(CoordError::InvalidPow(_))
        ),
        "replayed PoW nonce within TTL MUST fail closed"
    );

    // Hard entry cap stays strictly bounded (<= 2) and fails closed (`RateLimited`) once full
    // rather than evicting unexpired nonces!
    for i in 0..5u64 {
        let b = format!("body-{i}");
        let h = solve_pow("POST", "/v1/mailbox/test", b.as_bytes(), now + i, 8).unwrap();
        let res = verify_pow_header_and_spend_with_brand(
            &h,
            &trustless_coord::CoordBrandConfig::EPSILON_DEFAULT,
            "POST",
            "/v1/mailbox/test",
            b.as_bytes(),
            now + i,
            &cfg,
            &mut cache,
        );
        if i == 0 {
            res.expect("second cache slot accepts");
        } else {
            assert!(
                matches!(res, Err(CoordError::RateLimited)),
                "saturated SpentPowCache must fail closed with RateLimited, got: {res:?}"
            );
        }
        assert!(cache.len() <= 2);
    }

    // Strictly expired entries prune cleanly after pow_ttl_ms.
    cache.prune_expired(now + 20_000);
    assert!(cache.is_empty());

    // 3. Body-size-tiered PoW difficulty enforced on large bodies (`>= 128 bytes` needs 8 + 4 = 12 bits).
    let large_body = vec![b'L'; 256];
    let mut weak_hdr = None;
    for nonce in 0..10_000u64 {
        let d = trustless_coord::pow_digest(
            "PUT",
            "/v1/state/slot1/snapshot",
            &large_body,
            now,
            &nonce.to_string(),
        );
        let bits = trustless_coord::leading_zero_bits(&d);
        if (8..12).contains(&bits) {
            weak_hdr = Some(format!("{nonce}:{now}"));
            break;
        }
    }
    let weak = weak_hdr.expect("found 8..11 bit nonce");
    assert!(
        matches!(
            verify_pow_header(
                &weak,
                "PUT",
                "/v1/state/slot1/snapshot",
                &large_body,
                now,
                &cfg
            ),
            Err(CoordError::InvalidPow(_))
        ),
        "base-only PoW MUST be rejected for large body requiring tiered extra bits"
    );
    let strong =
        solve_pow("PUT", "/v1/state/slot1/snapshot", &large_body, now, 12).expect("solve 12-bit");
    verify_pow_header(
        &strong,
        "PUT",
        "/v1/state/slot1/snapshot",
        &large_body,
        now,
        &cfg,
    )
    .expect("tiered 12-bit PoW passes");

    // 4. Live HTTP server rejects exact PoW header replay fail-closed (403 Forbidden).
    let clock = Arc::new(ManualClock::new(now));
    let srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 8,
                pow_ttl_ms: 60_000,
                rate_limit_capacity: 20,
                rate_limit_refill_per_sec: 20.0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind");

    let mbox = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let path = format!("/v1/mailbox/{mbox}/poll");
    let solved = solve_pow("GET", &path, b"", now, 8).expect("solve");
    let http = reqwest::Client::new();
    let url = format!("{}{path}?after_seq=0&wait_ms=0", srv.base_url());
    let r1 = http
        .get(&url)
        .header("x-epsilon-pow", &solved)
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), reqwest::StatusCode::OK);
    let r2 = http
        .get(&url)
        .header("x-epsilon-pow", &solved)
        .send()
        .await
        .expect("r2");
    assert_eq!(
        r2.status(),
        reqwest::StatusCode::FORBIDDEN,
        "replaying exact PoW header on live server MUST return 403 Forbidden"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn mailbox_cross_tenant_isolation_write_claim_pinning_v2_padding_and_browser_ws_auth() {
    let now = 1_750_000_000_000u64;
    let mut rng = ChaCha20Rng::seed_from_u64(9001);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
    let sybil = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
    let key = [0x42u8; 32];

    let honest_mbox = derive_blinded_mailbox_id(&key, "honest-tenant");
    let honest_env = seal_mailbox_envelope(
        &honest_mbox,
        alice.peer_id(),
        &alice,
        &key,
        1,
        None,
        MailboxPayloadKind::ScopeSyncDelta,
        b"precious-honest-message",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal honest");

    // 1. Cross-tenant flood isolation: Sybil flood MUST hit QuotaExceeded and NEVER evict honest!
    let mut store = MailboxStore::open(
        MailboxLimits {
            max_envelopes_per_mailbox: 8,
            max_bytes_per_mailbox: 8 * 1024,
            max_mailboxes: 16,
            max_total_bytes: 5 * 1024,
            max_envelope_bytes: 4 * 1024,
            max_ttl_ms: 120_000,
            default_ttl_ms: 60_000,
            max_mailboxes_per_client: 2,
            max_bytes_per_client: 4 * 1024,
        },
        None,
        now,
    )
    .expect("open store");

    let honest_claim = trustless_coord::hash_slot_claim_token("honest-claim-token-0123456789")
        .expect("claim hash");
    store
        .push_with_context(
            &honest_mbox,
            honest_env.clone(),
            now,
            Some("198.51.100.1"),
            Some(honest_claim),
        )
        .expect("honest push");

    // Wrong or missing write-claim token rejected fail-closed!
    let bad_claim = trustless_coord::hash_slot_claim_token("attacker-claim-token-9876543210")
        .expect("bad claim");
    assert!(matches!(
        store.push_with_context(
            &honest_mbox,
            honest_env.clone(),
            now + 1,
            Some("203.0.113.9"),
            None,
        ),
        Err(CoordError::Unauthorized(_))
    ));
    assert!(matches!(
        store.push_with_context(
            &honest_mbox,
            honest_env.clone(),
            now + 1,
            Some("203.0.113.9"),
            Some(bad_claim),
        ),
        Err(CoordError::Unauthorized(_))
    ));

    // Sybil floods distinct mailboxes from another client IP -> hits per-client & global quotas!
    let mut sybil_accepted = 0usize;
    let mut hit_quota = false;
    for i in 0..8u32 {
        let sybil_mbox = derive_blinded_mailbox_id(&[0x99; 32], &format!("sybil-{i}"));
        let sybil_env = seal_mailbox_envelope(
            &sybil_mbox,
            sybil.peer_id(),
            &sybil,
            &[0x99; 32],
            1,
            None,
            MailboxPayloadKind::Custom("flood".to_owned()),
            &[b'F'; 250],
            now + 10 + u64::from(i),
            now + 60_000,
            &mut rng,
        )
        .expect("seal sybil");
        let client_ip = format!("203.0.113.{}", 10 + (i / 2));
        match store.push_with_context(
            &sybil_mbox,
            sybil_env,
            now + 10 + u64::from(i),
            Some(&client_ip),
            None,
        ) {
            Ok(_) => sybil_accepted += 1,
            Err(CoordError::QuotaExceeded(_)) => hit_quota = true,
            Err(other) => panic!("unexpected Sybil push error: {other:?}"),
        }
    }
    assert!(
        sybil_accepted >= 1,
        "at least one Sybil push fits before quota fills"
    );
    assert!(hit_quota, "Sybil flood MUST hit fail-closed QuotaExceeded");

    // Honest mailbox MUST survive 100% intact!
    let (polled, _) = store
        .poll_with_waiter(&honest_mbox, 0, now + 20, false)
        .expect("poll honest");
    assert_eq!(polled.envelopes.len(), 1);
    let dec = open_mailbox_envelope(
        &polled.envelopes[0].envelope,
        &key,
        &honest_mbox,
        None,
        now + 20,
    )
    .expect("open honest");
    assert_eq!(
        decode_base64(&dec.body_b64).unwrap(),
        b"precious-honest-message"
    );

    // 2. Mailbox Envelope v2: fixed ciphertext bucket sizes + zero PeerId/pubkey/timestamp on outer head!
    let short_v2 = seal_mailbox_envelope_v2(
        &honest_mbox,
        alice.peer_id(),
        &alice,
        &key,
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"hi",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal short v2");
    let short_v2_alt = seal_mailbox_envelope_v2(
        &honest_mbox,
        alice.peer_id(),
        &alice,
        &key,
        1,
        None,
        MailboxPayloadKind::SyncWakeup,
        b"hello!",
        now,
        now + 60_000,
        &mut rng,
    )
    .expect("seal short v2 alt");
    let medium_v2 = seal_mailbox_envelope_v2(
        &honest_mbox,
        alice.peer_id(),
        &alice,
        &key,
        2,
        Some(short_v2.blinded_head.head_hash_hex.clone()),
        MailboxPayloadKind::SyncWakeup,
        &[b'M'; 120],
        now + 5,
        now + 60_000,
        &mut rng,
    )
    .expect("seal medium v2");
    let medium_v2_alt = seal_mailbox_envelope_v2(
        &honest_mbox,
        alice.peer_id(),
        &alice,
        &key,
        2,
        Some(short_v2.blinded_head.head_hash_hex.clone()),
        MailboxPayloadKind::SyncWakeup,
        &[b'M'; 750],
        now + 5,
        now + 60_000,
        &mut rng,
    )
    .expect("seal medium v2 alt");

    assert_eq!(decode_base64(&short_v2.ciphertext_b64).unwrap().len(), 512);
    assert_eq!(
        decode_base64(&short_v2_alt.ciphertext_b64).unwrap().len(),
        512
    );
    assert_eq!(
        decode_base64(&medium_v2.ciphertext_b64).unwrap().len(),
        2048
    );
    assert_eq!(
        decode_base64(&medium_v2_alt.ciphertext_b64).unwrap().len(),
        2048
    );

    // Verify outer JSON contains ZERO PeerId, ZERO sender_pubkey_hex, ZERO created_at_ms!
    let wire_json = serde_json::to_string(&short_v2).expect("serialize v2");
    assert!(!wire_json.contains(alice.peer_id().as_str()));
    assert!(!wire_json.contains(&alice.public_key_hex()));
    assert!(!wire_json.contains("created_at_ms"));
    assert!(!wire_json.contains("sender_node_id"));
    assert!(!wire_json.contains("sender_pubkey_hex"));

    let opened1 = open_mailbox_envelope_v2(
        &short_v2,
        &key,
        &honest_mbox,
        Some(&alice.public_key_hex()),
        now,
    )
    .expect("open v2 #1");
    assert_eq!(decode_base64(&opened1.body_b64).unwrap(), b"hi");
    assert_eq!(opened1.sender_node_id, alice.peer_id());

    // BlindedHeadChainVerifier verifies chain and catches equivocation fail-closed.
    let mut blinded_verifier = BlindedHeadChainVerifier::new();
    blinded_verifier
        .verify_and_record(&short_v2.blinded_head)
        .expect("record seq 1");
    blinded_verifier
        .verify_and_record(&medium_v2.blinded_head)
        .expect("record seq 2");
    let equivocating_v2 = seal_mailbox_envelope_v2(
        &honest_mbox,
        alice.peer_id(),
        &alice,
        &key,
        2,
        Some(short_v2.blinded_head.head_hash_hex.clone()),
        MailboxPayloadKind::SyncWakeup,
        b"conflicting-seq-2",
        now + 6,
        now + 60_000,
        &mut rng,
    )
    .expect("seal eq v2");
    assert!(matches!(
        blinded_verifier.verify_and_record(&equivocating_v2.blinded_head),
        Err(CoordError::EquivocationDetected { causal_seq: 2, .. })
    ));

    // 3. Browser WS first-frame JSON `Auth` on `/v1/mailbox/{id}/ws` under Private AND Open-PoW!
    let clock = Arc::new(ManualClock::new(now));
    let priv_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(PrivateModeConfig::with_token("browser-ws-secret")),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind priv");
    let authed_client = CoordClient::new(
        priv_srv.base_url(),
        CoordAuth::<String>::BearerToken("browser-ws-secret".to_owned()),
        Arc::clone(&clock) as _,
    );
    authed_client
        .push_mailbox(&honest_mbox, &honest_env)
        .await
        .expect("push");

    // 3a. Connect WITHOUT HTTP auth headers, send WRONG token first-frame -> closed 1008 Policy!
    let ws_url = format!(
        "{}?after_seq=0",
        priv_srv.ws_url(&format!("/v1/mailbox/{honest_mbox}/ws"))
    );
    let (mut bad_ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("upgrade bad");
    let bad_auth = serde_json::to_string(&RelayAuthFrame::with_token("wrong-secret")).unwrap();
    bad_ws.send(Message::Text(bad_auth.into())).await.unwrap();
    let close_msg = tokio::time::timeout(Duration::from_secs(2), bad_ws.next())
        .await
        .expect("close timeout")
        .expect("close frame")
        .expect("ws ok");
    assert!(matches!(
        close_msg,
        Message::Close(Some(ref cf)) if cf.code == CloseCode::Policy
    ));

    // 3b. Connect WITHOUT HTTP auth headers, send VALID JSON `RelayAuthFrame` -> receives backlog!
    let (mut ok_ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("upgrade ok");
    let ok_auth = serde_json::to_string(&RelayAuthFrame::with_token("browser-ws-secret")).unwrap();
    ok_ws.send(Message::Text(ok_auth.into())).await.unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(2), ok_ws.next())
        .await
        .expect("msg timeout")
        .expect("msg item")
        .expect("ws ok");
    let Message::Text(text) = msg else {
        panic!("expected text mailbox envelope, got {msg:?}");
    };
    let stored: trustless_coord::StoredMailboxEnvelope =
        serde_json::from_str(text.as_str()).expect("parse stored");
    assert_eq!(stored.server_seq, 1);
    priv_srv.shutdown().await;

    // 3c. Open-PoW mode browser WS first-frame JSON `Auth`!
    let open_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 8,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind open");
    let open_path = format!("/v1/mailbox/{honest_mbox}/ws");
    let open_ws_url = format!("{}?after_seq=0", open_srv.ws_url(&open_path));
    let (mut pow_ws, _) = tokio_tungstenite::connect_async(&open_ws_url)
        .await
        .expect("upgrade open");
    let pow_auth = RelayAuthFrame::from_coord_auth(
        &CoordAuth::<String>::Pow { difficulty_bits: 8 },
        &open_path,
        now,
    )
    .expect("build pow auth");
    pow_ws
        .send(Message::Text(
            serde_json::to_string(&pow_auth).unwrap().into(),
        ))
        .await
        .unwrap();
    // Push an envelope while browser WS is connected -> arrives live!
    let open_client = CoordClient::new(
        open_srv.base_url(),
        CoordAuth::<String>::Pow { difficulty_bits: 8 },
        Arc::clone(&clock) as _,
    );
    open_client
        .push_mailbox(&honest_mbox, &honest_env)
        .await
        .expect("push open");
    let live = tokio::time::timeout(Duration::from_secs(2), pow_ws.next())
        .await
        .expect("live timeout")
        .expect("live item")
        .expect("live ok");
    assert!(matches!(live, Message::Text(_)));
    open_srv.shutdown().await;
}

#[tokio::test]
async fn directory_v1_ownership_pinning_and_sealed_directory_v2_batch_and_equivocation() {
    let now = 1_750_000_000_000u64;
    let mut rng = ChaCha20Rng::seed_from_u64(4242);
    let alice = Ed25519KeyPair::from_secret_bytes(&[0x31; 32]);
    let mallory = Ed25519KeyPair::from_secret_bytes(&[0x32; 32]);
    let key = [0x77u8; 32];

    // 1. Directory v1 ownership pinning: Mallory knowing blinded_key CANNOT overwrite Alice!
    let mut dir = DirectoryStore::new(DirectoryLimits::default());
    let blinded_v1 = trustless_coord::blinded_directory_key(&alice.peer_id(), "salt-v1");
    let alice_ann =
        NodeAnnouncement::sign(alice.peer_id(), &alice, None, vec![], 1, now + 60_000).unwrap();
    dir.put(&blinded_v1, alice_ann, now).expect("alice put v1");

    let mallory_ann =
        NodeAnnouncement::sign(mallory.peer_id(), &mallory, None, vec![], 2, now + 60_000).unwrap();
    assert!(
        matches!(
            dir.put(&blinded_v1, mallory_ann, now + 1),
            Err(CoordError::Unauthorized(_))
        ),
        "Mallory MUST NOT overwrite Alice's pinned v1 directory key"
    );

    // 2. Sealed Directory v2 padded buckets + writer pinning + monotonic epoch + 1-RTT batch!
    let clock = Arc::new(ManualClock::new(now));
    let coord_a = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("coordA");
    let coord_b = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("coordB");
    let client_a = CoordClient::new(
        coord_a.base_url(),
        CoordAuth::<String>::None,
        Arc::clone(&clock) as _,
    );
    let client_b = CoordClient::new(
        coord_b.base_url(),
        CoordAuth::<String>::None,
        Arc::clone(&clock) as _,
    );

    let k1 = trustless_coord::blinded_directory_key(&alice.peer_id(), "dir-v2-k1");
    let k2 = trustless_coord::blinded_directory_key(&alice.peer_id(), "dir-v2-k2");

    let rec_small = seal_directory_record(&k1, 1, now + 60_000, &alice, &key, b"short", &mut rng)
        .expect("seal small");
    let rec_bigger =
        seal_directory_record(&k1, 2, now + 60_000, &alice, &key, &[b'B'; 700], &mut rng)
            .expect("seal bigger");
    // Both fit in the 1 KiB (1024-byte ciphertext) bucket!
    assert_eq!(
        decode_base64(&rec_small.ciphertext_b64).unwrap().len(),
        1024
    );
    assert_eq!(
        decode_base64(&rec_bigger.ciphertext_b64).unwrap().len(),
        1024
    );

    client_a
        .put_sealed_directory(&k1, &rec_small)
        .await
        .expect("put k1 epoch 1");
    // Same epoch rejected (strictly monotonic `epoch > existing.epoch` on v2)!
    assert!(
        client_a
            .put_sealed_directory(&k1, &rec_small)
            .await
            .is_err()
    );
    // Mallory cannot overwrite pinned writer_pubkey_hex even with higher epoch!
    let mallory_v2 =
        seal_directory_record(&k1, 99, now + 60_000, &mallory, &key, b"hijack", &mut rng).unwrap();
    assert!(matches!(
        client_a.put_sealed_directory(&k1, &mallory_v2).await,
        Err(CoordError::Unauthorized(_))
    ));
    // Alice's monotonic epoch 2 update succeeds!
    client_a
        .put_sealed_directory(&k1, &rec_bigger)
        .await
        .expect("put k1 epoch 2");

    let rec_k2 = seal_directory_record(
        &k2,
        1,
        now + 60_000,
        &alice,
        &key,
        b"peer-2-beacon",
        &mut rng,
    )
    .unwrap();
    client_a
        .put_sealed_directory(&k2, &rec_k2)
        .await
        .expect("put k2");

    // 1-RTT batch lookup returns both keys!
    let batch = client_a
        .batch_get_sealed_directory(&[k1.clone(), k2.clone()])
        .await
        .expect("batch get");
    assert_eq!(batch.records.len(), 2);
    let pt1 = open_directory_record(
        &k1,
        &batch.records[&k1],
        Some(&alice.public_key_hex()),
        &key,
        now,
    )
    .expect("open k1");
    assert_eq!(pt1, vec![b'B'; 700]);

    // Batch exceeding MAX_DIR_BATCH_KEYS (32) fails closed!
    let too_many: Vec<String> = (0..=MAX_DIR_BATCH_KEYS)
        .map(|i| trustless_coord::blinded_directory_key(&alice.peer_id(), &format!("k-{i}")))
        .collect();
    assert!(
        client_a
            .batch_get_sealed_directory(&too_many)
            .await
            .is_err()
    );

    // Cross-coordinator `[coordA, coordB]` equivocation detection on Sealed Directory v2!
    let rec_conflict_b = seal_directory_record(
        &k1,
        2,
        now + 60_000,
        &alice,
        &key,
        b"split-view-equivocation-on-coordB",
        &mut rng,
    )
    .unwrap();
    client_b
        .put_sealed_directory(&k1, &rec_conflict_b)
        .await
        .expect("put conflict on coordB");

    let multi = MultiCoordClient::new(vec![client_a, client_b]).unwrap();
    let mut tracker = SealedDirectoryTracker::new();
    let eq_err = multi
        .get_sealed_directory(&k1, Some(&alice.public_key_hex()), &mut tracker)
        .await;
    assert!(
        matches!(
            eq_err,
            Err(CoordError::EquivocationDetected { causal_seq: 2, .. })
        ),
        "expected EquivocationDetected across coordA/coordB, got: {eq_err:?}"
    );

    coord_a.shutdown().await;
    coord_b.shutdown().await;
}

#[tokio::test]
async fn snapshot_slot_delta_tail_compaction_304_persistence_claim_hijack_and_equivocation() {
    let now = 1_750_000_000_000u64;
    let mut rng = ChaCha20Rng::seed_from_u64(5151);
    let writer = Ed25519KeyPair::from_secret_bytes(&[0x51; 32]);
    let attacker = Ed25519KeyPair::from_secret_bytes(&[0x52; 32]);
    let enc_key = [0x66u8; 32];
    let slot_id = "0123456789abcdef0123456789abcdef";
    let claim = "slot-owner-claim-token-0123456789abcdef";
    let bad_claim = "slot-hijack-claim-token-fedcba9876543210";
    let max_ct = 128 * 1024;

    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(now));

    let make_cfg = |dir: Option<std::path::PathBuf>| CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        snapshot_storage_dir: dir,
        ..CoordServerConfig::default()
    };

    let srv1 = CoordServerHandle::bind(
        make_cfg(Some(tmp.path().to_path_buf())),
        Arc::clone(&clock) as _,
    )
    .await
    .expect("srv1");
    let c1 = CoordClient::new(
        srv1.base_url(),
        CoordAuth::<String>::None,
        Arc::clone(&clock) as _,
    );

    // 1. Base snapshot seq 1 (4 KiB bucket padding verified!).
    let base1 = seal_snapshot_record(
        slot_id,
        1,
        None,
        now + 60_000,
        &writer,
        &enc_key,
        b"cold-open-base-v1",
        max_ct,
        &mut rng,
    )
    .expect("seal base1");
    let base1_ct = decode_base64(&base1.ciphertext_b64).unwrap();
    assert_eq!(base1_ct.len(), 4096, "base snapshot must be 4 KiB padded");

    c1.put_snapshot(slot_id, claim, &base1)
        .await
        .expect("put base1");

    // 2. Claim-token hijack & wrong writer rejected fail-closed!
    let d2_hijack = seal_snapshot_record(
        slot_id,
        2,
        Some(base1.head_hash_hex.clone()),
        now + 60_000,
        &writer,
        &enc_key,
        b"delta-2",
        max_ct,
        &mut rng,
    )
    .unwrap();
    assert!(matches!(
        c1.push_snapshot_delta(slot_id, bad_claim, &d2_hijack).await,
        Err(CoordError::Unauthorized(_))
    ));
    let d2_wrong_writer = seal_snapshot_record(
        slot_id,
        2,
        Some(base1.head_hash_hex.clone()),
        now + 60_000,
        &attacker,
        &enc_key,
        b"delta-2-forged",
        max_ct,
        &mut rng,
    )
    .unwrap();
    assert!(matches!(
        c1.push_snapshot_delta(slot_id, claim, &d2_wrong_writer)
            .await,
        Err(CoordError::Unauthorized(_))
    ));

    // 3. Push causally chained deltas 2 & 3; broken causal chain rejected!
    c1.push_snapshot_delta(slot_id, claim, &d2_hijack)
        .await
        .expect("push d2");
    let d3 = seal_snapshot_record(
        slot_id,
        3,
        Some(d2_hijack.head_hash_hex.clone()),
        now + 60_000,
        &writer,
        &enc_key,
        b"delta-3",
        max_ct,
        &mut rng,
    )
    .unwrap();
    c1.push_snapshot_delta(slot_id, claim, &d3)
        .await
        .expect("push d3");

    // Cold open (`after_seq=0`): returns base_snapshot + deltas 2 & 3 in ONE HTTP response!
    let cold = c1
        .get_snapshot_state(slot_id, 0, None)
        .await
        .expect("cold get")
        .expect("not 304");
    assert!(cold.base_snapshot.is_some());
    assert_eq!(cold.deltas.len(), 2);
    assert_eq!(cold.head.causal_seq, 3);
    let base_pt = open_snapshot_record(
        cold.base_snapshot.as_ref().unwrap(),
        slot_id,
        Some(&writer.public_key_hex()),
        &enc_key,
        max_ct,
        now,
    )
    .expect("open base");
    assert_eq!(base_pt, b"cold-open-base-v1");

    // Warm catch-up (`after_seq=2`): returns base_snapshot=None + only delta 3!
    let warm = c1
        .get_snapshot_state(slot_id, 2, None)
        .await
        .expect("warm get")
        .expect("not 304");
    assert!(warm.base_snapshot.is_none());
    assert_eq!(warm.deltas.len(), 1);
    assert_eq!(warm.deltas[0].causal_seq, 3);

    // If-None-Match matching head_hash -> 304 Not Modified (`Ok(None)`)!
    let not_mod = c1
        .get_snapshot_state(slot_id, 0, Some(&d3.head_hash_hex))
        .await
        .expect("304 get");
    assert!(not_mod.is_none(), "expected 304 Not Modified");

    // 4. Compaction MUST strictly advance past `latest.causal_seq` (reusing delta seq 3 MUST fail
    //    closed with `EpochRollback`; compacting at seq 4 succeeds and prunes all 2 deltas!).
    let base3_reuse = seal_snapshot_record(
        slot_id,
        3,
        Some(d2_hijack.head_hash_hex.clone()),
        now + 60_000,
        &writer,
        &enc_key,
        b"illegal-same-seq-v3",
        max_ct,
        &mut rng,
    )
    .unwrap();
    assert!(
        c1.put_snapshot(slot_id, claim, &base3_reuse).await.is_err(),
        "compacting at latest delta seq MUST fail closed"
    );

    let base4 = seal_snapshot_record(
        slot_id,
        4,
        Some(d3.head_hash_hex.clone()),
        now + 60_000,
        &writer,
        &enc_key,
        b"compacted-base-v4",
        max_ct,
        &mut rng,
    )
    .unwrap();
    let put4 = c1
        .put_snapshot(slot_id, claim, &base4)
        .await
        .expect("compact base4");
    assert_eq!(put4.compacted_deltas, 2);

    // Verify per-slot atomic file exists at `<dir>/snapshots/<slot_id>.json` with 0600 mode on Unix!
    let slot_file = tmp.path().join("snapshots").join(format!("{slot_id}.json"));
    assert!(slot_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&slot_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "per-slot snapshot file MUST be mode 0600");
    }

    // Restart server from per-slot atomic file -> state survives intact!
    srv1.shutdown().await;
    let srv2 = CoordServerHandle::bind(
        make_cfg(Some(tmp.path().to_path_buf())),
        Arc::clone(&clock) as _,
    )
    .await
    .expect("srv2");
    let c2 = CoordClient::new(
        srv2.base_url(),
        CoordAuth::<String>::None,
        Arc::clone(&clock) as _,
    );
    let restarted = c2
        .get_snapshot_state(slot_id, 0, None)
        .await
        .expect("restarted get")
        .expect("not 304");
    assert_eq!(restarted.head.causal_seq, 4);
    assert!(restarted.deltas.is_empty());
    let restarted_pt = open_snapshot_record(
        restarted.base_snapshot.as_ref().unwrap(),
        slot_id,
        Some(&writer.public_key_hex()),
        &enc_key,
        max_ct,
        now,
    )
    .unwrap();
    assert_eq!(restarted_pt, b"compacted-base-v4");

    // 5. Rollback & cross-coordinator `[coordA, coordB]` equivocation fail-closed detection!
    let mut tracker = SnapshotHeadTracker::new();
    tracker
        .verify_and_record(
            &restarted.head,
            slot_id,
            Some(&writer.public_key_hex()),
            now,
        )
        .expect("record seq 4");
    assert!(matches!(
        tracker.verify_and_record(
            &base1.to_head(),
            slot_id,
            Some(&writer.public_key_hex()),
            now
        ),
        Err(CoordError::EpochRollback {
            last_seen: 4,
            received: 1,
            ..
        })
    ));

    let srv_evil = CoordServerHandle::bind(make_cfg(None), Arc::clone(&clock) as _)
        .await
        .expect("srv_evil");
    let c_evil = CoordClient::new(
        srv_evil.base_url(),
        CoordAuth::<String>::None,
        Arc::clone(&clock) as _,
    );
    let base4_equivocate = seal_snapshot_record(
        slot_id,
        4,
        Some(d3.head_hash_hex.clone()),
        now + 60_000,
        &writer,
        &enc_key,
        b"conflicting-split-view-v4",
        max_ct,
        &mut rng,
    )
    .unwrap();
    c_evil
        .put_snapshot(slot_id, claim, &base4_equivocate)
        .await
        .expect("put equivocate on coordB");

    let multi = MultiCoordClient::new(vec![c2, c_evil]).unwrap();
    let mut fresh_tracker = SnapshotHeadTracker::new();
    let eq = multi
        .verify_snapshot_head_across_coords(
            slot_id,
            Some(&writer.public_key_hex()),
            &mut fresh_tracker,
        )
        .await;
    assert!(
        matches!(
            eq,
            Err(CoordError::EquivocationDetected { causal_seq: 4, .. })
        ),
        "expected EquivocationDetected across coordA/coordB, got: {eq:?}"
    );

    // 6. Symlink persistence directory fails closed!
    #[cfg(unix)]
    {
        let sym_tmp = tempfile::tempdir().unwrap();
        let real_dir = sym_tmp.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = sym_tmp.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(SnapshotStore::open(SnapshotLimits::default(), Some(link_dir), now).is_err());
    }

    srv2.shutdown().await;
    srv_evil.shutdown().await;
}

#[tokio::test]
async fn relay_watch_slot_slot_status_and_goodbye_live_edge_delivery() {
    let now = 1_750_000_000_000u64;
    let clock = Arc::new(ManualClock::new(now));
    let srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            relay_limits: RelayStreamLimits {
                max_watched_slots_per_client: 4,
                ..RelayStreamLimits::default()
            },
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind");

    let slot_a = "0123456789abcdef0123456789abcdef";
    let claim_a = "daemon-claim-token-0123456789abcdef";

    // Connect client watcher WS.
    let (mut client_ws, _) = tokio_tungstenite::connect_async(srv.ws_url("/v1/relay/client/ws"))
        .await
        .expect("client ws");

    // 1. Watching more than max_watched_slots_per_client (4) fails closed with ProtocolError.
    let five_slots = [
        "00000000000000000000000000000001",
        "00000000000000000000000000000002",
        "00000000000000000000000000000003",
        "00000000000000000000000000000004",
        "00000000000000000000000000000005",
    ];
    let bad_watch = RelayFrame::watch_slots(&five_slots)
        .unwrap()
        .encode(65536)
        .unwrap();
    client_ws
        .send(Message::Binary(bad_watch.into()))
        .await
        .unwrap();
    let err_raw = tokio::time::timeout(Duration::from_secs(2), client_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(err_bytes) = err_raw else {
        panic!("expected binary error");
    };
    let err_frame = RelayFrame::decode(&err_bytes, 65536).unwrap();
    assert_eq!(err_frame.op, RelayOp::Error);
    assert_eq!(
        RelayFrame::parse_error(&err_frame.payload).unwrap().0,
        RelayErrorCode::ProtocolError
    );

    // 2. Watch `slot_a` -> immediately emits Offline.
    let watch = RelayFrame::watch_slots(&[slot_a])
        .unwrap()
        .encode(65536)
        .unwrap();
    client_ws.send(Message::Binary(watch.into())).await.unwrap();
    async fn recv_status(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> (String, RelaySlotState, u64) {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("status timeout")
            .expect("status stream")
            .expect("status ok");
        let Message::Binary(b) = msg else {
            panic!("expected binary SlotStatus, got {msg:?}");
        };
        let frame = RelayFrame::decode(&b, 65536).expect("decode");
        assert_eq!(frame.stream_id, 0);
        assert_eq!(frame.op, RelayOp::SlotStatus);
        RelayFrame::parse_slot_status(&frame.payload).expect("parse status")
    }

    let (s0, st0, _) = recv_status(&mut client_ws).await;
    assert_eq!(s0, slot_a);
    assert_eq!(st0, RelaySlotState::Offline);

    // 3. Daemon registers `slot_a` -> watcher receives live `Online`!
    let daemon_url = srv.ws_url(&format!("/v1/relay/daemon/{slot_a}/ws"));
    let (mut daemon_ws, _) = tokio_tungstenite::connect_async(&daemon_url)
        .await
        .expect("daemon ws");
    let d_auth = RelayFrame::auth(&RelayAuthFrame::with_slot_claim(claim_a))
        .unwrap()
        .encode(65536)
        .unwrap();
    daemon_ws
        .send(Message::Binary(d_auth.into()))
        .await
        .unwrap();

    let (s1, st1, _) = recv_status(&mut client_ws).await;
    assert_eq!(s1, slot_a);
    assert_eq!(st1, RelaySlotState::Online);

    // 4. Daemon sends `RelayOp::Goodbye(Sleeping)` then closes WS -> watcher receives
    //    `GracefulSleep` and state stays `GracefulSleep` (not overwritten by Offline)!
    clock.advance_ms(500);
    let goodbye_sleep = RelayFrame::goodbye(RelayGoodbyeReason::Sleeping)
        .encode(65536)
        .unwrap();
    daemon_ws
        .send(Message::Binary(goodbye_sleep.into()))
        .await
        .unwrap();
    let _ = daemon_ws.close(None).await;

    let (s2, st2, ts2) = recv_status(&mut client_ws).await;
    assert_eq!(s2, slot_a);
    assert_eq!(st2, RelaySlotState::GracefulSleep);
    assert_eq!(ts2, clock.now_ms());

    // Re-watching confirms state remained `GracefulSleep` after daemon socket closed!
    let rewatch = RelayFrame::watch_slots(&[slot_a])
        .unwrap()
        .encode(65536)
        .unwrap();
    client_ws
        .send(Message::Binary(rewatch.into()))
        .await
        .unwrap();
    let (_, st_preserved, _) = recv_status(&mut client_ws).await;
    assert_eq!(st_preserved, RelaySlotState::GracefulSleep);

    // 5. Daemon reconnects -> `Online`, then drops ungracefully -> `Offline`!
    let (mut daemon_ws2, _) = tokio_tungstenite::connect_async(&daemon_url)
        .await
        .expect("daemon ws 2");
    let d_auth2 = RelayFrame::auth(&RelayAuthFrame::with_slot_claim(claim_a))
        .unwrap()
        .encode(65536)
        .unwrap();
    daemon_ws2
        .send(Message::Binary(d_auth2.into()))
        .await
        .unwrap();
    let (_, st3, _) = recv_status(&mut client_ws).await;
    assert_eq!(st3, RelaySlotState::Online);

    drop(daemon_ws2);
    let (_, st4, _) = recv_status(&mut client_ws).await;
    assert_eq!(st4, RelaySlotState::Offline);

    srv.shutdown().await;
}

#[tokio::test]
async fn review_wave1_must_fix_regressions() {
    let now = 1_750_000_000_000u64;
    let clock = Arc::new(ManualClock::new(now));
    let mut rng = ChaCha20Rng::seed_from_u64(77);

    // MUST-FIX #1: `SpentPowCache` MUST fail closed (`RateLimited`) when saturated rather than
    // evicting unexpired high-difficulty nonces!
    {
        let mut cache = SpentPowCache::new(2);
        let k1 = SpentPowKey {
            ts_ms: now,
            nonce: "1".to_owned(),
            method: "POST".to_owned(),
            path: "/v1/mailbox/a".to_owned(),
            body_sha256: "aa".repeat(32),
        };
        let k2 = SpentPowKey {
            ts_ms: now,
            nonce: "2".to_owned(),
            method: "GET".to_owned(),
            path: "/v1/mailbox/b/poll".to_owned(),
            body_sha256: "bb".repeat(32),
        };
        let k3 = SpentPowKey {
            ts_ms: now,
            nonce: "3".to_owned(),
            method: "GET".to_owned(),
            path: "/v1/mailbox/c/poll".to_owned(),
            body_sha256: "cc".repeat(32),
        };
        cache.check_and_spend(k1.clone(), 60_000, now).unwrap();
        cache.check_and_spend(k2, 60_000, now).unwrap();
        assert!(
            matches!(
                cache.check_and_spend(k3.clone(), 60_000, now),
                Err(CoordError::RateLimited)
            ),
            "saturated SpentPowCache MUST fail closed instead of evicting unexpired nonces"
        );
        // k1 MUST STILL be present and rejected as a replay!
        assert!(matches!(
            cache.check_and_spend(k1, 60_000, now),
            Err(CoordError::InvalidPow(_))
        ));
        // Once expired, k3 succeeds cleanly.
        cache
            .check_and_spend(k3, 60_000, now + 60_001)
            .expect("after expiry cache accepts new nonces");
    }

    // MUST-FIX #2: Mailbox per-client quota bypasses closed:
    // (a) waiter-only `poll_with_waiter_for_client` & `subscribe_ws_for_client` enforce `max_mailboxes_per_client`,
    // (b) 2-IP cross-push cannot bypass `max_bytes_per_client`,
    // (c) unowned / restored bucket enforces `max_mailboxes_per_client` AND does not undercount
    //     `self_evict_bytes` when evicting restored envelopes.
    {
        let alice = Ed25519KeyPair::from_secret_bytes(&[0x51; 32]);
        let key = [0x52; 32];
        let tmp_mbox = tempfile::tempdir().unwrap();
        let store_path = tmp_mbox.path().join("mbox.json");

        let limits = MailboxLimits {
            max_envelopes_per_mailbox: 2,
            max_bytes_per_mailbox: 16 * 1024,
            max_mailboxes: 16,
            max_total_bytes: 32 * 1024,
            max_envelope_bytes: 4 * 1024,
            max_ttl_ms: 120_000,
            default_ttl_ms: 60_000,
            max_mailboxes_per_client: 1,
            max_bytes_per_client: 2200,
        };
        let mut store = MailboxStore::open(limits.clone(), Some(store_path.clone()), now).unwrap();
        let m1 = derive_blinded_mailbox_id(&key, "m1");
        let m2 = derive_blinded_mailbox_id(&key, "m2");
        let m3 = derive_blinded_mailbox_id(&key, "m3");

        // (a) Waiter-only long-poll allocates m1 for IP-A; second waiter-only long-poll or WS
        // subscribe for IP-A on m2 MUST fail closed with QuotaExceeded!
        let (_resp, _notify) = store
            .poll_with_waiter_for_client(&m1, 0, now, true, Some("198.51.100.1"))
            .expect("first waiter bucket for IP-A");
        assert!(matches!(
            store.poll_with_waiter_for_client(&m2, 0, now, true, Some("198.51.100.1")),
            Err(CoordError::QuotaExceeded(_))
        ));
        assert!(matches!(
            store.subscribe_ws_for_client(&m2, 0, now, Some("198.51.100.1")),
            Err(CoordError::QuotaExceeded(_))
        ));

        // (b) IP-B owns m2 and pushes one envelope (~1.5 KiB); IP-B attempting a second push
        // into IP-A's m1 MUST hit IP-B's `max_bytes_per_client` (no 2-IP cross-push bypass!).
        let env_b1 = seal_mailbox_envelope(
            &m2,
            alice.peer_id(),
            &alice,
            &key,
            1,
            None,
            MailboxPayloadKind::SyncWakeup,
            &[b'B'; 200],
            now,
            now + 60_000,
            &mut rng,
        )
        .unwrap();
        store
            .push_with_context(&m2, env_b1, now, Some("198.51.100.2"), None)
            .expect("IP-B first push");
        let env_b2 = seal_mailbox_envelope(
            &m1,
            alice.peer_id(),
            &alice,
            &key,
            1,
            None,
            MailboxPayloadKind::SyncWakeup,
            &[b'B'; 200],
            now + 1,
            now + 60_000,
            &mut rng,
        )
        .unwrap();
        assert!(
            matches!(
                store.push_with_context(&m1, env_b2, now + 1, Some("198.51.100.2"), None),
                Err(CoordError::QuotaExceeded(_))
            ),
            "2-IP cross-push MUST be charged to pushing client_key"
        );

        // (c) Reload from disk (m2 has `owner_client_key == None`, 1 restored envelope with
        // `sender_client_key == None`): IP-C allocates m3 (hits max_mailboxes_per_client=1),
        // then trying to push to unowned restored m2 MUST fail closed on max_mailboxes_per_client!
        let mut reloaded = MailboxStore::open(limits, Some(store_path), now + 2).unwrap();
        let env_c1 = seal_mailbox_envelope(
            &m3,
            alice.peer_id(),
            &alice,
            &key,
            1,
            None,
            MailboxPayloadKind::SyncWakeup,
            &[b'C'; 200],
            now + 2,
            now + 60_000,
            &mut rng,
        )
        .unwrap();
        reloaded
            .push_with_context(&m3, env_c1, now + 2, Some("198.51.100.3"), None)
            .expect("IP-C owns m3");
        let env_c2 = seal_mailbox_envelope(
            &m2,
            alice.peer_id(),
            &alice,
            &key,
            1,
            None,
            MailboxPayloadKind::SyncWakeup,
            &[b'C'; 200],
            now + 3,
            now + 60_000,
            &mut rng,
        )
        .unwrap();
        assert!(
            matches!(
                reloaded.push_with_context(&m2, env_c2, now + 3, Some("198.51.100.3"), None),
                Err(CoordError::QuotaExceeded(_))
            ),
            "claiming unowned restored bucket MUST enforce max_mailboxes_per_client"
        );
    }

    // MUST-FIX #3: Pre-auth oversized WebSocket frame (> 64 KiB) on `/v1/mailbox/{id}/ws` MUST be
    // rejected promptly by the bounded `WebSocketConfig` (never 64 MiB default!).
    {
        let token = "ws-bounded-frame-secret";
        let srv = CoordServerHandle::bind(
            CoordServerConfig {
                hosting_mode: HostingMode::Private(PrivateModeConfig::with_token(token)),
                ..CoordServerConfig::default()
            },
            Arc::clone(&clock) as _,
        )
        .await
        .expect("bind ws test server");
        let mbox = derive_blinded_mailbox_id(&[0x33; 32], "ws-bound");
        let url = format!("{}/v1/mailbox/{mbox}/ws?after_seq=0", srv.ws_url(""));
        let (mut ws, _) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("connect mailbox ws");
        // Send a 128 KiB pre-auth frame (> 64 KiB cap) -> server MUST close the socket immediately!
        let oversized = vec![b'A'; 128 * 1024];
        let _ = ws.send(Message::Binary(oversized.into())).await;
        let next_frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("server must close promptly on oversized pre-auth frame");
        assert!(
            matches!(
                next_frame,
                None | Some(Ok(Message::Close(_))) | Some(Err(_))
            ),
            "oversized pre-auth WS frame MUST close connection, got: {next_frame:?}"
        );
        srv.shutdown().await;
    }

    // MUST-FIX #4: `SnapshotStore::prune_expired` expires entire slot when `base_snapshot` expires
    // AND prunes expired deltas consistently.
    {
        let writer = Ed25519KeyPair::from_secret_bytes(&[0x61; 32]);
        let enc_key = [0x62; 32];
        let slot_id = "61616161616161616161616161616161";
        let claim_hash = sha256(b"claim-exp");
        let max_ct = 64 * 1024;
        let mut store = SnapshotStore::open(SnapshotLimits::default(), None, now).unwrap();

        let base = seal_snapshot_record(
            slot_id,
            1,
            None,
            now + 10_000,
            &writer,
            &enc_key,
            b"short-lived-base",
            max_ct,
            &mut rng,
        )
        .unwrap();
        let d2 = seal_snapshot_record(
            slot_id,
            2,
            Some(base.head_hash_hex.clone()),
            now + 5_000,
            &writer,
            &enc_key,
            b"even-shorter-delta",
            max_ct,
            &mut rng,
        )
        .unwrap();
        store
            .put_snapshot(slot_id, claim_hash, base.clone(), now)
            .unwrap();
        store.push_delta(slot_id, claim_hash, d2, now).unwrap();

        // At now + 5_001, delta 2 expired while base 1 is still live -> head MUST roll cleanly
        // to unexpired base 1 and deltas MUST be empty!
        let state_mid = store
            .get_state(slot_id, 0, None, now + 5_001)
            .unwrap()
            .unwrap();
        assert_eq!(state_mid.head.causal_seq, 1);
        assert!(state_mid.deltas.is_empty());

        // Add a longer-lived delta 2 (expires at now + 30_000) while base expires at now + 10_000:
        // once base expires at now + 10_001, the ENTIRE slot MUST expire (never serve expired base!).
        let d2_long = seal_snapshot_record(
            slot_id,
            2,
            Some(base.head_hash_hex.clone()),
            now + 30_000,
            &writer,
            &enc_key,
            b"longer-delta",
            max_ct,
            &mut rng,
        )
        .unwrap();
        store
            .push_delta(slot_id, claim_hash, d2_long, now + 5_002)
            .unwrap();
        assert!(matches!(
            store.get_state(slot_id, 0, None, now + 10_001),
            Err(CoordError::NotFound)
        ));
        assert_eq!(store.slot_count(), 0);
        assert_eq!(store.total_bytes(), 0);
    }

    // MUST-FIX #5: `MultiCoordClient` resilience:
    // (a) Single bad/wrong-writer coordinator in `get_sealed_directory` and `batch_get_sealed_directory`
    //     fails over cleanly to the healthy coordinator (no single-coord DoS!).
    // (b) Lagging secondary coordinator in `verify_snapshot_head_across_coords` does NOT trigger
    //     false `EpochRollback`.
    // (c) Stale coordinator's `304` does NOT mask a newer snapshot on the primary in `get_snapshot_state`!
    {
        let writer = Ed25519KeyPair::from_secret_bytes(&[0x71; 32]);
        let evil_writer = Ed25519KeyPair::from_secret_bytes(&[0x72; 32]);
        let enc_key = [0x73; 32];
        let max_ct = 64 * 1024;

        let srv_bad = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
            .await
            .unwrap();
        let srv_good = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
            .await
            .unwrap();
        let c_bad = CoordClient::new(
            srv_bad.base_url(),
            CoordAuth::<String>::None,
            Arc::clone(&clock) as _,
        );
        let c_good = CoordClient::new(
            srv_good.base_url(),
            CoordAuth::<String>::None,
            Arc::clone(&clock) as _,
        );

        // (a) Sealed Directory v2 failover when coordA holds a wrong-writer record.
        let bkey = blinded_directory_key(&writer.peer_id(), "salt-review");
        let bad_dir = seal_directory_record(
            &bkey,
            10,
            now + 60_000,
            &evil_writer,
            &enc_key,
            b"evil-payload",
            &mut rng,
        )
        .unwrap();
        let good_dir = seal_directory_record(
            &bkey,
            2,
            now + 60_000,
            &writer,
            &enc_key,
            b"honest-payload",
            &mut rng,
        )
        .unwrap();
        c_bad
            .put_sealed_directory(&bkey, &bad_dir)
            .await
            .expect("put bad dir");
        c_good
            .put_sealed_directory(&bkey, &good_dir)
            .await
            .expect("put good dir");

        let multi = MultiCoordClient::new(vec![c_bad.clone(), c_good.clone()]).unwrap();
        let mut dir_tracker = SealedDirectoryTracker::new();
        let got = multi
            .get_sealed_directory(&bkey, Some(&writer.public_key_hex()), &mut dir_tracker)
            .await
            .expect("MUST fail over past wrong-writer coordA to honest coordB");
        assert_eq!(got.epoch, 2);
        assert_eq!(got.writer_pubkey_hex, writer.public_key_hex());

        let mut expected_writers = BTreeMap::new();
        expected_writers.insert(bkey.clone(), writer.public_key_hex());
        let batch = multi
            .batch_get_sealed_directory(
                std::slice::from_ref(&bkey),
                &expected_writers,
                &mut dir_tracker,
            )
            .await
            .expect("batch MUST fail over past wrong-writer coordA to honest coordB");
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[&bkey].epoch, 2);

        // (b) & (c) Lagging secondary (`srv_bad` at seq 1, `srv_good` at seq 2) with caller passing
        // `if_none_match = Some(seq1.head_hash_hex)` MUST NOT return false `EpochRollback` and
        // MUST NOT short-circuit with stale `304` — MUST fetch seq 2 from `srv_good`!
        let slot_id = "71717171717171717171717171717171";
        let claim = "multi-lag-claim-token-01";
        let snap1 = seal_snapshot_record(
            slot_id,
            1,
            None,
            now + 60_000,
            &writer,
            &enc_key,
            b"snap-v1",
            max_ct,
            &mut rng,
        )
        .unwrap();
        let snap2 = seal_snapshot_record(
            slot_id,
            2,
            Some(snap1.head_hash_hex.clone()),
            now + 60_000,
            &writer,
            &enc_key,
            b"snap-v2",
            max_ct,
            &mut rng,
        )
        .unwrap();
        c_bad.put_snapshot(slot_id, claim, &snap1).await.unwrap();
        c_good.put_snapshot(slot_id, claim, &snap1).await.unwrap();
        c_good.put_snapshot(slot_id, claim, &snap2).await.unwrap();

        let mut snap_tracker = SnapshotHeadTracker::new();
        // Pre-seed tracker at seq 2 so `c_bad` (seq 1) is strictly behind tracker.last_seen_seq!
        snap_tracker
            .verify_and_record(
                &snap2.to_head(),
                slot_id,
                Some(&writer.public_key_hex()),
                now,
            )
            .unwrap();
        // Must NOT trigger false EpochRollback from lagging secondary `c_bad`!
        let verified_head = multi
            .verify_snapshot_head_across_coords(
                slot_id,
                Some(&writer.public_key_hex()),
                &mut snap_tracker,
            )
            .await
            .expect("lagging secondary must NOT cause false EpochRollback");
        assert_eq!(verified_head.causal_seq, 2);

        // Passing `if_none_match = Some(snap1.head_hash_hex)` when `c_bad` is first in list:
        // MUST NOT accept `c_bad`'s stale 304 — MUST return seq 2 from `c_good`!
        let fetched = multi
            .get_snapshot_state(
                slot_id,
                0,
                Some(&snap1.head_hash_hex),
                Some(&writer.public_key_hex()),
                &mut snap_tracker,
            )
            .await
            .expect("get_snapshot_state across lagging + fresh coords")
            .expect("stale coord 304 MUST NOT mask newer seq 2 on fresh coord");
        assert_eq!(fetched.head.causal_seq, 2);
        assert_eq!(fetched.head.head_hash_hex, snap2.head_hash_hex);

        // Passing `if_none_match = Some(snap2.head_hash_hex)` DOES return `Ok(None)` (`304`).
        let up_to_date = multi
            .get_snapshot_state(
                slot_id,
                0,
                Some(&snap2.head_hash_hex),
                Some(&writer.public_key_hex()),
                &mut snap_tracker,
            )
            .await
            .expect("up-to-date 304");
        assert!(up_to_date.is_none());

        srv_bad.shutdown().await;
        srv_good.shutdown().await;
    }
}
