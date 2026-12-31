//! Wave 3 integration & adversarial security tests for `trustless-coord` (ADR 0029):
//! - Human-typable short pair code (`K7M-4P2` / `ABCD-1234`) E2E roundtrip + 3-attempt burn (`410 Gone`)
//! - `STREAM`-chunked E2EE `/v1/blobs/*` upload/download/delete, claim-token hijack rejection,
//!   path-traversal rejection, strict per-client quota isolation (zero cross-tenant eviction),
//!   body-size-tiered PoW + replay protection in `Open` mode, HTTP security headers, and
//!   pure-filesystem persistence across restart.

use std::sync::Arc;
use std::time::Duration;

use mesh_crypto::{
    BLOB_ID_LEN, BLOB_KEY_LEN, BLOB_NONCE_PREFIX_LEN, Clock, Ed25519KeyPair, X25519KeyPair,
    Zeroizing, reconstruct_blob_chunks, seal_blob_chunks,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use trustless_coord::auth::CoordAuth;
use trustless_coord::config::{BlobLimits, CoordServerConfig, HostingMode, OpenModeConfig};
use trustless_coord::error::CoordError;
use trustless_coord::pairing::derive_short_pair_code_binding;
use trustless_coord::{CoordClient, CoordServerHandle, ManualClock, MultiCoordClient};

#[tokio::test]
async fn short_code_spake2_roundtrip_and_three_attempt_burn_410_gone() {
    let clock = Arc::new(ManualClock::new(1_760_000_000_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    };
    let server = CoordServerHandle::bind(cfg, clock.clone())
        .await
        .expect("bind coord");
    let base_url = format!("http://{}", server.local_addr());

    let client = CoordClient::new(base_url, CoordAuth::<String>::None, clock.clone());
    let mut rng = StdRng::seed_from_u64(42);

    // 1. E2E short code `K7M-4P2` roundtrip between host and joiner.
    let host_kp = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
    let joiner_kp = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
    let host_x = X25519KeyPair::from_secret_bytes([0x12; 32]);
    let joiner_x = X25519KeyPair::from_secret_bytes([0x23; 32]);

    let (binding, host_spake, slot_resp) = client
        .create_short_code_pair_slot("K7M-4P2", Some(60_000), &mut rng)
        .await
        .expect("create short code slot");
    assert_eq!(slot_resp.slot_id, binding.slot_id);
    assert_eq!(slot_resp.max_attempts, 3);

    let host_client = client.clone();
    let host_slot_id = binding.slot_id.clone();
    let host_node_id = host_kp.peer_id();
    let expected_host_peer = host_node_id.clone();
    let host_x_pub = host_x.public_key_hex();
    let host_task = tokio::spawn(async move {
        let mut h_rng = StdRng::seed_from_u64(43);
        let poll = host_client
            .poll_pair_slot_expect(&host_slot_id, 5_000, Some("joiner_confirm"))
            .await?;
        host_client
            .host_process_attempt(
                &host_slot_id,
                poll.active_attempt_id.as_deref().unwrap(),
                &host_spake,
                poll.joiner_p_b_b64.as_deref().unwrap(),
                poll.joiner_confirm.as_ref().unwrap(),
                host_node_id,
                &host_kp,
                &host_x_pub,
                &mut h_rng,
            )
            .await
    });

    let mut j_rng = StdRng::seed_from_u64(44);
    let joiner_x_pub = joiner_x.public_key_hex();
    let (_attempt_id, joiner_keys, joiner_completed) = client
        .join_short_code_pair_attempt(
            "k7m 4p2",
            joiner_kp.peer_id(),
            &joiner_kp,
            &joiner_x_pub,
            5_000,
            &mut j_rng,
        )
        .await
        .expect("joiner short code roundtrip");
    let host_completed = host_task
        .await
        .expect("host task join")
        .expect("host short code roundtrip");
    assert_eq!(*joiner_keys.session_key, *host_completed.session_key);
    assert_eq!(joiner_completed.peer_proof.node_id, expected_host_peer);
    assert_eq!(host_completed.peer_proof.node_id, joiner_kp.peer_id());

    // 2. Wrong PIN half (`ABCD-9999` against `ABCD-1234`) burns slot permanently (`410 Gone`) after 3 failures!
    let host_kp2 = Ed25519KeyPair::from_secret_bytes(&[0x31; 32]);
    let joiner_kp2 = Ed25519KeyPair::from_secret_bytes(&[0x32; 32]);
    let (binding2, host_spake2, _) = client
        .create_short_code_pair_slot("ABCD-1234", Some(60_000), &mut rng)
        .await
        .expect("create 8-char short code slot");
    let wrong_binding = derive_short_pair_code_binding("ABCD-9999").unwrap();
    // Same lookup prefix -> hits exact same slot_id while coordinator NEVER knows the PIN half!
    assert_eq!(binding2.slot_id, wrong_binding.slot_id);
    assert_ne!(
        binding2.spake2_pin.as_str(),
        wrong_binding.spake2_pin.as_str()
    );

    let host_x_pub2 = host_x.public_key_hex();
    let joiner_x_pub2 = joiner_x.public_key_hex();
    for attempt_idx in 0..3u64 {
        let hc = client.clone();
        let slot_id = binding2.slot_id.clone();
        let h_node = host_kp2.peer_id();
        let h_kp = Ed25519KeyPair::from_secret_bytes(&[0x31; 32]);
        let hs = &host_spake2;
        let jc = client.clone();
        let j_node = joiner_kp2.peer_id();
        let j_kp = Ed25519KeyPair::from_secret_bytes(&[0x32; 32]);
        let mut h_rng = StdRng::seed_from_u64(100 + attempt_idx);
        let mut j_rng = StdRng::seed_from_u64(200 + attempt_idx);
        let hx = host_x_pub2.as_str();
        let jx = joiner_x_pub2.as_str();

        let host_fut = async {
            let poll = hc
                .poll_pair_slot_expect(&slot_id, 3_000, Some("joiner_confirm"))
                .await?;
            hc.host_process_attempt(
                &slot_id,
                poll.active_attempt_id.as_deref().unwrap(),
                hs,
                poll.joiner_p_b_b64.as_deref().unwrap(),
                poll.joiner_confirm.as_ref().unwrap(),
                h_node,
                &h_kp,
                hx,
                &mut h_rng,
            )
            .await
        };
        let joiner_fut =
            jc.join_short_code_pair_attempt("ABCD-9999", j_node, &j_kp, jx, 3_000, &mut j_rng);

        let (h_res, j_res) = tokio::join!(host_fut, joiner_fut);
        if attempt_idx < 2 {
            assert!(
                matches!(h_res, Err(CoordError::KeyConfirmationFailed)),
                "attempt {attempt_idx} host should reject wrong PIN: {h_res:?}"
            );
        } else {
            assert!(
                matches!(h_res, Err(CoordError::SlotBurned)),
                "3rd failed attempt host must immediately burn slot (410 Gone): {h_res:?}"
            );
        }
        assert!(
            matches!(
                j_res,
                Err(CoordError::KeyConfirmationFailed | CoordError::SlotBurned)
            ),
            "attempt {attempt_idx} joiner should reject wrong PIN: {j_res:?}"
        );
    }

    // 4th attempt MUST fail closed with permanent `410 Gone` (`CoordError::SlotBurned`)!
    let mut j_rng = StdRng::seed_from_u64(999);
    let burned = client
        .join_short_code_pair_attempt(
            "ABCD-1234",
            joiner_kp2.peer_id(),
            &joiner_kp2,
            &joiner_x_pub2,
            1_000,
            &mut j_rng,
        )
        .await;
    assert!(
        matches!(burned, Err(CoordError::SlotBurned)),
        "4th attempt after 3 failures must return 410 Gone SlotBurned, got: {burned:?}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn stream_blobs_http_e2e_claim_hijack_path_traversal_pow_headers_quota_and_persistence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(1_760_000_000_000));
    let cfg = CoordServerConfig {
        blob_storage_dir: Some(tmp.path().to_path_buf()),
        blob_limits: BlobLimits {
            max_chunk_bytes: 4 * 1024,
            max_chunks_per_blob: 8,
            max_blobs_per_client: 1,
            max_bytes_per_client: 8 * 1024,
            max_total_bytes: 16 * 1024,
            max_ttl_ms: 3_600_000,
        },
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 8,
            pow_large_body_threshold_bytes: 2 * 1024,
            pow_large_body_extra_bits: 4,
            pow_ttl_ms: 60_000,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    };
    let server = CoordServerHandle::bind(cfg.clone(), clock.clone())
        .await
        .expect("bind coord");
    let base_url = format!("http://{}", server.local_addr());

    // 1. Open mode body-size-tiered PoW enforcement: client WITHOUT PoW is rejected with 403!
    let no_pow_client =
        CoordClient::new(base_url.clone(), CoordAuth::<String>::None, clock.clone());
    let key = Zeroizing::new([0x55u8; BLOB_KEY_LEN]);
    let nonce_prefix = [0x66u8; BLOB_NONCE_PREFIX_LEN];
    let blob_id = [0x77u8; BLOB_ID_LEN];
    let plaintext = b"STREAM-chunked E2EE artifact payload! ".repeat(120); // ~4560 bytes (> 2 KiB threshold!)
    let expires_at_ms = clock.now_ms() + 600_000;
    let (meta, chunks) = seal_blob_chunks(
        &key,
        &nonce_prefix,
        &blob_id,
        1_500,
        expires_at_ms,
        &plaintext,
    )
    .unwrap();
    assert!(meta.total_chunks >= 3);

    let err_no_pow = no_pow_client
        .put_blob_chunk(
            &meta.blob_slot_id,
            0,
            meta.total_chunks,
            expires_at_ms,
            "claim-owner-secret-token",
            chunks[0].clone(),
        )
        .await
        .expect_err("PUT /v1/blobs without PoW must fail closed");
    assert!(matches!(err_no_pow, CoordError::InvalidPow(_)));

    // 2. Client with automatic body-size-tiered PoW succeeds across all chunks!
    let pow_auth = CoordAuth::<String>::PowTiered {
        base_difficulty_bits: 8,
        large_body_threshold_bytes: 2 * 1024,
        large_body_extra_bits: 4,
    };
    let owner_client = CoordClient::new(base_url.clone(), pow_auth.clone(), clock.clone());
    let multi = MultiCoordClient::new(vec![owner_client.clone()]).unwrap();

    for (idx, chunk) in chunks.iter().enumerate() {
        let resp = multi
            .put_blob_chunk(
                &meta.blob_slot_id,
                idx as u32,
                meta.total_chunks,
                expires_at_ms,
                "claim-owner-secret-token",
                chunk,
            )
            .await
            .expect("upload chunk with tiered PoW");
        assert_eq!(resp.index, idx as u32);
        assert_eq!(resp.stored_bytes, chunk.len());
    }

    // 3. Attacker with wrong claim token cannot overwrite chunk > 0 OR DELETE blob!
    let hijack_put = owner_client
        .put_blob_chunk(
            &meta.blob_slot_id,
            1,
            meta.total_chunks,
            expires_at_ms,
            "wrong-claim-token",
            chunks[1].clone(),
        )
        .await;
    assert!(matches!(hijack_put, Err(CoordError::Unauthorized(_))));

    let hijack_del = owner_client
        .delete_blob(&meta.blob_slot_id, "wrong-claim-token")
        .await;
    assert!(matches!(hijack_del, Err(CoordError::Unauthorized(_))));

    // 4. Raw HTTP check: path-traversal slot IDs fail closed AND GET returns strict cache/nosniff headers!
    let raw_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let trav_resp = raw_http
        .get(format!("{base_url}/v1/blobs/..%2Fetc%2Fpasswd/chunks/0"))
        .send()
        .await
        .unwrap();
    assert!(!trav_resp.status().is_success());

    // Fetch chunk 0 via CoordClient + verify security headers via raw GET with valid PoW.
    let mut fetched_chunks = Vec::new();
    for idx in 0..meta.total_chunks {
        let bytes = multi
            .get_blob_chunk(&meta.blob_slot_id, idx)
            .await
            .expect("fetch chunk");
        fetched_chunks.push(bytes);
    }
    let recovered = reconstruct_blob_chunks(
        &key,
        &nonce_prefix,
        &meta.blob_slot_id,
        meta.total_chunks,
        expires_at_ms,
        &meta.plaintext_sha256,
        &fetched_chunks,
    )
    .expect("reconstruct and verify AEAD + SHA-256");
    assert_eq!(recovered, plaintext);

    // Verify GET security headers (`Cache-Control: private, max-age=3600`, `X-Content-Type-Options: nosniff`)
    // AND verify SpentPowCache rejects replaying the exact same PoW header!
    clock.advance_ms(10);
    let get_path = format!("/v1/blobs/{}/chunks/0", meta.blob_slot_id);
    let pow_hdr =
        trustless_coord::auth::solve_pow("GET", &get_path, b"", clock.now_ms(), 8).unwrap();
    let hdr_resp = raw_http
        .get(format!("{base_url}{get_path}"))
        .header(trustless_coord::auth::HEADER_POW, pow_hdr.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(hdr_resp.status(), reqwest::StatusCode::OK);
    // Replaying the exact same PoW header MUST fail closed with 403 Forbidden!
    let replay_resp = raw_http
        .get(format!("{base_url}{get_path}"))
        .header(trustless_coord::auth::HEADER_POW, pow_hdr.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        hdr_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("private, max-age=3600")
    );
    assert_eq!(
        hdr_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // 5. Per-client quota exceeded (`max_blobs_per_client = 1`): 2nd blob fails closed with QuotaExceeded
    //    and MUST NOT evict the 1st blob!
    let (meta2, chunks2) = seal_blob_chunks(
        &Zeroizing::new([0x88u8; BLOB_KEY_LEN]),
        &[0x99u8; BLOB_NONCE_PREFIX_LEN],
        &[0xAAu8; BLOB_ID_LEN],
        1_024,
        expires_at_ms,
        b"second blob exceeds quota",
    )
    .unwrap();
    clock.advance_ms(10);
    let quota_err = owner_client
        .put_blob_chunk(
            &meta2.blob_slot_id,
            0,
            meta2.total_chunks,
            expires_at_ms,
            "claim-second-tenant-secret",
            chunks2[0].clone(),
        )
        .await;
    assert!(
        matches!(quota_err, Err(CoordError::QuotaExceeded(_))),
        "expected QuotaExceeded, got: {quota_err:?}"
    );
    clock.advance_ms(10);
    assert_eq!(
        owner_client
            .get_blob_chunk(&meta.blob_slot_id, 0)
            .await
            .unwrap(),
        chunks[0]
    );

    // 6. Restart server over same `blob_storage_dir`: chunks & claim-token pinning persist cleanly!
    server.shutdown().await;
    let server2 = CoordServerHandle::bind(cfg, clock.clone())
        .await
        .expect("rebind coord");
    let base_url2 = format!("http://{}", server2.local_addr());
    let client2 = CoordClient::new(base_url2, pow_auth, clock.clone());
    assert_eq!(
        client2.get_blob_chunk(&meta.blob_slot_id, 2).await.unwrap(),
        chunks[2]
    );
    assert!(matches!(
        client2
            .delete_blob(&meta.blob_slot_id, "wrong-claim-token")
            .await,
        Err(CoordError::Unauthorized(_))
    ));
    let del_resp = client2
        .delete_blob(&meta.blob_slot_id, "claim-owner-secret-token")
        .await
        .expect("owner deletes blob");
    assert!(del_resp.deleted);
    assert!(matches!(
        client2.get_blob_chunk(&meta.blob_slot_id, 0).await,
        Err(CoordError::NotFound)
    ));

    server2.shutdown().await;
}
