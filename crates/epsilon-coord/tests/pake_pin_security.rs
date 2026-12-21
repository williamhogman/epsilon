//! Adversarial Suite 2: SPAKE2 over Ristretto255 + mobile short PIN security,
//! `#fragment`-only invite URI validation, 3-failed-attempt permanent slot burn (`410 Gone`),
//! active MITM tampering, short TTL expiry, and per-slot rate limits (ADR 0027).

use std::sync::Arc;

use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle,
    CreatePairSlotRequest, HostingMode, MAX_PAIR_ATTEMPTS, ManualClock, OpenModeConfig,
    PairConfirmAction, PairIdentityProof, PairInviteUri, PairRole, PairingLimits, PinFormat,
    SlotStatus, Spake2Host, Spake2Joiner, SubmitPairAttemptRequest, SubmitPairConfirmRequest,
    X25519KeyPair, canonicalize_pin, generate_mobile_pin, open_pair_confirm_frame,
    seal_pair_confirm_frame,
};
use epsilon_crypto::{Ed25519KeyPair, encode_base64};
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

async fn run_live_pairing_with_pin(host_pin: &str, joiner_pin: &str) {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let server = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let host_client = CoordClient::new(server.base_url(), CoordAuth::None, Arc::clone(&clock) as _);
    let joiner_client =
        CoordClient::new(server.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut rng = ChaCha20Rng::seed_from_u64(1001);
    let host_kp = Ed25519KeyPair::from_secret_bytes(&[0x61; 32]);
    let host_x = X25519KeyPair::generate(&mut rng);
    let joiner_kp = Ed25519KeyPair::from_secret_bytes(&[0x62; 32]);
    let joiner_x = X25519KeyPair::generate(&mut rng);

    let slot_id = "abcdef0123456789abcdef0123456789";
    let (host_pake, p_a) = Spake2Host::start(slot_id, host_pin, &mut rng).expect("host start");
    let created = host_client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_id.to_owned()),
            host_p_a_b64: encode_base64(&p_a),
            ttl_ms: Some(300_000),
        })
        .await
        .expect("create slot");
    assert_eq!(created.max_attempts, MAX_PAIR_ATTEMPTS);

    // Joiner submits pB + confirmation frame.
    let (joiner_pake, p_b) =
        Spake2Joiner::start(slot_id, joiner_pin, &mut rng).expect("joiner start");
    let att = joiner_client
        .submit_pair_attempt(
            slot_id,
            &SubmitPairAttemptRequest {
                joiner_p_b_b64: encode_base64(&p_b),
            },
        )
        .await
        .expect("submit attempt");
    let pa_bytes: [u8; 32] = epsilon_crypto::decode_base64(&att.host_p_a_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let joiner_keys = joiner_pake.finish(&pa_bytes).expect("joiner finish");
    let joiner_proof = PairIdentityProof::sign(
        PairRole::Joiner,
        joiner_kp.peer_id(),
        &joiner_kp,
        joiner_x.public_key_hex(),
        &joiner_keys.transcript_hash,
    );
    let joiner_frame = seal_pair_confirm_frame(
        slot_id,
        PairRole::Joiner,
        &joiner_keys,
        &joiner_proof,
        &mut rng,
    )
    .expect("seal joiner frame");
    joiner_client
        .submit_pair_confirm(
            slot_id,
            &SubmitPairConfirmRequest {
                attempt_id: att.attempt_id.clone(),
                role: PairRole::Joiner,
                action: PairConfirmAction::SubmitFrame {
                    frame: joiner_frame.clone(),
                },
            },
        )
        .await
        .expect("submit joiner confirm");

    // Host polls, verifies joiner proof, and posts host confirm frame.
    let poll = host_client.poll_pair_slot(slot_id, 0).await.expect("poll");
    let host_completed = host_client
        .host_process_attempt(
            slot_id,
            poll.active_attempt_id.as_deref().unwrap(),
            &host_pake,
            poll.joiner_p_b_b64.as_deref().unwrap(),
            poll.joiner_confirm.as_ref().unwrap(),
            host_kp.peer_id(),
            &host_kp,
            &host_x.public_key_hex(),
            &mut rng,
        )
        .await
        .expect("host verify");

    // Joiner polls host confirm frame and verifies host identity proof.
    let poll2 = joiner_client
        .poll_pair_slot(slot_id, 0)
        .await
        .expect("poll2");
    let host_proof = open_pair_confirm_frame(
        slot_id,
        PairRole::Host,
        &joiner_keys,
        poll2.host_confirm.as_ref().unwrap(),
    )
    .expect("joiner verify host");

    // Both sides derived identical 32-byte E2EE session_key and verified peer NodeIds.
    assert_eq!(
        host_completed.session_key.as_slice(),
        joiner_keys.session_key.as_slice()
    );
    assert_eq!(host_completed.peer_proof.node_id, joiner_kp.peer_id());
    assert_eq!(host_proof.node_id, host_kp.peer_id());

    server.shutdown().await;
}

#[tokio::test]
async fn mobile_short_pins_and_fragment_uri_pair_successfully_and_redact_secrets() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026);
    let p6 = generate_mobile_pin(PinFormat::Digits6, &mut rng);
    let p8 = generate_mobile_pin(PinFormat::Digits8, &mut rng);
    let pw = generate_mobile_pin(PinFormat::WordWordDigits, &mut rng);

    // 6-digit PIN typed without hyphen matches formatted PIN.
    run_live_pairing_with_pin(p6.as_str(), &p6.replace('-', "")).await;
    // 8-digit PIN typed with space matches formatted PIN.
    run_live_pairing_with_pin(p8.as_str(), &p8.replace('-', " ")).await;
    // `word-word-123` typed in uppercase matches lowercase PIN.
    run_live_pairing_with_pin(pw.as_str(), &pw.to_ascii_uppercase()).await;

    // `#fragment`-only invite URI roundtrip + secret redaction + fail-closed query rejection.
    let invite = PairInviteUri::new(
        "https://coord.example.test",
        "00112233445566778899aabbccddeeff",
        "cedar-maple-482",
    )
    .expect("uri");
    let formatted = invite.format_uri().expect("format");
    assert!(formatted.contains("#pin=cedar-maple-482"));
    assert!(!formatted.contains("?pin=") && !formatted.contains("&pin="));
    assert!(!format!("{invite:?}").contains("cedar-maple-482"));

    let parsed = PairInviteUri::parse_uri(&formatted).expect("parse");
    assert_eq!(parsed.slot_id, invite.slot_id);
    assert_eq!(parsed.pin.as_str(), "cedar-maple-482");

    // Reject secret in query string fail-closed.
    assert!(
        PairInviteUri::parse_uri(
            "eps://pair/v1?coord=https://coord.example.test&slot=00112233445566778899aabbccddeeff&pin=482917"
        )
        .is_err()
    );
    // Reject too-short numeric PIN.
    assert!(canonicalize_pin("12345").is_err());
}

#[tokio::test]
async fn hard_slot_burn_after_three_failed_pin_attempts_prevents_brute_force() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let server = CoordServerHandle::bind(open_no_pow_config(), Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let client = CoordClient::new(server.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut rng = ChaCha20Rng::seed_from_u64(3003);
    let host_kp = Ed25519KeyPair::from_secret_bytes(&[0x71; 32]);
    let host_x = X25519KeyPair::generate(&mut rng);
    let attacker_kp = Ed25519KeyPair::from_secret_bytes(&[0x72; 32]);
    let attacker_x = X25519KeyPair::generate(&mut rng);

    let slot_id = "11112222333344445555666677778888";
    let real_pin = "482-917";
    let (host_pake, p_a) = Spake2Host::start(slot_id, real_pin, &mut rng).expect("host");
    client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_id.to_owned()),
            host_p_a_b64: encode_base64(&p_a),
            ttl_ms: Some(300_000),
        })
        .await
        .expect("create");

    for (attempt_idx, wrong_pin) in ["000-001", "000-002", "000-003"].iter().enumerate() {
        let (bad_joiner, p_b) =
            Spake2Joiner::start(slot_id, wrong_pin, &mut rng).expect("bad joiner");
        let att = client
            .submit_pair_attempt(
                slot_id,
                &SubmitPairAttemptRequest {
                    joiner_p_b_b64: encode_base64(&p_b),
                },
            )
            .await
            .expect("attempt accepted up to 3");
        let pa_bytes: [u8; 32] = epsilon_crypto::decode_base64(&att.host_p_a_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let bad_keys = bad_joiner.finish(&pa_bytes).expect("finish");
        let proof = PairIdentityProof::sign(
            PairRole::Joiner,
            attacker_kp.peer_id(),
            &attacker_kp,
            attacker_x.public_key_hex(),
            &bad_keys.transcript_hash,
        );
        let frame = seal_pair_confirm_frame(slot_id, PairRole::Joiner, &bad_keys, &proof, &mut rng)
            .expect("seal");
        client
            .submit_pair_confirm(
                slot_id,
                &SubmitPairConfirmRequest {
                    attempt_id: att.attempt_id.clone(),
                    role: PairRole::Joiner,
                    action: PairConfirmAction::SubmitFrame {
                        frame: frame.clone(),
                    },
                },
            )
            .await
            .expect("submit frame");

        // Host verifies and rejects wrong PIN, reporting failure to broker.
        let res = client
            .host_process_attempt(
                slot_id,
                &att.attempt_id,
                &host_pake,
                &encode_base64(&p_b),
                &frame,
                host_kp.peer_id(),
                &host_kp,
                &host_x.public_key_hex(),
                &mut rng,
            )
            .await;

        if attempt_idx < 2 {
            assert!(
                matches!(res, Err(CoordError::KeyConfirmationFailed)),
                "attempt {} should fail confirmation: {res:?}",
                attempt_idx + 1
            );
        } else {
            // 3rd failed attempt PERMANENTLY burns the slot!
            assert!(
                matches!(res, Err(CoordError::SlotBurned)),
                "3rd failed attempt must burn slot, got: {res:?}"
            );
        }
    }

    // Even with the CORRECT PIN, all subsequent attempts and polls return 410 SlotBurned forever!
    let (_good_joiner, good_pb) =
        Spake2Joiner::start(slot_id, real_pin, &mut rng).expect("good joiner");
    assert!(matches!(
        client
            .submit_pair_attempt(
                slot_id,
                &SubmitPairAttemptRequest {
                    joiner_p_b_b64: encode_base64(&good_pb),
                },
            )
            .await,
        Err(CoordError::SlotBurned)
    ));
    assert!(matches!(
        client.poll_pair_slot(slot_id, 0).await,
        Err(CoordError::SlotBurned)
    ));

    server.shutdown().await;
}

#[tokio::test]
async fn active_mitm_invalid_pake_points_ttl_expiry_and_slot_rate_limit_fail_closed() {
    let mut rng = ChaCha20Rng::seed_from_u64(4004);
    let slot_id = "22223333444455556666777788889999";
    let pin = "cedar-maple-482";
    let (host, p_a) = Spake2Host::start(slot_id, pin, &mut rng).expect("host");
    let (joiner, p_b) = Spake2Joiner::start(slot_id, pin, &mut rng).expect("joiner");

    // 1. Identity point [0u8; 32] rejected fail-closed!
    assert!(matches!(
        host.derive_keys(&[0u8; 32]),
        Err(CoordError::InvalidPakePoint)
    ));

    // 2. Active MITM replacing pB with a random valid point breaks key confirmation.
    let (_mitm, mitm_pb) = Spake2Joiner::start(slot_id, "other-word-999", &mut rng).expect("mitm");
    let host_keys = host.derive_keys(&mitm_pb).expect("host keys with mitm_pb");
    let joiner_keys = joiner.finish(&p_a).expect("joiner keys");
    assert_ne!(
        host_keys.session_key.as_slice(),
        joiner_keys.session_key.as_slice()
    );

    let joiner_kp = Ed25519KeyPair::from_secret_bytes(&[0x73; 32]);
    let joiner_proof = PairIdentityProof::sign(
        PairRole::Joiner,
        joiner_kp.peer_id(),
        &joiner_kp,
        "aa".repeat(32),
        &joiner_keys.transcript_hash,
    );
    let frame = seal_pair_confirm_frame(
        slot_id,
        PairRole::Joiner,
        &joiner_keys,
        &joiner_proof,
        &mut rng,
    )
    .expect("seal");
    assert!(matches!(
        open_pair_confirm_frame(slot_id, PairRole::Joiner, &host_keys, &frame),
        Err(CoordError::KeyConfirmationFailed)
    ));

    // 3. Short TTL expiry + per-slot rate limit on server.
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut cfg = open_no_pow_config();
    cfg.pairing_limits = PairingLimits {
        per_slot_rate_capacity: 1,
        per_slot_rate_refill_per_sec: 0.0,
        ..PairingLimits::default()
    };
    let server = CoordServerHandle::bind(cfg, Arc::clone(&clock) as _)
        .await
        .expect("bind");
    let client = CoordClient::new(server.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let created = client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_id.to_owned()),
            host_p_a_b64: encode_base64(&p_a),
            ttl_ms: Some(10_000),
        })
        .await
        .expect("create");
    assert_eq!(
        client
            .poll_pair_slot(&created.slot_id, 0)
            .await
            .unwrap()
            .status,
        SlotStatus::Open
    );

    // First attempt consumes the single burst token; immediate second attempt hits 429 RateLimited.
    client
        .submit_pair_attempt(
            &created.slot_id,
            &SubmitPairAttemptRequest {
                joiner_p_b_b64: encode_base64(&p_b),
            },
        )
        .await
        .expect("first attempt");
    assert!(matches!(
        client
            .submit_pair_attempt(
                &created.slot_id,
                &SubmitPairAttemptRequest {
                    joiner_p_b_b64: encode_base64(&p_b),
                },
            )
            .await,
        Err(CoordError::RateLimited)
    ));

    // Advance clock past TTL -> 410 SlotExpired.
    clock.advance_ms(10_001);
    assert!(matches!(
        client.poll_pair_slot(&created.slot_id, 0).await,
        Err(CoordError::SlotExpired)
    ));

    server.shutdown().await;
}
