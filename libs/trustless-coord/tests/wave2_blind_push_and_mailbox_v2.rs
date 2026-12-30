//! Adversarial integration tests for ADR 0029 Wave 2 in `trustless-coord`:
//! - Tier A Blind Push Registry (`PUT/DELETE /v1/push/topics/{id}`, `POST .../trigger`),
//! - `GET /v1/info` `push_capabilities` advertisement (VAPID ES256 pubkey, APNs, WebhookRelay),
//! - Claim-token hijack rejection, unauthorized trigger rejection, per-topic rate-limiting &
//!   collapse-tag coalescing, `404`/`410 Gone` automatic target purge, per-client quota isolation,
//! - Mandatory SSRF & Web Push / WebhookRelay host allowlist fail-closed enforcement,
//! - Stateless 1st-party blind APNs forwarder (`[D89]`),
//! - `SealedMailboxEnvelopeV2` HTTP push/poll/head, `/v1/mailbox/{id}/ws` streaming, and persistence.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use http::HeaderMap;
use http::header::{AUTHORIZATION, HeaderValue};
use mesh_crypto::encoding::{encode_base64, sha256_hex};
use mesh_crypto::push::{
    VAPID_DEFAULT_EXP_SECS, VapidKeyPair, build_vapid_jwt, derive_mesh_push_secret,
    derive_push_aead_key, derive_push_collapse_tag, derive_push_topic_id, open_push_envelope,
    seal_push_envelope_with_nonce, verify_vapid_jwt,
};
use mesh_crypto::webauthn::encode_base64url_nopad;
use mesh_crypto::{Clock, ED25519_KEY_LEN, Ed25519KeyPair, Zeroizing};
use trustless_coord::{
    ApnsUpstream, BlindApnsForwardRequest, BlindApnsForwarder, BlindedHeadChainVerifier, CoordAuth,
    CoordClient, CoordError, CoordServerConfig, CoordServerHandle, DispatchOutcome, HostingMode,
    MailboxPayloadKind, ManualClock, MultiCoordClient, OpenModeConfig, PushConfig, PushDispatcher,
    PushLimits, PushTarget, PushType, PushUrgency, RegisterPushTopicRequest, TriggerPushRequest,
    open_mailbox_envelope_v2, seal_mailbox_envelope_v2, serve_blind_apns_forwarder_request,
    validate_push_target,
};

fn valid_p256dh_b64url() -> String {
    let mut pt = [0x11u8; 65];
    pt[0] = 0x04;
    encode_base64url_nopad(&pt)
}

fn valid_auth_b64url() -> String {
    encode_base64url_nopad(&[0x22u8; 16])
}

fn sample_web_push_target(endpoint: &str) -> PushTarget {
    PushTarget::WebPush {
        endpoint_url: endpoint.to_owned(),
        p256dh_b64url: valid_p256dh_b64url(),
        auth_b64url: valid_auth_b64url(),
    }
}

#[derive(Default)]
struct RecordingPushDispatcher {
    calls: Mutex<Vec<(String, PushTarget, TriggerPushRequest)>>,
    next_outcome: Mutex<Option<DispatchOutcome>>,
}

impl RecordingPushDispatcher {
    fn set_outcome(&self, outcome: DispatchOutcome) {
        *self.next_outcome.lock().unwrap() = Some(outcome);
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl PushDispatcher for RecordingPushDispatcher {
    fn dispatch<'a>(
        &'a self,
        topic_id: &'a str,
        target: &'a PushTarget,
        req: &'a TriggerPushRequest,
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>> {
        self.calls
            .lock()
            .unwrap()
            .push((topic_id.to_owned(), target.clone(), req.clone()));
        let outcome = self
            .next_outcome
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(DispatchOutcome::Delivered);
        Box::pin(async move { outcome })
    }
}

type RecordedApnsSend = (
    String,
    bool,
    String,
    u8,
    Option<String>,
    Option<u64>,
    Vec<u8>,
);

#[derive(Default)]
struct RecordingApnsUpstream {
    sent: Mutex<Vec<RecordedApnsSend>>,
    outcome: Mutex<Option<DispatchOutcome>>,
}

impl ApnsUpstream for RecordingApnsUpstream {
    fn send_apns<'a>(
        &'a self,
        device_token_hex: &'a str,
        sandbox: bool,
        apns_push_type: &'a str,
        apns_priority: u8,
        collapse_id: Option<&'a str>,
        expiration_epoch_secs: Option<u64>,
        payload_json: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>> {
        self.sent.lock().unwrap().push((
            device_token_hex.to_owned(),
            sandbox,
            apns_push_type.to_owned(),
            apns_priority,
            collapse_id.map(str::to_owned),
            expiration_epoch_secs,
            payload_json.to_vec(),
        ));
        let out = self
            .outcome
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(DispatchOutcome::Delivered);
        Box::pin(async move { out })
    }
}

#[test]
fn ssrf_and_push_target_host_allowlist_fail_closed() {
    let allowed_webhooks = vec!["https://push-gateway.example.invalid:8443".to_owned()];

    // Allowed WebPush hosts pass.
    for good in [
        "https://fcm.googleapis.com/fcm/send/token-1",
        "https://updates.push.services.mozilla.com/wpush/v2/token-2",
        "https://web.push.apple.com/QBS1234",
        "https://wns2-bl2p.notify.windows.com/w/?token=abc",
    ] {
        validate_push_target(&sample_web_push_target(good), &allowed_webhooks, false)
            .unwrap_or_else(|e| panic!("expected allowlisted WebPush host '{good}' to pass: {e}"));
    }

    // Loopback, RFC 1918, cloud metadata, IPv6 ULA, HTTP, and arbitrary external hosts MUST FAIL CLOSED!
    for bad in [
        "http://127.0.0.1:8080/push",
        "https://127.0.0.1/push",
        "https://[::1]/push",
        "https://localhost/push",
        "https://10.0.0.1/push",
        "https://192.168.1.50/push",
        "https://172.16.0.10/push",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fc00::1]/push",
        "https://[::ffff:169.254.169.254]/push",
        "https://evil.example.invalid/push",
        "https://evilpush.apple.com/token",
        "https://push.apple.com/token",
        "https://notify.windows.com/token",
        "http://fcm.googleapis.com/fcm/send/token",
        "https://user:pass@fcm.googleapis.com/fcm/send/token",
    ] {
        assert!(
            validate_push_target(&sample_web_push_target(bad), &allowed_webhooks, false).is_err(),
            "WebPush target '{bad}' MUST be rejected fail-closed!"
        );
    }

    // Even with allow_loopback=true (test-only), arbitrary external hosts & private IPs STILL fail closed!
    assert!(
        validate_push_target(
            &sample_web_push_target("https://evil.example.invalid/push"),
            &allowed_webhooks,
            true
        )
        .is_err()
    );
    assert!(
        validate_push_target(
            &sample_web_push_target("https://169.254.169.254/latest/meta-data/"),
            &allowed_webhooks,
            true
        )
        .is_err()
    );

    // WebhookRelay fails closed when allowlist is empty or origin mismatches, passes only on exact origin match!
    let relay_target = PushTarget::WebhookRelay {
        gateway_url: "https://push-gateway.example.invalid:8443/v1/apns/forward".to_owned(),
        opaque_routing_token: "a".repeat(64),
    };
    assert!(validate_push_target(&relay_target, &[], false).is_err());
    assert!(
        validate_push_target(
            &relay_target,
            &["https://other-gateway.example.invalid".to_owned()],
            false
        )
        .is_err()
    );
    assert!(
        validate_push_target(
            &relay_target,
            &["https://push-gateway.example.invalid:443".to_owned()],
            false
        )
        .is_err()
    );
    validate_push_target(&relay_target, &allowed_webhooks, false)
        .expect("exact operator-allowlisted WebhookRelay origin must pass");
}

#[tokio::test]
async fn tier_a_blind_push_registry_end_to_end_security_coalescing_ratelimit_purge_and_quotas() {
    let clock = Arc::new(ManualClock::new(1_750_000_000_000));
    let vapid_kp = VapidKeyPair::from_secret_bytes(&[0x33; 32]).expect("vapid key");
    let dispatcher = Arc::new(RecordingPushDispatcher::default());

    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            rate_limit_capacity: 1000,
            rate_limit_refill_per_sec: 1000.0,
            ..OpenModeConfig::default()
        }),
        push_limits: PushLimits {
            max_topics: 4,
            max_topics_per_client: 2,
            max_targets_per_topic: 2,
            max_ttl_ms: 60_000,
            default_ttl_ms: 30_000,
            max_ciphertext_bytes: 3 * 1024,
            trigger_burst_capacity: 2,
            trigger_refill_per_sec: 0.0, // zero refill so rate limit is deterministic
            coalesce_window_ms: 5_000,
        },
        push: PushConfig {
            vapid_secret_hex: Some(Zeroizing::new(hex::encode(*vapid_kp.secret_bytes()))),
            vapid_subject: Some("mailto:push@example.invalid".to_owned()),
            apns_gateway_available: false,
            allowed_webhook_relay_origins: vec!["https://apns-blind.example.invalid".to_owned()],
            webhook_relay_bearer_token: None,
            allow_loopback_push_targets: false,
        },
        ..CoordServerConfig::default()
    };

    let server = CoordServerHandle::bind_with_push_dispatcher(
        cfg,
        Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
        Arc::clone(&dispatcher) as Arc<dyn PushDispatcher>,
    )
    .await
    .expect("bind coord server");

    let client = CoordClient::new(
        server.base_url(),
        CoordAuth::<String>::Pow { difficulty_bits: 0 },
        Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
    );

    // 1. `/v1/info` advertises `push_capabilities` including VAPID ES256 pubkey and webhook_relay_available.
    let info = client.info().await.expect("get /v1/info");
    let caps = info
        .push_capabilities
        .expect("push_capabilities advertised");
    assert_eq!(
        caps.web_push_vapid_pubkey_b64url.as_deref(),
        Some(vapid_kp.public_key_b64url().as_str())
    );
    assert!(!caps.apns_gateway_available);
    assert!(caps.webhook_relay_available);

    // Also verify VAPID JWT signed with advertised key validates cleanly.
    let jwt = build_vapid_jwt(
        &vapid_kp,
        "https://fcm.googleapis.com",
        "mailto:push@example.invalid",
        clock.now_ms() / 1000,
        VAPID_DEFAULT_EXP_SECS,
    )
    .expect("build jwt");
    verify_vapid_jwt(
        &jwt,
        caps.web_push_vapid_pubkey_b64url.as_deref().unwrap(),
        "https://fcm.googleapis.com",
        clock.now_ms() / 1000 + 5,
    )
    .expect("verify advertised VAPID key");

    // 2. Derive blinded push keys + seal padded E2EE envelope.
    let push_secret = derive_mesh_push_secret(&[0x77; 32]);
    let topic_1 = derive_push_topic_id(&push_secret, "iphone-owner").expect("topic 1");
    let aead_key = derive_push_aead_key(&push_secret, "iphone-owner", 1).expect("aead key");
    let collapse_1 = derive_push_collapse_tag(&push_secret, &topic_1, "appr-1").expect("collapse");
    let collapse_2 = derive_push_collapse_tag(&push_secret, &topic_1, "appr-2").expect("collapse2");
    let collapse_3 = derive_push_collapse_tag(&push_secret, &topic_1, "appr-3").expect("collapse3");
    let daemon_kp = Ed25519KeyPair::from_secret_bytes(&[0x88; ED25519_KEY_LEN]);
    let attacker_kp = Ed25519KeyPair::from_secret_bytes(&[0x89; ED25519_KEY_LEN]);

    let claim_token = "claim-secret-device-0001";
    let trigger_secret = "trigger-secret-mesh-0001";
    let trigger_auth_hash = sha256_hex(trigger_secret.as_bytes());

    let reg_req = RegisterPushTopicRequest {
        target: sample_web_push_target("https://fcm.googleapis.com/fcm/send/sub-1"),
        trigger_auth_hash: trigger_auth_hash.clone(),
        ttl_ms: Some(999_999), // capped at max_ttl_ms (60_000)
    };
    let reg_resp = client
        .register_push_topic(&topic_1, claim_token, &reg_req)
        .await
        .expect("register topic 1");
    assert_eq!(reg_resp.target_count, 1);
    assert_eq!(reg_resp.expires_at_ms, clock.now_ms() + 60_000);

    // 3. Claim-token hijack on PUT and DELETE rejected fail-closed (`401 Unauthorized`).
    let hijack_put = client
        .register_push_topic(&topic_1, "attacker-claim-token-9999", &reg_req)
        .await
        .expect_err("hijack PUT must fail");
    assert!(matches!(hijack_put, CoordError::Unauthorized(_)));
    let hijack_del = client
        .unregister_push_topic(&topic_1, "attacker-claim-token-9999")
        .await
        .expect_err("hijack DELETE must fail");
    assert!(matches!(hijack_del, CoordError::Unauthorized(_)));

    // 4. SSRF target rejected via HTTP PUT too!
    let ssrf_req = RegisterPushTopicRequest {
        target: sample_web_push_target("https://169.254.169.254/latest/meta-data/"),
        trigger_auth_hash: trigger_auth_hash.clone(),
        ttl_ms: Some(30_000),
    };
    assert!(
        client
            .register_push_topic(&topic_1, claim_token, &ssrf_req)
            .await
            .is_err()
    );

    // 5. Unauthorized trigger secret rejected fail-closed (`401 Unauthorized`).
    let env = seal_push_envelope_with_nonce(
        &topic_1,
        1,
        clock.now_ms() + 30_000,
        &collapse_1,
        b"encrypted-alert-1",
        &aead_key,
        &daemon_kp,
        &[0x12; 12],
    )
    .expect("seal push envelope");
    let env_b64 = encode_base64(&serde_json::to_vec(&env).unwrap());

    let trig_1 = TriggerPushRequest {
        ciphertext_b64: Some(env_b64.clone()),
        collapse_tag_hex: Some(collapse_1.clone()),
        urgency: PushUrgency::High,
        push_type: PushType::Alert,
        ttl_secs: Some(300),
    };
    let bad_trig = client
        .trigger_push_topic(&topic_1, "wrong-trigger-secret-0000", &trig_1)
        .await
        .expect_err("unauthorized trigger must fail");
    assert!(matches!(bad_trig, CoordError::Unauthorized(_)));
    assert_eq!(dispatcher.call_count(), 0);

    // 6. Valid trigger dispatches once; repeated trigger with same `collapse_tag_hex` within
    //    `coalesce_window_ms` coalesces cleanly without burning upstream dispatch or tokens!
    let ok_1 = client
        .trigger_push_topic(&topic_1, trigger_secret, &trig_1)
        .await
        .expect("trigger 1");
    assert_eq!(ok_1.dispatched, 1);
    assert_eq!(ok_1.coalesced, 0);
    assert_eq!(dispatcher.call_count(), 1);

    // Verify end-to-end client open + forged coordinator alert rejection.
    let opened = open_push_envelope(
        &env,
        &aead_key,
        &[daemon_kp.public_key_hex()],
        clock.now_ms() + 10,
    )
    .expect("open valid daemon alert");
    assert_eq!(opened.payload, b"encrypted-alert-1");
    let forged = seal_push_envelope_with_nonce(
        &topic_1,
        1,
        clock.now_ms() + 30_000,
        &collapse_1,
        b"forged-by-coord",
        &aead_key,
        &attacker_kp,
        &[0x13; 12],
    )
    .expect("seal forged");
    assert!(
        open_push_envelope(
            &forged,
            &aead_key,
            &[daemon_kp.public_key_hex()],
            clock.now_ms() + 10
        )
        .is_err()
    );

    let coalesced = client
        .trigger_push_topic(&topic_1, trigger_secret, &trig_1)
        .await
        .expect("coalesced trigger");
    assert_eq!(coalesced.dispatched, 0);
    assert_eq!(coalesced.coalesced, 1);
    assert_eq!(dispatcher.call_count(), 1);

    // 7. Distinct collapse tag consumes 2nd burst token; 3rd distinct trigger hits per-topic rate limit (`429`)!
    let trig_2 = TriggerPushRequest {
        ciphertext_b64: None, // zero-content wake poke
        collapse_tag_hex: Some(collapse_2),
        urgency: PushUrgency::Normal,
        push_type: PushType::Background,
        ttl_secs: Some(60),
    };
    let ok_2 = client
        .trigger_push_topic(&topic_1, trigger_secret, &trig_2)
        .await
        .expect("trigger 2");
    assert_eq!(ok_2.dispatched, 1);

    let trig_3 = TriggerPushRequest {
        ciphertext_b64: None,
        collapse_tag_hex: Some(collapse_3),
        urgency: PushUrgency::High,
        push_type: PushType::Alert,
        ttl_secs: None,
    };
    let rl = client
        .trigger_push_topic(&topic_1, trigger_secret, &trig_3)
        .await
        .expect_err("3rd burst trigger must hit per-topic rate limit");
    assert!(matches!(rl, CoordError::RateLimited));

    // 8. Per-client quota isolation (`max_topics_per_client = 2`): 2nd topic passes, 3rd fails closed (`507`) without evicting topic_1!
    let topic_2 = derive_push_topic_id(&push_secret, "ipad-owner").expect("topic 2");
    let topic_3 = derive_push_topic_id(&push_secret, "watch-owner").expect("topic 3");
    let webhook_req = RegisterPushTopicRequest {
        target: PushTarget::WebhookRelay {
            gateway_url: "https://apns-blind.example.invalid/v1/apns/forward".to_owned(),
            opaque_routing_token: "b".repeat(64),
        },
        trigger_auth_hash: trigger_auth_hash.clone(),
        ttl_ms: Some(30_000),
    };
    client
        .register_push_topic(&topic_2, claim_token, &webhook_req)
        .await
        .expect("topic 2 within quota");
    let quota_err = client
        .register_push_topic(&topic_3, claim_token, &webhook_req)
        .await
        .expect_err("topic 3 must exceed per-client quota");
    assert!(matches!(quota_err, CoordError::QuotaExceeded(_)));

    // 9. Upstream `DispatchOutcome::Gone` (`404`/`410`) automatically purges dead target & removes empty topic!
    dispatcher.set_outcome(DispatchOutcome::Gone);
    let gone_resp = client
        .trigger_push_topic(
            &topic_2,
            trigger_secret,
            &TriggerPushRequest {
                ciphertext_b64: None,
                collapse_tag_hex: None,
                urgency: PushUrgency::High,
                push_type: PushType::Alert,
                ttl_secs: None,
            },
        )
        .await
        .expect("trigger returning Gone");
    assert_eq!(gone_resp.dispatched, 0);
    assert_eq!(gone_resp.purged_gone, 1);

    // Subsequent trigger on purged topic_2 returns 404 NotFound, and quota slot is freed for topic_3!
    let after_purge = client
        .trigger_push_topic(
            &topic_2,
            trigger_secret,
            &TriggerPushRequest {
                ciphertext_b64: None,
                collapse_tag_hex: None,
                urgency: PushUrgency::High,
                push_type: PushType::Alert,
                ttl_secs: None,
            },
        )
        .await
        .expect_err("purged topic must return NotFound");
    assert!(matches!(after_purge, CoordError::NotFound));

    // MultiCoordClient register + unregister works cleanly too!
    let multi = MultiCoordClient::new(vec![client]).expect("multi");
    multi
        .register_push_topic(&topic_3, claim_token, &webhook_req)
        .await
        .expect("topic 3 now succeeds after topic 2 auto-purged");
    multi
        .unregister_push_topic(&topic_3, claim_token)
        .await
        .expect("unregister topic 3");

    server.shutdown().await;
}

#[tokio::test]
async fn stateless_blind_apns_forwarder_enforces_auth_bounds_and_headers() {
    let upstream = Arc::new(RecordingApnsUpstream::default());
    let forwarder = BlindApnsForwarder::new(
        RecordingApnsUpstreamWrapper(Arc::clone(&upstream)),
        Some("forwarder-bearer-secret-01"),
    )
    .expect("create forwarder");

    let alert_req = BlindApnsForwardRequest {
        opaque_routing_token: "a".repeat(64),
        ciphertext_b64: Some(encode_base64(&vec![0xAB; 528])),
        collapse_tag_hex: Some("c".repeat(32)),
        urgency: PushUrgency::High,
        push_type: PushType::Alert,
        sandbox: true,
        ttl_secs: Some(300),
    };
    let alert_body = serde_json::to_vec(&alert_req).unwrap();

    // Missing or wrong bearer token fails closed.
    assert!(matches!(
        serve_blind_apns_forwarder_request(
            &forwarder,
            &HeaderMap::new(),
            &alert_body,
            1_750_000_000
        )
        .await,
        Err(CoordError::Unauthorized(_))
    ));
    let mut bad_headers = HeaderMap::new();
    bad_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer wrong-token-00000000"),
    );
    assert!(matches!(
        serve_blind_apns_forwarder_request(&forwarder, &bad_headers, &alert_body, 1_750_000_000)
            .await,
        Err(CoordError::Unauthorized(_))
    ));

    // Valid bearer token forwards opaque Alert payload with mutable-content=1, priority=10, <= 4096B.
    let mut ok_headers = HeaderMap::new();
    ok_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer forwarder-bearer-secret-01"),
    );
    let resp =
        serve_blind_apns_forwarder_request(&forwarder, &ok_headers, &alert_body, 1_750_000_000)
            .await
            .expect("forward alert");
    assert_eq!(resp.status, "delivered");
    assert!(resp.payload_bytes <= 4096);

    {
        let sent = upstream.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "a".repeat(64));
        assert!(sent[0].1); // sandbox
        assert_eq!(sent[0].2, "alert");
        assert_eq!(sent[0].3, 10);
        assert_eq!(sent[0].4.as_deref(), Some("c".repeat(32).as_str()));
        assert_eq!(sent[0].5, Some(1_750_000_300));
        let payload_val: serde_json::Value = serde_json::from_slice(&sent[0].6).unwrap();
        assert_eq!(payload_val["aps"]["mutable-content"], 1);
        assert!(payload_val["ct"].is_string());
    }

    // Background wake poke sets content-available=1 and priority=5.
    let bg_req = BlindApnsForwardRequest {
        opaque_routing_token: "d".repeat(64),
        ciphertext_b64: None,
        collapse_tag_hex: None,
        urgency: PushUrgency::Normal,
        push_type: PushType::Background,
        sandbox: false,
        ttl_secs: None,
    };
    let bg_body = serde_json::to_vec(&bg_req).unwrap();
    serve_blind_apns_forwarder_request(&forwarder, &ok_headers, &bg_body, 1_750_000_000)
        .await
        .expect("forward background wake");
    {
        let sent = upstream.sent.lock().unwrap();
        assert_eq!(sent[1].2, "background");
        assert_eq!(sent[1].3, 5);
        let bg_val: serde_json::Value = serde_json::from_slice(&sent[1].6).unwrap();
        assert_eq!(bg_val["aps"]["content-available"], 1);
        assert!(bg_val.get("ct").is_none());
    }

    // Oversized ciphertext (> 3 KiB) fails closed!
    let huge_req = BlindApnsForwardRequest {
        opaque_routing_token: "a".repeat(64),
        ciphertext_b64: Some(encode_base64(&vec![0xFF; 3 * 1024 + 1])),
        collapse_tag_hex: None,
        urgency: PushUrgency::High,
        push_type: PushType::Alert,
        sandbox: false,
        ttl_secs: None,
    };
    let huge_body = serde_json::to_vec(&huge_req).unwrap();
    assert!(matches!(
        serve_blind_apns_forwarder_request(&forwarder, &ok_headers, &huge_body, 1_750_000_000)
            .await,
        Err(CoordError::PayloadTooLarge)
    ));

    // Upstream 410 Gone maps cleanly to HttpStatus { status: 410 }.
    *upstream.outcome.lock().unwrap() = Some(DispatchOutcome::Gone);
    let gone_err =
        serve_blind_apns_forwarder_request(&forwarder, &ok_headers, &bg_body, 1_750_000_000)
            .await
            .expect_err("Gone must surface 410");
    assert!(matches!(
        gone_err,
        CoordError::HttpStatus { status: 410, .. }
    ));
}

struct RecordingApnsUpstreamWrapper(Arc<RecordingApnsUpstream>);

impl ApnsUpstream for RecordingApnsUpstreamWrapper {
    fn send_apns<'a>(
        &'a self,
        device_token_hex: &'a str,
        sandbox: bool,
        apns_push_type: &'a str,
        apns_priority: u8,
        collapse_id: Option<&'a str>,
        expiration_epoch_secs: Option<u64>,
        payload_json: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>> {
        self.0.send_apns(
            device_token_hex,
            sandbox,
            apns_push_type,
            apns_priority,
            collapse_id,
            expiration_epoch_secs,
            payload_json,
        )
    }
}

#[tokio::test]
async fn mailbox_v2_http_ws_and_persistence_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let storage = tmp.path().join("mailbox.json");
    let clock = Arc::new(ManualClock::new(1_750_000_000_000));

    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            rate_limit_capacity: 500,
            rate_limit_refill_per_sec: 500.0,
            ..OpenModeConfig::default()
        }),
        storage_path: Some(storage.clone()),
        ..CoordServerConfig::default()
    };

    let server = CoordServerHandle::bind(
        cfg.clone(),
        Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
    )
    .await
    .expect("bind");
    let client = CoordClient::new(
        server.base_url(),
        CoordAuth::<String>::Pow { difficulty_bits: 0 },
        Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
    );

    let sender_kp = Ed25519KeyPair::from_secret_bytes(&[0x51; ED25519_KEY_LEN]);
    let mbox_key = [0x61; 32];
    let mbox_id = "e".repeat(64);
    let mut rng = rand::rng();

    // Open WS BEFORE pushing so we verify live WS delivery!
    let mut ws = client
        .subscribe_mailbox_ws(&mbox_id, 0)
        .await
        .expect("subscribe ws");

    let env_v2 = seal_mailbox_envelope_v2(
        &mbox_id,
        sender_kp.peer_id(),
        &sender_kp,
        &mbox_key,
        1,
        None,
        MailboxPayloadKind::SwarmPrompt,
        b"offline-agent-send-v2",
        clock.now_ms(),
        clock.now_ms() + 60_000,
        &mut rng,
    )
    .expect("seal v2");
    let pushed = client.push_mailbox_v2(&env_v2).await.expect("push v2");
    assert_eq!(pushed.server_seq, 1);

    // Receive live over WS immediately.
    let ws_item = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        CoordClient::next_ws_envelope_v2(&mut ws),
    )
    .await
    .expect("ws timely")
    .expect("ws ok")
    .expect("ws item");
    assert_eq!(ws_item.server_seq, 1);
    let mut verifier = BlindedHeadChainVerifier::new();
    verifier
        .verify_and_record(&ws_item.envelope_v2.blinded_head)
        .expect("verify blinded head");
    let opened = open_mailbox_envelope_v2(
        &ws_item.envelope_v2,
        &mbox_key,
        &mbox_id,
        None,
        clock.now_ms(),
    )
    .expect("open v2");
    assert_eq!(
        mesh_crypto::decode_base64(&opened.body_b64).unwrap(),
        b"offline-agent-send-v2"
    );

    // Poll + /head also return v2 envelopes and blinded_heads.
    let polled = client.poll_mailbox(&mbox_id, 0, 0).await.expect("poll");
    assert_eq!(polled.envelopes_v2.len(), 1);
    let heads = client.mailbox_heads(&mbox_id).await.expect("heads");
    assert_eq!(heads.blinded_heads.len(), 1);

    drop(ws);
    server.shutdown().await;

    // Restart server from disk snapshot and verify v2 envelope survived durably!
    let server2 = CoordServerHandle::bind(cfg, Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>)
        .await
        .expect("rebind");
    let client2 = CoordClient::new(
        server2.base_url(),
        CoordAuth::<String>::Pow { difficulty_bits: 0 },
        Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
    );
    let polled2 = client2.poll_mailbox(&mbox_id, 0, 0).await.expect("poll2");
    assert_eq!(polled2.envelopes_v2.len(), 1);
    assert_eq!(polled2.envelopes_v2[0].server_seq, 1);
    server2.shutdown().await;
}
