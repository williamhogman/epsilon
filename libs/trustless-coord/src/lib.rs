//! Brand-neutral, `#![forbid(unsafe_code)]`, zero-`iroh` Layer-3 zero-knowledge global
//! coordinator server, blind E2EE WebSocket relay, SPAKE2 pairing broker, and multi-coordinator
//! failover client.
//!
//! Hard Trustless Invariant: a hostile or compromised coordinator can only degrade availability,
//! never confidentiality, authenticity, or authorization.

#![forbid(unsafe_code)]

pub mod auth;
pub mod blobs;
pub mod brand;
#[cfg(feature = "client")]
pub mod client;
pub mod config;
pub mod directory;
pub mod discovery;
pub mod error;
pub mod http_hardening;
pub mod mailbox;
pub mod pairing;
pub mod push;
pub mod relay;
#[cfg(feature = "server")]
pub mod server;
pub mod snapshot;
pub mod ui_static;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub use auth::{
    CertVerifier, CoordAuth, DEFAULT_MAX_SPENT_POW_ENTRIES, HEADER_NODE_CERT, HEADER_NODE_ID,
    HEADER_POW, HEADER_PUBKEY_HEX, HEADER_SIGNATURE, HEADER_TIMESTAMP_MS, MeshCaCertVerifier,
    RateLimiter, ScopeValidatorFn, SpentPowCache, SpentPowKey, TokenBucket, authorize_request,
    authorize_request_with, authorize_request_with_pow_cache, build_auth_headers,
    build_auth_headers_with_brand, canonical_auth_payload, canonical_auth_payload_with_brand,
    leading_zero_bits, pow_digest, pow_digest_with_brand, solve_pow,
    solve_pow_from_nonce_with_brand, solve_pow_with_brand, verify_pow_header,
    verify_pow_header_and_spend_with_brand, verify_pow_header_with_brand, verify_private_auth,
    verify_private_auth_with,
};
pub use blobs::{
    BlobStore, DeleteBlobResponse, HEADER_BLOB_CLAIM, PutBlobChunkResponse, validate_blob_slot_id,
};
pub use brand::CoordBrandConfig;
#[cfg(feature = "client")]
pub use client::{CompletedPairing, CoordClient, MultiCoordClient};
pub use config::{
    BlobLimits, COORD_PROTOCOL_VERSION, CoordServerConfig, CoordServerInfo, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_RELAY_FRAME_BYTES, DEFAULT_MAX_RELAY_SLOTS,
    DEFAULT_MAX_STREAMS_PER_CLIENT, DEFAULT_MAX_STREAMS_PER_DAEMON,
    DEFAULT_MAX_WATCHED_SLOTS_PER_CLIENT, DEFAULT_PAIR_TTL_MS, DEFAULT_RELAY_AUTH_TIMEOUT_MS,
    DEFAULT_RELAY_INITIAL_CREDITS, DEFAULT_RELAY_MAX_CREDITS,
    DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES, DirectoryLimits, HostingMode,
    MAX_CONFIGURABLE_PIN_ATTEMPTS, MAX_PAIR_ATTEMPTS, MAX_PAIR_TTL_MS, MIN_PAIR_TTL_MS,
    MIN_PIN_ATTEMPTS, MailboxLimits, OpenModeConfig, PairingLimits, PrivateModeConfig,
    PushCapabilities, PushConfig, PushLimits, RelayConfig, RelayStreamLimits, SnapshotLimits,
    extract_client_ip, read_access_token_file, resolve_access_token, resolve_storage_path,
};
pub use directory::{
    BatchDirectoryRequest, BatchDirectoryResponse, DirectoryEpochTracker, DirectoryStore,
    MAX_DIR_BATCH_KEYS, NodeAnnouncement, SEALED_DIR_V2_CIPHERTEXT_BUCKETS, SealedDirectoryRecord,
    SealedDirectoryTracker, blinded_directory_key, canonical_announcement_bytes,
    canonical_sealed_dir_sig_bytes, open_directory_record, seal_directory_record,
    sealed_dir_v2_aad, validate_blinded_key,
};
pub use discovery::{
    DiscoveredCoord, DiscoveryResult, DiscoverySource, MAX_DISCOVERED_COORDS,
    WELL_KNOWN_EPSILON_PATH, WELL_KNOWN_EPSILON_VERSION, WellKnownEpsilonDoc,
    parse_epsilon_txt_records, parse_txt_records_with_brand, parse_well_known_epsilon_json,
    validate_bare_domain, validate_discovered_coord_origin,
};
#[cfg(feature = "client")]
pub use discovery::{DiscoveryConfig, N0DnsTxtLookup, TxtLookup, discover_domain};
pub use error::{CoordError, CoordResult};
pub use http_hardening::{
    COORD_DEFAULT_TIMEOUT, COORD_JSON_MAX_BODY_BYTES, DISCOVERY_MAX_BODY_BYTES, DISCOVERY_TIMEOUT,
    DnsLookupFn, SafeDnsResolver, connect_hardened_ws_tcp, is_explicit_loopback_literal_url,
    is_forbidden_ssrf_ip, validate_http_target_url, validate_ws_target_url,
};
#[cfg(feature = "client")]
pub use http_hardening::{
    build_hardened_http_client, build_ws_rustls_config, read_bounded_response_body,
};
pub use mailbox::{
    BlindedHeadChainVerifier, BlindedMailboxHead, HEADER_WRITE_CLAIM, HeadChainVerifier,
    MAILBOX_V2_CIPHERTEXT_BUCKETS, MailboxEnvelopeInput, MailboxEnvelopePayload,
    MailboxHeadsResponse, MailboxPayloadKind, MailboxPollResponse, MailboxPushResponse,
    MailboxStore, SealedMailboxEnvelope, SealedMailboxEnvelopeV2, SignedMailboxHead,
    StoredMailboxEnvelope, StoredMailboxEnvelopeV2, StoredMailboxItem, derive_blinded_mailbox_id,
    derive_blinded_sender_tag, open_mailbox_envelope, open_mailbox_envelope_v2,
    seal_mailbox_envelope, seal_mailbox_envelope_v2, validate_mailbox_id,
};
pub use pairing::{
    CreatePairSlotRequest, CreatePairSlotResponse, PAIR_URI_PREFIX, PairConfirmAction,
    PairConfirmFrame, PairIdentityProof, PairInviteUri, PairRole, PairSlotPollResponse,
    PairingBroker, PinFormat, SlotStatus, Spake2DerivedKeys, Spake2Host, Spake2Joiner,
    SubmitPairAttemptRequest, SubmitPairAttemptResponse, SubmitPairConfirmRequest,
    canonicalize_pin, generate_mobile_pin, open_pair_confirm_frame,
    open_pair_confirm_frame_with_domain, seal_pair_confirm_frame,
    seal_pair_confirm_frame_with_domain, validate_slot_id,
};
#[cfg(feature = "client")]
pub use push::HttpPushDispatcher;
pub use push::{
    ApnsUpstream, BlindApnsForwardRequest, BlindApnsForwardResponse, BlindApnsForwarder,
    DispatchOutcome, HEADER_PUSH_CLAIM, HEADER_PUSH_TRIGGER, MAX_APNS_PAYLOAD_BYTES,
    MAX_PUSH_CIPHERTEXT_BYTES, NoopPushDispatcher, PushDispatcher, PushStore, PushTarget, PushType,
    PushUrgency, RegisterPushTopicRequest, RegisterPushTopicResponse, TriggerPlan,
    TriggerPushRequest, TriggerPushResponse, build_blind_apns_payload_json, canonical_origin,
    is_allowed_web_push_host, serve_blind_apns_forwarder_request, validate_apns_device_token_hex,
    validate_push_secret_token, validate_push_target, validate_push_topic_id,
    validate_trigger_request,
};
pub use relay::{
    HEADER_RELAY_CLAIM, RELAY_HEADER_LEN, RelayAuthFrame, RelayErrorCode, RelayFrame,
    RelayGoodbyeReason, RelayHub, RelayOp, RelaySlotState, hash_slot_claim_token,
};
#[cfg(feature = "server")]
pub use server::CoordServerHandle;
pub use snapshot::{
    HEADER_SLOT_CLAIM, SNAPSHOT_PADDING_BUCKET_BYTES, SealedSnapshotRecord, SnapshotHead,
    SnapshotHeadTracker, SnapshotStateResponse, SnapshotStore, SnapshotWriteResponse,
    canonical_snapshot_sig_bytes, compute_snapshot_head_hash_hex, open_snapshot_record,
    seal_snapshot_record, snapshot_aead_aad,
};
pub use ui_static::{
    DEFAULT_UI_LOOPBACK_PORT, FAVICON_SVG_CSP, MAX_STATIC_ASSET_BYTES, PERMISSIONS_POLICY_UI,
    PreloadedAsset, RELAY_CLIENT_WS_PATH, UiServeConfig, UiStaticBundle, WASM_MAGIC,
    validate_relay_origin,
};

/// Production wall-clock implementation of [`mesh_crypto::Clock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl mesh_crypto::Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Deterministic controllable clock for adversarial and expiry testing.
#[derive(Debug)]
pub struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}

impl mesh_crypto::Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;
    use http::header::{HeaderName, HeaderValue};
    use mesh_crypto::{ED25519_KEY_LEN, Ed25519KeyPair, ProtocolDomain, encode_base64};
    use mesh_wire::PeerId;

    use super::*;

    const ACME_DOMAIN: ProtocolDomain = ProtocolDomain {
        noise_c2s_sig_domain: b"acme-noise-ik-c2s-v1\0",
        noise_s2c_sig_domain: b"acme-noise-ik-s2c-v1\0",
        pair_v3_uri_prefix: "acme-pair://v3#",
        pair_v3_sas_domain: b"acme.pair.v3.sas\0",
        pair_v3_joiner_mac_domain: b"acme.pair.v3.joiner-mac\0",
        pair_v3_host_mac_domain: b"acme.pair.v3.host-mac\0",
        spake2_m_seed: b"acme-spake2-v1-M",
        spake2_n_seed: b"acme-spake2-v1-N",
        spake2_pw_domain: b"acme-spake2-v1-pw",
        spake2_tt_domain: b"acme-spake2-v1-tt",
        spake2_sk_domain: b"acme-spake2-v1-sk",
        spake2_hc_domain: b"acme-spake2-v1-hc",
        spake2_jc_domain: b"acme-spake2-v1-jc",
        spake2_sas_domain: b"acme-spake2-v1-sas",
        spake2_scalar_rehash_domain: b"acme-spake2-v1-scalar-rehash",
        pair_id_domain: b"acme-pair-id-v1",
        pair_confirm_aad_domain: b"acme-pair-confirm-v1",
        webauthn_challenge_domain: b"acme-webauthn-approval-v1\0",
        node_cert_domain: b"acme-mesh-node-cert-v1\0",
        contact_slot_domain: b"acme.rendezvous.v2.contact_slot\0",
        contact_aead_domain: b"acme.rendezvous.v2.contact_aead\0",
        slot_auth_domain: b"acme.rendezvous.v2.slot_auth\0",
        note_mailbox_domain: b"acme.rendezvous.v2.note_mailbox\0",
        note_aead_domain: b"acme.rendezvous.v2.note_aead\0",
        contact_aad_domain: b"acme.rendezvous.v2.contact_aad\0",
        note_aad_domain: b"acme.rendezvous.v2.note_aad\0",
        contact_card_domain: b"acme.rendezvous.contact_card.v1\0",
        contact_write_domain: b"acme.rendezvous.v2.contact_write\0",
        offline_note_domain: b"acme.rendezvous.offline_note.v1\0",
    };

    const ACME_BRAND: CoordBrandConfig = CoordBrandConfig {
        protocol_version: "acme-coord/v1",
        pair_uri_prefix: "acme://pair/v1",
        well_known_path: "/.well-known/acme.json",
        dns_txt_label: "_acme",
        dns_txt_version: "v=acme1",
        header_node_id: "x-acme-node-id",
        header_pubkey_hex: "x-acme-pubkey-hex",
        header_timestamp_ms: "x-acme-timestamp-ms",
        header_signature: "x-acme-signature",
        header_node_cert: "x-acme-node-cert",
        header_pow: "x-acme-pow",
        header_relay_claim: "x-acme-relay-claim",
        header_write_claim: "x-acme-write-claim",
        header_slot_claim: "x-acme-slot-claim",
        header_push_claim: "x-acme-push-claim",
        header_push_trigger: "x-acme-push-trigger",
        header_blob_claim: "x-acme-blob-claim",
        auth_domain: b"acme-coord-auth-v1",
        pow_domain: b"acme-pow-v1",
        wasm_asset_filename: "acme_web_ui.wasm",
        crypto_domain: ACME_DOMAIN,
    };

    fn headers_from_pairs(pairs: Vec<(String, String)>) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(
                HeaderName::from_bytes(k.as_bytes()).expect("valid header name"),
                HeaderValue::from_str(&v).expect("valid header value"),
            );
        }
        map
    }

    #[test]
    fn custom_brand_rebrands_headers_uris_txt_wasm_and_rejects_cross_brand_auth() {
        ACME_BRAND.validate().expect("valid acme brand");
        let node = Ed25519KeyPair::from_secret_bytes(&[0x41; ED25519_KEY_LEN]);
        let now_ms = 1_750_000_000_000u64;
        let auth: CoordAuth<String> = CoordAuth::NodeKey {
            node_id: node.peer_id(),
            keypair: node.clone(),
        };

        // 1. Custom auth headers use ACME header names and ACME auth_domain.
        let acme_pairs = build_auth_headers_with_brand(
            &auth,
            &ACME_BRAND,
            "POST",
            "/v1/mailbox/abcd1234abcd1234",
            b"{\"ok\":true}",
            now_ms,
        )
        .expect("build acme headers");
        assert!(acme_pairs.iter().any(|(k, _)| k == "x-acme-node-id"));
        assert!(acme_pairs.iter().any(|(k, _)| k == "x-acme-pubkey-hex"));
        assert!(acme_pairs.iter().any(|(k, _)| k == "x-acme-timestamp-ms"));
        assert!(acme_pairs.iter().any(|(k, _)| k == "x-acme-signature"));
        assert!(!acme_pairs.iter().any(|(k, _)| k.contains("epsilon")));

        let acme_headers = headers_from_pairs(acme_pairs);
        let mut priv_cfg = PrivateModeConfig::default();
        priv_cfg.allow_node_id(node.peer_id(), node.public_key_hex());

        // Succeeds under ACME_BRAND.
        verify_private_auth_with(
            &priv_cfg,
            &ACME_BRAND,
            &MeshCaCertVerifier::with_domain(ACME_BRAND.crypto_domain),
            &acme_headers,
            "POST",
            "/v1/mailbox/abcd1234abcd1234",
            b"{\"ok\":true}",
            now_ms + 500,
        )
        .expect("acme auth verifies under acme brand");

        // Fails closed under EPSILON_DEFAULT (missing x-epsilon-* headers).
        assert!(
            verify_private_auth(
                &priv_cfg,
                &acme_headers,
                "POST",
                "/v1/mailbox/abcd1234abcd1234",
                b"{\"ok\":true}",
                now_ms + 500,
            )
            .is_err()
        );

        // Even if someone renames the headers to x-epsilon-*, cross-brand auth_domain signature
        // verification MUST fail closed!
        let renamed_pairs = vec![
            (
                HEADER_NODE_ID.to_owned(),
                acme_headers
                    .get("x-acme-node-id")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ),
            (
                HEADER_PUBKEY_HEX.to_owned(),
                acme_headers
                    .get("x-acme-pubkey-hex")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ),
            (
                HEADER_TIMESTAMP_MS.to_owned(),
                acme_headers
                    .get("x-acme-timestamp-ms")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ),
            (
                HEADER_SIGNATURE.to_owned(),
                acme_headers
                    .get("x-acme-signature")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ),
        ];
        let renamed_headers = headers_from_pairs(renamed_pairs);
        assert!(
            verify_private_auth(
                &priv_cfg,
                &renamed_headers,
                "POST",
                "/v1/mailbox/abcd1234abcd1234",
                b"{\"ok\":true}",
                now_ms + 500,
            )
            .is_err(),
            "cross-brand signature with different auth_domain MUST fail closed"
        );

        // 2. Custom PoW domain isolation.
        let pow_auth: CoordAuth<String> = CoordAuth::Pow { difficulty_bits: 8 };
        let pow_pairs = build_auth_headers_with_brand(
            &pow_auth,
            &ACME_BRAND,
            "GET",
            "/v1/dir/abc",
            b"",
            now_ms,
        )
        .expect("solve acme pow");
        assert_eq!(pow_pairs.len(), 1);
        assert_eq!(pow_pairs[0].0, "x-acme-pow");
        let open_cfg = OpenModeConfig {
            pow_difficulty_bits: 8,
            ..OpenModeConfig::default()
        };
        verify_pow_header_with_brand(
            &pow_pairs[0].1,
            &ACME_BRAND,
            "GET",
            "/v1/dir/abc",
            b"",
            now_ms,
            &open_cfg,
        )
        .expect("acme pow verifies under acme brand");
        assert_ne!(
            pow_digest_with_brand(&ACME_BRAND, "GET", "/v1/dir/abc", b"", now_ms, "0"),
            pow_digest("GET", "/v1/dir/abc", b"", now_ms, "0")
        );

        // 3. Custom pairing invite URI prefix & fail-closed cross-brand rejection.
        let invite = PairInviteUri::new(
            "https://coord.acme.example",
            "0123456789abcdef0123456789abcdef",
            "123-456",
        )
        .expect("invite");
        let acme_uri = invite
            .format_uri_with_brand(&ACME_BRAND)
            .expect("format acme uri");
        assert!(acme_uri.starts_with("acme://pair/v1?"));
        let parsed =
            PairInviteUri::parse_uri_with_brand(&acme_uri, &ACME_BRAND).expect("parse acme uri");
        assert_eq!(parsed, invite);
        assert!(
            PairInviteUri::parse_uri(&acme_uri).is_err(),
            "default Epsilon parser MUST reject acme:// URI"
        );

        // 4. Custom DNS TXT version parsing.
        let acme_txt = vec!["v=acme1 coord=https://coord.acme.example".to_owned()];
        let parsed_coords =
            parse_txt_records_with_brand(&acme_txt, &ACME_BRAND, false).expect("acme txt");
        assert_eq!(parsed_coords, vec!["https://coord.acme.example"]);
        assert!(parse_epsilon_txt_records(&acme_txt, false).is_err());

        // 5. Custom WASM asset filename in UiStaticBundle.
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("index.html"), "<html>acme</html>").unwrap();
        std::fs::write(tmp.path().join("app.js"), "console.log('acme')").unwrap();
        std::fs::write(tmp.path().join("style.css"), "body{}").unwrap();
        std::fs::write(
            tmp.path().join("acme_web_ui.wasm"),
            b"\0asm\x01\x00\x00\x00",
        )
        .unwrap();
        let bundle = UiStaticBundle::load_from_dir_with_brand(
            tmp.path(),
            &UiServeConfig::default(),
            &ACME_BRAND,
        )
        .expect("load acme ui bundle");
        assert!(bundle.get("/acme_web_ui.wasm").is_some());
        assert!(bundle.get("/epsilon_web_ui.wasm").is_none());
        assert!(
            UiStaticBundle::load_from_dir(tmp.path(), &UiServeConfig::default()).is_err(),
            "default Epsilon bundle MUST fail closed when epsilon_web_ui.wasm is absent"
        );
    }

    struct CustomTokenCertVerifier {
        expected_magic: &'static [u8],
    }

    impl CertVerifier for CustomTokenCertVerifier {
        fn verify_cert_json(
            &self,
            cert_bytes: &[u8],
            allowed_ca_pubkeys_hex: &[String],
            expected_peer_id: &PeerId,
            _now_ms: u64,
        ) -> CoordResult<PeerId> {
            if allowed_ca_pubkeys_hex.is_empty() {
                return Err(CoordError::Unauthorized("no CAs allowed".to_owned()));
            }
            if cert_bytes == self.expected_magic {
                Ok(expected_peer_id.clone())
            } else {
                Err(CoordError::Unauthorized("custom cert rejected".to_owned()))
            }
        }
    }

    #[test]
    fn custom_cert_verifier_works_with_verify_private_auth_with() {
        let node = Ed25519KeyPair::from_secret_bytes(&[0x55; ED25519_KEY_LEN]);
        let now_ms = 1_750_000_000_000u64;
        let method = "PUT";
        let path = "/v1/dir/00112233";
        let body = b"{\"hello\":\"world\"}";
        let payload = canonical_auth_payload_with_brand(&ACME_BRAND, method, path, now_ms, body);
        let sig = node.sign_bytes(&payload);

        let mut priv_cfg = PrivateModeConfig::default();
        priv_cfg.allow_ca_pubkey("ca-custom-sentinel");

        let custom_verifier = CustomTokenCertVerifier {
            expected_magic: b"{\"custom_cert\":true}",
        };

        let ok_headers = headers_from_pairs(vec![
            (
                ACME_BRAND.header_node_id.to_owned(),
                node.peer_id().as_str().to_owned(),
            ),
            (
                ACME_BRAND.header_pubkey_hex.to_owned(),
                node.public_key_hex(),
            ),
            (
                ACME_BRAND.header_timestamp_ms.to_owned(),
                now_ms.to_string(),
            ),
            (ACME_BRAND.header_signature.to_owned(), sig.clone()),
            (
                ACME_BRAND.header_node_cert.to_owned(),
                encode_base64(b"{\"custom_cert\":true}"),
            ),
        ]);
        verify_private_auth_with(
            &priv_cfg,
            &ACME_BRAND,
            &custom_verifier,
            &ok_headers,
            method,
            path,
            body,
            now_ms + 100,
        )
        .expect("custom CertVerifier should accept matching cert + valid node signature");

        let bad_headers = headers_from_pairs(vec![
            (
                ACME_BRAND.header_node_id.to_owned(),
                node.peer_id().as_str().to_owned(),
            ),
            (
                ACME_BRAND.header_pubkey_hex.to_owned(),
                node.public_key_hex(),
            ),
            (
                ACME_BRAND.header_timestamp_ms.to_owned(),
                now_ms.to_string(),
            ),
            (ACME_BRAND.header_signature.to_owned(), sig),
            (
                ACME_BRAND.header_node_cert.to_owned(),
                encode_base64(b"{\"custom_cert\":false}"),
            ),
        ]);
        assert!(
            verify_private_auth_with(
                &priv_cfg,
                &ACME_BRAND,
                &custom_verifier,
                &bad_headers,
                method,
                path,
                body,
                now_ms + 100,
            )
            .is_err(),
            "custom CertVerifier MUST fail closed on rejected cert"
        );
    }

    #[cfg(all(feature = "server", feature = "client"))]
    #[tokio::test]
    async fn custom_brand_server_client_and_discovery_end_to_end() {
        use std::sync::Arc;

        use mesh_crypto::Clock;

        let clock = Arc::new(ManualClock::new(1_750_000_000_000));
        let node = Ed25519KeyPair::from_secret_bytes(&[0x66; ED25519_KEY_LEN]);
        let mut priv_cfg = PrivateModeConfig::default();
        priv_cfg.allow_node_id(node.peer_id(), node.public_key_hex());

        let srv = CoordServerHandle::bind(
            CoordServerConfig {
                hosting_mode: HostingMode::Private(priv_cfg),
                public_domain: Some("coord.acme.example".to_owned()),
                brand: ACME_BRAND,
                ..CoordServerConfig::default()
            },
            Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
        )
        .await
        .expect("bind custom-brand coord");

        // /v1/info advertises custom protocol_version.
        let acme_client = CoordClient::new(
            srv.base_url(),
            CoordAuth::<String>::NodeKey {
                node_id: node.peer_id(),
                keypair: node.clone(),
            },
            Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
        )
        .with_brand(ACME_BRAND);
        let info = acme_client.info().await.expect("get /v1/info");
        assert_eq!(info.protocol_version, "acme-coord/v1");

        // Custom well-known path serves JSON while default Epsilon path returns 404.
        let http = reqwest::Client::new();
        let acme_wk = http
            .get(format!("{}/.well-known/acme.json", srv.base_url()))
            .send()
            .await
            .expect("get custom well-known");
        assert_eq!(acme_wk.status(), reqwest::StatusCode::OK);
        let eps_wk = http
            .get(format!("{}/.well-known/epsilon.json", srv.base_url()))
            .send()
            .await
            .expect("get epsilon well-known");
        assert_eq!(eps_wk.status(), reqwest::StatusCode::NOT_FOUND);

        // Authenticated directory publish works under ACME_BRAND and fails under EPSILON_DEFAULT.
        let ann = NodeAnnouncement::sign(
            node.peer_id(),
            &node,
            None,
            vec!["127.0.0.1:4444".to_owned()],
            1,
            clock.now_ms() + 60_000,
        )
        .expect("sign announcement");
        acme_client
            .publish_announcement("salt-1", &ann)
            .await
            .expect("acme-branded client publishes announcement");

        let wrong_brand_client = CoordClient::new(
            srv.base_url(),
            CoordAuth::<String>::NodeKey {
                node_id: node.peer_id(),
                keypair: node.clone(),
            },
            Arc::clone(&clock) as Arc<dyn mesh_crypto::Clock>,
        );
        assert!(
            matches!(
                wrong_brand_client
                    .publish_announcement("salt-1", &ann)
                    .await,
                Err(CoordError::Unauthorized(_))
            ),
            "default-brand client MUST be rejected by custom-brand server"
        );

        srv.shutdown().await;
    }
}
