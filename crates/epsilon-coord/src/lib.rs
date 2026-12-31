//! Trustless Global Coordinator (`epsilon-coord`) and cross-CA Multiplayer Foundation (ADR 0027).
//!
//! Thin Epsilon-branded wrapper over the standalone Layer-3 [`trustless_coord`] crate plus
//! Epsilon's cross-CA [`multiplayer`] module.
//!
//! Hard Trustless Invariant: a hostile or compromised coordinator can only degrade availability,
//! never confidentiality, authenticity, or authorization.

#![forbid(unsafe_code)]

pub mod multiplayer;
pub mod relay_ux;

pub use trustless_coord::{
    blobs, brand, client, config, directory, discovery, error, http_hardening, mailbox, pairing,
    push, relay, snapshot, ui_static,
};

/// Epsilon-specialized coordinator authentication module enforcing strict
/// [`epsilon_proto::ProjectSlug`] validation on `SignedNodeCert::allowed_projects`.
pub mod auth {
    use epsilon_crypto::ProtocolDomain;
    use epsilon_proto::ProjectSlug;
    use http::HeaderMap;

    pub use trustless_coord::auth::{
        CertVerifier, DEFAULT_MAX_SPENT_POW_ENTRIES, HEADER_NODE_CERT, HEADER_NODE_ID, HEADER_POW,
        HEADER_PUBKEY_HEX, HEADER_SIGNATURE, HEADER_TIMESTAMP_MS, MeshCaCertVerifier, RateLimiter,
        ScopeValidatorFn, SpentPowCache, SpentPowKey, TokenBucket, authorize_request_with,
        authorize_request_with_pow_cache, build_auth_headers, build_auth_headers_with_brand,
        canonical_auth_payload, canonical_auth_payload_with_brand, leading_zero_bits, pow_digest,
        pow_digest_with_brand, solve_pow, solve_pow_from_nonce_with_brand, solve_pow_with_brand,
        verify_pow_header, verify_pow_header_and_spend_with_brand, verify_pow_header_with_brand,
        verify_private_auth_with,
    };
    use trustless_coord::brand::CoordBrandConfig;
    use trustless_coord::config::{HostingMode, PrivateModeConfig};
    use trustless_coord::error::CoordResult;

    /// Epsilon-specialized client authentication strategy parameterized with [`ProjectSlug`].
    pub type CoordAuth = trustless_coord::CoordAuth<ProjectSlug>;

    fn validate_epsilon_project_slug(scope: &str) -> Result<(), String> {
        if ProjectSlug::is_valid(scope) {
            Ok(())
        } else {
            Err(format!("invalid epsilon project slug '{scope}'"))
        }
    }

    /// Build a [`MeshCaCertVerifier`] using [`ProtocolDomain::EPSILON_DEFAULT`] and strict
    /// [`ProjectSlug::is_valid`] enforcement on `allowed_projects`.
    pub const fn epsilon_cert_verifier() -> MeshCaCertVerifier {
        MeshCaCertVerifier::with_domain_and_scope_validator(
            ProtocolDomain::EPSILON_DEFAULT,
            validate_epsilon_project_slug,
        )
    }

    /// Verify Private mode request credentials fail-closed using Epsilon's default brand and
    /// strict [`ProjectSlug`] certificate scope enforcement.
    pub fn verify_private_auth(
        cfg: &PrivateModeConfig,
        headers: &HeaderMap,
        method: &str,
        path: &str,
        body_bytes: &[u8],
        now_ms: u64,
    ) -> CoordResult<()> {
        verify_private_auth_with(
            cfg,
            &CoordBrandConfig::EPSILON_DEFAULT,
            &epsilon_cert_verifier(),
            headers,
            method,
            path,
            body_bytes,
            now_ms,
        )
    }

    /// Gate an incoming HTTP/WS request according to [`HostingMode`] using Epsilon's default
    /// brand and strict [`ProjectSlug`] certificate scope enforcement.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_request(
        mode: &HostingMode,
        rate_limiter: &mut RateLimiter,
        client_key: &str,
        headers: &HeaderMap,
        method: &str,
        path: &str,
        body_bytes: &[u8],
        now_ms: u64,
    ) -> CoordResult<()> {
        authorize_request_with(
            mode,
            &CoordBrandConfig::EPSILON_DEFAULT,
            &epsilon_cert_verifier(),
            rate_limiter,
            client_key,
            headers,
            method,
            path,
            body_bytes,
            now_ms,
        )
    }
}

/// Epsilon-branded coordinator server module enforcing strict [`epsilon_proto::ProjectSlug`]
/// certificate validation by default.
pub mod server {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use epsilon_crypto::Clock;
    use trustless_coord::auth::CertVerifier;
    use trustless_coord::config::CoordServerConfig;
    use trustless_coord::error::CoordResult;
    use trustless_coord::push::PushDispatcher;

    use crate::auth::epsilon_cert_verifier;

    /// Running handle for an `epsilon-coord` server instance.
    pub struct CoordServerHandle(trustless_coord::CoordServerHandle);

    impl CoordServerHandle {
        /// Bind and start an `epsilon-coord` server on `config.bind_addr`, enforcing strict
        /// [`epsilon_proto::ProjectSlug`] certificate validation on Private-mode CA auth.
        pub async fn bind(config: CoordServerConfig, clock: Arc<dyn Clock>) -> CoordResult<Self> {
            let inner = trustless_coord::CoordServerHandle::bind_with_cert_verifier(
                config,
                clock,
                Arc::new(epsilon_cert_verifier()),
            )
            .await?;
            Ok(Self(inner))
        }

        /// Bind and start an `epsilon-coord` server with an explicit custom [`CertVerifier`].
        pub async fn bind_with_cert_verifier(
            config: CoordServerConfig,
            clock: Arc<dyn Clock>,
            cert_verifier: Arc<dyn CertVerifier>,
        ) -> CoordResult<Self> {
            let inner = trustless_coord::CoordServerHandle::bind_with_cert_verifier(
                config,
                clock,
                cert_verifier,
            )
            .await?;
            Ok(Self(inner))
        }

        /// Bind and start an `epsilon-coord` server with an explicit [`PushDispatcher`].
        pub async fn bind_with_push_dispatcher(
            config: CoordServerConfig,
            clock: Arc<dyn Clock>,
            push_dispatcher: Arc<dyn PushDispatcher>,
        ) -> CoordResult<Self> {
            let inner =
                trustless_coord::CoordServerHandle::bind_with_cert_verifier_and_push_dispatcher(
                    config,
                    clock,
                    Arc::new(epsilon_cert_verifier()),
                    push_dispatcher,
                )
                .await?;
            Ok(Self(inner))
        }

        /// Return the actual bound socket address (useful when binding `127.0.0.1:0`).
        pub fn local_addr(&self) -> SocketAddr {
            self.0.local_addr()
        }

        /// Return the number of currently active blind-relay streams in the hub.
        pub fn active_relay_streams(&self) -> usize {
            self.0.active_relay_streams()
        }

        /// Return the `http://...` base URL of this server.
        pub fn base_url(&self) -> String {
            self.0.base_url()
        }

        /// Return the `ws://...` URL for a given path (e.g. `/v1/relay/client/ws`).
        pub fn ws_url(&self, path: &str) -> String {
            self.0.ws_url(path)
        }

        /// Gracefully shut down the server and await its accept loop.
        pub async fn shutdown(self) {
            self.0.shutdown().await;
        }
    }
}

pub use auth::{
    CertVerifier, CoordAuth, DEFAULT_MAX_SPENT_POW_ENTRIES, MeshCaCertVerifier, RateLimiter,
    SpentPowCache, SpentPowKey, TokenBucket, authorize_request, authorize_request_with_pow_cache,
    build_auth_headers, canonical_auth_payload, epsilon_cert_verifier, leading_zero_bits,
    pow_digest, solve_pow, verify_pow_header, verify_pow_header_and_spend_with_brand,
    verify_private_auth,
};
pub use brand::CoordBrandConfig;
pub use client::{CompletedPairing, CoordClient, MultiCoordClient};
pub use config::{
    COORD_PROTOCOL_VERSION, CoordServerConfig, CoordServerInfo, DEFAULT_MAX_BODY_BYTES,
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
    DiscoveredCoord, DiscoveryConfig, DiscoveryResult, DiscoverySource, MAX_DISCOVERED_COORDS,
    N0DnsTxtLookup, TxtLookup, WELL_KNOWN_EPSILON_PATH, WELL_KNOWN_EPSILON_VERSION,
    WellKnownEpsilonDoc, discover_domain, parse_epsilon_txt_records, parse_well_known_epsilon_json,
    validate_bare_domain, validate_discovered_coord_origin,
};
pub use error::{CoordError, CoordResult};
pub use http_hardening::{
    COORD_DEFAULT_TIMEOUT, COORD_JSON_MAX_BODY_BYTES, DISCOVERY_MAX_BODY_BYTES, DISCOVERY_TIMEOUT,
    DnsLookupFn, SafeDnsResolver, build_hardened_http_client, connect_hardened_ws_tcp,
    is_explicit_loopback_literal_url, is_forbidden_ssrf_ip, read_bounded_response_body,
    validate_http_target_url, validate_ws_target_url,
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
pub use multiplayer::{
    ActiveSwarmMember, MultiplayerAction, SignedSwarmRequest, SwarmAccessPolicy,
    SwarmCapabilityScope, SwarmMembershipEntry, SwarmMembershipLog, SwarmMembershipOp, SwarmRole,
    VerifiedSwarmState, WrappedSwarmKey, X25519KeyPair, unwrap_swarm_key, wrap_swarm_key,
};
pub use pairing::{
    CreatePairSlotRequest, CreatePairSlotResponse, PAIR_URI_PREFIX, PairConfirmAction,
    PairConfirmFrame, PairIdentityProof, PairInviteUri, PairRole, PairSlotPollResponse,
    PairingBroker, PinFormat, SlotStatus, Spake2DerivedKeys, Spake2Host, Spake2Joiner,
    SubmitPairAttemptRequest, SubmitPairAttemptResponse, SubmitPairConfirmRequest,
    canonicalize_pin, generate_mobile_pin, open_pair_confirm_frame, seal_pair_confirm_frame,
    validate_slot_id,
};
pub use push::{
    ApnsUpstream, BlindApnsForwardRequest, BlindApnsForwardResponse, BlindApnsForwarder,
    DispatchOutcome, HEADER_PUSH_CLAIM, HEADER_PUSH_TRIGGER, HttpPushDispatcher,
    MAX_APNS_PAYLOAD_BYTES, MAX_PUSH_CIPHERTEXT_BYTES, NoopPushDispatcher, PushDispatcher,
    PushStore, PushTarget, PushType, PushUrgency, RegisterPushTopicRequest,
    RegisterPushTopicResponse, TriggerPlan, TriggerPushRequest, TriggerPushResponse,
    build_blind_apns_payload_json, canonical_origin, is_allowed_web_push_host,
    serve_blind_apns_forwarder_request, validate_apns_device_token_hex, validate_push_secret_token,
    validate_push_target, validate_push_topic_id, validate_trigger_request,
};
pub use relay::{
    HEADER_RELAY_CLAIM, RELAY_HEADER_LEN, RelayAuthFrame, RelayErrorCode, RelayFrame,
    RelayGoodbyeReason, RelayHub, RelayOp, RelaySlotState, hash_slot_claim_token,
};
pub use relay_ux::{
    ActiveFocusPointerV1, CommandAckStatus, CommandAckV1, EncryptedUiSnapshotV1, FleetPeerEntry,
    FleetRouteCache, LocalNodeRouteState, MAX_ACTIVE_FOCUS_POINTER_BYTES, NodeLifecycleState,
    PUSH_ALERT_VERSION, PowerClass, PresenceBeaconV1, ProtocolVersionRange, PushAlertAction,
    PushAlertKind, PushAlertPlaintextV1, RelayPrivacyTier, RouteDecision, SEALED_PUSH_BODY,
    SEALED_PUSH_TITLE, ScopeSyncWatermark, SealedPushEnvelope, SnapshotAgentNode,
    SnapshotAttentionItem, SubtreePlacementHint, SubtreeRole, filter_focus_for_tier,
    filter_focus_for_tier_a, filter_presence_for_tier, filter_presence_for_tier_a,
    filter_ui_snapshot_for_tier, filter_ui_snapshot_for_tier_a, open_epsilon_push_alert,
    path_matches_sealed_project, push_alert_matches_sealed_project, resolve_best_node_for_path,
    scope_matches_sealed_project, seal_epsilon_push_alert, seal_epsilon_push_alert_with_nonce,
    sealed_project_slugs,
};
pub use server::CoordServerHandle;
pub use snapshot::{
    HEADER_SLOT_CLAIM, SNAPSHOT_PADDING_BUCKET_BYTES, SealedSnapshotRecord, SnapshotHead,
    SnapshotHeadTracker, SnapshotStateResponse, SnapshotStore, SnapshotWriteResponse,
    canonical_snapshot_sig_bytes, compute_snapshot_head_hash_hex, open_snapshot_record,
    seal_snapshot_record, snapshot_aead_aad,
};
pub use trustless_coord::{ManualClock, SystemClock};
pub use ui_static::{
    DEFAULT_UI_LOOPBACK_PORT, FAVICON_SVG_CSP, MAX_STATIC_ASSET_BYTES, PERMISSIONS_POLICY_UI,
    PreloadedAsset, RELAY_CLIENT_WS_PATH, UiServeConfig, UiStaticBundle, WASM_MAGIC,
    validate_relay_origin,
};

#[cfg(test)]
mod tests {
    use epsilon_crypto::{ED25519_KEY_LEN, Ed25519KeyPair};
    use epsilon_proto::{NodeCertClaims, NodeTrustTier, ProjectSlug};
    use http::HeaderMap;
    use http::header::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn epsilon_verify_private_auth_enforces_strict_project_slug_syntax() {
        let ca = Ed25519KeyPair::from_secret_bytes(&[0x71; ED25519_KEY_LEN]);
        let node = Ed25519KeyPair::from_secret_bytes(&[0x72; ED25519_KEY_LEN]);
        let now_ms = 1_750_000_000_000u64;

        let mut priv_cfg = PrivateModeConfig::default();
        priv_cfg.allow_ca_pubkey(ca.public_key_hex());

        let build_headers_for_slug = |slug: &str| -> HeaderMap {
            let claims = NodeCertClaims {
                cert_id: format!("cert-{slug}"),
                peer_id: node.peer_id(),
                label: "dev".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: false,
                allowed_projects: vec![ProjectSlug::from(slug)],
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            };
            let cert = epsilon_crypto::authz::issue_root_node_cert(claims.clone(), &ca)
                .unwrap_or_else(|_| {
                    let mut bad_cert = epsilon_proto::SignedNodeCert {
                        claims,
                        issuer_public_key_hex: ca.public_key_hex(),
                        signature_hex: String::new(),
                        delegation_chain: None,
                    };
                    let payload = epsilon_crypto::canonical_node_cert_payload(&bad_cert);
                    bad_cert.signature_hex = ca.sign_bytes(&payload);
                    bad_cert
                });
            let pairs = build_auth_headers(
                &CoordAuth::NodeCert {
                    cert,
                    keypair: node.clone(),
                },
                "GET",
                "/v1/dir/test",
                b"",
                now_ms,
            )
            .expect("build headers");
            let mut map = HeaderMap::new();
            for (k, v) in pairs {
                map.insert(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(&v).unwrap(),
                );
            }
            map
        };

        let ok_headers = build_headers_for_slug("valid-proj_1");
        verify_private_auth(
            &priv_cfg,
            &ok_headers,
            "GET",
            "/v1/dir/test",
            b"",
            now_ms + 10,
        )
        .expect("valid ProjectSlug cert should pass");

        let bad_headers = build_headers_for_slug("../escape");
        // Generic trustless_coord accepts non-whitespace strings, while Epsilon MUST reject!
        trustless_coord::verify_private_auth(
            &priv_cfg,
            &bad_headers,
            "GET",
            "/v1/dir/test",
            b"",
            now_ms + 10,
        )
        .expect("generic trustless_coord accepts non-whitespace scope string");
        assert!(
            verify_private_auth(
                &priv_cfg,
                &bad_headers,
                "GET",
                "/v1/dir/test",
                b"",
                now_ms + 10
            )
            .is_err(),
            "epsilon_coord::verify_private_auth MUST reject invalid ProjectSlug fail-closed"
        );
    }
}
