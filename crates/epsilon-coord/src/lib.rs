//! Trustless Global Coordinator (`epsilon-coord`) and cross-CA Multiplayer Foundation (ADR 0027).
//!
//! Hard Trustless Invariant: a hostile or compromised coordinator can only degrade availability,
//! never confidentiality, authenticity, or authorization.

#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod config;
pub mod directory;
pub mod discovery;
pub mod error;
pub mod http_hardening;
pub mod mailbox;
pub mod multiplayer;
pub mod pairing;
pub mod relay;
pub mod server;
pub mod ui_static;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub use auth::{
    CoordAuth, RateLimiter, TokenBucket, authorize_request, build_auth_headers,
    canonical_auth_payload, leading_zero_bits, pow_digest, solve_pow, verify_pow_header,
    verify_private_auth,
};
pub use client::{CompletedPairing, CoordClient, MultiCoordClient};
pub use config::{
    COORD_PROTOCOL_VERSION, CoordServerConfig, CoordServerInfo, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_RELAY_FRAME_BYTES, DEFAULT_MAX_RELAY_SLOTS,
    DEFAULT_MAX_STREAMS_PER_CLIENT, DEFAULT_MAX_STREAMS_PER_DAEMON, DEFAULT_PAIR_TTL_MS,
    DEFAULT_RELAY_AUTH_TIMEOUT_MS, DEFAULT_RELAY_INITIAL_CREDITS, DEFAULT_RELAY_MAX_CREDITS,
    DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES, DirectoryLimits, HostingMode,
    MAX_CONFIGURABLE_PIN_ATTEMPTS, MAX_PAIR_ATTEMPTS, MAX_PAIR_TTL_MS, MIN_PAIR_TTL_MS,
    MIN_PIN_ATTEMPTS, MailboxLimits, OpenModeConfig, PairingLimits, PrivateModeConfig, RelayConfig,
    RelayStreamLimits, extract_client_ip, read_access_token_file, resolve_access_token,
    resolve_storage_path,
};
pub use directory::{
    DirectoryEpochTracker, DirectoryStore, NodeAnnouncement, blinded_directory_key,
    canonical_announcement_bytes, validate_blinded_key,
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
    HeadChainVerifier, MailboxEnvelopePayload, MailboxHeadsResponse, MailboxPayloadKind,
    MailboxPollResponse, MailboxPushResponse, MailboxStore, SealedMailboxEnvelope,
    SignedMailboxHead, StoredMailboxEnvelope, derive_blinded_mailbox_id, open_mailbox_envelope,
    seal_mailbox_envelope, validate_mailbox_id,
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
pub use relay::{
    HEADER_RELAY_CLAIM, RELAY_HEADER_LEN, RelayAuthFrame, RelayErrorCode, RelayFrame, RelayHub,
    RelayOp, hash_slot_claim_token,
};
pub use server::CoordServerHandle;
pub use ui_static::{
    DEFAULT_UI_LOOPBACK_PORT, FAVICON_SVG_CSP, MAX_STATIC_ASSET_BYTES, PERMISSIONS_POLICY_UI,
    PreloadedAsset, RELAY_CLIENT_WS_PATH, UiServeConfig, UiStaticBundle, WASM_MAGIC,
    validate_relay_origin,
};

/// Production wall-clock implementation of [`epsilon_crypto::Clock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl epsilon_crypto::Clock for SystemClock {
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

impl epsilon_crypto::Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}
