//! Configuration and public capability advertisement types for `trustless-coord`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use http::HeaderMap;
use mesh_crypto::Zeroizing;
use mesh_crypto::encoding::decode_strict_lowercase_hex;
use mesh_crypto::push::VapidKeyPair;
use mesh_wire::PeerId;
use serde::{Deserialize, Serialize};

use crate::brand::CoordBrandConfig;
use crate::discovery::{
    MAX_DISCOVERED_COORDS, validate_bare_domain, validate_discovered_coord_origin,
};
use crate::error::{CoordError, CoordResult};
use crate::ui_static::{RELAY_CLIENT_WS_PATH, UiServeConfig};

/// Default wire protocol version advertised by `/v1/info`.
pub const COORD_PROTOCOL_VERSION: &str = CoordBrandConfig::EPSILON_DEFAULT.protocol_version;

/// Default maximum failed pairing attempts before a pairing slot is permanently burned (`410 Gone`).
pub const MAX_PAIR_ATTEMPTS: u8 = 3;

/// Minimum configurable failed pairing attempts before slot burn.
pub const MIN_PIN_ATTEMPTS: u8 = 1;

/// Maximum configurable failed pairing attempts before slot burn.
pub const MAX_CONFIGURABLE_PIN_ATTEMPTS: u8 = 10;

/// Default pairing slot TTL in milliseconds (5 minutes).
pub const DEFAULT_PAIR_TTL_MS: u64 = 300_000;

/// Minimum pairing slot TTL in milliseconds (1 second).
pub const MIN_PAIR_TTL_MS: u64 = 1_000;

/// Maximum pairing slot TTL in milliseconds (15 minutes).
pub const MAX_PAIR_TTL_MS: u64 = 900_000;

/// Default maximum concurrent TCP connections enforced by `CoordServerHandle`.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// Default maximum HTTP request body size (256 KiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

/// Default deadline for first-frame `RelayOp::Auth` on `/v1/relay/*` WebSockets (5 seconds).
pub const DEFAULT_RELAY_AUTH_TIMEOUT_MS: u64 = 5_000;

/// Default maximum payload bytes per blind-relay binary frame (256 KiB).
pub const DEFAULT_MAX_RELAY_FRAME_BYTES: usize = 256 * 1024;

/// Default maximum concurrent daemon slots registered on the blind WSS relay.
pub const DEFAULT_MAX_RELAY_SLOTS: usize = 1_024;

/// Default maximum concurrent multiplexed streams per relay client socket.
pub const DEFAULT_MAX_STREAMS_PER_CLIENT: usize = 64;

/// Default maximum concurrent multiplexed streams per relay daemon socket.
pub const DEFAULT_MAX_STREAMS_PER_DAEMON: usize = 128;

/// Default per-stream outbound queue bound (in frames).
pub const DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES: usize = 64;

/// Default initial per-stream directional credit window (in `Data` frames).
pub const DEFAULT_RELAY_INITIAL_CREDITS: u32 = 32;

/// Default maximum per-stream directional credit window cap (in `Data` frames).
pub const DEFAULT_RELAY_MAX_CREDITS: u32 = 256;

/// Default maximum watched daemon slots per relay client via `RelayOp::WatchSlot` (ADR 0029).
pub const DEFAULT_MAX_WATCHED_SLOTS_PER_CLIENT: usize = 16;

/// Bounded DoS and memory limits for the blind E2EE WSS stream relay (`/v1/relay/*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayStreamLimits {
    pub max_relay_slots: usize,
    pub max_streams_per_client: usize,
    pub max_streams_per_daemon: usize,
    pub max_relay_frame_bytes: usize,
    pub per_stream_queue_frames: usize,
    pub initial_stream_credits: u32,
    pub max_stream_credits: u32,
    pub auth_timeout_ms: u64,
    /// Hard cap on slots a single client WebSocket may watch via `RelayOp::WatchSlot` (ADR 0029).
    pub max_watched_slots_per_client: usize,
}

impl Default for RelayStreamLimits {
    fn default() -> Self {
        Self {
            max_relay_slots: DEFAULT_MAX_RELAY_SLOTS,
            max_streams_per_client: DEFAULT_MAX_STREAMS_PER_CLIENT,
            max_streams_per_daemon: DEFAULT_MAX_STREAMS_PER_DAEMON,
            max_relay_frame_bytes: DEFAULT_MAX_RELAY_FRAME_BYTES,
            per_stream_queue_frames: DEFAULT_RELAY_PER_STREAM_QUEUE_FRAMES,
            initial_stream_credits: DEFAULT_RELAY_INITIAL_CREDITS,
            max_stream_credits: DEFAULT_RELAY_MAX_CREDITS,
            auth_timeout_ms: DEFAULT_RELAY_AUTH_TIMEOUT_MS,
            max_watched_slots_per_client: DEFAULT_MAX_WATCHED_SLOTS_PER_CLIENT,
        }
    }
}

impl RelayStreamLimits {
    /// Validate blind-relay bounds fail-closed before binding.
    pub fn validate(&self) -> CoordResult<()> {
        if self.max_relay_slots == 0 {
            return Err(CoordError::InvalidInput(
                "relay max_relay_slots must be >= 1".to_owned(),
            ));
        }
        if self.max_streams_per_client == 0 {
            return Err(CoordError::InvalidInput(
                "relay max_streams_per_client must be >= 1".to_owned(),
            ));
        }
        if self.max_streams_per_daemon == 0 {
            return Err(CoordError::InvalidInput(
                "relay max_streams_per_daemon must be >= 1".to_owned(),
            ));
        }
        if self.max_relay_frame_bytes < 128 {
            return Err(CoordError::InvalidInput(
                "relay max_relay_frame_bytes must be >= 128".to_owned(),
            ));
        }
        if self.per_stream_queue_frames == 0 {
            return Err(CoordError::InvalidInput(
                "relay per_stream_queue_frames must be >= 1".to_owned(),
            ));
        }
        if self.initial_stream_credits == 0 || self.initial_stream_credits > self.max_stream_credits
        {
            return Err(CoordError::InvalidInput(
                "relay initial_stream_credits must be in 1..=max_stream_credits".to_owned(),
            ));
        }
        if self.auth_timeout_ms == 0 {
            return Err(CoordError::InvalidInput(
                "relay auth_timeout_ms must be >= 1".to_owned(),
            ));
        }
        if self.max_watched_slots_per_client == 0 {
            return Err(CoordError::InvalidInput(
                "relay max_watched_slots_per_client must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Relay and NAT traversal configuration hook advertised to clients via `GET /v1/info`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// Optional co-hosted or referenced `iroh-relay` HTTPS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_relay_url: Option<String>,
    /// Optional STUN server URLs for NAT discovery hints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stun_urls: Vec<String>,
}

/// Private operator hosting mode configuration (ADR 0027).
///
/// Supports constant-time bearer token, Ed25519 `NodeId` allowlist (with pinned public key),
/// and/or Personal Mesh root CA certificate verification (`mesh_crypto::verify_node_cert`).
/// Fails closed if all mechanisms are empty.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateModeConfig {
    /// Optional bearer token verified in constant time via `mesh_crypto::constant_time_eq`.
    pub access_token: Option<String>,
    /// Allowed `PeerId`s mapped to their pinned 64-hex Ed25519 public key.
    /// If a `PeerId` is itself a 64-hex Ed25519 public key, it can also be inserted via
    /// [`Self::allow_node_id`].
    pub allowed_nodes: BTreeMap<PeerId, String>,
    /// Allowed Personal Mesh root CA 64-hex Ed25519 public keys for `X-Epsilon-Node-Cert`.
    pub allowed_ca_pubkeys_hex: BTreeSet<String>,
    /// Maximum tolerated clock skew for signed request timestamps (default 120 seconds).
    pub max_auth_skew_ms: u64,
}

impl Default for PrivateModeConfig {
    fn default() -> Self {
        Self {
            access_token: None,
            allowed_nodes: BTreeMap::new(),
            allowed_ca_pubkeys_hex: BTreeSet::new(),
            max_auth_skew_ms: 120_000,
        }
    }
}

impl PrivateModeConfig {
    /// Create a Private mode config guarded by a bearer access token.
    pub fn with_token(token: impl Into<String>) -> Self {
        Self {
            access_token: Some(token.into()),
            ..Self::default()
        }
    }

    /// Allow a `PeerId` whose identifier IS its 64-hex Ed25519 public key.
    pub fn allow_node_id(&mut self, node_id: PeerId, pubkey_hex: impl Into<String>) -> &mut Self {
        self.allowed_nodes.insert(node_id, pubkey_hex.into());
        self
    }

    /// Allow any node presenting a valid `SignedNodeCert` chained to `ca_pubkey_hex`.
    pub fn allow_ca_pubkey(&mut self, ca_pubkey_hex: impl Into<String>) -> &mut Self {
        self.allowed_ca_pubkeys_hex.insert(ca_pubkey_hex.into());
        self
    }
}

impl fmt::Debug for PrivateModeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateModeConfig")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_nodes_count", &self.allowed_nodes.len())
            .field("allowed_ca_pubkeys_hex", &self.allowed_ca_pubkeys_hex)
            .field("max_auth_skew_ms", &self.max_auth_skew_ms)
            .finish()
    }
}

/// Open ("Kind-Soul") operator hosting mode configuration (ADR 0027).
///
/// Requires zero accounts while enforcing stateless Proof-of-Work and per-client
/// token-bucket rate limiting alongside strict storage caps.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenModeConfig {
    /// Required leading zero bits on `SHA256("eps-pow-v1" || ...)` (`0..=32`).
    /// Live deployment difficulty is `"TBD, measure first"`.
    pub pow_difficulty_bits: u8,
    /// Body size threshold (in bytes) above which `pow_large_body_extra_bits` is added to the
    /// required PoW difficulty for large snapshot/directory writes (`"TBD, measure first"`).
    pub pow_large_body_threshold_bytes: usize,
    /// Optional additional PoW leading zero bits required when request body length is at least
    /// `pow_large_body_threshold_bytes` (clamped at 32; `"TBD, measure first"`).
    pub pow_large_body_extra_bits: u8,
    /// Validity window for PoW timestamps in milliseconds.
    pub pow_ttl_ms: u64,
    /// Per-client token bucket burst capacity.
    pub rate_limit_capacity: u32,
    /// Per-client token bucket refill rate (tokens per second).
    pub rate_limit_refill_per_sec: f64,
}

impl Default for OpenModeConfig {
    fn default() -> Self {
        Self {
            pow_difficulty_bits: 12,
            pow_large_body_threshold_bytes: 16 * 1024,
            pow_large_body_extra_bits: 0,
            pow_ttl_ms: 120_000,
            rate_limit_capacity: 60,
            rate_limit_refill_per_sec: 10.0,
        }
    }
}

impl OpenModeConfig {
    /// Compute the effective body-size-tiered PoW difficulty for a request of `body_len` bytes.
    pub fn effective_pow_difficulty_bits(&self, body_len: usize) -> u8 {
        if self.pow_difficulty_bits == 0 {
            return 0;
        }
        if self.pow_large_body_extra_bits > 0 && body_len >= self.pow_large_body_threshold_bytes {
            self.pow_difficulty_bits
                .saturating_add(self.pow_large_body_extra_bits)
                .min(32)
        } else {
            self.pow_difficulty_bits.min(32)
        }
    }
}

/// Dual operator hosting mode (ADR 0027).
#[derive(Debug, Clone)]
pub enum HostingMode {
    Private(PrivateModeConfig),
    Open(OpenModeConfig),
}

impl HostingMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Private(_) => "private",
            Self::Open(_) => "open",
        }
    }
}

/// Bounded limits for the blinded endpoint directory store (v1 & Sealed Directory v2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLimits {
    pub max_entries: usize,
    pub max_ttl_ms: u64,
    pub max_direct_addrs: usize,
    /// Maximum decoded AEAD ciphertext byte length for Sealed Directory v2 records (default 8 KiB).
    pub max_sealed_ciphertext_bytes: usize,
}

impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_ttl_ms: 24 * 60 * 60 * 1000,
            max_direct_addrs: 16,
            max_sealed_ciphertext_bytes: 8 * 1024,
        }
    }
}

/// Bounded limits for the PAKE / mobile PIN pairing broker.
#[derive(Debug, Clone, PartialEq)]
pub struct PairingLimits {
    pub max_slots: usize,
    pub default_ttl_ms: u64,
    pub max_ttl_ms: u64,
    pub max_pin_attempts: u8,
    pub per_slot_rate_capacity: u32,
    pub per_slot_rate_refill_per_sec: f64,
}

impl Default for PairingLimits {
    fn default() -> Self {
        Self {
            max_slots: 4_096,
            default_ttl_ms: DEFAULT_PAIR_TTL_MS,
            max_ttl_ms: MAX_PAIR_TTL_MS,
            max_pin_attempts: MAX_PAIR_ATTEMPTS,
            per_slot_rate_capacity: 12,
            per_slot_rate_refill_per_sec: 2.0,
        }
    }
}

impl PairingLimits {
    /// Validate pairing limits fail-closed (`max_pin_attempts` in `1..=10`, TTL bounds sane).
    pub fn validate(&self) -> CoordResult<()> {
        if !(MIN_PIN_ATTEMPTS..=MAX_CONFIGURABLE_PIN_ATTEMPTS).contains(&self.max_pin_attempts) {
            return Err(CoordError::InvalidInput(format!(
                "max_pin_attempts {} out of allowed range {}..={}",
                self.max_pin_attempts, MIN_PIN_ATTEMPTS, MAX_CONFIGURABLE_PIN_ATTEMPTS
            )));
        }
        if self.default_ttl_ms < MIN_PAIR_TTL_MS || self.default_ttl_ms > MAX_PAIR_TTL_MS {
            return Err(CoordError::InvalidInput(format!(
                "default_ttl_ms {} out of allowed range {}..={}",
                self.default_ttl_ms, MIN_PAIR_TTL_MS, MAX_PAIR_TTL_MS
            )));
        }
        if self.max_ttl_ms < self.default_ttl_ms || self.max_ttl_ms > MAX_PAIR_TTL_MS {
            return Err(CoordError::InvalidInput(format!(
                "max_ttl_ms {} must be in {}..={}",
                self.max_ttl_ms, self.default_ttl_ms, MAX_PAIR_TTL_MS
            )));
        }
        Ok(())
    }
}

/// Bounded ring-buffer, per-tenant isolation, and global byte/TTL caps for the zero-knowledge
/// mailbox store (ADR 0027, ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxLimits {
    pub max_envelopes_per_mailbox: usize,
    pub max_bytes_per_mailbox: usize,
    pub max_mailboxes: usize,
    pub max_total_bytes: usize,
    pub max_envelope_bytes: usize,
    pub max_ttl_ms: u64,
    pub default_ttl_ms: u64,
    /// Maximum distinct mailboxes attributable to a single client key (`"TBD, measure first"`).
    pub max_mailboxes_per_client: usize,
    /// Maximum total buffered bytes attributable to a single client key (`"TBD, measure first"`).
    pub max_bytes_per_client: usize,
}

impl Default for MailboxLimits {
    fn default() -> Self {
        Self {
            max_envelopes_per_mailbox: 128,
            max_bytes_per_mailbox: 512 * 1024,
            max_mailboxes: 4_096,
            max_total_bytes: 32 * 1024 * 1024,
            max_envelope_bytes: 64 * 1024,
            max_ttl_ms: 7 * 24 * 60 * 60 * 1000,
            default_ttl_ms: 24 * 60 * 60 * 1000,
            max_mailboxes_per_client: 64,
            max_bytes_per_client: 2 * 1024 * 1024,
        }
    }
}

/// Separate bounded resource pool for cold-open `SnapshotSlot + DeltaTail` storage (ADR 0029).
/// Operational defaults are `"TBD, measure first"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLimits {
    pub max_slots: usize,
    pub max_base_snapshot_bytes: usize,
    pub max_deltas_per_slot: usize,
    pub max_delta_tail_bytes: usize,
    pub max_total_bytes: usize,
    pub max_ttl_ms: u64,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_slots: 1_024,
            max_base_snapshot_bytes: 128 * 1024,
            max_deltas_per_slot: 32,
            max_delta_tail_bytes: 128 * 1024,
            max_total_bytes: 32 * 1024 * 1024,
            max_ttl_ms: 7 * 24 * 60 * 60 * 1000,
        }
    }
}

impl SnapshotLimits {
    /// Validate snapshot limits fail-closed before binding.
    pub fn validate(&self) -> CoordResult<()> {
        if self.max_slots == 0 {
            return Err(CoordError::InvalidInput(
                "snapshot max_slots must be >= 1".to_owned(),
            ));
        }
        if self.max_base_snapshot_bytes < 4096 {
            return Err(CoordError::InvalidInput(
                "snapshot max_base_snapshot_bytes must be >= 4096".to_owned(),
            ));
        }
        if self.max_total_bytes < self.max_base_snapshot_bytes {
            return Err(CoordError::InvalidInput(
                "snapshot max_total_bytes must be >= max_base_snapshot_bytes".to_owned(),
            ));
        }
        if self.max_ttl_ms == 0 {
            return Err(CoordError::InvalidInput(
                "snapshot max_ttl_ms must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Strictly isolated bounded storage pool for ephemeral Tier A `STREAM`-chunked `/v1/blobs/*`
/// staging (ADR 0029). Separate from [`MailboxLimits`] and [`SnapshotLimits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobLimits {
    pub max_chunk_bytes: usize,
    pub max_chunks_per_blob: u32,
    pub max_blobs_per_client: usize,
    pub max_bytes_per_client: usize,
    pub max_total_bytes: usize,
    pub max_ttl_ms: u64,
}

impl Default for BlobLimits {
    fn default() -> Self {
        Self {
            max_chunk_bytes: 256 * 1024 + 64,
            max_chunks_per_blob: 64,
            max_blobs_per_client: 64,
            max_bytes_per_client: 32 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_ttl_ms: 24 * 60 * 60 * 1000,
        }
    }
}

impl BlobLimits {
    /// Validate blob store limits fail-closed before binding.
    pub fn validate(&self) -> CoordResult<()> {
        if self.max_chunk_bytes < 64 {
            return Err(CoordError::InvalidInput(
                "blob max_chunk_bytes must be >= 64".to_owned(),
            ));
        }
        if self.max_chunks_per_blob == 0 {
            return Err(CoordError::InvalidInput(
                "blob max_chunks_per_blob must be >= 1".to_owned(),
            ));
        }
        if self.max_blobs_per_client == 0 {
            return Err(CoordError::InvalidInput(
                "blob max_blobs_per_client must be >= 1".to_owned(),
            ));
        }
        if self.max_bytes_per_client < self.max_chunk_bytes {
            return Err(CoordError::InvalidInput(
                "blob max_bytes_per_client must be >= max_chunk_bytes".to_owned(),
            ));
        }
        if self.max_total_bytes < self.max_bytes_per_client {
            return Err(CoordError::InvalidInput(
                "blob max_total_bytes must be >= max_bytes_per_client".to_owned(),
            ));
        }
        if self.max_ttl_ms == 0 {
            return Err(CoordError::InvalidInput(
                "blob max_ttl_ms must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Public push capability advertisement returned inside [`CoordServerInfo`] (`GET /v1/info`)
/// (ADR 0029 `[D89]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_push_vapid_pubkey_b64url: Option<String>,
    #[serde(default)]
    pub apns_gateway_available: bool,
    #[serde(default)]
    pub webhook_relay_available: bool,
}

/// Multi-tenant bounds and rate-limit parameters for the Tier A blind push registry (ADR 0029).
/// Operational defaults are `"TBD, measure first"`.
#[derive(Debug, Clone, PartialEq)]
pub struct PushLimits {
    pub max_topics: usize,
    pub max_topics_per_client: usize,
    pub max_targets_per_topic: usize,
    pub max_ttl_ms: u64,
    pub default_ttl_ms: u64,
    pub max_ciphertext_bytes: usize,
    pub trigger_burst_capacity: u32,
    pub trigger_refill_per_sec: f64,
    pub coalesce_window_ms: u64,
}

impl Default for PushLimits {
    fn default() -> Self {
        Self {
            max_topics: 4_096,
            max_topics_per_client: 32,
            max_targets_per_topic: 8,
            max_ttl_ms: 30 * 24 * 60 * 60 * 1000,
            default_ttl_ms: 7 * 24 * 60 * 60 * 1000,
            max_ciphertext_bytes: 3 * 1024,
            trigger_burst_capacity: 10,
            trigger_refill_per_sec: 1.0,
            coalesce_window_ms: 2_000,
        }
    }
}

impl PushLimits {
    pub fn validate(&self) -> CoordResult<()> {
        if self.max_topics == 0 {
            return Err(CoordError::InvalidInput(
                "push max_topics must be >= 1".to_owned(),
            ));
        }
        if self.max_topics_per_client == 0 {
            return Err(CoordError::InvalidInput(
                "push max_topics_per_client must be >= 1".to_owned(),
            ));
        }
        if self.max_targets_per_topic == 0 {
            return Err(CoordError::InvalidInput(
                "push max_targets_per_topic must be >= 1".to_owned(),
            ));
        }
        if self.max_ttl_ms == 0 || self.default_ttl_ms == 0 {
            return Err(CoordError::InvalidInput(
                "push TTL limits must be >= 1".to_owned(),
            ));
        }
        if self.max_ciphertext_bytes == 0 || self.max_ciphertext_bytes > 3 * 1024 {
            return Err(CoordError::InvalidInput(
                "push max_ciphertext_bytes must be in 1..=3072".to_owned(),
            ));
        }
        if self.trigger_burst_capacity == 0 {
            return Err(CoordError::InvalidInput(
                "push trigger_burst_capacity must be >= 1".to_owned(),
            ));
        }
        if !self.trigger_refill_per_sec.is_finite() || self.trigger_refill_per_sec < 0.0 {
            return Err(CoordError::InvalidInput(
                "push trigger_refill_per_sec must be finite and >= 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Operator configuration for Tier A blind push delivery (`VAPID ES256`, `WebhookRelay` origin
/// allowlist, and APNs capability advertisement) (ADR 0029 `[D89]`).
#[derive(Clone, Default)]
pub struct PushConfig {
    /// Optional 64-char lowercase hex P-256 scalar for RFC 8292 Web Push VAPID signing.
    pub vapid_secret_hex: Option<Zeroizing<String>>,
    /// Operator contact URI (`mailto:...` or `https://...`) for VAPID `sub` claim.
    pub vapid_subject: Option<String>,
    /// Advertise direct APNs gateway availability in `/v1/info`.
    pub apns_gateway_available: bool,
    /// Strict operator-configured allowlist of `https://host[:port]` origins permitted for
    /// `PushTarget::WebhookRelay` (empty = fail-closed, all `WebhookRelay` targets rejected).
    pub allowed_webhook_relay_origins: Vec<String>,
    /// Optional bearer token sent when forwarding to an allowlisted `WebhookRelay` gateway.
    pub webhook_relay_bearer_token: Option<String>,
    /// Strictly `false` in production; explicit test-only knob enabling loopback targets in
    /// local integration tests without weakening non-loopback SSRF / allowlist checks.
    pub allow_loopback_push_targets: bool,
}

impl fmt::Debug for PushConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushConfig")
            .field(
                "vapid_secret_hex",
                &self.vapid_secret_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("vapid_subject", &self.vapid_subject)
            .field("apns_gateway_available", &self.apns_gateway_available)
            .field(
                "allowed_webhook_relay_origins",
                &self.allowed_webhook_relay_origins,
            )
            .field(
                "webhook_relay_bearer_token",
                &self
                    .webhook_relay_bearer_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "allow_loopback_push_targets",
                &self.allow_loopback_push_targets,
            )
            .finish()
    }
}

impl PushConfig {
    pub fn load_vapid_keypair(&self) -> CoordResult<Option<VapidKeyPair>> {
        let Some(ref hex_str) = self.vapid_secret_hex else {
            return Ok(None);
        };
        let bytes = decode_strict_lowercase_hex::<32>(hex_str.as_str()).ok_or_else(|| {
            CoordError::InvalidInput(
                "push vapid_secret_hex must be 64 lowercase hexadecimal characters".to_owned(),
            )
        })?;
        let kp = VapidKeyPair::from_secret_bytes(&bytes)?;
        Ok(Some(kp))
    }

    pub fn validate(&self) -> CoordResult<()> {
        let _ = self.load_vapid_keypair()?;
        for origin in &self.allowed_webhook_relay_origins {
            crate::http_hardening::validate_http_target_url(
                origin,
                self.allow_loopback_push_targets,
                self.allow_loopback_push_targets,
            )?;
        }
        Ok(())
    }
}

/// Complete configuration for a `trustless-coord` HTTP/WebSocket server instance.
#[derive(Debug, Clone)]
pub struct CoordServerConfig {
    pub bind_addr: SocketAddr,
    pub hosting_mode: HostingMode,
    pub relay: RelayConfig,
    pub directory_limits: DirectoryLimits,
    pub pairing_limits: PairingLimits,
    pub mailbox_limits: MailboxLimits,
    pub snapshot_limits: SnapshotLimits,
    pub blob_limits: BlobLimits,
    pub relay_limits: RelayStreamLimits,
    pub push_limits: PushLimits,
    pub push: PushConfig,
    /// Optional path for pure-Rust atomic snapshot persistence of unexpired encrypted mailbox state.
    pub storage_path: Option<PathBuf>,
    /// Optional directory for per-slot atomic `SnapshotSlot + DeltaTail` files
    /// (`<dir>/snapshots/<slot_id>.json`).
    pub snapshot_storage_dir: Option<PathBuf>,
    /// Optional directory for per-chunk atomic `/v1/blobs/*` files
    /// (`<dir>/blobs/<2-hex-prefix>/<blob_slot_id>/chunk_<index>.enc`).
    pub blob_storage_dir: Option<PathBuf>,
    pub max_body_bytes: usize,
    /// When `false` (default), ignore `X-Forwarded-For` and rate-limit strictly by TCP `peer_addr.ip()`.
    /// When `true`, extract the rightmost valid IP from `X-Forwarded-For` (resisting client-side
    /// leftmost spoofing behind a trusted reverse proxy), falling back to `peer_addr.ip()`.
    pub trust_forwarded_for: bool,
    /// Maximum concurrent TCP/WebSocket connections allowed (`>= 1`, fail-closed).
    pub max_connections: usize,
    /// Optional static PWA WebUI hosting configuration (`--serve-ui <DIR>`).
    pub ui_serve: UiServeConfig,
    /// Optional public DNS hostname for static well-known discovery (`--public-domain`).
    pub public_domain: Option<String>,
    /// Optional explicit coordinator `https://` origins served by static well-known discovery
    /// (`--well-known-coord`, max 2). Overrides `public_domain` when non-empty.
    pub well_known_coords: Vec<String>,
    /// Wire-level brand and cryptographic domain configuration (defaults to Epsilon parity).
    pub brand: CoordBrandConfig,
}

impl Default for CoordServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            hosting_mode: HostingMode::Open(OpenModeConfig::default()),
            relay: RelayConfig::default(),
            directory_limits: DirectoryLimits::default(),
            pairing_limits: PairingLimits::default(),
            mailbox_limits: MailboxLimits::default(),
            snapshot_limits: SnapshotLimits::default(),
            blob_limits: BlobLimits::default(),
            relay_limits: RelayStreamLimits::default(),
            push_limits: PushLimits::default(),
            push: PushConfig::default(),
            storage_path: None,
            snapshot_storage_dir: None,
            blob_storage_dir: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            trust_forwarded_for: false,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            ui_serve: UiServeConfig::default(),
            public_domain: None,
            well_known_coords: Vec::new(),
            brand: CoordBrandConfig::EPSILON_DEFAULT,
        }
    }
}

impl CoordServerConfig {
    /// Resolve and validate effective coordinator origins for `GET /.well-known/epsilon.json`.
    ///
    /// Returns an empty `Vec` when neither `well_known_coords` nor `public_domain` is configured
    /// (in which case `GET /.well-known/epsilon.json` serves `404 Not Found`).
    pub fn effective_well_known_coords(&self) -> CoordResult<Vec<String>> {
        if !self.well_known_coords.is_empty() {
            if self.well_known_coords.len() > MAX_DISCOVERED_COORDS {
                return Err(CoordError::InvalidInput(format!(
                    "well_known_coords has {} entries (maximum allowed is {MAX_DISCOVERED_COORDS})",
                    self.well_known_coords.len()
                )));
            }
            let mut out = Vec::with_capacity(self.well_known_coords.len());
            for raw in &self.well_known_coords {
                let canonical = validate_discovered_coord_origin(raw, false)?;
                if !out.contains(&canonical) {
                    out.push(canonical);
                }
            }
            return Ok(out);
        }
        if let Some(ref domain) = self.public_domain {
            let normalized = validate_bare_domain(domain)?;
            return Ok(vec![format!("https://{normalized}")]);
        }
        Ok(Vec::new())
    }

    /// Validate server configuration fail-closed before binding.
    pub fn validate(&self) -> CoordResult<()> {
        self.brand.validate()?;
        if self.max_connections == 0 {
            return Err(CoordError::InvalidInput(
                "max_connections must be >= 1".to_owned(),
            ));
        }
        if self.mailbox_limits.max_total_bytes == 0 {
            return Err(CoordError::InvalidInput(
                "max_total_bytes must be >= 1".to_owned(),
            ));
        }
        if let Some(ref domain) = self.public_domain {
            validate_bare_domain(domain)?;
        }
        self.effective_well_known_coords()?;
        self.pairing_limits.validate()?;
        self.snapshot_limits.validate()?;
        self.blob_limits.validate()?;
        self.relay_limits.validate()?;
        self.push_limits.validate()?;
        self.push.validate()?;
        self.ui_serve.validate()?;
        Ok(())
    }
}

/// Read an operator Private-mode access token from a runtime file path, trimming trailing `\r`/`\n`
/// and failing closed on missing, unreadable, or empty files (never exposing secret contents).
pub fn read_access_token_file(path: &Path) -> CoordResult<Zeroizing<String>> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        CoordError::InvalidInput(format!(
            "failed to read access token file '{}': {e}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        return Err(CoordError::InvalidInput(format!(
            "access token file '{}' is empty",
            path.display()
        )));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Resolve mutually exclusive `--access-token` vs `--access-token-file` fail-closed.
pub fn resolve_access_token(
    inline_token: Option<String>,
    token_file: Option<&Path>,
) -> CoordResult<Option<String>> {
    match (inline_token, token_file) {
        (Some(_), Some(_)) => Err(CoordError::InvalidInput(
            "cannot specify both --access-token and --access-token-file".to_owned(),
        )),
        (None, Some(path)) => {
            let tok = read_access_token_file(path)?;
            Ok(Some((*tok).clone()))
        }
        (Some(tok), None) => {
            if tok.trim().is_empty() {
                return Err(CoordError::InvalidInput(
                    "access token cannot be empty".to_owned(),
                ));
            }
            Ok(Some(tok))
        }
        (None, None) => Ok(None),
    }
}

/// Resolve mutually exclusive `--storage-path` vs `--state-dir` (`<DIR>/mailbox.snapshot.json`).
pub fn resolve_storage_path(
    storage_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
) -> CoordResult<Option<PathBuf>> {
    match (storage_path, state_dir) {
        (Some(_), Some(_)) => Err(CoordError::InvalidInput(
            "cannot specify both --storage-path and --state-dir".to_owned(),
        )),
        (None, Some(dir)) => Ok(Some(dir.join("mailbox.snapshot.json"))),
        (Some(path), None) => Ok(Some(path)),
        (None, None) => Ok(None),
    }
}

/// Extract the effective client IP for rate limiting.
///
/// When `trust_forwarded_for` is `false`, `X-Forwarded-For` is ignored completely and `peer_addr.ip()`
/// is returned. When `true`, the **rightmost valid IP** in `X-Forwarded-For` is returned (preventing
/// client-side leftmost XFF spoofing behind a trusted reverse proxy), falling back to `peer_addr.ip()`.
pub fn extract_client_ip(
    peer_addr: SocketAddr,
    headers: &HeaderMap,
    trust_forwarded_for: bool,
) -> IpAddr {
    if !trust_forwarded_for {
        return peer_addr.ip();
    }
    for header_val in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for part in raw.rsplit(',') {
            let candidate = part.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = candidate.parse::<IpAddr>() {
                return ip;
            }
        }
    }
    peer_addr.ip()
}

fn default_relay_ws_path() -> String {
    RELAY_CLIENT_WS_PATH.to_owned()
}

/// Public server info returned by `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordServerInfo {
    pub protocol_version: String,
    pub hosting_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_difficulty_bits: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_large_body_threshold_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_large_body_extra_bits: Option<u8>,
    pub relay: RelayConfig,
    pub max_envelope_bytes: usize,
    pub max_mailbox_ttl_ms: u64,
    pub max_pair_attempts: u8,
    #[serde(default)]
    pub ui_hosted: bool,
    #[serde(default = "default_relay_ws_path")]
    pub relay_ws_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_capabilities: Option<PushCapabilities>,
}
