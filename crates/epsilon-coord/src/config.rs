//! Configuration and public capability advertisement types for `epsilon-coord` (ADR 0027).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use epsilon_proto::PeerId;
use serde::{Deserialize, Serialize};

/// Wire protocol version advertised by `/v1/info`.
pub const COORD_PROTOCOL_VERSION: &str = "epsilon-coord/v1";

/// Maximum failed pairing attempts before a pairing slot is permanently burned (`410 Gone`).
pub const MAX_PAIR_ATTEMPTS: u8 = 3;

/// Default pairing slot TTL in milliseconds (5 minutes).
pub const DEFAULT_PAIR_TTL_MS: u64 = 300_000;

/// Maximum pairing slot TTL in milliseconds (15 minutes).
pub const MAX_PAIR_TTL_MS: u64 = 900_000;

/// Default maximum HTTP request body size (256 KiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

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
/// and/or Personal Mesh root CA certificate verification (`epsilon_crypto::verify_node_cert`).
/// Fails closed if all mechanisms are empty.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateModeConfig {
    /// Optional bearer token verified in constant time via `epsilon_crypto::constant_time_eq`.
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
            pow_ttl_ms: 120_000,
            rate_limit_capacity: 60,
            rate_limit_refill_per_sec: 10.0,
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

/// Bounded limits for the blinded endpoint directory store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLimits {
    pub max_entries: usize,
    pub max_ttl_ms: u64,
    pub max_direct_addrs: usize,
}

impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_ttl_ms: 24 * 60 * 60 * 1000,
            max_direct_addrs: 16,
        }
    }
}

/// Bounded limits for the PAKE / mobile PIN pairing broker.
#[derive(Debug, Clone, PartialEq)]
pub struct PairingLimits {
    pub max_slots: usize,
    pub default_ttl_ms: u64,
    pub max_ttl_ms: u64,
    pub per_slot_rate_capacity: u32,
    pub per_slot_rate_refill_per_sec: f64,
}

impl Default for PairingLimits {
    fn default() -> Self {
        Self {
            max_slots: 4_096,
            default_ttl_ms: DEFAULT_PAIR_TTL_MS,
            max_ttl_ms: MAX_PAIR_TTL_MS,
            per_slot_rate_capacity: 12,
            per_slot_rate_refill_per_sec: 2.0,
        }
    }
}

/// Bounded ring-buffer and global byte/TTL caps for the zero-knowledge mailbox store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxLimits {
    pub max_envelopes_per_mailbox: usize,
    pub max_bytes_per_mailbox: usize,
    pub max_mailboxes: usize,
    pub max_total_bytes: usize,
    pub max_envelope_bytes: usize,
    pub max_ttl_ms: u64,
    pub default_ttl_ms: u64,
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
        }
    }
}

/// Complete configuration for an `epsilon-coord` HTTP/WebSocket server instance.
#[derive(Debug, Clone)]
pub struct CoordServerConfig {
    pub bind_addr: SocketAddr,
    pub hosting_mode: HostingMode,
    pub relay: RelayConfig,
    pub directory_limits: DirectoryLimits,
    pub pairing_limits: PairingLimits,
    pub mailbox_limits: MailboxLimits,
    /// Optional path for pure-Rust atomic snapshot persistence of unexpired encrypted mailbox state.
    pub storage_path: Option<PathBuf>,
    pub max_body_bytes: usize,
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
            storage_path: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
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
    pub relay: RelayConfig,
    pub max_envelope_bytes: usize,
    pub max_mailbox_ttl_ms: u64,
    pub max_pair_attempts: u8,
}
