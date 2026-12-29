//! Peer identity, transport path/health metadata, structured mesh error codes,
//! tunnel upgrade responses, and signed peer endpoint gossip records.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::rendezvous::{write_len_prefixed_str, write_opt_str};

/// Maximum length in bytes for a validated [`PeerId`].
pub const MAX_PEER_ID_LEN: usize = 128;

/// Maximum length in bytes for a validated node label.
pub const MAX_NODE_LABEL_LEN: usize = 128;

/// Current wire schema version for invite tokens.
pub const MESH_INVITE_TOKEN_VERSION: u32 = 1;

/// Minimum supported RPC wire protocol version for cross-node negotiation.
pub const RPC_PROTOCOL_VERSION_MIN: u32 = 1;

/// Current RPC wire protocol version advertised during cross-node negotiation.
pub const RPC_PROTOCOL_VERSION_CURRENT: u32 = 2;

/// Default domain separation prefix for [`SignedPeerEndpointRecord::canonical_bytes`].
pub const DEFAULT_PEER_ENDPOINT_DOMAIN: &[u8] = b"epsilon-peer-endpoint-v1\0";

/// Validated opaque peer identity (for example a hex or base32 Ed25519 EndpointId).
///
/// Must be 1..=128 ASCII bytes containing strictly alphanumeric characters, `-`, or `_`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PeerId(pub String);

impl PeerId {
    /// Return `true` iff `raw` is a valid peer identity (`1..=128` ASCII `[A-Za-z0-9_-]`).
    pub fn is_valid(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_PEER_ID_LEN {
            return false;
        }
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    }

    /// Validate and construct a [`PeerId`], failing closed on invalid characters or length.
    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if !Self::is_valid(&s) {
            return Err(format!(
                "invalid peer id '{s}': must be 1..={MAX_PEER_ID_LEN} ASCII alphanumeric, '-', or '_' characters"
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for PeerId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for PeerId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for PeerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Transport layer backing a peer-to-peer bus connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportLayer {
    LocalUnix,
    SshStdio,
    IrohQuic,
}

impl TransportLayer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalUnix => "local_unix",
            Self::SshStdio => "ssh_stdio",
            Self::IrohQuic => "iroh_quic",
        }
    }
}

impl fmt::Display for TransportLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active transport path observed for a mesh peer.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TransportPath {
    Local,
    DirectQuic,
    Relay,
    Unreachable,
    #[default]
    Unknown,
}

impl TransportPath {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::DirectQuic => "direct_quic",
            Self::Relay => "relay",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for TransportPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fine-grained reachability and compatibility state for a mesh node.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NodeHealthState {
    Online,
    Degraded,
    #[default]
    Offline,
    Revoked,
    VersionSkew,
    AuthDenied,
}

impl NodeHealthState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
            Self::Revoked => "revoked",
            Self::VersionSkew => "version_skew",
            Self::AuthDenied => "auth_denied",
        }
    }
}

impl fmt::Display for NodeHealthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured machine-readable mesh transport and authorization error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshErrorKind {
    PeerUnknown,
    PeerAmbiguous,
    PeerOffline,
    PeerRevoked,
    VersionSkew,
    AuthDenied,
    PolicyDenied,
    LocalMeshDisabled,
    ProxyHopLimit,
    CertExpired,
}

impl MeshErrorKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PeerUnknown => "peer_unknown",
            Self::PeerAmbiguous => "peer_ambiguous",
            Self::PeerOffline => "peer_offline",
            Self::PeerRevoked => "peer_revoked",
            Self::VersionSkew => "version_skew",
            Self::AuthDenied => "auth_denied",
            Self::PolicyDenied => "policy_denied",
            Self::LocalMeshDisabled => "local_mesh_disabled",
            Self::ProxyHopLimit => "proxy_hop_limit",
            Self::CertExpired => "cert_expired",
        }
    }

    /// Structured JSON-RPC server error code (`-32040..-32049`).
    pub const fn rpc_error_code(&self) -> i32 {
        match self {
            Self::PeerUnknown => -32040,
            Self::PeerAmbiguous => -32041,
            Self::PeerOffline => -32042,
            Self::PeerRevoked => -32043,
            Self::VersionSkew => -32044,
            Self::AuthDenied => -32045,
            Self::PolicyDenied => -32046,
            Self::LocalMeshDisabled => -32047,
            Self::ProxyHopLimit => -32048,
            Self::CertExpired => -32049,
        }
    }
}

impl fmt::Display for MeshErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Descriptive host capabilities advertised by a mesh node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapabilities {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub has_gui: bool,
    #[serde(default)]
    pub has_gpu: bool,
    #[serde(default)]
    pub can_enroll_ephemeral: bool,
}

/// Upgrade response returned before splicing raw NDJSON frames onto an authenticated RPC stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelOpenResponse {
    pub attached: bool,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub transport_path: TransportPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default)]
    pub writable: bool,
}

/// Cryptographically signed peer endpoint announcement for self-healing address gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPeerEndpointRecord {
    pub peer_id: PeerId,
    pub endpoint_epoch_ms: u64,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub signature_hex: String,
}

impl SignedPeerEndpointRecord {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload using
    /// [`DEFAULT_PEER_ENDPOINT_DOMAIN`].
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_bytes_with_domain(DEFAULT_PEER_ENDPOINT_DOMAIN)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload with an
    /// explicit caller-supplied domain separator.
    pub fn canonical_bytes_with_domain(&self, domain: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(domain);
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        buf.extend_from_slice(&self.endpoint_epoch_ms.to_be_bytes());
        buf.extend_from_slice(&(self.direct_addrs.len() as u64).to_be_bytes());
        for addr in &self.direct_addrs {
            write_len_prefixed_str(&mut buf, addr);
        }
        write_opt_str(&mut buf, self.relay_url.as_deref());
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_id_validates_strict_ascii_charset_and_length() {
        assert!(PeerId::is_valid("peer-01_ABCxyz"));
        assert!(PeerId::is_valid(&"a".repeat(MAX_PEER_ID_LEN)));

        assert!(!PeerId::is_valid(""));
        assert!(!PeerId::is_valid(&"a".repeat(MAX_PEER_ID_LEN + 1)));
        assert!(!PeerId::is_valid("peer with space"));
        assert!(!PeerId::is_valid("peer/slash"));
        assert!(!PeerId::is_valid("peer:colon"));
        assert!(!PeerId::is_valid("peer\0nul"));
        assert!(PeerId::parse("../bad").is_err());
    }

    #[test]
    fn signed_peer_endpoint_record_canonical_bytes_domain_separated_and_injective() {
        let rec_a = SignedPeerEndpointRecord {
            peer_id: PeerId::from("peer-a"),
            endpoint_epoch_ms: 1_700_000_000_000,
            direct_addrs: vec!["10.0.0.1:4433".to_owned(), "10.0.0.2:4433".to_owned()],
            relay_url: Some("https://relay.example.com".to_owned()),
            signature_hex: String::new(),
        };
        let mut rec_b = rec_a.clone();
        rec_b.direct_addrs = vec!["10.0.0.1:443310.0.0.2:4433".to_owned()];
        assert_ne!(rec_a.canonical_bytes(), rec_b.canonical_bytes());

        let mut rec_epoch = rec_a.clone();
        rec_epoch.endpoint_epoch_ms += 1;
        assert_ne!(rec_a.canonical_bytes(), rec_epoch.canonical_bytes());

        let mut rec_no_relay = rec_a.clone();
        rec_no_relay.relay_url = None;
        assert_ne!(rec_a.canonical_bytes(), rec_no_relay.canonical_bytes());

        assert!(
            rec_a
                .canonical_bytes()
                .starts_with(DEFAULT_PEER_ENDPOINT_DOMAIN)
        );
        assert_ne!(
            rec_a.canonical_bytes(),
            rec_a.canonical_bytes_with_domain(b"custom-endpoint-domain-v1\0")
        );
    }

    #[test]
    fn tunnel_open_response_and_mesh_error_kind_round_trip() {
        let resp = TunnelOpenResponse {
            attached: true,
            mode: "iroh_quic".to_owned(),
            peer_id: Some(PeerId::from("peer-orcrist")),
            label: Some("orcrist".to_owned()),
            transport_path: TransportPath::DirectQuic,
            rtt_ms: Some(3),
            active_addr: Some("10.0.0.5:49152".to_owned()),
            daemon_version: Some("0.1.0".to_owned()),
            protocol_version: Some(2),
            writable: true,
        };
        let wire = serde_json::to_string(&resp).expect("serialize TunnelOpenResponse");
        let back: TunnelOpenResponse =
            serde_json::from_str(&wire).expect("deserialize TunnelOpenResponse");
        assert_eq!(back, resp);

        assert_eq!(MeshErrorKind::VersionSkew.rpc_error_code(), -32044);
        assert_eq!(MeshErrorKind::ProxyHopLimit.rpc_error_code(), -32048);
        assert_eq!(NodeHealthState::default(), NodeHealthState::Offline);
        assert_eq!(TransportPath::default(), TransportPath::Unknown);
    }
}
