use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::project::ProjectSlug;
use crate::swarm::{BoardEntryKind, BoardPayload, BoardResolution, MemberState, SwarmId};

/// Maximum length in bytes for a validated [`PeerId`].
pub const MAX_PEER_ID_LEN: usize = 128;

/// Canonical ALPN identifier for offline multi-master swarm sync frames (ADR 0016).
pub const ALPN_SWARM_SYNC: &str = "epsilon/swarm-sync/1";

/// Canonical ALPN identifier for chunked peer file transfer frames (`[D61]`, ADR 0016).
pub const ALPN_FILE_TRANSFER: &str = "epsilon/file-transfer/1";

/// Canonical ALPN identifier for zero-knowledge rendezvous envelopes (`[D52]`, ADR 0016).
pub const ALPN_RENDEZVOUS: &str = "epsilon/rendezvous/1";

/// Canonical ALPN identifier for personal mesh control plane frames (`[D66]`, ADR 0019).
pub const ALPN_MESH_CTRL: &str = "epsilon/mesh-ctrl/1";

/// Canonical ALPN identifier for cross-node agent dispatch frames (`[D66]` `[D68]`, ADR 0019).
pub const ALPN_DISPATCH: &str = "epsilon/dispatch/1";

/// Canonical ALPN identifier for cross-node proxied RPC frames (`[D66]` `[D71]`, ADR 0019).
pub const ALPN_RPC_PROXY: &str = "epsilon/rpc-proxy/1";

/// Dedicated iroh QUIC ALPN for full-duplex multiplexed NDJSON RPC + Event streams (ADR 0024).
pub const EPSILON_RPC_ALPN: &[u8] = b"/epsilon/rpc/1";

/// Dedicated iroh QUIC ALPN for 1-way ephemeral Personal Mesh v3 pairing handshakes.
pub const EPSILON_PAIR_ALPN: &[u8] = b"/epsilon/pair/1";

/// Canonical sub-ALPN identifier for full-duplex NDJSON RPC streams (`mesh.tunnel.open`, ADR 0024).
pub const ALPN_RPC_STREAM: &str = "epsilon/rpc-stream/1";

/// Minimum supported RPC wire protocol version for cross-node negotiation (ADR 0024).
pub const RPC_PROTOCOL_VERSION_MIN: u32 = 1;

/// Current RPC wire protocol version advertised during cross-node negotiation (ADR 0024).
pub const RPC_PROTOCOL_VERSION_CURRENT: u32 = 2;

/// Validated opaque peer identity (for example a hex or base32 Ed25519 EndpointId).
///
/// Must be 1..=128 ASCII bytes containing strictly alphanumeric characters, `-`, or `_` (`PR-08`).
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

/// Transport layer backing a `BusTransport` connection (`[D43]`, ADR 0016).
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

/// Capability-scoped peer role attested by a swarm join certificate (`[D39]` `[D50]`, ADR 0016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    Owner,
    Coordinator,
    Worker,
    Observer,
}

impl PeerRole {
    /// Whether this role may read swarm board posts and state.
    pub fn can_read_board(&self) -> bool {
        true
    }

    /// Whether this role may post to the swarm board and emit member state updates.
    pub fn can_post_board(&self) -> bool {
        matches!(self, Self::Owner | Self::Coordinator | Self::Worker)
    }

    /// Whether this role may administer swarm membership and revoke join certificates.
    pub fn can_admin_swarm(&self) -> bool {
        matches!(self, Self::Owner | Self::Coordinator)
    }

    /// Whether this role may initiate or receive chunked file transfers (`[D61]`).
    pub fn can_transfer_files(&self) -> bool {
        matches!(self, Self::Owner | Self::Coordinator | Self::Worker)
    }

    fn canonical_tag(&self) -> u8 {
        match self {
            Self::Owner => 1,
            Self::Coordinator => 2,
            Self::Worker => 3,
            Self::Observer => 4,
        }
    }
}

/// Claims embedded in a short-lived capability-scoped swarm join certificate (`[D39]` `[D50]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCertClaims {
    pub cert_id: String,
    pub swarm_id: SwarmId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub peer_id: PeerId,
    pub role: PeerRole,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl JoinCertClaims {
    /// Produce the deterministic, domain-separated, length-prefixed canonical signing payload
    /// bound to `ca_public_key_hex`.
    pub fn canonical_bytes_for_ca(&self, ca_public_key_hex: &str) -> Vec<u8> {
        let mut buf = Vec::with_capacity(192);
        buf.extend_from_slice(b"epsilon.bus.join_cert.v1\0");
        write_len_prefixed_str(&mut buf, ca_public_key_hex);
        write_len_prefixed_str(&mut buf, &self.cert_id);
        write_len_prefixed_str(&mut buf, self.swarm_id.as_str());
        match &self.project {
            None => buf.push(0),
            Some(slug) => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, slug.as_str());
            }
        }
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        buf.push(self.role.canonical_tag());
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf
    }
}

/// CA-signed join certificate binding a transport `PeerId` to a swarm, project scope, role,
/// and validity window (`[D39]` `[D50]`, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedJoinCert {
    pub claims: JoinCertClaims,
    pub ca_public_key_hex: String,
    pub signature_hex: String,
}

impl SignedJoinCert {
    /// Deterministic canonical signing payload covering `ca_public_key_hex` and all `claims`.
    ///
    /// Uses explicit domain separation and length-prefixed binary encoding so no two distinct
    /// certificates can collide and JSON key-ordering or whitespace never affects signatures.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.claims.canonical_bytes_for_ca(&self.ca_public_key_hex)
    }
}

/// Vector clock tracking per-peer causal progress across offline multi-master sync (`[D40]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalClock {
    #[serde(default)]
    pub entries: BTreeMap<PeerId, u64>,
}

impl CausalClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the recorded logical counter for `peer`, defaulting to `0` if absent.
    pub fn get(&self, peer: &PeerId) -> u64 {
        self.entries.get(peer).copied().unwrap_or(0)
    }

    /// Increment `peer`'s logical counter saturating at `u64::MAX` and return the new value.
    pub fn tick(&mut self, peer: &PeerId) -> u64 {
        if let Some(entry) = self.entries.get_mut(peer) {
            *entry = entry.saturating_add(1);
            *entry
        } else {
            self.entries.insert(peer.clone(), 1);
            1
        }
    }

    /// Component-wise maximum merge with `other`.
    pub fn merge(&mut self, other: &CausalClock) {
        for (peer, &remote_val) in &other.entries {
            if remote_val == 0 {
                continue;
            }
            if let Some(local_val) = self.entries.get_mut(peer) {
                if remote_val > *local_val {
                    *local_val = remote_val;
                }
            } else {
                self.entries.insert(peer.clone(), remote_val);
            }
        }
    }

    /// Return `true` iff `self` strictly causally precedes `other` (`self < other`):
    /// every component of `self` is `<=` `other`, and at least one component is strictly `<`.
    pub fn happens_before(&self, other: &CausalClock) -> bool {
        let mut strictly_less = false;
        for (peer, &lhs) in &self.entries {
            let rhs = other.get(peer);
            if lhs > rhs {
                return false;
            }
            if lhs < rhs {
                strictly_less = true;
            }
        }
        for (peer, &rhs) in &other.entries {
            let lhs = self.get(peer);
            if lhs > rhs {
                return false;
            }
            if lhs < rhs {
                strictly_less = true;
            }
        }
        strictly_less
    }

    /// Return `true` iff `self` and `other` have identical logical counters for all peers.
    pub fn equivalent(&self, other: &CausalClock) -> bool {
        for (peer, &lhs) in &self.entries {
            if lhs != other.get(peer) {
                return false;
            }
        }
        for (peer, &rhs) in &other.entries {
            if self.get(peer) != rhs {
                return false;
            }
        }
        true
    }

    /// Return `true` iff neither clock causally precedes the other and they are not equivalent.
    pub fn is_concurrent_with(&self, other: &CausalClock) -> bool {
        !self.happens_before(other) && !other.happens_before(self) && !self.equivalent(other)
    }

    fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        for (peer, &val) in &self.entries {
            write_len_prefixed_str(buf, peer.as_str());
            buf.extend_from_slice(&val.to_be_bytes());
        }
    }
}

/// Operation payload carried inside an offline multi-master [`SyncEnvelope`] (`[D40]`, `[D75]`,
/// ADR 0016, ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SyncOpKind {
    BoardPost {
        from: String,
        #[serde(default)]
        mentions: Vec<String>,
        body: String,
    },
    MemberStateUpdate {
        member: String,
        state: MemberState,
    },
    RevokeCert {
        cert_id: String,
    },
    BoardPostV2 {
        from: String,
        #[serde(default)]
        mentions: Vec<String>,
        body: String,
        #[serde(default)]
        entry_kind: BoardEntryKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<BoardPayload>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegated_by: Option<String>,
    },
    BoardResolve {
        from: String,
        target_op_id: String,
        resolution: BoardResolution,
        #[serde(default)]
        body: String,
    },
}

impl SyncOpKind {
    fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::BoardPost {
                from,
                mentions,
                body,
            } => {
                buf.push(1);
                write_len_prefixed_str(buf, from);
                buf.extend_from_slice(&(mentions.len() as u64).to_be_bytes());
                for mention in mentions {
                    write_len_prefixed_str(buf, mention);
                }
                write_len_prefixed_str(buf, body);
            }
            Self::MemberStateUpdate { member, state } => {
                buf.push(2);
                write_len_prefixed_str(buf, member);
                buf.push(member_state_tag(*state));
            }
            Self::RevokeCert { cert_id } => {
                buf.push(3);
                write_len_prefixed_str(buf, cert_id);
            }
            Self::BoardPostV2 {
                from,
                mentions,
                body,
                entry_kind,
                thread_id,
                reply_to,
                payload,
                delegated_by,
            } => {
                buf.push(4);
                write_len_prefixed_str(buf, from);
                buf.extend_from_slice(&(mentions.len() as u64).to_be_bytes());
                for mention in mentions {
                    write_len_prefixed_str(buf, mention);
                }
                write_len_prefixed_str(buf, body);
                buf.push(entry_kind.tag_byte());
                write_opt_str_bus(buf, thread_id.as_deref());
                write_opt_str_bus(buf, reply_to.as_deref());
                match payload {
                    Some(p) => {
                        buf.push(1);
                        p.write_canonical_into(buf);
                    }
                    None => buf.push(0),
                }
                if let Some(d) = delegated_by {
                    buf.push(1);
                    write_len_prefixed_str(buf, d);
                }
            }
            Self::BoardResolve {
                from,
                target_op_id,
                resolution,
                body,
            } => {
                buf.push(5);
                write_len_prefixed_str(buf, from);
                write_len_prefixed_str(buf, target_op_id);
                resolution.write_canonical_into(buf);
                write_len_prefixed_str(buf, body);
            }
        }
    }
}

fn write_opt_str_bus(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.push(1);
            write_len_prefixed_str(buf, v);
        }
        None => buf.push(0),
    }
}

/// Signed causal/CRDT sync envelope replicated across peers (`[D40]`, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEnvelope {
    pub op_id: String,
    pub swarm_id: SwarmId,
    pub author_peer: PeerId,
    pub lamport_ts: u64,
    pub clock: CausalClock,
    pub created_at_ms: u64,
    pub kind: SyncOpKind,
    pub signature_hex: String,
}

impl SyncEnvelope {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon.bus.sync_envelope.v1\0");
        write_len_prefixed_str(&mut buf, &self.op_id);
        write_len_prefixed_str(&mut buf, self.swarm_id.as_str());
        write_len_prefixed_str(&mut buf, self.author_peer.as_str());
        buf.extend_from_slice(&self.lamport_ts.to_be_bytes());
        self.clock.write_canonical_into(&mut buf);
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        self.kind.write_canonical_into(&mut buf);
        buf
    }
}

/// Zero-knowledge end-to-end encrypted envelope relayed by a hosted rendezvous service (`[D52]`).
///
/// The rendezvous server observes strictly `swarm_id_hash`, `sender_peer`, `nonce_b64`,
/// `ciphertext_b64`, and `created_at_ms`, holding zero plaintext keys or content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousEnvelope {
    pub swarm_id_hash: String,
    pub sender_peer: PeerId,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub created_at_ms: u64,
}

impl RendezvousEnvelope {
    /// Validate basic structural invariants fail-closed (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        if self.swarm_id_hash.is_empty()
            || self.swarm_id_hash.len() > 128
            || !self
                .swarm_id_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(
                "invalid swarm_id_hash: must be 1..=128 lowercase hex characters".to_owned(),
            );
        }
        if !PeerId::is_valid(self.sender_peer.as_str()) {
            return Err(format!("invalid sender_peer '{}'", self.sender_peer));
        }
        if self.nonce_b64.is_empty() {
            return Err("nonce_b64 must not be empty".to_owned());
        }
        if self.ciphertext_b64.is_empty() {
            return Err("ciphertext_b64 must not be empty".to_owned());
        }
        Ok(())
    }
}

/// Header initiating a chunked peer file transfer (`[D61]`, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTransferHeader {
    pub transfer_id: String,
    pub rel_path: String,
    pub total_bytes: u64,
    pub sha256_hex: String,
}

/// Sequential chunk belonging to an active chunked peer file transfer (`[D61]`, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTransferChunk {
    pub transfer_id: String,
    pub offset: u64,
    pub data_b64: String,
    pub eof: bool,
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn member_state_tag(state: MemberState) -> u8 {
    match state {
        MemberState::Working => 1,
        MemberState::Waiting => 2,
        MemberState::Stopped => 3,
        MemberState::Killed => 4,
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
    fn peer_role_capabilities_match_least_privilege() {
        assert!(PeerRole::Owner.can_read_board());
        assert!(PeerRole::Owner.can_post_board());
        assert!(PeerRole::Owner.can_admin_swarm());
        assert!(PeerRole::Owner.can_transfer_files());

        assert!(PeerRole::Coordinator.can_read_board());
        assert!(PeerRole::Coordinator.can_post_board());
        assert!(PeerRole::Coordinator.can_admin_swarm());
        assert!(PeerRole::Coordinator.can_transfer_files());

        assert!(PeerRole::Worker.can_read_board());
        assert!(PeerRole::Worker.can_post_board());
        assert!(!PeerRole::Worker.can_admin_swarm());
        assert!(PeerRole::Worker.can_transfer_files());

        assert!(PeerRole::Observer.can_read_board());
        assert!(!PeerRole::Observer.can_post_board());
        assert!(!PeerRole::Observer.can_admin_swarm());
        assert!(!PeerRole::Observer.can_transfer_files());
    }

    #[test]
    fn causal_clock_tick_merge_and_partial_order() {
        let a = PeerId::from("peer-a");
        let b = PeerId::from("peer-b");

        let mut c1 = CausalClock::new();
        let mut c2 = CausalClock::new();
        assert!(!c1.happens_before(&c2));
        assert!(!c1.is_concurrent_with(&c2));
        assert!(c1.equivalent(&c2));

        assert_eq!(c1.tick(&a), 1);
        assert!(c2.happens_before(&c1));
        assert!(!c1.happens_before(&c2));

        assert_eq!(c2.tick(&b), 1);
        assert!(c1.is_concurrent_with(&c2));
        assert!(!c1.happens_before(&c2));
        assert!(!c2.happens_before(&c1));

        let mut merged = c1.clone();
        merged.merge(&c2);
        assert!(c1.happens_before(&merged));
        assert!(c2.happens_before(&merged));
        assert_eq!(merged.get(&a), 1);
        assert_eq!(merged.get(&b), 1);
    }

    #[test]
    fn canonical_bytes_are_deterministic_and_injective() {
        let claims_a = JoinCertClaims {
            cert_id: "c1|x".to_owned(),
            swarm_id: SwarmId::from("sw"),
            project: Some(ProjectSlug::from("epsilon")),
            peer_id: PeerId::from("peer-a"),
            role: PeerRole::Worker,
            issued_at_ms: 100,
            expires_at_ms: 200,
        };
        let claims_b = JoinCertClaims {
            cert_id: "c1".to_owned(),
            swarm_id: SwarmId::from("x|sw"),
            project: Some(ProjectSlug::from("epsilon")),
            peer_id: PeerId::from("peer-a"),
            role: PeerRole::Worker,
            issued_at_ms: 100,
            expires_at_ms: 200,
        };
        let cert_a = SignedJoinCert {
            claims: claims_a,
            ca_public_key_hex: "aa".repeat(32),
            signature_hex: "sig1".to_owned(),
        };
        let cert_b = SignedJoinCert {
            claims: claims_b,
            ca_public_key_hex: "aa".repeat(32),
            signature_hex: "sig1".to_owned(),
        };
        assert_ne!(cert_a.canonical_bytes(), cert_b.canonical_bytes());

        // Signature hex is excluded from canonical signing payload.
        let mut cert_a_diff_sig = cert_a.clone();
        cert_a_diff_sig.signature_hex = "sig2".to_owned();
        assert_eq!(cert_a.canonical_bytes(), cert_a_diff_sig.canonical_bytes());
    }

    #[test]
    fn sync_op_board_v2_and_resolve_canonical_bytes_are_domain_separated() {
        let mut clock = CausalClock::new();
        clock.tick(&PeerId::from("peer-a"));
        let v1 = SyncEnvelope {
            op_id: "op-1".to_owned(),
            swarm_id: SwarmId::from("sw-1"),
            author_peer: PeerId::from("peer-a"),
            lamport_ts: 1,
            clock: clock.clone(),
            created_at_ms: 100,
            kind: SyncOpKind::BoardPost {
                from: "coord".to_owned(),
                mentions: vec![],
                body: "hello".to_owned(),
            },
            signature_hex: "sig".to_owned(),
        };
        let v2 = SyncEnvelope {
            kind: SyncOpKind::BoardPostV2 {
                from: "coord".to_owned(),
                mentions: vec![],
                body: "hello".to_owned(),
                entry_kind: BoardEntryKind::DecisionRequest,
                thread_id: Some("thr-1".to_owned()),
                reply_to: None,
                payload: None,
                delegated_by: None,
            },
            ..v1.clone()
        };
        let v2_delegated = SyncEnvelope {
            kind: SyncOpKind::BoardPostV2 {
                from: "chief-of-staff".to_owned(),
                mentions: vec![],
                body: "hello".to_owned(),
                entry_kind: BoardEntryKind::DecisionRequest,
                thread_id: Some("thr-1".to_owned()),
                reply_to: None,
                payload: None,
                delegated_by: Some("user".to_owned()),
            },
            ..v1.clone()
        };
        let v2_delegated_none = SyncEnvelope {
            kind: SyncOpKind::BoardPostV2 {
                from: "chief-of-staff".to_owned(),
                mentions: vec![],
                body: "hello".to_owned(),
                entry_kind: BoardEntryKind::DecisionRequest,
                thread_id: Some("thr-1".to_owned()),
                reply_to: None,
                payload: None,
                delegated_by: None,
            },
            ..v1.clone()
        };
        assert_ne!(
            v2_delegated.canonical_bytes(),
            v2_delegated_none.canonical_bytes()
        );
        assert!(
            v2_delegated
                .canonical_bytes()
                .starts_with(&v2_delegated_none.canonical_bytes())
        );
        let res = SyncEnvelope {
            kind: SyncOpKind::BoardResolve {
                from: "coord".to_owned(),
                target_op_id: "op-1".to_owned(),
                resolution: BoardResolution {
                    status: crate::swarm::BoardResolutionStatus::Approved,
                    chosen_option: Some("hyperrepo".to_owned()),
                    rationale: Some("fast".to_owned()),
                    resolved_by: Some("coord".to_owned()),
                    resolved_at_ms: Some(200),
                    resolver_op_id: None,
                },
                body: "approved".to_owned(),
            },
            ..v1.clone()
        };
        assert_ne!(v1.canonical_bytes(), v2.canonical_bytes());
        assert_ne!(v2.canonical_bytes(), res.canonical_bytes());
        assert_ne!(v1.canonical_bytes(), res.canonical_bytes());
    }
}
