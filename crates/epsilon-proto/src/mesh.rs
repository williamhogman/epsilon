//! Pure protocol types for the Personal Multi-Project, Multi-Node Mesh (`[D66]`, `[D67]`, ADR 0019).
//!
//! Performs zero OS or network I/O and compiles cleanly on `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::PeerId;
use crate::project::{CosBoundaryPolicy, ProjectRecord, ProjectSlug, ReplicationScope};
use crate::scope::ScopeId;
use crate::session::SessionId;
use crate::swarm::{SwarmId, SwarmRoster};

/// Current wire schema version for [`MeshInviteToken`].
pub const MESH_INVITE_TOKEN_VERSION: u32 = 1;

/// Maximum length in bytes for a validated node label (`PR-08`).
pub const MAX_NODE_LABEL_LEN: usize = 128;

/// Trust tier attested for a node inside a Personal Mesh (`[D66]`, `[D67]`, ADR 0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeTrustTier {
    OwnerDevice,
    DevServer,
    EphemeralVm,
}

impl NodeTrustTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OwnerDevice => "owner_device",
            Self::DevServer => "dev_server",
            Self::EphemeralVm => "ephemeral_vm",
        }
    }

    fn canonical_tag(&self) -> u8 {
        match self {
            Self::OwnerDevice => 1,
            Self::DevServer => 2,
            Self::EphemeralVm => 3,
        }
    }
}

impl fmt::Display for NodeTrustTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Descriptive host capabilities advertised by a mesh node (`[D66]`, ADR 0019).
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

/// Claims embedded in a Personal Mesh node certificate (`[D66]`, `[D67]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertClaims {
    pub cert_id: String,
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    #[serde(default)]
    pub can_enroll_ephemeral: bool,
    #[serde(default)]
    pub allowed_projects: Vec<ProjectSlug>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub delegation_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cert_id: Option<String>,
}

impl NodeCertClaims {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload bound to
    /// `issuer_public_key_hex`.
    ///
    /// Uses a distinct domain tag (`epsilon-mesh-node-cert-v1\0`) so payloads can never collide
    /// with `JoinCertClaims` or `SyncEnvelope` signatures (`PR-08`).
    pub fn canonical_bytes_for_issuer(&self, issuer_public_key_hex: &str) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-mesh-node-cert-v1\0");
        write_len_prefixed_str(&mut buf, issuer_public_key_hex);
        write_len_prefixed_str(&mut buf, &self.cert_id);
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        write_len_prefixed_str(&mut buf, &self.label);
        buf.push(self.trust_tier.canonical_tag());
        buf.push(u8::from(self.can_enroll_ephemeral));
        buf.extend_from_slice(&(self.allowed_projects.len() as u64).to_be_bytes());
        for slug in &self.allowed_projects {
            write_len_prefixed_str(&mut buf, slug.as_str());
        }
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf.push(self.delegation_depth);
        match &self.issuer_cert_id {
            None => buf.push(0),
            Some(issuer_cert_id) => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, issuer_cert_id);
            }
        }
        buf
    }
}

/// Signed Personal Mesh node certificate supporting root issuance (depth 0) and constrained
/// `DevServer -> EphemeralVm` delegated enrollment (depth 1) (`[D67]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNodeCert {
    pub claims: NodeCertClaims,
    pub issuer_public_key_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_chain: Option<Box<SignedNodeCert>>,
}

impl SignedNodeCert {
    /// Deterministic canonical signing payload covering `issuer_public_key_hex` and all `claims`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.claims
            .canonical_bytes_for_issuer(&self.issuer_public_key_hex)
    }

    /// Return the root Mesh CA public key hex anchoring this certificate chain, if structurally
    /// well-formed (depth 0 uses `issuer_public_key_hex`; depth 1 uses the delegate's
    /// `issuer_public_key_hex`).
    pub fn root_ca_public_key_hex(&self) -> Option<&str> {
        match (
            self.claims.delegation_depth,
            self.delegation_chain.as_deref(),
        ) {
            (0, None) => Some(self.issuer_public_key_hex.as_str()),
            (1, Some(delegate))
                if delegate.claims.delegation_depth == 0 && delegate.delegation_chain.is_none() =>
            {
                Some(delegate.issuer_public_key_hex.as_str())
            }
            _ => None,
        }
    }
}

/// Logical authorization scope carried on multiplexed `iroh` QUIC bus streams (`[D66]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamScope {
    MeshControl,
    Swarm {
        swarm_id: SwarmId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
}

/// Enrolled WebAuthn `ES256` (`P-256`) passkey record persisted on a browser `PeerRecord`
/// for mandatory `UV=1` hardware approval enforcement (`[D68]`, `[D70]`, `PR-08`, ADR 0027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnCredentialRecord {
    /// Unpadded RFC 4648 base64url-encoded WebAuthn credential ID.
    pub credential_id_b64url: String,
    /// Expected Relying Party ID (lowercase hostname, e.g. `"app.example.com"`).
    pub rp_id: String,
    /// Exact bound browser origin (e.g. `"https://app.example.com"`).
    pub origin: String,
    /// 64-character lowercase hex-encoded P-256 affine X coordinate (32 bytes).
    pub cose_x_hex: String,
    /// 64-character lowercase hex-encoded P-256 affine Y coordinate (32 bytes).
    pub cose_y_hex: String,
    /// Last verified authenticator monotonic signature counter.
    #[serde(default)]
    pub sign_count: u32,
    /// Timestamp (ms since epoch) when the credential was enrolled.
    pub enrolled_at_ms: u64,
}

/// WebAuthn `ES256` (`P-256`) `webauthn.get` assertion attached to a browser peer's
/// `card.respond` approval request (`[D68]`, `[D70]`, `PR-08`, ADR 0027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnApprovalAssertion {
    /// Unpadded base64url-encoded credential ID matching the enrolled `WebAuthnCredentialRecord`.
    pub credential_id_b64url: String,
    /// Unpadded base64url-encoded raw `authenticatorData` bytes (min 37 bytes).
    pub authenticator_data_b64url: String,
    /// Unpadded base64url-encoded raw UTF-8 `clientDataJSON` bytes.
    pub client_data_json_b64url: String,
    /// Unpadded base64url-encoded ASN.1 DER `ES256` (`P-256`) ECDSA signature bytes.
    pub signature_der_b64url: String,
}

/// Persisted peer membership record inside a node's Personal Mesh peer directory (`[D66]`, `[D67]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    #[serde(default)]
    pub can_enroll_ephemeral: bool,
    pub cert: SignedNodeCert,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub capabilities: NodeCapabilities,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_by_cert_id: Option<String>,
    pub paired_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_x25519_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_credential: Option<WebAuthnCredentialRecord>,
}

/// Out-of-band onboarding token bootstrapping a new peer into a Personal Mesh (`[D66]`, `[D67]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshInviteToken {
    pub version: u32,
    pub mesh_ca_public_key_hex: String,
    pub inviter_peer_id: PeerId,
    pub inviter_label: String,
    #[serde(default)]
    pub inviter_direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_relay_url: Option<String>,
    pub inviter_cert: SignedNodeCert,
    pub issued_cert: SignedNodeCert,
    pub expires_at_ms: u64,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// Cryptographically signed RPC proxy request exchanged over `ALPN_RPC_PROXY`
/// (`epsilon/rpc-proxy/1`, `[D68]`, `[D71]`, `PR-08`, ADR 0019, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcProxyRequest {
    pub request_id: String,
    pub requester_peer: PeerId,
    pub target_peer: PeerId,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub hop_count: u8,
    pub signature_hex: String,
}

impl RpcProxyRequest {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload (`PR-08`).
    ///
    /// Uses a distinct domain tag (`epsilon-rpc-proxy-req-v1\0`) and canonical sorted JSON
    /// encoding for `params` so payloads are injective and never collide with other mesh frames.
    ///
    /// When `hop_count == 0` the canonical bytes remain byte-compatible with v1 signatures; any
    /// non-zero `hop_count` appends a distinct sentinel + hop byte so hop tampering invalidates
    /// the Ed25519 signature (`SEC-10`, ADR 0024).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-rpc-proxy-req-v1\0");
        write_len_prefixed_str(&mut buf, &self.request_id);
        write_len_prefixed_str(&mut buf, self.requester_peer.as_str());
        write_len_prefixed_str(&mut buf, self.target_peer.as_str());
        write_len_prefixed_str(&mut buf, &self.method);
        write_canonical_json_value(&mut buf, &self.params);
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        if self.hop_count > 0 {
            buf.push(0xFF);
            buf.push(self.hop_count);
        }
        buf
    }
}

/// Cryptographically signed read-only RPC proxy response exchanged over `ALPN_RPC_PROXY`
/// (`epsilon/rpc-proxy/1`, `[D68]`, `[D71]`, `PR-08`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcProxyResponse {
    pub request_id: String,
    pub responder_peer: PeerId,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub handled_at_ms: u64,
    pub signature_hex: String,
}

impl RpcProxyResponse {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload (`PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-rpc-proxy-resp-v1\0");
        write_len_prefixed_str(&mut buf, &self.request_id);
        write_len_prefixed_str(&mut buf, self.responder_peer.as_str());
        buf.push(u8::from(self.ok));
        match &self.result {
            None => buf.push(0),
            Some(val) => {
                buf.push(1);
                write_canonical_json_value(&mut buf, val);
            }
        }
        match &self.error {
            None => buf.push(0),
            Some(err) => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, err);
            }
        }
        buf.extend_from_slice(&self.handled_at_ms.to_be_bytes());
        buf
    }
}

/// Exhaustive compile-time allowlist of read-only RPC methods permitted over `ALPN_RPC_PROXY`
/// (`epsilon/rpc-proxy/1`, `OPP-12`, `[D68]`, `[D85]`, `PR-08`, ADR 0021).
///
/// Replaces manually synchronized string tables across core, daemon, gateway, and CLI so every
/// read-only proxy handler is checked exhaustively at compile time. All mutating, executing,
/// policy, approval, mesh, transfer, git, MCP, or session-write RPCs are structurally excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReadOnlyProxyMethod {
    #[serde(rename = "daemon.info")]
    DaemonInfo,
    #[serde(rename = "project.list")]
    ProjectList,
    #[serde(rename = "project.get")]
    ProjectGet,
    #[serde(rename = "swarm.list")]
    SwarmList,
    #[serde(rename = "swarm.status")]
    SwarmStatus,
    #[serde(rename = "swarm.tree")]
    SwarmTree,
    #[serde(rename = "agent.list")]
    AgentList,
    #[serde(rename = "agent.get")]
    AgentGet,
    #[serde(rename = "agent.tree")]
    AgentTree,
    #[serde(rename = "board.tail")]
    BoardTail,
    #[serde(rename = "board.list")]
    BoardList,
    #[serde(rename = "board.threads")]
    BoardThreads,
    #[serde(rename = "card.list")]
    CardList,
    #[serde(rename = "card.show")]
    CardShow,
    #[serde(rename = "session.list")]
    SessionList,
    #[serde(rename = "session.open")]
    SessionOpen,
    #[serde(rename = "session.tree")]
    SessionTree,
    #[serde(rename = "task.list")]
    TaskList,
    #[serde(rename = "task.status")]
    TaskStatus,
    #[serde(rename = "inbox.list")]
    InboxList,
    #[serde(rename = "telemetry.status")]
    TelemetryStatus,
    #[serde(rename = "artifact.stat")]
    ArtifactStat,
    #[serde(rename = "artifact.get")]
    ArtifactGet,
    #[serde(rename = "artifact.read")]
    ArtifactRead,
    #[serde(rename = "artifact.list")]
    ArtifactList,
    #[serde(rename = "file.stat")]
    FileStat,
    #[serde(rename = "file.read")]
    FileRead,
    #[serde(rename = "file.diff")]
    FileDiff,
}

impl ReadOnlyProxyMethod {
    /// All 28 permitted read-only RPC proxy methods in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::DaemonInfo,
        Self::ProjectList,
        Self::ProjectGet,
        Self::SwarmList,
        Self::SwarmStatus,
        Self::SwarmTree,
        Self::AgentList,
        Self::AgentGet,
        Self::AgentTree,
        Self::BoardTail,
        Self::BoardList,
        Self::BoardThreads,
        Self::CardList,
        Self::CardShow,
        Self::SessionList,
        Self::SessionOpen,
        Self::SessionTree,
        Self::TaskList,
        Self::TaskStatus,
        Self::InboxList,
        Self::TelemetryStatus,
        Self::ArtifactStat,
        Self::ArtifactGet,
        Self::ArtifactRead,
        Self::ArtifactList,
        Self::FileStat,
        Self::FileRead,
        Self::FileDiff,
    ];

    /// Exact wire RPC method names matching [`Self::ALL`].
    pub const ALL_NAMES: &'static [&'static str] = &[
        "daemon.info",
        "project.list",
        "project.get",
        "swarm.list",
        "swarm.status",
        "swarm.tree",
        "agent.list",
        "agent.get",
        "agent.tree",
        "board.tail",
        "board.list",
        "board.threads",
        "card.list",
        "card.show",
        "session.list",
        "session.open",
        "session.tree",
        "task.list",
        "task.status",
        "inbox.list",
        "telemetry.status",
        "artifact.stat",
        "artifact.get",
        "artifact.read",
        "artifact.list",
        "file.stat",
        "file.read",
        "file.diff",
    ];

    /// Exact wire RPC method name for this read-only proxy method.
    pub const fn as_method_name(self) -> &'static str {
        match self {
            Self::DaemonInfo => "daemon.info",
            Self::ProjectList => "project.list",
            Self::ProjectGet => "project.get",
            Self::SwarmList => "swarm.list",
            Self::SwarmStatus => "swarm.status",
            Self::SwarmTree => "swarm.tree",
            Self::AgentList => "agent.list",
            Self::AgentGet => "agent.get",
            Self::AgentTree => "agent.tree",
            Self::BoardTail => "board.tail",
            Self::BoardList => "board.list",
            Self::BoardThreads => "board.threads",
            Self::CardList => "card.list",
            Self::CardShow => "card.show",
            Self::SessionList => "session.list",
            Self::SessionOpen => "session.open",
            Self::SessionTree => "session.tree",
            Self::TaskList => "task.list",
            Self::TaskStatus => "task.status",
            Self::InboxList => "inbox.list",
            Self::TelemetryStatus => "telemetry.status",
            Self::ArtifactStat => "artifact.stat",
            Self::ArtifactGet => "artifact.get",
            Self::ArtifactRead => "artifact.read",
            Self::ArtifactList => "artifact.list",
            Self::FileStat => "file.stat",
            Self::FileRead => "file.read",
            Self::FileDiff => "file.diff",
        }
    }

    /// Parse an exact wire RPC method name into a [`ReadOnlyProxyMethod`], failing closed on any
    /// mutating or unknown method.
    pub fn from_method_name(name: &str) -> Option<Self> {
        match name {
            "daemon.info" => Some(Self::DaemonInfo),
            "project.list" => Some(Self::ProjectList),
            "project.get" => Some(Self::ProjectGet),
            "swarm.list" => Some(Self::SwarmList),
            "swarm.status" => Some(Self::SwarmStatus),
            "swarm.tree" => Some(Self::SwarmTree),
            "agent.list" => Some(Self::AgentList),
            "agent.get" => Some(Self::AgentGet),
            "agent.tree" => Some(Self::AgentTree),
            "board.tail" => Some(Self::BoardTail),
            "board.list" => Some(Self::BoardList),
            "board.threads" => Some(Self::BoardThreads),
            "card.list" => Some(Self::CardList),
            "card.show" => Some(Self::CardShow),
            "session.list" => Some(Self::SessionList),
            "session.open" => Some(Self::SessionOpen),
            "session.tree" => Some(Self::SessionTree),
            "task.list" => Some(Self::TaskList),
            "task.status" => Some(Self::TaskStatus),
            "inbox.list" => Some(Self::InboxList),
            "telemetry.status" => Some(Self::TelemetryStatus),
            "artifact.stat" => Some(Self::ArtifactStat),
            "artifact.get" => Some(Self::ArtifactGet),
            "artifact.read" => Some(Self::ArtifactRead),
            "artifact.list" => Some(Self::ArtifactList),
            "file.stat" => Some(Self::FileStat),
            "file.read" => Some(Self::FileRead),
            "file.diff" => Some(Self::FileDiff),
            _ => None,
        }
    }
}

impl fmt::Display for ReadOnlyProxyMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_method_name())
    }
}

impl FromStr for ReadOnlyProxyMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_method_name(s).ok_or_else(|| {
            format!("rpc proxy method '{s}' is blocked (not in strict read-only allowlist)")
        })
    }
}

/// Wire frame multiplexed on `ALPN_RPC_PROXY` (`epsilon/rpc-proxy/1`, `[D68]`, `[D71]`, ADR 0019).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum RpcProxyWireFrame {
    Request(RpcProxyRequest),
    Response(RpcProxyResponse),
}

/// Best-effort per-node project token spend report (`[D71]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSpendReport {
    pub peer_id: PeerId,
    pub peer_label: String,
    pub project: ProjectSlug,
    #[serde(default)]
    pub spent_prompt_tokens: u64,
    #[serde(default)]
    pub spent_output_tokens: u64,
    #[serde(default)]
    pub spent_total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cap_total_tokens: Option<u64>,
    pub reported_at_ms: u64,
}

/// Aggregated cross-node project `TokenBudget` summary preserving local fail-closed caps
/// (`[D71]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossNodeBudgetSummary {
    pub project: ProjectSlug,
    #[serde(default)]
    pub local_spent_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cap_total: Option<u64>,
    #[serde(default)]
    pub aggregate_spent_total: u64,
    #[serde(default)]
    pub per_node: Vec<ProjectSpendReport>,
}

/// Six-tier zero-trust security access class for every daemon RPC method (`SEC-01..SEC-06`,
/// `[D68]`, ADR 0019, ADR 0024).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcAccessClass {
    /// Strictly local Unix socket only; unconditionally denied over remote iroh QUIC for all tiers.
    LocalOnly,
    /// Privileged node/owner administrative operations; remote `OwnerDevice` only.
    OwnerAdmin,
    /// Project-scoped mutations; `OwnerDevice` (scoped if `allowed_projects` set) or policy-gated
    /// `DevServer` (`Auto` in `inbound-policy.json`); hard-denied for `EphemeralVm`.
    ProjectMutate,
    /// Project-scoped read/inspection operations with strict precheck and response post-filtering.
    ScopedRead,
    /// Node-level non-mutating metadata and summary reads.
    NodeRead,
    /// Full-duplex live event subscription (`events.subscribe`).
    EventStream,
}

impl RpcAccessClass {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::OwnerAdmin => "owner_admin",
            Self::ProjectMutate => "project_mutate",
            Self::ScopedRead => "scoped_read",
            Self::NodeRead => "node_read",
            Self::EventStream => "event_stream",
        }
    }
}

impl fmt::Display for RpcAccessClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exhaustive compile-time catalog of every daemon JSON-RPC method with zero catch-alls
/// (`SEC-01`, `SEC-03`, `[D68]`, ADR 0019, ADR 0024).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DaemonRpcMethod {
    // --- LocalOnly (28) ---
    #[serde(rename = "mesh.init")]
    MeshInit,
    #[serde(rename = "mesh.join")]
    MeshJoin,
    #[serde(rename = "mesh.pair")]
    MeshPair,
    #[serde(rename = "mesh.pair.start")]
    MeshPairStart,
    #[serde(rename = "mesh.pair.status")]
    MeshPairStatus,
    #[serde(rename = "mesh.pair.confirm")]
    MeshPairConfirm,
    #[serde(rename = "mesh.pair.cancel")]
    MeshPairCancel,
    #[serde(rename = "mesh.pair.join")]
    MeshPairJoin,
    #[serde(rename = "mesh.relay.set")]
    MeshRelaySet,
    #[serde(rename = "mesh.relay.clear")]
    MeshRelayClear,
    #[serde(rename = "mesh.invite")]
    MeshInvite,
    #[serde(rename = "mesh.revoke")]
    MeshRevoke,
    #[serde(rename = "mesh.ca.export")]
    MeshCaExport,
    #[serde(rename = "mesh.cert.issue")]
    MeshCertIssue,
    #[serde(rename = "mesh.cert.verify")]
    MeshCertVerify,
    #[serde(rename = "bus.cert.issue")]
    BusCertIssue,
    #[serde(rename = "bus.cert.verify")]
    BusCertVerify,
    #[serde(rename = "inbox.pairing_uri")]
    InboxPairingUri,
    #[serde(rename = "mesh.rendezvous.configure")]
    MeshRendezvousConfigure,
    #[serde(rename = "mesh.rendezvous.status")]
    MeshRendezvousStatus,
    #[serde(rename = "mesh.rendezvous.resolve_contact")]
    MeshRendezvousResolveContact,
    #[serde(rename = "mesh.rendezvous.drain_notes")]
    MeshRendezvousDrainNotes,
    #[serde(rename = "policy.set")]
    PolicySet,
    #[serde(rename = "mesh.gateway.proxy")]
    MeshGatewayProxy,
    #[serde(rename = "mesh.tunnel.open")]
    MeshTunnelOpen,
    #[serde(rename = "bus.rendezvous.announce")]
    BusRendezvousAnnounce,
    #[serde(rename = "bus.rendezvous.discover")]
    BusRendezvousDiscover,
    #[serde(rename = "bus.rendezvous.post")]
    BusRendezvousPost,
    #[serde(rename = "mesh.rendezvous.announce")]
    MeshRendezvousAnnounce,
    #[serde(rename = "mesh.rendezvous.discover")]
    MeshRendezvousDiscover,
    #[serde(rename = "mesh.rendezvous.post")]
    MeshRendezvousPost,
    #[serde(rename = "mesh.rendezvous.poll")]
    MeshRendezvousPoll,
    #[serde(rename = "swarm.sync.configure")]
    SwarmSyncConfigure,
    #[serde(rename = "swarm.sync.push")]
    SwarmSyncPush,
    #[serde(rename = "swarm.sync.pull")]
    SwarmSyncPull,

    // --- OwnerAdmin ---
    #[serde(rename = "daemon.drain")]
    DaemonDrain,
    #[serde(rename = "mesh.webauthn.enroll")]
    MeshWebauthnEnroll,
    #[serde(rename = "project.create")]
    ProjectCreate,
    #[serde(rename = "project.update")]
    ProjectUpdate,
    #[serde(rename = "project.delete")]
    ProjectDelete,
    #[serde(rename = "project.resolve_slug")]
    ProjectResolveSlug,
    #[serde(rename = "user_agent.init")]
    UserAgentInit,
    #[serde(rename = "user_agent.status")]
    UserAgentStatus,
    #[serde(rename = "user_agent.migrate")]
    UserAgentMigrate,
    #[serde(rename = "user_agent.prompt")]
    UserAgentPrompt,
    #[serde(rename = "user_agent.fence")]
    UserAgentFence,
    #[serde(rename = "user_agent.backup.export")]
    UserAgentBackupExport,
    #[serde(rename = "user_agent.backup.apply")]
    UserAgentBackupApply,
    #[serde(rename = "cos.list")]
    CosList,
    #[serde(rename = "cos.enable")]
    CosEnable,
    #[serde(rename = "cos.disable")]
    CosDisable,
    #[serde(rename = "cos.status")]
    CosStatus,
    #[serde(rename = "cos.digest")]
    CosDigest,
    #[serde(rename = "cos.prompt")]
    CosPrompt,
    #[serde(rename = "cos.migrate")]
    CosMigrate,
    #[serde(rename = "cos.fence")]
    CosFence,
    #[serde(rename = "cos.backup.export")]
    CosBackupExport,
    #[serde(rename = "cos.backup.apply")]
    CosBackupApply,
    #[serde(rename = "inbox.approve")]
    InboxApprove,
    #[serde(rename = "inbox.approve_signed")]
    InboxApproveSigned,
    #[serde(rename = "inbox.deny")]
    InboxDeny,
    #[serde(rename = "inbox.respond")]
    InboxRespond,
    #[serde(rename = "inbox.triage")]
    InboxTriage,
    #[serde(rename = "mesh.gateway.snapshot")]
    MeshGatewaySnapshot,
    #[serde(rename = "models.cache.create")]
    ModelsCacheCreate,
    #[serde(rename = "models.cache.get")]
    ModelsCacheGet,
    #[serde(rename = "models.cache.list")]
    ModelsCacheList,
    #[serde(rename = "models.cache.update_ttl")]
    ModelsCacheUpdateTtl,
    #[serde(rename = "models.cache.delete")]
    ModelsCacheDelete,
    #[serde(rename = "models.files.upload")]
    ModelsFilesUpload,
    #[serde(rename = "models.files.get")]
    ModelsFilesGet,
    #[serde(rename = "models.files.list")]
    ModelsFilesList,
    #[serde(rename = "models.files.delete")]
    ModelsFilesDelete,
    #[serde(rename = "gemini.cache.create")]
    GeminiCacheCreate,
    #[serde(rename = "gemini.cache.get")]
    GeminiCacheGet,
    #[serde(rename = "gemini.cache.list")]
    GeminiCacheList,
    #[serde(rename = "gemini.cache.update_ttl")]
    GeminiCacheUpdateTtl,
    #[serde(rename = "gemini.cache.delete")]
    GeminiCacheDelete,
    #[serde(rename = "gemini.file.upload")]
    GeminiFileUpload,
    #[serde(rename = "gemini.file.get")]
    GeminiFileGet,
    #[serde(rename = "gemini.file.list")]
    GeminiFileList,
    #[serde(rename = "gemini.file.delete")]
    GeminiFileDelete,
    #[serde(rename = "telemetry.record_reflection")]
    TelemetryRecordReflection,
    #[serde(rename = "telemetry.synthesize")]
    TelemetrySynthesize,
    #[serde(rename = "telemetry.mark_resolved")]
    TelemetryMarkResolved,
    #[serde(rename = "telemetry.verify_outcomes")]
    TelemetryVerifyOutcomes,
    #[serde(rename = "telemetry.schedule_synthesis")]
    TelemetryScheduleSynthesis,
    #[serde(rename = "telemetry.calibrate")]
    TelemetryCalibrate,
    #[serde(rename = "agent.nudge")]
    AgentNudge,
    #[serde(rename = "agent.unstick")]
    AgentUnstick,
    #[serde(rename = "agent.salvage")]
    AgentSalvage,
    #[serde(rename = "artifact.gc")]
    ArtifactGc,
    #[serde(rename = "compute.providers")]
    ComputeProviders,
    #[serde(rename = "compute.provision")]
    ComputeProvision,
    #[serde(rename = "compute.list")]
    ComputeList,
    #[serde(rename = "compute.status")]
    ComputeStatus,
    #[serde(rename = "compute.destroy")]
    ComputeDestroy,

    // --- ProjectMutate (44) ---
    #[serde(rename = "swarm.create")]
    SwarmCreate,
    #[serde(rename = "swarm.add")]
    SwarmAdd,
    #[serde(rename = "swarm.kill")]
    SwarmKill,
    #[serde(rename = "swarm.archive")]
    SwarmArchive,
    #[serde(rename = "swarm.model")]
    SwarmModel,
    #[serde(rename = "swarm.set_model")]
    SwarmSetModel,
    #[serde(rename = "board.post")]
    BoardPost,
    #[serde(rename = "board.resolve")]
    BoardResolve,
    #[serde(rename = "card.ask")]
    CardAsk,
    #[serde(rename = "card.post")]
    CardPost,
    #[serde(rename = "card.respond")]
    CardRespond,
    #[serde(rename = "card.resolve")]
    CardResolve,
    #[serde(rename = "card.cancel")]
    CardCancel,
    #[serde(rename = "card.triage")]
    CardTriage,
    #[serde(rename = "session.create")]
    SessionCreate,
    #[serde(rename = "session.prompt")]
    SessionPrompt,
    #[serde(rename = "session.cancel")]
    SessionCancel,
    #[serde(rename = "session.switch_branch")]
    SessionSwitchBranch,
    #[serde(rename = "session.compact")]
    SessionCompact,
    #[serde(rename = "session.promote")]
    SessionPromote,
    #[serde(rename = "session.set_model")]
    SessionSetModel,
    #[serde(rename = "session.set_tools")]
    SessionSetTools,
    #[serde(rename = "agent.spawn")]
    AgentSpawn,
    #[serde(rename = "task.input")]
    TaskInput,
    #[serde(rename = "task.kill")]
    TaskKill,
    #[serde(rename = "schedule.create")]
    ScheduleCreate,
    #[serde(rename = "schedule.cancel")]
    ScheduleCancel,
    #[serde(rename = "mcp.call")]
    McpCall,
    #[serde(rename = "mcp.restart")]
    McpRestart,
    #[serde(rename = "transfer.begin")]
    TransferBegin,
    #[serde(rename = "transfer.chunk")]
    TransferChunk,
    #[serde(rename = "transfer.get")]
    TransferGet,
    #[serde(rename = "transfer.abort")]
    TransferAbort,
    #[serde(rename = "git.bundle_apply")]
    GitBundleApply,
    #[serde(rename = "git.bundle_create")]
    GitBundleCreate,
    #[serde(rename = "git.bundle_cleanup")]
    GitBundleCleanup,
    #[serde(rename = "agent.snooze_grace")]
    AgentSnoozeGrace,
    #[serde(rename = "artifact.publish")]
    ArtifactPublish,
    #[serde(rename = "artifact.put_begin")]
    ArtifactPutBegin,
    #[serde(rename = "artifact.put_chunk")]
    ArtifactPutChunk,
    #[serde(rename = "artifact.pin")]
    ArtifactPin,
    #[serde(rename = "artifact.unpin")]
    ArtifactUnpin,
    #[serde(rename = "card.promote")]
    CardPromote,
    #[serde(rename = "card.cite")]
    CardCite,

    // --- ScopedRead (34) ---
    #[serde(rename = "project.list")]
    ProjectList,
    #[serde(rename = "project.get")]
    ProjectGet,
    #[serde(rename = "swarm.list")]
    SwarmList,
    #[serde(rename = "swarm.status")]
    SwarmStatus,
    #[serde(rename = "swarm.tree")]
    SwarmTree,
    #[serde(rename = "swarm.sync.status")]
    SwarmSyncStatus,
    #[serde(rename = "agent.list")]
    AgentList,
    #[serde(rename = "agent.get")]
    AgentGet,
    #[serde(rename = "agent.tree")]
    AgentTree,
    #[serde(rename = "board.tail")]
    BoardTail,
    #[serde(rename = "board.list")]
    BoardList,
    #[serde(rename = "board.threads")]
    BoardThreads,
    #[serde(rename = "card.list")]
    CardList,
    #[serde(rename = "card.show")]
    CardShow,
    #[serde(rename = "card.get")]
    CardGet,
    #[serde(rename = "session.open")]
    SessionOpen,
    #[serde(rename = "session.tree")]
    SessionTree,
    #[serde(rename = "task.status")]
    TaskStatus,
    #[serde(rename = "inbox.list")]
    InboxList,
    #[serde(rename = "telemetry.status")]
    TelemetryStatus,
    #[serde(rename = "telemetry.sessions")]
    TelemetrySessions,
    #[serde(rename = "telemetry.reflections")]
    TelemetryReflections,
    #[serde(rename = "mesh.budget.summary")]
    MeshBudgetSummary,
    #[serde(rename = "mcp.servers")]
    McpServers,
    #[serde(rename = "mcp.tools")]
    McpTools,
    #[serde(rename = "agent.health")]
    AgentHealth,
    #[serde(rename = "agent.forensics")]
    AgentForensics,
    #[serde(rename = "artifact.stat")]
    ArtifactStat,
    #[serde(rename = "artifact.get")]
    ArtifactGet,
    #[serde(rename = "artifact.read")]
    ArtifactRead,
    #[serde(rename = "artifact.list")]
    ArtifactList,
    #[serde(rename = "file.stat")]
    FileStat,
    #[serde(rename = "file.read")]
    FileRead,
    #[serde(rename = "file.diff")]
    FileDiff,

    // --- NodeRead (13) ---
    #[serde(rename = "daemon.ping")]
    DaemonPing,
    #[serde(rename = "daemon.info")]
    DaemonInfo,
    #[serde(rename = "layers.info")]
    LayersInfo,
    #[serde(rename = "models.list")]
    ModelsList,
    #[serde(rename = "session.list")]
    SessionList,
    #[serde(rename = "task.list")]
    TaskList,
    #[serde(rename = "schedule.list")]
    ScheduleList,
    #[serde(rename = "mesh.status")]
    MeshStatus,
    #[serde(rename = "mesh.relay.get")]
    MeshRelayGet,
    #[serde(rename = "mesh.list")]
    MeshList,
    #[serde(rename = "mesh.bus.id")]
    MeshBusId,
    #[serde(rename = "mesh.node.summary")]
    MeshNodeSummary,
    #[serde(rename = "bus.id")]
    BusId,
    #[serde(rename = "policy.get")]
    PolicyGet,

    // --- EventStream (1) ---
    #[serde(rename = "events.subscribe")]
    EventsSubscribe,
}

impl DaemonRpcMethod {
    /// All 145 catalogued daemon RPC methods in canonical tier order.
    pub const ALL: &'static [Self] = &[
        // LocalOnly (28)
        Self::MeshInit,
        Self::MeshJoin,
        Self::MeshPair,
        Self::MeshPairStart,
        Self::MeshPairStatus,
        Self::MeshPairConfirm,
        Self::MeshPairCancel,
        Self::MeshPairJoin,
        Self::MeshRelaySet,
        Self::MeshRelayClear,
        Self::MeshInvite,
        Self::MeshRevoke,
        Self::MeshCaExport,
        Self::MeshCertIssue,
        Self::MeshCertVerify,
        Self::BusCertIssue,
        Self::BusCertVerify,
        Self::InboxPairingUri,
        Self::MeshRendezvousConfigure,
        Self::MeshRendezvousStatus,
        Self::MeshRendezvousResolveContact,
        Self::MeshRendezvousDrainNotes,
        Self::PolicySet,
        Self::MeshGatewayProxy,
        Self::MeshTunnelOpen,
        Self::BusRendezvousAnnounce,
        Self::BusRendezvousDiscover,
        Self::BusRendezvousPost,
        Self::MeshRendezvousAnnounce,
        Self::MeshRendezvousDiscover,
        Self::MeshRendezvousPost,
        Self::MeshRendezvousPoll,
        Self::SwarmSyncConfigure,
        Self::SwarmSyncPush,
        Self::SwarmSyncPull,
        // OwnerAdmin
        Self::DaemonDrain,
        Self::MeshWebauthnEnroll,
        Self::ProjectCreate,
        Self::ProjectUpdate,
        Self::ProjectDelete,
        Self::ProjectResolveSlug,
        Self::UserAgentInit,
        Self::UserAgentStatus,
        Self::UserAgentMigrate,
        Self::UserAgentPrompt,
        Self::UserAgentFence,
        Self::UserAgentBackupExport,
        Self::UserAgentBackupApply,
        Self::CosList,
        Self::CosEnable,
        Self::CosDisable,
        Self::CosStatus,
        Self::CosDigest,
        Self::CosPrompt,
        Self::CosMigrate,
        Self::CosFence,
        Self::CosBackupExport,
        Self::CosBackupApply,
        Self::InboxApprove,
        Self::InboxApproveSigned,
        Self::InboxDeny,
        Self::InboxRespond,
        Self::InboxTriage,
        Self::MeshGatewaySnapshot,
        Self::ModelsCacheCreate,
        Self::ModelsCacheGet,
        Self::ModelsCacheList,
        Self::ModelsCacheUpdateTtl,
        Self::ModelsCacheDelete,
        Self::ModelsFilesUpload,
        Self::ModelsFilesGet,
        Self::ModelsFilesList,
        Self::ModelsFilesDelete,
        Self::GeminiCacheCreate,
        Self::GeminiCacheGet,
        Self::GeminiCacheList,
        Self::GeminiCacheUpdateTtl,
        Self::GeminiCacheDelete,
        Self::GeminiFileUpload,
        Self::GeminiFileGet,
        Self::GeminiFileList,
        Self::GeminiFileDelete,
        Self::TelemetryRecordReflection,
        Self::TelemetrySynthesize,
        Self::TelemetryMarkResolved,
        Self::TelemetryVerifyOutcomes,
        Self::TelemetryScheduleSynthesis,
        Self::TelemetryCalibrate,
        Self::AgentNudge,
        Self::AgentUnstick,
        Self::AgentSalvage,
        Self::ArtifactGc,
        Self::ComputeProviders,
        Self::ComputeProvision,
        Self::ComputeList,
        Self::ComputeStatus,
        Self::ComputeDestroy,
        // ProjectMutate (37)
        Self::SwarmCreate,
        Self::SwarmAdd,
        Self::SwarmKill,
        Self::SwarmArchive,
        Self::SwarmModel,
        Self::SwarmSetModel,
        Self::BoardPost,
        Self::BoardResolve,
        Self::CardAsk,
        Self::CardPost,
        Self::CardRespond,
        Self::CardResolve,
        Self::CardCancel,
        Self::CardTriage,
        Self::SessionCreate,
        Self::SessionPrompt,
        Self::SessionCancel,
        Self::SessionSwitchBranch,
        Self::SessionCompact,
        Self::SessionPromote,
        Self::SessionSetModel,
        Self::SessionSetTools,
        Self::AgentSpawn,
        Self::TaskInput,
        Self::TaskKill,
        Self::ScheduleCreate,
        Self::ScheduleCancel,
        Self::McpCall,
        Self::McpRestart,
        Self::TransferBegin,
        Self::TransferChunk,
        Self::TransferGet,
        Self::TransferAbort,
        Self::GitBundleApply,
        Self::GitBundleCreate,
        Self::GitBundleCleanup,
        Self::AgentSnoozeGrace,
        Self::ArtifactPublish,
        Self::ArtifactPutBegin,
        Self::ArtifactPutChunk,
        Self::ArtifactPin,
        Self::ArtifactUnpin,
        Self::CardPromote,
        Self::CardCite,
        // ScopedRead (27)
        Self::ProjectList,
        Self::ProjectGet,
        Self::SwarmList,
        Self::SwarmStatus,
        Self::SwarmTree,
        Self::SwarmSyncStatus,
        Self::AgentList,
        Self::AgentGet,
        Self::AgentTree,
        Self::BoardTail,
        Self::BoardList,
        Self::BoardThreads,
        Self::CardList,
        Self::CardShow,
        Self::CardGet,
        Self::SessionOpen,
        Self::SessionTree,
        Self::TaskStatus,
        Self::InboxList,
        Self::TelemetryStatus,
        Self::TelemetrySessions,
        Self::TelemetryReflections,
        Self::MeshBudgetSummary,
        Self::McpServers,
        Self::McpTools,
        Self::AgentHealth,
        Self::AgentForensics,
        Self::ArtifactStat,
        Self::ArtifactGet,
        Self::ArtifactRead,
        Self::ArtifactList,
        Self::FileStat,
        Self::FileRead,
        Self::FileDiff,
        // NodeRead (13)
        Self::DaemonPing,
        Self::DaemonInfo,
        Self::LayersInfo,
        Self::ModelsList,
        Self::SessionList,
        Self::TaskList,
        Self::ScheduleList,
        Self::MeshStatus,
        Self::MeshRelayGet,
        Self::MeshList,
        Self::MeshBusId,
        Self::MeshNodeSummary,
        Self::BusId,
        Self::PolicyGet,
        // EventStream (1)
        Self::EventsSubscribe,
    ];

    /// Return the exact JSON-RPC wire method name.
    pub const fn as_method_name(&self) -> &'static str {
        match self {
            // LocalOnly
            Self::MeshInit => "mesh.init",
            Self::MeshJoin => "mesh.join",
            Self::MeshPair => "mesh.pair",
            Self::MeshPairStart => "mesh.pair.start",
            Self::MeshPairStatus => "mesh.pair.status",
            Self::MeshPairConfirm => "mesh.pair.confirm",
            Self::MeshPairCancel => "mesh.pair.cancel",
            Self::MeshPairJoin => "mesh.pair.join",
            Self::MeshRelaySet => "mesh.relay.set",
            Self::MeshRelayClear => "mesh.relay.clear",
            Self::MeshInvite => "mesh.invite",
            Self::MeshRevoke => "mesh.revoke",
            Self::MeshCaExport => "mesh.ca.export",
            Self::MeshCertIssue => "mesh.cert.issue",
            Self::MeshCertVerify => "mesh.cert.verify",
            Self::BusCertIssue => "bus.cert.issue",
            Self::BusCertVerify => "bus.cert.verify",
            Self::InboxPairingUri => "inbox.pairing_uri",
            Self::MeshRendezvousConfigure => "mesh.rendezvous.configure",
            Self::MeshRendezvousStatus => "mesh.rendezvous.status",
            Self::MeshRendezvousResolveContact => "mesh.rendezvous.resolve_contact",
            Self::MeshRendezvousDrainNotes => "mesh.rendezvous.drain_notes",
            Self::PolicySet => "policy.set",
            Self::MeshGatewayProxy => "mesh.gateway.proxy",
            Self::MeshTunnelOpen => "mesh.tunnel.open",
            Self::BusRendezvousAnnounce => "bus.rendezvous.announce",
            Self::BusRendezvousDiscover => "bus.rendezvous.discover",
            Self::BusRendezvousPost => "bus.rendezvous.post",
            Self::MeshRendezvousAnnounce => "mesh.rendezvous.announce",
            Self::MeshRendezvousDiscover => "mesh.rendezvous.discover",
            Self::MeshRendezvousPost => "mesh.rendezvous.post",
            Self::MeshRendezvousPoll => "mesh.rendezvous.poll",
            Self::SwarmSyncConfigure => "swarm.sync.configure",
            Self::SwarmSyncPush => "swarm.sync.push",
            Self::SwarmSyncPull => "swarm.sync.pull",
            // OwnerAdmin
            Self::DaemonDrain => "daemon.drain",
            Self::MeshWebauthnEnroll => "mesh.webauthn.enroll",
            Self::ProjectCreate => "project.create",
            Self::ProjectUpdate => "project.update",
            Self::ProjectDelete => "project.delete",
            Self::ProjectResolveSlug => "project.resolve_slug",
            Self::UserAgentInit => "user_agent.init",
            Self::UserAgentStatus => "user_agent.status",
            Self::UserAgentMigrate => "user_agent.migrate",
            Self::UserAgentPrompt => "user_agent.prompt",
            Self::UserAgentFence => "user_agent.fence",
            Self::UserAgentBackupExport => "user_agent.backup.export",
            Self::UserAgentBackupApply => "user_agent.backup.apply",
            Self::CosList => "cos.list",
            Self::CosEnable => "cos.enable",
            Self::CosDisable => "cos.disable",
            Self::CosStatus => "cos.status",
            Self::CosDigest => "cos.digest",
            Self::CosPrompt => "cos.prompt",
            Self::CosMigrate => "cos.migrate",
            Self::CosFence => "cos.fence",
            Self::CosBackupExport => "cos.backup.export",
            Self::CosBackupApply => "cos.backup.apply",
            Self::InboxApprove => "inbox.approve",
            Self::InboxApproveSigned => "inbox.approve_signed",
            Self::InboxDeny => "inbox.deny",
            Self::InboxRespond => "inbox.respond",
            Self::InboxTriage => "inbox.triage",
            Self::MeshGatewaySnapshot => "mesh.gateway.snapshot",
            Self::ModelsCacheCreate => "models.cache.create",
            Self::ModelsCacheGet => "models.cache.get",
            Self::ModelsCacheList => "models.cache.list",
            Self::ModelsCacheUpdateTtl => "models.cache.update_ttl",
            Self::ModelsCacheDelete => "models.cache.delete",
            Self::ModelsFilesUpload => "models.files.upload",
            Self::ModelsFilesGet => "models.files.get",
            Self::ModelsFilesList => "models.files.list",
            Self::ModelsFilesDelete => "models.files.delete",
            Self::GeminiCacheCreate => "gemini.cache.create",
            Self::GeminiCacheGet => "gemini.cache.get",
            Self::GeminiCacheList => "gemini.cache.list",
            Self::GeminiCacheUpdateTtl => "gemini.cache.update_ttl",
            Self::GeminiCacheDelete => "gemini.cache.delete",
            Self::GeminiFileUpload => "gemini.file.upload",
            Self::GeminiFileGet => "gemini.file.get",
            Self::GeminiFileList => "gemini.file.list",
            Self::GeminiFileDelete => "gemini.file.delete",
            Self::TelemetryRecordReflection => "telemetry.record_reflection",
            Self::TelemetrySynthesize => "telemetry.synthesize",
            Self::TelemetryMarkResolved => "telemetry.mark_resolved",
            Self::TelemetryVerifyOutcomes => "telemetry.verify_outcomes",
            Self::TelemetryScheduleSynthesis => "telemetry.schedule_synthesis",
            Self::TelemetryCalibrate => "telemetry.calibrate",
            Self::AgentNudge => "agent.nudge",
            Self::AgentUnstick => "agent.unstick",
            Self::AgentSalvage => "agent.salvage",
            Self::ArtifactGc => "artifact.gc",
            Self::ComputeProviders => "compute.providers",
            Self::ComputeProvision => "compute.provision",
            Self::ComputeList => "compute.list",
            Self::ComputeStatus => "compute.status",
            Self::ComputeDestroy => "compute.destroy",
            // ProjectMutate
            Self::SwarmCreate => "swarm.create",
            Self::SwarmAdd => "swarm.add",
            Self::SwarmKill => "swarm.kill",
            Self::SwarmArchive => "swarm.archive",
            Self::SwarmModel => "swarm.model",
            Self::SwarmSetModel => "swarm.set_model",
            Self::BoardPost => "board.post",
            Self::BoardResolve => "board.resolve",
            Self::CardAsk => "card.ask",
            Self::CardPost => "card.post",
            Self::CardRespond => "card.respond",
            Self::CardResolve => "card.resolve",
            Self::CardCancel => "card.cancel",
            Self::CardTriage => "card.triage",
            Self::SessionCreate => "session.create",
            Self::SessionPrompt => "session.prompt",
            Self::SessionCancel => "session.cancel",
            Self::SessionSwitchBranch => "session.switch_branch",
            Self::SessionCompact => "session.compact",
            Self::SessionPromote => "session.promote",
            Self::SessionSetModel => "session.set_model",
            Self::SessionSetTools => "session.set_tools",
            Self::AgentSpawn => "agent.spawn",
            Self::TaskInput => "task.input",
            Self::TaskKill => "task.kill",
            Self::ScheduleCreate => "schedule.create",
            Self::ScheduleCancel => "schedule.cancel",
            Self::McpCall => "mcp.call",
            Self::McpRestart => "mcp.restart",
            Self::TransferBegin => "transfer.begin",
            Self::TransferChunk => "transfer.chunk",
            Self::TransferGet => "transfer.get",
            Self::TransferAbort => "transfer.abort",
            Self::GitBundleApply => "git.bundle_apply",
            Self::GitBundleCreate => "git.bundle_create",
            Self::GitBundleCleanup => "git.bundle_cleanup",
            Self::AgentSnoozeGrace => "agent.snooze_grace",
            Self::ArtifactPublish => "artifact.publish",
            Self::ArtifactPutBegin => "artifact.put_begin",
            Self::ArtifactPutChunk => "artifact.put_chunk",
            Self::ArtifactPin => "artifact.pin",
            Self::ArtifactUnpin => "artifact.unpin",
            Self::CardPromote => "card.promote",
            Self::CardCite => "card.cite",
            // ScopedRead
            Self::ProjectList => "project.list",
            Self::ProjectGet => "project.get",
            Self::SwarmList => "swarm.list",
            Self::SwarmStatus => "swarm.status",
            Self::SwarmTree => "swarm.tree",
            Self::SwarmSyncStatus => "swarm.sync.status",
            Self::AgentList => "agent.list",
            Self::AgentGet => "agent.get",
            Self::AgentTree => "agent.tree",
            Self::BoardTail => "board.tail",
            Self::BoardList => "board.list",
            Self::BoardThreads => "board.threads",
            Self::CardList => "card.list",
            Self::CardShow => "card.show",
            Self::CardGet => "card.get",
            Self::SessionOpen => "session.open",
            Self::SessionTree => "session.tree",
            Self::TaskStatus => "task.status",
            Self::InboxList => "inbox.list",
            Self::TelemetryStatus => "telemetry.status",
            Self::TelemetrySessions => "telemetry.sessions",
            Self::TelemetryReflections => "telemetry.reflections",
            Self::MeshBudgetSummary => "mesh.budget.summary",
            Self::McpServers => "mcp.servers",
            Self::McpTools => "mcp.tools",
            Self::AgentHealth => "agent.health",
            Self::AgentForensics => "agent.forensics",
            Self::ArtifactStat => "artifact.stat",
            Self::ArtifactGet => "artifact.get",
            Self::ArtifactRead => "artifact.read",
            Self::ArtifactList => "artifact.list",
            Self::FileStat => "file.stat",
            Self::FileRead => "file.read",
            Self::FileDiff => "file.diff",
            // NodeRead
            Self::DaemonPing => "daemon.ping",
            Self::DaemonInfo => "daemon.info",
            Self::LayersInfo => "layers.info",
            Self::ModelsList => "models.list",
            Self::SessionList => "session.list",
            Self::TaskList => "task.list",
            Self::ScheduleList => "schedule.list",
            Self::MeshStatus => "mesh.status",
            Self::MeshRelayGet => "mesh.relay.get",
            Self::MeshList => "mesh.list",
            Self::MeshBusId => "mesh.bus.id",
            Self::MeshNodeSummary => "mesh.node.summary",
            Self::BusId => "bus.id",
            Self::PolicyGet => "policy.get",
            // EventStream
            Self::EventsSubscribe => "events.subscribe",
        }
    }

    /// Strict, fail-closed parse from an exact wire method name (`SEC-01`).
    pub fn from_method_name(method: &str) -> Option<Self> {
        match method {
            // LocalOnly
            "mesh.init" => Some(Self::MeshInit),
            "mesh.join" => Some(Self::MeshJoin),
            "mesh.pair" => Some(Self::MeshPair),
            "mesh.pair.start" => Some(Self::MeshPairStart),
            "mesh.pair.status" => Some(Self::MeshPairStatus),
            "mesh.pair.confirm" => Some(Self::MeshPairConfirm),
            "mesh.pair.cancel" => Some(Self::MeshPairCancel),
            "mesh.pair.join" => Some(Self::MeshPairJoin),
            "mesh.relay.set" => Some(Self::MeshRelaySet),
            "mesh.relay.clear" => Some(Self::MeshRelayClear),
            "mesh.invite" => Some(Self::MeshInvite),
            "mesh.revoke" => Some(Self::MeshRevoke),
            "mesh.ca.export" => Some(Self::MeshCaExport),
            "mesh.cert.issue" => Some(Self::MeshCertIssue),
            "mesh.cert.verify" => Some(Self::MeshCertVerify),
            "bus.cert.issue" => Some(Self::BusCertIssue),
            "bus.cert.verify" => Some(Self::BusCertVerify),
            "inbox.pairing_uri" => Some(Self::InboxPairingUri),
            "mesh.rendezvous.configure" => Some(Self::MeshRendezvousConfigure),
            "mesh.rendezvous.status" => Some(Self::MeshRendezvousStatus),
            "mesh.rendezvous.resolve_contact" => Some(Self::MeshRendezvousResolveContact),
            "mesh.rendezvous.drain_notes" => Some(Self::MeshRendezvousDrainNotes),
            "policy.set" => Some(Self::PolicySet),
            "mesh.gateway.proxy" => Some(Self::MeshGatewayProxy),
            "mesh.tunnel.open" => Some(Self::MeshTunnelOpen),
            "bus.rendezvous.announce" => Some(Self::BusRendezvousAnnounce),
            "bus.rendezvous.discover" => Some(Self::BusRendezvousDiscover),
            "bus.rendezvous.post" => Some(Self::BusRendezvousPost),
            "mesh.rendezvous.announce" => Some(Self::MeshRendezvousAnnounce),
            "mesh.rendezvous.discover" => Some(Self::MeshRendezvousDiscover),
            "mesh.rendezvous.post" => Some(Self::MeshRendezvousPost),
            "mesh.rendezvous.poll" => Some(Self::MeshRendezvousPoll),
            "swarm.sync.configure" => Some(Self::SwarmSyncConfigure),
            "swarm.sync.push" => Some(Self::SwarmSyncPush),
            "swarm.sync.pull" => Some(Self::SwarmSyncPull),
            // OwnerAdmin
            "daemon.drain" => Some(Self::DaemonDrain),
            "mesh.webauthn.enroll" => Some(Self::MeshWebauthnEnroll),
            "project.create" => Some(Self::ProjectCreate),
            "project.update" => Some(Self::ProjectUpdate),
            "project.delete" => Some(Self::ProjectDelete),
            "project.resolve_slug" => Some(Self::ProjectResolveSlug),
            "user_agent.init" => Some(Self::UserAgentInit),
            "user_agent.status" => Some(Self::UserAgentStatus),
            "user_agent.migrate" => Some(Self::UserAgentMigrate),
            "user_agent.prompt" => Some(Self::UserAgentPrompt),
            "user_agent.fence" => Some(Self::UserAgentFence),
            "user_agent.backup.export" => Some(Self::UserAgentBackupExport),
            "user_agent.backup.apply" => Some(Self::UserAgentBackupApply),
            "cos.list" => Some(Self::CosList),
            "cos.enable" => Some(Self::CosEnable),
            "cos.disable" => Some(Self::CosDisable),
            "cos.status" => Some(Self::CosStatus),
            "cos.digest" => Some(Self::CosDigest),
            "cos.prompt" => Some(Self::CosPrompt),
            "cos.migrate" => Some(Self::CosMigrate),
            "cos.fence" => Some(Self::CosFence),
            "cos.backup.export" => Some(Self::CosBackupExport),
            "cos.backup.apply" => Some(Self::CosBackupApply),
            "inbox.approve" => Some(Self::InboxApprove),
            "inbox.approve_signed" => Some(Self::InboxApproveSigned),
            "inbox.deny" => Some(Self::InboxDeny),
            "inbox.respond" => Some(Self::InboxRespond),
            "inbox.triage" => Some(Self::InboxTriage),
            "mesh.gateway.snapshot" => Some(Self::MeshGatewaySnapshot),
            "models.cache.create" => Some(Self::ModelsCacheCreate),
            "models.cache.get" => Some(Self::ModelsCacheGet),
            "models.cache.list" => Some(Self::ModelsCacheList),
            "models.cache.update_ttl" => Some(Self::ModelsCacheUpdateTtl),
            "models.cache.delete" => Some(Self::ModelsCacheDelete),
            "models.files.upload" => Some(Self::ModelsFilesUpload),
            "models.files.get" => Some(Self::ModelsFilesGet),
            "models.files.list" => Some(Self::ModelsFilesList),
            "models.files.delete" => Some(Self::ModelsFilesDelete),
            "gemini.cache.create" => Some(Self::GeminiCacheCreate),
            "gemini.cache.get" => Some(Self::GeminiCacheGet),
            "gemini.cache.list" => Some(Self::GeminiCacheList),
            "gemini.cache.update_ttl" => Some(Self::GeminiCacheUpdateTtl),
            "gemini.cache.delete" => Some(Self::GeminiCacheDelete),
            "gemini.file.upload" => Some(Self::GeminiFileUpload),
            "gemini.file.get" => Some(Self::GeminiFileGet),
            "gemini.file.list" => Some(Self::GeminiFileList),
            "gemini.file.delete" => Some(Self::GeminiFileDelete),
            "telemetry.record_reflection" => Some(Self::TelemetryRecordReflection),
            "telemetry.synthesize" => Some(Self::TelemetrySynthesize),
            "telemetry.mark_resolved" => Some(Self::TelemetryMarkResolved),
            "telemetry.verify_outcomes" => Some(Self::TelemetryVerifyOutcomes),
            "telemetry.schedule_synthesis" => Some(Self::TelemetryScheduleSynthesis),
            "telemetry.calibrate" => Some(Self::TelemetryCalibrate),
            "agent.nudge" => Some(Self::AgentNudge),
            "agent.unstick" => Some(Self::AgentUnstick),
            "agent.salvage" => Some(Self::AgentSalvage),
            "artifact.gc" => Some(Self::ArtifactGc),
            "compute.providers" => Some(Self::ComputeProviders),
            "compute.provision" => Some(Self::ComputeProvision),
            "compute.list" => Some(Self::ComputeList),
            "compute.status" => Some(Self::ComputeStatus),
            "compute.destroy" => Some(Self::ComputeDestroy),
            // ProjectMutate
            "swarm.create" => Some(Self::SwarmCreate),
            "swarm.add" => Some(Self::SwarmAdd),
            "swarm.kill" => Some(Self::SwarmKill),
            "swarm.archive" => Some(Self::SwarmArchive),
            "swarm.model" => Some(Self::SwarmModel),
            "swarm.set_model" => Some(Self::SwarmSetModel),
            "board.post" => Some(Self::BoardPost),
            "board.resolve" => Some(Self::BoardResolve),
            "card.ask" => Some(Self::CardAsk),
            "card.post" => Some(Self::CardPost),
            "card.respond" => Some(Self::CardRespond),
            "card.resolve" => Some(Self::CardResolve),
            "card.cancel" => Some(Self::CardCancel),
            "card.triage" => Some(Self::CardTriage),
            "session.create" => Some(Self::SessionCreate),
            "session.prompt" => Some(Self::SessionPrompt),
            "session.cancel" => Some(Self::SessionCancel),
            "session.switch_branch" => Some(Self::SessionSwitchBranch),
            "session.compact" => Some(Self::SessionCompact),
            "session.promote" => Some(Self::SessionPromote),
            "session.set_model" => Some(Self::SessionSetModel),
            "session.set_tools" => Some(Self::SessionSetTools),
            "agent.spawn" => Some(Self::AgentSpawn),
            "task.input" => Some(Self::TaskInput),
            "task.kill" => Some(Self::TaskKill),
            "schedule.create" => Some(Self::ScheduleCreate),
            "schedule.cancel" => Some(Self::ScheduleCancel),
            "mcp.call" => Some(Self::McpCall),
            "mcp.restart" => Some(Self::McpRestart),
            "transfer.begin" => Some(Self::TransferBegin),
            "transfer.chunk" => Some(Self::TransferChunk),
            "transfer.get" => Some(Self::TransferGet),
            "transfer.abort" => Some(Self::TransferAbort),
            "git.bundle_apply" => Some(Self::GitBundleApply),
            "git.bundle_create" => Some(Self::GitBundleCreate),
            "git.bundle_cleanup" => Some(Self::GitBundleCleanup),
            "agent.snooze_grace" => Some(Self::AgentSnoozeGrace),
            "artifact.publish" => Some(Self::ArtifactPublish),
            "artifact.put_begin" => Some(Self::ArtifactPutBegin),
            "artifact.put_chunk" => Some(Self::ArtifactPutChunk),
            "artifact.pin" => Some(Self::ArtifactPin),
            "artifact.unpin" => Some(Self::ArtifactUnpin),
            "card.promote" => Some(Self::CardPromote),
            "card.cite" => Some(Self::CardCite),
            // ScopedRead
            "project.list" => Some(Self::ProjectList),
            "project.get" => Some(Self::ProjectGet),
            "swarm.list" => Some(Self::SwarmList),
            "swarm.status" => Some(Self::SwarmStatus),
            "swarm.tree" => Some(Self::SwarmTree),
            "swarm.sync.status" => Some(Self::SwarmSyncStatus),
            "agent.list" => Some(Self::AgentList),
            "agent.get" => Some(Self::AgentGet),
            "agent.tree" => Some(Self::AgentTree),
            "board.tail" => Some(Self::BoardTail),
            "board.list" => Some(Self::BoardList),
            "board.threads" => Some(Self::BoardThreads),
            "card.list" => Some(Self::CardList),
            "card.show" => Some(Self::CardShow),
            "card.get" => Some(Self::CardGet),
            "session.open" => Some(Self::SessionOpen),
            "session.tree" => Some(Self::SessionTree),
            "task.status" => Some(Self::TaskStatus),
            "inbox.list" => Some(Self::InboxList),
            "telemetry.status" => Some(Self::TelemetryStatus),
            "telemetry.sessions" => Some(Self::TelemetrySessions),
            "telemetry.reflections" => Some(Self::TelemetryReflections),
            "mesh.budget.summary" => Some(Self::MeshBudgetSummary),
            "mcp.servers" => Some(Self::McpServers),
            "mcp.tools" => Some(Self::McpTools),
            "agent.health" => Some(Self::AgentHealth),
            "agent.forensics" => Some(Self::AgentForensics),
            "artifact.stat" => Some(Self::ArtifactStat),
            "artifact.get" => Some(Self::ArtifactGet),
            "artifact.read" => Some(Self::ArtifactRead),
            "artifact.list" => Some(Self::ArtifactList),
            "file.stat" => Some(Self::FileStat),
            "file.read" => Some(Self::FileRead),
            "file.diff" => Some(Self::FileDiff),
            // NodeRead
            "daemon.ping" => Some(Self::DaemonPing),
            "daemon.info" => Some(Self::DaemonInfo),
            "layers.info" => Some(Self::LayersInfo),
            "models.list" => Some(Self::ModelsList),
            "session.list" => Some(Self::SessionList),
            "task.list" => Some(Self::TaskList),
            "schedule.list" => Some(Self::ScheduleList),
            "mesh.status" => Some(Self::MeshStatus),
            "mesh.relay.get" => Some(Self::MeshRelayGet),
            "mesh.list" => Some(Self::MeshList),
            "mesh.bus.id" => Some(Self::MeshBusId),
            "mesh.node.summary" => Some(Self::MeshNodeSummary),
            "bus.id" => Some(Self::BusId),
            "policy.get" => Some(Self::PolicyGet),
            // EventStream
            "events.subscribe" => Some(Self::EventsSubscribe),
            _ => None,
        }
    }

    /// Return the zero-trust [`RpcAccessClass`] for this daemon RPC method (`SEC-01..SEC-06`).
    pub const fn access_class(&self) -> RpcAccessClass {
        match self {
            Self::MeshInit
            | Self::MeshJoin
            | Self::MeshPair
            | Self::MeshPairStart
            | Self::MeshPairStatus
            | Self::MeshPairConfirm
            | Self::MeshPairCancel
            | Self::MeshPairJoin
            | Self::MeshRelaySet
            | Self::MeshRelayClear
            | Self::MeshInvite
            | Self::MeshRevoke
            | Self::MeshCaExport
            | Self::MeshCertIssue
            | Self::MeshCertVerify
            | Self::BusCertIssue
            | Self::BusCertVerify
            | Self::InboxPairingUri
            | Self::MeshRendezvousConfigure
            | Self::MeshRendezvousStatus
            | Self::MeshRendezvousResolveContact
            | Self::MeshRendezvousDrainNotes
            | Self::PolicySet
            | Self::MeshGatewayProxy
            | Self::MeshTunnelOpen
            | Self::BusRendezvousAnnounce
            | Self::BusRendezvousDiscover
            | Self::BusRendezvousPost
            | Self::MeshRendezvousAnnounce
            | Self::MeshRendezvousDiscover
            | Self::MeshRendezvousPost
            | Self::MeshRendezvousPoll
            | Self::SwarmSyncConfigure
            | Self::SwarmSyncPush
            | Self::SwarmSyncPull => RpcAccessClass::LocalOnly,

            Self::DaemonDrain
            | Self::MeshWebauthnEnroll
            | Self::ProjectCreate
            | Self::ProjectUpdate
            | Self::ProjectDelete
            | Self::ProjectResolveSlug
            | Self::UserAgentInit
            | Self::UserAgentStatus
            | Self::UserAgentMigrate
            | Self::UserAgentPrompt
            | Self::UserAgentFence
            | Self::UserAgentBackupExport
            | Self::UserAgentBackupApply
            | Self::CosList
            | Self::CosEnable
            | Self::CosDisable
            | Self::CosStatus
            | Self::CosDigest
            | Self::CosPrompt
            | Self::CosMigrate
            | Self::CosFence
            | Self::CosBackupExport
            | Self::CosBackupApply
            | Self::InboxApprove
            | Self::InboxApproveSigned
            | Self::InboxDeny
            | Self::InboxRespond
            | Self::InboxTriage
            | Self::MeshGatewaySnapshot
            | Self::ModelsCacheCreate
            | Self::ModelsCacheGet
            | Self::ModelsCacheList
            | Self::ModelsCacheUpdateTtl
            | Self::ModelsCacheDelete
            | Self::ModelsFilesUpload
            | Self::ModelsFilesGet
            | Self::ModelsFilesList
            | Self::ModelsFilesDelete
            | Self::GeminiCacheCreate
            | Self::GeminiCacheGet
            | Self::GeminiCacheList
            | Self::GeminiCacheUpdateTtl
            | Self::GeminiCacheDelete
            | Self::GeminiFileUpload
            | Self::GeminiFileGet
            | Self::GeminiFileList
            | Self::GeminiFileDelete
            | Self::TelemetryRecordReflection
            | Self::TelemetrySynthesize
            | Self::TelemetryMarkResolved
            | Self::TelemetryVerifyOutcomes
            | Self::TelemetryScheduleSynthesis
            | Self::TelemetryCalibrate
            | Self::AgentNudge
            | Self::AgentUnstick
            | Self::AgentSalvage
            | Self::ArtifactGc
            | Self::ComputeProviders
            | Self::ComputeProvision
            | Self::ComputeList
            | Self::ComputeStatus
            | Self::ComputeDestroy => RpcAccessClass::OwnerAdmin,

            Self::SwarmCreate
            | Self::SwarmAdd
            | Self::SwarmKill
            | Self::SwarmArchive
            | Self::SwarmModel
            | Self::SwarmSetModel
            | Self::BoardPost
            | Self::BoardResolve
            | Self::CardAsk
            | Self::CardPost
            | Self::CardRespond
            | Self::CardResolve
            | Self::CardCancel
            | Self::CardTriage
            | Self::SessionCreate
            | Self::SessionPrompt
            | Self::SessionCancel
            | Self::SessionSwitchBranch
            | Self::SessionCompact
            | Self::SessionPromote
            | Self::SessionSetModel
            | Self::SessionSetTools
            | Self::AgentSpawn
            | Self::TaskInput
            | Self::TaskKill
            | Self::ScheduleCreate
            | Self::ScheduleCancel
            | Self::McpCall
            | Self::McpRestart
            | Self::TransferBegin
            | Self::TransferChunk
            | Self::TransferGet
            | Self::TransferAbort
            | Self::GitBundleApply
            | Self::GitBundleCreate
            | Self::GitBundleCleanup
            | Self::AgentSnoozeGrace
            | Self::ArtifactPublish
            | Self::ArtifactPutBegin
            | Self::ArtifactPutChunk
            | Self::ArtifactPin
            | Self::ArtifactUnpin
            | Self::CardPromote
            | Self::CardCite => RpcAccessClass::ProjectMutate,

            Self::ProjectList
            | Self::ProjectGet
            | Self::SwarmList
            | Self::SwarmStatus
            | Self::SwarmTree
            | Self::SwarmSyncStatus
            | Self::AgentList
            | Self::AgentGet
            | Self::AgentTree
            | Self::BoardTail
            | Self::BoardList
            | Self::BoardThreads
            | Self::CardList
            | Self::CardShow
            | Self::CardGet
            | Self::SessionOpen
            | Self::SessionTree
            | Self::TaskStatus
            | Self::InboxList
            | Self::TelemetryStatus
            | Self::TelemetrySessions
            | Self::TelemetryReflections
            | Self::MeshBudgetSummary
            | Self::McpServers
            | Self::McpTools
            | Self::AgentHealth
            | Self::AgentForensics
            | Self::ArtifactStat
            | Self::ArtifactGet
            | Self::ArtifactRead
            | Self::ArtifactList
            | Self::FileStat
            | Self::FileRead
            | Self::FileDiff => RpcAccessClass::ScopedRead,

            Self::DaemonPing
            | Self::DaemonInfo
            | Self::LayersInfo
            | Self::ModelsList
            | Self::SessionList
            | Self::TaskList
            | Self::ScheduleList
            | Self::MeshStatus
            | Self::MeshRelayGet
            | Self::MeshList
            | Self::MeshBusId
            | Self::MeshNodeSummary
            | Self::BusId
            | Self::PolicyGet => RpcAccessClass::NodeRead,

            Self::EventsSubscribe => RpcAccessClass::EventStream,
        }
    }

    /// Return `true` iff this method mutates state or performs privileged administrative side
    /// effects requiring anti-replay enforcement on unary RPC proxy frames (`SEC-09`).
    pub const fn is_mutating(&self) -> bool {
        matches!(
            self.access_class(),
            RpcAccessClass::LocalOnly | RpcAccessClass::OwnerAdmin | RpcAccessClass::ProjectMutate
        )
    }
}

impl fmt::Display for DaemonRpcMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_method_name())
    }
}

impl FromStr for DaemonRpcMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_method_name(s).ok_or_else(|| format!("unknown daemon RPC method '{s}'"))
    }
}

/// Active transport path observed for a mesh peer connection (ADR 0024).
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

/// Fine-grained reachability and compatibility state for a mesh node (ADR 0024).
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

/// Structured machine-readable mesh transport and authorization error code (ADR 0024).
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

    /// Structured JSON-RPC server error code (`-32040..-32049`, ADR 0024).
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

/// Upgrade response returned by local-only `mesh.tunnel.open` before splicing raw NDJSON frames
/// onto the authenticated `/epsilon/rpc/1` QUIC stream (ADR 0024).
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

/// Cryptographically signed peer endpoint announcement for Layer-C self-healing address gossip
/// (`ALPN_MESH_CTRL`, ADR 0024, `PR-08`).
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
    /// Deterministic, domain-separated, length-prefixed canonical signing payload (`PR-08`).
    ///
    /// Uses domain tag `epsilon-peer-endpoint-v1\0` so signatures can never collide with
    /// certificates, proxy requests, or sync envelopes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-peer-endpoint-v1\0");
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        buf.extend_from_slice(&self.endpoint_epoch_ms.to_be_bytes());
        buf.extend_from_slice(&(self.direct_addrs.len() as u64).to_be_bytes());
        for addr in &self.direct_addrs {
            write_len_prefixed_str(&mut buf, addr);
        }
        match &self.relay_url {
            None => buf.push(0),
            Some(url) => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, url);
            }
        }
        buf
    }
}

fn default_cos_summary_enabled() -> bool {
    true
}

/// Summary of a Chief of Staff instance projected onto a [`GatewayNodeSnapshot`]
/// (strictly redacted from non-`OwnerDevice` peers per `SEC-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosSummary {
    pub cos_id: ScopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub label: String,
    #[serde(default)]
    pub boundary: CosBoundaryPolicy,
    #[serde(default)]
    pub replication_scope: ReplicationScope,
    #[serde(default = "default_cos_summary_enabled")]
    pub enabled: bool,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    pub epoch: u64,
}

/// Mesh Gateway snapshot for one node (local or paired peer) (`[D71]`, ADR 0019, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayNodeSnapshot {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub is_local: bool,
    pub online: bool,
    #[serde(default)]
    pub capabilities: NodeCapabilities,
    #[serde(default)]
    pub projects: Vec<ProjectRecord>,
    #[serde(default)]
    pub swarms: Vec<SwarmRoster>,
    #[serde(default)]
    pub sessions: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cos_agents: Vec<CosSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refreshed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_state: Option<NodeHealthState>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<MeshErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Live blind-relay WSS tunnel status entry for one configured coordinator (`ADR 0027`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTunnelStatusSummary {
    pub coord: String,
    pub connected: bool,
}

/// Active coordinator / blind-relay infrastructure summary surfaced on `mesh.status`,
/// `mesh.gateway.snapshot`, `epsilon status`, and WebUI `Nodes & Devices` (`ADR 0027`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRelaySummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coords: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pwa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_tunnels: Vec<RelayTunnelStatusSummary>,
}

/// Aggregated Mesh Gateway snapshot returned by `mesh.gateway.snapshot` (`[D71]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshGatewaySnapshot {
    pub local_peer_id: PeerId,
    #[serde(default)]
    pub nodes: Vec<GatewayNodeSnapshot>,
    #[serde(default)]
    pub budgets: Vec<CrossNodeBudgetSummary>,
    #[serde(default)]
    pub pending_approvals_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<MeshRelaySummary>,
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_canonical_json_value(buf: &mut Vec<u8>, val: &Value) {
    match val {
        Value::Null => buf.push(0),
        Value::Bool(b) => {
            buf.push(1);
            buf.push(u8::from(*b));
        }
        Value::Number(n) => {
            buf.push(2);
            write_len_prefixed_str(buf, &n.to_string());
        }
        Value::String(s) => {
            buf.push(3);
            write_len_prefixed_str(buf, s);
        }
        Value::Array(items) => {
            buf.push(4);
            buf.extend_from_slice(&(items.len() as u64).to_be_bytes());
            for item in items {
                write_canonical_json_value(buf, item);
            }
        }
        Value::Object(map) => {
            buf.push(5);
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            buf.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
            for (k, v) in sorted {
                write_len_prefixed_str(buf, k);
                write_canonical_json_value(buf, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{JoinCertClaims, PeerRole};

    #[test]
    fn node_cert_canonical_bytes_are_domain_separated_and_injective() {
        let claims_a = NodeCertClaims {
            cert_id: "c1|x".to_owned(),
            peer_id: PeerId::from("peer-a"),
            label: "dev".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 100,
            expires_at_ms: 200,
            delegation_depth: 0,
            issuer_cert_id: None,
        };
        let claims_b = NodeCertClaims {
            cert_id: "c1".to_owned(),
            peer_id: PeerId::from("x|peer-a"),
            label: "dev".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 100,
            expires_at_ms: 200,
            delegation_depth: 0,
            issuer_cert_id: None,
        };
        let ca_hex = "aa".repeat(32);
        assert_ne!(
            claims_a.canonical_bytes_for_issuer(&ca_hex),
            claims_b.canonical_bytes_for_issuer(&ca_hex)
        );

        // Domain separation from JoinCertClaims.
        let join_claims = JoinCertClaims {
            cert_id: "c1|x".to_owned(),
            swarm_id: SwarmId::from("dev"),
            project: Some(ProjectSlug::from("epsilon")),
            peer_id: PeerId::from("peer-a"),
            role: PeerRole::Worker,
            issued_at_ms: 100,
            expires_at_ms: 200,
        };
        assert_ne!(
            claims_a.canonical_bytes_for_issuer(&ca_hex),
            join_claims.canonical_bytes_for_ca(&ca_hex)
        );
    }

    #[test]
    fn stream_scope_serializes_with_kind_tag() {
        let ctrl = serde_json::to_value(StreamScope::MeshControl).expect("serialize ctrl");
        assert_eq!(ctrl["kind"], "mesh_control");

        let swarm = serde_json::to_value(StreamScope::Swarm {
            swarm_id: SwarmId::from("sw-1"),
            project: Some(ProjectSlug::from("epsilon")),
        })
        .expect("serialize swarm");
        assert_eq!(swarm["kind"], "swarm");
        assert_eq!(swarm["swarm_id"], "sw-1");
        assert_eq!(swarm["project"], "epsilon");
    }

    #[test]
    fn node_trust_tier_uses_snake_case_serde() {
        assert_eq!(
            serde_json::to_string(&NodeTrustTier::OwnerDevice).unwrap(),
            "\"owner_device\""
        );
        assert_eq!(
            serde_json::to_string(&NodeTrustTier::DevServer).unwrap(),
            "\"dev_server\""
        );
        assert_eq!(
            serde_json::to_string(&NodeTrustTier::EphemeralVm).unwrap(),
            "\"ephemeral_vm\""
        );
    }

    #[test]
    fn rpc_proxy_canonical_bytes_are_domain_separated_injective_and_order_independent() {
        let req_a = RpcProxyRequest {
            request_id: "req-1|x".to_owned(),
            requester_peer: PeerId::from("peer-a"),
            target_peer: PeerId::from("peer-b"),
            method: "project.list".to_owned(),
            params: serde_json::json!({ "b": 2, "a": 1 }),
            issued_at_ms: 100,
            expires_at_ms: 60_100,
            hop_count: 0,
            signature_hex: String::new(),
        };
        let mut req_b = req_a.clone();
        req_b.params = serde_json::json!({ "a": 1, "b": 2 });
        assert_eq!(req_a.canonical_bytes(), req_b.canonical_bytes());

        let mut req_collision = req_a.clone();
        req_collision.request_id = "req-1".to_owned();
        req_collision.requester_peer = PeerId::from("x|peer-a");
        assert_ne!(req_a.canonical_bytes(), req_collision.canonical_bytes());

        let resp_ok = RpcProxyResponse {
            request_id: "req-1|x".to_owned(),
            responder_peer: PeerId::from("peer-b"),
            ok: true,
            result: Some(serde_json::json!({ "projects": [] })),
            error: None,
            handled_at_ms: 120,
            signature_hex: String::new(),
        };
        let resp_err = RpcProxyResponse {
            request_id: "req-1|x".to_owned(),
            responder_peer: PeerId::from("peer-b"),
            ok: false,
            result: None,
            error: Some("denied".to_owned()),
            handled_at_ms: 120,
            signature_hex: String::new(),
        };
        assert_ne!(resp_ok.canonical_bytes(), resp_err.canonical_bytes());
        assert_ne!(resp_ok.canonical_bytes(), req_a.canonical_bytes());

        let frame = RpcProxyWireFrame::Request(req_a);
        let wire = serde_json::to_string(&frame).expect("serialize wire frame");
        let parsed: RpcProxyWireFrame = serde_json::from_str(&wire).expect("parse wire frame");
        assert_eq!(parsed, frame);
    }

    #[test]
    fn read_only_proxy_method_bijection_serde_and_mutating_rejection() {
        assert_eq!(ReadOnlyProxyMethod::ALL.len(), 28);
        assert_eq!(ReadOnlyProxyMethod::ALL_NAMES.len(), 28);

        let mut seen = std::collections::BTreeSet::new();
        for (idx, &method) in ReadOnlyProxyMethod::ALL.iter().enumerate() {
            let name = method.as_method_name();
            assert_eq!(ReadOnlyProxyMethod::ALL_NAMES[idx], name);
            assert!(seen.insert(name), "duplicate proxy method name '{name}'");
            assert_eq!(ReadOnlyProxyMethod::from_method_name(name), Some(method));
            assert_eq!(method.to_string(), name);
            assert_eq!(name.parse::<ReadOnlyProxyMethod>().unwrap(), method);

            let json = serde_json::to_string(&method).expect("serialize method");
            assert_eq!(json, format!("\"{name}\""));
            let back: ReadOnlyProxyMethod =
                serde_json::from_str(&json).expect("deserialize method");
            assert_eq!(back, method);
        }

        // Verify ADR 0021 additions are present.
        assert_eq!(
            ReadOnlyProxyMethod::from_method_name("inbox.list"),
            Some(ReadOnlyProxyMethod::InboxList)
        );
        assert_eq!(
            ReadOnlyProxyMethod::from_method_name("telemetry.status"),
            Some(ReadOnlyProxyMethod::TelemetryStatus)
        );

        // Mutating, executing, policy, and unknown RPCs must fail closed.
        for blocked in [
            "",
            "session.send",
            "card.respond",
            "card.post",
            "swarm.add",
            "swarm.kill",
            "board.post",
            "artifact.publish",
            "artifact.put_begin",
            "artifact.put_chunk",
            "artifact.pin",
            "artifact.unpin",
            "artifact.gc",
            "card.promote",
            "card.cite",
            "inbox.approve",
            "inbox.deny",
            "policy.set",
            "mesh.revoke",
            "telemetry.synthesize",
            "DAEMON.INFO",
            " inbox.list",
        ] {
            assert_eq!(
                ReadOnlyProxyMethod::from_method_name(blocked),
                None,
                "expected '{blocked}' to be rejected"
            );
            assert!(blocked.parse::<ReadOnlyProxyMethod>().is_err());
            let quoted = serde_json::to_string(blocked).unwrap();
            assert!(serde_json::from_str::<ReadOnlyProxyMethod>(&quoted).is_err());
        }
    }

    #[test]
    fn daemon_rpc_method_bijection_access_classes_and_fail_closed() {
        assert_eq!(DaemonRpcMethod::ALL.len(), 190);

        let mut seen = std::collections::BTreeSet::new();
        let mut counts = std::collections::BTreeMap::new();
        for &method in DaemonRpcMethod::ALL {
            let name = method.as_method_name();
            assert!(seen.insert(name), "duplicate daemon rpc method '{name}'");
            assert_eq!(DaemonRpcMethod::from_method_name(name), Some(method));
            assert_eq!(method.to_string(), name);
            assert_eq!(name.parse::<DaemonRpcMethod>().unwrap(), method);

            let wire = serde_json::to_string(&method).expect("serialize DaemonRpcMethod");
            assert_eq!(wire, format!("\"{name}\""));
            let back: DaemonRpcMethod =
                serde_json::from_str(&wire).expect("deserialize DaemonRpcMethod");
            assert_eq!(back, method);

            *counts.entry(method.access_class()).or_insert(0usize) += 1;
            match method.access_class() {
                RpcAccessClass::LocalOnly
                | RpcAccessClass::OwnerAdmin
                | RpcAccessClass::ProjectMutate => assert!(method.is_mutating()),
                RpcAccessClass::ScopedRead
                | RpcAccessClass::NodeRead
                | RpcAccessClass::EventStream => assert!(!method.is_mutating()),
            }
        }

        assert_eq!(counts[&RpcAccessClass::LocalOnly], 35);
        assert_eq!(counts[&RpcAccessClass::OwnerAdmin], 62);
        assert_eq!(counts[&RpcAccessClass::ProjectMutate], 44);
        assert_eq!(counts[&RpcAccessClass::ScopedRead], 34);
        assert_eq!(counts[&RpcAccessClass::NodeRead], 14);
        assert_eq!(counts[&RpcAccessClass::EventStream], 1);

        // SEC-11: Every `cos.*` RPC MUST be strictly `OwnerAdmin` and NEVER in `ReadOnlyProxyMethod`.
        for cos_method in [
            DaemonRpcMethod::CosList,
            DaemonRpcMethod::CosEnable,
            DaemonRpcMethod::CosDisable,
            DaemonRpcMethod::CosStatus,
            DaemonRpcMethod::CosDigest,
            DaemonRpcMethod::CosPrompt,
            DaemonRpcMethod::CosMigrate,
            DaemonRpcMethod::CosFence,
            DaemonRpcMethod::CosBackupExport,
            DaemonRpcMethod::CosBackupApply,
        ] {
            assert_eq!(cos_method.access_class(), RpcAccessClass::OwnerAdmin);
            assert!(
                ReadOnlyProxyMethod::from_method_name(cos_method.as_method_name()).is_none(),
                "SEC-11 violation: '{}' must never be a ReadOnlyProxyMethod",
                cos_method
            );
        }
        assert_eq!(ReadOnlyProxyMethod::ALL.len(), 28);

        // Every ReadOnlyProxyMethod must exist in DaemonRpcMethod and be non-mutating.
        for &ro in ReadOnlyProxyMethod::ALL {
            let parsed = DaemonRpcMethod::from_method_name(ro.as_method_name())
                .expect("every ReadOnlyProxyMethod must exist in DaemonRpcMethod");
            assert!(
                !parsed.is_mutating(),
                "read-only proxy method '{ro}' must not be mutating"
            );
        }

        // Spot-check key security tiers.
        assert_eq!(
            DaemonRpcMethod::MeshTunnelOpen.access_class(),
            RpcAccessClass::LocalOnly
        );
        assert_eq!(
            DaemonRpcMethod::MeshGatewayProxy.access_class(),
            RpcAccessClass::LocalOnly
        );
        assert_eq!(
            DaemonRpcMethod::PolicySet.access_class(),
            RpcAccessClass::LocalOnly
        );
        assert_eq!(
            DaemonRpcMethod::MeshNodeSummary.access_class(),
            RpcAccessClass::NodeRead
        );
        assert_eq!(
            DaemonRpcMethod::EventsSubscribe.access_class(),
            RpcAccessClass::EventStream
        );

        // Unknown, whitespace, and case-mismatched methods MUST fail closed.
        for bad in [
            "",
            "unknown.method",
            "DAEMON.PING",
            " daemon.ping",
            "daemon.ping ",
            "mesh.tunnel.open.extra",
        ] {
            assert_eq!(DaemonRpcMethod::from_method_name(bad), None);
            assert!(bad.parse::<DaemonRpcMethod>().is_err());
        }
    }

    #[test]
    fn rpc_proxy_request_hop_count_v1_compat_and_signature_binding() {
        let req_v1_json = serde_json::json!({
            "request_id": "req-1",
            "requester_peer": "peer-a",
            "target_peer": "peer-b",
            "method": "daemon.info",
            "params": {},
            "issued_at_ms": 1000,
            "expires_at_ms": 61000,
            "signature_hex": "aa"
        });
        let parsed: RpcProxyRequest =
            serde_json::from_value(req_v1_json).expect("v1 request deserializes with hop_count=0");
        assert_eq!(parsed.hop_count, 0);

        let serialized = serde_json::to_value(&parsed).expect("serialize hop_count=0");
        assert!(
            serialized.get("hop_count").is_none(),
            "hop_count == 0 must be omitted on the wire for v1 compatibility"
        );

        let mut hop1 = parsed.clone();
        hop1.hop_count = 1;
        let mut hop2 = parsed.clone();
        hop2.hop_count = 2;
        assert_ne!(parsed.canonical_bytes(), hop1.canonical_bytes());
        assert_ne!(hop1.canonical_bytes(), hop2.canonical_bytes());

        let hop1_json = serde_json::to_value(&hop1).expect("serialize hop_count=1");
        assert_eq!(hop1_json["hop_count"], 1);
    }

    #[test]
    fn gateway_node_snapshot_deserializes_legacy_v1_json_with_defaults() {
        let legacy = serde_json::json!({
            "peer_id": "peer-legacy",
            "label": "orcrist",
            "trust_tier": "dev_server",
            "is_local": false,
            "online": true
        });
        let snap: GatewayNodeSnapshot =
            serde_json::from_value(legacy).expect("legacy GatewayNodeSnapshot deserializes");
        assert_eq!(snap.health_state, None);
        assert_eq!(snap.transport_path, TransportPath::Unknown);
        assert_eq!(snap.rtt_ms, None);
        assert_eq!(snap.active_addr, None);
        assert_eq!(snap.daemon_version, None);
        assert_eq!(snap.protocol_version, None);
        assert_eq!(snap.cert_expires_at_ms, None);
        assert_eq!(snap.last_error_code, None);
        assert_eq!(snap.last_error, None);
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
                .starts_with(b"epsilon-peer-endpoint-v1\0")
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

    #[test]
    fn peer_record_bound_origin_and_tunnel_key_backward_compatible() {
        let legacy_json = serde_json::json!({
            "peer_id": "peer-legacy-1",
            "label": "legacy-node",
            "trust_tier": "owner_device",
            "can_enroll_ephemeral": false,
            "cert": {
                "claims": {
                    "cert_id": "nc-legacy",
                    "peer_id": "peer-legacy-1",
                    "label": "legacy-node",
                    "trust_tier": "owner_device",
                    "can_enroll_ephemeral": false,
                    "allowed_projects": [],
                    "delegation_depth": 0,
                    "issued_at_ms": 1000,
                    "expires_at_ms": 2000
                },
                "issuer_public_key_hex": "aa",
                "signature_hex": "bb"
            },
            "paired_at_ms": 1000
        });
        let legacy: PeerRecord =
            serde_json::from_value(legacy_json).expect("deserialize legacy PeerRecord");
        assert_eq!(legacy.bound_origin, None);
        assert_eq!(legacy.tunnel_x25519_pubkey_hex, None);
        let serialized = serde_json::to_value(&legacy).expect("serialize legacy PeerRecord");
        assert!(serialized.get("bound_origin").is_none());
        assert!(serialized.get("tunnel_x25519_pubkey_hex").is_none());

        let mut web_peer = legacy;
        web_peer.bound_origin = Some("https://app.epsilon.example".to_owned());
        web_peer.tunnel_x25519_pubkey_hex = Some("ab".repeat(32));
        let wire = serde_json::to_string(&web_peer).expect("serialize web PeerRecord");
        let round_trip: PeerRecord =
            serde_json::from_str(&wire).expect("deserialize web PeerRecord");
        assert_eq!(round_trip, web_peer);
    }
}
