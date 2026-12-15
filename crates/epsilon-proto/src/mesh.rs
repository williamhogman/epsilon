//! Pure protocol types for the Personal Multi-Project, Multi-Node Mesh (`[D66]`, `[D67]`, ADR 0019).
//!
//! Performs zero OS or network I/O and compiles cleanly on `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::PeerId;
use crate::project::{ProjectRecord, ProjectSlug};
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

/// Cryptographically signed read-only RPC proxy request exchanged over `ALPN_RPC_PROXY`
/// (`epsilon/rpc-proxy/1`, `[D68]`, `[D71]`, `PR-08`, ADR 0019).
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
    pub signature_hex: String,
}

impl RpcProxyRequest {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload (`PR-08`).
    ///
    /// Uses a distinct domain tag (`epsilon-rpc-proxy-req-v1\0`) and canonical sorted JSON
    /// encoding for `params` so payloads are injective and never collide with other mesh frames.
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
}

impl ReadOnlyProxyMethod {
    /// All 21 permitted read-only RPC proxy methods in canonical order.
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

/// Read-only Mesh Gateway snapshot for one node (local or paired peer) (`[D71]`, ADR 0019).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refreshed_ms: Option<u64>,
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
        assert_eq!(ReadOnlyProxyMethod::ALL.len(), 21);
        assert_eq!(ReadOnlyProxyMethod::ALL_NAMES.len(), 21);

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
}
