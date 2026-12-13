//! Pure protocol types for the Personal Multi-Project, Multi-Node Mesh (`[D66]`, `[D67]`, ADR 0019).
//!
//! Performs zero OS or network I/O and compiles cleanly on `wasm32-unknown-unknown`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::project::ProjectSlug;
use crate::swarm::SwarmId;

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

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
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
}
