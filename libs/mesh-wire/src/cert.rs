//! Mesh node certificates, WebAuthn credential/assertion records, peer directory
//! entries, and out-of-band invite tokens.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::identity::{NodeCapabilities, PeerId};
use crate::rendezvous::{write_len_prefixed_str, write_opt_str};

/// Default domain separation prefix for [`NodeCertClaims::canonical_bytes_for_issuer`].
pub const DEFAULT_NODE_CERT_DOMAIN: &[u8] = b"epsilon-mesh-node-cert-v1\0";

/// Trust tier attested for a node inside a mesh.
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

/// Claims embedded in a mesh node certificate.
///
/// Generic over `Scope` (defaulting to `String`) so host applications can plug in a
/// strongly typed project/scope slug while preserving identical wire serialization and
/// canonical signing bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertClaims<Scope = String> {
    pub cert_id: String,
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    #[serde(default)]
    pub can_enroll_ephemeral: bool,
    #[serde(default = "Vec::new")]
    pub allowed_projects: Vec<Scope>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub delegation_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cert_id: Option<String>,
}

impl<Scope: AsRef<str>> NodeCertClaims<Scope> {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload bound to
    /// `issuer_public_key_hex` using [`DEFAULT_NODE_CERT_DOMAIN`].
    pub fn canonical_bytes_for_issuer(&self, issuer_public_key_hex: &str) -> Vec<u8> {
        self.canonical_bytes_for_issuer_with_domain(DEFAULT_NODE_CERT_DOMAIN, issuer_public_key_hex)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload bound to
    /// `issuer_public_key_hex` with an explicit caller-supplied domain separator.
    pub fn canonical_bytes_for_issuer_with_domain(
        &self,
        domain: &[u8],
        issuer_public_key_hex: &str,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(domain);
        write_len_prefixed_str(&mut buf, issuer_public_key_hex);
        write_len_prefixed_str(&mut buf, &self.cert_id);
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        write_len_prefixed_str(&mut buf, &self.label);
        buf.push(self.trust_tier.canonical_tag());
        buf.push(u8::from(self.can_enroll_ephemeral));
        buf.extend_from_slice(&(self.allowed_projects.len() as u64).to_be_bytes());
        for scope in &self.allowed_projects {
            write_len_prefixed_str(&mut buf, scope.as_ref());
        }
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf.push(self.delegation_depth);
        write_opt_str(&mut buf, self.issuer_cert_id.as_deref());
        buf
    }
}

fn default_none<T>() -> Option<T> {
    None
}

/// Signed mesh node certificate supporting root issuance (depth 0) and constrained
/// `DevServer -> EphemeralVm` delegated enrollment (depth 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNodeCert<Scope = String> {
    pub claims: NodeCertClaims<Scope>,
    pub issuer_public_key_hex: String,
    pub signature_hex: String,
    #[serde(default = "default_none", skip_serializing_if = "Option::is_none")]
    pub delegation_chain: Option<Box<SignedNodeCert<Scope>>>,
}

impl<Scope: AsRef<str>> SignedNodeCert<Scope> {
    /// Deterministic canonical signing payload covering `issuer_public_key_hex` and all `claims`
    /// using [`DEFAULT_NODE_CERT_DOMAIN`].
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.claims
            .canonical_bytes_for_issuer(&self.issuer_public_key_hex)
    }

    /// Deterministic canonical signing payload with an explicit caller-supplied domain separator.
    pub fn canonical_bytes_with_domain(&self, domain: &[u8]) -> Vec<u8> {
        self.claims
            .canonical_bytes_for_issuer_with_domain(domain, &self.issuer_public_key_hex)
    }
}

impl<Scope> SignedNodeCert<Scope> {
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

/// Enrolled WebAuthn `ES256` (`P-256`) passkey record persisted on a browser [`PeerRecord`]
/// for mandatory `UV=1` hardware approval enforcement.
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
/// hardware-verified approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnApprovalAssertion {
    /// Unpadded base64url-encoded credential ID matching the enrolled [`WebAuthnCredentialRecord`].
    pub credential_id_b64url: String,
    /// Unpadded base64url-encoded raw `authenticatorData` bytes (min 37 bytes).
    pub authenticator_data_b64url: String,
    /// Unpadded base64url-encoded raw UTF-8 `clientDataJSON` bytes.
    pub client_data_json_b64url: String,
    /// Unpadded base64url-encoded ASN.1 DER `ES256` (`P-256`) ECDSA signature bytes.
    pub signature_der_b64url: String,
}

/// Persisted peer membership record inside a node's mesh peer directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord<Scope = String> {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    #[serde(default)]
    pub can_enroll_ephemeral: bool,
    pub cert: SignedNodeCert<Scope>,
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

/// Out-of-band onboarding token bootstrapping a new peer into a mesh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshInviteToken<Scope = String> {
    pub version: u32,
    pub mesh_ca_public_key_hex: String,
    pub inviter_peer_id: PeerId,
    pub inviter_label: String,
    #[serde(default)]
    pub inviter_direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_relay_url: Option<String>,
    pub inviter_cert: SignedNodeCert<Scope>,
    pub issued_cert: SignedNodeCert<Scope>,
    pub expires_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn node_cert_canonical_bytes_are_domain_separated_and_injective() {
        let claims_a = NodeCertClaims {
            cert_id: "c1|x".to_owned(),
            peer_id: PeerId::from("peer-a"),
            label: "dev".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec!["proj-a".to_owned()],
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
            allowed_projects: vec!["proj-a".to_owned()],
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
        assert!(
            claims_a
                .canonical_bytes_for_issuer(&ca_hex)
                .starts_with(DEFAULT_NODE_CERT_DOMAIN)
        );
        assert_ne!(
            claims_a.canonical_bytes_for_issuer(&ca_hex),
            claims_a.canonical_bytes_for_issuer_with_domain(b"custom-cert-domain\0", &ca_hex)
        );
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
        web_peer.bound_origin = Some("https://app.example.invalid".to_owned());
        web_peer.tunnel_x25519_pubkey_hex = Some("ab".repeat(32));
        let wire = serde_json::to_string(&web_peer).expect("serialize web PeerRecord");
        let round_trip: PeerRecord =
            serde_json::from_str(&wire).expect("deserialize web PeerRecord");
        assert_eq!(round_trip, web_peer);
    }

    #[test]
    fn signed_node_cert_root_ca_public_key_hex_validates_depth() {
        let root_cert = SignedNodeCert {
            claims: NodeCertClaims {
                cert_id: "nc-root".to_owned(),
                peer_id: PeerId::from("peer-dev"),
                label: "dev".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: true,
                allowed_projects: vec![],
                issued_at_ms: 100,
                expires_at_ms: 200,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            issuer_public_key_hex: "ca-root-hex".to_owned(),
            signature_hex: "sig-0".to_owned(),
            delegation_chain: None,
        };
        assert_eq!(root_cert.root_ca_public_key_hex(), Some("ca-root-hex"));

        let leaf_cert = SignedNodeCert {
            claims: NodeCertClaims {
                cert_id: "nc-leaf".to_owned(),
                peer_id: PeerId::from("peer-vm"),
                label: "vm".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["proj".to_owned()],
                issued_at_ms: 110,
                expires_at_ms: 190,
                delegation_depth: 1,
                issuer_cert_id: Some("nc-root".to_owned()),
            },
            issuer_public_key_hex: "dev-pub-hex".to_owned(),
            signature_hex: "sig-1".to_owned(),
            delegation_chain: Some(Box::new(root_cert.clone())),
        };
        assert_eq!(leaf_cert.root_ca_public_key_hex(), Some("ca-root-hex"));

        // Depth 1 without delegation chain fails closed.
        let mut missing_chain = leaf_cert.clone();
        missing_chain.delegation_chain = None;
        assert_eq!(missing_chain.root_ca_public_key_hex(), None);

        // Depth 2 fails closed.
        let mut depth_two = leaf_cert;
        depth_two.claims.delegation_depth = 2;
        assert_eq!(depth_two.root_ca_public_key_hex(), None);
    }
}
