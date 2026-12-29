//! Pure L1 certificate issuance, verification, and fail-closed authorization
//! (`[D39]`, `[D50]`, `[D58]`, `[D66]`, `[D67]`, `PR-08`, ADR 0016, ADR 0019, ADR 0021).
//!
//! Node certificate issuance and authorization delegate to [`mesh_crypto::authz`] while
//! strictly enforcing Epsilon's [`ProjectSlug`] syntax rules; swarm join-certificate
//! authorization ([`JoinCertAuthorizer`]) and multi-scope multiplexing
//! ([`MultiScopeAuthorizer`]) live here.

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    JoinCertClaims, NodeCertClaims, PeerId, PeerRole, ProjectSlug, SignedJoinCert, SignedNodeCert,
    SwarmId,
};
use mesh_crypto::ProtocolDomain;

use crate::encoding::constant_time_eq;
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{SignatureSigner, SignatureVerifier};
use crate::rendezvous::validate_non_empty_id;

/// Verified identity and authorization attributes extracted from a [`SignedNodeCert`],
/// specialized to Epsilon [`ProjectSlug`] scopes.
pub type AuthorizedNode = mesh_crypto::authz::AuthorizedNode<ProjectSlug>;

fn validate_project_slug(slug: &ProjectSlug) -> Result<(), String> {
    ProjectSlug::parse(slug.as_str()).map(|_| ())
}

/// Compute the deterministic canonical signing payload for a [`SignedJoinCert`].
pub fn canonical_join_cert_payload(cert: &SignedJoinCert) -> Vec<u8> {
    cert.canonical_bytes()
}

/// Compute the deterministic canonical signing payload for a [`SignedNodeCert`].
pub fn canonical_node_cert_payload(cert: &SignedNodeCert) -> Vec<u8> {
    mesh_crypto::authz::canonical_node_cert_payload(cert)
}

/// Issue a signed join certificate using `ca_signer`, validating all claim invariants first.
pub fn issue_join_cert(
    claims: JoinCertClaims,
    ca_signer: &dyn SignatureSigner,
) -> CryptoResult<SignedJoinCert> {
    validate_non_empty_id("cert_id", &claims.cert_id)?;
    validate_non_empty_id("swarm_id", claims.swarm_id.as_str())?;
    PeerId::parse(claims.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
    if let Some(ref project) = claims.project {
        ProjectSlug::parse(project.as_str()).map_err(CryptoError::InvalidEntry)?;
    }
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CryptoError::InvalidEntry(format!(
            "join cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    let ca_public_key_hex = ca_signer.public_key_hex();
    if ca_public_key_hex.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "CA public key hex must not be empty".to_owned(),
        ));
    }
    let payload = claims.canonical_bytes_for_ca(&ca_public_key_hex);
    let signature_hex = ca_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "CA signature hex must not be empty".to_owned(),
        ));
    }
    Ok(SignedJoinCert {
        claims,
        ca_public_key_hex,
        signature_hex,
    })
}

/// Verify a [`SignedJoinCert`] against a trusted swarm CA, scope, transport peer, and timestamp.
pub fn verify_join_cert(
    cert: &SignedJoinCert,
    trusted_ca_public_key_hex: &str,
    expected_swarm_id: &SwarmId,
    expected_project: Option<&ProjectSlug>,
    transport_peer_id: &PeerId,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<PeerRole> {
    let authz = JoinCertAuthorizer::new(
        trusted_ca_public_key_hex,
        expected_swarm_id.clone(),
        expected_project.cloned(),
    );
    authz.authorize(cert, transport_peer_id, now_ms, verifier)
}

/// Fail-closed zero-trust join certificate authorizer (`[D39]`, `[D50]`, `[D58]`, `PR-08`, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinCertAuthorizer {
    ca_public_key_hex: String,
    swarm_id: SwarmId,
    project: Option<ProjectSlug>,
    revoked_cert_ids: BTreeSet<String>,
}

impl JoinCertAuthorizer {
    pub fn new(
        ca_public_key_hex: impl Into<String>,
        swarm_id: SwarmId,
        project: Option<ProjectSlug>,
    ) -> Self {
        Self {
            ca_public_key_hex: ca_public_key_hex.into(),
            swarm_id,
            project,
            revoked_cert_ids: BTreeSet::new(),
        }
    }

    pub fn ca_public_key_hex(&self) -> &str {
        &self.ca_public_key_hex
    }

    pub fn swarm_id(&self) -> &SwarmId {
        &self.swarm_id
    }

    pub fn project(&self) -> Option<&ProjectSlug> {
        self.project.as_ref()
    }

    pub fn revoked_cert_ids(&self) -> &BTreeSet<String> {
        &self.revoked_cert_ids
    }

    pub fn revoke_cert(&mut self, cert_id: impl Into<String>) {
        self.revoked_cert_ids.insert(cert_id.into());
    }

    pub fn revoke_certs(&mut self, cert_ids: impl IntoIterator<Item = String>) {
        self.revoked_cert_ids.extend(cert_ids);
    }

    pub fn is_revoked(&self, cert_id: &str) -> bool {
        self.revoked_cert_ids.contains(cert_id)
    }

    /// Authorize `cert` presented by an authenticated transport peer `transport_peer_id` at `now_ms`.
    pub fn authorize(
        &self,
        cert: &SignedJoinCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CryptoResult<PeerRole> {
        if self.ca_public_key_hex.is_empty() || cert.ca_public_key_hex.is_empty() {
            return Err(CryptoError::InvalidState(
                "missing CA public key for join cert authorization".to_owned(),
            ));
        }
        if cert.signature_hex.is_empty() {
            return Err(CryptoError::InvalidState(
                "missing signature on join cert".to_owned(),
            ));
        }
        validate_non_empty_id("cert_id", &cert.claims.cert_id)?;
        validate_non_empty_id("swarm_id", self.swarm_id.as_str())?;
        PeerId::parse(transport_peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
        PeerId::parse(cert.claims.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
        if let Some(ref project) = self.project {
            ProjectSlug::parse(project.as_str()).map_err(CryptoError::InvalidEntry)?;
        }
        if let Some(ref project) = cert.claims.project {
            ProjectSlug::parse(project.as_str()).map_err(CryptoError::InvalidEntry)?;
        }

        // (1) Trusted CA public key match (constant-time).
        if !constant_time_eq(
            cert.ca_public_key_hex.as_bytes(),
            self.ca_public_key_hex.as_bytes(),
        ) {
            return Err(CryptoError::Unauthorized(
                "join cert CA public key does not match trusted swarm CA".to_owned(),
            ));
        }

        // (2) Transport PeerId binding (prevents stolen cert replay by another TLS peer).
        if cert.claims.peer_id != *transport_peer_id {
            return Err(CryptoError::Unauthorized(format!(
                "join cert peer_id '{}' does not match transport peer '{}'",
                cert.claims.peer_id, transport_peer_id
            )));
        }

        // (3) Swarm scope match.
        if cert.claims.swarm_id != self.swarm_id {
            return Err(CryptoError::Unauthorized(format!(
                "join cert swarm_id '{}' does not match expected swarm '{}'",
                cert.claims.swarm_id, self.swarm_id
            )));
        }

        // (4) Project scope boundary match ([D58]).
        if cert.claims.project != self.project {
            return Err(CryptoError::Unauthorized(format!(
                "join cert project scope {:?} does not match expected project {:?}",
                cert.claims.project, self.project
            )));
        }

        // (5) Validity window: issued_at_ms <= expires_at_ms and now_ms in [issued_at_ms, expires_at_ms).
        if cert.claims.issued_at_ms > cert.claims.expires_at_ms {
            return Err(CryptoError::InvalidState(format!(
                "join cert '{}' has inverted validity window ({} > {})",
                cert.claims.cert_id, cert.claims.issued_at_ms, cert.claims.expires_at_ms
            )));
        }
        if now_ms < cert.claims.issued_at_ms {
            return Err(CryptoError::InvalidState(format!(
                "join cert '{}' is not yet valid at {}ms (valid from {}ms)",
                cert.claims.cert_id, now_ms, cert.claims.issued_at_ms
            )));
        }
        if now_ms >= cert.claims.expires_at_ms {
            return Err(CryptoError::InvalidState(format!(
                "join cert '{}' expired at {}ms (now={}ms)",
                cert.claims.cert_id, cert.claims.expires_at_ms, now_ms
            )));
        }

        // (6) Revocation list check.
        if self.revoked_cert_ids.contains(&cert.claims.cert_id) {
            return Err(CryptoError::Unauthorized(format!(
                "join cert '{}' has been revoked",
                cert.claims.cert_id
            )));
        }

        // (7) Cryptographic signature check over canonical payload.
        let payload = canonical_join_cert_payload(cert);
        if !verifier.verify(&self.ca_public_key_hex, &payload, &cert.signature_hex) {
            return Err(CryptoError::Unauthorized(format!(
                "join cert '{}' failed CA signature verification",
                cert.claims.cert_id
            )));
        }

        Ok(cert.claims.role)
    }
}

/// Issue a depth-0 root-signed Personal Mesh node certificate using `root_signer` (`[D67]`, `PR-08`),
/// strictly validating [`ProjectSlug`] scopes.
pub fn issue_root_node_cert(
    claims: NodeCertClaims,
    root_signer: &dyn SignatureSigner,
) -> CryptoResult<SignedNodeCert> {
    mesh_crypto::authz::issue_root_node_cert_with_domain_and_scope_validator(
        claims,
        root_signer,
        ProtocolDomain::EPSILON_DEFAULT,
        validate_project_slug,
    )
}

/// Alias for [`issue_root_node_cert`] issuing a depth-0 root-signed Personal Mesh node certificate.
pub fn issue_node_cert(
    claims: NodeCertClaims,
    root_signer: &dyn SignatureSigner,
) -> CryptoResult<SignedNodeCert> {
    issue_root_node_cert(claims, root_signer)
}

/// Issue a constrained depth-1 delegated `EphemeralVm` certificate signed by an authorized
/// `DevServer` holding `--can-enroll-ephemeral` (`[D67]`, `PR-08`, ADR 0019), strictly
/// validating [`ProjectSlug`] scopes.
pub fn issue_delegated_ephemeral_cert(
    claims: NodeCertClaims,
    delegate_cert: &SignedNodeCert,
    delegate_signer: &dyn SignatureSigner,
    mesh_ca_public_key_hex: &str,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<SignedNodeCert> {
    mesh_crypto::authz::issue_delegated_ephemeral_cert_with_domain_and_scope_validator(
        claims,
        delegate_cert,
        delegate_signer,
        mesh_ca_public_key_hex,
        now_ms,
        verifier,
        ProtocolDomain::EPSILON_DEFAULT,
        validate_project_slug,
    )
}

/// Verify a [`SignedNodeCert`] (depth-0 root or depth-1 delegated) against a Personal Mesh Root CA.
pub fn verify_node_cert(
    cert: &SignedNodeCert,
    mesh_ca_public_key_hex: &str,
    transport_peer_id: &PeerId,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<AuthorizedNode> {
    let authz = MeshNodeAuthorizer::new(mesh_ca_public_key_hex);
    authz.authorize(cert, transport_peer_id, now_ms, verifier)
}

/// Fail-closed Personal Mesh node certificate authorizer supporting depth-0 root certificates,
/// depth-1 delegated `DevServer -> EphemeralVm` chains, cascading revocation, and strict
/// [`ProjectSlug`] validation (`[D66]`, `[D67]`, `PR-08`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshNodeAuthorizer {
    inner: mesh_crypto::authz::MeshNodeAuthorizer<ProjectSlug>,
}

impl MeshNodeAuthorizer {
    pub fn new(mesh_ca_public_key_hex: impl Into<String>) -> Self {
        Self {
            inner: mesh_crypto::authz::MeshNodeAuthorizer::new(mesh_ca_public_key_hex),
        }
    }

    pub fn with_domain(mut self, domain: ProtocolDomain) -> Self {
        self.inner = self.inner.with_domain(domain);
        self
    }

    pub fn domain(&self) -> ProtocolDomain {
        self.inner.domain()
    }

    pub fn mesh_ca_public_key_hex(&self) -> &str {
        self.inner.mesh_ca_public_key_hex()
    }

    /// Borrow the underlying generic [`mesh_crypto::authz::MeshNodeAuthorizer`].
    pub fn as_inner(&self) -> &mesh_crypto::authz::MeshNodeAuthorizer<ProjectSlug> {
        &self.inner
    }

    /// Mutably borrow the underlying generic [`mesh_crypto::authz::MeshNodeAuthorizer`].
    pub fn as_inner_mut(&mut self) -> &mut mesh_crypto::authz::MeshNodeAuthorizer<ProjectSlug> {
        &mut self.inner
    }

    pub fn revoked_cert_ids(&self) -> &BTreeSet<String> {
        self.inner.revoked_cert_ids()
    }

    pub fn revoked_peers(&self) -> &BTreeSet<PeerId> {
        self.inner.revoked_peers()
    }

    pub fn revoke_cert(&mut self, cert_id: impl Into<String>) {
        self.inner.revoke_cert(cert_id);
    }

    pub fn revoke_certs(&mut self, cert_ids: impl IntoIterator<Item = String>) {
        self.inner.revoke_certs(cert_ids);
    }

    pub fn revoke_peer(&mut self, peer_id: PeerId) {
        self.inner.revoke_peer(peer_id);
    }

    pub fn revoke_peers(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        self.inner.revoke_peers(peers);
    }

    pub fn is_cert_revoked(&self, cert_id: &str) -> bool {
        self.inner.is_cert_revoked(cert_id)
    }

    pub fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.inner.is_peer_revoked(peer_id)
    }

    /// Authorize `cert` presented by TLS/Noise-authenticated `transport_peer_id` at `now_ms`,
    /// enforcing strict [`ProjectSlug`] syntax rules.
    pub fn authorize(
        &self,
        cert: &SignedNodeCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CryptoResult<AuthorizedNode> {
        self.inner.authorize_with_scope_validator(
            cert,
            transport_peer_id,
            now_ms,
            verifier,
            validate_project_slug,
        )
    }
}

/// Multiplexed stream authorizer enforcing `StreamScope::MeshControl` via [`MeshNodeAuthorizer`]
/// and `StreamScope::Swarm` via per-swarm [`JoinCertAuthorizer`]s on a single node identity
/// (`[D66]`, ADR 0019).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiScopeAuthorizer {
    mesh_authorizer: Option<MeshNodeAuthorizer>,
    swarm_authorizers: BTreeMap<SwarmId, JoinCertAuthorizer>,
}

impl MultiScopeAuthorizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Backwards-compatible constructor wrapping a single swarm [`JoinCertAuthorizer`].
    pub fn from_single_swarm(authorizer: JoinCertAuthorizer) -> Self {
        let mut multi = Self::new();
        multi.register_swarm_authorizer(authorizer);
        multi
    }

    pub fn with_mesh_authorizer(mut self, authorizer: MeshNodeAuthorizer) -> Self {
        self.mesh_authorizer = Some(authorizer);
        self
    }

    pub fn with_swarm_authorizer(mut self, authorizer: JoinCertAuthorizer) -> Self {
        self.register_swarm_authorizer(authorizer);
        self
    }

    pub fn set_mesh_authorizer(&mut self, authorizer: Option<MeshNodeAuthorizer>) {
        self.mesh_authorizer = authorizer;
    }

    pub fn mesh_authorizer(&self) -> Option<&MeshNodeAuthorizer> {
        self.mesh_authorizer.as_ref()
    }

    pub fn mesh_authorizer_mut(&mut self) -> Option<&mut MeshNodeAuthorizer> {
        self.mesh_authorizer.as_mut()
    }

    pub fn register_swarm_authorizer(&mut self, authorizer: JoinCertAuthorizer) {
        self.swarm_authorizers
            .insert(authorizer.swarm_id().clone(), authorizer);
    }

    pub fn remove_swarm_authorizer(&mut self, swarm_id: &SwarmId) -> Option<JoinCertAuthorizer> {
        self.swarm_authorizers.remove(swarm_id)
    }

    pub fn swarm_authorizer(&self, swarm_id: &SwarmId) -> Option<&JoinCertAuthorizer> {
        self.swarm_authorizers.get(swarm_id)
    }

    pub fn swarm_authorizer_mut(&mut self, swarm_id: &SwarmId) -> Option<&mut JoinCertAuthorizer> {
        self.swarm_authorizers.get_mut(swarm_id)
    }

    pub fn swarm_authorizers(&self) -> &BTreeMap<SwarmId, JoinCertAuthorizer> {
        &self.swarm_authorizers
    }

    pub fn has_any_authorizer(&self) -> bool {
        self.mesh_authorizer.is_some() || !self.swarm_authorizers.is_empty()
    }

    pub fn revoke_mesh_cert(&mut self, cert_id: impl Into<String>) -> CryptoResult<()> {
        let Some(ref mut authz) = self.mesh_authorizer else {
            return Err(CryptoError::InvalidState(
                "cannot revoke mesh cert: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        authz.revoke_cert(cert_id);
        Ok(())
    }

    pub fn revoke_mesh_peer(&mut self, peer_id: PeerId) -> CryptoResult<()> {
        let Some(ref mut authz) = self.mesh_authorizer else {
            return Err(CryptoError::InvalidState(
                "cannot revoke mesh peer: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        authz.revoke_peer(peer_id);
        Ok(())
    }

    pub fn revoke_swarm_cert(
        &mut self,
        swarm_id: &SwarmId,
        cert_id: impl Into<String>,
    ) -> CryptoResult<()> {
        let Some(authz) = self.swarm_authorizers.get_mut(swarm_id) else {
            return Err(CryptoError::NotFound(format!(
                "no JoinCertAuthorizer registered for swarm '{swarm_id}'"
            )));
        };
        authz.revoke_cert(cert_id);
        Ok(())
    }

    /// Authorize a `StreamScope::MeshControl` stream using the configured [`MeshNodeAuthorizer`].
    pub fn authorize_mesh_control(
        &self,
        cert: &SignedNodeCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CryptoResult<AuthorizedNode> {
        let Some(ref authz) = self.mesh_authorizer else {
            return Err(CryptoError::InvalidState(
                "mesh control authorizer is not configured (fail-closed)".to_owned(),
            ));
        };
        authz.authorize(cert, transport_peer_id, now_ms, verifier)
    }

    /// Authorize a `StreamScope::Swarm` stream against the registered [`JoinCertAuthorizer`] for
    /// `swarm_id`, additionally verifying that `project` matches the authorizer's project scope.
    pub fn authorize_swarm(
        &self,
        swarm_id: &SwarmId,
        project: Option<&ProjectSlug>,
        cert: &SignedJoinCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CryptoResult<PeerRole> {
        let Some(authz) = self.swarm_authorizers.get(swarm_id) else {
            return Err(CryptoError::InvalidState(format!(
                "no JoinCertAuthorizer registered for swarm '{swarm_id}' (fail-closed)"
            )));
        };
        if authz.project() != project {
            return Err(CryptoError::Unauthorized(format!(
                "swarm stream scope project '{project:?}' does not match registered swarm '{swarm_id}' project '{:?}'",
                authz.project()
            )));
        }
        authz.authorize(cert, transport_peer_id, now_ms, verifier)
    }
}

#[cfg(test)]
mod tests {
    use epsilon_proto::NodeTrustTier;

    use super::*;
    use crate::keys::{ED25519_KEY_LEN, Ed25519KeyPair, Ed25519Verifier};

    #[test]
    fn epsilon_mesh_authorizer_enforces_strict_project_slug_syntax() {
        let ca = Ed25519KeyPair::from_secret_bytes(&[0x31; ED25519_KEY_LEN]);
        let node = Ed25519KeyPair::from_secret_bytes(&[0x32; ED25519_KEY_LEN]);
        let now_ms = 1_750_000_000_000u64;

        let bad_claims = NodeCertClaims {
            cert_id: "cert-bad-slug".to_owned(),
            peer_id: node.peer_id(),
            label: "bad-node".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("../escape")],
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        };

        // Issuance rejects invalid ProjectSlug fail-closed.
        assert!(issue_root_node_cert(bad_claims.clone(), &ca).is_err());

        // Even if signed via generic `mesh_crypto` (which permits non-whitespace strings),
        // Epsilon's `MeshNodeAuthorizer` MUST reject invalid `ProjectSlug`s fail-closed!
        let generic_signed =
            mesh_crypto::authz::issue_root_node_cert(bad_claims, &ca).expect("generic sign");
        let authz = MeshNodeAuthorizer::new(ca.public_key_hex());
        assert!(
            authz
                .authorize(
                    &generic_signed,
                    &node.peer_id(),
                    now_ms + 1_000,
                    &Ed25519Verifier
                )
                .is_err()
        );
    }
}
