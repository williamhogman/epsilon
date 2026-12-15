//! Pure Layer 1 certificate issuance and fail-closed zero-trust stream authorizers
//! (`[D39]`, `[D50]`, `[D58]`, `[D66]`, `[D67]`, `PR-08`, ADR 0016, ADR 0019, ADR 0021).
//!
//! Depends strictly on `epsilon-proto`, `crate::error`, `crate::traits`, and `BTreeMap`/`BTreeSet`
//! with zero `epsilon-core` dependency.

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    JoinCertClaims, MAX_NODE_LABEL_LEN, NodeCertClaims, NodeTrustTier, PeerId, PeerRole,
    ProjectSlug, SignedJoinCert, SignedNodeCert, SwarmId,
};

use crate::error::{BusError, BusResult};
use crate::primitives::{constant_time_eq, validate_non_empty_id};
use crate::traits::{SignatureSigner, SignatureVerifier};

const MAX_CERT_ID_LEN: usize = 128;
const MAX_ALLOWED_PROJECTS: usize = 256;

/// Issue a signed join certificate using `ca_signer`, validating all claim invariants first.
pub fn issue_join_cert(
    claims: JoinCertClaims,
    ca_signer: &dyn SignatureSigner,
) -> BusResult<SignedJoinCert> {
    validate_non_empty_id("cert_id", &claims.cert_id)?;
    validate_non_empty_id("swarm_id", claims.swarm_id.as_str())?;
    PeerId::parse(claims.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
    if let Some(ref project) = claims.project {
        ProjectSlug::parse(project.as_str()).map_err(BusError::InvalidEntry)?;
    }
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(BusError::InvalidEntry(format!(
            "join cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    let ca_public_key_hex = ca_signer.public_key_hex();
    if ca_public_key_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "CA public key hex must not be empty".to_owned(),
        ));
    }
    let payload = claims.canonical_bytes_for_ca(&ca_public_key_hex);
    let signature_hex = ca_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "CA signature hex must not be empty".to_owned(),
        ));
    }
    Ok(SignedJoinCert {
        claims,
        ca_public_key_hex,
        signature_hex,
    })
}

/// Fail-closed zero-trust join certificate authorizer (`[D39]` `[D50]` `[D58]`, `PR-08`, ADR 0016).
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
    ) -> BusResult<PeerRole> {
        if self.ca_public_key_hex.is_empty() || cert.ca_public_key_hex.is_empty() {
            return Err(BusError::Unauthorized(
                "missing CA public key for join cert authorization".to_owned(),
            ));
        }
        if cert.signature_hex.is_empty() {
            return Err(BusError::Unauthorized(
                "missing signature on join cert".to_owned(),
            ));
        }
        validate_non_empty_id("cert_id", &cert.claims.cert_id)?;
        validate_non_empty_id("swarm_id", self.swarm_id.as_str())?;
        PeerId::parse(transport_peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        PeerId::parse(cert.claims.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        if let Some(ref project) = self.project {
            ProjectSlug::parse(project.as_str()).map_err(BusError::InvalidEntry)?;
        }
        if let Some(ref project) = cert.claims.project {
            ProjectSlug::parse(project.as_str()).map_err(BusError::InvalidEntry)?;
        }

        if !constant_time_eq(
            cert.ca_public_key_hex.as_bytes(),
            self.ca_public_key_hex.as_bytes(),
        ) {
            return Err(BusError::Unauthorized(
                "join cert CA public key does not match trusted swarm CA".to_owned(),
            ));
        }

        if cert.claims.peer_id != *transport_peer_id {
            return Err(BusError::Unauthorized(format!(
                "join cert peer_id '{}' does not match transport peer '{}'",
                cert.claims.peer_id, transport_peer_id
            )));
        }

        if cert.claims.swarm_id != self.swarm_id {
            return Err(BusError::Unauthorized(format!(
                "join cert swarm_id '{}' does not match expected swarm '{}'",
                cert.claims.swarm_id, self.swarm_id
            )));
        }

        if cert.claims.project != self.project {
            return Err(BusError::Unauthorized(format!(
                "join cert project scope {:?} does not match expected project {:?}",
                cert.claims.project, self.project
            )));
        }

        if cert.claims.issued_at_ms > cert.claims.expires_at_ms {
            return Err(BusError::Unauthorized(format!(
                "join cert '{}' has inverted validity window ({} > {})",
                cert.claims.cert_id, cert.claims.issued_at_ms, cert.claims.expires_at_ms
            )));
        }
        if now_ms < cert.claims.issued_at_ms {
            return Err(BusError::Unauthorized(format!(
                "join cert '{}' is not yet valid at {}ms (valid from {}ms)",
                cert.claims.cert_id, now_ms, cert.claims.issued_at_ms
            )));
        }
        if now_ms >= cert.claims.expires_at_ms {
            return Err(BusError::Unauthorized(format!(
                "join cert '{}' expired at {}ms (now={}ms)",
                cert.claims.cert_id, cert.claims.expires_at_ms, now_ms
            )));
        }

        if self.revoked_cert_ids.contains(&cert.claims.cert_id) {
            return Err(BusError::Unauthorized(format!(
                "join cert '{}' has been revoked",
                cert.claims.cert_id
            )));
        }

        let payload = cert.canonical_bytes();
        if !verifier.verify(&self.ca_public_key_hex, &payload, &cert.signature_hex) {
            return Err(BusError::Unauthorized(format!(
                "invalid CA signature on join cert '{}'",
                cert.claims.cert_id
            )));
        }

        Ok(cert.claims.role)
    }
}

/// Verified identity and authorization attributes extracted from a [`SignedNodeCert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedNode {
    pub cert_id: String,
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub can_enroll_ephemeral: bool,
    pub allowed_projects: Vec<ProjectSlug>,
    pub delegation_depth: u8,
    pub enrolled_by_cert_id: Option<String>,
    pub enrolled_by_peer_id: Option<PeerId>,
}

/// Issue a depth-0 root-signed Personal Mesh node certificate using `root_signer` (`[D67]`, `PR-08`).
pub fn issue_root_node_cert(
    claims: NodeCertClaims,
    root_signer: &dyn SignatureSigner,
) -> BusResult<SignedNodeCert> {
    validate_cert_id(&claims.cert_id)?;
    validate_node_label(&claims.label)?;
    PeerId::parse(claims.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
    validate_allowed_projects(&claims.allowed_projects)?;

    if claims.delegation_depth != 0 {
        return Err(BusError::InvalidEntry(format!(
            "root node cert '{}' must have delegation_depth == 0 (got {})",
            claims.cert_id, claims.delegation_depth
        )));
    }
    if claims.issuer_cert_id.is_some() {
        return Err(BusError::InvalidEntry(format!(
            "root node cert '{}' must not set issuer_cert_id",
            claims.cert_id
        )));
    }
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(BusError::InvalidEntry(format!(
            "node cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    validate_tier_invariants(&claims)?;

    let issuer_public_key_hex = root_signer.public_key_hex();
    if issuer_public_key_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "mesh root CA public key hex must not be empty".to_owned(),
        ));
    }
    let payload = claims.canonical_bytes_for_issuer(&issuer_public_key_hex);
    let signature_hex = root_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "mesh root CA signature hex must not be empty".to_owned(),
        ));
    }

    Ok(SignedNodeCert {
        claims,
        issuer_public_key_hex,
        signature_hex,
        delegation_chain: None,
    })
}

/// Issue a constrained depth-1 delegated `EphemeralVm` certificate signed by an authorized
/// `DevServer` holding `--can-enroll-ephemeral` (`[D67]`, `PR-08`, ADR 0019).
pub fn issue_delegated_ephemeral_cert(
    claims: NodeCertClaims,
    delegate_cert: &SignedNodeCert,
    delegate_signer: &dyn SignatureSigner,
    mesh_ca_public_key_hex: &str,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> BusResult<SignedNodeCert> {
    let root_authz = MeshNodeAuthorizer::new(mesh_ca_public_key_hex);
    let authorized_delegate = root_authz.authorize(
        delegate_cert,
        &delegate_cert.claims.peer_id,
        now_ms,
        verifier,
    )?;

    if authorized_delegate.delegation_depth != 0 || delegate_cert.delegation_chain.is_some() {
        return Err(BusError::Unauthorized(
            "delegated enrollment requires a depth-0 delegate certificate (depth-3 re-delegation forbidden)"
                .to_owned(),
        ));
    }
    if authorized_delegate.trust_tier != NodeTrustTier::DevServer {
        return Err(BusError::Unauthorized(format!(
            "only dev_server nodes may perform delegated enrollment (got {})",
            authorized_delegate.trust_tier
        )));
    }
    if !authorized_delegate.can_enroll_ephemeral {
        return Err(BusError::Unauthorized(format!(
            "delegate '{}' does not have can_enroll_ephemeral enabled",
            delegate_cert.claims.peer_id
        )));
    }

    let delegate_public_key_hex = delegate_signer.public_key_hex();
    if delegate_public_key_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "delegate signer public key hex must not be empty".to_owned(),
        ));
    }
    if !constant_time_eq(
        delegate_public_key_hex.as_bytes(),
        delegate_cert.claims.peer_id.as_str().as_bytes(),
    ) {
        return Err(BusError::Unauthorized(
            "delegate signer public key does not match delegate certificate peer_id".to_owned(),
        ));
    }

    validate_cert_id(&claims.cert_id)?;
    validate_node_label(&claims.label)?;
    PeerId::parse(claims.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
    validate_allowed_projects(&claims.allowed_projects)?;

    if claims.cert_id == delegate_cert.claims.cert_id {
        return Err(BusError::InvalidEntry(
            "delegated ephemeral cert_id must not equal delegate cert_id".to_owned(),
        ));
    }
    if claims.peer_id == delegate_cert.claims.peer_id {
        return Err(BusError::InvalidEntry(
            "delegated ephemeral peer_id must not equal delegate peer_id".to_owned(),
        ));
    }
    if claims.trust_tier != NodeTrustTier::EphemeralVm {
        return Err(BusError::Unauthorized(format!(
            "delegated enrollment may only mint ephemeral_vm certificates (got {})",
            claims.trust_tier
        )));
    }
    if claims.can_enroll_ephemeral {
        return Err(BusError::Unauthorized(
            "delegated ephemeral_vm certificates must have can_enroll_ephemeral == false"
                .to_owned(),
        ));
    }
    if claims.delegation_depth != 1 {
        return Err(BusError::InvalidEntry(format!(
            "delegated ephemeral cert '{}' must have delegation_depth == 1 (got {})",
            claims.cert_id, claims.delegation_depth
        )));
    }
    if claims.issuer_cert_id.as_deref() != Some(delegate_cert.claims.cert_id.as_str()) {
        return Err(BusError::InvalidEntry(format!(
            "delegated ephemeral cert '{}' issuer_cert_id must match delegate cert_id '{}'",
            claims.cert_id, delegate_cert.claims.cert_id
        )));
    }

    if claims.allowed_projects.is_empty() {
        return Err(BusError::InvalidEntry(format!(
            "ephemeral_vm cert '{}' must specify at least one allowed project",
            claims.cert_id
        )));
    }
    enforce_project_subset(
        &claims.allowed_projects,
        &delegate_cert.claims.allowed_projects,
    )?;

    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(BusError::InvalidEntry(format!(
            "delegated cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    if claims.issued_at_ms < delegate_cert.claims.issued_at_ms {
        return Err(BusError::Unauthorized(format!(
            "delegated cert '{}' issued_at_ms ({}) precedes delegate issued_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, delegate_cert.claims.issued_at_ms
        )));
    }
    if claims.expires_at_ms > delegate_cert.claims.expires_at_ms {
        return Err(BusError::Unauthorized(format!(
            "delegated cert '{}' expires_at_ms ({}) exceeds delegate expires_at_ms ({})",
            claims.cert_id, claims.expires_at_ms, delegate_cert.claims.expires_at_ms
        )));
    }

    let payload = claims.canonical_bytes_for_issuer(&delegate_public_key_hex);
    let signature_hex = delegate_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "delegate signature hex must not be empty".to_owned(),
        ));
    }

    Ok(SignedNodeCert {
        claims,
        issuer_public_key_hex: delegate_public_key_hex,
        signature_hex,
        delegation_chain: Some(Box::new(delegate_cert.clone())),
    })
}

/// Fail-closed Personal Mesh node certificate authorizer supporting depth-0 root certificates,
/// depth-1 delegated `DevServer -> EphemeralVm` chains, and cascading revocation
/// (`[D66]`, `[D67]`, `PR-08`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshNodeAuthorizer {
    mesh_ca_public_key_hex: String,
    revoked_cert_ids: BTreeSet<String>,
    revoked_peers: BTreeSet<PeerId>,
}

impl MeshNodeAuthorizer {
    pub fn new(mesh_ca_public_key_hex: impl Into<String>) -> Self {
        Self {
            mesh_ca_public_key_hex: mesh_ca_public_key_hex.into(),
            revoked_cert_ids: BTreeSet::new(),
            revoked_peers: BTreeSet::new(),
        }
    }

    pub fn mesh_ca_public_key_hex(&self) -> &str {
        &self.mesh_ca_public_key_hex
    }

    pub fn revoked_cert_ids(&self) -> &BTreeSet<String> {
        &self.revoked_cert_ids
    }

    pub fn revoked_peers(&self) -> &BTreeSet<PeerId> {
        &self.revoked_peers
    }

    pub fn revoke_cert(&mut self, cert_id: impl Into<String>) {
        self.revoked_cert_ids.insert(cert_id.into());
    }

    pub fn revoke_certs(&mut self, cert_ids: impl IntoIterator<Item = String>) {
        self.revoked_cert_ids.extend(cert_ids);
    }

    pub fn revoke_peer(&mut self, peer_id: PeerId) {
        self.revoked_peers.insert(peer_id);
    }

    pub fn revoke_peers(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        self.revoked_peers.extend(peers);
    }

    pub fn is_cert_revoked(&self, cert_id: &str) -> bool {
        self.revoked_cert_ids.contains(cert_id)
    }

    pub fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.revoked_peers.contains(peer_id)
    }

    /// Authorize `cert` presented by TLS-authenticated `transport_peer_id` at `now_ms`.
    pub fn authorize(
        &self,
        cert: &SignedNodeCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> BusResult<AuthorizedNode> {
        if self.mesh_ca_public_key_hex.is_empty() || cert.issuer_public_key_hex.is_empty() {
            return Err(BusError::Unauthorized(
                "missing mesh CA or issuer public key for node cert authorization".to_owned(),
            ));
        }
        if cert.signature_hex.is_empty() {
            return Err(BusError::Unauthorized(
                "missing signature on node cert".to_owned(),
            ));
        }

        validate_cert_id(&cert.claims.cert_id)?;
        validate_node_label(&cert.claims.label)?;
        PeerId::parse(transport_peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        PeerId::parse(cert.claims.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        validate_allowed_projects(&cert.claims.allowed_projects)?;

        if !constant_time_eq(
            cert.claims.peer_id.as_str().as_bytes(),
            transport_peer_id.as_str().as_bytes(),
        ) {
            return Err(BusError::Unauthorized(format!(
                "node cert peer_id '{}' does not match transport peer '{}'",
                cert.claims.peer_id, transport_peer_id
            )));
        }

        validate_time_window(&cert.claims, now_ms)?;

        if self.revoked_cert_ids.contains(&cert.claims.cert_id) {
            return Err(BusError::Unauthorized(format!(
                "node cert '{}' has been revoked",
                cert.claims.cert_id
            )));
        }
        if self.revoked_peers.contains(&cert.claims.peer_id) {
            return Err(BusError::Unauthorized(format!(
                "peer '{}' has been revoked",
                cert.claims.peer_id
            )));
        }

        match cert.claims.delegation_depth {
            0 => self.authorize_depth_0(cert, verifier),
            1 => self.authorize_depth_1(cert, now_ms, verifier),
            depth => Err(BusError::Unauthorized(format!(
                "node cert '{}' delegation_depth {depth} exceeds maximum allowed depth of 1",
                cert.claims.cert_id
            ))),
        }
    }

    fn authorize_depth_0(
        &self,
        cert: &SignedNodeCert,
        verifier: &dyn SignatureVerifier,
    ) -> BusResult<AuthorizedNode> {
        if cert.delegation_chain.is_some() {
            return Err(BusError::Unauthorized(format!(
                "depth-0 node cert '{}' must not carry a delegation_chain",
                cert.claims.cert_id
            )));
        }
        if cert.claims.issuer_cert_id.is_some() {
            return Err(BusError::Unauthorized(format!(
                "depth-0 node cert '{}' must not set issuer_cert_id",
                cert.claims.cert_id
            )));
        }
        validate_tier_invariants(&cert.claims)?;

        if !constant_time_eq(
            cert.issuer_public_key_hex.as_bytes(),
            self.mesh_ca_public_key_hex.as_bytes(),
        ) {
            return Err(BusError::Unauthorized(
                "depth-0 node cert issuer_public_key_hex does not match trusted mesh Root CA"
                    .to_owned(),
            ));
        }

        let payload = cert.canonical_bytes();
        if !verifier.verify(&self.mesh_ca_public_key_hex, &payload, &cert.signature_hex) {
            return Err(BusError::Unauthorized(format!(
                "invalid Root CA signature on node cert '{}'",
                cert.claims.cert_id
            )));
        }

        Ok(AuthorizedNode {
            cert_id: cert.claims.cert_id.clone(),
            peer_id: cert.claims.peer_id.clone(),
            label: cert.claims.label.clone(),
            trust_tier: cert.claims.trust_tier,
            can_enroll_ephemeral: cert.claims.can_enroll_ephemeral,
            allowed_projects: cert.claims.allowed_projects.clone(),
            delegation_depth: 0,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
        })
    }

    fn authorize_depth_1(
        &self,
        cert: &SignedNodeCert,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> BusResult<AuthorizedNode> {
        if cert.claims.trust_tier != NodeTrustTier::EphemeralVm {
            return Err(BusError::Unauthorized(format!(
                "depth-1 node cert '{}' must have trust_tier == ephemeral_vm (got {})",
                cert.claims.cert_id, cert.claims.trust_tier
            )));
        }
        if cert.claims.can_enroll_ephemeral {
            return Err(BusError::Unauthorized(format!(
                "depth-1 node cert '{}' must have can_enroll_ephemeral == false",
                cert.claims.cert_id
            )));
        }
        if cert.claims.allowed_projects.is_empty() {
            return Err(BusError::Unauthorized(format!(
                "depth-1 node cert '{}' must specify at least one allowed project",
                cert.claims.cert_id
            )));
        }

        let Some(delegate) = cert.delegation_chain.as_deref() else {
            return Err(BusError::Unauthorized(format!(
                "depth-1 node cert '{}' is missing its delegation_chain",
                cert.claims.cert_id
            )));
        };

        if delegate.claims.delegation_depth != 0 || delegate.delegation_chain.is_some() {
            return Err(BusError::Unauthorized(format!(
                "delegate cert '{}' for '{}' must be a depth-0 root-issued certificate",
                delegate.claims.cert_id, cert.claims.cert_id
            )));
        }

        let verified_delegate =
            self.authorize(delegate, &delegate.claims.peer_id, now_ms, verifier)?;

        if verified_delegate.trust_tier != NodeTrustTier::DevServer {
            return Err(BusError::Unauthorized(format!(
                "delegate '{}' must have trust_tier == dev_server (got {})",
                verified_delegate.peer_id, verified_delegate.trust_tier
            )));
        }
        if !verified_delegate.can_enroll_ephemeral {
            return Err(BusError::Unauthorized(format!(
                "delegate '{}' does not have can_enroll_ephemeral enabled",
                verified_delegate.peer_id
            )));
        }

        if cert.claims.issuer_cert_id.as_deref() != Some(delegate.claims.cert_id.as_str()) {
            return Err(BusError::Unauthorized(format!(
                "depth-1 cert '{}' issuer_cert_id does not match delegate cert_id '{}'",
                cert.claims.cert_id, delegate.claims.cert_id
            )));
        }
        if cert.claims.cert_id == delegate.claims.cert_id {
            return Err(BusError::Unauthorized(
                "depth-1 cert_id must not equal delegate cert_id".to_owned(),
            ));
        }
        if cert.claims.peer_id == delegate.claims.peer_id {
            return Err(BusError::Unauthorized(
                "depth-1 peer_id must not equal delegate peer_id".to_owned(),
            ));
        }
        if !constant_time_eq(
            cert.issuer_public_key_hex.as_bytes(),
            delegate.claims.peer_id.as_str().as_bytes(),
        ) {
            return Err(BusError::Unauthorized(format!(
                "depth-1 cert '{}' issuer_public_key_hex does not match delegate peer_id '{}'",
                cert.claims.cert_id, delegate.claims.peer_id
            )));
        }
        if cert.claims.issued_at_ms < delegate.claims.issued_at_ms {
            return Err(BusError::Unauthorized(format!(
                "depth-1 cert '{}' issued_at_ms precedes delegate issued_at_ms",
                cert.claims.cert_id
            )));
        }
        if cert.claims.expires_at_ms > delegate.claims.expires_at_ms {
            return Err(BusError::Unauthorized(format!(
                "depth-1 cert '{}' expires_at_ms ({}) exceeds delegate expires_at_ms ({})",
                cert.claims.cert_id, cert.claims.expires_at_ms, delegate.claims.expires_at_ms
            )));
        }
        enforce_project_subset(
            &cert.claims.allowed_projects,
            &delegate.claims.allowed_projects,
        )?;

        let payload = cert.canonical_bytes();
        if !verifier.verify(
            delegate.claims.peer_id.as_str(),
            &payload,
            &cert.signature_hex,
        ) {
            return Err(BusError::Unauthorized(format!(
                "invalid delegate signature on depth-1 node cert '{}'",
                cert.claims.cert_id
            )));
        }

        Ok(AuthorizedNode {
            cert_id: cert.claims.cert_id.clone(),
            peer_id: cert.claims.peer_id.clone(),
            label: cert.claims.label.clone(),
            trust_tier: cert.claims.trust_tier,
            can_enroll_ephemeral: false,
            allowed_projects: cert.claims.allowed_projects.clone(),
            delegation_depth: 1,
            enrolled_by_cert_id: Some(delegate.claims.cert_id.clone()),
            enrolled_by_peer_id: Some(delegate.claims.peer_id.clone()),
        })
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

    pub fn revoke_mesh_cert(&mut self, cert_id: impl Into<String>) -> BusResult<()> {
        let Some(ref mut authz) = self.mesh_authorizer else {
            return Err(BusError::InvalidState(
                "cannot revoke mesh cert: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        authz.revoke_cert(cert_id);
        Ok(())
    }

    pub fn revoke_mesh_peer(&mut self, peer_id: PeerId) -> BusResult<()> {
        let Some(ref mut authz) = self.mesh_authorizer else {
            return Err(BusError::InvalidState(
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
    ) -> BusResult<()> {
        let Some(authz) = self.swarm_authorizers.get_mut(swarm_id) else {
            return Err(BusError::NotFound(format!(
                "no JoinCertAuthorizer registered for swarm '{swarm_id}'"
            )));
        };
        authz.revoke_cert(cert_id);
        Ok(())
    }

    pub fn authorize_mesh_control(
        &self,
        cert: &SignedNodeCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> BusResult<AuthorizedNode> {
        let Some(ref authz) = self.mesh_authorizer else {
            return Err(BusError::Unauthorized(
                "mesh control authorizer is not configured (fail-closed)".to_owned(),
            ));
        };
        authz.authorize(cert, transport_peer_id, now_ms, verifier)
    }

    pub fn authorize_swarm(
        &self,
        swarm_id: &SwarmId,
        project: Option<&ProjectSlug>,
        cert: &SignedJoinCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> BusResult<PeerRole> {
        let Some(authz) = self.swarm_authorizers.get(swarm_id) else {
            return Err(BusError::Unauthorized(format!(
                "no JoinCertAuthorizer registered for swarm '{swarm_id}' (fail-closed)"
            )));
        };
        if authz.project() != project {
            return Err(BusError::Unauthorized(format!(
                "swarm stream scope project '{project:?}' does not match registered swarm '{swarm_id}' project '{:?}'",
                authz.project()
            )));
        }
        authz.authorize(cert, transport_peer_id, now_ms, verifier)
    }
}

fn validate_cert_id(cert_id: &str) -> BusResult<()> {
    if cert_id.is_empty() || cert_id.len() > MAX_CERT_ID_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid cert_id: must be 1..={MAX_CERT_ID_LEN} bytes"
        )));
    }
    if cert_id.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(BusError::InvalidEntry(
            "invalid cert_id: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_node_label(label: &str) -> BusResult<()> {
    if label.trim().is_empty() || label.len() > MAX_NODE_LABEL_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid node label: must be non-empty and at most {MAX_NODE_LABEL_LEN} bytes"
        )));
    }
    if label.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(BusError::InvalidEntry(
            "invalid node label: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_allowed_projects(projects: &[ProjectSlug]) -> BusResult<()> {
    if projects.len() > MAX_ALLOWED_PROJECTS {
        return Err(BusError::InvalidEntry(format!(
            "allowed_projects count {} exceeds limit {MAX_ALLOWED_PROJECTS}",
            projects.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for slug in projects {
        ProjectSlug::parse(slug.as_str()).map_err(BusError::InvalidEntry)?;
        if !seen.insert(slug.as_str()) {
            return Err(BusError::InvalidEntry(format!(
                "duplicate project slug '{}' in allowed_projects",
                slug.as_str()
            )));
        }
    }
    Ok(())
}

fn validate_tier_invariants(claims: &NodeCertClaims) -> BusResult<()> {
    match claims.trust_tier {
        NodeTrustTier::OwnerDevice => {
            if claims.can_enroll_ephemeral {
                return Err(BusError::InvalidEntry(
                    "owner_device certificates must not set can_enroll_ephemeral (owner devices sign directly with Root CA)"
                        .to_owned(),
                ));
            }
        }
        NodeTrustTier::DevServer => {}
        NodeTrustTier::EphemeralVm => {
            if claims.can_enroll_ephemeral {
                return Err(BusError::InvalidEntry(
                    "ephemeral_vm certificates must have can_enroll_ephemeral == false".to_owned(),
                ));
            }
            if claims.allowed_projects.is_empty() {
                return Err(BusError::InvalidEntry(
                    "ephemeral_vm certificates must specify at least one allowed project"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_time_window(claims: &NodeCertClaims, now_ms: u64) -> BusResult<()> {
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(BusError::Unauthorized(format!(
            "node cert '{}' has invalid validity window [{}, {})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    if now_ms < claims.issued_at_ms {
        return Err(BusError::Unauthorized(format!(
            "node cert '{}' is not yet valid at {now_ms} (issued_at_ms={})",
            claims.cert_id, claims.issued_at_ms
        )));
    }
    if now_ms >= claims.expires_at_ms {
        return Err(BusError::Unauthorized(format!(
            "node cert '{}' expired at {} (now_ms={now_ms})",
            claims.cert_id, claims.expires_at_ms
        )));
    }
    Ok(())
}

fn enforce_project_subset(
    leaf_projects: &[ProjectSlug],
    delegate_projects: &[ProjectSlug],
) -> BusResult<()> {
    if delegate_projects.is_empty() {
        return Ok(());
    }
    let allowed: BTreeSet<&str> = delegate_projects.iter().map(ProjectSlug::as_str).collect();
    for slug in leaf_projects {
        if !allowed.contains(slug.as_str()) {
            return Err(BusError::Unauthorized(format!(
                "delegated cert project '{}' is not permitted by delegate's allowed_projects",
                slug.as_str()
            )));
        }
    }
    Ok(())
}
