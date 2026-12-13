//! Pure Personal Mesh certificate issuance, depth-2 delegated authorization, `MultiScopeAuthorizer`,
//! and cascading-revocation `PeerStore` (`[D66]`, `[D67]`, `PR-08`, ADR 0019).
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeMap`/`BTreeSet` (ADR 0011).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    MAX_NODE_LABEL_LEN, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, PeerRole, ProjectSlug,
    SignedJoinCert, SignedNodeCert, SwarmId,
};
use serde::{Deserialize, Serialize};

use crate::bus::{JoinCertAuthorizer, SignatureSigner, SignatureVerifier, constant_time_eq};
use crate::error::{CoreError, CoreResult};

const MAX_CERT_ID_LEN: usize = 128;
const MAX_ALLOWED_PROJECTS: usize = 256;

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
///
/// Fails closed on empty/oversized `cert_id` or `label`, invalid `peer_id` or `allowed_projects`,
/// `delegation_depth != 0`, `issuer_cert_id.is_some()`, invalid validity window
/// (`expires_at_ms <= issued_at_ms`), `OwnerDevice` or `EphemeralVm` with `can_enroll_ephemeral == true`,
/// or `EphemeralVm` with empty `allowed_projects`.
pub fn issue_root_node_cert(
    claims: NodeCertClaims,
    root_signer: &dyn SignatureSigner,
) -> CoreResult<SignedNodeCert> {
    validate_cert_id(&claims.cert_id)?;
    validate_node_label(&claims.label)?;
    PeerId::parse(claims.peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_allowed_projects(&claims.allowed_projects)?;

    if claims.delegation_depth != 0 {
        return Err(CoreError::InvalidEntry(format!(
            "root node cert '{}' must have delegation_depth == 0 (got {})",
            claims.cert_id, claims.delegation_depth
        )));
    }
    if claims.issuer_cert_id.is_some() {
        return Err(CoreError::InvalidEntry(format!(
            "root node cert '{}' must not set issuer_cert_id",
            claims.cert_id
        )));
    }
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CoreError::InvalidEntry(format!(
            "node cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    validate_tier_invariants(&claims)?;

    let issuer_public_key_hex = root_signer.public_key_hex();
    if issuer_public_key_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "mesh root CA public key hex must not be empty".to_owned(),
        ));
    }
    let payload = claims.canonical_bytes_for_issuer(&issuer_public_key_hex);
    let signature_hex = root_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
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
///
/// Strictly fails closed on any delegation, privilege-escalation, project-scope, or TTL violation.
pub fn issue_delegated_ephemeral_cert(
    claims: NodeCertClaims,
    delegate_cert: &SignedNodeCert,
    delegate_signer: &dyn SignatureSigner,
    mesh_ca_public_key_hex: &str,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<SignedNodeCert> {
    // (1) Verify delegate_cert under the Personal Mesh Root CA at now_ms.
    let root_authz = MeshNodeAuthorizer::new(mesh_ca_public_key_hex);
    let authorized_delegate = root_authz.authorize(
        delegate_cert,
        &delegate_cert.claims.peer_id,
        now_ms,
        verifier,
    )?;

    // (2) Delegate must be depth-0 DevServer with explicit --can-enroll-ephemeral opt-in ([D67]).
    if authorized_delegate.delegation_depth != 0 || delegate_cert.delegation_chain.is_some() {
        return Err(CoreError::InvalidState(
            "delegated enrollment requires a depth-0 delegate certificate (depth-3 re-delegation forbidden)"
                .to_owned(),
        ));
    }
    if authorized_delegate.trust_tier != NodeTrustTier::DevServer {
        return Err(CoreError::InvalidState(format!(
            "only dev_server nodes may perform delegated enrollment (got {})",
            authorized_delegate.trust_tier
        )));
    }
    if !authorized_delegate.can_enroll_ephemeral {
        return Err(CoreError::InvalidState(format!(
            "delegate '{}' does not have can_enroll_ephemeral enabled",
            delegate_cert.claims.peer_id
        )));
    }

    // (3) Constant-time binding between delegate_signer and delegate_cert.claims.peer_id.
    let delegate_public_key_hex = delegate_signer.public_key_hex();
    if delegate_public_key_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "delegate signer public key hex must not be empty".to_owned(),
        ));
    }
    if !constant_time_eq(
        delegate_public_key_hex.as_bytes(),
        delegate_cert.claims.peer_id.as_str().as_bytes(),
    ) {
        return Err(CoreError::InvalidState(
            "delegate signer public key does not match delegate certificate peer_id".to_owned(),
        ));
    }

    // (4) Validate leaf claims strictly for depth-1 EphemeralVm.
    validate_cert_id(&claims.cert_id)?;
    validate_node_label(&claims.label)?;
    PeerId::parse(claims.peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_allowed_projects(&claims.allowed_projects)?;

    if claims.cert_id == delegate_cert.claims.cert_id {
        return Err(CoreError::InvalidEntry(
            "delegated ephemeral cert_id must not equal delegate cert_id".to_owned(),
        ));
    }
    if claims.peer_id == delegate_cert.claims.peer_id {
        return Err(CoreError::InvalidEntry(
            "delegated ephemeral peer_id must not equal delegate peer_id".to_owned(),
        ));
    }
    if claims.trust_tier != NodeTrustTier::EphemeralVm {
        return Err(CoreError::InvalidState(format!(
            "delegated enrollment may only mint ephemeral_vm certificates (got {})",
            claims.trust_tier
        )));
    }
    if claims.can_enroll_ephemeral {
        return Err(CoreError::InvalidState(
            "delegated ephemeral_vm certificates must have can_enroll_ephemeral == false"
                .to_owned(),
        ));
    }
    if claims.delegation_depth != 1 {
        return Err(CoreError::InvalidEntry(format!(
            "delegated ephemeral cert '{}' must have delegation_depth == 1 (got {})",
            claims.cert_id, claims.delegation_depth
        )));
    }
    if claims.issuer_cert_id.as_deref() != Some(delegate_cert.claims.cert_id.as_str()) {
        return Err(CoreError::InvalidEntry(format!(
            "delegated ephemeral cert '{}' issuer_cert_id must match delegate cert_id '{}'",
            claims.cert_id, delegate_cert.claims.cert_id
        )));
    }

    // (5) Project scoping: leaf must be non-empty and subset of delegate's projects (when delegate is scoped).
    if claims.allowed_projects.is_empty() {
        return Err(CoreError::InvalidEntry(format!(
            "ephemeral_vm cert '{}' must specify at least one allowed project",
            claims.cert_id
        )));
    }
    enforce_project_subset(
        &claims.allowed_projects,
        &delegate_cert.claims.allowed_projects,
    )?;

    // (6) Strict TTL window & delegate lifetime clamping.
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CoreError::InvalidEntry(format!(
            "delegated cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    if claims.issued_at_ms < delegate_cert.claims.issued_at_ms {
        return Err(CoreError::InvalidState(format!(
            "delegated cert '{}' issued_at_ms ({}) precedes delegate issued_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, delegate_cert.claims.issued_at_ms
        )));
    }
    if claims.expires_at_ms > delegate_cert.claims.expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "delegated cert '{}' expires_at_ms ({}) exceeds delegate expires_at_ms ({})",
            claims.cert_id, claims.expires_at_ms, delegate_cert.claims.expires_at_ms
        )));
    }

    // (7) Sign leaf claims with delegate's key and attach verified delegate chain.
    let payload = claims.canonical_bytes_for_issuer(&delegate_public_key_hex);
    let signature_hex = delegate_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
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

    pub fn revoke_peer(&mut self, peer_id: PeerId) {
        self.revoked_peers.insert(peer_id);
    }

    pub fn is_cert_revoked(&self, cert_id: &str) -> bool {
        self.revoked_cert_ids.contains(cert_id)
    }

    pub fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.revoked_peers.contains(peer_id)
    }

    /// Authorize `cert` presented by TLS-authenticated `transport_peer_id` at `now_ms`.
    ///
    /// Fails closed on ANY violation:
    /// - Missing CA key, issuer key, or signature.
    /// - Invalid claims fields or mismatched `peer_id != transport_peer_id`.
    /// - Outside strict `[issued_at_ms, expires_at_ms)` validity window.
    /// - Revoked leaf cert ID or peer ID, OR revoked delegate cert ID or peer ID (cascading revocation!).
    /// - Delegation depth > 1, mismatched delegation chain, missing `can_enroll_ephemeral`,
    ///   privilege escalation, project scope escape, TTL overflow, or invalid Ed25519 signature.
    pub fn authorize(
        &self,
        cert: &SignedNodeCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<AuthorizedNode> {
        if self.mesh_ca_public_key_hex.is_empty() || cert.issuer_public_key_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "missing mesh CA or issuer public key for node cert authorization".to_owned(),
            ));
        }
        if cert.signature_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "missing signature on node cert".to_owned(),
            ));
        }

        validate_cert_id(&cert.claims.cert_id)?;
        validate_node_label(&cert.claims.label)?;
        PeerId::parse(transport_peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
        PeerId::parse(cert.claims.peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
        validate_allowed_projects(&cert.claims.allowed_projects)?;

        // Transport peer binding (constant-time).
        if !constant_time_eq(
            cert.claims.peer_id.as_str().as_bytes(),
            transport_peer_id.as_str().as_bytes(),
        ) {
            return Err(CoreError::InvalidState(format!(
                "node cert peer_id '{}' does not match transport peer '{}'",
                cert.claims.peer_id, transport_peer_id
            )));
        }

        // Strict validity window [issued_at_ms, expires_at_ms) — no clock skew bypass.
        validate_time_window(&cert.claims, now_ms)?;

        // Leaf revocation checks.
        if self.revoked_cert_ids.contains(&cert.claims.cert_id) {
            return Err(CoreError::InvalidState(format!(
                "node cert '{}' has been revoked",
                cert.claims.cert_id
            )));
        }
        if self.revoked_peers.contains(&cert.claims.peer_id) {
            return Err(CoreError::InvalidState(format!(
                "peer '{}' has been revoked",
                cert.claims.peer_id
            )));
        }

        match cert.claims.delegation_depth {
            0 => self.authorize_depth_0(cert, verifier),
            1 => self.authorize_depth_1(cert, now_ms, verifier),
            depth => Err(CoreError::InvalidState(format!(
                "node cert '{}' delegation_depth {depth} exceeds maximum allowed depth of 1",
                cert.claims.cert_id
            ))),
        }
    }

    fn authorize_depth_0(
        &self,
        cert: &SignedNodeCert,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<AuthorizedNode> {
        if cert.delegation_chain.is_some() {
            return Err(CoreError::InvalidState(format!(
                "depth-0 node cert '{}' must not carry a delegation_chain",
                cert.claims.cert_id
            )));
        }
        if cert.claims.issuer_cert_id.is_some() {
            return Err(CoreError::InvalidState(format!(
                "depth-0 node cert '{}' must not set issuer_cert_id",
                cert.claims.cert_id
            )));
        }
        validate_tier_invariants(&cert.claims)?;

        if !constant_time_eq(
            cert.issuer_public_key_hex.as_bytes(),
            self.mesh_ca_public_key_hex.as_bytes(),
        ) {
            return Err(CoreError::InvalidState(
                "depth-0 node cert issuer_public_key_hex does not match trusted mesh Root CA"
                    .to_owned(),
            ));
        }

        let payload = cert.canonical_bytes();
        if !verifier.verify(&self.mesh_ca_public_key_hex, &payload, &cert.signature_hex) {
            return Err(CoreError::InvalidState(format!(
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
    ) -> CoreResult<AuthorizedNode> {
        if cert.claims.trust_tier != NodeTrustTier::EphemeralVm {
            return Err(CoreError::InvalidState(format!(
                "depth-1 node cert '{}' must have trust_tier == ephemeral_vm (got {})",
                cert.claims.cert_id, cert.claims.trust_tier
            )));
        }
        if cert.claims.can_enroll_ephemeral {
            return Err(CoreError::InvalidState(format!(
                "depth-1 node cert '{}' must have can_enroll_ephemeral == false",
                cert.claims.cert_id
            )));
        }
        if cert.claims.allowed_projects.is_empty() {
            return Err(CoreError::InvalidState(format!(
                "depth-1 node cert '{}' must specify at least one allowed project",
                cert.claims.cert_id
            )));
        }

        let Some(delegate) = cert.delegation_chain.as_deref() else {
            return Err(CoreError::InvalidState(format!(
                "depth-1 node cert '{}' is missing its delegation_chain",
                cert.claims.cert_id
            )));
        };

        // Strictly require delegate to be depth-0 (no depth-3 re-delegation).
        if delegate.claims.delegation_depth != 0 || delegate.delegation_chain.is_some() {
            return Err(CoreError::InvalidState(format!(
                "delegate cert '{}' for '{}' must be a depth-0 root-issued certificate",
                delegate.claims.cert_id, cert.claims.cert_id
            )));
        }

        // Verify delegate cert under the trusted Mesh Root CA, including strict validity window
        // AND cascading revocation of BOTH delegate cert_id and delegate peer_id!
        let verified_delegate =
            self.authorize(delegate, &delegate.claims.peer_id, now_ms, verifier)?;

        if verified_delegate.trust_tier != NodeTrustTier::DevServer {
            return Err(CoreError::InvalidState(format!(
                "delegate '{}' must have trust_tier == dev_server (got {})",
                verified_delegate.peer_id, verified_delegate.trust_tier
            )));
        }
        if !verified_delegate.can_enroll_ephemeral {
            return Err(CoreError::InvalidState(format!(
                "delegate '{}' does not have can_enroll_ephemeral enabled",
                verified_delegate.peer_id
            )));
        }

        // Chain linkage & scoping checks.
        if cert.claims.issuer_cert_id.as_deref() != Some(delegate.claims.cert_id.as_str()) {
            return Err(CoreError::InvalidState(format!(
                "depth-1 cert '{}' issuer_cert_id does not match delegate cert_id '{}'",
                cert.claims.cert_id, delegate.claims.cert_id
            )));
        }
        if cert.claims.cert_id == delegate.claims.cert_id {
            return Err(CoreError::InvalidState(
                "depth-1 cert_id must not equal delegate cert_id".to_owned(),
            ));
        }
        if cert.claims.peer_id == delegate.claims.peer_id {
            return Err(CoreError::InvalidState(
                "depth-1 peer_id must not equal delegate peer_id".to_owned(),
            ));
        }
        if !constant_time_eq(
            cert.issuer_public_key_hex.as_bytes(),
            delegate.claims.peer_id.as_str().as_bytes(),
        ) {
            return Err(CoreError::InvalidState(format!(
                "depth-1 cert '{}' issuer_public_key_hex does not match delegate peer_id '{}'",
                cert.claims.cert_id, delegate.claims.peer_id
            )));
        }
        if cert.claims.issued_at_ms < delegate.claims.issued_at_ms {
            return Err(CoreError::InvalidState(format!(
                "depth-1 cert '{}' issued_at_ms precedes delegate issued_at_ms",
                cert.claims.cert_id
            )));
        }
        if cert.claims.expires_at_ms > delegate.claims.expires_at_ms {
            return Err(CoreError::InvalidState(format!(
                "depth-1 cert '{}' expires_at_ms ({}) exceeds delegate expires_at_ms ({})",
                cert.claims.cert_id, cert.claims.expires_at_ms, delegate.claims.expires_at_ms
            )));
        }
        enforce_project_subset(
            &cert.claims.allowed_projects,
            &delegate.claims.allowed_projects,
        )?;

        // Verify leaf signature under the verified delegate's Ed25519 public key.
        let payload = cert.canonical_bytes();
        if !verifier.verify(
            delegate.claims.peer_id.as_str(),
            &payload,
            &cert.signature_hex,
        ) {
            return Err(CoreError::InvalidState(format!(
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

    pub fn revoke_mesh_cert(&mut self, cert_id: impl Into<String>) -> CoreResult<()> {
        let Some(ref mut authz) = self.mesh_authorizer else {
            return Err(CoreError::InvalidState(
                "cannot revoke mesh cert: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        authz.revoke_cert(cert_id);
        Ok(())
    }

    pub fn revoke_mesh_peer(&mut self, peer_id: PeerId) -> CoreResult<()> {
        let Some(ref mut authz) = self.mesh_authorizer else {
            return Err(CoreError::InvalidState(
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
    ) -> CoreResult<()> {
        let Some(authz) = self.swarm_authorizers.get_mut(swarm_id) else {
            return Err(CoreError::NotFound(format!(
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
    ) -> CoreResult<AuthorizedNode> {
        let Some(ref authz) = self.mesh_authorizer else {
            return Err(CoreError::InvalidState(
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
    ) -> CoreResult<PeerRole> {
        let Some(authz) = self.swarm_authorizers.get(swarm_id) else {
            return Err(CoreError::InvalidState(format!(
                "no JoinCertAuthorizer registered for swarm '{swarm_id}' (fail-closed)"
            )));
        };
        if authz.project() != project {
            return Err(CoreError::InvalidState(format!(
                "swarm stream scope project '{project:?}' does not match registered swarm '{swarm_id}' project '{:?}'",
                authz.project()
            )));
        }
        authz.authorize(cert, transport_peer_id, now_ms, verifier)
    }
}

/// Deterministic Personal Mesh peer directory with cascading revocation (`[D66]`, `[D67]`, ADR 0019).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStore {
    #[serde(default)]
    pub peers: BTreeMap<PeerId, PeerRecord>,
    #[serde(default)]
    pub revoked_cert_ids: BTreeSet<String>,
    #[serde(default)]
    pub revoked_peers: BTreeSet<PeerId>,
}

impl PeerStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn peers(&self) -> &BTreeMap<PeerId, PeerRecord> {
        &self.peers
    }

    pub fn get_peer(&self, peer_id: &PeerId) -> Option<&PeerRecord> {
        self.peers.get(peer_id)
    }

    pub fn revoked_cert_ids(&self) -> &BTreeSet<String> {
        &self.revoked_cert_ids
    }

    pub fn revoked_peers(&self) -> &BTreeSet<PeerId> {
        &self.revoked_peers
    }

    pub fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.revoked_peers.contains(peer_id)
            || self.peers.get(peer_id).is_some_and(|record| record.revoked)
    }

    pub fn is_cert_revoked(&self, cert_id: &str) -> bool {
        self.revoked_cert_ids.contains(cert_id)
    }

    /// Insert or update a verified [`PeerRecord`], failing closed if the peer, its cert, or its
    /// enrolling delegate is already revoked (`PR-08`).
    pub fn upsert_peer(&mut self, record: PeerRecord) -> CoreResult<()> {
        PeerId::parse(record.peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
        validate_node_label(&record.label)?;
        validate_cert_id(&record.cert.claims.cert_id)?;

        if record.cert.claims.peer_id != record.peer_id {
            return Err(CoreError::InvalidEntry(format!(
                "peer record peer_id '{}' does not match cert peer_id '{}'",
                record.peer_id, record.cert.claims.peer_id
            )));
        }
        if record.cert.claims.trust_tier != record.trust_tier {
            return Err(CoreError::InvalidEntry(format!(
                "peer record trust_tier '{}' does not match cert trust_tier '{}'",
                record.trust_tier, record.cert.claims.trust_tier
            )));
        }
        if record.cert.claims.can_enroll_ephemeral != record.can_enroll_ephemeral {
            return Err(CoreError::InvalidEntry(
                "peer record can_enroll_ephemeral does not match cert claims".to_owned(),
            ));
        }
        if record.enrolled_by_cert_id != record.cert.claims.issuer_cert_id {
            return Err(CoreError::InvalidEntry(
                "peer record enrolled_by_cert_id does not match cert issuer_cert_id".to_owned(),
            ));
        }
        if record.revoked {
            return Err(CoreError::InvalidState(format!(
                "refusing to upsert already-revoked peer '{}'",
                record.peer_id
            )));
        }
        if self.revoked_peers.contains(&record.peer_id)
            || self.revoked_cert_ids.contains(&record.cert.claims.cert_id)
        {
            return Err(CoreError::InvalidState(format!(
                "peer '{}' or cert '{}' is revoked",
                record.peer_id, record.cert.claims.cert_id
            )));
        }
        if let Some(ref issuer_cert_id) = record.enrolled_by_cert_id
            && self.revoked_cert_ids.contains(issuer_cert_id)
        {
            return Err(CoreError::InvalidState(format!(
                "enrolling delegate cert '{issuer_cert_id}' for peer '{}' has been revoked",
                record.peer_id
            )));
        }
        if let Some(delegate) = record.cert.delegation_chain.as_deref()
            && (self.revoked_peers.contains(&delegate.claims.peer_id)
                || self.revoked_cert_ids.contains(&delegate.claims.cert_id))
        {
            return Err(CoreError::InvalidState(format!(
                "enrolling delegate '{}' for peer '{}' has been revoked",
                delegate.claims.peer_id, record.peer_id
            )));
        }

        self.peers.insert(record.peer_id.clone(), record);
        Ok(())
    }

    /// Revoke `peer_id` and cascade revocation to every delegated `EphemeralVm` enrolled by that
    /// peer or its certificate (`[D67]`, ADR 0019).
    ///
    /// Returns the deterministically sorted list of all affected [`PeerId`]s.
    pub fn revoke_peer(&mut self, peer_id: &PeerId) -> Vec<PeerId> {
        self.revoked_peers.insert(peer_id.clone());
        let mut affected = BTreeSet::new();
        affected.insert(peer_id.clone());
        if let Some(record) = self.peers.get_mut(peer_id) {
            record.revoked = true;
            self.revoked_cert_ids
                .insert(record.cert.claims.cert_id.clone());
        }
        self.cascade_revocations(&mut affected);
        affected.into_iter().collect()
    }

    /// Revoke `cert_id` and cascade revocation to every peer holding that certificate AND every
    /// delegated `EphemeralVm` enrolled by that certificate or its holder (`[D67]`, ADR 0019).
    ///
    /// Returns the deterministically sorted list of all affected [`PeerId`]s.
    pub fn revoke_cert_id(&mut self, cert_id: impl Into<String>) -> Vec<PeerId> {
        let cert_id = cert_id.into();
        self.revoked_cert_ids.insert(cert_id);
        let mut affected = BTreeSet::new();
        self.cascade_revocations(&mut affected);
        affected.into_iter().collect()
    }

    /// Propagate all peer and certificate revocations from this store into `authz`.
    pub fn sync_revocations_to(&self, authz: &mut MeshNodeAuthorizer) {
        for cert_id in &self.revoked_cert_ids {
            authz.revoke_cert(cert_id.clone());
        }
        for peer_id in &self.revoked_peers {
            authz.revoke_peer(peer_id.clone());
        }
    }

    fn cascade_revocations(&mut self, affected: &mut BTreeSet<PeerId>) {
        loop {
            let mut newly_revoked = Vec::new();
            for (peer_id, record) in &self.peers {
                let matches_revocation = self.revoked_peers.contains(peer_id)
                    || self.revoked_cert_ids.contains(&record.cert.claims.cert_id)
                    || record
                        .enrolled_by_cert_id
                        .as_ref()
                        .is_some_and(|id| self.revoked_cert_ids.contains(id))
                    || record
                        .cert
                        .claims
                        .issuer_cert_id
                        .as_ref()
                        .is_some_and(|id| self.revoked_cert_ids.contains(id))
                    || record.cert.delegation_chain.as_deref().is_some_and(|d| {
                        self.revoked_peers.contains(&d.claims.peer_id)
                            || self.revoked_cert_ids.contains(&d.claims.cert_id)
                    });

                if matches_revocation {
                    let needs_update = !record.revoked
                        || !self.revoked_peers.contains(peer_id)
                        || !self.revoked_cert_ids.contains(&record.cert.claims.cert_id)
                        || !affected.contains(peer_id);
                    if needs_update {
                        newly_revoked.push((peer_id.clone(), record.cert.claims.cert_id.clone()));
                    }
                }
            }

            if newly_revoked.is_empty() {
                break;
            }
            for (peer_id, cert_id) in newly_revoked {
                if let Some(record) = self.peers.get_mut(&peer_id) {
                    record.revoked = true;
                }
                self.revoked_peers.insert(peer_id.clone());
                self.revoked_cert_ids.insert(cert_id);
                affected.insert(peer_id);
            }
        }
    }
}

fn validate_cert_id(cert_id: &str) -> CoreResult<()> {
    if cert_id.is_empty() || cert_id.len() > MAX_CERT_ID_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "invalid cert_id: must be 1..={MAX_CERT_ID_LEN} bytes"
        )));
    }
    if cert_id.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(
            "invalid cert_id: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_node_label(label: &str) -> CoreResult<()> {
    if label.trim().is_empty() || label.len() > MAX_NODE_LABEL_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "invalid node label: must be non-empty and at most {MAX_NODE_LABEL_LEN} bytes"
        )));
    }
    if label.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(
            "invalid node label: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_allowed_projects(projects: &[ProjectSlug]) -> CoreResult<()> {
    if projects.len() > MAX_ALLOWED_PROJECTS {
        return Err(CoreError::InvalidEntry(format!(
            "allowed_projects count {} exceeds limit {MAX_ALLOWED_PROJECTS}",
            projects.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for slug in projects {
        ProjectSlug::parse(slug.as_str()).map_err(CoreError::InvalidEntry)?;
        if !seen.insert(slug.as_str()) {
            return Err(CoreError::InvalidEntry(format!(
                "duplicate project slug '{}' in allowed_projects",
                slug.as_str()
            )));
        }
    }
    Ok(())
}

fn validate_tier_invariants(claims: &NodeCertClaims) -> CoreResult<()> {
    match claims.trust_tier {
        NodeTrustTier::OwnerDevice => {
            if claims.can_enroll_ephemeral {
                return Err(CoreError::InvalidEntry(
                    "owner_device certificates must not set can_enroll_ephemeral (owner devices sign directly with Root CA)"
                        .to_owned(),
                ));
            }
        }
        NodeTrustTier::DevServer => {}
        NodeTrustTier::EphemeralVm => {
            if claims.can_enroll_ephemeral {
                return Err(CoreError::InvalidEntry(
                    "ephemeral_vm certificates must have can_enroll_ephemeral == false".to_owned(),
                ));
            }
            if claims.allowed_projects.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "ephemeral_vm certificates must specify at least one allowed project"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_time_window(claims: &NodeCertClaims, now_ms: u64) -> CoreResult<()> {
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "node cert '{}' has invalid validity window [{}, {})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    if now_ms < claims.issued_at_ms {
        return Err(CoreError::InvalidState(format!(
            "node cert '{}' is not yet valid at {now_ms} (issued_at_ms={})",
            claims.cert_id, claims.issued_at_ms
        )));
    }
    if now_ms >= claims.expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "node cert '{}' expired at {} (now_ms={now_ms})",
            claims.cert_id, claims.expires_at_ms
        )));
    }
    Ok(())
}

fn enforce_project_subset(
    leaf_projects: &[ProjectSlug],
    delegate_projects: &[ProjectSlug],
) -> CoreResult<()> {
    if delegate_projects.is_empty() {
        return Ok(());
    }
    let allowed: BTreeSet<&str> = delegate_projects.iter().map(ProjectSlug::as_str).collect();
    for slug in leaf_projects {
        if !allowed.contains(slug.as_str()) {
            return Err(CoreError::InvalidState(format!(
                "delegated cert project '{}' is not permitted by delegate's allowed_projects",
                slug.as_str()
            )));
        }
    }
    Ok(())
}
