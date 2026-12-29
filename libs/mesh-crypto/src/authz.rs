//! Pure L1 delegated Ed25519 node certificate issuance, verification, and fail-closed
//! authorization.
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeSet` for deterministic
//! behavior.

use std::collections::BTreeSet;
use std::marker::PhantomData;

use mesh_wire::{MAX_NODE_LABEL_LEN, NodeCertClaims, NodeTrustTier, PeerId, SignedNodeCert};

use crate::domain::ProtocolDomain;
use crate::encoding::constant_time_eq;
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{SignatureSigner, SignatureVerifier};

const MAX_CERT_ID_LEN: usize = 128;
const MAX_ALLOWED_PROJECTS: usize = 256;
const MAX_SCOPE_LEN: usize = 128;

/// Default generic scope syntax validator for `allowed_projects` entries when a caller
/// does not supply a stronger domain-specific validator.
pub fn default_validate_scope(scope: &str) -> Result<(), String> {
    if scope.is_empty() || scope.len() > MAX_SCOPE_LEN {
        return Err(format!(
            "invalid scope '{scope}': must be 1..={MAX_SCOPE_LEN} bytes"
        ));
    }
    if scope
        .chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "invalid scope '{scope}': contains NUL, whitespace, or control characters"
        ));
    }
    Ok(())
}

/// Compute the deterministic canonical signing payload for a [`SignedNodeCert`] using
/// [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn canonical_node_cert_payload<Scope: AsRef<str>>(cert: &SignedNodeCert<Scope>) -> Vec<u8> {
    canonical_node_cert_payload_with_domain(cert, ProtocolDomain::EPSILON_DEFAULT)
}

/// Compute the deterministic canonical signing payload for a [`SignedNodeCert`] under
/// an explicit [`ProtocolDomain`].
pub fn canonical_node_cert_payload_with_domain<Scope: AsRef<str>>(
    cert: &SignedNodeCert<Scope>,
    domain: ProtocolDomain,
) -> Vec<u8> {
    cert.canonical_bytes_with_domain(domain.node_cert_domain)
}

/// Verified identity and authorization attributes extracted from a [`SignedNodeCert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedNode<Scope = String> {
    pub cert_id: String,
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub can_enroll_ephemeral: bool,
    pub allowed_projects: Vec<Scope>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub delegation_depth: u8,
    pub enrolled_by_cert_id: Option<String>,
    pub enrolled_by_peer_id: Option<PeerId>,
}

/// Issue a depth-0 root-signed node certificate using `root_signer`,
/// [`ProtocolDomain::EPSILON_DEFAULT`], and [`default_validate_scope`].
pub fn issue_root_node_cert<Scope: AsRef<str>>(
    claims: NodeCertClaims<Scope>,
    root_signer: &dyn SignatureSigner,
) -> CryptoResult<SignedNodeCert<Scope>> {
    issue_root_node_cert_with_domain_and_scope_validator(
        claims,
        root_signer,
        ProtocolDomain::EPSILON_DEFAULT,
        |scope| default_validate_scope(scope.as_ref()),
    )
}

/// Issue a depth-0 root-signed node certificate with an explicit [`ProtocolDomain`]
/// and caller-supplied scope validator hook.
pub fn issue_root_node_cert_with_domain_and_scope_validator<Scope, F>(
    claims: NodeCertClaims<Scope>,
    root_signer: &dyn SignatureSigner,
    domain: ProtocolDomain,
    validate_scope: F,
) -> CryptoResult<SignedNodeCert<Scope>>
where
    Scope: AsRef<str>,
    F: Fn(&Scope) -> Result<(), String>,
{
    validate_cert_id(&claims.cert_id)?;
    validate_node_label(&claims.label)?;
    PeerId::parse(claims.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
    validate_allowed_projects(&claims.allowed_projects, &validate_scope)?;

    if claims.delegation_depth != 0 {
        return Err(CryptoError::InvalidEntry(format!(
            "root node cert '{}' must have delegation_depth == 0 (got {})",
            claims.cert_id, claims.delegation_depth
        )));
    }
    if claims.issuer_cert_id.is_some() {
        return Err(CryptoError::InvalidEntry(format!(
            "root node cert '{}' must not set issuer_cert_id",
            claims.cert_id
        )));
    }
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CryptoError::InvalidEntry(format!(
            "node cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    validate_tier_invariants(&claims)?;

    let issuer_public_key_hex = root_signer.public_key_hex();
    if issuer_public_key_hex.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "mesh root CA public key hex must not be empty".to_owned(),
        ));
    }
    let payload = claims
        .canonical_bytes_for_issuer_with_domain(domain.node_cert_domain, &issuer_public_key_hex);
    let signature_hex = root_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(CryptoError::InvalidEntry(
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

/// Alias for [`issue_root_node_cert`] issuing a depth-0 root-signed node certificate.
pub fn issue_node_cert<Scope: AsRef<str>>(
    claims: NodeCertClaims<Scope>,
    root_signer: &dyn SignatureSigner,
) -> CryptoResult<SignedNodeCert<Scope>> {
    issue_root_node_cert(claims, root_signer)
}

/// Issue a constrained depth-1 delegated `EphemeralVm` certificate signed by an authorized
/// `DevServer` holding `can_enroll_ephemeral`, using [`ProtocolDomain::EPSILON_DEFAULT`]
/// and [`default_validate_scope`].
pub fn issue_delegated_ephemeral_cert<Scope: AsRef<str> + Clone>(
    claims: NodeCertClaims<Scope>,
    delegate_cert: &SignedNodeCert<Scope>,
    delegate_signer: &dyn SignatureSigner,
    mesh_ca_public_key_hex: &str,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<SignedNodeCert<Scope>> {
    issue_delegated_ephemeral_cert_with_domain_and_scope_validator(
        claims,
        delegate_cert,
        delegate_signer,
        mesh_ca_public_key_hex,
        now_ms,
        verifier,
        ProtocolDomain::EPSILON_DEFAULT,
        |scope| default_validate_scope(scope.as_ref()),
    )
}

/// Issue a constrained depth-1 delegated `EphemeralVm` certificate with an explicit
/// [`ProtocolDomain`] and caller-supplied scope validator hook.
#[allow(clippy::too_many_arguments)]
pub fn issue_delegated_ephemeral_cert_with_domain_and_scope_validator<Scope, F>(
    claims: NodeCertClaims<Scope>,
    delegate_cert: &SignedNodeCert<Scope>,
    delegate_signer: &dyn SignatureSigner,
    mesh_ca_public_key_hex: &str,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
    domain: ProtocolDomain,
    validate_scope: F,
) -> CryptoResult<SignedNodeCert<Scope>>
where
    Scope: AsRef<str> + Clone,
    F: Fn(&Scope) -> Result<(), String>,
{
    // (1) Verify delegate_cert under the Mesh Root CA at now_ms.
    let root_authz = MeshNodeAuthorizer::<Scope>::new(mesh_ca_public_key_hex).with_domain(domain);
    let authorized_delegate = root_authz.authorize_with_scope_validator(
        delegate_cert,
        &delegate_cert.claims.peer_id,
        now_ms,
        verifier,
        &validate_scope,
    )?;

    // (2) Delegate must be depth-0 DevServer with explicit can_enroll_ephemeral opt-in.
    if authorized_delegate.delegation_depth != 0 || delegate_cert.delegation_chain.is_some() {
        return Err(CryptoError::Unauthorized(
            "delegated enrollment requires a depth-0 delegate certificate (depth-3 re-delegation forbidden)"
                .to_owned(),
        ));
    }
    if authorized_delegate.trust_tier != NodeTrustTier::DevServer {
        return Err(CryptoError::Unauthorized(format!(
            "only dev_server nodes may perform delegated enrollment (got {})",
            authorized_delegate.trust_tier
        )));
    }
    if !authorized_delegate.can_enroll_ephemeral {
        return Err(CryptoError::Unauthorized(format!(
            "delegate '{}' does not have can_enroll_ephemeral enabled",
            delegate_cert.claims.peer_id
        )));
    }

    // (3) Constant-time binding between delegate_signer and delegate_cert.claims.peer_id.
    let delegate_public_key_hex = delegate_signer.public_key_hex();
    if delegate_public_key_hex.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "delegate signer public key hex must not be empty".to_owned(),
        ));
    }
    if !constant_time_eq(
        delegate_public_key_hex.as_bytes(),
        delegate_cert.claims.peer_id.as_str().as_bytes(),
    ) {
        return Err(CryptoError::Unauthorized(
            "delegate signer public key does not match delegate certificate peer_id".to_owned(),
        ));
    }

    // (4) Validate leaf claims strictly for depth-1 EphemeralVm.
    validate_cert_id(&claims.cert_id)?;
    validate_node_label(&claims.label)?;
    PeerId::parse(claims.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
    validate_allowed_projects(&claims.allowed_projects, &validate_scope)?;

    if claims.cert_id == delegate_cert.claims.cert_id {
        return Err(CryptoError::InvalidEntry(
            "delegated ephemeral cert_id must not equal delegate cert_id".to_owned(),
        ));
    }
    if claims.peer_id == delegate_cert.claims.peer_id {
        return Err(CryptoError::InvalidEntry(
            "delegated ephemeral peer_id must not equal delegate peer_id".to_owned(),
        ));
    }
    if claims.trust_tier != NodeTrustTier::EphemeralVm {
        return Err(CryptoError::InvalidState(format!(
            "delegated enrollment may only mint ephemeral_vm certificates (got {})",
            claims.trust_tier
        )));
    }
    if claims.can_enroll_ephemeral {
        return Err(CryptoError::InvalidState(
            "delegated ephemeral_vm certificates must have can_enroll_ephemeral == false"
                .to_owned(),
        ));
    }
    if claims.delegation_depth != 1 {
        return Err(CryptoError::InvalidEntry(format!(
            "delegated ephemeral cert '{}' must have delegation_depth == 1 (got {})",
            claims.cert_id, claims.delegation_depth
        )));
    }
    if claims.issuer_cert_id.as_deref() != Some(delegate_cert.claims.cert_id.as_str()) {
        return Err(CryptoError::InvalidEntry(format!(
            "delegated ephemeral cert '{}' issuer_cert_id must match delegate cert_id '{}'",
            claims.cert_id, delegate_cert.claims.cert_id
        )));
    }

    // (5) Project scoping: leaf must be non-empty and subset of delegate's projects (when delegate is scoped).
    if claims.allowed_projects.is_empty() {
        return Err(CryptoError::InvalidEntry(format!(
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
        return Err(CryptoError::InvalidEntry(format!(
            "delegated cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    if claims.issued_at_ms < delegate_cert.claims.issued_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "delegated cert '{}' issued_at_ms ({}) precedes delegate issued_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, delegate_cert.claims.issued_at_ms
        )));
    }
    if claims.expires_at_ms > delegate_cert.claims.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "delegated cert '{}' expires_at_ms ({}) exceeds delegate expires_at_ms ({})",
            claims.cert_id, claims.expires_at_ms, delegate_cert.claims.expires_at_ms
        )));
    }

    // (7) Sign leaf claims with delegate's key and attach verified delegate chain.
    let payload = claims
        .canonical_bytes_for_issuer_with_domain(domain.node_cert_domain, &delegate_public_key_hex);
    let signature_hex = delegate_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(CryptoError::InvalidEntry(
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

/// Verify a [`SignedNodeCert`] (depth-0 root or depth-1 delegated) against a Mesh Root CA
/// using [`ProtocolDomain::EPSILON_DEFAULT`] and [`default_validate_scope`].
pub fn verify_node_cert<Scope: AsRef<str> + Clone>(
    cert: &SignedNodeCert<Scope>,
    mesh_ca_public_key_hex: &str,
    transport_peer_id: &PeerId,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<AuthorizedNode<Scope>> {
    let authz = MeshNodeAuthorizer::<Scope>::new(mesh_ca_public_key_hex);
    authz.authorize(cert, transport_peer_id, now_ms, verifier)
}

/// Verify a [`SignedNodeCert`] with an explicit [`ProtocolDomain`] and scope validator hook.
pub fn verify_node_cert_with_domain_and_scope_validator<Scope, F>(
    cert: &SignedNodeCert<Scope>,
    mesh_ca_public_key_hex: &str,
    transport_peer_id: &PeerId,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
    domain: ProtocolDomain,
    validate_scope: F,
) -> CryptoResult<AuthorizedNode<Scope>>
where
    Scope: AsRef<str> + Clone,
    F: Fn(&Scope) -> Result<(), String>,
{
    let authz = MeshNodeAuthorizer::<Scope>::new(mesh_ca_public_key_hex).with_domain(domain);
    authz.authorize_with_scope_validator(cert, transport_peer_id, now_ms, verifier, validate_scope)
}

/// Fail-closed Mesh node certificate authorizer supporting depth-0 root certificates,
/// depth-1 delegated `DevServer -> EphemeralVm` chains, and cascading revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshNodeAuthorizer<Scope = String> {
    mesh_ca_public_key_hex: String,
    revoked_cert_ids: BTreeSet<String>,
    revoked_peers: BTreeSet<PeerId>,
    domain: Option<Box<ProtocolDomain>>,
    _scope: PhantomData<Scope>,
}

impl<Scope> MeshNodeAuthorizer<Scope> {
    pub fn new(mesh_ca_public_key_hex: impl Into<String>) -> Self {
        Self {
            mesh_ca_public_key_hex: mesh_ca_public_key_hex.into(),
            revoked_cert_ids: BTreeSet::new(),
            revoked_peers: BTreeSet::new(),
            domain: None,
            _scope: PhantomData,
        }
    }

    pub fn with_domain(mut self, domain: ProtocolDomain) -> Self {
        self.domain = if domain == ProtocolDomain::EPSILON_DEFAULT {
            None
        } else {
            Some(Box::new(domain))
        };
        self
    }

    pub fn domain(&self) -> ProtocolDomain {
        self.domain
            .as_deref()
            .copied()
            .unwrap_or(ProtocolDomain::EPSILON_DEFAULT)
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
}

impl<Scope: AsRef<str> + Clone> MeshNodeAuthorizer<Scope> {
    /// Authorize `cert` presented by TLS/Noise-authenticated `transport_peer_id` at `now_ms`
    /// using [`default_validate_scope`].
    pub fn authorize(
        &self,
        cert: &SignedNodeCert<Scope>,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CryptoResult<AuthorizedNode<Scope>> {
        self.authorize_with_scope_validator(cert, transport_peer_id, now_ms, verifier, |scope| {
            default_validate_scope(scope.as_ref())
        })
    }

    /// Authorize `cert` presented by authenticated `transport_peer_id` at `now_ms` with a
    /// caller-supplied scope validation hook (e.g. `ProjectSlug::parse`).
    pub fn authorize_with_scope_validator<F>(
        &self,
        cert: &SignedNodeCert<Scope>,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
        validate_scope: F,
    ) -> CryptoResult<AuthorizedNode<Scope>>
    where
        F: Fn(&Scope) -> Result<(), String>,
    {
        self.authorize_inner(cert, transport_peer_id, now_ms, verifier, &validate_scope)
    }

    fn authorize_inner<F>(
        &self,
        cert: &SignedNodeCert<Scope>,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
        validate_scope: &F,
    ) -> CryptoResult<AuthorizedNode<Scope>>
    where
        F: Fn(&Scope) -> Result<(), String>,
    {
        if self.mesh_ca_public_key_hex.is_empty() || cert.issuer_public_key_hex.is_empty() {
            return Err(CryptoError::InvalidState(
                "missing mesh CA or issuer public key for node cert authorization".to_owned(),
            ));
        }
        if cert.signature_hex.is_empty() {
            return Err(CryptoError::InvalidState(
                "missing signature on node cert".to_owned(),
            ));
        }

        validate_cert_id(&cert.claims.cert_id)?;
        validate_node_label(&cert.claims.label)?;
        PeerId::parse(transport_peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
        PeerId::parse(cert.claims.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
        validate_allowed_projects(&cert.claims.allowed_projects, validate_scope)?;

        // Transport peer binding (constant-time).
        if !constant_time_eq(
            cert.claims.peer_id.as_str().as_bytes(),
            transport_peer_id.as_str().as_bytes(),
        ) {
            return Err(CryptoError::Unauthorized(format!(
                "node cert peer_id '{}' does not match transport peer '{}'",
                cert.claims.peer_id, transport_peer_id
            )));
        }

        // Strict validity window [issued_at_ms, expires_at_ms) — no clock skew bypass.
        validate_time_window(&cert.claims, now_ms)?;

        // Leaf revocation checks.
        if self.revoked_cert_ids.contains(&cert.claims.cert_id) {
            return Err(CryptoError::Unauthorized(format!(
                "node cert '{}' has been revoked",
                cert.claims.cert_id
            )));
        }
        if self.revoked_peers.contains(&cert.claims.peer_id) {
            return Err(CryptoError::Unauthorized(format!(
                "peer '{}' has been revoked",
                cert.claims.peer_id
            )));
        }

        match cert.claims.delegation_depth {
            0 => self.authorize_depth_0(cert, verifier),
            1 => self.authorize_depth_1(cert, now_ms, verifier, validate_scope),
            depth => Err(CryptoError::InvalidState(format!(
                "node cert '{}' delegation_depth {depth} exceeds maximum allowed depth of 1",
                cert.claims.cert_id
            ))),
        }
    }

    fn authorize_depth_0(
        &self,
        cert: &SignedNodeCert<Scope>,
        verifier: &dyn SignatureVerifier,
    ) -> CryptoResult<AuthorizedNode<Scope>> {
        if cert.delegation_chain.is_some() {
            return Err(CryptoError::InvalidState(format!(
                "depth-0 node cert '{}' must not carry a delegation_chain",
                cert.claims.cert_id
            )));
        }
        if cert.claims.issuer_cert_id.is_some() {
            return Err(CryptoError::InvalidState(format!(
                "depth-0 node cert '{}' must not set issuer_cert_id",
                cert.claims.cert_id
            )));
        }
        validate_tier_invariants(&cert.claims)?;

        if !constant_time_eq(
            cert.issuer_public_key_hex.as_bytes(),
            self.mesh_ca_public_key_hex.as_bytes(),
        ) {
            return Err(CryptoError::Unauthorized(
                "depth-0 node cert issuer_public_key_hex does not match trusted mesh Root CA"
                    .to_owned(),
            ));
        }

        let payload = canonical_node_cert_payload_with_domain(cert, self.domain());
        if !verifier.verify(&self.mesh_ca_public_key_hex, &payload, &cert.signature_hex) {
            return Err(CryptoError::Unauthorized(format!(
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
            issued_at_ms: cert.claims.issued_at_ms,
            expires_at_ms: cert.claims.expires_at_ms,
            delegation_depth: 0,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
        })
    }

    fn authorize_depth_1<F>(
        &self,
        cert: &SignedNodeCert<Scope>,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
        validate_scope: &F,
    ) -> CryptoResult<AuthorizedNode<Scope>>
    where
        F: Fn(&Scope) -> Result<(), String>,
    {
        if cert.claims.trust_tier != NodeTrustTier::EphemeralVm {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 node cert '{}' must have trust_tier == ephemeral_vm (got {})",
                cert.claims.cert_id, cert.claims.trust_tier
            )));
        }
        if cert.claims.can_enroll_ephemeral {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 node cert '{}' must have can_enroll_ephemeral == false",
                cert.claims.cert_id
            )));
        }
        if cert.claims.allowed_projects.is_empty() {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 node cert '{}' must specify at least one allowed project",
                cert.claims.cert_id
            )));
        }

        let Some(delegate) = cert.delegation_chain.as_deref() else {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 node cert '{}' is missing its delegation_chain",
                cert.claims.cert_id
            )));
        };

        if delegate.claims.delegation_depth != 0 || delegate.delegation_chain.is_some() {
            return Err(CryptoError::InvalidState(format!(
                "delegate cert '{}' for '{}' must be a depth-0 root-issued certificate",
                delegate.claims.cert_id, cert.claims.cert_id
            )));
        }

        // Verify delegate cert under the trusted Mesh Root CA, including strict validity window
        // AND cascading revocation of BOTH delegate cert_id and delegate peer_id.
        let verified_delegate = self.authorize_inner(
            delegate,
            &delegate.claims.peer_id,
            now_ms,
            verifier,
            validate_scope,
        )?;

        if verified_delegate.trust_tier != NodeTrustTier::DevServer {
            return Err(CryptoError::Unauthorized(format!(
                "delegate '{}' must have trust_tier == dev_server (got {})",
                verified_delegate.peer_id, verified_delegate.trust_tier
            )));
        }
        if !verified_delegate.can_enroll_ephemeral {
            return Err(CryptoError::Unauthorized(format!(
                "delegate '{}' does not have can_enroll_ephemeral enabled",
                verified_delegate.peer_id
            )));
        }

        // Chain linkage & scoping checks.
        if cert.claims.issuer_cert_id.as_deref() != Some(delegate.claims.cert_id.as_str()) {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 cert '{}' issuer_cert_id does not match delegate cert_id '{}'",
                cert.claims.cert_id, delegate.claims.cert_id
            )));
        }
        if cert.claims.cert_id == delegate.claims.cert_id {
            return Err(CryptoError::InvalidState(
                "depth-1 cert_id must not equal delegate cert_id".to_owned(),
            ));
        }
        if cert.claims.peer_id == delegate.claims.peer_id {
            return Err(CryptoError::InvalidState(
                "depth-1 peer_id must not equal delegate peer_id".to_owned(),
            ));
        }
        if !constant_time_eq(
            cert.issuer_public_key_hex.as_bytes(),
            delegate.claims.peer_id.as_str().as_bytes(),
        ) {
            return Err(CryptoError::Unauthorized(format!(
                "depth-1 cert '{}' issuer_public_key_hex does not match delegate peer_id '{}'",
                cert.claims.cert_id, delegate.claims.peer_id
            )));
        }
        if cert.claims.issued_at_ms < delegate.claims.issued_at_ms {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 cert '{}' issued_at_ms precedes delegate issued_at_ms",
                cert.claims.cert_id
            )));
        }
        if cert.claims.expires_at_ms > delegate.claims.expires_at_ms {
            return Err(CryptoError::InvalidState(format!(
                "depth-1 cert '{}' expires_at_ms ({}) exceeds delegate expires_at_ms ({})",
                cert.claims.cert_id, cert.claims.expires_at_ms, delegate.claims.expires_at_ms
            )));
        }
        enforce_project_subset(
            &cert.claims.allowed_projects,
            &delegate.claims.allowed_projects,
        )?;

        // Verify leaf signature under the verified delegate's Ed25519 public key.
        let payload = canonical_node_cert_payload_with_domain(cert, self.domain());
        if !verifier.verify(
            delegate.claims.peer_id.as_str(),
            &payload,
            &cert.signature_hex,
        ) {
            return Err(CryptoError::Unauthorized(format!(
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
            issued_at_ms: cert.claims.issued_at_ms,
            expires_at_ms: cert.claims.expires_at_ms.min(delegate.claims.expires_at_ms),
            delegation_depth: 1,
            enrolled_by_cert_id: Some(delegate.claims.cert_id.clone()),
            enrolled_by_peer_id: Some(delegate.claims.peer_id.clone()),
        })
    }
}

fn validate_cert_id(cert_id: &str) -> CryptoResult<()> {
    if cert_id.is_empty() || cert_id.len() > MAX_CERT_ID_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid cert_id: must be 1..={MAX_CERT_ID_LEN} bytes"
        )));
    }
    if cert_id.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CryptoError::InvalidEntry(
            "invalid cert_id: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_node_label(label: &str) -> CryptoResult<()> {
    if label.trim().is_empty() || label.len() > MAX_NODE_LABEL_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid node label: must be non-empty and at most {MAX_NODE_LABEL_LEN} bytes"
        )));
    }
    if label.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CryptoError::InvalidEntry(
            "invalid node label: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_allowed_projects<Scope, F>(projects: &[Scope], validate_scope: &F) -> CryptoResult<()>
where
    Scope: AsRef<str>,
    F: Fn(&Scope) -> Result<(), String>,
{
    if projects.len() > MAX_ALLOWED_PROJECTS {
        return Err(CryptoError::LimitExceeded(format!(
            "allowed_projects count {} exceeds limit {MAX_ALLOWED_PROJECTS}",
            projects.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for scope in projects {
        validate_scope(scope).map_err(CryptoError::InvalidEntry)?;
        if !seen.insert(scope.as_ref()) {
            return Err(CryptoError::InvalidEntry(format!(
                "duplicate project slug '{}' in allowed_projects",
                scope.as_ref()
            )));
        }
    }
    Ok(())
}

fn validate_tier_invariants<Scope: AsRef<str>>(claims: &NodeCertClaims<Scope>) -> CryptoResult<()> {
    match claims.trust_tier {
        NodeTrustTier::OwnerDevice => {
            if claims.can_enroll_ephemeral {
                return Err(CryptoError::InvalidEntry(
                    "owner_device certificates must not set can_enroll_ephemeral (owner devices sign directly with Root CA)"
                        .to_owned(),
                ));
            }
        }
        NodeTrustTier::DevServer => {}
        NodeTrustTier::EphemeralVm => {
            if claims.can_enroll_ephemeral {
                return Err(CryptoError::InvalidEntry(
                    "ephemeral_vm certificates must have can_enroll_ephemeral == false".to_owned(),
                ));
            }
            if claims.allowed_projects.is_empty() {
                return Err(CryptoError::InvalidEntry(
                    "ephemeral_vm certificates must specify at least one allowed project"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_time_window<Scope>(claims: &NodeCertClaims<Scope>, now_ms: u64) -> CryptoResult<()> {
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "node cert '{}' has invalid validity window [{}, {})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    if now_ms < claims.issued_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "node cert '{}' is not yet valid at {now_ms} (issued_at_ms={})",
            claims.cert_id, claims.issued_at_ms
        )));
    }
    if now_ms >= claims.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "node cert '{}' expired at {} (now_ms={now_ms})",
            claims.cert_id, claims.expires_at_ms
        )));
    }
    Ok(())
}

fn enforce_project_subset<Scope: AsRef<str>>(
    leaf_projects: &[Scope],
    delegate_projects: &[Scope],
) -> CryptoResult<()> {
    if delegate_projects.is_empty() {
        return Ok(());
    }
    let allowed: BTreeSet<&str> = delegate_projects.iter().map(AsRef::as_ref).collect();
    for scope in leaf_projects {
        if !allowed.contains(scope.as_ref()) {
            return Err(CryptoError::Unauthorized(format!(
                "delegated cert project '{}' is not permitted by delegate's allowed_projects",
                scope.as_ref()
            )));
        }
    }
    Ok(())
}
