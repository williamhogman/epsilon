//! Pure Personal Mesh certificate issuance, depth-2 delegated authorization, `MultiScopeAuthorizer`,
//! and cascading-revocation `PeerStore` (`[D66]`, `[D67]`, `PR-08`, ADR 0019).
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeMap`/`BTreeSet` (ADR 0011).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{MAX_NODE_LABEL_LEN, PeerId, PeerRecord, RpcProxyRequest, RpcProxyResponse};
use serde::{Deserialize, Serialize};

use crate::bus::{SignatureSigner, SignatureVerifier};
use crate::error::{CoreError, CoreResult};

const MAX_CERT_ID_LEN: usize = 128;

/// Default maximum permitted TTL for a signed read-only `epsilon/rpc-proxy/1` request (60s, `PR-08`).
pub const DEFAULT_MAX_RPC_PROXY_TTL_MS: u64 = 60_000;

/// Maximum length in bytes for a validated `RpcProxyRequest::request_id` (`PR-08`).
pub const MAX_RPC_PROXY_REQUEST_ID_LEN: usize = 128;

/// Strict read-only method allowlist for `ALPN_RPC_PROXY` (`epsilon/rpc-proxy/1`, `[D68]`, `PR-08`).
///
/// Every mutating, executing, policy, approval, mesh, bus, transfer, git, MCP, or User Agent RPC
/// is HARD-BLOCKED from remote proxy execution.
pub const RPC_PROXY_READ_ONLY_METHODS: &[&str] = &[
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
];

/// Return `true` iff `method` is strictly in [`RPC_PROXY_READ_ONLY_METHODS`] (`[D68]`, `PR-08`).
pub fn is_rpc_proxy_method_allowed(method: &str) -> bool {
    RPC_PROXY_READ_ONLY_METHODS.contains(&method)
}

/// Sign a read-only [`RpcProxyRequest`] with `signer`, failing closed on disallowed methods,
/// malformed IDs/peers, or invalid TTL windows (`[D68]`, `PR-08`).
pub fn sign_rpc_proxy_request(
    mut req: RpcProxyRequest,
    signer: &dyn SignatureSigner,
) -> CoreResult<RpcProxyRequest> {
    validate_rpc_proxy_request_id(&req.request_id)?;
    PeerId::parse(req.requester_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    PeerId::parse(req.target_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if !is_rpc_proxy_method_allowed(&req.method) {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy method '{}' is blocked (strict read-only allowlist)",
            req.method
        )));
    }
    validate_rpc_proxy_ttl(
        &req.request_id,
        req.issued_at_ms,
        req.expires_at_ms,
        DEFAULT_MAX_RPC_PROXY_TTL_MS,
    )?;

    let sig = signer.sign(&req.canonical_bytes());
    if sig.is_empty() {
        return Err(CoreError::InvalidEntry(
            "rpc proxy request signature must not be empty".to_owned(),
        ));
    }
    req.signature_hex = sig;
    Ok(req)
}

/// Verify an inbound [`RpcProxyRequest`]'s peer binding, TTL window, and Ed25519 signature
/// WITHOUT checking the method allowlist yet, so callers can return a signed denial for
/// authenticated forbidden-method requests while still failing closed on unauthenticated frames.
pub fn verify_rpc_proxy_request_envelope(
    req: &RpcProxyRequest,
    expected_from_peer: &PeerId,
    expected_target_peer: &PeerId,
    now_ms: u64,
    max_ttl_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    validate_rpc_proxy_request_id(&req.request_id)?;
    PeerId::parse(req.requester_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    PeerId::parse(req.target_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if req.requester_peer != *expected_from_peer {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' requester_peer '{}' does not match transport peer '{expected_from_peer}'",
            req.request_id, req.requester_peer
        )));
    }
    if req.target_peer != *expected_target_peer {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' target_peer '{}' does not match local peer '{expected_target_peer}'",
            req.request_id, req.target_peer
        )));
    }
    validate_rpc_proxy_ttl(
        &req.request_id,
        req.issued_at_ms,
        req.expires_at_ms,
        max_ttl_ms,
    )?;
    if now_ms < req.issued_at_ms {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' is not yet valid at {now_ms} (issued_at_ms={})",
            req.request_id, req.issued_at_ms
        )));
    }
    if now_ms >= req.expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' expired at {} (now_ms={now_ms})",
            req.request_id, req.expires_at_ms
        )));
    }
    if req.signature_hex.is_empty() {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' missing signature",
            req.request_id
        )));
    }
    if !verifier.verify(
        expected_from_peer.as_str(),
        &req.canonical_bytes(),
        &req.signature_hex,
    ) {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' signature verification failed for peer '{expected_from_peer}'",
            req.request_id
        )));
    }
    Ok(())
}

/// Full fail-closed verification of an inbound [`RpcProxyRequest`]: checks envelope authenticity,
/// peer binding, TTL window, AND [`is_rpc_proxy_method_allowed`] (`[D68]`, `PR-08`).
pub fn verify_rpc_proxy_request(
    req: &RpcProxyRequest,
    expected_from_peer: &PeerId,
    expected_target_peer: &PeerId,
    now_ms: u64,
    max_ttl_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    verify_rpc_proxy_request_envelope(
        req,
        expected_from_peer,
        expected_target_peer,
        now_ms,
        max_ttl_ms,
        verifier,
    )?;
    if !is_rpc_proxy_method_allowed(&req.method) {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy method '{}' is blocked (strict read-only allowlist)",
            req.method
        )));
    }
    Ok(())
}

/// Sign an [`RpcProxyResponse`] with `signer` (`[D68]`, `PR-08`).
pub fn sign_rpc_proxy_response(
    mut resp: RpcProxyResponse,
    signer: &dyn SignatureSigner,
) -> CoreResult<RpcProxyResponse> {
    validate_rpc_proxy_request_id(&resp.request_id)?;
    PeerId::parse(resp.responder_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if resp.ok && resp.error.is_some() {
        return Err(CoreError::InvalidEntry(
            "successful rpc proxy response must not carry an error".to_owned(),
        ));
    }
    if !resp.ok && resp.error.as_deref().is_none_or(|e| e.trim().is_empty()) {
        return Err(CoreError::InvalidEntry(
            "failed rpc proxy response must carry a non-empty error".to_owned(),
        ));
    }
    let sig = signer.sign(&resp.canonical_bytes());
    if sig.is_empty() {
        return Err(CoreError::InvalidEntry(
            "rpc proxy response signature must not be empty".to_owned(),
        ));
    }
    resp.signature_hex = sig;
    Ok(resp)
}

/// Verify an inbound [`RpcProxyResponse`] bound strictly to `(expected_responder_peer, expected_request_id)`
/// (`[D68]`, `PR-08`).
pub fn verify_rpc_proxy_response(
    resp: &RpcProxyResponse,
    expected_responder_peer: &PeerId,
    expected_request_id: &str,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    validate_rpc_proxy_request_id(&resp.request_id)?;
    if resp.request_id != expected_request_id {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy response request_id '{}' does not match expected '{expected_request_id}'",
            resp.request_id
        )));
    }
    if resp.responder_peer != *expected_responder_peer {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy response responder_peer '{}' does not match expected '{expected_responder_peer}'",
            resp.responder_peer
        )));
    }
    if resp.signature_hex.is_empty() {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy response '{}' missing signature",
            resp.request_id
        )));
    }
    if !verifier.verify(
        expected_responder_peer.as_str(),
        &resp.canonical_bytes(),
        &resp.signature_hex,
    ) {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy response '{}' signature verification failed for peer '{expected_responder_peer}'",
            resp.request_id
        )));
    }
    Ok(())
}

fn validate_rpc_proxy_request_id(request_id: &str) -> CoreResult<()> {
    if request_id.is_empty() || request_id.len() > MAX_RPC_PROXY_REQUEST_ID_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "invalid rpc proxy request_id: must be 1..={MAX_RPC_PROXY_REQUEST_ID_LEN} bytes"
        )));
    }
    if request_id.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(
            "invalid rpc proxy request_id: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_rpc_proxy_ttl(
    request_id: &str,
    issued_at_ms: u64,
    expires_at_ms: u64,
    max_ttl_ms: u64,
) -> CoreResult<()> {
    if max_ttl_ms == 0 {
        return Err(CoreError::InvalidEntry("max_ttl_ms must be > 0".to_owned()));
    }
    if issued_at_ms >= expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{request_id}' has invalid TTL window [{issued_at_ms}, {expires_at_ms})"
        )));
    }
    let ttl = expires_at_ms - issued_at_ms;
    if ttl > max_ttl_ms {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{request_id}' TTL {ttl}ms exceeds max {max_ttl_ms}ms"
        )));
    }
    Ok(())
}

pub use epsilon_crypto::{
    AuthorizedNode, MeshNodeAuthorizer, MultiScopeAuthorizer, canonical_node_cert_payload,
    issue_delegated_ephemeral_cert, issue_node_cert, issue_root_node_cert, verify_node_cert,
};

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
