//! Pure Personal Mesh certificate issuance, depth-2 delegated authorization, `MultiScopeAuthorizer`,
//! and cascading-revocation `PeerStore` (`[D66]`, `[D67]`, `PR-08`, ADR 0019).
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeMap`/`BTreeSet` (ADR 0011).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};

pub use epsilon_crypto::{
    MAX_ENDPOINT_ADDR_LEN, MAX_ENDPOINT_DIRECT_ADDRS, MAX_REPLAY_ENTRIES_GLOBAL,
    MAX_REPLAY_ENTRIES_PER_PEER, RpcReplayCache,
};
pub use epsilon_proto::{
    DaemonRpcMethod, MeshErrorKind, NodeHealthState, ReadOnlyProxyMethod, RpcAccessClass,
    SignedPeerEndpointRecord, TransportPath, TunnelOpenResponse,
};
use epsilon_proto::{PeerId, PeerRecord, ProjectSlug, RpcProxyRequest, RpcProxyResponse};
use serde::{Deserialize, Serialize};

use crate::bus::{SignatureSigner, SignatureVerifier};
use crate::error::{CoreError, CoreResult};

/// Default maximum permitted TTL for a signed read-only `epsilon/rpc-proxy/1` request (60s, `PR-08`).
pub const DEFAULT_MAX_RPC_PROXY_TTL_MS: u64 = 60_000;

/// Maximum length in bytes for a validated `RpcProxyRequest::request_id` (`PR-08`).
pub const MAX_RPC_PROXY_REQUEST_ID_LEN: usize = epsilon_crypto::MAX_REPLAY_REQUEST_ID_LEN;

/// Strict read-only method allowlist for `ALPN_RPC_PROXY` (`epsilon/rpc-proxy/1`, `[D68]`,
/// `PR-08`, ADR 0021 OPP-12).
///
/// Derived directly from the single exhaustive [`ReadOnlyProxyMethod`] enum in `epsilon-proto`.
/// Every mutating, executing, policy, approval, mesh, bus, transfer, git, MCP, or User Agent RPC
/// is HARD-BLOCKED from remote proxy execution under the legacy read-only helper.
pub const RPC_PROXY_READ_ONLY_METHODS: &[&str] = ReadOnlyProxyMethod::ALL_NAMES;

/// Return `true` iff `method` parses into [`ReadOnlyProxyMethod`] (`[D68]`, `PR-08`, ADR 0021).
pub fn is_rpc_proxy_method_allowed(method: &str) -> bool {
    ReadOnlyProxyMethod::from_method_name(method).is_some()
}

/// Alias for [`is_rpc_proxy_method_allowed`] retained for explicit legacy read-only checks.
pub fn is_read_only_rpc_proxy_method(method: &str) -> bool {
    is_rpc_proxy_method_allowed(method)
}

/// Sign a read-only [`RpcProxyRequest`] with `signer`, failing closed on disallowed methods,
/// malformed IDs/peers, hop-limit violations, self-proxy loops, or invalid TTL windows (`[D68]`, `PR-08`).
pub fn sign_rpc_proxy_request(
    mut req: RpcProxyRequest,
    signer: &dyn SignatureSigner,
) -> CoreResult<RpcProxyRequest> {
    validate_rpc_proxy_request_id(&req.request_id)?;
    PeerId::parse(req.requester_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    PeerId::parse(req.target_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if req.hop_count > 0 {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' rejected ({}): hop_count {} exceeds limit 0",
            req.request_id,
            MeshErrorKind::ProxyHopLimit,
            req.hop_count
        )));
    }
    if req.requester_peer == req.target_peer {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' rejected: requester_peer '{}' equals target_peer (self-proxy loop)",
            req.request_id, req.requester_peer
        )));
    }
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

/// Sign a capability-gated v2 [`RpcProxyRequest`] for any non-`LocalOnly` [`DaemonRpcMethod`]
/// (`SEC-01`, `SEC-03`, `SEC-10`, ADR 0024).
pub fn sign_rpc_proxy_request_v2(
    mut req: RpcProxyRequest,
    signer: &dyn SignatureSigner,
) -> CoreResult<RpcProxyRequest> {
    validate_rpc_proxy_request_id(&req.request_id)?;
    PeerId::parse(req.requester_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    PeerId::parse(req.target_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if req.hop_count > 0 {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' rejected ({}): hop_count {} exceeds limit 0",
            req.request_id,
            MeshErrorKind::ProxyHopLimit,
            req.hop_count
        )));
    }
    if req.requester_peer == req.target_peer {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' rejected: requester_peer '{}' equals target_peer (self-proxy loop)",
            req.request_id, req.requester_peer
        )));
    }
    let parsed = DaemonRpcMethod::from_method_name(&req.method).ok_or_else(|| {
        CoreError::InvalidState(format!(
            "rpc proxy method '{}' is unknown (fail closed)",
            req.method
        ))
    })?;
    if parsed.access_class() == RpcAccessClass::LocalOnly {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy method '{}' is local_only and cannot be invoked remotely",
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

/// Verify an inbound [`RpcProxyRequest`]'s peer binding, anti-hop/anti-loop invariants, TTL window,
/// and Ed25519 signature WITHOUT checking the method allowlist yet, so callers can return a signed
/// denial for authenticated forbidden-method requests while still failing closed on unauthenticated
/// or loop/hop-violating frames (`SEC-10`, ADR 0019, ADR 0024).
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
    if req.hop_count > 0 {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' rejected ({}): hop_count {} exceeds limit 0",
            req.request_id,
            MeshErrorKind::ProxyHopLimit,
            req.hop_count
        )));
    }
    if req.requester_peer == req.target_peer {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy request '{}' rejected: requester_peer '{}' equals target_peer (self-proxy loop)",
            req.request_id, req.requester_peer
        )));
    }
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

/// Capability-oriented v2 verification of an inbound [`RpcProxyRequest`]: checks envelope
/// authenticity, anti-hop/anti-loop invariants, TTL window, AND parses [`DaemonRpcMethod`]
/// failing closed on unknown methods and unconditionally rejecting [`RpcAccessClass::LocalOnly`]
/// (`SEC-01`, `SEC-03`, `SEC-10`, ADR 0024).
pub fn verify_rpc_proxy_request_envelope_v2(
    req: &RpcProxyRequest,
    expected_from_peer: &PeerId,
    expected_target_peer: &PeerId,
    now_ms: u64,
    max_ttl_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<DaemonRpcMethod> {
    verify_rpc_proxy_request_envelope(
        req,
        expected_from_peer,
        expected_target_peer,
        now_ms,
        max_ttl_ms,
        verifier,
    )?;
    let method = DaemonRpcMethod::from_method_name(&req.method).ok_or_else(|| {
        CoreError::InvalidState(format!(
            "rpc proxy method '{}' is unknown (fail closed)",
            req.method
        ))
    })?;
    if method.access_class() == RpcAccessClass::LocalOnly {
        return Err(CoreError::InvalidState(format!(
            "rpc proxy method '{}' is local_only and blocked over remote transport",
            req.method
        )));
    }
    Ok(method)
}

/// Sign a [`SignedPeerEndpointRecord`] for Layer-C self-healing address gossip (`PR-08`, ADR 0024).
pub fn sign_peer_endpoint_record(
    record: SignedPeerEndpointRecord,
    signer: &dyn SignatureSigner,
) -> CoreResult<SignedPeerEndpointRecord> {
    epsilon_crypto::sign_peer_endpoint_record(record, signer).map_err(CoreError::from)
}

/// Verify a [`SignedPeerEndpointRecord`] against its self-attested Ed25519 `peer_id` (and
/// optionally an expected transport `PeerId`), failing closed on malformed addresses, empty epoch,
/// peer mismatch, or invalid signature (`PR-08`, ADR 0024).
pub fn verify_signed_peer_endpoint_record(
    record: &SignedPeerEndpointRecord,
    expected_peer: Option<&PeerId>,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    epsilon_crypto::verify_signed_peer_endpoint_record(record, expected_peer, verifier)
        .map_err(CoreError::from)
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

/// Deterministic Personal Mesh peer directory with cascading revocation (`[D66]`, `[D67]`, ADR 0019),
/// delegating to [`epsilon_crypto::GenericPeerStore`] specialized to [`ProjectSlug`] scopes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PeerStore(epsilon_crypto::GenericPeerStore<ProjectSlug>);

impl Deref for PeerStore {
    type Target = epsilon_crypto::GenericPeerStore<ProjectSlug>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for PeerStore {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl PeerStore {
    pub fn new() -> Self {
        Self(epsilon_crypto::GenericPeerStore::new())
    }

    pub fn peers(&self) -> &BTreeMap<PeerId, PeerRecord> {
        self.0.peers()
    }

    pub fn get_peer(&self, peer_id: &PeerId) -> Option<&PeerRecord> {
        self.0.get_peer(peer_id)
    }

    pub fn revoked_cert_ids(&self) -> &BTreeSet<String> {
        self.0.revoked_cert_ids()
    }

    pub fn revoked_peers(&self) -> &BTreeSet<PeerId> {
        self.0.revoked_peers()
    }

    pub fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.0.is_peer_revoked(peer_id)
    }

    pub fn is_cert_revoked(&self, cert_id: &str) -> bool {
        self.0.is_cert_revoked(cert_id)
    }

    /// Insert or update a verified [`PeerRecord`], failing closed if the peer, its cert, or its
    /// enrolling delegate is already revoked (`PR-08`).
    pub fn upsert_peer(&mut self, record: PeerRecord) -> CoreResult<()> {
        self.0.upsert_peer(record).map_err(CoreError::from)
    }

    /// Revoke `peer_id` and cascade revocation to every delegated `EphemeralVm` enrolled by that
    /// peer or its certificate (`[D67]`, ADR 0019).
    ///
    /// Returns the deterministically sorted list of all affected [`PeerId`]s.
    pub fn revoke_peer(&mut self, peer_id: &PeerId) -> Vec<PeerId> {
        self.0.revoke_peer(peer_id)
    }

    /// Revoke `cert_id` and cascade revocation to every peer holding that certificate AND every
    /// delegated `EphemeralVm` enrolled by that certificate or its holder (`[D67]`, ADR 0019).
    ///
    /// Returns the deterministically sorted list of all affected [`PeerId`]s.
    pub fn revoke_cert_id(&mut self, cert_id: impl Into<String>) -> Vec<PeerId> {
        self.0.revoke_cert_id(cert_id)
    }

    /// Propagate all peer and certificate revocations from this store into `authz`.
    pub fn sync_revocations_to(&self, authz: &mut MeshNodeAuthorizer) {
        self.0.sync_revocations_to(authz.as_inner_mut());
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::bus::sha256_hex;

    struct DeterministicTestSigner {
        peer_id: PeerId,
    }

    impl DeterministicTestSigner {
        fn new(id: &str) -> Self {
            Self {
                peer_id: PeerId::from(id),
            }
        }
    }

    impl SignatureSigner for DeterministicTestSigner {
        fn public_key_hex(&self) -> String {
            self.peer_id.as_str().to_owned()
        }

        fn sign(&self, message: &[u8]) -> String {
            let mut buf = Vec::new();
            buf.extend_from_slice(self.peer_id.as_str().as_bytes());
            buf.push(b':');
            buf.extend_from_slice(message);
            sha256_hex(&buf)
        }
    }

    struct DeterministicTestVerifier;

    impl SignatureVerifier for DeterministicTestVerifier {
        fn verify(&self, public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
            let mut buf = Vec::new();
            buf.extend_from_slice(public_key_hex.as_bytes());
            buf.push(b':');
            buf.extend_from_slice(message);
            sha256_hex(&buf) == signature_hex
        }
    }

    #[test]
    fn rpc_proxy_v2_blocks_hop_limit_self_proxy_and_all_local_only_methods() {
        let alice = DeterministicTestSigner::new("peer-alice");
        let bob = DeterministicTestSigner::new("peer-bob");
        let verifier = DeterministicTestVerifier;
        let now_ms = 100_000;

        // Valid mutating request passes v2 verification.
        let req = sign_rpc_proxy_request_v2(
            RpcProxyRequest {
                request_id: "req-v2-1".to_owned(),
                requester_peer: alice.peer_id.clone(),
                target_peer: bob.peer_id.clone(),
                method: "board.post".to_owned(),
                params: json!({ "swarm_id": "sw-1", "body": "hello" }),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 30_000,
                hop_count: 0,
                signature_hex: String::new(),
            },
            &alice,
        )
        .expect("sign mutating v2 request");
        let method = verify_rpc_proxy_request_envelope_v2(
            &req,
            &alice.peer_id,
            &bob.peer_id,
            now_ms + 1_000,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .expect("verify mutating v2 request");
        assert_eq!(method, DaemonRpcMethod::BoardPost);
        assert_eq!(method.access_class(), RpcAccessClass::ProjectMutate);

        // hop_count > 0 MUST fail closed (even if signed with hop_count = 1).
        let mut hop1 = req.clone();
        hop1.hop_count = 1;
        hop1.signature_hex = alice.sign(&hop1.canonical_bytes());
        let err = verify_rpc_proxy_request_envelope(
            &hop1,
            &alice.peer_id,
            &bob.peer_id,
            now_ms + 1_000,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .unwrap_err();
        assert!(err.to_string().contains("proxy_hop_limit"), "got: {err}");

        // Self-proxy (requester == target) MUST fail closed.
        let mut self_req = req.clone();
        self_req.target_peer = alice.peer_id.clone();
        self_req.signature_hex = alice.sign(&self_req.canonical_bytes());
        let self_err = verify_rpc_proxy_request_envelope(
            &self_req,
            &alice.peer_id,
            &alice.peer_id,
            now_ms + 1_000,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &verifier,
        )
        .unwrap_err();
        assert!(
            self_err.to_string().contains("self-proxy loop"),
            "got: {self_err}"
        );

        // Every LocalOnly method MUST fail closed in both signing and verification.
        for &m in DaemonRpcMethod::ALL
            .iter()
            .filter(|m| m.access_class() == RpcAccessClass::LocalOnly)
        {
            let mut local_req = RpcProxyRequest {
                request_id: format!("req-local-{}", m.as_method_name()),
                requester_peer: alice.peer_id.clone(),
                target_peer: bob.peer_id.clone(),
                method: m.as_method_name().to_owned(),
                params: json!({}),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 30_000,
                hop_count: 0,
                signature_hex: String::new(),
            };
            assert!(
                sign_rpc_proxy_request_v2(local_req.clone(), &alice).is_err(),
                "LocalOnly method '{}' must not sign for remote proxy",
                m.as_method_name()
            );
            local_req.signature_hex = alice.sign(&local_req.canonical_bytes());
            assert!(
                verify_rpc_proxy_request_envelope_v2(
                    &local_req,
                    &alice.peer_id,
                    &bob.peer_id,
                    now_ms + 1_000,
                    DEFAULT_MAX_RPC_PROXY_TTL_MS,
                    &verifier,
                )
                .is_err(),
                "LocalOnly method '{}' must fail closed in v2 verification",
                m.as_method_name()
            );
        }

        // Unknown methods MUST fail closed.
        let mut unknown_req = req.clone();
        unknown_req.method = "totally.unknown".to_owned();
        unknown_req.signature_hex = alice.sign(&unknown_req.canonical_bytes());
        assert!(
            verify_rpc_proxy_request_envelope_v2(
                &unknown_req,
                &alice.peer_id,
                &bob.peer_id,
                now_ms + 1_000,
                DEFAULT_MAX_RPC_PROXY_TTL_MS,
                &verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn replay_cache_rejects_duplicates_prunes_expired_and_isolates_peer_quotas() {
        let mut cache = RpcReplayCache::with_limits(2, 4);
        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");

        cache
            .check_and_record(peer_a.clone(), "req-1", 1_000, 10_000)
            .expect("first record succeeds");
        // Duplicate within TTL MUST fail closed.
        let dup = cache
            .check_and_record(peer_a.clone(), "req-1", 5_000, 10_000)
            .unwrap_err();
        assert!(dup.contains("duplicate/replayed"), "got: {dup}");

        // Fill peer_a's per-peer quota (limit 2).
        cache
            .check_and_record(peer_a.clone(), "req-2", 5_000, 10_000)
            .expect("second record for peer_a succeeds");
        assert_eq!(cache.peer_len(&peer_a), 2);

        // Peer B records an entry.
        cache
            .check_and_record(peer_b.clone(), "req-b1", 5_000, 20_000)
            .expect("peer_b unaffected by peer_a quota");

        // Peer A flooding beyond its per-peer quota fails closed WITHOUT evicting peer A's or peer B's entries!
        let quota_err = cache
            .check_and_record(peer_a.clone(), "req-3", 6_000, 10_000)
            .unwrap_err();
        assert!(quota_err.contains("per-peer quota"), "got: {quota_err}");
        assert_eq!(cache.peer_len(&peer_a), 2);
        assert_eq!(cache.peer_len(&peer_b), 1);
        assert!(
            cache
                .check_and_record(peer_b.clone(), "req-b1", 6_000, 20_000)
                .is_err(),
            "peer_b entry must NOT be evicted by peer_a flooding"
        );

        // After peer_a entries expire at t=10_000, they are pruned cleanly and req-1 can be accepted with a fresh expiry.
        cache
            .check_and_record(peer_a.clone(), "req-1", 10_000, 30_000)
            .expect("expired entries pruned cleanly");
        assert_eq!(cache.peer_len(&peer_a), 1);
        assert_eq!(cache.peer_len(&peer_b), 1);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn signed_peer_endpoint_record_sign_verify_and_tamper_rejection() {
        let alice = DeterministicTestSigner::new("peer-alice");
        let bob = DeterministicTestSigner::new("peer-bob");
        let verifier = DeterministicTestVerifier;

        let signed = sign_peer_endpoint_record(
            SignedPeerEndpointRecord {
                peer_id: alice.peer_id.clone(),
                endpoint_epoch_ms: 1_700_000_000_123,
                direct_addrs: vec!["192.168.1.10:49152".to_owned()],
                relay_url: Some("https://relay.example.com".to_owned()),
                signature_hex: String::new(),
            },
            &alice,
        )
        .expect("sign endpoint record");

        verify_signed_peer_endpoint_record(&signed, Some(&alice.peer_id), &verifier)
            .expect("verify endpoint record");
        verify_signed_peer_endpoint_record(&signed, None, &verifier)
            .expect("verify transitive gossip endpoint record");

        // Mismatched expected peer fails closed.
        assert!(
            verify_signed_peer_endpoint_record(&signed, Some(&bob.peer_id), &verifier).is_err()
        );

        // Tampering direct_addrs invalidates signature.
        let mut tampered = signed.clone();
        tampered.direct_addrs.push("10.0.0.99:9999".to_owned());
        assert!(
            verify_signed_peer_endpoint_record(&tampered, Some(&alice.peer_id), &verifier).is_err()
        );
    }
}
