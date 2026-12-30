//! Pure, deterministic Personal Mesh peer directory with cascading revocation ([`PeerStore`]),
//! per-peer bounded replay cache ([`RpcReplayCache`]), and signed peer endpoint gossip helpers
//! (`sign_peer_endpoint_record`, `verify_signed_peer_endpoint_record`).
//!
//! Performs zero ambient OS or network I/O, strictly uses `BTreeMap`/`BTreeSet`, and compiles
//! cleanly on both native targets and `wasm32-unknown-unknown`.

use std::collections::{BTreeMap, BTreeSet};

use mesh_wire::{
    DEFAULT_PEER_ENDPOINT_DOMAIN, MAX_NODE_LABEL_LEN, PeerId, PeerRecord, SignedPeerEndpointRecord,
};
use serde::{Deserialize, Serialize};

use crate::authz::MeshNodeAuthorizer;
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{SignatureSigner, SignatureVerifier};

/// Maximum byte length of a validated certificate ID.
pub const MAX_CERT_ID_LEN: usize = 128;

/// Maximum byte length of a validated replay-cache `request_id`.
pub const MAX_REPLAY_REQUEST_ID_LEN: usize = 128;

/// Maximum unexpired replay-cache entries tracked per peer (`SEC-12`).
pub const MAX_REPLAY_ENTRIES_PER_PEER: usize = 256;

/// Maximum unexpired replay-cache entries tracked globally across all peers (`SEC-12`).
pub const MAX_REPLAY_ENTRIES_GLOBAL: usize = 8192;

/// Maximum number of `direct_addrs` accepted in a [`SignedPeerEndpointRecord`].
pub const MAX_ENDPOINT_DIRECT_ADDRS: usize = 32;

/// Maximum byte length of any address or relay URL in a [`SignedPeerEndpointRecord`].
pub const MAX_ENDPOINT_ADDR_LEN: usize = 256;

/// Deterministic, per-peer quota-isolated replay cache for signed RPC requests (`SEC-09`, `SEC-12`).
///
/// Strictly uses `BTreeMap` and explicit `now_ms` parameters (zero `HashMap`, zero ambient clock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcReplayCache {
    per_peer: BTreeMap<PeerId, BTreeMap<String, u64>>,
    total_entries: usize,
    max_per_peer: usize,
    max_global: usize,
}

impl Default for RpcReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RpcReplayCache {
    /// Construct a replay cache using canonical bounds
    /// ([`MAX_REPLAY_ENTRIES_PER_PEER`], [`MAX_REPLAY_ENTRIES_GLOBAL`]).
    pub fn new() -> Self {
        Self::with_limits(MAX_REPLAY_ENTRIES_PER_PEER, MAX_REPLAY_ENTRIES_GLOBAL)
    }

    /// Construct a replay cache with explicit deterministic bounds (at least 1 each).
    pub fn with_limits(max_per_peer: usize, max_global: usize) -> Self {
        Self {
            per_peer: BTreeMap::new(),
            total_entries: 0,
            max_per_peer: max_per_peer.max(1),
            max_global: max_global.max(1),
        }
    }

    /// Total number of currently cached entries across all peers.
    pub fn len(&self) -> usize {
        self.total_entries
    }

    /// Return `true` iff no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    /// Number of currently cached entries for `peer`.
    pub fn peer_len(&self, peer: &PeerId) -> usize {
        self.per_peer.get(peer).map_or(0, BTreeMap::len)
    }

    /// Deterministically prune all entries with `expires_at_ms <= now_ms` and return the count
    /// removed.
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        let mut empty_peers = Vec::new();
        for (peer, entries) in &mut self.per_peer {
            let before = entries.len();
            entries.retain(|_, exp| *exp > now_ms);
            let delta = before - entries.len();
            removed += delta;
            if entries.is_empty() {
                empty_peers.push(peer.clone());
            }
        }
        for peer in empty_peers {
            self.per_peer.remove(&peer);
        }
        self.total_entries = self.total_entries.saturating_sub(removed);
        removed
    }

    /// Check `(peer, request_id)` for replay at `now_ms`, pruning expired entries first, and
    /// record `(peer, request_id) -> expires_at_ms` if unseen and within quotas (`SEC-09`, `SEC-12`).
    ///
    /// Fails closed without evicting any other peer's entries if either the per-peer quota or
    /// global quota is saturated.
    pub fn check_and_record(
        &mut self,
        peer: PeerId,
        request_id: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<(), String> {
        if request_id.is_empty() || request_id.len() > MAX_REPLAY_REQUEST_ID_LEN {
            return Err(format!(
                "invalid request_id: must be 1..={MAX_REPLAY_REQUEST_ID_LEN} bytes"
            ));
        }
        if request_id.chars().any(|c| c == '\0' || c.is_control()) {
            return Err("invalid request_id: contains NUL or control characters".to_owned());
        }
        if expires_at_ms <= now_ms {
            return Err(format!(
                "request '{request_id}' already expired at {expires_at_ms} (now_ms={now_ms})"
            ));
        }

        // First prune expired entries for this peer (fast path), and prune globally if needed
        // before rejecting on the global quota.
        if let Some(entries) = self.per_peer.get_mut(&peer) {
            let before = entries.len();
            entries.retain(|_, exp| *exp > now_ms);
            self.total_entries = self.total_entries.saturating_sub(before - entries.len());
            if entries.contains_key(request_id) {
                return Err(format!(
                    "duplicate/replayed request_id '{request_id}' for peer '{peer}'"
                ));
            }
            if entries.len() >= self.max_per_peer {
                return Err(format!(
                    "replay cache per-peer quota ({}) exceeded for peer '{peer}'",
                    self.max_per_peer
                ));
            }
            if entries.is_empty() {
                self.per_peer.remove(&peer);
            }
        }

        if self.total_entries >= self.max_global {
            self.prune(now_ms);
            if self.total_entries >= self.max_global {
                return Err(format!(
                    "replay cache global quota ({}) exceeded",
                    self.max_global
                ));
            }
        }

        self.per_peer
            .entry(peer)
            .or_default()
            .insert(request_id.to_owned(), expires_at_ms);
        self.total_entries += 1;
        Ok(())
    }
}

/// Sign a [`SignedPeerEndpointRecord`] using [`DEFAULT_PEER_ENDPOINT_DOMAIN`] for self-healing
/// address gossip.
pub fn sign_peer_endpoint_record(
    record: SignedPeerEndpointRecord,
    signer: &dyn SignatureSigner,
) -> CryptoResult<SignedPeerEndpointRecord> {
    sign_peer_endpoint_record_with_domain(record, signer, DEFAULT_PEER_ENDPOINT_DOMAIN)
}

/// Sign a [`SignedPeerEndpointRecord`] with an explicit domain separator.
pub fn sign_peer_endpoint_record_with_domain(
    mut record: SignedPeerEndpointRecord,
    signer: &dyn SignatureSigner,
    domain: &[u8],
) -> CryptoResult<SignedPeerEndpointRecord> {
    validate_peer_endpoint_record(&record)?;
    let sig = signer.sign(&record.canonical_bytes_with_domain(domain));
    if sig.is_empty() {
        return Err(CryptoError::InvalidEntry(
            "peer endpoint record signature must not be empty".to_owned(),
        ));
    }
    record.signature_hex = sig;
    Ok(record)
}

/// Verify a [`SignedPeerEndpointRecord`] using [`DEFAULT_PEER_ENDPOINT_DOMAIN`] against its
/// self-attested Ed25519 `peer_id` (and optionally an expected transport `PeerId`), failing
/// closed on malformed addresses, empty epoch, peer mismatch, or invalid signature.
pub fn verify_signed_peer_endpoint_record(
    record: &SignedPeerEndpointRecord,
    expected_peer: Option<&PeerId>,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<()> {
    verify_signed_peer_endpoint_record_with_domain(
        record,
        expected_peer,
        verifier,
        DEFAULT_PEER_ENDPOINT_DOMAIN,
    )
}

/// Verify a [`SignedPeerEndpointRecord`] with an explicit domain separator.
pub fn verify_signed_peer_endpoint_record_with_domain(
    record: &SignedPeerEndpointRecord,
    expected_peer: Option<&PeerId>,
    verifier: &dyn SignatureVerifier,
    domain: &[u8],
) -> CryptoResult<()> {
    validate_peer_endpoint_record(record)?;
    if let Some(expected) = expected_peer
        && record.peer_id != *expected
    {
        return Err(CryptoError::InvalidState(format!(
            "peer endpoint record peer_id '{}' does not match expected peer '{expected}'",
            record.peer_id
        )));
    }
    if record.signature_hex.is_empty() {
        return Err(CryptoError::InvalidState(format!(
            "peer endpoint record for '{}' missing signature",
            record.peer_id
        )));
    }
    if !verifier.verify(
        record.peer_id.as_str(),
        &record.canonical_bytes_with_domain(domain),
        &record.signature_hex,
    ) {
        return Err(CryptoError::InvalidState(format!(
            "peer endpoint record signature verification failed for peer '{}'",
            record.peer_id
        )));
    }
    Ok(())
}

fn validate_peer_endpoint_record(record: &SignedPeerEndpointRecord) -> CryptoResult<()> {
    PeerId::parse(record.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
    if record.endpoint_epoch_ms == 0 {
        return Err(CryptoError::InvalidEntry(
            "peer endpoint record endpoint_epoch_ms must be > 0".to_owned(),
        ));
    }
    if record.direct_addrs.len() > MAX_ENDPOINT_DIRECT_ADDRS {
        return Err(CryptoError::InvalidEntry(format!(
            "peer endpoint record direct_addrs count {} exceeds limit {MAX_ENDPOINT_DIRECT_ADDRS}",
            record.direct_addrs.len()
        )));
    }
    for addr in &record.direct_addrs {
        if addr.trim().is_empty() || addr.len() > MAX_ENDPOINT_ADDR_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid direct_addr in peer endpoint record: must be 1..={MAX_ENDPOINT_ADDR_LEN} bytes"
            )));
        }
        if addr.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CryptoError::InvalidEntry(
                "invalid direct_addr in peer endpoint record: contains NUL or control characters"
                    .to_owned(),
            ));
        }
    }
    if let Some(relay_url) = &record.relay_url {
        if relay_url.trim().is_empty() || relay_url.len() > MAX_ENDPOINT_ADDR_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid relay_url in peer endpoint record: must be 1..={MAX_ENDPOINT_ADDR_LEN} bytes"
            )));
        }
        if relay_url.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CryptoError::InvalidEntry(
                "invalid relay_url in peer endpoint record: contains NUL or control characters"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Deterministic Personal Mesh peer directory with cascading revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(deserialize = "Scope: Deserialize<'de>"))]
pub struct PeerStore<Scope = String> {
    #[serde(default)]
    pub peers: BTreeMap<PeerId, PeerRecord<Scope>>,
    #[serde(default)]
    pub revoked_cert_ids: BTreeSet<String>,
    #[serde(default)]
    pub revoked_peers: BTreeSet<PeerId>,
}

impl<Scope> Default for PeerStore<Scope> {
    fn default() -> Self {
        Self {
            peers: BTreeMap::new(),
            revoked_cert_ids: BTreeSet::new(),
            revoked_peers: BTreeSet::new(),
        }
    }
}

impl<Scope> PeerStore<Scope> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn peers(&self) -> &BTreeMap<PeerId, PeerRecord<Scope>> {
        &self.peers
    }

    pub fn get_peer(&self, peer_id: &PeerId) -> Option<&PeerRecord<Scope>> {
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
    /// enrolling delegate is already revoked.
    pub fn upsert_peer(&mut self, record: PeerRecord<Scope>) -> CryptoResult<()> {
        PeerId::parse(record.peer_id.as_str()).map_err(CryptoError::InvalidEntry)?;
        validate_node_label(&record.label)?;
        validate_cert_id(&record.cert.claims.cert_id)?;

        if record.cert.claims.peer_id != record.peer_id {
            return Err(CryptoError::InvalidEntry(format!(
                "peer record peer_id '{}' does not match cert peer_id '{}'",
                record.peer_id, record.cert.claims.peer_id
            )));
        }
        if record.cert.claims.trust_tier != record.trust_tier {
            return Err(CryptoError::InvalidEntry(format!(
                "peer record trust_tier '{}' does not match cert trust_tier '{}'",
                record.trust_tier, record.cert.claims.trust_tier
            )));
        }
        if record.cert.claims.can_enroll_ephemeral != record.can_enroll_ephemeral {
            return Err(CryptoError::InvalidEntry(
                "peer record can_enroll_ephemeral does not match cert claims".to_owned(),
            ));
        }
        if record.enrolled_by_cert_id != record.cert.claims.issuer_cert_id {
            return Err(CryptoError::InvalidEntry(
                "peer record enrolled_by_cert_id does not match cert issuer_cert_id".to_owned(),
            ));
        }
        if record.revoked {
            return Err(CryptoError::InvalidState(format!(
                "refusing to upsert already-revoked peer '{}'",
                record.peer_id
            )));
        }
        if self.revoked_peers.contains(&record.peer_id)
            || self.revoked_cert_ids.contains(&record.cert.claims.cert_id)
        {
            return Err(CryptoError::InvalidState(format!(
                "peer '{}' or cert '{}' is revoked",
                record.peer_id, record.cert.claims.cert_id
            )));
        }
        if let Some(ref issuer_cert_id) = record.enrolled_by_cert_id
            && self.revoked_cert_ids.contains(issuer_cert_id)
        {
            return Err(CryptoError::InvalidState(format!(
                "enrolling delegate cert '{issuer_cert_id}' for peer '{}' has been revoked",
                record.peer_id
            )));
        }
        if let Some(delegate) = record.cert.delegation_chain.as_deref()
            && (self.revoked_peers.contains(&delegate.claims.peer_id)
                || self.revoked_cert_ids.contains(&delegate.claims.cert_id))
        {
            return Err(CryptoError::InvalidState(format!(
                "enrolling delegate '{}' for peer '{}' has been revoked",
                delegate.claims.peer_id, record.peer_id
            )));
        }

        self.peers.insert(record.peer_id.clone(), record);
        Ok(())
    }

    /// Revoke `peer_id` and cascade revocation to every delegated `EphemeralVm` enrolled by that
    /// peer or its certificate.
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
    /// delegated `EphemeralVm` enrolled by that certificate or its holder.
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
    pub fn sync_revocations_to(&self, authz: &mut MeshNodeAuthorizer<Scope>) {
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

#[cfg(test)]
mod tests {
    use mesh_wire::{NodeCapabilities, NodeCertClaims, NodeTrustTier};

    use super::*;
    use crate::authz::{issue_delegated_ephemeral_cert, issue_root_node_cert};
    use crate::keys::{ED25519_KEY_LEN, Ed25519KeyPair, Ed25519Verifier};

    #[test]
    fn peer_store_cascades_revocation_to_delegated_ephemeral_vms() {
        let ca = Ed25519KeyPair::from_secret_bytes(&[0x11; ED25519_KEY_LEN]);
        let dev = Ed25519KeyPair::from_secret_bytes(&[0x22; ED25519_KEY_LEN]);
        let vm = Ed25519KeyPair::from_secret_bytes(&[0x33; ED25519_KEY_LEN]);
        let now_ms = 1_750_000_000_000u64;

        let dev_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-dev-1".to_owned(),
                peer_id: dev.peer_id(),
                label: "dev-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: true,
                allowed_projects: vec!["proj-a".to_owned()],
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 3_600_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca,
        )
        .expect("issue dev cert");

        let vm_cert = issue_delegated_ephemeral_cert(
            NodeCertClaims {
                cert_id: "cert-vm-1".to_owned(),
                peer_id: vm.peer_id(),
                label: "vm-1".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["proj-a".to_owned()],
                issued_at_ms: now_ms + 1_000,
                expires_at_ms: now_ms + 600_000,
                delegation_depth: 1,
                issuer_cert_id: Some("cert-dev-1".to_owned()),
            },
            &dev_cert,
            &dev,
            &ca.public_key_hex(),
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("issue vm cert");

        let mut store: PeerStore = PeerStore::new();
        store
            .upsert_peer(PeerRecord {
                peer_id: dev.peer_id(),
                label: "dev-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: true,
                cert: dev_cert,
                direct_addrs: vec![],
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: None,
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .expect("upsert dev");
        store
            .upsert_peer(PeerRecord {
                peer_id: vm.peer_id(),
                label: "vm-1".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                cert: vm_cert.clone(),
                direct_addrs: vec![],
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: Some("cert-dev-1".to_owned()),
                paired_at_ms: now_ms + 1_000,
                last_seen_ms: None,
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .expect("upsert vm");

        let affected = store.revoke_peer(&dev.peer_id());
        assert_eq!(affected.len(), 2);
        assert!(store.is_peer_revoked(&dev.peer_id()));
        assert!(store.is_peer_revoked(&vm.peer_id()));
        assert!(store.is_cert_revoked("cert-dev-1"));
        assert!(store.is_cert_revoked("cert-vm-1"));

        let mut authz = MeshNodeAuthorizer::new(ca.public_key_hex());
        store.sync_revocations_to(&mut authz);
        assert!(
            authz
                .authorize(&vm_cert, &vm.peer_id(), now_ms + 2_000, &Ed25519Verifier)
                .is_err()
        );
    }

    #[test]
    fn replay_cache_and_endpoint_record_helpers_work() {
        let mut cache = RpcReplayCache::with_limits(2, 4);
        let peer = PeerId::from("peer-1");
        cache
            .check_and_record(peer.clone(), "req-1", 100, 500)
            .expect("first ok");
        assert!(
            cache
                .check_and_record(peer.clone(), "req-1", 200, 500)
                .is_err()
        );
        cache
            .check_and_record(peer.clone(), "req-1", 500, 900)
            .expect("pruned ok");

        let kp = Ed25519KeyPair::from_secret_bytes(&[0x44; ED25519_KEY_LEN]);
        let signed = sign_peer_endpoint_record(
            SignedPeerEndpointRecord {
                peer_id: kp.peer_id(),
                endpoint_epoch_ms: 1_700_000_000_000,
                direct_addrs: vec!["127.0.0.1:12345".to_owned()],
                relay_url: None,
                signature_hex: String::new(),
            },
            &kp,
        )
        .expect("sign");
        verify_signed_peer_endpoint_record(&signed, Some(&kp.peer_id()), &Ed25519Verifier)
            .expect("verify");
    }
}
