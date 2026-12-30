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
    DaemonRpcMethod, MeshErrorKind, NodeHealthState, RpcAccessClass, SignedPeerEndpointRecord,
    TransportPath, TunnelOpenResponse,
};
use epsilon_proto::{PeerId, PeerRecord, ProjectSlug};
use serde::{Deserialize, Serialize};

use crate::bus::{SignatureSigner, SignatureVerifier};
use crate::error::{CoreError, CoreResult};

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
