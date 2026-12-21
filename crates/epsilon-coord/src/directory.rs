//! Self-certifying blinded endpoint directory (ADR 0027).
//!
//! Peers publish Ed25519-signed [`NodeAnnouncement`] records keyed by
//! `hex(SHA256("eps-dir-v1" || 0x00 || target_id || 0x00 || epoch_salt))` so the
//! coordinator never learns the target `PeerId` or network topology. Clients verify
//! signatures, identity binding, TTL expiry, and strictly monotonic epoch progression
//! fail-closed.

use std::collections::BTreeMap;

use epsilon_crypto::{Ed25519KeyPair, Ed25519Verifier, sha256_hex};
use epsilon_proto::PeerId;
use serde::{Deserialize, Serialize};

use crate::config::DirectoryLimits;
use crate::error::{CoordError, CoordResult};

const DIRECTORY_KEY_DOMAIN: &[u8] = b"eps-dir-v1";
const DIRECTORY_ANNOUNCE_DOMAIN: &[u8] = b"eps-dir-announce-v1";

/// Derive the 64-hex blinded directory lookup key for `(target_id, epoch_salt)`.
pub fn blinded_directory_key(target_id: &PeerId, epoch_salt: &str) -> String {
    let mut preimage = Vec::with_capacity(
        DIRECTORY_KEY_DOMAIN.len() + target_id.as_str().len() + epoch_salt.len() + 2,
    );
    preimage.extend_from_slice(DIRECTORY_KEY_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(target_id.as_str().as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(epoch_salt.as_bytes());
    sha256_hex(&preimage)
}

/// Validate a 64-character lowercase hexadecimal blinded directory key.
pub fn validate_blinded_key(key: &str) -> CoordResult<()> {
    if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CoordError::InvalidInput(
            "blinded directory key must be 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Self-certifying Ed25519-signed endpoint announcement stored under a blinded key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAnnouncement {
    pub node_id: PeerId,
    pub node_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    pub epoch: u64,
    pub expires_at_ms: u64,
    pub sig_ed25519: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Canonical domain-separated bytes signed by [`NodeAnnouncement`].
pub fn canonical_announcement_bytes(
    node_id: &PeerId,
    node_pubkey_hex: &str,
    iroh_relay_url: Option<&str>,
    direct_addrs: &[String],
    epoch: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_len_prefixed(&mut out, DIRECTORY_ANNOUNCE_DOMAIN);
    push_len_prefixed(&mut out, node_id.as_str().as_bytes());
    push_len_prefixed(&mut out, node_pubkey_hex.as_bytes());
    match iroh_relay_url {
        Some(url) => {
            out.push(1);
            push_len_prefixed(&mut out, url.as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(direct_addrs.len() as u32).to_be_bytes());
    for addr in direct_addrs {
        push_len_prefixed(&mut out, addr.as_bytes());
    }
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out
}

impl NodeAnnouncement {
    /// Sign a new [`NodeAnnouncement`] using `keypair`.
    pub fn sign(
        node_id: PeerId,
        keypair: &Ed25519KeyPair,
        iroh_relay_url: Option<String>,
        direct_addrs: Vec<String>,
        epoch: u64,
        expires_at_ms: u64,
    ) -> CoordResult<Self> {
        if !PeerId::is_valid(node_id.as_str()) {
            return Err(CoordError::InvalidInput("invalid node_id".to_owned()));
        }
        if epoch == 0 {
            return Err(CoordError::InvalidInput(
                "announcement epoch must be >= 1".to_owned(),
            ));
        }
        let node_pubkey_hex = keypair.public_key_hex();
        let canonical = canonical_announcement_bytes(
            &node_id,
            &node_pubkey_hex,
            iroh_relay_url.as_deref(),
            &direct_addrs,
            epoch,
            expires_at_ms,
        );
        let sig_ed25519 = keypair.sign_bytes(&canonical);
        Ok(Self {
            node_id,
            node_pubkey_hex,
            iroh_relay_url,
            direct_addrs,
            epoch,
            expires_at_ms,
            sig_ed25519,
        })
    }

    /// Verify signature, expected `node_id`, optional pinned `expected_pubkey_hex`, and expiry.
    pub fn verify(
        &self,
        expected_node_id: &PeerId,
        expected_pubkey_hex: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<()> {
        if &self.node_id != expected_node_id {
            return Err(CoordError::IdentityMismatch {
                expected: expected_node_id.as_str().to_owned(),
                actual: self.node_id.as_str().to_owned(),
            });
        }
        if let Some(expected_pk) = expected_pubkey_hex
            && self.node_pubkey_hex != expected_pk
        {
            return Err(CoordError::IdentityMismatch {
                expected: expected_pk.to_owned(),
                actual: self.node_pubkey_hex.clone(),
            });
        }
        // If `node_id` itself is a 64-hex Ed25519 public key (default `keypair.peer_id()`),
        // enforce binding even when `expected_pubkey_hex` is omitted.
        if expected_pubkey_hex.is_none()
            && self.node_id.as_str().len() == 64
            && self
                .node_id
                .as_str()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && self.node_id.as_str() != self.node_pubkey_hex
        {
            return Err(CoordError::IdentityMismatch {
                expected: self.node_id.as_str().to_owned(),
                actual: self.node_pubkey_hex.clone(),
            });
        }
        if self.epoch == 0 {
            return Err(CoordError::InvalidInput(
                "announcement epoch must be >= 1".to_owned(),
            ));
        }
        if self.expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms: self.expires_at_ms,
                now_ms,
            });
        }
        let canonical = canonical_announcement_bytes(
            &self.node_id,
            &self.node_pubkey_hex,
            self.iroh_relay_url.as_deref(),
            &self.direct_addrs,
            self.epoch,
            self.expires_at_ms,
        );
        if !Ed25519Verifier::verify_strict_hex(&self.node_pubkey_hex, &canonical, &self.sig_ed25519)
        {
            return Err(CoordError::InvalidSignature(
                "NodeAnnouncement Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Client-side monotonic epoch tracker preventing coordinator rollback attacks.
#[derive(Debug, Default, Clone)]
pub struct DirectoryEpochTracker {
    last_seen_epoch: BTreeMap<PeerId, u64>,
}

impl DirectoryEpochTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_seen(&self, peer_id: &PeerId) -> Option<u64> {
        self.last_seen_epoch.get(peer_id).copied()
    }

    /// Verify an announcement AND fail closed on epoch rollback (`epoch <= last_seen_epoch`).
    pub fn verify_and_record(
        &mut self,
        ann: &NodeAnnouncement,
        expected_node_id: &PeerId,
        expected_pubkey_hex: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<()> {
        ann.verify(expected_node_id, expected_pubkey_hex, now_ms)?;
        if let Some(&last_seen) = self.last_seen_epoch.get(expected_node_id)
            && ann.epoch <= last_seen
        {
            return Err(CoordError::EpochRollback {
                peer_id: expected_node_id.as_str().to_owned(),
                last_seen,
                received: ann.epoch,
            });
        }
        self.last_seen_epoch
            .insert(expected_node_id.clone(), ann.epoch);
        Ok(())
    }

    /// Verify an announcement allowing equal epoch (idempotent re-fetch) while still rejecting
    /// strict rollbacks (`epoch < last_seen_epoch`).
    pub fn verify_monotonic_or_equal(
        &mut self,
        ann: &NodeAnnouncement,
        expected_node_id: &PeerId,
        expected_pubkey_hex: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<()> {
        ann.verify(expected_node_id, expected_pubkey_hex, now_ms)?;
        if let Some(&last_seen) = self.last_seen_epoch.get(expected_node_id)
            && ann.epoch < last_seen
        {
            return Err(CoordError::EpochRollback {
                peer_id: expected_node_id.as_str().to_owned(),
                last_seen,
                received: ann.epoch,
            });
        }
        let prev = self
            .last_seen_epoch
            .get(expected_node_id)
            .copied()
            .unwrap_or(0);
        if ann.epoch > prev {
            self.last_seen_epoch
                .insert(expected_node_id.clone(), ann.epoch);
        }
        Ok(())
    }
}

/// Server-side bounded blinded directory store.
#[derive(Debug)]
pub struct DirectoryStore {
    limits: DirectoryLimits,
    entries: BTreeMap<String, StoredDirectoryEntry>,
}

#[derive(Debug, Clone)]
struct StoredDirectoryEntry {
    announcement: NodeAnnouncement,
    stored_at_ms: u64,
    effective_expires_at_ms: u64,
}

impl DirectoryStore {
    pub fn new(limits: DirectoryLimits) -> Self {
        Self {
            limits,
            entries: BTreeMap::new(),
        }
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.entries
            .retain(|_, entry| entry.effective_expires_at_ms > now_ms);
    }

    pub fn put(
        &mut self,
        blinded_key: &str,
        announcement: NodeAnnouncement,
        now_ms: u64,
    ) -> CoordResult<()> {
        validate_blinded_key(blinded_key)?;
        if announcement.direct_addrs.len() > self.limits.max_direct_addrs {
            return Err(CoordError::InvalidInput(format!(
                "direct_addrs count {} exceeds limit {}",
                announcement.direct_addrs.len(),
                self.limits.max_direct_addrs
            )));
        }
        if announcement.expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms: announcement.expires_at_ms,
                now_ms,
            });
        }
        self.prune_expired(now_ms);
        let max_expiry = now_ms.saturating_add(self.limits.max_ttl_ms);
        let effective_expires_at_ms = announcement.expires_at_ms.min(max_expiry);

        if !self.entries.contains_key(blinded_key)
            && self.entries.len() >= self.limits.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.stored_at_ms)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            blinded_key.to_owned(),
            StoredDirectoryEntry {
                announcement,
                stored_at_ms: now_ms,
                effective_expires_at_ms,
            },
        );
        Ok(())
    }

    pub fn get(&mut self, blinded_key: &str, now_ms: u64) -> CoordResult<NodeAnnouncement> {
        validate_blinded_key(blinded_key)?;
        if let Some(entry) = self.entries.get(blinded_key) {
            if entry.effective_expires_at_ms > now_ms {
                return Ok(entry.announcement.clone());
            }
            self.entries.remove(blinded_key);
        }
        Err(CoordError::NotFound)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
