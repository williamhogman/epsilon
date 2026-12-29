//! Self-certifying blinded endpoint directory (ADR 0027).
//!
//! Peers publish Ed25519-signed [`NodeAnnouncement`] records keyed by
//! `hex(SHA256("eps-dir-v1" || 0x00 || target_id || 0x00 || epoch_salt))` so the
//! coordinator never learns the target `PeerId` or network topology. Clients verify
//! signatures, identity binding, TTL expiry, and strictly monotonic epoch progression
//! fail-closed.

use std::collections::BTreeMap;

use mesh_crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, constant_time_eq, decode_base64, encode_base64, sha256,
    sha256_hex,
};
use mesh_wire::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::config::DirectoryLimits;
use crate::error::{CoordError, CoordResult};

const DIRECTORY_KEY_DOMAIN: &[u8] = b"eps-dir-v1";
const DIRECTORY_ANNOUNCE_DOMAIN: &[u8] = b"eps-dir-announce-v1";
const SEALED_DIR_V2_SIG_DOMAIN: &[u8] = b"eps-dir-v2-sig";
const SEALED_DIR_V2_AAD_DOMAIN: &[u8] = b"eps-dir-v2-aead";
const AEAD_TAG_LEN: usize = 16;

/// Hard cap on keys queried in a single `POST /v1/dir/v2/batch` 1-RTT lookup (ADR 0029).
pub const MAX_DIR_BATCH_KEYS: usize = 32;

/// Fixed wire ciphertext size buckets (`1 KiB / 2 KiB / 4 KiB / 8 KiB`) for Sealed Directory v2.
pub const SEALED_DIR_V2_CIPHERTEXT_BUCKETS: [usize; 4] = [1024, 2048, 4096, 8192];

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

// ============================================================================
// Sealed Directory v2 (Opaque AEAD Records + 1-RTT Batch Lookup, ADR 0029)
// ============================================================================

/// Domain-agnostic opaque AEAD-sealed directory v2 record stored under a 64-hex blinded key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedDirectoryRecord {
    pub epoch: u64,
    pub expires_at_ms: u64,
    pub writer_pubkey_hex: String,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
    pub sig_ed25519: String,
}

/// Request payload for `POST /v1/dir/v2/batch` (hard-capped at [`MAX_DIR_BATCH_KEYS`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchDirectoryRequest {
    pub keys: Vec<String>,
}

/// Response payload for `POST /v1/dir/v2/batch` returning all found unexpired records in 1 RTT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchDirectoryResponse {
    pub records: BTreeMap<String, SealedDirectoryRecord>,
}

fn is_valid_pubkey_hex(hex_str: &str) -> bool {
    hex_str.len() == 64
        && hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonical domain-separated bytes signed by [`SealedDirectoryRecord::sig_ed25519`]:
/// `(domain || blinded_key || epoch || expires_at_ms || nonce_b64 || sha256(ciphertext))`.
pub fn canonical_sealed_dir_sig_bytes(
    blinded_key: &str,
    epoch: u64,
    expires_at_ms: u64,
    nonce_b64: &str,
    ciphertext_bytes: &[u8],
) -> Vec<u8> {
    let ct_hash = sha256(ciphertext_bytes);
    let mut out = Vec::with_capacity(160);
    push_len_prefixed(&mut out, SEALED_DIR_V2_SIG_DOMAIN);
    push_len_prefixed(&mut out, blinded_key.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    push_len_prefixed(&mut out, nonce_b64.as_bytes());
    push_len_prefixed(&mut out, &ct_hash);
    out
}

/// Canonical AEAD Associated Data binding `(domain || blinded_key || epoch || expires_at_ms || writer_pubkey_hex)`.
pub fn sealed_dir_v2_aad(
    blinded_key: &str,
    epoch: u64,
    expires_at_ms: u64,
    writer_pubkey_hex: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(192);
    push_len_prefixed(&mut aad, SEALED_DIR_V2_AAD_DOMAIN);
    push_len_prefixed(&mut aad, blinded_key.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&expires_at_ms.to_be_bytes());
    push_len_prefixed(&mut aad, writer_pubkey_hex.as_bytes());
    aad
}

fn pad_sealed_dir_plaintext(plaintext: &[u8]) -> CoordResult<Vec<u8>> {
    let needed = 4usize.saturating_add(plaintext.len());
    let target_pt_len = SEALED_DIR_V2_CIPHERTEXT_BUCKETS
        .iter()
        .map(|&ct_bucket| ct_bucket - AEAD_TAG_LEN)
        .find(|&pt_bucket| pt_bucket >= needed)
        .ok_or(CoordError::PayloadTooLarge)?;
    let mut padded = vec![0u8; target_pt_len];
    padded[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(padded)
}

fn unpad_sealed_dir_plaintext(padded: &[u8]) -> CoordResult<Vec<u8>> {
    let valid_bucket = SEALED_DIR_V2_CIPHERTEXT_BUCKETS
        .iter()
        .any(|&ct_bucket| ct_bucket - AEAD_TAG_LEN == padded.len());
    if !valid_bucket || padded.len() < 4 {
        return Err(CoordError::InvalidInput(
            "decrypted directory v2 plaintext has invalid padding bucket length".to_owned(),
        ));
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4usize.saturating_add(len) > padded.len() {
        return Err(CoordError::InvalidInput(
            "decrypted directory v2 plaintext length prefix out of bounds".to_owned(),
        ));
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(CoordError::InvalidInput(
            "decrypted directory v2 plaintext has non-zero padding bytes".to_owned(),
        ));
    }
    Ok(padded[4..4 + len].to_vec())
}

impl SealedDirectoryRecord {
    /// Verify `blinded_key`, `epoch >= 1`, expiry, `writer_pubkey_hex` format, decoded nonce/ciphertext
    /// size bounds, and Ed25519 signature fail-closed.
    pub fn verify_outer(
        &self,
        blinded_key: &str,
        now_ms: u64,
        max_ciphertext_bytes: usize,
    ) -> CoordResult<Vec<u8>> {
        validate_blinded_key(blinded_key)?;
        if self.epoch == 0 {
            return Err(CoordError::InvalidInput(
                "sealed directory record epoch must be >= 1".to_owned(),
            ));
        }
        if self.expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms: self.expires_at_ms,
                now_ms,
            });
        }
        if !is_valid_pubkey_hex(&self.writer_pubkey_hex) {
            return Err(CoordError::InvalidInput(
                "writer_pubkey_hex must be 64 lowercase hex characters".to_owned(),
            ));
        }
        let nonce = decode_base64(&self.nonce_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid nonce_b64: {e}")))?;
        if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
            return Err(CoordError::InvalidInput(format!(
                "nonce must be {CHACHA20_POLY1305_NONCE_LEN} bytes, got {}",
                nonce.len()
            )));
        }
        let ciphertext = decode_base64(&self.ciphertext_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid ciphertext_b64: {e}")))?;
        if ciphertext.len() < AEAD_TAG_LEN || ciphertext.len() > max_ciphertext_bytes {
            return Err(CoordError::PayloadTooLarge);
        }
        let canonical = canonical_sealed_dir_sig_bytes(
            blinded_key,
            self.epoch,
            self.expires_at_ms,
            &self.nonce_b64,
            &ciphertext,
        );
        if !Ed25519Verifier::verify_strict_hex(
            &self.writer_pubkey_hex,
            &canonical,
            &self.sig_ed25519,
        ) {
            return Err(CoordError::InvalidSignature(
                "SealedDirectoryRecord Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(ciphertext)
    }

    /// Compute a canonical record digest for cross-coordinator anti-equivocation checks.
    pub fn record_digest_hex(&self, blinded_key: &str) -> CoordResult<String> {
        let ciphertext = decode_base64(&self.ciphertext_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid ciphertext_b64: {e}")))?;
        let canonical = canonical_sealed_dir_sig_bytes(
            blinded_key,
            self.epoch,
            self.expires_at_ms,
            &self.nonce_b64,
            &ciphertext,
        );
        let mut preimage = Vec::with_capacity(canonical.len() + 128);
        push_len_prefixed(&mut preimage, &canonical);
        push_len_prefixed(&mut preimage, self.writer_pubkey_hex.as_bytes());
        Ok(sha256_hex(&preimage))
    }
}

/// Pad `plaintext` to a fixed size bucket (`1 KiB / 2 KiB / 4 KiB / 8 KiB` wire ciphertext),
/// AEAD-seal under `encryption_key` with domain-separated AAD, and sign with `writer_keypair`.
#[allow(clippy::too_many_arguments)]
pub fn seal_directory_record(
    blinded_key: &str,
    epoch: u64,
    expires_at_ms: u64,
    writer_keypair: &Ed25519KeyPair,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    plaintext: &[u8],
    rng: &mut impl RngCore,
) -> CoordResult<SealedDirectoryRecord> {
    validate_blinded_key(blinded_key)?;
    if epoch == 0 {
        return Err(CoordError::InvalidInput(
            "sealed directory record epoch must be >= 1".to_owned(),
        ));
    }
    let writer_pubkey_hex = writer_keypair.public_key_hex();
    let padded = pad_sealed_dir_plaintext(plaintext)?;
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = sealed_dir_v2_aad(blinded_key, epoch, expires_at_ms, &writer_pubkey_hex);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(encryption_key, &nonce, &aad, &padded)?;
    let nonce_b64 = encode_base64(&nonce);
    let ciphertext_b64 = encode_base64(&ciphertext);
    let sig_bytes =
        canonical_sealed_dir_sig_bytes(blinded_key, epoch, expires_at_ms, &nonce_b64, &ciphertext);
    let sig_ed25519 = writer_keypair.sign_bytes(&sig_bytes);
    Ok(SealedDirectoryRecord {
        epoch,
        expires_at_ms,
        writer_pubkey_hex,
        ciphertext_b64,
        nonce_b64,
        sig_ed25519,
    })
}

/// Verify signature, writer pubkey pin, expiry, AEAD AAD/tag, and bucket padding of a
/// [`SealedDirectoryRecord`] fail-closed, returning the exact original unpadded plaintext.
pub fn open_directory_record(
    blinded_key: &str,
    record: &SealedDirectoryRecord,
    expected_writer_pubkey_hex: Option<&str>,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    now_ms: u64,
) -> CoordResult<Vec<u8>> {
    let max_ct = *SEALED_DIR_V2_CIPHERTEXT_BUCKETS.last().unwrap_or(&8192);
    let ciphertext = record.verify_outer(blinded_key, now_ms, max_ct)?;
    if let Some(expected_pk) = expected_writer_pubkey_hex
        && !constant_time_eq(record.writer_pubkey_hex.as_bytes(), expected_pk.as_bytes())
    {
        return Err(CoordError::IdentityMismatch {
            expected: expected_pk.to_owned(),
            actual: record.writer_pubkey_hex.clone(),
        });
    }
    let nonce = decode_base64(&record.nonce_b64)
        .map_err(|e| CoordError::InvalidInput(format!("invalid nonce_b64: {e}")))?;
    let aad = sealed_dir_v2_aad(
        blinded_key,
        record.epoch,
        record.expires_at_ms,
        &record.writer_pubkey_hex,
    );
    let padded = ChaCha20Poly1305Cipher.decrypt(encryption_key, &nonce, &aad, &ciphertext)?;
    unpad_sealed_dir_plaintext(&padded)
}

#[derive(Debug, Clone)]
struct TrackedSealedDirState {
    writer_pubkey_hex: String,
    last_epoch: u64,
    epoch_digests: BTreeMap<u64, String>,
}

/// Client-side monotonic epoch and cross-coordinator anti-equivocation tracker for Sealed
/// Directory v2 records (ADR 0029).
#[derive(Debug, Default, Clone)]
pub struct SealedDirectoryTracker {
    seen: BTreeMap<String, TrackedSealedDirState>,
}

impl SealedDirectoryTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_seen_epoch(&self, blinded_key: &str) -> Option<u64> {
        self.seen.get(blinded_key).map(|s| s.last_epoch)
    }

    pub fn pinned_writer_pubkey(&self, blinded_key: &str) -> Option<&str> {
        self.seen
            .get(blinded_key)
            .map(|s| s.writer_pubkey_hex.as_str())
    }

    /// Check writer identity pinning and same-`epoch` digest equivocation against previously
    /// recorded records without rejecting a lagging coordinator (`epoch < last_seen`).
    pub fn check_equivocation_only(
        &self,
        blinded_key: &str,
        record: &SealedDirectoryRecord,
        digest: &str,
    ) -> CoordResult<()> {
        if let Some(state) = self.seen.get(blinded_key) {
            if !constant_time_eq(
                state.writer_pubkey_hex.as_bytes(),
                record.writer_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::IdentityMismatch {
                    expected: state.writer_pubkey_hex.clone(),
                    actual: record.writer_pubkey_hex.clone(),
                });
            }
            if let Some(existing_digest) = state.epoch_digests.get(&record.epoch)
                && existing_digest != digest
            {
                return Err(CoordError::EquivocationDetected {
                    sender_node_id: blinded_key.to_owned(),
                    causal_seq: record.epoch,
                    existing_head_hash: existing_digest.clone(),
                    conflicting_head_hash: digest.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Verify a [`SealedDirectoryRecord`] (outer signature, expiry, pinned writer pubkey),
    /// reject rollbacks (`epoch < last_seen`) AND reject cross-coordinator equivocation
    /// (conflicting digest at the same `epoch`) fail-closed.
    pub fn verify_and_record(
        &mut self,
        blinded_key: &str,
        record: &SealedDirectoryRecord,
        expected_writer_pubkey_hex: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<()> {
        let max_ct = *SEALED_DIR_V2_CIPHERTEXT_BUCKETS.last().unwrap_or(&8192);
        record.verify_outer(blinded_key, now_ms, max_ct)?;
        if let Some(expected_pk) = expected_writer_pubkey_hex
            && !constant_time_eq(record.writer_pubkey_hex.as_bytes(), expected_pk.as_bytes())
        {
            return Err(CoordError::IdentityMismatch {
                expected: expected_pk.to_owned(),
                actual: record.writer_pubkey_hex.clone(),
            });
        }
        let digest = record.record_digest_hex(blinded_key)?;

        if let Some(state) = self.seen.get_mut(blinded_key) {
            if !constant_time_eq(
                state.writer_pubkey_hex.as_bytes(),
                record.writer_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::IdentityMismatch {
                    expected: state.writer_pubkey_hex.clone(),
                    actual: record.writer_pubkey_hex.clone(),
                });
            }
            if let Some(existing_digest) = state.epoch_digests.get(&record.epoch) {
                if existing_digest != &digest {
                    return Err(CoordError::EquivocationDetected {
                        sender_node_id: blinded_key.to_owned(),
                        causal_seq: record.epoch,
                        existing_head_hash: existing_digest.clone(),
                        conflicting_head_hash: digest,
                    });
                }
                return Ok(());
            }
            if record.epoch < state.last_epoch {
                return Err(CoordError::EpochRollback {
                    peer_id: blinded_key.to_owned(),
                    last_seen: state.last_epoch,
                    received: record.epoch,
                });
            }
            state.last_epoch = state.last_epoch.max(record.epoch);
            state.epoch_digests.insert(record.epoch, digest);
            return Ok(());
        }

        let mut epoch_digests = BTreeMap::new();
        epoch_digests.insert(record.epoch, digest);
        self.seen.insert(
            blinded_key.to_owned(),
            TrackedSealedDirState {
                writer_pubkey_hex: record.writer_pubkey_hex.clone(),
                last_epoch: record.epoch,
                epoch_digests,
            },
        );
        Ok(())
    }
}

/// Server-side bounded blinded directory store (v1 signed announcements + Sealed Directory v2).
#[derive(Debug)]
pub struct DirectoryStore {
    limits: DirectoryLimits,
    entries: BTreeMap<String, StoredDirectoryEntry>,
    v2_entries: BTreeMap<String, StoredSealedDirectoryEntry>,
}

#[derive(Debug, Clone)]
struct StoredDirectoryEntry {
    announcement: NodeAnnouncement,
    stored_at_ms: u64,
    effective_expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct StoredSealedDirectoryEntry {
    record: SealedDirectoryRecord,
    effective_expires_at_ms: u64,
}

impl DirectoryStore {
    pub fn new(limits: DirectoryLimits) -> Self {
        Self {
            limits,
            entries: BTreeMap::new(),
            v2_entries: BTreeMap::new(),
        }
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.entries
            .retain(|_, entry| entry.effective_expires_at_ms > now_ms);
        self.v2_entries
            .retain(|_, entry| entry.effective_expires_at_ms > now_ms);
    }

    /// Store or update a v1 [`NodeAnnouncement`] under `blinded_key`, verifying its Ed25519
    /// signature and pinning the first writer's `node_pubkey_hex` in constant time so a third
    /// party knowing `blinded_key` can NEVER overwrite a legitimate node's entry (ADR 0029).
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
        // Fail-closed cryptographic verification of signature, epoch >= 1, expiry, and 64-hex binding.
        let target_id = announcement.node_id.clone();
        announcement.verify(&target_id, None, now_ms)?;

        self.prune_expired(now_ms);
        if let Some(existing) = self.entries.get(blinded_key) {
            if !constant_time_eq(
                existing.announcement.node_pubkey_hex.as_bytes(),
                announcement.node_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::Unauthorized(
                    "directory entry owner pubkey mismatch; overwrite refused".to_owned(),
                ));
            }
            if announcement.epoch < existing.announcement.epoch {
                return Err(CoordError::EpochRollback {
                    peer_id: blinded_key.to_owned(),
                    last_seen: existing.announcement.epoch,
                    received: announcement.epoch,
                });
            }
        }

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

    /// Store or update a Sealed Directory v2 record (`PUT /v1/dir/v2/{blinded_key}`), enforcing
    /// valid signature, bounded ciphertext, constant-time `writer_pubkey_hex` ownership pinning,
    /// and strictly monotonic `epoch > existing.epoch` on updates (ADR 0029).
    pub fn put_v2(
        &mut self,
        blinded_key: &str,
        record: SealedDirectoryRecord,
        now_ms: u64,
    ) -> CoordResult<()> {
        record.verify_outer(blinded_key, now_ms, self.limits.max_sealed_ciphertext_bytes)?;
        self.prune_expired(now_ms);

        if let Some(existing) = self.v2_entries.get(blinded_key) {
            if !constant_time_eq(
                existing.record.writer_pubkey_hex.as_bytes(),
                record.writer_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::Unauthorized(
                    "sealed directory v2 writer_pubkey_hex mismatch; overwrite refused".to_owned(),
                ));
            }
            if record.epoch <= existing.record.epoch {
                return Err(CoordError::EpochRollback {
                    peer_id: blinded_key.to_owned(),
                    last_seen: existing.record.epoch,
                    received: record.epoch,
                });
            }
        } else if self.v2_entries.len() >= self.limits.max_entries {
            return Err(CoordError::QuotaExceeded(
                "sealed directory v2 max_entries quota reached".to_owned(),
            ));
        }

        let max_expiry = now_ms.saturating_add(self.limits.max_ttl_ms);
        let effective_expires_at_ms = record.expires_at_ms.min(max_expiry);
        self.v2_entries.insert(
            blinded_key.to_owned(),
            StoredSealedDirectoryEntry {
                record,
                effective_expires_at_ms,
            },
        );
        Ok(())
    }

    /// Fetch an unexpired Sealed Directory v2 record (`GET /v1/dir/v2/{blinded_key}`).
    pub fn get_v2(&mut self, blinded_key: &str, now_ms: u64) -> CoordResult<SealedDirectoryRecord> {
        validate_blinded_key(blinded_key)?;
        if let Some(entry) = self.v2_entries.get(blinded_key) {
            if entry.effective_expires_at_ms > now_ms {
                return Ok(entry.record.clone());
            }
            self.v2_entries.remove(blinded_key);
        }
        Err(CoordError::NotFound)
    }

    /// Batch-fetch up to [`MAX_DIR_BATCH_KEYS`] (32) unexpired Sealed Directory v2 records in
    /// 1 RTT (`POST /v1/dir/v2/batch`).
    pub fn batch_get_v2(
        &mut self,
        keys: &[String],
        now_ms: u64,
    ) -> CoordResult<BatchDirectoryResponse> {
        if keys.len() > MAX_DIR_BATCH_KEYS {
            return Err(CoordError::InvalidInput(format!(
                "batch directory lookup exceeds MAX_DIR_BATCH_KEYS ({MAX_DIR_BATCH_KEYS})"
            )));
        }
        for key in keys {
            validate_blinded_key(key)?;
        }
        self.prune_expired(now_ms);
        let mut records = BTreeMap::new();
        for key in keys {
            if let Some(entry) = self.v2_entries.get(key)
                && entry.effective_expires_at_ms > now_ms
            {
                records.insert(key.clone(), entry.record.clone());
            }
        }
        Ok(BatchDirectoryResponse { records })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn v2_len(&self) -> usize {
        self.v2_entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.v2_entries.is_empty()
    }
}
