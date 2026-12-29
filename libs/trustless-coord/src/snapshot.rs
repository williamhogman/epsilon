//! Instant cold-open encrypted `SnapshotSlot + DeltaTail` store (ADR 0029).
//!
//! Domain-agnostic, zero-SQLite, availability-only blind state slots:
//! - Each slot holds 1 pinned `base_snapshot` (`<= 128 KiB` default) + a bounded causal
//!   `delta_tail` (up to `32` deltas, `<= 128 KiB` total), guarded by a pinned SHA-256
//!   slot claim token (`X-Epsilon-Slot-Claim`) and pinned Ed25519 `writer_pubkey_hex`.
//! - `PUT /v1/state/{slot_id}/snapshot` atomically replaces `base_snapshot` and compacts all
//!   deltas with `causal_seq <= base.causal_seq`.
//! - `POST /v1/state/{slot_id}/delta` enforces strict causal chaining (`causal_seq == latest + 1`
//!   and `prev_head_hash_hex == latest.head_hash_hex`).
//! - `GET /v1/state/{slot_id}?after_seq=<N>` returns `{ base_snapshot, deltas }` in ONE HTTP
//!   response (or `304 Not Modified` when `If-None-Match` matches the latest `head_hash_hex`).
//! - `GET /v1/state/{slot_id}/head` returns the self-verifying signed [`SnapshotHead`] for
//!   lightweight `[coordA, coordB]` cross-coordinator anti-equivocation.
//! - Optional persistence writes strictly per-slot atomic files (`<dir>/snapshots/<slot_id>.json`,
//!   `0600` mode, `O_NOFOLLOW` / non-symlink canonical path validation, temp+fsync+rename).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mesh_crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, constant_time_eq, decode_base64, encode_base64, sha256,
    sha256_hex, validate_slot_id,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::brand::CoordBrandConfig;
use crate::config::SnapshotLimits;
use crate::error::{CoordError, CoordResult};

const SNAPSHOT_HEAD_DOMAIN: &[u8] = b"eps-snap-head-v1";
const SNAPSHOT_SIG_DOMAIN: &[u8] = b"eps-snap-sig-v1";
const SNAPSHOT_AAD_DOMAIN: &[u8] = b"eps-snap-aead-v1";
const SNAPSHOT_AEAD_TAG_LEN: usize = 16;

/// Fixed 4 KiB ciphertext bucket granularity for `SnapshotSlot` and `DeltaTail` records (ADR 0029).
pub const SNAPSHOT_PADDING_BUCKET_BYTES: usize = 4096;

/// Default HTTP header carrying the opaque SnapshotSlot write-claim token.
pub const HEADER_SLOT_CLAIM: &str = CoordBrandConfig::EPSILON_DEFAULT.header_slot_claim;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn push_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn is_64_lowercase_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Encrypted, writer-signed base snapshot or causal delta record stored in a `SnapshotSlot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSnapshotRecord {
    pub slot_id: String,
    pub causal_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_head_hash_hex: Option<String>,
    pub head_hash_hex: String,
    pub writer_pubkey_hex: String,
    pub expires_at_ms: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub sig_ed25519: String,
}

/// Compact self-verifying signed head returned by `GET /v1/state/{slot_id}/head` for
/// `[coordA, coordB]` cross-coordinator anti-equivocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotHead {
    pub slot_id: String,
    pub causal_seq: u64,
    pub head_hash_hex: String,
    pub writer_pubkey_hex: String,
    pub expires_at_ms: u64,
    pub sig_ed25519: String,
}

/// Single-RTT response payload for `GET /v1/state/{slot_id}?after_seq=<N>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotStateResponse {
    pub slot_id: String,
    pub head: SnapshotHead,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot: Option<SealedSnapshotRecord>,
    #[serde(default)]
    pub deltas: Vec<SealedSnapshotRecord>,
}

/// Response payload returned by `PUT /v1/state/{slot_id}/snapshot` and `POST /v1/state/{slot_id}/delta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotWriteResponse {
    pub slot_id: String,
    pub causal_seq: u64,
    pub head_hash_hex: String,
    pub compacted_deltas: usize,
    pub expires_at_ms: u64,
}

/// Canonical domain-separated head hash committing to `(slot_id, causal_seq, prev_head_hash_hex,
/// writer_pubkey_hex, expires_at_ms, sha256(plaintext))`.
pub fn compute_snapshot_head_hash_hex(
    slot_id: &str,
    causal_seq: u64,
    prev_head_hash_hex: Option<&str>,
    writer_pubkey_hex: &str,
    expires_at_ms: u64,
    plaintext: &[u8],
) -> String {
    let pt_digest = sha256(plaintext);
    let mut preimage = Vec::with_capacity(256 + slot_id.len());
    push_len(&mut preimage, SNAPSHOT_HEAD_DOMAIN);
    push_len(&mut preimage, slot_id.as_bytes());
    preimage.extend_from_slice(&causal_seq.to_be_bytes());
    push_len(&mut preimage, prev_head_hash_hex.unwrap_or("").as_bytes());
    push_len(&mut preimage, writer_pubkey_hex.as_bytes());
    preimage.extend_from_slice(&expires_at_ms.to_be_bytes());
    push_len(&mut preimage, &pt_digest);
    sha256_hex(&preimage)
}

/// Canonical domain-separated bytes signed by both [`SealedSnapshotRecord::sig_ed25519`] and
/// [`SnapshotHead::sig_ed25519`].
pub fn canonical_snapshot_sig_bytes(
    slot_id: &str,
    causal_seq: u64,
    head_hash_hex: &str,
    writer_pubkey_hex: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + slot_id.len());
    push_len(&mut out, SNAPSHOT_SIG_DOMAIN);
    push_len(&mut out, slot_id.as_bytes());
    out.extend_from_slice(&causal_seq.to_be_bytes());
    push_len(&mut out, head_hash_hex.as_bytes());
    push_len(&mut out, writer_pubkey_hex.as_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out
}

/// Canonical AEAD Associated Data binding `(slot_id, causal_seq, expires_at_ms, head_hash_hex)`.
pub fn snapshot_aead_aad(
    slot_id: &str,
    causal_seq: u64,
    expires_at_ms: u64,
    head_hash_hex: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(192 + slot_id.len());
    push_len(&mut aad, SNAPSHOT_AAD_DOMAIN);
    push_len(&mut aad, slot_id.as_bytes());
    aad.extend_from_slice(&causal_seq.to_be_bytes());
    aad.extend_from_slice(&expires_at_ms.to_be_bytes());
    push_len(&mut aad, head_hash_hex.as_bytes());
    aad
}

fn pad_snapshot_plaintext(plaintext: &[u8], max_ciphertext_bytes: usize) -> CoordResult<Vec<u8>> {
    let needed_ct = 4usize
        .saturating_add(plaintext.len())
        .saturating_add(SNAPSHOT_AEAD_TAG_LEN);
    let bucket_count = needed_ct.div_ceil(SNAPSHOT_PADDING_BUCKET_BYTES).max(1);
    let target_ct_len = bucket_count.saturating_mul(SNAPSHOT_PADDING_BUCKET_BYTES);
    if target_ct_len > max_ciphertext_bytes {
        return Err(CoordError::PayloadTooLarge);
    }
    let target_pt_len = target_ct_len - SNAPSHOT_AEAD_TAG_LEN;
    let mut padded = vec![0u8; target_pt_len];
    padded[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(padded)
}

fn unpad_snapshot_plaintext(padded: &[u8]) -> CoordResult<Vec<u8>> {
    let wire_ct_len = padded.len().saturating_add(SNAPSHOT_AEAD_TAG_LEN);
    if padded.len() < 4 || !wire_ct_len.is_multiple_of(SNAPSHOT_PADDING_BUCKET_BYTES) {
        return Err(CoordError::InvalidInput(
            "decrypted snapshot plaintext does not match 4 KiB bucket alignment".to_owned(),
        ));
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4usize.saturating_add(len) > padded.len() {
        return Err(CoordError::InvalidInput(
            "decrypted snapshot plaintext length prefix out of bounds".to_owned(),
        ));
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(CoordError::InvalidInput(
            "decrypted snapshot plaintext contains non-zero padding bytes".to_owned(),
        ));
    }
    Ok(padded[4..4 + len].to_vec())
}

impl SnapshotHead {
    /// Verify this signed head's format, optional pinned writer pubkey, expiry, and Ed25519
    /// signature fail-closed.
    pub fn verify(
        &self,
        expected_slot_id: &str,
        expected_writer_pubkey_hex: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<()> {
        validate_slot_id(&self.slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        if self.slot_id != expected_slot_id {
            return Err(CoordError::IdentityMismatch {
                expected: expected_slot_id.to_owned(),
                actual: self.slot_id.clone(),
            });
        }
        if self.causal_seq == 0 {
            return Err(CoordError::CausalChainBroken(
                "snapshot causal_seq must be >= 1".to_owned(),
            ));
        }
        if !is_64_lowercase_hex(&self.head_hash_hex) {
            return Err(CoordError::InvalidInput(
                "snapshot head_hash_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        if !is_64_lowercase_hex(&self.writer_pubkey_hex) {
            return Err(CoordError::InvalidInput(
                "snapshot writer_pubkey_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        if let Some(expected_pk) = expected_writer_pubkey_hex
            && !constant_time_eq(self.writer_pubkey_hex.as_bytes(), expected_pk.as_bytes())
        {
            return Err(CoordError::IdentityMismatch {
                expected: expected_pk.to_owned(),
                actual: self.writer_pubkey_hex.clone(),
            });
        }
        if self.expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms: self.expires_at_ms,
                now_ms,
            });
        }
        let sig_bytes = canonical_snapshot_sig_bytes(
            &self.slot_id,
            self.causal_seq,
            &self.head_hash_hex,
            &self.writer_pubkey_hex,
            self.expires_at_ms,
        );
        if !Ed25519Verifier::verify_strict_hex(
            &self.writer_pubkey_hex,
            &sig_bytes,
            &self.sig_ed25519,
        ) {
            return Err(CoordError::InvalidSignature(
                "SnapshotHead Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

impl SealedSnapshotRecord {
    /// Extract the compact self-verifying [`SnapshotHead`] for this record.
    pub fn to_head(&self) -> SnapshotHead {
        SnapshotHead {
            slot_id: self.slot_id.clone(),
            causal_seq: self.causal_seq,
            head_hash_hex: self.head_hash_hex.clone(),
            writer_pubkey_hex: self.writer_pubkey_hex.clone(),
            expires_at_ms: self.expires_at_ms,
            sig_ed25519: self.sig_ed25519.clone(),
        }
    }

    /// Verify outer signature, expiry, slot binding, nonce/ciphertext bounds, and return decoded
    /// ciphertext bytes fail-closed.
    pub fn verify_outer(
        &self,
        expected_slot_id: &str,
        now_ms: u64,
        max_ciphertext_bytes: usize,
    ) -> CoordResult<Vec<u8>> {
        self.to_head().verify(expected_slot_id, None, now_ms)?;
        if let Some(ref prev) = self.prev_head_hash_hex
            && !is_64_lowercase_hex(prev)
        {
            return Err(CoordError::InvalidInput(
                "snapshot prev_head_hash_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        let nonce = decode_base64(&self.nonce_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid nonce_b64: {e}")))?;
        if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
            return Err(CoordError::InvalidInput(format!(
                "snapshot nonce must be {CHACHA20_POLY1305_NONCE_LEN} bytes, got {}",
                nonce.len()
            )));
        }
        let ciphertext = decode_base64(&self.ciphertext_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid ciphertext_b64: {e}")))?;
        if ciphertext.len() < SNAPSHOT_AEAD_TAG_LEN || ciphertext.len() > max_ciphertext_bytes {
            return Err(CoordError::PayloadTooLarge);
        }
        Ok(ciphertext)
    }
}

/// Pad `plaintext` to 4 KiB ciphertext buckets, AEAD-seal under `encryption_key` with AAD binding
/// `(slot_id, causal_seq, expires_at_ms, head_hash_hex)`, and sign with `writer_keypair`.
#[allow(clippy::too_many_arguments)]
pub fn seal_snapshot_record(
    slot_id: &str,
    causal_seq: u64,
    prev_head_hash_hex: Option<String>,
    expires_at_ms: u64,
    writer_keypair: &Ed25519KeyPair,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    plaintext: &[u8],
    max_ciphertext_bytes: usize,
    rng: &mut impl RngCore,
) -> CoordResult<SealedSnapshotRecord> {
    validate_slot_id(slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
    if causal_seq == 0 {
        return Err(CoordError::InvalidInput(
            "snapshot causal_seq must be >= 1".to_owned(),
        ));
    }
    if let Some(ref prev) = prev_head_hash_hex
        && !is_64_lowercase_hex(prev)
    {
        return Err(CoordError::InvalidInput(
            "prev_head_hash_hex must be 64 lowercase hex".to_owned(),
        ));
    }

    let writer_pubkey_hex = writer_keypair.public_key_hex();
    let head_hash_hex = compute_snapshot_head_hash_hex(
        slot_id,
        causal_seq,
        prev_head_hash_hex.as_deref(),
        &writer_pubkey_hex,
        expires_at_ms,
        plaintext,
    );
    let padded = pad_snapshot_plaintext(plaintext, max_ciphertext_bytes)?;
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = snapshot_aead_aad(slot_id, causal_seq, expires_at_ms, &head_hash_hex);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(encryption_key, &nonce, &aad, &padded)?;
    let sig_bytes = canonical_snapshot_sig_bytes(
        slot_id,
        causal_seq,
        &head_hash_hex,
        &writer_pubkey_hex,
        expires_at_ms,
    );
    let sig_ed25519 = writer_keypair.sign_bytes(&sig_bytes);

    Ok(SealedSnapshotRecord {
        slot_id: slot_id.to_owned(),
        causal_seq,
        prev_head_hash_hex,
        head_hash_hex,
        writer_pubkey_hex,
        expires_at_ms,
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        sig_ed25519,
    })
}

/// Verify signature, writer pubkey pin, expiry, AEAD tag/AAD, 4 KiB padding, and recomputed
/// `head_hash_hex` binding of a [`SealedSnapshotRecord`] fail-closed.
pub fn open_snapshot_record(
    record: &SealedSnapshotRecord,
    expected_slot_id: &str,
    expected_writer_pubkey_hex: Option<&str>,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    max_ciphertext_bytes: usize,
    now_ms: u64,
) -> CoordResult<Vec<u8>> {
    let ciphertext = record.verify_outer(expected_slot_id, now_ms, max_ciphertext_bytes)?;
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
    let aad = snapshot_aead_aad(
        &record.slot_id,
        record.causal_seq,
        record.expires_at_ms,
        &record.head_hash_hex,
    );
    let padded = ChaCha20Poly1305Cipher.decrypt(encryption_key, &nonce, &aad, &ciphertext)?;
    let plaintext = unpad_snapshot_plaintext(&padded)?;

    let recomputed_head = compute_snapshot_head_hash_hex(
        &record.slot_id,
        record.causal_seq,
        record.prev_head_hash_hex.as_deref(),
        &record.writer_pubkey_hex,
        record.expires_at_ms,
        &plaintext,
    );
    if recomputed_head != record.head_hash_hex {
        return Err(CoordError::EquivocationDetected {
            sender_node_id: record.slot_id.clone(),
            causal_seq: record.causal_seq,
            existing_head_hash: record.head_hash_hex.clone(),
            conflicting_head_hash: recomputed_head,
        });
    }
    Ok(plaintext)
}

// ============================================================================
// Client-Side Anti-Rollback & Anti-Equivocation SnapshotHeadTracker
// ============================================================================

#[derive(Debug, Clone)]
struct TrackedSlotHead {
    writer_pubkey_hex: String,
    last_seen_seq: u64,
    seq_hashes: BTreeMap<u64, String>,
}

/// Client-side rollback & cross-coordinator equivocation detector for [`SnapshotHead`] (ADR 0029).
///
/// Fails closed on:
/// - `causal_seq < last_seen` ([`CoordError::EpochRollback`])
/// - conflicting `head_hash_hex` at the same `causal_seq` ([`CoordError::EquivocationDetected`])
/// - writer public key mismatch ([`CoordError::IdentityMismatch`])
#[derive(Debug, Default, Clone)]
pub struct SnapshotHeadTracker {
    slots: BTreeMap<String, TrackedSlotHead>,
}

impl SnapshotHeadTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_seen_seq(&self, slot_id: &str) -> Option<u64> {
        self.slots.get(slot_id).map(|s| s.last_seen_seq)
    }

    pub fn pinned_writer_pubkey(&self, slot_id: &str) -> Option<&str> {
        self.slots
            .get(slot_id)
            .map(|s| s.writer_pubkey_hex.as_str())
    }

    /// Check writer identity pinning and same-`causal_seq` hash equivocation against previously
    /// recorded heads without rejecting a lagging coordinator (`causal_seq < last_seen_seq`).
    pub fn check_equivocation_only(
        &self,
        head: &SnapshotHead,
        expected_slot_id: &str,
    ) -> CoordResult<()> {
        if let Some(tracked) = self.slots.get(expected_slot_id) {
            if !constant_time_eq(
                tracked.writer_pubkey_hex.as_bytes(),
                head.writer_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::IdentityMismatch {
                    expected: tracked.writer_pubkey_hex.clone(),
                    actual: head.writer_pubkey_hex.clone(),
                });
            }
            if let Some(existing_hash) = tracked.seq_hashes.get(&head.causal_seq)
                && existing_hash != &head.head_hash_hex
            {
                return Err(CoordError::EquivocationDetected {
                    sender_node_id: expected_slot_id.to_owned(),
                    causal_seq: head.causal_seq,
                    existing_head_hash: existing_hash.clone(),
                    conflicting_head_hash: head.head_hash_hex.clone(),
                });
            }
        }
        Ok(())
    }

    pub fn verify_and_record(
        &mut self,
        head: &SnapshotHead,
        expected_slot_id: &str,
        expected_writer_pubkey_hex: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<()> {
        head.verify(expected_slot_id, expected_writer_pubkey_hex, now_ms)?;
        if let Some(tracked) = self.slots.get_mut(expected_slot_id) {
            if !constant_time_eq(
                tracked.writer_pubkey_hex.as_bytes(),
                head.writer_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::IdentityMismatch {
                    expected: tracked.writer_pubkey_hex.clone(),
                    actual: head.writer_pubkey_hex.clone(),
                });
            }
            if let Some(existing_hash) = tracked.seq_hashes.get(&head.causal_seq) {
                if existing_hash != &head.head_hash_hex {
                    return Err(CoordError::EquivocationDetected {
                        sender_node_id: expected_slot_id.to_owned(),
                        causal_seq: head.causal_seq,
                        existing_head_hash: existing_hash.clone(),
                        conflicting_head_hash: head.head_hash_hex.clone(),
                    });
                }
                return Ok(());
            }
            if head.causal_seq < tracked.last_seen_seq {
                return Err(CoordError::EpochRollback {
                    peer_id: expected_slot_id.to_owned(),
                    last_seen: tracked.last_seen_seq,
                    received: head.causal_seq,
                });
            }
            tracked.last_seen_seq = tracked.last_seen_seq.max(head.causal_seq);
            tracked
                .seq_hashes
                .insert(head.causal_seq, head.head_hash_hex.clone());
            return Ok(());
        }

        let mut seq_hashes = BTreeMap::new();
        seq_hashes.insert(head.causal_seq, head.head_hash_hex.clone());
        self.slots.insert(
            expected_slot_id.to_owned(),
            TrackedSlotHead {
                writer_pubkey_hex: head.writer_pubkey_hex.clone(),
                last_seen_seq: head.causal_seq,
                seq_hashes,
            },
        );
        Ok(())
    }
}

// ============================================================================
// Server-Side Bounded SnapshotStore + Per-Slot Atomic File Persistence
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSnapshotSlotFile {
    version: u32,
    claim_hash_hex: String,
    writer_pubkey_hex: String,
    base_snapshot: SealedSnapshotRecord,
    deltas: Vec<SealedSnapshotRecord>,
}

#[derive(Debug, Clone)]
struct StoredSnapshotSlot {
    claim_hash: [u8; 32],
    writer_pubkey_hex: String,
    base_snapshot: SealedSnapshotRecord,
    deltas: Vec<SealedSnapshotRecord>,
    base_bytes: usize,
    delta_tail_bytes: usize,
}

impl StoredSnapshotSlot {
    fn total_bytes(&self) -> usize {
        self.base_bytes.saturating_add(self.delta_tail_bytes)
    }

    fn latest_record(&self) -> &SealedSnapshotRecord {
        self.deltas.last().unwrap_or(&self.base_snapshot)
    }

    fn latest_head(&self) -> SnapshotHead {
        self.latest_record().to_head()
    }
}

fn ensure_non_symlink_dir(path: &Path) -> CoordResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CoordError::InvalidInput(format!(
            "refusing to follow symlink directory '{}'",
            path.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(CoordError::InvalidInput(format!(
            "expected directory at '{}'",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CoordError::Io(e)),
    }
}

fn ensure_private_snapshots_dir(base_dir: &Path) -> CoordResult<PathBuf> {
    ensure_non_symlink_dir(base_dir)?;
    fs::create_dir_all(base_dir)?;
    let snap_dir = base_dir.join("snapshots");
    ensure_non_symlink_dir(&snap_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&snap_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(CoordError::Io(e)),
        }
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&snap_dir)?;
        dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&snap_dir)?;
    }
    Ok(fs::canonicalize(&snap_dir)?)
}

fn validated_slot_file_path(canonical_snap_dir: &Path, slot_id: &str) -> CoordResult<PathBuf> {
    validate_slot_id(slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
    let file_name = format!("{slot_id}.json");
    if file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
        return Err(CoordError::InvalidInput(
            "unsafe snapshot slot filename".to_owned(),
        ));
    }
    let path = canonical_snap_dir.join(file_name);
    if path.parent() != Some(canonical_snap_dir) {
        return Err(CoordError::InvalidInput(
            "snapshot path escaped canonical snapshots directory".to_owned(),
        ));
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CoordError::InvalidInput(format!(
                "refusing symlink snapshot file '{}'",
                path.display()
            )));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(CoordError::InvalidInput(format!(
                "refusing non-regular snapshot file '{}'",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(CoordError::Io(e)),
    }
    Ok(path)
}

fn write_slot_file_atomic(
    canonical_snap_dir: &Path,
    slot_id: &str,
    bytes: &[u8],
) -> CoordResult<()> {
    let target = validated_slot_file_path(canonical_snap_dir, slot_id)?;
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canonical_snap_dir.join(format!(".{slot_id}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let write_res: CoordResult<()> = (|| {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoordError::Io(err));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(dir_fd) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(canonical_snap_dir)
        {
            let _ = dir_fd.sync_all();
        }
    }
    Ok(())
}

fn read_slot_file_no_follow(path: &Path, max_bytes: usize) -> CoordResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoordError::InvalidInput(format!(
            "refusing non-regular or symlink snapshot file '{}'",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    let mut buf = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CoordError::PayloadTooLarge);
    }
    Ok(buf)
}

pub(crate) fn normalize_etag(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_weak = trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed);
    without_weak
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(without_weak)
}

/// Server-side bounded `SnapshotSlot + DeltaTail` store (ADR 0029).
#[derive(Debug)]
pub struct SnapshotStore {
    limits: SnapshotLimits,
    canonical_snap_dir: Option<PathBuf>,
    slots: BTreeMap<String, StoredSnapshotSlot>,
    total_bytes: usize,
}

impl SnapshotStore {
    /// Open a new bounded [`SnapshotStore`], loading any unexpired per-slot JSON files from
    /// `<storage_dir>/snapshots/<slot_id>.json` when `storage_dir` is provided.
    pub fn open(
        limits: SnapshotLimits,
        storage_dir: Option<PathBuf>,
        now_ms: u64,
    ) -> CoordResult<Self> {
        limits.validate()?;
        let canonical_snap_dir = match storage_dir {
            Some(dir) => Some(ensure_private_snapshots_dir(&dir)?),
            None => None,
        };
        let mut store = Self {
            limits,
            canonical_snap_dir,
            slots: BTreeMap::new(),
            total_bytes: 0,
        };
        if let Some(ref snap_dir) = store.canonical_snap_dir.clone() {
            store.load_all_slots(snap_dir, now_ms)?;
        }
        Ok(store)
    }

    fn load_all_slots(&mut self, snap_dir: &Path, now_ms: u64) -> CoordResult<()> {
        let max_file_bytes = self
            .limits
            .max_base_snapshot_bytes
            .saturating_add(self.limits.max_delta_tail_bytes)
            .saturating_mul(2)
            .saturating_add(64 * 1024);
        for entry in fs::read_dir(snap_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let slot_id = &name[..name.len() - ".json".len()];
            if validate_slot_id(slot_id).is_err() {
                continue;
            }
            let bytes = read_slot_file_no_follow(&path, max_file_bytes)?;
            let persisted: PersistedSnapshotSlotFile =
                serde_json::from_slice(&bytes).map_err(|e| {
                    CoordError::Serialization(format!("corrupt snapshot slot file: {e}"))
                })?;
            if persisted.version != 1 {
                continue;
            }
            let claim_vec = hex::decode(&persisted.claim_hash_hex).map_err(|e| {
                CoordError::Serialization(format!("invalid snapshot claim_hash_hex: {e}"))
            })?;
            if claim_vec.len() != 32 {
                continue;
            }
            let mut claim_hash = [0u8; 32];
            claim_hash.copy_from_slice(&claim_vec);

            let Ok(base_ct) = persisted.base_snapshot.verify_outer(
                slot_id,
                now_ms,
                self.limits.max_base_snapshot_bytes,
            ) else {
                // Expired or invalid persisted slot — clean up cleanly.
                let _ = fs::remove_file(&path);
                continue;
            };
            let mut deltas = Vec::new();
            let mut delta_tail_bytes = 0usize;
            let mut expected_seq = persisted.base_snapshot.causal_seq.saturating_add(1);
            let mut expected_prev = persisted.base_snapshot.head_hash_hex.clone();
            for d in persisted.deltas {
                if d.causal_seq == expected_seq
                    && d.prev_head_hash_hex.as_deref() == Some(expected_prev.as_str())
                    && let Ok(ct) =
                        d.verify_outer(slot_id, now_ms, self.limits.max_delta_tail_bytes)
                {
                    delta_tail_bytes = delta_tail_bytes.saturating_add(ct.len());
                    expected_seq = d.causal_seq.saturating_add(1);
                    expected_prev = d.head_hash_hex.clone();
                    deltas.push(d);
                } else {
                    // Stop at the first expired or broken-chain delta so base + deltas + head
                    // remain strictly contiguous and unexpired.
                    break;
                }
            }
            let slot = StoredSnapshotSlot {
                claim_hash,
                writer_pubkey_hex: persisted.writer_pubkey_hex,
                base_snapshot: persisted.base_snapshot,
                deltas,
                base_bytes: base_ct.len(),
                delta_tail_bytes,
            };
            if self.slots.len() < self.limits.max_slots
                && self.total_bytes.saturating_add(slot.total_bytes())
                    <= self.limits.max_total_bytes
            {
                self.total_bytes = self.total_bytes.saturating_add(slot.total_bytes());
                self.slots.insert(slot_id.to_owned(), slot);
            }
        }
        Ok(())
    }

    fn persist_slot(&self, slot_id: &str) -> CoordResult<()> {
        let Some(ref snap_dir) = self.canonical_snap_dir else {
            return Ok(());
        };
        let Some(slot) = self.slots.get(slot_id) else {
            return Ok(());
        };
        let persisted = PersistedSnapshotSlotFile {
            version: 1,
            claim_hash_hex: hex::encode(slot.claim_hash),
            writer_pubkey_hex: slot.writer_pubkey_hex.clone(),
            base_snapshot: slot.base_snapshot.clone(),
            deltas: slot.deltas.clone(),
        };
        let encoded =
            serde_json::to_vec(&persisted).map_err(|e| CoordError::Serialization(e.to_string()))?;
        write_slot_file_atomic(snap_dir, slot_id, &encoded)
    }

    fn remove_slot_file(&self, slot_id: &str) {
        if let Some(ref snap_dir) = self.canonical_snap_dir
            && let Ok(path) = validated_slot_file_path(snap_dir, slot_id)
        {
            let _ = fs::remove_file(path);
        }
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        let mut expired_slots = Vec::new();
        let mut trimmed_slots = Vec::new();
        for (slot_id, slot) in &mut self.slots {
            if slot.base_snapshot.expires_at_ms <= now_ms {
                expired_slots.push(slot_id.clone());
                continue;
            }
            if let Some(first_expired_idx) =
                slot.deltas.iter().position(|d| d.expires_at_ms <= now_ms)
            {
                let old_tail = slot.delta_tail_bytes;
                slot.deltas.truncate(first_expired_idx);
                let new_tail: usize = slot
                    .deltas
                    .iter()
                    .filter_map(|d| decode_base64(&d.ciphertext_b64).ok().map(|v| v.len()))
                    .sum();
                slot.delta_tail_bytes = new_tail;
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(old_tail)
                    .saturating_add(new_tail);
                trimmed_slots.push(slot_id.clone());
            }
        }
        for slot_id in expired_slots {
            if let Some(removed) = self.slots.remove(&slot_id) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.total_bytes());
                self.remove_slot_file(&slot_id);
            }
        }
        for slot_id in trimmed_slots {
            let _ = self.persist_slot(&slot_id);
        }
    }

    /// `PUT /v1/state/{slot_id}/snapshot` — requires valid `claim_hash`, valid Ed25519
    /// `writer_pubkey_hex` signature, and strictly monotonic `causal_seq > base.causal_seq`;
    /// atomically replaces `base_snapshot` and compacts all deltas with `causal_seq <= base.causal_seq`.
    pub fn put_snapshot(
        &mut self,
        slot_id: &str,
        claim_hash: [u8; 32],
        record: SealedSnapshotRecord,
        now_ms: u64,
    ) -> CoordResult<SnapshotWriteResponse> {
        let ct = record.verify_outer(slot_id, now_ms, self.limits.max_base_snapshot_bytes)?;
        let max_expiry = now_ms.saturating_add(self.limits.max_ttl_ms);
        if record.expires_at_ms > max_expiry {
            return Err(CoordError::QuotaExceeded(format!(
                "snapshot TTL exceeds coordinator max_ttl_ms ({} ms)",
                self.limits.max_ttl_ms
            )));
        }

        self.prune_expired(now_ms);
        let new_base_bytes = ct.len();

        if let Some(existing) = self.slots.get(slot_id) {
            if !constant_time_eq(&existing.claim_hash, &claim_hash) {
                return Err(CoordError::Unauthorized(
                    "snapshot slot claim token mismatch".to_owned(),
                ));
            }
            if !constant_time_eq(
                existing.writer_pubkey_hex.as_bytes(),
                record.writer_pubkey_hex.as_bytes(),
            ) {
                return Err(CoordError::Unauthorized(
                    "snapshot slot writer_pubkey_hex mismatch".to_owned(),
                ));
            }
            // Compaction MUST strictly advance past `latest_record().causal_seq` so a snapshot
            // PUT can never roll back over existing deltas or reuse a delta's `causal_seq`
            // (which would otherwise trigger false equivocation on readers).
            let latest_seq = existing.latest_record().causal_seq;
            if record.causal_seq <= latest_seq {
                return Err(CoordError::EpochRollback {
                    peer_id: slot_id.to_owned(),
                    last_seen: latest_seq,
                    received: record.causal_seq,
                });
            }

            let surviving: Vec<SealedSnapshotRecord> = Vec::new();
            let surviving_delta_bytes = 0usize;
            let compacted_deltas = existing.deltas.len();
            let old_slot_bytes = existing.total_bytes();
            let new_slot_bytes = new_base_bytes;
            if self
                .total_bytes
                .saturating_sub(old_slot_bytes)
                .saturating_add(new_slot_bytes)
                > self.limits.max_total_bytes
            {
                return Err(CoordError::QuotaExceeded(
                    "snapshot store max_total_bytes quota reached".to_owned(),
                ));
            }

            let resp = SnapshotWriteResponse {
                slot_id: slot_id.to_owned(),
                causal_seq: record.causal_seq,
                head_hash_hex: record.head_hash_hex.clone(),
                compacted_deltas,
                expires_at_ms: record.expires_at_ms,
            };

            let slot = self.slots.get_mut(slot_id).expect("slot checked");
            slot.base_snapshot = record;
            slot.deltas = surviving;
            slot.base_bytes = new_base_bytes;
            slot.delta_tail_bytes = surviving_delta_bytes;
            self.total_bytes = self
                .total_bytes
                .saturating_sub(old_slot_bytes)
                .saturating_add(new_slot_bytes);
            self.persist_slot(slot_id)?;
            return Ok(resp);
        }

        // New slot allocation.
        if self.slots.len() >= self.limits.max_slots {
            return Err(CoordError::QuotaExceeded(
                "snapshot store max_slots quota reached".to_owned(),
            ));
        }
        if self.total_bytes.saturating_add(new_base_bytes) > self.limits.max_total_bytes {
            return Err(CoordError::QuotaExceeded(
                "snapshot store max_total_bytes quota reached".to_owned(),
            ));
        }

        let resp = SnapshotWriteResponse {
            slot_id: slot_id.to_owned(),
            causal_seq: record.causal_seq,
            head_hash_hex: record.head_hash_hex.clone(),
            compacted_deltas: 0,
            expires_at_ms: record.expires_at_ms,
        };
        let writer_pubkey_hex = record.writer_pubkey_hex.clone();
        self.slots.insert(
            slot_id.to_owned(),
            StoredSnapshotSlot {
                claim_hash,
                writer_pubkey_hex,
                base_snapshot: record,
                deltas: Vec::new(),
                base_bytes: new_base_bytes,
                delta_tail_bytes: 0,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(new_base_bytes);
        self.persist_slot(slot_id)?;
        Ok(resp)
    }

    /// `POST /v1/state/{slot_id}/delta` — requires valid `claim_hash`, valid Ed25519
    /// `writer_pubkey_hex` signature, and strict causal chaining
    /// (`causal_seq == latest_seq + 1` and `prev_head_hash_hex == latest_head_hash`).
    pub fn push_delta(
        &mut self,
        slot_id: &str,
        claim_hash: [u8; 32],
        record: SealedSnapshotRecord,
        now_ms: u64,
    ) -> CoordResult<SnapshotWriteResponse> {
        let ct = record.verify_outer(slot_id, now_ms, self.limits.max_delta_tail_bytes)?;
        let max_expiry = now_ms.saturating_add(self.limits.max_ttl_ms);
        if record.expires_at_ms > max_expiry {
            return Err(CoordError::QuotaExceeded(format!(
                "delta TTL exceeds coordinator max_ttl_ms ({} ms)",
                self.limits.max_ttl_ms
            )));
        }
        self.prune_expired(now_ms);

        let delta_bytes = ct.len();
        let Some(existing) = self.slots.get(slot_id) else {
            return Err(CoordError::NotFound);
        };
        if !constant_time_eq(&existing.claim_hash, &claim_hash) {
            return Err(CoordError::Unauthorized(
                "snapshot slot claim token mismatch".to_owned(),
            ));
        }
        if !constant_time_eq(
            existing.writer_pubkey_hex.as_bytes(),
            record.writer_pubkey_hex.as_bytes(),
        ) {
            return Err(CoordError::Unauthorized(
                "snapshot slot writer_pubkey_hex mismatch".to_owned(),
            ));
        }

        let latest = existing.latest_record();
        let expected_seq = latest.causal_seq.saturating_add(1);
        if record.causal_seq != expected_seq {
            return Err(CoordError::CausalChainBroken(format!(
                "delta causal_seq {} must equal latest_seq + 1 ({expected_seq})",
                record.causal_seq
            )));
        }
        if record.prev_head_hash_hex.as_deref() != Some(latest.head_hash_hex.as_str()) {
            return Err(CoordError::CausalChainBroken(format!(
                "delta prev_head_hash_hex {:?} does not match latest head '{}'",
                record.prev_head_hash_hex, latest.head_hash_hex
            )));
        }
        if existing.deltas.len() >= self.limits.max_deltas_per_slot {
            return Err(CoordError::QuotaExceeded(format!(
                "snapshot delta_tail reached max_deltas_per_slot ({}); compact via PUT /snapshot",
                self.limits.max_deltas_per_slot
            )));
        }
        if existing.delta_tail_bytes.saturating_add(delta_bytes) > self.limits.max_delta_tail_bytes
        {
            return Err(CoordError::QuotaExceeded(
                "snapshot delta_tail reached max_delta_tail_bytes; compact via PUT /snapshot"
                    .to_owned(),
            ));
        }
        if self.total_bytes.saturating_add(delta_bytes) > self.limits.max_total_bytes {
            return Err(CoordError::QuotaExceeded(
                "snapshot store max_total_bytes quota reached".to_owned(),
            ));
        }

        let resp = SnapshotWriteResponse {
            slot_id: slot_id.to_owned(),
            causal_seq: record.causal_seq,
            head_hash_hex: record.head_hash_hex.clone(),
            compacted_deltas: 0,
            expires_at_ms: record.expires_at_ms,
        };
        let slot = self.slots.get_mut(slot_id).expect("slot checked");
        slot.deltas.push(record);
        slot.delta_tail_bytes = slot.delta_tail_bytes.saturating_add(delta_bytes);
        self.total_bytes = self.total_bytes.saturating_add(delta_bytes);
        self.persist_slot(slot_id)?;
        Ok(resp)
    }

    /// `GET /v1/state/{slot_id}?after_seq=<N>` with optional `If-None-Match`.
    ///
    /// Returns `Ok(None)` when `if_none_match` matches the current `head_hash_hex` (`304 Not Modified`),
    /// or `Ok(Some(SnapshotStateResponse))` containing `base_snapshot: None` when `after_seq >= base.causal_seq`
    /// and `base_snapshot: Some(base)` on cold open (`after_seq == 0`) or compacted gap.
    pub fn get_state(
        &mut self,
        slot_id: &str,
        after_seq: u64,
        if_none_match: Option<&str>,
        now_ms: u64,
    ) -> CoordResult<Option<SnapshotStateResponse>> {
        validate_slot_id(slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        self.prune_expired(now_ms);
        let Some(slot) = self.slots.get(slot_id) else {
            return Err(CoordError::NotFound);
        };
        let head = slot.latest_head();
        if let Some(inm) = if_none_match
            && normalize_etag(inm) == head.head_hash_hex
        {
            return Ok(None);
        }
        let (base_snapshot, deltas) = if after_seq >= slot.base_snapshot.causal_seq {
            let tail = slot
                .deltas
                .iter()
                .filter(|d| d.causal_seq > after_seq && d.expires_at_ms > now_ms)
                .cloned()
                .collect();
            (None, tail)
        } else {
            let tail = slot
                .deltas
                .iter()
                .filter(|d| {
                    d.causal_seq > slot.base_snapshot.causal_seq && d.expires_at_ms > now_ms
                })
                .cloned()
                .collect();
            (Some(slot.base_snapshot.clone()), tail)
        };
        Ok(Some(SnapshotStateResponse {
            slot_id: slot_id.to_owned(),
            head,
            base_snapshot,
            deltas,
        }))
    }

    /// `GET /v1/state/{slot_id}/head` — lightweight signed head for cross-coordinator verification.
    pub fn get_head(&mut self, slot_id: &str, now_ms: u64) -> CoordResult<SnapshotHead> {
        validate_slot_id(slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        self.prune_expired(now_ms);
        let Some(slot) = self.slots.get(slot_id) else {
            return Err(CoordError::NotFound);
        };
        Ok(slot.latest_head())
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}
