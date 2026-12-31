//! Generic Tier A blinded `STREAM`-chunked ephemeral blob store (`/v1/blobs/*`, ADR 0029).
//!
//! Security & operational invariants:
//! - Strictly isolated `BlobLimits` memory & storage pool (separate from `MailboxLimits` and
//!   `SnapshotLimits`).
//! - Strict 64-lowercase-hex `blob_slot_id` validation guarantees path traversal (`..`, `/`, `\`)
//!   is impossible.
//! - Claim-token ownership pinning: the first chunk stored for `blob_slot_id` pins SHA-256 of
//!   `X-<Brand>-Blob-Claim`; subsequent chunk writes and `DELETE /v1/blobs/{blob_slot_id}` MUST
//!   present a matching claim token verified in constant time.
//! - **Zero cross-tenant eviction:** strictly expired blobs are reclaimed first; if per-client
//!   (`max_blobs_per_client`, `max_bytes_per_client`) or global (`max_total_bytes`) quota is
//!   reached, fail closed with [`CoordError::QuotaExceeded`].
//! - Optional pure-filesystem persistence writes atomic per-chunk files at
//!   `<storage_dir>/blobs/<2-hex-prefix>/<blob_slot_id>/chunk_<index>.enc` (`0600`,
//!   temp + fsync + rename, zero SQLite).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mesh_crypto::{constant_time_eq, validate_blob_slot_id as validate_blob_slot_id_crypto};
use serde::{Deserialize, Serialize};

use crate::brand::CoordBrandConfig;
use crate::config::BlobLimits;
use crate::error::{CoordError, CoordResult};

/// Default HTTP header carrying the opaque blob ownership claim token.
pub const HEADER_BLOB_CLAIM: &str = CoordBrandConfig::EPSILON_DEFAULT.header_blob_claim;

static BLOB_ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Validate a strict 64-lowercase-hex blinded blob slot identifier (path-traversal-proof).
pub fn validate_blob_slot_id(blob_slot_id: &str) -> CoordResult<()> {
    validate_blob_slot_id_crypto(blob_slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))
}

/// Response body returned by `PUT /v1/blobs/{blob_slot_id}/chunks/{index}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutBlobChunkResponse {
    pub blob_slot_id: String,
    pub index: u32,
    pub stored_bytes: usize,
    pub total_chunks: u32,
    pub expires_at_ms: u64,
}

/// Response body returned by `DELETE /v1/blobs/{blob_slot_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteBlobResponse {
    pub blob_slot_id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedBlobMeta {
    version: u8,
    blob_slot_id: String,
    owner_client_key: String,
    claim_hash_hex: String,
    total_chunks: u32,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct StoredBlobEntry {
    blob_slot_id: String,
    owner_client_key: String,
    claim_hash: [u8; 32],
    total_chunks: u32,
    expires_at_ms: u64,
    chunks: BTreeMap<u32, Vec<u8>>,
    total_bytes: usize,
}

#[cfg(unix)]
fn set_mode_0600(file: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_mode_0600(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> CoordResult<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoordError::InvalidInput(format!(
            "blob storage directory '{}' must be a real directory, not a symlink",
            dir.display()
        )));
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(fs::canonicalize(dir)?)
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> CoordResult<PathBuf> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    Ok(fs::canonicalize(dir)?)
}

fn write_atomic_0600(dest: &Path, bytes: &[u8]) -> CoordResult<()> {
    let parent = dest.parent().ok_or_else(|| {
        CoordError::InvalidInput(format!("blob file '{}' missing parent dir", dest.display()))
    })?;
    let seq = BLOB_ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    set_mode_0600(&file)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, dest)?;
    Ok(())
}

fn read_file_no_follow(path: &Path, max_bytes: usize) -> CoordResult<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CoordError::InvalidInput(format!(
            "blob path '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CoordError::PayloadTooLarge);
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CoordError::PayloadTooLarge);
    }
    Ok(buf)
}

/// Server-side bounded, isolated, tenant-fair chunked blob store (`/v1/blobs/*`, ADR 0029).
#[derive(Debug)]
pub struct BlobStore {
    limits: BlobLimits,
    canonical_blobs_dir: Option<PathBuf>,
    blobs: BTreeMap<String, StoredBlobEntry>,
    client_blob_counts: BTreeMap<String, usize>,
    client_bytes: BTreeMap<String, usize>,
    total_bytes: usize,
}

impl BlobStore {
    /// Open a bounded [`BlobStore`], loading any unexpired chunks from
    /// `<storage_dir>/blobs/<2-hex-prefix>/<blob_slot_id>/` when `storage_dir` is configured.
    pub fn open(
        limits: BlobLimits,
        storage_dir: Option<PathBuf>,
        now_ms: u64,
    ) -> CoordResult<Self> {
        limits.validate()?;
        let canonical_blobs_dir = match storage_dir {
            Some(dir) => {
                let root = ensure_private_dir(&dir)?;
                Some(ensure_private_dir(&root.join("blobs"))?)
            }
            None => None,
        };
        let mut store = Self {
            limits,
            canonical_blobs_dir,
            blobs: BTreeMap::new(),
            client_blob_counts: BTreeMap::new(),
            client_bytes: BTreeMap::new(),
            total_bytes: 0,
        };
        if let Some(ref blobs_dir) = store.canonical_blobs_dir.clone() {
            store.load_all_from_disk(blobs_dir, now_ms)?;
        }
        Ok(store)
    }

    fn blob_dir(&self, blob_slot_id: &str) -> Option<PathBuf> {
        let base = self.canonical_blobs_dir.as_ref()?;
        Some(base.join(&blob_slot_id[..2]).join(blob_slot_id))
    }

    fn load_all_from_disk(&mut self, blobs_dir: &Path, now_ms: u64) -> CoordResult<()> {
        for prefix_entry in fs::read_dir(blobs_dir)? {
            let prefix_entry = prefix_entry?;
            let prefix_path = prefix_entry.path();
            if !prefix_path.is_dir() {
                continue;
            }
            let Some(prefix_name) = prefix_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if prefix_name.len() != 2
                || !prefix_name
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                continue;
            }
            for slot_entry in fs::read_dir(&prefix_path)? {
                let slot_entry = slot_entry?;
                let slot_path = slot_entry.path();
                if !slot_path.is_dir() {
                    continue;
                }
                let Some(slot_id) = slot_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if validate_blob_slot_id(slot_id).is_err() || &slot_id[..2] != prefix_name {
                    continue;
                }
                let meta_path = slot_path.join("meta.json");
                let meta_bytes = match read_file_no_follow(&meta_path, 8 * 1024) {
                    Ok(b) => b,
                    Err(_) => {
                        let _ = fs::remove_dir_all(&slot_path);
                        continue;
                    }
                };
                let Ok(meta) = serde_json::from_slice::<PersistedBlobMeta>(&meta_bytes) else {
                    let _ = fs::remove_dir_all(&slot_path);
                    continue;
                };
                if meta.version != 1
                    || meta.blob_slot_id != slot_id
                    || meta.expires_at_ms <= now_ms
                    || meta.total_chunks == 0
                    || meta.total_chunks > self.limits.max_chunks_per_blob
                {
                    let _ = fs::remove_dir_all(&slot_path);
                    continue;
                }
                let Ok(claim_vec) = hex::decode(&meta.claim_hash_hex) else {
                    let _ = fs::remove_dir_all(&slot_path);
                    continue;
                };
                if claim_vec.len() != 32 {
                    let _ = fs::remove_dir_all(&slot_path);
                    continue;
                }
                let mut claim_hash = [0u8; 32];
                claim_hash.copy_from_slice(&claim_vec);

                let mut chunks = BTreeMap::new();
                let mut entry_bytes = 0usize;
                for file_entry in fs::read_dir(&slot_path)? {
                    let file_entry = file_entry?;
                    let fpath = file_entry.path();
                    let Some(fname) = fpath.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let Some(idx_str) = fname
                        .strip_prefix("chunk_")
                        .and_then(|s| s.strip_suffix(".enc"))
                    else {
                        continue;
                    };
                    let Ok(idx) = idx_str.parse::<u32>() else {
                        continue;
                    };
                    if idx >= meta.total_chunks {
                        continue;
                    }
                    let Ok(chunk_bytes) = read_file_no_follow(&fpath, self.limits.max_chunk_bytes)
                    else {
                        continue;
                    };
                    entry_bytes = entry_bytes.saturating_add(chunk_bytes.len());
                    chunks.insert(idx, chunk_bytes);
                }

                // Enforce quotas on load too (skip if corrupt disk exceeds global cap).
                if self.total_bytes.saturating_add(entry_bytes) > self.limits.max_total_bytes {
                    continue;
                }
                self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
                *self
                    .client_blob_counts
                    .entry(meta.owner_client_key.clone())
                    .or_insert(0) += 1;
                *self
                    .client_bytes
                    .entry(meta.owner_client_key.clone())
                    .or_insert(0) += entry_bytes;
                self.blobs.insert(
                    slot_id.to_owned(),
                    StoredBlobEntry {
                        blob_slot_id: slot_id.to_owned(),
                        owner_client_key: meta.owner_client_key,
                        claim_hash,
                        total_chunks: meta.total_chunks,
                        expires_at_ms: meta.expires_at_ms,
                        chunks,
                        total_bytes: entry_bytes,
                    },
                );
            }
        }
        Ok(())
    }

    fn remove_blob_dir_on_disk(&self, blob_slot_id: &str) {
        if let Some(dir) = self.blob_dir(blob_slot_id) {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn remove_entry_accounting(&mut self, entry: &StoredBlobEntry) {
        self.total_bytes = self.total_bytes.saturating_sub(entry.total_bytes);
        if let Some(cnt) = self.client_blob_counts.get_mut(&entry.owner_client_key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.client_blob_counts.remove(&entry.owner_client_key);
            }
        }
        if let Some(cb) = self.client_bytes.get_mut(&entry.owner_client_key) {
            *cb = cb.saturating_sub(entry.total_bytes);
            if *cb == 0 {
                self.client_bytes.remove(&entry.owner_client_key);
            }
        }
        self.remove_blob_dir_on_disk(&entry.blob_slot_id);
    }

    /// Reclaim strictly expired blobs (`expires_at_ms <= now_ms`).
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let expired_ids: Vec<String> = self
            .blobs
            .iter()
            .filter(|(_, e)| e.expires_at_ms <= now_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired_ids.len();
        for id in expired_ids {
            if let Some(entry) = self.blobs.remove(&id) {
                self.remove_entry_accounting(&entry);
            }
        }
        count
    }

    /// Store one encrypted STREAM chunk at `(blob_slot_id, index)`.
    ///
    /// - Enforces strict 64-hex `blob_slot_id`, chunk bounds, `total_chunks`, and `max_ttl_ms`.
    /// - Pins `claim_hash` on first chunk; verifies `claim_hash` in constant time on subsequent
    ///   chunks (preventing hijack!).
    /// - Reclaims expired blobs first; NEVER evicts unexpired blobs (fails closed with
    ///   [`CoordError::QuotaExceeded`]).
    #[allow(clippy::too_many_arguments)]
    pub fn put_chunk(
        &mut self,
        client_key: &str,
        blob_slot_id: &str,
        index: u32,
        total_chunks: u32,
        expires_at_ms: u64,
        claim_hash: [u8; 32],
        chunk_bytes: &[u8],
        now_ms: u64,
    ) -> CoordResult<PutBlobChunkResponse> {
        validate_blob_slot_id(blob_slot_id)?;
        if total_chunks == 0 || total_chunks > self.limits.max_chunks_per_blob {
            return Err(CoordError::InvalidInput(format!(
                "blob total_chunks {total_chunks} must be in 1..={}",
                self.limits.max_chunks_per_blob
            )));
        }
        if index >= total_chunks {
            return Err(CoordError::InvalidInput(format!(
                "blob chunk index {index} out of range for total_chunks {total_chunks}"
            )));
        }
        if chunk_bytes.is_empty() || chunk_bytes.len() > self.limits.max_chunk_bytes {
            return Err(CoordError::PayloadTooLarge);
        }
        if expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms,
                now_ms,
            });
        }
        let max_expires = now_ms.saturating_add(self.limits.max_ttl_ms);
        if expires_at_ms > max_expires {
            return Err(CoordError::InvalidInput(format!(
                "blob expires_at_ms exceeds max TTL of {} ms",
                self.limits.max_ttl_ms
            )));
        }

        // Reclaim strictly expired blobs FIRST before checking quotas (zero cross-tenant eviction!).
        self.prune_expired(now_ms);

        let chunk_len = chunk_bytes.len();
        if let Some(existing) = self.blobs.get(blob_slot_id) {
            if !constant_time_eq(&existing.claim_hash, &claim_hash) {
                return Err(CoordError::Unauthorized(
                    "blob claim token does not match pinned owner".to_owned(),
                ));
            }
            if existing.total_chunks != total_chunks || existing.expires_at_ms != expires_at_ms {
                return Err(CoordError::InvalidInput(
                    "blob total_chunks and expires_at_ms must remain immutable across chunks"
                        .to_owned(),
                ));
            }
            let prev_chunk_len = existing.chunks.get(&index).map_or(0, Vec::len);
            let delta = chunk_len.saturating_sub(prev_chunk_len);
            let owner = existing.owner_client_key.clone();
            let cur_client_bytes = self.client_bytes.get(&owner).copied().unwrap_or(0);
            if cur_client_bytes.saturating_add(delta) > self.limits.max_bytes_per_client {
                return Err(CoordError::QuotaExceeded(format!(
                    "per-client blob byte quota ({} bytes) exceeded",
                    self.limits.max_bytes_per_client
                )));
            }
            if self.total_bytes.saturating_add(delta) > self.limits.max_total_bytes {
                return Err(CoordError::QuotaExceeded(format!(
                    "global blob byte quota ({} bytes) exceeded",
                    self.limits.max_total_bytes
                )));
            }

            // Persist chunk atomically before mutating memory so disk failure leaves state consistent.
            if let Some(dir) = self.blob_dir(blob_slot_id) {
                write_atomic_0600(&dir.join(format!("chunk_{index}.enc")), chunk_bytes)?;
            }

            let entry = self.blobs.get_mut(blob_slot_id).expect("existing blob");
            entry.chunks.insert(index, chunk_bytes.to_vec());
            entry.total_bytes = entry
                .total_bytes
                .saturating_sub(prev_chunk_len)
                .saturating_add(chunk_len);
            self.total_bytes = self
                .total_bytes
                .saturating_sub(prev_chunk_len)
                .saturating_add(chunk_len);
            if let Some(cb) = self.client_bytes.get_mut(&owner) {
                *cb = cb.saturating_sub(prev_chunk_len).saturating_add(chunk_len);
            }
        } else {
            let cur_blobs = self
                .client_blob_counts
                .get(client_key)
                .copied()
                .unwrap_or(0);
            if cur_blobs >= self.limits.max_blobs_per_client {
                return Err(CoordError::QuotaExceeded(format!(
                    "per-client max_blobs_per_client ({}) exceeded",
                    self.limits.max_blobs_per_client
                )));
            }
            let cur_client_bytes = self.client_bytes.get(client_key).copied().unwrap_or(0);
            if cur_client_bytes.saturating_add(chunk_len) > self.limits.max_bytes_per_client {
                return Err(CoordError::QuotaExceeded(format!(
                    "per-client blob byte quota ({} bytes) exceeded",
                    self.limits.max_bytes_per_client
                )));
            }
            if self.total_bytes.saturating_add(chunk_len) > self.limits.max_total_bytes {
                return Err(CoordError::QuotaExceeded(format!(
                    "global blob byte quota ({} bytes) exceeded",
                    self.limits.max_total_bytes
                )));
            }

            if let Some(dir) = self.blob_dir(blob_slot_id) {
                let prefix_dir = dir.parent().expect("prefix dir");
                let _ = ensure_private_dir(prefix_dir)?;
                let _ = ensure_private_dir(&dir)?;
                let meta = PersistedBlobMeta {
                    version: 1,
                    blob_slot_id: blob_slot_id.to_owned(),
                    owner_client_key: client_key.to_owned(),
                    claim_hash_hex: hex::encode(claim_hash),
                    total_chunks,
                    expires_at_ms,
                };
                let meta_json = serde_json::to_vec(&meta)
                    .map_err(|e| CoordError::Serialization(e.to_string()))?;
                write_atomic_0600(&dir.join("meta.json"), &meta_json)?;
                write_atomic_0600(&dir.join(format!("chunk_{index}.enc")), chunk_bytes)?;
            }

            let mut chunks = BTreeMap::new();
            chunks.insert(index, chunk_bytes.to_vec());
            self.blobs.insert(
                blob_slot_id.to_owned(),
                StoredBlobEntry {
                    blob_slot_id: blob_slot_id.to_owned(),
                    owner_client_key: client_key.to_owned(),
                    claim_hash,
                    total_chunks,
                    expires_at_ms,
                    chunks,
                    total_bytes: chunk_len,
                },
            );
            *self
                .client_blob_counts
                .entry(client_key.to_owned())
                .or_insert(0) += 1;
            *self.client_bytes.entry(client_key.to_owned()).or_insert(0) += chunk_len;
            self.total_bytes = self.total_bytes.saturating_add(chunk_len);
        }

        Ok(PutBlobChunkResponse {
            blob_slot_id: blob_slot_id.to_owned(),
            index,
            stored_bytes: chunk_len,
            total_chunks,
            expires_at_ms,
        })
    }

    /// Fetch one encrypted STREAM chunk at `(blob_slot_id, index)`.
    pub fn get_chunk(
        &mut self,
        blob_slot_id: &str,
        index: u32,
        now_ms: u64,
    ) -> CoordResult<Vec<u8>> {
        validate_blob_slot_id(blob_slot_id)?;
        self.prune_expired(now_ms);
        let entry = self.blobs.get(blob_slot_id).ok_or(CoordError::NotFound)?;
        entry
            .chunks
            .get(&index)
            .cloned()
            .ok_or(CoordError::NotFound)
    }

    /// Delete an entire staged blob and reclaim its quota + disk files, strictly verifying
    /// `claim_hash` in constant time.
    pub fn delete_blob(
        &mut self,
        blob_slot_id: &str,
        claim_hash: [u8; 32],
        now_ms: u64,
    ) -> CoordResult<DeleteBlobResponse> {
        validate_blob_slot_id(blob_slot_id)?;
        self.prune_expired(now_ms);
        let existing = self.blobs.get(blob_slot_id).ok_or(CoordError::NotFound)?;
        if !constant_time_eq(&existing.claim_hash, &claim_hash) {
            return Err(CoordError::Unauthorized(
                "blob claim token does not match pinned owner".to_owned(),
            ));
        }
        let removed = self.blobs.remove(blob_slot_id).expect("verified blob");
        self.remove_entry_accounting(&removed);
        Ok(DeleteBlobResponse {
            blob_slot_id: blob_slot_id.to_owned(),
            deleted: true,
        })
    }

    /// Inspect current total stored ciphertext bytes across all active blobs.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Inspect current active blob count.
    pub fn active_blob_count(&self) -> usize {
        self.blobs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_crypto::sha256;

    #[test]
    fn blob_store_enforces_path_traversal_claim_pinning_quota_isolation_and_disk_reload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let limits = BlobLimits {
            max_chunk_bytes: 1024,
            max_chunks_per_blob: 4,
            max_blobs_per_client: 1,
            max_bytes_per_client: 1024,
            max_total_bytes: 2048,
            max_ttl_ms: 60_000,
        };
        let mut store =
            BlobStore::open(limits.clone(), Some(tmp.path().to_path_buf()), 1_000).unwrap();

        let slot_a = "a".repeat(64);
        let slot_b = "b".repeat(64);
        let slot_c = "c".repeat(64);
        let claim_a = sha256(b"claim-tenant-a");
        let claim_evil = sha256(b"claim-attacker");
        let claim_b = sha256(b"claim-tenant-b");

        // 1. Path traversal slot IDs fail closed!
        for bad in ["../etc/passwd", "aa/bb", "A".repeat(64).as_str(), "short"] {
            assert!(
                store
                    .put_chunk("tenant-a", bad, 0, 1, 50_000, claim_a, b"cipher", 1_000)
                    .is_err()
            );
        }

        // 2. Tenant A writes chunk 0.
        store
            .put_chunk(
                "tenant-a",
                &slot_a,
                0,
                2,
                50_000,
                claim_a,
                &[1u8; 500],
                1_000,
            )
            .unwrap();

        // 3. Attacker cannot hijack chunk 1 or DELETE with wrong claim token!
        assert!(matches!(
            store.put_chunk(
                "evil",
                &slot_a,
                1,
                2,
                50_000,
                claim_evil,
                &[2u8; 100],
                1_000
            ),
            Err(CoordError::Unauthorized(_))
        ));
        assert!(matches!(
            store.delete_blob(&slot_a, claim_evil, 1_000),
            Err(CoordError::Unauthorized(_))
        ));

        // 4. Tenant A finishes chunk 1 with matching claim token.
        store
            .put_chunk(
                "tenant-a",
                &slot_a,
                1,
                2,
                50_000,
                claim_a,
                &[2u8; 500],
                1_000,
            )
            .unwrap();

        // 5. Tenant A quota exceeded (max_blobs_per_client=1) -> fails closed, does NOT evict!
        assert!(matches!(
            store.put_chunk(
                "tenant-a",
                &slot_c,
                0,
                1,
                50_000,
                claim_a,
                &[3u8; 100],
                1_000
            ),
            Err(CoordError::QuotaExceeded(_))
        ));

        // 6. Tenant B can still use its own quota (isolated from Tenant A).
        store
            .put_chunk(
                "tenant-b",
                &slot_b,
                0,
                1,
                50_000,
                claim_b,
                &[4u8; 1000],
                1_000,
            )
            .unwrap();

        // 7. Tenant C exceeds global max_total_bytes (2048) -> fails closed, NEVER evicts A or B!
        assert!(matches!(
            store.put_chunk(
                "tenant-c",
                &slot_c,
                0,
                1,
                50_000,
                claim_evil,
                &[5u8; 100],
                1_000
            ),
            Err(CoordError::QuotaExceeded(_))
        ));
        assert_eq!(store.get_chunk(&slot_a, 0, 1_000).unwrap(), vec![1u8; 500]);
        assert_eq!(store.get_chunk(&slot_b, 0, 1_000).unwrap(), vec![4u8; 1000]);

        // 8. Disk persistence survives restart with exact claim-token pinning!
        let mut reloaded = BlobStore::open(limits, Some(tmp.path().to_path_buf()), 2_000).unwrap();
        assert_eq!(
            reloaded.get_chunk(&slot_a, 1, 2_000).unwrap(),
            vec![2u8; 500]
        );
        assert!(matches!(
            reloaded.delete_blob(&slot_a, claim_evil, 2_000),
            Err(CoordError::Unauthorized(_))
        ));
        reloaded.delete_blob(&slot_a, claim_a, 2_000).unwrap();
        assert!(matches!(
            reloaded.get_chunk(&slot_a, 0, 2_000),
            Err(CoordError::NotFound)
        ));
    }
}
