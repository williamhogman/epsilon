//! Pure-filesystem L1 SHA-256 Content-Addressed Storage (CAS) under `<home>/blobs/`
//! with atomic `0600` temp+fsync+rename commits, incremental streaming uploads, true `O(slice)`
//! `O_NOFOLLOW` `seek` reads, quarantine isolation, and fail-closed two-phase mark-and-sweep GC.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_core::{
    Clock, SafeFileError, check_raster_image_dimensions, scan_content_for_secrets, sniff_media_type,
};
use epsilon_proto::{
    ArtifactBlobMeta, ArtifactGcReport, ArtifactProvenance, ArtifactPublishResponse,
    ArtifactPutBeginParams, ArtifactPutBeginResponse, ArtifactPutChunkParams,
    ArtifactPutChunkResponse, ArtifactReadSlice, ArtifactRef, ArtifactRetention,
    MAX_FILE_READ_LINE_BYTES, MAX_PRESENTATION_CHUNK_BYTES, ProjectSlug, ScopeId, SessionId,
    Sha256Digest, validate_artifact_filename, validate_media_type,
};
use safe_file::{
    IncrementalSha256, StreamingSecretScanner, extract_table_preview_from_bytes,
    read_lines_slice_from_file,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;

/// Default GC creation grace window (`"TBD, measure first"`, starter `15 min`).
pub const DEFAULT_GC_CREATION_GRACE_MS: u64 = 15 * 60 * 1000;

/// Default idle timeout before reaping abandoned `blobs/tmp/` files (`300_000 ms`).
pub const DEFAULT_UPLOAD_IDLE_TIMEOUT_MS: u64 = 300_000;

/// Maximum active concurrent streaming CAS uploads per daemon.
const MAX_CONCURRENT_BLOB_UPLOADS: usize = 64;

/// Maximum prefix bytes retained for authoritative MIME sniffing + JPEG SOF dimension check.
const HEADER_PREFIX_CAP_BYTES: usize = 64 * 1024;

/// Fail-closed error returned by [`BlobStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlobStoreError {
    #[error("artifact blob not found: {0}")]
    NotFound(String),
    #[error("invalid artifact input: {0}")]
    InvalidInput(String),
    #[error("SECRET_CONTENT_DETECTED: {category}")]
    SecretContentDetected { category: &'static str },
    #[error("artifact size {size_bytes} exceeds cap {max_bytes}")]
    TooLarge { size_bytes: u64, max_bytes: u64 },
    #[error("artifact sha256 mismatch: expected {expected}, actual {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("corrupt artifact blob {sha256}: {reason}")]
    CorruptBlob { sha256: String, reason: String },
    #[error("CORRUPT_LOG: {0}")]
    CorruptLog(String),
    #[error("blob store I/O error: {0}")]
    Io(String),
}

/// Successful CAS commit result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobPutResult {
    pub artifact: ArtifactRef,
    pub meta: ArtifactBlobMeta,
    pub deduplicated: bool,
}

/// Bounded slice read from an immutable CAS blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobSliceResult {
    pub meta: ArtifactBlobMeta,
    pub bytes: Vec<u8>,
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    pub total_lines: Option<u32>,
}

// ---------------------------------------------------------------------------
// Internal Persistence & Lock Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinLogEntry {
    op: String,
    sha256: String,
    ts_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<u64>,
}

struct ActiveUpload {
    tmp_path: PathBuf,
    file: Option<File>,
    filename: String,
    declared_media_type: Option<String>,
    total_bytes: Option<u64>,
    expected_sha256: Option<Sha256Digest>,
    retention: ArtifactRetention,
    provenance: ArtifactProvenance,
    bytes_written: u64,
    hasher: IncrementalSha256,
    scanner: StreamingSecretScanner,
    header_prefix: Vec<u8>,
    last_activity_ms: u64,
}

#[cfg(unix)]
struct FlockGuard {
    file: File,
}

#[cfg(unix)]
impl FlockGuard {
    fn lock_exclusive(path: &Path) -> Result<Self, BlobStoreError> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = opts.open(path).map_err(|err| {
            BlobStoreError::Io(format!("open gc lock '{}': {err}", path.display()))
        })?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(BlobStoreError::Io(format!(
                "flock exclusive '{}': {err}",
                path.display()
            )));
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn ensure_dir_0700(path: &Path) -> Result<(), BlobStoreError> {
    if path.exists() {
        let meta = fs::symlink_metadata(path)
            .map_err(|err| BlobStoreError::Io(format!("lstat dir '{}': {err}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BlobStoreError::Io(format!(
                "'{}' must be a real directory, not a symlink or file",
                path.display()
            )));
        }
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(path)
        .map_err(|err| BlobStoreError::Io(format!("create dir '{}': {err}", path.display())))?;
    Ok(())
}

fn sync_parent_dir(target: &Path) -> Result<(), BlobStoreError> {
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC);
        let dir = opts.open(parent).map_err(|err| {
            BlobStoreError::Io(format!(
                "open parent dir '{}' for fsync: {err}",
                parent.display()
            ))
        })?;
        dir.sync_all().map_err(|err| {
            BlobStoreError::Io(format!("fsync parent dir '{}': {err}", parent.display()))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

fn create_temp_file_0600(
    tmp_dir: &Path,
    prefix: &str,
    seq: u64,
) -> Result<(PathBuf, File), BlobStoreError> {
    ensure_dir_0700(tmp_dir)?;
    let tmp_path = tmp_dir.join(format!(".{prefix}-{}-{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = opts.open(&tmp_path).map_err(|err| {
        BlobStoreError::Io(format!("create temp file '{}': {err}", tmp_path.display()))
    })?;
    Ok((tmp_path, file))
}

fn atomic_write_file_0600(
    target: &Path,
    tmp_dir: &Path,
    seq: u64,
    data: &[u8],
) -> Result<(), BlobStoreError> {
    if let Some(parent) = target.parent() {
        ensure_dir_0700(parent)?;
    }
    let (tmp_path, mut file) = create_temp_file_0600(tmp_dir, "meta", seq)?;
    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobStoreError::Io(format!(
            "write temp file '{}': {err}",
            tmp_path.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobStoreError::Io(format!(
            "rename '{}' -> '{}': {err}",
            tmp_path.display(),
            target.display()
        )));
    }
    sync_parent_dir(target)?;
    Ok(())
}

fn append_pin_log_record(blobs_root: &Path, entry: &PinLogEntry) -> Result<(), BlobStoreError> {
    ensure_dir_0700(blobs_root)?;
    let pins_path = blobs_root.join("pins.jsonl");
    let mut line = serde_json::to_string(entry)
        .map_err(|err| BlobStoreError::Io(format!("serialize pin record: {err}")))?;
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = opts.open(&pins_path).map_err(|err| {
        BlobStoreError::Io(format!("open pins log '{}': {err}", pins_path.display()))
    })?;
    file.write_all(line.as_bytes()).map_err(|err| {
        BlobStoreError::Io(format!("append pins log '{}': {err}", pins_path.display()))
    })?;
    file.flush().map_err(|err| {
        BlobStoreError::Io(format!("flush pins log '{}': {err}", pins_path.display()))
    })?;
    file.sync_all().map_err(|err| {
        BlobStoreError::Io(format!("fsync pins log '{}': {err}", pins_path.display()))
    })?;
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    opts.open(path)
}

fn blob_fanout_paths(
    blobs_root: &Path,
    sha256: &Sha256Digest,
) -> Result<(PathBuf, PathBuf), BlobStoreError> {
    let (ab, cd) = sha256
        .fanout_prefix()
        .map_err(BlobStoreError::InvalidInput)?;
    let blob_path = blobs_root
        .join("sha256")
        .join(ab)
        .join(cd)
        .join(sha256.as_str());
    let meta_path = blobs_root
        .join("meta")
        .join(ab)
        .join(cd)
        .join(format!("{}.json", sha256.as_str()));
    Ok((blob_path, meta_path))
}

fn load_meta_sync(
    meta_path: &Path,
    expected_sha256: &Sha256Digest,
) -> Result<Option<ArtifactBlobMeta>, BlobStoreError> {
    let file = match open_regular_nofollow(meta_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(BlobStoreError::CorruptBlob {
                sha256: expected_sha256.to_string(),
                reason: format!("failed to open meta: {err}"),
            });
        }
    };
    let fmeta = file.metadata().map_err(|err| {
        BlobStoreError::Io(format!("fstat meta '{}': {err}", meta_path.display()))
    })?;
    if !fmeta.is_file() {
        return Err(BlobStoreError::CorruptBlob {
            sha256: expected_sha256.to_string(),
            reason: "meta path is not a regular file".to_owned(),
        });
    }
    let mut raw = Vec::new();
    file.take(1024 * 1024)
        .read_to_end(&mut raw)
        .map_err(|err| BlobStoreError::Io(format!("read meta '{}': {err}", meta_path.display())))?;
    let meta: ArtifactBlobMeta =
        serde_json::from_slice(&raw).map_err(|err| BlobStoreError::CorruptBlob {
            sha256: expected_sha256.to_string(),
            reason: format!("invalid meta JSON: {err}"),
        })?;
    meta.validate().map_err(|err| BlobStoreError::CorruptBlob {
        sha256: expected_sha256.to_string(),
        reason: format!("invalid meta fields: {err}"),
    })?;
    if &meta.sha256 != expected_sha256 {
        return Err(BlobStoreError::CorruptBlob {
            sha256: expected_sha256.to_string(),
            reason: format!("meta digest mismatch '{}'", meta.sha256),
        });
    }
    Ok(Some(meta))
}

fn quarantine_blob_sync(blobs_root: &Path, blob_path: &Path, sha256: &Sha256Digest, now_ms: u64) {
    let quarantine_dir = blobs_root.join("quarantine");
    if ensure_dir_0700(&quarantine_dir).is_err() {
        return;
    }
    let dest = quarantine_dir.join(format!("{}-{now_ms}.corrupt", sha256.as_str()));
    let _ = fs::rename(blob_path, &dest);
    let _ = sync_parent_dir(&dest);
}

fn build_artifact_ref(meta: &ArtifactBlobMeta) -> ArtifactRef {
    ArtifactRef {
        sha256: meta.sha256.clone(),
        size_bytes: meta.size_bytes,
        media_type: meta.detected_media_type.clone(),
        filename: meta.filename.clone(),
        origin_peer: meta.provenance.origin_peer.clone(),
        preview_sha256: meta.preview_sha256.clone(),
        preview_media_type: meta.preview_media_type.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_and_commit_temp_file_sync(
    blobs_root: &Path,
    tmp_path: PathBuf,
    mut file: File,
    filename: String,
    declared_media_type: Option<String>,
    size_bytes: u64,
    hasher: IncrementalSha256,
    header_prefix: Vec<u8>,
    expected_sha256: Option<Sha256Digest>,
    retention: ArtifactRetention,
    provenance: ArtifactProvenance,
    preview_sha256: Option<Sha256Digest>,
    preview_media_type: Option<String>,
    labels: BTreeMap<String, String>,
    now_ms: u64,
    meta_seq: u64,
) -> Result<BlobPutResult, BlobStoreError> {
    let digest_hex = hasher.finalize_hex();
    let digest = Sha256Digest::parse(digest_hex)
        .map_err(|err| BlobStoreError::Io(format!("computed invalid sha256: {err}")))?;

    if let Some(exp) = &expected_sha256
        && exp != &digest
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobStoreError::HashMismatch {
            expected: exp.to_string(),
            actual: digest.to_string(),
        });
    }

    if let Err(err) = check_raster_image_dimensions(&header_prefix) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobStoreError::InvalidInput(err.to_string()));
    }

    let sniff_window = &header_prefix[..header_prefix.len().min(8192)];
    let (detected_media_type, _is_binary) = sniff_media_type(&filename, sniff_window);
    let declared_media_type = declared_media_type.unwrap_or_else(|| detected_media_type.clone());

    let sync_res = (|| -> Result<(), std::io::Error> {
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = sync_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobStoreError::Io(format!(
            "sync temp blob '{}': {err}",
            tmp_path.display()
        )));
    }

    let (blob_path, meta_path) = blob_fanout_paths(blobs_root, &digest)?;
    if let Some(parent) = blob_path.parent() {
        ensure_dir_0700(parent)?;
    }
    if let Some(parent) = meta_path.parent() {
        ensure_dir_0700(parent)?;
    }

    // Deduplicate WITHOUT overwriting an existing inode: `hard_link` + `unlink` atomically fails
    // with `AlreadyExists` if the digest is already present, preserving the existing inode!
    let deduplicated = match fs::hard_link(&tmp_path, &blob_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            sync_parent_dir(&blob_path)?;
            false
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            true
        }
        Err(err) => {
            // Fallback to non-clobbering rename only if hard_link unsupported on filesystem.
            if blob_path.exists() {
                let _ = fs::remove_file(&tmp_path);
                true
            } else {
                fs::rename(&tmp_path, &blob_path).map_err(|ren_err| {
                    let _ = fs::remove_file(&tmp_path);
                    BlobStoreError::Io(format!(
                        "commit blob '{}' (link: {err}; rename: {ren_err})",
                        blob_path.display()
                    ))
                })?;
                sync_parent_dir(&blob_path)?;
                false
            }
        }
    };

    if deduplicated && let Ok(Some(mut existing_meta)) = load_meta_sync(&meta_path, &digest) {
        if let ArtifactRetention::Pinned { expires_at_ms } = retention {
            let rec = PinLogEntry {
                op: "pin".to_owned(),
                sha256: digest.to_string(),
                ts_ms: now_ms,
                expires_at_ms,
            };
            append_pin_log_record(blobs_root, &rec)?;
            existing_meta.retention = ArtifactRetention::Pinned { expires_at_ms };
            let meta_bytes = serde_json::to_vec_pretty(&existing_meta)
                .map_err(|err| BlobStoreError::Io(format!("serialize meta: {err}")))?;
            let tmp_dir = blobs_root.join("tmp");
            atomic_write_file_0600(&meta_path, &tmp_dir, meta_seq, &meta_bytes)?;
        }
        let artifact = build_artifact_ref(&existing_meta);
        return Ok(BlobPutResult {
            artifact,
            meta: existing_meta,
            deduplicated: true,
        });
    }

    let meta = ArtifactBlobMeta {
        sha256: digest.clone(),
        size_bytes,
        declared_media_type,
        detected_media_type,
        filename,
        created_at_ms: now_ms,
        retention: retention.clone(),
        provenance,
        chunk_hashes: Vec::new(),
        preview_sha256,
        preview_media_type,
        labels,
    };
    meta.validate().map_err(BlobStoreError::InvalidInput)?;

    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|err| BlobStoreError::Io(format!("serialize meta: {err}")))?;
    let tmp_dir = blobs_root.join("tmp");
    atomic_write_file_0600(&meta_path, &tmp_dir, meta_seq, &meta_bytes)?;

    if let ArtifactRetention::Pinned { expires_at_ms } = retention {
        let rec = PinLogEntry {
            op: "pin".to_owned(),
            sha256: digest.to_string(),
            ts_ms: now_ms,
            expires_at_ms,
        };
        append_pin_log_record(blobs_root, &rec)?;
    }

    let artifact = build_artifact_ref(&meta);
    Ok(BlobPutResult {
        artifact,
        meta,
        deduplicated,
    })
}

fn collect_digests_from_json_value(val: &Value, reachable: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            // 1. ImageAttachment::artifact_sha256
            if let Some(Value::String(s)) = map.get("artifact_sha256")
                && Sha256Digest::is_valid(s)
            {
                reachable.insert(s.clone());
            }
            // 2. ArtifactRef::preview_sha256
            if let Some(Value::String(s)) = map.get("preview_sha256")
                && Sha256Digest::is_valid(s)
            {
                reachable.insert(s.clone());
            }
            // 3. ArtifactRef::sha256 (either directly tagged `ref_kind == "artifact"`, or an
            //    ArtifactRef object inside `Hybrid::snapshot`, having `sha256` + `size_bytes` +
            //    `filename`).
            let is_artifact_ref = matches!(
                map.get("ref_kind").and_then(Value::as_str),
                Some("artifact")
            ) || (map.contains_key("size_bytes")
                && map.contains_key("filename")
                && map.contains_key("media_type"));
            if is_artifact_ref
                && let Some(Value::String(s)) = map.get("sha256")
                && Sha256Digest::is_valid(s)
            {
                reachable.insert(s.clone());
            }
            for v in map.values() {
                collect_digests_from_json_value(v, reachable);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_digests_from_json_value(item, reachable);
            }
        }
        _ => {}
    }
}

fn scan_jsonl_for_digests(
    path: &Path,
    reachable: &mut BTreeSet<String>,
) -> Result<(), BlobStoreError> {
    let content = fs::read_to_string(path).map_err(|err| {
        BlobStoreError::CorruptLog(format!("failed to read '{}': {err}", path.display()))
    })?;
    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line).map_err(|err| {
            BlobStoreError::CorruptLog(format!(
                "corrupt JSONL at '{}:{}': {err}",
                path.display(),
                idx + 1
            ))
        })?;
        collect_digests_from_json_value(&val, reachable);
    }
    Ok(())
}

fn scan_pins_log(
    pins_path: &Path,
) -> Result<BTreeMap<String, Option<Option<u64>>>, BlobStoreError> {
    let mut state: BTreeMap<String, Option<Option<u64>>> = BTreeMap::new();
    if !pins_path.exists() {
        return Ok(state);
    }
    let content = fs::read_to_string(pins_path).map_err(|err| {
        BlobStoreError::CorruptLog(format!("failed to read '{}': {err}", pins_path.display()))
    })?;
    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: PinLogEntry = serde_json::from_str(line).map_err(|err| {
            BlobStoreError::CorruptLog(format!(
                "corrupt pins.jsonl at '{}:{}': {err}",
                pins_path.display(),
                idx + 1
            ))
        })?;
        if !Sha256Digest::is_valid(&entry.sha256) {
            return Err(BlobStoreError::CorruptLog(format!(
                "invalid sha256 in pins.jsonl at '{}:{}'",
                pins_path.display(),
                idx + 1
            )));
        }
        match entry.op.as_str() {
            "pin" => {
                state.insert(entry.sha256, Some(entry.expires_at_ms));
            }
            "unpin" => {
                state.insert(entry.sha256, None);
            }
            other => {
                return Err(BlobStoreError::CorruptLog(format!(
                    "unknown pin op '{other}' in pins.jsonl at '{}:{}'",
                    pins_path.display(),
                    idx + 1
                )));
            }
        }
    }
    Ok(state)
}

fn collect_meta_files_sorted(meta_root: &Path) -> Result<Vec<PathBuf>, BlobStoreError> {
    let mut out = Vec::new();
    if !meta_root.exists() {
        return Ok(out);
    }
    fn walk(dir: &Path, acc: &mut Vec<PathBuf>) -> Result<(), BlobStoreError> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|err| BlobStoreError::Io(format!("read_dir '{}': {err}", dir.display())))?
            .filter_map(|e| e.ok().map(|de| de.path()))
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| BlobStoreError::Io(format!("lstat '{}': {err}", path.display())))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(&path, acc)?;
            } else if meta.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
                acc.push(path);
            }
        }
        Ok(())
    }
    walk(meta_root, &mut out)?;
    Ok(out)
}

fn reap_stale_tmp_sync(
    blobs_root: &Path,
    active_tmp_paths: &BTreeSet<PathBuf>,
    dry_run: bool,
) -> Result<u64, BlobStoreError> {
    let tmp_dir = blobs_root.join("tmp");
    if !tmp_dir.exists() {
        return Ok(0);
    }
    let now = SystemTime::now();
    let threshold = Duration::from_millis(DEFAULT_UPLOAD_IDLE_TIMEOUT_MS);
    let mut reaped = 0u64;

    let mut entries: Vec<PathBuf> = fs::read_dir(&tmp_dir)
        .map_err(|err| BlobStoreError::Io(format!("read_dir '{}': {err}", tmp_dir.display())))?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    entries.sort();

    for path in entries {
        if active_tmp_paths.contains(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() && !meta.file_type().is_symlink() {
            continue;
        }
        let is_stale = meta
            .modified()
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age >= threshold);
        if is_stale {
            reaped += 1;
            if !dry_run {
                let _ = fs::remove_file(&path);
            }
        }
    }
    Ok(reaped)
}

// ---------------------------------------------------------------------------
// Public `BlobStore` Implementation
// ---------------------------------------------------------------------------

/// Pure-filesystem L1 SHA-256 CAS store rooted at `<epsilon_home>/blobs/`.
pub struct BlobStore {
    epsilon_home: PathBuf,
    max_artifact_bytes: u64,
    clock: Arc<dyn Clock>,
    active_uploads: AsyncMutex<BTreeMap<String, ActiveUpload>>,
    tmp_seq: AtomicU64,
    upload_seq: AtomicU64,
}

impl std::fmt::Debug for BlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobStore")
            .field("epsilon_home", &self.epsilon_home)
            .field("max_artifact_bytes", &self.max_artifact_bytes)
            .finish()
    }
}

impl BlobStore {
    pub fn new(epsilon_home: PathBuf, max_artifact_bytes: u64, clock: Arc<dyn Clock>) -> Self {
        Self {
            epsilon_home,
            max_artifact_bytes,
            clock,
            active_uploads: AsyncMutex::new(BTreeMap::new()),
            tmp_seq: AtomicU64::new(1),
            upload_seq: AtomicU64::new(1),
        }
    }

    pub fn epsilon_home(&self) -> &Path {
        &self.epsilon_home
    }

    pub fn blobs_root(&self) -> PathBuf {
        self.epsilon_home.join("blobs")
    }

    pub fn max_artifact_bytes(&self) -> u64 {
        self.max_artifact_bytes
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn put_bytes(
        &self,
        filename: &str,
        declared_media_type: Option<&str>,
        bytes: &[u8],
        expected_sha256: Option<&Sha256Digest>,
        retention: ArtifactRetention,
        provenance: ArtifactProvenance,
        preview_sha256: Option<Sha256Digest>,
        preview_media_type: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> Result<BlobPutResult, BlobStoreError> {
        validate_artifact_filename(filename).map_err(BlobStoreError::InvalidInput)?;
        if let Some(mt) = declared_media_type {
            validate_media_type(mt).map_err(BlobStoreError::InvalidInput)?;
        }
        provenance
            .validate()
            .map_err(BlobStoreError::InvalidInput)?;
        if let Some(exp) = expected_sha256 {
            exp.validate().map_err(BlobStoreError::InvalidInput)?;
        }
        if let Some(p) = &preview_sha256 {
            p.validate().map_err(BlobStoreError::InvalidInput)?;
        }
        if let Some(pm) = &preview_media_type {
            validate_media_type(pm).map_err(BlobStoreError::InvalidInput)?;
        }
        let size_bytes = bytes.len() as u64;
        if size_bytes > self.max_artifact_bytes {
            return Err(BlobStoreError::TooLarge {
                size_bytes,
                max_bytes: self.max_artifact_bytes,
            });
        }

        // Pre-commit Tier 2 secret scan and raster image dimension check.
        scan_content_for_secrets(bytes).map_err(|err| match err {
            SafeFileError::SecretContentDetected { category } => {
                BlobStoreError::SecretContentDetected { category }
            }
            other => BlobStoreError::InvalidInput(other.to_string()),
        })?;
        check_raster_image_dimensions(bytes)
            .map_err(|err| BlobStoreError::InvalidInput(err.to_string()))?;

        let blobs_root = self.blobs_root();
        let filename_owned = filename.to_owned();
        let declared_owned = declared_media_type.map(str::to_owned);
        let payload = bytes.to_vec();
        let expected_owned = expected_sha256.cloned();
        let now_ms = self.clock.now_ms();
        let blob_seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let meta_seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);

        tokio::task::spawn_blocking(move || {
            let tmp_dir = blobs_root.join("tmp");
            let (tmp_path, mut file) = create_temp_file_0600(&tmp_dir, "blob", blob_seq)?;

            let mut hasher = IncrementalSha256::new();
            hasher.update(&payload);
            let header_prefix = payload[..payload.len().min(HEADER_PREFIX_CAP_BYTES)].to_vec();

            if let Err(err) = file.write_all(&payload) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(BlobStoreError::Io(format!(
                    "write temp blob '{}': {err}",
                    tmp_path.display()
                )));
            }

            finalize_and_commit_temp_file_sync(
                &blobs_root,
                tmp_path,
                file,
                filename_owned,
                declared_owned,
                size_bytes,
                hasher,
                header_prefix,
                expected_owned,
                retention,
                provenance,
                preview_sha256,
                preview_media_type,
                labels,
                now_ms,
                meta_seq,
            )
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn put_begin(
        &self,
        params: ArtifactPutBeginParams,
    ) -> Result<ArtifactPutBeginResponse, BlobStoreError> {
        validate_artifact_filename(&params.filename).map_err(BlobStoreError::InvalidInput)?;
        if let Some(mt) = &params.media_type {
            validate_media_type(mt).map_err(BlobStoreError::InvalidInput)?;
        }
        params
            .provenance
            .validate()
            .map_err(BlobStoreError::InvalidInput)?;
        if let Some(exp) = &params.expected_sha256 {
            exp.validate().map_err(BlobStoreError::InvalidInput)?;
        }
        if let Some(total) = params.total_bytes
            && total > self.max_artifact_bytes
        {
            return Err(BlobStoreError::TooLarge {
                size_bytes: total,
                max_bytes: self.max_artifact_bytes,
            });
        }

        let now_ms = self.clock.now_ms();
        let mut uploads = self.active_uploads.lock().await;

        // Prune idle uploads before checking concurrency bound.
        let expired_ids: Vec<String> = uploads
            .iter()
            .filter(|(_, u)| {
                now_ms.saturating_sub(u.last_activity_ms) >= DEFAULT_UPLOAD_IDLE_TIMEOUT_MS
            })
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired_ids {
            if let Some(mut stale) = uploads.remove(&id) {
                drop(stale.file.take());
                let _ = fs::remove_file(&stale.tmp_path);
            }
        }
        if uploads.len() >= MAX_CONCURRENT_BLOB_UPLOADS {
            return Err(BlobStoreError::InvalidInput(format!(
                "too many concurrent artifact uploads (max {MAX_CONCURRENT_BLOB_UPLOADS})"
            )));
        }

        let blobs_root = self.blobs_root();
        let tmp_seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let (tmp_path, file) = tokio::task::spawn_blocking(move || {
            let tmp_dir = blobs_root.join("tmp");
            create_temp_file_0600(&tmp_dir, "blob", tmp_seq)
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))??;

        let upload_seq = self.upload_seq.fetch_add(1, Ordering::Relaxed);
        let upload_id = format!("up-{}-{upload_seq}", std::process::id());
        uploads.insert(
            upload_id.clone(),
            ActiveUpload {
                tmp_path,
                file: Some(file),
                filename: params.filename,
                declared_media_type: params.media_type,
                total_bytes: params.total_bytes,
                expected_sha256: params.expected_sha256,
                retention: params.retention,
                provenance: params.provenance,
                bytes_written: 0,
                hasher: IncrementalSha256::new(),
                scanner: StreamingSecretScanner::new(),
                header_prefix: Vec::new(),
                last_activity_ms: now_ms,
            },
        );

        Ok(ArtifactPutBeginResponse {
            upload_id,
            max_chunk_bytes: MAX_PRESENTATION_CHUNK_BYTES,
        })
    }

    pub async fn put_chunk(
        &self,
        params: ArtifactPutChunkParams,
    ) -> Result<ArtifactPutChunkResponse, BlobStoreError> {
        let decoded = BASE64_STANDARD
            .decode(params.data_b64.as_bytes())
            .map_err(|err| BlobStoreError::InvalidInput(format!("invalid base64 chunk: {err}")))?;
        if decoded.len() > MAX_PRESENTATION_CHUNK_BYTES {
            return Err(BlobStoreError::InvalidInput(format!(
                "chunk size {} exceeds max {MAX_PRESENTATION_CHUNK_BYTES}",
                decoded.len()
            )));
        }

        let now_ms = self.clock.now_ms();
        let mut uploads = self.active_uploads.lock().await;
        let Some(upload) = uploads.get_mut(&params.upload_id) else {
            return Err(BlobStoreError::NotFound(format!(
                "active upload '{}'",
                params.upload_id
            )));
        };

        if params.offset != upload.bytes_written {
            return Err(BlobStoreError::InvalidInput(format!(
                "chunk offset {} does not match expected offset {}",
                params.offset, upload.bytes_written
            )));
        }

        let next_total = upload.bytes_written.saturating_add(decoded.len() as u64);
        if next_total > self.max_artifact_bytes {
            let mut failed = uploads.remove(&params.upload_id).unwrap();
            drop(failed.file.take());
            let _ = fs::remove_file(&failed.tmp_path);
            return Err(BlobStoreError::TooLarge {
                size_bytes: next_total,
                max_bytes: self.max_artifact_bytes,
            });
        }
        if let Some(declared_total) = upload.total_bytes
            && next_total > declared_total
        {
            let mut failed = uploads.remove(&params.upload_id).unwrap();
            drop(failed.file.take());
            let _ = fs::remove_file(&failed.tmp_path);
            return Err(BlobStoreError::TooLarge {
                size_bytes: next_total,
                max_bytes: declared_total,
            });
        }

        // Incremental sliding-window Tier 2 secret scan across chunk boundaries.
        if let Err(err) = upload.scanner.scan_chunk(&decoded) {
            let mut failed = uploads.remove(&params.upload_id).unwrap();
            drop(failed.file.take());
            let _ = fs::remove_file(&failed.tmp_path);
            return Err(match err {
                SafeFileError::SecretContentDetected { category } => {
                    BlobStoreError::SecretContentDetected { category }
                }
                other => BlobStoreError::InvalidInput(other.to_string()),
            });
        }

        // Accumulate header prefix for authoritative MIME sniffing + raster pixel cap.
        if upload.header_prefix.len() < HEADER_PREFIX_CAP_BYTES {
            let take = (HEADER_PREFIX_CAP_BYTES - upload.header_prefix.len()).min(decoded.len());
            upload.header_prefix.extend_from_slice(&decoded[..take]);
        }
        upload.hasher.update(&decoded);
        upload.bytes_written = next_total;
        upload.last_activity_ms = now_ms;

        if !params.eof {
            let mut file = upload.file.take().ok_or_else(|| {
                BlobStoreError::Io("missing active upload file handle".to_owned())
            })?;
            let tmp_path_for_err = upload.tmp_path.clone();
            let write_res = tokio::task::spawn_blocking(move || -> Result<File, std::io::Error> {
                if !decoded.is_empty() {
                    file.write_all(&decoded)?;
                }
                Ok(file)
            })
            .await
            .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?;

            match write_res {
                Ok(file) => {
                    upload.file = Some(file);
                    return Ok(ArtifactPutChunkResponse {
                        upload_id: params.upload_id,
                        bytes_written: upload.bytes_written,
                        published: None,
                    });
                }
                Err(err) => {
                    uploads.remove(&params.upload_id);
                    let _ = fs::remove_file(&tmp_path_for_err);
                    return Err(BlobStoreError::Io(format!(
                        "write upload chunk '{}': {err}",
                        tmp_path_for_err.display()
                    )));
                }
            }
        }

        // `eof == true`: remove upload slot and atomically commit on blocking pool.
        let mut finished = uploads.remove(&params.upload_id).unwrap();
        drop(uploads);

        let file = finished
            .file
            .take()
            .ok_or_else(|| BlobStoreError::Io("missing active upload file handle".to_owned()))?;
        if let Some(declared_total) = finished.total_bytes
            && finished.bytes_written != declared_total
        {
            drop(file);
            let _ = fs::remove_file(&finished.tmp_path);
            return Err(BlobStoreError::InvalidInput(format!(
                "eof at {} bytes does not match declared total_bytes {declared_total}",
                finished.bytes_written
            )));
        }

        let blobs_root = self.blobs_root();
        let meta_seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let bytes_written = finished.bytes_written;
        let put_result = tokio::task::spawn_blocking(move || {
            let mut file = file;
            if !decoded.is_empty()
                && let Err(err) = file.write_all(&decoded)
            {
                drop(file);
                let _ = fs::remove_file(&finished.tmp_path);
                return Err(BlobStoreError::Io(format!(
                    "write final chunk '{}': {err}",
                    finished.tmp_path.display()
                )));
            }
            finalize_and_commit_temp_file_sync(
                &blobs_root,
                finished.tmp_path,
                file,
                finished.filename,
                finished.declared_media_type,
                bytes_written,
                finished.hasher,
                finished.header_prefix,
                finished.expected_sha256,
                finished.retention,
                finished.provenance,
                None,
                None,
                BTreeMap::new(),
                now_ms,
                meta_seq,
            )
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))??;

        Ok(ArtifactPutChunkResponse {
            upload_id: params.upload_id,
            bytes_written,
            published: Some(ArtifactPublishResponse {
                artifact: put_result.artifact,
                meta: put_result.meta,
                deduplicated: put_result.deduplicated,
            }),
        })
    }

    pub async fn stat(
        &self,
        sha256: &Sha256Digest,
    ) -> Result<Option<ArtifactBlobMeta>, BlobStoreError> {
        sha256.validate().map_err(BlobStoreError::InvalidInput)?;
        let blobs_root = self.blobs_root();
        let digest = sha256.clone();

        tokio::task::spawn_blocking(move || {
            let (blob_path, meta_path) = blob_fanout_paths(&blobs_root, &digest)?;
            let Some(meta) = load_meta_sync(&meta_path, &digest)? else {
                return Ok(None);
            };
            match fs::symlink_metadata(&blob_path) {
                Ok(bm) => {
                    if bm.file_type().is_symlink() || !bm.is_file() {
                        return Err(BlobStoreError::CorruptBlob {
                            sha256: digest.to_string(),
                            reason: "blob path is symlink or non-regular file".to_owned(),
                        });
                    }
                    Ok(Some(meta))
                }
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
                Err(err) => Err(BlobStoreError::Io(format!(
                    "lstat blob '{}': {err}",
                    blob_path.display()
                ))),
            }
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn read_slice(
        &self,
        sha256: &Sha256Digest,
        slice: &ArtifactReadSlice,
    ) -> Result<BlobSliceResult, BlobStoreError> {
        sha256.validate().map_err(BlobStoreError::InvalidInput)?;
        let blobs_root = self.blobs_root();
        let digest = sha256.clone();
        let slice_owned = slice.clone();
        let now_ms = self.clock.now_ms();

        tokio::task::spawn_blocking(move || {
            let (blob_path, meta_path) = blob_fanout_paths(&blobs_root, &digest)?;
            let meta = load_meta_sync(&meta_path, &digest)?
                .ok_or_else(|| BlobStoreError::NotFound(digest.to_string()))?;

            let mut file = match open_regular_nofollow(&blob_path) {
                Ok(f) => f,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(BlobStoreError::NotFound(digest.to_string()));
                }
                Err(err) => {
                    return Err(BlobStoreError::CorruptBlob {
                        sha256: digest.to_string(),
                        reason: format!("failed to open blob with O_NOFOLLOW: {err}"),
                    });
                }
            };

            let fmeta = file.metadata().map_err(|err| {
                BlobStoreError::Io(format!("fstat blob '{}': {err}", blob_path.display()))
            })?;
            #[cfg(unix)]
            #[allow(clippy::unnecessary_cast)]
            let is_reg = (fmeta.mode() & (libc::S_IFMT as u32)) == (libc::S_IFREG as u32);
            #[cfg(not(unix))]
            let is_reg = fmeta.is_file();
            if !is_reg {
                drop(file);
                quarantine_blob_sync(&blobs_root, &blob_path, &digest, now_ms);
                return Err(BlobStoreError::CorruptBlob {
                    sha256: digest.to_string(),
                    reason: "blob descriptor is not a regular file".to_owned(),
                });
            }
            if fmeta.len() != meta.size_bytes {
                drop(file);
                quarantine_blob_sync(&blobs_root, &blob_path, &digest, now_ms);
                return Err(BlobStoreError::CorruptBlob {
                    sha256: digest.to_string(),
                    reason: format!(
                        "blob size {} does not match meta size {}",
                        fmeta.len(),
                        meta.size_bytes
                    ),
                });
            }

            let total_bytes = meta.size_bytes;
            let (bytes, offset, eof, total_lines, raw_full_read) = match slice_owned {
                ArtifactReadSlice::Bytes { offset, max_bytes } => {
                    let cap = max_bytes.min(MAX_PRESENTATION_CHUNK_BYTES);
                    if offset >= total_bytes {
                        (
                            Vec::new(),
                            offset,
                            true,
                            None,
                            offset == 0 && total_bytes == 0,
                        )
                    } else {
                        file.seek(SeekFrom::Start(offset)).map_err(|err| {
                            BlobStoreError::Io(format!("seek blob '{}': {err}", digest))
                        })?;
                        let to_read = (total_bytes - offset).min(cap as u64) as usize;
                        let mut buf = Vec::with_capacity(to_read);
                        Read::by_ref(&mut file)
                            .take(to_read as u64)
                            .read_to_end(&mut buf)
                            .map_err(|err| {
                                BlobStoreError::Io(format!("read blob '{}': {err}", digest))
                            })?;
                        let eof = offset.saturating_add(buf.len() as u64) >= total_bytes;
                        let is_full = offset == 0 && eof && buf.len() as u64 == total_bytes;
                        (buf, offset, eof, None, is_full)
                    }
                }
                ArtifactReadSlice::Lines {
                    start_line,
                    end_line,
                } => {
                    let res =
                        read_lines_slice_from_file(&mut file, total_bytes, start_line, end_line)
                            .map_err(BlobStoreError::InvalidInput)?;
                    let is_full =
                        res.offset == 0 && res.eof && res.bytes.len() as u64 == total_bytes;
                    (res.bytes, res.offset, res.eof, res.total_lines, is_full)
                }
                ArtifactReadSlice::TablePreview { max_rows, max_cols } => {
                    file.seek(SeekFrom::Start(0)).map_err(|err| {
                        BlobStoreError::Io(format!("seek blob '{}': {err}", digest))
                    })?;
                    let mut raw = Vec::new();
                    let read_limit = MAX_FILE_READ_LINE_BYTES as u64;
                    Read::by_ref(&mut file)
                        .take(read_limit.saturating_add(1))
                        .read_to_end(&mut raw)
                        .map_err(|err| {
                            BlobStoreError::Io(format!("read blob '{}': {err}", digest))
                        })?;
                    let source_truncated = raw.len() as u64 > read_limit;
                    if source_truncated {
                        raw.truncate(MAX_FILE_READ_LINE_BYTES);
                    }
                    // Verify bit-rot integrity if the entire blob was read into `raw`.
                    if !source_truncated && raw.len() as u64 == total_bytes {
                        let mut h = IncrementalSha256::new();
                        h.update(&raw);
                        let actual = h.finalize_hex();
                        if actual != digest.as_str() {
                            drop(file);
                            quarantine_blob_sync(&blobs_root, &blob_path, &digest, now_ms);
                            return Err(BlobStoreError::CorruptBlob {
                                sha256: digest.to_string(),
                                reason: format!("sha256 bit-rot mismatch (actual {actual})"),
                            });
                        }
                    }
                    let (preview, eof, total_lines) = extract_table_preview_from_bytes(
                        &raw,
                        max_rows,
                        max_cols,
                        source_truncated,
                    );
                    (preview, 0, eof, total_lines, false)
                }
            };

            if raw_full_read {
                let mut h = IncrementalSha256::new();
                h.update(&bytes);
                let actual = h.finalize_hex();
                if actual != digest.as_str() {
                    drop(file);
                    quarantine_blob_sync(&blobs_root, &blob_path, &digest, now_ms);
                    return Err(BlobStoreError::CorruptBlob {
                        sha256: digest.to_string(),
                        reason: format!("sha256 bit-rot mismatch (actual {actual})"),
                    });
                }
            }

            Ok(BlobSliceResult {
                meta,
                bytes,
                offset,
                total_bytes,
                eof,
                total_lines,
            })
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn list(
        &self,
        scope_id: Option<&ScopeId>,
        project: Option<&ProjectSlug>,
        session_id: Option<&SessionId>,
        limit: Option<usize>,
    ) -> Result<Vec<ArtifactBlobMeta>, BlobStoreError> {
        let blobs_root = self.blobs_root();
        let scope_owned = scope_id.cloned();
        let project_owned = project.cloned();
        let session_owned = session_id.cloned();

        tokio::task::spawn_blocking(move || {
            let meta_root = blobs_root.join("meta");
            let meta_files = collect_meta_files_sorted(&meta_root)?;
            let mut items = Vec::new();

            for path in meta_files {
                let Ok(raw) = fs::read(&path) else {
                    continue;
                };
                let Ok(meta) = serde_json::from_slice::<ArtifactBlobMeta>(&raw) else {
                    continue;
                };
                if meta.validate().is_err() {
                    continue;
                }
                if let Some(ref s) = scope_owned
                    && meta.provenance.scope_id.as_ref() != Some(s)
                {
                    continue;
                }
                if let Some(ref p) = project_owned
                    && meta.provenance.project.as_ref() != Some(p)
                {
                    continue;
                }
                if let Some(ref sess) = session_owned
                    && meta.provenance.session_id.as_ref() != Some(sess)
                {
                    continue;
                }
                items.push(meta);
            }

            items.sort_by(|a, b| {
                b.created_at_ms
                    .cmp(&a.created_at_ms)
                    .then_with(|| a.sha256.cmp(&b.sha256))
            });
            if let Some(lim) = limit {
                items.truncate(lim);
            }
            Ok(items)
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn pin(
        &self,
        sha256: &Sha256Digest,
        expires_at_ms: Option<u64>,
    ) -> Result<ArtifactBlobMeta, BlobStoreError> {
        sha256.validate().map_err(BlobStoreError::InvalidInput)?;
        let blobs_root = self.blobs_root();
        let digest = sha256.clone();
        let now_ms = self.clock.now_ms();
        let meta_seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);

        tokio::task::spawn_blocking(move || {
            let (blob_path, meta_path) = blob_fanout_paths(&blobs_root, &digest)?;
            let mut meta = load_meta_sync(&meta_path, &digest)?
                .ok_or_else(|| BlobStoreError::NotFound(digest.to_string()))?;
            if !blob_path.exists() {
                return Err(BlobStoreError::NotFound(digest.to_string()));
            }

            append_pin_log_record(
                &blobs_root,
                &PinLogEntry {
                    op: "pin".to_owned(),
                    sha256: digest.to_string(),
                    ts_ms: now_ms,
                    expires_at_ms,
                },
            )?;

            meta.retention = ArtifactRetention::Pinned { expires_at_ms };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|err| BlobStoreError::Io(format!("serialize meta: {err}")))?;
            atomic_write_file_0600(&meta_path, &blobs_root.join("tmp"), meta_seq, &meta_bytes)?;
            Ok(meta)
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn unpin(&self, sha256: &Sha256Digest) -> Result<ArtifactBlobMeta, BlobStoreError> {
        sha256.validate().map_err(BlobStoreError::InvalidInput)?;
        let blobs_root = self.blobs_root();
        let digest = sha256.clone();
        let now_ms = self.clock.now_ms();
        let meta_seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);

        tokio::task::spawn_blocking(move || {
            let (blob_path, meta_path) = blob_fanout_paths(&blobs_root, &digest)?;
            let mut meta = load_meta_sync(&meta_path, &digest)?
                .ok_or_else(|| BlobStoreError::NotFound(digest.to_string()))?;
            if !blob_path.exists() {
                return Err(BlobStoreError::NotFound(digest.to_string()));
            }

            append_pin_log_record(
                &blobs_root,
                &PinLogEntry {
                    op: "unpin".to_owned(),
                    sha256: digest.to_string(),
                    ts_ms: now_ms,
                    expires_at_ms: None,
                },
            )?;

            meta.retention = ArtifactRetention::Reachable;
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|err| BlobStoreError::Io(format!("serialize meta: {err}")))?;
            atomic_write_file_0600(&meta_path, &blobs_root.join("tmp"), meta_seq, &meta_bytes)?;
            Ok(meta)
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn gc(
        &self,
        dry_run: bool,
        grace_ms: Option<u64>,
    ) -> Result<ArtifactGcReport, BlobStoreError> {
        // Snapshot active uploads before entering blocking GC so active temp files and target
        // digests are protected.
        let (active_tmp_paths, active_expected_digests) = {
            let uploads = self.active_uploads.lock().await;
            let mut tmps = BTreeSet::new();
            let mut digests = BTreeSet::new();
            for u in uploads.values() {
                tmps.insert(u.tmp_path.clone());
                if let Some(exp) = &u.expected_sha256 {
                    digests.insert(exp.as_str().to_owned());
                }
            }
            (tmps, digests)
        };

        let epsilon_home = self.epsilon_home.clone();
        let blobs_root = self.blobs_root();
        let gc_start_ms = self.clock.now_ms();
        let grace = grace_ms.unwrap_or(DEFAULT_GC_CREATION_GRACE_MS);

        tokio::task::spawn_blocking(move || {
            ensure_dir_0700(&blobs_root)?;

            // 1. Serialize GC sweeps with an exclusive flock on `blobs/gc.lock`.
            #[cfg(unix)]
            let _gc_lock = FlockGuard::lock_exclusive(&blobs_root.join("gc.lock"))?;

            // 2. MARK PHASE (FAIL-CLOSED `[D4]`): abort on ANY corrupt JSONL file or line!
            let mut reachable = active_expected_digests;

            // 2a. `<home>/sessions/*.jsonl`
            let sessions_dir = epsilon_home.join("sessions");
            if sessions_dir.exists() {
                let mut files: Vec<PathBuf> = fs::read_dir(&sessions_dir)
                    .map_err(|err| {
                        BlobStoreError::CorruptLog(format!(
                            "failed to list sessions dir '{}': {err}",
                            sessions_dir.display()
                        ))
                    })?
                    .filter_map(|e| e.ok().map(|de| de.path()))
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jsonl"))
                    .collect();
                files.sort();
                for path in files {
                    scan_jsonl_for_digests(&path, &mut reachable)?;
                }
            }

            // 2b. `<home>/scopes/*/board.jsonl` and `<home>/swarms/*/board.jsonl`
            for board_root_name in ["scopes", "swarms"] {
                let root = epsilon_home.join(board_root_name);
                if !root.exists() {
                    continue;
                }
                let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
                    .map_err(|err| {
                        BlobStoreError::CorruptLog(format!(
                            "failed to list '{}' dir '{}': {err}",
                            board_root_name,
                            root.display()
                        ))
                    })?
                    .filter_map(|e| e.ok().map(|de| de.path()))
                    .collect();
                dirs.sort();
                for sub in dirs {
                    for filename in ["board.jsonl", "sync.jsonl", "sync_log.jsonl"] {
                        let log_path = sub.join(filename);
                        if log_path.exists() {
                            scan_jsonl_for_digests(&log_path, &mut reachable)?;
                        }
                    }
                }
            }

            // 2c. `<home>/blobs/pins.jsonl`
            let pin_state = scan_pins_log(&blobs_root.join("pins.jsonl"))?;
            let mut pinned: BTreeSet<String> = BTreeSet::new();
            for (sha, entry) in &pin_state {
                if let Some(expires_opt) = entry
                    && expires_opt.is_none_or(|exp| exp > gc_start_ms)
                {
                    pinned.insert(sha.clone());
                }
            }

            // 3. Load all blob metadata deterministically (fail-closed on corrupt meta JSON).
            let meta_files = collect_meta_files_sorted(&blobs_root.join("meta"))?;
            let mut metas: Vec<(PathBuf, ArtifactBlobMeta)> = Vec::with_capacity(meta_files.len());
            for path in meta_files {
                let raw = fs::read(&path).map_err(|err| {
                    BlobStoreError::CorruptLog(format!(
                        "failed to read blob meta '{}': {err}",
                        path.display()
                    ))
                })?;
                let meta: ArtifactBlobMeta = serde_json::from_slice(&raw).map_err(|err| {
                    BlobStoreError::CorruptLog(format!(
                        "corrupt blob meta '{}': {err}",
                        path.display()
                    ))
                })?;
                meta.validate().map_err(|err| {
                    BlobStoreError::CorruptLog(format!(
                        "invalid blob meta '{}': {err}",
                        path.display()
                    ))
                })?;
                metas.push((path, meta));
            }

            // Propagate `preview_sha256` from kept blobs into `reachable`.
            for (_, meta) in &metas {
                let sha = meta.sha256.as_str();
                let is_pinned = pinned.contains(sha)
                    || (!pin_state.contains_key(sha)
                        && matches!(
                            meta.retention,
                            ArtifactRetention::Pinned { expires_at_ms }
                                if expires_at_ms.is_none_or(|exp| exp > gc_start_ms)
                        ));
                let is_reachable = reachable.contains(sha);
                let is_graced = gc_start_ms.saturating_sub(meta.created_at_ms) < grace
                    || matches!(
                        meta.retention,
                        ArtifactRetention::Ephemeral { ttl_ms }
                            if meta.created_at_ms.saturating_add(ttl_ms) > gc_start_ms
                    );
                if (is_pinned || is_reachable || is_graced)
                    && let Some(preview) = &meta.preview_sha256
                {
                    reachable.insert(preview.as_str().to_owned());
                }
            }

            // 4. SWEEP PHASE
            let mut report = ArtifactGcReport {
                dry_run,
                ..ArtifactGcReport::default()
            };
            for (meta_path, meta) in metas {
                report.total_blobs_scanned += 1;
                let sha = meta.sha256.as_str();

                let is_pinned = pinned.contains(sha)
                    || (!pin_state.contains_key(sha)
                        && matches!(
                            meta.retention,
                            ArtifactRetention::Pinned { expires_at_ms }
                                if expires_at_ms.is_none_or(|exp| exp > gc_start_ms)
                        ));
                if is_pinned {
                    report.pinned_blobs += 1;
                    continue;
                }
                if reachable.contains(sha) {
                    report.reachable_blobs += 1;
                    continue;
                }
                let in_grace = gc_start_ms.saturating_sub(meta.created_at_ms) < grace;
                let active_ephemeral = matches!(
                    meta.retention,
                    ArtifactRetention::Ephemeral { ttl_ms }
                        if meta.created_at_ms.saturating_add(ttl_ms) > gc_start_ms
                );
                if in_grace || active_ephemeral {
                    report.graced_blobs += 1;
                    continue;
                }

                report.deleted_blobs += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(meta.size_bytes);

                if !dry_run {
                    // Delete `meta/` FIRST, then `sha256/`.
                    if let Err(err) = fs::remove_file(&meta_path)
                        && err.kind() != ErrorKind::NotFound
                    {
                        return Err(BlobStoreError::Io(format!(
                            "gc remove meta '{}': {err}",
                            meta_path.display()
                        )));
                    }
                    let (blob_path, _) = blob_fanout_paths(&blobs_root, &meta.sha256)?;
                    if let Err(err) = fs::remove_file(&blob_path)
                        && err.kind() != ErrorKind::NotFound
                    {
                        return Err(BlobStoreError::Io(format!(
                            "gc remove blob '{}': {err}",
                            blob_path.display()
                        )));
                    }
                }
            }

            report.reaped_tmp_files = reap_stale_tmp_sync(&blobs_root, &active_tmp_paths, dry_run)?;
            Ok(report)
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }

    pub async fn reap_stale_tmp(&self) -> Result<u64, BlobStoreError> {
        let active_tmp_paths: BTreeSet<PathBuf> = {
            let uploads = self.active_uploads.lock().await;
            uploads.values().map(|u| u.tmp_path.clone()).collect()
        };
        let blobs_root = self.blobs_root();
        tokio::task::spawn_blocking(move || {
            reap_stale_tmp_sync(&blobs_root, &active_tmp_paths, false)
        })
        .await
        .map_err(|err| BlobStoreError::Io(format!("spawn_blocking join error: {err}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use tempfile::TempDir;

    #[derive(Debug)]
    struct TestClock(AtomicU64);

    impl TestClock {
        fn new(ms: u64) -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(ms)))
        }
        fn advance(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn incremental_sha256_matches_epsilon_core_sha256_hex() {
        for len in [0usize, 1, 55, 56, 63, 64, 65, 128, 4096, 131_077] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            let expected = epsilon_core::sha256_hex(&data);

            // One-shot
            let mut h1 = IncrementalSha256::new();
            h1.update(&data);
            assert_eq!(
                h1.finalize_hex(),
                expected,
                "one-shot mismatch at len={len}"
            );

            // Multi-chunk with odd split sizes
            let mut h2 = IncrementalSha256::new();
            for chunk in data.chunks(19) {
                h2.update(chunk);
            }
            assert_eq!(h2.finalize_hex(), expected, "chunked mismatch at len={len}");
        }
    }

    #[tokio::test]
    async fn put_bytes_commits_0600_deduplicates_preserving_inode_and_reads_slices() {
        let tmp = TempDir::new().unwrap();
        let clock = TestClock::new(1_000_000);
        let store = BlobStore::new(tmp.path().to_path_buf(), 10 * 1024 * 1024, clock.clone());

        let content = b"line1\nline2\nline3\nline4\nline5\n";
        let res1 = store
            .put_bytes(
                "report.md",
                Some("text/markdown"),
                content,
                None,
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .expect("first put");
        assert!(!res1.deduplicated);
        assert_eq!(res1.meta.sha256.as_str(), epsilon_core::sha256_hex(content));
        assert_eq!(res1.meta.detected_media_type, "text/markdown");

        let (blob_path, meta_path) =
            blob_fanout_paths(&store.blobs_root(), &res1.meta.sha256).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bm = fs::metadata(&blob_path).unwrap();
            let mm = fs::metadata(&meta_path).unwrap();
            assert_eq!(bm.permissions().mode() & 0o777, 0o600);
            assert_eq!(mm.permissions().mode() & 0o777, 0o600);
        }
        #[cfg(unix)]
        let orig_ino = fs::metadata(&blob_path).unwrap().ino();

        // Second put with identical bytes deduplicates WITHOUT overwriting existing inode!
        clock.advance(5000);
        let res2 = store
            .put_bytes(
                "other-name.md",
                None,
                content,
                Some(&res1.meta.sha256),
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .expect("dedup put");
        assert!(res2.deduplicated);
        assert_eq!(res2.meta.sha256, res1.meta.sha256);
        assert_eq!(res2.meta.filename, "report.md");
        #[cfg(unix)]
        assert_eq!(fs::metadata(&blob_path).unwrap().ino(), orig_ino);

        // O(slice) byte seek read
        let slice = store
            .read_slice(
                &res1.meta.sha256,
                &ArtifactReadSlice::Bytes {
                    offset: 6,
                    max_bytes: 6,
                },
            )
            .await
            .expect("byte slice");
        assert_eq!(slice.bytes, b"line2\n");
        assert_eq!(slice.offset, 6);
        assert_eq!(slice.total_bytes, content.len() as u64);
        assert!(!slice.eof);

        // Line range read (1-indexed inclusive)
        let lines = store
            .read_slice(
                &res1.meta.sha256,
                &ArtifactReadSlice::Lines {
                    start_line: 2,
                    end_line: 4,
                },
            )
            .await
            .expect("line slice");
        assert_eq!(lines.bytes, b"line2\nline3\nline4\n");
        assert_eq!(lines.offset, 6);
        assert_eq!(lines.total_lines, Some(5));
        assert!(!lines.eof);
    }

    #[tokio::test]
    async fn streaming_put_begin_chunk_hashes_incrementally_and_catches_cross_chunk_secrets() {
        let tmp = TempDir::new().unwrap();
        let clock = TestClock::new(2_000_000);
        let store = BlobStore::new(tmp.path().to_path_buf(), 10 * 1024 * 1024, clock);

        // 1. Valid multi-chunk streaming upload
        let begin = store
            .put_begin(ArtifactPutBeginParams {
                filename: "notes.txt".to_owned(),
                media_type: None,
                total_bytes: Some(11),
                expected_sha256: None,
                retention: ArtifactRetention::Reachable,
                provenance: ArtifactProvenance::default(),
            })
            .await
            .unwrap();

        let c1 = store
            .put_chunk(ArtifactPutChunkParams {
                upload_id: begin.upload_id.clone(),
                offset: 0,
                data_b64: BASE64_STANDARD.encode(b"hello "),
                eof: false,
            })
            .await
            .unwrap();
        assert_eq!(c1.bytes_written, 6);
        assert!(c1.published.is_none());

        let c2 = store
            .put_chunk(ArtifactPutChunkParams {
                upload_id: begin.upload_id.clone(),
                offset: 6,
                data_b64: BASE64_STANDARD.encode(b"world"),
                eof: true,
            })
            .await
            .unwrap();
        assert_eq!(c2.bytes_written, 11);
        let pub_resp = c2.published.expect("committed on eof");
        assert_eq!(
            pub_resp.meta.sha256.as_str(),
            epsilon_core::sha256_hex(b"hello world")
        );

        // 2. Secret split right across chunk boundary (`AKIAIOSF` | `ODNN7EXAMPLE`) MUST be caught!
        let begin2 = store
            .put_begin(ArtifactPutBeginParams {
                filename: "leak.txt".to_owned(),
                media_type: None,
                total_bytes: None,
                expected_sha256: None,
                retention: ArtifactRetention::Reachable,
                provenance: ArtifactProvenance::default(),
            })
            .await
            .unwrap();
        store
            .put_chunk(ArtifactPutChunkParams {
                upload_id: begin2.upload_id.clone(),
                offset: 0,
                data_b64: BASE64_STANDARD.encode(b"key=AKIAIOSF"),
                eof: false,
            })
            .await
            .unwrap();
        let err = store
            .put_chunk(ArtifactPutChunkParams {
                upload_id: begin2.upload_id.clone(),
                offset: 12,
                data_b64: BASE64_STANDARD.encode(b"ODNN7EXAMPLE\n"),
                eof: true,
            })
            .await
            .expect_err("cross-chunk secret must fail closed");
        assert_eq!(
            err,
            BlobStoreError::SecretContentDetected {
                category: "aws_access_key"
            }
        );
    }

    #[tokio::test]
    async fn bit_rot_detected_and_moved_to_quarantine_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let clock = TestClock::new(3_000_000);
        let store = BlobStore::new(tmp.path().to_path_buf(), 10 * 1024 * 1024, clock);

        let put = store
            .put_bytes(
                "data.txt",
                None,
                b"immutable-payload-1234",
                None,
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .unwrap();

        // Corrupt a single byte in-place (same size -> triggers SHA-256 bit-rot check).
        let (blob_path, _) = blob_fanout_paths(&store.blobs_root(), &put.meta.sha256).unwrap();
        fs::write(&blob_path, b"Xmmutable-payload-1234").unwrap();

        let err = store
            .read_slice(
                &put.meta.sha256,
                &ArtifactReadSlice::Bytes {
                    offset: 0,
                    max_bytes: 1024,
                },
            )
            .await
            .expect_err("corrupt blob must fail closed");
        assert!(matches!(err, BlobStoreError::CorruptBlob { .. }));
        assert!(!blob_path.exists(), "corrupt blob must be moved out of CAS");
        let q_entries: Vec<_> = fs::read_dir(store.blobs_root().join("quarantine"))
            .unwrap()
            .collect();
        assert_eq!(
            q_entries.len(),
            1,
            "corrupt blob must be isolated in quarantine/"
        );
    }

    #[tokio::test]
    async fn gc_respects_pins_board_session_refs_grace_dry_run_and_aborts_on_corrupt_jsonl() {
        let tmp = TempDir::new().unwrap();
        let clock = TestClock::new(10_000_000);
        let store = BlobStore::new(tmp.path().to_path_buf(), 10 * 1024 * 1024, clock.clone());

        // Create 4 blobs at t = 10_000_000:
        // 1. pinned
        let b_pinned = store
            .put_bytes(
                "pinned.txt",
                None,
                b"blob-pinned",
                None,
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .unwrap();
        store.pin(&b_pinned.meta.sha256, None).await.unwrap();

        // 2. referenced by session JSONL (`ImageAttachment::artifact_sha256`)
        let b_session = store
            .put_bytes(
                "session.txt",
                None,
                b"blob-session",
                None,
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .unwrap();
        fs::create_dir_all(tmp.path().join("sessions")).unwrap();
        fs::write(
            tmp.path().join("sessions/sess-1.jsonl"),
            format!(
                "{{\"kind\":\"tool_result\",\"image\":{{\"artifact_sha256\":\"{}\"}}}}\n",
                b_session.meta.sha256
            ),
        )
        .unwrap();

        // 3. referenced by board JSONL (`CardKind::Artifact`)
        let b_board = store
            .put_bytes(
                "board.txt",
                None,
                b"blob-board",
                None,
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .unwrap();
        fs::create_dir_all(tmp.path().join("scopes/scope-1")).unwrap();
        fs::write(
            tmp.path().join("scopes/scope-1/board.jsonl"),
            format!(
                "{{\"card_kind\":\"artifact\",\"reference\":{{\"ref_kind\":\"artifact\",\"sha256\":\"{}\",\"size_bytes\":10,\"media_type\":\"text/plain\",\"filename\":\"board.txt\"}}}}\n",
                b_board.meta.sha256
            ),
        )
        .unwrap();

        // 4. unreferenced orphan
        let b_orphan = store
            .put_bytes(
                "orphan.txt",
                None,
                b"blob-orphan",
                None,
                ArtifactRetention::Reachable,
                ArtifactProvenance::default(),
                None,
                None,
                BTreeMap::new(),
            )
            .await
            .unwrap();

        // Advance only 1 minute (< 15 min grace) -> orphan MUST be spared by grace window.
        clock.advance(60_000);
        let r_grace = store.gc(false, None).await.unwrap();
        assert_eq!(r_grace.total_blobs_scanned, 4);
        assert_eq!(r_grace.pinned_blobs, 1);
        assert_eq!(r_grace.reachable_blobs, 2);
        assert_eq!(r_grace.graced_blobs, 1);
        assert_eq!(r_grace.deleted_blobs, 0);
        assert!(store.stat(&b_orphan.meta.sha256).await.unwrap().is_some());

        // Advance past grace window (20 minutes) -> dry_run reports deletion WITHOUT deleting!
        clock.advance(20 * 60_000);
        let r_dry = store.gc(true, None).await.unwrap();
        assert!(r_dry.dry_run);
        assert_eq!(r_dry.deleted_blobs, 1);
        assert_eq!(r_dry.reclaimed_bytes, b"blob-orphan".len() as u64);
        assert!(store.stat(&b_orphan.meta.sha256).await.unwrap().is_some());

        // Corrupt JSONL in `swarms/` MUST abort entire sweep with `CorruptLog` and delete ZERO blobs!
        fs::create_dir_all(tmp.path().join("swarms/sw-1")).unwrap();
        fs::write(
            tmp.path().join("swarms/sw-1/board.jsonl"),
            "{not valid json!!!\n",
        )
        .unwrap();
        let err = store
            .gc(false, None)
            .await
            .expect_err("corrupt JSONL must abort GC");
        assert!(matches!(err, BlobStoreError::CorruptLog(_)));
        assert!(
            store.stat(&b_orphan.meta.sha256).await.unwrap().is_some(),
            "zero blobs may be deleted when GC aborts on CorruptLog"
        );

        // Fix the corrupt JSONL -> real sweep deletes ONLY the orphan!
        fs::remove_file(tmp.path().join("swarms/sw-1/board.jsonl")).unwrap();
        let r_real = store.gc(false, None).await.unwrap();
        assert_eq!(r_real.deleted_blobs, 1);
        assert_eq!(r_real.reclaimed_bytes, b"blob-orphan".len() as u64);
        assert!(store.stat(&b_orphan.meta.sha256).await.unwrap().is_none());
        assert!(store.stat(&b_pinned.meta.sha256).await.unwrap().is_some());
        assert!(store.stat(&b_session.meta.sha256).await.unwrap().is_some());
        assert!(store.stat(&b_board.meta.sha256).await.unwrap().is_some());

        // Unpin `b_pinned` -> next GC deletes it too!
        let unpinned = store.unpin(&b_pinned.meta.sha256).await.unwrap();
        assert_eq!(unpinned.retention, ArtifactRetention::Reachable);
        let r_after_unpin = store.gc(false, None).await.unwrap();
        assert_eq!(r_after_unpin.deleted_blobs, 1);
        assert!(store.stat(&b_pinned.meta.sha256).await.unwrap().is_none());
    }
}
