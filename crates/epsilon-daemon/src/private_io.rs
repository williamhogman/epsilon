//! Canonical fail-closed private file and directory I/O primitives for `epsilon-daemon` (`PR-08`).
//!
//! Enforces non-symlink traversal, `0700` private directories, `0600` regular files,
//! `O_NOFOLLOW`/`O_NONBLOCK` reads with hard byte caps, and crash-safe temp-file + `sync_all` +
//! atomic `rename` + parent-directory `fsync` writes across all daemon stores.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{CoreError, CoreResult};
use rand::TryRngCore as _;
use rand::rngs::OsRng;
use serde::Serialize;
use serde::de::DeserializeOwned;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn io_err(ctx: &str, path: &Path, err: std::io::Error) -> CoreError {
    CoreError::Io(format!("{ctx} '{}': {err}", path.display()))
}

pub(crate) fn non_empty_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Fail closed if `path` exists and is a symlink or non-directory. Missing paths return `Ok(())`.
pub(crate) fn ensure_non_symlink_dir(path: &Path) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CoreError::InvalidState(format!(
            "refusing to traverse symlink directory '{}'",
            path.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(CoreError::InvalidState(format!(
            "expected directory at '{}'",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err("inspect directory", path, err)),
    }
}

fn fchmod_dir_0700_no_follow(dir: &Path) -> CoreResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(|e| io_err("open private directory", dir, e))?;
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| io_err("chmod 0700 private directory", dir, e))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Ensure `dir` exists as a non-symlink directory, creating missing directories with mode `0700`.
pub(crate) fn ensure_private_dir(dir: &Path) -> CoreResult<()> {
    ensure_non_symlink_dir(dir)?;
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| io_err("create private directory", dir, e))?;
    fchmod_dir_0700_no_follow(dir)
}

/// Create `path` (non-recursively) if missing and unconditionally enforce mode `0700` via
/// `O_DIRECTORY | O_NOFOLLOW` so symlinks and looser permissions fail closed.
pub(crate) fn ensure_private_dir_0700(path: &Path) -> CoreResult<()> {
    ensure_non_symlink_dir(path)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err("create private directory", path, e)),
    }
    fchmod_dir_0700_no_follow(path)
}

/// Fail closed on any symlink (live or dangling) or non-regular file at `path`.
/// Returns `Ok(true)` if an existing regular file is present, `Ok(false)` if missing.
pub(crate) fn ensure_regular_or_missing_no_symlink(path: &Path) -> CoreResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CoreError::InvalidState(format!(
            "refusing to follow symlink at '{}'",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(CoreError::InvalidState(format!(
            "refusing non-regular file at '{}'",
            path.display()
        ))),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_err("inspect", path, err)),
    }
}

/// Fsync a non-symlink directory fd so newly created, renamed, or unlinked entries are durable.
pub(crate) fn sync_dir(dir: &Path) -> CoreResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)
            .map_err(|e| io_err("open directory for fsync", dir, e))?;
        dir_file
            .sync_all()
            .map_err(|e| io_err("fsync directory", dir, e))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn unique_tmp_path(dir: &Path, target: &Path) -> CoreResult<PathBuf> {
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("tmp");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|e| CoreError::Io(format!("OS CSPRNG failed: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        suffix.push(HEX[(b >> 4) as usize] as char);
        suffix.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(dir.join(format!(".{base}.tmp.{}.{seq}.{suffix}", std::process::id())))
}

/// Atomically persist `bytes` to `target` via explicit `tmp_path` using `0600` + `create_new` +
/// `O_NOFOLLOW` + `sync_all` + `rename` + parent-directory `fsync` (`PR-08`).
pub(crate) fn write_private_bytes_via_tmp(
    target: &Path,
    tmp_path: &Path,
    bytes: &[u8],
) -> CoreResult<()> {
    ensure_regular_or_missing_no_symlink(target)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(tmp_path)
        .map_err(|e| io_err("open temp file", tmp_path, e))?;

    let write_and_rename = (|| -> CoreResult<()> {
        let meta = file
            .metadata()
            .map_err(|e| io_err("stat temp file", tmp_path, e))?;
        if !meta.is_file() {
            return Err(CoreError::InvalidState(format!(
                "temp file '{}' is not a regular file",
                tmp_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| io_err("chmod 0600 temp file", tmp_path, e))?;
            }
        }
        file.write_all(bytes)
            .map_err(|e| io_err("write temp file", tmp_path, e))?;
        file.flush()
            .map_err(|e| io_err("flush temp file", tmp_path, e))?;
        file.sync_all()
            .map_err(|e| io_err("sync_all temp file", tmp_path, e))?;
        drop(file);
        ensure_regular_or_missing_no_symlink(target)?;
        fs::rename(tmp_path, target).map_err(|e| {
            CoreError::Io(format!(
                "rename '{}' -> '{}': {e}",
                tmp_path.display(),
                target.display()
            ))
        })
    })();

    if let Err(err) = write_and_rename {
        let _ = fs::remove_file(tmp_path);
        return Err(err);
    }
    sync_dir(non_empty_parent(target))
}

/// Ensure `dir` exists (`0700` on create) and atomically write `bytes` to `path` (`0600`).
pub(crate) fn write_private_bytes_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> CoreResult<()> {
    ensure_private_dir(dir)?;
    let tmp_path = unique_tmp_path(dir, path)?;
    write_private_bytes_via_tmp(path, &tmp_path, bytes)
}

/// Create missing parent directories and atomically write `bytes` to `target` (`0600`).
pub(crate) fn write_private_bytes_atomic_creating_parents(
    target: &Path,
    bytes: &[u8],
) -> CoreResult<()> {
    let parent = non_empty_parent(target);
    if target.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| io_err("create_dir_all", parent, e))?;
    }
    let tmp_path = unique_tmp_path(parent, target)?;
    write_private_bytes_via_tmp(target, &tmp_path, bytes)
}

/// Append `line_bytes` + `\n` to a private `0600` non-symlink file (`O_NOFOLLOW`, `sync_data`,
/// and parent-dir `fsync` on new file creation).
pub(crate) fn append_private_line(
    dir: Option<&Path>,
    path: &Path,
    line_bytes: &[u8],
) -> CoreResult<()> {
    if let Some(d) = dir {
        ensure_private_dir(d)?;
    } else if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| io_err("create_dir_all", parent, e))?;
    }
    let existed = ensure_regular_or_missing_no_symlink(path)?;

    let mut existing = OpenOptions::new();
    existing.write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        existing.custom_flags(libc::O_NOFOLLOW);
    }

    let (mut file, created_new) = match existing.open(path) {
        Ok(f) => (f, false),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut create = OpenOptions::new();
            create.write(true).append(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                create.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match create.open(path) {
                Ok(f) => (f, true),
                Err(ce) if ce.kind() == ErrorKind::AlreadyExists => (
                    existing
                        .open(path)
                        .map_err(|e| io_err("open for append", path, e))?,
                    false,
                ),
                Err(ce) => return Err(io_err("create for append", path, ce)),
            }
        }
        Err(e) => return Err(io_err("open for append", path, e)),
    };

    let meta = file.metadata().map_err(|e| io_err("stat", path, e))?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "path '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| io_err("chmod 0600", path, e))?;
        }
    }

    let mut buf = Vec::with_capacity(line_bytes.len() + 1);
    buf.extend_from_slice(line_bytes);
    buf.push(b'\n');
    file.write_all(&buf)
        .map_err(|e| io_err("append", path, e))?;
    file.flush().map_err(|e| io_err("flush", path, e))?;
    file.sync_data().map_err(|e| io_err("sync_data", path, e))?;
    drop(file);

    if created_new || !existed {
        sync_dir(non_empty_parent(path))?;
    }
    Ok(())
}

/// Open an existing regular file without following symlinks (`O_NOFOLLOW | O_NONBLOCK`).
/// Returns `Ok(None)` when missing.
pub(crate) fn open_readonly_regular_no_follow(path: &Path) -> CoreResult<Option<File>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CoreError::InvalidState(format!(
                "refusing symlink file '{}'",
                path.display()
            )));
        }
        Err(e) => return Err(io_err("open", path, e)),
    };
    let meta = file.metadata().map_err(|e| io_err("stat", path, e))?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "refusing non-regular file '{}'",
            path.display()
        )));
    }
    Ok(Some(file))
}

/// Read a bounded regular non-symlink file, returning `Ok(None)` when `dir` or `path` is missing.
pub(crate) fn read_private_bytes_bounded(
    dir: Option<&Path>,
    path: &Path,
    max_bytes: u64,
    require_private_mode: bool,
) -> CoreResult<Option<Vec<u8>>> {
    if let Some(d) = dir {
        ensure_non_symlink_dir(d)?;
        if !d.exists() {
            return Ok(None);
        }
    }
    let Some(file) = open_readonly_regular_no_follow(path)? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(|e| io_err("stat", path, e))?;
    if meta.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "file '{}' size {} exceeds limit {max_bytes}",
            path.display(),
            meta.len()
        )));
    }
    #[cfg(unix)]
    if require_private_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CoreError::InvalidState(format!(
                "refusing file '{}' with insecure permissions {:04o} (expected 0600)",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_mode;

    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| io_err("read", path, e))?;
    if raw.len() as u64 > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "file '{}' exceeded {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(Some(raw))
}

pub(crate) fn write_private_json_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| CoreError::InvalidEntry(format!("serialize JSON failed: {e}")))?;
    bytes.push(b'\n');
    write_private_bytes_atomic(dir, path, &bytes)
}

pub(crate) fn write_private_json_compact_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
    max_bytes: usize,
) -> CoreResult<()> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| CoreError::InvalidEntry(format!("serialize JSON failed: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "refusing to write oversized JSON '{}' ({} bytes > max {max_bytes} bytes)",
            path.display(),
            bytes.len()
        )));
    }
    write_private_bytes_atomic(dir, path, &bytes)
}

pub(crate) fn read_private_json<T: DeserializeOwned>(
    dir: &Path,
    path: &Path,
    max_bytes: u64,
) -> CoreResult<Option<T>> {
    let Some(raw) = read_private_bytes_bounded(Some(dir), path, max_bytes, true)? else {
        return Ok(None);
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| CoreError::InvalidState(format!("corrupt JSON in '{}': {e}", path.display())))
}

pub(crate) fn read_private_json_or_default<T: DeserializeOwned + Default>(
    dir: &Path,
    path: &Path,
    max_bytes: usize,
) -> CoreResult<T> {
    let Some(raw) = read_private_bytes_bounded(Some(dir), path, max_bytes as u64, false)? else {
        return Ok(T::default());
    };
    serde_json::from_slice(&raw)
        .map_err(|e| CoreError::InvalidState(format!("corrupt JSON in '{}': {e}", path.display())))
}

pub(crate) fn append_private_jsonl_line<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    let line = serde_json::to_string(value)
        .map_err(|e| CoreError::InvalidEntry(format!("serialize JSONL failed: {e}")))?;
    append_private_line(Some(dir), path, line.as_bytes())
}

pub(crate) fn write_private_jsonl_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    rows: &[T],
) -> CoreResult<()> {
    let mut buf = Vec::new();
    for row in rows {
        let line = serde_json::to_string(row)
            .map_err(|e| CoreError::InvalidEntry(format!("serialize JSONL failed: {e}")))?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    write_private_bytes_atomic(dir, path, &buf)
}

pub(crate) fn read_private_jsonl_lines<T: DeserializeOwned>(
    dir: &Path,
    path: &Path,
    max_bytes: u64,
) -> CoreResult<Vec<T>> {
    let Some(raw) = read_private_bytes_bounded(Some(dir), path, max_bytes, false)? else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8(raw).map_err(|e| {
        CoreError::InvalidState(format!("file '{}' is not valid UTF-8: {e}", path.display()))
    })?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: T = serde_json::from_str(trimmed).map_err(|e| {
            CoreError::InvalidState(format!(
                "corrupt JSONL line {} in '{}': {e}",
                idx + 1,
                path.display()
            ))
        })?;
        out.push(parsed);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        key: String,
        seq: u64,
    }

    #[test]
    fn json_and_jsonl_roundtrip_and_size_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("priv");
        let json_path = dir.join("sample.json");
        let jsonl_path = dir.join("sample.jsonl");

        assert_eq!(
            read_private_json::<Sample>(&dir, &json_path, 4096).unwrap(),
            None
        );
        assert_eq!(
            read_private_json_or_default::<Sample>(&dir, &json_path, 4096).unwrap(),
            Sample::default()
        );

        let v = Sample {
            key: "alpha".to_owned(),
            seq: 7,
        };
        write_private_json_atomic(&dir, &json_path, &v).unwrap();
        assert_eq!(
            read_private_json::<Sample>(&dir, &json_path, 4096).unwrap(),
            Some(v)
        );
        assert!(read_private_json::<Sample>(&dir, &json_path, 4).is_err());

        for (key, seq) in [("one", 1), ("two", 2)] {
            append_private_jsonl_line(
                &dir,
                &jsonl_path,
                &Sample {
                    key: key.into(),
                    seq,
                },
            )
            .unwrap();
        }
        let rows: Vec<Sample> = read_private_jsonl_lines(&dir, &jsonl_path, 4096).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].seq, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&json_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&json_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                read_private_json::<Sample>(&dir, &json_path, 4096).is_err(),
                "0644 file must fail closed when require_private_mode=true"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_dir_and_file_fail_closed() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real");
        ensure_private_dir_0700(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir_0700(&real_dir).unwrap();
        assert_eq!(
            fs::metadata(&real_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let sym_dir = tmp.path().join("sym_dir");
        symlink(&real_dir, &sym_dir).unwrap();
        assert!(ensure_private_dir(&sym_dir).is_err());
        assert!(ensure_private_dir_0700(&sym_dir).is_err());
        assert!(read_private_json::<Sample>(&sym_dir, &sym_dir.join("x.json"), 1024).is_err());

        let real_file = real_dir.join("real.json");
        let sym_file = real_dir.join("sym.json");
        symlink(&real_file, &sym_file).unwrap();
        assert!(
            write_private_json_atomic(
                &real_dir,
                &sym_file,
                &Sample {
                    key: "x".into(),
                    seq: 1
                }
            )
            .is_err()
        );
        assert!(read_private_json::<Sample>(&real_dir, &sym_file, 1024).is_err());
    }
}
