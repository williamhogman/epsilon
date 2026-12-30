//! OS [`SafeFileReader`] implementation enforcing pinned `FileRootRef` containment,
//! component-wise `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, `fstat` (`S_ISREG` +
//! `st_nlink == 1`), `/proc/self/fd` / `F_GETPATH` secondary root verification, true `O(slice)`
//! `seek` reads, Tier 0/1/2 secret exclusion, and `git -C <repo> show` fallback (`GAP-1`, `GAP-2`).

use std::ffi::CString;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::classifier::{
    SafeFileError, SafeFileReader, SafeFileSlice, SafeFileStat, StreamingSecretScanner,
    check_raster_image_dimensions, check_tier0_and_tier1_rel_path, check_tier0_root_path,
    scan_content_for_secrets, sniff_media_type,
};
use crate::types::{
    ArtifactReadSlice, IncrementalSha256, MAX_FILE_READ_LINE_BYTES, MAX_FILE_READ_LINES,
    MAX_PRESENTATION_CHUNK_BYTES, Sha256Digest, extract_table_preview_from_bytes, is_valid_git_oid,
};

const HEADER_PREFIX_BYTES: usize = 64 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum file size for counting exact `total_lines` past the requested line window.
pub const MAX_EXACT_LINE_COUNT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Output of [`read_lines_slice_from_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinesSliceOutput {
    pub bytes: Vec<u8>,
    pub offset: u64,
    pub eof: bool,
    pub total_lines: Option<u32>,
}

/// Read an inclusive 1-indexed line slice strictly bounded by [`MAX_FILE_READ_LINES`] and
/// [`MAX_FILE_READ_LINE_BYTES`].
pub fn read_lines_slice_from_file(
    file: &mut File,
    total_bytes: u64,
    start_line: u32,
    end_line: u32,
) -> Result<LinesSliceOutput, String> {
    if start_line == 0 || end_line < start_line {
        return Err(format!(
            "invalid line range {start_line}..={end_line}: must be 1-indexed with end >= start"
        ));
    }

    let capped_end = start_line
        .saturating_add(MAX_FILE_READ_LINES.saturating_sub(1))
        .min(end_line);
    let capped_by_lines = capped_end < end_line;

    file.seek(SeekFrom::Start(0))
        .map_err(|err| format!("seek failed: {err}"))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    let mut out = Vec::new();
    let mut line_buf = Vec::new();
    let mut cur_line: u32 = 0;
    let mut byte_cursor: u64 = 0;
    let mut slice_offset: Option<u64> = None;
    let mut truncated = false;
    let mut reached_eof = false;
    let count_all_lines = total_bytes <= MAX_EXACT_LINE_COUNT_FILE_BYTES;

    loop {
        line_buf.clear();
        let n = reader
            .read_until(b'\n', &mut line_buf)
            .map_err(|err| format!("read_until failed: {err}"))?;
        if n == 0 {
            reached_eof = true;
            break;
        }
        cur_line = cur_line.saturating_add(1);
        let line_start = byte_cursor;
        byte_cursor = byte_cursor.saturating_add(n as u64);

        if cur_line >= start_line && cur_line <= capped_end {
            if slice_offset.is_none() {
                slice_offset = Some(line_start);
            }
            if out.len() + n <= MAX_FILE_READ_LINE_BYTES {
                out.extend_from_slice(&line_buf);
            } else {
                let remaining = MAX_FILE_READ_LINE_BYTES.saturating_sub(out.len());
                if remaining > 0 && out.is_empty() {
                    out.extend_from_slice(&line_buf[..remaining]);
                }
                truncated = true;
                if !count_all_lines {
                    break;
                }
            }
        } else if cur_line > capped_end {
            if capped_by_lines {
                truncated = true;
            }
            if !count_all_lines {
                break;
            }
        }
    }

    let offset = slice_offset.unwrap_or(total_bytes);
    let total_lines = if reached_eof { Some(cur_line) } else { None };
    let eof = reached_eof && !truncated && cur_line <= capped_end;

    Ok(LinesSliceOutput {
        bytes: out,
        offset,
        eof,
        total_lines,
    })
}

/// Real OS implementation of [`SafeFileReader`] for the persistent daemon.
#[derive(Debug, Clone)]
pub struct OsSafeFileReader {
    epsilon_home: Option<PathBuf>,
}

impl OsSafeFileReader {
    pub fn new(epsilon_home: Option<PathBuf>) -> Self {
        Self { epsilon_home }
    }

    pub fn epsilon_home(&self) -> Option<&Path> {
        self.epsilon_home.as_deref()
    }
}

struct OpenedSafeFile {
    file: File,
    leaf_name: String,
    size_bytes: u64,
    ino: u64,
    mtime_ns: i128,
    modified_at_ms: Option<u64>,
}

fn weak_etag(size_bytes: u64, mtime_ns: i128, ino: u64) -> String {
    format!("W/\"{size_bytes}:{mtime_ns}:{ino}\"")
}

fn strong_etag(sha256: &Sha256Digest) -> String {
    format!("\"{}\"", sha256.as_str())
}

fn count_lines_in_bytes(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    let total = if bytes.last() == Some(&b'\n') {
        newlines
    } else {
        newlines + 1
    };
    u32::try_from(total).unwrap_or(u32::MAX)
}

/// If the current process is executing inside a private per-session `TMPDIR` provisioned by an
/// outer epsilon agent session (`.../.epsilon/tmp/<EPSILON_SESSION>`), return that canonicalized
/// session `TMPDIR` path. Never activates for production daemons running outside an agent session.
pub fn active_outer_session_tmpdir() -> Option<PathBuf> {
    let sess = std::env::var("EPSILON_SESSION").ok()?;
    let sess = sess.trim();
    if sess.is_empty() || !sess.starts_with("sess-") {
        return None;
    }
    let tmpdir = std::env::var("TMPDIR").ok()?;
    let tmp_path = PathBuf::from(tmpdir.trim());
    let canon = std::fs::canonicalize(&tmp_path).unwrap_or(tmp_path);
    let comps: Vec<&str> = canon
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    let matches_session_tmp = comps
        .windows(3)
        .any(|w| w[0] == ".epsilon" && w[1] == "tmp" && w[2] == sess);
    if matches_session_tmp {
        Some(canon)
    } else {
        None
    }
}

/// Strip strictly this process's own outer session `TMPDIR` prefix (if active and `path` is a
/// strict descendant) so hermetic `TempDir::new()` tests run inside an epsilon agent session do
/// not false-positive on the outer agent's `~/.epsilon/tmp/sess-...`, while all Tier 0 checks on
/// inner `.epsilon` paths, `epsilon_home`, and any path outside this session's `TMPDIR` remain
/// strictly enforced.
pub fn normalize_path_for_tier0_check(path_str: &str, outer_tmpdir: Option<&Path>) -> String {
    let Some(tmpdir) = outer_tmpdir else {
        return path_str.to_owned();
    };
    let candidate = Path::new(path_str);
    if let Ok(rel) = candidate.strip_prefix(tmpdir)
        && !rel.as_os_str().is_empty()
    {
        return format!("/{}", rel.to_string_lossy());
    }
    path_str.to_owned()
}

fn canonicalize_root_checked(
    root_path: &str,
    epsilon_home: Option<&Path>,
) -> Result<PathBuf, SafeFileError> {
    let outer_tmpdir = active_outer_session_tmpdir();
    let raw_root_norm = normalize_path_for_tier0_check(root_path, outer_tmpdir.as_deref());
    let raw_home_norm = epsilon_home
        .map(|p| normalize_path_for_tier0_check(&p.to_string_lossy(), outer_tmpdir.as_deref()));
    check_tier0_root_path(&raw_root_norm, raw_home_norm.as_deref())?;

    let canon_root = std::fs::canonicalize(root_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SafeFileError::UnsupportedRoot(format!("root '{root_path}' does not exist"))
        } else {
            SafeFileError::Io(format!("canonicalize root '{root_path}': {err}"))
        }
    })?;
    let meta = std::fs::metadata(&canon_root).map_err(|err| {
        SafeFileError::Io(format!(
            "stat canonical root '{}': {err}",
            canon_root.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(SafeFileError::UnsupportedRoot(format!(
            "root '{}' is not a directory",
            canon_root.display()
        )));
    }

    let canon_root_norm =
        normalize_path_for_tier0_check(&canon_root.to_string_lossy(), outer_tmpdir.as_deref());
    let canon_home_norm = epsilon_home.map(|p| {
        let canon_h = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        normalize_path_for_tier0_check(&canon_h.to_string_lossy(), outer_tmpdir.as_deref())
    });
    check_tier0_root_path(&canon_root_norm, canon_home_norm.as_deref())?;

    Ok(canon_root)
}

#[cfg(unix)]
fn check_fd_path_still_under_root(
    fd: &OwnedFd,
    canon_root: &Path,
    rel_path: &str,
) -> Result<(), SafeFileError> {
    #[cfg(target_os = "linux")]
    let resolved = {
        let proc_link = format!("/proc/self/fd/{}", fd.as_raw_fd());
        std::fs::read_link(&proc_link).map_err(|err| {
            SafeFileError::RootEscaped(format!(
                "failed secondary /proc/self/fd check for '{rel_path}': {err}"
            ))
        })?
    };

    #[cfg(target_os = "macos")]
    let resolved = {
        let mut buf = [0u8; libc::PATH_MAX as usize];
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(SafeFileError::RootEscaped(format!(
                "failed secondary F_GETPATH check for '{rel_path}': {err}"
            )));
        }
        let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..nul_pos]))
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let resolved: PathBuf = {
        let _ = fd;
        canon_root.join(rel_path)
    };

    let tail = resolved.strip_prefix(canon_root).map_err(|_| {
        SafeFileError::RootEscaped(format!(
            "opened descriptor for '{rel_path}' escaped pinned root"
        ))
    })?;

    let mut tail_segs = Vec::new();
    for comp in tail.components() {
        let s = comp
            .as_os_str()
            .to_str()
            .ok_or_else(|| SafeFileError::InvalidPath("non-UTF-8 resolved path".to_owned()))?;
        tail_segs.push(s);
    }
    let tail_rel = tail_segs.join("/");
    check_tier0_and_tier1_rel_path(&tail_rel)?;
    Ok(())
}

#[cfg(unix)]
fn is_symlink_via_fstatat(dir_fd: i32, c_name: &CString) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
fn open_verified_file_sync(
    root_path: &str,
    rel_path: &str,
    epsilon_home: Option<&Path>,
) -> Result<OpenedSafeFile, SafeFileError> {
    // 1. Pre-open Tier 0 & Tier 1 checks BEFORE any filesystem syscall (zero existence oracle!).
    check_tier0_and_tier1_rel_path(rel_path)?;
    let canon_root = canonicalize_root_checked(root_path, epsilon_home)?;

    let segments: Vec<&str> = rel_path.split('/').collect();
    let (parent_segs, leaf) = (
        &segments[..segments.len() - 1],
        segments[segments.len() - 1],
    );

    // 2. Pin root directory fd.
    let c_root = CString::new(canon_root.as_os_str().as_bytes())
        .map_err(|_| SafeFileError::InvalidPath("root path contains NUL".to_owned()))?;
    let root_raw = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        let err = std::io::Error::last_os_error();
        return Err(SafeFileError::Io(format!(
            "open pinned root '{}': {err}",
            canon_root.display()
        )));
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    // 3. Component-wise `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` walk.
    for seg in parent_segs {
        let c_seg = CString::new(*seg)
            .map_err(|_| SafeFileError::InvalidPath("segment contains NUL".to_owned()))?;
        let next_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ELOOP) => Err(SafeFileError::SymlinkDenied(rel_path.to_owned())),
                Some(libc::ENOTDIR) => {
                    if is_symlink_via_fstatat(cur_fd.as_raw_fd(), &c_seg) {
                        Err(SafeFileError::SymlinkDenied(rel_path.to_owned()))
                    } else {
                        Err(SafeFileError::NotFound(rel_path.to_owned()))
                    }
                }
                Some(libc::ENOENT) => Err(SafeFileError::NotFound(rel_path.to_owned())),
                _ => Err(SafeFileError::Io(format!(
                    "openat intermediate dir '{seg}' for '{rel_path}': {err}"
                ))),
            };
        }
        cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    // 4. Open leaf with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
    let c_leaf = CString::new(leaf)
        .map_err(|_| SafeFileError::InvalidPath("leaf contains NUL".to_owned()))?;
    let leaf_raw = unsafe {
        libc::openat(
            cur_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if leaf_raw < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(SafeFileError::SymlinkDenied(rel_path.to_owned())),
            Some(libc::ENOENT) => Err(SafeFileError::NotFound(rel_path.to_owned())),
            Some(libc::EISDIR) => Err(SafeFileError::NotRegularFile(rel_path.to_owned())),
            _ => Err(SafeFileError::Io(format!(
                "openat leaf '{rel_path}': {err}"
            ))),
        };
    }
    let leaf_fd = unsafe { OwnedFd::from_raw_fd(leaf_raw) };
    drop(cur_fd);

    // 5. Post-open `fstat(leaf_fd)`: require `S_ISREG` + `st_nlink == 1`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(leaf_fd.as_raw_fd(), &mut st) } < 0 {
        let err = std::io::Error::last_os_error();
        return Err(SafeFileError::Io(format!("fstat '{rel_path}': {err}")));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SafeFileError::NotRegularFile(rel_path.to_owned()));
    }
    #[allow(clippy::unnecessary_cast)]
    let nlink = st.st_nlink as u64;
    if nlink != 1 {
        return Err(SafeFileError::HardlinkDenied { nlink });
    }

    // 6. Secondary OS fd-path check (`/proc/self/fd/<fd>` or `fcntl(F_GETPATH)`).
    check_fd_path_still_under_root(&leaf_fd, &canon_root, rel_path)?;

    let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
    let ino = st.st_ino;
    let mtime_sec = i128::from(st.st_mtime);
    let mtime_nsec = i128::from(st.st_mtime_nsec);
    let mtime_ns = mtime_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(mtime_nsec);
    let modified_at_ms = if mtime_sec >= 0 {
        u64::try_from(
            mtime_sec
                .saturating_mul(1_000)
                .saturating_add(mtime_nsec / 1_000_000),
        )
        .ok()
    } else {
        None
    };

    Ok(OpenedSafeFile {
        file: File::from(leaf_fd),
        leaf_name: leaf.to_owned(),
        size_bytes,
        ino,
        mtime_ns,
        modified_at_ms,
    })
}

fn read_header_prefix(file: &mut File, size_bytes: u64) -> Result<Vec<u8>, SafeFileError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|err| SafeFileError::Io(format!("seek header prefix: {err}")))?;
    let to_read = (size_bytes.min(HEADER_PREFIX_BYTES as u64)) as usize;
    let mut prefix = Vec::with_capacity(to_read);
    file.by_ref()
        .take(to_read as u64)
        .read_to_end(&mut prefix)
        .map_err(|err| SafeFileError::Io(format!("read header prefix: {err}")))?;
    Ok(prefix)
}

#[async_trait]
impl SafeFileReader for OsSafeFileReader {
    async fn stat_file(
        &self,
        root_path: &str,
        rel_path: &str,
        compute_sha256: bool,
    ) -> Result<SafeFileStat, SafeFileError> {
        let root = root_path.to_owned();
        let rel = rel_path.to_owned();
        let home = self.epsilon_home.clone();

        tokio::task::spawn_blocking(move || {
            let mut opened = open_verified_file_sync(&root, &rel, home.as_deref())?;
            let prefix = read_header_prefix(&mut opened.file, opened.size_bytes)?;
            let sniff_window = &prefix[..prefix.len().min(8192)];
            let (media_type, is_binary) = sniff_media_type(&opened.leaf_name, sniff_window);
            check_raster_image_dimensions(&prefix)?;
            scan_content_for_secrets(&prefix)?;

            if compute_sha256 {
                opened
                    .file
                    .seek(SeekFrom::Start(0))
                    .map_err(|err| SafeFileError::Io(format!("seek for sha256: {err}")))?;
                let mut hasher = IncrementalSha256::new();
                let mut scanner = StreamingSecretScanner::new();
                let mut buf = [0u8; STREAM_CHUNK_BYTES];
                let mut newlines: u64 = 0;
                let mut total_read: u64 = 0;
                let mut last_byte: Option<u8> = None;

                loop {
                    let n = opened
                        .file
                        .read(&mut buf)
                        .map_err(|err| SafeFileError::Io(format!("read for sha256: {err}")))?;
                    if n == 0 {
                        break;
                    }
                    let chunk = &buf[..n];
                    scanner.scan_chunk(chunk)?;
                    hasher.update(chunk);
                    if !is_binary {
                        newlines += chunk.iter().filter(|&&b| b == b'\n').count() as u64;
                        last_byte = chunk.last().copied();
                    }
                    total_read = total_read.saturating_add(n as u64);
                }

                let digest = Sha256Digest::parse(hasher.finalize_hex())
                    .map_err(|err| SafeFileError::Io(format!("sha256 format error: {err}")))?;
                let line_count = if !is_binary {
                    let lines = if total_read == 0 {
                        0
                    } else if last_byte == Some(b'\n') {
                        newlines
                    } else {
                        newlines + 1
                    };
                    Some(u32::try_from(lines).unwrap_or(u32::MAX))
                } else {
                    None
                };
                let etag = strong_etag(&digest);
                return Ok(SafeFileStat {
                    size_bytes: total_read,
                    modified_at_ms: opened.modified_at_ms,
                    media_type,
                    is_binary,
                    line_count,
                    sha256: Some(digest),
                    etag,
                });
            }

            let line_count = if !is_binary && opened.size_bytes <= MAX_FILE_READ_LINE_BYTES as u64 {
                opened
                    .file
                    .seek(SeekFrom::Start(0))
                    .map_err(|err| SafeFileError::Io(format!("seek for line count: {err}")))?;
                let mut full = Vec::with_capacity(opened.size_bytes as usize);
                opened
                    .file
                    .by_ref()
                    .take(MAX_FILE_READ_LINE_BYTES as u64)
                    .read_to_end(&mut full)
                    .map_err(|err| SafeFileError::Io(format!("read for line count: {err}")))?;
                scan_content_for_secrets(&full)?;
                Some(count_lines_in_bytes(&full))
            } else {
                None
            };

            let etag = weak_etag(opened.size_bytes, opened.mtime_ns, opened.ino);
            Ok(SafeFileStat {
                size_bytes: opened.size_bytes,
                modified_at_ms: opened.modified_at_ms,
                media_type,
                is_binary,
                line_count,
                sha256: None,
                etag,
            })
        })
        .await
        .map_err(|err| SafeFileError::Io(format!("spawn_blocking join error: {err}")))?
    }

    async fn read_slice(
        &self,
        root_path: &str,
        rel_path: &str,
        slice: &ArtifactReadSlice,
        max_file_bytes: u64,
    ) -> Result<SafeFileSlice, SafeFileError> {
        let root = root_path.to_owned();
        let rel = rel_path.to_owned();
        let slice_owned = slice.clone();
        let home = self.epsilon_home.clone();

        tokio::task::spawn_blocking(move || {
            let mut opened = open_verified_file_sync(&root, &rel, home.as_deref())?;
            if max_file_bytes > 0 && opened.size_bytes > max_file_bytes {
                return Err(SafeFileError::TooLarge {
                    size_bytes: opened.size_bytes,
                    max_bytes: max_file_bytes,
                });
            }

            let prefix = read_header_prefix(&mut opened.file, opened.size_bytes)?;
            let sniff_window = &prefix[..prefix.len().min(8192)];
            let (media_type, is_binary) = sniff_media_type(&opened.leaf_name, sniff_window);
            check_raster_image_dimensions(&prefix)?;
            scan_content_for_secrets(&prefix)?;

            let total_bytes = opened.size_bytes;
            match slice_owned {
                ArtifactReadSlice::Bytes { offset, max_bytes } => {
                    let cap = max_bytes.min(MAX_PRESENTATION_CHUNK_BYTES);
                    let bytes = if offset >= total_bytes {
                        Vec::new()
                    } else {
                        const SECRET_OVERLAP_BYTES: u64 = 512;
                        let to_read = (total_bytes - offset).min(cap as u64);
                        let scan_start = offset.saturating_sub(SECRET_OVERLAP_BYTES);
                        let scan_end = offset
                            .saturating_add(to_read)
                            .saturating_add(SECRET_OVERLAP_BYTES)
                            .min(total_bytes);
                        let scan_len = (scan_end - scan_start) as usize;
                        opened
                            .file
                            .seek(SeekFrom::Start(scan_start))
                            .map_err(|err| SafeFileError::Io(format!("seek slice: {err}")))?;
                        let mut window_buf = Vec::with_capacity(scan_len);
                        opened
                            .file
                            .by_ref()
                            .take(scan_len as u64)
                            .read_to_end(&mut window_buf)
                            .map_err(|err| SafeFileError::Io(format!("read slice: {err}")))?;
                        scan_content_for_secrets(&window_buf)?;
                        let rel_start = (offset - scan_start) as usize;
                        let rel_end = rel_start
                            .saturating_add(to_read as usize)
                            .min(window_buf.len());
                        if rel_start <= rel_end {
                            window_buf[rel_start..rel_end].to_vec()
                        } else {
                            Vec::new()
                        }
                    };
                    let eof = offset.saturating_add(bytes.len() as u64) >= total_bytes;
                    let (sha256, etag) = if offset == 0 && eof && bytes.len() as u64 == total_bytes
                    {
                        let mut hasher = IncrementalSha256::new();
                        hasher.update(&bytes);
                        let digest = Sha256Digest::parse(hasher.finalize_hex()).map_err(|err| {
                            SafeFileError::Io(format!("sha256 format error: {err}"))
                        })?;
                        let etag = strong_etag(&digest);
                        (Some(digest), etag)
                    } else {
                        (None, weak_etag(total_bytes, opened.mtime_ns, opened.ino))
                    };
                    Ok(SafeFileSlice {
                        bytes,
                        offset,
                        total_bytes,
                        eof,
                        total_lines: None,
                        media_type,
                        is_binary,
                        etag,
                        sha256,
                    })
                }
                ArtifactReadSlice::Lines {
                    start_line,
                    end_line,
                } => {
                    let res = read_lines_slice_from_file(
                        &mut opened.file,
                        total_bytes,
                        start_line,
                        end_line,
                    )
                    .map_err(SafeFileError::InvalidPath)?;
                    scan_content_for_secrets(&res.bytes)?;
                    let etag = weak_etag(total_bytes, opened.mtime_ns, opened.ino);
                    Ok(SafeFileSlice {
                        bytes: res.bytes,
                        offset: res.offset,
                        total_bytes,
                        eof: res.eof,
                        total_lines: res.total_lines,
                        media_type,
                        is_binary,
                        etag,
                        sha256: None,
                    })
                }
                ArtifactReadSlice::TablePreview { max_rows, max_cols } => {
                    opened
                        .file
                        .seek(SeekFrom::Start(0))
                        .map_err(|err| SafeFileError::Io(format!("seek table preview: {err}")))?;
                    let limit = MAX_FILE_READ_LINE_BYTES as u64;
                    let mut raw = Vec::new();
                    opened
                        .file
                        .by_ref()
                        .take(limit.saturating_add(1))
                        .read_to_end(&mut raw)
                        .map_err(|err| SafeFileError::Io(format!("read table preview: {err}")))?;
                    let source_truncated = raw.len() as u64 > limit;
                    if source_truncated {
                        raw.truncate(MAX_FILE_READ_LINE_BYTES);
                    }
                    scan_content_for_secrets(&raw)?;
                    let (bytes, eof, total_lines) = extract_table_preview_from_bytes(
                        &raw,
                        max_rows,
                        max_cols,
                        source_truncated,
                    );
                    let etag = weak_etag(total_bytes, opened.mtime_ns, opened.ino);
                    Ok(SafeFileSlice {
                        bytes,
                        offset: 0,
                        total_bytes,
                        eof,
                        total_lines,
                        media_type,
                        is_binary,
                        etag,
                        sha256: None,
                    })
                }
            }
        })
        .await
        .map_err(|err| SafeFileError::Io(format!("spawn_blocking join error: {err}")))?
    }

    async fn read_full_bounded(
        &self,
        root_path: &str,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, SafeFileStat), SafeFileError> {
        let root = root_path.to_owned();
        let rel = rel_path.to_owned();
        let home = self.epsilon_home.clone();

        tokio::task::spawn_blocking(move || {
            let mut opened = open_verified_file_sync(&root, &rel, home.as_deref())?;
            if opened.size_bytes > max_bytes {
                return Err(SafeFileError::TooLarge {
                    size_bytes: opened.size_bytes,
                    max_bytes,
                });
            }

            let cap = usize::try_from(opened.size_bytes)
                .unwrap_or(0)
                .min(1024 * 1024);
            let mut bytes = Vec::with_capacity(cap);
            opened
                .file
                .by_ref()
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|err| SafeFileError::Io(format!("read full bounded '{rel}': {err}")))?;
            if bytes.len() as u64 > max_bytes {
                return Err(SafeFileError::TooLarge {
                    size_bytes: bytes.len() as u64,
                    max_bytes,
                });
            }

            check_raster_image_dimensions(&bytes)?;
            scan_content_for_secrets(&bytes)?;

            let sniff_window = &bytes[..bytes.len().min(8192)];
            let (media_type, is_binary) = sniff_media_type(&opened.leaf_name, sniff_window);
            let mut hasher = IncrementalSha256::new();
            hasher.update(&bytes);
            let digest = Sha256Digest::parse(hasher.finalize_hex())
                .map_err(|err| SafeFileError::Io(format!("sha256 format error: {err}")))?;
            let line_count = if !is_binary {
                Some(count_lines_in_bytes(&bytes))
            } else {
                None
            };
            let etag = strong_etag(&digest);
            let stat = SafeFileStat {
                size_bytes: bytes.len() as u64,
                modified_at_ms: opened.modified_at_ms,
                media_type,
                is_binary,
                line_count,
                sha256: Some(digest),
                etag,
            };
            Ok((bytes, stat))
        })
        .await
        .map_err(|err| SafeFileError::Io(format!("spawn_blocking join error: {err}")))?
    }

    async fn git_show_file(
        &self,
        repo_path: &str,
        git_rev: &str,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, String, bool), SafeFileError> {
        if !is_valid_git_oid(git_rev) {
            return Err(SafeFileError::InvalidPath(format!(
                "invalid git_rev OID '{git_rev}'"
            )));
        }
        // Pre-open Tier 0 & Tier 1 checks before spawning git.
        check_tier0_and_tier1_rel_path(rel_path)?;

        let repo_owned = repo_path.to_owned();
        let home_owned = self.epsilon_home.clone();
        let canon_repo = tokio::task::spawn_blocking(move || {
            canonicalize_root_checked(&repo_owned, home_owned.as_deref())
        })
        .await
        .map_err(|err| SafeFileError::Io(format!("spawn_blocking join error: {err}")))??;

        let spec = format!("{git_rev}:{rel_path}");
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&canon_repo)
            .arg("show")
            .arg(&spec)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| SafeFileError::Io(format!("spawn git show: {err}")))?;

        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| SafeFileError::Io("git show missing stdout pipe".to_owned()))?;
        let child_stderr = child
            .stderr
            .take()
            .ok_or_else(|| SafeFileError::Io("git show missing stderr pipe".to_owned()))?;

        let limit = max_bytes.saturating_add(1);
        let stdout_task = tokio::spawn(async move {
            let mut out = Vec::new();
            let res = child_stdout.take(limit).read_to_end(&mut out).await;
            res.map(|_| out)
        });
        let stderr_task = tokio::spawn(async move {
            let mut err_buf = Vec::new();
            let _ = child_stderr.take(8192).read_to_end(&mut err_buf).await;
            err_buf
        });

        let stdout = stdout_task
            .await
            .map_err(|err| SafeFileError::Io(format!("git show stdout join: {err}")))?
            .map_err(|err| SafeFileError::Io(format!("git show stdout read: {err}")))?;

        if stdout.len() as u64 > max_bytes {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = stderr_task.await;
            return Err(SafeFileError::TooLarge {
                size_bytes: stdout.len() as u64,
                max_bytes,
            });
        }

        let status = child
            .wait()
            .await
            .map_err(|err| SafeFileError::Io(format!("wait git show: {err}")))?;
        let stderr_bytes = stderr_task.await.unwrap_or_default();

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            if stderr.contains("does not exist")
                || stderr.contains("exists on disk, but not in")
                || stderr.contains("invalid object name")
                || stderr.contains("Not a valid object")
                || stderr.contains("bad revision")
            {
                return Err(SafeFileError::NotFound(format!("{git_rev}:{rel_path}")));
            }
            return Err(SafeFileError::Io(format!(
                "git show '{spec}' failed: {}",
                stderr.trim()
            )));
        }

        check_raster_image_dimensions(&stdout)?;
        scan_content_for_secrets(&stdout)?;

        let leaf_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
        let sniff_window = &stdout[..stdout.len().min(8192)];
        let (media_type, is_binary) = sniff_media_type(leaf_name, sniff_window);
        Ok((stdout, media_type, is_binary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[tokio::test]
    async fn zero_oracle_denial_for_existing_and_nonexisting_secret_paths() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_str().unwrap();
        fs::write(tmp.path().join(".env"), "SECRET=1\n").unwrap();
        fs::write(tmp.path().join("server.key"), "dummy\n").unwrap();

        let reader = OsSafeFileReader::new(None);
        // Existing vs non-existing secret paths MUST return identical SecretPathDenied!
        assert_eq!(
            reader.stat_file(root, ".env", false).await,
            Err(SafeFileError::SecretPathDenied)
        );
        assert_eq!(
            reader.stat_file(root, ".env.local", false).await,
            Err(SafeFileError::SecretPathDenied)
        );
        assert_eq!(
            reader.stat_file(root, "server.key", false).await,
            Err(SafeFileError::SecretPathDenied)
        );
        assert_eq!(
            reader.stat_file(root, "nonexistent.key", false).await,
            Err(SafeFileError::SecretPathDenied)
        );
        assert_eq!(
            reader.stat_file(root, ".ｅｎｖ", false).await,
            Err(SafeFileError::SecretPathDenied)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_leaf_intermediate_dir_and_hardlink_are_all_denied() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let root_path = tmp.path();
        let root = root_path.to_str().unwrap();

        let outside_file = outside.path().join("outside.txt");
        fs::write(&outside_file, "outside secret\n").unwrap();

        // 1. Leaf symlink (both external and internal) -> SymlinkDenied
        let target_in = root_path.join("real.txt");
        fs::write(&target_in, "hello\n").unwrap();
        symlink(&target_in, root_path.join("leaf_link.txt")).unwrap();
        symlink(&outside_file, root_path.join("escape_link.txt")).unwrap();

        // 2. Intermediate directory symlink -> SymlinkDenied
        fs::create_dir(root_path.join("real_dir")).unwrap();
        fs::write(root_path.join("real_dir/note.txt"), "inside\n").unwrap();
        symlink(root_path.join("real_dir"), root_path.join("dir_link")).unwrap();

        // 3. Same-FS hardlink (`st_nlink == 2`) -> HardlinkDenied
        let hard_src = root_path.join("hard_src.txt");
        fs::write(&hard_src, "hardlinked content\n").unwrap();
        fs::hard_link(&hard_src, root_path.join("hard_alias.txt")).unwrap();

        let reader = OsSafeFileReader::new(None);
        assert!(matches!(
            reader.stat_file(root, "leaf_link.txt", false).await,
            Err(SafeFileError::SymlinkDenied(_))
        ));
        assert!(matches!(
            reader.stat_file(root, "escape_link.txt", false).await,
            Err(SafeFileError::SymlinkDenied(_))
        ));
        assert!(matches!(
            reader.stat_file(root, "dir_link/note.txt", false).await,
            Err(SafeFileError::SymlinkDenied(_))
        ));
        assert_eq!(
            reader.stat_file(root, "hard_alias.txt", false).await,
            Err(SafeFileError::HardlinkDenied { nlink: 2 })
        );
        // Normal regular file with st_nlink == 1 succeeds!
        let stat = reader.stat_file(root, "real.txt", true).await.unwrap();
        assert_eq!(stat.size_bytes, 6);
        assert_eq!(stat.line_count, Some(1));
        assert_eq!(
            stat.sha256.unwrap().as_str(),
            IncrementalSha256::hash_hex(b"hello\n")
        );
    }

    #[tokio::test]
    async fn o_slice_byte_seek_line_range_and_tier2_content_scan() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_str().unwrap();
        fs::write(
            tmp.path().join("code.rs"),
            "fn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\n",
        )
        .unwrap();
        fs::write(
            tmp.path().join("leaked.txt"),
            concat!(
                "ok line\ntoken=",
                "ghp_",
                "1234567890abcdefghij1234567890\n"
            ),
        )
        .unwrap();

        let reader = OsSafeFileReader::new(None);

        let bslice = reader
            .read_slice(
                root,
                "code.rs",
                &ArtifactReadSlice::Bytes {
                    offset: 10,
                    max_bytes: 10,
                },
                1024 * 1024,
            )
            .await
            .unwrap();
        assert_eq!(bslice.bytes, b"fn b() {}\n");
        assert_eq!(bslice.offset, 10);
        assert!(!bslice.eof);
        assert_eq!(bslice.media_type, "text/x-rust");

        let lslice = reader
            .read_slice(
                root,
                "code.rs",
                &ArtifactReadSlice::Lines {
                    start_line: 2,
                    end_line: 3,
                },
                1024 * 1024,
            )
            .await
            .unwrap();
        assert_eq!(lslice.bytes, b"fn b() {}\nfn c() {}\n");
        assert_eq!(lslice.offset, 10);
        assert_eq!(lslice.total_lines, Some(4));

        // Tier 2 secret content in a normal filename fails closed!
        assert_eq!(
            reader
                .read_full_bounded(root, "leaked.txt", 1024 * 1024)
                .await,
            Err(SafeFileError::SecretContentDetected {
                category: "github_token"
            })
        );
    }

    #[tokio::test]
    async fn git_show_file_serves_historical_git_and_enforces_secret_denylist() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        run(&["init", "-q"]);
        fs::write(repo.join("README.md"), "# Historical Snapshot\n").unwrap();
        fs::write(repo.join(".env"), "DB_PASS=123\n").unwrap();
        run(&["add", "README.md", ".env"]);
        run(&["commit", "-q", "-m", "initial"]);
        let oid = run(&["rev-parse", "HEAD"]);

        // Delete README.md from live working tree to verify HistoricalGit fallback!
        fs::remove_file(repo.join("README.md")).unwrap();

        let reader = OsSafeFileReader::new(None);
        let repo_str = repo.to_str().unwrap();

        let (bytes, mime, is_binary) = reader
            .git_show_file(repo_str, &oid, "README.md", 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(bytes, b"# Historical Snapshot\n");
        assert_eq!(mime, "text/markdown");
        assert!(!is_binary);

        // Tier 1 secret path is STILL denied in `git show`!
        assert_eq!(
            reader
                .git_show_file(repo_str, &oid, ".env", 1024 * 1024)
                .await,
            Err(SafeFileError::SecretPathDenied)
        );
        // Invalid OID rejected fail-closed!
        assert!(matches!(
            reader
                .git_show_file(repo_str, "HEAD", "README.md", 1024 * 1024)
                .await,
            Err(SafeFileError::InvalidPath(_))
        ));
    }
}
