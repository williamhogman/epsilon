//! Orthogonal, fail-closed `<home_dir>/daemon.env` credential file parser, validator, and atomic
//! `0600` writer shared by `epsilon-daemon` (startup & `daemon.reload_config`) and CLI helpers
//! (`epsilon setup`, `epsilon doctor`).
//!
//! Security & correctness invariants (`PR-08`):
//! - Absent `daemon.env` is NOT an error (`DaemonEnvStatus::Absent` / `Ok(None)`).
//! - Symlinks and non-regular files are rejected fail-closed (`symlink_metadata` + Unix `O_NOFOLLOW`
//!   + `fstat` re-check on the open descriptor).
//! - On Unix, any group or world permission bit (`(mode & 0o077) != 0`) fails closed with an
//!   actionable remediation message including `chmod 0600 <path>`.
//! - File size is strictly capped at [`MAX_DAEMON_ENV_BYTES`] (64 KiB).
//! - Writes are strictly atomic via sibling temp file created with `O_CREAT | O_EXCL | O_NOFOLLOW`
//!   and mode `0600`, `fsync`, and `rename`, creating missing parent directories with mode `0700`.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

/// Canonical filename for the per-user daemon environment file under `home_dir`.
pub const DAEMON_ENV_FILENAME: &str = "daemon.env";

/// Hard upper bound (64 KiB) on `<home_dir>/daemon.env` size to prevent memory/parser abuse.
pub const MAX_DAEMON_ENV_BYTES: usize = 64 * 1024;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Result of inspecting `<home_dir>/daemon.env` permissions and file type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonEnvStatus {
    /// The file does not exist (valid unconfigured/process-env-only state).
    Absent,
    /// The file exists, is a regular file (not a symlink), satisfies the size cap, and on Unix
    /// has no group/world permission bits (`(mode & 0o077) == 0`).
    Present {
        /// File permission bits (`mode & 0o7777`) on Unix, or `None` on non-Unix platforms.
        mode: Option<u32>,
        /// File size in bytes.
        bytes: u64,
    },
}

impl DaemonEnvStatus {
    /// Returns `true` when `daemon.env` exists and passed validation.
    pub const fn is_present(&self) -> bool {
        matches!(self, Self::Present { .. })
    }
}

/// Return the canonical `<home_dir>/daemon.env` path.
pub fn daemon_env_path(home_dir: &Path) -> PathBuf {
    home_dir.join(DAEMON_ENV_FILENAME)
}

/// Inspect `<home_dir>/daemon.env` for existence, file type, symlink safety, size cap, and Unix
/// permission safety (`0600` / no group or world bits).
///
/// An absent file returns `Ok(DaemonEnvStatus::Absent)` (NOT an error).
pub fn check_daemon_env_permissions(path: &Path) -> Result<DaemonEnvStatus, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DaemonEnvStatus::Absent),
        Err(err) => {
            return Err(format!(
                "failed to inspect daemon env file '{}': {err}",
                path.display()
            ));
        }
    };

    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read symlink '{}': daemon.env must be a regular file with mode 0600",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read '{}': daemon.env must be a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_DAEMON_ENV_BYTES as u64 {
        return Err(format!(
            "refusing to read '{}': size {} bytes exceeds maximum allowed {} bytes",
            path.display(),
            meta.len(),
            MAX_DAEMON_ENV_BYTES
        ));
    }

    #[cfg(unix)]
    {
        check_unix_owner_uid(path, &meta)?;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "insecure permissions {:04o} on '{}': group/world access is forbidden; run `chmod 0600 {}`",
                mode & 0o777,
                path.display(),
                path.display()
            ));
        }
        Ok(DaemonEnvStatus::Present {
            mode: Some(mode),
            bytes: meta.len(),
        })
    }

    #[cfg(not(unix))]
    {
        Ok(DaemonEnvStatus::Present {
            mode: None,
            bytes: meta.len(),
        })
    }
}

#[cfg(unix)]
fn check_unix_owner_uid(path: &Path, meta: &std::fs::Metadata) -> Result<(), String> {
    // SAFETY: `geteuid(2)` takes no pointers, has no preconditions, and cannot fail.
    let own_uid = unsafe { libc::geteuid() };
    validate_unix_owner_uid(path, meta.uid(), own_uid)
}

#[cfg(unix)]
fn validate_unix_owner_uid(path: &Path, file_uid: u32, own_uid: u32) -> Result<(), String> {
    if file_uid != own_uid {
        return Err(format!(
            "refusing to read '{}': owned by uid {file_uid}, expected current user uid {own_uid}; fix ownership with `chown {own_uid} {}`",
            path.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Validate a POSIX-style environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn validate_env_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("environment variable key must not be empty".to_owned());
    }
    let bytes = key.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(format!(
            "invalid environment variable key '{key}': must start with an ASCII letter or '_'"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(format!(
            "invalid environment variable key '{key}': only ASCII letters, digits, and '_' are allowed"
        ));
    }
    Ok(())
}

/// Strictly parse `daemon.env` contents into an ordered key-value map.
///
/// Supported syntax:
/// - Blank lines and `#` full-line comments
/// - Optional leading `export ` prefix
/// - `KEY=VALUE` with unquoted values (stripping trailing ` # comment` when preceded by whitespace),
///   single-quoted values (`'...'`, literal with no escape sequences), or double-quoted values
///   (`"..."`, supporting `\\`, `\"`, `\$`, `\n`, `\r`, `\t`)
///
/// Fails closed on oversized inputs (> 64 KiB), NUL bytes, malformed keys, missing `=`, unclosed
/// quotes, invalid escape sequences, or trailing garbage after a closing quote.
pub fn parse_daemon_env_str(content: &str) -> Result<BTreeMap<String, String>, String> {
    if content.len() > MAX_DAEMON_ENV_BYTES {
        return Err(format!(
            "daemon.env content ({} bytes) exceeds maximum allowed {} bytes",
            content.len(),
            MAX_DAEMON_ENV_BYTES
        ));
    }
    if content.contains('\0') {
        return Err("daemon.env content must not contain NUL bytes".to_owned());
    }

    let mut out = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Optional leading `export` keyword followed by ASCII whitespace.
        let body = if let Some(rest) = trimmed.strip_prefix("export") {
            if rest.starts_with([' ', '\t']) {
                rest.trim_start()
            } else {
                trimmed
            }
        } else {
            trimmed
        };

        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err(format!("line {line_no}: expected KEY=VALUE assignment"));
        };

        let key = raw_key.trim();
        validate_env_key(key).map_err(|err| format!("line {line_no}: {err}"))?;

        let had_leading_ws = raw_val.starts_with([' ', '\t']);
        let val_start = raw_val.trim_start_matches([' ', '\t']);
        let value = if let Some(after_open) = val_start.strip_prefix('\'') {
            parse_single_quoted(after_open, line_no, key)?
        } else if let Some(after_open) = val_start.strip_prefix('"') {
            parse_double_quoted(after_open, line_no, key)?
        } else {
            parse_unquoted(val_start, had_leading_ws, line_no, key)?
        };

        out.insert(key.to_owned(), value);
    }

    Ok(out)
}

fn parse_single_quoted(rest: &str, line_no: usize, key: &str) -> Result<String, String> {
    let Some((value, trailing)) = rest.split_once('\'') else {
        return Err(format!(
            "line {line_no}: unclosed single-quoted value for '{key}'"
        ));
    };
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(format!(
            "line {line_no}: control character not allowed in single-quoted value for '{key}'"
        ));
    }
    validate_trailing_after_quote(trailing, line_no, key)?;
    Ok(value.to_owned())
}

fn parse_double_quoted(rest: &str, line_no: usize, key: &str) -> Result<String, String> {
    let mut out = String::with_capacity(rest.len());
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                let trailing = &rest[idx + 1..];
                validate_trailing_after_quote(trailing, line_no, key)?;
                return Ok(out);
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(format!(
                        "line {line_no}: trailing backslash in double-quoted value for '{key}'"
                    ));
                };
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '$' => out.push('$'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(format!(
                            "line {line_no}: unsupported escape sequence '\\{other}' for '{key}'"
                        ));
                    }
                }
            }
            c if c.is_control() && c != '\t' => {
                return Err(format!(
                    "line {line_no}: control character not allowed in value for '{key}'"
                ));
            }
            c => out.push(c),
        }
    }
    Err(format!(
        "line {line_no}: unclosed double-quoted value for '{key}'"
    ))
}

fn parse_unquoted(
    raw: &str,
    had_leading_ws: bool,
    line_no: usize,
    key: &str,
) -> Result<String, String> {
    // Strip an inline comment `#...` only when preceded by ASCII whitespace (including `KEY= # ...`)
    // so values like `KEY=#notacomment` or `KEY=foo#bar` are preserved verbatim.
    if had_leading_ws && raw.starts_with('#') {
        return Ok(String::new());
    }
    let mut end = raw.len();
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && i > 0 && matches!(bytes[i - 1], b' ' | b'\t') {
            end = i;
            break;
        }
    }
    let trimmed = raw[..end].trim_end_matches([' ', '\t']);
    if trimmed.chars().any(|c| c.is_control() && c != '\t') {
        return Err(format!(
            "line {line_no}: control character not allowed in unquoted value for '{key}'"
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_trailing_after_quote(trailing: &str, line_no: usize, key: &str) -> Result<(), String> {
    let trimmed = trailing.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.starts_with('#') {
        Ok(())
    } else {
        Err(format!(
            "line {line_no}: unexpected trailing characters after closing quote for '{key}'"
        ))
    }
}

/// Validate permissions and load `<home_dir>/daemon.env` into a key-value map.
///
/// Returns `Ok(None)` cleanly when the file does not exist. Fails closed if the path is a symlink,
/// non-regular file, exceeds [`MAX_DAEMON_ENV_BYTES`], has insecure Unix permissions (`0o077`), or
/// contains malformed syntax.
pub fn load_daemon_env_file(path: &Path) -> Result<Option<BTreeMap<String, String>>, String> {
    if matches!(check_daemon_env_permissions(path)?, DaemonEnvStatus::Absent) {
        return Ok(None);
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(format!(
                "refusing to read symlink '{}': daemon.env must be a regular file with mode 0600",
                path.display()
            ));
        }
        Err(err) => {
            return Err(format!(
                "failed to open daemon env file '{}': {err}",
                path.display()
            ));
        }
    };

    // Re-verify file type, permissions, and size via fstat on the open descriptor to prevent TOCTOU.
    let fmeta = file.metadata().map_err(|err| {
        format!(
            "failed to stat open daemon env file '{}': {err}",
            path.display()
        )
    })?;
    if !fmeta.is_file() {
        return Err(format!(
            "refusing to read '{}': daemon.env must be a regular file",
            path.display()
        ));
    }
    if fmeta.len() > MAX_DAEMON_ENV_BYTES as u64 {
        return Err(format!(
            "refusing to read '{}': size {} bytes exceeds maximum allowed {} bytes",
            path.display(),
            fmeta.len(),
            MAX_DAEMON_ENV_BYTES
        ));
    }
    #[cfg(unix)]
    {
        check_unix_owner_uid(path, &fmeta)?;
        let mode = fmeta.permissions().mode() & 0o7777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "insecure permissions {:04o} on '{}': group/world access is forbidden; run `chmod 0600 {}`",
                mode & 0o777,
                path.display(),
                path.display()
            ));
        }
    }

    let limit = (MAX_DAEMON_ENV_BYTES as u64).saturating_add(1);
    let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(MAX_DAEMON_ENV_BYTES));
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read daemon env file '{}': {err}", path.display()))?;
    if bytes.len() > MAX_DAEMON_ENV_BYTES {
        return Err(format!(
            "refusing to read '{}': size exceeded maximum allowed {} bytes while reading",
            path.display(),
            MAX_DAEMON_ENV_BYTES
        ));
    }

    let content = String::from_utf8(bytes).map_err(|err| {
        format!(
            "daemon env file '{}' is not valid UTF-8: {err}",
            path.display()
        )
    })?;

    let parsed = parse_daemon_env_str(&content)
        .map_err(|err| format!("failed to parse '{}': {err}", path.display()))?;
    Ok(Some(parsed))
}

/// Format an ordered map of environment entries into canonical, deterministic `daemon.env` text
/// that round-trips cleanly through [`parse_daemon_env_str`] and POSIX shell `source`.
pub fn format_daemon_env_entries(entries: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::from("# epsilon daemon environment (mode 0600)\n");
    for (key, value) in entries {
        validate_env_key(key)?;
        if value.contains('\0') {
            return Err(format!(
                "environment variable '{key}' value must not contain NUL bytes"
            ));
        }
        if value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(format!(
                "environment variable '{key}' value must not contain control characters"
            ));
        }

        out.push_str(key);
        out.push('=');
        if is_safe_unquoted_value(value) {
            out.push_str(value);
        } else {
            out.push('"');
            for ch in value.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    '$' => out.push_str("\\$"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        out.push('\n');
    }

    if out.len() > MAX_DAEMON_ENV_BYTES {
        return Err(format!(
            "formatted daemon.env ({} bytes) exceeds maximum allowed {} bytes",
            out.len(),
            MAX_DAEMON_ENV_BYTES
        ));
    }
    Ok(out)
}

fn is_safe_unquoted_value(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'+' | b'=')
        })
}

/// Atomically write `entries` to `path` (`<home_dir>/daemon.env`) with mode `0600` (`0700` parent
/// directory when created), `fsync`, sibling temp file rename, and symlink refusal.
pub fn write_daemon_env_file_atomic(
    path: &Path,
    entries: &BTreeMap<String, String>,
) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("daemon.env path must not be empty".to_owned());
    }
    refuse_symlink_or_non_file_target(path)?;

    let serialized = format_daemon_env_entries(entries)?;

    let parent = path.parent().ok_or_else(|| {
        format!(
            "daemon.env path '{}' must have a parent directory",
            path.display()
        )
    })?;
    if !parent.as_os_str().is_empty() && !parent.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(parent).map_err(|err| {
            format!(
                "failed to create parent directory '{}': {err}",
                parent.display()
            )
        })?;
        #[cfg(unix)]
        {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let pid = std::process::id();
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{DAEMON_ENV_FILENAME}.tmp.{pid}.{seq}");
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut tmp_file = opts.open(&tmp_path).map_err(|err| {
        format!(
            "failed to create temporary daemon.env file '{}': {err}",
            tmp_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        if let Err(err) = tmp_file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to enforce mode 0600 on '{}': {err}",
                tmp_path.display()
            ));
        }
    }

    if let Err(err) = tmp_file
        .write_all(serialized.as_bytes())
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary daemon.env file '{}': {err}",
            tmp_path.display()
        ));
    }
    drop(tmp_file);

    // Re-check target right before atomic rename so we never replace a symlink.
    if let Err(err) = refuse_symlink_or_non_file_target(path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace '{}': {err}",
            path.display()
        ));
    }

    // Best-effort parent directory fsync for crash durability.
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn refuse_symlink_or_non_file_target(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write symlink '{}': daemon.env must be a regular file",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to write '{}': target exists and is not a regular file",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect target '{}': {err}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handles_comments_exports_quotes_and_escapes() {
        let input = r#"
# Comment line
   # Indented comment

GEMINI_API_KEY=AIza-test-123 # inline comment
export OPENAI_API_KEY="sk-live-\"quoted\"-\$val"
SINGLE='raw \n $not_expanded # kept'
HASH_INSIDE=abc#def
EMPTY=
EXPORT_SPACED=   hello world   # trailing comment
ESCAPED="line1\nline2\t\\end"
"#;
        let map = parse_daemon_env_str(input).expect("parse valid daemon.env");
        assert_eq!(map["GEMINI_API_KEY"], "AIza-test-123");
        assert_eq!(map["OPENAI_API_KEY"], "sk-live-\"quoted\"-$val");
        assert_eq!(map["SINGLE"], r"raw \n $not_expanded # kept");
        assert_eq!(map["HASH_INSIDE"], "abc#def");
        assert_eq!(map["EMPTY"], "");
        assert_eq!(map["EXPORT_SPACED"], "hello world");
        assert_eq!(map["ESCAPED"], "line1\nline2\t\\end");
    }

    #[test]
    fn parse_rejects_malformed_keys_unclosed_quotes_and_oversized_input() {
        assert!(parse_daemon_env_str("123BAD=foo").is_err());
        assert!(parse_daemon_env_str("BAD-KEY=foo").is_err());
        assert!(parse_daemon_env_str("NO_EQUALS_SIGN").is_err());
        assert!(parse_daemon_env_str("KEY=\"unclosed").is_err());
        assert!(parse_daemon_env_str("KEY='unclosed").is_err());
        assert!(parse_daemon_env_str("KEY=\"ok\" trailing").is_err());
        assert!(parse_daemon_env_str("KEY='ok' trailing").is_err());
        assert!(parse_daemon_env_str("KEY=\"\\q\"").is_err());
        assert!(parse_daemon_env_str("KEY=val\0nul").is_err());

        let huge = format!("KEY={}\n", "a".repeat(MAX_DAEMON_ENV_BYTES));
        assert!(parse_daemon_env_str(&huge).is_err());
    }

    #[test]
    fn absent_file_is_clean_and_atomic_write_roundtrips_with_0600() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let nested_home = tmp.path().join("new-home");
        let env_path = daemon_env_path(&nested_home);

        assert_eq!(
            check_daemon_env_permissions(&env_path).expect("absent ok"),
            DaemonEnvStatus::Absent
        );
        assert_eq!(load_daemon_env_file(&env_path).expect("absent load"), None);

        let mut entries = BTreeMap::new();
        entries.insert("OPENAI_API_KEY".to_owned(), "sk-test-123".to_owned());
        entries.insert(
            "COMPLEX_VAL".to_owned(),
            "hello \"world\" $1 #hash\nline2".to_owned(),
        );
        entries.insert("EMPTY_VAL".to_owned(), String::new());

        write_daemon_env_file_atomic(&env_path, &entries).expect("atomic write");

        #[cfg(unix)]
        {
            let parent_mode = std::fs::metadata(&nested_home)
                .expect("parent meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700);
            let file_mode = std::fs::metadata(&env_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        assert!(
            check_daemon_env_permissions(&env_path)
                .expect("present ok")
                .is_present()
        );
        let loaded = load_daemon_env_file(&env_path)
            .expect("load ok")
            .expect("some entries");
        assert_eq!(loaded, entries);
    }

    #[cfg(unix)]
    #[test]
    fn insecure_permissions_and_symlinks_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env_path = daemon_env_path(tmp.path());
        std::fs::write(&env_path, "OPENAI_API_KEY=sk-test\n").expect("write");
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");

        let err = check_daemon_env_permissions(&env_path).expect_err("0644 must fail");
        assert!(err.contains("chmod 0600"), "unexpected error: {err}");
        assert!(
            load_daemon_env_file(&env_path).is_err(),
            "load must also fail closed on 0644"
        );

        // Symlink must fail closed for both read and write.
        let real_target = tmp.path().join("real.env");
        std::fs::write(&real_target, "OPENAI_API_KEY=sk-real\n").expect("write real");
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o600))
            .expect("chmod real");
        let link_path = tmp.path().join("link.env");
        std::os::unix::fs::symlink(&real_target, &link_path).expect("symlink");

        let link_read_err = load_daemon_env_file(&link_path).expect_err("symlink read must fail");
        assert!(link_read_err.contains("symlink"), "{link_read_err}");

        let mut entries = BTreeMap::new();
        entries.insert("OPENAI_API_KEY".to_owned(), "sk-new".to_owned());
        let link_write_err =
            write_daemon_env_file_atomic(&link_path, &entries).expect_err("symlink write fail");
        assert!(link_write_err.contains("symlink"), "{link_write_err}");
    }

    #[test]
    fn parse_distinguishes_empty_value_with_inline_comment_from_hash_prefixed_value() {
        let input = "\
OPENAI_BASE_URL= # default endpoint
TAB_COMMENT=\t# tabbed comment
HASH_PREFIX=#notacomment
HASH_WITH_TRAILING=#kept # trailing comment
";
        let map = parse_daemon_env_str(input).expect("parse comment edge cases");
        assert_eq!(map["OPENAI_BASE_URL"], "");
        assert_eq!(map["TAB_COMMENT"], "");
        assert_eq!(map["HASH_PREFIX"], "#notacomment");
        assert_eq!(map["HASH_WITH_TRAILING"], "#kept");

        // Control chars inside single-quoted values fail closed too.
        assert!(parse_daemon_env_str("BAD='ctrl\x07bell'").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn owner_uid_mismatch_and_fifo_fail_closed_without_blocking() {
        let fake_path = Path::new("/tmp/daemon.env");
        assert!(validate_unix_owner_uid(fake_path, 1000, 1000).is_ok());
        let uid_err =
            validate_unix_owner_uid(fake_path, 0, 1000).expect_err("uid mismatch must fail closed");
        assert!(
            uid_err.contains("owned by uid 0")
                && uid_err.contains("expected current user uid 1000")
                && uid_err.contains("chown 1000"),
            "unexpected uid error: {uid_err}"
        );

        // FIFO must fail closed immediately without blocking open(2).
        let tmp = tempfile::tempdir().expect("tempdir");
        let fifo_path = tmp.path().join("daemon.env");
        let c_path =
            std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).expect("valid cstr");
        // SAFETY: `c_path` is a valid NUL-terminated path and mode 0o600 is valid for `mkfifo(3)`.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        let fifo_err = load_daemon_env_file(&fifo_path).expect_err("FIFO must fail closed");
        assert!(
            fifo_err.contains("regular file"),
            "unexpected FIFO error: {fifo_err}"
        );
    }
}
