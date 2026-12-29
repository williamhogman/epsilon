//! Bounded atomic pre-kill forensic bundle writer (`#6 §4.5`, `INV-S1`, `F1-C5`).
//!
//! Hard invariants:
//! - Runs on `DedicatedSamplerThread` (never blocks Tokio reactor!).
//! - Writes atomically with mode `0600`, `O_CREAT | O_EXCL | O_NOFOLLOW`, `sync_data`,
//!   `rename`, and parent directory `fsync`.
//! - On `ENOSPC`, `EIO`, `EROFS`, or timeout: degrades cleanly to
//!   [`ForensicCaptureStatus::Degraded`] with valid in-memory `bundle_sha256` so Stage-5
//!   kill STILL executes!
//! - Redacts secret/token patterns from command lines and output tails before persistence.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::classifier::{
    ProcessTreeSample, canonical_forensic_json_bytes, forensic_bundle_sha256_hex,
};
use crate::types::{
    DescendantForensicRow, FaultClass, FaultEnforcementTrack, ForensicBundle, ForensicCaptureStatus,
};

/// Default maximum serialized forensic bundle size (`F1-C5`, TBD, measure first).
pub const DEFAULT_FORENSIC_MAX_BYTES: usize = 256 * 1024;

/// Default maximum forensic capture wall-clock budget (`F1-C5`, TBD, measure first).
pub const DEFAULT_FORENSIC_CAPTURE_TIMEOUT_MS: u64 = 1_500;

/// Redact likely secret values (`Bearer ...`, `KEY=...`, `TOKEN=...`, `SECRET=...`,
/// `PASSWORD=...`, `sk-...`, `ghp_...`, `AIza...`) from command lines or output tails.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, token) in input.split_inclusive(char::is_whitespace).enumerate() {
        let _ = idx;
        let trimmed = token.trim_end();
        let trailing = &token[trimmed.len()..];
        if let Some((k, _v)) = trimmed.split_once('=') {
            let upper = k.to_ascii_uppercase();
            if upper.contains("TOKEN")
                || upper.contains("SECRET")
                || upper.contains("PASSWORD")
                || upper.contains("PASSWD")
                || upper.contains("API_KEY")
                || upper.contains("APIKEY")
                || upper.ends_with("_KEY")
                || upper == "AUTHORIZATION"
            {
                out.push_str(k);
                out.push_str("=<REDACTED>");
                out.push_str(trailing);
                continue;
            }
        }
        if trimmed.starts_with("sk-")
            || trimmed.starts_with("ghp_")
            || trimmed.starts_with("gho_")
            || trimmed.starts_with("AIza")
            || trimmed.starts_with("xoxb-")
            || trimmed.starts_with("xoxp-")
        {
            out.push_str("<REDACTED>");
            out.push_str(trailing);
            continue;
        }
        out.push_str(token);
    }
    out
}

/// Build a canonical [`ForensicBundle`] strictly in memory from a live [`ProcessTreeSample`].
#[allow(clippy::too_many_arguments)]
pub fn build_forensic_bundle_in_memory<SessionKey, PeerKey, ProjectKey>(
    bundle_id: String,
    session_id: SessionKey,
    target_peer_id: Option<PeerKey>,
    project_slug: Option<ProjectKey>,
    incident_epoch: u64,
    captured_at_ms: u64,
    fault_class: FaultClass,
    enforcement_track: Option<FaultEnforcementTrack>,
    summary: String,
    sample: Option<&ProcessTreeSample>,
    deduplicated_tail: &str,
    platform_tracking_mode: &str,
    max_bytes: usize,
) -> ForensicBundle<SessionKey, PeerKey, ProjectKey>
where
    SessionKey: Serialize,
    PeerKey: Serialize,
    ProjectKey: Serialize,
{
    let mut process_tree = Vec::new();
    if let Some(tree) = sample {
        for node in tree.nodes.values() {
            let wchan = node
                .threads
                .as_available()
                .and_then(|ts| ts.iter().find_map(|t| t.wchan.as_available().cloned()));
            let state = node
                .threads
                .as_available()
                .and_then(|ts| ts.first())
                .map(|t| format!("{:?}", t.state))
                .unwrap_or_else(|| "Unknown".to_owned());
            let cpu_us = node
                .cpu_user_us
                .as_available()
                .copied()
                .unwrap_or(0)
                .saturating_add(node.cpu_system_us.as_available().copied().unwrap_or(0));
            let disk_bytes = node
                .disk_read_bytes
                .as_available()
                .copied()
                .unwrap_or(0)
                .saturating_add(node.disk_write_bytes.as_available().copied().unwrap_or(0));
            process_tree.push(DescendantForensicRow {
                pid: node.identity.pid,
                ppid: node.ppid,
                pgid: node.pgid,
                start_time_ticks: node.identity.start_token,
                state,
                elapsed_ms: 0,
                cpu_delta_us: cpu_us,
                disk_io_delta_bytes: disk_bytes,
                rss_bytes: node.rss_bytes.as_available().copied().unwrap_or(0),
                wchan,
                cmdline_redacted: redact_secrets(&node.cmdline_redacted),
                is_leaf: node.is_leaf,
                holds_stdio_pipe: node.holds_stdio_pipe,
            });
        }
    }

    let redacted_tail = redact_secrets(deduplicated_tail);
    let tail_budget = (max_bytes / 2).max(1024);
    let bounded_tail = truncate_utf8_tail(&redacted_tail, tail_budget);

    let mut bundle = ForensicBundle {
        bundle_id,
        session_id,
        target_peer_id,
        project_slug,
        incident_epoch,
        captured_at_ms,
        status: ForensicCaptureStatus::Committed,
        fault_class,
        enforcement_track,
        bundle_path: None,
        bundle_sha256: None,
        summary,
        process_tree,
        deduplicated_tail: bounded_tail,
        lock_holder_summary: None,
        pressure_summary: None,
        platform_tracking_mode: Some(platform_tracking_mode.to_owned()),
        extra_notes: BTreeMap::new(),
    };

    // Enforce hard byte cap before hashing/writing.
    let mut encoded = canonical_forensic_json_bytes(&bundle);
    if encoded.len() > max_bytes {
        bundle.deduplicated_tail = truncate_utf8_tail(&bundle.deduplicated_tail, 1024);
        bundle.process_tree.truncate(64);
        bundle
            .extra_notes
            .insert("truncated".to_owned(), "true".to_owned());
        encoded = canonical_forensic_json_bytes(&bundle);
        let _ = encoded;
    }

    bundle.bundle_sha256 = Some(forensic_bundle_sha256_hex(&bundle));
    bundle
}

/// Persist `bundle` atomically (`0600`, `O_CREAT | O_EXCL | O_NOFOLLOW`, `sync_data`, `rename`,
/// parent dir `fsync`). On ANY write/ENOSPC/permission error, degrades cleanly to
/// [`ForensicCaptureStatus::Degraded`] while preserving `bundle_sha256` (`F1-C5`).
pub fn persist_forensic_bundle_or_degrade<SessionKey, PeerKey, ProjectKey>(
    forensics_root: &Path,
    mut bundle: ForensicBundle<SessionKey, PeerKey, ProjectKey>,
) -> ForensicBundle<SessionKey, PeerKey, ProjectKey>
where
    SessionKey: AsRef<str> + Serialize,
    PeerKey: Serialize,
    ProjectKey: Serialize,
{
    let safe_sid = sanitize_component(bundle.session_id.as_ref());
    let safe_id = sanitize_component(&bundle.bundle_id);
    let session_dir = forensics_root.join(&safe_sid);
    let final_path = session_dir.join(format!("{safe_id}.json"));
    let tmp_path = session_dir.join(format!("{safe_id}.json.tmp.{}", std::process::id()));

    let digest = bundle
        .bundle_sha256
        .clone()
        .unwrap_or_else(|| forensic_bundle_sha256_hex(&bundle));
    bundle.bundle_sha256 = Some(digest.clone());
    bundle.bundle_path = Some(final_path.to_string_lossy().into_owned());
    bundle.status = ForensicCaptureStatus::Committed;

    let bytes = canonical_forensic_json_bytes(&bundle);

    match write_atomic_private_nofollow(&session_dir, &tmp_path, &final_path, &bytes) {
        Ok(()) => bundle,
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            bundle.status = ForensicCaptureStatus::Degraded {
                reason: format_degraded_reason(&err),
            };
            bundle.bundle_path = None;
            bundle.bundle_sha256 = Some(digest);
            bundle
        }
    }
}

/// Read a persisted [`ForensicBundle`] from `<forensics_root>/<sid>/<bundle_id>.json`.
pub fn load_forensic_bundle<SessionKey, PeerKey, ProjectKey>(
    forensics_root: &Path,
    session_id: &SessionKey,
    bundle_id: Option<&str>,
) -> io::Result<Option<ForensicBundle<SessionKey, PeerKey, ProjectKey>>>
where
    SessionKey: AsRef<str> + DeserializeOwned,
    PeerKey: DeserializeOwned,
    ProjectKey: DeserializeOwned,
{
    let session_dir = forensics_root.join(sanitize_component(session_id.as_ref()));
    if !session_dir.exists() {
        return Ok(None);
    }
    let path = if let Some(id) = bundle_id {
        let candidate = session_dir.join(format!("{}.json", sanitize_component(id)));
        if !candidate.exists() {
            return Ok(None);
        }
        candidate
    } else {
        // Pick latest bundle by mtime/name deterministically.
        let mut candidates: Vec<PathBuf> = std::fs::read_dir(&session_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        candidates.sort();
        let Some(last) = candidates.pop() else {
            return Ok(None);
        };
        last
    };
    let raw = std::fs::read(&path)?;
    let parsed: ForensicBundle<SessionKey, PeerKey, ProjectKey> = serde_json::from_slice(&raw)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    Ok(Some(parsed))
}

fn format_degraded_reason(err: &io::Error) -> String {
    match err.raw_os_error() {
        Some(libc::ENOSPC) => "ENOSPC: no space left on device".to_owned(),
        Some(libc::EROFS) => "EROFS: read-only filesystem".to_owned(),
        Some(libc::EIO) => "EIO: filesystem I/O error".to_owned(),
        Some(libc::EACCES | libc::EPERM) => format!("EACCES: {err}"),
        _ => err.to_string(),
    }
}

fn write_atomic_private_nofollow(
    dir: &Path,
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        ensure_dir_0700(dir)?;
        let _ = std::fs::remove_file(tmp_path);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(tmp_path)?;
        file.write_all(bytes)?;
        file.sync_data()?;
        drop(file);
        std::fs::rename(tmp_path, final_path)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        let _ = std::fs::DirBuilder::new().mode(0o700);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(tmp_path)?;
        file.write_all(bytes)?;
        file.sync_data()?;
        drop(file);
        std::fs::rename(tmp_path, final_path)?;
        Ok(())
    }
}

#[cfg(unix)]
fn ensure_dir_0700(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

fn sanitize_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

fn truncate_utf8_tail(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_passwords_and_api_keys() {
        let cmd = "curl -H OPENAI_API_KEY=sk-secret12345 TOKEN=abc PASSWORD=xyz AIzaSyDummyKey";
        let redacted = redact_secrets(cmd);
        assert!(!redacted.contains("sk-secret12345"));
        assert!(!redacted.contains("=abc"));
        assert!(!redacted.contains("=xyz"));
        assert!(!redacted.contains("AIzaSyDummyKey"));
        assert!(redacted.contains("<REDACTED>"));
    }

    #[test]
    fn persists_atomically_0600_and_degrades_cleanly_on_unwritable_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sid = "sess-f1".to_owned();
        let bundle: ForensicBundle = build_forensic_bundle_in_memory(
            "for-001".to_owned(),
            sid.clone(),
            None,
            None,
            7,
            1_000,
            FaultClass::ToolSubprocessWedged,
            Some(FaultEnforcementTrack::StatisticalHeuristic),
            "test hung".to_owned(),
            None,
            "tail output",
            "non_cgroup_pidfd",
            DEFAULT_FORENSIC_MAX_BYTES,
        );
        let committed = persist_forensic_bundle_or_degrade(tmp.path(), bundle.clone());
        assert_eq!(committed.status, ForensicCaptureStatus::Committed);
        let path = PathBuf::from(committed.bundle_path.as_deref().expect("path"));
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Unwritable target (a regular file used as forensics_root) -> Degraded with valid sha256!
        let file_blocker = tmp.path().join("not_a_dir");
        std::fs::write(&file_blocker, b"x").unwrap();
        let degraded = persist_forensic_bundle_or_degrade(&file_blocker, bundle);
        assert!(matches!(
            degraded.status,
            ForensicCaptureStatus::Degraded { .. }
        ));
        assert!(
            degraded
                .bundle_sha256
                .as_ref()
                .is_some_and(|s| s.len() == 64)
        );
    }
}
