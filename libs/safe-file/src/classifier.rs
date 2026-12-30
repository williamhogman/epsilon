//! Deterministic `SafeFileReader` trait seam and Tier 0/1/2 secret & control-plane classifier
//! (`GAP-1`, `GAP-2`, ADR 0011, ADR 0021).
//!
//! Pure core module: zero ambient OS or network I/O, deterministic `BTreeMap`/`BTreeSet` only.

use async_trait::async_trait;
use thiserror::Error;

use crate::types::{ArtifactReadSlice, Sha256Digest, validate_presentation_rel_path};

/// Maximum raster image pixel count allowed before failing closed as a decompression bomb
/// (`"TBD, measure first"`, starter `64 MP`).
pub const MAX_RASTER_IMAGE_PIXELS: u64 = 64_000_000;

/// Security denial tier for file containment and secret protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretDenialTier {
    Tier0ControlPlane,
    Tier1SecretPath,
    Tier2SecretContent,
}

/// Fail-closed error returned by [`SafeFileReader`] and Tier 0/1/2 classifiers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafeFileError {
    #[error("invalid presentation path: {0}")]
    InvalidPath(String),
    /// Uniform zero-oracle denial for all Tier 0 and Tier 1 path denials (never reveals existence).
    #[error("SECRET_PATH_DENIED")]
    SecretPathDenied,
    /// Fail-closed Tier 2 content secret denial (category only; NEVER echoes secret bytes).
    #[error("SECRET_CONTENT_DETECTED: {category}")]
    SecretContentDetected { category: &'static str },
    #[error("file not found: {0}")]
    NotFound(String),
    #[error("path is not a regular file: {0}")]
    NotRegularFile(String),
    #[error("hardlinked file denied (st_nlink={nlink} != 1)")]
    HardlinkDenied { nlink: u64 },
    #[error("symlink traversal denied: {0}")]
    SymlinkDenied(String),
    #[error("file escaped pinned workspace root: {0}")]
    RootEscaped(String),
    #[error("file size {size_bytes} exceeds limit {max_bytes}")]
    TooLarge { size_bytes: u64, max_bytes: u64 },
    #[error("image decompression bomb rejected ({width}x{height} exceeds pixel cap)")]
    ImageTooLarge { width: u32, height: u32 },
    #[error("unsupported or invalid file root: {0}")]
    UnsupportedRoot(String),
    #[error("safe file I/O error: {0}")]
    Io(String),
}

impl SafeFileError {
    /// Canonical machine-readable error code string for CLI/RPC diagnostics.
    pub const fn error_code_str(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "INVALID_PATH",
            Self::SecretPathDenied => "SECRET_PATH_DENIED",
            Self::SecretContentDetected { .. } => "SECRET_CONTENT_DETECTED",
            Self::NotFound(_) => "NOT_FOUND",
            Self::NotRegularFile(_) => "NOT_REGULAR_FILE",
            Self::HardlinkDenied { .. } => "HARDLINK_DENIED",
            Self::SymlinkDenied(_) => "SYMLINK_DENIED",
            Self::RootEscaped(_) => "ROOT_ESCAPED",
            Self::TooLarge { .. } => "TOO_LARGE",
            Self::ImageTooLarge { .. } => "IMAGE_TOO_LARGE",
            Self::UnsupportedRoot(_) => "UNSUPPORTED_ROOT",
            Self::Io(_) => "IO_ERROR",
        }
    }

    /// True if this error represents a security/containment/secret denial (CLI exit code `3`).
    pub const fn is_security_denial(&self) -> bool {
        matches!(
            self,
            Self::SecretPathDenied
                | Self::SecretContentDetected { .. }
                | Self::HardlinkDenied { .. }
                | Self::SymlinkDenied(_)
                | Self::RootEscaped(_)
                | Self::TooLarge { .. }
                | Self::ImageTooLarge { .. }
        )
    }
}

/// Verified metadata returned by [`SafeFileReader::stat_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeFileStat {
    pub size_bytes: u64,
    pub modified_at_ms: Option<u64>,
    pub media_type: String,
    pub is_binary: bool,
    pub line_count: Option<u32>,
    pub sha256: Option<Sha256Digest>,
    pub etag: String,
}

/// Bounded slice returned by [`SafeFileReader::read_slice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeFileSlice {
    pub bytes: Vec<u8>,
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    pub total_lines: Option<u32>,
    pub media_type: String,
    pub is_binary: bool,
    pub etag: String,
    pub sha256: Option<Sha256Digest>,
}

/// Normalize a path segment with pure-Rust NFKC-equivalent compatibility folding + ASCII lowercase
/// before Tier 0/1 matching.
///
/// Folds fullwidth ASCII (`U+FF01..=U+FF5E`), compatibility dots/slashes/hyphens/underscores,
/// common Latin ligatures, strips Unicode combining marks (`U+0300..=U+036F` et al.), and
/// lowercases ASCII.
pub fn normalize_segment_for_denylist(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for c in segment.chars() {
        // Strip combining marks (Diacritical Marks and related combining blocks).
        if matches!(
            c,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}'
        ) {
            continue;
        }
        match c {
            // Fullwidth ASCII printable range (`！`..=`～` -> `!`..=`~`).
            '\u{FF01}'..='\u{FF5E}' => {
                let ascii = ((c as u32) - 0xFF01 + 0x21) as u8;
                out.push((ascii as char).to_ascii_lowercase());
            }
            // Compatibility spaces.
            '\u{00A0}' | '\u{3000}' => out.push(' '),
            // Compatibility dots / full stops.
            '\u{FE52}' | '\u{2024}' | '\u{3002}' | '\u{FF61}' => out.push('.'),
            // Compatibility slashes.
            '\u{2044}' | '\u{2215}' | '\u{FE68}' => out.push('/'),
            // Compatibility hyphens / dashes / minus.
            '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' => out.push('-'),
            // Compatibility underscores / low lines.
            '\u{FE33}' | '\u{FE34}' | '\u{FE4D}'..='\u{FE4F}' => out.push('_'),
            // Common NFKC Latin ligatures.
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            // Standard ASCII lowercase.
            other => out.push(other.to_ascii_lowercase()),
        }
    }
    out
}

fn is_two_lower_hex(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` iff `rel` is one of the narrow allowlisted subtrees under `<epsilon_home>`:
/// - `agents/<id>/workspace[/...]`
/// - `agents/<id>/memory[/...]`
/// - `blobs/sha256/<ab>/<cd>[/<64hex>]`
fn is_allowed_epsilon_home_subpath(rel: &[String]) -> bool {
    if rel.len() >= 3
        && rel[0] == "agents"
        && !rel[1].is_empty()
        && rel[1] != "."
        && rel[1] != ".."
        && (rel[2] == "workspace" || rel[2] == "memory")
    {
        return true;
    }
    if rel.len() == 4
        && rel[0] == "blobs"
        && rel[1] == "sha256"
        && is_two_lower_hex(&rel[2])
        && is_two_lower_hex(&rel[3])
    {
        return true;
    }
    if rel.len() == 5
        && rel[0] == "blobs"
        && rel[1] == "sha256"
        && is_two_lower_hex(&rel[2])
        && is_two_lower_hex(&rel[3])
        && Sha256Digest::is_valid(&rel[4])
    {
        return true;
    }
    false
}

/// Split an OS path string into normalized segments (stripping empty and `.` segments).
/// Returns `None` if the path contains NUL or `..` segments.
fn split_and_normalize_root_segments(path: &str) -> Option<Vec<String>> {
    if path.trim().is_empty() || path.contains('\0') {
        return None;
    }
    let mut segs = Vec::new();
    for raw_part in path.split(['/', '\\']) {
        if raw_part.is_empty() || raw_part == "." {
            continue;
        }
        let norm = normalize_segment_for_denylist(raw_part);
        for sub in norm.split(['/', '\\']) {
            if sub.is_empty() || sub == "." {
                continue;
            }
            if sub == ".." {
                return None;
            }
            segs.push(sub.to_owned());
        }
    }
    Some(segs)
}

fn is_tier0_single_segment(seg: &str, deny_git_sync: bool) -> bool {
    matches!(
        seg,
        ".git"
            | ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | "ca.key"
            | "bus.key"
            | "node.cert.json"
            | "inbound-policy.json"
    ) || (deny_git_sync && seg == ".epsilon-git-sync")
}

fn is_tier0_segment_pair(a: &str, b: &str) -> bool {
    matches!(
        (a, b),
        (".config", "epsilon" | "gh" | "gcloud") | (".docker", "config.json")
    )
}

/// Enforce Tier 0 hard-forbidden root path checks (daemon state, credentials, VCS internals).
///
/// Rejects `~/.epsilon/**` and `<epsilon_home>/**` EXCEPT scoped `Isolated` agent workspaces
/// (`<home>/agents/<id>/workspace` or `<home>/agents/<id>/memory` and their descendants) and
/// digest-only `<home>/blobs/sha256/<ab>/<cd>[/<64hex>]`. Also rejects `~/.config/epsilon/**`,
/// `.ssh/**`, `.aws/**`, `.gnupg/**`, `.kube/**`, `.docker/config.json`, `.config/gh/**`,
/// `.config/gcloud/**`, `.git` & `.git/**`, `.epsilon-git-sync/**`, and daemon key/cert files.
pub fn check_tier0_root_path(
    root_path: &str,
    epsilon_home: Option<&str>,
) -> Result<(), SafeFileError> {
    let Some(root_segs) = split_and_normalize_root_segments(root_path) else {
        return Err(SafeFileError::SecretPathDenied);
    };
    if root_segs.is_empty() {
        return Err(SafeFileError::SecretPathDenied);
    }

    // 1. Check explicit `<epsilon_home>/**` containment.
    if let Some(home_str) = epsilon_home
        && let Some(home_segs) = split_and_normalize_root_segments(home_str)
        && !home_segs.is_empty()
        && root_segs.starts_with(&home_segs)
    {
        let rel = &root_segs[home_segs.len()..];
        if !is_allowed_epsilon_home_subpath(rel) {
            return Err(SafeFileError::SecretPathDenied);
        }
    }

    // 2. Check implicit `~/.epsilon/**` (any `.epsilon` segment).
    for (idx, seg) in root_segs.iter().enumerate() {
        if seg == ".epsilon" {
            let rel = &root_segs[idx + 1..];
            if !is_allowed_epsilon_home_subpath(rel) {
                return Err(SafeFileError::SecretPathDenied);
            }
        }
    }

    // 3. Check Tier 0 single segments and 2-segment credential/config prefixes.
    for seg in &root_segs {
        if is_tier0_single_segment(seg, true) {
            return Err(SafeFileError::SecretPathDenied);
        }
    }
    for pair in root_segs.windows(2) {
        if is_tier0_segment_pair(&pair[0], &pair[1]) {
            return Err(SafeFileError::SecretPathDenied);
        }
    }

    Ok(())
}

/// Returns `true` iff a single normalized segment matches a Tier 1 Secret Path Denylist rule
/// (after applying exact Spec §6.2 allowlists).
fn is_tier1_secret_segment(seg: &str) -> bool {
    // --- Dotenv ---
    if matches!(
        seg,
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) {
        return false;
    }
    if seg == ".env"
        || seg.starts_with(".env.")
        || seg.ends_with(".env")
        || seg.starts_with(".envrc")
        || seg.starts_with(".dev.vars")
        || seg == ".flaskenv"
    {
        return true;
    }

    // --- Keys / Keystores ---
    if matches!(
        seg,
        "id_rsa.pub" | "id_ed25519.pub" | "id_ecdsa.pub" | "id_dsa.pub"
    ) {
        return false;
    }
    if seg == "master.key"
        || seg.ends_with(".key.enc")
        || seg.ends_with(".key")
        || seg.ends_with(".pem")
        || seg.ends_with(".p12")
        || seg.ends_with(".pfx")
        || seg.ends_with(".jks")
        || seg.ends_with(".keystore")
        || seg.ends_with(".pkcs12")
        || seg.ends_with(".kdbx")
        || seg.ends_with(".ppk")
        || seg.ends_with(".age")
        || seg.ends_with(".priv")
        || seg.starts_with("id_rsa")
        || seg.starts_with("id_ed25519")
        || seg.starts_with("id_ecdsa")
        || seg.starts_with("id_dsa")
    {
        return true;
    }

    // --- Cloud / Infra ---
    if seg.ends_with(".tfvars.example") || seg.ends_with(".tfvars.sample") {
        // Only exempt from the `.tfvars` rule; still fall through to check other rules below.
    } else if seg.contains(".tfvars") {
        return true;
    }
    if seg.contains("kubeconfig")
        || seg.starts_with("terraform.tfstate")
        || seg == ".terraformrc"
        || seg == "credentials.tfrc.json"
        || ((seg.contains("service-account") || seg.contains("service_account"))
            && seg.ends_with(".json"))
        || seg == "application_default_credentials.json"
        || (seg.starts_with("gcloud") && seg.ends_with(".json"))
        || seg == "google-services.json"
        || seg == "googleservice-info.plist"
    {
        return true;
    }

    // --- Tool / DB Creds ---
    if matches!(
        seg,
        ".netrc"
            | "_netrc"
            | ".npmrc"
            | ".pypirc"
            | ".dockercfg"
            | "docker-config.json"
            | ".htpasswd"
            | ".pgpass"
            | ".my.cnf"
            | ".git-credentials"
            | "auth.json"
            | ".secrets"
            | "credentials.yml.enc"
            | "appsettings.secrets.json"
            | "local.settings.json"
    ) || seg.ends_with("vault-token")
        || seg.starts_with("secrets.")
        || seg.ends_with(".secrets")
    {
        return true;
    }

    false
}

/// Enforce `validate_presentation_rel_path` plus pre-open Tier 0 & Tier 1 zero-oracle checks.
pub fn check_tier0_and_tier1_rel_path(rel_path: &str) -> Result<(), SafeFileError> {
    validate_presentation_rel_path(rel_path).map_err(SafeFileError::InvalidPath)?;

    let mut norm_segs: Vec<String> = Vec::new();
    for raw_seg in rel_path.split('/') {
        let norm = normalize_segment_for_denylist(raw_seg);
        if norm.is_empty() || norm == "." || norm == ".." {
            return Err(SafeFileError::InvalidPath(
                "normalized presentation path contains empty or traversal segment".to_owned(),
            ));
        }
        // If NFKC compatibility folding produced a separator (`/` or `\`), inspect sub-segments
        // and reject traversal segments fail-closed.
        if norm.contains(['/', '\\']) {
            for sub in norm.split(['/', '\\']) {
                if sub.is_empty() || sub == "." || sub == ".." {
                    return Err(SafeFileError::InvalidPath(
                        "normalized presentation path contains separator or traversal".to_owned(),
                    ));
                }
                norm_segs.push(sub.to_owned());
            }
        } else {
            norm_segs.push(norm);
        }
    }

    // Tier 0 checks on every normalized segment & pair.
    for seg in &norm_segs {
        if seg == ".epsilon" || is_tier0_single_segment(seg, true) {
            return Err(SafeFileError::SecretPathDenied);
        }
    }
    for pair in norm_segs.windows(2) {
        if is_tier0_segment_pair(&pair[0], &pair[1]) {
            return Err(SafeFileError::SecretPathDenied);
        }
    }

    // Tier 1 checks on every normalized segment.
    for seg in &norm_segs {
        if is_tier1_secret_segment(seg) {
            return Err(SafeFileError::SecretPathDenied);
        }
    }

    // Also check full normalized relative path for multi-segment patterns.
    let full_norm = norm_segs.join("/");
    if full_norm.contains(".docker/config.json")
        || full_norm.contains(".config/epsilon")
        || full_norm.contains(".config/gh")
        || full_norm.contains(".config/gcloud")
    {
        return Err(SafeFileError::SecretPathDenied);
    }

    Ok(())
}

/// Check if a byte is NOT part of an ASCII identifier / token run.
const fn is_alnum_or_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn count_matching(bytes: &[u8], pred: fn(u8) -> bool) -> usize {
    bytes.iter().take_while(|&&b| pred(b)).count()
}

fn has_ascii_prefix_at(bytes: &[u8], idx: usize, prefix: &[u8]) -> bool {
    bytes.get(idx..idx + prefix.len()) == Some(prefix)
}

fn has_ascii_ci_prefix_at(bytes: &[u8], idx: usize, lower_prefix: &[u8]) -> bool {
    let Some(slice) = bytes.get(idx..idx + lower_prefix.len()) else {
        return false;
    };
    slice
        .iter()
        .zip(lower_prefix.iter())
        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
}

fn scan_pem_private_key(bytes: &[u8]) -> bool {
    const MARKER: &[u8] = b"-----BEGIN ";
    let mut pos = 0;
    while pos + MARKER.len() <= bytes.len() {
        let Some(rel) = bytes[pos..].windows(MARKER.len()).position(|w| w == MARKER) else {
            break;
        };
        let header_start = pos + rel + MARKER.len();
        let scan_end = (header_start + 64).min(bytes.len());
        let tail = &bytes[header_start..scan_end];
        // Stop header scan at first CR/LF.
        let line_len = tail
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .unwrap_or(tail.len());
        let header = &tail[..line_len];
        if header
            .windows(b"PRIVATE KEY-----".len())
            .any(|w| w == b"PRIVATE KEY-----")
            || header
                .windows(b"PGP PRIVATE KEY BLOCK-----".len())
                .any(|w| w == b"PGP PRIVATE KEY BLOCK-----")
        {
            return true;
        }
        pos = header_start;
    }
    false
}

fn scan_embedded_url_credentials(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i + 8 < bytes.len() {
        let scheme_len = if has_ascii_ci_prefix_at(bytes, i, b"https://") {
            8
        } else if has_ascii_ci_prefix_at(bytes, i, b"http://") {
            7
        } else {
            i += 1;
            continue;
        };

        let auth_start = i + scheme_len;
        let mut auth_end = auth_start;
        while auth_end < bytes.len() {
            let b = bytes[auth_end];
            if b <= b' '
                || matches!(
                    b,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b'`' | b'<' | b'>' | b')' | b']'
                )
            {
                break;
            }
            auth_end += 1;
        }

        let authority = &bytes[auth_start..auth_end];
        if let Some(at_pos) = authority.iter().rposition(|&b| b == b'@') {
            let userinfo = &authority[..at_pos];
            let host = &authority[at_pos + 1..];
            if !host.is_empty()
                && !host.starts_with(b":")
                && let Some(colon_pos) = userinfo.iter().position(|&b| b == b':')
            {
                let user = &userinfo[..colon_pos];
                let pass = &userinfo[colon_pos + 1..];
                let has_template_placeholder = user.contains(&b'{')
                    || user.contains(&b'}')
                    || user.contains(&b'$')
                    || pass.contains(&b'{')
                    || pass.contains(&b'}')
                    || pass.contains(&b'$');
                if !user.is_empty() && !pass.is_empty() && !has_template_placeholder {
                    return true;
                }
            }
        }
        i = auth_end.max(i + 1);
    }
    false
}

/// Tier 2 byte-level secret scan (private keys, high-confidence tokens, embedded URL creds).
/// Fails closed with [`SafeFileError::SecretContentDetected`] carrying static category only.
pub fn scan_content_for_secrets(bytes: &[u8]) -> Result<(), SafeFileError> {
    if bytes.is_empty() {
        return Ok(());
    }

    // 1. Private key headers (PEM, OpenSSH, PGP).
    if scan_pem_private_key(bytes) {
        return Err(SafeFileError::SecretContentDetected {
            category: "private_key",
        });
    }

    // 2. Single-pass token scanner.
    let len = bytes.len();
    for i in 0..len {
        let b = bytes[i];
        let prev_is_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
        let prev_is_ident = i > 0 && is_alnum_or_underscore(bytes[i - 1]);
        let prev_is_tok = i > 0 && is_token_char(bytes[i - 1]);

        match b {
            b'A' => {
                // AWS Access Key ID: (AKIA|ASIA) + 16 [A-Z0-9]
                if !prev_is_alnum
                    && (has_ascii_prefix_at(bytes, i, b"AKIA")
                        || has_ascii_prefix_at(bytes, i, b"ASIA"))
                    && i + 20 <= len
                {
                    let body = &bytes[i + 4..i + 20];
                    let after_ok = i + 20 == len || !bytes[i + 20].is_ascii_alphanumeric();
                    if after_ok
                        && body
                            .iter()
                            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    {
                        return Err(SafeFileError::SecretContentDetected {
                            category: "aws_access_key",
                        });
                    }
                }
                // Google API key: AIza + 35 [A-Za-z0-9_-]
                if !prev_is_tok && has_ascii_prefix_at(bytes, i, b"AIza") && i + 39 <= len {
                    let body = &bytes[i + 4..i + 39];
                    if body.iter().all(|&c| is_token_char(c)) {
                        return Err(SafeFileError::SecretContentDetected {
                            category: "google_api_key",
                        });
                    }
                }
            }
            b'g' => {
                // GitHub tokens: ghp_, gho_, ghu_, ghs_, github_pat_ + >= 20 [A-Za-z0-9_]
                if !prev_is_ident {
                    let gh_prefix_len = if has_ascii_prefix_at(bytes, i, b"github_pat_") {
                        Some(11)
                    } else if has_ascii_prefix_at(bytes, i, b"ghp_")
                        || has_ascii_prefix_at(bytes, i, b"gho_")
                        || has_ascii_prefix_at(bytes, i, b"ghu_")
                        || has_ascii_prefix_at(bytes, i, b"ghs_")
                    {
                        Some(4)
                    } else {
                        None
                    };
                    if let Some(plen) = gh_prefix_len
                        && count_matching(&bytes[i + plen..], is_alnum_or_underscore) >= 20
                    {
                        return Err(SafeFileError::SecretContentDetected {
                            category: "github_token",
                        });
                    }
                    // GitLab token: glpat- + >= 16 [A-Za-z0-9_-]
                    if has_ascii_prefix_at(bytes, i, b"glpat-")
                        && count_matching(&bytes[i + 6..], is_token_char) >= 16
                    {
                        return Err(SafeFileError::SecretContentDetected {
                            category: "gitlab_token",
                        });
                    }
                }
            }
            b's' => {
                // OpenAI / Anthropic API keys: sk-proj-, sk-ant-, sk- + >= 20 [A-Za-z0-9_-]
                if !prev_is_tok {
                    let sk_prefix_len = if has_ascii_prefix_at(bytes, i, b"sk-proj-") {
                        Some(8)
                    } else if has_ascii_prefix_at(bytes, i, b"sk-ant-") {
                        Some(7)
                    } else if has_ascii_prefix_at(bytes, i, b"sk-") {
                        Some(3)
                    } else {
                        None
                    };
                    if let Some(plen) = sk_prefix_len
                        && count_matching(&bytes[i + plen..], is_token_char) >= 20
                    {
                        return Err(SafeFileError::SecretContentDetected {
                            category: "api_key",
                        });
                    }
                }
            }
            b'x' if !prev_is_tok
                && (has_ascii_prefix_at(bytes, i, b"xoxb-")
                    || has_ascii_prefix_at(bytes, i, b"xoxa-")
                    || has_ascii_prefix_at(bytes, i, b"xoxp-")
                    || has_ascii_prefix_at(bytes, i, b"xoxr-")
                    || has_ascii_prefix_at(bytes, i, b"xoxs-"))
                && count_matching(&bytes[i + 5..], is_token_char) >= 10 =>
            {
                return Err(SafeFileError::SecretContentDetected {
                    category: "slack_token",
                });
            }
            b'n' if !prev_is_ident
                && has_ascii_prefix_at(bytes, i, b"npm_")
                && count_matching(&bytes[i + 4..], is_alnum_or_underscore) >= 20 =>
            {
                return Err(SafeFileError::SecretContentDetected {
                    category: "npm_token",
                });
            }
            _ => {}
        }
    }

    // 3. Embedded URL credentials (http://user:pass@host, https://user:pass@host).
    if scan_embedded_url_credentials(bytes) {
        return Err(SafeFileError::SecretContentDetected {
            category: "url_credentials",
        });
    }

    Ok(())
}

fn check_pixel_cap(width: u32, height: u32) -> Result<(), SafeFileError> {
    if (width as u64).saturating_mul(height as u64) > MAX_RASTER_IMAGE_PIXELS {
        return Err(SafeFileError::ImageTooLarge { width, height });
    }
    Ok(())
}

/// Check magic-byte raster image dimensions (PNG IHDR, JPEG SOF0/SOF2, GIF, WebP VP8/VP8L/VP8X)
/// against [`MAX_RASTER_IMAGE_PIXELS`].
pub fn check_raster_image_dimensions(bytes: &[u8]) -> Result<(), SafeFileError> {
    // PNG: 8-byte signature + 4-byte length + "IHDR" + 4-byte BE width + 4-byte BE height.
    if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return check_pixel_cap(width, height);
    }

    // GIF: "GIF87a" or "GIF89a" + 2-byte LE width + 2-byte LE height.
    if bytes.len() >= 10 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        let width = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
        let height = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
        return check_pixel_cap(width, height);
    }

    // JPEG: SOI (FF D8) followed by marker segments; parse SOF0..SOF15 (excluding DHT/JPG/DAC).
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut pos = 2usize;
        while pos + 2 <= bytes.len() {
            // Find next 0xFF marker prefix.
            if bytes[pos] != 0xFF {
                pos += 1;
                continue;
            }
            while pos < bytes.len() && bytes[pos] == 0xFF {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            let marker = bytes[pos];
            pos += 1;
            // EOI or SOS terminates header scan.
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            // Standalone markers without length.
            if matches!(marker, 0x00 | 0x01 | 0xD0..=0xD8) {
                continue;
            }
            if pos + 2 > bytes.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            if seg_len < 2 {
                break;
            }
            // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
            if matches!(
                marker,
                0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
            ) && seg_len >= 7
                && pos + 7 <= bytes.len()
            {
                let height = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]) as u32;
                let width = u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]) as u32;
                return check_pixel_cap(width, height);
            }
            if pos + seg_len > bytes.len() {
                break;
            }
            pos += seg_len;
        }
        return Ok(());
    }

    // WebP: "RIFF" <size> "WEBP" <chunk-fourcc> ...
    if bytes.len() >= 16 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        match &bytes[12..16] {
            b"VP8X" if bytes.len() >= 30 => {
                let width =
                    1 + (bytes[24] as u32 | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16));
                let height =
                    1 + (bytes[27] as u32 | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16));
                return check_pixel_cap(width, height);
            }
            b"VP8L" if bytes.len() >= 25 && bytes[20] == 0x2F => {
                let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
                let width = (bits & 0x3FFF) + 1;
                let height = ((bits >> 14) & 0x3FFF) + 1;
                return check_pixel_cap(width, height);
            }
            b"VP8 "
                if bytes.len() >= 30
                    && bytes[23] == 0x9D
                    && bytes[24] == 0x01
                    && bytes[25] == 0x2A =>
            {
                let width = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
                let height = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
                return check_pixel_cap(width, height);
            }
            _ => {}
        }
    }

    Ok(())
}

fn extension_lowercase(filename: &str) -> Option<String> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let (_stem, ext) = base.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn is_text_prefix(prefix: &[u8]) -> Option<&str> {
    if prefix.is_empty() {
        return Some("");
    }
    if prefix.contains(&0) {
        return None;
    }
    // Accept valid UTF-8, allowing a single truncated multi-byte character at the very end of a
    // fixed-size prefix buffer.
    let text = match std::str::from_utf8(prefix) {
        Ok(s) => s,
        Err(err) if err.error_len().is_none() => {
            std::str::from_utf8(&prefix[..err.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let mut control_count = 0usize;
    for &b in text.as_bytes() {
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C) {
            control_count += 1;
        }
    }
    if control_count.saturating_mul(20) > text.len() {
        return None;
    }
    Some(text)
}

fn looks_like_html_text(text: &str) -> bool {
    let trimmed = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed.is_empty() {
        return false;
    }
    let lower: String = trimmed
        .chars()
        .take(512)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
        || lower.starts_with("<div")
        || lower.starts_with("<section")
        || lower.starts_with("<main")
        || lower.starts_with("<article")
        || lower.starts_with("<table")
        || lower.starts_with("<h1")
        || lower.starts_with("<p>")
        || lower.starts_with("<p ")
        || lower.contains("<html")
        || lower.contains("<!doctype html")
}

fn looks_like_svg_text(text: &str) -> bool {
    let lower: String = text
        .chars()
        .take(2048)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    lower.contains("<svg")
}

/// Authoritative magic-byte MIME sniffer + safe text/extension fallback.
/// Returns `(media_type, is_binary)`.
///
/// Never allows filename/extension to upgrade binary bytes or non-HTML/non-SVG bytes into
/// executable `text/html`, `image/svg+xml`, or `application/javascript`.
pub fn sniff_media_type(filename: &str, prefix: &[u8]) -> (String, bool) {
    let ext = extension_lowercase(filename);

    // 1. Authoritative binary magic bytes (always override filename extension).
    if prefix.len() >= 8 && &prefix[0..8] == b"\x89PNG\r\n\x1a\n" {
        return ("image/png".to_owned(), true);
    }
    if prefix.len() >= 3 && prefix[0] == 0xFF && prefix[1] == 0xD8 && prefix[2] == 0xFF {
        return ("image/jpeg".to_owned(), true);
    }
    if prefix.len() >= 6 && (&prefix[0..6] == b"GIF87a" || &prefix[0..6] == b"GIF89a") {
        return ("image/gif".to_owned(), true);
    }
    if prefix.len() >= 12 && &prefix[0..4] == b"RIFF" && &prefix[8..12] == b"WEBP" {
        return ("image/webp".to_owned(), true);
    }
    if prefix.len() >= 12 && &prefix[4..8] == b"ftyp" {
        let brand_window = &prefix[8..prefix.len().min(32)];
        if brand_window
            .windows(4)
            .any(|w| w == b"avif" || w == b"avis")
        {
            return ("image/avif".to_owned(), true);
        }
    }
    if prefix.len() >= 5 && &prefix[0..5] == b"%PDF-" {
        return ("application/pdf".to_owned(), true);
    }
    if prefix.len() >= 4
        && (&prefix[0..4] == b"PK\x03\x04"
            || &prefix[0..4] == b"PK\x05\x06"
            || &prefix[0..4] == b"PK\x07\x08")
    {
        if ext.as_deref() == Some("xlsx") {
            return (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_owned(),
                true,
            );
        }
        return ("application/zip".to_owned(), true);
    }
    if prefix.len() >= 2 && prefix[0] == 0x1F && prefix[1] == 0x8B {
        return ("application/gzip".to_owned(), true);
    }
    if prefix.len() >= 4 && &prefix[0..4] == b"\x00asm" {
        return ("application/wasm".to_owned(), true);
    }

    // 2. Binary vs UTF-8 text discrimination.
    let Some(text) = is_text_prefix(prefix) else {
        return ("application/octet-stream".to_owned(), true);
    };

    // 3. Safe text extension inference (strictly gated for HTML/SVG; never application/javascript).
    let mime = match ext.as_deref() {
        Some("md" | "markdown") => "text/markdown",
        Some("org") => "text/org",
        Some("csv") => "text/csv",
        Some("tsv") => "text/tab-separated-values",
        Some("json") => "application/json",
        Some("jsonl" | "ndjson") => "application/x-ndjson",
        Some("toml") => "application/toml",
        Some("yaml" | "yml") => "text/yaml",
        Some("xml") => "application/xml",
        Some("rs") => "text/x-rust",
        Some("ts" | "tsx") => "text/typescript",
        Some("py") => "text/x-python",
        Some("sh" | "bash" | "zsh") => "text/x-shellscript",
        Some("diff" | "patch") => "text/x-diff",
        Some("c" | "h") => "text/x-c",
        Some("cc" | "cpp" | "cxx" | "hpp") => "text/x-c++",
        Some("go") => "text/x-go",
        Some("swift") => "text/x-swift",
        Some("css") => "text/css",
        Some("sql") => "text/x-sql",
        Some("html" | "htm") if looks_like_html_text(text) => "text/html",
        Some("svg") if looks_like_svg_text(text) => "image/svg+xml",
        // `.js`/`.mjs`/`.cjs`/`.jsx` and unknown text extensions stay non-executable `text/plain`.
        _ => "text/plain",
    };

    (mime.to_owned(), false)
}

/// Deterministic trait seam for all live file presentation & local CAS snapshotting.
#[async_trait]
pub trait SafeFileReader: Send + Sync {
    async fn stat_file(
        &self,
        root_path: &str,
        rel_path: &str,
        compute_sha256: bool,
    ) -> Result<SafeFileStat, SafeFileError>;

    async fn read_slice(
        &self,
        root_path: &str,
        rel_path: &str,
        slice: &ArtifactReadSlice,
        max_file_bytes: u64,
    ) -> Result<SafeFileSlice, SafeFileError>;

    async fn read_full_bounded(
        &self,
        root_path: &str,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, SafeFileStat), SafeFileError>;

    async fn git_show_file(
        &self,
        repo_path: &str,
        git_rev: &str,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, String, bool), SafeFileError>;
}

/// Sliding-window overlap retained across streaming chunks for Tier 2 secret scanning.
pub const SECRET_SCAN_OVERLAP_BYTES: usize = 512;

/// Sliding-window Tier 2 secret scanner that catches secrets spanning arbitrary chunk boundaries.
#[derive(Debug, Default, Clone)]
pub struct StreamingSecretScanner {
    tail: Vec<u8>,
}

impl StreamingSecretScanner {
    pub fn new() -> Self {
        Self { tail: Vec::new() }
    }

    pub fn scan_chunk(&mut self, chunk: &[u8]) -> Result<(), SafeFileError> {
        if chunk.is_empty() {
            return Ok(());
        }
        if !self.tail.is_empty() {
            let head_len = chunk.len().min(SECRET_SCAN_OVERLAP_BYTES);
            let mut boundary = Vec::with_capacity(self.tail.len() + head_len);
            boundary.extend_from_slice(&self.tail);
            boundary.extend_from_slice(&chunk[..head_len]);
            scan_content_for_secrets(&boundary)?;
        }
        scan_content_for_secrets(chunk)?;

        if chunk.len() >= SECRET_SCAN_OVERLAP_BYTES {
            self.tail.clear();
            self.tail
                .extend_from_slice(&chunk[chunk.len() - SECRET_SCAN_OVERLAP_BYTES..]);
        } else {
            let combined = self.tail.len() + chunk.len();
            if combined > SECRET_SCAN_OVERLAP_BYTES {
                let drop_n = combined - SECRET_SCAN_OVERLAP_BYTES;
                self.tail.drain(..drop_n);
            }
            self.tail.extend_from_slice(chunk);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_segment_folds_fullwidth_homoglyphs_and_combining_marks() {
        assert_eq!(normalize_segment_for_denylist(".ｅｎｖ"), ".env");
        assert_eq!(normalize_segment_for_denylist("\u{FF0E}ENV"), ".env");
        assert_eq!(normalize_segment_for_denylist("\u{FE52}env"), ".env");
        assert_eq!(normalize_segment_for_denylist("\u{2024}env"), ".env");
        assert_eq!(normalize_segment_for_denylist("\u{3002}env"), ".env");
        assert_eq!(normalize_segment_for_denylist("id＿rsa"), "id_rsa");
        assert_eq!(normalize_segment_for_denylist("id\u{2010}key"), "id-key");
        assert_eq!(normalize_segment_for_denylist(".e\u{0301}nv"), ".env");
        assert_eq!(
            normalize_segment_for_denylist("ID\u{FF3F}ED25519"),
            "id_ed25519"
        );
    }

    #[test]
    fn tier0_root_path_blocks_control_plane_and_allows_isolated_agent_workspaces() {
        let home = "/home/alice/.epsilon";
        // Hard-forbidden daemon state & credentials
        for denied in [
            "/home/alice/.epsilon",
            "/home/alice/.epsilon/mesh",
            "/home/alice/.epsilon/mesh/ca.key",
            "/home/alice/.epsilon/sessions",
            "/home/alice/.epsilon/swarms",
            "/home/alice/.epsilon/scopes",
            "/home/alice/.epsilon/blobs",
            "/home/alice/.epsilon/blobs/meta",
            "/home/alice/.epsilon/agents/a1",
            "/home/alice/.epsilon/agents/a1/workspace/.git",
            "/home/alice/.config/epsilon",
            "/home/alice/.ssh",
            "/home/alice/.aws",
            "/home/alice/.gnupg",
            "/home/alice/.kube",
            "/home/alice/.docker/config.json",
            "/home/alice/.config/gh",
            "/home/alice/.config/gcloud",
            "/work/repo/.git",
            "/work/repo/.git/objects",
            "/work/repo/.epsilon-git-sync",
            "/tmp/custom-home",
            "/tmp/custom-home/mesh",
        ] {
            let eh = if denied.starts_with("/tmp/custom-home") {
                Some("/tmp/custom-home")
            } else {
                Some(home)
            };
            assert_eq!(
                check_tier0_root_path(denied, eh),
                Err(SafeFileError::SecretPathDenied),
                "expected root '{denied}' to be denied"
            );
        }

        // Allowed roots: normal repos + isolated agent workspace/memory + digest-only blob path
        let digest = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        for allowed in [
            "/work/repo",
            "/home/alice/src/epsilon",
            "/home/alice/.epsilon/agents/worker-1/workspace",
            "/home/alice/.epsilon/agents/worker-1/workspace/sub",
            "/home/alice/.epsilon/agents/worker-1/memory",
            &format!("/home/alice/.epsilon/blobs/sha256/a1/b2/{digest}"),
        ] {
            assert_eq!(
                check_tier0_root_path(allowed, Some(home)),
                Ok(()),
                "expected root '{allowed}' to be allowed"
            );
        }
    }

    #[test]
    fn tier0_and_tier1_rel_path_denies_secrets_homoglyphs_and_honors_exact_allowlists() {
        for denied in [
            // Tier 0
            ".git/config",
            "sub/.git/HEAD",
            ".epsilon/mesh/ca.key",
            ".epsilon-git-sync/push.bundle",
            ".ssh/id_ed25519",
            ".aws/credentials",
            ".gnupg/secring.gpg",
            ".kube/config",
            ".docker/config.json",
            ".config/epsilon/daemon.toml",
            ".config/gh/hosts.yml",
            ".config/gcloud/credentials.db",
            "ca.key",
            "bus.key",
            "node.cert.json",
            "inbound-policy.json",
            // Tier 1 Dotenv + NFKC homoglyphs
            ".env",
            "deploy/.env",
            ".env.local",
            ".env.production",
            ".env.example.local",
            "prod.env",
            ".envrc",
            ".envrc.local",
            ".dev.vars",
            ".dev.vars.prod",
            ".flaskenv",
            ".ｅｎｖ",
            "\u{FF0E}env",
            ".e\u{0301}nv",
            // Tier 1 Keys / Keystores
            "server.key",
            "tls/cert.pem",
            "bundle.p12",
            "bundle.pfx",
            "trust.jks",
            "app.keystore",
            "cert.pkcs12",
            "vault.kdbx",
            "putty.ppk",
            "secret.age",
            "node.priv",
            "id_rsa",
            "id＿rsa",
            "id_ed25519",
            "id_ecdsa_prod",
            "id_dsa",
            "id_rsa.pub.bak",
            "master.key",
            "db.key.enc",
            // Tier 1 Cloud / Infra
            "prod-kubeconfig.yaml",
            "terraform.tfstate",
            "terraform.tfstate.backup",
            "prod.tfvars",
            "prod.tfvars.json",
            "prod.tfvars.example.bak",
            ".terraformrc",
            "credentials.tfrc.json",
            "my-service-account-key.json",
            "gcp_service_account.json",
            "application_default_credentials.json",
            "gcloud-prod.json",
            "google-services.json",
            "GoogleService-Info.plist",
            // Tier 1 Tool / DB creds
            ".netrc",
            "_netrc",
            ".npmrc",
            ".pypirc",
            ".dockercfg",
            "docker-config.json",
            ".htpasswd",
            ".pgpass",
            ".my.cnf",
            ".git-credentials",
            "prod-vault-token",
            "auth.json",
            ".secrets",
            "secrets.yaml",
            "app.secrets",
            "credentials.yml.enc",
            "appsettings.Secrets.json",
            "local.settings.json",
        ] {
            assert_eq!(
                check_tier0_and_tier1_rel_path(denied),
                Err(SafeFileError::SecretPathDenied),
                "expected rel_path '{denied}' to return uniform SecretPathDenied"
            );
        }

        // Exact allowlists & normal files
        for allowed in [
            "README.md",
            "src/main.rs",
            ".env.example",
            "deploy/.env.sample",
            ".env.template",
            ".env.dist",
            "keys/id_rsa.pub",
            "keys/id_ed25519.pub",
            "keys/id_ecdsa.pub",
            "keys/id_dsa.pub",
            "infra/prod.tfvars.example",
            "infra/dev.tfvars.sample",
            "docs/architecture.org",
            "data/report.csv",
        ] {
            assert_eq!(
                check_tier0_and_tier1_rel_path(allowed),
                Ok(()),
                "expected rel_path '{allowed}' to be allowed"
            );
        }
    }

    #[test]
    fn tier2_secret_content_scan_detects_secrets_without_echoing_bytes() {
        let samples: &[(&str, &str, &str)] = &[
            (
                "pem",
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...",
                "private_key",
            ),
            (
                "openssh",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA",
                "private_key",
            ),
            (
                "pgp",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...",
                "private_key",
            ),
            (
                "aws",
                concat!("AWS_ACCESS_KEY_ID=", "AKIA", "IOSFODNN7EXAMPLE\n"),
                "aws_access_key",
            ),
            (
                "github",
                concat!("token = ", "ghp_", "1234567890abcdefghij1234567890abcd"),
                "github_token",
            ),
            (
                "github_pat",
                concat!("github_pat_", "11ABCDEFG0123456789_abcdefghijklmnop"),
                "github_token",
            ),
            (
                "gitlab",
                concat!("glpat", "-", "abcdef0123456789XYZ_"),
                "gitlab_token",
            ),
            (
                "anthropic",
                concat!(
                    "ANTHROPIC_API_KEY=",
                    "sk-ant-",
                    "api03-abcdefghijklmnopqrstuvwx1234"
                ),
                "api_key",
            ),
            (
                "openai",
                concat!(
                    "OPENAI_API_KEY=",
                    "sk-proj-",
                    "abcdefghijklmnopqrstuvwx1234"
                ),
                "api_key",
            ),
            (
                "google",
                concat!("key=", "AIza", "SyA1234567890abcdefghijklmnopqrstuv"),
                "google_api_key",
            ),
            (
                "slack",
                concat!("xoxb", "-", "1234567890-abcdefghij"),
                "slack_token",
            ),
            (
                "npm",
                concat!("npm", "_", "1234567890abcdefghijklmnop"),
                "npm_token",
            ),
            (
                "url_cred",
                "proxy = https://alice:s3cr3tpass@internal.example.com/api",
                "url_credentials",
            ),
        ];

        for &(label, secret_payload, expected_cat) in samples {
            let err = scan_content_for_secrets(secret_payload.as_bytes())
                .expect_err(&format!("expected secret '{label}' to be detected"));
            assert_eq!(
                err,
                SafeFileError::SecretContentDetected {
                    category: expected_cat
                },
                "wrong category for '{label}'"
            );
            let rendered = err.to_string();
            assert!(
                !rendered.contains(concat!("AKIA", "IOSFODNN7EXAMPLE"))
                    && !rendered.contains("s3cr3tpass")
                    && !rendered.contains("ghp_")
                    && !rendered.contains("sk-ant-"),
                "error string MUST NEVER echo secret bytes: {rendered}"
            );
        }

        // Safe content & non-credential URLs must pass.
        for safe in [
            "fn main() { println!(\"hello world\"); }",
            "url = https://example.com/path",
            "url = https://user@example.com/path",
            "url = https://:pass@example.com/path",
            "url = https://user:@example.com/path",
            "url = https://${USER}:${PASS}@example.com/path",
            "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
        ] {
            assert_eq!(
                scan_content_for_secrets(safe.as_bytes()),
                Ok(()),
                "expected safe content to pass: {safe}"
            );
        }
    }

    #[test]
    fn sniff_media_type_and_raster_pixel_cap_enforce_magic_bytes() {
        // PNG header: 100x200 -> ok
        let mut png_ok = Vec::new();
        png_ok.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png_ok.extend_from_slice(&13u32.to_be_bytes());
        png_ok.extend_from_slice(b"IHDR");
        png_ok.extend_from_slice(&100u32.to_be_bytes());
        png_ok.extend_from_slice(&200u32.to_be_bytes());
        assert_eq!(
            sniff_media_type("evil.html", &png_ok),
            ("image/png".to_owned(), true)
        );
        assert_eq!(check_raster_image_dimensions(&png_ok), Ok(()));

        // PNG decompression bomb: 10000x10000 = 100 MP > 64 MP -> ImageTooLarge
        let mut png_bomb = Vec::new();
        png_bomb.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png_bomb.extend_from_slice(&13u32.to_be_bytes());
        png_bomb.extend_from_slice(b"IHDR");
        png_bomb.extend_from_slice(&10_000u32.to_be_bytes());
        png_bomb.extend_from_slice(&10_000u32.to_be_bytes());
        assert_eq!(
            check_raster_image_dimensions(&png_bomb),
            Err(SafeFileError::ImageTooLarge {
                width: 10_000,
                height: 10_000
            })
        );

        // GIF bomb: 9000x9000 = 81 MP > 64 MP
        let mut gif_bomb = Vec::from(&b"GIF89a"[..]);
        gif_bomb.extend_from_slice(&9000u16.to_le_bytes());
        gif_bomb.extend_from_slice(&9000u16.to_le_bytes());
        assert_eq!(
            check_raster_image_dimensions(&gif_bomb),
            Err(SafeFileError::ImageTooLarge {
                width: 9000,
                height: 9000
            })
        );

        // JPEG SOF0 bomb: 9000x9000 (11-byte SOF0 segment = 2 len + 1 prec + 2 h + 2 w + 1 ncomp + 3 comp)
        let jpeg_bomb = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x23, 0x28, 0x23, 0x28, 0x01, 0x01, 0x11,
            0x00,
        ];
        assert_eq!(
            check_raster_image_dimensions(&jpeg_bomb),
            Err(SafeFileError::ImageTooLarge {
                width: 9000,
                height: 9000
            })
        );

        // Binary disguised as .html / .svg / .js MUST NEVER become executable MIME!
        let bin = b"\x7fELF\x02\x01\x01\x00\x00\x00";
        assert_eq!(
            sniff_media_type("payload.html", bin),
            ("application/octet-stream".to_owned(), true)
        );
        assert_eq!(
            sniff_media_type("payload.svg", bin),
            ("application/octet-stream".to_owned(), true)
        );
        assert_eq!(
            sniff_media_type("payload.js", bin),
            ("application/octet-stream".to_owned(), true)
        );

        // Plain text disguised as .html / .svg without HTML/SVG markers stays text/plain.
        assert_eq!(
            sniff_media_type("notes.html", b"just some plain text"),
            ("text/plain".to_owned(), false)
        );
        assert_eq!(
            sniff_media_type("notes.svg", b"just some plain text"),
            ("text/plain".to_owned(), false)
        );
        assert_eq!(
            sniff_media_type("script.js", b"console.log('hi');"),
            ("text/plain".to_owned(), false)
        );

        // Genuine HTML / SVG / PDF / XLSX / Markdown
        assert_eq!(
            sniff_media_type("page.html", b"<!DOCTYPE html><html><body>hi</body></html>"),
            ("text/html".to_owned(), false)
        );
        assert_eq!(
            sniff_media_type(
                "icon.svg",
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"
            ),
            ("image/svg+xml".to_owned(), false)
        );
        assert_eq!(
            sniff_media_type("doc.pdf", b"%PDF-1.7\n..."),
            ("application/pdf".to_owned(), true)
        );
        assert_eq!(
            sniff_media_type("sheet.xlsx", b"PK\x03\x04\x14\x00"),
            (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_owned(),
                true
            )
        );
        assert_eq!(
            sniff_media_type("README.md", b"# Hello\n"),
            ("text/markdown".to_owned(), false)
        );
    }
}
