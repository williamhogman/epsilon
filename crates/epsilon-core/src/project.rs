use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use epsilon_proto::{
    CosBoundaryPolicy, CrossNodeBudgetSummary, DirenvMode, MAX_PROJECT_SLUG_LEN, ModelConfig,
    PeerId, ProjectCosConfig, ProjectKind, ProjectRecord, ProjectSlug, ProjectSlugResolution,
    ProjectSpendReport, ReflectionPolicy, RemoteProjectSummary, ReplicationScope, TokenBudget,
    TokenUsage,
};
use serde::{Deserialize, Serialize};

use crate::bus::sha256_hex;
use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::seams::{Clock, RngSource, WorkspaceFs};

/// Maximum accepted raw length of a git remote URL before normalization (`PR-08`).
const MAX_GIT_REMOTE_LEN: usize = 1024;

/// Validate a project slug strictly against lowercase ASCII `[a-z0-9][a-z0-9_-]{0,63}`
/// so `<home>/projects/<slug>/project.json` is immune to path traversal (`PR-08`, ADR 0014).
pub fn validate_project_slug(slug: &str) -> CoreResult<()> {
    ProjectSlug::parse(slug)
        .map(|_| ())
        .map_err(CoreError::InvalidEntry)
}

/// Validate and normalize a canonical lowercase UUID (`8-4-4-4-12` hex) used to auto-link
/// repo-less `ProjectKind::Area` spaces across paired Personal Mesh nodes (`[D69]`, `PR-08`).
pub fn validate_area_uuid(raw: &str) -> CoreResult<String> {
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(
            "area_uuid must not contain NUL or control characters".to_owned(),
        ));
    }
    let normalized = raw.trim().to_ascii_lowercase();
    let bytes = normalized.as_bytes();
    let valid_len = bytes.len() == 36;
    let valid_hyphens = valid_len
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-';
    let valid_hex = valid_len
        && bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                matches!(*b, b'0'..=b'9' | b'a'..=b'f')
            }
        });
    if !valid_hyphens || !valid_hex {
        return Err(CoreError::InvalidEntry(format!(
            "invalid area_uuid '{raw}': expected canonical 36-char hex UUID (8-4-4-4-12)"
        )));
    }
    Ok(normalized)
}

/// Format 16 bytes into a canonical lowercase RFC-4122 v4-shaped UUID string (`PR-01`).
fn format_uuid_v4_bytes(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Deterministically generate a canonical UUID for a new `ProjectKind::Area` via [`RngSource`] (`PR-01`).
pub fn generate_area_uuid(rng: &dyn RngSource) -> String {
    let hi = rng.next_u64().to_be_bytes();
    let lo = rng.next_u64().to_be_bytes();
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&hi);
    bytes[8..].copy_from_slice(&lo);
    format_uuid_v4_bytes(bytes)
}

fn derive_deterministic_area_uuid(slug: &ProjectSlug, created_at_ms: u64, dir: &str) -> String {
    let digest = sha256_hex(
        format!(
            "epsilon.project.area_uuid.v1\0{}\0{created_at_ms}\0{dir}",
            slug.as_str()
        )
        .as_bytes(),
    );
    let mut bytes = [0u8; 16];
    for (idx, chunk) in digest
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .take(16)
        .enumerate()
    {
        let hi = (chunk[0] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap_or(0) as u8;
        bytes[idx] = (hi << 4) | lo;
    }
    format_uuid_v4_bytes(bytes)
}

/// Enforce fail-closed `ProjectKind::Area` and `CosBoundaryPolicy::Sealed` invariants (`PR-08`):
/// - `ProjectKind::Area` must carry a valid `area_uuid` and must not carry a `canonical_git_remote`.
/// - `CosBoundaryPolicy::Sealed` requires `ReplicationScope::OwnerDevicesOnly` and forbids
///   `inherit_global_mcp == Some(true)`.
pub fn validate_project_cos_invariants(
    kind: ProjectKind,
    canonical_git_remote: Option<&str>,
    area_uuid: Option<&str>,
    inherit_global_mcp: Option<bool>,
    cos: Option<&ProjectCosConfig>,
) -> CoreResult<()> {
    if let Some(uuid) = area_uuid {
        validate_area_uuid(uuid)?;
    }
    if kind == ProjectKind::Repo && area_uuid.is_some() {
        return Err(CoreError::InvalidEntry(
            "ProjectKind::Repo must not set area_uuid".to_owned(),
        ));
    }
    if kind == ProjectKind::Area {
        if area_uuid.is_none() {
            return Err(CoreError::InvalidEntry(
                "ProjectKind::Area requires a valid area_uuid".to_owned(),
            ));
        }
        if canonical_git_remote.is_some_and(|r| !r.trim().is_empty()) {
            return Err(CoreError::InvalidEntry(
                "ProjectKind::Area is repo-less and must not set canonical_git_remote".to_owned(),
            ));
        }
    }
    if let Some(cos_cfg) = cos {
        if let Some(ref peer) = cos_cfg.pinned_node {
            PeerId::parse(peer.as_str()).map_err(CoreError::InvalidEntry)?;
        }
        if cos_cfg.boundary == CosBoundaryPolicy::Sealed {
            if cos_cfg.replication_scope != ReplicationScope::OwnerDevicesOnly {
                return Err(CoreError::InvalidEntry(
                    "Sealed CoS boundary requires replication_scope = owner_devices_only"
                        .to_owned(),
                ));
            }
            if inherit_global_mcp == Some(true) {
                return Err(CoreError::InvalidEntry(
                    "Sealed CoS boundary forbids inherit_global_mcp = true".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Normalize a raw git remote URL into a canonical lowercase `host/path` identifier for
/// cross-node project auto-linking (`[D69]`, `PR-01`, `PR-08`, ADR 0019).
///
/// Supports SCP-style SSH (`git@host:org/repo.git`), URL SSH (`ssh://git@host[:port]/org/repo.git`),
/// HTTPS/HTTP (`https://[user:pass@]host[:port]/org/repo.git`), and `git://` URLs. Strips
/// credentials, port, query, fragment, trailing `/`, and trailing `.git`, lowercases host and
/// path, and fails closed (`None`) on empty, oversized, control-character, backslash, unsupported
/// scheme, or path-traversal (`..` / `.`) inputs.
pub fn normalize_git_remote(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_GIT_REMOTE_LEN {
        return None;
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c == '\\') {
        return None;
    }

    let (host_raw, path_raw) = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let scheme_lc = scheme.to_ascii_lowercase();
        if !matches!(scheme_lc.as_str(), "https" | "http" | "ssh" | "git") {
            return None;
        }
        // Strip fragment and query before splitting authority/path.
        let rest = rest.split('#').next().unwrap_or(rest);
        let rest = rest.split('?').next().unwrap_or(rest);
        let (authority, path) = rest.split_once('/')?;
        let host_port = match authority.rsplit_once('@') {
            Some((creds, hp)) => {
                if creds.is_empty() || hp.is_empty() {
                    return None;
                }
                hp
            }
            None => authority,
        };
        let host = strip_and_validate_optional_port(host_port)?;
        (host, path)
    } else {
        // SCP-style SSH: `[user@]host:path`
        if trimmed.starts_with('/') || trimmed.starts_with('.') {
            return None;
        }
        let (user_host, rest) = trimmed.split_once(':')?;
        if user_host.contains('/') {
            return None;
        }
        let host = match user_host.split_once('@') {
            Some((user, host)) => {
                if user.is_empty() || host.is_empty() || host.contains('@') {
                    return None;
                }
                host
            }
            None => user_host,
        };
        let rest = rest.split('#').next().unwrap_or(rest);
        let rest = rest.split('?').next().unwrap_or(rest);
        (host, rest)
    };

    let host = validate_and_lowercase_host(host_raw)?;
    let path = validate_and_lowercase_remote_path(path_raw)?;
    Some(format!("{host}/{path}"))
}

/// Accept either a raw git remote URL (normalized via [`normalize_git_remote`]) or an already
/// canonical `host/path` string, failing closed on any invalid input (`[D69]`, `PR-08`).
pub fn canonicalize_or_validate_git_remote(raw: &str) -> CoreResult<String> {
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(
            "git remote must not contain NUL or control characters".to_owned(),
        ));
    }
    if let Some(norm) = normalize_git_remote(raw) {
        return Ok(norm);
    }
    let trimmed = raw.trim();
    if is_canonical_git_remote(trimmed) {
        return Ok(trimmed.to_owned());
    }
    Err(CoreError::InvalidEntry(format!(
        "invalid git remote '{raw}': expected valid SSH/HTTPS/git remote URL or canonical host/path"
    )))
}

fn is_canonical_git_remote(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_GIT_REMOTE_LEN {
        return false;
    }
    if s.chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || c == '\\' || c == ':')
    {
        // Bracketed IPv6 host `[::1]/org/repo` contains `:` strictly inside `[...]`.
        if !s.starts_with('[') {
            return false;
        }
    }
    let Some((host_raw, path_raw)) = s.split_once('/') else {
        return false;
    };
    let Some(host) = validate_and_lowercase_host(host_raw) else {
        return false;
    };
    let Some(path) = validate_and_lowercase_remote_path(path_raw) else {
        return false;
    };
    format!("{host}/{path}") == s
}

fn strip_and_validate_optional_port(host_port: &str) -> Option<&str> {
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        let host = &host_port[..=close];
        let after = &host_port[close + 1..];
        if after.is_empty() {
            return Some(host);
        }
        let port_str = after.strip_prefix(':')?;
        validate_port_str(port_str)?;
        Some(host)
    } else if let Some((host, port_str)) = host_port.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return None;
        }
        validate_port_str(port_str)?;
        Some(host)
    } else {
        Some(host_port)
    }
}

fn validate_port_str(port_str: &str) -> Option<()> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(())
}

fn validate_and_lowercase_host(host_raw: &str) -> Option<String> {
    if host_raw.is_empty() {
        return None;
    }
    let host = host_raw.to_ascii_lowercase();
    if host.starts_with('[') {
        if !host.ends_with(']') || host.len() < 3 {
            return None;
        }
        let inner = &host[1..host.len() - 1];
        if !inner
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'))
        {
            return None;
        }
        return Some(host);
    }
    if host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
    {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(host)
}

fn validate_and_lowercase_remote_path(path_raw: &str) -> Option<String> {
    let mut path = path_raw.strip_prefix('/').unwrap_or(path_raw);
    while let Some(stripped) = path.strip_suffix('/') {
        path = stripped;
    }
    if path.is_empty() || path == ".git" || path.ends_with("/.git") {
        return None;
    }
    let path_lc = path.to_ascii_lowercase();
    let trimmed_git = path_lc.strip_suffix(".git").unwrap_or(&path_lc);
    if trimmed_git.is_empty() || trimmed_git.ends_with('/') {
        return None;
    }
    let mut segment_count = 0usize;
    for seg in trimmed_git.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('-') {
            return None;
        }
        if !seg.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+')
        }) {
            return None;
        }
        segment_count += 1;
    }
    if segment_count == 0 {
        return None;
    }
    Some(trimmed_git.to_owned())
}

/// Deterministically derive a valid lowercase ASCII [`ProjectSlug`] from a canonical git remote
/// (preferred) or local `repo_path` (`[D69]`, `PR-01`, ADR 0019).
pub fn suggest_project_slug(canonical_remote: Option<&str>, repo_path: &str) -> ProjectSlug {
    let owned_leaf: String =
        if let Some(leaf) = canonical_remote.and_then(|r| r.rsplit('/').find(|s| !s.is_empty())) {
            leaf.to_owned()
        } else {
            let norm = normalize_posix_path(repo_path);
            norm.rsplit('/')
                .find(|s| !s.is_empty())
                .unwrap_or("project")
                .to_owned()
        };

    sanitize_to_project_slug(&owned_leaf)
}

fn sanitize_to_project_slug(raw: &str) -> ProjectSlug {
    let mut out = String::with_capacity(raw.len().min(MAX_PROJECT_SLUG_LEN));
    let mut last_dash = false;
    for ch in raw.chars() {
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() || lc == '_' {
            out.push(lc);
            last_dash = false;
        } else if matches!(lc, '-' | '.' | ' ' | '/') && !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out
        .trim_start_matches(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .trim_end_matches(['-', '_']);
    let mut candidate: String = trimmed.chars().take(MAX_PROJECT_SLUG_LEN).collect();
    while candidate.ends_with(['-', '_']) {
        candidate.pop();
    }
    if ProjectSlug::is_valid(&candidate) {
        ProjectSlug(candidate)
    } else {
        ProjectSlug("project".to_owned())
    }
}

/// Resolve a cross-node [`ProjectSlug`] deterministically against paired peers' project catalogs
/// (`[D69]`, `PR-01`, `PR-08`, ADR 0019):
/// - Matching `canonical_git_remote` across peers -> [`ProjectSlugResolution::AutoLinked`] (fails
///   closed if peers disagree on which slug owns that remote).
/// - Colliding candidate `slug` with a different or missing `canonical_git_remote` ->
///   [`ProjectSlugResolution::Collision`] with a deterministic non-colliding `suggested_slug`.
/// - Otherwise -> [`ProjectSlugResolution::New`].
pub fn resolve_cross_node_project_slug(
    proposed: Option<&ProjectSlug>,
    canonical_remote: Option<&str>,
    repo_path: &str,
    peer_projects: &[RemoteProjectSummary],
) -> CoreResult<ProjectSlugResolution> {
    resolve_cross_node_project_slug_with_area(
        proposed,
        canonical_remote,
        None,
        repo_path,
        peer_projects,
    )
}

/// Resolve a cross-node [`ProjectSlug`] deterministically across both git-backed `Repo` projects
/// (`canonical_git_remote`) and repo-less `Area` spaces (`area_uuid`) (`[D69]`, `PR-01`, `PR-08`).
pub fn resolve_cross_node_project_slug_with_area(
    proposed: Option<&ProjectSlug>,
    canonical_remote: Option<&str>,
    area_uuid: Option<&str>,
    repo_path: &str,
    peer_projects: &[RemoteProjectSummary],
) -> CoreResult<ProjectSlugResolution> {
    if let Some(slug) = proposed {
        validate_project_slug(slug.as_str())?;
    }

    let normalized_remote = match canonical_remote {
        Some(raw) if !raw.trim().is_empty() => Some(canonicalize_or_validate_git_remote(raw)?),
        _ => None,
    };
    let normalized_area_uuid = match area_uuid {
        Some(raw) if !raw.trim().is_empty() => Some(validate_area_uuid(raw)?),
        _ => None,
    };

    // Normalize peer remotes and area UUIDs deterministically.
    let mut normalized_peers: Vec<(PeerId, ProjectSlug, Option<String>, Option<String>)> =
        Vec::with_capacity(peer_projects.len());
    for peer in peer_projects {
        validate_project_slug(peer.slug.as_str())?;
        let peer_remote = match peer.canonical_git_remote.as_deref() {
            Some(r) if !r.trim().is_empty() => Some(canonicalize_or_validate_git_remote(r)?),
            _ => None,
        };
        let peer_area_uuid = match peer.area_uuid.as_deref() {
            Some(u) if !u.trim().is_empty() => Some(validate_area_uuid(u)?),
            _ => None,
        };
        normalized_peers.push((
            peer.peer_id.clone(),
            peer.slug.clone(),
            peer_remote,
            peer_area_uuid,
        ));
    }

    // 1a. Auto-link when normalized `canonical_git_remote` matches one or more paired peers.
    if let Some(ref remote) = normalized_remote {
        let mut by_slug: BTreeMap<ProjectSlug, BTreeSet<PeerId>> = BTreeMap::new();
        for (peer_id, slug, peer_remote, _) in &normalized_peers {
            if peer_remote.as_deref() == Some(remote.as_str()) {
                by_slug
                    .entry(slug.clone())
                    .or_default()
                    .insert(peer_id.clone());
            }
        }
        if by_slug.len() > 1 {
            let slugs: Vec<&str> = by_slug.keys().map(ProjectSlug::as_str).collect();
            return Err(CoreError::InvalidState(format!(
                "conflicting peer project slugs for git remote '{remote}': {}",
                slugs.join(", ")
            )));
        }
        if let Some((matched_slug, peers)) = by_slug.into_iter().next() {
            return Ok(ProjectSlugResolution::AutoLinked {
                slug: matched_slug,
                matched_peers: peers.into_iter().collect(),
                canonical_remote: remote.clone(),
                area_uuid: None,
            });
        }
    }

    // 1b. Auto-link when `area_uuid` matches one or more paired peers (`ProjectKind::Area`).
    if let Some(ref uuid) = normalized_area_uuid {
        let mut by_slug: BTreeMap<ProjectSlug, BTreeSet<PeerId>> = BTreeMap::new();
        for (peer_id, slug, _, peer_uuid) in &normalized_peers {
            if peer_uuid.as_deref() == Some(uuid.as_str()) {
                by_slug
                    .entry(slug.clone())
                    .or_default()
                    .insert(peer_id.clone());
            }
        }
        if by_slug.len() > 1 {
            let slugs: Vec<&str> = by_slug.keys().map(ProjectSlug::as_str).collect();
            return Err(CoreError::InvalidState(format!(
                "conflicting peer project slugs for area_uuid '{uuid}': {}",
                slugs.join(", ")
            )));
        }
        if let Some((matched_slug, peers)) = by_slug.into_iter().next() {
            return Ok(ProjectSlugResolution::AutoLinked {
                slug: matched_slug,
                matched_peers: peers.into_iter().collect(),
                canonical_remote: format!("area:{uuid}"),
                area_uuid: Some(uuid.clone()),
            });
        }
    }

    // 2. Check candidate slug for collision against unrelated peer projects.
    let candidate = proposed
        .cloned()
        .unwrap_or_else(|| suggest_project_slug(normalized_remote.as_deref(), repo_path));

    let mut conflicting_peers: BTreeSet<PeerId> = BTreeSet::new();
    let mut taken_slugs: BTreeSet<String> = BTreeSet::new();
    taken_slugs.insert(candidate.as_str().to_owned());

    for (peer_id, slug, peer_remote, peer_uuid) in &normalized_peers {
        taken_slugs.insert(slug.as_str().to_owned());
        if slug == &candidate {
            // Different or missing remote/area_uuid -> never silently merge unrelated projects.
            let same_remote = normalized_remote.is_some() && peer_remote == &normalized_remote;
            let same_area = normalized_area_uuid.is_some() && peer_uuid == &normalized_area_uuid;
            if !same_remote && !same_area {
                conflicting_peers.insert(peer_id.clone());
            }
        }
    }

    if !conflicting_peers.is_empty() {
        let suggested_slug =
            disambiguate_slug(&candidate, normalized_remote.as_deref(), &taken_slugs);
        return Ok(ProjectSlugResolution::Collision {
            slug: candidate,
            conflicting_peers: conflicting_peers.into_iter().collect(),
            suggested_slug,
        });
    }

    Ok(ProjectSlugResolution::New { slug: candidate })
}

fn disambiguate_slug(
    base: &ProjectSlug,
    canonical_remote: Option<&str>,
    taken_slugs: &BTreeSet<String>,
) -> ProjectSlug {
    // Prefer `<base>-<org>` when an org/owner segment is available in `host/<org>/<repo>`.
    if let Some(remote) = canonical_remote {
        let parts: Vec<&str> = remote.split('/').collect();
        if parts.len() >= 3 {
            let org_slug = sanitize_to_project_slug(parts[parts.len() - 2]);
            let suffix = format!("-{}", org_slug.as_str());
            let max_prefix = MAX_PROJECT_SLUG_LEN.saturating_sub(suffix.len());
            let prefix = base.as_str().chars().take(max_prefix).collect::<String>();
            let prefix = prefix.trim_end_matches(['-', '_']);
            if !prefix.is_empty() {
                let candidate = format!("{prefix}{suffix}");
                if ProjectSlug::is_valid(&candidate) && !taken_slugs.contains(&candidate) {
                    return ProjectSlug(candidate);
                }
            }
        }
    }

    // Deterministic numeric fallback: `<base>-2`, `<base>-3`, ...
    for n in 2u64.. {
        let suffix = format!("-{n}");
        let max_prefix = MAX_PROJECT_SLUG_LEN.saturating_sub(suffix.len());
        let prefix = base.as_str().chars().take(max_prefix).collect::<String>();
        let prefix = prefix.trim_end_matches(['-', '_']);
        let candidate = if prefix.is_empty() {
            format!("project{suffix}")
        } else {
            format!("{prefix}{suffix}")
        };
        if ProjectSlug::is_valid(&candidate) && !taken_slugs.contains(&candidate) {
            return ProjectSlug(candidate);
        }
    }
    unreachable!("unbounded u64 loop always finds an unused slug")
}

/// Request payload for creating a new first-class `Project` boundary (`[D58]`, `[D69]`, ADR 0014, ADR 0019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateProjectRequest {
    pub slug: ProjectSlug,
    pub title: String,
    #[serde(default)]
    pub repo_path: String,
    #[serde(default)]
    pub kind: ProjectKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_git_remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<ModelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<TokenBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherit_global_mcp: Option<bool>,
    #[serde(default)]
    pub skills_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection_policy: Option<ReflectionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos: Option<ProjectCosConfig>,
}

/// Patch payload for updating an existing `ProjectRecord`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateProjectRequest {
    pub title: Option<String>,
    pub repo_path: Option<String>,
    /// `Some(Some(remote))` validates & sets canonical_git_remote; `Some(None)` clears it; `None` keeps existing.
    pub canonical_git_remote: Option<Option<String>>,
    /// `Some(Some(cfg))` sets default_model; `Some(None)` clears it; `None` keeps existing.
    pub default_model: Option<Option<ModelConfig>>,
    /// `Some(Some(budget))` sets token_budget; `Some(None)` clears it; `None` keeps existing.
    pub token_budget: Option<Option<TokenBudget>>,
    /// `Some(Some(path))` sets mcp_config_path; `Some(None)` clears it; `None` keeps existing.
    pub mcp_config_path: Option<Option<String>>,
    /// `Some(Some(flag))` sets inherit_global_mcp; `Some(None)` resets to policy default; `None` keeps existing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherit_global_mcp: Option<Option<bool>>,
    pub skills_paths: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection_policy: Option<ReflectionPolicy>,
    /// `Some(Some(mode))` sets direnv_mode; `Some(None)` clears it; `None` keeps existing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<Option<DirenvMode>>,
    /// `Some(Some(cos))` sets CoS config; `Some(None)` clears it; `None` keeps existing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos: Option<Option<ProjectCosConfig>>,
}

/// Pure deterministic persistence store for first-class `Project` records under
/// `<home>/projects/<slug>/project.json` (`PR-01`, `PR-08`, `[D58]`, `[D62]`, ADR 0014).
pub struct ProjectStore<F: WorkspaceFs + ?Sized> {
    home_dir: String,
    fs: Arc<F>,
    clock: Arc<dyn Clock>,
    /// Unpersisted token usage retained in memory whenever `project.json` accounting persistence
    /// fails so subsequent `check_budget` calls fail closed instead of admitting turns on stale
    /// totals (`CAP-03`, `[D62]`, `PR-08`).
    pending_unpersisted: Arc<Mutex<BTreeMap<String, TokenUsage>>>,
}

impl<F: WorkspaceFs + ?Sized> Clone for ProjectStore<F> {
    fn clone(&self) -> Self {
        Self {
            home_dir: self.home_dir.clone(),
            fs: Arc::clone(&self.fs),
            clock: Arc::clone(&self.clock),
            pending_unpersisted: Arc::clone(&self.pending_unpersisted),
        }
    }
}

impl<F: WorkspaceFs + ?Sized> ProjectStore<F> {
    pub fn new(home_dir: impl Into<String>, fs: Arc<F>, clock: Arc<dyn Clock>) -> Self {
        Self {
            home_dir: normalize_posix_path(&home_dir.into()),
            fs,
            clock,
            pending_unpersisted: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn projects_root(&self) -> String {
        join_posix_path(&self.home_dir, "projects")
    }

    pub fn project_dir(&self, slug: &str) -> CoreResult<String> {
        validate_project_slug(slug)?;
        Ok(join_posix_path(&self.projects_root(), slug))
    }

    pub fn project_file(&self, slug: &str) -> CoreResult<String> {
        let dir = self.project_dir(slug)?;
        Ok(join_posix_path(&dir, "project.json"))
    }

    /// Canonical isolated non-git workspace path `<home>/projects/<slug>/workspace` for a
    /// `ProjectKind::Area` space (`PR-08`).
    pub fn project_workspace_dir(&self, slug: &str) -> CoreResult<String> {
        let dir = self.project_dir(slug)?;
        Ok(join_posix_path(&dir, "workspace"))
    }

    /// Convenience helper to create a repo-less `ProjectKind::Area` space with an RNG-generated
    /// `area_uuid` when not explicitly supplied (`PR-01`, `PR-08`).
    pub async fn create_area(
        &self,
        mut req: CreateProjectRequest,
        rng: &dyn RngSource,
    ) -> CoreResult<ProjectRecord> {
        req.kind = ProjectKind::Area;
        if req.area_uuid.as_deref().is_none_or(|u| u.trim().is_empty()) {
            req.area_uuid = Some(generate_area_uuid(rng));
        }
        self.create(req).await
    }

    /// Create and atomically persist a new project record; fails closed on invalid slug,
    /// duplicate, or violated `Area`/`Sealed` invariants (`PR-08`).
    pub async fn create(&self, req: CreateProjectRequest) -> CoreResult<ProjectRecord> {
        validate_project_slug(req.slug.as_str())?;
        let title = req.title.trim();
        if title.is_empty() {
            return Err(CoreError::InvalidEntry(
                "project title must not be empty".to_owned(),
            ));
        }

        let dir = self.project_dir(req.slug.as_str())?;
        let path = self.project_file(req.slug.as_str())?;
        if self.fs.exists(&path).await? {
            return Err(CoreError::InvalidState(format!(
                "project '{}' already exists",
                req.slug
            )));
        }

        let now_ms = self.clock.now_ms();
        let (repo_path, area_uuid) = match req.kind {
            ProjectKind::Repo => {
                let repo_raw = req.repo_path.trim();
                if repo_raw.is_empty() {
                    return Err(CoreError::InvalidEntry(
                        "project repo_path must not be empty".to_owned(),
                    ));
                }
                let uuid = match req.area_uuid {
                    Some(raw) if !raw.trim().is_empty() => Some(validate_area_uuid(&raw)?),
                    _ => None,
                };
                (normalize_posix_path(repo_raw), uuid)
            }
            ProjectKind::Area => {
                let ws_dir = if req.repo_path.trim().is_empty() {
                    self.project_workspace_dir(req.slug.as_str())?
                } else {
                    normalize_posix_path(req.repo_path.trim())
                };
                let uuid = match req.area_uuid {
                    Some(raw) if !raw.trim().is_empty() => validate_area_uuid(&raw)?,
                    _ => derive_deterministic_area_uuid(&req.slug, now_ms, &dir),
                };
                (ws_dir, Some(uuid))
            }
        };

        let canonical_git_remote = match req.canonical_git_remote {
            Some(raw) if !raw.trim().is_empty() => {
                if req.kind == ProjectKind::Area {
                    return Err(CoreError::InvalidEntry(
                        "ProjectKind::Area is repo-less and must not set canonical_git_remote"
                            .to_owned(),
                    ));
                }
                Some(canonicalize_or_validate_git_remote(&raw)?)
            }
            _ => None,
        };

        let is_sealed = req
            .cos
            .as_ref()
            .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed);
        let inherit_global_mcp = match (is_sealed, req.inherit_global_mcp) {
            (true, None) => Some(false),
            (_, explicit) => explicit,
        };

        validate_project_cos_invariants(
            req.kind,
            canonical_git_remote.as_deref(),
            area_uuid.as_deref(),
            inherit_global_mcp,
            req.cos.as_ref(),
        )?;

        let record = ProjectRecord {
            slug: req.slug,
            title: title.to_owned(),
            repo_path: repo_path.clone(),
            kind: req.kind,
            area_uuid,
            canonical_git_remote,
            default_model: req.default_model,
            token_budget: req.token_budget,
            mcp_config_path: req
                .mcp_config_path
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty()),
            inherit_global_mcp,
            skills_paths: req
                .skills_paths
                .into_iter()
                .map(|p| normalize_project_skill_path(&p))
                .filter(|p| !p.is_empty())
                .collect(),
            reflection_policy: req.reflection_policy.unwrap_or_default(),
            direnv_mode: req.direnv_mode,
            cos: req.cos,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        self.fs.create_dir_all(&dir).await?;
        if record.kind == ProjectKind::Area {
            self.fs.create_dir_all(&repo_path).await?;
        }
        self.write_record(&path, &record).await?;
        Ok(record)
    }

    /// Load one project record by slug, failing closed on missing, corrupt JSON, or violated
    /// `Area`/`Sealed` invariants.
    pub async fn get(&self, slug: &str) -> CoreResult<ProjectRecord> {
        let path = self.project_file(slug)?;
        let raw = match self.fs.read_to_string(&path).await {
            Ok(raw) => raw,
            Err(CoreError::NotFound(_)) => {
                return Err(CoreError::NotFound(format!("project '{slug}'")));
            }
            Err(err) => return Err(err),
        };
        let record: ProjectRecord = serde_json::from_str(&raw).map_err(|err| {
            CoreError::InvalidEntry(format!("corrupt project record '{path}': {err}"))
        })?;
        if record.slug.as_str() != slug {
            return Err(CoreError::InvalidEntry(format!(
                "project slug mismatch in '{path}': expected '{slug}', found '{}'",
                record.slug
            )));
        }
        validate_project_cos_invariants(
            record.kind,
            record.canonical_git_remote.as_deref(),
            record.area_uuid.as_deref(),
            record.inherit_global_mcp,
            record.cos.as_ref(),
        )?;
        Ok(record)
    }

    /// List all persisted projects in deterministic `ProjectSlug` (`BTreeMap`) order (`PR-01`).
    pub async fn list(&self) -> CoreResult<Vec<ProjectRecord>> {
        let root = self.projects_root();
        if !self.fs.exists(&root).await? {
            return Ok(Vec::new());
        }
        let entries = match self.fs.list_dir(&root).await {
            Ok(entries) => entries,
            Err(CoreError::NotFound(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut by_slug: BTreeMap<ProjectSlug, ProjectRecord> = BTreeMap::new();
        for entry in entries {
            if validate_project_slug(&entry).is_err() {
                continue;
            }
            let path = join_posix_path(&join_posix_path(&root, &entry), "project.json");
            if !self.fs.exists(&path).await? {
                continue;
            }
            let record = self.get(&entry).await?;
            by_slug.insert(record.slug.clone(), record);
        }
        Ok(by_slug.into_values().collect())
    }

    /// Update an existing project atomically and bump `updated_at_ms`.
    pub async fn update(&self, slug: &str, req: UpdateProjectRequest) -> CoreResult<ProjectRecord> {
        let mut record = self.get(slug).await?;
        if let Some(title) = req.title {
            let trimmed = title.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "project title must not be empty".to_owned(),
                ));
            }
            record.title = trimmed.to_owned();
        }
        if let Some(repo_path) = req.repo_path {
            let trimmed = repo_path.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "project repo_path must not be empty".to_owned(),
                ));
            }
            record.repo_path = normalize_posix_path(trimmed);
        }
        if let Some(remote_opt) = req.canonical_git_remote {
            record.canonical_git_remote = match remote_opt {
                Some(raw) if !raw.trim().is_empty() => {
                    Some(canonicalize_or_validate_git_remote(&raw)?)
                }
                _ => None,
            };
        }
        if let Some(model_opt) = req.default_model {
            record.default_model = model_opt;
        }
        if let Some(budget_opt) = req.token_budget {
            record.token_budget = budget_opt;
        }
        if let Some(mcp_opt) = req.mcp_config_path {
            record.mcp_config_path = mcp_opt
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty());
        }
        if let Some(skills) = req.skills_paths {
            record.skills_paths = skills
                .into_iter()
                .map(|p| normalize_project_skill_path(&p))
                .filter(|p| !p.is_empty())
                .collect();
        }
        if let Some(policy) = req.reflection_policy {
            record.reflection_policy = policy;
        }
        if let Some(inherit_opt) = req.inherit_global_mcp {
            record.inherit_global_mcp = inherit_opt;
        }
        if let Some(direnv_opt) = req.direnv_mode {
            record.direnv_mode = direnv_opt;
        }
        if let Some(cos_opt) = req.cos {
            if cos_opt
                .as_ref()
                .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
                && record.inherit_global_mcp.is_none()
            {
                record.inherit_global_mcp = Some(false);
            }
            record.cos = cos_opt;
        }
        validate_project_cos_invariants(
            record.kind,
            record.canonical_git_remote.as_deref(),
            record.area_uuid.as_deref(),
            record.inherit_global_mcp,
            record.cos.as_ref(),
        )?;
        let pending_usage = self
            .pending_unpersisted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(slug)
            .copied();
        if let (Some(budget), Some(pending)) = (&mut record.token_budget, pending_usage)
            && pending != TokenUsage::default()
        {
            budget.saturating_record(pending);
        }
        record.updated_at_ms = self.clock.now_ms();
        let path = self.project_file(slug)?;
        self.write_record(&path, &record).await?;
        if pending_usage.is_some() {
            self.pending_unpersisted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(slug);
        }
        Ok(record)
    }

    /// Delete a project's `project.json` record (and any orphaned `cos/meta.json` /
    /// `cos/fence-pending.json` metadata so no zombie CoS can resurrect) and return the deleted
    /// snapshot.
    pub async fn delete(&self, slug: &str) -> CoreResult<ProjectRecord> {
        let record = self.get(slug).await?;
        let path = self.project_file(slug)?;
        self.fs.remove_file(&path).await?;
        let cos_dir = join_posix_path(&self.project_dir(slug)?, "cos");
        for file in ["meta.json", "fence-pending.json"] {
            let meta_path = join_posix_path(&cos_dir, file);
            if self.fs.exists(&meta_path).await.unwrap_or(false) {
                let _ = self.fs.remove_file(&meta_path).await;
            }
        }
        self.pending_unpersisted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(slug);
        Ok(record)
    }

    /// Verify a project's token budget has not been exhausted; fails closed if exceeded or if prior
    /// token usage accounting failed to persist (`[D62]`, `CAP-03`).
    pub async fn check_budget(&self, slug: &str) -> CoreResult<Option<TokenBudget>> {
        validate_project_slug(slug)?;
        let has_pending = self
            .pending_unpersisted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(slug);
        let record = if has_pending {
            self.record_usage(slug, TokenUsage::default())
                .await
                .map_err(|err| {
                    CoreError::InvalidState(format!(
                        "project '{slug}' has unpersisted token budget usage and cannot admit further work: {err}"
                    ))
                })?
        } else {
            self.get(slug).await?
        };
        if let Some(ref budget) = record.token_budget
            && let Some(reason) = budget.exceeded()
        {
            return Err(CoreError::InvalidState(format!(
                "project '{slug}' {reason}"
            )));
        }
        Ok(record.token_budget)
    }

    /// Record turn token usage atomically into a project's `TokenBudget` (`[D62]`, `CAP-03`).
    ///
    /// Persists the updated spend first so tokens already consumed are never lost. If persistence
    /// fails, retains the unpersisted usage in memory so [`Self::check_budget`] refuses to admit
    /// further work on stale totals until accounting succeeds, and surfaces the write error.
    pub async fn record_usage(&self, slug: &str, usage: TokenUsage) -> CoreResult<ProjectRecord> {
        validate_project_slug(slug)?;
        let prior_pending = self
            .pending_unpersisted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(slug)
            .copied();
        let combined_usage = prior_pending.unwrap_or_default().saturating_add(usage);
        let mut record = match self.get(slug).await {
            Ok(rec) => rec,
            Err(err) => {
                if combined_usage != TokenUsage::default() {
                    let mut guard = self
                        .pending_unpersisted
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let entry = guard.entry(slug.to_owned()).or_default();
                    *entry = entry.saturating_add(usage);
                }
                return Err(err);
            }
        };
        if let Some(ref mut budget) = record.token_budget
            && combined_usage != TokenUsage::default()
        {
            budget.saturating_record(combined_usage);
            record.updated_at_ms = self.clock.now_ms();
            let path = self.project_file(slug)?;
            if let Err(err) = self.write_record(&path, &record).await {
                let mut guard = self
                    .pending_unpersisted
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let entry = guard.entry(slug.to_owned()).or_default();
                *entry = entry.saturating_add(usage);
                return Err(err);
            }
        }
        if prior_pending.is_some() {
            self.pending_unpersisted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(slug);
        }
        Ok(record)
    }

    async fn write_record(&self, path: &str, record: &ProjectRecord) -> CoreResult<()> {
        let json = serde_json::to_string_pretty(record)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs.write_bytes(path, json.as_bytes()).await
    }
}

fn normalize_project_skill_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        normalize_posix_path(trimmed)
    } else {
        trimmed.trim_end_matches('/').to_owned()
    }
}

/// Deterministically aggregate best-effort cross-node project `TokenBudget` spend while strictly
/// preserving each machine's local fail-closed `local_cap_total` (`[D71]`, ADR 0019).
///
/// - Uses `BTreeMap` for deterministic ordering (`PR-01`) and `saturating_add` so counters never
///   overflow.
/// - Ignores malformed peer/project reports and strictly refuses any remote report attempting to
///   spoof `local_peer` (protecting local spend and `local_cap_total`).
/// - Deduplicates multiple reports for the same `(project, peer_id)` by retaining only the
///   freshest `reported_at_ms` entry (ignoring stale out-of-order reports).
pub fn aggregate_cross_node_budgets(
    local_peer: &PeerId,
    local_label: &str,
    local_projects: &[ProjectRecord],
    remote_reports: &[ProjectSpendReport],
) -> Vec<CrossNodeBudgetSummary> {
    struct ProjectAccumulator {
        local_spent_total: u64,
        local_cap_total: Option<u64>,
        per_peer: BTreeMap<PeerId, ProjectSpendReport>,
    }

    let mut by_project: BTreeMap<ProjectSlug, ProjectAccumulator> = BTreeMap::new();

    for project in local_projects {
        if !ProjectSlug::is_valid(project.slug.as_str()) {
            continue;
        }
        let (spent_prompt, spent_output, spent_total, local_cap) = match &project.token_budget {
            Some(b) => {
                let effective_total = b
                    .spent_total_tokens
                    .max(b.spent_prompt_tokens.saturating_add(b.spent_output_tokens));
                (
                    b.spent_prompt_tokens,
                    b.spent_output_tokens,
                    effective_total,
                    b.max_total_tokens,
                )
            }
            None => (0, 0, 0, None),
        };
        let acc = by_project
            .entry(project.slug.clone())
            .or_insert_with(|| ProjectAccumulator {
                local_spent_total: 0,
                local_cap_total: None,
                per_peer: BTreeMap::new(),
            });
        acc.local_spent_total = spent_total;
        acc.local_cap_total = local_cap;
        acc.per_peer.insert(
            local_peer.clone(),
            ProjectSpendReport {
                peer_id: local_peer.clone(),
                peer_label: local_label.to_owned(),
                project: project.slug.clone(),
                spent_prompt_tokens: spent_prompt,
                spent_output_tokens: spent_output,
                spent_total_tokens: spent_total,
                local_cap_total_tokens: local_cap,
                reported_at_ms: project.updated_at_ms,
            },
        );
    }

    for report in remote_reports {
        if !ProjectSlug::is_valid(report.project.as_str())
            || PeerId::parse(report.peer_id.as_str()).is_err()
        {
            continue;
        }
        // Anti-spoofing: a remote report may NEVER overwrite the local node's spend or cap.
        if report.peer_id == *local_peer {
            continue;
        }
        let effective_total = report.spent_total_tokens.max(
            report
                .spent_prompt_tokens
                .saturating_add(report.spent_output_tokens),
        );
        let mut normalized = report.clone();
        normalized.spent_total_tokens = effective_total;

        let acc = by_project
            .entry(report.project.clone())
            .or_insert_with(|| ProjectAccumulator {
                local_spent_total: 0,
                local_cap_total: None,
                per_peer: BTreeMap::new(),
            });

        match acc.per_peer.get(&normalized.peer_id) {
            Some(existing) if normalized.reported_at_ms < existing.reported_at_ms => {
                // Ignore stale out-of-order report.
            }
            _ => {
                acc.per_peer.insert(normalized.peer_id.clone(), normalized);
            }
        }
    }

    by_project
        .into_iter()
        .map(|(project, acc)| {
            let per_node: Vec<ProjectSpendReport> = acc.per_peer.into_values().collect();
            let aggregate_spent_total = per_node
                .iter()
                .fold(0u64, |sum, r| sum.saturating_add(r.spent_total_tokens));
            CrossNodeBudgetSummary {
                project,
                local_spent_total: acc.local_spent_total,
                local_cap_total: acc.local_cap_total,
                aggregate_spent_total,
                per_node,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_git_remote_unifies_ssh_https_and_rejects_invalid_inputs() {
        let expected = Some("example.com/org/repo".to_owned());
        assert_eq!(
            normalize_git_remote("git@example.com:Org/Repo.git"),
            expected
        );
        assert_eq!(
            normalize_git_remote("https://example.com/org/repo/"),
            expected
        );
        assert_eq!(
            normalize_git_remote("https://user:secret@EXAMPLE.COM:443/Org/Repo.git?ref=main#top"),
            expected
        );
        assert_eq!(
            normalize_git_remote("ssh://git@example.com:22/Org/Repo.git"),
            expected
        );
        assert_eq!(
            normalize_git_remote("http://example.com/org/repo"),
            expected
        );
        assert_eq!(
            normalize_git_remote("git://example.com/Org/Sub/Repo.git"),
            Some("example.com/org/sub/repo".to_owned())
        );

        for bad in [
            "",
            "   ",
            "file:///etc/passwd",
            "ftp://example.com/org/repo.git",
            "https://example.com/",
            "https://example.com/org/../secret/repo.git",
            "git@example.com:../escape.git",
            "git@example.com:org/./repo.git",
            "git@example.com:org/-flag.git",
            "https://example.com/org/repo\n",
            "https://example.com/org\\repo",
            "https://example.com:0/org/repo",
            "https://example.com/org/.git",
        ] {
            assert_eq!(
                normalize_git_remote(bad),
                None,
                "expected '{bad}' to fail closed"
            );
        }
    }

    #[test]
    fn resolve_cross_node_project_slug_auto_links_and_blocks_collisions() {
        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");
        let peers = vec![RemoteProjectSummary {
            peer_id: peer_a.clone(),
            slug: ProjectSlug::from("app"),
            title: "App".to_owned(),
            canonical_git_remote: Some("example.com/acme/app".to_owned()),
            area_uuid: None,
        }];

        // Same remote in different URL format -> AutoLinked!
        let linked = resolve_cross_node_project_slug(
            None,
            Some("git@example.com:Acme/App.git"),
            "/work/app",
            &peers,
        )
        .expect("auto-link");
        assert_eq!(
            linked,
            ProjectSlugResolution::AutoLinked {
                slug: ProjectSlug::from("app"),
                matched_peers: vec![peer_a.clone()],
                canonical_remote: "example.com/acme/app".to_owned(),
                area_uuid: None,
            }
        );

        // Different remote wanting the same slug -> Collision with deterministic suggestion!
        let collision = resolve_cross_node_project_slug(
            Some(&ProjectSlug::from("app")),
            Some("https://example.com/otherorg/app.git"),
            "/work/other-app",
            &peers,
        )
        .expect("collision");
        assert_eq!(
            collision,
            ProjectSlugResolution::Collision {
                slug: ProjectSlug::from("app"),
                conflicting_peers: vec![peer_a.clone()],
                suggested_slug: ProjectSlug::from("app-otherorg"),
            }
        );

        // Unrelated new slug -> New
        let fresh = resolve_cross_node_project_slug(
            None,
            Some("https://example.com/acme/tools.git"),
            "/work/tools",
            &peers,
        )
        .expect("new");
        assert_eq!(
            fresh,
            ProjectSlugResolution::New {
                slug: ProjectSlug::from("tools"),
            }
        );

        // Conflicting peer slugs for the SAME remote -> fail closed error
        let conflicting_peers = vec![
            RemoteProjectSummary {
                peer_id: peer_a,
                slug: ProjectSlug::from("app-one"),
                title: "App 1".to_owned(),
                canonical_git_remote: Some("example.com/acme/app".to_owned()),
                area_uuid: None,
            },
            RemoteProjectSummary {
                peer_id: peer_b,
                slug: ProjectSlug::from("app-two"),
                title: "App 2".to_owned(),
                canonical_git_remote: Some("example.com/acme/app".to_owned()),
                area_uuid: None,
            },
        ];
        assert!(
            resolve_cross_node_project_slug(
                None,
                Some("https://example.com/acme/app"),
                "/work/app",
                &conflicting_peers,
            )
            .is_err()
        );
    }

    #[test]
    fn area_projects_auto_link_by_area_uuid_and_enforce_sealed_invariants() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct TestClock(u64);
        impl Clock for TestClock {
            fn now_ms(&self) -> u64 {
                self.0
            }
        }
        struct TestRng(AtomicU64);
        impl RngSource for TestRng {
            fn next_u64(&self) -> u64 {
                self.0.fetch_add(1, Ordering::Relaxed)
            }
        }
        #[derive(Default)]
        struct MemFs {
            files: Mutex<BTreeMap<String, Vec<u8>>>,
            dirs: Mutex<BTreeSet<String>>,
        }
        #[async_trait::async_trait]
        impl WorkspaceFs for MemFs {
            async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
                self.files
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .ok_or_else(|| CoreError::NotFound(path.to_owned()))
            }
            async fn read_to_string(&self, path: &str) -> CoreResult<String> {
                let bytes = self.read_bytes(path).await?;
                String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
            }
            async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_owned(), data.to_vec());
                Ok(())
            }
            async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
                let mut g = self.files.lock().unwrap();
                let entry = g.entry(path.to_owned()).or_default();
                entry.extend_from_slice(line.as_bytes());
                entry.push(b'\n');
                Ok(())
            }
            async fn exists(&self, path: &str) -> CoreResult<bool> {
                Ok(self.files.lock().unwrap().contains_key(path)
                    || self.dirs.lock().unwrap().contains(path))
            }
            async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
                Ok(Vec::new())
            }
            async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
                self.dirs.lock().unwrap().insert(path.to_owned());
                Ok(())
            }
            async fn remove_file(&self, path: &str) -> CoreResult<()> {
                self.files.lock().unwrap().remove(path);
                Ok(())
            }
        }

        let fs = Arc::new(MemFs::default());
        let store = ProjectStore::new("/home/u/.epsilon", fs.clone(), Arc::new(TestClock(5000)));
        let rng = TestRng(AtomicU64::new(0x1122_3344_5566_7788));

        futures::executor::block_on(async {
            // 1. Sealed Area succeeds with OwnerDevicesOnly and auto-defaults inherit_global_mcp = Some(false).
            let area = store
                .create_area(
                    CreateProjectRequest {
                        slug: ProjectSlug::parse("finances").unwrap(),
                        title: "Finances".to_owned(),
                        repo_path: String::new(),
                        kind: ProjectKind::Area,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: None,
                        skills_paths: Vec::new(),
                        reflection_policy: None,
                        direnv_mode: None,
                        cos: Some(ProjectCosConfig {
                            enabled: true,
                            boundary: CosBoundaryPolicy::Sealed,
                            replication_scope: ReplicationScope::OwnerDevicesOnly,
                            pinned_node: Some(PeerId::from("local")),
                            model: None,
                            schedule_model: None,
                        }),
                    },
                    &rng,
                )
                .await
                .expect("create sealed area");
            assert_eq!(area.kind, ProjectKind::Area);
            assert_eq!(
                area.repo_path,
                "/home/u/.epsilon/projects/finances/workspace"
            );
            assert!(fs.exists(&area.repo_path).await.unwrap());
            let area_uuid = area.area_uuid.clone().expect("auto-generated area_uuid");
            assert!(validate_area_uuid(&area_uuid).is_ok());
            assert_eq!(area.inherit_global_mcp, Some(false));
            assert!(area.is_sealed());
            assert!(!area.effective_inherit_global_mcp());

            // 2. Sealed + MeshWide fails closed.
            let bad_repl = store
                .create_area(
                    CreateProjectRequest {
                        slug: ProjectSlug::parse("bad-repl").unwrap(),
                        title: "Bad Repl".to_owned(),
                        repo_path: String::new(),
                        kind: ProjectKind::Area,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: Some(false),
                        skills_paths: Vec::new(),
                        reflection_policy: None,
                        direnv_mode: None,
                        cos: Some(ProjectCosConfig {
                            enabled: true,
                            boundary: CosBoundaryPolicy::Sealed,
                            replication_scope: ReplicationScope::MeshWide,
                            pinned_node: None,
                            model: None,
                            schedule_model: None,
                        }),
                    },
                    &rng,
                )
                .await;
            assert!(bad_repl.is_err());

            // 3. Sealed + inherit_global_mcp = Some(true) fails closed.
            let bad_mcp = store
                .create_area(
                    CreateProjectRequest {
                        slug: ProjectSlug::parse("bad-mcp").unwrap(),
                        title: "Bad MCP".to_owned(),
                        repo_path: String::new(),
                        kind: ProjectKind::Area,
                        area_uuid: None,
                        canonical_git_remote: None,
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: Some(true),
                        skills_paths: Vec::new(),
                        reflection_policy: None,
                        direnv_mode: None,
                        cos: Some(ProjectCosConfig {
                            enabled: true,
                            boundary: CosBoundaryPolicy::Sealed,
                            replication_scope: ReplicationScope::OwnerDevicesOnly,
                            pinned_node: None,
                            model: None,
                            schedule_model: None,
                        }),
                    },
                    &rng,
                )
                .await;
            assert!(bad_mcp.is_err());

            // 3b. Repo with area_uuid fails closed (prevents ambiguous cross-node identity).
            let bad_repo_uuid = store
                .create(CreateProjectRequest {
                    slug: ProjectSlug::parse("repo-with-uuid").unwrap(),
                    title: "Bad Repo UUID".to_owned(),
                    repo_path: "/srv/bad-repo".to_owned(),
                    kind: ProjectKind::Repo,
                    area_uuid: Some(generate_area_uuid(&rng)),
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: None,
                    mcp_config_path: None,
                    inherit_global_mcp: None,
                    skills_paths: Vec::new(),
                    reflection_policy: None,
                    direnv_mode: None,
                    cos: None,
                })
                .await;
            assert!(bad_repo_uuid.is_err());

            // 4. Area with canonical_git_remote fails closed.
            let bad_remote = store
                .create_area(
                    CreateProjectRequest {
                        slug: ProjectSlug::parse("bad-remote").unwrap(),
                        title: "Bad Remote".to_owned(),
                        repo_path: String::new(),
                        kind: ProjectKind::Area,
                        area_uuid: None,
                        canonical_git_remote: Some("https://github.com/org/repo.git".to_owned()),
                        default_model: None,
                        token_budget: None,
                        mcp_config_path: None,
                        inherit_global_mcp: None,
                        skills_paths: Vec::new(),
                        reflection_policy: None,
                        direnv_mode: None,
                        cos: None,
                    },
                    &rng,
                )
                .await;
            assert!(bad_remote.is_err());

            // 5. Cross-node Area auto-linking by area_uuid and collision protection.
            let peer_mac = PeerId::from("peer-mac-1");
            let peer_ipad = PeerId::from("peer-ipad-1");
            let peers = vec![RemoteProjectSummary {
                peer_id: peer_mac.clone(),
                slug: ProjectSlug::from("finances"),
                title: "Finances".to_owned(),
                canonical_git_remote: None,
                area_uuid: Some(area_uuid.clone()),
            }];
            let linked = resolve_cross_node_project_slug_with_area(
                Some(&ProjectSlug::from("money")),
                None,
                Some(&area_uuid),
                "/home/u/.epsilon/projects/money/workspace",
                &peers,
            )
            .expect("area auto-link");
            assert_eq!(
                linked,
                ProjectSlugResolution::AutoLinked {
                    slug: ProjectSlug::from("finances"),
                    matched_peers: vec![peer_mac.clone()],
                    canonical_remote: format!("area:{area_uuid}"),
                    area_uuid: Some(area_uuid.clone()),
                }
            );

            // Different area_uuid wanting the same slug -> Collision!
            let other_uuid = generate_area_uuid(&rng);
            let collision = resolve_cross_node_project_slug_with_area(
                Some(&ProjectSlug::from("finances")),
                None,
                Some(&other_uuid),
                "/home/u/.epsilon/projects/finances/workspace",
                &peers,
            )
            .expect("area collision");
            assert_eq!(
                collision,
                ProjectSlugResolution::Collision {
                    slug: ProjectSlug::from("finances"),
                    conflicting_peers: vec![peer_mac.clone()],
                    suggested_slug: ProjectSlug::from("finances-2"),
                }
            );

            // Conflicting peer slugs for same area_uuid -> fail closed!
            let conflict_peers = vec![
                RemoteProjectSummary {
                    peer_id: peer_mac,
                    slug: ProjectSlug::from("finances"),
                    title: "Finances".to_owned(),
                    canonical_git_remote: None,
                    area_uuid: Some(area_uuid.clone()),
                },
                RemoteProjectSummary {
                    peer_id: peer_ipad,
                    slug: ProjectSlug::from("family-money"),
                    title: "Money".to_owned(),
                    canonical_git_remote: None,
                    area_uuid: Some(area_uuid.clone()),
                },
            ];
            assert!(
                resolve_cross_node_project_slug_with_area(
                    None,
                    None,
                    Some(&area_uuid),
                    "/ws",
                    &conflict_peers,
                )
                .is_err()
            );
        });
    }

    #[test]
    fn cap03_accounting_write_failure_retains_unpersisted_usage_and_blocks_further_admission() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FixedClock(u64);
        impl Clock for FixedClock {
            fn now_ms(&self) -> u64 {
                self.0
            }
        }

        #[derive(Default)]
        struct ToggleWriteFailFs {
            files: Mutex<BTreeMap<String, Vec<u8>>>,
            fail_writes: AtomicBool,
        }

        #[async_trait::async_trait]
        impl WorkspaceFs for ToggleWriteFailFs {
            async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
                self.files
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .ok_or_else(|| CoreError::NotFound(path.to_owned()))
            }
            async fn read_to_string(&self, path: &str) -> CoreResult<String> {
                let bytes = self.read_bytes(path).await?;
                String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
            }
            async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
                if self.fail_writes.load(Ordering::SeqCst) {
                    return Err(CoreError::Io(format!(
                        "simulated read-only failure writing '{path}'"
                    )));
                }
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_owned(), data.to_vec());
                Ok(())
            }
            async fn append_line(&self, _path: &str, _line: &str) -> CoreResult<()> {
                Ok(())
            }
            async fn exists(&self, path: &str) -> CoreResult<bool> {
                Ok(self.files.lock().unwrap().contains_key(path))
            }
            async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
                Ok(Vec::new())
            }
            async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
                Ok(())
            }
            async fn remove_file(&self, path: &str) -> CoreResult<()> {
                self.files.lock().unwrap().remove(path);
                Ok(())
            }
        }

        let fs = Arc::new(ToggleWriteFailFs::default());
        let store = ProjectStore::new("/home/u/.epsilon", fs.clone(), Arc::new(FixedClock(1_000)));

        futures::executor::block_on(async {
            store
                .create(CreateProjectRequest {
                    slug: ProjectSlug::parse("test").unwrap(),
                    title: "Test".to_owned(),
                    repo_path: "/ws".to_owned(),
                    kind: ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: Some(TokenBudget {
                        max_total_tokens: Some(100),
                        ..TokenBudget::default()
                    }),
                    mcp_config_path: None,
                    skills_paths: Vec::new(),
                    reflection_policy: None,
                    inherit_global_mcp: None,
                    direnv_mode: None,
                    cos: None,
                })
                .await
                .expect("create project");

            // Flip writes to read-only failure.
            fs.fail_writes.store(true, Ordering::SeqCst);

            let err = store
                .record_usage(
                    "test",
                    TokenUsage {
                        prompt_tokens: 60,
                        output_tokens: 40,
                        total_tokens: 100,
                        ..TokenUsage::default()
                    },
                )
                .await
                .expect_err("write failure must surface from record_usage");
            assert!(matches!(err, CoreError::Io(_)), "unexpected err: {err:?}");

            // Stored on-disk spend stayed 0, yet check_budget MUST fail closed!
            assert_eq!(
                store
                    .get("test")
                    .await
                    .unwrap()
                    .token_budget
                    .unwrap()
                    .spent_total_tokens,
                0
            );
            let check_err = store
                .check_budget("test")
                .await
                .expect_err("check_budget must fail closed while usage is unpersisted");
            assert!(
                matches!(check_err, CoreError::InvalidState(ref msg) if msg.contains("unpersisted")),
                "unexpected check_budget err: {check_err:?}"
            );

            // Once writes recover, check_budget flushes the retained 100 tokens and rejects at cap.
            fs.fail_writes.store(false, Ordering::SeqCst);
            let cap_err = store
                .check_budget("test")
                .await
                .expect_err("flushed 100/100 tokens must hit cap");
            assert!(
                matches!(cap_err, CoreError::InvalidState(ref msg) if msg.contains("total token budget exceeded")),
                "unexpected post-recovery err: {cap_err:?}"
            );
            assert_eq!(
                store
                    .get("test")
                    .await
                    .unwrap()
                    .token_budget
                    .unwrap()
                    .spent_total_tokens,
                100
            );
        });
    }
}
