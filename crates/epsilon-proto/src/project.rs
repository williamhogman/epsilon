use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::model::{ModelConfig, TokenUsage};
use crate::reflection::ReflectionPolicy;

/// Maximum length in bytes for a validated [`ProjectSlug`].
pub const MAX_PROJECT_SLUG_LEN: usize = 64;

/// Fail-closed `direnv` integration mode for spawned `bash` tool invocations (`PR-08`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DirenvMode {
    #[default]
    Auto,
    On,
    Off,
}

impl DirenvMode {
    /// Parse a `direnv` mode string fail-closed (`"auto"`, `"on"`, or `"off"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            _ => Err(format!(
                "invalid direnv mode '{raw}': expected one of 'auto', 'on', 'off'"
            )),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for DirenvMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated lowercase ASCII slug identifying a first-class `Project` boundary (ADR 0014, `[D58]`).
///
/// Must match `^[a-z0-9][a-z0-9_-]{0,63}$` so project directories under
/// `<home>/projects/<slug>/` are safe from path traversal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProjectSlug(pub String);

impl ProjectSlug {
    /// Return `true` iff `raw` is a valid lowercase ASCII project slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    pub fn is_valid(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_PROJECT_SLUG_LEN {
            return false;
        }
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return false;
        }
        bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    }

    /// Validate and construct a [`ProjectSlug`], failing closed on invalid characters or length.
    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if !Self::is_valid(&s) {
            return Err(format!(
                "invalid project slug '{s}': must be 1..={MAX_PROJECT_SLUG_LEN} lowercase ASCII characters matching ^[a-z0-9][a-z0-9_-]{{0,63}}$"
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ProjectSlug {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ProjectSlug {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for ProjectSlug {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProjectSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Fail-closed per-project token budget caps and cumulative spend (`[D62]`, ADR 0014).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBudget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_prompt_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default)]
    pub spent_prompt_tokens: u64,
    #[serde(default)]
    pub spent_output_tokens: u64,
    #[serde(default)]
    pub spent_total_tokens: u64,
}

impl TokenBudget {
    /// Accumulate a turn's [`TokenUsage`] with saturating arithmetic so counters never wrap.
    ///
    /// If a provider omits `total_tokens` (reports `0`), `prompt_tokens + output_tokens` is
    /// used as a fail-closed lower bound for `spent_total_tokens`.
    pub fn saturating_record(&mut self, usage: TokenUsage) {
        self.spent_prompt_tokens = self.spent_prompt_tokens.saturating_add(usage.prompt_tokens);
        self.spent_output_tokens = self.spent_output_tokens.saturating_add(usage.output_tokens);
        let effective_total = usage
            .total_tokens
            .max(usage.prompt_tokens.saturating_add(usage.output_tokens));
        self.spent_total_tokens = self.spent_total_tokens.saturating_add(effective_total);
    }

    /// Return a deterministic human-readable reason if any configured token cap has been reached
    /// or exceeded (`spent >= max`, fail-closed `[D62]`).
    pub fn exceeded(&self) -> Option<String> {
        if let Some(limit) = self.max_total_tokens
            && self.spent_total_tokens >= limit
        {
            return Some(format!(
                "total token budget exceeded ({} >= {limit})",
                self.spent_total_tokens
            ));
        }
        if let Some(limit) = self.max_prompt_tokens
            && self.spent_prompt_tokens >= limit
        {
            return Some(format!(
                "prompt token budget exceeded ({} >= {limit})",
                self.spent_prompt_tokens
            ));
        }
        if let Some(limit) = self.max_output_tokens
            && self.spent_output_tokens >= limit
        {
            return Some(format!(
                "output token budget exceeded ({} >= {limit})",
                self.spent_output_tokens
            ));
        }
        None
    }

    /// Monotonically narrow a child [`TokenBudget`] against this parent budget (`[D58]`,
    /// `PR-08`, ADR 0028).
    ///
    /// A child can tighten any `max_*` cap (`min`), or add a cap where the parent had none,
    /// but can NEVER raise or erase a parent cap or lower cumulative `spent_*` counters.
    pub fn narrow_child(&self, child: &Self) -> Self {
        fn narrow_cap(parent: Option<u64>, child: Option<u64>) -> Option<u64> {
            match (parent, child) {
                (Some(p), Some(c)) => Some(p.min(c)),
                (p, c) => c.or(p),
            }
        }
        Self {
            max_total_tokens: narrow_cap(self.max_total_tokens, child.max_total_tokens),
            max_prompt_tokens: narrow_cap(self.max_prompt_tokens, child.max_prompt_tokens),
            max_output_tokens: narrow_cap(self.max_output_tokens, child.max_output_tokens),
            spent_prompt_tokens: self.spent_prompt_tokens.max(child.spent_prompt_tokens),
            spent_output_tokens: self.spent_output_tokens.max(child.spent_output_tokens),
            spent_total_tokens: self.spent_total_tokens.max(child.spent_total_tokens),
        }
    }
}

/// Discriminant between a git-backed code `Repo` project and a repo-less Life `Area` space
/// (Multi-CoS Phase 1, `PR-02` compatible default = `Repo`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProjectKind {
    #[default]
    Repo,
    Area,
}

impl ProjectKind {
    /// Parse a project kind string fail-closed (`"repo"` or `"area"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "repo" => Ok(Self::Repo),
            "area" => Ok(Self::Area),
            _ => Err(format!(
                "invalid project kind '{raw}': expected 'repo' or 'area'"
            )),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Repo => "repo",
            Self::Area => "area",
        }
    }
}

impl fmt::Display for ProjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Privacy and visibility boundary for a Project/Area Chief of Staff (`PR-08`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CosBoundaryPolicy {
    /// Mesh CoS may inspect status, open Cards, and read `memory/MEMORY.md` read-only.
    #[default]
    Standard,
    /// Invisible to Mesh CoS and non-`OwnerDevice` peers; requires `OwnerDevicesOnly` replication
    /// and `inherit_global_mcp = false`.
    Sealed,
}

impl CosBoundaryPolicy {
    /// Parse a CoS boundary policy fail-closed (`"standard"` or `"sealed"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "sealed" => Ok(Self::Sealed),
            _ => Err(format!(
                "invalid cos boundary policy '{raw}': expected 'standard' or 'sealed'"
            )),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Sealed => "sealed",
        }
    }
}

impl fmt::Display for CosBoundaryPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Replication scope controlling which Personal Mesh peers may receive CoS metadata, fences,
/// and backup snapshots (`SEC-11`, `PR-08`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationScope {
    /// Replicates across paired `OwnerDevice` and authorized `DevServer` peers.
    #[default]
    MeshWide,
    /// Replicates strictly among `NodeTrustTier::OwnerDevice` peers (required for `Sealed` CoS).
    OwnerDevicesOnly,
}

impl ReplicationScope {
    /// Parse a replication scope fail-closed (`"mesh_wide"` or `"owner_devices_only"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mesh_wide" => Ok(Self::MeshWide),
            "owner_devices_only" => Ok(Self::OwnerDevicesOnly),
            _ => Err(format!(
                "invalid replication scope '{raw}': expected 'mesh_wide' or 'owner_devices_only'"
            )),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MeshWide => "mesh_wide",
            Self::OwnerDevicesOnly => "owner_devices_only",
        }
    }
}

impl fmt::Display for ReplicationScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Opt-in per-Project / per-Area Chief of Staff configuration embedded in `ProjectRecord`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectCosConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub boundary: CosBoundaryPolicy,
    #[serde(default)]
    pub replication_scope: ReplicationScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_model: Option<ModelConfig>,
}

/// Persistent metadata for a first-class `Project` boundary (`project.json`, ADR 0014, `[D58]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub slug: ProjectSlug,
    pub title: String,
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
    #[serde(default)]
    pub reflection_policy: ReflectionPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cos: Option<ProjectCosConfig>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl ProjectRecord {
    /// Return `true` iff this project is configured with a `Sealed` CoS privacy boundary.
    pub fn is_sealed(&self) -> bool {
        self.cos
            .as_ref()
            .is_some_and(|cos| cos.boundary == CosBoundaryPolicy::Sealed)
    }

    /// Resolve whether global `~/.epsilon/mcp.json` servers are inherited for this project
    /// (defaults to `false` when `Sealed`, `true` otherwise).
    pub fn effective_inherit_global_mcp(&self) -> bool {
        self.inherit_global_mcp.unwrap_or(!self.is_sealed())
    }
}

/// Summary of a project advertised by a paired mesh peer for cross-node slug resolution
/// (`[D69]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteProjectSummary {
    pub peer_id: PeerId,
    pub slug: ProjectSlug,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_git_remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area_uuid: Option<String>,
}

/// Deterministic outcome of cross-node `ProjectSlug` resolution (`[D69]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectSlugResolution {
    /// Normalized git remote or `area_uuid` matched an existing project on one or more paired peers.
    AutoLinked {
        slug: ProjectSlug,
        matched_peers: Vec<PeerId>,
        canonical_remote: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        area_uuid: Option<String>,
    },
    /// No remote match and no slug collision across paired peers; safe to create as a new project.
    New { slug: ProjectSlug },
    /// Candidate slug collides with an unrelated project on paired peers; fails closed with a
    /// deterministic non-colliding suggestion.
    Collision {
        slug: ProjectSlug,
        conflicting_peers: Vec<PeerId>,
        suggested_slug: ProjectSlug,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_slug_validates_lowercase_ascii_and_rejects_traversal() {
        assert!(ProjectSlug::is_valid("epsilon"));
        assert!(ProjectSlug::is_valid("my-proj_01"));
        assert!(ProjectSlug::is_valid("0"));

        assert!(!ProjectSlug::is_valid(""));
        assert!(!ProjectSlug::is_valid("UpperCase"));
        assert!(!ProjectSlug::is_valid("-leading-dash"));
        assert!(!ProjectSlug::is_valid("_leading_underscore"));
        assert!(!ProjectSlug::is_valid("../escape"));
        assert!(!ProjectSlug::is_valid("a/b"));
        assert!(!ProjectSlug::is_valid("a\\b"));
        assert!(!ProjectSlug::is_valid("has space"));
        assert!(!ProjectSlug::is_valid(
            &"a".repeat(MAX_PROJECT_SLUG_LEN + 1)
        ));
        assert!(ProjectSlug::is_valid(&"a".repeat(MAX_PROJECT_SLUG_LEN)));
    }

    #[test]
    fn token_budget_records_saturating_and_fails_closed() {
        let mut budget = TokenBudget {
            max_total_tokens: Some(100),
            max_prompt_tokens: Some(80),
            max_output_tokens: Some(50),
            ..TokenBudget::default()
        };
        assert!(budget.exceeded().is_none());

        budget.saturating_record(TokenUsage {
            prompt_tokens: 40,
            cached_tokens: 0,
            thought_tokens: 10,
            output_tokens: 20,
            total_tokens: 70,
        });
        assert_eq!(budget.spent_prompt_tokens, 40);
        assert_eq!(budget.spent_output_tokens, 20);
        assert_eq!(budget.spent_total_tokens, 70);
        assert!(budget.exceeded().is_none());

        budget.saturating_record(TokenUsage {
            prompt_tokens: 15,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 15,
            total_tokens: 0, // fallback to prompt + output = 30 -> total = 100
        });
        assert_eq!(budget.spent_total_tokens, 100);
        assert!(
            budget
                .exceeded()
                .expect("budget reached")
                .contains("total token budget exceeded")
        );

        // Saturating overflow safety
        budget.saturating_record(TokenUsage {
            prompt_tokens: u64::MAX,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: u64::MAX,
            total_tokens: u64::MAX,
        });
        assert_eq!(budget.spent_total_tokens, u64::MAX);
        assert_eq!(budget.spent_prompt_tokens, u64::MAX);
        assert_eq!(budget.spent_output_tokens, u64::MAX);
    }

    #[test]
    fn legacy_project_record_defaults_reflection_policy_to_on_anomaly() {
        let legacy = r#"{
            "slug": "epsilon",
            "title": "Epsilon",
            "repo_path": "/work/epsilon",
            "created_at_ms": 100,
            "updated_at_ms": 200
        }"#;
        let parsed: ProjectRecord =
            serde_json::from_str(legacy).expect("deserialize legacy ProjectRecord");
        assert_eq!(parsed.reflection_policy, ReflectionPolicy::OnAnomaly);
        assert_eq!(parsed.direnv_mode, None);
        assert_eq!(parsed.kind, ProjectKind::Repo);
        assert_eq!(parsed.area_uuid, None);
        assert_eq!(parsed.inherit_global_mcp, None);
        assert_eq!(parsed.cos, None);
        assert!(!parsed.is_sealed());
        assert!(parsed.effective_inherit_global_mcp());
    }

    #[test]
    fn project_kind_boundary_and_replication_scope_parse_and_roundtrip() {
        assert_eq!(ProjectKind::default(), ProjectKind::Repo);
        assert_eq!(ProjectKind::parse("repo"), Ok(ProjectKind::Repo));
        assert_eq!(ProjectKind::parse("AREA"), Ok(ProjectKind::Area));
        assert!(ProjectKind::parse("space").is_err());

        assert_eq!(CosBoundaryPolicy::default(), CosBoundaryPolicy::Standard);
        assert_eq!(
            CosBoundaryPolicy::parse("standard"),
            Ok(CosBoundaryPolicy::Standard)
        );
        assert_eq!(
            CosBoundaryPolicy::parse("SEALED"),
            Ok(CosBoundaryPolicy::Sealed)
        );
        assert!(CosBoundaryPolicy::parse("open").is_err());

        assert_eq!(ReplicationScope::default(), ReplicationScope::MeshWide);
        assert_eq!(
            ReplicationScope::parse("mesh_wide"),
            Ok(ReplicationScope::MeshWide)
        );
        assert_eq!(
            ReplicationScope::parse("owner_devices_only"),
            Ok(ReplicationScope::OwnerDevicesOnly)
        );
        assert!(ReplicationScope::parse("local_only").is_err());

        let area_json = r#"{
            "slug": "finances",
            "title": "Finances",
            "repo_path": "/home/u/.epsilon/projects/finances/workspace",
            "kind": "area",
            "area_uuid": "11111111-2222-4333-8444-555555555555",
            "cos": {
                "enabled": true,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
                "pinned_node": "local"
            },
            "created_at_ms": 100,
            "updated_at_ms": 200
        }"#;
        let parsed: ProjectRecord =
            serde_json::from_str(area_json).expect("deserialize sealed Area ProjectRecord");
        assert_eq!(parsed.kind, ProjectKind::Area);
        assert_eq!(
            parsed.area_uuid.as_deref(),
            Some("11111111-2222-4333-8444-555555555555")
        );
        assert!(parsed.is_sealed());
        assert!(!parsed.effective_inherit_global_mcp());
        let reencoded = serde_json::to_string(&parsed).expect("serialize");
        let roundtrip: ProjectRecord = serde_json::from_str(&reencoded).expect("roundtrip");
        assert_eq!(roundtrip, parsed);
    }

    #[test]
    fn direnv_mode_parses_formats_and_fails_closed_on_invalid_values() {
        assert_eq!(DirenvMode::default(), DirenvMode::Auto);
        assert_eq!(DirenvMode::parse("auto"), Ok(DirenvMode::Auto));
        assert_eq!(DirenvMode::parse("ON"), Ok(DirenvMode::On));
        assert_eq!(DirenvMode::parse("  off  "), Ok(DirenvMode::Off));
        assert_eq!(DirenvMode::Auto.as_str(), "auto");
        assert_eq!(DirenvMode::On.as_str(), "on");
        assert_eq!(DirenvMode::Off.as_str(), "off");
        assert_eq!(format!("{}", DirenvMode::On), "on");

        for bad in ["", "true", "false", "strict", "always", "auto\0"] {
            assert!(DirenvMode::parse(bad).is_err(), "expected '{bad}' to fail");
        }

        let invalid_json = r#"{
            "slug": "epsilon",
            "title": "Epsilon",
            "repo_path": "/work/epsilon",
            "direnv_mode": "strict",
            "created_at_ms": 100,
            "updated_at_ms": 200
        }"#;
        assert!(
            serde_json::from_str::<ProjectRecord>(invalid_json).is_err(),
            "invalid direnv_mode must fail closed on ProjectRecord deserialization"
        );

        let valid_json = r#"{
            "slug": "epsilon",
            "title": "Epsilon",
            "repo_path": "/work/epsilon",
            "direnv_mode": "on",
            "created_at_ms": 100,
            "updated_at_ms": 200
        }"#;
        let parsed: ProjectRecord =
            serde_json::from_str(valid_json).expect("deserialize ProjectRecord with direnv_mode");
        assert_eq!(parsed.direnv_mode, Some(DirenvMode::On));
        let reencoded = serde_json::to_string(&parsed).expect("serialize ProjectRecord");
        assert!(reencoded.contains("\"direnv_mode\":\"on\""));
    }
}
