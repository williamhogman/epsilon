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
}

/// Persistent metadata for a first-class `Project` boundary (`project.json`, ADR 0014, `[D58]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub slug: ProjectSlug,
    pub title: String,
    pub repo_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_git_remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<ModelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<TokenBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_config_path: Option<String>,
    #[serde(default)]
    pub skills_paths: Vec<String>,
    #[serde(default)]
    pub reflection_policy: ReflectionPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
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
}

/// Deterministic outcome of cross-node `ProjectSlug` resolution (`[D69]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectSlugResolution {
    /// Normalized git remote matched an existing project on one or more paired peers.
    AutoLinked {
        slug: ProjectSlug,
        matched_peers: Vec<PeerId>,
        canonical_remote: String,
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
