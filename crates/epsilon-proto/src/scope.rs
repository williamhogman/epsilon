//! Recursive unified Scope Tree wire and domain types (`OPP-03`, `[D80]`, `[D85]`, ADR 0021).
//!
//! Models `Mesh -> Project -> Swarm -> Agent` (and nested sub-`Agent`s) as one orthogonal
//! recursive [`ScopeNode`] with inheritable [`ScopePolicy`] overrides, an independent
//! [`WorkspaceMode`], and optional `--pin <node>` placement affinity (`PR-01`, `PR-02`, `PR-08`).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::model::ModelConfig;
use crate::project::TokenBudget;
use crate::reflection::ReflectionPolicy;
use crate::swarm::WorkspaceMode;

/// Maximum length in bytes for a validated [`ScopeId`] (`PR-08`).
pub const MAX_SCOPE_ID_LEN: usize = 128;

/// Reserved strictly-local, non-replicated scope identifier storing receiver-attested
/// `CardKind::Approval` entries in `<home>/scopes/__local_approvals/sync.jsonl` (`[D68]`, `[D70]`).
///
/// Intentionally starts with `"__"` so [`ScopeId::is_valid`] and [`ScopeId::new`] fail closed
/// on any external/user/remote attempt to target or replicate this scope (`PR-08`).
pub const LOCAL_APPROVALS_SCOPE_ID: &str = "__local_approvals";

/// Validated lowercase ASCII identifier for a recursive [`ScopeNode`] (`OPP-03`, ADR 0021).
///
/// Must match `^[a-z0-9][a-z0-9._-]{0,127}$` and must never contain `".."`, so scope state
/// directories under `<home>/scopes/<scope_id>/` are fail-closed against path traversal (`PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ScopeId(pub String);

impl ScopeId {
    /// Construct the reserved strictly-local, non-replicated approval scope (`__local_approvals`).
    pub fn local_approvals() -> Self {
        Self(LOCAL_APPROVALS_SCOPE_ID.to_owned())
    }

    /// Return `true` iff this scope is the reserved strictly-local `__local_approvals` scope.
    pub fn is_local_approvals(&self) -> bool {
        self.0 == LOCAL_APPROVALS_SCOPE_ID
    }

    /// Return `true` iff `raw` is a valid path-safe lowercase ASCII user/replicated scope identifier.
    ///
    /// Rejects reserved internal scopes such as [`LOCAL_APPROVALS_SCOPE_ID`] fail-closed (`PR-08`).
    pub fn is_valid(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_SCOPE_ID_LEN {
            return false;
        }
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return false;
        }
        if raw.contains("..") {
            return false;
        }
        bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-')
        })
    }

    /// Return `true` iff `raw` is either a valid user [`ScopeId`] or [`LOCAL_APPROVALS_SCOPE_ID`].
    pub fn is_valid_including_internal(raw: &str) -> bool {
        raw == LOCAL_APPROVALS_SCOPE_ID || Self::is_valid(raw)
    }

    /// Validate and construct a [`ScopeId`], failing closed on invalid characters or length.
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if !Self::is_valid(&s) {
            return Err(format!(
                "invalid scope id '{s}': must be 1..={MAX_SCOPE_ID_LEN} lowercase ASCII characters matching ^[a-z0-9][a-z0-9._-]*$ without '..'"
            ));
        }
        Ok(Self(s))
    }

    /// Alias for [`ScopeId::new`] matching [`crate::ProjectSlug::parse`] and [`crate::PeerId::parse`].
    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        Self::new(raw)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ScopeId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ScopeId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for ScopeId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ScopeId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Level of a [`ScopeNode`] inside the recursive `Mesh -> Project -> Swarm -> Agent` tree
/// (`OPP-03`, `[D80]`, ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Mesh,
    Project,
    Swarm,
    Agent,
}

impl ScopeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mesh => "mesh",
            Self::Project => "project",
            Self::Swarm => "swarm",
            Self::Agent => "agent",
        }
    }

    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Mesh => 1,
            Self::Project => 2,
            Self::Swarm => 3,
            Self::Agent => 4,
        }
    }
}

impl fmt::Display for ScopeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScopeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mesh" => Ok(Self::Mesh),
            "project" => Ok(Self::Project),
            "swarm" => Ok(Self::Swarm),
            "agent" => Ok(Self::Agent),
            other => Err(format!(
                "unknown scope kind '{other}' (expected mesh, project, swarm, or agent)"
            )),
        }
    }
}

/// Inheritable per-scope policy overrides (`OPP-03`, `[D80]`, `[D85]`, ADR 0021).
///
/// Every field is optional and omitted when `None` (`PR-02`); child scope values override
/// ancestor scope values via [`ScopePolicy::merge_child`]. Unmeasured operational defaults stay
/// `"TBD, measure first"` outside the wire schema.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScopePolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<ModelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<TokenBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection_policy: Option<ReflectionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wake_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_repo_skills: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_repo_skills: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
}

impl ScopePolicy {
    /// Returns `true` when no override field is set.
    pub fn is_empty(&self) -> bool {
        self.default_model.is_none()
            && self.token_budget.is_none()
            && self.reflection_policy.is_none()
            && self.mcp_config_path.is_none()
            && self.max_wake_depth.is_none()
            && self.allow_repo_skills.is_none()
            && self.allowed_repo_skills.is_none()
            && self.persistent.is_none()
            && self.idle_timeout_ms.is_none()
    }

    /// Deterministically resolve effective policy by overlaying `child` overrides onto `self`
    /// (`PR-01`). Any `Some(...)` field in `child` replaces the parent value.
    pub fn merge_child(&self, child: &Self) -> Self {
        Self {
            default_model: child
                .default_model
                .clone()
                .or_else(|| self.default_model.clone()),
            token_budget: child
                .token_budget
                .clone()
                .or_else(|| self.token_budget.clone()),
            reflection_policy: child.reflection_policy.or(self.reflection_policy),
            mcp_config_path: child
                .mcp_config_path
                .clone()
                .or_else(|| self.mcp_config_path.clone()),
            max_wake_depth: child.max_wake_depth.or(self.max_wake_depth),
            allow_repo_skills: child.allow_repo_skills.or(self.allow_repo_skills),
            allowed_repo_skills: child
                .allowed_repo_skills
                .clone()
                .or_else(|| self.allowed_repo_skills.clone()),
            persistent: child.persistent.or(self.persistent),
            idle_timeout_ms: child.idle_timeout_ms.or(self.idle_timeout_ms),
        }
    }

    /// Deterministically resolve effective child policy with **strict monotonic narrowing**
    /// (`[D58]`, `[D86]`, `PR-01`, `PR-08`, ADR 0028).
    ///
    /// A child scope may never widen parent restrictions:
    /// - `allow_repo_skills` (fail-closed DENY when `None` or `Some(false)`): only `Some(true)`
    ///   when parent is `Some(true)` and child is not `Some(false)`; never widens `None` or
    ///   `Some(false)` to `Some(true)`.
    /// - `allowed_repo_skills` (fail-closed DENY ALL when `None`): cleared to `None` whenever
    ///   effective `allow_repo_skills != Some(true)`; otherwise intersects/inherits from parent
    ///   `Some(p)` and never fabricates an allowlist when parent is `None`.
    /// - `max_wake_depth` / `idle_timeout_ms`: `min` when both are `Some`, else `c.or(p)`.
    /// - `token_budget`: every cap narrowed via `TokenBudget::narrow_child`.
    /// - `default_model`, `reflection_policy`, `mcp_config_path`, `persistent`: child `Some`
    ///   overrides parent `Some`, else inherit parent.
    pub fn narrow_child(&self, child: &Self) -> Self {
        let allow_repo_skills = match (self.allow_repo_skills, child.allow_repo_skills) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), None | Some(true)) => Some(true),
            (None, None | Some(true)) => None,
        };
        let allowed_repo_skills = if allow_repo_skills != Some(true) {
            None
        } else {
            match (&self.allowed_repo_skills, &child.allowed_repo_skills) {
                (Some(p), Some(c)) => Some(p.intersection(c).cloned().collect()),
                (Some(p), None) => Some(p.clone()),
                (None, _) => None,
            }
        };
        let max_wake_depth = match (self.max_wake_depth, child.max_wake_depth) {
            (Some(p), Some(c)) => Some(p.min(c)),
            (p, c) => c.or(p),
        };
        let idle_timeout_ms = match (self.idle_timeout_ms, child.idle_timeout_ms) {
            (Some(p), Some(c)) => Some(p.min(c)),
            (p, c) => c.or(p),
        };
        let token_budget = match (&self.token_budget, &child.token_budget) {
            (Some(p), Some(c)) => Some(p.narrow_child(c)),
            (Some(p), None) => Some(p.clone()),
            (None, Some(c)) => Some(c.clone()),
            (None, None) => None,
        };
        Self {
            default_model: child
                .default_model
                .clone()
                .or_else(|| self.default_model.clone()),
            token_budget,
            reflection_policy: child.reflection_policy.or(self.reflection_policy),
            mcp_config_path: child
                .mcp_config_path
                .clone()
                .or_else(|| self.mcp_config_path.clone()),
            max_wake_depth,
            allow_repo_skills,
            allowed_repo_skills,
            persistent: child.persistent.or(self.persistent),
            idle_timeout_ms,
        }
    }
}

/// Recursive unified Scope Tree node (`Mesh | Project | Swarm | Agent`, `OPP-03`, `[D80]`,
/// `[D85]`, ADR 0021).
///
/// `pinned_node` is strictly placement affinity — durability lives in causal `ScopeSyncLog`,
/// never in a single host (`[D85]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeNode {
    pub scope_id: ScopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<ScopeId>,
    pub kind: ScopeKind,
    pub label: String,
    #[serde(default)]
    pub policy: ScopePolicy,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    pub created_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_id_validates_strict_path_safe_slugs_and_rejects_hostile_inputs() {
        for ok in [
            "mesh",
            "proj-epsilon",
            "sw_01",
            "agent.cos-1",
            "0",
            &"a".repeat(MAX_SCOPE_ID_LEN),
        ] {
            let parsed: ScopeId = ok.parse().expect("valid scope id");
            assert_eq!(parsed.as_str(), ok);
            assert_eq!(parsed.to_string(), ok);
        }

        let too_long = "a".repeat(MAX_SCOPE_ID_LEN + 1);
        for bad in [
            "",
            "Upper",
            "-leading-dash",
            "_leading_underscore",
            ".leading-dot",
            "..",
            "a..b",
            "../etc",
            "a/b",
            "a\\b",
            "scope:1",
            "has space",
            "bad\0nul",
            "bad\nline",
            &too_long,
        ] {
            assert!(
                ScopeId::new(bad).is_err(),
                "expected ScopeId '{bad}' to be rejected"
            );
            assert!(
                bad.parse::<ScopeId>().is_err(),
                "expected FromStr for ScopeId '{bad}' to fail"
            );
        }
    }

    #[test]
    fn scope_kind_roundtrips_serde_display_and_from_str() {
        for (kind, wire) in [
            (ScopeKind::Mesh, "mesh"),
            (ScopeKind::Project, "project"),
            (ScopeKind::Swarm, "swarm"),
            (ScopeKind::Agent, "agent"),
        ] {
            assert_eq!(kind.to_string(), wire);
            assert_eq!(wire.parse::<ScopeKind>().unwrap(), kind);
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            let back: ScopeKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, kind);
        }
        assert!("Mesh".parse::<ScopeKind>().is_err());
        assert!("unknown".parse::<ScopeKind>().is_err());
    }

    #[test]
    fn scope_policy_merges_child_overrides_deterministically() {
        let mut parent_allowed = BTreeSet::new();
        parent_allowed.insert("lint".to_owned());
        let parent = ScopePolicy {
            default_model: Some(ModelConfig::new("gemini-4-neon")),
            token_budget: None,
            reflection_policy: Some(ReflectionPolicy::OnAnomaly),
            mcp_config_path: Some("/etc/mcp.json".to_owned()),
            max_wake_depth: Some(4),
            allow_repo_skills: Some(false),
            allowed_repo_skills: Some(parent_allowed),
            persistent: Some(true),
            idle_timeout_ms: Some(60_000),
        };
        let child = ScopePolicy {
            max_wake_depth: Some(2),
            allow_repo_skills: Some(true),
            persistent: Some(false),
            ..ScopePolicy::default()
        };

        let merged = parent.merge_child(&child);
        assert_eq!(merged.default_model, parent.default_model);
        assert_eq!(merged.reflection_policy, Some(ReflectionPolicy::OnAnomaly));
        assert_eq!(merged.mcp_config_path.as_deref(), Some("/etc/mcp.json"));
        assert_eq!(merged.max_wake_depth, Some(2));
        assert_eq!(merged.allow_repo_skills, Some(true));
        assert_eq!(merged.persistent, Some(false));
        assert_eq!(merged.idle_timeout_ms, Some(60_000));
        assert!(!merged.is_empty());
        assert!(ScopePolicy::default().is_empty());
    }

    #[test]
    fn scope_node_serde_roundtrip_and_pr02_legacy_defaults() {
        let node = ScopeNode {
            scope_id: ScopeId::new("cos-mesh").unwrap(),
            parent_id: Some(ScopeId::new("mesh").unwrap()),
            kind: ScopeKind::Agent,
            label: "Chief of Staff".to_owned(),
            policy: ScopePolicy {
                default_model: Some(ModelConfig::new("gemini-4-neon")),
                max_wake_depth: Some(3),
                allow_repo_skills: Some(false),
                persistent: Some(true),
                idle_timeout_ms: Some(300_000),
                ..ScopePolicy::default()
            },
            workspace_mode: WorkspaceMode::Isolated,
            pinned_node: Some(PeerId::from("peer-dev-server")),
            created_at_ms: 1_700_000_000_000,
        };

        let json = serde_json::to_string(&node).expect("serialize ScopeNode");
        assert!(json.contains("\"kind\":\"agent\""));
        assert!(json.contains("\"workspace_mode\":\"isolated\""));
        assert!(!json.contains("mcp_config_path"));
        let back: ScopeNode = serde_json::from_str(&json).expect("deserialize ScopeNode");
        assert_eq!(back, node);

        // PR-02 legacy JSON omitting all #[serde(default)] fields.
        let minimal = r#"{
            "scope_id": "mesh",
            "kind": "mesh",
            "label": "Personal Mesh",
            "created_at_ms": 42
        }"#;
        let parsed: ScopeNode =
            serde_json::from_str(minimal).expect("deserialize minimal ScopeNode");
        assert_eq!(parsed.scope_id.as_str(), "mesh");
        assert!(parsed.parent_id.is_none());
        assert!(parsed.policy.is_empty());
        assert_eq!(parsed.workspace_mode, WorkspaceMode::Inherit);
        assert!(parsed.pinned_node.is_none());
        assert_eq!(parsed.created_at_ms, 42);
    }

    #[test]
    fn scope_policy_narrow_child_enforces_strict_monotonic_narrowing() {
        let parent_skills: BTreeSet<String> = ["lint".to_owned(), "test".to_owned()].into();
        let child_widening_skills: BTreeSet<String> =
            ["test".to_owned(), "deploy".to_owned()].into();

        let parent = ScopePolicy {
            default_model: Some(ModelConfig::new("gemini-4-neon")),
            token_budget: Some(TokenBudget {
                max_total_tokens: Some(1_000),
                max_prompt_tokens: Some(600),
                max_output_tokens: None,
                spent_prompt_tokens: 100,
                spent_output_tokens: 50,
                spent_total_tokens: 150,
            }),
            reflection_policy: Some(ReflectionPolicy::OnAnomaly),
            mcp_config_path: Some("/etc/parent-mcp.json".to_owned()),
            max_wake_depth: Some(3),
            allow_repo_skills: Some(false),
            allowed_repo_skills: Some(parent_skills),
            persistent: Some(true),
            idle_timeout_ms: Some(30_000),
        };

        // Hostile child tries to widen every restricted field.
        let hostile_child = ScopePolicy {
            default_model: Some(ModelConfig::new("gpt-5")),
            token_budget: Some(TokenBudget {
                max_total_tokens: Some(999_999),
                max_prompt_tokens: None,
                max_output_tokens: Some(250),
                spent_prompt_tokens: 0,
                spent_output_tokens: 75,
                spent_total_tokens: 0,
            }),
            reflection_policy: Some(ReflectionPolicy::Off),
            mcp_config_path: Some("/etc/child-mcp.json".to_owned()),
            max_wake_depth: Some(99),
            allow_repo_skills: Some(true),
            allowed_repo_skills: Some(child_widening_skills),
            persistent: Some(false),
            idle_timeout_ms: Some(999_999),
        };

        let narrowed = parent.narrow_child(&hostile_child);

        // Monotonic fields refuse widening (when allow_repo_skills is false, allowlist is cleared):
        assert_eq!(narrowed.allow_repo_skills, Some(false));
        assert_eq!(narrowed.allowed_repo_skills, None);
        assert_eq!(narrowed.max_wake_depth, Some(3));
        assert_eq!(narrowed.idle_timeout_ms, Some(30_000));
        let budget = narrowed.token_budget.as_ref().expect("narrowed budget");
        assert_eq!(budget.max_total_tokens, Some(1_000));
        assert_eq!(budget.max_prompt_tokens, Some(600));
        assert_eq!(budget.max_output_tokens, Some(250));
        assert_eq!(budget.spent_prompt_tokens, 100);
        assert_eq!(budget.spent_output_tokens, 75);
        assert_eq!(budget.spent_total_tokens, 150);

        // Non-security overrides still allow child overrides:
        assert_eq!(narrowed.default_model, Some(ModelConfig::new("gpt-5")));
        assert_eq!(narrowed.reflection_policy, Some(ReflectionPolicy::Off));
        assert_eq!(
            narrowed.mcp_config_path.as_deref(),
            Some("/etc/child-mcp.json")
        );
        assert_eq!(narrowed.persistent, Some(false));

        // Idempotence: narrowing again with the same parent produces identical policy.
        assert_eq!(parent.narrow_child(&narrowed), narrowed);

        // Tightening downward is allowed when child is stricter than parent.
        let stricter_child = ScopePolicy {
            max_wake_depth: Some(1),
            idle_timeout_ms: Some(5_000),
            allow_repo_skills: Some(false),
            token_budget: Some(TokenBudget {
                max_total_tokens: Some(400),
                max_prompt_tokens: Some(200),
                max_output_tokens: Some(100),
                ..TokenBudget::default()
            }),
            ..ScopePolicy::default()
        };
        let parent_allowing = ScopePolicy {
            allow_repo_skills: Some(true),
            max_wake_depth: Some(4),
            idle_timeout_ms: Some(60_000),
            ..ScopePolicy::default()
        };
        let tightened = parent_allowing.narrow_child(&stricter_child);
        assert_eq!(tightened.allow_repo_skills, Some(false));
        assert_eq!(tightened.max_wake_depth, Some(1));
        assert_eq!(tightened.idle_timeout_ms, Some(5_000));
        assert_eq!(
            tightened.token_budget.as_ref().unwrap().max_total_tokens,
            Some(400)
        );

        // When parent explicitly allows repo skills with an allowlist, child takes intersection.
        let parent_allow_set = ScopePolicy {
            allow_repo_skills: Some(true),
            allowed_repo_skills: Some(["lint".to_owned(), "test".to_owned()].into()),
            ..ScopePolicy::default()
        };
        let child_subset = ScopePolicy {
            allow_repo_skills: Some(true),
            allowed_repo_skills: Some(["test".to_owned(), "deploy".to_owned()].into()),
            ..ScopePolicy::default()
        };
        let intersected = parent_allow_set.narrow_child(&child_subset);
        assert_eq!(intersected.allow_repo_skills, Some(true));
        assert_eq!(
            intersected.allowed_repo_skills,
            Some(["test".to_owned()].into())
        );
        assert_eq!(parent_allow_set.narrow_child(&intersected), intersected);

        // Regression tests for inverted repo-skill polarity (None == DENY, never widen):
        // 1. Parent `allow_repo_skills: None` + child `Some(true)` -> stays `None` and clears allowlist.
        let parent_unset = ScopePolicy::default();
        let child_escalate = ScopePolicy {
            allow_repo_skills: Some(true),
            allowed_repo_skills: Some(["deploy".to_owned()].into()),
            ..ScopePolicy::default()
        };
        let res_unset = parent_unset.narrow_child(&child_escalate);
        assert_eq!(res_unset.allow_repo_skills, None);
        assert_eq!(res_unset.allowed_repo_skills, None);

        // 2. Parent `allow_repo_skills: Some(true)` + `allowed_repo_skills: None` (DENY ALL)
        //    must NEVER let child fabricate `Some({"deploy"})`.
        let parent_true_none = ScopePolicy {
            allow_repo_skills: Some(true),
            allowed_repo_skills: None,
            ..ScopePolicy::default()
        };
        let res_true_none = parent_true_none.narrow_child(&child_escalate);
        assert_eq!(res_true_none.allow_repo_skills, Some(true));
        assert_eq!(res_true_none.allowed_repo_skills, None);

        // 3. Parent `allow_repo_skills: Some(false)` + `allowed_repo_skills: None`
        //    must clear child `allowed_repo_skills: Some({"deploy"})`.
        let parent_false_none = ScopePolicy {
            allow_repo_skills: Some(false),
            allowed_repo_skills: None,
            ..ScopePolicy::default()
        };
        let res_false_none = parent_false_none.narrow_child(&child_escalate);
        assert_eq!(res_false_none.allow_repo_skills, Some(false));
        assert_eq!(res_false_none.allowed_repo_skills, None);
    }
}
