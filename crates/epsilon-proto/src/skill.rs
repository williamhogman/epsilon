//! Namespaced skill references, boot snapshots, and daemon-enforced causal provenance types
//! (`OPP-09`, `OPP-10`, `[D80]`, `[D85]`, `PR-01`, `PR-02`, `PR-08`, ADR 0021).
//!
//! Enforces strict `builtin:` / `global:` / `repo:` namespace separation so untrusted repository
//! skills can never shadow built-in or global skills, and carries immutable causal provenance to
//! prevent cyclic `A -> B -> A` wake-up recursion bombs.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::scope::ScopeId;

/// Maximum ASCII byte length for a validated [`SkillRef::name`] (`PR-08`).
pub const MAX_SKILL_NAME_LEN: usize = 64;

/// Trust namespace for a skill loaded via `--skill <ns:name>` (`OPP-10`, ADR 0021).
///
/// Precedence is strictly `Builtin > Global > Repo`; `repo:` skills are inert data unless
/// explicitly allowlisted in local `0600` policy (`[D68]`, `PR-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillNamespace {
    Builtin,
    Global,
    Repo,
}

impl SkillNamespace {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Global => "global",
            Self::Repo => "repo",
        }
    }
}

impl fmt::Display for SkillNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SkillNamespace {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "builtin" => Ok(Self::Builtin),
            "global" => Ok(Self::Global),
            "repo" => Ok(Self::Repo),
            other => Err(format!(
                "invalid skill namespace '{other}' (expected builtin, global, or repo)"
            )),
        }
    }
}

/// Strictly namespaced skill reference (`builtin:foo`, `global:foo`, `repo:foo`, `OPP-10`,
/// `PR-08`, ADR 0021).
///
/// [`FromStr`] fails closed unless the input contains strictly one `:`, a valid lowercase
/// [`SkillNamespace`], and a non-empty ASCII slug matching `^[a-z0-9][a-z0-9._-]{0,63}$` without
/// `".."`, path separators, NUL, control characters, uppercase, or whitespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SkillRef {
    pub namespace: SkillNamespace,
    pub name: String,
}

impl SkillRef {
    /// Return `true` iff `name` is a valid path-safe lowercase ASCII skill slug
    /// (`^[a-z0-9][a-z0-9._-]{0,63}$` with no `".."`).
    pub fn is_valid_name(name: &str) -> bool {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_SKILL_NAME_LEN {
            return false;
        }
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return false;
        }
        if name.contains("..") {
            return false;
        }
        bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-')
        })
    }

    /// Validate and construct a [`SkillRef`], failing closed on invalid skill names.
    pub fn new(namespace: SkillNamespace, name: impl Into<String>) -> Result<Self, String> {
        let name = name.into();
        if !Self::is_valid_name(&name) {
            return Err(format!(
                "invalid skill name '{name}': must be 1..={MAX_SKILL_NAME_LEN} lowercase ASCII characters matching ^[a-z0-9][a-z0-9._-]*$ without '..'"
            ));
        }
        Ok(Self { namespace, name })
    }

    /// Fail-closed validation of an already-deserialized [`SkillRef`] (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        if !Self::is_valid_name(&self.name) {
            return Err(format!(
                "invalid skill name '{}': must be 1..={MAX_SKILL_NAME_LEN} lowercase ASCII characters matching ^[a-z0-9][a-z0-9._-]*$ without '..'",
                self.name
            ));
        }
        Ok(())
    }
}

impl fmt::Display for SkillRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.namespace, self.name)
    }
}

impl FromStr for SkillRef {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.bytes().filter(|&b| b == b':').count() != 1 {
            return Err(format!(
                "invalid skill ref '{s}': must contain exactly one ':' in '<namespace>:<name>' form"
            ));
        }
        let Some((ns_raw, name_raw)) = s.split_once(':') else {
            return Err(format!(
                "invalid skill ref '{s}': expected '<namespace>:<name>'"
            ));
        };
        let namespace = SkillNamespace::from_str(ns_raw)?;
        Self::new(namespace, name_raw)
    }
}

/// Content-addressed snapshot of a skill blueprint pinned at agent boot (`OPP-10`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSkillSnapshot {
    pub skill_ref: SkillRef,
    pub sha256_hex: String,
    pub prompt_text: String,
}

impl BootSkillSnapshot {
    /// Fail-closed validation of skill reference and 64-character lowercase SHA-256 hex digest (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        self.skill_ref.validate()?;
        if self.sha256_hex.len() != 64
            || !self
                .sha256_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(
                "invalid boot skill snapshot 'sha256_hex': must be exactly 64 lowercase hex characters"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// Structural hop key closing board-indirection oscillation even when every wake creates a fresh
/// `op_id` (`#7 §3.2`, `F2-C4` Trace B, `PR-01`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StructuralHopKey {
    pub scope_id: ScopeId,
    /// Canonical actor or subscription identifier (e.g. `"member:lead-a"`, `"sub:sub-12"`,
    /// `"skill:builtin:supervisor"`).
    pub actor_or_sub_id: String,
}

impl StructuralHopKey {
    pub fn new(scope_id: impl Into<ScopeId>, actor_or_sub_id: impl Into<String>) -> Self {
        Self {
            scope_id: scope_id.into(),
            actor_or_sub_id: actor_or_sub_id.into(),
        }
    }
}

/// Daemon-enforced causal provenance propagated across reactive Board wake-ups and subagent spawns
/// (`OPP-09`, `PR-08`, ADR 0021, `#7 §3.2`).
///
/// Prevents cyclic `A -> B -> A` wake-up recursion bombs, cross-subtree board oscillation, and
/// flag-stripping inside `bash` spawns by recording the root trigger, causal chain, structural
/// hop chain, monotonic wake depth, bubble ascent hop count, and inherited no-recurse bit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalProvenance {
    pub root_trigger_id: String,
    #[serde(default)]
    pub causation_chain: Vec<String>,
    #[serde(default)]
    pub wake_depth: u32,
    #[serde(default)]
    pub no_recurse_inherited: bool,
    /// Structural actor/subscription hop chain closing fresh-`op_id` oscillation (`F2-C4`, `PR-02`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structural_chain: Vec<StructuralHopKey>,
    /// Monotone upward bubble ascent hop count, decoupled from `wake_depth` (`#7 §3.2`, `PR-02`).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub bubble_hops: u32,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

impl CausalProvenance {
    /// Returns `true` if `trigger_id` already appears as the root trigger or anywhere in
    /// `causation_chain` (cycle detection, `PR-08`).
    pub fn has_cycle(&self, trigger_id: &str) -> bool {
        self.root_trigger_id == trigger_id || self.causation_chain.iter().any(|id| id == trigger_id)
    }

    /// Returns `true` if `hop` already appears anywhere in `structural_chain` (`F2-C4` Trace B).
    pub fn has_structural_cycle(&self, hop: &StructuralHopKey) -> bool {
        self.structural_chain.iter().any(|existing| existing == hop)
    }

    /// Derive child provenance for a downstream wake-up or subagent spawn, incrementing
    /// `wake_depth` with saturating arithmetic and monotonically inheriting `no_recurse_inherited`.
    pub fn child(&self, trigger_id: impl Into<String>, no_recurse: bool) -> Self {
        self.child_with_hop(trigger_id, None, no_recurse)
    }

    /// Derive child provenance optionally recording a [`StructuralHopKey`] (`F2-C4`).
    pub fn child_with_hop(
        &self,
        trigger_id: impl Into<String>,
        hop: Option<StructuralHopKey>,
        no_recurse: bool,
    ) -> Self {
        let mut chain = self.causation_chain.clone();
        chain.push(trigger_id.into());
        let mut structural_chain = self.structural_chain.clone();
        if let Some(h) = hop {
            structural_chain.push(h);
        }
        Self {
            root_trigger_id: self.root_trigger_id.clone(),
            causation_chain: chain,
            wake_depth: self.wake_depth.saturating_add(1),
            no_recurse_inherited: self.no_recurse_inherited || no_recurse,
            structural_chain,
            bubble_hops: self.bubble_hops,
        }
    }

    /// Derive upward bubble-escalation provenance incrementing `bubble_hops` (decoupled from
    /// `wake_depth`) while enforcing `max_bubble_hops` (`min(tree_depth + 3, 16)`) and structural
    /// cycle checks (`#7 §3.2`).
    pub fn bubble_child(
        &self,
        trigger_id: impl Into<String>,
        hop: StructuralHopKey,
        max_bubble_hops: u32,
    ) -> Result<Self, String> {
        let trigger_id = trigger_id.into();
        if self.has_cycle(&trigger_id) {
            return Err(format!(
                "causal bubble cycle detected on trigger '{trigger_id}'"
            ));
        }
        if self.has_structural_cycle(&hop) {
            return Err(format!(
                "structural bubble cycle detected at ({}, {})",
                hop.scope_id, hop.actor_or_sub_id
            ));
        }
        let next_hops = self
            .bubble_hops
            .checked_add(1)
            .ok_or_else(|| "bubble_hops arithmetic overflow".to_owned())?;
        if next_hops > max_bubble_hops {
            return Err(format!(
                "bubble_hops {next_hops} exceeds max_bubble_hops {max_bubble_hops}"
            ));
        }
        let mut chain = self.causation_chain.clone();
        chain.push(trigger_id);
        let mut structural_chain = self.structural_chain.clone();
        structural_chain.push(hop);
        Ok(Self {
            root_trigger_id: self.root_trigger_id.clone(),
            causation_chain: chain,
            wake_depth: self.wake_depth,
            no_recurse_inherited: self.no_recurse_inherited,
            structural_chain,
            bubble_hops: next_hops,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_ref_parses_valid_namespaced_slugs_and_roundtrips() {
        for (raw, expected_ns, expected_name) in [
            (
                "builtin:self-reflect",
                SkillNamespace::Builtin,
                "self-reflect",
            ),
            (
                "builtin:chief-of-staff",
                SkillNamespace::Builtin,
                "chief-of-staff",
            ),
            ("global:my-skill", SkillNamespace::Global, "my-skill"),
            ("repo:lint-check", SkillNamespace::Repo, "lint-check"),
            ("repo:v1.2_a-b", SkillNamespace::Repo, "v1.2_a-b"),
            ("global:0", SkillNamespace::Global, "0"),
        ] {
            let parsed: SkillRef = raw.parse().expect("valid skill ref");
            assert_eq!(parsed.namespace, expected_ns);
            assert_eq!(parsed.name, expected_name);
            assert_eq!(parsed.to_string(), raw);
            assert!(parsed.validate().is_ok());

            let json = serde_json::to_string(&parsed).expect("serialize SkillRef");
            let back: SkillRef = serde_json::from_str(&json).expect("deserialize SkillRef");
            assert_eq!(back, parsed);
        }

        let max_name = format!("global:{}", "a".repeat(MAX_SKILL_NAME_LEN));
        assert!(max_name.parse::<SkillRef>().is_ok());
    }

    #[test]
    fn skill_ref_rejects_hostile_and_malformed_inputs_fail_closed() {
        let too_long = format!("builtin:{}", "a".repeat(MAX_SKILL_NAME_LEN + 1));
        for bad in [
            "",
            "../etc",
            "builtin:",
            ":foo",
            "foo",
            "unknown:foo",
            "BUILTIN:foo",
            "Builtin:foo",
            "repo:foo/bar",
            "repo:foo\\bar",
            "repo:..",
            "repo:../secret",
            "repo:a..b",
            "repo:.hidden",
            "repo:-flag",
            "repo:_under",
            "builtin:FOO",
            "builtin:fooBar",
            "builtin:foo:bar",
            "builtin:foo bar",
            " builtin:foo",
            "builtin:foo ",
            "builtin:foo\0bar",
            "builtin:foo\nbar",
            "builtin:foo\tbar",
            "builtin:foo\x1bbar",
            &too_long,
        ] {
            assert!(
                bad.parse::<SkillRef>().is_err(),
                "expected SkillRef '{bad}' to be rejected fail-closed"
            );
        }
    }

    #[test]
    fn boot_skill_snapshot_roundtrips_and_validates_sha256() {
        let snap = BootSkillSnapshot {
            skill_ref: "builtin:self-reflect".parse().unwrap(),
            sha256_hex: "0123456789abcdef".repeat(4),
            prompt_text: "Audit completed sessions for defects.".to_owned(),
        };
        assert!(snap.validate().is_ok());
        let json = serde_json::to_string(&snap).expect("serialize BootSkillSnapshot");
        let back: BootSkillSnapshot =
            serde_json::from_str(&json).expect("deserialize BootSkillSnapshot");
        assert_eq!(back, snap);

        let mut bad_hash = snap.clone();
        bad_hash.sha256_hex = "ABCD".repeat(16); // uppercase rejected
        assert!(bad_hash.validate().is_err());

        let mut short_hash = snap;
        short_hash.sha256_hex = "deadbeef".to_owned();
        assert!(short_hash.validate().is_err());
    }

    #[test]
    fn causal_provenance_roundtrips_pr02_defaults_and_detects_cycles() {
        let legacy = r#"{"root_trigger_id":"op-root-1"}"#;
        let parsed: CausalProvenance =
            serde_json::from_str(legacy).expect("deserialize minimal CausalProvenance");
        assert_eq!(parsed.root_trigger_id, "op-root-1");
        assert!(parsed.causation_chain.is_empty());
        assert_eq!(parsed.wake_depth, 0);
        assert!(!parsed.no_recurse_inherited);

        let child = parsed.child("op-2", true);
        assert_eq!(child.wake_depth, 1);
        assert!(child.no_recurse_inherited);
        assert!(child.has_cycle("op-root-1"));
        assert!(child.has_cycle("op-2"));
        assert!(!child.has_cycle("op-3"));

        let grandchild = child.child("op-3", false);
        assert_eq!(grandchild.wake_depth, 2);
        assert!(
            grandchild.no_recurse_inherited,
            "no_recurse_inherited must remain sticky"
        );

        let json = serde_json::to_string(&grandchild).expect("serialize CausalProvenance");
        let back: CausalProvenance =
            serde_json::from_str(&json).expect("deserialize CausalProvenance");
        assert_eq!(back, grandchild);
    }
}
