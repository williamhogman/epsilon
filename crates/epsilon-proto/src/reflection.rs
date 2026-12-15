//! Wire and domain types for `[D79]` Two-Speed Self-Reflection:
//! zero-token deterministic `SessionMetrics`, per-project `ReflectionPolicy`,
//! first-class `NothingNotable` outcome (`ReflectionStatus`), evidence-backed
//! `ReflectionFinding` / `ReflectionRecord`, and cross-session `SynthesisDigest`
//! (`PR-01`, `PR-02`, `PR-08`).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::project::ProjectSlug;
use crate::session::SessionId;
use crate::swarm::SwarmId;

/// Maximum UTF-8 byte length for a `ReflectionRecord::summary` (`PR-08`).
pub const MAX_REFLECTION_SUMMARY_BYTES: usize = 8 * 1024;

/// Maximum number of findings allowed on a single `ReflectionRecord` (`PR-08`).
pub const MAX_REFLECTION_FINDINGS: usize = 16;

/// Maximum ASCII slug length for `ReflectionFinding::category` (`PR-08`).
pub const MAX_FINDING_CATEGORY_LEN: usize = 64;

/// Maximum UTF-8 byte length for `ReflectionFinding::summary` (`PR-08`).
pub const MAX_FINDING_SUMMARY_BYTES: usize = 2 * 1024;

/// Maximum UTF-8 byte length for `ReflectionFinding::evidence` (`PR-08`).
pub const MAX_FINDING_EVIDENCE_BYTES: usize = 4 * 1024;

/// Maximum UTF-8 byte length for `ReflectionFinding::proposed_fix` (`PR-08`).
pub const MAX_FINDING_FIX_BYTES: usize = 4 * 1024;

/// Maximum ASCII length for `ReflectionFinding::defect_key` (`[D82]`, `PR-08`).
pub const MAX_DEFECT_KEY_LEN: usize = 128;

/// Maximum ASCII length for `resolved_by_commit` references (`[D82]`, `PR-08`).
pub const MAX_COMMIT_REF_LEN: usize = 64;

/// Default bounded query limit for `telemetry.sessions`, `telemetry.reflections`, and
/// `telemetry.synthesize` (`PR-08`).
pub const DEFAULT_TELEMETRY_QUERY_LIMIT: usize = 100;

/// Maximum bounded query limit for telemetry list/synthesis RPCs (`PR-08`).
pub const MAX_TELEMETRY_QUERY_LIMIT: usize = 1000;

/// Per-project post-session self-reflection policy (`[D79]`).
///
/// Defaults to `OnAnomaly` for both new projects and backwards-compatible reloads of legacy
/// `project.json` records (`PR-02`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionPolicy {
    Off,
    #[default]
    OnAnomaly,
    Always,
}

impl ReflectionPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::OnAnomaly => "on_anomaly",
            Self::Always => "always",
        }
    }
}

impl fmt::Display for ReflectionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReflectionPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "on_anomaly" | "on-anomaly" => Ok(Self::OnAnomaly),
            "always" => Ok(Self::Always),
            other => Err(format!(
                "invalid reflection policy '{other}' (expected 'off', 'on_anomaly', 'on-anomaly', or 'always')"
            )),
        }
    }
}

/// Terminal outcome recorded in deterministic zero-token [`SessionMetrics`] (`[D79]`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SessionOutcome {
    Completed,
    Error,
    Aborted,
    #[default]
    Unknown,
}

impl SessionOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Aborted => "aborted",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for SessionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Zero-token deterministic per-session telemetry appended to `<home>/telemetry/sessions.jsonl`
/// (`[D79]`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionMetrics {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    pub recorded_at_ms: u64,
    pub turns: u32,
    pub tool_calls: u32,
    pub tool_errors: u32,
    pub repeated_failed_cmds: u32,
    /// Deterministic prompt prefix cache hit ratio in `0.0..=1.0`.
    pub cache_hit_ratio: f64,
    pub sleep_calls: u32,
    pub compactions: u32,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub wall_ms: u64,
    pub outcome: SessionOutcome,
}

/// First-class post-session reflection outcome (`[D79]`).
///
/// `NothingNotable` is the preferred anti-noise outcome whenever no genuine harness, tool,
/// prompt, or workflow defect occurred: it logs quietly to `reflections.jsonl` with zero Cards
/// and zero board/inbox notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionStatus {
    NothingNotable,
    DefectsFound,
}

impl ReflectionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NothingNotable => "nothing_notable",
            Self::DefectsFound => "defects_found",
        }
    }
}

impl fmt::Display for ReflectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReflectionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nothing_notable" | "nothing-notable" => Ok(Self::NothingNotable),
            "defects_found" | "defects-found" => Ok(Self::DefectsFound),
            other => Err(format!(
                "invalid reflection status '{other}' (expected 'nothing_notable' or 'defects_found')"
            )),
        }
    }
}

/// Routing target for an evidence-backed [`ReflectionFinding`] (`[D78]`, `[D79]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionTarget {
    /// Mechanical harness/tool/test bug -> emits an actionable Card addressed to `@coordinator`.
    Coordinator,
    /// Prompt/skill/design judgment -> emits a `Question` Card addressed to `@user`.
    Owner,
}

impl ReflectionTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::Owner => "owner",
        }
    }
}

impl fmt::Display for ReflectionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReflectionTarget {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "coordinator" => Ok(Self::Coordinator),
            "owner" | "user" => Ok(Self::Owner),
            other => Err(format!(
                "invalid reflection target '{other}' (expected 'coordinator' or 'owner')"
            )),
        }
    }
}

/// One evidence-backed defect finding emitted by a post-session reflector (`[D79]`, `[D82]`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectionFinding {
    /// Lowercase ASCII category slug (e.g. `harness_bug`, `tool_error`, `flaky_test`,
    /// `prompt_gap`, `workflow_friction`).
    pub category: String,
    pub summary: String,
    /// Concrete transcript evidence (command, exit code, entry ID).
    pub evidence: String,
    pub target: ReflectionTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_fix: Option<String>,
    /// Stable lowercase ASCII deduplication key (`^[a-z0-9][a-z0-9_.:-]*$`, `1..=128` bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defect_key: Option<String>,
    /// Linked `[D78]` Board Card ID when a Card was emitted for this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    /// Commit SHA or reference that resolved this defect (`[D82]`, `[D4]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by_commit: Option<String>,
    /// Epoch milliseconds when this defect was marked resolved (`[D82]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<u64>,
    /// Count of verified post-fix recurrences matching `defect_key` (`[D82]`, `[D4]`).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub recurrence_count: u32,
}

impl ReflectionFinding {
    /// Validate finding fields fail-closed (`PR-08`).
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_category_slug(&self.category) {
            return Err(format!(
                "invalid finding category '{}': must be 1..={MAX_FINDING_CATEGORY_LEN} lowercase ASCII chars matching ^[a-z0-9][a-z0-9_-]*$",
                self.category
            ));
        }
        if self.summary.trim().is_empty() {
            return Err("finding 'summary' must not be empty".to_owned());
        }
        if self.summary.len() > MAX_FINDING_SUMMARY_BYTES {
            return Err(format!(
                "finding 'summary' exceeds max {MAX_FINDING_SUMMARY_BYTES} bytes"
            ));
        }
        if self.evidence.trim().is_empty() {
            return Err("finding 'evidence' must not be empty".to_owned());
        }
        if self.evidence.len() > MAX_FINDING_EVIDENCE_BYTES {
            return Err(format!(
                "finding 'evidence' exceeds max {MAX_FINDING_EVIDENCE_BYTES} bytes"
            ));
        }
        if let Some(ref fix) = self.proposed_fix {
            if fix.trim().is_empty() {
                return Err("finding 'proposed_fix' must not be empty when set".to_owned());
            }
            if fix.len() > MAX_FINDING_FIX_BYTES {
                return Err(format!(
                    "finding 'proposed_fix' exceeds max {MAX_FINDING_FIX_BYTES} bytes"
                ));
            }
        }
        if let Some(ref key) = self.defect_key
            && !is_valid_defect_key(key)
        {
            return Err(format!(
                "invalid finding 'defect_key' '{key}': must be 1..={MAX_DEFECT_KEY_LEN} lowercase ASCII chars matching ^[a-z0-9][a-z0-9_.:-]*$"
            ));
        }
        if let Some(ref cid) = self.card_id
            && (cid.trim().is_empty() || cid.len() > 128)
        {
            return Err("finding 'card_id' must be 1..=128 non-empty bytes when set".to_owned());
        }
        if let Some(ref commit) = self.resolved_by_commit
            && !is_valid_commit_ref(commit)
        {
            return Err(format!(
                "invalid finding 'resolved_by_commit' '{commit}': must be 1..={MAX_COMMIT_REF_LEN} non-whitespace printable ASCII chars"
            ));
        }
        Ok(())
    }
}

/// Durable post-session reflection outcome appended to `<home>/telemetry/reflections.jsonl`
/// (`[D79]`, `[D82]`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectionRecord {
    pub reflection_id: String,
    pub source_session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflector_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    pub recorded_at_ms: u64,
    pub status: ReflectionStatus,
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<ReflectionFinding>,
    #[serde(default)]
    pub emitted_card_ids: Vec<String>,
    /// Defect keys suppressed by open-card deduplication or active post-fix cooldown (`[D82]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_defect_keys: Vec<String>,
    /// Commit SHA or reference when all findings in this reflection were resolved (`[D82]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by_commit: Option<String>,
    /// Epoch milliseconds when this reflection record was resolved (`[D82]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<u64>,
    /// Maximum verified post-fix recurrence count across resolved findings (`[D82]`).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub recurrence_count: u32,
}

impl ReflectionRecord {
    /// Strict fail-closed validation (`[D79]`, `[D82]`, `PR-08`):
    /// - `NothingNotable` MUST have empty `findings`, empty `emitted_card_ids`, and empty `suppressed_defect_keys`.
    /// - `DefectsFound` MUST have `1..=16` valid `findings`.
    pub fn validate(&self) -> Result<(), String> {
        if self.reflection_id.trim().is_empty() || self.reflection_id.len() > 128 {
            return Err("reflection 'reflection_id' must be 1..=128 bytes".to_owned());
        }
        if self.source_session_id.as_str().trim().is_empty() {
            return Err("reflection 'source_session_id' must not be empty".to_owned());
        }
        if self.summary.trim().is_empty() {
            return Err("reflection 'summary' must not be empty".to_owned());
        }
        if self.summary.len() > MAX_REFLECTION_SUMMARY_BYTES {
            return Err(format!(
                "reflection 'summary' exceeds max {MAX_REFLECTION_SUMMARY_BYTES} bytes"
            ));
        }
        if let Some(ref commit) = self.resolved_by_commit
            && !is_valid_commit_ref(commit)
        {
            return Err(format!(
                "invalid reflection 'resolved_by_commit' '{commit}': must be 1..={MAX_COMMIT_REF_LEN} non-whitespace printable ASCII chars"
            ));
        }

        match self.status {
            ReflectionStatus::NothingNotable => {
                if !self.findings.is_empty() {
                    return Err(
                        "reflection with status 'nothing_notable' must have empty 'findings'"
                            .to_owned(),
                    );
                }
                if !self.emitted_card_ids.is_empty() {
                    return Err(
                        "reflection with status 'nothing_notable' must have empty 'emitted_card_ids'"
                            .to_owned(),
                    );
                }
                if !self.suppressed_defect_keys.is_empty() {
                    return Err(
                        "reflection with status 'nothing_notable' must have empty 'suppressed_defect_keys'"
                            .to_owned(),
                    );
                }
            }
            ReflectionStatus::DefectsFound => {
                if self.findings.is_empty() || self.findings.len() > MAX_REFLECTION_FINDINGS {
                    return Err(format!(
                        "reflection with status 'defects_found' must include 1..={MAX_REFLECTION_FINDINGS} findings (got {})",
                        self.findings.len()
                    ));
                }
                for (idx, finding) in self.findings.iter().enumerate() {
                    finding
                        .validate()
                        .map_err(|msg| format!("findings[{idx}]: {msg}"))?;
                }
                if self.emitted_card_ids.len() > MAX_REFLECTION_FINDINGS {
                    return Err(format!(
                        "reflection 'emitted_card_ids' exceeds max {MAX_REFLECTION_FINDINGS}"
                    ));
                }
                if self.suppressed_defect_keys.len() > MAX_REFLECTION_FINDINGS {
                    return Err(format!(
                        "reflection 'suppressed_defect_keys' exceeds max {MAX_REFLECTION_FINDINGS}"
                    ));
                }
                for (idx, key) in self.suppressed_defect_keys.iter().enumerate() {
                    if !is_valid_defect_key(key) {
                        return Err(format!(
                            "suppressed_defect_keys[{idx}]: invalid defect_key '{key}'"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Deterministic cross-session synthesis aggregate over `sessions.jsonl` and `reflections.jsonl`
/// (`[D79]`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SynthesisDigest {
    pub total_sessions: u32,
    pub anomalous_sessions: u32,
    pub total_reflections: u32,
    pub nothing_notable_count: u32,
    pub defects_found_count: u32,
    pub total_tool_errors: u64,
    pub total_repeated_failed_cmds: u64,
    pub total_sleep_calls: u64,
    pub avg_cache_hit_ratio: f64,
    pub recurring_categories: Vec<(String, u32)>,
    pub suggested_focus: Vec<String>,
}

/// Post-fix verification status for a resolved reflection defect (`[D82]`, `[D4]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeVerificationStatus {
    AwaitingPostFixSessions,
    VerifiedNonRecurring,
    Recurred,
}

impl OutcomeVerificationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwaitingPostFixSessions => "awaiting_post_fix_sessions",
            Self::VerifiedNonRecurring => "verified_non_recurring",
            Self::Recurred => "recurred",
        }
    }
}

impl fmt::Display for OutcomeVerificationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-defect post-fix outcome verification summary (`[D82]`, `[D4]`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefectOutcomeSummary {
    pub defect_key: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub source_reflection_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by_commit: Option<String>,
    pub resolved_at_ms: u64,
    pub post_fix_sessions: u32,
    pub post_fix_anomalous_sessions: u32,
    pub recurrence_count: u32,
    pub status: OutcomeVerificationStatus,
}

/// Aggregate post-fix outcome verification report across unique reflection defects (`[D82]`, `[D4]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OutcomeVerificationReport {
    pub total_defects: u32,
    pub unresolved_defects: u32,
    pub resolved_defects: u32,
    pub verified_non_recurring: u32,
    pub recurred_defects: u32,
    pub awaiting_verification: u32,
    #[serde(default)]
    pub outcomes: Vec<DefectOutcomeSummary>,
}

/// Flywheel health summary returned by `telemetry.status` and `epsilon telemetry status` (`[D82]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlywheelHealthStatus {
    pub total_unique_sessions_audited: u32,
    pub anomalous_sessions: u32,
    pub total_reflections: u32,
    pub nothing_notable_count: u32,
    pub nothing_notable_rate: f64,
    pub defects_found_count: u32,
    pub defects_emitted: u32,
    pub defects_suppressed_dedup: u32,
    pub defects_resolved: u32,
    pub defects_verified_non_recurring: u32,
    pub defects_recurred: u32,
    pub defects_awaiting_verification: u32,
    #[serde(default)]
    pub project_policies: BTreeMap<String, ReflectionPolicy>,
    pub auto_reflection_enabled: bool,
    pub in_flight_reflectors: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synthesis_at_ms: Option<u64>,
    pub last_synthesis_watermark_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synthesis_outcome: Option<ReflectionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_synthesis_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesis_cron_expression: Option<String>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_valid_category_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FINDING_CATEGORY_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Fail-closed validation for `ReflectionFinding::defect_key` (`PR-08`):
/// `1..=128` lowercase ASCII characters matching `^[a-z0-9][a-z0-9_.:-]*$`.
pub fn is_valid_defect_key(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DEFECT_KEY_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes.iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'.' | b':' | b'-')
    })
}

/// Fail-closed validation for `resolved_by_commit` (`PR-08`):
/// `1..=64` trimmed non-whitespace printable ASCII characters with no control chars.
pub fn is_valid_commit_ref(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_COMMIT_REF_LEN {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflection_policy_parses_all_aliases_and_defaults_to_on_anomaly() {
        assert_eq!(ReflectionPolicy::default(), ReflectionPolicy::OnAnomaly);
        assert_eq!(
            ReflectionPolicy::from_str("off").unwrap(),
            ReflectionPolicy::Off
        );
        assert_eq!(
            ReflectionPolicy::from_str("on_anomaly").unwrap(),
            ReflectionPolicy::OnAnomaly
        );
        assert_eq!(
            ReflectionPolicy::from_str("on-anomaly").unwrap(),
            ReflectionPolicy::OnAnomaly
        );
        assert_eq!(
            ReflectionPolicy::from_str("ALWAYS").unwrap(),
            ReflectionPolicy::Always
        );
        assert!(ReflectionPolicy::from_str("unknown").is_err());

        let json = serde_json::to_string(&ReflectionPolicy::OnAnomaly).unwrap();
        assert_eq!(json, "\"on_anomaly\"");
    }

    #[test]
    fn reflection_record_validates_nothing_notable_and_defects_found_fail_closed() {
        let ok_quiet = ReflectionRecord {
            reflection_id: "refl-1".to_owned(),
            source_session_id: SessionId::from("sess-1"),
            reflector_session_id: None,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            recorded_at_ms: 1_000,
            status: ReflectionStatus::NothingNotable,
            summary: "Clean session with zero harness defects.".to_owned(),
            findings: vec![],
            emitted_card_ids: vec![],
            suppressed_defect_keys: vec![],
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        };
        assert!(ok_quiet.validate().is_ok());

        let bad_quiet_with_card = ReflectionRecord {
            emitted_card_ids: vec!["card-1".to_owned()],
            ..ok_quiet.clone()
        };
        assert!(bad_quiet_with_card.validate().is_err());

        let bad_quiet_with_suppressed = ReflectionRecord {
            suppressed_defect_keys: vec!["harness_bug:patch-cli".to_owned()],
            ..ok_quiet.clone()
        };
        assert!(bad_quiet_with_suppressed.validate().is_err());

        let sample_finding = ReflectionFinding {
            category: "harness_bug".to_owned(),
            summary: "Repeated failure in patch CLI".to_owned(),
            evidence: "ent-4: exit_code=2 on epsilon patch".to_owned(),
            target: ReflectionTarget::Coordinator,
            proposed_fix: Some("Preserve trailing newline on match".to_owned()),
            defect_key: Some("harness_bug:repeated-failure-in-patch-cli".to_owned()),
            card_id: Some("card-1".to_owned()),
            resolved_by_commit: Some("63c69a5".to_owned()),
            resolved_at_ms: Some(2_000),
            recurrence_count: 0,
        };

        let bad_quiet_with_finding = ReflectionRecord {
            findings: vec![sample_finding.clone()],
            ..ok_quiet.clone()
        };
        assert!(bad_quiet_with_finding.validate().is_err());

        let bad_defects_empty = ReflectionRecord {
            status: ReflectionStatus::DefectsFound,
            findings: vec![],
            ..ok_quiet.clone()
        };
        assert!(bad_defects_empty.validate().is_err());

        let ok_defects = ReflectionRecord {
            status: ReflectionStatus::DefectsFound,
            findings: vec![sample_finding.clone()],
            emitted_card_ids: vec!["card-1".to_owned()],
            ..ok_quiet.clone()
        };
        assert!(ok_defects.validate().is_ok());

        let too_many_defects = ReflectionRecord {
            status: ReflectionStatus::DefectsFound,
            findings: vec![sample_finding; MAX_REFLECTION_FINDINGS + 1],
            ..ok_quiet
        };
        assert!(too_many_defects.validate().is_err());
    }

    #[test]
    fn legacy_reflection_jsonl_deserializes_losslessly_and_validates() {
        let legacy_json = r#"{
            "reflection_id": "refl-legacy-1",
            "source_session_id": "sess-old",
            "recorded_at_ms": 12345,
            "status": "defects_found",
            "summary": "Legacy defect record without D82 fields.",
            "findings": [{
                "category": "tool_error",
                "summary": "Legacy patch CLI error",
                "evidence": "ent-2: exit_code=2",
                "target": "coordinator"
            }],
            "emitted_card_ids": ["card-old-1"]
        }"#;
        let rec: ReflectionRecord = serde_json::from_str(legacy_json).expect("legacy deserialize");
        assert!(rec.validate().is_ok());
        assert!(rec.suppressed_defect_keys.is_empty());
        assert_eq!(rec.resolved_by_commit, None);
        assert_eq!(rec.resolved_at_ms, None);
        assert_eq!(rec.recurrence_count, 0);
        assert_eq!(rec.findings[0].defect_key, None);
        assert_eq!(rec.findings[0].card_id, None);
        assert_eq!(rec.findings[0].resolved_by_commit, None);
        assert_eq!(rec.findings[0].resolved_at_ms, None);
        assert_eq!(rec.findings[0].recurrence_count, 0);

        let mut bad_key = rec.clone();
        bad_key.findings[0].defect_key = Some("UPPER_CASE_BAD".to_owned());
        assert!(bad_key.validate().is_err());

        let mut bad_commit = rec;
        bad_commit.findings[0].resolved_by_commit = Some("bad commit ref".to_owned());
        assert!(bad_commit.validate().is_err());
    }
}
