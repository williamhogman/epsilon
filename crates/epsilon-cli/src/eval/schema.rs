//! Declarative `case.toml` schema, `eval-report.json` v1 scorecard types,
//! case discovery, and deterministic aggregate metric calculations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::toml_lite::parse_toml;

pub const REPORT_SCHEMA_VERSION: &str = "epsilon-eval-report/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvalSuite {
    Contract,
    Visual,
    Trajectory,
}

impl EvalSuite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contract => "contract",
            Self::Visual => "visual",
            Self::Trajectory => "trajectory",
        }
    }

    pub fn layer_label(self) -> &'static str {
        match self {
            Self::Contract => "L1-Contract",
            Self::Visual => "L3-Visual",
            Self::Trajectory => "L2-Trajectory",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::Contract, Self::Visual, Self::Trajectory]
    }
}

impl std::fmt::Display for EvalSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CostClass {
    ZeroCost,
    LiveLlm,
}

impl CostClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroCost => "zero-cost",
            Self::LiveLlm => "live-llm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunMode {
    Deterministic,
    Mock,
    Live,
}

impl RunMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deterministic => "deterministic",
            Self::Mock => "mock",
            Self::Live => "live",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSpec {
    pub id: String,
    pub suite: EvalSuite,
    pub category: String,
    pub cost: CostClass,
    pub description: String,
    #[serde(default)]
    pub scenario: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub trajectory: Option<TrajectorySpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrajectorySpec {
    /// Execution workflow kind: "single", "compaction", "steer", "background", "swarm", "budget".
    pub workflow: String,
    /// Optional project max token budget applied inside the isolated daemon.
    #[serde(default)]
    pub project_max_tokens: Option<u64>,
    /// Optional second follow-up prompt expected to fail closed after budget exhaustion.
    #[serde(default)]
    pub over_budget_followup_prompt: Option<String>,
    /// Ordered user turns to execute against the session.
    #[serde(default)]
    pub prompts: Vec<TrajectoryPrompt>,
    /// Expected markers checked after compaction (used to compute compaction_retention).
    #[serde(default)]
    pub retention_markers: Vec<String>,
    /// File path (relative to workspace) inspected for retention_markers.
    #[serde(default)]
    pub retention_file: Option<String>,
    /// For "swarm" workflow: worker briefs spawned after coordinator creation.
    #[serde(default)]
    pub swarm_workers: Vec<SwarmWorkerSpec>,
    /// Optional reviewer brief for fresh-context review in "swarm" workflow.
    #[serde(default)]
    pub swarm_reviewer_brief: Option<String>,
    /// Optional fix prompt sent to worker after reviewer finds issue.
    #[serde(default)]
    pub swarm_fix_worker: Option<String>,
    #[serde(default)]
    pub swarm_fix_prompt: Option<String>,
    /// Deterministic mock-wire replies used in `--mock` mode (ignored in `--live` mode).
    #[serde(default)]
    pub mock_replies: Vec<MockReplySpec>,
    /// Relative path to mechanical grader script (defaults to `grade.sh`).
    #[serde(default)]
    pub grader: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrajectoryPrompt {
    pub text: String,
    /// Submission mode: "normal" (default) or "steer".
    #[serde(default)]
    pub mode: Option<String>,
    /// If true, run `epsilon session compact` immediately after this turn completes.
    #[serde(default)]
    pub compact_after: bool,
    /// If true, submit this prompt asynchronously with a short delay while previous turn runs.
    #[serde(default)]
    pub steer_delay_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmWorkerSpec {
    pub name: String,
    pub brief: String,
    #[serde(default)]
    pub workspace: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockReplySpec {
    /// Optional substring matched against the request body to route replies across agents/turns.
    #[serde(default)]
    pub match_contains: Option<String>,
    /// Optional bash command emitted as a `function_call` tool invocation.
    #[serde(default)]
    pub bash_command: Option<String>,
    /// Optional `background = true` flag on the `bash` tool call.
    #[serde(default)]
    pub bash_background: bool,
    /// Assistant text response (when no tool call is emitted, or accompanying text).
    #[serde(default)]
    pub text: Option<String>,
    /// Artificial stream delay in ms (useful for mid-turn steering).
    #[serde(default)]
    pub delay_ms: Option<u64>,
    /// Simulated prompt tokens reported in usage.
    #[serde(default = "default_mock_prompt_tokens")]
    pub prompt_tokens: u64,
    /// Simulated output tokens reported in usage.
    #[serde(default = "default_mock_output_tokens")]
    pub output_tokens: u64,
}

fn default_mock_prompt_tokens() -> u64 {
    120
}

fn default_mock_output_tokens() -> u64 {
    45
}

#[derive(Debug, Clone)]
pub struct LoadedCase {
    pub spec: CaseSpec,
    pub dir: PathBuf,
    pub file: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaseStatus {
    Pass,
    Fail,
    Error,
}

impl CaseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseResult {
    pub id: String,
    pub suite: EvalSuite,
    pub category: String,
    pub status: CaseStatus,
    pub duration_ms: u64,
    pub turns: u64,
    pub prompt_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub tool_calls: u64,
    pub tool_errors: u64,
    pub harness_friction_rate: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compaction_retention: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_overhead: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

impl CaseResult {
    pub fn compute_friction_rate(tool_calls: u64, tool_errors: u64) -> f64 {
        if tool_calls == 0 {
            0.0
        } else {
            round4((tool_errors as f64) / (tool_calls as f64))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub errored: usize,
    pub pass_at_1: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub errored: usize,
    pub pass_at_1: f64,
    pub harness_friction_rate: f64,
    pub total_tokens: u64,
    pub median_tokens: f64,
    pub p95_tokens: f64,
    pub total_duration_ms: u64,
    pub median_duration_ms: f64,
    pub p95_duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compaction_retention: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_overhead: Option<f64>,
    pub by_suite: BTreeMap<String, SuiteSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub schema_version: String,
    pub generated_at_epoch_ms: u64,
    pub git_commit: String,
    pub mode: RunMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens_cap: Option<u64>,
    pub summary: AggregateSummary,
    pub cases: Vec<CaseResult>,
}

impl EvalReport {
    pub fn from_cases(
        generated_at_epoch_ms: u64,
        git_commit: String,
        mode: RunMode,
        model: Option<String>,
        max_tokens_cap: Option<u64>,
        cases: Vec<CaseResult>,
    ) -> Self {
        let summary = compute_summary(&cases);
        Self {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            generated_at_epoch_ms,
            git_commit,
            mode,
            model,
            max_tokens_cap,
            summary,
            cases,
        }
    }
}

pub fn compute_summary(cases: &[CaseResult]) -> AggregateSummary {
    let total = cases.len();
    let passed = cases
        .iter()
        .filter(|c| c.status == CaseStatus::Pass)
        .count();
    let failed = cases
        .iter()
        .filter(|c| c.status == CaseStatus::Fail)
        .count();
    let errored = cases
        .iter()
        .filter(|c| c.status == CaseStatus::Error)
        .count();
    let pass_at_1 = if total == 0 {
        0.0
    } else {
        round4((passed as f64) / (total as f64))
    };

    let sum_calls: u64 = cases.iter().map(|c| c.tool_calls).sum();
    let sum_errors: u64 = cases.iter().map(|c| c.tool_errors).sum();
    let harness_friction_rate = CaseResult::compute_friction_rate(sum_calls, sum_errors);

    let tokens_vec: Vec<u64> = cases.iter().map(|c| c.total_tokens).collect();
    let dur_vec: Vec<u64> = cases.iter().map(|c| c.duration_ms).collect();

    let compaction_vals: Vec<f64> = cases
        .iter()
        .filter_map(|c| c.compaction_retention)
        .collect();
    let compaction_retention = if compaction_vals.is_empty() {
        None
    } else {
        Some(round4(
            compaction_vals.iter().sum::<f64>() / (compaction_vals.len() as f64),
        ))
    };

    let swarm_vals: Vec<f64> = cases.iter().filter_map(|c| c.swarm_overhead).collect();
    let swarm_overhead = if swarm_vals.is_empty() {
        None
    } else {
        Some(round4(
            swarm_vals.iter().sum::<f64>() / (swarm_vals.len() as f64),
        ))
    };

    let mut by_suite = BTreeMap::new();
    for suite in EvalSuite::all() {
        let suite_cases: Vec<&CaseResult> = cases.iter().filter(|c| c.suite == suite).collect();
        if suite_cases.is_empty() {
            continue;
        }
        let st = suite_cases.len();
        let sp = suite_cases
            .iter()
            .filter(|c| c.status == CaseStatus::Pass)
            .count();
        let sf = suite_cases
            .iter()
            .filter(|c| c.status == CaseStatus::Fail)
            .count();
        let se = suite_cases
            .iter()
            .filter(|c| c.status == CaseStatus::Error)
            .count();
        by_suite.insert(
            suite.as_str().to_owned(),
            SuiteSummary {
                total: st,
                passed: sp,
                failed: sf,
                errored: se,
                pass_at_1: round4((sp as f64) / (st as f64)),
            },
        );
    }

    AggregateSummary {
        total,
        passed,
        failed,
        errored,
        pass_at_1,
        harness_friction_rate,
        total_tokens: tokens_vec.iter().sum(),
        median_tokens: round4(percentile_u64(&tokens_vec, 0.50)),
        p95_tokens: round4(percentile_u64(&tokens_vec, 0.95)),
        total_duration_ms: dur_vec.iter().sum(),
        median_duration_ms: round4(percentile_u64(&dur_vec, 0.50)),
        p95_duration_ms: round4(percentile_u64(&dur_vec, 0.95)),
        compaction_retention,
        swarm_overhead,
        by_suite,
    }
}

pub fn percentile_u64(values: &[u64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n == 1 {
        return sorted[0] as f64;
    }
    let rank = p.clamp(0.0, 1.0) * ((n - 1) as f64);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - (lo as f64);
    (sorted[lo] as f64) * (1.0 - frac) + (sorted[hi] as f64) * frac
}

pub fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

pub fn discover_cases(evals_root: &Path) -> Result<Vec<LoadedCase>, String> {
    let suites_dir = evals_root.join("suites");
    if !suites_dir.is_dir() {
        return Err(format!(
            "evals suites directory not found: {}",
            suites_dir.display()
        ));
    }

    let mut out = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for expected_suite in EvalSuite::all() {
        let suite_dir = suites_dir.join(expected_suite.as_str());
        if !suite_dir.is_dir() {
            continue;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(&suite_dir)
            .map_err(|e| format!("read {}: {e}", suite_dir.display()))?
            .filter_map(|e| e.ok().map(|de| de.path()))
            .collect();
        entries.sort();

        for path in entries {
            let case_file = if path.is_dir() {
                let candidate = path.join("case.toml");
                if !candidate.is_file() {
                    continue;
                }
                candidate
            } else if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                path.clone()
            } else {
                continue;
            };

            let raw = fs::read_to_string(&case_file)
                .map_err(|e| format!("read {}: {e}", case_file.display()))?;
            let val =
                parse_toml(&raw).map_err(|e| format!("parse {}: {e}", case_file.display()))?;
            let spec: CaseSpec = serde_json::from_value(val)
                .map_err(|e| format!("validate {}: {e}", case_file.display()))?;

            if spec.suite != expected_suite {
                return Err(format!(
                    "{}: suite '{}' does not match parent directory '{}'",
                    case_file.display(),
                    spec.suite,
                    expected_suite
                ));
            }
            if spec.id.trim().is_empty() {
                return Err(format!(
                    "{}: case id must not be empty",
                    case_file.display()
                ));
            }
            if !seen_ids.insert(spec.id.clone()) {
                return Err(format!(
                    "{}: duplicate case id '{}'",
                    case_file.display(),
                    spec.id
                ));
            }

            let dir = case_file
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            out.push(LoadedCase {
                spec,
                dir,
                file: case_file,
            });
        }
    }

    out.sort_by(|a, b| (a.spec.suite, &a.spec.id).cmp(&(b.spec.suite, &b.spec.id)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_and_summary_math_are_deterministic() {
        assert_eq!(percentile_u64(&[], 0.5), 0.0);
        assert_eq!(percentile_u64(&[100], 0.95), 100.0);
        assert_eq!(percentile_u64(&[10, 20, 30, 40, 50], 0.5), 30.0);
        assert!((percentile_u64(&[10, 20, 30, 40, 50], 0.95) - 48.0).abs() < 1e-6);

        let cases = vec![
            CaseResult {
                id: "a".to_owned(),
                suite: EvalSuite::Contract,
                category: "durability".to_owned(),
                status: CaseStatus::Pass,
                duration_ms: 100,
                turns: 1,
                prompt_tokens: 100,
                output_tokens: 50,
                total_tokens: 150,
                tool_calls: 2,
                tool_errors: 0,
                harness_friction_rate: 0.0,
                compaction_retention: None,
                swarm_overhead: None,
                failure_reason: None,
            },
            CaseResult {
                id: "b".to_owned(),
                suite: EvalSuite::Trajectory,
                category: "compaction".to_owned(),
                status: CaseStatus::Fail,
                duration_ms: 300,
                turns: 2,
                prompt_tokens: 200,
                output_tokens: 100,
                total_tokens: 300,
                tool_calls: 2,
                tool_errors: 1,
                harness_friction_rate: 0.5,
                compaction_retention: Some(0.75),
                swarm_overhead: Some(0.25),
                failure_reason: Some("marker missing".to_owned()),
            },
        ];
        let summary = compute_summary(&cases);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.pass_at_1, 0.5);
        assert_eq!(summary.harness_friction_rate, 0.25);
        assert_eq!(summary.compaction_retention, Some(0.75));
        assert_eq!(summary.swarm_overhead, Some(0.25));
    }
}
