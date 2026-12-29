//! Declarative `case.toml` schema, `eval-report.json` v1 scorecard types,
//! case discovery, and deterministic aggregate metric calculations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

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
    /// Optional per-case eval-side USD accounting/post-turn ceiling (not a daemon mid-stream cutoff;
    /// hard runtime enforcement remains `project_max_tokens` / `--max-tokens`).
    #[serde(default)]
    pub usd_cap: Option<f64>,
    /// Optional externally measured container CPU-seconds (remains `None` unless measured).
    #[serde(default)]
    pub container_cpu_secs: Option<f64>,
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
    /// Optional simulated cached input tokens reported in `input_tokens_details.cached_tokens`.
    #[serde(default)]
    pub cached_input_tokens: Option<u64>,
    /// Optional simulated cache write tokens (eval-only accounting when explicitly supplied).
    #[serde(default)]
    pub cache_write_tokens: Option<u64>,
    /// Optional simulated reasoning tokens reported in `output_tokens_details.reasoning_tokens`.
    #[serde(default)]
    pub reasoning_tokens: Option<u64>,
    /// If true, omit the `usage` object from the mock `response.completed` frame to exercise
    /// missing-usage ("unknown stays unknown") accounting integrity.
    #[serde(default)]
    pub omit_usage: bool,
    /// Number of transient HTTP 503 responses to emit before returning this reply (exercises retry accounting).
    #[serde(default)]
    pub retry_before_success: u64,
    /// Optional explicit role hint (`"coordinator"`, `"worker"`, `"reviewer"`) for mock wire attribution.
    #[serde(default)]
    pub role: Option<String>,
}

impl MockReplySpec {
    /// Returns true if this mock reply exercises additive accounting features beyond `LoopbackMockServer`.
    pub fn uses_extended_accounting(&self) -> bool {
        self.cached_input_tokens.is_some()
            || self.cache_write_tokens.is_some()
            || self.reasoning_tokens.is_some()
            || self.omit_usage
            || self.retry_before_success > 0
            || self.role.is_some()
    }
}

fn default_mock_prompt_tokens() -> u64 {
    120
}

fn default_mock_output_tokens() -> u64 {
    45
}

fn default_true() -> bool {
    true
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

// Ordinary BTreeMap deserialization can hide an earlier outcome or missing usage.
fn deserialize_scorecard_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    use std::collections::btree_map::Entry;
    use std::marker::PhantomData;

    struct UniqueKeys<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for UniqueKeys<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a scorecard map with unique keys")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut entries = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                let Entry::Vacant(slot) = entries.entry(key) else {
                    return Err(serde::de::Error::custom("duplicate key in scorecard map"));
                };
                slot.insert(map.next_value()?);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(UniqueKeys(PhantomData))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UsageStatus {
    #[default]
    Complete,
    Partial,
    Unknown,
}

/// Evaluation status of an eval-side `usd_cap` / `--max-usd` ceiling.
///
/// Unknown spend (`estimated_usd == None` without observed spend already exceeding the cap)
/// MUST remain `Unknown` (`usd_cap_exceeded = None`), never coerced to `WithinCap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UsdCapStatus {
    WithinCap,
    Exceeded,
    Unknown,
}

impl UsdCapStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WithinCap => "within-cap",
            Self::Exceeded => "exceeded",
            Self::Unknown => "unknown",
        }
    }
}

/// Evaluate an eval-side `usd_cap` against complete `estimated_usd` and lower-bound `observed_usd`.
///
/// - If `usd_cap` is `None`, returns `(None, None)`.
/// - If complete `estimated_usd > cap` OR partial `observed_usd > cap`, returns `(Some(true), Some(Exceeded))`.
/// - If complete `estimated_usd <= cap`, returns `(Some(false), Some(WithinCap))`.
/// - Otherwise (unknown model or incomplete usage whose observed lower bound has not exceeded `cap`),
///   returns `(None, Some(Unknown))` so unknown spend is never silently treated as within-cap.
pub fn evaluate_usd_cap(
    usd_cap: Option<f64>,
    estimated_usd: Option<f64>,
    observed_usd: Option<f64>,
) -> (Option<bool>, Option<UsdCapStatus>) {
    let Some(cap) = usd_cap else {
        return (None, None);
    };
    if estimated_usd.is_some_and(|u| u > cap) || observed_usd.is_some_and(|u| u > cap) {
        (Some(true), Some(UsdCapStatus::Exceeded))
    } else if estimated_usd.is_some() {
        (Some(false), Some(UsdCapStatus::WithinCap))
    } else {
        (None, Some(UsdCapStatus::Unknown))
    }
}

impl UsageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_counts(missing_usage_count: u64, observed_turns_with_usage: u64) -> Self {
        if missing_usage_count == 0 {
            Self::Complete
        } else if observed_turns_with_usage > 0 {
            Self::Partial
        } else {
            Self::Unknown
        }
    }
}

/// Eval-only locked reference pricing per 1M tokens (USD) for fair relative A/B comparison.
/// Unknown models return `None` so cost stays `unknown` rather than fabricated.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub input_per_million_usd: f64,
    pub cached_input_per_million_usd: f64,
    pub cache_write_per_million_usd: f64,
    pub output_per_million_usd: f64,
}

pub fn eval_model_pricing(model: &str) -> Option<ModelPricing> {
    let normalized = model.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "gpt-5" => Some(ModelPricing {
            input_per_million_usd: 1.25,
            cached_input_per_million_usd: 0.125,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 10.0,
        }),
        "gpt-5-mini" => Some(ModelPricing {
            input_per_million_usd: 0.25,
            cached_input_per_million_usd: 0.025,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 2.0,
        }),
        "gpt-5-nano" => Some(ModelPricing {
            input_per_million_usd: 0.05,
            cached_input_per_million_usd: 0.005,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 0.40,
        }),
        "o3" => Some(ModelPricing {
            input_per_million_usd: 2.0,
            cached_input_per_million_usd: 0.50,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 8.0,
        }),
        "o4-mini" => Some(ModelPricing {
            input_per_million_usd: 1.10,
            cached_input_per_million_usd: 0.275,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 4.40,
        }),
        "gemini-2.5-pro" => Some(ModelPricing {
            input_per_million_usd: 1.25,
            cached_input_per_million_usd: 0.3125,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 10.0,
        }),
        "gemini-2.5-flash" => Some(ModelPricing {
            input_per_million_usd: 0.30,
            cached_input_per_million_usd: 0.075,
            cache_write_per_million_usd: 0.0,
            output_per_million_usd: 2.50,
        }),
        _ => None,
    }
}

/// Compute eval-only estimated USD strictly when usage is complete and the model is in the
/// locked pricing table. Returns `None` ("unknown") whenever usage is incomplete or model is unknown.
pub fn estimate_cost_usd(
    model: Option<&str>,
    prompt_tokens: u64,
    cached_input_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    output_tokens: u64,
    usage_complete: bool,
) -> Option<f64> {
    if !usage_complete {
        return None;
    }
    let pricing = eval_model_pricing(model?)?;
    let cached = cached_input_tokens.unwrap_or(0).min(prompt_tokens);
    let uncached_input = prompt_tokens.saturating_sub(cached);
    let cache_write = cache_write_tokens.unwrap_or(0);
    let usd = ((uncached_input as f64) * pricing.input_per_million_usd
        + (cached as f64) * pricing.cached_input_per_million_usd
        + (cache_write as f64) * pricing.cache_write_per_million_usd
        + (output_tokens as f64) * pricing.output_per_million_usd)
        / 1_000_000.0;
    Some(round6(usd))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffHygiene {
    pub clean_working_tree: bool,
    pub untracked_files: u64,
    pub modified_files: u64,
    pub staged_files: u64,
    pub commit_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RoleAccounting {
    pub role: String,
    #[serde(default)]
    pub turns: u64,
    #[serde(default)]
    pub observed_prompt_tokens: u64,
    #[serde(default)]
    pub observed_output_tokens: u64,
    #[serde(default)]
    pub observed_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_ratio: Option<f64>,
    #[serde(default)]
    pub retry_count: u64,
    #[serde(default)]
    pub missing_usage_count: u64,
    #[serde(default = "default_true")]
    pub usage_complete: bool,
    #[serde(default)]
    pub usage_status: UsageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd: Option<f64>,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default)]
    pub tool_errors: u64,
}

impl RoleAccounting {
    pub fn new(role: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            turns: 0,
            observed_prompt_tokens: 0,
            observed_output_tokens: 0,
            observed_tokens: 0,
            actual_tokens: Some(0),
            cached_input_tokens: None,
            observed_cached_input_tokens: None,
            cache_write_tokens: None,
            observed_cache_write_tokens: None,
            reasoning_tokens: None,
            observed_reasoning_tokens: None,
            cache_hit_ratio: None,
            retry_count: 0,
            missing_usage_count: 0,
            usage_complete: true,
            usage_status: UsageStatus::Complete,
            estimated_usd: None,
            tool_calls: 0,
            tool_errors: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CaseAccounting {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub retry_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub missing_usage_count: u64,
    #[serde(default = "default_true")]
    pub usage_complete: bool,
    #[serde(default)]
    pub usage_status: UsageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_cap: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cap_exceeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_cap: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_cap_exceeded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_cap_status: Option<UsdCapStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_clock_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_cpu_secs: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_hygiene: Option<DiffHygiene>,
    #[serde(
        default,
        deserialize_with = "deserialize_scorecard_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub role_accounting: BTreeMap<String, RoleAccounting>,
}

impl Default for CaseAccounting {
    fn default() -> Self {
        Self {
            trial_index: None,
            model: None,
            cached_input_tokens: None,
            observed_cached_input_tokens: None,
            cache_write_tokens: None,
            observed_cache_write_tokens: None,
            reasoning_tokens: None,
            observed_reasoning_tokens: None,
            cache_hit_ratio: None,
            retry_count: 0,
            missing_usage_count: 0,
            usage_complete: true,
            usage_status: UsageStatus::Complete,
            observed_tokens: None,
            token_cap: None,
            actual_tokens: None,
            capped_tokens: None,
            cap_exceeded: false,
            estimated_usd: None,
            usd_cap: None,
            usd_cap_exceeded: None,
            usd_cap_status: None,
            wall_clock_ms: None,
            container_cpu_secs: None,
            diff_hygiene: None,
            role_accounting: BTreeMap::new(),
        }
    }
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

/// Flattened per-case scorecard entry combining the core v1 `CaseResult` fields with
/// strictly additive eval-only accounting fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseReport {
    #[serde(flatten)]
    pub result: CaseResult,
    #[serde(flatten, default)]
    pub accounting: CaseAccounting,
}

impl CaseReport {
    pub fn from_result(result: CaseResult) -> Self {
        let total = result.total_tokens;
        let dur = result.duration_ms;
        Self {
            result,
            accounting: CaseAccounting {
                observed_tokens: Some(total),
                actual_tokens: Some(total),
                capped_tokens: Some(total),
                wall_clock_ms: Some(dur),
                usage_complete: true,
                usage_status: UsageStatus::Complete,
                ..CaseAccounting::default()
            },
        }
    }

    pub fn is_usage_complete(&self) -> bool {
        self.accounting.usage_complete && self.accounting.missing_usage_count == 0
    }

    pub fn effective_usage_status(&self) -> UsageStatus {
        if self.is_usage_complete() {
            UsageStatus::Complete
        } else if self.effective_observed_tokens() > 0 {
            UsageStatus::Partial
        } else {
            UsageStatus::Unknown
        }
    }

    pub fn effective_observed_tokens(&self) -> u64 {
        self.accounting
            .observed_tokens
            .unwrap_or(self.result.total_tokens)
    }

    pub fn effective_actual_tokens(&self) -> Option<u64> {
        if !self.is_usage_complete() {
            return None;
        }
        Some(
            self.accounting
                .actual_tokens
                .unwrap_or(self.result.total_tokens),
        )
    }

    pub fn effective_capped_tokens(&self) -> Option<u64> {
        let actual = self.effective_actual_tokens()?;
        if let Some(capped) = self.accounting.capped_tokens {
            return Some(capped);
        }
        Some(match self.accounting.token_cap {
            Some(cap) => actual.min(cap),
            None => actual,
        })
    }

    pub fn effective_wall_clock_ms(&self) -> u64 {
        self.accounting
            .wall_clock_ms
            .unwrap_or(self.result.duration_ms)
    }
}

impl From<CaseResult> for CaseReport {
    fn from(value: CaseResult) -> Self {
        Self::from_result(value)
    }
}

impl std::ops::Deref for CaseReport {
    type Target = CaseResult;

    fn deref(&self) -> &Self::Target {
        &self.result
    }
}

impl std::ops::DerefMut for CaseReport {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.result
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_retention: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_overhead: Option<f64>,
    #[serde(deserialize_with = "deserialize_scorecard_map")]
    pub by_suite: BTreeMap<String, SuiteSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trials: Option<usize>,
    #[serde(default)]
    pub observed_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cap_exceeded_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub usd_cap_exceeded_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub usd_cap_unknown_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub retry_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub missing_usage_count: u64,
    #[serde(default = "default_true")]
    pub usage_complete: bool,
    #[serde(default)]
    pub usage_status: UsageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_cap: Option<f64>,
    #[serde(default)]
    pub wall_clock_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_cpu_secs: Option<f64>,
    #[serde(
        default,
        deserialize_with = "deserialize_scorecard_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub role_accounting: BTreeMap<String, RoleAccounting>,
}

pub type EvalSummary = AggregateSummary;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub schema_version: String,
    pub generated_at_epoch_ms: u64,
    pub git_commit: String,
    pub mode: RunMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens_cap: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd_cap: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trials: Option<usize>,
    pub summary: AggregateSummary,
    pub cases: Vec<CaseReport>,
}

impl EvalReport {
    pub fn from_cases(
        generated_at_epoch_ms: u64,
        git_commit: String,
        mode: RunMode,
        model: Option<String>,
        max_tokens_cap: Option<u64>,
        cases: Vec<CaseReport>,
    ) -> Self {
        Self::from_cases_with_options(
            generated_at_epoch_ms,
            git_commit,
            mode,
            model,
            max_tokens_cap,
            None,
            None,
            cases,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_cases_with_options(
        generated_at_epoch_ms: u64,
        git_commit: String,
        mode: RunMode,
        model: Option<String>,
        max_tokens_cap: Option<u64>,
        usd_cap: Option<f64>,
        trials: Option<usize>,
        cases: Vec<CaseReport>,
    ) -> Self {
        let mut summary = compute_summary(&cases);
        summary.usd_cap = usd_cap;
        summary.trials = trials;
        Self {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            generated_at_epoch_ms,
            git_commit,
            mode,
            model,
            max_tokens_cap,
            usd_cap,
            trials,
            summary,
            cases,
        }
    }
}

pub fn compute_summary(cases: &[CaseReport]) -> AggregateSummary {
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
    let observed_tokens: u64 = cases
        .iter()
        .map(CaseReport::effective_observed_tokens)
        .sum();
    let wall_clock_ms: u64 = cases.iter().map(CaseReport::effective_wall_clock_ms).sum();

    let retry_count: u64 = cases.iter().map(|c| c.accounting.retry_count).sum();
    let missing_usage_count: u64 = cases.iter().map(|c| c.accounting.missing_usage_count).sum();
    let usage_complete =
        missing_usage_count == 0 && cases.iter().all(CaseReport::is_usage_complete);
    let usage_status = if usage_complete {
        UsageStatus::Complete
    } else if observed_tokens > 0 {
        UsageStatus::Partial
    } else {
        UsageStatus::Unknown
    };

    let actual_tokens = if usage_complete {
        cases.iter().try_fold(0u64, |acc, c| {
            Some(acc.saturating_add(c.effective_actual_tokens()?))
        })
    } else {
        None
    };

    let capped_tokens = if usage_complete {
        cases.iter().try_fold(0u64, |acc, c| {
            Some(acc.saturating_add(c.effective_capped_tokens()?))
        })
    } else {
        None
    };

    let cap_exceeded_count = cases.iter().filter(|c| c.accounting.cap_exceeded).count();
    let usd_cap_exceeded_count = cases
        .iter()
        .filter(|c| {
            c.accounting.usd_cap_exceeded == Some(true)
                || c.accounting.usd_cap_status == Some(UsdCapStatus::Exceeded)
        })
        .count();
    let usd_cap_unknown_count = cases
        .iter()
        .filter(|c| {
            c.accounting.usd_cap_status == Some(UsdCapStatus::Unknown)
                || (c.accounting.usd_cap.is_some()
                    && c.accounting.usd_cap_status.is_none()
                    && c.accounting.usd_cap_exceeded.is_none()
                    && c.accounting.estimated_usd.is_none())
        })
        .count();

    let sum_observed_opt = |f: fn(&CaseAccounting) -> Option<u64>| -> Option<u64> {
        let mut saw_any = false;
        let mut sum = 0u64;
        for c in cases {
            if let Some(v) = f(&c.accounting) {
                saw_any = true;
                sum = sum.saturating_add(v);
            }
        }
        saw_any.then_some(sum)
    };

    let observed_cached_input_tokens =
        sum_observed_opt(|a| a.observed_cached_input_tokens.or(a.cached_input_tokens));
    let observed_cache_write_tokens =
        sum_observed_opt(|a| a.observed_cache_write_tokens.or(a.cache_write_tokens));
    let observed_reasoning_tokens =
        sum_observed_opt(|a| a.observed_reasoning_tokens.or(a.reasoning_tokens));

    let cached_input_tokens = if usage_complete {
        observed_cached_input_tokens
    } else {
        None
    };
    let cache_write_tokens = if usage_complete {
        observed_cache_write_tokens
    } else {
        None
    };
    let reasoning_tokens = if usage_complete {
        observed_reasoning_tokens
    } else {
        None
    };

    let total_prompt_tokens: u64 = cases.iter().map(|c| c.prompt_tokens).sum();
    let cache_hit_ratio = if usage_complete && total_prompt_tokens > 0 {
        cached_input_tokens
            .map(|cached| round4(((cached as f64) / (total_prompt_tokens as f64)).clamp(0.0, 1.0)))
    } else {
        None
    };

    // Estimated USD stays None ("unknown") if usage is incomplete or any LLM turn case lacks pricing.
    let estimated_usd = if !usage_complete {
        None
    } else {
        let mut any_priced = false;
        let mut missing_price_for_llm_case = false;
        let mut usd_sum = 0.0f64;
        for c in cases {
            if let Some(u) = c.accounting.estimated_usd {
                any_priced = true;
                usd_sum += u;
            } else if c.turns > 0 {
                missing_price_for_llm_case = true;
            }
        }
        if any_priced && !missing_price_for_llm_case {
            Some(round6(usd_sum))
        } else {
            None
        }
    };

    // Container CPU-seconds stays None unless EVERY case provides a real measurement (never fabricate 0.0).
    let container_cpu_secs = if !cases.is_empty()
        && cases
            .iter()
            .all(|c| c.accounting.container_cpu_secs.is_some())
    {
        Some(round4(
            cases
                .iter()
                .filter_map(|c| c.accounting.container_cpu_secs)
                .sum(),
        ))
    } else {
        None
    };

    let role_accounting = aggregate_role_accounting(cases);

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
        let suite_cases: Vec<&CaseReport> = cases.iter().filter(|c| c.suite == suite).collect();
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
        trials: None,
        observed_tokens,
        actual_tokens,
        capped_tokens,
        cap_exceeded_count,
        usd_cap_exceeded_count,
        usd_cap_unknown_count,
        cached_input_tokens,
        observed_cached_input_tokens,
        cache_write_tokens,
        observed_cache_write_tokens,
        reasoning_tokens,
        observed_reasoning_tokens,
        cache_hit_ratio,
        retry_count,
        missing_usage_count,
        usage_complete,
        usage_status,
        estimated_usd,
        usd_cap: None,
        wall_clock_ms,
        container_cpu_secs,
        role_accounting,
    }
}

fn aggregate_role_accounting(cases: &[CaseReport]) -> BTreeMap<String, RoleAccounting> {
    #[derive(Default)]
    struct RoleAcc {
        turns: u64,
        observed_prompt: u64,
        observed_output: u64,
        observed_total: u64,
        observed_cached: Option<u64>,
        observed_cache_write: Option<u64>,
        observed_reasoning: Option<u64>,
        retry_count: u64,
        missing_usage_count: u64,
        all_complete: bool,
        usd_sum: f64,
        any_usd: bool,
        missing_usd_for_turns: bool,
        tool_calls: u64,
        tool_errors: u64,
    }

    let mut accs: BTreeMap<String, RoleAcc> = BTreeMap::new();
    for case in cases {
        for (role_key, ra) in &case.accounting.role_accounting {
            let entry = accs.entry(role_key.clone()).or_insert_with(|| RoleAcc {
                all_complete: true,
                ..RoleAcc::default()
            });
            entry.turns = entry.turns.saturating_add(ra.turns);
            entry.observed_prompt = entry
                .observed_prompt
                .saturating_add(ra.observed_prompt_tokens);
            entry.observed_output = entry
                .observed_output
                .saturating_add(ra.observed_output_tokens);
            entry.observed_total = entry.observed_total.saturating_add(ra.observed_tokens);
            if let Some(v) = ra.observed_cached_input_tokens.or(ra.cached_input_tokens) {
                entry.observed_cached = Some(entry.observed_cached.unwrap_or(0).saturating_add(v));
            }
            if let Some(v) = ra.observed_cache_write_tokens.or(ra.cache_write_tokens) {
                entry.observed_cache_write =
                    Some(entry.observed_cache_write.unwrap_or(0).saturating_add(v));
            }
            if let Some(v) = ra.observed_reasoning_tokens.or(ra.reasoning_tokens) {
                entry.observed_reasoning =
                    Some(entry.observed_reasoning.unwrap_or(0).saturating_add(v));
            }
            entry.retry_count = entry.retry_count.saturating_add(ra.retry_count);
            entry.missing_usage_count = entry
                .missing_usage_count
                .saturating_add(ra.missing_usage_count);
            if !ra.usage_complete || ra.missing_usage_count > 0 {
                entry.all_complete = false;
            }
            if let Some(usd) = ra.estimated_usd {
                entry.any_usd = true;
                entry.usd_sum += usd;
            } else if ra.turns > 0 {
                entry.missing_usd_for_turns = true;
            }
            entry.tool_calls = entry.tool_calls.saturating_add(ra.tool_calls);
            entry.tool_errors = entry.tool_errors.saturating_add(ra.tool_errors);
        }
    }

    let mut out = BTreeMap::new();
    for (role, acc) in accs {
        let usage_complete = acc.all_complete && acc.missing_usage_count == 0;
        let usage_status = if usage_complete {
            UsageStatus::Complete
        } else if acc.observed_total > 0 {
            UsageStatus::Partial
        } else {
            UsageStatus::Unknown
        };
        let actual_tokens = usage_complete.then_some(acc.observed_total);
        let cached_input_tokens = if usage_complete {
            acc.observed_cached
        } else {
            None
        };
        let cache_write_tokens = if usage_complete {
            acc.observed_cache_write
        } else {
            None
        };
        let reasoning_tokens = if usage_complete {
            acc.observed_reasoning
        } else {
            None
        };
        let cache_hit_ratio = if usage_complete && acc.observed_prompt > 0 {
            cached_input_tokens
                .map(|c| round4(((c as f64) / (acc.observed_prompt as f64)).clamp(0.0, 1.0)))
        } else {
            None
        };
        let estimated_usd = if usage_complete && acc.any_usd && !acc.missing_usd_for_turns {
            Some(round6(acc.usd_sum))
        } else {
            None
        };
        out.insert(
            role.clone(),
            RoleAccounting {
                role,
                turns: acc.turns,
                observed_prompt_tokens: acc.observed_prompt,
                observed_output_tokens: acc.observed_output,
                observed_tokens: acc.observed_total,
                actual_tokens,
                cached_input_tokens,
                observed_cached_input_tokens: acc.observed_cached,
                cache_write_tokens,
                observed_cache_write_tokens: acc.observed_cache_write,
                reasoning_tokens,
                observed_reasoning_tokens: acc.observed_reasoning,
                cache_hit_ratio,
                retry_count: acc.retry_count,
                missing_usage_count: acc.missing_usage_count,
                usage_complete,
                usage_status,
                estimated_usd,
                tool_calls: acc.tool_calls,
                tool_errors: acc.tool_errors,
            },
        );
    }
    out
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

pub fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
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
            let spec: CaseSpec =
                toml::from_str(&raw).map_err(|e| format!("parse {}: {e}", case_file.display()))?;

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
            CaseReport::from_result(CaseResult {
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
            }),
            CaseReport::from_result(CaseResult {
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
            }),
        ];
        let summary = compute_summary(&cases);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.pass_at_1, 0.5);
        assert_eq!(summary.harness_friction_rate, 0.25);
        assert_eq!(summary.compaction_retention, Some(0.75));
        assert_eq!(summary.swarm_overhead, Some(0.25));
        assert_eq!(summary.actual_tokens, Some(450));
        assert_eq!(summary.usage_status, UsageStatus::Complete);
        assert!(summary.usage_complete);
        assert_eq!(summary.container_cpu_secs, None);
    }

    #[test]
    fn legacy_v1_eval_report_deserializes_cleanly() {
        let legacy_json = r#"{
            "schema_version": "epsilon-eval-report/v1",
            "generated_at_epoch_ms": 1735000000000,
            "git_commit": "aefada90ab95",
            "mode": "mock",
            "summary": {
                "total": 1,
                "passed": 1,
                "failed": 0,
                "errored": 0,
                "pass_at_1": 1.0,
                "harness_friction_rate": 0.0,
                "total_tokens": 365,
                "median_tokens": 365.0,
                "p95_tokens": 365.0,
                "total_duration_ms": 420,
                "median_duration_ms": 420.0,
                "p95_duration_ms": 420.0,
                "by_suite": {
                    "trajectory": { "total": 1, "passed": 1, "failed": 0, "errored": 0, "pass_at_1": 1.0 }
                }
            },
            "cases": [
                {
                    "id": "traj-08-budget-cap-wake-discipline",
                    "suite": "trajectory",
                    "category": "budget-discipline",
                    "status": "pass",
                    "duration_ms": 420,
                    "turns": 2,
                    "prompt_tokens": 290,
                    "output_tokens": 75,
                    "total_tokens": 365,
                    "tool_calls": 1,
                    "tool_errors": 0,
                    "harness_friction_rate": 0.0
                }
            ]
        }"#;

        let report: EvalReport =
            serde_json::from_str(legacy_json).expect("legacy v1 report must deserialize");
        assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
        assert_eq!(report.cases.len(), 1);
        assert_eq!(report.cases[0].id, "traj-08-budget-cap-wake-discipline");
        assert_eq!(report.cases[0].effective_actual_tokens(), Some(365));
        assert_eq!(report.cases[0].effective_wall_clock_ms(), 420);
        assert!(report.summary.usage_complete);
        assert_eq!(report.summary.container_cpu_secs, None);
    }

    #[test]
    fn scorecard_rejects_duplicate_suite_keys() {
        let failed = r#"{"total":1,"passed":0,"failed":1,"errored":0,"pass_at_1":0.0}"#;
        for entries in duplicate_entries("contract", r#"contr\u0061ct"#, PASSED, failed) {
            let err = parse_scorecard(&entries, "{}", "{}").unwrap_err();
            assert!(err.to_string().contains("duplicate key"), "{err}");
        }
    }

    #[test]
    fn scorecard_rejects_duplicate_summary_and_case_role_keys() {
        let complete = r#"{"role":"worker","actual_tokens":1}"#;
        let partial = r#"{"role":"worker","usage_complete":false,"missing_usage_count":1}"#;
        let suite = format!(r#""contract":{PASSED}"#);
        for entries in duplicate_entries("worker", r#"w\u006frker"#, complete, partial) {
            let roles = format!("{{{entries}}}");
            for (summary, case) in [(roles.as_str(), "{}"), ("{}", roles.as_str())] {
                let err = parse_scorecard(&suite, summary, case).unwrap_err();
                assert!(err.to_string().contains("duplicate key"), "{err}");
            }
        }
    }

    #[test]
    fn scorecard_preserves_distinct_keys_and_flattened_role_accounting() {
        let suite = format!(r#""contract":{PASSED}"#);
        let roles = r#"{"worker":{"role":"worker"},"reviewer":{"role":"reviewer"}}"#;
        let report = parse_scorecard(&suite, roles, roles).unwrap();
        assert_eq!(report.summary.by_suite.len(), 2);
        assert_eq!(report.summary.role_accounting.len(), 2);
        assert_eq!(
            report.cases[0].accounting.role_accounting,
            report.summary.role_accounting
        );
        assert!(report.cases[1].accounting.role_accounting.is_empty());
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(
            json["cases"][0]["role_accounting"]["worker"]["role"],
            "worker"
        );
        assert!(json["cases"][1].get("role_accounting").is_none());
    }

    fn duplicate_entries(key: &str, escaped: &str, current: &str, stale: &str) -> [String; 4] {
        [
            (stale, key, current),
            (current, key, stale),
            (current, key, current),
            (current, escaped, current),
        ]
        .map(|(first, second_key, second)| format!(r#""{key}":{first},"{second_key}":{second}"#))
    }

    const PASSED: &str = r#"{"total":1,"passed":1,"failed":0,"errored":0,"pass_at_1":1.0}"#;

    // Keep repeated members in the raw JSON until EvalReport deserializes them.
    fn parse_scorecard(
        contract: &str,
        summary_roles: &str,
        case_roles: &str,
    ) -> serde_json::Result<EvalReport> {
        serde_json::from_str(&format!(
            r#"{{
            "schema_version":"epsilon-eval-report/v1","generated_at_epoch_ms":1,
            "git_commit":"aaaaaaaaaaaa","mode":"mock",
            "summary":{{
                "total":2,"passed":2,"failed":0,"errored":0,"pass_at_1":1.0,
                "harness_friction_rate":0.0,"total_tokens":2,"median_tokens":1.0,
                "p95_tokens":1.0,"total_duration_ms":2,"median_duration_ms":1.0,"p95_duration_ms":1.0,
                "by_suite":{{"visual":{PASSED},{contract}}},"role_accounting":{summary_roles}
            }},
            "cases":[
                {{"id":"a","suite":"contract","category":"probe","status":"pass",
                  "duration_ms":1,"turns":1,"prompt_tokens":1,"output_tokens":0,"total_tokens":1,
                  "tool_calls":0,"tool_errors":0,"harness_friction_rate":0.0,"role_accounting":{case_roles}}},
                {{"id":"b","suite":"visual","category":"probe","status":"pass",
                  "duration_ms":1,"turns":1,"prompt_tokens":1,"output_tokens":0,"total_tokens":1,
                  "tool_calls":0,"tool_errors":0,"harness_friction_rate":0.0}}
            ]
        }}"#
        ))
    }

    #[test]
    fn missing_usage_keeps_unknown_as_none_and_preserves_observed_partial_counts() {
        let mut partial_case = CaseReport::from_result(CaseResult {
            id: "traj-missing".to_owned(),
            suite: EvalSuite::Trajectory,
            category: "accounting".to_owned(),
            status: CaseStatus::Pass,
            duration_ms: 250,
            turns: 2,
            prompt_tokens: 150,
            output_tokens: 50,
            total_tokens: 200,
            tool_calls: 1,
            tool_errors: 0,
            harness_friction_rate: 0.0,
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: None,
        });
        partial_case.accounting.missing_usage_count = 1;
        partial_case.accounting.usage_complete = false;
        partial_case.accounting.usage_status = UsageStatus::Partial;
        partial_case.accounting.observed_tokens = Some(200);
        partial_case.accounting.actual_tokens = None;
        partial_case.accounting.capped_tokens = None;
        partial_case.accounting.estimated_usd = None;
        partial_case.accounting.observed_cached_input_tokens = Some(80);
        partial_case.accounting.cached_input_tokens = None;
        partial_case.accounting.retry_count = 2;

        let complete_case = CaseReport::from_result(CaseResult {
            id: "traj-complete".to_owned(),
            suite: EvalSuite::Trajectory,
            category: "accounting".to_owned(),
            status: CaseStatus::Pass,
            duration_ms: 150,
            turns: 1,
            prompt_tokens: 100,
            output_tokens: 20,
            total_tokens: 120,
            tool_calls: 0,
            tool_errors: 0,
            harness_friction_rate: 0.0,
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: None,
        });

        let summary = compute_summary(&[partial_case, complete_case]);
        assert!(!summary.usage_complete);
        assert_eq!(summary.usage_status, UsageStatus::Partial);
        assert_eq!(summary.missing_usage_count, 1);
        assert_eq!(summary.observed_tokens, 320);
        assert_eq!(summary.observed_cached_input_tokens, Some(80));
        assert_eq!(summary.actual_tokens, None);
        assert_eq!(summary.capped_tokens, None);
        assert_eq!(summary.cached_input_tokens, None);
        assert_eq!(summary.cache_hit_ratio, None);
        assert_eq!(summary.estimated_usd, None);
        assert_eq!(summary.retry_count, 2);
        assert_eq!(summary.container_cpu_secs, None);
    }

    #[test]
    fn estimate_cost_usd_returns_none_for_unknown_model_or_incomplete_usage() {
        assert!(estimate_cost_usd(Some("gpt-5"), 1000, Some(500), None, 200, true).is_some());
        assert_eq!(
            estimate_cost_usd(Some("gpt-5"), 1000, Some(500), None, 200, false),
            None
        );
        assert_eq!(
            estimate_cost_usd(Some("unknown-model-x"), 1000, Some(500), None, 200, true),
            None
        );
        assert_eq!(estimate_cost_usd(None, 1000, None, None, 200, true), None);
    }

    #[test]
    fn evaluate_usd_cap_tracks_exceeded_within_cap_and_unknown_honestly() {
        assert_eq!(evaluate_usd_cap(None, Some(1.0), Some(1.0)), (None, None));
        assert_eq!(
            evaluate_usd_cap(Some(0.05), Some(0.02), Some(0.02)),
            (Some(false), Some(UsdCapStatus::WithinCap))
        );
        assert_eq!(
            evaluate_usd_cap(Some(0.05), Some(0.06), Some(0.06)),
            (Some(true), Some(UsdCapStatus::Exceeded))
        );
        // Incomplete usage whose observed lower bound already exceeds cap -> Exceeded!
        assert_eq!(
            evaluate_usd_cap(Some(0.05), None, Some(0.07)),
            (Some(true), Some(UsdCapStatus::Exceeded))
        );
        // Incomplete usage whose observed lower bound is under cap -> Unknown, NEVER WithinCap!
        assert_eq!(
            evaluate_usd_cap(Some(0.05), None, Some(0.01)),
            (None, Some(UsdCapStatus::Unknown))
        );
        // Unknown model (no observed or estimated USD) -> Unknown!
        assert_eq!(
            evaluate_usd_cap(Some(0.05), None, None),
            (None, Some(UsdCapStatus::Unknown))
        );
    }

    #[test]
    fn toml_case_spec_parsing_discovers_repo_cases_and_fails_closed() {
        let evals_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../evals");
        let cases = discover_cases(&evals_dir).expect("all repo eval case.toml files parse");
        assert!(!cases.is_empty(), "expected non-empty eval catalog");

        // Fail closed on duplicate keys, unterminated strings, and unclosed table headers.
        assert!(toml::from_str::<CaseSpec>("id = \"a\"\nid = \"b\"\n").is_err());
        assert!(toml::from_str::<CaseSpec>("id = \"unterminated\n").is_err());
        assert!(toml::from_str::<CaseSpec>("[unclosed\nid = \"a\"\n").is_err());
    }
}
