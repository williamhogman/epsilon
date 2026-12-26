//! A/B scorecard comparison engine producing Markdown and JSON diffs between two `eval-report.json` files.
//!
//! Preserves strict equal-budget accounting integrity ("unknown stays unknown"):
//! missing usage telemetry or unmeasured container CPU-s are rendered explicitly as
//! `unknown` and NEVER coerced to `0`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::schema::{
    self, AggregateSummary, CaseReport, CaseStatus, EvalReport, UsageStatus, round4, round6,
};

#[derive(Debug, Clone, Serialize)]
pub struct MetricDelta {
    pub baseline: f64,
    pub candidate: f64,
    pub delta: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OptionalMetricDelta {
    pub baseline: Option<f64>,
    pub candidate: Option<f64>,
    pub delta: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleAccountingDelta {
    pub role: String,
    pub turns: MetricDelta,
    pub observed_tokens: MetricDelta,
    pub actual_tokens: OptionalMetricDelta,
    pub cached_input_tokens: OptionalMetricDelta,
    pub cache_write_tokens: OptionalMetricDelta,
    pub reasoning_tokens: OptionalMetricDelta,
    pub cache_hit_ratio: OptionalMetricDelta,
    pub retry_count: MetricDelta,
    pub missing_usage_count: MetricDelta,
    pub baseline_usage_status: Option<UsageStatus>,
    pub candidate_usage_status: Option<UsageStatus>,
    pub estimated_usd: OptionalMetricDelta,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseDiff {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial_index: Option<usize>,
    pub suite: String,
    pub baseline_status: Option<CaseStatus>,
    pub candidate_status: Option<CaseStatus>,
    pub token_delta: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_token_delta: Option<i64>,
    pub duration_ms_delta: i64,
    pub baseline_usage_complete: Option<bool>,
    pub candidate_usage_complete: Option<bool>,
    pub classification: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareReport {
    pub baseline_commit: String,
    pub candidate_commit: String,
    pub pass_at_1: MetricDelta,
    pub harness_friction_rate: MetricDelta,
    pub median_tokens: MetricDelta,
    pub p95_tokens: MetricDelta,
    pub median_duration_ms: MetricDelta,
    pub p95_duration_ms: MetricDelta,
    pub compaction_retention: OptionalMetricDelta,
    pub swarm_overhead: OptionalMetricDelta,
    pub baseline_usage_complete: bool,
    pub candidate_usage_complete: bool,
    pub baseline_usage_status: UsageStatus,
    pub candidate_usage_status: UsageStatus,
    pub missing_usage_count: MetricDelta,
    pub observed_tokens: MetricDelta,
    pub actual_tokens: OptionalMetricDelta,
    pub capped_tokens: OptionalMetricDelta,
    pub cap_exceeded_count: MetricDelta,
    pub usd_cap_exceeded_count: MetricDelta,
    pub usd_cap_unknown_count: MetricDelta,
    pub cached_input_tokens: OptionalMetricDelta,
    pub cache_write_tokens: OptionalMetricDelta,
    pub reasoning_tokens: OptionalMetricDelta,
    pub cache_hit_ratio: OptionalMetricDelta,
    pub retry_count: MetricDelta,
    pub estimated_usd: OptionalMetricDelta,
    pub wall_clock_ms: MetricDelta,
    pub container_cpu_secs: OptionalMetricDelta,
    pub role_deltas: BTreeMap<String, RoleAccountingDelta>,
    pub regressions: Vec<CaseDiff>,
    pub improvements: Vec<CaseDiff>,
    pub added: Vec<CaseDiff>,
    pub removed: Vec<CaseDiff>,
    pub unchanged_count: usize,
}

fn case_key(case: &CaseReport) -> (&str, Option<usize>) {
    (&case.id, case.accounting.trial_index)
}

// Recount only outcomes. Recomputing the full summary would also sum untrusted
// accounting fields that may be absent from older v1 reports.
#[derive(Default)]
struct OutcomeCounts {
    passed: usize,
    failed: usize,
    errored: usize,
}

impl OutcomeCounts {
    fn record(&mut self, status: CaseStatus) {
        match status {
            CaseStatus::Pass => self.passed += 1,
            CaseStatus::Fail => self.failed += 1,
            CaseStatus::Error => self.errored += 1,
        }
    }

    fn mismatch(
        &self,
        total: usize,
        passed: usize,
        failed: usize,
        errored: usize,
        pass_at_1: f64,
    ) -> Option<&'static str> {
        let rows = self.passed + self.failed + self.errored;
        for (field, reported, actual) in [
            ("total", total, rows),
            ("passed", passed, self.passed),
            ("failed", failed, self.failed),
            ("errored", errored, self.errored),
        ] {
            if reported != actual {
                return Some(field);
            }
        }
        let rate = if rows == 0 {
            0.0
        } else {
            round4(self.passed as f64 / rows as f64)
        };
        (pass_at_1 != rate).then_some("pass_at_1")
    }
}

// Older v1 reports default an omitted status to Complete. Honor any explicit
// incomplete status, otherwise use the writer's rule for missing telemetry.
fn usage_status(status: UsageStatus, complete: bool, missing: u64, observed: u64) -> UsageStatus {
    if status != UsageStatus::Complete || (complete && missing == 0) {
        status
    } else if observed > 0 {
        UsageStatus::Partial
    } else {
        UsageStatus::Unknown
    }
}

fn summary_usage(s: &AggregateSummary) -> (u64, UsageStatus) {
    let observed = if s.observed_tokens > 0 {
        s.observed_tokens
    } else {
        s.total_tokens
    };
    let status = usage_status(
        s.usage_status,
        s.usage_complete,
        s.missing_usage_count,
        observed,
    );
    (observed, status)
}

fn role_usage_status(r: &schema::RoleAccounting) -> UsageStatus {
    usage_status(
        r.usage_status,
        r.usage_complete,
        r.missing_usage_count,
        r.observed_tokens,
    )
}

fn case_actual_tokens(case: &CaseReport) -> Option<u64> {
    case.effective_actual_tokens()
        .filter(|_| case.accounting.usage_status == UsageStatus::Complete)
}

fn validate_usage(side: &str, report: &EvalReport) -> Result<(), String> {
    let invalid = |scope: &str| {
        format!("invalid {side} report: known totals conflict with incomplete usage in {scope}")
    };
    let s = &report.summary;
    let summary_complete = summary_usage(s).1 == UsageStatus::Complete;
    if !summary_complete
        && (s.actual_tokens.is_some()
            || s.capped_tokens.is_some()
            || s.estimated_usd.is_some()
            || s.cached_input_tokens.is_some()
            || s.cache_write_tokens.is_some()
            || s.reasoning_tokens.is_some()
            || s.cache_hit_ratio.is_some())
    {
        return Err(invalid("summary"));
    }

    // Missing usage propagates to the enclosing aggregate and the matching
    // role across cases. Other roles can still have complete telemetry.
    let invalid_role = |r: &schema::RoleAccounting, aggregate_complete: bool| {
        role_usage_status(r) != UsageStatus::Complete
            && (aggregate_complete
                || r.actual_tokens.is_some()
                || r.estimated_usd.is_some()
                || r.cached_input_tokens.is_some()
                || r.cache_write_tokens.is_some()
                || r.reasoning_tokens.is_some()
                || r.cache_hit_ratio.is_some())
    };
    if s.role_accounting
        .values()
        .any(|r| invalid_role(r, summary_complete))
    {
        return Err(invalid("summary.role_accounting"));
    }
    for case in &report.cases {
        let a = &case.accounting;
        let case_complete = case_actual_tokens(case).is_some();
        if !case_complete
            && (summary_complete
                || a.actual_tokens.is_some()
                || a.capped_tokens.is_some()
                || a.estimated_usd.is_some()
                || a.cached_input_tokens.is_some()
                || a.cache_write_tokens.is_some()
                || a.reasoning_tokens.is_some()
                || a.cache_hit_ratio.is_some())
        {
            return Err(invalid("case"));
        }
        for (name, role) in &a.role_accounting {
            let role_complete = s
                .role_accounting
                .get(name)
                .is_some_and(|r| role_usage_status(r) == UsageStatus::Complete);
            if invalid_role(role, case_complete || role_complete) {
                return Err(invalid("case.role_accounting"));
            }
        }
    }
    Ok(())
}

fn validate_outcomes(side: &str, report: &EvalReport) -> Result<(), String> {
    let mut all = OutcomeCounts::default();
    let mut by_suite = BTreeMap::<_, OutcomeCounts>::new();
    for case in &report.cases {
        all.record(case.status);
        by_suite
            .entry(case.suite.as_str())
            .or_default()
            .record(case.status);
    }
    let s = &report.summary;
    if let Some(field) = all.mismatch(s.total, s.passed, s.failed, s.errored, s.pass_at_1) {
        return Err(format!(
            "invalid {side} report: summary.{field} disagrees with cases"
        ));
    }
    for (name, counts) in &by_suite {
        let Some(suite) = s.by_suite.get(*name) else {
            return Err(format!(
                "invalid {side} report: missing summary.by_suite.{name}"
            ));
        };
        if let Some(field) = counts.mismatch(
            suite.total,
            suite.passed,
            suite.failed,
            suite.errored,
            suite.pass_at_1,
        ) {
            return Err(format!(
                "invalid {side} report: summary.by_suite.{name}.{field} disagrees with cases"
            ));
        }
    }
    if by_suite.len() != s.by_suite.len() {
        return Err(format!(
            "invalid {side} report: summary.by_suite includes a suite without cases"
        ));
    }
    Ok(())
}

fn validate_declared_trials(
    side: &str,
    report: &EvalReport,
    keys: &BTreeSet<(&str, Option<usize>)>,
) -> Result<(), String> {
    let Some(trials) = report.trials.or(report.summary.trials) else {
        return Ok(()); // Legacy v1 keys need not form a complete series.
    };
    if trials == 0 {
        return Err(format!("invalid {side} report: trials must be positive"));
    }
    if report.summary.trials.is_some_and(|n| n != trials) {
        return Err(format!(
            "invalid {side} report: trials and summary.trials disagree"
        ));
    }

    // Unique keys are grouped by id. Count only supplied rows, even for usize::MAX.
    let mut keys = keys.iter().copied().peekable();
    while let Some(&(id, _)) = keys.peek() {
        let mut rows = 0;
        while let Some((_, index)) = keys.next_if(|&(next, _)| next == id) {
            rows += 1;
            let valid = match index {
                Some(i) => (1..=trials).contains(&i),
                None => trials == 1,
            };
            if !valid {
                return Err(format!(
                    "invalid {side} report: missing or out-of-range trial_index for trials={trials}"
                ));
            }
        }
        if rows != trials {
            return Err(format!(
                "invalid {side} report: per-case row count {rows} disagrees with trials={trials}"
            ));
        }
    }
    Ok(())
}

/// Reject duplicate keys, inconsistent outcomes and invalid declared trials before grading.
/// Returns an error if an emitted case delta is outside the range of `i64`.
pub fn try_compare_reports(base: &EvalReport, cand: &EvalReport) -> Result<CompareReport, String> {
    let mut trial_check = Ok(());
    for (side, report) in [("baseline", base), ("candidate", cand)] {
        let mut seen = BTreeSet::new();
        for (id, trial) in report.cases.iter().map(case_key) {
            if !seen.insert((id, trial)) {
                let index = trial.map_or_else(|| "none".to_owned(), |i| i.to_string());
                return Err(format!(
                    "invalid {side} report: duplicate case id {id:?} (trial_index={index})"
                ));
            }
        }
        // Reuse each key set but preserve duplicate and outcome error precedence.
        trial_check = trial_check.and_then(|()| validate_declared_trials(side, report, &seen));
    }
    validate_outcomes("baseline", base)?;
    validate_outcomes("candidate", cand)?;
    trial_check?;
    validate_usage("baseline", base)?;
    validate_usage("candidate", cand)?;
    build_comparison(base, cand)
}

/// Compare reports with unique `(id, trial_index)` pairs and consistent outcome
/// summaries. Use [`try_compare_reports`] for unvalidated scorecards.
///
/// # Panics
///
/// Panics if an emitted case delta does not fit in `i64`.
pub fn compare_reports(base: &EvalReport, cand: &EvalReport) -> CompareReport {
    build_comparison(base, cand).expect("case deltas must fit in i64")
}

fn case_diff(
    base: Option<&CaseReport>,
    cand: Option<&CaseReport>,
    classification: &str,
) -> Result<CaseDiff, String> {
    let case = cand
        .or(base)
        .ok_or("case diff requires at least one case")?;
    let (id, trial_index) = case_key(case);
    let checked_delta = |field: &str, from: u64, to: u64| {
        i64::try_from(i128::from(to) - i128::from(from)).map_err(|_| {
            let index = trial_index.map_or_else(|| "none".to_owned(), |i| i.to_string());
            format!(
                "cannot compare case {id:?} (trial_index={index}): {field} is outside the i64 range"
            )
        })
    };

    // An absent case contributes zero. Missing usage on a present case stays unknown.
    let b_actual = base.map_or(Some(0), case_actual_tokens);
    let c_actual = cand.map_or(Some(0), case_actual_tokens);
    Ok(CaseDiff {
        id: id.to_owned(),
        trial_index,
        suite: case.suite.as_str().to_owned(),
        baseline_status: base.map(|c| c.status),
        candidate_status: cand.map(|c| c.status),
        token_delta: checked_delta(
            "token_delta",
            base.map_or(0, CaseReport::effective_observed_tokens),
            cand.map_or(0, CaseReport::effective_observed_tokens),
        )?,
        actual_token_delta: match (b_actual, c_actual) {
            (Some(b), Some(c)) => Some(checked_delta("actual_token_delta", b, c)?),
            _ => None,
        },
        duration_ms_delta: checked_delta(
            "duration_ms_delta",
            base.map_or(0, CaseReport::effective_wall_clock_ms),
            cand.map_or(0, CaseReport::effective_wall_clock_ms),
        )?,
        baseline_usage_complete: base.map(|_| b_actual.is_some()),
        candidate_usage_complete: cand.map(|_| c_actual.is_some()),
        classification: classification.to_owned(),
    })
}

fn build_comparison(base: &EvalReport, cand: &EvalReport) -> Result<CompareReport, String> {
    let base_map: BTreeMap<_, _> = base.cases.iter().map(|c| (case_key(c), c)).collect();
    let cand_map: BTreeMap<_, _> = cand.cases.iter().map(|c| (case_key(c), c)).collect();

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged_count = 0usize;

    for (key, &b) in &base_map {
        match cand_map.get(key).copied() {
            Some(c) if b.status == CaseStatus::Pass && c.status != CaseStatus::Pass => {
                regressions.push(case_diff(Some(b), Some(c), "regression")?);
            }
            Some(c) if b.status != CaseStatus::Pass && c.status == CaseStatus::Pass => {
                improvements.push(case_diff(Some(b), Some(c), "improvement")?);
            }
            Some(_) => unchanged_count += 1,
            None => removed.push(case_diff(Some(b), None, "removed")?),
        }
    }

    for (key, &c) in &cand_map {
        if !base_map.contains_key(key) {
            added.push(case_diff(None, Some(c), "added")?);
        }
    }

    let (base_observed, base_status) = summary_usage(&base.summary);
    let (cand_observed, cand_status) = summary_usage(&cand.summary);
    let base_complete = base_status == UsageStatus::Complete;
    let cand_complete = cand_status == UsageStatus::Complete;
    let base_actual = if base_complete {
        Some(
            base.summary
                .actual_tokens
                .unwrap_or(base.summary.total_tokens) as f64,
        )
    } else {
        None
    };
    let cand_actual = if cand_complete {
        Some(
            cand.summary
                .actual_tokens
                .unwrap_or(cand.summary.total_tokens) as f64,
        )
    } else {
        None
    };
    let base_capped = if base_complete {
        base.summary
            .capped_tokens
            .or(base.summary.actual_tokens)
            .map(|v| v as f64)
    } else {
        None
    };
    let cand_capped = if cand_complete {
        cand.summary
            .capped_tokens
            .or(cand.summary.actual_tokens)
            .map(|v| v as f64)
    } else {
        None
    };
    let base_wall = if base.summary.wall_clock_ms > 0 || base.summary.total_duration_ms == 0 {
        base.summary.wall_clock_ms
    } else {
        base.summary.total_duration_ms
    };
    let cand_wall = if cand.summary.wall_clock_ms > 0 || cand.summary.total_duration_ms == 0 {
        cand.summary.wall_clock_ms
    } else {
        cand.summary.total_duration_ms
    };

    let mut role_names: BTreeSet<&str> = BTreeSet::new();
    for k in base.summary.role_accounting.keys() {
        role_names.insert(k.as_str());
    }
    for k in cand.summary.role_accounting.keys() {
        role_names.insert(k.as_str());
    }
    let mut role_deltas = BTreeMap::new();
    for role in role_names {
        let br = base.summary.role_accounting.get(role);
        let cr = cand.summary.role_accounting.get(role);
        role_deltas.insert(
            role.to_owned(),
            RoleAccountingDelta {
                role: role.to_owned(),
                turns: delta(
                    br.map_or(0.0, |r| r.turns as f64),
                    cr.map_or(0.0, |r| r.turns as f64),
                ),
                observed_tokens: delta(
                    br.map_or(0.0, |r| r.observed_tokens as f64),
                    cr.map_or(0.0, |r| r.observed_tokens as f64),
                ),
                actual_tokens: opt_delta(
                    br.and_then(|r| r.actual_tokens.map(|v| v as f64)),
                    cr.and_then(|r| r.actual_tokens.map(|v| v as f64)),
                ),
                cached_input_tokens: opt_delta(
                    br.and_then(|r| r.cached_input_tokens.map(|v| v as f64)),
                    cr.and_then(|r| r.cached_input_tokens.map(|v| v as f64)),
                ),
                cache_write_tokens: opt_delta(
                    br.and_then(|r| r.cache_write_tokens.map(|v| v as f64)),
                    cr.and_then(|r| r.cache_write_tokens.map(|v| v as f64)),
                ),
                reasoning_tokens: opt_delta(
                    br.and_then(|r| r.reasoning_tokens.map(|v| v as f64)),
                    cr.and_then(|r| r.reasoning_tokens.map(|v| v as f64)),
                ),
                cache_hit_ratio: opt_delta(
                    br.and_then(|r| r.cache_hit_ratio),
                    cr.and_then(|r| r.cache_hit_ratio),
                ),
                retry_count: delta(
                    br.map_or(0.0, |r| r.retry_count as f64),
                    cr.map_or(0.0, |r| r.retry_count as f64),
                ),
                missing_usage_count: delta(
                    br.map_or(0.0, |r| r.missing_usage_count as f64),
                    cr.map_or(0.0, |r| r.missing_usage_count as f64),
                ),
                baseline_usage_status: br.map(role_usage_status),
                candidate_usage_status: cr.map(role_usage_status),
                estimated_usd: opt_delta_usd(
                    br.and_then(|r| r.estimated_usd),
                    cr.and_then(|r| r.estimated_usd),
                ),
            },
        );
    }

    Ok(CompareReport {
        baseline_commit: base.git_commit.clone(),
        candidate_commit: cand.git_commit.clone(),
        pass_at_1: delta(base.summary.pass_at_1, cand.summary.pass_at_1),
        harness_friction_rate: delta(
            base.summary.harness_friction_rate,
            cand.summary.harness_friction_rate,
        ),
        median_tokens: delta(base.summary.median_tokens, cand.summary.median_tokens),
        p95_tokens: delta(base.summary.p95_tokens, cand.summary.p95_tokens),
        median_duration_ms: delta(
            base.summary.median_duration_ms,
            cand.summary.median_duration_ms,
        ),
        p95_duration_ms: delta(base.summary.p95_duration_ms, cand.summary.p95_duration_ms),
        compaction_retention: opt_delta(
            base.summary.compaction_retention,
            cand.summary.compaction_retention,
        ),
        swarm_overhead: opt_delta(base.summary.swarm_overhead, cand.summary.swarm_overhead),
        baseline_usage_complete: base_complete,
        candidate_usage_complete: cand_complete,
        baseline_usage_status: base_status,
        candidate_usage_status: cand_status,
        missing_usage_count: delta(
            base.summary.missing_usage_count as f64,
            cand.summary.missing_usage_count as f64,
        ),
        observed_tokens: delta(base_observed as f64, cand_observed as f64),
        actual_tokens: opt_delta(base_actual, cand_actual),
        capped_tokens: opt_delta(base_capped, cand_capped),
        cap_exceeded_count: delta(
            base.summary.cap_exceeded_count as f64,
            cand.summary.cap_exceeded_count as f64,
        ),
        usd_cap_exceeded_count: delta(
            base.summary.usd_cap_exceeded_count as f64,
            cand.summary.usd_cap_exceeded_count as f64,
        ),
        usd_cap_unknown_count: delta(
            base.summary.usd_cap_unknown_count as f64,
            cand.summary.usd_cap_unknown_count as f64,
        ),
        cached_input_tokens: opt_delta(
            base.summary.cached_input_tokens.map(|v| v as f64),
            cand.summary.cached_input_tokens.map(|v| v as f64),
        ),
        cache_write_tokens: opt_delta(
            base.summary.cache_write_tokens.map(|v| v as f64),
            cand.summary.cache_write_tokens.map(|v| v as f64),
        ),
        reasoning_tokens: opt_delta(
            base.summary.reasoning_tokens.map(|v| v as f64),
            cand.summary.reasoning_tokens.map(|v| v as f64),
        ),
        cache_hit_ratio: opt_delta(base.summary.cache_hit_ratio, cand.summary.cache_hit_ratio),
        retry_count: delta(
            base.summary.retry_count as f64,
            cand.summary.retry_count as f64,
        ),
        estimated_usd: opt_delta_usd(base.summary.estimated_usd, cand.summary.estimated_usd),
        wall_clock_ms: delta(base_wall as f64, cand_wall as f64),
        container_cpu_secs: opt_delta(
            base.summary.container_cpu_secs,
            cand.summary.container_cpu_secs,
        ),
        role_deltas,
        regressions,
        improvements,
        added,
        removed,
        unchanged_count,
    })
}

pub fn render_compare_markdown(diff: &CompareReport) -> String {
    let mut out = String::new();
    out.push_str("# Epsilon Harness Eval A/B Scorecard Diff\n\n");
    out.push_str(&format!(
        "- Baseline commit: `{}` (usage: `{}`)\n- Candidate commit: `{}` (usage: `{}`)\n",
        diff.baseline_commit,
        diff.baseline_usage_status.as_str(),
        diff.candidate_commit,
        diff.candidate_usage_status.as_str(),
    ));
    if !diff.baseline_usage_complete || !diff.candidate_usage_complete {
        out.push_str(&format!(
            "- **Usage Integrity Notice:** missing usage telemetry detected (baseline missing={}, candidate missing={}); unknown totals and costs are marked `unknown` and NEVER treated as `0`.\n",
            diff.missing_usage_count.baseline as u64,
            diff.missing_usage_count.candidate as u64,
        ));
    }
    if diff.usd_cap_unknown_count.baseline > 0.0 || diff.usd_cap_unknown_count.candidate > 0.0 {
        out.push_str(&format!(
            "- **USD Cap Verification Notice:** case(s) with a configured `usd_cap` had unknown `estimated_usd` (baseline unknown={}, candidate unknown={}); unknown spend is NEVER treated as within-cap. Note: `--max-usd` / `usd_cap` is an eval-side accounting/post-turn ceiling; hard daemon runtime enforcement requires `--max-tokens`.\n",
            diff.usd_cap_unknown_count.baseline as u64,
            diff.usd_cap_unknown_count.candidate as u64,
        ));
    }
    out.push('\n');

    out.push_str("| Metric | Baseline | Candidate | Delta |\n");
    out.push_str("| --- | ---: | ---: | ---: |\n");
    out.push_str(&format!(
        "| pass@1 | {:.1}% | {:.1}% | {:+.1}% |\n",
        diff.pass_at_1.baseline * 100.0,
        diff.pass_at_1.candidate * 100.0,
        diff.pass_at_1.delta * 100.0
    ));
    out.push_str(&format!(
        "| Harness Friction Rate | {:.1}% | {:.1}% | {:+.1}% |\n",
        diff.harness_friction_rate.baseline * 100.0,
        diff.harness_friction_rate.candidate * 100.0,
        diff.harness_friction_rate.delta * 100.0
    ));
    out.push_str(&format!(
        "| Median Tokens | {:.1} | {:.1} | {:+.1} |\n",
        diff.median_tokens.baseline, diff.median_tokens.candidate, diff.median_tokens.delta
    ));
    out.push_str(&format!(
        "| p95 Tokens | {:.1} | {:.1} | {:+.1} |\n",
        diff.p95_tokens.baseline, diff.p95_tokens.candidate, diff.p95_tokens.delta
    ));
    out.push_str(&format!(
        "| Median Wall Time (ms) | {:.1} | {:.1} | {:+.1} |\n",
        diff.median_duration_ms.baseline,
        diff.median_duration_ms.candidate,
        diff.median_duration_ms.delta
    ));
    out.push_str(&format!(
        "| p95 Wall Time (ms) | {:.1} | {:.1} | {:+.1} |\n",
        diff.p95_duration_ms.baseline, diff.p95_duration_ms.candidate, diff.p95_duration_ms.delta
    ));
    out.push_str(&format!(
        "| Compaction Retention | {} | {} | {} |\n",
        fmt_opt_pct(diff.compaction_retention.baseline),
        fmt_opt_pct(diff.compaction_retention.candidate),
        fmt_opt_pct_delta(diff.compaction_retention.delta),
    ));
    out.push_str(&format!(
        "| Swarm Overhead | {} | {} | {} |\n",
        fmt_opt_pct(diff.swarm_overhead.baseline),
        fmt_opt_pct(diff.swarm_overhead.candidate),
        fmt_opt_pct_delta(diff.swarm_overhead.delta),
    ));

    out.push_str("\n## Equal-Budget & Fair Accounting\n\n");
    out.push_str("_Scope note: `--max-usd` / `usd_cap` is an eval-side accounting/post-turn ceiling (never a daemon mid-stream hard dollar cutoff); hard runtime enforcement requires `--max-tokens`._\n\n");
    out.push_str("| Accounting Metric | Baseline | Candidate | Delta |\n");
    out.push_str("| --- | ---: | ---: | ---: |\n");
    out.push_str(&format!(
        "| Usage Completeness | {} (missing={}) | {} (missing={}) | {:+} |\n",
        diff.baseline_usage_status.as_str(),
        diff.missing_usage_count.baseline as u64,
        diff.candidate_usage_status.as_str(),
        diff.missing_usage_count.candidate as u64,
        diff.missing_usage_count.delta as i64,
    ));
    out.push_str(&format!(
        "| Actual Tokens | {} | {} | {} |\n",
        fmt_opt_int(diff.actual_tokens.baseline),
        fmt_opt_int(diff.actual_tokens.candidate),
        fmt_opt_int_delta(diff.actual_tokens.delta),
    ));
    out.push_str(&format!(
        "| Capped Tokens | {} | {} | {} |\n",
        fmt_opt_int(diff.capped_tokens.baseline),
        fmt_opt_int(diff.capped_tokens.candidate),
        fmt_opt_int_delta(diff.capped_tokens.delta),
    ));
    out.push_str(&format!(
        "| Observed Tokens (incl. partial) | {} | {} | {:+} |\n",
        diff.observed_tokens.baseline as u64,
        diff.observed_tokens.candidate as u64,
        diff.observed_tokens.delta as i64,
    ));
    out.push_str(&format!(
        "| Cap Exceeded Cases (Token or USD) | {} | {} | {:+} |\n",
        diff.cap_exceeded_count.baseline as u64,
        diff.cap_exceeded_count.candidate as u64,
        diff.cap_exceeded_count.delta as i64,
    ));
    out.push_str(&format!(
        "| USD Cap Exceeded Cases | {} | {} | {:+} |\n",
        diff.usd_cap_exceeded_count.baseline as u64,
        diff.usd_cap_exceeded_count.candidate as u64,
        diff.usd_cap_exceeded_count.delta as i64,
    ));
    out.push_str(&format!(
        "| USD Cap Unknown Cases | {} | {} | {:+} |\n",
        diff.usd_cap_unknown_count.baseline as u64,
        diff.usd_cap_unknown_count.candidate as u64,
        diff.usd_cap_unknown_count.delta as i64,
    ));
    out.push_str(&format!(
        "| Estimated USD | {} | {} | {} |\n",
        fmt_opt_usd(diff.estimated_usd.baseline),
        fmt_opt_usd(diff.estimated_usd.candidate),
        fmt_opt_usd_delta(diff.estimated_usd.delta),
    ));
    out.push_str(&format!(
        "| Cached Input Tokens | {} | {} | {} |\n",
        fmt_opt_int(diff.cached_input_tokens.baseline),
        fmt_opt_int(diff.cached_input_tokens.candidate),
        fmt_opt_int_delta(diff.cached_input_tokens.delta),
    ));
    out.push_str(&format!(
        "| Cache Write Tokens | {} | {} | {} |\n",
        fmt_opt_int(diff.cache_write_tokens.baseline),
        fmt_opt_int(diff.cache_write_tokens.candidate),
        fmt_opt_int_delta(diff.cache_write_tokens.delta),
    ));
    out.push_str(&format!(
        "| Reasoning Tokens | {} | {} | {} |\n",
        fmt_opt_int(diff.reasoning_tokens.baseline),
        fmt_opt_int(diff.reasoning_tokens.candidate),
        fmt_opt_int_delta(diff.reasoning_tokens.delta),
    ));
    out.push_str(&format!(
        "| Cache Hit Ratio | {} | {} | {} |\n",
        fmt_opt_pct_or_unknown(diff.cache_hit_ratio.baseline),
        fmt_opt_pct_or_unknown(diff.cache_hit_ratio.candidate),
        fmt_opt_pct_delta_or_unknown(diff.cache_hit_ratio.delta),
    ));
    out.push_str(&format!(
        "| Retries | {} | {} | {:+} |\n",
        diff.retry_count.baseline as u64,
        diff.retry_count.candidate as u64,
        diff.retry_count.delta as i64,
    ));
    out.push_str(&format!(
        "| Wall Clock (ms) | {} | {} | {:+} |\n",
        diff.wall_clock_ms.baseline as u64,
        diff.wall_clock_ms.candidate as u64,
        diff.wall_clock_ms.delta as i64,
    ));
    out.push_str(&format!(
        "| Container CPU (s) | {} | {} | {} |\n",
        fmt_opt_f2(diff.container_cpu_secs.baseline),
        fmt_opt_f2(diff.container_cpu_secs.candidate),
        fmt_opt_f2_delta(diff.container_cpu_secs.delta),
    ));

    if !diff.role_deltas.is_empty() {
        out.push_str("\n## Per-Role Accounting Breakdown\n\n");
        out.push_str("| Role | Actual Tokens (Base -> Cand) | Cached Read (Base -> Cand) | Cache Write (Base -> Cand) | Retries (Base -> Cand) | Usage Status | Estimated USD (Base -> Cand) |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: | --- | ---: |\n");
        for rd in diff.role_deltas.values() {
            let status_pair = format!(
                "{} -> {}",
                rd.baseline_usage_status.map_or("n/a", UsageStatus::as_str),
                rd.candidate_usage_status.map_or("n/a", UsageStatus::as_str),
            );
            out.push_str(&format!(
                "| `{}` | {} -> {} | {} -> {} | {} -> {} | {} -> {} | {} | {} -> {} |\n",
                rd.role,
                fmt_role_opt_int(rd.baseline_usage_status, rd.actual_tokens.baseline),
                fmt_role_opt_int(rd.candidate_usage_status, rd.actual_tokens.candidate),
                fmt_role_opt_int(rd.baseline_usage_status, rd.cached_input_tokens.baseline),
                fmt_role_opt_int(rd.candidate_usage_status, rd.cached_input_tokens.candidate),
                fmt_role_opt_int(rd.baseline_usage_status, rd.cache_write_tokens.baseline),
                fmt_role_opt_int(rd.candidate_usage_status, rd.cache_write_tokens.candidate),
                rd.retry_count.baseline as u64,
                rd.retry_count.candidate as u64,
                status_pair,
                fmt_role_opt_usd(rd.baseline_usage_status, rd.estimated_usd.baseline),
                fmt_role_opt_usd(rd.candidate_usage_status, rd.estimated_usd.candidate),
            ));
        }
    }

    out.push_str("\n## Per-Case Changes\n\n");
    if diff.regressions.is_empty()
        && diff.improvements.is_empty()
        && diff.added.is_empty()
        && diff.removed.is_empty()
    {
        out.push_str(&format!(
            "Both reports agree on which of the {} shared case(s) passed.\n",
            diff.unchanged_count
        ));
    } else {
        out.push_str("| Case | Suite | Change | Actual Tokens Delta | Wall Time Delta (ms) |\n");
        out.push_str("| --- | --- | --- | ---: | ---: |\n");
        for item in diff
            .regressions
            .iter()
            .chain(&diff.improvements)
            .chain(&diff.added)
            .chain(&diff.removed)
        {
            let change = match (item.baseline_status, item.candidate_status) {
                (Some(b), Some(c)) => format!(
                    "{} ({} -> {})",
                    item.classification.to_uppercase(),
                    b.as_str(),
                    c.as_str()
                ),
                (None, Some(c)) => format!("ADDED ({})", c.as_str()),
                (Some(b), None) => format!("REMOVED (was {})", b.as_str()),
                (None, None) => item.classification.clone(),
            };
            let label = match item.trial_index {
                Some(t) => format!("{}#t{}", item.id, t),
                None => item.id.clone(),
            };
            let tok_cell = match item.actual_token_delta {
                Some(d) => format!("{d:+}"),
                None => format!("unknown (obs {:+})", item.token_delta),
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {:+} |\n",
                label, item.suite, change, tok_cell, item.duration_ms_delta
            ));
        }
        out.push_str(&format!(
            "\nUnchanged cases: {} | Regressions: {} | Improvements: {}\n",
            diff.unchanged_count,
            diff.regressions.len(),
            diff.improvements.len()
        ));
    }
    out
}

fn delta(baseline: f64, candidate: f64) -> MetricDelta {
    MetricDelta {
        baseline: round4(baseline),
        candidate: round4(candidate),
        delta: round4(candidate - baseline),
    }
}

fn opt_delta(baseline: Option<f64>, candidate: Option<f64>) -> OptionalMetricDelta {
    let d = match (baseline, candidate) {
        (Some(b), Some(c)) => Some(round4(c - b)),
        _ => None,
    };
    OptionalMetricDelta {
        baseline: baseline.map(round4),
        candidate: candidate.map(round4),
        delta: d,
    }
}

fn opt_delta_usd(baseline: Option<f64>, candidate: Option<f64>) -> OptionalMetricDelta {
    let d = match (baseline, candidate) {
        (Some(b), Some(c)) => Some(round6(c - b)),
        _ => None,
    };
    OptionalMetricDelta {
        baseline: baseline.map(round6),
        candidate: candidate.map(round6),
        delta: d,
    }
}

fn fmt_opt_pct(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{:.1}%", x * 100.0),
        None => "n/a".to_owned(),
    }
}

fn fmt_opt_pct_delta(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{:+.1}%", x * 100.0),
        None => "n/a".to_owned(),
    }
}

fn fmt_opt_pct_or_unknown(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{:.1}%", x * 100.0),
        None => "unknown".to_owned(),
    }
}

fn fmt_opt_pct_delta_or_unknown(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{:+.1}%", x * 100.0),
        None => "unknown".to_owned(),
    }
}

fn fmt_opt_int(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{}", x.round() as i64),
        None => "unknown".to_owned(),
    }
}

fn fmt_opt_int_delta(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{:+}", x.round() as i64),
        None => "unknown".to_owned(),
    }
}

fn fmt_role_opt_int(role_present: Option<UsageStatus>, v: Option<f64>) -> String {
    match (role_present, v) {
        (None, _) => "n/a".to_owned(),
        (Some(_), Some(x)) => format!("{}", x.round() as i64),
        (Some(_), None) => "unknown".to_owned(),
    }
}

fn fmt_role_opt_usd(role_present: Option<UsageStatus>, v: Option<f64>) -> String {
    match (role_present, v) {
        (None, _) => "n/a".to_owned(),
        (Some(_), Some(x)) => format!("${x:.6}"),
        (Some(_), None) => "unknown".to_owned(),
    }
}

fn fmt_opt_usd(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("${x:.6}"),
        None => "unknown".to_owned(),
    }
}

fn fmt_opt_usd_delta(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:+.6}"),
        None => "unknown".to_owned(),
    }
}

fn fmt_opt_f2(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:.2}"),
        None => "unknown".to_owned(),
    }
}

fn fmt_opt_f2_delta(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:+.2}"),
        None => "unknown".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::schema::{CaseResult, EvalSuite, RoleAccounting, RunMode};

    fn sample_case(id: &str, status: CaseStatus, tokens: u64, dur: u64) -> CaseReport {
        CaseReport::from_result(CaseResult {
            id: id.to_owned(),
            suite: EvalSuite::Trajectory,
            category: "compaction".to_owned(),
            status,
            duration_ms: dur,
            turns: 2,
            prompt_tokens: tokens / 2,
            output_tokens: tokens - tokens / 2,
            total_tokens: tokens,
            tool_calls: 2,
            tool_errors: usize::from(status != CaseStatus::Pass) as u64,
            harness_friction_rate: if status == CaseStatus::Pass { 0.0 } else { 0.5 },
            compaction_retention: Some(if status == CaseStatus::Pass { 1.0 } else { 0.5 }),
            swarm_overhead: Some(0.2),
            failure_reason: None,
        })
    }

    fn trial_report(rows: &[(Option<usize>, CaseStatus)]) -> EvalReport {
        let cases = rows
            .iter()
            .map(|&(index, status)| {
                let mut case = sample_case("case\n1", status, 200, 100);
                case.accounting.trial_index = index;
                case
            })
            .collect();
        EvalReport::from_cases(1, "aaa".to_owned(), RunMode::Mock, None, None, cases)
    }

    #[test]
    fn compare_rejects_duplicate_case_keys_on_either_side() {
        use CaseStatus::{Error, Fail, Pass};

        for (index, label) in [(None, "none"), (Some(2), "2")] {
            let valid = trial_report(&[(index, Pass)]);
            for (first, last) in [(Fail, Pass), (Pass, Fail), (Error, Pass), (Pass, Pass)] {
                let duplicate = trial_report(&[(index, first), (index, last)]);
                for (side, base, cand) in [
                    ("baseline", &duplicate, &valid),
                    ("candidate", &valid, &duplicate),
                ] {
                    let err = try_compare_reports(base, cand).expect_err("ambiguous scorecard");
                    assert!(err.contains(side), "{err}");
                    assert!(err.contains(r#"duplicate case id "case\n1""#), "{err}");
                    assert!(err.contains(&format!("trial_index={label}")), "{err}");
                }
            }
        }
    }

    #[test]
    fn compare_preserves_distinct_trials_and_unindexed_cases() {
        use CaseStatus::{Fail, Pass};

        let base = trial_report(&[(Some(1), Pass), (Some(2), Pass)]);
        let cand = trial_report(&[(Some(2), Pass), (Some(1), Fail)]);
        let diff = try_compare_reports(&base, &cand).expect("distinct trials");
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.regressions.len(), 1);
        assert_eq!(diff.regressions[0].trial_index, Some(1));

        let legacy = trial_report(&[(None, Pass)]);
        let diff = try_compare_reports(&legacy, &base).expect("legacy scorecard");
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].trial_index, None);
    }

    #[test]
    fn compare_rejects_inconsistent_declared_trials_on_either_side() {
        use CaseStatus::Pass;

        let valid = trial_report(&[(None, Pass)]);
        let first = trial_report(&[(Some(1), Pass)]);
        let mixed = trial_report(&[(None, Pass), (Some(1), Pass)]);
        let mut split = trial_report(&[(Some(1), Pass), (Some(2), Pass)]);
        split.cases[1].id = "other".to_owned();
        for (top, summary, mut bad) in [
            (Some(0), None, trial_report(&[])),
            (None, Some(0), trial_report(&[])),
            (Some(1), Some(2), first.clone()),
            (Some(2), Some(1), first.clone()),
            (Some(2), None, first.clone()),
            (None, Some(2), first.clone()),
            (Some(usize::MAX), None, first),
            (Some(2), Some(2), split),
            (Some(1), None, mixed.clone()),
            (None, Some(2), mixed),
            (Some(1), None, trial_report(&[(Some(0), Pass)])),
            (Some(1), None, trial_report(&[(Some(2), Pass)])),
            (
                Some(2),
                None,
                trial_report(&[(Some(1), Pass), (Some(3), Pass)]),
            ),
            (
                None,
                Some(2),
                trial_report(&[(Some(1), Pass), (Some(usize::MAX), Pass)]),
            ),
        ] {
            bad.trials = top;
            bad.summary.trials = summary;
            for (side, base, cand) in [("baseline", &bad, &valid), ("candidate", &valid, &bad)] {
                let err = try_compare_reports(base, cand).expect_err("invalid trials");
                assert!(err.contains(side) && err.contains("trials"), "{err}");
                assert!(!err.contains('\n'));
            }
        }
    }

    #[test]
    fn compare_preserves_duplicate_precedence_over_declared_trials() {
        let mut base = trial_report(&[]);
        base.trials = Some(0);
        let cand = trial_report(&[(None, CaseStatus::Pass), (None, CaseStatus::Fail)]);
        let err = try_compare_reports(&base, &cand).expect_err("duplicate key");
        assert!(
            err.contains("candidate") && err.contains("duplicate"),
            "{err}"
        );
    }

    #[test]
    fn compare_validates_declared_trials_independently_per_report() {
        use CaseStatus::{Fail, Pass};

        let mut base = trial_report(&[(Some(3), Pass), (Some(1), Pass), (Some(2), Pass)]);
        base.trials = Some(3);
        let mut cand = trial_report(&[
            (Some(2), Fail),
            (Some(1), Pass),
            (Some(1), Pass),
            (Some(2), Pass),
        ]);
        cand.cases[1].id = "other".to_owned();
        cand.cases[3].id = "other".to_owned();
        cand.summary.trials = Some(2);
        let diff = try_compare_reports(&base, &cand).expect("complete reordered trials");
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.regressions.len(), 1);
        assert_eq!(diff.regressions[0].trial_index, Some(2));
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].trial_index, Some(3));
        assert_eq!(diff.added.len(), 2);

        let mut empty = trial_report(&[]);
        empty.trials = Some(2);
        empty.summary.trials = Some(2);
        let diff = try_compare_reports(&cand, &empty).expect("whole cases removed");
        assert_eq!(diff.removed.len(), 4);
    }

    #[test]
    fn compare_preserves_single_trial_and_undeclared_keys() {
        use CaseStatus::Pass;

        let mut base = trial_report(&[(None, Pass)]);
        base.trials = Some(1);
        let mut cand = trial_report(&[(Some(1), Pass)]);
        cand.summary.trials = Some(1);
        let diff = try_compare_reports(&base, &cand).expect("distinct keys");
        assert_eq!(diff.removed[0].trial_index, None);
        assert_eq!(diff.added[0].trial_index, Some(1));

        let legacy = trial_report(&[(None, Pass), (Some(0), Pass), (Some(usize::MAX), Pass)]);
        let mut json = serde_json::to_value(&legacy).unwrap();
        json["trials"] = serde_json::Value::Null;
        json["summary"]["trials"] = serde_json::Value::Null;
        json["cases"][0]["trial_index"] = serde_json::Value::Null;
        let nulls = serde_json::from_value(json).unwrap();
        let diff = try_compare_reports(&legacy, &nulls).expect("no declared trials");
        assert_eq!(diff.unchanged_count, 3);
    }

    #[test]
    fn compare_rejects_incorrect_outcome_fields_on_either_side() {
        use CaseStatus::{Error, Fail, Pass};

        let valid = trial_report(&[(Some(3), Pass), (Some(1), Fail), (Some(2), Error)]);
        for scope in ["/summary", "/summary/by_suite/trajectory"] {
            for field in ["total", "passed", "failed", "errored", "pass_at_1"] {
                let mut json = serde_json::to_value(&valid).unwrap();
                json.pointer_mut(scope).unwrap()[field] = serde_json::json!(0);
                let invalid = serde_json::from_value(json).unwrap();
                for (side, base, cand) in [
                    ("baseline", &invalid, &valid),
                    ("candidate", &valid, &invalid),
                ] {
                    let err = try_compare_reports(base, cand).expect_err("stale outcome");
                    assert!(err.contains(side) && err.contains(field), "{err}");
                }
            }
        }
    }

    #[test]
    fn compare_requires_exact_suite_keys() {
        let valid = trial_report(&[(None, CaseStatus::Pass)]);
        let mut bad = valid.clone();
        let suite = bad.summary.by_suite.remove("trajectory").unwrap();
        for keys in [
            vec![],
            vec!["other\nsuite"],
            vec!["trajectory", "other\nsuite"],
        ] {
            bad.summary.by_suite.clear();
            for key in keys {
                bad.summary.by_suite.insert(key.to_owned(), suite.clone());
            }
            let err = try_compare_reports(&valid, &bad).expect_err("wrong suite keys");
            assert!(
                err.contains("candidate") && err.contains("by_suite"),
                "{err}"
            );
            assert!(!err.contains('\n'));
        }
    }

    #[test]
    fn compare_accepts_rounded_outcomes_across_suites_and_subsets() {
        let mut visual = sample_case("visual", CaseStatus::Error, 0, 0);
        visual.suite = EvalSuite::Visual;
        let cases = vec![
            sample_case("a", CaseStatus::Pass, 0, 0),
            visual,
            sample_case("b", CaseStatus::Pass, 0, 0),
        ];
        let mut valid =
            EvalReport::from_cases(1, "aaa".to_owned(), RunMode::Mock, None, None, cases);
        // Summing unrelated telemetry here would overflow.
        valid.cases[0].tool_calls = u64::MAX;
        let diff = try_compare_reports(&valid, &trial_report(&[])).expect("valid outcomes");
        assert_eq!(diff.pass_at_1.baseline, 0.6667);
        assert_eq!(diff.pass_at_1.candidate, 0.0);
        assert_eq!(diff.removed.len(), 3);
    }

    #[test]
    fn compare_checks_both_reports_for_duplicates_before_outcomes() {
        let mut base = trial_report(&[(None, CaseStatus::Pass)]);
        base.summary.passed = usize::MAX;
        let cand = trial_report(&[(None, CaseStatus::Fail), (None, CaseStatus::Pass)]);
        let err = try_compare_reports(&base, &cand).expect_err("duplicate key");
        assert!(
            err.contains("candidate") && err.contains("duplicate"),
            "{err}"
        );
    }

    fn counter_report(case: CaseReport) -> EvalReport {
        EvalReport::from_cases(1, "aaa".to_owned(), RunMode::Mock, None, None, vec![case])
    }

    #[test]
    fn compare_subtracts_before_narrowing_case_deltas() {
        let high = i64::MIN.unsigned_abs();
        let low = high - 1;
        let pass = counter_report(sample_case("edge", CaseStatus::Pass, low, high));
        let fail = counter_report(sample_case("edge", CaseStatus::Fail, high, low));
        let forward = try_compare_reports(&pass, &fail).unwrap();
        let reverse = try_compare_reports(&fail, &pass).unwrap();
        for (row, sign) in [(&forward.regressions[0], 1), (&reverse.improvements[0], -1)] {
            assert_eq!(row.token_delta, sign);
            assert_eq!(row.actual_token_delta, Some(sign));
            assert_eq!(row.duration_ms_delta, -sign);
        }
    }

    #[test]
    fn compare_accepts_both_signed_limits_for_case_deltas() {
        let high = i64::MIN.unsigned_abs();
        let empty = trial_report(&[]);
        let added = counter_report(sample_case("edge", CaseStatus::Pass, high - 1, high - 1));
        let removed = counter_report(sample_case("edge", CaseStatus::Pass, high, high));
        let gain = try_compare_reports(&empty, &added).unwrap();
        let loss = try_compare_reports(&removed, &empty).unwrap();
        for (row, expected) in [(&gain.added[0], i64::MAX), (&loss.removed[0], i64::MIN)] {
            assert_eq!(row.token_delta, expected);
            assert_eq!(row.actual_token_delta, Some(expected));
            assert_eq!(row.duration_ms_delta, expected);
        }
        assert!(try_compare_reports(&empty, &removed).is_err());
    }

    #[test]
    fn compare_rejects_out_of_range_case_deltas_in_both_directions() {
        let id = "edge\n\x1b[2J";
        let empty = trial_report(&[]);
        let zero = counter_report(sample_case(id, CaseStatus::Pass, 0, 0));
        let mut actual = sample_case(id, CaseStatus::Fail, 0, 0);
        actual.accounting.actual_tokens = Some(i64::MIN.unsigned_abs() + 1);
        for (field, case) in [
            (
                "token_delta",
                sample_case(id, CaseStatus::Fail, u64::MAX, 0),
            ),
            ("actual_token_delta", actual),
            (
                "duration_ms_delta",
                sample_case(id, CaseStatus::Fail, 0, u64::MAX),
            ),
        ] {
            let large = counter_report(case);
            for (base, cand) in [
                (&empty, &large),
                (&large, &empty),
                (&zero, &large),
                (&large, &zero),
            ] {
                let err = try_compare_reports(base, cand).expect_err("unrepresentable case delta");
                assert!(
                    err.contains(&format!(": {field} ")) && err.contains("i64"),
                    "{err}"
                );
                assert!(!err.chars().any(char::is_control), "{err:?}");
            }
        }
    }

    #[test]
    fn compare_keeps_unknown_actual_tokens_across_the_signed_boundary() {
        let high = i64::MIN.unsigned_abs();
        let known = counter_report(sample_case("edge", CaseStatus::Pass, high + 1, 0));
        let mut case = sample_case("edge", CaseStatus::Fail, high - 1, 0);
        case.accounting.usage_complete = false;
        case.accounting.usage_status = UsageStatus::Partial;
        case.accounting.missing_usage_count = 1;
        case.accounting.actual_tokens = None;
        case.accounting.capped_tokens = None;
        let partial = counter_report(case);
        let empty = trial_report(&[]);
        let forward = try_compare_reports(&known, &partial).unwrap();
        let reverse = try_compare_reports(&partial, &known).unwrap();
        let gain = try_compare_reports(&empty, &partial).unwrap();
        let loss = try_compare_reports(&partial, &empty).unwrap();
        for (row, observed) in [
            (&forward.regressions[0], -2),
            (&reverse.improvements[0], 2),
            (&gain.added[0], i64::MAX),
            (&loss.removed[0], -i64::MAX),
        ] {
            assert_eq!(row.token_delta, observed);
            assert_eq!(row.actual_token_delta, None);
        }
    }

    #[test]
    fn compare_skips_deltas_when_no_case_row_is_emitted() {
        use CaseStatus::{Error, Fail, Pass};

        for (before, after) in [(Pass, Pass), (Fail, Error), (Error, Fail)] {
            let base = counter_report(sample_case("edge", before, 0, 0));
            let cand = counter_report(sample_case("edge", after, u64::MAX, u64::MAX));
            let diff = try_compare_reports(&base, &cand).unwrap();
            assert_eq!(diff.unchanged_count, 1);
            assert!(diff.regressions.is_empty() && diff.improvements.is_empty());
        }
    }

    #[test]
    fn compare_checks_outcomes_before_case_delta_range() {
        let mut cand = counter_report(sample_case("edge", CaseStatus::Pass, u64::MAX, 0));
        cand.summary.passed = 0;
        let err = try_compare_reports(&trial_report(&[]), &cand).expect_err("stale outcome");
        assert!(
            err.contains("candidate") && err.contains("summary.passed"),
            "{err}"
        );
    }

    #[test]
    fn compare_detects_regressions_and_improvements() {
        let base = EvalReport::from_cases(
            1,
            "aaa".to_owned(),
            RunMode::Mock,
            None,
            None,
            vec![
                sample_case("c1", CaseStatus::Pass, 200, 100),
                sample_case("c2", CaseStatus::Fail, 300, 200),
            ],
        );
        let cand = EvalReport::from_cases(
            2,
            "bbb".to_owned(),
            RunMode::Mock,
            None,
            None,
            vec![
                sample_case("c1", CaseStatus::Fail, 250, 120),
                sample_case("c2", CaseStatus::Pass, 280, 180),
            ],
        );
        let diff = compare_reports(&base, &cand);
        assert_eq!(diff.regressions.len(), 1);
        assert_eq!(diff.regressions[0].id, "c1");
        assert_eq!(diff.improvements.len(), 1);
        assert_eq!(diff.improvements[0].id, "c2");
        let md = render_compare_markdown(&diff);
        assert!(md.contains("REGRESSION"));
        assert!(md.contains("IMPROVEMENT"));
        assert!(md.contains("Equal-Budget & Fair Accounting"));
        assert!(md.contains("| Container CPU (s) | unknown | unknown | unknown |"));
    }

    #[test]
    fn compare_markdown_reports_same_passing_cases_when_fail_and_error_swap() {
        use CaseStatus::{Error, Fail, Pass};

        let base = trial_report(&[(Some(1), Fail), (Some(2), Error), (Some(3), Pass)]);
        let cand = trial_report(&[(Some(1), Error), (Some(2), Fail), (Some(3), Pass)]);
        let diff = try_compare_reports(&base, &cand).expect("valid trials");
        assert_eq!(diff.unchanged_count, 3);
        assert!(diff.regressions.is_empty());
        assert!(diff.improvements.is_empty());

        let md = render_compare_markdown(&diff);
        assert!(md.contains("Both reports agree on which of the 3 shared case(s) passed."));
        assert!(!md.contains("No status changes"));
    }

    #[test]
    fn compare_renders_unknown_for_missing_usage_and_per_role_breakdown() {
        let mut base_case = sample_case("sw1", CaseStatus::Pass, 400, 500);
        base_case.accounting.estimated_usd = Some(0.0012);
        base_case.accounting.cached_input_tokens = Some(100);
        base_case.accounting.observed_cached_input_tokens = Some(100);
        base_case.accounting.retry_count = 1;
        base_case.accounting.role_accounting.insert(
            "coordinator".to_owned(),
            RoleAccounting {
                role: "coordinator".to_owned(),
                turns: 1,
                observed_prompt_tokens: 100,
                observed_output_tokens: 50,
                observed_tokens: 150,
                actual_tokens: Some(150),
                cached_input_tokens: Some(50),
                observed_cached_input_tokens: Some(50),
                cache_write_tokens: None,
                observed_cache_write_tokens: None,
                reasoning_tokens: None,
                observed_reasoning_tokens: None,
                cache_hit_ratio: Some(0.5),
                retry_count: 0,
                missing_usage_count: 0,
                usage_complete: true,
                usage_status: UsageStatus::Complete,
                estimated_usd: Some(0.0006),
                tool_calls: 1,
                tool_errors: 0,
            },
        );

        let mut cand_case = sample_case("sw1", CaseStatus::Pass, 250, 450);
        cand_case.accounting.missing_usage_count = 1;
        cand_case.accounting.usage_complete = false;
        cand_case.accounting.usage_status = UsageStatus::Partial;
        cand_case.accounting.actual_tokens = None;
        cand_case.accounting.capped_tokens = None;
        cand_case.accounting.estimated_usd = None;
        cand_case.accounting.role_accounting.insert(
            "reviewer".to_owned(),
            RoleAccounting {
                role: "reviewer".to_owned(),
                turns: 1,
                observed_prompt_tokens: 0,
                observed_output_tokens: 0,
                observed_tokens: 0,
                actual_tokens: None,
                cached_input_tokens: None,
                observed_cached_input_tokens: None,
                cache_write_tokens: None,
                observed_cache_write_tokens: None,
                reasoning_tokens: None,
                observed_reasoning_tokens: None,
                cache_hit_ratio: None,
                retry_count: 0,
                missing_usage_count: 1,
                usage_complete: false,
                usage_status: UsageStatus::Unknown,
                estimated_usd: None,
                tool_calls: 0,
                tool_errors: 0,
            },
        );

        let base = EvalReport::from_cases(
            1,
            "aaa".to_owned(),
            RunMode::Mock,
            None,
            None,
            vec![base_case],
        );
        let cand = EvalReport::from_cases(
            2,
            "bbb".to_owned(),
            RunMode::Mock,
            None,
            None,
            vec![cand_case],
        );
        let diff = compare_reports(&base, &cand);

        assert!(diff.baseline_usage_complete);
        assert!(!diff.candidate_usage_complete);
        assert_eq!(diff.actual_tokens.baseline, Some(400.0));
        assert_eq!(diff.actual_tokens.candidate, None);
        assert_eq!(diff.actual_tokens.delta, None);
        assert_eq!(diff.estimated_usd.candidate, None);
        assert!(diff.role_deltas.contains_key("coordinator"));
        assert!(diff.role_deltas.contains_key("reviewer"));

        let md = render_compare_markdown(&diff);
        assert!(md.contains("Usage Integrity Notice"));
        assert!(md.contains("| Actual Tokens | 400 | unknown | unknown |"));
        assert!(md.contains("| Estimated USD | $0.001200 | unknown | unknown |"));
        assert!(md.contains("Per-Role Accounting Breakdown"));
        assert!(md.contains("`reviewer`"));
    }

    #[test]
    fn compare_warns_explicitly_when_usd_cap_is_unknown_and_tracks_usd_cap_exceeded() {
        use crate::eval::schema::UsdCapStatus;

        let mut base_case = sample_case("c-usd", CaseStatus::Pass, 500, 200);
        base_case.accounting.usd_cap = Some(0.01);
        base_case.accounting.estimated_usd = Some(0.02);
        base_case.accounting.usd_cap_exceeded = Some(true);
        base_case.accounting.usd_cap_status = Some(UsdCapStatus::Exceeded);
        base_case.accounting.cap_exceeded = true;

        let mut cand_case = sample_case("c-usd", CaseStatus::Pass, 300, 180);
        cand_case.accounting.usd_cap = Some(0.01);
        cand_case.accounting.estimated_usd = None;
        cand_case.accounting.missing_usage_count = 1;
        cand_case.accounting.usage_complete = false;
        cand_case.accounting.usage_status = UsageStatus::Partial;
        cand_case.accounting.usd_cap_exceeded = None;
        cand_case.accounting.usd_cap_status = Some(UsdCapStatus::Unknown);
        cand_case.accounting.cap_exceeded = false;

        let base = EvalReport::from_cases(
            1,
            "aaa".to_owned(),
            RunMode::Mock,
            None,
            None,
            vec![base_case],
        );
        let cand = EvalReport::from_cases(
            2,
            "bbb".to_owned(),
            RunMode::Mock,
            None,
            None,
            vec![cand_case],
        );
        let diff = compare_reports(&base, &cand);
        assert_eq!(diff.cap_exceeded_count.baseline, 1.0);
        assert_eq!(diff.usd_cap_exceeded_count.baseline, 1.0);
        assert_eq!(diff.usd_cap_unknown_count.candidate, 1.0);

        let md = render_compare_markdown(&diff);
        assert!(md.contains("USD Cap Verification Notice"));
        assert!(md.contains("NEVER treated as within-cap"));
        assert!(md.contains("eval-side accounting/post-turn ceiling"));
        assert!(md.contains("| USD Cap Exceeded Cases | 1 | 0 | -1 |"));
        assert!(md.contains("| USD Cap Unknown Cases | 0 | 1 | +1 |"));
    }

    fn mixed_usage_report() -> EvalReport {
        let mut case = sample_case("case\n1", CaseStatus::Fail, 370, 100);
        case.swarm_overhead = None;
        let mut worker = RoleAccounting::new("worker");
        worker.turns = 1;
        worker.observed_prompt_tokens = case.prompt_tokens;
        worker.observed_output_tokens = case.output_tokens;
        worker.observed_tokens = case.total_tokens;
        worker.actual_tokens = Some(worker.observed_tokens);
        worker.estimated_usd = Some(0.000983);

        let mut reviewer = RoleAccounting::new("reviewer");
        reviewer.turns = 1;
        reviewer.actual_tokens = None;
        reviewer.missing_usage_count = 1;
        reviewer.usage_complete = false;
        reviewer.usage_status = UsageStatus::Unknown;
        let a = &mut case.accounting;
        a.role_accounting.insert(worker.role.clone(), worker);
        a.role_accounting.insert(reviewer.role.clone(), reviewer);
        a.actual_tokens = None;
        a.capped_tokens = None;
        a.missing_usage_count = 1;
        a.usage_complete = false;
        a.usage_status = UsageStatus::Partial;
        EvalReport::from_cases(1, "aaa".to_owned(), RunMode::Mock, None, None, vec![case])
    }

    fn assert_invalid_usage(bad: &EvalReport) {
        let valid = trial_report(&[(None, CaseStatus::Pass)]);
        for (side, base, cand) in [("baseline", bad, &valid), ("candidate", &valid, bad)] {
            let err = try_compare_reports(base, cand).expect_err("contradictory usage");
            assert!(err.contains(side) && err.contains("usage"), "{err}");
            assert!(!err.contains('\n'));
        }
    }

    const INCOMPLETE_SCOPES: [&str; 4] = [
        "/summary",
        "/cases/0",
        "/summary/role_accounting/reviewer",
        "/cases/0/role_accounting/reviewer",
    ];

    #[test]
    fn compare_rejects_known_totals_for_incomplete_usage() {
        let partial = serde_json::to_value(mixed_usage_report()).unwrap();
        for path in INCOMPLETE_SCOPES {
            for field in [
                "actual_tokens",
                "capped_tokens",
                "estimated_usd",
                "cached_input_tokens",
                "cache_write_tokens",
                "reasoning_tokens",
                "cache_hit_ratio",
            ] {
                if field == "capped_tokens" && path.contains("role_accounting") {
                    continue;
                }
                let mut bad = partial.clone();
                bad.pointer_mut(path).unwrap()[field] = serde_json::json!(0);
                assert_invalid_usage(&serde_json::from_value(bad).unwrap());
            }
        }
    }

    #[test]
    fn compare_rejects_complete_aggregates_over_incomplete_usage() {
        let mut stale_summary = mixed_usage_report();
        stale_summary.summary = trial_report(&[(None, CaseStatus::Fail)]).summary;
        assert_invalid_usage(&stale_summary);

        let mut stale_role = mixed_usage_report();
        stale_role
            .summary
            .role_accounting
            .insert("reviewer".to_owned(), RoleAccounting::new("reviewer"));
        assert_invalid_usage(&stale_role);

        let mut stale_case = mixed_usage_report();
        let a = &mut stale_case.cases[0].accounting;
        a.missing_usage_count = 0;
        a.usage_complete = true;
        a.usage_status = UsageStatus::Complete;
        assert_invalid_usage(&stale_case);
    }

    #[test]
    fn compare_preserves_legacy_and_mixed_roles_with_partial_usage_evidence() {
        let mut legacy = serde_json::to_value(trial_report(&[(None, CaseStatus::Pass)])).unwrap();
        for path in ["/summary", "/cases/0"] {
            let row = legacy.pointer_mut(path).unwrap().as_object_mut().unwrap();
            for field in [
                "usage_complete",
                "usage_status",
                "actual_tokens",
                "capped_tokens",
                "observed_tokens",
                "wall_clock_ms",
            ] {
                row.remove(field);
            }
        }
        let base = serde_json::from_value(legacy).unwrap();
        let fields = ["usage_complete", "missing_usage_count", "usage_status"];
        for retained in fields.into_iter().map(Some).chain([None]) {
            let mut json = serde_json::to_value(mixed_usage_report()).unwrap();
            for path in INCOMPLETE_SCOPES {
                let row = json.pointer_mut(path).unwrap().as_object_mut().unwrap();
                for field in fields {
                    if retained.is_some_and(|keep| keep != field) {
                        row.remove(field);
                    }
                }
            }
            let mut cand: EvalReport = serde_json::from_value(json).unwrap();
            let diff = try_compare_reports(&base, &cand).expect("additive v1 usage");
            assert_eq!(diff.actual_tokens.baseline, Some(200.0));
            assert_eq!(diff.estimated_usd.baseline, None);
            assert_eq!(diff.candidate_usage_status, UsageStatus::Partial);
            assert_eq!(diff.observed_tokens.candidate, 370.0);
            assert_eq!(diff.actual_tokens.candidate, None);
            assert_eq!(diff.regressions[0].actual_token_delta, None);
            assert_eq!(diff.regressions[0].candidate_usage_complete, Some(false));
            let reviewer = &diff.role_deltas["reviewer"];
            assert_eq!(reviewer.candidate_usage_status, Some(UsageStatus::Unknown));
            assert_eq!(reviewer.actual_tokens.candidate, None);
            let worker = &diff.role_deltas["worker"];
            assert_eq!(worker.actual_tokens.candidate, Some(370.0));
            assert_eq!(worker.estimated_usd.candidate, Some(0.000983));

            cand.summary.estimated_usd = Some(0.0);
            assert_invalid_usage(&cand);
        }
    }
}
