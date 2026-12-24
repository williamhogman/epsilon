//! A/B scorecard comparison engine producing Markdown and JSON diffs between two `eval-report.json` files.

use std::collections::BTreeMap;

use serde::Serialize;

use super::schema::{CaseResult, CaseStatus, EvalReport, round4};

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
pub struct CaseDiff {
    pub id: String,
    pub suite: String,
    pub baseline_status: Option<CaseStatus>,
    pub candidate_status: Option<CaseStatus>,
    pub token_delta: i64,
    pub duration_ms_delta: i64,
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
    pub regressions: Vec<CaseDiff>,
    pub improvements: Vec<CaseDiff>,
    pub added: Vec<CaseDiff>,
    pub removed: Vec<CaseDiff>,
    pub unchanged_count: usize,
}

pub fn compare_reports(base: &EvalReport, cand: &EvalReport) -> CompareReport {
    let base_map: BTreeMap<&str, &CaseResult> =
        base.cases.iter().map(|c| (c.id.as_str(), c)).collect();
    let cand_map: BTreeMap<&str, &CaseResult> =
        cand.cases.iter().map(|c| (c.id.as_str(), c)).collect();

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged_count = 0usize;

    for (id, b) in &base_map {
        match cand_map.get(id) {
            Some(c) => {
                let token_delta = (c.total_tokens as i64) - (b.total_tokens as i64);
                let dur_delta = (c.duration_ms as i64) - (b.duration_ms as i64);
                if b.status == CaseStatus::Pass && c.status != CaseStatus::Pass {
                    regressions.push(CaseDiff {
                        id: (*id).to_owned(),
                        suite: c.suite.as_str().to_owned(),
                        baseline_status: Some(b.status),
                        candidate_status: Some(c.status),
                        token_delta,
                        duration_ms_delta: dur_delta,
                        classification: "regression".to_owned(),
                    });
                } else if b.status != CaseStatus::Pass && c.status == CaseStatus::Pass {
                    improvements.push(CaseDiff {
                        id: (*id).to_owned(),
                        suite: c.suite.as_str().to_owned(),
                        baseline_status: Some(b.status),
                        candidate_status: Some(c.status),
                        token_delta,
                        duration_ms_delta: dur_delta,
                        classification: "improvement".to_owned(),
                    });
                } else {
                    unchanged_count += 1;
                }
            }
            None => {
                removed.push(CaseDiff {
                    id: (*id).to_owned(),
                    suite: b.suite.as_str().to_owned(),
                    baseline_status: Some(b.status),
                    candidate_status: None,
                    token_delta: -(b.total_tokens as i64),
                    duration_ms_delta: -(b.duration_ms as i64),
                    classification: "removed".to_owned(),
                });
            }
        }
    }

    for (id, c) in &cand_map {
        if !base_map.contains_key(id) {
            added.push(CaseDiff {
                id: (*id).to_owned(),
                suite: c.suite.as_str().to_owned(),
                baseline_status: None,
                candidate_status: Some(c.status),
                token_delta: c.total_tokens as i64,
                duration_ms_delta: c.duration_ms as i64,
                classification: "added".to_owned(),
            });
        }
    }

    CompareReport {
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
        regressions,
        improvements,
        added,
        removed,
        unchanged_count,
    }
}

pub fn render_compare_markdown(diff: &CompareReport) -> String {
    let mut out = String::new();
    out.push_str("# Epsilon Harness Eval A/B Scorecard Diff\n\n");
    out.push_str(&format!(
        "- Baseline commit: `{}`\n- Candidate commit: `{}`\n\n",
        diff.baseline_commit, diff.candidate_commit
    ));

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

    out.push_str("\n## Per-Case Changes\n\n");
    if diff.regressions.is_empty()
        && diff.improvements.is_empty()
        && diff.added.is_empty()
        && diff.removed.is_empty()
    {
        out.push_str(&format!(
            "No status changes across {} shared case(s).\n",
            diff.unchanged_count
        ));
    } else {
        out.push_str("| Case | Suite | Change | Tokens Delta | Wall Time Delta (ms) |\n");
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
            out.push_str(&format!(
                "| `{}` | {} | {} | {:+} | {:+} |\n",
                item.id, item.suite, change, item.token_delta, item.duration_ms_delta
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::schema::{EvalSuite, RunMode};

    fn sample_case(id: &str, status: CaseStatus, tokens: u64, dur: u64) -> CaseResult {
        CaseResult {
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
        }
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
    }
}
