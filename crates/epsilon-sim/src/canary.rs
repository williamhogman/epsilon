//! Deterministic canary mutation verification harness (`PR-01`, `PR-08`).
//!
//! Proves that invariant verifiers actually have teeth:
//! 1. **Baseline (real Epsilon implementation)** MUST pass (**GREEN**, `Ok(())`).
//! 2. **Named deliberate invariant-breaking mutations (Canaries)** MUST be caught by the
//!    EXACT SAME invariant verifier (**RED**, `Err(reason)`).
//!
//! If any baseline fails OR any canary escapes detection (`Ok(())`), [`CanarySuiteReport::assert_all_caught`]
//! fails loudly naming every failed baseline and escaped canary.

use std::collections::BTreeMap;
use std::fmt;

/// Core Epsilon invariant domains exercised by the canary mutation suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanaryDomain {
    SessionTree,
    ScopeSyncAndLease,
    StreamWatchdog,
    LoopAndStuckRecovery,
    StrictTwoToolCore,
    WorkspaceAndBoard,
}

impl CanaryDomain {
    pub const ALL: [Self; 6] = [
        Self::SessionTree,
        Self::ScopeSyncAndLease,
        Self::StreamWatchdog,
        Self::LoopAndStuckRecovery,
        Self::StrictTwoToolCore,
        Self::WorkspaceAndBoard,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionTree => "session_tree",
            Self::ScopeSyncAndLease => "scope_sync_and_lease",
            Self::StreamWatchdog => "stream_watchdog",
            Self::LoopAndStuckRecovery => "loop_and_stuck_recovery",
            Self::StrictTwoToolCore => "strict_two_tool_core",
            Self::WorkspaceAndBoard => "workspace_and_board",
        }
    }
}

impl fmt::Display for CanaryDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic verifier callback accepting a simulation seed and returning `Ok(())` when the
/// invariant holds or `Err(reason)` describing the detected invariant violation.
pub type CanaryVerifierFn = Box<dyn Fn(u64) -> Result<(), String> + Send + Sync>;

/// One named deliberate invariant-breaking mutation registered inside a [`CanaryCase`].
///
/// Every mutation declares a non-empty `expected_invariant` tag/substring that MUST appear in
/// the verifier's `Err(reason)` for the canary to count as caught. Unrelated errors (wrong
/// invariant tripping, setup bugs, etc.) are recorded as uncaught (`caught = false`) so
/// [`CanarySuiteReport::assert_all_caught`] fails closed.
pub struct CanaryMutation {
    name: String,
    description: String,
    expected_invariant: String,
    run: CanaryVerifierFn,
}

impl CanaryMutation {
    pub fn new<F>(
        name: impl Into<String>,
        description: impl Into<String>,
        expected_invariant: impl Into<String>,
        run: F,
    ) -> Self
    where
        F: Fn(u64) -> Result<(), String> + Send + Sync + 'static,
    {
        let name = name.into();
        let expected_invariant = expected_invariant.into();
        assert!(
            !expected_invariant.trim().is_empty(),
            "CanaryMutation '{name}' expected_invariant must be non-empty"
        );
        Self {
            name,
            description: description.into(),
            expected_invariant,
            run: Box::new(run),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn expected_invariant(&self) -> &str {
        &self.expected_invariant
    }
}

/// Outcome of running a single named canary mutation against its invariant verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryResult {
    pub case_name: String,
    pub domain: CanaryDomain,
    pub canary_name: String,
    pub description: String,
    /// Expected invariant tag/substring that MUST appear in `failure_reason`.
    pub expected_invariant: String,
    /// `true` iff the verifier returned `Err(reason)` AND `reason` matched `expected_invariant`.
    pub caught: bool,
    /// Actual diagnostic reason returned by the verifier (`Some(reason)` even on mismatch),
    /// or `None` if the verifier returned `Ok(())`.
    pub failure_reason: Option<String>,
}

impl CanaryResult {
    /// Returns `true` when the verifier returned `Err(reason)` that did NOT match
    /// `expected_invariant`.
    pub fn wrong_reason(&self) -> bool {
        !self.caught && self.failure_reason.is_some()
    }
}

/// Outcome of running one [`CanaryCase`] (its real baseline + all registered canaries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryCaseReport {
    pub case_name: String,
    pub domain: CanaryDomain,
    pub seed: u64,
    pub baseline_passed: bool,
    pub baseline_error: Option<String>,
    pub canaries: Vec<CanaryResult>,
}

impl CanaryCaseReport {
    pub fn escaped_canaries(&self) -> Vec<&CanaryResult> {
        self.canaries.iter().filter(|c| !c.caught).collect()
    }

    pub fn wrong_reason_canaries(&self) -> Vec<&CanaryResult> {
        self.canaries.iter().filter(|c| c.wrong_reason()).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.canaries.is_empty()
    }

    pub fn all_passed(&self) -> bool {
        self.baseline_passed && !self.canaries.is_empty() && self.canaries.iter().all(|c| c.caught)
    }
}

/// A single invariant verification case pairing one real Epsilon baseline with one or more
/// deliberate invariant-breaking canary mutations.
pub struct CanaryCase {
    name: String,
    domain: CanaryDomain,
    baseline: CanaryVerifierFn,
    canaries: Vec<CanaryMutation>,
}

impl CanaryCase {
    pub fn new<F>(name: impl Into<String>, domain: CanaryDomain, baseline: F) -> Self
    where
        F: Fn(u64) -> Result<(), String> + Send + Sync + 'static,
    {
        Self {
            name: name.into(),
            domain,
            baseline: Box::new(baseline),
            canaries: Vec::new(),
        }
    }

    /// Register a deliberate invariant-breaking mutation that MUST be caught by the verifier
    /// with an `Err(reason)` matching `expected_invariant`.
    pub fn with_canary<F>(
        mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        expected_invariant: impl Into<String>,
        run: F,
    ) -> Self
    where
        F: Fn(u64) -> Result<(), String> + Send + Sync + 'static,
    {
        self.canaries.push(CanaryMutation::new(
            name,
            description,
            expected_invariant,
            run,
        ));
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn domain(&self) -> CanaryDomain {
        self.domain
    }

    pub fn canary_count(&self) -> usize {
        self.canaries.len()
    }

    /// Execute the baseline and every registered canary deterministically under `seed`.
    pub fn run(&self, seed: u64) -> CanaryCaseReport {
        let (baseline_passed, baseline_error) = match (self.baseline)(seed) {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };

        let mut results = Vec::with_capacity(self.canaries.len());
        for mutation in &self.canaries {
            match (mutation.run)(seed) {
                Ok(()) => results.push(CanaryResult {
                    case_name: self.name.clone(),
                    domain: self.domain,
                    canary_name: mutation.name.clone(),
                    description: mutation.description.clone(),
                    expected_invariant: mutation.expected_invariant.clone(),
                    caught: false,
                    failure_reason: None,
                }),
                Err(reason) => {
                    let matched = !mutation.expected_invariant.trim().is_empty()
                        && reason.contains(&mutation.expected_invariant);
                    results.push(CanaryResult {
                        case_name: self.name.clone(),
                        domain: self.domain,
                        canary_name: mutation.name.clone(),
                        description: mutation.description.clone(),
                        expected_invariant: mutation.expected_invariant.clone(),
                        caught: matched,
                        failure_reason: Some(reason),
                    });
                }
            }
        }

        CanaryCaseReport {
            case_name: self.name.clone(),
            domain: self.domain,
            seed,
            baseline_passed,
            baseline_error,
            canaries: results,
        }
    }
}

/// Collection of [`CanaryCase`]s spanning core Epsilon invariant domains.
#[derive(Default)]
pub struct CanarySuite {
    cases: Vec<CanaryCase>,
}

impl CanarySuite {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_case(&mut self, case: CanaryCase) -> &mut Self {
        self.cases.push(case);
        self
    }

    pub fn with_case(mut self, case: CanaryCase) -> Self {
        self.cases.push(case);
        self
    }

    pub fn case_count(&self) -> usize {
        self.cases.len()
    }

    pub fn total_canaries(&self) -> usize {
        self.cases.iter().map(CanaryCase::canary_count).sum()
    }

    /// Run all cases in deterministic registration order under `seed`.
    pub fn run(&self, seed: u64) -> CanarySuiteReport {
        let reports = self.cases.iter().map(|case| case.run(seed)).collect();
        CanarySuiteReport { seed, reports }
    }
}

/// Aggregated deterministic report from running a [`CanarySuite`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanarySuiteReport {
    pub seed: u64,
    pub reports: Vec<CanaryCaseReport>,
}

impl CanarySuiteReport {
    pub fn total_cases(&self) -> usize {
        self.reports.len()
    }

    pub fn total_canaries(&self) -> usize {
        self.reports.iter().map(|r| r.canaries.len()).sum()
    }

    pub fn caught_canaries(&self) -> usize {
        self.reports
            .iter()
            .flat_map(|r| r.canaries.iter())
            .filter(|c| c.caught)
            .count()
    }

    pub fn failed_baselines(&self) -> Vec<&CanaryCaseReport> {
        self.reports.iter().filter(|r| !r.baseline_passed).collect()
    }

    pub fn empty_cases(&self) -> Vec<&CanaryCaseReport> {
        self.reports.iter().filter(|r| r.is_empty()).collect()
    }

    pub fn escaped_canaries(&self) -> Vec<&CanaryResult> {
        self.reports
            .iter()
            .flat_map(|r| r.canaries.iter())
            .filter(|c| !c.caught)
            .collect()
    }

    pub fn wrong_reason_canaries(&self) -> Vec<&CanaryResult> {
        self.reports
            .iter()
            .flat_map(|r| r.canaries.iter())
            .filter(|c| c.wrong_reason())
            .collect()
    }

    /// Count of canaries grouped deterministically by [`CanaryDomain`].
    pub fn counts_by_domain(&self) -> BTreeMap<CanaryDomain, usize> {
        let mut counts = BTreeMap::new();
        for report in &self.reports {
            *counts.entry(report.domain).or_insert(0) += report.canaries.len();
        }
        counts
    }

    /// Returns `true` iff the suite is non-empty, every case has at least one canary, every
    /// baseline passed, and every canary failed with a reason matching its `expected_invariant`.
    pub fn all_passed(&self) -> bool {
        !self.reports.is_empty()
            && self.empty_cases().is_empty()
            && self.failed_baselines().is_empty()
            && self.escaped_canaries().is_empty()
    }

    /// Render a deterministic, byte-identical transcript of every baseline verdict and canary
    /// failure reason for replay equality checks (`PR-01`).
    pub fn canonical_transcript(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "CANARY_SUITE seed={} cases={} canaries={} caught={}\n",
            self.seed,
            self.total_cases(),
            self.total_canaries(),
            self.caught_canaries()
        ));
        for report in &self.reports {
            match &report.baseline_error {
                None => out.push_str(&format!(
                    "CASE domain={} name={} baseline=GREEN\n",
                    report.domain, report.case_name
                )),
                Some(err) => out.push_str(&format!(
                    "CASE domain={} name={} baseline=RED error={err}\n",
                    report.domain, report.case_name
                )),
            }
            for canary in &report.canaries {
                match (&canary.caught, &canary.failure_reason) {
                    (true, Some(reason)) => out.push_str(&format!(
                        "  CANARY name={} expected={} verdict=CAUGHT reason={reason}\n",
                        canary.canary_name, canary.expected_invariant
                    )),
                    (false, Some(reason)) => out.push_str(&format!(
                        "  CANARY name={} expected={} verdict=WRONG_REASON actual_reason={reason}\n",
                        canary.canary_name, canary.expected_invariant
                    )),
                    (_, None) => out.push_str(&format!(
                        "  CANARY name={} expected={} verdict=ESCAPED description={}\n",
                        canary.canary_name, canary.expected_invariant, canary.description
                    )),
                }
            }
        }
        out
    }

    /// Assert that the suite is non-empty, every case has >= 1 canary, every baseline is GREEN,
    /// and every canary mutation was caught (RED) by its expected invariant.
    /// Panics loudly with full diagnostics on any failure (fail-closed).
    pub fn assert_all_caught(&self) {
        let empty_suite = self.reports.is_empty();
        let empty_cases = self.empty_cases();
        let failed_baselines = self.failed_baselines();
        let escaped = self.escaped_canaries();
        if !empty_suite
            && empty_cases.is_empty()
            && failed_baselines.is_empty()
            && escaped.is_empty()
        {
            return;
        }

        let mut msg = format!(
            "CanarySuite failed (seed={}): cases={}, empty_cases={}, failed_baselines={}, uncaught_canaries={} out of {}.\n",
            self.seed,
            self.total_cases(),
            empty_cases.len(),
            failed_baselines.len(),
            escaped.len(),
            self.total_canaries()
        );
        if empty_suite {
            msg.push_str("  [EMPTY SUITE] CanarySuite registered 0 cases (fail-closed)\n");
        }
        for ec in &empty_cases {
            msg.push_str(&format!(
                "  [EMPTY CASE] domain={} case={} registered 0 canaries (fail-closed)\n",
                ec.domain, ec.case_name
            ));
        }
        for b in &failed_baselines {
            msg.push_str(&format!(
                "  [BASELINE FAILED] domain={} case={} error={}\n",
                b.domain,
                b.case_name,
                b.baseline_error.as_deref().unwrap_or("<unknown>")
            ));
        }
        for c in &escaped {
            match &c.failure_reason {
                Some(actual) => msg.push_str(&format!(
                    "  [CANARY WRONG REASON] domain={} case={} canary={} expected={} actual={actual}\n",
                    c.domain, c.case_name, c.canary_name, c.expected_invariant
                )),
                None => msg.push_str(&format!(
                    "  [CANARY ESCAPED] domain={} case={} canary={} expected={} description={}\n",
                    c.domain, c.case_name, c.canary_name, c.expected_invariant, c.description
                )),
            }
        }
        panic!("{msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_passes_when_baseline_green_and_all_canaries_caught() {
        let suite = CanarySuite::new().with_case(
            CanaryCase::new(
                "sample_invariant",
                CanaryDomain::SessionTree,
                |_seed| Ok(()),
            )
            .with_canary("mutation_a", "breaks invariant A", "[INV-A]", |_seed| {
                Err("[INV-A] invariant A violated".to_owned())
            })
            .with_canary("mutation_b", "breaks invariant B", "[INV-B]", |_seed| {
                Err("[INV-B] invariant B violated".to_owned())
            }),
        );

        let report_a = suite.run(42);
        let report_b = suite.run(42);
        assert!(report_a.all_passed());
        report_a.assert_all_caught();
        assert_eq!(report_a.total_cases(), 1);
        assert_eq!(report_a.total_canaries(), 2);
        assert_eq!(report_a.caught_canaries(), 2);
        assert_eq!(
            report_a.canonical_transcript(),
            report_b.canonical_transcript()
        );
    }

    #[test]
    #[should_panic(expected = "CANARY ESCAPED")]
    fn suite_fails_loudly_naming_escaped_canary() {
        let suite = CanarySuite::new().with_case(
            CanaryCase::new("leaky_verifier", CanaryDomain::StrictTwoToolCore, |_seed| {
                Ok(())
            })
            .with_canary(
                "escaped_third_tool",
                "unauthorized tool slipped past verifier",
                "[INV-5.1]",
                |_seed| Ok(()),
            ),
        );

        let report = suite.run(7);
        assert!(!report.all_passed());
        assert_eq!(report.escaped_canaries().len(), 1);
        assert_eq!(
            report.escaped_canaries()[0].canary_name,
            "escaped_third_tool"
        );
        report.assert_all_caught();
    }

    #[test]
    #[should_panic(expected = "CANARY WRONG REASON")]
    fn suite_fails_loudly_when_canary_trips_wrong_invariant_reason() {
        let suite = CanarySuite::new().with_case(
            CanaryCase::new("targeted_check", CanaryDomain::SessionTree, |_seed| Ok(()))
                .with_canary(
                    "wrong_reason_canary",
                    "must fail specifically on INV-1.3, not unrelated setup error",
                    "[INV-1.3]",
                    |_seed| Err("[INV-1.1] unrelated failure".to_owned()),
                ),
        );

        let report = suite.run(13);
        assert!(!report.all_passed());
        assert_eq!(report.caught_canaries(), 0);
        assert_eq!(report.wrong_reason_canaries().len(), 1);
        assert_eq!(report.escaped_canaries().len(), 1);
        assert_eq!(
            report.wrong_reason_canaries()[0].failure_reason.as_deref(),
            Some("[INV-1.1] unrelated failure")
        );
        assert!(
            report
                .canonical_transcript()
                .contains("verdict=WRONG_REASON")
        );
        report.assert_all_caught();
    }

    #[test]
    #[should_panic(expected = "EMPTY SUITE")]
    fn suite_fails_closed_when_zero_cases_registered() {
        let report = CanarySuite::new().run(1);
        assert!(!report.all_passed());
        assert_eq!(report.total_cases(), 0);
        report.assert_all_caught();
    }

    #[test]
    #[should_panic(expected = "EMPTY CASE")]
    fn suite_fails_closed_when_any_case_has_zero_canaries() {
        let suite = CanarySuite::new().with_case(CanaryCase::new(
            "vacuous_case",
            CanaryDomain::WorkspaceAndBoard,
            |_seed| Ok(()),
        ));
        let report = suite.run(2);
        assert!(!report.all_passed());
        assert_eq!(report.empty_cases().len(), 1);
        assert!(!report.reports[0].all_passed());
        report.assert_all_caught();
    }

    #[test]
    #[should_panic(expected = "BASELINE FAILED")]
    fn suite_fails_loudly_when_baseline_is_red() {
        let suite = CanarySuite::new().with_case(
            CanaryCase::new("broken_baseline", CanaryDomain::StreamWatchdog, |_seed| {
                Err("baseline regressed".to_owned())
            })
            .with_canary("canary_1", "caught canary", "[INV-3.1]", |_seed| {
                Err("[INV-3.1] caught".to_owned())
            }),
        );

        let report = suite.run(99);
        assert!(!report.all_passed());
        assert_eq!(report.failed_baselines().len(), 1);
        report.assert_all_caught();
    }

    #[test]
    #[should_panic(expected = "expected_invariant must be non-empty")]
    fn canary_mutation_rejects_empty_expected_invariant() {
        let _ = CanaryMutation::new("blank_matcher", "invalid wildcard", "   ", |_seed| {
            Err("anything".to_owned())
        });
    }
}
