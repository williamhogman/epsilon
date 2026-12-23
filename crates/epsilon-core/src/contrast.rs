//! Pure deterministic Layer-2 contrastive adoption gate (`[D4]`, `PR-01`, `PR-08`).
//!
//! Evaluates a baseline arm against zero or more candidate arms on identical offline
//! primary probes and strictly disjoint mandatory/optional regression controls. Fails
//! closed on unknown input fields, unsafe identifiers, schema errors, overlapping
//! primary/control case IDs, missing mandatory controls, suite mismatches, ungraded
//! outcomes, verdict leaks, missing or identical provenance, confounded (non-isolated)
//! baseline or candidate provenance, symmetric baseline/candidate budget violations,
//! mandatory control failures (even when baseline also fails), and ties. Baseline is
//! ALWAYS retained in the pool (`KeepBase` is first-class).
//!
//! Scope notes:
//! - `provenance_ref` is caller-declared metadata, not cryptographic authentication.
//! - Omitting `budgets.require_matched_requests` and `budgets.max_*` leaves
//!   request/token/cost budgets unconstrained; callers requiring matched-cost discipline
//!   must declare `budgets.require_matched_requests: true` and/or explicit `max_*` caps.
//!
//! Strictly deterministic: uses only `BTreeMap`/`BTreeSet`, performs zero I/O, and reads
//! zero wall-clock or ambient state (`PR-01`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

/// Current schema version for [`ContrastTrial`] and [`ContrastReport`].
pub const CONTRAST_TRIAL_SCHEMA_VERSION: u32 = 1;

/// Maximum byte length allowed for `trial_id`, `arm_id`, `case_id`, and `provenance_ref` (`PR-08`).
pub const MAX_CONTRAST_ID_LEN: usize = 128;

fn default_true() -> bool {
    true
}

/// Fail-closed validator for contrastive identifiers and provenance refs (`PR-08`).
///
/// Permits only non-empty ASCII strings of length `1..=128` using `[A-Za-z0-9._:/-]`.
/// Strictly rejects whitespace, line breaks (`\r`, `\n`), backticks (`` ` ``), pipes (`|`),
/// `@mentions`, and control characters so identifiers can never inject Markdown or Board routing.
pub fn is_safe_contrast_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CONTRAST_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Deterministic grading outcome for a single probe or control case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseOutcome {
    Pass,
    Fail,
    Ungraded,
}

impl fmt::Display for CaseOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => f.write_str("pass"),
            Self::Fail => f.write_str("fail"),
            Self::Ungraded => f.write_str("ungraded"),
        }
    }
}

/// Outcome of one named primary probe or control case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResult {
    pub case_id: String,
    pub outcome: CaseOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Explicit specification for a control case. Defaults to `mandatory = true` (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlSpec {
    pub case_id: String,
    #[serde(default = "default_true")]
    pub mandatory: bool,
}

/// Provenance classification of arm evidence (`PR-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    SourceIsolated,
    BinaryComparison,
    PriorTransfer,
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceIsolated => f.write_str("source_isolated"),
            Self::BinaryComparison => f.write_str("binary_comparison"),
            Self::PriorTransfer => f.write_str("prior_transfer"),
        }
    }
}

/// Measured evidence for a single baseline or candidate arm.
///
/// Note: `provenance_ref` is caller-declared metadata, not cryptographic authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArmEvidence {
    pub arm_id: String,
    pub evidence_kind: EvidenceKind,
    pub source_isolated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    #[serde(default)]
    pub verdict_leak_detected: bool,
    pub primary: Vec<CaseResult>,
    #[serde(default)]
    pub controls: Vec<CaseResult>,
}

/// Optional budget parity and ceiling constraints for a contrastive trial.
///
/// Omitting `require_matched_requests` and `max_*` leaves request/token/cost budgets
/// unconstrained. Callers requiring matched-cost discipline must declare
/// `require_matched_requests: true` and/or explicit `max_*` caps (enforced symmetrically on
/// both baseline and candidates).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContrastBudgets {
    pub require_matched_requests: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_micros: Option<u64>,
}

/// Complete offline contrastive evaluation trial input (`schema_version == 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContrastTrial {
    pub schema_version: u32,
    pub trial_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub controls_spec: Vec<ControlSpec>,
    #[serde(default)]
    pub budgets: ContrastBudgets,
    pub baseline: ArmEvidence,
    #[serde(default)]
    pub candidates: Vec<ArmEvidence>,
}

/// Explicit machine-readable rejection reason attached to an ineligible candidate arm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RejectionReason {
    MismatchedSuite {
        detail: String,
    },
    DuplicateCase {
        suite: String,
        case_id: String,
    },
    UngradedOutcome {
        suite: String,
        case_id: String,
    },
    VerdictLeakDetected,
    ConfoundedBaseline {
        baseline_evidence_kind: EvidenceKind,
        baseline_source_isolated: bool,
    },
    ConfoundedSource {
        evidence_kind: EvidenceKind,
        source_isolated: bool,
    },
    MissingProvenance {
        missing_baseline: bool,
        missing_candidate: bool,
    },
    IdenticalProvenance,
    UnmatchedBudget {
        baseline_requests: Option<u64>,
        candidate_requests: Option<u64>,
    },
    MissingBudgetMetric {
        metric: String,
    },
    BudgetExceeded {
        metric: String,
        observed: u64,
        limit: u64,
    },
    MandatoryControlFailed {
        case_id: String,
    },
    ControlRegressed {
        case_id: String,
    },
    PrimaryRegressed {
        case_id: String,
    },
    NoPrimaryGain {
        baseline_passed: usize,
        candidate_passed: usize,
    },
}

impl fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MismatchedSuite { detail } => write!(f, "mismatched_suite: {detail}"),
            Self::DuplicateCase { suite, case_id } => {
                write!(f, "duplicate_case ({suite}): {case_id}")
            }
            Self::UngradedOutcome { suite, case_id } => {
                write!(f, "ungraded_outcome ({suite}): {case_id}")
            }
            Self::VerdictLeakDetected => f.write_str("verdict_leak_detected"),
            Self::ConfoundedBaseline {
                baseline_evidence_kind,
                baseline_source_isolated,
            } => write!(
                f,
                "confounded_baseline (evidence_kind={baseline_evidence_kind}, source_isolated={baseline_source_isolated})"
            ),
            Self::ConfoundedSource {
                evidence_kind,
                source_isolated,
            } => write!(
                f,
                "confounded_source (evidence_kind={evidence_kind}, source_isolated={source_isolated})"
            ),
            Self::MissingProvenance {
                missing_baseline,
                missing_candidate,
            } => write!(
                f,
                "missing_provenance (missing_baseline={missing_baseline}, missing_candidate={missing_candidate})"
            ),
            Self::IdenticalProvenance => {
                f.write_str("identical_provenance (candidate matches baseline provenance_ref)")
            }
            Self::UnmatchedBudget {
                baseline_requests,
                candidate_requests,
            } => write!(
                f,
                "unmatched_budget (baseline_requests={}, candidate_requests={})",
                fmt_opt_u64(*baseline_requests),
                fmt_opt_u64(*candidate_requests)
            ),
            Self::MissingBudgetMetric { metric } => {
                write!(f, "missing_budget_metric ({metric})")
            }
            Self::BudgetExceeded {
                metric,
                observed,
                limit,
            } => write!(
                f,
                "budget_exceeded ({metric}: observed={observed} > limit={limit})"
            ),
            Self::MandatoryControlFailed { case_id } => {
                write!(f, "mandatory_control_failed: {case_id}")
            }
            Self::ControlRegressed { case_id } => write!(f, "control_regressed: {case_id}"),
            Self::PrimaryRegressed { case_id } => write!(f, "primary_regressed: {case_id}"),
            Self::NoPrimaryGain {
                baseline_passed,
                candidate_passed,
            } => write!(
                f,
                "no_primary_gain (candidate={candidate_passed} <= baseline={baseline_passed})"
            ),
        }
    }
}

/// Reason why the gate abstained and retained the baseline arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepBaseReason {
    NoCandidates,
    NoSignalOrTie,
    AllCandidatesRejected,
    AmbiguousTie,
}

impl fmt::Display for KeepBaseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCandidates => f.write_str("no_candidates"),
            Self::NoSignalOrTie => f.write_str("no_signal_or_tie"),
            Self::AllCandidatesRejected => f.write_str("all_candidates_rejected"),
            Self::AmbiguousTie => f.write_str("ambiguous_tie"),
        }
    }
}

/// Top-level fail-closed adoption decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ContrastDecision {
    InvalidEvidence {
        reasons: Vec<String>,
    },
    KeepBase {
        reason: KeepBaseReason,
    },
    Adopt {
        winner_arm_id: String,
        primary_gain: usize,
        mandatory_controls_passed: usize,
    },
}

/// Deterministic score summary for a single arm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmScoreSummary {
    pub arm_id: String,
    pub evidence_kind: EvidenceKind,
    pub source_isolated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_ref: Option<String>,
    pub primary_passed: usize,
    pub primary_total: usize,
    pub mandatory_controls_passed: usize,
    pub mandatory_controls_total: usize,
    pub optional_controls_passed: usize,
    pub optional_controls_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
}

/// Per-candidate evaluation outcome with every rejection reason reported transparently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateAssessment {
    pub arm_id: String,
    pub eligible: bool,
    pub score: ArmScoreSummary,
    pub rejections: Vec<RejectionReason>,
}

/// Full deterministic contrastive evaluation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContrastReport {
    pub schema_version: u32,
    pub trial_id: String,
    #[serde(default)]
    pub budgets: ContrastBudgets,
    pub decision: ContrastDecision,
    pub baseline: ArmScoreSummary,
    pub candidates: Vec<CandidateAssessment>,
}

fn validate_safe_id_field(field: &str, value: &str, invalid_reasons: &mut Vec<String>) -> bool {
    if is_safe_contrast_id(value) {
        true
    } else {
        invalid_reasons.push(format!(
            "{field} must be 1..={MAX_CONTRAST_ID_LEN} ASCII chars from [A-Za-z0-9._:/-]"
        ));
        false
    }
}

/// Pure deterministic contrastive adoption gate (`PR-01`, `PR-08`).
pub fn evaluate_contrast(trial: &ContrastTrial) -> ContrastReport {
    let mut invalid_reasons: Vec<String> = Vec::new();

    if trial.schema_version != CONTRAST_TRIAL_SCHEMA_VERSION {
        invalid_reasons.push(format!(
            "unsupported schema_version {} (expected {})",
            trial.schema_version, CONTRAST_TRIAL_SCHEMA_VERSION
        ));
    }
    validate_safe_id_field("trial_id", &trial.trial_id, &mut invalid_reasons);
    let baseline_id_valid = validate_safe_id_field(
        "baseline.arm_id",
        &trial.baseline.arm_id,
        &mut invalid_reasons,
    );
    if let Some(ref prov) = trial.baseline.provenance_ref {
        validate_safe_id_field("baseline.provenance_ref", prov, &mut invalid_reasons);
    }
    if trial.baseline.primary.is_empty() {
        invalid_reasons.push("baseline.primary must contain at least one case".to_owned());
    }
    if trial.baseline.controls.is_empty() {
        invalid_reasons
            .push("baseline.controls must contain at least one mandatory control case".to_owned());
    }

    // Check unique safe arm IDs and safe candidate identifiers / provenance_refs.
    let mut seen_arms: BTreeSet<&str> = BTreeSet::new();
    if baseline_id_valid {
        seen_arms.insert(trial.baseline.arm_id.as_str());
    }
    for (idx, cand) in trial.candidates.iter().enumerate() {
        let arm_field = format!("candidates[{idx}].arm_id");
        if validate_safe_id_field(&arm_field, &cand.arm_id, &mut invalid_reasons)
            && !seen_arms.insert(cand.arm_id.as_str())
        {
            invalid_reasons.push(format!("duplicate arm_id '{}'", cand.arm_id));
        }
        if let Some(ref prov) = cand.provenance_ref {
            validate_safe_id_field(
                &format!("candidates[{idx}].provenance_ref"),
                prov,
                &mut invalid_reasons,
            );
        }
        for (cidx, case) in cand.primary.iter().enumerate() {
            validate_safe_id_field(
                &format!("candidates[{idx}].primary[{cidx}].case_id"),
                &case.case_id,
                &mut invalid_reasons,
            );
        }
        for (cidx, case) in cand.controls.iter().enumerate() {
            validate_safe_id_field(
                &format!("candidates[{idx}].controls[{cidx}].case_id"),
                &case.case_id,
                &mut invalid_reasons,
            );
        }
    }

    // Validate baseline primary suite.
    let mut baseline_primary: BTreeMap<&str, CaseOutcome> = BTreeMap::new();
    for (idx, case) in trial.baseline.primary.iter().enumerate() {
        if !validate_safe_id_field(
            &format!("baseline.primary[{idx}].case_id"),
            &case.case_id,
            &mut invalid_reasons,
        ) {
            continue;
        }
        if baseline_primary
            .insert(case.case_id.as_str(), case.outcome)
            .is_some()
        {
            invalid_reasons.push(format!(
                "baseline.primary contains duplicate case_id '{}'",
                case.case_id
            ));
        }
        if case.outcome == CaseOutcome::Ungraded {
            invalid_reasons.push(format!(
                "baseline.primary case '{}' has ungraded outcome",
                case.case_id
            ));
        }
    }

    // Validate baseline control suite.
    let mut baseline_controls: BTreeMap<&str, CaseOutcome> = BTreeMap::new();
    for (idx, case) in trial.baseline.controls.iter().enumerate() {
        if !validate_safe_id_field(
            &format!("baseline.controls[{idx}].case_id"),
            &case.case_id,
            &mut invalid_reasons,
        ) {
            continue;
        }
        if baseline_controls
            .insert(case.case_id.as_str(), case.outcome)
            .is_some()
        {
            invalid_reasons.push(format!(
                "baseline.controls contains duplicate case_id '{}'",
                case.case_id
            ));
        }
        if case.outcome == CaseOutcome::Ungraded {
            invalid_reasons.push(format!(
                "baseline.controls case '{}' has ungraded outcome",
                case.case_id
            ));
        }
    }

    if trial.baseline.verdict_leak_detected {
        invalid_reasons.push("baseline.verdict_leak_detected is true".to_owned());
    }

    // Primary probes and control suites MUST be strictly disjoint (counts only).
    let primary_control_overlap = baseline_primary
        .keys()
        .filter(|k| baseline_controls.contains_key(*k))
        .count();
    if primary_control_overlap > 0 {
        invalid_reasons.push(format!(
            "primary and controls suites must have disjoint case_ids ({primary_control_overlap} overlapping)"
        ));
    }

    // Build mandatory control specification map.
    // Fail-closed: if controls_spec is empty, every baseline control defaults to mandatory = true;
    // at least one control MUST have mandatory = true.
    let mut control_mandatory: BTreeMap<String, bool> = BTreeMap::new();
    if trial.controls_spec.is_empty() {
        for &cid in baseline_controls.keys() {
            control_mandatory.insert(cid.to_owned(), true);
        }
    } else {
        for (idx, spec) in trial.controls_spec.iter().enumerate() {
            if !validate_safe_id_field(
                &format!("controls_spec[{idx}].case_id"),
                &spec.case_id,
                &mut invalid_reasons,
            ) {
                continue;
            }
            if control_mandatory
                .insert(spec.case_id.clone(), spec.mandatory)
                .is_some()
            {
                invalid_reasons.push(format!(
                    "controls_spec contains duplicate case_id '{}'",
                    spec.case_id
                ));
            }
        }
        let spec_keys: BTreeSet<&str> = control_mandatory.keys().map(String::as_str).collect();
        let base_keys: BTreeSet<&str> = baseline_controls.keys().copied().collect();
        if spec_keys != base_keys {
            let missing_in_spec = base_keys.difference(&spec_keys).count();
            let extra_in_spec = spec_keys.difference(&base_keys).count();
            invalid_reasons.push(format!(
                "controls_spec keys do not match baseline.controls ({missing_in_spec} missing, {extra_in_spec} extra)"
            ));
        }
    }

    if !trial.baseline.controls.is_empty() && !control_mandatory.values().any(|&m| m) {
        invalid_reasons
            .push("controls_spec must designate at least one mandatory control".to_owned());
    }

    if trial.budgets.require_matched_requests && trial.baseline.requests.is_none() {
        invalid_reasons.push(
            "budgets.require_matched_requests is true but baseline.requests is missing".to_owned(),
        );
    }
    check_baseline_budget_cap(
        "requests",
        trial.baseline.requests,
        trial.budgets.max_requests,
        &mut invalid_reasons,
    );
    check_baseline_budget_cap(
        "tokens",
        trial.baseline.tokens,
        trial.budgets.max_tokens,
        &mut invalid_reasons,
    );
    check_baseline_budget_cap(
        "cost_micros",
        trial.baseline.cost_micros,
        trial.budgets.max_cost_micros,
        &mut invalid_reasons,
    );

    let mandatory_controls_total = control_mandatory.values().filter(|&&m| m).count();
    let optional_controls_total = control_mandatory
        .len()
        .saturating_sub(mandatory_controls_total);

    let baseline_summary = summarize_arm(
        &trial.baseline,
        &baseline_primary,
        &baseline_controls,
        &control_mandatory,
        mandatory_controls_total,
        optional_controls_total,
    );

    if !invalid_reasons.is_empty() {
        return ContrastReport {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: sanitize_id_for_report(&trial.trial_id),
            budgets: trial.budgets.clone(),
            decision: ContrastDecision::InvalidEvidence {
                reasons: invalid_reasons,
            },
            baseline: ArmScoreSummary {
                arm_id: sanitize_id_for_report(&baseline_summary.arm_id),
                provenance_ref: baseline_summary
                    .provenance_ref
                    .as_deref()
                    .map(sanitize_id_for_report),
                ..baseline_summary
            },
            candidates: Vec::new(),
        };
    }

    if trial.candidates.is_empty() {
        return ContrastReport {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: trial.trial_id.clone(),
            budgets: trial.budgets.clone(),
            decision: ContrastDecision::KeepBase {
                reason: KeepBaseReason::NoCandidates,
            },
            baseline: baseline_summary,
            candidates: Vec::new(),
        };
    }

    let base_primary_keys: BTreeSet<&str> = baseline_primary.keys().copied().collect();
    let base_control_keys: BTreeSet<&str> = baseline_controls.keys().copied().collect();
    let baseline_source_valid = trial.baseline.source_isolated
        && trial.baseline.evidence_kind == EvidenceKind::SourceIsolated;

    let mut assessments: Vec<CandidateAssessment> = Vec::with_capacity(trial.candidates.len());

    for cand in &trial.candidates {
        let mut rejections: Vec<RejectionReason> = Vec::new();
        let mut cand_primary: BTreeMap<&str, CaseOutcome> = BTreeMap::new();
        let mut cand_controls: BTreeMap<&str, CaseOutcome> = BTreeMap::new();
        let mut primary_has_dups = false;
        let mut controls_has_dups = false;
        let mut ungraded_primary: BTreeSet<&str> = BTreeSet::new();
        let mut ungraded_controls: BTreeSet<&str> = BTreeSet::new();

        for case in &cand.primary {
            if case.outcome == CaseOutcome::Ungraded {
                ungraded_primary.insert(case.case_id.as_str());
            }
            if cand_primary.contains_key(case.case_id.as_str()) {
                primary_has_dups = true;
                rejections.push(RejectionReason::DuplicateCase {
                    suite: "primary".to_owned(),
                    case_id: case.case_id.clone(),
                });
            } else {
                cand_primary.insert(case.case_id.as_str(), case.outcome);
            }
        }

        for case in &cand.controls {
            if case.outcome == CaseOutcome::Ungraded {
                ungraded_controls.insert(case.case_id.as_str());
            }
            if cand_controls.contains_key(case.case_id.as_str()) {
                controls_has_dups = true;
                rejections.push(RejectionReason::DuplicateCase {
                    suite: "controls".to_owned(),
                    case_id: case.case_id.clone(),
                });
            } else {
                cand_controls.insert(case.case_id.as_str(), case.outcome);
            }
        }

        // Linear suite-cardinality and key-set equality check vs baseline (counts only; never
        // enumerates missing/extra case IDs to prevent output amplification).
        let primary_suite_matched = if cand.primary.len() != trial.baseline.primary.len() {
            rejections.push(RejectionReason::MismatchedSuite {
                detail: format!(
                    "primary case count mismatch: baseline={}, candidate={}",
                    trial.baseline.primary.len(),
                    cand.primary.len()
                ),
            });
            false
        } else {
            let cand_primary_keys: BTreeSet<&str> = cand_primary.keys().copied().collect();
            if cand_primary_keys == base_primary_keys {
                !primary_has_dups
            } else {
                let missing = base_primary_keys.difference(&cand_primary_keys).count();
                let extra = cand_primary_keys.difference(&base_primary_keys).count();
                rejections.push(RejectionReason::MismatchedSuite {
                    detail: format!(
                        "primary case ID set differs from baseline ({missing} missing, {extra} extra)"
                    ),
                });
                false
            }
        };

        let controls_suite_matched = if cand.controls.len() != trial.baseline.controls.len() {
            rejections.push(RejectionReason::MismatchedSuite {
                detail: format!(
                    "controls case count mismatch: baseline={}, candidate={}",
                    trial.baseline.controls.len(),
                    cand.controls.len()
                ),
            });
            false
        } else {
            let cand_control_keys: BTreeSet<&str> = cand_controls.keys().copied().collect();
            if cand_control_keys == base_control_keys {
                !controls_has_dups
            } else {
                let missing = base_control_keys.difference(&cand_control_keys).count();
                let extra = cand_control_keys.difference(&base_control_keys).count();
                rejections.push(RejectionReason::MismatchedSuite {
                    detail: format!(
                        "controls case ID set differs from baseline ({missing} missing, {extra} extra)"
                    ),
                });
                false
            }
        };

        if cand.verdict_leak_detected {
            rejections.push(RejectionReason::VerdictLeakDetected);
        }

        for cid in &ungraded_primary {
            rejections.push(RejectionReason::UngradedOutcome {
                suite: "primary".to_owned(),
                case_id: (*cid).to_owned(),
            });
        }
        for cid in &ungraded_controls {
            rejections.push(RejectionReason::UngradedOutcome {
                suite: "controls".to_owned(),
                case_id: (*cid).to_owned(),
            });
        }

        // Baseline & candidate provenance isolation checks (PR-08).
        if !baseline_source_valid {
            rejections.push(RejectionReason::ConfoundedBaseline {
                baseline_evidence_kind: trial.baseline.evidence_kind,
                baseline_source_isolated: trial.baseline.source_isolated,
            });
        }
        if !(cand.source_isolated && cand.evidence_kind == EvidenceKind::SourceIsolated) {
            rejections.push(RejectionReason::ConfoundedSource {
                evidence_kind: cand.evidence_kind,
                source_isolated: cand.source_isolated,
            });
        }
        let missing_baseline_prov = trial.baseline.provenance_ref.is_none();
        let missing_candidate_prov = cand.provenance_ref.is_none();
        if missing_baseline_prov || missing_candidate_prov {
            rejections.push(RejectionReason::MissingProvenance {
                missing_baseline: missing_baseline_prov,
                missing_candidate: missing_candidate_prov,
            });
        } else if let (Some(base_prov), Some(cand_prov)) = (
            trial.baseline.provenance_ref.as_deref(),
            cand.provenance_ref.as_deref(),
        ) && base_prov == cand_prov
        {
            rejections.push(RejectionReason::IdenticalProvenance);
        }

        // Budget parity and ceiling checks (fail closed when cap is set and metric is missing).
        if trial.budgets.require_matched_requests && cand.requests != trial.baseline.requests {
            rejections.push(RejectionReason::UnmatchedBudget {
                baseline_requests: trial.baseline.requests,
                candidate_requests: cand.requests,
            });
        }
        check_budget_cap(
            "requests",
            cand.requests,
            trial.budgets.max_requests,
            &mut rejections,
        );
        check_budget_cap(
            "tokens",
            cand.tokens,
            trial.budgets.max_tokens,
            &mut rejections,
        );
        check_budget_cap(
            "cost_micros",
            cand.cost_micros,
            trial.budgets.max_cost_micros,
            &mut rejections,
        );

        // Absolute mandatory controls + non-mandatory control non-regression (only when the
        // control suite matches baseline, keeping mismatched candidates strictly linear).
        if controls_suite_matched {
            for (&cid, &base_outcome) in &baseline_controls {
                let is_mandatory = control_mandatory.get(cid).copied().unwrap_or(true);
                if let Some(&cand_outcome) = cand_controls.get(cid)
                    && cand_outcome == CaseOutcome::Fail
                {
                    if is_mandatory {
                        rejections.push(RejectionReason::MandatoryControlFailed {
                            case_id: cid.to_owned(),
                        });
                    } else if base_outcome == CaseOutcome::Pass {
                        rejections.push(RejectionReason::ControlRegressed {
                            case_id: cid.to_owned(),
                        });
                    }
                }
            }
        }

        // Primary non-regression (only when the primary suite matches baseline).
        if primary_suite_matched {
            for (&cid, &base_outcome) in &baseline_primary {
                if let Some(&cand_outcome) = cand_primary.get(cid)
                    && base_outcome == CaseOutcome::Pass
                    && cand_outcome == CaseOutcome::Fail
                {
                    rejections.push(RejectionReason::PrimaryRegressed {
                        case_id: cid.to_owned(),
                    });
                }
            }
        }

        let score = summarize_arm(
            cand,
            &cand_primary,
            &cand_controls,
            &control_mandatory,
            mandatory_controls_total,
            optional_controls_total,
        );

        // Strict primary gain when primary suite is cleanly matched and graded.
        if primary_suite_matched
            && ungraded_primary.is_empty()
            && score.primary_passed <= baseline_summary.primary_passed
        {
            rejections.push(RejectionReason::NoPrimaryGain {
                baseline_passed: baseline_summary.primary_passed,
                candidate_passed: score.primary_passed,
            });
        }

        let eligible = rejections.is_empty();
        assessments.push(CandidateAssessment {
            arm_id: cand.arm_id.clone(),
            eligible,
            score,
            rejections,
        });
    }

    let eligible: Vec<&CandidateAssessment> = assessments.iter().filter(|a| a.eligible).collect();

    let decision = if eligible.is_empty() {
        let all_only_no_gain = assessments.iter().all(|a| {
            a.rejections.len() == 1
                && matches!(a.rejections[0], RejectionReason::NoPrimaryGain { .. })
        });
        ContrastDecision::KeepBase {
            reason: if all_only_no_gain {
                KeepBaseReason::NoSignalOrTie
            } else {
                KeepBaseReason::AllCandidatesRejected
            },
        }
    } else {
        select_winner(&baseline_summary, &eligible)
    };

    ContrastReport {
        schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
        trial_id: trial.trial_id.clone(),
        budgets: trial.budgets.clone(),
        decision,
        baseline: baseline_summary,
        candidates: assessments,
    }
}

fn check_baseline_budget_cap(
    metric: &str,
    observed: Option<u64>,
    limit: Option<u64>,
    invalid_reasons: &mut Vec<String>,
) {
    let Some(cap) = limit else {
        return;
    };
    match observed {
        Some(obs) if obs > cap => {
            invalid_reasons.push(format!(
                "baseline.{metric} ({obs}) exceeds budgets.max_{metric} ({cap})"
            ));
        }
        Some(_) => {}
        None => {
            invalid_reasons.push(format!(
                "baseline.{metric} is missing while budgets.max_{metric}={cap} is enforced"
            ));
        }
    }
}

fn check_budget_cap(
    metric: &str,
    observed: Option<u64>,
    limit: Option<u64>,
    rejections: &mut Vec<RejectionReason>,
) {
    let Some(cap) = limit else {
        return;
    };
    match observed {
        Some(obs) if obs > cap => {
            rejections.push(RejectionReason::BudgetExceeded {
                metric: metric.to_owned(),
                observed: obs,
                limit: cap,
            });
        }
        Some(_) => {}
        None => {
            rejections.push(RejectionReason::MissingBudgetMetric {
                metric: metric.to_owned(),
            });
        }
    }
}

fn summarize_arm(
    arm: &ArmEvidence,
    primary_map: &BTreeMap<&str, CaseOutcome>,
    controls_map: &BTreeMap<&str, CaseOutcome>,
    control_mandatory: &BTreeMap<String, bool>,
    mandatory_controls_total: usize,
    optional_controls_total: usize,
) -> ArmScoreSummary {
    let primary_total = primary_map.len();
    let primary_passed = primary_map
        .values()
        .filter(|&&o| o == CaseOutcome::Pass)
        .count();

    let mut mandatory_controls_passed = 0usize;
    let mut optional_controls_passed = 0usize;

    for (&cid, &outcome) in controls_map {
        if outcome == CaseOutcome::Pass
            && let Some(&is_mandatory) = control_mandatory.get(cid)
        {
            if is_mandatory {
                mandatory_controls_passed += 1;
            } else {
                optional_controls_passed += 1;
            }
        }
    }

    ArmScoreSummary {
        arm_id: arm.arm_id.clone(),
        evidence_kind: arm.evidence_kind,
        source_isolated: arm.source_isolated,
        provenance_ref: arm.provenance_ref.clone(),
        primary_passed,
        primary_total,
        mandatory_controls_passed,
        mandatory_controls_total,
        optional_controls_passed,
        optional_controls_total,
        requests: arm.requests,
        tokens: arm.tokens,
        cost_micros: arm.cost_micros,
    }
}

fn select_winner(
    baseline: &ArmScoreSummary,
    eligible: &[&CandidateAssessment],
) -> ContrastDecision {
    let best_pair = eligible
        .iter()
        .map(|a| (a.score.primary_passed, a.score.optional_controls_passed))
        .max()
        .expect("eligible slice is non-empty");

    let top: Vec<&CandidateAssessment> = eligible
        .iter()
        .copied()
        .filter(|a| (a.score.primary_passed, a.score.optional_controls_passed) == best_pair)
        .collect();

    if top.len() == 1 {
        let winner = top[0];
        return ContrastDecision::Adopt {
            winner_arm_id: winner.arm_id.clone(),
            primary_gain: winner
                .score
                .primary_passed
                .saturating_sub(baseline.primary_passed),
            mandatory_controls_passed: winner.score.mandatory_controls_passed,
        };
    }

    // Tie-break on lower `requests` ONLY when ALL tied top candidates report `Some(requests)`.
    if top.iter().all(|a| a.score.requests.is_some()) {
        let min_req = top
            .iter()
            .filter_map(|a| a.score.requests)
            .min()
            .expect("all top candidates have requests");
        let req_winners: Vec<&CandidateAssessment> = top
            .into_iter()
            .filter(|a| a.score.requests == Some(min_req))
            .collect();
        if req_winners.len() == 1 {
            let winner = req_winners[0];
            return ContrastDecision::Adopt {
                winner_arm_id: winner.arm_id.clone(),
                primary_gain: winner
                    .score
                    .primary_passed
                    .saturating_sub(baseline.primary_passed),
                mandatory_controls_passed: winner.score.mandatory_controls_passed,
            };
        }
    }

    ContrastDecision::KeepBase {
        reason: KeepBaseReason::AmbiguousTie,
    }
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "-".to_owned())
}

/// Sanitize an identifier when returning an `InvalidEvidence` report so raw untrusted characters
/// (line breaks, backticks, pipes, `@mentions`, or control chars) never propagate into reports.
fn sanitize_id_for_report(raw: &str) -> String {
    if is_safe_contrast_id(raw) {
        return raw.to_owned();
    }
    "<invalid-id>".to_owned()
}

/// Defense-in-depth single-line ASCII sanitizer for Markdown table cells and bullets (`PR-08`).
///
/// Strips line breaks (`\r`, `\n`), backticks (`` ` ``), pipes (`|`), `@`, and control characters
/// so untrusted data can never break Markdown formatting or inject `@mentions` into Board Cards.
fn sanitize_markdown_inline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_graphic() && !matches!(ch, '`' | '|' | '@') {
            out.push(ch);
        } else if ch == ' ' {
            out.push(' ');
        } else {
            out.push('_');
        }
    }
    out
}

fn format_budget_policy(budgets: &ContrastBudgets) -> String {
    let mut parts: Vec<String> = Vec::new();
    if budgets.require_matched_requests {
        parts.push("require_matched_requests=true".to_owned());
    }
    if let Some(n) = budgets.max_requests {
        parts.push(format!("max_requests={n}"));
    }
    if let Some(n) = budgets.max_tokens {
        parts.push(format!("max_tokens={n}"));
    }
    if let Some(n) = budgets.max_cost_micros {
        parts.push(format!("max_cost_micros={n}"));
    }
    if parts.is_empty() {
        "unconstrained".to_owned()
    } else {
        parts.join(", ")
    }
}

/// Format a deterministic, concise, advisory Markdown handoff report (`PR-01`, `PR-08`).
///
/// Strictly advisory (non-authoritative; NOT a Reviewer verdict). Write to a file, verify exit
/// status `0`, and hand off only via explicit `epsilon card post --kind handoff` or plain
/// `epsilon board post --file <path>`. Never interpolates raw `description` or `detail`, and
/// sanitizes all rendered fields against embedded line breaks, backticks, pipes, and `@mentions`.
pub fn format_contrast_review_markdown(report: &ContrastReport) -> String {
    let mut out = String::new();
    let trial_id = sanitize_markdown_inline(&report.trial_id);
    let _ = writeln!(out, "## Contrastive Trial Advisory (Handoff): `{trial_id}`");
    let _ = writeln!(out);

    match &report.decision {
        ContrastDecision::Adopt {
            winner_arm_id,
            primary_gain,
            mandatory_controls_passed,
        } => {
            let winner = sanitize_markdown_inline(winner_arm_id);
            let _ = writeln!(
                out,
                "**Advisory Decision (non-authoritative):** `ADOPT` winner=`{winner}` (primary_gain=+{primary_gain}, mandatory_controls_passed={mandatory_controls_passed}/{})",
                report.baseline.mandatory_controls_total
            );
        }
        ContrastDecision::KeepBase { reason } => {
            let _ = writeln!(
                out,
                "**Advisory Decision (non-authoritative):** `KEEP_BASE` (reason=`{reason}`)"
            );
        }
        ContrastDecision::InvalidEvidence { reasons } => {
            let _ = writeln!(
                out,
                "**Advisory Decision (non-authoritative):** `INVALID_EVIDENCE` ({} validation error(s))",
                reasons.len()
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "### Validation Errors");
            for r in reasons {
                let _ = writeln!(out, "- {}", sanitize_markdown_inline(r));
            }
        }
    }

    let _ = writeln!(
        out,
        "**Budget policy:** {}",
        format_budget_policy(&report.budgets)
    );
    let _ = writeln!(
        out,
        "**Provenance note:** `provenance_ref` is caller-declared metadata, not cryptographic authentication."
    );

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Arm | Role | Evidence | Isolated | Provenance | Primary | Mandatory Controls | Optional Controls | Requests | Status |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );

    let b = &report.baseline;
    let b_arm = sanitize_markdown_inline(&b.arm_id);
    let b_prov = b
        .provenance_ref
        .as_deref()
        .map(sanitize_markdown_inline)
        .unwrap_or_else(|| "-".to_owned());
    let _ = writeln!(
        out,
        "| `{b_arm}` | baseline | `{}` | {} | `{b_prov}` | {}/{} | {}/{} | {}/{} | {} | baseline |",
        b.evidence_kind,
        b.source_isolated,
        b.primary_passed,
        b.primary_total,
        b.mandatory_controls_passed,
        b.mandatory_controls_total,
        b.optional_controls_passed,
        b.optional_controls_total,
        fmt_opt_u64(b.requests),
    );

    for cand in &report.candidates {
        let s = &cand.score;
        let c_arm = sanitize_markdown_inline(&s.arm_id);
        let c_prov = s
            .provenance_ref
            .as_deref()
            .map(sanitize_markdown_inline)
            .unwrap_or_else(|| "-".to_owned());
        let status = match &report.decision {
            ContrastDecision::Adopt { winner_arm_id, .. } if winner_arm_id == &cand.arm_id => {
                "winner".to_owned()
            }
            _ if cand.eligible => "eligible".to_owned(),
            _ => format!("rejected ({})", cand.rejections.len()),
        };
        let _ = writeln!(
            out,
            "| `{c_arm}` | candidate | `{}` | {} | `{c_prov}` | {}/{} | {}/{} | {}/{} | {} | {} |",
            s.evidence_kind,
            s.source_isolated,
            s.primary_passed,
            s.primary_total,
            s.mandatory_controls_passed,
            s.mandatory_controls_total,
            s.optional_controls_passed,
            s.optional_controls_total,
            fmt_opt_u64(s.requests),
            status,
        );
    }

    let rejected: Vec<&CandidateAssessment> = report
        .candidates
        .iter()
        .filter(|c| !c.rejections.is_empty())
        .collect();
    if !rejected.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Candidate Rejections");
        for cand in rejected {
            let c_arm = sanitize_markdown_inline(&cand.arm_id);
            let _ = writeln!(out, "- `{c_arm}`:");
            for reason in &cand.rejections {
                let reason_text = sanitize_markdown_inline(&reason.to_string());
                let _ = writeln!(out, "  - `{reason_text}`");
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(id: &str, outcome: CaseOutcome) -> CaseResult {
        CaseResult {
            case_id: id.to_owned(),
            outcome,
            detail: None,
        }
    }

    fn isolated_arm(
        id: &str,
        primary: Vec<CaseResult>,
        controls: Vec<CaseResult>,
        requests: Option<u64>,
    ) -> ArmEvidence {
        ArmEvidence {
            arm_id: id.to_owned(),
            evidence_kind: EvidenceKind::SourceIsolated,
            source_isolated: true,
            provenance_ref: Some(format!("worktree:{id}")),
            requests,
            tokens: None,
            cost_micros: None,
            verdict_leak_detected: false,
            primary,
            controls,
        }
    }

    #[test]
    fn default_controls_spec_treats_all_baseline_controls_as_mandatory() {
        let trial = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "default-mandatory".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                vec![case("c1", CaseOutcome::Fail)],
                Some(2),
            ),
            candidates: vec![isolated_arm(
                "cand",
                vec![case("p1", CaseOutcome::Pass)],
                vec![case("c1", CaseOutcome::Fail)],
                Some(2),
            )],
        };

        let report = evaluate_contrast(&trial);
        assert_eq!(
            report.decision,
            ContrastDecision::KeepBase {
                reason: KeepBaseReason::AllCandidatesRejected
            }
        );
        assert_eq!(report.baseline.mandatory_controls_total, 1);
        assert_eq!(
            report.candidates[0].rejections,
            vec![RejectionReason::MandatoryControlFailed {
                case_id: "c1".to_owned()
            }]
        );
    }

    #[test]
    fn deny_unknown_fields_rejects_misspelled_json_keys() {
        let bad_budget_key = r#"{
            "schema_version": 1,
            "trial_id": "typo-test",
            "budgets": { "max_request": 10 },
            "baseline": {
                "arm_id": "base",
                "evidence_kind": "source_isolated",
                "source_isolated": true,
                "provenance_ref": "git:abc123",
                "primary": [{"case_id": "p1", "outcome": "pass"}],
                "controls": [{"case_id": "c1", "outcome": "pass"}]
            },
            "candidates": []
        }"#;
        let err = serde_json::from_str::<ContrastTrial>(bad_budget_key)
            .expect_err("misspelled max_request must fail closed at parse time");
        assert!(err.to_string().contains("unknown field"));

        let bad_arm_key = r#"{
            "schema_version": 1,
            "trial_id": "typo-arm",
            "baseline": {
                "arm_id": "base",
                "evidence_kind": "source_isolated",
                "source_isolate": true,
                "source_isolated": true,
                "primary": [{"case_id": "p1", "outcome": "pass"}],
                "controls": [{"case_id": "c1", "outcome": "pass"}]
            }
        }"#;
        assert!(serde_json::from_str::<ContrastTrial>(bad_arm_key).is_err());
    }

    #[test]
    fn empty_controls_and_zero_mandatory_controls_fail_closed() {
        let empty_controls = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "empty-ctrls".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                Vec::new(),
                Some(1),
            ),
            candidates: vec![isolated_arm(
                "cand",
                vec![case("p1", CaseOutcome::Pass)],
                Vec::new(),
                Some(1),
            )],
        };
        assert!(matches!(
            evaluate_contrast(&empty_controls).decision,
            ContrastDecision::InvalidEvidence { .. }
        ));

        let zero_mandatory = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "zero-mandatory".to_owned(),
            description: None,
            controls_spec: vec![ControlSpec {
                case_id: "opt1".to_owned(),
                mandatory: false,
            }],
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                vec![case("opt1", CaseOutcome::Pass)],
                Some(1),
            ),
            candidates: vec![isolated_arm(
                "cand",
                vec![case("p1", CaseOutcome::Pass)],
                vec![case("opt1", CaseOutcome::Pass)],
                Some(1),
            )],
        };
        assert!(matches!(
            evaluate_contrast(&zero_mandatory).decision,
            ContrastDecision::InvalidEvidence { .. }
        ));
    }

    #[test]
    fn confounded_baseline_and_missing_provenance_reject_adoption() {
        let mut prior_base = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "prior-transfer-base".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: ArmEvidence {
                evidence_kind: EvidenceKind::PriorTransfer,
                source_isolated: true,
                provenance_ref: None,
                ..isolated_arm(
                    "base",
                    vec![case("p1", CaseOutcome::Fail)],
                    vec![case("c1", CaseOutcome::Pass)],
                    Some(2),
                )
            },
            candidates: vec![ArmEvidence {
                provenance_ref: None,
                ..isolated_arm(
                    "cand",
                    vec![case("p1", CaseOutcome::Pass)],
                    vec![case("c1", CaseOutcome::Pass)],
                    Some(2),
                )
            }],
        };

        let report = evaluate_contrast(&prior_base);
        assert_eq!(
            report.decision,
            ContrastDecision::KeepBase {
                reason: KeepBaseReason::AllCandidatesRejected
            }
        );
        assert!(
            report.candidates[0]
                .rejections
                .contains(&RejectionReason::ConfoundedBaseline {
                    baseline_evidence_kind: EvidenceKind::PriorTransfer,
                    baseline_source_isolated: true,
                })
        );
        assert!(
            report.candidates[0]
                .rejections
                .contains(&RejectionReason::MissingProvenance {
                    missing_baseline: true,
                    missing_candidate: true,
                })
        );

        // Once baseline is isolated and both provenance refs are present, adoption succeeds.
        prior_base.baseline.evidence_kind = EvidenceKind::SourceIsolated;
        prior_base.baseline.provenance_ref = Some("git:base001".to_owned());
        prior_base.candidates[0].provenance_ref = Some("git:cand002".to_owned());
        assert_eq!(
            evaluate_contrast(&prior_base).decision,
            ContrastDecision::Adopt {
                winner_arm_id: "cand".to_owned(),
                primary_gain: 1,
                mandatory_controls_passed: 1,
            }
        );
    }

    #[test]
    fn unsafe_ids_rejected_and_never_echoed_raw_into_markdown() {
        let hostile = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "bad\n@coordinator|`inject`".to_owned(),
            description: Some("raw @coordinator | `desc`\nline2".to_owned()),
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: ArmEvidence {
                provenance_ref: Some("ref @user|bad".to_owned()),
                ..isolated_arm(
                    "base|@admin",
                    vec![case("p1\n@user", CaseOutcome::Fail)],
                    vec![case("c1`tick`", CaseOutcome::Pass)],
                    Some(2),
                )
            },
            candidates: vec![isolated_arm(
                "cand @boss",
                vec![case("p1\n@user", CaseOutcome::Pass)],
                vec![case("c1`tick`", CaseOutcome::Pass)],
                Some(2),
            )],
        };

        let report = evaluate_contrast(&hostile);
        assert!(matches!(
            report.decision,
            ContrastDecision::InvalidEvidence { .. }
        ));
        let md = format_contrast_review_markdown(&report);
        assert!(!md.contains("@coordinator"));
        assert!(!md.contains("@user"));
        assert!(!md.contains("@admin"));
        assert!(!md.contains("@boss"));
        assert!(!md.contains("inject"));
        assert!(!md.contains("line2"));
    }

    #[test]
    fn optional_control_regression_is_rejected_and_pass_breaks_ties() {
        let trial = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "opt-control".to_owned(),
            description: None,
            controls_spec: vec![
                ControlSpec {
                    case_id: "m1".to_owned(),
                    mandatory: true,
                },
                ControlSpec {
                    case_id: "opt1".to_owned(),
                    mandatory: false,
                },
            ],
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                vec![
                    case("m1", CaseOutcome::Pass),
                    case("opt1", CaseOutcome::Pass),
                ],
                Some(4),
            ),
            candidates: vec![
                isolated_arm(
                    "regresses-opt",
                    vec![case("p1", CaseOutcome::Pass)],
                    vec![
                        case("m1", CaseOutcome::Pass),
                        case("opt1", CaseOutcome::Fail),
                    ],
                    Some(4),
                ),
                isolated_arm(
                    "keeps-opt",
                    vec![case("p1", CaseOutcome::Pass)],
                    vec![
                        case("m1", CaseOutcome::Pass),
                        case("opt1", CaseOutcome::Pass),
                    ],
                    Some(4),
                ),
            ],
        };

        let report = evaluate_contrast(&trial);
        assert_eq!(
            report.decision,
            ContrastDecision::Adopt {
                winner_arm_id: "keeps-opt".to_owned(),
                primary_gain: 1,
                mandatory_controls_passed: 1,
            }
        );
        assert_eq!(
            report.candidates[0].rejections,
            vec![RejectionReason::ControlRegressed {
                case_id: "opt1".to_owned()
            }]
        );
    }

    #[test]
    fn markdown_formatter_is_deterministic_and_includes_rejections() {
        let trial = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "md-test".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                vec![case("c1", CaseOutcome::Pass)],
                Some(1),
            ),
            candidates: vec![],
        };
        let report = evaluate_contrast(&trial);
        let md1 = format_contrast_review_markdown(&report);
        let md2 = format_contrast_review_markdown(&report);
        assert_eq!(md1, md2);
        assert!(md1.contains("`KEEP_BASE`"));
        assert!(md1.contains("no_candidates"));
    }

    #[test]
    fn mismatched_suite_reports_counts_only_and_skips_spurious_per_case_regressions() {
        let trial = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "linear-mismatch".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![
                    case("alpha_probe", CaseOutcome::Pass),
                    case("beta_probe", CaseOutcome::Pass),
                    case("gamma_probe", CaseOutcome::Fail),
                ],
                vec![
                    case("ctrl_one", CaseOutcome::Pass),
                    case("ctrl_two", CaseOutcome::Pass),
                ],
                Some(5),
            ),
            candidates: vec![
                // Unequal cardinality: empty primary and empty controls.
                isolated_arm("cand-empty", vec![], vec![], Some(5)),
                // Equal cardinality, differing IDs.
                isolated_arm(
                    "cand-wrong-ids",
                    vec![
                        case("alpha_probe", CaseOutcome::Fail),
                        case("beta_probe", CaseOutcome::Fail),
                        case("delta_probe", CaseOutcome::Pass),
                    ],
                    vec![
                        case("ctrl_one", CaseOutcome::Fail),
                        case("ctrl_other", CaseOutcome::Fail),
                    ],
                    Some(5),
                ),
            ],
        };

        let report = evaluate_contrast(&trial);
        assert_eq!(
            report.decision,
            ContrastDecision::KeepBase {
                reason: KeepBaseReason::AllCandidatesRejected
            }
        );

        let empty = &report.candidates[0];
        assert_eq!(
            empty.rejections,
            vec![
                RejectionReason::MismatchedSuite {
                    detail: "primary case count mismatch: baseline=3, candidate=0".to_owned(),
                },
                RejectionReason::MismatchedSuite {
                    detail: "controls case count mismatch: baseline=2, candidate=0".to_owned(),
                },
            ]
        );
        let empty_json = serde_json::to_string(&empty.rejections).expect("serialize");
        assert!(!empty_json.contains("alpha_probe"));
        assert!(!empty_json.contains("ctrl_one"));

        let wrong_ids = &report.candidates[1];
        assert_eq!(
            wrong_ids.rejections,
            vec![
                RejectionReason::MismatchedSuite {
                    detail: "primary case ID set differs from baseline (1 missing, 1 extra)"
                        .to_owned(),
                },
                RejectionReason::MismatchedSuite {
                    detail: "controls case ID set differs from baseline (1 missing, 1 extra)"
                        .to_owned(),
                },
            ]
        );
        assert!(!wrong_ids.rejections.iter().any(|r| matches!(
            r,
            RejectionReason::PrimaryRegressed { .. }
                | RejectionReason::NoPrimaryGain { .. }
                | RejectionReason::MandatoryControlFailed { .. }
                | RejectionReason::ControlRegressed { .. }
        )));
    }

    #[test]
    fn disjoint_primary_controls_symmetric_baseline_caps_and_identical_provenance() {
        // 1. Overlapping primary/controls case_id -> InvalidEvidence (count-only).
        let overlap = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "overlap-ids".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("shared_id", CaseOutcome::Fail)],
                vec![case("shared_id", CaseOutcome::Pass)],
                Some(2),
            ),
            candidates: vec![isolated_arm(
                "cand",
                vec![case("shared_id", CaseOutcome::Pass)],
                vec![case("shared_id", CaseOutcome::Pass)],
                Some(2),
            )],
        };
        match evaluate_contrast(&overlap).decision {
            ContrastDecision::InvalidEvidence { reasons } => {
                assert!(
                    reasons
                        .iter()
                        .any(|r| r.contains("disjoint case_ids (1 overlapping)"))
                );
            }
            other => panic!("expected InvalidEvidence, got {other:?}"),
        }

        // 2. Symmetric baseline cap enforcement: absent baseline cost or baseline tokens > max_tokens -> InvalidEvidence.
        let missing_base_cost = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "missing-base-cost".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets {
                max_cost_micros: Some(500),
                ..ContrastBudgets::default()
            },
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                vec![case("c1", CaseOutcome::Pass)],
                Some(2),
            ),
            candidates: vec![ArmEvidence {
                cost_micros: Some(400),
                ..isolated_arm(
                    "cand",
                    vec![case("p1", CaseOutcome::Pass)],
                    vec![case("c1", CaseOutcome::Pass)],
                    Some(2),
                )
            }],
        };
        assert!(matches!(
            evaluate_contrast(&missing_base_cost).decision,
            ContrastDecision::InvalidEvidence { .. }
        ));

        let base_over_tokens = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "base-over-tokens".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets {
                max_tokens: Some(1_000),
                ..ContrastBudgets::default()
            },
            baseline: ArmEvidence {
                tokens: Some(1_500),
                ..isolated_arm(
                    "base",
                    vec![case("p1", CaseOutcome::Fail)],
                    vec![case("c1", CaseOutcome::Pass)],
                    Some(2),
                )
            },
            candidates: vec![],
        };
        assert!(matches!(
            evaluate_contrast(&base_over_tokens).decision,
            ContrastDecision::InvalidEvidence { .. }
        ));

        // 3. Per-arm rejection preserved for IdenticalProvenance and MissingBudgetMetric while
        // a valid sibling candidate is adopted cleanly.
        let mixed_pool = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "per-arm-independence".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets {
                max_tokens: Some(1_000),
                ..ContrastBudgets::default()
            },
            baseline: ArmEvidence {
                tokens: Some(800),
                ..isolated_arm(
                    "base",
                    vec![case("p1", CaseOutcome::Fail)],
                    vec![case("c1", CaseOutcome::Pass)],
                    Some(3),
                )
            },
            candidates: vec![
                ArmEvidence {
                    provenance_ref: Some("worktree:base".to_owned()),
                    tokens: None,
                    ..isolated_arm(
                        "cand-bad",
                        vec![case("p1", CaseOutcome::Pass)],
                        vec![case("c1", CaseOutcome::Pass)],
                        Some(3),
                    )
                },
                ArmEvidence {
                    tokens: Some(900),
                    ..isolated_arm(
                        "cand-good",
                        vec![case("p1", CaseOutcome::Pass)],
                        vec![case("c1", CaseOutcome::Pass)],
                        Some(3),
                    )
                },
            ],
        };
        let mixed_report = evaluate_contrast(&mixed_pool);
        assert_eq!(
            mixed_report.decision,
            ContrastDecision::Adopt {
                winner_arm_id: "cand-good".to_owned(),
                primary_gain: 1,
                mandatory_controls_passed: 1,
            }
        );
        assert_eq!(
            mixed_report.candidates[0].rejections,
            vec![
                RejectionReason::IdenticalProvenance,
                RejectionReason::MissingBudgetMetric {
                    metric: "tokens".to_owned(),
                },
            ]
        );
        assert!(mixed_report.candidates[1].eligible);

        // 4. Omitted budgets shows `Budget policy: unconstrained` vs `require_matched_requests: true`
        // rejecting requests 3 vs 500.
        let mut req_skew = ContrastTrial {
            schema_version: CONTRAST_TRIAL_SCHEMA_VERSION,
            trial_id: "budget-policy-visibility".to_owned(),
            description: None,
            controls_spec: Vec::new(),
            budgets: ContrastBudgets::default(),
            baseline: isolated_arm(
                "base",
                vec![case("p1", CaseOutcome::Fail)],
                vec![case("c1", CaseOutcome::Pass)],
                Some(3),
            ),
            candidates: vec![isolated_arm(
                "cand",
                vec![case("p1", CaseOutcome::Pass)],
                vec![case("c1", CaseOutcome::Pass)],
                Some(500),
            )],
        };
        let unconstrained = evaluate_contrast(&req_skew);
        assert!(matches!(
            unconstrained.decision,
            ContrastDecision::Adopt { .. }
        ));
        let md_unconstrained = format_contrast_review_markdown(&unconstrained);
        assert!(md_unconstrained.contains("**Budget policy:** unconstrained"));
        assert!(md_unconstrained.contains("caller-declared metadata"));

        req_skew.budgets.require_matched_requests = true;
        let matched = evaluate_contrast(&req_skew);
        assert_eq!(
            matched.decision,
            ContrastDecision::KeepBase {
                reason: KeepBaseReason::AllCandidatesRejected
            }
        );
        assert!(
            matched.candidates[0]
                .rejections
                .contains(&RejectionReason::UnmatchedBudget {
                    baseline_requests: Some(3),
                    candidate_requests: Some(500),
                })
        );
        let md_matched = format_contrast_review_markdown(&matched);
        assert!(md_matched.contains("**Budget policy:** require_matched_requests=true"));
    }
}
