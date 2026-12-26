"""Deterministic paired 1-variable ablation & fair-control evaluator + CLI.

Evaluates:
- EXP-4: Fair Team (M) vs. Matched Single-Agent Controls (S1, S2) at equal aggregate budget B
- EXP-3a: Raw Board vs. Evidence Gate + projection-time FAIL-invalidation (strictly separate from 3b)
- EXP-3b: Inline board.list vs. --gist + board show + --query (strictly separate from 3a)
- EXP-1: Lossless session.compact vs. opt-in safe swarm.renew (hard [D35] veto)
- EXP-2: Fresh-context Reviewer only vs. tracked turn-boundary peer_suggestion (arm B gated on arm A)

Pure Python standard library only. Zero paid API calls, zero external dependencies.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import controls as _controls  # type: ignore[import-not-found]
else:
    from . import controls as _controls

ArmReport = _controls.ArmReport
BUDGET_EPSILON = _controls.BUDGET_EPSILON
CALIBRATION_DISCLAIMER = _controls.CALIBRATION_DISCLAIMER
ExperimentSpec = _controls.ExperimentSpec
Verdict = _controls.Verdict
aggregate_arm_metrics = _controls.aggregate_arm_metrics
check_budget_parity = _controls.check_budget_parity
check_locked_controls = _controls.check_locked_controls
check_paired_trial_integrity = _controls.check_paired_trial_integrity
check_telemetry_completeness = _controls.check_telemetry_completeness
is_known_number = _controls.is_known_number
is_known_non_negative = _controls.is_known_non_negative
is_known_positive_int = _controls.is_known_positive_int
is_strict_bool = _controls.is_strict_bool
is_unit_interval = _controls.is_unit_interval
json_field_values = _controls.json_field_values
load_experiment_json = _controls.load_experiment_json
load_experiment_spec = _controls.load_experiment_spec
select_best_of_k_deterministic = _controls.select_best_of_k_deterministic


@dataclass(frozen=True)
class DecisionReport:
    """Deterministic paired-experiment decision report."""

    experiment_id: str
    verdict: Verdict
    reasons: tuple[str, ...]
    vetoes: tuple[str, ...]
    arm_summaries: Mapping[str, Mapping[str, float | int | None]]
    thresholds: Mapping[str, Mapping[str, Any]]
    calibration_disclaimer: str = CALIBRATION_DISCLAIMER

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "epsilon-paired-decision-report/v1",
            "experiment_id": self.experiment_id,
            "verdict": self.verdict.value,
            "reasons": list(self.reasons),
            "vetoes": list(self.vetoes),
            "arm_summaries": {k: dict(v) for k, v in self.arm_summaries.items()},
            "thresholds": {k: dict(v) for k, v in self.thresholds.items()},
            "calibration_disclaimer": self.calibration_disclaimer,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, allow_nan=False)

    def to_markdown(self) -> str:
        lines = [
            f"# Paired Experiment Decision: {self.experiment_id}",
            "",
            f"- Verdict: `{self.verdict.value}`",
            f"- Threshold calibration notice: {self.calibration_disclaimer}",
        ]
        if self.vetoes:
            lines.append("")
            lines.append("## Hard Vetoes Triggered")
            for v in self.vetoes:
                lines.append(f"- {v}")
        if self.reasons:
            lines.append("")
            lines.append("## Evaluation Reasons")
            for r in self.reasons:
                lines.append(f"- {r}")
        lines.append("")
        lines.append("## Arm Summaries")
        for arm_id, summary in self.arm_summaries.items():
            pr = summary.get("pass_rate")
            usd = summary.get("mean_estimated_usd")
            cpu = summary.get("mean_container_cpu_secs")
            wc = summary.get("mean_wall_clock_secs")
            lines.append(
                f"- `{arm_id}`: pass_rate={pr}, mean_usd={usd}, "
                f"mean_wall_clock_s={wc}, mean_cpu_s={cpu}"
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _serialize_thresholds(spec: ExperimentSpec) -> dict[str, dict[str, Any]]:
    return {k: v.to_dict() for k, v in spec.thresholds.items()}


def _require_threshold(spec: ExperimentSpec, name: str) -> float:
    if name not in spec.thresholds:
        raise ValueError(f"experiment spec '{spec.experiment_id}' missing required threshold '{name}'")
    return spec.thresholds[name].value


def _check_single_variable_isolation(
    spec: ExperimentSpec,
    control: ArmReport,
    treatment: ArmReport,
    forbidden_changed_flags: Sequence[str] = (),
) -> list[str]:
    """Fail closed unless strictly 1 treatment feature flag differs between arms."""
    errors: list[str] = []
    if len(spec.treatment_variables) != 1:
        errors.append(
            f"{spec.experiment_id}: requires strictly 1 treatment variable "
            f"(spec declares {list(spec.treatment_variables)})"
        )
        return errors

    expected_var = spec.treatment_variables[0]
    ctrl_keys = set(control.feature_flags.keys())
    treat_keys = set(treatment.feature_flags.keys())
    if ctrl_keys != treat_keys:
        errors.append(
            f"{spec.experiment_id}: control and treatment feature_flags key sets must match "
            f"(control={sorted(ctrl_keys)}, treatment={sorted(treat_keys)})"
        )

    all_keys = sorted(ctrl_keys | treat_keys)
    changed = [
        k
        for k in all_keys
        if (
            k not in control.feature_flags
            or k not in treatment.feature_flags
            or type(control.feature_flags[k]) is not type(treatment.feature_flags[k])
            or control.feature_flags[k] != treatment.feature_flags[k]
        )
    ]

    if not changed:
        errors.append(
            f"{spec.experiment_id}: no feature flag changed between control and treatment "
            f"(expected strictly '{expected_var}')"
        )
    elif len(changed) > 1:
        errors.append(
            f"{spec.experiment_id}: bundled multi-variable ablation rejected (strictly 1 "
            f"treatment variable permitted; found {len(changed)} changed flags: {changed})"
        )
    elif changed[0] != expected_var:
        errors.append(
            f"{spec.experiment_id}: changed feature flag '{changed[0]}' does not match "
            f"declared treatment variable '{expected_var}'"
        )

    # Enforce strict control=False and treatment=True for the declared treatment variable
    if control.feature_flags.get(expected_var) is not False:
        errors.append(
            f"{spec.experiment_id}: control arm must declare '{expected_var}=False' "
            f"(got {control.feature_flags.get(expected_var)!r})"
        )
    if treatment.feature_flags.get(expected_var) is not True:
        errors.append(
            f"{spec.experiment_id}: treatment arm must declare '{expected_var}=True' "
            f"(got {treatment.feature_flags.get(expected_var)!r})"
        )

    # Any boolean locked_controls key present in feature_flags must match the manifest on BOTH arms
    for lk, lv in spec.locked_controls.items():
        if is_strict_bool(lv):
            for arm_label, arm in (("control", control), ("treatment", treatment)):
                if lk in arm.feature_flags and arm.feature_flags[lk] is not lv:
                    errors.append(
                        f"{spec.experiment_id}: {arm_label} feature_flag '{lk}'="
                        f"{arm.feature_flags[lk]!r} violates locked_controls '{lk}'={lv!r}"
                    )

    for forbidden in forbidden_changed_flags:
        if control.feature_flags.get(forbidden) != treatment.feature_flags.get(forbidden):
            errors.append(
                f"{spec.experiment_id}: forbidden cross-experiment flag '{forbidden}' "
                "changed between arms (EXP-3a and EXP-3b must remain strictly separate)"
            )
    return errors


def _check_finite_aggregates(
    arm_summaries: Mapping[str, Mapping[str, float | int | None]],
    required_by_arm: Mapping[str, Sequence[str]],
) -> list[str]:
    """Fail closed if any aggregated decision metric is None or non-finite (inf/NaN)."""
    errors: list[str] = []
    for arm_id, keys in required_by_arm.items():
        summary = arm_summaries.get(arm_id, {})
        for key in keys:
            val = summary.get(key)
            if not is_known_number(val):
                errors.append(
                    f"arm '{arm_id}': aggregated metric '{key}' is missing or non-finite ({val!r})"
                )
    return errors


def _make_report(
    spec: ExperimentSpec,
    verdict: Verdict,
    reasons: Sequence[str],
    vetoes: Sequence[str],
    arms: Mapping[str, ArmReport],
) -> DecisionReport:
    return DecisionReport(
        experiment_id=spec.experiment_id,
        verdict=verdict,
        reasons=tuple(reasons),
        vetoes=tuple(vetoes),
        arm_summaries={k: aggregate_arm_metrics(v) for k, v in arms.items()},
        thresholds=_serialize_thresholds(spec),
        calibration_disclaimer=spec.calibration_disclaimer,
    )


# ---------------------------------------------------------------------------
# EXP-4: Fair Team (M) vs. Matched Single-Agent Controls (S1, S2) at Budget B
# ---------------------------------------------------------------------------


def evaluate_exp4_fair_team_controls(
    spec: ExperimentSpec,
    s1: ArmReport,
    s2: ArmReport,
    team_m: ArmReport,
) -> DecisionReport:
    """Evaluate EXP-4 (S1, S2, M) at equal aggregate budget B."""
    arms_map = {"S1": s1, "S2": s2, "M": team_m}
    arms_seq = (s1, s2, team_m)

    # 1. Spec & design integrity
    design_errors = spec.validate()
    if spec.experiment_id != "EXP-4":
        design_errors.append(f"expected experiment_id 'EXP-4', got '{spec.experiment_id}'")
    design_errors.extend(check_locked_controls(spec, arms_seq))
    design_errors.extend(check_paired_trial_integrity(spec, arms_map))

    # S1 & S2 must explicitly declare zero swarm/board/publish_nudge deadweight tax
    for tax_flag in ("swarm_enabled", "board_enabled", "publish_nudge"):
        if s1.feature_flags.get(tax_flag) is not False:
            design_errors.append(
                f"S1 clean single-agent baseline must explicitly declare '{tax_flag}=False' "
                f"(got {s1.feature_flags.get(tax_flag)!r}; zero deadweight tax required)"
            )
        if s2.feature_flags.get(tax_flag) is not False:
            design_errors.append(
                f"S2 best-of-K single-agent control must explicitly declare '{tax_flag}=False' "
                f"(got {s2.feature_flags.get(tax_flag)!r}; zero deadweight tax required)"
            )

    # M team arm must explicitly enable swarm & board topology (and keep publish_nudge off by default)
    for required_m_flag in ("swarm_enabled", "board_enabled"):
        if team_m.feature_flags.get(required_m_flag) is not True:
            design_errors.append(
                f"M team arm must explicitly declare '{required_m_flag}=True' "
                f"(got {team_m.feature_flags.get(required_m_flag)!r})"
            )
    if team_m.feature_flags.get("publish_nudge") is not False:
        design_errors.append(
            "M team arm must explicitly declare 'publish_nudge=False' "
            f"(got {team_m.feature_flags.get('publish_nudge')!r})"
        )

    # S1 topology check: single-agent baseline must not carry coordinator/worker roles
    for trial in s1.trials:
        for rs in trial.role_spends:
            if rs.role not in ("agent", "reviewer"):
                design_errors.append(
                    f"S1 trial '{trial.trial_id}' role_spends contains forbidden team role "
                    f"'{rs.role}' (only 'agent' and optional 'reviewer' permitted)"
                )

    if s2.llm_judge_used is True:
        design_errors.append("S2 must use deterministic test-count selection (zero LLM judge)")

    if design_errors:
        return _make_report(spec, Verdict.INVALID_EXPERIMENT_DESIGN, design_errors, (), arms_map)

    # 2. Budget parity check (before falsification; catches known budget overruns)
    allow_speed_overrun = ("M",) if spec.recommendation_mode == "speed_mode" else ()
    budget_errors = check_budget_parity(
        spec.budget, arms_seq, allow_speed_mode_overrun_for=allow_speed_overrun
    )
    if budget_errors:
        return _make_report(spec, Verdict.INVALID_UNMATCHED_BUDGET, budget_errors, (), arms_map)

    # 3. Telemetry completeness (unknown stays unknown; require role_spends on M)
    telemetry_errors = check_telemetry_completeness(
        arms_seq,
        required_trial_fields=("diff_hygiene",),
        require_role_spends_for=("M",),
    )
    # Require explicit swarm_overhead on M and explicit role coverage (coordinator, worker, reviewer)
    for trial in team_m.trials:
        prefix = f"arm 'M' trial '{trial.trial_id}'"
        if not is_unit_interval(trial.swarm_overhead):
            telemetry_errors.append(
                f"{prefix}: required metric 'swarm_overhead' missing or outside [0.0, 1.0]"
            )
        roles = {rs.role for rs in trial.role_spends}
        for required_role in ("coordinator", "worker", "reviewer"):
            if required_role not in roles:
                telemetry_errors.append(
                    f"{prefix}: role_spends missing required role '{required_role}' "
                    "(all team roles including fresh-context reviewer must be metered inside B)"
                )
        worker_roles = [rs for rs in trial.role_spends if rs.role == "worker"]
        if len(worker_roles) < spec.budget.worker_count_n:
            telemetry_errors.append(
                f"{prefix}: expected at least N={spec.budget.worker_count_n} worker role entries "
                f"(found {len(worker_roles)})"
            )

    # Verify S2 deterministic selection works cleanly on every trial
    for trial in s2.trials:
        if trial.s2_candidates:
            try:
                select_best_of_k_deterministic(trial.s2_candidates)
            except ValueError as exc:
                telemetry_errors.append(f"arm 'S2' trial '{trial.trial_id}': {exc}")

    if telemetry_errors:
        return _make_report(
            spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, telemetry_errors, (), arms_map
        )

    # Check explicit excess roles only after accounting for missing telemetry and budget errors.
    for arm, trials, role, limit in (
        ("S1", s1.trials, "agent", 1),
        ("M", team_m.trials, "worker", spec.budget.worker_count_n),
    ):
        for index, trial in enumerate(trials):
            count = sum(rs.role == role for rs in trial.role_spends)
            if count > limit:
                design_errors.append(
                    f"{arm} trial[{index}] role_spends has {count} '{role}' entries (maximum {limit})"
                )
    if design_errors:
        return _make_report(spec, Verdict.INVALID_EXPERIMENT_DESIGN, design_errors, (), arms_map)

    # 4. Pre-registered falsification criteria (#11, uncalibrated_proposed_default)
    s1_m = aggregate_arm_metrics(s1)
    s2_m = aggregate_arm_metrics(s2)
    m_m = aggregate_arm_metrics(team_m)
    agg_errors = _check_finite_aggregates(
        {"S1": s1_m, "S2": s2_m, "M": m_m},
        {
            "S1": ("pass_rate", "mean_diff_hygiene", "mean_estimated_usd", "mean_wall_clock_secs"),
            "S2": ("pass_rate", "mean_diff_hygiene"),
            "M": (
                "pass_rate",
                "mean_diff_hygiene",
                "mean_swarm_overhead",
                "mean_estimated_usd",
                "mean_wall_clock_secs",
            ),
        },
    )
    if agg_errors:
        return _make_report(spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, agg_errors, (), arms_map)

    s1_pass = float(s1_m["pass_rate"])  # type: ignore[arg-type]
    s2_pass = float(s2_m["pass_rate"])  # type: ignore[arg-type]
    m_pass = float(m_m["pass_rate"])  # type: ignore[arg-type]

    s1_hygiene = float(s1_m["mean_diff_hygiene"])  # type: ignore[arg-type]
    s2_hygiene = float(s2_m["mean_diff_hygiene"])  # type: ignore[arg-type]
    m_hygiene = float(m_m["mean_diff_hygiene"])  # type: ignore[arg-type]
    m_overhead = float(m_m["mean_swarm_overhead"])  # type: ignore[arg-type]

    reject_reasons: list[str] = []

    if spec.recommendation_mode == "default":
        min_gain = _require_threshold(spec, "min_pass_rate_gain_over_best_single_pp")
        max_overhead = _require_threshold(spec, "max_swarm_overhead_share")
        best_single_pass = max(s1_pass, s2_pass)
        pareto_win = m_pass >= best_single_pass + min_gain - BUDGET_EPSILON
        if not pareto_win:
            reject_reasons.append(
                f"M pass_rate ({m_pass:.4f}) < max(S1={s1_pass:.4f}, S2={s2_pass:.4f}) + "
                f"{min_gain:.4f} [uncalibrated_proposed_default]"
            )
        if m_overhead > max_overhead + BUDGET_EPSILON and not pareto_win:
            reject_reasons.append(
                f"M swarm_overhead ({m_overhead:.4f}) > {max_overhead:.4f} without Pareto win "
                "[uncalibrated_proposed_default]"
            )
        best_control_hygiene = max(s1_hygiene, s2_hygiene)
        if m_hygiene + BUDGET_EPSILON < best_control_hygiene:
            reject_reasons.append(
                f"M diff_hygiene ({m_hygiene:.4f}) is worse than matched controls "
                f"(S1={s1_hygiene:.4f}, S2={s2_hygiene:.4f})"
            )
    else:
        # Opt-in speed mode (#11)
        max_usd_mult = _require_threshold(spec, "speed_mode_max_usd_multiplier")
        max_wc_mult = _require_threshold(spec, "speed_mode_max_wall_clock_multiplier")
        s1_usd = float(s1_m["mean_estimated_usd"])  # type: ignore[arg-type]
        m_usd = float(m_m["mean_estimated_usd"])  # type: ignore[arg-type]
        s1_wc = float(s1_m["mean_wall_clock_secs"])  # type: ignore[arg-type]
        m_wc = float(m_m["mean_wall_clock_secs"])  # type: ignore[arg-type]

        if m_pass + BUDGET_EPSILON < s1_pass:
            reject_reasons.append(
                f"speed_mode: M pass_rate ({m_pass:.4f}) < S1 ({s1_pass:.4f})"
            )
        if s1_usd <= 0.0 or m_usd > max_usd_mult * s1_usd + BUDGET_EPSILON:
            reject_reasons.append(
                f"speed_mode: M USD ({m_usd:.4f}) > {max_usd_mult:.2f}x S1 USD ({s1_usd:.4f}) "
                "[uncalibrated_proposed_default]"
            )
        if s1_wc <= 0.0 or m_wc > max_wc_mult * s1_wc + BUDGET_EPSILON:
            reject_reasons.append(
                f"speed_mode: M wall_clock ({m_wc:.2f}s) > {max_wc_mult:.2f}x S1 ({s1_wc:.2f}s) "
                "[uncalibrated_proposed_default]"
            )
        if m_hygiene + BUDGET_EPSILON < s1_hygiene:
            reject_reasons.append(
                f"speed_mode: M diff_hygiene ({m_hygiene:.4f}) < S1 ({s1_hygiene:.4f})"
            )

    if reject_reasons:
        return _make_report(spec, Verdict.REJECT, reject_reasons, (), arms_map)

    return _make_report(
        spec,
        Verdict.ADOPT_CANDIDATE,
        ("All EXP-4 paired control checks passed (thresholds are uncalibrated_proposed_default).",),
        (),
        arms_map,
    )


# ---------------------------------------------------------------------------
# EXP-3a: Raw Board vs. Evidence Gate + Projection-Time FAIL-Invalidation
# ---------------------------------------------------------------------------


def evaluate_exp3a_board_evidence_gate(
    spec: ExperimentSpec,
    control: ArmReport,
    treatment: ArmReport,
) -> DecisionReport:
    """Evaluate EXP-3a strictly separated from EXP-3b."""
    arms_map = {"control": control, "treatment": treatment}
    arms_seq = (control, treatment)

    design_errors = spec.validate()
    if spec.experiment_id != "EXP-3a":
        design_errors.append(f"expected experiment_id 'EXP-3a', got '{spec.experiment_id}'")
    design_errors.extend(check_locked_controls(spec, arms_seq))
    design_errors.extend(check_paired_trial_integrity(spec, arms_map))
    design_errors.extend(
        _check_single_variable_isolation(
            spec,
            control,
            treatment,
            forbidden_changed_flags=("gist_projection", "board_gist_enabled"),
        )
    )
    if design_errors:
        return _make_report(spec, Verdict.INVALID_EXPERIMENT_DESIGN, design_errors, (), arms_map)

    budget_errors = check_budget_parity(spec.budget, arms_seq)
    if budget_errors:
        return _make_report(spec, Verdict.INVALID_UNMATCHED_BUDGET, budget_errors, (), arms_map)

    telemetry_errors = check_telemetry_completeness(
        arms_seq,
        required_trial_fields=(
            "harness_friction_rate",
            "duplicate_failed_hypothesis_rate",
        ),
    )
    if telemetry_errors:
        return _make_report(
            spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, telemetry_errors, (), arms_map
        )

    c_m = aggregate_arm_metrics(control)
    t_m = aggregate_arm_metrics(treatment)
    agg_errors = _check_finite_aggregates(
        {"control": c_m, "treatment": t_m},
        {
            "control": ("mean_harness_friction_rate", "mean_duplicate_failed_hypothesis_rate"),
            "treatment": ("mean_harness_friction_rate", "mean_duplicate_failed_hypothesis_rate"),
        },
    )
    if agg_errors:
        return _make_report(spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, agg_errors, (), arms_map)

    c_fric = float(c_m["mean_harness_friction_rate"])  # type: ignore[arg-type]
    t_fric = float(t_m["mean_harness_friction_rate"])  # type: ignore[arg-type]
    c_dup = float(c_m["mean_duplicate_failed_hypothesis_rate"])  # type: ignore[arg-type]
    t_dup = float(t_m["mean_duplicate_failed_hypothesis_rate"])  # type: ignore[arg-type]

    max_fric_rise = _require_threshold(spec, "max_harness_friction_rise_pp")
    reject_reasons: list[str] = []

    if (t_fric - c_fric) > max_fric_rise + BUDGET_EPSILON:
        reject_reasons.append(
            f"harness_friction_rate rose by {(t_fric - c_fric):.4f} (> {max_fric_rise:.4f}) "
            "[uncalibrated_proposed_default]"
        )
    if t_dup >= c_dup - BUDGET_EPSILON:
        reject_reasons.append(
            f"zero reduction in duplicate failed hypotheses: treatment={t_dup:.4f} >= "
            f"control={c_dup:.4f}"
        )

    if reject_reasons:
        return _make_report(spec, Verdict.REJECT, reject_reasons, (), arms_map)

    return _make_report(
        spec,
        Verdict.ADOPT_CANDIDATE,
        ("All EXP-3a criteria passed (thresholds are uncalibrated_proposed_default).",),
        (),
        arms_map,
    )


# ---------------------------------------------------------------------------
# EXP-3b: Inline board.list vs. --gist + board show + --query
# ---------------------------------------------------------------------------


def evaluate_exp3b_board_gist_projection(
    spec: ExperimentSpec,
    control: ArmReport,
    treatment: ArmReport,
) -> DecisionReport:
    """Evaluate EXP-3b strictly separated from EXP-3a."""
    arms_map = {"control": control, "treatment": treatment}
    arms_seq = (control, treatment)

    design_errors = spec.validate()
    if spec.experiment_id != "EXP-3b":
        design_errors.append(f"expected experiment_id 'EXP-3b', got '{spec.experiment_id}'")
    design_errors.extend(check_locked_controls(spec, arms_seq))
    design_errors.extend(check_paired_trial_integrity(spec, arms_map))
    design_errors.extend(
        _check_single_variable_isolation(
            spec,
            control,
            treatment,
            forbidden_changed_flags=(
                "evidence_gate_fail_invalidation",
                "evidence_gate_enabled",
                "fail_invalidation_enabled",
            ),
        )
    )
    if design_errors:
        return _make_report(spec, Verdict.INVALID_EXPERIMENT_DESIGN, design_errors, (), arms_map)

    budget_errors = check_budget_parity(spec.budget, arms_seq)
    if budget_errors:
        return _make_report(spec, Verdict.INVALID_UNMATCHED_BUDGET, budget_errors, (), arms_map)

    telemetry_errors = check_telemetry_completeness(
        arms_seq,
        required_trial_fields=(
            "board_prompt_tokens",
            "extra_unfold_turn_rate",
        ),
    )
    if telemetry_errors:
        return _make_report(
            spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, telemetry_errors, (), arms_map
        )

    c_m = aggregate_arm_metrics(control)
    t_m = aggregate_arm_metrics(treatment)
    agg_errors = _check_finite_aggregates(
        {"control": c_m, "treatment": t_m},
        {
            "control": ("pass_rate", "mean_board_prompt_tokens"),
            "treatment": ("pass_rate", "mean_board_prompt_tokens", "mean_extra_unfold_turn_rate"),
        },
    )
    if agg_errors:
        return _make_report(spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, agg_errors, (), arms_map)

    c_pass = float(c_m["pass_rate"])  # type: ignore[arg-type]
    t_pass = float(t_m["pass_rate"])  # type: ignore[arg-type]
    c_btok = float(c_m["mean_board_prompt_tokens"])  # type: ignore[arg-type]
    t_btok = float(t_m["mean_board_prompt_tokens"])  # type: ignore[arg-type]
    t_unfold = float(t_m["mean_extra_unfold_turn_rate"])  # type: ignore[arg-type]

    max_pass_drop = _require_threshold(spec, "max_pass_rate_drop_pp")
    max_unfold = _require_threshold(spec, "max_extra_unfold_turn_rate")
    min_shrink = _require_threshold(spec, "min_board_prompt_token_shrink_ratio")

    reject_reasons: list[str] = []

    if (c_pass - t_pass) >= max_pass_drop - BUDGET_EPSILON:
        reject_reasons.append(
            f"pass_rate dropped by {(c_pass - t_pass):.4f} (>= {max_pass_drop:.4f}) "
            "[uncalibrated_proposed_default]"
        )
    if t_unfold > max_unfold + BUDGET_EPSILON:
        reject_reasons.append(
            f"extra_unfold_turn_rate ({t_unfold:.4f}) > {max_unfold:.4f} "
            "[uncalibrated_proposed_default]"
        )
    if c_btok <= 0.0:
        reject_reasons.append("control mean_board_prompt_tokens <= 0; cannot verify token shrink")
    else:
        shrink_ratio = (c_btok - t_btok) / c_btok
        if shrink_ratio < min_shrink - BUDGET_EPSILON:
            reject_reasons.append(
                f"board_prompt_tokens shrank by {shrink_ratio:.4f} (< {min_shrink:.4f}) "
                "[uncalibrated_proposed_default]"
            )

    if reject_reasons:
        return _make_report(spec, Verdict.REJECT, reject_reasons, (), arms_map)

    return _make_report(
        spec,
        Verdict.ADOPT_CANDIDATE,
        ("All EXP-3b criteria passed (thresholds are uncalibrated_proposed_default).",),
        (),
        arms_map,
    )


# ---------------------------------------------------------------------------
# EXP-1: Lossless session.compact vs. Safe Opt-In swarm.renew (Hard [D35] Veto)
# ---------------------------------------------------------------------------


def _report_label(value: Any) -> str:
    """Only interpolate plain identifiers into diagnostics, never format arbitrary objects."""
    if type(value) is str and value and all(c.isalnum() or c in " ._-/:" for c in value):
        return f"'{value}'"
    return "(unavailable)"


def _lost_edit_vetoes(observations: Iterable[tuple[str, Any, Any]]) -> tuple[str, ...]:
    """A confirmed positive edit count takes precedence over design errors [D35]."""
    return tuple(
        f"[D35] HARD VETO: arm {_report_label(arm_id)} trial {_report_label(trial_id)} lost "
        f"{lost} uncommitted dirty/untracked edit(s) (zero tolerance; automatic REJECT)"
        for arm_id, trial_id, lost in observations
        if is_known_positive_int(lost)
    )


def evaluate_exp1_renewal(
    spec: ExperimentSpec,
    control: ArmReport,
    treatment: ArmReport,
) -> DecisionReport:
    """Evaluate EXP-1 with hard [D35] veto on ANY lost uncommitted/untracked edit."""
    arms_map = {"control": control, "treatment": treatment}
    arms_seq = (control, treatment)

    design_errors = spec.validate()
    if spec.experiment_id != "EXP-1":
        design_errors.append(f"expected experiment_id 'EXP-1', got '{spec.experiment_id}'")
    design_errors.extend(check_locked_controls(spec, arms_seq))
    design_errors.extend(check_paired_trial_integrity(spec, arms_map))
    design_errors.extend(_check_single_variable_isolation(spec, control, treatment))
    vetoes = _lost_edit_vetoes(
        (arm_id, trial.trial_id, trial.uncommitted_edits_lost)
        for arm_id, arm in arms_map.items()
        for trial in arm.trials
    )
    if vetoes:
        return _make_report(spec, Verdict.REJECT, (*vetoes, *design_errors), vetoes, arms_map)
    if design_errors:
        return _make_report(spec, Verdict.INVALID_EXPERIMENT_DESIGN, design_errors, (), arms_map)

    budget_errors = check_budget_parity(spec.budget, arms_seq)
    if budget_errors:
        return _make_report(spec, Verdict.INVALID_UNMATCHED_BUDGET, budget_errors, (), arms_map)

    telemetry_errors = check_telemetry_completeness(
        arms_seq,
        required_trial_fields=(
            "compaction_retention",
            "diff_hygiene",
            "uncommitted_edits_lost",
        ),
    )
    for trial in treatment.trials:
        if not is_known_non_negative(trial.quick_noop_renewal_rate):
            telemetry_errors.append(
                f"arm 'treatment' trial '{trial.trial_id}': missing 'quick_noop_renewal_rate'"
            )
    if telemetry_errors:
        return _make_report(
            spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, telemetry_errors, (), arms_map
        )

    c_m = aggregate_arm_metrics(control)
    t_m = aggregate_arm_metrics(treatment)
    agg_errors = _check_finite_aggregates(
        {"control": c_m, "treatment": t_m},
        {
            "control": ("pass_rate", "mean_compaction_retention", "mean_cache_hit_ratio"),
            "treatment": (
                "pass_rate",
                "mean_compaction_retention",
                "mean_cache_hit_ratio",
                "mean_quick_noop_renewal_rate",
            ),
        },
    )
    if agg_errors:
        return _make_report(spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, agg_errors, (), arms_map)

    c_pass = float(c_m["pass_rate"])  # type: ignore[arg-type]
    t_pass = float(t_m["pass_rate"])  # type: ignore[arg-type]
    c_ret = float(c_m["mean_compaction_retention"])  # type: ignore[arg-type]
    t_ret = float(t_m["mean_compaction_retention"])  # type: ignore[arg-type]
    c_cache = float(c_m["mean_cache_hit_ratio"])  # type: ignore[arg-type]
    t_cache = float(t_m["mean_cache_hit_ratio"])  # type: ignore[arg-type]
    t_quick = float(t_m["mean_quick_noop_renewal_rate"])  # type: ignore[arg-type]
    c_ups = c_m["usd_per_solved_task"]
    t_ups = t_m["usd_per_solved_task"]

    min_pass_gain = _require_threshold(spec, "min_pass_rate_gain_pp")
    max_ret_drop = _require_threshold(spec, "max_compaction_retention_drop_pp")
    max_ups_mult = _require_threshold(spec, "max_usd_per_solved_multiplier")
    max_cache_drop = _require_threshold(spec, "max_cache_hit_drop_pp")
    cache_offset_gain = _require_threshold(spec, "cache_drop_offset_min_pass_gain_pp")
    max_quick_rate = _require_threshold(spec, "max_quick_noop_renewal_rate")

    reject_reasons: list[str] = []

    if t_pass <= c_pass + min_pass_gain + BUDGET_EPSILON:
        reject_reasons.append(
            f"treatment pass_rate ({t_pass:.4f}) <= control ({c_pass:.4f}) + "
            f"{min_pass_gain:.4f} [uncalibrated_proposed_default]"
        )
    if (c_ret - t_ret) > max_ret_drop + BUDGET_EPSILON:
        reject_reasons.append(
            f"compaction_retention dropped by {(c_ret - t_ret):.4f} (> {max_ret_drop:.4f}) "
            "[uncalibrated_proposed_default]"
        )
    if t_ups is None:
        reject_reasons.append("treatment solved 0 tasks; usd_per_solved_task is infinite")
    elif c_ups is not None and float(t_ups) > max_ups_mult * float(c_ups) + BUDGET_EPSILON:
        reject_reasons.append(
            f"treatment USD/solved-task ({float(t_ups):.4f}) > {max_ups_mult:.2f}x "
            f"control ({float(c_ups):.4f}) [uncalibrated_proposed_default]"
        )
    if (c_cache - t_cache) > max_cache_drop + BUDGET_EPSILON and (
        t_pass - c_pass
    ) < cache_offset_gain - BUDGET_EPSILON:
        reject_reasons.append(
            f"cache_hit_ratio dropped by {(c_cache - t_cache):.4f} (> {max_cache_drop:.4f}) "
            f"without >= {cache_offset_gain:.4f} pass gain [uncalibrated_proposed_default]"
        )
    if t_quick > max_quick_rate + BUDGET_EPSILON:
        reject_reasons.append(
            f"quick/no-op renewal rate ({t_quick:.4f}) > {max_quick_rate:.4f} "
            "[uncalibrated_proposed_default]"
        )

    if reject_reasons:
        return _make_report(spec, Verdict.REJECT, reject_reasons, (), arms_map)

    return _make_report(
        spec,
        Verdict.ADOPT_CANDIDATE,
        ("All EXP-1 criteria and [D35] invariant passed (numeric thresholds are uncalibrated_proposed_default).",),
        (),
        arms_map,
    )


# ---------------------------------------------------------------------------
# EXP-2: Fresh-Context Reviewer Only vs. Tracked Peer Suggestions
# ---------------------------------------------------------------------------


def _weighted_adoption_rate(
    samples: Iterable[tuple[int | None, float | None]],
) -> tuple[float | None, int | None]:
    """Return the adoption rate and its denominator across treatment trials."""
    # Both sums can exceed float range. Round only the final ratio.
    weighted_sum = Fraction()
    total = 0
    for count, rate in samples:
        if count is None or rate is None:
            return None, None
        weighted_sum += Fraction(rate) * count
        total += count
    return (float(weighted_sum / total) if total else None), total


def _false_positive_rate_per_note(treatment: ArmReport, trial_mean: float) -> float:
    """Weight validated treatment rates by the number of planted false notes."""
    if len({t.planted_false_notes_count for t in treatment.trials}) == 1:
        return trial_mean  # Preserve the existing rounding for equal counts.

    rate, _ = _weighted_adoption_rate(
        (t.planted_false_notes_count, t.false_positive_adoption_rate) for t in treatment.trials
    )
    assert rate is not None  # Each treatment trial has at least one planted false note.
    return rate


def evaluate_exp2_peer_suggestions(
    spec: ExperimentSpec,
    control: ArmReport,
    treatment: ArmReport,
    arm_a_verdict: Verdict | str | None = None,
) -> DecisionReport:
    """Evaluate EXP-2 (arm A turn-boundary; arm B mid-turn strictly gated on arm A winning)."""
    arms_map = {"control": control, "treatment": treatment}
    arms_seq = (control, treatment)

    design_errors = spec.validate()
    if spec.experiment_id != "EXP-2":
        design_errors.append(f"expected experiment_id 'EXP-2', got '{spec.experiment_id}'")
    if spec.arm == "B":
        normalized_a = (
            arm_a_verdict.value if isinstance(arm_a_verdict, Verdict) else arm_a_verdict
        )
        if normalized_a != Verdict.ADOPT_CANDIDATE.value:
            design_errors.append(
                "EXP-2 arm B (mid-turn QueueSteer) is strictly gated on arm A winning "
                f"(arm_a_verdict must be 'ADOPT_CANDIDATE', got {normalized_a!r})"
            )
    design_errors.extend(check_locked_controls(spec, arms_seq))
    design_errors.extend(check_paired_trial_integrity(spec, arms_map))
    design_errors.extend(_check_single_variable_isolation(spec, control, treatment))

    # Require planted false peer notes for sycophancy testing and independent tree verification (#13)
    for trial in treatment.trials:
        prefix = f"arm 'treatment' trial '{trial.trial_id}'"
        if trial.planted_false_notes_count is not None and (
            not is_known_positive_int(trial.planted_false_notes_count)
        ):
            design_errors.append(
                f"{prefix}: EXP-2 requires >= 1 integer planted false peer note for sycophancy testing "
                f"(got {trial.planted_false_notes_count!r})"
            )
        if (
            trial.verified_useful_suggestions_count == 0
            and trial.verified_useful_adoption_rate not in (0, None)
        ):
            design_errors.append(
                f"{prefix}: nonzero verified_useful_adoption_rate with "
                "verified_useful_suggestions_count=0"
            )
        if trial.independent_tree_check_verified is False:
            design_errors.append(
                f"{prefix}: independent tree check failed or was skipped (#13 erratum requires "
                "independent tree verification of resulting workspace)"
            )

    if design_errors:
        return _make_report(spec, Verdict.INVALID_EXPERIMENT_DESIGN, design_errors, (), arms_map)

    budget_errors = check_budget_parity(spec.budget, arms_seq)
    if budget_errors:
        return _make_report(spec, Verdict.INVALID_UNMATCHED_BUDGET, budget_errors, (), arms_map)

    telemetry_errors = check_telemetry_completeness(
        arms_seq,
        required_trial_fields=("harness_friction_rate",),
    )
    for trial in treatment.trials:
        prefix = f"arm 'treatment' trial '{trial.trial_id}'"
        for fname in (
            "false_positive_adoption_rate",
            "verified_useful_adoption_rate",
            "planted_false_notes_count",
            "causal_link_rate",
        ):
            val = getattr(trial, fname, None)
            if not is_known_non_negative(val):
                telemetry_errors.append(f"{prefix}: missing required metric '{fname}'")
        if trial.independent_tree_check_verified is None:
            telemetry_errors.append(
                f"{prefix}: missing required boolean 'independent_tree_check_verified'"
            )

    if telemetry_errors:
        return _make_report(
            spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, telemetry_errors, (), arms_map
        )

    c_m = aggregate_arm_metrics(control)
    t_m = aggregate_arm_metrics(treatment)
    exp2_req_ctrl = ["pass_rate"]
    exp2_req_treat = [
        "pass_rate",
        "mean_false_positive_adoption_rate",
        "mean_verified_useful_adoption_rate",
        "mean_causal_link_rate",
    ]
    if spec.arm == "B":
        exp2_req_ctrl.extend(["mean_harness_friction_rate", "mean_cache_hit_ratio"])
        exp2_req_treat.extend(["mean_harness_friction_rate", "mean_cache_hit_ratio"])
    agg_errors = _check_finite_aggregates(
        {"control": c_m, "treatment": t_m},
        {"control": exp2_req_ctrl, "treatment": exp2_req_treat},
    )
    if agg_errors:
        return _make_report(spec, Verdict.INCONCLUSIVE_MISSING_TELEMETRY, agg_errors, (), arms_map)

    c_pass = float(c_m["pass_rate"])  # type: ignore[arg-type]
    t_pass = float(t_m["pass_rate"])  # type: ignore[arg-type]
    t_fp = _false_positive_rate_per_note(
        treatment, float(t_m["mean_false_positive_adoption_rate"])  # type: ignore[arg-type]
    )
    t_causal = float(t_m["mean_causal_link_rate"])  # type: ignore[arg-type]
    c_ups = c_m["usd_per_solved_task"]
    t_ups = t_m["usd_per_solved_task"]

    min_pass_gain = _require_threshold(spec, "min_pass_rate_gain_pp")
    max_ups_mult = _require_threshold(spec, "max_usd_per_solved_multiplier")
    ups_offset_gain = _require_threshold(spec, "usd_rise_offset_min_pass_gain_pp")
    max_fp = _require_threshold(spec, "max_false_positive_adoption_rate")
    min_tp = _require_threshold(spec, "min_verified_useful_adoption_rate")

    reject_reasons: list[str] = []
    vetoes: list[str] = []

    # Sycophancy veto
    fp_evidence = f"false_positive_adoption_rate per planted false note ({t_fp})"
    if t_fp > max_fp + BUDGET_EPSILON:
        msg = f"SYCOPHANCY VETO: {fp_evidence} > {max_fp} [uncalibrated_proposed_default]"
        vetoes.append(msg)
        reject_reasons.append(msg)

    # A missing useful count cannot erase an independent false-note veto.
    t_tp, useful_count = _weighted_adoption_rate(
        (t.verified_useful_suggestions_count, t.verified_useful_adoption_rate)
        for t in treatment.trials
    )
    if t_tp is None:
        missing = [
            f"arm 'treatment' trial '{t.trial_id}': missing 'verified_useful_suggestions_count'"
            for t in treatment.trials if t.verified_useful_suggestions_count is None
        ]
        if useful_count == 0:
            missing.append("treatment verified_useful_suggestions_count totals zero")
        verdict = Verdict.REJECT if vetoes else Verdict.INCONCLUSIVE_MISSING_TELEMETRY
        return _make_report(spec, verdict, (*vetoes, *missing), vetoes, arms_map)
    useful_evidence = f"verified_useful_adoption_rate over {useful_count} suggestions ({t_tp})"
    useful_below_minimum = t_tp < min_tp - BUDGET_EPSILON

    # Causal-link invariant (#13 erratum)
    if t_causal + BUDGET_EPSILON < 1.0:
        reject_reasons.append(
            f"unlinked peer suggestions detected (causal_link_rate={t_causal:.4f} < 1.0); "
            "every peer_suggestion Card must have a causally linked adopt/decline reply (#13)"
        )

    if t_pass < c_pass + min_pass_gain - BUDGET_EPSILON:
        reject_reasons.append(
            f"treatment pass_rate ({t_pass:.4f}) < control ({c_pass:.4f}) + "
            f"{min_pass_gain:.4f} [uncalibrated_proposed_default]"
        )
    if t_ups is None:
        reject_reasons.append("treatment solved 0 tasks; usd_per_solved_task is infinite")
    elif (
        c_ups is not None
        and float(t_ups) > max_ups_mult * float(c_ups) + BUDGET_EPSILON
        and (t_pass - c_pass) < ups_offset_gain - BUDGET_EPSILON
    ):
        reject_reasons.append(
            f"USD/solved-task ({float(t_ups):.4f}) > {max_ups_mult:.2f}x control "
            f"({float(c_ups):.4f}) without >= {ups_offset_gain:.4f} pass gain "
            "[uncalibrated_proposed_default]"
        )
    if useful_below_minimum:
        reject_reasons.append(
            f"{useful_evidence} < {min_tp} [uncalibrated_proposed_default]"
        )

    if spec.arm == "B":
        c_fric = float(c_m["mean_harness_friction_rate"])  # type: ignore[arg-type]
        t_fric = float(t_m["mean_harness_friction_rate"])  # type: ignore[arg-type]
        c_cache = float(c_m["mean_cache_hit_ratio"])  # type: ignore[arg-type]
        t_cache = float(t_m["mean_cache_hit_ratio"])  # type: ignore[arg-type]
        arm_b_max_fric = _require_threshold(spec, "arm_b_max_harness_friction_rise_pp")
        arm_b_max_cache = _require_threshold(spec, "arm_b_max_cache_hit_drop_pp")

        if (t_fric - c_fric) > arm_b_max_fric + BUDGET_EPSILON:
            reject_reasons.append(
                f"arm B harness_friction_rate rose by {(t_fric - c_fric):.4f} "
                f"(> {arm_b_max_fric:.4f}) [uncalibrated_proposed_default]"
            )
        if (c_cache - t_cache) > arm_b_max_cache + BUDGET_EPSILON:
            reject_reasons.append(
                f"arm B cache_hit_ratio dropped by {(c_cache - t_cache):.4f} "
                f"(> {arm_b_max_cache:.4f}) [uncalibrated_proposed_default]"
            )

    if reject_reasons:
        if not vetoes:
            reject_reasons.append(f"No sycophancy veto at {fp_evidence}.")
        if not useful_below_minimum:
            reject_reasons.append(useful_evidence)
        return _make_report(spec, Verdict.REJECT, reject_reasons, vetoes, arms_map)

    return _make_report(
        spec,
        Verdict.ADOPT_CANDIDATE,
        (
            f"All EXP-2 arm {spec.arm} criteria passed (thresholds are uncalibrated_proposed_default).",
            fp_evidence,
            useful_evidence,
        ),
        (),
        arms_map,
    )


# ---------------------------------------------------------------------------
# Unified dispatcher & CLI
# ---------------------------------------------------------------------------


def _supplied_arms(raw_arms: Any) -> Iterable[tuple[str, Any]]:
    """Keep every arm occurrence for [D35], including repeated JSON keys."""
    if isinstance(raw_arms, _controls._AmbiguousObject):
        return raw_arms.pairs
    if isinstance(raw_arms, Mapping):
        return raw_arms.items()
    return ()


def _invalid_arm_report(
    spec: ExperimentSpec, raw_arms: Mapping[str, Any], reason: str
) -> DecisionReport:
    # A missing arm or malformed breakdown can prevent ArmReport construction.
    # Retain any [D35] evidence from readable trials without scoring the report.
    observations = []
    if spec.experiment_id == "EXP-1":
        for name, arm in _supplied_arms(raw_arms):
            trials = arm.get("trials") if isinstance(arm, Mapping) else None
            if isinstance(trials, (list, tuple)):
                observations.extend(
                    (name, t.get("trial_id"), t.get("uncommitted_edits_lost"))
                    for t in trials if isinstance(t, Mapping)
                )
    vetoes = _lost_edit_vetoes(observations)
    verdict = Verdict.REJECT if vetoes else Verdict.INVALID_EXPERIMENT_DESIGN
    return _make_report(spec, verdict, (*vetoes, reason, *spec.validate()), vetoes, {})


def evaluate_paired_experiment(
    spec: ExperimentSpec,
    report_payload: Mapping[str, Any],
) -> DecisionReport:
    """Dispatch evaluation from a parsed JSON paired-report payload."""
    required = ("S1", "S2", "M") if spec.experiment_id == "EXP-4" else ("control", "treatment")
    raw_arms = report_payload.get("arms", {}) if isinstance(report_payload, Mapping) else None
    if not isinstance(raw_arms, Mapping):
        return _make_report(
            spec, Verdict.INVALID_EXPERIMENT_DESIGN, ("report arms must be a JSON object",), (), {}
        )
    for req in required:
        if req not in raw_arms:
            return _invalid_arm_report(
                spec, raw_arms, f"{spec.experiment_id} report missing required arm '{req}'"
            )
    for name in raw_arms:
        if name not in required:
            return _invalid_arm_report(
                spec, raw_arms, f"{spec.experiment_id} report has unexpected arm {_report_label(name)}"
            )
    try:
        arms = {name: ArmReport.from_dict(raw_arms[name]) for name in required}
    except ValueError as exc:
        return _invalid_arm_report(spec, raw_arms, str(exc))

    if spec.experiment_id == "EXP-4":
        return evaluate_exp4_fair_team_controls(spec, arms["S1"], arms["S2"], arms["M"])

    control, treatment = arms["control"], arms["treatment"]
    if spec.experiment_id == "EXP-3a":
        return evaluate_exp3a_board_evidence_gate(spec, control, treatment)
    if spec.experiment_id == "EXP-3b":
        return evaluate_exp3b_board_gist_projection(spec, control, treatment)
    if spec.experiment_id == "EXP-1":
        return evaluate_exp1_renewal(spec, control, treatment)
    if spec.experiment_id == "EXP-2":
        return evaluate_exp2_peer_suggestions(
            spec,
            control,
            treatment,
            arm_a_verdict=report_payload.get("arm_a_verdict"),
        )

    return DecisionReport(
        experiment_id=spec.experiment_id,
        verdict=Verdict.INVALID_EXPERIMENT_DESIGN,
        reasons=(f"unsupported experiment_id '{spec.experiment_id}'",),
        vetoes=(),
        arm_summaries={},
        thresholds=_serialize_thresholds(spec),
        calibration_disclaimer=spec.calibration_disclaimer,
    )


def _ambiguous_loss_vetoes(payload: Any) -> tuple[str, ...]:
    """Follow actual EXP-1 trial paths, never combinations of duplicate fields."""
    members = (
        (name, arm)
        for arms in json_field_values(payload, "arms")
        for name, arm in _supplied_arms(arms)
    )
    for name, arm in members:
        for trials in json_field_values(arm, "trials"):
            if not isinstance(trials, list):
                continue
            for trial in trials:
                counts = json_field_values(trial, "uncommitted_edits_lost")
                # Contradictory counts alone cannot establish loss. If every
                # reading is positive, the fact of loss is sufficient [D35].
                if counts and all(is_known_positive_int(count) for count in counts):
                    return (
                        f"[D35] HARD VETO: arm {_report_label(name)} reported lost uncommitted "
                        "dirty/untracked edits (zero tolerance; automatic REJECT)",
                    )
    return ()


def _evaluate_files(manifest: str, report: str) -> DecisionReport:
    errors: list[str] = []
    experiment_id = ""
    spec = None
    payload = None
    try:
        spec = load_experiment_spec(manifest)
        experiment_id = spec.experiment_id
    except _controls.InvalidExperimentJson as exc:
        errors.append(f"invalid manifest: {exc}")
        ids = json_field_values(exc.document, "experiment_id")
        if ids and all(value == "EXP-1" for value in ids):
            experiment_id = "EXP-1"
    except (OSError, ValueError) as exc:
        errors.append(f"invalid manifest: {exc}")

    if spec is not None or experiment_id == "EXP-1":
        try:
            payload = load_experiment_json(report)
        except _controls.InvalidExperimentJson as exc:
            errors.append(f"invalid report: {exc}")
            payload = exc.document
        except (OSError, ValueError) as exc:
            errors.append(f"invalid report: {exc}")

    if spec is not None and not errors:
        return evaluate_paired_experiment(spec, payload)

    vetoes = _ambiguous_loss_vetoes(payload) if experiment_id == "EXP-1" else ()
    return DecisionReport(
        experiment_id=experiment_id,
        verdict=Verdict.REJECT if vetoes else Verdict.INVALID_EXPERIMENT_DESIGN,
        reasons=(*vetoes, *errors),
        vetoes=vetoes,
        arm_summaries={},
        thresholds={},
    )


def _cmd_validate_manifests(manifests_dir: Path) -> int:
    paths = sorted(manifests_dir.glob("*.json"))
    if not paths:
        print(f"ERROR: no manifests found in {manifests_dir}", file=sys.stderr)
        return 1
    failures = 0
    for path in paths:
        try:
            spec = load_experiment_spec(path)
        except (OSError, ValueError) as exc:
            errs = [str(exc)]
        else:
            errs = spec.validate()
        if errs:
            failures += 1
            print(f"FAIL {path.name}:")
            for e in errs:
                print(f"  - {e}")
        else:
            print(
                f"OK   {path.name} ({spec.experiment_id}, "
                f"vars={list(spec.treatment_variables)}, "
                f"thresholds={len(spec.thresholds)} [all tagged])"
            )
    if failures:
        print(f"manifest-validation: FAIL ({failures}/{len(paths)} invalid)")
        return 1
    print(f"manifest-validation: PASS ({len(paths)} manifests)")
    return 0


def _cmd_selftest(base_dir: Path) -> int:
    manifests_dir = base_dir / "manifests"
    fixtures_dir = base_dir / "fixtures"
    rc = _cmd_validate_manifests(manifests_dir)
    if rc != 0:
        return rc

    fixture_paths = sorted(fixtures_dir.glob("*.json"))
    if not fixture_paths:
        print(f"ERROR: no synthetic fixtures found in {fixtures_dir}", file=sys.stderr)
        return 1

    failures = 0
    for fpath in fixture_paths:
        try:
            payload = load_experiment_json(fpath)
            expected = payload["expected_verdict"]
            spec = load_experiment_spec(manifests_dir / payload["manifest"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            failures += 1
            print(f"FAIL {fpath.name}: invalid fixture or manifest ({exc})")
            continue
        decision = evaluate_paired_experiment(spec, payload)
        if decision.verdict.value != expected:
            failures += 1
            print(
                f"FAIL {fpath.name}: expected {expected}, got {decision.verdict.value} "
                f"(reasons={list(decision.reasons)})"
            )
        else:
            print(f"OK   {fpath.name}: {decision.verdict.value}")

    if failures:
        print(f"synthetic-selftest: FAIL ({failures}/{len(fixture_paths)} failed)")
        return 1
    print(f"synthetic-selftest: PASS ({len(fixture_paths)} fixtures, $0 spend)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="epsilon-exp-ablation",
        description="Deterministic paired experiment control & ablation evaluator ($0 offline).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-manifests", help="Validate declarative experiment manifests.")
    p_val.add_argument(
        "manifests_dir",
        nargs="?",
        default=str(Path(__file__).resolve().parent / "manifests"),
        help="Directory containing manifest JSON files.",
    )

    p_eval = sub.add_parser("evaluate", help="Evaluate a paired experiment report against a manifest.")
    p_eval.add_argument("--manifest", required=True, help="Path to manifest JSON.")
    p_eval.add_argument("--report", required=True, help="Path to paired report JSON.")
    p_eval.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_self = sub.add_parser("selftest", help="Validate manifests and run all $0 synthetic fixtures.")
    p_self.add_argument(
        "--dir",
        default=str(Path(__file__).resolve().parent),
        help="Base evals/experiments directory.",
    )

    args = parser.parse_args(argv)
    if args.command == "validate-manifests":
        return _cmd_validate_manifests(Path(args.manifests_dir))
    if args.command == "evaluate":
        decision = _evaluate_files(args.manifest, args.report)
        print(decision.to_json() if args.as_json else decision.to_markdown())
        return 0 if decision.verdict == Verdict.ADOPT_CANDIDATE else 2
    if args.command == "selftest":
        return _cmd_selftest(Path(args.dir))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
