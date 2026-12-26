"""Declarative paired experiment controls, accounting invariants, and anti-bias checks.

Implements the control layer for Deliverable (f) strictly grounded in:
- eps-research-agensh15 #11 (Final Ranked Synthesis)
- eps-research-agensh15 #13 (Authoritative Erratum: uncalibrated thresholds,
  ProgramBench CANONICAL-KEPT, Harbor starter isolation, causal-linking limits)
- AGENTS.md values: Correctness [D4]/[D35] > Verifiability [D4] > Simplicity [D4]/[D10]

Pure Python standard library only. Zero external dependencies.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------------------
# Authoritative constants & pinned provenance (#4, #11, #13, #15)
# ---------------------------------------------------------------------------

CALIBRATION_STATUS_UNCALIBRATED = "uncalibrated_proposed_default"
CALIBRATION_STATUS_DECIDED_D35 = "decided_d35_invariant"

CALIBRATION_DISCLAIMER = (
    "All numeric thresholds imported from eps-research-agensh15#11 are "
    "uncalibrated_proposed_default (erratum #13; TBD, measure first). "
    "They are NOT decided, empirically calibrated, or accepted. "
    "Only the [D35] zero-lost-uncommitted-edits veto is Decided."
)

# Exact 4-task intersection of Agensh's deepswe-hard.yaml (10 tasks) and
# REPRODUCE.md §4.6 (20 paper tasks).
DEEPSWE_4_OVERLAP_TASKS: tuple[str, ...] = (
    "datacurve/termenv-preserve-ansi-resets",
    "datacurve/koota-pair-relation-tracking",
    "datacurve/oxvg-structural-selector-preservation",
    "datacurve/happy-dom-deterministic-intersectionobserver",
)

# Guide order from docs/research/2026-12-25-agensh-evaluation.md.
_DEEPSWE_PAPER_TASKS: tuple[str, ...] = (
    "datacurve/vulture-persistent-analysis-cache",
    "datacurve/koota-query-predicates",
    "datacurve/happy-dom-deterministic-intersectionobserver",
    "datacurve/awilix-async-container-initialization",
    "datacurve/ink-grid-box-layout",
    "datacurve/obsidian-linter-link-format-conversion",
    "datacurve/oxvg-structural-selector-preservation",
    "datacurve/koota-pair-relation-tracking",
    "datacurve/testem-bail-on-test-failure",
    "datacurve/prometheus-transactional-reload-status",
    "datacurve/meriyah-explicit-resource-declarations",
    "datacurve/pest-character-class-coalescing",
    "datacurve/helm-array-merge-strategies",
    "datacurve/sqlfmt-create-table-ddl-formatting",
    "datacurve/effect-sse-httpapi-streaming",
    "datacurve/updo-policy-alerting",
    "datacurve/termenv-preserve-ansi-resets",
    "datacurve/bandit-structured-nosec-directives",
    "datacurve/gql-incremental-graphql-delivery",
    "datacurve/obsidian-linter-auto-table-of-contents",
)

# Verified Harbor v0.24.0 tag commit SHA (eps-agensh-build #15).
DEEPSWE_HARBOR_TAG_V0240_SHA = "b53b8134e1241686dca7759af188f987ecc48e8b"

# ProgramBench pins (#4, #11, #13): BOTH declare version = "1.2.5" in pyproject.toml
# yet 895f6591 adds EvaluationResult.only_expected(...) filtering model-written tests.
PROGRAMBENCH_REPLICATION_SHA = "27f02157c785f8da3647aa6dbbe6b9137f99f10e"
PROGRAMBENCH_PROSPECTIVE_SHA = "895f65916bc5ba34a915d36da321fde0301125ad"
PROGRAMBENCH_HF_TESTS_REV = "5954a1957b5e0d770ec2c5523506abd212806315"

# Small epsilon for IEEE-754 floating-point budget comparisons only.
BUDGET_EPSILON = 1e-9

# Forbidden subset-vs-paper comparison targets for deepswe-hard.yaml.
_PAPER_FIG4_COMPARISON_MARKERS: tuple[str, ...] = (
    "reproduce_4_6",
    "reproduce.md",
    "paper_fig4",
    "arxiv:2612.26966",
    "2612.26966",
    "deepswe_20_paper",
)

_DEEPSWE_HARD_SUBSET_MARKERS: tuple[str, ...] = (
    "deepswe-hard.yaml",
    "deepswe-hard",
    "deepswe_hard",
)


class Verdict(str, Enum):
    """Fail-closed paired experiment verdict."""

    ADOPT_CANDIDATE = "ADOPT_CANDIDATE"
    REJECT = "REJECT"
    INCONCLUSIVE_MISSING_TELEMETRY = "INCONCLUSIVE_MISSING_TELEMETRY"
    INVALID_UNMATCHED_BUDGET = "INVALID_UNMATCHED_BUDGET"
    INVALID_EXPERIMENT_DESIGN = "INVALID_EXPERIMENT_DESIGN"


# ---------------------------------------------------------------------------
# Numeric validation helpers (unknown stays unknown; NaN/Inf rejected)
# ---------------------------------------------------------------------------


def is_strict_bool(value: Any) -> bool:
    """Return True iff value is a genuine Python bool (rejects 'false', 'true', 0, 1)."""
    return isinstance(value, bool)


def is_nonempty_id(value: Any) -> bool:
    """Return True iff value is a non-empty, stripped string identifier."""
    return isinstance(value, str) and value.strip() != "" and value == value.strip()


def is_known_number(value: Any) -> bool:
    """Return True iff value is a finite int/float (excluding bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def is_known_non_negative(value: Any) -> bool:
    """Return True iff value is a finite non-negative number (excluding bool)."""
    return is_known_number(value) and float(value) >= 0.0


def is_known_positive(value: Any) -> bool:
    """Return True iff value is a finite strictly positive number (excluding bool)."""
    return is_known_number(value) and float(value) > 0.0


def is_known_non_negative_int(value: Any) -> bool:
    """Return True iff value is a float-finite non-negative integer (strict int, excluding bool/float)."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
        and is_known_number(value)
    )


def is_known_positive_int(value: Any) -> bool:
    """Return True iff value is a float-finite strictly positive integer (strict int, excluding bool/float)."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value > 0
        and is_known_number(value)
    )


def is_unit_interval(value: Any) -> bool:
    """Return True iff value is a finite number in [0.0, 1.0] (excluding bool)."""
    return is_known_number(value) and 0.0 <= float(value) <= 1.0


def _object(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a JSON object")
    return value


def _array(data: Mapping[str, Any], name: str) -> Sequence[Any]:
    value = data.get(name, ())
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{name} must be a JSON array")
    return value


def _task_ids(value: Any) -> tuple[str, ...]:
    """Keep the original order and duplicates, rejecting malformed IDs as a group."""
    if not isinstance(value, (list, tuple)) or not all(is_nonempty_id(x) for x in value):
        return ()
    return tuple(value)


# ---------------------------------------------------------------------------
# Declarative threshold, budget, and experiment specs
# ---------------------------------------------------------------------------


# The v1 manifests fix the unit of each named comparison. Values remain configurable.
_THRESHOLD_UNITS = {
    "max_uncommitted_edits_lost": "count",
    "max_usd_per_solved_multiplier": "multiplier",
    "speed_mode_max_usd_multiplier": "multiplier",
    "speed_mode_max_wall_clock_multiplier": "multiplier",
    "max_extra_unfold_turn_rate": "proportion",
    "max_false_positive_adoption_rate": "proportion",
    "max_quick_noop_renewal_rate": "proportion",
    "max_swarm_overhead_share": "proportion",
    "min_board_prompt_token_shrink_ratio": "proportion",
    "min_verified_useful_adoption_rate": "proportion",
    "arm_b_max_cache_hit_drop_pp": "proportion_pp",
    "arm_b_max_harness_friction_rise_pp": "proportion_pp",
    "cache_drop_offset_min_pass_gain_pp": "proportion_pp",
    "max_cache_hit_drop_pp": "proportion_pp",
    "max_compaction_retention_drop_pp": "proportion_pp",
    "max_harness_friction_rise_pp": "proportion_pp",
    "max_pass_rate_drop_pp": "proportion_pp",
    "min_pass_rate_gain_over_best_single_pp": "proportion_pp",
    "min_pass_rate_gain_pp": "proportion_pp",
    "usd_rise_offset_min_pass_gain_pp": "proportion_pp",
}


@dataclass(frozen=True)
class ThresholdSpec:
    """Explicitly status-tagged numeric threshold.

    Every #11 threshold MUST carry calibration_status == "uncalibrated_proposed_default"
    (erratum #13). Only the [D35] dirty-edit veto may carry "decided_d35_invariant".
    """

    name: str
    value: float
    unit: str
    calibration_status: str = CALIBRATION_STATUS_UNCALIBRATED
    source: str = "eps-research-agensh15#11 (erratum #13: uncalibrated, TBD measure first)"
    notes: str = ""

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name:
            errors.append("threshold missing name")
        expected_unit = _THRESHOLD_UNITS.get(self.name) if isinstance(self.name, str) else None
        if expected_unit is not None and (not isinstance(self.unit, str) or self.unit != expected_unit):
            errors.append(f"threshold '{self.name}' requires unit '{expected_unit}'")
        if not is_known_number(self.value):
            errors.append(f"threshold '{self.name}' has non-finite or missing value")
        allowed = {CALIBRATION_STATUS_UNCALIBRATED, CALIBRATION_STATUS_DECIDED_D35}
        if self.calibration_status not in allowed:
            errors.append(
                f"threshold '{self.name}' has invalid calibration_status "
                f"'{self.calibration_status}' (must be '{CALIBRATION_STATUS_UNCALIBRATED}' "
                f"or '{CALIBRATION_STATUS_DECIDED_D35}' for [D35] invariant only)"
            )
        if (
            self.calibration_status == CALIBRATION_STATUS_DECIDED_D35
            and self.name != "max_uncommitted_edits_lost"
        ):
            errors.append(
                f"threshold '{self.name}' cannot claim '{CALIBRATION_STATUS_DECIDED_D35}'; "
                f"all #11 numeric thresholds must be '{CALIBRATION_STATUS_UNCALIBRATED}'"
            )
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value if is_known_number(self.value) else None,
            "unit": self.unit if isinstance(self.unit, str) else None,
            "calibration_status": self.calibration_status,
            "source": self.source,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ThresholdSpec":
        unit = data.get("unit")
        return cls(
            name=str(data.get("name", "")),
            value=float(data["value"]) if is_known_number(data.get("value")) else float("nan"),
            unit=unit if isinstance(unit, str) else "",
            calibration_status=str(data.get("calibration_status", "")),
            source=str(data.get("source", "")),
            notes=str(data.get("notes", "")),
        )


@dataclass(frozen=True)
class BudgetSpec:
    """Aggregate equal-budget contract B across all roles in an arm."""

    aggregate_budget_b: int | float
    unit: str = "usd"  # "usd" or "tokens"
    worker_count_n: int = 2
    min_trials_k: int = 3
    owner_d8_budget_approved: bool = False

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not is_known_positive(self.aggregate_budget_b):
            errors.append("aggregate_budget_b must be a finite positive number")
        if self.unit not in ("usd", "tokens"):
            errors.append(f"unsupported budget unit '{self.unit}' (expected 'usd' or 'tokens')")
        if not is_known_positive_int(self.worker_count_n):
            errors.append("worker_count_n must be a positive integer")
        if not is_known_positive_int(self.min_trials_k) or self.min_trials_k < 3:
            errors.append(f"min_trials_k must be an integer >= 3 (got {self.min_trials_k!r})")
        if not is_strict_bool(self.owner_d8_budget_approved):
            errors.append(
                f"owner_d8_budget_approved must be a strict JSON boolean "
                f"(got {self.owner_d8_budget_approved!r})"
            )
        if is_known_positive(self.aggregate_budget_b) and is_known_positive_int(
            self.worker_count_n
        ):
            if not math.isfinite(self.per_agent_s2_cap):
                errors.append("per_agent_s2_cap (B / N) must be finite")
        return errors

    @property
    def per_agent_s2_cap(self) -> float:
        return self.aggregate_budget_b / float(self.worker_count_n)

    def to_dict(self) -> dict[str, Any]:
        return {
            "aggregate_budget_b": self.aggregate_budget_b,
            "unit": self.unit,
            "worker_count_n": self.worker_count_n,
            "min_trials_k": self.min_trials_k,
            "owner_d8_budget_approved": self.owner_d8_budget_approved,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BudgetSpec":
        raw_b = data.get("aggregate_budget_b")
        unit = data.get("unit", "usd")
        cap = raw_b if is_known_number(raw_b) else float("nan")
        raw_n = data.get("worker_count_n", 2)
        raw_k = data.get("min_trials_k", 3)
        raw_d8 = data.get("owner_d8_budget_approved", False)
        return cls(
            aggregate_budget_b=cap if unit == "tokens" else float(cap),
            unit=unit if isinstance(unit, str) else "",
            worker_count_n=raw_n,  # type: ignore[arg-type]
            min_trials_k=raw_k,  # type: ignore[arg-type]
            owner_d8_budget_approved=raw_d8,  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class BenchmarkProvenance:
    """Dataset, subset, evaluator pin, and scoring provenance for anti-bias checks."""

    benchmark: str  # e.g. "deepswe-1.1", "programbench", "terminal-bench-2.0", "epsilon-native"
    dataset_subset: str  # e.g. "deepswe-4-overlap", "deepswe-20-reproduce-4-6", "deepswe-hard.yaml"
    task_ids: tuple[str, ...]
    comparison_target: str = "internal_paired_control"
    evaluator_commit_sha: str | None = None
    hf_dataset_rev: str | None = None
    scoring_method: str | None = None  # e.g. "harbor_reward_json", "CANONICAL-KEPT", "raw_cli_summary"
    is_synthetic_fixture: bool = False
    container_variant: str | None = None  # e.g. "task_cleanroom_v6" for ProgramBench

    def to_dict(self) -> dict[str, Any]:
        return {
            "benchmark": self.benchmark,
            "dataset_subset": self.dataset_subset,
            "task_ids": list(self.task_ids),
            "comparison_target": self.comparison_target,
            "evaluator_commit_sha": self.evaluator_commit_sha,
            "hf_dataset_rev": self.hf_dataset_rev,
            "scoring_method": self.scoring_method,
            "is_synthetic_fixture": self.is_synthetic_fixture,
            "container_variant": self.container_variant,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BenchmarkProvenance":
        data = _object(data, "provenance")
        return cls(
            benchmark=str(data.get("benchmark", "")),
            dataset_subset=str(data.get("dataset_subset", "")),
            task_ids=_task_ids(data.get("task_ids")),
            comparison_target=str(data.get("comparison_target", "internal_paired_control")),
            evaluator_commit_sha=data.get("evaluator_commit_sha"),
            hf_dataset_rev=data.get("hf_dataset_rev"),
            scoring_method=(
                str(data["scoring_method"])
                if data.get("scoring_method") is not None
                else None
            ),
            is_synthetic_fixture=data.get("is_synthetic_fixture", False),  # type: ignore[arg-type]
            container_variant=(
                str(data["container_variant"])
                if data.get("container_variant") is not None
                else None
            ),
        )


@dataclass(frozen=True)
class ExperimentSpec:
    """Declarative paired experiment specification (loaded from manifests/*.json)."""

    schema_version: str
    experiment_id: str  # "EXP-4", "EXP-3a", "EXP-3b", "EXP-1", "EXP-2"
    deliverable: str
    title: str
    treatment_variables: tuple[str, ...]
    locked_controls: Mapping[str, Any]
    budget: BudgetSpec
    provenance: BenchmarkProvenance
    thresholds: Mapping[str, ThresholdSpec]
    calibration_disclaimer: str = CALIBRATION_DISCLAIMER
    arm: str | None = None  # For EXP-2 ("A" or "B")
    recommendation_mode: str = "default"  # For EXP-4 ("default" or "speed_mode")

    @property
    def requires_deepswe_overlap(self) -> bool:
        return (
            self.experiment_id == "EXP-4"
            or str(self.provenance.dataset_subset).lower() == "deepswe-4-overlap"
        )

    def _required_threshold_names(self) -> tuple[str, ...]:
        """Only thresholds used by this decision path are required."""
        if self.experiment_id == "EXP-4":
            if self.recommendation_mode == "speed_mode":
                return ("speed_mode_max_usd_multiplier", "speed_mode_max_wall_clock_multiplier")
            return ("min_pass_rate_gain_over_best_single_pp", "max_swarm_overhead_share")
        if self.experiment_id == "EXP-3a":
            return ("max_harness_friction_rise_pp",)
        if self.experiment_id == "EXP-3b":
            return (
                "max_pass_rate_drop_pp",
                "max_extra_unfold_turn_rate",
                "min_board_prompt_token_shrink_ratio",
            )
        if self.experiment_id == "EXP-1":
            return (
                "min_pass_rate_gain_pp",
                "max_compaction_retention_drop_pp",
                "max_usd_per_solved_multiplier",
                "max_cache_hit_drop_pp",
                "cache_drop_offset_min_pass_gain_pp",
                "max_quick_noop_renewal_rate",
            )
        if self.experiment_id == "EXP-2":
            common = (
                "min_pass_rate_gain_pp",
                "max_usd_per_solved_multiplier",
                "usd_rise_offset_min_pass_gain_pp",
                "max_false_positive_adoption_rate",
                "min_verified_useful_adoption_rate",
            )
            if self.arm == "B":
                return (*common, "arm_b_max_harness_friction_rise_pp", "arm_b_max_cache_hit_drop_pp")
            return common
        return ()

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.schema_version != "epsilon-paired-experiment-spec/v1":
            errors.append(
                f"unsupported schema_version '{self.schema_version}' "
                "(expected 'epsilon-paired-experiment-spec/v1')"
            )
        if self.experiment_id not in ("EXP-4", "EXP-3a", "EXP-3b", "EXP-1", "EXP-2"):
            errors.append(f"unknown experiment_id '{self.experiment_id}'")
        if self.experiment_id in ("EXP-3a", "EXP-3b", "EXP-1", "EXP-2"):
            if len(self.treatment_variables) != 1:
                errors.append(
                    f"{self.experiment_id} must isolate strictly 1 treatment variable; "
                    f"found {len(self.treatment_variables)}: {list(self.treatment_variables)}"
                )
        elif self.experiment_id == "EXP-4":
            if len(self.treatment_variables) != 1:
                errors.append(
                    f"EXP-4 must declare 1 control-vs-team topology variable; "
                    f"found {len(self.treatment_variables)}"
                )
        errors.extend(self.budget.validate())
        if not self.thresholds:
            errors.append("experiment spec must declare explicit thresholds")
        for name in self._required_threshold_names():
            if name not in self.thresholds:
                errors.append(f"{self.experiment_id} missing required threshold '{name}'")
        for key, spec in self.thresholds.items():
            if spec.name != key:
                errors.append(f"threshold key '{key}' does not match spec.name '{spec.name}'")
            errors.extend(spec.validate())
        if self.experiment_id == "EXP-2" and self.arm not in ("A", "B"):
            errors.append(f"EXP-2 requires arm 'A' or 'B' (got {self.arm!r})")
        if self.experiment_id == "EXP-4" and self.recommendation_mode not in ("default", "speed_mode"):
            errors.append(
                f"EXP-4 recommendation_mode must be 'default' or 'speed_mode' "
                f"(got {self.recommendation_mode!r})"
            )
        errors.extend(
            check_benchmark_anti_bias(
                self.provenance, require_deepswe_overlap=self.requires_deepswe_overlap
            )
        )
        if self.requires_deepswe_overlap and "harbor_commit_sha" in self.locked_controls:
            if self.locked_controls["harbor_commit_sha"] != DEEPSWE_HARBOR_TAG_V0240_SHA:
                errors.append("deepswe-4-overlap locked harbor_commit_sha differs from the Harbor pin")
        return errors

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ExperimentSpec":
        data = _object(data, "manifest")
        raw_thresholds = data.get("thresholds", {})
        if not isinstance(raw_thresholds, Mapping):
            raw_thresholds = {}
        thresholds = {
            str(k): ThresholdSpec.from_dict(v if isinstance(v, Mapping) else {})
            for k, v in raw_thresholds.items()
        }
        return cls(
            schema_version=str(data.get("schema_version", "")),
            experiment_id=str(data.get("experiment_id", "")),
            deliverable=str(data.get("deliverable", "")),
            title=str(data.get("title", "")),
            treatment_variables=tuple(str(x) for x in _array(data, "treatment_variables")),
            locked_controls=dict(_object(data.get("locked_controls", {}), "locked_controls")),
            budget=BudgetSpec.from_dict(_object(data.get("budget", {}), "budget")),
            provenance=BenchmarkProvenance.from_dict(data.get("provenance", {})),
            thresholds=thresholds,
            calibration_disclaimer=str(data.get("calibration_disclaimer", CALIBRATION_DISCLAIMER)),
            arm=str(data["arm"]) if data.get("arm") is not None else None,
            recommendation_mode=str(data.get("recommendation_mode", "default")),
        )


@dataclass(frozen=True)
class _AmbiguousObject:
    pairs: list[tuple[str, Any]]


class InvalidExperimentJson(ValueError):
    """Keep decoded evidence available only for checking the [D35] veto."""

    def __init__(self, reason: str, document: Any) -> None:
        super().__init__(reason)
        self.document = document


class DuplicateJsonFields(InvalidExperimentJson):
    def __init__(self, document: Any) -> None:
        super().__init__("duplicate JSON field name", document)


def json_field_values(obj: Any, name: str) -> tuple[Any, ...]:
    """Read each occurrence without choosing between repeated names."""
    if isinstance(obj, _AmbiguousObject):
        return tuple(v for k, v in obj.pairs if k == name)
    if isinstance(obj, dict) and name in obj:
        return (obj[name],)
    return ()


def _mask_underflows(text: str) -> str | None:
    """Mask lost numbers only in the invalid document retained for [D35]."""
    # A Python parse_float callback consumes stack at the deepest array level.
    # Scan validated scalars at constant depth instead. raw_decode skips whole
    # quoted strings (including escapes) and supplies exact number boundaries.
    scalar = re.compile(r'"|-?[0-9]')
    decoder = json.JSONDecoder()
    parts: list[str] = []
    pos = kept = 0
    while match := scalar.search(text, pos):
        start = match.start()
        value, pos = decoder.raw_decode(text, start)
        if isinstance(value, float) and value == 0.0:
            significand = text[start:pos].lower().partition("e")[0]
            if any(digit in "123456789" for digit in significand):
                parts.extend((text[kept:start], "null"))
                kept = pos
    if not parts:
        return None
    parts.append(text[kept:])
    return "".join(parts)


def load_experiment_json(path: str | Path) -> Any:
    """Reject lossy input after decoding so unrelated [D35] evidence survives."""
    ambiguous = False

    def decode_object(pairs: list[tuple[str, Any]]) -> dict[str, Any] | _AmbiguousObject:
        nonlocal ambiguous
        fields = dict(pairs)
        if len(fields) != len(pairs):
            ambiguous = True
            return _AmbiguousObject(pairs)
        return fields

    text = Path(path).read_text(encoding="utf-8")
    try:
        document = json.loads(text, object_pairs_hook=decode_object)
        if ambiguous:
            raise DuplicateJsonFields(document)
        masked = _mask_underflows(text)
        if masked is not None:
            raise InvalidExperimentJson("nonzero JSON number rounded to zero", json.loads(masked))
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc
    return document


def load_experiment_spec(path: str | Path) -> ExperimentSpec:
    """Load and parse a declarative JSON experiment manifest."""
    return ExperimentSpec.from_dict(load_experiment_json(path))


# ---------------------------------------------------------------------------
# Trial telemetry, role spend, S2 deterministic selection, and arm reports
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RoleSpend:
    """Per-role spend accounting (coordinator, worker, reviewer, agent)."""

    role: str  # "agent", "coordinator", "worker", "reviewer"
    member_id: str
    estimated_usd: float | None = None
    total_tokens: int | None = None
    prompt_tokens: int | None = None
    cached_input_tokens: int | None = None
    cache_write_tokens: int | None = None
    output_tokens: int | None = None
    usage_complete: bool = True

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RoleSpend":
        raw_role = data.get("role")
        raw_member = data.get("member_id")
        return cls(
            role=raw_role if isinstance(raw_role, str) else "",
            member_id=raw_member if isinstance(raw_member, str) else "",
            estimated_usd=data.get("estimated_usd"),
            total_tokens=data.get("total_tokens"),
            prompt_tokens=data.get("prompt_tokens"),
            cached_input_tokens=data.get("cached_input_tokens"),
            cache_write_tokens=data.get("cache_write_tokens"),
            output_tokens=data.get("output_tokens"),
            usage_complete=data.get("usage_complete", False),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class BestOfKCandidate:
    """One independent single-agent candidate in S2 (best-of-K at B/N each).

    Selection is strictly deterministic by passing test count (zero LLM judge).
    """

    candidate_id: str
    tests_passed: int | None
    tests_failed: int | None
    task_passed: bool
    estimated_usd: float | None
    total_tokens: int | None = None
    diff_hygiene: float | None = None
    usage_complete: bool = True

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BestOfKCandidate":
        raw_cid = data.get("candidate_id")
        return cls(
            candidate_id=raw_cid if isinstance(raw_cid, str) else "",
            tests_passed=data.get("tests_passed"),
            tests_failed=data.get("tests_failed"),
            task_passed=data.get("task_passed", False),  # type: ignore[arg-type]
            estimated_usd=data.get("estimated_usd"),
            total_tokens=data.get("total_tokens"),
            diff_hygiene=data.get("diff_hygiene"),
            usage_complete=data.get("usage_complete", False),  # type: ignore[arg-type]
        )


def select_best_of_k_deterministic(
    candidates: Sequence[BestOfKCandidate],
) -> BestOfKCandidate:
    """Deterministically select the winning S2 candidate without any LLM judge.

    Sort key (maximizing passing test count, minimizing failures, maximizing
    diff hygiene, minimizing spend, then deterministic candidate_id tiebreak):
      1. Highest `tests_passed`
      2. Lowest `tests_failed`
      3. Highest `diff_hygiene`
      4. Lowest `estimated_usd`
      5. Lexicographically smallest `candidate_id`

    Fails closed with ValueError if `candidates` is empty, any candidate_id is
    empty/duplicate, any boolean is non-bool, or any required selection field
    is missing (unknown stays unknown).
    """
    if not candidates:
        raise ValueError("S2 best-of-K selection requires at least 1 candidate")
    seen_ids: set[str] = set()
    for c in candidates:
        if not is_nonempty_id(c.candidate_id):
            raise ValueError(f"S2 candidate has empty/invalid candidate_id ({c.candidate_id!r})")
        if c.candidate_id in seen_ids:
            raise ValueError(f"S2 candidate list contains duplicate candidate_id '{c.candidate_id}'")
        seen_ids.add(c.candidate_id)
        if not is_strict_bool(c.usage_complete) or c.usage_complete is not True:
            raise ValueError(
                f"S2 candidate '{c.candidate_id}' has incomplete or non-boolean usage_complete "
                f"({c.usage_complete!r})"
            )
        if not is_strict_bool(c.task_passed):
            raise ValueError(
                f"S2 candidate '{c.candidate_id}' task_passed must be a strict boolean "
                f"({c.task_passed!r})"
            )
        if not is_known_non_negative_int(c.tests_passed) or not is_known_non_negative_int(
            c.tests_failed
        ):
            raise ValueError(
                f"S2 candidate '{c.candidate_id}' missing or non-integer deterministic test counts "
                "(unknown stays unknown)"
            )
        if not is_known_non_negative(c.estimated_usd):
            raise ValueError(
                f"S2 candidate '{c.candidate_id}' missing estimated_usd (unknown stays unknown)"
            )
        if c.total_tokens is not None and not is_known_non_negative_int(c.total_tokens):
            raise ValueError(
                f"S2 candidate '{c.candidate_id}' total_tokens must be a float-finite "
                f"non-negative integer (got {c.total_tokens!r})"
            )
        if not is_unit_interval(c.diff_hygiene):
            raise ValueError(
                f"S2 candidate '{c.candidate_id}' diff_hygiene must be finite in [0.0, 1.0] "
                f"(got {c.diff_hygiene!r})"
            )

    return min(
        candidates,
        key=lambda c: (
            -int(c.tests_passed),  # type: ignore[arg-type]
            int(c.tests_failed),  # type: ignore[arg-type]
            -float(c.diff_hygiene),  # type: ignore[arg-type]
            float(c.estimated_usd),  # type: ignore[arg-type]
            c.candidate_id,
        ),
    )


@dataclass(frozen=True)
class TrialTelemetry:
    """Single paired trial telemetry record. Unknown fields remain None (never 0)."""

    trial_id: str
    passed_tasks: int | None
    total_tasks: int | None
    estimated_usd: float | None
    total_tokens: int | None
    prompt_tokens: int | None
    cached_input_tokens: int | None
    output_tokens: int | None
    wall_clock_secs: float | None
    container_cpu_secs: float | None
    usage_complete: bool
    missing_usage_count: int | None = 0
    cache_write_tokens: int | None = 0
    cache_hit_ratio: float | None = None
    swarm_overhead: float | None = None
    diff_hygiene: float | None = None
    harness_friction_rate: float | None = None
    compaction_retention: float | None = None
    # EXP-3a / EXP-3b metrics
    duplicate_failed_hypothesis_rate: float | None = None
    board_prompt_tokens: int | None = None
    extra_unfold_turn_rate: float | None = None
    # EXP-1 metrics
    uncommitted_edits_lost: int | None = None
    renewal_count: int | None = None
    quick_noop_renewal_rate: float | None = None
    # EXP-2 metrics
    false_positive_adoption_rate: float | None = None
    verified_useful_adoption_rate: float | None = None
    planted_false_notes_count: int | None = None
    causal_link_rate: float | None = None
    independent_tree_check_verified: bool | None = None
    # Role & S2 breakdowns
    role_spends: tuple[RoleSpend, ...] = ()
    s2_candidates: tuple[BestOfKCandidate, ...] = ()
    # Append the EXP-2 denominator to preserve existing positional arguments.
    verified_useful_suggestions_count: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TrialTelemetry":
        data = _object(data, "trial")
        raw_tid = data.get("trial_id")
        return cls(
            trial_id=raw_tid if isinstance(raw_tid, str) else "",
            passed_tasks=data.get("passed_tasks"),
            total_tasks=data.get("total_tasks"),
            estimated_usd=data.get("estimated_usd"),
            total_tokens=data.get("total_tokens"),
            prompt_tokens=data.get("prompt_tokens"),
            cached_input_tokens=data.get("cached_input_tokens"),
            output_tokens=data.get("output_tokens"),
            wall_clock_secs=data.get("wall_clock_secs"),
            container_cpu_secs=data.get("container_cpu_secs"),
            usage_complete=data.get("usage_complete", False),  # type: ignore[arg-type]
            missing_usage_count=data.get("missing_usage_count"),
            cache_write_tokens=data.get("cache_write_tokens"),
            cache_hit_ratio=data.get("cache_hit_ratio"),
            swarm_overhead=data.get("swarm_overhead"),
            diff_hygiene=data.get("diff_hygiene"),
            harness_friction_rate=data.get("harness_friction_rate"),
            compaction_retention=data.get("compaction_retention"),
            duplicate_failed_hypothesis_rate=data.get("duplicate_failed_hypothesis_rate"),
            board_prompt_tokens=data.get("board_prompt_tokens"),
            extra_unfold_turn_rate=data.get("extra_unfold_turn_rate"),
            uncommitted_edits_lost=data.get("uncommitted_edits_lost"),
            renewal_count=data.get("renewal_count"),
            quick_noop_renewal_rate=data.get("quick_noop_renewal_rate"),
            false_positive_adoption_rate=data.get("false_positive_adoption_rate"),
            verified_useful_adoption_rate=data.get("verified_useful_adoption_rate"),
            verified_useful_suggestions_count=data.get("verified_useful_suggestions_count"),
            planted_false_notes_count=data.get("planted_false_notes_count"),
            causal_link_rate=data.get("causal_link_rate"),
            independent_tree_check_verified=data.get("independent_tree_check_verified"),
            role_spends=tuple(
                RoleSpend.from_dict(_object(r, "role_spends entry"))
                for r in _array(data, "role_spends")
            ),
            s2_candidates=tuple(
                BestOfKCandidate.from_dict(_object(c, "s2_candidates entry"))
                for c in _array(data, "s2_candidates")
            ),
        )


@dataclass(frozen=True)
class ArmReport:
    """All trials and runtime configuration for one experiment arm (e.g. control, treatment, S1, S2, M)."""

    arm_id: str  # "control", "treatment", "S1", "S2", "M"
    trials: tuple[TrialTelemetry, ...]
    budget_cap: int | float | None
    budget_unit: str = "usd"
    locked_controls: Mapping[str, Any] = field(default_factory=dict)
    feature_flags: Mapping[str, Any] = field(default_factory=dict)
    provenance: BenchmarkProvenance | None = None
    llm_judge_used: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ArmReport":
        data = _object(data, "arm")
        prov_raw = data.get("provenance")
        raw_arm_id = data.get("arm_id")
        raw_unit = data.get("budget_unit", "usd")
        return cls(
            arm_id=raw_arm_id if isinstance(raw_arm_id, str) else "",
            trials=tuple(TrialTelemetry.from_dict(t) for t in _array(data, "trials")),
            budget_cap=data.get("budget_cap"),
            budget_unit=raw_unit if isinstance(raw_unit, str) else "",
            locked_controls=dict(_object(data.get("locked_controls", {}), "locked_controls")),
            feature_flags=dict(_object(data.get("feature_flags", {}), "feature_flags")),
            provenance=BenchmarkProvenance.from_dict(prov_raw) if prov_raw is not None else None,
            llm_judge_used=data.get("llm_judge_used", False),  # type: ignore[arg-type]
        )


# ---------------------------------------------------------------------------
# Fail-closed invariant checkers
# ---------------------------------------------------------------------------


def _is_paper_target(provenance: BenchmarkProvenance) -> bool:
    target = str(provenance.comparison_target).lower()
    return any(marker in target for marker in _PAPER_FIG4_COMPARISON_MARKERS)


def _requires_deepswe_paper(sources: Sequence[BenchmarkProvenance]) -> bool:
    # The manifest and the arms can supply the benchmark and target separately.
    return any("deepswe" in str(source.benchmark).lower() for source in sources) and any(
        _is_paper_target(source) for source in sources
    )


def _check_programbench(provenance: BenchmarkProvenance) -> list[str]:
    errors: list[str] = []
    evaluator = provenance.evaluator_commit_sha
    if not isinstance(evaluator, str) or evaluator not in (
        PROGRAMBENCH_REPLICATION_SHA, PROGRAMBENCH_PROSPECTIVE_SHA
    ):
        errors.append(
            "ProgramBench requires a full pinned evaluator_commit_sha "
            f"(replication={PROGRAMBENCH_REPLICATION_SHA}, prospective={PROGRAMBENCH_PROSPECTIVE_SHA})"
        )
    elif _is_paper_target(provenance) and evaluator != PROGRAMBENCH_REPLICATION_SHA:
        errors.append(
            "ProgramBench pin mismatch: paper replication requires evaluator SHA "
            f"{PROGRAMBENCH_REPLICATION_SHA}, got {evaluator}"
        )
    revision = provenance.hf_dataset_rev
    if not isinstance(revision, str) or revision != PROGRAMBENCH_HF_TESTS_REV:
        errors.append(f"ProgramBench requires pinned hf_dataset_rev {PROGRAMBENCH_HF_TESTS_REV}")
    if provenance.scoring_method != "CANONICAL-KEPT":
        if not provenance.is_synthetic_fixture:
            errors.append(
                "ProgramBench real evaluations must score via 'CANONICAL-KEPT' "
                "(programbench.submission.score_instance), not "
                f"'{provenance.scoring_method}' (erratum #13)"
            )
    elif provenance.is_synthetic_fixture:
        errors.append(
            "ProgramBench anti-bias violation: synthetic fixtures must NEVER "
            "claim 'CANONICAL-KEPT' (real pinned programbench.submission.score_instance required)"
        )
    return errors


def check_benchmark_anti_bias(
    provenance: BenchmarkProvenance,
    other_provenances: Sequence[BenchmarkProvenance] = (),
    *,
    require_deepswe_overlap: bool = False,
) -> list[str]:
    """Enforce subset-selection anti-bias and ProgramBench pin separation (#4, #11, #13).

    Specifically rejects:
    1. Comparing `deepswe-hard.yaml` (10 tasks; only 4/20 paper IDs) against
       `REPRODUCE.md §4.6` / paper Fig. 4 (20 tasks).
    2. Invalid or repeated task IDs, a different selection for the DeepSWE
       overlap or paper comparison, or mismatched `task_ids` across paired arms.
    3. Unregistered ProgramBench evaluator or test revisions, or changes
       to the benchmark, evaluator or synthetic status across arms.
    4. ProgramBench reporting raw CLI summary instead of `CANONICAL-KEPT` via
       `programbench.submission.score_instance`, or claiming `CANONICAL-KEPT`
       on a synthetic fixture.
    """
    sources = (provenance, *other_provenances)
    return _check_benchmark_sources(
        sources,
        require_deepswe_overlap=require_deepswe_overlap,
        require_deepswe_paper=_requires_deepswe_paper(sources),
    )


def _check_benchmark_sources(
    sources: Sequence[BenchmarkProvenance],
    *,
    require_deepswe_overlap: bool,
    require_deepswe_paper: bool,
) -> list[str]:
    errors: list[str] = []
    provenance = sources[0]
    subset_lower = str(provenance.dataset_subset).lower()

    if not is_strict_bool(provenance.is_synthetic_fixture):
        errors.append(
            f"provenance.is_synthetic_fixture must be a strict JSON boolean "
            f"(got {provenance.is_synthetic_fixture!r})"
        )
    base_tasks = sorted(_task_ids(provenance.task_ids))
    if not base_tasks:
        errors.append("provenance.task_ids must be a non-empty array of non-empty, stripped strings")
    elif len(set(base_tasks)) != len(base_tasks):
        errors.append("provenance.task_ids contains duplicate task IDs")

    # Agreement between arms alone cannot establish the prescribed task set.
    if require_deepswe_overlap or subset_lower == "deepswe-4-overlap":
        if base_tasks != sorted(DEEPSWE_4_OVERLAP_TASKS):
            errors.append("deepswe-4-overlap requires the exact DeepSWE 1.1 overlap task_ids")
        for source in sources:
            if str(source.benchmark).lower() != "deepswe-1.1":
                errors.append("deepswe-4-overlap requires benchmark 'deepswe-1.1'")
            if (
                source.evaluator_commit_sha is not None
                and source.evaluator_commit_sha != DEEPSWE_HARBOR_TAG_V0240_SHA
            ):
                errors.append("deepswe-4-overlap evaluator_commit_sha differs from the Harbor pin")

    # Trap 1: DeepSWE deepswe-hard.yaml vs REPRODUCE.md §4.6 (20-task paper numbers)
    is_deepswe_hard = any(m in subset_lower for m in _DEEPSWE_HARD_SUBSET_MARKERS)
    if is_deepswe_hard and _is_paper_target(provenance):
        errors.append(
            "subset-selection anti-bias violation: cannot compare 'deepswe-hard.yaml' "
            "(10-task subset with only 4/20 paper IDs + 6 non-paper IDs) against "
            "REPRODUCE.md §4.6 / arXiv:2612.26966v1 20-task paper numbers"
        )
    if require_deepswe_paper:
        if any(source.benchmark != provenance.benchmark for source in sources[1:]):
            errors.append("DeepSWE paper comparison requires matching benchmark labels")
        if base_tasks != sorted(_DEEPSWE_PAPER_TASKS):
            errors.append(
                "subset-selection anti-bias violation: DeepSWE paper comparison "
                "requires the exact 20 REPRODUCE.md §4.6 paper task IDs"
            )

    # Trap 2: ProgramBench pin separation & CANONICAL-KEPT rules (#4, #11, #13, #15)
    is_programbench = "programbench" in str(provenance.benchmark).lower()
    if is_programbench:
        errors.extend(_check_programbench(provenance))

    # Either the arm or the manifest can be the first argument.
    for other in sources[1:]:
        other_tasks = sorted(_task_ids(other.task_ids))
        if other_tasks != base_tasks:
            errors.append(
                f"paired arm task_ids mismatch: expected {base_tasks}, got {other_tasks}"
            )
        if not is_programbench and "programbench" not in str(other.benchmark).lower():
            continue
        if other.benchmark != provenance.benchmark:
            errors.append("ProgramBench cross-arm benchmark mismatch")
            continue
        errors.extend(_check_programbench(other))
        if other.is_synthetic_fixture is not provenance.is_synthetic_fixture:
            errors.append("ProgramBench cross-arm is_synthetic_fixture mismatch")
        if provenance.evaluator_commit_sha != other.evaluator_commit_sha:
            errors.append(
                "ProgramBench cross-arm evaluator SHA drift: cannot compare "
                f"{provenance.evaluator_commit_sha} against {other.evaluator_commit_sha} "
                "(27f02157 replication vs 895f6591 prospective must stay separated)"
            )
    return errors


def check_locked_controls(
    spec: ExperimentSpec,
    arms: Sequence[ArmReport],
) -> list[str]:
    """Verify every arm matches the locked controls and minimum trial count K >= 3."""
    errors: list[str] = []
    arms = tuple(arms)
    supplied = tuple(arm.provenance for arm in arms if arm.provenance is not None)
    require_deepswe_paper = _requires_deepswe_paper((spec.provenance, *supplied))
    for arm in arms:
        if (
            is_known_positive_int(spec.budget.min_trials_k)
            and len(arm.trials) < spec.budget.min_trials_k
        ):
            errors.append(
                f"arm '{arm.arm_id}' has {len(arm.trials)} trials, below minimum "
                f"K >= {spec.budget.min_trials_k}"
            )
        for key, expected in spec.locked_controls.items():
            if key not in arm.locked_controls:
                errors.append(f"arm '{arm.arm_id}' missing locked control '{key}'")
            else:
                actual = arm.locked_controls[key]
                if isinstance(expected, bool) != isinstance(actual, bool) or actual != expected:
                    errors.append(
                        f"arm '{arm.arm_id}' locked control '{key}' mismatch: "
                        f"expected {expected!r}, got {actual!r}"
                    )
        if not is_strict_bool(arm.llm_judge_used):
            errors.append(
                f"arm '{arm.arm_id}' llm_judge_used must be a strict JSON boolean "
                f"(got {arm.llm_judge_used!r})"
            )
        elif arm.llm_judge_used is True:
            errors.append(
                f"arm '{arm.arm_id}' declares llm_judge_used=True (forbidden; "
                "all grading and S2 selection must be strictly deterministic)"
            )
        if arm.provenance is not None:
            errors.extend(
                f"arm '{arm.arm_id}': {error}"
                for error in _check_benchmark_sources(
                    (arm.provenance, spec.provenance),
                    require_deepswe_overlap=spec.requires_deepswe_overlap,
                    require_deepswe_paper=require_deepswe_paper,
                )
            )
        if (
            spec.requires_deepswe_overlap
            and "harbor_commit_sha" not in spec.locked_controls
            and "harbor_commit_sha" in arm.locked_controls
            and arm.locked_controls["harbor_commit_sha"] != DEEPSWE_HARBOR_TAG_V0240_SHA
        ):
            errors.append(f"arm '{arm.arm_id}' harbor_commit_sha differs from the Harbor pin")
    return errors


_VALID_ROLES = ("agent", "coordinator", "worker", "reviewer")

_TRIAL_INTEGER_FIELDS: tuple[str, ...] = (
    "total_tokens",
    "prompt_tokens",
    "cached_input_tokens",
    "cache_write_tokens",
    "output_tokens",
    "board_prompt_tokens",
    "missing_usage_count",
    "uncommitted_edits_lost",
    "renewal_count",
    "planted_false_notes_count",
    "verified_useful_suggestions_count",
)

_TRIAL_TOKEN_COMPONENTS: tuple[str, ...] = (
    "prompt_tokens",
    "cached_input_tokens",
    "cache_write_tokens",
    "output_tokens",
    "board_prompt_tokens",
)

_ROLE_TOKEN_COMPONENTS: tuple[str, ...] = (
    "prompt_tokens",
    "cached_input_tokens",
    "cache_write_tokens",
    "output_tokens",
)

_TRIAL_UNIT_INTERVAL_FIELDS: tuple[str, ...] = (
    "swarm_overhead",
    "diff_hygiene",
    "cache_hit_ratio",
    "harness_friction_rate",
    "compaction_retention",
    "duplicate_failed_hypothesis_rate",
    "extra_unfold_turn_rate",
    "quick_noop_renewal_rate",
    "false_positive_adoption_rate",
    "verified_useful_adoption_rate",
    "causal_link_rate",
)


def _check_provider_agnostic_token_bounds(
    label: str,
    total_tokens: int,
    components: Mapping[str, Any],
) -> list[str]:
    """Check provider-agnostic token bounds without double-counting cached tokens.

    Does NOT assume whether cached_input_tokens is included in or disjoint from
    prompt_tokens (varies by provider), and does NOT assume total == prompt + output
    (reasoning/thought or cache-write tokens may contribute to total_tokens).
    """
    errs: list[str] = []
    for cname, cval in components.items():
        if is_known_non_negative_int(cval) and cval > total_tokens:
            errs.append(
                f"{label}: {cname}={cval} exceeds total_tokens={total_tokens}"
            )
    prompt = components.get("prompt_tokens")
    cached = components.get("cached_input_tokens")
    output = components.get("output_tokens")
    if (
        is_known_non_negative_int(prompt)
        and is_known_non_negative_int(output)
        and (prompt + output) > total_tokens
    ):
        errs.append(
            f"{label}: prompt_tokens ({prompt}) + output_tokens ({output}) = "
            f"{prompt + output} exceeds total_tokens={total_tokens}"
        )
    if (
        is_known_non_negative_int(cached)
        and is_known_non_negative_int(output)
        and (cached + output) > total_tokens
    ):
        errs.append(
            f"{label}: cached_input_tokens ({cached}) + output_tokens ({output}) = "
            f"{cached + output} exceeds total_tokens={total_tokens}"
        )
    return errs


def check_paired_trial_integrity(
    spec: ExperimentSpec,
    expected_arms: Mapping[str, ArmReport],
) -> list[str]:
    """Fail closed on trial-identity, task-count, boolean-type, member/candidate, and arm_id mutations.

    Enforces across ALL paired experiments (EXP-4, EXP-3a, EXP-3b, EXP-1, EXP-2):
    1. Consistent `arm_id` matching each arm slot (e.g., M.arm_id == 'M').
    2. Strict JSON booleans (`isinstance(v, bool)`) on feature_flags, usage_complete,
       task_passed, independent_tree_check_verified (rejects 'false', 'true', 0, 1).
    3. Non-empty, unique `trial_id` within every arm.
    4. Exact matching set of unique `trial_id`s across all paired arms.
    5. Strict integer `total_tasks` (> 0, not bool/float) equal across all matched
       trials/arms and matching `len(spec.provenance.task_ids)` when declared.
    6. Distinct, non-empty `member_id` and valid `role` within every trial's `role_spends`.
    7. Distinct, non-empty `candidate_id` within every trial's `s2_candidates`.
    """
    errors: list[str] = []
    expected_task_count = len(_task_ids(spec.provenance.task_ids)) or None
    arm_trial_id_sets: dict[str, set[str]] = {}
    tasks_by_trial_id: dict[str, dict[str, int]] = {}

    for expected_arm_id, arm in expected_arms.items():
        # 1. Consistent arm_id
        if not is_nonempty_id(arm.arm_id) or arm.arm_id != expected_arm_id:
            errors.append(
                f"arm slot '{expected_arm_id}' has inconsistent arm_id {arm.arm_id!r} "
                f"(must equal '{expected_arm_id}')"
            )

        # 2. Strict booleans in feature_flags
        for fk, fv in arm.feature_flags.items():
            if not is_strict_bool(fv):
                errors.append(
                    f"arm '{expected_arm_id}' feature_flag '{fk}' must be a strict JSON boolean "
                    f"(got {fv!r})"
                )

        # 3. Unique non-empty trial_id within arm + per-trial structural checks
        seen_trial_ids: set[str] = set()
        for idx, trial in enumerate(arm.trials):
            label = f"arm '{expected_arm_id}' trial[{idx}] ({trial.trial_id!r})"
            if not is_nonempty_id(trial.trial_id):
                errors.append(f"{label}: trial_id must be a non-empty, stripped string")
            elif trial.trial_id in seen_trial_ids:
                errors.append(
                    f"arm '{expected_arm_id}': duplicate trial_id '{trial.trial_id}' "
                    "(copied trials cannot satisfy K >= 3 replication)"
                )
            else:
                seen_trial_ids.add(trial.trial_id)

            # Strict booleans on trial
            if not is_strict_bool(trial.usage_complete):
                errors.append(
                    f"{label}: usage_complete must be a strict JSON boolean "
                    f"(got {trial.usage_complete!r})"
                )
            if (
                trial.independent_tree_check_verified is not None
                and not is_strict_bool(trial.independent_tree_check_verified)
            ):
                errors.append(
                    f"{label}: independent_tree_check_verified must be a strict JSON boolean "
                    f"(got {trial.independent_tree_check_verified!r})"
                )

            # Strict integer total_tasks & passed_tasks (None handled as missing telemetry)
            if trial.total_tasks is not None:
                if not is_known_positive_int(trial.total_tasks):
                    errors.append(
                        f"{label}: total_tasks must be a positive integer (got {trial.total_tasks!r})"
                    )
                else:
                    if expected_task_count is not None and trial.total_tasks != expected_task_count:
                        errors.append(
                            f"{label}: total_tasks={trial.total_tasks} does not match manifest "
                            f"provenance task count ({expected_task_count})"
                        )
                    if is_nonempty_id(trial.trial_id):
                        tasks_by_trial_id.setdefault(trial.trial_id, {})[expected_arm_id] = (
                            trial.total_tasks
                        )
            if trial.passed_tasks is not None and not is_known_non_negative_int(trial.passed_tasks):
                errors.append(
                    f"{label}: passed_tasks must be a non-negative integer "
                    f"(got {trial.passed_tasks!r})"
                )

            # Strict non-negative integer enforcement for all token/count fields
            for int_field in _TRIAL_INTEGER_FIELDS:
                val = getattr(trial, int_field, None)
                if val is not None and not is_known_non_negative_int(val):
                    errors.append(
                        f"{label}: {int_field} must be a non-negative integer (got {val!r})"
                    )

            # Strict [0.0, 1.0] bounds on all proportion/ratio/rate/score fields
            for unit_field in _TRIAL_UNIT_INTERVAL_FIELDS:
                val = getattr(trial, unit_field, None)
                if val is not None and not is_unit_interval(val):
                    errors.append(
                        f"{label}: {unit_field} must be a finite number in [0.0, 1.0] "
                        f"(got {val!r})"
                    )

            # Provider-agnostic trial token consistency (never double-counts cached tokens)
            trial_total_tok = (
                trial.total_tokens if is_known_non_negative_int(trial.total_tokens) else None
            )
            if trial_total_tok is not None:
                errors.extend(
                    _check_provider_agnostic_token_bounds(
                        label,
                        trial_total_tok,
                        {c: getattr(trial, c, None) for c in _TRIAL_TOKEN_COMPONENTS},
                    )
                )

            # Distinct valid member_id, strict booleans, and token consistency in role_spends
            seen_members: set[str] = set()
            role_token_values: list[int | None] = []
            for r_idx, rs in enumerate(trial.role_spends):
                r_label = f"{label}: role_spends[{r_idx}] ({rs.member_id!r})"
                if rs.role not in _VALID_ROLES:
                    errors.append(
                        f"{label}: role_spends[{r_idx}] has invalid role {rs.role!r} "
                        f"(expected one of {_VALID_ROLES})"
                    )
                if not is_nonempty_id(rs.member_id):
                    errors.append(
                        f"{label}: role_spends[{r_idx}] has empty/invalid member_id "
                        f"({rs.member_id!r})"
                    )
                elif rs.member_id in seen_members:
                    errors.append(
                        f"{label}: duplicate member_id '{rs.member_id}' in role_spends"
                    )
                else:
                    seen_members.add(rs.member_id)
                if not is_strict_bool(rs.usage_complete):
                    errors.append(
                        f"{r_label} usage_complete must be a strict JSON boolean "
                        f"(got {rs.usage_complete!r})"
                    )
                if rs.estimated_usd is not None and not is_known_non_negative(rs.estimated_usd):
                    errors.append(
                        f"{r_label}: estimated_usd must be a non-negative finite number "
                        f"(got {rs.estimated_usd!r})"
                    )
                for tok_f in ("total_tokens", *_ROLE_TOKEN_COMPONENTS):
                    rv = getattr(rs, tok_f, None)
                    if rv is not None and not is_known_non_negative_int(rv):
                        errors.append(
                            f"{r_label}: {tok_f} must be a float-finite non-negative integer "
                            f"(got {rv!r})"
                        )
                role_components = {c: getattr(rs, c, None) for c in _ROLE_TOKEN_COMPONENTS}
                if is_known_non_negative_int(rs.total_tokens):
                    role_token_values.append(rs.total_tokens)
                    errors.extend(
                        _check_provider_agnostic_token_bounds(
                            r_label,
                            rs.total_tokens,
                            role_components,
                        )
                    )
                    if trial_total_tok is not None and rs.total_tokens > trial_total_tok:
                        errors.append(
                            f"{r_label}: total_tokens={rs.total_tokens} exceeds trial "
                            f"total_tokens={trial_total_tok}"
                        )
                else:
                    role_token_values.append(None)
                # Always bound role token components against trial total_tokens even if rs.total_tokens is None
                if trial_total_tok is not None:
                    errors.extend(
                        _check_provider_agnostic_token_bounds(
                            f"{r_label} (vs trial)",
                            trial_total_tok,
                            role_components,
                        )
                    )

            known_role_toks = [v for v in role_token_values if v is not None]
            if trial_total_tok is not None and known_role_toks:
                role_tok_sum = sum(known_role_toks)
                if role_tok_sum > trial_total_tok:
                    errors.append(
                        f"{label}: sum of known role_spends total_tokens ({role_tok_sum}) exceeds "
                        f"trial total_tokens={trial_total_tok}"
                    )

            # Distinct valid candidate_id, strict booleans, bounds, & token consistency in s2_candidates
            seen_cands: set[str] = set()
            cand_token_values: list[int | None] = []
            for c_idx, cand in enumerate(trial.s2_candidates):
                c_label = f"{label}: s2_candidates[{c_idx}] ({cand.candidate_id!r})"
                if not is_nonempty_id(cand.candidate_id):
                    errors.append(
                        f"{label}: s2_candidates[{c_idx}] has empty/invalid candidate_id "
                        f"({cand.candidate_id!r})"
                    )
                elif cand.candidate_id in seen_cands:
                    errors.append(
                        f"{label}: duplicate candidate_id '{cand.candidate_id}' in s2_candidates"
                    )
                else:
                    seen_cands.add(cand.candidate_id)
                if not is_strict_bool(cand.usage_complete):
                    errors.append(
                        f"{c_label} usage_complete must be a strict JSON boolean "
                        f"(got {cand.usage_complete!r})"
                    )
                if not is_strict_bool(cand.task_passed):
                    errors.append(
                        f"{c_label} task_passed must be a strict JSON boolean "
                        f"(got {cand.task_passed!r})"
                    )
                if cand.estimated_usd is not None and not is_known_non_negative(cand.estimated_usd):
                    errors.append(
                        f"{c_label}: estimated_usd must be a non-negative finite number "
                        f"(got {cand.estimated_usd!r})"
                    )
                if cand.diff_hygiene is not None and not is_unit_interval(cand.diff_hygiene):
                    errors.append(
                        f"{c_label}: diff_hygiene must be a finite number in [0.0, 1.0] "
                        f"(got {cand.diff_hygiene!r})"
                    )
                for int_cf in ("total_tokens", "tests_passed", "tests_failed"):
                    cv = getattr(cand, int_cf, None)
                    if cv is not None and not is_known_non_negative_int(cv):
                        errors.append(
                            f"{c_label}: {int_cf} must be a float-finite non-negative integer "
                            f"(got {cv!r})"
                        )
                if is_known_non_negative_int(cand.total_tokens):
                    cand_token_values.append(cand.total_tokens)
                    if trial_total_tok is not None and cand.total_tokens > trial_total_tok:
                        errors.append(
                            f"{c_label}: total_tokens={cand.total_tokens} exceeds trial "
                            f"total_tokens={trial_total_tok}"
                        )
                else:
                    cand_token_values.append(None)

            known_cand_toks = [v for v in cand_token_values if v is not None]
            if trial_total_tok is not None and known_cand_toks:
                cand_tok_sum = sum(known_cand_toks)
                if cand_tok_sum > trial_total_tok:
                    errors.append(
                        f"{label}: sum of known s2_candidates total_tokens ({cand_tok_sum}) exceeds "
                        f"trial total_tokens={trial_total_tok}"
                    )

        arm_trial_id_sets[expected_arm_id] = seen_trial_ids

    # 4. Exact matching trial_id sets across ALL paired arms
    arm_ids = list(expected_arms.keys())
    if len(arm_ids) >= 2:
        ref_arm_id = arm_ids[0]
        ref_set = arm_trial_id_sets[ref_arm_id]
        for other_id in arm_ids[1:]:
            other_set = arm_trial_id_sets[other_id]
            if other_set != ref_set:
                missing = sorted(ref_set - other_set)
                extra = sorted(other_set - ref_set)
                errors.append(
                    f"mismatched paired trial_ids between '{ref_arm_id}' and '{other_id}': "
                    f"missing={missing}, extra={extra}"
                )

    # 5. Equal total_tasks across all paired arms for every matched trial_id
    all_observed_task_counts: set[int] = set()
    for tid, per_arm_counts in sorted(tasks_by_trial_id.items()):
        distinct_counts = set(per_arm_counts.values())
        all_observed_task_counts.update(distinct_counts)
        if len(distinct_counts) > 1:
            errors.append(
                f"mismatched total_tasks across paired arms for trial '{tid}': {per_arm_counts}"
            )
    if len(all_observed_task_counts) > 1:
        errors.append(
            f"inconsistent total_tasks across experiment trials: {sorted(all_observed_task_counts)}"
        )

    return errors


def check_telemetry_completeness(
    arms: Sequence[ArmReport],
    required_trial_fields: Sequence[str],
    require_role_spends_for: Sequence[str] = (),
) -> list[str]:
    """Enforce unknown-stays-unknown across all arms and trials.

    If ANY trial has usage_complete != True, missing_usage_count > 0 (or None),
    or any required numeric field is None / non-finite, returns explicit errors
    so the evaluator fails closed to INCONCLUSIVE_MISSING_TELEMETRY.
    """
    errors: list[str] = []
    base_required = (
        "passed_tasks",
        "total_tasks",
        "estimated_usd",
        "total_tokens",
        "prompt_tokens",
        "cached_input_tokens",
        "output_tokens",
        "wall_clock_secs",
        "container_cpu_secs",
    )
    all_required = tuple(dict.fromkeys((*base_required, *required_trial_fields)))

    for arm in arms:
        for trial in arm.trials:
            prefix = f"arm '{arm.arm_id}' trial '{trial.trial_id}'"
            if not is_strict_bool(trial.usage_complete) or trial.usage_complete is not True:
                errors.append(
                    f"{prefix}: usage_complete is not strict True "
                    f"({trial.usage_complete!r}; unknown stays unknown)"
                )
            if not is_known_non_negative_int(trial.missing_usage_count):
                errors.append(f"{prefix}: missing_usage_count is missing/invalid")
            elif int(trial.missing_usage_count) > 0:  # type: ignore[arg-type]
                errors.append(
                    f"{prefix}: missing_usage_count={trial.missing_usage_count} > 0 "
                    "(partial telemetry cannot emit ADOPT_CANDIDATE)"
                )
            for fname in all_required:
                val = getattr(trial, fname, None)
                if fname in ("passed_tasks", "total_tasks", *_TRIAL_INTEGER_FIELDS):
                    if not is_known_non_negative_int(val):
                        errors.append(
                            f"{prefix}: required integer metric '{fname}' is missing or invalid ({val!r})"
                        )
                elif fname in _TRIAL_UNIT_INTERVAL_FIELDS:
                    if not is_unit_interval(val):
                        errors.append(
                            f"{prefix}: required unit-interval metric '{fname}' is missing or outside [0.0, 1.0] ({val!r})"
                        )
                elif not is_known_non_negative(val):
                    errors.append(
                        f"{prefix}: required metric '{fname}' is missing or non-finite ({val!r})"
                    )
            if is_known_non_negative_int(trial.total_tasks) and int(trial.total_tasks) <= 0:  # type: ignore[arg-type]
                errors.append(f"{prefix}: total_tasks must be > 0")
            if (
                is_known_non_negative_int(trial.passed_tasks)
                and is_known_non_negative_int(trial.total_tasks)
                and int(trial.passed_tasks) > int(trial.total_tasks)  # type: ignore[arg-type]
            ):
                errors.append(f"{prefix}: passed_tasks exceeds total_tasks")

            # Role-level spend completeness (enforced on ANY present role_spends, plus required arms)
            if arm.arm_id in require_role_spends_for and not trial.role_spends:
                errors.append(
                    f"{prefix}: missing role_spends breakdown for multi-role arm '{arm.arm_id}'"
                )
            for rs in trial.role_spends:
                if not is_strict_bool(rs.usage_complete) or rs.usage_complete is not True:
                    errors.append(
                        f"{prefix}: role '{rs.role}' ({rs.member_id}) usage_complete is not strict True"
                    )
                if not is_known_non_negative(rs.estimated_usd):
                    errors.append(
                        f"{prefix}: role '{rs.role}' ({rs.member_id}) missing estimated_usd"
                    )
                if not is_known_non_negative_int(rs.total_tokens):
                    errors.append(
                        f"{prefix}: role '{rs.role}' ({rs.member_id}) missing integer total_tokens"
                    )

            # S2 candidate completeness (enforced on ANY present s2_candidates, plus required on S2)
            if arm.arm_id == "S2" and not trial.s2_candidates:
                errors.append(f"{prefix}: S2 trial missing s2_candidates breakdown")
            for cand in trial.s2_candidates:
                if not is_strict_bool(cand.usage_complete) or cand.usage_complete is not True:
                    errors.append(
                        f"{prefix}: S2 candidate '{cand.candidate_id}' usage_complete is not strict True"
                    )
                if not is_known_non_negative(cand.estimated_usd):
                    errors.append(
                        f"{prefix}: S2 candidate '{cand.candidate_id}' missing estimated_usd"
                    )
                if not is_known_non_negative_int(cand.total_tokens):
                    errors.append(
                        f"{prefix}: S2 candidate '{cand.candidate_id}' missing integer total_tokens"
                    )
                if not is_known_non_negative_int(
                    cand.tests_passed
                ) or not is_known_non_negative_int(cand.tests_failed):
                    errors.append(
                        f"{prefix}: S2 candidate '{cand.candidate_id}' missing integer test counts"
                    )
                if not is_unit_interval(cand.diff_hygiene):
                    errors.append(
                        f"{prefix}: S2 candidate '{cand.candidate_id}' diff_hygiene missing or outside [0.0, 1.0]"
                    )
        # Ensure arm-level float aggregations remain finite (fail closed on any non-finite or overflow)
        if arm.trials:
            for fname in all_required:
                vals = [getattr(t, fname, None) for t in arm.trials]
                if not all(is_known_number(v) for v in vals):
                    errors.append(
                        f"arm '{arm.arm_id}': required metric '{fname}' contains missing or non-finite values"
                    )
                elif _mean_or_none(vals) is None:
                    errors.append(
                        f"arm '{arm.arm_id}': aggregate mean of '{fname}' overflowed to non-finite value"
                    )
    return errors


def _budget_spend(
    entry: TrialTelemetry | RoleSpend | BestOfKCandidate, unit: str
) -> int | float | None:
    if unit == "usd":
        return float(entry.estimated_usd) if is_known_non_negative(entry.estimated_usd) else None
    if unit == "tokens":
        return entry.total_tokens if is_known_non_negative_int(entry.total_tokens) else None
    return None


def check_budget_parity(
    budget: BudgetSpec,
    arms: Sequence[ArmReport],
    allow_speed_mode_overrun_for: Sequence[str] = (),
) -> list[str]:
    """Verify equal aggregate budget B across all arms and roles.

    Checks:
    - Every arm declares the same budget unit and budget_cap == B (unless
      explicitly in speed_mode comparison where M cap is checked separately).
    - Every trial's aggregate spend <= B (when known).
    - For multi-role arms (`role_spends` present), the sum across ALL roles
      (Coordinator + N workers + fresh-context Reviewer) <= B AND reported
      trial spend does not under-report role sum (prevents hiding reviewer spend).
    - Every supplied candidate breakdown fits within the reported trial spend.
      For S2, exactly K = N independent candidates exist, each capped at <= B / N.
    """
    errors: list[str] = []
    cap_b = budget.aggregate_budget_b
    unit = budget.unit
    tokens = unit == "tokens"
    # Even adding 0.0 would round an integer token count through a float.
    tolerance = 0 if tokens else BUDGET_EPSILON

    def amount(value: int | float) -> str:
        return str(value) if tokens else f"{value:.6f}"

    for arm in arms:
        if arm.budget_unit != unit:
            errors.append(
                f"arm '{arm.arm_id}' budget_unit '{arm.budget_unit}' != spec unit '{unit}'"
            )
        if arm.arm_id not in allow_speed_mode_overrun_for:
            if arm.budget_cap is None or not is_known_positive(arm.budget_cap):
                errors.append(f"arm '{arm.arm_id}' missing positive budget_cap")
            elif (
                arm.budget_cap != cap_b
                if tokens
                else abs(float(arm.budget_cap) - cap_b) > BUDGET_EPSILON
            ):
                errors.append(
                    f"arm '{arm.arm_id}' budget_cap {arm.budget_cap} != matched aggregate "
                    f"budget B={cap_b} ({unit})"
                )

        for trial in arm.trials:
            prefix = f"arm '{arm.arm_id}' trial '{trial.trial_id}'"
            spend = _budget_spend(trial, unit)
            if (
                spend is not None
                and arm.arm_id not in allow_speed_mode_overrun_for
                and spend > cap_b + tolerance
            ):
                errors.append(
                    f"{prefix}: aggregate spend {amount(spend)} {unit} exceeds matched budget "
                    f"B={amount(cap_b)} {unit}"
                )

            if trial.role_spends:
                known_role_spends = [
                    v for v in (_budget_spend(rs, unit) for rs in trial.role_spends)
                    if v is not None
                ]
                if known_role_spends:
                    role_total = sum(known_role_spends)
                    if not tokens and not math.isfinite(role_total):
                        errors.append(
                            f"{prefix}: sum across known role_spends overflowed to non-finite value"
                        )
                    else:
                        if (
                            arm.arm_id not in allow_speed_mode_overrun_for
                            and role_total > cap_b + tolerance
                        ):
                            errors.append(
                                f"{prefix}: sum across known roles ({amount(role_total)} {unit}) "
                                f"exceeds matched budget B={amount(cap_b)} {unit}"
                            )
                        if spend is not None and spend + tolerance < role_total:
                            errors.append(
                                f"{prefix}: reported trial spend ({amount(spend)} {unit}) is less "
                                f"than sum of role_spends ({amount(role_total)} {unit}); "
                                "all roles including reviewer must be counted inside B"
                            )

                # Always enforce role USD <= trial estimated_usd regardless of budget unit
                if unit != "usd" and is_known_non_negative(trial.estimated_usd):
                    trial_usd = float(trial.estimated_usd)  # type: ignore[arg-type]
                    known_role_usds = [
                        float(rs.estimated_usd)  # type: ignore[arg-type]
                        for rs in trial.role_spends
                        if is_known_non_negative(rs.estimated_usd)
                    ]
                    if known_role_usds:
                        role_usd_total = sum(known_role_usds)
                        if not math.isfinite(role_usd_total):
                            errors.append(
                                f"{prefix}: sum of role_spends estimated_usd overflowed to non-finite value"
                            )
                        elif trial_usd + BUDGET_EPSILON < role_usd_total:
                            errors.append(
                                f"{prefix}: reported trial estimated_usd ({trial_usd:.6f} usd) "
                                f"is less than sum of role_spends ({role_usd_total:.6f} usd)"
                            )

            if trial.s2_candidates:
                if arm.arm_id == "S2" and len(trial.s2_candidates) != budget.worker_count_n:
                    errors.append(
                        f"{prefix}: S2 must run K=N={budget.worker_count_n} independent "
                        f"candidates (got {len(trial.s2_candidates)})"
                    )
                cand_total: int | float = 0
                known_cand_count = 0
                for cand in trial.s2_candidates:
                    cspend = _budget_spend(cand, unit)
                    if cspend is None:
                        continue
                    known_cand_count += 1
                    cand_total += cspend
                    if arm.arm_id != "S2":
                        continue
                    if tokens:
                        over_cap = cspend * budget.worker_count_n > cap_b
                        per_cap = f"{cap_b}/{budget.worker_count_n}"
                    else:
                        over_cap = cspend > budget.per_agent_s2_cap + BUDGET_EPSILON
                        per_cap = amount(budget.per_agent_s2_cap)
                    if over_cap:
                        errors.append(
                            f"{prefix}: S2 candidate '{cand.candidate_id}' spend "
                            f"{amount(cspend)} {unit} exceeds per-agent cap B/N={per_cap} {unit}"
                        )
                if known_cand_count > 0:
                    if not tokens and not math.isfinite(cand_total):
                        errors.append(
                            f"{prefix}: aggregate candidate spend overflowed to non-finite value"
                        )
                    else:
                        if (
                            (arm.arm_id == "S2" or arm.arm_id not in allow_speed_mode_overrun_for)
                            and cand_total > cap_b + tolerance
                        ):
                            errors.append(
                                f"{prefix}: aggregate candidate spend {amount(cand_total)} {unit} "
                                f"exceeds matched budget B={amount(cap_b)} {unit}"
                            )
                        if spend is not None and spend + tolerance < cand_total:
                            errors.append(
                                f"{prefix}: reported trial spend ({amount(spend)} {unit}) is less "
                                f"than sum of s2_candidates ({amount(cand_total)} {unit})"
                            )

                # Always enforce candidate USD <= trial estimated_usd regardless of budget unit
                if unit != "usd" and is_known_non_negative(trial.estimated_usd):
                    trial_usd = float(trial.estimated_usd)  # type: ignore[arg-type]
                    known_cand_usds = [
                        float(c.estimated_usd)  # type: ignore[arg-type]
                        for c in trial.s2_candidates
                        if is_known_non_negative(c.estimated_usd)
                    ]
                    if known_cand_usds:
                        cand_usd_total = sum(known_cand_usds)
                        if not math.isfinite(cand_usd_total):
                            errors.append(
                                f"{prefix}: sum of s2_candidates estimated_usd overflowed to non-finite value"
                            )
                        elif trial_usd + BUDGET_EPSILON < cand_usd_total:
                            errors.append(
                                f"{prefix}: reported trial estimated_usd ({trial_usd:.6f} usd) "
                                f"is less than sum of s2_candidates ({cand_usd_total:.6f} usd)"
                            )
    return errors


# ---------------------------------------------------------------------------
# Deterministic metric aggregation across K >= 3 trials
# ---------------------------------------------------------------------------


def _mean_or_none(values: Sequence[float | int | None]) -> float | None:
    if not values or any(not is_known_number(v) for v in values):
        return None
    total = sum(float(v) for v in values)  # type: ignore[arg-type]
    if not math.isfinite(total):
        return None
    mean = total / float(len(values))
    return mean if math.isfinite(mean) else None


def _trial_cache_hit_ratio(trial: TrialTelemetry) -> float | None:
    if trial.cache_hit_ratio is not None:
        return float(trial.cache_hit_ratio) if is_unit_interval(trial.cache_hit_ratio) else None
    if is_known_non_negative_int(trial.prompt_tokens) and is_known_non_negative_int(
        trial.cached_input_tokens
    ):
        denom = float(trial.prompt_tokens) + float(trial.cached_input_tokens)  # type: ignore[arg-type]
        if not math.isfinite(denom):
            return None
        if denom <= 0.0:
            return 0.0
        ratio = float(trial.cached_input_tokens) / denom  # type: ignore[arg-type]
        return ratio if math.isfinite(ratio) else None
    return None


def aggregate_arm_metrics(arm: ArmReport) -> dict[str, float | int | None]:
    """Compute deterministic summary metrics across all trials of an arm.

    Never zero-fills missing values: if any trial lacks a metric, its aggregate
    remains None.
    """
    trials = arm.trials
    if not trials:
        return {}

    pass_rates: list[float | None] = []
    total_solved = 0
    total_tasks = 0
    total_usd = 0.0
    usd_complete = True
    solved_complete = True

    for t in trials:
        p, n = t.passed_tasks, t.total_tasks
        if (
            p is not None
            and n is not None
            and is_known_non_negative_int(p)
            and is_known_positive_int(n)
            and p <= n
        ):
            pass_rates.append(p / n)
            total_solved += p
            total_tasks += n
        else:
            pass_rates.append(None)
            solved_complete = False
        if is_known_non_negative(t.estimated_usd):
            total_usd += float(t.estimated_usd)  # type: ignore[arg-type]
        else:
            usd_complete = False

    if not math.isfinite(total_usd):
        usd_complete = False

    usd_per_solved: float | None = None
    if usd_complete and solved_complete and is_known_positive_int(total_solved):
        candidate_ups = total_usd / float(total_solved)
        if math.isfinite(candidate_ups):
            usd_per_solved = candidate_ups

    uncommitted_lost_vals = [t.uncommitted_edits_lost for t in trials]
    total_uncommitted_lost: int | None
    if all(is_known_non_negative_int(v) for v in uncommitted_lost_vals):
        total_uncommitted_lost = sum(int(v) for v in uncommitted_lost_vals)  # type: ignore[arg-type]
    else:
        total_uncommitted_lost = None

    return {
        "trial_count": len(trials),
        "total_solved_tasks": total_solved if solved_complete else None,
        "total_tasks": total_tasks if solved_complete else None,
        "pass_rate": _mean_or_none(pass_rates),
        "mean_estimated_usd": _mean_or_none([t.estimated_usd for t in trials]),
        "total_estimated_usd": total_usd if usd_complete else None,
        "usd_per_solved_task": usd_per_solved,
        "mean_total_tokens": _mean_or_none([t.total_tokens for t in trials]),
        "mean_wall_clock_secs": _mean_or_none([t.wall_clock_secs for t in trials]),
        "mean_container_cpu_secs": _mean_or_none([t.container_cpu_secs for t in trials]),
        "mean_cache_hit_ratio": _mean_or_none([_trial_cache_hit_ratio(t) for t in trials]),
        "mean_swarm_overhead": _mean_or_none([t.swarm_overhead for t in trials]),
        "mean_diff_hygiene": _mean_or_none([t.diff_hygiene for t in trials]),
        "mean_harness_friction_rate": _mean_or_none([t.harness_friction_rate for t in trials]),
        "mean_compaction_retention": _mean_or_none([t.compaction_retention for t in trials]),
        "mean_duplicate_failed_hypothesis_rate": _mean_or_none(
            [t.duplicate_failed_hypothesis_rate for t in trials]
        ),
        "mean_board_prompt_tokens": _mean_or_none([t.board_prompt_tokens for t in trials]),
        "mean_extra_unfold_turn_rate": _mean_or_none(
            [t.extra_unfold_turn_rate for t in trials]
        ),
        "total_uncommitted_edits_lost": total_uncommitted_lost,
        "mean_quick_noop_renewal_rate": _mean_or_none(
            [t.quick_noop_renewal_rate for t in trials]
        ),
        "mean_false_positive_adoption_rate": _mean_or_none(
            [t.false_positive_adoption_rate for t in trials]
        ),
        "mean_verified_useful_adoption_rate": _mean_or_none(
            [t.verified_useful_adoption_rate for t in trials]
        ),
        "mean_causal_link_rate": _mean_or_none([t.causal_link_rate for t in trials]),
    }
