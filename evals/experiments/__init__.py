"""Paired experiment controls and deterministic ablation evaluator for Epsilon.

Pure-stdlib Python package implementing Deliverable (f) based on primary-source
research in eps-research-agensh15 (#11 synthesis and #13 authoritative erratum).
"""

from __future__ import annotations

import importlib
from typing import Any

from .controls import (
    CALIBRATION_DISCLAIMER,
    CALIBRATION_STATUS_DECIDED_D35,
    CALIBRATION_STATUS_UNCALIBRATED,
    DEEPSWE_4_OVERLAP_TASKS,
    DEEPSWE_HARBOR_TAG_V0240_SHA,
    PROGRAMBENCH_HF_TESTS_REV,
    PROGRAMBENCH_PROSPECTIVE_SHA,
    PROGRAMBENCH_REPLICATION_SHA,
    ArmReport,
    BenchmarkProvenance,
    BestOfKCandidate,
    BudgetSpec,
    ExperimentSpec,
    RoleSpend,
    ThresholdSpec,
    TrialTelemetry,
    Verdict,
    aggregate_arm_metrics,
    check_benchmark_anti_bias,
    check_budget_parity,
    check_locked_controls,
    check_paired_trial_integrity,
    check_telemetry_completeness,
    load_experiment_spec,
    select_best_of_k_deterministic,
)

_ABLATION_EXPORTS = {
    "DecisionReport",
    "evaluate_exp1_renewal",
    "evaluate_exp2_peer_suggestions",
    "evaluate_exp3a_board_evidence_gate",
    "evaluate_exp3b_board_gist_projection",
    "evaluate_exp4_fair_team_controls",
    "evaluate_paired_experiment",
}


def __getattr__(name: str) -> Any:
    """Lazily expose ablation symbols so `python3 -m evals.experiments.ablation` emits zero warnings."""
    if name == "ablation":
        return importlib.import_module(".ablation", __name__)
    if name in _ABLATION_EXPORTS:
        mod = importlib.import_module(".ablation", __name__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ArmReport",
    "BenchmarkProvenance",
    "BestOfKCandidate",
    "BudgetSpec",
    "CALIBRATION_DISCLAIMER",
    "CALIBRATION_STATUS_DECIDED_D35",
    "CALIBRATION_STATUS_UNCALIBRATED",
    "DEEPSWE_4_OVERLAP_TASKS",
    "DEEPSWE_HARBOR_TAG_V0240_SHA",
    "DecisionReport",
    "ExperimentSpec",
    "PROGRAMBENCH_HF_TESTS_REV",
    "PROGRAMBENCH_PROSPECTIVE_SHA",
    "PROGRAMBENCH_REPLICATION_SHA",
    "RoleSpend",
    "ThresholdSpec",
    "TrialTelemetry",
    "Verdict",
    "ablation",
    "aggregate_arm_metrics",
    "check_benchmark_anti_bias",
    "check_budget_parity",
    "check_locked_controls",
    "check_paired_trial_integrity",
    "check_telemetry_completeness",
    "evaluate_exp1_renewal",
    "evaluate_exp2_peer_suggestions",
    "evaluate_exp3a_board_evidence_gate",
    "evaluate_exp3b_board_gist_projection",
    "evaluate_exp4_fair_team_controls",
    "evaluate_paired_experiment",
    "load_experiment_spec",
    "select_best_of_k_deterministic",
]
