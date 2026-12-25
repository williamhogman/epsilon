"""Offline input regressions for the paired experiment evaluator."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from evals.experiments import (
    DEEPSWE_4_OVERLAP_TASKS,
    ExperimentSpec,
    Verdict,
    ablation,
    check_benchmark_anti_bias,
    evaluate_paired_experiment,
    load_experiment_spec,
)

ROOT = Path(__file__).resolve().parents[1]
GAIN = "min_pass_rate_gain_over_best_single_pp"


class ExperimentInputTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = ROOT / "fixtures/exp-4-adopt-candidate.json"
        self.payload = json.loads(fixture.read_text(encoding="utf-8"))
        manifest = ROOT / "manifests" / self.payload["manifest"]
        self.manifest = json.loads(manifest.read_text(encoding="utf-8"))
        self.spec = ExperimentSpec.from_dict(self.manifest)

    def test_overlap_rejects_matching_but_wrong_task_ids(self) -> None:
        ids = list(DEEPSWE_4_OVERLAP_TASKS)
        for bad in (
            ids[:-1] + [ids[0]],
            ids[:-1] + ["datacurve/koota-query-predicates"],
            ids[:-1] + [None],
            ids[:-1],
            ids + [ids[0]],
            dict.fromkeys(ids),
            None,
        ):
            with self.subTest(task_ids=bad):
                direct = replace(self.spec.provenance, task_ids=bad)
                self.assertTrue(check_benchmark_anti_bias(direct))
                self.assertTrue(check_benchmark_anti_bias(self.spec.provenance, (direct,)))
                prov = self.manifest["provenance"]
                prov["task_ids"] = bad
                spec = ExperimentSpec.from_dict(self.manifest)
                self.assertTrue(any("task_ids" in error for error in spec.validate()))
                payload = deepcopy(self.payload)
                for arm in payload["arms"].values():
                    arm["provenance"] = deepcopy(prov)
                for report in (self.payload, payload):
                    decision = evaluate_paired_experiment(spec, report)
                    self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

    def test_reordered_overlap_preserves_the_decision(self) -> None:
        expected = evaluate_paired_experiment(self.spec, self.payload)
        self.assertEqual(expected.verdict, Verdict.ADOPT_CANDIDATE)
        self.payload["arms"]["M"]["provenance"] = deepcopy(self.manifest["provenance"])
        self.manifest["provenance"]["task_ids"].reverse()
        actual = evaluate_paired_experiment(ExperimentSpec.from_dict(self.manifest), self.payload)
        self.assertEqual(actual, expected)

    def test_overlap_applies_to_exp4_and_named_subsets_only(self) -> None:
        spec = load_experiment_spec(ROOT / "manifests/exp-3b-board-gist-projection.json")
        subset = replace(spec.provenance, task_ids=DEEPSWE_4_OVERLAP_TASKS[:1])
        self.assertTrue(replace(spec, provenance=subset).validate())
        pilot = replace(subset, dataset_subset="single-task-pilot")
        self.assertEqual(replace(spec, provenance=pilot).validate(), [])
        self.assertTrue(replace(self.spec, provenance=pilot).validate())

    def test_invalid_counts_leave_task_summaries_unknown(self) -> None:
        for field, value in (("total_tasks", 0.5), ("passed_tasks", 1.5), ("total_tasks", True)):
            with self.subTest(field=field, value=value):
                payload = deepcopy(self.payload)
                payload["arms"]["S1"]["trials"][0][field] = value
                decision = evaluate_paired_experiment(self.spec, payload)
                self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                summary = json.loads(decision.to_json())["arm_summaries"]["S1"]
                for key in ("total_solved_tasks", "total_tasks", "pass_rate", "usd_per_solved_task"):
                    self.assertIsNone(summary[key])

    def test_task_sum_overflow_does_not_break_invalid_report(self) -> None:
        for trial in self.payload["arms"]["S1"]["trials"]:
            trial.update(total_tasks=10**308, passed_tasks=10**308)
        decision = evaluate_paired_experiment(self.spec, self.payload)
        self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        summary = json.loads(decision.to_json())["arm_summaries"]["S1"]
        self.assertIsNone(summary["usd_per_solved_task"])

    def test_candidate_usd_cannot_exceed_trial_spend_on_other_arms(self) -> None:
        for unit, cap in (("usd", self.spec.budget.aggregate_budget_b), ("tokens", 200000)):
            budget = replace(self.spec.budget, unit=unit, aggregate_budget_b=cap)
            spec = replace(self.spec, budget=budget)
            for name in ("S1", "M"):
                with self.subTest(unit=unit, arm=name):
                    arms = deepcopy(self.payload["arms"])
                    for arm in arms.values():
                        arm.update(budget_unit=unit, budget_cap=cap)
                    trial = arms[name]["trials"][0]
                    candidates = deepcopy(arms["S2"]["trials"][0]["s2_candidates"])
                    trial["s2_candidates"] = candidates
                    candidates[0]["estimated_usd"] = trial["estimated_usd"]
                    decision = evaluate_paired_experiment(spec, {"arms": arms})
                    self.assertEqual(decision.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
                    self.assertTrue(any("sum of s2_candidates" in r for r in decision.reasons))

    def test_missing_thresholds_follow_active_modes(self) -> None:
        for path in sorted((ROOT / "manifests").glob("*.json")):
            spec = load_experiment_spec(path)
            modes = [spec]
            if spec.experiment_id == "EXP-4":
                modes.append(replace(spec, recommendation_mode="speed_mode"))
            if spec.experiment_id == "EXP-2":
                modes.append(replace(spec, arm="B"))
            for mode in modes:
                for key in mode.thresholds:
                    if key == "max_uncommitted_edits_lost":
                        continue  # The hard veto is independent of numeric thresholds.
                    with self.subTest(
                        path=path.name, arm=mode.arm, mode=mode.recommendation_mode, key=key
                    ):
                        remaining = dict(mode.thresholds)
                        del remaining[key]
                        errors = replace(mode, thresholds=remaining).validate()
                        required = True
                        if mode.experiment_id == "EXP-4":
                            speed_mode = mode.recommendation_mode == "speed_mode"
                            required = key.startswith("speed_mode_") == speed_mode
                        elif key.startswith("arm_b_"):
                            required = mode.arm == "B"
                        if required:
                            self.assertTrue(any(key in e for e in errors), errors)
                        else:
                            self.assertEqual(errors, [])

    def test_threshold_errors_are_strict_json(self) -> None:
        for bad in (None, True, "0.05", float("inf"), float("nan")):
            with self.subTest(value=bad):
                self.manifest["thresholds"][GAIN]["value"] = bad
                spec = ExperimentSpec.from_dict(self.manifest)
                decision = evaluate_paired_experiment(spec, self.payload)
                self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                self.assertIsNone(json.loads(decision.to_json())["thresholds"][GAIN]["value"])

    def test_cli_invalid_inputs_exit_with_decisions(self) -> None:
        with TemporaryDirectory() as tmp:
            manifests = Path(tmp) / "manifests"
            manifests.mkdir()
            manifest = manifests / "exp-4.json"
            report = Path(tmp) / "report.json"
            report.write_text(json.dumps(self.payload), encoding="utf-8")
            args = ["evaluate", "--manifest", str(manifest), "--report", str(report), "--json"]
            missing = deepcopy(self.manifest)
            del missing["thresholds"][GAIN]
            invalid = deepcopy(self.manifest)
            invalid["thresholds"][GAIN] = None
            duplicate = deepcopy(self.manifest)
            ids = duplicate["provenance"]["task_ids"]
            ids[1] = ids[0]
            for raw in (missing, invalid, duplicate, None):
                manifest.write_text(json.dumps(raw), encoding="utf-8")
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(ablation.main(["validate-manifests", str(manifests)]), 1)
                with redirect_stdout(io.StringIO()) as buf:
                    self.assertEqual(ablation.main(args), 2)
                self.assertEqual(json.loads(buf.getvalue())["verdict"], "INVALID_EXPERIMENT_DESIGN")
            manifest.write_text(json.dumps(self.manifest), encoding="utf-8")
            self.payload["arms"]["S1"]["trials"][0]["s2_candidates"] = None
            report.write_text(json.dumps(self.payload), encoding="utf-8")
            with redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(ablation.main(args), 2)
            self.assertIn("s2_candidates", json.loads(buf.getvalue())["reasons"][0])

    def test_explicit_overlap_arms_require_the_benchmark_and_consistent_pin(self) -> None:
        prov = self.manifest["provenance"]
        wrong_pin = "0" * len(prov["evaluator_commit_sha"])
        for name in self.payload["arms"]:
            for wrong in (
                {"benchmark": "terminal-bench-2.0", "task_ids": prov["task_ids"]},
                dict(prov, evaluator_commit_sha=wrong_pin),
            ):
                with self.subTest(arm=name, benchmark=wrong["benchmark"]):
                    payload = deepcopy(self.payload)
                    payload["arms"][name]["provenance"] = wrong
                    decision = evaluate_paired_experiment(self.spec, payload)
                    self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                    self.assertTrue(any(f"arm '{name}'" in r for r in decision.reasons))
        self.manifest["locked_controls"]["harbor_commit_sha"] = wrong_pin
        self.assertTrue(ExperimentSpec.from_dict(self.manifest).validate())

    def test_exp1_lost_edit_veto_retains_design_diagnostics(self) -> None:
        fixture = ROOT / "fixtures/exp-1-d35-veto.json"
        report = json.loads(fixture.read_text(encoding="utf-8"))
        manifest = ROOT / "manifests" / report["manifest"]
        spec = load_experiment_spec(manifest)
        thresholds = dict(spec.thresholds)
        del thresholds["min_pass_rate_gain_pp"]
        for issue in ("min_pass_rate_gain_pp", "total_tasks", "missing required arm", "role_spends"):
            with self.subTest(issue=issue):
                payload = deepcopy(report)
                current = spec
                if issue == "min_pass_rate_gain_pp":
                    current = replace(spec, thresholds=thresholds)
                elif issue == "total_tasks":
                    payload["arms"]["control"]["trials"][0]["total_tasks"] = 0.5
                elif issue == "missing required arm":
                    del payload["arms"]["control"]
                else:
                    payload["arms"]["treatment"]["trials"][0]["role_spends"] = None
                result = evaluate_paired_experiment(current, payload)
                self.assertEqual(result.verdict, Verdict.REJECT)
                self.assertTrue(any("[D35] HARD VETO" in v for v in result.vetoes))
                self.assertTrue(any(issue in r for r in result.reasons))
                for trial in payload["arms"]["treatment"]["trials"]:
                    trial["uncommitted_edits_lost"] = 0
                no_loss = evaluate_paired_experiment(current, payload)
                self.assertEqual(no_loss.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                self.assertFalse(no_loss.vetoes)

    def _token_spec(self, cap: int) -> ExperimentSpec:
        self.manifest["budget"].update(unit="tokens", aggregate_budget_b=cap)
        for arm in self.payload["arms"].values():
            arm.update(budget_unit="tokens", budget_cap=cap)
        return ExperimentSpec.from_dict(self.manifest)

    def test_exact_large_candidate_and_role_sums_at_cap(self) -> None:
        cap = 2**53 + 6
        spec = self._token_spec(cap)
        trial = self.payload["arms"]["M"]["trials"][0]
        trial["total_tokens"] = cap
        candidates = deepcopy(self.payload["arms"]["S2"]["trials"][0]["s2_candidates"])
        trial["s2_candidates"] = candidates
        candidates[0]["total_tokens"] = cap - 3
        candidates[1]["total_tokens"] = 3
        for role in trial["role_spends"]:
            role["total_tokens"] = 1
        trial["role_spends"][0]["total_tokens"] = cap - 3
        decision = evaluate_paired_experiment(spec, self.payload)
        self.assertEqual(decision.verdict, Verdict.ADOPT_CANDIDATE, decision.reasons)

    def test_large_token_budget_detects_one_token_drift(self) -> None:
        cap = 2**53 + 1
        spec = self._token_spec(cap)
        self.assertEqual(spec.budget.aggregate_budget_b, cap)
        self.payload["arms"]["S1"]["budget_cap"] = cap - 1
        mismatch = evaluate_paired_experiment(spec, self.payload)
        self.assertEqual(mismatch.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        spec = self._token_spec(cap - 1)
        self.payload["arms"]["S1"]["trials"][0]["total_tokens"] = cap
        overrun = evaluate_paired_experiment(spec, self.payload)
        self.assertEqual(overrun.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        self.assertTrue(any(f"{cap} tokens" in reason for reason in overrun.reasons))

    def test_s2_token_cap_uses_exact_product_even_for_indivisible_budgets(self) -> None:
        for cap in (2**54, 2**54 + 1):
            with self.subTest(cap=cap):
                spec = self._token_spec(cap)
                trial = self.payload["arms"]["S2"]["trials"][0]
                candidates = trial["s2_candidates"]
                candidates[0]["total_tokens"] = cap // spec.budget.worker_count_n
                trial["total_tokens"] = sum(c["total_tokens"] for c in candidates)
                valid = evaluate_paired_experiment(spec, self.payload)
                self.assertEqual(valid.verdict, Verdict.ADOPT_CANDIDATE)
                candidates[0]["total_tokens"] += 1
                trial["total_tokens"] += 1
                overrun = evaluate_paired_experiment(spec, self.payload)
                self.assertEqual(overrun.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
                self.assertTrue(any("per-agent cap B/N" in reason for reason in overrun.reasons))

    def test_large_known_partial_token_sums_do_not_overflow(self) -> None:
        cap = 10**308
        spec = self._token_spec(cap)
        trial = self.payload["arms"]["S1"]["trials"][0]
        trial["total_tokens"] = None
        trial["s2_candidates"] = deepcopy(
            self.payload["arms"]["S2"]["trials"][0]["s2_candidates"]
        )
        for entry in (*trial["role_spends"], *trial["s2_candidates"]):
            entry["total_tokens"] = cap
        overrun = evaluate_paired_experiment(spec, self.payload)
        self.assertEqual(overrun.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        reasons = json.loads(overrun.to_json())["reasons"]
        self.assertEqual(sum(f"{2 * cap} tokens" in r for r in reasons), 2)
