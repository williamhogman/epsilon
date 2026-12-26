"""Paired decisions require per-suggestion evidence and matching threshold units."""

import io
import json
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from evals.experiments import ExperimentSpec, Verdict, ablation, evaluate_paired_experiment
from evals.experiments.controls import BUDGET_EPSILON

ROOT = Path(__file__).resolve().parents[1]
COUNT = "verified_useful_suggestions_count"
RATE = "verified_useful_adoption_rate"


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class ExperimentVerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.manifest = Path(tmp.name) / "manifests" / "spec.json"
        self.manifest.parent.mkdir()
        self.report = Path(tmp.name) / "report.json"

    def check_decision(self, manifest: dict, report: dict, expected: Verdict):
        spec = ExperimentSpec.from_dict(manifest)
        result = evaluate_paired_experiment(spec, report)
        self.assertEqual(result.verdict, expected, result.reasons)
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        self.report.write_text(json.dumps(report), encoding="utf-8")
        with redirect_stdout(io.StringIO()) as out:
            status = ablation.main([
                "evaluate", "--manifest", str(self.manifest), "--report", str(self.report), "--json",
            ])
        self.assertEqual(status, 0 if expected == Verdict.ADOPT_CANDIDATE else 2)
        self.assertEqual(json.loads(out.getvalue()), result.to_dict())
        return result

    def peer_inputs(self, arm: str):
        report = read(ROOT / "fixtures/exp-2-sycophancy-reject.json")
        manifest = read(ROOT / "manifests" / report["manifest"])
        if arm == "B":
            flag = "peer_suggestion_mid_turn_steer"
            manifest.update(arm="B", treatment_variables=[flag])
            report["arm_a_verdict"] = Verdict.ADOPT_CANDIDATE.value
            for name, data in report["arms"].items():
                data["feature_flags"] = {flag: name == "treatment"}
        trials = report["arms"]["treatment"]["trials"]
        for trial, count in zip(trials, (1, 4, 4)):
            trial.update(planted_false_notes_count=count, false_positive_adoption_rate=0)
        return manifest, report, trials

    def test_useful_counts_can_reverse_the_trial_mean_in_either_direction(self) -> None:
        for arm in ("A", "B"):
            manifest, report, trials = self.peer_inputs(arm)
            for counts, first_rate, adopted, expected in (
                ((1, 3, 3), 1, 1, Verdict.REJECT),
                ((8, 1, 1), 0.5, 4, Verdict.ADOPT_CANDIDATE),
                ((1, 1, 2), 1, 1, Verdict.ADOPT_CANDIDATE),
                ((1, 0, 3), 1, 1, Verdict.ADOPT_CANDIDATE),
            ):
                with self.subTest(arm=arm, counts=counts):
                    for trial, count, rate in zip(trials, counts, (first_rate, 0, 0)):
                        trial[COUNT], trial[RATE] = count, rate
                    result = self.check_decision(manifest, report, expected)
                    self.assertFalse(result.vetoes)
                    summary = result.arm_summaries["treatment"]
                    self.assertEqual(summary["mean_" + RATE], first_rate / 3)
                    evidence = f"{RATE} over {sum(counts)} suggestions ({adopted / sum(counts)})"
                    self.assertIn(evidence, result.to_markdown())
                    self.assertIn(evidence, " ".join(result.reasons))

    def test_missing_counts_withhold_decisions_but_preserve_false_note_vetoes(self) -> None:
        for arm in ("A", "B"):
            manifest, report, trials = self.peer_inputs(arm)
            for missing in ("null", "absent", "legacy"):
                with self.subTest(arm=arm, missing=missing):
                    if missing == "null":
                        trials[1][COUNT] = None
                    elif missing == "absent":
                        del trials[1][COUNT]
                        for trial in trials:
                            trial[RATE] = 0
                    else:
                        for trial in trials:
                            trial.pop(COUNT, None)
                    result = self.check_decision(
                        manifest, report, Verdict.INCONCLUSIVE_MISSING_TELEMETRY
                    )
                    self.assertIn(COUNT, result.to_markdown())
                    self.assertFalse(result.vetoes)
            trials[1]["false_positive_adoption_rate"] = 0.5
            veto = self.check_decision(manifest, report, Verdict.REJECT)
            self.assertIn(COUNT, veto.to_markdown())
            self.assertIn(f"per planted false note ({2 / 9})", veto.vetoes[0])

    def test_zero_and_invalid_useful_evidence(self) -> None:
        for arm in ("A", "B"):
            manifest, report, trials = self.peer_inputs(arm)
            for trial in trials:
                trial[COUNT], trial[RATE] = 0, 0
            result = self.check_decision(manifest, report, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)
            self.assertIn(COUNT, result.to_markdown())
            trials[0][RATE] = 1
            for invalid in (0, -1, True, False, 1.0, 1.5, "2", [], {}, 10**400):
                with self.subTest(arm=arm, count=invalid):
                    trials[0][COUNT] = invalid
                    result = self.check_decision(manifest, report, Verdict.INVALID_EXPERIMENT_DESIGN)
                    self.assertIn(COUNT, result.to_markdown())
            trials[0][COUNT], trials[0][RATE] = 1, None
            self.check_decision(manifest, report, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

    def test_useful_rate_keeps_tolerance_and_handles_large_sums(self) -> None:
        manifest, report, trials = self.peer_inputs("A")
        limit = manifest["thresholds"]["min_" + RATE]["value"]
        for offset, expected in (
            (BUDGET_EPSILON, Verdict.ADOPT_CANDIDATE),
            (2 * BUDGET_EPSILON, Verdict.REJECT),
        ):
            for trial, count, rate in zip(trials, (2, 1, 1), (2 * (limit - offset), 0, 0)):
                trial[COUNT], trial[RATE] = count, rate
            self.check_decision(manifest, report, expected)
        large = 10**308
        for trial, count, rate in zip(trials, (large, large, large // 2), (1, 1, 0)):
            trial[COUNT], trial[RATE] = count, rate
        result = self.check_decision(manifest, report, Verdict.ADOPT_CANDIDATE)
        self.assertIn(f"{RATE} over {5 * large // 2} suggestions (0.8)", result.to_markdown())

    def candidate(self, manifest: dict) -> dict:
        experiment = manifest["experiment_id"]
        if experiment == "EXP-4":
            return read(ROOT / "fixtures/exp-4-adopt-candidate.json")
        if experiment == "EXP-1":
            report = read(ROOT / "fixtures/exp-1-d35-veto.json")
            for trial in report["arms"]["treatment"]["trials"]:
                trial["uncommitted_edits_lost"] = 0
            return report
        if experiment == "EXP-2":
            return self.peer_inputs("A")[1]
        report = read(ROOT / "fixtures/exp-3a-missing-telemetry.json")
        for name, arm in report["arms"].items():
            treatment = name == "treatment"
            arm["locked_controls"] = manifest["locked_controls"]
            arm["feature_flags"] = {manifest["treatment_variables"][0]: treatment}
            for trial in arm["trials"]:
                trial.update(usage_complete=True, missing_usage_count=0, estimated_usd=8.8)
                if experiment == "EXP-3b":
                    trial.update(board_prompt_tokens=12000 if treatment else 20000, extra_unfold_turn_rate=0)
        return report

    def test_every_shipped_threshold_requires_its_own_unit_when_present(self) -> None:
        for path in sorted((ROOT / "manifests").glob("*.json")):
            manifest = read(path)
            report = self.candidate(manifest)
            self.check_decision(manifest, report, Verdict.ADOPT_CANDIDATE)
            for name, threshold in manifest["thresholds"].items():
                with self.subTest(manifest=path.name, threshold=name):
                    wrong = deepcopy(manifest)
                    unit = threshold["unit"]
                    wrong["thresholds"][name]["unit"] = (
                        "proportion_pp" if unit == "proportion" else "proportion"
                    )
                    result = self.check_decision(wrong, report, Verdict.INVALID_EXPERIMENT_DESIGN)
                    error = f"threshold '{name}' requires unit '{unit}'"
                    self.assertIn(error, result.reasons)
                    with redirect_stdout(io.StringIO()) as out:
                        self.assertEqual(ablation.main(["validate-manifests", str(self.manifest.parent)]), 1)
                    self.assertIn(error, out.getvalue())

    def test_threshold_units_cannot_be_omitted_or_rescaled(self) -> None:
        manifest, report, trials = self.peer_inputs("B")
        key = "max_false_positive_adoption_rate"
        trials[1]["false_positive_adoption_rate"] = 0.5
        threshold = manifest["thresholds"][key]
        self.check_decision(manifest, report, Verdict.REJECT)
        threshold.update(value=0.25)
        self.check_decision(manifest, report, Verdict.ADOPT_CANDIDATE)
        threshold.update(value=20)
        del threshold["unit"]
        self.check_decision(manifest, report, Verdict.INVALID_EXPERIMENT_DESIGN)
        for unit in ("percent", "proportion ", "", None, 1, True, ["proportion"]):
            with self.subTest(unit=unit):
                threshold["unit"] = unit
                self.check_decision(manifest, report, Verdict.INVALID_EXPERIMENT_DESIGN)

    def test_confirmed_edit_loss_still_vetoes_with_invalid_threshold_units(self) -> None:
        report = read(ROOT / "fixtures/exp-1-d35-veto.json")
        manifest = read(ROOT / "manifests" / report["manifest"])
        key = "max_uncommitted_edits_lost"
        manifest["thresholds"][key]["unit"] = "percent"
        result = self.check_decision(manifest, report, Verdict.REJECT)
        self.assertIn("[D35] HARD VETO", result.vetoes[0])
        self.assertIn(key, result.to_markdown())
        for trial in report["arms"]["treatment"]["trials"]:
            trial["uncommitted_edits_lost"] = 0
        self.check_decision(manifest, report, Verdict.INVALID_EXPERIMENT_DESIGN)
