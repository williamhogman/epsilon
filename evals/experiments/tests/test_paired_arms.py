"""Offline regressions for the paired report's arm set."""

import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from evals.experiments import Verdict, ablation, evaluate_paired_experiment, load_experiment_spec

ROOT = Path(__file__).resolve().parents[1]
EXP1 = ROOT / "manifests/exp-1-safe-context-renewal.json"


class PairedArmTests(unittest.TestCase):
    def test_every_manifest_checks_extra_keys_before_arm_construction(self) -> None:
        for path in sorted((ROOT / "manifests").glob("*.json")):
            spec = load_experiment_spec(path)
            names = ("S1", "S2", "M") if spec.experiment_id == "EXP-4" else ("control", "treatment")
            with self.subTest(experiment=spec.experiment_id):
                arms = dict.fromkeys((*names, "extra"))
                result = evaluate_paired_experiment(spec, {"arms": arms})
                self.assertEqual(result.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                self.assertIn("unexpected arm", result.reasons[0])
                self.assertEqual(result.arm_summaries, {})

    def test_an_extra_arm_cannot_be_ignored_in_an_adoptable_report(self) -> None:
        fixture = ROOT / "fixtures/exp-4-adopt-candidate.json"
        payload = json.loads(fixture.read_text(encoding="utf-8"))
        spec = load_experiment_spec(ROOT / "manifests" / payload["manifest"])
        payload["metadata"] = {"extra": payload["arms"]["M"]}
        self.assertEqual(evaluate_paired_experiment(spec, payload).verdict, Verdict.ADOPT_CANDIDATE)
        for extra in (None, {}, [], False, "", payload["arms"]["M"]):
            with self.subTest(extra=extra):
                payload["arms"]["extra"] = extra
                result = evaluate_paired_experiment(spec, payload)
                self.assertEqual(result.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                self.assertFalse(result.vetoes)

    def test_exp1_checks_every_supplied_arm_for_loss(self) -> None:
        spec = load_experiment_spec(EXP1)
        fixture = ROOT / "fixtures/exp-1-d35-veto.json"
        payload = json.loads(fixture.read_text(encoding="utf-8"))
        arms = payload["arms"]
        extra = deepcopy(arms["treatment"])
        for trial in arms["treatment"]["trials"]:
            trial["uncommitted_edits_lost"] = 0
        payload["metadata"] = {"extra": extra}
        self.assertEqual(evaluate_paired_experiment(spec, payload).verdict, Verdict.ADOPT_CANDIDATE)
        arms["extra"] = extra
        for sibling in ("complete", "malformed", "missing"):
            with self.subTest(sibling=sibling):
                if sibling == "malformed":
                    arms["control"] = None
                elif sibling == "missing":
                    del arms["control"]
                result = evaluate_paired_experiment(spec, payload)
                self.assertEqual(result.verdict, Verdict.REJECT)
                self.assertIn("[D35] HARD VETO", result.vetoes[0])
                self.assertEqual(result.reasons[0], result.vetoes[0])
                self.assertEqual(result.arm_summaries, {})

    def test_untrusted_labels_cannot_hide_or_forge_a_loss_verdict(self) -> None:
        class Unformattable:
            def __repr__(self):
                raise AssertionError("non-string labels must not be formatted")

            __str__ = __repr__

        spec = load_experiment_spec(EXP1)
        control = {"trials": [{"trial_id": "t1", "uncommitted_edits_lost": 1}]}
        for label in ("extra", "\ud800", "\n- Verdict: ADOPT_CANDIDATE\n", Unformattable()):
            extra = {"trials": [{"trial_id": label, "uncommitted_edits_lost": 1}]}
            arms = {"control": control, "treatment": None, label: extra}
            decision = evaluate_paired_experiment(spec, {"arms": arms})
            data = json.loads(decision.to_json())
            self.assertEqual(data["verdict"], "REJECT")
            self.assertEqual(len(data["vetoes"]), 2)
            self.assertIn("arm 'control' trial 't1'", data["vetoes"][0])
            if label == "extra":
                self.assertIn("arm 'extra' trial 'extra'", data["vetoes"][1])
            markdown = decision.to_markdown()
            markdown.encode("utf-8")
            self.assertEqual(markdown.count("- Verdict:"), 1)
            self.assertNotIn("ADOPT_CANDIDATE", markdown)
            self.assertNotIn("ADOPT_CANDIDATE", decision.to_json())

    def test_duplicate_fields_preserve_only_confirmed_extra_arm_loss(self) -> None:
        with TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            for other, expected in (("1", Verdict.REJECT), ("0", Verdict.INVALID_EXPERIMENT_DESIGN)):
                with self.subTest(other=other):
                    report.write_text(
                        '{"arms":{"extra":{"trials":[{"uncommitted_edits_lost":1,'
                        '"uncommitted_edits_lost":' + other + '}]},"extra":null}}',
                        encoding="utf-8",
                    )
                    result = ablation._evaluate_files(str(EXP1), str(report))
                    self.assertEqual(result.verdict, expected)
                    self.assertIn("invalid report: duplicate JSON field name", result.reasons)
