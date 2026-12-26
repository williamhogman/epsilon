"""EXP-4 role counts apply to each trial, independently of total spend."""

import io
import json
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from evals.experiments import Verdict, ablation, evaluate_paired_experiment, load_experiment_spec

ROOT = Path(__file__).resolve().parents[1]


class Exp4RoleCountTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = ROOT / "fixtures/exp-4-adopt-candidate.json"
        self.payload = json.loads(fixture.read_text(encoding="utf-8"))
        self.manifest = ROOT / "manifests" / self.payload["manifest"]
        self.spec = load_experiment_spec(self.manifest)

    def test_cli_rejects_extra_members_with_unchanged_totals(self) -> None:
        for arm, role in (("S1", "agent"), ("M", "worker")):
            with self.subTest(arm=arm), TemporaryDirectory() as tmp:
                report = deepcopy(self.payload)
                for paired_arm in report["arms"].values():
                    paired_arm["trials"][-1]["trial_id"] = "private-trial"
                spends = report["arms"][arm]["trials"][-1]["role_spends"]
                member = next(entry for entry in spends if entry["role"] == role)
                member["estimated_usd"] /= 2
                member["total_tokens"] //= 2
                spends.append(dict(member, member_id="private-member"))

                path = Path(tmp) / "report.json"
                path.write_text(json.dumps(report), encoding="utf-8")
                args = ["evaluate", "--manifest", str(self.manifest), "--report", str(path), "--json"]
                with redirect_stdout(io.StringIO()) as out:
                    status = ablation.main(args)
                result = json.loads(out.getvalue())
                self.assertEqual(status, 2)
                self.assertEqual(result["verdict"], Verdict.INVALID_EXPERIMENT_DESIGN.value)
                self.assertTrue(any(arm in r and role in r for r in result["reasons"]))
                self.assertNotIn("private-", out.getvalue())

    def test_s1_breakdown_and_review_remain_optional(self) -> None:
        trials = self.payload["arms"]["S1"]["trials"]
        del trials[0]["role_spends"]
        trials[1]["role_spends"] = []
        members = trials[2]["role_spends"]
        for member in members:
            with self.subTest(role=member["role"]):
                trials[2]["role_spends"] = [member]
                decision = evaluate_paired_experiment(self.spec, self.payload)
                self.assertEqual(decision.verdict, Verdict.ADOPT_CANDIDATE)

    def test_worker_limit_follows_manifest_and_shortfall_stays_inconclusive(self) -> None:
        one = replace(self.spec, budget=replace(self.spec.budget, worker_count_n=1))
        arms = self.payload["arms"]
        for trial in arms["M"]["trials"]:
            trial["role_spends"] = [r for r in trial["role_spends"] if r["member_id"] != "w2"]
        short = evaluate_paired_experiment(self.spec, self.payload)
        self.assertEqual(short.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

        for trial in arms["S2"]["trials"]:
            trial["s2_candidates"].pop()
        matched = evaluate_paired_experiment(one, self.payload)
        self.assertEqual(matched.verdict, Verdict.ADOPT_CANDIDATE)
        arms["M"]["trials"][0]["role_spends"].append(
            dict(role="worker", member_id="w2", estimated_usd=0, total_tokens=0, usage_complete=True)
        )
        excess = evaluate_paired_experiment(one, self.payload)
        self.assertEqual(excess.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

    def test_existing_budget_and_telemetry_verdicts_take_priority(self) -> None:
        spends = self.payload["arms"]["S1"]["trials"][0]["role_spends"]
        extra = dict(spends[0], member_id="another-agent", total_tokens=0)
        spends.append(extra)
        overspent = evaluate_paired_experiment(self.spec, self.payload)
        self.assertEqual(overspent.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        extra["estimated_usd"] = None
        incomplete = evaluate_paired_experiment(self.spec, self.payload)
        self.assertEqual(incomplete.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)
