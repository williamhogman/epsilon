"""Feed raw JSON numbers to the paired experiment loader before float conversion."""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from evals.experiments import ablation, load_experiment_spec
from evals.experiments.controls import DuplicateJsonFields, load_experiment_json

ROOT = Path(__file__).resolve().parents[1]
UNDERFLOW = "nonzero JSON number rounded to zero"


class NumericUnderflowTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.report = self.base / "fixtures/exp-1-d35-veto.json"
        self.manifest = self.base / "manifests/exp-1-safe-context-renewal.json"
        for path in (self.report, self.manifest):
            path.parent.mkdir()
            path.write_bytes((ROOT / path.relative_to(self.base)).read_bytes())

    def cli(self, expected_status: int, *args: str) -> str:
        with redirect_stdout(io.StringIO()) as out:
            status = ablation.main(args)
        self.assertEqual(status, expected_status, out.getvalue())
        return out.getvalue()

    def evaluate(self, manifest: Path, status: int = 2) -> dict:
        return json.loads(self.cli(
            status, "evaluate", "--manifest", str(manifest), "--report", str(self.report), "--json"
        ))

    def test_zeros_subnormals_and_ordinary_values_keep_their_types_and_signs(self) -> None:
        raw = '[0,-0,0.0,-0.00e-500,0E+999,0e-500,3e-324,-5e-324,1.25,1e308,"-1e-500"]'
        self.report.write_text(raw, encoding="utf-8")
        self.assertEqual(json.dumps(load_experiment_json(self.report)), json.dumps(json.loads(raw)))

    def test_underflow_cannot_turn_a_rate_into_a_measured_zero(self) -> None:
        fixture = ROOT / "fixtures/exp-2-sycophancy-reject.json"
        payload = json.loads(fixture.read_text(encoding="utf-8"))
        manifest = ROOT / "manifests" / payload["manifest"]
        payload["arms"]["treatment"]["trials"][0]["false_positive_adoption_rate"] = "RATE"
        template = json.dumps(payload)
        for raw in ("-1e-500", "1E-500", "-2e-324", "0." + "0" * 499 + "1"):
            with self.subTest(raw=raw):
                self.report.write_text(template.replace('"RATE"', raw), encoding="utf-8")
                result = self.evaluate(manifest)
                self.assertEqual(result["verdict"], "INVALID_EXPERIMENT_DESIGN")
                self.assertIn(f"invalid report: {UNDERFLOW}", result["reasons"])
                self.assertEqual(result["arm_summaries"], {})
        self.report.write_text(template.replace('"RATE"', "-0.0E-500"), encoding="utf-8")
        self.assertEqual(self.evaluate(manifest, 0)["verdict"], "ADOPT_CANDIDATE")

    def test_exp1_loss_survives_underflow_in_either_or_both_files(self) -> None:
        manifest = self.manifest.read_text(encoding="utf-8")
        report = self.report.read_text(encoding="utf-8")
        bad_manifest = manifest.replace("{", '{"extra":[{"n":1e-500}],', 1)
        bad_report = report.replace('"estimated_usd": 9.0', '"estimated_usd": -1e-500', 1)
        for m, r, sources in (
            (manifest, bad_report, ("report",)),
            (bad_manifest, report, ("manifest",)),
            (bad_manifest, bad_report, ("manifest", "report")),
        ):
            with self.subTest(sources=sources):
                self.manifest.write_text(m, encoding="utf-8")
                self.report.write_text(r, encoding="utf-8")
                result = self.evaluate(self.manifest)
                self.assertEqual(result["verdict"], "REJECT")
                self.assertIn("[D35] HARD VETO", result["vetoes"][0])
                self.assertEqual(result["reasons"][0], result["vetoes"][0])
                for source in sources:
                    self.assertIn(f"invalid {source}: {UNDERFLOW}", result["reasons"])
                self.assertIn(UNDERFLOW, self.cli(1, "selftest", "--dir", str(self.base)))
        with self.assertRaisesRegex(ValueError, UNDERFLOW):
            load_experiment_spec(self.manifest)
        self.assertIn(UNDERFLOW, self.cli(1, "validate-manifests", str(self.manifest.parent)))

    def test_underflow_preserves_duplicate_detection_and_only_confirmed_loss(self) -> None:
        self.manifest.write_text('{"experiment_id":"EXP-1","n":1e-500}', encoding="utf-8")
        for count, expected in (("1", "REJECT"), ("-1e-500", "INVALID_EXPERIMENT_DESIGN")):
            with self.subTest(count=count):
                report = (
                    '{"arms":{"treatment":{"trials":[{"uncommitted_edits_lost":1,'
                    '"uncommitted_edits_lost":' + count + '}]}},"arms":{},"n":-1e-500}'
                )
                self.report.write_text(report, encoding="utf-8")
                with self.assertRaises(DuplicateJsonFields):
                    load_experiment_json(self.report)
                result = self.evaluate(self.manifest)
                self.assertEqual(result["verdict"], expected)
                self.assertIn("invalid report: duplicate JSON field name", result["reasons"])
                self.assertEqual(bool(result["vetoes"]), expected == "REJECT")
