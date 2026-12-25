"""Exercise raw experiment JSON before duplicate field names can be lost."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from evals.experiments import ablation, load_experiment_spec

ROOT = Path(__file__).resolve().parents[1]
LOSS = '"uncommitted_edits_lost": 1'
ZERO = '"uncommitted_edits_lost": 0'


class UnambiguousJsonTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.report = self.base / "fixtures/exp-1-d35-veto.json"
        self.manifest = self.base / "manifests/exp-1-safe-context-renewal.json"
        for path in (self.report, self.manifest):
            path.parent.mkdir()
            path.write_bytes((ROOT / path.relative_to(self.base)).read_bytes())
        self.evaluate = ["evaluate", "--manifest", str(self.manifest), "--report", str(self.report)]

    def cli(self, expected_status: int, *args: str) -> str:
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            status = ablation.main(args)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(status, expected_status, out.getvalue())
        return out.getvalue()

    def assert_ambiguous(self, source: str, *, loss: bool) -> None:
        output = self.cli(2, *self.evaluate, "--json")
        decision = json.loads(output)
        self.assertIn(f"invalid {source}: duplicate JSON field name", decision["reasons"])
        self.assertEqual(decision["arm_summaries"], {})
        self.assertEqual(decision["thresholds"], {})
        self.assertNotIn("ADOPT_CANDIDATE", output)
        self.assertNotIn("private", output)
        if loss:
            self.assertEqual(decision["verdict"], "REJECT")
            self.assertIn("[D35] HARD VETO", decision["vetoes"][0])
            self.assertEqual(decision["reasons"][0], decision["vetoes"][0])
        else:
            self.assertEqual(decision["verdict"], "INVALID_EXPERIMENT_DESIGN")
            self.assertEqual(decision["vetoes"], [])

    def test_loss_cannot_be_shadowed_in_a_trial(self) -> None:
        original = json.loads(self.cli(2, *self.evaluate, "--json"))
        self.assertEqual(original["verdict"], "REJECT")
        self.assertIn("[D35]", original["vetoes"][0])
        raw = self.report.read_text(encoding="utf-8")
        self.assertEqual(raw.count(LOSS), 1)
        escaped = r'"uncommitted_edits_los\u0074": 1'
        for pair, confirmed in (
            (f"{LOSS}, {ZERO}", False),
            (LOSS + r', "uncommitted_edits_los\u0074": 0', False),
            (f"{ZERO}, {escaped}", False),
            (f"{LOSS}, {LOSS}", True),
            (f"{LOSS}, {escaped}", True),
            (f'{LOSS}, "uncommitted_edits_lost": true', False),
        ):
            with self.subTest(pair=pair):
                duplicate = raw.replace(LOSS, pair)
                self.report.write_text(duplicate, encoding="utf-8")
                self.assert_ambiguous("report", loss=confirmed)
        conflict = raw.replace(ZERO, f"{LOSS}, {ZERO}", 1)
        self.report.write_text(conflict, encoding="utf-8")
        self.assert_ambiguous("report", loss=True)

    def test_unrelated_duplicate_preserves_the_exp1_veto(self) -> None:
        report = self.report.read_text(encoding="utf-8")
        manifest = self.manifest.read_text(encoding="utf-8")
        for source in ("report", "manifest"):
            with self.subTest(source=source):
                prefix = '{"x":0,"x":0,'
                m = manifest.replace("{", prefix, 1) if source == "manifest" else manifest
                r = report.replace("{", prefix, 1) if source == "report" else report
                self.manifest.write_text(m, encoding="utf-8")
                self.report.write_text(r, encoding="utf-8")
                self.assert_ambiguous(source, loss=True)
                self.report.write_text(r.replace(LOSS, ZERO), encoding="utf-8")
                self.assert_ambiguous(source, loss=False)

    def test_loss_before_a_duplicate_container_survives_an_ambiguous_manifest(self) -> None:
        manifest = self.manifest.read_text(encoding="utf-8")
        repeated = r'{"experiment_\u0069d":"EXP-1",'
        self.manifest.write_text(manifest.replace("{", repeated, 1), encoding="utf-8")
        report = (
            '{"arms":{"control":{"trials":[{"uncommitted_edits_lost":1}],'
            '"trials":[]}},"arms":{}}'
        )
        self.report.write_text(report, encoding="utf-8")
        self.assert_ambiguous("report", loss=True)
        self.assert_ambiguous("manifest", loss=True)
        conflicting = repeated.replace("EXP-1", "EXP-2")
        self.manifest.write_text(manifest.replace("{", conflicting, 1), encoding="utf-8")
        self.assert_ambiguous("manifest", loss=False)

    def test_duplicate_containers_and_unknown_fields_are_invalid(self) -> None:
        raw = self.report.read_text(encoding="utf-8")
        for key in ("arms", "treatment", "trials"):
            with self.subTest(key=key):
                field = f'"{key}":'
                duplicate = raw.replace(field, f"{field} null, {field}", 1)
                self.report.write_text(duplicate, encoding="utf-8")
                self.assert_ambiguous("report", loss=True)
                self.report.write_text(duplicate.replace(LOSS, ZERO), encoding="utf-8")
                self.assert_ambiguous("report", loss=False)
        nested = r'{"extra":[{"private_key":"private_value","private_\u006bey":"private_value"}],'
        self.report.write_text(raw.replace("{", nested, 1), encoding="utf-8")
        self.assert_ambiguous("report", loss=True)
        markdown = self.cli(2, *self.evaluate)
        self.assertIn("[D35] HARD VETO", markdown)
        self.assertIn("duplicate JSON field name", markdown)
        self.assertNotIn("private", markdown)
        result = self.cli(1, "selftest", "--dir", str(self.base))
        self.assertIn("synthetic-selftest: FAIL", result)
        self.assertNotIn("private", result)

    def test_duplicate_manifest_budget_fails_every_entry_point(self) -> None:
        raw = self.manifest.read_text(encoding="utf-8")
        key = '"min_trials_k":'
        duplicate = raw.replace(key, f'{key} "private_value", {key}', 1)
        self.manifest.write_text(duplicate, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate") as error:
            load_experiment_spec(self.manifest)
        self.assertNotIn("private", str(error.exception))
        self.assert_ambiguous("manifest", loss=True)
        for args in (
            ("validate-manifests", str(self.manifest.parent)),
            ("selftest", "--dir", str(self.base)),
        ):
            with self.subTest(args=args):
                result = self.cli(1, *args)
                self.assertIn("manifest-validation: FAIL", result)
                self.assertNotIn("private", result)
