"""Offline catalog checks with a synthetic Git repository and no upstream imports."""

import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from evals.benchmarks import programbench as pb
from evals.benchmarks import programbench_catalog as catalog

GOOD = "sample__tool.abc1234"
FIXTURE = "testorg__sample.abc1234"
REQUIRED = {"tests": ["same", "other"], "ignored_tests": [{"name": "other"}]}
ONLY_IGNORED = {"tests": ["same"], "ignored_tests": [{"name": "same"}]}
BRANCHES = {"z": ONLY_IGNORED, "a": REQUIRED, "unused": {"ignored": True, "tests": []}}


class Catalog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

        def git(*args):
            return subprocess.check_output(["git", "-C", str(cls.root), *args], env=env, text=True).strip()

        git("init", "--quiet", "--template=")
        tasks = cls.root / pb.TASKS
        for iid, branches in {
            GOOD: BRANCHES,
            FIXTURE: BRANCHES,
            "empty": {"a": REQUIRED, "b": {"tests": []}},
            "ignored": {"a": ONLY_IGNORED},
            "inactive": {"a": {"ignored": True}},
            "missing": None,
            "orphan": BRANCHES,
            "nested/task": BRANCHES,
            "malformed": '{"branches": {}, "branches": {}}',
        }.items():
            folder = tasks / iid
            folder.mkdir(parents=True)
            if iid != "orphan":
                (folder / "task.yaml").write_text("sample: true")
            if branches is not None:
                raw = branches if isinstance(branches, str) else json.dumps({"branches": branches})
                (folder / "tests.json").write_text(raw)
        (tasks.parent.parent / "__init__.py").write_text("raise AssertionError('unexpected import')")
        git("add", "src")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        cls.pin = git("rev-parse", "HEAD")
        # A dirty checkout and a local replacement both contradict the commit.
        git("replace", f"HEAD:{pb.TASKS}/{GOOD}/tests.json", f"HEAD:{pb.TASKS}/empty/tests.json")
        (tasks / GOOD / "tests.json").write_text("{}")
        (tasks / "missing" / "tests.json").write_text(json.dumps({"branches": BRANCHES}))
        (tasks / "orphan" / "task.yaml").write_text("sample: true")

    def inspect(self, instances=None, mode="prospective"):
        with patch.dict(pb.PINS, {mode: self.pin}):
            return catalog.inspect_catalog(self.root, mode=mode, instances=instances)

    def test_pinned_membership_and_selection_order(self):
        expected = sorted([GOOD, "empty", "ignored", "inactive", "malformed", "missing"])
        for mode in pb.PINS:
            report = self.inspect(mode=mode)
            self.assertEqual(report["catalog"], expected)
            self.assertEqual(report["catalog_size"], len(expected))
            self.assertEqual(report["evaluator_commit"], self.pin)
            self.assertNotIn("selection_metadata_complete", report)

        ids = [GOOD, FIXTURE, "orphan", "unknown", GOOD, "../other", "empty"]
        mixed = self.inspect(ids)
        self.assertFalse(mixed["selection_metadata_complete"])
        self.assertEqual([r["instance_id"] for r in mixed["selection"]], ids)
        self.assertEqual(
            [r["issues"] for r in mixed["selection"]],
            [
                ["duplicate instance ID"],
                ["excluded fixture"],
                ["unknown instance ID"],
                ["unknown instance ID"],
                ["duplicate instance ID"],
                ["invalid instance ID"],
                ["empty test list on b"],
            ],
        )

    def test_git_reads_are_pinned_to_the_local_checkout(self):
        with (
            patch.dict(os.environ, GIT_DIR=str(self.root / "absent")),
            patch.object(subprocess, "check_output", wraps=subprocess.check_output) as git,
        ):
            self.assertTrue(self.inspect([GOOD])["selection_metadata_complete"])
        for call in git.call_args_list:
            self.assertIn("--no-lazy-fetch", call.args[0])
            self.assertIn("--no-replace-objects", call.args[0])
            self.assertEqual(call.kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")

    def test_ignored_only_still_needs_a_listed_result(self):
        report = self.inspect([GOOD])
        self.assertTrue(report["selection_metadata_complete"])
        (task,) = report["selection"]
        digest = hashlib.sha256(json.dumps({"branches": BRANCHES}).encode()).hexdigest()
        self.assertEqual(task["tests_sha256"], digest)
        self.assertEqual(
            task["active_branches"],
            {
                "a": {"listed": 2, "ignored": 1, "required": 1, "only_ignored": False},
                "z": {"listed": 1, "ignored": 1, "required": 0, "only_ignored": True},
            },
        )
        rows = [{"branch": "a", "name": "same", "status": "failure", "extra": {}}]
        evaluation = {"test_branches": ["a", "z"], "test_results": rows}
        with self.assertRaisesRegex(ValueError, "no listed result on z"):
            pb.validate_eval(evaluation, BRANCHES)
        rows.append({"branch": "z", "name": "same", "status": "skipped", "extra": {}})
        pb.validate_eval(evaluation, BRANCHES)

    def test_missing_empty_and_all_ignored_stay_distinct(self):
        for iid, issue in (
            ("empty", "empty test list on b"),
            ("ignored", "no non-ignored listed tests"),
            ("inactive", "missing active branches"),
            ("missing", "missing regular tests.json"),
            ("malformed", "duplicate JSON key"),
        ):
            with self.subTest(iid=iid):
                report = self.inspect([GOOD, iid])
                self.assertFalse(report["selection_metadata_complete"])
                good, blocked = report["selection"]
                self.assertEqual(good["issues"], [])
                self.assertIn(issue, blocked["issues"][0])
        empty, ignored = self.inspect(["empty", "ignored"])["selection"]
        self.assertFalse(empty["active_branches"]["b"]["only_ignored"])
        self.assertTrue(ignored["active_branches"]["a"]["only_ignored"])

    def test_invalid_metadata_fails_closed(self):
        for branch in (
            None,
            {},
            {"tests": ["t", "t"]},
            {"tests": [" "]},
            {"tests": ["t"], "ignored": "false"},
            {"tests": ["t"], "ignored_tests": [{}]},
        ):
            raw = json.dumps({"branches": {"a": REQUIRED, "b": branch}}).encode()
            with self.subTest(branch=branch), self.assertRaises(ValueError):
                catalog._coverage(raw, [])

    def test_wrong_pin_mode_and_empty_selection(self):
        with self.assertRaisesRegex(ValueError, "wrong evaluator checkout"):
            catalog.inspect_catalog(self.root, mode="replication")
        with self.assertRaisesRegex(ValueError, "unknown evaluator mode"):
            catalog.inspect_catalog(self.root, mode="custom")
        for value in ([], GOOD, [None]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.inspect(value)

    def test_cli_reports_incomplete_without_dropping_an_earlier_request(self):
        args = ["--checkout", str(self.root), "--mode", "prospective"]
        with patch.dict(pb.PINS, prospective=self.pin):
            for extra, code in (
                (["--list"], 0),
                (["--instances", GOOD], 0),
                (["--instances", "empty", "--instances", GOOD], 1),
            ):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(catalog.main(args + extra), code)
                if code:
                    self.assertEqual(json.loads(output.getvalue()), self.inspect(["empty", GOOD]))
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                catalog.main(args)
            self.assertEqual(exc.exception.code, 2)
