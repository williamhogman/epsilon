"""Admission tests with independent task data. Never invent upstream scores."""

import copy
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from evals.benchmarks import programbench as pb

IID = "fixture__test.abcdef0"
BRANCHES = {
    "main": {"tests": ["pass", "excluded"], "ignored_tests": [{"name": "excluded"}]},
    "worker": {"tests": ["fail"]},
    "other": {"ignored": True, "tests": ["extra"]},
}


def row(branch, name, status):
    return {"branch": branch, "name": name, "status": status, "extra": {}}


def evaluation():
    return {
        "test_branches": ["main", "worker"],
        "test_results": [
            row("main", "pass", "passed"),
            row("worker", "fail", "failure"),
            row("main", "unlisted", "passed"),
            row("main", "excluded", "failure"),
        ],
    }


class Evaluation(unittest.TestCase):
    def test_complete_even_with_failures(self):
        data = evaluation()
        before = copy.deepcopy(data)
        pb.validate_eval(data, BRANCHES)
        self.assertEqual(data, before)
        for test in data["test_results"]:
            test["status"] = "failure"
        data["test_results"][-1]["status"] = "skipped"
        pb.validate_eval(data, BRANCHES)
        data["test_results"].pop()
        pb.validate_eval(data, BRANCHES)

    def test_absence_conflicts_and_errors(self):
        mutations = [
            lambda e, rows: e.update(test_branches=["main"]),
            lambda e, rows: e.update(test_branches=["main", "main", "worker"]),
            lambda e, rows: rows.pop(1),
            lambda e, rows: rows.pop(0),
            lambda e, rows: rows[1].update(name="unlisted"),
            lambda e, rows: rows.append(row("other", "extra", "passed")),
            lambda e, rows: rows.append(rows[1]),
            lambda e, rows: rows.append(row("worker", "fail", "passed")),
            lambda e, rows: e.update(error_code="FAILED"),
            lambda e, rows: e.update(error_details="compile failed"),
            lambda e, rows: e.update(test_branch_errors={"main": [{"error_code": "bad"}]}),
            lambda e, rows: rows[0]["extra"].update(error_code="missing_from_junit_xml"),
            lambda e, rows: rows.clear(),
            *(
                lambda e, rows, status=s: rows[0].update(status=status)
                for s in ("not_run", "skipped", "system_error", "error", True)
            ),
        ]
        for index, mutate in enumerate(mutations):
            data = evaluation()
            mutate(data, data["test_results"])
            with self.subTest(case=index), self.assertRaises(ValueError):
                pb.validate_eval(data, BRANCHES)

    def test_no_independent_list(self):
        branches = copy.deepcopy(BRANCHES)
        branches["worker"]["tests"] = []
        with self.assertRaises(ValueError):
            pb.validate_eval(evaluation(), branches)


class Manifest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "run.json"
        self.path = self.root / IID / f"{IID}.eval.json"
        self.path.parent.mkdir()
        self.raw = json.dumps(evaluation()).encode()
        self.path.write_bytes(self.raw)
        self.entry = {
            "instance_id": IID,
            "active_branches": ["worker", "main"],
            "instance": {"instance_id": IID, "branches": copy.deepcopy(BRANCHES)},
            "eval_sha256": hashlib.sha256(self.raw).hexdigest(),
        }
        self.doc = {"evaluator_commit": pb.PINS["prospective"], "instances": [self.entry]}

    def score(self):
        self.manifest.write_text(json.dumps(self.doc))
        return pb.score_run(self.manifest, checkout=self.root, mode="prospective", instances=[IID])

    @staticmethod
    def archive(checkout, pin, ids, target):
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr(f"{pb.TASKS}/{IID}/tests.json", json.dumps({"branches": BRANCHES}))

    def test_wrong_checkout(self):
        with (
            patch.object(pb.subprocess, "check_output", return_value=pb.PINS["replication"]),
            self.assertRaisesRegex(ValueError, "wrong evaluator checkout"),
        ):
            self.score()

    def test_historical_mutations_do_not_reach_scorer(self):
        mutations = [
            lambda d, e: d.update(evaluator_commit=pb.PINS["replication"]),
            lambda d, e: d["instances"].append(e),
            lambda d, e: d["instances"].clear(),
            lambda d, e: e.update(instance_id="unselected"),
            lambda d, e: e["instance"].update(instance_id="wrong"),
            lambda d, e: e["instance"]["branches"].pop("worker"),
            lambda d, e: e["instance"]["branches"]["worker"].update(tests=["unlisted"]),
            lambda d, e: e["instance"]["branches"]["other"].update(ignored=1),
            lambda d, e: e["active_branches"].pop(),
            lambda d, e: e["active_branches"].append("main"),
            lambda d, e: e.update(eval_sha256="wrong"),
        ]
        original = self.doc
        with patch.object(pb, "_archive", self.archive), patch.object(pb.subprocess, "run") as worker:
            for index, mutate in enumerate(mutations):
                self.doc = copy.deepcopy(original)
                mutate(self.doc, self.doc["instances"][0])
                with self.subTest(case=index), self.assertRaises(ValueError):
                    self.score()
            worker.assert_not_called()

    def test_raw_duplicate_key_and_replacement(self):
        with patch.object(pb, "_archive", self.archive):
            raw = self.raw.replace(b'"status": "passed"', b'"status":"failure","status":"passed"')
            self.entry["eval_sha256"] = hashlib.sha256(raw).hexdigest()
            self.path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                self.score()
            self.path.write_bytes(self.raw)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                self.score()

    def test_scorer_receives_a_private_snapshot(self):
        def inspect(command, **kwargs):
            self.path.write_bytes(b"replaced")
            self.assertEqual((Path(command[-1]) / f"{IID}.json").read_bytes(), self.raw)
            raise StopIteration("stop before scoring")

        with (
            patch.object(pb, "_archive", self.archive),
            patch.object(pb.subprocess, "run", inspect),
            self.assertRaisesRegex(StopIteration, "stop before scoring"),
        ):
            self.score()
