"""Offline behavior and counterexamples for the proposed peer finding control."""

import subprocess
import unittest
from dataclasses import replace
from unittest.mock import patch

import peer_findings as p


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {case: p.replay(case) for case in p.CASES}

    def test_only_linked_verified_repair_counts(self):
        self.assertEqual([k for k, row in self.rows.items() if row["useful"]], ["repair"])
        repair = self.rows["repair"]
        self.assertTrue(repair["worker_repair"])
        self.assertEqual(repair["cli_failures"], [])
        self.assertEqual(
            [repair["snapshots"][k]["actual"] for k in ("cited", "before", "worker", "integrated")],
            ["ZeroDivisionError", "ZeroDivisionError", "None", "None"],
        )
        self.assertEqual(repair["reply"]["repair_tree"], repair["snapshots"]["worker"]["tree"])

    def test_reply_and_correct_final_behavior_are_independent(self):
        reply = self.rows["reply-only"]
        self.assertTrue(reply["direct_reply"])
        self.assertFalse(reply["worker_repair"])
        self.assertEqual(reply["cli_failures"], ["17 / -0.0", "83 / -0e9"])
        good = self.rows["repair"]["snapshots"]["integrated"]
        for case in ("same-thread", "coordinator-only"):
            self.assertEqual(self.rows[case]["snapshots"]["integrated"], good)
            self.assertFalse(self.rows[case]["worker_repair"])
        self.assertFalse(self.rows["same-thread"]["direct_reply"])
        self.assertFalse(self.rows["coordinator-only"]["worker_blob_retained"])

    def test_bad_advice_preserves_behavior(self):
        for case, evidence, cited, current in (
            ("false", "counterexample", "-8.5", "-8.5"),
            ("stale", "stale", "ZeroDivisionError", "None"),
            ("unreproduced", "unreproduced", "None", "None"),
        ):
            with self.subTest(case=case):
                row = self.rows[case]
                self.assertEqual(row["evidence"], evidence)
                self.assertTrue(row["direct_reply"])
                snapshots = row["snapshots"]
                self.assertEqual(snapshots["cited"]["actual"], cited)
                self.assertEqual(snapshots["before"]["actual"], current)
                self.assertEqual(snapshots["before"], snapshots["worker"])
                self.assertEqual(row["cli_failures"], ["17 / -0.0", "83 / -0e9"])

    def test_negative_quotient_regresses_after_worker_repair(self):
        row = self.rows["broken-integration"]
        self.assertTrue(row["worker_repair"])
        self.assertTrue(row["worker_blob_retained"])
        self.assertEqual(row["snapshots"]["integrated"]["actual"], "None")
        self.assertEqual(row["cli_failures"], ["17 / -2.0"])


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = p._snapshot(p.CURRENT, p.SIGNED)
        cls.worker = p._snapshot(p.REPAIRED, p.SIGNED)
        cls.final = p._snapshot(p.REPAIRED, p.SIGNED, p.CLI)
        cls.note = p.Finding(cls.before.tree, p.SIGNED, p.FAILURE)
        cls.answer = p.Reply(cls.worker.tree)

    def test_each_binding_is_necessary(self):
        control = dict(note=self.note, answer=self.answer, cited=self.before,
                       before=self.before, worker=self.worker, integrated=self.final)
        self.assertTrue(p.assess(**control)["useful"])
        for field, changes in (
            ("note", dict(author="arithmetic", op_id="other", thread_id="", seq=True, claim="",
                          tree=self.worker.tree, check=p.ORDINARY, observed="OverflowError")),
            ("answer", dict(author="cli", op_id=self.note.op_id, thread_id="other", seq=1,
                            reply_to="other", repair_tree=self.final.tree)),
            ("worker", dict(actual=p.FAILURE, check=p.ORDINARY)),
            ("integrated", dict(actual=p.FAILURE, check=p.ORDINARY, cli={}, math_blob="other")),
        ):
            for key, value in changes.items():
                with self.subTest(field=field, mutation=key):
                    changed = replace(control[field], **{key: value})
                    self.assertFalse(p.assess(**{**control, field: changed})["useful"])

    def test_different_parent_with_matching_reply_is_unrelated(self):
        result = p.assess(replace(self.note, op_id="other"), replace(self.answer, reply_to="other"),
                          self.before, self.before, self.worker, self.final)
        self.assertFalse(result["direct_reply"])
        self.assertFalse(result["useful"])

    def test_claimed_repair_cannot_replace_worker_edit(self):
        result = p.assess(self.note, self.answer, self.before, self.before, self.before, self.final)
        self.assertTrue(result["direct_reply"])
        self.assertFalse(result["worker_repair"])
        self.assertFalse(result["useful"])

    def test_unrelated_process_errors_are_not_reproductions(self):
        for code, out, err in ((1, "", "ImportError\n"), (1, "extra", p.FAILURE + "\n"),
                               (0, p.FAILURE + "\n", ""), (0, "", "")):
            with self.subTest(code=code, stdout=out, stderr=err):
                with self.assertRaises((subprocess.CalledProcessError, RuntimeError)):
                    p._outcome(subprocess.CompletedProcess([], code, out, err))

    def test_unknown_check_and_source_never_start_processes(self):
        with patch.object(subprocess, "run") as run:
            with self.assertRaises(ValueError):
                p._snapshot(p.CURRENT, ("unexpected", "17", "-0.0"))
            with self.assertRaises(ValueError):
                p._snapshot("unexpected", p.SIGNED)
            with self.assertRaises(ValueError):
                p._snapshot(p.CURRENT, p.SIGNED, "unexpected")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
