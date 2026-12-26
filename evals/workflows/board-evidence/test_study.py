"""Counterexamples to using suite exits, message counts or content as proof."""

import subprocess
import unittest
from dataclasses import replace
from unittest.mock import patch

import study
from study import TARGET, attribution, board, projection, reply


class StudyTests(unittest.TestCase):
    def test_same_exit_different_failures_and_same_messages_different_work(self):
        with patch("study.subprocess.run", wraps=subprocess.run) as launches:
            result = study.study()
        decimal, exponent = "test_decimal", "test_exponent"
        for tree, failed, passed in (("A", decimal, exponent), ("B", exponent, decimal)):
            case = result["trees"][tree]
            self.assertEqual(case["exit"], 1)
            self.assertEqual(dict(case["rows"]), {failed: "FAIL", passed: "PASS"})
            self.assertEqual(case["suite_disputes"], [decimal, exponent])
            self.assertEqual(case["named_disputes"], [failed])
        trials = result["same_board"]
        self.assertEqual(trials, [
            {"executions": 1, "post": "repost", "work": "none"},
            {"executions": 2, "post": "fresh", "work": "independent recheck"},
            {"executions": 2, "post": "fresh", "work": "repeat after rejection"},
            {"executions": 2, "post": "repost", "work": "independent recheck"},
        ])
        self.assertEqual(launches.call_count, len(result["trees"]) + sum(
            trial["executions"] for trial in trials
        ))
        self.assertIsNone(result["duplicate_failed_hypothesis_rate"])

    def test_incomplete_execution_stops_before_a_receipt(self):
        task = study.Assignment(TARGET, "first", "test")
        with patch("study.subprocess.run") as launch:
            for stderr in (
                "setup error",
                "test_decimal (other.Zero) ... FAIL\ntest_exponent (test_zero.Zero) ... ok\n"
                "FAILED (failures=1)\n",
            ):
                trace = []
                launch.return_value = subprocess.CompletedProcess([], 1, stderr=stderr)
                with self.assertRaises(RuntimeError):
                    study.execute(trace, task)
                self.assertEqual(trace, [task])


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = study.history("verify")
        cls.original, _, cls.receipt, cls.post, *_ = cls.trace

    def test_originals_survive_reposts_and_a_late_old_result(self):
        current = replace(TARGET, op_id="current", tree="B")
        negative = replace(TARGET, op_id="negative", expected="FAIL")
        trace = [self.original, current.original(), negative.original()]
        originals = board(trace)
        trace.extend([self.receipt, self.post, reply("negative-result", negative, self.receipt)])
        self.assertEqual(projection(trace, current), "unknown")
        fresh = study.execute(trace, study.Assignment(current, "second", "test"))
        trace.extend([reply("new", current, fresh), reply("late", TARGET, self.receipt)])
        self.assertEqual(projection(trace, TARGET), "disputed")
        self.assertEqual(projection(trace, current), "agrees")
        self.assertEqual(projection(trace, negative), "agrees")
        self.assertEqual(board(trace)[:len(originals)], originals)

    def test_missing_ambiguous_misdirected_or_fabricated_link(self):
        parent, run, post = self.original, self.receipt, self.post
        for changes in ({"reply_to": None}, {"reply_to": "other"}, {"op_id": " "},
                        {"resolves_op_id": "other"}, {"swarm_id": "other"},
                        {"body": "test_decimal PASS"}):
            with self.subTest(changes=changes):
                altered = replace(post, message=replace(post.message, **changes))
                self.assertEqual(projection([parent, run, altered], TARGET), "unknown")
        for trace in (
            [run, post], [parent, parent, run, post], [parent, run, post, post],
            [parent, post], [parent, run, run, post], [parent, post, run],
            [run, post, parent], [parent, run, replace(post, source=replace(run))],
            [parent, run, replace(post, source=None)],
        ):
            with self.subTest(trace=trace):
                self.assertEqual(projection(trace, TARGET), "unknown")

    def test_inconsistent_reports_even_if_the_reply_matches_the_report(self):
        decimal, exponent = self.receipt.rows
        passed = ("test_decimal", "PASS")
        for changes in (
            {"tree": "B"}, {"command": ("other",)}, {"exit_code": 0}, {"exit_code": True},
            {"rows": ()}, {"rows": (exponent,)}, {"rows": (decimal, decimal)},
            {"rows": (decimal, passed, exponent)}, {"rows": (passed, decimal, exponent)},
            {"rows": (("test_decimal", "ERROR"), exponent)},
        ):
            with self.subTest(changes=changes):
                run = replace(self.receipt, **changes)
                trace = [self.original, run, reply("report", TARGET, run)]
                self.assertEqual(projection(trace, TARGET), "unknown")

    def test_conflicting_runs_do_not_depend_on_reply_order(self):
        passed = replace(self.receipt, rows=tuple((name, "PASS") for name in study.CHECKS),
                         exit_code=0)
        other = reply("other", TARGET, passed)
        for posts in ((self.post, other), (other, self.post)):
            trace = [self.original, self.receipt, passed, *posts]
            self.assertEqual(projection(trace, TARGET), "unknown")

    def test_attribution_needs_a_prior_assignment_rejection_and_actual_source(self):
        *baseline, rejection, task, run, post = self.trace
        for tail in (
            [task, run, post], [task, rejection, run, post], [rejection, run, post],
            [rejection, run, task, post], [rejection, task, task, run, post],
            [rejection, task, run, replace(post, source=replace(run))],
            [rejection, task, run, run, post],
        ):
            with self.subTest(tail=tail):
                self.assertIsNone(attribution(baseline + tail)["work"])
        for changes in (
            {"purpose": None}, {"worker": "first"}, {"worker": " "},
            {"claim": replace(TARGET, tree="B")},
        ):
            with self.subTest(changes=changes):
                order = replace(task, **changes)
                result = replace(run, assignment=order)
                trace = [*baseline, rejection, order, result, replace(post, source=result)]
                self.assertIsNone(attribution(trace)["work"])
