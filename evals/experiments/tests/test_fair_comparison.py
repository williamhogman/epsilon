"""Offline checks for the fixed EXP-4 example."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from evals.experiments import controls, fair_comparison as example


class FairComparisonTests(unittest.TestCase):
    def test_repeatable_example_includes_selection_miss_and_cost_controls(self):
        def run():
            with redirect_stdout(io.StringIO()) as out:
                example.main()
            return out.getvalue()

        output = run()
        self.assertEqual(output, run())
        self.assertIn("synthetic units", output)
        self.assertIn("S1 total 10 (single=10)", output)
        self.assertIn("S2 total 10 (first=4, second=5, selection=1)", output)
        self.assertIn("M total 10 (coordinator=2, worker-1=3, worker-2=3, reviewer=2)", output)
        self.assertIn(
            "trim-spaces | S2 visible checks first=2/2, second=2/2 -> chose first\n"
            "  S1=FAIL  S2=FAIL  M=PASS  S2 hindsight upper bound=PASS (selection miss)",
            output,
        )
        self.assertIn(
            "remove-one-prefix | S2 visible checks first=1/2, second=2/2 -> chose second\n"
            "  S1=PASS  S2=PASS  M=FAIL  S2 hindsight upper bound=PASS",
            output,
        )
        self.assertIn("Blocked | M missing or invalid usage for reviewer", output)
        self.assertIn("Blocked | S2 total 11 exceeds 10", output)
        self.assertIn("Blocked | S2 first attempt exceeds B/N", output)

    def test_visible_tie_follows_spend_and_keeps_both_attempts_in_the_total(self):
        output = example._compare(dict(example.USAGE, first=5, second=4))
        self.assertIn("S2 total 10 (first=5, second=4, selection=1)", output)
        self.assertIn(
            "trim-spaces | S2 visible checks first=2/2, second=2/2 -> chose second\n"
            "  S1=FAIL  S2=PASS  M=PASS  S2 hindsight upper bound=PASS",
            output,
        )
        self.assertNotIn("selection miss", output)

    def test_hidden_results_follow_selection_and_cannot_change_the_pick(self):
        select = controls.select_best_of_k_deterministic
        inputs = []
        for expected, result in (("x", "PASS"), ("X", "FAIL"), ("other", "FAIL")):
            selected = False

            def choose(candidates):
                nonlocal selected
                inputs.append(candidates)
                winner = select(candidates)
                selected = True
                return winner

            def solve(text):
                if text == "x":
                    self.assertTrue(selected)
                return text

            with patch.object(controls, "select_best_of_k_deterministic", choose):
                output = example._task(
                    "case",
                    example.USAGE,
                    solutions={
                        "S1": lambda s: "other" if solve(s) == "x" else s,
                        "first": solve,
                        "second": lambda s: solve(s).upper(),
                        "M": lambda s: "other" if solve(s) == "x" else s,
                    },
                    visible=(("Y", "Y"),),
                    hidden=("x", expected),
                )
            self.assertIn("chose first", output)
            self.assertIn(f"S2={result}", output)
            bound = "FAIL" if expected == "other" else "PASS"
            self.assertIn(f"S2 hindsight upper bound={bound}", output)
        self.assertEqual(inputs, [inputs[0]] * 3)
        self.assertTrue(all(c.task_passed is False for c in inputs[0]))

    def test_each_charge_is_required_and_counts_toward_the_cap(self):
        with patch.object(controls, "select_best_of_k_deterministic") as select:
            for key, units in example.USAGE.items():
                with self.subTest(key=key):
                    missing = example.USAGE.copy()
                    del missing[key]
                    self.assertIn(f"missing or invalid usage for {key}", example._compare(missing))
                    for invalid in (None, True, -1, float(units)):
                        self.assertIn("Blocked", example._compare(example.USAGE | {key: invalid}))
                    over = example.USAGE | {key: units + 1}
                    self.assertIn("exceeds", example._compare(over))
            self.assertIn("Blocked", example._compare(dict(example.USAGE, extra=1)))
            select.assert_not_called()
