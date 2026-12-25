"""Offline checks for Swarm member names in renewal snapshots ([D35])."""

import unittest

from policy import ReasonCode, evaluate_renewal
from test_safe_renewal import make_acknowledged_handoff, make_clean_state, make_opt_in_policy


class RenewalMemberNameTest(unittest.TestCase):
    def test_existing_coordinator_and_worker_names_are_valid_in_either_field(self) -> None:
        for name in ("coordinator", "x", "0", "0_a-b", "system-1", "cos-helper", "owner"):
            with self.subTest(name=name):
                state = make_clean_state()
                state["worker"]["name"] = name
                completed = evaluate_renewal(state, make_opt_in_policy())
                self.assertTrue(completed.allow)
                self.assertEqual(completed.trigger, "verified_completion")

                state = make_clean_state(
                    verified_completion=False,
                    outstanding_work=True,
                    handoff=make_acknowledged_handoff(acknowledged_by=name),
                )
                accepted = evaluate_renewal(state, make_opt_in_policy())
                self.assertTrue(accepted.allow)
                self.assertEqual(accepted.trigger, "acknowledged_handoff")

    def test_invalid_names_cannot_identify_a_worker_or_successor(self) -> None:
        for name in (
            "user", "system", "all", "self-reflect", "chief-of-staff",
            "builtin:self-reflect", "cos/project", "@maker-2", "swarm/maker-2",
            "-maker", "_maker", "Maker", "maker.", "é", "maker-١",
            " maker-2", "maker-2 ", "maker 2", "maker-2\n", "maker-2\0",
            "", None, False, [],
        ):
            with self.subTest(worker=name):
                state = make_clean_state()
                state["worker"]["name"] = name
                decision = evaluate_renewal(state, make_opt_in_policy())
                self.assertFalse(decision.allow)
                self.assertIsNone(decision.trigger)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

            for completed, outstanding in ((False, True), (True, True), (True, False)):
                with self.subTest(sender=name, completed=completed, outstanding=outstanding):
                    handoff = make_acknowledged_handoff()
                    handoff["acknowledged_by"] = name
                    state = make_clean_state(
                        verified_completion=completed, outstanding_work=outstanding, handoff=handoff
                    )
                    decision = evaluate_renewal(state, make_opt_in_policy())
                    self.assertFalse(decision.allow)
                    self.assertIsNone(decision.trigger)
                    self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

    def test_padded_self_ack_never_counts_as_a_successor(self) -> None:
        state = make_clean_state(
            outstanding_work=True,
            handoff=make_acknowledged_handoff(acknowledged_by=" maker-1 "),
        )
        decision = evaluate_renewal(state, make_opt_in_policy())
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.HANDOFF_SELF_ACKNOWLEDGED, decision.reasons)
        self.assertIn(ReasonCode.OUTSTANDING_WORK_WITHOUT_SUCCESSOR, decision.reasons)

        state["outstanding_work"] = False
        completed = evaluate_renewal(state, make_opt_in_policy())
        self.assertTrue(completed.allow)
        self.assertEqual(completed.trigger, "verified_completion")
