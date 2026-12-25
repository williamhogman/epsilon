"""Deterministic offline unittest suite for safe worker renewal ([D35])."""

from __future__ import annotations

import copy
import math
import unittest
from typing import Any

from policy import (
    DEFAULT_COOLDOWN_SECS,
    DEFAULT_FINAL_BUDGET_RATIO,
    DEFAULT_OPT_IN,
    ReasonCode,
    RenewalPolicy,
    evaluate_renewal,
)


def make_clean_state(**overrides: Any) -> dict[str, Any]:
    """Return a valid, clean, non-live worker state eligible for renewal."""
    state: dict[str, Any] = {
        "worker": {
            "name": "maker-1",
            "state": "idle",
        },
        "workspace": {
            "mode": "worktree",
            "uncommitted_changes": False,
            "untracked_files": False,
            "is_dirty": False,
            "unmerged_commits": False,
            "preservation_proof": None,
        },
        "verified_completion": True,
        "handoff": None,
        "cooldown": {
            "seconds_since_last_renewal": DEFAULT_COOLDOWN_SECS,
        },
        "budget": {
            "remaining": 50.0,
            "total": 100.0,
        },
    }
    state.update(overrides)
    return state


def make_acknowledged_handoff() -> dict[str, Any]:
    return {
        "card_kind": "Handoff",
        "artifact_id": "board-handoff-001",
        "acknowledged": True,
        "acknowledged_by": "coordinator",
    }


class SafeRenewalPositiveControlsTest(unittest.TestCase):
    def test_defaults_are_strictly_opt_in_disabled(self) -> None:
        self.assertIs(DEFAULT_OPT_IN, False)
        self.assertGreater(DEFAULT_COOLDOWN_SECS, 0.0)
        self.assertGreater(DEFAULT_FINAL_BUDGET_RATIO, 0.0)
        self.assertLess(DEFAULT_FINAL_BUDGET_RATIO, 1.0)

        decision = evaluate_renewal(make_clean_state())
        self.assertFalse(decision.allow)
        self.assertEqual(decision.reasons, (ReasonCode.OPT_IN_DISABLED,))
        self.assertIsNone(decision.trigger)
        self.assertTrue(decision.preserve_session_tree)
        self.assertTrue(decision.preserve_worktree)

    def test_allows_verified_completion_for_non_live_states(self) -> None:
        policy = RenewalPolicy(opt_in=True)
        for non_live_state in ("idle", "waiting", "stopped"):
            with self.subTest(worker_state=non_live_state):
                state = make_clean_state()
                state["worker"]["state"] = non_live_state
                decision = evaluate_renewal(state, policy)
                self.assertTrue(decision.allow)
                self.assertEqual(decision.reasons, ())
                self.assertEqual(decision.trigger, "verified_completion")
                self.assertTrue(decision.preserve_session_tree)
                self.assertTrue(decision.preserve_worktree)

    def test_allows_acknowledged_handoff_without_verified_completion(self) -> None:
        policy = RenewalPolicy(opt_in=True)
        state = make_clean_state(
            verified_completion=False,
            handoff=make_acknowledged_handoff(),
        )
        state["worker"]["state"] = "waiting"
        state["cooldown"]["seconds_since_last_renewal"] = None

        decision = evaluate_renewal(state, policy)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())
        self.assertEqual(decision.trigger, "acknowledged_handoff")
        self.assertTrue(decision.preserve_session_tree)
        self.assertTrue(decision.preserve_worktree)

    def test_allows_both_verified_completion_and_acknowledged_handoff(self) -> None:
        policy = RenewalPolicy(opt_in=True)
        state = make_clean_state(
            verified_completion=True,
            handoff=make_acknowledged_handoff(),
        )
        decision = evaluate_renewal(state, policy)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())
        self.assertEqual(decision.trigger, "verified_completion_and_handoff")

    def test_allows_dirty_workspace_only_with_verified_salvage_proof(self) -> None:
        policy = RenewalPolicy(opt_in=True)
        state = make_clean_state()
        state["workspace"]["uncommitted_changes"] = True
        state["workspace"]["is_dirty"] = True
        state["workspace"]["preservation_proof"] = {
            "kind": "salvage_ref",
            "ref": "salvage/maker-1-20261225",
            "verified": True,
        }
        decision = evaluate_renewal(state, policy)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())

    def test_allows_unmerged_commits_with_verified_clean_commit_proof(self) -> None:
        policy = RenewalPolicy(opt_in=True)
        state = make_clean_state()
        state["workspace"]["unmerged_commits"] = True
        state["workspace"]["preservation_proof"] = {
            "kind": "clean_commit",
            "ref": "e8cea5449ed581cd864f7657bc31c8e756a6e3b6",
            "verified": True,
        }
        decision = evaluate_renewal(state, policy)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())


class SafeRenewalNegativeControlsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = RenewalPolicy(opt_in=True)

    def test_refuses_live_working_worker(self) -> None:
        state = make_clean_state()
        state["worker"]["state"] = "working"
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKER_LIVE, decision.reasons)

    def test_refuses_dirty_uncommitted_worktree(self) -> None:
        state = make_clean_state()
        state["workspace"]["uncommitted_changes"] = True
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKSPACE_UNCOMMITTED_CHANGES, decision.reasons)

    def test_refuses_is_dirty_flag_without_proof(self) -> None:
        state = make_clean_state()
        state["workspace"]["is_dirty"] = True
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKSPACE_DIRTY, decision.reasons)

    def test_refuses_untracked_files(self) -> None:
        state = make_clean_state()
        state["workspace"]["untracked_files"] = True
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKSPACE_UNTRACKED_FILES, decision.reasons)

    def test_refuses_unmerged_commits_without_preservation_proof(self) -> None:
        state = make_clean_state()
        state["workspace"]["unmerged_commits"] = True
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKSPACE_UNMERGED_COMMITS, decision.reasons)

    def test_refuses_clean_commit_proof_when_uncommitted_changes_exist(self) -> None:
        state = make_clean_state()
        state["workspace"]["uncommitted_changes"] = True
        state["workspace"]["preservation_proof"] = {
            "kind": "clean_commit",
            "ref": "e8cea5449ed581cd864f7657bc31c8e756a6e3b6",
            "verified": True,
        }
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKSPACE_UNCOMMITTED_CHANGES, decision.reasons)

    def test_refuses_unverified_salvage_proof(self) -> None:
        state = make_clean_state()
        state["workspace"]["untracked_files"] = True
        state["workspace"]["preservation_proof"] = {
            "kind": "salvage_ref",
            "ref": "salvage/unverified",
            "verified": False,
        }
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.WORKSPACE_UNTRACKED_FILES, decision.reasons)

    def test_refuses_unacknowledged_handoff(self) -> None:
        handoff = make_acknowledged_handoff()
        handoff["acknowledged"] = False
        state = make_clean_state(verified_completion=False, handoff=handoff)
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.HANDOFF_UNACKNOWLEDGED, decision.reasons)

    def test_refuses_missing_completion_and_missing_handoff(self) -> None:
        state = make_clean_state(verified_completion=False, handoff=None)
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.MISSING_COMPLETION_OR_HANDOFF, decision.reasons)

    def test_refuses_active_cooldown(self) -> None:
        state = make_clean_state()
        state["cooldown"]["seconds_since_last_renewal"] = DEFAULT_COOLDOWN_SECS - 0.5
        decision = evaluate_renewal(state, self.policy)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.COOLDOWN_ACTIVE, decision.reasons)

    def test_refuses_final_budget_cutoff_below_and_at_boundary(self) -> None:
        for remaining in (0.0, 10.0, 15.0):
            with self.subTest(remaining=remaining):
                state = make_clean_state()
                state["budget"] = {"remaining": remaining, "total": 100.0}
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.FINAL_BUDGET_CUTOFF_REACHED, decision.reasons)

    def test_refuses_malformed_and_missing_state_fields(self) -> None:
        # Non-mapping root
        decision = evaluate_renewal("not-a-mapping", self.policy)  # type: ignore[arg-type]
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

        # Missing each required top-level key
        for missing_key in (
            "worker",
            "workspace",
            "verified_completion",
            "handoff",
            "cooldown",
            "budget",
        ):
            with self.subTest(missing_key=missing_key):
                state = make_clean_state()
                del state[missing_key]
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

        # Malformed nested values
        bad_mutations: list[tuple[str, Any]] = [
            ("unknown_worker_state", lambda s: s["worker"].__setitem__("state", "paused")),
            ("empty_worker_name", lambda s: s["worker"].__setitem__("name", "   ")),
            ("unknown_workspace_mode", lambda s: s["workspace"].__setitem__("mode", "overlay")),
            ("non_bool_uncommitted", lambda s: s["workspace"].__setitem__("uncommitted_changes", 0)),
            ("missing_untracked", lambda s: s["workspace"].pop("untracked_files")),
            ("wrong_handoff_kind", lambda s: s.__setitem__("handoff", {**make_acknowledged_handoff(), "card_kind": "Note"})),
            ("missing_acknowledged_by", lambda s: s.__setitem__("handoff", {**make_acknowledged_handoff(), "acknowledged_by": ""})),
            ("negative_cooldown", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", -1.0)),
            ("zero_total_budget", lambda s: s["budget"].__setitem__("total", 0.0)),
            ("remaining_exceeds_total", lambda s: s["budget"].__setitem__("remaining", 101.0)),
            ("malformed_proof_type", lambda s: s["workspace"].__setitem__("preservation_proof", "abc")),
            ("non_bool_verified_completion", lambda s: s.__setitem__("verified_completion", "true")),
        ]
        for label, mutate in bad_mutations:
            with self.subTest(case=label):
                state = copy.deepcopy(make_clean_state())
                mutate(state)
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

    def test_refuses_invalid_numeric_types_including_bool_as_int_or_float(self) -> None:
        # bool passed as budget remaining / total / cooldown elapsed
        bool_cases: list[tuple[str, Any]] = [
            ("budget_remaining_true", lambda s: s["budget"].__setitem__("remaining", True)),
            ("budget_remaining_false", lambda s: s["budget"].__setitem__("remaining", False)),
            ("budget_total_true", lambda s: s["budget"].__setitem__("total", True)),
            ("cooldown_elapsed_true", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", True)),
            ("cooldown_elapsed_false", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", False)),
            ("budget_remaining_nan", lambda s: s["budget"].__setitem__("remaining", math.nan)),
            ("budget_total_inf", lambda s: s["budget"].__setitem__("total", math.inf)),
            ("cooldown_string", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", "300")),
        ]
        for label, mutate in bool_cases:
            with self.subTest(case=label):
                state = copy.deepcopy(make_clean_state())
                mutate(state)
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.INVALID_NUMERIC_TYPE, decision.reasons)

        # bool passed in RenewalPolicy numeric thresholds
        for label, bad_policy in (
            ("policy_cooldown_bool", RenewalPolicy(opt_in=True, cooldown_secs=True)),  # type: ignore[arg-type]
            ("policy_cutoff_bool", RenewalPolicy(opt_in=True, final_budget_ratio=False)),  # type: ignore[arg-type]
            ("policy_cutoff_nan", RenewalPolicy(opt_in=True, final_budget_ratio=math.nan)),
        ):
            with self.subTest(case=label):
                decision = evaluate_renewal(make_clean_state(), bad_policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.INVALID_NUMERIC_TYPE, decision.reasons)

    def test_refuses_malformed_policy(self) -> None:
        for label, bad_policy in (
            ("non_bool_opt_in", RenewalPolicy(opt_in=1)),  # type: ignore[arg-type]
            ("negative_cooldown", RenewalPolicy(opt_in=True, cooldown_secs=-5.0)),
            ("cutoff_one", RenewalPolicy(opt_in=True, final_budget_ratio=1.0)),
            ("cutoff_negative", RenewalPolicy(opt_in=True, final_budget_ratio=-0.1)),
            ("not_a_policy", "invalid"),  # type: ignore[arg-type]
        ):
            with self.subTest(case=label):
                decision = evaluate_renewal(make_clean_state(), bad_policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_POLICY, decision.reasons)


if __name__ == "__main__":
    unittest.main()
