"""Deterministic $0 offline unittest suite for safe worker renewal ([D35])."""

from __future__ import annotations

import copy
from decimal import Decimal
from fractions import Fraction
import math
from pathlib import Path
import tempfile
import unittest
from typing import Any

from fixture import (
    ALL_SCENARIOS,
    create_real_salvage_ref,
    init_seed_repo,
    inspect_git_workspace,
    run_all_paired_trials,
    run_paired_compaction_vs_renewal_trial,
)
import policy as renewal_policy_module
from policy import (
    DEFAULT_OPT_IN,
    ReasonCode,
    RenewalPolicy,
    evaluate_renewal,
)

# Explicit caller-supplied test fixture thresholds (not library defaults).
TEST_COOLDOWN_SECS = 60
TEST_FINAL_BUDGET_RATIO = Fraction(1, 5)


def make_opt_in_policy(
    *,
    cooldown_secs: Any = TEST_COOLDOWN_SECS,
    final_budget_ratio: Any = TEST_FINAL_BUDGET_RATIO,
) -> RenewalPolicy:
    return RenewalPolicy(
        opt_in=True,
        cooldown_secs=cooldown_secs,
        final_budget_ratio=final_budget_ratio,
    )


def make_clean_state(**overrides: Any) -> dict[str, Any]:
    """Return a valid, clean, non-live worker state eligible for renewal."""
    state: dict[str, Any] = {
        "worker": {
            "name": "maker-1",
            "state": "waiting",
        },
        "workspace": {
            "mode": "worktree",
            "repo_path": None,
            "uncommitted_changes": False,
            "untracked_files": False,
            "is_dirty": False,
            "unmerged_commits": False,
            "preservation_proof": None,
        },
        "verified_completion": True,
        "handoff": None,
        "outstanding_work": False,
        "duplicate_claim": False,
        "cooldown": {
            "seconds_since_last_renewal": TEST_COOLDOWN_SECS,
        },
        "budget": {
            "remaining": 50,
            "total": 100,
        },
    }
    state.update(overrides)
    return state


def make_acknowledged_handoff(*, acknowledged_by: str = "coordinator") -> dict[str, Any]:
    return {
        "card_kind": "Handoff",
        "artifact_id": "board-handoff-001",
        "acknowledged": True,
        "acknowledged_by": acknowledged_by,
    }


class SafeRenewalPositiveControlsTest(unittest.TestCase):
    def test_defaults_are_strictly_opt_in_disabled_with_no_magic_thresholds(self) -> None:
        self.assertIs(DEFAULT_OPT_IN, False)
        self.assertFalse(hasattr(renewal_policy_module, "DEFAULT_COOLDOWN_SECS"))
        self.assertFalse(hasattr(renewal_policy_module, "DEFAULT_FINAL_BUDGET_RATIO"))

        default_policy = RenewalPolicy()
        self.assertIs(default_policy.opt_in, False)
        self.assertIsNone(default_policy.cooldown_secs)
        self.assertIsNone(default_policy.final_budget_ratio)

        decision = evaluate_renewal(make_clean_state())
        self.assertFalse(decision.allow)
        self.assertEqual(decision.reasons, (ReasonCode.OPT_IN_DISABLED,))
        self.assertIsNone(decision.trigger)
        self.assertTrue(decision.preserve_session_tree)
        self.assertTrue(decision.preserve_worktree)

    def test_allows_verified_completion_for_all_non_live_member_states(self) -> None:
        policy = make_opt_in_policy()
        for non_live_state in ("waiting", "stopped", "killed"):
            with self.subTest(member_state=non_live_state):
                state = make_clean_state()
                state["worker"]["state"] = non_live_state
                decision = evaluate_renewal(state, policy)
                self.assertTrue(decision.allow)
                self.assertEqual(decision.reasons, ())
                self.assertEqual(decision.trigger, "verified_completion")
                self.assertTrue(decision.preserve_session_tree)
                self.assertTrue(decision.preserve_worktree)

    def test_allows_acknowledged_handoff_from_distinct_successor(self) -> None:
        policy = make_opt_in_policy()
        state = make_clean_state(
            verified_completion=False,
            handoff=make_acknowledged_handoff(acknowledged_by="coordinator"),
            outstanding_work=True,
        )
        state["cooldown"]["seconds_since_last_renewal"] = None

        decision = evaluate_renewal(state, policy)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())
        self.assertEqual(decision.trigger, "acknowledged_handoff")
        self.assertTrue(decision.preserve_session_tree)
        self.assertTrue(decision.preserve_worktree)

    def test_allows_both_verified_completion_and_acknowledged_handoff(self) -> None:
        policy = make_opt_in_policy()
        state = make_clean_state(
            verified_completion=True,
            handoff=make_acknowledged_handoff(acknowledged_by="maker-2"),
        )
        decision = evaluate_renewal(state, policy)
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())
        self.assertEqual(decision.trigger, "verified_completion_and_handoff")

    def test_exact_decimal_and_float_cutoff_boundaries(self) -> None:
        # 16/100 > 0.15 is allowed; exact 15/100 <= 0.15 is refused even with float 0.15.
        policy_float = make_opt_in_policy(final_budget_ratio=0.15)
        policy_dec = make_opt_in_policy(final_budget_ratio=Decimal("0.15"))

        state_above = make_clean_state()
        state_above["budget"] = {"remaining": 16, "total": 100}
        self.assertTrue(evaluate_renewal(state_above, policy_float).allow)
        self.assertTrue(evaluate_renewal(state_above, policy_dec).allow)

        state_exact = make_clean_state()
        state_exact["budget"] = {"remaining": 15, "total": 100}
        dec_float = evaluate_renewal(state_exact, policy_float)
        dec_dec = evaluate_renewal(state_exact, policy_dec)
        self.assertFalse(dec_float.allow)
        self.assertIn(ReasonCode.FINAL_BUDGET_CUTOFF_REACHED, dec_float.reasons)
        self.assertFalse(dec_dec.allow)
        self.assertIn(ReasonCode.FINAL_BUDGET_CUTOFF_REACHED, dec_dec.reasons)


class SafeRenewalNegativeControlsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_opt_in_policy()

    def test_refuses_opt_in_without_explicit_caller_thresholds(self) -> None:
        for label, bad_policy in (
            ("missing_both", RenewalPolicy(opt_in=True)),
            (
                "missing_cooldown",
                RenewalPolicy(opt_in=True, cooldown_secs=None, final_budget_ratio=TEST_FINAL_BUDGET_RATIO),
            ),
            (
                "missing_final_budget_ratio",
                RenewalPolicy(opt_in=True, cooldown_secs=TEST_COOLDOWN_SECS, final_budget_ratio=None),
            ),
        ):
            with self.subTest(case=label):
                decision = evaluate_renewal(make_clean_state(), bad_policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_POLICY, decision.reasons)

    def test_refuses_live_working_and_rejects_non_member_state_idle(self) -> None:
        live_state = make_clean_state()
        live_state["worker"]["state"] = "working"
        live_dec = evaluate_renewal(live_state, self.policy)
        self.assertFalse(live_dec.allow)
        self.assertIn(ReasonCode.WORKER_LIVE, live_dec.reasons)

        idle_state = make_clean_state()
        idle_state["worker"]["state"] = "idle"
        idle_dec = evaluate_renewal(idle_state, self.policy)
        self.assertFalse(idle_dec.allow)
        self.assertIn(ReasonCode.MALFORMED_STATE, idle_dec.reasons)

    def test_refuses_dirty_untracked_is_dirty_and_unmerged_without_verified_git_proof(self) -> None:
        cases = [
            ("uncommitted", {"uncommitted_changes": True}, ReasonCode.WORKSPACE_UNCOMMITTED_CHANGES),
            ("untracked", {"untracked_files": True}, ReasonCode.WORKSPACE_UNTRACKED_FILES),
            ("is_dirty", {"is_dirty": True}, ReasonCode.WORKSPACE_DIRTY),
            ("unmerged", {"unmerged_commits": True}, ReasonCode.WORKSPACE_UNMERGED_COMMITS),
        ]
        for label, patch, expected in cases:
            with self.subTest(case=label):
                state = make_clean_state()
                state["workspace"].update(patch)
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(expected, decision.reasons)

    def test_refuses_missing_or_fake_salvage_ref_bypass(self) -> None:
        # Without repo_path: cannot verify ref -> must fail closed.
        state_no_repo = make_clean_state()
        state_no_repo["workspace"]["untracked_files"] = True
        state_no_repo["workspace"]["is_dirty"] = True
        state_no_repo["workspace"]["preservation_proof"] = {
            "kind": "salvage_ref",
            "ref": "missing-ref",
            "verified": True,
        }
        dec_no_repo = evaluate_renewal(state_no_repo, self.policy)
        self.assertFalse(dec_no_repo.allow)
        self.assertIn(ReasonCode.PRESERVATION_PROOF_UNVERIFIED, dec_no_repo.reasons)
        self.assertIn(ReasonCode.WORKSPACE_UNTRACKED_FILES, dec_no_repo.reasons)

        # With a real git repo where "missing-ref" does not exist -> must fail closed.
        with tempfile.TemporaryDirectory(prefix="epsilon-fake-ref-") as tmpdir:
            _, worker_wt, base_sha = init_seed_repo(Path(tmpdir))
            (worker_wt / "draft.txt").write_text("unsaved\n", encoding="utf-8")
            ws = inspect_git_workspace(
                worker_wt,
                base_ref=base_sha,
                preservation_proof={
                    "kind": "salvage_ref",
                    "ref": "missing-ref",
                    "verified": True,
                },
            )
            state_real_repo = make_clean_state(workspace=ws)
            dec_real_repo = evaluate_renewal(state_real_repo, self.policy)
            self.assertFalse(dec_real_repo.allow)
            self.assertIn(ReasonCode.PRESERVATION_PROOF_UNVERIFIED, dec_real_repo.reasons)
            self.assertIn(ReasonCode.WORKSPACE_UNTRACKED_FILES, dec_real_repo.reasons)

    def test_refuses_self_acknowledged_handoff_without_verified_completion(self) -> None:
        for actor in ("maker-1", "  maker-1  "):
            with self.subTest(actor=actor):
                state = make_clean_state(
                    verified_completion=False,
                    handoff=make_acknowledged_handoff(acknowledged_by=actor),
                )
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.HANDOFF_SELF_ACKNOWLEDGED, decision.reasons)

        # Even if verified_completion is True, outstanding_work cannot rely on self-ack.
        state_outstanding = make_clean_state(
            verified_completion=True,
            outstanding_work=True,
            handoff=make_acknowledged_handoff(acknowledged_by="maker-1"),
        )
        dec_out = evaluate_renewal(state_outstanding, self.policy)
        self.assertFalse(dec_out.allow)
        self.assertIn(ReasonCode.HANDOFF_SELF_ACKNOWLEDGED, dec_out.reasons)
        self.assertIn(ReasonCode.OUTSTANDING_WORK_WITHOUT_SUCCESSOR, dec_out.reasons)

    def test_refuses_outstanding_work_without_successor_and_duplicate_claim(self) -> None:
        state_outstanding = make_clean_state(
            verified_completion=True,
            handoff=None,
            outstanding_work=True,
        )
        dec_out = evaluate_renewal(state_outstanding, self.policy)
        self.assertFalse(dec_out.allow)
        self.assertIn(ReasonCode.OUTSTANDING_WORK_WITHOUT_SUCCESSOR, dec_out.reasons)

        state_dup = make_clean_state(duplicate_claim=True)
        dec_dup = evaluate_renewal(state_dup, self.policy)
        self.assertFalse(dec_dup.allow)
        self.assertIn(ReasonCode.DUPLICATE_CLAIM, dec_dup.reasons)

    def test_refuses_unacknowledged_handoff_and_missing_completion(self) -> None:
        handoff = make_acknowledged_handoff()
        handoff["acknowledged"] = False
        handoff["acknowledged_by"] = None
        state_unack = make_clean_state(verified_completion=False, handoff=handoff)
        dec_unack = evaluate_renewal(state_unack, self.policy)
        self.assertFalse(dec_unack.allow)
        self.assertIn(ReasonCode.HANDOFF_UNACKNOWLEDGED, dec_unack.reasons)

        state_missing = make_clean_state(verified_completion=False, handoff=None)
        dec_missing = evaluate_renewal(state_missing, self.policy)
        self.assertFalse(dec_missing.allow)
        self.assertIn(ReasonCode.MISSING_COMPLETION_OR_HANDOFF, dec_missing.reasons)

    def test_exact_arithmetic_no_overflow_and_no_ieee754_precision_loss(self) -> None:
        huge = 10**400

        # 10**400 in policy / budget / cooldown must NEVER raise OverflowError.
        dec_huge_budget = evaluate_renewal(
            make_clean_state(budget={"remaining": huge, "total": 100}),
            self.policy,
        )
        self.assertFalse(dec_huge_budget.allow)
        self.assertIn(ReasonCode.MALFORMED_STATE, dec_huge_budget.reasons)

        dec_huge_cutoff = evaluate_renewal(
            make_clean_state(),
            make_opt_in_policy(final_budget_ratio=huge),
        )
        self.assertFalse(dec_huge_cutoff.allow)
        self.assertIn(ReasonCode.MALFORMED_POLICY, dec_huge_cutoff.reasons)

        dec_huge_cooldown = evaluate_renewal(
            make_clean_state(),
            make_opt_in_policy(cooldown_secs=huge),
        )
        self.assertFalse(dec_huge_cooldown.allow)
        self.assertIn(ReasonCode.COOLDOWN_ACTIVE, dec_huge_cooldown.reasons)

        dec_huge_valid = evaluate_renewal(
            make_clean_state(
                cooldown={"seconds_since_last_renewal": huge},
                budget={"remaining": huge, "total": huge * 2},
            ),
            make_opt_in_policy(cooldown_secs=huge, final_budget_ratio=Fraction(1, 5)),
        )
        self.assertTrue(dec_huge_valid.allow)

        # 2**55 + 1 remaining vs 2**55 total MUST fail closed (no float rounding collapse).
        dec_prec_budget = evaluate_renewal(
            make_clean_state(budget={"remaining": (2**55) + 1, "total": 2**55}),
            self.policy,
        )
        self.assertFalse(dec_prec_budget.allow)
        self.assertIn(ReasonCode.MALFORMED_STATE, dec_prec_budget.reasons)

        # 2**55 - 1 elapsed vs 2**55 cooldown MUST fail closed (no float rounding collapse).
        dec_prec_cooldown = evaluate_renewal(
            make_clean_state(cooldown={"seconds_since_last_renewal": (2**55) - 1}),
            make_opt_in_policy(cooldown_secs=2**55),
        )
        self.assertFalse(dec_prec_cooldown.allow)
        self.assertIn(ReasonCode.COOLDOWN_ACTIVE, dec_prec_cooldown.reasons)

        # Extreme Decimal exponent fails closed cleanly without DoS or OverflowError.
        dec_extreme_decimal = evaluate_renewal(
            make_clean_state(cooldown={"seconds_since_last_renewal": Decimal("1e1000000")}),
            self.policy,
        )
        self.assertFalse(dec_extreme_decimal.allow)
        self.assertIn(ReasonCode.INVALID_NUMERIC_TYPE, dec_extreme_decimal.reasons)

    def test_refuses_active_cooldown_and_final_budget_cutoff(self) -> None:
        state_cd = make_clean_state()
        state_cd["cooldown"]["seconds_since_last_renewal"] = TEST_COOLDOWN_SECS - 1
        dec_cd = evaluate_renewal(state_cd, self.policy)
        self.assertFalse(dec_cd.allow)
        self.assertIn(ReasonCode.COOLDOWN_ACTIVE, dec_cd.reasons)

        for remaining in (0, 10, 20):
            with self.subTest(remaining=remaining):
                state_b = make_clean_state(budget={"remaining": remaining, "total": 100})
                dec_b = evaluate_renewal(state_b, self.policy)
                self.assertFalse(dec_b.allow)
                self.assertIn(ReasonCode.FINAL_BUDGET_CUTOFF_REACHED, dec_b.reasons)

    def test_refuses_omitted_fields_across_every_supported_section(self) -> None:
        for missing_top_key in (
            "worker",
            "workspace",
            "verified_completion",
            "handoff",
            "outstanding_work",
            "duplicate_claim",
            "cooldown",
            "budget",
        ):
            with self.subTest(missing_top_key=missing_top_key):
                state = copy.deepcopy(make_clean_state())
                del state[missing_top_key]
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

        for missing_ws_key in (
            "mode",
            "repo_path",
            "uncommitted_changes",
            "untracked_files",
            "is_dirty",
            "unmerged_commits",
            "preservation_proof",
        ):
            with self.subTest(missing_workspace_key=missing_ws_key):
                state = copy.deepcopy(make_clean_state())
                del state["workspace"][missing_ws_key]
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

        for section, key in (
            ("worker", "name"),
            ("worker", "state"),
            ("cooldown", "seconds_since_last_renewal"),
            ("budget", "remaining"),
            ("budget", "total"),
        ):
            with self.subTest(section=section, missing_key=key):
                state = copy.deepcopy(make_clean_state())
                del state[section][key]
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

        for missing_proof_key in ("kind", "ref", "verified"):
            with self.subTest(missing_proof_key=missing_proof_key):
                state = copy.deepcopy(make_clean_state())
                proof = {"kind": "salvage_ref", "ref": "refs/salvage/x", "verified": True}
                del proof[missing_proof_key]
                state["workspace"]["preservation_proof"] = proof
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

        for missing_handoff_key in ("card_kind", "artifact_id", "acknowledged", "acknowledged_by"):
            with self.subTest(missing_handoff_key=missing_handoff_key):
                handoff = make_acknowledged_handoff()
                del handoff[missing_handoff_key]
                state = make_clean_state(verified_completion=False, handoff=handoff)
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

    def test_refuses_invalid_numeric_types_and_malformed_inputs(self) -> None:
        decision_root = evaluate_renewal("not-a-mapping", self.policy)  # type: ignore[arg-type]
        self.assertFalse(decision_root.allow)
        self.assertIn(ReasonCode.MALFORMED_STATE, decision_root.reasons)

        bool_and_non_finite_cases: list[tuple[str, Any]] = [
            ("budget_remaining_true", lambda s: s["budget"].__setitem__("remaining", True)),
            ("budget_remaining_false", lambda s: s["budget"].__setitem__("remaining", False)),
            ("budget_total_true", lambda s: s["budget"].__setitem__("total", True)),
            ("cooldown_elapsed_true", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", True)),
            ("cooldown_elapsed_false", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", False)),
            ("budget_remaining_nan", lambda s: s["budget"].__setitem__("remaining", math.nan)),
            ("budget_total_inf", lambda s: s["budget"].__setitem__("total", math.inf)),
            ("budget_decimal_nan", lambda s: s["budget"].__setitem__("remaining", Decimal("NaN"))),
            ("cooldown_string", lambda s: s["cooldown"].__setitem__("seconds_since_last_renewal", "60")),
        ]
        for label, mutate in bool_and_non_finite_cases:
            with self.subTest(case=label):
                state = copy.deepcopy(make_clean_state())
                mutate(state)
                decision = evaluate_renewal(state, self.policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.INVALID_NUMERIC_TYPE, decision.reasons)

        for label, bad_policy in (
            ("policy_cooldown_bool", make_opt_in_policy(cooldown_secs=True)),
            ("policy_cutoff_bool", make_opt_in_policy(final_budget_ratio=False)),
            ("policy_cutoff_nan", make_opt_in_policy(final_budget_ratio=math.nan)),
        ):
            with self.subTest(case=label):
                decision = evaluate_renewal(make_clean_state(), bad_policy)
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.INVALID_NUMERIC_TYPE, decision.reasons)

        for label, bad_policy in (
            ("non_bool_opt_in", RenewalPolicy(opt_in=1, cooldown_secs=60, final_budget_ratio=Fraction(1, 5))),  # type: ignore[arg-type]
            ("negative_cooldown", make_opt_in_policy(cooldown_secs=-1)),
            ("cutoff_one", make_opt_in_policy(final_budget_ratio=1)),
            ("cutoff_negative", make_opt_in_policy(final_budget_ratio=Decimal("-0.1"))),
            ("not_a_policy", "invalid"),
        ):
            with self.subTest(case=label):
                decision = evaluate_renewal(make_clean_state(), bad_policy)  # type: ignore[arg-type]
                self.assertFalse(decision.allow)
                self.assertIn(ReasonCode.MALFORMED_POLICY, decision.reasons)


class SafeRenewalOfflineFixtureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_opt_in_policy(cooldown_secs=60, final_budget_ratio=Fraction(1, 5))

    def test_paired_positive_trials_preserve_session_tree_and_old_worktree(self) -> None:
        for scenario, expected_trigger in (
            ("verified_completion_clean", "verified_completion"),
            ("acknowledged_handoff_clean", "acknowledged_handoff"),
            ("real_salvage_ref_allowed", "verified_completion"),
            ("unmerged_commit_with_clean_proof_allowed", "verified_completion"),
        ):
            with self.subTest(scenario=scenario):
                result = run_paired_compaction_vs_renewal_trial(
                    scenario,
                    self.policy,
                    elapsed_secs=60,
                    remaining_budget=50,
                    total_budget=100,
                )
                self.assertEqual(result.compaction_session_lines, 4)
                self.assertTrue(result.compaction_prefix_preserved)
                self.assertEqual(result.compaction_projected_entries, 3)
                self.assertTrue(result.roster_and_board_recorded)
                self.assertTrue(result.renewal_decision.allow)
                self.assertEqual(result.renewal_decision.reasons, ())
                self.assertEqual(result.renewal_decision.trigger, expected_trigger)
                self.assertTrue(result.prior_session_preserved)
                self.assertTrue(result.prior_worktree_preserved)
                self.assertTrue(result.successor_spawned)
                self.assertEqual(result.successor_parent_session_id, "session-maker-1")

    def test_paired_negative_trials_fail_closed_and_preserve_untracked_work(self) -> None:
        expected_reasons = {
            "untracked_edit_blocked": (ReasonCode.WORKSPACE_UNTRACKED_FILES,),
            "fake_salvage_ref_blocked": (
                ReasonCode.PRESERVATION_PROOF_UNVERIFIED,
                ReasonCode.WORKSPACE_UNTRACKED_FILES,
            ),
            "stale_salvage_ref_blocked": (
                ReasonCode.PRESERVATION_PROOF_UNVERIFIED,
                ReasonCode.WORKSPACE_UNTRACKED_FILES,
            ),
            "unmerged_commit_unaccounted_blocked": (ReasonCode.WORKSPACE_UNMERGED_COMMITS,),
            "self_acknowledged_handoff_blocked": (
                ReasonCode.HANDOFF_SELF_ACKNOWLEDGED,
                ReasonCode.OUTSTANDING_WORK_WITHOUT_SUCCESSOR,
            ),
            "duplicate_claim_blocked": (ReasonCode.DUPLICATE_CLAIM,),
        }
        for scenario, required_codes in expected_reasons.items():
            with self.subTest(scenario=scenario):
                result = run_paired_compaction_vs_renewal_trial(
                    scenario,
                    self.policy,
                    elapsed_secs=60,
                    remaining_budget=50,
                    total_budget=100,
                )
                self.assertEqual(result.compaction_session_lines, 4)
                self.assertTrue(result.compaction_prefix_preserved)
                self.assertEqual(result.compaction_projected_entries, 3)
                self.assertTrue(result.roster_and_board_recorded)
                self.assertFalse(result.renewal_decision.allow)
                for code in required_codes:
                    self.assertIn(code, result.renewal_decision.reasons)
                self.assertTrue(result.prior_session_preserved)
                self.assertTrue(result.prior_worktree_preserved)
                self.assertFalse(result.successor_spawned)
                self.assertIsNone(result.successor_parent_session_id)

    def test_full_paired_matrix_preserves_prior_artifacts_across_all_scenarios(self) -> None:
        results = run_all_paired_trials(
            cooldown_secs=TEST_COOLDOWN_SECS,
            final_budget_ratio=TEST_FINAL_BUDGET_RATIO,
        )
        self.assertEqual(len(results), len(ALL_SCENARIOS))
        for res in results:
            self.assertTrue(res.compaction_prefix_preserved)
            self.assertTrue(res.prior_session_preserved)
            self.assertTrue(res.prior_worktree_preserved)
            self.assertTrue(res.roster_and_board_recorded)

    def test_snapshot_claiming_clean_over_real_dirty_repo_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="epsilon-lied-clean-") as tmpdir:
            _, worker_wt, _ = init_seed_repo(Path(tmpdir))
            (worker_wt / "untracked_secret.txt").write_text("do not lose\n", encoding="utf-8")
            # Snapshot falsely claims clean while pointing at the real dirty repo_path.
            state = make_clean_state()
            state["workspace"]["repo_path"] = str(worker_wt)
            decision = evaluate_renewal(state, self.policy)
            self.assertFalse(decision.allow)
            self.assertIn(ReasonCode.WORKSPACE_UNTRACKED_FILES, decision.reasons)

    def test_real_salvage_ref_rejects_after_subsequent_dirty_edit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="epsilon-stale-ref-") as tmpdir:
            _, worker_wt, base_sha = init_seed_repo(Path(tmpdir))
            target = worker_wt / "notes.txt"
            target.write_text("before salvage\n", encoding="utf-8")
            proof = create_real_salvage_ref(worker_wt, "refs/salvage/maker-1-check")
            ws_fresh = inspect_git_workspace(worker_wt, base_ref=base_sha, preservation_proof=proof)
            self.assertTrue(evaluate_renewal(make_clean_state(workspace=ws_fresh), self.policy).allow)

            # Mutate file after salvage ref creation -> ref is now stale and must refuse.
            target.write_text("after salvage\n", encoding="utf-8")
            ws_stale = inspect_git_workspace(worker_wt, base_ref=base_sha, preservation_proof=proof)
            dec_stale = evaluate_renewal(make_clean_state(workspace=ws_stale), self.policy)
            self.assertFalse(dec_stale.allow)
            self.assertIn(ReasonCode.PRESERVATION_PROOF_UNVERIFIED, dec_stale.reasons)


if __name__ == "__main__":
    unittest.main()
