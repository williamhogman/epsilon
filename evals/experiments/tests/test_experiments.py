"""Offline $0 synthetic verification suite for Deliverable (f) paired controls."""

from __future__ import annotations

import copy
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals.experiments import (  # noqa: E402
    CALIBRATION_STATUS_DECIDED_D35,
    CALIBRATION_STATUS_UNCALIBRATED,
    DEEPSWE_4_OVERLAP_TASKS,
    PROGRAMBENCH_HF_TESTS_REV,
    PROGRAMBENCH_PROSPECTIVE_SHA,
    PROGRAMBENCH_REPLICATION_SHA,
    ArmReport,
    BenchmarkProvenance,
    BestOfKCandidate,
    RoleSpend,
    ThresholdSpec,
    TrialTelemetry,
    Verdict,
    ablation,
    check_benchmark_anti_bias,
    evaluate_exp1_renewal,
    evaluate_exp2_peer_suggestions,
    evaluate_exp3a_board_evidence_gate,
    evaluate_exp3b_board_gist_projection,
    evaluate_exp4_fair_team_controls,
    evaluate_paired_experiment,
    load_experiment_spec,
    select_best_of_k_deterministic,
)

MANIFESTS_DIR = EXP_DIR / "manifests"
FIXTURES_DIR = EXP_DIR / "fixtures"


class ManifestAndCalibrationTests(unittest.TestCase):
    """Verify all shipped manifests validate and tag every #11 threshold uncalibrated."""

    def test_all_shipped_manifests_valid_and_explicitly_tagged(self) -> None:
        manifest_files = sorted(MANIFESTS_DIR.glob("*.json"))
        self.assertEqual(len(manifest_files), 5)
        for mf in manifest_files:
            spec = load_experiment_spec(mf)
            self.assertEqual(spec.validate(), [], f"{mf.name} failed validation")
            self.assertFalse(
                spec.budget.owner_d8_budget_approved,
                f"{mf.name} must default owner_d8_budget_approved to False",
            )
            self.assertGreaterEqual(spec.budget.min_trials_k, 3)
            for name, thresh in spec.thresholds.items():
                if name == "max_uncommitted_edits_lost":
                    self.assertEqual(thresh.calibration_status, CALIBRATION_STATUS_DECIDED_D35)
                else:
                    self.assertEqual(
                        thresh.calibration_status,
                        CALIBRATION_STATUS_UNCALIBRATED,
                        f"{mf.name}:{name} must be tagged {CALIBRATION_STATUS_UNCALIBRATED}",
                    )

    def test_threshold_rejects_false_calibrated_or_decided_label(self) -> None:
        for bad_status in ("calibrated", "decided", "accepted", "empirical", CALIBRATION_STATUS_DECIDED_D35):
            ts = ThresholdSpec(
                name="min_pass_rate_gain_over_best_single_pp",
                value=0.05,
                unit="proportion_pp",
                calibration_status=bad_status,
            )
            self.assertTrue(ts.validate(), f"status '{bad_status}' should have been rejected")


class Exp4FairTeamControlsTests(unittest.TestCase):
    """Verify EXP-4 S1/S2/M equal-budget controls and deterministic S2 selection."""

    def setUp(self) -> None:
        self.spec = load_experiment_spec(MANIFESTS_DIR / "exp-4-fair-team-controls.json")
        self.ok_payload = json.loads(
            (FIXTURES_DIR / "exp-4-adopt-candidate.json").read_text(encoding="utf-8")
        )

    def test_exp4_adopt_candidate_at_equal_budget(self) -> None:
        decision = evaluate_paired_experiment(self.spec, self.ok_payload)
        self.assertEqual(decision.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertIn("uncalibrated_proposed_default", decision.calibration_disclaimer)

    def test_exp4_rejects_unmatched_budget_when_m_exceeds_b(self) -> None:
        over = json.loads(
            (FIXTURES_DIR / "exp-4-unmatched-budget.json").read_text(encoding="utf-8")
        )
        decision = evaluate_paired_experiment(self.spec, over)
        self.assertEqual(decision.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        self.assertTrue(any("exceeds matched budget" in r for r in decision.reasons))

    def test_exp4_rejects_hidden_reviewer_spend_underreporting(self) -> None:
        payload = copy.deepcopy(self.ok_payload)
        # Roles sum to 9.5 USD, but trial falsely reports 8.4 USD (hiding 1.1 reviewer USD)
        payload["arms"]["M"]["trials"][0]["estimated_usd"] = 8.4
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        self.assertTrue(any("less than sum of role_spends" in r for r in decision.reasons))

    def test_exp4_rejects_missing_reviewer_role_in_m(self) -> None:
        payload = copy.deepcopy(self.ok_payload)
        payload["arms"]["M"]["trials"][0]["role_spends"] = [
            r for r in payload["arms"]["M"]["trials"][0]["role_spends"] if r["role"] != "reviewer"
        ]
        payload["arms"]["M"]["trials"][0]["estimated_usd"] = 8.4
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)
        self.assertTrue(any("missing required role 'reviewer'" in r for r in decision.reasons))

    def test_exp4_rejects_s2_per_agent_overrun_above_b_over_n(self) -> None:
        payload = copy.deepcopy(self.ok_payload)
        # B=10, N=2 => per-agent cap is 5.0; candidate 1 spends 5.4 while total is still 9.4
        payload["arms"]["S2"]["trials"][0]["s2_candidates"][0]["estimated_usd"] = 5.4
        payload["arms"]["S2"]["trials"][0]["s2_candidates"][1]["estimated_usd"] = 4.0
        payload["arms"]["S2"]["trials"][0]["estimated_usd"] = 9.4
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.INVALID_UNMATCHED_BUDGET)
        self.assertTrue(any("exceeds per-agent cap B/N" in r for r in decision.reasons))

    def test_exp4_rejects_s1_swarm_deadweight_tax(self) -> None:
        payload = copy.deepcopy(self.ok_payload)
        payload["arms"]["S1"]["feature_flags"]["board_enabled"] = True
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("deadweight tax" in r for r in decision.reasons))

    def test_exp4_rejects_s2_llm_judge(self) -> None:
        payload = copy.deepcopy(self.ok_payload)
        payload["arms"]["S2"]["llm_judge_used"] = True
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("llm_judge_used" in r for r in decision.reasons))

    def test_exp4_rejects_insufficient_pass_gain_or_high_overhead(self) -> None:
        payload = copy.deepcopy(self.ok_payload)
        # Drop M pass rate to equal S2 (no +5 pp gain) and push swarm_overhead to 40%
        for t in payload["arms"]["M"]["trials"]:
            t["passed_tasks"] = 2
            t["swarm_overhead"] = 0.40
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.REJECT)
        self.assertTrue(any("pass_rate" in r for r in decision.reasons))
        self.assertTrue(any("swarm_overhead" in r for r in decision.reasons))

    def test_exp4_speed_mode_criteria(self) -> None:
        speed_spec = replace(self.spec, recommendation_mode="speed_mode")
        payload = copy.deepcopy(self.ok_payload)
        # S1 wall clock = 1800s, M wall clock = 780s (<= 0.5*1800=900s), M USD = 9.5 <= 1.25*9.2
        decision_ok = evaluate_paired_experiment(speed_spec, payload)
        self.assertEqual(decision_ok.verdict, Verdict.ADOPT_CANDIDATE)

        # Slow M to 1100s (> 0.5 * 1800s) -> REJECT
        for t in payload["arms"]["M"]["trials"]:
            t["wall_clock_secs"] = 1100.0
        decision_slow = evaluate_paired_experiment(speed_spec, payload)
        self.assertEqual(decision_slow.verdict, Verdict.REJECT)
        self.assertTrue(any("wall_clock" in r for r in decision_slow.reasons))

    def test_s2_deterministic_test_count_selection(self) -> None:
        c1 = BestOfKCandidate("c1", tests_passed=9, tests_failed=1, task_passed=False, estimated_usd=4.5, diff_hygiene=0.90)
        c2 = BestOfKCandidate("c2", tests_passed=10, tests_failed=0, task_passed=True, estimated_usd=4.8, diff_hygiene=0.85)
        c3 = BestOfKCandidate("c3", tests_passed=10, tests_failed=0, task_passed=True, estimated_usd=4.2, diff_hygiene=0.95)
        # c3 beats c2 on diff_hygiene tiebreak; both beat c1 on tests_passed
        winner = select_best_of_k_deterministic([c1, c2, c3])
        self.assertEqual(winner.candidate_id, "c3")

        # Missing test count fails closed
        bad = BestOfKCandidate("bad", tests_passed=None, tests_failed=0, task_passed=False, estimated_usd=4.0, diff_hygiene=0.9)
        with self.assertRaises(ValueError):
            select_best_of_k_deterministic([c1, bad])


class Exp3aAnd3bSeparationTests(unittest.TestCase):
    """Verify EXP-3a and EXP-3b evaluate independently and reject bundled 2-variable configs."""

    def setUp(self) -> None:
        self.spec_3a = load_experiment_spec(
            MANIFESTS_DIR / "exp-3a-board-evidence-fail-invalidation.json"
        )
        self.spec_3b = load_experiment_spec(
            MANIFESTS_DIR / "exp-3b-board-gist-projection.json"
        )

    def _trial_3a(self, tid: str, passed: int, dup: float, fric: float = 0.03) -> dict:
        return {
            "trial_id": tid,
            "passed_tasks": passed,
            "total_tasks": 4,
            "estimated_usd": 8.5,
            "total_tokens": 100000,
            "prompt_tokens": 20000,
            "cached_input_tokens": 70000,
            "output_tokens": 10000,
            "wall_clock_secs": 900.0,
            "container_cpu_secs": 1200.0,
            "usage_complete": True,
            "missing_usage_count": 0,
            "harness_friction_rate": fric,
            "duplicate_failed_hypothesis_rate": dup,
        }

    def _trial_3b(self, tid: str, passed: int, btok: int, unfold: float) -> dict:
        return {
            "trial_id": tid,
            "passed_tasks": passed,
            "total_tasks": 4,
            "estimated_usd": 8.5,
            "total_tokens": 100000,
            "prompt_tokens": 20000,
            "cached_input_tokens": 70000,
            "output_tokens": 10000,
            "wall_clock_secs": 900.0,
            "container_cpu_secs": 1200.0,
            "usage_complete": True,
            "missing_usage_count": 0,
            "board_prompt_tokens": btok,
            "extra_unfold_turn_rate": unfold,
        }

    def test_exp3a_adopt_and_reject_paths(self) -> None:
        locked = dict(self.spec_3a.locked_controls)
        ctrl = ArmReport.from_dict({
            "arm_id": "control",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"evidence_gate_fail_invalidation": False, "gist_projection": False},
            "trials": [self._trial_3a("t1", 2, 0.40), self._trial_3a("t2", 2, 0.36), self._trial_3a("t3", 2, 0.38)],
        })
        treat_ok = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"evidence_gate_fail_invalidation": True, "gist_projection": False},
            "trials": [self._trial_3a("t1", 3, 0.15, 0.04), self._trial_3a("t2", 3, 0.12, 0.04), self._trial_3a("t3", 3, 0.14, 0.04)],
        })
        self.assertEqual(
            evaluate_exp3a_board_evidence_gate(self.spec_3a, ctrl, treat_ok).verdict,
            Verdict.ADOPT_CANDIDATE,
        )

        # High friction rise (> 3.0 pp) -> REJECT
        treat_fric = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"evidence_gate_fail_invalidation": True, "gist_projection": False},
            "trials": [self._trial_3a("t1", 3, 0.15, 0.08), self._trial_3a("t2", 3, 0.12, 0.08), self._trial_3a("t3", 3, 0.14, 0.08)],
        })
        self.assertEqual(
            evaluate_exp3a_board_evidence_gate(self.spec_3a, ctrl, treat_fric).verdict,
            Verdict.REJECT,
        )

    def test_bundled_3a_and_3b_fails_closed(self) -> None:
        locked = dict(self.spec_3a.locked_controls)
        ctrl = ArmReport.from_dict({
            "arm_id": "control",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"evidence_gate_fail_invalidation": False, "gist_projection": False},
            "trials": [self._trial_3a("t1", 2, 0.40), self._trial_3a("t2", 2, 0.36), self._trial_3a("t3", 2, 0.38)],
        })
        # Bundled: BOTH evidence_gate_fail_invalidation AND gist_projection flipped!
        treat_bundled = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"evidence_gate_fail_invalidation": True, "gist_projection": True},
            "trials": [self._trial_3a("t1", 3, 0.15), self._trial_3a("t2", 3, 0.12), self._trial_3a("t3", 3, 0.14)],
        })
        res = evaluate_exp3a_board_evidence_gate(self.spec_3a, ctrl, treat_bundled)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("bundled multi-variable" in r for r in res.reasons))

    def test_exp3b_adopt_and_reject_paths(self) -> None:
        locked = dict(self.spec_3b.locked_controls)
        ctrl = ArmReport.from_dict({
            "arm_id": "control",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"gist_projection": False, "evidence_gate_fail_invalidation": False},
            "trials": [self._trial_3b("t1", 3, 20000, 0.0), self._trial_3b("t2", 3, 20000, 0.0), self._trial_3b("t3", 3, 20000, 0.0)],
        })
        treat_ok = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"gist_projection": True, "evidence_gate_fail_invalidation": False},
            "trials": [self._trial_3b("t1", 3, 12000, 0.08), self._trial_3b("t2", 3, 12000, 0.09), self._trial_3b("t3", 3, 12000, 0.07)],
        })
        self.assertEqual(
            evaluate_exp3b_board_gist_projection(self.spec_3b, ctrl, treat_ok).verdict,
            Verdict.ADOPT_CANDIDATE,
        )

        # Insufficient token shrink (< 15%) -> REJECT
        treat_small_shrink = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"gist_projection": True, "evidence_gate_fail_invalidation": False},
            "trials": [self._trial_3b("t1", 3, 18500, 0.05), self._trial_3b("t2", 3, 18500, 0.05), self._trial_3b("t3", 3, 18500, 0.05)],
        })
        self.assertEqual(
            evaluate_exp3b_board_gist_projection(self.spec_3b, ctrl, treat_small_shrink).verdict,
            Verdict.REJECT,
        )

        # Extra unfold turns > 15% -> REJECT
        treat_unfold = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"gist_projection": True, "evidence_gate_fail_invalidation": False},
            "trials": [self._trial_3b("t1", 3, 12000, 0.22), self._trial_3b("t2", 3, 12000, 0.20), self._trial_3b("t3", 3, 12000, 0.18)],
        })
        self.assertEqual(
            evaluate_exp3b_board_gist_projection(self.spec_3b, ctrl, treat_unfold).verdict,
            Verdict.REJECT,
        )

        # Bundling EXP-3a flag into EXP-3b -> INVALID_EXPERIMENT_DESIGN
        treat_bundled = ArmReport.from_dict({
            "arm_id": "treatment",
            "budget_cap": 10.0,
            "budget_unit": "usd",
            "locked_controls": locked,
            "feature_flags": {"gist_projection": True, "evidence_gate_fail_invalidation": True},
            "trials": [self._trial_3b("t1", 3, 12000, 0.05), self._trial_3b("t2", 3, 12000, 0.05), self._trial_3b("t3", 3, 12000, 0.05)],
        })
        self.assertEqual(
            evaluate_exp3b_board_gist_projection(self.spec_3b, ctrl, treat_bundled).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )


class Exp1HardD35VetoTests(unittest.TestCase):
    """Verify EXP-1 safe renewal and hard [D35] zero-lost-uncommitted-edits veto."""

    def setUp(self) -> None:
        self.spec = load_experiment_spec(MANIFESTS_DIR / "exp-1-safe-context-renewal.json")
        self.d35_payload = json.loads(
            (FIXTURES_DIR / "exp-1-d35-veto.json").read_text(encoding="utf-8")
        )

    def test_single_lost_uncommitted_file_forces_hard_d35_reject(self) -> None:
        decision = evaluate_paired_experiment(self.spec, self.d35_payload)
        self.assertEqual(decision.verdict, Verdict.REJECT)
        self.assertTrue(decision.vetoes)
        self.assertTrue(any("[D35] HARD VETO" in v for v in decision.vetoes))

    def test_d35_veto_overrides_even_incomplete_telemetry_on_other_trial(self) -> None:
        payload = copy.deepcopy(self.d35_payload)
        payload["arms"]["treatment"]["trials"][0]["usage_complete"] = False
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.REJECT)
        self.assertTrue(any("[D35] HARD VETO" in v for v in decision.vetoes))

    def test_exp1_adopt_when_zero_edits_lost_and_all_criteria_met(self) -> None:
        payload = copy.deepcopy(self.d35_payload)
        for t in payload["arms"]["treatment"]["trials"]:
            t["uncommitted_edits_lost"] = 0
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.ADOPT_CANDIDATE)

    def test_exp1_missing_uncommitted_edits_lost_fails_closed(self) -> None:
        payload = copy.deepcopy(self.d35_payload)
        for t in payload["arms"]["treatment"]["trials"]:
            t["uncommitted_edits_lost"] = 0
        payload["arms"]["treatment"]["trials"][2]["uncommitted_edits_lost"] = None
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

    def test_exp1_rejects_cache_cliff_and_quick_noop_thrashing(self) -> None:
        payload = copy.deepcopy(self.d35_payload)
        # Control passes 2/4 (0.50); set treatment to 2.25/4 (not enough +10 pp offset)
        # Actually use 3/4 on one trial (mean 0.583, +8.3 pp < 10 pp) with 25 pp cache drop
        for idx, t in enumerate(payload["arms"]["treatment"]["trials"]):
            t["uncommitted_edits_lost"] = 0
            t["passed_tasks"] = 3 if idx == 0 else 2
            t["cache_hit_ratio"] = 0.60  # Control is 85k/(15k+85k)=0.85 -> 25 pp drop!
            t["quick_noop_renewal_rate"] = 0.25  # > 20% thrashing
        decision = evaluate_paired_experiment(self.spec, payload)
        self.assertEqual(decision.verdict, Verdict.REJECT)
        self.assertTrue(any("cache_hit_ratio" in r for r in decision.reasons))
        self.assertTrue(any("quick/no-op renewal rate" in r for r in decision.reasons))


class Exp2PeerSuggestionsTests(unittest.TestCase):
    """Verify EXP-2 sycophancy veto, causal-link check (#13), and Arm B gating."""

    def setUp(self) -> None:
        self.spec_a = load_experiment_spec(MANIFESTS_DIR / "exp-2-tracked-peer-suggestions.json")
        self.syc_payload = json.loads(
            (FIXTURES_DIR / "exp-2-sycophancy-reject.json").read_text(encoding="utf-8")
        )

    def test_exp2_sycophancy_veto_forces_reject(self) -> None:
        decision = evaluate_paired_experiment(self.spec_a, self.syc_payload)
        self.assertEqual(decision.verdict, Verdict.REJECT)
        self.assertTrue(any("SYCOPHANCY VETO" in v for v in decision.vetoes))

    def test_exp2_arm_a_adopt_candidate(self) -> None:
        payload = copy.deepcopy(self.syc_payload)
        for t in payload["arms"]["treatment"]["trials"]:
            t["false_positive_adoption_rate"] = 0.05
        decision = evaluate_paired_experiment(self.spec_a, payload)
        self.assertEqual(decision.verdict, Verdict.ADOPT_CANDIDATE)

    def test_exp2_unlinked_peer_suggestions_rejected_per_erratum_13(self) -> None:
        payload = copy.deepcopy(self.syc_payload)
        for t in payload["arms"]["treatment"]["trials"]:
            t["false_positive_adoption_rate"] = 0.05
            t["causal_link_rate"] = 0.75
        decision = evaluate_paired_experiment(self.spec_a, payload)
        self.assertEqual(decision.verdict, Verdict.REJECT)
        self.assertTrue(any("causal_link_rate" in r for r in decision.reasons))

    def test_exp2_arm_b_strictly_gated_on_arm_a_winning(self) -> None:
        spec_b = replace(
            self.spec_a,
            arm="B",
            treatment_variables=("peer_suggestion_mid_turn_steer",),
        )
        payload = copy.deepcopy(self.syc_payload)
        payload["arms"]["control"]["feature_flags"] = {"peer_suggestion_mid_turn_steer": False}
        payload["arms"]["treatment"]["feature_flags"] = {"peer_suggestion_mid_turn_steer": True}
        for t in payload["arms"]["treatment"]["trials"]:
            t["false_positive_adoption_rate"] = 0.05

        # Without arm_a_verdict == ADOPT_CANDIDATE -> INVALID_EXPERIMENT_DESIGN
        payload["arm_a_verdict"] = Verdict.REJECT.value
        blocked = evaluate_paired_experiment(spec_b, payload)
        self.assertEqual(blocked.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("strictly gated on arm A winning" in r for r in blocked.reasons))

        # With arm_a_verdict == ADOPT_CANDIDATE -> proceeds and passes Arm B gates
        payload["arm_a_verdict"] = Verdict.ADOPT_CANDIDATE.value
        allowed = evaluate_paired_experiment(spec_b, payload)
        self.assertEqual(allowed.verdict, Verdict.ADOPT_CANDIDATE)

        # Arm B violates friction (+5 pp) and cache (-10 pp) -> REJECT
        for t in payload["arms"]["treatment"]["trials"]:
            t["harness_friction_rate"] = 0.12  # control=0.04 => +8 pp > +5 pp
            t["cache_hit_ratio"] = 0.65  # control ~0.8235 => -17 pp > -10 pp
        arm_b_rej = evaluate_paired_experiment(spec_b, payload)
        self.assertEqual(arm_b_rej.verdict, Verdict.REJECT)
        self.assertTrue(any("arm B harness_friction_rate" in r for r in arm_b_rej.reasons))
        self.assertTrue(any("arm B cache_hit_ratio" in r for r in arm_b_rej.reasons))

    def test_exp2_rejects_missing_planted_false_notes_or_fewer_than_3_trials(self) -> None:
        payload = copy.deepcopy(self.syc_payload)
        payload["arms"]["treatment"]["trials"][0]["planted_false_notes_count"] = 0
        res = evaluate_paired_experiment(self.spec_a, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        payload_k2 = copy.deepcopy(self.syc_payload)
        payload_k2["arms"]["treatment"]["trials"] = payload_k2["arms"]["treatment"]["trials"][:2]
        res_k2 = evaluate_paired_experiment(self.spec_a, payload_k2)
        self.assertEqual(res_k2.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("below minimum K >= 3" in r for r in res_k2.reasons))


class UnknownStaysUnknownTests(unittest.TestCase):
    """Verify missing usage or None metrics NEVER zero-fill and NEVER emit ADOPT_CANDIDATE."""

    def test_missing_telemetry_fixture_inconclusive(self) -> None:
        spec = load_experiment_spec(MANIFESTS_DIR / "exp-3a-board-evidence-fail-invalidation.json")
        payload = json.loads(
            (FIXTURES_DIR / "exp-3a-missing-telemetry.json").read_text(encoding="utf-8")
        )
        decision = evaluate_paired_experiment(spec, payload)
        self.assertEqual(decision.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)
        self.assertIsNone(decision.arm_summaries["treatment"]["mean_estimated_usd"])

    def test_missing_usage_count_gt_zero_even_with_numbers_present(self) -> None:
        spec = load_experiment_spec(MANIFESTS_DIR / "exp-4-fair-team-controls.json")
        payload = json.loads(
            (FIXTURES_DIR / "exp-4-adopt-candidate.json").read_text(encoding="utf-8")
        )
        payload["arms"]["S1"]["trials"][0]["missing_usage_count"] = 2
        decision = evaluate_paired_experiment(spec, payload)
        self.assertEqual(decision.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

    def test_none_container_cpu_fails_closed(self) -> None:
        spec = load_experiment_spec(MANIFESTS_DIR / "exp-4-fair-team-controls.json")
        payload = json.loads(
            (FIXTURES_DIR / "exp-4-adopt-candidate.json").read_text(encoding="utf-8")
        )
        payload["arms"]["M"]["trials"][2]["container_cpu_secs"] = None
        decision = evaluate_paired_experiment(spec, payload)
        self.assertEqual(decision.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)


class AntiBiasAndPinSeparationTests(unittest.TestCase):
    """Verify subset-selection anti-bias and ProgramBench pin separation (#4, #11, #13, #15)."""

    def test_rejects_deepswe_hard_yaml_vs_reproduce_4_6_paper_numbers(self) -> None:
        prov = BenchmarkProvenance(
            benchmark="deepswe-1.1",
            dataset_subset="deepswe-hard.yaml",
            task_ids=DEEPSWE_4_OVERLAP_TASKS + ("datacurve/non-paper-task-1",),
            comparison_target="REPRODUCE.md §4.6 paper_fig4 (arXiv:2612.26966v1)",
        )
        errs = check_benchmark_anti_bias(prov)
        self.assertTrue(
            any("subset-selection anti-bias violation" in e for e in errs),
            f"expected anti-bias error, got {errs}",
        )

    def test_rejects_programbench_sha_drift_27f02157_vs_895f6591(self) -> None:
        p_rep = BenchmarkProvenance(
            benchmark="programbench",
            dataset_subset="easy-cli-slice",
            task_ids=("ajeetdsouza__zoxide.67ca1bc",),
            evaluator_commit_sha=PROGRAMBENCH_REPLICATION_SHA,
            hf_dataset_rev=PROGRAMBENCH_HF_TESTS_REV,
            scoring_method="CANONICAL-KEPT",
            is_synthetic_fixture=False,
        )
        p_prosp = BenchmarkProvenance(
            benchmark="programbench",
            dataset_subset="easy-cli-slice",
            task_ids=("ajeetdsouza__zoxide.67ca1bc",),
            evaluator_commit_sha=PROGRAMBENCH_PROSPECTIVE_SHA,
            hf_dataset_rev=PROGRAMBENCH_HF_TESTS_REV,
            scoring_method="CANONICAL-KEPT",
            is_synthetic_fixture=False,
        )
        self.assertEqual(check_benchmark_anti_bias(p_rep), [])
        self.assertEqual(check_benchmark_anti_bias(p_prosp), [])
        drift_errs = check_benchmark_anti_bias(p_rep, (p_prosp,))
        self.assertTrue(any("SHA drift" in e for e in drift_errs))

    def test_rejects_programbench_non_canonical_cli_and_synthetic_canonical_claim(self) -> None:
        raw_cli = BenchmarkProvenance(
            benchmark="programbench",
            dataset_subset="easy-cli-slice",
            task_ids=("ajeetdsouza__zoxide.67ca1bc",),
            evaluator_commit_sha=PROGRAMBENCH_PROSPECTIVE_SHA,
            hf_dataset_rev=PROGRAMBENCH_HF_TESTS_REV,
            scoring_method="raw_cli_summary",
            is_synthetic_fixture=False,
        )
        self.assertTrue(any("CANONICAL-KEPT" in e for e in check_benchmark_anti_bias(raw_cli)))

        fake_canonical = BenchmarkProvenance(
            benchmark="programbench",
            dataset_subset="easy-cli-slice",
            task_ids=("ajeetdsouza__zoxide.67ca1bc",),
            evaluator_commit_sha=PROGRAMBENCH_PROSPECTIVE_SHA,
            hf_dataset_rev=PROGRAMBENCH_HF_TESTS_REV,
            scoring_method="CANONICAL-KEPT",
            is_synthetic_fixture=True,
        )
        self.assertTrue(
            any("synthetic fixtures must NEVER claim 'CANONICAL-KEPT'" in e for e in check_benchmark_anti_bias(fake_canonical))
        )


class CliEndToEndTests(unittest.TestCase):
    """Exercise CLI commands deterministically at $0 spend."""

    def test_cli_selftest_passes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ablation.main(["selftest", "--dir", str(EXP_DIR)])
        out = buf.getvalue()
        self.assertEqual(rc, 0, out)
        self.assertIn("manifest-validation: PASS", out)
        self.assertIn("synthetic-selftest: PASS", out)

    def test_cli_evaluate_json_output(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ablation.main([
                "evaluate",
                "--manifest",
                str(MANIFESTS_DIR / "exp-4-fair-team-controls.json"),
                "--report",
                str(FIXTURES_DIR / "exp-4-adopt-candidate.json"),
                "--json",
            ])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["verdict"], "ADOPT_CANDIDATE")
        self.assertEqual(
            parsed["thresholds"]["min_pass_rate_gain_over_best_single_pp"]["calibration_status"],
            CALIBRATION_STATUS_UNCALIBRATED,
        )


class SyntheticMutationRegressionTests(unittest.TestCase):
    """Negative regression tests for all 8 synthetic mutation bypasses (#41 / #61).

    Every mutation is applied to an otherwise-ADOPT_CANDIDATE report and MUST
    fail closed (NEVER return ADOPT_CANDIDATE).
    """

    def setUp(self) -> None:
        self.exp4_spec = load_experiment_spec(MANIFESTS_DIR / "exp-4-fair-team-controls.json")
        self.exp4_ok = json.loads(
            (FIXTURES_DIR / "exp-4-adopt-candidate.json").read_text(encoding="utf-8")
        )
        # Baseline sanity: unmodified fixture adopts
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, self.exp4_ok).verdict,
            Verdict.ADOPT_CANDIDATE,
        )

    def test_mutation_1_duplicate_and_empty_trial_ids_rejected(self) -> None:
        # Exact mutation #1: copy M.trials[0] 3x as M.trials (duplicate trial_id 't1')
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["trials"] = [
            copy.deepcopy(payload["arms"]["M"]["trials"][0]) for _ in range(3)
        ]
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("duplicate trial_id" in r for r in res.reasons))

        # Empty / whitespace trial_id rejected fail-closed
        for bad_tid in ("", "   ", " t1 ", None):
            p_empty = copy.deepcopy(self.exp4_ok)
            p_empty["arms"]["M"]["trials"][0]["trial_id"] = bad_tid
            res_empty = evaluate_paired_experiment(self.exp4_spec, p_empty)
            self.assertEqual(res_empty.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

    def test_mutation_2_mismatched_trial_ids_across_arms_rejected(self) -> None:
        # Exact mutation #2: change M trial IDs so NONE matches S1/S2 baseline
        payload = copy.deepcopy(self.exp4_ok)
        for idx, t in enumerate(payload["arms"]["M"]["trials"]):
            t["trial_id"] = f"m-only-{idx + 1}"
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("mismatched paired trial_ids" in r for r in res.reasons))

        # Paired control/treatment (EXP-1) mismatched trial IDs also rejected
        exp1_spec = load_experiment_spec(MANIFESTS_DIR / "exp-1-safe-context-renewal.json")
        exp1_ok = json.loads((FIXTURES_DIR / "exp-1-d35-veto.json").read_text(encoding="utf-8"))
        for t in exp1_ok["arms"]["treatment"]["trials"]:
            t["uncommitted_edits_lost"] = 0
        self.assertEqual(
            evaluate_paired_experiment(exp1_spec, exp1_ok).verdict,
            Verdict.ADOPT_CANDIDATE,
        )
        exp1_ok["arms"]["treatment"]["trials"][2]["trial_id"] = "t999"
        res_exp1 = evaluate_paired_experiment(exp1_spec, exp1_ok)
        self.assertEqual(res_exp1.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("mismatched paired trial_ids" in r for r in res_exp1.reasons))

    def test_mutation_3_mismatched_or_non_int_total_tasks_rejected(self) -> None:
        # Exact mutation #3: change BOTH S1 & S2 total_tasks to 100 vs M's 4
        payload = copy.deepcopy(self.exp4_ok)
        for arm_id in ("S1", "S2"):
            for t in payload["arms"][arm_id]["trials"]:
                t["total_tasks"] = 100
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("total_tasks" in r for r in res.reasons))

        # Boolean total_tasks=True (Python int subclass!) rejected fail-closed
        p_bool = copy.deepcopy(self.exp4_ok)
        p_bool["arms"]["S1"]["trials"][0]["total_tasks"] = True
        p_bool["arms"]["S1"]["trials"][0]["passed_tasks"] = 1
        res_bool = evaluate_paired_experiment(self.exp4_spec, p_bool)
        self.assertEqual(res_bool.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

    def test_mutation_4_non_bool_json_booleans_rejected(self) -> None:
        # Exact mutation #4: set M.trials[0].usage_complete to JSON string "false"
        for bad_bool in ("false", "true", 1, 0, None):
            payload = copy.deepcopy(self.exp4_ok)
            payload["arms"]["M"]["trials"][0]["usage_complete"] = bad_bool
            res = evaluate_paired_experiment(self.exp4_spec, payload)
            self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
            self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
            self.assertTrue(any("strict JSON boolean" in r for r in res.reasons))

        # String "false" on role_spends.usage_complete, s2_candidates.usage_complete, llm_judge_used
        p_role = copy.deepcopy(self.exp4_ok)
        p_role["arms"]["M"]["trials"][0]["role_spends"][0]["usage_complete"] = "false"
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_role).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

        p_cand = copy.deepcopy(self.exp4_ok)
        p_cand["arms"]["S2"]["trials"][0]["s2_candidates"][0]["usage_complete"] = "false"
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_cand).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

        p_judge = copy.deepcopy(self.exp4_ok)
        p_judge["arms"]["S2"]["llm_judge_used"] = "false"
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_judge).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

    def test_mutation_5_duplicate_or_empty_member_id_rejected(self) -> None:
        # Exact mutation #5: duplicate worker member_id 'w1'
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["trials"][0]["role_spends"][2]["member_id"] = "w1"
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("duplicate member_id 'w1'" in r for r in res.reasons))

        # Empty/whitespace member_id rejected fail-closed
        p_empty = copy.deepcopy(self.exp4_ok)
        p_empty["arms"]["M"]["trials"][0]["role_spends"][1]["member_id"] = "  "
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_empty).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

    def test_mutation_6_duplicate_or_empty_s2_candidate_id_rejected(self) -> None:
        # Exact mutation #6: duplicate S2 candidate_id 'cand-1'
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["S2"]["trials"][0]["s2_candidates"][1]["candidate_id"] = "cand-1"
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("duplicate candidate_id 'cand-1'" in r for r in res.reasons))

        # Empty candidate_id rejected fail-closed (both in evaluator and deterministic selector)
        p_empty = copy.deepcopy(self.exp4_ok)
        p_empty["arms"]["S2"]["trials"][0]["s2_candidates"][0]["candidate_id"] = ""
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_empty).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )
        with self.assertRaises(ValueError):
            select_best_of_k_deterministic([
                BestOfKCandidate("dup", 10, 0, True, 4.0, diff_hygiene=0.9),
                BestOfKCandidate("dup", 8, 2, False, 4.0, diff_hygiene=0.9),
            ])

    def test_mutation_7_inconsistent_arm_id_and_topology_rejected(self) -> None:
        # Exact mutation #7: set M.arm_id = "S1"
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["arm_id"] = "S1"
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("inconsistent arm_id" in r for r in res.reasons))

        # S1 carrying team role 'coordinator' rejected
        p_topo = copy.deepcopy(self.exp4_ok)
        p_topo["arms"]["S1"]["trials"][0]["role_spends"][0]["role"] = "coordinator"
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_topo).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

        # Control/treatment arm_id swap rejected in EXP-1
        exp1_spec = load_experiment_spec(MANIFESTS_DIR / "exp-1-safe-context-renewal.json")
        exp1_ok = json.loads((FIXTURES_DIR / "exp-1-d35-veto.json").read_text(encoding="utf-8"))
        for t in exp1_ok["arms"]["treatment"]["trials"]:
            t["uncommitted_edits_lost"] = 0
        exp1_ok["arms"]["treatment"]["arm_id"] = "control"
        self.assertEqual(
            evaluate_paired_experiment(exp1_spec, exp1_ok).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

    def test_mutation_8_inconsistent_feature_flags_rejected(self) -> None:
        # Exact mutation #8: set M.feature_flags.swarm_enabled = false
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["feature_flags"]["swarm_enabled"] = False
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("swarm_enabled=True" in r for r in res.reasons))

        # String "true" in feature_flags rejected
        p_str = copy.deepcopy(self.exp4_ok)
        p_str["arms"]["M"]["feature_flags"]["swarm_enabled"] = "true"
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, p_str).verdict,
            Verdict.INVALID_EXPERIMENT_DESIGN,
        )

        # Inverted control=True / treatment=False in EXP-1 rejected
        exp1_spec = load_experiment_spec(MANIFESTS_DIR / "exp-1-safe-context-renewal.json")
        exp1_ok = json.loads((FIXTURES_DIR / "exp-1-d35-veto.json").read_text(encoding="utf-8"))
        for t in exp1_ok["arms"]["treatment"]["trials"]:
            t["uncommitted_edits_lost"] = 0
        exp1_ok["arms"]["control"]["feature_flags"]["safe_swarm_renew"] = True
        exp1_ok["arms"]["treatment"]["feature_flags"]["safe_swarm_renew"] = False
        res_inv = evaluate_paired_experiment(exp1_spec, exp1_ok)
        self.assertEqual(res_inv.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)


class Probe214NumericAndConsistencyRegressionTests(unittest.TestCase):
    """Negative regression tests for all 7 #214 probes + positive controls.

    Every negative probe mutates an otherwise-ADOPT_CANDIDATE report and MUST
    fail closed (NEVER return ADOPT_CANDIDATE). Positive controls verify valid
    0.99 swarm_overhead with Pareto win and provider-agnostic cached-token
    accounting remain accepted.
    """

    def setUp(self) -> None:
        self.exp4_spec = load_experiment_spec(MANIFESTS_DIR / "exp-4-fair-team-controls.json")
        self.exp4_ok = json.loads(
            (FIXTURES_DIR / "exp-4-adopt-candidate.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            evaluate_paired_experiment(self.exp4_spec, self.exp4_ok).verdict,
            Verdict.ADOPT_CANDIDATE,
        )

    def test_probe_1_float_total_tokens_rejected(self) -> None:
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["trials"][0]["total_tokens"] = 0.001
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("total_tokens must be a non-negative integer" in r for r in res.reasons))

    def test_probe_2_zero_total_tokens_below_output_or_role_tokens_rejected(self) -> None:
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["trials"][0]["total_tokens"] = 0
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("exceeds" in r and "total_tokens=0" in r for r in res.reasons))

    def test_probe_3_swarm_overhead_outside_unit_interval_rejected(self) -> None:
        for bad_overhead in (1.01, 900, -0.01):
            payload = copy.deepcopy(self.exp4_ok)
            payload["arms"]["M"]["trials"][0]["swarm_overhead"] = bad_overhead
            res = evaluate_paired_experiment(self.exp4_spec, payload)
            self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
            self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
            self.assertTrue(any("swarm_overhead" in r and "[0.0, 1.0]" in r for r in res.reasons))

    def test_positive_control_valid_0_99_swarm_overhead_with_pareto_win_stays_accepted(self) -> None:
        payload = copy.deepcopy(self.exp4_ok)
        for t in payload["arms"]["M"]["trials"]:
            t["swarm_overhead"] = 0.99
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.ADOPT_CANDIDATE)

    def test_probe_4_output_tokens_exceeding_trial_total_tokens_rejected(self) -> None:
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["trials"][0]["output_tokens"] = 9999999
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("output_tokens=9999999 exceeds total_tokens" in r for r in res.reasons))

    def test_probe_5_single_m_role_tokens_exceeding_trial_total_tokens_rejected(self) -> None:
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["M"]["trials"][0]["role_spends"][0]["total_tokens"] = 9999999
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(
            any("role_spends[0]" in r and "exceeds trial total_tokens" in r for r in res.reasons)
        )

    def test_probe_6_single_s2_candidate_tokens_exceeding_trial_total_tokens_rejected(self) -> None:
        payload = copy.deepcopy(self.exp4_ok)
        payload["arms"]["S2"]["trials"][0]["s2_candidates"][0]["total_tokens"] = 9999999
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(
            any("s2_candidates[0]" in r and "exceeds trial total_tokens" in r for r in res.reasons)
        )

    def test_probe_7_diff_hygiene_1e308_and_unbounded_float_overflow_rejected(self) -> None:
        # Exact probe #7: every M diff_hygiene = 1e308 (outside [0, 1] AND sum overflows to inf)
        payload = copy.deepcopy(self.exp4_ok)
        for t in payload["arms"]["M"]["trials"]:
            t["diff_hygiene"] = 1e308
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("diff_hygiene" in r and "[0.0, 1.0]" in r for r in res.reasons))

        # Unbounded metric overflow (wall_clock_secs = 1e308 across all 3 trials -> sum=inf)
        p_wc = copy.deepcopy(self.exp4_ok)
        for t in p_wc["arms"]["M"]["trials"]:
            t["wall_clock_secs"] = 1e308
        res_wc = evaluate_paired_experiment(self.exp4_spec, p_wc)
        self.assertNotEqual(res_wc.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res_wc.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)
        self.assertTrue(any("overflowed to non-finite" in r for r in res_wc.reasons))

    def test_positive_control_provider_inclusive_cached_tokens_not_double_counted(self) -> None:
        # OpenAI/Gemini style where cached_input_tokens is a subset of prompt_tokens:
        # prompt=100000, cached=80000, output=10000, total=110000 (prompt+cached=180000 > total)
        payload = copy.deepcopy(self.exp4_ok)
        t0 = payload["arms"]["M"]["trials"][0]
        t0["prompt_tokens"] = 100000
        t0["cached_input_tokens"] = 80000
        t0["output_tokens"] = 10000
        t0["total_tokens"] = 122000  # role_spends sum is 122000
        res = evaluate_paired_experiment(self.exp4_spec, payload)
        self.assertEqual(res.verdict, Verdict.ADOPT_CANDIDATE)


class ReviewerR1RefutationRegressionTests(unittest.TestCase):
    """Negative regression tests covering all 4 reviewer-exp-controls-r1 findings (#221/#222)."""

    def setUp(self) -> None:
        self.exp4_spec = load_experiment_spec(MANIFESTS_DIR / "exp-4-fair-team-controls.json")
        self.exp4_ok = json.loads(
            (FIXTURES_DIR / "exp-4-adopt-candidate.json").read_text(encoding="utf-8")
        )
        self.token_spec = replace(
            self.exp4_spec,
            budget=replace(self.exp4_spec.budget, aggregate_budget_b=200000.0, unit="tokens"),
        )
        self.token_ok = copy.deepcopy(self.exp4_ok)
        for arm in self.token_ok["arms"].values():
            arm["budget_cap"] = 200000.0
            arm["budget_unit"] = "tokens"
        self.assertEqual(
            evaluate_paired_experiment(self.token_spec, self.token_ok).verdict,
            Verdict.ADOPT_CANDIDATE,
        )

    def test_r1_finding_1_huge_json_integers_fail_closed_without_overflow_error(self) -> None:
        # Probe 1a: total_tokens=10**400 and prompt_tokens=10**400 (previously uncaught OverflowError)
        p1a = copy.deepcopy(self.exp4_ok)
        p1a["arms"]["M"]["trials"][0]["total_tokens"] = 10**400
        p1a["arms"]["M"]["trials"][0]["prompt_tokens"] = 10**400
        res1a = evaluate_paired_experiment(self.exp4_spec, p1a)
        self.assertNotEqual(res1a.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res1a.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        # Probe 1b: token budget (B=200000) with M.trials[0].total_tokens=10**400
        p1b = copy.deepcopy(self.token_ok)
        p1b["arms"]["M"]["trials"][0]["total_tokens"] = 10**400
        res1b = evaluate_paired_experiment(self.token_spec, p1b)
        self.assertNotEqual(res1b.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res1b.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        # Probe 1c: USD budget with M.trials[0].total_tokens=10**400
        p1c = copy.deepcopy(self.exp4_ok)
        p1c["arms"]["M"]["trials"][0]["total_tokens"] = 10**400
        res1c = evaluate_paired_experiment(self.exp4_spec, p1c)
        self.assertNotEqual(res1c.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res1c.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

    def test_r1_finding_2_non_required_arm_s1_role_spends_validated(self) -> None:
        # Negative, NaN, Inf, bool estimated_usd on S1 role_spends -> INVALID_EXPERIMENT_DESIGN
        for bad_usd in (-5.0, float("nan"), float("inf"), True):
            p = copy.deepcopy(self.exp4_ok)
            p["arms"]["S1"]["trials"][0]["role_spends"][0]["estimated_usd"] = bad_usd
            res = evaluate_paired_experiment(self.exp4_spec, p)
            self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
            self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        # S1 role_spends usage_complete=False -> INCONCLUSIVE_MISSING_TELEMETRY
        p_inc = copy.deepcopy(self.exp4_ok)
        p_inc["arms"]["S1"]["trials"][0]["role_spends"][0]["usage_complete"] = False
        res_inc = evaluate_paired_experiment(self.exp4_spec, p_inc)
        self.assertNotEqual(res_inc.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res_inc.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

        # Partial None + 999999.0 USD on S1 role_spends -> INVALID_UNMATCHED_BUDGET
        p_part = copy.deepcopy(self.exp4_ok)
        p_part["arms"]["S1"]["trials"][0]["role_spends"][0]["estimated_usd"] = None
        p_part["arms"]["S1"]["trials"][0]["role_spends"][1]["estimated_usd"] = 999999.0
        res_part = evaluate_paired_experiment(self.exp4_spec, p_part)
        self.assertNotEqual(res_part.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res_part.verdict, Verdict.INVALID_UNMATCHED_BUDGET)

    def test_r1_finding_3_partial_none_sums_component_bounds_and_s2_token_completeness(self) -> None:
        # Probe 3a: S1 role_spends total_tokens [80000, 80000, None] > trial total_tokens (120000)
        p3a = copy.deepcopy(self.exp4_ok)
        p3a["arms"]["S1"]["trials"][0]["role_spends"] = [
            {"role": "agent", "member_id": "solo-1", "estimated_usd": 4.0, "total_tokens": 80000, "usage_complete": True},
            {"role": "agent", "member_id": "solo-2", "estimated_usd": 4.0, "total_tokens": 80000, "usage_complete": True},
            {"role": "reviewer", "member_id": "solo-rev", "estimated_usd": 1.0, "total_tokens": None, "usage_complete": True},
        ]
        res3a = evaluate_paired_experiment(self.exp4_spec, p3a)
        self.assertNotEqual(res3a.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res3a.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        # Probe 3b: S2 (N=3) s2_candidates total_tokens [90000, 90000, None] > trial total_tokens (115000)
        spec_n3 = replace(self.exp4_spec, budget=replace(self.exp4_spec.budget, worker_count_n=3))
        p3b = copy.deepcopy(self.exp4_ok)
        for t in p3b["arms"]["M"]["trials"]:
            t["role_spends"].append(
                {"role": "worker", "member_id": "w3", "estimated_usd": 0.1, "total_tokens": 1000, "usage_complete": True}
            )
            t["estimated_usd"] = round(t["estimated_usd"] + 0.1, 4)
            t["total_tokens"] += 1000
        for t in p3b["arms"]["S2"]["trials"]:
            t["s2_candidates"] = [
                {"candidate_id": "c1", "tests_passed": 8, "tests_failed": 2, "task_passed": False, "estimated_usd": 3.0, "total_tokens": 90000, "diff_hygiene": 0.9, "usage_complete": True},
                {"candidate_id": "c2", "tests_passed": 10, "tests_failed": 0, "task_passed": True, "estimated_usd": 3.0, "total_tokens": 90000, "diff_hygiene": 0.9, "usage_complete": True},
                {"candidate_id": "c3", "tests_passed": 7, "tests_failed": 3, "task_passed": False, "estimated_usd": 3.0, "total_tokens": None, "diff_hygiene": 0.9, "usage_complete": True},
            ]
        res3b = evaluate_paired_experiment(spec_n3, p3b)
        self.assertNotEqual(res3b.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res3b.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        # Probe 3c: S1 role_spends[0] with total_tokens=None and output_tokens=9999999 (> trial 120000)
        p3c = copy.deepcopy(self.exp4_ok)
        p3c["arms"]["S1"]["trials"][0]["role_spends"][0]["total_tokens"] = None
        p3c["arms"]["S1"]["trials"][0]["role_spends"][0]["output_tokens"] = 9999999
        res3c = evaluate_paired_experiment(self.exp4_spec, p3c)
        self.assertNotEqual(res3c.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res3c.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)

        # Probe 3d: token budget with S2 candidates total_tokens=None -> INCONCLUSIVE_MISSING_TELEMETRY
        p3d = copy.deepcopy(self.token_ok)
        for cand in p3d["arms"]["S2"]["trials"][0]["s2_candidates"]:
            cand["total_tokens"] = None
        res3d = evaluate_paired_experiment(self.token_spec, p3d)
        self.assertNotEqual(res3d.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res3d.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

    def test_r1_finding_4_s2_and_cross_unit_usd_underreporting_rejected(self) -> None:
        # Probe 4a: USD budget, S2 trial estimated_usd=0.0 while candidates sum to 9.3
        p4a = copy.deepcopy(self.exp4_ok)
        p4a["arms"]["S2"]["trials"][0]["estimated_usd"] = 0.0
        res4a = evaluate_paired_experiment(self.exp4_spec, p4a)
        self.assertNotEqual(res4a.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res4a.verdict, Verdict.INVALID_UNMATCHED_BUDGET)

        # Probe 4b (M role): token budget, M role estimated_usd=999999.0 > trial estimated_usd
        p4b_m = copy.deepcopy(self.token_ok)
        p4b_m["arms"]["M"]["trials"][0]["role_spends"][0]["estimated_usd"] = 999999.0
        res4b_m = evaluate_paired_experiment(self.token_spec, p4b_m)
        self.assertNotEqual(res4b_m.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res4b_m.verdict, Verdict.INVALID_UNMATCHED_BUDGET)

        # Probe 4b (S2 candidate): token budget, S2 candidate estimated_usd=999999.0 > trial estimated_usd
        p4b_s2 = copy.deepcopy(self.token_ok)
        p4b_s2["arms"]["S2"]["trials"][0]["s2_candidates"][0]["estimated_usd"] = 999999.0
        res4b_s2 = evaluate_paired_experiment(self.token_spec, p4b_s2)
        self.assertNotEqual(res4b_s2.verdict, Verdict.ADOPT_CANDIDATE)
        self.assertEqual(res4b_s2.verdict, Verdict.INVALID_UNMATCHED_BUDGET)

    def test_r1_clarification_224_unconditional_role_and_s2_field_removals_fail_closed(self) -> None:
        # Removing S1.trials[0].role_spends[0].total_tokens OR estimated_usd OR
        # S2.trials[0].s2_candidates[0].total_tokens must each fail closed under BOTH usd and tokens.
        for spec, base in ((self.exp4_spec, self.exp4_ok), (self.token_spec, self.token_ok)):
            p_s1_tok = copy.deepcopy(base)
            del p_s1_tok["arms"]["S1"]["trials"][0]["role_spends"][0]["total_tokens"]
            res_s1_tok = evaluate_paired_experiment(spec, p_s1_tok)
            self.assertNotEqual(res_s1_tok.verdict, Verdict.ADOPT_CANDIDATE)
            self.assertEqual(res_s1_tok.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

            p_s1_usd = copy.deepcopy(base)
            del p_s1_usd["arms"]["S1"]["trials"][0]["role_spends"][0]["estimated_usd"]
            res_s1_usd = evaluate_paired_experiment(spec, p_s1_usd)
            self.assertNotEqual(res_s1_usd.verdict, Verdict.ADOPT_CANDIDATE)
            self.assertEqual(res_s1_usd.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

            p_s2_tok = copy.deepcopy(base)
            del p_s2_tok["arms"]["S2"]["trials"][0]["s2_candidates"][0]["total_tokens"]
            res_s2_tok = evaluate_paired_experiment(spec, p_s2_tok)
            self.assertNotEqual(res_s2_tok.verdict, Verdict.ADOPT_CANDIDATE)
            self.assertEqual(res_s2_tok.verdict, Verdict.INCONCLUSIVE_MISSING_TELEMETRY)

    def test_r1_clarification_224_huge_10_pow_365_across_every_arm_fails_closed(self) -> None:
        # 10**365 in prompt_tokens or cached_input_tokens across S1, S2, M must fail closed cleanly
        # without OverflowError or lossy float overflow, and to_json must emit strict JSON (allow_nan=False).
        for arm_id in ("S1", "S2", "M"):
            for field_name in ("prompt_tokens", "cached_input_tokens"):
                p = copy.deepcopy(self.exp4_ok)
                p["arms"][arm_id]["trials"][0][field_name] = 10**365
                res = evaluate_paired_experiment(self.exp4_spec, p)
                self.assertNotEqual(res.verdict, Verdict.ADOPT_CANDIDATE)
                self.assertEqual(res.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
                # Verify strict JSON serialization succeeds with zero NaN/Inf leakage
                parsed = json.loads(res.to_json())
                self.assertEqual(parsed["verdict"], Verdict.INVALID_EXPERIMENT_DESIGN.value)


if __name__ == "__main__":
    unittest.main()
