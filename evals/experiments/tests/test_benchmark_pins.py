"""Offline benchmark provenance checks for manifests and paired arms."""

import json
import unittest
from dataclasses import replace
from itertools import product
from pathlib import Path

from evals.experiments import (
    PROGRAMBENCH_HF_TESTS_REV,
    PROGRAMBENCH_PROSPECTIVE_SHA,
    PROGRAMBENCH_REPLICATION_SHA,
    BenchmarkProvenance,
    Verdict,
    check_benchmark_anti_bias,
    evaluate_paired_experiment,
    load_experiment_spec,
)

ROOT = Path(__file__).resolve().parents[1]
RESEARCH = ROOT.parents[1] / "docs/research/2026-12-25-agensh-evaluation.md"

# Independent ProgramBench reference values from the research record.
REPLICATION = "27f02157c785f8da3647aa6dbbe6b9137f99f10e"
PROSPECTIVE = "895f65916bc5ba34a915d36da321fde0301125ad"
TESTS = "5954a1957b5e0d770ec2c5523506abd212806315"
PILOT = BenchmarkProvenance(
    benchmark="programbench",
    dataset_subset="pilot",
    task_ids=(
        "ffmpeg__ffmpeg.360a402",
        "gromacs__gromacs.665ea4c",
        "jgm__pandoc.5caad90",
        "php__php-src.c891263",
    ),
    evaluator_commit_sha=PROSPECTIVE,
    hf_dataset_rev=TESTS,
    is_synthetic_fixture=True,
    scoring_method="fixture",
)


class DeepSwePaperTests(unittest.TestCase):
    def setUp(self) -> None:
        # The research record lists the guide selection before the default subset.
        section = RESEARCH.read_text(encoding="utf-8").split("### DeepSWE 1.1", 1)[1]
        tasks = tuple(section.split("```text", 1)[1].split("```", 1)[0].split())
        self.assertEqual(len(tasks), 20)
        self.paper = BenchmarkProvenance(
            benchmark="deepswe-1.1",
            dataset_subset="deepswe-20-reproduce-4-6",
            task_ids=tasks,
            comparison_target="paper_fig4",
        )

    def test_paper_selection_requires_exact_ids_in_any_order(self) -> None:
        paper = self.paper
        tasks = paper.task_ids
        reordered = replace(paper, task_ids=tasks[::-1])
        self.assertEqual(check_benchmark_anti_bias(reordered, (paper,)), [])
        for index, task in enumerate(tasks):
            with self.subTest(replaced=task):
                ids = tasks[:index] + ("datacurve/quill-shared-toolbar-focus",) + tasks[index + 1 :]
                changed = replace(paper, task_ids=ids)
                self.assertTrue(check_benchmark_anti_bias(changed, (changed,)))
                internal = replace(changed, comparison_target="internal_paired_control")
                self.assertEqual(check_benchmark_anti_bias(internal, (internal,)), [])
                self.assertTrue(check_benchmark_anti_bias(internal, (changed,)))

    def test_paper_target_and_benchmark_can_come_from_different_records(self) -> None:
        fixture = ROOT / "fixtures/exp-2-sycophancy-reject.json"
        report = json.loads(fixture.read_text(encoding="utf-8"))
        spec = load_experiment_spec(ROOT / "manifests" / report["manifest"])
        tasks = self.paper.task_ids
        for name, arm in report["arms"].items():
            for trial in arm["trials"]:
                trial["total_tasks"] = len(tasks)
                if name == "treatment":
                    trial["false_positive_adoption_rate"] = 0

        mixed = tasks[:-1] + ("datacurve/quill-shared-toolbar-focus",)
        labels = (self.paper.benchmark, "epsilon-native", "deepswe-other", None)
        for name, ids, label, flip in product(report["arms"], (tasks, mixed), labels, (False, True)):
            with self.subTest(arm=name, mixed=ids == mixed, label=label, flip=flip):
                internal = replace(self.paper, task_ids=ids, comparison_target="internal_paired_control")
                target = dict(internal.to_dict(), comparison_target="deepswe_20_paper")
                if label is None:
                    del target["benchmark"]
                else:
                    target["benchmark"] = label
                manifest, peer = internal.to_dict(), target
                if flip:
                    manifest, peer = peer, manifest
                source = BenchmarkProvenance.from_dict(manifest)
                errors = check_benchmark_anti_bias(source, (BenchmarkProvenance.from_dict(peer),))
                valid = ids == tasks and label == internal.benchmark
                self.assertEqual(bool(errors), not valid, errors)
                report["arms"][name]["provenance"] = peer
                decision = evaluate_paired_experiment(replace(spec, provenance=source), report)
                del report["arms"][name]["provenance"]
                expected = Verdict.ADOPT_CANDIDATE if valid else Verdict.INVALID_EXPERIMENT_DESIGN
                self.assertEqual(decision.verdict, expected, decision.reasons)

        # A paper claim by one arm constrains the other, even with an internal manifest.
        internal = replace(self.paper, comparison_target="internal_paired_control")
        for name, other in (("control", "treatment"), ("treatment", "control")):
            report["arms"][name]["provenance"] = self.paper.to_dict()
            report["arms"][other]["provenance"] = dict(internal.to_dict(), benchmark="epsilon-native")
            decision = evaluate_paired_experiment(replace(spec, provenance=internal), report)
            self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
            self.assertTrue(any(f"arm '{other}'" in reason for reason in decision.reasons))


class ProgramBenchPinTests(unittest.TestCase):
    def test_internal_controls_allow_either_registered_evaluator(self) -> None:
        self.assertEqual(PROGRAMBENCH_REPLICATION_SHA, REPLICATION)
        self.assertEqual(PROGRAMBENCH_PROSPECTIVE_SHA, PROSPECTIVE)
        self.assertEqual(PROGRAMBENCH_HF_TESTS_REV, TESTS)
        for pin in (REPLICATION, PROSPECTIVE):
            source = replace(PILOT, evaluator_commit_sha=pin)
            peer = BenchmarkProvenance.from_dict(source.to_dict())
            self.assertEqual(check_benchmark_anti_bias(source, (peer,)), [])

    def test_matching_invalid_pins_still_fail(self) -> None:
        for field, pin in (
            ("evaluator_commit_sha", REPLICATION),
            ("evaluator_commit_sha", PROSPECTIVE),
            ("hf_dataset_rev", TESTS),
        ):
            for bad in (
                None, True, 1, [pin], {}, Path(pin), "", "main", pin[:8], pin[:-1],
                pin + "0", pin + "\n", pin.upper(), pin[:-1] + "0",
            ):
                with self.subTest(field=field, pin=pin, bad=bad):
                    source = replace(PILOT, **{field: bad})
                    parsed = BenchmarkProvenance.from_dict(source.to_dict())
                    for value in (source, parsed):
                        errors = check_benchmark_anti_bias(value, (value,))
                        self.assertTrue(any(field in error for error in errors), errors)

    def test_paper_targets_require_full_replication_pin_on_each_side(self) -> None:
        for marker in (
            "REPRODUCE.md", "reproduce_4_6", "paper_fig4",
            "arXiv:2612.26966v1", "2612.26966", "deepswe_20_paper",
        ):
            paper = replace(PILOT, comparison_target=marker, evaluator_commit_sha=REPLICATION)
            self.assertEqual(check_benchmark_anti_bias(paper), [])
            for pin in (PROSPECTIVE, REPLICATION[:8], REPLICATION[:8] + "extra", [REPLICATION]):
                with self.subTest(marker=marker, pin=pin):
                    invalid = replace(paper, evaluator_commit_sha=pin)
                    self.assertTrue(check_benchmark_anti_bias(invalid))
                    self.assertTrue(check_benchmark_anti_bias(PILOT, (invalid,)))

    def test_mismatched_peers_fail_in_either_order(self) -> None:
        for peer in (
            replace(PILOT, benchmark="epsilon-native"),
            replace(PILOT, benchmark="programbench-other"),
            replace(PILOT, evaluator_commit_sha=None),
            replace(PILOT, evaluator_commit_sha=REPLICATION),
            replace(PILOT, hf_dataset_rev=None),
            replace(PILOT, hf_dataset_rev=PROSPECTIVE),
            replace(PILOT, is_synthetic_fixture=False, scoring_method="CANONICAL-KEPT"),
            replace(PILOT, is_synthetic_fixture=1),
            replace(PILOT, scoring_method="CANONICAL-KEPT"),
        ):
            with self.subTest(peer=peer):
                self.assertTrue(check_benchmark_anti_bias(PILOT, (PILOT, peer)))
                self.assertTrue(check_benchmark_anti_bias(peer, (PILOT,)))

    def test_relabelled_arm_cannot_bypass_programbench_manifest(self) -> None:
        fixture = ROOT / "fixtures/exp-2-sycophancy-reject.json"
        report = json.loads(fixture.read_text(encoding="utf-8"))
        spec = load_experiment_spec(ROOT / "manifests" / report["manifest"])
        spec = replace(spec, provenance=PILOT)
        arm = report["arms"]["treatment"]
        arm["provenance"] = PILOT.to_dict()
        self.assertEqual(evaluate_paired_experiment(spec, report).verdict, Verdict.REJECT)
        arm["provenance"]["benchmark"] = "epsilon-native"
        decision = evaluate_paired_experiment(spec, report)
        self.assertEqual(decision.verdict, Verdict.INVALID_EXPERIMENT_DESIGN)
        self.assertTrue(any("arm 'treatment'" in reason for reason in decision.reasons))
