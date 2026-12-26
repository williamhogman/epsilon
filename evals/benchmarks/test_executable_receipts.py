"""ProgramBench executable consistency within one unsplit evaluation."""

import unittest
from itertools import product
from types import SimpleNamespace

from evals.benchmarks import _score

FIRST = "a" * 64
SECOND = "b" * 64


def build(digest):
    path = "/opt/programbench-stashed-executable-do-not-modify"
    return dict(step="hash_executable", returncode=0, output=f"{digest}  {path}\n")


def verify(digest):
    return dict(step="verify_executable_hash", returncode=0, output=f"{digest}  ./executable\n")


def reports(*log, **metadata):
    return _score._reports(SimpleNamespace(test_branches=["a", "b"], log=list(log), **metadata))


class ExecutableReceipts(unittest.TestCase):
    def setUp(self):
        self.a = dict(step="results_read", branch="a", returncode=0, output='<testsuite name="a"/>')
        self.b = dict(self.a, branch="b", output='<testsuite name="b"/>')

    def test_resume_cannot_mix_executables_across_branches(self):
        # Both pinned batch evaluators concatenate the logs and keep the latest hash.
        with self.assertRaisesRegex(ValueError, "executable hash"):
            reports(
                build(FIRST),
                verify(FIRST),
                self.a,
                build(SECOND),
                verify(SECOND),
                self.b,
                executable_hash=SECOND,
            )

    def test_rejects_changed_verification_or_stale_result_hash(self):
        for declared, checked in ((FIRST, SECOND), (SECOND, FIRST)):
            with self.subTest(declared=declared), self.assertRaisesRegex(ValueError, "executable hash"):
                log = [build(FIRST), verify(FIRST), self.a, verify(checked), self.b]
                reports(*log, executable_hash=declared)

    def test_setup_receipts_must_agree_without_a_declared_hash(self):
        for earlier, later in product((build, verify), repeat=2):
            with (
                self.subTest(earlier=earlier.__name__, later=later.__name__),
                self.assertRaisesRegex(ValueError, "executable hash"),
            ):
                reports(earlier(FIRST), later(SECOND), self.a, self.b)

    def test_rejects_empty_hash_output(self):
        for receipt in (build, verify):
            with self.subTest(step=receipt.__name__), self.assertRaisesRegex(ValueError, "executable hash"):
                reports(dict(receipt(FIRST), output=" \n"), self.a, self.b)

    def test_matching_hash_does_not_excuse_a_failed_step(self):
        for receipt in (build, verify):
            with self.subTest(step=receipt.__name__), self.assertRaises(ValueError):
                reports(dict(receipt(FIRST), returncode=1), self.a, self.b, executable_hash=FIRST)

    def test_accepts_optional_and_repeated_consistent_receipts(self):
        expected = {"a": (self.a["output"], None), "b": (self.b["output"], None)}
        self.assertEqual(reports(self.a, self.b), expected)
        self.assertEqual(reports(self.a, self.b, executable_hash=FIRST), expected)
        self.assertEqual(reports(build(FIRST), self.a, self.b, executable_hash=None), expected)
        self.assertEqual(reports(self.a, verify(FIRST), self.b), expected)
        checked = verify(FIRST)
        checked["output"] += "shell diagnostic\n"
        log = [build(FIRST), checked, self.a, build(FIRST), verify(FIRST), self.b]
        self.assertEqual(reports(*log), expected)
        self.assertEqual(reports(*log, executable_hash=FIRST), expected)
