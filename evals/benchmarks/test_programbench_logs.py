"""Standard-library checks at the JUnit boundary. No scores or upstream dependencies."""

import copy
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from evals.benchmarks import _score


class Row(SimpleNamespace):
    def model_dump(self):
        return vars(self)


class Replay(unittest.TestCase):
    def setUp(self):
        self.xml = (
            '<testsuite tests="2" failures="1" skipped="1">'
            '<testcase name="first"><failure message="assertion"/></testcase>'
            '<testcase name="ignored"><skipped/></testcase></testsuite>'
        )
        self.parsed = {
            "a": [
                Row(branch="a", name="first", status="failure", extra={"message": "assertion"}),
                Row(branch="a", name="ignored", status="skipped", extra={}),
            ],
            "b": [Row(branch="b", name="other", status="passed", extra={})],
        }
        self.result = SimpleNamespace(
            test_branches=["a", "b"],
            test_results=copy.deepcopy(self.parsed["b"] + self.parsed["a"]),
            log=[
                {"step": "run_tests", "returncode": 1, "output": "assertion"},
                {"step": "results_read", "returncode": 0, "branch": "a", "output": self.xml},
                {
                    "step": "results_read",
                    "returncode": 0,
                    "branch": "b",
                    "output": '<testsuites><testsuite><testcase name="other"/></testsuite></testsuites>',
                },
            ],
        )
        self.parser = Mock(side_effect=lambda xml, branch: SimpleNamespace(test_results=self.parsed[branch]))
        self.crashes = Mock(return_value=0)
        fixture = SimpleNamespace(parse_test_results=self.parser, count_worker_crashes=self.crashes)
        modules = patch.dict(sys.modules, {"programbench.eval.eval": fixture})
        modules.start()
        self.addCleanup(modules.stop)

    def test_complete_reordered_rows_include_ignored_skip_and_assertion_failure(self):
        _score._verify(self.result)
        self.parser.assert_any_call(self.xml, branch="a")
        self.assertEqual(self.crashes.call_count, 2)

    def test_detect_crash_even_if_xml_escapes_worker_quotes(self):
        self.result.log[1]["output"] = self.xml.replace("assertion", "worker &#39;gw0&#39; crashed")
        self.crashes.return_value = 1
        with self.assertRaisesRegex(ValueError, "worker crashed"):
            _score._verify(self.result)
        self.assertIn("worker 'gw0' crashed", self.crashes.call_args.args[0])
        self.parser.assert_not_called()

    def test_conflicting_rows_and_extras(self):
        for change in (
            lambda rows: vars(rows[1]).update(status="passed", extra={}),
            lambda rows: rows[1].extra.clear(),
            lambda rows: rows.pop(),
            lambda rows: rows.append(rows[0]),
            lambda rows: vars(rows[0]).update(name="unlisted"),
        ):
            result = copy.deepcopy(self.result)
            change(result.test_results)
            with self.subTest(rows=result.test_results), self.assertRaisesRegex(ValueError, "rows differ"):
                _score._verify(result)

    def test_missing_ambiguous_and_failed_receipts(self):
        run, a, b = self.result.log
        for log in (
            [],
            [a],
            [a, b, a],
            [dict(a, returncode=1), a, b],
            [a, dict(b, branch="wrong")],
            [a, dict(b, returncode=False)],
            [a, dict(b, exception_info="timeout")],
            [a, dict(b, error_code="timeout")],
            [a, dict(b, step="other")],
            [a, dict(b, output=None)],
            [dict(run, step="compile"), a, b],
            [dict(run, returncode=2), a, b],
            [a, b, run],
            [a, run, b],
        ):
            self.result.log = log
            with self.subTest(log=log), self.assertRaises(ValueError):
                _score._verify(self.result)

    def test_parser_must_not_silently_drop_or_collapse_evidence(self):
        for xml in (
            "",
            "<testsuite>",
            "<testsuite/>",
            self.xml.replace('tests="2"', 'tests="3"'),
            self.xml.replace('name="first"', ""),
            self.xml.replace("failure ", "unknown "),
            self.xml.replace("<skipped/>", "<skipped/><skipped/>"),
            self.xml.replace("<skipped/>", "<error/>"),
            self.xml.replace("<skipped/>", "<properties><error/></properties><skipped/>"),
            self.xml.replace("<skipped/>", "<skipped/>unexpected"),
            "<!DOCTYPE testsuite>" + self.xml,
            self.xml.replace('<testcase name="first">', '<testcase name="first" status="passed">'),
        ):
            self.result.log[1]["output"] = xml
            with self.subTest(xml=xml), self.assertRaises((ValueError, ET.ParseError)):
                _score._verify(self.result)
