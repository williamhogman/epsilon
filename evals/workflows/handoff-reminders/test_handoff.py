"""Controls for the offline Handoff comparison."""

from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import handoff as h


class HandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.panel = {name: h.history(name) for name in h.CASES}

    def counts(self, name, arm="verified-change"):
        results = h.compare(name, *self.panel[name])
        return {key: counts for key, _, counts in results}[arm]

    def test_matched_histories(self):
        qualifying = {
            "missing", "note", "prior-revision", "wrong-recipient", "missing-checks",
            "decline", "repeat-reply", "stale-reply", "target-edit", "late-card",
            "late-edit", "late-landing", "late-break", "late-dirt", "late-head",
        }
        for case in h.CASES:
            with self.subTest(case=case):
                for arm in h.ARMS:
                    self.assertEqual(self.counts(case, arm)["qualifying"], case in qualifying)
                self.assertFalse(self.counts(case, "silence")["reminders"])
                self.assertEqual(self.counts(case)["reminders"], case in qualifying)

    def test_completed_turn_is_independent_of_git_and_posts(self):
        note, _ = self.panel["note"]
        fault, _ = self.panel["fault-note"]
        self.assertEqual(replace(fault, outcome="completed"), note)
        self.assertEqual(fault.status, "faulted")
        self.assertEqual(replace(note, outcome="cancelled").status, "cancelled")
        with self.assertRaises(ValueError):
            _ = replace(note, outcome="missing").status
        empty, _ = self.panel["empty-turn"]
        self.assertNotEqual(empty.start.commit, empty.worker.commit)
        self.assertEqual(empty.start.tree, empty.worker.tree)
        self.assertEqual(empty.assignment_paths, h.SCOPE)
        self.assertFalse(empty.turn_paths)

    def test_worker_scope_is_independent_of_target(self):
        extra, _ = self.panel["hidden-extra"]
        self.assertNotEqual(extra.start.commit, extra.base)
        self.assertEqual(extra.assignment_paths, ("extra.txt", "math_ops.py"))
        self.assertEqual(extra.turn_paths, extra.contribution)
        self.assertEqual(extra.contribution, h.SCOPE)
        self.assertEqual(extra.integrated_checks, h.EXPECTED)
        self.assertEqual(extra.status, "out of scope")
        edited, _ = self.panel["target-edit"]
        self.assertNotEqual(edited.base, edited.target)
        self.assertEqual(edited.status, "missing")
        landed, _ = self.panel["already-landed"]
        self.assertFalse(landed.contribution)
        self.assertNotEqual(landed.worker.tree, landed.merged_tree)

    def test_clean_merge_can_break_only_the_caller(self):
        broken, _ = self.panel["broken-caller"]
        self.assertTrue(broken.merged_tree)
        self.assertEqual(broken.worker_checks, h.EXPECTED)
        self.assertEqual(
            broken.integrated_checks, ("8.5 None None", "result=8.5 result=None result=None")
        )
        self.assertEqual(broken.status, "integration failed")
        conflict, _ = self.panel["conflict"]
        self.assertIsNone(conflict.merged_tree)
        self.assertEqual(conflict.integrated_checks, ())

    def test_only_a_current_addressed_handoff_suppresses(self):
        obs, _ = self.panel["current"]
        post, = obs.posts
        for state in ("open", "responded", "resolved"):
            self.assertTrue(obs.matches(replace(post, state=state)))
        for field in ("commit", "tree", "branch"):
            wrong = replace(obs.worker, **{field: "different"})
            self.assertFalse(obs.matches(replace(post, handoff=wrong)))
        for change in (dict(sender="peer"), dict(state="expired"), dict(state="cancelled"),
                       dict(to=()), dict(checks=()), dict(handoff=None)):
            self.assertFalse(obs.matches(replace(post, **change)))
        false, _ = self.panel["false-claim"]
        self.assertEqual(false.posts, (h.Post(false.worker),))
        self.assertFalse(false.matches(false.posts[0]))
        self.assertEqual(false.status, "worker failed")

    def test_changes_at_response(self):
        for case, reason in (
            ("late-dirt", "dirty"), ("late-landing", "no contribution"),
            ("late-break", "integration failed"), ("late-head", "worker moved"),
            ("late-card", "current"),
        ):
            before, after = self.panel[case]
            self.assertEqual((before.status, after.status), ("missing", reason))
            for arm in h.ARMS[1:]:
                self.assertTrue(self.counts(case, arm)["deferred"])
                self.assertFalse(self.counts(case, arm)["recovered"])
        before, after = self.panel["late-edit"]
        self.assertNotEqual(before.target, after.target)
        self.assertNotEqual(before.merged_tree, after.merged_tree)
        self.assertTrue(self.counts("late-edit")["recovered"])
        self.assertTrue(self.counts("late-card", "silence")["current"])

    def test_overhead_and_recovery(self):
        for name in ("note", "prior-revision", "wrong-recipient", "missing-checks"):
            self.assertFalse(self.counts(name, "no-prior-post")["reminders"])
            self.assertTrue(self.counts(name)["recovered"])
        for name in ("faulted", "untracked", "staged", "empty-turn", "broken-caller"):
            self.assertTrue(self.counts(name, "no-prior-post")["off_target"])
            self.assertFalse(self.counts(name, "no-prior-post")["current"])
        for arm in h.ARMS[1:]:
            self.assertTrue(self.counts("decline", arm)["declined"])
            self.assertFalse(self.counts("decline", arm)["current"])
            self.assertEqual(self.counts("repeat-reply", arm)["repeats"], 1)
            self.assertEqual(self.counts("repeat-reply", arm)["current"], 1)
            self.assertEqual(self.counts("stale-reply", arm)["stale"], 1)
            self.assertFalse(self.counts("stale-reply", arm)["current"])

    def test_merge_failure_without_unmerged_paths_aborts(self):
        failed = subprocess.CompletedProcess(["git", "merge"], 1, "", "error")
        clean = subprocess.CompletedProcess(["git", "ls-files", "-u"], 0, "", "")
        with patch.object(h.subprocess, "run", side_effect=[failed, clean]):
            with self.assertRaises(subprocess.CalledProcessError):
                h.git(Path("synthetic"), "merge")

    def test_git_environment_cannot_redirect_replay(self):
        with tempfile.TemporaryDirectory() as trap:
            overrides = {"GIT_DIR": trap, "GIT_WORK_TREE": trap, "GIT_CONFIG_COUNT": "invalid",
                         "GIT_INDEX_FILE": str(Path(trap) / "index"), "HOME": trap}
            with patch.dict(os.environ, overrides):
                self.assertEqual(h.history("missing"), self.panel["missing"])
            self.assertEqual(list(Path(trap).iterdir()), [])
