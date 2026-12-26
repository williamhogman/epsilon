"""Offline Session tree and Git history controls for safe renewal (ADR 0004, [D35])."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fixture import _git, init_seed_repo, inspect_git_workspace, project_compacted_context
from policy import ReasonCode, evaluate_renewal
from test_safe_renewal import make_clean_state, make_opt_in_policy


class ActiveContextTest(unittest.TestCase):
    root = {"kind": "session_meta", "id": "root", "parent_id": None}
    work = {"kind": "turn", "id": "work", "parent_id": "root"}
    check = {"kind": "turn", "id": "check", "parent_id": "work"}
    other = {"kind": "turn", "id": "other", "parent_id": "work"}
    compaction = {
        "kind": "compaction", "id": "summary", "parent_id": "check",
        "replaces_through_id": "work", "summary": "work complete",
    }

    def assert_projection(self, rows, expected):
        before = copy.deepcopy(rows)
        self.assertEqual([e["id"] for e in project_compacted_context(rows)], expected)
        self.assertEqual(rows, before)

    def test_rust_whitespace_rules_preserve_exact_ids_and_references(self):
        rows = [
            dict(self.root, id="\x1c"),
            dict(self.work, id="\x1d", parent_id="\x1c"),
            dict(kind="branch_summary", id="\x1e", parent_id="\x1d", abandoned_head_id="\x1c"),
            dict(self.compaction, id="\x1f", parent_id="\x1e", replaces_through_id="\x1c"),
        ]
        self.assert_projection(rows, ["\x1f", "\x1d", "\x1e"])
        rows.append({"type": "branch_head", "head_id": "\x1d"})
        self.assert_projection(rows, ["\x1c", "\x1d"])
        self.assert_projection([dict(self.root, id=" \x1c\u2003")], [" \x1c\u2003"])
        for blank in ("", " \t\r\n", "\u0085\u00a0\u2003\u2028\u3000"):
            with self.subTest(blank=blank), self.assertRaises(ValueError):
                project_compacted_context([dict(self.root, id=blank)])

    def test_only_the_active_path_contributes_to_context(self):
        rows = [self.root, self.work, self.other, self.check, self.compaction]
        self.assert_projection([], [])
        self.assert_projection(rows[:-1], ["root", "work", "check"])
        self.assert_projection(rows, ["summary", "check"])
        rows.append({"type": "branch_head", "head_id": "other"})
        self.assert_projection(rows, ["root", "work", "other"])
        rows.append({"kind": "turn", "id": "after", "parent_id": "summary"})
        self.assert_projection(rows, ["summary", "check", "after"])

    def test_latest_active_cut_can_leave_an_earlier_compaction_in_context(self):
        rows = [self.root, self.work, self.check, self.compaction]
        rows.append(dict(
            self.compaction, id="latest", parent_id="summary", replaces_through_id="check"
        ))
        self.assert_projection(rows, ["latest", "summary"])
        self.assert_projection(rows + [self.other], ["root", "work", "other"])

    def test_invalid_cut_is_rejected_even_on_an_inactive_branch(self):
        rows = [self.root, self.work, self.other, self.check]
        for cut in (None, [], "missing", "other", "summary", "later"):
            with self.subTest(cut=cut), self.assertRaises(ValueError):
                project_compacted_context(rows + [
                    dict(self.compaction, replaces_through_id=cut),
                    dict(self.other, id="later"),
                ])

    def test_reject_invalid_append_and_selection(self):
        for entry in (
            dict(self.work, id="  "), dict(self.work, id="root"),
            dict(self.work, parent_id=None), dict(self.work, parent_id="work"),
            dict(self.work, parent_id="missing"),
            dict(self.work, kind="branch_summary", abandoned_head_id="missing"),
            {"type": "branch_head", "head_id": "missing"},
            {"type": "branch_head", "head_id": "root", "extra": True},
        ):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                project_compacted_context([self.root, entry])


class GitHistoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.origin, self.worker, self.base = init_seed_repo(Path(tmp.name))
        # The serialized base must survive moving the ref used at capture.
        self.snapshot = json.loads(json.dumps(inspect_git_workspace(self.worker, base_ref="HEAD")))
        self.assertEqual(self.snapshot["base_commit"], self.base)
        self.assertIs(self.snapshot["unmerged_commits"], False)

    def evaluate(self, workspace):
        state = make_clean_state(workspace=workspace)
        before = copy.deepcopy(state)
        decision = evaluate_renewal(state, make_opt_in_policy())
        self.assertEqual(state, before)
        self.assertTrue(decision.preserve_session_tree and decision.preserve_worktree)
        self.assertEqual(decision.allow, not decision.reasons)
        return decision

    def test_relative_and_symlink_paths_stay_bound_to_the_captured_checkout(self):
        alias = self.worker.parent / "alias"
        alias.symlink_to(self.worker, target_is_directory=True)
        previous = Path.cwd()
        try:
            os.chdir(self.worker)
            relative = inspect_git_workspace(Path("."), base_ref="main")
            linked = inspect_git_workspace(alias, base_ref="main")
            self.assertEqual(relative["repo_path"], str(self.worker.resolve()))
            self.assertEqual(relative, linked)
            os.chdir(self.origin)
            alias.unlink()
            alias.symlink_to(self.origin, target_is_directory=True)
            _git(self.worker, ["commit", "--allow-empty", "-m", "worker change"])
            (self.worker / "draft").write_bytes(b"keep")
            expected = (ReasonCode.WORKSPACE_UNTRACKED_FILES, ReasonCode.WORKSPACE_UNMERGED_COMMITS)
            self.assertEqual(self.evaluate(json.loads(json.dumps(linked))).reasons, expected)
            for path in (".", str(alias), str(self.worker / "missing")):
                with self.subTest(path=path):
                    decision = self.evaluate(dict(relative, repo_path=path))
                    self.assertEqual(decision.reasons, (ReasonCode.MALFORMED_STATE,))
        finally:
            os.chdir(previous)

    def test_history_overrides_cannot_hide_work_or_validate_a_sibling_proof(self):
        _git(self.origin, ["commit", "--allow-empty", "-m", "base"])
        snapshot = inspect_git_workspace(self.worker, base_ref="main")
        base = snapshot["base_commit"]
        _git(self.worker, ["commit", "--allow-empty", "-m", "worker"])
        head = _git(self.worker, ["rev-parse", "HEAD"])
        proof = {"kind": "clean_commit", "ref": base, "verified": True}
        _git(self.origin, ["config", "advice.graftFileDeprecated", "false"])
        graft = self.origin / ".git/info/grafts"
        graft.parent.mkdir(exist_ok=True)
        graft.write_text(f"{base} {head}\n", encoding="ascii")
        overrides = {
            "GIT_GRAFT_FILE": str(graft), "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.commitGraph", "GIT_CONFIG_VALUE_0": "true",
        }
        with patch.dict(os.environ, overrides):
            for source in ("graft", "replacement"):
                with self.subTest(source=source):
                    if source == "replacement":
                        graft.unlink()
                        fake = _git(self.worker, [
                            "commit-tree", "HEAD^{tree}", "-p", head, "-m", "false ancestry",
                        ])
                        _git(self.worker, ["update-ref", f"refs/replace/{base}", fake])
                    self.assertEqual(_git(self.worker, ["config", "--get", "core.commitGraph"]), "false")
                    self.assertTrue(inspect_git_workspace(self.worker, base_ref=base)["unmerged_commits"])
                    unmerged = ReasonCode.WORKSPACE_UNMERGED_COMMITS
                    self.assertEqual(self.evaluate(snapshot).reasons, (unmerged,))
                    claimed = dict(snapshot, unmerged_commits=True, preservation_proof=proof)
                    self.assertEqual(self.evaluate(claimed).reasons, (
                        ReasonCode.PRESERVATION_PROOF_UNVERIFIED, unmerged,
                    ))

    def test_clean_advances_require_proof_covering_the_current_head(self):
        app = self.worker / "app.py"
        original = app.read_bytes()
        index = self.worker / _git(self.worker, ["rev-parse", "--git-path", "index"])
        for change, content in (("empty", original), ("edit", b"edited\n"), ("revert", original)):
            with self.subTest(change=change):
                app.write_bytes(content)
                _git(self.worker, ["commit", "--allow-empty", "-am", change])
                head = _git(self.worker, ["rev-parse", "HEAD"])
                self.assertNotEqual(head, self.base)
                self.assertEqual(_git(self.worker, ["status", "--porcelain"]), "")
                before = index.read_bytes()
                unmerged = ReasonCode.WORKSPACE_UNMERGED_COMMITS
                self.assertEqual(self.evaluate(self.snapshot).reasons, (unmerged,))
                proof = {"kind": "clean_commit", "ref": self.base, "verified": True}
                stale = self.evaluate(dict(self.snapshot, preservation_proof=proof))
                self.assertEqual(stale.reasons, (ReasonCode.PRESERVATION_PROOF_UNVERIFIED, unmerged))
                proof["ref"] = head
                self.assertTrue(self.evaluate(dict(self.snapshot, preservation_proof=proof)).allow)
                fresh = inspect_git_workspace(self.worker, base_ref="HEAD")
                self.assertTrue(self.evaluate(fresh).allow)
                self.assertEqual(index.read_bytes(), before)
                self.assertEqual(app.read_bytes(), content)
                self.assertEqual(_git(self.worker, ["rev-parse", "HEAD"]), head)

    def test_preserve_reported_risk_and_legacy_behavior(self):
        reported = dict(self.snapshot, unmerged_commits=True)
        self.assertEqual(self.evaluate(reported).reasons, (ReasonCode.WORKSPACE_UNMERGED_COMMITS,))
        legacy = self.snapshot.copy()
        del legacy["base_commit"]
        _git(self.worker, ["commit", "--allow-empty", "-m", "unseen by legacy snapshot"])
        self.assertTrue(self.evaluate(legacy).allow)
        self.assertTrue(self.evaluate(dict(legacy, repo_path=None)).allow)

    def test_invalid_present_base_never_falls_back_to_legacy_or_proof(self):
        proof = {"kind": "clean_commit", "ref": self.base, "verified": True}
        tree = _git(self.worker, ["rev-parse", "HEAD^{tree}"])
        for base in (None, False, [], "", "HEAD", self.base[:-1], "0" * len(self.base), tree):
            with self.subTest(base=base):
                workspace = dict(
                    self.snapshot, base_commit=base, preservation_proof=proof, unmerged_commits=True
                )
                self.assertEqual(self.evaluate(workspace).reasons, (ReasonCode.MALFORMED_STATE,))
        no_repo = dict(self.snapshot, repo_path=None)
        self.assertEqual(self.evaluate(no_repo).reasons, (ReasonCode.MALFORMED_STATE,))
