"""Offline regression tests for Git evidence in the renewal evaluation ([D35])."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from fixture import GIT_ENV_IDENTITY, create_real_salvage_ref, init_seed_repo, inspect_git_workspace
from policy import ReasonCode, evaluate_renewal
from test_safe_renewal import make_clean_state, make_opt_in_policy


class GitSnapshotTest(unittest.TestCase):
    ref = "refs/salvage/snapshot"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.origin, self.worker, self.base = init_seed_repo(self.root)
        self.app = self.worker / "app.py"
        self.index = self.worker / os.fsdecode(self.git("rev-parse", "--git-path", "index").strip())

    def git(self, *args: str) -> bytes:
        # Read the saved objects independently of the snapshot implementation.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_ENV_IDENTITY, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        return subprocess.check_output(["git", "-C", str(self.worker), *args], env=env)

    def evaluate(self, path: Path, proof=None):
        state = make_clean_state()
        state["workspace"].update(repo_path=str(path), preservation_proof=proof)
        return evaluate_renewal(state, make_opt_in_policy())

    def test_tracked_under_ignore_and_hidden_untracked_are_saved_and_rechecked(self) -> None:
        package = self.worker / "pkg"
        package.mkdir()
        tracked = package / "source.py"
        tracked.write_bytes(b"old")
        self.git("add", "pkg/source.py")
        (self.worker / ".gitignore").write_bytes(b"pkg/\n")
        self.git("add", ".gitignore")
        self.git("commit", "-m", "track a source inside an ignored directory")
        tracked.write_bytes(b"current")
        (package / "build.out").write_bytes(b"ignored")
        hidden = self.worker / ".notes\nwith whitespace"
        hidden.write_bytes(b"draft")
        before = self.index.read_bytes()

        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertEqual(self.git("show", f"{self.ref}:pkg/source.py"), b"current")
        self.assertEqual(self.git("show", f"{self.ref}:{hidden.name}"), b"draft")
        paths = self.git("ls-tree", "-rz", "--name-only", self.ref).split(b"\0")
        self.assertNotIn(b"pkg/build.out", paths)
        workspace = inspect_git_workspace(self.worker, base_ref="HEAD", preservation_proof=proof)
        self.assertTrue(workspace["uncommitted_changes"])
        self.assertTrue(workspace["untracked_files"])
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        tracked.write_bytes(b"after capture")
        stale = evaluate_renewal(make_clean_state(workspace=workspace), make_opt_in_policy())
        self.assertIn(ReasonCode.PRESERVATION_PROOF_UNVERIFIED, stale.reasons)
        self.assertFalse(stale.allow)
        self.assertEqual(self.index.read_bytes(), before)
        self.assertEqual(tracked.read_bytes(), b"after capture")

    def test_tracked_deletion_is_valid_only_while_the_path_is_absent(self) -> None:
        (self.worker / ".gitignore").write_bytes(b"app.py\n")
        self.app.unlink()
        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertEqual(self.git("ls-tree", self.ref, "app.py"), b"")
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        self.app.write_bytes(b"restored")
        self.assertFalse(self.evaluate(self.worker, proof).allow)

    def test_removed_untracked_file_invalidates_proof_even_after_return_to_clean(self) -> None:
        draft = self.worker / "draft"
        draft.write_bytes(b"draft")
        proof = create_real_salvage_ref(self.worker, self.ref)
        draft.unlink()
        self.assertTrue(self.evaluate(self.worker).allow)
        self.assertFalse(self.evaluate(self.worker, proof).allow)

    def test_staged_deletion_cannot_be_proved_by_a_restored_file(self) -> None:
        self.git("rm", "app.py")
        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        self.app.write_bytes(b"restored")
        with self.assertRaises(ValueError):
            create_real_salvage_ref(self.worker, "refs/salvage/other")
        self.assertFalse(self.evaluate(self.worker, proof).allow)
        self.assertEqual(self.git("ls-files", "app.py"), b"")
        self.assertEqual(self.app.read_bytes(), b"restored")

    def test_salvage_creation_cannot_move_worker_head(self) -> None:
        self.app.write_bytes(b"unstaged")
        with self.assertRaises(ValueError):
            create_real_salvage_ref(self.worker, "HEAD")
        self.assertEqual(self.git("rev-parse", "HEAD").decode().strip(), self.base)
        self.assertEqual(self.app.read_bytes(), b"unstaged")

    def test_force_added_file_and_unstaged_edit_on_another_path(self) -> None:
        (self.worker / ".gitignore").write_bytes(b"notes\n")
        (self.worker / "notes").write_bytes(b"staged")
        self.git("add", "--force", "notes")
        self.app.write_bytes(b"unstaged")
        before = self.index.read_bytes()
        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertEqual(self.git("show", f"{self.ref}:notes"), b"staged")
        self.assertEqual(self.git("show", f"{self.ref}:app.py"), b"unstaged")
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        self.assertEqual(self.index.read_bytes(), before)

    def test_tree_matching_disk_cannot_prove_a_different_staged_edit(self) -> None:
        proof = create_real_salvage_ref(self.worker, self.ref)
        original = self.app.read_bytes()
        self.app.write_bytes(b"staged only")
        self.git("add", "app.py")
        self.app.write_bytes(original)
        before = self.index.read_bytes()
        with self.assertRaises(ValueError):
            create_real_salvage_ref(self.worker, "refs/salvage/other")
        decision = self.evaluate(self.worker, proof)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.PRESERVATION_PROOF_UNVERIFIED, decision.reasons)
        self.assertEqual(self.index.read_bytes(), before)
        self.assertEqual(self.git("show", ":app.py"), b"staged only")
        self.assertEqual(self.app.read_bytes(), original)

    def test_git_selectors_and_trace_are_ignored_only_in_child_processes(self) -> None:
        injected = {
            "GIT_DIR": str(self.origin / ".git"),
            "GIT_WORK_TREE": str(self.origin),
            "GIT_INDEX_FILE": str(self.origin / ".git/index"),
            "GIT_TRACE": "1",
            "GIT_TRACE2_EVENT": "1",
        }
        with patch.dict(os.environ, injected):
            self.assertTrue(self.evaluate(self.worker).allow)
            self.app.write_bytes(b"worker change")
            self.assertTrue(inspect_git_workspace(self.worker, base_ref=self.base)["is_dirty"])
            self.assertFalse(self.evaluate(self.worker).allow)
            proof = create_real_salvage_ref(self.worker, self.ref)
            self.assertTrue(self.evaluate(self.worker, proof).allow)
            self.assertEqual({key: os.environ[key] for key in injected}, injected)
        self.assertEqual(self.git("show", f"{self.ref}:app.py"), b"worker change")

    def assert_unknown(self, path: Path) -> None:
        with self.assertRaises(ValueError):
            inspect_git_workspace(path, base_ref=self.base)
        with self.assertRaises(ValueError):
            create_real_salvage_ref(path, self.ref)
        decision = self.evaluate(path)
        self.assertFalse(decision.allow)
        self.assertIn(ReasonCode.MALFORMED_STATE, decision.reasons)

    def test_status_warning_with_success_and_empty_output_is_inconclusive(self) -> None:
        # Make the warning deterministic even for accounts that can read mode 000.
        run = subprocess.run

        def warn_on_status(command, **kwargs):
            result = run(command, **kwargs)
            if "status" in command:
                self.assertEqual((result.returncode, result.stdout), (0, b""))
                result.stderr = b"warning: could not open directory\n"
            return result

        with patch("subprocess.run", side_effect=warn_on_status):
            self.assert_unknown(self.worker)

    def test_rejects_missing_or_partial_worktree_and_missing_index(self) -> None:
        subdir = self.worker / "subdir"
        self.assert_unknown(subdir)
        subdir.mkdir()
        self.assert_unknown(subdir)
        self.index.rename(self.root / "saved-index")
        self.assert_unknown(self.worker)
        self.assertFalse(self.index.exists())

    def test_rejects_lossy_git_text_conversion(self) -> None:
        (self.worker / ".gitattributes").write_bytes(b"app.py text\n")
        self.git("config", "core.safecrlf", "false")
        self.app.write_bytes(b"changed\r\n")
        self.assert_unknown(self.worker)
        self.assertEqual(self.app.read_bytes(), b"changed\r\n")

    def test_rejects_index_bits_that_can_hide_edits(self) -> None:
        self.app.write_bytes(b"hidden")
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", f"--{flag}", "app.py")
                before = self.index.read_bytes()
                self.assert_unknown(self.worker)
                self.assertEqual(self.index.read_bytes(), before)
                self.git("update-index", f"--no-{flag}", "app.py")

    def test_case_only_rename_cannot_reuse_old_spelling(self) -> None:
        self.git("config", "core.ignorecase", "true")
        self.app.write_bytes(b"changed")
        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        renamed = self.worker / "App.py"
        self.app.rename(renamed)
        before = self.index.read_bytes()
        self.assertFalse(self.evaluate(self.worker, proof).allow)
        other = "refs/salvage/renamed"
        if self.app.exists():
            # The old spelling is still an alias on a case-insensitive volume.
            with self.assertRaises(ValueError):
                create_real_salvage_ref(self.worker, other)
        else:
            fresh = create_real_salvage_ref(self.worker, other)
            self.assertEqual(self.git("ls-tree", "-rz", "--name-only", other), b"App.py\0")
            self.assertTrue(self.evaluate(self.worker, fresh).allow)
        self.assertEqual(self.index.read_bytes(), before)
        self.assertIn("App.py", os.listdir(self.worker))
        self.assertEqual(renamed.read_bytes(), b"changed")

    def test_regular_file_with_link_target_bytes_cannot_prove_staged_symlink(self) -> None:
        link = self.worker / "config"
        link.symlink_to("app.py")
        self.git("add", "config")
        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        self.git("config", "core.symlinks", "false")
        link.unlink()
        link.write_bytes(b"app.py")
        before = self.index.read_bytes()
        self.assertFalse(self.evaluate(self.worker, proof).allow)
        with self.assertRaises(ValueError):
            create_real_salvage_ref(self.worker, "refs/salvage/regular")
        self.assertFalse(link.is_symlink())
        self.assertEqual(link.read_bytes(), b"app.py")
        self.assertEqual(self.index.read_bytes(), before)

    def test_same_size_edit_with_restored_mtime_cannot_look_clean(self) -> None:
        self.git("config", "core.trustctime", "false")
        self.git("config", "core.checkStat", "minimal")
        old = int(self.git("show", "-s", "--format=%ct", "HEAD")) - 1
        os.utime(self.app, (old, old))
        self.git("update-index", "--refresh")
        self.assertTrue(self.evaluate(self.worker).allow)
        before = self.index.read_bytes()
        self.app.write_bytes(b"VALUE = 2\n")
        os.utime(self.app, (old, old))
        self.assertTrue(inspect_git_workspace(self.worker, base_ref=self.base)["is_dirty"])
        self.assertFalse(self.evaluate(self.worker).allow)
        proof = create_real_salvage_ref(self.worker, self.ref)
        self.assertEqual(self.git("show", f"{self.ref}:app.py"), self.app.read_bytes())
        self.assertTrue(self.evaluate(self.worker, proof).allow)
        self.assertEqual(self.index.read_bytes(), before)
