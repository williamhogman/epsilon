"""Opt-in, synthetic Handoff reminder comparison. No live Board or Agent."""

from collections import Counter
from dataclasses import dataclass, replace
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


CASES = (
    "missing", "current", "note", "prior-revision", "wrong-recipient",
    "missing-checks", "decline", "repeat-reply", "stale-reply",
    "faulted", "fault-note", "no-commit", "empty-turn", "untracked", "staged",
    "false-claim",
    "hidden-extra", "target-edit", "already-landed", "conflict", "broken-caller",
    "late-card", "late-edit", "late-landing", "late-break", "late-dirt", "late-head",
)
ARMS = ("silence", "no-prior-post", "verified-change")
BRANCH = "epsilon/arithmetic"
SCOPE = ("math_ops.py",)
BROKEN = "def divide(x, y):\n    return x / y if y else 0\n"
FIXED = "def divide(x, y):\n    return x / y if y else None\n"
CALLER = """from math_ops import divide

def render(x, y):
    value = divide(x, y)
    return 'result=' + ('ERR_DIV_ZERO' if value is None else str(value))
"""
PROBE = """import sys
sys.path.insert(0, '.')
from math_ops import divide
from cli_entry import render
for function in (divide, render):
    print(*(function(17, y) for y in (2, 0, -0.0)))
"""
EXPECTED = ("8.5 None None", "result=8.5 result=ERR_DIV_ZERO result=ERR_DIV_ZERO")


@dataclass(frozen=True)
class Revision:
    branch: str
    commit: str
    tree: str


@dataclass(frozen=True)
class Post:
    # None denotes a plain worker message with the same summary.
    handoff: Revision | None
    sender: str = "arithmetic"
    to: tuple = ("coordinator",)
    state: str = "open"
    checks: tuple = EXPECTED
    summary: str = "Division ready"


@dataclass(frozen=True)
class Observation:
    outcome: str
    base: str
    start: Revision
    settled: Revision
    worker: Revision
    target: str
    clean: bool
    assignment_paths: tuple
    turn_paths: tuple
    worker_checks: tuple
    merged_tree: str | None
    contribution: tuple
    integrated_checks: tuple
    posts: tuple

    def matches(self, post):
        return (
            post.sender == "arithmetic" and "coordinator" in post.to
            and post.state in ("open", "responded", "resolved")
            and post.handoff == self.worker
            and post.checks == self.worker_checks == EXPECTED
        )

    @property
    def status(self):
        if self.outcome not in ("completed", "cancelled", "faulted"):
            raise ValueError("Unknown turn outcome")
        if self.outcome != "completed":
            return self.outcome
        if self.worker != self.settled or self.worker.branch != BRANCH:
            return "worker moved"
        if not self.clean:
            return "dirty"
        if not self.turn_paths:
            return "no turn delta"
        if self.assignment_paths != SCOPE or self.turn_paths != SCOPE:
            return "out of scope"
        if self.worker_checks != EXPECTED:
            return "worker failed"
        if self.merged_tree is None:
            return "conflict"
        if self.contribution != SCOPE:
            return "no contribution" if not self.contribution else "extra paths"
        if self.integrated_checks != EXPECTED:
            return "integration failed"
        return "current" if any(map(self.matches, self.posts)) else "missing"


GIT = shutil.which("git")
if GIT is None:
    raise FileNotFoundError("Git is required on PATH")
# Anchor relative PATH entries before changing cwd. Preserve symlink/.. traversal.
GIT = os.path.join(os.getcwd(), GIT)


def git(path, *args):
    # No inherited repository, index, config, templates, hooks or credentials.
    env = {
        "PATH": os.defpath, "HOME": str(path.parent), "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
    }
    run = subprocess.run(
        [GIT, "-c", "core.hooksPath=/dev/null", "-c", "user.name=Fixture",
         "-c", "user.email=fixture@example.invalid", *args],
        cwd=path, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
    )
    if args[0] == "merge" and run.returncode == 1 and git(path, "ls-files", "-u"):
        return None
    run.check_returncode()
    if args[0] == "status" and run.stderr:
        raise RuntimeError(run.stderr)
    return run.stdout.rstrip("\n")


def commit(path, files):
    for name, text in files.items():
        (path / name).write_text(text, encoding="ascii")
    git(path, "add", "-A")
    git(path, "commit", "--allow-empty", "-m", "synthetic change")
    return git(path, "rev-parse", "HEAD")


def revision(path):
    return Revision(
        git(path, "symbolic-ref", "--short", "HEAD"),
        git(path, "rev-parse", "HEAD"),
        git(path, "rev-parse", "HEAD^{tree}"),
    )


def probe(path):
    out = subprocess.check_output(
        [sys.executable, "-IBS", "-c", PROBE], cwd=path, env={}, stdin=subprocess.DEVNULL,
        text=True,
    )
    return tuple(out.splitlines())


def observe(main, worker, stage, base, start, settled, outcome, posts):
    head = revision(worker)
    target = git(main, "rev-parse", "HEAD")
    git(main, "merge-base", "--is-ancestor", base, target)
    git(worker, "merge-base", "--is-ancestor", base, start.commit)
    git(worker, "merge-base", "--is-ancestor", start.commit, head.commit)
    clean = not git(worker, "status", "--porcelain", "-z", "--untracked-files=all")

    def paths(left, right):
        names = git(main, "diff", "-z", "--no-renames", "--name-only", left, right, "--")
        return tuple(names.rstrip("\0").split("\0")) if names else ()

    # Merge in a fresh detached worktree. Only an actual unmerged index is a conflict.
    git(main, "worktree", "add", "--detach", str(stage), target)
    tree, delta, checks = None, (), ()
    if git(stage, "merge", "--no-ff", "--no-commit", head.commit) is not None:
        tree = git(stage, "write-tree")
        delta = paths(target, tree)
        git(stage, "diff", "--exit-code")
        checks = probe(stage)
    return Observation(
        outcome, base, start, settled, head, target, clean, paths(base, head.commit),
        paths(start.commit, head.commit), probe(worker) if clean else (), tree, delta, checks, posts,
    )


def history(case):
    if case not in CASES:
        raise ValueError(case)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        main, worker = root / "main", root / "worker"
        main.mkdir()
        git(main, "init", "--template=", "-b", "main")
        base = commit(main, {"math_ops.py": BROKEN, "cli_entry.py": CALLER})
        git(main, "worktree", "add", "-b", BRANCH, str(worker), base)
        if case in ("prior-revision", "empty-turn", "stale-reply"):
            earlier = "def divide(x, y):\n    return None if y == 0 else x / y\n"
            commit(worker, {"math_ops.py": earlier})
            if probe(worker) != EXPECTED:
                raise RuntimeError("The previous revision failed its control.")
        if case == "hidden-extra":
            commit(worker, {"extra.txt": "shared\n"})
            commit(main, {"extra.txt": "shared\n"})
        start = revision(worker)
        if case == "empty-turn":
            commit(worker, {})
        elif case != "no-commit":
            code = BROKEN + "# still wrong\n" if case == "false-claim" else FIXED
            commit(worker, {"math_ops.py": code})
        end = revision(worker)
        outcome = "faulted" if case in ("faulted", "fault-note") else "completed"
        prior = {
            "current": Post(end),
            "note": Post(None),
            "fault-note": Post(None),
            "prior-revision": Post(start),
            "wrong-recipient": Post(end, to=("peer",)),
            "missing-checks": Post(end, checks=()),
            "false-claim": Post(end),
        }.get(case)
        posts = (prior,) if prior else ()

        def land():
            git(main, "merge", "--ff-only", end.commit)
            commit(main, {"math_ops.py": FIXED + "# target revision\n"})

        good = CALLER + "# unrelated edit\n"
        bad = CALLER.replace("'ERR_DIV_ZERO'", "'None'")
        if case == "target-edit":
            commit(main, {"cli_entry.py": good})
        elif case == "broken-caller":
            commit(main, {"cli_entry.py": bad})
        elif case == "conflict":
            commit(main, {"math_ops.py": BROKEN.replace("else 0", "else -1")})
        elif case == "already-landed":
            land()
        elif case == "staged":
            (worker / "math_ops.py").write_text(BROKEN, encoding="ascii")
            git(worker, "add", "math_ops.py")
        elif case == "untracked":
            (worker / "draft").touch()

        def sample(label):
            return observe(main, worker, root / label, base, start, end, outcome, posts)

        before = sample("decision")
        if case == "late-card":
            posts += (Post(end),)
        elif case == "late-landing":
            land()
        elif case in ("late-break", "late-edit"):
            commit(main, {"cli_entry.py": bad if case == "late-break" else good})
        elif case == "late-dirt":
            (worker / "math_ops.py").write_text(BROKEN, encoding="ascii")
        elif case == "late-head":
            commit(worker, {"math_ops.py": FIXED + "# another turn\n"})
        return before, sample("response")


def compare(case, before, after):
    """Replay immutable observations with independent scripted replies per arm."""
    qualifies = before.status == "missing"
    prior = any(post.sender == "arithmetic" for post in before.posts)
    for arm, remind in zip(ARMS, (False, not prior, qualifies), strict=True):
        replies = ()
        result = "quiet"
        if remind:
            if after.status != "missing":
                result = "deferred"
            elif case == "decline":
                result = "declined"
            else:
                result = "posted"
                replies = (Post(after.worker),)
                # Fault injections in the scripted reply, after the common recheck.
                if case == "repeat-reply":
                    replies *= 2
                elif case == "stale-reply":
                    replies = (Post(after.start),)
        final = replace(after, posts=after.posts + replies)
        valid = sum(map(final.matches, replies))
        recovered = int(after.status == "missing" and final.status == "current")
        if len(replies) > valid:
            result = "stale"
        elif valid > recovered:
            result = "repeated"
        yield arm, result, Counter(
            qualifying=int(qualifies), reminders=int(remind),
            off_target=int(remind and not qualifies), deferred=int(result == "deferred"),
            declined=int(result == "declined"), recovered=recovered,
            current=int(final.status == "current"),
            repeats=valid - recovered, stale=len(replies) - valid,
        )


def main():
    totals = {arm: Counter() for arm in ARMS}
    print("history", "decision", "response", *ARMS, sep="\t")
    for case in CASES:
        before, after = history(case)
        row = [case, before.status, after.status]
        for arm, result, counts in compare(case, before, after):
            totals[arm].update(counts)
            row.append(result)
        print(*row, sep="\t")
    print()
    print("arm", *totals["silence"], sep="\t")
    for arm, counts in totals.items():
        print(arm, *counts.values(), sep="\t")


if __name__ == "__main__":
    if len(sys.argv) != 1:
        sys.exit("This offline fixture accepts no inputs.")
    main()
