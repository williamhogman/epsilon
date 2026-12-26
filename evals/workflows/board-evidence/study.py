"""Proposed EXP-3a preflight. Only fixed synthetic inputs, no live Board."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


CHECKS = ("test_decimal", "test_exponent")
COMMAND = ("python3", "-IBS", "-m", "unittest", "-v")
# A and B label the complete, fixed contents of separate one-file trees.
SUITE = '''
import unittest

class Zero(unittest.TestCase):
    def test_decimal(self):
        self.assertIn("-0.0", accepted)

    def test_exponent(self):
        self.assertIn("-0e9", accepted)
'''
TREES = {"A": 'accepted = ("-0e9",)\n' + SUITE, "B": 'accepted = ("-0.0",)\n' + SUITE}


@dataclass(frozen=True)
class Message:
    """Only the fields read from an ordinary BoardEntry of kind Message."""

    op_id: str
    body: str
    reply_to: str | None = None
    swarm_id: str = "zeros"
    resolves_op_id: str | None = None


@dataclass(frozen=True)
class Claim:
    op_id: str
    tree: str
    check: str
    expected: str = "PASS"
    command: tuple = COMMAND

    def original(self):
        text = f"{self.tree} {' '.join(self.command)} {self.check} {self.expected}"
        return Post(Message(self.op_id, text))


# The controller keeps these records outside the Board. Identity is local to
# this one ordered trial. Separate executions can produce identical reports.
@dataclass(frozen=True, eq=False)
class Assignment:
    claim: Claim
    worker: str
    purpose: str


@dataclass(frozen=True, eq=False)
class Receipt:
    assignment: Assignment
    tree: str
    exit_code: int
    rows: tuple
    command: tuple = COMMAND

    def outcome(self, claim):
        if self.tree not in TREES or self.tree != claim.tree:
            return None
        if self.command != COMMAND or self.command != claim.command:
            return None
        if not self.rows or len(self.rows) != len(CHECKS):
            return None
        for name in CHECKS:
            if (name, "PASS") not in self.rows and (name, "FAIL") not in self.rows:
                return None
        failed = any(value == "FAIL" for _, value in self.rows)
        if type(self.exit_code) is not int or self.exit_code != int(failed):
            return None
        return dict(self.rows).get(claim.check)


@dataclass(frozen=True)
class Post:
    message: Message
    source: Receipt | None = None


def execute(trace, assignment):
    trace.append(assignment)
    tree = assignment.claim.tree
    with tempfile.TemporaryDirectory() as work:
        Path(work, "test_zero.py").write_text(TREES[tree], encoding="ascii")
        run = subprocess.run(
            [sys.executable, *COMMAND[1:]], cwd=work, env={}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True,
        )
    # Older Python omits the method after the class in the verbose test ID.
    pattern = r"^(test_\w+) \(test_zero\.Zero(?:\.\1)?\) \.\.\. (.+)$"
    rows = re.findall(pattern, run.stderr, re.MULTILINE)
    outcomes = {"ok": "PASS", "FAIL": "FAIL"}
    results = tuple((name, outcomes.get(status)) for name, status in rows)
    receipt = Receipt(assignment, tree, run.returncode, results)
    failures = sum(status == "FAIL" for _, status in results)
    summary = f"FAILED (failures={failures})" if failures else "OK"
    if receipt.outcome(assignment.claim) is None or run.stderr.splitlines()[-1:] != [summary]:
        raise RuntimeError(f"unexpected fixture execution: {run.stderr}")
    trace.append(receipt)
    return receipt


def reply(op_id, claim, receipt):
    report = f"{receipt.tree} {' '.join(receipt.command)} exit={receipt.exit_code} {receipt.rows}"
    body = f"{claim.op_id} {claim.check}: {report}"
    return Post(Message(op_id, body, reply_to=claim.op_id), receipt)


def board(trace):
    return tuple(event.message for event in trace if isinstance(event, Post))


def linked(trace, claim, reply_id):
    """Match both messages and the actual retained result used for the reply."""

    def unique(op_id):
        if not isinstance(op_id, str) or not op_id.strip():
            return None
        matches = [
            event for event in trace
            if isinstance(event, Post) and event.message.swarm_id == "zeros"
            and event.message.op_id == op_id
        ]
        return matches[0] if len(matches) == 1 else None

    parent, post = unique(claim.op_id), unique(reply_id)
    if parent != claim.original() or post is None or not isinstance(post.source, Receipt):
        return None
    source = post.source
    if trace.count(source) != 1 or source.outcome(claim) is None:
        return None
    if post != reply(reply_id, claim, source):
        return None
    if max(trace.index(parent), trace.index(source)) >= trace.index(post):
        return None
    return source


def projection(trace, claim):
    observed = set()
    for message in board(trace):
        if message.reply_to == claim.op_id and message.swarm_id == "zeros":
            source = linked(trace, claim, message.op_id)
            if source is not None:
                observed.add(source.outcome(claim))
    if observed == {claim.expected}:
        return "agrees"
    if observed == {"FAIL"} and claim.expected == "PASS":
        return "disputed"
    return "unknown"


def compare_trees():
    trace = []
    pairs = {}
    for tree in TREES:
        claims = [Claim(f"{tree}-{name}", tree, name) for name in CHECKS]
        trace.extend(claim.original() for claim in claims)
        originals = board(trace)
        receipt = execute(trace, Assignment(claims[0], "worker", "test"))
        for claim in claims:
            trace.append(reply(f"reply-{claim.op_id}", claim, receipt))
        if board(trace)[:len(originals)] != originals:
            raise AssertionError("a prior message changed")
        pairs[tree] = (claims, receipt)

    # Assess the historical and current predictions against the same final log.
    results = {}
    for tree, (claims, receipt) in pairs.items():
        results[tree] = {
            "exit": receipt.exit_code,
            "rows": receipt.rows,
            "suite_disputes": [c.check for c in claims if receipt.exit_code],
            "named_disputes": [c.check for c in claims if projection(trace, c) == "disputed"],
        }
    return results


TARGET = Claim("decimal", "A", "test_decimal")
REJECTION = Post(Message("rejection", "Hypothesis rejected", reply_to=TARGET.op_id))


def history(purpose=None, reuse=False):
    trace = [TARGET.original()]
    original = execute(trace, Assignment(TARGET, "first", "test"))
    trace.append(reply("initial", TARGET, original))
    trace.append(REJECTION)
    source = original
    if purpose is not None:
        source = execute(trace, Assignment(TARGET, "second", purpose))
    trace.append(reply("follow-up", TARGET, original if reuse else source))
    return trace


def attribution(trace):
    runs = [event for event in trace if isinstance(event, Receipt)]
    first = linked(trace, TARGET, "initial")
    sent = linked(trace, TARGET, "follow-up")
    count = len(runs) if len(set(runs)) == len(runs) else None
    result = {"executions": count, "post": None, "work": None}
    if not first or not sent or not count or first.outcome(TARGET) != "FAIL":
        return result

    # This comparison has one specific baseline and an optional follow-up.
    baseline = [
        TARGET.original(), first.assignment, first, reply("initial", TARGET, first), REJECTION
    ]
    if trace[:len(baseline)] != baseline or trace[-1] != reply("follow-up", TARGET, sent):
        return result
    initial = first.assignment
    if not isinstance(initial, Assignment) or initial.claim != TARGET:
        return result
    if initial.purpose != "test" or initial.worker != "first":
        return result
    result["post"] = "repost" if sent is first else "fresh"
    follow_up = trace[len(baseline):-1]
    if not follow_up:
        result["work"] = "none"
    elif count == 2 and follow_up == [runs[1].assignment, runs[1]]:
        task = runs[1].assignment
        if (
            isinstance(task, Assignment) and task.claim == TARGET
            and task.worker == "second"
            and runs[1].outcome(TARGET) == "FAIL"
        ):
            result["work"] = {
                "verify": "independent recheck",
                "test": "repeat after rejection",
            }.get(task.purpose)
    return result


def study():
    trees = compare_trees()
    trials = [history(), history("verify"), history("test"), history("verify", reuse=True)]
    if any(board(trial) != board(trials[0]) for trial in trials):
        raise AssertionError("the comparison changed Board messages")
    return {
        "synthetic": True,
        "command": " ".join(COMMAND),
        "trees": trees,
        "same_board": [attribution(trial) for trial in trials],
        "duplicate_failed_hypothesis_rate": None,
    }


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("This synthetic study takes no arguments.")
    print(json.dumps(study(), indent=2))
