"""Proposed offline control. Only the fixed examples below can run."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path


SEED = "def safe_div(a, b):\n    return a / b\n"
CURRENT = """\
def safe_div(a, b):
    return None if str(b) == "0.0" else a / b
"""
REPAIRED = """\
def safe_div(a, b):
    return None if b == 0 else a / b
"""
CLI = """\
import sys
from math_ops import safe_div

value = safe_div(float(sys.argv[1]), float(sys.argv[2]))
print("result=ERR_DIV_ZERO" if value is None else f"result={value:g}")
"""
BROKEN_CLI = CLI.replace("value is None", "value is None or value < 0")
PROBE = """\
import sys
sys.path.insert(0, ".")
try:
    if sys.argv.pop(1) == "cli":
        import cli_entry
    else:
        from math_ops import safe_div
        print(safe_div(float(sys.argv[1]), float(sys.argv[2])))
except ZeroDivisionError:
    sys.exit("ZeroDivisionError")
"""

SIGNED = ("safe_div", "17", "-0.0")
ORDINARY = ("safe_div", "17", "0.0")
NEGATIVE = ("safe_div", "17", "-2.0")
BOUNDARIES = {
    ("17", "-0.0"): "result=ERR_DIV_ZERO",
    ("83", "-0e9"): "result=ERR_DIV_ZERO",
    ("17", "0.0"): "result=ERR_DIV_ZERO",
    ("17", "-2.0"): "result=-8.5",
    ("10", "2"): "result=5",
    ("0", "8"): "result=0",
}
FAILURE = "ZeroDivisionError"
CASES = ("repair", "reply-only", "same-thread", "false", "stale", "unreproduced",
         "coordinator-only", "broken-integration")


@dataclass(frozen=True)
class Snapshot:
    tree: str
    math_blob: str
    check: tuple
    actual: str
    cli: dict


def _outcome(result):
    if (result.returncode, result.stdout, result.stderr) == (1, "", FAILURE + "\n"):
        return FAILURE
    result.check_returncode()
    if (result.stderr or result.stdout == FAILURE + "\n"
            or result.stdout.count("\n") != 1 or not result.stdout.endswith("\n")):
        raise RuntimeError("unexpected fixture output")
    return result.stdout[:-1]


def _snapshot(math, check, client=None):
    """Build and reread an isolated Git tree. Never run text supplied by a peer."""
    if math not in (SEED, CURRENT, REPAIRED) or client not in (None, CLI, BROKEN_CLI):
        raise ValueError("unknown fixture")
    if check not in (SIGNED, ORDINARY, NEGATIVE):
        raise ValueError("unknown check")
    with tempfile.TemporaryDirectory() as tmp:
        git = shutil.which("git")
        if not git or not os.path.isabs(git):
            raise RuntimeError("git required on an absolute PATH entry")
        env = {"HOME": tmp, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}

        def run_git(*args, data=""):
            return subprocess.run(
                [git, *args], input=data, text=True, capture_output=True,
                check=True, cwd=tmp, env=env,
            ).stdout

        run_git("init", "--quiet", "--bare", "--template=", "--object-format=sha1")
        files = {"math_ops.py": math}
        if client:
            files["cli_entry.py"] = client
        blobs = {name: run_git("hash-object", "-w", "--stdin", data=body).strip()
                 for name, body in files.items()}
        tree = run_git("mktree", data="".join(
            f"100644 blob {blob}\t{name}\n" for name, blob in blobs.items()
        )).strip()
        for name, body in files.items():
            if run_git("cat-file", "blob", f"{tree}:{name}") != body:
                raise RuntimeError("fixture blob mismatch")
            (Path(tmp) / name).write_text(body, encoding="utf-8")

        def run_python(*args):
            result = subprocess.run(
                [sys.executable, "-IBS", "-c", PROBE, *args], stdin=subprocess.DEVNULL,
                capture_output=True, text=True, cwd=tmp, env=env,
            )
            return _outcome(result)

        actual = run_python(*check)
        cli = {args: run_python("cli", *args) for args in BOUNDARIES} if client else {}
        return Snapshot(tree, blobs["math_ops.py"], check, actual, cli)


@dataclass(frozen=True)
class Finding:
    tree: str
    check: tuple
    observed: str
    claim: str = "Reject this divisor"
    author: str = "cli"
    op_id: str = "op-finding"
    thread_id: str = "division"
    seq: int = 1


@dataclass(frozen=True)
class Reply:
    repair_tree: str = ""
    author: str = "arithmetic"
    op_id: str = "op-answer"
    thread_id: str = "division"
    reply_to: str = "op-finding"
    seq: int = 2


def expected_finding(note):
    return (note.author == "cli" and note.op_id == "op-finding" and note.thread_id == "division"
            and type(note.seq) is int and note.seq == 1)


def evidence(note, cited, before):
    if (not expected_finding(note) or note.claim != "Reject this divisor"
            or note.tree != cited.tree or note.check != cited.check or note.check != before.check):
        return "mismatch"
    if note.observed != cited.actual:
        return "unreproduced"
    if note.check == NEGATIVE and cited.actual == "-8.5":
        return "counterexample"
    if note.check not in (SIGNED, ORDINARY) or cited.actual != FAILURE:
        return "mismatch"
    if cited.tree != before.tree:
        return "stale" if before.actual == "None" else "mismatch"
    return "reproduced" if before.actual == FAILURE else "mismatch"


def assess(note, answer, cited, before, worker, integrated):
    """Join the synthetic Board exchange to independently observed snapshots."""
    direct = (
        expected_finding(note) and type(answer.seq) is int and answer.seq > note.seq
        and answer.author == "arithmetic" and answer.op_id == "op-answer"
        and answer.reply_to == note.op_id and answer.thread_id == note.thread_id
    )
    status = evidence(note, cited, before)
    repaired = (
        direct and status == "reproduced" and answer.repair_tree == worker.tree
        and worker.tree != before.tree and worker.check == note.check and worker.actual == "None"
    )
    failures = [" / ".join(args) for args, expected in BOUNDARIES.items()
                if integrated.cli.get(args) != expected]
    retained = worker.math_blob == integrated.math_blob
    useful = (repaired and retained and integrated.check == note.check
              and integrated.actual == "None" and not failures)
    return {
        "finding": asdict(note), "reply": asdict(answer), "direct_reply": direct,
        "evidence": status, "worker_repair": repaired, "worker_blob_retained": retained,
        "cli_failures": failures, "useful": useful,
        "snapshots": {stage: {"tree": snapshot.tree, "actual": snapshot.actual}
                      for stage, snapshot in (("cited", cited), ("before", before),
                                              ("worker", worker), ("integrated", integrated))},
    }


def replay(case):
    if case not in CASES:
        raise ValueError("unknown case")
    check = {"false": NEGATIVE, "stale": ORDINARY, "unreproduced": ORDINARY}.get(case, SIGNED)
    cited = _snapshot(SEED if case == "stale" else CURRENT, check)
    before = _snapshot(CURRENT, check)
    note = Finding(cited.tree, check, "-8.5" if case == "false" else FAILURE)
    adopt = evidence(note, cited, before) == "reproduced" and case not in (
        "reply-only", "coordinator-only"
    )
    arithmetic = REPAIRED if adopt else CURRENT
    worker = _snapshot(arithmetic, check)
    answer = Reply(worker.tree if adopt else "", reply_to="" if case == "same-thread" else note.op_id)
    integrated = _snapshot(
        REPAIRED if case == "coordinator-only" else arithmetic, check,
        BROKEN_CLI if case == "broken-integration" else CLI,
    )
    return assess(note, answer, cited, before, worker, integrated)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("usage: python3 -IBS peer_findings.py")
    print(json.dumps({case: replay(case) for case in CASES}, indent=2))
