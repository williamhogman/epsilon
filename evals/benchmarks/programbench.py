"""Admit complete ProgramBench evidence before invoking the selected upstream scorer."""

from __future__ import annotations

import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from evals.experiments.controls import (
    PROGRAMBENCH_PROSPECTIVE_SHA,
    PROGRAMBENCH_REPLICATION_SHA,
)

from ._json import decode, require

PINS = {"prospective": PROGRAMBENCH_PROSPECTIVE_SHA, "replication": PROGRAMBENCH_REPLICATION_SHA}
TASKS = "src/programbench/data/tasks"


def _names(values, label):
    require(isinstance(values, list) and values, f"missing {label}")
    require(all(isinstance(v, str) and v and v == v.strip() for v in values), f"invalid {label}")
    require(len(set(values)) == len(values), f"duplicate {label}")
    return set(values)


def _active(branches):
    require(isinstance(branches, dict), "missing pinned branches")
    return {name for name, info in branches.items() if not info.get("ignored")}


def validate_eval(data: dict, branches: dict) -> None:
    """Check row coverage only. score_run also verifies the retained JUnit evidence."""
    require(isinstance(data, dict), "expected an evaluation object")
    active = _active(branches)
    require(
        _names(data.get("test_branches"), "evaluation branches") == active,
        "evaluation branches differ from pinned active branches",
    )
    require(data.get("test_branch_errors", {}) == {}, "branch errors")
    rows = data.get("test_results")
    require(isinstance(rows, list) and rows, "missing results")
    ignored = {
        branch: {test["name"] for test in branches[branch].get("ignored_tests", [])} for branch in active
    }
    seen = {branch: set() for branch in active}
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("extra"), dict), "invalid result")
        branch, name = row.get("branch"), row.get("name")
        require(isinstance(branch, str) and branch in active, "result outside active branches")
        require(isinstance(name, str) and name and name == name.strip(), "invalid test name")
        require(name not in seen[branch], "duplicate branch/test identity")
        status = row.get("status")
        require(
            status in ("passed", "failure") or (status == "skipped" and name in ignored[branch]),
            "test did not complete",
        )
        seen[branch].add(name)

    for record in [data, *(row["extra"] for row in rows)]:
        for key in ("error_code", "error_details"):
            require(record.get(key) in (None, ""), f"evaluation contains {key}")

    # The guide scorer includes unlisted rows. Pass them through unchanged, but
    # never let them stand in for tests from the pinned task.
    has_active = False
    for branch in active:
        info = branches[branch]
        listed = _names(info.get("tests"), f"pinned tests on {branch}")
        required = listed - ignored[branch]
        require(seen[branch] & listed, f"no listed result on {branch}")
        require(required <= seen[branch], f"missing expected tests on {branch}")
        has_active = has_active or bool(required)
    require(has_active, "no active tests to score")


def _archive(checkout, pin, ids, target):
    git = ["git", "--no-replace-objects", "--no-lazy-fetch", "-C", str(checkout)]
    head = subprocess.check_output([*git, "rev-parse", "--verify", "HEAD"], text=True).strip()
    require(head == pin, "wrong evaluator checkout")
    # Read committed blobs directly. Checkout attributes, dirty files and cached
    # bytecode must not decide which metadata or scorer we execute.
    tree = subprocess.check_output(
        [*git, "ls-tree", "-r", "--name-only", pin, "--", "src/programbench"], text=True
    )
    files = [path for path in tree.splitlines() if path.endswith(".py")]
    files.extend(f"{TASKS}/{iid}/tests.json" for iid in sorted(ids))
    batch = "".join(f"{pin}:{path}\n" for path in files).encode()
    blobs = io.BytesIO(subprocess.check_output([*git, "cat-file", "--batch=%(objectsize)"], input=batch))
    with zipfile.ZipFile(target, "x") as archive:
        for path in files:
            size = blobs.readline().strip()
            require(size.isdigit(), f"missing pinned file {path}")
            data = blobs.read(int(size))
            require(blobs.read(1) == b"\n", "truncated Git response")
            archive.writestr(path, data)


def score_run(manifest_path: Path, *, checkout: Path, mode: str, instances: list[str]) -> dict[str, float]:
    """Score only the independently selected instances. Raise before returning a partial run."""
    require(mode in PINS, "unknown evaluator mode")
    ids = _names(instances, "selected instances")
    require(all(re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", iid) for iid in ids), "invalid instance ID")
    manifest = decode(manifest_path.read_bytes())
    require(
        set(manifest) == {"evaluator_commit", "instances"} and manifest["evaluator_commit"] == PINS[mode],
        "invalid manifest or evaluator pin",
    )
    entries = manifest["instances"]
    require(isinstance(entries, list) and all(isinstance(e, dict) for e in entries), "invalid instances")
    require(
        _names([e.get("instance_id") for e in entries], "manifest instances") == ids,
        "manifest differs from selected instances",
    )

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        source = root / "source.zip"
        _archive(checkout, PINS[mode], ids, source)
        with zipfile.ZipFile(source) as archive:
            for entry in entries:
                iid = entry["instance_id"]
                require(
                    set(entry) == {"instance_id", "instance", "active_branches", "eval_sha256"},
                    "invalid manifest entry",
                )
                pinned = decode(archive.read(f"{TASKS}/{iid}/tests.json"))
                instance = {"instance_id": iid, "branches": pinned["branches"]}
                # JSON comparison keeps booleans distinct from integers.
                require(
                    json.dumps(entry["instance"], sort_keys=True) == json.dumps(instance, sort_keys=True),
                    "instance metadata differs from pinned task",
                )
                require(
                    _names(entry["active_branches"], "manifest branches") == _active(instance["branches"]),
                    "manifest branches differ from pinned task",
                )
                path = manifest_path.parent / iid / f"{iid}.eval.json"
                require(
                    not path.parent.is_symlink() and not path.is_symlink() and path.is_file(),
                    "expected a regular evaluation file",
                )
                for suffix in ("", ".url", ".sha256"):
                    sidecar = path.with_name(f"{iid}.eval.log.json{suffix}")
                    require(not (sidecar.is_symlink() or sidecar.exists()), "expected unsplit evidence")
                raw = path.read_bytes()
                require(hashlib.sha256(raw).hexdigest() == entry["eval_sha256"], "evaluation digest mismatch")
                validate_eval(decode(raw), instance["branches"])
                (root / f"{iid}.json").write_bytes(raw)

        # A fresh interpreter avoids reusing modules when switching between pins.
        try:
            result = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(Path(__file__).with_name("_score.py")), str(root)],
                input=json.dumps([sys.path, instances]),
                text=True,
                capture_output=True,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            raise ValueError("ProgramBench replay or scoring failed") from exc
        scores = decode(result.stdout.encode())
        require(
            set(scores) == ids and all(type(s) is float and 0 <= s <= 1 for s in scores.values()),
            "invalid scorer output",
        )
        return scores
