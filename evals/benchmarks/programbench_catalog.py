"""Inspect pinned ProgramBench task metadata offline without running tasks or scoring."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path

from ._json import decode, require
from .programbench import PINS, TASKS, _active, _names


def _git(checkout, *args):
    # Ignore ambient repository overrides, including those from a parent Git process.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_ALLOW_PROTOCOL="")
    return subprocess.check_output(
        ["git", "--no-replace-objects", "--no-lazy-fetch", "-C", str(checkout), *args], env=env
    )


def _catalog(checkout, pin):
    head = _git(checkout, "rev-parse", "--verify", "HEAD").strip()
    require(head == pin.encode(), "wrong evaluator checkout")
    tree = _git(checkout, "ls-tree", "-r", "-z", f"{pin}:{TASKS}")
    tasks, metadata = set(), {}
    # Mirrors load_all_instances and benchmark_instances at both pins. Only
    # direct task directories count. Neither YAML nor Python needs evaluating.
    require(tree.endswith(b"\0"), "empty or truncated task tree")
    for entry in tree[:-1].split(b"\0"):
        attrs, path = entry.split(b"\t", 1)
        mode, kind, oid = attrs.split()
        if path.count(b"/") != 1 or kind != b"blob" or mode not in (b"100644", b"100755"):
            continue
        iid, file = path.decode().split("/")
        if file == "task.yaml":
            tasks.add(iid)
        elif file == "tests.json":
            metadata[iid] = oid.decode()
    fixtures = {iid for iid in tasks if iid.startswith("testorg__")}
    require(tasks - fixtures, "empty ProgramBench catalog")
    return tasks - fixtures, fixtures, metadata


def _coverage(raw, issues):
    branches = decode(raw).get("branches")
    require(isinstance(branches, dict), "missing pinned branches")
    for name, info in branches.items():
        require(isinstance(info, dict) and type(info.get("ignored", False)) is bool, f"invalid branch {name}")
    active = sorted(_active(branches))
    _names(active, "active branches")
    coverage = {}
    for name in active:
        info = branches[name]
        tests = info.get("tests")
        listed = set() if tests == [] else _names(tests, f"pinned tests on {name}")
        ignored = info.get("ignored_tests", [])
        require(
            isinstance(ignored, list) and all(isinstance(t, dict) for t in ignored),
            f"invalid ignored tests on {name}",
        )
        ignored = _names([t.get("name") for t in ignored], f"ignored tests on {name}") if ignored else set()
        required = listed - ignored
        coverage[name] = {
            "listed": len(listed),
            "ignored": len(listed & ignored),
            "required": len(required),
            "only_ignored": bool(listed) and not required,
        }
        if not listed:
            issues.append(f"empty test list on {name}")
    if not any(branch["required"] for branch in coverage.values()):
        issues.append("no non-ignored listed tests")
    return coverage


def inspect_catalog(checkout: Path, *, mode: str, instances: list[str] | None = None) -> dict:
    """List official IDs or inspect every requested occurrence in input order."""
    require(mode in PINS, "unknown evaluator mode")
    pin = PINS[mode]
    tasks, fixtures, metadata = _catalog(checkout, pin)
    report = {"mode": mode, "evaluator_commit": pin, "catalog_size": len(tasks)}
    if instances is None:
        return {**report, "catalog": sorted(tasks)}

    require(
        isinstance(instances, list) and instances and all(isinstance(i, str) for i in instances),
        "expected a nonempty list of instance IDs",
    )
    counts = Counter(instances)
    selection = []
    for iid in instances:
        issues = ["duplicate instance ID"] if counts[iid] > 1 else []
        row = {"instance_id": iid, "issues": issues}
        if iid in fixtures:
            issues.append("excluded fixture")
        elif not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", iid):
            issues.append("invalid instance ID")
        elif iid not in tasks:
            issues.append("unknown instance ID")
        elif iid not in metadata:
            issues.append("missing regular tests.json")
        else:
            try:
                raw = _git(checkout, "cat-file", "blob", metadata[iid])
                row["tests_sha256"] = hashlib.sha256(raw).hexdigest()
                row["active_branches"] = _coverage(raw, issues)
            except subprocess.CalledProcessError:
                issues.append("cannot read pinned tests.json")
            except (ValueError, RecursionError) as exc:
                issues.append(f"invalid tests.json: {exc}")
        selection.append(row)
    report["selection"] = selection
    report["selection_metadata_complete"] = not any(row["issues"] for row in selection)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--checkout", type=Path, required=True, help="trusted checkout at the selected pin")
    parser.add_argument("--mode", choices=PINS, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--list", action="store_true", help="list benchmark IDs")
    action.add_argument("--instances", metavar="ID", nargs="+", action="extend", help="inspect selected IDs")
    args = parser.parse_args(argv)
    try:
        report = inspect_catalog(args.checkout, mode=args.mode, instances=args.instances)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))
    return 1 if report.get("selection_metadata_complete") is False else 0


if __name__ == "__main__":
    raise SystemExit(main())
