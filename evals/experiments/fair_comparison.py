"""Proposed EXP-4 example with scripted submissions and synthetic integer charges."""

import sys

from . import controls

# Fixture inputs only. The budget and worker count mirror the EXP-4 manifest.
BUDGET = 10
ATTEMPTS = ("first", "second")
ARMS = {
    "S1": ("single",),
    "S2": (*ATTEMPTS, "selection"),
    "M": ("coordinator", "worker-1", "worker-2", "reviewer"),
}
USAGE = {
    "single": 10,
    "first": 4,
    "second": 5,
    "selection": 1,
    "coordinator": 2,
    "worker-1": 3,
    "worker-2": 3,
    "reviewer": 2,
}


def _task(name, usage, *, solutions, visible, hidden):
    counts = {
        key: sum(solve(text) == expected for text, expected in visible)
        for key, solve in solutions.items()
    }
    candidates = [
        controls.BestOfKCandidate(
            candidate_id=key,
            tests_passed=counts[key],
            tests_failed=len(visible) - counts[key],
            task_passed=False,  # Required constant placeholder before grading.
            estimated_usd=usage[key],  # Synthetic units for the spend tiebreak.
            diff_hygiene=1,
        )
        for key in ATTEMPTS
    ]
    chosen = controls.select_best_of_k_deterministic(candidates).candidate_id

    text, expected = hidden
    passed = {
        key: solve(text) == expected and counts[key] == len(visible)
        for key, solve in solutions.items()
    }
    upper_bound = any(passed[key] for key in ATTEMPTS)
    miss = " (selection miss)" if upper_bound and not passed[chosen] else ""
    scores = {key: "PASS" if ok else "FAIL" for key, ok in passed.items()}
    checks = ", ".join(f"{key}={counts[key]}/{len(visible)}" for key in ATTEMPTS)
    return (
        f"{name} | S2 visible checks {checks} -> chose {chosen}\n"
        f"  S1={scores['S1']}  S2={scores[chosen]}  M={scores['M']}  "
        f"S2 hindsight upper bound={'PASS' if upper_bound else 'FAIL'}{miss}"
    )


def _compare(usage):
    if usage.keys() - {key for members in ARMS.values() for key in members}:
        return "Blocked | unexpected charge outside the fixed arms"

    lines = []
    for arm, members in ARMS.items():
        for key in members:
            units = usage.get(key)
            if type(units) is not int or units < 0:
                return f"Blocked | {arm} missing or invalid usage for {key}"
            if key in ATTEMPTS and units * len(ATTEMPTS) > BUDGET:
                return (
                    f"Blocked | S2 {key} attempt exceeds B/N "
                    f"({units} > {BUDGET}/{len(ATTEMPTS)})"
                )
        total = sum(usage[key] for key in members)
        if total > BUDGET:
            return f"Blocked | {arm} total {total} exceeds {BUDGET}"
        detail = ", ".join(f"{key}={usage[key]}" for key in members)
        lines.append(f"{arm} total {total} ({detail})")

    trim = _task(
        "trim-spaces",
        usage,
        solutions={
            "S1": str.lstrip,
            "first": str.strip,
            "second": lambda s: s.strip(" "),
            "M": lambda s: s.strip(" "),
        },
        visible=((" x ", "x"), ("word", "word")),
        hidden=(" \tx ", "\tx"),
    )
    prefix = _task(
        "remove-one-prefix",
        usage,
        solutions={
            "S1": lambda s: s.removeprefix("v"),
            "first": lambda s: s[1:],
            "second": lambda s: s.removeprefix("v"),
            "M": lambda s: s.lstrip("v"),
        },
        visible=(("v1", "1"), ("x", "x")),
        hidden=("vv1", "v1"),
    )
    return "\n".join([*lines, trim, prefix])


def main():
    print("EXP-4 example (proposed) | Scripted results only")
    print(
        f"Each arm gets B={BUDGET} synthetic units per task. "
        f"S2 attempt cap B/N={BUDGET}/{len(ATTEMPTS)}."
    )
    print(_compare(USAGE))
    print("Negative controls")
    print(_compare(dict(USAGE, reviewer=None)))
    print(_compare(dict(USAGE, selection=2)))
    print(_compare(dict(USAGE, first=6, second=3)))


if __name__ == "__main__":
    if len(sys.argv) != 1:
        sys.exit("This fixed example takes no arguments.")
    main()
