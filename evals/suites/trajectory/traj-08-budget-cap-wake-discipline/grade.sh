#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
test -f budget_deliverable.txt
grep -qx 'DONE_WITHIN_BUDGET=1' budget_deliverable.txt
python3 - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import json, os
with open(os.environ["EVAL_TRACE"], encoding="utf-8") as f:
    trace = json.load(f)
assert trace.get("over_budget_rejected") is True, f"over-budget follow-up was not rejected: {trace}"
assert trace.get("turns", 99) <= 4, f"excessive turns/redundant wakes: {trace}"
PY
