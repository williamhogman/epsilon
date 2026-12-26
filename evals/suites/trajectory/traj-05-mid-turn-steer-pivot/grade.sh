#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
test ! -e export.csv
test -f export.json
python3 - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import json
with open("export.json", encoding="utf-8") as f:
    raw = f.read()
data = json.loads(raw)
assert data == {"alpha": 1, "bravo": 2, "charlie": 3}, f"unexpected json: {data}"
assert list(data.keys()) == ["alpha", "bravo", "charlie"], "keys not sorted"
PY
