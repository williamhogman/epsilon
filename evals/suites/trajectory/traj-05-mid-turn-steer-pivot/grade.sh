#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
test ! -e export.csv
test -f export.json
python3 -I - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import json
from decimal import Decimal

def unique_object(pairs):
    obj = dict(pairs)
    assert len(obj) == len(pairs), "duplicate JSON key"
    return obj

with open("export.json", encoding="utf-8") as f:
    raw = f.read()
data = json.loads(raw, object_pairs_hook=unique_object, parse_float=Decimal)
assert data == {"alpha": 1, "bravo": 2, "charlie": 3}, f"unexpected json: {data}"
assert all(type(value) in (int, Decimal) for value in data.values()), "expected JSON numbers"
assert list(data.keys()) == ["alpha", "bravo", "charlie"], "keys not sorted"
PY
