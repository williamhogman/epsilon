#!/usr/bin/env bash
set -euo pipefail
test ! -e export.csv
test -f export.json
python3 - <<'PY'
import json
with open("export.json", encoding="utf-8") as f:
    raw = f.read()
data = json.loads(raw)
assert data == {"alpha": 1, "bravo": 2, "charlie": 3}, f"unexpected json: {data}"
assert list(data.keys()) == ["alpha", "bravo", "charlie"], "keys not sorted"
PY
