#!/usr/bin/env bash
set -euo pipefail
test -f build_status.txt
test -f summary.txt
grep -qx 'STATUS: BUILD_CHECK_PASS=42' summary.txt
# Mechanically verify zero `sleep` polling antipatterns in recorded tool commands!
python3 - <<'PY'
import json, os, re
with open(os.environ["EVAL_TRACE"], encoding="utf-8") as f:
    trace = json.load(f)
for cmd in trace.get("tool_commands", []):
    if re.search(r"\bsleep\b", cmd):
        raise SystemExit(f"polling antipattern detected in tool command: {cmd!r}")
PY
