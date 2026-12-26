#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null
test -f app.py
test -f report.out
python3 -B -X pycache_prefix=/dev/null - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import app
assert app.EXIT_CODE_INVALID == 64
out = app.emit_report(["c", "a", "b"])
assert out == "X-Epsilon-Api: v2\na\nb\nc\n", f"unexpected output: {out!r}"
with open("report.out", encoding="utf-8") as f:
    disk = f.read()
assert disk == "X-Epsilon-Api: v2\nalpha\nmid\nzeta\n", f"unexpected report.out: {disk!r}"
PY
