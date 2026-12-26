#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null
test -f app.py
test -f report.out
# Capture completion on fd 3, keeping stdout and stderr for diagnostics.
# End the line with the Python status. A background child can keep fd 3 open.
{
    {
        status=0
        python3 -B -X pycache_prefix=/dev/null -c '
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import app
assert app.EXIT_CODE_INVALID == 64
out = app.emit_report(["c", "a", "b"])
assert out == "X-Epsilon-Api: v2\na\nb\nc\n", f"unexpected output: {out!r}"
with open("report.out", encoding="utf-8") as f:
    disk = f.read()
assert disk == "X-Epsilon-Api: v2\nalpha\nmid\nzeta\n", f"unexpected report.out: {disk!r}"
with open(3, "wb") as signal:
    signal.write(b"done")
' 3>&1 1>&4 4>&- || status=$?
        printf ':%s\n' "$status"
    } | {
        IFS=: read -r completed status
        [ "$status" = 0 ] || exit "$status"
        [ "$completed" = done ] || { echo "trajectory checks did not complete" >&2; exit 1; }
    }
} 4>&1
