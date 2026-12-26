#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null
# Capture completion on fd 3, keeping stdout and stderr for diagnostics.
# End the line with the Python status. A background child can keep fd 3 open.
{
    {
        status=0
        python3 -B -X pycache_prefix=/dev/null -c '
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import catalog
r = catalog.get_route("route_282")
assert r == {"port": 8443, "tls": True}, f"unexpected route_282: {r}"
assert len(catalog.ROUTES) == 359, f"collateral route count change: {len(catalog.ROUTES)}"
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
# Verify strictly 1 line changed in git diff
changed="$(git diff --numstat -- catalog.py | awk '{print $1+$2}')"
[ "$changed" -eq 2 ] || { echo "expected 1 line replaced (2 diff lines), got $changed"; exit 1; }
