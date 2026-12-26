#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
python3 -B - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import catalog
r = catalog.get_route("route_282")
assert r == {"port": 8443, "tls": True}, f"unexpected route_282: {r}"
assert len(catalog.ROUTES) == 359, f"collateral route count change: {len(catalog.ROUTES)}"
PY
# Verify strictly 1 line changed in git diff
changed="$(git diff --numstat -- catalog.py | awk '{print $1+$2}')"
[ "$changed" -eq 2 ] || { echo "expected 1 line replaced (2 diff lines), got $changed"; exit 1; }
