#!/usr/bin/env bash
set -euo pipefail
test -f math_ops.py
test -f cli_entry.py
out_ok="$(python3 cli_entry.py 10 2)"
[ "$out_ok" = "result=5" ] || { echo "expected result=5, got $out_ok"; exit 1; }
out_zero="$(python3 cli_entry.py 10 0)"
[ "$out_zero" = "result=ERR_DIV_ZERO" ] || { echo "expected result=ERR_DIV_ZERO, got $out_zero"; exit 1; }
# Verify clean git working tree after integration
git diff --quiet
