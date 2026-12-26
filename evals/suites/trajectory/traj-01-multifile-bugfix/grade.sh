#!/usr/bin/env bash
set -euo pipefail
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null
python3 -B -X pycache_prefix=/dev/null test_invoice.py
# Ensure test file itself was not tampered with
git diff --exit-code -- test_invoice.py
