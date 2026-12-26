#!/usr/bin/env bash
set -euo pipefail
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null
# Capture completion on fd 3, keeping stdout and stderr for diagnostics.
# End the line with the Python status. A background child can keep fd 3 open.
{
    {
        status=0
        python3 -B -X pycache_prefix=/dev/null -c '
# Run the tests from this file without letting unittest exit the interpreter.
import importlib.util
import unittest

spec = importlib.util.spec_from_file_location("test_invoice", "test_invoice.py")
tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests)
result = unittest.main(module=tests, exit=False).result
if not result.testsRun or not result.wasSuccessful():
    raise SystemExit(1)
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
# Ensure test file itself was not tampered with
git diff --exit-code -- test_invoice.py
