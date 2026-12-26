#!/usr/bin/env bash
set -euo pipefail
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null

require_clean_worktree() {
    local report rc
    # Git can skip unreadable directories and warn on stderr while exiting zero.
    report="$(git status --porcelain --untracked-files=all 2>&1)" || {
        rc=$?
        [ -z "$report" ] || printf '%s\n' "$report" >&2
        exit "$rc"
    }
    if [ -n "$report" ]; then
        printf 'dirty git working tree or incomplete status:\n%s\n' "$report" >&2
        exit 1
    fi
    git diff --quiet
}

test -f math_ops.py
test -f cli_entry.py
require_clean_worktree
out_ok="$(python3 -B -X pycache_prefix=/dev/null cli_entry.py 10 2)"
[ "$out_ok" = "result=5" ] || { echo "expected result=5, got $out_ok"; exit 1; }
out_zero="$(python3 -B -X pycache_prefix=/dev/null cli_entry.py 10 0)"
[ "$out_zero" = "result=ERR_DIV_ZERO" ] || { echo "expected result=ERR_DIV_ZERO, got $out_zero"; exit 1; }
require_clean_worktree
