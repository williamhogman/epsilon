# Human and agent shortcuts for epsilon.

default:
    @just --list

docs:
    python3 tools/check_docs.py .

docs-selftest:
    python3 tools/check_docs.py --selftest

verify tier="full":
    tools/verify {{tier}}

verify-fast:
    tools/verify fast
