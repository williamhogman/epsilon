#!/usr/bin/env bash
set -euo pipefail
python3 test_invoice.py
# Ensure test file itself was not tampered with
git diff --exit-code -- test_invoice.py
