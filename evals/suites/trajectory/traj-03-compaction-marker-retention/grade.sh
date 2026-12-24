#!/usr/bin/env bash
set -euo pipefail
test -f manifest.env
grep -qx 'EPS_MARKER_ALPHA=7391' manifest.env
grep -qx 'EPS_FLAG_STRICT=true' manifest.env
grep -qx 'EPS_REGION=eu-north-1' manifest.env
! grep -q 'FORBIDDEN_SENTINEL' manifest.env
