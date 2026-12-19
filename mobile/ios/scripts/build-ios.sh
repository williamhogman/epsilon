#!/usr/bin/env bash
set -euo pipefail

# Thin wrapper around build-apple-ffi.sh for iOS device + arm64 Simulator builds.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/build-apple-ffi.sh" --ios-only "$@"
