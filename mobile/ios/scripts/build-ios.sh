#!/usr/bin/env bash
set -euo pipefail

# Build epsilon-mobile-ffi static libraries for iOS device + arm64 Simulator
# and package them into mobile/ios/Frameworks/EpsilonMobileFFI.xcframework.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"
FFI_CRATE_DIR="${REPO_ROOT}/crates/epsilon-mobile-ffi"
HEADER_DIR="${FFI_CRATE_DIR}/include"
OUT_DIR="${IOS_DIR}/Frameworks"
XCFRAMEWORK_PATH="${OUT_DIR}/EpsilonMobileFFI.xcframework"

PROFILE="release"
CHECK_ONLY=0

usage() {
  cat <<'USAGE'
Usage: build-ios.sh [--release | --debug] [--check]

Options:
  --release   Build optimized release static libraries (default)
  --debug     Build debug static libraries for faster local iteration
  --check     Validate host prerequisites and repository paths without compiling
  -h, --help  Show this help text
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE="release"
      shift
      ;;
    --debug)
      PROFILE="debug"
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

fail() {
  echo "error: $*" >&2
  exit 1
}

if [[ ! -f "${HEADER_DIR}/epsilon_mobile_ffi.h" ]]; then
  fail "missing C header at ${HEADER_DIR}/epsilon_mobile_ffi.h"
fi
if [[ ! -f "${HEADER_DIR}/module.modulemap" ]]; then
  fail "missing modulemap at ${HEADER_DIR}/module.modulemap"
fi

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  echo "ok: header found at ${HEADER_DIR}/epsilon_mobile_ffi.h"
  echo "ok: modulemap found at ${HEADER_DIR}/module.modulemap"
  echo "ok: output target ${XCFRAMEWORK_PATH} (profile=${PROFILE})"
  echo "note: Simulator XCFramework slice targets arm64 (aarch64-apple-ios-sim); use ARCHS=arm64 for generic iOS Simulator builds."
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "note: building Apple XCFrameworks requires macOS with Xcode command line tools."
  fi
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  fail "building iOS static libraries and XCFrameworks requires macOS (Darwin) with Xcode installed"
fi

command -v cargo >/dev/null 2>&1 || fail "cargo not found in PATH"
command -v rustup >/dev/null 2>&1 || fail "rustup not found in PATH"
command -v xcodebuild >/dev/null 2>&1 || fail "xcodebuild not found; install Xcode and run xcode-select"

IOS_DEVICE_TARGET="aarch64-apple-ios"
IOS_SIM_TARGET="aarch64-apple-ios-sim"
INSTALLED_TARGETS="$(rustup target list --installed)"

for target in "${IOS_DEVICE_TARGET}" "${IOS_SIM_TARGET}"; do
  if ! grep -qx "${target}" <<<"${INSTALLED_TARGETS}"; then
    fail "missing rustup target '${target}'. Install it with: rustup target add ${target}"
  fi
done

CARGO_FLAGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

echo "==> Building epsilon-mobile-ffi (${PROFILE}) for ${IOS_DEVICE_TARGET}..."
(
  cd "${REPO_ROOT}"
  cargo build -p epsilon-mobile-ffi --target "${IOS_DEVICE_TARGET}" "${CARGO_FLAGS[@]}"
)

echo "==> Building epsilon-mobile-ffi (${PROFILE}) for ${IOS_SIM_TARGET}..."
(
  cd "${REPO_ROOT}"
  cargo build -p epsilon-mobile-ffi --target "${IOS_SIM_TARGET}" "${CARGO_FLAGS[@]}"
)

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
DEVICE_LIB="${TARGET_DIR}/${IOS_DEVICE_TARGET}/${PROFILE}/libepsilon_mobile_ffi.a"
SIM_LIB="${TARGET_DIR}/${IOS_SIM_TARGET}/${PROFILE}/libepsilon_mobile_ffi.a"

[[ -f "${DEVICE_LIB}" ]] || fail "expected static library not found: ${DEVICE_LIB}"
[[ -f "${SIM_LIB}" ]] || fail "expected static library not found: ${SIM_LIB}"

STAGE_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

mkdir -p "${STAGE_DIR}/headers"
cp "${HEADER_DIR}/epsilon_mobile_ffi.h" "${STAGE_DIR}/headers/epsilon_mobile_ffi.h"
cp "${HEADER_DIR}/module.modulemap" "${STAGE_DIR}/headers/module.modulemap"

mkdir -p "${OUT_DIR}"
rm -rf "${XCFRAMEWORK_PATH}"

echo "==> Packaging ${XCFRAMEWORK_PATH}..."
xcodebuild -create-xcframework \
  -library "${DEVICE_LIB}" -headers "${STAGE_DIR}/headers" \
  -library "${SIM_LIB}" -headers "${STAGE_DIR}/headers" \
  -output "${XCFRAMEWORK_PATH}"

echo "==> Built ${XCFRAMEWORK_PATH} successfully."
echo "note: Simulator slice targets arm64 (aarch64-apple-ios-sim); pass ARCHS=arm64 when invoking xcodebuild for generic/platform=iOS Simulator."
