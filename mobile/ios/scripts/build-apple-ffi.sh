#!/usr/bin/env bash
set -euo pipefail

# Build Apple Silicon ONLY (`[Q-MACOS-X86-64-SLICE]`) epsilon-mobile-ffi static
# libraries and package them into mobile/ios/Frameworks/EpsilonMobileFFI.xcframework.
#
# Supported Apple Silicon slices (NO Intel x86_64):
#   - macOS:          aarch64-apple-darwin   (macos-arm64)
#   - iOS Device:     aarch64-apple-ios      (ios-arm64)
#   - iOS Simulator:  aarch64-apple-ios-sim  (ios-arm64-simulator)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"
FFI_CRATE_DIR="${REPO_ROOT}/crates/epsilon-mobile-ffi"
HEADER_DIR="${FFI_CRATE_DIR}/include"
OUT_DIR="${IOS_DIR}/Frameworks"
XCFRAMEWORK_PATH="${OUT_DIR}/EpsilonMobileFFI.xcframework"

MODE="all"
PROFILE="release"
CHECK_ONLY=0
VERIFY=0

usage() {
  cat <<'USAGE'
Usage: build-apple-ffi.sh [--all | --macos-only | --ios-only] [--release | --debug] [--check] [--verify]

Options:
  --all         Build macOS arm64 + iOS arm64 + iOS Simulator arm64 slices (default)
  --macos-only  Build macOS Apple Silicon (aarch64-apple-darwin) slice only
  --ios-only    Build iOS device + iOS Simulator arm64 slices only
  --release     Build optimized release static libraries (default)
  --debug       Build debug static libraries for faster local iteration
  --check       Validate host prerequisites and repository paths without compiling
  --verify      Verify XCFramework Info.plist, headers, and arm64-only slices (zero x86_64)
  -h, --help    Show this help text
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      MODE="all"
      shift
      ;;
    --macos-only)
      MODE="macos-only"
      shift
      ;;
    --ios-only)
      MODE="ios-only"
      shift
      ;;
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
    --verify)
      VERIFY=1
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

run_apple_tool() {
  env \
    -u SDKROOT \
    -u DEVELOPER_DIR \
    -u MACOSX_DEPLOYMENT_TARGET \
    -u CC \
    -u CXX \
    -u LD \
    -u AR \
    -u RANLIB \
    -u NM \
    -u STRIP \
    PATH="/usr/bin:/bin:/usr/sbin:/sbin:${PATH}" \
    "$@"
}

if [[ ! -f "${HEADER_DIR}/epsilon_mobile_ffi.h" ]]; then
  fail "missing C header at ${HEADER_DIR}/epsilon_mobile_ffi.h"
fi
if [[ ! -f "${HEADER_DIR}/module.modulemap" ]]; then
  fail "missing modulemap at ${HEADER_DIR}/module.modulemap"
fi

BUILD_MACOS=0
BUILD_IOS=0
case "${MODE}" in
  all)
    BUILD_MACOS=1
    BUILD_IOS=1
    ;;
  macos-only)
    BUILD_MACOS=1
    ;;
  ios-only)
    BUILD_IOS=1
    ;;
esac

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  echo "ok: header found at ${HEADER_DIR}/epsilon_mobile_ffi.h"
  echo "ok: modulemap found at ${HEADER_DIR}/module.modulemap"
  echo "ok: output target ${XCFRAMEWORK_PATH} (mode=${MODE}, profile=${PROFILE}, apple-silicon-only=true)"
  if [[ "${BUILD_MACOS}" -eq 1 ]]; then
    echo "ok: planned slice macos-arm64 (aarch64-apple-darwin)"
  fi
  if [[ "${BUILD_IOS}" -eq 1 ]]; then
    echo "ok: planned slices ios-arm64 (aarch64-apple-ios) + ios-arm64-simulator (aarch64-apple-ios-sim)"
  fi
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "note: building Apple XCFrameworks requires macOS with Xcode command line tools."
  fi
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  fail "building Apple static libraries and XCFrameworks requires macOS (Darwin) with Xcode installed"
fi

run_apple_tool /usr/bin/xcodebuild -version >/dev/null 2>&1 \
  || fail "xcodebuild not available; install Xcode and run xcode-select"

CARGO_FLAGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
MACOS_TARGET="aarch64-apple-darwin"
IOS_DEVICE_TARGET="aarch64-apple-ios"
IOS_SIM_TARGET="aarch64-apple-ios-sim"

BUILT_LIBS=()
EXPECTED_SLICES=()

if [[ "${BUILD_MACOS}" -eq 1 ]]; then
  echo "==> Building epsilon-mobile-ffi (${PROFILE}) for ${MACOS_TARGET}..."
  if [[ -x "${REPO_ROOT}/tools/dev" ]]; then
    (
      cd "${REPO_ROOT}"
      "${REPO_ROOT}/tools/dev" cargo build -p epsilon-mobile-ffi --target "${MACOS_TARGET}" "${CARGO_FLAGS[@]}"
    )
  else
    command -v cargo >/dev/null 2>&1 || fail "cargo not found in PATH"
    (
      cd "${REPO_ROOT}"
      cargo build -p epsilon-mobile-ffi --target "${MACOS_TARGET}" "${CARGO_FLAGS[@]}"
    )
  fi
  MACOS_LIB="${TARGET_DIR}/${MACOS_TARGET}/${PROFILE}/libepsilon_mobile_ffi.a"
  [[ -f "${MACOS_LIB}" ]] || fail "expected static library not found: ${MACOS_LIB}"
  BUILT_LIBS+=("${MACOS_LIB}")
  EXPECTED_SLICES+=("macos-arm64")
fi

if [[ "${BUILD_IOS}" -eq 1 ]]; then
  command -v cargo >/dev/null 2>&1 || fail "cargo not found in PATH"
  command -v rustup >/dev/null 2>&1 || fail "rustup not found in PATH (required for iOS targets)"
  INSTALLED_TARGETS="$(rustup target list --installed)"
  for target in "${IOS_DEVICE_TARGET}" "${IOS_SIM_TARGET}"; do
    if ! grep -qx "${target}" <<<"${INSTALLED_TARGETS}"; then
      fail "missing rustup target '${target}'. Install it with: rustup target add ${target}"
    fi
  done

  echo "==> Building epsilon-mobile-ffi (${PROFILE}) for ${IOS_DEVICE_TARGET}..."
  (
    cd "${REPO_ROOT}"
    run_apple_tool cargo build -p epsilon-mobile-ffi --target "${IOS_DEVICE_TARGET}" "${CARGO_FLAGS[@]}"
  )

  echo "==> Building epsilon-mobile-ffi (${PROFILE}) for ${IOS_SIM_TARGET}..."
  (
    cd "${REPO_ROOT}"
    run_apple_tool cargo build -p epsilon-mobile-ffi --target "${IOS_SIM_TARGET}" "${CARGO_FLAGS[@]}"
  )

  DEVICE_LIB="${TARGET_DIR}/${IOS_DEVICE_TARGET}/${PROFILE}/libepsilon_mobile_ffi.a"
  SIM_LIB="${TARGET_DIR}/${IOS_SIM_TARGET}/${PROFILE}/libepsilon_mobile_ffi.a"
  [[ -f "${DEVICE_LIB}" ]] || fail "expected static library not found: ${DEVICE_LIB}"
  [[ -f "${SIM_LIB}" ]] || fail "expected static library not found: ${SIM_LIB}"
  BUILT_LIBS+=("${DEVICE_LIB}" "${SIM_LIB}")
  EXPECTED_SLICES+=("ios-arm64" "ios-arm64-simulator")
fi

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

XCF_ARGS=()
for lib in "${BUILT_LIBS[@]}"; do
  XCF_ARGS+=(-library "${lib}" -headers "${STAGE_DIR}/headers")
done

echo "==> Packaging ${XCFRAMEWORK_PATH}..."
run_apple_tool /usr/bin/xcodebuild -create-xcframework \
  "${XCF_ARGS[@]}" \
  -output "${XCFRAMEWORK_PATH}"

if [[ "${VERIFY}" -eq 1 ]]; then
  echo "==> Verifying ${XCFRAMEWORK_PATH}..."
  INFO_PLIST="${XCFRAMEWORK_PATH}/Info.plist"
  [[ -f "${INFO_PLIST}" ]] || fail "missing ${INFO_PLIST}"
  run_apple_tool /usr/bin/plutil -lint "${INFO_PLIST}"

  for slice in "${EXPECTED_SLICES[@]}"; do
    SLICE_DIR="${XCFRAMEWORK_PATH}/${slice}"
    SLICE_LIB="${SLICE_DIR}/libepsilon_mobile_ffi.a"
    [[ -d "${SLICE_DIR}" ]] || fail "missing expected XCFramework slice directory: ${SLICE_DIR}"
    [[ -f "${SLICE_LIB}" ]] || fail "missing static library in slice: ${SLICE_LIB}"
    [[ -f "${SLICE_DIR}/Headers/epsilon_mobile_ffi.h" ]] \
      || fail "missing epsilon_mobile_ffi.h in ${SLICE_DIR}/Headers"
    [[ -f "${SLICE_DIR}/Headers/module.modulemap" ]] \
      || fail "missing module.modulemap in ${SLICE_DIR}/Headers"

    ARCH_INFO="$(run_apple_tool /usr/bin/lipo -info "${SLICE_LIB}")"
    echo "   slice ${slice}: ${ARCH_INFO}"
    grep -q "arm64" <<<"${ARCH_INFO}" \
      || fail "slice ${slice} does not contain arm64 architecture: ${ARCH_INFO}"
    if grep -q "x86_64" <<<"${ARCH_INFO}"; then
      fail "slice ${slice} unexpectedly contains forbidden Intel x86_64 architecture: ${ARCH_INFO}"
    fi
  done

  echo "==> Verified ${XCFRAMEWORK_PATH} (Apple Silicon arm64 ONLY, zero x86_64)."
fi

echo "==> Built ${XCFRAMEWORK_PATH} successfully."
