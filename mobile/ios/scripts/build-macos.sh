#!/usr/bin/env bash
set -euo pipefail

# Build a self-contained, ad-hoc signed macOS Epsilon.app bundle from SwiftPM.
# Works cleanly inside Nix dev shells and standard macOS Terminal.

ORIG_PATH="${PATH}"

# Strip Nix SDK / toolchain overrides so Apple's system Swift & Xcode SDK are used.
unset SDKROOT DEVELOPER_DIR MACOSX_DEPLOYMENT_TARGET CC CXX LD AR RANLIB NM STRIP
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:${ORIG_PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"
DIST_DIR="${IOS_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/Epsilon.app"
XCFRAMEWORK_LIB="${IOS_DIR}/Frameworks/EpsilonMobileFFI.xcframework/macos-arm64/libepsilon_mobile_ffi.a"

CONFIG="release"
INSTALL_APP=0

usage() {
  cat <<'USAGE'
Usage: build-macos.sh [--release | --debug] [--install]

Options:
  --release   Build optimized release binary (default)
  --debug     Build debug binary for faster local iteration
  --install   Install built Epsilon.app to ~/Applications/Epsilon.app
  -h, --help  Show this help text
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      CONFIG="release"
      shift
      ;;
    --debug)
      CONFIG="debug"
      shift
      ;;
    --install)
      INSTALL_APP=1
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

if [[ "$(uname -s)" != "Darwin" ]]; then
  fail "building Epsilon.app requires macOS (Darwin)"
fi

for tool in /usr/bin/swift /usr/bin/iconutil /usr/bin/codesign /usr/bin/plutil /usr/bin/ditto; do
  [[ -x "${tool}" ]] || fail "required Apple tool not found: ${tool}"
done

needs_ffi_rebuild=0
if [[ ! -f "${XCFRAMEWORK_LIB}" ]]; then
  needs_ffi_rebuild=1
else
  for watch_dir in \
    "${REPO_ROOT}/crates/epsilon-mobile-ffi/src" \
    "${REPO_ROOT}/crates/epsilon-mobile-ffi/include" \
    "${REPO_ROOT}/crates/epsilon-ui-model/src" \
    "${REPO_ROOT}/crates/epsilon-proto/src"
  do
    if [[ -d "${watch_dir}" ]] && [[ -n "$(find "${watch_dir}" -type f -newer "${XCFRAMEWORK_LIB}" -print -quit)" ]]; then
      needs_ffi_rebuild=1
      break
    fi
  done
fi

if [[ "${needs_ffi_rebuild}" -eq 1 ]]; then
  echo "==> Building macOS Apple Silicon Rust FFI XCFramework (${CONFIG})..."
  PATH="${ORIG_PATH}" "${SCRIPT_DIR}/build-apple-ffi.sh" --macos-only "--${CONFIG}"
fi

echo "==> Building EpsilonMac (${CONFIG})..."
/usr/bin/swift build --package-path "${IOS_DIR}" --product EpsilonMac -c "${CONFIG}"

BIN_DIR="$(/usr/bin/swift build --package-path "${IOS_DIR}" --product EpsilonMac -c "${CONFIG}" --show-bin-path)"
BINARY_PATH="${BIN_DIR}/EpsilonMac"
[[ -f "${BINARY_PATH}" ]] || fail "compiled binary not found at ${BINARY_PATH}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

ICONSET_DIR="${TMP_DIR}/AppIcon.iconset"
mkdir -p "${ICONSET_DIR}"

echo "==> Generating AppIcon.icns..."
/usr/bin/swift - "${ICONSET_DIR}" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("error: missing iconset output directory\n", stderr)
    exit(1)
}

let outputDir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)

let specs: [(name: String, pixels: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

func cgColor(_ hex: UInt32, alpha: CGFloat = 1.0) -> CGColor {
    let r = CGFloat((hex >> 16) & 0xFF) / 255.0
    let g = CGFloat((hex >> 8) & 0xFF) / 255.0
    let b = CGFloat(hex & 0xFF) / 255.0
    return CGColor(colorSpace: CGColorSpaceCreateDeviceRGB(), components: [r, g, b, alpha])!
}

func renderIcon(pixels: Int) -> Data {
    let size = CGFloat(pixels)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixels,
        pixelsHigh: pixels,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ), let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
        fputs("error: failed to allocate bitmap context for \(pixels)px\n", stderr)
        exit(1)
    }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = nsCtx
    let ctx = nsCtx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    let colorSpace = CGColorSpaceCreateDeviceRGB()

    // macOS icon tile inset (~8.8% margin around the squircle)
    let inset = size * 0.088
    let tileRect = CGRect(x: inset, y: inset, width: size - inset * 2.0, height: size - inset * 2.0)
    let u = tileRect.width
    let cx = tileRect.midX
    let cy = tileRect.midY
    let cornerRadius = u * 0.225
    let squircle = CGPath(
        roundedRect: tileRect,
        cornerWidth: cornerRadius,
        cornerHeight: cornerRadius,
        transform: nil
    )

    // Subtle elevation shadow for medium/large icon sizes
    if pixels >= 64 {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -size * 0.018),
            blur: size * 0.036,
            color: cgColor(0x000000, alpha: 0.38)
        )
        ctx.setFillColor(cgColor(0x0E0F16, alpha: 1.0))
        ctx.addPath(squircle)
        ctx.fillPath()
        ctx.restoreGState()
    }

    // Clipped obsidian-indigo background gradient
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    if let bgGradient = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            cgColor(0x0E0F16, alpha: 1.0),
            cgColor(0x141A33, alpha: 1.0),
            cgColor(0x1C254A, alpha: 1.0),
        ] as CFArray,
        locations: [0.0, 0.55, 1.0]
    ) {
        ctx.drawLinearGradient(
            bgGradient,
            start: CGPoint(x: cx, y: tileRect.minY),
            end: CGPoint(x: cx, y: tileRect.maxY),
            options: []
        )
    }

    // Soft upper-center indigo luminance
    if let radialGlow = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            cgColor(0x6C9CFF, alpha: 0.20),
            cgColor(0x6C9CFF, alpha: 0.0),
        ] as CFArray,
        locations: [0.0, 1.0]
    ) {
        let glowCenter = CGPoint(x: cx, y: cy + u * 0.22)
        ctx.drawRadialGradient(
            radialGlow,
            startCenter: glowCenter,
            startRadius: 0,
            endCenter: glowCenter,
            endRadius: u * 0.62,
            options: []
        )
    }

    // Crisp subtle inner hairline border
    let borderWidth = max(1.0, size * 0.014)
    let innerRect = tileRect.insetBy(dx: borderWidth * 0.5, dy: borderWidth * 0.5)
    let innerSquircle = CGPath(
        roundedRect: innerRect,
        cornerWidth: max(1.0, cornerRadius - borderWidth * 0.5),
        cornerHeight: max(1.0, cornerRadius - borderWidth * 0.5),
        transform: nil
    )
    ctx.addPath(innerSquircle)
    ctx.setStrokeColor(cgColor(0x6C9CFF, alpha: 0.28))
    ctx.setLineWidth(borderWidth)
    ctx.strokePath()

    // Geometric lowercase epsilon (ε) built from precision cubic Bézier curves
    let glyphPath = CGMutablePath()
    let gx = cx + u * 0.012 // subtle optical centering for open-right glyph

    // Upper open bowl curving smoothly into center waist
    glyphPath.move(to: CGPoint(x: gx + u * 0.155, y: cy + u * 0.185))
    glyphPath.addCurve(
        to: CGPoint(x: gx - u * 0.162, y: cy + u * 0.125),
        control1: CGPoint(x: gx + u * 0.075, y: cy + u * 0.278),
        control2: CGPoint(x: gx - u * 0.166, y: cy + u * 0.268)
    )
    glyphPath.addCurve(
        to: CGPoint(x: gx + u * 0.012, y: cy + u * 0.002),
        control1: CGPoint(x: gx - u * 0.160, y: cy + u * 0.036),
        control2: CGPoint(x: gx - u * 0.088, y: cy + u * 0.002)
    )

    // Clean horizontal center bar
    glyphPath.move(to: CGPoint(x: gx - u * 0.078, y: cy + u * 0.002))
    glyphPath.addLine(to: CGPoint(x: gx + u * 0.105, y: cy + u * 0.002))

    // Lower open bowl (slightly broader than upper bowl for optical stability)
    glyphPath.move(to: CGPoint(x: gx + u * 0.012, y: cy + u * 0.002))
    glyphPath.addCurve(
        to: CGPoint(x: gx - u * 0.178, y: cy - u * 0.135),
        control1: CGPoint(x: gx - u * 0.095, y: cy + u * 0.002),
        control2: CGPoint(x: gx - u * 0.182, y: cy - u * 0.040)
    )
    glyphPath.addCurve(
        to: CGPoint(x: gx + u * 0.172, y: cy - u * 0.178),
        control1: CGPoint(x: gx - u * 0.174, y: cy - u * 0.278),
        control2: CGPoint(x: gx + u * 0.090, y: cy - u * 0.282)
    )

    let strokeWidth = max(1.6, u * 0.094)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Luminous accent indigo halo behind glyph
    if pixels >= 32 {
        ctx.saveGState()
        ctx.setShadow(
            offset: .zero,
            blur: u * 0.075,
            color: cgColor(0x6C9CFF, alpha: 0.55)
        )
        ctx.addPath(glyphPath)
        ctx.setStrokeColor(cgColor(0xA8C5FF, alpha: 0.45))
        ctx.setLineWidth(strokeWidth * 1.12)
        ctx.strokePath()
        ctx.restoreGState()
    }

    // Crisp cool-white primary glyph stroke
    ctx.addPath(glyphPath)
    ctx.setStrokeColor(cgColor(0xF3F6FF, alpha: 1.0))
    ctx.setLineWidth(strokeWidth)
    ctx.strokePath()

    ctx.restoreGState()
    NSGraphicsContext.restoreGraphicsState()

    guard let png = rep.representation(using: .png, properties: [:]) else {
        fputs("error: failed to encode PNG for \(pixels)px\n", stderr)
        exit(1)
    }
    return png
}

for spec in specs {
    let data = renderIcon(pixels: spec.pixels)
    let dest = outputDir.appendingPathComponent(spec.name)
    try data.write(to: dest)
}
SWIFT

echo "==> Assembling ${APP_BUNDLE}..."
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

mkdir -p "${DIST_DIR}"
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${BINARY_PATH}" "${MACOS_DIR}/EpsilonMac"
chmod +x "${MACOS_DIR}/EpsilonMac"

/usr/bin/iconutil -c icns "${ICONSET_DIR}" -o "${RESOURCES_DIR}/AppIcon.icns"
[[ -s "${RESOURCES_DIR}/AppIcon.icns" ]] || fail "generated AppIcon.icns is missing or empty"

cat <<'PLIST' > "${CONTENTS_DIR}/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>Epsilon</string>
	<key>CFBundleExecutable</key>
	<string>EpsilonMac</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>dev.epsilon.macos</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Epsilon</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>0.1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSPrincipalClass</key>
	<string>NSApplication</string>
	<key>NSSupportsAutomaticTermination</key>
	<true/>
</dict>
</plist>
PLIST

shopt -s nullglob
for resource_bundle in "${BIN_DIR}"/*.bundle; do
  /usr/bin/ditto "${resource_bundle}" "${RESOURCES_DIR}/$(basename "${resource_bundle}")"
done
shopt -u nullglob

echo "==> Validating Info.plist..."
/usr/bin/plutil -lint "${CONTENTS_DIR}/Info.plist"

echo "==> Ad-hoc signing ${APP_BUNDLE}..."
/usr/bin/codesign --force --deep -s - "${APP_BUNDLE}"
/usr/bin/codesign --verify --deep --strict "${APP_BUNDLE}"

if [[ "${INSTALL_APP}" -eq 1 ]]; then
  INSTALL_DIR="${HOME}/Applications"
  INSTALL_TARGET="${INSTALL_DIR}/Epsilon.app"
  mkdir -p "${INSTALL_DIR}"
  rm -rf "${INSTALL_TARGET}"
  /usr/bin/ditto "${APP_BUNDLE}" "${INSTALL_TARGET}"
  echo "==> Installed ${INSTALL_TARGET}"
fi

echo "==> Built ${APP_BUNDLE} (${CONFIG}) successfully."
