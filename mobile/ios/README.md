# Epsilon iOS Companion (`dev.epsilon.companion`)

Tiny native SwiftUI companion app for iOS 17+ (`[D81]`), focused exclusively on:

1. **Inbox** — triage Attention Inbox cards (`[D78]`) and sign owner Ed25519 approval decisions on device (`[D70]`).
2. **CoS** — calm, outcome-first Chief-of-Staff chat with execution trace hidden behind an opt-in activity pill (`[D77]`) and 1-tap card handoff.
3. **Pulse** — glanceable mesh nodes, active projects/swarms, and recent board highlights without raw hex walls.

Built strictly with Apple system frameworks (`SwiftUI`, `Foundation`, `Security`, `AVFoundation`, `PhotosUI`, `CoreImage`, `UIKit`) and zero third-party Swift packages.

## Prerequisites (macOS)

- macOS with Xcode 15+ (iOS 17 SDK)
- Rust toolchain with Apple iOS targets:
  ```bash
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim
  ```
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`) to generate `EpsilonCompanion.xcodeproj` from `project.yml`.

## Build & Run

1. **Build the Rust FFI XCFramework**:
   ```bash
   ./mobile/ios/scripts/build-ios.sh
   ```
   Use `--debug` for faster local iteration or `--check` to verify paths before compiling. This builds `crates/epsilon-mobile-ffi` for `aarch64-apple-ios` and `aarch64-apple-ios-sim` and packages `mobile/ios/Frameworks/EpsilonMobileFFI.xcframework`.

2. **Generate the Xcode project**:
   ```bash
   cd mobile/ios
   xcodegen generate
   open EpsilonCompanion.xcodeproj
   ```

3. **Run on iOS Simulator or Device**:
   - Select the `EpsilonCompanion` scheme and an iOS 17+ Simulator or physical iPhone.
   - Press `Cmd+R` to build and run.
   - For headless generic Simulator builds (`xcodebuild -destination 'generic/platform=iOS Simulator'`), target `ARCHS=arm64` (`project.yml` already excludes `x86_64` on `iphonesimulator*` to match the `aarch64-apple-ios-sim` XCFramework slice).

## Pairing

Open the connection status dot in the top-right toolbar (or use the first-run pairing sheet):

- **Scan QR Code**: uses live `AVFoundation` camera capture on device, or falls back cleanly on Simulator / denied camera permission to a `PhotosPicker` QR image import (`CIDetector`).
- **Paste Pairing URI**: masked `SecureField` accepting `#fragment`-only `epsilon-pair://v1#...` bundles. The input field is scrubbed immediately upon submission.

## Security & Architecture

- **Zero duplicated crypto in Swift**: all Ed25519 identity/signing, ChaCha20-Poly1305 AEAD envelope sealing/opening, `#fragment` pairing URI validation, and deterministic UI projections are delegated strictly to `crates/epsilon-mobile-ffi` through `Sources/EpsilonCompanion/FFI/EpsilonFFI.swift`.
- **Keychain-only secret storage**: `Sources/EpsilonCompanion/Security/KeychainStore.swift` stores only the Ed25519 owner seed (`owner_ed25519_seed_hex`) and active pairing URI (`active_pairing_uri`) with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` under service `dev.epsilon.companion.keychain`. No secrets are written to `UserDefaults`, `@AppStorage`, logs, or UI error banners.
- **Explicit C-ABI memory discipline**: every non-secret C string returned by `epsilon-mobile-ffi` is freed in `defer` via `epsilon_mobile_string_free`; exported seed JSON is freed via `epsilon_mobile_secret_string_free` (volatile-zeroized in place before free); the opaque client handle is freed once in `deinit` via `epsilon_mobile_handle_free`.
- **Zero-knowledge transport**: `Sources/EpsilonCompanion/Network/RendezvousClient.swift` communicates with `/v1/health`, `/v1/envelopes`, and `/v1/envelopes/{swarm_id_hash}?after_seq=` over strict HTTPS (loopback HTTP allowed for local development) with a 15-second request timeout and 4 MiB response cap.
