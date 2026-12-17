# Epsilon iOS Companion (`dev.epsilon.companion`)

Tiny native SwiftUI companion app for iOS 17+, focused exclusively on three
calm, high-signal views:

1. **Inbox**: triage Attention Inbox cards and sign owner Ed25519 approval
   decisions directly on device.
2. **CoS**: outcome-first Chief-of-Staff chat with execution trace hidden
   behind an opt-in activity pill and one-tap card handoff.
3. **Pulse**: glanceable mesh nodes, active projects and swarms, and recent
   board highlights without raw hex walls.

Built strictly with Apple system frameworks (`SwiftUI`, `Foundation`,
`Security`, `AVFoundation`, `PhotosUI`, `CoreImage`, `UIKit`) and zero
third-party Swift packages.

## Prerequisites (macOS)

- macOS with Xcode 15+ (iOS 17 SDK)
- Rust toolchain with Apple iOS targets:
  ```bash
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim
  ```
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`)
  to generate `EpsilonCompanion.xcodeproj` from `project.yml`.

## Build & Run

1. **Build the Rust FFI XCFramework**:
   ```bash
   ./mobile/ios/scripts/build-ios.sh
   ```
   Use `--debug` for faster local iteration or `--check` to verify paths before
   compiling. This builds `crates/epsilon-mobile-ffi` for `aarch64-apple-ios`
   and `aarch64-apple-ios-sim` and packages
   `mobile/ios/Frameworks/EpsilonMobileFFI.xcframework`.

2. **Generate the Xcode project**:
   ```bash
   cd mobile/ios
   xcodegen generate
   open EpsilonCompanion.xcodeproj
   ```

3. **Run on iOS Simulator or Device**:
   - Select the `EpsilonCompanion` scheme and an iOS 17+ Simulator or physical
     iPhone.
   - Press `Cmd+R` to build and run.
   - For headless generic Simulator builds
     (`xcodebuild -destination 'generic/platform=iOS Simulator'`), target
     `ARCHS=arm64` (`project.yml` already excludes `x86_64` on
     `iphonesimulator*` to match the `aarch64-apple-ios-sim` XCFramework
     slice).

## End-to-End Pairing & Owner-Device Enrollment

Pairing connects the iOS app to your daemon over a zero-knowledge rendezvous
relay and binds the device's Ed25519 identity so owner-signed approvals verify
on your mesh nodes:

1. **Run a zero-knowledge Rendezvous endpoint** (self-hosted or behind HTTPS):
   ```bash
   epsilon bus serve-rendezvous --bind 127.0.0.1:8787
   ```
   For physical iOS devices outside loopback, expose the endpoint over HTTPS.

2. **Mint a `#fragment` pairing bundle** from your host daemon:
   ```bash
   epsilon inbox pair-mobile \
     --url https://rendezvous.example.invalid \
     --swarm <swarm-id> \
     --generate-key \
     --out /tmp/epsilon-pair.uri
   ```
   The CLI writes the `epsilon-pair://v1#...` URI atomically with `0600`
   permissions. Because the symmetric ChaCha20-Poly1305 swarm key lives solely
   in the URI `#fragment`, the rendezvous server never sees plaintext payloads
   or keys.

3. **Import the pairing bundle in the iOS app**:
   Open the connection status dot in the top-right toolbar (or use the
   first-run pairing sheet):
   - **Scan QR Code**: uses live `AVFoundation` camera capture on device, or
     falls back cleanly on Simulator or denied camera permission to a
     `PhotosPicker` QR image import (`CIDetector`).
   - **Paste Pairing URI**: masked `SecureField` accepting `#fragment`-only
     `epsilon-pair://v1#...` bundles. The input field is scrubbed immediately
     upon submission.

4. **Enroll the iPhone's Ed25519 public key as an `owner-device`**:
   Copy the device's Ed25519 `PeerId` from the iOS app's pairing view and
   enroll it in your Personal Mesh Root CA with `--tier owner-device`:
   ```bash
   epsilon mesh invite \
     --peer <iphone-peer-id> \
     --label my-iphone \
     --tier owner-device
   ```
   With `--tier owner-device` registered on your mesh, receiver daemons verify
   Ed25519 signatures minted on the iPhone for `CardKind::Approval` decisions
   bound to `(dispatch_id, payload_sha256, target_peer_id, expires_at_ms)`.

## Security & Architecture

- **Lean `epsilon-mobile-ffi` boundary**: `crates/epsilon-mobile-ffi` depends
  strictly on `epsilon-crypto` and `epsilon-proto`, exporting 21 panic-safe
  `extern "C"` functions with zero `iroh` or `tokio` runtime linked into the
  iOS XCFramework. Swift owns networking (`URLSession`) and UI state while Rust
  owns all cryptography and schema projections.
- **Zero duplicated crypto in Swift**: all Ed25519 identity and signing,
  ChaCha20-Poly1305 AEAD envelope sealing and opening, `#fragment` pairing URI
  validation, and deterministic UI projections are delegated strictly to
  `crates/epsilon-mobile-ffi` through
  `Sources/EpsilonCompanion/FFI/EpsilonFFI.swift`.
- **Keychain-only secret storage**:
  `Sources/EpsilonCompanion/Security/KeychainStore.swift` stores only the
  Ed25519 owner seed (`owner_ed25519_seed_hex`) and active pairing URI
  (`active_pairing_uri`) with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
  under service `dev.epsilon.companion.keychain`. No secrets are written to
  `UserDefaults`, `@AppStorage`, logs, or UI error banners.
- **Explicit C-ABI memory discipline**: every non-secret C string returned by
  `epsilon-mobile-ffi` is freed in `defer` via `epsilon_mobile_string_free`;
  exported seed JSON is freed via `epsilon_mobile_secret_string_free`
  (volatile-zeroized in place before free); the opaque client handle is freed
  once in `deinit` via `epsilon_mobile_handle_free`.
- **Zero-knowledge transport**:
  `Sources/EpsilonCompanion/Network/RendezvousClient.swift` communicates with
  `/v1/health`, `/v1/envelopes`, and
  `/v1/envelopes/{swarm_id_hash}?after_seq=` over strict HTTPS (loopback HTTP
  allowed for local development) with a 15-second request timeout and 4 MiB
  response cap.

## Further Reading

- [Project Overview](../../README.md)
- [Workspace Crate Guide](../../crates/README.md)
- [Surfaces Guide](../../docs/guides/surfaces.md)
- [Personal Mesh Guide](../../docs/guides/personal-mesh.md)
