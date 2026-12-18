# Epsilon iOS Companion (`dev.epsilon.companion`)

Native SwiftUI companion app for iOS 17+ acting as a first-class `owner_device`
Personal Mesh peer over embedded `iroh 1.7` QUIC (`/epsilon/rpc/1`) with a thin
`/v2` Rendezvous fallback for sleeping nodes. Strictly three calm, high-signal
tabs (`[D72]`, `[D81]`):

1. **Inbox**: live 5-tier Attention Inbox (`[D78]`) with on-device Ed25519
   approval signing (`[D70]`), durable snooze, swarm/agent context handoff, and
   automatic `/v2` `SignedApprovalDecision` offline-note fallback when a node is
   asleep.
2. **Chat**: multi-target 60fps streaming chat defaulting to Chief of Staff and
   switchable via the Target Picker Pill to any Swarm Board or Agent session,
   with mid-turn `Steer now` / `Queue next` + `Stop`, collapsed `[D77]`
   execution trace, and seamless `/v2` `PendingIntent` offline notes when asleep.
3. **Pulse**: interactive mesh nodes (with real Direct/Relay QUIC & RTT
   telemetry), active swarms drilling into live `SwarmTree` agent hierarchies,
   and tappable board highlights without raw hex PeerId walls.

Built strictly with Apple system frameworks (`SwiftUI`, `Foundation`, `Network`,
`Security`, `AVFoundation`, `PhotosUI`, `CoreImage`, `CoreFoundation`,
`SystemConfiguration`, `CFNetwork`, `UIKit`, `libresolv`) and zero third-party
Swift packages.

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
   compiling. This builds `crates/epsilon-mobile-ffi` (including the embedded
   client-only `iroh 1.7` `/epsilon/rpc/1` mesh peer and thin `/v2` Rendezvous
   client) for `aarch64-apple-ios` and `aarch64-apple-ios-sim` and packages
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

## End-to-End `owner_device` Pairing (`epsilon-pair://v2#...`)

Pairing enrolls the iPhone as a depth-0 `owner_device` peer in your Personal
Mesh Root CA so it can dial your nodes directly over LAN/relay QUIC
(`/epsilon/rpc/1`) and leave sealed `/v2` offline notes when nodes sleep:

1. **Copy the iPhone's Ed25519 `owner_peer_id`** from the pairing sheet (or tap
   **Copy Invite Cmd**).
2. **Mint a `#fragment`-only `epsilon-pair://v2#...` invite** on your host node:
   ```bash
   epsilon mesh invite \
     --peer <iphone-peer-id> \
     --label iphone \
     --tier owner-device
   ```
   Credentials live strictly in the URI `#fragment` (never `?query` parameters).
3. **Import the v2 bundle in the iOS app**:
   Open the top-right connection telemetry button:
   - **Scan v2 Pairing QR Code**: live `AVFoundation` camera capture on device,
     or `PhotosPicker` + `CIDetector` fallback on Simulator / denied camera.
   - **Paste `epsilon-pair://v2#` URI**: masked `SecureField` scrubbed
     immediately on submit (`rawUri = ""`).

## Security & Architecture

- **Embedded `iroh 1.7` `/epsilon/rpc/1` C-ABI**: `crates/epsilon-mobile-ffi`
  exports 38 panic-safe `extern "C"` functions, including 17
  `epsilon_mobile_mesh_*` symbols powering client-only QUIC
  (`PortmapperConfig::Disabled`), mutual `SignedNodeCert` handshake, correlated
  full-duplex RPC, sequenced `events.subscribe` streaming, and thin `/v2`
  `ContactCard` / `OfflineNote` networking.
- **60fps isolated streaming store**:
  - `Store/MeshConnectionManager.swift` owns the `EpsilonMeshFFI` handle,
    `NWPathMonitor` (300ms debounced `notifyNetworkChange()`), `scenePhase`
    lifecycle (`.inactive` preserves live QUIC streams; `.background` acquires a
    background task, drains, and suspends while preserving `after_seq` cursors),
    and Keychain endpoint refresh persistence.
  - `Store/ChatThreadStore.swift` caches up to 16 multi-target threads (LRU)
    with pre-parsed `AttributedString` on commit and an isolated 30Hz (33ms)
    `StreamingTurnBuffer` observed solely by the active streaming bubble and
    collapsed `[D77]` live activity pill.
- **Keychain-only secret storage**:
  `Security/KeychainStore.swift` persists only `owner_ed25519_seed_hex` and
  `mesh_owner_credentials_v2` under `dev.epsilon.companion.keychain` with
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Zero secrets ever touch
  `UserDefaults`, `@AppStorage`, logs, or UI error banners.
- **Deterministic C-ABI memory safety**: `EpsilonMeshFFI` dispatches blocking
  FFI calls off `@MainActor`, frees every returned C string in `defer`, and in
  `close()`/`deinit` invokes `epsilon_mobile_mesh_handle_free(handle)` BEFORE
  releasing its retained `Unmanaged` callback box so zero callbacks can ever
  fire after teardown.

## Further Reading

- [Project Overview](../../README.md)
- [Workspace Crate Guide](../../crates/README.md)
- [Surfaces Guide](../../docs/guides/surfaces.md)
- [Personal Mesh Guide](../../docs/guides/personal-mesh.md)
