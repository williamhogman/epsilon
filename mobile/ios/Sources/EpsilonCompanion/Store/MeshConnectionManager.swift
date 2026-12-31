#if os(iOS)
import EpsilonShared
import Foundation
import Network
import Observation
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// Honest per-node transport status rendered in the top-right `ConnectionToolbarButton`,
/// `ConnectionSheetView`, `TargetSwitcherSheet`, and `SwarmPulseView` (`ADR 0024`).
enum NodeTransportStatus: Equatable, Sendable {
    case directQuic(rttMs: UInt64?)
    case relayQuic(rttMs: UInt64?)
    case connecting(phase: String)
    case offlineNote(rendezvousReachable: Bool)
    case revoked(reason: String?)
    case disconnected
    case unpaired

    var shortLabel: String {
        switch self {
        case .directQuic(let rtt):
            if let rtt { return "Direct · \(rtt)ms" }
            return "Direct"
        case .relayQuic(let rtt):
            if let rtt { return "Relay · \(rtt)ms" }
            return "Relay"
        case .connecting(let phase):
            let lower = phase.lowercased()
            if lower.contains("card") || lower.contains("resolv") {
                return "Resolving"
            }
            return "Dialing"
        case .offlineNote:
            return "Offline Note"
        case .revoked:
            return "Revoked"
        case .disconnected:
            return "Offline"
        case .unpaired:
            return "Pair"
        }
    }

    var toolbarCompactLabel: String {
        switch self {
        case .directQuic: return "Direct"
        case .relayQuic: return "Relay"
        case .connecting(let phase):
            return phase.lowercased().contains("resolv") ? "Resolving" : "Dialing"
        case .offlineNote: return "Offline Note"
        case .revoked: return "Revoked"
        case .disconnected: return "Offline"
        case .unpaired: return "Pair"
        }
    }

    var accessibilityLabel: String {
        switch self {
        case .directQuic(let rtt):
            if let rtt { return "Direct QUIC connected, \(rtt) milliseconds latency" }
            return "Direct QUIC connected"
        case .relayQuic(let rtt):
            if let rtt { return "Relay QUIC connected, \(rtt) milliseconds latency" }
            return "Relay QUIC connected"
        case .connecting(let phase):
            return "Connecting, \(phase)"
        case .offlineNote(let reachable):
            return reachable
                ? "Node asleep, offline notes available via Rendezvous"
                : "Node asleep, offline note queued locally"
        case .revoked:
            return "Device certificate revoked"
        case .disconnected:
            return "Offline"
        case .unpaired:
            return "Not paired"
        }
    }

    var isLiveQuic: Bool {
        switch self {
        case .directQuic, .relayQuic: return true
        default: return false
        }
    }

    var isDialing: Bool {
        if case .connecting = self { return true }
        return false
    }

    var isOfflineNote: Bool {
        if case .offlineNote = self { return true }
        return false
    }

    var isRevoked: Bool {
        if case .revoked = self { return true }
        return false
    }
}

/// Thread-safe holder for background tasks so `deinit` can cancel cleanly under strict concurrency.
private final class MeshTaskBox: @unchecked Sendable {
    private let lock = NSLock()
    private var eventTask: Task<Void, Never>?
    private var debounceTask: Task<Void, Never>?

    func setEventTask(_ task: Task<Void, Never>?) {
        let old: Task<Void, Never>?
        lock.lock()
        old = eventTask
        eventTask = task
        lock.unlock()
        old?.cancel()
    }

    func setDebounceTask(_ task: Task<Void, Never>?) {
        let old: Task<Void, Never>?
        lock.lock()
        old = debounceTask
        debounceTask = task
        lock.unlock()
        old?.cancel()
    }

    func cancelAll() {
        setEventTask(nil)
        setDebounceTask(nil)
    }

    deinit {
        cancelAll()
    }
}

/// Owns the embedded `iroh 1.7` `EpsilonMeshFFI` handle, per-node `NodeTransportStatus` telemetry,
/// `NWPathMonitor` network-change debouncing (300ms), iOS `scenePhase` lifecycle management,
/// and Keychain `mesh_owner_credentials_v2` endpoint persistence (`ADR 0024`).
@Observable
@MainActor
final class MeshConnectionManager {
    // MARK: - Observable Transport & Identity State

    private(set) var ownerIdentity: MeshOwnerIdentity?
    private(set) var identitySummary: MeshIdentitySummary?
    private(set) var nodeStatuses: [String: NodeTransportStatus] = [:]
    private(set) var nodeTelemetry: [String: PeerTelemetrySnapshot] = [:]
    private(set) var lastSeqByPeer: [String: UInt64] = [:]
    /// Per-scope monotonic `after_seq` watermarks keyed by `[peerId: [scopeKey: seq]]` (`ADR 0029`).
    private(set) var lastSeqByPeerScope: [String: [String: UInt64]] = [:]
    private(set) var offlineNotesCursor: UInt64 = 0
    private(set) var isRunning: Bool = false
    private(set) var lastSyncDate: Date?
    private(set) var lastError: String?

    var isPaired: Bool {
        identitySummary != nil
    }

    var knownPeers: [MeshPeerSummary] {
        identitySummary?.knownPeers ?? []
    }

    /// True if the active `owner_device` certificate expires in less than 7 days.
    var isOwnerCertExpiringSoon: Bool {
        guard let exp = identitySummary?.certExpiresAtMs, exp > 0 else { return false }
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        return exp <= nowMs || (exp - nowMs) < RendezvousV2Defaults.certExpiryWarningWindowMs
    }

    func status(for peerId: String?) -> NodeTransportStatus {
        guard isPaired else { return .unpaired }
        guard let peerId, !peerId.isEmpty else {
            return .disconnected
        }
        return nodeStatuses[peerId] ?? .disconnected
    }

    // MARK: - Callbacks to Store

    /// Invoked on `@MainActor` for every incoming `MeshCallbackEvent` from Rust.
    var onMeshEvent: ((MeshCallbackEvent) -> Void)?

    /// Invoked on `.active` lifecycle transition so `CompanionStore` can re-dial, re-subscribe
    /// active scopes with preserved `after_seq`, and refresh snapshots.
    var onResumeLifecycle: (() async -> Void)?

    /// Invoked on `.background` before `suspend()` to flush any queued offline notes.
    var onFlushBeforeBackground: (() async -> Void)?

    // MARK: - Production-Safe Test Transport Seam (always `nil` in production)

    struct TestTransportHooks {
        var dialPeer: ((String) async throws -> PeerConnectionInfo)?
        var rpcCall: ((String, String, JSONValue, UInt64) async throws -> JSONValue)?
        var subscribeEvents: ((String, EventScopePayload, Int64) async throws -> JSONValue)?
        var unsubscribeEvents: ((String) async -> Void)?
        var sendOfflineNote: ((String, JSONValue, UInt64) async throws -> SendOfflineNoteResponse)?
        var drainOfflineNotes: ((UInt64) async throws -> DrainOfflineNotesResponse)?
        var previewPairingURI: ((String) async throws -> PairingPreview)?
        var pair: ((String, String?) async throws -> (summary: MeshIdentitySummary, sasCode: String?))?

        init(
            dialPeer: ((String) async throws -> PeerConnectionInfo)? = nil,
            rpcCall: ((String, String, JSONValue, UInt64) async throws -> JSONValue)? = nil,
            subscribeEvents: ((String, EventScopePayload, Int64) async throws -> JSONValue)? = nil,
            unsubscribeEvents: ((String) async -> Void)? = nil,
            sendOfflineNote: ((String, JSONValue, UInt64) async throws -> SendOfflineNoteResponse)? = nil,
            drainOfflineNotes: ((UInt64) async throws -> DrainOfflineNotesResponse)? = nil,
            previewPairingURI: ((String) async throws -> PairingPreview)? = nil,
            pair: ((String, String?) async throws -> (summary: MeshIdentitySummary, sasCode: String?))? = nil
        ) {
            self.dialPeer = dialPeer
            self.rpcCall = rpcCall
            self.subscribeEvents = subscribeEvents
            self.unsubscribeEvents = unsubscribeEvents
            self.sendOfflineNote = sendOfflineNote
            self.drainOfflineNotes = drainOfflineNotes
            self.previewPairingURI = previewPairingURI
            self.pair = pair
        }
    }

    var testHooks: TestTransportHooks?

    // MARK: - Internal State

    private let keychain: KeychainStore
    private var attachedUiModel: UiModelFFIBridge?
    private var attachedUiUpdateHandler: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)?
    private let isPreviewMode: Bool
    private var mesh: EpsilonMeshFFI?
    private let taskBox = MeshTaskBox()
    private nonisolated(unsafe) var pathMonitor: NWPathMonitor?
    private let pathQueue = DispatchQueue(label: "dev.epsilon.companion.nwpath", qos: .utility)
    private var lastPathSignature: String?
    private var activeScopesByPeer: [String: [String: EventScopePayload]] = [:]
    /// Silent migration grace window start timestamp per peer (`ADR 0029`, 2.5s).
    private var migratingSinceByPeer: [String: Date] = [:]

    /// Debounce interval for `NWPathMonitor` network interface changes (300ms).
    private static let networkChangeDebounceNs: UInt64 = 300_000_000
    /// Silent migration grace interval suppressing transient `Disconnected` UI flicker (2.5s).
    private static let migratingGraceInterval: TimeInterval = 2.5

    init(keychain: KeychainStore = KeychainStore(), isPreviewMode: Bool = false) {
        self.keychain = keychain
        self.isPreviewMode = isPreviewMode
    }

    deinit {
        taskBox.cancelAll()
        pathMonitor?.cancel()
    }

    // MARK: - Bootstrap & Keychain Lifecycle

    /// Loads or mints the device's Ed25519 owner seed in Keychain, creates the embedded
    /// `EpsilonMeshFFI` client, applies persisted `mesh_owner_credentials_v2` if present,
    /// and starts `NWPathMonitor`.
    func bootstrap() async {
        guard !isPreviewMode, testHooks == nil else { return }
        guard mesh == nil else { return }

        do {
            let seedHex: String
            if let existing = try keychain.loadOwnerSeedHex() {
                seedHex = existing
            } else {
                let (legacyClient, _) = try EpsilonFFI.createGenerated()
                let generatedSeed = try legacyClient.exportSeedHex()
                try keychain.saveOwnerSeedHex(generatedSeed)
                seedHex = generatedSeed
            }

            let client = try await EpsilonMeshFFI.create(seedHex: seedHex, relayMode: "public")
            self.mesh = client
            self.ownerIdentity = client.ownerIdentity
            if let attachedUiModel, let attachedUiUpdateHandler {
                await client.attachUiModel(attachedUiModel, onUpdate: attachedUiUpdateHandler)
            }
            startEventConsumer(for: client)
            startNetworkMonitor()

            if let credsJSON = try keychain.loadMeshCredentialsV2() {
                let summary = try await client.applyCredentials(credsJSON)
                self.identitySummary = summary
                seedInitialNodeStatuses(for: summary.knownPeers)
                _ = try await client.resume()
                self.isRunning = true
            }
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    /// Parses and validates a `#fragment`-only `epsilon-pair://v2#...` URI via Rust FFI,
    /// persists `MeshOwnerCredentialsV2` strictly in Keychain (`ThisDeviceOnly`), applies it
    /// to `EpsilonMeshFFI`, and resumes the `iroh` endpoint.
    /// Safe non-secret preview for either `epsilon-pair://v3#...` (primary) or `epsilon-pair://v2#...` (offline fallback).
    enum PairingPreview: Sendable, Equatable {
        case v3(MeshPairingV3PreviewDTO)
        case v2(MeshPairingV2Preview)
    }

    func previewPairingURI(_ rawURI: String) async throws -> PairingPreview {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        if let hook = testHooks?.previewPairingURI {
            return try await hook(trimmed)
        }
        if trimmed.hasPrefix("epsilon-pair://v3#") {
            let preview = try await EpsilonMeshFFI.parsePairingUriV3(trimmed)
            return .v3(preview)
        }
        if trimmed.hasPrefix("epsilon-pair://v2#") {
            let preview = try await EpsilonMeshFFI.parsePairingUriV2(trimmed)
            return .v2(preview)
        }
        // Fail closed via Rust v3 validator so v1, ?query, and malformed URIs return canonical error.
        _ = try await EpsilonMeshFFI.parsePairingUriV3(trimmed)
        throw EpsilonFFIError.ffiError(code: "invalid_pairing_uri", message: "Unsupported pairing URI version.")
    }

    func pair(
        withURI rawURI: String,
        deviceLabel: String? = nil
    ) async throws -> (summary: MeshIdentitySummary, sasCode: String?) {
        if isPreviewMode {
            if let existing = identitySummary {
                return (existing, nil)
            }
            throw EpsilonFFIError.ffiError(code: "preview", message: "Pairing disabled in preview.")
        }

        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        if let hook = testHooks?.pair {
            let (summary, sasCode) = try await hook(trimmed, deviceLabel)
            self.identitySummary = summary
            self.lastError = nil
            seedInitialNodeStatuses(for: summary.knownPeers)
            self.isRunning = true
            return (summary, sasCode)
        }
        if mesh == nil {
            await bootstrap()
        }
        guard let client = mesh else {
            throw EpsilonFFIError.handleClosed
        }

        let credsJSON: String
        let sasCode: String?

        if trimmed.hasPrefix("epsilon-pair://v3#") {
            // 1. Fail-closed preview validation in Rust before dialing QUIC `/epsilon/pair/1`.
            _ = try await EpsilonMeshFFI.parsePairingUriV3(trimmed)

            // 2. Execute live 1-way ephemeral v3 QUIC pairing handshake (`ALPN_PAIR_V1`).
            let resolvedLabel = deviceLabel ?? UIDevice.current.name
            let joinResult = try await client.pairV3Join(
                uri: trimmed,
                deviceLabel: resolvedLabel,
                timeoutMs: 120_000
            )
            credsJSON = try joinResult.buildMeshOwnerCredentialsV2JSON()
            sasCode = joinResult.sasCode
        } else if trimmed.hasPrefix("epsilon-pair://v2#") {
            // Offline fallback: `#fragment`-only `epsilon-pair://v2#` credentials bundle.
            _ = try await EpsilonMeshFFI.parsePairingUriV2(trimmed)
            credsJSON = try MeshPairingV2Codec.extractCredentialsJSON(from: trimmed)
            sasCode = nil
        } else {
            // Fail closed in Rust (rejects v1, ?query, raw JSON).
            _ = try await EpsilonMeshFFI.parsePairingUriV3(trimmed)
            throw EpsilonFFIError.ffiError(code: "invalid_pairing_uri", message: "Unsupported pairing URI.")
        }

        // 3. Apply credentials fail-closed in Rust (verifies Root CA, owner_device depth-0 cert
        //    bound to local owner_peer_id, non-expiry, peer certs, and Rendezvous config).
        let summary = try await client.applyCredentials(credsJSON)

        // 4. Persist ONLY after Rust validation succeeds.
        try keychain.saveMeshCredentialsV2(credsJSON)
        try? keychain.deleteActivePairingURI()

        self.identitySummary = summary
        self.lastError = nil
        seedInitialNodeStatuses(for: summary.knownPeers)

        if !isRunning {
            _ = try await client.resume()
            self.isRunning = true
        }
        return (summary, sasCode)
    }

    /// Unpairs the device: disconnects peers, suspends `iroh::Endpoint`, wipes Keychain v2
    /// credentials and legacy v1 URI, and resets per-node statuses cleanly.
    func unpair() async {
        activeScopesByPeer.removeAll()
        lastSeqByPeer.removeAll()
        lastSeqByPeerScope.removeAll()
        migratingSinceByPeer.removeAll()
        nodeTelemetry.removeAll()
        nodeStatuses.removeAll()
        identitySummary = nil
        lastSyncDate = nil
        lastError = nil

        if !isPreviewMode && testHooks == nil {
            try? keychain.wipePairingCredentials()
            if let client = mesh {
                _ = try? await client.suspend()
            }
        }
        isRunning = false
    }

    /// Attach (or detach when `uiModel == nil`) a unified Rust `UiModelFFIBridge` so inbound
    /// `/epsilon/rpc/1` events and peer connection transitions feed directly into `EpsilonUiModel`.
    func attachUiModel(
        _ uiModel: UiModelFFIBridge?,
        onUpdate: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)? = nil
    ) async {
        attachedUiModel = uiModel
        attachedUiUpdateHandler = onUpdate
        if let client = mesh {
            await client.attachUiModel(uiModel, onUpdate: onUpdate)
        }
    }

    /// Explicitly shuts down the native `EpsilonMeshClient` handle.
    func shutdown() async {
        taskBox.cancelAll()
        pathMonitor?.cancel()
        pathMonitor = nil
        if let client = mesh {
            self.mesh = nil
            await client.close()
        }
        isRunning = false
    }

    // MARK: - iOS `scenePhase` Lifecycle (`ADR 0024`)

    func handleScenePhase(_ phase: ScenePhase) {
        guard !isPreviewMode else { return }

        switch phase {
        case .active:
            Task { @MainActor in
                await resumeFromForeground()
            }
        case .inactive:
            // CRITICAL: Keep iroh QUIC streams alive during `.inactive` so Face ID sheets,
            // Control Center, and system alerts never interrupt active streaming chat turns.
            break
        case .background:
            Task { @MainActor in
                await suspendForBackground()
            }
        @unknown default:
            break
        }
    }

    private func resumeFromForeground() async {
        if mesh == nil {
            await bootstrap()
        }
        guard let client = mesh, isPaired else { return }

        do {
            _ = try await client.resume()
            isRunning = true
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }

        if let onResumeLifecycle {
            await onResumeLifecycle()
        }
    }

    private func suspendForBackground() async {
        guard let client = mesh else { return }

        #if canImport(UIKit)
        var bgTaskId: UIBackgroundTaskIdentifier = .invalid
        bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "epsilon-mesh-suspend") {
            if bgTaskId != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskId)
                bgTaskId = .invalid
            }
        }
        defer {
            if bgTaskId != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskId)
                bgTaskId = .invalid
            }
        }
        #endif

        if let onFlushBeforeBackground {
            await onFlushBeforeBackground()
        }

        // Preserve `lastSeqByPeer` cursors across suspend for lossless reconnect replay.
        _ = try? await client.suspend()
        isRunning = false
        for peerId in nodeStatuses.keys {
            if case .revoked = nodeStatuses[peerId] {
                continue
            }
            nodeStatuses[peerId] = .disconnected
        }
    }

    // MARK: - Peer Dialing, RPC, Subscriptions & Thin `/v2` Rendezvous

    @discardableResult
    func connectPeer(_ peerId: String) async throws -> PeerConnectionInfo {
        if case .revoked(let reason) = nodeStatuses[peerId] {
            throw EpsilonFFIError.ffiError(
                code: "revoked",
                message: reason ?? "This device was revoked by \(peerId.prefix(8))."
            )
        }
        if let hook = testHooks?.dialPeer {
            isRunning = true
            nodeStatuses[peerId] = .connecting(phase: "dialing")
            do {
                let info = try await hook(peerId)
                applyConnectionInfo(info)
                lastSyncDate = Date()
                return info
            } catch let err as EpsilonFFIError {
                if err.isRevokedError {
                    nodeStatuses[peerId] = .revoked(reason: err.localizedDescription)
                } else {
                    let hasRendezvous = identitySummary?.rendezvousConfigured ?? false
                    nodeStatuses[peerId] = .offlineNote(rendezvousReachable: hasRendezvous)
                }
                throw err
            }
        }
        guard let client = mesh else {
            throw EpsilonFFIError.handleClosed
        }
        if !isRunning {
            _ = try await client.resume()
            isRunning = true
        }
        let hadLiveRoute = nodeStatuses[peerId]?.isLiveQuic ?? false
        if !hadLiveRoute && !isWithinMigratingGrace(peerId: peerId) {
            nodeStatuses[peerId] = .connecting(phase: "dialing")
        }
        do {
            let info = try await client.connectPeer(peerId)
            migratingSinceByPeer.removeValue(forKey: peerId)
            applyConnectionInfo(info)
            lastSyncDate = Date()
            if let telemetry = try? await client.peerTelemetry(peerId) {
                nodeTelemetry[peerId] = telemetry
            }
            return info
        } catch let err as EpsilonFFIError {
            migratingSinceByPeer.removeValue(forKey: peerId)
            if err.isRevokedError {
                nodeStatuses[peerId] = .revoked(reason: err.localizedDescription)
            } else {
                let hasRendezvous = identitySummary?.rendezvousConfigured ?? false
                nodeStatuses[peerId] = .offlineNote(rendezvousReachable: hasRendezvous)
            }
            throw err
        }
    }

    /// Make-before-break direct route promotion (`ADR 0029`):
    /// refreshes ContactCard and dials/promotes the new path FIRST under silent `Migrating` grace
    /// without calling `disconnectPeer` beforehand, then resubscribes ALL active scopes using
    /// their exact per-scope `lastSeqByPeerScope` watermarks! The superseded route is torn down
    /// strictly inside `MobileIrohPeer` AFTER the promoted stream finishes handshake.
    func reconnectDirect(peerId: String) async {
        if case .revoked = nodeStatuses[peerId] {
            migratingSinceByPeer.removeValue(forKey: peerId)
            return
        }
        guard mesh != nil || testHooks?.dialPeer != nil else { return }
        let priorStatus = nodeStatuses[peerId]
        migratingSinceByPeer[peerId] = Date()

        if let client = mesh {
            _ = try? await client.refreshContactCard(peerId: peerId)
        }

        do {
            let info = try await connectPeer(peerId)
            migratingSinceByPeer.removeValue(forKey: peerId)
            if case .revoked = nodeStatuses[peerId] {
                return
            }
            applyConnectionInfo(info)
            if let scopes = activeScopesByPeer[peerId], !scopes.isEmpty {
                for (_, scope) in scopes.sorted(by: { $0.key < $1.key }) {
                    _ = try? await subscribeEvents(peerId: peerId, scope: scope)
                }
            }
        } catch {
            migratingSinceByPeer.removeValue(forKey: peerId)
            // Never overwrite terminal `.revoked` status (`SEC-07`).
            if (error as? EpsilonFFIError)?.isRevokedError == true {
                if case .revoked = nodeStatuses[peerId] {
                    return
                }
                nodeStatuses[peerId] = .revoked(reason: error.localizedDescription)
                return
            }
            if case .revoked = nodeStatuses[peerId] {
                return
            }
            // Preserve prior live route status if promotion failed within grace without tearing down.
            if let priorStatus, priorStatus.isLiveQuic {
                nodeStatuses[peerId] = priorStatus
            }
        }
    }

    func refreshContactCard(peerId: String) async throws -> RefreshContactCardResponse {
        guard let client = mesh else {
            throw EpsilonFFIError.handleClosed
        }
        let response = try await client.refreshContactCard(peerId: peerId)
        persistUpdatedEndpoints(
            peerId: response.peerId,
            directAddrs: response.directAddrs,
            relayUrl: response.relayUrl,
            endpointEpochMs: response.endpointEpochMs
        )
        return response
    }

    func rpcCall(
        peerId: String,
        method: String,
        params: JSONValue = .object([:]),
        timeoutMs: UInt64 = 0
    ) async throws -> JSONValue {
        do {
            let result: JSONValue
            if let hook = testHooks?.rpcCall {
                result = try await hook(peerId, method, params, timeoutMs)
            } else {
                guard let client = mesh else {
                    throw EpsilonFFIError.handleClosed
                }
                result = try await client.rpcCall(
                    peerId: peerId,
                    method: method,
                    params: params,
                    timeoutMs: timeoutMs
                )
            }
            lastSyncDate = Date()
            return result
        } catch let err as EpsilonFFIError {
            if err.isRevokedError {
                nodeStatuses[peerId] = .revoked(reason: err.localizedDescription)
            } else if err.isTransportOrOfflineError {
                let hasRendezvous = identitySummary?.rendezvousConfigured ?? false
                nodeStatuses[peerId] = .offlineNote(rendezvousReachable: hasRendezvous)
            }
            throw err
        }
    }

    @discardableResult
    func subscribeEvents(
        peerId: String,
        scope: EventScopePayload,
        afterSeq: Int64? = nil
    ) async throws -> JSONValue {
        let scopeKey = scope.scopeKey
        var peerScopes = activeScopesByPeer[peerId] ?? [:]
        peerScopes[scopeKey] = scope
        activeScopesByPeer[peerId] = peerScopes
        let scopedWatermark = lastSeqByPeerScope[peerId]?[scopeKey]
        let effectiveAfterSeq: Int64 =
            afterSeq
            ?? scopedWatermark.map { Int64(bitPattern: $0) }
            ?? lastSeqByPeer[peerId].map { Int64(bitPattern: $0) }
            ?? -1
        if let hook = testHooks?.subscribeEvents {
            return try await hook(peerId, scope, effectiveAfterSeq)
        }
        guard let client = mesh else {
            throw EpsilonFFIError.handleClosed
        }
        return try await client.subscribeEvents(
            peerId: peerId,
            scope: scope,
            afterSeq: effectiveAfterSeq
        )
    }

    func unsubscribeEvents(peerId: String) async {
        activeScopesByPeer.removeValue(forKey: peerId)
        if let hook = testHooks?.unsubscribeEvents {
            await hook(peerId)
            return
        }
        guard let client = mesh else { return }
        _ = try? await client.unsubscribeEvents(peerId: peerId)
    }

    private func isWithinMigratingGrace(peerId: String) -> Bool {
        guard let since = migratingSinceByPeer[peerId] else { return false }
        return Date().timeIntervalSince(since) < Self.migratingGraceInterval
    }

    private static func extractEventScopeKey(from eventJson: String) -> String? {
        guard let data = eventJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let scope = obj["scope"] as? [String: Any],
              let kind = scope["kind"] as? String
        else {
            return nil
        }
        if kind == "global" {
            return "global"
        }
        if let id = scope["id"] as? String, !id.isEmpty {
            return "\(kind):\(id)"
        }
        return nil
    }

    func refreshTelemetry(for peerId: String) async {
        guard let client = mesh else { return }
        if let snapshot = try? await client.peerTelemetry(peerId) {
            nodeTelemetry[peerId] = snapshot
            applyTelemetrySnapshot(snapshot)
        }
    }

    func sendOfflineNote(
        targetPeerId: String,
        payload: JSONValue,
        ttlMs: UInt64 = RendezvousV2Defaults.pendingIntentTTLMs
    ) async throws -> SendOfflineNoteResponse {
        if let hook = testHooks?.sendOfflineNote {
            return try await hook(targetPeerId, payload, ttlMs)
        }
        guard let client = mesh else {
            throw EpsilonFFIError.handleClosed
        }
        return try await client.sendOfflineNote(
            targetPeerId: targetPeerId,
            payload: payload,
            ttlMs: ttlMs
        )
    }

    func drainOfflineNotes() async throws -> DrainOfflineNotesResponse {
        let response: DrainOfflineNotesResponse
        if let hook = testHooks?.drainOfflineNotes {
            response = try await hook(offlineNotesCursor)
        } else {
            guard let client = mesh else {
                throw EpsilonFFIError.handleClosed
            }
            response = try await client.drainOfflineNotes(afterSeq: offlineNotesCursor)
        }
        if response.nextSeq > offlineNotesCursor {
            offlineNotesCursor = response.nextSeq
        }
        return response
    }

    func signApproval(_ request: SignApprovalRequest) async throws -> SignApprovalResponse {
        guard let client = mesh else {
            throw EpsilonFFIError.handleClosed
        }
        return try await client.signApproval(request)
    }

    // MARK: - Preview & Test Configuration Helpers

    func seedPreview(
        owner: MeshOwnerIdentity,
        summary: MeshIdentitySummary,
        statuses: [String: NodeTransportStatus]
    ) {
        self.ownerIdentity = owner
        self.identitySummary = summary
        self.nodeStatuses = statuses
        self.isRunning = true
        self.lastSyncDate = Date()
    }

    func configureForTesting(
        owner: MeshOwnerIdentity? = nil,
        summary: MeshIdentitySummary?,
        statuses: [String: NodeTransportStatus] = [:],
        telemetry: [String: PeerTelemetrySnapshot] = [:],
        isRunning: Bool = true
    ) {
        self.ownerIdentity = owner
        self.identitySummary = summary
        self.nodeStatuses = statuses
        self.nodeTelemetry = telemetry
        self.lastSeqByPeer = [:]
        self.lastSeqByPeerScope = [:]
        self.activeScopesByPeer = [:]
        self.migratingSinceByPeer = [:]
        self.offlineNotesCursor = 0
        self.lastError = nil
        self.isRunning = isRunning
        self.lastSyncDate = summary != nil ? Date() : nil
    }

    func injectTestEvent(_ event: MeshCallbackEvent) {
        handleIncomingEvent(event)
    }

    // MARK: - Private Event & Network Handling

    private func startEventConsumer(for client: EpsilonMeshFFI) {
        let task = Task { [weak self] in
            for await event in client.events {
                guard !Task.isCancelled else { break }
                await MainActor.run {
                    self?.handleIncomingEvent(event)
                }
            }
        }
        taskBox.setEventTask(task)
    }

    private func handleIncomingEvent(_ event: MeshCallbackEvent) {
        switch event {
        case .connectionState(
            let peerId,
            let state,
            let phase,
            let transportPath,
            let rttMs,
            let activeAddr,
            let certExpiresAtMs,
            let error
        ):
            updateNodeStatus(
                peerId: peerId,
                state: state,
                phase: phase,
                transportPath: transportPath,
                rttMs: rttMs,
                activeAddr: activeAddr,
                certExpiresAtMs: certExpiresAtMs,
                error: error
            )

        case .daemonEvent(let peerId, let seq, _, let eventJson, _):
            if seq > (lastSeqByPeer[peerId] ?? 0) {
                lastSeqByPeer[peerId] = seq
            }
            if let scopeKey = Self.extractEventScopeKey(from: eventJson) {
                var byScope = lastSeqByPeerScope[peerId] ?? [:]
                if seq > (byScope[scopeKey] ?? 0) {
                    byScope[scopeKey] = seq
                    lastSeqByPeerScope[peerId] = byScope
                }
            }
            lastSyncDate = Date()

        case .peerEndpointsUpdated(let peerId, let directAddrs, let relayUrl, let endpointEpochMs):
            persistUpdatedEndpoints(
                peerId: peerId,
                directAddrs: directAddrs,
                relayUrl: relayUrl,
                endpointEpochMs: endpointEpochMs
            )

        case .offlineNotesDrained(_, let nextSeq):
            if nextSeq > offlineNotesCursor {
                offlineNotesCursor = nextSeq
            }
        }

        onMeshEvent?(event)
    }

    private func seedInitialNodeStatuses(for peers: [MeshPeerSummary]) {
        var next: [String: NodeTransportStatus] = [:]
        for peer in peers {
            next[peer.peerId] = nodeStatuses[peer.peerId] ?? .disconnected
        }
        nodeStatuses = next
    }

    private func applyConnectionInfo(_ info: PeerConnectionInfo) {
        switch info.transportPath {
        case "direct_quic", "local":
            nodeStatuses[info.peerId] = .directQuic(rttMs: info.rttMs)
        case "relay":
            nodeStatuses[info.peerId] = .relayQuic(rttMs: info.rttMs)
        default:
            nodeStatuses[info.peerId] = .relayQuic(rttMs: info.rttMs)
        }
    }

    private func applyTelemetrySnapshot(_ snapshot: PeerTelemetrySnapshot) {
        updateNodeStatus(
            peerId: snapshot.peerId,
            state: snapshot.state,
            phase: nil,
            transportPath: snapshot.transportPath,
            rttMs: snapshot.rttMs,
            activeAddr: snapshot.activeAddr,
            certExpiresAtMs: snapshot.certExpiresAtMs,
            error: nil
        )
    }

    private func updateNodeStatus(
        peerId: String,
        state: String,
        phase: String?,
        transportPath: String,
        rttMs: UInt64?,
        activeAddr: String?,
        certExpiresAtMs: UInt64?,
        error: String?
    ) {
        guard !peerId.isEmpty else { return }
        switch state {
        case "revoked":
            migratingSinceByPeer.removeValue(forKey: peerId)
            nodeStatuses[peerId] = .revoked(reason: error)
        case "connected":
            migratingSinceByPeer.removeValue(forKey: peerId)
            if transportPath == "direct_quic" || transportPath == "local" {
                nodeStatuses[peerId] = .directQuic(rttMs: rttMs)
            } else {
                nodeStatuses[peerId] = .relayQuic(rttMs: rttMs)
            }
        case "connecting":
            if !isWithinMigratingGrace(peerId: peerId) {
                nodeStatuses[peerId] = .connecting(phase: phase ?? "dialing")
            }
        case "offline_note":
            migratingSinceByPeer.removeValue(forKey: peerId)
            nodeStatuses[peerId] = .offlineNote(
                rendezvousReachable: identitySummary?.rendezvousConfigured ?? false
            )
        default:
            if case .revoked = nodeStatuses[peerId] {
                return
            }
            // Suppress transient `Disconnected` UI flicker during active make-before-break grace.
            if !isWithinMigratingGrace(peerId: peerId) {
                nodeStatuses[peerId] = .disconnected
            }
        }

        if let existing = nodeTelemetry[peerId] {
            nodeTelemetry[peerId] = PeerTelemetrySnapshot(
                peerId: peerId,
                state: state,
                transportPath: transportPath,
                rttMs: rttMs ?? existing.rttMs,
                activeAddr: activeAddr ?? existing.activeAddr,
                lastSeenSeq: lastSeqByPeer[peerId] ?? existing.lastSeenSeq,
                subscribed: existing.subscribed,
                endpointEpochMs: existing.endpointEpochMs,
                directAddrs: existing.directAddrs,
                relayUrl: existing.relayUrl,
                certExpiresAtMs: certExpiresAtMs ?? existing.certExpiresAtMs
            )
        }
    }

    private func persistUpdatedEndpoints(
        peerId: String,
        directAddrs: [String],
        relayUrl: String?,
        endpointEpochMs: UInt64
    ) {
        guard !isPreviewMode, testHooks == nil else { return }
        guard let existingJSON = try? keychain.loadMeshCredentialsV2(),
              let updatedJSON = MeshPairingV2Codec.updatingPeerEndpoints(
                  in: existingJSON,
                  peerId: peerId,
                  directAddrs: directAddrs,
                  relayUrl: relayUrl,
                  endpointEpochMs: endpointEpochMs
              )
        else {
            return
        }
        try? keychain.saveMeshCredentialsV2(updatedJSON)

        if let summary = identitySummary {
            let updatedPeers = summary.knownPeers.map { peer -> MeshPeerSummary in
                guard peer.peerId == peerId, endpointEpochMs >= peer.endpointEpochMs else {
                    return peer
                }
                return MeshPeerSummary(
                    peerId: peer.peerId,
                    shortFingerprint: peer.shortFingerprint,
                    label: peer.label,
                    trustTier: peer.trustTier,
                    directAddrs: directAddrs,
                    relayUrl: relayUrl ?? peer.relayUrl,
                    endpointEpochMs: endpointEpochMs,
                    certExpiresAtMs: peer.certExpiresAtMs
                )
            }
            identitySummary = MeshIdentitySummary(
                ownerPeerId: summary.ownerPeerId,
                ownerPublicKeyHex: summary.ownerPublicKeyHex,
                shortFingerprint: summary.shortFingerprint,
                certExpiresAtMs: summary.certExpiresAtMs,
                peerCount: updatedPeers.count,
                rendezvousConfigured: summary.rendezvousConfigured,
                rendezvousHost: summary.rendezvousHost,
                knownPeers: updatedPeers
            )
        }
    }

    private func startNetworkMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let ifaceNames = path.availableInterfaces.map(\.name).sorted().joined(separator: ",")
            let sig = "\(path.status)-\(path.isExpensive)-\(path.isConstrained)-\(ifaceNames)"
            Task { @MainActor [weak self] in
                self?.scheduleDebouncedNetworkChange(signature: sig, isSatisfied: path.status == .satisfied)
            }
        }
        monitor.start(queue: pathQueue)
        pathMonitor = monitor
    }

    private func scheduleDebouncedNetworkChange(signature: String, isSatisfied: Bool) {
        if lastPathSignature == nil {
            lastPathSignature = signature
            return
        }
        guard lastPathSignature != signature else { return }
        lastPathSignature = signature

        let task = Task { [weak self] in
            try? await Task.sleep(nanoseconds: Self.networkChangeDebounceNs)
            guard !Task.isCancelled else { return }
            await MainActor.run { [weak self] in
                guard let self, self.isRunning, let client = self.mesh else { return }
                Task {
                    _ = try? await client.notifyNetworkChange()
                    if isSatisfied, let onResume = self.onResumeLifecycle {
                        await onResume()
                    }
                }
            }
        }
        taskBox.setDebounceTask(task)
    }
}
#endif
