import Foundation
import Observation

enum CompanionTab: Hashable, Sendable {
    case inbox
    case cos
    case pulse
}

enum ConnectionState: Equatable, Sendable {
    case unpaired
    case connected
    case reconnecting
    case offline

    var accessibilityLabel: String {
        switch self {
        case .unpaired: return "Unpaired"
        case .connected: return "Connected"
        case .reconnecting: return "Reconnecting"
        case .offline: return "Offline"
        }
    }

    var shortLabel: String {
        accessibilityLabel
    }
}

/// Thread-safe task holder allowing `@MainActor` `CompanionStore.deinit` to cancel any active
/// push stream task cleanly under Swift strict concurrency without leaking background tasks.
private final class StreamTaskBox: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Never>?

    func replace(with next: Task<Void, Never>?) {
        let previous: Task<Void, Never>?
        lock.lock()
        previous = task
        task = next
        lock.unlock()
        previous?.cancel()
    }

    func cancel() {
        replace(with: nil)
    }

    deinit {
        cancel()
    }
}

/// Primary `@Observable @MainActor` state store orchestrating `EpsilonFFI`,
/// `KeychainStore`, and `RendezvousClient` (`[D70]`, `[D77]`, `[D78]`, `[D81]`, `[D83]`, ADR 0021).
///
/// All Attention Inbox ranking, deduplication, and 5-tier projection flow strictly through Rust
/// FFI (`EpsilonFFI.parseInboxSnapshot`); Swift never computes local urgency ranks or sorts items.
@Observable
@MainActor
final class CompanionStore {
    // MARK: - Navigation & Sheet State

    var selectedTab: CompanionTab = .inbox
    var isPairingSheetPresented: Bool = false
    var activeHandoffCard: MobileInboxItem?

    // MARK: - Identity, Pairing & Transport State

    private(set) var ownerIdentity: OwnerIdentity?
    private(set) var pairingInfo: PairingInfo?
    private(set) var connectionState: ConnectionState = .unpaired
    private(set) var lastSyncDate: Date?
    private(set) var lastSeq: UInt64 = 0

    // MARK: - Projected Views (Rust FFI Single Source of Truth)

    private(set) var inbox: MobileInboxProjection = .empty
    private(set) var pulse: SwarmPulseProjection = .empty
    private(set) var cos: CosMessagesProjection = .empty
    private(set) var optInTraceMessages: [CosChatMessage] = []
    private(set) var optInTrailingTrace: [CosTraceEntry] = []

    // MARK: - Transient UI Feedback & In-Flight Tracking

    var errorBanner: String?
    private(set) var isSubmittingAction: Bool = false
    /// Item IDs with an in-flight approval, response, or triage RPC (replaces local rank drift).
    private(set) var pendingActionItemIds: Set<String> = []

    private(set) var approvalSignedTick: Int = 0
    private(set) var denyConfirmedTick: Int = 0
    private(set) var selectionTick: Int = 0
    private(set) var errorTick: Int = 0

    // MARK: - Internal Collaborators & Raw Snapshot Caches

    private let keychain: KeychainStore
    private let rendezvous: RendezvousClient
    private let isPreviewMode: Bool
    private var ffi: EpsilonFFI?
    private let streamTaskBox = StreamTaskBox()

    private static let maxInboxCards = 256
    private static let maxInboxApprovals = 256
    private static let maxInboxTriageOps = 256
    private static let maxCosRawMessages = 512

    // Proposed SSE reconnect & non-SSE fallback intervals ("TBD, measure first" per AGENTS.md).
    private static let streamInitialBackoffSeconds: Double = 1.0
    private static let streamMaxBackoffSeconds: Double = 30.0
    private static let jsonFallbackBaseIntervalSeconds: Double = 2.0
    private static let jsonFallbackMaxIntervalSeconds: Double = 15.0

    /// Canonical daemon `InboxProjectionSnapshot` when `inbox.list` returns `"projection"`.
    private var latestCanonicalProjection: JSONValue?
    private var rawCardsById: [String: JSONValue] = [:]
    private var rawApprovalsById: [String: JSONValue] = [:]
    private var rawTriageOpsByCardId: [String: JSONValue] = [:]
    private var rawLegacyItems: [JSONValue] = []
    private var cosSessionId: String?
    private var rawCosSnapshotJSON: String?
    private var requestCounter: UInt64 = 1

    // MARK: - Computed Helpers (Canonical 5-Tier Slices Preserving Rust Order)

    var isPaired: Bool {
        pairingInfo != nil
    }

    var openInboxCount: Int {
        inbox.openCount
    }

    var needsApprovalItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 0 }
    }

    var questionItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 1 }
    }

    var alertAndUpdateItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 2 }
    }

    var activeInboxItems: [MobileInboxItem] {
        inbox.items.filter(\.isOpen)
    }

    var snoozedItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 3 }
    }

    var resolvedItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 4 }
    }

    /// Peripheral vitality count for calm empty state (`"All clear — N agents active"`).
    var activeAgentsCount: Int {
        let fromNodes = pulse.nodes.reduce(0) { $0 + max(0, $1.activeWorkers) }
        let fromSwarms = pulse.swarms.reduce(0) { $0 + max(0, $1.activeWorkers) }
        return max(fromNodes, fromSwarms)
    }

    // MARK: - Lifecycle

    init(
        keychain: KeychainStore = KeychainStore(),
        rendezvous: RendezvousClient = RendezvousClient(),
        previewMode: Bool = false
    ) {
        self.keychain = keychain
        self.rendezvous = rendezvous
        self.isPreviewMode = previewMode

        if !previewMode {
            bootstrapIdentityAndPairing()
        }
    }

    deinit {
        streamTaskBox.cancel()
    }

    func start() {
        guard !isPreviewMode else { return }
        if isPaired {
            startEventStream()
        } else {
            isPairingSheetPresented = true
        }
    }

    func stop() {
        streamTaskBox.cancel()
    }

    func triggerSelectionHaptic() {
        selectionTick &+= 1
    }

    func clearError() {
        errorBanner = nil
    }

    // MARK: - Bootstrap (Keychain -> FFI)

    private func bootstrapIdentityAndPairing() {
        do {
            let client: EpsilonFFI
            let identity: OwnerIdentity

            if let existingSeed = try keychain.loadOwnerSeedHex() {
                (client, identity) = try EpsilonFFI.createFromSeedHex(existingSeed)
            } else {
                (client, identity) = try EpsilonFFI.createGenerated()
                let freshSeed = try client.exportSeedHex()
                try keychain.saveOwnerSeedHex(freshSeed)
            }

            self.ffi = client
            self.ownerIdentity = identity

            if let savedURI = try keychain.loadActivePairingURI() {
                let info = try client.configurePairing(uri: savedURI)
                self.pairingInfo = info
                self.connectionState = .reconnecting
            } else {
                self.pairingInfo = try client.pairingInfo()
                self.connectionState = self.pairingInfo == nil ? .unpaired : .reconnecting
            }
        } catch {
            self.connectionState = .unpaired
            recordSafeError("Unable to initialize device identity in Keychain.")
        }
    }

    // MARK: - Pairing & Disconnect (`PR-08` Zero-Secret-Echo)

    /// Validates and previews a `#fragment` pairing URI without mutating client state.
    func previewPairingURI(_ rawURI: String) -> Result<PairingInfo, EpsilonFFIError> {
        guard !isPreviewMode else {
            return .failure(.ffiError(code: "preview_mode", message: "Pairing is disabled in preview mode."))
        }
        do {
            let info = try EpsilonFFI.parsePairingURI(rawURI)
            return .success(info)
        } catch let ffiError as EpsilonFFIError {
            return .failure(ffiError)
        } catch {
            return .failure(.ffiError(code: "invalid_pairing_uri", message: "Invalid pairing URI — check the #fragment format."))
        }
    }

    /// Configures zero-knowledge pairing via Rust FFI and persists the URI strictly in Keychain.
    ///
    /// Never echoes the raw URI, `#fragment`, or `swarm_key_hex` in any error message or state.
    func pairDevice(rawURI: String) async -> Bool {
        guard !isPreviewMode else { return false }
        guard let ffi else {
            recordSafeError("Device cryptographic identity is not ready.")
            return false
        }

        isSubmittingAction = true
        defer { isSubmittingAction = false }

        do {
            let info = try ffi.configurePairing(uri: rawURI)
            try keychain.saveActivePairingURI(rawURI)

            self.pairingInfo = info
            self.lastSeq = 0
            self.latestCanonicalProjection = nil
            self.rawCardsById.removeAll()
            self.rawApprovalsById.removeAll()
            self.rawTriageOpsByCardId.removeAll()
            self.rawLegacyItems.removeAll()
            self.pendingActionItemIds.removeAll()
            self.cosSessionId = nil
            self.rawCosSnapshotJSON = nil
            self.errorBanner = nil
            self.connectionState = .reconnecting
            self.approvalSignedTick &+= 1

            let healthy = (try? await rendezvous.checkHealth(baseURLString: info.rendezvousUrl)) ?? false
            self.connectionState = healthy ? .connected : .reconnecting
            if healthy {
                self.lastSyncDate = Date()
            }

            startEventStream()
            await requestRefresh()
            return true
        } catch {
            recordSafeError("Invalid pairing URI — check the #fragment format.")
            return false
        }
    }

    /// Wipes the active pairing URI from Keychain and zeroizes the in-memory symmetric swarm key.
    func disconnectDevice() {
        stop()

        if !isPreviewMode {
            _ = try? ffi?.clearPairing()
            try? keychain.deleteActivePairingURI()
        }

        pairingInfo = nil
        connectionState = .unpaired
        lastSyncDate = nil
        lastSeq = 0
        latestCanonicalProjection = nil
        rawCardsById.removeAll()
        rawApprovalsById.removeAll()
        rawTriageOpsByCardId.removeAll()
        rawLegacyItems.removeAll()
        pendingActionItemIds.removeAll()
        cosSessionId = nil
        rawCosSnapshotJSON = nil
        inbox = .empty
        pulse = .empty
        cos = .empty
        optInTraceMessages = []
        optInTrailingTrace = []
        activeHandoffCard = nil
        errorBanner = nil
        denyConfirmedTick &+= 1
    }

    // MARK: - Live SSE / Long-Poll Push Stream & Exponential Backoff (`OPP-08`)

    /// Starts the zero-polling SSE / long-poll push stream with exponential reconnect backoff
    /// (`"TBD, measure first"` for unmeasured backoff and fallback intervals per AGENTS.md).
    func startEventStream() {
        guard !isPreviewMode else { return }
        guard let initialPairingHash = pairingInfo?.swarmIdHash else { return }

        let task = Task { [weak self] in
            var reconnectBackoff = Self.streamInitialBackoffSeconds
            var fallbackDelay = Self.jsonFallbackBaseIntervalSeconds

            while !Task.isCancelled {
                guard let self else { return }
                guard let info = self.pairingInfo, info.swarmIdHash == initialPairingHash else {
                    return
                }

                let startSeq = self.lastSeq
                var receivedAnyEnvelopes = false

                do {
                    let outcome = try await self.rendezvous.streamEnvelopes(
                        baseURLString: info.rendezvousUrl,
                        swarmIdHash: info.swarmIdHash,
                        afterSeq: startSeq
                    ) { [weak self] event in
                        guard let self else { return }
                        await self.handleStreamEvent(event, expectedSwarmHash: initialPairingHash)
                    }

                    guard !Task.isCancelled, self.pairingInfo?.swarmIdHash == initialPairingHash else {
                        return
                    }

                    receivedAnyEnvelopes = self.lastSeq > startSeq
                    reconnectBackoff = Self.streamInitialBackoffSeconds
                    self.connectionState = .connected
                    self.lastSyncDate = Date()

                    switch outcome {
                    case .sseEnded:
                        // Server closed a clean SSE stream; reconnect with gentle initial backoff
                        // ("TBD, measure first").
                        try? await Task.sleep(for: .seconds(reconnectBackoff))
                    case .didNotUpgradeToSSE:
                        // Server replied with application/json instead of text/event-stream:
                        // drain promptly when active, back off gently when idle ("TBD, measure first").
                        if receivedAnyEnvelopes {
                            fallbackDelay = Self.jsonFallbackBaseIntervalSeconds
                        } else {
                            fallbackDelay = min(
                                fallbackDelay * 1.5,
                                Self.jsonFallbackMaxIntervalSeconds
                            )
                        }
                        try? await Task.sleep(for: .seconds(fallbackDelay))
                    }
                } catch is CancellationError {
                    return
                } catch {
                    guard !Task.isCancelled, self.pairingInfo?.swarmIdHash == initialPairingHash else {
                        return
                    }
                    if self.connectionState == .connected {
                        self.connectionState = .reconnecting
                    } else {
                        self.connectionState = .offline
                    }
                    let delay = reconnectBackoff
                    reconnectBackoff = min(
                        reconnectBackoff * 2.0,
                        Self.streamMaxBackoffSeconds
                    )
                    try? await Task.sleep(for: .seconds(delay))
                }
            }
        }
        streamTaskBox.replace(with: task)
    }

    private func handleStreamEvent(
        _ event: RendezvousStreamEvent,
        expectedSwarmHash: String
    ) async {
        guard !Task.isCancelled, pairingInfo?.swarmIdHash == expectedSwarmHash else { return }

        switch event {
        case .envelopes(let sequenced), .jsonFallback(let sequenced):
            await ingestSequencedEnvelopes(sequenced, expectedSwarmHash: expectedSwarmHash)
        case .pushSignal(let eventName, _):
            connectionState = .connected
            lastSyncDate = Date()
            if eventName == "refresh" || eventName == "inbox_changed" {
                await requestRefresh()
            } else {
                await drainEnvelopesOnce()
            }
        }
    }

    func requestRefresh() async {
        guard !isPreviewMode else { return }
        guard let info = pairingInfo else { return }

        do {
            let ok = try await rendezvous.checkHealth(baseURLString: info.rendezvousUrl)
            guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }
            if !ok {
                connectionState = .reconnecting
                return
            }

            // Request fresh Inbox, Swarm Pulse, and CoS snapshots over real daemon RPC methods.
            try await sendRPCRequest(method: "inbox.list", params: .object([:]))
            try await sendRPCRequest(method: "mesh.gateway.snapshot", params: .object([:]))
            try await sendRPCRequest(method: "user_agent.status", params: .object([:]))

            guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }
            await drainEnvelopesOnce()
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }
            connectionState = .offline
            recordSafeError("Unable to reach the rendezvous server.")
        }
    }

    private func drainEnvelopesOnce() async {
        guard let info = pairingInfo else { return }
        do {
            let sequenced = try await rendezvous.pollEnvelopes(
                baseURLString: info.rendezvousUrl,
                swarmIdHash: info.swarmIdHash,
                afterSeq: lastSeq
            )
            await ingestSequencedEnvelopes(sequenced, expectedSwarmHash: info.swarmIdHash)
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }
            if connectionState == .connected {
                connectionState = .reconnecting
            } else {
                connectionState = .offline
            }
        }
    }

    private func ingestSequencedEnvelopes(
        _ sequenced: [SequencedRendezvousEnvelope],
        expectedSwarmHash: String
    ) async {
        guard let ffi else { return }
        guard !Task.isCancelled, pairingInfo?.swarmIdHash == expectedSwarmHash else { return }

        var inboxDirty = false
        var cosSessionIdToOpen: String?

        for item in sequenced {
            if item.seq > lastSeq {
                lastSeq = item.seq
            }
            guard let opened = try? ffi.openEnvelope(item.envelope) else {
                continue
            }
            let outcome = ingestOpenedMessage(opened)
            if outcome.inboxDirty {
                inboxDirty = true
            }
            if let sessionId = outcome.cosSessionIdToOpen {
                cosSessionIdToOpen = sessionId
            }
        }

        if inboxDirty {
            reprojectInbox()
        }

        if let sessionIdToOpen = cosSessionIdToOpen {
            guard !Task.isCancelled, pairingInfo?.swarmIdHash == expectedSwarmHash else { return }
            try? await sendRPCRequest(
                method: "session.open",
                params: .object([
                    "session_id": .string(sessionIdToOpen)
                ])
            )
        }

        connectionState = .connected
        lastSyncDate = Date()
    }

    // MARK: - Outgoing Actions (Approvals, Card Responses, Durable Triage, CoS Handoff & Chat)

    func signAndSendApproval(
        item: MobileInboxItem,
        decision: ApprovalDecisionKind,
        reason: String? = nil
    ) async -> Bool {
        guard let approval = item.approval else {
            recordSafeError("Approval metadata is missing for this item.")
            return false
        }

        if isPreviewMode {
            pendingActionItemIds.insert(item.id)
            if decision == .deny {
                denyConfirmedTick &+= 1
            } else {
                approvalSignedTick &+= 1
            }
            return true
        }

        guard let ffi, let info = pairingInfo, let identity = ownerIdentity else {
            recordSafeError("Pair your device before signing approvals.")
            return false
        }

        isSubmittingAction = true
        pendingActionItemIds.insert(item.id)
        defer {
            isSubmittingAction = false
            pendingActionItemIds.remove(item.id)
        }

        let nowMs = Self.nowEpochMs()
        let expiresAtMs: UInt64
        if let itemExpiresAtMs = item.expiresAtMs {
            guard itemExpiresAtMs > nowMs else {
                recordSafeError("This approval request has expired.")
                return false
            }
            expiresAtMs = itemExpiresAtMs
        } else {
            // Proposed fallback approval TTL if daemon omitted expiry ("TBD, measure first").
            expiresAtMs = nowMs + 300_000
        }
        let targetPeer = approval.targetPeerId ?? info.targetPeerId

        let request = SignApprovalRequest(
            approvalId: approval.approvalId,
            dispatchId: approval.dispatchId,
            payloadSha256Hex: approval.payloadSha256Hex,
            targetPeerId: targetPeer,
            decision: decision,
            reason: reason,
            issuedAtMs: nowMs,
            expiresAtMs: expiresAtMs
        )

        do {
            let signed = try ffi.signApproval(request)
            let decisionJSON = try signed.decision.toJSONString()
            let verify = try EpsilonFFI.verifyApproval(
                decisionJSON: decisionJSON,
                expectedOwnerPubkeyHex: identity.ownerPublicKeyHex,
                nowMs: nowMs
            )
            guard verify.valid else {
                recordSafeError("Device signature self-check failed.")
                return false
            }

            let messageJSON = try signed.message.toJSONString()
            let envelope = try ffi.sealEnvelope(messageJSON: messageJSON, createdAtMs: nowMs)
            _ = try await rendezvous.postEnvelope(baseURLString: info.rendezvousUrl, envelope: envelope)

            // Trigger authoritative daemon re-projection (zero local ranking drift).
            try? await sendRPCRequest(method: "inbox.list", params: .object([:]))
            errorBanner = nil
            if decision == .deny {
                denyConfirmedTick &+= 1
            } else {
                approvalSignedTick &+= 1
            }
            return true
        } catch {
            recordSafeError("Could not sign and deliver approval decision.")
            return false
        }
    }

    func sendCardResponse(
        item: MobileInboxItem,
        choiceIds: [String],
        text: String?,
        action: String? = nil
    ) async -> Bool {
        let cardId = item.card?.cardId ?? item.id

        if isPreviewMode {
            pendingActionItemIds.insert(item.id)
            approvalSignedTick &+= 1
            return true
        }

        guard let ffi, let info = pairingInfo else {
            recordSafeError("Pair your device before replying to cards.")
            return false
        }

        isSubmittingAction = true
        pendingActionItemIds.insert(item.id)
        defer {
            isSubmittingAction = false
            pendingActionItemIds.remove(item.id)
        }

        let req = BuildCardResponseRequest(
            requestId: nextRequestId(prefix: "mobile-card"),
            swarmId: item.swarmId.isEmpty ? nil : item.swarmId,
            peerId: item.peerId,
            cardId: cardId,
            actor: "user",
            delegatedBy: nil,
            choiceIds: choiceIds.isEmpty ? nil : choiceIds,
            text: text,
            action: action,
            approved: nil,
            nextState: "responded"
        )

        do {
            let built = try EpsilonFFI.buildCardResponsePayload(req)
            let messageJSON = try built.message.toJSONString()
            let envelope = try ffi.sealEnvelope(messageJSON: messageJSON, createdAtMs: Self.nowEpochMs())
            _ = try await rendezvous.postEnvelope(baseURLString: info.rendezvousUrl, envelope: envelope)

            // Trigger authoritative daemon re-projection (zero local ranking drift).
            try? await sendRPCRequest(method: "inbox.list", params: .object([:]))
            errorBanner = nil
            approvalSignedTick &+= 1
            return true
        } catch {
            recordSafeError("Could not send card response.")
            return false
        }
    }

    /// Persist a durable snooze (`snoozedUntilMs != nil`) or explicit unsnooze (`snoozedUntilMs == nil`)
    /// via daemon `inbox.triage` (`OPP-06`, `[D83]`, ADR 0021) and re-project strictly via Rust FFI.
    func triageInboxItem(
        item: MobileInboxItem,
        snoozedUntilMs: UInt64?,
        wakeOnActivity: Bool = true
    ) async -> Bool {
        let cardId = item.card?.cardId ?? item.approval?.approvalId ?? item.id
        let nowMs = Self.nowEpochMs()

        if isPreviewMode {
            pendingActionItemIds.insert(item.id)
            selectionTick &+= 1
            return true
        }

        guard let ffi, let info = pairingInfo else {
            recordSafeError("Pair your device before snoozing inbox items.")
            return false
        }

        isSubmittingAction = true
        pendingActionItemIds.insert(item.id)
        defer {
            isSubmittingAction = false
            pendingActionItemIds.remove(item.id)
        }

        let req = BuildInboxTriageRequest(
            requestId: nextRequestId(prefix: "mobile-triage"),
            cardId: cardId,
            snoozedUntilMs: snoozedUntilMs,
            wakeOnActivity: wakeOnActivity,
            actor: "user",
            peerId: item.peerId,
            updatedAtMs: nowMs
        )

        do {
            let built = try EpsilonFFI.buildInboxTriageRequest(req)
            let messageJSON = try built.message.toJSONString()
            let envelope = try ffi.sealEnvelope(messageJSON: messageJSON, createdAtMs: nowMs)
            _ = try await rendezvous.postEnvelope(baseURLString: info.rendezvousUrl, envelope: envelope)

            // Record the validated CardTriageOp and immediately re-project through Rust FFI
            // so canonical 5-tier placement updates instantaneously without any Swift ranking logic.
            rawTriageOpsByCardId[cardId] = built.op
            reprojectInbox()
            try? await sendRPCRequest(method: "inbox.list", params: .object([:]))
            errorBanner = nil
            selectionTick &+= 1
            return true
        } catch {
            recordSafeError("Could not update snooze state for this item.")
            return false
        }
    }

    func discussCardWithCoS(_ item: MobileInboxItem) {
        activeHandoffCard = item
        selectedTab = .cos
        selectionTick &+= 1
    }

    func dismissCardHandoff() {
        activeHandoffCard = nil
        selectionTick &+= 1
    }

    func sendCoSMessage(_ rawText: String) async -> Bool {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || activeHandoffCard != nil else { return false }

        let nowMs = Self.nowEpochMs()
        let handoff = activeHandoffCard

        if isPreviewMode {
            let displayText: String
            if let handoff {
                displayText = trimmed.isEmpty
                    ? "Let's discuss card \"\(handoff.title)\"."
                    : "[\(handoff.title)] \(trimmed)"
            } else {
                displayText = trimmed
            }
            appendLocalCosTurn(userText: displayText, nowMs: nowMs)
            activeHandoffCard = nil
            selectionTick &+= 1
            return true
        }

        guard let ffi, let info = pairingInfo else {
            recordSafeError("Pair your device before messaging Chief of Staff.")
            return false
        }

        isSubmittingAction = true
        defer { isSubmittingAction = false }

        do {
            let messageJSON: String
            let displayText: String

            if let handoff {
                let req = BuildCosCardHandoffRequest(
                    requestId: nextRequestId(prefix: "mobile-cos-card"),
                    cardId: handoff.card?.cardId ?? handoff.id,
                    cardTitle: handoff.title,
                    cardKind: handoff.itemKind,
                    swarmId: handoff.swarmId.isEmpty ? nil : handoff.swarmId,
                    projectSlug: handoff.projectSlug,
                    userNote: trimmed.isEmpty ? nil : trimmed,
                    wait: false
                )
                let built = try EpsilonFFI.buildCosCardHandoffRequest(req)
                messageJSON = try built.message.toJSONString()
                displayText = trimmed.isEmpty
                    ? "Let's discuss card \"\(handoff.title)\"."
                    : "[\(handoff.title)] \(trimmed)"
            } else {
                let rpcMsg: JSONValue = .object([
                    "kind": .string("rpc_request"),
                    "id": .string(nextRequestId(prefix: "mobile-cos")),
                    "method": .string("user_agent.prompt"),
                    "params": .object([
                        "prompt": .string(trimmed),
                        "wait": .bool(false)
                    ])
                ])
                messageJSON = try rpcMsg.toJSONString()
                displayText = trimmed
            }

            let envelope = try ffi.sealEnvelope(messageJSON: messageJSON, createdAtMs: nowMs)
            _ = try await rendezvous.postEnvelope(baseURLString: info.rendezvousUrl, envelope: envelope)

            appendLocalCosTurn(userText: displayText, nowMs: nowMs)
            activeHandoffCard = nil
            errorBanner = nil
            selectionTick &+= 1
            return true
        } catch {
            recordSafeError("Could not send message to Chief of Staff.")
            return false
        }
    }

    /// Re-projects the cached Chief-of-Staff conversation with `includeTrace == true` strictly
    /// when the user explicitly opens the opt-in "Show trace" sheet (`[D77]`).
    func loadOptInTrace() {
        if isPreviewMode {
            return
        }
        guard let rawJSON = rawCosSnapshotJSON else {
            optInTraceMessages = cos.messages
            optInTrailingTrace = []
            return
        }
        if let projected = try? EpsilonFFI.parseCosMessages(rawJSON: rawJSON, includeTrace: true) {
            optInTraceMessages = projected.messages
            optInTrailingTrace = projected.trailingTrace
        }
    }

    // MARK: - Envelope Ingestion & Rust FFI Re-Projection

    private struct IngestOutcome {
        var inboxDirty = false
        var cosSessionIdToOpen: String?
    }

    private func ingestOpenedMessage(_ message: JSONValue) -> IngestOutcome {
        var outcome = IngestOutcome()
        guard let obj = message.objectValue,
              let kind = obj["kind"]?.stringValue
        else {
            return outcome
        }

        switch kind {
        case "pending_approval_notice":
            if let approvalId = obj["approval_id"]?.stringValue {
                var record = obj
                record.removeValue(forKey: "kind")
                latestCanonicalProjection = nil
                rawApprovalsById[approvalId] = .object(record)
                pruneAndBoundInboxCaches(nowMs: Self.nowEpochMs())
                outcome.inboxDirty = true
            }
            return outcome

        case "approval_record":
            if let record = obj["record"],
               let id = record.objectValue?["approval_id"]?.stringValue
            {
                latestCanonicalProjection = nil
                rawApprovalsById[id] = record
                pruneAndBoundInboxCaches(nowMs: Self.nowEpochMs())
                outcome.inboxDirty = true
            }
            return outcome

        case "card_event":
            if let card = obj["card"],
               let id = card.objectValue?["card_id"]?.stringValue
            {
                latestCanonicalProjection = nil
                rawCardsById[id] = card
                pruneAndBoundInboxCaches(nowMs: Self.nowEpochMs())
                outcome.inboxDirty = true
            }
            return outcome

        case "server_frame", "rpc_response":
            guard let result = obj["result"]?.objectValue else { return outcome }

            // Canonical Wave 2 `inbox.list` response carries `"projection": InboxProjectionSnapshot`
            // plus optional legacy fields (`open_cards`, `cards`, `approvals`, `triage_ops`, `items`).
            if let projection = result["projection"], projection.objectValue != nil {
                latestCanonicalProjection = projection
                outcome.inboxDirty = true
            }

            if result["cards"] != nil
                || result["open_cards"] != nil
                || result["approvals"] != nil
                || result["triage_ops"] != nil
                || result["items"] != nil
            {
                if result["projection"] == nil {
                    latestCanonicalProjection = nil
                }
                if let cards = (result["cards"] ?? result["open_cards"])?.arrayValue {
                    var nextCards: [String: JSONValue] = [:]
                    nextCards.reserveCapacity(min(cards.count, Self.maxInboxCards))
                    for card in cards {
                        if let id = card.objectValue?["card_id"]?.stringValue {
                            nextCards[id] = card
                        }
                    }
                    rawCardsById = nextCards
                    outcome.inboxDirty = true
                }
                if let approvals = result["approvals"]?.arrayValue {
                    var nextApprovals: [String: JSONValue] = [:]
                    nextApprovals.reserveCapacity(min(approvals.count, Self.maxInboxApprovals))
                    for rec in approvals {
                        if let id = rec.objectValue?["approval_id"]?.stringValue {
                            nextApprovals[id] = rec
                        }
                    }
                    rawApprovalsById = nextApprovals
                    outcome.inboxDirty = true
                }
                if let triageOps = result["triage_ops"]?.arrayValue {
                    var nextTriage: [String: JSONValue] = [:]
                    nextTriage.reserveCapacity(min(triageOps.count, Self.maxInboxTriageOps))
                    for op in triageOps {
                        if let cardId = op.objectValue?["card_id"]?.stringValue {
                            nextTriage[cardId] = op
                        }
                    }
                    rawTriageOpsByCardId = nextTriage
                    outcome.inboxDirty = true
                }
                if let legacyItems = result["items"]?.arrayValue {
                    rawLegacyItems = Array(legacyItems.prefix(Self.maxInboxCards))
                    outcome.inboxDirty = true
                }
                if outcome.inboxDirty {
                    pruneAndBoundInboxCaches(nowMs: Self.nowEpochMs())
                }
            }

            if result["nodes"] != nil || result["swarms"] != nil || result["projects"] != nil {
                if let pulseJSON = try? JSONValue.object(result).toJSONString(),
                   let projected = try? EpsilonFFI.parseSwarmPulseSnapshot(rawJSON: pulseJSON)
                {
                    self.pulse = projected
                }
            }

            // `user_agent.status` returns `{ initialized, user_agent: { session_id, ... } }`.
            // Follow up with `session.open` for that `session_id` to load real CoS conversation history.
            if let userAgentObj = result["user_agent"]?.objectValue,
               let rawSessionId = userAgentObj["session_id"]?.stringValue
            {
                let trimmedSessionId = rawSessionId.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedSessionId.isEmpty {
                    self.cosSessionId = trimmedSessionId
                    outcome.cosSessionIdToOpen = trimmedSessionId
                }
            } else if result["initialized"]?.boolValue == false {
                self.cosSessionId = nil
            }

            // `session.open` returns `{ session, meta, entries, active_branch, latest_seq }`.
            // Prefer `active_branch` (linear conversation branch), falling back to `entries` / `messages`.
            let responseSessionId = result["session"]?.objectValue?["session_id"]?.stringValue
            let matchesCosSession = responseSessionId == nil
                || cosSessionId == nil
                || responseSessionId == cosSessionId

            if matchesCosSession,
               let rawEntries = (result["active_branch"] ?? result["entries"] ?? result["messages"])?.arrayValue
            {
                let boundedEntries = rawEntries.count > Self.maxCosRawMessages
                    ? Array(rawEntries.suffix(Self.maxCosRawMessages))
                    : rawEntries

                let activeStatus: JSONValue
                if let explicitStatus = result["active_status"], explicitStatus != .null {
                    activeStatus = explicitStatus
                } else if let sessionState = result["session"]?.objectValue?["state"]?.stringValue,
                          sessionState == "streaming" || sessionState == "running_tool" || sessionState == "compacting"
                {
                    activeStatus = .string("Working...")
                } else {
                    activeStatus = .null
                }

                let cosPayload: JSONValue = .object([
                    "messages": .array(boundedEntries),
                    "active_status": activeStatus
                ])
                if let cosJSON = try? cosPayload.toJSONString(),
                   let projected = try? EpsilonFFI.parseCosMessages(rawJSON: cosJSON, includeTrace: false)
                {
                    self.rawCosSnapshotJSON = cosJSON
                    self.cos = projected
                }
            }

            return outcome

        default:
            return outcome
        }
    }

    private func pruneAndBoundInboxCaches(nowMs: UInt64) {
        Self.pruneAndBoundMap(
            &rawCardsById,
            maxCount: Self.maxInboxCards,
            nowMs: nowMs,
            isOpen: { Self.isOpenCard($0, nowMs: $1) }
        )
        Self.pruneAndBoundMap(
            &rawApprovalsById,
            maxCount: Self.maxInboxApprovals,
            nowMs: nowMs,
            isOpen: { Self.isOpenApproval($0, nowMs: $1) }
        )
        if rawTriageOpsByCardId.count > Self.maxInboxTriageOps {
            let kept = rawTriageOpsByCardId.sorted { lhs, rhs in
                let lhsTs = lhs.value.objectValue?["updated_at_ms"]?.uint64Value ?? 0
                let rhsTs = rhs.value.objectValue?["updated_at_ms"]?.uint64Value ?? 0
                if lhsTs != rhsTs { return lhsTs > rhsTs }
                return lhs.key < rhs.key
            }
            .prefix(Self.maxInboxTriageOps)
            var bounded: [String: JSONValue] = [:]
            bounded.reserveCapacity(Self.maxInboxTriageOps)
            for (k, v) in kept {
                bounded[k] = v
            }
            rawTriageOpsByCardId = bounded
        }
    }

    private static func isOpenCard(_ raw: JSONValue, nowMs: UInt64) -> Bool {
        guard let obj = raw.objectValue else { return false }
        guard obj["state"]?.stringValue?.lowercased() == "open" else { return false }
        let expiresAtMs = obj["kind"]?.objectValue?["expires_at_ms"]?.uint64Value
            ?? obj["expires_at_ms"]?.uint64Value
        if let expiresAtMs, nowMs >= expiresAtMs {
            return false
        }
        return true
    }

    private static func isOpenApproval(_ raw: JSONValue, nowMs: UInt64) -> Bool {
        guard let obj = raw.objectValue else { return false }
        guard obj["status"]?.stringValue?.lowercased() == "pending" else { return false }
        if let expiresAtMs = obj["expires_at_ms"]?.uint64Value, nowMs >= expiresAtMs {
            return false
        }
        return true
    }

    private static func pruneAndBoundMap(
        _ map: inout [String: JSONValue],
        maxCount: Int,
        nowMs: UInt64,
        isOpen: (JSONValue, UInt64) -> Bool
    ) {
        guard map.count > maxCount else { return }

        // Evict resolved/expired entries before open items, then keep newest timestamps
        // with deterministic ID tie-breaking (`PR-01`, `PR-08`).
        let kept = map.sorted { lhs, rhs in
            let lhsOpen = isOpen(lhs.value, nowMs)
            let rhsOpen = isOpen(rhs.value, nowMs)
            if lhsOpen != rhsOpen {
                return lhsOpen && !rhsOpen
            }
            let lhsUpdated = lhs.value.objectValue?["updated_at_ms"]?.uint64Value
                ?? lhs.value.objectValue?["created_at_ms"]?.uint64Value ?? 0
            let rhsUpdated = rhs.value.objectValue?["updated_at_ms"]?.uint64Value
                ?? rhs.value.objectValue?["created_at_ms"]?.uint64Value ?? 0
            if lhsUpdated != rhsUpdated {
                return lhsUpdated > rhsUpdated
            }
            return lhs.key < rhs.key
        }
        .prefix(maxCount)

        var bounded: [String: JSONValue] = [:]
        bounded.reserveCapacity(maxCount)
        for (key, value) in kept {
            bounded[key] = value
        }
        map = bounded
    }

    private func reprojectInbox() {
        let nowMs = Self.nowEpochMs()
        pruneAndBoundInboxCaches(nowMs: nowMs)

        var payload: [String: JSONValue] = [
            "cards": .array(Array(rawCardsById.values)),
            "approvals": .array(Array(rawApprovalsById.values)),
            "triage_ops": .array(Array(rawTriageOpsByCardId.values))
        ]
        if let projection = latestCanonicalProjection {
            payload["projection"] = projection
        } else if !rawLegacyItems.isEmpty {
            payload["items"] = .array(rawLegacyItems)
        }

        guard let rawJSON = try? JSONValue.object(payload).toJSONString(),
              let projected = try? EpsilonFFI.parseInboxSnapshot(rawJSON: rawJSON, nowMs: nowMs)
        else {
            return
        }
        self.inbox = projected
    }

    private func sendRPCRequest(method: String, params: JSONValue) async throws {
        guard let ffi, let info = pairingInfo else { return }
        let msg: JSONValue = .object([
            "kind": .string("rpc_request"),
            "id": .string(nextRequestId(prefix: "mobile-rpc")),
            "method": .string(method),
            "params": params
        ])
        let json = try msg.toJSONString()
        let envelope = try ffi.sealEnvelope(messageJSON: json, createdAtMs: Self.nowEpochMs())
        _ = try await rendezvous.postEnvelope(baseURLString: info.rendezvousUrl, envelope: envelope)
    }

    private func appendLocalCosTurn(userText: String, nowMs: UInt64) {
        var nextMessages = cos.messages
        nextMessages.append(
            CosChatMessage(
                id: "local-user-\(nowMs)-\(nextMessages.count)",
                role: "user",
                text: userText,
                tsMs: nowMs,
                stepCount: 0,
                trace: []
            )
        )
        cos = CosMessagesProjection(
            includeTrace: false,
            activityPill: "Working…",
            hiddenStepCount: cos.hiddenStepCount,
            messages: nextMessages,
            trailingTrace: cos.trailingTrace
        )
    }

    private func nextRequestId(prefix: String) -> String {
        requestCounter &+= 1
        return "\(prefix)-\(requestCounter)"
    }

    private func recordSafeError(_ message: String) {
        errorBanner = message
        errorTick &+= 1
    }

    private static func nowEpochMs() -> UInt64 {
        UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
    }

    // MARK: - Deterministic SwiftUI `#Preview` Fixture Factory

    static func previewDemo(paired: Bool = true) -> CompanionStore {
        let store = CompanionStore(previewMode: true)
        let nowMs = nowEpochMs()

        store.ownerIdentity = OwnerIdentity(
            ownerPublicKeyHex: String(repeating: "4f8a", count: 16),
            ownerPeerId: String(repeating: "4f8a", count: 16),
            shortFingerprint: "4f8a…c21d"
        )

        if paired {
            store.pairingInfo = PairingInfo(
                version: 1,
                rendezvousUrl: "https://rendezvous.example.invalid",
                rendezvousHost: "rendezvous.example.invalid",
                swarmId: "self-host",
                swarmIdHash: String(repeating: "a1b2", count: 16),
                targetPeerId: String(repeating: "8f2a", count: 16),
                targetShortFingerprint: "peer…8f2a"
            )
            store.connectionState = .connected
            store.lastSyncDate = Date().addingTimeInterval(-12)
        } else {
            store.connectionState = .unpaired
        }

        let approvalItem = MobileInboxItem(
            id: "appr-spawn-laptop-01",
            itemKind: "approval",
            title: "Spawn worker on laptop for mobile FFI tests",
            subtitle: "dev-server • epsilon",
            summary: "Remote dispatch requests spawning a scoped worker on **laptop** to run `cargo nextest run -p epsilon-mobile-ffi` inside an isolated worktree.",
            swarmId: "self-host",
            projectSlug: "epsilon",
            nodeLabel: "dev-server",
            peerId: String(repeating: "3b1e", count: 16),
            from: "chief-of-staff",
            delegatedBy: "user",
            state: "pending",
            isOpen: true,
            isExpired: false,
            isSnoozed: false,
            tier: 0,
            tierName: "needs_approval",
            snoozedUntilMs: nil,
            wakeOnActivity: false,
            createdAtMs: nowMs - 120_000,
            updatedAtMs: nowMs - 120_000,
            expiresAtMs: nowMs + 45_000,
            approval: MobileApprovalMeta(
                approvalId: "appr-spawn-laptop-01",
                dispatchId: "disp-9182",
                payloadSha256Hex: "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abc9f0e",
                targetPeerId: String(repeating: "8f2a", count: 16),
                shortTargetFingerprint: "laptop (8f2a)",
                shortDigestFingerprint: "a1b2c3d4",
                requesterLabel: "dev-server",
                requesterTier: "trusted_peer"
            ),
            card: nil
        )

        let questionItem = MobileInboxItem(
            id: "card-q-rollout-02",
            itemKind: "question",
            title: "Choose verification cadence for nightly swarm runs",
            subtitle: "chief-of-staff • self-host",
            summary: "Should nightly simulation replay run only on modified core crates or across the full workspace?",
            swarmId: "self-host",
            projectSlug: "epsilon",
            nodeLabel: "laptop",
            peerId: String(repeating: "8f2a", count: 16),
            from: "chief-of-staff",
            delegatedBy: "user",
            state: "open",
            isOpen: true,
            isExpired: false,
            isSnoozed: false,
            tier: 1,
            tierName: "questions",
            snoozedUntilMs: nil,
            wakeOnActivity: false,
            createdAtMs: nowMs - 480_000,
            updatedAtMs: nowMs - 480_000,
            expiresAtMs: nil,
            approval: nil,
            card: MobileCardMeta(
                cardId: "card-q-rollout-02",
                cardKind: "question",
                from: "chief-of-staff",
                choices: [
                    CardChoice(
                        id: "changed-crates",
                        label: "Changed crates only",
                        description: "Fastest feedback; runs full workspace on release branches."
                    ),
                    CardChoice(
                        id: "full-workspace",
                        label: "Full workspace replay",
                        description: "Maximum determinism coverage every night."
                    )
                ],
                multiSelect: false,
                allowFreeform: true,
                actions: [],
                responseCount: 0
            )
        )

        let alertItem = MobileInboxItem(
            id: "card-alert-disk-03",
            itemKind: "alert",
            title: "Alert: worktree-cache-pressure",
            subtitle: "home-server • self-host",
            summary: "Ephemeral build cache on `home-server` passed 85% watermark; clean old worktree targets when convenient.",
            swarmId: "self-host",
            projectSlug: "epsilon",
            nodeLabel: "home-server",
            peerId: String(repeating: "c904", count: 16),
            from: "self-reflect",
            delegatedBy: nil,
            state: "open",
            isOpen: true,
            isExpired: false,
            isSnoozed: false,
            tier: 2,
            tierName: "alerts_and_updates",
            snoozedUntilMs: nil,
            wakeOnActivity: false,
            createdAtMs: nowMs - 600_000,
            updatedAtMs: nowMs - 600_000,
            expiresAtMs: nil,
            approval: nil,
            card: MobileCardMeta(
                cardId: "card-alert-disk-03",
                cardKind: "alert",
                from: "self-reflect",
                choices: [],
                multiSelect: false,
                allowFreeform: false,
                actions: [],
                responseCount: 0
            )
        )

        let snoozedItem = MobileInboxItem(
            id: "card-snoozed-04",
            itemKind: "handoff",
            title: "Review benchmark harness summary",
            subtitle: "director • self-host",
            summary: "Deferred until after lunch; wakes automatically if a worker posts a new measurement.",
            swarmId: "self-host",
            projectSlug: "sim-bench",
            nodeLabel: "dev-server",
            peerId: String(repeating: "3b1e", count: 16),
            from: "director",
            delegatedBy: nil,
            state: "open",
            isOpen: false,
            isExpired: false,
            isSnoozed: true,
            tier: 3,
            tierName: "snoozed",
            snoozedUntilMs: nowMs + 3_600_000,
            wakeOnActivity: true,
            createdAtMs: nowMs - 900_000,
            updatedAtMs: nowMs - 900_000,
            expiresAtMs: nil,
            approval: nil,
            card: MobileCardMeta(
                cardId: "card-snoozed-04",
                cardKind: "handoff",
                from: "director",
                choices: [],
                multiSelect: false,
                allowFreeform: false,
                actions: [],
                responseCount: 0
            )
        )

        let recentReview = MobileInboxItem(
            id: "card-rev-05",
            itemKind: "review",
            title: "Review (no_refutation) from correctness-reviewer",
            subtitle: "correctness-reviewer • self-host",
            summary: "Verified zero-knowledge pairing fragment validation and C-ABI volatile zeroization with zero refutations.",
            swarmId: "self-host",
            projectSlug: "epsilon",
            nodeLabel: "laptop",
            peerId: String(repeating: "8f2a", count: 16),
            from: "correctness-reviewer",
            delegatedBy: nil,
            state: "resolved",
            isOpen: false,
            isExpired: false,
            isSnoozed: false,
            tier: 4,
            tierName: "resolved",
            snoozedUntilMs: nil,
            wakeOnActivity: false,
            createdAtMs: nowMs - 2_400_000,
            updatedAtMs: nowMs - 1_800_000,
            expiresAtMs: nil,
            approval: nil,
            card: MobileCardMeta(
                cardId: "card-rev-05",
                cardKind: "review",
                from: "correctness-reviewer",
                choices: [],
                multiSelect: false,
                allowFreeform: false,
                actions: [],
                responseCount: 1
            )
        )

        store.inbox = MobileInboxProjection(
            openCount: 3,
            approvalCount: 1,
            questionCount: 1,
            tierCounts: InboxTierCounts(
                needsApproval: 1,
                questions: 1,
                alertsAndUpdates: 1,
                snoozed: 1,
                resolved: 1
            ),
            prunedCount: 0,
            generatedAtMs: nowMs,
            revision: 1,
            cursor: nil,
            items: [approvalItem, questionItem, alertItem, snoozedItem, recentReview]
        )

        let traceEntries = [
            CosTraceEntry(
                kind: "tool_call",
                label: "Tool: swarm.status",
                summary: "Checked 3 online mesh nodes and 2 active swarms.",
                tsMs: nowMs - 300_000
            ),
            CosTraceEntry(
                kind: "tool_result",
                label: "Tool output: inbox.list",
                summary: "3 active items: 1 remote approval expiring in 45s, 1 cadence question, 1 alert.",
                tsMs: nowMs - 295_000
            ),
            CosTraceEntry(
                kind: "thought",
                label: "Thinking",
                summary: "Summarized priority items concisely without dumping raw logs.",
                tsMs: nowMs - 292_000
            )
        ]

        let cosMessages = [
            CosChatMessage(
                id: "cos-1",
                role: "user",
                text: "What needs my attention before I head out?",
                tsMs: nowMs - 310_000,
                stepCount: 0,
                trace: []
            ),
            CosChatMessage(
                id: "cos-2",
                role: "assistant",
                text: "Three items are waiting in your Attention Inbox:\n\n1. **Approval on laptop** — `dev-server` wants to run the mobile FFI test suite in a clean worktree (safe to approve once).\n2. **Nightly cadence question** — choose whether simulation replay runs on changed crates or the full workspace.\n3. **Worktree cache alert** — `home-server` passed 85% cache watermark.",
                tsMs: nowMs - 290_000,
                stepCount: 3,
                trace: traceEntries
            )
        ]

        store.cos = CosMessagesProjection(
            includeTrace: false,
            activityPill: "Completed in 3 steps",
            hiddenStepCount: 3,
            messages: cosMessages.map {
                CosChatMessage(id: $0.id, role: $0.role, text: $0.text, tsMs: $0.tsMs, stepCount: $0.stepCount, trace: [])
            },
            trailingTrace: []
        )
        store.optInTraceMessages = cosMessages
        store.optInTrailingTrace = []

        store.pulse = SwarmPulseProjection(
            summary: SwarmPulseSummary(
                totalNodes: 3,
                onlineNodes: 3,
                totalProjects: 2,
                activeSwarms: 2,
                stalledSwarms: 0,
                openCards: 3
            ),
            nodes: [
                PulseNodeView(label: "laptop", role: "laptop", status: "online", shortFingerprint: "8f2a…19cd", activeSwarms: 2, activeWorkers: 2),
                PulseNodeView(label: "dev-server", role: "dev-server", status: "online", shortFingerprint: "3b1e…7a44", activeSwarms: 2, activeWorkers: 3),
                PulseNodeView(label: "home-server", role: "vm", status: "online", shortFingerprint: "c904…e512", activeSwarms: 1, activeWorkers: 0)
            ],
            projects: [
                PulseProjectView(slug: "epsilon", label: "Epsilon Harness", status: "active", activeSwarms: 2, openCards: 3, spendUsd: 1.42),
                PulseProjectView(slug: "sim-bench", label: "Simulation Bench", status: "idle", activeSwarms: 0, openCards: 0, spendUsd: 0.18)
            ],
            swarms: [
                PulseSwarmView(swarmId: "self-host", label: "Self-Host Companion", projectSlug: "epsilon", status: "active", memberCount: 4, activeWorkers: 3, openCards: 3, stalledCount: 0),
                PulseSwarmView(swarmId: "docs-audit", label: "Docs Gate Audit", projectSlug: "epsilon", status: "active", memberCount: 2, activeWorkers: 1, openCards: 0, stalledCount: 0)
            ],
            boardHighlights: [
                PulseBoardHighlightView(id: "hl-1", swarmId: "self-host", from: "coordinator", kind: "handoff", summary: "Merged epsilon-mobile-ffi with canonical 5-tier InboxProjectionSnapshot.", createdAtMs: nowMs - 180_000),
                PulseBoardHighlightView(id: "hl-2", swarmId: "self-host", from: "chief-of-staff", kind: "summary", summary: "Prepared nightly verification cadence options for owner review.", createdAtMs: nowMs - 490_000),
                PulseBoardHighlightView(id: "hl-3", swarmId: "docs-audit", from: "verifier", kind: "status", summary: "All documentation files pass check_docs.py cleanly.", createdAtMs: nowMs - 1_500_000)
            ]
        )

        return store
    }
}
