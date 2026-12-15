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

/// Primary `@Observable @MainActor` state store orchestrating `EpsilonFFI`,
/// `KeychainStore`, and `RendezvousClient` (`[D70]`, `[D77]`, `[D78]`, `[D81]`).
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

    // MARK: - Projected Views

    private(set) var inbox: MobileInboxProjection = .empty
    private(set) var pulse: SwarmPulseProjection = .empty
    private(set) var cos: CosMessagesProjection = .empty
    private(set) var optInTraceMessages: [CosChatMessage] = []
    private(set) var optInTrailingTrace: [CosTraceEntry] = []

    // MARK: - Transient UI Feedback & Haptic Triggers

    var errorBanner: String?
    private(set) var isSubmittingAction: Bool = false

    private(set) var approvalSignedTick: Int = 0
    private(set) var denyConfirmedTick: Int = 0
    private(set) var selectionTick: Int = 0
    private(set) var errorTick: Int = 0

    // MARK: - Internal Collaborators & Raw Snapshot Caches

    private let keychain: KeychainStore
    private let rendezvous: RendezvousClient
    private let isPreviewMode: Bool
    private var ffi: EpsilonFFI?
    private var pollTask: Task<Void, Never>?

    private static let maxInboxCards = 256
    private static let maxInboxApprovals = 256
    private static let maxCosRawMessages = 512

    private var rawCardsById: [String: JSONValue] = [:]
    private var rawApprovalsById: [String: JSONValue] = [:]
    private var cosSessionId: String?
    private var rawCosSnapshotJSON: String?
    private var requestCounter: UInt64 = 1

    // MARK: - Computed Helpers

    var isPaired: Bool {
        pairingInfo != nil
    }

    var openInboxCount: Int {
        inbox.openCount
    }

    var needsYouItems: [MobileInboxItem] {
        inbox.items.filter(\.isOpen)
    }

    var recentItems: [MobileInboxItem] {
        inbox.items.filter { !$0.isOpen }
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

    func start() {
        guard !isPreviewMode else { return }
        if isPaired {
            startPolling()
        } else {
            isPairingSheetPresented = true
        }
    }

    func stop() {
        pollTask?.cancel()
        pollTask = nil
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
            self.rawCardsById.removeAll()
            self.rawApprovalsById.removeAll()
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

            startPolling()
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
        rawCardsById.removeAll()
        rawApprovalsById.removeAll()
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

    // MARK: - Live Polling & Refresh

    func startPolling() {
        guard !isPreviewMode else { return }
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.pollOnce()
                // Temporary 3s polling fallback ('TBD, measure first') until Wave 2 replaces polling with push.
                try? await Task.sleep(for: .seconds(3))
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
            await pollOnce()
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }
            connectionState = .offline
            recordSafeError("Unable to reach the rendezvous server.")
        }
    }

    private func pollOnce() async {
        guard let ffi, let info = pairingInfo else { return }

        do {
            let sequenced = try await rendezvous.pollEnvelopes(
                baseURLString: info.rendezvousUrl,
                swarmIdHash: info.swarmIdHash,
                afterSeq: lastSeq
            )
            guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }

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
                guard !Task.isCancelled, pairingInfo?.swarmIdHash == info.swarmIdHash else { return }
                try? await sendRPCRequest(
                    method: "session.open",
                    params: .object([
                        "session_id": .string(sessionIdToOpen)
                    ])
                )
            }

            connectionState = .connected
            lastSyncDate = Date()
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

    // MARK: - Outgoing Actions (Approvals, Card Responses, CoS Handoff & Chat)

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
            applyOptimisticResolution(
                itemId: item.id,
                nextState: decision.rawValue
            )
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
        defer { isSubmittingAction = false }

        let nowMs = Self.nowEpochMs()
        let expiresAtMs: UInt64
        if let itemExpiresAtMs = item.expiresAtMs {
            guard itemExpiresAtMs > nowMs else {
                recordSafeError("This approval request has expired.")
                return false
            }
            expiresAtMs = itemExpiresAtMs
        } else {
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

            applyOptimisticResolution(itemId: item.id, nextState: decision.rawValue)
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
            applyOptimisticResolution(itemId: item.id, nextState: "responded")
            approvalSignedTick &+= 1
            return true
        }

        guard let ffi, let info = pairingInfo else {
            recordSafeError("Pair your device before replying to cards.")
            return false
        }

        isSubmittingAction = true
        defer { isSubmittingAction = false }

        let req = BuildCardResponseRequest(
            requestId: nextRequestId(prefix: "mobile-card"),
            swarmId: item.swarmId,
            cardId: cardId,
            actor: "owner",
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

            applyOptimisticResolution(itemId: item.id, nextState: "responded")
            errorBanner = nil
            approvalSignedTick &+= 1
            return true
        } catch {
            recordSafeError("Could not send card response.")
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
                    swarmId: handoff.swarmId,
                    projectSlug: handoff.projectSlug,
                    userNote: trimmed.isEmpty ? nil : trimmed,
                    wait: false
                )
                let built = try EpsilonFFI.buildCosCardHandoffRequest(req)
                messageJSON = try built.message.toJSONString()
                displayText = trimmed.isEmpty
                    ? "Discussing \"\(handoff.title)\""
                    : trimmed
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

            activeHandoffCard = nil
            appendLocalCosTurn(userText: displayText, nowMs: nowMs)
            errorBanner = nil
            selectionTick &+= 1
            return true
        } catch {
            recordSafeError("Could not send message to Chief of Staff.")
            return false
        }
    }

    /// Loads opt-in `[D77]` trace entries on demand when the user taps the collapsed activity pill.
    func loadOptInTrace() {
        if isPreviewMode {
            return
        }
        guard let rawCosSnapshotJSON else {
            optInTraceMessages = cos.messages
            optInTrailingTrace = cos.trailingTrace
            return
        }
        if let withTrace = try? EpsilonFFI.parseCosMessages(rawJSON: rawCosSnapshotJSON, includeTrace: true) {
            optInTraceMessages = withTrace.messages
            optInTrailingTrace = withTrace.trailingTrace
        }
    }

    // MARK: - Opened Envelope Ingestion

    private struct IngestOutcome {
        var inboxDirty: Bool = false
        var cosSessionIdToOpen: String?
    }

    private func ingestOpenedMessage(_ message: JSONValue) -> IngestOutcome {
        guard let obj = message.objectValue,
              let kind = obj["kind"]?.stringValue
        else {
            return IngestOutcome()
        }

        var outcome = IngestOutcome()

        switch kind {
        case "pending_approval_notice":
            if let approvalId = obj["approval_id"]?.stringValue {
                var record = obj
                record.removeValue(forKey: "kind")
                rawApprovalsById[approvalId] = .object(record)
                pruneAndBoundInboxCaches(nowMs: Self.nowEpochMs())
                outcome.inboxDirty = true
            }
            return outcome

        case "server_frame":
            guard let result = obj["result"]?.objectValue else { return outcome }

            if result["cards"] != nil || result["approvals"] != nil || result["open_cards"] != nil {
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

        // Evict resolved/expired/stale entries before open items, then keep newest `created_at_ms`
        // with deterministic ID tie-breaking (`PR-01`, `PR-08`).
        let kept = map.sorted { lhs, rhs in
            let lhsOpen = isOpen(lhs.value, nowMs)
            let rhsOpen = isOpen(rhs.value, nowMs)
            if lhsOpen != rhsOpen {
                return lhsOpen && !rhsOpen
            }
            let lhsCreated = lhs.value.objectValue?["created_at_ms"]?.uint64Value ?? 0
            let rhsCreated = rhs.value.objectValue?["created_at_ms"]?.uint64Value ?? 0
            if lhsCreated != rhsCreated {
                return lhsCreated > rhsCreated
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

        let snapshot: JSONValue = .object([
            "cards": .array(Array(rawCardsById.values)),
            "approvals": .array(Array(rawApprovalsById.values))
        ])
        guard let rawJSON = try? snapshot.toJSONString(),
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

    private func applyOptimisticResolution(itemId: String, nextState: String) {
        for item in inbox.items where item.id == itemId {
            rawCardsById.removeValue(forKey: item.id)
            rawApprovalsById.removeValue(forKey: item.id)
            if let cardId = item.card?.cardId {
                rawCardsById.removeValue(forKey: cardId)
            }
            if let approvalId = item.approval?.approvalId {
                rawApprovalsById.removeValue(forKey: approvalId)
            }
        }

        let updated = inbox.items.map { item -> MobileInboxItem in
            guard item.id == itemId else { return item }
            // Decided approvals must use urgencyRank 3 matching Rust `projections.rs:152`;
            // responded non-approval cards use 2, other closed cards use 3.
            let resolvedUrgencyRank: UInt8 =
                (item.itemKind == "approval" || item.approval != nil || nextState != "responded") ? 3 : 2
            return MobileInboxItem(
                id: item.id,
                itemKind: item.itemKind,
                title: item.title,
                subtitle: item.subtitle,
                summary: item.summary,
                swarmId: item.swarmId,
                projectSlug: item.projectSlug,
                state: nextState,
                isOpen: false,
                isExpired: false,
                urgencyRank: resolvedUrgencyRank,
                createdAtMs: item.createdAtMs,
                expiresAtMs: item.expiresAtMs,
                approval: item.approval,
                card: item.card
            )
        }
        .sorted { lhs, rhs in
            let lhsDeadline = lhs.isOpen ? (lhs.expiresAtMs ?? UInt64.max) : UInt64.max
            let rhsDeadline = rhs.isOpen ? (rhs.expiresAtMs ?? UInt64.max) : UInt64.max
            if lhs.urgencyRank != rhs.urgencyRank { return lhs.urgencyRank < rhs.urgencyRank }
            if lhs.isExpired != rhs.isExpired { return !lhs.isExpired && rhs.isExpired }
            if lhsDeadline != rhsDeadline { return lhsDeadline < rhsDeadline }
            if lhs.createdAtMs != rhs.createdAtMs { return lhs.createdAtMs > rhs.createdAtMs }
            return lhs.id < rhs.id
        }
        let openCount = updated.filter(\.isOpen).count
        let approvalCount = updated.filter { $0.isOpen && $0.itemKind == "approval" }.count
        let questionCount = updated.filter { $0.isOpen && $0.itemKind == "question" }.count
        inbox = MobileInboxProjection(
            openCount: openCount,
            approvalCount: approvalCount,
            questionCount: questionCount,
            items: updated
        )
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
            state: "pending",
            isOpen: true,
            isExpired: false,
            urgencyRank: 0,
            createdAtMs: nowMs - 120_000,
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
            state: "open",
            isOpen: true,
            isExpired: false,
            urgencyRank: 1,
            createdAtMs: nowMs - 480_000,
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

        let recentReview = MobileInboxItem(
            id: "card-rev-03",
            itemKind: "review",
            title: "Review (no_refutation) from correctness-reviewer",
            subtitle: "correctness-reviewer • self-host",
            summary: "Verified zero-knowledge pairing fragment validation and C-ABI volatile zeroization with zero refutations.",
            swarmId: "self-host",
            projectSlug: "epsilon",
            state: "resolved",
            isOpen: false,
            isExpired: false,
            urgencyRank: 3,
            createdAtMs: nowMs - 2_400_000,
            expiresAtMs: nil,
            approval: nil,
            card: MobileCardMeta(
                cardId: "card-rev-03",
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
            openCount: 2,
            approvalCount: 1,
            questionCount: 1,
            items: [approvalItem, questionItem, recentReview]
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
                summary: "2 open items: 1 remote approval expiring in 45s, 1 cadence question.",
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
                text: "Two items are waiting in your Attention Inbox:\n\n1. **Approval on laptop** — `dev-server` wants to run the mobile FFI test suite in a clean worktree (safe to approve once).\n2. **Nightly cadence question** — choose whether simulation replay runs on changed crates or the full workspace.",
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
                openCards: 2
            ),
            nodes: [
                PulseNodeView(label: "laptop", role: "laptop", status: "online", shortFingerprint: "8f2a…19cd", activeSwarms: 2, activeWorkers: 2),
                PulseNodeView(label: "dev-server", role: "dev-server", status: "online", shortFingerprint: "3b1e…7a44", activeSwarms: 2, activeWorkers: 3),
                PulseNodeView(label: "home-server", role: "vm", status: "online", shortFingerprint: "c904…e512", activeSwarms: 1, activeWorkers: 0)
            ],
            projects: [
                PulseProjectView(slug: "epsilon", label: "Epsilon Harness", status: "active", activeSwarms: 2, openCards: 2, spendUsd: 1.42),
                PulseProjectView(slug: "sim-bench", label: "Simulation Bench", status: "idle", activeSwarms: 0, openCards: 0, spendUsd: 0.18)
            ],
            swarms: [
                PulseSwarmView(swarmId: "self-host", label: "Self-Host Companion", projectSlug: "epsilon", status: "active", memberCount: 4, activeWorkers: 3, openCards: 2, stalledCount: 0),
                PulseSwarmView(swarmId: "docs-audit", label: "Docs Gate Audit", projectSlug: "epsilon", status: "active", memberCount: 2, activeWorkers: 1, openCards: 0, stalledCount: 0)
            ],
            boardHighlights: [
                PulseBoardHighlightView(id: "hl-1", swarmId: "self-host", from: "coordinator", kind: "handoff", summary: "Merged epsilon-mobile-ffi with 15/15 passing FFI tests.", createdAtMs: nowMs - 180_000),
                PulseBoardHighlightView(id: "hl-2", swarmId: "self-host", from: "chief-of-staff", kind: "summary", summary: "Prepared nightly verification cadence options for owner review.", createdAtMs: nowMs - 490_000),
                PulseBoardHighlightView(id: "hl-3", swarmId: "docs-audit", from: "verifier", kind: "status", summary: "All 51 documentation files pass check_docs.py cleanly.", createdAtMs: nowMs - 1_500_000)
            ]
        )

        return store
    }
}
