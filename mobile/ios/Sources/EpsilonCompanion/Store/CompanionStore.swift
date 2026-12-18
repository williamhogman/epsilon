#if os(iOS)
import EpsilonShared
import Foundation
import Observation
import SwiftUI

enum CompanionTab: Hashable, Sendable {
    case inbox
    case cos
    case pulse
}

/// Slim `@Observable @MainActor` app coordinator owning tab navigation, active node/chat target,
/// projected Inbox & Pulse snapshots, SwarmTree cache, `MeshConnectionManager`, and `ChatThreadStore`
/// (`[D70]`, `[D72]`, `[D77]`, `[D78]`, `[D81]`, `[D83]`, ADR 0024).
///
/// All Attention Inbox ranking/5-tier sorting and Swarm Pulse projections flow strictly through
/// Rust FFI (`EpsilonFFI.parseInboxSnapshot` & `EpsilonFFI.parseSwarmPulseSnapshot`).
@Observable
@MainActor
final class CompanionStore {
    // MARK: - Navigation & Sheet State

    var selectedTab: CompanionTab = .inbox
    var isConnectionSheetPresented: Bool = false
    var activeNodePeerId: String?
    var activeChatTarget: ChatTarget?

    // MARK: - Projected Views & Swarm Tree Cache

    private(set) var inbox: MobileInboxProjection = .empty
    private(set) var pulse: SwarmPulseProjection = .empty
    /// Cached `swarm.tree` roots keyed by `"\(nodePeerId)::\(swarmId)"`.
    private(set) var swarmTreesByKey: [String: [SwarmTreeNode]] = [:]

    // MARK: - Modular Child Stores

    let connectionManager: MeshConnectionManager
    let chatThreads: ChatThreadStore

    // MARK: - Transient Feedback & Per-Item In-Flight Tracking

    var errorBanner: String?
    var statusNotice: String?
    /// Item IDs with an in-flight approval, response, or triage RPC (never blocks chat!).
    private(set) var pendingActionItemIds: Set<String> = []

    private(set) var approvalSignedTick: Int = 0
    private(set) var denyConfirmedTick: Int = 0
    private(set) var selectionTick: Int = 0
    private(set) var errorTick: Int = 0

    // MARK: - Internal State

    private let isPreviewMode: Bool
    private var hasStarted: Bool = false

    // MARK: - Computed Properties

    var isPaired: Bool {
        connectionManager.isPaired
    }

    var ownerIdentity: MeshOwnerIdentity? {
        connectionManager.ownerIdentity
    }

    var knownNodes: [MeshNodeRef] {
        connectionManager.knownPeers.map {
            MeshNodeRef(
                peerId: $0.peerId,
                label: $0.label,
                shortFingerprint: $0.shortFingerprint,
                trustTier: $0.trustTier
            )
        }
    }

    var effectiveActiveNodePeerId: String? {
        if let activeNodePeerId, !activeNodePeerId.isEmpty {
            return activeNodePeerId
        }
        return connectionManager.knownPeers.first?.peerId
    }

    var activeNodeStatus: NodeTransportStatus {
        connectionManager.status(for: effectiveActiveNodePeerId)
    }

    func nodeLabel(for peerId: String?) -> String {
        guard let peerId, !peerId.isEmpty else { return "mesh" }
        if let peer = connectionManager.knownPeers.first(where: { $0.peerId == peerId }) {
            return peer.label
        }
        if let pulseNode = pulse.nodes.first(where: { $0.peerId == peerId }) {
            return pulseNode.label
        }
        return String(peerId.prefix(8))
    }

    var effectiveChatTarget: ChatTarget {
        if let activeChatTarget {
            return activeChatTarget
        }
        let peerId = effectiveActiveNodePeerId ?? "local"
        return .chiefOfStaff(nodePeerId: peerId)
    }

    var currentChatThread: ChatThreadState {
        chatThreads.thread(for: effectiveChatTarget)
    }

    var openInboxCount: Int {
        inbox.openCount
    }

    var openApprovalCount: Int {
        inbox.approvalCount
    }

    var openQuestionCount: Int {
        inbox.questionCount
    }

    var activeInboxItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier <= 2 && $0.isOpen && !$0.isSnoozed }
    }

    var needsApprovalItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 0 && $0.isOpen && !$0.isSnoozed }
    }

    var questionItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 1 && $0.isOpen && !$0.isSnoozed }
    }

    var alertAndUpdateItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 2 && $0.isOpen && !$0.isSnoozed }
    }

    var snoozedItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 3 || $0.isSnoozed }
    }

    var resolvedItems: [MobileInboxItem] {
        inbox.items.filter { $0.tier == 4 || (!$0.isOpen && !$0.isSnoozed) }
    }

    var activeAgentsCount: Int {
        pulse.swarms.reduce(0) { $0 + $1.activeWorkers }
    }

    func isItemBusy(_ itemId: String) -> Bool {
        pendingActionItemIds.contains(itemId)
    }

    func clearError() {
        errorBanner = nil
    }

    func clearStatusNotice() {
        statusNotice = nil
    }

    func swarmTreeKey(nodePeerId: String, swarmId: String) -> String {
        "\(nodePeerId)::\(swarmId)"
    }

    func swarmTree(nodePeerId: String, swarmId: String) -> [SwarmTreeNode] {
        swarmTreesByKey[swarmTreeKey(nodePeerId: nodePeerId, swarmId: swarmId)] ?? []
    }

    // MARK: - Initialization

    init(
        keychain: KeychainStore = KeychainStore(),
        isPreviewMode: Bool = false
    ) {
        self.isPreviewMode = isPreviewMode
        self.connectionManager = MeshConnectionManager(keychain: keychain, isPreviewMode: isPreviewMode)
        self.chatThreads = ChatThreadStore()
        bindConnectionCallbacks()
    }

    private func bindConnectionCallbacks() {
        connectionManager.onMeshEvent = { [weak self] event in
            self?.handleMeshCallbackEvent(event)
        }
        connectionManager.onResumeLifecycle = { [weak self] in
            await self?.resumeAndHydrateActiveNode()
        }
        connectionManager.onFlushBeforeBackground = { [weak self] in
            await self?.flushPendingBackgroundWork()
        }
    }

    // MARK: - Lifecycle

    func start() {
        guard !isPreviewMode, !hasStarted else { return }
        hasStarted = true
        Task { @MainActor in
            await connectionManager.bootstrap()
            if activeNodePeerId == nil {
                activeNodePeerId = connectionManager.knownPeers.first?.peerId
            }
            if activeChatTarget == nil, let peerId = activeNodePeerId {
                activeChatTarget = .chiefOfStaff(nodePeerId: peerId)
            }
            if isPaired {
                await resumeAndHydrateActiveNode()
            }
        }
    }

    func handleScenePhase(_ phase: ScenePhase) {
        connectionManager.handleScenePhase(phase)
    }

    // MARK: - Pairing & Unpairing (`epsilon-pair://v2#...`)

    func pair(withURI rawURI: String) async throws {
        errorBanner = nil
        statusNotice = nil
        let summary = try await connectionManager.pair(withURI: rawURI)
        activeNodePeerId = summary.knownPeers.first?.peerId
        if let peerId = activeNodePeerId {
            activeChatTarget = .chiefOfStaff(nodePeerId: peerId)
        }
        selectionTick += 1
        await resumeAndHydrateActiveNode()
    }

    func unpairDevice() async {
        await connectionManager.unpair()
        activeNodePeerId = nil
        activeChatTarget = nil
        inbox = .empty
        pulse = .empty
        swarmTreesByKey.removeAll()
        chatThreads.resetAll()
        pendingActionItemIds.removeAll()
        errorBanner = nil
        statusNotice = nil
        selectionTick += 1
    }

    // MARK: - Node Selection, Dialing & Refresh

    func selectActiveNode(_ peerId: String) {
        guard !peerId.isEmpty else { return }
        activeNodePeerId = peerId
        if activeChatTarget == nil || activeChatTarget?.nodePeerId != peerId {
            activeChatTarget = .chiefOfStaff(nodePeerId: peerId)
        }
        selectionTick += 1
        guard !isPreviewMode else { return }
        Task { @MainActor in
            await connectAndHydrateNode(peerId)
        }
    }

    func requestRefresh() async {
        guard !isPreviewMode, isPaired else { return }
        guard let peerId = effectiveActiveNodePeerId else { return }
        await connectAndHydrateNode(peerId)
        await hydrateTargetHistory(effectiveChatTarget)
    }

    func reconnectDirect(peerId: String) async {
        guard !isPreviewMode else { return }
        await connectionManager.reconnectDirect(peerId: peerId)
        await hydrateNodeSnapshots(peerId: peerId)
    }

    func refreshContactCard(peerId: String) async {
        guard !isPreviewMode else { return }
        do {
            _ = try await connectionManager.refreshContactCard(peerId: peerId)
            statusNotice = "Updated ContactCard for \(nodeLabel(for: peerId))."
            selectionTick += 1
        } catch {
            errorBanner = error.localizedDescription
            errorTick += 1
        }
    }

    private func resumeAndHydrateActiveNode() async {
        guard !isPreviewMode, isPaired else { return }
        guard let peerId = effectiveActiveNodePeerId else { return }
        await connectAndHydrateNode(peerId)
        if let target = activeChatTarget {
            await subscribeToTargetScope(target)
            await hydrateTargetHistory(target)
        }
        _ = try? await connectionManager.drainOfflineNotes()
    }

    private func connectAndHydrateNode(_ peerId: String) async {
        do {
            _ = try await connectionManager.connectPeer(peerId)
            _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .global)
            await hydrateNodeSnapshots(peerId: peerId)
            errorBanner = nil
        } catch let err as EpsilonFFIError where err.isRevokedError {
            errorBanner = "This device was revoked by \(nodeLabel(for: peerId)). Re-pair with a fresh owner_device bundle."
            errorTick += 1
        } catch {
            // Node may be asleep; Offline Note mode remains usable cleanly without harsh failure.
            await refreshPulseWithLocalNodeTelemetry()
        }
    }

    private func hydrateNodeSnapshots(peerId: String) async {
        async let inboxResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "inbox.list",
            params: .object([:])
        )
        async let meshResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "mesh.status",
            params: .object([:])
        )
        async let swarmsResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "swarm.list",
            params: .object([:])
        )
        async let uaResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "user_agent.status",
            params: .object([:])
        )

        let (rawInbox, rawMesh, rawSwarms, rawUA) = await (inboxResult, meshResult, swarmsResult, uaResult)

        if let rawInbox {
            reprojectInbox(from: rawInbox)
        }

        if let rawUA, let sid = rawUA.objectValue?["session_id"]?.stringValue {
            chatThreads.registerChiefOfStaffSession(nodePeerId: peerId, sessionId: sid)
        }

        var combinedPulse: [String: JSONValue] = [:]
        if let rawMesh {
            if let nodes = rawMesh.objectValue?["nodes"] ?? rawMesh.objectValue?["peers"] {
                combinedPulse["nodes"] = nodes
            }
            if let projects = rawMesh.objectValue?["projects"] {
                combinedPulse["projects"] = projects
            }
        }
        if let rawSwarms {
            if let swarms = rawSwarms.objectValue?["swarms"] {
                combinedPulse["swarms"] = swarms
            } else if case .array = rawSwarms {
                combinedPulse["swarms"] = rawSwarms
            }
        }
        if !combinedPulse.isEmpty {
            reprojectPulse(from: .object(combinedPulse))
        } else {
            await refreshPulseWithLocalNodeTelemetry()
        }

        // Prefetch swarm trees for listed swarms on this node.
        for swarm in pulse.swarms {
            let targetNode = swarm.nodePeerId ?? peerId
            if targetNode == peerId {
                await fetchSwarmTree(nodePeerId: peerId, swarmId: swarm.swarmId)
            }
        }
    }

    func fetchSwarmTree(nodePeerId: String, swarmId: String) async {
        guard !isPreviewMode else { return }
        do {
            let raw = try await connectionManager.rpcCall(
                peerId: nodePeerId,
                method: "swarm.tree",
                params: .object(["swarm_id": .string(swarmId)])
            )
            let data = try JSONEncoder().encode(raw)
            let decoded = try JSONDecoder().decode(SwarmTreeResponse.self, from: data)
            swarmTreesByKey[swarmTreeKey(nodePeerId: nodePeerId, swarmId: swarmId)] = decoded.tree
        } catch {
            // Non-fatal: keep any previously cached tree.
        }
    }

    // MARK: - Multi-Target Chat Routing, Streaming & Offline Notes

    func selectChatTarget(_ target: ChatTarget, switchToChatTab: Bool = false) {
        activeNodePeerId = target.nodePeerId
        activeChatTarget = target
        _ = chatThreads.thread(for: target)
        if switchToChatTab {
            selectedTab = .cos
        }
        selectionTick += 1

        guard !isPreviewMode else { return }
        Task { @MainActor in
            await subscribeToTargetScope(target)
            await hydrateTargetHistory(target)
        }
    }

    private func subscribeToTargetScope(_ target: ChatTarget) async {
        guard connectionManager.status(for: target.nodePeerId).isLiveQuic else { return }
        switch target {
        case .chiefOfStaff(let peerId):
            if let sid = chatThreads.chiefOfStaffSessionId(for: peerId) {
                _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .session(sid))
            } else {
                _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .global)
            }
        case .swarmBoard(let peerId, let swarmId, _):
            _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .swarm(swarmId))
        case .agentSession(let peerId, _, _, let sessionId):
            _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .session(sessionId))
        }
    }

    private func hydrateTargetHistory(_ target: ChatTarget) async {
        let thread = chatThreads.thread(for: target)
        guard connectionManager.status(for: target.nodePeerId).isLiveQuic else { return }

        switch target {
        case .swarmBoard(let peerId, let swarmId, _):
            if swarmTree(nodePeerId: peerId, swarmId: swarmId).isEmpty {
                await fetchSwarmTree(nodePeerId: peerId, swarmId: swarmId)
            }
            if let raw = try? await connectionManager.rpcCall(
                peerId: peerId,
                method: "board.tail",
                params: .object(["swarm_id": .string(swarmId)])
            ) {
                let messages = raw.objectValue?["messages"]?.arrayValue ?? raw.arrayValue ?? []
                for entry in messages {
                    guard let obj = entry.objectValue else { continue }
                    let seq = obj["seq"]?.uint64Value ?? 0
                    let from = obj["from"]?.stringValue ?? "agent"
                    let body = obj["body"]?.stringValue ?? ""
                    let mentions = obj["mentions"]?.arrayValue?.compactMap(\.stringValue) ?? []
                    let tsMs = obj["ts_ms"]?.uint64Value ?? 0
                    let isOwner = from.lowercased() == "owner" || from.lowercased() == "user"
                    thread.appendCommittedMessage(
                        ChatMessage(
                            id: "board-\(swarmId)-\(seq)",
                            role: isOwner ? .user : .board,
                            senderLabel: isOwner ? nil : from,
                            rawText: body,
                            tsMs: tsMs,
                            mentions: mentions
                        )
                    )
                }
                thread.hasLoadedHistory = true
            }

        case .agentSession(let peerId, _, let agentName, let sessionId):
            await hydrateSessionEntries(peerId: peerId, sessionId: sessionId, senderLabel: agentName, thread: thread)

        case .chiefOfStaff(let peerId):
            if let sid = chatThreads.chiefOfStaffSessionId(for: peerId) {
                await hydrateSessionEntries(peerId: peerId, sessionId: sid, senderLabel: "Chief of Staff", thread: thread)
            }
        }
    }

    private func hydrateSessionEntries(
        peerId: String,
        sessionId: String,
        senderLabel: String,
        thread: ChatThreadState
    ) async {
        guard let raw = try? await connectionManager.rpcCall(
            peerId: peerId,
            method: "session.open",
            params: .object(["session_id": .string(sessionId)])
        ) else {
            return
        }
        let entries = raw.objectValue?["entries"]?.arrayValue
            ?? raw.objectValue?["messages"]?.arrayValue
            ?? []
        for entry in entries {
            guard let obj = entry.objectValue else { continue }
            let id = obj["id"]?.stringValue ?? UUID().uuidString
            let tsMs = obj["ts_ms"]?.uint64Value ?? 0
            let roleStr = (obj["role"]?.stringValue ?? obj["kind"]?.objectValue?["role"]?.stringValue ?? "").lowercased()
            let text = obj["text"]?.stringValue
                ?? obj["content"]?.stringValue
                ?? obj["kind"]?.objectValue?["text"]?.stringValue
                ?? ""
            guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
            let role: ChatMessageRole = roleStr == "user" ? .user : .assistant
            thread.appendCommittedMessage(
                ChatMessage(
                    id: id,
                    role: role,
                    senderLabel: role == .user ? nil : senderLabel,
                    rawText: text,
                    tsMs: tsMs
                )
            )
        }
        thread.hasLoadedHistory = true
    }

    /// Sends a message to `target` over `/epsilon/rpc/1` when connected, or falls back seamlessly
    /// to a signed, AEAD-sealed `/v2` `PendingIntent` offline note when the node is asleep.
    func sendMessage(for target: ChatTarget) async {
        let thread = chatThreads.thread(for: target)
        let trimmed = thread.draftText.trimmingCharacters(in: .whitespacesAndNewlines)
        let handoff = thread.activeHandoffCard
        guard !trimmed.isEmpty || handoff != nil else { return }
        guard !thread.isSending else { return }

        let composedText: String
        if let handoff, case .chiefOfStaff = target {
            if let built = try? EpsilonFFI.buildCosCardHandoffRequest(
                BuildCosCardHandoffRequest(
                    requestId: nil,
                    cardId: handoff.id,
                    cardTitle: handoff.title,
                    cardKind: handoff.itemKind,
                    swarmId: handoff.swarmId,
                    projectSlug: handoff.projectSlug,
                    userNote: trimmed.isEmpty ? nil : trimmed,
                    wait: false
                )
            ) {
                composedText = built.prompt
            } else {
                composedText = trimmed.isEmpty ? "Let's discuss card \(handoff.title)." : trimmed
            }
        } else {
            composedText = trimmed
        }

        let capturedMentions = Array(thread.boardMentions).sorted()
        let capturedUrgent = thread.boardUrgent
        let mode: PromptModePayload = thread.streaming.turnState.isActive
            ? thread.promptModeDuringTurn
            : .normal

        thread.draftText = ""
        thread.activeHandoffCard = nil
        thread.boardMentions.removeAll()
        thread.boardUrgent = false
        thread.threadError = nil
        thread.isSending = true
        defer { thread.isSending = false }

        if isPreviewMode {
            let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
            if connectionManager.status(for: target.nodePeerId).isOfflineNote {
                let bubble = OfflineNoteBubble(
                    idempotencyKey: UUID().uuidString,
                    noteId: "note-\(nowMs)",
                    seq: 1,
                    nodeLabel: nodeLabel(for: target.nodePeerId),
                    rawText: composedText,
                    state: .waitingForNode
                )
                thread.upsertOfflineNote(bubble)
            } else {
                thread.appendCommittedMessage(
                    ChatMessage(
                        id: "local-\(nowMs)",
                        role: .user,
                        senderLabel: nil,
                        rawText: composedText,
                        tsMs: nowMs,
                        mentions: capturedMentions
                    )
                )
            }
            selectionTick += 1
            return
        }

        let nodeStatus = connectionManager.status(for: target.nodePeerId)
        if nodeStatus.isLiveQuic {
            do {
                try await sendLiveRPCMessage(
                    target: target,
                    text: composedText,
                    mode: mode,
                    mentions: capturedMentions,
                    urgent: capturedUrgent,
                    thread: thread
                )
                selectionTick += 1
                return
            } catch let err as EpsilonFFIError where err.isTransportOrOfflineError {
                // Fall through cleanly into `/v2` OfflineNote fallback!
            } catch {
                thread.threadError = error.localizedDescription
                errorTick += 1
                return
            }
        }

        // Asleep node -> seal & post `/v2` PendingIntent OfflineNote.
        await sendOfflineNoteMessage(
            target: target,
            text: composedText,
            mentions: capturedMentions,
            thread: thread
        )
    }

    private func sendLiveRPCMessage(
        target: ChatTarget,
        text: String,
        mode: PromptModePayload,
        mentions: [String],
        urgent: Bool,
        thread: ChatThreadState
    ) async throws {
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        switch target {
        case .chiefOfStaff(let peerId):
            let params: JSONValue = .object([
                "prompt": .string(text),
                "mode": .string(mode.rawValue),
                "wait": .bool(false)
            ])
            let result = try await connectionManager.rpcCall(
                peerId: peerId,
                method: "user_agent.prompt",
                params: params
            )
            if let sid = result.objectValue?["session_id"]?.stringValue {
                chatThreads.registerChiefOfStaffSession(nodePeerId: peerId, sessionId: sid)
                _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .session(sid))
            }
            thread.appendCommittedMessage(
                ChatMessage(id: "user-\(nowMs)", role: .user, rawText: text, tsMs: nowMs)
            )

        case .agentSession(let peerId, _, _, let sessionId):
            let params: JSONValue = .object([
                "session_id": .string(sessionId),
                "text": .string(text),
                "mode": .string(mode.rawValue),
                "wait": .bool(false)
            ])
            _ = try await connectionManager.rpcCall(
                peerId: peerId,
                method: "session.prompt",
                params: params
            )
            thread.appendCommittedMessage(
                ChatMessage(id: "user-\(nowMs)", role: .user, rawText: text, tsMs: nowMs)
            )

        case .swarmBoard(let peerId, let swarmId, _):
            var paramsObj: [String: JSONValue] = [
                "swarm_id": .string(swarmId),
                "from": .string("owner"),
                "body": .string(text)
            ]
            if !mentions.isEmpty {
                paramsObj["to"] = .array(mentions.map { .string($0) })
            }
            if urgent {
                paramsObj["urgent"] = .bool(true)
            }
            let result = try await connectionManager.rpcCall(
                peerId: peerId,
                method: "board.post",
                params: .object(paramsObj)
            )
            let seq = result.objectValue?["seq"]?.uint64Value ?? nowMs
            thread.appendCommittedMessage(
                ChatMessage(
                    id: "board-\(swarmId)-\(seq)",
                    role: .user,
                    rawText: text,
                    tsMs: nowMs,
                    mentions: mentions
                )
            )
        }
    }

    private func sendOfflineNoteMessage(
        target: ChatTarget,
        text: String,
        mentions: [String],
        thread: ChatThreadState
    ) async {
        let intentId = "ios-\(UUID().uuidString.lowercased().prefix(12))"
        let label = nodeLabel(for: target.nodePeerId)
        var bubble = OfflineNoteBubble(
            idempotencyKey: intentId,
            nodeLabel: label,
            rawText: text,
            state: .sending
        )
        thread.upsertOfflineNote(bubble)

        let payload: JSONValue
        switch target {
        case .chiefOfStaff:
            payload = OfflineNotePayloadBuilder.pendingIntentUserAgentPrompt(
                intentId: intentId,
                prompt: text
            )
        case .swarmBoard(_, let swarmId, _):
            payload = OfflineNotePayloadBuilder.pendingIntentBoardPost(
                intentId: intentId,
                swarmId: swarmId,
                mentions: mentions,
                body: text
            )
        case .agentSession(_, let swarmId, let agentName, let sessionId):
            if let swarmId, !swarmId.isEmpty {
                payload = OfflineNotePayloadBuilder.pendingIntentAgentPrompt(
                    intentId: intentId,
                    swarmId: swarmId,
                    memberName: agentName,
                    sessionId: sessionId,
                    prompt: text
                )
            } else {
                payload = OfflineNotePayloadBuilder.pendingIntentUserAgentPrompt(
                    intentId: intentId,
                    prompt: text
                )
            }
        }

        do {
            let response = try await connectionManager.sendOfflineNote(
                targetPeerId: target.nodePeerId,
                payload: payload,
                ttlMs: RendezvousV2Defaults.pendingIntentTTLMs
            )
            bubble = OfflineNoteBubble(
                idempotencyKey: intentId,
                noteId: response.noteId,
                seq: response.seq,
                nodeLabel: label,
                rawText: text,
                createdAtMs: bubble.createdAtMs,
                state: .waitingForNode
            )
            thread.upsertOfflineNote(bubble)
            selectionTick += 1
        } catch {
            bubble.state = .failed
            bubble.errorMessage = error.localizedDescription
            thread.upsertOfflineNote(bubble)
            thread.threadError = error.localizedDescription
            errorTick += 1
        }
    }

    func cancelActiveTurn(for target: ChatTarget) async {
        let thread = chatThreads.thread(for: target)
        thread.streaming.markCancelling()

        guard !isPreviewMode else {
            thread.streaming.resetToIdle()
            return
        }

        let sessionId: String?
        switch target {
        case .agentSession(_, _, _, let sid):
            sessionId = sid
        case .chiefOfStaff(let peerId):
            sessionId = chatThreads.chiefOfStaffSessionId(for: peerId)
        case .swarmBoard:
            sessionId = nil
        }

        guard let sessionId, !sessionId.isEmpty else { return }
        do {
            _ = try await connectionManager.rpcCall(
                peerId: target.nodePeerId,
                method: "session.cancel",
                params: .object([
                    "session_id": .string(sessionId),
                    "reason": .string("cancelled by owner on iOS")
                ])
            )
            selectionTick += 1
        } catch {
            thread.threadError = error.localizedDescription
            errorTick += 1
        }
    }

    // MARK: - Attention Inbox Actions (`[D70]` Approvals, Responses, Snooze, Handoffs)

    /// Signs a `[D70]` approval decision with this device's Ed25519 owner key and sends it via
    /// `/epsilon/rpc/1` (`inbox.approve_signed`), automatically falling back to a `/v2`
    /// `SignedApprovalDecision` offline note when the target node is asleep!
    @discardableResult
    func signAndSendApproval(
        item: MobileInboxItem,
        decision: ApprovalDecisionKind,
        reason: String?
    ) async -> Bool {
        guard let approval = item.approval else { return false }
        guard !pendingActionItemIds.contains(item.id) else { return false }

        pendingActionItemIds.insert(item.id)
        errorBanner = nil
        defer { pendingActionItemIds.remove(item.id) }

        if isPreviewMode {
            if decision == .deny {
                denyConfirmedTick += 1
            } else {
                approvalSignedTick += 1
            }
            return true
        }

        let targetPeerId = approval.targetPeerId ?? item.peerId ?? effectiveActiveNodePeerId ?? ""
        guard !targetPeerId.isEmpty else {
            errorBanner = "Missing target node for approval."
            errorTick += 1
            return false
        }

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let candidateExpiresAtMs = item.expiresAtMs ?? (nowMs + RendezvousV2Defaults.signedApprovalTTLMs)
        let clampedExpiresAtMs = min(
            max(candidateExpiresAtMs, nowMs + 60_000),
            nowMs + RendezvousV2Defaults.signedApprovalTTLMs
        )
        let request = SignApprovalRequest(
            approvalId: approval.approvalId,
            dispatchId: approval.dispatchId,
            payloadSha256Hex: approval.payloadSha256Hex,
            targetPeerId: targetPeerId,
            decision: decision,
            reason: reason,
            issuedAtMs: nowMs,
            expiresAtMs: clampedExpiresAtMs
        )

        do {
            let signed = try await connectionManager.signApproval(request)
            let rpcPeerId = item.peerId ?? effectiveActiveNodePeerId ?? targetPeerId

            // 1. Try live `/epsilon/rpc/1` first.
            if connectionManager.status(for: rpcPeerId).isLiveQuic {
                do {
                    _ = try await connectionManager.rpcCall(
                        peerId: rpcPeerId,
                        method: "inbox.approve_signed",
                        params: .object(["decision": signed.decision])
                    )
                    if decision == .deny { denyConfirmedTick += 1 } else { approvalSignedTick += 1 }
                    await hydrateNodeSnapshots(peerId: rpcPeerId)
                    return true
                } catch let err as EpsilonFFIError where err.isTransportOrOfflineError {
                    // Fall through to `/v2` SignedApprovalDecision offline note.
                }
            }

            // 2. Automatic `/v2` SignedApprovalDecision offline-note fallback when node is asleep.
            let notePayload = try OfflineNotePayloadBuilder.signedApprovalDecision(from: signed.decision)
            _ = try await connectionManager.sendOfflineNote(
                targetPeerId: rpcPeerId,
                payload: notePayload,
                ttlMs: RendezvousV2Defaults.signedApprovalTTLMs
            )
            statusNotice = "Signed approval queued as offline note for \(nodeLabel(for: rpcPeerId))."
            if decision == .deny { denyConfirmedTick += 1 } else { approvalSignedTick += 1 }
            return true
        } catch {
            errorBanner = error.localizedDescription
            errorTick += 1
            return false
        }
    }

    @discardableResult
    func sendCardResponse(
        item: MobileInboxItem,
        choiceIds: [String] = [],
        text: String? = nil,
        action: String? = nil
    ) async -> Bool {
        guard !pendingActionItemIds.contains(item.id) else { return false }
        pendingActionItemIds.insert(item.id)
        errorBanner = nil
        defer { pendingActionItemIds.remove(item.id) }

        if isPreviewMode {
            selectionTick += 1
            return true
        }

        guard let peerId = item.peerId ?? effectiveActiveNodePeerId else {
            errorBanner = "No active node selected."
            errorTick += 1
            return false
        }

        do {
            let built = try EpsilonFFI.buildCardResponsePayload(
                BuildCardResponseRequest(
                    requestId: nil,
                    swarmId: item.swarmId.isEmpty ? nil : item.swarmId,
                    peerId: item.peerId,
                    cardId: item.card?.cardId ?? item.id,
                    actor: "owner",
                    delegatedBy: nil,
                    choiceIds: choiceIds.isEmpty ? nil : choiceIds,
                    text: text,
                    action: action,
                    approved: nil,
                    nextState: nil
                )
            )
            let method = built.rpcRequest.objectValue?["method"]?.stringValue ?? "card.respond"
            let params = built.rpcRequest.objectValue?["params"] ?? .object([:])

            if connectionManager.status(for: peerId).isLiveQuic {
                do {
                    _ = try await connectionManager.rpcCall(peerId: peerId, method: method, params: params)
                    selectionTick += 1
                    await hydrateNodeSnapshots(peerId: peerId)
                    return true
                } catch let err as EpsilonFFIError where err.isTransportOrOfflineError {
                    // Fall through to `/v2` PendingIntent::CardRespond.
                }
            }

            let intentPayload = OfflineNotePayloadBuilder.pendingIntentCardRespond(
                intentId: "card-\(UUID().uuidString.lowercased().prefix(12))",
                project: item.projectSlug,
                cardId: item.card?.cardId ?? item.id,
                swarmId: item.swarmId.isEmpty ? nil : item.swarmId,
                cardAction: action ?? "reply",
                body: text ?? (choiceIds.isEmpty ? nil : choiceIds.joined(separator: ", "))
            )
            _ = try await connectionManager.sendOfflineNote(
                targetPeerId: peerId,
                payload: intentPayload,
                ttlMs: RendezvousV2Defaults.pendingIntentTTLMs
            )
            statusNotice = "Response queued as offline note for \(nodeLabel(for: peerId))."
            selectionTick += 1
            return true
        } catch {
            errorBanner = error.localizedDescription
            errorTick += 1
            return false
        }
    }

    @discardableResult
    func triageCard(
        item: MobileInboxItem,
        snoozedUntilMs: UInt64?,
        wakeOnActivity: Bool = true
    ) async -> Bool {
        guard !pendingActionItemIds.contains(item.id) else { return false }
        pendingActionItemIds.insert(item.id)
        errorBanner = nil
        defer { pendingActionItemIds.remove(item.id) }

        if isPreviewMode {
            selectionTick += 1
            return true
        }

        guard let peerId = item.peerId ?? effectiveActiveNodePeerId else {
            errorBanner = "No active node selected."
            errorTick += 1
            return false
        }

        do {
            let built = try EpsilonFFI.buildInboxTriageRequest(
                BuildInboxTriageRequest(
                    requestId: nil,
                    cardId: item.card?.cardId ?? item.id,
                    snoozedUntilMs: snoozedUntilMs,
                    wakeOnActivity: wakeOnActivity,
                    actor: "owner",
                    peerId: item.peerId,
                    updatedAtMs: UInt64(Date().timeIntervalSince1970 * 1000)
                )
            )
            let method = built.rpcRequest.objectValue?["method"]?.stringValue ?? "inbox.triage"
            let params = built.rpcRequest.objectValue?["params"] ?? .object([:])
            _ = try await connectionManager.rpcCall(peerId: peerId, method: method, params: params)
            selectionTick += 1
            await hydrateNodeSnapshots(peerId: peerId)
            return true
        } catch {
            errorBanner = error.localizedDescription
            errorTick += 1
            return false
        }
    }

    func handoffToChiefOfStaff(_ item: MobileInboxItem) {
        let peerId = item.peerId ?? effectiveActiveNodePeerId ?? "local"
        let target = ChatTarget.chiefOfStaff(nodePeerId: peerId)
        let thread = chatThreads.thread(for: target)
        thread.activeHandoffCard = item
        selectChatTarget(target, switchToChatTab: true)
    }

    /// Jumps from an Inbox card directly to the originating Swarm Board or Agent session.
    func openInSwarmContext(_ item: MobileInboxItem) {
        let peerId = item.peerId ?? effectiveActiveNodePeerId ?? "local"
        let swarmId = item.swarmId

        if !swarmId.isEmpty, let from = item.from, !from.isEmpty {
            let flattened = swarmTree(nodePeerId: peerId, swarmId: swarmId).flatMap { $0.flattened() }
            if let member = flattened.first(where: { $0.name == from }) {
                selectChatTarget(
                    .agentSession(
                        nodePeerId: peerId,
                        swarmId: swarmId,
                        agentName: member.name,
                        sessionId: member.sessionId
                    ),
                    switchToChatTab: true
                )
                return
            }
        }

        if !swarmId.isEmpty {
            let swarmLabel = pulse.swarms.first(where: { $0.swarmId == swarmId })?.label ?? swarmId
            selectChatTarget(
                .swarmBoard(nodePeerId: peerId, swarmId: swarmId, label: swarmLabel),
                switchToChatTab: true
            )
        } else {
            handoffToChiefOfStaff(item)
        }
    }

    func triggerSelectionHaptic() {
        selectionTick += 1
    }

    // MARK: - Event Routing & Rust Projections

    private func handleMeshCallbackEvent(_ event: MeshCallbackEvent) {
        switch event {
        case .connectionState:
            Task { @MainActor in
                await refreshPulseWithLocalNodeTelemetry()
            }

        case .daemonEvent(let peerId, _, _, _, let parsed):
            // 1. Route directly to ChatThreadStore (isolated 30Hz streaming buffer).
            chatThreads.ingestDaemonEvent(peerId: peerId, event: parsed, activeTarget: activeChatTarget)

            // 2. Update Inbox / Pulse / SwarmTree state on Global & Swarm events.
            switch parsed {
            case .memberStateChanged(let swarmId, let member, let state):
                updateSwarmTreeMemberState(nodePeerId: peerId, swarmId: swarmId, member: member, state: state)

            case .snapshotCatchUp(let scopeKind, _, _, let snapshot):
                if scopeKind == "global" {
                    reprojectFromCatchUpSnapshot(snapshot)
                }

            case .boardPosted:
                if !isPreviewMode {
                    Task { @MainActor in
                        await hydrateNodeSnapshots(peerId: peerId)
                    }
                }

            default:
                break
            }

        case .peerEndpointsUpdated, .offlineNotesDrained:
            break
        }
    }

    private func updateSwarmTreeMemberState(
        nodePeerId: String,
        swarmId: String,
        member: String,
        state: String
    ) {
        let key = swarmTreeKey(nodePeerId: nodePeerId, swarmId: swarmId)
        guard let roots = swarmTreesByKey[key] else { return }
        swarmTreesByKey[key] = roots.map { updateNodeRecursive($0, member: member, state: state) }
    }

    private func updateNodeRecursive(_ node: SwarmTreeNode, member: String, state: String) -> SwarmTreeNode {
        SwarmTreeNode(
            name: node.name,
            parent: node.parent,
            depth: node.depth,
            state: node.name == member ? state : node.state,
            model: node.model,
            workspaceMode: node.workspaceMode,
            branch: node.branch,
            sessionId: node.sessionId,
            children: node.children.map { updateNodeRecursive($0, member: member, state: state) }
        )
    }

    private func reprojectInbox(from rawValue: JSONValue) {
        guard let json = try? rawValue.jsonString() else { return }
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        if let projected = try? EpsilonFFI.parseInboxSnapshot(rawJSON: json, nowMs: nowMs) {
            inbox = projected
        }
    }

    private func reprojectPulse(from rawValue: JSONValue) {
        guard let json = try? rawValue.jsonString() else { return }
        if let projected = try? EpsilonFFI.parseSwarmPulseSnapshot(rawJSON: json) {
            pulse = projected
        }
    }

    private func reprojectFromCatchUpSnapshot(_ snapshot: JSONValue) {
        guard let obj = snapshot.objectValue else { return }
        if let inboxVal = obj["inbox"] ?? obj["projection"] {
            reprojectInbox(from: inboxVal)
        } else if obj["cards"] != nil || obj["approvals"] != nil {
            reprojectInbox(from: snapshot)
        }
        if obj["nodes"] != nil || obj["swarms"] != nil || obj["projects"] != nil {
            reprojectPulse(from: snapshot)
        }
    }

    private func refreshPulseWithLocalNodeTelemetry() async {
        guard !isPreviewMode else { return }
        let peers = connectionManager.knownPeers
        guard !peers.isEmpty else { return }

        var nodesArray: [JSONValue] = []
        for peer in peers {
            let status = connectionManager.status(for: peer.peerId)
            let telemetry = connectionManager.nodeTelemetry[peer.peerId]
            let statusStr: String
            let transportStr: String
            let rttMs: UInt64?
            switch status {
            case .directQuic(let rtt):
                statusStr = "online"
                transportStr = "direct_quic"
                rttMs = rtt
            case .relayQuic(let rtt):
                statusStr = "online"
                transportStr = "relay"
                rttMs = rtt
            case .connecting:
                statusStr = "connecting"
                transportStr = "unknown"
                rttMs = nil
            case .offlineNote, .disconnected, .unpaired:
                statusStr = "offline"
                transportStr = "unreachable"
                rttMs = nil
            case .revoked:
                statusStr = "revoked"
                transportStr = "unreachable"
                rttMs = nil
            }
            var nodeObj: [String: JSONValue] = [
                "label": .string(peer.label),
                "role": .string(peer.trustTier),
                "status": .string(statusStr),
                "peer_id": .string(peer.peerId),
                "transport_path": .string(transportStr)
            ]
            if let rttMs {
                nodeObj["rtt_ms"] = .uint(rttMs)
            }
            if let addr = telemetry?.activeAddr {
                nodeObj["active_addr"] = .string(addr)
            }
            nodesArray.append(.object(nodeObj))
        }

        if pulse.nodes.isEmpty {
            reprojectPulse(from: .object(["nodes": .array(nodesArray)]))
        }
    }

    private func flushPendingBackgroundWork() async {
        // Hook for any future queued local offline-note flush before background suspend.
    }

    // MARK: - SwiftUI `#Preview` Factory

    static func previewDemo(paired: Bool = true) -> CompanionStore {
        let store = CompanionStore(isPreviewMode: true)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let orcristPeer = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        let glamdringPeer = "102030405060708090a0b0c0d0e0f001102030405060708090a0b0c0d0e0f001"
        let ownerPeer = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"

        let owner = MeshOwnerIdentity(
            peerId: ownerPeer,
            publicKeyHex: ownerPeer,
            shortFingerprint: "f0e1d2c3"
        )

        if paired {
            let summary = MeshIdentitySummary(
                ownerPeerId: ownerPeer,
                ownerPublicKeyHex: ownerPeer,
                shortFingerprint: "f0e1d2c3",
                certExpiresAtMs: nowMs + 28 * 24 * 60 * 60 * 1000,
                peerCount: 2,
                rendezvousConfigured: true,
                rendezvousHost: "rendezvous.epsilon.local",
                knownPeers: [
                    MeshPeerSummary(
                        peerId: orcristPeer,
                        shortFingerprint: "a1b2c3d4",
                        label: "orcrist",
                        trustTier: "owner_node",
                        directAddrs: ["192.168.1.42:4433"],
                        relayUrl: "https://relay.iroh.network",
                        endpointEpochMs: nowMs,
                        certExpiresAtMs: nowMs + 60 * 24 * 60 * 60 * 1000
                    ),
                    MeshPeerSummary(
                        peerId: glamdringPeer,
                        shortFingerprint: "10203040",
                        label: "glamdring",
                        trustTier: "owner_node",
                        directAddrs: [],
                        relayUrl: "https://relay.iroh.network",
                        endpointEpochMs: nowMs - 3_600_000,
                        certExpiresAtMs: nowMs + 60 * 24 * 60 * 60 * 1000
                    )
                ]
            )
            store.connectionManager.seedPreview(
                owner: owner,
                summary: summary,
                statuses: [
                    orcristPeer: .directQuic(rttMs: 14),
                    glamdringPeer: .offlineNote(rendezvousReachable: true)
                ]
            )
            store.activeNodePeerId = orcristPeer
            store.activeChatTarget = .chiefOfStaff(nodePeerId: orcristPeer)
        }

        store.inbox = MobileInboxProjection(
            openCount: 2,
            approvalCount: 1,
            questionCount: 1,
            tierCounts: InboxTierCounts(
                needsApproval: 1,
                questions: 1,
                alertsAndUpdates: 0,
                snoozed: 0,
                resolved: 0
            ),
            items: [
                MobileInboxItem(
                    id: "appr-demo-1",
                    itemKind: "approval",
                    title: "Approve production migration",
                    subtitle: "orcrist · swarm ios-iroh-mesh",
                    summary: "Coordinator requests approval to run `tools/verify full` and merge branch `epsilon/ios-swiftui`.",
                    swarmId: "ios-iroh-mesh",
                    projectSlug: "epsilon",
                    nodeLabel: "orcrist",
                    peerId: orcristPeer,
                    from: "coordinator",
                    state: "pending",
                    isOpen: true,
                    isExpired: false,
                    tier: 0,
                    tierName: "needs_approval",
                    createdAtMs: nowMs - 180_000,
                    expiresAtMs: nowMs + 900_000,
                    approval: MobileApprovalMeta(
                        approvalId: "appr-demo-1",
                        dispatchId: "disp-demo-1",
                        payloadSha256Hex: String(repeating: "a", count: 64),
                        targetPeerId: orcristPeer,
                        shortTargetFingerprint: "a1b2c3d4",
                        shortDigestFingerprint: "aaaaaaaa",
                        requesterLabel: "orcrist",
                        requesterTier: "owner_node"
                    )
                ),
                MobileInboxItem(
                    id: "card-demo-2",
                    itemKind: "question",
                    title: "Confirm iOS local network copy",
                    subtitle: "maker-ios-swiftui · ios-iroh-mesh",
                    summary: "Should the local network permission string mention LAN QUIC mesh discovery explicitly?",
                    swarmId: "ios-iroh-mesh",
                    projectSlug: "epsilon",
                    nodeLabel: "orcrist",
                    peerId: orcristPeer,
                    from: "maker-ios-swiftui",
                    state: "open",
                    isOpen: true,
                    isExpired: false,
                    tier: 1,
                    tierName: "questions",
                    createdAtMs: nowMs - 600_000,
                    card: MobileCardMeta(
                        cardId: "card-demo-2",
                        cardKind: "question",
                        from: "maker-ios-swiftui",
                        choices: [
                            CardChoice(id: "yes", label: "Yes, mention direct LAN QUIC", description: nil),
                            CardChoice(id: "short", label: "Keep it brief", description: nil)
                        ],
                        multiSelect: false,
                        allowFreeform: true
                    )
                )
            ]
        )

        store.pulse = SwarmPulseProjection(
            summary: SwarmPulseSummary(
                totalNodes: 2,
                onlineNodes: 1,
                totalProjects: 1,
                activeSwarms: 1,
                stalledSwarms: 0,
                openCards: 2
            ),
            nodes: [
                PulseNodeView(
                    label: "orcrist",
                    role: "owner_node",
                    status: "online",
                    shortFingerprint: "a1b2c3d4",
                    peerId: orcristPeer,
                    transportPath: "direct_quic",
                    rttMs: 14,
                    activeAddr: "192.168.1.42:4433",
                    activeSwarms: 1,
                    activeWorkers: 3
                ),
                PulseNodeView(
                    label: "glamdring",
                    role: "owner_node",
                    status: "offline",
                    shortFingerprint: "10203040",
                    peerId: glamdringPeer,
                    transportPath: "unreachable",
                    rttMs: nil,
                    activeAddr: nil,
                    activeSwarms: 0,
                    activeWorkers: 0
                )
            ],
            projects: [
                PulseProjectView(
                    slug: "epsilon",
                    label: "epsilon",
                    status: "active",
                    activeSwarms: 1,
                    openCards: 2,
                    spendUsd: 4.28
                )
            ],
            swarms: [
                PulseSwarmView(
                    swarmId: "ios-iroh-mesh",
                    label: "ios-iroh-mesh",
                    projectSlug: "epsilon",
                    nodePeerId: orcristPeer,
                    coordinatorSessionId: "sess-coord-1",
                    status: "active",
                    memberCount: 3,
                    activeWorkers: 2,
                    openCards: 2,
                    stalledCount: 0
                )
            ],
            boardHighlights: [
                PulseBoardHighlightView(
                    id: "bh-1",
                    swarmId: "ios-iroh-mesh",
                    from: "maker-ios-swiftui",
                    kind: "update",
                    summary: "Direct QUIC streaming chat & Target Switcher wired cleanly.",
                    createdAtMs: nowMs - 90_000
                )
            ]
        )

        store.swarmTreesByKey[store.swarmTreeKey(nodePeerId: orcristPeer, swarmId: "ios-iroh-mesh")] = [
            SwarmTreeNode(
                name: "coordinator",
                parent: nil,
                depth: 0,
                state: "working",
                model: "claude-opus-4-6",
                workspaceMode: "inherit",
                branch: "main",
                sessionId: "sess-coord-1",
                children: [
                    SwarmTreeNode(
                        name: "maker-ios-swiftui",
                        parent: "coordinator",
                        depth: 1,
                        state: "working",
                        model: "gpt-5.4",
                        workspaceMode: "worktree",
                        branch: "epsilon/ios-swiftui",
                        sessionId: "sess-maker-ios",
                        children: []
                    ),
                    SwarmTreeNode(
                        name: "reviewer-ffi",
                        parent: "coordinator",
                        depth: 1,
                        state: "idle",
                        model: "claude-sonnet-4-6",
                        workspaceMode: "worktree",
                        branch: "epsilon/mobile-ffi",
                        sessionId: "sess-reviewer-ffi",
                        children: []
                    )
                ]
            )
        ]

        let cosThread = store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: orcristPeer))
        cosThread.appendCommittedMessage(
            ChatMessage(
                id: "demo-msg-1",
                role: .user,
                rawText: "How is the iOS direct QUIC mesh rollout looking?",
                tsMs: nowMs - 120_000
            )
        )
        cosThread.appendCommittedMessage(
            ChatMessage(
                id: "demo-msg-2",
                role: .assistant,
                senderLabel: "Chief of Staff",
                rawText: "Connected directly to **orcrist** (14 ms QUIC). `ios-iroh-mesh` has 2 active workers and 1 approval waiting in your Inbox.",
                tsMs: nowMs - 60_000,
                stepCount: 2
            )
        )

        return store
    }
}
#endif
