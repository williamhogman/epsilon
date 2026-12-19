import Foundation
import Observation

/// Primary workspace navigation selection shared across Apple desktop/iPad split shells.
public enum WorkspaceDestination: Sendable, Hashable {
    case inbox
    case chiefOfStaff
    case swarm(peerId: String, swarmId: String)
    case session(peerId: String, sessionId: String, title: String?)
    case project(slug: String)
}

/// Pair of a mesh node and one of its swarms, sorted active-first.
public struct NodeSwarmPair: Sendable, Hashable, Identifiable {
    public var id: String { "\(node.peerId):\(swarm.swarmId)" }
    public let node: MeshGatewayNode
    public let swarm: SwarmRoster

    public init(node: MeshGatewayNode, swarm: SwarmRoster) {
        self.node = node
        self.swarm = swarm
    }
}

/// Canonical multiplatform `@MainActor @Observable` store powering Epsilon across Apple platforms.
@MainActor
@Observable
public final class EpsilonStore {
    // MARK: - Navigation & UI State

    public var selection: WorkspaceDestination = .inbox
    public var sidebarSearchText: String = ""
    public var isInspectorVisible: Bool = false

    // MARK: - Connection & Diagnostics

    public var connectionState: ConnectionState = .disconnected
    public var daemonInfo: DaemonInfo?
    public var meshStatus: MeshStatusResponse?
    public var meshPeers: [MeshPeerRecord] = []
    public var meshNodes: [MeshGatewayNode] = []
    public var localPeerId: String?
    public var budgets: [ProjectBudgetSummary] = []
    public var lastError: String?
    public var isRefreshing: Bool = false

    // MARK: - Projects & User Agent

    public var localProjects: [ProjectRecord] = []
    public var userAgent: UserAgentRecord?

    // MARK: - Attention Inbox

    public var inboxItems: [InboxProjectionItem] = []
    public var inboxCounts: InboxTierCounts = .empty
    public var inboxRemoteNodes: [InboxRemoteNodeStatus] = []
    public var selectedInboxTab: InboxFilterTab = .allOpen
    public var inboxCardErrors: [String: String] = [:]
    public var inboxBusyCardIds: Set<String> = []
    public var onNewUrgentInboxItems: (([InboxProjectionItem]) -> Void)?

    // MARK: - Active Session (Chat / Chief of Staff)

    public var activeSessionId: String?
    public var activeSessionPeerId: String?
    public var activeSessionSummary: SessionSummary?
    public var sessionEntries: [SessionEntry] = []
    public var streamingAssistantText: String = ""
    public var streamingThoughtText: String = ""
    public var liveBashOutputs: [String: String] = [:]
    public var isSessionStreaming: Bool = false
    public var sessionError: String?

    // MARK: - Active Swarm (Board & Agents)

    public var activeSwarmId: String?
    public var activeSwarmPeerId: String?
    public var activeSwarmRoster: SwarmRoster?
    public var boardMessages: [BoardMessage] = []
    public var isPostingBoard: Bool = false
    public var boardError: String?

    // MARK: - Transport & Configuration

    public let transport: any EpsilonTransport
    @ObservationIgnored public var periodicRefreshIntervalSeconds: Double

    // MARK: - Private Lifecycle & Bookkeeping

    @ObservationIgnored private var isStarted: Bool = false
    @ObservationIgnored private var isRunningInitialStart: Bool = false
    @ObservationIgnored private var lastConnectionWasConnected: Bool = false
    @ObservationIgnored private var connectionTask: Task<Void, Never>?
    @ObservationIgnored private var eventTask: Task<Void, Never>?
    @ObservationIgnored private var periodicRefreshTask: Task<Void, Never>?
    @ObservationIgnored private var backgroundInboxTask: Task<Void, Never>?
    @ObservationIgnored private var hasCompletedInitialInboxLoad: Bool = false
    @ObservationIgnored private var seenUrgentInboxIds: Set<String> = []

    private static let maxLiveBashOutputBytes = 128 * 1024

    public init(
        transport: any EpsilonTransport = UnixSocketRpcClient(),
        periodicRefreshIntervalSeconds: Double = 20.0
    ) {
        self.transport = transport
        self.periodicRefreshIntervalSeconds = periodicRefreshIntervalSeconds
    }

    // MARK: - Derived Properties

    public var unreadInboxCount: Int {
        inboxCounts.allOpen
    }

    public var activeAgentsCount: Int {
        meshNodes.reduce(0) { acc, node in
            acc + node.swarms.reduce(0) { $0 + $1.activeMemberCount }
        }
    }

    public var projects: [ProjectRecord] {
        var seen: [String: ProjectRecord] = [:]
        for p in localProjects { seen[p.slug] = p }
        for node in meshNodes {
            for p in node.projects where seen[p.slug] == nil {
                seen[p.slug] = p
            }
        }
        return seen.values.sorted { $0.slug.localizedCaseInsensitiveCompare($1.slug) == .orderedAscending }
    }

    public var allSwarms: [NodeSwarmPair] {
        var pairs: [NodeSwarmPair] = []
        for node in meshNodes {
            for swarm in node.swarms {
                pairs.append(NodeSwarmPair(node: node, swarm: swarm))
            }
        }
        return pairs.sorted { lhs, rhs in
            if lhs.swarm.activeMemberCount != rhs.swarm.activeMemberCount {
                return lhs.swarm.activeMemberCount > rhs.swarm.activeMemberCount
            }
            if lhs.node.isLocal != rhs.node.isLocal {
                return lhs.node.isLocal && !rhs.node.isLocal
            }
            return (lhs.swarm.createdAtMs ?? 0) > (rhs.swarm.createdAtMs ?? 0)
        }
    }

    public func node(for peerId: String) -> MeshGatewayNode? {
        meshNodes.first { $0.peerId == peerId }
    }

    public func isRemotePeer(_ peerId: String) -> Bool {
        if peerId.isEmpty || peerId == "local" { return false }
        if let localPeerId, peerId == localPeerId { return false }
        if let node = node(for: peerId) { return !node.isLocal }
        return true
    }

    /// Canonical writable-peer check matching `crates/epsilon-web-ui/src/state.rs::is_peer_writable`.
    public func isPeerWritable(_ peerId: String) -> Bool {
        if !isRemotePeer(peerId) {
            return true
        }
        if meshPeers.contains(where: { $0.peerId == peerId && $0.revoked }) {
            return false
        }
        guard let node = node(for: peerId) else {
            return false
        }
        guard node.online else {
            return false
        }
        if let health = node.healthState?.lowercased(),
           ["offline", "revoked", "version_skew", "auth_denied"].contains(health) {
            return false
        }
        let tier = node.trustTier?.lowercased()
        return tier == "owner_device" || tier == "dev_server"
    }

    public func agentTree(for swarm: SwarmRoster, peerId: String, nodeLabel: String) -> [AgentTreeNode] {
        AgentTreeBuilder.buildTree(roster: swarm, peerId: peerId, nodeLabel: nodeLabel)
    }

    public func filteredInboxItems(for tab: InboxFilterTab) -> [InboxProjectionItem] {
        inboxItems.filter { tab.matches($0) }
    }

    public var isActiveSwarmWritable: Bool {
        guard let peerId = activeSwarmPeerId else { return true }
        return isPeerWritable(peerId)
    }

    public var isActiveSessionWritable: Bool {
        guard let peerId = activeSessionPeerId else { return true }
        return isPeerWritable(peerId)
    }

    // MARK: - Lifecycle & Navigation

    public func start() async {
        guard !isStarted else { return }
        isStarted = true

        // Attach stream observers BEFORE connecting so initial transitions and early events are never missed.
        let stateStream = await transport.connectionStateStream()
        let evStream = await transport.eventStream()

        connectionTask = Task { [weak self] in
            for await state in stateStream {
                guard let self, !Task.isCancelled else { break }
                await self.handleConnectionStateChange(state)
            }
        }

        eventTask = Task { [weak self] in
            for await envelope in evStream {
                guard let self, !Task.isCancelled else { break }
                await self.handleEvent(envelope)
            }
        }

        isRunningInitialStart = true
        do {
            try await transport.connect()
            guard isStarted else {
                isRunningInitialStart = false
                return
            }
            lastError = nil
            lastConnectionWasConnected = true
            _ = try? await transport.subscribe(scope: .global, afterSeq: nil)
            await refreshAll(refreshRemote: true)
        } catch {
            if !(error is CancellationError) {
                lastError = error.localizedDescription
            }
            lastConnectionWasConnected = false
        }
        isRunningInitialStart = false

        guard isStarted else { return }

        let interval = periodicRefreshIntervalSeconds
        if interval > 0 {
            periodicRefreshTask = Task { [weak self] in
                let nanos = UInt64(max(0.05, interval) * 1_000_000_000)
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: nanos)
                    guard let self, !Task.isCancelled else { break }
                    if self.connectionState.isConnected && !self.isRefreshing {
                        await self.refreshAll(refreshRemote: true)
                    }
                }
            }
        }
    }

    public func stop() async {
        isStarted = false
        isRunningInitialStart = false
        lastConnectionWasConnected = false
        connectionTask?.cancel()
        connectionTask = nil
        eventTask?.cancel()
        eventTask = nil
        periodicRefreshTask?.cancel()
        periodicRefreshTask = nil
        backgroundInboxTask?.cancel()
        backgroundInboxTask = nil
        connectionState = .disconnected
        await transport.disconnect()
    }

    public func refreshAll(refreshRemote: Bool = true) async {
        isRefreshing = true
        defer { isRefreshing = false }

        async let daemonRes = captureResult {
            try await self.transport.callDecoded(DaemonInfo.self, method: "daemon.info")
        }
        async let projectsRes = captureResult {
            try await self.transport.callDecoded(ProjectListResponse.self, method: "project.list")
        }
        async let userAgentRes = captureResult {
            try await self.transport.callDecoded(UserAgentStatusResponse.self, method: "user_agent.status")
        }
        async let meshListRes = captureResult {
            try await self.transport.callDecoded(MeshListResponse.self, method: "mesh.list")
        }
        async let meshStatusRes = captureResult {
            try await self.transport.callDecoded(MeshStatusResponse.self, method: "mesh.status")
        }
        async let gatewayRes = captureResult {
            try await self.transport.callDecoded(
                MeshGatewaySnapshot.self,
                method: "mesh.gateway.snapshot",
                params: .object(["refresh_remote": .bool(refreshRemote)])
            )
        }
        async let budgetRes = captureResult {
            try await self.transport.callDecoded(MeshBudgetSummaryResponse.self, method: "mesh.budget.summary")
        }
        async let inboxRes = captureResult {
            try await self.fetchInboxList()
        }

        let (dRes, pRes, uaRes, mlRes, msRes, gwRes, bRes, inRes) = await (
            daemonRes, projectsRes, userAgentRes, meshListRes, meshStatusRes, gatewayRes, budgetRes, inboxRes
        )

        var firstError: (any Error)?
        func recordFailure(_ err: any Error) {
            if !(err is CancellationError) && firstError == nil {
                firstError = err
            }
        }

        switch dRes {
        case .success(let info):
            daemonInfo = info
        case .failure(let err):
            recordFailure(err)
        }

        switch pRes {
        case .success(let resp):
            localProjects = resp.projects
        case .failure(let err):
            recordFailure(err)
        }

        switch uaRes {
        case .success(let status):
            userAgent = status.initialized ? status.userAgent : nil
        case .failure(let err):
            recordFailure(err)
        }

        switch mlRes {
        case .success(let resp):
            meshPeers = resp.peers
        case .failure(let err):
            recordFailure(err)
        }

        switch msRes {
        case .success(let status):
            meshStatus = status
            if localPeerId == nil, let pid = status.peerId, !pid.isEmpty {
                localPeerId = pid
            }
        case .failure(let err):
            recordFailure(err)
        }

        switch gwRes {
        case .success(let snapshot):
            meshNodes = snapshot.nodes
            if let pid = snapshot.localPeerId, !pid.isEmpty {
                localPeerId = pid
            } else if localPeerId == nil, let fallback = meshStatus?.peerId, !fallback.isEmpty {
                localPeerId = fallback
            }
            if let snapshotBudgets = snapshot.budgets {
                budgets = snapshotBudgets
            }
        case .failure(let err):
            recordFailure(err)
        }

        switch bRes {
        case .success(let resp):
            budgets = resp.budgets
        case .failure(let err):
            recordFailure(err)
        }

        switch inRes {
        case .success(let resp):
            applyInboxListResponse(resp)
        case .failure(let err):
            recordFailure(err)
        }

        if let firstError {
            lastError = firstError.localizedDescription
        } else {
            lastError = nil
        }
    }

    public func navigate(to destination: WorkspaceDestination) async {
        selection = destination
        switch destination {
        case .inbox:
            await refreshInbox()
        case .chiefOfStaff:
            await openChiefOfStaff()
        case .swarm(let peerId, let swarmId):
            await openSwarm(peerId: peerId, swarmId: swarmId)
        case .session(let peerId, let sessionId, let title):
            await openSession(peerId: peerId, sessionId: sessionId, title: title)
        case .project:
            break
        }
    }

    // MARK: - Attention Inbox Actions

    public func refreshInbox() async {
        do {
            let response = try await fetchInboxList()
            applyInboxListResponse(response)
        } catch {
            if !(error is CancellationError) {
                lastError = error.localizedDescription
            }
        }
    }

    public func approveInbox(item: InboxProjectionItem, forSwarm: Bool) async {
        let key = item.actionTargetId
        inboxBusyCardIds.insert(key)
        defer { inboxBusyCardIds.remove(key) }
        inboxCardErrors[key] = nil

        var params: [String: JSONValue] = [
            "approval_id": .string(item.approvalId ?? item.actionTargetId),
            "mode": .string(forSwarm ? "swarm" : "once"),
        ]
        if let pid = remotePeerId(for: item) {
            params["peer_id"] = .string(pid)
        }

        do {
            _ = try await transport.call(method: "inbox.approve", params: .object(params))
            await refreshInbox()
        } catch {
            if !(error is CancellationError) {
                inboxCardErrors[key] = error.localizedDescription
            }
        }
    }

    public func denyInbox(item: InboxProjectionItem, reason: String? = nil) async {
        let key = item.actionTargetId
        inboxBusyCardIds.insert(key)
        defer { inboxBusyCardIds.remove(key) }
        inboxCardErrors[key] = nil

        var params: [String: JSONValue] = [
            "approval_id": .string(item.approvalId ?? item.actionTargetId),
        ]
        if let trimmedReason = reason?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmedReason.isEmpty {
            params["reason"] = .string(trimmedReason)
        }
        if let pid = remotePeerId(for: item) {
            params["peer_id"] = .string(pid)
        }

        do {
            _ = try await transport.call(method: "inbox.deny", params: .object(params))
            await refreshInbox()
        } catch {
            if !(error is CancellationError) {
                inboxCardErrors[key] = error.localizedDescription
            }
        }
    }

    public func respondCard(item: InboxProjectionItem, choice: String?, text: String?) async {
        let key = item.actionTargetId
        inboxBusyCardIds.insert(key)
        defer { inboxBusyCardIds.remove(key) }
        inboxCardErrors[key] = nil

        // Strict field set matching daemon `InboxRespondParams` (`#[serde(deny_unknown_fields)]`).
        var params: [String: JSONValue] = [
            "card_id": .string(item.cardId ?? item.actionTargetId),
            "from": .string("user"),
        ]
        if let swarmId = item.swarmId, !swarmId.isEmpty {
            params["swarm_id"] = .string(swarmId)
        }
        if let pid = remotePeerId(for: item) {
            params["peer_id"] = .string(pid)
        }
        if let trimmedChoice = choice?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmedChoice.isEmpty {
            params["selected_choice"] = .string(trimmedChoice)
        }
        if let trimmedText = text?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmedText.isEmpty {
            params["answer"] = .string(trimmedText)
            params["body"] = .string(trimmedText)
        }

        do {
            _ = try await transport.call(method: "inbox.respond", params: .object(params))
            await refreshInbox()
        } catch {
            if !(error is CancellationError) {
                inboxCardErrors[key] = error.localizedDescription
            }
        }
    }

    public func snoozeInbox(item: InboxProjectionItem, preset: SnoozePreset) async {
        await triageInbox(item: item, snoozedUntilMs: preset.wakeTimestampMs())
    }

    public func unsnoozeInbox(item: InboxProjectionItem) async {
        await triageInbox(item: item, snoozedUntilMs: nil)
    }

    public func discussWithChiefOfStaff(item: InboxProjectionItem) async {
        selection = .chiefOfStaff
        await openChiefOfStaff()
        guard sessionError == nil,
              let chiefSessionId = userAgent?.sessionId,
              activeSessionId == chiefSessionId,
              !isRemotePeer(activeSessionPeerId ?? "local") else {
            return
        }

        var lines: [String] = [
            "Let's discuss this Attention Inbox item:",
            "- Title: \(item.displayTitle)",
            "- Tier: \(item.tier.displayTitle) (\(item.tier.rawValue))",
            "- Item ID: \(item.id)",
        ]
        if let cardId = item.cardId, !cardId.isEmpty {
            lines.append("- Card ID: \(cardId)")
        }
        if let approvalId = item.approvalId, !approvalId.isEmpty {
            lines.append("- Approval ID: \(approvalId)")
        }
        if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
            if let pid = item.peerId, !pid.isEmpty {
                lines.append("- Node: \(nodeLabel) (\(pid))")
            } else {
                lines.append("- Node: \(nodeLabel)")
            }
        } else if let pid = item.peerId, !pid.isEmpty {
            lines.append("- Node Peer ID: \(pid)")
        }
        if let swarmId = item.swarmId, !swarmId.isEmpty {
            lines.append("- Swarm: \(swarmId)")
        }
        if !item.summary.isEmpty {
            lines.append("")
            lines.append("Summary:")
            lines.append(item.summary)
        }

        await sendPrompt(text: lines.joined(separator: "\n"), mode: "follow_up")
    }

    // MARK: - Chat & Chief of Staff Actions

    public func openChiefOfStaff() async {
        selection = .chiefOfStaff
        sessionError = nil
        do {
            let status = try await transport.callDecoded(
                UserAgentStatusResponse.self,
                method: "user_agent.status"
            )
            let record: UserAgentRecord
            if status.initialized, let existing = status.userAgent {
                record = existing
            } else {
                let serverId = daemonInfo?.hostLabel ?? "local"
                let initResp = try await transport.callDecoded(
                    UserAgentInitResponse.self,
                    method: "user_agent.init",
                    params: .object(["server_id": .string(serverId)])
                )
                record = initResp.userAgent
            }
            userAgent = record
            await openSession(
                peerId: localPeerId ?? "local",
                sessionId: record.sessionId,
                title: "Chief of Staff"
            )
        } catch {
            if !(error is CancellationError) {
                sessionError = error.localizedDescription
            }
        }
    }

    public func openSession(peerId: String, sessionId: String, title: String? = nil) async {
        activeSessionPeerId = peerId
        activeSessionId = sessionId
        sessionError = nil
        streamingAssistantText = ""
        streamingThoughtText = ""
        liveBashOutputs = [:]
        isSessionStreaming = false

        do {
            let resp = try await callPeerDecoded(
                SessionOpenResponse.self,
                peerId: peerId,
                method: "session.open",
                params: .object([
                    "session_id": .string(sessionId),
                    "tail_limit": .uint(120),
                    "include_active_branch": .bool(false),
                ])
            )
            guard activeSessionId == sessionId && activeSessionPeerId == peerId else { return }

            if let summary = resp.session {
                activeSessionSummary = summary
            } else if let title, !title.isEmpty {
                activeSessionSummary = SessionSummary(sessionId: sessionId, title: title)
            } else {
                activeSessionSummary = nil
            }
            sessionEntries = resp.displayEntries
            if let state = resp.session?.state?.lowercased() {
                isSessionStreaming = Self.isStreamingSessionState(state)
            }
            if !isRemotePeer(peerId) {
                _ = try? await transport.subscribe(scope: .session(sessionId), afterSeq: nil)
            }
        } catch {
            guard activeSessionId == sessionId && activeSessionPeerId == peerId else { return }
            if !(error is CancellationError) {
                sessionError = error.localizedDescription
            }
        }
    }

    public func sendPrompt(text: String, mode: String = "follow_up") async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let sid = activeSessionId else { return }
        let peerId = activeSessionPeerId ?? "local"
        guard isPeerWritable(peerId) else {
            sessionError = "Node is read-only or offline"
            return
        }
        sessionError = nil

        do {
            _ = try await callPeer(
                peerId: peerId,
                method: "session.prompt",
                params: .object([
                    "session_id": .string(sid),
                    "text": .string(trimmed),
                    "mode": .string(mode),
                ])
            )
            if isRemotePeer(peerId) {
                await reloadActiveSessionEntries()
            }
        } catch {
            if !(error is CancellationError) {
                sessionError = error.localizedDescription
            }
        }
    }

    public func interruptActiveSession() async {
        guard let sid = activeSessionId else { return }
        let peerId = activeSessionPeerId ?? "local"
        guard isPeerWritable(peerId) else {
            sessionError = "Node is read-only or offline"
            return
        }

        do {
            _ = try await callPeer(
                peerId: peerId,
                method: "session.cancel",
                params: .object(["session_id": .string(sid)])
            )
            isSessionStreaming = false
            sessionError = nil
        } catch {
            if !(error is CancellationError) {
                sessionError = error.localizedDescription
            }
        }
    }

    // MARK: - Swarm & Board Actions

    public func openSwarm(peerId: String, swarmId: String) async {
        activeSwarmPeerId = peerId
        activeSwarmId = swarmId
        boardError = nil
        if !isRemotePeer(peerId) {
            _ = try? await transport.subscribe(scope: .swarm(swarmId), afterSeq: nil)
        }
        await refreshActiveSwarm()
    }

    public func refreshActiveSwarm() async {
        guard let swarmId = activeSwarmId else { return }
        let peerId = activeSwarmPeerId ?? "local"
        let params: JSONValue = .object(["swarm_id": .string(swarmId)])

        async let statusRes = captureResult {
            try await self.callPeerDecoded(
                SwarmStatusResponse.self,
                peerId: peerId,
                method: "swarm.status",
                params: params
            )
        }
        async let boardRes = captureResult { () -> [BoardMessage] in
            do {
                let listResp = try await self.callPeerDecoded(
                    BoardListResponse.self,
                    peerId: peerId,
                    method: "board.list",
                    params: params
                )
                return listResp.resolvedMessages
            } catch {
                if error is CancellationError { throw error }
                let tailResp = try await self.callPeerDecoded(
                    BoardTailResponse.self,
                    peerId: peerId,
                    method: "board.tail",
                    params: params
                )
                return tailResp.messages
            }
        }

        let (sRes, bRes) = await (statusRes, boardRes)
        guard activeSwarmId == swarmId && (activeSwarmPeerId ?? "local") == peerId else { return }

        var firstError: (any Error)?
        switch sRes {
        case .success(let status):
            activeSwarmRoster = status.roster
        case .failure(let err):
            if let cached = node(for: peerId)?.swarms.first(where: { $0.swarmId == swarmId }) {
                activeSwarmRoster = cached
            }
            if !(err is CancellationError) {
                firstError = firstError ?? err
            }
        }

        switch bRes {
        case .success(let messages):
            boardMessages = messages.sorted { lhs, rhs in
                if lhs.seq != rhs.seq { return lhs.seq < rhs.seq }
                return lhs.id < rhs.id
            }
        case .failure(let err):
            if !(err is CancellationError) {
                firstError = firstError ?? err
            }
        }

        if let firstError {
            boardError = firstError.localizedDescription
        } else {
            boardError = nil
        }
    }

    public func postBoardMessage(body: String, to: [String] = [], urgent: Bool = false) async {
        let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let swarmId = activeSwarmId else { return }
        let peerId = activeSwarmPeerId ?? "local"
        guard isPeerWritable(peerId) else {
            boardError = "Node is read-only or offline"
            return
        }

        isPostingBoard = true
        defer { isPostingBoard = false }
        boardError = nil

        var params: [String: JSONValue] = [
            "swarm_id": .string(swarmId),
            "from": .string("user"),
            "body": .string(trimmed),
            "urgent": .bool(urgent),
        ]
        if !to.isEmpty {
            params["to"] = .array(to.map { .string($0) })
        }

        do {
            _ = try await callPeer(
                peerId: peerId,
                method: "board.post",
                params: .object(params)
            )
            await refreshActiveSwarm()
        } catch {
            if !(error is CancellationError) {
                boardError = error.localizedDescription
            }
        }
    }

    // MARK: - Live Event Handling

    /// Handle a single inbound daemon event envelope (matching `crates/epsilon-proto/src/event.rs`).
    public func handleEvent(_ envelope: EventEnvelope) async {
        let event = envelope.event
        let type = envelope.eventType

        switch type {
        case "turn_started":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            streamingAssistantText = ""
            streamingThoughtText = ""
            liveBashOutputs = [:]
            sessionError = nil

        case "turn_text_delta":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            if let delta = event["delta"]?.stringValue {
                streamingAssistantText += delta
            }

        case "thought_delta":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            if let delta = event["delta"]?.stringValue {
                streamingThoughtText += delta
            }

        case "tool_started":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            if let callId = event["call"]?["id"]?.stringValue, liveBashOutputs[callId] == nil {
                liveBashOutputs[callId] = ""
            }

        case "bash_output_chunk":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            if let callId = event["call_id"]?.stringValue,
               let chunk = event["chunk"]?.stringValue {
                isSessionStreaming = true
                let existing = liveBashOutputs[callId] ?? ""
                liveBashOutputs[callId] = Self.appendCapped(existing, chunk: chunk)
            }

        case "tool_completed":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true

        case "turn_completed":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = false
            streamingAssistantText = ""
            streamingThoughtText = ""
            liveBashOutputs = [:]
            if let entryId = event["entry_id"]?.stringValue,
               !sessionEntries.contains(where: { $0.id == entryId }) {
                await reloadActiveSessionEntries()
            }

        case "turn_error":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = false
            sessionError = event["message"]?.stringValue ?? "Turn failed"

        case "session_entry_appended":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            if let entryVal = event["entry"], let entry = try? entryVal.decode(SessionEntry.self) {
                if let idx = sessionEntries.firstIndex(where: { $0.id == entry.id }) {
                    sessionEntries[idx] = entry
                } else {
                    sessionEntries.append(entry)
                }
            }

        case "session_state_changed":
            guard event["session_id"]?.stringValue == activeSessionId else { return }
            if let state = event["state"]?.stringValue {
                isSessionStreaming = Self.isStreamingSessionState(state.lowercased())
                activeSessionSummary = activeSessionSummary?.withState(state)
            }

        case "board_posted":
            if let msgVal = event["message"], let message = try? msgVal.decode(BoardMessage.self) {
                if message.swarmId == activeSwarmId {
                    if let idx = boardMessages.firstIndex(where: { $0.seq == message.seq }) {
                        boardMessages[idx] = message
                    } else {
                        boardMessages.append(message)
                        boardMessages.sort { lhs, rhs in
                            if lhs.seq != rhs.seq { return lhs.seq < rhs.seq }
                            return lhs.id < rhs.id
                        }
                    }
                }
                let isInboxRelevant = message.urgent == true
                    || message.isResolved != nil
                    || msgVal["card_id"] != nil
                    || msgVal["card_kind"] != nil
                if isInboxRelevant && isStarted {
                    backgroundInboxTask?.cancel()
                    backgroundInboxTask = Task { [weak self] in
                        await self?.refreshInboxSilently()
                    }
                }
            }

        case "member_state_changed":
            guard let swarmId = event["swarm_id"]?.stringValue,
                  let memberName = event["member"]?.stringValue,
                  let newState = event["state"]?.stringValue else { return }

            for idx in meshNodes.indices where meshNodes[idx].isLocal {
                if let existingSwarm = meshNodes[idx].swarms.first(where: { $0.swarmId == swarmId }) {
                    let updatedSwarm = existingSwarm.withMemberState(name: memberName, state: newState)
                    meshNodes[idx] = meshNodes[idx].withUpdatedSwarm(updatedSwarm)
                }
            }

            if !isRemotePeer(activeSwarmPeerId ?? "local") {
                if activeSwarmRoster?.swarmId == swarmId {
                    if activeSwarmRoster?.members[memberName] != nil {
                        activeSwarmRoster = activeSwarmRoster?.withMemberState(name: memberName, state: newState)
                    } else {
                        await refreshActiveSwarm()
                    }
                } else if activeSwarmId == swarmId {
                    await refreshActiveSwarm()
                }
            }

        default:
            break
        }
    }

    // MARK: - Private Helpers

    private func handleConnectionStateChange(_ state: ConnectionState) async {
        connectionState = state
        if state.isConnected {
            let shouldRecover = !isRunningInitialStart && !lastConnectionWasConnected
            lastConnectionWasConnected = true
            if shouldRecover {
                _ = try? await transport.subscribe(scope: .global, afterSeq: nil)
                if let sid = activeSessionId, !isRemotePeer(activeSessionPeerId ?? "local") {
                    _ = try? await transport.subscribe(scope: .session(sid), afterSeq: nil)
                }
                if let swid = activeSwarmId, !isRemotePeer(activeSwarmPeerId ?? "local") {
                    _ = try? await transport.subscribe(scope: .swarm(swid), afterSeq: nil)
                }
                await refreshAll(refreshRemote: true)
            }
        } else {
            lastConnectionWasConnected = false
            if case .failed(let message) = state {
                lastError = message
            }
        }
    }

    private func fetchInboxList() async throws -> InboxListResponse {
        try await transport.callDecoded(
            InboxListResponse.self,
            method: "inbox.list",
            params: .object([
                "pending_only": .bool(false),
                "include_remote": .bool(true),
                "include_snoozed": .bool(true),
                "include_resolved": .bool(true),
            ])
        )
    }

    private func refreshInboxSilently() async {
        if let response = try? await fetchInboxList() {
            applyInboxListResponse(response)
        }
    }

    private func applyInboxListResponse(_ response: InboxListResponse) {
        if localPeerId == nil, let pid = response.localPeerId, !pid.isEmpty {
            localPeerId = pid
        }
        if let remoteNodes = response.remoteNodes {
            inboxRemoteNodes = remoteNodes
        } else {
            inboxRemoteNodes = []
        }

        let sortedItems = (response.projection?.items ?? []).sorted(by: InboxProjectionItem.canonicalSort)
        inboxItems = sortedItems
        inboxCounts = response.projection?.counts ?? InboxTierCounts.compute(from: sortedItems)

        let urgentItems = sortedItems.filter(\.isUrgent)
        if !hasCompletedInitialInboxLoad {
            hasCompletedInitialInboxLoad = true
            seenUrgentInboxIds.formUnion(urgentItems.map(\.id))
        } else {
            let newlyArrived = urgentItems.filter { !seenUrgentInboxIds.contains($0.id) }
            if !newlyArrived.isEmpty {
                seenUrgentInboxIds.formUnion(newlyArrived.map(\.id))
                onNewUrgentInboxItems?(newlyArrived)
            }
        }
    }

    private func remotePeerId(for item: InboxProjectionItem) -> String? {
        guard let pid = item.peerId, !pid.isEmpty, isRemotePeer(pid) else {
            return nil
        }
        return pid
    }

    private func triageInbox(item: InboxProjectionItem, snoozedUntilMs: UInt64?) async {
        let key = item.actionTargetId
        inboxBusyCardIds.insert(key)
        defer { inboxBusyCardIds.remove(key) }
        inboxCardErrors[key] = nil

        var params: [String: JSONValue] = [
            "card_id": .string(item.cardId ?? item.actionTargetId),
            "snoozed_until_ms": snoozedUntilMs.map { .uint($0) } ?? .null,
            "wake_on_activity": .bool(true),
            "actor": .string("user"),
        ]
        if let pid = remotePeerId(for: item) {
            params["peer_id"] = .string(pid)
        }

        do {
            _ = try await transport.call(method: "inbox.triage", params: .object(params))
            await refreshInbox()
        } catch {
            if !(error is CancellationError) {
                inboxCardErrors[key] = error.localizedDescription
            }
        }
    }

    private func callPeer(
        peerId: String,
        method: String,
        params: JSONValue = .object([:]),
        timeoutSeconds: Double = 15.0
    ) async throws -> JSONValue {
        if !isRemotePeer(peerId) {
            return try await transport.call(method: method, params: params, timeoutSeconds: timeoutSeconds)
        }
        let proxyParams: JSONValue = .object([
            "peer_id": .string(peerId),
            "method": .string(method),
            "params": params,
        ])
        let response = try await transport.call(
            method: "mesh.gateway.proxy",
            params: proxyParams,
            timeoutSeconds: timeoutSeconds
        )
        return response["result"] ?? response
    }

    private func callPeerDecoded<T: Decodable>(
        _ type: T.Type,
        peerId: String,
        method: String,
        params: JSONValue = .object([:]),
        timeoutSeconds: Double = 15.0
    ) async throws -> T {
        let raw = try await callPeer(
            peerId: peerId,
            method: method,
            params: params,
            timeoutSeconds: timeoutSeconds
        )
        return try raw.decode(type)
    }

    private func reloadActiveSessionEntries() async {
        guard let sid = activeSessionId else { return }
        let peerId = activeSessionPeerId ?? "local"
        guard let resp = try? await callPeerDecoded(
            SessionOpenResponse.self,
            peerId: peerId,
            method: "session.open",
            params: .object([
                "session_id": .string(sid),
                "tail_limit": .uint(120),
                "include_active_branch": .bool(false),
            ])
        ) else {
            return
        }
        guard activeSessionId == sid && (activeSessionPeerId ?? "local") == peerId else { return }
        if let summary = resp.session {
            activeSessionSummary = summary
        }
        sessionEntries = resp.displayEntries
    }

    private func captureResult<T: Sendable>(
        _ operation: () async throws -> T
    ) async -> Result<T, any Error> {
        do {
            return .success(try await operation())
        } catch {
            return .failure(error)
        }
    }

    private static func isStreamingSessionState(_ lowercasedState: String) -> Bool {
        switch lowercasedState {
        case "streaming", "running", "running_tool", "compacting":
            return true
        default:
            return false
        }
    }

    private static func appendCapped(_ existing: String, chunk: String) -> String {
        let combined = existing + chunk
        let utf8 = combined.utf8
        guard utf8.count > maxLiveBashOutputBytes else { return combined }
        let dropCount = utf8.count - maxLiveBashOutputBytes
        var startIdx = utf8.index(utf8.startIndex, offsetBy: dropCount)
        while startIdx < combined.endIndex && startIdx.samePosition(in: combined) == nil {
            startIdx = utf8.index(after: startIdx)
        }
        return String(combined[startIdx...])
    }
}
