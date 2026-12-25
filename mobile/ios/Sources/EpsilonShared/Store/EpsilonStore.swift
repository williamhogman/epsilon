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

/// Pair of a mesh node and one of its swarms.
public struct NodeSwarmPair: Sendable, Hashable, Identifiable {
    public var id: String { "\(node.peerId):\(swarm.swarmId)" }
    public let node: MeshGatewayNode
    public let swarm: SwarmRoster

    public init(node: MeshGatewayNode, swarm: SwarmRoster) {
        self.node = node
        self.swarm = swarm
    }
}

/// Thin `@MainActor @Observable` facade over Rust's `EpsilonUiModel` (`UiModelFFIBridge`) and
/// `EpsilonTransport` (`RustLocalDaemonTransport` on macOS, mock transports in tests).
///
/// Architectural guarantees (ADR 0025):
/// - Zero 20s polling timer (pure push + sequence-watermarked catch-up via Rust `UiModel`).
/// - Zero Swift inbox re-sorting (Inbox order comes strictly from Rust L0 `cmp_inbox_projection_items`).
/// - Zero Swift `active_agents_count` or Agent Tree sorting divergence (reads Rust `SidebarTreeView` / `AgentsRosterView`).
/// - Node-scoped `SwarmKey(hostPeer, swarmId)` event routing (local `board_posted` never leaks into remote swarms).
/// - CoS handoff (`discussWithChiefOfStaff`) prefills `composerDraft` — NEVER auto-sends without confirmation.
@MainActor
@Observable
public final class EpsilonStore {
    // MARK: - Unified Rust UiModel Sectional Projections

    public var shellChrome: ShellChromeViewDTO?
    public var sidebarTree: SidebarTreeViewDTO?
    public var inboxView: InboxViewDTO?
    public var conversationHeader: ConversationHeaderViewDTO?
    public var transcriptSnapshot: TranscriptSnapshotDTO?
    public var streamingTail: StreamingTailViewDTO?
    public var composerView: ComposerViewDTO?
    public var boardView: BoardViewDTO?
    public var agentsRoster: AgentsRosterViewDTO?
    public var paletteView: PaletteViewDTO?
    public var diagnosticsView: DiagnosticsViewDTO?
    public var voiceBar: VoiceBarViewDTO?
    public var fileDrawer: FileDrawerViewDTO?
    public var toastsView: ToastsViewDTO?
    public var iuiView: IuiViewDTO?
    public var onboardingView: OnboardingViewDTO?

    // MARK: - Navigation & UI State

    public var selection: WorkspaceDestination = .inbox
    public var sidebarSearchText: String = ""
    public var isInspectorVisible: Bool = false
    /// Editable composer draft prefilled by CoS handoff (`discussWithChiefOfStaff`) or synced from Rust `ComposerView`.
    public var composerDraft: String = ""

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
    public var localCosAgents: [CosSummary] = []
    public var userAgent: UserAgentRecord?

    // MARK: - Attention Inbox

    public var inboxItems: [InboxProjectionItem] = []
    public var inboxCounts: InboxTierCounts = .empty
    public var inboxRemoteNodes: [InboxRemoteNodeStatus] = []
    public var selectedInboxTab: InboxFilterTab = .allOpen {
        didSet {
            guard selectedInboxTab != oldValue else { return }
            syncInboxFilterToUiModel(selectedInboxTab)
        }
    }
    public var inboxCardErrors: [String: String] = [:]
    public var inboxBusyCardIds: Set<String> = []
    public var onNewUrgentInboxItems: (@MainActor ([InboxProjectionItem]) -> Void)?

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

    // MARK: - Transport & Rust UiModel Bridge

    public let transport: any EpsilonTransport
    public let uiModel: UiModelFFIBridge?

    // MARK: - Cold-Boot Fallback Tree UI State (Used ONLY when Rust `sidebarTree == nil`)

    private var fallbackFilterMode: SidebarFilterModeDTO = .active
    private var fallbackShowIdleProjects: Bool = false
    private var fallbackToggledProjectSlugs: Set<String> = []
    private var fallbackShowIdleSwarmProjectSlugs: Set<String> = []
    private var fallbackToggledSwarmKeys: Set<String> = []
    private var fallbackShowRetiredSwarmKeys: Set<String> = []
    private var fallbackCollapsedTreeNodes: Set<String> = []
    private var fallbackAgentsShowRetired: Bool = false
    private var fallbackAgentsQuery: String = ""
    private var fallbackAgentsStatusFilter: String = "all"

    // MARK: - Private Lifecycle & Coalescing Bookkeeping

    @ObservationIgnored private var isStarted: Bool = false
    @ObservationIgnored private var isRunningInitialStart: Bool = false
    @ObservationIgnored private var lastConnectionWasConnected: Bool = false
    @ObservationIgnored private var connectionTask: Task<Void, Never>?
    @ObservationIgnored private var eventTask: Task<Void, Never>?
    @ObservationIgnored private var flushTask: Task<Void, Never>?
    @ObservationIgnored private var pendingDirtyMask: DirtySections = .none
    @ObservationIgnored private var hasCompletedInitialInboxLoad: Bool = false
    @ObservationIgnored private var seenUrgentInboxIds: Set<String> = []
    @ObservationIgnored private var lastComposerTextVersion: UInt64 = 0
    @ObservationIgnored private var lastSeenSeqByScope: [EventScope: UInt64] = [:]
    @ObservationIgnored private var hasHydratedUiModelSidebar: Bool = false

    private static let maxLiveBashOutputBytes = 128 * 1024

    public init(
        transport: any EpsilonTransport = RustLocalDaemonTransport(),
        capabilities: SurfaceCapabilities = .macOS()
    ) {
        self.transport = transport
        self.uiModel = try? UiModelFFIBridge(capabilities: capabilities)
        self.onboardingView = try? self.uiModel?.readOnboarding()
        self.iuiView = try? self.uiModel?.readIui()
    }

    // MARK: - Derived Properties (Delegated to Rust UiModel)

    public var unreadInboxCount: Int {
        shellChrome?.inboxBadgeCount ?? inboxView?.badgeCount ?? inboxCounts.allOpen
    }

    /// Canonical deduplicated active agents count from Rust `UiModel` (Bug #11).
    public var activeAgentsCount: Int {
        shellChrome?.activeAgentsCount ?? sidebarTree?.activeAgentsCount ?? 0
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

    public var allCosAgents: [CosSummary] {
        var seen: [String: CosSummary] = [:]
        for cos in localCosAgents { seen[cos.cosId] = cos }
        for node in meshNodes {
            for cos in node.cosAgents where seen[cos.cosId] == nil {
                seen[cos.cosId] = cos
            }
        }
        return seen.values.sorted { $0.cosId.localizedCaseInsensitiveCompare($1.cosId) == .orderedAscending }
    }

    public var projectBoundarySets: (standard: Set<String>, sealed: Set<String>) {
        InboxNotificationPolicy.partitionProjectBoundaries(
            projects: projects,
            cosAgents: allCosAgents
        )
    }

    public func projectCos(for slug: String) -> CosSummary? {
        let trimmed = slug.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return allCosAgents.first {
            $0.project == trimmed || $0.cosId == "cos.\(trimmed)"
        }
    }

    private func resolvedProjectSlug(for item: InboxProjectionItem) -> String? {
        if let raw = item.projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            return raw
        }
        if let metaSlug = (item.metadata["project_slug"] ?? item.metadata["project"])?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !metaSlug.isEmpty {
            return metaSlug
        }
        // Peer-qualified swarm lookup ONLY — NEVER cross-match a remote item's bare swarmId
        // against a local swarm or another peer's swarm!
        if let swarmId = item.swarmId?.trimmingCharacters(in: .whitespacesAndNewlines),
           !swarmId.isEmpty {
            let itemPeer = item.peerId?.trimmingCharacters(in: .whitespacesAndNewlines)
            let isRemoteItem = itemPeer.map { !$0.isEmpty && isRemotePeer($0) } ?? false
            let matched = allSwarms.first(where: { pair in
                guard pair.swarm.swarmId == swarmId else { return false }
                if isRemoteItem {
                    return pair.node.peerId == itemPeer
                }
                return pair.node.isLocal || (itemPeer != nil && pair.node.peerId == itemPeer)
            })?.swarm.project?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let matched, !matched.isEmpty {
                return matched
            }
        }
        return nil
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

    /// Fail-closed writable-peer check aligned with Rust `epsilon-ui-model` (ADR 0024).
    public func isPeerWritable(_ peerId: String) -> Bool {
        if !isRemotePeer(peerId) {
            return true
        }
        // Always enforce revocation fail-closed first even before diagnostics syncs.
        if meshPeers.contains(where: { $0.peerId == peerId && $0.revoked }) {
            return false
        }
        if let joinedPeer = diagnosticsView?.peers.first(where: { $0.peerId == peerId }) {
            return joinedPeer.writable && !joinedPeer.revoked
        }
        guard let node = node(for: peerId), node.online else {
            return false
        }
        if let health = node.healthState?.lowercased(),
           ["offline", "revoked", "version_skew", "auth_denied"].contains(health) {
            return false
        }
        let tier = node.trustTier?.lowercased()
        return tier == "owner_device" || tier == "dev_server"
    }

    /// Assemble hierarchical `AgentTreeNode`s strictly from Rust `UiModel`'s `SidebarTreeView`
    /// / `AgentsRosterView` row ordering with node-scoped `peerId:swarmId:name` IDs (Bug #12).
    public func agentTree(for swarm: SwarmRoster, peerId: String, nodeLabel: String) -> [AgentTreeNode] {
        let hostPeer: String? = isRemotePeer(peerId) ? peerId : nil

        if let roster = agentsRoster,
           roster.swarmKey?.swarmId == swarm.swarmId,
           roster.swarmKey?.hostPeer == hostPeer,
           !roster.rows.isEmpty {
            return AgentTreeNode.fromRustRows(
                swarmId: swarm.swarmId,
                peerId: peerId,
                nodeLabel: nodeLabel,
                rows: roster.rows,
                roster: swarm
            )
        }

        if let sidebar = sidebarTree {
            let allSidebarSwarms = sidebar.standaloneSwarms + sidebar.projects.flatMap(\.swarms)
            if let match = allSidebarSwarms.first(where: { $0.swarmId == swarm.swarmId && $0.hostPeer == hostPeer }),
               !match.visibleRows.isEmpty {
                return AgentTreeNode.fromRustRows(
                    swarmId: swarm.swarmId,
                    peerId: peerId,
                    nodeLabel: nodeLabel,
                    rows: match.visibleRows,
                    roster: swarm
                )
            }
        }

        // Structural fallback when Rust sidebar rows have not hydrated yet (coordinator first, alphabetical).
        let fallbackRows: [SwarmTreeRowDTO] = swarm.members.values
            .sorted { lhs, rhs in
                let lc = lhs.name == "coordinator"
                let rc = rhs.name == "coordinator"
                if lc != rc { return lc }
                if lhs.depth != rhs.depth { return lhs.depth < rhs.depth }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
            .map { m in
                SwarmTreeRowDTO(
                    name: m.name,
                    sessionId: m.sessionId,
                    state: m.state,
                    model: m.model,
                    workspaceMode: m.workspaceMode,
                    branch: m.branch,
                    parent: m.parent,
                    spawnedBy: m.spawnedBy,
                    hostPeer: m.hostPeer ?? hostPeer,
                    depth: Int(m.depth),
                    prefix: "",
                    isSelected: false
                )
            }
        return AgentTreeNode.fromRustRows(
            swarmId: swarm.swarmId,
            peerId: peerId,
            nodeLabel: nodeLabel,
            rows: fallbackRows,
            roster: swarm
        )
    }

    /// Returns items in Rust's exact L0 `cmp_inbox_projection_items` order (Bug #3).
    public func filteredInboxItems(for tab: InboxFilterTab) -> [InboxProjectionItem] {
        if let view = inboxView, tab.rustFilterName == view.filter {
            return tab == .snoozed ? view.snoozedItems : view.visibleItems
        }
        return inboxItems.filter { tab.matches($0) }
    }

    public var isActiveSwarmWritable: Bool {
        if let bw = boardView, let peerId = activeSwarmPeerId,
           bw.swarmKey?.swarmId == activeSwarmId,
           bw.swarmKey?.hostPeer == (isRemotePeer(peerId) ? peerId : nil) {
            return bw.writability.isWritable
        }
        guard let peerId = activeSwarmPeerId else { return true }
        return isPeerWritable(peerId)
    }

    public var isActiveSessionWritable: Bool {
        if let header = conversationHeader, header.sessionId == activeSessionId {
            return header.writability.isWritable
        }
        guard let peerId = activeSessionPeerId else { return true }
        return isPeerWritable(peerId)
    }

    // MARK: - Lifecycle & Navigation

    public func start() async {
        guard !isStarted else { return }
        isStarted = true

        // Attach Rust `UiModel` directly to `RustLocalDaemonTransport` for zero-double-subscribe
        // Rust-to-Rust live push + coalesced dirty notifications.
        if let rustTransport = transport as? RustLocalDaemonTransport, let uiModel {
            await rustTransport.attachUiModel(uiModel) { [weak self] dirty, effects in
                Task { @MainActor [weak self] in
                    self?.handleAttachedUiModelCallback(dirty: dirty, effects: effects)
                }
            }
        }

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
            lastConnectionWasConnected = true
            await bootstrapViaUiModel()
        } catch {
            if !(error is CancellationError) {
                lastError = error.localizedDescription
            }
            lastConnectionWasConnected = false
            syncConnectionStatusToUiModel(.disconnected)
        }
        isRunningInitialStart = false
    }

    public func stop() async {
        isStarted = false
        isRunningInitialStart = false
        lastConnectionWasConnected = false
        connectionTask?.cancel()
        connectionTask = nil
        eventTask?.cancel()
        eventTask = nil
        flushTask?.cancel()
        flushTask = nil
        pendingDirtyMask = .none
        lastSeenSeqByScope.removeAll()
        if let rustTransport = transport as? RustLocalDaemonTransport {
            await rustTransport.attachUiModel(nil, onUpdate: nil)
        }
        connectionState = .disconnected
        await transport.disconnect()
    }

    /// Bootstrap initial snapshots and single global event subscription cleanly.
    private func bootstrapViaUiModel() async {
        // Mark UiModel connected immediately after `transport.connect()` succeeds so
        // `awaiting_initial_info` prevents any Stage-0 Setup Guide flash before `daemon.info` lands.
        syncConnectionStatusToUiModel(.connected(socketPath: daemonInfo?.socketPath ?? ""))
        if let uiModel, let update = try? uiModel.bootstrap() {
            // Subscribe once via Rust UiModel's canonical Global watermark effect.
            for effect in update.effects where effect.effect == "subscribe_events" {
                if let scope = effect.scope, effect.targetPeer == nil {
                    let afterSeq = (effect.afterSeq ?? 0) > 0 ? effect.afterSeq : nil
                    _ = try? await transport.subscribe(scope: scope, afterSeq: afterSeq)
                }
            }
            pullDirtySections(update.dirty)
        } else {
            _ = try? await transport.subscribe(scope: .global, afterSeq: nil)
        }
        await refreshAll(refreshRemote: true)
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

        if case .success(let info) = dRes { daemonInfo = info } else if case .failure(let e) = dRes { recordFailure(e) }
        if case .success(let resp) = pRes { localProjects = resp.projects } else if case .failure(let e) = pRes { recordFailure(e) }
        if case .success(let status) = uaRes {
            userAgent = status.initialized ? status.userAgent : nil
        } else if case .failure(let e) = uaRes { recordFailure(e) }
        if case .success(let resp) = mlRes { meshPeers = resp.peers } else if case .failure(let e) = mlRes { recordFailure(e) }
        if case .success(let status) = msRes {
            meshStatus = status
            if localPeerId == nil, let pid = status.peerId, !pid.isEmpty { localPeerId = pid }
        } else if case .failure(let e) = msRes { recordFailure(e) }
        if case .success(let snapshot) = gwRes {
            meshNodes = snapshot.nodes
            if let pid = snapshot.localPeerId, !pid.isEmpty {
                localPeerId = pid
            } else if localPeerId == nil, let fallback = meshStatus?.peerId, !fallback.isEmpty {
                localPeerId = fallback
            }
            if let snapshotBudgets = snapshot.budgets { budgets = snapshotBudgets }
        } else if case .failure(let e) = gwRes { recordFailure(e) }
        if case .success(let resp) = bRes { budgets = resp.budgets } else if case .failure(let e) = bRes { recordFailure(e) }
        if case .success(let resp) = inRes {
            applyInboxListResponse(resp)
        } else if case .failure(let e) = inRes { recordFailure(e) }

        // Synchronize Rust UiModel snapshots cleanly so Diagnostics, Palette, Sidebar, Inbox, IUI, and Onboarding stay canonical.
        await syncBootstrapDataIntoUiModel(
            daemonInfo: try? dRes.get(),
            gateway: try? gwRes.get(),
            meshList: try? mlRes.get(),
            inbox: try? inRes.get(),
            projects: try? pRes.get(),
            userAgent: try? uaRes.get()
        )

        lastError = firstError?.localizedDescription
    }

    public func navigate(to destination: WorkspaceDestination) async {
        selection = destination
        switch destination {
        case .inbox:
            _ = try? uiModel?.dispatchUiEvent(.object(["type": .string("open_inbox")]))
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

    // MARK: - Sidebar Tree & Swarm Org-Tree Delegation to Rust UiModel (Wave 1/2)

    public func toggleProjectGroup(slug: String) {
        if fallbackToggledProjectSlugs.contains(slug) {
            fallbackToggledProjectSlugs.remove(slug)
        } else {
            fallbackToggledProjectSlugs.insert(slug)
        }
        guard let uiModel,
              let update = try? uiModel.dispatchIntent(.object([
                  "intent": .string("toggle_project_group"),
                  "slug": .string(slug),
              ])) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func toggleIdleProjects() {
        fallbackShowIdleProjects.toggle()
        guard let uiModel,
              let update = try? uiModel.dispatchIntent(.object([
                  "intent": .string("toggle_idle_projects"),
              ])) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func setSidebarFilterMode(_ mode: SidebarFilterModeDTO) {
        fallbackFilterMode = mode
        if mode == .all {
            fallbackShowIdleProjects = true
        }
        guard let uiModel,
              let update = try? uiModel.dispatchIntent(.object([
                  "intent": .string("set_sidebar_filter_mode"),
                  "mode": .string(mode.rawValue),
              ])) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func setSidebarQuery(_ query: String) {
        if sidebarSearchText != query {
            sidebarSearchText = query
        }
        guard let uiModel,
              let update = try? uiModel.dispatchIntent(.object([
                  "intent": .string("set_sidebar_query"),
                  "query": .string(query),
              ])) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func toggleProjectIdleSwarms(slug: String) {
        if fallbackShowIdleSwarmProjectSlugs.contains(slug) {
            fallbackShowIdleSwarmProjectSlugs.remove(slug)
        } else {
            fallbackShowIdleSwarmProjectSlugs.insert(slug)
        }
        guard let uiModel,
              let update = try? uiModel.dispatchIntent(.object([
                  "intent": .string("toggle_project_idle_swarms"),
                  "slug": .string(slug),
              ])) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func toggleSwarmGroup(swarmId: String, hostPeer: String?) {
        let normalizedPeer = hostPeer.flatMap { isRemotePeer($0) ? $0 : nil }
        let key = "\(normalizedPeer ?? "local"):\(swarmId)"
        if fallbackToggledSwarmKeys.contains(key) {
            fallbackToggledSwarmKeys.remove(key)
        } else {
            fallbackToggledSwarmKeys.insert(key)
        }
        var ev: [String: JSONValue] = [
            "type": .string("toggle_swarm_group"),
            "swarm_id": .string(swarmId),
        ]
        if let normalizedPeer {
            ev["host_peer"] = .string(normalizedPeer)
        }
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object(ev)) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func toggleRetiredWorkers(swarmId: String, hostPeer: String?) {
        let normalizedPeer = hostPeer.flatMap { isRemotePeer($0) ? $0 : nil }
        let key = "\(normalizedPeer ?? "local"):\(swarmId)"
        if fallbackShowRetiredSwarmKeys.contains(key) {
            fallbackShowRetiredSwarmKeys.remove(key)
        } else {
            fallbackShowRetiredSwarmKeys.insert(key)
        }
        var ev: [String: JSONValue] = [
            "type": .string("toggle_retired_workers"),
            "swarm_id": .string(swarmId),
        ]
        if let normalizedPeer {
            ev["host_peer"] = .string(normalizedPeer)
        }
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object(ev)) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func toggleSwarmTreeNode(swarmId: String, hostPeer: String?, memberName: String) {
        let normalizedPeer = hostPeer.flatMap { isRemotePeer($0) ? $0 : nil }
        let nodeKey = "\(normalizedPeer ?? "local"):\(swarmId):\(memberName)"
        if fallbackCollapsedTreeNodes.contains(nodeKey) {
            fallbackCollapsedTreeNodes.remove(nodeKey)
        } else {
            fallbackCollapsedTreeNodes.insert(nodeKey)
        }
        var payload: [String: JSONValue] = [
            "intent": .string("toggle_swarm_tree_node"),
            "swarm_id": .string(swarmId),
            "member_name": .string(memberName),
        ]
        if let normalizedPeer {
            payload["host_peer"] = .string(normalizedPeer)
        }
        guard let uiModel,
              let update = try? uiModel.dispatchIntent(.object(payload)) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func toggleAgentsRetired() {
        fallbackAgentsShowRetired.toggle()
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object([
                  "type": .string("toggle_agents_retired"),
              ])) else { return }
        pullDirtySections(update.dirty.union([.sidebarTree, .agentsRoster]))
    }

    public func setAgentsFilter(_ query: String) {
        fallbackAgentsQuery = query
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object([
                  "type": .string("set_agents_filter"),
                  "query": .string(query),
              ])) else { return }
        pullDirtySections(update.dirty.union([.agentsRoster]))
    }

    public func setAgentsStatusFilter(_ status: String) {
        let normalized = status.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        fallbackAgentsStatusFilter = normalized.isEmpty ? "all" : normalized
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object([
                  "type": .string("set_agents_status_filter"),
                  "status": .string(fallbackAgentsStatusFilter),
              ])) else { return }
        pullDirtySections(update.dirty.union([.agentsRoster]))
    }

    /// Canonical Sidebar Tree projection: strictly prefers Rust `sidebarTree` whenever hydrated,
    /// with a seamless cold-boot fallback projection so the sidebar never flickers blank before
    /// the first wire response arrives.
    public var effectiveSidebarTree: SidebarTreeViewDTO {
        if let canonical = sidebarTree {
            let canonicalHasData = !canonical.projects.isEmpty
                || !canonical.standaloneSwarms.isEmpty
                || !canonical.soloSessions.isEmpty
                || canonical.userAgent != nil
            let localHasData = !projects.isEmpty || !allSwarms.isEmpty
            if hasHydratedUiModelSidebar || canonicalHasData || !localHasData {
                return canonical
            }
        }
        return synthesizeFallbackSidebarTree()
    }

    /// Canonical Swarm Org-Tree roster projection for a swarm: strictly prefers Rust `agentsRoster`
    /// when hydrated for `(swarmId, peerId)`, falling back to `effectiveSidebarTree` / `activeSwarmRoster`.
    public func effectiveAgentsRoster(swarmId: String, peerId: String) -> AgentsRosterViewDTO? {
        let normalizedHostPeer: String? = isRemotePeer(peerId) ? peerId : nil
        if let roster = agentsRoster,
           roster.swarmKey?.swarmId == swarmId,
           roster.swarmKey?.hostPeer == normalizedHostPeer,
           (!roster.rows.isEmpty || roster.totalCount > 0)
        {
            return roster
        }

        let activeHostPeer: String? = activeSwarmPeerId.flatMap { isRemotePeer($0) ? $0 : nil }
        let liveRoster: SwarmRoster? = {
            if let active = activeSwarmRoster,
               active.swarmId == swarmId,
               activeHostPeer == normalizedHostPeer
            {
                return active
            }
            return node(for: peerId)?.swarms.first(where: { $0.swarmId == swarmId })
        }()

        if let liveRoster {
            return synthesizeFallbackAgentsRoster(
                swarm: liveRoster,
                peerId: peerId,
                hostPeer: normalizedHostPeer
            )
        }

        let sidebar = effectiveSidebarTree
        let allSwarmNodes = sidebar.projects.flatMap(\.swarms) + sidebar.standaloneSwarms
        if let match = allSwarmNodes.first(where: { $0.swarmId == swarmId && $0.hostPeer == normalizedHostPeer }) {
            let maxDepth = match.visibleRows.map(\.depth).max() ?? 0
            return AgentsRosterViewDTO(
                swarmKey: match.key,
                rows: match.visibleRows,
                showRetired: match.showRetiredWorkers,
                query: fallbackAgentsQuery,
                statusFilter: fallbackAgentsStatusFilter,
                activeCount: match.activeMemberCount,
                totalCount: match.totalMemberCount,
                swarmTitle: match.title,
                projectSlug: match.project,
                hostLabel: match.hostLabel,
                workingCount: match.workingCount,
                waitingCount: match.waitingCount,
                stoppedCount: match.retiredCount,
                killedCount: 0,
                hiddenRetiredCount: match.hiddenRetiredCount,
                maxDepth: maxDepth,
                selectedMember: nil
            )
        }

        return nil
    }

    /// Create a new standalone thread/session in the given project workspace and navigate directly into it.
    public func createSession(inProject slug: String?, repoPath: String, title: String? = nil) async {
        var params: [String: JSONValue] = [
            "workspace_path": .string(repoPath),
        ]
        if let title, !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["title"] = .string(title.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        if let slug, !slug.isEmpty {
            // The sidebar includes remote Projects, but session.create runs on the local daemon.
            // A matching scope alone can be an Agent. Verify the local registration and path.
            func matchesLocalProject(_ records: [ProjectRecord]) -> Bool {
                let matches = records.filter { $0.slug == slug || $0.repoPath.utf8.elementsEqual(repoPath.utf8) }
                return matches.count == 1 && matches[0].slug == slug
                    && matches[0].repoPath.utf8.elementsEqual(repoPath.utf8)
            }

            @MainActor
            func matchesSelection() -> Bool {
                guard matchesLocalProject(localProjects) else { return false }
                let groups = effectiveSidebarTree.projects.filter { $0.slug == slug }
                return groups.count <= 1 && groups.allSatisfy {
                    !$0.isRemoteOnly && $0.repoPath.utf8.elementsEqual(repoPath.utf8)
                }
            }

            guard !repoPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  matchesSelection(),
                  let current = try? await transport.callDecoded(ProjectListResponse.self, method: "project.list"),
                  matchesLocalProject(current.projects), matchesSelection(), !Task.isCancelled
            else {
                lastError = "Couldn’t match this folder to one local Project. Refresh Projects and try again."
                return
            }
            params["project"] = .string(slug)
        }
        do {
            let raw = try await transport.call(method: "session.create", params: .object(params))
            let sid = raw["session_id"]?.stringValue
                ?? raw["session"]?["session_id"]?.stringValue
                ?? raw["id"]?.stringValue
            if let sid, !sid.isEmpty {
                await navigate(to: .session(peerId: "local", sessionId: sid, title: title))
                await refreshAll(refreshRemote: false)
            }
        } catch {
            if !(error is CancellationError) {
                lastError = error.localizedDescription
            }
        }
    }

    /// Create a new agent swarm bound to a project and navigate directly into its workspace.
    public func createSwarm(inProject slug: String?, repoPath: String, title: String) async {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var params: [String: JSONValue] = [
            "title": .string(trimmed),
            "base_repo_path": .string(repoPath),
        ]
        if let slug, !slug.isEmpty {
            params["project"] = .string(slug)
        }
        do {
            let raw = try await transport.call(method: "swarm.create", params: .object(params))
            let swid = raw["swarm_id"]?.stringValue
                ?? raw["roster"]?["swarm_id"]?.stringValue
                ?? raw["id"]?.stringValue
            if let swid, !swid.isEmpty {
                await navigate(to: .swarm(peerId: "local", swarmId: swid))
                await refreshAll(refreshRemote: false)
            }
        } catch {
            if !(error is CancellationError) {
                lastError = error.localizedDescription
            }
        }
    }

    // MARK: - Command Palette Delegation to Rust UiModel

    public func updatePaletteQuery(_ query: String) {
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object([
                  "type": .string("update_palette_query"),
                  "query": .string(query),
              ])) else { return }
        pullDirtySections(update.dirty.union(.palette))
    }

    // MARK: - Attention Inbox Actions

    public func refreshInbox() async {
        do {
            let response = try await fetchInboxList()
            applyInboxListResponse(response)
            await feedRpcResultIntoUiModel(
                triggerEvent: .object(["type": .string("refresh_inbox")]),
                expectedMethod: "inbox.list",
                rawResult: try? JSONValue.from(response)
            )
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

    /// Single-Voice & fail-closed Discuss routing (`Upward Escalation Phase 1`, Bug #13):
    /// - Evaluates `Sealed` / `project_sealed=true` / unknown-project boundary FIRST, before
    ///   changing `selection` or touching Global CoS.
    /// - Routes directly to enabled & online `cos.<slug>` (Single-Voice).
    /// - Fails closed with a calm banner on `Sealed` / unknown projects (NEVER switches to
    ///   `.chiefOfStaff` and NEVER leaks card title/IDs/summary into Global CoS).
    /// - Prefills editable `composerDraft` without auto-sending.
    public func discussWithChiefOfStaff(item: InboxProjectionItem) async {
        let projectSlug = resolvedProjectSlug(for: item)
        let boundaries = projectBoundarySets
        let cos = projectSlug.flatMap { projectCos(for: $0) }

        let itemPeer = item.peerId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let isRemoteItem = itemPeer.map { !$0.isEmpty && isRemotePeer($0) } ?? false
        let hasSwarm = !(item.swarmId?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasScope = !(item.scopeId?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasUnverifiedScope = (projectSlug == nil) && (isRemoteItem || hasSwarm || hasScope)

        let decision = InboxNotificationPolicy.resolveDiscussRouting(
            projectSlug: projectSlug,
            isSealedHint: item.isSealedHint,
            knownStandardProjectSlugs: boundaries.standard,
            knownSealedProjectSlugs: boundaries.sealed,
            projectCos: cos,
            hasUnverifiedScope: hasUnverifiedScope,
            isPinnedNodeOnline: { peerId in
                if !isRemotePeer(peerId) { return true }
                return node(for: peerId)?.online ?? false
            },
            pinnedNodeLabel: { peerId in
                if let label = node(for: peerId)?.label, !label.isEmpty {
                    return label
                }
                return peerId
            }
        )

        switch decision {
        case .failClosed(let banner):
            // FAIL CLOSED: never switch to `.chiefOfStaff`, never open Global CoS, never prefill draft!
            inboxCardErrors[item.actionTargetId] = banner
            sessionError = banner
            return

        case .routeToProjectCos(let slug, let sessionId, let pinnedPeerId):
            let targetPeer = pinnedPeerId ?? localPeerId ?? "local"
            let cosTitle = "cos.\(slug)"
            inboxCardErrors[item.actionTargetId] = nil
            selection = .session(peerId: targetPeer, sessionId: sessionId, title: cosTitle)
            await openSession(peerId: targetPeer, sessionId: sessionId, title: cosTitle)
            guard sessionError == nil, activeSessionId == sessionId else { return }
            composerDraft = Self.formatDiscussBrief(for: item)
            return

        case .routeToGlobalCos:
            break
        }

        // Check Rust `UiModel` fail-closed guard BEFORE touching Global CoS if bridge is active.
        var rustDraft: String?
        if let uiModel {
            let prevToast = toastsView?.active?.message
            if let update = try? uiModel.dispatchUiEvent(.object([
                "type": .string("discuss_card_with_cos"),
                "card_id": .string(item.cardId ?? item.approvalId ?? item.id),
                "is_approval": .bool(item.isApproval),
            ])) {
                pullDirtySections(update.dirty.union([.composer, .toasts]))
                if let newToast = toastsView?.active?.message,
                   newToast != prevToast,
                   Self.isFailClosedPrivacyBanner(newToast) {
                    // Respect Rust UiModel fail-closed block — NEVER override with Swift fallback!
                    inboxCardErrors[item.actionTargetId] = newToast
                    sessionError = newToast
                    return
                }
                if let text = composerView?.text,
                   !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    rustDraft = text
                }
            }
        }

        selection = .chiefOfStaff
        await openChiefOfStaff()
        guard sessionError == nil,
              let chiefSessionId = userAgent?.sessionId,
              activeSessionId == chiefSessionId,
              !isRemotePeer(activeSessionPeerId ?? "local") else {
            return
        }

        if let rustDraft {
            composerDraft = rustDraft
            return
        }

        composerDraft = Self.formatDiscussBrief(for: item)
    }

    private static func isFailClosedPrivacyBanner(_ message: String) -> Bool {
        let lower = message.lowercased()
        return lower.contains("sealed")
            || lower.contains("privacy boundary")
            || lower.contains("cannot view")
            || lower.contains("offline")
            || lower.contains("session is currently unavailable")
    }

    private static func formatDiscussBrief(for item: InboxProjectionItem) -> String {
        var lines: [String] = [
            "Let's discuss this Attention Inbox item:",
            "- Title: \(item.displayTitle)",
            "- Tier: \(item.tier.displayTitle) (\(item.tier.rawValue))",
            "- Item ID: \(item.id)",
        ]
        if let cardId = item.cardId, !cardId.isEmpty { lines.append("- Card ID: \(cardId)") }
        if let approvalId = item.approvalId, !approvalId.isEmpty { lines.append("- Approval ID: \(approvalId)") }
        if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
            if let pid = item.peerId, !pid.isEmpty {
                lines.append("- Node: \(nodeLabel) (\(pid))")
            } else {
                lines.append("- Node: \(nodeLabel)")
            }
        } else if let pid = item.peerId, !pid.isEmpty {
            lines.append("- Node Peer ID: \(pid)")
        }
        if let swarmId = item.swarmId, !swarmId.isEmpty { lines.append("- Swarm: \(swarmId)") }
        if !item.summary.isEmpty {
            lines.append("")
            lines.append("Summary:")
            lines.append(item.summary)
        }
        return lines.joined(separator: "\n")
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
                let scope = EventScope.session(sessionId)
                let afterSeq = lastSeenSeqByScope[scope]
                _ = try? await transport.subscribe(scope: scope, afterSeq: afterSeq)
                await feedRpcResultIntoUiModel(
                    triggerEvent: .object([
                        "type": .string("open_session"),
                        "session_id": .string(sessionId),
                    ]),
                    expectedMethod: "session.open",
                    rawResult: try? JSONValue.from(resp)
                )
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
        guard !trimmed.isEmpty else { return }
        if activeSessionId == nil && selection == .chiefOfStaff {
            await launchChiefOfStaff(initialPrompt: trimmed)
            return
        }
        guard let sid = activeSessionId else { return }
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
            let scope = EventScope.swarm(swarmId)
            let afterSeq = lastSeenSeqByScope[scope]
            _ = try? await transport.subscribe(scope: scope, afterSeq: afterSeq)
        }
        if let uiModel {
            var ev: [String: JSONValue] = [
                "type": .string("open_swarm"),
                "swarm_id": .string(swarmId),
            ]
            if isRemotePeer(peerId) {
                ev["host_peer"] = .string(peerId)
            }
            if let update = try? uiModel.dispatchUiEvent(.object(ev)) {
                pullDirtySections(update.dirty.union([.agentsRoster, .board, .sidebarTree]))
                if !update.effects.isEmpty {
                    await executeUiEffects(update.effects)
                }
            } else {
                pullDirtySections([.agentsRoster, .board, .sidebarTree])
            }
        }
        await refreshActiveSwarm()
        if uiModel != nil {
            pullDirtySections([.agentsRoster, .sidebarTree])
        }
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
            if !(err is CancellationError) { firstError = firstError ?? err }
        }

        switch bRes {
        case .success(let messages):
            boardMessages = messages.sorted { lhs, rhs in
                if lhs.seq != rhs.seq { return lhs.seq < rhs.seq }
                return lhs.id < rhs.id
            }
        case .failure(let err):
            if !(err is CancellationError) { firstError = firstError ?? err }
        }

        boardError = firstError?.localizedDescription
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

    // MARK: - Live Event Handling (Node-Scoped + Sequence Dedupe + Hot-Patch Draining)

    /// Handle one inbound local-daemon `EventEnvelope` (deduplicated per scope, routed through
    /// Rust `UiModel`, and strictly node-scoped for `SwarmKey(hostPeer, swarmId)` — Bug #7 & #9).
    public func handleEvent(_ envelope: EventEnvelope) async {
        // Strict per-scope sequence deduplication (Bug #9).
        if envelope.seq > 0 {
            let prev = lastSeenSeqByScope[envelope.scope] ?? 0
            if envelope.seq <= prev {
                return
            }
            lastSeenSeqByScope[envelope.scope] = envelope.seq
        }

        // Feed into Rust UiModel for authoritative dirty tracking & zero-JSON hot-patch deltas.
        var didApplyHotPatch = false
        if let uiModel,
           let scopeVal = try? JSONValue.from(envelope.scope),
           let update = try? uiModel.applyWire(.object([
               "input": .string("server_frame"),
               "frame": .object([
                   "frame": .string("event"),
                   "seq": .uint(envelope.seq),
                   "scope": scopeVal,
                   "event": envelope.event,
               ]),
           ])) {
            didApplyHotPatch = drainAndApplyHotPatches(from: uiModel)
            pullDirtySections(update.dirty)
        }

        let event = envelope.event
        let type = envelope.eventType
        let isActiveSessionLocal = !isRemotePeer(activeSessionPeerId ?? "local")

        switch type {
        case "turn_started":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            streamingAssistantText = ""
            streamingThoughtText = ""
            liveBashOutputs = [:]
            sessionError = nil

        case "turn_text_delta":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            if !didApplyHotPatch, let delta = event["delta"]?.stringValue {
                streamingAssistantText += delta
            }

        case "thought_delta":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            if !didApplyHotPatch, let delta = event["delta"]?.stringValue {
                streamingThoughtText += delta
            }

        case "tool_started":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true
            if let callId = event["call"]?["id"]?.stringValue, liveBashOutputs[callId] == nil {
                liveBashOutputs[callId] = ""
            }

        case "bash_output_chunk":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            if let callId = event["call_id"]?.stringValue,
               let chunk = event["chunk"]?.stringValue {
                isSessionStreaming = true
                if !didApplyHotPatch {
                    liveBashOutputs[callId] = Self.appendCapped(liveBashOutputs[callId] ?? "", chunk: chunk)
                }
            }

        case "tool_completed":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = true

        case "turn_completed":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = false
            streamingAssistantText = ""
            streamingThoughtText = ""
            liveBashOutputs = [:]
            if let entryId = event["entry_id"]?.stringValue,
               !sessionEntries.contains(where: { $0.id == entryId }) {
                await reloadActiveSessionEntries()
            }

        case "turn_error":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            isSessionStreaming = false
            sessionError = event["message"]?.stringValue ?? "Turn failed"

        case "session_entry_appended":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            if let entryVal = event["entry"], let entry = try? entryVal.decode(SessionEntry.self) {
                if let idx = sessionEntries.firstIndex(where: { $0.id == entry.id }) {
                    sessionEntries[idx] = entry
                } else {
                    sessionEntries.append(entry)
                }
            }

        case "session_state_changed":
            guard isActiveSessionLocal, event["session_id"]?.stringValue == activeSessionId else { return }
            if let state = event["state"]?.stringValue {
                isSessionStreaming = Self.isStreamingSessionState(state.lowercased())
                activeSessionSummary = activeSessionSummary?.withState(state)
            }

        case "board_posted":
            // Bug #7 fix: strictly node-scoped SwarmKey(local, swarmId) — never leak local board
            // events into a same-named remote swarm!
            if let msgVal = event["message"], let message = try? msgVal.decode(BoardMessage.self) {
                let isActiveSwarmLocal = !isRemotePeer(activeSwarmPeerId ?? "local")
                if isActiveSwarmLocal && message.swarmId == activeSwarmId {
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
                    Task { [weak self] in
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

    // MARK: - Rust UiModel Callback & Section Synchronization

    private func handleAttachedUiModelCallback(dirty: DirtySections, effects: [UiEffectDTO]) {
        if let uiModel {
            drainAndApplyHotPatches(from: uiModel)
        }
        pendingDirtyMask.formUnion(dirty)
        if flushTask == nil {
            // 16ms 60fps coalesced MainActor flush for sectional JSON pulls.
            flushTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 16_000_000)
                guard let self else { return }
                let mask = self.pendingDirtyMask
                self.pendingDirtyMask = .none
                self.flushTask = nil
                self.pullDirtySections(mask)
            }
        }
        if !effects.isEmpty {
            Task { @MainActor [weak self] in
                await self?.executeUiEffects(effects)
            }
        }
    }

    @discardableResult
    private func drainAndApplyHotPatches(from uiModel: UiModelFFIBridge) -> Bool {
        let patches = uiModel.drainHotPatches()
        guard !patches.isEmpty else { return false }
        for patch in patches {
            switch patch.kind {
            case .assistantText:
                isSessionStreaming = true
                streamingAssistantText += patch.chunk
            case .assistantThought:
                isSessionStreaming = true
                streamingThoughtText += patch.chunk
            case .bashStdout, .bashStderr:
                isSessionStreaming = true
                liveBashOutputs[patch.targetId] = Self.appendCapped(
                    liveBashOutputs[patch.targetId] ?? "",
                    chunk: patch.chunk
                )
            case .resetDraft:
                streamingAssistantText = ""
                streamingThoughtText = ""
            case .iuiPatch:
                // Rendered IUI trees are pulled authoritatively via `DirtySections.iui` (`readIui()`).
                isSessionStreaming = true
            }
        }
        return true
    }

    private func pullDirtySections(_ mask: DirtySections) {
        guard let uiModel, !mask.isEmpty else { return }
        if mask.contains(.shellChrome), let v = try? uiModel.readShellChrome() {
            shellChrome = v
        }
        if mask.contains(.sidebarTree), let v = try? uiModel.readSidebarTree() {
            sidebarTree = v
            if let ua = v.userAgent { userAgent = ua }
        }
        if mask.contains(.inbox), let v = try? uiModel.readInbox() {
            inboxView = v
            inboxCounts = v.counts
            inboxRemoteNodes = v.remoteNodes
            for (k, err) in v.cardErrors {
                inboxCardErrors[k] = err
            }
        }
        if mask.contains(.conversationHeader), let v = try? uiModel.readConversationHeader() {
            conversationHeader = v
        }
        if mask.contains(.transcriptFull), let v = try? uiModel.readTranscript() {
            transcriptSnapshot = v
            if v.sessionId == activeSessionId {
                let projected = Self.projectSessionEntries(from: v)
                if !projected.isEmpty {
                    sessionEntries = projected
                }
            }
        }
        if mask.contains(.streamingTail), let v = try? uiModel.readStreamingTail() {
            streamingTail = v
            if v.sessionId == activeSessionId {
                isSessionStreaming = v.streaming
                if let turn = v.turn {
                    streamingAssistantText = turn.text
                    streamingThoughtText = turn.thought?.text ?? ""
                } else {
                    streamingAssistantText = ""
                    streamingThoughtText = ""
                    liveBashOutputs = [:]
                }
            }
        }
        if mask.contains(.composer), let v = try? uiModel.readComposer() {
            composerView = v
            if v.textVersion != lastComposerTextVersion {
                lastComposerTextVersion = v.textVersion
                composerDraft = v.text
            }
        }
        if mask.contains(.board), let v = try? uiModel.readBoard() {
            boardView = v
            let activeHostPeer: String? = activeSwarmPeerId.flatMap { isRemotePeer($0) ? $0 : nil }
            if v.swarmKey?.swarmId == activeSwarmId && v.swarmKey?.hostPeer == activeHostPeer {
                boardMessages = v.messages.sorted { lhs, rhs in
                    if lhs.seq != rhs.seq { return lhs.seq < rhs.seq }
                    return lhs.id < rhs.id
                }
            }
        }
        if mask.contains(.agentsRoster), let v = try? uiModel.readAgentsRoster() {
            agentsRoster = v
        }
        if mask.contains(.palette), let v = try? uiModel.readPalette() {
            paletteView = v
        }
        if mask.contains(.diagnostics), let v = try? uiModel.readDiagnostics() {
            diagnosticsView = v
        }
        if mask.contains(.voiceBar), let v = try? uiModel.readVoiceBar() {
            voiceBar = v
        }
        if mask.contains(.fileDrawer), let v = try? uiModel.readFileDrawer() {
            fileDrawer = v
        }
        if mask.contains(.toasts), let v = try? uiModel.readToasts() {
            toastsView = v
        }
        if mask.contains(.iui), let v = try? uiModel.readIui() {
            iuiView = v
        }
        if mask.contains(.onboarding), let v = try? uiModel.readOnboarding() {
            onboardingView = v
        }
    }

    private func executeUiEffects(_ effects: [UiEffectDTO], depth: Int = 0) async {
        guard depth < 6 else { return }
        for effect in effects {
            switch effect.effect {
            case "copy_to_clipboard":
                if let text = effect.text {
                    PlatformClipboard.copy(text)
                }
            case "subscribe_events":
                if let scope = effect.scope, effect.targetPeer == nil {
                    let afterSeq = (effect.afterSeq ?? 0) > 0 ? effect.afterSeq : nil
                    _ = try? await transport.subscribe(scope: scope, afterSeq: afterSeq)
                }
            case "rpc_call":
                guard let reqId = effect.id, let method = effect.method else { continue }
                let params = effect.params ?? .object([:])
                let timeoutSec = Double(effect.timeoutMs ?? 15_000) / 1000.0
                do {
                    let result: JSONValue
                    if let targetPeer = effect.targetPeer {
                        result = try await callPeer(peerId: targetPeer, method: method, params: params, timeoutSeconds: timeoutSec)
                    } else {
                        result = try await transport.call(method: method, params: params, timeoutSeconds: timeoutSec)
                    }
                    if method == "session.open",
                       let resp = try? result.decode(SessionOpenResponse.self),
                       let sid = resp.session?.sessionId ?? params["session_id"]?.stringValue
                    {
                        activeSessionPeerId = effect.targetPeer ?? "local"
                        activeSessionId = sid
                        activeSessionSummary = resp.session
                        sessionEntries = resp.displayEntries
                    } else if method == "user_agent.init",
                              let resp = try? result.decode(UserAgentStatusResponse.self),
                              let ua = resp.userAgent
                    {
                        userAgent = ua
                        if !ua.sessionId.isEmpty {
                            activeSessionPeerId = "local"
                            activeSessionId = ua.sessionId
                        }
                    } else if method == "project.create" {
                        if let pResp = try? await transport.callDecoded(ProjectListResponse.self, method: "project.list") {
                            localProjects = pResp.projects
                        }
                    }
                    if let uiModel,
                       let upd = try? uiModel.applyWire(.object([
                           "input": .string("server_frame"),
                           "frame": .object([
                               "frame": .string("response"),
                               "id": .uint(reqId),
                               "result": result,
                           ]),
                       ])) {
                        pullDirtySections(upd.dirty)
                        if !upd.effects.isEmpty {
                            await executeUiEffects(upd.effects, depth: depth + 1)
                        }
                    }
                } catch {
                    if let uiModel,
                       let upd = try? uiModel.applyWire(.object([
                           "input": .string("rpc_transport_error"),
                           "id": .uint(reqId),
                           "code": .int(-32000),
                           "message": .string(error.localizedDescription),
                       ])) {
                        pullDirtySections(upd.dirty)
                    }
                }
            default:
                break
            }
        }
    }

    // MARK: - Typed IUI & Onboarding Intents (ADR 0025, ADR 0026)

    public var iuiInteractionCallbacks: IuiInteractionCallbacks {
        IuiInteractionCallbacks(
            onSetState: { [weak self] blockId, key, value in
                guard let self else { return }
                Task { await self.dispatchIuiSetState(blockId: blockId, key: key, value: value) }
            },
            onDispatchEvent: { [weak self] blockId, handlerName, arg in
                guard let self else { return }
                Task { await self.dispatchIuiEvent(blockId: blockId, handlerName: handlerName, arg: arg) }
            },
            onSetHtmlSandboxOptIn: { [weak self] blockId, optedIn in
                guard let self else { return }
                Task { await self.dispatchIuiSetHtmlSandboxOptIn(blockId: blockId, optedIn: optedIn) }
            },
            onOpenFile: { [weak self] path, line in
                guard let self else { return }
                Task { await self.openArtifactSource(path: path, lineAnchor: line) }
            }
        )
    }

    public var onboardingCallbacks: OnboardingCallbacks {
        OnboardingCallbacks(
            onReconnect: { [weak self] in
                guard let self else { return }
                Task { await self.reconnectDaemon() }
            },
            onOpenPairDevice: {},
            onConfigureProvider: { [weak self] geminiKey, openaiKey, defaultModel in
                guard let self else { return }
                Task {
                    await self.configureProviderKeys(
                        geminiApiKey: geminiKey,
                        openaiApiKey: openaiKey,
                        defaultModel: defaultModel
                    )
                }
            },
            onReloadDaemonConfig: { [weak self] in
                guard let self else { return }
                Task { await self.reloadDaemonConfig() }
            },
            onRegisterFirstProject: { [weak self] slug, repoPath, title in
                guard let self else { return }
                Task { await self.registerFirstProject(slug: slug, repoPath: repoPath, title: title) }
            },
            onStartMobilePairingV3: { [weak self] label in
                guard let self else { return }
                Task { await self.startMobilePairingV3(label: label, includeQrSvg: true, includeQrUtf8: false) }
            },
            onPollMobilePairingV3: { [weak self] sessionId in
                guard let self else { return }
                Task { await self.pollMobilePairingV3(sessionId: sessionId) }
            },
            onCancelMobilePairingV3: { [weak self] sessionId in
                guard let self else { return }
                Task { await self.cancelMobilePairingV3(sessionId: sessionId) }
            },
            onLaunchChiefOfStaff: { [weak self] initialPrompt in
                guard let self else { return }
                Task { await self.launchChiefOfStaff(initialPrompt: initialPrompt) }
            },
            onDismissOnboarding: { [weak self] in
                guard let self else { return }
                self.dismissOnboarding()
            }
        )
    }

    public func iuiBlocks(forMessageId messageId: String) -> [IuiBlockViewDTO] {
        guard let view = iuiView else { return [] }
        return view.blocks.filter { !$0.streaming && $0.messageId == messageId }
    }

    public var streamingIuiBlocks: [IuiBlockViewDTO] {
        guard let view = iuiView else { return [] }
        return view.blocks.filter(\.streaming)
    }

    public func dispatchTypedIntent(_ intent: JSONValue) async {
        guard let uiModel, let upd = try? uiModel.dispatchIntent(intent) else { return }
        pullDirtySections(upd.dirty)
        if !upd.effects.isEmpty {
            await executeUiEffects(upd.effects)
        }
    }

    public func dispatchIuiSetState(blockId: String, key: String, value: JSONValue) async {
        await dispatchTypedIntent(.object([
            "intent": .string("iui_set_state"),
            "block_id": .string(blockId),
            "key": .string(key),
            "value": value,
        ]))
    }

    public func dispatchIuiEvent(blockId: String, handlerName: String, arg: JSONValue? = nil) async {
        var obj: [String: JSONValue] = [
            "intent": .string("iui_dispatch_event"),
            "block_id": .string(blockId),
            "handler_name": .string(handlerName),
        ]
        if let arg { obj["arg"] = arg }
        await dispatchTypedIntent(.object(obj))
    }

    public func dispatchIuiSetHtmlSandboxOptIn(blockId: String, optedIn: Bool) async {
        await dispatchTypedIntent(.object([
            "intent": .string("iui_set_html_sandbox_opt_in"),
            "block_id": .string(blockId),
            "opted_in": .bool(optedIn),
        ]))
    }

    public func openArtifactSource(path: String, project: String? = nil, lineAnchor: Int? = nil) async {
        var source: [String: JSONValue] = [
            "kind": .string("workspace_file"),
            "path": .string(path),
        ]
        if let project, !project.isEmpty { source["project"] = .string(project) }
        if let lineAnchor, lineAnchor > 0 { source["line_anchor"] = .uint(UInt64(lineAnchor)) }
        await dispatchTypedIntent(.object([
            "intent": .string("open_artifact_source"),
            "source": .object(source),
        ]))
    }

    public func configureProviderKeys(
        geminiApiKey: String?,
        openaiApiKey: String?,
        defaultModel: String?
    ) async {
        var obj: [String: JSONValue] = ["intent": .string("configure_provider_keys")]
        if let g = geminiApiKey, !g.isEmpty { obj["gemini_api_key"] = .string(g) }
        if let o = openaiApiKey, !o.isEmpty { obj["openai_api_key"] = .string(o) }
        if let m = defaultModel, !m.isEmpty { obj["default_model"] = .string(m) }
        await dispatchTypedIntent(.object(obj))
    }

    public func reloadDaemonConfig() async {
        await dispatchTypedIntent(.object(["intent": .string("reload_daemon_config")]))
    }

    public func registerFirstProject(slug: String, repoPath: String, title: String? = nil) async {
        var obj: [String: JSONValue] = [
            "intent": .string("register_first_project"),
            "slug": .string(slug),
            "repo_path": .string(repoPath),
        ]
        if let title, !title.isEmpty { obj["title"] = .string(title) }
        await dispatchTypedIntent(.object(obj))
    }

    public func startMobilePairingV3(
        label: String? = nil,
        includeQrSvg: Bool = true,
        includeQrUtf8: Bool = false
    ) async {
        var obj: [String: JSONValue] = [
            "intent": .string("start_mobile_pairing_v3"),
            "include_qr_svg": .bool(includeQrSvg),
            "include_qr_utf8": .bool(includeQrUtf8),
        ]
        if let label, !label.isEmpty { obj["label"] = .string(label) }
        await dispatchTypedIntent(.object(obj))
    }

    public func pollMobilePairingV3(sessionId: String) async {
        await dispatchTypedIntent(.object([
            "intent": .string("poll_mobile_pairing_v3"),
            "session_id": .string(sessionId),
        ]))
    }

    public func cancelMobilePairingV3(sessionId: String) async {
        await dispatchTypedIntent(.object([
            "intent": .string("cancel_mobile_pairing_v3"),
            "session_id": .string(sessionId),
        ]))
    }

    public func launchChiefOfStaff(initialPrompt: String? = nil) async {
        selection = .chiefOfStaff
        var obj: [String: JSONValue] = ["intent": .string("launch_chief_of_staff")]
        if let prompt = initialPrompt?.trimmingCharacters(in: .whitespacesAndNewlines), !prompt.isEmpty {
            obj["initial_prompt"] = .string(prompt)
        }
        await dispatchTypedIntent(.object(obj))
        if activeSessionId == nil {
            await openChiefOfStaff()
            if let prompt = initialPrompt?.trimmingCharacters(in: .whitespacesAndNewlines),
               !prompt.isEmpty,
               activeSessionId != nil
            {
                await sendPrompt(text: prompt)
            }
        }
    }

    public func dismissOnboarding() {
        guard let uiModel,
              let upd = try? uiModel.dispatchIntent(.object(["intent": .string("dismiss_onboarding")]))
        else { return }
        pullDirtySections(upd.dirty)
    }

    public func reopenOnboarding() {
        guard let uiModel,
              let upd = try? uiModel.dispatchIntent(.object(["intent": .string("reopen_onboarding")]))
        else { return }
        pullDirtySections(upd.dirty)
    }

    public func reconnectDaemon() async {
        if connectionState.isConnected {
            await refreshAll(refreshRemote: true)
            return
        }
        do {
            try await transport.connect()
            lastConnectionWasConnected = true
            syncConnectionStatusToUiModel(connectionState)
            await bootstrapViaUiModel()
        } catch {
            if !(error is CancellationError) {
                lastError = error.localizedDescription
            }
            syncConnectionStatusToUiModel(.failed(error.localizedDescription))
        }
    }

    private func syncInboxFilterToUiModel(_ tab: InboxFilterTab) {
        guard let uiModel,
              let update = try? uiModel.dispatchUiEvent(.object([
                  "type": .string("set_inbox_filter"),
                  "filter": .string(tab.rustFilterName),
              ])) else { return }
        pullDirtySections(update.dirty.union(.inbox))
    }

    private func feedRpcResultIntoUiModel(
        triggerEvent: JSONValue,
        expectedMethod: String,
        rawResult: JSONValue?
    ) async {
        guard let uiModel, let rawResult,
              let update = try? uiModel.dispatchUiEvent(triggerEvent),
              let matching = update.effects.first(where: { $0.effect == "rpc_call" && $0.method == expectedMethod }),
              let reqId = matching.id
        else { return }
        if let applied = try? uiModel.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(reqId),
                "result": rawResult,
            ]),
        ])) {
            pullDirtySections(applied.dirty)
        }
    }

    private func syncBootstrapDataIntoUiModel(
        daemonInfo: DaemonInfo?,
        gateway: MeshGatewaySnapshot?,
        meshList: MeshListResponse?,
        inbox: InboxListResponse?,
        projects: ProjectListResponse?,
        userAgent: UserAgentStatusResponse?
    ) async {
        guard let uiModel, let boot = try? uiModel.bootstrap() else { return }
        let reqIdByMethod: [String: UInt64] = Dictionary(
            boot.effects.compactMap { eff -> (String, UInt64)? in
                guard eff.effect == "rpc_call", let m = eff.method, let id = eff.id else { return nil }
                return (m, id)
            },
            uniquingKeysWith: { first, _ in first }
        )

        var frames: [JSONValue] = []
        // Ensure `connection_changed: connected` always precedes bootstrap snapshots so a configured
        // Mac (e.g. gcloud ADC with `model_configured: true`) transitions straight to
        // `onboardingComplete == true` / `visible == false` without flashing Stage 0.
        if connectionState.isConnected || daemonInfo != nil || gateway != nil || projects != nil || userAgent != nil {
            frames.append(.object([
                "input": .string("connection_changed"),
                "status": .object(["state": .string("connected")]),
            ]))
        }

        func enqueue(_ method: String, _ val: JSONValue?) {
            guard let val, let reqId = reqIdByMethod[method] else { return }
            frames.append(.object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("response"),
                    "id": .uint(reqId),
                    "result": val,
                ]),
            ]))
        }

        // Feed daemon.info, project.list, user_agent.status, and mesh.list alongside
        // mesh.gateway.snapshot so OnboardingView, SidebarTreeView, and DiagnosticsView
        // observe complete readiness and peer-revocation state atomically.
        if let daemonInfo { enqueue("daemon.info", try? JSONValue.from(daemonInfo)) }
        if let projects { enqueue("project.list", try? JSONValue.from(projects)) }
        if let userAgent { enqueue("user_agent.status", try? JSONValue.from(userAgent)) }
        if let meshList { enqueue("mesh.list", try? JSONValue.from(meshList)) }
        if let gateway { enqueue("mesh.gateway.snapshot", try? JSONValue.from(gateway)) }
        if let inbox { enqueue("inbox.list", try? JSONValue.from(inbox)) }

        if !frames.isEmpty {
            _ = try? uiModel.applyWireBatch(frames)
            if gateway != nil || projects != nil || userAgent != nil {
                hasHydratedUiModelSidebar = true
            }
        }
        pullDirtySections([
            .shellChrome,
            .sidebarTree,
            .inbox,
            .diagnostics,
            .conversationHeader,
            .board,
            .agentsRoster,
            .iui,
            .onboarding,
        ])
    }

    /// Project Rust `UiModel`'s canonical `TranscriptSnapshotDTO` into `SessionEntry` rows so
    /// `ChatView` stays live under `RustLocalDaemonTransport` without 20s polling.
    private static func projectSessionEntries(from snapshot: TranscriptSnapshotDTO) -> [SessionEntry] {
        var entries: [SessionEntry] = []
        entries.reserveCapacity(snapshot.items.count)
        for (idx, item) in snapshot.items.enumerated() {
            switch item {
            case .userMessage(let id, let text, let mode):
                entries.append(SessionEntry(
                    id: id ?? "u-\(idx)",
                    tsMs: 0,
                    kind: EntryKindPayload(type: "user_message", text: text, mode: mode)
                ))
            case .assistantTurn(let turn):
                if turn.streaming { continue }
                var parts: [AssistantPart] = []
                if let thought = turn.thought?.text, !thought.isEmpty {
                    parts.append(AssistantPart(kind: "thought", text: thought))
                }
                if !turn.text.isEmpty {
                    parts.append(AssistantPart(kind: "text", text: turn.text))
                }
                entries.append(SessionEntry(
                    id: turn.id ?? "a-\(idx)",
                    tsMs: 0,
                    kind: EntryKindPayload(
                        type: "assistant_turn",
                        parts: parts,
                        usage: turn.usage,
                        finishReason: turn.finishReason
                    )
                ))
            case .bashBlock(let block):
                let combinedOutput = block.stderr.isEmpty
                    ? block.stdout
                    : (block.stdout.isEmpty ? block.stderr : "\(block.stdout)\n\(block.stderr)")
                entries.append(SessionEntry(
                    id: "tool-\(block.callId)",
                    tsMs: 0,
                    kind: EntryKindPayload(
                        type: "tool_result",
                        callId: block.callId,
                        tool: "bash",
                        output: combinedOutput.isEmpty ? block.outputSummary : combinedOutput,
                        exitCode: block.exitCode,
                        isError: block.isError,
                        skipped: block.skipped
                    )
                ))
            case .systemNotice(let id, let kind, let source, let body):
                entries.append(SessionEntry(
                    id: id ?? "notice-\(idx)",
                    tsMs: 0,
                    kind: EntryKindPayload(type: "system_notice", kind: kind, source: source, body: body)
                ))
            case .compaction(let id, let summary, _):
                entries.append(SessionEntry(
                    id: id ?? "compact-\(idx)",
                    tsMs: 0,
                    kind: EntryKindPayload(type: "compaction", summary: summary)
                ))
            case .cancelled(let id, let reason):
                entries.append(SessionEntry(
                    id: id ?? "cancel-\(idx)",
                    tsMs: 0,
                    kind: EntryKindPayload(type: "cancelled", reason: reason)
                ))
            case .branchSummary, .modelChange, .imageAttachment, .turnError, .unknown:
                break
            }
        }
        return entries
    }

    // MARK: - Reconnect Recovery (Bugs #9 & #10: Single Watermarked Catch-Up + #242 Busy Reload)

    private func syncConnectionStatusToUiModel(_ state: ConnectionState) {
        guard let uiModel else { return }
        let statusObj: JSONValue
        switch state {
        case .connected:
            statusObj = .object(["state": .string("connected")])
        case .connecting:
            statusObj = .object(["state": .string("connecting")])
        case .reconnecting(let attempt, _, _):
            statusObj = .object([
                "state": .string("reconnecting"),
                "attempt": .uint(UInt64(max(0, attempt))),
            ])
        case .failed(let message):
            statusObj = .object([
                "state": .string("disconnected"),
                "reason": .string(message),
            ])
        case .disconnected:
            statusObj = .object([
                "state": .string("disconnected"),
                "reason": .string(lastError ?? "daemon offline"),
            ])
        }
        if let upd = try? uiModel.applyWire(.object([
            "input": .string("connection_changed"),
            "status": statusObj,
        ])) {
            pullDirtySections(upd.dirty.union(.onboarding))
        }
    }

    private func handleConnectionStateChange(_ state: ConnectionState) async {
        connectionState = state
        syncConnectionStatusToUiModel(state)
        if state.isConnected {
            let shouldRecover = !isRunningInitialStart && !lastConnectionWasConnected
            lastConnectionWasConnected = true
            if shouldRecover {
                // Bug #9 & #10: Drive reconnect strictly through Rust `UiModel.ReconnectCatchUp`
                // (watermark-resumed single subscription + #242 busy session reload), never double-subscribing.
                var subscribedScopes = Set<EventScope>()
                if let uiModel,
                   let update = try? uiModel.dispatchIntent(.object(["intent": .string("reconnect_catch_up")])) {
                    pullDirtySections(update.dirty)
                    for eff in update.effects where eff.effect == "subscribe_events" && eff.targetPeer == nil {
                        if let scope = eff.scope {
                            subscribedScopes.insert(scope)
                        }
                    }
                    await executeUiEffects(update.effects)
                }
                if !subscribedScopes.contains(.global) {
                    _ = try? await transport.subscribe(scope: .global, afterSeq: lastSeenSeqByScope[.global])
                }
                if let sid = activeSessionId, !isRemotePeer(activeSessionPeerId ?? "local") {
                    let scope = EventScope.session(sid)
                    if !subscribedScopes.contains(scope) {
                        _ = try? await transport.subscribe(scope: scope, afterSeq: lastSeenSeqByScope[scope])
                    }
                }
                if let swid = activeSwarmId, !isRemotePeer(activeSwarmPeerId ?? "local") {
                    let scope = EventScope.swarm(swid)
                    if !subscribedScopes.contains(scope) {
                        _ = try? await transport.subscribe(scope: scope, afterSeq: lastSeenSeqByScope[scope])
                    }
                }
                // #242 busy session reload: if a session turn was streaming when connection dropped,
                // reload `session.open` so stale spinners never persist across reconnect.
                if isSessionStreaming && activeSessionId != nil {
                    await reloadActiveSessionEntries()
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

    // MARK: - Private RPC Helpers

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
        inboxRemoteNodes = response.remoteNodes ?? []

        // Bug #3 fix: preserve daemon / Rust L0 `cmp_inbox_projection_items` order verbatim!
        // Never re-sort in Swift.
        let orderedItems = response.projection?.items ?? []
        inboxItems = orderedItems
        inboxCounts = response.projection?.counts ?? InboxTierCounts.compute(from: orderedItems)

        let boundaries = projectBoundarySets
        let notifiableItems = orderedItems.filter { item in
            InboxNotificationPolicy.buildLocalNotification(
                for: item,
                knownStandardProjectSlugs: boundaries.standard,
                knownSealedProjectSlugs: boundaries.sealed
            ) != nil
        }
        if !hasCompletedInitialInboxLoad {
            hasCompletedInitialInboxLoad = true
            seenUrgentInboxIds.formUnion(notifiableItems.map(\.notificationDedupKey))
        } else {
            var newlyArrived: [InboxProjectionItem] = []
            for item in notifiableItems {
                let key = item.notificationDedupKey
                if seenUrgentInboxIds.insert(key).inserted {
                    newlyArrived.append(item)
                }
            }
            if !newlyArrived.isEmpty {
                onNewUrgentInboxItems?(newlyArrived)
            }
        }
    }

    private func remotePeerId(for item: InboxProjectionItem) -> String? {
        guard let pid = item.peerId, !pid.isEmpty, isRemotePeer(pid) else { return nil }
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
        let response = try await transport.call(
            method: "mesh.gateway.proxy",
            params: .object([
                "peer_id": .string(peerId),
                "method": .string(method),
                "params": params,
            ]),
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
        let raw = try await callPeer(peerId: peerId, method: method, params: params, timeoutSeconds: timeoutSeconds)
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
            if let state = summary.state?.lowercased() {
                isSessionStreaming = Self.isStreamingSessionState(state)
            }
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

    // MARK: - Cold-Boot Fallback Projections (Used ONLY when Rust `sidebarTree` / `agentsRoster` is nil)

    private func synthesizeFallbackSidebarTree() -> SidebarTreeViewDTO {
        let trimmedQuery = sidebarSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let hasQuery = !trimmedQuery.isEmpty

        let knownProjects = projects
        let projectBySlug = Dictionary(
            knownProjects.map { ($0.slug, $0) },
            uniquingKeysWith: { first, _ in first }
        )

        // Build all swarm nodes from meshNodes
        var swarmsByProject: [String: [SidebarSwarmNodeDTO]] = [:]
        var standaloneSwarmsAll: [SidebarSwarmNodeDTO] = []

        for pair in allSwarms {
            let node = pair.node
            let swarm = pair.swarm
            let hostPeer: String? = node.isLocal ? nil : node.peerId
            let swarmNode = buildFallbackSwarmNode(
                swarm: swarm,
                hostPeer: hostPeer,
                hostLabel: node.isLocal ? nil : node.label,
                query: trimmedQuery
            )
            let matchedSlug: String? = {
                if let p = swarm.project, !p.isEmpty, projectBySlug[p] != nil {
                    return p
                }
                if let repo = swarm.baseRepoPath, !repo.isEmpty,
                   let found = knownProjects.first(where: { $0.repoPath == repo })
                {
                    return found.slug
                }
                return swarm.project.flatMap { $0.isEmpty ? nil : $0 }
            }()

            if let slug = matchedSlug, projectBySlug[slug] != nil {
                swarmsByProject[slug, default: []].append(swarmNode)
            } else {
                standaloneSwarmsAll.append(swarmNode)
            }
        }

        // Collect direct sessions grouped by project vs solo
        var sessionsByProject: [String: [WebSessionSummaryDTO]] = [:]
        var soloSessionsAll: [WebSessionSummaryDTO] = []
        let uaSessionId = userAgent?.sessionId

        for node in meshNodes {
            let hostPeer: String? = node.isLocal ? nil : node.peerId
            for session in node.sessions {
                if let ua = uaSessionId, !ua.isEmpty, session.sessionId == ua { continue }
                if let sw = session.swarmId, !sw.isEmpty { continue }
                let dto = WebSessionSummaryDTO(
                    sessionId: session.sessionId,
                    title: session.title,
                    workspacePath: session.workspacePath ?? "",
                    state: session.state ?? "idle",
                    model: session.model,
                    swarmId: session.swarmId,
                    agentName: session.agentName,
                    projectKey: session.projectKey,
                    hostPeer: hostPeer
                )
                let matchedSlug: String? = {
                    if let key = session.projectKey, !key.isEmpty, projectBySlug[key] != nil {
                        return key
                    }
                    if let ws = session.workspacePath, !ws.isEmpty,
                       let found = knownProjects.first(where: { $0.repoPath == ws })
                    {
                        return found.slug
                    }
                    return nil
                }()
                if let slug = matchedSlug {
                    sessionsByProject[slug, default: []].append(dto)
                } else {
                    soloSessionsAll.append(dto)
                }
            }
        }

        // Build project groups
        var allProjectGroups: [SidebarProjectGroupDTO] = []
        for project in knownProjects {
            let allSwarmsForProj = swarmsByProject[project.slug] ?? []
            let activeSwarms = allSwarmsForProj.filter(\.isActive)
            let idleSwarms = allSwarmsForProj.filter { !$0.isActive }
            let projSessions = sessionsByProject[project.slug] ?? []
            let activeSessionCount = projSessions.filter { Self.isStreamingSessionState($0.state.lowercased()) }.count
            let activeAgentCount = allSwarmsForProj.reduce(0) { $0 + $1.activeMemberCount }
            let totalAgentCount = allSwarmsForProj.reduce(0) { $0 + $1.totalMemberCount }
            let isIdle = activeAgentCount == 0 && activeSessionCount == 0 && activeSwarms.isEmpty

            if hasQuery {
                let projectMatches = project.slug.lowercased().contains(trimmedQuery)
                    || project.displayTitle.lowercased().contains(trimmedQuery)
                    || project.repoPath.lowercased().contains(trimmedQuery)
                let matchingSwarms = allSwarmsForProj.filter { sw in
                    sw.title.lowercased().contains(trimmedQuery)
                        || sw.swarmId.lowercased().contains(trimmedQuery)
                        || sw.visibleRows.contains(where: { $0.name.lowercased().contains(trimmedQuery) })
                }
                let matchingSessions = projSessions.filter { s in
                    (s.title ?? s.sessionId).lowercased().contains(trimmedQuery)
                }
                if !projectMatches && matchingSwarms.isEmpty && matchingSessions.isEmpty {
                    continue
                }
            }

            let toggled = fallbackToggledProjectSlugs.contains(project.slug)
            let collapsed = hasQuery ? false : (isIdle ? !toggled : toggled)
            let showIdleSwarms = hasQuery || fallbackShowIdleSwarmProjectSlugs.contains(project.slug)
            let hostingNodes = meshNodes.filter { $0.projects.contains(where: { $0.slug == project.slug }) }
            let isRemoteOnly = !hostingNodes.isEmpty && hostingNodes.allSatisfy { !$0.isLocal }
            let hostLabel = isRemoteOnly ? hostingNodes.first?.label : nil

            let group = SidebarProjectGroupDTO(
                slug: project.slug,
                name: project.displayTitle,
                isRemoteOnly: isRemoteOnly,
                swarms: allSwarmsForProj,
                crossNodeBudget: budgets.first(where: { $0.project == project.slug }),
                repoPath: project.repoPath,
                hostLabel: hostLabel,
                sessions: projSessions,
                activeSwarms: activeSwarms,
                idleSwarms: idleSwarms,
                activeAgentCount: activeAgentCount,
                totalAgentCount: totalAgentCount,
                activeSwarmCount: activeSwarms.count,
                idleSwarmCount: idleSwarms.count,
                activeSessionCount: activeSessionCount,
                isIdle: isIdle,
                collapsed: collapsed,
                showIdleSwarms: showIdleSwarms
            )
            allProjectGroups.append(group)
        }

        let activeProjects = allProjectGroups.filter { !$0.isIdle }
        let idleProjects = allProjectGroups.filter(\.isIdle)
        let standaloneActive = standaloneSwarmsAll.filter(\.isActive)
        let standaloneIdle = standaloneSwarmsAll.filter { !$0.isActive }
        let filteredSolo = hasQuery
            ? soloSessionsAll.filter { ($0.title ?? $0.sessionId).lowercased().contains(trimmedQuery) }
            : soloSessionsAll

        let onlineCount = meshNodes.filter(\.online).count
        let totalActiveAgents = allProjectGroups.reduce(0) { $0 + $1.activeAgentCount }
            + standaloneSwarmsAll.reduce(0) { $0 + $1.activeMemberCount }

        let cosActive: Bool = {
            guard isSessionStreaming else { return false }
            if selection == .chiefOfStaff { return true }
            if let ua = uaSessionId, !ua.isEmpty { return activeSessionId == ua }
            return false
        }()

        return SidebarTreeViewDTO(
            userAgent: userAgent,
            projects: allProjectGroups,
            standaloneSwarms: standaloneSwarmsAll,
            soloSessions: filteredSolo,
            reflectionSessions: [],
            showReflections: false,
            activeAgentsCount: totalActiveAgents,
            inboxBadgeCount: unreadInboxCount,
            meshNodesOnline: onlineCount,
            meshNodesTotal: meshNodes.count,
            activeProjects: activeProjects,
            idleProjects: idleProjects,
            idleProjectsCount: idleProjects.count,
            showIdleProjects: hasQuery || fallbackFilterMode == .all || fallbackShowIdleProjects,
            filterMode: fallbackFilterMode,
            sidebarQuery: sidebarSearchText,
            chiefOfStaffActive: cosActive,
            standaloneActiveSwarms: standaloneActive,
            standaloneIdleSwarms: standaloneIdle
        )
    }

    private func buildFallbackSwarmNode(
        swarm: SwarmRoster,
        hostPeer: String?,
        hostLabel: String?,
        query: String
    ) -> SidebarSwarmNodeDTO {
        let keyStr = "\(hostPeer ?? "local"):\(swarm.swarmId)"
        let showRetired = fallbackShowRetiredSwarmKeys.contains(keyStr)
        let (rows, working, waiting, stopped, killed, hiddenRetired) = buildFallbackTreeRows(
            swarm: swarm,
            hostPeer: hostPeer,
            showRetired: showRetired,
            query: query,
            statusFilter: "all"
        )
        let activeCount = swarm.activeMemberCount
        let isActive = activeCount > 0
        let toggled = fallbackToggledSwarmKeys.contains(keyStr)
        let collapsed = !query.isEmpty ? false : (isActive ? toggled : !toggled)

        return SidebarSwarmNodeDTO(
            key: SwarmKeyDTO(hostPeer: hostPeer, swarmId: swarm.swarmId),
            swarmId: swarm.swarmId,
            hostPeer: hostPeer,
            hostLabel: hostLabel,
            title: swarm.title.isEmpty ? swarm.swarmId : swarm.title,
            project: swarm.project,
            activeMemberCount: activeCount,
            totalMemberCount: swarm.members.count,
            unreadMentions: 0,
            collapsed: collapsed,
            showRetiredWorkers: showRetired,
            visibleRows: rows,
            hiddenRetiredCount: hiddenRetired,
            workingCount: working,
            waitingCount: waiting,
            retiredCount: stopped + killed,
            isActive: isActive,
            boardSeq: 0
        )
    }

    private func synthesizeFallbackAgentsRoster(
        swarm: SwarmRoster,
        peerId: String,
        hostPeer: String?
    ) -> AgentsRosterViewDTO {
        let (rows, working, waiting, stopped, killed, hiddenRetired) = buildFallbackTreeRows(
            swarm: swarm,
            hostPeer: hostPeer,
            showRetired: fallbackAgentsShowRetired,
            query: fallbackAgentsQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            statusFilter: fallbackAgentsStatusFilter
        )
        let maxDepth = rows.map(\.depth).max() ?? 0
        return AgentsRosterViewDTO(
            swarmKey: SwarmKeyDTO(hostPeer: hostPeer, swarmId: swarm.swarmId),
            rows: rows,
            showRetired: fallbackAgentsShowRetired,
            query: fallbackAgentsQuery,
            statusFilter: fallbackAgentsStatusFilter,
            activeCount: swarm.activeMemberCount,
            totalCount: swarm.members.count,
            swarmTitle: swarm.title.isEmpty ? swarm.swarmId : swarm.title,
            projectSlug: swarm.project,
            hostLabel: isRemotePeer(peerId) ? (node(for: peerId)?.label ?? peerId) : nil,
            workingCount: working,
            waitingCount: waiting,
            stoppedCount: stopped,
            killedCount: killed,
            hiddenRetiredCount: hiddenRetired,
            maxDepth: maxDepth,
            selectedMember: nil
        )
    }

    private func buildFallbackTreeRows(
        swarm: SwarmRoster,
        hostPeer: String?,
        showRetired: Bool,
        query: String,
        statusFilter: String
    ) -> (rows: [SwarmTreeRowDTO], working: Int, waiting: Int, stopped: Int, killed: Int, hiddenRetired: Int) {
        let members = Array(swarm.members.values)
        let byName = Dictionary(
            members.map { ($0.name, $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var working = 0
        var waiting = 0
        var stopped = 0
        var killed = 0
        for m in members {
            switch m.state.lowercased() {
            case "working", "running", "active": working += 1
            case "waiting", "stalled", "paused": waiting += 1
            case "killed", "failed", "error": killed += 1
            default: stopped += 1
            }
        }

        var childrenByParent: [String: [SwarmMember]] = [:]
        var roots: [SwarmMember] = []
        for m in members {
            let parentName = m.parent ?? m.spawnedBy
            if let p = parentName, !p.isEmpty, p != m.name, byName[p] != nil {
                childrenByParent[p, default: []].append(m)
            } else {
                roots.append(m)
            }
        }

        let sortMembers: ([SwarmMember]) -> [SwarmMember] = { list in
            list.sorted { lhs, rhs in
                if lhs.name == "coordinator" && rhs.name != "coordinator" { return true }
                if rhs.name == "coordinator" && lhs.name != "coordinator" { return false }
                if lhs.isActive != rhs.isActive { return lhs.isActive }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }

        func countDescendants(_ name: String, visited: inout Set<String>) -> (total: Int, active: Int) {
            var total = 0
            var active = 0
            for child in childrenByParent[name] ?? [] {
                guard !visited.contains(child.name) else { continue }
                visited.insert(child.name)
                total += 1
                if child.isActive { active += 1 }
                let sub = countDescendants(child.name, visited: &visited)
                total += sub.total
                active += sub.active
            }
            return (total, active)
        }

        func hasVisibleDescendant(_ name: String, visited: inout Set<String>) -> Bool {
            for child in childrenByParent[name] ?? [] {
                guard !visited.contains(child.name) else { continue }
                visited.insert(child.name)
                if child.isActive || hasVisibleDescendant(child.name, visited: &visited) {
                    return true
                }
            }
            return false
        }

        var rawRows: [SwarmTreeRowDTO] = []
        var visited = Set<String>()
        var hiddenRetired = 0
        let swarmKeyPrefix = "\(hostPeer ?? "local"):\(swarm.swarmId):"

        func walk(_ member: SwarmMember, depth: Int) {
            guard !visited.contains(member.name) else { return }
            visited.insert(member.name)

            let lowerState = member.state.lowercased()
            let isRetired = !member.isActive && lowerState != "waiting" && lowerState != "stalled" && lowerState != "paused"
            var descVis = Set<String>([member.name])
            let keepsSubtreeVisible = hasVisibleDescendant(member.name, visited: &descVis)

            if isRetired && !showRetired && depth > 0 && !keepsSubtreeVisible {
                hiddenRetired += 1
                return
            }

            let matchesStatus: Bool = {
                switch statusFilter {
                case "working", "active": return member.isActive
                case "waiting": return ["waiting", "stalled", "paused"].contains(lowerState)
                case "retired", "stopped": return isRetired
                default: return true
                }
            }()

            let matchesQuery = query.isEmpty
                || member.name.lowercased().contains(query)
                || lowerState.contains(query)
                || (member.branch?.lowercased().contains(query) ?? false)
                || (member.model?.model.lowercased().contains(query) ?? false)

            let children = sortMembers(childrenByParent[member.name] ?? [])
            var countVis = Set<String>([member.name])
            let desc = countDescendants(member.name, visited: &countVis)
            let isCollapsed = fallbackCollapsedTreeNodes.contains("\(swarmKeyPrefix)\(member.name)")

            let roleLabel: String = {
                if member.name == "coordinator" || depth == 0 { return "Coordinator" }
                if !children.isEmpty || depth == 1 { return "Director" }
                return "Worker"
            }()

            if matchesStatus && matchesQuery {
                let isSelected = activeSessionId == member.sessionId
                rawRows.append(SwarmTreeRowDTO(
                    name: member.name,
                    sessionId: member.sessionId,
                    state: member.state,
                    model: member.model,
                    workspaceMode: member.workspaceMode,
                    branch: member.branch,
                    parent: member.parent,
                    spawnedBy: member.spawnedBy,
                    hostPeer: member.hostPeer ?? hostPeer,
                    depth: depth,
                    prefix: "",
                    isSelected: isSelected,
                    roleLabel: roleLabel,
                    hasChildren: !children.isEmpty,
                    isLastSibling: true,
                    ancestorContinuations: [],
                    activeDescendantCount: desc.active,
                    totalDescendantCount: desc.total,
                    unreadMentions: 0,
                    isActive: member.isActive,
                    isRetired: isRetired,
                    isCollapsed: isCollapsed
                ))
            }

            if !isCollapsed {
                for child in children {
                    walk(child, depth: depth + 1)
                }
            } else {
                func markHiddenDescendants(_ parentName: String) {
                    for child in childrenByParent[parentName] ?? [] {
                        if visited.insert(child.name).inserted {
                            markHiddenDescendants(child.name)
                        }
                    }
                }
                markHiddenDescendants(member.name)
            }
        }

        for root in sortMembers(roots) {
            walk(root, depth: 0)
        }
        for m in sortMembers(members) where !visited.contains(m.name) {
            walk(m, depth: 0)
        }

        let finalized = Self.finalizeFallbackTreeTopology(rawRows)
        return (finalized, working, waiting, stopped, killed, hiddenRetired)
    }

    /// Mirrors Rust `finalize_visible_tree_topology` strictly over the visible slice so fallback
    /// tree rails also never dangle into hidden/collapsed nodes.
    private static func finalizeFallbackTreeTopology(_ rows: [SwarmTreeRowDTO]) -> [SwarmTreeRowDTO] {
        var result: [SwarmTreeRowDTO] = []
        result.reserveCapacity(rows.count)
        var stack: [(depth: Int, hasMore: Bool)] = []

        for i in rows.indices {
            let row = rows[i]
            let depth = row.depth
            while let last = stack.last, last.depth >= depth {
                stack.removeLast()
            }

            var isLastSibling = true
            if i + 1 < rows.count {
                for j in (i + 1)..<rows.count {
                    if rows[j].depth < depth { break }
                    if rows[j].depth == depth {
                        isLastSibling = false
                        break
                    }
                }
            }

            var continuations = Array(repeating: false, count: depth)
            for item in stack where item.depth < depth {
                continuations[item.depth] = item.hasMore
            }

            var prefix = ""
            if depth > 0 {
                if continuations.count > 1 {
                    for cont in continuations.dropFirst() {
                        prefix += cont ? "│  " : "   "
                    }
                }
                prefix += isLastSibling ? "└─ " : "├─ "
            }

            result.append(SwarmTreeRowDTO(
                name: row.name,
                sessionId: row.sessionId,
                state: row.state,
                model: row.model,
                workspaceMode: row.workspaceMode,
                branch: row.branch,
                parent: row.parent,
                spawnedBy: row.spawnedBy,
                hostPeer: row.hostPeer,
                depth: depth,
                prefix: prefix,
                isSelected: row.isSelected,
                roleLabel: row.roleLabel,
                hasChildren: row.hasChildren,
                isLastSibling: isLastSibling,
                ancestorContinuations: continuations,
                activeDescendantCount: row.activeDescendantCount,
                totalDescendantCount: row.totalDescendantCount,
                unreadMentions: row.unreadMentions,
                isActive: row.isActive,
                isRetired: row.isRetired,
                isCollapsed: row.isCollapsed
            ))
            stack.append((depth: depth, hasMore: !isLastSibling))
        }
        return result
    }
}

private extension InboxFilterTab {
    var rustFilterName: String {
        switch self {
        case .allOpen: return "all_open"
        case .approvals: return "approvals"
        case .questions: return "questions"
        case .snoozed: return "snoozed"
        case .resolved: return "resolved"
        }
    }
}
