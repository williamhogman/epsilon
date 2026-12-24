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

    // MARK: - Unified Rust UiModel Sectional Views (ADR 0025)

    let uiModel: UiModelFFIBridge?
    private(set) var shellChrome: ShellChromeViewDTO?
    private(set) var sidebarTree: SidebarTreeViewDTO?
    private(set) var agentsRoster: AgentsRosterViewDTO?
    private(set) var conversationHeader: ConversationHeaderViewDTO?
    private(set) var composerView: ComposerViewDTO?
    private(set) var diagnosticsView: DiagnosticsViewDTO?
    private(set) var voiceBar: VoiceBarViewDTO?
    private(set) var fileDrawer: FileDrawerViewDTO?
    private(set) var iuiView: IuiViewDTO?
    /// Node peer ID that last produced `iuiView`, preventing identical session IDs from leaking across nodes.
    private(set) var iuiViewPeerId: String?
    /// Path and optional line anchor of the active file preview request (retained while loading).
    private(set) var activeFilePreviewPath: String?
    private(set) var activeFilePreviewLine: Int?
    private(set) var onboardingView: OnboardingViewDTO?
    var pendingDeepLinkPairingURI: String?
    private(set) var lastPairingSasCode: String?

    // MARK: - Projected Views & Swarm Tree Cache

    private(set) var inbox: MobileInboxProjection = .empty
    private(set) var pulse: SwarmPulseProjection = .empty
    /// Peer ID of the node whose snapshot last projected `pulse` (attributes local swarms with nil `nodePeerId`).
    private(set) var pulseSourcePeerId: String?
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
    private var lastAppliedComposerTextVersion: UInt64 = 0
    private var filePreviewRequestSeq: UInt64 = 0
    private var lastUiEffectTask: Task<Void, Never>?
    let notificationManager = CompanionNotificationManager()
    private(set) var knownProjectsBySlug: [String: ProjectRecord] = [:]
    private(set) var projectCosBySlug: [String: CosSummary] = [:]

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
        shellChrome?.activeAgentsCount
            ?? sidebarTree?.activeAgentsCount
            ?? pulse.swarms.reduce(0) { $0 + $1.activeWorkers }
    }

    // MARK: - ADR 0024 Fail-Closed Peer Writability (Bug #2 Fix)

    /// Authoritative ADR 0024 fail-closed writability check for `peerId`, consulting Rust
    /// `UiModel`'s `ConversationHeaderView.writability` / `ComposerView.writability` /
    /// `DiagnosticsView.peers` and paired peer trust tiers (`ephemeral_vm` & revoked are strictly read-only).
    func writability(for peerId: String?, allowOfflineSleepQueue: Bool = false) -> WritabilityCheckDTO {
        guard let peerId, !peerId.isEmpty else {
            return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "peer_unknown"))
        }
        if connectionManager.status(for: peerId).isRevoked {
            return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "peer_revoked"))
        }
        if let header = conversationHeader, header.targetNode.peerId == peerId, !header.writability.isWritable {
            if !(allowOfflineSleepQueue && header.writability.reason?.reason == "peer_offline") {
                return header.writability
            }
        }
        if let composer = composerView, !composer.writability.isWritable,
           conversationHeader?.targetNode.peerId == peerId {
            if !(allowOfflineSleepQueue && composer.writability.reason?.reason == "peer_offline") {
                return composer.writability
            }
        }
        if let joined = diagnosticsView?.peers.first(where: { $0.peerId == peerId }) {
            if joined.revoked {
                return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "peer_revoked"))
            }
            if joined.trustTier.lowercased() == "ephemeral_vm" {
                return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "ephemeral_vm_read_only"))
            }
            if !joined.writable && !allowOfflineSleepQueue {
                return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "peer_offline"))
            }
        }
        if let known = connectionManager.knownPeers.first(where: { $0.peerId == peerId }) {
            let tier = known.trustTier.lowercased()
            if tier == "ephemeral_vm" {
                return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "ephemeral_vm_read_only"))
            }
            if tier == "owner_device" || tier == "owner_node" || tier == "dev_server" {
                return WritabilityCheckDTO(status: "writable")
            }
            return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "peer_unknown"))
        }
        if let pulseNode = pulse.nodes.first(where: { $0.peerId == peerId }) {
            let role = pulseNode.role.lowercased()
            if role == "ephemeral_vm" {
                return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "ephemeral_vm_read_only"))
            }
            if role == "owner_device" || role == "owner_node" || role == "dev_server" {
                return WritabilityCheckDTO(status: "writable")
            }
        }
        // Fail-closed on unknown peers (ADR 0024).
        return WritabilityCheckDTO(status: "read_only", reason: ReadOnlyReasonDTO(reason: "peer_unknown"))
    }

    func isPeerWritable(_ peerId: String?, allowOfflineSleepQueue: Bool = false) -> Bool {
        writability(for: peerId, allowOfflineSleepQueue: allowOfflineSleepQueue).isWritable
    }

    func readOnlyBannerMessage(for peerId: String?, allowOfflineSleepQueue: Bool = false) -> String? {
        writability(for: peerId, allowOfflineSleepQueue: allowOfflineSleepQueue).readOnlyMessage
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
        self.uiModel = try? UiModelFFIBridge(capabilities: .iOS())
        self.connectionManager = MeshConnectionManager(keychain: keychain, isPreviewMode: isPreviewMode)
        self.chatThreads = ChatThreadStore()
        bindConnectionCallbacks()
        syncPairedPeersToUiModel(connectionManager.knownPeers, clearGatewayNodesWhenEmpty: true)
        syncAggregateConnectionToUiModel()
        self.composerView = try? self.uiModel?.readComposer()
        self.lastAppliedComposerTextVersion = self.composerView?.textVersion ?? 0
        self.fileDrawer = try? self.uiModel?.readFileDrawer()
        self.iuiView = try? self.uiModel?.readIui()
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
        notificationManager.configureIfBundled()
        Task { @MainActor in
            if let uiModel {
                await connectionManager.attachUiModel(uiModel) { [weak self] dirty, _ in
                    Task { @MainActor [weak self] in
                        self?.handleAttachedUiModelDirty(dirty)
                    }
                }
            }
            await connectionManager.bootstrap()
            if activeNodePeerId == nil {
                activeNodePeerId = connectionManager.knownPeers.first?.peerId
            }
            if activeChatTarget == nil, let peerId = activeNodePeerId {
                activeChatTarget = .chiefOfStaff(nodePeerId: peerId)
            }
            syncPairedPeersToUiModel(connectionManager.knownPeers, clearGatewayNodesWhenEmpty: !isPaired)
            syncAggregateConnectionToUiModel()
            if isPaired {
                await resumeAndHydrateActiveNode()
            }
        }
    }

    private func handleAttachedUiModelDirty(_ dirty: DirtySections) {
        guard let uiModel else { return }
        // Drain Rust's hot-patch queue and route deltas ONLY to the thread matching UiModel's
        // active session (suppressing duplicate ingest in `handleMeshCallbackEvent` so tokens
        // are NEVER double-appended).
        let patches = uiModel.drainHotPatches()
        pullUiModelSections(dirty)
        if !patches.isEmpty,
           let activeSid = conversationHeader?.sessionId,
           targetMatchesSession(effectiveChatTarget, sessionId: activeSid) {
            chatThreads.thread(for: effectiveChatTarget).applyHotPatches(patches)
        }
    }

    func sessionId(for target: ChatTarget) -> String? {
        switch target {
        case .swarmBoard:
            return nil
        case .agentSession(_, _, _, let sid):
            return sid.isEmpty ? nil : sid
        case .chiefOfStaff(let peerId):
            guard let sid = chatThreads.chiefOfStaffSessionId(for: peerId), !sid.isEmpty else {
                return nil
            }
            return sid
        }
    }

    private func targetMatchesSession(_ target: ChatTarget, sessionId: String) -> Bool {
        self.sessionId(for: target) == sessionId
    }

    private func pullUiModelSections(_ dirty: DirtySections, sourcePeerId: String? = nil) {
        guard let uiModel, !dirty.isEmpty else { return }
        if dirty.contains(.shellChrome), let v = try? uiModel.readShellChrome() {
            shellChrome = v
        }
        if dirty.contains(.sidebarTree), let v = try? uiModel.readSidebarTree() {
            sidebarTree = v
        }
        if dirty.contains(.agentsRoster), let v = try? uiModel.readAgentsRoster() {
            agentsRoster = v
        }
        if dirty.contains(.conversationHeader), let v = try? uiModel.readConversationHeader() {
            conversationHeader = v
        }
        if dirty.contains(.composer), let v = try? uiModel.readComposer() {
            composerView = v
            if v.textVersion > lastAppliedComposerTextVersion {
                lastAppliedComposerTextVersion = v.textVersion
                chatThreads.thread(for: effectiveChatTarget).draftText = v.text
            }
        }
        if dirty.contains(.diagnostics), let v = try? uiModel.readDiagnostics() {
            diagnosticsView = v
        }
        if dirty.contains(.voiceBar), let v = try? uiModel.readVoiceBar() {
            voiceBar = v
        }
        if dirty.contains(.fileDrawer), let v = try? uiModel.readFileDrawer() {
            fileDrawer = v
        }
        if dirty.contains(.iui), let v = try? uiModel.readIui() {
            iuiView = v
            if let sourcePeerId, !sourcePeerId.isEmpty {
                iuiViewPeerId = sourcePeerId
            } else if let headerPeer = conversationHeader?.targetNode.peerId,
                      !headerPeer.isEmpty,
                      headerPeer != "local" {
                iuiViewPeerId = headerPeer
            } else if v.sessionId == nil {
                iuiViewPeerId = nil
            } else if iuiViewPeerId == nil {
                iuiViewPeerId = effectiveActiveNodePeerId
            }
        }
        if dirty.contains(.onboarding), let v = try? uiModel.readOnboarding() {
            onboardingView = v
        }
    }

    func handleScenePhase(_ phase: ScenePhase) {
        connectionManager.handleScenePhase(phase)
    }

    // MARK: - Thin IUI & Onboarding Helpers (ADR 0025, ADR 0026)

    private func iuiViewMatches(target: ChatTarget) -> Bool {
        guard let view = iuiView,
              let viewSessionId = view.sessionId,
              !viewSessionId.isEmpty,
              let expectedSessionId = sessionId(for: target),
              !expectedSessionId.isEmpty,
              viewSessionId == expectedSessionId
        else {
            return false
        }
        if let peerId = iuiViewPeerId, !peerId.isEmpty, peerId != target.nodePeerId {
            return false
        }
        if let headerPeer = conversationHeader?.targetNode.peerId,
           !headerPeer.isEmpty,
           headerPeer != "local",
           headerPeer != target.nodePeerId {
            return false
        }
        return true
    }

    func iuiBlocks(forMessageId messageId: String, target: ChatTarget) -> [IuiBlockViewDTO] {
        guard iuiViewMatches(target: target), let view = iuiView else { return [] }
        return view.blocks.filter { !$0.streaming && $0.messageId == messageId }
    }

    func iuiBlocks(forMessageId messageId: String) -> [IuiBlockViewDTO] {
        iuiBlocks(forMessageId: messageId, target: effectiveChatTarget)
    }

    func streamingIuiBlocks(for target: ChatTarget) -> [IuiBlockViewDTO] {
        guard iuiViewMatches(target: target), let view = iuiView else { return [] }
        return view.blocks.filter(\.streaming)
    }

    var streamingIuiBlocks: [IuiBlockViewDTO] {
        streamingIuiBlocks(for: effectiveChatTarget)
    }

    func iuiBlocksForSwarm(_ swarm: PulseSwarmView) -> [IuiBlockViewDTO] {
        guard let view = iuiView, !view.blocks.isEmpty else { return [] }
        let nodeId = swarm.nodePeerId ?? effectiveActiveNodePeerId ?? "local"
        if let peerId = iuiViewPeerId, !peerId.isEmpty, nodeId != "local", peerId != nodeId {
            return []
        }
        let sessionIds = Set(
            swarmTree(nodePeerId: nodeId, swarmId: swarm.swarmId)
                .flatMap { $0.flattened() }
                .map(\.sessionId)
        )
        if let activeSid = view.sessionId, sessionIds.contains(activeSid) {
            return view.blocks
        }
        return []
    }

    func closeFilePreview() {
        filePreviewRequestSeq &+= 1
        activeFilePreviewPath = nil
        activeFilePreviewLine = nil
        dispatchUiModelIntent(.object([
            "intent": .string("close_file_drawer"),
        ]))
    }

    /// Deterministic async helper for opening a workspace file preview through Rust `UiModel`
    /// and awaiting the `file.read` RPC roundtrip cleanly (no sleeps required in tests).
    func openFilePreview(path: String, line: Int? = nil) async {
        var source: [String: JSONValue] = [
            "kind": .string("workspace_file"),
            "path": .string(path),
        ]
        if let line, line > 0 { source["line_anchor"] = .uint(UInt64(line)) }
        guard let uiModel,
              let upd = try? uiModel.dispatchIntent(.object([
                  "intent": .string("open_artifact_source"),
                  "source": .object(source),
              ]))
        else {
            return
        }
        pullUiModelSections(upd.dirty)
        let asyncEffects = applyImmediateUiEffects(upd.effects)
        if !asyncEffects.isEmpty {
            await executeUiEffects(asyncEffects, depth: 0)
        }
    }

    /// Awaits any in-flight asynchronous `UiEffect` task dispatched by `dispatchUiModelIntent` /
    /// `dispatchUiModelEvent` (such as `FileChip` `onOpenFile` -> `request_file_preview`).
    func waitForPendingUiEffects() async {
        await lastUiEffectTask?.value
    }

    var iuiInteractionCallbacks: IuiInteractionCallbacks {
        IuiInteractionCallbacks(
            onSetState: { [weak self] blockId, key, value in
                guard let self else { return }
                self.dispatchUiModelIntent(.object([
                    "intent": .string("iui_set_state"),
                    "block_id": .string(blockId),
                    "key": .string(key),
                    "value": value,
                ]))
            },
            onDispatchEvent: { [weak self] blockId, handlerName, arg in
                guard let self else { return }
                var obj: [String: JSONValue] = [
                    "intent": .string("iui_dispatch_event"),
                    "block_id": .string(blockId),
                    "handler_name": .string(handlerName),
                ]
                if let arg { obj["arg"] = arg }
                self.dispatchUiModelIntent(.object(obj))
            },
            onSetHtmlSandboxOptIn: { [weak self] blockId, optedIn in
                guard let self else { return }
                self.dispatchUiModelIntent(.object([
                    "intent": .string("iui_set_html_sandbox_opt_in"),
                    "block_id": .string(blockId),
                    "opted_in": .bool(optedIn),
                ]))
            },
            onOpenFile: { [weak self] path, line in
                guard let self else { return }
                var source: [String: JSONValue] = [
                    "kind": .string("workspace_file"),
                    "path": .string(path),
                ]
                if let line, line > 0 { source["line_anchor"] = .uint(UInt64(line)) }
                self.dispatchUiModelIntent(.object([
                    "intent": .string("open_artifact_source"),
                    "source": .object(source),
                ]))
            }
        )
    }

    var onboardingCallbacks: OnboardingCallbacks {
        OnboardingCallbacks(
            onReconnect: { [weak self] in
                guard let self else { return }
                Task { await self.requestRefresh() }
            },
            onOpenPairDevice: { [weak self] in
                guard let self else { return }
                self.isConnectionSheetPresented = true
            },
            onLaunchChiefOfStaff: { [weak self] _ in
                guard let self else { return }
                self.selectedTab = .cos
            },
            onDismissOnboarding: { [weak self] in
                guard let self else { return }
                self.dispatchUiModelIntent(.object(["intent": .string("dismiss_onboarding")]))
            }
        )
    }

    // MARK: - Project-First Sidebar Tree & Org-Tree Helpers (Wave 1/2)

    func toggleProjectGroup(slug: String) {
        dispatchUiModelIntent(.object([
            "intent": .string("toggle_project_group"),
            "slug": .string(slug),
        ]))
        pullUiModelSections([.sidebarTree, .agentsRoster])
    }

    func toggleIdleProjects() {
        dispatchUiModelIntent(.object([
            "intent": .string("toggle_idle_projects"),
        ]))
        pullUiModelSections([.sidebarTree])
    }

    func setSidebarFilterMode(_ mode: SidebarFilterModeDTO) {
        dispatchUiModelIntent(.object([
            "intent": .string("set_sidebar_filter_mode"),
            "mode": .string(mode.rawValue),
        ]))
        pullUiModelSections([.sidebarTree])
    }

    func toggleProjectIdleSwarms(slug: String) {
        dispatchUiModelIntent(.object([
            "intent": .string("toggle_project_idle_swarms"),
            "slug": .string(slug),
        ]))
        pullUiModelSections([.sidebarTree])
    }

    func toggleSwarmGroup(swarmId: String, hostPeer: String?) {
        var ev: [String: JSONValue] = [
            "type": .string("toggle_swarm_group"),
            "swarm_id": .string(swarmId),
        ]
        if let hostPeer, !hostPeer.isEmpty {
            ev["host_peer"] = .string(hostPeer)
        }
        dispatchUiModelEvent(.object(ev))
        pullUiModelSections([.sidebarTree, .agentsRoster])
    }

    func toggleRetiredWorkers(swarmId: String, hostPeer: String?) {
        var ev: [String: JSONValue] = [
            "type": .string("toggle_retired_workers"),
            "swarm_id": .string(swarmId),
        ]
        if let hostPeer, !hostPeer.isEmpty {
            ev["host_peer"] = .string(hostPeer)
        }
        dispatchUiModelEvent(.object(ev))
        pullUiModelSections([.sidebarTree, .agentsRoster])
    }

    func toggleSwarmTreeNode(swarmId: String, hostPeer: String?, memberName: String) {
        var payload: [String: JSONValue] = [
            "intent": .string("toggle_swarm_tree_node"),
            "swarm_id": .string(swarmId),
            "member_name": .string(memberName),
        ]
        if let hostPeer, !hostPeer.isEmpty {
            payload["host_peer"] = .string(hostPeer)
        }
        dispatchUiModelIntent(.object(payload))
        pullUiModelSections([.sidebarTree, .agentsRoster])
    }

    func toggleAgentsRetired() {
        dispatchUiModelEvent(.object([
            "type": .string("toggle_agents_retired"),
        ]))
        pullUiModelSections([.agentsRoster, .sidebarTree])
    }

    func openSwarmInUiModel(nodePeerId: String, swarmId: String) {
        var ev: [String: JSONValue] = [
            "type": .string("open_swarm"),
            "swarm_id": .string(swarmId),
        ]
        if !nodePeerId.isEmpty && nodePeerId != "local" {
            ev["host_peer"] = .string(nodePeerId)
        }
        dispatchUiModelEvent(.object(ev))
        pullUiModelSections([.agentsRoster, .sidebarTree])
    }

    func sidebarSwarmNode(swarmId: String, hostPeer: String?) -> SidebarSwarmNodeDTO? {
        guard let tree = sidebarTree else { return nil }
        let allNodes = tree.projects.flatMap(\.swarms) + tree.standaloneSwarms
        let fallbackPeer = pulseSourcePeerId ?? effectiveActiveNodePeerId
        let targetPeer = (hostPeer?.isEmpty == false && hostPeer != "local") ? hostPeer : fallbackPeer
        return allNodes.first { node in
            guard node.swarmId == swarmId else { return false }
            let nodePeer = (node.hostPeer?.isEmpty == false && node.hostPeer != "local") ? node.hostPeer : fallbackPeer
            return nodePeer == targetPeer
        }
    }

    private func dispatchUiModelEvent(_ event: JSONValue) {
        guard let uiModel, let upd = try? uiModel.dispatchUiEvent(event) else { return }
        pullUiModelSections(upd.dirty)
        let asyncEffects = applyImmediateUiEffects(upd.effects)
        if !asyncEffects.isEmpty {
            lastUiEffectTask = Task { @MainActor [weak self] in
                await self?.executeUiEffects(asyncEffects, depth: 0)
            }
        }
    }

    private func dispatchUiModelIntent(_ intent: JSONValue) {
        guard let uiModel, let upd = try? uiModel.dispatchIntent(intent) else { return }
        pullUiModelSections(upd.dirty)
        let asyncEffects = applyImmediateUiEffects(upd.effects)
        if !asyncEffects.isEmpty {
            lastUiEffectTask = Task { @MainActor [weak self] in
                await self?.executeUiEffects(asyncEffects, depth: 0)
            }
        }
    }

    /// Handles synchronous platform effects immediately (clipboard copy, haptics) and returns
    /// remaining async effects (such as `rpc_call` and `request_file_preview`) for background execution.
    private func applyImmediateUiEffects(_ effects: [UiEffectDTO]) -> [UiEffectDTO] {
        var remaining: [UiEffectDTO] = []
        for effect in effects {
            switch effect.effect {
            case "copy_to_clipboard":
                if let text = effect.text {
                    PlatformClipboard.copy(text)
                    statusNotice = "Copied to clipboard"
                    selectionTick += 1
                }
            case "haptic_feedback":
                selectionTick += 1
            case "rpc_call", "request_file_preview":
                remaining.append(effect)
            default:
                break
            }
        }
        return remaining
    }

    private func executeUiEffects(_ effects: [UiEffectDTO], depth: Int) async {
        guard depth < 4, !effects.isEmpty else { return }
        for effect in effects {
            switch effect.effect {
            case "copy_to_clipboard":
                if let text = effect.text {
                    PlatformClipboard.copy(text)
                    statusNotice = "Copied to clipboard"
                    selectionTick += 1
                }
            case "haptic_feedback":
                selectionTick += 1
            case "request_file_preview":
                await handleRequestFilePreview(effect)
            case "rpc_call":
                guard !isPreviewMode,
                      let reqId = effect.id,
                      let method = effect.method
                else {
                    continue
                }
                let params = effect.params ?? .object([:])
                let timeoutMs = effect.timeoutMs ?? 15_000
                guard let peerId = effect.targetPeer ?? effectiveActiveNodePeerId, !peerId.isEmpty else {
                    if let uiModel,
                       let upd = try? uiModel.applyWire(.object([
                           "input": .string("rpc_transport_error"),
                           "id": .uint(reqId),
                           "code": .int(-32000),
                           "message": .string("No paired mesh peer available."),
                       ])) {
                        pullUiModelSections(upd.dirty)
                    }
                    continue
                }
                do {
                    let result = try await connectionManager.rpcCall(
                        peerId: peerId,
                        method: method,
                        params: params,
                        timeoutMs: timeoutMs
                    )
                    if let uiModel,
                       let upd = try? uiModel.applyWire(.object([
                           "input": .string("server_frame"),
                           "frame": .object([
                               "frame": .string("response"),
                               "id": .uint(reqId),
                               "result": result,
                           ]),
                       ])) {
                        pullUiModelSections(upd.dirty)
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
                        pullUiModelSections(upd.dirty)
                    }
                }
            default:
                break
            }
        }
    }

    // MARK: - File Preview Executor (`UiEffect::RequestFilePreview`, IOS-18)

    private func feedFilePreviewLoaded(uri: String, content: JSONValue) {
        guard let uiModel,
              let upd = try? uiModel.applyWire(.object([
                  "input": .string("file_preview_loaded"),
                  "uri": .string(uri),
                  "content": content,
              ]))
        else {
            return
        }
        pullUiModelSections(upd.dirty.union(.fileDrawer))
    }

    private func feedFilePreviewError(uri: String, message: String) {
        feedFilePreviewLoaded(
            uri: uri,
            content: .object([
                "kind": .string("error"),
                "message": .string(message),
            ])
        )
    }

    private func resolveFileRootRef(projectHint: String?) -> JSONValue? {
        if let sid = sessionId(for: effectiveChatTarget), !sid.isEmpty {
            return .object([
                "root_kind": .string("session_workspace"),
                "session_id": .string(sid),
            ])
        }
        if let slug = projectHint?.trimmingCharacters(in: .whitespacesAndNewlines), !slug.isEmpty {
            return .object([
                "root_kind": .string("project"),
                "slug": .string(slug),
            ])
        }
        if case .swarmBoard(let boardPeerId, let swarmId, _) = effectiveChatTarget {
            if let slug = pulse.swarms.first(where: { $0.swarmId == swarmId })?.projectSlug,
               !slug.isEmpty {
                return .object([
                    "root_kind": .string("project"),
                    "slug": .string(slug),
                ])
            }
            if let slug = sidebarSwarmNode(swarmId: swarmId, hostPeer: boardPeerId)?.project,
               !slug.isEmpty {
                return .object([
                    "root_kind": .string("project"),
                    "slug": .string(slug),
                ])
            }
            let members = swarmTree(nodePeerId: boardPeerId, swarmId: swarmId).flatMap { $0.flattened() }
            if let member = members.first(where: { $0.depth == 0 || $0.name.lowercased() == "coordinator" }) ?? members.first {
                return .object([
                    "root_kind": .string("swarm_worktree"),
                    "swarm_id": .string(swarmId),
                    "member": .string(member.name),
                ])
            }
        }
        if let activeSid = conversationHeader?.sessionId, !activeSid.isEmpty {
            return .object([
                "root_kind": .string("session_workspace"),
                "session_id": .string(activeSid),
            ])
        }
        return nil
    }

    private static func inferLanguageHint(from path: String) -> String {
        let ext = (path as NSString).pathExtension.lowercased()
        switch ext {
        case "rs": return "rust"
        case "swift": return "swift"
        case "ts", "tsx": return "typescript"
        case "js", "jsx": return "javascript"
        case "py": return "python"
        case "go": return "go"
        case "md", "markdown": return "markdown"
        case "json": return "json"
        case "toml": return "toml"
        case "yaml", "yml": return "yaml"
        case "sh", "bash", "zsh": return "bash"
        default: return ext.isEmpty ? "text" : ext
        }
    }

    private func handleRequestFilePreview(_ effect: UiEffectDTO) async {
        filePreviewRequestSeq &+= 1
        let reqSeq = filePreviewRequestSeq

        guard let sourceObj = effect.source?.objectValue,
              let kind = sourceObj["kind"]?.stringValue
        else {
            feedFilePreviewError(uri: "epsilon://ws/", message: "Invalid file preview source.")
            return
        }

        guard kind == "workspace_file" else {
            let fallbackUri = sourceObj["uri"]?.stringValue
                ?? sourceObj["path"]?.stringValue.map { "epsilon://ws/\($0)" }
                ?? "epsilon://artifact"
            feedFilePreviewError(
                uri: fallbackUri,
                message: "Preview for this source type is not yet available on iOS."
            )
            return
        }

        let rawPath = (sourceObj["path"]?.stringValue ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let projectHint = sourceObj["project"]?.stringValue
        let lineAnchorU64: UInt64? = sourceObj["line_anchor"]?.uint64Value
            ?? sourceObj["line_anchor"]?.intValue.flatMap { $0 > 0 ? UInt64($0) : nil }
        let uri: String
        if let line = lineAnchorU64, line > 0 {
            uri = "epsilon://ws/\(rawPath)#L\(line)"
        } else {
            uri = "epsilon://ws/\(rawPath)"
        }
        activeFilePreviewPath = rawPath.isEmpty ? nil : rawPath
        activeFilePreviewLine = lineAnchorU64.flatMap { $0 > 0 ? Int($0) : nil }

        guard !rawPath.isEmpty else {
            feedFilePreviewError(uri: uri, message: "File path is empty.")
            return
        }

        if isPreviewMode {
            feedFilePreviewError(uri: uri, message: "File preview is unavailable in preview mode.")
            return
        }

        let candidatePeerId = effect.targetPeer ?? effectiveChatTarget.nodePeerId
        let peerId = (candidatePeerId.isEmpty || candidatePeerId == "local")
            ? (effectiveActiveNodePeerId ?? "")
            : candidatePeerId

        guard !peerId.isEmpty, connectionManager.status(for: peerId).isLiveQuic else {
            feedFilePreviewError(uri: uri, message: "Node is offline; file preview unavailable.")
            return
        }

        guard let rootRef = resolveFileRootRef(projectHint: projectHint) else {
            feedFilePreviewError(uri: uri, message: "No active workspace available for file preview.")
            return
        }

        var fileObj: [String: JSONValue] = [
            "root": rootRef,
            "rel_path": .string(rawPath),
        ]
        if let line = lineAnchorU64, line > 0 {
            fileObj["anchor"] = .object([
                "anchor_kind": .string("line_range"),
                "start_line": .uint(line),
                "end_line": .uint(line),
            ])
        }
        let params: JSONValue = .object([
            "file": .object(fileObj),
            "slice": .object([
                "slice_kind": .string("bytes"),
                "offset": .uint(0),
                "max_bytes": .uint(256 * 1024),
            ]),
            "allow_git_fallback": .bool(false),
        ])

        do {
            let result = try await connectionManager.rpcCall(
                peerId: peerId,
                method: "file.read",
                params: params,
                timeoutMs: 15_000
            )
            guard reqSeq == filePreviewRequestSeq else { return }

            guard let obj = result.objectValue else {
                feedFilePreviewError(uri: uri, message: "Malformed file.read response for \(rawPath).")
                return
            }

            let statusTag = obj["status"]?.objectValue?["status"]?.stringValue
                ?? obj["status"]?.stringValue
                ?? "fresh"
            let readableStatuses: Set<String> = ["fresh", "drifted", "historical_git", "snapshot_fallback", "ok"]
            guard readableStatuses.contains(statusTag.lowercased()) else {
                feedFilePreviewError(uri: uri, message: "File unavailable (\(statusTag)): \(rawPath)")
                return
            }

            let isBinary = obj["is_binary"]?.boolValue ?? false
            let mediaType = obj["media_type"]?.stringValue ?? "application/octet-stream"
            let totalBytes = obj["total_bytes"]?.uint64Value ?? 0
            let eof = obj["eof"]?.boolValue ?? true
            let dataB64 = obj["data_b64"]?.stringValue ?? ""
            let sha256 = obj["sha256"]?.stringValue

            if isBinary {
                var content: [String: JSONValue] = [
                    "kind": .string("binary_meta"),
                    "mime_type": .string(mediaType),
                    "byte_len": .uint(totalBytes),
                ]
                if let sha256, !sha256.isEmpty {
                    content["sha256_prefix"] = .string(String(sha256.prefix(12)))
                }
                feedFilePreviewLoaded(uri: uri, content: .object(content))
                return
            }

            guard let rawData = Data(base64Encoded: dataB64) else {
                feedFilePreviewError(uri: uri, message: "Malformed base64 payload for \(rawPath).")
                return
            }
            let decodedText = String(decoding: rawData, as: UTF8.self)
            feedFilePreviewLoaded(
                uri: uri,
                content: .object([
                    "kind": .string("text"),
                    "language_hint": .string(Self.inferLanguageHint(from: rawPath)),
                    "text": .string(decodedText),
                    "total_bytes": .uint(max(totalBytes, UInt64(rawData.count))),
                    "truncated": .bool(!eof),
                    "line_offset": .uint(0),
                ])
            )
        } catch {
            guard reqSeq == filePreviewRequestSeq else { return }
            let detail = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
            feedFilePreviewError(
                uri: uri,
                message: detail.isEmpty ? "Failed to load file preview for \(rawPath)." : detail
            )
        }
    }

    // MARK: - Rust UiModel Aggregate Connectivity & Paired Peer Sync (ADR 0025)

    private static func normalizeTrustTierForUiModel(_ raw: String) -> String {
        switch raw.lowercased() {
        case "owner_device", "owner_node", "trusted_mesh_host":
            return "owner_device"
        case "dev_server":
            return "dev_server"
        case "ephemeral_vm":
            return "ephemeral_vm"
        default:
            return "owner_device"
        }
    }

    private func buildMeshListPayload(from peers: [MeshPeerSummary]) -> JSONValue {
        let records: [JSONValue] = peers.map { peer in
            let tier = Self.normalizeTrustTierForUiModel(peer.trustTier)
            let isRevoked = connectionManager.status(for: peer.peerId).isRevoked
            var rec: [String: JSONValue] = [
                "peer_id": .string(peer.peerId),
                "label": .string(peer.label),
                "trust_tier": .string(tier),
                "can_enroll_ephemeral": .bool(false),
                "cert": .object([
                    "claims": .object([
                        "cert_id": .string("keychain-\(peer.peerId)"),
                        "peer_id": .string(peer.peerId),
                        "label": .string(peer.label),
                        "trust_tier": .string(tier),
                        "issued_at_ms": .uint(peer.endpointEpochMs),
                        "expires_at_ms": .uint(peer.certExpiresAtMs),
                    ]),
                    "issuer_public_key_hex": .string(""),
                    "signature_hex": .string(""),
                ]),
                "direct_addrs": .array(peer.directAddrs.map { .string($0) }),
                "revoked": .bool(isRevoked),
                "paired_at_ms": .uint(peer.endpointEpochMs),
            ]
            if let relay = peer.relayUrl, !relay.isEmpty {
                rec["relay_url"] = .string(relay)
            }
            return .object(rec)
        }
        return .object(["peers": .array(records)])
    }

    /// Feeds the current paired peer directory into Rust `UiModel` via `mesh.list` (and clears
    /// stale `mesh_nodes` on unpair) so `onboardingView.devicePaired` is always authoritative.
    private func syncPairedPeersToUiModel(
        _ peers: [MeshPeerSummary],
        clearGatewayNodesWhenEmpty: Bool = false
    ) {
        guard let uiModel else { return }
        guard let reqUpd = try? uiModel.dispatchUiEvent(.object([
            "type": .string("refresh_gateway"),
            "refresh_remote": .bool(false),
        ])) else {
            return
        }
        var dirty = reqUpd.dirty
        if let meshListReqId = reqUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "mesh.list" })?.id {
            if let upd = try? uiModel.applyWire(.object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("response"),
                    "id": .uint(meshListReqId),
                    "result": buildMeshListPayload(from: peers),
                ]),
            ])) {
                dirty.formUnion(upd.dirty)
            }
        }
        if clearGatewayNodesWhenEmpty && peers.isEmpty,
           let gwReqId = reqUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "mesh.gateway.snapshot" })?.id {
            let localPeerId = ownerIdentity?.peerId ?? "local"
            if let upd = try? uiModel.applyWire(.object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("response"),
                    "id": .uint(gwReqId),
                    "result": .object([
                        "local_peer_id": .string(localPeerId),
                        "nodes": .array([]),
                    ]),
                ]),
            ])) {
                dirty.formUnion(upd.dirty)
            }
        }
        pullUiModelSections(dirty.union(.onboarding))
    }

    /// Syncs aggregate iOS mesh connectivity into Rust `UiModel` with `peer_id` omitted so
    /// `state.connection` and `onboardingView.healthy` / `emptyState` stay exact.
    private func syncAggregateConnectionToUiModel() {
        guard let uiModel else { return }
        let statusObj: JSONValue
        if !isPaired {
            statusObj = .object([
                "state": .string("disconnected"),
                "reason": .string("device not paired"),
            ])
        } else {
            let peerStatuses = connectionManager.knownPeers.map { connectionManager.status(for: $0.peerId) }
            let hasLivePeer = peerStatuses.contains(where: \.isLiveQuic)
                || connectionManager.nodeStatuses.values.contains(where: \.isLiveQuic)
            let hasDialingPeer = peerStatuses.contains(where: \.isDialing)
                || connectionManager.nodeStatuses.values.contains(where: \.isDialing)
            if hasLivePeer {
                statusObj = .object(["state": .string("connected")])
            } else if hasDialingPeer {
                statusObj = .object(["state": .string("connecting")])
            } else {
                let reason: String
                switch activeNodeStatus {
                case .revoked(let detail):
                    reason = detail ?? "device certificate revoked"
                case .offlineNote:
                    reason = "paired mesh node asleep (offline note mode)"
                default:
                    reason = connectionManager.lastError ?? "paired mesh node offline"
                }
                statusObj = .object([
                    "state": .string("disconnected"),
                    "reason": .string(reason),
                ])
            }
        }

        if let upd = try? uiModel.applyWire(.object([
            "input": .string("connection_changed"),
            "status": statusObj,
        ])) {
            pullUiModelSections(upd.dirty.union(.onboarding))
        } else {
            pullUiModelSections([.onboarding])
        }
    }

    // MARK: - Pairing & Unpairing (`epsilon-pair://v3#...` primary, `v2#...` offline fallback)

    func handleIncomingPairingURL(_ url: URL) {
        let raw = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.hasPrefix("epsilon-pair://v3#") || raw.hasPrefix("epsilon-pair://v2#") else {
            return
        }
        pendingDeepLinkPairingURI = raw
        isConnectionSheetPresented = true
    }

    func previewPairingURI(_ rawURI: String) async throws -> MeshConnectionManager.PairingPreview {
        try await connectionManager.previewPairingURI(rawURI)
    }

    @discardableResult
    func pair(withURI rawURI: String, deviceLabel: String? = nil) async throws -> String? {
        errorBanner = nil
        statusNotice = nil
        let (summary, sasCode) = try await connectionManager.pair(withURI: rawURI, deviceLabel: deviceLabel)
        lastPairingSasCode = sasCode
        activeNodePeerId = summary.knownPeers.first?.peerId
        if let peerId = activeNodePeerId {
            activeChatTarget = .chiefOfStaff(nodePeerId: peerId)
        }
        syncPairedPeersToUiModel(summary.knownPeers)
        syncAggregateConnectionToUiModel()
        selectionTick += 1
        await resumeAndHydrateActiveNode()
        syncAggregateConnectionToUiModel()
        pullUiModelSections([.onboarding, .iui])
        return sasCode
    }

    func unpairDevice() async {
        await connectionManager.unpair()
        lastPairingSasCode = nil
        pendingDeepLinkPairingURI = nil
        activeNodePeerId = nil
        activeChatTarget = nil
        inbox = .empty
        pulse = .empty
        pulseSourcePeerId = nil
        swarmTreesByKey.removeAll()
        chatThreads.resetAll()
        pendingActionItemIds.removeAll()
        iuiView = nil
        iuiViewPeerId = nil
        filePreviewRequestSeq &+= 1
        activeFilePreviewPath = nil
        activeFilePreviewLine = nil
        if let uiModel, let upd = try? uiModel.dispatchIntent(.object(["intent": .string("close_file_drawer")])) {
            pullUiModelSections(upd.dirty.union(.fileDrawer))
        } else {
            fileDrawer = nil
        }
        lastAppliedComposerTextVersion = (try? uiModel?.readComposer())?.textVersion ?? 0
        syncPairedPeersToUiModel([], clearGatewayNodesWhenEmpty: true)
        syncAggregateConnectionToUiModel()
        pullUiModelSections([.onboarding])
        errorBanner = nil
        statusNotice = nil
        selectionTick += 1
    }

    // MARK: - Node Selection, Dialing & Refresh

    func selectActiveNode(_ peerId: String) {
        guard !peerId.isEmpty else { return }
        applyActiveNodeSelection(peerId)
        guard !isPreviewMode else { return }
        Task { @MainActor in
            await hydrateAfterNodeSelection(peerId)
        }
    }

    /// Deterministic async equivalent of `selectActiveNode(_:)` so callers/tests can await
    /// connection, snapshot hydration, event-scope subscription, and target history hydration.
    func selectActiveNodeAndHydrate(_ peerId: String) async {
        guard !peerId.isEmpty else { return }
        applyActiveNodeSelection(peerId)
        guard !isPreviewMode else { return }
        await hydrateAfterNodeSelection(peerId)
    }

    private func applyActiveNodeSelection(_ peerId: String) {
        activeNodePeerId = peerId
        if activeChatTarget == nil || activeChatTarget?.nodePeerId != peerId {
            activeChatTarget = .chiefOfStaff(nodePeerId: peerId)
        }
        selectionTick += 1
    }

    private func hydrateAfterNodeSelection(_ peerId: String) async {
        await connectAndHydrateNode(peerId)
        guard activeNodePeerId == peerId else { return }
        let target = effectiveChatTarget
        guard target.nodePeerId == peerId else { return }
        await subscribeToTargetScope(target)
        guard activeNodePeerId == peerId, effectiveChatTarget == target else { return }
        await hydrateTargetHistory(target)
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
            syncAggregateConnectionToUiModel()
            _ = try? await connectionManager.subscribeEvents(peerId: peerId, scope: .global)
            await hydrateNodeSnapshots(peerId: peerId)
            syncAggregateConnectionToUiModel()
            errorBanner = nil
        } catch let err as EpsilonFFIError where err.isRevokedError {
            syncPairedPeersToUiModel(connectionManager.knownPeers)
            syncAggregateConnectionToUiModel()
            errorBanner = "This device was revoked by \(nodeLabel(for: peerId)). Re-pair with a fresh owner_device bundle."
            errorTick += 1
        } catch {
            // Node may be asleep; Offline Note mode remains usable cleanly without harsh failure.
            syncAggregateConnectionToUiModel()
            await refreshPulseWithLocalNodeTelemetry()
        }
    }

    /// Bug #5 fix: Drive node hydration via Rust `UiModel.bootstrap()` with canonical `inbox.list`
    /// params, `user_agent.status` (`user_agent.session_id`), `mesh.gateway.snapshot`, and `project.list`.
    private func hydrateNodeSnapshots(peerId: String) async {
        let bootstrapEffects = (try? uiModel?.bootstrap().effects) ?? []
        let bootstrapReqIdByMethod: [String: UInt64] = Dictionary(
            bootstrapEffects.compactMap { eff -> (String, UInt64)? in
                guard eff.effect == "rpc_call", let m = eff.method, let id = eff.id else { return nil }
                return (m, id)
            },
            uniquingKeysWith: { first, _ in first }
        )

        async let inboxResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "inbox.list",
            params: .object([
                "pending_only": .bool(false),
                "include_remote": .bool(true),
                "include_snoozed": .bool(true),
                "include_resolved": .bool(true)
            ])
        )
        async let gatewayResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "mesh.gateway.snapshot",
            params: .object(["refresh_remote": .bool(true)])
        )
        async let projectResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "project.list",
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
        async let meshListResult: JSONValue? = try? connectionManager.rpcCall(
            peerId: peerId,
            method: "mesh.list",
            params: .object([:])
        )

        let (rawInbox, rawGateway, rawProjects, rawSwarms, rawUA, rawMeshList) = await (
            inboxResult, gatewayResult, projectResult, swarmsResult, uaResult, meshListResult
        )

        // Feed bootstrap RPC responses into Rust `UiModel` so Sidebar, Inbox, Onboarding, and Diagnostics stay canonical.
        func feedBootstrap(_ method: String, _ payload: JSONValue?) {
            guard let uiModel, let payload, let reqId = bootstrapReqIdByMethod[method] else { return }
            if let upd = try? uiModel.applyWire(.object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("response"),
                    "id": .uint(reqId),
                    "result": payload
                ])
            ])) {
                pullUiModelSections(upd.dirty)
            }
        }
        feedBootstrap("inbox.list", rawInbox)
        feedBootstrap("mesh.gateway.snapshot", rawGateway)
        let effectiveMeshList: JSONValue = {
            if let rawMeshList,
               let arr = rawMeshList.objectValue?["peers"]?.arrayValue ?? rawMeshList.arrayValue,
               !arr.isEmpty {
                return rawMeshList
            }
            return buildMeshListPayload(from: connectionManager.knownPeers)
        }()
        feedBootstrap("mesh.list", effectiveMeshList)
        feedBootstrap("project.list", rawProjects)
        feedBootstrap("swarm.list", rawSwarms)
        feedBootstrap("user_agent.status", rawUA)
        pullUiModelSections([.onboarding])

        if let rawProjects {
            ingestProjectsPayload(rawProjects)
        }
        if let rawGateway {
            ingestGatewayBoundariesPayload(rawGateway)
        }
        if let rawInbox {
            reprojectInbox(from: rawInbox)
        }

        // Canonical `user_agent.status` shape: `{"initialized":true,"user_agent":{"session_id":"..."}}`.
        if let rawUA {
            let sid = rawUA.objectValue?["user_agent"]?.objectValue?["session_id"]?.stringValue
                ?? rawUA.objectValue?["session_id"]?.stringValue
            if let sid, !sid.isEmpty {
                chatThreads.registerChiefOfStaffSession(nodePeerId: peerId, sessionId: sid)
            }
        }

        var combinedPulse: [String: JSONValue] = [:]
        if let rawGateway {
            if let nodes = rawGateway.objectValue?["nodes"] {
                combinedPulse["nodes"] = nodes
            }
            if let budgets = rawGateway.objectValue?["budgets"] {
                combinedPulse["budgets"] = budgets
            }
        }
        if let rawProjects, let projects = rawProjects.objectValue?["projects"] {
            combinedPulse["projects"] = projects
        }
        if let rawSwarms {
            if let swarms = rawSwarms.objectValue?["swarms"] {
                combinedPulse["swarms"] = swarms
            } else if case .array = rawSwarms {
                combinedPulse["swarms"] = rawSwarms
            }
        }
        if !combinedPulse.isEmpty {
            reprojectPulse(from: .object(combinedPulse), sourcePeerId: peerId)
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

    func hydrateTargetHistory(_ target: ChatTarget) async {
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

    /// Extract entry and tool-call timestamps (`id` / `call_id` -> `ts_ms`) from a raw `session.open`
    /// RPC payload so hydrated Rust `TranscriptSnapshotDTO` items keep their real historical dates.
    static func extractEntryTimestamps(from rawSessionOpen: JSONValue) -> [String: UInt64] {
        var timestamps: [String: UInt64] = [:]
        guard let root = rawSessionOpen.objectValue else { return timestamps }
        let entryLists: [[JSONValue]] = [
            root["entries"]?.arrayValue,
            root["tail_entries"]?.arrayValue,
            root["active_branch"]?.arrayValue
        ].compactMap { $0 }

        for list in entryLists {
            for entry in list {
                guard let obj = entry.objectValue,
                      let tsMs = obj["ts_ms"]?.uint64Value,
                      tsMs > 0
                else {
                    continue
                }
                if let id = obj["id"]?.stringValue, !id.isEmpty {
                    timestamps[id] = tsMs
                }
                if let kind = obj["kind"]?.objectValue {
                    if let callId = kind["call_id"]?.stringValue, !callId.isEmpty {
                        timestamps[callId] = timestamps[callId] ?? tsMs
                    }
                    if let parts = kind["parts"]?.arrayValue {
                        for part in parts {
                            if let partObj = part.objectValue,
                               let callId = partObj["call_id"]?.stringValue,
                               !callId.isEmpty
                            {
                                timestamps[callId] = timestamps[callId] ?? tsMs
                            }
                        }
                    }
                }
            }
        }
        return timestamps
    }

    /// Bug #1 (P0) fix: Hydrate session history strictly through Rust `UiModel`'s canonical
    /// `TranscriptSnapshotDTO` (preserving all user messages, assistant turns, tool cards, and timestamps!).
    func hydrateSessionEntries(
        peerId: String,
        sessionId: String,
        senderLabel: String,
        thread: ChatThreadState
    ) async {
        guard let raw = try? await connectionManager.rpcCall(
            peerId: peerId,
            method: "session.open",
            params: .object([
                "session_id": .string(sessionId),
                "tail_limit": .uint(120),
                "include_active_branch": .bool(false)
            ])
        ) else {
            return
        }

        let timestampsByEntryId = Self.extractEntryTimestamps(from: raw)

        if let uiModel,
           let openUpdate = try? uiModel.dispatchUiEvent(.object([
               "type": .string("open_session"),
               "session_id": .string(sessionId)
           ])),
           let rpcEffect = openUpdate.effects.first(where: { $0.effect == "rpc_call" && $0.method == "session.open" }),
           let reqId = rpcEffect.id,
           let applied = try? uiModel.applyWire(.object([
               "input": .string("server_frame"),
               "frame": .object([
                   "frame": .string("response"),
                   "id": .uint(reqId),
                   "result": raw
               ])
           ])) {
            pullUiModelSections(applied.dirty.union([.iui, .onboarding]), sourcePeerId: peerId)
            if let snapshot = try? uiModel.readTranscript() {
                thread.applyTranscriptSnapshot(
                    snapshot,
                    senderLabel: senderLabel,
                    timestampsByEntryId: timestampsByEntryId
                )
                return
            }
        }

        // Canonical typed SessionOpenResponse decode fallback (still preserves all user + assistant turns).
        if let decoded = try? raw.decode(SessionOpenResponse.self) {
            for entry in decoded.displayEntries {
                switch entry.kind.type {
                case "user_message":
                    let text = entry.kind.text ?? ""
                    guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
                    thread.appendCommittedMessage(
                        ChatMessage(id: entry.id, role: .user, senderLabel: nil, rawText: text, tsMs: entry.tsMs)
                    )
                case "assistant_turn":
                    let text = (entry.kind.parts ?? [])
                        .compactMap { $0.kind == "text" ? $0.text : nil }
                        .joined(separator: "\n")
                    guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
                    thread.appendCommittedMessage(
                        ChatMessage(id: entry.id, role: .assistant, senderLabel: senderLabel, rawText: text, tsMs: entry.tsMs)
                    )
                case "system_notice":
                    let body = entry.kind.body ?? ""
                    guard !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
                    let trimmedSource = (entry.kind.source ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    thread.appendCommittedMessage(
                        ChatMessage(
                            id: entry.id,
                            role: .system,
                            senderLabel: trimmedSource.isEmpty ? "System" : trimmedSource,
                            rawText: body,
                            tsMs: entry.tsMs
                        )
                    )
                default:
                    break
                }
            }
            thread.hasLoadedHistory = true
        }
    }

    /// Sends a message to `target` over `/epsilon/rpc/1` when connected, or falls back seamlessly
    /// to a signed, AEAD-sealed `/v2` `PendingIntent` offline note when the node is asleep.
    func sendMessage(for target: ChatTarget) async {
        let thread = chatThreads.thread(for: target)
        let trimmed = thread.draftText.trimmingCharacters(in: .whitespacesAndNewlines)
        let handoff = thread.activeHandoffCard
        guard !trimmed.isEmpty || handoff != nil else { return }
        guard !thread.isSending else { return }

        // Bug #2 (P0): Fail-closed ADR 0024 writable-peer enforcement (blocks EphemeralVm & revoked peers).
        let check = writability(for: target.nodePeerId, allowOfflineSleepQueue: true)
        guard check.isWritable else {
            thread.threadError = check.readOnlyMessage ?? "Target peer is read-only"
            errorBanner = thread.threadError
            errorTick += 1
            return
        }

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

        let originalDraft = thread.draftText
        let originalHandoff = thread.activeHandoffCard
        let originalMentions = thread.boardMentions
        let originalUrgent = thread.boardUrgent
        let capturedMentions = Array(originalMentions).sorted()
        let capturedUrgent = originalUrgent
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
                if thread.draftText.isEmpty {
                    thread.draftText = originalDraft
                }
                if thread.activeHandoffCard == nil {
                    thread.activeHandoffCard = originalHandoff
                }
                if thread.boardMentions.isEmpty {
                    thread.boardMentions = originalMentions
                }
                if !thread.boardUrgent {
                    thread.boardUrgent = originalUrgent
                }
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
            urgent: capturedUrgent,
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
        let preSendCommittedIds = Set(thread.committedMessages.map(\.id))
        let normalizedText = text.trimmingCharacters(in: .whitespacesAndNewlines)

        func wasPersistedDuringSend() -> Bool {
            thread.committedMessages.contains { msg in
                !preSendCommittedIds.contains(msg.id)
                    && !msg.isOptimisticLocal
                    && msg.role == .user
                    && msg.rawText.trimmingCharacters(in: .whitespacesAndNewlines) == normalizedText
            }
        }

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
            let persistedEntryId = result.objectValue?["user_entry_id"]?.stringValue
                ?? result.objectValue?["entry_id"]?.stringValue
            if let entryId = persistedEntryId, !entryId.isEmpty {
                thread.appendCommittedMessage(
                    ChatMessage(id: entryId, role: .user, rawText: text, tsMs: nowMs)
                )
            } else if !wasPersistedDuringSend() {
                thread.appendCommittedMessage(
                    ChatMessage(
                        id: "user-\(nowMs)",
                        role: .user,
                        rawText: text,
                        tsMs: nowMs,
                        isOptimisticLocal: true
                    )
                )
            }

        case .agentSession(let peerId, _, _, let sessionId):
            let params: JSONValue = .object([
                "session_id": .string(sessionId),
                "text": .string(text),
                "mode": .string(mode.rawValue),
                "wait": .bool(false)
            ])
            let result = try await connectionManager.rpcCall(
                peerId: peerId,
                method: "session.prompt",
                params: params
            )
            let persistedEntryId = result.objectValue?["user_entry_id"]?.stringValue
                ?? result.objectValue?["entry_id"]?.stringValue
            if let entryId = persistedEntryId, !entryId.isEmpty {
                thread.appendCommittedMessage(
                    ChatMessage(id: entryId, role: .user, rawText: text, tsMs: nowMs)
                )
            } else if !wasPersistedDuringSend() {
                thread.appendCommittedMessage(
                    ChatMessage(
                        id: "user-\(nowMs)",
                        role: .user,
                        rawText: text,
                        tsMs: nowMs,
                        isOptimisticLocal: true
                    )
                )
            }

        case .swarmBoard(let peerId, let swarmId, _):
            var paramsObj: [String: JSONValue] = [
                "swarm_id": .string(swarmId),
                "from": .string("user"),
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
            let entryObj = result.objectValue?["entry"]?.objectValue
                ?? result.objectValue?["message"]?.objectValue
            let resolvedSeq = entryObj?["seq"]?.uint64Value
                ?? result.objectValue?["seq"]?.uint64Value
            let resolvedTsMs = entryObj?["ts_ms"]?.uint64Value
                ?? result.objectValue?["ts_ms"]?.uint64Value
                ?? nowMs
            if let seq = resolvedSeq {
                thread.appendCommittedMessage(
                    ChatMessage(
                        id: "board-\(swarmId)-\(seq)",
                        role: .user,
                        rawText: text,
                        tsMs: resolvedTsMs,
                        mentions: mentions
                    )
                )
            } else if !wasPersistedDuringSend() {
                thread.appendCommittedMessage(
                    ChatMessage(
                        id: "board-\(swarmId)-local-\(nowMs)",
                        role: .user,
                        rawText: text,
                        tsMs: resolvedTsMs,
                        mentions: mentions,
                        isOptimisticLocal: true
                    )
                )
            }
        }
    }

    private func sendOfflineNoteMessage(
        target: ChatTarget,
        text: String,
        mentions: [String],
        urgent: Bool = false,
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
                body: text,
                urgent: urgent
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
        let check = writability(for: target.nodePeerId)
        guard check.isWritable else {
            thread.threadError = check.readOnlyMessage ?? "Target peer is read-only"
            errorTick += 1
            return
        }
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
                    "reason": .string("cancelled by user on iOS")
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
        let writeCheck = writability(for: targetPeerId, allowOfflineSleepQueue: true)
        guard writeCheck.isWritable else {
            errorBanner = writeCheck.readOnlyMessage ?? "Target peer is fail-closed read-only."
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
        let writeCheck = writability(for: peerId, allowOfflineSleepQueue: true)
        guard writeCheck.isWritable else {
            errorBanner = writeCheck.readOnlyMessage ?? "Target peer is fail-closed read-only."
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
                    actor: "user",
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
                body: text,
                selectedChoices: choiceIds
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
        let writeCheck = writability(for: peerId)
        guard writeCheck.isWritable else {
            errorBanner = writeCheck.readOnlyMessage ?? "Target peer is fail-closed read-only."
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
                    actor: "user",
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
            let detail = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
            errorBanner = detail.isEmpty ? "Failed to update card triage." : detail
            errorTick += 1
            return false
        }
    }

    var projectBoundarySets: (standard: Set<String>, sealed: Set<String>) {
        InboxNotificationPolicy.partitionProjectBoundaries(
            projects: Array(knownProjectsBySlug.values),
            cosAgents: Array(projectCosBySlug.values)
        )
    }

    /// Test & hydration helper to register loaded project and `cos.<slug>` privacy boundaries.
    func setProjectBoundaries(projects: [ProjectRecord], cosAgents: [CosSummary] = []) {
        var nextProjects: [String: ProjectRecord] = [:]
        for p in projects {
            nextProjects[p.slug] = p
        }
        var nextCos: [String: CosSummary] = [:]
        for c in cosAgents {
            if let slug = c.project?.trimmingCharacters(in: .whitespacesAndNewlines), !slug.isEmpty {
                nextCos[slug] = c
            } else if c.cosId.hasPrefix("cos.") {
                nextCos[String(c.cosId.dropFirst(4))] = c
            }
        }
        knownProjectsBySlug = nextProjects
        projectCosBySlug = nextCos
    }

    private func ingestProjectsPayload(_ rawProjects: JSONValue) {
        let projectsVal = rawProjects.objectValue?["projects"] ?? rawProjects
        guard let data = try? JSONEncoder().encode(projectsVal),
              let decoded = try? JSONDecoder().decode([ProjectRecord].self, from: data) else {
            return
        }
        for p in decoded {
            knownProjectsBySlug[p.slug] = p
        }
    }

    private func ingestGatewayBoundariesPayload(_ rawGateway: JSONValue) {
        guard let nodesVal = rawGateway.objectValue?["nodes"],
              let data = try? JSONEncoder().encode(nodesVal),
              let decodedNodes = try? JSONDecoder().decode([MeshGatewayNode].self, from: data) else {
            return
        }
        for node in decodedNodes {
            for p in node.projects {
                knownProjectsBySlug[p.slug] = p
            }
            for c in node.cosAgents {
                if let slug = c.project?.trimmingCharacters(in: .whitespacesAndNewlines), !slug.isEmpty {
                    projectCosBySlug[slug] = c
                } else if c.cosId.hasPrefix("cos.") {
                    projectCosBySlug[String(c.cosId.dropFirst(4))] = c
                }
            }
        }
    }

    private func resolvedProjectSlug(for item: MobileInboxItem) -> String? {
        if let raw = item.projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            return raw
        }
        if let metaSlug = (item.metadata["project_slug"] ?? item.metadata["project"])?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !metaSlug.isEmpty {
            return metaSlug
        }
        // Peer-qualified swarm lookup ONLY — NEVER cross-match a remote item's bare swarmId
        // against another peer's swarm!
        if !item.swarmId.isEmpty {
            let itemPeer = item.peerId?.trimmingCharacters(in: .whitespacesAndNewlines)
            let matched = pulse.swarms.first(where: { swarm in
                guard swarm.swarmId == item.swarmId else { return false }
                if let itemPeer, !itemPeer.isEmpty {
                    return swarm.nodePeerId == itemPeer
                }
                return swarm.nodePeerId == nil || swarm.nodePeerId == effectiveActiveNodePeerId
            })?.projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let matched, !matched.isEmpty {
                return matched
            }
        }
        return nil
    }

    /// Single-Voice & fail-closed Discuss routing (`Upward Escalation Phase 1`):
    /// - Routes directly to enabled & reachable `cos.<slug>` when available.
    /// - Fails closed with a calm banner on `Sealed`, `project_sealed=true`, or unknown project
    ///   boundary (NEVER routes to Global CoS!).
    @discardableResult
    func discussItem(_ item: MobileInboxItem) -> DiscussRoutingDecision {
        let projectSlug = resolvedProjectSlug(for: item)
        let boundaries = projectBoundarySets
        let cos = projectSlug.flatMap { projectCosBySlug[$0] }
        let itemPeer = item.peerId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isRemotePeer = !itemPeer.isEmpty && itemPeer != "local"
        let hasUnverifiedScope = (projectSlug == nil) && (!item.swarmId.isEmpty || isRemotePeer)

        let decision = InboxNotificationPolicy.resolveDiscussRouting(
            projectSlug: projectSlug,
            isSealedHint: item.isSealedHint,
            knownStandardProjectSlugs: boundaries.standard,
            knownSealedProjectSlugs: boundaries.sealed,
            projectCos: cos,
            hasUnverifiedScope: hasUnverifiedScope,
            isPinnedNodeOnline: { peerId in
                let st = self.connectionManager.status(for: peerId)
                switch st {
                case .directQuic, .relayQuic:
                    return true
                default:
                    return self.pulse.nodes
                        .first(where: { $0.peerId == peerId })?
                        .status
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased() == "online"
                }
            },
            pinnedNodeLabel: { peerId in
                self.knownNodes.first(where: { $0.peerId == peerId })?.label
                    ?? self.pulse.nodes.first(where: { $0.peerId == peerId })?.label
                    ?? peerId
            }
        )

        switch decision {
        case .failClosed(let banner):
            // FAIL CLOSED: never switch to Global CoS and never attach Sealed/unknown card!
            errorBanner = banner
            errorTick += 1
            return decision

        case .routeToProjectCos(let slug, let sessionId, let pinnedPeerId):
            let peerId = pinnedPeerId ?? item.peerId ?? effectiveActiveNodePeerId ?? "local"
            let target = ChatTarget.agentSession(
                nodePeerId: peerId,
                swarmId: nil,
                agentName: "cos.\(slug)",
                sessionId: sessionId
            )
            let thread = chatThreads.thread(for: target)
            thread.activeHandoffCard = item
            selectChatTarget(target, switchToChatTab: true)
            return decision

        case .routeToGlobalCos:
            let peerId = item.peerId ?? effectiveActiveNodePeerId ?? "local"
            let target = ChatTarget.chiefOfStaff(nodePeerId: peerId)
            let thread = chatThreads.thread(for: target)
            thread.activeHandoffCard = item
            selectChatTarget(target, switchToChatTab: true)
            return decision
        }
    }

    func handoffToChiefOfStaff(_ item: MobileInboxItem) {
        _ = discussItem(item)
    }

    /// Jumps from an Inbox card directly to the originating Swarm Board or Agent session.
    /// NEVER falls back to Global CoS for `Sealed` or unknown-boundary items!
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
            let swarmLabel = pulse.swarms.first(where: {
                $0.swarmId == swarmId && ($0.nodePeerId == nil || $0.nodePeerId == peerId)
            })?.label ?? swarmId
            selectChatTarget(
                .swarmBoard(nodePeerId: peerId, swarmId: swarmId, label: swarmLabel),
                switchToChatTab: true
            )
        } else {
            _ = discussItem(item)
        }
    }

    func triggerSelectionHaptic() {
        selectionTick += 1
    }

    // MARK: - Event Routing & Rust Projections

    private func handleMeshCallbackEvent(_ event: MeshCallbackEvent) {
        switch event {
        case .connectionState(_, let state, _, _, _, _, _, _):
            if state.lowercased() == "revoked" {
                syncPairedPeersToUiModel(connectionManager.knownPeers)
            }
            syncAggregateConnectionToUiModel()
            Task { @MainActor in
                await refreshPulseWithLocalNodeTelemetry()
            }

        case .daemonEvent(let peerId, _, _, _, let parsed):
            // 1. Avoid double-appending streaming chunks already drained via Rust UiModel hot patches
            //    for the active session (since `mesh_client.rs` forwards to both callbacks).
            let handledByUiModelHotPatch: Bool = {
                guard uiModel != nil, let activeSid = conversationHeader?.sessionId else { return false }
                switch parsed {
                case .turnTextDelta(let sid, _),
                     .thoughtDelta(let sid, _),
                     .bashOutputChunk(let sid, _, _, _):
                    return sid == activeSid && targetMatchesSession(effectiveChatTarget, sessionId: activeSid)
                default:
                    return false
                }
            }()
            if !handledByUiModelHotPatch {
                chatThreads.ingestDaemonEvent(peerId: peerId, event: parsed, activeTarget: activeChatTarget)
            }

            // 2. Update Inbox / Pulse / SwarmTree state on Global & Swarm events.
            switch parsed {
            case .memberStateChanged(let swarmId, let member, let state):
                updateSwarmTreeMemberState(nodePeerId: peerId, swarmId: swarmId, member: member, state: state)

            case .snapshotCatchUp(let scopeKind, _, _, let snapshot):
                if scopeKind == "global" {
                    reprojectFromCatchUpSnapshot(snapshot, sourcePeerId: peerId)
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
            if !isPreviewMode {
                let boundaries = projectBoundarySets
                notificationManager.notifyNewItems(
                    projected.items,
                    knownStandardProjectSlugs: boundaries.standard,
                    knownSealedProjectSlugs: boundaries.sealed
                )
            }
        }
    }

    func reprojectPulse(from rawValue: JSONValue, sourcePeerId: String? = nil) {
        guard let json = try? rawValue.jsonString() else { return }
        if var projected = try? EpsilonFFI.parseSwarmPulseSnapshot(rawJSON: json) {
            let resolvedSource = (sourcePeerId?.isEmpty == false) ? sourcePeerId : nil
            if let resolvedSource {
                pulseSourcePeerId = resolvedSource
                let taggedSwarms = projected.swarms.map { swarm -> PulseSwarmView in
                    if let existingPeer = swarm.nodePeerId, !existingPeer.isEmpty {
                        return swarm
                    }
                    return PulseSwarmView(
                        swarmId: swarm.swarmId,
                        label: swarm.label,
                        projectSlug: swarm.projectSlug,
                        nodePeerId: resolvedSource,
                        coordinatorSessionId: swarm.coordinatorSessionId,
                        status: swarm.status,
                        memberCount: swarm.memberCount,
                        activeWorkers: swarm.activeWorkers,
                        openCards: swarm.openCards,
                        stalledCount: swarm.stalledCount
                    )
                }
                projected = SwarmPulseProjection(
                    summary: projected.summary,
                    nodes: projected.nodes,
                    projects: projected.projects,
                    swarms: taggedSwarms,
                    boardHighlights: projected.boardHighlights
                )
            }
            pulse = projected
        }
    }

    func setTestAgentsRoster(_ roster: AgentsRosterViewDTO?) {
        agentsRoster = roster
    }

    func setTestPulse(_ projection: SwarmPulseProjection, sourcePeerId: String? = nil) {
        pulseSourcePeerId = (sourcePeerId?.isEmpty == false) ? sourcePeerId : nil
        pulse = projection
    }

    private func reprojectFromCatchUpSnapshot(_ snapshot: JSONValue, sourcePeerId: String? = nil) {
        guard let obj = snapshot.objectValue else { return }
        if let inboxVal = obj["inbox"] ?? obj["projection"] {
            reprojectInbox(from: inboxVal)
        } else if obj["cards"] != nil || obj["approvals"] != nil {
            reprojectInbox(from: snapshot)
        }
        if obj["nodes"] != nil || obj["swarms"] != nil || obj["projects"] != nil {
            reprojectPulse(from: snapshot, sourcePeerId: sourcePeerId)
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
            store.syncPairedPeersToUiModel(summary.knownPeers)
            store.syncAggregateConnectionToUiModel()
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

extension FileDrawerViewDTO {
    var open: Bool { drawer.open }
    var uri: String? { drawer.uri }
    var title: String { drawer.title }
    var loading: Bool { drawer.loading }
    var error: String? { drawer.error }
    var contentText: String? { drawer.contentText }
    var contentDataUri: String? { drawer.contentDataUri }
    var truncated: Bool { drawer.truncated }
    var totalLines: UInt32? { drawer.totalLines }
    var driftStatus: String? { drawer.driftStatus }
}
#endif
