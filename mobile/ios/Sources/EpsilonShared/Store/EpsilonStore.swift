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
/// (Stage 1 locked public API seam — full live RPC/event implementation owned by Director 1 / `eng-models-and-store`.)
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

    // MARK: - Transport

    public let transport: any EpsilonTransport

    public init(transport: any EpsilonTransport = UnixSocketRpcClient()) {
        self.transport = transport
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

    // MARK: - Lifecycle & Navigation (Seam Stubs — Implemented by Director 1)

    public func start() async {}

    public func stop() async {
        await transport.disconnect()
    }

    public func refreshAll(refreshRemote: Bool = true) async {}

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

    public func refreshInbox() async {}
    public func approveInbox(item: InboxProjectionItem, forSwarm: Bool) async {}
    public func denyInbox(item: InboxProjectionItem, reason: String? = nil) async {}
    public func respondCard(item: InboxProjectionItem, choice: String?, text: String?) async {}
    public func snoozeInbox(item: InboxProjectionItem, preset: SnoozePreset) async {}
    public func unsnoozeInbox(item: InboxProjectionItem) async {}
    public func discussWithChiefOfStaff(item: InboxProjectionItem) async { await openChiefOfStaff() }

    // MARK: - Chat & Chief of Staff Actions

    public func openChiefOfStaff() async {}
    public func openSession(peerId: String, sessionId: String, title: String? = nil) async {
        activeSessionPeerId = peerId
        activeSessionId = sessionId
    }
    public func sendPrompt(text: String, mode: String = "follow_up") async {}
    public func interruptActiveSession() async {}

    // MARK: - Swarm & Board Actions

    public func openSwarm(peerId: String, swarmId: String) async {
        activeSwarmPeerId = peerId
        activeSwarmId = swarmId
    }
    public func refreshActiveSwarm() async {}
    public func postBoardMessage(body: String, to: [String] = [], urgent: Bool = false) async {}
}
