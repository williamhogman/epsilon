import Foundation

// MARK: - DirtySections Bitmask (Matches crates/epsilon-ui-model/src/state.rs)

/// 32-bit dirty-section bitmask mirroring `epsilon_ui_model::DirtySections`.
public struct DirtySections: OptionSet, Sendable, Hashable, Codable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.rawValue = try container.decode(UInt32.self)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    public static let none               = DirtySections([])
    public static let streamingTail      = DirtySections(rawValue: 1 << 0)
    public static let palette            = DirtySections(rawValue: 1 << 1)
    public static let slashMenu          = DirtySections(rawValue: 1 << 2)
    public static let transcriptFull     = DirtySections(rawValue: 1 << 3)
    public static let conversationHeader = DirtySections(rawValue: 1 << 4)
    public static let board              = DirtySections(rawValue: 1 << 5)
    public static let sidebarTree        = DirtySections(rawValue: 1 << 6)
    public static let modal              = DirtySections(rawValue: 1 << 7)
    public static let diagnostics        = DirtySections(rawValue: 1 << 8)
    public static let shellChrome        = DirtySections(rawValue: 1 << 9)
    public static let composer           = DirtySections(rawValue: 1 << 10)
    public static let inbox              = DirtySections(rawValue: 1 << 11)
    public static let agentsRoster       = DirtySections(rawValue: 1 << 12)
    public static let inspector          = DirtySections(rawValue: 1 << 13)
    public static let fileDrawer         = DirtySections(rawValue: 1 << 14)
    public static let voiceBar           = DirtySections(rawValue: 1 << 15)
    public static let toasts             = DirtySections(rawValue: 1 << 16)
    public static let iui                = DirtySections(rawValue: 1 << 17)
    public static let onboarding         = DirtySections(rawValue: 1 << 18)
    public static let allSections        = DirtySections(rawValue: 0x7_FFFF)
}

// MARK: - Surface Capabilities

public struct SurfaceCapabilities: Sendable, Codable, Equatable {
    public let surface: String
    public let viewportWidth: UInt16
    public let viewportHeight: UInt16
    public let compactWidth: Bool
    public let supportsHover: Bool
    public let supportsMultiPane: Bool
    public let supportsInlineDrawer: Bool
    public let supportsNativeVoice: Bool
    public let supportsFilePreview: Bool
    public let supportsRichMarkdown: Bool
    public let supportsKeyboardShortcuts: Bool
    public let supportsHaptics: Bool
    public let maxVisiblePanes: UInt8

    enum CodingKeys: String, CodingKey {
        case surface
        case viewportWidth = "viewport_width"
        case viewportHeight = "viewport_height"
        case compactWidth = "compact_width"
        case supportsHover = "supports_hover"
        case supportsMultiPane = "supports_multi_pane"
        case supportsInlineDrawer = "supports_inline_drawer"
        case supportsNativeVoice = "supports_native_voice"
        case supportsFilePreview = "supports_file_preview"
        case supportsRichMarkdown = "supports_rich_markdown"
        case supportsKeyboardShortcuts = "supports_keyboard_shortcuts"
        case supportsHaptics = "supports_haptics"
        case maxVisiblePanes = "max_visible_panes"
    }

    public init(
        surface: String,
        viewportWidth: UInt16,
        viewportHeight: UInt16,
        compactWidth: Bool,
        supportsHover: Bool,
        supportsMultiPane: Bool,
        supportsInlineDrawer: Bool,
        supportsNativeVoice: Bool,
        supportsFilePreview: Bool,
        supportsRichMarkdown: Bool,
        supportsKeyboardShortcuts: Bool,
        supportsHaptics: Bool,
        maxVisiblePanes: UInt8
    ) {
        self.surface = surface
        self.viewportWidth = viewportWidth
        self.viewportHeight = viewportHeight
        self.compactWidth = compactWidth
        self.supportsHover = supportsHover
        self.supportsMultiPane = supportsMultiPane
        self.supportsInlineDrawer = supportsInlineDrawer
        self.supportsNativeVoice = supportsNativeVoice
        self.supportsFilePreview = supportsFilePreview
        self.supportsRichMarkdown = supportsRichMarkdown
        self.supportsKeyboardShortcuts = supportsKeyboardShortcuts
        self.supportsHaptics = supportsHaptics
        self.maxVisiblePanes = maxVisiblePanes
    }

    public static func macOS(width: UInt16 = 1440, height: UInt16 = 900) -> SurfaceCapabilities {
        SurfaceCapabilities(
            surface: "mac_os",
            viewportWidth: width,
            viewportHeight: height,
            compactWidth: width < 720,
            supportsHover: true,
            supportsMultiPane: true,
            supportsInlineDrawer: true,
            supportsNativeVoice: true,
            supportsFilePreview: true,
            supportsRichMarkdown: true,
            supportsKeyboardShortcuts: true,
            supportsHaptics: false,
            maxVisiblePanes: 3
        )
    }

    public static func iOS(width: UInt16 = 393, height: UInt16 = 852) -> SurfaceCapabilities {
        SurfaceCapabilities(
            surface: "ios",
            viewportWidth: width,
            viewportHeight: height,
            compactWidth: width < 720,
            supportsHover: false,
            supportsMultiPane: width >= 720,
            supportsInlineDrawer: false,
            supportsNativeVoice: true,
            supportsFilePreview: true,
            supportsRichMarkdown: true,
            supportsKeyboardShortcuts: false,
            supportsHaptics: true,
            maxVisiblePanes: width >= 720 ? 2 : 1
        )
    }
}

// MARK: - Core Shared Primitives (SwarmKey, TargetNode, Writability, Connection)

public struct SwarmKeyDTO: Sendable, Codable, Hashable {
    public let hostPeer: String?
    public let swarmId: String

    enum CodingKeys: String, CodingKey {
        case hostPeer = "host_peer"
        case swarmId = "swarm_id"
    }

    public init(hostPeer: String? = nil, swarmId: String) {
        self.hostPeer = hostPeer
        self.swarmId = swarmId
    }

    public var stableId: String {
        "\(hostPeer ?? "local"):\(swarmId)"
    }
}

public enum TargetNodeDTO: Sendable, Codable, Equatable, Hashable {
    case local
    case remote(peerId: String)

    enum CodingKeys: String, CodingKey {
        case kind
        case peerId = "peer_id"
    }

    public init(from decoder: any Decoder) throws {
        // Rust `#[serde(tag = "kind", rename_all = "snake_case")] enum TargetNode { Local, Remote(PeerId) }`
        // Note: serde serializes tuple variant `Remote(PeerId)` with `#[serde(tag = "kind")]` or adjacent content;
        // handle both tagged object forms defensively.
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(String.self, forKey: .kind)
        if kind == "local" {
            self = .local
        } else {
            let peer = try container.decodeIfPresent(String.self, forKey: .peerId) ?? ""
            self = .remote(peerId: peer)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .local:
            try container.encode("local", forKey: .kind)
        case .remote(let peerId):
            try container.encode("remote", forKey: .kind)
            try container.encode(peerId, forKey: .peerId)
        }
    }

    public var peerId: String? {
        if case .remote(let peerId) = self { return peerId }
        return nil
    }
}

public struct ReadOnlyReasonDTO: Sendable, Codable, Equatable, Hashable {
    public let reason: String
    public let state: String?

    public init(reason: String, state: String? = nil) {
        self.reason = reason
        self.state = state
    }

    public var userMessage: String {
        switch reason {
        case "peer_unknown":
            return "Read-only remote peer (unknown node) — mutations are disabled"
        case "peer_revoked":
            return "Peer revoked — mutations are blocked (fail-closed)"
        case "peer_offline":
            return "Remote peer is offline — mutations are disabled"
        case "peer_unhealthy":
            return "Remote peer is unhealthy — mutations are disabled"
        case "ephemeral_vm_read_only":
            return "Ephemeral VM peer is fail-closed read-only — mutations are disabled"
        case "method_local_only":
            return "This operation is restricted to the local daemon"
        default:
            return "Target node is read-only — mutations are disabled"
        }
    }
}

public struct WritabilityCheckDTO: Sendable, Codable, Equatable, Hashable {
    public let status: String
    public let reason: ReadOnlyReasonDTO?

    public init(status: String = "writable", reason: ReadOnlyReasonDTO? = nil) {
        self.status = status
        self.reason = reason
    }

    public var isWritable: Bool {
        status == "writable"
    }

    public var readOnlyMessage: String? {
        isWritable ? nil : (reason?.userMessage ?? "Node is read-only or offline")
    }
}

public struct ConnectionStatusDTO: Sendable, Codable, Equatable, Hashable {
    public let state: String
    public let attempt: UInt32?
    public let reason: String?

    public init(state: String, attempt: UInt32? = nil, reason: String? = nil) {
        self.state = state
        self.attempt = attempt
        self.reason = reason
    }

    public var isConnected: Bool { state == "connected" }
}

public struct PeerStreamPhaseDTO: Sendable, Codable, Equatable, Hashable {
    public let phase: String
    public let attempt: UInt32?
    public let transportPath: String?
    public let rttMs: UInt32?
    public let lastSeenSeq: UInt64?
    public let targetSeq: UInt64?
    public let reason: String?
    public let pollIntervalMs: UInt64?
    public let nextPollAtMs: UInt64?
    public let message: String?

    enum CodingKeys: String, CodingKey {
        case phase, attempt, reason, message
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case lastSeenSeq = "last_seen_seq"
        case targetSeq = "target_seq"
        case pollIntervalMs = "poll_interval_ms"
        case nextPollAtMs = "next_poll_at_ms"
    }
}

// MARK: - UiUpdate, UiHotPatch & UiEffect (ui_update.json)

public struct UiHotPatchDTO: Sendable, Codable, Equatable {
    public let kind: String
    public let targetId: String
    public let chunk: String
    public let seq: UInt64

    enum CodingKeys: String, CodingKey {
        case kind
        case targetId = "target_id"
        case chunk
        case seq
    }
}

public struct UiEffectDTO: Sendable, Codable, Equatable {
    public let effect: String
    public let id: UInt64?
    public let targetPeer: String?
    public let method: String?
    public let params: JSONValue?
    public let timeoutMs: UInt64?
    public let scope: EventScope?
    public let afterSeq: UInt64?
    public let approvalId: String?
    public let dispatchId: String?
    public let payloadSha256Hex: String?
    public let decision: String?
    public let reason: String?
    public let source: JSONValue?
    public let key: String?
    public let value: String?
    public let text: String?
    public let notificationId: String?
    public let title: String?
    public let body: String?
    public let urgent: Bool?
    public let style: String?
    public let command: JSONValue?

    enum CodingKeys: String, CodingKey {
        case effect, id, method, params, scope, decision, reason, source, key, value, text, title, body, urgent, style, command
        case targetPeer = "target_peer"
        case timeoutMs = "timeout_ms"
        case afterSeq = "after_seq"
        case approvalId = "approval_id"
        case dispatchId = "dispatch_id"
        case payloadSha256Hex = "payload_sha256_hex"
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.effect = try c.decode(String.self, forKey: .effect)
        self.method = try c.decodeIfPresent(String.self, forKey: .method)
        self.targetPeer = try c.decodeIfPresent(String.self, forKey: .targetPeer)
        self.params = try c.decodeIfPresent(JSONValue.self, forKey: .params)
        self.timeoutMs = try c.decodeIfPresent(UInt64.self, forKey: .timeoutMs)
        self.scope = try c.decodeIfPresent(EventScope.self, forKey: .scope)
        self.afterSeq = try c.decodeIfPresent(UInt64.self, forKey: .afterSeq)
        self.approvalId = try c.decodeIfPresent(String.self, forKey: .approvalId)
        self.dispatchId = try c.decodeIfPresent(String.self, forKey: .dispatchId)
        self.payloadSha256Hex = try c.decodeIfPresent(String.self, forKey: .payloadSha256Hex)
        self.decision = try c.decodeIfPresent(String.self, forKey: .decision)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.source = try c.decodeIfPresent(JSONValue.self, forKey: .source)
        self.key = try c.decodeIfPresent(String.self, forKey: .key)
        self.value = try c.decodeIfPresent(String.self, forKey: .value)
        self.text = try c.decodeIfPresent(String.self, forKey: .text)
        self.title = try c.decodeIfPresent(String.self, forKey: .title)
        self.body = try c.decodeIfPresent(String.self, forKey: .body)
        self.urgent = try c.decodeIfPresent(Bool.self, forKey: .urgent)
        self.style = try c.decodeIfPresent(String.self, forKey: .style)
        self.command = try c.decodeIfPresent(JSONValue.self, forKey: .command)
        if let numId = try? c.decodeIfPresent(UInt64.self, forKey: .id) {
            self.id = numId
            self.notificationId = nil
        } else {
            self.id = nil
            self.notificationId = try? c.decodeIfPresent(String.self, forKey: .id)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(effect, forKey: .effect)
        if let id { try c.encode(id, forKey: .id) }
        else if let notificationId { try c.encode(notificationId, forKey: .id) }
        try c.encodeIfPresent(targetPeer, forKey: .targetPeer)
        try c.encodeIfPresent(method, forKey: .method)
        try c.encodeIfPresent(params, forKey: .params)
        try c.encodeIfPresent(timeoutMs, forKey: .timeoutMs)
        try c.encodeIfPresent(scope, forKey: .scope)
        try c.encodeIfPresent(afterSeq, forKey: .afterSeq)
        try c.encodeIfPresent(approvalId, forKey: .approvalId)
        try c.encodeIfPresent(dispatchId, forKey: .dispatchId)
        try c.encodeIfPresent(payloadSha256Hex, forKey: .payloadSha256Hex)
        try c.encodeIfPresent(decision, forKey: .decision)
        try c.encodeIfPresent(reason, forKey: .reason)
        try c.encodeIfPresent(source, forKey: .source)
        try c.encodeIfPresent(key, forKey: .key)
        try c.encodeIfPresent(value, forKey: .value)
        try c.encodeIfPresent(text, forKey: .text)
        try c.encodeIfPresent(title, forKey: .title)
        try c.encodeIfPresent(body, forKey: .body)
        try c.encodeIfPresent(urgent, forKey: .urgent)
        try c.encodeIfPresent(style, forKey: .style)
        try c.encodeIfPresent(command, forKey: .command)
    }
}

public struct UiUpdateDTO: Sendable, Codable, Equatable {
    public let dirty: DirtySections
    public let patches: [UiHotPatchDTO]
    public let effects: [UiEffectDTO]

    public init(dirty: DirtySections = .none, patches: [UiHotPatchDTO] = [], effects: [UiEffectDTO] = []) {
        self.dirty = dirty
        self.patches = patches
        self.effects = effects
    }
}

// MARK: - 1. ShellChromeView (shell_chrome.json)

public enum AgentTabDTO: String, Sendable, Codable, Hashable, CaseIterable {
    case chat
    case board
}

public struct UiRouteDTO: Sendable, Codable, Equatable, Hashable {
    public let route: String
    public let peerId: String?
    public let nodeId: String?
    public let slug: String?
    public let key: SwarmKeyDTO?
    public let tab: String?
    public let sessionId: String?

    public var isAgentRoute: Bool { route == "agent" }
    public var agentTab: AgentTabDTO? { tab.flatMap(AgentTabDTO.init(rawValue:)) }

    public init(
        route: String,
        peerId: String? = nil,
        nodeId: String? = nil,
        slug: String? = nil,
        key: SwarmKeyDTO? = nil,
        tab: String? = nil,
        sessionId: String? = nil
    ) {
        self.route = route
        self.peerId = peerId
        self.nodeId = nodeId
        self.slug = slug
        self.key = key
        self.tab = tab
        self.sessionId = sessionId
    }

    public static func agent(
        nodeId: String,
        tab: AgentTabDTO = .chat,
        peerId: String? = nil
    ) -> UiRouteDTO {
        UiRouteDTO(
            route: "agent",
            peerId: peerId,
            nodeId: nodeId,
            tab: tab.rawValue
        )
    }

    enum CodingKeys: String, CodingKey {
        case route, slug, key, tab
        case peerId = "peer_id"
        case nodeId = "node_id"
        case sessionId = "session_id"
    }
}

public struct ShellChromeViewDTO: Sendable, Codable, Equatable {
    public let revision: UInt64
    public let layoutMode: String
    public let route: UiRouteDTO
    public let compactTab: String
    public let canPopCompactRoute: Bool
    public let theme: String
    public let sidebarOpen: Bool
    public let inspectorOpen: Bool
    public let diagnosticsOpen: Bool
    public let fileDrawerOpen: Bool
    public let connection: ConnectionStatusDTO
    public let daemonConnected: Bool
    public let healthy: Bool
    public let inboxBadgeCount: Int
    public let activeAgentsCount: Int
    public let totalUnreadMentions: Int

    enum CodingKeys: String, CodingKey {
        case revision, route, theme, connection, healthy
        case layoutMode = "layout_mode"
        case compactTab = "compact_tab"
        case canPopCompactRoute = "can_pop_compact_route"
        case sidebarOpen = "sidebar_open"
        case inspectorOpen = "inspector_open"
        case diagnosticsOpen = "diagnostics_open"
        case fileDrawerOpen = "file_drawer_open"
        case daemonConnected = "daemon_connected"
        case inboxBadgeCount = "inbox_badge_count"
        case activeAgentsCount = "active_agents_count"
        case totalUnreadMentions = "total_unread_mentions"
    }
}

// MARK: - 2. SidebarTreeView (sidebar_tree.json)

public enum SidebarFilterModeDTO: String, Sendable, Codable, Hashable, CaseIterable {
    case active
    case all
}

public struct SwarmTreeRowDTO: Sendable, Codable, Hashable, Identifiable {
    public var id: String { "\(hostPeer ?? "local"):\(sessionId):\(name)" }
    public let name: String
    public let sessionId: String
    public let state: String
    public let model: ModelConfig?
    public let workspaceMode: String?
    public let branch: String?
    public let parent: String?
    public let spawnedBy: String?
    public let hostPeer: String?
    public let depth: Int
    public let prefix: String
    public let isSelected: Bool
    public let roleLabel: String
    public let hasChildren: Bool
    public let isLastSibling: Bool
    public let ancestorContinuations: [Bool]
    public let activeDescendantCount: Int
    public let totalDescendantCount: Int
    public let unreadMentions: Int
    public let isActive: Bool
    public let isRetired: Bool
    public let isCollapsed: Bool

    public init(
        name: String,
        sessionId: String,
        state: String,
        model: ModelConfig?,
        workspaceMode: String?,
        branch: String?,
        parent: String?,
        spawnedBy: String?,
        hostPeer: String?,
        depth: Int,
        prefix: String,
        isSelected: Bool,
        roleLabel: String = "",
        hasChildren: Bool = false,
        isLastSibling: Bool = true,
        ancestorContinuations: [Bool] = [],
        activeDescendantCount: Int = 0,
        totalDescendantCount: Int = 0,
        unreadMentions: Int = 0,
        isActive: Bool = false,
        isRetired: Bool = false,
        isCollapsed: Bool = false
    ) {
        self.name = name
        self.sessionId = sessionId
        self.state = state
        self.model = model
        self.workspaceMode = workspaceMode
        self.branch = branch
        self.parent = parent
        self.spawnedBy = spawnedBy
        self.hostPeer = hostPeer
        self.depth = depth
        self.prefix = prefix
        self.isSelected = isSelected
        self.roleLabel = roleLabel
        self.hasChildren = hasChildren
        self.isLastSibling = isLastSibling
        self.ancestorContinuations = ancestorContinuations
        self.activeDescendantCount = activeDescendantCount
        self.totalDescendantCount = totalDescendantCount
        self.unreadMentions = unreadMentions
        self.isActive = isActive
        self.isRetired = isRetired
        self.isCollapsed = isCollapsed
    }

    enum CodingKeys: String, CodingKey {
        case name, state, model, branch, parent, depth, prefix
        case sessionId = "session_id"
        case workspaceMode = "workspace_mode"
        case spawnedBy = "spawned_by"
        case hostPeer = "host_peer"
        case isSelected = "is_selected"
        case roleLabel = "role_label"
        case hasChildren = "has_children"
        case isLastSibling = "is_last_sibling"
        case ancestorContinuations = "ancestor_continuations"
        case activeDescendantCount = "active_descendant_count"
        case totalDescendantCount = "total_descendant_count"
        case unreadMentions = "unread_mentions"
        case isActive = "is_active"
        case isRetired = "is_retired"
        case isCollapsed = "is_collapsed"
    }
}

public struct SidebarSwarmNodeDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { key.stableId }
    public let key: SwarmKeyDTO
    public let swarmId: String
    public let hostPeer: String?
    public let hostLabel: String?
    public let title: String
    public let project: String?
    public let activeMemberCount: Int
    public let totalMemberCount: Int
    public let unreadMentions: Int
    public let collapsed: Bool
    public let showRetiredWorkers: Bool
    public let visibleRows: [SwarmTreeRowDTO]
    public let hiddenRetiredCount: Int
    public let workingCount: Int
    public let waitingCount: Int
    public let retiredCount: Int
    public let isActive: Bool
    public let boardSeq: UInt64

    enum CodingKeys: String, CodingKey {
        case key, title, project, collapsed
        case swarmId = "swarm_id"
        case hostPeer = "host_peer"
        case hostLabel = "host_label"
        case activeMemberCount = "active_member_count"
        case totalMemberCount = "total_member_count"
        case unreadMentions = "unread_mentions"
        case showRetiredWorkers = "show_retired_workers"
        case visibleRows = "visible_rows"
        case hiddenRetiredCount = "hidden_retired_count"
        case workingCount = "working_count"
        case waitingCount = "waiting_count"
        case retiredCount = "retired_count"
        case isActive = "is_active"
        case boardSeq = "board_seq"
    }
}

public struct SidebarProjectGroupDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { slug }
    public let slug: String
    public let name: String
    public let isRemoteOnly: Bool
    public let swarms: [SidebarSwarmNodeDTO]
    public let crossNodeBudget: ProjectBudgetSummary?
    public let repoPath: String
    public let hostLabel: String?
    public let sessions: [WebSessionSummaryDTO]
    public let activeSwarms: [SidebarSwarmNodeDTO]
    public let idleSwarms: [SidebarSwarmNodeDTO]
    public let activeAgentCount: Int
    public let totalAgentCount: Int
    public let activeSwarmCount: Int
    public let idleSwarmCount: Int
    public let activeSessionCount: Int
    public let isIdle: Bool
    public let collapsed: Bool
    public let showIdleSwarms: Bool

    enum CodingKeys: String, CodingKey {
        case slug, name, swarms, sessions, collapsed
        case isRemoteOnly = "is_remote_only"
        case crossNodeBudget = "cross_node_budget"
        case repoPath = "repo_path"
        case hostLabel = "host_label"
        case activeSwarms = "active_swarms"
        case idleSwarms = "idle_swarms"
        case activeAgentCount = "active_agent_count"
        case totalAgentCount = "total_agent_count"
        case activeSwarmCount = "active_swarm_count"
        case idleSwarmCount = "idle_swarm_count"
        case activeSessionCount = "active_session_count"
        case isIdle = "is_idle"
        case showIdleSwarms = "show_idle_swarms"
    }
}

public struct WebSessionSummaryDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { hostPeer.map { "\($0):\(sessionId)" } ?? sessionId }
    public let sessionId: String
    public let title: String?
    public let workspacePath: String
    public let state: String
    public let model: ModelConfig?
    public let swarmId: String?
    public let agentName: String?
    public let projectKey: String?
    public let hostPeer: String?

    enum CodingKeys: String, CodingKey {
        case title, state, model
        case sessionId = "session_id"
        case workspacePath = "workspace_path"
        case swarmId = "swarm_id"
        case agentName = "agent_name"
        case projectKey = "project_key"
        case hostPeer = "host_peer"
    }
}

public enum PrivacyBoundaryDTO: String, Sendable, Codable, Hashable, CaseIterable {
    case standard
    case ownerPrivate = "owner_private"
    case sealed
}

public enum WorkspaceModeDTO: String, Sendable, Codable, Hashable, CaseIterable {
    case none
    case isolated
    case inherit
    case worktree
    case fork
}

public struct AgentDispositionDTO: Sendable, Codable, Equatable, Hashable {
    public let disposition: String
    public let reason: JSONValue?
    public let implicit: Bool?
    public let summary: String?
    public let faultClass: JSONValue?
    public let sideEffectSafety: String?
    public let recoverable: Bool?
    public let faultEpoch: UInt64?

    public init(
        disposition: String,
        reason: JSONValue? = nil,
        implicit: Bool? = nil,
        summary: String? = nil,
        faultClass: JSONValue? = nil,
        sideEffectSafety: String? = nil,
        recoverable: Bool? = nil,
        faultEpoch: UInt64? = nil
    ) {
        self.disposition = disposition
        self.reason = reason
        self.implicit = implicit
        self.summary = summary
        self.faultClass = faultClass
        self.sideEffectSafety = sideEffectSafety
        self.recoverable = recoverable
        self.faultEpoch = faultEpoch
    }

    enum CodingKeys: String, CodingKey {
        case disposition, reason, implicit, summary, recoverable
        case faultClass = "class"
        case sideEffectSafety = "side_effect_safety"
        case faultEpoch = "fault_epoch"
    }
}

public struct AgentTreeNodeViewDTO: Sendable, Codable, Equatable, Hashable, Identifiable {
    public let id: String
    public let path: String
    public let slug: String
    public let label: String
    public let sessionId: String
    public let parentId: String?
    public let project: String?
    public let privacy: PrivacyBoundaryDTO
    public let disposition: AgentDispositionDTO
    public let modelId: String
    public let workspaceMode: WorkspaceModeDTO
    public let hasMemory: Bool
    public let boardScopeId: String?
    public let boardHandle: String?
    public let pinnedNode: String?
    public let unreadMentions: Int
    public let depth: Int
    public let collapsed: Bool
    public let isActive: Bool
    public let isRoot: Bool
    public let isPersistent: Bool
    public let archived: Bool
    public let children: [AgentTreeNodeViewDTO]

    public init(
        id: String,
        path: String,
        slug: String,
        label: String,
        sessionId: String,
        parentId: String? = nil,
        project: String? = nil,
        privacy: PrivacyBoundaryDTO = .standard,
        disposition: AgentDispositionDTO,
        modelId: String,
        workspaceMode: WorkspaceModeDTO = .inherit,
        hasMemory: Bool = false,
        boardScopeId: String? = nil,
        boardHandle: String? = nil,
        pinnedNode: String? = nil,
        unreadMentions: Int = 0,
        depth: Int = 0,
        collapsed: Bool = false,
        isActive: Bool = false,
        isRoot: Bool = false,
        isPersistent: Bool = false,
        archived: Bool = false,
        children: [AgentTreeNodeViewDTO] = []
    ) {
        self.id = id
        self.path = path
        self.slug = slug
        self.label = label
        self.sessionId = sessionId
        self.parentId = parentId
        self.project = project
        self.privacy = privacy
        self.disposition = disposition
        self.modelId = modelId
        self.workspaceMode = workspaceMode
        self.hasMemory = hasMemory
        self.boardScopeId = boardScopeId
        self.boardHandle = boardHandle
        self.pinnedNode = pinnedNode
        self.unreadMentions = unreadMentions
        self.depth = depth
        self.collapsed = collapsed
        self.isActive = isActive
        self.isRoot = isRoot
        self.isPersistent = isPersistent
        self.archived = archived
        self.children = children
    }

    enum CodingKeys: String, CodingKey {
        case id, path, slug, label, project, privacy, disposition, depth, collapsed, archived, children
        case sessionId = "session_id"
        case parentId = "parent_id"
        case modelId = "model_id"
        case workspaceMode = "workspace_mode"
        case hasMemory = "has_memory"
        case boardScopeId = "board_scope_id"
        case boardHandle = "board_handle"
        case pinnedNode = "pinned_node"
        case unreadMentions = "unread_mentions"
        case isActive = "is_active"
        case isRoot = "is_root"
        case isPersistent = "is_persistent"
    }
}

public struct AgentTreeSidebarViewDTO: Sendable, Codable, Equatable, Hashable {
    public let roots: [AgentTreeNodeViewDTO]
    public let totalNodes: Int
    public let activeNodes: Int
    public let unreadInboxCount: Int
    public let selectedNodeId: String?

    public init(
        roots: [AgentTreeNodeViewDTO] = [],
        totalNodes: Int = 0,
        activeNodes: Int = 0,
        unreadInboxCount: Int = 0,
        selectedNodeId: String? = nil
    ) {
        self.roots = roots
        self.totalNodes = totalNodes
        self.activeNodes = activeNodes
        self.unreadInboxCount = unreadInboxCount
        self.selectedNodeId = selectedNodeId
    }

    enum CodingKeys: String, CodingKey {
        case roots
        case totalNodes = "total_nodes"
        case activeNodes = "active_nodes"
        case unreadInboxCount = "unread_inbox_count"
        case selectedNodeId = "selected_node_id"
    }
}

public struct SidebarTreeViewDTO: Sendable, Codable, Equatable {
    public let userAgent: UserAgentRecord?
    public let projects: [SidebarProjectGroupDTO]
    public let standaloneSwarms: [SidebarSwarmNodeDTO]
    public let soloSessions: [WebSessionSummaryDTO]
    public let reflectionSessions: [WebSessionSummaryDTO]
    public let showReflections: Bool
    public let activeAgentsCount: Int
    public let inboxBadgeCount: Int
    public let meshNodesOnline: Int
    public let meshNodesTotal: Int
    public let activeProjects: [SidebarProjectGroupDTO]
    public let idleProjects: [SidebarProjectGroupDTO]
    public let idleProjectsCount: Int
    public let showIdleProjects: Bool
    public let filterMode: SidebarFilterModeDTO
    public let sidebarQuery: String
    public let chiefOfStaffActive: Bool
    public let standaloneActiveSwarms: [SidebarSwarmNodeDTO]
    public let standaloneIdleSwarms: [SidebarSwarmNodeDTO]
    public let agentTree: AgentTreeSidebarViewDTO?

    public init(
        userAgent: UserAgentRecord?,
        projects: [SidebarProjectGroupDTO],
        standaloneSwarms: [SidebarSwarmNodeDTO],
        soloSessions: [WebSessionSummaryDTO],
        reflectionSessions: [WebSessionSummaryDTO],
        showReflections: Bool,
        activeAgentsCount: Int,
        inboxBadgeCount: Int,
        meshNodesOnline: Int,
        meshNodesTotal: Int,
        activeProjects: [SidebarProjectGroupDTO],
        idleProjects: [SidebarProjectGroupDTO],
        idleProjectsCount: Int,
        showIdleProjects: Bool,
        filterMode: SidebarFilterModeDTO,
        sidebarQuery: String,
        chiefOfStaffActive: Bool,
        standaloneActiveSwarms: [SidebarSwarmNodeDTO],
        standaloneIdleSwarms: [SidebarSwarmNodeDTO],
        agentTree: AgentTreeSidebarViewDTO? = nil
    ) {
        self.userAgent = userAgent
        self.projects = projects
        self.standaloneSwarms = standaloneSwarms
        self.soloSessions = soloSessions
        self.reflectionSessions = reflectionSessions
        self.showReflections = showReflections
        self.activeAgentsCount = activeAgentsCount
        self.inboxBadgeCount = inboxBadgeCount
        self.meshNodesOnline = meshNodesOnline
        self.meshNodesTotal = meshNodesTotal
        self.activeProjects = activeProjects
        self.idleProjects = idleProjects
        self.idleProjectsCount = idleProjectsCount
        self.showIdleProjects = showIdleProjects
        self.filterMode = filterMode
        self.sidebarQuery = sidebarQuery
        self.chiefOfStaffActive = chiefOfStaffActive
        self.standaloneActiveSwarms = standaloneActiveSwarms
        self.standaloneIdleSwarms = standaloneIdleSwarms
        self.agentTree = agentTree
    }

    enum CodingKeys: String, CodingKey {
        case projects
        case userAgent = "user_agent"
        case standaloneSwarms = "standalone_swarms"
        case soloSessions = "solo_sessions"
        case reflectionSessions = "reflection_sessions"
        case showReflections = "show_reflections"
        case activeAgentsCount = "active_agents_count"
        case inboxBadgeCount = "inbox_badge_count"
        case meshNodesOnline = "mesh_nodes_online"
        case meshNodesTotal = "mesh_nodes_total"
        case activeProjects = "active_projects"
        case idleProjects = "idle_projects"
        case idleProjectsCount = "idle_projects_count"
        case showIdleProjects = "show_idle_projects"
        case filterMode = "filter_mode"
        case sidebarQuery = "sidebar_query"
        case chiefOfStaffActive = "chief_of_staff_active"
        case standaloneActiveSwarms = "standalone_active_swarms"
        case standaloneIdleSwarms = "standalone_idle_swarms"
        case agentTree = "agent_tree"
    }
}

// MARK: - 3. InboxView (inbox.json)

public struct InboxFilterCountsDTO: Sendable, Codable, Equatable {
    public let allOpen: Int
    public let approvals: Int
    public let questions: Int
    public let snoozed: Int
    public let resolved: Int

    enum CodingKeys: String, CodingKey {
        case allOpen = "all_open"
        case approvals, questions, snoozed, resolved
    }
}

public struct InboxViewDTO: Sendable, Codable, Equatable {
    public let filter: String
    public let loading: Bool
    public let daemonConnected: Bool
    public let healthy: Bool
    public let counts: InboxTierCounts
    public let filterCounts: InboxFilterCountsDTO
    public let badgeCount: Int
    public let visibleItems: [InboxProjectionItem]
    public let snoozedItems: [InboxProjectionItem]
    public let selectedIndex: Int
    public let expandedIds: [String]
    public let cardErrors: [String: String]
    public let remoteNodes: [InboxRemoteNodeStatus]
    public let revision: UInt64

    enum CodingKeys: String, CodingKey {
        case filter, loading, healthy, counts, revision
        case daemonConnected = "daemon_connected"
        case filterCounts = "filter_counts"
        case badgeCount = "badge_count"
        case visibleItems = "visible_items"
        case snoozedItems = "snoozed_items"
        case selectedIndex = "selected_index"
        case expandedIds = "expanded_ids"
        case cardErrors = "card_errors"
        case remoteNodes = "remote_nodes"
    }
}

// MARK: - 4. ConversationHeaderView (conversation_header.json)

public struct DivergentBranchNoticeDTO: Sendable, Codable, Equatable {
    public let nodeLabel: String
    public let peerId: String?
    public let localHeadId: String?
    public let remoteHeadId: String?
    public let summary: String?
    public let remoteTurnCount: Int

    enum CodingKeys: String, CodingKey {
        case summary
        case nodeLabel = "node_label"
        case peerId = "peer_id"
        case localHeadId = "local_head_id"
        case remoteHeadId = "remote_head_id"
        case remoteTurnCount = "remote_turn_count"
    }
}

public struct ConversationHeaderViewDTO: Sendable, Codable, Equatable {
    public let sessionId: String?
    public let title: String
    public let sessionState: String
    public let modelConfig: ModelConfig
    public let availableModels: [String]
    public let totalUsage: TokenUsage
    public let targetNode: TargetNodeDTO
    public let writability: WritabilityCheckDTO
    public let remotePeerLabel: String?
    public let transportPath: String
    public let rttMs: UInt32?
    public let streamPhase: PeerStreamPhaseDTO
    public let showTrace: Bool
    public let divergentBranch: DivergentBranchNoticeDTO?
    public let sessionLoading: Bool

    enum CodingKeys: String, CodingKey {
        case title, writability
        case sessionId = "session_id"
        case sessionState = "session_state"
        case modelConfig = "model_config"
        case availableModels = "available_models"
        case totalUsage = "total_usage"
        case targetNode = "target_node"
        case remotePeerLabel = "remote_peer_label"
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case streamPhase = "stream_phase"
        case showTrace = "show_trace"
        case divergentBranch = "divergent_branch"
        case sessionLoading = "session_loading"
    }
}

// MARK: - 5 & 6. TranscriptSnapshot (transcript.json) & StreamingTailView (streaming_tail.json)

public struct ThoughtBlockStateDTO: Sendable, Codable, Equatable {
    public let text: String
    public let collapsed: Bool
    public let userToggled: Bool

    enum CodingKeys: String, CodingKey {
        case text, collapsed
        case userToggled = "user_toggled"
    }
}

public struct AssistantTurnViewDTO: Sendable, Codable, Equatable {
    public let id: String?
    public let thought: ThoughtBlockStateDTO?
    public let text: String
    public let streaming: Bool
    public let usage: TokenUsage?
    public let finishReason: String?

    enum CodingKeys: String, CodingKey {
        case id, thought, text, streaming, usage
        case finishReason = "finish_reason"
    }
}

public struct BashBlockViewDTO: Sendable, Codable, Equatable {
    public let callId: String
    public let taskId: String?
    public let command: String
    public let cwd: String?
    public let stdout: String
    public let stderr: String
    public let outputSummary: String?
    public let collapsed: Bool
    public let userToggled: Bool
    public let running: Bool
    public let exitCode: Int32?
    public let isError: Bool
    public let skipped: Bool
    public let spilledLogPath: String?

    enum CodingKeys: String, CodingKey {
        case command, cwd, stdout, stderr, collapsed, running, skipped
        case callId = "call_id"
        case taskId = "task_id"
        case outputSummary = "output_summary"
        case userToggled = "user_toggled"
        case exitCode = "exit_code"
        case isError = "is_error"
        case spilledLogPath = "spilled_log_path"
    }
}

public struct ImageMarkerViewDTO: Sendable, Codable, Equatable {
    public let callId: String
    public let path: String?
    public let mimeType: String
    public let byteLen: Int
    public let inlineDataUri: String?
    public let isError: Bool
    public let skipped: Bool
    public let errorMessage: String?

    enum CodingKeys: String, CodingKey {
        case path, skipped
        case callId = "call_id"
        case mimeType = "mime_type"
        case byteLen = "byte_len"
        case inlineDataUri = "inline_data_uri"
        case isError = "is_error"
        case errorMessage = "error_message"
    }
}

public enum WebTranscriptItemDTO: Sendable, Codable, Equatable {
    case userMessage(id: String?, text: String, mode: String)
    case assistantTurn(AssistantTurnViewDTO)
    case bashBlock(BashBlockViewDTO)
    case imageAttachment(ImageMarkerViewDTO)
    case systemNotice(id: String?, kind: String, source: String, body: String)
    case compaction(id: String?, summary: String, replacesThroughId: String)
    case branchSummary(id: String?, summary: String, abandonedHeadId: String)
    case modelChange(id: String?, model: ModelConfig)
    case turnError(message: String)
    case cancelled(id: String?, reason: String?)
    case unknown(itemType: String)

    private enum CodingKeys: String, CodingKey {
        case item, id, text, mode, kind, source, body, summary, model, message, reason
        case replacesThroughId = "replaces_through_id"
        case abandonedHeadId = "abandoned_head_id"
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let itemType = try c.decode(String.self, forKey: .item)
        switch itemType {
        case "user_message":
            self = .userMessage(
                id: try c.decodeIfPresent(String.self, forKey: .id),
                text: try c.decodeIfPresent(String.self, forKey: .text) ?? "",
                mode: try c.decodeIfPresent(String.self, forKey: .mode) ?? "follow_up"
            )
        case "assistant_turn":
            self = .assistantTurn(try AssistantTurnViewDTO(from: decoder))
        case "bash_block":
            self = .bashBlock(try BashBlockViewDTO(from: decoder))
        case "image_attachment":
            self = .imageAttachment(try ImageMarkerViewDTO(from: decoder))
        case "system_notice":
            self = .systemNotice(
                id: try c.decodeIfPresent(String.self, forKey: .id),
                kind: try c.decodeIfPresent(String.self, forKey: .kind) ?? "info",
                source: try c.decodeIfPresent(String.self, forKey: .source) ?? "",
                body: try c.decodeIfPresent(String.self, forKey: .body) ?? ""
            )
        case "compaction":
            self = .compaction(
                id: try c.decodeIfPresent(String.self, forKey: .id),
                summary: try c.decodeIfPresent(String.self, forKey: .summary) ?? "",
                replacesThroughId: try c.decodeIfPresent(String.self, forKey: .replacesThroughId) ?? ""
            )
        case "branch_summary":
            self = .branchSummary(
                id: try c.decodeIfPresent(String.self, forKey: .id),
                summary: try c.decodeIfPresent(String.self, forKey: .summary) ?? "",
                abandonedHeadId: try c.decodeIfPresent(String.self, forKey: .abandonedHeadId) ?? ""
            )
        case "model_change":
            self = .modelChange(
                id: try c.decodeIfPresent(String.self, forKey: .id),
                model: try c.decode(ModelConfig.self, forKey: .model)
            )
        case "turn_error":
            self = .turnError(message: try c.decodeIfPresent(String.self, forKey: .message) ?? "Turn failed")
        case "cancelled":
            self = .cancelled(
                id: try c.decodeIfPresent(String.self, forKey: .id),
                reason: try c.decodeIfPresent(String.self, forKey: .reason)
            )
        default:
            self = .unknown(itemType: itemType)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .userMessage(let id, let text, let mode):
            try c.encode("user_message", forKey: .item)
            try c.encodeIfPresent(id, forKey: .id)
            try c.encode(text, forKey: .text)
            try c.encode(mode, forKey: .mode)
        case .assistantTurn(let turn):
            try c.encode("assistant_turn", forKey: .item)
            try turn.encode(to: encoder)
        case .bashBlock(let block):
            try c.encode("bash_block", forKey: .item)
            try block.encode(to: encoder)
        case .imageAttachment(let img):
            try c.encode("image_attachment", forKey: .item)
            try img.encode(to: encoder)
        case .systemNotice(let id, let kind, let source, let body):
            try c.encode("system_notice", forKey: .item)
            try c.encodeIfPresent(id, forKey: .id)
            try c.encode(kind, forKey: .kind)
            try c.encode(source, forKey: .source)
            try c.encode(body, forKey: .body)
        case .compaction(let id, let summary, let replacesThroughId):
            try c.encode("compaction", forKey: .item)
            try c.encodeIfPresent(id, forKey: .id)
            try c.encode(summary, forKey: .summary)
            try c.encode(replacesThroughId, forKey: .replacesThroughId)
        case .branchSummary(let id, let summary, let abandonedHeadId):
            try c.encode("branch_summary", forKey: .item)
            try c.encodeIfPresent(id, forKey: .id)
            try c.encode(summary, forKey: .summary)
            try c.encode(abandonedHeadId, forKey: .abandonedHeadId)
        case .modelChange(let id, let model):
            try c.encode("model_change", forKey: .item)
            try c.encodeIfPresent(id, forKey: .id)
            try c.encode(model, forKey: .model)
        case .turnError(let message):
            try c.encode("turn_error", forKey: .item)
            try c.encode(message, forKey: .message)
        case .cancelled(let id, let reason):
            try c.encode("cancelled", forKey: .item)
            try c.encodeIfPresent(id, forKey: .id)
            try c.encodeIfPresent(reason, forKey: .reason)
        case .unknown(let itemType):
            try c.encode(itemType, forKey: .item)
        }
    }
}

public struct TurnArtifactItemDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { cardId }
    public let cardId: String
    public let scopeId: String
    public let title: String
    public let mediaType: String
    public let filename: String
    public let fileCount: UInt32
    public let isSnapshot: Bool
    public let nodeLabel: String?
    public let shortSha: String?
    public let uri: String
    public let toolCallId: String?
    public let entryId: String?

    enum CodingKeys: String, CodingKey {
        case title, filename, uri
        case cardId = "card_id"
        case scopeId = "scope_id"
        case mediaType = "media_type"
        case fileCount = "file_count"
        case isSnapshot = "is_snapshot"
        case nodeLabel = "node_label"
        case shortSha = "short_sha"
        case toolCallId = "tool_call_id"
        case entryId = "entry_id"
    }
}

public struct TranscriptSnapshotDTO: Sendable, Codable, Equatable {
    public let sessionId: String?
    public let items: [WebTranscriptItemDTO]
    public let turnArtifacts: [TurnArtifactItemDTO]
    public let showTrace: Bool
    public let hasOlderEntries: Bool
    public let loadingOlderEntries: Bool
    public let sessionLoading: Bool
    public let transcriptVersion: UInt64

    enum CodingKeys: String, CodingKey {
        case items
        case sessionId = "session_id"
        case turnArtifacts = "turn_artifacts"
        case showTrace = "show_trace"
        case hasOlderEntries = "has_older_entries"
        case loadingOlderEntries = "loading_older_entries"
        case sessionLoading = "session_loading"
        case transcriptVersion = "transcript_version"
    }
}

public struct MarkdownSplitDTO: Sendable, Codable, Equatable {
    public let frozenBlocks: [String]
    public let activeTail: String
    public let activeTailIsOversized: Bool

    enum CodingKeys: String, CodingKey {
        case frozenBlocks = "frozen_blocks"
        case activeTail = "active_tail"
        case activeTailIsOversized = "active_tail_is_oversized"
    }
}

public struct StreamingTailViewDTO: Sendable, Codable, Equatable {
    public let sessionId: String?
    public let streaming: Bool
    public let turn: AssistantTurnViewDTO?
    public let markdownSplit: MarkdownSplitDTO
    public let transcriptVersion: UInt64

    enum CodingKeys: String, CodingKey {
        case streaming, turn
        case sessionId = "session_id"
        case markdownSplit = "markdown_split"
        case transcriptVersion = "transcript_version"
    }
}

// MARK: - 7. ComposerView (composer.json)

public struct QueuedPromptChipDTO: Sendable, Codable, Equatable {
    public let text: String
    public let mode: String
}

public struct ComposerViewDTO: Sendable, Codable, Equatable {
    public let text: String
    public let textVersion: UInt64
    public let mode: String
    public let busy: Bool
    public let writability: WritabilityCheckDTO
    public let queuedPrompts: [QueuedPromptChipDTO]
    public let boardUrgent: Bool

    enum CodingKeys: String, CodingKey {
        case text, mode, busy, writability
        case textVersion = "text_version"
        case queuedPrompts = "queued_prompts"
        case boardUrgent = "board_urgent"
    }
}

// MARK: - 8. SlashMenuView (slash_menu.json)

public struct SlashCommandItemViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { name }
    public let name: String
    public let usage: String
    public let description: String
    public let takesArg: Bool

    enum CodingKeys: String, CodingKey {
        case name, usage, description
        case takesArg = "takes_arg"
    }
}

public struct SlashMenuViewDTO: Sendable, Codable, Equatable {
    public let visible: Bool
    public let selectedIndex: Int
    public let items: [SlashCommandItemViewDTO]

    enum CodingKeys: String, CodingKey {
        case visible, items
        case selectedIndex = "selected_index"
    }
}

// MARK: - 9. BoardView (board.json)

public struct BoardMessageViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: UInt64 { seq }
    public let seq: UInt64
    public let swarmId: String
    public let from: String
    public let delegatedBy: String?
    public let mentions: [String]
    public let body: String
    public let tsMs: UInt64
    public let kind: String?
    public let threadId: String?
    public let replyTo: String?
    public let isResolved: Bool

    enum CodingKeys: String, CodingKey {
        case seq, from, mentions, body, kind
        case swarmId = "swarm_id"
        case delegatedBy = "delegated_by"
        case tsMs = "ts_ms"
        case threadId = "thread_id"
        case replyTo = "reply_to"
        case isResolved = "is_resolved"
    }
}

public struct WebCardViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { cardId }
    public let cardId: String
    public let parentCardId: String?
    public let threadId: String?
    public let swarmId: String?
    public let peerId: String?
    public let nodeLabel: String?
    public let author: String
    public let delegatedBy: String?
    public let title: String
    public let status: String
    public let kind: JSONValue
    public let responseSummary: String?
    public let createdAtMs: UInt64
    public let updatedAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case author, title, status, kind
        case cardId = "card_id"
        case parentCardId = "parent_card_id"
        case threadId = "thread_id"
        case swarmId = "swarm_id"
        case peerId = "peer_id"
        case nodeLabel = "node_label"
        case delegatedBy = "delegated_by"
        case responseSummary = "response_summary"
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
    }
}

public struct BoardViewDTO: Sendable, Codable, Equatable {
    public let swarmKey: SwarmKeyDTO?
    public let messages: [BoardMessage]
    public let messageViews: [String: BoardMessageViewDTO]
    public let visibleLimit: Int
    public let cards: [WebCardViewDTO]
    public let artifactFilter: String
    public let loading: Bool
    public let writability: WritabilityCheckDTO

    enum CodingKeys: String, CodingKey {
        case messages, cards, loading, writability
        case swarmKey = "swarm_key"
        case messageViews = "message_views"
        case visibleLimit = "visible_limit"
        case artifactFilter = "artifact_filter"
    }
}

// MARK: - 10. AgentsRosterView (agents_roster.json)

public struct AgentsRosterViewDTO: Sendable, Codable, Equatable {
    public let swarmKey: SwarmKeyDTO?
    public let rows: [SwarmTreeRowDTO]
    public let showRetired: Bool
    public let query: String
    public let statusFilter: String
    public let activeCount: Int
    public let totalCount: Int
    public let swarmTitle: String
    public let projectSlug: String?
    public let hostLabel: String?
    public let workingCount: Int
    public let waitingCount: Int
    public let stoppedCount: Int
    public let killedCount: Int
    public let hiddenRetiredCount: Int
    public let maxDepth: Int
    public let selectedMember: String?

    enum CodingKeys: String, CodingKey {
        case rows, query
        case swarmKey = "swarm_key"
        case showRetired = "show_retired"
        case statusFilter = "status_filter"
        case activeCount = "active_count"
        case totalCount = "total_count"
        case swarmTitle = "swarm_title"
        case projectSlug = "project_slug"
        case hostLabel = "host_label"
        case workingCount = "working_count"
        case waitingCount = "waiting_count"
        case stoppedCount = "stopped_count"
        case killedCount = "killed_count"
        case hiddenRetiredCount = "hidden_retired_count"
        case maxDepth = "max_depth"
        case selectedMember = "selected_member"
    }
}

// MARK: - 11. InspectorView (inspector.json)

public struct TreeNodeRowViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { entryId }
    public let entryId: String
    public let parentId: String?
    public let depth: Int
    public let prefix: String
    public let kindBadge: String
    public let label: String
    public let isActiveBranch: Bool
    public let isHead: Bool
    public let isSelected: Bool
    public let isForkPoint: Bool

    enum CodingKeys: String, CodingKey {
        case depth, prefix, label
        case entryId = "entry_id"
        case parentId = "parent_id"
        case kindBadge = "kind_badge"
        case isActiveBranch = "is_active_branch"
        case isHead = "is_head"
        case isSelected = "is_selected"
        case isForkPoint = "is_fork_point"
    }
}

public struct TaskInfoDTO: Sendable, Codable, Equatable, Identifiable {
    public let id: String
    public let sessionId: String
    public let command: String
    public let cwd: String
    public let state: JSONValue
    public let startedAtMs: UInt64
    public let finishedAtMs: UInt64?
    public let logPath: String?

    enum CodingKeys: String, CodingKey {
        case id, command, cwd, state
        case sessionId = "session_id"
        case startedAtMs = "started_at_ms"
        case finishedAtMs = "finished_at_ms"
        case logPath = "log_path"
    }
}

public struct InspectorViewDTO: Sendable, Codable, Equatable {
    public let open: Bool
    public let tab: String
    public let tasks: [TaskInfoDTO]
    public let treeRows: [TreeNodeRowViewDTO]

    enum CodingKeys: String, CodingKey {
        case open, tab, tasks
        case treeRows = "tree_rows"
    }
}

// MARK: - 12. FileDrawerView (file_drawer.json)

public struct ArtifactTabItemDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { "\(filename):\(sha256 ?? relPath ?? title)" }
    public let title: String
    public let filename: String
    public let mediaType: String
    public let sizeBytes: UInt64?
    public let sha256: String?
    public let relPath: String?
    public let nodeLabel: String?
    public let isSnapshot: Bool
    public let lineStart: UInt32?
    public let lineEnd: UInt32?
    public let previewUrl: String?
    public let downloadUrl: String?
    public let rawUrl: String?

    enum CodingKeys: String, CodingKey {
        case title, filename, sha256
        case mediaType = "media_type"
        case sizeBytes = "size_bytes"
        case relPath = "rel_path"
        case nodeLabel = "node_label"
        case isSnapshot = "is_snapshot"
        case lineStart = "line_start"
        case lineEnd = "line_end"
        case previewUrl = "preview_url"
        case downloadUrl = "download_url"
        case rawUrl = "raw_url"
    }
}

public struct ArtifactDrawerStateDTO: Sendable, Codable, Equatable {
    public let open: Bool
    public let uri: String?
    public let cardId: String?
    public let scopeId: String?
    public let title: String
    public let tabs: [ArtifactTabItemDTO]
    public let activeTab: Int
    public let mode: String
    public let loading: Bool
    public let error: String?
    public let contentText: String?
    public let contentDataUri: String?
    public let truncated: Bool
    public let totalLines: UInt32?
    public let driftStatus: String?

    enum CodingKeys: String, CodingKey {
        case open, uri, title, tabs, mode, loading, error, truncated
        case cardId = "card_id"
        case scopeId = "scope_id"
        case activeTab = "active_tab"
        case contentText = "content_text"
        case contentDataUri = "content_data_uri"
        case totalLines = "total_lines"
        case driftStatus = "drift_status"
    }
}

public struct FileDrawerViewDTO: Sendable, Codable, Equatable {
    public let drawer: ArtifactDrawerStateDTO
}

// MARK: - 13. PaletteView (palette.json)

public struct PaletteItemViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { "\(category):\(title):\(subtitle)" }
    public let category: String
    public let title: String
    public let subtitle: String
    public let badge: String?
}

public struct PaletteViewDTO: Sendable, Codable, Equatable {
    public let open: Bool
    public let query: String
    public let selectedIndex: Int
    public let items: [PaletteItemViewDTO]

    enum CodingKeys: String, CodingKey {
        case open, query, items
        case selectedIndex = "selected_index"
    }
}

// MARK: - 14. ModalView (modal.json)

public struct SpawnAgentModalStateDTO: Sendable, Codable, Equatable, Hashable {
    public let parentId: String?
    public let name: String
    public let project: String?
    public let workspaceMode: WorkspaceModeDTO
    public let skills: [String]
    public let hasMemory: Bool
    public let privacy: PrivacyBoundaryDTO
    public let model: String?
    public let brief: String?
    public let persistent: Bool
    public let newBoard: Bool

    public init(
        parentId: String? = nil,
        name: String = "",
        project: String? = nil,
        workspaceMode: WorkspaceModeDTO = .inherit,
        skills: [String] = [],
        hasMemory: Bool = false,
        privacy: PrivacyBoundaryDTO = .standard,
        model: String? = nil,
        brief: String? = nil,
        persistent: Bool = false,
        newBoard: Bool = false
    ) {
        self.parentId = parentId
        self.name = name
        self.project = project
        self.workspaceMode = workspaceMode
        self.skills = skills
        self.hasMemory = hasMemory
        self.privacy = privacy
        self.model = model
        self.brief = brief
        self.persistent = persistent
        self.newBoard = newBoard
    }

    enum CodingKeys: String, CodingKey {
        case name, project, skills, privacy, model, brief, persistent
        case parentId = "parent_id"
        case workspaceMode = "workspace_mode"
        case hasMemory = "has_memory"
        case newBoard = "new_board"
    }
}

public struct ModalViewDTO: Sendable, Codable, Equatable {
    public let activeModal: String
    public let slug: String
    public let tasks: [TaskInfoDTO]
    public let tasksFilter: String
    public let treeRows: [TreeNodeRowViewDTO]
    public let spawnAgent: SpawnAgentModalStateDTO?

    public init(
        activeModal: String,
        slug: String,
        tasks: [TaskInfoDTO],
        tasksFilter: String,
        treeRows: [TreeNodeRowViewDTO],
        spawnAgent: SpawnAgentModalStateDTO? = nil
    ) {
        self.activeModal = activeModal
        self.slug = slug
        self.tasks = tasks
        self.tasksFilter = tasksFilter
        self.treeRows = treeRows
        self.spawnAgent = spawnAgent
    }

    enum CodingKeys: String, CodingKey {
        case slug, tasks
        case activeModal = "active_modal"
        case tasksFilter = "tasks_filter"
        case treeRows = "tree_rows"
        case spawnAgent = "spawn_agent"
    }
}

// MARK: - 15. DiagnosticsView (diagnostics.json)

public struct JoinedPeerSummaryDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { peerId }
    public let peerId: String
    public let label: String
    public let trustTier: String
    public let isLocal: Bool
    public let online: Bool?
    public let healthState: String?
    public let transportPath: String
    public let rttMs: UInt32?
    public let activeAddr: String?
    public let daemonVersion: String?
    public let protocolVersion: UInt32?
    public let lastErrorCode: String?
    public let lastError: String?
    public let canEnrollEphemeral: Bool
    public let revoked: Bool
    public let directAddrs: [String]
    public let relayUrl: String?
    public let lastRefreshedMs: UInt64?
    public let lastSeenMs: UInt64?
    public let writable: Bool

    enum CodingKeys: String, CodingKey {
        case label, online, revoked, writable
        case peerId = "peer_id"
        case trustTier = "trust_tier"
        case isLocal = "is_local"
        case healthState = "health_state"
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case activeAddr = "active_addr"
        case daemonVersion = "daemon_version"
        case protocolVersion = "protocol_version"
        case lastErrorCode = "last_error_code"
        case lastError = "last_error"
        case canEnrollEphemeral = "can_enroll_ephemeral"
        case directAddrs = "direct_addrs"
        case relayUrl = "relay_url"
        case lastRefreshedMs = "last_refreshed_ms"
        case lastSeenMs = "last_seen_ms"
    }
}

public struct DiagnosticErrorEntryDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: UInt64 { seq }
    public let seq: UInt64
    public let source: String
    public let code: Int32?
    public let message: String
}

public struct DiagnosticsViewDTO: Sendable, Codable, Equatable {
    public let open: Bool
    public let loading: Bool
    public let refreshCount: UInt64
    public let connection: ConnectionStatusDTO
    public let daemonInfo: JSONValue?
    public let meshStatus: JSONValue?
    public let inboundPolicy: JSONValue?
    public let budgetSummary: JSONValue?
    public let peers: [JoinedPeerSummaryDTO]
    public let recentErrors: [DiagnosticErrorEntryDTO]
    public let snapshotJson: String

    enum CodingKeys: String, CodingKey {
        case open, loading, connection, peers
        case refreshCount = "refresh_count"
        case daemonInfo = "daemon_info"
        case meshStatus = "mesh_status"
        case inboundPolicy = "inbound_policy"
        case budgetSummary = "budget_summary"
        case recentErrors = "recent_errors"
        case snapshotJson = "snapshot_json"
    }
}

// MARK: - 16. VoiceBarView (voice_bar.json)

public struct VoiceTargetDTO: Sendable, Codable, Equatable {
    public let kind: String
    public let peerId: String?
    public let swarmId: String?
    public let sessionId: String?
    public let cardId: String?

    enum CodingKeys: String, CodingKey {
        case kind
        case peerId = "peer_id"
        case swarmId = "swarm_id"
        case sessionId = "session_id"
        case cardId = "card_id"
    }
}

public struct VoiceSessionPhaseDTO: Sendable, Codable, Equatable {
    public let phase: String
    public let target: VoiceTargetDTO?
    public let providerHint: String?
    public let sessionId: String?
    public let provider: String?
    public let sampleRateHz: UInt32?
    public let micMuted: Bool?
    public let userSpeaking: Bool?
    public let modelSpeaking: Bool?
    public let inputLevel: UInt8?
    public let outputLevel: UInt8?
    public let partialUserTranscript: String?
    public let partialModelTranscript: String?
    public let activeResponseId: String?
    public let startedAtMs: UInt64?
    public let turnCount: UInt32?
    public let callId: String?
    public let summary: String?
    public let expiresAtMs: UInt64?
    public let attempt: UInt32?
    public let reason: String?
    public let code: String?
    public let message: String?
    public let recoverable: Bool?

    enum CodingKeys: String, CodingKey {
        case phase, target, provider, summary, attempt, reason, code, message, recoverable
        case providerHint = "provider_hint"
        case sessionId = "session_id"
        case sampleRateHz = "sample_rate_hz"
        case micMuted = "mic_muted"
        case userSpeaking = "user_speaking"
        case modelSpeaking = "model_speaking"
        case inputLevel = "input_level"
        case outputLevel = "output_level"
        case partialUserTranscript = "partial_user_transcript"
        case partialModelTranscript = "partial_model_transcript"
        case activeResponseId = "active_response_id"
        case startedAtMs = "started_at_ms"
        case turnCount = "turn_count"
        case callId = "call_id"
        case expiresAtMs = "expires_at_ms"
    }
}

public struct VoiceBarViewDTO: Sendable, Codable, Equatable {
    public let visible: Bool
    public let active: Bool
    public let phase: VoiceSessionPhaseDTO
}

// MARK: - 17. ToastsView (toasts.json)

public struct ToastItemDTO: Sendable, Codable, Equatable {
    public let message: String
    public let isError: Bool

    enum CodingKeys: String, CodingKey {
        case message
        case isError = "is_error"
    }
}

public struct ToastsViewDTO: Sendable, Codable, Equatable {
    public let active: ToastItemDTO?

    public init(active: ToastItemDTO? = nil) {
        self.active = active
    }
}

// MARK: - 18. IuiView (iui.json, DirtySections.iui = 1 << 17)

public struct IuiDiagnosticDTO: Sendable, Codable, Equatable {
    public let code: String
    public let message: String
    public let severity: String
    public let line: Int
    public let col: Int
}

public struct RenderedIuiTreeDTO: Sendable, Codable, Equatable {
    public let blocks: [JSONValue]
    public let diagnostics: [IuiDiagnosticDTO]
    public let totalNodes: Int
    public let fuelConsumed: UInt64

    enum CodingKeys: String, CodingKey {
        case blocks, diagnostics
        case totalNodes = "total_nodes"
        case fuelConsumed = "fuel_consumed"
    }
}

public struct IuiBlockViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: String { blockId }
    public let blockId: String
    public let messageId: String?
    public let blockIndex: Int
    public let streaming: Bool
    public let tier: UInt8
    public let rendered: RenderedIuiTreeDTO
    public let diagnostics: [IuiDiagnosticDTO]
    public let fallbackMarkdown: String
    public let htmlSandboxOptedIn: Bool
    public let stateSnapshot: [String: JSONValue]

    enum CodingKeys: String, CodingKey {
        case streaming, tier, rendered, diagnostics
        case blockId = "block_id"
        case messageId = "message_id"
        case blockIndex = "block_index"
        case fallbackMarkdown = "fallback_markdown"
        case htmlSandboxOptedIn = "html_sandbox_opted_in"
        case stateSnapshot = "state_snapshot"
    }
}

public struct IuiViewDTO: Sendable, Codable, Equatable {
    public let sessionId: String?
    public let blocks: [IuiBlockViewDTO]

    enum CodingKeys: String, CodingKey {
        case blocks
        case sessionId = "session_id"
    }

    public init(sessionId: String? = nil, blocks: [IuiBlockViewDTO] = []) {
        self.sessionId = sessionId
        self.blocks = blocks
    }
}

// MARK: - 19. OnboardingView (onboarding.json, DirtySections.onboarding = 1 << 18)

public struct OnboardingReadinessViewDTO: Sendable, Codable, Equatable {
    public let defaultModel: String
    public let defaultProvider: String
    public let modelConfigured: Bool
    public let modelAuthError: String?
    public let geminiConfigured: Bool
    public let geminiError: String?
    public let openaiConfigured: Bool
    public let openaiError: String?
    public let envFilePath: String
    public let envFileLoaded: Bool
    public let reloadInFlight: Bool
    public let lastReloadStatus: String?
    public let lastReloadError: String?

    enum CodingKeys: String, CodingKey {
        case defaultModel = "default_model"
        case defaultProvider = "default_provider"
        case modelConfigured = "model_configured"
        case modelAuthError = "model_auth_error"
        case geminiConfigured = "gemini_configured"
        case geminiError = "gemini_error"
        case openaiConfigured = "openai_configured"
        case openaiError = "openai_error"
        case envFilePath = "env_file_path"
        case envFileLoaded = "env_file_loaded"
        case reloadInFlight = "reload_in_flight"
        case lastReloadStatus = "last_reload_status"
        case lastReloadError = "last_reload_error"
    }
}

public struct DaemonOfflineRecoveryViewDTO: Sendable, Codable, Equatable {
    public let socketPath: String
    public let reconnectAttempt: UInt32
    public let startingLocalDaemon: Bool
    public let lastError: String?
    public let cliHint: String

    enum CodingKeys: String, CodingKey {
        case socketPath = "socket_path"
        case reconnectAttempt = "reconnect_attempt"
        case startingLocalDaemon = "starting_local_daemon"
        case lastError = "last_error"
        case cliHint = "cli_hint"
    }
}

public struct OnboardingStepViewDTO: Sendable, Codable, Equatable, Identifiable {
    public var id: UInt8 { stageIndex }
    public let stageIndex: UInt8
    public let status: String
    public let title: String
    public let detail: String
    public let actionId: String

    enum CodingKeys: String, CodingKey {
        case status, title, detail
        case stageIndex = "stage_index"
        case actionId = "action_id"
    }
}

public struct StarterActionDTO: Sendable, Codable, Equatable, Identifiable {
    public let id: String
    public let label: String
    public let description: String
    public let prompt: String?
    public let primary: Bool
}

public struct EmptyStateViewDTO: Sendable, Codable, Equatable {
    public let kind: String
    public let title: String
    public let subtitle: String
    public let secondaryMeta: String?
    public let actions: [StarterActionDTO]

    enum CodingKeys: String, CodingKey {
        case kind, title, subtitle, actions
        case secondaryMeta = "secondary_meta"
    }
}

public struct PairingV3ViewDTO: Sendable, Codable, Equatable {
    public let inFlight: Bool
    public let sessionId: String?
    public let pairingUri: String?
    public let qrSvg: String?
    public let qrUtf8: String?
    public let hostPeerId: String?
    public let expiresAtMs: UInt64?
    public let state: String?
    public let sasCode: String?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case state, error
        case inFlight = "in_flight"
        case sessionId = "session_id"
        case pairingUri = "pairing_uri"
        case qrSvg = "qr_svg"
        case qrUtf8 = "qr_utf8"
        case hostPeerId = "host_peer_id"
        case expiresAtMs = "expires_at_ms"
        case sasCode = "sas_code"
    }
}

public struct OnboardingViewDTO: Sendable, Codable, Equatable {
    public let stage: String
    public let stageIndex: UInt8
    public let completedSteps: UInt8
    public let totalSteps: UInt8
    public let visible: Bool
    public let dismissed: Bool
    public let onboardingComplete: Bool
    public let daemonConnected: Bool
    public let devicePaired: Bool
    public let readyForTurns: Bool
    public let healthy: Bool
    public let readiness: OnboardingReadinessViewDTO
    public let offlineRecovery: DaemonOfflineRecoveryViewDTO?
    public let steps: [OnboardingStepViewDTO]
    public let emptyState: EmptyStateViewDTO
    public let pairing: PairingV3ViewDTO
    public let starterActions: [StarterActionDTO]

    enum CodingKeys: String, CodingKey {
        case stage, visible, dismissed, healthy, readiness, steps, pairing
        case stageIndex = "stage_index"
        case completedSteps = "completed_steps"
        case totalSteps = "total_steps"
        case onboardingComplete = "onboarding_complete"
        case daemonConnected = "daemon_connected"
        case devicePaired = "device_paired"
        case readyForTurns = "ready_for_turns"
        case offlineRecovery = "offline_recovery"
        case emptyState = "empty_state"
        case starterActions = "starter_actions"
    }
}

// MARK: - 20. Pairing v3 Safe Preview & Join Result (`epsilon-pair://v3#...`)

/// Safe non-secret preview returned by `epsilon_mobile_mesh_parse_pairing_uri_v3`.
/// Strictly omits `ephemeral_secret` and the raw `#fragment` URI.
public struct MeshPairingV3PreviewDTO: Sendable, Codable, Equatable {
    public let hostPeerId: String
    public let nodeLabel: String?
    public let sessionId: String
    public let directAddrs: [String]
    public let relayUrl: String?
    public let expiresAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case hostPeerId = "host_peer_id"
        case nodeLabel = "node_label"
        case sessionId = "session_id"
        case directAddrs = "direct_addrs"
        case relayUrl = "relay_url"
        case expiresAtMs = "expires_at_ms"
    }

    public init(
        hostPeerId: String,
        nodeLabel: String? = nil,
        sessionId: String,
        directAddrs: [String] = [],
        relayUrl: String? = nil,
        expiresAtMs: UInt64
    ) {
        self.hostPeerId = hostPeerId
        self.nodeLabel = nodeLabel
        self.sessionId = sessionId
        self.directAddrs = directAddrs
        self.relayUrl = relayUrl
        self.expiresAtMs = expiresAtMs
    }
}

/// Verified credential bundle returned by `epsilon_mobile_mesh_pair_v3_join`.
public struct MeshPairingV3JoinResultDTO: Sendable, Codable, Equatable {
    public let hostPeerId: String
    public let sasCode: String
    public let meshCaPublicKeyHex: String
    public let issuedCert: JSONValue
    public let hostPeer: JSONValue
    public let rendezvousUrl: String?
    public let rendezvousKeyHex: String?

    enum CodingKeys: String, CodingKey {
        case hostPeerId = "host_peer_id"
        case sasCode = "sas_code"
        case meshCaPublicKeyHex = "mesh_ca_public_key_hex"
        case issuedCert = "issued_cert"
        case hostPeer = "host_peer"
        case rendezvousUrl = "rendezvous_url"
        case rendezvousKeyHex = "rendezvous_key_hex"
    }

    /// Convert the verified v3 join bundle into Keychain-ready `MeshOwnerCredentialsV2` JSON
    /// accepted by `epsilon_mobile_mesh_apply_credentials`.
    public func buildMeshOwnerCredentialsV2JSON() throws -> String {
        guard let hostObj = hostPeer.objectValue,
              let peerId = hostObj["peer_id"]?.stringValue,
              let cert = hostObj["cert"]
        else {
            throw UiModelFFIError.encodingFailed(context: "MeshOwnerCredentialsV2")
        }

        let label = hostObj["label"]?.stringValue ?? hostPeerId
        let trustTier = hostObj["trust_tier"] ?? .string("trusted_mesh_host")
        let directAddrs = hostObj["direct_addrs"] ?? .array([])
        let endpointEpochMs = hostObj["paired_at_ms"] ?? .uint(0)

        var peerEntry: [String: JSONValue] = [
            "peer_id": .string(peerId),
            "label": .string(label),
            "trust_tier": trustTier,
            "direct_addrs": directAddrs,
            "cert": cert,
            "endpoint_epoch_ms": endpointEpochMs,
        ]
        if let relay = hostObj["relay_url"], relay != .null {
            peerEntry["relay_url"] = relay
        }

        var creds: [String: JSONValue] = [
            "version": .uint(2),
            "mesh_ca_public_key_hex": .string(meshCaPublicKeyHex),
            "owner_node_cert": issuedCert,
            "known_peers": .array([.object(peerEntry)]),
        ]
        if let rendezvousUrl, !rendezvousUrl.isEmpty {
            creds["rendezvous_url"] = .string(rendezvousUrl)
        }
        if let rendezvousKeyHex, !rendezvousKeyHex.isEmpty {
            creds["rendezvous_key_hex"] = .string(rendezvousKeyHex)
        }
        return try JSONValue.object(creds).jsonString()
    }
}
