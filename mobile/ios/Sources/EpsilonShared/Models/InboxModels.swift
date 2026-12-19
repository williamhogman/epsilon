import Foundation

/// Five canonical Attention Inbox tiers matching `epsilon_proto::inbox::InboxTier`.
public enum InboxTier: String, Sendable, Codable, Hashable, CaseIterable {
    case needsApproval = "needs_approval"
    case questions = "questions"
    case alertsAndUpdates = "alerts_and_updates"
    case snoozed = "snoozed"
    case resolved = "resolved"

    public var rank: UInt8 {
        switch self {
        case .needsApproval: return 0
        case .questions: return 1
        case .alertsAndUpdates: return 2
        case .snoozed: return 3
        case .resolved: return 4
        }
    }

    public var isActive: Bool {
        switch self {
        case .needsApproval, .questions, .alertsAndUpdates: return true
        case .snoozed, .resolved: return false
        }
    }

    public var displayTitle: String {
        switch self {
        case .needsApproval: return "Needs Approval"
        case .questions: return "Questions"
        case .alertsAndUpdates: return "Alerts & Updates"
        case .snoozed: return "Snoozed"
        case .resolved: return "Resolved"
        }
    }
}

/// Five canonical Attention Inbox filter tabs shared across macOS and iOS.
public enum InboxFilterTab: String, Sendable, Hashable, CaseIterable, Identifiable {
    case allOpen
    case approvals
    case questions
    case snoozed
    case resolved

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .allOpen: return "All Open"
        case .approvals: return "Approvals"
        case .questions: return "Questions"
        case .snoozed: return "Snoozed"
        case .resolved: return "Resolved"
        }
    }

    public var symbol: String {
        switch self {
        case .allOpen: return "tray.full"
        case .approvals: return "checkmark.shield"
        case .questions: return "questionmark.bubble"
        case .snoozed: return "clock.badge"
        case .resolved: return "checkmark.circle"
        }
    }

    public func matches(_ item: InboxProjectionItem) -> Bool {
        switch self {
        case .allOpen: return item.tier.isActive
        case .approvals: return item.tier == .needsApproval
        case .questions: return item.tier == .questions
        case .snoozed: return item.tier == .snoozed
        case .resolved: return item.tier == .resolved
        }
    }
}

/// Interactive choice parsed from `metadata["choices_json"]` or `metadata["choices"]`.
public struct InboxChoice: Sendable, Codable, Hashable, Identifiable {
    public let id: String
    public let label: String
    public let description: String?

    public init(id: String, label: String, description: String? = nil) {
        self.id = id
        self.label = label
        self.description = description
    }
}

/// Snooze duration presets matching Epsilon's canonical Inbox triage UX.
public enum SnoozePreset: String, Sendable, CaseIterable, Identifiable {
    case oneHour
    case fourHours
    case tomorrow

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .oneHour: return "1 hour"
        case .fourHours: return "4 hours"
        case .tomorrow: return "Tomorrow"
        }
    }

    public func wakeTimestampMs(from now: Date = Date()) -> UInt64 {
        let target: Date
        switch self {
        case .oneHour:
            target = now.addingTimeInterval(3600)
        case .fourHours:
            target = now.addingTimeInterval(4 * 3600)
        case .tomorrow:
            let cal = Calendar.current
            if let nextDay = cal.date(byAdding: .day, value: 1, to: now),
               let nineAM = cal.date(bySettingHour: 9, minute: 0, second: 0, of: nextDay) {
                target = nineAM
            } else {
                target = now.addingTimeInterval(24 * 3600)
            }
        }
        return UInt64(max(0, target.timeIntervalSince1970 * 1000.0))
    }
}

/// Canonical 5-tier Attention Inbox counts shared by macOS (`EpsilonMac`) and iOS (`EpsilonCompanion`).
public struct InboxTierCounts: Sendable, Codable, Hashable {
    public let needsApproval: Int
    public let questions: Int
    public let alertsAndUpdates: Int
    public let snoozed: Int
    public let resolved: Int

    enum CodingKeys: String, CodingKey {
        case needsApproval = "needs_approval"
        case questions
        case alertsAndUpdates = "alerts_and_updates"
        case snoozed
        case resolved
    }

    public init(
        needsApproval: Int = 0,
        questions: Int = 0,
        alertsAndUpdates: Int = 0,
        snoozed: Int = 0,
        resolved: Int = 0
    ) {
        self.needsApproval = needsApproval
        self.questions = questions
        self.alertsAndUpdates = alertsAndUpdates
        self.snoozed = snoozed
        self.resolved = resolved
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.needsApproval = try c.decodeIfPresent(Int.self, forKey: .needsApproval) ?? 0
        self.questions = try c.decodeIfPresent(Int.self, forKey: .questions) ?? 0
        self.alertsAndUpdates = try c.decodeIfPresent(Int.self, forKey: .alertsAndUpdates) ?? 0
        self.snoozed = try c.decodeIfPresent(Int.self, forKey: .snoozed) ?? 0
        self.resolved = try c.decodeIfPresent(Int.self, forKey: .resolved) ?? 0
    }

    public var allOpen: Int {
        needsApproval + questions + alertsAndUpdates
    }

    public var total: Int {
        allOpen + snoozed + resolved
    }

    public static let empty = InboxTierCounts()

    public static func compute(from items: [InboxProjectionItem]) -> InboxTierCounts {
        var needsApproval = 0
        var questions = 0
        var alertsAndUpdates = 0
        var snoozed = 0
        var resolved = 0
        for item in items {
            switch item.tier {
            case .needsApproval: needsApproval += 1
            case .questions: questions += 1
            case .alertsAndUpdates: alertsAndUpdates += 1
            case .snoozed: snoozed += 1
            case .resolved: resolved += 1
            }
        }
        return InboxTierCounts(
            needsApproval: needsApproval,
            questions: questions,
            alertsAndUpdates: alertsAndUpdates,
            snoozed: snoozed,
            resolved: resolved
        )
    }

    public func count(for tab: InboxFilterTab) -> Int {
        switch tab {
        case .allOpen: return allOpen
        case .approvals: return needsApproval
        case .questions: return questions
        case .snoozed: return snoozed
        case .resolved: return resolved
        }
    }
}

public struct InboxProjectionItem: Sendable, Codable, Hashable, Identifiable {
    public let id: String
    public let cardId: String?
    public let approvalId: String?
    public let tier: InboxTier
    public let itemKind: String?
    public let cardKind: String?
    public let scopeId: String?
    public let swarmId: String?
    public let projectSlug: String?
    public let peerId: String?
    public let nodeLabel: String?
    public let title: String
    public let summary: String
    public let from: String?
    public let delegatedBy: String?
    public let threadId: String?
    public let targetOpId: String?
    public let status: String
    public let snoozedUntilMs: UInt64?
    public let wakeOnActivity: Bool
    public let createdAtMs: UInt64
    public let updatedAtMs: UInt64
    public let expiresAtMs: UInt64?
    public let metadata: [String: String]

    enum CodingKeys: String, CodingKey {
        case id
        case cardId = "card_id"
        case approvalId = "approval_id"
        case tier
        case itemKind = "item_kind"
        case cardKind = "card_kind"
        case scopeId = "scope_id"
        case swarmId = "swarm_id"
        case projectSlug = "project_slug"
        case peerId = "peer_id"
        case nodeLabel = "node_label"
        case title, summary, from
        case delegatedBy = "delegated_by"
        case threadId = "thread_id"
        case targetOpId = "target_op_id"
        case status
        case snoozedUntilMs = "snoozed_until_ms"
        case wakeOnActivity = "wake_on_activity"
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
        case expiresAtMs = "expires_at_ms"
        case metadata
    }

    public init(
        id: String,
        cardId: String? = nil,
        approvalId: String? = nil,
        tier: InboxTier = .alertsAndUpdates,
        itemKind: String? = nil,
        cardKind: String? = nil,
        scopeId: String? = nil,
        swarmId: String? = nil,
        projectSlug: String? = nil,
        peerId: String? = nil,
        nodeLabel: String? = nil,
        title: String = "",
        summary: String = "",
        from: String? = nil,
        delegatedBy: String? = nil,
        threadId: String? = nil,
        targetOpId: String? = nil,
        status: String = "open",
        snoozedUntilMs: UInt64? = nil,
        wakeOnActivity: Bool = false,
        createdAtMs: UInt64 = 0,
        updatedAtMs: UInt64 = 0,
        expiresAtMs: UInt64? = nil,
        metadata: [String: String] = [:]
    ) {
        self.id = id
        self.cardId = cardId
        self.approvalId = approvalId
        self.tier = tier
        self.itemKind = itemKind
        self.cardKind = cardKind
        self.scopeId = scopeId
        self.swarmId = swarmId
        self.projectSlug = projectSlug
        self.peerId = peerId
        self.nodeLabel = nodeLabel
        self.title = title
        self.summary = summary
        self.from = from
        self.delegatedBy = delegatedBy
        self.threadId = threadId
        self.targetOpId = targetOpId
        self.status = status
        self.snoozedUntilMs = snoozedUntilMs
        self.wakeOnActivity = wakeOnActivity
        self.createdAtMs = createdAtMs
        self.updatedAtMs = updatedAtMs
        self.expiresAtMs = expiresAtMs
        self.metadata = metadata
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.cardId = try c.decodeIfPresent(String.self, forKey: .cardId)
        self.approvalId = try c.decodeIfPresent(String.self, forKey: .approvalId)
        let rawTier = try c.decodeIfPresent(String.self, forKey: .tier)
        self.tier = rawTier.flatMap(InboxTier.init(rawValue:)) ?? .alertsAndUpdates
        self.itemKind = try c.decodeIfPresent(String.self, forKey: .itemKind)
        self.cardKind = try c.decodeIfPresent(String.self, forKey: .cardKind)
        self.scopeId = try c.decodeIfPresent(String.self, forKey: .scopeId)
        self.swarmId = try c.decodeIfPresent(String.self, forKey: .swarmId)
        self.projectSlug = try c.decodeIfPresent(String.self, forKey: .projectSlug)
        self.peerId = try c.decodeIfPresent(String.self, forKey: .peerId)
        self.nodeLabel = try c.decodeIfPresent(String.self, forKey: .nodeLabel)
        self.title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        self.summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
        self.from = try c.decodeIfPresent(String.self, forKey: .from)
        self.delegatedBy = try c.decodeIfPresent(String.self, forKey: .delegatedBy)
        self.threadId = try c.decodeIfPresent(String.self, forKey: .threadId)
        self.targetOpId = try c.decodeIfPresent(String.self, forKey: .targetOpId)
        self.status = try c.decodeIfPresent(String.self, forKey: .status) ?? "open"
        self.snoozedUntilMs = try c.decodeIfPresent(UInt64.self, forKey: .snoozedUntilMs)
        self.wakeOnActivity = try c.decodeIfPresent(Bool.self, forKey: .wakeOnActivity) ?? false
        self.createdAtMs = try c.decodeIfPresent(UInt64.self, forKey: .createdAtMs) ?? 0
        self.updatedAtMs = try c.decodeIfPresent(UInt64.self, forKey: .updatedAtMs) ?? 0
        self.expiresAtMs = try c.decodeIfPresent(UInt64.self, forKey: .expiresAtMs)
        self.metadata = try c.decodeIfPresent([String: String].self, forKey: .metadata) ?? [:]
    }

    public var isApproval: Bool {
        approvalId != nil || cardKind?.lowercased() == "approval" || tier == .needsApproval
    }

    public var isSnoozed: Bool {
        tier == .snoozed || snoozedUntilMs != nil
    }

    public var actionTargetId: String {
        approvalId ?? cardId ?? id
    }

    public var choices: [InboxChoice] {
        if let rawJson = metadata["choices_json"],
           let data = rawJson.data(using: .utf8),
           let decoded = try? JSONDecoder().decode([InboxChoice].self, from: data) {
            return decoded
        }
        if let csv = metadata["choices"], !csv.isEmpty {
            return csv
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .map { InboxChoice(id: $0, label: $0.capitalized) }
        }
        return []
    }

    public var isUrgent: Bool {
        tier == .needsApproval || tier == .questions
    }

    public var displayTitle: String {
        if !title.isEmpty { return title }
        if let firstLine = summary.split(separator: "\n", omittingEmptySubsequences: true).first {
            return String(firstLine.prefix(100))
        }
        return actionTargetId
    }

    /// Canonical Attention Inbox ordering: `(tier.rank asc, updatedAtMs desc, createdAtMs desc, id asc)`.
    public static func canonicalSort(_ lhs: InboxProjectionItem, _ rhs: InboxProjectionItem) -> Bool {
        if lhs.tier.rank != rhs.tier.rank {
            return lhs.tier.rank < rhs.tier.rank
        }
        if lhs.updatedAtMs != rhs.updatedAtMs {
            return lhs.updatedAtMs > rhs.updatedAtMs
        }
        if lhs.createdAtMs != rhs.createdAtMs {
            return lhs.createdAtMs > rhs.createdAtMs
        }
        return lhs.id < rhs.id
    }
}

public struct InboxProjectionSnapshot: Sendable, Codable, Hashable {
    public let items: [InboxProjectionItem]
    public let generatedAtMs: UInt64
    public let counts: InboxTierCounts
    public let cursor: String?
    public let revision: UInt64

    enum CodingKeys: String, CodingKey {
        case items
        case generatedAtMs = "generated_at_ms"
        case counts, cursor, revision
    }

    public init(
        items: [InboxProjectionItem] = [],
        generatedAtMs: UInt64 = 0,
        counts: InboxTierCounts = .empty,
        cursor: String? = nil,
        revision: UInt64 = 0
    ) {
        self.items = items
        self.generatedAtMs = generatedAtMs
        self.counts = counts
        self.cursor = cursor
        self.revision = revision
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedItems = try c.decodeIfPresent([InboxProjectionItem].self, forKey: .items) ?? []
        self.items = decodedItems
        self.generatedAtMs = try c.decodeIfPresent(UInt64.self, forKey: .generatedAtMs) ?? 0
        self.counts = try c.decodeIfPresent(InboxTierCounts.self, forKey: .counts)
            ?? InboxTierCounts.compute(from: decodedItems)
        self.cursor = try c.decodeIfPresent(String.self, forKey: .cursor)
        self.revision = try c.decodeIfPresent(UInt64.self, forKey: .revision) ?? 0
    }
}

public struct InboxRemoteNodeStatus: Sendable, Codable, Hashable, Identifiable {
    public var id: String { peerId }
    public let peerId: String
    public let nodeLabel: String
    public let ok: Bool
    public let itemCount: Int
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case nodeLabel = "node_label"
        case ok
        case itemCount = "item_count"
        case error
    }

    public init(
        peerId: String,
        nodeLabel: String,
        ok: Bool,
        itemCount: Int = 0,
        error: String? = nil
    ) {
        self.peerId = peerId
        self.nodeLabel = nodeLabel
        self.ok = ok
        self.itemCount = itemCount
        self.error = error
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.peerId = try c.decode(String.self, forKey: .peerId)
        self.nodeLabel = try c.decodeIfPresent(String.self, forKey: .nodeLabel) ?? peerId
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.itemCount = try c.decodeIfPresent(Int.self, forKey: .itemCount) ?? 0
        self.error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct InboxListResponse: Sendable, Codable, Hashable {
    public let localPeerId: String?
    public let localNodeLabel: String?
    public let pendingCount: Int?
    public let openCardsCount: Int?
    public let openDecisionsCount: Int?
    public let openAlertsCount: Int?
    public let projection: InboxProjectionSnapshot?
    public let remoteNodes: [InboxRemoteNodeStatus]?

    enum CodingKeys: String, CodingKey {
        case localPeerId = "local_peer_id"
        case localNodeLabel = "local_node_label"
        case pendingCount = "pending_count"
        case openCardsCount = "open_cards_count"
        case openDecisionsCount = "open_decisions_count"
        case openAlertsCount = "open_alerts_count"
        case projection
        case remoteNodes = "remote_nodes"
    }

    public init(
        localPeerId: String? = nil,
        localNodeLabel: String? = nil,
        pendingCount: Int? = nil,
        openCardsCount: Int? = nil,
        openDecisionsCount: Int? = nil,
        openAlertsCount: Int? = nil,
        projection: InboxProjectionSnapshot? = nil,
        remoteNodes: [InboxRemoteNodeStatus]? = nil
    ) {
        self.localPeerId = localPeerId
        self.localNodeLabel = localNodeLabel
        self.pendingCount = pendingCount
        self.openCardsCount = openCardsCount
        self.openDecisionsCount = openDecisionsCount
        self.openAlertsCount = openAlertsCount
        self.projection = projection
        self.remoteNodes = remoteNodes
    }
}
