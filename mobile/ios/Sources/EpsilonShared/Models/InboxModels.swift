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

    /// Positive `project_sealed=true` hint from daemon metadata.
    /// NEVER treat `false` as affirmative `Standard`! Always combine with fail-closed boundary checks.
    public var isSealedHint: Bool {
        metadata["project_sealed"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "true"
    }

    /// Optional deterministic incident deduplication key from daemon metadata.
    public var dedupKey: String? {
        guard let raw = metadata["dedup_key"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    /// Canonical notification deduplication key (`dedupKey` if non-empty, else `actionTargetId`).
    public var notificationDedupKey: String {
        dedupKey ?? actionTargetId
    }

    /// True iff this item is a quiet `CardKind::Handoff` completion that must NEVER fire noisy alerts.
    public var isQuietHandoff: Bool {
        cardKind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "handoff"
            || metadata["quiet_handoff"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "true"
    }

    /// Advisory CoS pre-triage actor (e.g. `"cos.atlas"`), if present.
    public var cosTriageBy: String? {
        guard cosTriageRecommendation != nil else { return nil }
        let raw = metadata["cos_triage_by"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let raw, !raw.isEmpty { return raw }
        return "cos"
    }

    /// Advisory CoS pre-triage recommendation text (strictly untrusted advisory, never mutates controls).
    public var cosTriageRecommendation: String? {
        guard let raw = metadata["cos_triage_recommendation"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    /// Structured answer delivery status (`"recorded"` or `"resumed"`), if present.
    public var answerDeliveryStatus: String? {
        guard let raw = metadata["answer_delivery_status"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw.lowercased()
    }

    /// Target agent names resumed by an answer (parsed from comma-separated `answer_resumed_targets`).
    public var answerResumedTargets: [String] {
        guard let raw = metadata["answer_resumed_targets"], !raw.isEmpty else { return [] }
        return raw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    /// Human-readable delivery status badge label, or `nil` when no answer delivery metadata is present.
    public var answerDeliveryDisplayText: String? {
        guard let status = answerDeliveryStatus else { return nil }
        if status == "recorded" {
            return "Answer recorded (target not resumed)"
        }
        if status == "resumed" {
            if answerResumedTargets.isEmpty {
                return "Answer delivered"
            }
            let targets = answerResumedTargets
                .map { "@\($0.hasPrefix("@") ? String($0.dropFirst()) : $0)" }
                .joined(separator: ", ")
            return "Answer delivered · resumed \(targets)"
        }
        return "Answer \(status)"
    }
}

// MARK: - Shared Fail-Closed Privacy Boundary, Local Notifications & Discuss Routing

/// Canonical redacted local notification copy for `Sealed` or unknown-boundary items (`PR-08`).
public enum RedactedNotificationCopy {
    public static let title = "Private item requires attention"
    public static let body = "Open Epsilon to view details"
    public static let threadIdentifier = "epsilon-private"
}

/// Fail-closed privacy boundary classification shared identically across macOS and iOS.
public enum ProjectPrivacyBoundary: String, Sendable, Equatable {
    /// Item has no project scope and no `project_sealed=true` hint.
    case noProject
    /// Project is loaded locally and affirmatively `Standard` (with `project_sealed != "true"`).
    case knownStandard
    /// Project is known `Sealed` OR carries `project_sealed=true`.
    case sealed
    /// Item carries a `project_slug` whose boundary is NOT loaded locally (offline/stale/older daemon).
    /// MUST FAIL CLOSED!
    case unknownProject

    public var mustFailClosed: Bool {
        self == .sealed || self == .unknownProject
    }
}

/// Local-only notification payload prepared for `UNUserNotificationCenter` (zero APNs).
public struct LocalNotificationPayload: Sendable, Equatable {
    public let dedupKey: String
    public let identifier: String
    public let title: String
    public let subtitle: String
    public let body: String
    public let threadIdentifier: String
    public let categoryIdentifier: String
    public let isRedacted: Bool
    public let urgent: Bool

    public init(
        dedupKey: String,
        identifier: String,
        title: String,
        subtitle: String,
        body: String,
        threadIdentifier: String,
        categoryIdentifier: String,
        isRedacted: Bool,
        urgent: Bool
    ) {
        self.dedupKey = dedupKey
        self.identifier = identifier
        self.title = title
        self.subtitle = subtitle
        self.body = body
        self.threadIdentifier = threadIdentifier
        self.categoryIdentifier = categoryIdentifier
        self.isRedacted = isRedacted
        self.urgent = urgent
    }
}

/// Single-Voice & fail-closed Discuss routing outcome shared across macOS and iOS.
public enum DiscussRoutingDecision: Sendable, Equatable {
    case routeToProjectCos(slug: String, sessionId: String, pinnedPeerId: String?)
    case routeToGlobalCos
    case failClosed(banner: String)
}

/// Pure shared policy engine for fail-closed `Sealed`/unknown boundary classification,
/// local notification payload redaction/dedup/suppression, and Single-Voice Discuss routing.
public enum InboxNotificationPolicy {
    /// Partition loaded `ProjectRecord`s and `CosSummary`s into `(standard, sealed)` slug sets.
    /// Any slug marked `Sealed` in either source is strictly placed in `sealed`.
    public static func partitionProjectBoundaries(
        projects: [ProjectRecord],
        cosAgents: [CosSummary] = []
    ) -> (standard: Set<String>, sealed: Set<String>) {
        var sealed = Set<String>()
        var allKnown = Set<String>()
        for project in projects {
            let slug = project.slug.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !slug.isEmpty else { continue }
            allKnown.insert(slug)
            if project.isSealed {
                sealed.insert(slug)
            }
        }
        for cos in cosAgents {
            guard let slug = cos.project?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !slug.isEmpty else { continue }
            allKnown.insert(slug)
            if cos.isSealed {
                sealed.insert(slug)
            }
        }
        let standard = allKnown.subtracting(sealed)
        return (standard: standard, sealed: sealed)
    }

    /// Deterministic opaque OS-facing notification identifier for redacted (`Sealed` or
    /// unknown-boundary) items: contains ZERO plaintext project slugs, swarm IDs, or card IDs!
    public static func opaqueRedactedIdentifier(for internalDedupKey: String) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        let prefix = "epsilon-private-notify-v1:"
        for byte in prefix.utf8 {
            hash ^= UInt64(byte)
            hash &*= 0x0000_0100_0000_01b3
        }
        for byte in internalDedupKey.utf8 {
            hash ^= UInt64(byte)
            hash &*= 0x0000_0100_0000_01b3
        }
        let hex = String(hash, radix: 16, uppercase: false)
        let padded = String(repeating: "0", count: max(0, 16 - hex.count)) + hex
        return "epsilon-private-\(padded)"
    }

    /// Classify an item's privacy boundary fail-closed.
    /// - Absent `isSealedHint` is NEVER treated as affirmative `Standard` when `projectSlug` is unknown.
    /// - Any unverified remote or swarm-scoped item lacking a `projectSlug` (`hasUnverifiedScope == true`)
    ///   resolves to `.unknownProject` and MUST fail closed!
    public static func classifyBoundary(
        projectSlug: String?,
        isSealedHint: Bool,
        knownStandardProjectSlugs: Set<String>,
        knownSealedProjectSlugs: Set<String>,
        hasUnverifiedScope: Bool = false
    ) -> ProjectPrivacyBoundary {
        if isSealedHint {
            return .sealed
        }
        guard let slug = projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines),
              !slug.isEmpty else {
            return hasUnverifiedScope ? .unknownProject : .noProject
        }
        if knownSealedProjectSlugs.contains(slug) {
            return .sealed
        }
        if knownStandardProjectSlugs.contains(slug) {
            return .knownStandard
        }
        return .unknownProject
    }

    /// Build a redacted-when-needed local notification payload, or `nil` if suppressed
    /// (quiet handoff, snoozed, resolved, or non-alert update).
    public static func buildLocalNotification(
        tier: InboxTier,
        isApproval: Bool,
        isQuietHandoff: Bool,
        cardKind: String?,
        itemKind: String?,
        dedupKey: String,
        title: String,
        summary: String,
        nodeLabel: String?,
        projectSlug: String?,
        swarmId: String?,
        isSealedHint: Bool,
        metadata: [String: String],
        knownStandardProjectSlugs: Set<String>,
        knownSealedProjectSlugs: Set<String>,
        peerId: String? = nil,
        scopeId: String? = nil
    ) -> LocalNotificationPayload? {
        guard tier.isActive, !isQuietHandoff else { return nil }
        let trimmedKey = dedupKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKey.isEmpty else { return nil }

        let urgent: Bool
        let titlePrefix: String
        let categoryIdentifier: String

        switch tier {
        case .needsApproval:
            urgent = true
            titlePrefix = "Approval Needed"
            categoryIdentifier = "epsilon.inbox.approval"
        case .questions:
            urgent = true
            titlePrefix = "Question"
            categoryIdentifier = "epsilon.inbox.question"
        case .alertsAndUpdates:
            if isApproval {
                urgent = true
                titlePrefix = "Approval Needed"
                categoryIdentifier = "epsilon.inbox.approval"
            } else {
                let isAlert = cardKind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "alert"
                    || itemKind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "alert"
                guard isAlert else { return nil }
                if metadata["quiet"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "true" {
                    return nil
                }
                let sev = (metadata["alert_severity"] ?? metadata["severity"] ?? "")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                if sev == "quiet" { return nil }
                urgent = (sev == "error" || sev == "critical")
                titlePrefix = "Alert"
                categoryIdentifier = "epsilon.inbox.alert"
            }
        case .snoozed, .resolved:
            return nil
        }

        // Treat any unverified remote or swarm/scope-tagged item without a project slug as unknown!
        let hasSwarm = !(swarmId?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasNode = !(nodeLabel?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let trimmedPeer = peerId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let hasPeer = !trimmedPeer.isEmpty && trimmedPeer != "local"
        let hasScope = !(scopeId?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasUnverifiedScope = hasSwarm || hasNode || hasPeer || hasScope

        let boundary = classifyBoundary(
            projectSlug: projectSlug,
            isSealedHint: isSealedHint,
            knownStandardProjectSlugs: knownStandardProjectSlugs,
            knownSealedProjectSlugs: knownSealedProjectSlugs,
            hasUnverifiedScope: hasUnverifiedScope
        )
        if boundary.mustFailClosed {
            return LocalNotificationPayload(
                dedupKey: trimmedKey,
                identifier: opaqueRedactedIdentifier(for: trimmedKey),
                title: RedactedNotificationCopy.title,
                subtitle: "",
                body: RedactedNotificationCopy.body,
                threadIdentifier: RedactedNotificationCopy.threadIdentifier,
                categoryIdentifier: categoryIdentifier,
                isRedacted: true,
                urgent: urgent
            )
        }

        let displayTitle = title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? trimmedKey
            : title.trimmingCharacters(in: .whitespacesAndNewlines)
        let fullTitle = "\(titlePrefix) — \(displayTitle)"
        let subtitleParts: [String] = [nodeLabel, projectSlug, swarmId]
            .compactMap { raw in
                guard let raw else { return nil }
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : trimmed
            }
        let subtitle = subtitleParts.joined(separator: " · ")
        let trimmedSummary = summary.trimmingCharacters(in: .whitespacesAndNewlines)
        let baseBody = trimmedSummary.isEmpty ? displayTitle : trimmedSummary
        let singleLine = baseBody
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        let body = singleLine.count > 240 ? String(singleLine.prefix(239)) + "…" : singleLine
        let threadIdentifier = swarmId.flatMap { $0.isEmpty ? nil : $0 }
            ?? nodeLabel.flatMap { $0.isEmpty ? nil : $0 }
            ?? "epsilon-inbox"

        return LocalNotificationPayload(
            dedupKey: trimmedKey,
            identifier: "epsilon.inbox.\(trimmedKey)",
            title: fullTitle,
            subtitle: subtitle,
            body: body,
            threadIdentifier: threadIdentifier,
            categoryIdentifier: categoryIdentifier,
            isRedacted: false,
            urgent: urgent
        )
    }

    /// Convenience overload for `InboxProjectionItem`.
    public static func buildLocalNotification(
        for item: InboxProjectionItem,
        knownStandardProjectSlugs: Set<String>,
        knownSealedProjectSlugs: Set<String>
    ) -> LocalNotificationPayload? {
        buildLocalNotification(
            tier: item.tier,
            isApproval: item.isApproval,
            isQuietHandoff: item.isQuietHandoff,
            cardKind: item.cardKind,
            itemKind: item.itemKind,
            dedupKey: item.notificationDedupKey,
            title: item.displayTitle,
            summary: item.summary,
            nodeLabel: item.nodeLabel,
            projectSlug: item.projectSlug,
            swarmId: item.swarmId,
            isSealedHint: item.isSealedHint,
            metadata: item.metadata,
            knownStandardProjectSlugs: knownStandardProjectSlugs,
            knownSealedProjectSlugs: knownSealedProjectSlugs,
            peerId: item.peerId,
            scopeId: item.scopeId
        )
    }

    /// Resolve Single-Voice & fail-closed Discuss routing identically across macOS and iOS.
    ///
    /// - Strict Single-Voice: whenever an enabled `cos.<slug>` owns the route and its pinned
    ///   node is offline (or missing session), ALWAYS blocks with a calm visible offline banner
    ///   and NEVER falls back to Global CoS (for both `Sealed` AND `Standard` projects).
    /// - Fail-closed privacy: `Sealed`, `project_sealed=true`, unknown projects, and unverified
    ///   remote/swarm scopes (`hasUnverifiedScope == true`) ALWAYS fail closed.
    public static func resolveDiscussRouting(
        projectSlug: String?,
        isSealedHint: Bool,
        knownStandardProjectSlugs: Set<String>,
        knownSealedProjectSlugs: Set<String>,
        projectCos: CosSummary?,
        hasUnverifiedScope: Bool = false,
        isPinnedNodeOnline: (String) -> Bool = { _ in false },
        pinnedNodeLabel: (String) -> String = { $0 }
    ) -> DiscussRoutingDecision {
        let trimmedSlug = projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveSlug = (trimmedSlug?.isEmpty == false) ? trimmedSlug : nil
        let boundary = classifyBoundary(
            projectSlug: effectiveSlug,
            isSealedHint: isSealedHint,
            knownStandardProjectSlugs: knownStandardProjectSlugs,
            knownSealedProjectSlugs: knownSealedProjectSlugs,
            hasUnverifiedScope: hasUnverifiedScope
        )

        if let slug = effectiveSlug, let cos = projectCos, cos.enabled {
            let pinned = cos.pinnedNode?.trimmingCharacters(in: .whitespacesAndNewlines)
            let isLocalOrUnset = (pinned == nil || pinned?.isEmpty == true || pinned == "local")
            let online = isLocalOrUnset || (pinned.map(isPinnedNodeOnline) ?? false)
            if online && !cos.sessionId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return .routeToProjectCos(
                    slug: slug,
                    sessionId: cos.sessionId,
                    pinnedPeerId: isLocalOrUnset ? nil : pinned
                )
            }
            // Strict Single-Voice: enabled Project CoS owns the route — ZERO Global CoS fallback!
            if !online {
                let nodeName = pinned.map(pinnedNodeLabel) ?? "remote node"
                if boundary.mustFailClosed {
                    return .failClosed(
                        banner: "cos.\(slug)'s pinned node (\(nodeName)) is offline, and Global Chief of Staff cannot view Sealed project items."
                    )
                }
                return .failClosed(
                    banner: "cos.\(slug)'s pinned node (\(nodeName)) is offline. Reconnect \(nodeName) to discuss this project's items with cos.\(slug)."
                )
            }
            return .failClosed(
                banner: "cos.\(slug)'s session is currently unavailable. Retry once cos.\(slug) is ready."
            )
        } else if boundary.mustFailClosed {
            switch boundary {
            case .unknownProject:
                if let slugLabel = effectiveSlug {
                    return .failClosed(
                        banner: "Cannot verify privacy boundary for project '\(slugLabel)' (project metadata not loaded). Global Chief of Staff handoff is blocked to protect Sealed items."
                    )
                }
                return .failClosed(
                    banner: "Cannot verify privacy boundary for this remote or swarm-scoped item. Global Chief of Staff handoff is blocked to protect Sealed items."
                )
            case .sealed:
                if let slug = effectiveSlug {
                    return .failClosed(
                        banner: "Global Chief of Staff cannot view Sealed project '\(slug)' items. Enable cos.\(slug) to discuss privately."
                    )
                }
                return .failClosed(
                    banner: "Global Chief of Staff cannot view Sealed project items."
                )
            case .noProject, .knownStandard:
                break
            }
        }

        return .routeToGlobalCos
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
