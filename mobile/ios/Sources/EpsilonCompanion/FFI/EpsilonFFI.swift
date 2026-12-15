import EpsilonMobileFFI
import Foundation

// MARK: - Typed FFI Errors (Zero-Secret-Echo)

/// Typed error surface returned by `EpsilonFFI`.
///
/// Error messages are sanitized and never echo secret keys, seeds, or `#fragment` URIs (`PR-08`).
enum EpsilonFFIError: Error, LocalizedError, Equatable {
    case nullPointer(function: String)
    case invalidUTF8(function: String)
    case encodingFailed(String)
    case decodingFailed(function: String)
    case ffiError(code: String, message: String)

    var errorDescription: String? {
        switch self {
        case .nullPointer(let fn):
            return "Native bridge returned an empty pointer (\(fn))."
        case .invalidUTF8(let fn):
            return "Native bridge returned invalid UTF-8 (\(fn))."
        case .encodingFailed(let context):
            return "Unable to serialize \(context)."
        case .decodingFailed(let fn):
            return "Unable to decode native response (\(fn))."
        case .ffiError(let code, let message):
            if code.contains("pairing") {
                return "Invalid pairing URI — check the #fragment format."
            }
            return message.isEmpty ? "Operation failed (\(code))." : message
        }
    }
}

// MARK: - Lossless JSON Value Codec

/// Lossless `Codable` JSON tree used to forward Rust-constructed wire payloads
/// (`MobileRendezvousMessage`, `RpcRequest`, `SignedMobileApprovalDecision`, `CardResponsePayload`)
/// without duplicating wire serialization logic in Swift.
enum JSONValue: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case uint(UInt64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .int(i)
        } else if let u = try? container.decode(UInt64.self) {
            self = .uint(u)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let b):
            try container.encode(b)
        case .int(let i):
            try container.encode(i)
        case .uint(let u):
            try container.encode(u)
        case .double(let d):
            try container.encode(d)
        case .string(let s):
            try container.encode(s)
        case .array(let arr):
            try container.encode(arr)
        case .object(let obj):
            try container.encode(obj)
        }
    }

    var objectValue: [String: JSONValue]? {
        if case .object(let dict) = self { return dict }
        return nil
    }

    var arrayValue: [JSONValue]? {
        if case .array(let arr) = self { return arr }
        return nil
    }

    var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    var uint64Value: UInt64? {
        switch self {
        case .uint(let u):
            return u
        case .int(let i) where i >= 0:
            return UInt64(i)
        case .double(let d) where d.isFinite && d >= 0 && d < Double(UInt64.max):
            return UInt64(d)
        default:
            return nil
        }
    }

    func toJSONString() throws -> String {
        let data = try JSONEncoder().encode(self)
        guard let str = String(data: data, encoding: .utf8) else {
            throw EpsilonFFIError.encodingFailed("JSON payload")
        }
        return str
    }
}

// MARK: - Rust FFI Wire Models (Exact snake_case CodingKeys)

private struct FFIErrorPayload: Decodable {
    let code: String
    let message: String
}

private struct FFIEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: FFIErrorPayload?
}

private struct ExportSeedResponse: Decodable {
    let seedHex: String

    enum CodingKeys: String, CodingKey {
        case seedHex = "seed_hex"
    }
}

struct OwnerIdentity: Codable, Sendable, Equatable {
    let ownerPublicKeyHex: String
    let ownerPeerId: String
    let shortFingerprint: String

    enum CodingKeys: String, CodingKey {
        case ownerPublicKeyHex = "owner_public_key_hex"
        case ownerPeerId = "owner_peer_id"
        case shortFingerprint = "short_fingerprint"
    }
}

struct PairingInfo: Codable, Sendable, Equatable {
    let version: UInt32
    let rendezvousUrl: String
    let rendezvousHost: String
    let swarmId: String
    let swarmIdHash: String
    let targetPeerId: String
    let targetShortFingerprint: String

    enum CodingKeys: String, CodingKey {
        case version
        case rendezvousUrl = "rendezvous_url"
        case rendezvousHost = "rendezvous_host"
        case swarmId = "swarm_id"
        case swarmIdHash = "swarm_id_hash"
        case targetPeerId = "target_peer_id"
        case targetShortFingerprint = "target_short_fingerprint"
    }
}

struct ClearPairingResponse: Codable, Sendable, Equatable {
    let cleared: Bool
}

struct RendezvousEnvelope: Codable, Sendable, Equatable {
    let swarmIdHash: String
    let senderPeer: String
    let nonceB64: String
    let ciphertextB64: String
    let createdAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case swarmIdHash = "swarm_id_hash"
        case senderPeer = "sender_peer"
        case nonceB64 = "nonce_b64"
        case ciphertextB64 = "ciphertext_b64"
        case createdAtMs = "created_at_ms"
    }
}

enum ApprovalDecisionKind: String, Codable, Sendable, Equatable {
    case approveOnce = "approve_once"
    case approveForSwarm = "approve_for_swarm"
    case deny = "deny"
}

struct SignApprovalRequest: Encodable, Sendable, Equatable {
    let approvalId: String
    let dispatchId: String
    let payloadSha256Hex: String
    let targetPeerId: String
    let decision: ApprovalDecisionKind
    let reason: String?
    let issuedAtMs: UInt64
    let expiresAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case approvalId = "approval_id"
        case dispatchId = "dispatch_id"
        case payloadSha256Hex = "payload_sha256_hex"
        case targetPeerId = "target_peer_id"
        case decision
        case reason
        case issuedAtMs = "issued_at_ms"
        case expiresAtMs = "expires_at_ms"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(approvalId, forKey: .approvalId)
        try container.encode(dispatchId, forKey: .dispatchId)
        try container.encode(payloadSha256Hex, forKey: .payloadSha256Hex)
        try container.encode(targetPeerId, forKey: .targetPeerId)
        try container.encode(decision, forKey: .decision)
        if let reason, !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            try container.encode(reason, forKey: .reason)
        }
        try container.encode(issuedAtMs, forKey: .issuedAtMs)
        try container.encode(expiresAtMs, forKey: .expiresAtMs)
    }
}

struct SignApprovalResponse: Codable, Sendable, Equatable {
    let decision: JSONValue
    let message: JSONValue
}

struct VerifyApprovalResponse: Codable, Sendable, Equatable {
    let valid: Bool
}

// MARK: - Attention Inbox Models

struct CardChoice: Codable, Sendable, Equatable, Identifiable, Hashable {
    let id: String
    let label: String
    let description: String?
}

struct MobileApprovalMeta: Codable, Sendable, Equatable, Hashable {
    let approvalId: String
    let dispatchId: String
    let payloadSha256Hex: String
    let targetPeerId: String?
    let shortTargetFingerprint: String
    let shortDigestFingerprint: String
    let requesterLabel: String?
    let requesterTier: String?

    enum CodingKeys: String, CodingKey {
        case approvalId = "approval_id"
        case dispatchId = "dispatch_id"
        case payloadSha256Hex = "payload_sha256_hex"
        case targetPeerId = "target_peer_id"
        case shortTargetFingerprint = "short_target_fingerprint"
        case shortDigestFingerprint = "short_digest_fingerprint"
        case requesterLabel = "requester_label"
        case requesterTier = "requester_tier"
    }
}

struct MobileCardMeta: Codable, Sendable, Equatable, Hashable {
    let cardId: String
    let cardKind: String
    let from: String
    let choices: [CardChoice]
    let multiSelect: Bool
    let allowFreeform: Bool
    let actions: [String]
    let responseCount: Int

    enum CodingKeys: String, CodingKey {
        case cardId = "card_id"
        case cardKind = "card_kind"
        case from
        case choices
        case multiSelect = "multi_select"
        case allowFreeform = "allow_freeform"
        case actions
        case responseCount = "response_count"
    }

    init(
        cardId: String,
        cardKind: String,
        from: String,
        choices: [CardChoice] = [],
        multiSelect: Bool = false,
        allowFreeform: Bool = false,
        actions: [String] = [],
        responseCount: Int = 0
    ) {
        self.cardId = cardId
        self.cardKind = cardKind
        self.from = from
        self.choices = choices
        self.multiSelect = multiSelect
        self.allowFreeform = allowFreeform
        self.actions = actions
        self.responseCount = responseCount
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        cardId = try container.decode(String.self, forKey: .cardId)
        cardKind = try container.decode(String.self, forKey: .cardKind)
        from = try container.decode(String.self, forKey: .from)
        choices = try container.decodeIfPresent([CardChoice].self, forKey: .choices) ?? []
        multiSelect = try container.decodeIfPresent(Bool.self, forKey: .multiSelect) ?? false
        allowFreeform = try container.decodeIfPresent(Bool.self, forKey: .allowFreeform) ?? false
        actions = try container.decodeIfPresent([String].self, forKey: .actions) ?? []
        responseCount = try container.decodeIfPresent(Int.self, forKey: .responseCount) ?? 0
    }
}

/// Canonical five-tier Attention Inbox counts mirroring `epsilon_proto::InboxTierCounts`
/// (`OPP-07`, `[D83]`, ADR 0021).
struct InboxTierCounts: Codable, Sendable, Equatable {
    let needsApproval: Int
    let questions: Int
    let alertsAndUpdates: Int
    let snoozed: Int
    let resolved: Int

    enum CodingKeys: String, CodingKey {
        case needsApproval = "needs_approval"
        case questions
        case alertsAndUpdates = "alerts_and_updates"
        case snoozed
        case resolved
    }

    var allOpen: Int {
        needsApproval + questions + alertsAndUpdates
    }

    var total: Int {
        allOpen + snoozed + resolved
    }

    static let empty = InboxTierCounts(
        needsApproval: 0,
        questions: 0,
        alertsAndUpdates: 0,
        snoozed: 0,
        resolved: 0
    )
}

/// Canonical 5-tier Attention Inbox item projected strictly by Rust FFI (`OPP-07`, `[D83]`, ADR 0021).
struct MobileInboxItem: Codable, Sendable, Equatable, Identifiable, Hashable {
    let id: String
    let itemKind: String
    let title: String
    let subtitle: String
    let summary: String
    let swarmId: String
    let projectSlug: String?
    let nodeLabel: String?
    let peerId: String?
    let from: String?
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`).
    let delegatedBy: String?
    let state: String
    let isOpen: Bool
    let isExpired: Bool
    let isSnoozed: Bool
    /// Canonical 5-tier priority rank (`0..=4`, matching `epsilon_proto::InboxTier::rank()`):
    /// `0` = `needs_approval`, `1` = `questions`, `2` = `alerts_and_updates`,
    /// `3` = `snoozed`, `4` = `resolved`.
    let tier: UInt8
    let tierName: String
    let snoozedUntilMs: UInt64?
    let wakeOnActivity: Bool
    let createdAtMs: UInt64
    let updatedAtMs: UInt64
    let expiresAtMs: UInt64?
    let metadata: [String: String]
    let approval: MobileApprovalMeta?
    let card: MobileCardMeta?

    enum CodingKeys: String, CodingKey {
        case id
        case itemKind = "item_kind"
        case title
        case subtitle
        case summary
        case swarmId = "swarm_id"
        case projectSlug = "project_slug"
        case nodeLabel = "node_label"
        case peerId = "peer_id"
        case from
        case delegatedBy = "delegated_by"
        case state
        case isOpen = "is_open"
        case isExpired = "is_expired"
        case isSnoozed = "is_snoozed"
        case tier
        case tierName = "tier_name"
        case snoozedUntilMs = "snoozed_until_ms"
        case wakeOnActivity = "wake_on_activity"
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
        case expiresAtMs = "expires_at_ms"
        case metadata
        case approval
        case card
    }

    init(
        id: String,
        itemKind: String,
        title: String,
        subtitle: String,
        summary: String,
        swarmId: String,
        projectSlug: String? = nil,
        nodeLabel: String? = nil,
        peerId: String? = nil,
        from: String? = nil,
        delegatedBy: String? = nil,
        state: String,
        isOpen: Bool,
        isExpired: Bool,
        isSnoozed: Bool = false,
        tier: UInt8,
        tierName: String,
        snoozedUntilMs: UInt64? = nil,
        wakeOnActivity: Bool = false,
        createdAtMs: UInt64,
        updatedAtMs: UInt64? = nil,
        expiresAtMs: UInt64? = nil,
        metadata: [String: String] = [:],
        approval: MobileApprovalMeta? = nil,
        card: MobileCardMeta? = nil
    ) {
        self.id = id
        self.itemKind = itemKind
        self.title = title
        self.subtitle = subtitle
        self.summary = summary
        self.swarmId = swarmId
        self.projectSlug = projectSlug
        self.nodeLabel = nodeLabel
        self.peerId = peerId
        self.from = from
        self.delegatedBy = delegatedBy
        self.state = state
        self.isOpen = isOpen
        self.isExpired = isExpired
        self.isSnoozed = isSnoozed
        self.tier = tier
        self.tierName = tierName
        self.snoozedUntilMs = snoozedUntilMs
        self.wakeOnActivity = wakeOnActivity
        self.createdAtMs = createdAtMs
        self.updatedAtMs = updatedAtMs ?? createdAtMs
        self.expiresAtMs = expiresAtMs
        self.metadata = metadata
        self.approval = approval
        self.card = card
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        itemKind = try container.decode(String.self, forKey: .itemKind)
        title = try container.decode(String.self, forKey: .title)
        subtitle = try container.decode(String.self, forKey: .subtitle)
        summary = try container.decode(String.self, forKey: .summary)
        swarmId = try container.decode(String.self, forKey: .swarmId)
        projectSlug = try container.decodeIfPresent(String.self, forKey: .projectSlug)
        nodeLabel = try container.decodeIfPresent(String.self, forKey: .nodeLabel)
        peerId = try container.decodeIfPresent(String.self, forKey: .peerId)
        from = try container.decodeIfPresent(String.self, forKey: .from)
        delegatedBy = try container.decodeIfPresent(String.self, forKey: .delegatedBy)
        state = try container.decode(String.self, forKey: .state)
        isOpen = try container.decode(Bool.self, forKey: .isOpen)
        isExpired = try container.decode(Bool.self, forKey: .isExpired)
        isSnoozed = try container.decodeIfPresent(Bool.self, forKey: .isSnoozed) ?? false
        tier = try container.decode(UInt8.self, forKey: .tier)
        tierName = try container.decodeIfPresent(String.self, forKey: .tierName) ?? "alerts_and_updates"
        snoozedUntilMs = try container.decodeIfPresent(UInt64.self, forKey: .snoozedUntilMs)
        wakeOnActivity = try container.decodeIfPresent(Bool.self, forKey: .wakeOnActivity) ?? false
        createdAtMs = try container.decode(UInt64.self, forKey: .createdAtMs)
        updatedAtMs = try container.decodeIfPresent(UInt64.self, forKey: .updatedAtMs) ?? createdAtMs
        expiresAtMs = try container.decodeIfPresent(UInt64.self, forKey: .expiresAtMs)
        metadata = try container.decodeIfPresent([String: String].self, forKey: .metadata) ?? [:]
        approval = try container.decodeIfPresent(MobileApprovalMeta.self, forKey: .approval)
        card = try container.decodeIfPresent(MobileCardMeta.self, forKey: .card)
    }

    var contextPillLabel: String {
        if let projectSlug, !projectSlug.isEmpty {
            return swarmId.isEmpty ? projectSlug : "\(projectSlug) / \(swarmId)"
        }
        return swarmId.isEmpty ? "inbox" : swarmId
    }

    /// Non-impersonating delegation badge (`--from <acting_agent> --delegated-by <principal>`).
    var delegationBadgeLabel: String? {
        guard let delegatedBy, !delegatedBy.isEmpty else { return nil }
        if let from, !from.isEmpty {
            return "\(from) · delegated by \(delegatedBy)"
        }
        return "delegated by \(delegatedBy)"
    }
}

struct MobileInboxProjection: Codable, Sendable, Equatable {
    let openCount: Int
    let approvalCount: Int
    let questionCount: Int
    let tierCounts: InboxTierCounts
    let prunedCount: Int
    let generatedAtMs: UInt64
    let revision: UInt64
    let cursor: String?
    let items: [MobileInboxItem]

    enum CodingKeys: String, CodingKey {
        case openCount = "open_count"
        case approvalCount = "approval_count"
        case questionCount = "question_count"
        case tierCounts = "tier_counts"
        case prunedCount = "pruned_count"
        case generatedAtMs = "generated_at_ms"
        case revision
        case cursor
        case items
    }

    init(
        openCount: Int,
        approvalCount: Int,
        questionCount: Int,
        tierCounts: InboxTierCounts = .empty,
        prunedCount: Int = 0,
        generatedAtMs: UInt64 = 0,
        revision: UInt64 = 0,
        cursor: String? = nil,
        items: [MobileInboxItem]
    ) {
        self.openCount = openCount
        self.approvalCount = approvalCount
        self.questionCount = questionCount
        self.tierCounts = tierCounts
        self.prunedCount = prunedCount
        self.generatedAtMs = generatedAtMs
        self.revision = revision
        self.cursor = cursor
        self.items = items
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        openCount = try container.decode(Int.self, forKey: .openCount)
        approvalCount = try container.decode(Int.self, forKey: .approvalCount)
        questionCount = try container.decode(Int.self, forKey: .questionCount)
        tierCounts = try container.decodeIfPresent(InboxTierCounts.self, forKey: .tierCounts) ?? .empty
        prunedCount = try container.decodeIfPresent(Int.self, forKey: .prunedCount) ?? 0
        generatedAtMs = try container.decodeIfPresent(UInt64.self, forKey: .generatedAtMs) ?? 0
        revision = try container.decodeIfPresent(UInt64.self, forKey: .revision) ?? 0
        cursor = try container.decodeIfPresent(String.self, forKey: .cursor)
        items = try container.decode([MobileInboxItem].self, forKey: .items)
    }

    static let empty = MobileInboxProjection(
        openCount: 0,
        approvalCount: 0,
        questionCount: 0,
        tierCounts: .empty,
        prunedCount: 0,
        generatedAtMs: 0,
        revision: 0,
        cursor: nil,
        items: []
    )
}

struct BuildCardResponseRequest: Encodable, Sendable, Equatable {
    let requestId: String?
    let swarmId: String?
    let peerId: String?
    let cardId: String
    let actor: String?
    let delegatedBy: String?
    let choiceIds: [String]?
    let text: String?
    let action: String?
    let approved: Bool?
    let nextState: String?

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case swarmId = "swarm_id"
        case peerId = "peer_id"
        case cardId = "card_id"
        case actor
        case delegatedBy = "delegated_by"
        case choiceIds = "choice_ids"
        case text
        case action
        case approved
        case nextState = "next_state"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        if let requestId { try container.encode(requestId, forKey: .requestId) }
        if let swarmId, !swarmId.isEmpty { try container.encode(swarmId, forKey: .swarmId) }
        if let peerId, !peerId.isEmpty { try container.encode(peerId, forKey: .peerId) }
        try container.encode(cardId, forKey: .cardId)
        if let actor { try container.encode(actor, forKey: .actor) }
        if let delegatedBy, !delegatedBy.isEmpty { try container.encode(delegatedBy, forKey: .delegatedBy) }
        if let choiceIds, !choiceIds.isEmpty {
            try container.encode(choiceIds, forKey: .choiceIds)
        }
        if let text, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            try container.encode(text, forKey: .text)
        }
        if let action { try container.encode(action, forKey: .action) }
        if let approved { try container.encode(approved, forKey: .approved) }
        if let nextState { try container.encode(nextState, forKey: .nextState) }
    }
}

struct BuiltCardResponse: Codable, Sendable, Equatable {
    let payload: JSONValue
    let rpcRequest: JSONValue
    let message: JSONValue

    enum CodingKeys: String, CodingKey {
        case payload
        case rpcRequest = "rpc_request"
        case message
    }
}

/// Request payload for `epsilon_mobile_build_inbox_triage_request` (`inbox.triage`, `OPP-06`).
struct BuildInboxTriageRequest: Encodable, Sendable, Equatable {
    let requestId: String?
    let cardId: String
    let snoozedUntilMs: UInt64?
    let wakeOnActivity: Bool
    let actor: String?
    let peerId: String?
    let updatedAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case cardId = "card_id"
        case snoozedUntilMs = "snoozed_until_ms"
        case wakeOnActivity = "wake_on_activity"
        case actor
        case peerId = "peer_id"
        case updatedAtMs = "updated_at_ms"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        if let requestId { try container.encode(requestId, forKey: .requestId) }
        try container.encode(cardId, forKey: .cardId)
        try container.encode(snoozedUntilMs, forKey: .snoozedUntilMs)
        try container.encode(wakeOnActivity, forKey: .wakeOnActivity)
        if let actor { try container.encode(actor, forKey: .actor) }
        if let peerId, !peerId.isEmpty { try container.encode(peerId, forKey: .peerId) }
        if let updatedAtMs { try container.encode(updatedAtMs, forKey: .updatedAtMs) }
    }
}

struct BuiltInboxTriageRequest: Codable, Sendable, Equatable {
    let op: JSONValue
    let rpcRequest: JSONValue
    let message: JSONValue

    enum CodingKeys: String, CodingKey {
        case op
        case rpcRequest = "rpc_request"
        case message
    }
}

// MARK: - Swarm Pulse Models

struct SwarmPulseSummary: Codable, Sendable, Equatable {
    let totalNodes: Int
    let onlineNodes: Int
    let totalProjects: Int
    let activeSwarms: Int
    let stalledSwarms: Int
    let openCards: Int

    enum CodingKeys: String, CodingKey {
        case totalNodes = "total_nodes"
        case onlineNodes = "online_nodes"
        case totalProjects = "total_projects"
        case activeSwarms = "active_swarms"
        case stalledSwarms = "stalled_swarms"
        case openCards = "open_cards"
    }

    static let empty = SwarmPulseSummary(
        totalNodes: 0,
        onlineNodes: 0,
        totalProjects: 0,
        activeSwarms: 0,
        stalledSwarms: 0,
        openCards: 0
    )
}

struct PulseNodeView: Codable, Sendable, Equatable, Identifiable {
    let label: String
    let role: String
    let status: String
    let shortFingerprint: String
    let activeSwarms: Int
    let activeWorkers: Int

    var id: String { "\(label)-\(shortFingerprint)" }

    enum CodingKeys: String, CodingKey {
        case label
        case role
        case status
        case shortFingerprint = "short_fingerprint"
        case activeSwarms = "active_swarms"
        case activeWorkers = "active_workers"
    }
}

struct PulseProjectView: Codable, Sendable, Equatable, Identifiable {
    let slug: String
    let label: String
    let status: String
    let activeSwarms: Int
    let openCards: Int
    let spendUsd: Double?

    var id: String { slug }

    enum CodingKeys: String, CodingKey {
        case slug
        case label
        case status
        case activeSwarms = "active_swarms"
        case openCards = "open_cards"
        case spendUsd = "spend_usd"
    }
}

struct PulseSwarmView: Codable, Sendable, Equatable, Identifiable {
    let swarmId: String
    let label: String
    let projectSlug: String?
    let status: String
    let memberCount: Int
    let activeWorkers: Int
    let openCards: Int
    let stalledCount: Int

    var id: String { swarmId }

    enum CodingKeys: String, CodingKey {
        case swarmId = "swarm_id"
        case label
        case projectSlug = "project_slug"
        case status
        case memberCount = "member_count"
        case activeWorkers = "active_workers"
        case openCards = "open_cards"
        case stalledCount = "stalled_count"
    }
}

struct PulseBoardHighlightView: Codable, Sendable, Equatable, Identifiable {
    let id: String
    let swarmId: String
    let from: String
    let kind: String
    let summary: String
    let createdAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case id
        case swarmId = "swarm_id"
        case from
        case kind
        case summary
        case createdAtMs = "created_at_ms"
    }
}

struct SwarmPulseProjection: Codable, Sendable, Equatable {
    let summary: SwarmPulseSummary
    let nodes: [PulseNodeView]
    let projects: [PulseProjectView]
    let swarms: [PulseSwarmView]
    let boardHighlights: [PulseBoardHighlightView]

    enum CodingKeys: String, CodingKey {
        case summary
        case nodes
        case projects
        case swarms
        case boardHighlights = "board_highlights"
    }

    static let empty = SwarmPulseProjection(
        summary: .empty,
        nodes: [],
        projects: [],
        swarms: [],
        boardHighlights: []
    )
}

// MARK: - Chief of Staff Models (`[D77]`)

struct CosTraceEntry: Codable, Sendable, Equatable, Identifiable {
    let kind: String
    let label: String
    let summary: String
    let tsMs: UInt64

    var id: String { "\(tsMs)-\(kind)-\(label)-\(summary.prefix(24))" }

    enum CodingKeys: String, CodingKey {
        case kind
        case label
        case summary
        case tsMs = "ts_ms"
    }
}

struct CosChatMessage: Codable, Sendable, Equatable, Identifiable {
    let id: String
    let role: String
    let text: String
    let tsMs: UInt64
    let stepCount: Int
    let trace: [CosTraceEntry]

    enum CodingKeys: String, CodingKey {
        case id
        case role
        case text
        case tsMs = "ts_ms"
        case stepCount = "step_count"
        case trace
    }

    init(
        id: String,
        role: String,
        text: String,
        tsMs: UInt64,
        stepCount: Int = 0,
        trace: [CosTraceEntry] = []
    ) {
        self.id = id
        self.role = role
        self.text = text
        self.tsMs = tsMs
        self.stepCount = stepCount
        self.trace = trace
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        role = try container.decode(String.self, forKey: .role)
        text = try container.decode(String.self, forKey: .text)
        tsMs = try container.decodeIfPresent(UInt64.self, forKey: .tsMs) ?? 0
        stepCount = try container.decodeIfPresent(Int.self, forKey: .stepCount) ?? 0
        trace = try container.decodeIfPresent([CosTraceEntry].self, forKey: .trace) ?? []
    }
}

struct CosMessagesProjection: Codable, Sendable, Equatable {
    let includeTrace: Bool
    let activityPill: String?
    let hiddenStepCount: Int
    let messages: [CosChatMessage]
    let trailingTrace: [CosTraceEntry]

    enum CodingKeys: String, CodingKey {
        case includeTrace = "include_trace"
        case activityPill = "activity_pill"
        case hiddenStepCount = "hidden_step_count"
        case messages
        case trailingTrace = "trailing_trace"
    }

    init(
        includeTrace: Bool = false,
        activityPill: String? = nil,
        hiddenStepCount: Int = 0,
        messages: [CosChatMessage] = [],
        trailingTrace: [CosTraceEntry] = []
    ) {
        self.includeTrace = includeTrace
        self.activityPill = activityPill
        self.hiddenStepCount = hiddenStepCount
        self.messages = messages
        self.trailingTrace = trailingTrace
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        includeTrace = try container.decodeIfPresent(Bool.self, forKey: .includeTrace) ?? false
        activityPill = try container.decodeIfPresent(String.self, forKey: .activityPill)
        hiddenStepCount = try container.decodeIfPresent(Int.self, forKey: .hiddenStepCount) ?? 0
        messages = try container.decodeIfPresent([CosChatMessage].self, forKey: .messages) ?? []
        trailingTrace = try container.decodeIfPresent([CosTraceEntry].self, forKey: .trailingTrace) ?? []
    }

    static let empty = CosMessagesProjection()
}

struct BuildCosCardHandoffRequest: Encodable, Sendable, Equatable {
    let requestId: String?
    let cardId: String
    let cardTitle: String
    let cardKind: String
    let swarmId: String?
    let projectSlug: String?
    let userNote: String?
    let wait: Bool?

    enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case cardId = "card_id"
        case cardTitle = "card_title"
        case cardKind = "card_kind"
        case swarmId = "swarm_id"
        case projectSlug = "project_slug"
        case userNote = "user_note"
        case wait
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        if let requestId { try container.encode(requestId, forKey: .requestId) }
        try container.encode(cardId, forKey: .cardId)
        try container.encode(cardTitle, forKey: .cardTitle)
        try container.encode(cardKind, forKey: .cardKind)
        if let swarmId, !swarmId.isEmpty { try container.encode(swarmId, forKey: .swarmId) }
        if let projectSlug, !projectSlug.isEmpty { try container.encode(projectSlug, forKey: .projectSlug) }
        if let userNote, !userNote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            try container.encode(userNote, forKey: .userNote)
        }
        if let wait { try container.encode(wait, forKey: .wait) }
    }
}

struct BuiltCosCardHandoff: Codable, Sendable, Equatable {
    let prompt: String
    let rpcRequest: JSONValue
    let message: JSONValue

    enum CodingKeys: String, CodingKey {
        case prompt
        case rpcRequest = "rpc_request"
        case message
    }
}

// MARK: - Safe Swift Bridge over All 21 `EpsilonMobileFFI` C-ABI Symbols

/// Safe, thread-safe Swift wrapper around the Rust `EpsilonMobileClient` opaque handle
/// and pure projection functions in `crates/epsilon-mobile-ffi`.
///
/// Memory safety guarantees:
/// - Every non-secret `char *` returned by C is freed via `epsilon_mobile_string_free` in `defer`.
/// - The secret `char *` returned by `epsilon_mobile_client_export_seed_hex` is freed via
///   `epsilon_mobile_secret_string_free` in `defer` (volatile-zeroized in place before free).
/// - The opaque `EpsilonMobileClient *` handle is freed exactly once in `deinit` via
///   `epsilon_mobile_handle_free`.
/// - `EpsilonMobileClient` is internally synchronized (`Send + Sync` in Rust), and `handle`
///   never escapes `self`, so ARC prevents `deinit` from racing any in-flight call.
final class EpsilonFFI: @unchecked Sendable {
    private let handle: OpaquePointer

    private init(handle: OpaquePointer) {
        self.handle = handle
    }

    deinit {
        epsilon_mobile_handle_free(handle)
    }

    // MARK: - Identity & Keychain Lifecycle

    static func createGenerated() throws -> (client: EpsilonFFI, identity: OwnerIdentity) {
        var rawHandle: OpaquePointer?
        let ptr = epsilon_mobile_client_create_generated(&rawHandle)
        do {
            let identity: OwnerIdentity = try consumeJSON(
                ptr,
                function: "epsilon_mobile_client_create_generated"
            )
            guard let validHandle = rawHandle else {
                throw EpsilonFFIError.nullPointer(function: "epsilon_mobile_client_create_generated")
            }
            return (EpsilonFFI(handle: validHandle), identity)
        } catch {
            if let leakedHandle = rawHandle {
                epsilon_mobile_handle_free(leakedHandle)
            }
            throw error
        }
    }

    static func createFromSeedHex(_ seedHex: String) throws -> (client: EpsilonFFI, identity: OwnerIdentity) {
        var rawHandle: OpaquePointer?
        let ptr = seedHex.withCString { cSeed in
            epsilon_mobile_client_create_from_seed_hex(cSeed, &rawHandle)
        }
        do {
            let identity: OwnerIdentity = try consumeJSON(
                ptr,
                function: "epsilon_mobile_client_create_from_seed_hex"
            )
            guard let validHandle = rawHandle else {
                throw EpsilonFFIError.nullPointer(function: "epsilon_mobile_client_create_from_seed_hex")
            }
            return (EpsilonFFI(handle: validHandle), identity)
        } catch {
            if let leakedHandle = rawHandle {
                epsilon_mobile_handle_free(leakedHandle)
            }
            throw error
        }
    }

    /// Exports the 64-character lowercase hex Ed25519 owner seed for immediate Keychain persistence.
    ///
    /// Frees the underlying C string strictly via `epsilon_mobile_secret_string_free`.
    func exportSeedHex() throws -> String {
        let ptr = epsilon_mobile_client_export_seed_hex(handle)
        let response: ExportSeedResponse = try Self.consumeSecretJSON(
            ptr,
            function: "epsilon_mobile_client_export_seed_hex"
        )
        return response.seedHex
    }

    func ownerIdentity() throws -> OwnerIdentity {
        let ptr = epsilon_mobile_client_owner_identity(handle)
        return try Self.consumeJSON(ptr, function: "epsilon_mobile_client_owner_identity")
    }

    // MARK: - #fragment-Only Zero-Knowledge Pairing

    static func parsePairingURI(_ uri: String) throws -> PairingInfo {
        let ptr = uri.withCString { cURI in
            epsilon_mobile_parse_pairing_uri(cURI)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_parse_pairing_uri")
    }

    func configurePairing(uri: String) throws -> PairingInfo {
        let ptr = uri.withCString { cURI in
            epsilon_mobile_client_configure_pairing(handle, cURI)
        }
        return try Self.consumeJSON(ptr, function: "epsilon_mobile_client_configure_pairing")
    }

    func pairingInfo() throws -> PairingInfo? {
        let ptr = epsilon_mobile_client_pairing_info(handle)
        return try Self.consumeOptionalJSON(ptr, function: "epsilon_mobile_client_pairing_info")
    }

    @discardableResult
    func clearPairing() throws -> ClearPairingResponse {
        let ptr = epsilon_mobile_client_clear_pairing(handle)
        return try Self.consumeJSON(ptr, function: "epsilon_mobile_client_clear_pairing")
    }

    // MARK: - Zero-Knowledge ChaCha20-Poly1305 AEAD Rendezvous Codec

    func sealEnvelope(messageJSON: String, createdAtMs: UInt64) throws -> RendezvousEnvelope {
        let ptr = messageJSON.withCString { cMessage in
            epsilon_mobile_client_seal_envelope(handle, cMessage, createdAtMs)
        }
        return try Self.consumeJSON(ptr, function: "epsilon_mobile_client_seal_envelope")
    }

    func openEnvelope(envelopeJSON: String) throws -> JSONValue {
        let ptr = envelopeJSON.withCString { cEnvelope in
            epsilon_mobile_client_open_envelope(handle, cEnvelope)
        }
        return try Self.consumeJSON(ptr, function: "epsilon_mobile_client_open_envelope")
    }

    func openEnvelope(_ envelope: RendezvousEnvelope) throws -> JSONValue {
        let jsonString = try Self.encodeJSONString(envelope, context: "rendezvous envelope")
        return try openEnvelope(envelopeJSON: jsonString)
    }

    // MARK: - Owner-Signed Mobile Approvals

    func signApproval(_ request: SignApprovalRequest) throws -> SignApprovalResponse {
        let requestJSON = try Self.encodeJSONString(request, context: "approval sign request")
        let ptr = requestJSON.withCString { cRequest in
            epsilon_mobile_client_sign_approval(handle, cRequest)
        }
        return try Self.consumeJSON(ptr, function: "epsilon_mobile_client_sign_approval")
    }

    static func verifyApproval(
        decisionJSON: String,
        expectedOwnerPubkeyHex: String,
        nowMs: UInt64
    ) throws -> VerifyApprovalResponse {
        let ptr = decisionJSON.withCString { cDecision in
            expectedOwnerPubkeyHex.withCString { cPubkey in
                epsilon_mobile_verify_approval(cDecision, cPubkey, nowMs)
            }
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_verify_approval")
    }

    // MARK: - Pure Deterministic Mobile Projections

    static func parseInboxSnapshot(rawJSON: String, nowMs: UInt64) throws -> MobileInboxProjection {
        let ptr = rawJSON.withCString { cRaw in
            epsilon_mobile_parse_inbox_snapshot(cRaw, nowMs)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_parse_inbox_snapshot")
    }

    static func buildCardResponsePayload(
        _ request: BuildCardResponseRequest
    ) throws -> BuiltCardResponse {
        let requestJSON = try encodeJSONString(request, context: "card response request")
        let ptr = requestJSON.withCString { cRequest in
            epsilon_mobile_build_card_response_payload(cRequest)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_build_card_response_payload")
    }

    static func buildInboxTriageRequest(
        _ request: BuildInboxTriageRequest
    ) throws -> BuiltInboxTriageRequest {
        let requestJSON = try encodeJSONString(request, context: "inbox triage request")
        let ptr = requestJSON.withCString { cRequest in
            epsilon_mobile_build_inbox_triage_request(cRequest)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_build_inbox_triage_request")
    }

    static func parseSwarmPulseSnapshot(rawJSON: String) throws -> SwarmPulseProjection {
        let ptr = rawJSON.withCString { cRaw in
            epsilon_mobile_parse_swarm_pulse_snapshot(cRaw)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_parse_swarm_pulse_snapshot")
    }

    static func parseCosMessages(
        rawJSON: String,
        includeTrace: Bool
    ) throws -> CosMessagesProjection {
        let ptr = rawJSON.withCString { cRaw in
            epsilon_mobile_parse_cos_messages(cRaw, includeTrace)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_parse_cos_messages")
    }

    static func buildCosCardHandoffRequest(
        _ request: BuildCosCardHandoffRequest
    ) throws -> BuiltCosCardHandoff {
        let requestJSON = try encodeJSONString(request, context: "CoS card handoff request")
        let ptr = requestJSON.withCString { cRequest in
            epsilon_mobile_build_cos_card_handoff_request(cRequest)
        }
        return try consumeJSON(ptr, function: "epsilon_mobile_build_cos_card_handoff_request")
    }

    // MARK: - Internal C-String Consumption & Envelope Decoding

    private static func encodeJSONString<T: Encodable>(_ value: T, context: String) throws -> String {
        guard let data = try? JSONEncoder().encode(value),
              let string = String(data: data, encoding: .utf8)
        else {
            throw EpsilonFFIError.encodingFailed(context)
        }
        return string
    }

    private static func consumeJSON<T: Decodable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        function: String
    ) throws -> T {
        guard let ptr else {
            throw EpsilonFFIError.nullPointer(function: function)
        }
        defer {
            epsilon_mobile_string_free(ptr)
        }
        return try decodeEnvelope(from: ptr, function: function)
    }

    private static func consumeOptionalJSON<T: Decodable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        function: String
    ) throws -> T? {
        guard let ptr else {
            throw EpsilonFFIError.nullPointer(function: function)
        }
        defer {
            epsilon_mobile_string_free(ptr)
        }
        return try decodeOptionalEnvelope(from: ptr, function: function)
    }

    private static func consumeSecretJSON<T: Decodable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        function: String
    ) throws -> T {
        guard let ptr else {
            throw EpsilonFFIError.nullPointer(function: function)
        }
        defer {
            epsilon_mobile_secret_string_free(ptr)
        }
        return try decodeEnvelope(from: ptr, function: function)
    }

    private static func decodeEnvelope<T: Decodable>(
        from ptr: UnsafeMutablePointer<CChar>,
        function: String
    ) throws -> T {
        let value: T? = try decodeOptionalEnvelope(from: ptr, function: function)
        guard let unwrapped = value else {
            throw EpsilonFFIError.decodingFailed(function: function)
        }
        return unwrapped
    }

    private static func decodeOptionalEnvelope<T: Decodable>(
        from ptr: UnsafeMutablePointer<CChar>,
        function: String
    ) throws -> T? {
        guard let rawString = String(validatingUTF8: ptr),
              var data = rawString.data(using: .utf8)
        else {
            throw EpsilonFFIError.invalidUTF8(function: function)
        }
        defer {
            data.resetBytes(in: 0..<data.count)
        }

        let envelope: FFIEnvelope<T>
        do {
            envelope = try JSONDecoder().decode(FFIEnvelope<T>.self, from: data)
        } catch {
            throw EpsilonFFIError.decodingFailed(function: function)
        }

        if envelope.ok {
            return envelope.data
        }
        let code = envelope.error?.code ?? "unknown_error"
        let message = envelope.error?.message ?? "Native operation failed."
        throw EpsilonFFIError.ffiError(code: code, message: message)
    }
}
