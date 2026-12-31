#if os(iOS)
import EpsilonShared
import EpsilonMobileFFI
import Foundation

// MARK: - Typed FFI Errors (Zero-Secret-Echo)

/// Typed error surface returned by `EpsilonFFI` and `EpsilonMeshFFI`.
///
/// Error messages are sanitized and never echo secret keys, seeds, `rendezvous_key_hex`,
/// or `#fragment` URIs (`PR-08`).
enum EpsilonFFIError: Error, LocalizedError, Equatable, Sendable {
    case nullPointer(function: String)
    case invalidUTF8(function: String)
    case encodingFailed(String)
    case decodingFailed(function: String)
    case handleClosed
    case ffiError(code: String, message: String)
    case rpcError(MeshRpcError)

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
        case .handleClosed:
            return "Mesh client handle has been closed."
        case .ffiError(let code, let message):
            if code.contains("pairing") {
                return "Invalid pairing URI — check the #fragment format."
            }
            return message.isEmpty ? "Operation failed (\(code))." : message
        case .rpcError(let rpc):
            return rpc.localizedDescription
        }
    }

    var isRevokedError: Bool {
        switch self {
        case .ffiError(let code, _):
            return code == "revoked"
        case .rpcError(let rpc):
            return rpc.code == "revoked"
        default:
            return false
        }
    }

    var isTransportOrOfflineError: Bool {
        switch self {
        case .ffiError(let code, _):
            return code == "not_connected" || code == "timeout" || code == "transport_error"
        case .rpcError(let rpc):
            return rpc.code == "not_connected" || rpc.code == "timeout" || rpc.code == "transport_error"
        default:
            return false
        }
    }
}

/// Structured daemon JSON-RPC error preserved faithfully across the C-ABI boundary.
///
/// Mirrors `FfiError::RpcError` (`code`, `rpc_code`, `message`, `data`) in
/// `crates/epsilon-mobile-ffi/src/ffi_util.rs`.
struct MeshRpcError: Error, LocalizedError, Equatable, Sendable {
    let code: String
    let rpcCode: Int32?
    let message: String
    let data: JSONValue?

    var errorDescription: String? {
        if let rpcCode {
            return "\(message) (RPC \(rpcCode))"
        }
        return message.isEmpty ? "RPC failed (\(code))." : message
    }
}

// MARK: - Lossless JSON Value Codec (shared via `EpsilonShared.JSONValue`)

// MARK: - Uniform C-ABI Envelope

private struct FFIErrorBody: Decodable {
    let code: String
    let message: String
    let rpcCode: Int32?
    let data: JSONValue?

    enum CodingKeys: String, CodingKey {
        case code
        case message
        case rpcCode = "rpc_code"
        case data
    }
}

private struct FFIEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: FFIErrorBody?
}

// MARK: - Identity & Legacy Pairing Models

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

private struct ExportSeedResponse: Decodable {
    let seedHex: String

    enum CodingKeys: String, CodingKey {
        case seedHex = "seed_hex"
    }
}

struct PairingInfo: Codable, Sendable, Equatable {
    let url: String
    let host: String
    let swarmId: String
    let shortSwarmFingerprint: String

    enum CodingKeys: String, CodingKey {
        case url
        case host
        case swarmId = "swarm_id"
        case shortSwarmFingerprint = "short_swarm_fingerprint"
    }
}

struct ClearPairingResponse: Codable, Sendable, Equatable {
    let cleared: Bool
}

struct RendezvousEnvelope: Codable, Sendable, Equatable {
    let version: UInt32
    let swarmIdHash: String
    let nonceHex: String
    let ciphertextB64: String
    let createdAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case version
        case swarmIdHash = "swarm_id_hash"
        case nonceHex = "nonce_hex"
        case ciphertextB64 = "ciphertext_b64"
        case createdAtMs = "created_at_ms"
    }
}

// MARK: - Owner-Signed Approval Models (`[D70]`)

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

// `InboxTierCounts` is shared via `EpsilonShared`.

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
    let delegatedBy: String?
    let state: String
    let isOpen: Bool
    let isExpired: Bool
    let isSnoozed: Bool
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

    var delegationBadgeLabel: String? {
        guard let delegatedBy, !delegatedBy.isEmpty else { return nil }
        if let from, !from.isEmpty {
            return "\(from) · delegated by \(delegatedBy)"
        }
        return "delegated by \(delegatedBy)"
    }

    var inboxTier: InboxTier {
        if let parsed = InboxTier(rawValue: tierName) {
            return parsed
        }
        switch tier {
        case 0: return .needsApproval
        case 1: return .questions
        case 2: return .alertsAndUpdates
        case 3: return .snoozed
        default: return .resolved
        }
    }

    /// Positive `project_sealed=true` hint from daemon metadata (NEVER treat `false` as Standard!).
    var isSealedHint: Bool {
        metadata["project_sealed"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "true"
    }

    var dedupKey: String? {
        guard let raw = metadata["dedup_key"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    var notificationDedupKey: String {
        dedupKey ?? id
    }

    var isQuietHandoff: Bool {
        let kind = (card?.cardKind ?? itemKind).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return kind == "handoff"
            || metadata["quiet_handoff"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "true"
    }

    var cosTriageRecommendation: String? {
        guard let raw = metadata["cos_triage_recommendation"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    var cosTriageBy: String? {
        guard cosTriageRecommendation != nil else { return nil }
        let raw = metadata["cos_triage_by"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let raw, !raw.isEmpty { return raw }
        return "cos"
    }

    var answerDeliveryStatus: String? {
        guard let raw = metadata["answer_delivery_status"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw.lowercased()
    }

    var answerResumedTargets: [String] {
        guard let raw = metadata["answer_resumed_targets"], !raw.isEmpty else { return [] }
        return raw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    var answerDeliveryDisplayText: String? {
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

// MARK: - Swarm Pulse & Swarm Tree Models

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

struct PulseNodeView: Codable, Sendable, Equatable, Identifiable, Hashable {
    let label: String
    let role: String
    let status: String
    let shortFingerprint: String
    let peerId: String
    let transportPath: String
    let rttMs: UInt64?
    let activeAddr: String?
    let activeSwarms: Int
    let activeWorkers: Int

    var id: String { peerId.isEmpty ? "\(label)-\(shortFingerprint)" : peerId }

    enum CodingKeys: String, CodingKey {
        case label
        case role
        case status
        case shortFingerprint = "short_fingerprint"
        case peerId = "peer_id"
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case activeAddr = "active_addr"
        case activeSwarms = "active_swarms"
        case activeWorkers = "active_workers"
    }

    init(
        label: String,
        role: String,
        status: String,
        shortFingerprint: String,
        peerId: String = "",
        transportPath: String = "unknown",
        rttMs: UInt64? = nil,
        activeAddr: String? = nil,
        activeSwarms: Int,
        activeWorkers: Int
    ) {
        self.label = label
        self.role = role
        self.status = status
        self.shortFingerprint = shortFingerprint
        self.peerId = peerId
        self.transportPath = transportPath
        self.rttMs = rttMs
        self.activeAddr = activeAddr
        self.activeSwarms = activeSwarms
        self.activeWorkers = activeWorkers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        label = try container.decode(String.self, forKey: .label)
        role = try container.decode(String.self, forKey: .role)
        status = try container.decode(String.self, forKey: .status)
        shortFingerprint = try container.decode(String.self, forKey: .shortFingerprint)
        peerId = try container.decodeIfPresent(String.self, forKey: .peerId) ?? ""
        transportPath = try container.decodeIfPresent(String.self, forKey: .transportPath) ?? "unknown"
        rttMs = try container.decodeIfPresent(UInt64.self, forKey: .rttMs)
        activeAddr = try container.decodeIfPresent(String.self, forKey: .activeAddr)
        activeSwarms = try container.decode(Int.self, forKey: .activeSwarms)
        activeWorkers = try container.decode(Int.self, forKey: .activeWorkers)
    }
}

struct PulseProjectView: Codable, Sendable, Equatable, Identifiable, Hashable {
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

struct PulseSwarmView: Codable, Sendable, Equatable, Identifiable, Hashable {
    let swarmId: String
    let label: String
    let projectSlug: String?
    let nodePeerId: String?
    let coordinatorSessionId: String?
    let status: String
    let memberCount: Int
    let activeWorkers: Int
    let openCards: Int
    let stalledCount: Int

    var id: String {
        let peer = (nodePeerId?.isEmpty == false) ? nodePeerId! : "local"
        return "\(peer)::\(swarmId)"
    }

    enum CodingKeys: String, CodingKey {
        case swarmId = "swarm_id"
        case label
        case projectSlug = "project_slug"
        case nodePeerId = "node_peer_id"
        case coordinatorSessionId = "coordinator_session_id"
        case status
        case memberCount = "member_count"
        case activeWorkers = "active_workers"
        case openCards = "open_cards"
        case stalledCount = "stalled_count"
    }

    init(
        swarmId: String,
        label: String,
        projectSlug: String? = nil,
        nodePeerId: String? = nil,
        coordinatorSessionId: String? = nil,
        status: String,
        memberCount: Int,
        activeWorkers: Int,
        openCards: Int,
        stalledCount: Int
    ) {
        self.swarmId = swarmId
        self.label = label
        self.projectSlug = projectSlug
        self.nodePeerId = nodePeerId
        self.coordinatorSessionId = coordinatorSessionId
        self.status = status
        self.memberCount = memberCount
        self.activeWorkers = activeWorkers
        self.openCards = openCards
        self.stalledCount = stalledCount
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        swarmId = try container.decode(String.self, forKey: .swarmId)
        label = try container.decode(String.self, forKey: .label)
        projectSlug = try container.decodeIfPresent(String.self, forKey: .projectSlug)
        nodePeerId = try container.decodeIfPresent(String.self, forKey: .nodePeerId)
        coordinatorSessionId = try container.decodeIfPresent(String.self, forKey: .coordinatorSessionId)
        status = try container.decode(String.self, forKey: .status)
        memberCount = try container.decode(Int.self, forKey: .memberCount)
        activeWorkers = try container.decode(Int.self, forKey: .activeWorkers)
        openCards = try container.decode(Int.self, forKey: .openCards)
        stalledCount = try container.decode(Int.self, forKey: .stalledCount)
    }
}

struct PulseBoardHighlightView: Codable, Sendable, Equatable, Identifiable, Hashable {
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

/// Hierarchical swarm member tree returned by `swarm.tree` (`epsilon_proto::SwarmTreeNode`).
struct SwarmTreeNode: Codable, Sendable, Equatable, Identifiable, Hashable {
    let name: String
    let parent: String?
    let depth: UInt32
    let state: String
    let model: String
    let workspaceMode: String
    let branch: String?
    let sessionId: String
    let children: [SwarmTreeNode]

    var id: String { "\(name)-\(sessionId)" }

    enum CodingKeys: String, CodingKey {
        case name
        case parent
        case depth
        case state
        case model
        case workspaceMode = "workspace_mode"
        case branch
        case sessionId = "session_id"
        case children
    }

    init(
        name: String,
        parent: String? = nil,
        depth: UInt32 = 0,
        state: String,
        model: String,
        workspaceMode: String = "inherit",
        branch: String? = nil,
        sessionId: String,
        children: [SwarmTreeNode] = []
    ) {
        self.name = name
        self.parent = parent
        self.depth = depth
        self.state = state
        self.model = model
        self.workspaceMode = workspaceMode
        self.branch = branch
        self.sessionId = sessionId
        self.children = children
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        name = try container.decode(String.self, forKey: .name)
        parent = try container.decodeIfPresent(String.self, forKey: .parent)
        depth = try container.decodeIfPresent(UInt32.self, forKey: .depth) ?? 0
        state = try container.decodeIfPresent(String.self, forKey: .state) ?? "idle"
        model = try container.decodeIfPresent(String.self, forKey: .model) ?? ""
        workspaceMode = try container.decodeIfPresent(String.self, forKey: .workspaceMode) ?? "inherit"
        branch = try container.decodeIfPresent(String.self, forKey: .branch)
        sessionId = try container.decode(String.self, forKey: .sessionId)
        children = try container.decodeIfPresent([SwarmTreeNode].self, forKey: .children) ?? []
    }

    /// Flattens this node and all descendants in pre-order traversal for mention chips & lists.
    func flattened() -> [SwarmTreeNode] {
        [self] + children.flatMap { $0.flattened() }
    }
}

struct SwarmTreeResponse: Codable, Sendable, Equatable {
    let swarmId: String
    let tree: [SwarmTreeNode]

    enum CodingKeys: String, CodingKey {
        case swarmId = "swarm_id"
        case tree
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        swarmId = try container.decode(String.self, forKey: .swarmId)
        if let nodes = try? container.decode([SwarmTreeNode].self, forKey: .tree) {
            tree = nodes
        } else if let single = try? container.decode(SwarmTreeNode.self, forKey: .tree) {
            tree = [single]
        } else {
            tree = []
        }
    }
}

// MARK: - Chief of Staff Handoff Request (`[D77]`)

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

// MARK: - Embedded Iroh `/epsilon/rpc/1` & `/v2` Rendezvous Models

struct MeshClientConfigPayload: Encodable, Sendable {
    let seedHex: String?
    let relayMode: String
    let stage1TimeoutMs: UInt64?
    let stage2TimeoutMs: UInt64?
    let stage3TimeoutMs: UInt64?
    let handshakeTimeoutMs: UInt64?
    let suspendDrainTimeoutMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case seedHex = "seed_hex"
        case relayMode = "relay_mode"
        case stage1TimeoutMs = "stage1_timeout_ms"
        case stage2TimeoutMs = "stage2_timeout_ms"
        case stage3TimeoutMs = "stage3_timeout_ms"
        case handshakeTimeoutMs = "handshake_timeout_ms"
        case suspendDrainTimeoutMs = "suspend_drain_timeout_ms"
    }
}

struct MeshOwnerIdentity: Codable, Sendable, Equatable {
    let peerId: String
    let publicKeyHex: String
    let shortFingerprint: String

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case publicKeyHex = "public_key_hex"
        case shortFingerprint = "short_fingerprint"
    }

    var asLegacyOwnerIdentity: OwnerIdentity {
        OwnerIdentity(
            ownerPublicKeyHex: publicKeyHex,
            ownerPeerId: peerId,
            shortFingerprint: shortFingerprint
        )
    }
}

private struct MeshCreateResponse: Decodable {
    let ownerIdentity: MeshOwnerIdentity

    enum CodingKeys: String, CodingKey {
        case ownerIdentity = "owner_identity"
    }
}

struct MeshPeerSummary: Codable, Sendable, Equatable, Identifiable, Hashable {
    let peerId: String
    let shortFingerprint: String
    let label: String
    let trustTier: String
    let directAddrs: [String]
    let relayUrl: String?
    let endpointEpochMs: UInt64
    let certExpiresAtMs: UInt64

    var id: String { peerId }

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case shortFingerprint = "short_fingerprint"
        case label
        case trustTier = "trust_tier"
        case directAddrs = "direct_addrs"
        case relayUrl = "relay_url"
        case endpointEpochMs = "endpoint_epoch_ms"
        case certExpiresAtMs = "cert_expires_at_ms"
    }
}

struct MeshIdentitySummary: Codable, Sendable, Equatable {
    let ownerPeerId: String
    let ownerPublicKeyHex: String
    let shortFingerprint: String
    let certExpiresAtMs: UInt64
    let peerCount: Int
    let rendezvousConfigured: Bool
    let rendezvousHost: String?
    let knownPeers: [MeshPeerSummary]

    enum CodingKeys: String, CodingKey {
        case ownerPeerId = "owner_peer_id"
        case ownerPublicKeyHex = "owner_public_key_hex"
        case shortFingerprint = "short_fingerprint"
        case certExpiresAtMs = "cert_expires_at_ms"
        case peerCount = "peer_count"
        case rendezvousConfigured = "rendezvous_configured"
        case rendezvousHost = "rendezvous_host"
        case knownPeers = "known_peers"
    }
}

struct MeshPairingV2Preview: Codable, Sendable, Equatable {
    let version: UInt32
    let meshCaPublicKeyHex: String
    let ownerPeerId: String
    let ownerLabel: String
    let certExpiresAtMs: UInt64
    let rendezvousConfigured: Bool
    let rendezvousUrl: String?
    let rendezvousHost: String?
    let peerCount: Int
    let knownPeers: [MeshPeerSummary]

    enum CodingKeys: String, CodingKey {
        case version
        case meshCaPublicKeyHex = "mesh_ca_public_key_hex"
        case ownerPeerId = "owner_peer_id"
        case ownerLabel = "owner_label"
        case certExpiresAtMs = "cert_expires_at_ms"
        case rendezvousConfigured = "rendezvous_configured"
        case rendezvousUrl = "rendezvous_url"
        case rendezvousHost = "rendezvous_host"
        case peerCount = "peer_count"
        case knownPeers = "known_peers"
    }
}

struct PeerConnectionInfo: Codable, Sendable, Equatable {
    let peerId: String
    let transportPath: String
    let rttMs: UInt64?
    let activeAddr: String?
    let protocolVersion: UInt32
    let daemonVersion: String
    let certExpiresAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case activeAddr = "active_addr"
        case protocolVersion = "protocol_version"
        case daemonVersion = "daemon_version"
        case certExpiresAtMs = "cert_expires_at_ms"
    }
}

struct PeerTelemetrySnapshot: Codable, Sendable, Equatable {
    let peerId: String
    let state: String
    let transportPath: String
    let rttMs: UInt64?
    let activeAddr: String?
    let lastSeenSeq: UInt64?
    let subscribed: Bool
    let endpointEpochMs: UInt64
    let directAddrs: [String]
    let relayUrl: String?
    let certExpiresAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case state
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case activeAddr = "active_addr"
        case lastSeenSeq = "last_seen_seq"
        case subscribed
        case endpointEpochMs = "endpoint_epoch_ms"
        case directAddrs = "direct_addrs"
        case relayUrl = "relay_url"
        case certExpiresAtMs = "cert_expires_at_ms"
    }
}

struct RefreshContactCardResponse: Codable, Sendable, Equatable {
    let peerId: String
    let directAddrs: [String]
    let relayUrl: String?
    let endpointEpochMs: UInt64
    let expiresAtMs: UInt64

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case directAddrs = "direct_addrs"
        case relayUrl = "relay_url"
        case endpointEpochMs = "endpoint_epoch_ms"
        case expiresAtMs = "expires_at_ms"
    }
}

struct SendOfflineNoteResponse: Codable, Sendable, Equatable {
    let seq: UInt64
    let noteId: String

    enum CodingKeys: String, CodingKey {
        case seq
        case noteId = "note_id"
    }
}

struct DrainedOfflineNote: Codable, Sendable, Equatable {
    let seq: UInt64
    let note: JSONValue
}

struct DrainOfflineNotesResponse: Codable, Sendable, Equatable {
    let notes: [DrainedOfflineNote]
    let nextSeq: UInt64
    let rejectedCount: Int

    enum CodingKeys: String, CodingKey {
        case notes
        case nextSeq = "next_seq"
        case rejectedCount = "rejected_count"
    }
}

struct MeshLifecycleResponse: Codable, Sendable, Equatable {
    let running: Bool
}

struct NetworkChangeResponse: Codable, Sendable, Equatable {
    let notified: Bool
}

struct DisconnectPeerResponse: Codable, Sendable, Equatable {
    let peerId: String
    let disconnected: Bool

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case disconnected
    }
}

struct UnsubscribeEventsResponse: Codable, Sendable, Equatable {
    let peerId: String
    let unsubscribed: Bool
    let lastSeenSeq: UInt64?

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case unsubscribed
        case lastSeenSeq = "last_seen_seq"
    }
}

// MARK: - EventScope, PromptMode, & OfflineNotePayload Builders

/// Mirrors `epsilon_proto::EventScope` (`#[serde(tag = "kind", content = "id", rename_all = "snake_case")]`).
enum EventScopePayload: Equatable, Hashable, Sendable, Encodable {
    case global
    case session(String)
    case swarm(String)

    /// Canonical per-scope watermark key matching Rust `mesh_wire::NoiseRouteMux` (`ADR 0029`).
    var scopeKey: String {
        switch self {
        case .global:
            return "global"
        case .session(let id):
            return "session:\(id)"
        case .swarm(let id):
            return "swarm:\(id)"
        }
    }

    private enum CodingKeys: String, CodingKey {
        case kind
        case id
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .global:
            try container.encode("global", forKey: .kind)
        case .session(let id):
            try container.encode("session", forKey: .kind)
            try container.encode(id, forKey: .id)
        case .swarm(let id):
            try container.encode("swarm", forKey: .kind)
            try container.encode(id, forKey: .id)
        }
    }
}

/// Mirrors `epsilon_proto::PromptMode` (`normal` | `steer` | `follow_up`).
enum PromptModePayload: String, Codable, Sendable, Equatable {
    case normal = "normal"
    case steer = "steer"
    case followUp = "follow_up"
}

/// Builders producing exact `epsilon_proto::OfflineNotePayload` JSON objects for
/// `epsilon_mobile_mesh_send_offline_note`.
enum OfflineNotePayloadBuilder {
    static func pendingIntentUserAgentPrompt(
        intentId: String,
        project: String? = nil,
        prompt: String
    ) -> JSONValue {
        var obj: [String: JSONValue] = [
            "kind": .string("pending_intent"),
            "intent_id": .string(intentId),
            "action": .object([
                "action": .string("user_agent_prompt"),
                "prompt": .string(prompt)
            ])
        ]
        if let project, !project.isEmpty {
            obj["project"] = .string(project)
        }
        return .object(obj)
    }

    static func pendingIntentAgentPrompt(
        intentId: String,
        project: String? = nil,
        swarmId: String,
        memberName: String?,
        sessionId: String?,
        prompt: String
    ) -> JSONValue {
        var action: [String: JSONValue] = [
            "action": .string("agent_prompt"),
            "swarm_id": .string(swarmId),
            "prompt": .string(prompt)
        ]
        if let memberName, !memberName.isEmpty {
            action["member_name"] = .string(memberName)
        }
        if let sessionId, !sessionId.isEmpty {
            action["session_id"] = .string(sessionId)
        }
        var obj: [String: JSONValue] = [
            "kind": .string("pending_intent"),
            "intent_id": .string(intentId),
            "action": .object(action)
        ]
        if let project, !project.isEmpty {
            obj["project"] = .string(project)
        }
        return .object(obj)
    }

    static func pendingIntentBoardPost(
        intentId: String,
        project: String? = nil,
        swarmId: String,
        mentions: [String],
        body: String,
        urgent: Bool = false
    ) -> JSONValue {
        var action: [String: JSONValue] = [
            "action": .string("board_post"),
            "swarm_id": .string(swarmId),
            "mentions": .array(mentions.map { .string($0) }),
            "body": .string(body)
        ]
        if urgent {
            action["urgent"] = .bool(true)
        }
        var obj: [String: JSONValue] = [
            "kind": .string("pending_intent"),
            "intent_id": .string(intentId),
            "action": .object(action)
        ]
        if let project, !project.isEmpty {
            obj["project"] = .string(project)
        }
        return .object(obj)
    }

    static func pendingIntentCardRespond(
        intentId: String,
        project: String? = nil,
        cardId: String,
        swarmId: String?,
        cardAction: String,
        body: String?,
        selectedChoices: [String] = []
    ) -> JSONValue {
        var action: [String: JSONValue] = [
            "action": .string("card_respond"),
            "card_id": .string(cardId),
            "card_action": .string(cardAction)
        ]
        if let swarmId, !swarmId.isEmpty {
            action["swarm_id"] = .string(swarmId)
        }
        if let body, !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            action["body"] = .string(body)
        }
        if !selectedChoices.isEmpty {
            action["selected_choices"] = .array(selectedChoices.map { .string($0) })
        }
        var obj: [String: JSONValue] = [
            "kind": .string("pending_intent"),
            "intent_id": .string(intentId),
            "action": .object(action)
        ]
        if let project, !project.isEmpty {
            obj["project"] = .string(project)
        }
        return .object(obj)
    }

    /// Merges `"kind": "signed_approval_decision"` into a Rust-signed `SignedMobileApprovalDecision`
    /// object (`#[serde(tag = "kind", rename_all = "snake_case")]`).
    static func signedApprovalDecision(from decision: JSONValue) throws -> JSONValue {
        guard var obj = decision.objectValue else {
            throw EpsilonFFIError.encodingFailed("signed approval decision")
        }
        obj["kind"] = .string("signed_approval_decision")
        return .object(obj)
    }
}

// MARK: - MeshCallbackEvent & Typed DaemonEvent

/// Strongly typed events emitted serially by `EpsilonMeshClient` over `EpsilonMeshEventCallback`.
///
/// Mirrors `MeshCallbackEvent` in `crates/epsilon-mobile-ffi/src/mesh_client.rs`.
enum MeshCallbackEvent: Sendable, Equatable {
    case connectionState(
        peerId: String,
        state: String,
        phase: String?,
        transportPath: String,
        rttMs: UInt64?,
        activeAddr: String?,
        certExpiresAtMs: UInt64?,
        error: String?
    )
    case daemonEvent(
        peerId: String,
        seq: UInt64,
        eventType: String,
        eventJson: String,
        parsed: DaemonEventPayload
    )
    case peerEndpointsUpdated(
        peerId: String,
        directAddrs: [String],
        relayUrl: String?,
        endpointEpochMs: UInt64
    )
    case offlineNotesDrained(
        notesJson: String,
        nextSeq: UInt64
    )
}

/// Forward-compatible Swift representation of `epsilon_proto::DaemonEvent` (ADR 0024).
enum DaemonEventPayload: Sendable, Equatable {
    case turnStarted(sessionId: String, turnEntryId: String?)
    case turnTextDelta(sessionId: String, delta: String)
    case thoughtDelta(sessionId: String, delta: String)
    case toolStarted(sessionId: String, callId: String, toolName: String, summary: String)
    case bashOutputChunk(sessionId: String, callId: String, channel: String, chunk: String)
    case toolCompleted(sessionId: String, callId: String, toolName: String, isError: Bool, summary: String)
    case turnCompleted(sessionId: String, entryId: String)
    case turnError(sessionId: String, message: String)
    case boardPosted(swarmId: String, seq: UInt64, from: String, body: String, mentions: [String], tsMs: UInt64)
    case memberStateChanged(swarmId: String, member: String, state: String)
    case sessionStateChanged(sessionId: String, state: String)
    case sessionEntryAppended(
        sessionId: String,
        entryId: String,
        role: String,
        text: String,
        tsMs: UInt64,
        source: String? = nil
    )
    case snapshotCatchUp(scopeKind: String, scopeId: String?, latestSeq: UInt64, snapshot: JSONValue)
    case unknown(eventType: String, payload: JSONValue)

    var wireEventType: String {
        switch self {
        case .turnStarted:
            return "turn_started"
        case .turnTextDelta:
            return "turn_text_delta"
        case .thoughtDelta:
            return "thought_delta"
        case .toolStarted:
            return "tool_started"
        case .bashOutputChunk:
            return "bash_output_chunk"
        case .toolCompleted:
            return "tool_completed"
        case .turnCompleted:
            return "turn_completed"
        case .turnError:
            return "turn_error"
        case .boardPosted:
            return "board_posted"
        case .memberStateChanged:
            return "member_state_changed"
        case .sessionStateChanged:
            return "session_state_changed"
        case .sessionEntryAppended:
            return "session_entry_appended"
        case .snapshotCatchUp:
            return "snapshot_catch_up"
        case .unknown(let eventType, _):
            return eventType.isEmpty ? "unknown" : eventType
        }
    }

    static func decode(eventType: String, eventJson: String) -> DaemonEventPayload {
        guard let data = eventJson.data(using: .utf8),
              let raw = try? JSONDecoder().decode(JSONValue.self, from: data),
              // Rust `mesh_client.rs` serializes full `EventEnvelope { seq, scope, event }`;
              // unwrap `"event"` while remaining compatible with bare `DaemonEvent` JSON.
              let obj = raw.objectValue?["event"]?.objectValue ?? raw.objectValue
        else {
            return .unknown(eventType: eventType, payload: .null)
        }

        let resolvedType: String = {
            if let tagged = obj["type"]?.stringValue, !tagged.isEmpty {
                return tagged
            }
            return eventType
        }()

        switch resolvedType {
        case "turn_started":
            let sid = obj["session_id"]?.stringValue ?? ""
            let entryId = obj["turn_entry_id"]?.stringValue
            return .turnStarted(sessionId: sid, turnEntryId: entryId)

        case "turn_text_delta":
            let sid = obj["session_id"]?.stringValue ?? ""
            let delta = obj["delta"]?.stringValue ?? ""
            return .turnTextDelta(sessionId: sid, delta: delta)

        case "thought_delta":
            let sid = obj["session_id"]?.stringValue ?? ""
            let delta = obj["delta"]?.stringValue ?? ""
            return .thoughtDelta(sessionId: sid, delta: delta)

        case "tool_started":
            let sid = obj["session_id"]?.stringValue ?? ""
            let call = obj["call"]?.objectValue ?? [:]
            let callId = call["id"]?.stringValue ?? UUID().uuidString
            let toolName = call["tool"]?.stringValue ?? call["name"]?.stringValue ?? "tool"
            let summary = Self.summarizeToolInput(
                toolName: toolName,
                input: call["arguments"] ?? call["input"]
            )
            return .toolStarted(sessionId: sid, callId: callId, toolName: toolName, summary: summary)

        case "bash_output_chunk":
            let sid = obj["session_id"]?.stringValue ?? ""
            let callId = obj["call_id"]?.stringValue ?? ""
            let channel = obj["channel"]?.stringValue ?? "stdout"
            let chunk = obj["chunk"]?.stringValue ?? ""
            return .bashOutputChunk(sessionId: sid, callId: callId, channel: channel, chunk: chunk)

        case "tool_completed":
            let sid = obj["session_id"]?.stringValue ?? ""
            let result = obj["result"]?.objectValue ?? [:]
            let callId = result["call_id"]?.stringValue ?? ""
            let toolName = result["tool"]?.stringValue ?? result["name"]?.stringValue ?? "tool"
            let isError = result["is_error"]?.boolValue ?? false
            let output = result["output"]?.stringValue ?? result["content"]?.stringValue ?? ""
            let summary = String(output.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines).prefix(220))
            return .toolCompleted(
                sessionId: sid,
                callId: callId,
                toolName: toolName,
                isError: isError,
                summary: summary
            )

        case "turn_completed":
            let sid = obj["session_id"]?.stringValue ?? ""
            let entryId = obj["entry_id"]?.stringValue ?? UUID().uuidString
            return .turnCompleted(sessionId: sid, entryId: entryId)

        case "turn_error":
            let sid = obj["session_id"]?.stringValue ?? ""
            let message = obj["message"]?.stringValue ?? "Turn failed"
            return .turnError(sessionId: sid, message: message)

        case "board_posted":
            let msg = obj["message"]?.objectValue ?? obj
            let swarmId = msg["swarm_id"]?.stringValue ?? ""
            let seq = msg["seq"]?.uint64Value ?? 0
            let from = msg["from"]?.stringValue ?? "agent"
            let body = msg["body"]?.stringValue ?? ""
            let mentions = msg["mentions"]?.arrayValue?.compactMap { $0.stringValue } ?? []
            let tsMs = msg["ts_ms"]?.uint64Value ?? UInt64(Date().timeIntervalSince1970 * 1000)
            return .boardPosted(
                swarmId: swarmId,
                seq: seq,
                from: from,
                body: body,
                mentions: mentions,
                tsMs: tsMs
            )

        case "member_state_changed":
            let swarmId = obj["swarm_id"]?.stringValue ?? ""
            let member = obj["member"]?.stringValue ?? ""
            let state = obj["state"]?.stringValue ?? "idle"
            return .memberStateChanged(swarmId: swarmId, member: member, state: state)

        case "session_state_changed":
            let sid = obj["session_id"]?.stringValue ?? ""
            let state = obj["state"]?.stringValue ?? "idle"
            return .sessionStateChanged(sessionId: sid, state: state)

        case "session_entry_appended":
            let sid = obj["session_id"]?.stringValue ?? ""
            let entry = obj["entry"]?.objectValue ?? [:]
            let entryId = entry["id"]?.stringValue ?? UUID().uuidString
            let tsMs = entry["ts_ms"]?.uint64Value ?? UInt64(Date().timeIntervalSince1970 * 1000)
            let (role, text, source) = Self.extractSessionEntryContent(entry)
            return .sessionEntryAppended(
                sessionId: sid,
                entryId: entryId,
                role: role,
                text: text,
                tsMs: tsMs,
                source: source
            )

        case "snapshot_catch_up":
            let scope = obj["scope"]?.objectValue ?? [:]
            let scopeKind = scope["kind"]?.stringValue ?? "global"
            let scopeId = scope["id"]?.stringValue
            let latestSeq = obj["latest_seq"]?.uint64Value ?? 0
            let snapshot = obj["snapshot"] ?? .null
            return .snapshotCatchUp(
                scopeKind: scopeKind,
                scopeId: scopeId,
                latestSeq: latestSeq,
                snapshot: snapshot
            )

        default:
            return .unknown(eventType: resolvedType, payload: raw.objectValue?["event"] ?? raw)
        }
    }

    private static func summarizeToolInput(toolName: String, input: JSONValue?) -> String {
        guard let obj = input?.objectValue else {
            return toolName
        }
        if let cmd = obj["command"]?.stringValue {
            let trimmed = cmd.trimmingCharacters(in: .whitespacesAndNewlines)
            return String(trimmed.prefix(120))
        }
        if let path = obj["path"]?.stringValue {
            return path
        }
        return toolName
    }

    private static func extractSessionEntryContent(_ entry: [String: JSONValue]) -> (role: String, text: String, source: String?) {
        let kindObj = entry["kind"]?.objectValue ?? entry
        let kindType = kindObj["type"]?.stringValue

        switch kindType {
        case "user_message":
            return ("user", kindObj["text"]?.stringValue ?? "", nil)
        case "assistant_turn":
            if let parts = kindObj["parts"]?.arrayValue {
                let textParts = parts.compactMap { part -> String? in
                    guard let partObj = part.objectValue,
                          partObj["kind"]?.stringValue == "text",
                          let text = partObj["text"]?.stringValue,
                          !text.isEmpty
                    else {
                        return nil
                    }
                    return text
                }
                return ("assistant", textParts.joined(separator: "\n"), nil)
            }
            return ("assistant", kindObj["text"]?.stringValue ?? "", nil)
        case "system_notice":
            let rawSource = kindObj["source"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines)
            let source = (rawSource?.isEmpty == false) ? rawSource : nil
            return ("system", kindObj["body"]?.stringValue ?? "", source)
        case "compaction":
            return ("compaction", kindObj["summary"]?.stringValue ?? "", "Compaction")
        case "branch_summary":
            return ("system", kindObj["summary"]?.stringValue ?? "", "Branch Summary")
        case "cancelled":
            return ("cancelled", kindObj["reason"]?.stringValue ?? "Turn cancelled", "Cancelled")
        default:
            break
        }

        let role = kindObj["role"]?.stringValue
            ?? entry["role"]?.stringValue
            ?? kindType
            ?? "assistant"
        let rawSource = kindObj["source"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines)
        let source = (rawSource?.isEmpty == false) ? rawSource : nil

        if let text = kindObj["text"]?.stringValue, !text.isEmpty {
            return (role, text, source)
        }
        if let content = kindObj["content"]?.stringValue, !content.isEmpty {
            return (role, content, source)
        }
        if let message = kindObj["message"]?.objectValue {
            let msgRole = message["role"]?.stringValue ?? role
            if let text = message["text"]?.stringValue {
                return (msgRole, text, source)
            }
            if let blocks = message["content"]?.arrayValue {
                let joined = blocks.compactMap { $0.objectValue?["text"]?.stringValue }.joined(separator: "\n")
                return (msgRole, joined, source)
            }
        }
        if let blocks = kindObj["content"]?.arrayValue {
            let joined = blocks.compactMap { $0.objectValue?["text"]?.stringValue }.joined(separator: "\n")
            return (role, joined, source)
        }
        return (role, "", source)
    }
}

private struct RawMeshCallbackEvent: Decodable {
    let type: String
    // connection_state
    let peerId: String?
    let state: String?
    let phase: String?
    let transportPath: String?
    let rttMs: UInt64?
    let activeAddr: String?
    let certExpiresAtMs: UInt64?
    let error: String?
    // daemon_event
    let seq: UInt64?
    let eventType: String?
    let eventJson: String?
    // peer_endpoints_updated
    let directAddrs: [String]?
    let relayUrl: String?
    let endpointEpochMs: UInt64?
    // offline_notes_drained
    let notesJson: String?
    let nextSeq: UInt64?

    enum CodingKeys: String, CodingKey {
        case type
        case peerId = "peer_id"
        case state
        case phase
        case transportPath = "transport_path"
        case rttMs = "rtt_ms"
        case activeAddr = "active_addr"
        case certExpiresAtMs = "cert_expires_at_ms"
        case error
        case seq
        case eventType = "event_type"
        case eventJson = "event_json"
        case directAddrs = "direct_addrs"
        case relayUrl = "relay_url"
        case endpointEpochMs = "endpoint_epoch_ms"
        case notesJson = "notes_json"
        case nextSeq = "next_seq"
    }

    func toTypedEvent() -> MeshCallbackEvent? {
        switch type {
        case "connection_state":
            return .connectionState(
                peerId: peerId ?? "",
                state: state ?? "disconnected",
                phase: phase,
                transportPath: transportPath ?? "unknown",
                rttMs: rttMs,
                activeAddr: activeAddr,
                certExpiresAtMs: certExpiresAtMs,
                error: error
            )
        case "daemon_event":
            let rawEvType = (eventType?.isEmpty == false) ? eventType! : ""
            let evJson = eventJson ?? "{}"
            let parsed = DaemonEventPayload.decode(eventType: rawEvType, eventJson: evJson)
            let resolvedEvType = rawEvType.isEmpty ? parsed.wireEventType : rawEvType
            return .daemonEvent(
                peerId: peerId ?? "",
                seq: seq ?? 0,
                eventType: resolvedEvType,
                eventJson: evJson,
                parsed: parsed
            )
        case "peer_endpoints_updated":
            return .peerEndpointsUpdated(
                peerId: peerId ?? "",
                directAddrs: directAddrs ?? [],
                relayUrl: relayUrl,
                endpointEpochMs: endpointEpochMs ?? 0
            )
        case "offline_notes_drained":
            return .offlineNotesDrained(
                notesJson: notesJson ?? "[]",
                nextSeq: nextSeq ?? 0
            )
        default:
            return nil
        }
    }
}

// MARK: - Pairing URI v2 Extraction Helper (Zero-Secret-Echo)

/// Decodes the base64url `#fragment` of an already Rust-validated `epsilon-pair://v2#<base64url>`
/// URI into raw UTF-8 `MeshOwnerCredentialsV2` JSON strictly for Keychain persistence &
/// `applyCredentials(_:)`.
enum MeshPairingV2Codec {
    static func extractCredentialsJSON(from uri: String) throws -> String {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let hashIndex = trimmed.firstIndex(of: "#") else {
            throw EpsilonFFIError.ffiError(
                code: "invalid_pairing_uri",
                message: "Pairing URI must place credentials strictly in '#fragment'."
            )
        }
        let prefix = String(trimmed[..<hashIndex])
        guard prefix == "epsilon-pair://v2", !prefix.contains("?") else {
            throw EpsilonFFIError.ffiError(
                code: "invalid_pairing_uri",
                message: "Expected an epsilon-pair://v2# pairing URI without query parameters."
            )
        }
        let fragment = String(trimmed[trimmed.index(after: hashIndex)...])
        guard !fragment.isEmpty, !fragment.contains("#"), !fragment.contains("?") else {
            throw EpsilonFFIError.ffiError(
                code: "invalid_pairing_uri",
                message: "Invalid pairing URI fragment."
            )
        }

        // Convert base64url to standard base64 with padding.
        var standard = fragment
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = standard.count % 4
        if remainder > 0 {
            standard.append(String(repeating: "=", count: 4 - remainder))
        }
        guard var decoded = Data(base64Encoded: standard) else {
            throw EpsilonFFIError.ffiError(
                code: "invalid_pairing_uri",
                message: "Invalid base64url encoding in v2 pairing URI."
            )
        }
        defer {
            decoded.resetBytes(in: 0..<decoded.count)
        }
        guard let json = String(data: decoded, encoding: .utf8), !json.isEmpty else {
            throw EpsilonFFIError.ffiError(
                code: "invalid_pairing_uri",
                message: "Pairing URI payload is not valid UTF-8."
            )
        }
        return json
    }

    /// Updates cached `direct_addrs`, `relay_url`, and `endpoint_epoch_ms` for a peer inside
    /// `MeshOwnerCredentialsV2` JSON while preserving all certs and keys verbatim.
    static func updatingPeerEndpoints(
        in credsJSON: String,
        peerId: String,
        directAddrs: [String],
        relayUrl: String?,
        endpointEpochMs: UInt64
    ) -> String? {
        guard var data = credsJSON.data(using: .utf8) else { return nil }
        defer { data.resetBytes(in: 0..<data.count) }
        guard var root = try? JSONDecoder().decode(JSONValue.self, from: data),
              var rootObj = root.objectValue,
              var peers = rootObj["known_peers"]?.arrayValue
        else {
            return nil
        }

        var changed = false
        for idx in peers.indices {
            guard var peerObj = peers[idx].objectValue,
                  peerObj["peer_id"]?.stringValue == peerId
            else {
                continue
            }
            let currentEpoch = peerObj["endpoint_epoch_ms"]?.uint64Value ?? 0
            if endpointEpochMs >= currentEpoch {
                peerObj["direct_addrs"] = .array(directAddrs.map { .string($0) })
                if let relayUrl, !relayUrl.isEmpty {
                    peerObj["relay_url"] = .string(relayUrl)
                }
                peerObj["endpoint_epoch_ms"] = .uint(endpointEpochMs)
                peers[idx] = .object(peerObj)
                changed = true
            }
        }
        guard changed else { return nil }
        rootObj["known_peers"] = .array(peers)
        root = .object(rootObj)
        guard var encoded = try? JSONEncoder().encode(root) else { return nil }
        defer { encoded.resetBytes(in: 0..<encoded.count) }
        return String(data: encoded, encoding: .utf8)
    }
}

// MARK: - Safe Callback Box for `EpsilonMeshFFI`

private final class MeshCallbackBox: @unchecked Sendable {
    let continuation: AsyncStream<MeshCallbackEvent>.Continuation

    init(continuation: AsyncStream<MeshCallbackEvent>.Continuation) {
        self.continuation = continuation
    }

    func handleEventJSON(_ cString: UnsafePointer<CChar>) {
        guard let json = String(validatingUTF8: cString),
              let data = json.data(using: .utf8),
              let raw = try? JSONDecoder().decode(RawMeshCallbackEvent.self, from: data),
              let event = raw.toTypedEvent()
        else {
            return
        }
        continuation.yield(event)
    }
}

private func epsilonMeshEventTrampoline(
    _ ctx: UnsafeMutableRawPointer?,
    _ eventJSON: UnsafePointer<CChar>?
) {
    guard let ctx, let eventJSON else { return }
    let box = Unmanaged<MeshCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
    box.handleEventJSON(eventJSON)
}

// MARK: - Safe Swift Bridge over Embedded Iroh `/epsilon/rpc/1` (`EpsilonMeshClient`)

/// Thread-safe, `Sendable` Swift wrapper around the embedded `iroh 1.7` `EpsilonMeshClient*`
/// C-ABI handle in `crates/epsilon-mobile-ffi/src/mesh_client.rs`.
///
/// Memory & Concurrency Invariants:
/// - Blocking Rust calls are dispatched onto a dedicated concurrent background `DispatchQueue`
///   (`dev.epsilon.companion.mesh-ffi`) so `@MainActor` remains 60fps.
/// - Every active C-ABI borrow increments `inFlightCount` under `lifecycleCondition` and decrements
///   it in a `defer` block (broadcasting when `inFlightCount == 0 && isClosing`).
/// - `close()` / `deinit` marks `isClosing = true` under `lifecycleCondition`, waits until
///   `inFlightCount == 0` before taking `handle` and `callbackBoxPtr`, then calls
///   `epsilon_mobile_mesh_handle_free(handle)` FIRST (Rust joins the callback dispatcher thread and
///   guarantees zero callbacks can fire afterward), and ONLY AFTER `handle_free` returns releases
///   the retained `Unmanaged<MeshCallbackBox>` pointer.
/// - Every returned C string is freed via `defer { epsilon_mobile_string_free(ptr) }`.
private final class MeshUiUpdateCallbackBox: @unchecked Sendable {
    let onUpdate: @Sendable (DirtySections, [UiEffectDTO]) -> Void

    init(onUpdate: @escaping @Sendable (DirtySections, [UiEffectDTO]) -> Void) {
        self.onUpdate = onUpdate
    }
}

private func epsilonMeshUiUpdateTrampoline(
    dirtyMask: UInt32,
    effectsJson: UnsafePointer<CChar>?,
    userCtx: UnsafeMutableRawPointer?
) {
    guard let userCtx else { return }
    let box = Unmanaged<MeshUiUpdateCallbackBox>.fromOpaque(userCtx).takeUnretainedValue()
    var effects: [UiEffectDTO] = []
    if let effectsJson,
       let raw = String(validatingCString: effectsJson),
       let data = raw.data(using: .utf8),
       let decoded = try? JSONDecoder().decode([UiEffectDTO].self, from: data) {
        effects = decoded
    }
    box.onUpdate(DirtySections(rawValue: dirtyMask), effects)
}

final class EpsilonMeshFFI: @unchecked Sendable {
    let ownerIdentity: MeshOwnerIdentity
    let events: AsyncStream<MeshCallbackEvent>

    private let lifecycleCondition = NSCondition()
    private let uiAttachLock = NSLock()
    private var handle: OpaquePointer?
    private var callbackBoxPtr: UnsafeMutableRawPointer?
    private var uiCallbackBoxPtr: UnsafeMutableRawPointer?
    private var inFlightCount: Int = 0
    private var isClosing: Bool = false
    private let ffiQueue = DispatchQueue(
        label: "dev.epsilon.companion.mesh-ffi",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private init(
        handle: OpaquePointer,
        callbackBoxPtr: UnsafeMutableRawPointer,
        ownerIdentity: MeshOwnerIdentity,
        events: AsyncStream<MeshCallbackEvent>
    ) {
        self.handle = handle
        self.callbackBoxPtr = callbackBoxPtr
        self.ownerIdentity = ownerIdentity
        self.events = events
    }

    deinit {
        closeSync()
    }

    /// Deterministically drains all in-flight C-ABI borrows, shuts down the Rust `iroh` endpoint
    /// and Tokio runtime, joins the callback dispatcher thread, and releases the retained callback
    /// box AFTER `handle_free` returns.
    func close() async {
        await withCheckedContinuation { continuation in
            ffiQueue.async {
                self.closeSync()
                continuation.resume()
            }
        }
    }

    private func closeSync() {
        let takenHandle: OpaquePointer?
        let takenBoxPtr: UnsafeMutableRawPointer?
        let takenUiBoxPtr: UnsafeMutableRawPointer?

        lifecycleCondition.lock()
        isClosing = true
        while inFlightCount > 0 {
            lifecycleCondition.wait()
        }
        takenHandle = handle
        takenBoxPtr = callbackBoxPtr
        takenUiBoxPtr = uiCallbackBoxPtr
        handle = nil
        callbackBoxPtr = nil
        uiCallbackBoxPtr = nil
        lifecycleCondition.unlock()

        // CRITICAL: Free Rust handle FIRST. Rust joins BOTH the mesh event callback thread and
        // any attached UI callback thread before returning.
        if let takenHandle {
            epsilon_mobile_mesh_handle_free(takenHandle)
        }

        // ONLY AFTER `handle_free` returns, finish stream and release both retained callback boxes.
        if let takenBoxPtr {
            let box = Unmanaged<MeshCallbackBox>.fromOpaque(takenBoxPtr).takeRetainedValue()
            box.continuation.finish()
        }
        if let takenUiBoxPtr {
            _ = Unmanaged<MeshUiUpdateCallbackBox>.fromOpaque(takenUiBoxPtr).takeRetainedValue()
        }
    }

    /// Attach (or detach when `uiModel == nil`) a unified Rust `UiModelFFIBridge` to this mesh
    /// client via `epsilon_mobile_mesh_attach_ui_model`.
    func attachUiModel(
        _ uiModel: UiModelFFIBridge?,
        onUpdate: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)? = nil
    ) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            ffiQueue.async {
                self.lifecycleCondition.lock()
                guard !self.isClosing, let h = self.handle else {
                    self.lifecycleCondition.unlock()
                    continuation.resume()
                    return
                }
                self.inFlightCount += 1
                self.lifecycleCondition.unlock()

                defer {
                    self.lifecycleCondition.lock()
                    self.inFlightCount -= 1
                    if self.inFlightCount == 0 {
                        self.lifecycleCondition.broadcast()
                    }
                    self.lifecycleCondition.unlock()
                }

                // Serialize all attach/detach operations so overlapping calls can never race
                // on `uiCallbackBoxPtr` (preventing UAF) and ALWAYS detach BEFORE acquiring
                // `uiModel.lock` (`withRawHandle`) to prevent AB-BA lock inversion with the
                // callback thread.
                self.uiAttachLock.lock()
                defer { self.uiAttachLock.unlock() }

                self.lifecycleCondition.lock()
                let existingUiBoxPtr = self.uiCallbackBoxPtr
                self.lifecycleCondition.unlock()

                if let existingUiBoxPtr {
                    _ = epsilon_mobile_mesh_attach_ui_model(
                        h,
                        nil,
                        epsilonMeshUiUpdateTrampoline,
                        nil
                    )
                    self.lifecycleCondition.lock()
                    self.uiCallbackBoxPtr = nil
                    self.lifecycleCondition.unlock()
                    // Safe: Rust joined the previous UI callback thread before returning.
                    _ = Unmanaged<MeshUiUpdateCallbackBox>.fromOpaque(existingUiBoxPtr).takeRetainedValue()
                }

                if let uiModel, let onUpdate {
                    let newBox = Unmanaged.passRetained(MeshUiUpdateCallbackBox(onUpdate: onUpdate))
                    let newBoxPtr = newBox.toOpaque()
                    let rc: Int32 = (try? uiModel.withRawHandle { uiPtr in
                        epsilon_mobile_mesh_attach_ui_model(
                            h,
                            uiPtr,
                            epsilonMeshUiUpdateTrampoline,
                            newBoxPtr
                        )
                    }) ?? -2
                    if rc == 0 {
                        self.lifecycleCondition.lock()
                        self.uiCallbackBoxPtr = newBoxPtr
                        self.lifecycleCondition.unlock()
                    } else {
                        newBox.release()
                    }
                }
                continuation.resume()
            }
        }
    }

    // MARK: - Construction & Pairing URI v2 Preview

    static func create(
        seedHex: String? = nil,
        relayMode: String = "public"
    ) async throws -> EpsilonMeshFFI {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let config = MeshClientConfigPayload(
                        seedHex: seedHex,
                        relayMode: relayMode,
                        stage1TimeoutMs: nil,
                        stage2TimeoutMs: nil,
                        stage3TimeoutMs: nil,
                        handshakeTimeoutMs: nil,
                        suspendDrainTimeoutMs: nil
                    )
                    let configJSON = try Self.encodeJSONString(config, context: "mesh client config")

                    var streamContinuation: AsyncStream<MeshCallbackEvent>.Continuation?
                    let stream = AsyncStream<MeshCallbackEvent>(bufferingPolicy: .bufferingNewest(512)) { cont in
                        streamContinuation = cont
                    }
                    guard let cont = streamContinuation else {
                        throw EpsilonFFIError.encodingFailed("event stream continuation")
                    }

                    let box = MeshCallbackBox(continuation: cont)
                    let retainedBoxPtr = Unmanaged.passRetained(box).toOpaque()

                    var rawHandle: OpaquePointer?
                    let ptr = configJSON.withCString { cConfig in
                        epsilon_mobile_mesh_create(
                            cConfig,
                            epsilonMeshEventTrampoline,
                            retainedBoxPtr,
                            &rawHandle
                        )
                    }

                    do {
                        let response: MeshCreateResponse = try Self.consumeJSON(
                            ptr,
                            function: "epsilon_mobile_mesh_create"
                        )
                        guard let validHandle = rawHandle else {
                            throw EpsilonFFIError.nullPointer(function: "epsilon_mobile_mesh_create")
                        }
                        let client = EpsilonMeshFFI(
                            handle: validHandle,
                            callbackBoxPtr: retainedBoxPtr,
                            ownerIdentity: response.ownerIdentity,
                            events: stream
                        )
                        continuation.resume(returning: client)
                    } catch {
                        if let leakedHandle = rawHandle {
                            epsilon_mobile_mesh_handle_free(leakedHandle)
                        }
                        let releasedBox = Unmanaged<MeshCallbackBox>.fromOpaque(retainedBoxPtr).takeRetainedValue()
                        releasedBox.continuation.finish()
                        throw error
                    }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    static func parsePairingUriV2(_ uri: String) async throws -> MeshPairingV2Preview {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let ptr = uri.withCString { cURI in
                        epsilon_mobile_mesh_parse_pairing_uri_v2(cURI)
                    }
                    let preview: MeshPairingV2Preview = try Self.consumeJSON(
                        ptr,
                        function: "epsilon_mobile_mesh_parse_pairing_uri_v2"
                    )
                    continuation.resume(returning: preview)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Fail-closed validation & safe preview of `#fragment`-only `epsilon-pair://v3#<base64url>`
    /// URIs via `epsilon_mobile_mesh_parse_pairing_uri_v3` (never echoes `ephemeral_secret`).
    static func parsePairingUriV3(_ uri: String) async throws -> MeshPairingV3PreviewDTO {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let ptr = uri.withCString { cURI in
                        epsilon_mobile_mesh_parse_pairing_uri_v3(cURI)
                    }
                    let preview: MeshPairingV3PreviewDTO = try Self.consumeJSON(
                        ptr,
                        function: "epsilon_mobile_mesh_parse_pairing_uri_v3"
                    )
                    continuation.resume(returning: preview)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Execute the 1-way ephemeral v3 pairing handshake over QUIC `/epsilon/pair/1` (`ALPN_PAIR_V1`).
    func pairV3Join(
        uri: String,
        deviceLabel: String? = nil,
        timeoutMs: UInt64 = 120_000
    ) async throws -> MeshPairingV3JoinResultDTO {
        try await runWithHandle("epsilon_mobile_mesh_pair_v3_join") { h in
            uri.withCString { cURI in
                if let label = deviceLabel?.trimmingCharacters(in: .whitespacesAndNewlines), !label.isEmpty {
                    return label.withCString { cLabel in
                        epsilon_mobile_mesh_pair_v3_join(h, cURI, cLabel, timeoutMs)
                    }
                }
                return epsilon_mobile_mesh_pair_v3_join(h, cURI, nil, timeoutMs)
            }
        }
    }

    // MARK: - Credentials & Lifecycle

    func applyCredentials(_ credsJSON: String) async throws -> MeshIdentitySummary {
        try await runWithHandle("epsilon_mobile_mesh_apply_credentials") { h in
            credsJSON.withCString { cCreds in
                epsilon_mobile_mesh_apply_credentials(h, cCreds)
            }
        }
    }

    @discardableResult
    func resume() async throws -> MeshLifecycleResponse {
        try await runWithHandle("epsilon_mobile_mesh_resume") { h in
            epsilon_mobile_mesh_resume(h)
        }
    }

    @discardableResult
    func suspend() async throws -> MeshLifecycleResponse {
        try await runWithHandle("epsilon_mobile_mesh_suspend") { h in
            epsilon_mobile_mesh_suspend(h)
        }
    }

    @discardableResult
    func notifyNetworkChange() async throws -> NetworkChangeResponse {
        try await runWithHandle("epsilon_mobile_mesh_notify_network_change") { h in
            epsilon_mobile_mesh_notify_network_change(h)
        }
    }

    // MARK: - Peer Connectivity & Telemetry

    func connectPeer(_ peerId: String) async throws -> PeerConnectionInfo {
        try await runWithHandle("epsilon_mobile_mesh_connect_peer") { h in
            peerId.withCString { cPeer in
                epsilon_mobile_mesh_connect_peer(h, cPeer)
            }
        }
    }

    @discardableResult
    func disconnectPeer(_ peerId: String) async throws -> DisconnectPeerResponse {
        try await runWithHandle("epsilon_mobile_mesh_disconnect_peer") { h in
            peerId.withCString { cPeer in
                epsilon_mobile_mesh_disconnect_peer(h, cPeer)
            }
        }
    }

    func peerTelemetry(_ peerId: String) async throws -> PeerTelemetrySnapshot {
        try await runWithHandle("epsilon_mobile_mesh_peer_telemetry") { h in
            peerId.withCString { cPeer in
                epsilon_mobile_mesh_peer_telemetry(h, cPeer)
            }
        }
    }

    // MARK: - Correlated `/epsilon/rpc/1` RPC & Event Subscriptions

    func rpcCall(
        peerId: String,
        method: String,
        params: JSONValue = .object([:]),
        timeoutMs: UInt64 = 0
    ) async throws -> JSONValue {
        let paramsJSON = try params.jsonString()
        return try await runWithHandle("epsilon_mobile_mesh_rpc_call") { h in
            peerId.withCString { cPeer in
                method.withCString { cMethod in
                    paramsJSON.withCString { cParams in
                        epsilon_mobile_mesh_rpc_call(h, cPeer, cMethod, cParams, timeoutMs)
                    }
                }
            }
        }
    }

    @discardableResult
    func subscribeEvents(
        peerId: String,
        scope: EventScopePayload,
        afterSeq: Int64 = -1
    ) async throws -> JSONValue {
        let scopeJSON = try Self.encodeJSONString(scope, context: "EventScope")
        return try await runWithHandle("epsilon_mobile_mesh_subscribe_events") { h in
            peerId.withCString { cPeer in
                scopeJSON.withCString { cScope in
                    epsilon_mobile_mesh_subscribe_events(h, cPeer, cScope, afterSeq)
                }
            }
        }
    }

    @discardableResult
    func unsubscribeEvents(peerId: String) async throws -> UnsubscribeEventsResponse {
        try await runWithHandle("epsilon_mobile_mesh_unsubscribe_events") { h in
            peerId.withCString { cPeer in
                epsilon_mobile_mesh_unsubscribe_events(h, cPeer)
            }
        }
    }

    // MARK: - Thin `/v2` Rendezvous (ContactCards & OfflineNotes)

    func refreshContactCard(peerId: String) async throws -> RefreshContactCardResponse {
        try await runWithHandle("epsilon_mobile_mesh_refresh_contact_card") { h in
            peerId.withCString { cPeer in
                epsilon_mobile_mesh_refresh_contact_card(h, cPeer)
            }
        }
    }

    func sendOfflineNote(
        targetPeerId: String,
        payload: JSONValue,
        ttlMs: UInt64
    ) async throws -> SendOfflineNoteResponse {
        let payloadJSON = try payload.jsonString()
        return try await runWithHandle("epsilon_mobile_mesh_send_offline_note") { h in
            targetPeerId.withCString { cTarget in
                payloadJSON.withCString { cPayload in
                    epsilon_mobile_mesh_send_offline_note(h, cTarget, cPayload, ttlMs)
                }
            }
        }
    }

    func drainOfflineNotes(afterSeq: UInt64) async throws -> DrainOfflineNotesResponse {
        try await runWithHandle("epsilon_mobile_mesh_drain_offline_notes") { h in
            epsilon_mobile_mesh_drain_offline_notes(h, afterSeq)
        }
    }

    // MARK: - Owner-Signed Approvals (`[D70]`)

    func signApproval(requestJson: String) async throws -> SignApprovalResponse {
        try await runWithHandle("epsilon_mobile_mesh_sign_approval") { h in
            requestJson.withCString { cReq in
                epsilon_mobile_mesh_sign_approval(h, cReq)
            }
        }
    }

    func signApproval(_ request: SignApprovalRequest) async throws -> SignApprovalResponse {
        let json = try Self.encodeJSONString(request, context: "approval sign request")
        return try await signApproval(requestJson: json)
    }

    // MARK: - Internal Helpers

    private func runWithHandle<T: Decodable & Sendable>(
        _ function: String,
        _ invoke: @escaping @Sendable (OpaquePointer) -> UnsafeMutablePointer<CChar>?
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            ffiQueue.async {
                self.lifecycleCondition.lock()
                guard !self.isClosing, let activeHandle = self.handle else {
                    self.lifecycleCondition.unlock()
                    continuation.resume(throwing: EpsilonFFIError.handleClosed)
                    return
                }
                self.inFlightCount += 1
                self.lifecycleCondition.unlock()

                defer {
                    self.lifecycleCondition.lock()
                    self.inFlightCount -= 1
                    if self.inFlightCount == 0 && self.isClosing {
                        self.lifecycleCondition.broadcast()
                    }
                    self.lifecycleCondition.unlock()
                }

                do {
                    let ptr = invoke(activeHandle)
                    let value: T = try Self.consumeJSON(ptr, function: function)
                    continuation.resume(returning: value)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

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
            guard let unwrapped = envelope.data else {
                throw EpsilonFFIError.decodingFailed(function: function)
            }
            return unwrapped
        }

        let err = envelope.error
        let code = err?.code ?? "unknown_error"
        let message = err?.message ?? "Native operation failed."
        if code == "rpc_error" || err?.rpcCode != nil {
            throw EpsilonFFIError.rpcError(
                MeshRpcError(
                    code: code,
                    rpcCode: err?.rpcCode,
                    message: message,
                    data: err?.data
                )
            )
        }
        throw EpsilonFFIError.ffiError(code: code, message: message)
    }
}

// MARK: - Safe Swift Bridge over Pure Projections & Legacy Identity (`EpsilonMobileClient`)

/// Safe, thread-safe Swift wrapper around the pure deterministic projection functions and
/// Keychain seed generation helpers in `crates/epsilon-mobile-ffi`.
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

    // MARK: - Legacy #fragment Pairing Helpers (Retained for Compatibility)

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
        if code == "rpc_error" || envelope.error?.rpcCode != nil {
            throw EpsilonFFIError.rpcError(
                MeshRpcError(
                    code: code,
                    rpcCode: envelope.error?.rpcCode,
                    message: message,
                    data: envelope.error?.data
                )
            )
        }
        throw EpsilonFFIError.ffiError(code: code, message: message)
    }
}
#endif
