import Foundation

// MARK: - Model & Token Usage

public struct ModelConfig: Sendable, Codable, Hashable {
    public let model: String
    public let thinkingLevel: String?
    public let googleSearch: Bool?
    public let urlContext: Bool?
    public let codeExecution: Bool?
    public let persistentMode: Bool?

    enum CodingKeys: String, CodingKey {
        case model
        case thinkingLevel = "thinking_level"
        case googleSearch = "google_search"
        case urlContext = "url_context"
        case codeExecution = "code_execution"
        case persistentMode = "persistent_mode"
    }

    public init(
        model: String,
        thinkingLevel: String? = nil,
        googleSearch: Bool? = nil,
        urlContext: Bool? = nil,
        codeExecution: Bool? = nil,
        persistentMode: Bool? = nil
    ) {
        self.model = model
        self.thinkingLevel = thinkingLevel
        self.googleSearch = googleSearch
        self.urlContext = urlContext
        self.codeExecution = codeExecution
        self.persistentMode = persistentMode
    }
}

public struct TokenUsage: Sendable, Codable, Hashable {
    public let promptTokens: UInt64?
    public let outputTokens: UInt64?
    public let cachedTokens: UInt64?
    public let thoughtTokens: UInt64?
    public let totalTokens: UInt64?

    enum CodingKeys: String, CodingKey {
        case promptTokens = "prompt_tokens"
        case outputTokens = "output_tokens"
        case cachedTokens = "cached_tokens"
        case thoughtTokens = "thought_tokens"
        case totalTokens = "total_tokens"
    }

    public init(
        promptTokens: UInt64? = nil,
        outputTokens: UInt64? = nil,
        cachedTokens: UInt64? = nil,
        thoughtTokens: UInt64? = nil,
        totalTokens: UInt64? = nil
    ) {
        self.promptTokens = promptTokens
        self.outputTokens = outputTokens
        self.cachedTokens = cachedTokens
        self.thoughtTokens = thoughtTokens
        self.totalTokens = totalTokens
    }
}

// MARK: - Daemon Info

public struct DaemonProviderStatus: Sendable, Codable, Hashable {
    public let configured: Bool
    public let error: String?

    public init(configured: Bool = false, error: String? = nil) {
        self.configured = configured
        self.error = error
    }
}

public struct DaemonProvidersInfo: Sendable, Codable, Hashable {
    public let gemini: DaemonProviderStatus?
    public let openai: DaemonProviderStatus?

    public init(gemini: DaemonProviderStatus? = nil, openai: DaemonProviderStatus? = nil) {
        self.gemini = gemini
        self.openai = openai
    }
}

public struct DaemonInfo: Sendable, Codable, Hashable {
    public let daemonVersion: String
    public let pid: UInt32?
    public let homeDir: String?
    public let socketPath: String?
    public let defaultModel: ModelConfig?
    public let defaultModelName: String?
    public let defaultProvider: String?
    public let activeTurns: UInt64?
    public let sessionsCount: UInt64?
    public let swarmsCount: UInt64?
    public let projectsCount: UInt64?
    public let tasksCount: UInt64?
    public let runningTasks: UInt64?
    public let schedulesCount: UInt64?
    public let latestSeq: UInt64?
    public let modelConfigured: Bool?
    public let modelAuthError: String?
    public let providers: DaemonProvidersInfo?
    public let envFilePath: String?
    public let envFileLoaded: Bool?
    public let draining: Bool?
    public let drainPhase: String?
    public let direnvAvailable: Bool?
    public let direnvMode: String?
    public let irohRelayMode: String?
    public let rpcProtocolMin: UInt32?
    public let rpcProtocolVersion: UInt32?
    public let capabilities: [String]?
    public let hostLabel: String?

    enum CodingKeys: String, CodingKey {
        case daemonVersion = "daemon_version"
        case pid
        case homeDir = "home_dir"
        case socketPath = "socket_path"
        case defaultModel = "default_model"
        case defaultModelName = "default_model_name"
        case defaultProvider = "default_provider"
        case activeTurns = "active_turns"
        case sessionsCount = "sessions_count"
        case swarmsCount = "swarms_count"
        case projectsCount = "projects_count"
        case tasksCount = "tasks_count"
        case runningTasks = "running_tasks"
        case schedulesCount = "schedules_count"
        case latestSeq = "latest_seq"
        case modelConfigured = "model_configured"
        case modelAuthError = "model_auth_error"
        case providers
        case envFilePath = "env_file_path"
        case envFileLoaded = "env_file_loaded"
        case draining
        case drainPhase = "drain_phase"
        case direnvAvailable = "direnv_available"
        case direnvMode = "direnv_mode"
        case irohRelayMode = "iroh_relay_mode"
        case rpcProtocolMin = "rpc_protocol_min"
        case rpcProtocolVersion = "rpc_protocol_version"
        case capabilities
        case hostLabel = "host_label"
    }
}

// MARK: - Projects & Multi-CoS Boundaries

public struct ProjectCosConfig: Sendable, Codable, Hashable {
    public let enabled: Bool
    public let boundary: String
    public let replicationScope: String?
    public let pinnedNode: String?

    enum CodingKeys: String, CodingKey {
        case enabled
        case boundary
        case replicationScope = "replication_scope"
        case pinnedNode = "pinned_node"
    }

    public init(
        enabled: Bool = false,
        boundary: String = "standard",
        replicationScope: String? = nil,
        pinnedNode: String? = nil
    ) {
        self.enabled = enabled
        self.boundary = boundary
        self.replicationScope = replicationScope
        self.pinnedNode = pinnedNode
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        self.boundary = try c.decodeIfPresent(String.self, forKey: .boundary) ?? "standard"
        self.replicationScope = try c.decodeIfPresent(String.self, forKey: .replicationScope)
        self.pinnedNode = try c.decodeIfPresent(String.self, forKey: .pinnedNode)
    }

    public var isSealed: Bool {
        boundary.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "sealed"
    }
}

public struct CosSummary: Sendable, Codable, Hashable, Identifiable {
    public var id: String { cosId }
    public let cosId: String
    public let project: String?
    public let label: String
    public let boundary: String
    public let replicationScope: String?
    public let enabled: Bool
    public let sessionId: String
    public let pinnedNode: String?
    public let epoch: UInt64

    enum CodingKeys: String, CodingKey {
        case cosId = "cos_id"
        case project
        case label
        case boundary
        case replicationScope = "replication_scope"
        case enabled
        case sessionId = "session_id"
        case pinnedNode = "pinned_node"
        case epoch
    }

    public init(
        cosId: String,
        project: String? = nil,
        label: String = "",
        boundary: String = "standard",
        replicationScope: String? = nil,
        enabled: Bool = true,
        sessionId: String = "",
        pinnedNode: String? = nil,
        epoch: UInt64 = 0
    ) {
        self.cosId = cosId
        self.project = project
        self.label = label
        self.boundary = boundary
        self.replicationScope = replicationScope
        self.enabled = enabled
        self.sessionId = sessionId
        self.pinnedNode = pinnedNode
        self.epoch = epoch
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.cosId = try c.decode(String.self, forKey: .cosId)
        self.project = try c.decodeIfPresent(String.self, forKey: .project)
        self.label = try c.decodeIfPresent(String.self, forKey: .label) ?? cosId
        self.boundary = try c.decodeIfPresent(String.self, forKey: .boundary) ?? "standard"
        self.replicationScope = try c.decodeIfPresent(String.self, forKey: .replicationScope)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.sessionId = try c.decodeIfPresent(String.self, forKey: .sessionId) ?? ""
        self.pinnedNode = try c.decodeIfPresent(String.self, forKey: .pinnedNode)
        self.epoch = try c.decodeIfPresent(UInt64.self, forKey: .epoch) ?? 0
    }

    public var isSealed: Bool {
        boundary.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "sealed"
    }
}

public struct ProjectRecord: Sendable, Codable, Hashable, Identifiable {
    public var id: String { slug }
    public let slug: String
    public let title: String?
    public let repoPath: String
    public let canonicalGitRemote: String?
    public let defaultModel: ModelConfig?
    public let reflectionPolicy: String?
    public let skillsPaths: [String]?
    public let mcpConfigPath: String?
    public let createdAtMs: UInt64?
    public let updatedAtMs: UInt64?
    public let cos: ProjectCosConfig?

    enum CodingKeys: String, CodingKey {
        case slug, title
        case repoPath = "repo_path"
        case canonicalGitRemote = "canonical_git_remote"
        case defaultModel = "default_model"
        case reflectionPolicy = "reflection_policy"
        case skillsPaths = "skills_paths"
        case mcpConfigPath = "mcp_config_path"
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
        case cos
    }

    public init(
        slug: String,
        title: String? = nil,
        repoPath: String = "",
        canonicalGitRemote: String? = nil,
        defaultModel: ModelConfig? = nil,
        reflectionPolicy: String? = nil,
        skillsPaths: [String]? = nil,
        mcpConfigPath: String? = nil,
        createdAtMs: UInt64? = nil,
        updatedAtMs: UInt64? = nil,
        cos: ProjectCosConfig? = nil
    ) {
        self.slug = slug
        self.title = title
        self.repoPath = repoPath
        self.canonicalGitRemote = canonicalGitRemote
        self.defaultModel = defaultModel
        self.reflectionPolicy = reflectionPolicy
        self.skillsPaths = skillsPaths
        self.mcpConfigPath = mcpConfigPath
        self.createdAtMs = createdAtMs
        self.updatedAtMs = updatedAtMs
        self.cos = cos
    }

    public var isSealed: Bool {
        cos?.isSealed ?? false
    }

    public var displayTitle: String {
        if let title, !title.isEmpty { return title }
        return slug
    }
}

public struct ProjectListResponse: Sendable, Codable, Hashable {
    public let projects: [ProjectRecord]
}

// MARK: - Chief of Staff (User Agent)

public struct UserAgentPlacement: Sendable, Codable, Hashable {
    public let kind: String
    public let serverId: String?

    enum CodingKeys: String, CodingKey {
        case kind
        case serverId = "server_id"
    }
}

public struct UserAgentRecord: Sendable, Codable, Hashable {
    public let sessionId: String
    public let homeDir: String?
    public let epoch: UInt64?
    public let model: ModelConfig?
    public let placement: UserAgentPlacement?
    public let createdAtMs: UInt64?
    public let updatedAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case homeDir = "home_dir"
        case epoch, model, placement
        case createdAtMs = "created_at_ms"
        case updatedAtMs = "updated_at_ms"
    }
}

public struct UserAgentStatusResponse: Sendable, Codable, Hashable {
    public let initialized: Bool
    public let userAgent: UserAgentRecord?

    enum CodingKeys: String, CodingKey {
        case initialized
        case userAgent = "user_agent"
    }

    public init(initialized: Bool, userAgent: UserAgentRecord? = nil) {
        self.initialized = initialized
        self.userAgent = userAgent
    }
}

public struct UserAgentInitResponse: Sendable, Codable, Hashable {
    public let userAgent: UserAgentRecord

    enum CodingKeys: String, CodingKey {
        case userAgent = "user_agent"
    }

    public init(userAgent: UserAgentRecord) {
        self.userAgent = userAgent
    }
}

// MARK: - Sessions & Chat Entries

public struct SessionSummary: Sendable, Codable, Hashable, Identifiable {
    public var id: String { sessionId }
    public let sessionId: String
    public let projectKey: String?
    public let workspacePath: String?
    public let title: String?
    public let agentName: String?
    public let swarmId: String?
    public let state: String?
    public let model: ModelConfig?
    public let entriesCount: UInt64?
    public let headId: String?
    public let sessionPath: String?
    public let createdAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case projectKey = "project_key"
        case workspacePath = "workspace_path"
        case title
        case agentName = "agent_name"
        case swarmId = "swarm_id"
        case state, model
        case entriesCount = "entries_count"
        case headId = "head_id"
        case sessionPath = "session_path"
        case createdAtMs = "created_at_ms"
    }

    public init(
        sessionId: String,
        projectKey: String? = nil,
        workspacePath: String? = nil,
        title: String? = nil,
        agentName: String? = nil,
        swarmId: String? = nil,
        state: String? = nil,
        model: ModelConfig? = nil,
        entriesCount: UInt64? = nil,
        headId: String? = nil,
        sessionPath: String? = nil,
        createdAtMs: UInt64? = nil
    ) {
        self.sessionId = sessionId
        self.projectKey = projectKey
        self.workspacePath = workspacePath
        self.title = title
        self.agentName = agentName
        self.swarmId = swarmId
        self.state = state
        self.model = model
        self.entriesCount = entriesCount
        self.headId = headId
        self.sessionPath = sessionPath
        self.createdAtMs = createdAtMs
    }

    public var displayTitle: String {
        if let title, !title.isEmpty { return title }
        if let agentName, !agentName.isEmpty { return agentName }
        return sessionId
    }

    public func withState(_ newState: String) -> SessionSummary {
        SessionSummary(
            sessionId: sessionId,
            projectKey: projectKey,
            workspacePath: workspacePath,
            title: title,
            agentName: agentName,
            swarmId: swarmId,
            state: newState,
            model: model,
            entriesCount: entriesCount,
            headId: headId,
            sessionPath: sessionPath,
            createdAtMs: createdAtMs
        )
    }
}

public struct SessionListResponse: Sendable, Codable, Hashable {
    public let sessions: [SessionSummary]
}

public struct ToolCallPayload: Sendable, Codable, Hashable, Identifiable {
    public let id: String
    public let tool: String?
    public let name: String?
    public let arguments: JSONValue?

    public var toolName: String { tool ?? name ?? "tool" }

    public var commandPreview: String? {
        arguments?["command"]?.stringValue
    }

    public init(id: String, tool: String? = nil, name: String? = nil, arguments: JSONValue? = nil) {
        self.id = id
        self.tool = tool
        self.name = name
        self.arguments = arguments
    }
}

public struct AssistantPart: Sendable, Codable, Hashable {
    public let kind: String
    public let text: String?
    public let id: String?
    public let tool: String?
    public let name: String?
    public let arguments: JSONValue?

    public var toolCall: ToolCallPayload? {
        guard kind == "tool_call" else { return nil }
        return ToolCallPayload(id: id ?? UUID().uuidString, tool: tool, name: name, arguments: arguments)
    }

    public init(kind: String, text: String? = nil, id: String? = nil, tool: String? = nil, name: String? = nil, arguments: JSONValue? = nil) {
        self.kind = kind
        self.text = text
        self.id = id
        self.tool = tool
        self.name = name
        self.arguments = arguments
    }
}

public struct EntryKindPayload: Sendable, Codable, Hashable {
    public let type: String
    public let text: String?
    public let mode: String?
    public let parts: [AssistantPart]?
    public let usage: TokenUsage?
    public let finishReason: String?
    public let callId: String?
    public let tool: String?
    public let output: String?
    public let exitCode: Int32?
    public let isError: Bool?
    public let skipped: Bool?
    public let kind: String?
    public let source: String?
    public let body: String?
    public let summary: String?
    public let reason: String?
    public let arguments: JSONValue?
    public let id: String?

    enum CodingKeys: String, CodingKey {
        case type, text, mode, parts, usage
        case finishReason = "finish_reason"
        case callId = "call_id"
        case tool, output
        case exitCode = "exit_code"
        case isError = "is_error"
        case skipped, kind, source, body, summary, reason, arguments, id
    }

    public init(
        type: String,
        text: String? = nil,
        mode: String? = nil,
        parts: [AssistantPart]? = nil,
        usage: TokenUsage? = nil,
        finishReason: String? = nil,
        callId: String? = nil,
        tool: String? = nil,
        output: String? = nil,
        exitCode: Int32? = nil,
        isError: Bool? = nil,
        skipped: Bool? = nil,
        kind: String? = nil,
        source: String? = nil,
        body: String? = nil,
        summary: String? = nil,
        reason: String? = nil,
        arguments: JSONValue? = nil,
        id: String? = nil
    ) {
        self.type = type
        self.text = text
        self.mode = mode
        self.parts = parts
        self.usage = usage
        self.finishReason = finishReason
        self.callId = callId
        self.tool = tool
        self.output = output
        self.exitCode = exitCode
        self.isError = isError
        self.skipped = skipped
        self.kind = kind
        self.source = source
        self.body = body
        self.summary = summary
        self.reason = reason
        self.arguments = arguments
        self.id = id
    }
}

public struct SessionEntry: Sendable, Codable, Hashable, Identifiable {
    public let id: String
    public let parentId: String?
    public let tsMs: UInt64
    public let kind: EntryKindPayload

    enum CodingKeys: String, CodingKey {
        case id
        case parentId = "parent_id"
        case tsMs = "ts_ms"
        case kind
    }

    public init(id: String, parentId: String? = nil, tsMs: UInt64 = 0, kind: EntryKindPayload) {
        self.id = id
        self.parentId = parentId
        self.tsMs = tsMs
        self.kind = kind
    }
}

public struct SessionOpenResponse: Sendable, Codable, Hashable {
    public let session: SessionSummary?
    public let meta: JSONValue?
    public let entries: [SessionEntry]
    public let activeBranch: [SessionEntry]?
    public let hasMore: Bool?
    public let latestSeq: UInt64?
    public let nextBeforeId: String?
    public let totalEntries: UInt64?

    enum CodingKeys: String, CodingKey {
        case session, meta, entries
        case activeBranch = "active_branch"
        case hasMore = "has_more"
        case latestSeq = "latest_seq"
        case nextBeforeId = "next_before_id"
        case totalEntries = "total_entries"
    }

    public init(
        session: SessionSummary? = nil,
        meta: JSONValue? = nil,
        entries: [SessionEntry] = [],
        activeBranch: [SessionEntry]? = nil,
        hasMore: Bool? = nil,
        latestSeq: UInt64? = nil,
        nextBeforeId: String? = nil,
        totalEntries: UInt64? = nil
    ) {
        self.session = session
        self.meta = meta
        self.entries = entries
        self.activeBranch = activeBranch
        self.hasMore = hasMore
        self.latestSeq = latestSeq
        self.nextBeforeId = nextBeforeId
        self.totalEntries = totalEntries
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.session = try c.decodeIfPresent(SessionSummary.self, forKey: .session)
        self.meta = try c.decodeIfPresent(JSONValue.self, forKey: .meta)
        self.entries = try c.decodeIfPresent([SessionEntry].self, forKey: .entries) ?? []
        self.activeBranch = try c.decodeIfPresent([SessionEntry].self, forKey: .activeBranch)
        self.hasMore = try c.decodeIfPresent(Bool.self, forKey: .hasMore)
        self.latestSeq = try c.decodeIfPresent(UInt64.self, forKey: .latestSeq)
        self.nextBeforeId = try c.decodeIfPresent(String.self, forKey: .nextBeforeId)
        self.totalEntries = try c.decodeIfPresent(UInt64.self, forKey: .totalEntries)
    }

    public var displayEntries: [SessionEntry] {
        if let activeBranch, !activeBranch.isEmpty {
            return activeBranch
        }
        return entries
    }
}

// MARK: - Swarms & Board

public struct SwarmMember: Sendable, Codable, Hashable, Identifiable {
    public var id: String { name }
    public let name: String
    public let sessionId: String
    public let state: String
    public let model: ModelConfig?
    public let workspaceMode: String?
    public let workspacePath: String?
    public let branch: String?
    public let spawnedBy: String?
    public let parent: String?
    public let depth: UInt32
    public let lastBoardSeq: UInt64?
    public let hostPeer: String?
    public let ephemeral: Bool?
    public let dispatchEpoch: UInt64?

    enum CodingKeys: String, CodingKey {
        case name
        case sessionId = "session_id"
        case state, model
        case workspaceMode = "workspace_mode"
        case workspacePath = "workspace_path"
        case branch
        case spawnedBy = "spawned_by"
        case parent, depth
        case lastBoardSeq = "last_board_seq"
        case hostPeer = "host_peer"
        case ephemeral
        case dispatchEpoch = "dispatch_epoch"
    }

    public init(
        name: String,
        sessionId: String,
        state: String,
        model: ModelConfig? = nil,
        workspaceMode: String? = nil,
        workspacePath: String? = nil,
        branch: String? = nil,
        spawnedBy: String? = nil,
        parent: String? = nil,
        depth: UInt32 = 0,
        lastBoardSeq: UInt64? = nil,
        hostPeer: String? = nil,
        ephemeral: Bool? = nil,
        dispatchEpoch: UInt64? = nil
    ) {
        self.name = name
        self.sessionId = sessionId
        self.state = state
        self.model = model
        self.workspaceMode = workspaceMode
        self.workspacePath = workspacePath
        self.branch = branch
        self.spawnedBy = spawnedBy
        self.parent = parent
        self.depth = depth
        self.lastBoardSeq = lastBoardSeq
        self.hostPeer = hostPeer
        self.ephemeral = ephemeral
        self.dispatchEpoch = dispatchEpoch
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decode(String.self, forKey: .name)
        self.sessionId = try c.decode(String.self, forKey: .sessionId)
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "stopped"
        self.model = try c.decodeIfPresent(ModelConfig.self, forKey: .model)
        self.workspaceMode = try c.decodeIfPresent(String.self, forKey: .workspaceMode)
        self.workspacePath = try c.decodeIfPresent(String.self, forKey: .workspacePath)
        self.branch = try c.decodeIfPresent(String.self, forKey: .branch)
        self.spawnedBy = try c.decodeIfPresent(String.self, forKey: .spawnedBy)
        self.parent = try c.decodeIfPresent(String.self, forKey: .parent)
        self.depth = try c.decodeIfPresent(UInt32.self, forKey: .depth) ?? 0
        self.lastBoardSeq = try c.decodeIfPresent(UInt64.self, forKey: .lastBoardSeq)
        self.hostPeer = try c.decodeIfPresent(String.self, forKey: .hostPeer)
        self.ephemeral = try c.decodeIfPresent(Bool.self, forKey: .ephemeral)
        self.dispatchEpoch = try c.decodeIfPresent(UInt64.self, forKey: .dispatchEpoch)
    }

    public var isActive: Bool {
        let lower = state.lowercased()
        return lower == "working" || lower == "waiting" || lower == "running" || lower == "active"
    }

    public func withState(_ newState: String) -> SwarmMember {
        SwarmMember(
            name: name,
            sessionId: sessionId,
            state: newState,
            model: model,
            workspaceMode: workspaceMode,
            workspacePath: workspacePath,
            branch: branch,
            spawnedBy: spawnedBy,
            parent: parent,
            depth: depth,
            lastBoardSeq: lastBoardSeq,
            hostPeer: hostPeer,
            ephemeral: ephemeral,
            dispatchEpoch: dispatchEpoch
        )
    }
}

public struct SwarmRoster: Sendable, Codable, Hashable, Identifiable {
    public var id: String { swarmId }
    public let swarmId: String
    public let title: String
    public let baseRepoPath: String?
    public let project: String?
    public let members: [String: SwarmMember]
    public let stallTimeoutMs: UInt64?
    public let createdAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case swarmId = "swarm_id"
        case title
        case baseRepoPath = "base_repo_path"
        case project, members
        case stallTimeoutMs = "stall_timeout_ms"
        case createdAtMs = "created_at_ms"
    }

    public init(
        swarmId: String,
        title: String,
        baseRepoPath: String? = nil,
        project: String? = nil,
        members: [String: SwarmMember] = [:],
        stallTimeoutMs: UInt64? = nil,
        createdAtMs: UInt64? = nil
    ) {
        self.swarmId = swarmId
        self.title = title
        self.baseRepoPath = baseRepoPath
        self.project = project
        self.members = members
        self.stallTimeoutMs = stallTimeoutMs
        self.createdAtMs = createdAtMs
    }

    public var activeMemberCount: Int {
        members.values.filter(\.isActive).count
    }

    public func withMemberState(name: String, state: String) -> SwarmRoster {
        guard let existing = members[name] else { return self }
        var updated = members
        updated[name] = existing.withState(state)
        return SwarmRoster(
            swarmId: swarmId,
            title: title,
            baseRepoPath: baseRepoPath,
            project: project,
            members: updated,
            stallTimeoutMs: stallTimeoutMs,
            createdAtMs: createdAtMs
        )
    }
}

public struct SwarmListResponse: Sendable, Codable, Hashable {
    public let swarms: [SwarmRoster]
}

public struct SwarmStatusResponse: Sendable, Codable, Hashable {
    public let roster: SwarmRoster
    public let lastBoardSeq: UInt64?
    public let sharedCachedContent: String?

    enum CodingKeys: String, CodingKey {
        case roster
        case lastBoardSeq = "last_board_seq"
        case sharedCachedContent = "shared_cached_content"
    }

    public var swarm: SwarmRoster { roster }

    public init(
        roster: SwarmRoster,
        lastBoardSeq: UInt64? = nil,
        sharedCachedContent: String? = nil
    ) {
        self.roster = roster
        self.lastBoardSeq = lastBoardSeq
        self.sharedCachedContent = sharedCachedContent
    }
}

public struct BoardMessage: Sendable, Codable, Hashable, Identifiable {
    public var id: String { opId ?? "\(swarmId)#\(seq)" }
    public let seq: UInt64
    public let swarmId: String
    public let from: String
    public let delegatedBy: String?
    public let mentions: [String]
    public let body: String
    public let tsMs: UInt64
    public let opId: String?
    public let originPeer: String?
    public let lamportTs: UInt64?
    public let urgent: Bool?
    public let isResolved: Bool?

    enum CodingKeys: String, CodingKey {
        case seq
        case swarmId = "swarm_id"
        case from
        case delegatedBy = "delegated_by"
        case mentions, body
        case tsMs = "ts_ms"
        case opId = "op_id"
        case originPeer = "origin_peer"
        case lamportTs = "lamport_ts"
        case urgent
        case isResolved = "is_resolved"
    }

    public init(
        seq: UInt64,
        swarmId: String,
        from: String,
        delegatedBy: String? = nil,
        mentions: [String] = [],
        body: String,
        tsMs: UInt64,
        opId: String? = nil,
        originPeer: String? = nil,
        lamportTs: UInt64? = nil,
        urgent: Bool? = nil,
        isResolved: Bool? = nil
    ) {
        self.seq = seq
        self.swarmId = swarmId
        self.from = from
        self.delegatedBy = delegatedBy
        self.mentions = mentions
        self.body = body
        self.tsMs = tsMs
        self.opId = opId
        self.originPeer = originPeer
        self.lamportTs = lamportTs
        self.urgent = urgent
        self.isResolved = isResolved
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.seq = try c.decodeIfPresent(UInt64.self, forKey: .seq) ?? 0
        self.swarmId = try c.decodeIfPresent(String.self, forKey: .swarmId) ?? ""
        self.from = try c.decodeIfPresent(String.self, forKey: .from) ?? "unknown"
        self.delegatedBy = try c.decodeIfPresent(String.self, forKey: .delegatedBy)
        self.mentions = try c.decodeIfPresent([String].self, forKey: .mentions) ?? []
        self.body = try c.decodeIfPresent(String.self, forKey: .body) ?? ""
        self.tsMs = try c.decodeIfPresent(UInt64.self, forKey: .tsMs) ?? 0
        self.opId = try c.decodeIfPresent(String.self, forKey: .opId)
        self.originPeer = try c.decodeIfPresent(String.self, forKey: .originPeer)
        self.lamportTs = try c.decodeIfPresent(UInt64.self, forKey: .lamportTs)
        self.urgent = try c.decodeIfPresent(Bool.self, forKey: .urgent)
        self.isResolved = try c.decodeIfPresent(Bool.self, forKey: .isResolved)
    }
}

public struct BoardTailResponse: Sendable, Codable, Hashable {
    public let swarmId: String
    public let lastSeq: UInt64
    public let messages: [BoardMessage]

    enum CodingKeys: String, CodingKey {
        case swarmId = "swarm_id"
        case lastSeq = "last_seq"
        case messages
    }
}

public struct BoardListResponse: Sendable, Codable, Hashable {
    public let swarmId: String
    public let lastSeq: UInt64
    public let entries: [BoardMessage]?
    public let messages: [BoardMessage]?
    public let openDecisionsCount: UInt64?

    enum CodingKeys: String, CodingKey {
        case swarmId = "swarm_id"
        case lastSeq = "last_seq"
        case entries, messages
        case openDecisionsCount = "open_decisions_count"
    }

    public var resolvedMessages: [BoardMessage] {
        if let entries, !entries.isEmpty { return entries }
        return messages ?? []
    }
}

// MARK: - Personal Mesh & Gateway

public struct NodeCapabilities: Sendable, Codable, Hashable {
    public let os: String?
    public let arch: String?
    public let hasGpu: Bool?
    public let hasGui: Bool?
    public let canEnrollEphemeral: Bool?
    public let tags: [String]?

    enum CodingKeys: String, CodingKey {
        case os, arch
        case hasGpu = "has_gpu"
        case hasGui = "has_gui"
        case canEnrollEphemeral = "can_enroll_ephemeral"
        case tags
    }
}

public struct MeshGatewayNode: Sendable, Codable, Hashable, Identifiable {
    public var id: String { peerId }
    public let peerId: String
    public let label: String
    public let isLocal: Bool
    public let online: Bool
    public let healthState: String?
    public let trustTier: String?
    public let rttMs: UInt64?
    public let transportPath: String?
    public let activeAddr: String?
    public let daemonVersion: String?
    public let protocolVersion: UInt32?
    public let certExpiresAtMs: UInt64?
    public let lastRefreshedMs: UInt64?
    public let lastError: String?
    public let lastErrorCode: String?
    public let capabilities: NodeCapabilities?
    public let projects: [ProjectRecord]
    public let swarms: [SwarmRoster]
    public let sessions: [SessionSummary]
    public let cosAgents: [CosSummary]

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case label
        case isLocal = "is_local"
        case online
        case healthState = "health_state"
        case trustTier = "trust_tier"
        case rttMs = "rtt_ms"
        case transportPath = "transport_path"
        case activeAddr = "active_addr"
        case daemonVersion = "daemon_version"
        case protocolVersion = "protocol_version"
        case certExpiresAtMs = "cert_expires_at_ms"
        case lastRefreshedMs = "last_refreshed_ms"
        case lastError = "last_error"
        case lastErrorCode = "last_error_code"
        case capabilities, projects, swarms, sessions
        case cosAgents = "cos_agents"
    }

    public init(
        peerId: String,
        label: String,
        isLocal: Bool,
        online: Bool,
        healthState: String? = nil,
        trustTier: String? = nil,
        rttMs: UInt64? = nil,
        transportPath: String? = nil,
        activeAddr: String? = nil,
        daemonVersion: String? = nil,
        protocolVersion: UInt32? = nil,
        certExpiresAtMs: UInt64? = nil,
        lastRefreshedMs: UInt64? = nil,
        lastError: String? = nil,
        lastErrorCode: String? = nil,
        capabilities: NodeCapabilities? = nil,
        projects: [ProjectRecord] = [],
        swarms: [SwarmRoster] = [],
        sessions: [SessionSummary] = [],
        cosAgents: [CosSummary] = []
    ) {
        self.peerId = peerId
        self.label = label
        self.isLocal = isLocal
        self.online = online
        self.healthState = healthState
        self.trustTier = trustTier
        self.rttMs = rttMs
        self.transportPath = transportPath
        self.activeAddr = activeAddr
        self.daemonVersion = daemonVersion
        self.protocolVersion = protocolVersion
        self.certExpiresAtMs = certExpiresAtMs
        self.lastRefreshedMs = lastRefreshedMs
        self.lastError = lastError
        self.lastErrorCode = lastErrorCode
        self.capabilities = capabilities
        self.projects = projects
        self.swarms = swarms
        self.sessions = sessions
        self.cosAgents = cosAgents
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.peerId = try c.decode(String.self, forKey: .peerId)
        self.label = try c.decodeIfPresent(String.self, forKey: .label) ?? peerId
        self.isLocal = try c.decodeIfPresent(Bool.self, forKey: .isLocal) ?? false
        self.online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        self.healthState = try c.decodeIfPresent(String.self, forKey: .healthState)
        self.trustTier = try c.decodeIfPresent(String.self, forKey: .trustTier)
        self.rttMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMs)
        self.transportPath = try c.decodeIfPresent(String.self, forKey: .transportPath)
        self.activeAddr = try c.decodeIfPresent(String.self, forKey: .activeAddr)
        self.daemonVersion = try c.decodeIfPresent(String.self, forKey: .daemonVersion)
        self.protocolVersion = try c.decodeIfPresent(UInt32.self, forKey: .protocolVersion)
        self.certExpiresAtMs = try c.decodeIfPresent(UInt64.self, forKey: .certExpiresAtMs)
        self.lastRefreshedMs = try c.decodeIfPresent(UInt64.self, forKey: .lastRefreshedMs)
        self.lastError = try c.decodeIfPresent(String.self, forKey: .lastError)
        self.lastErrorCode = try c.decodeIfPresent(String.self, forKey: .lastErrorCode)
        self.capabilities = try c.decodeIfPresent(NodeCapabilities.self, forKey: .capabilities)
        self.projects = try c.decodeIfPresent([ProjectRecord].self, forKey: .projects) ?? []
        self.swarms = try c.decodeIfPresent([SwarmRoster].self, forKey: .swarms) ?? []
        self.sessions = try c.decodeIfPresent([SessionSummary].self, forKey: .sessions) ?? []
        self.cosAgents = try c.decodeIfPresent([CosSummary].self, forKey: .cosAgents) ?? []
    }

    public func withUpdatedSwarm(_ updated: SwarmRoster) -> MeshGatewayNode {
        let newSwarms = swarms.map { $0.swarmId == updated.swarmId ? updated : $0 }
        return MeshGatewayNode(
            peerId: peerId,
            label: label,
            isLocal: isLocal,
            online: online,
            healthState: healthState,
            trustTier: trustTier,
            rttMs: rttMs,
            transportPath: transportPath,
            activeAddr: activeAddr,
            daemonVersion: daemonVersion,
            protocolVersion: protocolVersion,
            certExpiresAtMs: certExpiresAtMs,
            lastRefreshedMs: lastRefreshedMs,
            lastError: lastError,
            lastErrorCode: lastErrorCode,
            capabilities: capabilities,
            projects: projects,
            swarms: newSwarms,
            sessions: sessions,
            cosAgents: cosAgents
        )
    }
}

public struct MeshPeerRecord: Sendable, Codable, Hashable, Identifiable {
    public var id: String { peerId }
    public let peerId: String
    public let label: String
    public let trustTier: String?
    public let healthState: String?
    public let rttMs: UInt64?
    public let transportPath: String?
    public let activeAddr: String?
    public let relayUrl: String?
    public let revoked: Bool
    public let daemonVersion: String?
    public let protocolVersion: UInt32?
    public let certExpiresAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case label
        case trustTier = "trust_tier"
        case healthState = "health_state"
        case rttMs = "rtt_ms"
        case transportPath = "transport_path"
        case activeAddr = "active_addr"
        case relayUrl = "relay_url"
        case revoked
        case daemonVersion = "daemon_version"
        case protocolVersion = "protocol_version"
        case certExpiresAtMs = "cert_expires_at_ms"
    }

    public init(
        peerId: String,
        label: String,
        trustTier: String? = nil,
        healthState: String? = nil,
        rttMs: UInt64? = nil,
        transportPath: String? = nil,
        activeAddr: String? = nil,
        relayUrl: String? = nil,
        revoked: Bool = false,
        daemonVersion: String? = nil,
        protocolVersion: UInt32? = nil,
        certExpiresAtMs: UInt64? = nil
    ) {
        self.peerId = peerId
        self.label = label
        self.trustTier = trustTier
        self.healthState = healthState
        self.rttMs = rttMs
        self.transportPath = transportPath
        self.activeAddr = activeAddr
        self.relayUrl = relayUrl
        self.revoked = revoked
        self.daemonVersion = daemonVersion
        self.protocolVersion = protocolVersion
        self.certExpiresAtMs = certExpiresAtMs
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.peerId = try c.decode(String.self, forKey: .peerId)
        self.label = try c.decodeIfPresent(String.self, forKey: .label) ?? peerId
        self.trustTier = try c.decodeIfPresent(String.self, forKey: .trustTier)
        self.healthState = try c.decodeIfPresent(String.self, forKey: .healthState)
        self.rttMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMs)
        self.transportPath = try c.decodeIfPresent(String.self, forKey: .transportPath)
        self.activeAddr = try c.decodeIfPresent(String.self, forKey: .activeAddr)
        self.relayUrl = try c.decodeIfPresent(String.self, forKey: .relayUrl)
        self.revoked = try c.decodeIfPresent(Bool.self, forKey: .revoked) ?? false
        self.daemonVersion = try c.decodeIfPresent(String.self, forKey: .daemonVersion)
        self.protocolVersion = try c.decodeIfPresent(UInt32.self, forKey: .protocolVersion)
        self.certExpiresAtMs = try c.decodeIfPresent(UInt64.self, forKey: .certExpiresAtMs)
    }
}

public struct MeshListResponse: Sendable, Codable, Hashable {
    public let peerCount: Int?
    public let peers: [MeshPeerRecord]
    public let revokedCount: Int?

    enum CodingKeys: String, CodingKey {
        case peerCount = "peer_count"
        case peers
        case revokedCount = "revoked_count"
    }
}

public struct MeshStatusResponse: Sendable, Codable, Hashable {
    public let initialized: Bool?
    public let peerId: String?
    public let irohListening: Bool?
    public let irohRelayMode: String?
    public let relayUrl: String?
    public let boundAddrs: [String]?
    public let peerCount: Int?
    public let revokedCount: Int?

    enum CodingKeys: String, CodingKey {
        case initialized
        case peerId = "peer_id"
        case irohListening = "iroh_listening"
        case irohRelayMode = "iroh_relay_mode"
        case relayUrl = "relay_url"
        case boundAddrs = "bound_addrs"
        case peerCount = "peer_count"
        case revokedCount = "revoked_count"
    }
}

public struct NodeBudgetEntry: Sendable, Codable, Hashable, Identifiable {
    public var id: String { "\(project):\(peerId)" }
    public let peerId: String
    public let peerLabel: String
    public let project: String
    public let spentPromptTokens: UInt64
    public let spentOutputTokens: UInt64
    public let spentTotalTokens: UInt64
    public let reportedAtMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case peerId = "peer_id"
        case peerLabel = "peer_label"
        case project
        case spentPromptTokens = "spent_prompt_tokens"
        case spentOutputTokens = "spent_output_tokens"
        case spentTotalTokens = "spent_total_tokens"
        case reportedAtMs = "reported_at_ms"
    }
}

public struct ProjectBudgetSummary: Sendable, Codable, Hashable, Identifiable {
    public var id: String { project }
    public let project: String
    public let localSpentTotal: UInt64
    public let aggregateSpentTotal: UInt64
    public let perNode: [NodeBudgetEntry]

    enum CodingKeys: String, CodingKey {
        case project
        case localSpentTotal = "local_spent_total"
        case aggregateSpentTotal = "aggregate_spent_total"
        case perNode = "per_node"
    }
}

public struct MeshBudgetSummaryResponse: Sendable, Codable, Hashable {
    public let budgets: [ProjectBudgetSummary]
}

public struct MeshNodeSummaryResponse: Sendable, Codable, Hashable {
    public let daemonInfo: DaemonInfo?
    public let projects: [ProjectRecord]
    public let swarms: [SwarmRoster]
    public let sessions: [SessionSummary]

    enum CodingKeys: String, CodingKey {
        case daemonInfo = "daemon_info"
        case projects, swarms, sessions
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.daemonInfo = try c.decodeIfPresent(DaemonInfo.self, forKey: .daemonInfo)
        self.projects = try c.decodeIfPresent([ProjectRecord].self, forKey: .projects) ?? []
        self.swarms = try c.decodeIfPresent([SwarmRoster].self, forKey: .swarms) ?? []
        self.sessions = try c.decodeIfPresent([SessionSummary].self, forKey: .sessions) ?? []
    }
}

public struct MeshGatewaySnapshot: Sendable, Codable, Hashable {
    public let localPeerId: String?
    public let nodes: [MeshGatewayNode]
    public let budgets: [ProjectBudgetSummary]?
    public let pendingApprovalsCount: Int?

    enum CodingKeys: String, CodingKey {
        case localPeerId = "local_peer_id"
        case nodes, budgets
        case pendingApprovalsCount = "pending_approvals_count"
    }

    public init(
        localPeerId: String? = nil,
        nodes: [MeshGatewayNode] = [],
        budgets: [ProjectBudgetSummary]? = nil,
        pendingApprovalsCount: Int? = nil
    ) {
        self.localPeerId = localPeerId
        self.nodes = nodes
        self.budgets = budgets
        self.pendingApprovalsCount = pendingApprovalsCount
    }
}
