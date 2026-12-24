import Foundation
import Testing
@testable import EpsilonShared

// MARK: - Deterministic Actor-Based Mock Transport

struct RecordedRpcCall: Sendable, Equatable {
    let method: String
    let params: JSONValue
}

struct RecordedSubscription: Sendable, Equatable {
    let scope: EventScope
    let afterSeq: UInt64?
}

actor MockTransport: EpsilonTransport {
    typealias Handler = @Sendable (JSONValue) async throws -> JSONValue

    private var handlers: [String: Handler] = [:]
    private var defaultError: (any Error)?
    private var connectError: (any Error)?
    private(set) var recordedCalls: [RecordedRpcCall] = []
    private(set) var recordedSubscriptions: [RecordedSubscription] = []
    private(set) var connectCount: Int = 0
    private(set) var disconnectCount: Int = 0

    private var eventContinuation: AsyncStream<EventEnvelope>.Continuation?
    private var stateContinuation: AsyncStream<ConnectionState>.Continuation?
    private var pendingEvents: [EventEnvelope] = []
    private var pendingStates: [ConnectionState] = []

    init() {}

    func setConnectError(_ error: (any Error)?) {
        connectError = error
    }

    func setHandler(for method: String, _ handler: @escaping Handler) {
        handlers[method] = handler
    }

    func setResponse<T: Encodable & Sendable>(for method: String, value: T) throws {
        let json = try JSONValue.from(value)
        handlers[method] = { _ in json }
    }

    func setJSON(for method: String, _ value: JSONValue) {
        handlers[method] = { _ in value }
    }

    func setFixture(for method: String, data: Data) throws {
        let json = try JSONDecoder().decode(JSONValue.self, from: data)
        handlers[method] = { _ in json }
    }

    func setError(for method: String, message: String, code: Int32 = -32000) {
        handlers[method] = { _ in
            throw RpcClientError.rpc(RpcErrorPayload(code: code, message: message))
        }
    }

    func clearRecordedCalls() {
        recordedCalls.removeAll()
        recordedSubscriptions.removeAll()
    }

    func pushEvent(_ envelope: EventEnvelope) {
        if let cont = eventContinuation {
            cont.yield(envelope)
        } else {
            pendingEvents.append(envelope)
        }
    }

    func pushConnectionState(_ state: ConnectionState) {
        if let cont = stateContinuation {
            cont.yield(state)
        } else {
            pendingStates.append(state)
        }
    }

    func connect() async throws {
        connectCount += 1
        if let connectError {
            pushConnectionState(.failed(connectError.localizedDescription))
            throw connectError
        }
        pushConnectionState(.connected(socketPath: "/tmp/mock-daemon.sock"))
    }

    func disconnect() async {
        disconnectCount += 1
        pushConnectionState(.disconnected)
        eventContinuation?.finish()
        eventContinuation = nil
        stateContinuation?.finish()
        stateContinuation = nil
    }

    func call(method: String, params: JSONValue, timeoutSeconds: Double) async throws -> JSONValue {
        recordedCalls.append(RecordedRpcCall(method: method, params: params))
        if let handler = handlers[method] {
            return try await handler(params)
        }
        if let defaultError {
            throw defaultError
        }
        throw RpcClientError.rpc(RpcErrorPayload(code: -32601, message: "Unhandled mock RPC method: \(method)"))
    }

    func subscribe(scope: EventScope, afterSeq: UInt64?) async throws -> JSONValue {
        recordedSubscriptions.append(RecordedSubscription(scope: scope, afterSeq: afterSeq))
        return .object(["subscribed": .bool(true)])
    }

    func eventStream() async -> AsyncStream<EventEnvelope> {
        let queued = pendingEvents
        pendingEvents.removeAll()
        return AsyncStream { continuation in
            self.eventContinuation = continuation
            for ev in queued {
                continuation.yield(ev)
            }
        }
    }

    func connectionStateStream() async -> AsyncStream<ConnectionState> {
        let queued = pendingStates
        pendingStates.removeAll()
        return AsyncStream { continuation in
            self.stateContinuation = continuation
            for st in queued {
                continuation.yield(st)
            }
        }
    }
}

private func loadGoldenFixture(_ name: String) throws -> Data {
    guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures") else {
        throw NSError(
            domain: "FixtureMissing",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "Missing fixture \(name).json"]
        )
    }
    return try Data(contentsOf: url)
}

@MainActor
private func waitUntil(
    timeoutSeconds: Double = 2.0,
    condition: () async -> Bool
) async -> Bool {
    let deadline = Date().addingTimeInterval(timeoutSeconds)
    while Date() < deadline {
        if await condition() {
            return true
        }
        await Task.yield()
        try? await Task.sleep(nanoseconds: 2_000_000)
    }
    return await condition()
}

// MARK: - 1. Golden Fixture Decoding Tests

@Suite("Models Golden Fixture Decoding Tests")
struct ModelsGoldenFixtureTests {
    @Test("All 15 live-captured golden fixtures decode cleanly with verified fields")
    func decodeAllGoldenFixtures() throws {
        let decoder = JSONDecoder()

        let daemonInfo = try decoder.decode(DaemonInfo.self, from: try loadGoldenFixture("daemon_info"))
        #expect(daemonInfo.daemonVersion == "0.1.0")
        #expect(daemonInfo.rpcProtocolVersion == 2)
        #expect(daemonInfo.modelConfigured == true)
        #expect((daemonInfo.capabilities ?? []).contains("mutating_rpc_v1"))

        let projectList = try decoder.decode(ProjectListResponse.self, from: try loadGoldenFixture("project_list"))
        #expect(projectList.projects.count == 3)
        #expect(projectList.projects.map(\.slug) == ["epsilon", "lovable", "org"])

        let nodeSummary = try decoder.decode(MeshNodeSummaryResponse.self, from: try loadGoldenFixture("mesh_node_summary"))
        #expect(nodeSummary.daemonInfo?.daemonVersion == "0.1.0")
        #expect(!nodeSummary.projects.isEmpty)

        let gateway = try decoder.decode(MeshGatewaySnapshot.self, from: try loadGoldenFixture("mesh_gateway_snapshot"))
        #expect(gateway.localPeerId == "94c6631af8c2349062d09911ae8c646656c1a5a17ac228c76d1ce70517661485")
        #expect(gateway.nodes.count == 3)
        let orcrist = gateway.nodes.first { $0.label == "orcrist" }
        #expect(orcrist?.online == true)
        #expect(orcrist?.isLocal == false)
        #expect(orcrist?.trustTier == "dev_server")

        let meshList = try decoder.decode(MeshListResponse.self, from: try loadGoldenFixture("mesh_list"))
        #expect(meshList.peers.count == 2)
        #expect(meshList.revokedCount == 0)

        let meshStatus = try decoder.decode(MeshStatusResponse.self, from: try loadGoldenFixture("mesh_status"))
        #expect(meshStatus.initialized == true)
        #expect(meshStatus.irohListening == true)
        #expect(meshStatus.peerId == gateway.localPeerId)

        let budgets = try decoder.decode(MeshBudgetSummaryResponse.self, from: try loadGoldenFixture("mesh_budget_summary"))
        #expect(budgets.budgets.count == 6)

        let inbox = try decoder.decode(InboxListResponse.self, from: try loadGoldenFixture("inbox_list"))
        #expect(inbox.localPeerId == gateway.localPeerId)
        #expect(inbox.projection?.counts.resolved == 8)
        #expect(inbox.projection?.items.count == 6)
        #expect(inbox.remoteNodes?.count == 2)
        #expect(inbox.projection?.items.first?.choices.count == 3)

        let swarmList = try decoder.decode(SwarmListResponse.self, from: try loadGoldenFixture("swarm_list"))
        #expect(!swarmList.swarms.isEmpty)

        let swarmStatus = try decoder.decode(SwarmStatusResponse.self, from: try loadGoldenFixture("swarm_status"))
        #expect(swarmStatus.roster.swarmId == "macos-app-build")
        #expect(swarmStatus.swarm.swarmId == "macos-app-build")
        #expect(swarmStatus.roster.members["coordinator"]?.state == "working")

        let boardTail = try decoder.decode(BoardTailResponse.self, from: try loadGoldenFixture("board_tail"))
        #expect(boardTail.swarmId == "macos-app-build")
        #expect(!boardTail.messages.isEmpty)

        let boardList = try decoder.decode(BoardListResponse.self, from: try loadGoldenFixture("board_list"))
        #expect(boardList.swarmId == "macos-app-build")
        #expect(!boardList.resolvedMessages.isEmpty)

        let userAgentStatus = try decoder.decode(UserAgentStatusResponse.self, from: try loadGoldenFixture("user_agent_status"))
        #expect(userAgentStatus.initialized == true)
        #expect(userAgentStatus.userAgent?.sessionId == "ua-sess-6ff2d3a5f3078811")

        let sessionList = try decoder.decode(SessionListResponse.self, from: try loadGoldenFixture("session_list"))
        #expect(sessionList.sessions.count == 3)

        let sessionOpen = try decoder.decode(SessionOpenResponse.self, from: try loadGoldenFixture("session_open"))
        #expect(sessionOpen.session?.sessionId == "sess-1371cffba92c954f")
        #expect(sessionOpen.displayEntries.count == 6)
    }
}

// MARK: - 2. isPeerWritable Matrix Tests

@Suite("Store Writability Matrix Tests")
struct StorePeerWritabilityTests {
    @MainActor
    @Test("isPeerWritable matches canonical rules across local, trust tiers, health states, and revocation")
    func peerWritabilityMatrix() {
        let store = EpsilonStore(transport: MockTransport())
        store.localPeerId = "peer-local-mac"

        store.meshNodes = [
            MeshGatewayNode(
                peerId: "peer-local-mac",
                label: "mac",
                isLocal: true,
                online: true,
                healthState: "online",
                trustTier: "owner_device"
            ),
            MeshGatewayNode(
                peerId: "peer-local-flag-only",
                label: "local-alias",
                isLocal: true,
                online: true,
                healthState: "online",
                trustTier: "owner_device"
            ),
            MeshGatewayNode(
                peerId: "peer-orcrist",
                label: "orcrist",
                isLocal: false,
                online: true,
                healthState: "online",
                trustTier: "dev_server"
            ),
            MeshGatewayNode(
                peerId: "peer-ipad",
                label: "ipad",
                isLocal: false,
                online: true,
                healthState: "online",
                trustTier: "owner_device"
            ),
            MeshGatewayNode(
                peerId: "peer-offline",
                label: "lovable-dev",
                isLocal: false,
                online: false,
                healthState: "offline",
                trustTier: "dev_server"
            ),
            MeshGatewayNode(
                peerId: "peer-revoked",
                label: "revoked-box",
                isLocal: false,
                online: true,
                healthState: "online",
                trustTier: "dev_server"
            ),
            MeshGatewayNode(
                peerId: "peer-ephemeral",
                label: "ci-vm",
                isLocal: false,
                online: true,
                healthState: "online",
                trustTier: "ephemeral_vm"
            ),
            MeshGatewayNode(
                peerId: "peer-auth-denied",
                label: "denied-box",
                isLocal: false,
                online: true,
                healthState: "auth_denied",
                trustTier: "dev_server"
            ),
            MeshGatewayNode(
                peerId: "peer-version-skew",
                label: "old-box",
                isLocal: false,
                online: true,
                healthState: "version_skew",
                trustTier: "dev_server"
            ),
        ]

        store.meshPeers = [
            MeshPeerRecord(peerId: "peer-orcrist", label: "orcrist", trustTier: "dev_server", revoked: false),
            MeshPeerRecord(peerId: "peer-revoked", label: "revoked-box", trustTier: "dev_server", revoked: true),
        ]

        // Local forms -> writable
        #expect(store.isPeerWritable("") == true)
        #expect(store.isPeerWritable("local") == true)
        #expect(store.isPeerWritable("peer-local-mac") == true)
        #expect(store.isPeerWritable("peer-local-flag-only") == true)

        // Online dev_server & owner_device -> writable
        #expect(store.isPeerWritable("peer-orcrist") == true)
        #expect(store.isPeerWritable("peer-ipad") == true)

        // Blocked cases -> read-only
        #expect(store.isPeerWritable("peer-offline") == false)
        #expect(store.isPeerWritable("peer-revoked") == false)
        #expect(store.isPeerWritable("peer-ephemeral") == false)
        #expect(store.isPeerWritable("peer-auth-denied") == false)
        #expect(store.isPeerWritable("peer-version-skew") == false)
        #expect(store.isPeerWritable("peer-unknown-404") == false)
    }
}

// MARK: - 3. AgentTreeNode Tests (Bug #12: Peer-Scoped IDs + Rust Row Order Preservation)

@Suite("Models AgentTreeNode Tests")
struct ModelsAgentTreeNodeTests {
    @Test("Assembles Depth 0 -> Depth 1 -> Depth 2 hierarchy preserving Rust row order and peer-scoped IDs")
    func depthHierarchyRustOrderAndPeerScopedIds() {
        let rows: [SwarmTreeRowDTO] = [
            SwarmTreeRowDTO(name: "coordinator", sessionId: "s0", state: "waiting", model: nil, workspaceMode: nil, branch: nil, parent: nil, spawnedBy: nil, hostPeer: nil, depth: 0, prefix: "", isSelected: false),
            SwarmTreeRowDTO(name: "dir-alpha", sessionId: "s1", state: "stopped", model: nil, workspaceMode: nil, branch: nil, parent: "coordinator", spawnedBy: nil, hostPeer: nil, depth: 1, prefix: "├─ ", isSelected: false),
            SwarmTreeRowDTO(name: "eng-active-child", sessionId: "s2", state: "working", model: nil, workspaceMode: nil, branch: nil, parent: nil, spawnedBy: "dir-alpha", hostPeer: nil, depth: 2, prefix: "│  └─ ", isSelected: false),
            SwarmTreeRowDTO(name: "dir-beta", sessionId: "s3", state: "working", model: nil, workspaceMode: nil, branch: nil, parent: "coordinator", spawnedBy: nil, hostPeer: nil, depth: 1, prefix: "└─ ", isSelected: false),
        ]

        let localRoots = AgentTreeNode.fromRustRows(
            swarmId: "shared-swarm",
            peerId: "peer-local",
            nodeLabel: "mac",
            rows: rows
        )
        let remoteRoots = AgentTreeNode.fromRustRows(
            swarmId: "shared-swarm",
            peerId: "peer-remote",
            nodeLabel: "orcrist",
            rows: rows
        )

        #expect(localRoots.count == 1)
        let root = localRoots[0]
        #expect(root.member.name == "coordinator")
        #expect(root.effectiveDepth == 0)
        #expect(root.subtreeCount == 4)
        // Exact Rust row order preserved (no Swift re-sorting!)
        #expect(root.children.map(\.member.name) == ["dir-alpha", "dir-beta"])
        #expect(root.children[0].hasActiveDescendant == true)
        #expect(root.children[0].children[0].member.name == "eng-active-child")
        #expect(root.children[0].children[0].effectiveDepth == 2)

        // Bug #12: peerId included in node identity so cross-node swarms never collide
        #expect(localRoots[0].id == "peer-local:shared-swarm:coordinator")
        #expect(remoteRoots[0].id == "peer-remote:shared-swarm:coordinator")
        #expect(localRoots[0].id != remoteRoots[0].id)
    }

    @Test("Cycle resilience prevents infinite recursion and preserves every member")
    func cycleResiliencePreservesAllNodes() {
        let rows: [SwarmTreeRowDTO] = [
            SwarmTreeRowDTO(name: "alpha", sessionId: "sa", state: "working", model: nil, workspaceMode: nil, branch: nil, parent: "beta", spawnedBy: nil, hostPeer: nil, depth: 0, prefix: "", isSelected: false),
            SwarmTreeRowDTO(name: "beta", sessionId: "sb", state: "waiting", model: nil, workspaceMode: nil, branch: nil, parent: "alpha", spawnedBy: nil, hostPeer: nil, depth: 1, prefix: "", isSelected: false),
            SwarmTreeRowDTO(name: "x", sessionId: "sx", state: "stopped", model: nil, workspaceMode: nil, branch: nil, parent: "z", spawnedBy: nil, hostPeer: nil, depth: 0, prefix: "", isSelected: false),
            SwarmTreeRowDTO(name: "y", sessionId: "sy", state: "stopped", model: nil, workspaceMode: nil, branch: nil, parent: "x", spawnedBy: nil, hostPeer: nil, depth: 1, prefix: "", isSelected: false),
            SwarmTreeRowDTO(name: "z", sessionId: "sz", state: "stopped", model: nil, workspaceMode: nil, branch: nil, parent: "y", spawnedBy: nil, hostPeer: nil, depth: 2, prefix: "", isSelected: false),
        ]

        let roots = AgentTreeNode.fromRustRows(swarmId: "cycle-swarm", peerId: "local", nodeLabel: "mac", rows: rows)
        let allNames = Set(roots.flatMap { $0.flattened().map(\.member.name) })
        #expect(allNames == Set(["alpha", "beta", "x", "y", "z"]))
        #expect(roots.reduce(0) { $0 + $1.subtreeCount } == 5)
    }
}

// MARK: - 4. Attention Inbox Store Tests

@Suite("EpsilonStore Attention Inbox Tests")
struct StoreInboxTests {
    @MainActor
    @Test("Preserves daemon/Rust L0 inbox ordering verbatim (Bug #3) and urgent arrival notification semantics")
    func canonicalOrderPreservationAndUrgentNotifications() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)

        // Pre-ordered by daemon L0 `cmp_inbox_projection_items`:
        // soonest-expiring approval first, oldest question first, alert, then resolved.
        let initialItems = [
            InboxProjectionItem(id: "app-expiring-soon", tier: .needsApproval, title: "Expiring Soon", createdAtMs: 100, updatedAtMs: 200, expiresAtMs: 5000),
            InboxProjectionItem(id: "app-expiring-later", tier: .needsApproval, title: "Expiring Later", createdAtMs: 300, updatedAtMs: 900, expiresAtMs: 9000),
            InboxProjectionItem(id: "q-old", tier: .questions, title: "Old Q", createdAtMs: 100, updatedAtMs: 200),
            InboxProjectionItem(id: "alert-1", tier: .alertsAndUpdates, title: "Alert", createdAtMs: 200, updatedAtMs: 200),
            InboxProjectionItem(id: "res-1", tier: .resolved, title: "Done", createdAtMs: 500, updatedAtMs: 900),
        ]

        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(
                localPeerId: "peer-local",
                projection: InboxProjectionSnapshot(items: initialItems, counts: InboxTierCounts.compute(from: initialItems))
            )
        )

        var notifiedBatches: [[String]] = []
        store.onNewUrgentInboxItems = { items in
            notifiedBatches.append(items.map(\.id))
        }

        // 1. Initial load: exact L0 order preserved (NO Swift newest-first clobbering!), NO urgent notification fired
        await store.refreshInbox()
        #expect(store.inboxItems.map(\.id) == ["app-expiring-soon", "app-expiring-later", "q-old", "alert-1", "res-1"])
        #expect(notifiedBatches.isEmpty)
        #expect(store.localPeerId == "peer-local")

        // 2. Subsequent refresh with same urgent items + 1 non-urgent alert -> STILL no notification
        let secondItems = initialItems + [
            InboxProjectionItem(id: "alert-2", tier: .alertsAndUpdates, title: "Info", createdAtMs: 999, updatedAtMs: 999),
        ]
        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(
                localPeerId: "peer-local",
                projection: InboxProjectionSnapshot(items: secondItems, counts: InboxTierCounts.compute(from: secondItems))
            )
        )
        await store.refreshInbox()
        #expect(notifiedBatches.isEmpty)

        // 3. Subsequent refresh with 1 new approval + 1 new question -> fires ONCE with those 2 IDs
        let thirdItems = secondItems + [
            InboxProjectionItem(id: "app-fresh", tier: .needsApproval, title: "Fresh Approval", createdAtMs: 1000, updatedAtMs: 1000),
            InboxProjectionItem(id: "q-fresh", tier: .questions, title: "Fresh Q", createdAtMs: 1001, updatedAtMs: 1001),
        ]
        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(
                localPeerId: "peer-local",
                projection: InboxProjectionSnapshot(items: thirdItems, counts: InboxTierCounts.compute(from: thirdItems))
            )
        )
        await store.refreshInbox()
        #expect(notifiedBatches.count == 1)
        #expect(notifiedBatches[0] == ["app-fresh", "q-fresh"])

        // 4. Another refresh with same IDs -> does NOT fire twice
        await store.refreshInbox()
        #expect(notifiedBatches.count == 1)
    }

    @MainActor
    @Test("Remote vs local inbox actions include or omit peer_id and track busy/error state")
    func remoteAndLocalInboxRouting() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localPeerId = "peer-local"
        store.meshNodes = [
            MeshGatewayNode(peerId: "peer-local", label: "mac", isLocal: true, online: true, trustTier: "owner_device"),
            MeshGatewayNode(peerId: "peer-orcrist", label: "orcrist", isLocal: false, online: true, trustTier: "dev_server"),
        ]

        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(projection: InboxProjectionSnapshot(items: [], counts: .empty))
        )
        await mock.setJSON(for: "inbox.approve", .object(["ok": .bool(true)]))
        await mock.setJSON(for: "inbox.deny", .object(["ok": .bool(true)]))
        await mock.setJSON(for: "inbox.respond", .object(["ok": .bool(true)]))
        await mock.setJSON(for: "inbox.triage", .object(["ok": .bool(true)]))

        let remoteApproval = InboxProjectionItem(
            id: "approval:remote:1",
            approvalId: "appr-remote-1",
            tier: .needsApproval,
            peerId: "peer-orcrist",
            nodeLabel: "orcrist",
            title: "Run cargo test"
        )
        let localApproval = InboxProjectionItem(
            id: "approval:local:1",
            approvalId: "appr-local-1",
            tier: .needsApproval,
            peerId: "peer-local",
            nodeLabel: "mac",
            title: "Local approval"
        )
        let remoteQuestion = InboxProjectionItem(
            id: "card:sw-1:op-q1",
            cardId: "op-q1",
            tier: .questions,
            swarmId: "sw-1",
            peerId: "peer-orcrist",
            nodeLabel: "orcrist",
            title: "Pick strategy"
        )

        // Approve remote (forSwarm: true)
        await store.approveInbox(item: remoteApproval, forSwarm: true)
        let calls1 = await mock.recordedCalls
        let approveRemoteCall = try #require(calls1.first { $0.method == "inbox.approve" })
        #expect(approveRemoteCall.params["approval_id"] == .string("appr-remote-1"))
        #expect(approveRemoteCall.params["mode"] == .string("swarm"))
        #expect(approveRemoteCall.params["peer_id"] == .string("peer-orcrist"))
        #expect(store.inboxBusyCardIds.isEmpty)

        // Approve local (forSwarm: false) -> peer_id omitted
        await mock.clearRecordedCalls()
        await store.approveInbox(item: localApproval, forSwarm: false)
        let calls2 = await mock.recordedCalls
        let approveLocalCall = try #require(calls2.first { $0.method == "inbox.approve" })
        #expect(approveLocalCall.params["mode"] == .string("once"))
        #expect(approveLocalCall.params["peer_id"] == nil)

        // Deny remote with reason
        await mock.clearRecordedCalls()
        await store.denyInbox(item: remoteApproval, reason: "Too risky")
        let denyCall = try #require(await mock.recordedCalls.first { $0.method == "inbox.deny" })
        #expect(denyCall.params["approval_id"] == .string("appr-remote-1"))
        #expect(denyCall.params["reason"] == .string("Too risky"))
        #expect(denyCall.params["peer_id"] == .string("peer-orcrist"))

        // Respond card remote with choice and text
        await mock.clearRecordedCalls()
        await store.respondCard(item: remoteQuestion, choice: "investigate", text: "  Check logs too  ")
        let respondCall = try #require(await mock.recordedCalls.first { $0.method == "inbox.respond" })
        #expect(respondCall.params["card_id"] == .string("op-q1"))
        #expect(respondCall.params["from"] == .string("user"))
        #expect(respondCall.params["swarm_id"] == .string("sw-1"))
        #expect(respondCall.params["peer_id"] == .string("peer-orcrist"))
        #expect(respondCall.params["selected_choice"] == .string("investigate"))
        #expect(respondCall.params["answer"] == .string("Check logs too"))
        #expect(respondCall.params["body"] == .string("Check logs too"))

        // Snooze & unsnooze remote
        await mock.clearRecordedCalls()
        await store.snoozeInbox(item: remoteQuestion, preset: .oneHour)
        let snoozeCall = try #require(await mock.recordedCalls.first { $0.method == "inbox.triage" })
        #expect(snoozeCall.params["card_id"] == .string("op-q1"))
        #expect(snoozeCall.params["snoozed_until_ms"]?.uint64Value != nil)
        #expect(snoozeCall.params["wake_on_activity"] == .bool(true))
        #expect(snoozeCall.params["actor"] == .string("user"))
        #expect(snoozeCall.params["peer_id"] == .string("peer-orcrist"))

        await mock.clearRecordedCalls()
        await store.unsnoozeInbox(item: remoteQuestion)
        let unsnoozeCall = try #require(await mock.recordedCalls.first { $0.method == "inbox.triage" })
        #expect(unsnoozeCall.params["snoozed_until_ms"] == .null)
        #expect(unsnoozeCall.params["peer_id"] == .string("peer-orcrist"))

        // Error path populates inboxCardErrors and clears inboxBusyCardIds
        await mock.setError(for: "inbox.approve", message: "peer unreachable")
        await store.approveInbox(item: remoteApproval, forSwarm: false)
        #expect(!store.inboxBusyCardIds.contains("appr-remote-1"))
        #expect(store.inboxCardErrors["appr-remote-1"]?.contains("peer unreachable") == true)
    }

    @MainActor
    @Test("discussWithChiefOfStaff initializes Chief of Staff, opens session, and prefills editable composerDraft WITHOUT auto-sending (Bug #13)")
    func discussWithChiefOfStaffPrefillsComposerWithoutAutoSending() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localPeerId = "peer-local"
        store.localProjects = [
            ProjectRecord(
                slug: "hyperrepo",
                title: "Hyperrepo",
                repoPath: "/code/hyperrepo",
                canonicalGitRemote: nil,
                defaultModel: nil,
                reflectionPolicy: nil,
                skillsPaths: nil,
                mcpConfigPath: nil,
                createdAtMs: nil,
                updatedAtMs: nil
            ),
        ]

        try await mock.setResponse(
            for: "user_agent.status",
            value: UserAgentStatusResponse(initialized: false, userAgent: nil)
        )
        let uaRecord = try JSONDecoder().decode(
            UserAgentStatusResponse.self,
            from: try loadGoldenFixture("user_agent_status")
        ).userAgent!
        try await mock.setResponse(
            for: "user_agent.init",
            value: UserAgentInitResponse(userAgent: uaRecord)
        )
        try await mock.setResponse(
            for: "session.open",
            value: SessionOpenResponse(
                session: SessionSummary(sessionId: uaRecord.sessionId, title: "Chief of Staff", state: "idle"),
                entries: []
            )
        )
        await mock.setJSON(for: "session.prompt", .object(["accepted": .bool(true)]))

        let item = InboxProjectionItem(
            id: "card:hyperrepo:op-42",
            cardId: "op-42",
            tier: .questions,
            swarmId: "hyperrepo",
            projectSlug: "hyperrepo",
            peerId: "peer-orcrist",
            nodeLabel: "orcrist",
            title: "Should we merge PR #42?",
            summary: "All tests green except flaky benchmark."
        )

        await store.discussWithChiefOfStaff(item: item)

        #expect(store.selection == .chiefOfStaff)
        #expect(store.userAgent?.sessionId == uaRecord.sessionId)
        #expect(store.activeSessionId == uaRecord.sessionId)

        // Bug #13: MUST NOT auto-send `session.prompt` without user confirmation!
        let calls = await mock.recordedCalls
        #expect(calls.map(\.method) == ["user_agent.status", "user_agent.init", "session.open"])
        let initCall = calls[1]
        #expect(initCall.params["server_id"] == .string("local"))

        // Editable `composerDraft` is prefilled with full discussion context
        #expect(store.composerDraft.contains("Should we merge PR #42?"))
        #expect(store.composerDraft.contains("op-42"))
        #expect(store.composerDraft.contains("orcrist"))
        #expect(store.composerDraft.contains("hyperrepo"))
        #expect(store.composerDraft.contains("All tests green except flaky benchmark."))
    }

    @MainActor
    @Test("discussWithChiefOfStaff fails closed and never prompts a previously open worker session when openChiefOfStaff fails")
    func discussWithChiefOfStaffFailsClosedOnError() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localPeerId = "peer-local"

        // Pre-existing active unrelated worker session
        store.activeSessionPeerId = "local"
        store.activeSessionId = "sess-unrelated-worker"
        await mock.setJSON(for: "session.prompt", .object(["accepted": .bool(true)]))

        let item = InboxProjectionItem(
            id: "card:sw-1:op-99",
            cardId: "op-99",
            tier: .questions,
            title: "Sensitive question",
            summary: "Must not leak to worker session"
        )

        // Case 1: user_agent.status fails
        await mock.setError(for: "user_agent.status", message: "user agent daemon unavailable")
        await store.discussWithChiefOfStaff(item: item)
        #expect(store.sessionError?.contains("user agent daemon unavailable") == true)
        #expect(store.activeSessionId == "sess-unrelated-worker")
        #expect(await mock.recordedCalls.map(\.method) == ["user_agent.status"])

        // Case 2: user_agent.status returns uninitialized, and user_agent.init fails
        await mock.clearRecordedCalls()
        try await mock.setResponse(
            for: "user_agent.status",
            value: UserAgentStatusResponse(initialized: false, userAgent: nil)
        )
        await mock.setError(for: "user_agent.init", message: "init failed")
        await store.discussWithChiefOfStaff(item: item)
        #expect(store.sessionError?.contains("init failed") == true)
        #expect(store.activeSessionId == "sess-unrelated-worker")
        #expect(await mock.recordedCalls.map(\.method) == ["user_agent.status", "user_agent.init"])
    }
}

// MARK: - 5. Remote Swarm & Board via mesh.gateway.proxy Tests

@Suite("Store Remote Swarm & Board Proxy Tests")
struct StoreRemoteSwarmProxyTests {
    @MainActor
    @Test("openSwarm on remote peer uses mesh.gateway.proxy and falls back from board.list to board.tail")
    func remoteSwarmProxyAndBoardFallback() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localPeerId = "peer-local"
        store.meshNodes = [
            MeshGatewayNode(peerId: "peer-local", label: "mac", isLocal: true, online: true, trustTier: "owner_device"),
            MeshGatewayNode(peerId: "peer-orcrist", label: "orcrist", isLocal: false, online: true, trustTier: "dev_server"),
        ]

        let roster = SwarmRoster(
            swarmId: "remote-sw",
            title: "Remote Swarm",
            members: [
                "lead": SwarmMember(name: "lead", sessionId: "sess-lead", state: "working", depth: 0),
            ]
        )
        let statusJSON = try JSONValue.from(SwarmStatusResponse(roster: roster, lastBoardSeq: 2))
        let tailJSON = try JSONValue.from(
            BoardTailResponse(
                swarmId: "remote-sw",
                lastSeq: 2,
                messages: [
                    BoardMessage(seq: 2, swarmId: "remote-sw", from: "lead", body: "Second", tsMs: 200),
                    BoardMessage(seq: 1, swarmId: "remote-sw", from: "user", body: "First", tsMs: 100),
                ]
            )
        )

        await mock.setHandler(for: "mesh.gateway.proxy") { params in
            let innerMethod = params["method"]?.stringValue ?? ""
            switch innerMethod {
            case "swarm.status":
                return .object(["peer_id": .string("peer-orcrist"), "method": .string(innerMethod), "result": statusJSON])
            case "board.list":
                throw RpcClientError.rpc(RpcErrorPayload(code: -32601, message: "board.list not supported on v1"))
            case "board.tail":
                return .object(["peer_id": .string("peer-orcrist"), "method": .string(innerMethod), "result": tailJSON])
            case "board.post":
                return .object(["peer_id": .string("peer-orcrist"), "method": .string(innerMethod), "result": .object(["seq": .uint(3)])])
            default:
                throw RpcClientError.rpc(RpcErrorPayload(code: -32601, message: "Unexpected proxy method \(innerMethod)"))
            }
        }

        await store.openSwarm(peerId: "peer-orcrist", swarmId: "remote-sw")

        #expect(store.activeSwarmRoster?.swarmId == "remote-sw")
        #expect(store.boardMessages.map(\.seq) == [1, 2])
        #expect(store.boardError == nil)

        // Remote peer does not subscribe on local event bus
        let subs = await mock.recordedSubscriptions
        #expect(subs.isEmpty)

        let proxiedMethods = await mock.recordedCalls.compactMap { call -> String? in
            guard call.method == "mesh.gateway.proxy" else { return nil }
            return call.params["method"]?.stringValue
        }
        #expect(proxiedMethods.contains("swarm.status"))
        #expect(proxiedMethods.contains("board.list"))
        #expect(proxiedMethods.contains("board.tail"))

        // postBoardMessage on writable remote peer goes through mesh.gateway.proxy
        await mock.clearRecordedCalls()
        await store.postBoardMessage(body: "  Ship it!  ", to: ["lead"], urgent: true)
        #expect(store.isPostingBoard == false)
        #expect(store.boardError == nil)

        let postCalls = await mock.recordedCalls.filter {
            $0.method == "mesh.gateway.proxy" && $0.params["method"] == .string("board.post")
        }
        #expect(postCalls.count == 1)
        let innerParams = try #require(postCalls.first?.params["params"])
        #expect(innerParams["swarm_id"] == .string("remote-sw"))
        #expect(innerParams["from"] == .string("user"))
        #expect(innerParams["body"] == .string("Ship it!"))
        #expect(innerParams["urgent"] == .bool(true))
        #expect(innerParams["to"] == .array([.string("lead")]))
    }

    @MainActor
    @Test("postBoardMessage and sendPrompt are blocked on offline/ephemeral/read-only peers with zero RPCs")
    func readOnlyPeerBlocksMutations() async {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localPeerId = "peer-local"
        store.meshNodes = [
            MeshGatewayNode(peerId: "peer-ephemeral", label: "ci-vm", isLocal: false, online: true, trustTier: "ephemeral_vm"),
            MeshGatewayNode(peerId: "peer-offline", label: "offline-box", isLocal: false, online: false, trustTier: "dev_server"),
        ]

        // Blocked board post on ephemeral_vm
        store.activeSwarmPeerId = "peer-ephemeral"
        store.activeSwarmId = "sw-ci"
        await store.postBoardMessage(body: "Hello CI")
        #expect(store.boardError != nil)
        #expect(await mock.recordedCalls.isEmpty)

        // Blocked board post on offline dev_server
        store.boardError = nil
        store.activeSwarmPeerId = "peer-offline"
        await store.postBoardMessage(body: "Hello offline")
        #expect(store.boardError != nil)
        #expect(await mock.recordedCalls.isEmpty)

        // Blocked session prompt & cancel on ephemeral_vm
        store.activeSessionPeerId = "peer-ephemeral"
        store.activeSessionId = "sess-ci"
        await store.sendPrompt(text: "Do something")
        #expect(store.sessionError != nil)
        #expect(await mock.recordedCalls.isEmpty)

        store.sessionError = nil
        await store.interruptActiveSession()
        #expect(store.sessionError != nil)
        #expect(await mock.recordedCalls.isEmpty)
    }
}

// MARK: - 6. Live Streaming Event Handling Tests

@Suite("Store Live Streaming Event Handling Tests")
struct StoreLiveEventHandlingTests {
    @MainActor
    @Test("Handles turn lifecycle, thought/text deltas, capped bash chunks, entry dedup, turn error, board_posted, and member_state_changed")
    func fullLiveEventSequence() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.activeSessionPeerId = "local"
        store.activeSessionId = "sess-live"
        store.activeSessionSummary = SessionSummary(sessionId: "sess-live", title: "Live", state: "idle")

        let swarmRoster = SwarmRoster(
            swarmId: "sw-live",
            title: "Live Swarm",
            members: ["eng": SwarmMember(name: "eng", sessionId: "sess-live", state: "waiting", depth: 1)]
        )
        let remoteSameIdRoster = SwarmRoster(
            swarmId: "sw-live",
            title: "Remote Same-ID Swarm",
            members: ["eng": SwarmMember(name: "eng", sessionId: "sess-remote", state: "stopped", depth: 1)]
        )
        store.meshNodes = [
            MeshGatewayNode(peerId: "local", label: "mac", isLocal: true, online: true, trustTier: "owner_device", swarms: [swarmRoster]),
            MeshGatewayNode(peerId: "peer-orcrist", label: "orcrist", isLocal: false, online: true, trustTier: "dev_server", swarms: [remoteSameIdRoster]),
        ]
        store.activeSwarmPeerId = "local"
        store.activeSwarmId = "sw-live"
        store.activeSwarmRoster = swarmRoster

        // 1. turn_started
        await store.handleEvent(EventEnvelope(
            seq: 1,
            scope: .session("sess-live"),
            event: .object(["type": .string("turn_started"), "session_id": .string("sess-live")])
        ))
        #expect(store.isSessionStreaming == true)
        #expect(store.streamingAssistantText == "")
        #expect(store.streamingThoughtText == "")

        // 2. thought_delta + turn_text_delta
        await store.handleEvent(EventEnvelope(
            seq: 2,
            scope: .session("sess-live"),
            event: .object(["type": .string("thought_delta"), "session_id": .string("sess-live"), "delta": .string("Thinking...")])
        ))
        await store.handleEvent(EventEnvelope(
            seq: 3,
            scope: .session("sess-live"),
            event: .object(["type": .string("turn_text_delta"), "session_id": .string("sess-live"), "delta": .string("Hello ")])
        ))
        await store.handleEvent(EventEnvelope(
            seq: 4,
            scope: .session("sess-live"),
            event: .object(["type": .string("turn_text_delta"), "session_id": .string("sess-live"), "delta": .string("world!")])
        ))
        #expect(store.streamingThoughtText == "Thinking...")
        #expect(store.streamingAssistantText == "Hello world!")

        // 3. tool_started + bash_output_chunk
        await store.handleEvent(EventEnvelope(
            seq: 5,
            scope: .session("sess-live"),
            event: .object([
                "type": .string("tool_started"),
                "session_id": .string("sess-live"),
                "call": .object(["id": .string("call-1"), "tool": .string("bash")]),
            ])
        ))
        #expect(store.liveBashOutputs["call-1"] == "")

        await store.handleEvent(EventEnvelope(
            seq: 6,
            scope: .session("sess-live"),
            event: .object([
                "type": .string("bash_output_chunk"),
                "session_id": .string("sess-live"),
                "call_id": .string("call-1"),
                "channel": .string("stdout"),
                "chunk": .string("line 1\n"),
            ])
        ))
        await store.handleEvent(EventEnvelope(
            seq: 7,
            scope: .session("sess-live"),
            event: .object([
                "type": .string("bash_output_chunk"),
                "session_id": .string("sess-live"),
                "call_id": .string("call-1"),
                "channel": .string("stdout"),
                "chunk": .string("line 2\n"),
            ])
        ))
        #expect(store.liveBashOutputs["call-1"] == "line 1\nline 2\n")

        // Verify 128 KB cap on oversized bash output
        let bigChunk = String(repeating: "A", count: 140 * 1024)
        await store.handleEvent(EventEnvelope(
            seq: 8,
            scope: .session("sess-live"),
            event: .object([
                "type": .string("bash_output_chunk"),
                "session_id": .string("sess-live"),
                "call_id": .string("call-1"),
                "channel": .string("stdout"),
                "chunk": .string(bigChunk),
            ])
        ))
        #expect((store.liveBashOutputs["call-1"]?.utf8.count ?? 0) <= 128 * 1024)

        // 4. session_entry_appended + deduplication by entry.id
        let entry1 = SessionEntry(
            id: "ent-100",
            tsMs: 1000,
            kind: EntryKindPayload(type: "assistant_turn", parts: [AssistantPart(kind: "text", text: "Hello world!")])
        )
        let entry1JSON = try JSONValue.from(entry1)
        await store.handleEvent(EventEnvelope(
            seq: 9,
            scope: .session("sess-live"),
            event: .object(["type": .string("session_entry_appended"), "session_id": .string("sess-live"), "entry": entry1JSON])
        ))
        await store.handleEvent(EventEnvelope(
            seq: 10,
            scope: .session("sess-live"),
            event: .object(["type": .string("session_entry_appended"), "session_id": .string("sess-live"), "entry": entry1JSON])
        ))
        #expect(store.sessionEntries.count == 1)
        #expect(store.sessionEntries[0].id == "ent-100")

        // 5. turn_completed clears live buffers and does not issue extra reload when entry_id already present
        await store.handleEvent(EventEnvelope(
            seq: 11,
            scope: .session("sess-live"),
            event: .object(["type": .string("turn_completed"), "session_id": .string("sess-live"), "entry_id": .string("ent-100")])
        ))
        #expect(store.isSessionStreaming == false)
        #expect(store.streamingAssistantText == "")
        #expect(store.streamingThoughtText == "")
        #expect(store.liveBashOutputs.isEmpty)
        #expect(await mock.recordedCalls.isEmpty)

        // 6. turn_error sets sessionError and stops streaming
        await store.handleEvent(EventEnvelope(
            seq: 12,
            scope: .session("sess-live"),
            event: .object(["type": .string("turn_error"), "session_id": .string("sess-live"), "message": .string("Rate limit exceeded")])
        ))
        #expect(store.isSessionStreaming == false)
        #expect(store.sessionError == "Rate limit exceeded")

        // 7. session_state_changed updates streaming state & summary
        await store.handleEvent(EventEnvelope(
            seq: 13,
            scope: .session("sess-live"),
            event: .object(["type": .string("session_state_changed"), "session_id": .string("sess-live"), "state": .string("running_tool")])
        ))
        #expect(store.isSessionStreaming == true)
        #expect(store.activeSessionSummary?.state == "running_tool")

        await store.handleEvent(EventEnvelope(
            seq: 14,
            scope: .session("sess-live"),
            event: .object(["type": .string("session_state_changed"), "session_id": .string("sess-live"), "state": .string("idle")])
        ))
        #expect(store.isSessionStreaming == false)
        #expect(store.activeSessionSummary?.state == "idle")

        // 8. board_posted appends and deduplicates by seq
        let msg2 = BoardMessage(seq: 2, swarmId: "sw-live", from: "eng", body: "Msg 2", tsMs: 200)
        let msg1 = BoardMessage(seq: 1, swarmId: "sw-live", from: "user", body: "Msg 1", tsMs: 100)
        await store.handleEvent(EventEnvelope(
            seq: 15,
            scope: .swarm("sw-live"),
            event: .object(["type": .string("board_posted"), "message": try JSONValue.from(msg2)])
        ))
        await store.handleEvent(EventEnvelope(
            seq: 16,
            scope: .swarm("sw-live"),
            event: .object(["type": .string("board_posted"), "message": try JSONValue.from(msg1)])
        ))
        // Duplicate seq 2 should replace without duplicating
        await store.handleEvent(EventEnvelope(
            seq: 17,
            scope: .swarm("sw-live"),
            event: .object(["type": .string("board_posted"), "message": try JSONValue.from(msg2)])
        ))
        #expect(store.boardMessages.map(\.seq) == [1, 2])

        // 9. member_state_changed updates both activeSwarmRoster and meshNodes
        await store.handleEvent(EventEnvelope(
            seq: 18,
            scope: .swarm("sw-live"),
            event: .object([
                "type": .string("member_state_changed"),
                "swarm_id": .string("sw-live"),
                "member": .string("eng"),
                "state": .string("working"),
            ])
        ))
        #expect(store.activeSwarmRoster?.members["eng"]?.state == "working")
        #expect(store.meshNodes[0].swarms[0].members["eng"]?.state == "working")
        // Remote node sharing the same swarm_id must NOT be mutated by local daemon event
        #expect(store.meshNodes[1].swarms[0].members["eng"]?.state == "stopped")

        // Bug #7: local `board_posted` must NOT leak into a same-named remote swarm!
        store.activeSwarmPeerId = "peer-remote"
        store.activeSwarmId = "sw-1"
        store.boardMessages = []
        await store.handleEvent(EventEnvelope(
            seq: 20,
            scope: .swarm("sw-1"),
            event: .object([
                "type": .string("board_posted"),
                "message": .object([
                    "id": .string("msg-local-leak"),
                    "swarm_id": .string("sw-1"),
                    "seq": .uint(10),
                    "from": .string("coordinator"),
                    "body": .string("Local message must not leak into remote sw-1"),
                    "ts_ms": .uint(1000),
                ]),
            ])
        ))
        #expect(store.boardMessages.isEmpty)

        // Bug #9: duplicate sequence numbers (`seq <= prev`) must be dropped cleanly
        store.activeSessionPeerId = "local"
        store.activeSessionId = "sess-live"
        store.streamingAssistantText = ""
        await store.handleEvent(EventEnvelope(
            seq: 1,
            scope: .session("sess-live"),
            event: .object([
                "type": .string("turn_text_delta"),
                "session_id": .string("sess-live"),
                "delta": .string("DUPLICATE"),
            ])
        ))
        #expect(store.streamingAssistantText.isEmpty)
    }
}

// MARK: - 7. Lifecycle, Reconnect & refreshAll Partial Failure Isolation Tests

@Suite("Store Lifecycle & Partial Failure Isolation Tests")
struct StoreLifecycleAndRefreshTests {
    @MainActor
    @Test("refreshAll isolates partial RPC failures so remaining state populates cleanly")
    func refreshAllPartialFailureIsolation() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)

        try await mock.setFixture(for: "daemon.info", data: try loadGoldenFixture("daemon_info"))
        await mock.setError(for: "project.list", message: "project store locked")
        try await mock.setFixture(for: "user_agent.status", data: try loadGoldenFixture("user_agent_status"))
        try await mock.setFixture(for: "mesh.list", data: try loadGoldenFixture("mesh_list"))
        try await mock.setFixture(for: "mesh.status", data: try loadGoldenFixture("mesh_status"))
        try await mock.setFixture(for: "mesh.gateway.snapshot", data: try loadGoldenFixture("mesh_gateway_snapshot"))
        await mock.setError(for: "mesh.budget.summary", message: "budget summary unavailable")
        try await mock.setFixture(for: "inbox.list", data: try loadGoldenFixture("inbox_list"))

        await store.refreshAll(refreshRemote: true)

        #expect(store.isRefreshing == false)
        #expect(store.daemonInfo?.daemonVersion == "0.1.0")
        #expect(store.userAgent?.sessionId == "ua-sess-6ff2d3a5f3078811")
        #expect(store.meshPeers.count == 2)
        #expect(store.meshStatus?.initialized == true)
        #expect(store.meshNodes.count == 3)
        #expect(store.localPeerId == "94c6631af8c2349062d09911ae8c646656c1a5a17ac228c76d1ce70517661485")
        // Gateway snapshot budgets preserved even though mesh.budget.summary failed
        #expect(!store.budgets.isEmpty)
        #expect(store.inboxItems.count == 6)
        #expect(store.lastError != nil)

        // When failing endpoints recover, lastError clears cleanly
        try await mock.setFixture(for: "project.list", data: try loadGoldenFixture("project_list"))
        try await mock.setFixture(for: "mesh.budget.summary", data: try loadGoldenFixture("mesh_budget_summary"))
        await store.refreshAll(refreshRemote: false)
        #expect(store.localProjects.count == 3)
        #expect(store.budgets.count == 6)
        #expect(store.lastError == nil)
    }

    @MainActor
    @Test("start() is idempotent, stop() allows restart, and reconnect triggers refresh + resubscribe")
    func lifecycleIdempotencyAndReconnectRecovery() async throws {
        let mock = MockTransport()
        try await mock.setFixture(for: "daemon.info", data: try loadGoldenFixture("daemon_info"))
        try await mock.setFixture(for: "project.list", data: try loadGoldenFixture("project_list"))
        try await mock.setFixture(for: "user_agent.status", data: try loadGoldenFixture("user_agent_status"))
        try await mock.setFixture(for: "mesh.list", data: try loadGoldenFixture("mesh_list"))
        try await mock.setFixture(for: "mesh.status", data: try loadGoldenFixture("mesh_status"))
        try await mock.setFixture(for: "mesh.gateway.snapshot", data: try loadGoldenFixture("mesh_gateway_snapshot"))
        try await mock.setFixture(for: "mesh.budget.summary", data: try loadGoldenFixture("mesh_budget_summary"))
        try await mock.setFixture(for: "inbox.list", data: try loadGoldenFixture("inbox_list"))

        let store = EpsilonStore(transport: mock)

        await store.start()
        // Second start() must be a safe no-op
        await store.start()
        #expect(await mock.connectCount == 1)
        #expect(await mock.recordedSubscriptions.contains(where: { $0.scope == .global }))
        #expect(store.daemonInfo?.daemonVersion == "0.1.0")

        // Simulate active local session & swarm, then drop and reconnect
        store.activeSessionPeerId = "local"
        store.activeSessionId = "sess-active"
        store.activeSwarmPeerId = "local"
        store.activeSwarmId = "sw-active"
        await mock.clearRecordedCalls()

        await mock.pushConnectionState(.reconnecting(attempt: 1, nextRetryMs: 500, lastError: "EOF"))
        let sawReconnecting = await waitUntil {
            if case .reconnecting = store.connectionState { return true }
            return false
        }
        #expect(sawReconnecting)

        await mock.pushConnectionState(.connected(socketPath: "/tmp/mock-daemon.sock"))
        let recovered = await waitUntil {
            let scopes = await mock.recordedSubscriptions.map(\.scope)
            let calls = await mock.recordedCalls
            return scopes.contains(.global)
                && scopes.contains(.session("sess-active"))
                && scopes.contains(.swarm("sw-active"))
                && calls.contains(where: { $0.method == "daemon.info" })
        }
        #expect(recovered)

        // Verify live eventStream() push updates store state while started
        await mock.pushEvent(EventEnvelope(
            seq: 99,
            scope: .session("sess-active"),
            event: .object([
                "type": .string("turn_text_delta"),
                "session_id": .string("sess-active"),
                "delta": .string("streamed via eventStream"),
            ])
        ))
        let sawDelta = await waitUntil {
            store.streamingAssistantText == "streamed via eventStream"
        }
        #expect(sawDelta)

        // stop() disconnects, resets connectionState to .disconnected, and permits clean restart
        await store.stop()
        #expect(store.connectionState == .disconnected)
        #expect(await mock.disconnectCount == 1)
        await store.start()
        #expect(await mock.connectCount == 2)
        await store.stop()
        #expect(store.connectionState == .disconnected)
    }
}

@Suite("Store Project-First Sidebar Tree & Org-Tree Tests")
struct StoreSidebarAndOrgTreeTests {
    @MainActor
    @Test("effectiveSidebarTree groups swarms & sessions by project, folds idle projects, and responds to toggles & query")
    func projectFirstSidebarTreeGroupingAndToggles() async {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)

        let activeProject = ProjectRecord(
            slug: "epsilon",
            title: "Epsilon",
            repoPath: "/code/epsilon",
            canonicalGitRemote: nil,
            defaultModel: nil,
            reflectionPolicy: nil,
            skillsPaths: nil,
            mcpConfigPath: nil,
            createdAtMs: nil,
            updatedAtMs: nil
        )
        let idleProject = ProjectRecord(
            slug: "dormant",
            title: "Dormant Notes",
            repoPath: "/code/dormant",
            canonicalGitRemote: nil,
            defaultModel: nil,
            reflectionPolicy: nil,
            skillsPaths: nil,
            mcpConfigPath: nil,
            createdAtMs: nil,
            updatedAtMs: nil
        )
        store.localProjects = [activeProject, idleProject]

        let activeSwarm = SwarmRoster(
            swarmId: "sw-live",
            title: "UI Tree Craft",
            baseRepoPath: "/code/epsilon",
            project: "epsilon",
            members: [
                "coordinator": SwarmMember(
                    name: "coordinator",
                    sessionId: "sess-coord",
                    state: "working",
                    model: ModelConfig(model: "claude-sonnet-4"),
                    workspaceMode: "inherit",
                    branch: "main",
                    spawnedBy: nil,
                    parent: nil,
                    depth: 0,
                    hostPeer: nil
                ),
                "dir-a": SwarmMember(
                    name: "dir-a",
                    sessionId: "sess-dir-a",
                    state: "working",
                    model: ModelConfig(model: "claude-sonnet-4"),
                    workspaceMode: "worktree",
                    branch: "feat/tree",
                    spawnedBy: "coordinator",
                    parent: "coordinator",
                    depth: 1,
                    hostPeer: nil
                ),
                "eng-1": SwarmMember(
                    name: "eng-1",
                    sessionId: "sess-eng-1",
                    state: "waiting",
                    model: ModelConfig(model: "claude-sonnet-4"),
                    workspaceMode: "worktree",
                    branch: "feat/tree-ui",
                    spawnedBy: "dir-a",
                    parent: "dir-a",
                    depth: 2,
                    hostPeer: nil
                ),
                "eng-retired": SwarmMember(
                    name: "eng-retired",
                    sessionId: "sess-eng-ret",
                    state: "stopped",
                    model: ModelConfig(model: "claude-sonnet-4"),
                    workspaceMode: "worktree",
                    branch: "feat/old",
                    spawnedBy: "dir-a",
                    parent: "dir-a",
                    depth: 2,
                    hostPeer: nil
                ),
            ],
            createdAtMs: 1000
        )

        let completedSwarm = SwarmRoster(
            swarmId: "sw-done",
            title: "Completed Cleanup",
            baseRepoPath: "/code/epsilon",
            project: "epsilon",
            members: [
                "coordinator": SwarmMember(
                    name: "coordinator",
                    sessionId: "sess-old-coord",
                    state: "stopped",
                    model: nil,
                    workspaceMode: nil,
                    branch: nil,
                    spawnedBy: nil,
                    parent: nil,
                    depth: 0,
                    hostPeer: nil
                ),
            ],
            createdAtMs: 500
        )

        let localNode = MeshGatewayNode(
            peerId: "local-peer",
            label: "MacBook Pro",
            isLocal: true,
            online: true,
            healthState: "healthy",
            trustTier: "owner_device",
            projects: [activeProject, idleProject],
            swarms: [activeSwarm, completedSwarm],
            sessions: [
                SessionSummary(
                    sessionId: "sess-proj-thread",
                    projectKey: "epsilon",
                    workspacePath: "/code/epsilon",
                    title: "Design review",
                    agentName: nil,
                    swarmId: nil,
                    state: "idle",
                    model: nil,
                    entriesCount: 4,
                    headId: nil,
                    sessionPath: nil,
                    createdAtMs: 900
                ),
                SessionSummary(
                    sessionId: "sess-solo",
                    projectKey: nil,
                    workspacePath: "/tmp/scratch",
                    title: "Scratchpad",
                    agentName: nil,
                    swarmId: nil,
                    state: "idle",
                    model: nil,
                    entriesCount: 1,
                    headId: nil,
                    sessionPath: nil,
                    createdAtMs: 800
                ),
            ]
        )
        store.localPeerId = "local-peer"
        store.meshNodes = [localNode]

        let initial = store.effectiveSidebarTree
        #expect(initial.filterMode == .active)
        #expect(initial.activeProjects.count == 1)
        #expect(initial.activeProjects[0].slug == "epsilon")
        #expect(initial.activeProjects[0].activeSwarms.count == 1)
        #expect(initial.activeProjects[0].idleSwarms.count == 1)
        #expect(initial.activeProjects[0].sessions.count == 1)
        #expect(initial.activeProjects[0].collapsed == false)
        #expect(initial.activeProjects[0].showIdleSwarms == false)
        #expect(initial.idleProjectsCount == 1)
        #expect(initial.idleProjects[0].slug == "dormant")
        #expect(initial.idleProjects[0].collapsed == true)
        #expect(initial.showIdleProjects == false)
        #expect(initial.soloSessions.count == 1)

        // Verify tree topology rails without dangling continuations into hidden retired worker
        let liveNode = initial.activeProjects[0].activeSwarms[0]
        #expect(liveNode.hiddenRetiredCount == 1)
        #expect(liveNode.visibleRows.map(\.name) == ["coordinator", "dir-a", "eng-1"])
        #expect(liveNode.visibleRows[0].roleLabel == "Coordinator")
        #expect(liveNode.visibleRows[1].roleLabel == "Director")
        #expect(liveNode.visibleRows[2].roleLabel == "Worker")
        #expect(liveNode.visibleRows[2].ancestorContinuations == [false, false])
        #expect(liveNode.visibleRows[2].isLastSibling == true)

        // Toggle project collapse, idle projects drawer, idle swarms, retired workers, and tree node collapse
        store.toggleProjectGroup(slug: "epsilon")
        #expect(store.effectiveSidebarTree.activeProjects[0].collapsed == true)
        store.toggleProjectGroup(slug: "epsilon")
        #expect(store.effectiveSidebarTree.activeProjects[0].collapsed == false)

        store.toggleIdleProjects()
        #expect(store.effectiveSidebarTree.showIdleProjects == true)

        store.toggleProjectIdleSwarms(slug: "epsilon")
        #expect(store.effectiveSidebarTree.activeProjects[0].showIdleSwarms == true)

        store.toggleRetiredWorkers(swarmId: "sw-live", hostPeer: nil)
        let withRetired = store.effectiveSidebarTree.activeProjects[0].activeSwarms[0]
        #expect(withRetired.hiddenRetiredCount == 0)
        #expect(withRetired.visibleRows.map(\.name) == ["coordinator", "dir-a", "eng-1", "eng-retired"])
        #expect(withRetired.visibleRows[2].isLastSibling == false)
        #expect(withRetired.visibleRows[3].isLastSibling == true)

        // Collapse dir-a subtree via toggleSwarmTreeNode
        store.toggleSwarmTreeNode(swarmId: "sw-live", hostPeer: nil, memberName: "dir-a")
        let collapsedSubtree = store.effectiveSidebarTree.activeProjects[0].activeSwarms[0]
        #expect(collapsedSubtree.visibleRows.map(\.name) == ["coordinator", "dir-a"])
        #expect(collapsedSubtree.visibleRows[1].isCollapsed == true)
        #expect(collapsedSubtree.visibleRows[1].totalDescendantCount == 2)

        // Filter mode All vs Active + Query auto-expanding matching idle project
        store.setSidebarFilterMode(.all)
        #expect(store.effectiveSidebarTree.filterMode == .all)
        store.setSidebarFilterMode(.active)
        #expect(store.effectiveSidebarTree.filterMode == .active)

        store.setSidebarQuery("dormant")
        let searched = store.effectiveSidebarTree
        #expect(searched.activeProjects.isEmpty)
        #expect(searched.idleProjects.count == 1)
        #expect(searched.idleProjects[0].collapsed == false)
        #expect(searched.showIdleProjects == true)

        store.setSidebarQuery("")
        #expect(store.effectiveSidebarTree.activeProjects.count == 1)

        // Verify effectiveAgentsRoster exposes working/waiting/stopped counts & tree node collapse
        let roster = store.effectiveAgentsRoster(swarmId: "sw-live", peerId: "local-peer")
        #expect(roster != nil)
        #expect(roster?.workingCount == 2)
        #expect(roster?.waitingCount == 1)
        #expect(roster?.stoppedCount == 1)
        #expect(roster?.rows.map(\.name) == ["coordinator", "dir-a"])

        store.toggleSwarmTreeNode(swarmId: "sw-live", hostPeer: nil, memberName: "dir-a")
        store.toggleAgentsRetired()
        let expandedRoster = store.effectiveAgentsRoster(swarmId: "sw-live", peerId: "local-peer")
        #expect(expandedRoster?.rows.map(\.name) == ["coordinator", "dir-a", "eng-1", "eng-retired"])

        // Multi-node isolation: when local and remote swarms share identical `swarmId`,
        // `effectiveAgentsRoster` must strictly match `(hostPeer, swarmId)` and never bleed `activeSwarmRoster` across peers.
        let remoteSameIdSwarm = SwarmRoster(
            swarmId: "sw-live",
            title: "Remote UI Tree Craft",
            baseRepoPath: "/srv/epsilon",
            project: "epsilon",
            members: [
                "remote-coord": SwarmMember(
                    name: "remote-coord",
                    sessionId: "sess-rem-coord",
                    state: "working",
                    model: ModelConfig(model: "claude-sonnet-4"),
                    workspaceMode: "inherit",
                    branch: "main",
                    spawnedBy: nil,
                    parent: nil,
                    depth: 0,
                    hostPeer: "remote-peer-b"
                ),
            ],
            createdAtMs: 2000
        )
        let remoteNode = MeshGatewayNode(
            peerId: "remote-peer-b",
            label: "Studio Server",
            isLocal: false,
            online: true,
            healthState: "healthy",
            trustTier: "dev_server",
            projects: [],
            swarms: [remoteSameIdSwarm],
            sessions: []
        )
        store.meshNodes = [localNode, remoteNode]
        store.activeSwarmRoster = activeSwarm
        store.activeSwarmPeerId = "local-peer"
        let remoteRoster = store.effectiveAgentsRoster(swarmId: "sw-live", peerId: "remote-peer-b")
        #expect(remoteRoster?.swarmTitle == "Remote UI Tree Craft")
        #expect(remoteRoster?.rows.map(\.name) == ["remote-coord"])
    }

    @MainActor
    @Test("DaemonInfo round-trips gcloud ADC readiness fields and EpsilonStore marks configured Mac onboarding complete")
    func daemonInfoRoundTripAndGcloudAdcOnboardingComplete() async throws {
        let gcloudDaemonInfoJSON = """
        {
          "daemon_version": "0.1.0",
          "pid": 4242,
          "home_dir": "/Users/dev/.epsilon",
          "socket_path": "/Users/dev/.epsilon/daemon.sock",
          "default_model": { "model": "gemini-2.5-pro", "thinking_level": "medium" },
          "default_model_name": "gemini-2.5-pro",
          "default_provider": "vertex_adc",
          "active_turns": 1,
          "sessions_count": 12,
          "swarms_count": 3,
          "projects_count": 4,
          "tasks_count": 0,
          "running_tasks": 0,
          "schedules_count": 1,
          "latest_seq": 88,
          "model_configured": true,
          "providers": {
            "gemini": { "configured": false, "error": "GEMINI_API_KEY not set (using gcloud ADC)" },
            "openai": { "configured": false }
          },
          "env_file_path": "/Users/dev/.epsilon/.env",
          "env_file_loaded": false,
          "draining": false
        }
        """.data(using: .utf8)!

        let decoded = try JSONDecoder().decode(DaemonInfo.self, from: gcloudDaemonInfoJSON)
        #expect(decoded.modelConfigured == true)
        #expect(decoded.projectsCount == 4)
        #expect(decoded.sessionsCount == 12)
        #expect(decoded.swarmsCount == 3)
        #expect(decoded.defaultModelName == "gemini-2.5-pro")
        #expect(decoded.defaultProvider == "vertex_adc")
        #expect(decoded.providers?.gemini?.configured == false)
        #expect(decoded.providers?.gemini?.error == "GEMINI_API_KEY not set (using gcloud ADC)")
        #expect(decoded.providers?.openai?.configured == false)
        #expect(decoded.envFilePath == "/Users/dev/.epsilon/.env")
        #expect(decoded.envFileLoaded == false)

        // Verify `JSONValue.from(daemonInfo)` preserves EVERY onboarding readiness field without stripping!
        let roundTripped = try JSONValue.from(decoded)
        #expect(roundTripped["model_configured"]?.boolValue == true)
        #expect(roundTripped["projects_count"]?.uint64Value == 4)
        #expect(roundTripped["sessions_count"]?.uint64Value == 12)
        #expect(roundTripped["swarms_count"]?.uint64Value == 3)
        #expect(roundTripped["default_model_name"]?.stringValue == "gemini-2.5-pro")
        #expect(roundTripped["default_provider"]?.stringValue == "vertex_adc")
        #expect(roundTripped["providers"]?["gemini"]?["configured"]?.boolValue == false)
        #expect(roundTripped["providers"]?["openai"]?["configured"]?.boolValue == false)
        #expect(roundTripped["env_file_path"]?.stringValue == "/Users/dev/.epsilon/.env")
        #expect(roundTripped["env_file_loaded"]?.boolValue == false)

        // Feed full bootstrap through EpsilonStore and verify configured gcloud ADC Mac never sticks on Setup Guide.
        let mock = MockTransport()
        try await mock.setFixture(for: "daemon.info", data: gcloudDaemonInfoJSON)
        try await mock.setFixture(for: "project.list", data: try loadGoldenFixture("project_list"))
        try await mock.setFixture(for: "user_agent.status", data: try loadGoldenFixture("user_agent_status"))
        try await mock.setFixture(for: "mesh.list", data: try loadGoldenFixture("mesh_list"))
        try await mock.setFixture(for: "mesh.status", data: try loadGoldenFixture("mesh_status"))
        try await mock.setFixture(for: "mesh.gateway.snapshot", data: try loadGoldenFixture("mesh_gateway_snapshot"))
        try await mock.setFixture(for: "mesh.budget.summary", data: try loadGoldenFixture("mesh_budget_summary"))
        try await mock.setFixture(for: "inbox.list", data: try loadGoldenFixture("inbox_list"))

        let store = EpsilonStore(transport: mock)
        await store.start()
        defer { Task { await store.stop() } }

        #expect(store.daemonInfo?.modelConfigured == true)
        #expect(store.daemonInfo?.projectsCount == 4)
        #expect(store.daemonInfo?.sessionsCount == 12)
        #expect(store.daemonInfo?.swarmsCount == 3)
        #expect(store.daemonInfo?.providers?.gemini?.configured == false)
        #expect(store.localProjects.count == 3)

        // When the native Rust `UiModelFFIBridge` xcframework is linked, assert exact Rust L5 OnboardingView outcome.
        if let onboarding = store.onboardingView {
            #expect(onboarding.daemonConnected == true)
            #expect(onboarding.readiness.modelConfigured == true)
            #expect(onboarding.onboardingComplete == true)
            #expect(onboarding.visible == false)
        }
    }
}
