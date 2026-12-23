#if os(iOS)
import EpsilonShared
import Foundation
import Testing
@testable import EpsilonCompanion

@Suite("iOS Companion Slice A Regression Tests (IOS-01, IOS-02, IOS-11, IOS-12, IOS-15)")
@MainActor
struct SliceATests {

    // MARK: - Test Fixture Helpers

    private nonisolated static let peerA = "peer-a-111111111111111111111111111111111111111111111111111111111"
    private nonisolated static let peerB = "peer-b-222222222222222222222222222222222222222222222222222222222"
    private nonisolated static let ownerPeer = "owner-000000000000000000000000000000000000000000000000000000000"

    private static func makeTwoNodeSummary(
        peerA: String = SliceATests.peerA,
        peerB: String = SliceATests.peerB
    ) -> MeshIdentitySummary {
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let expiry = nowMs + 30 * 24 * 60 * 60 * 1000
        return MeshIdentitySummary(
            ownerPeerId: ownerPeer,
            ownerPublicKeyHex: ownerPeer,
            shortFingerprint: "owner000",
            certExpiresAtMs: expiry,
            peerCount: 2,
            rendezvousConfigured: true,
            rendezvousHost: "rendezvous.test",
            knownPeers: [
                MeshPeerSummary(
                    peerId: peerA,
                    shortFingerprint: "peera111",
                    label: "orcrist",
                    trustTier: "owner_node",
                    directAddrs: ["127.0.0.1:41001"],
                    relayUrl: "https://relay.test",
                    endpointEpochMs: nowMs,
                    certExpiresAtMs: expiry
                ),
                MeshPeerSummary(
                    peerId: peerB,
                    shortFingerprint: "peerb222",
                    label: "glamdring",
                    trustTier: "owner_node",
                    directAddrs: ["127.0.0.1:41002"],
                    relayUrl: "https://relay.test",
                    endpointEpochMs: nowMs,
                    certExpiresAtMs: expiry
                ),
            ]
        )
    }

    private static func decodeDTO<T: Decodable>(_ type: T.Type, from object: [String: JSONValue]) throws -> T {
        try JSONValue.object(object).decode(type)
    }

    private static func makeSidebarSwarmNode(
        swarmId: String,
        hostPeer: String?,
        title: String,
        project: String? = "epsilon",
        isActive: Bool = true,
        workingCount: Int = 1,
        activeMemberCount: Int = 1,
        totalMemberCount: Int = 2
    ) throws -> SidebarSwarmNodeDTO {
        var keyObj: [String: JSONValue] = ["swarm_id": .string(swarmId)]
        if let hostPeer {
            keyObj["host_peer"] = .string(hostPeer)
        }
        var obj: [String: JSONValue] = [
            "key": .object(keyObj),
            "swarm_id": .string(swarmId),
            "title": .string(title),
            "active_member_count": .int(Int64(activeMemberCount)),
            "total_member_count": .int(Int64(totalMemberCount)),
            "unread_mentions": .int(0),
            "collapsed": .bool(false),
            "show_retired_workers": .bool(false),
            "visible_rows": .array([]),
            "hidden_retired_count": .int(0),
            "working_count": .int(Int64(workingCount)),
            "waiting_count": .int(0),
            "retired_count": .int(0),
            "is_active": .bool(isActive),
            "board_seq": .uint(1),
        ]
        if let hostPeer {
            obj["host_peer"] = .string(hostPeer)
        }
        if let project {
            obj["project"] = .string(project)
        }
        return try decodeDTO(SidebarSwarmNodeDTO.self, from: obj)
    }

    private static func makeSidebarProjectGroup(
        slug: String,
        name: String,
        activeSwarms: [SidebarSwarmNodeDTO],
        idleSwarms: [SidebarSwarmNodeDTO] = [],
        isRemoteOnly: Bool = false,
        hostLabel: String? = nil,
        showIdleSwarms: Bool = false
    ) throws -> SidebarProjectGroupDTO {
        let encoder = JSONEncoder()
        let activeJSON = try JSONDecoder().decode(JSONValue.self, from: try encoder.encode(activeSwarms))
        let idleJSON = try JSONDecoder().decode(JSONValue.self, from: try encoder.encode(idleSwarms))
        let allJSON = try JSONDecoder().decode(JSONValue.self, from: try encoder.encode(activeSwarms + idleSwarms))
        var obj: [String: JSONValue] = [
            "slug": .string(slug),
            "name": .string(name),
            "is_remote_only": .bool(isRemoteOnly),
            "swarms": allJSON,
            "repo_path": .string("/tmp/\(slug)"),
            "sessions": .array([]),
            "active_swarms": activeJSON,
            "idle_swarms": idleJSON,
            "active_agent_count": .int(Int64(activeSwarms.reduce(0) { $0 + $1.activeMemberCount })),
            "total_agent_count": .int(Int64((activeSwarms + idleSwarms).reduce(0) { $0 + $1.totalMemberCount })),
            "active_swarm_count": .int(Int64(activeSwarms.count)),
            "idle_swarm_count": .int(Int64(idleSwarms.count)),
            "active_session_count": .int(0),
            "is_idle": .bool(activeSwarms.isEmpty),
            "collapsed": .bool(false),
            "show_idle_swarms": .bool(showIdleSwarms),
        ]
        if let hostLabel {
            obj["host_label"] = .string(hostLabel)
        }
        return try decodeDTO(SidebarProjectGroupDTO.self, from: obj)
    }

    private static func makeAgentsRoster(
        swarmId: String,
        hostPeer: String?,
        title: String,
        totalCount: Int = 2
    ) throws -> AgentsRosterViewDTO {
        var keyObj: [String: JSONValue] = ["swarm_id": .string(swarmId)]
        if let hostPeer {
            keyObj["host_peer"] = .string(hostPeer)
        }
        return try decodeDTO(AgentsRosterViewDTO.self, from: [
            "swarm_key": .object(keyObj),
            "rows": .array([]),
            "show_retired": .bool(false),
            "query": .string(""),
            "status_filter": .string("all"),
            "active_count": .int(Int64(totalCount)),
            "total_count": .int(Int64(totalCount)),
            "swarm_title": .string(title),
            "working_count": .int(Int64(totalCount)),
            "waiting_count": .int(0),
            "stopped_count": .int(0),
            "killed_count": .int(0),
            "hidden_retired_count": .int(0),
            "max_depth": .int(1),
        ])
    }

    // MARK: - IOS-01 (P1): Swarm detail can open the wrong Node's Board

    @Test("IOS-01: Duplicate swarmId across two nodes produces distinct peer-scoped IDs, resolves Node B pulseView, isolates canonicalRoster, and opens Node B board")
    func ios01DuplicateSwarmIdTargetsCorrectNode() throws {
        let store = CompanionStore(isPreviewMode: false)
        let summary = Self.makeTwoNodeSummary()
        store.connectionManager.configureForTesting(
            summary: summary,
            statuses: [
                Self.peerA: .directQuic(rttMs: 8),
                Self.peerB: .directQuic(rttMs: 14),
            ]
        )
        store.connectionManager.testHooks = .init(
            rpcCall: { _, _, _, _ in .object([:]) },
            subscribeEvents: { _, _, _ in .object(["ok": .bool(true)]) }
        )
        store.activeNodePeerId = Self.peerA

        let swarmA = PulseSwarmView(
            swarmId: "sw-dup",
            label: "Alpha on Node A",
            projectSlug: "epsilon",
            nodePeerId: Self.peerA,
            status: "working",
            memberCount: 3,
            activeWorkers: 2,
            openCards: 1,
            stalledCount: 0
        )
        let swarmB = PulseSwarmView(
            swarmId: "sw-dup",
            label: "Beta on Node B",
            projectSlug: "epsilon",
            nodePeerId: Self.peerB,
            status: "working",
            memberCount: 5,
            activeWorkers: 4,
            openCards: 2,
            stalledCount: 0
        )

        // (a) Peer-scoped Identifiable IDs must not collide for duplicate swarmId across nodes.
        #expect(swarmA.id != swarmB.id)
        #expect(swarmA.id == "\(Self.peerA)::sw-dup")
        #expect(swarmB.id == "\(Self.peerB)::sw-dup")

        store.setTestPulse(
            SwarmPulseProjection(
                summary: .empty,
                nodes: [],
                projects: [],
                swarms: [swarmA, swarmB],
                boardHighlights: []
            ),
            sourcePeerId: Self.peerA
        )

        // (b) SwarmPulseView.resolvePulseView(for:) for Node B's SidebarSwarmNodeDTO must return Node B's PulseSwarmView.
        let sidebarNodeB = try Self.makeSidebarSwarmNode(
            swarmId: "sw-dup",
            hostPeer: Self.peerB,
            title: "Beta on Node B"
        )
        let resolvedForB = SwarmPulseView.resolvePulseView(for: sidebarNodeB, in: store)
        #expect(resolvedForB.nodePeerId == Self.peerB)
        #expect(resolvedForB.label == "Beta on Node B")
        #expect(resolvedForB.id == "\(Self.peerB)::sw-dup")

        // (c) SwarmDetailView.canonicalRoster must compare hostPeer in addition to swarmId.
        let rosterA = try Self.makeAgentsRoster(swarmId: "sw-dup", hostPeer: Self.peerA, title: "Alpha on Node A", totalCount: 3)
        store.setTestAgentsRoster(rosterA)

        let detailB = SwarmDetailView(store: store, swarm: resolvedForB)
        #expect(detailB.canonicalRoster == nil)

        let rosterB = try Self.makeAgentsRoster(swarmId: "sw-dup", hostPeer: Self.peerB, title: "Beta on Node B", totalCount: 5)
        store.setTestAgentsRoster(rosterB)
        #expect(detailB.canonicalRoster?.swarmTitle == "Beta on Node B")
        #expect(detailB.canonicalRoster?.totalCount == 5)

        // (d) Opening the board from Node B's SwarmDetailView must target Node B.
        #expect(detailB.boardTarget == .swarmBoard(nodePeerId: Self.peerB, swarmId: "sw-dup", label: "Beta on Node B"))
        detailB.openBoard()
        #expect(store.activeChatTarget == .swarmBoard(nodePeerId: Self.peerB, swarmId: "sw-dup", label: "Beta on Node B"))
        #expect(store.activeNodePeerId == Self.peerB)
        #expect(store.selectedTab == .cos)
    }

    // MARK: - IOS-02 (P2): The Chat picker offers Node A's local Swarm on Node B

    @Test("IOS-02: Local swarm from Node A snapshot (nil node_peer_id) is tagged to Node A and never offered on Node B")
    func ios02NodeALocalSwarmNotOfferedOnNodeB() {
        let store = CompanionStore(isPreviewMode: false)
        let summary = Self.makeTwoNodeSummary()
        store.connectionManager.configureForTesting(
            summary: summary,
            statuses: [
                Self.peerA: .directQuic(rttMs: 6),
                Self.peerB: .directQuic(rttMs: 12),
            ]
        )
        store.activeNodePeerId = Self.peerA

        // Snapshot returned by Node A where local swarm omits `node_peer_id` (nil).
        let nodeASnapshot: JSONValue = .object([
            "swarms": .array([
                .object([
                    "swarm_id": .string("sw-local-a"),
                    "label": .string("Local A Swarm"),
                    "status": .string("working"),
                    "member_count": .int(2),
                    "active_workers": .int(1),
                    "open_cards": .int(0),
                    "stalled_count": .int(0),
                ]),
                .object([
                    "swarm_id": .string("sw-remote-b"),
                    "label": .string("Remote B Swarm"),
                    "node_peer_id": .string(Self.peerB),
                    "status": .string("working"),
                    "member_count": .int(3),
                    "active_workers": .int(2),
                    "open_cards": .int(0),
                    "stalled_count": .int(0),
                ]),
            ]),
        ])

        store.reprojectPulse(from: nodeASnapshot, sourcePeerId: Self.peerA)
        #expect(store.pulseSourcePeerId == Self.peerA)

        // Filter TargetSwitcherSheet to Node B: must NOT include Node A's local swarm.
        let swarmsOnB = TargetSwitcherSheet.swarms(forNode: Self.peerB, in: store)
        #expect(swarmsOnB.map(\.swarmId) == ["sw-remote-b"])
        #expect(swarmsOnB.allSatisfy { $0.nodePeerId == Self.peerB })

        // Filter TargetSwitcherSheet to Node A: MUST include Node A's local swarm tagged with peerA.
        let swarmsOnA = TargetSwitcherSheet.swarms(forNode: Self.peerA, in: store)
        #expect(swarmsOnA.map(\.swarmId) == ["sw-local-a"])
        #expect(swarmsOnA.first?.nodePeerId == Self.peerA)

        // Defense-in-depth: even if a PulseSwarmView still has `nodePeerId == nil`, TargetSwitcherSheet
        // resolves it against `pulseSourcePeerId` and rejects it on Node B (never `return true`).
        store.setTestPulse(
            SwarmPulseProjection(
                summary: .empty,
                nodes: [],
                projects: [],
                swarms: [
                    PulseSwarmView(
                        swarmId: "sw-untagged-a",
                        label: "Untagged Local A",
                        nodePeerId: nil,
                        status: "working",
                        memberCount: 1,
                        activeWorkers: 1,
                        openCards: 0,
                        stalledCount: 0
                    ),
                ],
                boardHighlights: []
            ),
            sourcePeerId: Self.peerA
        )
        #expect(TargetSwitcherSheet.swarms(forNode: Self.peerB, in: store).isEmpty)
        #expect(TargetSwitcherSheet.swarms(forNode: Self.peerA, in: store).map(\.swarmId) == ["sw-untagged-a"])
    }

    // MARK: - IOS-11 (P2): Switching active Node leaves existing Chief of Staff history unloaded

    @Test("IOS-11: Switching active node to unvisited Node B subscribes and hydrates Node B's Chief of Staff history without manual refresh")
    func ios11SwitchingActiveNodeHydratesCosHistory() async {
        let store = CompanionStore(isPreviewMode: false)
        let summary = Self.makeTwoNodeSummary()
        store.connectionManager.configureForTesting(
            summary: summary,
            statuses: [
                Self.peerA: .directQuic(rttMs: 5),
                Self.peerB: .disconnected,
            ]
        )
        store.activeNodePeerId = Self.peerA
        store.activeChatTarget = .chiefOfStaff(nodePeerId: Self.peerA)

        let cosSessionB = "sess-cos-peer-b-999"
        var subscribedScopesForB: [EventScopePayload] = []
        var openedSessionsForB: [String] = []

        store.connectionManager.testHooks = .init(
            dialPeer: { peerId in
                PeerConnectionInfo(
                    peerId: peerId,
                    transportPath: "direct_quic",
                    rttMs: 11,
                    activeAddr: "127.0.0.1:41002",
                    protocolVersion: 1,
                    daemonVersion: "0.1.0",
                    certExpiresAtMs: summary.certExpiresAtMs
                )
            },
            rpcCall: { peerId, method, params, _ in
                switch method {
                case "user_agent.status":
                    let sid = peerId == Self.peerB ? cosSessionB : "sess-cos-peer-a-111"
                    return .object([
                        "initialized": .bool(true),
                        "user_agent": .object([
                            "session_id": .string(sid),
                        ]),
                    ])
                case "session.open":
                    let sid = params.objectValue?["session_id"]?.stringValue ?? ""
                    if peerId == Self.peerB {
                        openedSessionsForB.append(sid)
                    }
                    return .object([
                        "entries": .array([
                            .object([
                                "id": .string("ent-b-user-1"),
                                "parent_id": .null,
                                "ts_ms": .uint(1_797_300_000_001),
                                "kind": .object([
                                    "type": .string("user_message"),
                                    "text": .string("Status report from glamdring?"),
                                ]),
                            ]),
                            .object([
                                "id": .string("ent-b-asst-2"),
                                "parent_id": .string("ent-b-user-1"),
                                "ts_ms": .uint(1_797_300_000_500),
                                "kind": .object([
                                    "type": .string("assistant_turn"),
                                    "finish_reason": .string("STOP"),
                                    "parts": .array([
                                        .object([
                                            "kind": .string("text"),
                                            "text": .string("All swarms healthy on glamdring."),
                                        ]),
                                    ]),
                                ]),
                            ]),
                        ]),
                        "session": .object([
                            "session_id": .string(sid),
                            "agent_name": .string("chief_of_staff"),
                            "workspace_path": .string("/tmp/glamdring"),
                            "project_key": .string("proj-b"),
                            "state": .string("idle"),
                            "entries_count": .uint(2),
                            "created_at_ms": .uint(1_797_300_000_000),
                            "head_id": .string("ent-b-asst-2"),
                        ]),
                        "meta": .object([
                            "session_id": .string(sid),
                            "workspace_path": .string("/tmp/glamdring"),
                            "project_key": .string("proj-b"),
                            "head_id": .string("ent-b-asst-2"),
                        ]),
                        "total_entries": .uint(2),
                    ])
                case "inbox.list":
                    return .object(["cards": .array([])])
                case "mesh.gateway.snapshot":
                    return .object(["nodes": .array([])])
                case "project.list":
                    return .object(["projects": .array([])])
                case "swarm.list":
                    return .object(["swarms": .array([])])
                case "mesh.list":
                    return .object(["peers": .array([])])
                default:
                    return .object([:])
                }
            },
            subscribeEvents: { peerId, scope, _ in
                if peerId == Self.peerB {
                    subscribedScopesForB.append(scope)
                }
                return .object(["ok": .bool(true)])
            }
        )

        // Precondition: Node B CoS thread is unvisited and unloaded.
        let threadBefore = store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: Self.peerB))
        #expect(threadBefore.hasLoadedHistory == false)
        #expect(threadBefore.committedMessages.isEmpty)

        // Switch active node to Node B (NO requestRefresh() call).
        await store.selectActiveNodeAndHydrate(Self.peerB)

        // Verify Node B's CoS session was subscribed and hydrated immediately.
        #expect(store.activeNodePeerId == Self.peerB)
        #expect(store.effectiveChatTarget == .chiefOfStaff(nodePeerId: Self.peerB))
        #expect(subscribedScopesForB.contains(.session(cosSessionB)))
        #expect(openedSessionsForB == [cosSessionB])

        let threadAfter = store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: Self.peerB))
        #expect(threadAfter.hasLoadedHistory == true)
        #expect(threadAfter.committedMessages.count == 2)
        #expect(threadAfter.committedMessages.contains(where: { $0.rawText == "Status report from glamdring?" }))
        #expect(threadAfter.committedMessages.contains(where: { $0.rawText == "All swarms healthy on glamdring." }))
    }

    // MARK: - IOS-12 (P3): Swarm Pulse filters Projects, not the Swarms under them

    @Test("IOS-12: Node filter on Swarm Pulse filters both projects and the active/idle swarms displayed under each project")
    func ios12SwarmPulseFiltersSwarmsUnderProjects() throws {
        let swarmA = try Self.makeSidebarSwarmNode(
            swarmId: "sw-a",
            hostPeer: Self.peerA,
            title: "Swarm on A",
            project: "shared-proj",
            isActive: true
        )
        let swarmB = try Self.makeSidebarSwarmNode(
            swarmId: "sw-b",
            hostPeer: Self.peerB,
            title: "Swarm on B",
            project: "shared-proj",
            isActive: true
        )
        let idleSwarmB = try Self.makeSidebarSwarmNode(
            swarmId: "sw-idle-b",
            hostPeer: Self.peerB,
            title: "Completed on B",
            project: "shared-proj",
            isActive: false,
            workingCount: 0,
            activeMemberCount: 0
        )

        let sharedProject = try Self.makeSidebarProjectGroup(
            slug: "shared-proj",
            name: "Shared Project",
            activeSwarms: [swarmA, swarmB],
            idleSwarms: [idleSwarmB],
            showIdleSwarms: true
        )
        let nodeBOnlyProject = try Self.makeSidebarProjectGroup(
            slug: "node-b-only",
            name: "Node B Only Project",
            activeSwarms: [
                try Self.makeSidebarSwarmNode(
                    swarmId: "sw-only-b",
                    hostPeer: Self.peerB,
                    title: "Only on B",
                    project: "node-b-only",
                    isActive: true
                ),
            ]
        )

        let filteredProjects = SwarmPulseView.filterProjects(
            [sharedProject, nodeBOnlyProject],
            nodeFilterPeerId: Self.peerA,
            fallbackPeerId: Self.peerA,
            nodeLabelForPeer: { $0 == Self.peerA ? "orcrist" : "glamdring" }
        )

        // Shared project passes; Node B-only project is filtered out.
        #expect(filteredProjects.map(\.slug) == ["shared-proj"])

        // Swarms displayed under Shared Project MUST contain ONLY Node A's swarm(s).
        let displayed = SwarmPulseView.displayedSwarms(
            for: sharedProject,
            isMutedIdle: false,
            nodeFilterPeerId: Self.peerA,
            fallbackPeerId: Self.peerA
        )
        #expect(displayed.filteredActive.map(\.swarmId) == ["sw-a"])
        #expect(displayed.filteredIdle.isEmpty)
        #expect(displayed.displayed.map(\.swarmId) == ["sw-a"])

        // Filtering to Node B shows both projects and ONLY Node B's active + idle swarms under Shared Project.
        let filteredProjectsB = SwarmPulseView.filterProjects(
            [sharedProject, nodeBOnlyProject],
            nodeFilterPeerId: Self.peerB,
            fallbackPeerId: Self.peerA,
            nodeLabelForPeer: { $0 == Self.peerA ? "orcrist" : "glamdring" }
        )
        #expect(filteredProjectsB.map(\.slug) == ["shared-proj", "node-b-only"])

        let displayedB = SwarmPulseView.displayedSwarms(
            for: sharedProject,
            isMutedIdle: false,
            nodeFilterPeerId: Self.peerB,
            fallbackPeerId: Self.peerA
        )
        #expect(displayedB.filteredActive.map(\.swarmId) == ["sw-b"])
        #expect(displayedB.filteredIdle.map(\.swarmId) == ["sw-idle-b"])
        #expect(displayedB.displayed.map(\.swarmId) == ["sw-b", "sw-idle-b"])
    }

    // MARK: - IOS-15 (P2): Pairing failure leaves an enabled button that cannot retry

    @Test("IOS-15: Pairing failure keeps candidate URI scrubbed, dismisses obsolete preview, disables confirm, and prompts for fresh invite")
    func ios15PairingFailureDismissesPreviewAndPromptsFreshInvite() async {
        let store = CompanionStore(isPreviewMode: false)
        let fakePreview = MeshPairingV3PreviewDTO(
            hostPeerId: Self.peerA,
            nodeLabel: "orcrist",
            sessionId: "pair-sess-1234",
            directAddrs: ["127.0.0.1:41001"],
            relayUrl: "https://relay.test",
            expiresAtMs: UInt64(Date().timeIntervalSince1970 * 1000) + 300_000
        )

        var pairCallCount = 0
        store.connectionManager.testHooks = .init(
            previewPairingURI: { _ in .v3(fakePreview) },
            pair: { _, _ in
                pairCallCount += 1
                throw EpsilonFFIError.ffiError(code: "timeout", message: "Pairing handshake timed out.")
            }
        )

        let state = PairDeviceState()
        state.rawUri = "epsilon-pair://v3#secret-ephemeral-fragment"

        // Stage preview: rawUri is scrubbed immediately, preview + candidate are staged, confirm is enabled.
        await state.stagePreview(for: state.rawUri, store: store)
        #expect(state.rawUri.isEmpty)
        #expect(state.pendingPreview == .v3(fakePreview))
        #expect(state.pendingCandidateUri != nil)
        #expect(state.canConfirmPendingPairing == true)
        #expect(state.localError == nil)

        // Confirm & fail: candidate URI stays scrubbed, preview is dismissed, confirm is disabled, error prompts fresh input.
        await state.confirmPendingPairing(store: store)
        #expect(pairCallCount == 1)
        #expect(state.pendingCandidateUri == nil)
        #expect(state.pendingPreview == nil)
        #expect(state.canConfirmPendingPairing == false)
        #expect(state.isSubmitting == false)
        #expect(store.isPaired == false)

        let errMsg = state.localError ?? ""
        #expect(!errMsg.isEmpty)
        #expect(errMsg.contains("Pairing handshake timed out."))
        #expect(errMsg.lowercased().contains("fresh"))
        #expect(!errMsg.contains("secret-ephemeral-fragment"))

        // Attempting to confirm again is a safe no-op and never re-invokes pair.
        await state.confirmPendingPairing(store: store)
        #expect(pairCallCount == 1)
    }

    @Test("IOS-11 (stale race guard): Switching active node while previous node dial is in flight skips stale subscription/history hydration")
    func ios11StaleNodeSwitchDoesNotHydrateSupersededNode() async {
        let store = CompanionStore(isPreviewMode: false)
        let summary = Self.makeTwoNodeSummary()
        store.connectionManager.configureForTesting(
            summary: summary,
            statuses: [
                Self.peerA: .directQuic(rttMs: 5),
                Self.peerB: .disconnected,
            ]
        )
        store.activeNodePeerId = Self.peerA

        var openedSessionsForB: [String] = []
        var subscribedSessionScopesForB: [EventScopePayload] = []

        store.connectionManager.testHooks = .init(
            dialPeer: { peerId in
                if peerId == Self.peerB {
                    // Simulate user switching back to Node A while Node B dial is in flight.
                    store.activeNodePeerId = Self.peerA
                    store.activeChatTarget = .chiefOfStaff(nodePeerId: Self.peerA)
                }
                return PeerConnectionInfo(
                    peerId: peerId,
                    transportPath: "direct_quic",
                    rttMs: 12,
                    activeAddr: "127.0.0.1:41002",
                    protocolVersion: 1,
                    daemonVersion: "0.1.0",
                    certExpiresAtMs: summary.certExpiresAtMs
                )
            },
            rpcCall: { peerId, method, params, _ in
                switch method {
                case "user_agent.status":
                    return .object([
                        "initialized": .bool(true),
                        "user_agent": .object(["session_id": .string("sess-b-stale")]),
                    ])
                case "session.open":
                    if peerId == Self.peerB {
                        openedSessionsForB.append(params.objectValue?["session_id"]?.stringValue ?? "")
                    }
                    return .object(["entries": .array([]), "total_entries": .uint(0)])
                default:
                    return .object([:])
                }
            },
            subscribeEvents: { peerId, scope, _ in
                if peerId == Self.peerB, case .session = scope {
                    subscribedSessionScopesForB.append(scope)
                }
                return .object(["ok": .bool(true)])
            }
        )

        await store.selectActiveNodeAndHydrate(Self.peerB)

        // Because activeNodePeerId switched back to peerA during dial, stale peerB session
        // subscription and session.open history hydration must be skipped cleanly.
        #expect(store.activeNodePeerId == Self.peerA)
        #expect(subscribedSessionScopesForB.isEmpty)
        #expect(openedSessionsForB.isEmpty)
    }

    @Test("IOS-12 (empty project filter): Empty local and remote-only projects respect the active node filter")
    func ios12EmptyProjectsRespectNodeFilter() throws {
        let localEmpty = try Self.makeSidebarProjectGroup(
            slug: "local-empty",
            name: "Local Empty",
            activeSwarms: [],
            idleSwarms: [],
            isRemoteOnly: false,
            hostLabel: nil
        )
        let remoteEmptyB = try Self.makeSidebarProjectGroup(
            slug: "remote-empty-b",
            name: "Remote Empty B",
            activeSwarms: [],
            idleSwarms: [],
            isRemoteOnly: true,
            hostLabel: "glamdring"
        )

        let onA = SwarmPulseView.filterProjects(
            [localEmpty, remoteEmptyB],
            nodeFilterPeerId: Self.peerA,
            fallbackPeerId: Self.peerA,
            nodeLabelForPeer: { $0 == Self.peerA ? "orcrist" : "glamdring" }
        )
        #expect(onA.map(\.slug) == ["local-empty"])

        let onB = SwarmPulseView.filterProjects(
            [localEmpty, remoteEmptyB],
            nodeFilterPeerId: Self.peerB,
            fallbackPeerId: Self.peerA,
            nodeLabelForPeer: { $0 == Self.peerA ? "orcrist" : "glamdring" }
        )
        #expect(onB.map(\.slug) == ["remote-empty-b"])
    }
}
#endif
