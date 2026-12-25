import Foundation
import Testing
@testable import EpsilonShared

private func loadSessionCreateFixture(_ name: String) throws -> Data {
    guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures") else {
        throw NSError(
            domain: "FixtureMissing",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "Missing fixture \(name).json"]
        )
    }
    return try Data(contentsOf: url)
}

@Suite("EpsilonStore Outbound session.create Regression Tests")
struct SessionCreateRegressionTests {
    /// The daemon computes this response key with `project_key_for_workspace("/fixture")`.
    /// A distinct outbound slug exercises sidebar grouping by repository path.
    private static let fixtureWorkspaceProjectKey = "3bd67c8a641a0893"

    @MainActor
    @Test("Session creation uses a verified local Project slug and preserves the workspace hash in responses")
    func createSessionOutboundAndResponseContract() async throws {
        let mock = MockTransport()
        let workspaceHashKey = Self.fixtureWorkspaceProjectKey

        await mock.setHandler(for: "session.create") { params in
            let title = params["title"]?.stringValue
            let project = params["project"]?.stringValue
            let workspacePath = params["workspace_path"]?.stringValue ?? "/fixture"
            let sessionId = (project == "sample") ? "sess-sample-01" : "sess-solo-01"
            var response: [String: JSONValue] = [
                "session_id": .string(sessionId),
                "workspace_path": .string(workspacePath),
                "state": .string("idle"),
                "project_key": .string(workspaceHashKey),
            ]
            if let title {
                response["title"] = .string(title)
            }
            return .object(response)
        }

        await mock.setJSON(for: "session.open", .object([
            "entries": .array([]),
            "session": .object([
                "session_id": .string("sess-sample-01"),
                "project_key": .string(workspaceHashKey),
                "workspace_path": .string("/fixture"),
                "title": .string("Example"),
                "state": .string("idle"),
                "agent_name": .string("solo"),
            ]),
        ]))

        await mock.setJSON(for: "project.list", .object([
            "projects": .array([
                .object([
                    "slug": .string("sample"),
                    "title": .string("Sample Project"),
                    "repo_path": .string("/fixture"),
                    "skills_paths": .array([]),
                    // Required by the Rust ProjectRecord, using the project_list fixture timestamps.
                    "created_at_ms": .uint(1_797_369_562_447),
                    "updated_at_ms": .uint(1_797_369_640_901),
                ]),
            ]),
        ]))

        await mock.setJSON(for: "mesh.gateway.snapshot", .object([
            "local_peer_id": .string("peer-local"),
            "nodes": .array([
                .object([
                    "peer_id": .string("peer-local"),
                    "label": .string("mac"),
                    "is_local": .bool(true),
                    "online": .bool(true),
                    "health_state": .string("online"),
                    "trust_tier": .string("owner_device"),
                    "sessions": .array([
                        .object([
                            "session_id": .string("sess-sample-01"),
                            "project_key": .string(workspaceHashKey),
                            "workspace_path": .string("/fixture"),
                            "title": .string("Example"),
                            "state": .string("idle"),
                            "agent_name": .string("solo"),
                        ]),
                    ]),
                    "swarms": .array([]),
                ]),
            ]),
        ]))

        try await mock.setFixture(for: "daemon.info", data: try loadSessionCreateFixture("daemon_info"))
        try await mock.setFixture(for: "user_agent.status", data: try loadSessionCreateFixture("user_agent_status"))
        try await mock.setFixture(for: "mesh.list", data: try loadSessionCreateFixture("mesh_list"))
        try await mock.setFixture(for: "mesh.status", data: try loadSessionCreateFixture("mesh_status"))
        try await mock.setFixture(for: "mesh.budget.summary", data: try loadSessionCreateFixture("mesh_budget_summary"))
        try await mock.setFixture(for: "inbox.list", data: try loadSessionCreateFixture("inbox_list"))

        let store = EpsilonStore(transport: mock)
        let registry = try await mock.callDecoded(ProjectListResponse.self, method: "project.list")
        store.localProjects = registry.projects
        await mock.clearRecordedCalls()

        // A registered local Project and a title with surrounding whitespace.
        await store.createSession(inProject: "sample", repoPath: "/fixture", title: "  Example  ")

        #expect(store.lastError == nil)
        #expect(store.activeSessionId == "sess-sample-01")
        #expect(store.activeSessionSummary?.sessionId == "sess-sample-01")
        #expect(store.activeSessionSummary?.projectKey == workspaceHashKey)
        #expect(store.activeSessionSummary?.projectKey != "sample")
        #expect(store.activeSessionSummary?.title == "Example")
        #expect(store.activeSessionSummary?.workspacePath == "/fixture")

        // The sidebar groups this response by repoPath because project_key is the workspace hash.
        let sampleGroup = store.effectiveSidebarTree.projects.first { $0.slug == "sample" }
        if UiModelFFIBridge.isAvailable {
            let hydrated = try #require(store.sidebarTree)
            #expect(hydrated.projects.contains { $0.slug == "sample" && !$0.isRemoteOnly })
        }
        #expect(sampleGroup != nil)
        #expect(sampleGroup?.sessions.contains(where: {
            $0.sessionId == "sess-sample-01" && $0.projectKey == workspaceHashKey
        }) == true)

        await store.createSession(inProject: nil, repoPath: "/fixture", title: "  Example  ")
        await store.createSession(inProject: "", repoPath: "/fixture", title: "  Example  ")
        await store.createSession(inProject: nil, repoPath: "/fixture", title: "   \n\t  ")

        let calls = await mock.recordedCalls
        let firstMethods = calls.prefix(2).map(\.method)
        #expect(firstMethods == ["project.list", "session.create"])
        let sessionCreatePayloads = calls.filter { $0.method == "session.create" }.map(\.params)
        let unscoped: JSONValue = .object(["title": .string("Example"), "workspace_path": .string("/fixture")])
        #expect(sessionCreatePayloads == [
            .object([
                "project": .string("sample"),
                "title": .string("Example"),
                "workspace_path": .string("/fixture"),
            ]),
            unscoped,
            unscoped,
            .object(["workspace_path": .string("/fixture")]),
        ])

        // Optional deterministic payload capture for end-to-end daemon receiver verification.
        if let capturePath = ProcessInfo.processInfo.environment["EPSILON_CAPTURE_SESSION_CREATE_PATH"],
           !capturePath.isEmpty
        {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            let data = try encoder.encode(sessionCreatePayloads)
            try data.write(to: URL(fileURLWithPath: capturePath), options: .atomic)
        }
    }

    @MainActor
    @Test("Remote-only, ambiguous, stale and invalid Project targets never create or switch sessions")
    func rejectUnverifiedProjectTargets() async throws {
        let local = ProjectRecord(slug: "sample", repoPath: "/fixture")
        let moved = ProjectRecord(slug: "sample", repoPath: "/other")
        let alias = ProjectRecord(slug: "alias", repoPath: "/fixture")
        let remote = MeshGatewayNode(
            peerId: "remote", label: "Remote", isLocal: false, online: true, projects: [local]
        )
        let collision = MeshGatewayNode(
            peerId: "local", label: "Local", isLocal: true, online: true,
            sessions: [SessionSummary(sessionId: "sample", workspacePath: "/other")]
        )

        @MainActor
        func expectRejected(
            slug: String = "sample", path: String = "/fixture",
            cached: [ProjectRecord], nodes: [MeshGatewayNode] = [],
            registry: [ProjectRecord]? = nil, expectLookup: Bool = false,
            removeDuringLookup: Bool = false,
            location: SourceLocation = #_sourceLocation
        ) async throws {
            let mock = MockTransport()
            let store = EpsilonStore(transport: mock)
            if removeDuringLookup {
                let result = try JSONValue.from(ProjectListResponse(projects: cached))
                await mock.setHandler(for: "project.list") { [weak store] _ in
                    if let store {
                        await MainActor.run { store.localProjects = [] }
                    }
                    return result
                }
            } else if let registry {
                try await mock.setResponse(for: "project.list", value: ProjectListResponse(projects: registry))
            } else {
                await mock.setError(for: "project.list", message: "Registry unavailable")
            }
            store.localProjects = cached
            store.meshNodes = nodes
            let original = WorkspaceDestination.project(slug: "sample")
            store.selection = original
            store.activeSessionId = "current"
            store.composerDraft = "unsent"

            await store.createSession(inProject: slug, repoPath: path, title: "Example")

            let methods = await mock.recordedCalls.map(\.method)
            #expect(methods == (expectLookup ? ["project.list"] : []), sourceLocation: location)
            #expect(store.lastError?.contains("local Project") == true, sourceLocation: location)
            #expect(store.selection == original, sourceLocation: location)
            #expect(store.activeSessionId == "current", sourceLocation: location)
            #expect(store.composerDraft == "unsent", sourceLocation: location)
        }

        // A remote Project can have the same slug as a local Agent scope.
        try await expectRejected(cached: [], nodes: [collision, remote])
        try await expectRejected(cached: [local], nodes: [collision, remote], registry: [local])
        try await expectRejected(cached: [moved], registry: [local])
        try await expectRejected(cached: [local, moved], registry: [local])
        try await expectRejected(cached: [local, alias], registry: [local])
        try await expectRejected(slug: " sample ", cached: [local])
        try await expectRejected(slug: "   ", cached: [local])
        try await expectRejected(path: "   ", cached: [ProjectRecord(slug: "sample", repoPath: "   ")])
        try await expectRejected(
            path: "/caf\u{65}\u{301}", cached: [ProjectRecord(slug: "sample", repoPath: "/caf\u{e9}")]
        )

        // Cached matches are insufficient if the daemon's current registry disagrees or fails.
        try await expectRejected(cached: [local], registry: [], expectLookup: true)
        try await expectRejected(cached: [local], registry: [moved], expectLookup: true)
        try await expectRejected(cached: [local], registry: [local, local], expectLookup: true)
        try await expectRejected(cached: [local], registry: [local, alias], expectLookup: true)
        try await expectRejected(cached: [local], expectLookup: true)
        try await expectRejected(cached: [local], expectLookup: true, removeDuringLookup: true)
    }

    @Test("Response SessionSummary decoding retains distinct workspace-hash 'project_key' wire field")
    func responseProjectKeyDecodingRemainsIntact() throws {
        let json = """
        {
          "session_id": "sess-resp-01",
          "project_key": "3bd67c8a641a0893",
          "workspace_path": "/fixture",
          "title": "Example",
          "state": "idle"
        }
        """
        let summary = try JSONDecoder().decode(SessionSummary.self, from: Data(json.utf8))
        #expect(summary.sessionId == "sess-resp-01")
        #expect(summary.projectKey == "3bd67c8a641a0893")
        #expect(summary.workspacePath == "/fixture")
        #expect(summary.title == "Example")
        #expect(summary.state == "idle")
    }
}
