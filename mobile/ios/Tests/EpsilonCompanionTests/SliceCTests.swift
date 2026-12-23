#if os(iOS)
import EpsilonShared
import Foundation
import Testing
@testable import EpsilonCompanion

@Suite("iOS Companion Slice C Regression Tests (IOS-09, IOS-14, IOS-16, IOS-17, IOS-18)")
@MainActor
struct SliceCTests {

    // MARK: - Fixture Helpers

    private nonisolated static let peerA = "peer-a-111111111111111111111111111111111111111111111111111111111"
    private nonisolated static let peerB = "peer-b-222222222222222222222222222222222222222222222222222222222"
    private nonisolated static let ownerPeer = "owner-000000000000000000000000000000000000000000000000000000000"

    private static func makeTwoNodeSummary() -> MeshIdentitySummary {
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

    private static func makeQuestionInboxItem(
        id: String = "card-snooze-16",
        swarmId: String = "sw-alpha",
        peerId: String = SliceCTests.peerA
    ) throws -> MobileInboxItem {
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let json: JSONValue = .object([
            "id": .string(id),
            "item_kind": .string("question"),
            "title": .string("Confirm release cut"),
            "subtitle": .string("coordinator · sw-alpha"),
            "summary": .string("Ready to tag v0.9?"),
            "swarm_id": .string(swarmId),
            "project_slug": .string("epsilon"),
            "node_label": .string("orcrist"),
            "peer_id": .string(peerId),
            "from": .string("coordinator"),
            "state": .string("open"),
            "is_open": .bool(true),
            "is_expired": .bool(false),
            "is_snoozed": .bool(false),
            "tier": .uint(1),
            "tier_name": .string("unblock"),
            "wake_on_activity": .bool(true),
            "created_at_ms": .uint(nowMs),
            "updated_at_ms": .uint(nowMs),
            "metadata": .object([:]),
            "card": .object([
                "card_id": .string(id),
                "card_kind": .string("question"),
                "from": .string("coordinator"),
                "allow_freeform": .bool(true),
                "multi_select": .bool(false),
                "choices": .array([]),
                "actions": .array([]),
                "response_count": .int(0),
            ]),
        ])
        return try json.decode(MobileInboxItem.self)
    }

    private static func makeSessionOpenPayload(
        sessionId: String,
        entries: [JSONValue]
    ) -> JSONValue {
        .object([
            "session": .object([
                "session_id": .string(sessionId),
                "state": .string("idle"),
            ]),
            "entries": .array(entries),
            "has_more": .bool(false),
            "total_entries": .uint(UInt64(entries.count)),
        ])
    }

    // MARK: - IOS-09 (P2): A streaming Intelligent UI widget can appear under another Chat target

    @Test("IOS-09: Streaming and committed IUI blocks are strictly scoped to the owning session and node peer, never leaking onto Swarm Boards or sibling sessions")
    func ios09StreamingIuiBlocksNeverLeakAcrossTargets() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeTwoNodeSummary(),
            statuses: [
                Self.peerA: .directQuic(rttMs: 4),
                Self.peerB: .directQuic(rttMs: 9),
            ]
        )
        store.activeNodePeerId = Self.peerA

        let agent1SessionId = "sess-agent-1"
        let agentTarget1 = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "worker-1",
            sessionId: agent1SessionId
        )
        let agentTarget2 = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "worker-2",
            sessionId: "sess-agent-2"
        )
        let boardTarget = ChatTarget.swarmBoard(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            label: "Alpha Board"
        )
        let crossNodeSameSidTarget = ChatTarget.agentSession(
            nodePeerId: Self.peerB,
            swarmId: "sw-beta",
            agentName: "remote-worker",
            sessionId: agent1SessionId
        )

        let finalizedIuiMarkdown = """
        Here is a summary widget:
        :::ui id="final-widget" title="Summary"
        <Text content="Committed status" />
        :::
        """

        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, _, _ in
                guard method == "session.open" else { return .object([:]) }
                return Self.makeSessionOpenPayload(
                    sessionId: agent1SessionId,
                    entries: [
                        .object([
                            "id": .string("ent-a1"),
                            "ts_ms": .uint(1_750_000_001_000),
                            "kind": .object([
                                "type": .string("assistant_turn"),
                                "parts": .array([
                                    .object([
                                        "kind": .string("text"),
                                        "text": .string(finalizedIuiMarkdown),
                                    ]),
                                ]),
                            ]),
                        ]),
                    ]
                )
            }
        )

        store.activeChatTarget = agentTarget1
        await store.hydrateTargetHistory(agentTarget1)

        // Feed a live streaming IUI block delta into Rust UiModel for `sess-agent-1`.
        let uiModel = try #require(store.uiModel)
        let streamingFence = """
        :::ui id="live-widget" title="Live Telemetry"
        <Text content="Streaming progress" />
        :::
        """
        _ = try uiModel.applyWire(.object([
            "input": .string("server_frame"),
            "peer_id": .string(Self.peerA),
            "frame": .object([
                "frame": .string("event"),
                "seq": .uint(1),
                "scope": .object([
                    "kind": .string("session"),
                    "id": .string(agent1SessionId),
                ]),
                "event": .object([
                    "type": .string("turn_started"),
                    "session_id": .string(agent1SessionId),
                ]),
            ]),
        ]))
        let deltaUpd = try uiModel.applyWire(.object([
            "input": .string("server_frame"),
            "peer_id": .string(Self.peerA),
            "frame": .object([
                "frame": .string("event"),
                "seq": .uint(2),
                "scope": .object([
                    "kind": .string("session"),
                    "id": .string(agent1SessionId),
                ]),
                "event": .object([
                    "type": .string("turn_text_delta"),
                    "session_id": .string(agent1SessionId),
                    "delta": .string(streamingFence),
                ]),
            ]),
        ]))
        #expect(deltaUpd.dirty.contains(.iui))

        // Pull dirty IUI section via a harmless intent so CompanionStore observes the live streaming block.
        let iuiSnapshot = try uiModel.readIui()
        #expect(iuiSnapshot.sessionId == agent1SessionId)
        let hasStreamingBlock = iuiSnapshot.blocks.contains(where: { $0.streaming })
        #expect(hasStreamingBlock)
        // Dispatch `iui_set_html_sandbox_opt_in` with `false` on the streaming block to trigger `pullUiModelSections(.iui)`.
        let foundStreamingBlock = iuiSnapshot.blocks.first(where: { $0.streaming })
        let streamingBlock = try #require(foundStreamingBlock)
        store.iuiInteractionCallbacks.onSetHtmlSandboxOptIn(streamingBlock.blockId, false)

        // 1. Owning Agent session sees BOTH its streaming block and its finalized message block.
        #expect(store.streamingIuiBlocks(for: agentTarget1).count == 1)
        #expect(store.streamingIuiBlocks.count == 1)
        #expect(store.iuiBlocks(forMessageId: "ent-a1", target: agentTarget1).count == 1)

        // 2. Switching to Swarm Board MUST return empty for both streaming and committed IUI blocks.
        store.activeChatTarget = boardTarget
        #expect(store.sessionId(for: boardTarget) == nil)
        #expect(store.streamingIuiBlocks(for: boardTarget).isEmpty)
        #expect(store.streamingIuiBlocks.isEmpty)
        #expect(store.iuiBlocks(forMessageId: "ent-a1", target: boardTarget).isEmpty)

        // 3. Switching to a different Agent session on the same node MUST return empty.
        store.activeChatTarget = agentTarget2
        #expect(store.streamingIuiBlocks(for: agentTarget2).isEmpty)
        #expect(store.streamingIuiBlocks.isEmpty)
        #expect(store.iuiBlocks(forMessageId: "ent-a1", target: agentTarget2).isEmpty)

        // 4. Switching to a different node peer with an identical session ID MUST ALSO return empty.
        store.activeChatTarget = crossNodeSameSidTarget
        #expect(store.streamingIuiBlocks(for: crossNodeSameSidTarget).isEmpty)
        #expect(store.streamingIuiBlocks.isEmpty)
        #expect(store.iuiBlocks(forMessageId: "ent-a1", target: crossNodeSameSidTarget).isEmpty)
    }

    // MARK: - IOS-14 (P2): The execution trace is inaccessible after the turn ends

    @Test("IOS-14: Idle hydrated session exposes saved bash execution trace on committed bubble and ExecutionTraceSheet")
    func ios14IdleSessionExecutionTraceIsInspectable() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeTwoNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 5)]
        )
        store.activeNodePeerId = Self.peerA

        let sessionId = "sess-trace-14"
        let baseTs: UInt64 = 1_750_000_010_000

        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, _, _ in
                guard method == "session.open" else { return .object([:]) }
                return Self.makeSessionOpenPayload(
                    sessionId: sessionId,
                    entries: [
                        .object([
                            "id": .string("ent-u1"),
                            "ts_ms": .uint(baseTs),
                            "kind": .object([
                                "type": .string("user_message"),
                                "text": .string("Run unit tests"),
                            ]),
                        ]),
                        .object([
                            "id": .string("ent-tc1"),
                            "parent_id": .string("ent-u1"),
                            "ts_ms": .uint(baseTs + 1_000),
                            "kind": .object([
                                "type": .string("tool_call"),
                                "id": .string("call-bash-1"),
                                "tool": .string("bash"),
                                "arguments": .object([
                                    "command": .string("cargo nextest run -p epsilon-proto"),
                                ]),
                            ]),
                        ]),
                        .object([
                            "id": .string("ent-tr1"),
                            "parent_id": .string("ent-tc1"),
                            "ts_ms": .uint(baseTs + 2_000),
                            "kind": .object([
                                "type": .string("tool_result"),
                                "call_id": .string("call-bash-1"),
                                "tool": .string("bash"),
                                "output": .string("42 passed, 0 failed"),
                                "is_error": .bool(false),
                                "exit_code": .int(0),
                            ]),
                        ]),
                        .object([
                            "id": .string("ent-a1"),
                            "parent_id": .string("ent-tr1"),
                            "ts_ms": .uint(baseTs + 3_000),
                            "kind": .object([
                                "type": .string("assistant_turn"),
                                "parts": .array([
                                    .object([
                                        "kind": .string("text"),
                                        "text": .string("All 42 proto tests passed."),
                                    ]),
                                ]),
                            ]),
                        ]),
                    ]
                )
            }
        )

        let target = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "maker-c",
            sessionId: sessionId
        )
        store.activeChatTarget = target
        await store.hydrateTargetHistory(target)

        let thread = store.chatThreads.thread(for: target)
        // Session is completely idle and LiveActivityPillView is hidden (`activityPillLabel == nil`).
        #expect(thread.streaming.turnState == .idle)
        #expect(thread.streaming.activityPillLabel == nil)
        #expect(thread.streaming.liveTrace.isEmpty)

        // Yet the committed assistant message retains its saved bash execution trace and exposes the trace pill!
        let assistantMsg = try #require(thread.committedMessages.first(where: { $0.id == "ent-a1" }))
        #expect(assistantMsg.trace.count == 1)
        #expect(assistantMsg.hasInspectableTrace == true)
        #expect(thread.hasInspectableTrace == true)
        #expect(CommittedMessageBubble.tracePillLabel(for: assistantMsg) == "Show trace · 1 step")

        let selectedSteps = ExecutionTraceSheet.resolvedSteps(
            liveTrace: thread.streaming.liveTrace,
            selectedTrace: thread.inspectableTraceSteps(for: assistantMsg),
            committedMessages: thread.committedMessages
        )
        #expect(selectedSteps.count == 1)
        #expect(selectedSteps[0].label == "bash")
        #expect(selectedSteps[0].summary.contains("cargo nextest run -p epsilon-proto"))

        // Even with selectedTrace == nil, ExecutionTraceSheet falls back to the recent committed trace.
        let fallbackSteps = ExecutionTraceSheet.resolvedSteps(
            liveTrace: thread.streaming.liveTrace,
            selectedTrace: nil,
            committedMessages: thread.committedMessages
        )
        #expect(fallbackSteps == selectedSteps)
    }

    // MARK: - IOS-16 (P3): A failed snooze gives no feedback on the Card detail screen

    @Test("IOS-16: Failed triageCard snooze returns false, leaves item unchanged, and surfaces error directly on CardDetailView")
    func ios16FailedSnoozeSurfacesErrorOnCardDetailView() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeTwoNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 5)]
        )
        store.activeNodePeerId = Self.peerA

        let item = try Self.makeQuestionInboxItem(id: "card-snooze-fail")

        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, _, _ in
                if method == "inbox.triage" {
                    throw NSError(
                        domain: "EpsilonRPC",
                        code: -32000,
                        userInfo: [NSLocalizedDescriptionKey: "RPC -32000: triage store temporarily unavailable"]
                    )
                }
                return .object([:])
            }
        )

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let ok = await store.triageCard(item: item, snoozedUntilMs: nowMs + 3_600_000, wakeOnActivity: true)

        #expect(ok == false)
        #expect(item.isSnoozed == false)
        let banner = try #require(store.errorBanner)
        #expect(banner.contains("triage store temporarily unavailable"))

        let detailView = CardDetailView(store: store, initialItem: item)
        #expect(detailView.visibleErrorBanner == banner)

        store.clearError()
        #expect(detailView.visibleErrorBanner == nil)
    }

    // MARK: - IOS-17 (P2): Intelligent UI prompt prefill does not change the visible draft

    @Test("IOS-17: IUI prefillPrompt updates visible chat thread draftText without auto-sending")
    func ios17IuiPrefillPromptUpdatesDraftWithoutSending() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeTwoNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 4)]
        )
        store.activeNodePeerId = Self.peerA

        let sessionId = "sess-prefill-17"
        let target = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "worker-1",
            sessionId: sessionId
        )
        store.activeChatTarget = target

        let prefillIuiMarkdown = """
        :::ui id="prefill-ui" title="Quick Actions"
        ---js
        function explainLine3() { prefillPrompt("Explain line 3"); }
        ---
        <Button label="Explain line 3" onClick={explainLine3} />
        :::
        """

        var outgoingRpcMethods: [String] = []
        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, _, _ in
                outgoingRpcMethods.append(method)
                if method == "session.open" {
                    return Self.makeSessionOpenPayload(
                        sessionId: sessionId,
                        entries: [
                            .object([
                                "id": .string("ent-prefill-1"),
                                "ts_ms": .uint(1_750_000_020_000),
                                "kind": .object([
                                    "type": .string("assistant_turn"),
                                    "parts": .array([
                                        .object([
                                            "kind": .string("text"),
                                            "text": .string(prefillIuiMarkdown),
                                        ]),
                                    ]),
                                ]),
                            ]),
                        ]
                    )
                }
                return .object([:])
            }
        )

        await store.hydrateTargetHistory(target)
        outgoingRpcMethods.removeAll()

        let blocks = store.iuiBlocks(forMessageId: "ent-prefill-1", target: target)
        let block = try #require(blocks.first)
        #expect(store.currentChatThread.draftText.isEmpty)

        // Dispatch the button's onClick handler through REAL Rust UiModelFFIBridge.
        store.iuiInteractionCallbacks.onDispatchEvent(block.blockId, "explainLine3", nil)

        #expect(store.currentChatThread.draftText == "Explain line 3")
        #expect(outgoingRpcMethods.isEmpty)

        // Clearing the draft and tapping again still applies because `composer_text_version` increments monotonically.
        store.currentChatThread.draftText = ""
        store.iuiInteractionCallbacks.onDispatchEvent(block.blockId, "explainLine3", nil)
        #expect(store.currentChatThread.draftText == "Explain line 3")
        #expect(outgoingRpcMethods.isEmpty)
    }

    // MARK: - IOS-18 (P2): A FileChip tap discards the preview request

    @Test("IOS-18: FileChip onOpenFile dispatches file.read and populates FileDrawerViewDTO on success and surfaces clear errors on failure/offline")
    func ios18FileChipTapLoadsPreviewAndHandlesErrors() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeTwoNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 4)]
        )
        store.activeNodePeerId = Self.peerA

        let sessionId = "sess-file-18"
        let target = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "worker-1",
            sessionId: sessionId
        )
        store.activeChatTarget = target

        let expectedSource = "fn main() {}\n"
        let expectedB64 = Data(expectedSource.utf8).base64EncodedString()

        var capturedMethod: String?
        var capturedParams: JSONValue?
        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, params, _ in
                capturedMethod = method
                capturedParams = params
                return .object([
                    "status": .object(["status": .string("fresh")]),
                    "not_modified": .bool(false),
                    "media_type": .string("text/x-rust"),
                    "is_binary": .bool(false),
                    "data_b64": .string(expectedB64),
                    "offset": .uint(0),
                    "total_bytes": .uint(UInt64(expectedSource.utf8.count)),
                    "eof": .bool(true),
                    "total_lines": .uint(1),
                ])
            }
        )

        // 1. Happy path: tap FileChip (`onOpenFile`) -> `file.read` -> populated `fileDrawer`.
        store.iuiInteractionCallbacks.onOpenFile("src/main.rs", 12)
        await store.waitForPendingUiEffects()

        #expect(capturedMethod == "file.read")
        let fileObj = capturedParams?.objectValue?["file"]?.objectValue
        #expect(fileObj?["rel_path"]?.stringValue == "src/main.rs")
        #expect(fileObj?["root"]?.objectValue?["root_kind"]?.stringValue == "session_workspace")
        #expect(fileObj?["root"]?.objectValue?["session_id"]?.stringValue == sessionId)
        #expect(fileObj?["anchor"]?.objectValue?["anchor_kind"]?.stringValue == "line_range")
        #expect(fileObj?["anchor"]?.objectValue?["start_line"]?.uint64Value == 12)

        #expect(store.fileDrawer?.open == true)
        #expect(store.fileDrawer?.loading == false)
        #expect(store.fileDrawer?.error == nil)
        #expect(store.fileDrawer?.contentText == expectedSource)
        #expect(store.activeFilePreviewPath == "src/main.rs")
        #expect(store.activeFilePreviewLine == 12)

        // Closing the file preview sheet resets drawer open state.
        store.closeFilePreview()
        #expect(store.fileDrawer?.open == false)

        // 2. Live node missing file -> drawer stays open with clear error (never stuck loading).
        store.connectionManager.testHooks = .init(
            rpcCall: { _, _, _, _ in
                .object([
                    "status": .object(["status": .string("missing")]),
                    "not_modified": .bool(false),
                    "is_binary": .bool(false),
                    "data_b64": .string(""),
                    "offset": .uint(0),
                    "total_bytes": .uint(0),
                    "eof": .bool(true),
                ])
            }
        )
        store.iuiInteractionCallbacks.onOpenFile("src/missing.rs", nil)
        await store.waitForPendingUiEffects()

        #expect(store.fileDrawer?.open == true)
        #expect(store.fileDrawer?.loading == false)
        let missingError = try #require(store.fileDrawer?.error)
        #expect(!missingError.isEmpty)
        #expect(missingError.contains("missing"))

        // 3. Offline node -> zero RPCs sent, drawer opens with clear offline error.
        store.closeFilePreview()
        store.connectionManager.configureForTesting(
            summary: Self.makeTwoNodeSummary(),
            statuses: [Self.peerA: .offlineNote(rendezvousReachable: true)]
        )
        var offlineRpcCount = 0
        store.connectionManager.testHooks = .init(
            rpcCall: { _, _, _, _ in
                offlineRpcCount += 1
                return .object([:])
            }
        )
        store.iuiInteractionCallbacks.onOpenFile("src/main.rs", 12)
        await store.waitForPendingUiEffects()

        #expect(offlineRpcCount == 0)
        #expect(store.fileDrawer?.open == true)
        #expect(store.fileDrawer?.loading == false)
        let offlineError = try #require(store.fileDrawer?.error)
        #expect(offlineError.localizedCaseInsensitiveContains("offline"))
    }
}
#endif
