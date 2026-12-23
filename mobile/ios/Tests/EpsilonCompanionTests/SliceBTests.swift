#if os(iOS)
import EpsilonShared
import Foundation
import Testing
@testable import EpsilonCompanion

@Suite("iOS Companion Slice B Regression Tests (IOS-03, IOS-04, IOS-05, IOS-06, IOS-07, IOS-08, IOS-10, IOS-13)")
@MainActor
struct SliceBTests {

    // MARK: - Test Fixture Helpers

    private nonisolated static let peerA = "peer-a-111111111111111111111111111111111111111111111111111111111"
    private nonisolated static let ownerPeer = "owner-000000000000000000000000000000000000000000000000000000000"

    private static func makeSingleNodeSummary(peerId: String = SliceBTests.peerA) -> MeshIdentitySummary {
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let expiry = nowMs + 30 * 24 * 60 * 60 * 1000
        return MeshIdentitySummary(
            ownerPeerId: ownerPeer,
            ownerPublicKeyHex: ownerPeer,
            shortFingerprint: "owner000",
            certExpiresAtMs: expiry,
            peerCount: 1,
            rendezvousConfigured: true,
            rendezvousHost: "rendezvous.test",
            knownPeers: [
                MeshPeerSummary(
                    peerId: peerId,
                    shortFingerprint: "peera111",
                    label: "orcrist",
                    trustTier: "owner_node",
                    directAddrs: ["127.0.0.1:41001"],
                    relayUrl: "https://relay.test",
                    endpointEpochMs: nowMs,
                    certExpiresAtMs: expiry
                )
            ]
        )
    }

    private static func makeQuestionInboxItem(
        id: String = "card-q1",
        swarmId: String = "sw-alpha",
        peerId: String = SliceBTests.peerA,
        allowFreeform: Bool = false
    ) throws -> MobileInboxItem {
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let json: JSONValue = .object([
            "id": .string(id),
            "item_kind": .string("question"),
            "title": .string("Pick deployment lane"),
            "subtitle": .string("coordinator · sw-alpha"),
            "summary": .string("Choose lane"),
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
                "allow_freeform": .bool(allowFreeform),
                "multi_select": .bool(false),
                "choices": .array([
                    .object(["id": .string("opt_a"), "label": .string("Canary")]),
                    .object(["id": .string("opt_b"), "label": .string("Blue/Green")])
                ]),
                "actions": .array([]),
                "response_count": .int(0)
            ])
        ])
        return try json.decode(MobileInboxItem.self)
    }

    // MARK: - IOS-03 (P1): Offline answers lose structured Card choices

    @Test("IOS-03: Offline sendCardResponse preserves selected_choices and optional body separately without clobbering choices")
    func ios03OfflineCardResponsePreservesStructuredChoices() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeSingleNodeSummary(),
            statuses: [Self.peerA: .offlineNote(rendezvousReachable: true)]
        )
        store.activeNodePeerId = Self.peerA

        var capturedPayloads: [JSONValue] = []
        store.connectionManager.testHooks = .init(
            sendOfflineNote: { _, payload, _ in
                capturedPayloads.append(payload)
                return SendOfflineNoteResponse(seq: UInt64(capturedPayloads.count), noteId: "note-\(capturedPayloads.count)")
            }
        )

        // 1. Choice-only answer on allow_freeform == false Question card:
        //    MUST carry selected_choices and MUST NOT smuggle choices into `body`!
        let choiceOnlyCard = try Self.makeQuestionInboxItem(id: "card-choice-only", allowFreeform: false)
        let ok1 = await store.sendCardResponse(item: choiceOnlyCard, choiceIds: ["opt_a"], text: nil)
        #expect(ok1 == true)

        // 2. Choice + freeform comment on allow_freeform == true Question card:
        //    MUST preserve BOTH selected_choices AND body!
        let comboCard = try Self.makeQuestionInboxItem(id: "card-combo", allowFreeform: true)
        let ok2 = await store.sendCardResponse(item: comboCard, choiceIds: ["opt_a"], text: "deploy after CI")
        #expect(ok2 == true)

        #expect(capturedPayloads.count == 2)

        let action1 = capturedPayloads[0].objectValue?["action"]?.objectValue
        #expect(action1?["action"]?.stringValue == "card_respond")
        #expect(action1?["card_id"]?.stringValue == "card-choice-only")
        #expect(action1?["selected_choices"]?.arrayValue?.compactMap(\.stringValue) == ["opt_a"])
        #expect(action1?["body"] == nil)

        let action2 = capturedPayloads[1].objectValue?["action"]?.objectValue
        #expect(action2?["action"]?.stringValue == "card_respond")
        #expect(action2?["card_id"]?.stringValue == "card-combo")
        #expect(action2?["selected_choices"]?.arrayValue?.compactMap(\.stringValue) == ["opt_a"])
        #expect(action2?["body"]?.stringValue == "deploy after CI")
    }

    // MARK: - IOS-04 (P2): An offline Board post loses its Urgent flag

    @Test("IOS-04: Offline Board post preserves urgent=true and omits urgent when false")
    func ios04OfflineBoardPostPreservesUrgentFlag() async {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeSingleNodeSummary(),
            statuses: [Self.peerA: .offlineNote(rendezvousReachable: true)]
        )
        store.activeNodePeerId = Self.peerA

        var capturedPayloads: [JSONValue] = []
        store.connectionManager.testHooks = .init(
            sendOfflineNote: { _, payload, _ in
                capturedPayloads.append(payload)
                return SendOfflineNoteResponse(seq: UInt64(capturedPayloads.count), noteId: "note-b-\(capturedPayloads.count)")
            }
        )

        let target = ChatTarget.swarmBoard(nodePeerId: Self.peerA, swarmId: "sw-alpha", label: "alpha")
        let thread = store.chatThreads.thread(for: target)

        // Urgent offline board post
        thread.draftText = "halt rollout now"
        thread.boardMentions = ["coordinator"]
        thread.boardUrgent = true
        await store.sendMessage(for: target)

        // Non-urgent offline board post
        thread.draftText = "status check"
        thread.boardMentions = []
        thread.boardUrgent = false
        await store.sendMessage(for: target)

        #expect(capturedPayloads.count == 2)

        let urgentAction = capturedPayloads[0].objectValue?["action"]?.objectValue
        #expect(urgentAction?["action"]?.stringValue == "board_post")
        #expect(urgentAction?["swarm_id"]?.stringValue == "sw-alpha")
        #expect(urgentAction?["body"]?.stringValue == "halt rollout now")
        #expect(urgentAction?["urgent"]?.boolValue == true)

        let normalAction = capturedPayloads[1].objectValue?["action"]?.objectValue
        #expect(normalAction?["action"]?.stringValue == "board_post")
        #expect(normalAction?["body"]?.stringValue == "status check")
        #expect(normalAction?["urgent"] == nil)
    }

    // MARK: - IOS-05 (P1): A rejected live prompt loses its draft

    @Test("IOS-05: Non-transport RPC error restores draft, board mentions, urgent flag, and handoff card while transport error still queues offline note")
    func ios05RejectedLivePromptRestoresDraftAndTransportStillQueuesOffline() async throws {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeSingleNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 8)]
        )
        store.activeNodePeerId = Self.peerA

        var offlinePayloads: [JSONValue] = []
        var failWithTransport = false
        store.connectionManager.testHooks = .init(
            rpcCall: { _, _, _, _ in
                if failWithTransport {
                    throw EpsilonFFIError.ffiError(code: "transport_error", message: "peer went to sleep")
                }
                throw EpsilonFFIError.rpcError(
                    MeshRpcError(
                        code: "not_found",
                        rpcCode: -32004,
                        message: "session not found",
                        data: nil
                    )
                )
            },
            sendOfflineNote: { _, payload, _ in
                offlinePayloads.append(payload)
                return SendOfflineNoteResponse(seq: 1, noteId: "note-fallback-1")
            }
        )

        // 1. Live Board post rejected by non-transport RPC error -> draft, mentions, urgent MUST restore!
        let boardTarget = ChatTarget.swarmBoard(nodePeerId: Self.peerA, swarmId: "sw-alpha", label: "alpha")
        let boardThread = store.chatThreads.thread(for: boardTarget)
        boardThread.draftText = "keep this important draft"
        boardThread.boardMentions = ["coordinator", "maker-a"]
        boardThread.boardUrgent = true

        await store.sendMessage(for: boardTarget)

        #expect(boardThread.draftText == "keep this important draft")
        #expect(boardThread.boardMentions == ["coordinator", "maker-a"])
        #expect(boardThread.boardUrgent == true)
        #expect(boardThread.threadError?.contains("session not found") == true)
        #expect(offlinePayloads.isEmpty)

        // 2. Live CoS prompt with handoff card rejected by non-transport RPC error -> restores draft + handoff card!
        let cosTarget = ChatTarget.chiefOfStaff(nodePeerId: Self.peerA)
        let cosThread = store.chatThreads.thread(for: cosTarget)
        let handoffCard = try Self.makeQuestionInboxItem(id: "card-handoff-1")
        cosThread.draftText = "please analyze this"
        cosThread.activeHandoffCard = handoffCard

        await store.sendMessage(for: cosTarget)

        #expect(cosThread.draftText == "please analyze this")
        #expect(cosThread.activeHandoffCard?.id == "card-handoff-1")
        #expect(cosThread.threadError?.contains("session not found") == true)
        #expect(offlinePayloads.isEmpty)

        // 3. Transport error MUST fall through to offline note queue and NOT restore draft!
        failWithTransport = true
        cosThread.draftText = "queue me offline"
        cosThread.activeHandoffCard = nil

        await store.sendMessage(for: cosTarget)

        #expect(cosThread.draftText.isEmpty)
        #expect(offlinePayloads.count == 1)
        #expect(cosThread.offlineNotes.count == 1)
        #expect(cosThread.offlineNotes.first?.state == .waitingForNode)
    }

    // MARK: - IOS-06 (P1): An unrelated reply hides an undelivered offline note

    @Test("IOS-06: Offline notes are only reconciled by exact newer committed user messages; failed notes and unrelated/older/assistant replies never hide them")
    func ios06UnrelatedRepliesNeverHideOfflineNotes() {
        let target = ChatTarget.chiefOfStaff(nodePeerId: Self.peerA)
        let thread = ChatThreadState(target: target)
        let noteCreatedMs: UInt64 = 1_700_000_100_000

        let failedNote = OfflineNoteBubble(
            idempotencyKey: "k-failed",
            noteId: "n-failed",
            nodeLabel: "orcrist",
            rawText: "ok",
            createdAtMs: noteCreatedMs,
            state: .failed,
            errorMessage: "timeout"
        )
        let waitingNote = OfflineNoteBubble(
            idempotencyKey: "k-waiting",
            noteId: "n-waiting",
            nodeLabel: "orcrist",
            rawText: "ok",
            createdAtMs: noteCreatedMs,
            state: .waitingForNode
        )
        thread.upsertOfflineNote(failedNote)
        thread.upsertOfflineNote(waitingNote)
        #expect(thread.offlineNotes.count == 2)

        // 1. Assistant reply containing substring "ok" ("looks good") -> MUST NOT dismiss either note!
        thread.appendCommittedMessage(
            ChatMessage(
                id: "ent-asst-1",
                role: .assistant,
                senderLabel: "Chief of Staff",
                rawText: "looks good",
                tsMs: noteCreatedMs + 5_000
            )
        )
        #expect(thread.offlineNotes.count == 2)

        // 2. Assistant reply with exact text "ok" -> MUST NOT dismiss either note!
        thread.appendCommittedMessage(
            ChatMessage(
                id: "ent-asst-2",
                role: .assistant,
                senderLabel: "Chief of Staff",
                rawText: "ok",
                tsMs: noteCreatedMs + 6_000
            )
        )
        #expect(thread.offlineNotes.count == 2)

        // 3. Historical user message "ok" older than note.createdAtMs -> MUST NOT dismiss!
        thread.appendCommittedMessage(
            ChatMessage(
                id: "ent-user-old",
                role: .user,
                rawText: "ok",
                tsMs: noteCreatedMs - 60_000
            )
        )
        #expect(thread.offlineNotes.count == 2)

        // 4. User message with unknown/0 timestamp -> MUST NOT dismiss `.waitingForNode`!
        thread.appendCommittedMessage(
            ChatMessage(
                id: "ent-user-zero",
                role: .user,
                rawText: "ok",
                tsMs: 0
            )
        )
        #expect(thread.offlineNotes.count == 2)

        // 5. Newer user message containing substring "ok" ("looks good") -> MUST NOT dismiss!
        thread.appendCommittedMessage(
            ChatMessage(
                id: "ent-user-sub",
                role: .user,
                rawText: "looks good",
                tsMs: noteCreatedMs + 10_000
            )
        )
        #expect(thread.offlineNotes.count == 2)

        // 6. Newer committed user message with EXACT text "ok" and tsMs >= createdAtMs:
        //    MUST dismiss ONLY `.waitingForNode`, keeping `.failed` visible!
        thread.appendCommittedMessage(
            ChatMessage(
                id: "ent-user-exact",
                role: .user,
                rawText: "ok",
                tsMs: noteCreatedMs + 15_000
            )
        )
        #expect(thread.offlineNotes.count == 1)
        #expect(thread.offlineNotes.first?.idempotencyKey == "k-failed")
        #expect(thread.offlineNotes.first?.state == .failed)
    }

    // MARK: - IOS-07 (P2): One live Board post can display twice after refresh

    @Test("IOS-07: Live board.post parses nested entry.seq so board.tail refresh and boardPosted event never duplicate the bubble")
    func ios07LiveBoardPostDoesNotDuplicateOnRefreshOrEvent() async {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeSingleNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 5)]
        )
        store.activeNodePeerId = Self.peerA

        let swarmId = "sw-board-dedup"
        let postedTsMs: UInt64 = 1_700_000_000_000
        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, _, _ in
                switch method {
                case "board.post":
                    // Exact daemon wire shape: nested `entry.seq` with NO top-level `seq`!
                    return .object([
                        "entry": .object([
                            "seq": .uint(1),
                            "from": .string("user"),
                            "body": .string("hi board"),
                            "ts_ms": .uint(postedTsMs)
                        ]),
                        "wake_ups": .array([])
                    ])
                case "board.tail":
                    return .object([
                        "swarm_id": .string(swarmId),
                        "last_seq": .uint(1),
                        "messages": .array([
                            .object([
                                "seq": .uint(1),
                                "from": .string("user"),
                                "body": .string("hi board"),
                                "mentions": .array([]),
                                "ts_ms": .uint(postedTsMs)
                            ])
                        ])
                    ])
                case "swarm.tree":
                    return .object(["tree": .array([])])
                default:
                    return .object([:])
                }
            }
        )

        let target = ChatTarget.swarmBoard(nodePeerId: Self.peerA, swarmId: swarmId, label: "dedup")
        let thread = store.chatThreads.thread(for: target)
        thread.draftText = "hi board"

        await store.sendMessage(for: target)
        #expect(thread.committedMessages.count == 1)
        #expect(thread.committedMessages.first?.id == "board-\(swarmId)-1")

        // Hydrate via `board.tail` (simulating refresh / re-selecting board)
        await store.hydrateTargetHistory(target)
        #expect(thread.committedMessages.count == 1)
        #expect(thread.committedMessages.first?.id == "board-\(swarmId)-1")

        // Also emit live `boardPosted` event with seq == 1
        store.chatThreads.ingestDaemonEvent(
            peerId: Self.peerA,
            event: .boardPosted(
                swarmId: swarmId,
                seq: 1,
                from: "user",
                body: "hi board",
                mentions: [],
                tsMs: postedTsMs
            ),
            activeTarget: target
        )
        #expect(thread.committedMessages.count == 1)
        #expect(thread.committedMessages.first?.id == "board-\(swarmId)-1")
    }

    // MARK: - IOS-08 (P2): A subscribed session can echo the user's prompt as a duplicate

    @Test("IOS-08: Live subscribed session deduplicates echoed user prompt in both normal order and reverse race order")
    func ios08SubscribedSessionPromptEchoDeduplicatedBothOrders() async {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeSingleNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 5)]
        )
        store.activeNodePeerId = Self.peerA

        let agentSessionId = "sess-agent-08"
        let agentTarget = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "maker-a",
            sessionId: agentSessionId
        )
        let cosSessionId = "sess-cos-08"
        let cosTarget = ChatTarget.chiefOfStaff(nodePeerId: Self.peerA)
        store.chatThreads.registerChiefOfStaffSession(nodePeerId: Self.peerA, sessionId: cosSessionId)

        let agentThread = store.chatThreads.thread(for: agentTarget)
        let cosThread = store.chatThreads.thread(for: cosTarget)

        var emitEventBeforeRpcReturns = false
        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, params, _ in
                if method == "session.prompt" {
                    if emitEventBeforeRpcReturns {
                        let promptText = params.objectValue?["text"]?.stringValue ?? ""
                        store.chatThreads.ingestDaemonEvent(
                            peerId: Self.peerA,
                            event: .sessionEntryAppended(
                                sessionId: agentSessionId,
                                entryId: "ent-reverse-100",
                                role: "user",
                                text: promptText,
                                tsMs: UInt64(Date().timeIntervalSince1970 * 1000)
                            ),
                            activeTarget: agentTarget
                        )
                    }
                    return .object(["session_id": .string(agentSessionId), "accepted": .bool(true)])
                }
                if method == "user_agent.prompt" {
                    return .object(["session_id": .string(cosSessionId), "accepted": .bool(true)])
                }
                return .object([:])
            },
            subscribeEvents: { _, _, _ in .object(["ok": .bool(true)]) }
        )

        // 1. Normal order on `.agentSession`: optimistic local bubble appended first, then event arrives.
        emitEventBeforeRpcReturns = false
        agentThread.draftText = "run cargo check"
        await store.sendMessage(for: agentTarget)
        #expect(agentThread.committedMessages.count == 1)
        #expect(agentThread.committedMessages[0].isOptimisticLocal == true)

        store.chatThreads.ingestDaemonEvent(
            peerId: Self.peerA,
            event: .sessionEntryAppended(
                sessionId: agentSessionId,
                entryId: "ent-99",
                role: "user",
                text: "run cargo check",
                tsMs: UInt64(Date().timeIntervalSince1970 * 1000)
            ),
            activeTarget: agentTarget
        )
        #expect(agentThread.committedMessages.count == 1)
        #expect(agentThread.committedMessages[0].id == "ent-99")
        #expect(agentThread.committedMessages[0].isOptimisticLocal == false)

        // 2. Reverse race order on `.agentSession`: event arrives BEFORE `session.prompt` RPC returns!
        emitEventBeforeRpcReturns = true
        agentThread.draftText = "now run nextest"
        await store.sendMessage(for: agentTarget)
        #expect(agentThread.committedMessages.count == 2)
        #expect(agentThread.committedMessages[1].id == "ent-reverse-100")
        #expect(agentThread.committedMessages[1].isOptimisticLocal == false)

        // 3. Normal order on `.chiefOfStaff`
        cosThread.draftText = "summarize blockers"
        await store.sendMessage(for: cosTarget)
        #expect(cosThread.committedMessages.count == 1)

        store.chatThreads.ingestDaemonEvent(
            peerId: Self.peerA,
            event: .sessionEntryAppended(
                sessionId: cosSessionId,
                entryId: "ent-cos-1",
                role: "user",
                text: "summarize blockers",
                tsMs: UInt64(Date().timeIntervalSince1970 * 1000)
            ),
            activeTarget: cosTarget
        )
        #expect(cosThread.committedMessages.count == 1)
        #expect(cosThread.committedMessages[0].id == "ent-cos-1")
    }

    // MARK: - IOS-10 (P2): Live system notices are attributed to the Agent

    @Test("IOS-10: Live system_notice entries map to .system with system label matching hydrated transcript snapshots")
    func ios10LiveSystemNoticeNotAttributedToAgent() throws {
        let store = CompanionStore(isPreviewMode: false)
        let sessionId = "sess-sys-10"
        let target = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "maker-b",
            sessionId: sessionId
        )
        let thread = store.chatThreads.thread(for: target)

        // Parse exact daemon `session_entry_appended` wire frame for `system_notice`
        let noticeTsMs: UInt64 = 1_700_000_500_000
        let rawEvent: JSONValue = .object([
            "type": .string("session_entry_appended"),
            "session_id": .string(sessionId),
            "entry": .object([
                "id": .string("ent-sys-1"),
                "ts_ms": .uint(noticeTsMs),
                "kind": .object([
                    "type": .string("system_notice"),
                    "kind": .string("stall_check"),
                    "source": .string("Watchdog"),
                    "body": .string("Worker has been idle for 5m.")
                ])
            ])
        ])
        let rawEventJson = String(decoding: try JSONEncoder().encode(rawEvent), as: UTF8.self)
        let parsed = DaemonEventPayload.decode(eventType: "session_entry_appended", eventJson: rawEventJson)
        store.chatThreads.ingestDaemonEvent(peerId: Self.peerA, event: parsed, activeTarget: target)

        #expect(thread.committedMessages.count == 1)
        let liveMsg = thread.committedMessages[0]
        #expect(liveMsg.role == .system)
        #expect(liveMsg.senderLabel == "Watchdog")
        #expect(liveMsg.senderLabel != "maker-b")
        #expect(liveMsg.senderLabel != "Chief of Staff")

        // Also verify empty-source system_notice defaults to "System" (not agent name or nil)
        let rawNoSource: JSONValue = .object([
            "type": .string("session_entry_appended"),
            "session_id": .string(sessionId),
            "entry": .object([
                "id": .string("ent-sys-2"),
                "ts_ms": .uint(noticeTsMs + 1_000),
                "kind": .object([
                    "type": .string("system_notice"),
                    "kind": .string("info"),
                    "source": .string(""),
                    "body": .string("Daemon resumed session.")
                ])
            ])
        ])
        let rawNoSourceJson = String(decoding: try JSONEncoder().encode(rawNoSource), as: UTF8.self)
        store.chatThreads.ingestDaemonEvent(
            peerId: Self.peerA,
            event: DaemonEventPayload.decode(eventType: "session_entry_appended", eventJson: rawNoSourceJson),
            activeTarget: target
        )
        #expect(thread.committedMessages.count == 2)
        #expect(thread.committedMessages[1].role == .system)
        #expect(thread.committedMessages[1].senderLabel == "System")

        // Hydrate the same entries via `applyTranscriptSnapshot` and verify exact role & label parity!
        let snapshotJSON: JSONValue = .object([
            "session_id": .string(sessionId),
            "items": .array([
                .object([
                    "item": .string("system_notice"),
                    "id": .string("ent-sys-1"),
                    "kind": .string("stall_check"),
                    "source": .string("Watchdog"),
                    "body": .string("Worker has been idle for 5m.")
                ]),
                .object([
                    "item": .string("system_notice"),
                    "id": .string("ent-sys-2"),
                    "kind": .string("info"),
                    "source": .string(""),
                    "body": .string("Daemon resumed session.")
                ])
            ]),
            "turn_artifacts": .array([]),
            "show_trace": .bool(false),
            "has_older_entries": .bool(false),
            "loading_older_entries": .bool(false),
            "session_loading": .bool(false),
            "transcript_version": .uint(1)
        ])
        let snapshot = try snapshotJSON.decode(TranscriptSnapshotDTO.self)
        thread.applyTranscriptSnapshot(
            snapshot,
            senderLabel: "maker-b",
            timestampsByEntryId: ["ent-sys-1": noticeTsMs, "ent-sys-2": noticeTsMs + 1_000]
        )
        #expect(thread.committedMessages.count == 2)
        #expect(thread.committedMessages[0].role == .system)
        #expect(thread.committedMessages[0].senderLabel == "Watchdog")
        #expect(thread.committedMessages[1].role == .system)
        #expect(thread.committedMessages[1].senderLabel == "System")
    }

    // MARK: - IOS-13 (P3): Historical assistant replies are dated "just now"

    @Test("IOS-13: Hydrating historical session preserves original entry timestamps and timestamp 0 never renders as 'just now'")
    func ios13HistoricalAssistantRepliesPreserveRealTimestamps() async {
        let store = CompanionStore(isPreviewMode: false)
        store.connectionManager.configureForTesting(
            summary: Self.makeSingleNodeSummary(),
            statuses: [Self.peerA: .directQuic(rttMs: 5)]
        )
        store.activeNodePeerId = Self.peerA

        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let nowMs = UInt64(now.timeIntervalSince1970 * 1000)
        let dayOldMs = nowMs - 86_400_000
        let sessionId = "sess-history-13"

        store.connectionManager.testHooks = .init(
            rpcCall: { _, method, _, _ in
                guard method == "session.open" else { return .object([:]) }
                return .object([
                    "session": .object([
                        "session_id": .string(sessionId),
                        "state": .string("idle")
                    ]),
                    "entries": .array([
                        .object([
                            "id": .string("ent-u1"),
                            "ts_ms": .uint(dayOldMs - 1_000),
                            "kind": .object([
                                "type": .string("user_message"),
                                "text": .string("What shipped yesterday?")
                            ])
                        ]),
                        .object([
                            "id": .string("ent-a1"),
                            "parent_id": .string("ent-u1"),
                            "ts_ms": .uint(dayOldMs),
                            "kind": .object([
                                "type": .string("assistant_turn"),
                                "parts": .array([
                                    .object([
                                        "kind": .string("text"),
                                        "text": .string("Slice A shipped cleanly.")
                                    ])
                                ])
                            ])
                        ])
                    ]),
                    "has_more": .bool(false),
                    "total_entries": .uint(2)
                ])
            }
        )

        let target = ChatTarget.agentSession(
            nodePeerId: Self.peerA,
            swarmId: "sw-alpha",
            agentName: "coordinator",
            sessionId: sessionId
        )
        await store.hydrateTargetHistory(target)

        let thread = store.chatThreads.thread(for: target)
        let assistantMsg = thread.committedMessages.first { $0.id == "ent-a1" }
        #expect(assistantMsg != nil)
        #expect(assistantMsg?.tsMs == dayOldMs)
        #expect(CalmFormat.optionalRelativeTime(fromMs: assistantMsg?.tsMs ?? 0, now: now) == "1d ago")
        #expect(CalmFormat.relativeTime(fromMs: assistantMsg?.tsMs ?? 0, now: now) == "1d ago")

        // Missing / 0 timestamp MUST NOT format as "just now"
        #expect(CalmFormat.optionalRelativeTime(fromMs: 0, now: now) == nil)
        #expect(CalmFormat.relativeTime(fromMs: 0, now: now) != "just now")
        #expect(CalmFormat.relativeTime(fromMs: 0, now: now).isEmpty)
    }
}
#endif
