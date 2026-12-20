import Foundation
import Testing
@testable import EpsilonShared

private func loadUiModelGoldenFixture(_ name: String) throws -> Data {
    guard let url = Bundle.module.url(
        forResource: name,
        withExtension: "json",
        subdirectory: "Fixtures/ui_model_sections"
    ) else {
        throw CocoaError(.fileNoSuchFile)
    }
    return try Data(contentsOf: url)
}

// MARK: - 1. Golden JSON Schema Parity (ALL 18 Fixtures — Runs in FFI & Nix Sandbox Modes)

@Suite("UiModel 20 Golden JSON Section Fixtures")
struct UiModelGoldenFixtureTests {
    @Test("All 20 golden ui_model_sections JSON fixtures decode cleanly with verified fields")
    func decodeAll20GoldenSectionFixtures() throws {
        let decoder = JSONDecoder()

        // 1. agents_roster.json
        let agentsRoster = try decoder.decode(AgentsRosterViewDTO.self, from: try loadUiModelGoldenFixture("agents_roster"))
        #expect(agentsRoster.statusFilter == "all")
        #expect(agentsRoster.activeCount == 0)
        #expect(agentsRoster.rows.isEmpty)
        #expect(agentsRoster.swarmTitle == "")
        #expect(agentsRoster.workingCount == 0)
        #expect(agentsRoster.waitingCount == 0)
        #expect(agentsRoster.stoppedCount == 0)
        #expect(agentsRoster.killedCount == 0)
        #expect(agentsRoster.hiddenRetiredCount == 0)
        #expect(agentsRoster.maxDepth == 0)

        // 2. board.json
        let board = try decoder.decode(BoardViewDTO.self, from: try loadUiModelGoldenFixture("board"))
        #expect(board.artifactFilter == "all")
        #expect(board.visibleLimit == 40)
        #expect(board.writability.isWritable)

        // 3. composer.json
        let composer = try decoder.decode(ComposerViewDTO.self, from: try loadUiModelGoldenFixture("composer"))
        #expect(composer.text == "/in")
        #expect(composer.textVersion == 1)
        #expect(composer.busy == true)
        #expect(composer.writability.isWritable)

        // 4. conversation_header.json
        let header = try decoder.decode(ConversationHeaderViewDTO.self, from: try loadUiModelGoldenFixture("conversation_header"))
        #expect(header.sessionId == "sess-golden")
        #expect(header.sessionState == "streaming")
        #expect(header.modelConfig.model == "gemini-4-neon")
        #expect(header.availableModels.contains("gemini-2.5-pro"))
        #expect(header.targetNode == .local)
        #expect(header.streamPhase.phase == "live")
        #expect(header.streamPhase.lastSeenSeq == 0)
        #expect(header.writability.isWritable)

        // 5. diagnostics.json
        let diag = try decoder.decode(DiagnosticsViewDTO.self, from: try loadUiModelGoldenFixture("diagnostics"))
        #expect(diag.connection.isConnected)
        #expect(diag.open == false)
        #expect(diag.snapshotJson.contains("connected"))

        // 6. file_drawer.json
        let fileDrawer = try decoder.decode(FileDrawerViewDTO.self, from: try loadUiModelGoldenFixture("file_drawer"))
        #expect(fileDrawer.drawer.open == true)
        #expect(fileDrawer.drawer.mode == "rendered")
        #expect(fileDrawer.drawer.totalLines == 2)
        #expect(fileDrawer.drawer.uri?.contains("crates/epsilon-ui-model/src/lib.rs") == true)

        // 7. inbox.json
        let inbox = try decoder.decode(InboxViewDTO.self, from: try loadUiModelGoldenFixture("inbox"))
        #expect(inbox.badgeCount == 2)
        #expect(inbox.revision == 7)
        #expect(inbox.counts.needsApproval == 1)
        #expect(inbox.counts.questions == 1)
        #expect(inbox.counts.resolved == 1)
        #expect(inbox.visibleItems.map(\.id) == ["appr-1", "q-1"])
        #expect(inbox.visibleItems[0].tier == .needsApproval)
        #expect(inbox.visibleItems[1].tier == .questions)

        // 8. inspector.json
        let inspector = try decoder.decode(InspectorViewDTO.self, from: try loadUiModelGoldenFixture("inspector"))
        #expect(inspector.tab == "board")
        #expect(inspector.treeRows.count == 1)
        #expect(inspector.treeRows[0].entryId == "e-1")
        #expect(inspector.treeRows[0].kindBadge == "user")

        // 9. modal.json
        let modal = try decoder.decode(ModalViewDTO.self, from: try loadUiModelGoldenFixture("modal"))
        #expect(modal.activeModal == "none")
        #expect(modal.tasksFilter == "all")
        #expect(modal.treeRows.count == 1)

        // 10. palette.json
        let palette = try decoder.decode(PaletteViewDTO.self, from: try loadUiModelGoldenFixture("palette"))
        #expect(palette.open == false)
        #expect(palette.query == "")

        // 11. shell_chrome.json
        let shell = try decoder.decode(ShellChromeViewDTO.self, from: try loadUiModelGoldenFixture("shell_chrome"))
        #expect(shell.layoutMode == "desktop_three_pane")
        #expect(shell.route.route == "session")
        #expect(shell.route.sessionId == "sess-golden")
        #expect(shell.inboxBadgeCount == 2)
        #expect(shell.fileDrawerOpen == true)
        #expect(shell.revision == 14)
        #expect(shell.daemonConnected == true)
        #expect(shell.healthy == true)

        // 12. sidebar_tree.json
        let sidebar = try decoder.decode(SidebarTreeViewDTO.self, from: try loadUiModelGoldenFixture("sidebar_tree"))
        #expect(sidebar.inboxBadgeCount == 2)
        #expect(sidebar.activeAgentsCount == 0)
        #expect(sidebar.filterMode == .active)
        #expect(sidebar.showIdleProjects == false)
        #expect(sidebar.idleProjectsCount == 0)
        #expect(sidebar.sidebarQuery == "")
        #expect(sidebar.chiefOfStaffActive == false)
        #expect(sidebar.activeProjects.isEmpty)
        #expect(sidebar.idleProjects.isEmpty)
        #expect(sidebar.standaloneActiveSwarms.isEmpty)
        #expect(sidebar.standaloneIdleSwarms.isEmpty)

        // 13. slash_menu.json
        let slash = try decoder.decode(SlashMenuViewDTO.self, from: try loadUiModelGoldenFixture("slash_menu"))
        #expect(slash.visible == true)
        #expect(slash.items.map(\.name) == ["/thinking", "/inbox"])

        // 14. streaming_tail.json
        let tail = try decoder.decode(StreamingTailViewDTO.self, from: try loadUiModelGoldenFixture("streaming_tail"))
        #expect(tail.streaming == true)
        #expect(tail.sessionId == "sess-golden")
        #expect(tail.markdownSplit.frozenBlocks.count == 1)
        #expect(tail.markdownSplit.activeTail == "Streaming tail...")
        #expect(tail.turn?.streaming == true)

        // 15. toasts.json
        let toasts = try decoder.decode(ToastsViewDTO.self, from: try loadUiModelGoldenFixture("toasts"))
        #expect(toasts.active == nil)

        // 16. transcript.json
        let transcript = try decoder.decode(TranscriptSnapshotDTO.self, from: try loadUiModelGoldenFixture("transcript"))
        #expect(transcript.sessionId == "sess-golden")
        #expect(transcript.transcriptVersion == 4)
        #expect(transcript.items.count == 2)
        if case .userMessage(let id, let text, _) = transcript.items[0] {
            #expect(id == "e-1")
            #expect(text == "Summarize the unified UI model status.")
        } else {
            Issue.record("Expected userMessage at transcript.items[0]")
        }
        if case .assistantTurn(let turn) = transcript.items[1] {
            #expect(turn.streaming == true)
            #expect(turn.text.contains("Unified UI model is active."))
        } else {
            Issue.record("Expected assistantTurn at transcript.items[1]")
        }

        // 17. ui_update.json
        let update = try decoder.decode(UiUpdateDTO.self, from: try loadUiModelGoldenFixture("ui_update"))
        #expect(update.dirty.contains(.voiceBar))
        #expect(update.effects.count == 1)
        #expect(update.effects[0].effect == "voice")
        #expect(update.effects[0].command?["effect"] == .string("open_duplex_session"))

        // 18. voice_bar.json
        let voice = try decoder.decode(VoiceBarViewDTO.self, from: try loadUiModelGoldenFixture("voice_bar"))
        #expect(voice.visible == true)
        #expect(voice.active == true)
        #expect(voice.phase.phase == "live")
        #expect(voice.phase.provider == "openai-realtime")
        #expect(voice.phase.sampleRateHz == 24000)
        #expect(voice.phase.partialUserTranscript == "Check inbox")

        // 19. iui.json
        let iui = try decoder.decode(IuiViewDTO.self, from: try loadUiModelGoldenFixture("iui"))
        #expect(iui.sessionId == "sess-golden")
        #expect(iui.blocks.count == 1)
        #expect(iui.blocks[0].blockId == "stream:sess-golden:b0")
        #expect(iui.blocks[0].tier == 1)
        #expect(iui.blocks[0].htmlSandboxOptedIn == false)
        #expect(iui.blocks[0].rendered.totalNodes == 1)
        #expect(iui.blocks[0].fallbackMarkdown.contains("Status"))

        // 20. onboarding.json
        let onboarding = try decoder.decode(OnboardingViewDTO.self, from: try loadUiModelGoldenFixture("onboarding"))
        #expect(onboarding.stage == "stage1_provider_setup")
        #expect(onboarding.stageIndex == 1)
        #expect(onboarding.totalSteps == 4)
        #expect(onboarding.daemonConnected == true)
        #expect(onboarding.healthy == true)
        #expect(onboarding.steps.count == 4)
        #expect(onboarding.emptyState.kind == "provider_not_configured")
        #expect(onboarding.emptyState.title != "All clear")
    }

    @Test("Enriched project-first SidebarTreeViewDTO and tree-rail AgentsRosterViewDTO decode cleanly")
    func decodeEnrichedProjectFirstSidebarAndOrgTreeDTOs() throws {
        let decoder = JSONDecoder()

        let sidebarJSON = """
        {
          "projects": [],
          "standalone_swarms": [],
          "solo_sessions": [],
          "reflection_sessions": [],
          "show_reflections": false,
          "active_agents_count": 3,
          "inbox_badge_count": 1,
          "mesh_nodes_online": 2,
          "mesh_nodes_total": 2,
          "active_projects": [
            {
              "slug": "epsilon",
              "name": "Epsilon Core",
              "is_remote_only": false,
              "repo_path": "/code/epsilon",
              "sessions": [
                {
                  "session_id": "sess-direct-1",
                  "title": "Direct Fix",
                  "workspace_path": "/code/epsilon",
                  "state": "streaming",
                  "project_key": "epsilon"
                }
              ],
              "swarms": [],
              "active_swarms": [
                {
                  "key": { "swarm_id": "ui-tree-craft" },
                  "swarm_id": "ui-tree-craft",
                  "title": "UI Tree Craft",
                  "project": "epsilon",
                  "active_member_count": 2,
                  "total_member_count": 3,
                  "unread_mentions": 1,
                  "collapsed": false,
                  "show_retired_workers": false,
                  "hidden_retired_count": 1,
                  "working_count": 1,
                  "waiting_count": 1,
                  "retired_count": 1,
                  "is_active": true,
                  "board_seq": 12,
                  "visible_rows": [
                    {
                      "name": "coordinator",
                      "session_id": "s0",
                      "state": "waiting",
                      "depth": 0,
                      "prefix": "",
                      "is_selected": false,
                      "role_label": "Coordinator",
                      "has_children": true,
                      "is_last_sibling": true,
                      "ancestor_continuations": [],
                      "active_descendant_count": 1,
                      "total_descendant_count": 2,
                      "unread_mentions": 0,
                      "is_active": true,
                      "is_retired": false,
                      "is_collapsed": false
                    },
                    {
                      "name": "dir-ui",
                      "session_id": "s1",
                      "state": "working",
                      "parent": "coordinator",
                      "depth": 1,
                      "prefix": "└─ ",
                      "is_selected": true,
                      "role_label": "Director",
                      "has_children": true,
                      "is_last_sibling": true,
                      "ancestor_continuations": [false],
                      "active_descendant_count": 1,
                      "total_descendant_count": 1,
                      "unread_mentions": 1,
                      "is_active": true,
                      "is_retired": false,
                      "is_collapsed": true
                    }
                  ]
                }
              ],
              "idle_swarms": [],
              "active_agent_count": 3,
              "total_agent_count": 4,
              "active_swarm_count": 1,
              "idle_swarm_count": 0,
              "active_session_count": 1,
              "is_idle": false,
              "collapsed": false,
              "show_idle_swarms": false
            }
          ],
          "idle_projects": [],
          "idle_projects_count": 0,
          "show_idle_projects": false,
          "filter_mode": "active",
          "sidebar_query": "",
          "chief_of_staff_active": true,
          "standalone_active_swarms": [],
          "standalone_idle_swarms": []
        }
        """

        let sidebar = try decoder.decode(SidebarTreeViewDTO.self, from: Data(sidebarJSON.utf8))
        #expect(sidebar.filterMode == .active)
        #expect(sidebar.chiefOfStaffActive == true)
        #expect(sidebar.activeProjects.count == 1)
        let proj = sidebar.activeProjects[0]
        #expect(proj.name == "Epsilon Core")
        #expect(proj.repoPath == "/code/epsilon")
        #expect(proj.sessions.count == 1)
        #expect(proj.sessions[0].projectKey == "epsilon")
        #expect(proj.activeSwarms.count == 1)
        let sw = proj.activeSwarms[0]
        #expect(sw.isActive == true)
        #expect(sw.boardSeq == 12)
        #expect(sw.workingCount == 1)
        #expect(sw.waitingCount == 1)
        #expect(sw.retiredCount == 1)
        #expect(sw.visibleRows.count == 2)
        #expect(sw.visibleRows[1].roleLabel == "Director")
        #expect(sw.visibleRows[1].isCollapsed == true)
        #expect(sw.visibleRows[1].ancestorContinuations == [false])
        #expect(sw.visibleRows[1].unreadMentions == 1)

        let rosterJSON = """
        {
          "swarm_key": { "swarm_id": "ui-tree-craft" },
          "rows": [],
          "show_retired": false,
          "query": "",
          "status_filter": "all",
          "active_count": 2,
          "total_count": 3,
          "swarm_title": "UI Tree Craft",
          "project_slug": "epsilon",
          "host_label": "dev-box",
          "working_count": 1,
          "waiting_count": 1,
          "stopped_count": 1,
          "killed_count": 0,
          "hidden_retired_count": 1,
          "max_depth": 2,
          "selected_member": "dir-ui"
        }
        """
        let roster = try decoder.decode(AgentsRosterViewDTO.self, from: Data(rosterJSON.utf8))
        #expect(roster.swarmTitle == "UI Tree Craft")
        #expect(roster.projectSlug == "epsilon")
        #expect(roster.hostLabel == "dev-box")
        #expect(roster.workingCount == 1)
        #expect(roster.waitingCount == 1)
        #expect(roster.stoppedCount == 1)
        #expect(roster.killedCount == 0)
        #expect(roster.hiddenRetiredCount == 1)
        #expect(roster.maxDepth == 2)
        #expect(roster.selectedMember == "dir-ui")
    }
}

// MARK: - 2. Live Rust UiModelFFIBridge C-ABI Integration Tests

#if canImport(EpsilonMobileFFI)
@Suite("Live Rust UiModelFFIBridge C-ABI Integration Tests")
struct UiModelLiveFFITests {
    @Test("Bootstrap emits canonical RPC + Global Subscribe effects and all 17 sections read cleanly")
    func bootstrapAndReadAll17Sections() throws {
        let model = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)
        let update = try model.bootstrap()

        #expect(update.dirty == .allSections)
        let methods = Set(update.effects.compactMap(\.method))
        #expect(methods.contains("inbox.list"))
        #expect(methods.contains("mesh.gateway.snapshot"))
        #expect(methods.contains("project.list"))
        #expect(methods.contains("user_agent.status"))
        #expect(update.effects.contains(where: { $0.effect == "subscribe_events" && $0.scope == .global }))

        // Verify ALL 17 sections deserialize cleanly across the live Rust C-ABI
        let shell = try model.readShellChrome()
        #expect(shell.layoutMode == "desktop_three_pane")
        _ = try model.readSidebarTree()
        _ = try model.readInbox()
        _ = try model.readConversationHeader()
        _ = try model.readTranscript()
        _ = try model.readStreamingTail()
        _ = try model.readComposer()
        _ = try model.readSlashMenu()
        _ = try model.readBoard()
        _ = try model.readAgentsRoster()
        _ = try model.readInspector()
        _ = try model.readFileDrawer()
        _ = try model.readPalette()
        _ = try model.readModal()
        _ = try model.readDiagnostics()
        _ = try model.readVoiceBar()
        _ = try model.readToasts()
        _ = try model.readIui()
        _ = try model.readOnboarding()
    }

    @Test("5-tier Inbox ordering obeys Rust L0 cmp_inbox_projection_items and deterministic snooze clock (Bug #3)")
    func fiveTierInboxOrderingThroughRustFFI() throws {
        let nowMs: UInt64 = 1_700_000_000_000
        let model = try UiModelFFIBridge(capabilities: .macOS(), nowMs: nowMs)
        _ = try model.dispatchUiEvent(.object(["type": .string("open_inbox")]))
        let boot = try model.bootstrap()
        guard let inboxReqId = boot.effects.first(where: { $0.method == "inbox.list" })?.id else {
            Issue.record("Expected inbox.list effect from bootstrap")
            return
        }

        // Feed daemon L0-ordered projection items across approvals + questions + snooze via logical clock
        let l0Items: [JSONValue] = [
            .object([
                "id": .string("appr-urgent"),
                "approval_id": .string("appr-urgent"),
                "tier": .string("needs_approval"),
                "title": .string("Soonest Expiry"),
                "summary": .string(""),
                "status": .string("open"),
                "created_at_ms": .uint(1000),
                "updated_at_ms": .uint(1000),
                "expires_at_ms": .uint(500_000),
                "wake_on_activity": .bool(false),
            ]),
            .object([
                "id": .string("appr-later"),
                "approval_id": .string("appr-later"),
                "tier": .string("needs_approval"),
                "title": .string("Later Expiry"),
                "summary": .string(""),
                "status": .string("open"),
                "created_at_ms": .uint(1000),
                "updated_at_ms": .uint(5000),
                "expires_at_ms": .uint(900_000),
                "wake_on_activity": .bool(false),
            ]),
            .object([
                "id": .string("q-oldest"),
                "card_id": .string("q-oldest"),
                "card_kind": .string("question"),
                "tier": .string("questions"),
                "title": .string("Oldest Question"),
                "summary": .string(""),
                "status": .string("open"),
                "created_at_ms": .uint(1000),
                "updated_at_ms": .uint(1000),
                "wake_on_activity": .bool(false),
            ]),
            .object([
                "id": .string("q-newer"),
                "card_id": .string("q-newer"),
                "card_kind": .string("question"),
                "tier": .string("questions"),
                "title": .string("Newer Question"),
                "summary": .string(""),
                "status": .string("open"),
                "created_at_ms": .uint(2000),
                "updated_at_ms": .uint(2000),
                "wake_on_activity": .bool(false),
            ]),
        ]

        let applyUpdate = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(inboxReqId),
                "result": .object([
                    "projection": .object([
                        "items": .array(l0Items),
                        "generated_at_ms": .uint(nowMs),
                        "revision": .uint(1),
                    ]),
                ]),
            ]),
        ]))
        #expect(applyUpdate.dirty.contains(.inbox))

        let inbox = try model.readInbox()
        // Rust preserves L0 order verbatim (never clobbered newest-first!)
        #expect(inbox.visibleItems.map(\.id) == ["appr-urgent", "appr-later", "q-oldest", "q-newer"])
        #expect(inbox.badgeCount == 4)

        // Snooze uses UiModel's injected logical clock `nowMs` deterministically
        let snzUpd = try model.dispatchIntent(.object([
            "intent": .string("snooze_inbox_item"),
            "card_id": .string("q-oldest"),
            "duration_ms": .uint(3_600_000),
        ]))
        let triageEff = snzUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "inbox.triage" })
        #expect(triageEff?.params?["snoozed_until_ms"]?.uint64Value == nowMs + 3_600_000)
    }

    @Test("ADR 0024 fail-closed EphemeralVm and revoked peer writability via live Rust C-ABI (Bug #2)")
    func ephemeralVmAndRevokedWritabilityFailClosed() throws {
        let model = try UiModelFFIBridge(capabilities: .iOS(), nowMs: 1_700_000_000_000)
        let boot = try model.bootstrap()
        guard let gwReqId = boot.effects.first(where: { $0.method == "mesh.gateway.snapshot" })?.id else {
            Issue.record("Expected gateway effect from bootstrap")
            return
        }

        let localPeer = "0000000000000000000000000000000000000000000000000000000000000000"
        let devPeer = "1111111111111111111111111111111111111111111111111111111111111111"
        let vmPeer = "2222222222222222222222222222222222222222222222222222222222222222"
        let revokedPeer = "3333333333333333333333333333333333333333333333333333333333333333"

        _ = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(gwReqId),
                "result": .object([
                    "local_peer_id": .string(localPeer),
                    "generated_at_ms": .uint(1_700_000_000_000),
                    "nodes": .array([
                        .object([
                            "peer_id": .string(devPeer),
                            "label": .string("dev-box"),
                            "trust_tier": .string("dev_server"),
                            "is_local": .bool(false),
                            "online": .bool(true),
                            "health_state": .string("online"),
                            "swarms": .array([
                                .object([
                                    "swarm_id": .string("sw-dev"),
                                    "title": .string("Dev Swarm"),
                                    "base_repo_path": .string("/repo"),
                                    "created_at_ms": .uint(1000),
                                    "members": .object([:]),
                                ]),
                            ]),
                        ]),
                        .object([
                            "peer_id": .string(vmPeer),
                            "label": .string("ephem-vm"),
                            "trust_tier": .string("ephemeral_vm"),
                            "is_local": .bool(false),
                            "online": .bool(true),
                            "health_state": .string("online"),
                            "swarms": .array([
                                .object([
                                    "swarm_id": .string("sw-vm"),
                                    "title": .string("VM Swarm"),
                                    "base_repo_path": .string("/repo"),
                                    "created_at_ms": .uint(1000),
                                    "members": .object([:]),
                                ]),
                            ]),
                        ]),
                        .object([
                            "peer_id": .string(revokedPeer),
                            "label": .string("revoked-box"),
                            "trust_tier": .string("dev_server"),
                            "is_local": .bool(false),
                            "online": .bool(true),
                            "health_state": .string("revoked"),
                            "swarms": .array([]),
                        ]),
                    ]),
                ]),
            ]),
        ]))

        let diag = try model.readDiagnostics()
        let peerById = Dictionary(uniqueKeysWithValues: diag.peers.map { ($0.peerId, $0) })
        #expect(peerById[devPeer]?.writable == true)
        #expect(peerById[vmPeer]?.writable == false)
        #expect(peerById[revokedPeer]?.writable == false)

        // Opening the EphemeralVm swarm must mark BoardView fail-closed read-only!
        _ = try model.dispatchUiEvent(.object([
            "type": .string("open_swarm"),
            "swarm_id": .string("sw-vm"),
            "host_peer": .string(vmPeer),
        ]))
        let board = try model.readBoard()
        #expect(board.writability.isWritable == false)
        #expect(board.writability.reason?.reason == "ephemeral_vm_read_only")
    }

    @Test("60fps zero-JSON hot-patch delta draining + canonical user/assistant transcript folding (Bug #1)")
    func hotPatchDrainingAndTranscriptFolding() throws {
        let model = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)
        let openUpdate = try model.dispatchUiEvent(.object([
            "type": .string("open_session"),
            "session_id": .string("sess-hot"),
        ]))
        guard let openReqId = openUpdate.effects.first(where: { $0.method == "session.open" })?.id else {
            Issue.record("Expected session.open effect")
            return
        }

        // Feed historical user + assistant entries (Bug #1 previously dropped all assistant turns!)
        _ = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(openReqId),
                "result": .object([
                    "session": .object([
                        "session_id": .string("sess-hot"),
                        "title": .string("Hot Patch Test"),
                        "workspace_path": .string("/tmp"),
                        "state": .string("idle"),
                    ]),
                    "entries": .array([
                        .object([
                            "id": .string("e-user"),
                            "ts_ms": .uint(100),
                            "kind": .object(["type": .string("user_message"), "text": .string("Explain ADR 0025"), "mode": .string("follow_up")]),
                        ]),
                        .object([
                            "id": .string("e-asst"),
                            "parent_id": .string("e-user"),
                            "ts_ms": .uint(200),
                            "kind": .object([
                                "type": .string("assistant_turn"),
                                "parts": .array([
                                    .object(["kind": .string("text"), "text": .string("All 4 clients share one pure-Rust model.")]),
                                ]),
                            ]),
                        ]),
                    ]),
                ]),
            ]),
        ]))

        let transcript = try model.readTranscript()
        #expect(transcript.items.count == 2)
        if case .userMessage(let uid, let utext, _) = transcript.items[0] {
            #expect(uid == "e-user")
            #expect(utext == "Explain ADR 0025")
        } else {
            Issue.record("Expected userMessage at index 0")
        }
        if case .assistantTurn(let aturn) = transcript.items[1] {
            #expect(aturn.id == "e-asst")
            #expect(aturn.text == "All 4 clients share one pure-Rust model.")
        } else {
            Issue.record("Expected assistantTurn at index 1")
        }

        // Stream batched 60fps deltas and drain via zero-JSON flat binary slice
        let streamUpdate = try model.applyWireBatch([
            .object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("event"),
                    "seq": .uint(1),
                    "scope": .object(["kind": .string("session"), "id": .string("sess-hot")]),
                    "event": .object(["type": .string("turn_started"), "session_id": .string("sess-hot")]),
                ]),
            ]),
            .object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("event"),
                    "seq": .uint(2),
                    "scope": .object(["kind": .string("session"), "id": .string("sess-hot")]),
                    "event": .object(["type": .string("thought_delta"), "session_id": .string("sess-hot"), "delta": .string("Planning...")]),
                ]),
            ]),
            .object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("event"),
                    "seq": .uint(3),
                    "scope": .object(["kind": .string("session"), "id": .string("sess-hot")]),
                    "event": .object(["type": .string("turn_text_delta"), "session_id": .string("sess-hot"), "delta": .string("Hello ")]),
                ]),
            ]),
            .object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("event"),
                    "seq": .uint(4),
                    "scope": .object(["kind": .string("session"), "id": .string("sess-hot")]),
                    "event": .object(["type": .string("turn_text_delta"), "session_id": .string("sess-hot"), "delta": .string("world!")]),
                ]),
            ]),
        ])
        #expect(streamUpdate.dirty.contains(.streamingTail))

        let drained = model.drainHotPatches()
        #expect(drained.contains(where: { $0.kind == .assistantThought && $0.chunk == "Planning..." }))
        let textCombined = drained.filter { $0.kind == .assistantText }.map(\.chunk).joined()
        #expect(textCombined == "Hello world!")

        // Second drain must be empty!
        #expect(model.drainHotPatches().isEmpty)

        let tail = try model.readStreamingTail()
        #expect(tail.streaming == true)
        #expect(tail.turn?.text == "Hello world!")
    }

    @Test("HotPatchKind rawValue 6 maps to .iuiPatch and live streaming drains IUI patches")
    func hotPatchKindIuiPatchDiscriminantAndLiveDrain() throws {
        #expect(HotPatchKind(rawValue: 1) == .assistantText)
        #expect(HotPatchKind(rawValue: 2) == .assistantThought)
        #expect(HotPatchKind(rawValue: 3) == .bashStdout)
        #expect(HotPatchKind(rawValue: 4) == .bashStderr)
        #expect(HotPatchKind(rawValue: 5) == .resetDraft)
        #expect(HotPatchKind(rawValue: 6) == .iuiPatch)
        #expect(HotPatchKind.iuiPatch.rawValue == 6)

        let model = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)
        let openUpdate = try model.dispatchUiEvent(.object([
            "type": .string("open_session"),
            "session_id": .string("sess-iui"),
        ]))
        guard let openReqId = openUpdate.effects.first(where: { $0.method == "session.open" })?.id else {
            Issue.record("Expected session.open effect")
            return
        }
        _ = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(openReqId),
                "result": .object([
                    "session": .object([
                        "session_id": .string("sess-iui"),
                        "title": .string("IUI Hot Patch Test"),
                        "workspace_path": .string("/tmp"),
                        "state": .string("idle"),
                    ]),
                    "entries": .array([]),
                ]),
            ]),
        ]))
        _ = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("event"),
                "seq": .uint(1),
                "scope": .object(["kind": .string("session"), "id": .string("sess-iui")]),
                "event": .object([
                    "type": .string("turn_started"),
                    "session_id": .string("sess-iui"),
                ]),
            ]),
        ]))
        let iuiUpdate = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("event"),
                "seq": .uint(2),
                "scope": .object(["kind": .string("session"), "id": .string("sess-iui")]),
                "event": .object([
                    "type": .string("turn_text_delta"),
                    "session_id": .string("sess-iui"),
                    "delta": .string(":::ui id=\"live\" title=\"Live\"\n<Metric label=\"CPU\" value=\"42%\" />\n:::"),
                ]),
            ]),
        ]))
        #expect(iuiUpdate.dirty.contains(.iui))
        let drained = model.drainHotPatches()
        #expect(drained.contains(where: { $0.kind == .iuiPatch && $0.targetId == "stream:sess-iui:b0" }))
    }

    @Test("Full-duplex Voice state machine transitions through live Rust C-ABI")
    func duplexVoiceStateTransitions() throws {
        let model = try UiModelFFIBridge(capabilities: .iOS(), nowMs: 1_700_000_000_000)

        let startUpd = try model.dispatchIntent(.object([
            "intent": .string("start_voice_session"),
            "target": .object(["kind": .string("chief_of_staff")]),
            "provider_hint": .string("openai-realtime"),
        ]))
        #expect(startUpd.dirty.contains(.voiceBar))
        #expect(startUpd.effects.contains(where: {
            $0.effect == "voice" && $0.command?["effect"] == .string("open_duplex_session")
        }))

        var voice = try model.readVoiceBar()
        #expect(voice.visible == true)
        #expect(voice.phase.phase == "connecting")

        _ = try model.applyWire(.object([
            "input": .string("voice_host"),
            "event": .object([
                "event": .string("session_ready"),
                "session_id": .string("voice-live-1"),
                "sample_rate_hz": .uint(24000),
                "provider": .string("openai-realtime"),
            ]),
        ]))
        voice = try model.readVoiceBar()
        #expect(voice.active == true)
        #expect(voice.phase.phase == "live")
        #expect(voice.phase.sessionId == "voice-live-1")
        #expect(voice.phase.micMuted == false)

        _ = try model.dispatchIntent(.object([
            "intent": .string("set_voice_mic_muted"),
            "muted": .bool(true),
        ]))
        voice = try model.readVoiceBar()
        #expect(voice.phase.micMuted == true)

        let stopUpd = try model.dispatchIntent(.object(["intent": .string("stop_voice_session")]))
        #expect(stopUpd.effects.contains(where: {
            $0.effect == "voice" && $0.command?["effect"] == .string("close_duplex_session")
        }))
        voice = try model.readVoiceBar()
        #expect(voice.active == false)
        #expect(voice.phase.phase == "idle")
    }

    @Test("Onboarding Stage 0-3 live Rust C-ABI roundtrip eliminates false-green offline/unpaired states")
    func onboardingStage0Through3Roundtrip() throws {
        // 1. Stage 0 macOS offline: healthy == false, emptyState.kind == "daemon_offline"
        let macModel = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)
        _ = try macModel.applyWire(.object([
            "input": .string("connection_changed"),
            "status": .object([
                "state": .string("disconnected"),
                "reason": .string("daemon socket unreachable"),
            ]),
        ]))
        let stage0Mac = try macModel.readOnboarding()
        #expect(stage0Mac.healthy == false)
        #expect(stage0Mac.daemonConnected == false)
        #expect(stage0Mac.stage == "stage0_connection_health")
        #expect(stage0Mac.emptyState.kind == "daemon_offline")
        #expect(stage0Mac.offlineRecovery?.cliHint.contains("epsilon daemon") == true)

        // 2. Stage 0 iOS unpaired: even if transport is connected with 0 paired peers,
        //    devicePaired == false, healthy == false, emptyState.kind == "device_unpaired" (NEVER "All clear"!)
        let iosModel = try UiModelFFIBridge(capabilities: .iOS(), nowMs: 1_700_000_000_000)
        _ = try iosModel.applyWire(.object([
            "input": .string("connection_changed"),
            "status": .object(["state": .string("connected")]),
        ]))
        let stage0Ios = try iosModel.readOnboarding()
        #expect(stage0Ios.devicePaired == false)
        #expect(stage0Ios.healthy == false)
        #expect(stage0Ios.emptyState.kind == "device_unpaired")
        #expect(stage0Ios.emptyState.title != "All clear")

        // 3. Stage 1 macOS provider setup: connect + daemon.info with model_configured == false
        _ = try macModel.applyWire(.object([
            "input": .string("connection_changed"),
            "status": .object(["state": .string("connected")]),
        ]))
        let boot = try macModel.bootstrap()
        let daemonInfoId = try #require(
            boot.effects.first(where: { $0.effect == "rpc_call" && $0.method == "daemon.info" })?.id
        )
        _ = try macModel.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(daemonInfoId),
                "result": .object([
                    "daemon_version": .string("0.1.0"),
                    "protocol_version": .uint(1),
                    "socket_path": .string("/tmp/epsilon.sock"),
                    "home_dir": .string("/tmp/.epsilon"),
                    "uptime_ms": .uint(1200),
                    "projects_count": .uint(0),
                    "swarms_count": .uint(0),
                    "sessions_count": .uint(0),
                    "model_configured": .bool(false),
                    "env_file_path": .string("/tmp/.epsilon/daemon.env"),
                    "env_file_loaded": .bool(false),
                ]),
            ]),
        ]))
        let stage1 = try macModel.readOnboarding()
        #expect(stage1.healthy == true)
        #expect(stage1.stage == "stage1_provider_setup")
        #expect(stage1.emptyState.kind == "provider_not_configured")

        // Dispatch configure_provider_keys -> emits daemon.configure_provider
        let cfgUpd = try macModel.dispatchIntent(.object([
            "intent": .string("configure_provider_keys"),
            "gemini_api_key": .string("AIza-test-secret-never-persisted-in-view"),
            "default_model": .string("gemini-2.5-pro"),
        ]))
        #expect(cfgUpd.dirty.contains(.onboarding))
        let cfgId = try #require(
            cfgUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "daemon.configure_provider" })?.id
        )
        let cfgApplied = try macModel.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(cfgId),
                "result": .object([
                    "default_model": .string("gemini-2.5-pro"),
                    "default_provider": .string("gemini"),
                    "model_configured": .bool(true),
                    "gemini_configured": .bool(true),
                    "openai_configured": .bool(false),
                    "env_file_path": .string("/tmp/.epsilon/daemon.env"),
                    "env_file_loaded": .bool(true),
                ]),
            ]),
        ]))
        #expect(cfgApplied.dirty.contains(.onboarding))
        let stage2 = try macModel.readOnboarding()
        #expect(stage2.readyForTurns == true)
        #expect(stage2.stage == "stage2_first_workspace")

        // Confirm raw API key NEVER leaks into OnboardingView JSON
        let stage2JSON = try String(decoding: JSONEncoder().encode(stage2), as: UTF8.self)
        #expect(!stage2JSON.contains("AIza-test-secret-never-persisted-in-view"))

        // 4. Stage 2 register_first_project -> emits project.create -> advances to Stage 3
        let regUpd = try macModel.dispatchIntent(.object([
            "intent": .string("register_first_project"),
            "slug": .string("demo"),
            "repo_path": .string("/tmp/demo"),
            "title": .string("Demo Workspace"),
        ]))
        let regId = try #require(
            regUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "project.create" })?.id
        )
        _ = try macModel.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(regId),
                "result": .object([
                    "project": .object([
                        "slug": .string("demo"),
                        "title": .string("Demo Workspace"),
                        "repo_path": .string("/tmp/demo"),
                        "created_at_ms": .uint(1_700_000_000_000),
                        "updated_at_ms": .uint(1_700_000_000_000),
                    ]),
                ]),
            ]),
        ]))
        let stage3 = try macModel.readOnboarding()
        #expect(stage3.stage == "stage3_pair_and_launch")

        // 5. Stage 3 start_mobile_pairing_v3 -> poll -> cancel roundtrip
        let startPair = try macModel.dispatchIntent(.object([
            "intent": .string("start_mobile_pairing_v3"),
            "label": .string("iPhone"),
            "include_qr_svg": .bool(true),
            "include_qr_utf8": .bool(false),
        ]))
        let startPairId = try #require(
            startPair.effects.first(where: { $0.effect == "rpc_call" && $0.method == "mesh.pair.start" })?.id
        )
        _ = try macModel.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(startPairId),
                "result": .object([
                    "session_id": .string("pair-sess-01"),
                    "pairing_uri": .string("epsilon-pair://v3#testpayload"),
                    "host_peer_id": .string(String(repeating: "a", count: 64)),
                    "expires_at_ms": .uint(1_800_000_000_000),
                    "state": .string("awaiting_join"),
                ]),
            ]),
        ]))
        let pairedView = try macModel.readOnboarding()
        #expect(pairedView.pairing.sessionId == "pair-sess-01")
        #expect(pairedView.pairing.pairingUri == "epsilon-pair://v3#testpayload")
        #expect(pairedView.pairing.state == "awaiting_join")

        let cancelPair = try macModel.dispatchIntent(.object([
            "intent": .string("cancel_mobile_pairing_v3"),
            "session_id": .string("pair-sess-01"),
        ]))
        #expect(cancelPair.dirty.contains(.onboarding))
        let clearedView = try macModel.readOnboarding()
        #expect(clearedView.pairing.sessionId == nil)
        #expect(clearedView.pairing.pairingUri == nil)
    }

    @Test("IUI iui_set_state, iui_dispatch_event, and HTML sandbox opt-in roundtrip through live Rust C-ABI")
    func iuiInteractiveAndHtmlSandboxRoundtrip() throws {
        let model = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)
        let openUpd = try model.dispatchUiEvent(.object([
            "type": .string("open_session"),
            "session_id": .string("sess-iui-rt"),
        ]))
        let openId = try #require(
            openUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "session.open" })?.id
        )

        let assistantText = """
        Here is your live dashboard:

        :::ui id="counter" title="Counter"
        ---js
        const [count, setCount] = useState(1);
        function bump() { setCount(count + 1); }
        ---
        <Card title="Counter">
          <Metric label="Count" value={count} />
          <Button label="+" onClick={bump} />
        </Card>
        :::

        :::ui html title="Preview"
        <div>Static preview</div>
        :::
        """

        let applied = try model.applyWire(.object([
            "input": .string("server_frame"),
            "frame": .object([
                "frame": .string("response"),
                "id": .uint(openId),
                "result": .object([
                    "session": .object([
                        "session_id": .string("sess-iui-rt"),
                        "title": .string("IUI Roundtrip"),
                        "workspace_path": .string("/tmp"),
                        "state": .string("idle"),
                    ]),
                    "entries": .array([
                        .object([
                            "id": .string("m-iui-1"),
                            "ts_ms": .uint(1_700_000_001_000),
                            "kind": .object([
                                "type": .string("assistant_turn"),
                                "parts": .array([
                                    .object(["kind": .string("text"), "text": .string(assistantText)]),
                                ]),
                            ]),
                        ]),
                    ]),
                ]),
            ]),
        ]))
        #expect(applied.dirty.contains(.iui))

        var iui = try model.readIui()
        #expect(iui.blocks.count == 2)
        let counterBlock = try #require(iui.blocks.first(where: { $0.blockIndex == 0 }))
        let htmlBlock = try #require(iui.blocks.first(where: { $0.blockIndex == 1 }))
        #expect(counterBlock.blockId == "msg:m-iui-1:b0")
        #expect(htmlBlock.tier == 3)
        #expect(htmlBlock.htmlSandboxOptedIn == false)

        // 1. iui_set_state -> count = 42
        let setUpd = try model.dispatchIntent(.object([
            "intent": .string("iui_set_state"),
            "block_id": .string(counterBlock.blockId),
            "key": .string("count"),
            "value": .int(42),
        ]))
        #expect(setUpd.dirty.contains(.iui))
        iui = try model.readIui()
        let afterSet = try #require(iui.blocks.first(where: { $0.blockId == counterBlock.blockId }))
        #expect(afterSet.fallbackMarkdown.contains("42"))

        // 2. iui_dispatch_event -> bump() increments 42 -> 43
        let evUpd = try model.dispatchIntent(.object([
            "intent": .string("iui_dispatch_event"),
            "block_id": .string(counterBlock.blockId),
            "handler_name": .string("bump"),
        ]))
        #expect(evUpd.dirty.contains(.iui))
        iui = try model.readIui()
        let afterBump = try #require(iui.blocks.first(where: { $0.blockId == counterBlock.blockId }))
        #expect(afterBump.fallbackMarkdown.contains("43"))

        // 3. Explicit per-block HTML sandbox opt-in toggle
        let optInUpd = try model.dispatchIntent(.object([
            "intent": .string("iui_set_html_sandbox_opt_in"),
            "block_id": .string(htmlBlock.blockId),
            "opted_in": .bool(true),
        ]))
        #expect(optInUpd.dirty.contains(.iui))
        iui = try model.readIui()
        let afterOptIn = try #require(iui.blocks.first(where: { $0.blockId == htmlBlock.blockId }))
        #expect(afterOptIn.htmlSandboxOptedIn == true)

        // 4. Prose deduplicator strips raw :::ui fences while preserving fenced code blocks
        let mixed = "Intro\n\n```md\n:::ui\n<Text value=\"example\" />\n:::\n```\n\n:::ui\n<Metric label=\"X\" value=\"1\" />\n:::\n\nOutro"
        let stripped = IuiProseDeduplicator.stripIuiFences(from: mixed)
        #expect(stripped.contains("Intro"))
        #expect(stripped.contains("Outro"))
        #expect(stripped.contains("<Text value=\"example\" />"))
        #expect(!stripped.contains("<Metric label=\"X\" value=\"1\" />"))
    }

    @Test("epsilon_mobile_mesh_parse_pairing_uri_v3 validates v3 preview without secret leak and rejects v1/?query")
    func pairingUriV3ValidationAndZeroSecretLeak() throws {
        let hostPeerId = String(repeating: "ab", count: 32)
        let sessionId = String(repeating: "cd", count: 16)
        let secret = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef"
        let expiresAtMs: UInt64 = 1_900_000_000_000

        let payloadObj: [String: JSONValue] = [
            "v": .uint(3),
            "host_peer_id": .string(hostPeerId),
            "direct_addrs": .array([.string("192.168.1.42:4433")]),
            "session_id": .string(sessionId),
            "ephemeral_secret": .string(secret),
            "expires_at_ms": .uint(expiresAtMs),
            "node_label": .string("Mac Studio"),
        ]
        let payloadJSON = try JSONValue.object(payloadObj).jsonString()
        let b64url = Data(payloadJSON.utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let validUri = "epsilon-pair://v3#\(b64url)"

        // 1. Valid v3 URI parses cleanly and omits `ephemeral_secret`
        let preview = try PairingUriV3Bridge.parse(validUri)
        #expect(preview.hostPeerId == hostPeerId)
        #expect(preview.nodeLabel == "Mac Studio")
        #expect(preview.sessionId == sessionId)
        #expect(preview.directAddrs == ["192.168.1.42:4433"])
        #expect(preview.expiresAtMs == expiresAtMs)

        let previewEncoded = try String(decoding: JSONEncoder().encode(preview), as: UTF8.self)
        #expect(!previewEncoded.contains(secret))

        // 2. Legacy epsilon-pair://v1# MUST be rejected fail-closed
        do {
            _ = try PairingUriV3Bridge.parse("epsilon-pair://v1#\(b64url)")
            Issue.record("Expected v1 pairing URI to be rejected")
        } catch let err as UiModelFFIError {
            if case .nativeError(_, let msg) = err {
                #expect(!msg.contains(secret))
            } else {
                Issue.record("Expected nativeError for v1 URI, got \(err)")
            }
        }

        // 3. ?query parameter MUST be rejected fail-closed
        do {
            _ = try PairingUriV3Bridge.parse("epsilon-pair://v3?leak=1#\(b64url)")
            Issue.record("Expected ?query pairing URI to be rejected")
        } catch let err as UiModelFFIError {
            if case .nativeError(_, let msg) = err {
                #expect(!msg.contains(secret))
            } else {
                Issue.record("Expected nativeError for ?query URI, got \(err)")
            }
        }

        // 4. MeshPairingV3JoinResultDTO builds valid version-2 Keychain credentials JSON
        let joinResult = MeshPairingV3JoinResultDTO(
            hostPeerId: hostPeerId,
            sasCode: "482-910",
            meshCaPublicKeyHex: String(repeating: "11", count: 32),
            issuedCert: .object(["claims": .object(["cert_id": .string("c-owner")])]),
            hostPeer: .object([
                "peer_id": .string(hostPeerId),
                "label": .string("Mac Studio"),
                "trust_tier": .string("trusted_mesh_host"),
                "direct_addrs": .array([.string("192.168.1.42:4433")]),
                "cert": .object(["claims": .object(["cert_id": .string("c-host")])]),
                "paired_at_ms": .uint(1_700_000_000_000),
            ]),
            rendezvousUrl: nil,
            rendezvousKeyHex: nil
        )
        let credsJSON = try joinResult.buildMeshOwnerCredentialsV2JSON()
        let parsedCreds = try JSONDecoder().decode(JSONValue.self, from: Data(credsJSON.utf8))
        #expect(parsedCreds["version"]?.intValue == 2)
        #expect(parsedCreds["known_peers"]?.arrayValue?.count == 1)
    }

    @Test("iOS UiModelFFIBridge transitions unpaired -> paired+disconnected -> paired+connected -> unpaired without false-green")
    func iosOnboardingPairingAndAggregateConnectionTransitions() throws {
        let model = try UiModelFFIBridge(capabilities: .iOS())
        let peerId = String(repeating: "ab", count: 32)

        // Helper matching CompanionStore.syncPairedPeersToUiModel
        func feedMeshList(peers: [JSONValue], clearGateway: Bool = false) throws {
            let reqUpd = try model.dispatchUiEvent(.object([
                "type": .string("refresh_gateway"),
                "refresh_remote": .bool(false),
            ]))
            let meshListId = try #require(
                reqUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "mesh.list" })?.id
            )
            _ = try model.applyWire(.object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("response"),
                    "id": .uint(meshListId),
                    "result": .object(["peers": .array(peers)]),
                ]),
            ]))
            if clearGateway,
               let gwId = reqUpd.effects.first(where: { $0.effect == "rpc_call" && $0.method == "mesh.gateway.snapshot" })?.id
            {
                _ = try model.applyWire(.object([
                    "input": .string("server_frame"),
                    "frame": .object([
                        "frame": .string("response"),
                        "id": .uint(gwId),
                        "result": .object([
                            "local_peer_id": .string("local"),
                            "nodes": .array([]),
                        ]),
                    ]),
                ]))
            }
        }

        // 1. Unpaired: devicePaired == false, healthy == false, emptyState.kind == "device_unpaired"
        _ = try model.applyWire(.object([
            "input": .string("connection_changed"),
            "status": .object(["state": .string("connected")]),
        ]))
        let unpaired = try model.readOnboarding()
        #expect(unpaired.devicePaired == false)
        #expect(unpaired.healthy == false)
        #expect(unpaired.emptyState.kind == "device_unpaired")
        #expect(unpaired.emptyState.title != "All clear")

        // 2. Paired + disconnected: feed mesh.list peer record + aggregate disconnected status
        let peerRecord: JSONValue = .object([
            "peer_id": .string(peerId),
            "label": .string("Mac Studio"),
            "trust_tier": .string("owner_device"),
            "can_enroll_ephemeral": .bool(false),
            "cert": .object([
                "claims": .object([
                    "cert_id": .string("keychain-\(peerId)"),
                    "peer_id": .string(peerId),
                    "label": .string("Mac Studio"),
                    "trust_tier": .string("owner_device"),
                    "issued_at_ms": .uint(1_700_000_000_000),
                    "expires_at_ms": .uint(1_900_000_000_000),
                ]),
                "issuer_public_key_hex": .string(""),
                "signature_hex": .string(""),
            ]),
            "direct_addrs": .array([.string("192.168.1.42:4433")]),
            "revoked": .bool(false),
            "paired_at_ms": .uint(1_700_000_000_000),
        ])
        try feedMeshList(peers: [peerRecord])
        _ = try model.applyWire(.object([
            "input": .string("connection_changed"),
            "status": .object([
                "state": .string("disconnected"),
                "reason": .string("paired mesh node offline"),
            ]),
        ]))
        let pairedOffline = try model.readOnboarding()
        #expect(pairedOffline.devicePaired == true)
        #expect(pairedOffline.healthy == false)
        #expect(pairedOffline.emptyState.kind == "daemon_offline")
        #expect(pairedOffline.emptyState.title != "All clear")

        // 3. Paired + connected: aggregate connection_changed -> connected (peer_id omitted)
        _ = try model.applyWire(.object([
            "input": .string("connection_changed"),
            "status": .object(["state": .string("connected")]),
        ]))
        let pairedConnected = try model.readOnboarding()
        #expect(pairedConnected.devicePaired == true)
        #expect(pairedConnected.healthy == true)
        #expect(pairedConnected.emptyState.kind != "daemon_offline")
        #expect(pairedConnected.emptyState.kind != "device_unpaired")

        // 4. Unpair revert: empty mesh.list + empty gateway snapshot -> devicePaired == false, healthy == false
        try feedMeshList(peers: [], clearGateway: true)
        let afterUnpair = try model.readOnboarding()
        #expect(afterUnpair.devicePaired == false)
        #expect(afterUnpair.healthy == false)
        #expect(afterUnpair.emptyState.kind == "device_unpaired")
    }

    @Test("Sidebar filter mode, query, project collapse, and org-tree node collapse roundtrip across Rust FFI")
    func sidebarAndOrgTreeIntentsRoundtripOverFFI() throws {
        let model = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)

        let modeUpd = try model.dispatchIntent(.object([
            "intent": .string("set_sidebar_filter_mode"),
            "mode": .string("all"),
        ]))
        #expect(modeUpd.dirty.contains(.sidebarTree))
        let sbAll = try model.readSidebarTree()
        #expect(sbAll.filterMode == .all)
        #expect(sbAll.showIdleProjects == true)

        let qUpd = try model.dispatchIntent(.object([
            "intent": .string("set_sidebar_query"),
            "query": .string("epsilon"),
        ]))
        #expect(qUpd.dirty.contains(.sidebarTree))
        #expect(try model.readSidebarTree().sidebarQuery == "epsilon")

        let nodeUpd = try model.dispatchIntent(.object([
            "intent": .string("toggle_swarm_tree_node"),
            "swarm_id": .string("sw-1"),
            "member_name": .string("dir-a"),
        ]))
        #expect(nodeUpd.dirty.contains(.sidebarTree))
        #expect(nodeUpd.dirty.contains(.agentsRoster))
    }
}
#endif
