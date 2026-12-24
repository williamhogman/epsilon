import Foundation
import Testing
@testable import EpsilonShared

@Suite("Upward Escalation Phase 1 — Shared Fail-Closed Privacy, Notifications & Single-Voice Discuss")
struct UpwardEscalationPhase1Tests {

    @Test("Metadata helpers parse project_sealed, dedup_key, quiet_handoff, advisory triage, and recorded/resumed answer status")
    func metadataHelpersParseLockedWireContract() {
        let item = InboxProjectionItem(
            id: "card-1",
            cardId: "card-1",
            tier: .questions,
            cardKind: "question",
            projectSlug: "atlas",
            title: "Ship Phase 1?",
            summary: "Confirm deterministic release.",
            metadata: [
                "project_sealed": "true",
                "dedup_key": "incident:atlas:release-1",
                "cos_triage_by": "cos.atlas",
                "cos_triage_recommendation": "All gates green; safe to approve.",
                "cos_triage_ts_ms": "1700000000000",
                "answer_delivery_status": "recorded",
            ]
        )

        #expect(item.isSealedHint == true)
        #expect(item.dedupKey == "incident:atlas:release-1")
        #expect(item.notificationDedupKey == "incident:atlas:release-1")
        #expect(item.isQuietHandoff == false)
        #expect(item.cosTriageBy == "cos.atlas")
        #expect(item.cosTriageRecommendation == "All gates green; safe to approve.")
        #expect(item.answerDeliveryStatus == "recorded")
        #expect(item.answerResumedTargets.isEmpty)
        #expect(item.answerDeliveryDisplayText == "Answer recorded (target not resumed)")

        let resumedItem = InboxProjectionItem(
            id: "card-2",
            cardId: "card-2",
            tier: .resolved,
            cardKind: "question",
            title: "Schema choice",
            metadata: [
                "answer_delivery_status": "resumed",
                "answer_resumed_targets": "coordinator, maker-1",
            ]
        )
        #expect(resumedItem.isSealedHint == false)
        #expect(resumedItem.notificationDedupKey == "card-2")
        #expect(resumedItem.answerDeliveryStatus == "resumed")
        #expect(resumedItem.answerResumedTargets == ["coordinator", "maker-1"])
        #expect(resumedItem.answerDeliveryDisplayText == "Answer delivered · resumed @coordinator, @maker-1")

        let handoff = InboxProjectionItem(
            id: "card-h1",
            tier: .alertsAndUpdates,
            cardKind: "handoff",
            title: "Worker finished",
            metadata: ["quiet_handoff": "true"]
        )
        #expect(handoff.isQuietHandoff == true)
    }

    @Test("Fail-closed local notification redaction covers Sealed, project_sealed=true, and unknown/unloaded projects; quiet handoffs are suppressed")
    func failClosedNotificationRedactionAndQuietHandoffSuppression() {
        let standardSlugs: Set<String> = ["atlas"]
        let sealedSlugs: Set<String> = ["vault"]

        // 1. Known Sealed project -> redacted
        let sealedItem = InboxProjectionItem(
            id: "c-vault",
            tier: .needsApproval,
            cardKind: "approval",
            projectSlug: "vault",
            title: "Secret payroll transfer",
            summary: "Wire $50k from vault",
            metadata: ["dedup_key": "vault:pay-1"]
        )
        let sealedPayload = InboxNotificationPolicy.buildLocalNotification(
            for: sealedItem,
            knownStandardProjectSlugs: standardSlugs,
            knownSealedProjectSlugs: sealedSlugs
        )
        #expect(sealedPayload != nil)
        #expect(sealedPayload?.isRedacted == true)
        #expect(sealedPayload?.dedupKey == "vault:pay-1")
        #expect(sealedPayload?.title == RedactedNotificationCopy.title)
        #expect(sealedPayload?.body == RedactedNotificationCopy.body)
        #expect(sealedPayload?.subtitle == "")
        #expect(sealedPayload?.threadIdentifier == RedactedNotificationCopy.threadIdentifier)
        #expect(sealedPayload?.title.contains("vault") == false)
        #expect(sealedPayload?.title.contains("payroll") == false)
        // Defect #2: OS-facing identifier MUST be opaque — ZERO private slug/ID leak!
        #expect(sealedPayload?.identifier.hasPrefix("epsilon-private-") == true)
        #expect(sealedPayload?.identifier.contains("vault") == false)
        #expect(sealedPayload?.identifier.contains("pay-1") == false)

        // 2. Positive project_sealed=true hint even on unknown or standard slug -> redacted
        let hintedItem = InboxProjectionItem(
            id: "c-hint",
            tier: .questions,
            cardKind: "question",
            projectSlug: "atlas",
            title: "Confidential question",
            summary: "Sensitive content",
            metadata: ["project_sealed": "true"]
        )
        let hintedPayload = InboxNotificationPolicy.buildLocalNotification(
            for: hintedItem,
            knownStandardProjectSlugs: standardSlugs,
            knownSealedProjectSlugs: sealedSlugs
        )
        #expect(hintedPayload?.isRedacted == true)
        #expect(hintedPayload?.title == RedactedNotificationCopy.title)

        // 3. Unknown/unloaded project (absent project_sealed on older/offline daemon) -> FAIL CLOSED redacted!
        let unknownProjectItem = InboxProjectionItem(
            id: "c-stale",
            tier: .needsApproval,
            cardKind: "approval",
            projectSlug: "unhydrated-private",
            title: "Private key rotation",
            summary: "Rotate root CA"
        )
        let unknownPayload = InboxNotificationPolicy.buildLocalNotification(
            for: unknownProjectItem,
            knownStandardProjectSlugs: standardSlugs,
            knownSealedProjectSlugs: sealedSlugs
        )
        #expect(unknownPayload?.isRedacted == true)
        #expect(unknownPayload?.title == RedactedNotificationCopy.title)
        #expect(unknownPayload?.body == RedactedNotificationCopy.body)
        #expect(unknownPayload?.title.contains("unhydrated-private") == false)
        #expect(unknownPayload?.identifier.hasPrefix("epsilon-private-") == true)
        #expect(unknownPayload?.identifier.contains("c-stale") == false)

        // 3b. Defect #3: Remote item with node + swarm and projectSlug == nil (older peer) -> REDACTED + opaque ID!
        let unverifiedRemoteItem = InboxProjectionItem(
            id: "c-remote-unscoped",
            tier: .questions,
            cardKind: "question",
            swarmId: "secret-payroll-swarm",
            projectSlug: nil,
            peerId: "peer-remote-1",
            nodeLabel: "glamdring",
            title: "Confidential remote question",
            summary: "Secret body from older peer",
            metadata: ["dedup_key": "swarm:secret-payroll-swarm:q1"]
        )
        let unverifiedRemotePayload = InboxNotificationPolicy.buildLocalNotification(
            for: unverifiedRemoteItem,
            knownStandardProjectSlugs: [],
            knownSealedProjectSlugs: []
        )
        #expect(unverifiedRemotePayload != nil)
        #expect(unverifiedRemotePayload?.isRedacted == true)
        #expect(unverifiedRemotePayload?.title == RedactedNotificationCopy.title)
        #expect(unverifiedRemotePayload?.body == RedactedNotificationCopy.body)
        #expect(unverifiedRemotePayload?.subtitle == "")
        #expect(unverifiedRemotePayload?.identifier.hasPrefix("epsilon-private-") == true)
        #expect(unverifiedRemotePayload?.identifier.contains("secret-payroll-swarm") == false)

        // 4. Known Standard project -> unredacted
        let standardItem = InboxProjectionItem(
            id: "c-atlas",
            tier: .questions,
            cardKind: "question",
            projectSlug: "atlas",
            nodeLabel: "orcrist",
            title: "Pick schema version",
            summary: "v1 or v2?"
        )
        let standardPayload = InboxNotificationPolicy.buildLocalNotification(
            for: standardItem,
            knownStandardProjectSlugs: standardSlugs,
            knownSealedProjectSlugs: sealedSlugs
        )
        #expect(standardPayload?.isRedacted == false)
        #expect(standardPayload?.title == "Question — Pick schema version")
        #expect(standardPayload?.body == "v1 or v2?")
        #expect(standardPayload?.urgent == true)

        // 5. Quiet Handoff -> suppressed (nil)
        let quietHandoff = InboxProjectionItem(
            id: "c-handoff",
            tier: .alertsAndUpdates,
            cardKind: "handoff",
            projectSlug: "atlas",
            title: "Worker completed",
            summary: "All tests green",
            metadata: ["quiet_handoff": "true"]
        )
        #expect(
            InboxNotificationPolicy.buildLocalNotification(
                for: quietHandoff,
                knownStandardProjectSlugs: standardSlugs,
                knownSealedProjectSlugs: sealedSlugs
            ) == nil
        )

        // 6. Active non-quiet Alert -> notified
        let activeAlert = InboxProjectionItem(
            id: "c-alert",
            tier: .alertsAndUpdates,
            itemKind: "alert",
            cardKind: "alert",
            projectSlug: "atlas",
            title: "Worker stalled",
            summary: "No heartbeat for 5m",
            metadata: ["alert_severity": "error", "dedup_key": "stall:maker-1"]
        )
        let alertPayload = InboxNotificationPolicy.buildLocalNotification(
            for: activeAlert,
            knownStandardProjectSlugs: standardSlugs,
            knownSealedProjectSlugs: sealedSlugs
        )
        #expect(alertPayload != nil)
        #expect(alertPayload?.dedupKey == "stall:maker-1")
        #expect(alertPayload?.urgent == true)
        #expect(alertPayload?.isRedacted == false)
    }

    @MainActor
    @Test("EpsilonStore discussWithChiefOfStaff fails closed on Sealed/unknown projects without touching Global CoS and routes Single-Voice to enabled cos.<slug>")
    func epsilonStoreFailClosedAndSingleVoiceDiscuss() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localPeerId = "peer-local"
        store.selection = .inbox
        store.composerDraft = "existing global draft"

        let vaultProject = ProjectRecord(
            slug: "vault",
            title: "Vault",
            repoPath: "/vault",
            cos: ProjectCosConfig(enabled: false, boundary: "sealed")
        )
        let atlasProject = ProjectRecord(
            slug: "atlas",
            title: "Atlas",
            repoPath: "/atlas",
            cos: ProjectCosConfig(enabled: true, boundary: "standard")
        )
        store.localProjects = [vaultProject, atlasProject]
        store.localCosAgents = [
            CosSummary(
                cosId: "cos.atlas",
                project: "atlas",
                label: "Atlas CoS",
                boundary: "standard",
                enabled: true,
                sessionId: "sess-cos-atlas",
                pinnedNode: nil
            )
        ]

        // 1. Sealed project (disabled cos) -> fails closed, ZERO RPCs, selection stays .inbox, composerDraft untouched!
        let sealedItem = InboxProjectionItem(
            id: "card-vault-1",
            cardId: "card-vault-1",
            tier: .needsApproval,
            projectSlug: "vault",
            title: "Secret vault op",
            summary: "Confidential details"
        )
        await store.discussWithChiefOfStaff(item: sealedItem)
        #expect(store.selection == .inbox)
        #expect(store.composerDraft == "existing global draft")
        #expect(store.inboxCardErrors["card-vault-1"]?.contains("Sealed") == true)
        #expect(await mock.recordedCalls.isEmpty)

        // 2. Unknown/unloaded project (absent project_sealed) -> ALSO fails closed, ZERO RPCs!
        let unknownItem = InboxProjectionItem(
            id: "card-unknown-1",
            cardId: "card-unknown-1",
            tier: .questions,
            projectSlug: "not-loaded-yet",
            title: "Maybe sealed question",
            summary: "Must not leak"
        )
        await store.discussWithChiefOfStaff(item: unknownItem)
        #expect(store.selection == .inbox)
        #expect(store.composerDraft == "existing global draft")
        #expect(store.inboxCardErrors["card-unknown-1"]?.contains("privacy boundary") == true)
        #expect(await mock.recordedCalls.isEmpty)

        // 3. Positive project_sealed=true hint even with nil projectSlug -> fails closed!
        let hintedItem = InboxProjectionItem(
            id: "card-hint-1",
            cardId: "card-hint-1",
            tier: .questions,
            title: "Hinted secret",
            metadata: ["project_sealed": "true"]
        )
        await store.discussWithChiefOfStaff(item: hintedItem)
        #expect(store.selection == .inbox)
        #expect(store.composerDraft == "existing global draft")
        #expect(await mock.recordedCalls.isEmpty)

        // 4. Enabled online cos.atlas -> Single-Voice routes directly to sess-cos-atlas (NEVER user_agent.status)!
        try await mock.setResponse(
            for: "session.open",
            value: SessionOpenResponse(
                session: SessionSummary(sessionId: "sess-cos-atlas", title: "cos.atlas"),
                entries: [],
                latestSeq: 0
            )
        )
        let atlasItem = InboxProjectionItem(
            id: "card-atlas-1",
            cardId: "card-atlas-1",
            tier: .questions,
            projectSlug: "atlas",
            title: "Approve migration?",
            summary: "Migration plan ready."
        )
        await store.discussWithChiefOfStaff(item: atlasItem)
        #expect(store.selection == .session(peerId: "peer-local", sessionId: "sess-cos-atlas", title: "cos.atlas"))
        #expect(store.activeSessionId == "sess-cos-atlas")
        #expect(store.composerDraft.contains("Approve migration?"))
        let calls = await mock.recordedCalls.map(\.method)
        #expect(calls == ["session.open"])
        #expect(!calls.contains("user_agent.status"))

        // 5. Defect #1: Known Standard project with enabled OFFLINE pinned cos.<slug> MUST block
        //    with calm offline banner and ZERO Global CoS fallback!
        await mock.clearRecordedCalls()
        store.selection = .inbox
        store.composerDraft = "keep-safe"
        let offlineNode = MeshGatewayNode(
            peerId: "peer-offline",
            label: "glamdring",
            isLocal: false,
            online: false
        )
        let betaProject = ProjectRecord(
            slug: "beta",
            title: "Beta",
            repoPath: "/beta",
            cos: ProjectCosConfig(enabled: true, boundary: "standard", pinnedNode: "peer-offline")
        )
        store.meshNodes = [offlineNode]
        store.localProjects.append(betaProject)
        store.localCosAgents.append(
            CosSummary(
                cosId: "cos.beta",
                project: "beta",
                label: "Beta CoS",
                boundary: "standard",
                enabled: true,
                sessionId: "sess-cos-beta",
                pinnedNode: "peer-offline"
            )
        )
        let betaItem = InboxProjectionItem(
            id: "card-beta-1",
            cardId: "card-beta-1",
            tier: .questions,
            projectSlug: "beta",
            title: "Beta question",
            summary: "Must not fall back to Global CoS"
        )
        await store.discussWithChiefOfStaff(item: betaItem)
        #expect(store.selection == .inbox)
        #expect(store.composerDraft == "keep-safe")
        #expect(store.inboxCardErrors["card-beta-1"]?.contains("offline") == true)
        #expect(await mock.recordedCalls.isEmpty)

        // 6. Defect #3: Remote item with bare swarmId matching a LOCAL Standard swarm MUST NOT
        //    cross-match across nodes and MUST fail closed on Discuss!
        await mock.clearRecordedCalls()
        let localNode = MeshGatewayNode(
            peerId: "peer-local",
            label: "orcrist",
            isLocal: true,
            online: true,
            swarms: [
                SwarmRoster(swarmId: "shared-swarm", title: "Local Atlas Swarm", project: "atlas")
            ]
        )
        store.meshNodes = [localNode, offlineNode]
        let remoteCollisionItem = InboxProjectionItem(
            id: "card-remote-collision",
            cardId: "card-remote-collision",
            tier: .questions,
            swarmId: "shared-swarm",
            projectSlug: nil,
            peerId: "peer-offline",
            nodeLabel: "glamdring",
            title: "Remote private swarm card",
            summary: "Must not cross-match local atlas swarm"
        )
        await store.discussWithChiefOfStaff(item: remoteCollisionItem)
        #expect(store.selection == .inbox)
        #expect(store.composerDraft == "keep-safe")
        #expect(store.inboxCardErrors["card-remote-collision"]?.contains("privacy boundary") == true)
        #expect(await mock.recordedCalls.isEmpty)

        // 7. Cold/unhydrated EpsilonStore (empty localProjects & meshNodes) MUST ALSO fail closed
        //    on unverified remote/swarm scope with nil projectSlug!
        let coldMock = MockTransport()
        let coldStore = EpsilonStore(transport: coldMock)
        coldStore.localPeerId = "peer-local"
        coldStore.selection = .inbox
        coldStore.composerDraft = "cold-clean"
        let coldRemoteItem = InboxProjectionItem(
            id: "card-cold-remote",
            cardId: "card-cold-remote",
            tier: .questions,
            swarmId: "unknown-remote-swarm",
            projectSlug: nil,
            peerId: "peer-remote-older",
            nodeLabel: "glamdring",
            title: "Cold remote secret",
            summary: "Must fail closed even before project hydration"
        )
        await coldStore.discussWithChiefOfStaff(item: coldRemoteItem)
        #expect(coldStore.selection == .inbox)
        #expect(coldStore.composerDraft == "cold-clean")
        #expect(coldStore.inboxCardErrors["card-cold-remote"]?.contains("privacy boundary") == true)
        #expect(await coldMock.recordedCalls.isEmpty)
    }

    @MainActor
    @Test("EpsilonStore deduplicates live inbox notifications by dedup_key across replay and skips quiet handoffs")
    func epsilonStoreDedupKeyAndQuietHandoffSuppression() async throws {
        let mock = MockTransport()
        let store = EpsilonStore(transport: mock)
        store.localProjects = [ProjectRecord(slug: "atlas", title: "Atlas", repoPath: "/atlas")]

        var notifiedIds: [[String]] = []
        store.onNewUrgentInboxItems = { items in
            notifiedIds.append(items.map(\.id))
        }

        // Initial load seeds dedup keys without notifying
        let seedItems = [
            InboxProjectionItem(
                id: "card-initial",
                tier: .questions,
                projectSlug: "atlas",
                title: "Initial Q",
                metadata: ["dedup_key": "inc-1"]
            )
        ]
        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(
                localPeerId: "peer-local",
                projection: InboxProjectionSnapshot(items: seedItems, counts: InboxTierCounts.compute(from: seedItems))
            )
        )
        await store.refreshInbox()
        #expect(notifiedIds.isEmpty)

        // Replay with different card ID but SAME dedup_key + a quiet handoff -> ZERO notifications!
        let replayItems = seedItems + [
            InboxProjectionItem(
                id: "card-replayed",
                tier: .questions,
                projectSlug: "atlas",
                title: "Replayed Q",
                metadata: ["dedup_key": "inc-1"]
            ),
            InboxProjectionItem(
                id: "card-handoff",
                tier: .alertsAndUpdates,
                cardKind: "handoff",
                projectSlug: "atlas",
                title: "Done",
                metadata: ["quiet_handoff": "true"]
            ),
        ]
        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(
                localPeerId: "peer-local",
                projection: InboxProjectionSnapshot(items: replayItems, counts: InboxTierCounts.compute(from: replayItems))
            )
        )
        await store.refreshInbox()
        #expect(notifiedIds.isEmpty)

        // Fresh dedup_key -> notifies exactly once
        let freshItems = replayItems + [
            InboxProjectionItem(
                id: "card-fresh",
                tier: .questions,
                projectSlug: "atlas",
                title: "Fresh Q",
                metadata: ["dedup_key": "inc-2"]
            )
        ]
        try await mock.setResponse(
            for: "inbox.list",
            value: InboxListResponse(
                localPeerId: "peer-local",
                projection: InboxProjectionSnapshot(items: freshItems, counts: InboxTierCounts.compute(from: freshItems))
            )
        )
        await store.refreshInbox()
        #expect(notifiedIds == [["card-fresh"]])
    }
}
