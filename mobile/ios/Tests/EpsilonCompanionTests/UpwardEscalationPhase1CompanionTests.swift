#if os(iOS)
import EpsilonShared
import Foundation
import Testing
@testable import EpsilonCompanion

@Suite("Upward Escalation Phase 1 — iOS Companion Local Notifications, Fail-Closed Discuss & Advisory/Answer Parity")
@MainActor
struct UpwardEscalationPhase1CompanionTests {

    private static func makeItem(
        id: String,
        itemKind: String = "question",
        title: String = "Question",
        summary: String = "Summary",
        swarmId: String = "",
        projectSlug: String? = nil,
        nodeLabel: String? = "orcrist",
        peerId: String? = "peer-local",
        tier: UInt8 = 1,
        tierName: String = "questions",
        metadata: [String: String] = [:]
    ) -> MobileInboxItem {
        MobileInboxItem(
            id: id,
            itemKind: itemKind,
            title: title,
            subtitle: "",
            summary: summary,
            swarmId: swarmId,
            projectSlug: projectSlug,
            nodeLabel: nodeLabel,
            peerId: peerId,
            from: "maker-1",
            state: "open",
            isOpen: true,
            isExpired: false,
            isSnoozed: false,
            tier: tier,
            tierName: tierName,
            createdAtMs: 1_700_000_000_000,
            metadata: metadata
        )
    }

    @Test("MobileInboxItem parses advisory triage, recorded vs resumed answer status, quiet handoff, and sealed hint")
    func mobileInboxItemParsesPhase1Metadata() {
        let recorded = Self.makeItem(
            id: "c-rec",
            projectSlug: "atlas",
            metadata: [
                "project_sealed": "true",
                "dedup_key": "inc:atlas:42",
                "cos_triage_by": "cos.atlas",
                "cos_triage_recommendation": "Check diff before approving.",
                "answer_delivery_status": "recorded",
            ]
        )
        #expect(recorded.isSealedHint == true)
        #expect(recorded.notificationDedupKey == "inc:atlas:42")
        #expect(recorded.cosTriageBy == "cos.atlas")
        #expect(recorded.cosTriageRecommendation == "Check diff before approving.")
        #expect(recorded.answerDeliveryStatus == "recorded")
        #expect(recorded.answerDeliveryDisplayText == "Answer recorded (target not resumed)")

        let resumed = Self.makeItem(
            id: "c-res",
            metadata: [
                "answer_delivery_status": "resumed",
                "answer_resumed_targets": "coordinator, cos/atlas",
            ]
        )
        #expect(resumed.answerDeliveryStatus == "resumed")
        #expect(resumed.answerResumedTargets == ["coordinator", "cos/atlas"])
        #expect(resumed.answerDeliveryDisplayText == "Answer delivered · resumed @coordinator, @cos/atlas")

        let handoff = Self.makeItem(
            id: "c-hand",
            itemKind: "handoff",
            tier: 2,
            tierName: "alerts_and_updates",
            metadata: ["quiet_handoff": "true"]
        )
        #expect(handoff.isQuietHandoff == true)
    }

    @Test("CompanionNotificationManager redacts Sealed/unknown projects, skips quiet handoffs, and deduplicates by dedup_key across replay")
    func companionNotificationManagerRedactionSuppressionAndDedup() {
        let manager = CompanionNotificationManager()
        let standard: Set<String> = ["atlas"]
        let sealed: Set<String> = ["vault"]

        // Initial seed load produces zero burst notifications
        let seed = [
            Self.makeItem(
                id: "c-seed",
                title: "Already open",
                projectSlug: "atlas",
                metadata: ["dedup_key": "inc:seed"]
            )
        ]
        let initialPayloads = manager.collectNewPayloads(
            from: seed,
            knownStandardProjectSlugs: standard,
            knownSealedProjectSlugs: sealed
        )
        #expect(initialPayloads.isEmpty)

        // Live update with: replayed dedup_key, quiet handoff, Sealed item, unknown-project item, and Standard item
        let liveBatch = [
            Self.makeItem(
                id: "c-seed-replay",
                title: "Duplicate replay",
                projectSlug: "atlas",
                metadata: ["dedup_key": "inc:seed"]
            ),
            Self.makeItem(
                id: "c-quiet",
                itemKind: "handoff",
                title: "Quiet completion",
                projectSlug: "atlas",
                tier: 2,
                tierName: "alerts_and_updates",
                metadata: ["quiet_handoff": "true"]
            ),
            Self.makeItem(
                id: "c-vault",
                itemKind: "approval",
                title: "Vault transfer",
                summary: "Confidential",
                projectSlug: "vault",
                tier: 0,
                tierName: "needs_approval",
                metadata: ["dedup_key": "inc:vault-1"]
            ),
            Self.makeItem(
                id: "c-unknown",
                itemKind: "question",
                title: "Unknown project secret",
                summary: "Must be redacted",
                projectSlug: "unhydrated-proj",
                tier: 1,
                tierName: "questions"
            ),
            Self.makeItem(
                id: "c-atlas",
                itemKind: "question",
                title: "Standard question",
                summary: "Safe to show",
                projectSlug: "atlas",
                tier: 1,
                tierName: "questions"
            ),
        ]

        let payloads = manager.collectNewPayloads(
            from: liveBatch,
            knownStandardProjectSlugs: standard,
            knownSealedProjectSlugs: sealed
        )
        #expect(payloads.count == 3)

        let vaultPayload = payloads.first { $0.dedupKey == "inc:vault-1" }
        #expect(vaultPayload?.isRedacted == true)
        #expect(vaultPayload?.title == RedactedNotificationCopy.title)
        #expect(vaultPayload?.body == RedactedNotificationCopy.body)
        #expect(vaultPayload?.title.contains("Vault") == false)
        #expect(vaultPayload?.identifier.hasPrefix("epsilon-private-") == true)
        #expect(vaultPayload?.identifier.contains("vault") == false)

        let unknownPayload = payloads.first { $0.dedupKey == "c-unknown" }
        #expect(unknownPayload?.isRedacted == true)
        #expect(unknownPayload?.title == RedactedNotificationCopy.title)
        #expect(unknownPayload?.title.contains("Unknown") == false)

        let atlasPayload = payloads.first { $0.dedupKey == "c-atlas" }
        #expect(atlasPayload?.isRedacted == false)
        #expect(atlasPayload?.title == "Question — Standard question")

        // Replaying the same batch produces ZERO duplicate notifications
        let replayPayloads = manager.collectNewPayloads(
            from: liveBatch,
            knownStandardProjectSlugs: standard,
            knownSealedProjectSlugs: sealed
        )
        #expect(replayPayloads.isEmpty)
    }

    @Test("CompanionStore discussItem and openInSwarmContext fail closed on Sealed/unknown items and route Single-Voice to cos.<slug>")
    func companionStoreFailClosedAndSingleVoiceDiscuss() {
        let store = CompanionStore.previewDemo(paired: true)
        store.selectedTab = .inbox
        store.clearError()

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
        let atlasCos = CosSummary(
            cosId: "cos.atlas",
            project: "atlas",
            label: "Atlas CoS",
            boundary: "standard",
            enabled: true,
            sessionId: "sess-cos-atlas",
            pinnedNode: nil
        )
        store.setProjectBoundaries(projects: [vaultProject, atlasProject], cosAgents: [atlasCos])

        // 1. Sealed item -> discussItem fails closed, NEVER switches to .cos, NEVER attaches to Global CoS!
        let sealedItem = Self.makeItem(
            id: "c-vault-1",
            title: "Secret vault card",
            swarmId: "",
            projectSlug: "vault"
        )
        let sealedDecision = store.discussItem(sealedItem)
        if case .failClosed(let banner) = sealedDecision {
            #expect(banner.contains("Sealed"))
        } else {
            Issue.record("Expected failClosed for Sealed project item, got \(sealedDecision)")
        }
        #expect(store.selectedTab == .inbox)
        #expect(store.errorBanner?.contains("Sealed") == true)
        #expect(store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: "peer-local")).activeHandoffCard == nil)

        // 2. openInSwarmContext with empty swarmId on unknown project -> ALSO fails closed (NEVER leaks to Global CoS)!
        store.clearError()
        let unknownItem = Self.makeItem(
            id: "c-unknown-1",
            title: "Unknown project card",
            swarmId: "",
            projectSlug: "stale-remote-proj"
        )
        store.openInSwarmContext(unknownItem)
        #expect(store.selectedTab == .inbox)
        #expect(store.errorBanner?.contains("privacy boundary") == true)
        #expect(store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: "peer-local")).activeHandoffCard == nil)

        // 3. Enabled online cos.atlas -> Single-Voice routes directly to cos.atlas agent session!
        store.clearError()
        let atlasItem = Self.makeItem(
            id: "c-atlas-1",
            title: "Atlas review",
            swarmId: "",
            projectSlug: "atlas"
        )
        let atlasDecision = store.discussItem(atlasItem)
        #expect(atlasDecision == .routeToProjectCos(slug: "atlas", sessionId: "sess-cos-atlas", pinnedPeerId: nil))
        #expect(store.selectedTab == .cos)
        #expect(store.activeChatTarget?.sessionId == "sess-cos-atlas")
        #expect(store.activeChatTarget?.displayTitle == "@cos.atlas")

        // 4. Defect #1: Known Standard project with enabled OFFLINE pinned cos.<slug> MUST block
        //    with calm offline banner and ZERO Global CoS fallback!
        let glamdringPeer = "102030405060708090a0b0c0d0e0f001102030405060708090a0b0c0d0e0f001"
        let betaProject = ProjectRecord(
            slug: "beta",
            title: "Beta",
            repoPath: "/beta",
            cos: ProjectCosConfig(enabled: true, boundary: "standard", pinnedNode: glamdringPeer)
        )
        let epsilonProject = ProjectRecord(
            slug: "epsilon",
            title: "Epsilon",
            repoPath: "/epsilon",
            cos: ProjectCosConfig(enabled: false, boundary: "standard")
        )
        let betaCos = CosSummary(
            cosId: "cos.beta",
            project: "beta",
            label: "Beta CoS",
            boundary: "standard",
            enabled: true,
            sessionId: "sess-cos-beta",
            pinnedNode: glamdringPeer
        )
        store.setProjectBoundaries(
            projects: [vaultProject, atlasProject, betaProject, epsilonProject],
            cosAgents: [atlasCos, betaCos]
        )
        store.selectedTab = .inbox
        store.clearError()
        let betaItem = Self.makeItem(
            id: "c-beta-1",
            title: "Beta offline question",
            swarmId: "",
            projectSlug: "beta"
        )
        let betaDecision = store.discussItem(betaItem)
        if case .failClosed(let banner) = betaDecision {
            #expect(banner.contains("offline"))
            #expect(banner.contains("glamdring"))
        } else {
            Issue.record("Expected failClosed for offline Standard project CoS, got \(betaDecision)")
        }
        #expect(store.selectedTab == .inbox)
        #expect(store.errorBanner?.contains("offline") == true)
        #expect(store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: "peer-local")).activeHandoffCard == nil)

        // 5. Defect #2 & #3: Remote item with nil projectSlug and bare swarmId colliding with
        //    orcrist's Standard swarm ("ios-iroh-mesh") MUST fail closed on BOTH notifications
        //    (opaque ID, zero swarm slug leak) AND Discuss (zero Global CoS fallback)!
        store.clearError()
        let remoteCollisionItem = Self.makeItem(
            id: "c-remote-collision",
            title: "Remote private swarm card",
            summary: "Must not match orcrist's epsilon swarm",
            swarmId: "ios-iroh-mesh",
            projectSlug: nil,
            nodeLabel: "glamdring",
            peerId: glamdringPeer,
            metadata: ["dedup_key": "swarm:ios-iroh-mesh:secret-q1"]
        )
        let notifManager = CompanionNotificationManager()
        let remotePayloads = notifManager.collectNewPayloads(
            from: [remoteCollisionItem],
            knownStandardProjectSlugs: store.projectBoundarySets.standard,
            knownSealedProjectSlugs: store.projectBoundarySets.sealed,
            seedInitialLoad: false
        )
        #expect(remotePayloads.count == 1)
        #expect(remotePayloads.first?.isRedacted == true)
        #expect(remotePayloads.first?.title == RedactedNotificationCopy.title)
        #expect(remotePayloads.first?.identifier.hasPrefix("epsilon-private-") == true)
        #expect(remotePayloads.first?.identifier.contains("ios-iroh-mesh") == false)

        let collisionDecision = store.discussItem(remoteCollisionItem)
        if case .failClosed(let banner) = collisionDecision {
            #expect(banner.contains("privacy boundary"))
        } else {
            Issue.record("Expected failClosed for unverified remote swarm collision, got \(collisionDecision)")
        }
        #expect(store.selectedTab == .inbox)
        #expect(store.errorBanner?.contains("privacy boundary") == true)
        #expect(store.chatThreads.thread(for: .chiefOfStaff(nodePeerId: glamdringPeer)).activeHandoffCard == nil)
    }
}
#endif
