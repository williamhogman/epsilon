#if os(iOS)
import EpsilonShared
import Foundation
import UserNotifications

/// Local-only iOS `UNUserNotificationCenter` coordinator for live Attention Inbox updates
/// (`Upward Escalation Phase 1`: ZERO APNs, ZERO external push servers, ZERO credentials).
///
/// - Enforces fail-closed `Sealed` / unknown-project redaction via shared `InboxNotificationPolicy`
///   (`"Private item requires attention"` / `"Open Epsilon to view details"`).
/// - Suppresses quiet `Handoff` completions, `Snoozed`, and `Resolved` items.
/// - Deduplicates across reconnect/replay by `item.notificationDedupKey` (`dedup_key ?? id`).
/// - Safe no-op in unbundled / unit-test processes where `UNUserNotificationCenter.current()`
///   is unavailable.
@MainActor
final class CompanionNotificationManager {
    private static let maxDeliveredKeys = 512

    private var isConfigured = false
    private var hasSeededInitialLoad = false
    private var deliveredKeys: Set<String> = []
    private var deliveredOrder: [String] = []
    private let delegate = CompanionForegroundNotificationDelegate()

    private var isBundledApp: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    init() {}

    /// Request local-only notification permission and register foreground presentation delegate
    /// when running inside a bundled iOS `.app`. Safe no-op in unit tests / unbundled runs.
    func configureIfBundled() {
        guard isBundledApp else { return }
        guard !isConfigured else { return }
        isConfigured = true

        let center = UNUserNotificationCenter.current()
        center.delegate = delegate

        let approvalCategory = UNNotificationCategory(
            identifier: "epsilon.inbox.approval",
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        let questionCategory = UNNotificationCategory(
            identifier: "epsilon.inbox.question",
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        let alertCategory = UNNotificationCategory(
            identifier: "epsilon.inbox.alert",
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([approvalCategory, questionCategory, alertCategory])

        Task { @MainActor [weak self] in
            guard let self, self.isBundledApp else { return }
            _ = try? await UNUserNotificationCenter.current().requestAuthorization(
                options: [.alert, .sound, .badge]
            )
        }
    }

    /// Pure deterministic payload collector used by both live `notifyNewItems(...)` and Swift
    /// unit tests (never touches `UNUserNotificationCenter` directly).
    ///
    /// On the first call (initial bootstrap load), seeds `deliveredKeys` without firing a startup
    /// notification burst unless `seedInitialLoad` is `false`.
    @discardableResult
    func collectNewPayloads(
        from items: [MobileInboxItem],
        knownStandardProjectSlugs: Set<String>,
        knownSealedProjectSlugs: Set<String>,
        seedInitialLoad: Bool = true
    ) -> [LocalNotificationPayload] {
        var payloads: [LocalNotificationPayload] = []
        let isInitialSeed = seedInitialLoad && !hasSeededInitialLoad
        if seedInitialLoad && !hasSeededInitialLoad {
            hasSeededInitialLoad = true
        }

        for item in items {
            guard let payload = InboxNotificationPolicy.buildLocalNotification(
                tier: item.inboxTier,
                isApproval: item.itemKind.lowercased() == "approval" || item.approval != nil,
                isQuietHandoff: item.isQuietHandoff,
                cardKind: item.card?.cardKind ?? item.itemKind,
                itemKind: item.itemKind,
                dedupKey: item.notificationDedupKey,
                title: item.title,
                summary: item.summary,
                nodeLabel: item.nodeLabel,
                projectSlug: item.projectSlug,
                swarmId: item.swarmId.isEmpty ? nil : item.swarmId,
                isSealedHint: item.isSealedHint,
                metadata: item.metadata,
                knownStandardProjectSlugs: knownStandardProjectSlugs,
                knownSealedProjectSlugs: knownSealedProjectSlugs,
                peerId: item.peerId,
                scopeId: nil
            ) else {
                continue
            }

            guard !deliveredKeys.contains(payload.dedupKey) else { continue }
            recordDeliveredKey(payload.dedupKey)

            if !isInitialSeed {
                payloads.append(payload)
            }
        }
        return payloads
    }

    /// Schedule local-only iOS notifications for newly arrived actionable Inbox items.
    func notifyNewItems(
        _ items: [MobileInboxItem],
        knownStandardProjectSlugs: Set<String>,
        knownSealedProjectSlugs: Set<String>
    ) {
        let payloads = collectNewPayloads(
            from: items,
            knownStandardProjectSlugs: knownStandardProjectSlugs,
            knownSealedProjectSlugs: knownSealedProjectSlugs,
            seedInitialLoad: true
        )
        guard !payloads.isEmpty, isBundledApp else { return }
        if !isConfigured {
            configureIfBundled()
        }

        for payload in payloads {
            Task { @MainActor [weak self] in
                guard let self, self.isBundledApp else { return }
                let content = UNMutableNotificationContent()
                content.title = payload.title
                if !payload.subtitle.isEmpty {
                    content.subtitle = payload.subtitle
                }
                content.body = payload.body
                content.sound = payload.urgent ? .default : nil
                content.threadIdentifier = payload.threadIdentifier
                content.categoryIdentifier = payload.categoryIdentifier

                let request = UNNotificationRequest(
                    identifier: payload.identifier,
                    content: content,
                    trigger: nil
                )
                try? await UNUserNotificationCenter.current().add(request)
            }
        }
    }

    private func recordDeliveredKey(_ key: String) {
        if deliveredKeys.count >= Self.maxDeliveredKeys {
            let evictCount = Self.maxDeliveredKeys / 2
            let toRemove = deliveredOrder.prefix(evictCount)
            for oldKey in toRemove {
                deliveredKeys.remove(oldKey)
            }
            deliveredOrder.removeFirst(min(evictCount, deliveredOrder.count))
        }
        deliveredKeys.insert(key)
        deliveredOrder.append(key)
    }
}

private final class CompanionForegroundNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, Sendable {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound, .list]
    }
}
#endif
