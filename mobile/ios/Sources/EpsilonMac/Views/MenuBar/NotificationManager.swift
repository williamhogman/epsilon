import AppKit
import EpsilonShared
import Foundation
import UserNotifications

/// Crash-proof native macOS `UserNotifications` coordinator for bundled `Epsilon.app`.
///
/// Unbundled runs (`swift run EpsilonMac`, XCTest) MUST NOT touch
/// `UNUserNotificationCenter.current()`, which raises an uncatchable Objective-C
/// `NSInternalInconsistencyException` (`bundleProxyForCurrentProcess is nil`).
@MainActor
final class NotificationManager {
    private static let maxDeliveredKeys = 512

    private var isConfigured = false
    private var authorizationGranted = false
    private var deliveredKeys: Set<String> = []
    private var deliveredOrder: [String] = []
    private let delegate = ForegroundNotificationDelegate()

    private var isBundledApp: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    init() {}

    /// Configures notification authorization and foreground presentation delegate
    /// when running inside a proper `.app` bundle. Safe no-op when unbundled.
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
            let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(
                options: [.alert, .sound, .badge]
            )) ?? false
            self.authorizationGranted = granted
        }
    }

    /// Posts local macOS notifications for active actionable Inbox items (Approvals,
    /// Questions, non-quiet Alerts), suppressing quiet Handoffs, deduplicated by
    /// `item.notificationDedupKey`, and fail-closed redacting `Sealed` or unknown-project
    /// items. Safe no-op when unbundled.
    func notifyUrgentItems(
        _ items: [InboxProjectionItem],
        knownStandardProjectSlugs: Set<String> = [],
        knownSealedProjectSlugs: Set<String> = []
    ) {
        guard isBundledApp else { return }
        if !isConfigured {
            configureIfBundled()
        }

        for item in items {
            guard let payload = InboxNotificationPolicy.buildLocalNotification(
                for: item,
                knownStandardProjectSlugs: knownStandardProjectSlugs,
                knownSealedProjectSlugs: knownSealedProjectSlugs
            ) else {
                continue
            }
            guard !deliveredKeys.contains(payload.dedupKey) else { continue }
            recordDeliveredKey(payload.dedupKey)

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

    // MARK: - Helpers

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

private final class ForegroundNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, Sendable {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound, .list]
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        await MainActor.run {
            NSApplication.shared.activate(ignoringOtherApps: true)
            if let window = NSApplication.shared.windows.first(where: { $0.canBecomeMain }) {
                window.makeKeyAndOrderFront(nil)
            }
        }
    }
}
