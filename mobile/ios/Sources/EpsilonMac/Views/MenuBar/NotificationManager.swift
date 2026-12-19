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
        center.setNotificationCategories([approvalCategory, questionCategory])

        Task { @MainActor [weak self] in
            guard let self, self.isBundledApp else { return }
            let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(
                options: [.alert, .sound, .badge]
            )) ?? false
            self.authorizationGranted = granted
        }
    }

    /// Posts local macOS notifications for active urgent Inbox items (Approvals
    /// and blocking Questions), deduplicated by `item.actionTargetId`.
    /// Safe no-op when unbundled.
    func notifyUrgentItems(_ items: [InboxProjectionItem]) {
        guard isBundledApp else { return }
        if !isConfigured {
            configureIfBundled()
        }

        let urgentItems = items.filter { item in
            (item.isApproval && item.tier.isActive) || item.tier == .questions
        }
        guard !urgentItems.isEmpty else { return }

        for item in urgentItems {
            let key = item.actionTargetId
            guard !key.isEmpty, !deliveredKeys.contains(key) else { continue }
            recordDeliveredKey(key)

            let identifier = "epsilon.inbox.\(key)"
            let titlePrefix = item.isApproval ? "Approval Needed" : "Question"
            let title = "\(titlePrefix) — \(item.displayTitle)"
            let subtitle = provenanceSubtitle(for: item)
            let body = conciseBody(for: item)
            let threadIdentifier = item.swarmId ?? item.nodeLabel ?? "epsilon-inbox"
            let categoryIdentifier = item.isApproval ? "epsilon.inbox.approval" : "epsilon.inbox.question"

            Task { @MainActor [weak self] in
                guard let self, self.isBundledApp else { return }
                let content = UNMutableNotificationContent()
                content.title = title
                if !subtitle.isEmpty {
                    content.subtitle = subtitle
                }
                content.body = body
                content.sound = .default
                content.threadIdentifier = threadIdentifier
                content.categoryIdentifier = categoryIdentifier

                let request = UNNotificationRequest(
                    identifier: identifier,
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

    private func provenanceSubtitle(for item: InboxProjectionItem) -> String {
        let parts: [String] = [item.nodeLabel, item.projectSlug, item.swarmId]
            .compactMap { raw in
                guard let raw else { return nil }
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : trimmed
            }
        return parts.joined(separator: " · ")
    }

    private func conciseBody(for item: InboxProjectionItem) -> String {
        let trimmedSummary = item.summary.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmedSummary.isEmpty ? item.displayTitle : trimmedSummary
        let singleLine = base
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        if singleLine.count > 240 {
            return String(singleLine.prefix(239)) + "…"
        }
        return singleLine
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
