import EpsilonShared
import Foundation

@MainActor
final class NotificationManager {
    func configureIfBundled() {}
    func notifyUrgentItems(_ items: [InboxProjectionItem]) {}
}
