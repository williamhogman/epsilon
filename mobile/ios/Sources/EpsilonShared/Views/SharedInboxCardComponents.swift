import SwiftUI

/// Multiplatform reusable Attention Inbox card header + metadata badges shared by macOS & iOS.
/// (Full polish owned by Director 3.)
public struct SharedInboxCardHeader: View {
    public let item: InboxProjectionItem

    public init(item: InboxProjectionItem) {
        self.item = item
    }

    public var body: some View {
        let kind = item.cardKind ?? (item.isApproval ? "approval" : "card")
        let visuals = CalmFormat.cardVisuals(for: kind)
        HStack(spacing: Theme.Spacing.sm) {
            EpsilonStatusPill(
                CalmFormat.displayKindLabel(kind),
                foreground: visuals.foreground,
                background: visuals.background,
                symbol: visuals.symbol
            )
            if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
                EpsilonStatusPill(nodeLabel, symbol: "server.rack")
            }
            if let delegatedBy = item.delegatedBy, !delegatedBy.isEmpty {
                DelegatedProvenancePill(delegatedBy: delegatedBy)
            }
            Spacer()
            Text(CalmFormat.relativeTime(fromMs: max(item.updatedAtMs, item.createdAtMs)))
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
        }
    }
}
