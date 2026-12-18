import SwiftUI

/// Multiplatform Swarm Board message card (`#seq`, `@mention` highlighting, `URGENT` + `delegated_by` pills).
/// (Full polish owned by Director 2.)
public struct SharedBoardMessageRow: View {
    public let message: BoardMessage

    public init(message: BoardMessage) {
        self.message = message
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.sm) {
                Text("#\(message.seq)")
                    .font(.system(.caption2, design: .monospaced).weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                Text("@\(message.from)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                if let delegatedBy = message.delegatedBy, !delegatedBy.isEmpty {
                    DelegatedProvenancePill(delegatedBy: delegatedBy)
                }
                if message.urgent == true {
                    EpsilonStatusPill("URGENT", foreground: Theme.statusError, background: Theme.statusErrorSoft)
                }
                Spacer()
                Text(CalmFormat.relativeTime(fromMs: message.tsMs))
                    .font(.caption2)
                    .foregroundStyle(Theme.textMuted)
            }
            CalmFormat.markdownText(message.body)
                .font(.body)
                .foregroundStyle(Theme.textPrimary)
        }
        .padding(Theme.Spacing.md)
        .epsilonCard()
    }
}
