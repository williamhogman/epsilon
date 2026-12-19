import Foundation
import SwiftUI

// MARK: - Multiplatform Flow Layout

/// Lightweight wrapping horizontal layout (iOS 17+ & macOS 14+) so metadata pills
/// never clip on narrow screens while staying on a single crisp row on desktop.
struct SharedPillFlowLayout: Layout {
    var horizontalSpacing: CGFloat = Theme.Spacing.xs
    var verticalSpacing: CGFloat = Theme.Spacing.xs

    func sizeThatFits(
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var currentX: CGFloat = 0
        var currentY: CGFloat = 0
        var lineHeight: CGFloat = 0
        var totalWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > 0 && currentX + size.width > maxWidth {
                currentX = 0
                currentY += lineHeight + verticalSpacing
                lineHeight = 0
            }
            totalWidth = max(totalWidth, currentX + size.width)
            lineHeight = max(lineHeight, size.height)
            currentX += size.width + horizontalSpacing
        }

        return CGSize(
            width: proposal.width ?? totalWidth,
            height: currentY + lineHeight
        )
    }

    func placeSubviews(
        in bounds: CGRect,
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) {
        var currentX = bounds.minX
        var currentY = bounds.minY
        var lineHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > bounds.minX && currentX + size.width > bounds.maxX {
                currentX = bounds.minX
                currentY += lineHeight + verticalSpacing
                lineHeight = 0
            }
            subview.place(
                at: CGPoint(x: currentX, y: currentY),
                proposal: ProposedViewSize(size)
            )
            lineHeight = max(lineHeight, size.height)
            currentX += size.width + horizontalSpacing
        }
    }
}

// MARK: - Node Provenance Pill

/// Displays node provenance (`local` vs remote peer e.g. `orcrist`), visually
/// distinguishing remote mesh peers with an accent tint and server icon.
public struct SharedInboxNodePill: View {
    public let label: String
    public let isRemote: Bool

    public init(label: String, isRemote: Bool) {
        self.label = label
        self.isRemote = isRemote
    }

    public var body: some View {
        EpsilonStatusPill(
            label,
            foreground: isRemote ? Theme.accent : Theme.textSecondary,
            background: isRemote ? Theme.accentSoft : Theme.bgSubtle,
            symbol: isRemote ? "server.rack" : "desktopcomputer"
        )
    }
}

// MARK: - Card Header

/// Multiplatform reusable Attention Inbox card header + metadata badges shared by macOS & iOS.
public struct SharedInboxCardHeader: View {
    public let item: InboxProjectionItem
    public let isRemote: Bool

    public init(item: InboxProjectionItem, isRemote: Bool = false) {
        self.item = item
        self.isRemote = isRemote
    }

    private var resolvedNodeLabel: String? {
        if let label = item.nodeLabel?.trimmingCharacters(in: .whitespacesAndNewlines), !label.isEmpty {
            return label
        }
        if let peerId = item.peerId?.trimmingCharacters(in: .whitespacesAndNewlines), !peerId.isEmpty {
            if peerId == "local" {
                return "local"
            }
            return CalmFormat.shortDigest(peerId)
        }
        return nil
    }

    public var body: some View {
        let kind = item.cardKind ?? (item.isApproval ? "approval" : "card")
        let visuals = CalmFormat.cardVisuals(for: kind)

        HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            SharedPillFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                EpsilonStatusPill(
                    CalmFormat.displayKindLabel(kind),
                    foreground: visuals.foreground,
                    background: visuals.background,
                    symbol: visuals.symbol
                )

                if let nodeLabel = resolvedNodeLabel {
                    SharedInboxNodePill(label: nodeLabel, isRemote: isRemote)
                }

                if let projectSlug = item.projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !projectSlug.isEmpty {
                    EpsilonStatusPill(
                        projectSlug,
                        foreground: Theme.textSecondary,
                        background: Theme.bgSubtle,
                        symbol: "folder"
                    )
                }

                if let swarmId = item.swarmId?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !swarmId.isEmpty {
                    EpsilonStatusPill(
                        swarmId,
                        foreground: Theme.textSecondary,
                        background: Theme.bgSubtle,
                        symbol: "circle.hexagongrid"
                    )
                }

                if let delegatedBy = item.delegatedBy?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !delegatedBy.isEmpty {
                    DelegatedProvenancePill(delegatedBy: delegatedBy)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(CalmFormat.relativeTime(fromMs: max(item.updatedAtMs, item.createdAtMs)))
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.top, 2)
        }
    }
}

// MARK: - Countdown & Status Badges

/// Displays snooze wake countdown, expiry countdown, and resolved/terminal state pills.
public struct SharedInboxCountdownBadges: View {
    public let item: InboxProjectionItem

    public init(item: InboxProjectionItem) {
        self.item = item
    }

    private var snoozeLabel: String? {
        guard item.isSnoozed else { return nil }
        return CalmFormat.snoozeCountdown(untilMs: item.snoozedUntilMs) ?? "Snoozed"
    }

    private var expiryInfo: (text: String, isUrgent: Bool)? {
        guard let expiresAtMs = item.expiresAtMs,
              let label = CalmFormat.expiryCountdown(expiresAtMs: expiresAtMs)
        else {
            return nil
        }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
        let isUrgent = expiresAtMs <= nowMs || (expiresAtMs - nowMs) < 300_000
        return (label, isUrgent)
    }

    private var statusBadgeInfo: (label: String, symbol: String, fg: Color, bg: Color)? {
        let lower = item.status.lowercased()
        let isTerminalStatus = !item.tier.isActive && !item.isSnoozed
        let isExplicitNonOpen = !lower.isEmpty && lower != "open" && lower != "pending"
        guard isTerminalStatus || isExplicitNonOpen else { return nil }

        let label = CalmFormat.displayStateLabel(item.status)
        switch lower {
        case "approved_once", "approved_for_swarm", "resolved", "responded":
            return (label, "checkmark.circle.fill", Theme.statusOnline, Theme.statusOnlineSoft)
        case "denied":
            return (label, "xmark.circle.fill", Theme.statusError, Theme.statusErrorSoft)
        case "expired":
            return (label, "clock.badge.xmark", Theme.statusError, Theme.statusErrorSoft)
        case "cancelled":
            return (label, "slash.circle", Theme.textMuted, Theme.bgSubtle)
        default:
            return (label, "info.circle", Theme.textSecondary, Theme.bgSubtle)
        }
    }

    private var hasAnyBadge: Bool {
        snoozeLabel != nil || expiryInfo != nil || statusBadgeInfo != nil
    }

    public var body: some View {
        if hasAnyBadge {
            SharedPillFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                if let snoozeLabel {
                    EpsilonStatusPill(
                        snoozeLabel,
                        foreground: Theme.statusWarn,
                        background: Theme.statusWarnSoft,
                        symbol: "clock.badge"
                    )
                }

                if let expiryInfo {
                    EpsilonStatusPill(
                        expiryInfo.text,
                        foreground: expiryInfo.isUrgent ? Theme.statusError : Theme.statusWarn,
                        background: expiryInfo.isUrgent ? Theme.statusErrorSoft : Theme.statusWarnSoft,
                        symbol: "hourglass"
                    )
                }

                if let statusBadgeInfo {
                    EpsilonStatusPill(
                        statusBadgeInfo.label,
                        foreground: statusBadgeInfo.fg,
                        background: statusBadgeInfo.bg,
                        symbol: statusBadgeInfo.symbol
                    )
                }
            }
        }
    }
}

// MARK: - Inline Error Banner

/// Clean multiplatform inline error banner with optional dismiss button.
public struct SharedInboxErrorBanner: View {
    public let message: String
    public let onDismiss: (() -> Void)?

    public init(message: String, onDismiss: (() -> Void)? = nil) {
        self.message = message
        self.onDismiss = onDismiss
    }

    public var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.statusError)
                .padding(.top, 1)

            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.statusError)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)

            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.statusError.opacity(0.8))
                        .padding(4)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss error")
            }
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .epsilonSurface(
            fill: Theme.statusErrorSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.statusError.opacity(0.28)
        )
    }
}

// MARK: - Interactive Choices List

/// Interactive multiplatform choice pill/button list for Question & Decision cards.
public struct SharedInboxChoicesList: View {
    public let choices: [InboxChoice]
    public let selectedChoiceId: String?
    public let isDisabled: Bool
    public let onSelect: (InboxChoice) -> Void

    public init(
        choices: [InboxChoice],
        selectedChoiceId: String? = nil,
        isDisabled: Bool = false,
        onSelect: @escaping (InboxChoice) -> Void
    ) {
        self.choices = choices
        self.selectedChoiceId = selectedChoiceId
        self.isDisabled = isDisabled
        self.onSelect = onSelect
    }

    private var hasDescriptions: Bool {
        choices.contains { choice in
            if let desc = choice.description?.trimmingCharacters(in: .whitespacesAndNewlines) {
                return !desc.isEmpty
            }
            return false
        }
    }

    public var body: some View {
        Group {
            if hasDescriptions {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    ForEach(choices) { choice in
                        choiceRowButton(choice)
                    }
                }
            } else {
                SharedPillFlowLayout(horizontalSpacing: Theme.Spacing.sm, verticalSpacing: Theme.Spacing.xs) {
                    ForEach(choices) { choice in
                        choicePillButton(choice)
                    }
                }
            }
        }
        .opacity(isDisabled ? 0.6 : 1.0)
    }

    private func choiceRowButton(_ choice: InboxChoice) -> some View {
        let isSelected = selectedChoiceId == choice.id
        return Button {
            onSelect(choice)
        } label: {
            HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isSelected ? Theme.accent : Theme.textMuted)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 2) {
                    Text(choice.label)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(isSelected ? Theme.accent : Theme.textPrimary)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    if let description = choice.description?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !description.isEmpty {
                        Text(description)
                            .font(.caption2)
                            .foregroundStyle(Theme.textSecondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, Theme.Spacing.sm)
            .epsilonSurface(
                fill: isSelected ? Theme.accentSoft : Theme.bgSubtle,
                cornerRadius: Theme.Radius.row,
                borderColor: isSelected ? Theme.accent : Theme.borderSubtle
            )
            .contentShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
    }

    private func choicePillButton(_ choice: InboxChoice) -> some View {
        let isSelected = selectedChoiceId == choice.id
        return Button {
            onSelect(choice)
        } label: {
            HStack(spacing: 5) {
                if isSelected {
                    Image(systemName: "checkmark")
                        .font(.caption2.weight(.bold))
                }
                Text(choice.label)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(isSelected ? Theme.accent : Theme.textPrimary)
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, 6)
            .epsilonCapsule(
                fill: isSelected ? Theme.accentSoft : Theme.bgSubtle,
                borderColor: isSelected ? Theme.accent : Theme.borderDefault
            )
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
    }
}
