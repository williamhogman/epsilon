import AppKit
import EpsilonShared
import SwiftUI

/// Crisp, calm macOS `MenuBarExtra` popover view showing live mesh status,
/// top pending Attention Inbox items, and 1-click workspace navigation.
struct MenuBarContentView: View {
    let store: EpsilonStore
    let openMainWindow: () -> Void

    private var topPendingItems: [InboxProjectionItem] {
        Array(store.filteredInboxItems(for: .allOpen).prefix(5))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerSection
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.top, Theme.Spacing.md)
                .padding(.bottom, Theme.Spacing.md)

            HairlineDivider()

            pendingInboxSection
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.sm)

            HairlineDivider()

            quickActionsSection
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.sm)
        }
        .frame(width: 340)
        .background(Theme.bgCanvas)
    }

    // MARK: - Live Header

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                Circle()
                    .fill(connectionDotColor)
                    .frame(width: 8, height: 8)
                    .overlay(
                        Circle()
                            .strokeBorder(connectionDotColor.opacity(0.35), lineWidth: 2)
                            .frame(width: 12, height: 12)
                    )

                Text(store.connectionState.displayLabel)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                Spacer(minLength: Theme.Spacing.xs)

                if let version = store.daemonInfo?.daemonVersion, !version.isEmpty {
                    Text(version.hasPrefix("v") ? version : "v\(version)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(Theme.textMuted)
                        .lineLimit(1)
                }
            }

            HStack(spacing: Theme.Spacing.xs) {
                EpsilonStatusPill(
                    "\(store.activeAgentsCount) \(store.activeAgentsCount == 1 ? "agent" : "agents")",
                    foreground: store.activeAgentsCount > 0 ? Theme.statusOnline : Theme.textSecondary,
                    background: store.activeAgentsCount > 0 ? Theme.statusOnlineSoft : Theme.bgSubtle,
                    symbol: "cpu"
                )

                EpsilonStatusPill(
                    "\(store.unreadInboxCount) unread",
                    foreground: unreadPillForeground,
                    background: unreadPillBackground,
                    symbol: "tray.full"
                )

                Spacer(minLength: 0)
            }
        }
    }

    private var connectionDotColor: Color {
        switch store.connectionState {
        case .connected:
            return Theme.statusOnline
        case .connecting, .reconnecting:
            return Theme.statusWarn
        case .failed:
            return Theme.statusError
        case .disconnected:
            return Theme.statusOffline
        }
    }

    private var unreadPillForeground: Color {
        if store.inboxCounts.needsApproval > 0 {
            return Theme.statusWarn
        }
        return store.unreadInboxCount > 0 ? Theme.accent : Theme.textSecondary
    }

    private var unreadPillBackground: Color {
        if store.inboxCounts.needsApproval > 0 {
            return Theme.statusWarnSoft
        }
        return store.unreadInboxCount > 0 ? Theme.accentSoft : Theme.bgSubtle
    }

    // MARK: - Pending Attention Inbox

    private var pendingInboxSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.xs) {
                Text("Pending Attention")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)

                if store.unreadInboxCount > 0 {
                    EpsilonStatusPill(
                        "\(store.unreadInboxCount)",
                        foreground: unreadPillForeground,
                        background: unreadPillBackground
                    )
                }

                Spacer(minLength: 0)

                if store.unreadInboxCount > topPendingItems.count, !topPendingItems.isEmpty {
                    Text("Top \(topPendingItems.count)")
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                }
            }
            .padding(.horizontal, Theme.Spacing.xs)
            .padding(.bottom, 2)

            if !(store.onboardingView?.healthy ?? store.connectionState.isConnected)
                || store.onboardingView?.emptyState.kind == "daemon_offline"
            {
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: "bolt.slash.circle")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(Theme.statusWarn)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(store.onboardingView?.emptyState.title ?? "Daemon offline")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Theme.textPrimary)
                        Text(store.onboardingView?.offlineRecovery?.cliHint ?? "Run epsilon daemon")
                            .font(.caption.monospaced())
                            .foregroundStyle(Theme.textMuted)
                    }

                    Spacer(minLength: 0)

                    Button("Reconnect") {
                        Task { await store.reconnectDaemon() }
                    }
                    .font(.caption.weight(.semibold))
                    .buttonStyle(.plain)
                    .foregroundStyle(Theme.accent)
                }
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.sm)
                .epsilonSurface(
                    fill: Theme.statusWarnSoft,
                    cornerRadius: Theme.Radius.row,
                    borderColor: Theme.statusWarn.opacity(0.3)
                )
            } else if topPendingItems.isEmpty {
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: "checkmark.circle")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(Theme.statusOnline)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("Inbox clear")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Theme.textPrimary)
                        Text("No pending approvals or blocking questions")
                            .font(.caption)
                            .foregroundStyle(Theme.textMuted)
                    }

                    Spacer(minLength: 0)
                }
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.sm)
                .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
            } else {
                VStack(spacing: 2) {
                    ForEach(topPendingItems) { item in
                        MenuBarInboxRow(item: item) {
                            store.selectedInboxTab = item.isApproval ? .approvals : .allOpen
                            Task { await store.navigate(to: .inbox) }
                            openMainWindow()
                        }
                    }
                }
            }
        }
    }

    // MARK: - Quick Actions

    private var quickActionsSection: some View {
        VStack(alignment: .leading, spacing: 2) {
            MenuBarActionRow(
                title: "Open Epsilon Window",
                symbol: "macwindow"
            ) {
                openMainWindow()
            }

            MenuBarActionRow(
                title: "Open Attention Inbox",
                symbol: "tray.full",
                trailingBadge: store.unreadInboxCount > 0 ? "\(store.unreadInboxCount)" : nil
            ) {
                Task { await store.navigate(to: .inbox) }
                openMainWindow()
            }

            MenuBarActionRow(
                title: "Open Chief of Staff",
                symbol: "sparkles"
            ) {
                Task { await store.navigate(to: .chiefOfStaff) }
                openMainWindow()
            }

            MenuBarActionRow(
                title: "Refresh Mesh",
                symbol: "arrow.clockwise",
                isBusy: store.isRefreshing
            ) {
                Task { await store.refreshAll(refreshRemote: true) }
            }

            HairlineDivider()
                .padding(.vertical, Theme.Spacing.xs)
                .padding(.horizontal, Theme.Spacing.xs)

            MenuBarActionRow(
                title: "Quit Epsilon",
                symbol: "power",
                shortcutHint: "⌘Q",
                isSubtle: true
            ) {
                NSApplication.shared.terminate(nil)
            }
        }
    }
}

// MARK: - Supporting Rows

private struct MenuBarInboxRow: View {
    let item: InboxProjectionItem
    let action: () -> Void

    @State private var isHovered = false

    private var visuals: (symbol: String, foreground: Color, background: Color) {
        CalmFormat.cardVisuals(for: item.cardKind ?? (item.isApproval ? "approval" : "card"))
    }

    private var timestampMs: UInt64 {
        item.updatedAtMs > 0 ? item.updatedAtMs : item.createdAtMs
    }

    var body: some View {
        Button(action: action) {
            HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                Image(systemName: visuals.symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(visuals.foreground)
                    .frame(width: 24, height: 24)
                    .background(visuals.background)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.badge, style: .continuous))
                    .padding(.top, 1)

                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(item.displayTitle)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)

                    HStack(spacing: Theme.Spacing.xs) {
                        if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
                            EpsilonStatusPill(
                                nodeLabel,
                                foreground: Theme.textSecondary,
                                background: Theme.bgSubtle
                            )
                        }

                        Text(CalmFormat.relativeTime(fromMs: timestampMs))
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                            .lineLimit(1)

                        Spacer(minLength: 0)
                    }
                }
            }
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(isHovered ? Theme.bgSubtle : Theme.bgSurface)
            .modifier(
                HairlineRoundedBorder(
                    cornerRadius: Theme.Radius.badge + 2,
                    color: isHovered ? Theme.borderDefault : Theme.borderSubtle
                )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
    }
}

private struct MenuBarActionRow: View {
    let title: String
    let symbol: String
    var trailingBadge: String? = nil
    var shortcutHint: String? = nil
    var isBusy: Bool = false
    var isSubtle: Bool = false
    let action: () -> Void

    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: symbol)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(isSubtle ? Theme.textSecondary : Theme.textPrimary)
                    .frame(width: 18, alignment: .center)

                Text(title)
                    .font(.subheadline)
                    .foregroundStyle(isSubtle ? Theme.textSecondary : Theme.textPrimary)
                    .lineLimit(1)

                Spacer(minLength: Theme.Spacing.xs)

                if isBusy {
                    ProgressView()
                        .controlSize(.mini)
                } else if let trailingBadge {
                    EpsilonStatusPill(
                        trailingBadge,
                        foreground: Theme.accent,
                        background: Theme.accentSoft
                    )
                } else if let shortcutHint {
                    Text(shortcutHint)
                        .font(.caption2.monospaced())
                        .foregroundStyle(Theme.textMuted)
                }
            }
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: Theme.Radius.badge, style: .continuous)
                    .fill(isHovered ? Theme.bgSubtle : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(isBusy)
        .onHover { hovering in
            isHovered = hovering
        }
    }
}
