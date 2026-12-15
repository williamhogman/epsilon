import SwiftUI

private enum InboxFilter: String, CaseIterable, Identifiable {
    case needsYou = "Needs You"
    case recent = "Recent"

    var id: String { rawValue }
}

/// Tab 1: Calm Attention Inbox for `[D78]` cards and `[D70]` owner-signed approvals.
struct InboxView: View {
    @Bindable var store: CompanionStore

    @State private var filter: InboxFilter = .needsYou
    @State private var pendingDenyItem: MobileInboxItem?

    private var displayedItems: [MobileInboxItem] {
        switch filter {
        case .needsYou:
            return store.needsYouItems
        case .recent:
            return store.recentItems
        }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Theme.bgCanvas.ignoresSafeArea()

                VStack(spacing: 0) {
                    filterBar

                    if let error = store.errorBanner {
                        errorStrip(error)
                    }

                    if displayedItems.isEmpty {
                        emptyStateView
                    } else {
                        inboxList
                    }
                }
            }
            .navigationTitle("Inbox")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    ConnectionToolbarButton(state: store.connectionState) {
                        store.triggerSelectionHaptic()
                        store.isPairingSheetPresented = true
                    }
                }
            }
            .confirmationDialog(
                "Deny this dispatch?",
                isPresented: Binding(
                    get: { pendingDenyItem != nil },
                    set: { if !$0 { pendingDenyItem = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("Deny Dispatch", role: .destructive) {
                    if let target = pendingDenyItem {
                        pendingDenyItem = nil
                        Task {
                            _ = await store.signAndSendApproval(
                                item: target,
                                decision: .deny,
                                reason: nil
                            )
                        }
                    }
                }
                Button("Cancel", role: .cancel) {
                    pendingDenyItem = nil
                }
            } message: {
                if let target = pendingDenyItem {
                    Text("Sign an Ed25519 denial for \"\(target.title)\".")
                }
            }
        }
    }

    // MARK: - Subviews

    private var filterBar: some View {
        Picker("Inbox Filter", selection: $filter) {
            ForEach(InboxFilter.allCases) { segment in
                Text(segment.rawValue).tag(segment)
            }
        }
        .pickerStyle(.segmented)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.sm)
        .padding(.bottom, Theme.Spacing.md)
        .onChange(of: filter) { _, _ in
            store.triggerSelectionHaptic()
        }
    }

    private func errorStrip(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.circle")
                .foregroundStyle(Theme.statusError)
                .accessibilityHidden(true)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.textPrimary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                store.clearError()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss error")
        }
        .padding(.leading, Theme.Spacing.md)
        .padding(.trailing, Theme.Spacing.xs)
        .companionSurface(
            fill: Theme.statusErrorSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.bottom, Theme.Spacing.sm)
    }

    private var inboxList: some View {
        List {
            ForEach(displayedItems) { item in
                NavigationLink(value: item) {
                    InboxItemRow(item: item)
                }
                .buttonStyle(.plain)
                .listRowInsets(
                    EdgeInsets(
                        top: Theme.Spacing.xs,
                        leading: Theme.Spacing.lg,
                        bottom: Theme.Spacing.xs,
                        trailing: Theme.Spacing.lg
                    )
                )
                .listRowSeparator(.hidden)
                .listRowBackground(Color.clear)
                .swipeActions(edge: .leading, allowsFullSwipe: true) {
                    if canSwipeApprove(item) {
                        Button {
                            Task {
                                _ = await store.signAndSendApproval(
                                    item: item,
                                    decision: .approveOnce,
                                    reason: nil
                                )
                            }
                        } label: {
                            Label("Approve Once", systemImage: "checkmark.shield")
                        }
                        .tint(Theme.statusOnline)
                    }
                }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    if canSwipeApprove(item) {
                        Button(role: .destructive) {
                            pendingDenyItem = item
                        } label: {
                            Label("Deny", systemImage: "xmark.shield")
                        }
                        .tint(Theme.statusError)
                    }
                }
            }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(Theme.bgCanvas)
        .refreshable {
            await store.requestRefresh()
        }
        .navigationDestination(for: MobileInboxItem.self) { item in
            CardDetailView(store: store, initialItem: item)
        }
    }

    private var emptyStateView: some View {
        ScrollView {
            VStack(spacing: Theme.Spacing.md) {
                Image(systemName: "checkmark.circle")
                    .font(.largeTitle)
                    .foregroundStyle(Theme.statusOnline)
                    .accessibilityHidden(true)

                Text(filter == .needsYou ? "All clear" : "No recent items")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)

                Text(
                    filter == .needsYou
                        ? "No cards need your attention right now."
                        : "Resolved approvals and answered cards will appear here."
                )
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, Theme.Spacing.xl)

                if !store.isPaired {
                    Button {
                        store.triggerSelectionHaptic()
                        store.isPairingSheetPresented = true
                    } label: {
                        Text("Pair Device")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .padding(.horizontal, Theme.Spacing.xl)
                            .frame(minHeight: Theme.minTapTarget)
                            .background(Theme.accentSolid)
                            .clipShape(
                                RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous)
                            )
                    }
                    .buttonStyle(.plain)
                    .padding(.top, Theme.Spacing.sm)
                    .accessibilityHint("Opens QR and URI pairing for your Epsilon swarm.")
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.top, 72)
            .padding(.horizontal, Theme.Spacing.lg)
        }
        .refreshable {
            await store.requestRefresh()
        }
    }

    private func canSwipeApprove(_ item: MobileInboxItem) -> Bool {
        filter == .needsYou && item.isOpen && item.itemKind == "approval" && item.approval != nil
    }
}

// MARK: - Inbox Row

private struct InboxItemRow: View {
    let item: MobileInboxItem

    private var visuals: (symbol: String, foreground: Color, background: Color) {
        CalmFormat.cardVisuals(for: item.itemKind)
    }

    private var expiryChipText: String? {
        guard item.isOpen, item.itemKind == "approval" else { return nil }
        return CalmFormat.expiryCountdown(expiresAtMs: item.expiresAtMs)
    }

    private var relativeAge: String {
        CalmFormat.relativeTime(fromMs: item.createdAtMs)
    }

    private var combinedAccessibilityLabel: String {
        var parts = [
            CalmFormat.displayKindLabel(item.itemKind),
            item.title,
            item.contextPillLabel,
            relativeAge
        ]
        if let expiryChipText {
            parts.append(expiryChipText)
        } else if !item.isOpen {
            parts.append(CalmFormat.displayStateLabel(item.state))
        }
        return parts.joined(separator: ", ")
    }

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.md) {
            ZStack {
                Circle()
                    .fill(visuals.background)
                    .frame(width: 28, height: 28)
                Image(systemName: visuals.symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(visuals.foreground)
            }
            .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(item.title)
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                ViewThatFits(in: .horizontal) {
                    metadataInline
                    metadataStacked
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .accessibilityHidden(true)
        }
        .padding(Theme.Spacing.md)
        .frame(minHeight: Theme.minTapTarget)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel(combinedAccessibilityLabel)
        .accessibilityHint("Opens card details and actions.")
    }

    private var metadataInline: some View {
        HStack(spacing: Theme.Spacing.sm) {
            contextPill
            timestampText
            trailingStatusChip
        }
    }

    private var metadataStacked: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            contextPill
            HStack(spacing: Theme.Spacing.sm) {
                timestampText
                trailingStatusChip
            }
        }
    }

    private var contextPill: some View {
        Text(item.contextPillLabel)
            .font(.caption)
            .foregroundStyle(Theme.textSecondary)
            .lineLimit(1)
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, 2)
            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
    }

    private var timestampText: some View {
        Text(relativeAge)
            .font(.caption)
            .foregroundStyle(Theme.textMuted)
    }

    @ViewBuilder
    private var trailingStatusChip: some View {
        if let expiry = expiryChipText {
            Text(expiry)
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.statusWarn)
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, 2)
                .companionCapsule(fill: Theme.statusWarnSoft, borderColor: Theme.borderSubtle)
        } else if !item.isOpen {
            Text(CalmFormat.displayStateLabel(item.state))
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
        }
    }
}

#Preview("Inbox") {
    InboxView(store: .previewDemo(paired: true))
}

#Preview("Inbox Empty Unpaired") {
    InboxView(store: CompanionStore(previewMode: true))
}
