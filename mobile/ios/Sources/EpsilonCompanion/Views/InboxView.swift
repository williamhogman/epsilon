#if os(iOS)
import EpsilonShared
import SwiftUI

private enum InboxFilter: String, CaseIterable, Identifiable {
    case needsYou = "Needs You"
    case snoozed = "Snoozed"
    case resolved = "Resolved"

    var id: String { rawValue }
}

/// Tab 1: Calm 5-tier Attention Inbox for `[D78]` cards, `[D70]` owner-signed approvals,
/// durable `CardTriageOp` snooze (`OPP-06`), and non-impersonating `delegated_by` provenance
/// (`[D83]`, ADR 0021).
struct InboxView: View {
    @Bindable var store: CompanionStore

    @State private var filter: InboxFilter = .needsYou
    @State private var pendingDenyItem: MobileInboxItem?

    /// Proposed quick-snooze duration for swipe action ("TBD, measure first" per AGENTS.md).
    private static let quickSnoozeDurationMs: UInt64 = 3_600_000

    private var hasItemsInCurrentFilter: Bool {
        switch filter {
        case .needsYou:
            return !store.activeInboxItems.isEmpty
        case .snoozed:
            return !store.snoozedItems.isEmpty
        case .resolved:
            return !store.resolvedItems.isEmpty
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
                    } else if let notice = store.statusNotice {
                        noticeStrip(notice)
                    }

                    if !hasItemsInCurrentFilter {
                        emptyStateView
                    } else {
                        inboxList
                    }
                }
            }
            .navigationTitle("Inbox")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    ConnectionToolbarButton(status: store.activeNodeStatus) {
                        store.triggerSelectionHaptic()
                        store.isConnectionSheetPresented = true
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
            Text(segmentTitle(for: .needsYou)).tag(InboxFilter.needsYou)
            Text(segmentTitle(for: .snoozed)).tag(InboxFilter.snoozed)
            Text(segmentTitle(for: .resolved)).tag(InboxFilter.resolved)
        }
        .pickerStyle(.segmented)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.sm)
        .padding(.bottom, Theme.Spacing.md)
        .onChange(of: filter) { _, _ in
            store.triggerSelectionHaptic()
        }
    }

    private func segmentTitle(for segment: InboxFilter) -> String {
        let counts = store.inbox.tierCounts
        switch segment {
        case .needsYou:
            return counts.allOpen > 0 ? "Needs You (\(counts.allOpen))" : "Needs You"
        case .snoozed:
            return counts.snoozed > 0 ? "Snoozed (\(counts.snoozed))" : "Snoozed"
        case .resolved:
            return "Resolved"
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

    private func noticeStrip(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "paperplane.fill")
                .foregroundStyle(Theme.statusWarn)
                .accessibilityHidden(true)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.textPrimary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                store.clearStatusNotice()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss notice")
        }
        .padding(.leading, Theme.Spacing.md)
        .padding(.trailing, Theme.Spacing.xs)
        .companionSurface(
            fill: Theme.statusWarnSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.bottom, Theme.Spacing.sm)
    }

    private var inboxList: some View {
        List {
            switch filter {
            case .needsYou:
                tierSection(
                    title: "Needs Approval",
                    count: store.inbox.tierCounts.needsApproval,
                    items: store.needsApprovalItems
                )
                tierSection(
                    title: "Questions",
                    count: store.inbox.tierCounts.questions,
                    items: store.questionItems
                )
                tierSection(
                    title: "Alerts & Updates",
                    count: store.inbox.tierCounts.alertsAndUpdates,
                    items: store.alertAndUpdateItems
                )
            case .snoozed:
                tierSection(
                    title: "Snoozed",
                    count: store.inbox.tierCounts.snoozed,
                    items: store.snoozedItems
                )
            case .resolved:
                tierSection(
                    title: "Resolved",
                    count: store.inbox.tierCounts.resolved,
                    items: store.resolvedItems
                )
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

    @ViewBuilder
    private func tierSection(
        title: String,
        count: Int,
        items: [MobileInboxItem]
    ) -> some View {
        if !items.isEmpty {
            Section {
                ForEach(items) { item in
                    inboxRowLink(item)
                }
            } header: {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(title)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textSecondary)
                        .textCase(.uppercase)
                    Text("\(count)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    Spacer()
                }
                .padding(.top, Theme.Spacing.xs)
                .padding(.bottom, Theme.Spacing.xs)
            }
            .listSectionSeparator(.hidden)
        }
    }

    private func inboxRowLink(_ item: MobileInboxItem) -> some View {
        NavigationLink(value: item) {
            InboxItemRow(
                item: item,
                isPendingAction: store.pendingActionItemIds.contains(item.id)
            )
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
            } else if item.isSnoozed {
                Button {
                    Task {
                        _ = await store.triageCard(
                            item: item,
                            snoozedUntilMs: nil,
                            wakeOnActivity: true
                        )
                    }
                } label: {
                    Label("Unsnooze", systemImage: "bell")
                }
                .tint(Theme.accent)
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
            if item.isOpen {
                Button {
                    let untilMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
                        + Self.quickSnoozeDurationMs
                    Task {
                        _ = await store.triageCard(
                            item: item,
                            snoozedUntilMs: untilMs,
                            wakeOnActivity: true
                        )
                    }
                } label: {
                    Label("Snooze 1h", systemImage: "clock")
                }
                .tint(Theme.accent)
            }
        }
    }

    private var isDeviceUnpaired: Bool {
        if !store.isPaired {
            return true
        }
        if let onboarding = store.onboardingView,
           (!onboarding.devicePaired || onboarding.emptyState.kind == "device_unpaired")
        {
            return true
        }
        return false
    }

    /// Strict anti-false-green gate: green `"All clear"` may ONLY render when paired AND healthy.
    private var isHealthyEmptyStateAllowed: Bool {
        guard store.isPaired, let onboarding = store.onboardingView else {
            return false
        }
        return onboarding.healthy
            && onboarding.emptyState.kind != "daemon_offline"
            && onboarding.emptyState.kind != "device_unpaired"
    }

    private var emptyStateView: some View {
        ScrollView {
            if isDeviceUnpaired {
                VStack(spacing: Theme.Spacing.lg) {
                    if let onboarding = store.onboardingView {
                        OnboardingStageView(
                            onboarding: onboarding,
                            isCompactIOS: true,
                            callbacks: store.onboardingCallbacks
                        )
                    } else {
                        VStack(spacing: Theme.Spacing.md) {
                            Image(systemName: "iphone.gen3.radiowaves.left.and.right")
                                .font(.largeTitle)
                                .foregroundStyle(Theme.accent)
                                .accessibilityHidden(true)

                            Text("Pair this device")
                                .font(.title2.weight(.semibold))
                                .foregroundStyle(Theme.textPrimary)

                            Text("Scan the pairing QR code from Epsilon on your Mac to securely triage approvals, questions, and alerts.")
                                .font(.subheadline)
                                .foregroundStyle(Theme.textSecondary)
                                .multilineTextAlignment(.center)

                            Button {
                                store.triggerSelectionHaptic()
                                store.isConnectionSheetPresented = true
                            } label: {
                                Label("Pair This Device", systemImage: "qrcode.viewfinder")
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
                        }
                        .padding(Theme.Spacing.lg)
                        .companionCard()
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.top, Theme.Spacing.xl)
            } else if !isHealthyEmptyStateAllowed {
                VStack(spacing: Theme.Spacing.lg) {
                    if let onboarding = store.onboardingView {
                        OnboardingStageView(
                            onboarding: onboarding,
                            isCompactIOS: true,
                            callbacks: store.onboardingCallbacks
                        )
                    } else {
                        VStack(spacing: Theme.Spacing.md) {
                            Image(systemName: "bolt.slash.circle.fill")
                                .font(.largeTitle)
                                .foregroundStyle(Theme.statusWarn)
                                .accessibilityHidden(true)

                            Text("Paired node offline")
                                .font(.title2.weight(.semibold))
                                .foregroundStyle(Theme.textPrimary)

                            Text("Your paired computer is currently unreachable. Pull to refresh or tap Reconnect once it is back online.")
                                .font(.subheadline)
                                .foregroundStyle(Theme.textSecondary)
                                .multilineTextAlignment(.center)

                            Button {
                                store.triggerSelectionHaptic()
                                Task { await store.requestRefresh() }
                            } label: {
                                Label("Reconnect", systemImage: "arrow.clockwise")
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
                        }
                        .padding(Theme.Spacing.lg)
                        .companionCard()
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.top, Theme.Spacing.xl)
            } else {
                VStack(spacing: Theme.Spacing.md) {
                    Image(systemName: emptyStateSymbol)
                        .font(.largeTitle)
                        .foregroundStyle(emptyStateTint)
                        .accessibilityHidden(true)

                    Text(emptyStateTitle)
                        .font(.title2.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)

                    Text(emptyStateSubtitle)
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, Theme.Spacing.xl)

                    if filter == .needsYou && store.inbox.tierCounts.snoozed > 0 {
                        Button {
                            store.triggerSelectionHaptic()
                            filter = .snoozed
                        } label: {
                            Text("\(store.inbox.tierCounts.snoozed) snoozed")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(Theme.textSecondary)
                                .padding(.horizontal, Theme.Spacing.md)
                                .padding(.vertical, Theme.Spacing.xs)
                                .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.top, 96)
            }
        }
        .refreshable {
            await store.requestRefresh()
        }
    }

    private var emptyStateSymbol: String {
        switch filter {
        case .needsYou: return "checkmark.circle"
        case .snoozed: return "clock.badge.checkmark"
        case .resolved: return "tray"
        }
    }

    private var emptyStateTint: Color {
        switch filter {
        case .needsYou: return Theme.statusOnline
        case .snoozed, .resolved: return Theme.textMuted
        }
    }

    private var emptyStateTitle: String {
        switch filter {
        case .needsYou:
            let n = store.activeAgentsCount
            let noun = n == 1 ? "agent" : "agents"
            return "All clear — \(n) \(noun) active"
        case .snoozed:
            return "Nothing snoozed"
        case .resolved:
            return "No resolved items"
        }
    }

    private var emptyStateSubtitle: String {
        switch filter {
        case .needsYou:
            return "No open approvals, questions, or alerts right now."
        case .snoozed:
            return "Snoozed items return automatically when their timer expires or new activity arrives."
        case .resolved:
            return "Decided approvals and answered cards appear here."
        }
    }

    private func canSwipeApprove(_ item: MobileInboxItem) -> Bool {
        item.isOpen && item.itemKind == "approval" && item.approval != nil
    }
}

// MARK: - Calm Inbox Row (Origin Pill, Delegation Provenance, Tier Status)

private struct InboxItemRow: View {
    let item: MobileInboxItem
    let isPendingAction: Bool

    private var visuals: (symbol: String, foreground: Color, background: Color) {
        CalmFormat.cardVisuals(for: item.itemKind)
    }

    private var expiryChipText: String? {
        guard item.isOpen, item.itemKind == "approval" else { return nil }
        return CalmFormat.expiryCountdown(expiresAtMs: item.expiresAtMs)
    }

    private var snoozeChipText: String? {
        guard item.isSnoozed else { return nil }
        return CalmFormat.snoozeCountdown(untilMs: item.snoozedUntilMs) ?? "Snoozed"
    }

    private var relativeAge: String {
        CalmFormat.relativeTime(fromMs: item.createdAtMs)
    }

    private var combinedAccessibilityLabel: String {
        var parts = [
            CalmFormat.displayTierLabel(item.tier),
            CalmFormat.displayKindLabel(item.itemKind),
            item.title,
            item.contextPillLabel
        ]
        if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
            parts.append("from node \(nodeLabel)")
        }
        if let delegation = item.delegationBadgeLabel {
            parts.append(delegation)
        }
        parts.append(relativeAge)
        if let expiryChipText {
            parts.append(expiryChipText)
        } else if let snoozeChipText {
            parts.append(snoozeChipText)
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
                if isPendingAction {
                    ProgressView()
                        .controlSize(.mini)
                } else {
                    Image(systemName: visuals.symbol)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(visuals.foreground)
                }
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

                if let delegation = item.delegationBadgeLabel {
                    delegationBadge(delegation)
                }

                if item.isQuietHandoff {
                    Text("Quiet handoff")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(Theme.textMuted)
                }

                if let advisoryBy = item.cosTriageBy,
                   let advisoryRec = item.cosTriageRecommendation {
                    HStack(spacing: Theme.Spacing.xs) {
                        Text("Advisory · \(advisoryBy)")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text(advisoryRec)
                            .font(.caption2)
                            .foregroundStyle(Theme.textSecondary)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 3)
                    .companionSurface(
                        fill: Theme.bgSubtle,
                        cornerRadius: Theme.Radius.badge,
                        borderColor: Theme.borderSubtle
                    )
                }

                if let deliveryText = item.answerDeliveryDisplayText {
                    let isRecorded = item.answerDeliveryStatus == "recorded"
                    let fg = isRecorded ? Theme.statusWarn : Theme.statusOnline
                    let bg = isRecorded ? Theme.statusWarnSoft : Theme.statusOnlineSoft
                    Label(deliveryText, systemImage: isRecorded ? "clock.arrow.circlepath" : "checkmark.circle.fill")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(fg)
                        .lineLimit(1)
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, 3)
                        .companionCapsule(fill: bg, borderColor: fg.opacity(0.28))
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
        .opacity(isPendingAction ? 0.72 : 1.0)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(combinedAccessibilityLabel)
        .accessibilityHint("Opens card details and actions.")
    }

    private var metadataInline: some View {
        HStack(spacing: Theme.Spacing.sm) {
            contextPill
            if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
                nodeOriginPill(nodeLabel)
            }
            timestampText
            trailingStatusChip
        }
    }

    private var metadataStacked: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.xs) {
                contextPill
                if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
                    nodeOriginPill(nodeLabel)
                }
            }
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

    private func nodeOriginPill(_ label: String) -> some View {
        HStack(spacing: 3) {
            Image(systemName: "desktopcomputer")
                .font(.caption2)
                .accessibilityHidden(true)
            Text(label)
                .font(.caption)
                .lineLimit(1)
        }
        .foregroundStyle(Theme.textSecondary)
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, 2)
        .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
    }

    private func delegationBadge(_ label: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: "person.badge.shield.checkmark")
                .font(.caption2)
                .accessibilityHidden(true)
            Text(label)
                .font(.caption2.weight(.medium))
                .lineLimit(1)
        }
        .foregroundStyle(Theme.accent)
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, 2)
        .companionCapsule(fill: Theme.accentSoft, borderColor: Theme.borderSubtle)
    }

    private var timestampText: some View {
        Text(relativeAge)
            .font(.caption)
            .foregroundStyle(Theme.textMuted)
            .lineLimit(1)
    }

    @ViewBuilder
    private var trailingStatusChip: some View {
        if let expiryChipText {
            Text(expiryChipText)
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.statusWarn)
                .lineLimit(1)
        } else if let snoozeChipText {
            HStack(spacing: 3) {
                Image(systemName: item.wakeOnActivity ? "clock.arrow.circlepath" : "clock")
                    .font(.caption2)
                    .accessibilityHidden(true)
                Text(snoozeChipText)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
            .foregroundStyle(Theme.accent)
        } else if !item.isOpen {
            Text(CalmFormat.displayStateLabel(item.state))
                .font(.caption.weight(.medium))
                .foregroundStyle(item.isExpired ? Theme.statusError : Theme.textSecondary)
                .lineLimit(1)
        }
    }
}

#Preview("Inbox (Paired Demo)") {
    InboxView(store: .previewDemo(paired: true))
}

#Preview("Inbox (Calm Empty)") {
    let store = CompanionStore.previewDemo(paired: true)
    let emptyStore = CompanionStore(isPreviewMode: true)
    let _ = store
    InboxView(store: emptyStore)
}
#endif
