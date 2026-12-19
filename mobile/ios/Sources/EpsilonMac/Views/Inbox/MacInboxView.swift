import AppKit
import EpsilonShared
import SwiftUI

/// Swift 6 `@MainActor`-isolated wrapper for `NSEvent` local keyDown monitor lifecycle.
@MainActor
private final class InboxKeyMonitor {
    private var monitor: Any?
    private var handler: ((NSEvent) -> Bool)?

    func start(handler: @escaping (NSEvent) -> Bool) {
        stop()
        self.handler = handler
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let consumed = MainActor.assumeIsolated {
                guard let self, let handler = self.handler else {
                    return false
                }
                return handler(event)
            }
            return consumed ? nil : event
        }
    }

    func stop() {
        if let monitor {
            NSEvent.removeMonitor(monitor)
            self.monitor = nil
        }
        handler = nil
    }
}

struct MacInboxView: View {
    @Bindable var store: EpsilonStore

    @State private var selectedItemId: String?
    @State private var expandedItemIds: Set<String> = []
    @State private var denyFocusItemId: String?
    @State private var focusedCardIds: Set<String> = []
    @State private var showShortcutsHint: Bool = true
    @State private var keyMonitor = InboxKeyMonitor()

    private var filteredItems: [InboxProjectionItem] {
        store.filteredInboxItems(for: store.selectedInboxTab)
    }

    private var isDaemonHealthy: Bool {
        if let onboarding = store.onboardingView {
            return onboarding.healthy && onboarding.emptyState.kind != "daemon_offline"
        }
        return store.connectionState.isConnected
    }

    private var openSummaryText: String {
        if !isDaemonHealthy {
            return store.onboardingView?.emptyState.title ?? "Daemon offline — reconnect required"
        }
        let open = store.inboxCounts.allOpen
        if open == 0 {
            return "All clear"
        }
        let approvals = store.inboxCounts.needsApproval
        if approvals > 0 {
            return "\(open) open · \(approvals) \(approvals == 1 ? "approval" : "approvals")"
        }
        return "\(open) open"
    }

    var body: some View {
        VStack(spacing: 0) {
            headerSection

            HairlineDivider()

            if !store.inboxRemoteNodes.isEmpty {
                remoteNodeStatusStrip
                HairlineDivider()
            }

            if showShortcutsHint {
                shortcutsHintBar
                HairlineDivider()
            }

            contentArea
        }
        .background(Theme.bgCanvas)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            keyMonitor.start { event in
                handleKeyDown(event)
            }
        }
        .onDisappear {
            keyMonitor.stop()
            focusedCardIds.removeAll()
        }
        .onChange(of: store.selectedInboxTab) { _, _ in
            selectedItemId = nil
            denyFocusItemId = nil
            focusedCardIds.removeAll()
        }
        .onChange(of: filteredItems.map(\.id)) { _, newIds in
            let validIds = Set(newIds)
            focusedCardIds.formIntersection(validIds)
            if let current = selectedItemId, !validIds.contains(current) {
                selectedItemId = newIds.first
            }
        }
    }

    // MARK: - Header & Tabs

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(alignment: .center, spacing: Theme.Spacing.md) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Attention Inbox")
                        .font(.title2.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)

                    Text(openSummaryText)
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }

                Spacer()

                Button {
                    withAnimation(.easeOut(duration: 0.14)) {
                        showShortcutsHint.toggle()
                    }
                } label: {
                    Image(systemName: "keyboard")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(showShortcutsHint ? Theme.accent : Theme.textSecondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 6)
                        .epsilonSurface(
                            fill: showShortcutsHint ? Theme.accentSoft : Theme.bgSubtle,
                            cornerRadius: Theme.Radius.badge,
                            borderColor: showShortcutsHint ? Theme.accent.opacity(0.25) : Theme.borderSubtle
                        )
                }
                .buttonStyle(.plain)
                .help("Toggle keyboard shortcuts bar")

                Button {
                    Task { await store.refreshInbox() }
                } label: {
                    HStack(spacing: 5) {
                        if store.isRefreshing {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.caption.weight(.semibold))
                        }
                        Text("Refresh")
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(Theme.textPrimary)
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 6)
                    .epsilonSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.badge,
                        borderColor: Theme.borderDefault
                    )
                }
                .buttonStyle(.plain)
                .disabled(store.isRefreshing)
                .help("Refresh Attention Inbox (⌘R)")
            }

            tabStrip
        }
        .padding(.horizontal, Theme.Spacing.xl)
        .padding(.vertical, Theme.Spacing.lg)
        .background(Theme.bgSurface)
    }

    private var tabStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(InboxFilterTab.allCases) { tab in
                    let isSelected = store.selectedInboxTab == tab
                    let count = store.inboxCounts.count(for: tab)

                    Button {
                        withAnimation(.easeOut(duration: 0.14)) {
                            store.selectedInboxTab = tab
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: tab.symbol)
                                .font(.caption.weight(.semibold))

                            Text(tab.title)
                                .font(.caption.weight(.semibold))

                            if count > 0 || tab == .allOpen {
                                Text("\(count)")
                                    .font(.caption2.weight(.bold).monospacedDigit())
                                    .foregroundStyle(isSelected ? Theme.accent : Theme.textMuted)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .background(isSelected ? Theme.bgSurface : Theme.bgCanvas)
                                    .clipShape(Capsule())
                            }
                        }
                        .foregroundStyle(isSelected ? Theme.accent : Theme.textSecondary)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 6)
                        .epsilonCapsule(
                            fill: isSelected ? Theme.accentSoft : Theme.bgSubtle,
                            borderColor: isSelected ? Theme.accent.opacity(0.3) : Theme.borderSubtle
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    // MARK: - Remote Node Status Strip

    private var remoteNodeStatusStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: Theme.Spacing.sm) {
                Text("Mesh Peers")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .padding(.trailing, 2)

                ForEach(store.inboxRemoteNodes) { node in
                    HStack(spacing: 6) {
                        Circle()
                            .fill(node.ok ? Theme.statusOnline : Theme.statusError)
                            .frame(width: 7, height: 7)

                        Text(node.nodeLabel)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textPrimary)

                        if node.ok {
                            Text("\(node.itemCount)")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(Theme.textSecondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Theme.bgSubtle)
                                .clipShape(Capsule())
                        } else {
                            Text(node.error ?? "sync error")
                                .font(.caption2)
                                .foregroundStyle(Theme.statusError)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .frame(maxWidth: 200, alignment: .leading)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .epsilonCapsule(
                        fill: node.ok ? Theme.bgSurface : Theme.statusErrorSoft,
                        borderColor: node.ok ? Theme.borderSubtle : Theme.statusError.opacity(0.28)
                    )
                    .help(
                        node.ok
                            ? "\(node.nodeLabel): \(node.itemCount) synced \(node.itemCount == 1 ? "item" : "items")"
                            : "\(node.nodeLabel): \(node.error ?? "Remote peer sync failed")"
                    )
                }
            }
            .padding(.horizontal, Theme.Spacing.xl)
            .padding(.vertical, Theme.Spacing.sm)
        }
        .background(Theme.bgSubtle.opacity(0.65))
    }

    // MARK: - Keyboard Shortcuts Bar

    private var shortcutsHintBar: some View {
        HStack(spacing: Theme.Spacing.md) {
            shortcutHint(keys: "j/k ↑/↓", label: "select")
            shortcutHint(keys: "Enter", label: "expand")
            shortcutHint(keys: "a", label: "approve")
            shortcutHint(keys: "d", label: "deny")
            shortcutHint(keys: "s", label: "snooze 1h")
            Spacer()
        }
        .padding(.horizontal, Theme.Spacing.xl)
        .padding(.vertical, 6)
        .background(Theme.bgCanvas)
    }

    private func shortcutHint(keys: String, label: String) -> some View {
        HStack(spacing: 4) {
            Text(keys)
                .font(.caption2.weight(.semibold).monospaced())
                .foregroundStyle(Theme.textSecondary)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .epsilonSurface(
                    fill: Theme.bgSurface,
                    cornerRadius: 4,
                    borderColor: Theme.borderDefault
                )
            Text(label)
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
        }
    }

    // MARK: - Card List & Empty State

    @ViewBuilder
    private var contentArea: some View {
        if filteredItems.isEmpty {
            emptyStateView
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: Theme.Spacing.md) {
                        ForEach(filteredItems) { item in
                            MacInboxCardView(
                                item: item,
                                store: store,
                                isSelected: selectedItemId == item.id,
                                isExpanded: expandedItemIds.contains(item.id),
                                onSelect: {
                                    selectedItemId = item.id
                                },
                                onToggleExpand: {
                                    toggleExpand(itemId: item.id)
                                },
                                denyFocusItemId: $denyFocusItemId,
                                focusedCardIds: $focusedCardIds
                            )
                            .id(item.id)
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.xl)
                    .padding(.vertical, Theme.Spacing.lg)
                    .frame(maxWidth: 920)
                    .frame(maxWidth: .infinity)
                }
                .onChange(of: selectedItemId) { _, newId in
                    guard let newId else { return }
                    withAnimation(.easeOut(duration: 0.15)) {
                        proxy.scrollTo(newId, anchor: .center)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var emptyStateView: some View {
        if let onboarding = store.onboardingView,
           (!onboarding.healthy || onboarding.emptyState.kind == "daemon_offline" || onboarding.visible)
        {
            ScrollView {
                VStack(spacing: Theme.Spacing.lg) {
                    OnboardingStageView(
                        onboarding: onboarding,
                        isCompactIOS: false,
                        callbacks: store.onboardingCallbacks
                    )
                }
                .padding(Theme.Spacing.xl)
                .frame(maxWidth: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if !isDaemonHealthy {
            VStack(spacing: Theme.Spacing.md) {
                Image(systemName: "bolt.slash.circle")
                    .font(.system(size: 30, weight: .light))
                    .foregroundStyle(Theme.statusWarn)

                Text("Epsilon daemon offline")
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)

                Text("Start the local daemon with `epsilon daemon` or click Reconnect.")
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 380)

                Button {
                    Task { await store.reconnectDaemon() }
                } label: {
                    Label("Reconnect", systemImage: "arrow.clockwise")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.accentText)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                        .background(Theme.accentSolid)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                }
                .buttonStyle(.plain)
            }
            .padding(Theme.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            let info = emptyStateContent(for: store.selectedInboxTab)
            VStack(spacing: Theme.Spacing.md) {
                Image(systemName: info.symbol)
                    .font(.system(size: 30, weight: .light))
                    .foregroundStyle(Theme.textMuted)

                Text(info.title)
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)

                Text(info.subtitle)
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 380)
            }
            .padding(Theme.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func emptyStateContent(for tab: InboxFilterTab) -> (symbol: String, title: String, subtitle: String) {
        switch tab {
        case .allOpen:
            return (
                "checkmark.circle",
                "All clear — no items need attention",
                "Approvals, questions, and alerts from local and remote mesh peers will appear here."
            )
        case .approvals:
            return (
                "checkmark.shield",
                "No pending approvals",
                "Agents will pause and request approval here before executing gated operations."
            )
        case .questions:
            return (
                "questionmark.bubble",
                "No open questions",
                "Questions and decisions from swarms and agents will appear here."
            )
        case .snoozed:
            return (
                "clock.badge",
                "Nothing snoozed",
                "Snoozed items reappear automatically when their timer expires or new activity arrives."
            )
        case .resolved:
            return (
                "tray",
                "No resolved items yet",
                "Approved, denied, and answered cards are archived here for reference."
            )
        }
    }

    // MARK: - Keyboard Triage Handler

    /// Returns `true` when the key event was handled and should be consumed.
    private func handleKeyDown(_ event: NSEvent) -> Bool {
        // Safety Check 0: Never fire Inbox shortcuts behind the Command Palette overlay
        if CommandPaletteOverlayState.isOpen {
            return false
        }

        // Safety Check 1: Never intercept modified shortcuts (⌘K, ⌘R, ⌘C, ⌘1, etc.)
        if !event.modifierFlags.intersection([.command, .control, .option]).isEmpty {
            return false
        }

        // Safety Check 2: Never hijack when AppKit first responder is a text input
        if let responder = NSApp.keyWindow?.firstResponder,
           responder is NSText || responder is NSTextField {
            return false
        }

        // Safety Check 3: Only handle when event belongs to main window with no attached sheet
        if NSApp.keyWindow?.attachedSheet != nil {
            return false
        }
        guard let mainWindow = NSApp.mainWindow, event.window === mainWindow else {
            return false
        }

        // Safety Check 4: Never hijack while any card text input reports SwiftUI focus
        if !focusedCardIds.isEmpty {
            return false
        }

        // Only handle when Inbox is the active destination and has items
        guard store.selection == .inbox else {
            return false
        }
        let items = filteredItems
        guard !items.isEmpty else {
            return false
        }

        let keyCode = event.keyCode
        let chars = event.charactersIgnoringModifiers?.lowercased() ?? ""
        let isShiftPressed = event.modifierFlags.contains(.shift)

        // Move selection down: j or ↓
        if keyCode == 125 || (!isShiftPressed && chars == "j") {
            moveSelection(delta: 1, items: items)
            return true
        }

        // Move selection up: k or ↑
        if keyCode == 126 || (!isShiftPressed && chars == "k") {
            moveSelection(delta: -1, items: items)
            return true
        }

        // Toggle expand: Return (36), Numpad Enter (76), or Space (49)
        if keyCode == 36 || keyCode == 76 || keyCode == 49 {
            guard let target = selectedItem(in: items) else {
                selectedItemId = items.first?.id
                if let firstId = items.first?.id {
                    expandedItemIds.insert(firstId)
                }
                return true
            }
            toggleExpand(itemId: target.id)
            return true
        }

        guard !isShiftPressed else {
            return false
        }

        // Approve once: a
        if chars == "a" {
            guard let item = selectedItem(in: items),
                  item.isApproval,
                  item.tier.isActive,
                  !store.inboxBusyCardIds.contains(item.actionTargetId),
                  item.peerId.map({ store.isPeerWritable($0) }) ?? true
            else {
                return false
            }
            Task { await store.approveInbox(item: item, forSwarm: false) }
            return true
        }

        // Deny with inline reason focus: d
        if chars == "d" {
            guard let item = selectedItem(in: items),
                  item.isApproval,
                  item.tier.isActive,
                  !store.inboxBusyCardIds.contains(item.actionTargetId),
                  item.peerId.map({ store.isPeerWritable($0) }) ?? true
            else {
                return false
            }
            expandedItemIds.insert(item.id)
            denyFocusItemId = item.id
            return true
        }

        // Snooze 1 hour: s
        if chars == "s" {
            guard let item = selectedItem(in: items),
                  item.tier.isActive,
                  !store.inboxBusyCardIds.contains(item.actionTargetId),
                  item.peerId.map({ store.isPeerWritable($0) }) ?? true
            else {
                return false
            }
            Task { await store.snoozeInbox(item: item, preset: .oneHour) }
            return true
        }

        return false
    }

    private func selectedItem(in items: [InboxProjectionItem]) -> InboxProjectionItem? {
        guard let selectedItemId else { return nil }
        return items.first { $0.id == selectedItemId }
    }

    private func moveSelection(delta: Int, items: [InboxProjectionItem]) {
        guard !items.isEmpty else { return }
        guard let currentId = selectedItemId,
              let idx = items.firstIndex(where: { $0.id == currentId })
        else {
            selectedItemId = delta >= 0 ? items.first?.id : items.last?.id
            return
        }
        let nextIdx = max(0, min(items.count - 1, idx + delta))
        selectedItemId = items[nextIdx].id
    }

    private func toggleExpand(itemId: String) {
        withAnimation(.easeOut(duration: 0.14)) {
            if expandedItemIds.contains(itemId) {
                expandedItemIds.remove(itemId)
            } else {
                expandedItemIds.insert(itemId)
            }
        }
    }
}
