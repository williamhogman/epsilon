import SwiftUI

@main
struct EpsilonCompanionApp: App {
    @State private var store = CompanionStore()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootTabView(store: store)
                .task {
                    store.start()
                }
                .onChange(of: scenePhase) { _, phase in
                    switch phase {
                    case .active:
                        if store.isPaired {
                            store.startEventStream()
                        }
                    case .background:
                        store.stop()
                    default:
                        break
                    }
                }
        }
    }
}

/// Strictly 3-tab app shell (`Inbox`, `CoS`, `Pulse`) with connection toolbar button
/// and dismissible `PairDeviceView` sheet (`[D72]`, `[D81]`).
struct RootTabView: View {
    @Bindable var store: CompanionStore

    var body: some View {
        TabView(selection: $store.selectedTab) {
            InboxView(store: store)
                .tabItem {
                    Label("Inbox", systemImage: "tray.fill")
                }
                .badge(store.openInboxCount)
                .tag(CompanionTab.inbox)

            ChiefOfStaffView(store: store)
                .tabItem {
                    Label("CoS", systemImage: "bubble.left.and.bubble.right.fill")
                }
                .tag(CompanionTab.cos)

            SwarmPulseView(store: store)
                .tabItem {
                    Label("Pulse", systemImage: "waveform.path.ecg")
                }
                .tag(CompanionTab.pulse)
        }
        .tint(Theme.accent)
        .onChange(of: store.selectedTab) { _, _ in
            store.triggerSelectionHaptic()
        }
        .sheet(isPresented: $store.isPairingSheetPresented) {
            PairDeviceView(store: store)
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
        }
        .sensoryFeedback(.success, trigger: store.approvalSignedTick)
        .sensoryFeedback(.warning, trigger: store.denyConfirmedTick)
        .sensoryFeedback(.selection, trigger: store.selectionTick)
        .sensoryFeedback(.error, trigger: store.errorTick)
    }
}

/// Shared top-right toolbar connection status button opening `PairDeviceView`.
struct ConnectionToolbarButton: View {
    let state: ConnectionState
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPulsing = false

    private var dotColor: Color {
        switch state {
        case .connected: return Theme.statusOnline
        case .reconnecting: return Theme.statusWarn
        case .offline, .unpaired: return Theme.statusOffline
        }
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Spacing.xs) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 8, height: 8)
                    .opacity(shouldPulse && isPulsing ? 0.45 : 1.0)
                    .animation(
                        shouldPulse
                            ? .easeInOut(duration: 1.1).repeatForever(autoreverses: true)
                            : nil,
                        value: isPulsing
                    )
                Text(state.shortLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
            }
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, 6)
            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
            .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Connection: \(state.accessibilityLabel)")
        .accessibilityHint("Opens device pairing and identity details.")
        .onAppear {
            if shouldPulse {
                isPulsing = true
            }
        }
        .onChange(of: state) { _, _ in
            isPulsing = shouldPulse
        }
    }

    private var shouldPulse: Bool {
        !reduceMotion && state == .reconnecting
    }
}

#Preview("Root Shell (Paired)") {
    RootTabView(store: .previewDemo(paired: true))
}
