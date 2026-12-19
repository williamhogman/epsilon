#if os(iOS)
import EpsilonShared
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
                    store.handleScenePhase(phase)
                }
                .onOpenURL { url in
                    store.handleIncomingPairingURL(url)
                }
        }
    }
}

/// Strictly 3-tab app shell (`Inbox`, `Chat`, `Pulse`) with honest transport telemetry
/// toolbar button and dismissible `ConnectionSheetView` (`[D72]`, `[D81]`, ADR 0024).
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
                    Label("Chat", systemImage: "bubble.left.and.bubble.right.fill")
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
        .sheet(isPresented: $store.isConnectionSheetPresented) {
            ConnectionSheetView(store: store)
                .presentationDetents([.large])
                .presentationDragIndicator(.visible)
        }
        .sensoryFeedback(.success, trigger: store.approvalSignedTick)
        .sensoryFeedback(.warning, trigger: store.denyConfirmedTick)
        .sensoryFeedback(.selection, trigger: store.selectionTick)
        .sensoryFeedback(.error, trigger: store.errorTick)
    }
}

/// Honest top-right toolbar connection button reflecting active node's real `NodeTransportStatus`:
/// - Direct QUIC: green dot
/// - Relay QUIC: blue dot
/// - Dialing / Resolving: amber pulsing dot (respecting `accessibilityReduceMotion`)
/// - Offline Note: amber hollow ring
/// - Revoked: red dot
/// - Offline / Pair: gray dot
struct ConnectionToolbarButton: View {
    let status: NodeTransportStatus
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPulsing = false

    private var indicatorColor: Color {
        switch status {
        case .directQuic: return Theme.statusOnline
        case .relayQuic: return Theme.accent
        case .connecting: return Theme.statusWarn
        case .offlineNote: return Theme.statusWarn
        case .revoked: return Theme.statusError
        case .disconnected, .unpaired: return Theme.statusOffline
        }
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Spacing.xs) {
                indicatorGlyph
                Text(status.toolbarCompactLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(status.isRevoked ? Theme.statusError : Theme.textSecondary)
            }
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, 6)
            .companionCapsule(
                fill: status.isRevoked ? Theme.statusErrorSoft : Theme.bgSubtle,
                borderColor: status.isRevoked ? Theme.statusError.opacity(0.35) : Theme.borderSubtle
            )
            .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Connection: \(status.accessibilityLabel)")
        .accessibilityHint("Opens Personal Mesh connection telemetry and device pairing.")
        .onAppear {
            isPulsing = shouldPulse
        }
        .onChange(of: status) { _, _ in
            isPulsing = shouldPulse
        }
    }

    @ViewBuilder
    private var indicatorGlyph: some View {
        if status.isOfflineNote {
            Circle()
                .strokeBorder(indicatorColor, lineWidth: 1.75)
                .frame(width: 8, height: 8)
        } else {
            Circle()
                .fill(indicatorColor)
                .frame(width: 8, height: 8)
                .opacity(shouldPulse && isPulsing ? 0.35 : 1.0)
                .animation(
                    shouldPulse
                        ? .easeInOut(duration: 1.0).repeatForever(autoreverses: true)
                        : nil,
                    value: isPulsing
                )
        }
    }

    private var shouldPulse: Bool {
        !reduceMotion && status.isDialing
    }
}

#Preview("Root Shell (Paired)") {
    RootTabView(store: .previewDemo(paired: true))
}
#endif
