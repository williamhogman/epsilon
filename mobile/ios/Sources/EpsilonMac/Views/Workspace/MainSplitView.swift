import EpsilonShared
import SwiftUI

struct MainSplitView: View {
    @Bindable var store: EpsilonStore
    @Binding var isCommandPalettePresented: Bool

    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    private var connectionTooltip: String {
        switch store.connectionState {
        case .connected(let socketPath):
            if let version = store.daemonInfo?.daemonVersion {
                return "Connected to epsilon daemon v\(version)\nSocket: \(socketPath)"
            }
            return "Connected to epsilon daemon\nSocket: \(socketPath)"
        case .connecting:
            if let socketPath = store.daemonInfo?.socketPath {
                return "Connecting to daemon at \(socketPath)…"
            }
            return "Connecting to local epsilon daemon…"
        case .reconnecting(let attempt, let nextRetryMs, let lastError):
            let retrySecs = max(1, Int(nextRetryMs / 1000))
            if let lastError, !lastError.isEmpty {
                return "Reconnect attempt #\(attempt) (next retry in ~\(retrySecs)s)\nLast error: \(lastError)"
            }
            return "Reconnect attempt #\(attempt) (next retry in ~\(retrySecs)s)"
        case .failed(let message):
            return "Connection failed: \(message)"
        case .disconnected:
            if let lastError = store.lastError, !lastError.isEmpty {
                return "Disconnected — \(lastError)"
            }
            return "Disconnected from local epsilon daemon"
        }
    }

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            SidebarView(store: store)
        } detail: {
            Group {
                switch store.selection {
                case .inbox:
                    MacInboxView(store: store)
                case .chiefOfStaff, .session:
                    ChatView(store: store)
                case .swarm:
                    SwarmDetailView(store: store)
                case .project(let slug):
                    ProjectOverviewView(store: store, slug: slug)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.bgCanvas)
            .inspector(isPresented: $store.isInspectorVisible) {
                InspectorView(store: store)
            }
        }
        .background(Theme.bgCanvas)
        .toolbar {
            ToolbarItem(placement: .status) {
                ConnectionStatusPill(state: store.connectionState)
                    .help(connectionTooltip)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    withAnimation(.easeOut(duration: 0.16)) {
                        isCommandPalettePresented.toggle()
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "magnifyingglass")
                            .font(.caption.weight(.semibold))
                        Text("⌘K")
                            .font(.caption2.weight(.medium).monospaced())
                            .foregroundStyle(Theme.textMuted)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(Theme.bgSubtle)
                            .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                }
                .buttonStyle(.plain)
                .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                .help("Command Palette (⌘K)")

                Button {
                    Task { await store.refreshAll(refreshRemote: true) }
                } label: {
                    if store.isRefreshing {
                        ProgressView()
                            .controlSize(.small)
                            .frame(width: 16, height: 16)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .disabled(store.isRefreshing)
                .help("Refresh Mesh & Inbox (⌘R)")

                Button {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        store.isInspectorVisible.toggle()
                    }
                } label: {
                    Image(systemName: "sidebar.right")
                        .foregroundStyle(store.isInspectorVisible ? Theme.accent : Theme.textSecondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)
                        .background(store.isInspectorVisible ? Theme.accentSoft : Color.clear)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                .buttonStyle(.plain)
                .help("Toggle Inspector (⌘⌥I)")
            }
        }
        .disabled(isCommandPalettePresented)
        .overlay {
            if isCommandPalettePresented {
                commandPaletteOverlay
                    .transition(.opacity)
            }
        }
        .animation(.easeOut(duration: 0.16), value: isCommandPalettePresented)
    }

    private var commandPaletteOverlay: some View {
        ZStack(alignment: .top) {
            Color.black.opacity(0.32)
                .ignoresSafeArea()
                .contentShape(Rectangle())
                .onTapGesture {
                    dismissCommandPalette()
                }

            // Hidden cancel button fallback ensures Escape dismisses reliably across focus states.
            Button("Dismiss Command Palette") {
                dismissCommandPalette()
            }
            .keyboardShortcut(.cancelAction)
            .opacity(0)
            .frame(width: 0, height: 0)
            .accessibilityHidden(true)

            CommandPaletteView(store: store, isPresented: $isCommandPalettePresented)
                .padding(.top, 84)
                .padding(.horizontal, Theme.Spacing.xl)
                .transition(.opacity.combined(with: .scale(scale: 0.97)))
        }
        .onKeyPress(.escape) {
            dismissCommandPalette()
            return .handled
        }
    }

    private func dismissCommandPalette() {
        withAnimation(.easeOut(duration: 0.14)) {
            isCommandPalettePresented = false
        }
    }
}
