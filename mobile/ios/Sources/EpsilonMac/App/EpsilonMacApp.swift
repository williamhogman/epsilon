import AppKit
import EpsilonShared
import SwiftUI

@main
struct EpsilonMacApp: App {
    @State private var store = EpsilonStore()
    @State private var isCommandPalettePresented = false
    @State private var notificationManager = NotificationManager()

    var body: some Scene {
        WindowGroup("Epsilon", id: "main") {
            MainSplitView(
                store: store,
                isCommandPalettePresented: $isCommandPalettePresented
            )
            .frame(minWidth: 960, minHeight: 620)
            .task {
                notificationManager.configureIfBundled()
                store.onNewUrgentInboxItems = { items in
                    let boundaries = store.projectBoundarySets
                    notificationManager.notifyUrgentItems(
                        items,
                        knownStandardProjectSlugs: boundaries.standard,
                        knownSealedProjectSlugs: boundaries.sealed
                    )
                }
                await store.start()
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                Task { await store.stop() }
            }
        }
        .windowStyle(.titleBar)
        .defaultSize(width: 1280, height: 820)
        .commands {
            CommandGroup(after: .toolbar) {
                Button("Command Palette") {
                    isCommandPalettePresented.toggle()
                }
                .keyboardShortcut("k", modifiers: .command)

                Button("Toggle Inspector") {
                    store.isInspectorVisible.toggle()
                }
                .keyboardShortcut("i", modifiers: [.command, .option])

                Button("Refresh Mesh & Inbox") {
                    Task { await store.refreshAll(refreshRemote: true) }
                }
                .keyboardShortcut("r", modifiers: .command)

                Divider()

                Button("Attention Inbox") {
                    Task { await store.navigate(to: .inbox) }
                }
                .keyboardShortcut("1", modifiers: .command)

                Button("Chief of Staff") {
                    Task { await store.navigate(to: .chiefOfStaff) }
                }
                .keyboardShortcut("2", modifiers: .command)
            }
        }

        MenuBarExtra {
            MenuBarContentView(store: store) {
                NSApplication.shared.activate(ignoringOtherApps: true)
                if let window = NSApplication.shared.windows.first(where: { $0.canBecomeMain }) {
                    window.makeKeyAndOrderFront(nil)
                }
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "e.circle.fill")
                if store.unreadInboxCount > 0 {
                    Text("\(store.unreadInboxCount)")
                } else if store.activeAgentsCount > 0 {
                    Text("\(store.activeAgentsCount)")
                }
            }
        }
        .menuBarExtraStyle(.window)
    }
}
