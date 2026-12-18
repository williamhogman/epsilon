import EpsilonShared
import SwiftUI

struct MainSplitView: View {
    @Bindable var store: EpsilonStore
    @Binding var isCommandPalettePresented: Bool

    var body: some View {
        NavigationSplitView {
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
                    Text("Project: \(slug)")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .inspector(isPresented: $store.isInspectorVisible) {
                InspectorView(store: store)
            }
        }
        .overlay {
            if isCommandPalettePresented {
                CommandPaletteView(store: store, isPresented: $isCommandPalettePresented)
            }
        }
    }
}
