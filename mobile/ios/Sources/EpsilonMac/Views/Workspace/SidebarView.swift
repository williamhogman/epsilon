import EpsilonShared
import SwiftUI

struct SidebarView: View {
    @Bindable var store: EpsilonStore

    var body: some View {
        List {
            Button("Attention Inbox") { Task { await store.navigate(to: .inbox) } }
            Button("Chief of Staff") { Task { await store.navigate(to: .chiefOfStaff) } }
        }
        .navigationSplitViewColumnWidth(min: 240, ideal: 280, max: 360)
    }
}
