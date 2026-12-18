import EpsilonShared
import SwiftUI

struct CommandPaletteView: View {
    @Bindable var store: EpsilonStore
    @Binding var isPresented: Bool

    var body: some View {
        VStack {
            Text("Command Palette")
            Button("Close") { isPresented = false }
        }
        .padding()
        .epsilonCard()
    }
}
