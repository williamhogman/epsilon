import EpsilonShared
import SwiftUI

struct MenuBarContentView: View {
    let store: EpsilonStore
    let openMainWindow: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Epsilon").font(.headline)
            Button("Open Window", action: openMainWindow)
        }
        .padding()
        .frame(width: 300)
    }
}
