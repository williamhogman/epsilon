import EpsilonShared
import SwiftUI

struct InspectorView: View {
    let store: EpsilonStore

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text("Inspector").font(.headline)
            Text(store.connectionState.displayLabel).foregroundStyle(Theme.textSecondary)
            Spacer()
        }
        .padding()
        .inspectorColumnWidth(min: 260, ideal: 310, max: 400)
    }
}
