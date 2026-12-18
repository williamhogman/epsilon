import EpsilonShared
import SwiftUI

struct SwarmDetailView: View {
    @Bindable var store: EpsilonStore

    var body: some View {
        VStack {
            Text("Swarm").font(.title2)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
