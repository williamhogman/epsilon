import EpsilonShared
import SwiftUI

struct MacInboxView: View {
    @Bindable var store: EpsilonStore

    var body: some View {
        VStack {
            Text("Attention Inbox").font(.title2)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
