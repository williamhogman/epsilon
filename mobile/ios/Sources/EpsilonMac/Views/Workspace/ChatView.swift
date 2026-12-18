import EpsilonShared
import SwiftUI

struct ChatView: View {
    @Bindable var store: EpsilonStore

    var body: some View {
        VStack {
            Text("Chat").font(.title2)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
