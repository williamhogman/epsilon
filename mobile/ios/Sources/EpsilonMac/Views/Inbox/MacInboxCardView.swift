import EpsilonShared
import SwiftUI

struct MacInboxCardView: View {
    let item: InboxProjectionItem
    @Bindable var store: EpsilonStore
    var isSelected: Bool = false
    var isExpanded: Bool = false
    var onToggleExpand: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading) {
            SharedInboxCardHeader(item: item)
            Text(item.displayTitle)
        }
    }
}
