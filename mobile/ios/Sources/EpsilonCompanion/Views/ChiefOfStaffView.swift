import SwiftUI

/// Tab 2: Outcome-first Chief-of-Staff chat (`[D77]` trace hidden by default behind a collapsed
/// activity pill, plus dismissible card-context handoff chip).
struct ChiefOfStaffView: View {
    @Bindable var store: CompanionStore

    @State private var draftText: String = ""
    @State private var isTraceSheetPresented: Bool = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var canSend: Bool {
        let hasText = !draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasContent = hasText || store.activeHandoffCard != nil
        let isReachable = store.isPaired || store.connectionState == .connected
        return hasContent && isReachable && !store.isSubmittingAction
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                conversationFeed

                if let handoff = store.activeHandoffCard {
                    cardHandoffChip(handoff)
                }

                composerBar
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle("Chief of Staff")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    ConnectionToolbarButton(state: store.connectionState) {
                        store.triggerSelectionHaptic()
                        store.isPairingSheetPresented = true
                    }
                }
            }
            .sheet(isPresented: $isTraceSheetPresented) {
                CoSTraceSheet(
                    messages: store.optInTraceMessages,
                    trailingTrace: store.optInTrailingTrace
                )
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
        }
    }

    // MARK: - Conversation Feed

    private var conversationFeed: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    if store.cos.messages.isEmpty && store.cos.activityPill == nil {
                        emptyConversationState
                    } else {
                        ForEach(store.cos.messages) { message in
                            messageBubble(message)
                                .id(message.id)
                        }

                        if let pillLabel = activityPillText {
                            activityPillButton(label: pillLabel)
                                .id("cos-activity-pill")
                        }
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .refreshable {
                await store.requestRefresh()
            }
            .onChange(of: store.cos.messages.count) { _, _ in
                if let lastId = store.cos.messages.last?.id {
                    if reduceMotion {
                        proxy.scrollTo(lastId, anchor: .bottom)
                    } else {
                        withAnimation(.easeOut(duration: 0.2)) {
                            proxy.scrollTo(lastId, anchor: .bottom)
                        }
                    }
                }
            }
        }
    }

    private var emptyConversationState: some View {
        VStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "bubble.left.and.bubble.right")
                .font(.largeTitle)
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)

            Text("Chief of Staff")
                .font(.title2.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)

            Text("Ask for a calm summary across projects, or discuss an Attention Inbox card.")
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, Theme.Spacing.xl)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 72)
    }

    private func messageBubble(_ message: CosChatMessage) -> some View {
        let isUser = message.role.lowercased() == "user"

        return HStack(alignment: .bottom) {
            if isUser {
                Spacer(minLength: 36)
            }

            VStack(alignment: isUser ? .trailing : .leading, spacing: Theme.Spacing.xs) {
                CalmFormat.markdownText(message.text)
                    .font(.body)
                    .foregroundStyle(Theme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(Theme.Spacing.md)
                    .companionSurface(
                        fill: isUser ? Theme.accentSoft : Theme.bgSurface,
                        cornerRadius: Theme.Radius.card,
                        borderColor: isUser ? Theme.borderSubtle : Theme.borderSubtle
                    )

                HStack(spacing: Theme.Spacing.sm) {
                    if !isUser && message.stepCount > 0 {
                        Button {
                            store.triggerSelectionHaptic()
                            store.loadOptInTrace()
                            isTraceSheetPresented = true
                        } label: {
                            Text("Completed in \(message.stepCount) \(message.stepCount == 1 ? "step" : "steps") · Show trace")
                                .font(.caption)
                                .foregroundStyle(Theme.textSecondary)
                                .padding(.horizontal, Theme.Spacing.sm)
                                .padding(.vertical, Theme.Spacing.xs)
                                .companionCapsule(
                                    fill: Theme.bgSubtle,
                                    borderColor: Theme.borderSubtle
                                )
                                .frame(minHeight: Theme.minTapTarget)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityHint("Opens opt-in execution trace details.")
                    }

                    if message.tsMs > 0 {
                        Text(CalmFormat.relativeTime(fromMs: message.tsMs))
                            .font(.caption)
                            .foregroundStyle(Theme.textMuted)
                    }
                }
            }

            if !isUser {
                Spacer(minLength: 24)
            }
        }
    }

    private var activityPillText: String? {
        if let pill = store.cos.activityPill, !pill.isEmpty {
            if pill.lowercased().contains("working") {
                return pill
            }
            if store.cos.hiddenStepCount > 0 {
                return "\(pill) · Show trace"
            }
            return pill
        }
        if store.cos.hiddenStepCount > 0 {
            let count = store.cos.hiddenStepCount
            return "Completed in \(count) \(count == 1 ? "step" : "steps") · Show trace"
        }
        return nil
    }

    private func activityPillButton(label: String) -> some View {
        Button {
            store.triggerSelectionHaptic()
            store.loadOptInTrace()
            isTraceSheetPresented = true
        } label: {
            HStack(spacing: Theme.Spacing.sm) {
                if label.lowercased().contains("working") {
                    ProgressView()
                        .controlSize(.mini)
                } else {
                    Image(systemName: "list.bullet.rectangle")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                        .accessibilityHidden(true)
                }
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, Theme.Spacing.sm)
            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
            .frame(minHeight: Theme.minTapTarget)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint("Shows opt-in tool calls and step summaries for Chief of Staff.")
    }

    // MARK: - Active Card-Context Handoff Chip

    private func cardHandoffChip(_ card: MobileInboxItem) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "doc.text")
                .font(.subheadline)
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)

            Text("Discussing: \(card.title)")
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .leading)

            Button {
                store.dismissCardHandoff()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss card context")
        }
        .padding(.leading, Theme.Spacing.md)
        .padding(.trailing, Theme.Spacing.xs)
        .companionSurface(
            fill: Theme.accentSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.bottom, Theme.Spacing.sm)
    }

    // MARK: - Composer Bar

    private var composerBar: some View {
        VStack(spacing: 0) {
            HairlineDivider(color: Theme.borderSubtle)

            HStack(alignment: .bottom, spacing: Theme.Spacing.sm) {
                TextField("Ask Chief of Staff…", text: $draftText, axis: .vertical)
                    .font(.body)
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1...5)
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 10)
                    .companionSurface(
                        fill: Theme.bgCanvas,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderDefault
                    )

                Button {
                    let messageToSend = draftText
                    draftText = ""
                    Task {
                        let sent = await store.sendCoSMessage(messageToSend)
                        if !sent {
                            draftText = messageToSend
                        }
                    }
                } label: {
                    Image(systemName: "arrow.up")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.accentText)
                        .frame(width: Theme.minTapTarget, height: Theme.minTapTarget)
                        .background(canSend ? Theme.accentSolid : Theme.statusOffline)
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
                .disabled(!canSend)
                .accessibilityLabel("Send message")
                .accessibilityHint("Sends your prompt to Chief of Staff.")
            }
            .padding(.horizontal, Theme.Spacing.lg)
            .padding(.vertical, Theme.Spacing.sm)
            .background(Theme.bgSurface)
        }
    }
}

// MARK: - Opt-In Execution Trace Sheet (`[D77]`)

private struct CoSTraceSheet: View {
    let messages: [CosChatMessage]
    let trailingTrace: [CosTraceEntry]
    @Environment(\.dismiss) private var dismiss

    private var allEntries: [CosTraceEntry] {
        messages.flatMap(\.trace) + trailingTrace
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    if allEntries.isEmpty {
                        Text("No execution trace steps recorded for this turn.")
                            .font(.subheadline)
                            .foregroundStyle(Theme.textSecondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.top, Theme.Spacing.lg)
                    } else {
                        ForEach(allEntries) { entry in
                            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                                HStack {
                                    Text(entry.label)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(Theme.textPrimary)
                                    Spacer()
                                    if entry.tsMs > 0 {
                                        Text(CalmFormat.relativeTime(fromMs: entry.tsMs))
                                            .font(.caption)
                                            .foregroundStyle(Theme.textMuted)
                                    }
                                }
                                if !entry.summary.isEmpty {
                                    Text(entry.summary)
                                        .font(.caption)
                                        .foregroundStyle(Theme.textSecondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            .padding(Theme.Spacing.md)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .companionSurface(
                                fill: Theme.bgSurface,
                                cornerRadius: Theme.Radius.row,
                                borderColor: Theme.borderSubtle
                            )
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle("Execution Trace")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") {
                        dismiss()
                    }
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
        }
    }
}

#Preview("Chief of Staff") {
    let store: CompanionStore = {
        let demo = CompanionStore.previewDemo(paired: true)
        demo.activeHandoffCard = demo.inbox.items.first
        return demo
    }()
    ChiefOfStaffView(store: store)
}
