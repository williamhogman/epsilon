import EpsilonShared
import SwiftUI

struct StickyScrollBounds: Equatable, Sendable {
    let minY: CGFloat
    let maxY: CGFloat
}

struct StickyScrollBoundsKey: PreferenceKey {
    static let defaultValue: StickyScrollBounds? = nil

    static func reduce(value: inout StickyScrollBounds?, nextValue: () -> StickyScrollBounds?) {
        if let next = nextValue() {
            value = next
        }
    }
}

struct ChatView: View {
    @Bindable var store: EpsilonStore
    @State private var isPinnedToBottom: Bool = true
    @State private var viewportHeight: CGFloat = 0
    @State private var anchorScrollOffset: CGFloat = 0
    @State private var isInitialJumpSettling: Bool = false
    @State private var settleTask: Task<Void, Never>?

    private let bottomAnchorId = "chat-bottom-anchor"
    private let scrollCoordinateSpace = "chat-timeline-scroll"

    private var headerTitle: String {
        switch store.selection {
        case .chiefOfStaff:
            return "Chief of Staff"
        case .session(_, let sessionId, let title):
            if let title, !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return title
            }
            if let summaryTitle = store.activeSessionSummary?.displayTitle, !summaryTitle.isEmpty {
                return summaryTitle
            }
            return store.activeSessionId ?? sessionId
        default:
            return store.activeSessionSummary?.displayTitle ?? store.activeSessionId ?? "Session"
        }
    }

    private var assistantLabel: String {
        if store.selection == .chiefOfStaff {
            return "Chief of Staff"
        }
        if let agentName = store.activeSessionSummary?.agentName, !agentName.isEmpty {
            return agentName
        }
        return "Assistant"
    }

    private var resolvedPeerId: String {
        if let peerId = store.activeSessionPeerId, !peerId.isEmpty {
            return peerId
        }
        if case .session(let peerId, _, _) = store.selection, !peerId.isEmpty {
            return peerId
        }
        return "local"
    }

    private var isRemotePeer: Bool {
        store.isRemotePeer(resolvedPeerId)
    }

    private var peerLabel: String {
        if !isRemotePeer {
            return "local"
        }
        return store.node(for: resolvedPeerId)?.label ?? resolvedPeerId
    }

    private var resolvedModel: ModelConfig? {
        if let sessionModel = store.activeSessionSummary?.model {
            return sessionModel
        }
        if store.selection == .chiefOfStaff, let uaModel = store.userAgent?.model {
            return uaModel
        }
        return store.daemonInfo?.defaultModel
    }

    private var liveBashOutputLength: Int {
        store.liveBashOutputs.values.reduce(0) { $0 + $1.count }
    }

    private func hasStreamingDraft(for snapshot: ChatTimelineSnapshot) -> Bool {
        store.isSessionStreaming
            || !store.streamingThoughtText.isEmpty
            || !store.streamingAssistantText.isEmpty
            || !snapshot.unpairedLiveBashKeys.isEmpty
            || !store.streamingIuiBlocks.isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            HairlineDivider(color: Theme.borderSubtle)
            timelineSection
            ChatComposerView(store: store, placeholderTarget: headerTitle)
        }
        .background(Theme.bgCanvas)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onDisappear {
            settleTask?.cancel()
        }
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.sm) {
            Image(systemName: store.selection == .chiefOfStaff ? "sparkles" : "bubble.left.and.bubble.right")
                .font(.callout.weight(.semibold))
                .foregroundStyle(Theme.accent)

            Text(headerTitle)
                .font(.title3.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)
                .truncationMode(.tail)

            EpsilonStatusPill(
                peerLabel,
                foreground: isRemotePeer ? Theme.accent : Theme.textSecondary,
                background: isRemotePeer ? Theme.accentSoft : Theme.bgSubtle,
                symbol: isRemotePeer ? "server.rack" : "laptopcomputer"
            )

            if let model = resolvedModel {
                EpsilonStatusPill(
                    model.model,
                    foreground: Theme.textSecondary,
                    background: Theme.bgSubtle,
                    symbol: "cpu"
                )
                if let thinking = model.thinkingLevel, !thinking.isEmpty {
                    EpsilonStatusPill(
                        "thinking: \(thinking)",
                        foreground: Theme.textMuted,
                        background: Theme.bgSubtle
                    )
                }
            }

            Spacer(minLength: Theme.Spacing.sm)

            sessionStatePill

            if !store.isActiveSessionWritable {
                EpsilonStatusPill(
                    "Read-Only",
                    foreground: Theme.statusWarn,
                    background: Theme.statusWarnSoft,
                    symbol: "lock.fill"
                )
            }
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.md)
        .background(Theme.bgSurface)
    }

    @ViewBuilder
    private var sessionStatePill: some View {
        if store.isSessionStreaming {
            EpsilonStatusPill(
                "Streaming",
                foreground: Theme.accent,
                background: Theme.accentSoft,
                symbol: "waveform"
            )
        } else if let state = store.activeSessionSummary?.state, !state.isEmpty {
            let color = CalmFormat.memberStateColor(state)
            EpsilonStatusPill(
                state.capitalized,
                foreground: color,
                background: stateBackground(for: state)
            )
        }
    }

    private func stateBackground(for state: String) -> Color {
        switch state.lowercased() {
        case "working", "running", "active":
            return Theme.statusOnlineSoft
        case "waiting", "stalled", "paused":
            return Theme.statusWarnSoft
        case "error", "failed", "killed":
            return Theme.statusErrorSoft
        default:
            return Theme.bgSubtle
        }
    }

    // MARK: - Timeline

    private var timelineSection: some View {
        let snapshot = ChatTimelineSnapshot.build(
            entries: store.sessionEntries,
            liveBashOutputs: store.liveBashOutputs
        )
        let showDraft = hasStreamingDraft(for: snapshot)
        let isEmptyTimeline = snapshot.items.isEmpty && !showDraft
        let scrollInitKey = "\(store.activeSessionId ?? "none"):\(isEmptyTimeline)"

        return ScrollViewReader { proxy in
            ZStack(alignment: .bottomTrailing) {
                if isEmptyTimeline {
                    emptyStateView
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: Theme.Spacing.md) {
                            ForEach(snapshot.items) { item in
                                SessionEntryRowView(
                                    item: item,
                                    toolResultsByCallId: snapshot.toolResultsByCallId,
                                    liveBashOutputs: store.liveBashOutputs,
                                    isSessionStreaming: store.isSessionStreaming,
                                    isLatestAssistantTurn: item.id == snapshot.latestAssistantTurnId,
                                    assistantLabel: assistantLabel,
                                    iuiBlocks: store.iuiBlocks(forMessageId: item.id),
                                    iuiCallbacks: store.iuiInteractionCallbacks
                                )
                                .id(item.id)
                            }

                            if showDraft {
                                LiveStreamingDraftView(
                                    assistantLabel: assistantLabel,
                                    thoughtText: store.streamingThoughtText,
                                    assistantText: store.streamingAssistantText,
                                    unpairedLiveBashKeys: snapshot.unpairedLiveBashKeys,
                                    liveBashOutputs: store.liveBashOutputs,
                                    isStreaming: store.isSessionStreaming,
                                    streamingIuiBlocks: store.streamingIuiBlocks,
                                    iuiCallbacks: store.iuiInteractionCallbacks
                                )
                                .id("chat-live-draft")
                            }

                            Color.clear
                                .frame(height: 1)
                                .id(bottomAnchorId)
                        }
                        .padding(.horizontal, Theme.Spacing.lg)
                        .padding(.vertical, Theme.Spacing.lg)
                        .background(
                            GeometryReader { contentGeo in
                                let frame = contentGeo.frame(in: .named(scrollCoordinateSpace))
                                Color.clear.preference(
                                    key: StickyScrollBoundsKey.self,
                                    value: StickyScrollBounds(minY: frame.minY, maxY: frame.maxY)
                                )
                            }
                        )
                    }
                    .coordinateSpace(name: scrollCoordinateSpace)
                    .scrollDismissesKeyboard(.interactively)
                    .background(
                        GeometryReader { viewportGeo in
                            Color.clear
                                .onAppear { viewportHeight = viewportGeo.size.height }
                                .onChange(of: viewportGeo.size.height) { _, newHeight in
                                    viewportHeight = newHeight
                                }
                        }
                    )
                    .onPreferenceChange(StickyScrollBoundsKey.self) { bounds in
                        handleScrollBounds(bounds)
                    }
                    .task(id: scrollInitKey) {
                        guard !isEmptyTimeline else { return }
                        await jumpToBottomAfterLayout(proxy, animated: false)
                    }
                }

                if !isPinnedToBottom && !isEmptyTimeline {
                    jumpToLatestButton {
                        Task { @MainActor in
                            await jumpToBottomAfterLayout(proxy, animated: true)
                        }
                    }
                    .padding(.trailing, Theme.Spacing.lg)
                    .padding(.bottom, Theme.Spacing.md)
                    .transition(.opacity.combined(with: .move(edge: .bottom)))
                }
            }
            .onChange(of: store.activeSessionId) { _, _ in
                isPinnedToBottom = true
                anchorScrollOffset = 0
            }
            .onChange(of: store.sessionEntries.count) { _, _ in
                scrollToBottomIfPinned(proxy, animated: true)
            }
            .onChange(of: store.streamingAssistantText.count) { _, _ in
                scrollToBottomIfPinned(proxy, animated: false)
            }
            .onChange(of: store.streamingThoughtText.count) { _, _ in
                scrollToBottomIfPinned(proxy, animated: false)
            }
            .onChange(of: store.liveBashOutputs.count) { _, _ in
                scrollToBottomIfPinned(proxy, animated: false)
            }
            .onChange(of: liveBashOutputLength) { _, _ in
                scrollToBottomIfPinned(proxy, animated: false)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func handleScrollBounds(_ bounds: StickyScrollBounds?) {
        guard let bounds, viewportHeight > 0 else { return }
        let contentHeight = max(0, bounds.maxY - bounds.minY)
        let scrollOffset = max(0, -bounds.minY)
        let distanceFromBottom = bounds.maxY - viewportHeight

        if contentHeight <= viewportHeight + 4 {
            isPinnedToBottom = true
            anchorScrollOffset = scrollOffset
            return
        }

        if isInitialJumpSettling {
            anchorScrollOffset = max(anchorScrollOffset, scrollOffset)
            return
        }

        if distanceFromBottom <= 48 {
            isPinnedToBottom = true
            anchorScrollOffset = scrollOffset
            return
        }

        if isPinnedToBottom {
            if scrollOffset < anchorScrollOffset - 12 {
                isPinnedToBottom = false
            } else {
                anchorScrollOffset = max(anchorScrollOffset, scrollOffset)
            }
        }
    }

    private func jumpToBottomAfterLayout(_ proxy: ScrollViewProxy, animated: Bool) async {
        isPinnedToBottom = true
        beginInitialJumpSettleWindow()
        await Task.yield()
        if animated {
            withAnimation(.easeOut(duration: 0.2)) {
                proxy.scrollTo(bottomAnchorId, anchor: .bottom)
            }
        } else {
            proxy.scrollTo(bottomAnchorId, anchor: .bottom)
        }
    }

    private func beginInitialJumpSettleWindow() {
        settleTask?.cancel()
        isInitialJumpSettling = true
        settleTask = Task {
            try? await Task.sleep(for: .milliseconds(220))
            guard !Task.isCancelled else { return }
            isInitialJumpSettling = false
        }
    }

    private func scrollToBottomIfPinned(_ proxy: ScrollViewProxy, animated: Bool) {
        guard isPinnedToBottom else { return }
        if animated {
            withAnimation(.easeOut(duration: 0.16)) {
                proxy.scrollTo(bottomAnchorId, anchor: .bottom)
            }
        } else {
            proxy.scrollTo(bottomAnchorId, anchor: .bottom)
        }
    }

    @ViewBuilder
    private var emptyStateView: some View {
        if store.selection == .chiefOfStaff,
           let onboarding = store.onboardingView,
           (!onboarding.healthy || onboarding.emptyState.kind == "daemon_offline" || onboarding.visible)
        {
            ScrollView {
                OnboardingStageView(
                    onboarding: onboarding,
                    isCompactIOS: false,
                    callbacks: store.onboardingCallbacks
                )
                .padding(Theme.Spacing.xl)
                .frame(maxWidth: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            VStack(spacing: Theme.Spacing.md) {
                Image(systemName: store.selection == .chiefOfStaff ? "sparkles" : "bubble.left.and.bubble.right")
                    .font(.system(size: 32, weight: .light))
                    .foregroundStyle(Theme.textMuted)

                Text(store.selection == .chiefOfStaff ? "Chief of Staff" : headerTitle)
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)

                Text(
                    store.isActiveSessionWritable
                        ? "Send a prompt below to start or continue this session."
                        : "No messages loaded yet for this read-only session."
                )
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)
            }
            .padding(Theme.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func jumpToLatestButton(action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text("Jump to latest")
                    .font(.caption.weight(.semibold))
                Image(systemName: "arrow.down")
                    .font(.caption2.weight(.bold))
            }
            .foregroundStyle(Theme.textPrimary)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .epsilonCapsule(fill: Theme.bgElevated, borderColor: Theme.borderDefault)
            .shadow(color: Color.black.opacity(0.08), radius: 6, x: 0, y: 2)
        }
        .buttonStyle(.plain)
    }
}
