#if os(iOS)
import EpsilonShared
import SwiftUI

/// Tab 2: Native 60fps Multi-Target Streaming Chat (defaulting to Chief of Staff on the active
/// Personal Mesh node, switchable to any Swarm Board or Agent Session via the Target Picker Pill).
///
/// Performance & UX Invariants (`[D77]`, `[D81]`, ADR 0024):
/// - Committed messages render pre-parsed `AttributedString` (`message.renderedMarkdown`),
///   performing zero inline Markdown parsing inside `View.body`.
/// - Live streaming tokens are observed exclusively by isolated child views
///   (`StreamingBubbleView` & `LiveActivityPillView`) bound to `thread.streaming`,
///   so 30Hz token flushes never re-render committed bubbles, Inbox, or Pulse.
/// - Asleep nodes seamlessly switch the composer to sealed `/v2` OfflineNote delivery.
struct ChiefOfStaffView: View {
    @Bindable var store: CompanionStore

    @State private var isTargetSwitcherPresented = false
    @State private var isTraceSheetPresented = false
    @State private var selectedCommittedTrace: [LiveTraceStep]? = nil
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var target: ChatTarget {
        store.effectiveChatTarget
    }

    private var thread: ChatThreadState {
        store.chatThreads.thread(for: target)
    }

    private var nodeStatus: NodeTransportStatus {
        store.connectionManager.status(for: target.nodePeerId)
    }

    private var nodeLabel: String {
        store.nodeLabel(for: target.nodePeerId)
    }

    private var swarmMembersForBoard: [SwarmTreeNode] {
        guard case .swarmBoard(let nodeId, let swarmId, _) = target else { return [] }
        return store.swarmTree(nodePeerId: nodeId, swarmId: swarmId).flatMap { $0.flattened() }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if nodeStatus.isOfflineNote {
                    asleepNodeBanner
                } else if let threadError = thread.threadError {
                    threadErrorBanner(threadError)
                }

                conversationArea

                if let handoff = thread.activeHandoffCard {
                    cardHandoffChip(handoff)
                }

                ChatComposerView(
                    store: store,
                    target: target,
                    thread: thread,
                    streaming: thread.streaming,
                    nodeStatus: nodeStatus,
                    nodeLabel: nodeLabel,
                    swarmMembers: swarmMembersForBoard
                )
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    targetPickerPill
                }
                ToolbarItem(placement: .topBarTrailing) {
                    ConnectionToolbarButton(status: store.activeNodeStatus) {
                        store.triggerSelectionHaptic()
                        store.isConnectionSheetPresented = true
                    }
                }
            }
            .sheet(isPresented: $isTargetSwitcherPresented) {
                TargetSwitcherSheet(store: store)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $isTraceSheetPresented, onDismiss: {
                selectedCommittedTrace = nil
            }) {
                ExecutionTraceSheet(
                    targetTitle: target.displayTitle,
                    liveTrace: thread.streaming.liveTrace,
                    committedMessages: thread.committedMessages,
                    selectedCommittedTrace: selectedCommittedTrace
                )
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
            .sheet(
                isPresented: Binding(
                    get: { store.fileDrawer?.open == true },
                    set: { isPresented in
                        if !isPresented {
                            store.closeFilePreview()
                        }
                    }
                )
            ) {
                if let drawer = store.fileDrawer {
                    FilePreviewSheet(
                        drawer: drawer,
                        fallbackPath: store.activeFilePreviewPath,
                        lineAnchor: store.activeFilePreviewLine
                    ) {
                        store.closeFilePreview()
                    }
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
                }
            }
        }
    }

    // MARK: - Navigation Target Picker Pill

    private var targetPickerPill: some View {
        Button {
            store.triggerSelectionHaptic()
            isTargetSwitcherPresented = true
        } label: {
            HStack(spacing: 6) {
                Text(target.displayTitle)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                Text("·")
                    .foregroundStyle(Theme.textMuted)
                Text(nodeLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, 6)
            .frame(minHeight: 34)
            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Chat target: \(target.displayTitle) on \(nodeLabel)")
        .accessibilityHint("Opens target switcher for Chief of Staff, Swarm Boards, and Agents.")
    }

    // MARK: - Banners

    private var asleepNodeBanner: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "moon.zzz.fill")
                .font(.caption)
                .foregroundStyle(Theme.statusWarn)
            Text("\(nodeLabel) is asleep · Messages will be sealed and delivered as offline notes when it wakes.")
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Theme.statusWarnSoft)
    }

    private func threadErrorBanner(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.circle")
                .font(.caption)
                .foregroundStyle(Theme.statusError)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.statusError)
                .lineLimit(2)
            Spacer()
            Button("Dismiss") {
                thread.threadError = nil
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(Theme.statusError)
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Theme.statusErrorSoft)
    }

    // MARK: - Conversation Feed + Sticky-Bottom Auto-Scroll

    private var conversationArea: some View {
        ScrollViewReader { proxy in
            ZStack(alignment: .bottomTrailing) {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        let targetStreamingIuiBlocks = store.streamingIuiBlocks(for: target)
                        if thread.committedMessages.isEmpty
                            && thread.offlineNotes.isEmpty
                            && !thread.streaming.hasVisibleContent
                            && targetStreamingIuiBlocks.isEmpty
                        {
                            emptyConversationState
                        } else {
                            ForEach(thread.committedMessages) { message in
                                CommittedMessageBubble(
                                    message: message,
                                    iuiBlocks: store.iuiBlocks(forMessageId: message.id, target: target),
                                    iuiCallbacks: store.iuiInteractionCallbacks,
                                    onTapTrace: { steps in
                                        store.triggerSelectionHaptic()
                                        selectedCommittedTrace = steps
                                        isTraceSheetPresented = true
                                    }
                                )
                                .id(message.id)
                            }

                            ForEach(thread.offlineNotes) { note in
                                OfflineNoteBubbleView(note: note)
                                    .id(note.id)
                            }

                            StreamingBubbleView(
                                streaming: thread.streaming,
                                senderLabel: target.displayTitle,
                                streamingIuiBlocks: targetStreamingIuiBlocks,
                                iuiCallbacks: store.iuiInteractionCallbacks
                            )
                            .id("streaming-active-bubble")

                            LiveActivityPillView(streaming: thread.streaming) {
                                selectedCommittedTrace = nil
                                isTraceSheetPresented = true
                            }
                            .id("live-activity-pill")
                        }

                        // Sticky-bottom sentinel tracked to detect scroll-away cleanly.
                        Color.clear
                            .frame(height: 1)
                            .id("chat-bottom-anchor")
                            .onAppear {
                                thread.isPinnedToBottom = true
                            }
                            .onDisappear {
                                thread.isPinnedToBottom = false
                            }
                    }
                    .padding(.horizontal, Theme.Spacing.lg)
                    .padding(.vertical, Theme.Spacing.md)
                }
                .scrollDismissesKeyboard(.interactively)
                .refreshable {
                    await store.requestRefresh()
                }
                .onChange(of: thread.committedMessages.count) { _, _ in
                    if thread.isPinnedToBottom {
                        scrollToBottom(proxy: proxy, animated: false)
                    }
                }
                .onChange(of: thread.offlineNotes.count) { _, _ in
                    if thread.isPinnedToBottom {
                        scrollToBottom(proxy: proxy, animated: false)
                    }
                }
                .onChange(of: thread.streaming.displayedText.count) { _, _ in
                    if thread.isPinnedToBottom {
                        // Direct non-animated scroll prevents overlapping layout animations at 30Hz.
                        proxy.scrollTo("chat-bottom-anchor", anchor: .bottom)
                    }
                }

                if !thread.isPinnedToBottom && (!thread.committedMessages.isEmpty || thread.streaming.hasVisibleContent) {
                    Button {
                        thread.isPinnedToBottom = true
                        scrollToBottom(proxy: proxy, animated: !reduceMotion)
                    } label: {
                        Label("Jump to latest", systemImage: "arrow.down")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                            .padding(.horizontal, Theme.Spacing.md)
                            .padding(.vertical, Theme.Spacing.sm)
                            .companionCapsule(fill: Theme.bgElevated, borderColor: Theme.borderDefault)
                            .shadow(color: Color.black.opacity(0.08), radius: 6, y: 2)
                    }
                    .buttonStyle(.plain)
                    .padding(.trailing, Theme.Spacing.lg)
                    .padding(.bottom, Theme.Spacing.md)
                    .accessibilityLabel("Jump to latest message")
                }
            }
        }
    }

    private func scrollToBottom(proxy: ScrollViewProxy, animated: Bool) {
        if animated {
            withAnimation(.easeOut(duration: 0.18)) {
                proxy.scrollTo("chat-bottom-anchor", anchor: .bottom)
            }
        } else {
            proxy.scrollTo("chat-bottom-anchor", anchor: .bottom)
        }
    }

    // MARK: - Empty State

    private var emptyConversationState: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(emptyTitle)
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)
            Text(emptySubtitle)
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard()
        .padding(.top, Theme.Spacing.xl)
    }

    private var emptyTitle: String {
        switch target {
        case .chiefOfStaff:
            return "Chief of Staff on \(nodeLabel)"
        case .swarmBoard(_, let swarmId, let label):
            return "Swarm Board · \(label.isEmpty ? swarmId : label)"
        case .agentSession(_, _, let agentName, _):
            return "Direct Stream · @\(agentName)"
        }
    }

    private var emptySubtitle: String {
        if !store.isPaired {
            return "Pair this device with an owner_device bundle to stream directly over your Personal Mesh."
        }
        switch target {
        case .chiefOfStaff:
            return "Outcome-first conversation over /epsilon/rpc/1. Execution trace stays collapsed behind the live activity pill."
        case .swarmBoard:
            return "Post updates or @mention swarm members. Messages stream live over QUIC or queue as sealed offline notes."
        case .agentSession:
            return "Stream live output, steer mid-turn, or interrupt cleanly without blocking your Inbox."
        }
    }

    // MARK: - Card Handoff Chip

    private func cardHandoffChip(_ card: MobileInboxItem) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "arrow.turn.up.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.accent)
            VStack(alignment: .leading, spacing: 1) {
                Text("Discussing card")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                Text(card.title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
            }
            Spacer()
            Button {
                thread.activeHandoffCard = nil
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(Theme.textMuted)
                    .frame(width: 28, height: 28)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss card context")
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Theme.accentSoft)
        .overlay(alignment: .top) { HairlineDivider() }
    }
}

// MARK: - Committed Message Bubble (Zero Inline Markdown Parsing in `body`)

struct CommittedMessageBubble: View {
    let message: ChatMessage
    var iuiBlocks: [IuiBlockViewDTO] = []
    var iuiCallbacks: IuiInteractionCallbacks = .noop
    var onTapTrace: (([LiveTraceStep]) -> Void)? = nil

    private var isUser: Bool {
        message.role == .user
    }

    static func tracePillLabel(for message: ChatMessage) -> String? {
        guard message.role != .user, message.hasInspectableTrace else { return nil }
        let count = message.traceStepCount
        return count == 1 ? "Show trace · 1 step" : "Show trace · \(count) steps"
    }

    var body: some View {
        VStack(alignment: isUser ? .trailing : .leading, spacing: Theme.Spacing.xs) {
            if !isUser, let sender = message.senderLabel, !sender.isEmpty {
                HStack(spacing: 6) {
                    Text(sender)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textSecondary)
                    if !message.mentions.isEmpty {
                        Text(message.mentions.map { "@\($0)" }.joined(separator: " "))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.accent)
                    }
                    if let formattedTime = CalmFormat.optionalRelativeTime(fromMs: message.tsMs) {
                        Text(formattedTime)
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                    }
                }
            }

            if iuiBlocks.isEmpty || isUser {
                if isUser || !message.rawText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(message.renderedMarkdown)
                        .font(.body)
                        .foregroundStyle(isUser ? Theme.accentText : Theme.textPrimary)
                        .textSelection(.enabled)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 10)
                        .background(isUser ? Theme.accentSolid : Theme.bgSurface)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
                                .strokeBorder(isUser ? Color.clear : Theme.borderSubtle, lineWidth: 0.5)
                        )
                }
            } else {
                let prose = IuiProseDeduplicator.stripIuiFences(from: message.rawText)
                if !prose.isEmpty {
                    CalmFormat.markdownText(prose)
                        .font(.body)
                        .foregroundStyle(Theme.textPrimary)
                        .textSelection(.enabled)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 10)
                        .background(Theme.bgSurface)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
                                .strokeBorder(Theme.borderSubtle, lineWidth: 0.5)
                        )
                }
                ForEach(iuiBlocks) { block in
                    EpsilonIuiView(block: block, callbacks: iuiCallbacks)
                }
            }

            if let traceLabel = Self.tracePillLabel(for: message), let onTapTrace {
                Button {
                    onTapTrace(message.trace)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "list.bullet.rectangle")
                            .font(.caption2.weight(.semibold))
                        Text(traceLabel)
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(Theme.accent)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 5)
                    .frame(minHeight: 28)
                    .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(traceLabel). Double tap to inspect execution trace.")
            }
        }
        .frame(maxWidth: .infinity, alignment: isUser ? .trailing : .leading)
    }
}

// MARK: - Offline Note Bubble

private struct OfflineNoteBubbleView: View {
    let note: OfflineNoteBubble

    private var statusText: String {
        switch note.state {
        case .sending: return "Sealing offline note…"
        case .waitingForNode: return "Offline note · Waiting for \(note.nodeLabel)"
        case .delivered: return "Delivered to \(note.nodeLabel)"
        case .failed: return note.errorMessage ?? "Offline note failed"
        }
    }

    var body: some View {
        VStack(alignment: .trailing, spacing: 4) {
            Text(note.renderedMarkdown)
                .font(.body)
                .foregroundStyle(Theme.textPrimary)
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, 10)
                .companionCard(fill: Theme.statusWarnSoft, borderColor: Theme.statusWarn.opacity(0.35))

            HStack(spacing: 4) {
                Image(systemName: note.state == .failed ? "exclamationmark.triangle" : "paperplane")
                    .font(.caption2)
                Text(statusText)
                    .font(.caption2.weight(.medium))
            }
            .foregroundStyle(note.state == .failed ? Theme.statusError : Theme.statusWarn)
        }
        .frame(maxWidth: .infinity, alignment: .trailing)
    }
}

// MARK: - Isolated 30Hz Streaming Bubble (Zero Flicker Paragraph Split)

/// Observes ONLY `StreamingTurnBuffer` so rapid token arrivals never re-render committed bubbles
/// or sibling tabs. Splits completed paragraphs (`leadingMarkdown`) from the active trailing
/// paragraph (`trailingPlainText`) at the last `\n\n` for zero Markdown flicker.
private struct StreamingBubbleView: View {
    var streaming: StreamingTurnBuffer
    let senderLabel: String
    var streamingIuiBlocks: [IuiBlockViewDTO] = []
    var iuiCallbacks: IuiInteractionCallbacks = .noop

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var cursorVisible = true

    var body: some View {
        if (streaming.hasVisibleContent && !streaming.displayedText.isEmpty) || !streamingIuiBlocks.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(senderLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)

                if streamingIuiBlocks.isEmpty {
                    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                        if let leading = streaming.leadingMarkdown {
                            Text(leading)
                                .font(.body)
                                .foregroundStyle(Theme.textPrimary)
                        }

                        trailingLine
                    }
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 10)
                    .companionCard(fill: Theme.bgSurface, borderColor: Theme.accent.opacity(0.28))
                } else {
                    let prose = IuiProseDeduplicator.stripIuiFences(from: streaming.displayedText)
                    if !prose.isEmpty {
                        CalmFormat.markdownText(prose)
                            .font(.body)
                            .foregroundStyle(Theme.textPrimary)
                            .padding(.horizontal, Theme.Spacing.md)
                            .padding(.vertical, 10)
                            .companionCard(fill: Theme.bgSurface, borderColor: Theme.accent.opacity(0.28))
                    }
                    ForEach(streamingIuiBlocks) { block in
                        EpsilonIuiView(block: block, callbacks: iuiCallbacks)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .onAppear {
                if !reduceMotion {
                    withAnimation(.easeInOut(duration: 0.55).repeatForever(autoreverses: true)) {
                        cursorVisible = false
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var trailingLine: some View {
        let cursor = streaming.turnState.isActive ? " ▍" : ""
        if reduceMotion {
            Text(streaming.trailingPlainText + cursor)
                .font(.body)
                .foregroundStyle(Theme.textPrimary)
        } else {
            (Text(streaming.trailingPlainText)
                + Text(cursor).foregroundStyle(Theme.accent.opacity(cursorVisible ? 0.9 : 0.2)))
                .font(.body)
                .foregroundStyle(Theme.textPrimary)
        }
    }
}

// MARK: - Isolated Calm `[D77]` Live Activity Pill

private struct LiveActivityPillView: View {
    var streaming: StreamingTurnBuffer
    let onTapTrace: () -> Void

    var body: some View {
        if let label = streaming.activityPillLabel {
            Button(action: onTapTrace) {
                HStack(spacing: Theme.Spacing.sm) {
                    ProgressView()
                        .controlSize(.mini)
                    Text(label)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                    Text("Show trace")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, 8)
                .frame(minHeight: 36)
                .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(label). Double tap to inspect execution trace.")
        }
    }
}

// MARK: - Context-Sensitive Composer

private struct ChatComposerView: View {
    @Bindable var store: CompanionStore
    let target: ChatTarget
    @Bindable var thread: ChatThreadState
    var streaming: StreamingTurnBuffer
    let nodeStatus: NodeTransportStatus
    let nodeLabel: String
    let swarmMembers: [SwarmTreeNode]

    private var hasDraft: Bool {
        !thread.draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || thread.activeHandoffCard != nil
    }

    private var isTurnActive: Bool {
        streaming.turnState.isActive && !target.isSwarmBoard
    }

    private var isOfflineMode: Bool {
        nodeStatus.isOfflineNote || (!nodeStatus.isLiveQuic && store.isPaired)
    }

    private var targetWritability: WritabilityCheckDTO {
        store.writability(for: target.nodePeerId, allowOfflineSleepQueue: true)
    }

    private var isTargetReadOnly: Bool {
        store.isPaired && !targetWritability.isWritable
    }

    private var placeholderText: String {
        if isTargetReadOnly {
            return "Read-only peer — mutations disabled"
        }
        if isOfflineMode {
            return "Leave an offline note for \(nodeLabel)…"
        }
        switch target {
        case .chiefOfStaff:
            return isTurnActive ? "Steer or queue follow-up…" : "Message Chief of Staff…"
        case .swarmBoard(_, let swarmId, let label):
            return "Post to #\(label.isEmpty ? swarmId : label)…"
        case .agentSession(_, _, let name, _):
            return isTurnActive ? "Steer @\(name) or queue next…" : "Message @\(name)…"
        }
    }

    var body: some View {
        VStack(spacing: Theme.Spacing.xs) {
            HairlineDivider()

            if isTargetReadOnly, let reason = targetWritability.readOnlyMessage {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "lock.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.statusWarn)
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.top, Theme.Spacing.xs)
            }

            if isTurnActive && hasDraft {
                steerQueuePicker
            }

            if target.isSwarmBoard {
                boardControlsBar
            }

            HStack(alignment: .bottom, spacing: Theme.Spacing.sm) {
                TextField(placeholderText, text: $thread.draftText, axis: .vertical)
                    .lineLimit(1...5)
                    .font(.body)
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 10)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: 20,
                        borderColor: Theme.borderDefault
                    )
                    .disabled(!store.isPaired || nodeStatus.isRevoked || isTargetReadOnly)

                if isTurnActive && !hasDraft {
                    Button {
                        Task {
                            await store.cancelActiveTurn(for: target)
                        }
                    } label: {
                        Image(systemName: "stop.fill")
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(Color.white)
                            .frame(width: Theme.minTapTarget, height: Theme.minTapTarget)
                            .background(Theme.statusError, in: Circle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Stop active turn")
                } else {
                    Button {
                        Task {
                            await store.sendMessage(for: target)
                        }
                    } label: {
                        Group {
                            if thread.isSending {
                                ProgressView()
                                    .tint(Theme.accentText)
                            } else {
                                Image(systemName: isOfflineMode ? "paperplane.fill" : "arrow.up")
                                    .font(.subheadline.weight(.bold))
                                    .foregroundStyle(Theme.accentText)
                            }
                        }
                        .frame(width: Theme.minTapTarget, height: Theme.minTapTarget)
                        .background(
                            canSend ? (isOfflineMode ? Theme.statusWarn : Theme.accentSolid) : Theme.statusOffline.opacity(0.4),
                            in: Circle()
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(!canSend)
                    .accessibilityLabel(isOfflineMode ? "Send offline note" : "Send message")
                }
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, Theme.Spacing.sm)
        }
        .background(Theme.bgCanvas)
    }

    private var canSend: Bool {
        hasDraft && store.isPaired && !nodeStatus.isRevoked && !isTargetReadOnly && !thread.isSending
    }

    private var steerQueuePicker: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Picker("Turn injection mode", selection: $thread.promptModeDuringTurn) {
                Text("Steer now").tag(PromptModePayload.steer)
                Text("Queue next").tag(PromptModePayload.followUp)
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 230)

            Spacer()

            Button {
                Task {
                    await store.cancelActiveTurn(for: target)
                }
            } label: {
                Label("Stop", systemImage: "stop.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.statusError)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .companionCapsule(fill: Theme.statusErrorSoft, borderColor: Theme.statusError.opacity(0.3))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.top, Theme.Spacing.xs)
    }

    private var boardControlsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: Theme.Spacing.xs) {
                Button {
                    thread.boardUrgent.toggle()
                } label: {
                    Label("Urgent", systemImage: thread.boardUrgent ? "bolt.fill" : "bolt")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(thread.boardUrgent ? Theme.statusWarn : Theme.textSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .companionCapsule(
                            fill: thread.boardUrgent ? Theme.statusWarnSoft : Theme.bgSubtle,
                            borderColor: thread.boardUrgent ? Theme.statusWarn.opacity(0.4) : Theme.borderSubtle
                        )
                }
                .buttonStyle(.plain)

                ForEach(swarmMembers) { member in
                    let isSelected = thread.boardMentions.contains(member.name)
                    Button {
                        if isSelected {
                            thread.boardMentions.remove(member.name)
                        } else {
                            thread.boardMentions.insert(member.name)
                        }
                    } label: {
                        Text("@\(member.name)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(isSelected ? Theme.accent : Theme.textSecondary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .companionCapsule(
                                fill: isSelected ? Theme.accentSoft : Theme.bgSubtle,
                                borderColor: isSelected ? Theme.accent.opacity(0.35) : Theme.borderSubtle
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.top, Theme.Spacing.xs)
        }
    }
}

// MARK: - Opt-In `[D77]` Execution Trace Sheet

struct ExecutionTraceSheet: View {
    let targetTitle: String
    let liveTrace: [LiveTraceStep]
    let committedMessages: [ChatMessage]
    var selectedCommittedTrace: [LiveTraceStep]? = nil

    @Environment(\.dismiss) private var dismiss

    static func resolvedSteps(
        liveTrace: [LiveTraceStep],
        selectedTrace: [LiveTraceStep]?,
        committedMessages: [ChatMessage]
    ) -> [LiveTraceStep] {
        if let selectedTrace, !selectedTrace.isEmpty {
            return selectedTrace
        }
        if !liveTrace.isEmpty {
            return liveTrace
        }
        return committedMessages.reversed().first(where: { !$0.trace.isEmpty })?.trace ?? []
    }

    private var displayedSteps: [LiveTraceStep] {
        Self.resolvedSteps(
            liveTrace: liveTrace,
            selectedTrace: selectedCommittedTrace,
            committedMessages: committedMessages
        )
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    if displayedSteps.isEmpty {
                        Text("No execution trace steps recorded for this turn.")
                            .font(.subheadline)
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.top, Theme.Spacing.lg)
                    } else {
                        ForEach(displayedSteps) { step in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(step.label)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(step.isError ? Theme.statusError : Theme.accent)
                                    Spacer()
                                    if let formattedTime = CalmFormat.optionalRelativeTime(fromMs: step.tsMs) {
                                        Text(formattedTime)
                                            .font(.caption2)
                                            .foregroundStyle(Theme.textMuted)
                                    }
                                }
                                if !step.summary.isEmpty {
                                    Text(step.summary)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(Theme.textPrimary)
                                        .textSelection(.enabled)
                                }
                            }
                            .padding(Theme.Spacing.md)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .companionCard()
                        }
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle("Execution Trace · \(targetTitle)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                        .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
        }
    }
}

// MARK: - Workspace File Preview Sheet (IOS-18)

struct FilePreviewSheet: View {
    let drawer: FileDrawerViewDTO
    let fallbackPath: String?
    let lineAnchor: Int?
    let onClose: () -> Void

    private var displayPath: String {
        if let fallbackPath, !fallbackPath.isEmpty {
            return fallbackPath
        }
        if let uri = drawer.uri, !uri.isEmpty {
            let stripped = uri.replacingOccurrences(of: "epsilon://ws/", with: "")
            return stripped.components(separatedBy: "#").first ?? stripped
        }
        if !drawer.title.isEmpty {
            return drawer.title
        }
        return "File Preview"
    }

    private var displayTitle: String {
        let filename = (displayPath as NSString).lastPathComponent
        return filename.isEmpty ? displayPath : filename
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: Theme.Spacing.sm) {
                    Text(displayPath)
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    Spacer(minLength: Theme.Spacing.xs)

                    if let lineAnchor, lineAnchor > 0 {
                        Text("L\(lineAnchor)")
                            .font(.caption2.weight(.semibold).monospacedDigit())
                            .foregroundStyle(Theme.accent)
                            .padding(.horizontal, Theme.Spacing.sm)
                            .padding(.vertical, 3)
                            .companionCapsule(fill: Theme.accentSoft, borderColor: Theme.borderSubtle)
                    }

                    if drawer.truncated {
                        Text("Truncated")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(Theme.statusWarn)
                            .padding(.horizontal, Theme.Spacing.sm)
                            .padding(.vertical, 3)
                            .companionCapsule(fill: Theme.statusWarnSoft, borderColor: Theme.borderSubtle)
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.sm)
                .background(Theme.bgSubtle)

                HairlineDivider()

                if drawer.loading {
                    VStack(spacing: Theme.Spacing.md) {
                        ProgressView()
                        Text("Loading file preview…")
                            .font(.subheadline)
                            .foregroundStyle(Theme.textSecondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if let error = drawer.error, !error.isEmpty {
                    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                        Label("Preview unavailable", systemImage: "exclamationmark.triangle")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.statusError)
                        Text(error)
                            .font(.subheadline)
                            .foregroundStyle(Theme.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(Theme.Spacing.lg)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .companionSurface(
                        fill: Theme.statusErrorSoft,
                        cornerRadius: Theme.Radius.card,
                        borderColor: Theme.borderSubtle
                    )
                    .padding(Theme.Spacing.lg)
                    Spacer(minLength: 0)
                } else if let text = drawer.contentText {
                    ScrollView([.vertical, .horizontal]) {
                        Text(text)
                            .font(.caption.monospaced())
                            .foregroundStyle(Theme.textPrimary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(Theme.Spacing.lg)
                    }
                } else {
                    Text("No preview content available.")
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)
                        .padding(Theme.Spacing.lg)
                    Spacer(minLength: 0)
                }
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle(displayTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { onClose() }
                        .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
        }
    }
}

#Preview("Streaming Chat") {
    ChiefOfStaffView(store: .previewDemo(paired: true))
}
#endif
