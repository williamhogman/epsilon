#if os(iOS)
import EpsilonShared
import Foundation
import Observation

// MARK: - Mesh Node & Multi-Target Chat Identifiers

/// Reference to a paired Personal Mesh node used by Target Switcher & Chat routing.
struct MeshNodeRef: Codable, Sendable, Equatable, Hashable, Identifiable {
    let peerId: String
    let label: String
    let shortFingerprint: String
    let trustTier: String

    var id: String { peerId }
}

/// Multi-target chat destination routed over `/epsilon/rpc/1` (or `/v2` OfflineNote when asleep).
enum ChatTarget: Equatable, Hashable, Sendable, Identifiable {
    case chiefOfStaff(nodePeerId: String)
    case swarmBoard(nodePeerId: String, swarmId: String, label: String)
    case agentSession(nodePeerId: String, swarmId: String?, agentName: String, sessionId: String)

    var id: String {
        switch self {
        case .chiefOfStaff(let nodePeerId):
            return "cos::\(nodePeerId)"
        case .swarmBoard(let nodePeerId, let swarmId, _):
            return "board::\(nodePeerId)::\(swarmId)"
        case .agentSession(let nodePeerId, _, _, let sessionId):
            return "session::\(nodePeerId)::\(sessionId)"
        }
    }

    var nodePeerId: String {
        switch self {
        case .chiefOfStaff(let peerId): return peerId
        case .swarmBoard(let peerId, _, _): return peerId
        case .agentSession(let peerId, _, _, _): return peerId
        }
    }

    var displayTitle: String {
        switch self {
        case .chiefOfStaff:
            return "Chief of Staff"
        case .swarmBoard(_, let swarmId, let label):
            return label.isEmpty ? "#\(swarmId)" : "#\(label)"
        case .agentSession(_, _, let agentName, _):
            return "@\(agentName)"
        }
    }

    var subtitleContext: String? {
        switch self {
        case .chiefOfStaff:
            return nil
        case .swarmBoard(_, let swarmId, _):
            return "Swarm Board · \(swarmId)"
        case .agentSession(_, let swarmId, _, _):
            if let swarmId, !swarmId.isEmpty {
                return swarmId
            }
            return "Agent Session"
        }
    }

    var isSwarmBoard: Bool {
        if case .swarmBoard = self { return true }
        return false
    }

    var sessionId: String? {
        if case .agentSession(_, _, _, let sid) = self { return sid }
        return nil
    }

    var swarmId: String? {
        switch self {
        case .chiefOfStaff: return nil
        case .swarmBoard(_, let swarmId, _): return swarmId
        case .agentSession(_, let swarmId, _, _): return swarmId
        }
    }
}

// MARK: - Committed Messages, Offline Notes, & Execution Trace

enum ChatMessageRole: String, Sendable, Equatable {
    case user
    case assistant
    case board
    case system
}

/// Pre-parsed chat message stored in `ChatThreadState.committedMessages`.
///
/// Markdown is parsed ONCE on creation/commit so `View.body` performs zero inline Markdown parsing
/// during 60fps scrolling and token streaming.
struct ChatMessage: Identifiable, Equatable, Sendable {
    let id: String
    let role: ChatMessageRole
    let senderLabel: String?
    let rawText: String
    let renderedMarkdown: AttributedString
    let tsMs: UInt64
    let mentions: [String]
    let stepCount: Int
    let trace: [LiveTraceStep]
    let isOptimisticLocal: Bool

    init(
        id: String,
        role: ChatMessageRole,
        senderLabel: String? = nil,
        rawText: String,
        tsMs: UInt64,
        mentions: [String] = [],
        stepCount: Int = 0,
        trace: [LiveTraceStep] = [],
        isOptimisticLocal: Bool = false
    ) {
        self.id = id
        self.role = role
        self.senderLabel = senderLabel
        self.rawText = rawText
        self.renderedMarkdown = Self.parseMarkdownOnce(rawText)
        self.tsMs = tsMs
        self.mentions = mentions
        self.stepCount = stepCount
        self.trace = trace
        self.isOptimisticLocal = isOptimisticLocal
    }

    var traceStepCount: Int {
        max(stepCount, trace.count)
    }

    var hasInspectableTrace: Bool {
        !trace.isEmpty
    }

    static func parseMarkdownOnce(_ source: String) -> AttributedString {
        guard !source.isEmpty else { return AttributedString("") }
        let options = AttributedString.MarkdownParsingOptions(
            interpretedSyntax: .inlineOnlyPreservingWhitespace
        )
        if let parsed = try? AttributedString(markdown: source, options: options) {
            return parsed
        }
        return AttributedString(source)
    }
}

/// Sealed `/v2` `OfflineNote` bubble shown inline when the target node is asleep,
/// keyed by `noteId` / `idempotencyKey` and reconciled once the node wakes and appends the entry.
struct OfflineNoteBubble: Identifiable, Equatable, Sendable {
    enum DeliveryState: String, Sendable, Equatable {
        case sending
        case waitingForNode
        case delivered
        case failed
    }

    let id: String
    let idempotencyKey: String
    let noteId: String?
    let seq: UInt64?
    let nodeLabel: String
    let rawText: String
    let renderedMarkdown: AttributedString
    let createdAtMs: UInt64
    var state: DeliveryState
    var errorMessage: String?

    init(
        idempotencyKey: String,
        noteId: String? = nil,
        seq: UInt64? = nil,
        nodeLabel: String,
        rawText: String,
        createdAtMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000),
        state: DeliveryState = .sending,
        errorMessage: String? = nil
    ) {
        self.id = noteId ?? idempotencyKey
        self.idempotencyKey = idempotencyKey
        self.noteId = noteId
        self.seq = seq
        self.nodeLabel = nodeLabel
        self.rawText = rawText
        self.renderedMarkdown = ChatMessage.parseMarkdownOnce(rawText)
        self.createdAtMs = createdAtMs
        self.state = state
        self.errorMessage = errorMessage
    }
}

/// Opt-in `[D77]` live trace step displayed ONLY when the owner taps the collapsed activity pill.
struct LiveTraceStep: Identifiable, Equatable, Sendable {
    enum Kind: String, Sendable, Equatable {
        case thought
        case toolCall
        case bashOutput
        case toolResult
        case error
    }

    let id: String
    let callId: String?
    let kind: Kind
    let label: String
    var summary: String
    let tsMs: UInt64
    var isError: Bool
}

enum TurnState: Equatable, Sendable {
    case idle
    case streaming
    case runningTool(name: String, summary: String?)
    case compacting
    case cancelling
    case error(String)

    var isActive: Bool {
        switch self {
        case .streaming, .runningTool, .compacting, .cancelling:
            return true
        case .idle, .error:
            return false
        }
    }
}

// MARK: - Isolated 30Hz Streaming Buffer (`StreamingTurnBuffer`)

/// Isolated `@Observable @MainActor` streaming turn buffer observed ONLY by the active
/// streaming bubble and collapsed `[D77]` live activity pill.
///
/// Coalesces rapid `turn_text_delta` chunks at ~30Hz (33ms) so token arrival never re-renders
/// Inbox, Pulse, or committed message bubbles.
@Observable
@MainActor
final class StreamingTurnBuffer {
    private(set) var displayedText: String = ""
    /// Pre-parsed Markdown for completed paragraphs strictly before the last `\n\n`.
    private(set) var leadingMarkdown: AttributedString?
    /// Plain trailing active paragraph after the last `\n\n` (zero Markdown flicker while typing).
    private(set) var trailingPlainText: String = ""
    private(set) var turnState: TurnState = .idle
    private(set) var liveTrace: [LiveTraceStep] = []
    private(set) var activeEntryId: String?

    /// Pending text delta chunks queued for the next 33ms coalesce tick.
    @ObservationIgnored private var pendingChunks: [String] = []
    @ObservationIgnored private var flushTask: Task<Void, Never>?
    @ObservationIgnored private var lastLeadingParagraphEndOffset: Int = 0
    @ObservationIgnored private var activeThoughtIndex: Int?
    @ObservationIgnored private var bashStepIndexByCallId: [String: Int] = [:]

    /// 33ms (~30Hz) delta coalesce cadence.
    private static let coalesceIntervalNs: UInt64 = 33_000_000
    /// Bound live bash output tail per tool call to protect memory and 60fps scrolling.
    private static let maxBashTailChars = 2_400
    /// Bound live trace steps per turn.
    private static let maxTraceSteps = 128

    var hasVisibleContent: Bool {
        !displayedText.isEmpty || turnState.isActive
    }

    var activityPillLabel: String? {
        let stepCount = liveTrace.count
        let stepSuffix = stepCount > 0 ? " · \(stepCount) \(stepCount == 1 ? "step" : "steps")" : ""
        switch turnState {
        case .idle:
            return nil
        case .streaming:
            if displayedText.isEmpty {
                return "Thinking…\(stepSuffix)"
            }
            return stepCount > 0 ? "Streaming\(stepSuffix)" : nil
        case .runningTool(let name, _):
            return "Running \(name)\(stepSuffix)"
        case .compacting:
            return "Compacting context…"
        case .cancelling:
            return "Stopping turn…"
        case .error:
            return nil
        }
    }

    // MARK: - Turn Lifecycle Ingestion

    func beginTurn(entryId: String?) {
        cancelFlushTask()
        pendingChunks.removeAll(keepingCapacity: true)
        displayedText = ""
        leadingMarkdown = nil
        trailingPlainText = ""
        lastLeadingParagraphEndOffset = 0
        liveTrace.removeAll(keepingCapacity: true)
        activeThoughtIndex = nil
        bashStepIndexByCallId.removeAll(keepingCapacity: true)
        activeEntryId = entryId
        turnState = .streaming
    }

    func appendTextDelta(_ delta: String) {
        guard !delta.isEmpty else { return }
        if !turnState.isActive {
            turnState = .streaming
        }
        pendingChunks.append(delta)
        scheduleCoalescedFlushIfNeeded()
    }

    func appendThoughtDelta(_ delta: String) {
        guard !delta.isEmpty else { return }
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        if let idx = activeThoughtIndex, idx < liveTrace.count, liveTrace[idx].kind == .thought {
            let combined = liveTrace[idx].summary + delta
            liveTrace[idx].summary = combined.count > Self.maxBashTailChars
                ? String(combined.suffix(Self.maxBashTailChars))
                : combined
        } else {
            appendTraceStep(
                LiveTraceStep(
                    id: "thought-\(nowMs)-\(liveTrace.count)",
                    callId: nil,
                    kind: .thought,
                    label: "Reasoning",
                    summary: delta,
                    tsMs: nowMs,
                    isError: false
                )
            )
            activeThoughtIndex = liveTrace.count - 1
        }
    }

    func recordToolStarted(callId: String, toolName: String, summary: String) {
        activeThoughtIndex = nil
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        turnState = .runningTool(name: toolName, summary: summary)
        appendTraceStep(
            LiveTraceStep(
                id: "tool-start-\(callId)",
                callId: callId,
                kind: .toolCall,
                label: toolName,
                summary: summary,
                tsMs: nowMs,
                isError: false
            )
        )
    }

    func appendBashOutput(callId: String, channel: String, chunk: String) {
        guard !chunk.isEmpty else { return }
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        if let idx = bashStepIndexByCallId[callId], idx < liveTrace.count {
            let combined = liveTrace[idx].summary + chunk
            liveTrace[idx].summary = combined.count > Self.maxBashTailChars
                ? "…\n" + String(combined.suffix(Self.maxBashTailChars))
                : combined
        } else {
            let tail = chunk.count > Self.maxBashTailChars
                ? "…\n" + String(chunk.suffix(Self.maxBashTailChars))
                : chunk
            appendTraceStep(
                LiveTraceStep(
                    id: "bash-\(callId)-\(liveTrace.count)",
                    callId: callId,
                    kind: .bashOutput,
                    label: channel == "stderr" ? "stderr" : "stdout",
                    summary: tail,
                    tsMs: nowMs,
                    isError: channel == "stderr"
                )
            )
            bashStepIndexByCallId[callId] = liveTrace.count - 1
        }
    }

    func recordToolCompleted(callId: String, toolName: String, isError: Bool, summary: String) {
        activeThoughtIndex = nil
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        appendTraceStep(
            LiveTraceStep(
                id: "tool-done-\(callId)",
                callId: callId,
                kind: .toolResult,
                label: isError ? "\(toolName) (error)" : "\(toolName) completed",
                summary: summary,
                tsMs: nowMs,
                isError: isError
            )
        )
        if case .runningTool = turnState {
            turnState = .streaming
        }
    }

    func markCancelling() {
        if turnState.isActive {
            turnState = .cancelling
        }
    }

    func applySessionState(_ state: String) {
        switch state.lowercased() {
        case "compacting":
            turnState = .compacting
        case "running", "streaming":
            if !turnState.isActive {
                turnState = .streaming
            }
        case "idle":
            if turnState == .compacting || turnState == .cancelling {
                turnState = .idle
            }
        default:
            break
        }
    }

    /// Flushes any pending coalesced deltas immediately and returns the finalized assistant message
    /// (if non-empty) while resetting the streaming buffer back to `.idle`.
    func finishTurn(entryId: String, senderLabel: String?) -> ChatMessage? {
        flushPendingImmediately()
        let finalText = displayedText.trimmingCharacters(in: .whitespacesAndNewlines)
        let capturedTrace = liveTrace
        let stepCount = capturedTrace.count
        resetToIdle()

        guard !finalText.isEmpty else { return nil }
        return ChatMessage(
            id: entryId,
            role: .assistant,
            senderLabel: senderLabel,
            rawText: finalText,
            tsMs: UInt64(Date().timeIntervalSince1970 * 1000),
            stepCount: stepCount,
            trace: capturedTrace
        )
    }

    func failTurn(message: String) {
        flushPendingImmediately()
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        appendTraceStep(
            LiveTraceStep(
                id: "err-\(nowMs)",
                callId: nil,
                kind: .error,
                label: "Error",
                summary: message,
                tsMs: nowMs,
                isError: true
            )
        )
        turnState = .error(message)
    }

    func resetToIdle() {
        cancelFlushTask()
        pendingChunks.removeAll(keepingCapacity: true)
        displayedText = ""
        leadingMarkdown = nil
        trailingPlainText = ""
        lastLeadingParagraphEndOffset = 0
        liveTrace.removeAll(keepingCapacity: true)
        activeThoughtIndex = nil
        bashStepIndexByCallId.removeAll(keepingCapacity: true)
        activeEntryId = nil
        turnState = .idle
    }

    // MARK: - 33ms Delta Coalescer & Paragraph Split

    private func scheduleCoalescedFlushIfNeeded() {
        guard flushTask == nil else { return }
        flushTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: Self.coalesceIntervalNs)
            guard !Task.isCancelled else { return }
            self?.flushPendingImmediately()
        }
    }

    private func cancelFlushTask() {
        flushTask?.cancel()
        flushTask = nil
    }

    private func flushPendingImmediately() {
        cancelFlushTask()
        guard !pendingChunks.isEmpty else { return }
        let batch = pendingChunks.joined()
        pendingChunks.removeAll(keepingCapacity: true)
        displayedText.append(batch)
        recomputeParagraphSplit()
    }

    /// Splits `displayedText` at the last `\n\n` boundary so completed leading paragraphs render
    /// with cached Markdown while the active trailing paragraph renders as plain text with zero
    /// layout/styling flicker on partial syntax (`**bold`, `` `code ``).
    private func recomputeParagraphSplit() {
        if let range = displayedText.range(of: "\n\n", options: .backwards) {
            let splitOffset = displayedText.distance(from: displayedText.startIndex, to: range.lowerBound)
            if splitOffset != lastLeadingParagraphEndOffset {
                lastLeadingParagraphEndOffset = splitOffset
                let leading = String(displayedText[..<range.lowerBound])
                leadingMarkdown = ChatMessage.parseMarkdownOnce(leading)
            }
            trailingPlainText = String(displayedText[range.upperBound...])
        } else {
            if lastLeadingParagraphEndOffset != 0 {
                lastLeadingParagraphEndOffset = 0
                leadingMarkdown = nil
            }
            trailingPlainText = displayedText
        }
    }

    private func appendTraceStep(_ step: LiveTraceStep) {
        if liveTrace.count >= Self.maxTraceSteps {
            liveTrace.removeFirst(liveTrace.count - Self.maxTraceSteps + 1)
            activeThoughtIndex = nil
            bashStepIndexByCallId.removeAll(keepingCapacity: true)
        }
        liveTrace.append(step)
    }
}

// MARK: - Per-Target Chat Thread State

@Observable
@MainActor
final class ChatThreadState {
    let target: ChatTarget
    var committedMessages: [ChatMessage] = []
    /// Isolated streaming child object observed ONLY by the active streaming bubble & activity pill.
    let streaming = StreamingTurnBuffer()
    var offlineNotes: [OfflineNoteBubble] = []

    var draftText: String = ""
    var isPinnedToBottom: Bool = true
    var activeHandoffCard: MobileInboxItem?
    var isSending: Bool = false
    var promptModeDuringTurn: PromptModePayload = .steer
    var boardMentions: Set<String> = []
    var boardUrgent: Bool = false
    var hasLoadedHistory: Bool = false
    var threadError: String?

    init(target: ChatTarget) {
        self.target = target
    }

    func appendCommittedMessage(_ message: ChatMessage) {
        if let existingIdx = committedMessages.firstIndex(where: { $0.id == message.id }) {
            committedMessages[existingIdx] = message
            reconcileOfflineNotes(against: message)
            return
        }

        let normalizedIncoming = message.rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !message.isOptimisticLocal && message.role == .user && !normalizedIncoming.isEmpty,
           let optimisticIdx = committedMessages.firstIndex(where: { existing in
               existing.isOptimisticLocal
                   && existing.role == .user
                   && existing.rawText.trimmingCharacters(in: .whitespacesAndNewlines) == normalizedIncoming
           })
        {
            committedMessages[optimisticIdx] = message
            reconcileOfflineNotes(against: message)
            return
        }

        committedMessages.append(message)
        reconcileOfflineNotes(against: message)
    }

    func upsertOfflineNote(_ note: OfflineNoteBubble) {
        if let idx = offlineNotes.firstIndex(where: {
            $0.idempotencyKey == note.idempotencyKey || ($0.noteId != nil && $0.noteId == note.noteId)
        }) {
            offlineNotes[idx] = note
        } else {
            offlineNotes.append(note)
        }
    }

    /// Reconciles pending offline-note bubbles once the node wakes and emits a committed user
    /// `session_entry_appended` or `board_posted` message matching the queued note.
    func reconcileOfflineNotes(against message: ChatMessage) {
        guard message.role == .user, !message.isOptimisticLocal else { return }
        let normalized = message.rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return }
        offlineNotes.removeAll { note in
            guard note.state == .waitingForNode || note.state == .delivered else {
                return false
            }
            let noteText = note.rawText.trimmingCharacters(in: .whitespacesAndNewlines)
            guard noteText == normalized else {
                return false
            }
            if note.state == .delivered {
                return true
            }
            return message.tsMs > 0 && message.tsMs >= note.createdAtMs
        }
    }

    /// True when the user can inspect either live streaming trace steps or a committed turn's saved trace.
    var hasInspectableTrace: Bool {
        !streaming.liveTrace.isEmpty || committedMessages.contains(where: { !$0.trace.isEmpty })
    }

    /// Returns the saved execution trace steps associated with a committed message.
    func inspectableTraceSteps(for message: ChatMessage) -> [LiveTraceStep] {
        message.trace
    }

    /// Project Rust `UiModel`'s canonical `TranscriptSnapshotDTO` into committed thread messages,
    /// preserving all user turns, assistant turns, bash tool cards, system notices, and entry timestamps.
    func applyTranscriptSnapshot(
        _ snapshot: TranscriptSnapshotDTO,
        senderLabel: String,
        timestampsByEntryId: [String: UInt64] = [:]
    ) {
        var projected: [ChatMessage] = []
        projected.reserveCapacity(snapshot.items.count)
        var pendingTrace: [LiveTraceStep] = []

        for (idx, item) in snapshot.items.enumerated() {
            switch item {
            case .userMessage(let id, let text, _):
                let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                projected.append(
                    ChatMessage(
                        id: id ?? "user-\(idx)",
                        role: .user,
                        senderLabel: nil,
                        rawText: text,
                        tsMs: id.flatMap { timestampsByEntryId[$0] } ?? 0
                    )
                )

            case .bashBlock(let block):
                let summary: String
                if let out = block.outputSummary, !out.isEmpty {
                    summary = block.command.isEmpty || out == block.command
                        ? out
                        : "$ \(block.command)\n\(out)"
                } else {
                    summary = block.command
                }
                pendingTrace.append(
                    LiveTraceStep(
                        id: block.callId,
                        callId: block.callId,
                        kind: block.isError ? .error : .toolCall,
                        label: "bash",
                        summary: summary,
                        tsMs: timestampsByEntryId[block.callId] ?? 0,
                        isError: block.isError
                    )
                )

            case .assistantTurn(let turn):
                if turn.streaming {
                    if !turn.text.isEmpty {
                        streaming.resetToIdle()
                        streaming.beginTurn(entryId: turn.id)
                        streaming.appendTextDelta(turn.text)
                    }
                    continue
                }
                let trimmed = turn.text.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty || !pendingTrace.isEmpty else { continue }
                let traceForTurn = pendingTrace
                pendingTrace.removeAll()
                projected.append(
                    ChatMessage(
                        id: turn.id ?? "assistant-\(idx)",
                        role: .assistant,
                        senderLabel: senderLabel,
                        rawText: turn.text,
                        tsMs: turn.id.flatMap { timestampsByEntryId[$0] } ?? 0,
                        stepCount: traceForTurn.count,
                        trace: traceForTurn
                    )
                )

            case .systemNotice(let id, _, let source, let body):
                guard !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
                let trimmedSource = source.trimmingCharacters(in: .whitespacesAndNewlines)
                projected.append(
                    ChatMessage(
                        id: id ?? "notice-\(idx)",
                        role: .system,
                        senderLabel: trimmedSource.isEmpty ? "System" : trimmedSource,
                        rawText: body,
                        tsMs: id.flatMap { timestampsByEntryId[$0] } ?? 0
                    )
                )

            case .compaction(let id, let summary, _):
                guard !summary.isEmpty else { continue }
                projected.append(
                    ChatMessage(
                        id: id ?? "compaction-\(idx)",
                        role: .system,
                        senderLabel: "Compaction",
                        rawText: summary,
                        tsMs: id.flatMap { timestampsByEntryId[$0] } ?? 0
                    )
                )

            case .cancelled(let id, let reason):
                projected.append(
                    ChatMessage(
                        id: id ?? "cancelled-\(idx)",
                        role: .system,
                        senderLabel: "Cancelled",
                        rawText: reason ?? "Turn cancelled",
                        tsMs: id.flatMap { timestampsByEntryId[$0] } ?? 0
                    )
                )

            case .turnError(let message):
                projected.append(
                    ChatMessage(
                        id: "error-\(idx)",
                        role: .system,
                        senderLabel: "Error",
                        rawText: message,
                        tsMs: 0
                    )
                )

            case .branchSummary, .modelChange, .imageAttachment, .unknown:
                break
            }
        }

        if !pendingTrace.isEmpty {
            if let lastIdx = projected.indices.last, projected[lastIdx].role == .assistant {
                let existing = projected[lastIdx]
                let mergedTrace = existing.trace + pendingTrace
                projected[lastIdx] = ChatMessage(
                    id: existing.id,
                    role: existing.role,
                    senderLabel: existing.senderLabel,
                    rawText: existing.rawText,
                    tsMs: existing.tsMs,
                    mentions: existing.mentions,
                    stepCount: max(existing.stepCount, mergedTrace.count),
                    trace: mergedTrace,
                    isOptimisticLocal: existing.isOptimisticLocal
                )
            } else {
                projected.append(
                    ChatMessage(
                        id: "trace-\(pendingTrace.first?.id ?? "tail")",
                        role: .assistant,
                        senderLabel: senderLabel,
                        rawText: "",
                        tsMs: pendingTrace.first?.tsMs ?? 0,
                        stepCount: pendingTrace.count,
                        trace: pendingTrace
                    )
                )
            }
            pendingTrace.removeAll()
        }

        if !projected.isEmpty {
            committedMessages = projected
            for msg in projected {
                reconcileOfflineNotes(against: msg)
            }
        }
        hasLoadedHistory = true
    }

    /// Consume coalesced 60fps zero-JSON streaming deltas drained from `UiModelFFIBridge`.
    func applyHotPatches(_ patches: [HotPatchDelta]) {
        for patch in patches {
            switch patch.kind {
            case .assistantText:
                streaming.appendTextDelta(patch.chunk)
            case .assistantThought:
                streaming.appendThoughtDelta(patch.chunk)
            case .bashStdout:
                streaming.appendBashOutput(callId: patch.targetId, channel: "stdout", chunk: patch.chunk)
            case .bashStderr:
                streaming.appendBashOutput(callId: patch.targetId, channel: "stderr", chunk: patch.chunk)
            case .resetDraft:
                streaming.resetToIdle()
            case .iuiPatch:
                // Rendered IUI trees are pulled authoritatively via `DirtySections.iui` (`readIui()`).
                break
            }
        }
    }
}

// MARK: - LRU Multi-Target Thread Store (Max 16 Threads)

/// Manages per-target `ChatThreadState` instances with a strict 16-thread LRU cache and
/// direct `DaemonEvent` routing (`ADR 0024`).
@Observable
@MainActor
final class ChatThreadStore {
    static let maxCachedThreads = 16

    private(set) var threadsByTarget: [ChatTarget: ChatThreadState] = [:]
    private(set) var recentTargets: [ChatTarget] = []
    /// Maps `(nodePeerId, sessionId)` -> `ChatTarget` for fast O(1) live event routing.
    private var targetBySessionKey: [String: ChatTarget] = [:]
    /// Known Chief of Staff session ID per node (discovered via `user_agent.status` / `user_agent.prompt`).
    private var cosSessionIdByNode: [String: String] = [:]

    func thread(for target: ChatTarget) -> ChatThreadState {
        touchLRU(target)
        if let existing = threadsByTarget[target] {
            return existing
        }
        let created = ChatThreadState(target: target)
        threadsByTarget[target] = created
        if let sid = target.sessionId {
            targetBySessionKey[sessionKey(nodePeerId: target.nodePeerId, sessionId: sid)] = target
        }
        evictIfNeeded(protecting: target)
        return created
    }

    func registerChiefOfStaffSession(nodePeerId: String, sessionId: String) {
        guard !nodePeerId.isEmpty, !sessionId.isEmpty else { return }
        cosSessionIdByNode[nodePeerId] = sessionId
        let cosTarget = ChatTarget.chiefOfStaff(nodePeerId: nodePeerId)
        targetBySessionKey[sessionKey(nodePeerId: nodePeerId, sessionId: sessionId)] = cosTarget
    }

    func chiefOfStaffSessionId(for nodePeerId: String) -> String? {
        cosSessionIdByNode[nodePeerId]
    }

    func resetAll() {
        threadsByTarget.removeAll()
        recentTargets.removeAll()
        targetBySessionKey.removeAll()
        cosSessionIdByNode.removeAll()
    }

    // MARK: - Live `DaemonEvent` Routing

    /// Routes an incoming `DaemonEventPayload` from `peerId` directly to its owning
    /// `ChatThreadState` (and isolated `StreamingTurnBuffer`).
    func ingestDaemonEvent(peerId: String, event: DaemonEventPayload, activeTarget: ChatTarget?) {
        switch event {
        case .turnStarted(let sessionId, let turnEntryId):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.beginTurn(entryId: turnEntryId)
            }

        case .turnTextDelta(let sessionId, let delta):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.appendTextDelta(delta)
            }

        case .thoughtDelta(let sessionId, let delta):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.appendThoughtDelta(delta)
            }

        case .toolStarted(let sessionId, let callId, let toolName, let summary):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.recordToolStarted(callId: callId, toolName: toolName, summary: summary)
            }

        case .bashOutputChunk(let sessionId, let callId, let channel, let chunk):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.appendBashOutput(callId: callId, channel: channel, chunk: chunk)
            }

        case .toolCompleted(let sessionId, let callId, let toolName, let isError, let summary):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.recordToolCompleted(
                    callId: callId,
                    toolName: toolName,
                    isError: isError,
                    summary: summary
                )
            }

        case .turnCompleted(let sessionId, let entryId):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                let label: String? = {
                    if case .agentSession(_, _, let name, _) = thread.target {
                        return name
                    }
                    return "Chief of Staff"
                }()
                if let committed = thread.streaming.finishTurn(entryId: entryId, senderLabel: label) {
                    thread.appendCommittedMessage(committed)
                }
            }

        case .turnError(let sessionId, let message):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.failTurn(message: message)
                thread.threadError = message
            }

        case .sessionStateChanged(let sessionId, let state):
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                thread.streaming.applySessionState(state)
            }

        case .sessionEntryAppended(let sessionId, let entryId, let role, let text, let tsMs, let source):
            guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
            if let thread = resolveSessionThread(peerId: peerId, sessionId: sessionId, activeTarget: activeTarget) {
                let normalizedRole = role.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let mappedRole: ChatMessageRole
                switch normalizedRole {
                case "user":
                    mappedRole = .user
                case "system", "system_notice", "compaction", "branch_summary", "cancelled", "error":
                    mappedRole = .system
                default:
                    mappedRole = .assistant
                }
                let sender: String? = {
                    switch mappedRole {
                    case .user:
                        return nil
                    case .system:
                        if let trimmedSource = source?.trimmingCharacters(in: .whitespacesAndNewlines),
                           !trimmedSource.isEmpty
                        {
                            return trimmedSource
                        }
                        switch normalizedRole {
                        case "compaction": return "Compaction"
                        case "cancelled": return "Cancelled"
                        case "error": return "Error"
                        default: return "System"
                        }
                    case .assistant, .board:
                        if case .agentSession(_, _, let name, _) = thread.target { return name }
                        return "Chief of Staff"
                    }
                }()
                let message = ChatMessage(
                    id: entryId,
                    role: mappedRole,
                    senderLabel: sender,
                    rawText: text,
                    tsMs: tsMs
                )
                thread.appendCommittedMessage(message)
            }

        case .boardPosted(let swarmId, let seq, let from, let body, let mentions, let tsMs):
            let boardTarget = findOrCreateBoardTarget(nodePeerId: peerId, swarmId: swarmId)
            let thread = thread(for: boardTarget)
            let isOwner = from.lowercased() == "owner" || from.lowercased() == "user"
            let message = ChatMessage(
                id: "board-\(swarmId)-\(seq)",
                role: isOwner ? .user : .board,
                senderLabel: isOwner ? nil : from,
                rawText: body,
                tsMs: tsMs,
                mentions: mentions
            )
            thread.appendCommittedMessage(message)

        case .memberStateChanged, .snapshotCatchUp, .unknown:
            break
        }
    }

    // MARK: - Private Routing & LRU Helpers

    private func sessionKey(nodePeerId: String, sessionId: String) -> String {
        "\(nodePeerId)::\(sessionId)"
    }

    private func resolveSessionThread(
        peerId: String,
        sessionId: String,
        activeTarget: ChatTarget?
    ) -> ChatThreadState? {
        guard !sessionId.isEmpty else { return nil }
        let key = sessionKey(nodePeerId: peerId, sessionId: sessionId)
        if let mapped = targetBySessionKey[key] {
            return thread(for: mapped)
        }
        if cosSessionIdByNode[peerId] == sessionId {
            return thread(for: .chiefOfStaff(nodePeerId: peerId))
        }
        if let activeTarget, activeTarget.nodePeerId == peerId {
            switch activeTarget {
            case .chiefOfStaff:
                if cosSessionIdByNode[peerId] == nil {
                    registerChiefOfStaffSession(nodePeerId: peerId, sessionId: sessionId)
                    return thread(for: activeTarget)
                }
            case .agentSession(_, _, _, let sid) where sid == sessionId:
                targetBySessionKey[key] = activeTarget
                return thread(for: activeTarget)
            default:
                break
            }
        }
        return nil
    }

    private func findOrCreateBoardTarget(nodePeerId: String, swarmId: String) -> ChatTarget {
        if let existing = threadsByTarget.keys.first(where: {
            if case .swarmBoard(let p, let s, _) = $0 {
                return p == nodePeerId && s == swarmId
            }
            return false
        }) {
            return existing
        }
        return .swarmBoard(nodePeerId: nodePeerId, swarmId: swarmId, label: swarmId)
    }

    private func touchLRU(_ target: ChatTarget) {
        if let idx = recentTargets.firstIndex(of: target) {
            recentTargets.remove(at: idx)
        }
        recentTargets.insert(target, at: 0)
    }

    private func evictIfNeeded(protecting active: ChatTarget) {
        while threadsByTarget.count > Self.maxCachedThreads {
            guard let victim = recentTargets.last(where: { $0 != active }) else {
                break
            }
            recentTargets.removeAll { $0 == victim }
            threadsByTarget.removeValue(forKey: victim)
            if let sid = victim.sessionId {
                targetBySessionKey.removeValue(forKey: sessionKey(nodePeerId: victim.nodePeerId, sessionId: sid))
            }
        }
    }
}
#endif
