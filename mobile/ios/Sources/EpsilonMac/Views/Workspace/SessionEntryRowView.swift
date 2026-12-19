import EpsilonShared
import SwiftUI

// MARK: - Timeline Pre-Processing

struct ChatTimelineItem: Identifiable, Hashable {
    enum Payload: Hashable {
        case userMessage(SessionEntry)
        case assistantTurn(SessionEntry)
        case orphanToolResult(SessionEntry)
        case systemNotice(SessionEntry)
        case compaction(SessionEntry)
        case cancelled(SessionEntry)
        case unknown(SessionEntry)
    }

    let id: String
    let payload: Payload
}

struct ChatTimelineSnapshot {
    let items: [ChatTimelineItem]
    let toolResultsByCallId: [String: SessionEntry]
    let unpairedLiveBashKeys: [String]
    let latestAssistantTurnId: String?

    static func build(
        entries: [SessionEntry],
        liveBashOutputs: [String: String]
    ) -> ChatTimelineSnapshot {
        var resultsByCallId: [String: SessionEntry] = [:]
        var pairedCallIds = Set<String>()
        var latestAssistantTurnId: String?

        for entry in entries {
            if entry.kind.type == "tool_result",
               let callId = entry.kind.callId?.trimmingCharacters(in: .whitespacesAndNewlines),
               !callId.isEmpty {
                resultsByCallId[callId] = entry
            } else if entry.kind.type == "assistant_turn" {
                latestAssistantTurnId = entry.id
                if let parts = entry.kind.parts {
                    for part in parts where part.kind.lowercased() == "tool_call" {
                        if let callId = part.id?.trimmingCharacters(in: .whitespacesAndNewlines),
                           !callId.isEmpty {
                            pairedCallIds.insert(callId)
                        }
                    }
                }
            }
        }

        var items: [ChatTimelineItem] = []
        items.reserveCapacity(entries.count)

        for entry in entries {
            switch entry.kind.type {
            case "tool_result":
                if let callId = entry.kind.callId?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !callId.isEmpty,
                   pairedCallIds.contains(callId) {
                    continue
                }
                items.append(ChatTimelineItem(id: entry.id, payload: .orphanToolResult(entry)))

            case "user_message":
                items.append(ChatTimelineItem(id: entry.id, payload: .userMessage(entry)))

            case "assistant_turn":
                items.append(ChatTimelineItem(id: entry.id, payload: .assistantTurn(entry)))

            case "system_notice":
                items.append(ChatTimelineItem(id: entry.id, payload: .systemNotice(entry)))

            case "compaction":
                items.append(ChatTimelineItem(id: entry.id, payload: .compaction(entry)))

            case "cancelled":
                items.append(ChatTimelineItem(id: entry.id, payload: .cancelled(entry)))

            default:
                items.append(ChatTimelineItem(id: entry.id, payload: .unknown(entry)))
            }
        }

        let handledCallIds = pairedCallIds.union(resultsByCallId.keys)
        let unpairedLiveKeys = liveBashOutputs.keys
            .filter { !handledCallIds.contains($0) }
            .sorted()

        return ChatTimelineSnapshot(
            items: items,
            toolResultsByCallId: resultsByCallId,
            unpairedLiveBashKeys: unpairedLiveKeys,
            latestAssistantTurnId: latestAssistantTurnId
        )
    }
}

// MARK: - Entry Row Renderer

struct SessionEntryRowView: View {
    let item: ChatTimelineItem
    let toolResultsByCallId: [String: SessionEntry]
    let liveBashOutputs: [String: String]
    let isSessionStreaming: Bool
    let isLatestAssistantTurn: Bool
    let assistantLabel: String
    var iuiBlocks: [IuiBlockViewDTO] = []
    var iuiCallbacks: IuiInteractionCallbacks = .noop

    var body: some View {
        switch item.payload {
        case .userMessage(let entry):
            UserMessageRowView(entry: entry)
        case .assistantTurn(let entry):
            AssistantTurnRowView(
                entry: entry,
                toolResultsByCallId: toolResultsByCallId,
                liveBashOutputs: liveBashOutputs,
                isSessionStreaming: isSessionStreaming,
                isLatestAssistantTurn: isLatestAssistantTurn,
                assistantLabel: assistantLabel,
                iuiBlocks: iuiBlocks,
                iuiCallbacks: iuiCallbacks
            )
        case .orphanToolResult(let entry):
            OrphanToolResultRowView(entry: entry)
        case .systemNotice(let entry):
            SystemNoticeRowView(entry: entry)
        case .compaction(let entry):
            CompactionRowView(entry: entry)
        case .cancelled(let entry):
            CancelledRowView(entry: entry)
        case .unknown(let entry):
            UnknownEntryRowView(entry: entry)
        }
    }
}

// MARK: - User Message

private struct UserMessageRowView: View {
    let entry: SessionEntry

    private var modePill: (label: String, fg: Color, bg: Color)? {
        guard let raw = entry.kind.mode?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty else {
            return nil
        }
        switch raw {
        case "steer":
            return ("steer", Theme.statusWarn, Theme.statusWarnSoft)
        case "follow_up", "followup":
            return ("follow-up", Theme.accent, Theme.accentSoft)
        default:
            return (raw, Theme.textSecondary, Theme.bgSubtle)
        }
    }

    var body: some View {
        HStack {
            Spacer(minLength: 48)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs + 2) {
                HStack(spacing: Theme.Spacing.sm) {
                    Text("You")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)

                    if let pill = modePill {
                        EpsilonStatusPill(pill.label, foreground: pill.fg, background: pill.bg)
                    }

                    Spacer(minLength: Theme.Spacing.sm)

                    if entry.tsMs > 0 {
                        Text(CalmFormat.relativeTime(fromMs: entry.tsMs))
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                    }
                }

                CalmFormat.markdownText(entry.kind.text ?? "")
                    .font(.body)
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: 680, alignment: .leading)
            .epsilonCard(
                fill: Theme.bgElevated,
                borderColor: Theme.accent.opacity(0.28)
            )
        }
    }
}

// MARK: - Assistant Turn

private struct AssistantTurnRowView: View {
    let entry: SessionEntry
    let toolResultsByCallId: [String: SessionEntry]
    let liveBashOutputs: [String: String]
    let isSessionStreaming: Bool
    let isLatestAssistantTurn: Bool
    let assistantLabel: String
    let iuiBlocks: [IuiBlockViewDTO]
    let iuiCallbacks: IuiInteractionCallbacks

    private var indexedParts: [(offset: Int, element: AssistantPart)] {
        Array((entry.kind.parts ?? []).enumerated())
    }

    private var hasParts: Bool {
        !indexedParts.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: 6) {
                Image(systemName: "sparkles")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.accent)
                Text(assistantLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                Spacer()
                if entry.tsMs > 0 {
                    Text(CalmFormat.relativeTime(fromMs: entry.tsMs))
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                }
            }

            if hasParts {
                ForEach(indexedParts, id: \.offset) { _, part in
                    renderPart(part)
                }
            } else if let text = entry.kind.text, !text.isEmpty {
                let prose = iuiBlocks.isEmpty ? text : IuiProseDeduplicator.stripIuiFences(from: text)
                if !prose.isEmpty {
                    CalmFormat.markdownText(prose)
                        .font(.body)
                        .foregroundStyle(Theme.textPrimary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if !iuiBlocks.isEmpty {
                ForEach(iuiBlocks) { block in
                    EpsilonIuiView(block: block, callbacks: iuiCallbacks)
                }
            }

            if let usage = entry.kind.usage, let total = usage.totalTokens, total > 0 {
                HStack(spacing: Theme.Spacing.sm) {
                    Text("\(Self.formatTokens(total)) tokens")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(Theme.textMuted)
                    if let prompt = usage.promptTokens, let output = usage.outputTokens {
                        Text("(\(Self.formatTokens(prompt)) in · \(Self.formatTokens(output)) out)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(Theme.textMuted.opacity(0.85))
                    }
                    Spacer()
                }
                .padding(.top, 2)
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonCard(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
    }

    @ViewBuilder
    private func renderPart(_ part: AssistantPart) -> some View {
        let lowerKind = part.kind.lowercased()
        if lowerKind == "thought" || lowerKind == "thinking" {
            if let text = part.text?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty {
                ThoughtDisclosureBlock(text: text, isLive: false)
            }
        } else if lowerKind == "text" {
            if let text = part.text, !text.isEmpty {
                let prose = iuiBlocks.isEmpty ? text : IuiProseDeduplicator.stripIuiFences(from: text)
                if !prose.isEmpty {
                    CalmFormat.markdownText(prose)
                        .font(.body)
                        .foregroundStyle(Theme.textPrimary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } else if lowerKind == "tool_call" {
            let trimmedId = part.id?.trimmingCharacters(in: .whitespacesAndNewlines)
            let callId: String? = (trimmedId?.isEmpty == false) ? trimmedId : nil
            let pairedResult = callId.flatMap { toolResultsByCallId[$0] }
            let liveOutput = callId.flatMap { liveBashOutputs[$0] }
            let hasLiveOutput = callId.map { liveBashOutputs[$0] != nil } ?? false
            let toolName = part.tool ?? part.name ?? "tool"
            let preview = part.arguments?["command"]?.stringValue
                ?? part.arguments?["path"]?.stringValue
            let output = pairedResult?.kind.output ?? liveOutput
            let exitCode = pairedResult?.kind.exitCode
            let isError = pairedResult?.kind.isError ?? false
            let isRunning = isSessionStreaming
                && pairedResult == nil
                && (hasLiveOutput || (isLatestAssistantTurn && callId != nil))

            SharedToolCallCardView(
                toolName: toolName,
                commandPreview: preview,
                output: output,
                exitCode: exitCode,
                isError: isError,
                isRunning: isRunning
            )
        } else if let text = part.text, !text.isEmpty {
            CalmFormat.markdownText(text)
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private static func formatTokens(_ count: UInt64) -> String {
        if count >= 1_000_000 {
            return String(format: "%.1fM", Double(count) / 1_000_000.0)
        }
        if count >= 1_000 {
            return String(format: "%.1fk", Double(count) / 1_000.0)
        }
        return "\(count)"
    }
}

// MARK: - Collapsible Thought Block

struct ThoughtDisclosureBlock: View {
    let text: String
    let isLive: Bool

    @State private var isExpanded: Bool = false

    private var wordCount: Int {
        text.split { $0.isWhitespace || $0.isNewline }.count
    }

    private var firstLinePreview: String {
        let first = text
            .split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: true)
            .first
            .map(String.init) ?? ""
        return first
            .replacingOccurrences(of: "**", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    isExpanded.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 10)

                    if isLive {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "brain")
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                    }

                    Text(isLive ? "Thinking" : "Thought")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)

                    Text("· \(wordCount) \(wordCount == 1 ? "word" : "words")")
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)

                    if !isExpanded && !firstLinePreview.isEmpty {
                        Text("— \(firstLinePreview)")
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }

                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                HairlineDivider(color: Theme.borderSubtle)
                    .padding(.vertical, 2)
                CalmFormat.markdownText(text)
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, Theme.Spacing.sm + 2)
        .padding(.vertical, Theme.Spacing.sm)
        .epsilonSurface(
            fill: Theme.bgSubtle,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
    }
}

// MARK: - Orphan Tool Result

private struct OrphanToolResultRowView: View {
    let entry: SessionEntry

    var body: some View {
        SharedToolCallCardView(
            toolName: entry.kind.tool ?? "tool",
            commandPreview: entry.kind.callId,
            output: entry.kind.output,
            exitCode: entry.kind.exitCode,
            isError: entry.kind.isError ?? false,
            isRunning: false
        )
    }
}

// MARK: - System Notice

private struct SystemNoticeRowView: View {
    let entry: SessionEntry

    private var badgeText: String {
        if let source = entry.kind.source, !source.isEmpty { return source }
        if let kind = entry.kind.kind, !kind.isEmpty { return kind }
        return "System"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs + 2) {
            HStack(spacing: Theme.Spacing.sm) {
                EpsilonStatusPill(
                    badgeText,
                    foreground: Theme.textSecondary,
                    background: Theme.bgElevated,
                    symbol: "info.circle"
                )
                Spacer()
                if entry.tsMs > 0 {
                    Text(CalmFormat.relativeTime(fromMs: entry.tsMs))
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                }
            }

            let content = entry.kind.body ?? entry.kind.text ?? ""
            if !content.isEmpty {
                CalmFormat.markdownText(content)
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row, borderColor: Theme.borderSubtle)
    }
}

// MARK: - Compaction

private struct CompactionRowView: View {
    let entry: SessionEntry
    @State private var isExpanded: Bool = false

    private var summaryText: String? {
        guard let summary = entry.kind.summary?.trimmingCharacters(in: .whitespacesAndNewlines),
              !summary.isEmpty else {
            return nil
        }
        return summary
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.sm) {
                HairlineDivider(color: Theme.borderSubtle)
                Button {
                    if summaryText != nil {
                        withAnimation(.easeInOut(duration: 0.16)) {
                            isExpanded.toggle()
                        }
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.caption2)
                        Text("Context compacted")
                            .font(.caption2.weight(.medium))
                        if summaryText != nil {
                            Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                .font(.caption2.weight(.semibold))
                        }
                    }
                    .foregroundStyle(Theme.textMuted)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                }
                .buttonStyle(.plain)
                HairlineDivider(color: Theme.borderSubtle)
            }

            if isExpanded, let summaryText {
                CalmFormat.markdownText(summaryText)
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
                    .textSelection(.enabled)
                    .padding(Theme.Spacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
            }
        }
        .padding(.vertical, Theme.Spacing.xs)
    }
}

// MARK: - Cancelled

private struct CancelledRowView: View {
    let entry: SessionEntry

    var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            EpsilonStatusPill(
                entry.kind.reason ?? "Turn cancelled",
                foreground: Theme.statusWarn,
                background: Theme.statusWarnSoft,
                symbol: "hand.raised.fill"
            )
            if entry.tsMs > 0 {
                Text(CalmFormat.relativeTime(fromMs: entry.tsMs))
                    .font(.caption2)
                    .foregroundStyle(Theme.textMuted)
            }
            Spacer()
        }
        .padding(.vertical, Theme.Spacing.xs)
    }
}

// MARK: - Unknown Entry Fallback

private struct UnknownEntryRowView: View {
    let entry: SessionEntry

    private var previewText: String {
        entry.kind.text ?? entry.kind.body ?? entry.kind.summary ?? ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.sm) {
                Text(entry.kind.type)
                    .font(.system(.caption2, design: .monospaced).weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Theme.bgElevated)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.badge, style: .continuous))
                Spacer()
                if entry.tsMs > 0 {
                    Text(CalmFormat.relativeTime(fromMs: entry.tsMs))
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                }
            }

            if !previewText.isEmpty {
                Text(previewText)
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
    }
}

// MARK: - Live Streaming Draft

struct LiveStreamingDraftView: View {
    let assistantLabel: String
    let thoughtText: String
    let assistantText: String
    let unpairedLiveBashKeys: [String]
    let liveBashOutputs: [String: String]
    let isStreaming: Bool
    var streamingIuiBlocks: [IuiBlockViewDTO] = []
    var iuiCallbacks: IuiInteractionCallbacks = .noop

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: 6) {
                if isStreaming {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Image(systemName: "sparkles")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                }
                Text(assistantLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                if isStreaming {
                    EpsilonStatusPill(
                        "streaming",
                        foreground: Theme.accent,
                        background: Theme.accentSoft
                    )
                }
                Spacer()
            }

            if !thoughtText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                ThoughtDisclosureBlock(text: thoughtText, isLive: isStreaming)
            }

            let prose = streamingIuiBlocks.isEmpty
                ? assistantText
                : IuiProseDeduplicator.stripIuiFences(from: assistantText)

            if !prose.isEmpty {
                CalmFormat.markdownText(prose)
                    .font(.body)
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            } else if isStreaming && thoughtText.isEmpty && unpairedLiveBashKeys.isEmpty && streamingIuiBlocks.isEmpty {
                Text("Thinking…")
                    .font(.callout)
                    .foregroundStyle(Theme.textMuted)
            }

            if !streamingIuiBlocks.isEmpty {
                ForEach(streamingIuiBlocks) { block in
                    EpsilonIuiView(block: block, callbacks: iuiCallbacks)
                }
            }

            ForEach(unpairedLiveBashKeys, id: \.self) { key in
                SharedToolCallCardView(
                    toolName: "bash",
                    commandPreview: key,
                    output: liveBashOutputs[key],
                    isRunning: isStreaming
                )
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonCard(
            fill: Theme.bgSurface,
            borderColor: isStreaming ? Theme.accent.opacity(0.35) : Theme.borderSubtle
        )
    }
}
