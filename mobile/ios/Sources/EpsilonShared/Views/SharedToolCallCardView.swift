import SwiftUI

/// Multiplatform collapsible bash/tool execution card with ANSI stripping, semantic exit-code pill,
/// live running indicator, and 1-click Copy via `PlatformClipboard`.
public struct SharedToolCallCardView: View {
    public let toolName: String
    public let commandPreview: String?
    public let output: String?
    public let exitCode: Int32?
    public let isError: Bool
    public let isRunning: Bool

    @State private var isExpanded: Bool
    @State private var didCopyOutput: Bool = false
    @State private var didCopyCommand: Bool = false
    @State private var outputCopyTask: Task<Void, Never>?
    @State private var commandCopyTask: Task<Void, Never>?

    public init(
        toolName: String,
        commandPreview: String? = nil,
        output: String? = nil,
        exitCode: Int32? = nil,
        isError: Bool = false,
        isRunning: Bool = false,
        initiallyExpanded: Bool = false
    ) {
        self.toolName = toolName
        self.commandPreview = commandPreview
        self.output = output
        self.exitCode = exitCode
        self.isError = isError
        self.isRunning = isRunning
        self._isExpanded = State(initialValue: initiallyExpanded)
    }

    private var toolIconName: String {
        let lower = toolName.lowercased()
        if lower == "bash" || lower == "shell" || lower.contains("bash") || lower.contains("shell") {
            return "terminal"
        }
        if lower == "view_image" || lower.contains("image") {
            return "photo"
        }
        return "wrench.and.screwdriver"
    }

    private var trimmedCommand: String? {
        guard let raw = commandPreview?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    private var singleLinePreview: String {
        guard let cmd = trimmedCommand else { return toolName }
        let flattened = cmd
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\t", with: " ")
        return flattened.isEmpty ? toolName : flattened
    }

    private var showsFullCommandBlock: Bool {
        guard let cmd = trimmedCommand else { return false }
        return cmd.contains("\n") || cmd.count > 60
    }

    private var strippedOutput: String {
        guard let output, !output.isEmpty else { return "" }
        return CalmFormat.stripANSI(output)
    }

    private var copyPayload: String {
        if !strippedOutput.isEmpty {
            return strippedOutput
        }
        return trimmedCommand ?? toolName
    }

    private var hasFailureStatus: Bool {
        if isError { return true }
        if let exitCode, exitCode != 0 { return true }
        return false
    }

    private var cardBorderColor: Color {
        if hasFailureStatus {
            return Theme.statusError.opacity(0.35)
        }
        if isRunning {
            return Theme.accent.opacity(0.32)
        }
        return Theme.borderSubtle
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerBar

            if isExpanded {
                HairlineDivider(color: Theme.borderSubtle)
                    .padding(.vertical, Theme.Spacing.sm)
                expandedBody
            }
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .epsilonSurface(
            fill: Theme.bgSubtle,
            cornerRadius: Theme.Radius.row,
            borderColor: cardBorderColor
        )
        .onDisappear {
            outputCopyTask?.cancel()
            commandCopyTask?.cancel()
        }
    }

    private var headerBar: some View {
        HStack(spacing: Theme.Spacing.sm) {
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

                    Image(systemName: toolIconName)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(hasFailureStatus ? Theme.statusError : Theme.textSecondary)

                    Text(singleLinePreview)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            HStack(spacing: 6) {
                if isRunning {
                    ProgressView()
                        .controlSize(.small)
                    EpsilonStatusPill(
                        "running",
                        foreground: Theme.accent,
                        background: Theme.accentSoft
                    )
                } else if let exitCode {
                    let isSuccess = exitCode == 0 && !isError
                    EpsilonStatusPill(
                        "exit \(exitCode)",
                        foreground: isSuccess ? Theme.statusOnline : Theme.statusError,
                        background: isSuccess ? Theme.statusOnlineSoft : Theme.statusErrorSoft
                    )
                } else if isError {
                    EpsilonStatusPill(
                        "error",
                        foreground: Theme.statusError,
                        background: Theme.statusErrorSoft
                    )
                }

                copyButton(
                    copied: didCopyOutput,
                    label: "Copy"
                ) {
                    PlatformClipboard.copy(copyPayload)
                    triggerOutputCopyFeedback()
                }
            }
        }
    }

    @ViewBuilder
    private var expandedBody: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if showsFullCommandBlock, let fullCommand = trimmedCommand {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    HStack {
                        Text("Command")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(Theme.textMuted)
                        Spacer()
                        copyButton(
                            copied: didCopyCommand,
                            label: "Copy command"
                        ) {
                            PlatformClipboard.copy(fullCommand)
                            triggerCommandCopyFeedback()
                        }
                    }

                    ScrollView(.horizontal, showsIndicators: true) {
                        Text(fullCommand)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(Theme.Spacing.sm)
                    }
                    .epsilonSurface(
                        fill: Theme.bgCanvas,
                        cornerRadius: Theme.Radius.badge,
                        borderColor: Theme.borderSubtle
                    )
                }
            }

            if !strippedOutput.isEmpty {
                outputContainer(strippedOutput)
            } else if isRunning {
                HStack(spacing: 6) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Running command…")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }
                .padding(.vertical, Theme.Spacing.xs)
            } else {
                Text("No output")
                    .font(.caption)
                    .italic()
                    .foregroundStyle(Theme.textMuted)
                    .padding(.vertical, 2)
            }
        }
    }

    private func outputContainer(_ text: String) -> some View {
        ViewThatFits(in: .vertical) {
            ScrollView(.horizontal, showsIndicators: true) {
                outputText(text)
            }

            ScrollView([.vertical, .horizontal], showsIndicators: true) {
                outputText(text)
            }
            .frame(height: 280)
        }
        .frame(maxHeight: 280)
        .epsilonSurface(
            fill: Theme.bgCanvas,
            cornerRadius: Theme.Radius.badge,
            borderColor: Theme.borderSubtle
        )
    }

    private func outputText(_ text: String) -> some View {
        Text(text)
            .font(.system(.caption2, design: .monospaced))
            .foregroundStyle(Theme.textSecondary)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.sm)
    }

    private func copyButton(
        copied: Bool,
        label: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.caption2.weight(.semibold))
                Text(copied ? "Copied" : label)
                    .font(.caption2.weight(.medium))
            }
            .foregroundStyle(copied ? Theme.statusOnline : Theme.textSecondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(copied ? Theme.statusOnlineSoft : Theme.bgElevated)
            .modifier(
                HairlineCapsuleBorder(
                    color: copied ? Theme.statusOnline.opacity(0.35) : Theme.borderSubtle
                )
            )
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(copied ? "Copied" : label)
    }

    private func triggerOutputCopyFeedback() {
        outputCopyTask?.cancel()
        didCopyOutput = true
        outputCopyTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled else { return }
            didCopyOutput = false
        }
    }

    private func triggerCommandCopyFeedback() {
        commandCopyTask?.cancel()
        didCopyCommand = true
        commandCopyTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled else { return }
            didCopyCommand = false
        }
    }
}
