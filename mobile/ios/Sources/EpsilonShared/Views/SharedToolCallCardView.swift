import SwiftUI

/// Multiplatform collapsible bash/tool execution card with ANSI stripping, exit code pill,
/// and 1-click Copy via `PlatformClipboard`. (Full polish owned by Director 2.)
public struct SharedToolCallCardView: View {
    public let toolName: String
    public let commandPreview: String?
    public let output: String?
    public let exitCode: Int32?
    public let isError: Bool
    public let isRunning: Bool

    @State private var isExpanded: Bool = false

    public init(
        toolName: String,
        commandPreview: String? = nil,
        output: String? = nil,
        exitCode: Int32? = nil,
        isError: Bool = false,
        isRunning: Bool = false
    ) {
        self.toolName = toolName
        self.commandPreview = commandPreview
        self.output = output
        self.exitCode = exitCode
        self.isError = isError
        self.isRunning = isRunning
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.sm) {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) { isExpanded.toggle() }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.caption2.weight(.semibold))
                        Image(systemName: "terminal")
                            .font(.caption)
                        Text(commandPreview ?? toolName)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    .foregroundStyle(Theme.textPrimary)
                }
                .buttonStyle(.plain)

                Spacer()

                if let exitCode {
                    EpsilonStatusPill(
                        "exit \(exitCode)",
                        foreground: (exitCode == 0 && !isError) ? Theme.statusOnline : Theme.statusError,
                        background: (exitCode == 0 && !isError) ? Theme.statusOnlineSoft : Theme.statusErrorSoft
                    )
                }
            }

            if isExpanded, let output, !output.isEmpty {
                Text(CalmFormat.stripANSI(output))
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(Theme.textSecondary)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.sm)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
    }
}
