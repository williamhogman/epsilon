import Foundation
import SwiftUI

/// Multiplatform Swarm Board message card (`#seq`, `@mention` pills & inline highlighting,
/// `URGENT`, `Resolved`, and non-impersonating `delegated_by` provenance badge).
public struct SharedBoardMessageRow: View {
    private static let mentionRegex: NSRegularExpression? = try? NSRegularExpression(
        pattern: "(?<![A-Za-z0-9_.-])@[A-Za-z0-9_-]+"
    )

    public let message: BoardMessage

    public init(message: BoardMessage) {
        self.message = message
    }

    private var isUrgent: Bool {
        message.urgent == true
    }

    private var isResolved: Bool {
        message.isResolved == true
    }

    private var normalizedMentions: [String] {
        var seen = Set<String>()
        var result: [String] = []
        for raw in message.mentions {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let handle = trimmed.hasPrefix("@") ? String(trimmed.dropFirst()) : trimmed
            guard !handle.isEmpty else { continue }
            let key = handle.lowercased()
            if seen.insert(key).inserted {
                result.append(handle)
            }
        }
        return result
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            headerRow

            if !normalizedMentions.isEmpty {
                mentionsStrip
            }

            Text(Self.attributedBody(for: message.body))
                .font(.body)
                .foregroundStyle(Theme.textPrimary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.leading, isUrgent ? Theme.Spacing.md + 3 : Theme.Spacing.md)
        .padding(.trailing, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .leading) {
            if isUrgent {
                Rectangle()
                    .fill(Theme.statusError)
                    .frame(width: 3)
            }
        }
        .epsilonCard(
            fill: Theme.bgSurface,
            borderColor: isUrgent ? Theme.statusError.opacity(0.45) : Theme.borderSubtle
        )
    }

    private var headerRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.sm) {
            Text("#\(message.seq)")
                .font(.system(.caption2, design: .monospaced).weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Theme.bgSubtle)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.badge, style: .continuous))

            Text("@\(message.from)")
                .font(.callout.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)

            if let delegatedBy = message.delegatedBy?.trimmingCharacters(in: .whitespacesAndNewlines),
               !delegatedBy.isEmpty {
                DelegatedProvenancePill(delegatedBy: delegatedBy)
            }

            if isUrgent {
                EpsilonStatusPill(
                    "URGENT",
                    foreground: Theme.statusError,
                    background: Theme.statusErrorSoft,
                    symbol: "exclamationmark.triangle.fill"
                )
            }

            if isResolved {
                EpsilonStatusPill(
                    "Resolved",
                    foreground: Theme.statusOnline,
                    background: Theme.statusOnlineSoft,
                    symbol: "checkmark.circle.fill"
                )
            }

            Spacer(minLength: Theme.Spacing.sm)

            Text(CalmFormat.relativeTime(fromMs: message.tsMs))
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
                .lineLimit(1)
        }
    }

    private var mentionsStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(normalizedMentions, id: \.self) { handle in
                    Text("@\(handle)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Theme.accentSoft)
                        .clipShape(Capsule())
                }
            }
        }
    }

    /// Parses inline markdown while preserving whitespace, then highlights `@mention` tokens.
    public static func attributedBody(for source: String) -> AttributedString {
        var attributed: AttributedString
        if let parsed = try? AttributedString(
            markdown: source,
            options: AttributedString.MarkdownParsingOptions(
                interpretedSyntax: .inlineOnlyPreservingWhitespace
            )
        ) {
            attributed = parsed
        } else {
            attributed = AttributedString(source)
        }

        let plain = String(attributed.characters)
        guard plain.contains("@"),
              let regex = mentionRegex else {
            return attributed
        }

        let fullRange = NSRange(plain.startIndex..., in: plain)
        let matches = regex.matches(in: plain, options: [], range: fullRange)
        for match in matches {
            guard let stringRange = Range(match.range, in: plain),
                  let lower = AttributedString.Index(stringRange.lowerBound, within: attributed),
                  let upper = AttributedString.Index(stringRange.upperBound, within: attributed) else {
                continue
            }
            let attrRange = lower..<upper
            attributed[attrRange].foregroundColor = Theme.accent
            attributed[attrRange].backgroundColor = Theme.accentSoft
            attributed[attrRange].font = .body.weight(.semibold)
        }

        return attributed
    }
}
