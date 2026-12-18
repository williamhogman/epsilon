import SwiftUI

/// Multiplatform semantic status badge pill shared across macOS and iOS.
public struct EpsilonStatusPill: View {
    public let text: String
    public let foreground: Color
    public let background: Color
    public let symbol: String?

    public init(
        _ text: String,
        foreground: Color = Theme.textSecondary,
        background: Color = Theme.bgSubtle,
        symbol: String? = nil
    ) {
        self.text = text
        self.foreground = foreground
        self.background = background
        self.symbol = symbol
    }

    public var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.caption2.weight(.semibold))
            }
            Text(text)
                .font(.caption2.weight(.semibold))
                .lineLimit(1)
        }
        .foregroundStyle(foreground)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(background)
        .clipShape(Capsule())
    }
}

/// Multiplatform Depth pill (`D0` / `D1` / `D2`) for hierarchical agent trees.
public struct AgentDepthPill: View {
    public let depth: Int

    public init(depth: Int) {
        self.depth = depth
    }

    public var body: some View {
        EpsilonStatusPill(
            "D\(depth)",
            foreground: depth == 0 ? Theme.accent : Theme.textSecondary,
            background: depth == 0 ? Theme.accentSoft : Theme.bgSubtle
        )
    }
}

/// Non-impersonating `delegated_by` provenance badge (`[D83]`).
public struct DelegatedProvenancePill: View {
    public let delegatedBy: String

    public init(delegatedBy: String) {
        self.delegatedBy = delegatedBy
    }

    public var body: some View {
        EpsilonStatusPill(
            "delegated by \(delegatedBy)",
            foreground: Theme.accent,
            background: Theme.accentSoft,
            symbol: "person.badge.shield.checkmark"
        )
    }
}
