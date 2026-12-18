import SwiftUI
import UIKit

/// `[D72]` Minimalist Light & Dark Design Token System synced with
/// `crates/epsilon-web/assets/styles/tokens.css`.
///
/// Automatically tracks the iOS system appearance (Warm Paper Light / Deep Obsidian Dark).
enum Theme {
    // MARK: - Surfaces

    static let bgCanvas = dynamicColor(lightHex: 0xFAF9F7, darkHex: 0x0E0F12)
    static let bgSurface = dynamicColor(lightHex: 0xFFFFFF, darkHex: 0x15171C)
    static let bgElevated = dynamicColor(lightHex: 0xFFFFFF, darkHex: 0x1C1F26)
    static let bgSubtle = dynamicColor(lightHex: 0xF3F1EC, darkHex: 0x181B22)

    // MARK: - Hairlines & Borders

    static let borderSubtle = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.08,
        darkHex: 0xFFFFFF, darkAlpha: 0.075
    )
    static let borderDefault = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.13,
        darkHex: 0xFFFFFF, darkAlpha: 0.12
    )

    // MARK: - Typography

    static let textPrimary = dynamicColor(lightHex: 0x1C1917, darkHex: 0xECEEF2)
    static let textSecondary = dynamicColor(lightHex: 0x57534E, darkHex: 0xA1A7B3)
    static let textMuted = dynamicColor(lightHex: 0x8A847D, darkHex: 0x6E7482)

    // MARK: - Accent

    static let accent = dynamicColor(lightHex: 0x3B5BDB, darkHex: 0x6C9CFF)
    static let accentSolid = dynamicColor(lightHex: 0x3B5BDB, darkHex: 0x4E7DF2)
    static let accentText = dynamicColor(lightHex: 0xFFFFFF, darkHex: 0x0B1220)
    static let accentSoft = dynamicColor(
        lightHex: 0x3B5BDB, lightAlpha: 0.10,
        darkHex: 0x6C9CFF, darkAlpha: 0.13
    )

    // MARK: - Semantic Status

    static let statusOnline = dynamicColor(lightHex: 0x16A34A, darkHex: 0x34D399)
    static let statusOnlineSoft = dynamicColor(
        lightHex: 0x16A34A, lightAlpha: 0.10,
        darkHex: 0x34D399, darkAlpha: 0.14
    )
    static let statusWarn = dynamicColor(lightHex: 0xD97706, darkHex: 0xFBBF24)
    static let statusWarnSoft = dynamicColor(
        lightHex: 0xD97706, lightAlpha: 0.11,
        darkHex: 0xFBBF24, darkAlpha: 0.14
    )
    static let statusError = dynamicColor(lightHex: 0xDC2626, darkHex: 0xF87171)
    static let statusErrorSoft = dynamicColor(
        lightHex: 0xDC2626, lightAlpha: 0.10,
        darkHex: 0xF87171, darkAlpha: 0.14
    )
    static let statusOffline = dynamicColor(lightHex: 0xA8A29E, darkHex: 0x525866)

    // MARK: - Spacing Grid (4 / 8 / 12 / 16 / 20pt)

    enum Spacing {
        static let xs: CGFloat = 4
        static let sm: CGFloat = 8
        static let md: CGFloat = 12
        static let lg: CGFloat = 16
        static let xl: CGFloat = 20
    }

    // MARK: - Continuous Corner Radii

    enum Radius {
        static let row: CGFloat = 12
        static let card: CGFloat = 16
    }

    // MARK: - Minimum Accessible Hit Target

    static let minTapTarget: CGFloat = 44

    // MARK: - Dynamic Color Helper

    private static func dynamicColor(
        lightHex: UInt32,
        lightAlpha: CGFloat = 1.0,
        darkHex: UInt32,
        darkAlpha: CGFloat = 1.0
    ) -> Color {
        Color(UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return uiColor(hex: darkHex, alpha: darkAlpha)
            } else {
                return uiColor(hex: lightHex, alpha: lightAlpha)
            }
        })
    }

    private static func uiColor(hex: UInt32, alpha: CGFloat) -> UIColor {
        let r = CGFloat((hex >> 16) & 0xFF) / 255.0
        let g = CGFloat((hex >> 8) & 0xFF) / 255.0
        let b = CGFloat(hex & 0xFF) / 255.0
        return UIColor(red: r, green: g, blue: b, alpha: alpha)
    }
}

// MARK: - 1px Hairline Border Modifier

struct HairlineRoundedBorder: ViewModifier {
    @Environment(\.displayScale) private var displayScale
    let cornerRadius: CGFloat
    let color: Color

    func body(content: Content) -> some View {
        let strokeWidth = 1.0 / max(displayScale, 1.0)
        content
            .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(color, lineWidth: strokeWidth)
            )
    }
}

struct HairlineCapsuleBorder: ViewModifier {
    @Environment(\.displayScale) private var displayScale
    let color: Color

    func body(content: Content) -> some View {
        let strokeWidth = 1.0 / max(displayScale, 1.0)
        content
            .clipShape(Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(color, lineWidth: strokeWidth)
            )
    }
}

struct HairlineDivider: View {
    @Environment(\.displayScale) private var displayScale
    var color: Color = Theme.borderSubtle

    var body: some View {
        Rectangle()
            .fill(color)
            .frame(height: 1.0 / max(displayScale, 1.0))
    }
}

extension View {
    func companionSurface(
        fill: Color = Theme.bgSurface,
        cornerRadius: CGFloat = Theme.Radius.row,
        borderColor: Color = Theme.borderSubtle
    ) -> some View {
        self
            .background(fill)
            .modifier(HairlineRoundedBorder(cornerRadius: cornerRadius, color: borderColor))
    }

    func companionCard(
        fill: Color = Theme.bgSurface,
        borderColor: Color = Theme.borderSubtle
    ) -> some View {
        companionSurface(fill: fill, cornerRadius: Theme.Radius.card, borderColor: borderColor)
    }

    func companionCapsule(
        fill: Color = Theme.bgSubtle,
        borderColor: Color = Theme.borderSubtle
    ) -> some View {
        self
            .background(fill)
            .modifier(HairlineCapsuleBorder(color: borderColor))
    }
}

// MARK: - Calm Formatting Helpers

enum CalmFormat {
    /// Formats a digest or long hex identifier as a calm short fingerprint (`8…4`) so
    /// raw 64-character hex walls never appear in UI surfaces.
    static func shortDigest(_ value: String, fallbackShort: String = "") -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count >= 16 {
            let head = trimmed.prefix(8)
            let tail = trimmed.suffix(4)
            return "\(head)…\(tail)"
        }
        if !fallbackShort.isEmpty {
            return fallbackShort
        }
        return trimmed
    }

    /// Formats a Unix millisecond timestamp as a compact relative duration (`"just now"`, `"2m ago"`).
    static func relativeTime(fromMs timestampMs: UInt64, now: Date = Date()) -> String {
        guard timestampMs > 0 else { return "just now" }
        let then = Date(timeIntervalSince1970: TimeInterval(timestampMs) / 1000.0)
        let delta = max(0, Int(now.timeIntervalSince(then)))
        if delta < 45 {
            return "just now"
        } else if delta < 3600 {
            return "\(delta / 60)m ago"
        } else if delta < 86_400 {
            return "\(delta / 3600)h ago"
        } else {
            return "\(delta / 86_400)d ago"
        }
    }

    /// Formats a future expiration timestamp as a short calm countdown (`"45s left"`, `"4m left"`).
    static func expiryCountdown(expiresAtMs: UInt64?, now: Date = Date()) -> String? {
        guard let expiresAtMs else { return nil }
        let exp = Date(timeIntervalSince1970: TimeInterval(expiresAtMs) / 1000.0)
        let remaining = Int(exp.timeIntervalSince(now))
        if remaining <= 0 {
            return "expired"
        } else if remaining < 60 {
            return "\(remaining)s left"
        } else if remaining < 3600 {
            return "\(remaining / 60)m left"
        } else {
            return "\(remaining / 3600)h left"
        }
    }

    /// Renders Markdown prose cleanly while gracefully falling back to plain text on parse error.
    static func markdownText(_ source: String) -> Text {
        if let attributed = try? AttributedString(
            markdown: source,
            options: AttributedString.MarkdownParsingOptions(
                interpretedSyntax: .inlineOnlyPreservingWhitespace
            )
        ) {
            return Text(attributed)
        }
        return Text(source)
    }

    /// Maps a `CardKind` identifier string to its SF Symbol and calm semantic tint.
    static func cardVisuals(for kind: String) -> (symbol: String, foreground: Color, background: Color) {
        switch kind.lowercased() {
        case "approval":
            return ("checkmark.shield", Theme.statusWarn, Theme.statusWarnSoft)
        case "question":
            return ("questionmark.bubble", Theme.accent, Theme.accentSoft)
        case "alert":
            return ("exclamationmark.triangle", Theme.statusError, Theme.statusErrorSoft)
        case "handoff":
            return ("arrow.turn.up.right", Theme.accent, Theme.accentSoft)
        case "review":
            return ("doc.text.magnifyingglass", Theme.accent, Theme.accentSoft)
        case "artifact":
            return ("doc.richtext", Theme.textSecondary, Theme.bgSubtle)
        default:
            return ("square.stack", Theme.textSecondary, Theme.bgSubtle)
        }
    }

    static func displayKindLabel(_ kind: String) -> String {
        switch kind.lowercased() {
        case "approval": return "Approval"
        case "question": return "Question"
        case "alert": return "Alert"
        case "handoff": return "Handoff"
        case "review": return "Review"
        case "artifact": return "Artifact"
        default: return "Card"
        }
    }

    static func displayStateLabel(_ state: String) -> String {
        switch state.lowercased() {
        case "pending", "open": return "Open"
        case "responded": return "Responded"
        case "resolved": return "Resolved"
        case "expired": return "Expired"
        case "denied": return "Denied"
        case "cancelled": return "Cancelled"
        case "approved_once": return "Approved Once"
        case "approved_for_swarm": return "Approved for Swarm"
        default: return state.capitalized
        }
    }

    static func displayTierLabel(_ tier: UInt8) -> String {
        switch tier {
        case 0: return "Needs Approval"
        case 1: return "Questions"
        case 2: return "Alerts & Updates"
        case 3: return "Snoozed"
        case 4: return "Resolved"
        default: return "Inbox"
        }
    }

    /// Formats a future snooze wakeup timestamp (`"wakes in 45m"`, `"wakes in 2h"`).
    static func snoozeCountdown(untilMs: UInt64?, now: Date = Date()) -> String? {
        guard let untilMs else { return nil }
        let wake = Date(timeIntervalSince1970: TimeInterval(untilMs) / 1000.0)
        let remaining = Int(wake.timeIntervalSince(now))
        if remaining <= 0 {
            return "waking soon"
        } else if remaining < 60 {
            return "wakes in \(remaining)s"
        } else if remaining < 3600 {
            return "wakes in \(remaining / 60)m"
        } else if remaining < 86_400 {
            return "wakes in \(remaining / 3600)h"
        } else {
            return "wakes in \(remaining / 86_400)d"
        }
    }

    /// Formats a certificate expiration timestamp cleanly (`"in 28 days"`, `"in 4 hours"`, `"expired"`).
    static func expiryLabel(expiresAtMs: UInt64, now: Date = Date()) -> String {
        guard expiresAtMs > 0 else { return "unknown" }
        let exp = Date(timeIntervalSince1970: TimeInterval(expiresAtMs) / 1000.0)
        let remaining = Int(exp.timeIntervalSince(now))
        if remaining <= 0 {
            return "expired"
        } else if remaining < 3600 {
            return "in \(max(1, remaining / 60))m"
        } else if remaining < 86_400 {
            return "in \(remaining / 3600)h"
        } else {
            let days = remaining / 86_400
            return "in \(days) \(days == 1 ? "day" : "days")"
        }
    }

    /// Maps a `SwarmTreeNode` `MemberState` string to its semantic status color.
    static func memberStateColor(_ state: String) -> Color {
        switch state.lowercased() {
        case "working", "running", "active":
            return Theme.statusOnline
        case "waiting", "stalled", "paused":
            return Theme.statusWarn
        case "error", "failed", "killed":
            return Theme.statusError
        default:
            return Theme.statusOffline
        }
    }
}
