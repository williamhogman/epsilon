import Foundation
import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// `[D72]` Unified Minimalist Light & Dark Design Token System shared by BOTH
/// macOS (`EpsilonMac`) and iOS (`EpsilonCompanion`), synced with `tokens.css`.
///
/// Automatically tracks Apple system appearance (Warm Paper Light / Deep Obsidian Dark).
/// Platform color bridging (`UIKit` / `AppKit`) is isolated exclusively to this file.
public enum Theme {
    // MARK: - Surfaces

    public static let bgCanvas = dynamicColor(lightHex: 0xFAF9F7, darkHex: 0x0E0F12)
    public static let bgSurface = dynamicColor(lightHex: 0xFFFFFF, darkHex: 0x15171C)
    public static let bgElevated = dynamicColor(lightHex: 0xFFFFFF, darkHex: 0x1C1F26)
    public static let bgSubtle = dynamicColor(lightHex: 0xF3F1EC, darkHex: 0x181B22)
    public static let bgHover = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.045,
        darkHex: 0xFFFFFF, darkAlpha: 0.055
    )
    public static let bgSelected = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.08,
        darkHex: 0xFFFFFF, darkAlpha: 0.10
    )

    // MARK: - Hairlines & Borders

    public static let borderSubtle = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.08,
        darkHex: 0xFFFFFF, darkAlpha: 0.075
    )
    public static let borderDefault = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.13,
        darkHex: 0xFFFFFF, darkAlpha: 0.12
    )
    public static let treeRail = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.13,
        darkHex: 0xFFFFFF, darkAlpha: 0.13
    )
    public static let treeRailStrong = dynamicColor(
        lightHex: 0x1C1917, lightAlpha: 0.22,
        darkHex: 0xFFFFFF, darkAlpha: 0.22
    )

    // MARK: - Typography

    public static let textPrimary = dynamicColor(lightHex: 0x1C1917, darkHex: 0xECEEF2)
    public static let textSecondary = dynamicColor(lightHex: 0x57534E, darkHex: 0xA1A7B3)
    public static let textMuted = dynamicColor(lightHex: 0x8A847D, darkHex: 0x6E7482)

    // MARK: - Accent

    public static let accent = dynamicColor(lightHex: 0x3B5BDB, darkHex: 0x6C9CFF)
    public static let accentSolid = dynamicColor(lightHex: 0x3B5BDB, darkHex: 0x4E7DF2)
    public static let accentText = dynamicColor(lightHex: 0xFFFFFF, darkHex: 0x0B1220)
    public static let accentSoft = dynamicColor(
        lightHex: 0x3B5BDB, lightAlpha: 0.10,
        darkHex: 0x6C9CFF, darkAlpha: 0.13
    )

    // MARK: - Semantic Status

    public static let statusOnline = dynamicColor(lightHex: 0x16A34A, darkHex: 0x34D399)
    public static let statusOnlineSoft = dynamicColor(
        lightHex: 0x16A34A, lightAlpha: 0.10,
        darkHex: 0x34D399, darkAlpha: 0.14
    )
    public static let statusWarn = dynamicColor(lightHex: 0xD97706, darkHex: 0xFBBF24)
    public static let statusWarnSoft = dynamicColor(
        lightHex: 0xD97706, lightAlpha: 0.11,
        darkHex: 0xFBBF24, darkAlpha: 0.14
    )
    public static let statusError = dynamicColor(lightHex: 0xDC2626, darkHex: 0xF87171)
    public static let statusErrorSoft = dynamicColor(
        lightHex: 0xDC2626, lightAlpha: 0.10,
        darkHex: 0xF87171, darkAlpha: 0.14
    )
    public static let statusOffline = dynamicColor(lightHex: 0xA8A29E, darkHex: 0x525866)

    // MARK: - Spacing Grid (4 / 8 / 12 / 16 / 20pt)

    public enum Spacing {
        public static let xs: CGFloat = 4
        public static let sm: CGFloat = 8
        public static let md: CGFloat = 12
        public static let lg: CGFloat = 16
        public static let xl: CGFloat = 20
    }

    // MARK: - Continuous Corner Radii

    public enum Radius {
        public static let badge: CGFloat = 6
        public static let row: CGFloat = 12
        public static let card: CGFloat = 16
    }

    // MARK: - Minimum Accessible Hit Target

    public static let minTapTarget: CGFloat = 44

    // MARK: - Dynamic Platform Color Bridge

    public static func dynamicColor(
        lightHex: UInt32,
        lightAlpha: CGFloat = 1.0,
        darkHex: UInt32,
        darkAlpha: CGFloat = 1.0
    ) -> Color {
        #if canImport(UIKit)
        return Color(UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return uiColor(hex: darkHex, alpha: darkAlpha)
            } else {
                return uiColor(hex: lightHex, alpha: lightAlpha)
            }
        })
        #elseif canImport(AppKit)
        return Color(NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return isDark ? nsColor(hex: darkHex, alpha: darkAlpha) : nsColor(hex: lightHex, alpha: lightAlpha)
        })
        #else
        return Color(red: Double((lightHex >> 16) & 0xFF) / 255.0,
                     green: Double((lightHex >> 8) & 0xFF) / 255.0,
                     blue: Double(lightHex & 0xFF) / 255.0,
                     opacity: lightAlpha)
        #endif
    }

    #if canImport(UIKit)
    private static func uiColor(hex: UInt32, alpha: CGFloat) -> UIColor {
        let r = CGFloat((hex >> 16) & 0xFF) / 255.0
        let g = CGFloat((hex >> 8) & 0xFF) / 255.0
        let b = CGFloat(hex & 0xFF) / 255.0
        return UIColor(red: r, green: g, blue: b, alpha: alpha)
    }
    #elseif canImport(AppKit)
    private static func nsColor(hex: UInt32, alpha: CGFloat) -> NSColor {
        let r = CGFloat((hex >> 16) & 0xFF) / 255.0
        let g = CGFloat((hex >> 8) & 0xFF) / 255.0
        let b = CGFloat(hex & 0xFF) / 255.0
        return NSColor(srgbRed: r, green: g, blue: b, alpha: alpha)
    }
    #endif
}

// MARK: - Platform Clipboard Bridge

public enum PlatformClipboard {
    public static func copy(_ text: String) {
        #if canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #elseif canImport(UIKit)
        UIPasteboard.general.string = text
        #endif
    }
}

// MARK: - 1px Hairline Border Modifiers

public struct HairlineRoundedBorder: ViewModifier {
    @Environment(\.displayScale) private var displayScale
    public let cornerRadius: CGFloat
    public let color: Color

    public init(cornerRadius: CGFloat, color: Color) {
        self.cornerRadius = cornerRadius
        self.color = color
    }

    public func body(content: Content) -> some View {
        let strokeWidth = 1.0 / max(displayScale, 1.0)
        content
            .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(color, lineWidth: strokeWidth)
            )
    }
}

public struct HairlineCapsuleBorder: ViewModifier {
    @Environment(\.displayScale) private var displayScale
    public let color: Color

    public init(color: Color) {
        self.color = color
    }

    public func body(content: Content) -> some View {
        let strokeWidth = 1.0 / max(displayScale, 1.0)
        content
            .clipShape(Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(color, lineWidth: strokeWidth)
            )
    }
}

public struct HairlineDivider: View {
    @Environment(\.displayScale) private var displayScale
    public var color: Color

    public init(color: Color = Theme.borderSubtle) {
        self.color = color
    }

    public var body: some View {
        Rectangle()
            .fill(color)
            .frame(height: 1.0 / max(displayScale, 1.0))
    }
}

/// Subtle, reduce-motion-safe pulsing halo modifier for live `working` status indicators.
public struct PulsingLiveHaloModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPulsing = false

    public let isActive: Bool
    public let color: Color
    public let size: CGFloat

    public init(isActive: Bool, color: Color, size: CGFloat = 7) {
        self.isActive = isActive
        self.color = color
        self.size = size
    }

    public func body(content: Content) -> some View {
        ZStack {
            if isActive && !reduceMotion {
                Circle()
                    .fill(color.opacity(isPulsing ? 0.0 : 0.34))
                    .frame(width: size, height: size)
                    .scaleEffect(isPulsing ? 2.15 : 1.0)
                    .onAppear {
                        withAnimation(.easeOut(duration: 1.5).repeatForever(autoreverses: false)) {
                            isPulsing = true
                        }
                    }
                    .onDisappear {
                        isPulsing = false
                    }
            }
            content
        }
        .frame(width: size, height: size)
    }
}

public extension View {
    func pulsingLiveHalo(active: Bool, color: Color, size: CGFloat = 7) -> some View {
        modifier(PulsingLiveHaloModifier(isActive: active, color: color, size: size))
    }
}

public extension View {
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

    func epsilonSurface(
        fill: Color = Theme.bgSurface,
        cornerRadius: CGFloat = Theme.Radius.row,
        borderColor: Color = Theme.borderSubtle
    ) -> some View {
        companionSurface(fill: fill, cornerRadius: cornerRadius, borderColor: borderColor)
    }

    func epsilonCard(
        fill: Color = Theme.bgSurface,
        borderColor: Color = Theme.borderSubtle
    ) -> some View {
        companionCard(fill: fill, borderColor: borderColor)
    }

    func epsilonCapsule(
        fill: Color = Theme.bgSubtle,
        borderColor: Color = Theme.borderSubtle
    ) -> some View {
        companionCapsule(fill: fill, borderColor: borderColor)
    }
}

// MARK: - Calm Formatting Helpers

public enum CalmFormat {
    public static func shortDigest(_ value: String, fallbackShort: String = "") -> String {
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

    public static func optionalRelativeTime(fromMs timestampMs: UInt64, now: Date = Date()) -> String? {
        guard timestampMs > 0 else { return nil }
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

    public static func relativeTime(fromMs timestampMs: UInt64, now: Date = Date()) -> String {
        optionalRelativeTime(fromMs: timestampMs, now: now) ?? ""
    }

    public static func expiryCountdown(expiresAtMs: UInt64?, now: Date = Date()) -> String? {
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

    public static func markdownText(_ source: String) -> Text {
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

    public static func cardVisuals(for kind: String) -> (symbol: String, foreground: Color, background: Color) {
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

    public static func displayKindLabel(_ kind: String) -> String {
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

    public static func displayStateLabel(_ state: String) -> String {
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

    public static func displayTierLabel(_ tier: UInt8) -> String {
        switch tier {
        case 0: return "Needs Approval"
        case 1: return "Questions"
        case 2: return "Alerts & Updates"
        case 3: return "Snoozed"
        case 4: return "Resolved"
        default: return "Inbox"
        }
    }

    public static func snoozeCountdown(untilMs: UInt64?, now: Date = Date()) -> String? {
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

    public static func expiryLabel(expiresAtMs: UInt64, now: Date = Date()) -> String {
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

    public static func memberStateColor(_ state: String) -> Color {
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

    /// Strips ANSI CSI/OSC escape sequences cleanly for bash/tool output display.
    public static func stripANSI(_ input: String) -> String {
        guard input.contains("\u{001B}") else { return input }
        let pattern = "\u{001B}\\[[0-9;?]*[ -/]*[@-~]|\u{001B}\\][^\\u{0007}]*(?:\\u{0007}|\u{001B}\\\\)"
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return input }
        let range = NSRange(input.startIndex..., in: input)
        return regex.stringByReplacingMatches(in: input, options: [], range: range, withTemplate: "")
    }
}
