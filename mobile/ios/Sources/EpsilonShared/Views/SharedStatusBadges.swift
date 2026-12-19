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
        .epsilonCapsule(fill: background, borderColor: Theme.borderSubtle)
        .accessibilityElement(children: .combine)
    }
}

/// Multiplatform Depth pill (`D0` / `D1` / `D2`) for hierarchical agent trees.
public struct AgentDepthPill: View {
    public let depth: Int

    public init(depth: Int) {
        self.depth = depth
    }

    private var foreground: Color {
        switch depth {
        case 0: return Theme.accent
        case 1: return Theme.textPrimary
        default: return Theme.textSecondary
        }
    }

    private var background: Color {
        switch depth {
        case 0: return Theme.accentSoft
        case 1: return Theme.bgSubtle
        default: return Theme.bgCanvas
        }
    }

    private var border: Color {
        depth == 0 ? Theme.accent.opacity(0.24) : Theme.borderSubtle
    }

    public var body: some View {
        Text("D\(depth)")
            .font(.caption2.weight(.semibold).monospacedDigit())
            .lineLimit(1)
            .foregroundStyle(foreground)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .epsilonCapsule(fill: background, borderColor: border)
            .accessibilityLabel("Depth \(depth)")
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

/// Multiplatform semantic live-state indicator dot with a subtle pulsing halo
/// ONLY while active (`working`/`running`/`active`) and Reduce Motion is disabled.
public struct LiveStateDot: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPulsing = false

    public let state: String
    public let size: CGFloat

    public init(state: String, size: CGFloat = 8) {
        self.state = state
        self.size = size
    }

    private var dotColor: Color {
        CalmFormat.memberStateColor(state)
    }

    private var isActiveState: Bool {
        switch state.lowercased() {
        case "working", "running", "active":
            return true
        default:
            return false
        }
    }

    private var shouldPulse: Bool {
        isActiveState && !reduceMotion
    }

    public var body: some View {
        ZStack {
            if shouldPulse {
                Circle()
                    .fill(dotColor.opacity(isPulsing ? 0.0 : 0.34))
                    .frame(width: size, height: size)
                    .scaleEffect(isPulsing ? 2.1 : 1.0)
                    .onAppear {
                        withAnimation(.easeOut(duration: 1.5).repeatForever(autoreverses: false)) {
                            isPulsing = true
                        }
                    }
                    .onDisappear {
                        isPulsing = false
                    }
            }

            Circle()
                .fill(dotColor)
                .frame(width: size, height: size)
        }
        .frame(width: size, height: size)
        .accessibilityLabel(state.isEmpty ? "unknown" : state)
    }
}

/// Subtle multiplatform capsule identifying a local or remote mesh node.
public struct PeerNodeBadge: View {
    public let label: String
    public let isLocal: Bool
    public let isWritable: Bool

    public init(label: String, isLocal: Bool, isWritable: Bool = true) {
        self.label = label
        self.isLocal = isLocal
        self.isWritable = isWritable
    }

    public var body: some View {
        HStack(spacing: 4) {
            Image(systemName: isLocal ? "laptopcomputer" : "server.rack")
                .font(.caption2.weight(.medium))
            Text(label)
                .font(.caption2.weight(.medium))
                .lineLimit(1)
            if !isWritable {
                Image(systemName: "lock.fill")
                    .font(.system(size: 8, weight: .semibold))
                    .foregroundStyle(Theme.statusWarn)
            }
        }
        .foregroundStyle(isLocal ? Theme.textSecondary : Theme.textPrimary)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .epsilonCapsule(
            fill: isLocal ? Theme.bgSubtle : Theme.bgElevated,
            borderColor: isWritable ? Theme.borderSubtle : Theme.statusWarn.opacity(0.32)
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(isLocal ? "Local node" : "Remote node") \(label)\(isWritable ? "" : ", read-only")")
    }
}

/// Multiplatform transport connection status pill (`Connected`, `Reconnecting…`, `Disconnected`, etc.).
public struct ConnectionStatusPill: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPulsing = false

    public let state: ConnectionState

    public init(state: ConnectionState) {
        self.state = state
    }

    private var dotColor: Color {
        switch state {
        case .connected:
            return Theme.statusOnline
        case .connecting, .reconnecting:
            return Theme.statusWarn
        case .failed:
            return Theme.statusError
        case .disconnected:
            return Theme.statusOffline
        }
    }

    private var backgroundColor: Color {
        switch state {
        case .connected:
            return Theme.statusOnlineSoft
        case .connecting, .reconnecting:
            return Theme.statusWarnSoft
        case .failed:
            return Theme.statusErrorSoft
        case .disconnected:
            return Theme.bgSubtle
        }
    }

    private var labelColor: Color {
        switch state {
        case .connected:
            return Theme.statusOnline
        case .connecting, .reconnecting:
            return Theme.statusWarn
        case .failed:
            return Theme.statusError
        case .disconnected:
            return Theme.textSecondary
        }
    }

    private var shouldPulse: Bool {
        guard !reduceMotion else { return false }
        switch state {
        case .connecting, .reconnecting:
            return true
        case .connected, .disconnected, .failed:
            return false
        }
    }

    public var body: some View {
        HStack(spacing: 6) {
            ZStack {
                if shouldPulse {
                    Circle()
                        .fill(dotColor.opacity(isPulsing ? 0.0 : 0.35))
                        .frame(width: 7, height: 7)
                        .scaleEffect(isPulsing ? 2.0 : 1.0)
                        .onAppear {
                            withAnimation(.easeOut(duration: 1.3).repeatForever(autoreverses: false)) {
                                isPulsing = true
                            }
                        }
                        .onDisappear {
                            isPulsing = false
                        }
                }
                Circle()
                    .fill(dotColor)
                    .frame(width: 7, height: 7)
            }
            .frame(width: 7, height: 7)

            Text(state.displayLabel)
                .font(.caption.weight(.medium))
                .foregroundStyle(labelColor)
                .lineLimit(1)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .epsilonCapsule(fill: backgroundColor, borderColor: dotColor.opacity(0.24))
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Daemon connection: \(state.displayLabel)")
    }
}

/// Multiplatform semantic member-state badge (`working`, `waiting`, `stopped`, `killed`, etc.).
public struct MemberStatePill: View {
    public let state: String

    public init(state: String) {
        self.state = state
    }

    private var visual: (foreground: Color, background: Color) {
        switch state.lowercased() {
        case "working", "running", "active":
            return (Theme.statusOnline, Theme.statusOnlineSoft)
        case "waiting", "stalled", "paused":
            return (Theme.statusWarn, Theme.statusWarnSoft)
        case "killed", "failed", "error":
            return (Theme.statusError, Theme.statusErrorSoft)
        default:
            return (Theme.textSecondary, Theme.bgSubtle)
        }
    }

    public var body: some View {
        EpsilonStatusPill(
            state.lowercased(),
            foreground: visual.foreground,
            background: visual.background
        )
    }
}
