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

/// Calm monochrome role indicator (`Coordinator`, `Director`, `Worker`) with compact glyph mode (`C`/`D`/`W`)
/// for dense sidebar tree rows and full label mode for the Swarm Org-Tree canvas.
public struct AgentRoleBadge: View {
    public let roleLabel: String
    public let depth: Int
    public let compact: Bool

    public init(roleLabel: String, depth: Int = 0, compact: Bool = false) {
        self.roleLabel = roleLabel
        self.depth = depth
        self.compact = compact
    }

    private var resolvedRole: String {
        let trimmed = roleLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        switch depth {
        case 0: return "Coordinator"
        case 1: return "Director"
        default: return "Worker"
        }
    }

    private var compactGlyph: String {
        switch resolvedRole.lowercased() {
        case "coordinator": return "C"
        case "director": return "D"
        default: return "W"
        }
    }

    private var foreground: Color {
        switch resolvedRole.lowercased() {
        case "coordinator": return Theme.textPrimary
        case "director": return Theme.textSecondary
        default: return Theme.textMuted
        }
    }

    private var fill: Color {
        switch resolvedRole.lowercased() {
        case "coordinator": return Theme.bgSelected
        default: return Theme.bgSubtle
        }
    }

    public var body: some View {
        if compact {
            Text(compactGlyph)
                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                .foregroundStyle(foreground)
                .frame(width: 15, height: 15)
                .background(fill)
                .modifier(HairlineRoundedBorder(cornerRadius: 4, color: Theme.borderSubtle))
                .accessibilityLabel(resolvedRole)
        } else {
            Text(resolvedRole)
                .font(.caption2.weight(.medium))
                .foregroundStyle(foreground)
                .lineLimit(1)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .epsilonCapsule(fill: fill, borderColor: Theme.borderSubtle)
                .accessibilityLabel(resolvedRole)
        }
    }
}

/// Crisp 1px hairline tree-connector view driven directly by Rust `SwarmTreeRowDTO`
/// (`ancestorContinuations`, `depth`, `isLastSibling`) — zero dangling rails into hidden/collapsed nodes.
public struct SwarmTreeRailView: View {
    @Environment(\.displayScale) private var displayScale

    public let depth: Int
    public let isLastSibling: Bool
    public let ancestorContinuations: [Bool]
    public let stepWidth: CGFloat
    public let railColor: Color
    public let branchColor: Color

    public init(
        depth: Int,
        isLastSibling: Bool,
        ancestorContinuations: [Bool],
        stepWidth: CGFloat = 14,
        railColor: Color = Theme.treeRail,
        branchColor: Color = Theme.treeRailStrong
    ) {
        self.depth = depth
        self.isLastSibling = isLastSibling
        self.ancestorContinuations = ancestorContinuations
        self.stepWidth = stepWidth
        self.railColor = railColor
        self.branchColor = branchColor
    }

    public var totalWidth: CGFloat {
        CGFloat(max(0, depth)) * stepWidth
    }

    public var body: some View {
        if depth > 0 {
            let strokeWidth = max(0.5, 1.0 / max(displayScale, 1.0))
            Canvas { context, size in
                let midY = size.height * 0.5
                let cornerRadius = min(4.0, stepWidth * 0.32, midY * 0.5)

                // Draw continuing vertical rails for ancestor levels (ancestorContinuations[1..<depth]).
                if depth > 1 {
                    for level in 1..<depth {
                        let continues = level < ancestorContinuations.count && ancestorContinuations[level]
                        guard continues else { continue }
                        let x = CGFloat(level - 1) * stepWidth + stepWidth * 0.42
                        var line = Path()
                        line.move(to: CGPoint(x: x, y: 0))
                        line.addLine(to: CGPoint(x: x, y: size.height))
                        context.stroke(line, with: .color(railColor), lineWidth: strokeWidth)
                    }
                }

                // Draw current row's branch connector (└─ for last sibling, ├─ for non-last).
                let branchCol = depth - 1
                let x = CGFloat(branchCol) * stepWidth + stepWidth * 0.42
                let endX = CGFloat(depth) * stepWidth - 2.0

                if !isLastSibling {
                    // Full vertical line continuing down to next sibling
                    var trunk = Path()
                    trunk.move(to: CGPoint(x: x, y: 0))
                    trunk.addLine(to: CGPoint(x: x, y: size.height))
                    context.stroke(trunk, with: .color(railColor), lineWidth: strokeWidth)

                    // Horizontal arm into node
                    var arm = Path()
                    arm.move(to: CGPoint(x: x, y: midY))
                    arm.addLine(to: CGPoint(x: endX, y: midY))
                    context.stroke(arm, with: .color(branchColor), lineWidth: strokeWidth)
                } else {
                    // Clean rounded L-corner (└─) terminating cleanly at midY
                    var elbow = Path()
                    elbow.move(to: CGPoint(x: x, y: 0))
                    elbow.addLine(to: CGPoint(x: x, y: max(0, midY - cornerRadius)))
                    elbow.addQuadCurve(
                        to: CGPoint(x: min(endX, x + cornerRadius), y: midY),
                        control: CGPoint(x: x, y: midY)
                    )
                    elbow.addLine(to: CGPoint(x: endX, y: midY))
                    context.stroke(elbow, with: .color(branchColor), lineWidth: strokeWidth)
                }
            }
            .frame(width: totalWidth)
            .accessibilityHidden(true)
        }
    }
}

/// Calm unread `@N` mention counter pill — hidden automatically when `count == 0`.
public struct UnreadMentionsPill: View {
    public let count: Int

    public init(count: Int) {
        self.count = count
    }

    public var body: some View {
        if count > 0 {
            Text("@\(count)")
                .font(.system(size: 10, weight: .semibold, design: .rounded).monospacedDigit())
                .foregroundStyle(Theme.statusWarn)
                .padding(.horizontal, 5)
                .padding(.vertical, 1.5)
                .epsilonCapsule(
                    fill: Theme.statusWarnSoft,
                    borderColor: Theme.statusWarn.opacity(0.28)
                )
                .accessibilityLabel("\(count) unread mentions")
        }
    }
}
