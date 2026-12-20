import SwiftUI

/// Multiplatform Depth-0 / Depth-1 / Depth-2 interactive Agent Tree row shared by macOS and iOS.
public struct SharedAgentTreeRow: View {
    @Environment(\.displayScale) private var displayScale

    public let node: AgentTreeNode
    public let showNodeTag: Bool
    public let onOpenSession: () -> Void

    public init(
        node: AgentTreeNode,
        showNodeTag: Bool = true,
        onOpenSession: @escaping () -> Void
    ) {
        self.node = node
        self.showNodeTag = showNodeTag
        self.onOpenSession = onOpenSession
    }

    private var parentName: String? {
        if let parent = node.member.parent, !parent.isEmpty {
            return parent
        }
        if let spawnedBy = node.member.spawnedBy, !spawnedBy.isEmpty {
            return spawnedBy
        }
        return nil
    }

    private var trimmedWorkspaceMode: String? {
        guard let mode = node.member.workspaceMode?.trimmingCharacters(in: .whitespacesAndNewlines),
              !mode.isEmpty else {
            return nil
        }
        return mode
    }

    private var trimmedBranch: String? {
        guard let branch = node.member.branch?.trimmingCharacters(in: .whitespacesAndNewlines),
              !branch.isEmpty else {
            return nil
        }
        return branch
    }

    private var trimmedModel: String? {
        guard let model = node.member.model?.model.trimmingCharacters(in: .whitespacesAndNewlines),
              !model.isEmpty else {
            return nil
        }
        return model
    }

    private var trimmedNodeLabel: String? {
        guard showNodeTag else { return nil }
        let trimmed = node.nodeLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private var hasMetadataLine: Bool {
        trimmedWorkspaceMode != nil
            || trimmedBranch != nil
            || trimmedModel != nil
            || parentName != nil
            || trimmedNodeLabel != nil
    }

    private var isLocalNode: Bool {
        let lower = node.peerId.lowercased()
        return lower.isEmpty || lower == "local" || node.nodeLabel.lowercased() == "local"
    }

    public var body: some View {
        let hairline = 1.0 / max(displayScale, 1.0)
        let indent = CGFloat(node.effectiveDepth) * 16

        VStack(alignment: .leading, spacing: Theme.Spacing.xs + 2) {
            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                LiveStateDot(state: node.member.state, size: 8)
                AgentDepthPill(depth: node.effectiveDepth)

                Text(node.member.name)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                MemberStatePill(state: node.member.state)

                Spacer(minLength: Theme.Spacing.sm)

                Button("Open Session", action: onOpenSession)
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }

            if hasMetadataLine {
                AgentMetadataWrapLayout(horizontalSpacing: Theme.Spacing.sm, verticalSpacing: 4) {
                    if let mode = trimmedWorkspaceMode {
                        metadataChip(symbol: "folder", text: mode, monospaced: false)
                    }
                    if let branch = trimmedBranch {
                        metadataChip(symbol: "arrow.triangle.branch", text: branch, monospaced: true)
                    }
                    if let model = trimmedModel {
                        metadataChip(symbol: "cpu", text: model, monospaced: false)
                    }
                    if let parentName {
                        metadataChip(symbol: "arrow.turn.down.right", text: "from \(parentName)", monospaced: false)
                    }
                    if let nodeLabel = trimmedNodeLabel {
                        PeerNodeBadge(label: nodeLabel, isLocal: isLocalNode)
                    }
                }
                .padding(.leading, 16)
            }
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm + 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.row,
            borderColor: node.member.isActive ? Theme.borderDefault : Theme.borderSubtle
        )
        .padding(.leading, indent)
        .background(alignment: .leading) {
            if node.effectiveDepth > 0 {
                treeGuideConnector(depth: node.effectiveDepth, indent: indent, hairline: hairline)
            }
        }
        .accessibilityElement(children: .contain)
    }

    private func treeGuideConnector(depth: Int, indent: CGFloat, hairline: CGFloat) -> some View {
        ZStack(alignment: .leading) {
            Color.clear
                .frame(width: indent)

            ForEach(0..<depth, id: \.self) { level in
                let x = CGFloat(level) * 16 + 7
                Rectangle()
                    .fill(level == depth - 1 ? Theme.borderDefault : Theme.borderSubtle)
                    .frame(width: hairline)
                    .offset(x: x)
            }

            let lastX = CGFloat(depth - 1) * 16 + 7
            Rectangle()
                .fill(Theme.borderDefault)
                .frame(width: 9, height: hairline)
                .offset(x: lastX)
        }
        .frame(width: indent)
        .accessibilityHidden(true)
    }

    private func metadataChip(symbol: String, text: String, monospaced: Bool) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
            Text(text)
                .font(monospaced ? .caption.monospaced() : .caption)
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(1)
        }
    }
}

/// Lightweight multiplatform wrapping layout for agent row metadata items.
private struct AgentMetadataWrapLayout: Layout {
    let horizontalSpacing: CGFloat
    let verticalSpacing: CGFloat

    func sizeThatFits(
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        let subviewProposal = ProposedViewSize(width: maxWidth.isFinite ? maxWidth : nil, height: nil)
        var currentX: CGFloat = 0
        var currentY: CGFloat = 0
        var lineHeight: CGFloat = 0
        var totalWidth: CGFloat = 0

        for subview in subviews {
            let measured = subview.sizeThatFits(subviewProposal)
            let itemWidth = maxWidth.isFinite ? min(measured.width, maxWidth) : measured.width
            if currentX > 0 && currentX + itemWidth > maxWidth {
                currentX = 0
                currentY += lineHeight + verticalSpacing
                lineHeight = 0
            }
            lineHeight = max(lineHeight, measured.height)
            currentX += itemWidth + horizontalSpacing
            totalWidth = max(totalWidth, max(0, min(currentX - horizontalSpacing, maxWidth)))
        }

        return CGSize(width: totalWidth, height: currentY + lineHeight)
    }

    func placeSubviews(
        in bounds: CGRect,
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) {
        let maxWidth = bounds.width
        let subviewProposal = ProposedViewSize(width: maxWidth, height: nil)
        var currentX = bounds.minX
        var currentY = bounds.minY
        var lineHeight: CGFloat = 0

        for subview in subviews {
            let measured = subview.sizeThatFits(subviewProposal)
            let itemWidth = min(measured.width, maxWidth)
            if currentX > bounds.minX && currentX + itemWidth > bounds.maxX {
                currentX = bounds.minX
                currentY += lineHeight + verticalSpacing
                lineHeight = 0
            }
            subview.place(
                at: CGPoint(x: currentX, y: currentY),
                proposal: ProposedViewSize(width: itemWidth, height: measured.height)
            )
            lineHeight = max(lineHeight, measured.height)
            currentX += itemWidth + horizontalSpacing
        }
    }
}

/// Interactive, Linear/Codex-grade Org-Tree agent node card driven directly by Rust's enriched
/// `SwarmTreeRowDTO` (`ancestorContinuations`, `isLastSibling`, `roleLabel`, `hasChildren`, `isCollapsed`).
public struct SharedSwarmTreeRowCard: View {
    public let row: SwarmTreeRowDTO
    public let remoteNodeLabel: String?
    public let isSelected: Bool
    public let onToggleCollapse: (() -> Void)?
    public let onOpenSession: () -> Void

    @State private var isHovered: Bool = false

    public init(
        row: SwarmTreeRowDTO,
        remoteNodeLabel: String? = nil,
        isSelected: Bool = false,
        onToggleCollapse: (() -> Void)? = nil,
        onOpenSession: @escaping () -> Void
    ) {
        self.row = row
        self.remoteNodeLabel = remoteNodeLabel
        self.isSelected = isSelected
        self.onToggleCollapse = onToggleCollapse
        self.onOpenSession = onOpenSession
    }

    private var trimmedModel: String? {
        guard let model = row.model?.model.trimmingCharacters(in: .whitespacesAndNewlines),
              !model.isEmpty else { return nil }
        return model
    }

    private var trimmedBranch: String? {
        guard let branch = row.branch?.trimmingCharacters(in: .whitespacesAndNewlines),
              !branch.isEmpty else { return nil }
        return branch
    }

    private var trimmedWorkspaceMode: String? {
        guard let mode = row.workspaceMode?.trimmingCharacters(in: .whitespacesAndNewlines),
              !mode.isEmpty,
              mode.lowercased() != "inherit" else { return nil }
        return mode
    }

    private var hasMetadata: Bool {
        trimmedModel != nil
            || trimmedBranch != nil
            || trimmedWorkspaceMode != nil
            || (remoteNodeLabel != nil && !(remoteNodeLabel?.isEmpty ?? true))
    }

    private var cardFill: Color {
        if isSelected { return Theme.bgSelected }
        if isHovered { return Theme.bgElevated }
        return row.isRetired ? Theme.bgSubtle.opacity(0.65) : Theme.bgSurface
    }

    private var cardBorder: Color {
        if isSelected { return Theme.borderDefault }
        if isHovered { return Theme.borderDefault }
        return row.isActive ? Theme.borderSubtle : Theme.borderSubtle.opacity(0.75)
    }

    public var body: some View {
        HStack(spacing: 0) {
            if row.depth > 0 {
                SwarmTreeRailView(
                    depth: row.depth,
                    isLastSibling: row.isLastSibling,
                    ancestorContinuations: row.ancestorContinuations,
                    stepWidth: 20
                )
            }

            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                if row.hasChildren, let onToggleCollapse {
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            onToggleCollapse()
                        }
                    } label: {
                        Image(systemName: row.isCollapsed ? "chevron.right" : "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(Theme.textMuted)
                            .frame(width: 18, height: 18)
                            .background(Theme.bgSubtle)
                            .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help(row.isCollapsed ? "Expand subtree" : "Collapse subtree")
                }

                Button(action: onOpenSession) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(alignment: .center, spacing: 7) {
                            LiveStateDot(state: row.state, size: 7)

                            Text("@\(row.name)")
                                .font(.callout.weight(.semibold))
                                .foregroundStyle(row.isRetired ? Theme.textMuted : Theme.textPrimary)
                                .lineLimit(1)

                            AgentRoleBadge(roleLabel: row.roleLabel, depth: row.depth, compact: false)

                            if row.isCollapsed && row.totalDescendantCount > 0 {
                                Text("+\(row.totalDescendantCount) \(row.totalDescendantCount == 1 ? "agent" : "agents")")
                                    .font(.caption2.weight(.medium).monospacedDigit())
                                    .foregroundStyle(Theme.textSecondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                            }

                            Spacer(minLength: 6)

                            UnreadMentionsPill(count: row.unreadMentions)

                            stateLabel

                            Image(systemName: "arrow.up.right")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(isHovered ? Theme.textPrimary : Theme.textMuted.opacity(0.65))
                        }

                        if hasMetadata {
                            AgentMetadataWrapLayout(horizontalSpacing: 8, verticalSpacing: 4) {
                                if let model = trimmedModel {
                                    subtleChip(symbol: "cpu", text: model, monospaced: false)
                                }
                                if let branch = trimmedBranch {
                                    subtleChip(symbol: "arrow.triangle.branch", text: branch, monospaced: true)
                                }
                                if let mode = trimmedWorkspaceMode {
                                    subtleChip(symbol: "square.stack.3d.up", text: mode, monospaced: false)
                                }
                                if let remote = remoteNodeLabel, !remote.isEmpty {
                                    subtleChip(symbol: "server.rack", text: remote, monospaced: false)
                                }
                            }
                            .padding(.leading, 14)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)
            .epsilonSurface(fill: cardFill, cornerRadius: 10, borderColor: cardBorder)
            .padding(.vertical, 3)
            #if os(macOS)
            .onHover { hovering in
                withAnimation(.easeOut(duration: 0.1)) {
                    isHovered = hovering
                }
            }
            #endif
        }
        .opacity(row.isRetired ? 0.78 : 1.0)
        .accessibilityElement(children: .contain)
    }

    private var stateLabel: some View {
        let lower = row.state.lowercased()
        let isWaiting = ["waiting", "stalled", "paused", "approval"].contains(lower)
        let isFailed = ["killed", "failed", "error"].contains(lower)
        let color: Color = {
            if isWaiting { return Theme.statusWarn }
            if isFailed { return Theme.statusError }
            return Theme.textMuted
        }()

        return Text(lower.isEmpty ? "idle" : lower)
            .font(.caption2.weight(.medium))
            .foregroundStyle(color)
            .lineLimit(1)
    }

    private func subtleChip(symbol: String, text: String, monospaced: Bool) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.system(size: 9.5, weight: .medium))
                .foregroundStyle(Theme.textMuted)
            Text(text)
                .font(monospaced ? .caption2.monospaced() : .caption2)
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(1)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(Theme.bgSubtle.opacity(0.85))
        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
    }
}
