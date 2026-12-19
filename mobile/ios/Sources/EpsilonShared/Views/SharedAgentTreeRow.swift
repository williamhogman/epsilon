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
