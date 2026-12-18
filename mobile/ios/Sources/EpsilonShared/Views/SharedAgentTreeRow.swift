import SwiftUI

/// Multiplatform Depth-0/1/2 interactive Agent Tree row shared by macOS and iOS.
/// (Full polish owned by Director 2.)
public struct SharedAgentTreeRow: View {
    public let node: AgentTreeNode
    public let onOpenSession: () -> Void

    public init(node: AgentTreeNode, onOpenSession: @escaping () -> Void) {
        self.node = node
        self.onOpenSession = onOpenSession
    }

    public var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Circle()
                .fill(CalmFormat.memberStateColor(node.member.state))
                .frame(width: 8, height: 8)
            AgentDepthPill(depth: node.effectiveDepth)
            Text(node.member.name)
                .font(.callout.weight(.medium))
                .foregroundStyle(Theme.textPrimary)
            Spacer()
            Button("Open Session", action: onOpenSession)
                .buttonStyle(.bordered)
                .controlSize(.small)
        }
        .padding(.leading, CGFloat(node.effectiveDepth) * 16)
    }
}
