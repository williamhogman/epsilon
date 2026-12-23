#if os(iOS)
import EpsilonShared
import SwiftUI

/// Multi-target Chat picker sheet opened from the navigation-bar Target Picker Pill
/// (`Chief of Staff · orcrist ⌄`).
///
/// Displays:
/// - Node filter pills with real Direct / Relay / Asleep transport dots
/// - Pinned Chief of Staff target for the selected node
/// - Expandable Active Swarms (Swarm Board + nested `SwarmTree` Agents)
/// - Recent cached sessions
struct TargetSwitcherSheet: View {
    @Bindable var store: CompanionStore
    @Environment(\.dismiss) private var dismiss

    @State private var selectedNodeFilter: String?
    @State private var expandedSwarms: Set<String> = []

    private var effectiveNodeId: String {
        selectedNodeFilter ?? store.effectiveActiveNodePeerId ?? store.knownNodes.first?.peerId ?? "local"
    }

    static func swarms(
        forNode nodeId: String,
        in store: CompanionStore
    ) -> [PulseSwarmView] {
        let fallbackPeer = store.pulseSourcePeerId ?? store.effectiveActiveNodePeerId
        return store.pulse.swarms.filter { swarm in
            let resolvedPeer: String?
            if let nodePeer = swarm.nodePeerId, !nodePeer.isEmpty {
                resolvedPeer = nodePeer
            } else {
                resolvedPeer = fallbackPeer
            }
            guard let resolvedPeer, !resolvedPeer.isEmpty else {
                return false
            }
            return resolvedPeer == nodeId
        }
    }

    private var swarmsForNode: [PulseSwarmView] {
        Self.swarms(forNode: effectiveNodeId, in: store)
    }

    private var recentSessionTargets: [ChatTarget] {
        store.chatThreads.recentTargets.filter { target in
            if case .chiefOfStaff(let peerId) = target, peerId == effectiveNodeId {
                return false
            }
            return true
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    if !store.knownNodes.isEmpty {
                        nodeFilterBar
                    }

                    pinnedChiefOfStaffSection

                    if !swarmsForNode.isEmpty {
                        activeSwarmsSection
                    }

                    if !recentSessionTargets.isEmpty {
                        recentSessionsSection
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle("Switch Chat Target")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") {
                        dismiss()
                    }
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
            .onAppear {
                selectedNodeFilter = store.effectiveActiveNodePeerId
                for swarm in swarmsForNode {
                    expandedSwarms.insert(swarm.id)
                }
            }
        }
    }

    // MARK: - Node Filter Pills

    private var nodeFilterBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: Theme.Spacing.sm) {
                ForEach(store.knownNodes) { node in
                    let isSelected = effectiveNodeId == node.peerId
                    let status = store.connectionManager.status(for: node.peerId)
                    Button {
                        selectedNodeFilter = node.peerId
                        store.selectActiveNode(node.peerId)
                    } label: {
                        HStack(spacing: 6) {
                            nodeDot(for: status)
                            Text(node.label)
                                .font(.subheadline.weight(isSelected ? .semibold : .medium))
                                .foregroundStyle(isSelected ? Theme.accent : Theme.textPrimary)
                        }
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, Theme.Spacing.sm)
                        .frame(minHeight: Theme.minTapTarget)
                        .companionCapsule(
                            fill: isSelected ? Theme.accentSoft : Theme.bgSurface,
                            borderColor: isSelected ? Theme.accent.opacity(0.4) : Theme.borderSubtle
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    // MARK: - Pinned Chief of Staff

    private var pinnedChiefOfStaffSection: some View {
        let target = ChatTarget.chiefOfStaff(nodePeerId: effectiveNodeId)
        let isSelected = store.effectiveChatTarget == target
        return VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Pinned")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            Button {
                store.selectChatTarget(target)
                dismiss()
            } label: {
                HStack(spacing: Theme.Spacing.md) {
                    Image(systemName: "sparkles")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .frame(width: 28, height: 28)
                        .background(Theme.accentSoft, in: Circle())

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Chief of Staff")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text(store.nodeLabel(for: effectiveNodeId))
                            .font(.caption)
                            .foregroundStyle(Theme.textSecondary)
                    }
                    Spacer()
                    if isSelected {
                        Image(systemName: "checkmark")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Theme.accent)
                    }
                }
                .padding(Theme.Spacing.md)
                .frame(minHeight: Theme.minTapTarget)
                .companionCard(
                    fill: isSelected ? Theme.accentSoft : Theme.bgSurface,
                    borderColor: isSelected ? Theme.accent.opacity(0.35) : Theme.borderSubtle
                )
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - Expandable Active Swarms (Board + Nested Agents)

    private var activeSwarmsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Active Swarms")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            ForEach(swarmsForNode) { swarm in
                swarmDisclosureCard(swarm)
            }
        }
    }

    private func swarmDisclosureCard(_ swarm: PulseSwarmView) -> some View {
        let isExpanded = expandedSwarms.contains(swarm.id)
        let nodeId: String = {
            if let peer = swarm.nodePeerId, !peer.isEmpty {
                return peer
            }
            return store.pulseSourcePeerId ?? effectiveNodeId
        }()
        let roots = store.swarmTree(nodePeerId: nodeId, swarmId: swarm.swarmId)
        let members = roots.flatMap { $0.flattened() }
        let boardTarget = ChatTarget.swarmBoard(nodePeerId: nodeId, swarmId: swarm.swarmId, label: swarm.label)

        return VStack(alignment: .leading, spacing: 0) {
            Button {
                if isExpanded {
                    expandedSwarms.remove(swarm.id)
                } else {
                    expandedSwarms.insert(swarm.id)
                    Task {
                        await store.fetchSwarmTree(nodePeerId: nodeId, swarmId: swarm.swarmId)
                    }
                }
            } label: {
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 16)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(swarm.label)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text("\(swarm.activeWorkers) working · \(swarm.memberCount) members")
                            .font(.caption)
                            .foregroundStyle(Theme.textSecondary)
                    }
                    Spacer()
                }
                .padding(Theme.Spacing.md)
                .frame(minHeight: Theme.minTapTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                HairlineDivider()

                // Swarm Board Row
                Button {
                    store.selectChatTarget(boardTarget)
                    dismiss()
                } label: {
                    HStack(spacing: Theme.Spacing.sm) {
                        Image(systemName: "number")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Theme.accent)
                            .frame(width: 24)
                        Text("Swarm Board")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Theme.textPrimary)
                        Spacer()
                        if store.effectiveChatTarget == boardTarget {
                            Image(systemName: "checkmark")
                                .font(.caption.weight(.bold))
                                .foregroundStyle(Theme.accent)
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 10)
                    .frame(minHeight: Theme.minTapTarget)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                // Nested SwarmTree Agents
                ForEach(members) { member in
                    let agentTarget = ChatTarget.agentSession(
                        nodePeerId: nodeId,
                        swarmId: swarm.swarmId,
                        agentName: member.name,
                        sessionId: member.sessionId
                    )
                    HairlineDivider()
                    Button {
                        store.selectChatTarget(agentTarget)
                        dismiss()
                    } label: {
                        HStack(spacing: Theme.Spacing.sm) {
                            Spacer()
                                .frame(width: CGFloat(min(member.depth, 4)) * 12)
                            Circle()
                                .fill(CalmFormat.memberStateColor(member.state))
                                .frame(width: 8, height: 8)
                            VStack(alignment: .leading, spacing: 1) {
                                Text("@\(member.name)")
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(Theme.textPrimary)
                                if !member.model.isEmpty {
                                    Text(member.model)
                                        .font(.caption2)
                                        .foregroundStyle(Theme.textMuted)
                                }
                            }
                            Spacer()
                            if store.effectiveChatTarget == agentTarget {
                                Image(systemName: "checkmark")
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(Theme.accent)
                            }
                        }
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 10)
                        .frame(minHeight: Theme.minTapTarget)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .companionCard()
    }

    // MARK: - Recent Sessions

    private var recentSessionsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Recent")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            VStack(spacing: 0) {
                ForEach(Array(recentSessionTargets.prefix(6).enumerated()), id: \.element.id) { index, target in
                    if index > 0 {
                        HairlineDivider()
                    }
                    Button {
                        store.selectChatTarget(target)
                        dismiss()
                    } label: {
                        HStack(spacing: Theme.Spacing.sm) {
                            Image(systemName: target.isSwarmBoard ? "number" : "bubble.left")
                                .font(.caption)
                                .foregroundStyle(Theme.textSecondary)
                                .frame(width: 20)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(target.displayTitle)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(Theme.textPrimary)
                                Text(store.nodeLabel(for: target.nodePeerId))
                                    .font(.caption2)
                                    .foregroundStyle(Theme.textMuted)
                            }
                            Spacer()
                            if store.effectiveChatTarget == target {
                                Image(systemName: "checkmark")
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(Theme.accent)
                            }
                        }
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 10)
                        .frame(minHeight: Theme.minTapTarget)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .companionCard()
        }
    }

    @ViewBuilder
    private func nodeDot(for status: NodeTransportStatus) -> some View {
        if status.isOfflineNote {
            Circle()
                .strokeBorder(Theme.statusWarn, lineWidth: 1.75)
                .frame(width: 8, height: 8)
        } else {
            let color: Color = {
                switch status {
                case .directQuic: return Theme.statusOnline
                case .relayQuic: return Theme.accent
                case .connecting: return Theme.statusWarn
                case .revoked: return Theme.statusError
                default: return Theme.statusOffline
                }
            }()
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
        }
    }
}

#Preview("Target Switcher") {
    TargetSwitcherSheet(store: .previewDemo(paired: true))
}
#endif
