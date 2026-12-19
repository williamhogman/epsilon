#if os(iOS)
import EpsilonShared
import SwiftUI

/// Interactive Swarm Detail view pushed from `SwarmPulseView` displaying the live `SwarmTree`
/// hierarchy (`MemberState` dots), one-tap jump into live streaming Agent chat, and an
/// `"Open Swarm Board"` CTA (`ADR 0024`).
struct SwarmDetailView: View {
    @Bindable var store: CompanionStore
    let swarm: PulseSwarmView

    private var nodePeerId: String {
        swarm.nodePeerId ?? store.effectiveActiveNodePeerId ?? "local"
    }

    private var treeRoots: [SwarmTreeNode] {
        store.swarmTree(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
    }

    private var flattenedMembers: [SwarmTreeNode] {
        treeRoots.flatMap { $0.flattened() }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                summaryHeader
                openBoardCTA
                let swarmIuiBlocks = store.iuiBlocksForSwarm(swarm)
                if !swarmIuiBlocks.isEmpty {
                    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                        Text("Interactive Views")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.textMuted)
                            .textCase(.uppercase)
                        ForEach(swarmIuiBlocks) { block in
                            EpsilonIuiView(block: block, callbacks: store.iuiInteractionCallbacks)
                        }
                    }
                }
                agentTreeSection
            }
            .padding(.horizontal, Theme.Spacing.lg)
            .padding(.vertical, Theme.Spacing.md)
        }
        .background(Theme.bgCanvas.ignoresSafeArea())
        .navigationTitle(swarm.label)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            await store.fetchSwarmTree(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
        }
        .refreshable {
            await store.fetchSwarmTree(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
        }
    }

    // MARK: - Summary Header

    private var summaryHeader: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                if let slug = swarm.projectSlug, !slug.isEmpty {
                    Text(slug)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, 4)
                        .companionCapsule(fill: Theme.accentSoft, borderColor: Theme.borderSubtle)
                }

                Label(store.nodeLabel(for: nodePeerId), systemImage: "desktopcomputer")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 4)
                    .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)

                Spacer()

                Text(swarm.status.capitalized)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(swarm.stalledCount > 0 ? Theme.statusWarn : Theme.statusOnline)
            }

            HStack(spacing: Theme.Spacing.lg) {
                statPill(value: "\(swarm.memberCount)", label: "Members")
                statPill(value: "\(swarm.activeWorkers)", label: "Working")
                statPill(value: "\(swarm.openCards)", label: "Open Cards")
            }
        }
        .padding(Theme.Spacing.md)
        .companionCard()
    }

    private func statPill(value: String, label: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value)
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)
            Text(label)
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
        }
    }

    // MARK: - Open Swarm Board CTA

    private var openBoardCTA: some View {
        Button {
            store.selectChatTarget(
                .swarmBoard(nodePeerId: nodePeerId, swarmId: swarm.swarmId, label: swarm.label),
                switchToChatTab: true
            )
        } label: {
            HStack {
                Label("Open Swarm Board", systemImage: "number")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Image(systemName: "arrow.up.right")
                    .font(.caption.weight(.bold))
            }
            .foregroundStyle(Theme.accentText)
            .padding(.horizontal, Theme.Spacing.md)
            .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
            .background(Theme.accentSolid, in: RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    // MARK: - Live SwarmTree Hierarchy

    private var agentTreeSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Agents · Tap to stream chat")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            if flattenedMembers.isEmpty {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text("Loading swarm tree…")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.textPrimary)
                    Text("Pull to refresh if this node just woke up.")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }
                .padding(Theme.Spacing.md)
                .frame(maxWidth: .infinity, alignment: .leading)
                .companionCard()
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(flattenedMembers.enumerated()), id: \.element.id) { index, member in
                        if index > 0 {
                            HairlineDivider()
                        }
                        memberRow(member)
                    }
                }
                .companionCard()
            }
        }
    }

    private func memberRow(_ member: SwarmTreeNode) -> some View {
        Button {
            store.selectChatTarget(
                .agentSession(
                    nodePeerId: nodePeerId,
                    swarmId: swarm.swarmId,
                    agentName: member.name,
                    sessionId: member.sessionId
                ),
                switchToChatTab: true
            )
        } label: {
            HStack(spacing: Theme.Spacing.sm) {
                if member.depth > 0 {
                    Spacer()
                        .frame(width: CGFloat(min(member.depth, 4)) * 14)
                    Image(systemName: "arrow.turn.down.right")
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                }

                Circle()
                    .fill(CalmFormat.memberStateColor(member.state))
                    .frame(width: 9, height: 9)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: Theme.Spacing.xs) {
                        Text("@\(member.name)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        if let branch = member.branch, !branch.isEmpty {
                            Text(branch)
                                .font(.caption2.monospaced())
                                .foregroundStyle(Theme.textMuted)
                                .lineLimit(1)
                        }
                    }

                    Text("\(member.state.capitalized) · \(member.model.isEmpty ? "default" : member.model)")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                }

                Spacer()

                Image(systemName: "bubble.left.and.bubble.right")
                    .font(.caption)
                    .foregroundStyle(Theme.accent)
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, 12)
            .frame(minHeight: Theme.minTapTarget)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Chat with @\(member.name), state \(member.state)")
    }
}

#Preview("Swarm Detail") {
    let store = CompanionStore.previewDemo(paired: true)
    NavigationStack {
        SwarmDetailView(store: store, swarm: store.pulse.swarms[0])
    }
}
#endif
