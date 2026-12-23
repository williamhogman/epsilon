#if os(iOS)
import EpsilonShared
import SwiftUI

/// Interactive Swarm Detail view pushed from `SwarmPulseView` displaying the live hierarchical
/// Agent Org-Tree (`SwarmTreeRailView` connectors, role pills, retired-worker disclosure),
/// one-tap jump into live streaming Agent chat, and an `"Open Swarm Board"` CTA (`ADR 0024`).
struct SwarmDetailView: View {
    @Bindable var store: CompanionStore
    let swarm: PulseSwarmView

    @State private var fallbackShowRetired: Bool = false
    @State private var fallbackCollapsedNames: Set<String> = []

    var nodePeerId: String {
        if let peer = swarm.nodePeerId, !peer.isEmpty {
            return peer
        }
        return store.pulseSourcePeerId ?? store.effectiveActiveNodePeerId ?? "local"
    }

    private var remoteHostPeer: String? {
        nodePeerId == "local" ? nil : nodePeerId
    }

    var boardTarget: ChatTarget {
        .swarmBoard(nodePeerId: nodePeerId, swarmId: swarm.swarmId, label: swarm.label)
    }

    func openBoard() {
        store.triggerSelectionHaptic()
        store.selectChatTarget(boardTarget, switchToChatTab: true)
    }

    var canonicalRoster: AgentsRosterViewDTO? {
        guard let roster = store.agentsRoster,
              let key = roster.swarmKey,
              key.swarmId == swarm.swarmId,
              (!roster.rows.isEmpty || roster.totalCount > 0)
        else {
            return nil
        }
        let rosterPeer: String = {
            if let host = key.hostPeer, !host.isEmpty, host != "local" {
                return host
            }
            return store.pulseSourcePeerId ?? store.effectiveActiveNodePeerId ?? "local"
        }()
        guard rosterPeer == nodePeerId else {
            return nil
        }
        return roster
    }

    private var sidebarSwarm: SidebarSwarmNodeDTO? {
        store.sidebarSwarmNode(swarmId: swarm.swarmId, hostPeer: remoteHostPeer)
    }

    private var treeRoots: [SwarmTreeNode] {
        store.swarmTree(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
    }

    private var resolvedRows: [SwarmTreeRowDTO] {
        if let roster = canonicalRoster, !roster.rows.isEmpty {
            return roster.rows
        }
        if let sidebarSwarm, !sidebarSwarm.visibleRows.isEmpty {
            return sidebarSwarm.visibleRows
        }
        return synthesizeFallbackRows(from: treeRoots)
    }

    private var hiddenRetiredCount: Int {
        if let roster = canonicalRoster {
            return roster.hiddenRetiredCount
        }
        if let sidebarSwarm {
            return sidebarSwarm.hiddenRetiredCount
        }
        guard !fallbackShowRetired else { return 0 }
        let all = treeRoots.flatMap { $0.flattened() }
        return all.filter { $0.depth > 0 && isRetiredState($0.state) }.count
    }

    private var isShowingRetired: Bool {
        if let roster = canonicalRoster { return roster.showRetired }
        if let sidebarSwarm { return sidebarSwarm.showRetiredWorkers }
        return fallbackShowRetired
    }

    private var totalRetiredCount: Int {
        if let roster = canonicalRoster { return roster.stoppedCount + roster.killedCount }
        if let sidebarSwarm { return sidebarSwarm.retiredCount }
        return treeRoots.flatMap { $0.flattened() }.filter { isRetiredState($0.state) }.count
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
            store.openSwarmInUiModel(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
            await store.fetchSwarmTree(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
        }
        .refreshable {
            store.openSwarmInUiModel(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
            await store.fetchSwarmTree(nodePeerId: nodePeerId, swarmId: swarm.swarmId)
        }
    }

    // MARK: - Summary Header

    private var summaryHeader: some View {
        let working = canonicalRoster?.workingCount ?? sidebarSwarm?.workingCount ?? swarm.activeWorkers
        let waiting = canonicalRoster?.waitingCount ?? sidebarSwarm?.waitingCount ?? swarm.stalledCount
        let total = canonicalRoster?.totalCount ?? sidebarSwarm?.totalMemberCount ?? swarm.memberCount

        return VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                if let slug = swarm.projectSlug, !slug.isEmpty {
                    HStack(spacing: 4) {
                        Image(systemName: "folder")
                            .font(.caption2)
                        Text(slug)
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 4)
                    .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                }

                Label(store.nodeLabel(for: nodePeerId), systemImage: "desktopcomputer")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 4)
                    .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)

                Spacer()

                HStack(spacing: 5) {
                    LiveStateDot(state: working > 0 ? "working" : (waiting > 0 ? "waiting" : "stopped"), size: 7)
                    Text(swarm.status.capitalized)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                }
            }

            HStack(spacing: Theme.Spacing.lg) {
                statPill(value: "\(working)", label: "Working", dotColor: working > 0 ? Theme.statusOnline : nil)
                statPill(value: "\(waiting)", label: "Waiting", dotColor: waiting > 0 ? Theme.statusWarn : nil)
                statPill(value: "\(total)", label: "Total", dotColor: nil)
                if swarm.openCards > 0 {
                    statPill(value: "\(swarm.openCards)", label: "Open Cards", dotColor: nil)
                }
            }
        }
        .padding(Theme.Spacing.md)
        .companionCard()
    }

    private func statPill(value: String, label: String, dotColor: Color?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 5) {
                if let dotColor {
                    Circle().fill(dotColor).frame(width: 6, height: 6)
                }
                Text(value)
                    .font(.headline.monospacedDigit())
                    .foregroundStyle(Theme.textPrimary)
            }
            Text(label)
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
        }
    }

    // MARK: - Open Swarm Board CTA

    private var openBoardCTA: some View {
        Button {
            openBoard()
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

    // MARK: - Live Visual Agent Org-Tree

    private var agentTreeSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack {
                Text("Org Tree · Tap to stream chat")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)

                Spacer()

                if hiddenRetiredCount > 0 {
                    Button {
                        store.triggerSelectionHaptic()
                        toggleRetired()
                    } label: {
                        Text("Show \(hiddenRetiredCount) retired")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    }
                    .buttonStyle(.plain)
                } else if isShowingRetired && totalRetiredCount > 0 {
                    Button {
                        store.triggerSelectionHaptic()
                        toggleRetired()
                    } label: {
                        Text("Hide retired")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    }
                    .buttonStyle(.plain)
                }
            }

            if resolvedRows.isEmpty {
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
                    ForEach(Array(resolvedRows.enumerated()), id: \.element.id) { index, row in
                        if index > 0 {
                            HairlineDivider()
                                .padding(.leading, CGFloat(row.depth) * 16 + 12)
                        }
                        treeRowView(row)
                    }
                }
                .companionCard()
            }
        }
    }

    private func treeRowView(_ row: SwarmTreeRowDTO) -> some View {
        HStack(spacing: 0) {
            if row.depth > 0 {
                SwarmTreeRailView(
                    depth: row.depth,
                    isLastSibling: row.isLastSibling,
                    ancestorContinuations: row.ancestorContinuations,
                    stepWidth: 16
                )
            }

            if row.hasChildren {
                Button {
                    store.triggerSelectionHaptic()
                    toggleNodeCollapse(row.name)
                } label: {
                    Image(systemName: row.isCollapsed ? "chevron.right" : "chevron.down")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 24, height: Theme.minTapTarget)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Button {
                store.triggerSelectionHaptic()
                let targetPeer = row.hostPeer ?? nodePeerId
                store.selectChatTarget(
                    .agentSession(
                        nodePeerId: targetPeer,
                        swarmId: swarm.swarmId,
                        agentName: row.name,
                        sessionId: row.sessionId
                    ),
                    switchToChatTab: true
                )
            } label: {
                HStack(spacing: Theme.Spacing.sm) {
                    LiveStateDot(state: row.state, size: 8)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text("@\(row.name)")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(row.isRetired ? Theme.textMuted : Theme.textPrimary)
                                .lineLimit(1)

                            AgentRoleBadge(roleLabel: row.roleLabel, depth: row.depth, compact: false)

                            if row.isCollapsed && row.totalDescendantCount > 0 {
                                Text("+\(row.totalDescendantCount)")
                                    .font(.caption2.weight(.medium).monospacedDigit())
                                    .foregroundStyle(Theme.textSecondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1.5)
                                    .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                            }
                        }

                        HStack(spacing: 6) {
                            Text(row.state.capitalized)
                                .font(.caption)
                                .foregroundStyle(Theme.textSecondary)

                            if let model = row.model?.model, !model.isEmpty {
                                Text("· \(model)")
                                    .font(.caption)
                                    .foregroundStyle(Theme.textMuted)
                                    .lineLimit(1)
                            }

                            if let branch = row.branch, !branch.isEmpty {
                                Text(branch)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(Theme.textMuted)
                                    .lineLimit(1)
                            }
                        }
                    }

                    Spacer(minLength: 6)

                    UnreadMentionsPill(count: row.unreadMentions)

                    Image(systemName: "bubble.left.and.bubble.right")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }
                .padding(.vertical, 11)
                .padding(.trailing, Theme.Spacing.md)
                .padding(.leading, row.hasChildren ? 2 : 10)
                .frame(minHeight: Theme.minTapTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .padding(.leading, 4)
        .opacity(row.isRetired ? 0.72 : 1.0)
        .accessibilityLabel("Chat with @\(row.name), \(row.roleLabel), state \(row.state)")
    }

    // MARK: - Actions & Fallback Topology

    private func toggleRetired() {
        withAnimation(.easeInOut(duration: 0.16)) {
            fallbackShowRetired.toggle()
            if canonicalRoster != nil {
                store.toggleAgentsRetired()
            } else {
                store.toggleRetiredWorkers(swarmId: swarm.swarmId, hostPeer: remoteHostPeer)
            }
        }
    }

    private func toggleNodeCollapse(_ memberName: String) {
        withAnimation(.easeInOut(duration: 0.16)) {
            if fallbackCollapsedNames.contains(memberName) {
                fallbackCollapsedNames.remove(memberName)
            } else {
                fallbackCollapsedNames.insert(memberName)
            }
            store.toggleSwarmTreeNode(
                swarmId: swarm.swarmId,
                hostPeer: remoteHostPeer,
                memberName: memberName
            )
        }
    }

    private func isRetiredState(_ state: String) -> Bool {
        let lower = state.lowercased()
        return !["working", "running", "active", "waiting", "stalled", "paused"].contains(lower)
    }

    private func synthesizeFallbackRows(from roots: [SwarmTreeNode]) -> [SwarmTreeRowDTO] {
        var raw: [SwarmTreeRowDTO] = []

        func walk(_ node: SwarmTreeNode, depth: Int) {
            let retired = isRetiredState(node.state)
            let hasActiveDesc = node.children.contains(where: { !isRetiredState($0.state) })
            if retired && !fallbackShowRetired && depth > 0 && !hasActiveDesc {
                return
            }
            let collapsed = fallbackCollapsedNames.contains(node.name)
            let descCount = node.flattened().count - 1
            let role: String = {
                if node.name == "coordinator" || depth == 0 { return "Coordinator" }
                if !node.children.isEmpty || depth == 1 { return "Director" }
                return "Worker"
            }()

            raw.append(SwarmTreeRowDTO(
                name: node.name,
                sessionId: node.sessionId,
                state: node.state,
                model: node.model.isEmpty ? nil : ModelConfig(model: node.model),
                workspaceMode: node.workspaceMode,
                branch: node.branch,
                parent: node.parent,
                spawnedBy: node.parent,
                hostPeer: remoteHostPeer,
                depth: depth,
                prefix: "",
                isSelected: false,
                roleLabel: role,
                hasChildren: !node.children.isEmpty,
                isLastSibling: true,
                ancestorContinuations: [],
                activeDescendantCount: node.children.filter { !isRetiredState($0.state) }.count,
                totalDescendantCount: descCount,
                unreadMentions: 0,
                isActive: ["working", "running", "active"].contains(node.state.lowercased()),
                isRetired: retired,
                isCollapsed: collapsed
            ))

            if !collapsed {
                for child in node.children {
                    walk(child, depth: depth + 1)
                }
            }
        }

        for root in roots {
            walk(root, depth: Int(root.depth))
        }

        // Compute exact `isLastSibling` and `ancestorContinuations` over visible slice
        var finalized: [SwarmTreeRowDTO] = []
        var stack: [(depth: Int, hasMore: Bool)] = []
        for i in raw.indices {
            let row = raw[i]
            let depth = row.depth
            while let last = stack.last, last.depth >= depth {
                stack.removeLast()
            }
            var isLast = true
            if i + 1 < raw.count {
                for j in (i + 1)..<raw.count {
                    if raw[j].depth < depth { break }
                    if raw[j].depth == depth {
                        isLast = false
                        break
                    }
                }
            }
            var conts = Array(repeating: false, count: depth)
            for entry in stack where entry.depth < depth {
                conts[entry.depth] = entry.hasMore
            }
            finalized.append(SwarmTreeRowDTO(
                name: row.name,
                sessionId: row.sessionId,
                state: row.state,
                model: row.model,
                workspaceMode: row.workspaceMode,
                branch: row.branch,
                parent: row.parent,
                spawnedBy: row.spawnedBy,
                hostPeer: row.hostPeer,
                depth: depth,
                prefix: row.prefix,
                isSelected: row.isSelected,
                roleLabel: row.roleLabel,
                hasChildren: row.hasChildren,
                isLastSibling: isLast,
                ancestorContinuations: conts,
                activeDescendantCount: row.activeDescendantCount,
                totalDescendantCount: row.totalDescendantCount,
                unreadMentions: row.unreadMentions,
                isActive: row.isActive,
                isRetired: row.isRetired,
                isCollapsed: row.isCollapsed
            ))
            stack.append((depth: depth, hasMore: !isLast))
        }
        return finalized
    }
}

#Preview("Swarm Detail") {
    let store = CompanionStore.previewDemo(paired: true)
    NavigationStack {
        SwarmDetailView(store: store, swarm: store.pulse.swarms[0])
    }
}
#endif
