#if os(iOS)
import EpsilonShared
import SwiftUI

/// Tab 3: Interactive Swarm Pulse showing mesh nodes (tappable to switch/filter active node),
/// active projects & swarms (tappable to push `SwarmDetailView` with live `SwarmTree`),
/// and recent board highlights (tappable to open the Swarm Board directly) without raw hex walls
/// (`[D72]`, `[D81]`, ADR 0024).
struct SwarmPulseView: View {
    @Bindable var store: CompanionStore
    @State private var selectedNodeFilterPeerId: String?
    @State private var fallbackFilterMode: SidebarFilterModeDTO = .active
    @State private var fallbackShowIdleProjects: Bool = false
    @State private var fallbackCollapsedProjectSlugs: Set<String> = []
    @State private var fallbackExpandedSwarmIds: Set<String> = []

    private var hasHydratedSidebarTree: Bool {
        guard let tree = store.sidebarTree else { return false }
        return !tree.projects.isEmpty || !tree.standaloneSwarms.isEmpty || !tree.soloSessions.isEmpty
    }

    private var activeFilterMode: SidebarFilterModeDTO {
        if hasHydratedSidebarTree, let tree = store.sidebarTree {
            return tree.filterMode
        }
        return fallbackFilterMode
    }

    private var fallbackNodePeerId: String? {
        store.pulseSourcePeerId ?? store.effectiveActiveNodePeerId
    }

    private var filteredSwarms: [PulseSwarmView] {
        Self.filterPulseSwarms(
            store.pulse.swarms,
            nodeFilterPeerId: selectedNodeFilterPeerId,
            fallbackPeerId: fallbackNodePeerId
        )
    }

    private var highlights: [PulseBoardHighlightView] {
        Array(store.pulse.boardHighlights.prefix(5))
    }

    private var hasWorkContent: Bool {
        hasHydratedSidebarTree || !filteredSwarms.isEmpty || !store.pulse.projects.isEmpty
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    meshStatusStrip

                    if !store.pulse.nodes.isEmpty {
                        nodesSection
                    }

                    if hasWorkContent {
                        projectGroupedWorkSection
                    }

                    if !highlights.isEmpty {
                        highlightsSection
                    }

                    if store.pulse.nodes.isEmpty
                        && !hasWorkContent
                        && highlights.isEmpty
                    {
                        emptyPulseState
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .refreshable {
                await store.requestRefresh()
            }
            .navigationTitle("Pulse")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    ConnectionToolbarButton(status: store.activeNodeStatus) {
                        store.triggerSelectionHaptic()
                        store.isConnectionSheetPresented = true
                    }
                }
            }
            .navigationDestination(for: PulseSwarmView.self) { swarm in
                SwarmDetailView(store: store, swarm: swarm)
            }
        }
    }

    // MARK: - Top Mesh Status Strip

    private var meshStatusStrip: some View {
        let summary = store.pulse.summary
        let status = store.activeNodeStatus
        let dotColor: Color = {
            switch status {
            case .directQuic:
                return summary.stalledSwarms > 0 ? Theme.statusWarn : Theme.statusOnline
            case .relayQuic:
                return Theme.accent
            case .connecting, .offlineNote:
                return Theme.statusWarn
            case .revoked:
                return Theme.statusError
            case .disconnected, .unpaired:
                return Theme.statusOffline
            }
        }()

        let headlineText: String = {
            if !store.isPaired {
                return "Not paired to a Personal Mesh"
            }
            let nodeWord = summary.onlineNodes == 1 ? "node" : "nodes"
            let swarmWord = summary.activeSwarms == 1 ? "active swarm" : "active swarms"
            return "\(summary.onlineNodes) \(nodeWord) online · \(summary.activeSwarms) \(swarmWord)"
        }()

        return HStack(spacing: Theme.Spacing.md) {
            Circle()
                .fill(dotColor)
                .frame(width: 10, height: 10)

            VStack(alignment: .leading, spacing: 2) {
                Text(headlineText)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                Text("Active: \(store.nodeLabel(for: store.effectiveActiveNodePeerId)) · \(status.shortLabel)")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }

            Spacer()

            if summary.openCards > 0 {
                Text("\(summary.openCards) open")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.accent)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 4)
                    .companionCapsule(fill: Theme.accentSoft, borderColor: Theme.borderSubtle)
            }
        }
        .padding(Theme.Spacing.md)
        .companionCard()
    }

    // MARK: - Interactive Mesh Nodes Section

    private var nodesSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack {
                Text("Nodes")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)
                Spacer()
                if selectedNodeFilterPeerId != nil {
                    Button("Show All") {
                        selectedNodeFilterPeerId = nil
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.accent)
                }
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: Theme.Spacing.sm) {
                    ForEach(store.pulse.nodes) { node in
                        nodePill(node)
                    }
                }
            }
        }
    }

    private func nodePill(_ node: PulseNodeView) -> some View {
        let peerId = node.peerId
        let liveStatus = peerId.isEmpty ? nil : store.connectionManager.status(for: peerId)
        let isSelected = !peerId.isEmpty && (selectedNodeFilterPeerId == peerId || (selectedNodeFilterPeerId == nil && store.effectiveActiveNodePeerId == peerId))
        let transportText: String = {
            if let liveStatus, liveStatus != .disconnected {
                return liveStatus.shortLabel
            }
            if node.transportPath == "direct_quic" {
                if let rtt = node.rttMs { return "Direct · \(rtt)ms" }
                return "Direct"
            }
            if node.transportPath == "relay" {
                if let rtt = node.rttMs { return "Relay · \(rtt)ms" }
                return "Relay"
            }
            return node.status.capitalized
        }()

        let dotColor: Color = {
            if let liveStatus {
                switch liveStatus {
                case .directQuic: return Theme.statusOnline
                case .relayQuic: return Theme.accent
                case .connecting, .offlineNote: return Theme.statusWarn
                case .revoked: return Theme.statusError
                default: break
                }
            }
            return node.status.lowercased() == "online" ? Theme.statusOnline : Theme.statusOffline
        }()

        return Button {
            guard !peerId.isEmpty else { return }
            if selectedNodeFilterPeerId == peerId {
                selectedNodeFilterPeerId = nil
            } else {
                selectedNodeFilterPeerId = peerId
                store.selectActiveNode(peerId)
            }
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 8, height: 8)
                    Text(node.label)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                }
                Text(transportText)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
                Text("\(node.activeWorkers) workers · \(node.shortFingerprint)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, 10)
            .frame(minHeight: Theme.minTapTarget)
            .companionSurface(
                fill: isSelected ? Theme.accentSoft : Theme.bgSurface,
                cornerRadius: Theme.Radius.row,
                borderColor: isSelected ? Theme.accent.opacity(0.45) : Theme.borderSubtle
            )
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Node \(node.label), \(transportText)")
    }

    // MARK: - Project-First Hierarchical Work Section (Active | All)

    private var projectGroupedWorkSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(alignment: .center) {
                Text("Projects & Swarms")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)

                Spacer()

                filterModeSegmentedControl
            }

            if hasHydratedSidebarTree, let tree = store.sidebarTree {
                canonicalSidebarTreeContent(tree)
            } else {
                pulseFallbackGroupedContent
            }
        }
    }

    private var filterModeSegmentedControl: some View {
        HStack(spacing: 2) {
            filterModePill(mode: .active, label: "Active")
            filterModePill(mode: .all, label: "All")
        }
        .padding(2)
        .companionSurface(fill: Theme.bgSurface, cornerRadius: 8, borderColor: Theme.borderSubtle)
    }

    private func filterModePill(mode: SidebarFilterModeDTO, label: String) -> some View {
        let isSelected = activeFilterMode == mode
        return Button {
            store.triggerSelectionHaptic()
            withAnimation(.easeInOut(duration: 0.16)) {
                fallbackFilterMode = mode
                if mode == .all { fallbackShowIdleProjects = true }
                store.setSidebarFilterMode(mode)
            }
        } label: {
            Text(label)
                .font(.caption.weight(isSelected ? .semibold : .medium))
                .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textMuted)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(isSelected ? Theme.bgSelected : Color.clear)
                )
        }
        .buttonStyle(.plain)
    }

    // MARK: Canonical Rust `SidebarTreeViewDTO` View

    @ViewBuilder
    private func canonicalSidebarTreeContent(_ tree: SidebarTreeViewDTO) -> some View {
        let activeProjects = filterProjectsByNode(tree.activeProjects)
        let idleProjects = filterProjectsByNode(tree.idleProjects)
        let standalone = filterSwarmsByNode(
            tree.filterMode == .all
                ? (tree.standaloneActiveSwarms + tree.standaloneIdleSwarms)
                : tree.standaloneActiveSwarms
        )

        if !activeProjects.isEmpty {
            VStack(spacing: Theme.Spacing.sm) {
                ForEach(activeProjects) { project in
                    canonicalProjectCard(project, isMutedIdle: false)
                }
            }
        }

        if !standalone.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text("Standalone Swarms")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)

                VStack(spacing: 0) {
                    ForEach(Array(standalone.enumerated()), id: \.element.id) { index, swarm in
                        if index > 0 { HairlineDivider() }
                        canonicalSwarmNodeRow(swarm)
                    }
                }
                .companionCard()
            }
        }

        if tree.filterMode == .all {
            if !idleProjects.isEmpty {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text("Idle Projects (\(idleProjects.count))")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .textCase(.uppercase)

                    VStack(spacing: Theme.Spacing.sm) {
                        ForEach(idleProjects) { project in
                            canonicalProjectCard(project, isMutedIdle: true)
                        }
                    }
                }
            }
        } else if !idleProjects.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                Button {
                    store.triggerSelectionHaptic()
                    withAnimation(.easeInOut(duration: 0.18)) {
                        store.toggleIdleProjects()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: tree.showIdleProjects ? "chevron.down" : "chevron.right")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(Theme.textMuted)
                        Text("Idle Projects (\(idleProjects.count))")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.textMuted)
                        Spacer()
                    }
                    .padding(.vertical, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if tree.showIdleProjects {
                    VStack(spacing: Theme.Spacing.sm) {
                        ForEach(idleProjects) { project in
                            canonicalProjectCard(project, isMutedIdle: true)
                        }
                    }
                }
            }
        }
    }

    private func canonicalProjectCard(_ project: SidebarProjectGroupDTO, isMutedIdle: Bool) -> some View {
        let isExpanded = !project.collapsed
        let filtered = Self.displayedSwarms(
            for: project,
            isMutedIdle: isMutedIdle,
            nodeFilterPeerId: selectedNodeFilterPeerId,
            fallbackPeerId: fallbackNodePeerId
        )
        let displayedSwarms = filtered.displayed
        let filteredIdleSwarms = filtered.filteredIdle
        let hasNodeFilter = selectedNodeFilterPeerId?.isEmpty == false
        let headerActiveAgentCount = hasNodeFilter
            ? filtered.filteredActive.reduce(0) { $0 + $1.activeMemberCount }
            : project.activeAgentCount
        let headerSwarmCount = hasNodeFilter
            ? (filtered.filteredActive.count + filtered.filteredIdle.count)
            : project.swarms.count

        return VStack(alignment: .leading, spacing: 0) {
            Button {
                store.triggerSelectionHaptic()
                withAnimation(.easeInOut(duration: 0.16)) {
                    store.toggleProjectGroup(slug: project.slug)
                }
            } label: {
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 14)

                    Image(systemName: isExpanded ? "folder.fill" : "folder")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(isMutedIdle ? Theme.textMuted : Theme.textSecondary)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(project.name.isEmpty ? project.slug : project.name)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(isMutedIdle ? Theme.textSecondary : Theme.textPrimary)
                            .lineLimit(1)

                        if let host = project.hostLabel, project.isRemoteOnly, !host.isEmpty {
                            Text(host)
                                .font(.caption2)
                                .foregroundStyle(Theme.textMuted)
                        }
                    }

                    Spacer(minLength: 6)

                    if headerActiveAgentCount > 0 {
                        HStack(spacing: 5) {
                            LiveStateDot(state: "working", size: 6.5)
                            Text("\(headerActiveAgentCount) active")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(Theme.textSecondary)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    } else if headerSwarmCount > 0 {
                        Text("\(headerSwarmCount) \(headerSwarmCount == 1 ? "swarm" : "swarms")")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textMuted)
                    }
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, 12)
                .frame(minHeight: Theme.minTapTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                if !displayedSwarms.isEmpty {
                    HairlineDivider()

                    VStack(spacing: 0) {
                        ForEach(Array(displayedSwarms.enumerated()), id: \.element.id) { index, swarm in
                            if index > 0 { HairlineDivider().padding(.leading, Theme.Spacing.md) }
                            canonicalSwarmNodeRow(swarm)
                        }
                    }
                }

                if !filteredIdleSwarms.isEmpty && !isMutedIdle {
                    HairlineDivider()
                    Button {
                        store.triggerSelectionHaptic()
                        withAnimation(.easeInOut(duration: 0.16)) {
                            store.toggleProjectIdleSwarms(slug: project.slug)
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: project.showIdleSwarms ? "chevron.up" : "clock.arrow.circlepath")
                                .font(.caption2)
                            Text(
                                project.showIdleSwarms
                                    ? "Hide completed swarms"
                                    : "\(filteredIdleSwarms.count) completed \(filteredIdleSwarms.count == 1 ? "swarm" : "swarms")"
                            )
                            .font(.caption.weight(.medium))
                            Spacer()
                        }
                        .foregroundStyle(Theme.textMuted)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 9)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .companionCard(fill: isMutedIdle ? Theme.bgSubtle.opacity(0.6) : Theme.bgSurface)
    }

    private func canonicalSwarmNodeRow(_ swarm: SidebarSwarmNodeDTO) -> some View {
        let pulseTarget = pulseView(for: swarm)
        let previewRows = Array(swarm.visibleRows.prefix(4))
        let swarmState: String = {
            if swarm.workingCount > 0 { return "working" }
            if swarm.waitingCount > 0 { return "waiting" }
            return swarm.isActive ? "working" : "stopped"
        }()

        return VStack(alignment: .leading, spacing: 0) {
            NavigationLink(value: pulseTarget) {
                HStack(spacing: Theme.Spacing.sm) {
                    LiveStateDot(state: swarmState, size: 7.5)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(swarm.title.isEmpty ? swarm.swarmId : swarm.title)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Theme.textPrimary)
                            .lineLimit(1)

                        Text("\(swarm.activeMemberCount)/\(swarm.totalMemberCount) active\(swarm.waitingCount > 0 ? " · \(swarm.waitingCount) waiting" : "")")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(Theme.textSecondary)
                    }

                    Spacer(minLength: 6)

                    UnreadMentionsPill(count: swarm.unreadMentions)

                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, 10)
                .frame(minHeight: Theme.minTapTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if !swarm.collapsed && !previewRows.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(previewRows) { row in
                        inlineAgentPreviewRow(row, swarm: swarm)
                    }
                    if swarm.visibleRows.count > previewRows.count {
                        NavigationLink(value: pulseTarget) {
                            Text("+\(swarm.visibleRows.count - previewRows.count) more agents in Org Tree…")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(Theme.textMuted)
                                .padding(.leading, 26)
                                .padding(.vertical, 5)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.bottom, 8)
            }
        }
    }

    private func inlineAgentPreviewRow(_ row: SwarmTreeRowDTO, swarm: SidebarSwarmNodeDTO) -> some View {
        let peerId = row.hostPeer ?? swarm.hostPeer ?? store.effectiveActiveNodePeerId ?? "local"
        return Button {
            store.triggerSelectionHaptic()
            store.selectChatTarget(
                .agentSession(
                    nodePeerId: peerId,
                    swarmId: swarm.swarmId,
                    agentName: row.name,
                    sessionId: row.sessionId
                ),
                switchToChatTab: true
            )
        } label: {
            HStack(spacing: 0) {
                if row.depth > 0 {
                    SwarmTreeRailView(
                        depth: row.depth,
                        isLastSibling: row.isLastSibling,
                        ancestorContinuations: row.ancestorContinuations,
                        stepWidth: 14
                    )
                }

                HStack(spacing: 6) {
                    LiveStateDot(state: row.state, size: 6)
                    AgentRoleBadge(roleLabel: row.roleLabel, depth: row.depth, compact: true)
                    Text("@\(row.name)")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(row.isRetired ? Theme.textMuted : Theme.textSecondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    UnreadMentionsPill(count: row.unreadMentions)
                }
                .padding(.vertical, 4)
                .padding(.leading, 4)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private static func normalizedPeerId(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty, raw != "local" else { return nil }
        return raw
    }

    static func resolvePulseView(
        for swarm: SidebarSwarmNodeDTO,
        in store: CompanionStore
    ) -> PulseSwarmView {
        let fallbackPeer = store.pulseSourcePeerId ?? store.effectiveActiveNodePeerId
        let targetPeer = normalizedPeerId(swarm.hostPeer) ?? fallbackPeer
        if let existing = store.pulse.swarms.first(where: { candidate in
            guard candidate.swarmId == swarm.swarmId else { return false }
            let candidatePeer = normalizedPeerId(candidate.nodePeerId) ?? fallbackPeer
            return candidatePeer == targetPeer
        }) {
            return existing
        }
        return PulseSwarmView(
            swarmId: swarm.swarmId,
            label: swarm.title.isEmpty ? swarm.swarmId : swarm.title,
            projectSlug: swarm.project,
            nodePeerId: targetPeer,
            coordinatorSessionId: swarm.visibleRows.first(where: { $0.depth == 0 })?.sessionId,
            status: swarm.isActive ? "working" : "idle",
            memberCount: swarm.totalMemberCount,
            activeWorkers: swarm.workingCount,
            openCards: 0,
            stalledCount: swarm.waitingCount
        )
    }

    func pulseView(for swarm: SidebarSwarmNodeDTO) -> PulseSwarmView {
        Self.resolvePulseView(for: swarm, in: store)
    }

    static func filterPulseSwarms(
        _ swarms: [PulseSwarmView],
        nodeFilterPeerId: String?,
        fallbackPeerId: String?
    ) -> [PulseSwarmView] {
        guard let filterId = nodeFilterPeerId, !filterId.isEmpty else {
            return swarms
        }
        return swarms.filter { swarm in
            let resolvedPeer = normalizedPeerId(swarm.nodePeerId) ?? fallbackPeerId
            guard let resolvedPeer, !resolvedPeer.isEmpty else { return false }
            return resolvedPeer == filterId
        }
    }

    static func filterProjects(
        _ projects: [SidebarProjectGroupDTO],
        nodeFilterPeerId: String?,
        fallbackPeerId: String?,
        nodeLabelForPeer: (String) -> String
    ) -> [SidebarProjectGroupDTO] {
        guard let filterId = nodeFilterPeerId, !filterId.isEmpty else { return projects }
        return projects.filter { project in
            let allSwarms = project.swarms.isEmpty
                ? (project.activeSwarms + project.idleSwarms)
                : project.swarms
            if !allSwarms.isEmpty {
                return allSwarms.contains(where: { (normalizedPeerId($0.hostPeer) ?? fallbackPeerId) == filterId })
            }
            if !project.sessions.isEmpty {
                return project.sessions.contains(where: { (normalizedPeerId($0.hostPeer) ?? fallbackPeerId) == filterId })
            }
            if project.isRemoteOnly {
                guard let hostLabel = project.hostLabel, !hostLabel.isEmpty else { return false }
                let targetLabel = nodeLabelForPeer(filterId)
                return hostLabel == filterId || hostLabel.caseInsensitiveCompare(targetLabel) == .orderedSame
            }
            return fallbackPeerId == filterId
        }
    }

    static func filterSwarms(
        _ swarms: [SidebarSwarmNodeDTO],
        nodeFilterPeerId: String?,
        fallbackPeerId: String?
    ) -> [SidebarSwarmNodeDTO] {
        guard let filterId = nodeFilterPeerId, !filterId.isEmpty else { return swarms }
        return swarms.filter { (normalizedPeerId($0.hostPeer) ?? fallbackPeerId) == filterId }
    }

    static func displayedSwarms(
        for project: SidebarProjectGroupDTO,
        isMutedIdle: Bool,
        nodeFilterPeerId: String?,
        fallbackPeerId: String?
    ) -> (displayed: [SidebarSwarmNodeDTO], filteredActive: [SidebarSwarmNodeDTO], filteredIdle: [SidebarSwarmNodeDTO]) {
        let filteredActive = filterSwarms(
            project.activeSwarms,
            nodeFilterPeerId: nodeFilterPeerId,
            fallbackPeerId: fallbackPeerId
        )
        let filteredIdle = filterSwarms(
            project.idleSwarms,
            nodeFilterPeerId: nodeFilterPeerId,
            fallbackPeerId: fallbackPeerId
        )
        let displayed = (project.showIdleSwarms || isMutedIdle)
            ? (filteredActive + filteredIdle)
            : filteredActive
        return (displayed: displayed, filteredActive: filteredActive, filteredIdle: filteredIdle)
    }

    private func filterProjectsByNode(_ projects: [SidebarProjectGroupDTO]) -> [SidebarProjectGroupDTO] {
        Self.filterProjects(
            projects,
            nodeFilterPeerId: selectedNodeFilterPeerId,
            fallbackPeerId: fallbackNodePeerId,
            nodeLabelForPeer: { store.nodeLabel(for: $0) }
        )
    }

    private func filterSwarmsByNode(_ swarms: [SidebarSwarmNodeDTO]) -> [SidebarSwarmNodeDTO] {
        Self.filterSwarms(
            swarms,
            nodeFilterPeerId: selectedNodeFilterPeerId,
            fallbackPeerId: fallbackNodePeerId
        )
    }

    // MARK: Fallback Grouping by `projectSlug` from `store.pulse`

    private struct PulseProjectGroup: Identifiable {
        var id: String { slug }
        let slug: String
        let label: String
        let swarms: [PulseSwarmView]
        let spendUsd: Double?
        let openCards: Int

        var activeWorkers: Int { swarms.reduce(0) { $0 + $1.activeWorkers } }
        var isIdle: Bool { activeWorkers == 0 && swarms.allSatisfy { $0.status.lowercased() != "working" && $0.activeWorkers == 0 } }
    }

    private var groupedPulseProjects: (active: [PulseProjectGroup], idle: [PulseProjectGroup], standalone: [PulseSwarmView]) {
        var swarmsBySlug: [String: [PulseSwarmView]] = [:]
        var standalone: [PulseSwarmView] = []

        for swarm in filteredSwarms {
            if let slug = swarm.projectSlug, !slug.isEmpty {
                swarmsBySlug[slug, default: []].append(swarm)
            } else {
                standalone.append(swarm)
            }
        }

        var groups: [PulseProjectGroup] = []
        var seenSlugs = Set<String>()

        for project in store.pulse.projects {
            seenSlugs.insert(project.slug)
            groups.append(PulseProjectGroup(
                slug: project.slug,
                label: project.label.isEmpty ? project.slug : project.label,
                swarms: swarmsBySlug[project.slug] ?? [],
                spendUsd: project.spendUsd,
                openCards: project.openCards
            ))
        }

        for (slug, swarms) in swarmsBySlug where !seenSlugs.contains(slug) {
            groups.append(PulseProjectGroup(
                slug: slug,
                label: slug,
                swarms: swarms,
                spendUsd: nil,
                openCards: swarms.reduce(0) { $0 + $1.openCards }
            ))
        }

        groups.sort { lhs, rhs in
            if lhs.activeWorkers != rhs.activeWorkers { return lhs.activeWorkers > rhs.activeWorkers }
            return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
        }

        return (
            active: groups.filter { !$0.isIdle },
            idle: groups.filter(\.isIdle),
            standalone: standalone
        )
    }

    @ViewBuilder
    private var pulseFallbackGroupedContent: some View {
        let grouped = groupedPulseProjects

        if !grouped.active.isEmpty {
            VStack(spacing: Theme.Spacing.sm) {
                ForEach(grouped.active) { group in
                    fallbackProjectCard(group, isMutedIdle: false)
                }
            }
        }

        if !grouped.standalone.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text("Standalone Swarms")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)

                VStack(spacing: 0) {
                    ForEach(Array(grouped.standalone.enumerated()), id: \.element.id) { index, swarm in
                        if index > 0 { HairlineDivider() }
                        NavigationLink(value: swarm) {
                            swarmRow(swarm)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .companionCard()
            }
        }

        if fallbackFilterMode == .all {
            if !grouped.idle.isEmpty {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text("Idle Projects (\(grouped.idle.count))")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .textCase(.uppercase)

                    VStack(spacing: Theme.Spacing.sm) {
                        ForEach(grouped.idle) { group in
                            fallbackProjectCard(group, isMutedIdle: true)
                        }
                    }
                }
            }
        } else if !grouped.idle.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                Button {
                    store.triggerSelectionHaptic()
                    withAnimation(.easeInOut(duration: 0.18)) {
                        fallbackShowIdleProjects.toggle()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: fallbackShowIdleProjects ? "chevron.down" : "chevron.right")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(Theme.textMuted)
                        Text("Idle Projects (\(grouped.idle.count))")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.textMuted)
                        Spacer()
                    }
                    .padding(.vertical, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if fallbackShowIdleProjects {
                    VStack(spacing: Theme.Spacing.sm) {
                        ForEach(grouped.idle) { group in
                            fallbackProjectCard(group, isMutedIdle: true)
                        }
                    }
                }
            }
        }
    }

    private func fallbackProjectCard(_ group: PulseProjectGroup, isMutedIdle: Bool) -> some View {
        let isExpanded = !fallbackCollapsedProjectSlugs.contains(group.slug) && !isMutedIdle
            || (isMutedIdle && fallbackExpandedSwarmIds.contains(group.slug))

        return VStack(alignment: .leading, spacing: 0) {
            Button {
                store.triggerSelectionHaptic()
                withAnimation(.easeInOut(duration: 0.16)) {
                    if isMutedIdle {
                        if fallbackExpandedSwarmIds.contains(group.slug) {
                            fallbackExpandedSwarmIds.remove(group.slug)
                        } else {
                            fallbackExpandedSwarmIds.insert(group.slug)
                        }
                    } else {
                        if fallbackCollapsedProjectSlugs.contains(group.slug) {
                            fallbackCollapsedProjectSlugs.remove(group.slug)
                        } else {
                            fallbackCollapsedProjectSlugs.insert(group.slug)
                        }
                    }
                }
            } label: {
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 14)

                    Image(systemName: isExpanded ? "folder.fill" : "folder")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(isMutedIdle ? Theme.textMuted : Theme.textSecondary)

                    Text(group.label)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(isMutedIdle ? Theme.textSecondary : Theme.textPrimary)
                        .lineLimit(1)

                    Spacer(minLength: 6)

                    if group.activeWorkers > 0 {
                        HStack(spacing: 5) {
                            LiveStateDot(state: "working", size: 6.5)
                            Text("\(group.activeWorkers) active")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(Theme.textSecondary)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    } else if let spend = group.spendUsd {
                        Text(String(format: "$%.2f", spend))
                            .font(.caption.monospacedDigit().weight(.medium))
                            .foregroundStyle(Theme.textMuted)
                    }
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, 12)
                .frame(minHeight: Theme.minTapTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded && !group.swarms.isEmpty {
                HairlineDivider()
                VStack(spacing: 0) {
                    ForEach(Array(group.swarms.enumerated()), id: \.element.id) { index, swarm in
                        if index > 0 { HairlineDivider().padding(.leading, Theme.Spacing.md) }
                        NavigationLink(value: swarm) {
                            swarmRow(swarm)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .companionCard(fill: isMutedIdle ? Theme.bgSubtle.opacity(0.6) : Theme.bgSurface)
    }

    private func swarmRow(_ swarm: PulseSwarmView) -> some View {
        let dotState = swarm.stalledCount > 0 ? "waiting" : (swarm.activeWorkers > 0 ? "working" : "stopped")
        return HStack(spacing: Theme.Spacing.md) {
            LiveStateDot(state: dotState, size: 7.5)

            VStack(alignment: .leading, spacing: 2) {
                Text(swarm.label)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                Text("\(swarm.activeWorkers) working · \(swarm.memberCount) members\(swarm.openCards > 0 ? " · \(swarm.openCards) open" : "")")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }

            Spacer()

            Image(systemName: "chevron.right")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, 11)
        .frame(minHeight: Theme.minTapTarget)
        .contentShape(Rectangle())
    }

    // MARK: - Interactive Board Highlights

    private var highlightsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Board Highlights")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            VStack(spacing: 0) {
                ForEach(Array(highlights.enumerated()), id: \.element.id) { index, item in
                    if index > 0 {
                        HairlineDivider()
                    }
                    Button {
                        let preferredPeer = selectedNodeFilterPeerId ?? fallbackNodePeerId
                        let matchingSwarm = store.pulse.swarms.first(where: {
                            $0.swarmId == item.swarmId
                                && (Self.normalizedPeerId($0.nodePeerId) ?? fallbackNodePeerId) == preferredPeer
                        }) ?? store.pulse.swarms.first(where: { $0.swarmId == item.swarmId })
                        let nodeId = Self.normalizedPeerId(matchingSwarm?.nodePeerId) ?? preferredPeer ?? "local"
                        store.selectChatTarget(
                            .swarmBoard(
                                nodePeerId: nodeId,
                                swarmId: item.swarmId,
                                label: matchingSwarm?.label ?? item.swarmId
                            ),
                            switchToChatTab: true
                        )
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: Theme.Spacing.xs) {
                                Text("#\(item.swarmId)")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(Theme.accent)
                                Text("· @\(item.from)")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Theme.textSecondary)
                                Spacer()
                                Text(CalmFormat.relativeTime(fromMs: item.createdAtMs))
                                    .font(.caption2)
                                    .foregroundStyle(Theme.textMuted)
                            }
                            Text(item.summary)
                                .font(.subheadline)
                                .foregroundStyle(Theme.textPrimary)
                                .lineLimit(2)
                                .multilineTextAlignment(.leading)
                        }
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .companionCard()
        }
    }

    // MARK: - Empty State

    private var isDeviceUnpaired: Bool {
        if !store.isPaired {
            return true
        }
        if let onboarding = store.onboardingView,
           (!onboarding.devicePaired || onboarding.emptyState.kind == "device_unpaired")
        {
            return true
        }
        return false
    }

    /// Strict anti-false-green gate: healthy empty pulse state only renders when paired AND healthy.
    private var isHealthyEmptyStateAllowed: Bool {
        guard store.isPaired, let onboarding = store.onboardingView else {
            return false
        }
        return onboarding.healthy
            && onboarding.emptyState.kind != "daemon_offline"
            && onboarding.emptyState.kind != "device_unpaired"
    }

    @ViewBuilder
    private var emptyPulseState: some View {
        if isDeviceUnpaired {
            if let onboarding = store.onboardingView {
                OnboardingStageView(
                    onboarding: onboarding,
                    isCompactIOS: true,
                    callbacks: store.onboardingCallbacks
                )
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    HStack(spacing: Theme.Spacing.sm) {
                        Image(systemName: "iphone.gen3.radiowaves.left.and.right")
                            .font(.title3)
                            .foregroundStyle(Theme.accent)
                        Text("Pair This Device")
                            .font(.headline)
                            .foregroundStyle(Theme.textPrimary)
                    }
                    Text("Scan the epsilon-pair://v3# QR code from Epsilon on your Mac to monitor live mesh nodes, swarms, and agents.")
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)
                    Button {
                        store.triggerSelectionHaptic()
                        store.isConnectionSheetPresented = true
                    } label: {
                        Label("Pair This Device", systemImage: "qrcode.viewfinder")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                            .background(Theme.accentSolid)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
                .padding(Theme.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
                .companionCard()
            }
        } else if !isHealthyEmptyStateAllowed {
            if let onboarding = store.onboardingView {
                OnboardingStageView(
                    onboarding: onboarding,
                    isCompactIOS: true,
                    callbacks: store.onboardingCallbacks
                )
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    HStack(spacing: Theme.Spacing.sm) {
                        Image(systemName: "bolt.slash.circle.fill")
                            .font(.title3)
                            .foregroundStyle(Theme.statusWarn)
                        Text("Paired node offline")
                            .font(.headline)
                            .foregroundStyle(Theme.textPrimary)
                    }
                    Text("Your paired computer is currently unreachable. Pull to refresh or tap Reconnect once it is back online.")
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)
                    Button {
                        store.triggerSelectionHaptic()
                        Task { await store.requestRefresh() }
                    } label: {
                        Label("Reconnect", systemImage: "arrow.clockwise")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                            .background(Theme.accentSolid)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
                .padding(Theme.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
                .companionCard()
            }
        } else {
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                Text("No swarm activity yet")
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)
                Text("Active projects, swarms, and board highlights will appear here as agents run.")
                    .font(.subheadline)
                    .foregroundStyle(Theme.textSecondary)
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
            .companionCard()
        }
    }
}

#Preview("Swarm Pulse") {
    SwarmPulseView(store: .previewDemo(paired: true))
}
#endif
