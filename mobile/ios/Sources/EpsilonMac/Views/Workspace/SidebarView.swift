import EpsilonShared
import SwiftUI

struct SidebarView: View {
    @Environment(\.displayScale) private var displayScale
    @Bindable var store: EpsilonStore

    @State private var isNodesExpanded = true
    @State private var isProjectsExpanded = true
    @State private var isSwarmsExpanded = true
    @State private var collapsedActiveSwarmIds: Set<String> = []
    @State private var expandedInactiveSwarmIds: Set<String> = []

    private var query: String {
        store.sidebarSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var filteredNodes: [MeshGatewayNode] {
        guard !query.isEmpty else { return store.meshNodes }
        return store.meshNodes.filter { node in
            node.label.localizedCaseInsensitiveContains(query)
                || node.peerId.localizedCaseInsensitiveContains(query)
                || (node.trustTier?.localizedCaseInsensitiveContains(query) ?? false)
        }
    }

    private var filteredProjects: [ProjectRecord] {
        guard !query.isEmpty else { return store.projects }
        return store.projects.filter { project in
            project.slug.localizedCaseInsensitiveContains(query)
                || project.displayTitle.localizedCaseInsensitiveContains(query)
                || project.repoPath.localizedCaseInsensitiveContains(query)
        }
    }

    private var filteredSwarms: [NodeSwarmPair] {
        guard !query.isEmpty else { return store.allSwarms }
        return store.allSwarms.filter { pair in
            if pair.swarm.title.localizedCaseInsensitiveContains(query)
                || pair.swarm.swarmId.localizedCaseInsensitiveContains(query)
                || pair.node.label.localizedCaseInsensitiveContains(query)
                || (pair.swarm.project?.localizedCaseInsensitiveContains(query) ?? false) {
                return true
            }
            return pair.swarm.members.values.contains { member in
                member.name.localizedCaseInsensitiveContains(query)
                    || member.state.localizedCaseInsensitiveContains(query)
                    || (member.branch?.localizedCaseInsensitiveContains(query) ?? false)
            }
        }
    }

    private var isChiefOfStaffStreaming: Bool {
        guard store.isSessionStreaming else { return false }
        if store.selection == .chiefOfStaff { return true }
        if let uaSessionId = store.userAgent?.sessionId, !uaSessionId.isEmpty {
            return store.activeSessionId == uaSessionId
        }
        return false
    }

    var body: some View {
        VStack(spacing: 0) {
            searchBar
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.top, Theme.Spacing.sm)
                .padding(.bottom, Theme.Spacing.sm)

            HairlineDivider()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    primaryDestinationsSection
                    meshNodesSection
                    projectsSection
                    swarmsSection
                }
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.md)
            }
        }
        .background(Theme.bgSubtle)
        .navigationSplitViewColumnWidth(min: 250, ideal: 290, max: 370)
    }

    // MARK: - Search Bar

    private var searchBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.textMuted)

            TextField("Filter projects, swarms, agents…", text: $store.sidebarSearchText)
                .textFieldStyle(.plain)
                .font(.callout)
                .foregroundStyle(Theme.textPrimary)

            if !store.sidebarSearchText.isEmpty {
                Button {
                    store.sidebarSearchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }
                .buttonStyle(.plain)
                .help("Clear filter")
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.badge, borderColor: Theme.borderSubtle)
    }

    // MARK: - Primary Destinations

    private var primaryDestinationsSection: some View {
        VStack(spacing: 2) {
            sidebarPrimaryRow(
                title: "Attention Inbox",
                symbol: store.unreadInboxCount > 0 ? "tray.full.fill" : "tray",
                isSelected: store.selection == .inbox
            ) {
                if store.unreadInboxCount > 0 {
                    let badgeBg = store.inboxCounts.needsApproval > 0 ? Theme.statusWarn : Theme.accentSolid
                    Text("\(store.unreadInboxCount)")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(Theme.accentText)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(badgeBg)
                        .clipShape(Capsule())
                }
            } action: {
                Task { await store.navigate(to: .inbox) }
            }

            sidebarPrimaryRow(
                title: "Chief of Staff",
                symbol: "sparkles",
                isSelected: store.selection == .chiefOfStaff
            ) {
                if isChiefOfStaffStreaming {
                    HStack(spacing: 5) {
                        LiveStateDot(state: "working", size: 7)
                        Text("Live")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(Theme.statusOnline)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .epsilonCapsule(fill: Theme.statusOnlineSoft, borderColor: Theme.statusOnline.opacity(0.24))
                }
            } action: {
                Task { await store.navigate(to: .chiefOfStaff) }
            }
        }
    }

    private func sidebarPrimaryRow<Trailing: View>(
        title: String,
        symbol: String,
        isSelected: Bool,
        @ViewBuilder trailing: () -> Trailing,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: symbol)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(isSelected ? Theme.accent : Theme.textSecondary)
                    .frame(width: 18)

                Text(title)
                    .font(.callout.weight(isSelected ? .semibold : .medium))
                    .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textPrimary.opacity(0.92))
                    .lineLimit(1)

                Spacer(minLength: 4)

                trailing()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(isSelected ? Theme.accentSoft : Color.clear)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(isSelected ? Theme.accent.opacity(0.22) : Color.clear, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Mesh Nodes

    private var meshNodesSection: some View {
        let onlineCount = store.meshNodes.filter(\.online).count
        return VStack(alignment: .leading, spacing: 4) {
            collapsibleHeader(
                title: "Mesh Nodes",
                badge: store.meshNodes.isEmpty ? "0" : "\(onlineCount)/\(store.meshNodes.count)",
                isExpanded: $isNodesExpanded
            )

            if isNodesExpanded {
                if store.meshNodes.isEmpty {
                    mutedEmptyRow("No mesh nodes discovered yet.")
                } else if filteredNodes.isEmpty {
                    mutedEmptyRow("No nodes match \"\(query)\".")
                } else {
                    VStack(spacing: 3) {
                        ForEach(filteredNodes) { node in
                            meshNodeRow(node)
                        }
                    }
                }
            }
        }
    }

    private func meshNodeRow(_ node: MeshGatewayNode) -> some View {
        let writable = store.isPeerWritable(node.peerId)
        return HStack(spacing: 6) {
            Circle()
                .fill(node.online ? Theme.statusOnline : Theme.statusOffline)
                .frame(width: 7, height: 7)

            Image(systemName: node.isLocal ? "laptopcomputer" : "server.rack")
                .font(.caption)
                .foregroundStyle(Theme.textMuted)
                .frame(width: 14)

            Text(node.label)
                .font(.caption.weight(.medium))
                .foregroundStyle(node.online ? Theme.textPrimary : Theme.textMuted)
                .lineLimit(1)

            if !writable {
                HStack(spacing: 2) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 8))
                    Text("RO")
                        .font(.system(size: 9, weight: .semibold))
                }
                .foregroundStyle(Theme.statusWarn)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .epsilonCapsule(fill: Theme.statusWarnSoft, borderColor: Theme.statusWarn.opacity(0.25))
            } else if let tier = shortTrustTier(node.trustTier), !node.isLocal {
                Text(tier)
                    .font(.system(size: 9, weight: .medium))
                    .foregroundStyle(Theme.textMuted)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .epsilonCapsule(fill: Theme.bgSurface)
            }

            Spacer(minLength: 4)

            if let rtt = node.rttMs {
                Text("\(rtt)ms")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(Theme.textMuted)
            }

            HStack(spacing: 4) {
                Label("\(node.swarms.count)", systemImage: "square.stack")
                Label("\(node.sessions.count)", systemImage: "bubble.left")
            }
            .font(.caption2.monospacedDigit())
            .foregroundStyle(Theme.textMuted)
            .labelStyle(CompactIconLabelStyle())
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .epsilonSurface(fill: Theme.bgSurface.opacity(0.72), cornerRadius: 7, borderColor: Theme.borderSubtle)
        .help(meshNodeTooltip(node, writable: writable))
    }

    private func shortTrustTier(_ tier: String?) -> String? {
        guard let tier = tier?.lowercased() else { return nil }
        switch tier {
        case "owner_device": return "owner"
        case "dev_server": return "server"
        case "ephemeral_worker": return "worker"
        case "read_only": return "ro"
        default: return tier
        }
    }

    private func meshNodeTooltip(_ node: MeshGatewayNode, writable: Bool) -> String {
        var lines = ["\(node.label) (\(node.isLocal ? "local" : "remote"))"]
        lines.append("Status: \(node.online ? "Online" : "Offline")\(node.healthState.map { " (\($0))" } ?? "")")
        lines.append("Access: \(writable ? "Writable" : "Read-Only")\(node.trustTier.map { " · \($0)" } ?? "")")
        if let rtt = node.rttMs { lines.append("RTT: \(rtt)ms") }
        if let path = node.transportPath { lines.append("Path: \(path)") }
        if let err = node.lastError, !err.isEmpty { lines.append("Last error: \(err)") }
        return lines.joined(separator: "\n")
    }

    // MARK: - Projects

    private var projectsSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            collapsibleHeader(
                title: "Projects",
                badge: "\(filteredProjects.count)",
                isExpanded: $isProjectsExpanded
            )

            if isProjectsExpanded {
                if store.projects.isEmpty {
                    mutedEmptyRow("No projects registered.")
                } else if filteredProjects.isEmpty {
                    mutedEmptyRow("No projects match \"\(query)\".")
                } else {
                    VStack(spacing: 2) {
                        ForEach(filteredProjects) { project in
                            projectRow(project)
                        }
                    }
                }
            }
        }
    }

    private func projectRow(_ project: ProjectRecord) -> some View {
        let isSelected = store.selection == .project(slug: project.slug)
        return Button {
            Task { await store.navigate(to: .project(slug: project.slug)) }
        } label: {
            HStack(spacing: 7) {
                Image(systemName: isSelected ? "folder.fill" : "folder")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(isSelected ? Theme.accent : Theme.textMuted)
                    .frame(width: 15)

                Text(project.displayTitle)
                    .font(.callout.weight(isSelected ? .semibold : .regular))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if project.displayTitle != project.slug {
                    Text(project.slug)
                        .font(.caption2.monospaced())
                        .foregroundStyle(Theme.textMuted)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isSelected ? Theme.accentSoft : Color.clear)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(isSelected ? Theme.accent.opacity(0.22) : Color.clear, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .help(project.repoPath)
    }

    // MARK: - Multi-Layer Agent Tree (Swarms)

    private var swarmsSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            collapsibleHeader(
                title: "Agent Swarms",
                badge: "\(filteredSwarms.count)",
                isExpanded: $isSwarmsExpanded
            )

            if isSwarmsExpanded {
                if store.allSwarms.isEmpty {
                    mutedEmptyRow("No swarms active across the mesh.")
                } else if filteredSwarms.isEmpty {
                    mutedEmptyRow("No swarms or agents match \"\(query)\".")
                } else {
                    VStack(spacing: 6) {
                        ForEach(filteredSwarms) { pair in
                            swarmTreeGroup(pair)
                        }
                    }
                }
            }
        }
    }

    private func isSwarmExpanded(_ pair: NodeSwarmPair) -> Bool {
        if !query.isEmpty { return true }
        if pair.swarm.activeMemberCount > 0 {
            return !collapsedActiveSwarmIds.contains(pair.id)
        } else {
            return expandedInactiveSwarmIds.contains(pair.id)
        }
    }

    private func toggleSwarm(_ pair: NodeSwarmPair) {
        if pair.swarm.activeMemberCount > 0 {
            if collapsedActiveSwarmIds.contains(pair.id) {
                collapsedActiveSwarmIds.remove(pair.id)
            } else {
                collapsedActiveSwarmIds.insert(pair.id)
            }
        } else {
            if expandedInactiveSwarmIds.contains(pair.id) {
                expandedInactiveSwarmIds.remove(pair.id)
            } else {
                expandedInactiveSwarmIds.insert(pair.id)
            }
        }
    }

    private func swarmTreeGroup(_ pair: NodeSwarmPair) -> some View {
        let expanded = isSwarmExpanded(pair)
        let isSelected = store.selection == .swarm(peerId: pair.node.peerId, swarmId: pair.swarm.swarmId)
        let treeRoots = store.agentTree(for: pair.swarm, peerId: pair.node.peerId, nodeLabel: pair.node.label)
        let flatNodes = treeRoots.flatMap { $0.flattened() }

        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        toggleSwarm(pair)
                    }
                } label: {
                    Image(systemName: expanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 18, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(expanded ? "Collapse agent tree" : "Expand agent tree")

                Button {
                    Task {
                        await store.navigate(to: .swarm(peerId: pair.node.peerId, swarmId: pair.swarm.swarmId))
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text(pair.swarm.title.isEmpty ? pair.swarm.swarmId : pair.swarm.title)
                            .font(.callout.weight(isSelected ? .semibold : .medium))
                            .foregroundStyle(Theme.textPrimary)
                            .lineLimit(1)

                        Spacer(minLength: 4)

                        if !pair.node.isLocal {
                            Text(pair.node.label)
                                .font(.system(size: 10, weight: .medium))
                                .foregroundStyle(Theme.textSecondary)
                                .lineLimit(1)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .epsilonCapsule(fill: Theme.bgSurface)
                        }

                        let active = pair.swarm.activeMemberCount
                        let total = pair.swarm.members.count
                        Text("\(active)/\(total)")
                            .font(.caption2.weight(.semibold).monospacedDigit())
                            .foregroundStyle(active > 0 ? Theme.statusOnline : Theme.textMuted)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .epsilonCapsule(
                                fill: active > 0 ? Theme.statusOnlineSoft : Theme.bgSurface,
                                borderColor: active > 0 ? Theme.statusOnline.opacity(0.24) : Theme.borderSubtle
                            )
                    }
                    .padding(.vertical, 5)
                    .padding(.trailing, 8)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.leading, 2)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isSelected ? Theme.accentSoft : Color.clear)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(isSelected ? Theme.accent.opacity(0.24) : Color.clear, lineWidth: 1)
            )

            if expanded && !flatNodes.isEmpty {
                VStack(spacing: 1) {
                    ForEach(flatNodes) { treeNode in
                        sidebarAgentNodeRow(treeNode, swarmPair: pair)
                    }
                }
                .padding(.leading, 10)
            }
        }
    }

    private func sidebarAgentNodeRow(_ node: AgentTreeNode, swarmPair: NodeSwarmPair) -> some View {
        let hairline = 1.0 / max(displayScale, 1.0)
        let indent = CGFloat(node.effectiveDepth) * 12
        let isSelected = isSessionSelected(peerId: node.peerId, sessionId: node.member.sessionId)
        let remoteTag = remoteAgentNodeTag(node: node, swarmPair: swarmPair)
        let isQueryMatch = !query.isEmpty && (
            node.member.name.localizedCaseInsensitiveContains(query)
                || node.member.state.localizedCaseInsensitiveContains(query)
                || (node.member.branch?.localizedCaseInsensitiveContains(query) ?? false)
        )

        return Button {
            Task {
                await store.navigate(
                    to: .session(
                        peerId: node.peerId,
                        sessionId: node.member.sessionId,
                        title: node.member.name
                    )
                )
            }
        } label: {
            HStack(spacing: 6) {
                LiveStateDot(state: node.member.state, size: 7)
                AgentDepthPill(depth: node.effectiveDepth)

                Text(node.member.name)
                    .font(.caption.weight(isSelected || isQueryMatch ? .semibold : .medium))
                    .foregroundStyle(isSelected ? Theme.accent : Theme.textPrimary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if let remoteTag {
                    Text(remoteTag)
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(Theme.textMuted)
                        .lineLimit(1)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .epsilonCapsule(fill: Theme.bgSurface)
                }
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isSelected ? Theme.accentSoft : (isQueryMatch ? Theme.bgElevated : Color.clear))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(isSelected ? Theme.accent.opacity(0.24) : Color.clear, lineWidth: 1)
            )
            .padding(.leading, indent)
            .background(alignment: .leading) {
                if node.effectiveDepth > 0 {
                    ZStack(alignment: .leading) {
                        Color.clear.frame(width: indent)
                        ForEach(0..<node.effectiveDepth, id: \.self) { level in
                            let x = CGFloat(level) * 12 + 5
                            Rectangle()
                                .fill(level == node.effectiveDepth - 1 ? Theme.borderDefault : Theme.borderSubtle)
                                .frame(width: hairline)
                                .offset(x: x)
                        }
                        let tickX = CGFloat(node.effectiveDepth - 1) * 12 + 5
                        Rectangle()
                            .fill(Theme.borderDefault)
                            .frame(width: 6, height: hairline)
                            .offset(x: tickX)
                    }
                    .frame(width: indent)
                }
            }
        }
        .buttonStyle(.plain)
        .help(agentTooltip(node))
    }

    private func remoteAgentNodeTag(node: AgentTreeNode, swarmPair: NodeSwarmPair) -> String? {
        if let hostPeer = node.member.hostPeer,
           !hostPeer.isEmpty,
           hostPeer != swarmPair.node.peerId {
            return store.node(for: hostPeer)?.label ?? CalmFormat.shortDigest(hostPeer)
        }
        if !swarmPair.node.isLocal && !node.nodeLabel.isEmpty {
            return node.nodeLabel
        }
        return nil
    }

    private func agentTooltip(_ node: AgentTreeNode) -> String {
        var lines = ["\(node.member.name) (D\(node.effectiveDepth) · \(node.member.state))"]
        if let branch = node.member.branch, !branch.isEmpty { lines.append("Branch: \(branch)") }
        if let model = node.member.model?.model, !model.isEmpty { lines.append("Model: \(model)") }
        if let mode = node.member.workspaceMode, !mode.isEmpty { lines.append("Workspace: \(mode)") }
        if !node.nodeLabel.isEmpty { lines.append("Node: \(node.nodeLabel)") }
        return lines.joined(separator: "\n")
    }

    private func isSessionSelected(peerId: String, sessionId: String) -> Bool {
        if case .session(let selPeer, let selSession, _) = store.selection {
            return selPeer == peerId && selSession == sessionId
        }
        return false
    }

    // MARK: - Shared Section Helpers

    private func collapsibleHeader(
        title: String,
        badge: String,
        isExpanded: Binding<Bool>
    ) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                isExpanded.wrappedValue.toggle()
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: isExpanded.wrappedValue ? "chevron.down" : "chevron.right")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(Theme.textMuted)
                    .frame(width: 12)

                Text(title.uppercased())
                    .font(.caption2.weight(.semibold))
                    .tracking(0.5)
                    .foregroundStyle(Theme.textMuted)

                Spacer()

                Text(badge)
                    .font(.caption2.weight(.medium).monospacedDigit())
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func mutedEmptyRow(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(Theme.textMuted)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
    }
}

private struct CompactIconLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 2) {
            configuration.icon
            configuration.title
        }
    }
}
