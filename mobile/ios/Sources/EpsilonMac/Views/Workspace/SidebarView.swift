import EpsilonShared
import SwiftUI

/// Project-first hierarchical workspace sidebar modeled after Claude Desktop, Codex App, and Linear.
///
/// Consumes `store.effectiveSidebarTree` (preferring Rust `SidebarTreeViewDTO` 100% as canonical SSoT
/// with a seamless cold-boot fallback) — zero flat project/swarm splits, zero noisy chrome,
/// semantic color reserved strictly for live status dots.
struct SidebarView: View {
    @Environment(\.displayScale) private var displayScale
    @Bindable var store: EpsilonStore

    @State private var searchDraft: String = ""
    @State private var hoveredProjectSlug: String?
    @State private var hoveredRowId: String?
    @State private var isMeshPopoverPresented: Bool = false

    private var tree: SidebarTreeViewDTO {
        store.effectiveSidebarTree
    }

    private var hasQuery: Bool {
        !tree.sidebarQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var hasApprovalNeeded: Bool {
        store.inboxCounts.needsApproval > 0
    }

    private var visibleStandaloneSwarms: [SidebarSwarmNodeDTO] {
        if tree.filterMode == .all || hasQuery {
            return tree.standaloneActiveSwarms + tree.standaloneIdleSwarms
        }
        return tree.standaloneActiveSwarms
    }

    var body: some View {
        VStack(spacing: 0) {
            // MARK: Top Pinned Navigation
            pinnedNavigationSection
                .padding(.horizontal, 10)
                .padding(.top, 10)
                .padding(.bottom, 8)

            // MARK: Compact Search + Active | All Filter Strip
            searchAndFilterStrip
                .padding(.horizontal, 10)
                .padding(.bottom, 10)

            HairlineDivider(color: Theme.borderSubtle)

            // MARK: Hierarchical Project-First Tree
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 14) {
                    activeProjectsSection

                    if !visibleStandaloneSwarms.isEmpty {
                        standaloneSwarmsSection
                    }

                    if !tree.soloSessions.isEmpty {
                        soloSessionsSection
                    }

                    if tree.filterMode == .all {
                        if !tree.idleProjects.isEmpty {
                            allModeIdleProjectsSection
                        }
                    } else if tree.idleProjectsCount > 0 {
                        idleProjectsDrawerSection
                    }

                    if tree.activeProjects.isEmpty
                        && visibleStandaloneSwarms.isEmpty
                        && tree.soloSessions.isEmpty
                        && (tree.idleProjects.isEmpty || (tree.filterMode == .active && !tree.showIdleProjects))
                    {
                        emptyTreeState
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 12)
            }

            HairlineDivider(color: Theme.borderSubtle)

            // MARK: Quiet Bottom Mesh Status Footer
            meshStatusFooter
        }
        .background(Theme.bgSubtle)
        .navigationSplitViewColumnWidth(min: 256, ideal: 296, max: 380)
        .onAppear {
            if searchDraft != store.sidebarSearchText {
                searchDraft = store.sidebarSearchText
            }
        }
        .onChange(of: store.sidebarSearchText) { _, newValue in
            if searchDraft != newValue {
                searchDraft = newValue
            }
        }
    }

    // MARK: - Top Pinned Navigation

    private var pinnedNavigationSection: some View {
        VStack(spacing: 2) {
            pinnedNavRow(
                id: "nav-cos",
                title: "Chief of Staff",
                symbol: "sparkles",
                isSelected: store.selection == .chiefOfStaff,
                showLiveDot: tree.chiefOfStaffActive,
                badgeCount: 0,
                badgeIsUrgent: false
            ) {
                Task { await store.navigate(to: .chiefOfStaff) }
            }

            pinnedNavRow(
                id: "nav-inbox",
                title: "Inbox",
                symbol: "tray",
                isSelected: store.selection == .inbox,
                showLiveDot: false,
                badgeCount: store.unreadInboxCount,
                badgeIsUrgent: hasApprovalNeeded
            ) {
                Task { await store.navigate(to: .inbox) }
            }
        }
    }

    private func pinnedNavRow(
        id: String,
        title: String,
        symbol: String,
        isSelected: Bool,
        showLiveDot: Bool,
        badgeCount: Int,
        badgeIsUrgent: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let isHovered = hoveredRowId == id

        return Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textSecondary)
                    .frame(width: 18)

                Text(title)
                    .font(.callout.weight(isSelected ? .semibold : .medium))
                    .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textSecondary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if showLiveDot {
                    LiveStateDot(state: "working", size: 7)
                }

                if badgeCount > 0 {
                    Text("\(badgeCount)")
                        .font(.caption2.weight(.semibold).monospacedDigit())
                        .foregroundStyle(badgeIsUrgent ? Theme.statusWarn : Theme.textPrimary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .epsilonCapsule(
                            fill: badgeIsUrgent ? Theme.statusWarnSoft : Theme.bgSelected,
                            borderColor: badgeIsUrgent ? Theme.statusWarn.opacity(0.28) : Theme.borderSubtle
                        )
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6.5)
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isSelected ? Theme.bgSelected : (isHovered ? Theme.bgHover : Color.clear))
            )
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            hoveredRowId = hovering ? id : (hoveredRowId == id ? nil : hoveredRowId)
        }
    }

    // MARK: - Search + Active | All Filter Strip

    private var searchAndFilterStrip: some View {
        HStack(spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(Theme.textMuted)

                TextField("Search…", text: $searchDraft)
                    .textFieldStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(Theme.textPrimary)
                    .onChange(of: searchDraft) { _, newValue in
                        store.setSidebarQuery(newValue)
                    }

                if !searchDraft.isEmpty {
                    Button {
                        searchDraft = ""
                        store.setSidebarQuery("")
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.textMuted)
                    }
                    .buttonStyle(.plain)
                    .help("Clear filter")
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .epsilonSurface(fill: Theme.bgSurface, cornerRadius: 7, borderColor: Theme.borderSubtle)

            filterSegmentedPill
        }
    }

    private var filterSegmentedPill: some View {
        HStack(spacing: 2) {
            filterModeButton(mode: .active, label: "Active")
            filterModeButton(mode: .all, label: "All")
        }
        .padding(2)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: 7, borderColor: Theme.borderSubtle)
    }

    private func filterModeButton(mode: SidebarFilterModeDTO, label: String) -> some View {
        let isSelected = tree.filterMode == mode
        return Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                store.setSidebarFilterMode(mode)
            }
        } label: {
            Text(label)
                .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textMuted)
                .padding(.horizontal, 7)
                .padding(.vertical, 3.5)
                .background(
                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                        .fill(isSelected ? Theme.bgSelected : Color.clear)
                )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Active Projects Section

    @ViewBuilder
    private var activeProjectsSection: some View {
        if !tree.activeProjects.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                sectionEyebrow(
                    title: "Projects",
                    trailing: tree.activeAgentsCount > 0 ? "\(tree.activeAgentsCount) active" : nil
                )

                VStack(alignment: .leading, spacing: 4) {
                    ForEach(tree.activeProjects) { project in
                        projectGroupNode(project, isMutedIdle: false)
                    }
                }
            }
        }
    }

    // MARK: - Project Group Node (Hero Hierarchy)

    private func projectGroupNode(_ project: SidebarProjectGroupDTO, isMutedIdle: Bool) -> some View {
        let isSelected = store.selection == .project(slug: project.slug)
        let isHovered = hoveredProjectSlug == project.slug
        let isExpanded = !project.collapsed
        let hairline = 1.0 / max(displayScale, 1.0)

        return VStack(alignment: .leading, spacing: 2) {
            // Project Header Row
            HStack(spacing: 4) {
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        store.toggleProjectGroup(slug: project.slug)
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 16, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(isExpanded ? "Collapse project" : "Expand project")

                Button {
                    Task { await store.navigate(to: .project(slug: project.slug)) }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: isExpanded ? "folder.fill" : "folder")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(
                                isSelected
                                    ? Theme.textPrimary
                                    : (isMutedIdle ? Theme.textMuted : Theme.textSecondary)
                            )

                        Text(project.name.isEmpty ? project.slug : project.name)
                            .font(.callout.weight(isSelected ? .semibold : .medium))
                            .foregroundStyle(isMutedIdle ? Theme.textSecondary : Theme.textPrimary)
                            .lineLimit(1)

                        if project.isRemoteOnly, let hostLabel = project.hostLabel, !hostLabel.isEmpty {
                            Text(hostLabel)
                                .font(.system(size: 9.5, weight: .medium))
                                .foregroundStyle(Theme.textMuted)
                                .lineLimit(1)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                        }

                        Spacer(minLength: 4)

                        if project.activeAgentCount > 0 {
                            HStack(spacing: 4) {
                                LiveStateDot(state: "working", size: 6)
                                Text("\(project.activeAgentCount)")
                                    .font(.caption2.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(Theme.textSecondary)
                            }
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                        }
                    }
                    .padding(.vertical, 4.5)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if isHovered && !project.repoPath.isEmpty {
                    Button {
                        Task {
                            await store.createSession(inProject: project.slug, repoPath: project.repoPath)
                        }
                    } label: {
                        Image(systemName: "plus")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(Theme.textSecondary)
                            .frame(width: 20, height: 20)
                            .background(Theme.bgSurface)
                            .modifier(HairlineRoundedBorder(cornerRadius: 5, color: Theme.borderSubtle))
                    }
                    .buttonStyle(.plain)
                    .help("New thread in \(project.name.isEmpty ? project.slug : project.name)")
                    .transition(.opacity)
                }
            }
            .padding(.horizontal, 4)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isSelected ? Theme.bgSelected : (isHovered ? Theme.bgHover : Color.clear))
            )
            .onHover { hovering in
                withAnimation(.easeOut(duration: 0.1)) {
                    hoveredProjectSlug = hovering ? project.slug : (hoveredProjectSlug == project.slug ? nil : hoveredProjectSlug)
                }
            }
            .help(project.repoPath.isEmpty ? project.slug : project.repoPath)

            // Expanded Project Children (with clean 1px hairline guide rail)
            if isExpanded {
                VStack(alignment: .leading, spacing: 3) {
                    // 1. Active Swarms
                    ForEach(project.activeSwarms) { swarm in
                        swarmTreeGroup(swarm)
                    }

                    // 2. Direct Threads / Sessions
                    ForEach(project.sessions) { session in
                        directSessionRow(session)
                    }

                    // 3. Folded Completed / Idle Swarms Disclosure
                    if !project.idleSwarms.isEmpty {
                        if project.showIdleSwarms || isMutedIdle {
                            ForEach(project.idleSwarms) { swarm in
                                swarmTreeGroup(swarm)
                            }
                            if !isMutedIdle {
                                disclosureMicroButton(
                                    label: "Hide completed swarms",
                                    symbol: "chevron.up"
                                ) {
                                    store.toggleProjectIdleSwarms(slug: project.slug)
                                }
                            }
                        } else {
                            disclosureMicroButton(
                                label: "\(project.idleSwarms.count) completed \(project.idleSwarms.count == 1 ? "swarm" : "swarms")",
                                symbol: "clock.arrow.circlepath"
                            ) {
                                store.toggleProjectIdleSwarms(slug: project.slug)
                            }
                        }
                    }

                    // Subtle empty state when an idle project is expanded and has zero history
                    if project.activeSwarms.isEmpty && project.sessions.isEmpty && project.idleSwarms.isEmpty {
                        HStack(spacing: 6) {
                            Text("No active threads")
                                .font(.caption2)
                                .foregroundStyle(Theme.textMuted)
                            if !project.repoPath.isEmpty {
                                Button("Start thread") {
                                    Task {
                                        await store.createSession(inProject: project.slug, repoPath: project.repoPath)
                                    }
                                }
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(Theme.textSecondary)
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                    }
                }
                .padding(.leading, 14)
                .overlay(alignment: .leading) {
                    Rectangle()
                        .fill(Theme.treeRail)
                        .frame(width: hairline)
                        .padding(.leading, 11)
                        .padding(.vertical, 2)
                }
            }
        }
    }

    // MARK: - Swarm Node + Inline Agent Tree

    private func swarmTreeGroup(_ swarm: SidebarSwarmNodeDTO) -> some View {
        let peerId = swarm.hostPeer ?? "local"
        let isSelected = store.selection == .swarm(peerId: peerId, swarmId: swarm.swarmId)
        let rowId = "swarm-\(swarm.id)"
        let isHovered = hoveredRowId == rowId
        let isExpanded = !swarm.collapsed
        let swarmState: String = {
            if swarm.workingCount > 0 { return "working" }
            if swarm.waitingCount > 0 { return "waiting" }
            return swarm.isActive ? "working" : "stopped"
        }()

        return VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 4) {
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        store.toggleSwarmGroup(swarmId: swarm.swarmId, hostPeer: swarm.hostPeer)
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 8.5, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 15, height: 20)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(isExpanded ? "Collapse swarm" : "Expand swarm")

                Button {
                    Task {
                        await store.navigate(to: .swarm(peerId: peerId, swarmId: swarm.swarmId))
                    }
                } label: {
                    HStack(spacing: 6) {
                        LiveStateDot(state: swarmState, size: 6.5)

                        Text(swarm.title.isEmpty ? swarm.swarmId : swarm.title)
                            .font(.caption.weight(isSelected ? .semibold : .medium))
                            .foregroundStyle(
                                isSelected
                                    ? Theme.textPrimary
                                    : (swarm.isActive ? Theme.textPrimary : Theme.textSecondary)
                            )
                            .lineLimit(1)

                        Spacer(minLength: 4)

                        if let hostLabel = swarm.hostLabel, !hostLabel.isEmpty {
                            Text(hostLabel)
                                .font(.system(size: 9, weight: .medium))
                                .foregroundStyle(Theme.textMuted)
                                .lineLimit(1)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                        }

                        UnreadMentionsPill(count: swarm.unreadMentions)

                        Text("\(swarm.activeMemberCount)/\(swarm.totalMemberCount)")
                            .font(.system(size: 10, weight: .medium).monospacedDigit())
                            .foregroundStyle(swarm.activeMemberCount > 0 ? Theme.textSecondary : Theme.textMuted)
                    }
                    .padding(.vertical, 4)
                    .padding(.trailing, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.leading, 2)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isSelected ? Theme.bgSelected : (isHovered ? Theme.bgHover : Color.clear))
            )
            .onHover { hovering in
                hoveredRowId = hovering ? rowId : (hoveredRowId == rowId ? nil : hoveredRowId)
            }

            if isExpanded {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(swarm.visibleRows) { row in
                        inlineAgentTreeRow(row, swarm: swarm)
                    }

                    if swarm.hiddenRetiredCount > 0 {
                        disclosureMicroButton(
                            label: "Show \(swarm.hiddenRetiredCount) retired",
                            symbol: "eye"
                        ) {
                            store.toggleRetiredWorkers(swarmId: swarm.swarmId, hostPeer: swarm.hostPeer)
                        }
                        .padding(.leading, 14)
                    } else if swarm.showRetiredWorkers && swarm.retiredCount > 0 {
                        disclosureMicroButton(
                            label: "Hide retired",
                            symbol: "eye.slash"
                        ) {
                            store.toggleRetiredWorkers(swarmId: swarm.swarmId, hostPeer: swarm.hostPeer)
                        }
                        .padding(.leading, 14)
                    }
                }
                .padding(.leading, 8)
            }
        }
    }

    private func inlineAgentTreeRow(_ row: SwarmTreeRowDTO, swarm: SidebarSwarmNodeDTO) -> some View {
        let peerId = row.hostPeer ?? swarm.hostPeer ?? "local"
        let isSelected = isSessionSelected(peerId: peerId, sessionId: row.sessionId)
        let rowId = "agent-\(swarm.id)-\(row.id)"
        let isHovered = hoveredRowId == rowId

        return HStack(spacing: 0) {
            if row.depth > 0 {
                SwarmTreeRailView(
                    depth: row.depth,
                    isLastSibling: row.isLastSibling,
                    ancestorContinuations: row.ancestorContinuations,
                    stepWidth: 13
                )
            }

            HStack(spacing: 5) {
                if row.hasChildren {
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            store.toggleSwarmTreeNode(
                                swarmId: swarm.swarmId,
                                hostPeer: swarm.hostPeer,
                                memberName: row.name
                            )
                        }
                    } label: {
                        Image(systemName: row.isCollapsed ? "chevron.right" : "chevron.down")
                            .font(.system(size: 7.5, weight: .bold))
                            .foregroundStyle(Theme.textMuted)
                            .frame(width: 12, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(row.isCollapsed ? "Expand subtree" : "Collapse subtree")
                }

                Button {
                    Task {
                        await store.navigate(
                            to: .session(peerId: peerId, sessionId: row.sessionId, title: row.name)
                        )
                    }
                } label: {
                    HStack(spacing: 5) {
                        LiveStateDot(state: row.state, size: 6)

                        AgentRoleBadge(roleLabel: row.roleLabel, depth: row.depth, compact: true)

                        Text(row.name)
                            .font(.caption.weight(isSelected ? .semibold : .regular))
                            .foregroundStyle(
                                isSelected
                                    ? Theme.textPrimary
                                    : (row.isRetired ? Theme.textMuted : Theme.textSecondary)
                            )
                            .lineLimit(1)

                        if row.isCollapsed && row.totalDescendantCount > 0 {
                            Text("+\(row.totalDescendantCount)")
                                .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                                .foregroundStyle(Theme.textMuted)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                        }

                        Spacer(minLength: 4)

                        UnreadMentionsPill(count: row.unreadMentions)
                    }
                    .padding(.vertical, 3.5)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 6)
            .background(
                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                    .fill(isSelected ? Theme.bgSelected : (isHovered ? Theme.bgHover : Color.clear))
            )
            .onHover { hovering in
                hoveredRowId = hovering ? rowId : (hoveredRowId == rowId ? nil : hoveredRowId)
            }
        }
        .opacity(row.isRetired ? 0.72 : 1.0)
        .help(agentTooltip(row))
    }

    // MARK: - Direct Session / Thread Row

    private func directSessionRow(_ session: WebSessionSummaryDTO) -> some View {
        let peerId = session.hostPeer ?? "local"
        let isSelected = isSessionSelected(peerId: peerId, sessionId: session.sessionId)
        let rowId = "session-\(session.id)"
        let isHovered = hoveredRowId == rowId
        let displayTitle: String = {
            if let t = session.title?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty {
                return t
            }
            return CalmFormat.shortDigest(session.sessionId)
        }()
        let isRunning = ["streaming", "running", "running_tool", "working", "active"].contains(session.state.lowercased())

        return Button {
            Task {
                await store.navigate(
                    to: .session(peerId: peerId, sessionId: session.sessionId, title: displayTitle)
                )
            }
        } label: {
            HStack(spacing: 6) {
                if isRunning {
                    LiveStateDot(state: "working", size: 6)
                } else {
                    Image(systemName: "bubble.left")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 12)
                }

                Text(displayTitle)
                    .font(.caption.weight(isSelected ? .semibold : .regular))
                    .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textSecondary)
                    .lineLimit(1)

                Spacer(minLength: 4)
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isSelected ? Theme.bgSelected : (isHovered ? Theme.bgHover : Color.clear))
            )
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            hoveredRowId = hovering ? rowId : (hoveredRowId == rowId ? nil : hoveredRowId)
        }
    }

    // MARK: - Standalone Swarms & Unassigned Solo Sessions

    private var standaloneSwarmsSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            sectionEyebrow(title: "Standalone Swarms", trailing: "\(visibleStandaloneSwarms.count)")
            VStack(alignment: .leading, spacing: 3) {
                ForEach(visibleStandaloneSwarms) { swarm in
                    swarmTreeGroup(swarm)
                }
            }
        }
    }

    private var soloSessionsSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            sectionEyebrow(title: "Threads", trailing: "\(tree.soloSessions.count)")
            VStack(alignment: .leading, spacing: 2) {
                ForEach(tree.soloSessions) { session in
                    directSessionRow(session)
                }
            }
        }
    }

    // MARK: - Idle Projects Drawer (Zero Empty-Project Clutter)

    private var idleProjectsDrawerSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    store.toggleIdleProjects()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: tree.showIdleProjects ? "chevron.down" : "chevron.right")
                        .font(.system(size: 8.5, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 12)

                    Text("Idle Projects (\(tree.idleProjectsCount))")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textMuted)

                    Spacer()
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 5)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if tree.showIdleProjects {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(tree.idleProjects) { project in
                        projectGroupNode(project, isMutedIdle: true)
                    }
                }
            }
        }
    }

    private var allModeIdleProjectsSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            sectionEyebrow(title: "Idle Projects", trailing: "\(tree.idleProjects.count)")
            VStack(alignment: .leading, spacing: 3) {
                ForEach(tree.idleProjects) { project in
                    projectGroupNode(project, isMutedIdle: true)
                }
            }
        }
    }

    // MARK: - Quiet Bottom Mesh Status Footer

    private var meshStatusFooter: some View {
        let online = tree.meshNodesTotal > 0 ? tree.meshNodesOnline : store.meshNodes.filter(\.online).count
        let total = tree.meshNodesTotal > 0 ? tree.meshNodesTotal : store.meshNodes.count
        let allOnline = total > 0 && online == total
        let dotState: String = {
            if !store.connectionState.isConnected { return "stopped" }
            if total == 0 { return "working" }
            return allOnline ? "working" : (online > 0 ? "waiting" : "killed")
        }()
        let summaryLabel: String = {
            if !store.connectionState.isConnected {
                return store.connectionState.displayLabel
            }
            if total == 0 {
                return "Local daemon online"
            }
            return "\(online)/\(total) \(total == 1 ? "node" : "nodes") online"
        }()

        return Button {
            isMeshPopoverPresented.toggle()
        } label: {
            HStack(spacing: 7) {
                Circle()
                    .fill(CalmFormat.memberStateColor(dotState))
                    .frame(width: 6.5, height: 6.5)

                Text(summaryLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                Image(systemName: "chevron.up.chevron.down")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .popover(isPresented: $isMeshPopoverPresented, arrowEdge: .top) {
            meshNodesPopover
        }
    }

    private var meshNodesPopover: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Mesh Nodes")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                Spacer()
                Button {
                    Task { await store.refreshAll(refreshRemote: true) }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textSecondary)
                }
                .buttonStyle(.plain)
                .help("Refresh mesh nodes")
            }

            HairlineDivider()

            if store.meshNodes.isEmpty {
                Text("Connected to local daemon. No remote mesh peers configured.")
                    .font(.caption)
                    .foregroundStyle(Theme.textMuted)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(store.meshNodes) { node in
                        let writable = store.isPeerWritable(node.peerId)
                        HStack(spacing: 8) {
                            Circle()
                                .fill(node.online ? Theme.statusOnline : Theme.statusOffline)
                                .frame(width: 7, height: 7)

                            VStack(alignment: .leading, spacing: 1) {
                                HStack(spacing: 5) {
                                    Text(node.label)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(Theme.textPrimary)
                                    if node.isLocal {
                                        Text("local")
                                            .font(.system(size: 9.5, weight: .medium))
                                            .foregroundStyle(Theme.textMuted)
                                    }
                                    if !writable {
                                        Image(systemName: "lock.fill")
                                            .font(.system(size: 9))
                                            .foregroundStyle(Theme.statusWarn)
                                    }
                                }
                                Text("\(node.projects.count) projects · \(node.swarms.count) swarms")
                                    .font(.caption2)
                                    .foregroundStyle(Theme.textMuted)
                            }

                            Spacer()

                            let activeCount = node.swarms.reduce(0) { $0 + $1.activeMemberCount }
                            if activeCount > 0 {
                                Text("\(activeCount) active")
                                    .font(.caption2.weight(.medium).monospacedDigit())
                                    .foregroundStyle(Theme.textSecondary)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
        }
        .padding(12)
        .frame(width: 280)
        .background(Theme.bgElevated)
    }

    // MARK: - Helpers

    private func sectionEyebrow(title: String, trailing: String? = nil) -> some View {
        HStack {
            Text(title.uppercased())
                .font(.system(size: 10, weight: .semibold))
                .tracking(0.6)
                .foregroundStyle(Theme.textMuted)

            Spacer()

            if let trailing, !trailing.isEmpty {
                Text(trailing)
                    .font(.system(size: 10, weight: .medium).monospacedDigit())
                    .foregroundStyle(Theme.textMuted)
            }
        }
        .padding(.horizontal, 6)
        .padding(.bottom, 2)
    }

    private func disclosureMicroButton(
        label: String,
        symbol: String,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                action()
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.system(size: 9, weight: .medium))
                Text(label)
                    .font(.caption2.weight(.medium))
            }
            .foregroundStyle(Theme.textMuted)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var emptyTreeState: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(hasQuery ? "No matches for \"\(tree.sidebarQuery)\"" : "No active projects")
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.textSecondary)

            if hasQuery {
                Button("Clear search") {
                    searchDraft = ""
                    store.setSidebarQuery("")
                }
                .font(.caption2.weight(.medium))
                .foregroundStyle(Theme.textPrimary)
                .buttonStyle(.plain)
            } else if tree.filterMode == .active && tree.idleProjectsCount > 0 {
                Button("Show all \(tree.idleProjectsCount) projects") {
                    store.setSidebarFilterMode(.all)
                }
                .font(.caption2.weight(.medium))
                .foregroundStyle(Theme.textPrimary)
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 10)
    }

    private func isSessionSelected(peerId: String, sessionId: String) -> Bool {
        if case .session(let selPeer, let selSession, _) = store.selection {
            return selPeer == peerId && selSession == sessionId
        }
        return false
    }

    private func agentTooltip(_ row: SwarmTreeRowDTO) -> String {
        var lines: [String] = []
        let role = row.roleLabel.isEmpty ? "D\(row.depth)" : row.roleLabel
        lines.append("@\(row.name) (\(role) · \(row.state))")
        if let branch = row.branch, !branch.isEmpty { lines.append("Branch: \(branch)") }
        if let model = row.model?.model, !model.isEmpty { lines.append("Model: \(model)") }
        if let mode = row.workspaceMode, !mode.isEmpty { lines.append("Workspace: \(mode)") }
        if let parent = row.parent ?? row.spawnedBy, !parent.isEmpty { lines.append("Parent: @\(parent)") }
        return lines.joined(separator: "\n")
    }
}
