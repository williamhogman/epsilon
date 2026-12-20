import EpsilonShared
import SwiftUI

/// Concise token count formatting shared across macOS workspace views (`12.4k`, `1.2M`).
enum MacTokenFormat {
    static func compact(_ tokens: UInt64) -> String {
        if tokens >= 1_000_000_000 {
            return String(format: "%.1fB", Double(tokens) / 1_000_000_000.0)
        } else if tokens >= 1_000_000 {
            return String(format: "%.1fM", Double(tokens) / 1_000_000.0)
        } else if tokens >= 1_000 {
            return String(format: "%.1fk", Double(tokens) / 1_000.0)
        } else {
            return "\(tokens)"
        }
    }

    static func duration(ms: UInt64) -> String {
        let secs = ms / 1000
        if secs < 60 {
            return "\(secs)s"
        } else if secs < 3600 {
            let mins = secs / 60
            let rem = secs % 60
            return rem == 0 ? "\(mins)m" : "\(mins)m \(rem)s"
        } else {
            let hrs = secs / 3600
            let mins = (secs % 3600) / 60
            return mins == 0 ? "\(hrs)h" : "\(hrs)h \(mins)m"
        }
    }
}

struct ProjectOverviewView: View {
    @Bindable var store: EpsilonStore
    let slug: String

    @State private var copiedField: String?
    @State private var copyResetTask: Task<Void, Never>?
    @State private var isNewSwarmPopoverPresented: Bool = false
    @State private var newSwarmTitle: String = ""
    @State private var isCreatingAction: Bool = false

    private var projectGroup: SidebarProjectGroupDTO? {
        store.effectiveSidebarTree.projects.first { $0.slug == slug }
    }

    private var projectRecord: ProjectRecord? {
        store.projects.first { $0.slug == slug }
    }

    private var hostingNodes: [MeshGatewayNode] {
        store.meshNodes.filter { node in
            node.projects.contains { $0.slug == slug }
        }
    }

    private var projectTitle: String {
        if let name = projectGroup?.name, !name.isEmpty { return name }
        return projectRecord?.displayTitle ?? slug
    }

    private var repoPath: String {
        if let path = projectGroup?.repoPath, !path.isEmpty { return path }
        return projectRecord?.repoPath ?? ""
    }

    private var projectBudget: ProjectBudgetSummary? {
        projectGroup?.crossNodeBudget ?? store.budgets.first { $0.project == slug }
    }

    var body: some View {
        ScrollView {
            if projectGroup != nil || projectRecord != nil {
                VStack(alignment: .leading, spacing: Theme.Spacing.xl) {
                    headerSection
                    if let group = projectGroup {
                        activeSwarmsTreeSection(group)
                        directThreadsSection(group)
                        if !group.idleSwarms.isEmpty {
                            completedSwarmsSection(group)
                        }
                    }
                    if let record = projectRecord {
                        metadataSection(record)
                    }
                    if let budget = projectBudget {
                        budgetSection(budget)
                    }
                }
                .padding(Theme.Spacing.xl)
                .frame(maxWidth: 980, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .center)
            } else {
                missingProjectState
            }
        }
        .background(Theme.bgCanvas)
        .navigationTitle(projectTitle)
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    // MARK: - Header & Quick Actions

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                Image(systemName: "folder.fill")
                    .font(.title3)
                    .foregroundStyle(Theme.textSecondary)

                Text(projectTitle)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)

                Text(slug)
                    .font(.caption.weight(.medium).monospaced())
                    .foregroundStyle(Theme.textMuted)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)

                Spacer(minLength: Theme.Spacing.sm)

                if !repoPath.isEmpty {
                    HStack(spacing: 8) {
                        Button {
                            guard !isCreatingAction else { return }
                            isCreatingAction = true
                            Task {
                                await store.createSession(inProject: slug, repoPath: repoPath)
                                isCreatingAction = false
                            }
                        } label: {
                            Label("New Thread", systemImage: "plus.bubble")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Theme.textPrimary)
                                .padding(.horizontal, 11)
                                .padding(.vertical, 6)
                                .epsilonSurface(fill: Theme.bgSurface, cornerRadius: 8, borderColor: Theme.borderDefault)
                        }
                        .buttonStyle(.plain)
                        .disabled(isCreatingAction)

                        Button {
                            isNewSwarmPopoverPresented = true
                        } label: {
                            Label("New Swarm", systemImage: "point.3.connected.trianglepath.dotted")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Theme.accentText)
                                .padding(.horizontal, 11)
                                .padding(.vertical, 6)
                                .background(Theme.textPrimary)
                                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(isCreatingAction)
                        .popover(isPresented: $isNewSwarmPopoverPresented, arrowEdge: .bottom) {
                            newSwarmPopover
                        }
                    }
                }
            }

            HStack(spacing: Theme.Spacing.sm) {
                ForEach(hostingNodes) { node in
                    PeerNodeBadge(
                        label: node.label,
                        isLocal: node.isLocal,
                        isWritable: store.isPeerWritable(node.peerId)
                    )
                }

                Spacer()

                if let group = projectGroup {
                    HStack(spacing: 8) {
                        metricChip(
                            label: "Active Agents",
                            value: "\(group.activeAgentCount)",
                            dotColor: group.activeAgentCount > 0 ? Theme.statusOnline : nil
                        )
                        metricChip(label: "Swarms", value: "\(group.swarms.count)", dotColor: nil)
                        metricChip(label: "Threads", value: "\(group.sessions.count)", dotColor: nil)
                        if let budget = projectBudget {
                            metricChip(label: "Tokens", value: MacTokenFormat.compact(budget.aggregateSpentTotal), dotColor: nil)
                        }
                    }
                }
            }
        }
    }

    private var newSwarmPopover: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Start New Swarm")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)

            Text("Creates an orchestrated swarm bound to \(projectTitle).")
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)

            TextField("Swarm title (e.g. Auth refactor)", text: $newSwarmTitle)
                .textFieldStyle(.roundedBorder)
                .font(.callout)
                .onSubmit {
                    submitNewSwarm()
                }

            HStack {
                Spacer()
                Button("Cancel") {
                    isNewSwarmPopoverPresented = false
                }
                .buttonStyle(.plain)
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.textSecondary)

                Button("Create Swarm") {
                    submitNewSwarm()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(newSwarmTitle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isCreatingAction)
            }
        }
        .padding(14)
        .frame(width: 300)
    }

    private func submitNewSwarm() {
        let title = newSwarmTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty, !repoPath.isEmpty, !isCreatingAction else { return }
        isCreatingAction = true
        isNewSwarmPopoverPresented = false
        newSwarmTitle = ""
        Task {
            await store.createSwarm(inProject: slug, repoPath: repoPath, title: title)
            isCreatingAction = false
        }
    }

    private func metricChip(label: String, value: String, dotColor: Color?) -> some View {
        HStack(spacing: 5) {
            if let dotColor {
                Circle()
                    .fill(dotColor)
                    .frame(width: 6, height: 6)
            }
            Text(value)
                .font(.callout.weight(.semibold).monospacedDigit())
                .foregroundStyle(Theme.textPrimary)
            Text(label)
                .font(.caption)
                .foregroundStyle(Theme.textMuted)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.badge)
    }

    // MARK: - Live Hierarchical Swarms Tree

    private func activeSwarmsTreeSection(_ group: SidebarProjectGroupDTO) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Active Swarms & Org Trees", symbol: "point.3.connected.trianglepath.dotted", count: group.activeSwarms.count)

            if group.activeSwarms.isEmpty {
                emptySectionCard("No active swarms in this project right now. Start a swarm or thread above.")
            } else {
                VStack(spacing: Theme.Spacing.md) {
                    ForEach(group.activeSwarms) { swarm in
                        projectSwarmTreeCard(swarm)
                    }
                }
            }
        }
    }

    private func completedSwarmsSection(_ group: SidebarProjectGroupDTO) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    store.toggleProjectIdleSwarms(slug: group.slug)
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: group.showIdleSwarms ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                    Text("Completed Swarms (\(group.idleSwarms.count))")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textSecondary)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if group.showIdleSwarms {
                VStack(spacing: Theme.Spacing.sm) {
                    ForEach(group.idleSwarms) { swarm in
                        projectSwarmTreeCard(swarm)
                    }
                }
            }
        }
    }

    private func projectSwarmTreeCard(_ swarm: SidebarSwarmNodeDTO) -> some View {
        let peerId = swarm.hostPeer ?? "local"
        let isExpanded = !swarm.collapsed
        let swarmState: String = {
            if swarm.workingCount > 0 { return "working" }
            if swarm.waitingCount > 0 { return "waiting" }
            return swarm.isActive ? "working" : "stopped"
        }()

        return VStack(alignment: .leading, spacing: 0) {
            // Swarm Card Header
            HStack(alignment: .center, spacing: 8) {
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        store.toggleSwarmGroup(swarmId: swarm.swarmId, hostPeer: swarm.hostPeer)
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 22, height: 22)
                        .background(Theme.bgSubtle)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
                .buttonStyle(.plain)

                Button {
                    Task {
                        await store.navigate(to: .swarm(peerId: peerId, swarmId: swarm.swarmId))
                    }
                } label: {
                    HStack(spacing: 8) {
                        LiveStateDot(state: swarmState, size: 7.5)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(swarm.title.isEmpty ? swarm.swarmId : swarm.title)
                                .font(.callout.weight(.semibold))
                                .foregroundStyle(Theme.textPrimary)
                                .lineLimit(1)

                            Text("\(swarm.activeMemberCount)/\(swarm.totalMemberCount) active · \(swarm.workingCount) working · \(swarm.waitingCount) waiting")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(Theme.textMuted)
                        }

                        Spacer(minLength: 6)

                        if let hostLabel = swarm.hostLabel, !hostLabel.isEmpty {
                            PeerNodeBadge(label: hostLabel, isLocal: false, isWritable: store.isPeerWritable(peerId))
                        }

                        UnreadMentionsPill(count: swarm.unreadMentions)

                        Text("Open Swarm")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(Theme.Spacing.md)

            if isExpanded && !swarm.visibleRows.isEmpty {
                HairlineDivider(color: Theme.borderSubtle)

                VStack(alignment: .leading, spacing: 0) {
                    ForEach(swarm.visibleRows) { row in
                        SharedSwarmTreeRowCard(
                            row: row,
                            remoteNodeLabel: row.hostPeer.flatMap { store.isRemotePeer($0) ? (store.node(for: $0)?.label ?? CalmFormat.shortDigest($0)) : nil },
                            isSelected: false,
                            onToggleCollapse: row.hasChildren ? {
                                store.toggleSwarmTreeNode(
                                    swarmId: swarm.swarmId,
                                    hostPeer: swarm.hostPeer,
                                    memberName: row.name
                                )
                            } : nil
                        ) {
                            let targetPeer = row.hostPeer ?? peerId
                            Task {
                                await store.navigate(
                                    to: .session(peerId: targetPeer, sessionId: row.sessionId, title: row.name)
                                )
                            }
                        }
                    }

                    if swarm.hiddenRetiredCount > 0 {
                        Button {
                            withAnimation(.easeInOut(duration: 0.14)) {
                                store.toggleRetiredWorkers(swarmId: swarm.swarmId, hostPeer: swarm.hostPeer)
                            }
                        } label: {
                            Label("Show \(swarm.hiddenRetiredCount) retired agents", systemImage: "eye")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(Theme.textMuted)
                                .padding(.top, 6)
                        }
                        .buttonStyle(.plain)
                    } else if swarm.showRetiredWorkers && swarm.retiredCount > 0 {
                        Button {
                            withAnimation(.easeInOut(duration: 0.14)) {
                                store.toggleRetiredWorkers(swarmId: swarm.swarmId, hostPeer: swarm.hostPeer)
                            }
                        } label: {
                            Label("Hide retired agents", systemImage: "eye.slash")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(Theme.textMuted)
                                .padding(.top, 6)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, Theme.Spacing.sm)
                .background(Theme.bgCanvas.opacity(0.45))
            }
        }
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }

    // MARK: - Direct Threads / Sessions

    private func directThreadsSection(_ group: SidebarProjectGroupDTO) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Threads", symbol: "bubble.left.and.bubble.right", count: group.sessions.count)

            if group.sessions.isEmpty {
                emptySectionCard("No standalone threads in this project yet.")
            } else {
                VStack(spacing: Theme.Spacing.xs + 2) {
                    ForEach(group.sessions) { session in
                        directThreadCard(session)
                    }
                }
            }
        }
    }

    private func directThreadCard(_ session: WebSessionSummaryDTO) -> some View {
        let peerId = session.hostPeer ?? "local"
        let title = (session.title?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? CalmFormat.shortDigest(session.sessionId)
        let isRunning = ["streaming", "running", "running_tool", "working", "active"].contains(session.state.lowercased())

        return Button {
            Task {
                await store.navigate(to: .session(peerId: peerId, sessionId: session.sessionId, title: title))
            }
        } label: {
            HStack(spacing: 10) {
                if isRunning {
                    LiveStateDot(state: "working", size: 7)
                } else {
                    Image(systemName: "bubble.left")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.callout.weight(.medium))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(1)

                    HStack(spacing: 8) {
                        Text(CalmFormat.shortDigest(session.sessionId))
                            .font(.caption2.monospaced())
                            .foregroundStyle(Theme.textMuted)

                        if let model = session.model?.model, !model.isEmpty {
                            Text(model)
                                .font(.caption2)
                                .foregroundStyle(Theme.textSecondary)
                        }
                    }
                }

                Spacer()

                if let hostPeer = session.hostPeer, store.isRemotePeer(hostPeer) {
                    PeerNodeBadge(
                        label: store.node(for: hostPeer)?.label ?? CalmFormat.shortDigest(hostPeer),
                        isLocal: false,
                        isWritable: store.isPeerWritable(hostPeer)
                    )
                }

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, 10)
            .contentShape(Rectangle())
            .epsilonSurface()
        }
        .buttonStyle(.plain)
    }

    // MARK: - Workspace Metadata

    private func metadataSection(_ project: ProjectRecord) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Workspace Configuration", symbol: "slider.horizontal.3")

            VStack(spacing: Theme.Spacing.sm) {
                copyableMetadataRow(
                    id: "repo",
                    title: "Repository Path",
                    value: project.repoPath,
                    symbol: "folder",
                    monospaced: true
                )

                if let remote = project.canonicalGitRemote, !remote.isEmpty {
                    copyableMetadataRow(
                        id: "remote",
                        title: "Canonical Git Remote",
                        value: remote,
                        symbol: "arrow.triangle.branch",
                        monospaced: true
                    )
                }

                if let model = project.defaultModel {
                    HStack(spacing: Theme.Spacing.sm) {
                        VStack(alignment: .leading, spacing: 5) {
                            Label("Default Model", systemImage: "cpu")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(Theme.textMuted)
                            HStack(spacing: 8) {
                                Text(model.model)
                                    .font(.callout.weight(.medium).monospaced())
                                    .foregroundStyle(Theme.textPrimary)
                                if let thinking = model.thinkingLevel, !thinking.isEmpty {
                                    Text("thinking: \(thinking)")
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(Theme.textSecondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                                }
                            }
                        }
                        Spacer()
                    }
                    .padding(Theme.Spacing.md)
                    .epsilonSurface()
                }
            }
        }
    }

    private func copyableMetadataRow(
        id: String,
        title: String,
        value: String,
        symbol: String,
        monospaced: Bool
    ) -> some View {
        let isCopied = copiedField == id
        return HStack(spacing: Theme.Spacing.md) {
            VStack(alignment: .leading, spacing: 4) {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textMuted)
                Text(value)
                    .font(monospaced ? .callout.monospaced() : .callout)
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer()
            Button {
                PlatformClipboard.copy(value)
                copyResetTask?.cancel()
                copiedField = id
                copyResetTask = Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    guard !Task.isCancelled else { return }
                    copiedField = nil
                }
            } label: {
                Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isCopied ? Theme.statusOnline : Theme.textSecondary)
                    .frame(width: 26, height: 26)
                    .background(Theme.bgSubtle)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            .buttonStyle(.plain)
            .help("Copy \(title)")
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface()
    }

    // MARK: - Token Budget

    private func budgetSection(_ budget: ProjectBudgetSummary) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Token Budget", symbol: "gauge.with.dots.needle.bottom.50percent")

            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                HStack(spacing: Theme.Spacing.lg) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Aggregate Spent")
                            .font(.caption)
                            .foregroundStyle(Theme.textMuted)
                        Text(MacTokenFormat.compact(budget.aggregateSpentTotal))
                            .font(.title3.weight(.semibold).monospacedDigit())
                            .foregroundStyle(Theme.textPrimary)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Local Node Spent")
                            .font(.caption)
                            .foregroundStyle(Theme.textMuted)
                        Text(MacTokenFormat.compact(budget.localSpentTotal))
                            .font(.title3.weight(.semibold).monospacedDigit())
                            .foregroundStyle(Theme.textSecondary)
                    }

                    Spacer()
                }

                if !budget.perNode.isEmpty {
                    HairlineDivider()

                    VStack(spacing: Theme.Spacing.sm) {
                        ForEach(budget.perNode) { entry in
                            let share = budget.aggregateSpentTotal > 0
                                ? min(1.0, Double(entry.spentTotalTokens) / Double(budget.aggregateSpentTotal))
                                : 0.0

                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(entry.peerLabel)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(Theme.textPrimary)
                                    Spacer()
                                    Text("in \(MacTokenFormat.compact(entry.spentPromptTokens)) · out \(MacTokenFormat.compact(entry.spentOutputTokens))")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(Theme.textMuted)
                                    Text(MacTokenFormat.compact(entry.spentTotalTokens))
                                        .font(.caption.weight(.semibold).monospacedDigit())
                                        .foregroundStyle(Theme.textPrimary)
                                }

                                GeometryReader { geo in
                                    ZStack(alignment: .leading) {
                                        Capsule().fill(Theme.bgSubtle)
                                        Capsule()
                                            .fill(Theme.textSecondary)
                                            .frame(width: max(4, geo.size.width * share))
                                    }
                                }
                                .frame(height: 5)
                            }
                        }
                    }
                }
            }
            .padding(Theme.Spacing.md)
            .epsilonSurface()
        }
    }

    // MARK: - Helpers

    private func sectionTitle(_ title: String, symbol: String, count: Int? = nil) -> some View {
        HStack(spacing: 6) {
            Image(systemName: symbol)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
            if let count {
                Text("\(count)")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .epsilonCapsule(fill: Theme.bgSubtle)
            }
        }
    }

    private func emptySectionCard(_ message: String) -> some View {
        Text(message)
            .font(.callout)
            .foregroundStyle(Theme.textMuted)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.md)
            .epsilonSurface(fill: Theme.bgSubtle)
    }

    private var missingProjectState: some View {
        VStack(spacing: Theme.Spacing.md) {
            Image(systemName: "folder.badge.questionmark")
                .font(.system(size: 32))
                .foregroundStyle(Theme.textMuted)
            Text("Project \"\(slug)\" not found")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)
            Text("This project is not currently registered on the local daemon or any online mesh peer.")
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 400)
            Button("Refresh Mesh") {
                Task { await store.refreshAll(refreshRemote: true) }
            }
            .buttonStyle(.bordered)
        }
        .frame(maxWidth: .infinity, minHeight: 320)
        .padding(Theme.Spacing.xl)
    }
}
