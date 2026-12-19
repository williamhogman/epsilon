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
    let store: EpsilonStore
    let slug: String

    @State private var copiedField: String?
    @State private var copyResetTask: Task<Void, Never>?

    private var project: ProjectRecord? {
        store.projects.first { $0.slug == slug }
    }

    private var hostingNodes: [MeshGatewayNode] {
        store.meshNodes.filter { node in
            node.projects.contains { $0.slug == slug }
        }
    }

    private var matchingSwarms: [NodeSwarmPair] {
        let repoPath = project?.repoPath
        return store.allSwarms.filter { pair in
            if pair.swarm.project == slug { return true }
            if let repoPath, !repoPath.isEmpty, pair.swarm.baseRepoPath == repoPath {
                return true
            }
            return false
        }
    }

    private struct NodeSessionPair: Identifiable {
        var id: String { "\(node.peerId):\(session.sessionId)" }
        let node: MeshGatewayNode
        let session: SessionSummary
    }

    private var matchingSessions: [NodeSessionPair] {
        let repoPath = project?.repoPath
        var result: [NodeSessionPair] = []
        for node in store.meshNodes {
            for session in node.sessions {
                let matchesSlug = session.projectKey == slug
                let matchesRepo = session.projectKey == nil
                    && repoPath != nil
                    && !repoPath!.isEmpty
                    && session.workspacePath == repoPath
                if matchesSlug || matchesRepo {
                    result.append(NodeSessionPair(node: node, session: session))
                }
            }
        }
        return result.sorted { ($0.session.createdAtMs ?? 0) > ($1.session.createdAtMs ?? 0) }
    }

    private var projectBudget: ProjectBudgetSummary? {
        store.budgets.first { $0.project == slug }
    }

    var body: some View {
        ScrollView {
            if let project {
                VStack(alignment: .leading, spacing: Theme.Spacing.xl) {
                    headerSection(project)
                    metadataSection(project)
                    swarmsSection
                    sessionsSection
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
        .navigationTitle(project?.displayTitle ?? slug)
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    // MARK: - Header

    private func headerSection(_ project: ProjectRecord) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                Image(systemName: "folder.fill")
                    .font(.title3)
                    .foregroundStyle(Theme.accent)
                Text(project.displayTitle)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                EpsilonStatusPill(project.slug, foreground: Theme.accent, background: Theme.accentSoft)
                Spacer()
            }

            HStack(spacing: Theme.Spacing.sm) {
                if !hostingNodes.isEmpty {
                    ForEach(hostingNodes) { node in
                        PeerNodeBadge(
                            label: node.label,
                            isLocal: node.isLocal,
                            isWritable: store.isPeerWritable(node.peerId)
                        )
                    }
                }

                Spacer()

                let activeCount = matchingSwarms.reduce(0) { $0 + $1.swarm.activeMemberCount }
                HStack(spacing: Theme.Spacing.md) {
                    metricChip(label: "Swarms", value: "\(matchingSwarms.count)")
                    metricChip(label: "Active Agents", value: "\(activeCount)")
                    metricChip(label: "Sessions", value: "\(matchingSessions.count)")
                    if let budget = projectBudget {
                        metricChip(label: "Tokens", value: MacTokenFormat.compact(budget.aggregateSpentTotal))
                    }
                }
            }
        }
    }

    private func metricChip(label: String, value: String) -> some View {
        HStack(spacing: 5) {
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

    // MARK: - Metadata Cards

    private func metadataSection(_ project: ProjectRecord) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Configuration & Workspace", symbol: "slider.horizontal.3")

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

                HStack(spacing: Theme.Spacing.sm) {
                    if let model = project.defaultModel {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("Default Model", systemImage: "cpu")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(Theme.textMuted)
                            HStack(spacing: Theme.Spacing.sm) {
                                Text(model.model)
                                    .font(.callout.weight(.medium).monospaced())
                                    .foregroundStyle(Theme.textPrimary)
                                    .lineLimit(1)
                                if let thinking = model.thinkingLevel, !thinking.isEmpty {
                                    EpsilonStatusPill(
                                        "thinking: \(thinking)",
                                        foreground: Theme.accent,
                                        background: Theme.accentSoft
                                    )
                                }
                            }
                        }
                        .padding(Theme.Spacing.md)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .epsilonSurface()
                    }

                    if let policy = project.reflectionPolicy, !policy.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("Reflection Policy", systemImage: "sparkles")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(Theme.textMuted)
                            Text(policy)
                                .font(.callout.weight(.medium))
                                .foregroundStyle(Theme.textPrimary)
                        }
                        .padding(Theme.Spacing.md)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .epsilonSurface()
                    }
                }

                if let mcpPath = project.mcpConfigPath, !mcpPath.isEmpty {
                    copyableMetadataRow(
                        id: "mcp",
                        title: "MCP Config Path",
                        value: mcpPath,
                        symbol: "puzzlepiece.extension",
                        monospaced: true
                    )
                }

                if let skills = project.skillsPaths, !skills.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Skills Paths (\(skills.count))", systemImage: "book.closed")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textMuted)
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(skills, id: \.self) { path in
                                Text(path)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(Theme.textSecondary)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                    .padding(Theme.Spacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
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
        HStack(alignment: .center, spacing: Theme.Spacing.md) {
            VStack(alignment: .leading, spacing: 4) {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textMuted)
                Text(value)
                    .font(monospaced ? .callout.monospaced() : .callout)
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .lineLimit(2)
            }
            Spacer()
            Button {
                copyResetTask?.cancel()
                PlatformClipboard.copy(value)
                copiedField = id
                copyResetTask = Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    guard !Task.isCancelled else { return }
                    if copiedField == id {
                        copiedField = nil
                    }
                }
            } label: {
                Label(copiedField == id ? "Copied" : "Copy", systemImage: copiedField == id ? "checkmark" : "doc.on.doc")
                    .font(.caption.weight(.medium))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface()
    }

    // MARK: - Swarms Across Mesh Nodes

    private var swarmsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Swarms across Mesh Nodes", symbol: "square.stack.3d.up", count: matchingSwarms.count)

            if matchingSwarms.isEmpty {
                emptySectionCard("No swarms recorded for this project across connected mesh nodes.")
            } else {
                VStack(spacing: Theme.Spacing.sm) {
                    ForEach(matchingSwarms) { pair in
                        swarmRow(pair)
                    }
                }
            }
        }
    }

    private func swarmRow(_ pair: NodeSwarmPair) -> some View {
        let tree = store.agentTree(for: pair.swarm, peerId: pair.node.peerId, nodeLabel: pair.node.label)
        let flat = tree.flatMap { $0.flattened() }
        let depthCounts = Dictionary(grouping: flat, by: \.effectiveDepth).mapValues(\.count)
        let sortedDepths = depthCounts.keys.sorted()

        return Button {
            Task {
                await store.navigate(to: .swarm(peerId: pair.node.peerId, swarmId: pair.swarm.swarmId))
            }
        } label: {
            HStack(alignment: .center, spacing: Theme.Spacing.md) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: Theme.Spacing.sm) {
                        LiveStateDot(state: pair.swarm.activeMemberCount > 0 ? "working" : "stopped", size: 8)
                        Text(pair.swarm.title.isEmpty ? pair.swarm.swarmId : pair.swarm.title)
                            .font(.callout.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                            .lineLimit(1)
                        PeerNodeBadge(
                            label: pair.node.label,
                            isLocal: pair.node.isLocal,
                            isWritable: store.isPeerWritable(pair.node.peerId)
                        )
                    }

                    HStack(spacing: Theme.Spacing.sm) {
                        Text(pair.swarm.swarmId)
                            .font(.caption.monospaced())
                            .foregroundStyle(Theme.textMuted)
                            .lineLimit(1)

                        EpsilonStatusPill(
                            "\(pair.swarm.activeMemberCount)/\(pair.swarm.members.count) active",
                            foreground: pair.swarm.activeMemberCount > 0 ? Theme.statusOnline : Theme.textSecondary,
                            background: pair.swarm.activeMemberCount > 0 ? Theme.statusOnlineSoft : Theme.bgSubtle
                        )

                        if !sortedDepths.isEmpty {
                            HStack(spacing: 4) {
                                ForEach(sortedDepths, id: \.self) { depth in
                                    Text("D\(depth): \(depthCounts[depth] ?? 0)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(Theme.textSecondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .epsilonCapsule(fill: Theme.bgSubtle)
                                }
                            }
                        }
                    }
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(Theme.Spacing.md)
            .contentShape(Rectangle())
            .epsilonSurface()
        }
        .buttonStyle(.plain)
    }

    // MARK: - Sessions Across Mesh Nodes

    private var sessionsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            sectionTitle("Sessions across Mesh Nodes", symbol: "bubble.left.and.bubble.right", count: matchingSessions.count)

            if matchingSessions.isEmpty {
                emptySectionCard("No standalone sessions recorded for this project.")
            } else {
                VStack(spacing: Theme.Spacing.sm) {
                    ForEach(matchingSessions) { item in
                        sessionRow(item)
                    }
                }
            }
        }
    }

    private func sessionRow(_ item: NodeSessionPair) -> some View {
        Button {
            Task {
                await store.navigate(
                    to: .session(
                        peerId: item.node.peerId,
                        sessionId: item.session.sessionId,
                        title: item.session.displayTitle
                    )
                )
            }
        } label: {
            HStack(alignment: .center, spacing: Theme.Spacing.md) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: Theme.Spacing.sm) {
                        if let state = item.session.state {
                            LiveStateDot(state: state, size: 7)
                        }
                        Text(item.session.displayTitle)
                            .font(.callout.weight(.medium))
                            .foregroundStyle(Theme.textPrimary)
                            .lineLimit(1)
                        PeerNodeBadge(
                            label: item.node.label,
                            isLocal: item.node.isLocal,
                            isWritable: store.isPeerWritable(item.node.peerId)
                        )
                    }

                    HStack(spacing: Theme.Spacing.sm) {
                        Text(item.session.sessionId)
                            .font(.caption.monospaced())
                            .foregroundStyle(Theme.textMuted)
                            .lineLimit(1)

                        if let state = item.session.state, !state.isEmpty {
                            MemberStatePill(state: state)
                        }
                        if let model = item.session.model?.model, !model.isEmpty {
                            EpsilonStatusPill(model, symbol: "cpu")
                        }
                        if let entries = item.session.entriesCount {
                            Text("\(entries) entries")
                                .font(.caption)
                                .foregroundStyle(Theme.textMuted)
                        }
                    }
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(Theme.Spacing.md)
            .contentShape(Rectangle())
            .epsilonSurface()
        }
        .buttonStyle(.plain)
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
                                        Capsule()
                                            .fill(Theme.bgSubtle)
                                        Capsule()
                                            .fill(Theme.accent)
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
