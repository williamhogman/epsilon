import SwiftUI

/// Tab 3: Glanceable Swarm Pulse showing mesh nodes, active projects & swarms,
/// and 3–5 calm board highlights without raw hex PeerId walls (`[D72]`, `[D81]`).
struct SwarmPulseView: View {
    @Bindable var store: CompanionStore
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var highlights: [PulseBoardHighlightView] {
        Array(store.pulse.boardHighlights.prefix(5))
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    meshStatusStrip

                    if !store.pulse.nodes.isEmpty {
                        nodesSection
                    }

                    if !store.pulse.swarms.isEmpty || !store.pulse.projects.isEmpty {
                        activeWorkSection
                    }

                    if !highlights.isEmpty {
                        highlightsSection
                    }

                    if store.pulse.nodes.isEmpty &&
                        store.pulse.swarms.isEmpty &&
                        store.pulse.projects.isEmpty &&
                        highlights.isEmpty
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
            .navigationTitle("Swarm Pulse")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    ConnectionToolbarButton(state: store.connectionState) {
                        store.triggerSelectionHaptic()
                        store.isPairingSheetPresented = true
                    }
                }
            }
        }
    }

    // MARK: - Top Mesh Status Strip

    private var meshStatusStrip: some View {
        let summary = store.pulse.summary
        let dotColor: Color = {
            switch store.connectionState {
            case .connected:
                return summary.stalledSwarms > 0 ? Theme.statusWarn : Theme.statusOnline
            case .reconnecting:
                return Theme.statusWarn
            case .offline, .unpaired:
                return Theme.statusOffline
            }
        }()

        let headlineText: String = {
            if !store.isPaired {
                return "Not paired to a swarm"
            }
            let nodeWord = summary.onlineNodes == 1 ? "node" : "nodes"
            let swarmWord = summary.activeSwarms == 1 ? "active swarm" : "active swarms"
            return "\(summary.onlineNodes) \(nodeWord) online · \(summary.activeSwarms) \(swarmWord)"
        }()

        let syncText: String = {
            guard let date = store.lastSyncDate else {
                return store.connectionState.shortLabel
            }
            let ms = UInt64(max(0, date.timeIntervalSince1970 * 1000.0))
            return "Synced \(CalmFormat.relativeTime(fromMs: ms))"
        }()

        return HStack(spacing: Theme.Spacing.md) {
            Circle()
                .fill(dotColor)
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 2) {
                Text(headlineText)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                Text(syncText)
                    .font(.caption)
                    .foregroundStyle(Theme.textMuted)
            }

            Spacer(minLength: Theme.Spacing.sm)
        }
        .padding(Theme.Spacing.lg)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.card,
            borderColor: Theme.borderSubtle
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(store.connectionState.accessibilityLabel). \(headlineText). \(syncText)")
    }

    // MARK: - Mesh Nodes

    private var nodesSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Mesh Nodes")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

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
        let isOnline = node.status.lowercased() == "online"
        let dotColor = isOnline ? Theme.statusOnline : Theme.statusOffline

        return HStack(spacing: Theme.Spacing.sm) {
            Circle()
                .fill(dotColor)
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)

            Text(node.label)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Theme.textPrimary)

            Text(node.role)
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, 2)
                .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .frame(minHeight: Theme.minTapTarget)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(node.label), \(node.role), \(isOnline ? "online" : "offline"), \(node.activeWorkers) active workers"
        )
    }

    // MARK: - Active Projects & Swarms

    private var activeWorkSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Active Projects & Swarms")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            VStack(spacing: Theme.Spacing.sm) {
                ForEach(store.pulse.swarms) { swarm in
                    swarmRow(swarm)
                }

                if store.pulse.swarms.isEmpty {
                    ForEach(store.pulse.projects) { project in
                        projectRow(project)
                    }
                }
            }
        }
    }

    private func swarmRow(_ swarm: PulseSwarmView) -> some View {
        let isStalled = swarm.stalledCount > 0 || swarm.status.lowercased() == "stalled"
        let statusText = isStalled ? "Stalled" : "\(swarm.activeWorkers) active"

        return ViewThatFits(in: .horizontal) {
            HStack(spacing: Theme.Spacing.md) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(swarm.label)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.textPrimary)
                    if let project = swarm.projectSlug, !project.isEmpty {
                        Text("\(project) · \(swarm.swarmId)")
                            .font(.caption)
                            .foregroundStyle(Theme.textSecondary)
                    } else {
                        Text(swarm.swarmId)
                            .font(.caption)
                            .foregroundStyle(Theme.textSecondary)
                    }
                }
                Spacer(minLength: Theme.Spacing.sm)
                swarmBadge(text: statusText, isStalled: isStalled)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(swarm.label)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                swarmBadge(text: statusText, isStalled: isStalled)
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(swarm.label), \(swarm.projectSlug ?? swarm.swarmId), \(statusText)")
    }

    private func swarmBadge(text: String, isStalled: Bool) -> some View {
        Text(text)
            .font(.caption.weight(.medium))
            .foregroundStyle(isStalled ? Theme.statusWarn : Theme.statusOnline)
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, Theme.Spacing.xs)
            .companionCapsule(
                fill: isStalled ? Theme.statusWarnSoft : Theme.statusOnlineSoft,
                borderColor: Theme.borderSubtle
            )
    }

    private func projectRow(_ project: PulseProjectView) -> some View {
        HStack(spacing: Theme.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                Text(project.label)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                Text(project.slug)
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }
            Spacer(minLength: Theme.Spacing.sm)
            Text("\(project.activeSwarms) swarms")
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .accessibilityElement(children: .combine)
    }

    // MARK: - Recent Board Highlights

    private var highlightsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Recent Board Highlights")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            VStack(spacing: Theme.Spacing.sm) {
                ForEach(highlights) { item in
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        HStack(spacing: Theme.Spacing.sm) {
                            Text("@\(item.from)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Theme.accent)
                            Spacer(minLength: Theme.Spacing.sm)
                            Text(CalmFormat.relativeTime(fromMs: item.createdAtMs))
                                .font(.caption)
                                .foregroundStyle(Theme.textMuted)
                        }

                        Text(item.summary)
                            .font(.subheadline)
                            .foregroundStyle(Theme.textPrimary)
                            .lineLimit(2)
                    }
                    .padding(Theme.Spacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderSubtle
                    )
                    .accessibilityElement(children: .combine)
                    .accessibilityLabel(
                        "\(item.from), \(item.summary), \(CalmFormat.relativeTime(fromMs: item.createdAtMs))"
                    )
                }
            }
        }
    }

    // MARK: - Empty State

    private var emptyPulseState: some View {
        VStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "waveform.path.ecg")
                .font(.largeTitle)
                .foregroundStyle(Theme.textMuted)
                .accessibilityHidden(true)

            Text(store.isPaired ? "Waiting for pulse" : "No swarm connected")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            Text(
                store.isPaired
                    ? "Pull down to sync mesh nodes and active swarms."
                    : "Pair this device to monitor your mesh and active swarms."
            )
            .font(.subheadline)
            .foregroundStyle(Theme.textSecondary)
            .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 48)
    }
}

#Preview("Swarm Pulse") {
    SwarmPulseView(store: .previewDemo(paired: true))
}
