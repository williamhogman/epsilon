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

    private var filteredSwarms: [PulseSwarmView] {
        guard let filterId = selectedNodeFilterPeerId, !filterId.isEmpty else {
            return store.pulse.swarms
        }
        return store.pulse.swarms.filter { swarm in
            guard let nodePeer = swarm.nodePeerId, !nodePeer.isEmpty else { return true }
            return nodePeer == filterId
        }
    }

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

                    if !filteredSwarms.isEmpty || !store.pulse.projects.isEmpty {
                        activeWorkSection
                    }

                    if !highlights.isEmpty {
                        highlightsSection
                    }

                    if store.pulse.nodes.isEmpty
                        && filteredSwarms.isEmpty
                        && store.pulse.projects.isEmpty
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

    // MARK: - Active Swarms & Projects

    private var activeWorkSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Active Swarms")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            if !filteredSwarms.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(filteredSwarms.enumerated()), id: \.element.id) { index, swarm in
                        if index > 0 {
                            HairlineDivider()
                        }
                        NavigationLink(value: swarm) {
                            swarmRow(swarm)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .companionCard()
            }

            if !store.pulse.projects.isEmpty {
                Text("Projects")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                    .textCase(.uppercase)
                    .padding(.top, Theme.Spacing.xs)

                VStack(spacing: 0) {
                    ForEach(Array(store.pulse.projects.enumerated()), id: \.element.id) { index, project in
                        if index > 0 {
                            HairlineDivider()
                        }
                        projectRow(project)
                    }
                }
                .companionCard()
            }
        }
    }

    private func swarmRow(_ swarm: PulseSwarmView) -> some View {
        HStack(spacing: Theme.Spacing.md) {
            Circle()
                .fill(swarm.stalledCount > 0 ? Theme.statusWarn : (swarm.activeWorkers > 0 ? Theme.statusOnline : Theme.statusOffline))
                .frame(width: 9, height: 9)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(swarm.label)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                    if let slug = swarm.projectSlug, !slug.isEmpty {
                        Text(slug)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textMuted)
                    }
                }
                Text("\(swarm.activeWorkers) working · \(swarm.memberCount) members\(swarm.openCards > 0 ? " · \(swarm.openCards) open" : "")")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }

            Spacer()

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, 12)
        .frame(minHeight: Theme.minTapTarget)
        .contentShape(Rectangle())
    }

    private func projectRow(_ project: PulseProjectView) -> some View {
        HStack(spacing: Theme.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                Text(project.label)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                Text("\(project.activeSwarms) active · \(project.openCards) open cards")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }
            Spacer()
            if let spend = project.spendUsd {
                Text(String(format: "$%.2f", spend))
                    .font(.caption.monospacedDigit().weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
            }
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, 12)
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
                        let matchingSwarm = store.pulse.swarms.first(where: { $0.swarmId == item.swarmId })
                        let nodeId = matchingSwarm?.nodePeerId ?? store.effectiveActiveNodePeerId ?? "local"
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
