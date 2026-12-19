import EpsilonShared
import SwiftUI

struct SwarmDetailView: View {
    enum SwarmTab: String, CaseIterable, Identifiable {
        case board
        case agents

        var id: String { rawValue }
    }

    @Bindable var store: EpsilonStore
    @State private var selectedTab: SwarmTab = .board
    @State private var isBoardPinnedToBottom: Bool = true
    @State private var boardViewportHeight: CGFloat = 0
    @State private var boardAnchorScrollOffset: CGFloat = 0
    @State private var isBoardJumpSettling: Bool = false
    @State private var boardSettleTask: Task<Void, Never>?
    @State private var isRefreshingSwarm: Bool = false
    @State private var didCopySwarmId: Bool = false
    @State private var copyResetTask: Task<Void, Never>?

    private let boardBottomAnchorId = "board-bottom-anchor"
    private let boardScrollCoordinateSpace = "swarm-board-scroll"

    private var resolvedSwarmId: String? {
        if let id = store.activeSwarmId, !id.isEmpty {
            return id
        }
        if let id = store.activeSwarmRoster?.swarmId, !id.isEmpty {
            return id
        }
        if case .swarm(_, let swarmId) = store.selection {
            return swarmId
        }
        return nil
    }

    private var resolvedPeerId: String {
        if let peerId = store.activeSwarmPeerId, !peerId.isEmpty {
            return peerId
        }
        if case .swarm(let peerId, _) = store.selection, !peerId.isEmpty {
            return peerId
        }
        return "local"
    }

    private var isRemotePeer: Bool {
        store.isRemotePeer(resolvedPeerId)
    }

    private var hostNodeLabel: String {
        if !isRemotePeer {
            return "local"
        }
        return store.node(for: resolvedPeerId)?.label ?? resolvedPeerId
    }

    private var swarmTitle: String {
        if let title = store.activeSwarmRoster?.title, !title.isEmpty {
            return title
        }
        return resolvedSwarmId ?? "Swarm"
    }

    private var activeMemberCount: Int {
        store.activeSwarmRoster?.activeMemberCount ?? 0
    }

    private var totalMemberCount: Int {
        store.activeSwarmRoster?.members.count ?? 0
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            HairlineDivider(color: Theme.borderSubtle)

            switch selectedTab {
            case .board:
                boardTabView
            case .agents:
                agentsTabView
            }
        }
        .background(Theme.bgCanvas)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onDisappear {
            copyResetTask?.cancel()
            boardSettleTask?.cancel()
        }
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                Image(systemName: "person.3.sequence")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(Theme.accent)

                Text(swarmTitle)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                if let swarmId = resolvedSwarmId {
                    swarmIdCopyPill(swarmId)
                }

                Spacer(minLength: Theme.Spacing.sm)

                Button {
                    guard !isRefreshingSwarm else { return }
                    isRefreshingSwarm = true
                    Task {
                        await store.refreshActiveSwarm()
                        isRefreshingSwarm = false
                    }
                } label: {
                    HStack(spacing: 5) {
                        if isRefreshingSwarm {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.caption.weight(.semibold))
                        }
                        Text("Refresh")
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .disabled(isRefreshingSwarm)
                .help("Refresh swarm roster and board")
            }

            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                EpsilonStatusPill(
                    hostNodeLabel,
                    foreground: isRemotePeer ? Theme.accent : Theme.textSecondary,
                    background: isRemotePeer ? Theme.accentSoft : Theme.bgSubtle,
                    symbol: isRemotePeer ? "server.rack" : "laptopcomputer"
                )

                if store.isActiveSwarmWritable {
                    EpsilonStatusPill(
                        "Writable",
                        foreground: Theme.statusOnline,
                        background: Theme.statusOnlineSoft,
                        symbol: "checkmark.circle.fill"
                    )
                } else {
                    EpsilonStatusPill(
                        "Read-Only",
                        foreground: Theme.statusWarn,
                        background: Theme.statusWarnSoft,
                        symbol: "lock.fill"
                    )
                }

                EpsilonStatusPill(
                    "\(activeMemberCount) active / \(totalMemberCount) total",
                    foreground: activeMemberCount > 0 ? Theme.statusOnline : Theme.textSecondary,
                    background: activeMemberCount > 0 ? Theme.statusOnlineSoft : Theme.bgSubtle,
                    symbol: "person.2"
                )

                Spacer(minLength: Theme.Spacing.sm)

                Picker("View", selection: $selectedTab) {
                    Text("Board (\(store.boardMessages.count))").tag(SwarmTab.board)
                    Text("Agents (\(totalMemberCount))").tag(SwarmTab.agents)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 240)
            }
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.md)
        .background(Theme.bgSurface)
    }

    private func swarmIdCopyPill(_ swarmId: String) -> some View {
        Button {
            PlatformClipboard.copy(swarmId)
            copyResetTask?.cancel()
            didCopySwarmId = true
            copyResetTask = Task {
                try? await Task.sleep(for: .seconds(1.5))
                guard !Task.isCancelled else { return }
                didCopySwarmId = false
            }
        } label: {
            HStack(spacing: 4) {
                Text(swarmId)
                    .font(.system(.caption2, design: .monospaced).weight(.medium))
                    .lineLimit(1)
                Image(systemName: didCopySwarmId ? "checkmark" : "doc.on.doc")
                    .font(.caption2.weight(.semibold))
            }
            .foregroundStyle(didCopySwarmId ? Theme.statusOnline : Theme.textMuted)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(didCopySwarmId ? Theme.statusOnlineSoft : Theme.bgSubtle)
            .modifier(
                HairlineCapsuleBorder(
                    color: didCopySwarmId ? Theme.statusOnline.opacity(0.35) : Theme.borderSubtle
                )
            )
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .help(didCopySwarmId ? "Copied swarm ID" : "Copy swarm ID")
    }

    // MARK: - Board Tab

    private var boardTabView: some View {
        let boardScrollInitKey = "\(resolvedSwarmId ?? "none"):\(store.boardMessages.isEmpty)"

        return VStack(spacing: 0) {
            ScrollViewReader { proxy in
                ZStack(alignment: .bottomTrailing) {
                    if store.boardMessages.isEmpty {
                        boardEmptyState
                    } else {
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                                ForEach(store.boardMessages) { message in
                                    SharedBoardMessageRow(message: message)
                                        .id(message.id)
                                }

                                Color.clear
                                    .frame(height: 1)
                                    .id(boardBottomAnchorId)
                            }
                            .padding(.horizontal, Theme.Spacing.lg)
                            .padding(.vertical, Theme.Spacing.lg)
                            .background(
                                GeometryReader { contentGeo in
                                    let frame = contentGeo.frame(in: .named(boardScrollCoordinateSpace))
                                    Color.clear.preference(
                                        key: StickyScrollBoundsKey.self,
                                        value: StickyScrollBounds(minY: frame.minY, maxY: frame.maxY)
                                    )
                                }
                            )
                        }
                        .coordinateSpace(name: boardScrollCoordinateSpace)
                        .scrollDismissesKeyboard(.interactively)
                        .background(
                            GeometryReader { viewportGeo in
                                Color.clear
                                    .onAppear { boardViewportHeight = viewportGeo.size.height }
                                    .onChange(of: viewportGeo.size.height) { _, newHeight in
                                        boardViewportHeight = newHeight
                                    }
                            }
                        )
                        .onPreferenceChange(StickyScrollBoundsKey.self) { bounds in
                            handleBoardScrollBounds(bounds)
                        }
                        .task(id: boardScrollInitKey) {
                            guard !store.boardMessages.isEmpty else { return }
                            await jumpBoardToBottomAfterLayout(proxy, animated: false)
                        }
                    }

                    if !isBoardPinnedToBottom && !store.boardMessages.isEmpty {
                        jumpToLatestButton {
                            Task { @MainActor in
                                await jumpBoardToBottomAfterLayout(proxy, animated: true)
                            }
                        }
                        .padding(.trailing, Theme.Spacing.lg)
                        .padding(.bottom, Theme.Spacing.md)
                        .transition(.opacity.combined(with: .move(edge: .bottom)))
                    }
                }
                .onChange(of: store.activeSwarmId) { _, _ in
                    isBoardPinnedToBottom = true
                    boardAnchorScrollOffset = 0
                }
                .onChange(of: store.boardMessages.count) { _, _ in
                    guard isBoardPinnedToBottom else { return }
                    withAnimation(.easeOut(duration: 0.16)) {
                        proxy.scrollTo(boardBottomAnchorId, anchor: .bottom)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            BoardComposerView(store: store)
        }
    }

    private func handleBoardScrollBounds(_ bounds: StickyScrollBounds?) {
        guard let bounds, boardViewportHeight > 0 else { return }
        let contentHeight = max(0, bounds.maxY - bounds.minY)
        let scrollOffset = max(0, -bounds.minY)
        let distanceFromBottom = bounds.maxY - boardViewportHeight

        if contentHeight <= boardViewportHeight + 4 {
            isBoardPinnedToBottom = true
            boardAnchorScrollOffset = scrollOffset
            return
        }

        if isBoardJumpSettling {
            boardAnchorScrollOffset = max(boardAnchorScrollOffset, scrollOffset)
            return
        }

        if distanceFromBottom <= 48 {
            isBoardPinnedToBottom = true
            boardAnchorScrollOffset = scrollOffset
            return
        }

        if isBoardPinnedToBottom {
            if scrollOffset < boardAnchorScrollOffset - 12 {
                isBoardPinnedToBottom = false
            } else {
                boardAnchorScrollOffset = max(boardAnchorScrollOffset, scrollOffset)
            }
        }
    }

    private func jumpBoardToBottomAfterLayout(_ proxy: ScrollViewProxy, animated: Bool) async {
        isBoardPinnedToBottom = true
        beginBoardJumpSettleWindow()
        await Task.yield()
        if animated {
            withAnimation(.easeOut(duration: 0.2)) {
                proxy.scrollTo(boardBottomAnchorId, anchor: .bottom)
            }
        } else {
            proxy.scrollTo(boardBottomAnchorId, anchor: .bottom)
        }
    }

    private func beginBoardJumpSettleWindow() {
        boardSettleTask?.cancel()
        isBoardJumpSettling = true
        boardSettleTask = Task {
            try? await Task.sleep(for: .milliseconds(220))
            guard !Task.isCancelled else { return }
            isBoardJumpSettling = false
        }
    }

    private var boardEmptyState: some View {
        VStack(spacing: Theme.Spacing.md) {
            Image(systemName: "text.bubble")
                .font(.system(size: 32, weight: .light))
                .foregroundStyle(Theme.textMuted)

            Text("No board messages yet")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            Text(
                store.isActiveSwarmWritable
                    ? "Post an update or @mention an agent below to coordinate this swarm."
                    : "Board messages will appear here once posted to this swarm."
            )
            .font(.callout)
            .foregroundStyle(Theme.textSecondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: 380)
        }
        .padding(Theme.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func jumpToLatestButton(action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text("Jump to latest")
                    .font(.caption.weight(.semibold))
                Image(systemName: "arrow.down")
                    .font(.caption2.weight(.bold))
            }
            .foregroundStyle(Theme.textPrimary)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .epsilonCapsule(fill: Theme.bgElevated, borderColor: Theme.borderDefault)
            .shadow(color: Color.black.opacity(0.08), radius: 6, x: 0, y: 2)
        }
        .buttonStyle(.plain)
    }

    // MARK: - Agents Tab

    private var agentsTabView: some View {
        Group {
            if let roster = store.activeSwarmRoster, !roster.members.isEmpty {
                let roots = store.agentTree(
                    for: roster,
                    peerId: resolvedPeerId,
                    nodeLabel: hostNodeLabel
                )
                let flattenedNodes = roots.flatMap { $0.flattened() }
                let counts = AgentStateSummary(members: Array(roster.members.values))

                ScrollView {
                    VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        metricsStrip(counts)

                        LazyVStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                            ForEach(flattenedNodes) { node in
                                SharedAgentTreeRow(node: node) {
                                    Task {
                                        await store.navigate(
                                            to: .session(
                                                peerId: node.peerId,
                                                sessionId: node.member.sessionId,
                                                title: node.member.name
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.lg)
                    .padding(.vertical, Theme.Spacing.lg)
                }
            } else {
                agentsEmptyState
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func metricsStrip(_ summary: AgentStateSummary) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            metricTile(
                label: "Working",
                count: summary.working,
                accent: Theme.statusOnline,
                softFill: Theme.statusOnlineSoft
            )
            metricTile(
                label: "Waiting",
                count: summary.waiting,
                accent: Theme.statusWarn,
                softFill: Theme.statusWarnSoft
            )
            metricTile(
                label: "Stopped",
                count: summary.stopped,
                accent: Theme.statusOffline,
                softFill: Theme.bgSubtle
            )
            metricTile(
                label: "Killed",
                count: summary.killed,
                accent: Theme.statusError,
                softFill: Theme.statusErrorSoft
            )
        }
    }

    private func metricTile(
        label: String,
        count: Int,
        accent: Color,
        softFill: Color
    ) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Circle()
                .fill(accent)
                .frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 1) {
                Text("\(count)")
                    .font(.headline.monospacedDigit())
                    .foregroundStyle(Theme.textPrimary)
                Text(label)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(Theme.textMuted)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonSurface(
            fill: count > 0 ? softFill : Theme.bgSurface,
            cornerRadius: Theme.Radius.row,
            borderColor: count > 0 ? accent.opacity(0.28) : Theme.borderSubtle
        )
    }

    private var agentsEmptyState: some View {
        VStack(spacing: Theme.Spacing.md) {
            Image(systemName: "person.3")
                .font(.system(size: 32, weight: .light))
                .foregroundStyle(Theme.textMuted)

            Text(store.activeSwarmRoster == nil ? "Loading swarm roster…" : "No agents in this swarm")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            Text("Hierarchical Depth-0, Depth-1, and Depth-2 agents will appear here once the swarm roster loads.")
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 380)
        }
        .padding(Theme.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct AgentStateSummary {
    let working: Int
    let waiting: Int
    let stopped: Int
    let killed: Int

    init(members: [SwarmMember]) {
        var working = 0
        var waiting = 0
        var stopped = 0
        var killed = 0

        for member in members {
            switch member.state.lowercased() {
            case "working", "running", "active":
                working += 1
            case "waiting", "paused", "stalled":
                waiting += 1
            case "killed", "failed", "error":
                killed += 1
            default:
                stopped += 1
            }
        }

        self.working = working
        self.waiting = waiting
        self.stopped = stopped
        self.killed = killed
    }
}
