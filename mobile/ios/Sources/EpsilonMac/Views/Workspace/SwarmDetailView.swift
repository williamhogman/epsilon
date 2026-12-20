import EpsilonShared
import SwiftUI

struct SwarmDetailView: View {
    enum SwarmTab: String, CaseIterable, Identifiable {
        case orgTree
        case split
        case board

        var id: String { rawValue }
    }

    @Bindable var store: EpsilonStore
    @State private var selectedTab: SwarmTab = .split
    @State private var hasUserSelectedTab: Bool = false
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

    private var resolvedRoster: AgentsRosterViewDTO? {
        guard let swarmId = resolvedSwarmId else { return nil }
        return store.effectiveAgentsRoster(swarmId: swarmId, peerId: resolvedPeerId)
    }

    private var swarmTitle: String {
        if let title = resolvedRoster?.swarmTitle, !title.isEmpty {
            return title
        }
        if let title = store.activeSwarmRoster?.title, !title.isEmpty {
            return title
        }
        return resolvedSwarmId ?? "Swarm"
    }

    private var activeMemberCount: Int {
        resolvedRoster?.activeCount ?? store.activeSwarmRoster?.activeMemberCount ?? 0
    }

    private var totalMemberCount: Int {
        resolvedRoster?.totalCount ?? store.activeSwarmRoster?.members.count ?? 0
    }

    var body: some View {
        GeometryReader { geo in
            let canSplit = geo.size.width >= 920
            let effectiveTab: SwarmTab = (!canSplit && selectedTab == .split) ? .orgTree : selectedTab

            VStack(spacing: 0) {
                headerBar(canSplit: canSplit, effectiveTab: effectiveTab)
                HairlineDivider(color: Theme.borderSubtle)

                switch effectiveTab {
                case .orgTree:
                    SwarmOrgTreeCanvasView(
                        store: store,
                        swarmId: resolvedSwarmId,
                        peerId: resolvedPeerId,
                        hostNodeLabel: hostNodeLabel,
                        roster: resolvedRoster
                    )
                case .board:
                    boardTabView
                case .split:
                    HSplitView {
                        SwarmOrgTreeCanvasView(
                            store: store,
                            swarmId: resolvedSwarmId,
                            peerId: resolvedPeerId,
                            hostNodeLabel: hostNodeLabel,
                            roster: resolvedRoster
                        )
                        .frame(minWidth: 340, idealWidth: max(380, geo.size.width * 0.44), maxWidth: .infinity)

                        boardTabView
                            .frame(minWidth: 380, idealWidth: max(460, geo.size.width * 0.56), maxWidth: .infinity)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .background(Theme.bgCanvas)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .onAppear {
                if !hasUserSelectedTab {
                    selectedTab = geo.size.width >= 920 ? .split : .orgTree
                }
            }
            .onChange(of: geo.size.width >= 920) { _, wide in
                if !hasUserSelectedTab {
                    selectedTab = wide ? .split : .orgTree
                }
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
            boardSettleTask?.cancel()
        }
    }

    // MARK: - Calm Monochrome Header Bar

    private func headerBar(canSplit: Bool, effectiveTab: SwarmTab) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                LiveStateDot(state: activeMemberCount > 0 ? "working" : "stopped", size: 8)

                Text(swarmTitle)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                if let swarmId = resolvedSwarmId {
                    swarmIdCopyPill(swarmId)
                }

                if let projectSlug = resolvedRoster?.projectSlug ?? store.activeSwarmRoster?.project,
                   !projectSlug.isEmpty
                {
                    Button {
                        Task { await store.navigate(to: .project(slug: projectSlug)) }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "folder")
                                .font(.system(size: 10, weight: .medium))
                            Text(projectSlug)
                                .font(.caption2.weight(.medium))
                        }
                        .foregroundStyle(Theme.textSecondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                    }
                    .buttonStyle(.plain)
                    .help("Open project \(projectSlug)")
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
                PeerNodeBadge(
                    label: hostNodeLabel,
                    isLocal: !isRemotePeer,
                    isWritable: store.isActiveSwarmWritable
                )

                Text("\(activeMemberCount) active · \(totalMemberCount) total")
                    .font(.caption.weight(.medium).monospacedDigit())
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)

                Spacer(minLength: Theme.Spacing.sm)

                // Calm monochrome segmented mode switcher
                HStack(spacing: 2) {
                    tabSegmentButton(
                        tab: .orgTree,
                        title: "Org Tree",
                        symbol: "point.3.connected.trianglepath.dotted",
                        isSelected: effectiveTab == .orgTree
                    )
                    if canSplit {
                        tabSegmentButton(
                            tab: .split,
                            title: "Split",
                            symbol: "rectangle.split.2x1",
                            isSelected: effectiveTab == .split
                        )
                    }
                    tabSegmentButton(
                        tab: .board,
                        title: "Board (\(store.boardMessages.count))",
                        symbol: "text.bubble",
                        isSelected: effectiveTab == .board
                    )
                }
                .padding(2)
                .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: 8, borderColor: Theme.borderSubtle)
            }
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.md)
        .background(Theme.bgSurface)
    }

    private func tabSegmentButton(
        tab: SwarmTab,
        title: String,
        symbol: String,
        isSelected: Bool
    ) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                hasUserSelectedTab = true
                selectedTab = tab
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.system(size: 10.5, weight: .medium))
                Text(title)
                    .font(.caption.weight(isSelected ? .semibold : .medium))
            }
            .foregroundStyle(isSelected ? Theme.textPrimary : Theme.textMuted)
            .padding(.horizontal, 10)
            .padding(.vertical, 4.5)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isSelected ? Theme.bgSurface : Color.clear)
            )
        }
        .buttonStyle(.plain)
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

    // MARK: - Board Pane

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
                .font(.system(size: 30, weight: .light))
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
            .frame(maxWidth: 360)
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
}

// MARK: - Interactive Visual Swarm Org-Tree Canvas

/// Dedicated Linear / Codex-grade interactive Agent Org-Tree canvas driven strictly from Rust's
/// `AgentsRosterViewDTO` (`ancestorContinuations`, `isLastSibling`, `roleLabel`, `hasChildren`,
/// `isCollapsed`, `workingCount`, `waitingCount`, `stoppedCount`, `killedCount`, `hiddenRetiredCount`).
struct SwarmOrgTreeCanvasView: View {
    @Bindable var store: EpsilonStore
    let swarmId: String?
    let peerId: String
    let hostNodeLabel: String
    let roster: AgentsRosterViewDTO?

    @State private var queryDraft: String = ""

    private var hostPeer: String? {
        store.isRemotePeer(peerId) ? peerId : nil
    }

    var body: some View {
        VStack(spacing: 0) {
            if let roster {
                summaryAndFilterBar(roster)
                HairlineDivider(color: Theme.borderSubtle)

                if roster.rows.isEmpty {
                    filteredEmptyState(roster)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(roster.rows) { row in
                                SharedSwarmTreeRowCard(
                                    row: row,
                                    remoteNodeLabel: remoteNodeLabel(for: row),
                                    isSelected: row.isSelected || isSessionSelected(row: row),
                                    onToggleCollapse: row.hasChildren ? {
                                        guard let swarmId else { return }
                                        store.toggleSwarmTreeNode(
                                            swarmId: swarmId,
                                            hostPeer: hostPeer,
                                            memberName: row.name
                                        )
                                    } : nil
                                ) {
                                    let targetPeer = row.hostPeer ?? peerId
                                    Task {
                                        await store.navigate(
                                            to: .session(
                                                peerId: targetPeer,
                                                sessionId: row.sessionId,
                                                title: row.name
                                            )
                                        )
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, Theme.Spacing.md)
                    }
                }
            } else {
                emptyRosterState
            }
        }
        .background(Theme.bgCanvas)
        .onAppear {
            if let q = roster?.query, queryDraft != q {
                queryDraft = q
            }
        }
        .onChange(of: swarmId) { _, _ in
            queryDraft = roster?.query ?? ""
        }
    }

    private func summaryAndFilterBar(_ roster: AgentsRosterViewDTO) -> some View {
        let retiredTotal = roster.stoppedCount + roster.killedCount
        let activeFilter = roster.statusFilter.lowercased()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                metricFilterPill(
                    title: "Working",
                    count: roster.workingCount,
                    dotColor: roster.workingCount > 0 ? Theme.statusOnline : nil,
                    isActive: activeFilter == "working" || activeFilter == "active"
                ) {
                    store.setAgentsStatusFilter(activeFilter == "working" ? "all" : "working")
                }

                metricFilterPill(
                    title: "Waiting",
                    count: roster.waitingCount,
                    dotColor: roster.waitingCount > 0 ? Theme.statusWarn : nil,
                    isActive: activeFilter == "waiting"
                ) {
                    store.setAgentsStatusFilter(activeFilter == "waiting" ? "all" : "waiting")
                }

                metricFilterPill(
                    title: "Retired",
                    count: retiredTotal,
                    dotColor: roster.killedCount > 0 ? Theme.statusError : nil,
                    isActive: activeFilter == "retired" || activeFilter == "stopped"
                ) {
                    if !roster.showRetired && activeFilter != "retired" {
                        store.toggleAgentsRetired()
                    }
                    store.setAgentsStatusFilter(activeFilter == "retired" ? "all" : "retired")
                }

                Spacer(minLength: 4)

                if roster.hiddenRetiredCount > 0 {
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            store.toggleAgentsRetired()
                        }
                    } label: {
                        Text("Show \(roster.hiddenRetiredCount) retired")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                    }
                    .buttonStyle(.plain)
                } else if roster.showRetired && retiredTotal > 0 {
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            store.toggleAgentsRetired()
                        }
                    } label: {
                        Text("Hide retired")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .epsilonCapsule(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(Theme.textMuted)

                TextField("Filter agents by name, branch, model…", text: $queryDraft)
                    .textFieldStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(Theme.textPrimary)
                    .onChange(of: queryDraft) { _, newValue in
                        store.setAgentsFilter(newValue)
                    }

                if !queryDraft.isEmpty {
                    Button {
                        queryDraft = ""
                        store.setAgentsFilter("")
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.textMuted)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 5.5)
            .epsilonSurface(fill: Theme.bgSurface, cornerRadius: 7, borderColor: Theme.borderSubtle)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, 10)
        .background(Theme.bgSubtle.opacity(0.65))
    }

    private func metricFilterPill(
        title: String,
        count: Int,
        dotColor: Color?,
        isActive: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let dotColor {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 6, height: 6)
                }
                Text(title)
                    .font(.caption2.weight(isActive ? .semibold : .medium))
                    .foregroundStyle(isActive ? Theme.textPrimary : Theme.textSecondary)
                Text("\(count)")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(isActive ? Theme.textPrimary : Theme.textMuted)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .epsilonCapsule(
                fill: isActive ? Theme.bgSelected : Theme.bgSurface,
                borderColor: isActive ? Theme.borderDefault : Theme.borderSubtle
            )
        }
        .buttonStyle(.plain)
    }

    private func remoteNodeLabel(for row: SwarmTreeRowDTO) -> String? {
        if let rowHost = row.hostPeer, !rowHost.isEmpty, store.isRemotePeer(rowHost) {
            return store.node(for: rowHost)?.label ?? CalmFormat.shortDigest(rowHost)
        }
        if store.isRemotePeer(peerId) {
            return hostNodeLabel
        }
        return nil
    }

    private func isSessionSelected(row: SwarmTreeRowDTO) -> Bool {
        if case .session(_, let sid, _) = store.selection {
            return sid == row.sessionId
        }
        return false
    }

    private func filteredEmptyState(_ roster: AgentsRosterViewDTO) -> some View {
        VStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "line.3.horizontal.decrease.circle")
                .font(.system(size: 26, weight: .light))
                .foregroundStyle(Theme.textMuted)

            Text("No matching agents")
                .font(.callout.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)

            if roster.hiddenRetiredCount > 0 {
                Button("Show \(roster.hiddenRetiredCount) retired agents") {
                    store.toggleAgentsRetired()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            } else if !queryDraft.isEmpty || roster.statusFilter != "all" {
                Button("Reset filters") {
                    queryDraft = ""
                    store.setAgentsFilter("")
                    store.setAgentsStatusFilter("all")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(Theme.Spacing.xl)
    }

    private var emptyRosterState: some View {
        VStack(spacing: Theme.Spacing.md) {
            Image(systemName: "person.3")
                .font(.system(size: 30, weight: .light))
                .foregroundStyle(Theme.textMuted)

            Text("No agents in swarm roster")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            Text("Active coordinators, directors, and workers will appear here as an interactive hierarchy.")
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 340)
        }
        .padding(Theme.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
