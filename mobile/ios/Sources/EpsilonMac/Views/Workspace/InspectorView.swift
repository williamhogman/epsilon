import EpsilonShared
import SwiftUI

struct InspectorView: View {
    let store: EpsilonStore

    @State private var copiedValue: String?
    @State private var copyResetTask: Task<Void, Never>?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                activeSelectionSection
                daemonTelemetrySection
                meshTransportSection
                tokenBudgetsSection
            }
            .padding(Theme.Spacing.md)
        }
        .background(Theme.bgCanvas)
        .inspectorColumnWidth(min: 270, ideal: 320, max: 420)
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    // MARK: - 1. Active Selection Context

    private var activeSelectionSection: some View {
        inspectorCard(title: "Active Selection", symbol: "scope") {
            switch store.selection {
            case .swarm(let peerId, let swarmId):
                swarmSelectionContent(peerId: peerId, swarmId: swarmId)
            case .session(let peerId, let sessionId, let title):
                sessionSelectionContent(
                    peerId: peerId,
                    sessionId: sessionId,
                    title: title,
                    isChiefOfStaff: false
                )
            case .chiefOfStaff:
                sessionSelectionContent(
                    peerId: store.activeSessionPeerId ?? store.localPeerId ?? "local",
                    sessionId: store.activeSessionId ?? store.userAgent?.sessionId ?? "—",
                    title: "Chief of Staff",
                    isChiefOfStaff: true
                )
            case .project(let slug):
                projectSelectionContent(slug: slug)
            case .inbox:
                inboxSelectionContent
            }
        }
    }

    @ViewBuilder
    private func swarmSelectionContent(peerId: String, swarmId: String) -> some View {
        let roster = store.activeSwarmId == swarmId
            ? (store.activeSwarmRoster ?? store.allSwarms.first(where: { $0.node.peerId == peerId && $0.swarm.swarmId == swarmId })?.swarm)
            : store.allSwarms.first(where: { $0.node.peerId == peerId && $0.swarm.swarmId == swarmId })?.swarm
        let node = store.node(for: peerId)
        let writable = store.isPeerWritable(peerId)

        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .top, spacing: 6) {
                Text(roster?.title.isEmpty == false ? (roster?.title ?? swarmId) : swarmId)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(2)
                Spacer()
                writablePill(isWritable: writable)
            }

            copyableKeyValueRow("Swarm ID", value: swarmId, monospaced: true)
            keyValueRow("Host Node", value: node?.label ?? CalmFormat.shortDigest(peerId))

            if let project = roster?.project, !project.isEmpty {
                keyValueRow("Project", value: project)
            }
            if let repoPath = roster?.baseRepoPath, !repoPath.isEmpty {
                copyableKeyValueRow("Repo Path", value: repoPath, monospaced: true)
            }
            if let roster {
                keyValueRow("Members", value: "\(roster.activeMemberCount) active / \(roster.members.count) total")
            }
            keyValueRow("Board Messages", value: "\(store.boardMessages.count)")
            if let stallMs = roster?.stallTimeoutMs {
                keyValueRow("Stall Timeout", value: MacTokenFormat.duration(ms: stallMs))
            }
        }
    }

    @ViewBuilder
    private func sessionSelectionContent(
        peerId: String,
        sessionId: String,
        title: String?,
        isChiefOfStaff: Bool
    ) -> some View {
        let summary = store.activeSessionSummary
        let node = store.node(for: peerId)
        let writable = store.isPeerWritable(peerId)
        let displayTitle = title?.isEmpty == false ? title! : (summary?.displayTitle ?? sessionId)
        let model = summary?.model ?? (isChiefOfStaff ? store.userAgent?.model : nil)

        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .top, spacing: 6) {
                Text(displayTitle)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(2)
                Spacer()
                writablePill(isWritable: writable)
            }

            copyableKeyValueRow("Session ID", value: sessionId, monospaced: true)
            keyValueRow("Peer Node", value: node?.label ?? (store.isRemotePeer(peerId) ? CalmFormat.shortDigest(peerId) : "local"))

            if let state = summary?.state, !state.isEmpty {
                HStack {
                    Text("State")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                    Spacer()
                    MemberStatePill(state: state)
                }
            } else if store.isSessionStreaming {
                HStack {
                    Text("State")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                    Spacer()
                    MemberStatePill(state: "working")
                }
            }

            if let model {
                keyValueRow("Model", value: model.model, monospaced: true)
                if let thinking = model.thinkingLevel, !thinking.isEmpty {
                    keyValueRow("Thinking", value: thinking)
                }
            }

            if let workspace = summary?.workspacePath ?? (isChiefOfStaff ? store.userAgent?.homeDir : nil),
               !workspace.isEmpty {
                copyableKeyValueRow("Workspace", value: workspace, monospaced: true)
            }

            let entryCount = max(UInt64(store.sessionEntries.count), summary?.entriesCount ?? 0)
            keyValueRow("Entries", value: "\(entryCount)")

            if isChiefOfStaff, let placement = store.userAgent?.placement {
                keyValueRow("Placement", value: placement.kind)
            }
        }
    }

    @ViewBuilder
    private func projectSelectionContent(slug: String) -> some View {
        let project = store.projects.first { $0.slug == slug }
        let nodesWithProject = store.meshNodes.filter { $0.projects.contains { $0.slug == slug } }
        let swarmCount = store.allSwarms.filter {
            $0.swarm.project == slug || (project != nil && $0.swarm.baseRepoPath == project?.repoPath)
        }.count
        let sessionCount = store.meshNodes.reduce(0) { acc, node in
            acc + node.sessions.filter { $0.projectKey == slug }.count
        }

        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(project?.displayTitle ?? slug)
                .font(.callout.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)

            keyValueRow("Slug", value: slug, monospaced: true)
            if let repo = project?.repoPath {
                copyableKeyValueRow("Repo Path", value: repo, monospaced: true)
            }
            if let model = project?.defaultModel?.model {
                keyValueRow("Default Model", value: model, monospaced: true)
            }
            keyValueRow("Swarms / Sessions", value: "\(swarmCount) swarms · \(sessionCount) sessions")

            if !nodesWithProject.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Node Presence")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                    HStack(spacing: 4) {
                        ForEach(nodesWithProject) { node in
                            PeerNodeBadge(
                                label: node.label,
                                isLocal: node.isLocal,
                                isWritable: store.isPeerWritable(node.peerId)
                            )
                        }
                    }
                }
            }
        }
    }

    private var inboxSelectionContent: some View {
        let c = store.inboxCounts
        return VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack {
                Text("Attention Inbox")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                Spacer()
                EpsilonStatusPill(
                    "\(c.allOpen) open",
                    foreground: c.allOpen > 0 ? Theme.accent : Theme.textSecondary,
                    background: c.allOpen > 0 ? Theme.accentSoft : Theme.bgSubtle
                )
            }

            VStack(spacing: 5) {
                tierCountRow("Needs Approval", count: c.needsApproval, color: c.needsApproval > 0 ? Theme.statusWarn : Theme.textMuted)
                tierCountRow("Questions", count: c.questions, color: c.questions > 0 ? Theme.accent : Theme.textMuted)
                tierCountRow("Alerts & Updates", count: c.alertsAndUpdates, color: c.alertsAndUpdates > 0 ? Theme.statusError : Theme.textMuted)
                tierCountRow("Snoozed", count: c.snoozed, color: Theme.textSecondary)
                tierCountRow("Resolved", count: c.resolved, color: Theme.statusOnline)
            }

            if !store.inboxRemoteNodes.isEmpty {
                HairlineDivider()
                VStack(alignment: .leading, spacing: 4) {
                    Text("Remote Inbox Nodes")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                    ForEach(store.inboxRemoteNodes) { remote in
                        HStack(spacing: 6) {
                            Circle()
                                .fill(remote.ok ? Theme.statusOnline : Theme.statusError)
                                .frame(width: 6, height: 6)
                            Text(remote.nodeLabel)
                                .font(.caption)
                                .foregroundStyle(Theme.textPrimary)
                                .lineLimit(1)
                            Spacer()
                            Text(remote.ok ? "\(remote.itemCount) items" : (remote.error ?? "error"))
                                .font(.caption2)
                                .foregroundStyle(remote.ok ? Theme.textMuted : Theme.statusError)
                                .lineLimit(1)
                        }
                    }
                }
            }
        }
    }

    private func tierCountRow(_ label: String, count: Int, color: Color) -> some View {
        HStack {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(label)
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
            Spacer()
            Text("\(count)")
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(count > 0 ? Theme.textPrimary : Theme.textMuted)
        }
    }

    // MARK: - 2. Daemon Telemetry

    private var daemonTelemetrySection: some View {
        inspectorCard(title: "Daemon Telemetry", symbol: "cpu") {
            if let info = store.daemonInfo {
                VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    if info.draining == true {
                        alertBanner(
                            title: "Daemon Draining",
                            message: info.drainPhase.map { "Phase: \($0)" } ?? "Gracefully shutting down active turns.",
                            foreground: Theme.statusWarn,
                            background: Theme.statusWarnSoft,
                            symbol: "exclamationmark.triangle.fill"
                        )
                    }

                    if info.modelConfigured == false || (info.modelAuthError?.isEmpty == false) {
                        alertBanner(
                            title: "Model Auth Issue",
                            message: info.modelAuthError ?? "Default model is not configured.",
                            foreground: Theme.statusError,
                            background: Theme.statusErrorSoft,
                            symbol: "key.slash.fill"
                        )
                    }

                    HStack(spacing: 6) {
                        EpsilonStatusPill("v\(info.daemonVersion)", foreground: Theme.accent, background: Theme.accentSoft)
                        if let pid = info.pid {
                            EpsilonStatusPill("PID \(pid)")
                        }
                        if let v = info.rpcProtocolVersion {
                            let minPart = info.rpcProtocolMin.map { "/min v\($0)" } ?? ""
                            EpsilonStatusPill("RPC v\(v)\(minPart)")
                        }
                    }

                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 6) {
                        telemetryStatCell("Active Turns", value: "\(info.activeTurns ?? 0)", highlight: (info.activeTurns ?? 0) > 0)
                        telemetryStatCell("Sessions", value: "\(info.sessionsCount ?? 0)")
                        telemetryStatCell("Swarms", value: "\(info.swarmsCount ?? 0)")
                        telemetryStatCell("Tasks", value: "\(info.runningTasks ?? 0)/\(info.tasksCount ?? 0)")
                        telemetryStatCell("Schedules", value: "\(info.schedulesCount ?? 0)")
                        if let seq = info.latestSeq {
                            telemetryStatCell("Event Seq", value: "#\(seq)")
                        }
                    }

                    HairlineDivider()

                    if let defaultModel = info.defaultModel {
                        let thinkingSuffix = defaultModel.thinkingLevel.map { " (\($0))" } ?? ""
                        keyValueRow("Default Model", value: "\(defaultModel.model)\(thinkingSuffix)", monospaced: true)
                    }
                    if let configured = info.modelConfigured {
                        keyValueRow("Model Ready", value: configured ? "Configured" : "Not configured")
                    }
                    if let direnvMode = info.direnvMode {
                        let avail = info.direnvAvailable == true ? "available" : "unavailable"
                        keyValueRow("direnv", value: "\(direnvMode) (\(avail))")
                    }
                    if let relayMode = info.irohRelayMode {
                        keyValueRow("Iroh Relay", value: relayMode)
                    }
                }
            } else {
                Text("Waiting for local daemon telemetry…")
                    .font(.caption)
                    .foregroundStyle(Theme.textMuted)
            }
        }
    }

    private func telemetryStatCell(_ label: String, value: String, highlight: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
            Text(value)
                .font(.callout.weight(.semibold).monospacedDigit())
                .foregroundStyle(highlight ? Theme.statusOnline : Theme.textPrimary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: 7)
    }

    // MARK: - 3. Personal Mesh Transport

    private struct MergedPeerTelemetry: Identifiable {
        var id: String { peerId }
        let peerId: String
        let label: String
        let isLocal: Bool
        let online: Bool
        let healthState: String?
        let rttMs: UInt64?
        let transportPath: String?
        let activeAddr: String?
        let trustTier: String?
        let certExpiresAtMs: UInt64?
        let revoked: Bool
        let lastError: String?
        let daemonVersion: String?
    }

    private var mergedPeers: [MergedPeerTelemetry] {
        let peerById = Dictionary(
            store.meshPeers.map { ($0.peerId, $0) },
            uniquingKeysWith: { _, latest in latest }
        )
        var seen = Set<String>()
        var result: [MergedPeerTelemetry] = []

        for node in store.meshNodes {
            guard seen.insert(node.peerId).inserted else { continue }
            let peer = peerById[node.peerId]
            result.append(
                MergedPeerTelemetry(
                    peerId: node.peerId,
                    label: node.label,
                    isLocal: node.isLocal,
                    online: node.online,
                    healthState: node.healthState ?? peer?.healthState,
                    rttMs: node.rttMs ?? peer?.rttMs,
                    transportPath: node.transportPath ?? peer?.transportPath,
                    activeAddr: node.activeAddr ?? peer?.activeAddr,
                    trustTier: node.trustTier ?? peer?.trustTier,
                    certExpiresAtMs: node.certExpiresAtMs ?? peer?.certExpiresAtMs,
                    revoked: peer?.revoked ?? false,
                    lastError: node.lastError,
                    daemonVersion: node.daemonVersion ?? peer?.daemonVersion
                )
            )
        }

        for peer in store.meshPeers {
            guard seen.insert(peer.peerId).inserted else { continue }
            result.append(
                MergedPeerTelemetry(
                    peerId: peer.peerId,
                    label: peer.label,
                    isLocal: peer.peerId == store.localPeerId,
                    online: peer.healthState?.lowercased() == "healthy" || peer.healthState?.lowercased() == "online",
                    healthState: peer.healthState,
                    rttMs: peer.rttMs,
                    transportPath: peer.transportPath,
                    activeAddr: peer.activeAddr,
                    trustTier: peer.trustTier,
                    certExpiresAtMs: peer.certExpiresAtMs,
                    revoked: peer.revoked,
                    lastError: nil,
                    daemonVersion: peer.daemonVersion
                )
            )
        }

        return result.sorted { lhs, rhs in
            if lhs.isLocal != rhs.isLocal { return lhs.isLocal && !rhs.isLocal }
            if lhs.online != rhs.online { return lhs.online && !rhs.online }
            return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
        }
    }

    private var meshTransportSection: some View {
        inspectorCard(title: "Personal Mesh Transport", symbol: "network") {
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                if let status = store.meshStatus {
                    VStack(alignment: .leading, spacing: 5) {
                        if let peerId = status.peerId ?? store.localPeerId {
                            keyValueRow("Local Peer", value: CalmFormat.shortDigest(peerId), monospaced: true)
                        }
                        if let listening = status.irohListening {
                            HStack {
                                Text("Iroh Endpoint")
                                    .font(.caption)
                                    .foregroundStyle(Theme.textMuted)
                                Spacer()
                                EpsilonStatusPill(
                                    listening ? "Listening" : "Not Listening",
                                    foreground: listening ? Theme.statusOnline : Theme.statusWarn,
                                    background: listening ? Theme.statusOnlineSoft : Theme.statusWarnSoft
                                )
                            }
                        }
                        if let relay = status.irohRelayMode, !relay.isEmpty {
                            keyValueRow("Relay Mode", value: relay)
                        }
                        if let peers = status.peerCount {
                            let revoked = status.revokedCount ?? 0
                            keyValueRow("Paired Peers", value: revoked > 0 ? "\(peers) (\(revoked) revoked)" : "\(peers)")
                        }
                    }
                } else {
                    Text("Mesh transport status unavailable.")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }

                if !mergedPeers.isEmpty {
                    HairlineDivider()

                    VStack(spacing: Theme.Spacing.sm) {
                        ForEach(mergedPeers) { peer in
                            peerTelemetryCard(peer)
                        }
                    }
                }
            }
        }
    }

    private func peerTelemetryCard(_ peer: MergedPeerTelemetry) -> some View {
        let writable = store.isPeerWritable(peer.peerId)

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Circle()
                    .fill(peer.online ? Theme.statusOnline : Theme.statusOffline)
                    .frame(width: 7, height: 7)

                Image(systemName: peer.isLocal ? "laptopcomputer" : "server.rack")
                    .font(.caption2)
                    .foregroundStyle(Theme.textMuted)

                Text(peer.label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if peer.revoked {
                    EpsilonStatusPill("Revoked", foreground: Theme.statusError, background: Theme.statusErrorSoft)
                } else if let health = peer.healthState, !health.isEmpty {
                    healthStatePill(health)
                }
            }

            HStack(spacing: 5) {
                writablePill(isWritable: writable)

                if let tier = peer.trustTier, !tier.isEmpty {
                    EpsilonStatusPill(tier)
                }

                if let rtt = peer.rttMs {
                    EpsilonStatusPill("\(rtt)ms", symbol: "bolt.horizontal")
                }
            }

            if let path = peer.transportPath, !path.isEmpty {
                keyValueRow("Transport", value: path, monospaced: true)
            }
            if let addr = peer.activeAddr, !addr.isEmpty {
                keyValueRow("Address", value: addr, monospaced: true)
            }
            if let expMs = peer.certExpiresAtMs {
                keyValueRow("Cert Expiry", value: CalmFormat.expiryLabel(expiresAtMs: expMs))
            }
            if let ver = peer.daemonVersion, !ver.isEmpty {
                keyValueRow("Daemon", value: "v\(ver)")
            }

            if let lastError = peer.lastError, !lastError.isEmpty {
                alertBanner(
                    title: "Last Error",
                    message: lastError,
                    foreground: Theme.statusError,
                    background: Theme.statusErrorSoft,
                    symbol: "exclamationmark.circle.fill"
                )
            }
        }
        .padding(Theme.Spacing.sm + 2)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: 8)
    }

    private func healthStatePill(_ health: String) -> some View {
        let lower = health.lowercased()
        let (fg, bg): (Color, Color) = {
            switch lower {
            case "healthy", "online", "connected":
                return (Theme.statusOnline, Theme.statusOnlineSoft)
            case "degraded", "reconnecting", "stale":
                return (Theme.statusWarn, Theme.statusWarnSoft)
            case "offline", "revoked", "auth_denied", "version_skew", "unhealthy":
                return (Theme.statusError, Theme.statusErrorSoft)
            default:
                return (Theme.textSecondary, Theme.bgSurface)
            }
        }()
        return EpsilonStatusPill(health, foreground: fg, background: bg)
    }

    // MARK: - 4. Token Budgets

    private var tokenBudgetsSection: some View {
        inspectorCard(title: "Token Budgets", symbol: "gauge.with.dots.needle.bottom.50percent") {
            if store.budgets.isEmpty {
                Text("No token budget usage reported yet.")
                    .font(.caption)
                    .foregroundStyle(Theme.textMuted)
            } else {
                VStack(spacing: Theme.Spacing.sm) {
                    ForEach(store.budgets) { budget in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(budget.project)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(Theme.textPrimary)
                                    .lineLimit(1)
                                Spacer()
                                Text(MacTokenFormat.compact(budget.aggregateSpentTotal))
                                    .font(.caption.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(Theme.accent)
                            }

                            keyValueRow("Local Spent", value: MacTokenFormat.compact(budget.localSpentTotal), monospaced: true)

                            if !budget.perNode.isEmpty {
                                HairlineDivider()
                                ForEach(budget.perNode) { entry in
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack {
                                            Text(entry.peerLabel)
                                                .font(.caption2.weight(.medium))
                                                .foregroundStyle(Theme.textSecondary)
                                                .lineLimit(1)
                                            Spacer()
                                            Text(MacTokenFormat.compact(entry.spentTotalTokens))
                                                .font(.caption2.weight(.semibold).monospacedDigit())
                                                .foregroundStyle(Theme.textPrimary)
                                        }
                                        Text("prompt \(MacTokenFormat.compact(entry.spentPromptTokens)) · output \(MacTokenFormat.compact(entry.spentOutputTokens))")
                                            .font(.system(size: 10).monospacedDigit())
                                            .foregroundStyle(Theme.textMuted)
                                    }
                                }
                            }
                        }
                        .padding(Theme.Spacing.sm + 2)
                        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: 8)
                    }
                }
            }
        }
    }

    // MARK: - Reusable Card & Row Primitives

    private func inspectorCard<Content: View>(
        title: String,
        symbol: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm + 2) {
            HStack(spacing: 6) {
                Image(systemName: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
                Text(title.uppercased())
                    .font(.caption2.weight(.semibold))
                    .tracking(0.5)
                    .foregroundStyle(Theme.textMuted)
                Spacer()
            }

            content()
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row, borderColor: Theme.borderSubtle)
    }

    private func writablePill(isWritable: Bool) -> some View {
        EpsilonStatusPill(
            isWritable ? "Writable" : "Read-Only",
            foreground: isWritable ? Theme.statusOnline : Theme.statusWarn,
            background: isWritable ? Theme.statusOnlineSoft : Theme.statusWarnSoft,
            symbol: isWritable ? "pencil" : "lock.fill"
        )
    }

    private func keyValueRow(_ label: String, value: String, monospaced: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Text(label)
                .font(.caption)
                .foregroundStyle(Theme.textMuted)
            Spacer(minLength: 4)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .caption)
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
    }

    private func copyableKeyValueRow(_ label: String, value: String, monospaced: Bool = false) -> some View {
        HStack(alignment: .center, spacing: 6) {
            Text(label)
                .font(.caption)
                .foregroundStyle(Theme.textMuted)
            Spacer(minLength: 4)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .caption)
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Button {
                copyResetTask?.cancel()
                PlatformClipboard.copy(value)
                copiedValue = value
                copyResetTask = Task {
                    try? await Task.sleep(for: .seconds(1.2))
                    guard !Task.isCancelled else { return }
                    if copiedValue == value {
                        copiedValue = nil
                    }
                }
            } label: {
                Image(systemName: copiedValue == value ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 10))
                    .foregroundStyle(copiedValue == value ? Theme.statusOnline : Theme.textMuted)
            }
            .buttonStyle(.plain)
            .help("Copy \(label)")
        }
    }

    private func alertBanner(
        title: String,
        message: String,
        foreground: Color,
        background: Color,
        symbol: String
    ) -> some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: symbol)
                .font(.caption)
                .foregroundStyle(foreground)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(foreground)
                Text(message)
                    .font(.caption2)
                    .foregroundStyle(Theme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(8)
        .epsilonSurface(fill: background, cornerRadius: 7, borderColor: foreground.opacity(0.28))
    }
}
