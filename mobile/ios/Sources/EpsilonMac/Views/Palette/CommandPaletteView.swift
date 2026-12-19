import AppKit
import EpsilonShared
import SwiftUI

/// Tracks whether the Command Palette overlay is currently mounted so underlying views
/// (such as `MacInboxView`) never intercept keystrokes behind the overlay.
@MainActor
enum CommandPaletteOverlayState {
    static var isOpen: Bool = false
}

/// Swift 6 `@MainActor`-isolated wrapper for `NSEvent` local keyDown monitor lifecycle.
@MainActor
private final class PaletteKeyMonitor {
    private var monitor: Any?
    private var handler: ((NSEvent) -> Bool)?

    func start(handler: @escaping (NSEvent) -> Bool) {
        stop()
        self.handler = handler
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let consumed = MainActor.assumeIsolated {
                guard let self, let handler = self.handler else {
                    return false
                }
                return handler(event)
            }
            return consumed ? nil : event
        }
    }

    func stop() {
        if let monitor {
            NSEvent.removeMonitor(monitor)
            self.monitor = nil
        }
        handler = nil
    }
}

private enum PaletteCategory: Int, CaseIterable, Identifiable {
    case quickActions = 0
    case projects = 1
    case swarms = 2
    case agentSessions = 3

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .quickActions: return "Quick Actions"
        case .projects: return "Projects"
        case .swarms: return "Swarms"
        case .agentSessions: return "Agent Sessions"
        }
    }
}

private struct PaletteEntry: Identifiable {
    let id: String
    let category: PaletteCategory
    let title: String
    let subtitle: String?
    let symbol: String
    let nodeLabel: String?
    let isRemoteNode: Bool
    let badgeText: String?
    let stateDotColor: Color?
    let depth: Int?
    let keywords: [String]
    let action: @MainActor () -> Void
}

private struct PaletteSection: Identifiable {
    var id: PaletteCategory { category }
    let category: PaletteCategory
    let entries: [PaletteEntry]
}

struct CommandPaletteView: View {
    @Bindable var store: EpsilonStore
    @Binding var isPresented: Bool

    @State private var query: String = ""
    @State private var selectedIndex: Int = 0
    @State private var keyMonitor = PaletteKeyMonitor()

    @FocusState private var isSearchFocused: Bool

    var body: some View {
        let sections = filteredSections
        let flatEntries = sections.flatMap(\.entries)

        ZStack {
            // Translucent full-bleed backdrop
            Color.black.opacity(0.32)
                .ignoresSafeArea()
                .onTapGesture {
                    dismissPalette()
                }

            // Centered elevated modal card
            VStack(spacing: 0) {
                searchBar

                HairlineDivider()

                resultsList(sections: sections, flatEntries: flatEntries)

                HairlineDivider()

                footerBar(resultCount: flatEntries.count)
            }
            .frame(width: 560)
            .frame(maxHeight: 440)
            .epsilonCard(fill: Theme.bgElevated, borderColor: Theme.borderDefault)
            .shadow(color: Color.black.opacity(0.24), radius: 24, y: 12)
            .padding(.bottom, 48)
        }
        .onAppear {
            CommandPaletteOverlayState.isOpen = true
            selectedIndex = 0
            isSearchFocused = true
            Task { @MainActor in
                isSearchFocused = true
            }
            keyMonitor.start { event in
                handleKeyDown(event)
            }
        }
        .onDisappear {
            CommandPaletteOverlayState.isOpen = false
            keyMonitor.stop()
        }
        .onChange(of: isPresented) { _, presented in
            if !presented {
                CommandPaletteOverlayState.isOpen = false
            }
        }
        .onChange(of: query) { _, newQuery in
            selectedIndex = 0
            store.updatePaletteQuery(newQuery)
        }
        .onExitCommand {
            dismissPalette()
        }
    }

    // MARK: - Search Bar

    private var searchBar: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "magnifyingglass")
                .font(.body.weight(.medium))
                .foregroundStyle(Theme.textMuted)

            TextField("Search actions, projects, swarms, agents…", text: $query)
                .textFieldStyle(.plain)
                .font(.body)
                .foregroundStyle(Theme.textPrimary)
                .focused($isSearchFocused)
                .onSubmit {
                    executeSelected()
                }

            if !query.isEmpty {
                Button {
                    query = ""
                    isSearchFocused = true
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.callout)
                        .foregroundStyle(Theme.textMuted)
                }
                .buttonStyle(.plain)
                .help("Clear search")
            }

            Button {
                dismissPalette()
            } label: {
                Text("ESC")
                    .font(.caption2.weight(.semibold).monospaced())
                    .foregroundStyle(Theme.textMuted)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                    .epsilonSurface(
                        fill: Theme.bgSubtle,
                        cornerRadius: Theme.Radius.badge,
                        borderColor: Theme.borderDefault
                    )
            }
            .buttonStyle(.plain)
            .help("Close Command Palette")
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.md)
    }

    // MARK: - Results List

    private func resultsList(sections: [PaletteSection], flatEntries: [PaletteEntry]) -> some View {
        let indexById = Dictionary(
            flatEntries.enumerated().map { ($0.element.id, $0.offset) },
            uniquingKeysWith: { first, _ in first }
        )
        let activeId: String? = {
            guard !flatEntries.isEmpty else { return nil }
            let clamped = max(0, min(flatEntries.count - 1, selectedIndex))
            return flatEntries[clamped].id
        }()

        return Group {
            if flatEntries.isEmpty {
                VStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: "magnifyingglass")
                        .font(.title3)
                        .foregroundStyle(Theme.textMuted)
                    Text("No matches for \"\(query)\"")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                    Text("Try searching for an action, project slug, swarm, node, or agent name.")
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }
                .padding(.vertical, 48)
                .frame(maxWidth: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(sections) { section in
                                Text(section.category.title.uppercased())
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(Theme.textMuted)
                                    .padding(.horizontal, Theme.Spacing.md)
                                    .padding(.top, Theme.Spacing.sm)
                                    .padding(.bottom, 4)

                                ForEach(section.entries) { entry in
                                    let rowIndex = indexById[entry.id] ?? 0
                                    let isSelected = activeId == entry.id

                                    paletteRow(entry: entry, isSelected: isSelected)
                                        .id(entry.id)
                                        .onHover { hovering in
                                            if hovering && selectedIndex != rowIndex {
                                                selectedIndex = rowIndex
                                            }
                                        }
                                        .onTapGesture {
                                            execute(entry)
                                        }
                                }
                            }
                        }
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, Theme.Spacing.xs)
                    }
                    .onChange(of: selectedIndex) { _, _ in
                        if let targetId = activeId {
                            withAnimation(.easeOut(duration: 0.1)) {
                                proxy.scrollTo(targetId)
                            }
                        }
                    }
                    .onChange(of: query) { _, _ in
                        if let firstId = flatEntries.first?.id {
                            proxy.scrollTo(firstId, anchor: .top)
                        }
                    }
                }
            }
        }
    }

    private func paletteRow(entry: PaletteEntry, isSelected: Bool) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            ZStack {
                Image(systemName: entry.symbol)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(isSelected ? Theme.accent : Theme.textSecondary)
                    .frame(width: 22, height: 22)

                if let dotColor = entry.stateDotColor {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 7, height: 7)
                        .overlay(
                            Circle()
                                .stroke(isSelected ? Theme.bgElevated : Theme.bgSurface, lineWidth: 1.5)
                        )
                        .offset(x: 8, y: 7)
                }
            }

            VStack(alignment: .leading, spacing: 1) {
                Text(entry.title)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                if let subtitle = entry.subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer(minLength: Theme.Spacing.sm)

            HStack(spacing: 6) {
                if let depth = entry.depth {
                    AgentDepthPill(depth: depth)
                }

                if let badgeText = entry.badgeText, !badgeText.isEmpty {
                    EpsilonStatusPill(
                        badgeText,
                        foreground: Theme.statusOnline,
                        background: Theme.statusOnlineSoft
                    )
                }

                if let nodeLabel = entry.nodeLabel, !nodeLabel.isEmpty {
                    SharedInboxNodePill(label: nodeLabel, isRemote: entry.isRemoteNode)
                }

                if isSelected {
                    Image(systemName: "return")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                }
            }
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, 8)
        .background(isSelected ? Theme.accentSoft : Color.clear)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
        .contentShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
    }

    // MARK: - Footer

    private func footerBar(resultCount: Int) -> some View {
        HStack(spacing: Theme.Spacing.md) {
            Text("↑↓ navigate")
            Text("↵ open")
            Text("esc close")
            Spacer()
            Text("\(resultCount) \(resultCount == 1 ? "result" : "results")")
                .monospacedDigit()
        }
        .font(.caption2)
        .foregroundStyle(Theme.textMuted)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Theme.bgSubtle.opacity(0.6))
    }

    // MARK: - Catalog & Fuzzy Search

    private var allEntries: [PaletteEntry] {
        var entries: [PaletteEntry] = []

        // 1. Quick Actions
        entries.append(
            PaletteEntry(
                id: "action:inbox",
                category: .quickActions,
                title: "Attention Inbox",
                subtitle: store.unreadInboxCount > 0
                    ? "\(store.unreadInboxCount) open items requiring attention"
                    : "Triage approvals, questions, and alerts",
                symbol: "tray.full",
                nodeLabel: nil,
                isRemoteNode: false,
                badgeText: store.unreadInboxCount > 0 ? "\(store.unreadInboxCount) open" : nil,
                stateDotColor: nil,
                depth: nil,
                keywords: ["inbox", "attention", "approvals", "triage", "questions"],
                action: {
                    Task { await store.navigate(to: .inbox) }
                }
            )
        )

        entries.append(
            PaletteEntry(
                id: "action:cos",
                category: .quickActions,
                title: "Chief of Staff",
                subtitle: "Open User Agent conversation",
                symbol: "bubble.left.and.text.bubble.right",
                nodeLabel: nil,
                isRemoteNode: false,
                badgeText: nil,
                stateDotColor: nil,
                depth: nil,
                keywords: ["cos", "chief", "staff", "user agent", "chat", "assistant"],
                action: {
                    Task { await store.navigate(to: .chiefOfStaff) }
                }
            )
        )

        entries.append(
            PaletteEntry(
                id: "action:refresh",
                category: .quickActions,
                title: "Refresh Mesh & Inbox",
                subtitle: "Sync local daemon and remote mesh peers",
                symbol: "arrow.clockwise",
                nodeLabel: nil,
                isRemoteNode: false,
                badgeText: nil,
                stateDotColor: nil,
                depth: nil,
                keywords: ["refresh", "sync", "reload", "mesh", "inbox"],
                action: {
                    Task { await store.refreshAll(refreshRemote: true) }
                }
            )
        )

        entries.append(
            PaletteEntry(
                id: "action:inspector",
                category: .quickActions,
                title: "Toggle Inspector",
                subtitle: store.isInspectorVisible ? "Hide right inspector panel" : "Show right inspector panel",
                symbol: "sidebar.right",
                nodeLabel: nil,
                isRemoteNode: false,
                badgeText: nil,
                stateDotColor: nil,
                depth: nil,
                keywords: ["inspector", "panel", "sidebar", "toggle", "details"],
                action: {
                    store.isInspectorVisible.toggle()
                }
            )
        )

        // 2. Projects
        for project in store.projects {
            let subtitleParts = [project.slug, project.repoPath].filter { !$0.isEmpty }
            entries.append(
                PaletteEntry(
                    id: "project:\(project.slug)",
                    category: .projects,
                    title: project.displayTitle,
                    subtitle: subtitleParts.joined(separator: " · "),
                    symbol: "folder",
                    nodeLabel: nil,
                    isRemoteNode: false,
                    badgeText: nil,
                    stateDotColor: nil,
                    depth: nil,
                    keywords: [project.slug, project.repoPath, "project"],
                    action: {
                        Task { await store.navigate(to: .project(slug: project.slug)) }
                    }
                )
            )
        }

        // 3. Swarms
        for pair in store.allSwarms {
            let swarmTitle = pair.swarm.title.isEmpty ? pair.swarm.swarmId : pair.swarm.title
            let activeCount = pair.swarm.activeMemberCount
            entries.append(
                PaletteEntry(
                    id: "swarm:\(pair.id)",
                    category: .swarms,
                    title: swarmTitle,
                    subtitle: pair.swarm.swarmId,
                    symbol: "circle.hexagongrid",
                    nodeLabel: pair.node.label,
                    isRemoteNode: !pair.node.isLocal,
                    badgeText: "\(activeCount) active",
                    stateDotColor: nil,
                    depth: nil,
                    keywords: [
                        pair.swarm.swarmId,
                        pair.node.label,
                        pair.node.peerId,
                        pair.swarm.project ?? "",
                        "swarm",
                    ],
                    action: {
                        Task {
                            await store.navigate(
                                to: .swarm(peerId: pair.node.peerId, swarmId: pair.swarm.swarmId)
                            )
                        }
                    }
                )
            )
        }

        // 4. Agent Sessions (Swarm members first, then deduplicated standalone node sessions)
        var seenSessionKeys: Set<String> = []

        for pair in store.allSwarms {
            let swarmDisplay = pair.swarm.title.isEmpty ? pair.swarm.swarmId : pair.swarm.title
            let sortedMembers = pair.swarm.members.values.sorted { lhs, rhs in
                if lhs.depth != rhs.depth {
                    return lhs.depth < rhs.depth
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }

            for member in sortedMembers {
                let dedupeKey = "\(pair.node.peerId)::\(member.sessionId)"
                seenSessionKeys.insert(dedupeKey)
                entries.append(
                    PaletteEntry(
                        id: "member:\(pair.node.peerId):\(pair.swarm.swarmId):\(member.name):\(member.sessionId)",
                        category: .agentSessions,
                        title: member.name,
                        subtitle: swarmDisplay,
                        symbol: "cpu",
                        nodeLabel: pair.node.label,
                        isRemoteNode: !pair.node.isLocal,
                        badgeText: nil,
                        stateDotColor: CalmFormat.memberStateColor(member.state),
                        depth: Int(member.depth),
                        keywords: [
                            member.name,
                            member.sessionId,
                            pair.swarm.swarmId,
                            swarmDisplay,
                            pair.node.label,
                            pair.node.peerId,
                            "d\(member.depth)",
                            "agent",
                            "session",
                        ],
                        action: {
                            Task {
                                await store.navigate(
                                    to: .session(
                                        peerId: pair.node.peerId,
                                        sessionId: member.sessionId,
                                        title: member.name
                                    )
                                )
                            }
                        }
                    )
                )
            }
        }

        for node in store.meshNodes {
            for session in node.sessions {
                let dedupeKey = "\(node.peerId)::\(session.sessionId)"
                guard !seenSessionKeys.contains(dedupeKey) else { continue }
                seenSessionKeys.insert(dedupeKey)

                entries.append(
                    PaletteEntry(
                        id: "session:\(node.peerId):\(session.sessionId)",
                        category: .agentSessions,
                        title: session.displayTitle,
                        subtitle: session.projectKey ?? session.sessionId,
                        symbol: "terminal",
                        nodeLabel: node.label,
                        isRemoteNode: !node.isLocal,
                        badgeText: nil,
                        stateDotColor: session.state.map { CalmFormat.memberStateColor($0) },
                        depth: nil,
                        keywords: [
                            session.displayTitle,
                            session.sessionId,
                            session.agentName ?? "",
                            session.projectKey ?? "",
                            node.label,
                            node.peerId,
                            "session",
                        ],
                        action: {
                            Task {
                                await store.navigate(
                                    to: .session(
                                        peerId: node.peerId,
                                        sessionId: session.sessionId,
                                        title: session.displayTitle
                                    )
                                )
                            }
                        }
                    )
                )
            }
        }

        return entries
    }

    private var filteredSections: [PaletteSection] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let catalog = allEntries

        if trimmed.isEmpty {
            return PaletteCategory.allCases.compactMap { category in
                let items = catalog.filter { $0.category == category }
                return items.isEmpty ? nil : PaletteSection(category: category, entries: items)
            }
        }

        var scoredByCategory: [PaletteCategory: [(entry: PaletteEntry, score: Int)]] = [:]
        for entry in catalog {
            if let score = Self.matchScore(query: trimmed, entry: entry) {
                scoredByCategory[entry.category, default: []].append((entry, score))
            }
        }

        let sectionsWithTopScore: [(section: PaletteSection, topScore: Int)] = scoredByCategory.compactMap { category, items in
            let sorted = items.sorted { lhs, rhs in
                if lhs.score != rhs.score {
                    return lhs.score > rhs.score
                }
                return lhs.entry.title.localizedCaseInsensitiveCompare(rhs.entry.title) == .orderedAscending
            }
            guard let top = sorted.first?.score else { return nil }
            return (PaletteSection(category: category, entries: sorted.map(\.entry)), top)
        }

        return sectionsWithTopScore
            .sorted { lhs, rhs in
                if lhs.topScore != rhs.topScore {
                    return lhs.topScore > rhs.topScore
                }
                return lhs.section.category.rawValue < rhs.section.category.rawValue
            }
            .map(\.section)
    }

    // MARK: - Fuzzy Scoring

    private static func matchScore(query: String, entry: PaletteEntry) -> Int? {
        var best: Int?

        if let titleScore = fuzzyScore(query: query, candidate: entry.title) {
            best = max(best ?? .min, titleScore + 200)
        }
        if let subtitle = entry.subtitle,
           let subScore = fuzzyScore(query: query, candidate: subtitle) {
            best = max(best ?? .min, subScore)
        }
        if let nodeLabel = entry.nodeLabel,
           let nodeScore = fuzzyScore(query: query, candidate: nodeLabel) {
            best = max(best ?? .min, nodeScore + 50)
        }
        for keyword in entry.keywords where !keyword.isEmpty {
            if let kwScore = fuzzyScore(query: query, candidate: keyword) {
                best = max(best ?? .min, kwScore)
            }
        }
        if best == nil {
            let combined = ([entry.title, entry.subtitle ?? "", entry.nodeLabel ?? ""] + entry.keywords)
                .filter { !$0.isEmpty }
                .joined(separator: " ")
            if let combinedScore = fuzzyScore(query: query, candidate: combined) {
                best = max(1, combinedScore - 100)
            }
        }
        return best
    }

    private static func fuzzyScore(query: String, candidate: String) -> Int? {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return 0 }
        let target = candidate.lowercased()
        guard !target.isEmpty else { return nil }

        if target == q {
            return 2_000
        }
        if target.hasPrefix(q) {
            return 1_500 - min(300, target.count - q.count)
        }
        if let range = target.range(of: q) {
            let offset = target.distance(from: target.startIndex, to: range.lowerBound)
            let isWordBoundary = offset == 0 || isWordSeparator(target[target.index(before: range.lowerBound)])
            return (isWordBoundary ? 1_100 : 850) - min(200, offset * 4) - min(100, target.count - q.count)
        }

        let qChars = Array(q)
        let tChars = Array(target)
        var qIdx = 0
        var score = 400
        var prevMatchIdx: Int?
        var firstMatchIdx: Int?

        for (tIdx, ch) in tChars.enumerated() where qIdx < qChars.count {
            if ch == qChars[qIdx] {
                if firstMatchIdx == nil {
                    firstMatchIdx = tIdx
                }
                if let prev = prevMatchIdx {
                    if tIdx == prev + 1 {
                        score += 35
                    } else {
                        score -= min(25, (tIdx - prev - 1) * 2)
                    }
                }
                if tIdx == 0 || isWordSeparator(tChars[tIdx - 1]) {
                    score += 55
                }
                prevMatchIdx = tIdx
                qIdx += 1
            }
        }

        guard qIdx == qChars.count else { return nil }
        if let first = firstMatchIdx {
            score -= min(80, first * 2)
        }
        return max(1, score)
    }

    private static func isWordSeparator(_ ch: Character) -> Bool {
        ch == " " || ch == "-" || ch == "_" || ch == "/" || ch == "." || ch == ":"
    }

    // MARK: - Keyboard Handling & Execution

    /// Returns `true` when the key event was handled and should be consumed.
    private func handleKeyDown(_ event: NSEvent) -> Bool {
        // Never swallow keystrokes targeting MenuBarExtra popovers or secondary windows
        guard let mainWindow = NSApp.mainWindow, event.window === mainWindow else {
            return false
        }

        // Never intercept modified shortcuts (e.g. ⌘K to toggle close, ⌘C/⌘V/⌘A in search field)
        if !event.modifierFlags.intersection([.command, .control, .option]).isEmpty {
            return false
        }

        let flatEntries = filteredSections.flatMap(\.entries)

        switch event.keyCode {
        case 53: // Escape
            dismissPalette()
            return true

        case 125: // Down arrow
            if !flatEntries.isEmpty {
                selectedIndex = (selectedIndex + 1) % flatEntries.count
            }
            return true

        case 126: // Up arrow
            if !flatEntries.isEmpty {
                selectedIndex = (selectedIndex - 1 + flatEntries.count) % flatEntries.count
            }
            return true

        case 36, 76: // Return / Numpad Enter
            executeSelected(in: flatEntries)
            return true

        default:
            return false
        }
    }

    private func executeSelected(in entries: [PaletteEntry]? = nil) {
        let flat = entries ?? filteredSections.flatMap(\.entries)
        guard !flat.isEmpty else { return }
        let clamped = max(0, min(flat.count - 1, selectedIndex))
        execute(flat[clamped])
    }

    private func dismissPalette() {
        CommandPaletteOverlayState.isOpen = false
        isPresented = false
    }

    private func execute(_ entry: PaletteEntry) {
        dismissPalette()
        entry.action()
    }
}
