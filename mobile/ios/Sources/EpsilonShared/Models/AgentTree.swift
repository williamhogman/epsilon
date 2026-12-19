import Foundation

/// A single node in a swarm's hierarchical Depth 0 -> Depth 1 -> Depth 2 Agent Tree.
///
/// Node identity includes `peerId` (`"\(peerId):\(swarmId):\(member.name)"`) so swarms sharing a
/// name across different mesh nodes never collide in SwiftUI `ForEach` / `List` diffing (Bug #12).
/// Ordering is delegated strictly to Rust `epsilon-ui-model` (`SidebarTreeView` / `AgentsRosterView`).
public struct AgentTreeNode: Sendable, Hashable, Identifiable {
    public var id: String { "\(peerId):\(swarmId):\(member.name)" }
    public let swarmId: String
    public let peerId: String
    public let nodeLabel: String
    public let member: SwarmMember
    public let effectiveDepth: Int
    public let children: [AgentTreeNode]

    public init(
        swarmId: String,
        peerId: String,
        nodeLabel: String,
        member: SwarmMember,
        effectiveDepth: Int,
        children: [AgentTreeNode] = []
    ) {
        self.swarmId = swarmId
        self.peerId = peerId
        self.nodeLabel = nodeLabel
        self.member = member
        self.effectiveDepth = effectiveDepth
        self.children = children
    }

    public var hasActiveDescendant: Bool {
        member.isActive || children.contains(where: \.hasActiveDescendant)
    }

    public var subtreeCount: Int {
        1 + children.reduce(0) { $0 + $1.subtreeCount }
    }

    public func flattened() -> [AgentTreeNode] {
        [self] + children.flatMap { $0.flattened() }
    }

    /// Assemble nested `AgentTreeNode`s directly from Rust `UiModel`'s canonically sorted
    /// `SwarmTreeRowDTO` sequence, preserving Rust's exact ordering (coordinator pinned,
    /// deterministic sibling ordering) with zero duplicated Swift sorting rules.
    public static func fromRustRows(
        swarmId: String,
        peerId: String,
        nodeLabel: String,
        rows: [SwarmTreeRowDTO],
        roster: SwarmRoster? = nil
    ) -> [AgentTreeNode] {
        guard !rows.isEmpty else { return [] }

        let memberByName: [String: SwarmMember] = Dictionary(
            rows.map { row in
                if let existing = roster?.members[row.name] {
                    return (row.name, existing)
                }
                let synthesized = SwarmMember(
                    name: row.name,
                    sessionId: row.sessionId,
                    state: row.state,
                    model: row.model,
                    workspaceMode: row.workspaceMode,
                    branch: row.branch,
                    spawnedBy: row.spawnedBy,
                    parent: row.parent,
                    depth: UInt32(clamping: row.depth),
                    hostPeer: row.hostPeer
                )
                return (row.name, synthesized)
            },
            uniquingKeysWith: { first, _ in first }
        )

        let rowByName = Dictionary(rows.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        var childrenByParent: [String: [String]] = [:]
        var rootNames: [String] = []

        for row in rows {
            let parentName = row.parent ?? row.spawnedBy
            if let parentName, parentName != row.name, rowByName[parentName] != nil {
                childrenByParent[parentName, default: []].append(row.name)
            } else {
                rootNames.append(row.name)
            }
        }

        var visited = Set<String>()

        func makeNode(_ name: String, depth: Int) -> AgentTreeNode? {
            guard !visited.contains(name), let member = memberByName[name], let row = rowByName[name] else {
                return nil
            }
            visited.insert(name)
            let childNodes = (childrenByParent[name] ?? []).compactMap { makeNode($0, depth: depth + 1) }
            return AgentTreeNode(
                swarmId: swarmId,
                peerId: peerId,
                nodeLabel: nodeLabel,
                member: member,
                effectiveDepth: max(depth, row.depth),
                children: childNodes
            )
        }

        var roots = rootNames.compactMap { makeNode($0, depth: rowByName[$0]?.depth ?? 0) }
        for row in rows where !visited.contains(row.name) {
            if let node = makeNode(row.name, depth: row.depth) {
                roots.append(node)
            }
        }
        return roots
    }
}
