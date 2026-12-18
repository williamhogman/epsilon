import Foundation

/// A single node in a swarm's hierarchical Depth 0 -> Depth 1 -> Depth 2 Agent Tree.
public struct AgentTreeNode: Sendable, Hashable, Identifiable {
    public var id: String { "\(swarmId):\(member.name)" }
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
}

/// Deterministic Depth-0 / Depth-1 / Depth-2 Agent Tree builder with active-first sorting.
public enum AgentTreeBuilder {
    public static func stateRank(_ state: String) -> Int {
        switch state.lowercased() {
        case "working", "running", "active": return 0
        case "waiting", "paused", "stalled": return 1
        case "stopped", "idle": return 2
        case "killed", "failed", "error": return 3
        default: return 4
        }
    }

    public static func buildTree(
        roster: SwarmRoster,
        peerId: String,
        nodeLabel: String
    ) -> [AgentTreeNode] {
        let membersByName = roster.members
        guard !membersByName.isEmpty else { return [] }

        var childrenByParent: [String: [SwarmMember]] = [:]
        var roots: [SwarmMember] = []

        for member in membersByName.values {
            let parentName = member.parent ?? member.spawnedBy
            if let parentName, parentName != member.name, membersByName[parentName] != nil {
                childrenByParent[parentName, default: []].append(member)
            } else {
                roots.append(member)
            }
        }

        var visited = Set<String>()

        func makeNode(_ member: SwarmMember, depth: Int) -> AgentTreeNode {
            visited.insert(member.name)
            let rawChildren = (childrenByParent[member.name] ?? []).filter { !visited.contains($0.name) }
            let childNodes = rawChildren
                .map { makeNode($0, depth: depth + 1) }
                .sorted(by: nodeSort)
            let effectiveDepth = max(depth, Int(member.depth))
            return AgentTreeNode(
                swarmId: roster.swarmId,
                peerId: peerId,
                nodeLabel: nodeLabel,
                member: member,
                effectiveDepth: effectiveDepth,
                children: childNodes
            )
        }

        var rootNodes = roots
            .sorted(by: memberSort)
            .compactMap { m -> AgentTreeNode? in
                guard !visited.contains(m.name) else { return nil }
                return makeNode(m, depth: Int(m.depth))
            }

        for member in membersByName.values.sorted(by: memberSort) where !visited.contains(member.name) {
            rootNodes.append(makeNode(member, depth: Int(member.depth)))
        }

        return rootNodes.sorted(by: nodeSort)
    }

    private static func memberSort(_ lhs: SwarmMember, _ rhs: SwarmMember) -> Bool {
        let lr = stateRank(lhs.state)
        let rr = stateRank(rhs.state)
        if lr != rr { return lr < rr }
        if lhs.depth != rhs.depth { return lhs.depth < rhs.depth }
        return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
    }

    private static func nodeSort(_ lhs: AgentTreeNode, _ rhs: AgentTreeNode) -> Bool {
        if lhs.hasActiveDescendant != rhs.hasActiveDescendant {
            return lhs.hasActiveDescendant && !rhs.hasActiveDescendant
        }
        let lr = stateRank(lhs.member.state)
        let rr = stateRank(rhs.member.state)
        if lr != rr { return lr < rr }
        if lhs.effectiveDepth != rhs.effectiveDepth {
            return lhs.effectiveDepth < rhs.effectiveDepth
        }
        return lhs.member.name.localizedCaseInsensitiveCompare(rhs.member.name) == .orderedAscending
    }
}
