# ADR 0014: First-class Project boundary, hierarchical agent trees, and persistent User Agent

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D45], [D56], [D57], [D58]
- Related: [ADR 0003](0003-narrow-core-tools-and-yolo-execution.md), [ADR 0004](0004-tree-jsonl-sessions-compaction-and-steering.md), [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0010](0010-thin-ratatui-client-and-swarm-view.md), [docs/interviews/2026-12-12-post-m1-interview.md](../interviews/2026-12-12-post-m1-interview.md)

## Context

Milestone 1 swarms run as flat rosters inside one daemon (ADR 0007) with no
boundary separating unrelated projects, credentials, or agent groups. Across
multiple repositories and hosts, flat rosters hide parent-child delegation, and
a naive daemon-local concierge agent is ambiguous across distributed servers
`[D47]`. The owner needs project separation `[D58]`, hierarchical agent trees
in the UI `[D45]`, and a persistent User Agent for answering questions and
meta-discussing with other agents `[D57]` while preserving the two-tool core
`[D10]` (ADR 0003).

## Decision

Decided `[D45]` `[D56]` `[D57]` `[D58]`: adopt a three-layer domain model
organizing `epsilon` as a personal mesh (proposed) containing one persistent
User Agent alongside isolated first-class Projects, each owning swarms with
hierarchical agent trees:

1. **First-class Project boundary (`[D58]`)**: introduce `Project` as an
   explicit separation boundary for agents and swarms. Boundary details
   (proposed): each project scopes repository and workspace roots, MCP servers
   and skills (ADR 0006), default models, fail-closed token and compute budget
   caps (`[D8]` `[D62]`), disk state under `~/.epsilon/projects/<slug>/`, and
   `project:<slug>`-scoped peer join certs (`[D50]`).
2. **Hierarchical agent trees with UI (`[D45]`)**: extend swarm rosters
   (ADR 0007) to parent-child agent trees exposed in interactive UIs (TUI per
   ADR 0010 and future WASM WebUI `[D55]`). Tree details (proposed): record
   `parent_id` and depth per member, retain the shared durable JSONL board and
   `@mention` wake-ups (`PR-06`), render collapsible parent-child trees in the
   Swarm view, and preserve worker teardown guards (`PR-09`).
3. **Pinned persistent User Agent (`[D56]` `[D57]`)**: run one persistent User
   Agent pinned to a chosen home server (`[D56]`, closing
   `[Q-CONCIERGE-PLACEMENT]` and resolving `[D47]`) to answer owner questions
   and meta-discuss with other agents (`[D57]`). Keep the narrow two-tool core
   (`bash` and `view_image`, `[D10]`, ADR 0003) prompted to use the `epsilon`
   CLI (`[D57]`). Placement and storage details (proposed): model placement as
   `Pinned(server_id)` in isolated `~/.epsilon/user-agent/`, replicate its
   JSONL session tree (ADR 0004) with a monotonic `epoch` fence against
   split-brain writes, support one-command home migration, and leave
   `FailoverPool` additive later.

## Consequences

- Agents, boards, skills, and budgets stay isolated per Project while the User
  Agent bridges projects via the `epsilon` CLI `[D57]` `[D58]`.
- Pinning the User Agent to one home server avoids active-active split-brain
  state `[D47]` `[D56]`, trading automatic failover for manual migration until
  optional failover is added (proposed).
- Keeping `bash` and `view_image` upholds `PR-03` with zero custom LLM tool
  schemas `[D10]` `[D57]`; prompt guidance rather than a tool sandbox governs
  CLI-only use (ADR 0003).
- Parent-child trees clarify delegation in UIs `[D45]` while preserving
  deterministic replay (`PR-01`), lossless JSONL trees (`PR-02`), and ordered
  boards (`PR-06`).
- Fail-closed `epoch` fencing and project-boundary checks uphold `PR-08`
  (proposed).

## Alternatives considered

- Flat rosters without Project boundaries: simpler state, but mixes unrelated
  repositories, skills, and budgets and hides delegation `[D45]` `[D58]`.
- Active-active auto-migrating User Agent on day one: avoids manual migration,
  but adds distributed split-brain complexity before pinned placement is proven
  `[D47]` `[D56]`.
- Remove `bash` from the User Agent for bespoke orchestration tools: narrows
  shell access, but violates the invariant two-tool core `[D10]` `[D57]`
  (ADR 0003).
- Tree-only subagents without a shared board: simpler routing, but drops peer
  visibility and direct handoffs from ADR 0007.
