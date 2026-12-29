# ADR 0028: Unified AgentTree primitive and epsilon send CLI

- Date: 2026-12-26
- Status: Accepted
- Decided by: Owner [D86], [D87], [D88]
- Related: [ADR 0004](0004-tree-jsonl-sessions-compaction-and-steering.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [ADR 0020](0020-five-layer-orthogonal-primitives-agent-and-board-v2.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [ADR 0025](0025-unified-logical-ui-model.md), [2026-12-26 agent tree unification interview](../interviews/2026-12-26-agent-tree-unification-interview.md)

## Context

`epsilon` currently maintains five special-cased agent concepts across stores,
RPCs, CLI commands, and UI views: Root Chief of Staff, Project Chief of Staff,
Swarm Coordinator, Swarm Worker, and Free-Floating Session. Each carries
parallel registries, promotion flows (`session.promote`), bespoke replication
(`OfflineSwarmSync`, `EpochFenceNotice`, `UserAgentBackupSnapshot`), separate
CLI verbs (`epsilon cos`, `epsilon swarm`, `epsilon session`), and fragmented
navigation routes. That duplication creates boundary drift and erodes
`Correctness > Verifiability > Simplicity` `[D4]`.

## Decision

Decided `[D86]` `[D87]` `[D88]`: collapse all five legacy agent roles onto one
`AgentNode` / `AgentTree` primitive and unify messaging on `epsilon send`,
superseding ADR 0014's three-tier `UserAgent + Projects -> Swarms` split while
preserving `[D45]`, `[D56]`, `[D57]`, and `[D58]`, and refining ADR 0007,
ADR 0019, ADR 0020, ADR 0021, and ADR 0025:

1. **Single `AgentNode` / `AgentTree` primitive (`[D86]`)**: identify every
   node with `AgentId == ScopeId`, `parent_id`, `slug`, `session_id`, and
   orthogonal fields `project`, `privacy` (`PrivacyBoundary`), `replication`,
   `single_voice`, `policy` (`ScopePolicy`), `workspace_mode`, `has_memory`,
   `boot_skills`, lazy `board: Option<BoardBinding>`, `disposition`,
   `pinned_node`, and `lease_epoch`. Root CoS, Project CoS, Swarm Coordinator,
   Swarm Worker,
   and Free-Floating Session reduce strictly to configurations of `AgentNode`;
   retire `session.promote`. Keep the intra-session JSONL `SessionTree`
   (ADR 0004) distinct and name it `branches` in CLI and UI.
2. **Stronger security, routing, and persistence invariants (`[D86]`)**:
   enforce monotonic narrowing of `(project, privacy, replication, ScopePolicy)`
   down every subtree; return uniform anti-oracle `NOT_FOUND` for any `Sealed`
   node across local and mesh reads (`PR-08`); keep owner `Approval` lock
   strictly identity-based (`[D68]` `[D70]`); store private outside-repo
   `MEMORY.md` at `<home>/scopes/<id>/memory/MEMORY.md` (`[D59]` `[D80]`
   `[D85]`); enforce strictly downward `agent.send` with Board-routed upward
   and peer wake-ups forming an anti-loop causal DAG (`PR-06`); and replace
   `OfflineSwarmSync`, `EpochFenceNotice`, and `UserAgentBackupSnapshot` with
   `ScopeSyncLog` plus `ActiveWriterLease` (ADR 0021).
3. **Unified surface and migration (`[D87]` `[D88]`)**: expose canonical
   `agent.*` RPCs and flagship `epsilon send <TARGET> [MESSAGE...]` with `/`
   tree-path addressing (`/`, `/<project>`, `/<project>/<node>/<child>`, `..`,
   `./<child>`, `@<sibling>`, `id:<id>`) and sync replies by default plus
   `--no-wait`. Collapse UI navigation in `epsilon-ui-model` (ADR 0025) to two
   routes (`Inbox | Agent`) with recursive `AgentTreeNodeView`. Preserve thin
   `PR-02` wire shims and bounded deprecation-warning `cos`, `swarm`, and
   `session` CLI aliases through migration, removing them in the final cleanup
   PR. Run an idempotent zero-loss boot importer preserving `Sealed` via OR
   semantics and dirty worktrees (`PR-09`).

## Consequences

- One node model, one `ScopeSyncLog` replication substrate, and one `agent.*`
  RPC family shrink daemon, CLI, and UI code while preserving `PR-01`..`PR-10`.
- Monotonic narrowing and uniform `NOT_FOUND` close cross-project and `Sealed`
  existence leaks mechanically (`PR-08`).
- Bounded CLI aliases and `PR-02` wire shims allow incremental migration with
  zero data loss before clean alias removal (`[D88]`).
- Naming intra-session history `branches` prevents user confusion between
  `AgentTree` and `SessionTree` (ADR 0004).

## Alternatives considered

- Keep separate `UserAgent`, `Swarm`, and free-session stores behind facade
  helpers: avoids migration, but preserves five-way drift and `session.promote`.
- Drop `cos`/`swarm`/`session` CLI aliases immediately: cleaner day one, but
  breaks scripts and skills mid-migration `[D88]`.
- Allow arbitrary upward or cyclic `agent.send` bypassing the Board: shorter
  peer sends, but loses causal DAG anti-loop guarantees and Board visibility.
