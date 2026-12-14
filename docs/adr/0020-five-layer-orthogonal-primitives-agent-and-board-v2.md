# ADR 0020: Five-layer orthogonal primitives, unified Agent, Board v2, and hyperrepo adapter

- Date: 2026-12-14
- Status: Accepted
- Decided by: Owner [D73], [D74], [D75], [D76]
- Related: [ADR 0004](0004-tree-jsonl-sessions-compaction-and-steering.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0008](0008-hyperrepo-worktree-backend.md), [ADR 0013](0013-multi-provider-model-client-and-openai-responses.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [primitives and hyperrepo interview](../interviews/2026-12-14-primitives-and-hyperrepo-interview.md)

## Context

`epsilon` grew separate nouns for solo sessions, swarm members, and the
persistent User Agent (ADR 0004, ADR 0007, ADR 0014), overlapping `bus.*` and
`mesh.*` RPCs (ADR 0016, ADR 0019), provider-leaked `gemini.*` namespaces
(ADR 0009), a flat untyped board (ADR 0007), and a `hyperrepo` adapter written
before the open-source `hr-cli` contract stabilized (ADR 0008). As multi-node
swarms scale, duplicated concepts obscure layer boundaries and weaken
simplicity and verifiability `[D4]`.

## Decision

Decided `[D73]` `[D74]` `[D75]` `[D76]`: organize `epsilon` into five strict
downward-only layers, unify `Agent`, evolve `Board` into a structured threaded
causal log, and align the `hyperrepo` adapter to open-source `hr-cli`:

1. **Five-layer orthogonal architecture (`[D74]`)**: enforce downward-only
   dependencies across:
   - Layer 1 (Mesh and Transport): `Node` identity, CA cert chains,
     Unix/SSH/`iroh`/ZK-Rendezvous framing, and file/git transfer, with
     automatic background inbound framing rather than user `*.poll` verbs.
   - Layer 2 (Execution): `Agent`, `Project`/`Workspace` (`git worktree` and
     `hyperrepo`), MCP/skills, and local fail-closed `TokenBudget`.
   - Layer 3 (Coordination): structured threaded `Board` v2 and `Schedules` /
     reactive wake-ups.
   - Layer 4 (Governance): receiver-side `Policy` admission, budgets, and
     `PR-09` dirty-worktree guards.
   - Layer 5 (Stateless Views): `WebUI`, `TUI`, `Mobile`, `CLI`, unified
     `Inbox` read-projection over Approvals, open Board `DecisionRequest`s,
     and Alerts, plus on-demand `Diagnostics`.
   Consolidate overlapping `bus.*` under canonical `mesh.*` and internalize
   `gemini.*` behind provider-agnostic `models.cache.*` and `models.files.*`
   while retaining backwards-compatible RPC shims during migration (proposed).
2. **Unified `Agent` primitive (`[D73]`)**: model `Solo`, `SwarmMember`, and
   `UserAgent` through one orthogonal `Agent` descriptor
   `(SessionTree, Model, Workspace, Node, parent?, epoch?)` exposed via
   `agent.list`, `agent.get`, and `agent.tree`, while preserving lossless
   backwards-compatible JSONL/roster deserialization (`PR-02`) and CLI
   aliases (proposed).
3. **Structured threaded Board v2 (`[D75]`)**: extend `board.jsonl` and
   `OfflineSwarmSync` (`PR-06`) with six typed entry kinds (`Message`,
   `DecisionRequest`, `Handoff`, `TaskCard`, `ReviewVerdict`, `SystemAlert`),
   threading (`thread_id`, `reply_to`), and append-only causal `Resolve` ops
   with deterministic open/resolved computation and lossless v1 `board.jsonl`
   deserialization (`PR-02`) (proposed).
4. **Open-source `hyperrepo` Layer-2 backend (`[D76]`)**: align
   `HyperrepoBackend` to the real open-source `hr-cli` `--json` contract
   (`hello`/`doctor`, `create`, `fork`, `status`, `salvage`, teardown) with
   `PR-08` flag-injection validation, `PR-09` dirty-worktree guards, and
   offline deterministic mock tests plus optional live `hr` checks `[D8]`
   (proposed).

## Consequences

- Downward-only layers eliminate cyclic dependencies between transport,
  execution, coordination, governance, and UI views `[D4]` `[D74]`.
- Additive `#[serde(default)]` wire fields and RPC shims keep existing TUI,
  WebUI, and v1 `board.jsonl` artifacts working without breaking changes
  (`PR-02`).
- Typed `DecisionRequest` and causal `Resolve` ops let Layer-5 `Inbox` project
  coordination blockers deterministically across partitioned nodes (`PR-01`,
  `PR-06`).
- Retaining temporary `bus.*` and `gemini.*` shims adds small dispatch surface
  until clients migrate; removal thresholds are `"TBD, measure first"`
  (proposed).

## Alternatives considered

- Hard-breaking RPC rename without shims: cleaner surface immediately, but
  breaks concurrent WebUI and TUI clients (`PR-02`).
- Separate database for Board v2 threads and resolutions: faster ad-hoc
  queries, but breaks append-only `board.jsonl` and `OfflineSwarmSync`
  convergence (`PR-02`, `PR-06`).
- Replace `git worktree` fallback with `hyperrepo` only: fewer code paths,
  but fails when `hr` is absent (ADR 0008).
