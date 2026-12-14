# ADR 0020: Five-layer orthogonal primitives, unified Agent, Board v2 Cards, and hyperrepo adapter

- Date: 2026-12-14
- Status: Accepted
- Decided by: Owner [D73], [D74], [D75], [D76], [D78]
- Related: [ADR 0004](0004-tree-jsonl-sessions-compaction-and-steering.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0008](0008-hyperrepo-worktree-backend.md), [ADR 0013](0013-multi-provider-model-client-and-openai-responses.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [primitives and hyperrepo interview](../interviews/2026-12-14-primitives-and-hyperrepo-interview.md)

## Context

`epsilon` grew separate nouns for solo sessions, swarm members, and the
persistent User Agent (ADR 0004, ADR 0007, ADR 0014), overlapping `bus.*` and
`mesh.*` RPCs (ADR 0016, ADR 0019), provider-leaked `gemini.*` namespaces
(ADR 0009), a flat untyped board without structured user-facing questions or
extensible cards (ADR 0007), and a `hyperrepo` adapter written before
open-source `hr-cli` stabilized (ADR 0008). Duplicated concepts obscure layer
boundaries and weaken simplicity and verifiability `[D4]`.

## Decision

Decided `[D73]` `[D74]` `[D75]` `[D76]` `[D78]`: organize `epsilon` into five
downward-only layers, unify `Agent`, evolve `Board` into a structured threaded
causal log hosting first-class extensible `Card`s, and align `HyperrepoBackend`
to open-source `hr-cli`:

1. **Five-layer orthogonal architecture (`[D74]`)**: enforce downward-only
   dependencies across Layer 1 (Mesh and Transport: `Node` identity, CA certs,
   Unix/SSH/`iroh`/ZK-Rendezvous, file/git transfer, automatic inbound framing
   without leaked `*.poll` verbs), Layer 2 (Execution: `Agent`,
   `Project`/`Workspace`, MCP/skills, local fail-closed `TokenBudget`),
   Layer 3 (Coordination: `Board` v2 with `Card`s and `Schedules`/wake-ups),
   Layer 4 (Governance: receiver-side `Policy` admission, budgets, `PR-09`
   guards), and Layer 5 (Stateless Views: `WebUI`, `TUI`, `Mobile`, `CLI`,
   unified `Inbox` read-projection, on-demand `Diagnostics`). Consolidate
   `bus.*` into `mesh.*` and internalize `gemini.*` behind `models.cache.*`
   and `models.files.*` with backwards-compatible RPC shims (proposed).
2. **Unified `Agent` primitive (`[D73]`)**: model `Solo`, `SwarmMember`, and
   `UserAgent` via one `Agent` descriptor `(SessionTree, Model, Workspace,
   Node, parent?, epoch?)` exposed through `agent.{list,get,tree,spawn}` with
   lossless deserialization (`PR-02`) and CLI aliases (proposed).
3. **Structured threaded Board v2 and extensible `Card` primitive (`[D75]`
   `[D78]`)**: extend `board.jsonl` and `OfflineSwarmSync` (`PR-06`) with typed
   entries (`Message`, `DecisionRequest`, `Handoff`, `TaskCard`,
   `ReviewVerdict`, `SystemAlert`), threading (`thread_id`, `reply_to`),
   causal `Resolve` ops, and first-class `Card` and `CardResponse` entries
   (`Open -> Responded -> Resolved | Expired | Cancelled`, optional
   `parent_card_id` nesting). `CardKind` provides base `Question` plus typed
   `Approval` (enforcing `[D68]`/`[D70]` receiver-side policy,
   `payload_sha256`, and `expires_at_ms`), `Handoff`, `Review`, `Artifact`,
   `Alert`, and size-bounded `Custom` (`PR-08`). Under `[D10]`, agents invoke
   `epsilon card {ask,post,respond,list,show,await}` inside `bash`: default
   `ask`/`post` returns `card_id` immediately with reactive wake-up on
   response, while `await` / `--wait` subscribes via `events.subscribe` with
   zero busy-polling and bounded timeout. Layer-5 `Inbox` projects all Open
   Cards addressed to `@user` alongside approvals and alerts (proposed).
4. **Open-source `hyperrepo` Layer-2 backend (`[D76]`)**: align
   `HyperrepoBackend` to real `hr-cli` `--json` commands (`hello`/`doctor`,
   `create`, `fork`, `status`, `salvage`, teardown) with `PR-08` validation,
   `PR-09` dirty-worktree guards, and offline mock plus optional live checks
   `[D8]` (proposed).

## Consequences

- Downward-only layers remove cyclic dependencies across transport, execution,
  coordination, governance, and UI views `[D4]` `[D74]`.
- Additive `#[serde(default)]` wire fields and RPC shims keep existing TUI,
  WebUI, and v1 `board.jsonl` files working losslessly (`PR-02`).
- Hosting `Card` and `CardResponse` directly on the causal Board gives offline
  multi-master sync (`PR-06`), zero-token reactive wake-ups, and one unified
  Attention Inbox without adding a third core tool (`[D10]`, `[D78]`).
- Temporary `bus.*` and `gemini.*` shims add modest dispatch surface until
  clients migrate; removal thresholds are `"TBD, measure first"` (proposed).

## Alternatives considered

- Adding a dedicated `ask_user` core tool: breaks the two-tool core `[D10]`
  and duplicates board persistence `[D78]`.
- Separate database for Board v2 cards and threads: breaks append-only
  `board.jsonl` and `OfflineSwarmSync` convergence (`PR-02`, `PR-06`).
- Hard-breaking RPC rename without shims: breaks concurrent WebUI and TUI
  clients (`PR-02`).
