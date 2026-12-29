# Architecture decision records

Status: Draft v3 (2026-12-29). Keeping ADRs, owner-led design, and the lean
risk-tiered operating model are Decided `[D3]` `[D64]` (ADR 0001) (ADR 0015).
Architectural ADRs 0003 through 0010, 0013, 0014, 0016 through 0021, and 0025
through 0029 are Accepted by owner design decisions `[D3]`, `[D13]` through
`[D62]`, `[D66]` through `[D71]`, `[D73]` through `[D76]`, `[D78]`, `[D80]`,
`[D84]`, `[D85]`, and `[D86]` through `[D91]` (ADR 0021 supersedes ADR 0014's
bespoke `UserAgentStore`; ADR 0028 supersedes ADR 0014's three-tier split while
preserving `[D45]`, `[D56]`, `[D57]`, `[D58]`, and `PR-02` shims, and refines
ADRs 0007, 0019, 0020, 0021, and 0025; ADR 0029 extends ADR 0027 with Tier A
blind relay UX primitives, Tier B sidecar boundaries, and Tier C red lines).
Scope: what an ADR is, when one is required, lifecycle rules, verdicts, and the
index of all ADRs.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
[personal mesh interview](../interviews/2026-12-13-personal-mesh-interview.md),
[primitives and hyperrepo interview](../interviews/2026-12-14-primitives-and-hyperrepo-interview.md),
[megacooking primitives interview](../interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md),
[agent tree unification interview](../interviews/2026-12-26-agent-tree-unification-interview.md),
[first-party relay UX interview](../interviews/2026-12-29-first-party-relay-ux-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## What an ADR is

One short Markdown file recording one decision: context, choice, checkable
consequences, and alternatives that lost. Start from [template.md](template.md).
Design lives in `docs/north-star/`. Delivery status never lives in an ADR.

## When an ADR is required

Write an ADR before acting on:
- a change to `03-semantics.md` or any named property `PR-*`;
- a change to core tool contract, skills/MCP bridge, RPC/SSH protocol,
  swarm model, session format, workspace backend, or Gemini client contract;
- a change to verification strategy, gates, or the protected verification set;
- any change to a Decided or Accepted position.

## Lifecycle

Allowed statuses: `Proposed`, `Accepted`, `Rejected`, `Superseded by NNNN`.

- **Created as Accepted**: only for an owner decision recorded in an interview
  (`Decided by: Owner [D#]`).
- **Proposed to Accepted**: owner decision in a design interview `[D3]` for
  architectural ADRs, or 1 fresh-context Reviewer fails to refute (ADR 0015)
  for non-owner operational, gate, and protected-set ADRs.
- **Proposed to Rejected**: owner rejects it, or review fails and the author
  stops revising.
- **Accepted to Superseded by NNNN**: ADR NNNN is Accepted and cites this ADR.

## Rules

1. **One decision.** If Decision needs "and also", split into two ADRs.
2. **At most 600 words** by `wc -w` (602 when `Status:` reads `Superseded by NNNN`).
3. **Immutable once Accepted**, except `Status:` (and `Decided by:` in the
   accepting change). Supersede; never edit.
4. **Never reuse a number.** Four digits, sequential from `0001`.
5. **File name**: `NNNN-kebab-title.md`.
6. **One index.** Every ADR file has one matching row below with identical
   status, updated in the same change.

## Verdict files

Historical 3-lens quorum verdicts (ADRs 0011 and 0012, prior to ADR 0015) remain
archived at `docs/adr/verdicts/NNNN-rR-<lens>.md` (<= 600 words) so dissenting
objections stay visible. Under ADR 0015, non-owner operational, gate, and
protected-set ADR reviews record a single fresh-context verdict at
`docs/adr/verdicts/NNNN-rR-reviewer.md` (<= 600 words) naming reviewer session,
commit or SHA-256 reviewed, concrete checks tried, and result (`REFUTED` or
`NO REFUTATION`), linked from the accepting ADR's `Decided by:` field.

## Index

| ADR | Title | Status | Decided by |
| --- | --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted | Owner [D3] |
| [0002](0002-agent-quorum-acceptance.md) | Owner-led design and agent quorum acceptance | Superseded by 0015 | Owner [D3] |
| [0003](0003-narrow-core-tools-and-yolo-execution.md) | Two-tool bash-first core and yolo execution | Accepted | Owner [D10], [D13], [D17], [D20], [D24] |
| [0004](0004-tree-jsonl-sessions-compaction-and-steering.md) | Append-only JSONL tree sessions, compaction, and dual steering | Accepted | Owner [D9], [D14], [D15], [D16] |
| [0005](0005-per-user-daemon-rpc-and-ssh-transport.md) | Per-user persistent daemon, RPC protocol, and SSH bridge | Accepted | Owner [D11], [D18], [D31], [D36] |
| [0006](0006-skills-and-cli-bridged-mcp-extensibility.md) | Declarative skills and CLI-bridged MCP extensibility | Accepted | Owner [D2], [D25], [D26], [D28], [D32] |
| [0007](0007-swarm-board-cli-and-reactive-wakeups.md) | Shared swarm board, CLI orchestration, and reactive wake-ups | Accepted | Owner [D1], [D12], [D21], [D22], [D27], [D35] |
| [0008](0008-hyperrepo-worktree-backend.md) | Workspace backend seam using hyperrepo directly with git fallback | Accepted | Owner [D23], [D33], [D35] |
| [0009](0009-native-gemini-full-api-client.md) | Native direct Gemini REST and SSE client | Accepted | Owner [D5], [D19], [D29], [D34] |
| [0010](0010-thin-ratatui-client-and-swarm-view.md) | Thin ratatui TUI client with Pi minimalism and Swarm view | Accepted | Owner [D1], [D9], [D30], [D36] |
| [0011](0011-compile-time-determinism-lints.md) | Enforce compile-time determinism Clippy bans in pure core crates | Accepted | Quorum 2/3 ([correctness](verdicts/0011-r1-correctness.md), [simplicity](verdicts/0011-r1-simplicity.md); dissent: [verifiability](verdicts/0011-r1-verifiability.md)) |
| [0012](0012-gate-and-stamp-enforcement.md) | Enforce gates, stamps, and protected-set isolation in two tiers | Accepted | Quorum 3/3 ([correctness](verdicts/0012-r2-correctness.md), [verifiability](verdicts/0012-r2-verifiability.md), [simplicity](verdicts/0012-r2-simplicity.md)) |
| [0013](0013-multi-provider-model-client-and-openai-responses.md) | Multi-provider ModelClient routing and native OpenAI Responses API | Accepted | Owner [D46], [D48], [D51] |
| [0014](0014-projects-agent-tree-and-persistent-user-agent.md) | First-class Project boundary, hierarchical agent trees, and persistent User Agent (three-tier split superseded by ADR 0028; `UserAgentStore` superseded by ADR 0021) | Accepted | Owner [D45], [D56], [D57], [D58] |
| [0015](0015-lean-risk-tiered-workflow.md) | Lean risk-tiered operating model | Accepted | Owner [D64] |
| [0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md) | Layered iroh bus, zero-trust swarm CA, and offline sync | Accepted | Owner [D39], [D40], [D42], [D43], [D49], [D50], [D52], [D61] |
| [0017](0017-wasm-webui-thin-rpc-client.md) | Rust/WASM WebUI thin RPC client via epsilon web | Accepted | Owner [D55] |
| [0018](0018-nix-packaging-compute-bootstrap-and-token-budgets.md) | Nix flake packaging, configurable VM bootstrap, and token-first budgets | Accepted | Owner [D59], [D60], [D62] |
| [0019](0019-personal-multi-project-multi-node-mesh.md) | Personal multi-project, multi-node mesh | Accepted | Owner [D66], [D67], [D68], [D69], [D70], [D71] |
| [0020](0020-five-layer-orthogonal-primitives-agent-and-board-v2.md) | Five-layer orthogonal primitives, unified Agent, Board v2 Cards, and hyperrepo adapter | Accepted | Owner [D73], [D74], [D75], [D76], [D78] |
| [0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md) | Five-primitive consolidation, ScopeSyncLog persistence, and downward-only layer DAG | Accepted | Owner [D80], [D84], [D85] |
| [0022](0022-external-ci-gate-enforcement.md) | Enforce mechanical gates externally via GitHub Actions CI | Accepted | ADR 0015 reviewer (`f005a7d1`) |
| [0023](0023-verdict-validity-and-freshness.md) | Define mechanical verdict validity and freshness rules | Accepted | ADR 0015 reviewer (`f005a7d1`) |
| [0024](0024-mesh-first-transport-and-full-node-rpc.md) | Mesh-first unified DaemonTransport and receiver-enforced full-node RPC | Proposed | Pending owner review |
| [0025](0025-unified-logical-ui-model.md) | Unified pure-Rust logical UI model crate across all clients | Accepted | Owner [D3] |
| [0026](0026-epsilon-intelligent-ui.md) | Epsilon Intelligent UI: Layer 1 pure-Rust streaming compiler, 4-tier execution ladder, and CardKind::Interactive | Accepted | Owner [D3] |
| [0027](0027-trustless-global-coordinator-and-multiplayer-foundation.md) | Trustless global coordinator (epsilon-coord) and cross-CA multiplayer foundation | Accepted | Owner [D3] |
| [0028](0028-unified-agent-tree-primitive.md) | Unified AgentTree primitive and epsilon send CLI | Accepted | Owner [D86], [D87], [D88] |
| [0029](0029-first-party-zero-trust-relay-ux.md) | 1st-Party Zero-Trust Relay UX | Accepted | Owner [D89], [D90], [D91] |
