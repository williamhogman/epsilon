# epsilon documentation

Status: Draft v10 (2026-12-29). Owner decisions `[D1]` through `[D92]` are Decided, and ADRs 0001..0023 and 0025..0029 are Accepted (ADR 0002 superseded by ADR 0015; ADR 0024 Proposed). Remaining operational items are Proposed.

## Track A: User and operator guides

Start here if you are installing, operating, or extending `epsilon`.

| Path | Purpose |
| --- | --- |
| [README.md](../README.md) | Overview, architecture, install, 60-second quickstart, safety model |
| [docs/guides/quickstart.md](guides/quickstart.md) | Install, providers, TUI/CLI sessions, steering, compaction, tasks, patching |
| [docs/guides/swarms-and-worktrees.md](guides/swarms-and-worktrees.md) | Multi-agent swarms, `hyperrepo` / `git worktree`, boards, Cards, schedules |
| [docs/guides/personal-mesh.md](guides/personal-mesh.md) | Personal Mesh CA, `iroh` QUIC pairing, inbound policy, remote dispatch |
| [docs/guides/surfaces.md](guides/surfaces.md) | TUI, Rust/WASM WebUI, Attention Inbox, Chief of Staff, SSH bridge |
| [docs/guides/skills-mcp-and-reflection.md](guides/skills-mcp-and-reflection.md) | Skills, CLI-bridged MCP pool, zero-token telemetry flywheel |
| [docs/guides/architecture.md](guides/architecture.md) | Five-layer primitives, daemon RPC, deterministic simulation |
| [crates/README.md](../crates/README.md) | 15-crate workspace reference and dependency DAG |
| [mobile/ios/README.md](../mobile/ios/README.md) | Native SwiftUI iOS companion app and C-ABI FFI bridge |

## Track B: Design authority, ADRs, and history

Read in order when changing architecture or semantics: `docs/interviews/` -> `01-vision.md`..`03-semantics.md` -> `04-architecture.md`..`10-roadmap.md` -> cited ADRs.

| Path | Purpose |
| --- | --- |
| [AGENTS.md](../AGENTS.md) / [CLAUDE.md](../CLAUDE.md) | Always-on agent rules and import stub |
| [tools/check_docs.py](../tools/check_docs.py) | Mechanical docs gate |
| [docs/glossary.md](glossary.md) | Canonical vocabulary |
| [docs/open-questions.md](open-questions.md) | Open operational questions, tensions, closed list |
| [2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md) | Founding owner decisions `[D1]`..`[D12]` |
| [2026-12-11-design-interview.md](interviews/2026-12-11-design-interview.md) | Detailed design decisions `[D13]`..`[D38]` |
| [2026-12-12-post-m1-interview.md](interviews/2026-12-12-post-m1-interview.md) | Post-Milestone 1 decisions `[D39]`..`[D65]` |
| [2026-12-13-personal-mesh-interview.md](interviews/2026-12-13-personal-mesh-interview.md) | Personal Mesh decisions `[D66]`..`[D72]` |
| [2026-12-14-primitives-and-hyperrepo-interview.md](interviews/2026-12-14-primitives-and-hyperrepo-interview.md) | Primitives, Board v2, `hyperrepo`, Card, reflection `[D73]`..`[D79]` |
| [2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md](interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md) | Five-primitive consolidation, mobile, flywheel, inbox `[D80]`..`[D85]` |
| [2026-12-26-agent-tree-unification-interview.md](interviews/2026-12-26-agent-tree-unification-interview.md) | Unified `AgentTree` primitive and `epsilon send` CLI `[D86]`..`[D88]` |
| [2026-12-29-first-party-relay-ux-interview.md](interviews/2026-12-29-first-party-relay-ux-interview.md) | 1st-party zero-trust relay UX, push, offline approvals `[D89]`..`[D91]` |
| [2026-12-29-simplification-wave-interview.md](interviews/2026-12-29-simplification-wave-interview.md) | Simplification portfolio O1-O7 and `[D29]` relaxation `[D92]` |
| [01-vision.md](north-star/01-vision.md) / [02-values.md](north-star/02-values.md) | Problem, goals, non-goals, ranked values |
| [03-semantics.md](north-star/03-semantics.md) / [04-architecture.md](north-star/04-architecture.md) | System contract (`PR-01`..`PR-10`), crate seams, trust boundaries |
| [05-tools-and-sessions.md](north-star/05-tools-and-sessions.md) / [06-rpc-ssh-and-mcp.md](north-star/06-rpc-ssh-and-mcp.md) | Two-tool loop, JSONL trees, daemon RPC, SSH, MCP, TUI |
| [07-swarms-and-gemini.md](north-star/07-swarms-and-gemini.md) / [08-verification.md](north-star/08-verification.md) | Swarms, `hyperrepo`, Gemini client, verification pillars |
| [09-agent-workflow.md](north-star/09-agent-workflow.md) / [10-roadmap.md](north-star/10-roadmap.md) | Risk-tiered workflow, gates, milestones |
| [docs/adr/README.md](adr/README.md) / [template.md](adr/template.md) | ADR rules, index (ADRs 0001..0029), template; verdicts in `docs/adr/verdicts/` |
| [2026-12-11-hyperrepo-worktrees.md](research/2026-12-11-hyperrepo-worktrees.md) | Read-only digest of `hyperrepo` mounted worktrees |
| [2026-12-15-attention-inbox-and-cos.md](research/2026-12-15-attention-inbox-and-cos.md) | Survey of attention inboxes and Chief-of-Staff agents |
| [2026-12-15-layered-orthogonality-audit.md](research/2026-12-15-layered-orthogonality-audit.md) | Five-layer orthogonality audit and simplifications |
| [2026-12-15-persistence-and-primitives-ideation.md](research/2026-12-15-persistence-and-primitives-ideation.md) | Persistence and five-primitive ideation |
| [2026-12-23-harness2-evaluation.md](research/2026-12-23-harness2-evaluation.md) | Static evaluation of Harness2 and Epsilon contrastive fit |
| [2026-12-25-agensh-evaluation.md](research/2026-12-25-agensh-evaluation.md) | Agensh task selections, scoring and proposed Swarm experiments |

## Status labels

- **Decided**: owner decision in an interview (`[D#]`).
- **Accepted**: accepted by owner or operational ADR reviewer (`(ADR NNNN)`).
- **Proposed**: derived by agents, not yet accepted (`(proposed)` or `(ADR NNNN, Proposed)`).
- **Open**: undecided, tracked in [open-questions.md](open-questions.md) (`[Q-...]`).

## Rules for docs

- Word budgets: `README.md` 1,200; `docs/README.md` 600; `docs/guides/*.md` 3,000; `crates/README.md` 2,000; `glossary.md` 1,500; north-star 1,600 (`03-semantics.md`, `08-verification.md` 2,400); ADRs 600 (602 superseded); verdicts 600; research 2,800. `AGENTS.md`: 120 lines.
- No invented numbers; relative links only (no `#anchors`); append-only interviews; one `# ` H1 title; no em/en dashes or banned marketing words.
- Run `python3 tools/check_docs.py .` before hand-over.
