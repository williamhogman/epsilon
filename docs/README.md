# epsilon documentation

Status: Draft v6 (2026-12-15). Founding, detailed architectural,
post-Milestone 1, personal mesh, primitives/hyperrepo, and megacooking
primitives/mobile/flywheel/inbox design decisions are Decided `[D1]` through
`[D85]` and Accepted (ADRs 0001 through 0021). Remaining operational and
post-Milestone 1 items are Proposed.

## Reading order

1. `docs/interviews/` (owner decisions, primary source).
2. `01-vision.md`, `02-values.md`, `03-semantics.md`.
3. `04-architecture.md` through `10-roadmap.md`, in order.
4. The ADRs your task's docs cite.

## Document map

| Path | Purpose |
| --- | --- |
| [README.md](../README.md) | What `epsilon` is and honest current status |
| [AGENTS.md](../AGENTS.md) | Always-on agent rules |
| [CLAUDE.md](../CLAUDE.md) | Imports AGENTS.md |
| [tools/check_docs.py](../tools/check_docs.py) | Docs gate |
| [docs/glossary.md](glossary.md) | Canonical vocabulary |
| [docs/open-questions.md](open-questions.md) | Open operational questions, tensions, closed design list |
| [docs/interviews/2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md) | Founding owner decisions `[D1]`..`[D12]`, verbatim |
| [docs/interviews/2026-12-11-design-interview.md](interviews/2026-12-11-design-interview.md) | Detailed design decisions `[D13]`..`[D38]`, verbatim |
| [docs/interviews/2026-12-12-post-m1-interview.md](interviews/2026-12-12-post-m1-interview.md) | Post-Milestone 1 owner decisions `[D39]`..`[D65]`, verbatim |
| [docs/interviews/2026-12-13-personal-mesh-interview.md](interviews/2026-12-13-personal-mesh-interview.md) | Personal multi-project mesh owner decisions `[D66]`..`[D72]`, verbatim |
| [docs/interviews/2026-12-14-primitives-and-hyperrepo-interview.md](interviews/2026-12-14-primitives-and-hyperrepo-interview.md) | Primitives, 5-layer architecture, Board v2, `hyperrepo`, UX, Card, and reflection decisions `[D73]`..`[D79]`, verbatim |
| [docs/interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md](interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md) | First-principles primitives, mobile app, reflection flywheel, attention inbox, and ADR 0021 approval `[D80]`..`[D85]`, verbatim |
| [docs/north-star/01-vision.md](north-star/01-vision.md) | Problem, audience, goals, non-goals, Milestone 1 Done |
| [docs/north-star/02-values.md](north-star/02-values.md) | Ranked values and tie-breaks |
| [docs/north-star/03-semantics.md](north-star/03-semantics.md) | System contract; defines properties `PR-01` .. `PR-10` |
| [docs/north-star/04-architecture.md](north-star/04-architecture.md) | Crate boundaries, I/O seams, trust boundaries |
| [docs/north-star/05-tools-and-sessions.md](north-star/05-tools-and-sessions.md) | Two-tool core, bash tasks, dual steering, JSONL tree, compaction |
| [docs/north-star/06-rpc-ssh-and-mcp.md](north-star/06-rpc-ssh-and-mcp.md) | Per-user daemon, RPC replay, `epsilon ssh`, MCP CLI pool, TUI |
| [docs/north-star/07-swarms-and-gemini.md](north-star/07-swarms-and-gemini.md) | Swarm board, reactive schedules, `hyperrepo` worktrees, Gemini client |
| [docs/north-star/08-verification.md](north-star/08-verification.md) | Verification pillars, `PR-*` matrix, protected set |
| [docs/north-star/09-agent-workflow.md](north-star/09-agent-workflow.md) | Roles, owner-led design, risk-tiered review, gates, escalation |
| [docs/north-star/10-roadmap.md](north-star/10-roadmap.md) | Milestones and checkable exit criteria (no dates) |
| [docs/adr/README.md](adr/README.md) | ADR rules, statuses, index (ADRs 0001..0023; 0022..0023 Proposed) |
| [docs/adr/template.md](adr/template.md) | ADR template |
| [docs/research/2026-12-11-hyperrepo-worktrees.md](research/2026-12-11-hyperrepo-worktrees.md) | Read-only digest of `hyperrepo` mounted worktrees |
| `docs/adr/verdicts/` | Historical quorum verdicts and operational ADR reviews (ADR 0015) |
| `docs/merges/` | Long merge evidence records linked from merge commits |

## Status labels

- **Decided**: owner decision in an interview (`[D#]`).
- **Accepted**: accepted by owner or operational ADR reviewer (`(ADR NNNN)`).
- **Proposed**: derived by agents, not yet accepted (`(proposed)` or `(ADR NNNN, Proposed)`).
- **Open**: undecided, tracked in [open-questions.md](open-questions.md) (`[Q-...]`).

Any statement citing no `[D#]` and no Accepted ADR is Proposed.

## Rules for docs

- Hard word budgets: `README.md` 350; `docs/README.md` 600; `glossary.md` 1,500
  (60 per entry); north-star docs 1,600 (`03-semantics.md` and
  `08-verification.md` 2,400); ADRs 600 (602 when superseded); verdicts 600;
  research docs 2,800. `AGENTS.md`: 120 lines.
- No invented numbers: cite an interview or `docs/research/`, or write
  `"TBD, measure first"`.
- Link files by relative path only, never `#heading-anchors`.
- Interview files are append-only.
- Prune as well as add. Write each rule once in the doc that owns it.
- Style: Markdown, one `# ` title, sentence-case headings, plain short sentences,
  no em or en dashes, no banned marketing words. North-star docs start with
  `Status:`, `Scope:`, and `Sources:` in the first 12 lines.
- Run `python3 tools/check_docs.py .` before hand-over and report its verdict.
