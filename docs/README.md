# epsilon documentation

Status: Draft v0 (2026-12-11). Decided items are owner decisions. Accepted items
are recorded in ADRs (ADR 0001, ADR 0002). Proposed items await detailed design
or quorum.

## Reading order

1. `docs/interviews/` (owner decisions, primary source).
2. `01-vision.md`, `02-values.md`, `03-semantics.md`.
3. The remaining north-star docs, in order.
4. The ADRs your task's docs cite.

## Document map

| Path | Purpose |
| --- | --- |
| [README.md](../README.md) | What `epsilon` is and honest current status |
| [AGENTS.md](../AGENTS.md) | Always-on agent rules |
| [CLAUDE.md](../CLAUDE.md) | Imports AGENTS.md |
| [tools/check_docs.py](../tools/check_docs.py) | Docs gate |
| [docs/glossary.md](glossary.md) | Canonical vocabulary |
| [docs/open-questions.md](open-questions.md) | Undecided questions with proposed defaults, tensions, closed list |
| [docs/interviews/2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md) | Owner decisions `[D#]`, verbatim, append-only |
| [docs/north-star/01-vision.md](north-star/01-vision.md) | Problem, audience, goals, non-goals, Milestone 1 Done |
| [docs/north-star/02-values.md](north-star/02-values.md) | Ranked values and tie-breaks |
| [docs/north-star/03-semantics.md](north-star/03-semantics.md) | System contract; defines properties `PR-01` .. `PR-08` |
| [docs/north-star/04-architecture.md](north-star/04-architecture.md) | Components, seams, trust boundaries |
| [docs/north-star/08-verification.md](north-star/08-verification.md) | Verification pillars, `PR-*` matrix, protected set |
| [docs/north-star/09-agent-workflow.md](north-star/09-agent-workflow.md) | Roles, owner-led design, quorum, code review, gates, escalation |
| [docs/north-star/10-roadmap.md](north-star/10-roadmap.md) | Milestones and checkable exit criteria (no dates) |
| [docs/adr/README.md](adr/README.md) | ADR rules, statuses, index |
| [docs/adr/template.md](adr/template.md) | ADR template |
| `docs/adr/NNNN-title.md` | One decision per file |
| `docs/adr/verdicts/` | One verdict per reviewer and round (ADR 0002) |
| `docs/merges/` | Long merge evidence records linked from merge commits |
| `docs/research/` | Dated prior-art and measurement digests |

## Status labels

- **Decided**: owner decision in an interview (`[D#]`).
- **Accepted**: accepted by owner or quorum in an ADR (`(ADR NNNN)`).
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
