# Architecture decision records

Status: Draft v0 (2026-12-11). Keeping ADRs and owner-led design plus agent
quorum rules are Decided `[D3]` (ADR 0001, ADR 0002). Other conventions are
Proposed until accepted.
Scope: what an ADR is, when one is required, lifecycle rules, verdicts, and the
index of all ADRs.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## What an ADR is

One short Markdown file recording one decision: context, choice, checkable
consequences, and alternatives that lost. Start from [template.md](template.md).
Design lives in `docs/north-star/`. Delivery status never lives in an ADR.

## When an ADR is required

Write an ADR before acting on:
- a change to `03-semantics.md` or any named property `PR-*`;
- a change to core tool contract, extensibility boundary, RPC/SSH protocol,
  swarm model, session format, or sandbox boundary;
- a change to verification strategy, gates, or the protected verification set;
- any change to a Decided or Accepted position.

## Lifecycle

Allowed statuses: `Proposed`, `Accepted`, `Rejected`, `Superseded by NNNN`.

- **Created as Accepted**: only for an owner decision recorded in an interview
  (`Decided by: Owner [D#]`).
- **Proposed to Accepted**: owner decision in a design interview `[D3]` for
  architectural ADRs, or at least 2 of 3 quorum reviewers fail to refute
  (ADR 0002) for operational, gate, and protected-set ADRs.
- **Proposed to Rejected**: owner rejects it, or quorum fails and the author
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

Each quorum verdict is `docs/adr/verdicts/NNNN-rR-<lens>.md` (<= 600 words)
naming lens, reviewer session, commit or SHA-256 reviewed, concrete checks
tried, and result (`REFUTED` or `NO REFUTATION`). The accepting ADR's
`Decided by:` links all three verdicts so dissenting objections stay visible.

## Index

| ADR | Title | Status | Decided by |
| --- | --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted | Owner [D3] |
| [0002](0002-agent-quorum-acceptance.md) | Owner-led design and agent quorum acceptance | Accepted | Owner [D3] |
