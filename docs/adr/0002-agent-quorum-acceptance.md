# ADR 0002: Owner-led design and agent quorum acceptance

- Date: 2026-12-11
- Status: Superseded by 0015
- Decided by: Owner [D3]
- Related: [ADR 0001](0001-record-architecture-decisions.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md), [docs/open-questions.md](../open-questions.md)

## Context

The owner wants to design `epsilon` in detail while delegating implementation
autonomously to agents `[D3]`. Autonomous implementation still needs mechanical
governance for code slices, gate mode flips, protected-set updates, and
operational ADRs so makers never judge their own work and the owner is not
pulled into routine implementation reviews.

## Decision

Decided `[D3]`: use a two-tier governance model:

1. **Architectural design**: the owner drives north-star design docs and
   architectural ADRs via recorded design interviews (`Decided by: Owner [D#]`).
   Agents never override an owner `[D#]` `[Q-OWNER-DECISION-OVERRIDE]`.
2. **Autonomous implementation and operational governance**: once a design is
   Decided or Accepted, normal code slices use 1 maker, 1 checker, 1 correctness
   reviewer, and at most 1 fix round in fresh sessions. Non-owner operational
   ADRs, gate flips, protected-set edits, and escalated check failures require
   3-lens agent quorum (`correctness`, `verifiability`, `simplicity`) prompted
   to refute, accepting when at least 2 of 3 fail to refute within 3 rounds
   (escalating to the owner on round-3 deadlock).

## Consequences

- Detailed product design reflects owner intent before code is written, while
  implementation slices run hands-off.
- Every quorum verdict is stored in `docs/adr/verdicts/NNNN-rR-<lens>.md` and
  linked in the ADR so outvoted objections remain visible `[Q-VERDICT-VALIDITY]`.
- Quorum cannot bypass the owner on architectural direction, external spend
  `[D8]`, or production rollout `[Q-ROLLOUT-SCOPE]`.

## Alternatives considered

- Standard fully agent-quorum architecture: avoids owner design time, but
  violates the owner's goal of designing `epsilon` in detail `[D3]`.
- Owner sign-off on every single ADR and protected-set edit: maximizes control,
  but blocks autonomous implementation whenever routine gate or test tweaks
  arise.
- Full 3-lens quorum on every code slice: maximizes review depth, but causes
  severe throughput overhead compared to the lighter 4-phase code-slice loop.
