# ADR 0001: Record architecture decisions

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D3]
- Related: [docs/adr/README.md](README.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md)

## Context

`epsilon` separates owner-led detailed design from autonomous agent
implementation `[D3]`. Autonomous makers, checkers, and reviewers work in fresh
sessions and cannot rely on chat memory to know why a contract, boundary, or
trade-off exists. Without a compact, immutable decision record, agents drift
from owner intent or re-litigate rejected designs.

## Decision

Decided `[D3]`: record every architectural, contract, verification, and
protected-set decision as one numbered Architecture Decision Record under
`docs/adr/NNNN-kebab-title.md` following [docs/adr/README.md](README.md).

## Consequences

- Every architectural decision has one canonical file of at most 600 words,
  enforced by `tools/check_docs.py`.
- Accepted ADRs are immutable; changing a decision requires a new superseding
  ADR so history and rejected alternatives remain legible.
- Autonomous implementation sessions can verify compliance against concrete
  Accepted ADRs rather than reconstructing intent from logs.

## Alternatives considered

- Informal prose in `README.md` or north-star docs: lower upfront ceremony, but
  loses decision boundaries, rejected alternatives, and immutability.
- Relying on git commit messages: records chronology, but scatters active
  contracts across history and makes mechanical checking harder.
