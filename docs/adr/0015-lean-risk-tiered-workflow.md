# ADR 0015: Lean risk-tiered operating model

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D64]
- Related: [ADR 0001](0001-record-architecture-decisions.md), [ADR 0002](0002-agent-quorum-acceptance.md), [ADR 0012](0012-gate-and-stamp-enforcement.md), [docs/north-star/08-verification.md](../north-star/08-verification.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md), [docs/interviews/2026-12-12-post-m1-interview.md](../interviews/2026-12-12-post-m1-interview.md)

## Context

Under ADR 0002, every code slice spawned separate Checker, Correctness Reviewer,
and Confirm Checker sessions, and every operational ADR, gate flip, or
protected-set edit required a 3-lens agent Quorum. In practice, mechanical
verification already runs fail-closed via `tools/verify` and `epsilon-sim`
`[D6]`, and the Coordinator already verifies trees, paths, and gates before
landing merges. Running separate checker workers and 3-reviewer quorums on
every change adds heavy session overhead without improving correctness on
routine work `[D64]`.

## Decision

Decided `[D64]`, refining `[D3]` and superseding ADR 0002: retire separate
Checker and Confirm Checker sessions and 3-lens agent Quorum in favor of a lean
risk-tiered operating model while preserving owner-led architectural design
`[D3]`:

1. **Mechanical verification**: the Maker runs `tools/verify full` (or
   `python3 tools/check_docs.py .` for docs-only slices) and commits with valid
   stamps (`Tree == HEAD^{tree}`). On landing (`git merge --no-ff`), the
   Coordinator independently re-verifies allowed paths, commit stamps,
   `Tree == HEAD^{tree}`, and green gates.
2. **Routine slices**: docs, straightforward CLI/TUI/UX wiring, tests, and
   small ergonomic fixes run **Maker -> Coordinator verify and merge** directly
   with no separate Reviewer session.
3. **High-risk slices**: concurrency/locking, security/auth/crypto, wire
   protocols, core state-machine invariants, and standalone protected-set edits
   run **Maker -> 1 fresh-context Correctness Reviewer** (prompted to refute;
   at most 1 fix round; missing-test and `should` findings logged, not chased)
   **-> Coordinator verify and merge**.
4. **Protected-set and ADR discipline**: protected-set edits still land alone
   in their own commit and never weaken, skip, or waive a gate. Non-owner
   operational ADRs, gate flips, and protected-set edits require 1 fresh-context
   Reviewer instead of 3-lens Quorum. Direct Owner `[D#]` decisions land cleanly
   via Maker + Coordinator verify.
5. **Role separation and escalation**: the Maker never reviews its own high-risk
   or protected-set change and never briefs its Reviewer. Persistent gate or
   review deadlocks escalate to the owner under `Needs the owner` in
   [docs/open-questions.md](../open-questions.md).

## Consequences

- Routine slices avoid multi-session checker overhead while keeping fail-closed
  mechanical verification (`tools/verify full`, `[D6]`) before every merge.
- High-risk and protected-set changes retain independent fresh-context
  refutation without 3-lens quorum ceremony.
- Historical quorum verdicts in `docs/adr/verdicts/` (ADRs 0011 and 0012)
  remain archived as read-only records; new operational ADR reviews may record
  a single reviewer verdict there.
- Tier 1 local enforcement in ADR 0012 now relies on Coordinator merge
  re-verification rather than a separate Checker session; external CI / host
  branch protection (Tier 2) stays unchanged.
- Owner-only boundaries remain intact: architectural design `[D3]`, production
  rollout/release, external spend `[D8]`, editing interviews, and overriding
  `[D#]`.

## Alternatives considered

- Keep separate Checker, Confirm Checker, and 3-lens Quorum from ADR 0002:
  maximizes independent session count, but slows routine delivery with
  redundant mechanical re-runs `[D64]`.
- Drop all human-like review and rely solely on `tools/verify`: minimizes
  coordination cost, but leaves subtle concurrency, crypto, protocol, and
  state-machine bugs unchecked on high-risk slices `[D4]`.
- Require owner review on every high-risk or protected-set slice: maximizes
  owner control, but blocks autonomous implementation `[D3]`.
