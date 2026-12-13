# Agent workflow

Status: Draft v1 (2026-12-13). Owner-led design with autonomous implementation
and the lean risk-tiered review model are Decided `[D3]` `[D64]` (ADR 0001)
(ADR 0015). Detailed mechanics remain Proposed where unmarked.
Scope: roles, owner-led design, risk-tiered code-slice loop, stamps, gates,
escalation, and rollout.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## Principle

Decided `[D3]` `[D64]` (ADR 0015): `epsilon` separates detailed architectural
design from lean autonomous implementation:

- **Owner-led design**: the owner drives north-star architecture docs and
  architectural ADRs through structured design interviews, recorded verbatim in
  `docs/interviews/`.
- **Autonomous implementation (risk-tiered)**: once a design is Decided or
  Accepted, agents implement and verify mechanically `[D6]`. Routine slices run
  **Maker -> Coordinator verify and merge** directly with no separate Checker,
  Confirm Checker, or Reviewer session. High-risk slices add **1 fresh-context
  Correctness Reviewer** with at most 1 fix round.
- **Operational governance**: non-owner operational ADRs, gate mode flips, and
  standalone protected-set edits require **1 fresh-context Reviewer** prompted
  to refute (retiring 3-lens Quorum from superseded ADR 0002). Direct Owner
  `[D#]` decisions land cleanly via Maker + Coordinator verify.

Proposed: work is proven only by reproducible command output on the exact
commit. A claim without command evidence does not count.

## Roles

The maker of a change is never its reviewer. Each judgment role runs in a
separate session with fresh context. The maker never starts or briefs the
session that judges its own change.

| Role | Scope and authority |
| --- | --- |
| Owner | Leads detailed architectural design `[D3]`, approves production rollout/release and external spend `[D8]`, settles escalated deadlocks |
| Coordinator | Cuts worktrees/branches, dispatches roles, independently re-verifies `Tree == HEAD^{tree}`, allowed paths, and green gates on `--no-ff` merge, escalates design gaps or deadlocks |
| Maker | Implements one scoped slice or ADR draft in assigned paths; runs `tools/verify full` (or `python3 tools/check_docs.py .` for docs-only); commits with stamp |
| Correctness reviewer | Fresh session for high-risk slices, protected-set edits, and operational ADRs; tries to refute for correctness or invariant defects; edits nothing (ADR 0015) |
| Fixer | Fresh session (or bounded maker fix round) resolving `must` findings at root cause in at most 1 fix round; logs `should` and missing-test items |

## The code-slice loop

1. Coordinator cuts an isolated git worktree/branch with explicit path bounds
   and declares the slice tier (**routine** or **high-risk**).
2. Maker states `Done-when` (a `PR-*` property or failing test), implements,
   runs `tools/verify full` (or `python3 tools/check_docs.py .` for docs-only),
   commits with stamp trailers, and returns a compact structured report.
3. **Routine slices** (docs, straightforward CLI/TUI/UX wiring, tests, small
   ergonomic fixes): skip reviewer sessions and go directly to step 5.
4. **High-risk slices** (concurrency/locking, security/auth/crypto, wire
   protocols, core state-machine invariants, standalone protected-set edits):
   one fresh-context Correctness Reviewer tries to refute the exact commit
   (treating the Maker's report as claims, not evidence). If any `must` finding
   or refutation stands, at most 1 fix round resolves root causes; missing-test
   and `should` findings are logged, not chased.
5. Coordinator independently verifies on the landing `--no-ff` merge that
   `Tree == HEAD^{tree}`, only allowed paths changed, stamps are valid, and
   `tools/verify full` (or `check_docs.py` for docs-only) passes green.
6. Coordinator commits the merge with a concise stamped message linking any
   long evidence file under `docs/merges/`.

## Verification stamps

Every commit records trailers printed by `tools/verify`:

- `Verified`: `none`, `docs`, `fast`, or `full`
- `Done-when`: concrete criterion stated before editing
- `Evidence`: exact command, gate verdicts, and replay seeds
- `Tree`: `git write-tree` SHA of the staged tree (any mismatch counts as `none`)
- `Maker`: session identifier

## Gates

Each gate in `tools/gates.conf` runs in mode `off`, `observe`, or `enforce`.
New gates start in `observe` and flip to `enforce` via a standalone commit
reviewed by 1 fresh-context Reviewer (ADR 0015) after a recorded false-positive
review. Gates are read from the base branch when judging a non-set change.
`tools/verify` fails closed on missing or malformed config.

## Escalation ladder

1. Gate fails -> maker gets up to 3 fix rounds.
2. High-risk or protected-set reviewer refutes -> at most 1 fix round.
3. Still failing or deadlocked (or exposes an unspecified architectural design
   choice `[D3]`) -> stop and escalate with root-cause evidence under
   `Needs the owner` in [open-questions.md](../open-questions.md) so the owner
   decides without reading code (ADR 0015). Other unblocked work continues on
   proposed defaults.

## Production rollout

Decided `[D3]` `[D8]`: only the owner approves production rollout, live paid
API spend, or public release `[Q-ROLLOUT-SCOPE]`. Each approval names an exact
commit in a new interview entry after reviewing an evidence pack containing:
the commit and stamps (including any `none` commits), every `PR-*` result, gate
modes, every protected-set change and reviewer verdict since last approval,
open contract questions, exposure scope, and rollback steps.
