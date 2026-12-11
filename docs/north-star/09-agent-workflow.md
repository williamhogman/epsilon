# Agent workflow

Status: Draft v0 (2026-12-11). Owner-led design with autonomous implementation
and lighter code-slice review are Decided `[D3]` (ADR 0001, ADR 0002). Detailed
mechanics are Proposed until refined.
Scope: roles, owner-led design vs. quorum, code-slice loop, stamps, gates,
escalation, and rollout.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## Principle

Decided `[D3]`: `epsilon` separates detailed design from implementation:

- **Owner-led design**: the owner drives north-star architecture docs and
  architectural ADRs through structured design interviews, recorded verbatim in
  `docs/interviews/`.
- **Autonomous implementation**: once a design is Decided or Accepted, agents
  implement, verify mechanically `[D6]`, review (1 maker, 1 checker, 1
  correctness reviewer, at most 1 fix round), and land code slices autonomously.
- **Operational governance**: non-owner operational ADRs, gate mode flips,
  protected-set edits, and escalated check failures require 3-lens agent quorum
  (at least 2 of 3 independent fresh-context reviewers fail to refute; 3 failed
  rounds escalate to the owner) (ADR 0002).

Proposed: work is proven only by reproducible command output on the exact
commit. A claim without command evidence does not count.

## Roles

The maker of a change is never its checker, correctness reviewer, or quorum
reviewer. Each judgment role runs in a separate session with fresh context.
The maker never starts or briefs the sessions that judge its own change.

| Role | Scope and authority |
| --- | --- |
| Owner | Leads detailed architectural design `[D3]`, approves production rollout/release and external spend `[D8]`, settles 3-round quorum deadlocks |
| Orchestrator | Cuts worktrees/branches, dispatches roles, lands reviewed commits, escalates design gaps or deadlocks |
| Maker | Implements one scoped slice or ADR draft in assigned paths; runs gates; commits with stamp |
| Checker | Fresh session; re-runs `tools/verify` on exact commit, checks `Done-when`, runs bounded mutation pass (<= 30 min) |
| Correctness reviewer | Fresh session; tries to refute one code slice for correctness or invariant defects; edits nothing |
| Fixer | Fresh session; resolves `must` findings at root cause in 1 fix round; logs `should` and missing-test items |
| Quorum | Three fresh sessions (`correctness`, `verifiability`, `simplicity`); accepts operational/gate/protected-set proposals when >= 2 of 3 fail to refute (ADR 0002) |

## The code-slice loop

1. Orchestrator cuts an isolated git worktree/branch with explicit path bounds.
2. Maker states `Done-when` (a `PR-*` property or failing test), implements,
   runs `tools/verify fast` (and `tools/verify full` before hand-over), commits
   with stamp trailers, and returns a compact structured report.
3. Checker and correctness reviewer run independently in parallel on that exact
   commit. Maker's report is treated as claims, not evidence.
4. If any `must` finding or refutation stands, one fresh fixer runs 1 fix round.
5. A fresh checker confirms on the final commit that all gates pass, only
   allowed paths changed, and every `must` finding is resolved.
6. Orchestrator merges with a concise stamped message linking any long evidence
   file under `docs/merges/`. Merge-record wording gets at most 1 fix round.

## Verification stamps

Every commit records trailers printed by `tools/verify`:

- `Verified`: `none`, `docs`, `fast`, or `full`
- `Done-when`: concrete criterion stated before editing
- `Evidence`: exact command, gate verdicts, and replay seeds
- `Tree`: `git write-tree` SHA of the staged tree (any mismatch counts as `none`)
- `Maker`: session identifier

## Gates

Each gate in `tools/gates.conf` runs in mode `off`, `observe`, or `enforce`.
New gates start in `observe` and flip to `enforce` by quorum after a recorded
false-positive review. Gates are read from the base branch when judging a
non-set change. `tools/verify` fails closed on missing or malformed config.

## Escalation ladder

1. Gate fails -> maker gets up to 3 fix rounds.
2. Still failing -> maker stops and proposes root cause (change, check, or
   task) with evidence to quorum (ADR 0002). If the issue exposes an
   unspecified architectural design choice `[D3]`, open a `[Q-*]` entry under
   `Needs the owner` instead of guessing.
3. Quorum fails 3 rounds -> escalate to owner under `Needs the owner` in
   [open-questions.md](../open-questions.md) with all evidence and verdicts so
   the owner decides without reading code. Other unblocked work continues.

## Production rollout

Decided `[D3]` `[D8]`: only the owner approves production rollout, live paid
API spend, or public release `[Q-ROLLOUT-SCOPE]`. Each approval names an exact
commit in a new interview entry after reviewing an evidence pack containing:
the commit and stamps (including any `none` commits), every `PR-*` result, gate
modes, every protected-set change and outvoted quorum dissent since last
approval, open contract questions, exposure scope, and rollback steps.
