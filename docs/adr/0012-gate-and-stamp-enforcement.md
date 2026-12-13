# ADR 0012: Enforce gates, stamps, and protected-set isolation in two tiers

- Date: 2026-12-13
- Status: Proposed
- Decided by: Awaiting quorum
- Related: [ADR 0002](0002-agent-quorum-acceptance.md), [docs/north-star/02-values.md](../north-star/02-values.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md), [docs/north-star/08-verification.md](../north-star/08-verification.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md), [docs/open-questions.md](../open-questions.md)

## Context

`epsilon` requires mechanical verification `[D4]` `[D6]` and autonomous
implementation under separated roles `[D3]` (ADR 0002). `tools/verify` runs
gates from `tools/gates.conf` (`docs`, `fmt`, `clippy`, `test` in `enforce`;
`lean` in `off`), fails closed on missing, duplicate, or invalid entries
(`PR-08`), and emits `Verified`, `Evidence`, and `Tree` trailers alongside the
maker's `Done-when` and `Maker` trailers.

Because no shared remote or CI exists yet, `enforce` modes, stamps, and
protected-set isolation bind only agents following the local workflow
`[Q-GATE-ENFORCEMENT]`. Under `Correctness > Verifiability > Simplicity` `[D4]`,
`epsilon` needs one enforcement boundary that works locally now without
speculative CI files and activates external CI once a shared remote exists.

## Decision

Proposed: enforce `tools/verify` gates, commit stamps (`Verified`, `Done-when`,
`Evidence`, `Tree`, `Maker`), and protected-set isolation via one two-tier
boundary, resolving `[Q-GATE-ENFORCEMENT]`:

1. **Local and self-hosting tier (active now, before a shared remote exists):**
   - `tools/verify` reads `tools/gates.conf` fail-closed (`PR-08`).
   - A fresh-context Checker (ADR 0002) verifies every non-trivial code slice on
     its exact commit: `Tree == HEAD^{tree}`, changed paths stay within allowed
     bounds and outside the protected verification set, and `tools/verify full`
     passes (docs-only changes confirm `Tree == HEAD^{tree}`, allowed paths,
     and `python3 tools/check_docs.py .`).
   - Protected-set changes land alone, never mixed with non-protected-set code,
     after 3-lens Quorum acceptance with verdicts in `docs/adr/verdicts/`
     (ADR 0002).

2. **External CI and branch-protection tier (mandatory trigger once a shared
   remote repository exists):**
   - Before accepting external PRs or pushes to `main`, add a minimal CI
     workflow running `tools/verify full` on every PR and push to `main`.
   - In that workflow, run a mechanical stamp and protected-set check verifying
     `Tree == HEAD^{tree}` on pushes to `main` (PR head `^{tree}` on PRs), all
     five stamp trailers with `Verified` present and not `none` (`full` when
     non-doc paths change), and that protected-set paths are never modified
     alongside non-protected-set code or merged without recorded Quorum
     verdicts (or an owner interview decision per ADR 0002).
   - Enable branch protection on `main` requiring that CI check before merge.
     The CI workflow and stamp/protected-set check join the protected
     verification set.

## Consequences

- Zero speculative CI YAML or local git hooks are added while no remote exists.
- Any post-verification edit breaks `Tree == HEAD^{tree}` and counts as
  `Verified: none`, failing both Tier 1 and Tier 2.
- Reusing `tools/verify full` keeps local and CI gates identical under
  `tools/gates.conf`.
- Tier 1 depends on role separation (ADR 0002) and cannot stop a local agent
  with shell access from writing to `main`; Tier 2 closes that gap once a
  shared remote exists.
- Adding the Tier 2 workflow and checker is a protected-set change requiring
  3-lens Quorum (ADR 0002); branch protection requires host admin setup.
- Accepting this ADR closes `[Q-GATE-ENFORCEMENT]` by making Tier 2 a
  mandatory activation trigger.

## Alternatives considered

- Local git pre-commit or pre-push hooks: catches stamp errors early, but
  `--no-verify` bypasses them and adds hook maintenance without external
  enforcement.
- Commit speculative CI YAML before a remote exists: prepares Tier 2 early, but
  assumes a host and leaves untested workflows on `main`.
- Defer any enforcement ADR until a remote exists: avoids specifying Tier 2
  now, but leaves Tier 1 stamp checking and the remote trigger unratified.
