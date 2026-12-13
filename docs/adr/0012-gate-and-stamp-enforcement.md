# ADR 0012: Enforce gates, stamps, and protected-set isolation in two tiers

- Date: 2026-12-13
- Status: Accepted
- Decided by: Quorum 3/3 ([correctness](verdicts/0012-r2-correctness.md), [verifiability](verdicts/0012-r2-verifiability.md), [simplicity](verdicts/0012-r2-simplicity.md))
- Related: [ADR 0002](0002-agent-quorum-acceptance.md), [docs/north-star/02-values.md](../north-star/02-values.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md), [docs/north-star/08-verification.md](../north-star/08-verification.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md), [docs/open-questions.md](../open-questions.md)

## Context

`epsilon` requires mechanical verification `[D4]` `[D6]` under separated roles
`[D3]` (ADR 0002). `tools/verify` runs `tools/gates.conf` fail-closed (`PR-08`)
and emits commit stamp trailers. With no shared remote yet, `enforce` gates,
stamps, and protected-set isolation bind only local agents
`[Q-GATE-ENFORCEMENT]`. Under `Correctness > Verifiability > Simplicity` `[D4]`,
`epsilon` needs one symmetric policy active locally now and enforced by
host-native CI once a remote exists.

## Decision

Proposed: enforce one symmetric policy on every change over its full diff range
`base...head` (merge-base on `main` to branch/PR head, or prior-to-new `main`
tip on pushes) across two tiers for `[Q-GATE-ENFORCEMENT]`:

**Shared invariant:**
- **Stamps:** the judged head commit carries all five trailers (`Verified`,
  `Done-when`, `Evidence`, `Tree`, `Maker`) with `Tree == <head>^{tree}`.
  `Verified` must be in `{full, docs}`: `full` whenever `base...head` touches
  any non-doc path, `docs` only when `base...head` touches strictly docs paths
  (`none`, `fast`, or any other value fails closed).
- **Trusted base-branch checks:** the protected-set manifest and stamp/isolation
  check always load from trusted `base` (`main`); for non-protected-set
  changes, `tools/verify`, `tools/gates.conf`, and `tools/check_docs.py` also
  load from `base` (`docs/north-star/09-agent-workflow.md`), blocking tampered
  or stale gates. `tools/verify full` must pass on non-doc changes (`python3
  tools/check_docs.py .` on docs-only changes).
- **Protected-set isolation:** protected-set paths enumerated from `base`
  (`AGENTS.md`, `docs/north-star/08-verification.md`) land alone, never mixed
  with non-protected-set paths in `base...head` (except co-updated `docs/adr/`
  ADR/verdict files required for `docs/adr/README.md` index parity).

**Two tiers:**
1. **Tier 1 (local, zero remotes):** a fresh Checker (ADR 0002) enforces the
   shared invariant on every change and, for standalone protected-set changes,
   verifies >= 2/3 distinct-lens `NO REFUTATION` Quorum verdicts bound to the
   exact reviewed commit/tree or an owner decision (`[D3]`, ADR 0002).
2. **Tier 2 (external remote, mandatory before external PRs or pushes to
   `main`):** CI runs `tools/verify full` plus the base stamp/isolation check
   on every PR and push to `main`. Protected-set authorization uses
   host-enforced `CODEOWNERS` or ruleset approval (owner or authorized quorum),
   never untrusted PR text in `docs/interviews/` or `docs/adr/verdicts/`
   (`AGENTS.md`). Branch protection requires CI, protected-set approval, and
   up-to-date linear/fast-forward merges (or stamped coordinator merges) so
   `main` commits preserve all five trailers and `Tree == HEAD^{tree}`.

## Consequences

- Accepting this ADR decides the policy now; Tier 2 CI workflow,
  stamp/isolation check, and `CODEOWNERS` files land in a standalone
  Quorum-reviewed commit (joining the protected set) when the first shared
  remote is configured, alongside host branch protection.
- Zero speculative CI YAML or bespoke verdict/interview parsers are added.
- Any post-verification edit breaks `Tree == <head>^{tree}` and fails closed.
- Tier 1 relies on role separation (ADR 0002) and cannot stop local shell
  writes to `main`; Tier 2 closes that gap once a remote exists.
- Expanding the protected set (such as stabilized core crates) updates
  `CODEOWNERS` and the base manifest in one standalone Quorum-reviewed commit.

## Alternatives considered

- Keep `[Q-GATE-ENFORCEMENT]` open until a remote exists: defers policy, but
  leaves Tier 1 rules unratified and risks ad-hoc CI lacking base-branch,
  `CODEOWNERS`, and trailer rules.
- Minimal CI running only `tools/verify full`: smaller workflow, but allows
  mixed protected-set edits and silent trailer or `Tree` drift.
- Parse in-repo `docs/adr/verdicts/` or `docs/interviews/` Markdown in CI:
  avoids `CODEOWNERS`, but is spoofable by untrusted PR commits (`AGENTS.md`)
  and brittle against verdict hash cycles.
