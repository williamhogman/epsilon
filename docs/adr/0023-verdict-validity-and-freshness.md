# ADR 0023: Define mechanical verdict validity and freshness rules

- Date: 2026-12-15
- Status: Accepted
- Decided by: ADR 0015 fresh-context review (`reviewer-adr0023-final`, NO REFUTATION on `f005a7d1`)
- Related: [ADR 0012](0012-gate-and-stamp-enforcement.md), [ADR 0015](0015-lean-risk-tiered-workflow.md), [ADR 0022, Proposed](0022-external-ci-gate-enforcement.md), [docs/north-star/08-verification.md](../north-star/08-verification.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md), [docs/open-questions.md](../open-questions.md)

## Context

Under ADR 0012 and ADR 0015, commits carry verification trailers (`Verified`,
`Done-when`, `Evidence`, `Tree`, `Maker`) and high-risk slices, protected-set
edits, and non-owner operational ADRs require a fresh-context `NO REFUTATION`
verdict listing concrete checks tried. Without mechanical validity and
freshness rules, stale stamps or vague approvals could authorize stale merges
`[Q-VERDICT-VALIDITY]`. Under
`Correctness > Verifiability > Simplicity` `[D4]`, validity must fail closed
(`PR-08`).

## Decision

Proposed (closes `[Q-VERDICT-VALIDITY]` upon ADR 0015 acceptance): enforce two
fail-closed mechanical validity contracts:

1. **Verification trailer verdicts (judged PR head commits and every commit
   landed to `main`):** valid if and only if:
   - all five trailers (`Verified`, `Done-when`, `Evidence`, `Tree`, `Maker`)
     are present, non-empty, and unique under case-insensitive key matching;
   - `Tree == <commit>^{tree}` (exact 40-character git tree SHA match; older
     passes are never reused, and any mismatch counts as `Verified: none`);
   - `Verified` matches the required tier over `base...head`: `docs` strictly
     for docs-only changes, `full` for any non-doc change (`none`, `fast`, or
     other values fail closed);
   - `Evidence` records exact commands and gate verdicts (plus replay seeds on
     replayed failures), never summaries;
   - protected-set isolation holds in two strict tiers refining ADR 0012:
     (a) tool/policy protected paths (`AGENTS.md`, `02-values.md`,
     `03-semantics.md`, `tools/*`, `flake.*`, `.github/workflows/ci.yml`) never
     mix with non-protected paths except co-updated `docs/adr/` ADR/verdict
     files; (b) doc-record protected paths (`docs/adr/README.md`, base-Accepted
     ADRs, append-only `docs/interviews/`) may additionally co-update
     ADR/interview bookkeeping docs (`docs/README.md`, `docs/open-questions.md`,
     `docs/glossary.md`) and `docs/interviews/` files, never code or other
     paths.

2. **Fresh-context Correctness Review and operational ADR verdicts (ADR 0015):**
   every verdict requires a fresh-context Reviewer distinct from `Maker` (never
   started or briefed by the Maker, `AGENTS.md`), recording exact commit and
   `Tree` SHAs reviewed (or artifact SHA-256), result (`REFUTED` or
   `NO REFUTATION`), and concrete failure modes and checks attempted
   (rubber-stamp verdicts are void and rerun). Freshness splits by scope:
   - **Operational ADRs and standalone protected-set edits:** require
     `NO REFUTATION` on the exact final commit/tree SHA before acceptance or
     landing (fixes after `REFUTED` require fresh re-review). For an
     operational ADR, the mechanical accepting commit touching only `Status:`,
     `Decided by:`, `docs/adr/README.md`, `docs/open-questions.md`, and the
     verdict file in `docs/adr/verdicts/` does not invalidate that verdict.
   - **High-risk code slices:** `NO REFUTATION` binds to exact reviewed path
     blobs and survives clean `--no-ff` merges onto unrelated `main` changes.
     If `REFUTED`, at most 1 bounded ADR 0015 `must`-fix round is permitted
     with independent Coordinator diff verification, `Tree == <commit>^{tree}`,
     and green `tools/verify full`. Any edit, rebase, or conflict merge
     altering reviewed paths outside that bounded round invalidates the verdict
     and requires fresh review.

3. **Wall-clock expiry windows:** unmeasured expiry windows remain
   `"TBD, measure first"`. Freshness anchors mechanically to git tree hashes
   and reviewed path blobs.

## Consequences

- Coordinator landing checks (Tier 1, ADR 0015) and CI `trailer-check`
  (Tier 2; ADR 0022, Proposed) reject stale stamps, tier downgrades, and mixed
  protected-set edits mechanically (`PR-08`).
- Operational ADR acceptance never self-invalidates its own verdict, while
  `REFUTED` operational ADRs and protected-set edits always get fresh
  re-review.
- High-risk code verdicts survive clean unrelated merges without permitting
  unreviewed conflict or rebase edits.

## Alternatives considered

- One blanket freshness rule for ADRs and code: simpler
  prose, but either lets `REFUTED` protected-set edits skip re-review or
  self-invalidates operational ADR acceptance commits.
- Fixed wall-clock expiry timers: invents unmeasured numbers (`AGENTS.md`) and
  misses immediate tree mutations.
- Prose `Evidence:` without `Tree == <commit>^{tree}` binding: simpler
  stamping, but fails verifiability `[D4]`.
