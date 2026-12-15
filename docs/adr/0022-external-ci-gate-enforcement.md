# ADR 0022: Enforce mechanical gates externally via GitHub Actions CI

- Date: 2026-12-15
- Status: Accepted
- Decided by: ADR 0015 fresh-context review (`reviewer-adr0023-final`, NO REFUTATION on `f005a7d1`)
- Related: [ADR 0012](0012-gate-and-stamp-enforcement.md), [ADR 0015](0015-lean-risk-tiered-workflow.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0018](0018-nix-packaging-compute-bootstrap-and-token-budgets.md), [ADR 0023, Proposed](0023-verdict-validity-and-freshness.md), [docs/north-star/08-verification.md](../north-star/08-verification.md), [docs/north-star/09-agent-workflow.md](../north-star/09-agent-workflow.md), [docs/open-questions.md](../open-questions.md)

## Context

ADR 0012 established a two-tier gate and stamp policy, and ADR 0015 refined
local Tier 1 enforcement into Maker verification plus Coordinator merge
re-verification. Without an external CI workflow and remote branch protection,
mechanical gates bind only local agent sessions `[Q-GATE-ENFORCEMENT]`. Under
`Correctness > Verifiability > Simplicity` `[D4]`, `epsilon` needs independent,
non-agent CI executing the pinned Nix verification suite `[D6]` with zero real
credentials `[D8]` and generic public-repo configuration `[D59]`.

## Decision

Proposed (closes `[Q-GATE-ENFORCEMENT]` upon ADR 0015 acceptance): enforce
Tier 2 external CI via `.github/workflows/ci.yml` on every `push` to `main` and
every `pull_request`, using least-privilege `contents: read` permissions, zero
real credentials or secrets `[D8]` `[D59]`, and all third-party GitHub Actions
pinned strictly to immutable 40-character commit SHAs (`[D4]` reproducibility
and supply-chain safety):

1. **`docs-gate`**: runs `python3 tools/check_docs.py --selftest` and
   `python3 tools/check_docs.py .` fail-closed (`PR-08`).
2. **`verify-full`**: installs Nix with Magic Nix Cache and runs
   `tools/verify full` (enforcing `docs`, `fmt`, `clippy` including ADR 0011
   determinism bans, and `cargo nextest run --workspace` including
   `epsilon-sim` deterministic fault-injection and property tests `[D6]`), plus
   `tools/dev cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release`
   (ADR 0017), strict C11 header syntax validation
   (`tools/dev cc -std=c11 -Wall -Wextra -Werror -pedantic -fsyntax-only -x c crates/epsilon-mobile-ffi/include/epsilon_mobile_ffi.h`),
   and `nix build .#default --no-link` (ADR 0018).
3. **`trailer-check`**: checks out the exact judged commit and validates all
   five required trailers (`Verified`, `Done-when`, `Evidence`, `Tree`,
   `Maker`, matched case-insensitively with zero duplicates), exact
   `Tree == <commit>^{tree}` equality, required tier (`full` whenever any
   non-doc path changed; `docs` only for strictly docs-only changes), and
   ADR 0012 protected-set isolation (`--no-renames`, including
   `docs/adr/README.md`, `base`-Accepted ADRs, and append-only
   `docs/interviews/`; ADR 0023, Proposed).

`.github/workflows/ci.yml` lands in a standalone protected-set commit and joins
the protected verification set once Accepted; subsequent edits land alone under
1 fresh-context Reviewer (ADR 0015).

Enabling GitHub branch protection rules (requiring up-to-date branches,
`docs-gate`, `verify-full`, `trailer-check`, and `CODEOWNERS` approval on
protected-set paths, satisfying ADR 0012 trusted-base enforcement) on the
remote repository is strictly an owner-only action `[D3]`. Until enabled, Tier
1 Coordinator re-verification (ADR 0015) remains mandatory. CI wall-clock
budgets and cache hit targets are `"TBD, measure first"`.

## Consequences

- Every pull request and `main` push is checked independently outside agent
  sessions across docs, Rust hygiene, `epsilon-sim` fault-injection suites,
  WASM WebUI, C11 FFI headers, Nix packaging, and commit trailer integrity.
- Immutable 40-character action SHAs prevent floating-branch supply-chain drift
  `[D4]`.
- Zero paid API keys, cloud secrets, or personal/company identifiers enter CI
  `[D8]` `[D59]`.
- Unmeasured runner durations and cache sizing remain `"TBD, measure first"`.
- Remote repository protection stays behind the owner-only boundary `[D3]`.

## Alternatives considered

- Float third-party actions on `@main` or mutable major tags: simpler updates,
  but permits unreviewed upstream code execution and breaks reproducibility
  `[D4]`.
- Run only `tools/verify full` in CI: smaller workflow, but misses trailer
  forgery, protected-set mixing, WASM breaks, C11 FFI errors, and Nix drift.
- Use unpinned host Rust toolchains instead of `flake.nix`: skips Nix setup,
  but diverges from local pinned `flake.lock` verification `[D4]`.
