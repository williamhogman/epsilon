# ADR 0011: Enforce compile-time determinism Clippy bans in pure core crates

- Date: 2026-12-12
- Status: Accepted
- Decided by: Quorum 2/3 ([correctness](verdicts/0011-r1-correctness.md), [simplicity](verdicts/0011-r1-simplicity.md); dissent: [verifiability](verdicts/0011-r1-verifiability.md))
- Related: [ADR 0002](0002-agent-quorum-acceptance.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md), [docs/north-star/04-architecture.md](../north-star/04-architecture.md), [docs/north-star/08-verification.md](../north-star/08-verification.md), [docs/open-questions.md](../open-questions.md)

## Context

`epsilon` relies on deterministic simulation and replay as its primary
verification pillar `[D6]`, requiring byte-identical JSONL trees, board logs,
and final states across repeated runs (`PR-01`). The pure core trait seams
(`Clock`, `RngSource`, `WorkspaceFs`, `ProcessRunner`, `ModelClient`,
`WorkspaceBackend`, `McpClient`) and the three pure deterministic crates
(`epsilon-proto`, `epsilon-core`, `epsilon-sim`) are established, and the
workspace `clippy` gate (`cargo clippy --workspace --all-targets -- -D
warnings`) is enforced in `tools/gates.conf`.

Runtime replay tests detect nondeterminism only on exercised code paths.
Ambient `HashMap` or `HashSet` iteration order, wall-clock calls, or
thread-local OS randomness can slip into cold branches in pure core crates
unless blocked at compile time `[Q-CLIPPY-BANS]`. Under
`Correctness > Verifiability > Simplicity` `[D4]`, pure core crates need a
minimal compile-time guard that does not restrict I/O crates.

## Decision

Proposed: enforce compile-time nondeterminism Clippy bans in `epsilon-proto`,
`epsilon-core`, and `epsilon-sim` via identical crate-local `clippy.toml` files
at `crates/epsilon-proto/clippy.toml`, `crates/epsilon-core/clippy.toml`, and
`crates/epsilon-sim/clippy.toml`, resolving `[Q-CLIPPY-BANS]`:

- `disallowed-types`:
  - `std::collections::HashMap` (use `BTreeMap`)
  - `std::collections::HashSet` (use `BTreeSet`)
- `disallowed-methods`:
  - `std::time::SystemTime::now` (use `Clock`)
  - `std::time::Instant::now` (use `Clock`)
  - `rand::thread_rng` (use `RngSource`)
  - `rand::rng` (use `RngSource`)

Cargo supplies each workspace member's `CARGO_MANIFEST_DIR` to Clippy, which
reads the nearest `clippy.toml` starting in that crate directory. This enforces
the bans across all targets (`lib`, unit tests, integration tests) of the three
pure crates under the existing `clippy` gate, leaves I/O crates
(`epsilon-daemon`, `epsilon-gemini`, `epsilon-mcp`, `epsilon-workspace`,
`epsilon-tui`, `epsilon-cli`) unrestricted, and requires no changes to
`tools/verify` or `tools/gates.conf`.

## Consequences

- Violations fail the enforced `clippy` gate (`-D warnings`) at compile time
  across all targets in `epsilon-proto`, `epsilon-core`, and `epsilon-sim`.
- Clippy ignores disallowed paths whose crate is not a dependency, so all three
  pure crates share identical `clippy.toml` files without per-crate divergence
  (covering both `rand 0.9` `rand::rng` and `rand 0.8` `rand::thread_rng`).
- Crate-local `clippy.toml` overrides rather than merges with a workspace-root
  `clippy.toml`; adding a root `clippy.toml` later requires mirroring shared
  settings into the three crate-local files.
- `CLIPPY_CONF_DIR` overrides crate-local lookup; `tools/verify` must not set
  `CLIPPY_CONF_DIR`.
- Removing a ban from these files or adding `#[allow(clippy::disallowed_types)]`
  or `#[allow(clippy::disallowed_methods)]` in the pure crates weakens a check
  and requires quorum review (ADR 0002).
- These lints complement rather than replace `epsilon-sim` double-run replay
  (`PR-01`), because they do not block indirect OS calls or unlisted APIs such
  as `rand::random`.

## Alternatives considered

- Workspace-root `clippy.toml`: avoids repeating the file across three crates,
  but falsely bans `HashMap` and wall-clock calls in I/O crates such as
  `epsilon-daemon` and `epsilon-gemini`.
- Custom `tools/verify` source grep check: avoids repeating `clippy.toml`, but
  adds fragile text-matching maintenance and misses re-exports or type aliases
  that Clippy resolves semantically.
- Runtime `epsilon-sim` replay tests alone: zero lint configuration, but lets
  unexercised branches accumulate `HashMap` or `SystemTime::now` until a flake
  appears later.
