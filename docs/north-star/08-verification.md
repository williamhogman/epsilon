# Verification

Status: Draft v0 (2026-12-11). Deterministic simulation pillar is Decided
`[D6]`; gate mappings and protected set details are Proposed awaiting M1 seam
stabilization.
Scope: verification pillars, `PR-*` verification matrix, protected verification
set, and gate rollout rules.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [03-semantics.md](03-semantics.md); [open questions](../open-questions.md).

## Verification pillars

Decided `[D6]`: `epsilon`'s primary day-one verification pillar is a
**deterministic simulation and replay harness**:
- Scripted and recorded LLM provider responses behind `ModelClient`.
- Virtual clock, seeded PRNG, fake/virtual filesystem, and fake process/SSH
  runners behind trait seams.
- Seeded property and state-machine tests exercising the agent loop, narrow
  core tool dispatch, session persistence/compaction, RPC/SSH framing,
  extension fault handling, and swarm coordination. Every failure prints a
  replay seed.

Supporting mechanical gates (Proposed):
- **Docs gate**: `python3 tools/check_docs.py .` (with built-in `--selftest`
  planted failures), already in `enforce` mode.
- **Rust hygiene**: `cargo fmt --all --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, and `cargo nextest run` inside `tools/verify`,
  starting in `observe` and flipping to `enforce` once the Rust workspace
  lands.
- **Optional compile-time determinism bans**: tracked in `[Q-CLIPPY-BANS]`
  once core trait seams stabilize.
- **Lean 4 proofs**: disabled (`lean=off` in `tools/gates.conf`) per `[D6]`.

## Property verification matrix

| Property | Mechanical check (planned for M1) | Current status |
| --- | --- | --- |
| PR-01 | Deterministic replay suite: run seeded scenarios twice and assert byte-identical logs and state | Planned (no crates yet) |
| PR-02 | Crash/disconnect fault-injection tests reloading JSONL session store and comparing state | Planned (no crates yet) |
| PR-03 | Core tool unit + policy boundary tests asserting narrow tool registry and denied out-of-bounds ops | Planned (no crates yet) |
| PR-04 | Extension fault-injection tests (crash, hang, malformed frame) asserting core session survival | Planned (no crates yet) |
| PR-05 | In-memory and loopback/mock-SSH RPC transport equivalence and cancellation tests | Planned (no crates yet) |
| PR-06 | Seeded multi-worker swarm simulation verifying workspace isolation and durable message ordering | Planned (no crates yet) |
| PR-07 | Recorded Gemini SSE/JSON fixture golden tests (streaming, tool calls, errors, partial chunks) | Planned (no crates yet) |
| PR-08 | Negative config/frame tests + `tools/check_docs.py --selftest` + invalid `gates.conf` fail-closed tests | Partial (`docs` active) |

## Protected verification set

Never modify a check in the same change it judges (ADR 0002). Protected-set
changes land alone with a stated reason and pass 3-lens quorum:

- `AGENTS.md`, `docs/north-star/02-values.md`, `docs/north-star/03-semantics.md`
- Accepted ADRs, `docs/adr/README.md`, existing text in `docs/interviews/`
- `tools/verify`, `tools/gates.conf`, `tools/check_docs.py`, `flake.nix`, `flake.lock`
- Core seam traits and simulation harness crates join once Milestone 1 seams
  stabilize (avoiding premature freeze during early buildout).

## Gate rollout

Gates in `tools/gates.conf` run in `off`, `observe`, or `enforce`. New gates
start in `observe` and flip to `enforce` via a standalone quorum-reviewed
commit after a false-positive review on `main` `[Q-GATE-ENFORCEMENT]`.
