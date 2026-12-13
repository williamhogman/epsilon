# Verification

Status: Draft v2 (2026-12-13). Deterministic simulation pillar is Decided
`[D6]`; lean protected-set and gate review rules are Decided `[D64]`
(ADR 0015); property matrix covers `PR-01` .. `PR-10` across Accepted ADRs.
Scope: verification pillars, `PR-*` verification matrix, protected verification
set, and gate rollout rules.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
[03-semantics.md](03-semantics.md), [open questions](../open-questions.md).

## Verification pillars

Decided `[D6]`: `epsilon`'s primary day-one verification pillar is the
**deterministic simulation and replay harness (`epsilon-sim`)**:
- Scripted and recorded Gemini SSE/JSON provider responses behind `ModelClient`.
- Virtual `Clock`, seeded `Rng`, fake `WorkspaceFs`, fake `ProcessRunner`,
  `FakeWorkspaceBackend`, and fake `McpClient` behind `epsilon-core` traits.
- Seeded property and state-machine tests exercising the agent loop, dual
  steering, JSONL tree branching and compaction, `bash` log spilling and
  background wake-ups, RPC reconnect replay, MCP fault isolation, and multi-worker
  swarm coordination. Every failing property or simulation test prints a
  deterministic replay seed.

Supporting mechanical gates:
- **Docs gate**: `python3 tools/check_docs.py .` (with built-in `--selftest`
  planted failures), in `enforce` mode.
- **Rust hygiene**: `cargo fmt --all --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, and `cargo nextest run` inside `tools/verify`,
  starting in `observe` and flipping to `enforce` once the Cargo workspace
  lands in Phase B.
- **Optional compile-time determinism bans**: tracked in `[Q-CLIPPY-BANS]`
  (resolved by ADR 0011).
- **Lean 4 proofs**: disabled (`lean=off` in `tools/gates.conf`) per `[D6]`.

## Property verification matrix

| Property | Mechanical check (planned for M1) | Current status |
| --- | --- | --- |
| PR-01 | `epsilon-sim` double-run test: execute seeded solo and swarm scenarios twice and assert byte-identical JSONL trees, board logs, and final states | Planned (Phase B) |
| PR-02 | Crash/restart fault-injection tests reloading JSONL trees and compaction nodes and verifying exact branch head and projected context | Planned (M1) |
| PR-03 | Tool registry test asserting strictly `bash` + `view_image` in solo/swarm modes, tail truncation + spill log path, and background exit wake-ups | Planned (M1) |
| PR-04 | Fake MCP fault-injection tests (process crash, hang timeout, corrupt JSON) asserting non-zero CLI error and intact session/daemon state | Planned (M1) |
| PR-05 | Loopback socket and mock-SSH stdio RPC tests verifying event ordering, cancellation, and `after_seq` disconnect/reconnect replay without duplicates | Planned (M1) |
| PR-06 | Seeded multi-worker swarm simulation verifying `WorkspaceBackend` isolation, ordered board sequences, `@mention` wake-ups, and timer triggers | Planned (M1) |
| PR-07 | Recorded Gemini SSE/JSON fixture golden tests covering thought summaries, verbatim `thoughtSignature` round-trips, function calls, 429/5xx retries, and usage accounting | Planned (M1) |
| PR-08 | Negative config/frame/JSONL tests + `tools/check_docs.py --selftest` + invalid `gates.conf` fail-closed tests | Partial (`docs` active) |
| PR-09 | `FakeWorkspaceBackend` teardown tests verifying `epsilon swarm kill` refuses dirty worktrees without `--force` and cleans up with `--force` | Planned (M1) |
| PR-10 | Dual-queue state-machine tests asserting `steer` finishes active tool, skips remaining queued calls with explicit log entries, and `follow-up` waits for `Idle` | Planned (M1) |

## Protected verification set

Never modify a check in the same change it judges (ADR 0015). Protected-set
changes land alone with a stated reason and are reviewed by 1 fresh-context
Reviewer (ADR 0015), or directly via Maker + Coordinator verify for Owner
`[D#]` decisions:

- `AGENTS.md`, `docs/north-star/02-values.md`, `docs/north-star/03-semantics.md`
- Accepted ADRs, `docs/adr/README.md`, existing text in `docs/interviews/`
- `tools/verify`, `tools/gates.conf`, `tools/check_docs.py`, `flake.nix`, `flake.lock`
- `epsilon-proto`, `epsilon-core` seam traits, and `epsilon-sim` join once
  Milestone 1 seams stabilize.

## Gate rollout

Gates in `tools/gates.conf` run in `off`, `observe`, or `enforce`. New gates
start in `observe` and flip to `enforce` via a standalone commit reviewed by 1
fresh-context Reviewer (ADR 0015) after a false-positive review on `main`
`[Q-GATE-ENFORCEMENT]`.
