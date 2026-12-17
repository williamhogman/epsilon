# Verification

Status: Draft v4 (2026-12-15). Deterministic simulation `[D6]`, compile-time
determinism bans (ADR 0011), two-tier gates (ADR 0012, ADR 0022), lean review
`[D64]` (ADR 0015), and verdict validity (ADR 0023) are Accepted. All ten
properties `PR-01` .. `PR-10` are active across workspace and CI suites.
Scope: verification pillars, `PR-*` verification matrix, protected verification
set, and gate rollout rules.
Sources: [03-semantics.md](03-semantics.md), [open questions](../open-questions.md),
[ADR index](../adr/README.md),
[founding interview](../interviews/2026-12-11-founding-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md).

## Verification pillars

Decided `[D6]`: `epsilon`'s primary verification pillar is the **deterministic
simulation and replay harness (`epsilon-sim`)**:
- Scripted and recorded provider responses behind `ModelClient` covering both
  native Gemini SSE/JSON (ADR 0009) and OpenAI Responses API SSE and Persistent
  mode (ADR 0013).
- Virtual `Clock`, seeded `RngSource`, fake `WorkspaceFs`, fake
  `ProcessRunner`, `FakeWorkspaceBackend`, `FakeMcpClient`, `FakeBusTransport`,
  fake Ed25519/AEAD crypto seams, and `FakeComputeProvider` behind
  `epsilon-crypto` and `epsilon-core` traits.
- Eleven seeded property and state-machine simulation suites in `epsilon-sim`
  (`m1_core_sim`, `wave2_domain_sim`, `wave3_bus_sim`, `wave4_compute_sim`,
  `mesh_sim`, `mesh_dispatch_sim`, `mesh_gateway_sim`, `mesh_sync_sim`,
  `mesh_mobile_sim`, `reflection_sim`, and `adr0021_persistence_sim`)
  exercising the agent loop, dual steering, JSONL tree branching and
  compaction, `bash` log spilling and background wake-ups, RPC reconnect
  replay, MCP fault isolation, multi-worker and hierarchical swarm
  coordination, projects, fail-closed token and compute budgets, layered
  `BusTransport` and offline sync, Personal Mesh mTLS/dispatch/gateway/mobile
  approvals, Board-native self-reflection, and five-primitive `ScopeSyncLog`
  and `InboxProjection` invariants (ADRs 0003 through 0010, ADRs 0013 through
  0021). Every failing property or simulation test prints a deterministic
  replay seed.

Supporting mechanical gates:
- **Docs gate**: `python3 tools/check_docs.py .` (with built-in `--selftest`
  planted failures), in `enforce` mode in `tools/gates.conf`.
- **Rust hygiene**: `cargo fmt --all --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, and `cargo nextest run` inside `tools/verify`,
  all in `enforce` mode in `tools/gates.conf`.
- **Compile-time determinism bans** (ADR 0011, closing `[Q-CLIPPY-BANS]`):
  crate-local `clippy.toml` files paired with `disallowed_types = "forbid"` and
  `disallowed_methods = "forbid"` in `Cargo.toml` across all five pure
  deterministic crates (`epsilon-proto`, `epsilon-crypto`, `epsilon-core`,
  `epsilon-web-ui`, and `epsilon-sim`), banning `HashMap`, `HashSet`,
  `SystemTime::now`, `Instant::now`, `rand::thread_rng`, and `rand::rng` under
  the enforced `clippy` gate.
- **Two-tier gate, stamp, and verdict enforcement** (ADR 0012, ADR 0015,
  ADR 0022, ADR 0023): Tier 1 enforces commit stamp trailers (`Verified`,
  `Done-when`, `Evidence`, `Tree == HEAD^{tree}`, `Maker`), freshness rules,
  and two-tier protected-set isolation locally via `tools/verify` and
  Coordinator merge re-verification; Tier 2 external CI is live in
  `.github/workflows/ci.yml` (`docs-gate`, `verify-full` including WASM WebUI,
  C11 FFI header checks, and `nix build .#default --no-link`, plus
  `trailer-check`, closing `[Q-GATE-ENFORCEMENT]` and `[Q-VERDICT-VALIDITY]`),
  while enabling remote host branch protection remains owner-only `[D3]`.
- **Lean 4 proofs**: disabled (`lean=off` in `tools/gates.conf`) per `[D6]`.

## Property verification matrix

| Property | Mechanical check | Current status |
| --- | --- | --- |
| PR-01 | Double-run seeded solo, swarm, scheduler, project, bus, mesh, reflection, `ScopeSyncLog`, and UI replay asserting byte-identical JSONL trees, board logs, project state, and events, backed by compile-time nondeterminism bans | Active (`epsilon-sim` all 11 suites including `m1_core_sim`, `wave2_domain_sim`, `wave3_bus_sim`, `wave4_compute_sim`, `mesh_*_sim`, `reflection_sim`, `adr0021_persistence_sim`; `epsilon-web-ui` view-model tests; ADR 0011 `clippy.toml` + `forbid` in `epsilon-proto`, `epsilon-crypto`, `epsilon-core`, `epsilon-web-ui`, `epsilon-sim`) |
| PR-02 | Crash, restart, drain/upgrade, and `ScopeSyncLog` reload tests verifying lossless JSONL trees, `/tree` branching, compaction checkpoints, `MemoryWrite` conflict files, and lease-fenced persistence | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`, `wave3_bus_sim`, `mesh_sync_sim`, `adr0021_persistence_sim`; `epsilon-daemon` `daemon_integration`, `drain_upgrade_integration`, `wave2_domain_integration`, `mesh_sync_integration`) |
| PR-03 | Tool registry and provider wire checks asserting strictly `bash` + `view_image` across solo, swarm, and User Agent modes, bounded tail + spill log path, `view_image` magic-byte checks, and background exit wake-ups | Active (`epsilon-sim` `m1_core_sim`; `epsilon-gemini` `gemini_client`; `epsilon-openai` `openai_client`; `epsilon-daemon` `daemon_integration`; `epsilon-cli` `cli_e2e`) |
| PR-04 | Fault-injection tests for stdio and HTTP/SSE MCP servers (mid-call crash, zombie reap, hang timeout, HTTP 500, corrupt JSON, unknown response ID) asserting structured error isolation and intact daemon/session state | Active (`epsilon-mcp` `mcp_integration`; `epsilon-daemon` `daemon_integration`; `epsilon-cli` `cli_e2e`) |
| PR-05 | Local Unix socket, mock-SSH stdio, TUI, and WebSocket RPC tests verifying ordered streaming, foreground cancellation, reconnect `after_seq` replay without duplicates, and unbroken daemon turns | Active (`epsilon-daemon` `daemon_integration`; `epsilon-cli` `cli_e2e`; `epsilon-tui` `tui_tests`; `epsilon-web-ui` `state` replay tests; `epsilon-web` `bridge_security`) |
| PR-06 | Seeded multi-worker, hierarchical swarm, Card, and reflection tests verifying `WorkspaceBackend` isolation (`none`, `isolated`, `inherit`, `worktree`, `fork`), ordered causal boards, code-aware `@mention` wake-ups, schedule triggers, reflection subscriptions, and stall-monitor silence | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`, `wave3_bus_sim`, `reflection_sim`, `adr0021_persistence_sim`; `epsilon-workspace` `workspace_integration`; `epsilon-daemon` `daemon_integration`, `wave2_domain_integration`, `board_v2_integration`, `card_integration`, `reflection_integration`; `epsilon-tui` `tui_tests`; `epsilon-cli` `wave2_domain_e2e`) |
| PR-07 | Recorded SSE/JSON golden and loopback tests covering Gemini thought summaries, verbatim `thoughtSignature` round-trips, function calls, 429/5xx retries, usage accounting, `CachedContent`, File API, native tools, plus OpenAI Responses API parity | Active (`epsilon-gemini` `gemini_client`, `native_apis`; `epsilon-openai` `openai_client`; `epsilon-daemon` `gemini_rpc_integration`, `openai_routing_integration`; `epsilon-cli` `gemini_features_e2e`) |
| PR-08 | Fail-closed negative tests for malformed config, JSON-RPC frames, corrupt JSONL, path traversal, auth/mTLS/cert/budget/lease failures, mobile FFI/AEAD tampering, CSWSH/origin/token/frame bounds, SSH host-flag injection, and `tools/check_docs.py --selftest` | Active (`tools/check_docs.py --selftest`, `tools/verify`, `.github/workflows/ci.yml`; `epsilon-sim` all 11 suites, `epsilon-crypto`, `epsilon-bus`, `epsilon-mobile-ffi`, `epsilon-gemini`, `epsilon-openai`, `epsilon-mcp`, `epsilon-workspace`, `epsilon-daemon`, `epsilon-web` `bridge_security`, `epsilon-cli` e2e suites) |
| PR-09 | `WorkspaceBackend::is_dirty` teardown tests (uncommitted files, unmerged commits, recursive subtree refusal) verifying `epsilon swarm kill` blocks without `--force` and cleans up cleanly with `--force` | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`; `epsilon-workspace` `workspace_integration`; `epsilon-daemon` `daemon_integration`, `wave2_domain_integration`; `epsilon-cli` `wave2_domain_e2e`) |
| PR-10 | Dual-queue state-machine and UI tests asserting `steer` finishes the active tool, skips remaining queued tool calls with explicit JSONL entries, and `follow-up` waits for `Idle` | Active (`epsilon-sim` `m1_core_sim`; `epsilon-daemon` `daemon_integration`; `epsilon-tui` `tui_tests`; `epsilon-web-ui` dual-queue view-model tests) |

## Protected verification set

Never modify a check in the same change it judges (ADR 0012, ADR 0015).
Protected-set changes land alone with a stated reason and are reviewed by 1
fresh-context Reviewer (ADR 0015), or directly via Maker + Coordinator verify
for Owner `[D#]` decisions:

- `AGENTS.md`, `docs/north-star/02-values.md`, `docs/north-star/03-semantics.md`
- Accepted ADRs, `docs/adr/README.md`, existing text in `docs/interviews/`
- `tools/verify`, `tools/gates.conf`, `tools/check_docs.py`, `flake.nix`,
  `flake.lock`, `.github/workflows/ci.yml` (ADR 0022, ADR 0023)
- `epsilon-proto`, `epsilon-crypto`, `epsilon-core` seam traits, `epsilon-sim`,
  and pure-crate `clippy.toml` bans (ADR 0011) join via standalone
  Reviewer-approved commits once core seams stabilize for public release
  (proposed).

## Gate rollout

Gates in `tools/gates.conf` run in `off`, `observe`, or `enforce`. Currently
`docs`, `fmt`, `clippy`, and `test` are `enforce`, and `lean` is `off` `[D6]`.
New gates start in `observe` and flip to `enforce` via a standalone commit
reviewed by 1 fresh-context Reviewer (ADR 0015) after a false-positive review
on `main`. Tier 2 external CI is live in `.github/workflows/ci.yml` (ADR 0022,
ADR 0023); enabling remote host branch protection and `CODEOWNERS` enforcement
remains an owner-only action `[D3]`.
