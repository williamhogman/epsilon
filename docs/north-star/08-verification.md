# Verification

Status: Draft v3 (2026-12-13). Deterministic simulation pillar is Decided
`[D6]`; compile-time determinism bans (ADR 0011), two-tier gate and stamp
enforcement (ADR 0012), and lean protected-set and gate review rules `[D64]`
(ADR 0015) are Accepted. All ten core properties `PR-01` .. `PR-10` are active
across workspace test suites.
Scope: verification pillars, `PR-*` verification matrix, protected verification
set, and gate rollout rules.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
[03-semantics.md](03-semantics.md), [open questions](../open-questions.md),
[ADR index](../adr/README.md).

## Verification pillars

Decided `[D6]`: `epsilon`'s primary verification pillar is the **deterministic
simulation and replay harness (`epsilon-sim`)**:
- Scripted and recorded provider responses behind `ModelClient` covering both
  native Gemini SSE/JSON (ADR 0009) and OpenAI Responses API SSE and Persistent
  mode (ADR 0013).
- Virtual `Clock`, seeded `RngSource`, fake `WorkspaceFs`, fake
  `ProcessRunner`, `FakeWorkspaceBackend`, and fake `McpClient` behind
  `epsilon-core` traits.
- Seeded property and state-machine tests exercising the agent loop, dual
  steering, JSONL tree branching and compaction, `bash` log spilling and
  background wake-ups, RPC reconnect replay, MCP fault isolation, multi-worker
  and hierarchical swarm coordination, first-class projects, fail-closed token
  budgets, and pinned User Agent epoch fencing (ADRs 0003 through 0010,
  ADR 0014). Every failing property or simulation test prints a deterministic
  replay seed.

Supporting mechanical gates:
- **Docs gate**: `python3 tools/check_docs.py .` (with built-in `--selftest`
  planted failures), in `enforce` mode in `tools/gates.conf`.
- **Rust hygiene**: `cargo fmt --all --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, and `cargo nextest run` inside `tools/verify`,
  all in `enforce` mode in `tools/gates.conf`.
- **Compile-time determinism bans** (ADR 0011, closing `[Q-CLIPPY-BANS]`):
  crate-local `clippy.toml` files paired with `disallowed_types = "forbid"` and
  `disallowed_methods = "forbid"` in `Cargo.toml` across pure deterministic
  crates (`epsilon-proto`, `epsilon-core`, `epsilon-sim`, and `epsilon-web-ui`),
  banning `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`,
  `rand::thread_rng`, and `rand::rng` under the enforced `clippy` gate.
- **Two-tier gate and stamp enforcement** (ADR 0012, refined by ADR 0015):
  Tier 1 enforces commit stamp trailers (`Verified`, `Done-when`, `Evidence`,
  `Tree == HEAD^{tree}`, `Maker`) and protected-set isolation locally via
  `tools/verify` and Coordinator merge re-verification; Tier 2 adds external CI
  and host branch protection once a shared remote exists `[Q-GATE-ENFORCEMENT]`.
- **Lean 4 proofs**: disabled (`lean=off` in `tools/gates.conf`) per `[D6]`.

## Property verification matrix

| Property | Mechanical check | Current status |
| --- | --- | --- |
| PR-01 | Double-run seeded solo, swarm, scheduler, project, and UI replay asserting byte-identical JSONL trees, board logs, project state, and events, backed by compile-time nondeterminism bans | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`; `epsilon-web-ui` view-model tests; ADR 0011 crate-local `clippy.toml` + `forbid` in `epsilon-proto`, `epsilon-core`, `epsilon-sim`, `epsilon-web-ui`) |
| PR-02 | Crash, restart, and drain/upgrade reload tests verifying lossless JSONL trees, `/tree` branching, compaction checkpoints, and User Agent epoch-fenced persistence | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`; `epsilon-daemon` `daemon_integration`, `drain_upgrade_integration`, `wave2_domain_integration`) |
| PR-03 | Tool registry and provider wire checks asserting strictly `bash` + `view_image` across solo, swarm, and User Agent modes, bounded tail + spill log path, `view_image` magic-byte checks, and background exit wake-ups | Active (`epsilon-sim` `m1_core_sim`; `epsilon-gemini` `gemini_client`; `epsilon-openai` `openai_client`; `epsilon-daemon` `daemon_integration`; `epsilon-cli` `cli_e2e`) |
| PR-04 | Fault-injection tests for stdio and HTTP/SSE MCP servers (mid-call crash, zombie reap, hang timeout, HTTP 500, corrupt JSON, unknown response ID) asserting structured error isolation and intact daemon/session state | Active (`epsilon-mcp` `mcp_integration`; `epsilon-daemon` `daemon_integration`; `epsilon-cli` `cli_e2e`) |
| PR-05 | Local Unix socket, mock-SSH stdio, TUI, and WebSocket RPC tests verifying ordered streaming, foreground cancellation, reconnect `after_seq` replay without duplicates, and unbroken daemon turns | Active (`epsilon-daemon` `daemon_integration`; `epsilon-cli` `cli_e2e`; `epsilon-tui` `tui_tests`; `epsilon-web-ui` `state` replay tests; `epsilon-web` `bridge_security`) |
| PR-06 | Seeded multi-worker and hierarchical swarm tests verifying `WorkspaceBackend` isolation (`inherit`, `worktree`, `fork`), ordered board sequences, code-aware `@mention` wake-ups, schedule triggers, and stall-monitor silence | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`; `epsilon-workspace` `workspace_integration`; `epsilon-daemon` `daemon_integration`, `wave2_domain_integration`; `epsilon-tui` `tui_tests`; `epsilon-cli` `wave2_domain_e2e`) |
| PR-07 | Recorded SSE/JSON golden and loopback tests covering Gemini thought summaries, verbatim `thoughtSignature` round-trips, function calls, 429/5xx retries, usage accounting, `CachedContent`, File API, native tools, plus OpenAI Responses API parity | Active (`epsilon-gemini` `gemini_client`, `native_apis`; `epsilon-openai` `openai_client`; `epsilon-daemon` `gemini_rpc_integration`, `openai_routing_integration`; `epsilon-cli` `gemini_features_e2e`) |
| PR-08 | Fail-closed negative tests for malformed config, JSON-RPC frames, corrupt JSONL, path traversal, auth/budget/epoch failures, CSWSH/origin/token/frame bounds, SSH host-flag injection, and `tools/check_docs.py --selftest` | Active (`tools/check_docs.py --selftest`, `tools/verify`; `epsilon-sim`, `epsilon-gemini`, `epsilon-openai`, `epsilon-mcp`, `epsilon-workspace`, `epsilon-daemon`, `epsilon-web` `bridge_security`, `epsilon-cli` `cli_e2e`, `web_e2e`, `upgrade_e2e`) |
| PR-09 | `WorkspaceBackend::is_dirty` teardown tests (uncommitted files, unmerged commits, recursive subtree refusal) verifying `epsilon swarm kill` blocks without `--force` and cleans up cleanly with `--force` | Active (`epsilon-sim` `m1_core_sim`, `wave2_domain_sim`; `epsilon-workspace` `workspace_integration`; `epsilon-daemon` `daemon_integration`, `wave2_domain_integration`; `epsilon-cli` `wave2_domain_e2e`) |
| PR-10 | Dual-queue state-machine and UI tests asserting `steer` finishes the active tool, skips remaining queued tool calls with explicit JSONL entries, and `follow-up` waits for `Idle` | Active (`epsilon-sim` `m1_core_sim`; `epsilon-daemon` `daemon_integration`; `epsilon-tui` `tui_tests`; `epsilon-web-ui` dual-queue view-model tests) |

## Protected verification set

Never modify a check in the same change it judges (ADR 0012, ADR 0015).
Protected-set changes land alone with a stated reason and are reviewed by 1
fresh-context Reviewer (ADR 0015), or directly via Maker + Coordinator verify
for Owner `[D#]` decisions:

- `AGENTS.md`, `docs/north-star/02-values.md`, `docs/north-star/03-semantics.md`
- Accepted ADRs, `docs/adr/README.md`, existing text in `docs/interviews/`
- `tools/verify`, `tools/gates.conf`, `tools/check_docs.py`, `flake.nix`, `flake.lock`
- `epsilon-proto`, `epsilon-core` seam traits, `epsilon-sim`, and pure-crate
  `clippy.toml` bans (ADR 0011) join via standalone Reviewer-approved commits
  once core seams settle for Wave 3/4 (proposed).

## Gate rollout

Gates in `tools/gates.conf` run in `off`, `observe`, or `enforce`. Currently
`docs`, `fmt`, `clippy`, and `test` are `enforce`, and `lean` is `off` `[D6]`.
New gates start in `observe` and flip to `enforce` via a standalone commit
reviewed by 1 fresh-context Reviewer (ADR 0015) after a false-positive review
on `main`. Tier 2 external CI and host branch protection land in a standalone
protected-set commit once a shared remote exists (ADR 0012,
`[Q-GATE-ENFORCEMENT]`).
