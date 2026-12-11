# Roadmap

Status: Draft v1 (2026-12-11). Phase A design is complete (ADRs 0001 through
0010 Accepted); Phase B and Milestone 1 implementation slices are ready for
autonomous execution `[D3]`.
Scope: ordered milestones and checkable exit criteria (no dates or time
estimates).
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[03-semantics.md](03-semantics.md), [04-architecture.md](04-architecture.md).

## Phase A: Detailed owner-led design (complete)

Exit criteria (satisfied 2026-12-11):
- Owner design decisions `[D1]` through `[D36]` recorded verbatim in
  `docs/interviews/`.
- Accepted architectural ADRs `0001` through `0010` and domain design docs
  `05-tools-and-sessions.md`, `06-rpc-ssh-and-mcp.md`, and
  `07-swarms-and-gemini.md` pass `python3 tools/check_docs.py .`.

## Phase B: Toolchain, workspace skeleton, and simulation seams (next)

Goal: establish the pinned Rust + Nix dev shell, Cargo workspace crates, and
`epsilon-sim` foundation so autonomous slices run against enforced gates
`[D2]` `[D6]`.

Exit criteria:
- `flake.nix`, `flake.lock`, and the workspace crates (`epsilon-proto`,
  `epsilon-core`, `epsilon-gemini`, `epsilon-mcp`, `epsilon-workspace`,
  `epsilon-daemon`, `epsilon-tui`, `epsilon-cli`, `epsilon-sim`) build and pass
  `cargo fmt`, `cargo clippy`, and `cargo nextest` inside `tools/dev`.
- `tools/gates.conf` flips `fmt`, `clippy`, and `test` from `observe` to
  `enforce` via a standalone quorum-reviewed commit after false-positive review.
- Core I/O trait seams and an initial `epsilon-sim` double-run determinism test
  (`PR-01`) pass under `tools/verify fast`.

## Milestone 1: End-to-end local and SSH-capable coding harness

Goal: deliver all Accepted ADRs (`0003`..`0010`) through independent autonomous
code slices (`1 maker + 1 checker + 1 correctness reviewer + at most 1 fix
round` `[D3]`):

Exit criteria (all checkable mechanically under `tools/verify fast`):
1. **Sessions, compaction, and dual steering (`PR-01`, `PR-02`, `PR-10`)**:
   append-only JSONL tree store, `/tree` branching, lossless compaction nodes,
   and `steer` / `follow-up` queues pass crash-reload and seeded replay tests
   (ADR 0004).
2. **Two-tool core and bash tasks (`PR-03`, `PR-08`)**: strict `bash` +
   `view_image` tool registry, `apply_patch` CLI helper, bounded tail with
   spilled log files, always-yolo execution, and async background exit
   wake-ups pass simulation and process tests (ADR 0003).
3. **Native Gemini client (`PR-07`)**: API key + Vertex AI ADC auth, SSE
   streaming, thought summaries, verbatim `thoughtSignature` round-trips,
   thinking levels, retries, and usage accounting pass recorded fixture golden
   tests (ADR 0009).
4. **Skills and persistent MCP CLI bridge (`PR-04`)**: deterministic
   `AGENTS.md`/`SKILL.md`/prompt discovery and daemon-managed persistent
   `epsilon mcp` pool (stdio + Streamable HTTP/SSE) pass fault-injection tests
   (ADR 0006).
5. **Per-user daemon, RPC, and SSH bridge (`PR-05`)**: `~/.epsilon/daemon.sock`
   multiplexes workspaces/sessions and `epsilon ssh <host> [path]` passes
   loopback/mock-SSH disconnect and `after_seq` reconnect replay tests
   (ADR 0005).
6. **Swarms, reactive schedules, and hyperrepo backend (`PR-06`, `PR-09`)**:
   shared durable board, `@mention` wake-ups, CLI via `$EPSILON_SOCK`,
   `epsilon schedule` timers, stall monitor, and `WorkspaceBackend`
   (`HyperrepoBackend` + `GitWorktreeBackend` + uncommitted-work guard) pass
   seeded multi-worker swarm simulation tests (ADR 0007, ADR 0008).
7. **Thin `ratatui` TUI and headless CLI**: Pi-style single-column transcript,
   collapsible `bash` blocks, `/tree`, and toggleable Swarm view run cleanly
   against the daemon and pass deterministic view-model tests (ADR 0010).

## Post-M1 hardening and Gemini expansion

Exit criteria:
- Layer explicit `CachedContent` prefix caching (including shared swarm
  prefixes), File API multimodal support, toggleable Gemini native server-side
  tools (Search/URL context/Code Execution), and Interactions/Batch endpoints
  onto `epsilon-gemini` `[D29]`.
- Lock `epsilon-proto`, `epsilon-core` seams, and `epsilon-sim` into the
  protected verification set.
- Decide `[Q-CLIPPY-BANS]` and `[Q-GATE-ENFORCEMENT]` via ADR, and assemble the
  owner rollout evidence pack before live API spend or release
  `[Q-ROLLOUT-SCOPE]`.
