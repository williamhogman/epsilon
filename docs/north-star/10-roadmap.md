# Roadmap

Status: Draft v2 (2026-12-13). Phase A, Phase B, Milestone 1, and Post-M1
Waves 1 and 2 are complete across `[D1]`..`[D64]` and Accepted ADRs `0001`..`0018`
(ADR 0002 superseded by ADR 0015). Post-M1 Wave 3 is active and Wave 4 is
planned `[D54]`.
Scope: ordered milestones and checkable exit criteria (no dates or time
estimates).
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
[03-semantics.md](03-semantics.md), [04-architecture.md](04-architecture.md),
[ADR index](../adr/README.md).

## Phase A: Detailed owner-led design (complete)

Exit criteria (satisfied):
- Founding, detailed architectural, and post-Milestone 1 owner design decisions
  `[D1]` through `[D64]` recorded verbatim in `docs/interviews/`.
- Accepted ADRs `0001` and `0003` through `0018` (with ADR 0002 superseded by
  ADR 0015) and domain design docs pass `python3 tools/check_docs.py .`.

## Phase B: Toolchain, workspace skeleton, and simulation seams (complete)

Exit criteria (satisfied):
- `flake.nix`, `flake.lock`, and the Rust workspace build and pass `cargo fmt`,
  `cargo clippy`, and `cargo nextest` inside the pinned `tools/dev` shell
  `[D2]` `[D6]`.
- `tools/gates.conf` flipped `fmt`, `clippy`, and `test` from `observe` to
  `enforce`.
- Core I/O trait seams (`Clock`, `RngSource`, `WorkspaceFs`, `ProcessRunner`,
  `ModelClient`, `WorkspaceBackend`, `McpClient`) and `epsilon-sim` double-run
  determinism tests (`PR-01`) pass under `tools/verify full`.

## Milestone 1: End-to-end local and SSH-capable coding harness (complete)

All seven exit criteria across ADRs `0003` through `0010` are implemented and
mechanically verified under `tools/verify full`:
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
   and loopback tests (ADR 0009).
4. **Skills and persistent MCP CLI bridge (`PR-04`)**: deterministic
   `AGENTS.md`/`SKILL.md`/prompt discovery and daemon-managed persistent
   `epsilon mcp` pool (stdio + Streamable HTTP/SSE) pass fault-injection tests
   (ADR 0006).
5. **Per-user daemon, RPC, and SSH bridge (`PR-05`)**: `~/.epsilon/daemon.sock`
   multiplexes workspaces and sessions, and `epsilon ssh <host> [path]` passes
   loopback and mock-SSH disconnect plus `after_seq` reconnect replay tests
   (ADR 0005).
6. **Swarms, reactive schedules, and hyperrepo backend (`PR-06`, `PR-09`)**:
   shared durable board, `@mention` wake-ups, CLI via `$EPSILON_SOCK`,
   `epsilon schedule` timers, stall monitor, and `WorkspaceBackend`
   (`HyperrepoBackend` + `GitWorktreeBackend` + uncommitted-work guard) pass
   seeded multi-worker swarm simulation and integration tests (ADR 0007,
   ADR 0008).
7. **Thin `ratatui` TUI and headless CLI**: Pi-style single-column transcript,
   collapsible `bash` blocks, `/tree`, and toggleable Swarm view run against
   the daemon and pass deterministic view-model tests (ADR 0010).

## Post-M1 Wave 1: Gemini expansion, OpenAI client, governance, and daemon upgrade (complete)

Exit criteria (satisfied, executing `[D54]` priority 1 plus `[D63]` `[D64]`):
- **Gemini native expansion (`[D29]`, `PR-07`)**: explicit `CachedContent`
  prefix caching (including shared swarm prefixes), File API resumable upload
  and CRUD, toggleable Gemini server-side tools (`google_search`,
  `url_context`, `code_execution`), and `epsilon models`/`cache`/`file` CLI and
  RPC coverage.
- **Multi-provider routing and `epsilon-openai` (`[D46]`, `[D48]`, `[D51]`,
  ADR 0013)**: `MultiProviderModelClient` keeps `gemini-4-neon` as the global
  default `[D37]` while enabling opt-in `gpt-6.3-astra` via native OpenAI
  Responses API SSE streaming, Persistent mode response-ID polling/resume, and
  native `web_search`.
- **Verification and workflow governance**: crate-local `clippy.toml` +
  `forbid` determinism bans in pure crates (ADR 0011), two-tier gate/stamp
  enforcement policy (ADR 0012), and lean risk-tiered workflow retiring
  separate Checkers and 3-lens Quorum (`[D64]`, ADR 0015).
- **Graceful daemon drain and upgrade (`[D44]`, `[D63]`)**: `epsilon daemon
  stop --drain` and `epsilon daemon upgrade` pause new turns, wait for active
  turns and background tasks, and persist a revive manifest for clean restart.

## Post-M1 Wave 2: Projects, budgets, agent trees, User Agent, and WASM WebUI (complete)

Exit criteria (satisfied, executing `[D54]` priority 2 plus `[D55]`..`[D58]`
`[D62]`):
- **Projects and fail-closed `TokenBudget` (`[D8]`, `[D58]`, `[D62]`,
  ADR 0014, ADR 0018)**: first-class `Project` boundary (`epsilon project`,
  `~/.epsilon/projects/<slug>/`) with fail-closed token budget enforcement
  blocking new turns once caps are reached (`PR-08`).
- **Hierarchical agent trees (`[D45]`, ADR 0014)**: parent-child `SwarmTree`
  (`parent_id`, depth, cycle-safe traversal, collapsible TUI/WebUI tree views,
  atomic `PR-09` recursive subtree kill) and quiet StallCheck behavior without
  active workers.
- **Pinned persistent User Agent (`[D56]`, `[D57]`, ADR 0014)**:
  `Pinned(server_id)` in `~/.epsilon/user-agent/` with replicated JSONL tree,
  monotonic `epoch` fencing, one-command migration (`epsilon user-agent`), and
  strict two-tool core (`PR-03`) prompted to orchestrate via the `epsilon` CLI.
- **Rust/WASM WebUI (`[D55]`, ADR 0017)**: `epsilon-web-ui` compiles
  `epsilon-proto` directly to `wasm32-unknown-unknown` with zero schema
  duplication behind a pure `WebTransport` seam, served by `epsilon-web` via
  `epsilon web` bound strictly to `127.0.0.1` with per-launch 256-bit
  capability tokens and strict `Origin` CSWSH checks (`PR-01`, `PR-05`,
  `PR-08`).

## Post-M1 Wave 3: Layered BusTransport, iroh QUIC, zero-trust CA, and sync (active)

Goal: deliver cross-server P2P swarm connectivity, offline convergence, and
peer transfer behind deterministic seams (`[D54]` priority 3, ADR 0016):
- **Layered `BusTransport` seam and always-compiled `iroh` (`[D42]`, `[D43]`)**:
  unify local Unix socket, `epsilon ssh`, and `iroh` QUIC behind one pure
  `BusTransport` trait in `epsilon-core` backed by `FakeBusTransport` in
  `epsilon-sim` (`PR-01`, `PR-05`, proposed).
- **Zero-trust Swarm CA and join certs (`[D39]`, `[D50]`)**: per-swarm Ed25519
  root CA, TLS 1.3 mTLS, and short-lived capability join certs scoped by
  `project:<slug>` failing closed on unauthenticated or expired peer frames
  (`PR-08`).
- **Offline multi-master sync (`[D40]`)**: converge board and swarm state
  across partitioned peers via signed causal/CRDT envelopes (proposed).
- **Peer file transfer and git sync (`[D61]`)**: transport-layered chunked file
  transfer (`epsilon cp`, proposed) and peer-to-peer git sync helper
  (`git-remote-epsilon`, proposed) while preserving normal autonomous
  `git push` to upstream remotes.

## Post-M1 Wave 4: Hosted zero-knowledge rendezvous, Nix packaging, and VM bootstrap (planned)

Goal: enable no-terminal owner access, reproducible open-source Nix deployment,
and owner rollout readiness (`[D54]` priority 4, ADR 0016, ADR 0017, ADR 0018):
- **Hosted zero-knowledge E2E rendezvous (`[D49]`, `[D52]`)**: user-configured
  rendezvous service and browser/mobile owner portal reusing `epsilon-web-ui`
  over `WebTransport` with client-side E2E encryption and zero plaintext keys on
  the server.
- **Open-source Nix packaging and configurable VM bootstrap (`[D41]`, `[D50]`,
  `[D60]`)**: export `packages.<system>.default` and generic
  `nixosModules.default` (`services.epsilon`, keeping secrets outside
  `/nix/store`) from `flake.nix`, plus generic `nixos-anywhere` and optional
  GCP OS Login adapters behind the budgeted `ComputeProvider` seam driven
  strictly by user-local config and declarative `SKILL.md` (proposed).
- **Public-release hygiene and rollout gates**: complete the `[D59]`
  pre-public-release cleanliness scrub checklist, promote core seam and
  simulation crates into the protected verification set via standalone
  Reviewer-approved commits, enable Tier 2 external CI enforcement (ADR 0012,
  `[Q-GATE-ENFORCEMENT]`), and assemble the owner rollout evidence pack before
  live spend or public release (`[Q-ROLLOUT-SCOPE]`).
