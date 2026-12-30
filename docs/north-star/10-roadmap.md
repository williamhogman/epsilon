# Roadmap

Status: Draft v3 (2026-12-15). Phase A, Phase B, Milestone 1, and Post-M1
Waves 1 through 4 (plus Personal Mesh, five-layer primitives, self-reflection,
and native iOS companion) are implemented across `[D1]`..`[D85]` and ADRs
`0001`..`0023` (ADR 0002 superseded by ADR 0015). Release readiness is active.
Scope: ordered milestones and checkable exit criteria (no dates or time
estimates).
Sources: [ADR index](../adr/README.md), [03-semantics.md](03-semantics.md),
[04-architecture.md](04-architecture.md), [open questions](../open-questions.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
[megacooking primitives interview](../interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md).

## Phase A: Detailed owner-led design (complete)

Exit criteria (satisfied):
- Founding, detailed architectural, post-M1, Personal Mesh, primitives, and
  consolidation owner design decisions `[D1]` through `[D85]` recorded verbatim
  in `docs/interviews/`.
- Accepted ADRs `0001` and `0003` through `0023` (with ADR 0002 superseded by
  ADR 0015, and `UserAgentStore` in ADR 0014 superseded by ADR 0021) and domain
  design docs pass `python3 tools/check_docs.py .`.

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
  monotonic `epoch` fencing, one-command migration (`epsilon agent migrate`), and
  strict two-tool core (`PR-03`) prompted to orchestrate via the `epsilon` CLI.
- **Rust/WASM WebUI (`[D55]`, ADR 0017)**: `epsilon-web-ui` compiles
  `epsilon-proto` directly to `wasm32-unknown-unknown` with zero schema
  duplication behind a pure `WebTransport` seam, served by `epsilon-web` via
  `epsilon web` bound strictly to `127.0.0.1` with per-launch 256-bit
  capability tokens and strict `Origin` CSWSH checks (`PR-01`, `PR-05`,
  `PR-08`).

## Post-M1 Wave 3: Layered BusTransport, iroh QUIC, Personal Mesh, and sync (complete)

Exit criteria (satisfied, executing `[D54]` priority 3 plus `[D66]`..`[D71]`,
ADR 0016, ADR 0019):
- **Layered `BusTransport` seam and always-compiled `iroh` (`[D42]`, `[D43]`)**:
  `BusTransport` lives in leaf `epsilon-crypto` (`transport` feature),
  implemented by `IrohBusTransport` in `epsilon-bus` (strictly independent of
  `epsilon-core`) and `FakeBusTransport` in `epsilon-sim` (`wave3_bus_sim`,
  `PR-01`, `PR-05`).
- **Zero-trust Swarm CA and Personal Mesh (`[D39]`, `[D50]`, `[D66]`..`[D70]`)**:
  Personal Mesh Root CA (`OwnerDevice`, `DevServer`, delegated `EphemeralVm`),
  Ed25519 mTLS join certs scoped by `project:<slug>`, receiver-side inbound
  execution policy (`off|ask|auto`), and owner-signed mobile approvals verified
  in `mesh_sim`, `mesh_dispatch_sim`, `mesh_gateway_sim`, `mesh_sync_sim`, and
  `mesh_mobile_sim` (`PR-08`).
- **Offline multi-master sync (`[D40]`)**: signed causal envelopes converge
  board, session, memory, triage, and lease state across partitioned peers.
- **Peer file transfer and git sync (`[D61]`)**: transport-layered chunked file
  transfer (`epsilon cp`) and peer-to-peer git bundle sync (`epsilon git-sync`)
  preserve normal autonomous `git push` to upstream remotes.

## Post-M1 Wave 4: Rendezvous, Nix packaging, five-layer primitives, flywheel, CI, and iOS (implemented)

Implemented deliverables (`[D49]`..`[D85]`, ADRs `0016`..`0023`):
- **Zero-knowledge E2E rendezvous (`[D49]`, `[D52]`)**: self-hosted
  `epsilon bus serve-rendezvous` and client-side ChaCha20-Poly1305 AEAD in
  `epsilon-web-ui` and `epsilon-mobile-ffi` with `#fragment`-only key bundles
  and zero plaintext keys on the server.
- **Open-source Nix packaging and budgeted compute seam (`[D41]`, `[D50]`,
  `[D60]`)**: `flake.nix` exports `packages.<system>.default` and generic
  `nixosModules.default` (`services.epsilon`), alongside
  `BudgetedComputeManager` and `build_nixos_anywhere_bootstrap_plan` verified
  in `wave4_compute_sim`.
- **Five-layer primitives and consolidation (`[D73]`..`[D85]`, ADR 0020,
  ADR 0021)**: `epsilon-crypto` leaf crate, `ScopeNode`, unified `Agent`,
  `ScopeSyncLog`, five-kind Board + extensible `Card` (`epsilon card`),
  canonical five-tier `InboxProjection` (`epsilon inbox`), `ReadOnlyProxyMethod`,
  and `HyperrepoBackend` aligned to `hr-cli` (`adr0021_persistence_sim`).
- **Two-speed self-reflection flywheel (`[D79]`, `[D82]`)**: zero-token
  telemetry plus Board-native post-session reflector subscriptions with
  `NothingNotable` exit verified in `reflection_sim` and
  `reflection_integration`.
- **Native iOS companion (`[D81]`)**: `epsilon-mobile-ffi` (21 panic-safe
  `extern "C"` functions, zero `iroh`/`tokio`) paired with the SwiftUI iOS 17+
  app in `mobile/ios/` (Inbox, CoS, Pulse, Keychain storage, QR/`#fragment`
  pairing).
- **Tier 2 external CI and verdict rules (ADR 0022, ADR 0023)**: standalone
  `.github/workflows/ci.yml` enforces `docs-gate`, `verify-full` (plus WASM
  WebUI, C11 FFI header check, and `nix build .#default --no-link`), and
  `trailer-check`, closing `[Q-GATE-ENFORCEMENT]` and `[Q-VERDICT-VALIDITY]`.

## Release readiness (remaining unshipped items)

Items still open before first live production spend or public release:
- Complete and record owner sign-off on the `[D59]` pre-public-release hygiene
  scrub checklist (`[Q-ROLLOUT-SCOPE]`).
- Owner enables GitHub remote branch protection rules (`docs-gate`,
  `verify-full`, `trailer-check`, `CODEOWNERS`) on the public remote `[D3]`.
- Promote core seam crates (`epsilon-proto`, `epsilon-crypto`, `epsilon-core`
  seams, `epsilon-sim`, pure-crate `clippy.toml` bans) into the protected
  verification set via standalone Reviewer-approved commits (proposed).
- Wire any real external cloud `ComputeProvider` deployment strictly via
  user-local private config and declarative `SKILL.md` outside the repository
  `[D8]` `[D59]` `[D60]`.
- Assemble and approve the owner rollout evidence pack naming an exact release
  commit (`[Q-ROLLOUT-SCOPE]`).
