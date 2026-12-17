# Architecture Guide

This guide explains how `epsilon` is structured from first principles: its five
orthogonal layers, five consolidated primitives, downward-only 15-crate
dependency DAG, compile-time determinism boundary, trait seams, and
architecture decision record (ADR) map. Every crate edge and trait name below
matches the workspace `Cargo.toml` manifests and Rust sources directly.

## Design Priorities

`epsilon` resolves architecture trade-offs in a strict priority order:

1. **Correctness**: never corrupt workspaces or session trees, protect
   uncommitted worker changes on teardown, fail closed on invalid protocol or
   cryptographic state, and never misreport execution outcomes.
2. **Verifiability**: isolate all state machines behind pure trait seams so
   seeded deterministic simulations reproduce failures byte-for-byte.
3. **Simplicity**: prefer a narrow built-in tool set (strictly `bash` and
   `view_image`), a single per-user daemon, and five orthogonal primitives over
   bespoke per-feature subsystems.

## Five Orthogonal Layers

Every module in `epsilon` belongs to one of five downward-only layers. Higher
layers depend on lower layers; lower layers never import higher-layer policy,
UI state, or transport orchestration.

| Layer | Name | Responsibilities |
| --- | --- | --- |
| L1 | Mesh and Transport | Node identity (`PeerId`), Ed25519 certificates and Personal Mesh Root CA, ChaCha20-Poly1305 AEAD envelopes, Unix socket and SSH stdio JSON-RPC, `iroh` QUIC peer links, zero-knowledge HTTP rendezvous, chunked file transfer (`epsilon cp`), and peer git sync (`epsilon git-sync`). |
| L2 | Execution | Unified `Agent` loop, append-only JSONL session trees, lossless compaction, dual `steer` and `follow-up` queues, `Project` and `WorkspaceMode` (`none`, `isolated`, `inherit`, `worktree`, `fork`) isolation via `hyperrepo` or git worktrees, `SKILL.md` / `AGENTS.md` / `memory/MEMORY.md` discovery, persistent MCP CLI pool, multi-provider LLM routing (Gemini REST/SSE and OpenAI Responses API), and local fail-closed token budgets. |
| L3 | Coordination | Threaded causal `Board` with first-class extensible `Card`s, reactive `@mention` wake-ups, `epsilon schedule` timers, stall monitoring, Board-native self-reflection subscriptions, and hierarchical swarm rosters. |
| L4 | Governance | Receiver-side policy admission (`CardKind::Approval` bound to `dispatch_id`, `payload_sha256`, `target_peer_id`, and `expires_at_ms`), Ed25519 owner-device approval verification, recursive dirty-worktree teardown guards, token spend caps, and exhaustive compile-time `ReadOnlyProxyMethod` allowlists for cross-node read routing. |
| L5 | Thin Stateless Views | Terminal (`ratatui` TUI), browser (`epsilon-web` + Rust/WASM `epsilon-web-ui`), native mobile (`epsilon-mobile-ffi` + SwiftUI iOS companion), and CLI (`epsilon`). Surfaces keep zero authoritative state on disk and project the daemon's canonical `InboxProjection` and sequenced RPC event streams. |

## Five Consolidated Primitives

Rather than maintaining separate stores for solo sessions, swarm agents,
personal concierges, approval queues, and UI notifications, `epsilon` models
runtime state with five orthogonal primitives:

1. **`ScopeNode`**: a recursive hierarchy (`Mesh -> Project -> Swarm -> Agent`)
   defined in `epsilon-proto` and managed in `epsilon-core`. Each `ScopeNode`
   carries a `ScopeKind`, optional `parent_id`, inheritable `ScopePolicy`,
   `WorkspaceMode` (`none`, `isolated`, `inherit`, `worktree`, or `fork`),
   optional `pinned_node`, and a scope-local `memory/` directory loaded into
   `DiscoveryBundle`.
2. **Unified `Agent`**: solo sessions, swarm coordinators and workers, and the
   persistent Chief-of-Staff user agent all share one `Agent` descriptor and
   one execution engine (`bash` + `view_image`, dual steering queues, lossless
   JSONL session tree, and daemon-enforced causal provenance including
   `root_trigger_id`, `causation_chain`, and `wake_depth`).
3. **`ScopeSyncLog`**: a scope-generalized, Ed25519-signed causal append-only
   log in `epsilon-core` that replicates six canonical `ScopeSyncOpKind`
   operations: `BoardEntry`, `SessionAppend`, hash-checked `MemoryWrite` (which
   materializes explicit conflict files and reconciliation cards rather than
   silently overwriting), `CardTriage`, monotonic active-writer `LeaseGrant`
   (decoupling offline causal replication from single-writer `bash` side
   effects), and tombstone `RevokeCert`.
4. **Five-Kind `Board` and Typed `Card`s**: Board traffic consolidates onto
   five canonical entry kinds (`CanonicalBoardKind`: `Message`, `Card`,
   `CardResponse`, `Event`, `Resolve`) with lossless wire compatibility for
   legacy entries. Extensible `Card` entries carry one of seven typed
   `CardKind` payloads: `Question`, `Approval`, `Handoff`, `Review`,
   `Artifact`, `Alert`, and size-bounded `Custom`. Agents post or await cards
   through `epsilon card` inside `bash`, waking reactively over event
   subscriptions without busy-polling.
5. **`InboxProjection`**: a single pure Layer-5 read projection in
   `epsilon-core` that ranks open `Card`s, receiver-validated approvals,
   triage snoozes (with wake-on-activity), and `delegated_by` provenance into
   five priority-ordered `InboxTier` buckets: `NeedsApproval`, `Questions`,
   `AlertsAndUpdates`, `Snoozed`, and `Resolved`. CLI, TUI, WASM WebUI, and
   the iOS companion all render this exact snapshot so item counts and ordering
   never diverge across surfaces.

## Verified 15-Crate Downward-Only DAG

The Cargo workspace contains 15 crates arranged in a strict downward-only
directed acyclic graph (DAG). Notice two intentional structural walls:

- `epsilon-bus` depends only on `epsilon-proto` and `epsilon-crypto` (with its
  `transport` feature) and has strictly zero dependency on `epsilon-core`. L1
  networking and `iroh` QUIC cannot pull in L2 execution or L3 board logic.
- Thin client crates (`epsilon-tui`, `epsilon-web`, `epsilon-web-ui`, and
  `epsilon-mobile-ffi`) never depend on `epsilon-daemon`, `epsilon-bus`, or
  `epsilon-core` at runtime. In particular, `epsilon-mobile-ffi` links only
  `epsilon-crypto` and `epsilon-proto` with zero `iroh` or `tokio` runtime
  weight, keeping the iOS XCFramework minimal and synchronous across the C ABI.

```text
L0  Wire & Leaf Crypto (pure, no runtime I/O)
    +---------------+
    | epsilon-proto | (0 internal deps)
    +-------+-------+
            ^
            |
    +-------+--------+
    | epsilon-crypto | (deps: proto; optional feature: transport)
    +--+----+--------+
       ^    ^
       |    +-------------------------------------------+
       |                                                |
L1  Mesh & Transport (no epsilon-core dep)              |
    +-------------+                                     |
    | epsilon-bus | (deps: proto, crypto[transport])    |
    +------+------+                                     |
           ^                                            |
           |      L2-L4 Pure State Machines & Seams     |
           |      +--------------+                      |
           |      | epsilon-core | (deps: proto, crypto[transport])
           |      +--+--+--+--+--+----------------------+
           |         ^  ^  ^  ^  ^
           |         |  |  |  |  +--------------------------+
           |         |  |  |  |                             |
           |   L2 Real I/O Adapters (each: core, proto)     |  Verification
           |   +----------------+ +----------------+        |  +-------------+
           |   | epsilon-gemini | | epsilon-openai |        +--| epsilon-sim |
           |   +-------+--------+ +--------+-------+           | (core,proto)|
           |   +-------+--------+ +--------+----------+        +-------------+
           |   |  epsilon-mcp   | | epsilon-workspace |
           |   +-------+--------+ +--------+----------+
           |           ^     ^        ^    ^
           |           |     |        |    |
L1-L4 Host Runtime     |     |        |    |
    +------------------+-----+--------+----+-----+
    |               epsilon-daemon               |
    | (deps: proto, core, bus, gemini, openai,   |
    |        mcp, workspace)                     |
    +---------------------+----------------------+
                          ^
L5  Thin Stateless Surfaces
    +-------------+  +-------------+  +------------------+  +--------------------+
    | epsilon-tui |  | epsilon-web |  |  epsilon-web-ui  |  | epsilon-mobile-ffi |
    |  (proto)    |  |  (proto)    |  | (proto, crypto)* |  |  (proto, crypto)   |
    +------+------+  +------+------+  +------------------+  +--------------------+
           ^                ^            *non-wasm32 dev-deps: bus, core
           |                |
    +------+----------------+--------------------+
    |                epsilon-cli                 |
    | (deps: proto, core, bus, daemon, tui, web) |
    +--------------------------------------------+
```

## Pure-Crate Determinism Boundary

Five pure crates enforce compile-time determinism through crate-local
`clippy.toml` files paired with `[lints.clippy]` (`disallowed_types = "forbid"`
and `disallowed_methods = "forbid"`) in each crate's `Cargo.toml`. Any ambient
clock call, nondeterministic hash iteration, or thread-local RNG call fails
`cargo clippy --workspace --all-targets -- -D warnings` immediately.

| Crate | Layer | Enforced Bans (`clippy.toml` + `forbid`) | Required Deterministic Replacement |
| --- | --- | --- | --- |
| `epsilon-proto` | L0 Wire | `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`, `rand::rng` | `BTreeMap`, `BTreeSet`, explicit timestamps in payloads |
| `epsilon-crypto` | L0 Crypto | `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`, `rand::rng` | `BTreeMap`, `BTreeSet`, injected `Clock` and explicit key/nonce inputs |
| `epsilon-core` | L2-L4 Core | `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`, `rand::rng` | `BTreeMap`, `BTreeSet`, `Clock`, `RngSource` trait seams |
| `epsilon-web-ui` | L5 WASM UI | `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`, `rand::rng` | `BTreeMap`, `BTreeSet`, `NonceProvider`, `WebTransport` seams |
| `epsilon-sim` | Verification | `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`, `rand::rng` | `BTreeMap`, `BTreeSet`, `VirtualClock`, `SeededRng` (ChaCha) |

Because `epsilon-core` and `epsilon-sim` share the exact same bans, running a
seeded simulation twice produces byte-identical JSONL session trees, board
logs, `ScopeSyncLog` ops, and `InboxProjection` snapshots. When a property or
simulation test fails, it prints its deterministic seed so contributors can
replay the exact interleaving before editing any code.

## Trait Seam Matrix

Every external I/O boundary, cryptographic operation, and browser transport
sits behind a public Rust trait. The matrix below maps every core seam to its
owning crate, production implementation, and deterministic test or simulation
fake.

| Trait Seam | Owning Crate | Production Adapter(s) | Deterministic Fake / Test Impl |
| --- | --- | --- | --- |
| `Clock` | `epsilon-crypto` | `SystemClock` (`epsilon-daemon`) | `VirtualClock` (`epsilon-sim`) |
| `BusTransport` | `epsilon-crypto` (`transport` feature) | `IrohBusTransport` (`epsilon-bus`) | `FakeBusTransport` (`epsilon-sim`) |
| `SignatureVerifier` | `epsilon-crypto` | `Ed25519Verifier` (`epsilon-crypto`) | `FakeEd25519Verifier` (`epsilon-sim`) |
| `SignatureSigner` | `epsilon-crypto` | `Ed25519KeyPair` (`epsilon-crypto`) | `FakeEd25519Signer` (`epsilon-sim`) |
| `EnvelopeCipher` | `epsilon-crypto` | `ChaCha20Poly1305Cipher` (`epsilon-crypto`) | `FakeEnvelopeCipher` (`epsilon-sim`) |
| `RngSource` | `epsilon-core` | `SystemRng` (`epsilon-daemon`) | `SeededRng` (`epsilon-sim`) |
| `WorkspaceFs` | `epsilon-core` | `OsWorkspaceFs` (`epsilon-daemon`) | `FakeFs` (`epsilon-sim`) |
| `ProcessRunner` | `epsilon-core` | `OsProcessRunner` (`epsilon-daemon`) | `FakeProcessRunner` (`epsilon-sim`) |
| `ModelClient` | `epsilon-core` | `GeminiClient` (`epsilon-gemini`), `OpenAiClient` (`epsilon-openai`), `MultiProviderModelClient` (`epsilon-daemon`) | `FakeModelClient` (`epsilon-sim`) |
| `WorkspaceBackend` | `epsilon-core` | `HyperrepoBackend`, `GitWorktreeBackend`, `CompositeWorkspaceBackend` (`epsilon-workspace`) | `FakeWorkspaceBackend` (`epsilon-sim`) |
| `McpClient` | `epsilon-core` | `McpPool` (`epsilon-mcp`) | `FakeMcpClient` (`epsilon-sim`) |
| `ComputeProvider` | `epsilon-core` | User-configured external VM providers wrapped by `BudgetedComputeManager` (`epsilon-core`) | `FakeComputeProvider` (`epsilon-sim`) |
| `WebTransport` | `epsilon-web-ui` | `QueueTransport<C>` bridged to browser WebSocket / HTTP via `wasm_abi` (`epsilon-web-ui` + `epsilon-web`) | `QueueTransport<PlaintextJsonCodec>` / `QueueTransport<AeadRendezvousCodec<_>>` (`epsilon-web-ui`) |
| `EnvelopeCodec` | `epsilon-web-ui` | `PlaintextJsonCodec` (local WebSocket), `AeadRendezvousCodec<P>` (zero-knowledge rendezvous) | `PlaintextJsonCodec`, `AeadRendezvousCodec<QueuedNonceProvider>` (`epsilon-web-ui`) |
| `NonceProvider` | `epsilon-web-ui` | `QueuedNonceProvider` fed by browser `crypto.getRandomValues` via WASM ABI | `QueuedNonceProvider` with deterministic test nonces (`epsilon-web-ui`) |

Supporting surface traits live strictly inside their leaf crates (for example,
`TuiTransport` in `epsilon-tui`, `TokenProvider` in `epsilon-gemini`, and
`TransportConnector` in `epsilon-cli`) so transport details never leak back
into `epsilon-core`.

## Subsystem-to-ADR Map

All 23 architecture decision records (`0001` through `0023`) live in
`docs/adr/` and are grouped into five domains below. Two records carry explicit
supersession notes:

- `0002` (3-lens agent quorum acceptance) is **superseded by `0015`** (lean
  risk-tiered workflow).
- `0014` (`UserAgentStore` singleton) is **partially superseded by `0021`**
  (which replaces `UserAgentStore` with unified `Agent` + `ScopeSyncLog` while
  retaining `0014`'s `Project` boundary, hierarchical agent-tree semantics, and
  backwards-compatible wire shims).

### Core Loop, Tools, and Providers

| ADR | Topic | Status |
| --- | --- | --- |
| [0003](../adr/0003-narrow-core-tools-and-yolo-execution.md) | Two-tool (`bash` + `view_image`) core and always-yolo execution | Accepted |
| [0004](../adr/0004-tree-jsonl-sessions-compaction-and-steering.md) | Append-only JSONL session trees, lossless compaction, dual `steer` / `follow-up` queues | Accepted |
| [0006](../adr/0006-skills-and-cli-bridged-mcp-extensibility.md) | Declarative `SKILL.md` / `AGENTS.md` discovery and daemon-managed `epsilon mcp` CLI bridge | Accepted |
| [0008](../adr/0008-hyperrepo-worktree-backend.md) | `WorkspaceBackend` seam using `hyperrepo` directly with plain git fallback | Accepted |
| [0009](../adr/0009-native-gemini-full-api-client.md) | Native direct Gemini REST and SSE client (`ModelClient`) | Accepted |
| [0013](../adr/0013-multi-provider-model-client-and-openai-responses.md) | Multi-provider `ModelClient` routing and native OpenAI Responses API | Accepted |

### Mesh, Daemon, and Transport

| ADR | Topic | Status |
| --- | --- | --- |
| [0005](../adr/0005-per-user-daemon-rpc-and-ssh-transport.md) | Per-user persistent daemon, sequenced JSON-RPC replay, and `epsilon ssh` bridge | Accepted |
| [0016](../adr/0016-layered-iroh-bus-zero-trust-ca-and-sync.md) | Layered `BusTransport`, `iroh` QUIC peer links, zero-trust Swarm CA, and offline sync | Accepted |
| [0019](../adr/0019-personal-multi-project-multi-node-mesh.md) | Personal multi-project, multi-node mesh (`OwnerDevice`, `DevServer`, `EphemeralVm`) | Accepted |

### Coordination and Consolidated Primitives

| ADR | Topic | Status |
| --- | --- | --- |
| [0007](../adr/0007-swarm-board-cli-and-reactive-wakeups.md) | Shared swarm board, CLI orchestration, `@mention` wake-ups, schedules, stall monitor | Accepted |
| [0014](../adr/0014-projects-agent-tree-and-persistent-user-agent.md) | First-class `Project` boundary, hierarchical agent trees, persistent User Agent (`UserAgentStore` superseded by `0021`; Project and tree semantics retained) | Accepted |
| [0020](../adr/0020-five-layer-orthogonal-primitives-agent-and-board-v2.md) | Five-layer orthogonal primitives, unified `Agent`, Board v2 `Card`s, `hr-cli` adapter | Accepted |
| [0021](../adr/0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md) | Five-primitive consolidation, `ScopeSyncLog`, `InboxProjection`, `ReadOnlyProxyMethod`, downward-only crate DAG (supersedes `UserAgentStore` in `0014`) | Accepted |

### Surfaces and Packaging

| ADR | Topic | Status |
| --- | --- | --- |
| [0010](../adr/0010-thin-ratatui-client-and-swarm-view.md) | Thin `ratatui` TUI client with Pi minimalism and toggleable Swarm view | Accepted |
| [0017](../adr/0017-wasm-webui-thin-rpc-client.md) | Rust/WASM WebUI (`epsilon-web-ui`) thin RPC client served by `epsilon-web` | Accepted |
| [0018](../adr/0018-nix-packaging-compute-bootstrap-and-token-budgets.md) | Nix flake packaging, `nixosModules.default`, budgeted `ComputeProvider`, fail-closed token budgets | Accepted |

### Verification and Workflow

| ADR | Topic | Status |
| --- | --- | --- |
| [0001](../adr/0001-record-architecture-decisions.md) | Record architecture decisions in `docs/adr/` | Accepted |
| [0002](../adr/0002-agent-quorum-acceptance.md) | Historical 3-lens agent quorum acceptance (**Superseded by `0015`**) | Superseded by 0015 |
| [0011](../adr/0011-compile-time-determinism-lints.md) | Compile-time determinism Clippy `forbid` bans in pure crates | Accepted |
| [0012](../adr/0012-gate-and-stamp-enforcement.md) | Two-tier gate, commit trailer stamp, and protected-set enforcement | Accepted |
| [0015](../adr/0015-lean-risk-tiered-workflow.md) | Lean risk-tiered workflow (supersedes `0002`) | Accepted |
| [0022](../adr/0022-external-ci-gate-enforcement.md) | External GitHub Actions CI gate enforcement (`.github/workflows/ci.yml`) | Accepted |
| [0023](../adr/0023-verdict-validity-and-freshness.md) | Mechanical verdict validity, tree-hash binding, and freshness rules | Accepted |

## Testing, Simulation, and Contributor Workflow

All builds and tests run inside the pinned Nix dev shell via `tools/dev` so
compiler, `clippy`, `nextest`, and WASM targets match CI identically.

```bash
# Run unit and integration tests for one crate
tools/dev cargo nextest run -p epsilon-core

# Run all deterministic simulation suites (agent loop, swarms, bus, mesh, reflection, ScopeSyncLog)
tools/dev cargo nextest run -p epsilon-sim

# Fast local check (docs + fmt + clippy + fast tests)
tools/verify fast

# Full verification gate required before committing non-doc changes
tools/verify full

# Standalone documentation hygiene and link gate
python3 tools/check_docs.py .
```

The `epsilon-sim` crate hosts 11 dedicated deterministic test suites covering
solo core loops (`m1_core_sim`), projects and agent trees (`wave2_domain_sim`),
P2P bus and offline sync (`wave3_bus_sim`), compute budgets
(`wave4_compute_sim`), Personal Mesh topology, dispatch, gateway, sync, and
mobile approvals (`mesh_sim`, `mesh_dispatch_sim`, `mesh_gateway_sim`,
`mesh_sync_sim`, `mesh_mobile_sim`), Board-native reflection loops
(`reflection_sim`), and five-primitive `ScopeSyncLog` persistence
(`adr0021_persistence_sim`).

When modifying code:
- Keep pure logic in `epsilon-proto`, `epsilon-crypto`, `epsilon-core`, or
  `epsilon-web-ui`, and add or extend a deterministic test in `epsilon-sim`
  whenever you change a state-machine invariant.
- Keep real OS, socket, HTTP, or subprocess I/O inside adapter crates
  (`epsilon-bus`, `epsilon-gemini`, `epsilon-openai`, `epsilon-mcp`,
  `epsilon-workspace`, `epsilon-daemon`, `epsilon-web`, `epsilon-tui`,
  `epsilon-cli`).
- Never relax a `clippy.toml` determinism ban or introduce an upward crate edge
  from `epsilon-bus` into `epsilon-core`.

## Further Reading

- [Workspace Crate Guide](../../crates/README.md) for the per-crate reference
  table and contributor routing guide.
- [Documentation Index](../README.md) for internal north-star specifications,
  glossary, and owner design interviews.
- [Agent and Contributor Rules](../../AGENTS.md) for verification trailers,
  protected-set rules, and review tiers.
