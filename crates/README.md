# Workspace Crate Guide

The `epsilon` Rust workspace (`edition = "2024"`, `resolver = "2"`, licensed
under `MIT OR Apache-2.0`) is organized into 15 crates enforcing a strict
downward-only layer DAG. Pure wire, cryptography, state-machine, WASM UI, and
simulation crates forbid nondeterministic standard library APIs at compile
time, while all OS, network, and subprocess I/O lives in dedicated adapter and
host crates.

## Layer-Ordered 15-Crate Reference

Every dependency listed in **Internal Deps** is verified directly against each
crate's `Cargo.toml`. Five crates enforce `disallowed_types = "forbid"` and
`disallowed_methods = "forbid"` via crate-local `clippy.toml` files (banning
`HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`,
and `rand::rng`).

| Crate | Layer | Crate Type | Internal Deps | Determinism Forbid | Key Role | Test Command |
| --- | --- | --- | --- | --- | --- | --- |
| `epsilon-proto` | L0 Wire | `lib` | None | Yes | Typed JSON-RPC schemas, sequenced events, `ScopeNode`, `Card`, `InboxProjection`, and `DaemonRpcMethod` | `tools/dev cargo nextest run -p epsilon-proto` |
| `epsilon-crypto` | L0 Crypto | `lib` | `epsilon-proto` | Yes | Leaf Ed25519 signing/verification, ChaCha20-Poly1305 AEAD, `#fragment` pairing codecs, `Clock`, and optional `BusTransport` trait | `tools/dev cargo nextest run -p epsilon-crypto` |
| `epsilon-bus` | L1 Transport | `lib` | `epsilon-proto`, `epsilon-crypto[transport]` | No | Always-compiled `iroh` QUIC peer transport (`IrohBusTransport`), Personal Mesh mTLS, zero-knowledge HTTP rendezvous server, peer chunk transfer, and git sync | `tools/dev cargo nextest run -p epsilon-bus` |
| `epsilon-core` | L2-L4 Core | `lib` | `epsilon-proto`, `epsilon-crypto[transport]` | Yes | Pure agent loop, JSONL tree store, compaction, dual queues, `ScopeSyncLog`, 5-kind Board/Card state machines, `InboxProjection`, token budgets, and I/O trait seams | `tools/dev cargo nextest run -p epsilon-core` |
| `epsilon-gemini` | L2 Adapter | `lib` | `epsilon-core`, `epsilon-proto` | No | Native Gemini REST/SSE `ModelClient` (API key + Vertex AI ADC, thought signatures, `CachedContent`, File API, native tools) | `tools/dev cargo nextest run -p epsilon-gemini` |
| `epsilon-openai` | L2 Adapter | `lib` | `epsilon-core`, `epsilon-proto` | No | Native OpenAI Responses API `ModelClient` (SSE streaming, persistent response resume, native `web_search`) | `tools/dev cargo nextest run -p epsilon-openai` |
| `epsilon-mcp` | L2 Adapter | `lib` | `epsilon-core`, `epsilon-proto` | No | Persistent MCP client pool (`McpPool`, stdio + Streamable HTTP/SSE) with per-server fault isolation | `tools/dev cargo nextest run -p epsilon-mcp` |
| `epsilon-workspace` | L2 Adapter | `lib` | `epsilon-core`, `epsilon-proto` | No | `HyperrepoBackend` (`hr-cli`), `GitWorktreeBackend`, and `CompositeWorkspaceBackend` with dirty-worktree teardown guards | `tools/dev cargo nextest run -p epsilon-workspace` |
| `epsilon-daemon` | L1-L4 Host | `lib` | `epsilon-proto`, `epsilon-core`, `epsilon-bus`, `epsilon-gemini`, `epsilon-openai`, `epsilon-mcp`, `epsilon-workspace` | No | Per-user persistent daemon (`~/.epsilon/daemon.sock`) wiring OS seams, multi-provider router, swarms, schedules, mesh gateway, and drain/upgrade | `tools/dev cargo nextest run -p epsilon-daemon` |
| `epsilon-tui` | L5 Surface | `lib` | `epsilon-proto` | No | Thin `ratatui` terminal RPC client (streaming transcript, `/tree` navigator, toggleable Swarm and Inbox views) | `tools/dev cargo nextest run -p epsilon-tui` |
| `epsilon-web` | L5 Surface | `lib` | `epsilon-proto` | No | Localhost HTTP/WebSocket bridge serving `epsilon-web-ui` with 256-bit capability tokens and strict `Origin` checks | `tools/dev cargo nextest run -p epsilon-web` |
| `epsilon-web-ui` | L5 Surface | `cdylib`, `rlib` | `epsilon-proto`, `epsilon-crypto` (non-wasm32 dev-deps: `epsilon-bus`, `epsilon-core`) | Yes | Rust/WASM browser client compiling `epsilon-proto` directly to `wasm32-unknown-unknown` behind `WebTransport` and AEAD rendezvous codecs | `tools/dev cargo nextest run -p epsilon-web-ui` |
| `epsilon-mobile-ffi` | L5 Surface | `rlib`, `staticlib`, `cdylib` | `epsilon-proto`, `epsilon-crypto` | No | Panic-safe C ABI (21 `extern "C"` functions) for the SwiftUI iOS companion with zero `iroh` or `tokio` runtime dependencies | `tools/dev cargo nextest run -p epsilon-mobile-ffi` |
| `epsilon-cli` | L5 Surface | `lib`, `bin` (`epsilon`) | `epsilon-proto`, `epsilon-core`, `epsilon-bus`, `epsilon-daemon`, `epsilon-tui`, `epsilon-web` | No | Single `epsilon` binary hosting TUI launch, daemon lifecycle, `ssh` stdio bridge, `run`, `swarm`, `board`, `card`, `inbox`, `mesh`, `bus`, `mcp`, `web`, and `patch` | `tools/dev cargo nextest run -p epsilon-cli` |
| `epsilon-eval` | Verification | `lib`, `bin` (`epsilon-eval`) | `epsilon-proto`, `epsilon-core`, `epsilon-daemon`, `epsilon-tui`, `epsilon-web`, `epsilon-web-ui`, `epsilon-cli` | No | Standalone Harness Eval runner (`contract`, `visual`, `trajectory` suites, loopback mock server, and scorecard comparator) | `tools/dev cargo nextest run -p epsilon-eval` |
| `epsilon-sim` | Verification | `lib` | `epsilon-proto`, `epsilon-core` | Yes | Deterministic simulation harness (`VirtualClock`, `SeededRng`, fake seams) and 11 seeded fault-injection and property test suites | `tools/dev cargo nextest run -p epsilon-sim` |

## Downward-Only Dependency DAG

Dependencies strictly point downward from higher layers to lower layers.
`epsilon-bus` never imports `epsilon-core`, and thin UI/FFI crates never import
`epsilon-daemon` at runtime.

```text
L0  epsilon-proto <--- epsilon-crypto (optional feature: transport)
                             ^
              +--------------+--------------+
              |                             |
L1       epsilon-bus                 epsilon-core (L2-L4) <---+
              ^                        ^  ^  ^  ^             |
              |   +--------------------+  |  |  +--------+    |
              |   |          +------------+  |           |    |
L2            |   |          |               |           |    |
              |  epsilon-  epsilon-     epsilon-    epsilon-  |
              |  gemini    openai       mcp         workspace |
              |   ^          ^               ^           ^    |
              +---+----------+---------------+-----------+    |
                             |                                |
L1-L4                 epsilon-daemon                    epsilon-sim
                             ^                         (Verification)
                             |
L5  epsilon-cli ---> epsilon-tui (proto), epsilon-web (proto)
    Stand-alone leaf clients:
      epsilon-web-ui     (proto, crypto; non-wasm32 dev-deps: bus, core)
      epsilon-mobile-ffi (proto, crypto; zero iroh / tokio)
```

## Seam-to-Adapter Quick Reference

Pure state machines interact with the outside world exclusively through traits.
This keeps unit tests fast and makes simulation replay deterministic.

| Seam Trait | Owning Crate | Real Implementation | Deterministic Fake |
| --- | --- | --- | --- |
| `Clock` | `epsilon-crypto` | `SystemClock` (`epsilon-daemon`) | `VirtualClock` (`epsilon-sim`) |
| `BusTransport` | `epsilon-crypto` | `IrohBusTransport` (`epsilon-bus`) | `FakeBusTransport` (`epsilon-sim`) |
| `SignatureSigner` / `SignatureVerifier` | `epsilon-crypto` | `Ed25519KeyPair` / `Ed25519Verifier` (`epsilon-crypto`) | `FakeEd25519Signer` / `FakeEd25519Verifier` (`epsilon-sim`) |
| `EnvelopeCipher` | `epsilon-crypto` | `ChaCha20Poly1305Cipher` (`epsilon-crypto`) | `FakeEnvelopeCipher` (`epsilon-sim`) |
| `RngSource` | `epsilon-core` | `SystemRng` (`epsilon-daemon`) | `SeededRng` (`epsilon-sim`) |
| `WorkspaceFs` | `epsilon-core` | `OsWorkspaceFs` (`epsilon-daemon`) | `FakeFs` (`epsilon-sim`) |
| `ProcessRunner` | `epsilon-core` | `OsProcessRunner` (`epsilon-daemon`) | `FakeProcessRunner` (`epsilon-sim`) |
| `ModelClient` | `epsilon-core` | `GeminiClient`, `OpenAiClient`, `MultiProviderModelClient` | `FakeModelClient` (`epsilon-sim`) |
| `WorkspaceBackend` | `epsilon-core` | `HyperrepoBackend`, `GitWorktreeBackend`, `CompositeWorkspaceBackend` | `FakeWorkspaceBackend` (`epsilon-sim`) |
| `McpClient` | `epsilon-core` | `McpPool` (`epsilon-mcp`) | `FakeMcpClient` (`epsilon-sim`) |
| `ComputeProvider` | `epsilon-core` | External VM adapters wrapped by `BudgetedComputeManager` | `FakeComputeProvider` (`epsilon-sim`) |
| `WebTransport` / `EnvelopeCodec` / `NonceProvider` | `epsilon-web-ui` | `QueueTransport`, `PlaintextJsonCodec`, `AeadRendezvousCodec`, `QueuedNonceProvider` | Deterministic test queues and codecs inside `epsilon-web-ui` |

## Where Do I Add X?

Use this routing table when planning a new feature or fix so code lands in the
right layer on the first try:

| If you want to add or change... | Primary Crate(s) | Notes |
| --- | --- | --- |
| A new CLI subcommand, flag, or output formatter | `epsilon-cli` | Keep argument parsing and JSON/table formatting in `epsilon-cli`; call daemon RPCs rather than duplicating core state. |
| A new RPC method, request/response struct, or event variant | `epsilon-proto` + `epsilon-daemon` | Define wire types in `epsilon-proto`; classify it explicitly in `DaemonRpcMethod` (`RpcAccessClass`) for `/epsilon/rpc/1`; implement handlers in `epsilon-daemon`. |
| Core agent loop, compaction, dual queue, `ScopeSyncLog`, Board/Card, or `InboxProjection` logic | `epsilon-core` + `epsilon-sim` | Keep pure and deterministic (`BTreeMap`, `Clock`, `RngSource`); pair every invariant change with a seeded test in `epsilon-sim`. |
| A new LLM provider backend | `epsilon-core` (`ModelClient`) + new `crates/epsilon-<provider>` + `epsilon-daemon` | Implement `ModelClient` in a dedicated adapter crate depending only on `epsilon-core` and `epsilon-proto`, then wire routing in `MultiProviderModelClient`. |
| A new workspace isolation backend | `epsilon-workspace` | Implement `WorkspaceBackend` with strict dirty-worktree checks before teardown. |
| MCP transport behavior or connection pooling | `epsilon-mcp` | Preserve per-server fault isolation so a crashing MCP server never takes down the daemon or active agent turn. |
| Mesh networking, `iroh` transport, rendezvous server, `epsilon cp`, or `epsilon git-sync` | `epsilon-bus` (and `epsilon-crypto` for pure wire crypto) | Never add an `epsilon-core` dependency to `epsilon-bus`. |
| A new deterministic fault-injection or property simulation | `epsilon-sim` | Print the deterministic seed on failure so any failure replays identically before editing. |
| A new terminal TUI screen or keybinding | `epsilon-tui` | Keep `epsilon-tui` stateless and driven solely by `epsilon-proto` RPC snapshots and events. |
| A new browser WebUI view or WASM transport feature | `epsilon-web-ui` (and `epsilon-web` for bridge/static serving) | Verify `tools/dev cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release` stays green. |
| A new iOS companion FFI projection or crypto helper | `epsilon-mobile-ffi` + `mobile/ios/` | Keep C ABI functions panic-safe with explicit free helpers and zero `iroh`/`tokio` dependencies; validate C11 headers cleanly. |

## Common Workspace Commands

Run all workspace commands through `tools/dev` so toolchain versions match CI:

```bash
# Format and strict clippy (enforces pure-crate determinism bans)
tools/dev cargo fmt --all
tools/dev cargo clippy --workspace --all-targets -- -D warnings

# Run all workspace tests or a single crate
tools/dev cargo nextest run --workspace
tools/dev cargo nextest run -p epsilon-sim

# Build the WASM WebUI bundle
tools/dev cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release

# Run full verification gate
tools/verify full
```

## Further Reading

- [Project Overview](../README.md) for quick-start commands and user entry points.
- [Architecture Guide](../docs/guides/architecture.md) for the five layers, five
  primitives, and full ADR map.
- [iOS Companion Guide](../mobile/ios/README.md) for building and pairing the
  native SwiftUI app over `epsilon-mobile-ffi`.
- [Contributor Rules](../AGENTS.md) for verification trailers and review policy.
