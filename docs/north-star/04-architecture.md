# Architecture

Status: Draft v3 (2026-12-30). Five-layer orthogonal architecture, unified
`AgentNode` / `AgentTree` primitive, and downward-only workspace DAG reflect
Decided `[D1]`..`[D88]` and Accepted ADRs `0003`..`0028`.
Scope: five-layer topology, workspace walls, pure determinism seams, and trust
boundaries.
Sources: [ADR index](../adr/README.md), [03-semantics.md](03-semantics.md),
[05-tools-and-sessions.md](05-tools-and-sessions.md),
[06-rpc-ssh-and-mcp.md](06-rpc-ssh-and-mcp.md),
[07-swarms-and-gemini.md](07-swarms-and-gemini.md),
[ADR 0028](../adr/0028-unified-agent-tree-primitive.md),
[architecture guide](../guides/architecture.md).

## Five-layer topology and consolidated primitives

Decided `[D73]` `[D74]` `[D75]` `[D78]` `[D80]` `[D83]` `[D84]` `[D85]`
(ADR 0020, ADR 0021): `epsilon` enforces downward-only dependencies across five
orthogonal layers and five consolidated primitives:

- **L1 Mesh and Transport**: `PeerId`, Personal Mesh Root CA and Ed25519 certs,
  ChaCha20-Poly1305 AEAD envelopes, Unix socket and SSH stdio JSON-RPC
  (ADR 0005), always-compiled `iroh` QUIC (`epsilon-bus`, ADR 0016, ADR 0019),
  zero-knowledge HTTP rendezvous, `epsilon cp`, and `epsilon git-sync`.
- **L2 Execution**: unified `AgentNode` / `AgentTree` (`AgentId == ScopeId`,
  monotonic narrowing of `(project, privacy, replication, ScopePolicy)`,
  `[D86]`, ADR 0028) running strictly `bash` + `view_image` (ADR 0003),
  lossless intra-session JSONL `branches` with compaction and dual queues
  (ADR 0004), five-value `WorkspaceMode` (`none|isolated|inherit|worktree|fork`,
  ADR 0008, ADR 0021), declarative `SKILL.md` / `AGENTS.md` / outside-repo
  `memory/MEMORY.md` discovery and MCP CLI pool (ADR 0006), multi-provider
  `ModelClient` routing across native Gemini and OpenAI Responses APIs
  (ADR 0009, ADR 0013), and local fail-closed `TokenBudget` caps (ADR 0018).
- **L3 Coordination**: `ScopeSyncLog` causal replication (`BoardEntry`,
  `SessionAppend`, hash-checked `MemoryWrite`, `CardTriage`, monotonic
  `LeaseGrant`, `RevokeCert`), five-kind threaded `Board` (`Message`, `Card`,
  `CardResponse`, `Event`, `Resolve`) with extensible `CardKind` payloads,
  `@mention` wake-ups, reactive schedules, stall monitor (ADR 0007), and
  Board-native self-reflection subscriptions (`[D79]`, `[D82]`).
- **L4 Governance**: receiver-side inbound execution policy (`off|ask|auto`,
  `[D68]` `[D70]`), Ed25519 owner-device `CardKind::Approval` verification,
  recursive `PR-09` dirty-worktree teardown guards, spend caps, and exhaustive
  compile-time `ReadOnlyProxyMethod` allowlists (ADR 0019, ADR 0021).
- **L5 Thin Stateless Views**: `ratatui` TUI (ADR 0010), Rust/WASM WebUI
  (ADR 0017), native SwiftUI iOS companion over `epsilon-mobile-ffi` `[D81]`,
  and headless/interactive CLI (`epsilon send`, `tree`, `spawn`, `digest`,
  `wait`, `agent`, `[D87]` `[D88]`) projecting one canonical two-route
  (`Inbox | Agent`) `epsilon-ui-model` and `InboxProjection` across all
  surfaces (`[D83]` `[D87]`, ADR 0021, ADR 0025, ADR 0028).

```text
L5 Surfaces:   epsilon-tui   epsilon-web   epsilon-web-ui   epsilon-mobile-ffi
                     \          /           (WASM, crypto)    (C ABI, crypto)
                      epsilon-cli
                           |  Unix socket / SSH stdio / WS / ZK Rendezvous
                           v
L1-L4 Host:           epsilon-daemon
              /       /     |      \        \
             v       v      v       v        v
L1/L2 IO:  bus    gemini  openai   mcp   workspace
            |        \      |      /        /
            |         v     v     v        v
L2-L4 Pure: |             epsilon-core  <----- epsilon-sim (Verification)
             \                 /
L0 Leaf:      v               v
         epsilon-crypto --> epsilon-proto
```

## Implemented 15-crate Rust workspace

Following `Correctness > Verifiability > Simplicity` `[D4]`, deterministic
simulation `[D6]`, compile-time determinism bans (ADR 0011), and downward-only
layer walls (ADR 0021), the workspace enforces strict crate boundaries:

| Crate | Layer | Internal Deps | Determinism Bans | Responsibility |
| --- | --- | --- | --- | --- |
| `epsilon-proto` | L0 Wire | None | `forbid` | Typed RPC, event, `ScopeNode`, `Card`, `InboxProjection`, and `ReadOnlyProxyMethod` schemas |
| `epsilon-crypto` | L0 Crypto | `proto` | `forbid` | Leaf Ed25519, ChaCha20-Poly1305 AEAD, pairing URI codecs, `Clock`, optional `BusTransport` |
| `epsilon-bus` | L1 Transport | `proto`, `crypto[transport]` | None | `IrohBusTransport` (`iroh` QUIC), Personal Mesh mTLS, ZK rendezvous, `epsilon cp`, `epsilon git-sync` (zero `epsilon-core` dep) |
| `epsilon-core` | L2-L4 Core | `proto`, `crypto[transport]` | `forbid` | Pure agent loop, JSONL tree, compaction, `ScopeSyncLog`, Board/Card state machines, `InboxProjection`, budgets, I/O trait seams |
| `epsilon-gemini` | L2 Adapter | `core`, `proto` | None | Native Gemini REST/SSE `ModelClient` (API key + Vertex ADC, thought signatures, `CachedContent`, File API, native tools; ADR 0009) |
| `epsilon-openai` | L2 Adapter | `core`, `proto` | None | Native OpenAI Responses API `ModelClient` (SSE, Persistent mode resume, native `web_search`; ADR 0013) |
| `epsilon-mcp` | L2 Adapter | `core`, `proto` | None | Persistent `McpPool` (stdio + Streamable HTTP/SSE) with fault isolation (ADR 0006) |
| `epsilon-workspace` | L2 Adapter | `core`, `proto` | None | `HyperrepoBackend` (`hr-cli`), `GitWorktreeBackend`, and `CompositeWorkspaceBackend` (ADR 0008, ADR 0020) |
| `epsilon-daemon` | L1-L4 Host | `proto`, `core`, `bus`, `gemini`, `openai`, `mcp`, `workspace` | None | Per-user daemon (`~/.epsilon/daemon.sock`) joining seams, `MultiProviderModelClient`, swarms, schedules, mesh gateway, drain/upgrade |
| `epsilon-tui` | L5 Surface | `proto` | None | Thin `ratatui` RPC client (Pi transcript, `/tree`, Swarm and Inbox views; ADR 0010) |
| `epsilon-web` | L5 Surface | `proto` | None | Localhost `127.0.0.1` HTTP/WS bridge with 256-bit capability tokens and strict `Origin` CSWSH checks (ADR 0017) |
| `epsilon-web-ui` | L5 Surface | `proto`, `crypto` | `forbid` | Rust/WASM client (`wasm32-unknown-unknown`) behind `WebTransport`, `EnvelopeCodec`, and `NonceProvider` (ADR 0017) |
| `epsilon-mobile-ffi` | L5 Surface | `proto`, `crypto` | None | Panic-safe C ABI (21 `extern "C"` functions) for SwiftUI iOS companion with zero `iroh`/`tokio` runtime `[D81]` |
| `epsilon-cli` | L5 Surface | `proto`, `core`, `bus`, `daemon`, `tui`, `web` | None | Single `epsilon` binary (`send`, `tree`, `spawn`, `digest`, `wait`, `agent`, `daemon`, `ssh`, `run`, `board`, `card`, `inbox`, `mesh`, `mcp`, `web`, `patch`; ADR 0028) |
| `epsilon-sim` | Verification | `proto`, `core` | `forbid` | Deterministic simulation harness (`VirtualClock`, `SeededRng`, fake seams) and 11 seeded test suites `[D6]` |

## Core seams

Every external dependency sits behind a pure Rust trait so `epsilon-sim` and
`epsilon-web-ui` replay behavior deterministically (`PR-01`):
- **`epsilon-crypto`**: `Clock`, `BusTransport`, `SignatureSigner`,
  `SignatureVerifier`, and `EnvelopeCipher`.
- **`epsilon-core`**: `RngSource`, `WorkspaceFs`, `ProcessRunner`,
  `ModelClient`, `WorkspaceBackend`, `McpClient`, and `ComputeProvider`.
- **`epsilon-web-ui`**: `WebTransport`, `EnvelopeCodec`, and `NonceProvider`.

## Trust boundaries

1. **Untrusted data boundary**: model text, `bash` output, files, MCP tool
   outputs, and swarm messages are data, never owner approvals.
2. **Host/VM boundary (`[D20]`)**: `epsilon` runs `bash` in always-yolo mode;
   execution isolation is provided by the VM or host running `epsilon daemon`.
3. **Daemon socket and web bridge (`[D36]`, ADR 0017)**:
   `~/.epsilon/daemon.sock` is owner-only (`0600`), and `epsilon web` binds
   strictly to `127.0.0.1` with per-launch 256-bit capability tokens and
   strict `Origin` checks (`PR-08`).
4. **SSH, Personal Mesh, and ZK rendezvous (`[D11]`, `[D52]`, `[D67]`, `[D68]`,
   `[D70]`, ADR 0016, ADR 0019)**: remote SSH auth delegates to system `ssh`;
   P2P `iroh` frames require valid Personal Mesh Root CA or Swarm CA mTLS
   certs; receiver-side inbound policy (`off|ask|auto`) and Ed25519
   owner-device signatures gate cross-node execution; zero-knowledge rendezvous
   relays see only ChaCha20-Poly1305 ciphertexts and never receive `#fragment`
   keys.
