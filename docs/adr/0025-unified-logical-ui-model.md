# ADR 0025: Unified pure-Rust logical UI model crate across all clients

- Date: 2026-12-19
- Status: Accepted
- Decided by: Owner [D3]
- Related: [ADR 0010](0010-thin-ratatui-client-and-swarm-view.md), [ADR 0011](0011-compile-time-determinism-lints.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0020](0020-five-layer-orthogonal-primitives-agent-and-board-v2.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [ADR 0024](0024-mesh-first-transport-and-full-node-rpc.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md)

## Context

Epsilon maintains four independent client UI state machines across Rust and
Swift: `crates/epsilon-web-ui` (WASM, ADR 0017), `crates/epsilon-tui`
(`ratatui`, ADR 0010), `crates/epsilon-mobile-ffi/src/projections.rs` plus
`EpsilonCompanion` (iOS), and `EpsilonShared/Store/EpsilonStore.swift` (macOS).
Four-way duplication causes production defects: iOS drops historical assistant
turns and lacks fail-closed writable-peer checks (ADR 0024, Proposed); macOS
and TUI invert the daemon's 5-tier Attention Inbox order in opposite directions
(`OPP-07`, ADR 0021); cross-node swarms collide on `swarm_id`; active agent
counts disagree across surfaces; and each feature requires four
implementations, eroding `Correctness > Verifiability > Simplicity` `[D4]`.

## Decision

Accepted by owner `[D3]` (refines ADR 0010, ADR 0017, ADR 0021): establish one
pure, deterministic, zero-I/O logical UI model crate, `crates/epsilon-ui-model`,
anchored on WebUI's state machine, as the single source of truth for Web,
macOS, iOS, and TUI:

1. **Downward-only L5-pure DAG placement:** `crates/epsilon-ui-model` sits at
   Layer 5 above L0 `epsilon-proto` only (strict dependencies: `epsilon-proto`,
   `serde`, `serde_json`). It carries `#![forbid(unsafe_code)]`, enforces
   ADR 0011 `clippy.toml` determinism bans (no `HashMap`, `HashSet`, wall
   clocks, or thread RNG), performs zero network/DOM/FS I/O, and holds zero
   secret keys (`[D70]`, `PR-08`). No L1-L4 crate may depend on it.
2. **Single L0 inbox comparator:** hoist `cmp_inbox_projection_items` (5-tier
   unblock-oldest-first with newest-first `Resolved`) from `epsilon-core` into
   L0 `epsilon-proto::inbox` so daemon and clients share one canonical
   Attention Inbox order (`PR-01`, ADR 0021).
3. **Unidirectional reducer and hot-path streaming:** `UiModel::dispatch(UiIntent)`
   and `UiModel::apply_wire(UiWireInput)` return
   `UiUpdate { dirty: DirtySections, patches: Vec<UiHotPatch>, effects: Vec<UiEffect> }`.
   Token deltas set only `DirtySections::STREAMING_TAIL` and emit coalesced
   `UiHotPatch` deltas with a frozen-block plus mutable-tail Markdown split to
   avoid full-tree diffs. Watermarks key by `(Option<PeerId>, EventScope)` for
   multi-node streaming and reconnect catch-up (`PR-05`, ADR 0024, Proposed).
4. **Apple Silicon XCFramework, FFI transport convergence, and capability
   surfaces:** Web (WASM) and TUI link `epsilon-ui-model` directly. macOS and
   iOS link `EpsilonMobileFFI.xcframework` built for Apple Silicon only
   (`aarch64-apple-darwin`, `ios-arm64`, `ios-arm64-sim`; drop Intel
   `x86_64-apple-darwin` completely) via `EpsilonShared` over panic-safe C-ABI
   using sectional JSON pulls and a binary hot-patch slice. Evaluate and
   converge macOS transport onto `EpsilonMobileFFI` (unified local Unix socket
   plus `iroh` QUIC in Rust) to eliminate duplicated Swift RPC plumbing. Layout
   differences derive solely from injected `SurfaceCapabilities`.
5. **Full-duplex realtime voice boundary and CI scope:** Voice Mode Bar host
   executors replace OS STT/TTS with OpenAI Realtime / Gemini Live full-duplex
   realtime audio models behind `UiModel`'s `VoiceHostEvent` and `VoiceState`
   seam. Skip adding a `macos-latest` GitHub Actions runner job.

## Consequences

- Eliminates cross-client drift across Inbox ranking, agent-tree sorting,
  writable-peer enforcement (`[D68]`), calm-mode folding (`[D77]`), and
  reconnect recovery while deleting duplicated state across FFI, Swift, and TUI.
- Enables seeded `epsilon-sim` double-run replay (`PR-01`), dirty-bit checks,
  and four-surface parity verification in one suite.
- Dropping `x86_64-apple-darwin` and skipping `macos-latest` CI jobs keep
  tooling simple; Apple builds stay locally verified while Swift `Decodable`
  DTOs are guarded by golden JSON fixtures (UniFFI remains an optional escape
  hatch).
- Unmeasured tuning thresholds (streaming buffers, batching cadence, UniFFI
  trigger) stay `"TBD, measure first"` (proposed).

## Alternatives considered

- Keep four per-surface state machines synced via golden tests: avoids
  extraction, but preserves four-way cost and drift `[D4]`.
- Ship Intel `x86_64-apple-darwin` slices and `macos-latest` CI jobs: widens
  coverage, but adds build and runner overhead without owner demand.
- Use OS-native STT/TTS for voice: avoids realtime model audio wiring, but
  forfeits full-duplex realtime model audio quality.
- Adopt UniFFI immediately: removes manual Swift DTOs, but adds `flake.nix`
  codegen churn and per-token buffer overhead.
