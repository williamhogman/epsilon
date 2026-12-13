# ADR 0017: Rust/WASM WebUI thin RPC client via epsilon web

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D55]
- Related: [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md), [ADR 0010](0010-thin-ratatui-client-and-swarm-view.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [docs/north-star/06-rpc-ssh-and-mcp.md](../north-star/06-rpc-ssh-and-mcp.md), [docs/interviews/2026-12-12-post-m1-interview.md](../interviews/2026-12-12-post-m1-interview.md)

## Context

`epsilon tui` provides a thin `ratatui` RPC client for terminal sessions
(ADR 0010), while cross-server swarms also require browser and mobile owner
access when no terminal is available (`[D49]` `[D52]`, ADR 0016). Maintaining a
separate JavaScript or TypeScript frontend would duplicate `epsilon-proto` wire
types and drift from daemon RPC semantics (`PR-05`, `PR-08`), violating
Correctness and Simplicity `[D4]`.

## Decision

Decided `[D55]`: ship a Rust/WASM WebUI served directly by `epsilon web`
(proposed subcommand name) as a first-class thin RPC client alternative to
`epsilon tui` (ADR 0010), reusing `epsilon-proto` directly in
`wasm32-unknown-unknown` with zero duplicated wire schema:

1. **Thin RPC client with shared schema (`[D55]`)**: hold no authoritative
   session or swarm state in the browser. Compile `epsilon-proto` and a pure
   client view-model directly to `wasm32-unknown-unknown` (proposed) to render
   streaming solo transcripts, dual `steer` and `follow-up` input (`PR-10`),
   `/tree` branching, and hierarchical Swarm views (ADR 0010, ADR 0014).
2. **Fail-closed local bridge security (proposed)**: serve the embedded WASM
   bundle and local WebSocket-to-daemon RPC bridge bound strictly to
   `127.0.0.1`, require a per-launch random 256-bit capability token, enforce
   strict `Origin` header validation against Cross-Site WebSocket Hijacking
   (CSWSH), and reject oversized or malformed frames fail-closed (`PR-08`).
3. **Shared `WebTransport` seam and E2E crypto (`[D49]` `[D52]`, proposed)**:
   isolate all network I/O behind a pure `WebTransport` trait seam so the same
   Rust/WASM UI state machine and client-side E2E crypto layer serve both local
   `epsilon web` and the zero-knowledge browser or mobile portal connected
   through the hosted rendezvous service (ADR 0016).

## Consequences

- `epsilon tui` and `epsilon web` consume identical `epsilon-proto` wire types,
  so closing or refreshing a browser tab never interrupts daemon turns
  (`PR-05`).
- Driving the pure WebUI view-model against recorded RPC streams and a fake
  `WebTransport` supports deterministic headless replay tests (`PR-01`,
  proposed).
- Strict loopback binding, per-launch 256-bit capability tokens, `Origin`
  checks, and bounded frames close local browser hijack vectors fail-closed
  (`PR-08`, proposed).
- Compiling `epsilon-proto` for `wasm32-unknown-unknown` keeps wire types free
  of OS-only dependencies and adds a WASM build target to packaging.
- Maximum WebSocket frame size, reconnect backoff, and heartbeat intervals are
  `"TBD, measure first"` (proposed).

## Alternatives considered

- Separate TypeScript/React WebUI with generated JSON schemas: familiar web
  ecosystem, but duplicates wire handling, adds a Node toolchain, and drifts
  from `epsilon-proto` `[D2]` `[D55]`.
- Unauthenticated `localhost` WebSocket bridge without capability token or
  `Origin` check: zero launch friction, but exposes local yolo `bash` execution
  (ADR 0003) to CSWSH from any open browser tab `[D4]`.
- Separate frontends for local `epsilon web` and the remote rendezvous portal:
  quicker local prototype, but duplicates UI logic and E2E crypto `[D49]`
  `[D52]`.
