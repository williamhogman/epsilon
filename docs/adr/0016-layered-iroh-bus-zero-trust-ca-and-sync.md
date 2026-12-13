# ADR 0016: Layered iroh bus, zero-trust swarm CA, and offline sync

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D39], [D40], [D42], [D43], [D49], [D50], [D52], [D61]
- Related: [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [docs/north-star/04-architecture.md](../north-star/04-architecture.md), [docs/north-star/06-rpc-ssh-and-mcp.md](../north-star/06-rpc-ssh-and-mcp.md), [docs/interviews/2026-12-12-post-m1-interview.md](../interviews/2026-12-12-post-m1-interview.md)

## Context

Milestone 1 binds each daemon to a local Unix socket and reaches one remote VM
at a time over `epsilon ssh` (ADR 0005). Swarms spanning laptops, workstations,
and remote VMs across NATs and flaky links need peer-to-peer connectivity,
offline multi-master convergence, no-terminal owner access, and peer file and
git transfer without sacrificing `epsilon ssh`, deterministic replay (`PR-01`),
or fail-closed security (`PR-08`, `[D4]`).

## Decision

Decided `[D39]` `[D40]` `[D42]` `[D43]` `[D49]` `[D50]` `[D52]` `[D61]`: build
cross-server swarm connectivity as one layered, zero-trust peer bus with
always-compiled `iroh` QUIC, offline multi-master sync, a zero-knowledge hosted
rendezvous service, and transport-layered file and git transfer:

1. **Layered `BusTransport` seam (`[D42]` `[D43]`)**: compile `iroh` QUIC in
   unconditionally alongside local Unix socket and `epsilon ssh` (ADR 0005)
   behind one pure `BusTransport` trait seam in `epsilon-core`, backed by a
   deterministic `FakeBusTransport` in `epsilon-sim` (`PR-01`, proposed).
2. **Zero-trust swarm CA and join certs (`[D39]` `[D50]`)**: give each swarm an
   Ed25519 root CA keypair and authenticate all `iroh` peers with TLS 1.3 mTLS
   plus short-lived capability-scoped join certs (including `project:<slug>`
   claims per ADR 0014, proposed). Public relays carry strictly
   mutually-authenticated, end-to-end encrypted payloads; unauthenticated or
   expired peer frames fail closed (`PR-08`).
3. **Offline multi-master sync and zero-knowledge rendezvous (`[D40]` `[D49]`
   `[D52]`)**: converge board and swarm state offline via signed causal/CRDT
   envelopes (proposed) while pairing peers with a lightweight, user-configured
   hosted rendezvous service for peer discovery, hole-punching, and no-terminal
   browser or mobile owner access. Internal swarm traffic flows direct P2P over
   `iroh` QUIC; the hosted rendezvous service stores and relays strictly
   encrypted envelopes and peer directory records, holding zero plaintext keys
   `[D52]`.
4. **Layered file transfer and peer git sync (`[D61]`)**: expose chunked file
   transfer and peer-to-peer git sync over all `BusTransport` layers (proposed
   CLI surface: `epsilon cp` and `git-remote-epsilon`) while preserving normal
   autonomous `git push` to upstream remotes.

## Consequences

- `epsilon ssh` stays intact (ADR 0005) while cross-host swarms gain direct
  NAT-traversing QUIC links and deterministic simulation coverage (`PR-01`,
  `PR-05`, proposed).
- Public relay or hosted rendezvous compromise exposes zero repository, prompt,
  or board plaintext (`[D39]` `[D50]` `[D52]`), trading server-side plaintext
  indexing and push previews for zero-knowledge confidentiality.
- Always-compiled `iroh` removes feature-flag matrix drift `[D42]` at the cost
  of a larger unconditional dependency set in the workspace.
- Chunk sizes, join-cert TTL, relay timeouts, and CRDT sync batch limits are
  `"TBD, measure first"` (proposed).

## Alternatives considered

- Optional Cargo feature flag for `iroh`: smaller minimal build, but splits CI
  and creates unsupported cross-server builds `[D42]`.
- Replace `epsilon ssh` with `iroh` only: single remote path, but breaks direct
  SSH workflows on locked-down hosts `[D43]`.
- Central plaintext hub for swarm traffic and browser access: simpler sync and
  search, but creates a single point of failure and exposes plaintext `[D40]`
  `[D49]` `[D52]`.
- Require external git remotes for every peer artifact handoff: fewer tools,
  but blocks direct offline peer file and git sync `[D61]`.
