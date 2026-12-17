# ADR 0024: Mesh-first unified DaemonTransport and receiver-enforced full-node RPC

- Date: 2026-12-17
- Status: Proposed
- Decided by: Pending owner review
- Related: [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md)

## Context

CLI, TUI, and WebUI clients split remote access between local/SSH stdio RPC
(ADR 0005, `PR-05`) and `--node` routing capped by `ReadOnlyProxyMethod`
(ADR 0021). That read-only wall blocks remote mutations and live event streams
over the Personal Mesh (ADR 0016, ADR 0019), pushing owners to `epsilon ssh`
between paired `iroh` peers `[D66]` `[D67]`. Restarts also rotate UDP ports so
stale peer addresses break direct dials, and `deny_unknown_fields` on cross-node
frames breaks mixed-version peers (`PR-08`). Making the Personal Mesh primary
must uphold `[D4]`, keep `epsilon ssh` `[D43]`, and keep `inbound-policy.json`
mesh-immutable `[D68]`.

## Decision

Proposed (pending owner review; refines ADR 0005, ADR 0016, ADR 0019, and
replaces ADR 0021's `ReadOnlyProxyMethod` wall upon acceptance): unify CLI, TUI,
and WebUI RPC behind one mesh-first `DaemonTransport` over full-duplex
`/epsilon/rpc/1` QUIC streams with receiver-enforced capability authorization
(proposed):

1. **Unified `DaemonTransport` (proposed):** expose one `(AsyncRead, AsyncWrite)`
   seam across `LocalSocket`, `IrohMesh` (primary, via `--node`/`EPSILON_NODE`,
   `--local` override), and `SshFallback` (fallback `[D43]`). Clients send
   local-only `mesh.tunnel.open` on `daemon.sock`; the local daemon opens an
   authenticated bidirectional `/epsilon/rpc/1` QUIC stream and splices JSON-RPC
   and sequenced events identically (`PR-05`).
2. **Receiver-enforced `DaemonRpcMethod` tiers (proposed):** replace
   `ReadOnlyProxyMethod` walls with an exhaustive `DaemonRpcMethod` enum mapped
   to six `RpcAccessClass` tiers (`LocalOnly`, `OwnerAdmin`, `ProjectMutate`,
   `ScopedRead`, `NodeRead`, `EventStream`) enforced on the receiving daemon
   from mTLS-verified `AuthorizedNode` claims (never peer files). `LocalOnly`
   blocks remote calls (`mesh.tunnel.open`, `mesh.gateway.proxy`, CA/pairing,
   `policy.set`); `OwnerAdmin` admits remote `OwnerDevice` only; `ProjectMutate`
   gates `DevServer` on local `0600` mesh-immutable `inbound-policy.json` (`Auto`
   required; default `Ask` fails closed `[D68]`), `allowed_projects`, path
   containment, `UserAgent` isolation, and peer-bound transfers while denying
   `EphemeralVm`. Reads and `EventStream` enforce project scoping, `UserAgent`
   redaction, anti-loop (`hop_count == 0`), and unary mutation replay rejection
   (`PR-08`).
3. **Live revocation and expiry termination (proposed):** track active inbound
   and outbound QUIC connections against a revocation watch and arm per-stream
   expiry timers (`expires_at_ms`, delegate-clamped `[D67]`); revocation or
   expiry aborts streams immediately (`PR-08`).
4. **Self-healing peer address refresh (proposed):** pair optional persisted UDP
   port binding with handshake address refresh, relay fallback, signed
   `EndpointAnnounce`, zombie eviction, and direct-vs-relay RTT telemetry.
5. **Forward-compatible negotiation (proposed):** negotiate protocol ranges and
   capabilities; tolerate unknown fields on envelopes, responses, events,
   control frames, and queries (with unknown-variant fallbacks and fail-closed
   `_must_understand`), keeping `deny_unknown_fields` on crypto, cert, and
   policy boundaries (`PR-08`).

## Consequences

- Clients and event streams share one seam (`PR-01`, `PR-05`) with `iroh` QUIC
  primary and `epsilon ssh` fallback `[D43]` (proposed).
- Compile-time exhaustive `DaemonRpcMethod` checks reject unmapped RPCs while
  preserving `[D68]` `inbound-policy.json` (`PR-08`, proposed).
- Stream tracking and expiry timers add lifecycle state verified by multi-node
  `iroh` tests and `epsilon-sim` fault injection (`PR-01`, proposed).
- Operational thresholds (cert TTLs, liveness timeouts, replay caps, debounce,
  backoff) remain `"TBD, measure first"` (proposed).

## Alternatives considered

- Mutating unary proxy allowlist: smaller diff, but splits transports and cannot
  stream live events `[D4]`.
- Dropping `epsilon ssh` for `iroh` only: fewer transports, but violates `[D43]`
  on locked-down hosts.
- Client-side or `peers.json` authorization: simpler receiver, but breaks
  zero-trust fail-closed checks (`PR-08`, `[D68]`).
- Global removal of `deny_unknown_fields`: avoids skew errors, but weakens
  crypto and policy fail-closed validation (`PR-08`).
