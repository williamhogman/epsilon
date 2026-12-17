# ADR 0024: Mesh-first unified DaemonTransport and receiver-enforced full-node RPC

- Date: 2026-12-17
- Status: Proposed
- Decided by: Pending owner review
- Related: [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md)

## Context

CLI, TUI, and WebUI split remote access between local/SSH stdio RPC (ADR 0005,
`PR-05`) and `--node` routing capped by `ReadOnlyProxyMethod` (ADR 0021). That
wall blocks remote mutations and live event streams over the Personal Mesh
(ADR 0016, ADR 0019), pushing owners to `epsilon ssh` `[D66]` `[D67]`. Restarts
rotate UDP ports, asleep peers need offline handoff without making Rendezvous a
live broker `[D52]`, and `deny_unknown_fields` breaks mixed-version frames
(`PR-08`). Mesh-first RPC must uphold `[D4]`, keep `epsilon ssh` `[D43]`, and
keep `inbound-policy.json` mesh-immutable `[D68]`.

## Decision

Proposed (refines ADR 0005, ADR 0016, ADR 0019; replaces ADR 0021's
`ReadOnlyProxyMethod` wall): unify CLI, TUI, and WebUI behind one mesh-first
`DaemonTransport` over `/epsilon/rpc/1` QUIC streams with receiver-enforced
capability authorization (proposed):

1. **Unified `DaemonTransport` (proposed):** one `(AsyncRead, AsyncWrite)` seam
   across `LocalSocket`, `IrohMesh` (primary, `--node`/`EPSILON_NODE`, `--local`
   override), and `SshFallback` `[D43]`. Local-only `mesh.tunnel.open` on
   `daemon.sock` opens an authenticated bidirectional `/epsilon/rpc/1` QUIC
   stream splicing JSON-RPC and sequenced events identically (`PR-05`).
2. **Receiver-enforced `DaemonRpcMethod` tiers (proposed):** map an exhaustive
   `DaemonRpcMethod` enum to six `RpcAccessClass` tiers (`LocalOnly`,
   `OwnerAdmin`, `ProjectMutate`, `ScopedRead`, `NodeRead`, `EventStream`)
   enforced on the receiver from mTLS-verified `AuthorizedNode` claims (never
   peer files). `LocalOnly` blocks remote calls (`mesh.tunnel.open`,
   `mesh.gateway.proxy`, CA/pairing, `policy.set`); `OwnerAdmin` admits
   `OwnerDevice` only; `ProjectMutate` gates `DevServer` on local `0600`
   mesh-immutable `inbound-policy.json` (`Auto` required; default `Ask` fails
   closed `[D68]`), `allowed_projects`, path containment, `UserAgent` isolation,
   and peer-bound transfers while denying `EphemeralVm`. Reads and `EventStream`
   enforce project scoping, `UserAgent` redaction, `hop_count == 0`, and unary
   mutation replay rejection (`PR-08`).
3. **Live revocation and expiry termination (proposed):** watch revocations on
   active inbound/outbound QUIC connections and arm per-stream expiry timers
   (`expires_at_ms`, delegate-clamped `[D67]`), aborting streams immediately
   (`PR-08`).
4. **Layer-1 `iroh` QUIC vs. Rendezvous split (proposed):** `iroh` QUIC
   (`/epsilon/rpc/1`, `/epsilon/bus/1`) is 100% of the live interactive data
   plane (live RPCs, chat, token streaming, steering, swarm ops, sync); live
   interactive messages never route through Rendezvous. Rendezvous has strictly
   two thin zero-knowledge AEAD-encrypted Layer-1 jobs `[D52]`: (a) **Contact
   Establishment**, publishing signed, AEAD-encrypted `ContactCard` beacons
   (`peer_id`, `direct_addrs`, `relay_url`, `ts`) on
   boot/network-change/port-rotation and fetching on stale-address fallback to
   dial direct `iroh` QUIC immediately; (b) **Offline Store-and-Forward Notes**,
   dropping small signed, AEAD-encrypted notes (`SyncWakeup`,
   `SignedApprovalDecision`, `PendingIntent`) for asleep/offline peers, drained
   on wake/reconnect before resuming live direct `iroh` QUIC. Persisted UDP
   ports, handshake refresh, relay fallback, signed `EndpointAnnounce`, zombie
   eviction, and path/RTT telemetry reinforce dials.
5. **Forward-compatible negotiation (proposed):** negotiate protocol ranges and
   capabilities; ignore unknown fields on envelopes, responses, events, control
   frames, and queries (unknown-variant fallbacks, fail-closed
   `_must_understand`), keeping `deny_unknown_fields` on crypto, cert, and
   policy boundaries (`PR-08`).

## Consequences

- Clients and event streams share one seam (`PR-01`, `PR-05`) with `iroh` QUIC
  primary, thin zero-knowledge Rendezvous `[D52]`, and `epsilon ssh` fallback
  `[D43]` (proposed).
- Exhaustive `DaemonRpcMethod` checks reject unmapped RPCs while preserving
  `[D68]` `inbound-policy.json` (`PR-08`, proposed).
- Stream tracking and expiry timers add lifecycle state verified by multi-node
  `iroh` and `epsilon-sim` fault-injection tests (`PR-01`, proposed).
- Operational thresholds (cert TTLs, timeouts, replay caps, debounce, backoff)
  stay `"TBD, measure first"` (proposed).

## Alternatives considered

- Mutating unary proxy allowlist: smaller diff, but splits transports and cannot
  stream live events `[D4]`.
- Routing live messages through Rendezvous: skips direct dials, but turns
  Rendezvous into a live broker `[D4]` `[D52]`.
- Dropping `epsilon ssh`: fewer transports, but violates `[D43]` on locked-down
  hosts.
- Client-side or `peers.json` authorization: simpler receiver, but breaks
  zero-trust fail-closed checks (`PR-08`, `[D68]`).
- Removing `deny_unknown_fields` globally: avoids skew errors, but weakens
  crypto and policy validation (`PR-08`).
