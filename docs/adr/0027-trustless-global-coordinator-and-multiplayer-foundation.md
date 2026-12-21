# ADR 0027: Trustless Global Coordinator and Multiplayer Foundation

- Date: 2026-12-21
- Status: Accepted
- Decided by: Owner [D3]
- Related: [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [ADR 0024](0024-mesh-first-transport-and-full-node-rpc.md), [03-semantics.md](../north-star/03-semantics.md)

## Context

Personal Mesh peers span home servers, cloud VMs, laptops, and sleeping mobile
clients behind NAT (ADR 0016, ADR 0019). Direct `iroh` QUIC handles live
traffic, yet peers still need untrusted infrastructure for endpoint discovery,
mobile-friendly pairing, offline wakeups, and cross-CA multiplayer swarms
without surrendering confidentiality, authenticity, or authorization `[D4]`
`[D52]` `[D68]` (`PR-08`).

## Decision

Decided `[D3]`: ship `crates/epsilon-coord` (library, standalone
`epsilon-coord` binary, and `epsilon coord` CLI commands) under one hard
trustless invariant and seven mechanisms:

1. **Hard Trustless Invariant**: a hostile or compromised coordinator can only
   degrade availability, never confidentiality, authenticity, or authorization.
   Clients configure multiple replaceable coordinators `[coordA, coordB]` for
   automatic failover and cross-coordinator anti-equivocation checks.
2. **Blinded Endpoint Directory**: peers publish Ed25519-signed
   `NodeAnnouncement` records keyed by
   `SHA256("eps-dir-v1" || 0x00 || target_id || 0x00 || epoch_salt)`. Clients
   fail closed on invalid signatures, identity mismatch, expiry, or epoch
   rollback.
3. **PAKE and Mobile Short PIN Pairing Broker**: supports `#fragment`-only
   invite URIs (`eps://pair/v1?coord=...&slot=...#pin=...`) and human-typable
   mobile PINs (6-8 digits or `word-word-123`) using SPAKE2 over Ristretto255,
   constant-time key confirmation, and AEAD-encrypted Ed25519 identity proofs.
   Coordinators never see the PIN, enforce short TTLs and per-slot rate limits,
   and permanently burn slots (`410 Gone`) after 3 failed attempts.
4. **Zero-Knowledge Blinded Encrypted Mailbox**: stores opaque sender-signed
   ChaCha20-Poly1305 envelopes in bounded per-mailbox ring buffers with global
   caps and optional atomic file persistence. Mobile and WebUI clients receive
   live wakeups over WebSocket or HTTP long-poll and verify signed causal
   head-hash chains to detect equivocation fail-closed.
5. **Relay and NAT Config Hook**: `/v1/info` advertises co-hosted or referenced
   `iroh-relay` and STUN URLs consumed during announcement publishing.
6. **Dual Operator Hosting Modes**: `Private` mode gates access via
   constant-time bearer tokens, Ed25519 `NodeId` allowlists, or Personal Mesh
   root CA certificates; `Open` ("Kind-Soul") mode needs zero accounts and
   enforces stateless Proof-of-Work, token-bucket rate limits, and strict byte,
   count, and TTL caps.
7. **Multiplayer Foundation**: separates Personal Root CA identity from shared
   cross-CA `SwarmMembershipLog` (Ed25519 hash-chained `CreateSwarm`,
   `AddMember`, `RevokeMember`, `RotateKey` ops) with X25519-wrapped per-epoch
   `SwarmKey` rotation. Receiver-enforced `SwarmRole` (`Owner`, `Collaborator`,
   `Observer`) policy permits only scoped Swarm Board, Card, and Prompt actions
   while denying `UserAgent`, other projects or swarms, `LocalOnly`, and
   `OwnerAdmin` RPCs (ADR 0024, Proposed).

Version 1 uses pure public keys and invite links or PINs; optional future
handle resolution (DNS `_epsilon.<domain>` TXT or OIDC anchored to pinned
Ed25519 keys) is reserved without blocking v1.

## Consequences

- Any single self-hosted or community `epsilon-coord` instance can be replaced
  or run in redundant `[coordA, coordB]` sets without re-trusting identities
  (`PR-08`).
- Compromised coordinators, online PIN brute-force, head equivocation, and
  revoked collaborators fail closed mechanically (`[D4]`, `PR-08`).
- Live-deployment PoW difficulty, rate limits, ring-buffer sizes, and TTL
  defaults stay `"TBD, measure first"` (proposed).

## Alternatives considered

- Trusted central relay or account server: eases discovery, but breaks the
  zero-trust invariant and creates a single point of compromise `[D4]` `[D52]`.
- Embedding SQLite (`rusqlite`) or external database services: adds native
  dependency churn for bounded ephemeral state `[D4]`.
- Merging cross-CA collaborators into a Personal Root CA: simplifies auth, but
  exposes private `UserAgent`, projects, and `OwnerAdmin` RPCs `[D68]`.
