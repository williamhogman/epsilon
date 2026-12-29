# ADR 0029: 1st-Party Zero-Trust Relay UX

- Date: 2026-12-29
- Status: Accepted
- Decided by: Owner [D89], [D90], [D91]
- Related: [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [ADR 0024](0024-mesh-first-transport-and-full-node-rpc.md), [ADR 0027](0027-trustless-global-coordinator-and-multiplayer-foundation.md), [ADR 0028](0028-unified-agent-tree-primitive.md), [2026-12-29 first-party relay UX interview](../interviews/2026-12-29-first-party-relay-ux-interview.md)

## Context

`epsilon` links laptops, servers, VMs, WebUI browsers, and iOS devices across
untrusted networks via `iroh` QUIC and `epsilon-coord` (ADR 0016, ADR 0017,
ADR 0019, ADR 0027). Users want instant warm-start views, background wake push,
offline message drops, cross-device focus continuity, and artifact transfer
that feel like a cohesive 1st-party product even when peers sleep or roam
behind NAT. Achieving that UX must never weaken ADR 0027's availability-only
trust boundary, `SEC-11` `Sealed` isolation, or fail-closed owner approvals
`[D4]` `[D52]` `[D68]` `[D70]` (`PR-08`).

## Decision

Decided `[D89]` `[D90]` `[D91]`: extend ADR 0027 with a strict three-tier
relay trust architecture, a stateless 1st-party blind APNs forwarder, and
fail-closed offline approval boundaries while preserving `PR-08` and
`Correctness > Verifiability > Simplicity` `[D4]`:

1. **Tier A blind relay primitives in `libs/trustless-coord` (`[D91]`)**: keep
   `libs/trustless-coord` and `epsilon-coord` strictly 100% blind under
   availability-only trust. Ship security hygiene fixes, **Sealed Directory
   v2** (AEAD-sealed `SubtreePlacementHint` and `ActiveFocusPointer` records
   routing `AgentTree` paths from ADR 0028), **`SnapshotSlot + DeltaTail`**
   (encrypted warm-start state slots plus signed causal tails),
   `RelayOp::{WatchSlot, SlotStatus, Goodbye}` live lifecycle signals, an E2EE
   Push registry with VAPID and `WebhookRelay` targets, a unified offline
   `epsilon send` mailbox drop-box, bidirectional **`NoiseRouteMux`** in
   `libs/mesh-wire` (compatible with ADR 0024, Proposed), and `STREAM`-chunked
   E2EE `/v1/blobs/*` staging. Enforce uniform `SEC-11` `Sealed` project
   exclusion across Sealed Directory v2 (A1), `SnapshotSlot` (A2), and
   `/v1/blobs/*` (A7).
2. **Stateless 1st-party blind APNs forwarder (`[D89]`)**: support a minimal
   stateless 1st-party blind APNs forwarder as a `WebhookRelay` target in
   `epsilon-coord` / `libs/trustless-coord`. It accepts only opaque padded
   E2EE ciphertext or zero-content wake pokes under availability-only trust
   with zero confidentiality or integrity trust.
3. **Fail-closed offline approvals (`[D90]`)**: keep offline-queued browser
   `CardKind::Approval` `Approve*` actions hard-blocked (`[D4]` `[D68]`
   `[D70]`); browser approvals require a live `Noise_IK` tunnel plus a fresh
   `UV=1` WebAuthn tap. Permit fail-safe offline `Deny`, and permit native
   hardware-key `OwnerDevice` approvals strictly within
   `MAX_MOBILE_APPROVAL_TTL_MS` (5 minutes).
4. **Tier B opt-in sidecars and Tier C hard red lines (`[D91]`)**: keep
   **Tier B** personal coordinator conveniences (X25519 forward-sealed
   webhooks, WoL/VM auto-wake, device-aware push coalescing) strictly as opt-in
   sidecars or plugins outside `libs/trustless-coord`. Permanently forbid
   **Tier C** items on any relay: CA or approval signing keys, LLM provider
   keys, plaintext session/code/memory/push previews, and unauthenticated state
   mutation.

## Consequences

- Any Tier A coordinator or 1st-party blind APNs forwarder remains replaceable
  without re-trusting identities; compromise degrades availability only
  (`PR-08`).
- Uniform `SEC-11` `Sealed` exclusion across A1, A2, and A7 prevents blind
  relay metadata or snapshot staging from leaking `Sealed` project state.
- Browser offline `Approve*` stays fail-closed while native `OwnerDevice`
  hardware-key approvals remain bounded by `MAX_MOBILE_APPROVAL_TTL_MS` (5
  minutes) and offline `Deny` stays safe (`[D4]` `[D90]`).
- Operational tuning constants (slot byte caps, blob TTLs, wake coalescing
  intervals, rate limits) remain `"TBD, measure first"` (proposed).

## Alternatives considered

- Hosted plaintext push or relay-hosted state projection: faster notifications
  and search, but violates zero-trust confidentiality and Tier C red lines
  `[D4]` `[D52]` `[D91]`.
- Queued offline browser `Approve*` with deferred replay: convenient when
  disconnected, but breaks live `Noise_IK` plus fresh `UV=1` WebAuthn
  verification (`Correctness > Convenience` `[D4]` `[D90]`).
- Bundling Tier B wake or webhook automations inside `libs/trustless-coord`:
  fewer binaries, but mixes operator side effects and host credentials into
  the blind Tier A core `[D91]`.
