# 1st-party zero-trust relay UX design interview, 2026-12-29

Primary verbatim record of the owner-led design interview (`[D3]`) covering
how `epsilon-coord` and relays deliver 1st-party distributed UX without
weakening zero-trust confidentiality, authenticity, or authorization bounds:
blind APNs wake forwarding, offline approval safety, and the Tier A / Tier B /
Tier C relay trust boundary.

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: Project owner. Source: 1st-party zero-trust relay UX research kickoff and design interview (2026-12-29).

## Research kickoff prompt

Owner request (verbatim):

> wonderful also kick off some research around how we might be able to do more things in the relays to make it feel more like a 1party product despite being distributed

## Decisions

### D89. Stateless 1st-party blind APNs forwarder (WebhookRelay)

Owner selection: Option A (minimal stateless 1st-party blind APNs forwarder as a `WebhookRelay` target in `epsilon-coord` / `libs/trustless-coord`, accepting strictly opaque padded E2EE ciphertext or zero-content wake pokes under availability-only trust and zero confidentiality or integrity trust).

Reading (interviewer note, non-owner text): Owner selected Option A so iOS and Web Push clients receive timely wake notifications through a minimal stateless 1st-party blind forwarder (`WebhookRelay` target) without ever exposing plaintext previews, sender metadata beyond transport routing, or signing authority to the forwarder.

### D90. Keep offline-queued browser CardKind::Approval Approve* hard-blocked

Owner selection: Option A (keep offline-queued browser `CardKind::Approval` `Approve*` actions hard-blocked under `Correctness > Convenience` `[D4]`, `[D68]`, `[D70]`, requiring a live `Noise_IK` tunnel plus fresh `UV=1` WebAuthn tap; allow fail-safe offline `Deny`; allow native hardware-key `OwnerDevice` approvals strictly within `MAX_MOBILE_APPROVAL_TTL_MS` = 5 minutes).

Reading (interviewer note, non-owner text): Owner selected Option A to preserve fail-closed owner approval authority (`[D4]`, `[D68]`, `[D70]`, `PR-08`): browsers cannot queue `Approve*` decisions while disconnected, offline `Deny` remains permitted as a fail-safe action, and native hardware-key `OwnerDevice` approvals remain bounded strictly by `MAX_MOBILE_APPROVAL_TTL_MS` (5 minutes).

### D91. Strict Tier A / Tier B / Tier C relay trust architecture

Owner selection: Option A (keep `libs/trustless-coord` strictly Tier A 100% blind zero-trust primitives, keep Tier B personal coordinator conveniences strictly as opt-in sidecars/plugins outside `libs/trustless-coord`, and keep Tier C hard red lines permanently forbidden on any relay).

Reading (interviewer note, non-owner text): Owner selected Option A defining three explicit relay tiers:
- **Tier A** (`libs/trustless-coord` / `epsilon-coord` + `libs/mesh-wire`): strictly 100% blind zero-trust primitives: security hygiene fixes, Sealed Directory v2 with `SubtreePlacementHint` and `ActiveFocusPointer`, `SnapshotSlot + DeltaTail`, `RelayOp::{WatchSlot, SlotStatus, Goodbye}`, E2EE Push registry/VAPID/`WebhookRelay`, unified offline `epsilon send` mailbox drop-box, bidirectional `NoiseRouteMux` in `libs/mesh-wire`, and `STREAM`-chunked E2EE `/v1/blobs/*` staging, with uniform `SEC-11` `Sealed` project exclusion across Sealed Directory v2 (A1), `SnapshotSlot` (A2), and `/v1/blobs/*` (A7).
- **Tier B** (opt-in personal coordinator sidecars/plugins outside `libs/trustless-coord`): X25519 forward-sealed webhooks, WoL/VM auto-wake, and device-aware push coalescing.
- **Tier C** (hard red lines permanently forbidden on any relay): CA or approval signing keys, LLM provider keys, plaintext session/code/memory/push previews, and unauthenticated state mutation.
