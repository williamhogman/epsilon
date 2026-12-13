# ADR 0019: Personal multi-project, multi-node mesh

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D66], [D67], [D68], [D69], [D70], [D71]
- Related: [ADR 0003](0003-narrow-core-tools-and-yolo-execution.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0018](0018-nix-packaging-compute-bootstrap-and-token-budgets.md), [docs/interviews/2026-12-13-personal-mesh-interview.md](../interviews/2026-12-13-personal-mesh-interview.md)

## Context

ADR 0016 scopes each Ed25519 CA and `iroh` bus to one swarm, while ADR 0014
introduces first-class Projects and a pinned User Agent. A single person
typically runs one `epsilon` installation across generic nodes (`laptop`,
`dev-server`, `home-server`, `ephemeral-vm`; `[D59]`), spans multiple coding
projects, and wants remote agents to dispatch tasks onto a `laptop` without
weakening fail-closed security (`PR-08`), dirty-worktree safety (`PR-09`), or
yolo `bash` execution `[D20]`.

## Decision

Decided `[D66]` `[D67]` `[D68]` `[D69]` `[D70]` `[D71]`: unify multi-project,
multi-node operation into one Personal Mesh built on a single per-node `iroh`
identity, delegated ephemeral enrollment, receiver-side inbound dispatch policy,
cross-node project linking, phased approvals, and swarm-first aggregation:

1. **Single installation and per-node identity (`[D66]`)**: each node holds
   strictly one persistent Ed25519 `iroh` key (`<home>/bus.key`,
   `EndpointId == PeerId`) multiplexed through `MultiScopeAuthorizer` across
   `StreamScope::MeshControl` and `StreamScope::Swarm { swarm_id, project }`
   using sub-ALPNs `epsilon/mesh-ctrl/1`, `epsilon/dispatch/1`, and
   `epsilon/rpc-proxy/1` alongside existing sync, transfer, and rendezvous
   ALPNs (proposed). Least privilege stays enforced via scoped `JoinCert`s and
   per-swarm `SwarmKey`s (ADR 0016).
2. **Personal Mesh Root CA and delegated enrollment (`[D67]`)**: store the
   Personal Mesh Root CA (`<home>/mesh/ca.key`) on the primary `OwnerDevice`
   with encrypted recovery export (proposed). Grant `DevServer` nodes an opt-in
   `--can-enroll-ephemeral` (default `false`) constrained depth-2 delegate cert
   to enroll short-lived, project-scoped `EphemeralVm` workers offline with
   cascading revocation.
3. **Fail-closed receiver-side inbound execution policy (`[D68]`)**: enforce
   local-only, mesh-immutable `<home>/inbound-policy.json` (mode `0600`) with
   modes `off | ask | auto` (proposed). Unknown peers fail closed (`off`);
   `DevServer` defaults to `ask` (opt-in `auto` per registered project in
   isolated git `Worktree`/`Fork` only); `EphemeralVm` defaults to `off` and is
   hard-blocked from `auto`. Once admitted, `[D20]` yolo `bash` applies
   (`PeerRole::Observer` handles zero-exec reads). Signed `expires_at_ms` TTL
   checks, `PR-09` dirty-worktree guards, and idempotent
   `dispatch_dedup.jsonl` prevent replay and data loss.
4. **Cross-node `ProjectSlug` linking (`[D69]`)**: auto-link matching
   repositories across nodes via normalized `canonical_git_remote` plus
   agent-assisted `ProjectSlug` selection, failing closed on slug collisions
   (proposed).
5. **Phased `ask` approvals (`[D70]`)**: ship local interactive approvals in
   Wave 5c and owner-signed zero-knowledge mobile approvals bound to
   `(dispatch_id, payload_sha256, target_peer_id, expires_at_ms)` in Wave 5e
   (proposed).
6. **Swarm-first UX, sync, and token budgets (`[D71]`)**: aggregate mesh
   projects and swarms through Mesh Gateway (`epsilon web`, `epsilon tui`),
   keep solo sessions secondary with lossless Solo-to-Swarm promotion, protect
   single-writer SessionTree/UserAgent state via epoch fencing alongside
   durable causal multi-master board sync (`sync_log.jsonl` +
   `delivered_op_ids`), and enforce per-machine fail-closed `TokenBudget` caps
   with best-effort cross-node spend sync (proposed).

## Consequences

- One node identity simplifies peer discovery while `MultiScopeAuthorizer`,
  scoped `JoinCert`s, and `SwarmKey`s preserve least privilege (`PR-08`).
- Receiver-side `0600` policy prevents remote compromise from flipping a
  `laptop` into `auto` execution `[D4]` `[D68]`.
- Best-effort cross-node budget sync can briefly overshoot an aggregate cap
  under partition while local per-machine `TokenBudget` caps remain fail-closed
  `[D71]`.
- Operational cert TTLs, dispatch expiry windows, dedup retention, and budget
  sync intervals are `"TBD, measure first"` (proposed).

## Alternatives considered

- Separate `iroh` keypair and daemon per project: stronger process isolation,
  but breaks single personal setup and complicates peer routing `[D66]`.
- Unconditional ephemeral enrollment for all servers: simpler provisioning, but
  widens blast radius without `--can-enroll-ephemeral` `[D67]`.
- Distributed synchronous token-budget lock across nodes: strict global cap,
  but blocks offline work `[D40]` `[D71]`.
