# ADR 0021: Five-primitive consolidation, ScopeSyncLog persistence, and downward-only layer DAG

- Date: 2026-12-15
- Status: Accepted
- Decided by: Owner [D80], [D84], [D85]
- Related: [ADR 0004](0004-tree-jsonl-sessions-compaction-and-steering.md), [ADR 0006](0006-skills-and-cli-bridged-mcp-extensibility.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0019](0019-personal-multi-project-multi-node-mesh.md), [ADR 0020](0020-five-layer-orthogonal-primitives-agent-and-board-v2.md), [2026-12-15 design interview](../interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md), [persistence ideation](../research/2026-12-15-persistence-and-primitives-ideation.md), [layered orthogonality audit](../research/2026-12-15-layered-orthogonality-audit.md)

## Context

First-principles ideation (`[D80]`) and a layered orthogonality audit (`[D84]`)
uncovered durability defects and overlapping abstractions across `epsilon`:
ADR 0014's bespoke `UserAgentStore` risks partition data loss and deadlocked
recovery; non-fsynced writes and mid-tool crashes can leave unmatched
`FunctionCall` entries; untrusted repo skills can shadow built-in roles; and
divergent inbox rankers, duplicated crypto, four `--node` proxy tables, leaked
`*.poll` RPCs, and cyclic `L1`/`L2` crate edges erode `Correctness > Verifiability > Simplicity`
`[D4]`.

## Decision

Decided `[D80]` `[D84]` `[D85]`: consolidate `epsilon` onto Hardened Option 3
persistence, five orthogonal primitives, and the `OPP-01`..`OPP-13` layered
simplifications, superseding ADR 0014's bespoke `UserAgentStore` while
preserving `PR-02` wire shims and the two-tool core `[D10]` (`PR-03`):

1. **Hardened Option 3 (`ScopeSyncLog`, monotonic lease, durability)**:
   generalize `OfflineSwarmSync` (ADR 0016) into causal `ScopeSyncLog` carrying
   `BoardEntry`, `SessionAppend`, content-addressed `MemoryWrite` (emitting
   `MEMORY.conflict-<node>.md` plus a reconciliation `Card` on concurrent
   edits), durable `CardTriage` snooze with wake-on-activity, and `LeaseGrant`.
   Gate autonomous and side-effecting turns with a monotonic active-writer
   lease enforcing pre-expiry foreground `killpg` and post-boot `SyncPending`
   hold; treat `--pin <node>` strictly as placement affinity. Enforce private
   `0600` + `O_NOFOLLOW` + `sync_data()` + parent-dir `fsync` I/O, synthetic
   interrupted-`ToolResult` crash repair for unmatched `FunctionCall`s,
   Personal Mesh Root-CA fresh-key takeover (never reusing dead node keys),
   and tombstone cert revocation preserving historical DAG ancestors (`PR-02`,
   `PR-06`, `PR-08`).
2. **Five-primitive unification**: model `Mesh -> Project -> Swarm -> Agent`
   as recursive `ScopeNode`s; boot top-level and nested agents with repeatable
   `--skill <ns:name>` (`builtin:`/`global:`/`repo:` namespacing, local `0600`
   allowlisting for `repo:` skills, and daemon-enforced causal provenance
   `root_trigger_id`, `causation_chain`, `wake_depth`, `no_recurse_inherited`);
   extend `WorkspaceMode` to five values (`none|isolated|inherit|worktree|fork`)
   with `DiscoveryBundle` loading `memory/MEMORY.md`; collapse Board entries to
   five kinds (`Message|Card|CardResponse|Event|Resolve`) hosting
   receiver-validated `CardKind::Approval` (`[D68]` `[D70]`) and declarative
   Board-native reflection subscriptions over `ScopeSyncLog`.
3. **Layered orthogonality (`OPP-01`..`OPP-13`)**: extract a zero-runtime
   `epsilon-crypto` leaf crate; enforce a compile-time downward-only `L1->L4`
   crate DAG (`epsilon-bus` independent of `epsilon-core`); unify CLI, TUI,
   WebUI, and Mobile onto one canonical `InboxProjection` preserving
   `delegated_by`; replace manual `--node` allowlists with an exhaustive
   `ReadOnlyProxyMethod` enum; and retire leaked `*.poll` RPCs,
   `session.set_tools` provider flags (folding into `session.set_model`), and
   legacy singletons (`UserAgentStore`, bespoke reflector spawners, hardcoded
   skill names, duplicate stall/schedule paths).

## Consequences

- Decoupling causal state replication from leased execution preserves offline
  multi-master convergence (`[D40]`, `PR-02`, `PR-06`) without dual autonomous
  `bash` side effects (`[D20]`).
- Compile-time crate DAG checks, exhaustive `ReadOnlyProxyMethod`, and
  `epsilon-sim` fault-injection tests verify invariants mechanically (`PR-01`,
  `PR-08`, `PR-09`).
- Retiring `UserAgentStore`, parallel approval/telemetry stores, and duplicate
  rankers shrinks moving parts while keeping backwards-compatible `PR-02` wire
  and CLI shims.
- Unmeasured thresholds (lease TTL, pre-expiry margin, `MEMORY.md` cap, log
  spill size, skill frontmatter cap, `wake_depth`, shim removal cutoffs) stay
  `"TBD, measure first"` (proposed).

## Alternatives considered

- Pinned host plus local epoch fence (Option 1): simpler steady state, but
  drops partitioned turns and risks deadlocked recovery on VM loss (`PR-02`).
- Pure unleased causal session branching (Option 2): maximizes offline writes,
  but allows duplicate irreversible `bash` side effects (`[D4]`, `[D20]`).
- Keeping bespoke `UserAgentStore`, separate approval/telemetry stores, and
  per-surface inbox rankers: avoids migration, but compounds layer drift.
