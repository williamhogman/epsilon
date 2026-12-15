# First-principles persistence and five-primitive ideation

Status: Proposed (research ideation for `[D80]`, pre-ADR 0021 owner decision).
Scope: First-principles evaluation of long-lived agent persistence and five-primitive unification under `Correctness > Verifiability > Simplicity` (`[D4]`).
Sources: [2026-12-15 design interview](../interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md), [2026-12-14 primitives interview](../interviews/2026-12-14-primitives-and-hyperrepo-interview.md), [02-values.md](../north-star/02-values.md), [03-semantics.md](../north-star/03-semantics.md), [ADR 0014](../adr/0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](../adr/0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [ADR 0019](../adr/0019-personal-multi-project-multi-node-mesh.md), [ADR 0020](../adr/0020-five-layer-orthogonal-primitives-agent-and-board-v2.md).

## Executive summary (proposed)

Owner decision `[D80]` asked for first-principles ideation before drafting ADR 0021: replace the bespoke singleton `UserAgent` (`crates/epsilon-core/src/user_agent.rs`, (ADR 0014)) with five orthogonal primitives, and pick a persistence architecture strictly under `Correctness > Verifiability > Simplicity` (`[D4]`) and offline multi-master convergence (`[D40]`).

Four read-only specialist reviews (correctness, simplicity, multi-device UX, and adversarial refutation) audited the current core crates (`user_agent.rs`, `session_tree.rs`, `bus.rs`, `swarm.rs`, `discovery.rs`, `agent_loop.rs`, `os_seams.rs`, `reflection.rs`, `scheduler.rs`). The key finding is sharper than any single strawman:

1. **Unmodified Option 1, Option 2, and Option 3 all fail `[D4]` Correctness** under concrete partition, crash, sleep, VM-loss, or untrusted-repo failure traces.
2. **Durability and side-effecting execution are distinct concerns.** Causal sync (`OfflineSwarmSync`) solves lossless state durability (`PR-02`, `[D40]`), but no CRDT can undo duplicate irreversible `bash` side effects (`[D20]`, `PR-03`).
3. **Recommended choice (proposed): Hardened Option 3 (Causal `ScopeSyncLog` Storage + Monotonic Active-Writer Lease + Optional Pinning Affinity).** It reuses one causal sync substrate for Boards, session trees, and durable `memory/MEMORY.md` blobs; turns `--pin <node>` into placement affinity rather than a durability single point of failure; gates autonomous and side-effecting turns with a hard monotonic lease; and allows explicit offline user-initiated branching with calm `BranchSummary` reconciliation.

## Persistence architectures compared

### Option 1: Pinned host plus epoch-fenced lease

Generalizes the existing `UserAgentStore` (`user_agent.rs`, (ADR 0014)): one pinned `home_peer` writes `session.jsonl` at monotonic `epoch >= 1`, shipping signed `UserAgentBackupSnapshot` payloads to peer nodes.

- **Strengths**: Simple mental model; avoids routine multi-writer turn conflicts while connected; minimal state transitions when the pinned server stays healthy.
- **Code-verified defects**:
  - `UserAgentStore::assert_epoch` checks only local `meta.json`. Under network partition, an old home keeps appending turns and executing `bash` without seeing a remote `EpochFenceNotice`; on reconnect, fencing drops un-snapshotted turns (`PR-02` violation).
  - Full-tree `UserAgentBackupSnapshot` omits `memory/MEMORY.md` and loses tail turns between snapshots if the pinned VM dies permanently.
  - `apply_epoch_fence` with `allowed_issuers == None` deadlocks peer recovery if the original home key dies permanently.
  - Blocks offline writes on a `laptop` when pinned to a `dev-server`, conflicting with `[D40]`, or breaks mobile continuity on lid close when pinned to a `laptop`.

### Option 2: Pure causal content-addressed branching session tree

Replicates every `SessionEntry` as an Ed25519-signed `SyncEnvelope` over `OfflineSwarmSync` (`bus.rs`), ordered by `(lamport_ts, author_peer, op_id)` with `op_digests` and `(author_peer, author_seq)` equivocation checks (`PR-08`). Partitioned appends sharing `parent_id` form lossless sibling branches in `SessionTree` (`session_tree.rs`).

- **Strengths**: Zero single point of failure; full `[D40]` offline availability; deterministic byte-identical state convergence (`PR-01`, `PR-02`); effortless peer resurrection up to the last synced op.
- **Code-verified defects**:
  - **Duplicate irreversible side effects (`[D4]` Correctness blocker)**: under partition or concurrent online wake-ups, two nodes both execute `bash` (`[D20]`), send external API calls, or push git commits. Branching JSONL cannot undo side effects.
  - **Silent multi-head amnesia**: `SessionTree::from_jsonl` sets `head_id` to the last line and `project_context` walks a single ancestor chain, hiding losing sibling branches without warning.
  - **Frequent spurious forks**: routine background wake-ups (`Scheduler`, Board mentions) race with mobile replies, exposing DAG complexity in daily chat.

### Option 3 (recommended, hardened): Causal synced tree plus monotonic active-writer lease and optional pinning

Decouples **state durability** (Option 2's incremental causal DAG on `ScopeSyncLog`, a scope-generalized `OfflineSwarmSync`) from **execution authority** (a hard monotonic active-writer lease for autonomous and side-effecting turns, with `--pin <node>` acting strictly as placement affinity).

| Dimension | Option 1 (Pinned + Epoch) | Option 2 (Pure Causal Tree) | Hardened Option 3 (Causal + Lease + Affinity) |
| --- | --- | --- | --- |
| **Offline `laptop` vs. `dev-server`** | Blocked offline or breaks mobile on lid close | Full offline writes, but duplicate scheduled runs | `dev-server` holds autonomous lease; offline `laptop` reads replica and can draft/branch explicitly |
| **Split-brain state** | Drops post-fence turns on heal (`PR-02` loss) | Lossless sibling branches, silent head hiding | Lossless branches; fails closed into explicit reconciliation before autonomous turns resume |
| **Side-effect safety (`[D20]`)** | Breaks on forced partition failover | Unsafe: dual autonomous `bash` execution | Strongest `[D40]` bound: autonomous turns require live monotonic lease + `delivered_op_ids` |
| **Permanent VM loss** | Loses post-snapshot turns + `MEMORY.md`; can deadlock fence | Lossless peer recovery up to last synced op | Lossless peer recovery (session + `MEMORY.md` blobs) via Root-CA fresh-key takeover |
| **Simplicity (`[D4]`)** | Keeps bespoke snapshot and `fence.json` paths | Eliminates leases, but forces constant fork UX | One sync log (`ScopeSyncLog`); retires `UserAgentStore` snapshots and manual backup plumbing |
| **Verifiability (`PR-01`)** | Weak partition-recovery semantics | High CRDT convergence testability | Highest: proves CRDT convergence even under lease violation plus single-runner failover |

**Tie-break (`[D4]`)**: **Correctness** decides over pure simplicity (ruling out Option 1's partition data loss and Option 2's dual side effects); **Verifiability** confirms deterministic simulation coverage via `FakeBusNetwork` and `FakeFs`; **Simplicity** is served by reusing `OfflineSwarmSync` instead of inventing a second distributed protocol or Raft consensus. Note that our simplicity specialist initially preferred pure single-writer epoch leasing on `ScopeSyncLog` (zero branch reconciliation); Hardened Option 3 adopts that exact single-substrate sync design while preserving lossless `[D40]` offline user drafting and crash/partition safety.

## Adversarial failure traces and mandatory fail-closed invariants (proposed)

Our adversarial audit identified six concrete defects across current code and naive persistence designs. Every item below is a mandatory fail-closed invariant (`[D4]`, `PR-08`) before ADR 0021 ships:

1. **Network partition, `MEMORY.md` clobber, and multi-head amnesia**:
   - *Failure trace*: Offline `laptop` and online `dev-server` both append turns, edit `memory/MEMORY.md`, and run `bash`. Bare filesystem edits suffer silent last-writer-wins loss, and `SessionTree::from_jsonl` silently hides the losing branch.
   - *Fail-closed invariant*: Replicate `memory/MEMORY.md` as content-addressed causal ops (`MemoryWrite { scope_id, agent_id, epoch, base_sha256, content_sha256, bytes }`, max op size `"TBD, measure first"`). Never silently overwrite concurrent `MEMORY.md` edits: materialize the peer revision as `memory/MEMORY.conflict-<node>.md` and post a `[D78]` reconciliation Card. Block autonomous turns on any multi-head session tree until an explicit `BranchSummary` or `switch_branch` resolves the divergence.
2. **Stale daemon wake-up after sleep, clock skew, or binary upgrade**:
   - *Failure trace*: `os_seams.rs::SystemClock` reads wall-clock `SystemTime::now()`. A `laptop` starts `bash`, sleeps past lease TTL (`"TBD, measure first"`), and wakes after `dev-server` claimed `epoch + 1`. The OS resumes frozen `bash` before the daemon checks the lease; backward NTP jumps also mask expiry via `saturating_sub`, and post-upgrade drains revive queued turns before anti-entropy syncs.
   - *Fail-closed invariant*: Track leases on a monotonic clock seam with a pre-expiry safety margin (`"TBD, measure first"`) that sends `SIGKILL` to the foreground process group (`killpg`) before another peer can claim `epoch + 1` and on detected sleep gaps. Re-check the fencing token on every commit, and hold queued autonomous turns in `SyncPending` after boot or binary upgrade until peer anti-entropy completes.
3. **Mid-turn crash (torn JSONL and unmatched `FunctionCall`)**:
   - *Failure trace*: `os_seams.rs::{append_line, write_bytes}` calls `flush()` without `sync_data()` or parent-directory `fsync`. Worse, `agent_loop.rs` appends `AssistantTurn` (containing `FunctionCall`s) before `ProcessRunner::run_bash` and appends `ToolResult` after; a crash mid-tool leaves an unmatched `FunctionCall` that makes provider APIs reject subsequent requests with HTTP 400 forever, while `user_agent.rs::apply_epoch_fence` performs three non-atomic file writes.
   - *Fail-closed invariant*: Enforce `sync_data()` plus parent-directory `fsync` on atomic manifest renames binding `(session_head, memory_blob_sha256, lease_epoch)`. Frame JSONL lines so reload quarantines only an incomplete trailing partial line (triggering peer resync) while failing closed on interior corruption (`PR-08`). On reload, deterministically append a synthetic interrupted `ToolResult` for any unmatched `FunctionCall`.
4. **Permanent VM destruction, key-reuse equivocation brick, and cert-purge DAG orphaning**:
   - *Failure trace*: Restoring a dead node from backup while reusing its Ed25519 `bus.key` re-emits a previously seen `author_seq` under a new `op_id`, causing `OfflineSwarmSync::dedup_and_commit_envelope` to reject the node forever as equivocating. Separately, `bus.rs::purge_ops_for_cert` deletes historical ops of a revoked cert, orphaning descendant `SessionTree` `parent_id` pointers.
   - *Fail-closed invariant*: Authorize the Personal Mesh Root CA (`[D67]`) in `allowed_issuers` for break-glass lease takeover; **never reuse a dead node's `PeerId` or `bus.key`** (resurrect under a freshly enrolled key); change cert revocation to tombstone *future* ops rather than deleting historical DAG ancestors.
5. **Hostile cloned repo `.epsilon/skills/*/SKILL.md` shadowing and prompt injection**:
   - *Failure trace*: `discovery.rs::discover_skills` loads `.epsilon/skills` *after* global skills and keys `by_name` by untrusted frontmatter `name:`. A cloned repo declaring `name: chief-of-staff` or `name: self-reflect` hijacks `--skill chief-of-staff`. Moreover, `MAX_FALLBACK_SKILL_DESC_CHARS` caps only fallback text, leaving frontmatter `description:` unbounded in `build_system_prompt()`.
   - *Fail-closed invariant*: Namespace skills (`builtin:`, `global:`, `repo:`) so `repo:` can never shadow `builtin:` or `global:`. Keep `repo:` skills strictly inert data unless allowlisted in local `0600` policy (`[D68]`), bar `repo:` skills from Board wake-up subscriptions and Mesh-scoped agents, and enforce strict `PR-08` frontmatter schema and length caps (`"TBD, measure first"`).
6. **Declarative wake-up recursion bombs**:
   - *Failure trace*: A single boolean (`is_reflector` or `no_recurse`) is bypassed by two skills alternating Board alerts (`A -> B -> A`) or by an agent invoking `epsilon agent spawn --skill ...` inside yolo `bash` (`[D20]`), stripping child flags.
   - *Fail-closed invariant*: Enforce daemon-side, token-bound causal provenance `(root_trigger_id, causation_chain, wake_depth, no_recurse_inherited)` across all RPC and CLI spawns so cycles, depth overflows (`"TBD, measure first"`), and flag stripping fail closed (`PR-08`).

## Complete five-primitive unification blueprint (proposed)

Under `[D73]`, `[D74]`, `[D78]`, and `[D80]`, one minimal set of five orthogonal primitives replaces overlapping special cases while preserving downward-only 5-layer boundaries (ADR 0020) and the strict two-tool core (`bash` and `view_image`, `[D10]`, `PR-03`).

### 1. Unified Scope Tree

Model `Mesh -> Project -> Swarm -> Agent` (and nested sub-`Agent`s) as one recursive `ScopeNode(scope_id, parent_id?, kind, policy, board?, memory_dir?, workspace?)`.

- Any Scope can own a causal `ScopeSyncLog` (Board), a `memory/` directory, and inheritable `ScopePolicy` (`default_model`, local fail-closed `TokenBudget` `[D71]`, skill allowlists, MCP config, `reflection_policy`, child overrides parent).
- A solo session is an `Agent` under a `Project` or `Mesh`; a Chief of Staff is a persistent `Agent` under `Mesh`; a `Swarm` is a `Scope` grouping collaborating `Agent`s under a `Project`. Existing `project`, `swarm`, and `user-agent` CLIs remain thin backwards-compatible aliases (`PR-02`).

### 2. Universal `--skill` boot syntax

Share one boot syntax across top-level agents and nested subagents (`epsilon agent spawn <name> --skill <ns:name>`):

- Loads inert `SKILL.md` blueprints through `discovery.rs`, injects validated instructions into `build_system_prompt`, and keeps strictly `bash` and `view_image` (`[D10]`).
- Enforces `builtin:`/`global:`/`repo:` namespacing, local `0600` trust allowlisting (`PR-08`), and daemon-enforced causal provenance (`no_recurse_inherited`, `wake_depth`, cycle detection) replacing `SessionMeta.is_reflector`.
- Strictly orthogonal to persistence and placement (`[D80]`): `--skill` chooses role behavior; `--persistent` and `--pin <node>` choose durability and placement affinity.

### 3. Workspace as an independent variable

Extend `WorkspaceMode` (`crates/epsilon-proto/src/swarm.rs`, additive `#[serde(default)]` for `PR-02`) to five orthogonal values:

- `none`: no repository checkout; clean read-only or scratch `cwd` for pure CLI-driven coordinators or read-only analysts.
- `isolated`: private `0700` non-git state directory (`<home>/scopes/<scope_id>/workspace/`) holding durable `memory/MEMORY.md` and notes without touching any project repository.
- `inherit | worktree | fork`: existing Layer-2 git and `hyperrepo` `WorkspaceBackend` modes (`PR-09`, (ADR 0020)).

### 4. One unified Board that does everything

Host **Messages**, first-class **`[D78]` Cards and `CardResponse`s**, **Typed System Events** (`MemberStateChanged`, `ScheduleFired`, `StallDetected`, `SessionCompleted`, `AnomalyDetected`), and **Resolve** ops on each Scope's single `ScopeSyncLog`. Agents and skills declare **Board-filter subscriptions** `(scope, kinds, to, tags) -> WakeUpMode | SpawnSkill(provenance)` tracked by durable `delivered_op_ids` cursors.

Ad-hoc mechanisms retired by this unification:
- Split wake-up paths (`SystemNoticeKind::{ScheduleTriggered, SwarmMention, StallCheck}`, parallel `WakeUpDelivery` vs. `SchedulerTrigger`).
- Duplicate stall detection (`SwarmManager::check_stall`, `SwarmStallAlert`, `Scheduler::StallMonitorEntry`) replaced by one clock emitter posting `StallDetected`.
- `Scheduler::notify_message` `cancel_on` hooks replaced by declarative Board-filter cancellation.
- Bespoke post-session reflection hook and volatile `ReflectionSessionTracker` (`[D79]`) replaced by `AnomalyDetected` Board events matched by a `self-reflect` subscription with durable cursor deduplication and causal `no_recurse`.
- Overlapping Board v2 kinds (`DecisionRequest`, `TaskCard`, `ReviewVerdict`, `SystemAlert`) collapsed into `Message` + `Card`/`CardResponse` + `Event` + `Resolve` (retaining serde read shims for `PR-02`).

### 5. Single causal persistence substrate and eliminated legacy code

Generalize `OfflineSwarmSync` (`crates/epsilon-core/src/bus.rs`) from `swarm_id` to `scope_id` (`ScopeSyncLog`, keeping `swarm_id` wire shims) to replicate incremental `SessionAppend`, `MemoryWrite`, and `LeaseGrant` ops alongside Board entries. Large spilled tool logs stay outside the log, referenced by SHA-256 digest and fetched lazily via chunked `BusTransport` transfer (spill threshold `"TBD, measure first"`). Mutable git working trees remain on `WorkspaceBackend` (`PR-09`) and peer git transfer (`epsilon cp`, `git-remote-epsilon`, (ADR 0016)).

Legacy code retired once migrated:
- `crates/epsilon-core/src/user_agent.rs` (`UserAgentStore`, `UserAgentRecord`, `UserAgentPlacement`, `UserAgentBackupSnapshot`, `EpochFenceNotice`, `build_user_agent_system_prompt`, and `<home>/user-agent/*`) replaced by a Mesh-scoped persistent `Agent` booted with `--skill builtin:chief-of-staff --workspace isolated --pin <node>`.
- `AgentKind::{Solo, SwarmMember, UserAgent}` and duplicate tree projections replaced by one `ScopeNode` / `AgentRecord`.

## Multi-device UX and Chief of Staff workflow (proposed)

- **Closing a `laptop` mid-conversation**: When online, thin clients (`epsilon tui`, `epsilon web`, mobile) stream the active lease-holder (`dev-server` affinity) over `epsilon/rpc-proxy/1` and zero-knowledge rendezvous with reconnect replay (`PR-05`, (ADR 0016), (ADR 0019)). Closing the `laptop` drops zero tokens. Active turns never migrate mid-stream; lease handoff occurs strictly at `Idle` or clean cancellation (`PR-10`).
- **Offline continuity and calm fork UI (`[D72]`, `[D77]`)**: Offline on a `laptop`, the client labels `"Running locally (offline draft)"`, keeps autonomous triggers paused, and blocks unleased remote side effects under local `[D68]` policy. If the lease-holder stayed idle while offline, reconnect fast-forwards with zero fork. On a true partition fork, the primary view stays linear with one quiet inline pill (`"Also continued offline on <node> - Compare"`) offering three 1-tap actions: **Summarize and fold in** (appends `EntryKind::BranchSummary`, lossless `PR-02`), **Switch branch**, or **Keep separate** in `/tree`.
- **Compaction-immune `memory/MEMORY.md`**: `SessionTree::project_context()` slices history at the latest `Compaction node`, keeping token cost bounded while plain-Markdown `memory/MEMORY.md` (loaded via `DiscoveryBundle`, budget `"TBD, measure first"`) preserves durable human-editable facts across compactions and restarts, edited through `bash` (`[D10]`) and replicated via hash-checked `MemoryWrite` ops.
- **Chief of Staff plus Project Coordinators**: A Mesh-scoped persistent `Agent` (`--skill builtin:chief-of-staff --workspace isolated --pin dev-server`) inspects cross-project status via CLI (`epsilon status --json`), summarizes concisely (`[D77]`), and delegates via `[D78]` `Handoff` Cards (`--to @coordinator --delegated-by @chief-of-staff`, non-impersonating provenance). Project coordinators wake on matching Board filters while the Chief of Staff sleeps at zero tokens until targeted responses, high-severity `Alert` Cards, or `Resolved` handoffs arrive.

## Deterministic verification plan (`PR-01`, proposed)

Before any implementation slice lands under future ADR 0021, add deterministic `epsilon-sim` property tests over `FakeBusNetwork` (`partition`, `heal`, `shuffle_inbox`, fault injection) and `FakeFs` (torn trailing writes, interior corruption, atomic rename crash points):

1. **Causal convergence under lease violation**: two partitioned peers append entries and `MemoryWrite` ops; verify byte-identical DAG convergence, `MEMORY.conflict-<node>.md` materialization, and fail-closed pause on autonomous turns until explicit branch reconciliation.
2. **Monotonic lease and sleep-gap `killpg`**: simulate clock jump and OS freeze past lease TTL (`"TBD, measure first"`); verify pre-expiry foreground `killpg`, rejected stale commit, and `SyncPending` hold post-restart.
3. **Mid-turn crash repair**: inject crash between `AssistantTurn` (`FunctionCall`) and `ToolResult`, plus torn trailing JSONL bytes; verify quarantine, peer resync, and synthetic crash `ToolResult` preventing HTTP 400 deadlock.
4. **VM destruction and fresh-key resurrection**: destroy pinned node permanently; verify Root-CA break-glass lease bump, fresh `PeerId` continuation without equivocation rejection, and tombstone cert revocation preserving historical `parent_id` chains.
5. **Untrusted repo skill isolation**: clone repo with `name: chief-of-staff`, oversized `description:`, and cyclic wake-up filters; verify `PR-08` rejection, zero shadowing of `builtin:`/`global:`, and causal `wake_depth` enforcement across `bash` subagent spawns.

## Recommendation for owner sign-off (`[D80]`)

Adopt **Hardened Option 3 (Causal `ScopeSyncLog` Storage + Monotonic Active-Writer Lease + Optional Pinning Affinity)** alongside the **5-Primitive Unification** as the basis for ADR 0021, superseding ADR 0014's bespoke `UserAgentStore` while retaining `PR-02` wire compatibility. All operational thresholds (lease TTL, pre-expiry margin, `MEMORY.md` size cap, spill threshold, skill frontmatter cap, and `wake_depth`) remain `"TBD, measure first"`.
