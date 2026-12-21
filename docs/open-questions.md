# Open questions

Status: Draft v3 (2026-12-15). Tracks undecided operational questions with
proposed defaults, tensions, and closed design questions. Owner decisions live
in [2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md),
[2026-12-11-design-interview.md](interviews/2026-12-11-design-interview.md),
[2026-12-12-post-m1-interview.md](interviews/2026-12-12-post-m1-interview.md),
[2026-12-13-personal-mesh-interview.md](interviews/2026-12-13-personal-mesh-interview.md),
[2026-12-14-primitives-and-hyperrepo-interview.md](interviews/2026-12-14-primitives-and-hyperrepo-interview.md),
and
[2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md](interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md),
cited as `[D#]`.

## How an entry closes

- **By owner design interview**: a new interview entry records the owner's words
  verbatim (and any resulting ADR cites `[D#]`). Move the entry under
  `## Closed` with the `[D#]` ID and date.
- **By operational ADR review**: for operational or non-architectural
  questions delegated by `[D3]` `[D64]`, an Accepted ADR (ADR 0015) resolves
  the question. Move the entry under `## Closed` with the ADR number and date.
- Never delete an entry; closed entries preserve how questions resolved.

## Needs the owner

All Milestone 1 architectural design questions closed in the 2026-12-11 design
interview (ADRs 0003 through 0010), `[Q-COMPUTE-PROVIDER]` closed in `[D60]`
`[D62]`, and operational questions `[Q-GATE-ENFORCEMENT]` and
`[Q-VERDICT-VALIDITY]` closed via Accepted ADRs 0022 and 0023. Production
rollout approval (`[Q-ROLLOUT-SCOPE]`, including the `[D59]` pre-public-release
scrub checklist and remote GitHub branch protection `[D3]`) remains tracked
under `## Open`.

### [Q-H12-SEALED-AUTHZ] Residual `CosBoundaryPolicy::Sealed` authz bypasses after H12 Fix Round 1 (Open)

- Status: **Open** (escalated under ADR 0015 bounded-effort rules after 1
  reviewer fix round; all H12 code is held unpushed and out of integration
  pending owner direction).
- Context: During harness finding H12 (CoS return path, honest `board.post`
  delivery/wake receipts, and `multi-cos-phase1` fail-closed `Sealed` boundary
  hardening), Fix Round 1 resolved 3 of 5 initial reviewer findings (Board
  `#127`), but independent fresh-context ADR 0015 re-review (Board `#145`,
  escalated at `#146`) refuted with 2 concrete residual `MUST-FIX` security
  gaps on non-`OwnerDevice` `DevServer` callers:
  1. `crates/epsilon-daemon/src/mesh_authz.rs` (`AgentGet` and `AgentTree` /
     `redact_user_agent_and_sealed_tree_nodes`): checks `AgentRecord.project`
     directly instead of resolving the session's workspace-inferred project via
     `session_project_for(&session_id)` (unlike `session.list`, `agent.list`,
     `agent.health`, `mesh.node.summary`, and `filter_catch_up_snapshot`).
     Default CLI `session.create` calls store `AgentRecord { project: None }`,
     allowing workspace-inferred solo `Sealed` sessions to leak through
     `agent.tree` and `agent.get` by `agent_id`.
  2. `crates/epsilon-daemon/src/artifact_rpc.rs` (`rpc_artifact_get` by
     `card_id`): checks `is_user_agent_scope` and `caller_allowed_projects`
     when `scope_id` is omitted, but omits `scope_project_for(&card_scope)` ->
     `is_project_sealed`, exposing an existence/kind oracle (`INVALID_PARAMS`
     instead of uniform `NOT_FOUND` on non-artifact `Sealed` cards) and
     permitting reads of content-deduplicated CAS blobs referenced by `Sealed`
     artifact cards when blob provenance does not list the sealed project.
- Proposed options (Proposed, not executed without owner decision):
  - **Option A**: Authorize one targeted follow-up patch closing both residual
    `Sealed` checks (`session_project_for` in `AgentGet`/`AgentTree` and
    `is_project_sealed` in `rpc_artifact_get` by `card_id`) with synthetic
    regression tests and a fresh-context ADR 0015 re-review before integrating
    H12.
  - **Option B**: Keep H12 held out of the current harness integration wave and
    defer H12 `Sealed` authz + CoS return-path integration to a separate
    owner-scoped follow-up slice.
- Closes by: owner decision authorizing Option A or Option B.

## Open

### [Q-OWNER-DECISION-OVERRIDE] Whether operational ADR review may override an owner decision

- Context: a single fresh-context reviewer accepts operational ADRs (ADR 0015,
  superseding ADR 0002), while interviews record owner `[D#]` decisions.
- Proposed default: agent review cannot override an owner `[D#]`. An ADR
  departing from `[D#]` cites it, undergoes review, and stays Proposed until
  the owner answers in a new interview entry.
- Closes by: owner decision if an override is ever proposed.

### [Q-ROLLOUT-SCOPE] Scope of owner-approved production rollout

- Context: production rollout or release is reserved for the owner `[D3]` `[D8]`.
  Per `[D59]`, public release also requires a pre-public-release repo hygiene
  scrub checklist: audit and scrub any private paths, personal emails, or
  company-specific names before publishing, keeping all code, defaults, and
  generic docs 100% generic (using a hosted rendezvous service URL and
  user-configured Nix/GCP template outside the repo).
- Proposed default: covers first real user/live-API deployment and each public
  release (gated on completing the `[D59]` pre-public-release scrub checklist);
  each approval names an exact commit in an interview entry.
- Closes by: owner decision before first rollout.

## Tensions

In 2 places, founding decisions pull against each other and require explicit
engineering trade-offs:

- **T1. Always yolo mode vs. local laptop blast radius** (`[D20]`, `[D4]`):
  running `bash` with zero local sandboxing or confirmation prompts maximizes
  autonomous speed and simplicity, but places full responsibility for
  environment isolation on the VM or host where `epsilon daemon` runs.
  Mitigation: dedicated SSHable VMs (`[D11]`, ADR 0005) and uncommitted-work
  guards on swarm worktree teardown (`[D35]`, ADR 0008).
- **T2. Lean throughput vs. independent correctness review** (`[D64]`, ADR 0015):
  retiring separate Checkers and 3-lens Quorum from superseded ADR 0002 cuts
  routine coordination overhead, trading multi-reviewer redundancy for
  Coordinator merge verification on routine slices and 1 fresh-context
  Correctness Reviewer on high-risk or protected-set slices. Mitigation:
  architectural ADRs remain owner-approved `[D3]`, protected-set edits land
  alone, and deterministic simulation gates enforce core invariants mechanically
  `[D6]`.

## Closed

### [Q-CORE-TOOLS] Exact narrow built-in core tool set

- Closed: 2026-12-11 by Owner `[D13]` `[D17]` `[D24]` (ADR 0003). Strictly two
  built-in LLM tools (`bash` + `view_image`) plus optional `apply_patch` CLI
  helper on `PATH`.

### [Q-EXTENSIBILITY] Extensibility mechanism in Rust

- Closed: 2026-12-11 by Owner `[D25]` `[D26]` `[D28]` `[D32]` (ADR 0006).
  Declarative `SKILL.md`, `AGENTS.md`, and `.epsilon/prompts/*.md` plus
  daemon-managed persistent MCP CLI bridge (`epsilon mcp ...`); no plugin ABI.

### [Q-RPC-SSH] RPC protocol and SSH transport for remote VMs

- Closed: 2026-12-11 by Owner `[D18]` `[D31]` `[D36]` (ADR 0005). Single
  per-user persistent daemon (`~/.epsilon/daemon.sock`) with sequenced JSON-RPC
  and `epsilon ssh <host> [path]` auto-start and reconnect event replay.

### [Q-SWARM-DESIGN] Multi-agent swarm architecture and coordination

- Closed: 2026-12-11 by Owner `[D21]` `[D22]` `[D23]` `[D27]` `[D33]` `[D35]`
  (ADR 0007, ADR 0008). Shared durable board with `@mentions`, CLI-over-socket
  via `$EPSILON_SOCK`/`$EPSILON_AGENT`, reactive timers/stall monitor, and
  `WorkspaceBackend` using `hyperrepo` directly with plain git fallback.

### [Q-SESSION-FORMAT] Session persistence, tree branching, and compaction

- Closed: 2026-12-11 by Owner `[D14]` `[D15]` `[D16]` (ADR 0004). Pi-style
  append-only JSONL tree (`id` + `parent_id`), lossless compaction nodes, and
  dual `steer` / `follow-up` queues.

### [Q-OS-SANDBOX] Target OS scope and local sandbox boundary

- Closed: 2026-12-11 by Owner `[D20]` (ADR 0003). Always yolo mode; no local OS
  sandbox or interactive confirmation prompts (supersedes sandbox clause of
  `[D7]`).

### [Q-GEMINI-INTEGRATION] Gemini API protocol, streaming, and auth details

- Closed: 2026-12-11 by Owner `[D19]` `[D29]` `[D34]` (ADR 0009). Direct VM
  Gemini calls via native REST/SSE client (API key + Vertex AI ADC/OAuth),
  preserving thought signatures and targeting maximum Gemini API utilization.

### [Q-TUI-DESIGN] Interactive TUI and client UX model

- Closed: 2026-12-11 by Owner `[D30]` `[D36]` (ADR 0010). Thin `ratatui` RPC
  client with Pi-style single-column streaming transcript, `/tree` navigator,
  and toggleable Swarm view.

### [Q-CLIPPY-BANS] Compile-time determinism lints in core crates

- Closed: 2026-12-12 by 2/3 Quorum (ADR 0011). Crate-local `clippy.toml` files
  ban `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`,
  and `rand::rng` in `epsilon-proto`, `epsilon-core`, and `epsilon-sim` (later
  extended to `epsilon-crypto` and `epsilon-web-ui`).

### [Q-CONCIERGE-PLACEMENT] Distributed placement and role for the persistent User Agent

- Closed: 2026-12-12 by Owner `[D56]` `[D57]` (superseding initial deferral of
  a naive daemon-local `@epsilon` concierge in `[D47]`). Pinned home server
  (`Pinned(server_id)`) with replicated JSONL session tree, monotonic `epoch`
  fence, and 1-command migration; keeps the narrow `[D10]` 2-tool core (`bash`
  + `view_image`) in isolated `~/.epsilon/user-agent/` prompted to use the
  `epsilon` CLI.

### [Q-COMPUTE-PROVIDER] First real cloud ComputeProvider adapter and remote bootstrap

- Closed: 2026-12-12 by Owner `[D60]` `[D62]` (resolving `[D53]`). Export
  `epsilon` from `flake.nix` (`packages.<system>.default` plus optional NixOS
  module/app) with Nix-first bootstrapping and a GCP `ComputeProvider` adapter
  driven by a user-configured private Nix/GCP template, paired with CLI
  primitives and declarative `SKILL.md` (ADR 0006) for infrequent single-VM
  provisioning. Prioritize hard, fail-closed token and API spend budgets per
  Project/Swarm/Session (`[D8]`, `[D58]`, `[D62]`) ahead of VM autoscaling.

### [Q-GATE-ENFORCEMENT] External enforcement of gates, stamps, and protected set

- Closed: 2026-12-15 by Accepted [ADR 0022](adr/0022-external-ci-gate-enforcement.md)
  (ADR 0015 fresh-context NO REFUTATION on `f005a7d1`) and standalone
  `.github/workflows/ci.yml` (`docs-gate`, `verify-full`, `trailer-check`).
  Enabling GitHub branch protection rules on the remote repository remains
  owner-only `[D3]`.

### [Q-VERDICT-VALIDITY] What makes a reviewer no-refutation verdict valid

- Closed: 2026-12-15 by Accepted [ADR 0023](adr/0023-verdict-validity-and-freshness.md)
  (ADR 0015 fresh-context NO REFUTATION on `f005a7d1`). Mechanically binds
  commit trailer verdicts to `Tree == <commit>^{tree}`, required verification
  tier, and two-tier protected-set isolation, and binds fresh-context
  `NO REFUTATION` verdicts to exact commit/tree SHAs or reviewed path blobs.
