# Open questions

Status: Draft v1 (2026-12-11). Tracks undecided operational questions with
proposed defaults, tensions, and closed design questions. Owner decisions live
in [2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md)
and [2026-12-11-design-interview.md](interviews/2026-12-11-design-interview.md),
cited as `[D#]`.

## How an entry closes

- **By owner design interview**: a new interview entry records the owner's words
  verbatim (and any resulting ADR cites `[D#]`). Move the entry under
  `## Closed` with the `[D#]` ID and date.
- **By quorum**: for operational or non-architectural questions delegated by
  `[D3]`, an Accepted ADR resolves the question. Move the entry under
  `## Closed` with the ADR number and date.
- Never delete an entry; closed entries preserve how questions resolved.

## Needs the owner

None currently. All Milestone 1 architectural design questions closed in the
2026-12-11 design interview (ADRs 0003 through 0010). Production rollout
approval remains tracked under `[Q-ROLLOUT-SCOPE]`.

## Open

### [Q-CLIPPY-BANS] Compile-time determinism lints in core crates

- Context: `[D6]` selected deterministic simulation and replay as the day-one
  verification pillar, without explicitly selecting `clippy.toml` raw-OS bans.
- Proposed default: add minimal `clippy.toml` nondeterminism bans (`HashMap`,
  `SystemTime::now`, `Instant::now`) in pure core crates once trait seams land,
  following light early rules until Milestone 1 seams stabilize.
- Closes by: quorum accepting a lint-policy ADR after M1 seams exist.

### [Q-GATE-ENFORCEMENT] External enforcement of gates, stamps, and protected set

- Context: before CI and branch protection exist, `enforce` binds only agents
  running `tools/verify`.
- Proposed default: `tools/verify` runs locally and a fresh checker re-runs it
  on the exact commit before merge; add external CI once a remote exists.
- Closes by: quorum accepting a gate-enforcement ADR once a remote exists.

### [Q-OWNER-DECISION-OVERRIDE] Whether quorum may override an owner decision

- Context: quorum accepts operational ADRs (ADR 0002), while interviews record
  owner `[D#]` decisions.
- Proposed default: quorum cannot override an owner `[D#]`. An ADR departing
  from `[D#]` cites it, goes through quorum, and stays Proposed until the owner
  answers in a new interview entry.
- Closes by: owner decision if an override is ever proposed.

### [Q-VERDICT-VALIDITY] What makes a quorum no-refutation verdict valid

- Context: ADR 0002 requires each `NO REFUTATION` verdict to list concrete
  checks tried.
- Proposed default: the checker verifies each verdict names the commit or
  SHA-256 reviewed and lists specific failure modes attempted; a rubber-stamp
  verdict is void and rerun.
- Closes by: quorum accepting a verdict-validity ADR.

### [Q-ROLLOUT-SCOPE] Scope of owner-approved production rollout

- Context: production rollout or release is reserved for the owner `[D3]` `[D8]`.
- Proposed default: covers first real user/live-API deployment and each public
  release; each approval names an exact commit in an interview entry.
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
- **T2. Majority quorum vs. single-objection correctness refutation** (ADR 0002):
  2/3 majority avoids deadlock from one stubborn reviewer, but allows a real
  correctness objection to be outvoted. Mitigation: architectural ADRs are
  owner-approved `[D3]`, dissenting verdicts stay linked in every ADR, and
  deterministic simulation gates enforce core invariants mechanically `[D6]`.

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
  and toggleable Swarm roster/board/worker view.
