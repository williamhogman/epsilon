# Open questions

Status: Draft v0 (2026-12-11). Tracks undecided design and operational questions
with proposed defaults and unresolved tensions. Owner decisions live in
[2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md)
and are cited as `[D#]`.

## How an entry closes

- **By owner design interview**: a new interview entry records the owner's words
  verbatim (and any resulting ADR cites `[D#]`). Move the entry under
  `## Closed` with the `[D#]` ID and date.
- **By quorum**: for operational or non-architectural questions delegated by
  `[D3]`, an Accepted ADR resolves the question. Move the entry under
  `## Closed` with the ADR number and date.
- Never delete an entry; closed entries preserve how questions resolved.

## Needs the owner

The following architectural design questions are queued for the owner-led
detailed design interviews `[D3]` before product code starts:
`[Q-CORE-TOOLS]`, `[Q-EXTENSIBILITY]`, `[Q-RPC-SSH]`, `[Q-SWARM-DESIGN]`,
`[Q-SESSION-FORMAT]`, `[Q-OS-SANDBOX]`, `[Q-GEMINI-INTEGRATION]`,
`[Q-TUI-DESIGN]`. Production rollout approval is tracked under
`[Q-ROLLOUT-SCOPE]`.

## Open

### [Q-CORE-TOOLS] Exact narrow built-in core tool set

- Context: `[D10]` requires an extremely narrow built-in tool set, inspired by
  Pi `[D9]`, overriding the broader tool list in `[D7]`.
- Proposed default: exactly four built-in tools (`read`, `write`, `edit`,
  `bash`), delegating search/find/git to `bash` and specialized tools to
  extensions.
- Closes by: owner design decision `[D3]` and an Accepted tool-contract ADR.

### [Q-EXTENSIBILITY] Extensibility mechanism in Rust

- Context: `[D2]` requires building in Rust with extensibility, inspired by Pi
  `[D9]`. Rust binaries cannot load arbitrary JS/TS modules directly without a
  chosen extension boundary.
- Proposed default: out-of-process RPC/stdio plugins (plus MCP tool servers and
  declarative skills/prompts) so extensions are language-agnostic, crash-isolated,
  and easy to mock in deterministic replay.
- Closes by: owner design decision `[D3]` and an Accepted extensibility ADR.

### [Q-RPC-SSH] RPC protocol and SSH transport for remote VMs

- Context: `[D11]` requires RPC and first-class SSH support so `epsilon` runs on
  SSH-accessible VMs.
- Proposed default: newline-delimited JSON-RPC 2.0 (or typed JSON frames) over
  stdio, tunneled over `ssh <host> epsilon serve --stdio` (and local Unix socket
  for multi-client attach), keeping client/TUI decoupled from the runtime.
- Closes by: owner design decision `[D3]` and an Accepted RPC/SSH ADR.

### [Q-SWARM-DESIGN] Multi-agent swarm architecture and coordination

- Context: `[D12]` makes swarms a first-class capability, alongside autonomous
  dev loops `[D1]` `[D3]` and remote VMs `[D11]`.
- Proposed default: coordinator + named workers communicating over a durable
  event/message board, each worker running in an isolated git worktree or remote
  SSH VM via the same RPC protocol.
- Closes by: owner design decision `[D3]` and an Accepted swarm ADR.

### [Q-SESSION-FORMAT] Session persistence, tree branching, and compaction

- Context: `[D7]` requires session persistence and resume; `[D9]` cites Pi
  (which uses append-only JSONL tree sessions with branch/fork and compaction).
- Proposed default: append-only JSONL event log with parent entry IDs (DAG/tree
  branching), explicit compaction checkpoints, and deterministic replay from log.
- Closes by: owner design decision `[D3]` and an Accepted session-format ADR.

### [Q-OS-SANDBOX] Target OS scope and local sandbox boundary

- Context: `[D5]` locked Gemini-only for providers, leaving OS support and
  tool sandbox mechanics open; `[D7]` includes a sandbox boundary for tools.
- Proposed default: macOS (Apple Silicon) + Linux (x86_64/arm64) behind a
  `ProcessRunner` / `SandboxPolicy` trait seam, with workspace path confinement
  and explicit approval/policy modes for shell execution.
- Closes by: owner design decision `[D3]` and an Accepted sandbox ADR.

### [Q-GEMINI-INTEGRATION] Gemini API protocol, streaming, and auth details

- Context: `[D5]` specifies Gemini only for now; `[D8]` prohibits spending real
  API credits autonomously without owner approval.
- Proposed default: Gemini REST/SSE streaming API behind a `ModelClient` trait,
  supporting function calling, thinking/reasoning blocks, context caching, and
  recorded fixture replay in tests.
- Closes by: owner design decision `[D3]` and an Accepted provider ADR.

### [Q-TUI-DESIGN] Interactive TUI and client UX model

- Context: `[D1]` and `[D7]` require both an interactive TUI and headless mode,
  inspired by Pi `[D9]` and decoupled over RPC `[D11]`.
- Proposed default: `ratatui`-based thin TUI client speaking the same RPC
  protocol as headless/remote clients, supporting streaming output, inline tool
  diffs, session switching, and swarm status view.
- Closes by: owner design decision `[D3]` and an Accepted TUI ADR.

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

- **T1. Narrow core vs. rich autonomous and swarm capability** (`[D1]`, `[D10]`,
  `[D12]`): keeping the built-in tool set extremely narrow conflicts with rich
  autonomous/swarm orchestration if orchestration is stuffed into built-in agent
  tools. Mitigation: keep the per-agent tool surface minimal and model RPC,
  subagents, and swarms at clean runtime/extension boundaries.
- **T2. Majority quorum vs. single-objection correctness refutation** (ADR 0002):
  2/3 majority avoids deadlock from one stubborn reviewer, but allows a real
  correctness objection to be outvoted. Mitigation: architectural ADRs are
  owner-approved `[D3]`, dissenting verdicts stay linked in every ADR, and
  deterministic simulation gates enforce core invariants mechanically `[D6]`.

## Closed

None yet.
