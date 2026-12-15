# Glossary

Status: Draft v2 (2026-12-15). Canonical vocabulary for `epsilon`. Use these
terms with their exact meanings; do not coin synonyms.

- **Agent loop**: One turn cycle of projecting the active session branch to
  Gemini, streaming text/thoughts/tool calls, executing `bash` or `view_image`,
  and appending entries to the JSONL tree (ADR 0004).
- **CardTriage**: Durable causal `ScopeSyncLog` operation recording user snooze
  and triage state on a Board `Card` with wake-on-activity across surfaces
  `[D83]` `[D85]` (ADR 0021).
- **Compaction node**: An append-only JSONL entry storing a summary checkpoint
  and boundary pointer so raw history stays lossless on disk `[D16]` (ADR 0004).
- **Core tool**: One of the two built-in LLM tools shipped by `epsilon`
  (`bash` and `view_image`) `[D17]` (ADR 0003).
- **Daemon**: The single per-user persistent `epsilon daemon` process listening
  on `~/.epsilon/daemon.sock` that owns sessions, tasks, schedules, swarms, and
  MCP connections `[D18]` `[D36]` (ADR 0005).
- **Deterministic replay**: Re-running a recorded or seeded session through fake
  LLM, clock, filesystem, process, and workspace seams to obtain identical logs
  and final state `[D6]`.
- **Follow-up queue**: Messages submitted while an agent turn is active that
  wait until the current turn finishes cleanly before starting `[D14]` (ADR 0004).
- **Gate**: An executable check registered in `tools/gates.conf` with mode
  `off`, `observe`, or `enforce`.
- **Harness**: The `epsilon` daemon, CLI, `ratatui` TUI, session store, swarm
  coordinator, and Gemini client `[D1]`.
- **Headless mode**: Non-interactive execution of `epsilon` for scripted runs,
  SSH stdio bridging, or autonomous worker loops `[D1]` `[D11]`.
- **InboxProjection**: Single canonical pure Layer-5 read projection in
  `epsilon-core` ranking Open Cards, receiver-validated approvals, snoozes, and
  `delegated_by` provenance identically across CLI, TUI, WebUI, and Mobile
  `[D83]` `[D84]` `[D85]` (ADR 0021).
- **MCP CLI bridge**: Daemon-managed persistent MCP server connections exposed
  to agents on demand via `epsilon mcp` subcommands inside `bash` `[D26]`
  `[D32]` (ADR 0006).
- **Protected verification set**: Files that define or enforce correctness;
  never modified in the same commit as a change they judge.
- **Quorum**: Historical three-reviewer acceptance process from superseded
  ADR 0002, retired in favor of single-reviewer risk-tiered review `[D64]`
  (ADR 0015).
- **ReadOnlyProxyMethod**: Exhaustive protocol enum governing every RPC method
  permitted across `--node` mesh read routing and peer scoping so unscoped
  bypasses fail at compile time `[D84]` `[D85]` (ADR 0021).
- **Remote VM**: An SSH-accessible machine hosting an `epsilon daemon` reached
  via `epsilon ssh <host>` `[D11]` `[D31]` (ADR 0005).
- **RPC transport**: Sequenced newline-delimited JSON-RPC protocol over local
  Unix socket or SSH stdio bridge supporting reconnect replay `[D18]` (ADR 0005).
- **ScopeNode**: Recursive hierarchy node (`Mesh -> Project -> Swarm -> Agent`)
  owning an optional `ScopeSyncLog`, inheritable policy, `memory/` directory,
  and workspace `[D80]` `[D85]` (ADR 0021).
- **ScopeSyncLog**: Scope-generalized causal append-only sync substrate
  replicating `BoardEntry`, `SessionAppend`, content-addressed `MemoryWrite`,
  `CardTriage`, and `LeaseGrant` ops with offline convergence `[D40]` `[D80]`
  `[D85]` (ADR 0021).
- **Seam**: A Rust trait boundary separating pure core logic from real OS,
  clock, filesystem, process, workspace, or Gemini network I/O `[D6]`.
- **Session tree**: Append-only JSONL file where every entry carries `id` and
  `parent_id`, supporting `/tree` branching and lossless history `[D15]` (ADR 0004).
- **Skill**: A declarative `SKILL.md` directory whose metadata is injected into
  the system prompt and whose body is read on demand `[D25]` `[D28]` (ADR 0006).
- **Slice**: A narrowly scoped implementation change assigned to one Maker in an
  isolated git worktree `[D3]`.
- **Steer queue**: Urgent messages injected immediately after the currently
  running tool finishes, skipping remaining unstarted tool calls in that batch
  `[D14]` (ADR 0004).
- **Swarm**: A coordinated roster (`coordinator` plus named workers) sharing a
  durable JSONL message board, `@mention` wake-ups, and isolated worktrees
  `[D12]` `[D21]` (ADR 0007).
- **Yolo mode**: Unsandboxed, non-interactive `bash` execution relying on the
  host or VM boundary for isolation `[D20]` (ADR 0003).
