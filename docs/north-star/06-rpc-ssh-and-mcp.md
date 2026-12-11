# Daemon, RPC, SSH, MCP, and TUI

Status: Draft v1 (2026-12-11). Per-user daemon, SSH bridge workflow, CLI-bridged
MCP pool, and thin `ratatui` TUI are Decided `[D11]`, `[D18]`, `[D26]`, `[D30]`,
`[D31]`, `[D32]`, `[D36]` (ADR 0005, ADR 0006, ADR 0010). Exact JSON-RPC method
names and frame fields are Proposed implementation details.
Scope: per-user daemon lifecycle, RPC framing and reconnect replay, `epsilon ssh`
transport, persistent MCP CLI bridge, and thin `ratatui` client architecture.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[ADR 0005](../adr/0005-per-user-daemon-rpc-and-ssh-transport.md),
[ADR 0006](../adr/0006-skills-and-cli-bridged-mcp-extensibility.md),
[ADR 0010](../adr/0010-thin-ratatui-client-and-swarm-view.md).

## Per-user daemon (ADR 0005)

One `epsilon daemon` process per user per machine listens on
`~/.epsilon/daemon.sock` (mode `0600`) with a lock/PID file beside it `[D36]`.
The daemon owns:
- All active sessions across multiple workspaces/repositories,
- All running background `bash` tasks and `epsilon schedule` timers `[D24]`
  `[D27]`,
- All active swarms, rosters, durable message boards, and `WorkspaceBackend`
  worktree records `[D21]` `[D35]`,
- The persistent MCP server connection pool `[D32]`.

Local CLI commands (`epsilon` TUI, `epsilon run`, `epsilon swarm ...`,
`epsilon mcp ...`) auto-start the local daemon if `~/.epsilon/daemon.sock` is
absent, then connect over the Unix socket.

## RPC protocol and reconnect replay (ADR 0005)

Every client speaks newline-delimited JSON-RPC frames over either a Unix socket
or stdio (`epsilon attach --stdio`).

Proposed RPC families:
- **Session**: `session.create`, `session.list`, `session.open`,
  `session.prompt` (mode: `normal` | `steer` | `follow_up`), `session.cancel`,
  `session.tree`, `session.switch_branch`, `session.compact`,
  `session.set_model`.
- **Events**: `events.subscribe(scope, after_seq)` returning a monotonically
  sequenced stream (`seq: u64`) of turn deltas, thought chunks, live `bash`
  output chunks, task completions, and swarm board posts.
- **Tasks and schedules**: `task.list`, `task.status`, `task.input`,
  `task.kill`, `schedule.create`, `schedule.list`, `schedule.cancel`.
- **Swarms**: `swarm.create`, `swarm.status`, `swarm.add`, `swarm.kill`,
  `swarm.set_model`, `board.post`, `board.tail`.
- **MCP**: `mcp.servers`, `mcp.tools`, `mcp.call`, `mcp.restart`.

Disconnect and replay contract (`PR-05`):
- Each session and swarm maintains a bounded in-memory ring of recent sequenced
  events backed by its durable JSONL log.
- On reconnect, the client sends `after_seq`; the daemon replays missed events
  or sends a full snapshot catch-up if the gap exceeds the in-memory ring,
  never losing committed entries or duplicating rendered turns.

## SSH remote VM transport (ADR 0005)

`epsilon ssh <host> [path]` delegates all authentication, host aliases,
`ProxyJump`, SSH agent forwarding, and `ControlMaster` multiplexing to the
system `ssh` binary and `~/.ssh/config` `[D31]`:

1. Local client spawns `ssh -T <host> epsilon attach --stdio --autostart`.
2. On the VM, `epsilon attach --stdio --autostart` ensures the per-user
   `epsilon daemon` is running (detaching it cleanly so it survives SSH exit),
   then bridges stdin/stdout frames to `~/.epsilon/daemon.sock`.
3. If the SSH subprocess exits unexpectedly (laptop sleep, Wi-Fi drop), the
   local TUI transitions to an explicit `Reconnecting` status banner without
   killing remote work, retries SSH with backoff (`"TBD, measure first"`), and
   resumes via `events.subscribe(after_seq)`.
4. Headless scripts can target a remote VM identically via
   `epsilon --ssh <host> <subcommand>`.

## Persistent MCP CLI bridge (ADR 0006)

MCP servers are configured in `~/.config/epsilon/mcp.json` (user global) and
`<workspace>/.epsilon/mcp.json` or `epsilon.toml` (project-scoped) `[D32]`.
Supported transports:
- **stdio**: daemon spawns and supervises the MCP child process,
- **Streamable HTTP / SSE**: daemon maintains HTTP/SSE sessions to remote or
  local MCP endpoints.

Context and CLI discipline:
- Only configured server names and short one-line descriptions are listed in
  the agent's system prompt; raw MCP tool schemas are never dumped into the
  base prompt `[D32]`.
- Agents inspect and invoke MCP capabilities through `bash`:
  - `epsilon mcp servers`
  - `epsilon mcp tools <server> [filter]`
  - `epsilon mcp call <server> <tool> --json '<args>'` (or JSON on stdin)
- If an MCP server crashes, hangs past its timeout (`"TBD, measure first"`), or
  returns malformed JSON, the daemon marks that server unhealthy, restarts it
  on demand, and returns a structured non-zero error to `bash` without
  affecting the agent's session state (`PR-04`).

## Thin ratatui TUI client (ADR 0010)

The TUI holds only view state derived from RPC snapshots and event streams
`[D30]`:
- **Main transcript**: single-column streaming log (user prompts, collapsible
  Gemini thought blocks, assistant Markdown, collapsible live `bash` blocks
  showing exit status and spilled-log path, `view_image` markers).
- **Composer**: multi-line input supporting immediate `steer` vs. `follow-up`
  submission while busy `[D14]`, plus built-in slash commands (`/tree`,
  `/compact`, `/model`, `/thinking`, `/swarm`, `/sessions`) and discovered
  `.epsilon/prompts/*.md` templates `[D28]`.
- **Status bar**: active model, thinking level, token/cache usage, local or
  `ssh:<host>` indicator, running background tasks, and active swarm badge.
- **Overlays / toggleable views**:
  - `/tree`: interactive branch tree with branch summaries and instant switch.
  - Swarm view: worker roster (`working`/`waiting`/`stopped`/`killed`, model,
    worktree branch), live message board tail, and one-key jump into any
    worker's live transcript or back to coordinator `[D30]`.
  - `/sessions`: switch across any project session or swarm on the daemon
    `[D36]`.
