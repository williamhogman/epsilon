# ADR 0005: Per-user persistent daemon, RPC protocol, and SSH bridge

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D11], [D18], [D31], [D36]
- Related: [docs/north-star/06-rpc-ssh-and-mcp.md](../north-star/06-rpc-ssh-and-mcp.md), [ADR 0010](0010-thin-ratatui-client-and-swarm-view.md)

## Context

`epsilon` must run natively on remote SSHable VMs `[D11]` and support long
autonomous runs and swarms that keep making progress when a laptop sleeps or
Wi-Fi drops. Running separate code paths for local and remote execution would
duplicate state management and violate Simplicity `[D4]`.

## Decision

Decided `[D18]` `[D31]` `[D36]`:

1. **Per-user daemon**: run one persistent `epsilon daemon` per user per
   machine listening on a Unix domain socket (`~/.epsilon/daemon.sock`). It
   manages all workspaces, per-project JSONL sessions
   (`~/.epsilon/sessions/<project>/`), active agent loops, background tasks,
   swarms, schedules, and MCP pools concurrently.
2. **Unified RPC protocol**: every frontend (local TUI, headless CLI, `epsilon`
   subcommands invoked from `bash`, and remote SSH clients) speaks the same
   typed newline-delimited JSON-RPC protocol with sequenced event streams so
   reconnecting clients replay missed events cleanly.
3. **SSH workflow**: `epsilon ssh <host> [path]` uses standard `~/.ssh/config`
   (agent, `ProxyJump`, `ControlMaster`), starts the remote `epsilon daemon` if
   not already running, bridges stdio via `ssh <host> epsilon attach --stdio`,
   and auto-reconnects with event replay after disconnects.

## Consequences

- Local and remote SSH execution share one code path and one protocol (`PR-05`).
- Autonomous sessions and swarms survive SSH drops and laptop sleep cleanly.
- One `epsilon ssh <vm>` connection lets the owner inspect or jump across any
  workspace, session, or swarm on that VM.
- The daemon must cleanly persist and reload session/swarm metadata across
  daemon restarts and multiplex multiple client subscriptions safely.

## Alternatives considered

- Ephemeral `ssh <host> epsilon serve --stdio` per connection: simpler process
  model, but drops in-flight autonomous turns whenever SSH disconnects.
- One daemon per repository: isolates per-repo processes, but requires
  separate SSH attachments to manage multiple projects on one VM.
- Auto-uploading cross-compiled binaries on every `epsilon ssh`: convenient on
  blank VMs, but adds binary-distribution complexity deferred out of M1.
