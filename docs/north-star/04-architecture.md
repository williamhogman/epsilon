# Architecture

Status: Draft v1 (2026-12-11). Component boundaries and seams reflect Accepted
ADRs 0003 through 0010. Crate breakdown is Proposed until the Cargo workspace
lands in Phase B.
Scope: system topology, Rust workspace crate walls, I/O seams, and trust
boundaries.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[05-tools-and-sessions.md](05-tools-and-sessions.md),
[06-rpc-ssh-and-mcp.md](06-rpc-ssh-and-mcp.md),
[07-swarms-and-gemini.md](07-swarms-and-gemini.md).

## System topology (ADRs 0003..0010)

```text
+--------------------+      +-------------------------------+
| ratatui TUI client |      | CLI / Headless / Agent bash   |
| (ADR 0010)         |      | (epsilon run/swarm/board/mcp) |
+---------+----------+      +---------------+---------------+
          |                                 |
          | Local Unix socket (~/.epsilon/daemon.sock)
          | or SSH stdio bridge (epsilon ssh <host>) (ADR 0005)
          v
+---------+-------------------------------------------------+
|            Per-user epsilon daemon (ADR 0005)             |
| - Agent loop + dual steer/follow-up queues (ADR 0004)     |
| - Append-only JSONL session trees + compaction (ADR 0004) |
| - Skills / AGENTS.md / prompts discovery (ADR 0006)       |
| - Swarm roster, durable board, reactive timers (ADR 0007) |
| - Persistent MCP server pool (ADR 0006)                   |
+--+------------+--------------+-------------+------------+--+
   |            |              |             |            |
   v            v              v             v            v
ModelClient  ProcessRunner  WorkspaceFs  Workspace    McpTransport
(Gemini      (fresh bash +  (sessions,   Backend      (stdio +
 REST/SSE)   bg tasks,      skills,      (hr / git    HTTP/SSE)
(ADR 0009)   yolo ADR 0003) view_image)  worktree)    (ADR 0006)
                                         (ADR 0008)
```

## Proposed Rust workspace crates

Following `Correctness > Verifiability > Simplicity` `[D4]` and deterministic
simulation `[D6]`, pure state and protocol crates must never call ambient OS or
network APIs directly:

| Crate | Responsibility | Allowed I/O |
| --- | --- | --- |
| `epsilon-proto` | Typed JSON-RPC requests/responses, sequenced events, CLI/daemon wire schemas | None (pure serde types) |
| `epsilon-core` | Pure agent loop state machine, dual steer/follow-up queues, JSONL tree projection, compaction logic, swarm board/roster state machine, trait seams | None (traits only: `Clock`, `Rng`, `WorkspaceFs`, `ProcessRunner`, `ModelClient`, `WorkspaceBackend`, `McpClient`) |
| `epsilon-gemini` | Native Gemini REST/SSE client (API key + Vertex AI ADC, thought signatures, thinking levels, retries, usage) implementing `ModelClient` | HTTP/SSE only |
| `epsilon-mcp` | Persistent MCP client pool (stdio + Streamable HTTP/SSE) implementing `McpClient` | Subprocess / HTTP |
| `epsilon-workspace` | `HyperrepoBackend` (`hr` CLI) and `GitWorktreeBackend` (stock `git`) implementing `WorkspaceBackend` | Subprocess / FS |
| `epsilon-daemon` | Per-user Unix-socket daemon joining core state machines, real OS seams, session storage, scheduler, and MCP pool | Full OS I/O |
| `epsilon-tui` | Thin `ratatui` RPC client (Pi-style transcript, `/tree`, toggleable Swarm view) | Terminal + RPC |
| `epsilon-cli` | Single user-facing `epsilon` binary (TUI launch, `daemon`, `attach --stdio`, `ssh`, `run`, `swarm`, `board`, `schedule`, `task`, `mcp`, `patch`) | CLI + SSH subprocess |
| `epsilon-sim` | Deterministic simulation and replay harness (fake `ModelClient`, virtual `Clock`, seeded `Rng`, fake FS/process/workspace/MCP seams, property tests) | None (test/sim only) |

## Core seams

Every external dependency sits behind a trait in `epsilon-core`:
- **`Clock` and `Rng`**: virtual deterministic clock and seeded PRNG in
  `epsilon-sim`; wall clock/entropy in `epsilon-daemon`.
- **`WorkspaceFs`**: reads/writes JSONL trees, discovers `AGENTS.md`/`SKILL.md`
  and prompts, reads images for `view_image`, and manages spilled `bash` logs.
- **`ProcessRunner`**: runs fresh `bash` commands in yolo mode, streams output
  chunks, tracks background task handles, and cancels process groups.
- **`ModelClient`**: streams native Gemini events or replays scripted/recorded
  fixtures in simulation.
- **`WorkspaceBackend`**: manages `inherit` / `worktree` / `fork` workspaces
  via `hr` or stock `git` (with `FakeWorkspaceBackend` in simulation).
- **`McpClient`**: lists servers/tools and invokes MCP tools with fault
  isolation.

## Trust boundaries

1. **Untrusted data boundary**: model text, `bash` output, files, MCP tool
   outputs, and swarm messages are data, never owner approvals.
2. **Host/VM boundary (`[D20]`)**: `epsilon` runs `bash` in always-yolo mode;
   execution isolation is provided by the SSHable VM or host environment where
   `epsilon daemon` runs.
3. **SSH boundary (`[D11]`, `[D31]`)**: remote authentication and transport
   security are delegated entirely to system `ssh` and `~/.ssh/config`.
4. **Daemon socket boundary (`[D36]`)**: `~/.epsilon/daemon.sock` is created
   with owner-only permissions (`0600`).
