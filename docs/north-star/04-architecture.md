# Architecture

Status: Draft v0 (2026-12-11). Proposed high-level skeleton awaiting detailed
owner-led design interviews `[D3]` and architectural ADRs.
Scope: proposed component boundaries, I/O seams, and trust boundaries.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## Architectural shape (proposed)

Following Pi `[D9]` and deterministic simulation `[D6]`, `epsilon` separates
pure core state machines from real-world I/O adapters and separates the
headless runtime from frontends via a first-class RPC boundary `[D11]`:

```text
+-------------------+      +------------------------+
| Interactive TUI   |      | Headless CLI / Swarm   |
| (thin RPC client) |      | Orchestrator / Scripts |
+---------+---------+      +-----------+------------+
          |                            |
          +------------+---------------+
                       | RPC (local stdio/socket or SSH tunnel) [D11]
                       v
         +-------------+--------------+
         |   epsilon Runtime / Core   |
         | - Agent loop state machine |
         | - Session store (log/DAG)  |
         | - Narrow core tools [D10]  |
         | - Swarm coordinator [D12]  |
         | - Extension host [D2]      |
         +----+---------+--------+----+
              |         |        |
        +-----+   +-----+--+   +-+--------+
        |         |        |              |
        v         v        v              v
  ModelClient  Fs/Clock  Process/     Extension
  (Gemini)     Seams     Sandbox      Transport
  [D5]         [D6]      [Q-OS-SANDBOX] [Q-EXTENSIBILITY]
```

## Core seams (proposed)

To satisfy `PR-01` and deterministic simulation `[D6]`, core crates never call
ambient OS APIs directly. All external interaction crosses narrow traits:

- **ModelClient**: streams turns and tool calls from Gemini `[D5]` in
  production, or replays deterministic scripted transcripts in simulation
  `[Q-GEMINI-INTEGRATION]`.
- **Clock and Rng**: deterministic virtual clock and seeded PRNG in simulation;
  system clock/entropy in production.
- **WorkspaceFs and ProcessRunner**: mediates the narrow built-in core tools
  `[D10]` `[Q-CORE-TOOLS]` and enforces sandbox policy `[Q-OS-SANDBOX]`.
- **RpcTransport**: frames typed requests, events, and cancellation across
  local stdio, Unix sockets, or SSH subprocess tunnels `[D11]` `[Q-RPC-SSH]`.
- **ExtensionHost**: loads and communicates with user extensions across an
  isolated boundary `[D2]` `[Q-EXTENSIBILITY]`.
- **SwarmBackend**: spawns and coordinates local worktree workers or remote
  SSH VM workers using the same RPC contract `[D12]` `[Q-SWARM-DESIGN]`.

## Trust boundaries (proposed)

1. **Model and external text boundary**: model output, tool output, files, and
   remote messages are untrusted data, never owner approvals.
2. **Sandbox boundary**: core tool file writes and shell commands obey explicit
   workspace and sandbox rules `[Q-OS-SANDBOX]`.
3. **SSH and remote VM boundary**: remote execution relies on standard SSH
   authentication and runs an isolated `epsilon` RPC process on the target VM
   `[D11]` `[Q-RPC-SSH]`.
4. **Extension boundary**: extensions run with explicit capability declarations
   and fault isolation (`PR-04`) `[Q-EXTENSIBILITY]`.

## Detailed design docs (planned)

Once owner-led design interviews `[D3]` lock each subsystem, domain docs will
be added under `docs/north-star/` (`05-tools-and-extensibility.md`,
`06-rpc-and-ssh.md`, `07-swarms-and-autonomy.md`) alongside their Accepted
ADRs.
