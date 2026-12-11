# Semantics

Status: Draft v1 (2026-12-11). Core behavioral invariants `PR-01` .. `PR-10`
aligned with owner decisions `[D1]` through `[D36]` and Accepted ADRs 0003
through 0010.
Scope: system behavioral contract and numbered mechanical properties `PR-01` ..
`PR-10`.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[ADR index](../adr/README.md).

## Contract overview

`epsilon` executes coding agent turns, strictly two built-in tools (`bash` and
`view_image`), declarative skills and CLI-bridged MCP pools, per-user daemon
RPC over Unix sockets and SSH, and multi-agent swarms behind deterministic
seams `[D6]` (ADRs 0003 through 0010).

## Core properties

Every behavioral invariant has a stable ID `PR-NN` mapped to a mechanical check
in [08-verification.md](08-verification.md). IDs are never reused.

| ID | Property | Authority |
| --- | --- | --- |
| PR-01 | Deterministic replay: given identical initial state, seed, and scripted provider/seam events, the agent loop, scheduler, and swarm coordinator produce byte-identical JSONL logs and outputs. | Decided `[D6]` |
| PR-02 | Session tree durability and resume: append-only JSONL tree entries and compaction nodes survive crash or daemon restart and reload to the exact active branch state without losing or duplicating turns. | Accepted (ADR 0004) |
| PR-03 | Narrow two-tool contract: the LLM tool registry exposes strictly `bash` and `view_image` in all modes (solo and swarm), runs fresh `bash` via `ProcessRunner` with bounded tail plus full spilled log, and delivers reactive exit wake-ups for background tasks. | Accepted (ADR 0003, ADR 0007) |
| PR-04 | MCP bridge fault isolation: an MCP server crash, timeout, or malformed response surfaces as a structured error from `epsilon mcp` and never corrupts core daemon or session state. | Accepted (ADR 0006) |
| PR-05 | RPC and SSH transport equivalence: driving a session locally over Unix socket or remotely via `epsilon ssh` preserves event ordering, cancellation, and missed-event replay on reconnect without interrupting remote turns. | Accepted (ADR 0005) |
| PR-06 | Swarm isolation and ordered coordination: swarm workers execute in their assigned `WorkspaceBackend` workspace (`inherit`, `worktree`, or `fork`), and shared board posts, `@mention` wake-ups, and schedule triggers are durable and totally ordered. | Accepted (ADR 0007, ADR 0008) |
| PR-07 | Native Gemini protocol fidelity: Gemini SSE streaming, thought blocks, opaque `thoughtSignature` round-tripping, function calls, usage metadata, and error retries map losslessly to internal turn events. | Accepted (ADR 0009) |
| PR-08 | Fail-closed configuration and framing: invalid daemon config, malformed JSON-RPC frames, corrupt JSONL lines on strict load, or invalid verification gate definitions fail explicitly with non-zero status. | Decided `[D4]` |
| PR-09 | Uncommitted-work safety on worker teardown: `epsilon swarm kill` checks `WorkspaceBackend::is_dirty` and refuses to remove a dirty worker worktree unless `--force` is passed. | Accepted (ADR 0008) |
| PR-10 | Mid-turn steering integrity: a `steer` message waits for the currently running tool call, marks remaining unstarted tool calls in that batch as skipped in the JSONL tree, and injects the steering prompt immediately; `follow-up` messages wait for `Idle`. | Accepted (ADR 0004) |

## Failure semantics (proposed)

- Non-zero `bash` exits, missing image paths, and `epsilon mcp` errors return
  structured tool outputs to the model rather than crashing the agent loop.
- SSH disconnects transition the local TUI into an explicit `Reconnecting`
  banner while remote turns, background tasks, and swarms keep running
  uninterrupted on the VM daemon (ADR 0005).
- Explicit cancellation stops in-flight Gemini SSE streams and terminates the
  active foreground `bash` process group cleanly, recording a `Cancelled` entry
  in the session JSONL tree.
