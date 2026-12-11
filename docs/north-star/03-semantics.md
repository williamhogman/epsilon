# Semantics

Status: Draft v0 (2026-12-11). High-level properties are Proposed starting
points for owner-led detailed design `[D3]`; owner-decided constraints cite
`[D#]`.
Scope: core behavioral contract of `epsilon` and numbered properties `PR-01` ..
`PR-08`.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## Contract overview

`epsilon` executes coding agent turns, narrow core tools, extensions, RPC/SSH
sessions, and multi-agent swarms behind deterministic seams `[D1]` `[D6]`
`[D10]` `[D11]` `[D12]`. Detailed wire formats, tool schemas, and state
transitions will be locked in owner-driven design interviews and ADRs `[D3]`.

## Core properties

Every behavioral invariant has a stable ID `PR-NN` mapped to a mechanical check
in [08-verification.md](08-verification.md). IDs are never reused.

| ID | Property | Authority |
| --- | --- | --- |
| PR-01 | Deterministic replay: given identical initial state, seed, and scripted provider/seam events, the agent loop produces byte-identical session logs and outputs. | Decided `[D6]` |
| PR-02 | Session durability and resume: committed session entries survive crash or disconnect and reload to the exact same conversation state without losing or duplicating turns. | Proposed `[D7]` `[Q-SESSION-FORMAT]` |
| PR-03 | Narrow core tool confinement: built-in core tools stay restricted to the Accepted core set and reject out-of-policy filesystem or process operations fail-closed. | Decided `[D10]`, Proposed `[Q-CORE-TOOLS]` `[Q-OS-SANDBOX]` |
| PR-04 | Extension fault isolation: an extension crash, timeout, or protocol error surfaces as a structured error to the agent/user and never corrupts core session state. | Proposed `[D2]` `[Q-EXTENSIBILITY]` |
| PR-05 | RPC and SSH transport equivalence: driving a session locally or over an SSH RPC transport preserves message ordering, cancellation, and error semantics cleanly. | Proposed `[D11]` `[Q-RPC-SSH]` |
| PR-06 | Swarm isolation and coordination: swarm workers operate only in their assigned workspace or remote VM target, and swarm messages/state transitions are durable and ordered. | Proposed `[D12]` `[Q-SWARM-DESIGN]` |
| PR-07 | Provider protocol soundness: Gemini streaming, tool calls, tool results, and error responses map losslessly to internal turn events without silently dropping content or tool outputs. | Proposed `[D5]` `[Q-GEMINI-INTEGRATION]` |
| PR-08 | Fail-closed configuration and gate behavior: invalid harness config, malformed RPC frames, or invalid verification gate definitions fail explicitly with non-zero status. | Decided `[D4]` |

## Failure semantics (proposed)

- Tool execution errors (non-zero exit code, permission denial, missing file,
  invalid edit match) are returned to the model as structured tool errors
  rather than crashing the agent loop.
- Transport disconnects over SSH/RPC transition the client into an explicit
  disconnected/reattachable state without terminating the remote session
  unexpectedly `[Q-RPC-SSH]`.
- Cancellation (Ctrl-C or RPC cancel) stops in-flight model streams and child
  processes cleanly and records an explicit cancelled state in the session log.
