# ADR 0003: Two-tool bash-first core and yolo execution

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D10], [D13], [D17], [D20], [D24]
- Related: [docs/north-star/05-tools-and-sessions.md](../north-star/05-tools-and-sessions.md), [ADR 0006](0006-skills-and-cli-bridged-mcp-extensibility.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md)

## Context

Most coding harnesses ship sprawling catalogs of overlapping built-in tools
(grep, glob, read, write, edit, git, todo) plus complex local sandboxing and
confirmation dialogs. The owner directed `epsilon` to keep its built-in tool
set extremely narrow `[D10]`, route almost everything through `bash` with a
dedicated image tool `[D13]` `[D17]`, and run always in yolo mode `[D20]`
because dedicated VMs or owner-chosen environments provide isolation.

## Decision

Decided `[D17]` `[D20]` `[D24]`: `epsilon` exposes strictly two built-in LLM
tools in all modes:

1. `bash`: executes a fresh non-interactive shell command starting in the
   session working directory, streams output live over RPC, returns a bounded
   tail to the model while spilling full output to a temporary log file, and
   supports async background tasks that notify and wake the agent on
   completion without polling.
2. `view_image`: loads an image path into multimodal model input.

An optional small CLI helper (such as `apply_patch`) may be provided on `PATH`
for clean multi-line edits from `bash`. Execution always runs in yolo mode
without local OS sandboxing or interactive approval prompts `[D20]`,
superseding the sandbox clause of `[D7]`.

## Consequences

- System prompt and tool schema overhead stay minimal across solo and swarm
  sessions.
- All file reading, searching, patching, git operations, MCP calls, and swarm
  coordination compose uniformly through standard Unix tooling and the
  `epsilon` CLI.
- All shell and process execution still crosses a `ProcessRunner` trait seam so
  deterministic simulation and replay (`PR-01`) remain complete `[D6]`.
- Users running on local laptops accept full shell execution privileges, or
  run `epsilon` inside an SSHable VM `[D11]`.

## Alternatives considered

- Pi's 4 built-in tools (`read`, `write`, `edit`, `bash`): cleaner built-in
  edit diffs, but wider tool schema surface than needed `[D13]` `[D17]`.
- Persistent stateful shell per agent: keeps `cd`/env across calls, but makes
  cancellation, exit-code framing, and deterministic replay much harder.
- OS-level local sandboxing (Seatbelt/Landlock) and approval prompts: adds
  platform-specific failure modes and autonomous friction rejected by `[D20]`.
