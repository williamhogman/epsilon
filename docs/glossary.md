# Glossary

Status: Draft v0 (2026-12-11). Canonical vocabulary for `epsilon`. Use these
terms with their exact meanings; do not coin synonyms.

- **Agent loop**: One turn cycle of sending session state to the LLM provider,
  receiving text and tool calls, executing tools through seams, and appending
  results to the session.
- **Core tool**: One of the minimal built-in tools shipped by `epsilon` itself
  `[D10]`, distinct from extension-supplied tools `[Q-CORE-TOOLS]`.
- **Deterministic replay**: Re-running a recorded or seeded session through fake
  LLM, clock, filesystem, and process seams to obtain identical events and final
  state `[D6]`.
- **Extension**: User- or workspace-supplied plugin or hook that adds tools,
  commands, event handlers, or workflow behaviors without bloating the core
  harness `[D2]` `[Q-EXTENSIBILITY]`.
- **Gate**: An executable check registered in `tools/gates.conf` with mode
  `off`, `observe`, or `enforce`.
- **Harness**: The `epsilon` runtime, protocol, tool executor, session store,
  and UI/headless frontends that drive coding agents `[D1]`.
- **Headless mode**: Non-interactive execution of `epsilon` for scripted runs,
  RPC serving, or autonomous worker loops `[D1]` `[D11]`.
- **Protected verification set**: Files that define or enforce correctness;
  never modified in the same commit as a change they judge.
- **Quorum**: Three independent fresh-context reviewers (`correctness`,
  `verifiability`, `simplicity`) trying to refute a proposal; accepts when at
  least 2 of 3 fail to refute (ADR 0002).
- **Remote VM**: An SSH-accessible machine hosting an `epsilon` RPC server or
  worker process `[D11]`.
- **RPC transport**: Structured message protocol connecting a local client, TUI,
  or orchestrator to a local or SSH-hosted `epsilon` runtime `[D11]`
  `[Q-RPC-SSH]`.
- **Sandbox boundary**: OS or process confinement rules limiting what filesystem
  paths, processes, and network endpoints a tool call may access `[Q-OS-SANDBOX]`.
- **Seam**: A Rust trait boundary separating deterministic core logic from real
  OS, filesystem, clock, network, or provider I/O `[D6]`.
- **Session**: Persistent, resumable record of an agent conversation, tool calls,
  branches or compactions, and metadata `[Q-SESSION-FORMAT]`.
- **Slice**: A narrowly scoped implementation change assigned to one Maker in an
  isolated git worktree `[D3]`.
- **Swarm**: A coordinated group of `epsilon` agents (local or over SSH/RPC)
  sharing tasks, messages, or isolated workspaces `[D12]` `[Q-SWARM-DESIGN]`.
