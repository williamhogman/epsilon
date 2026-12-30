# Vision

Status: Draft v3 (2026-12-30). Founding goals and architectural shape are
Decided `[D1]` through `[D36]` (ADRs 0003 through 0010), multi-provider
expansion Decided `[D46]` (ADR 0013), and unified `AgentTree` / `epsilon send`
Decided `[D86]` `[D87]` `[D88]` (ADR 0028).
Scope: what `epsilon` is, who uses it, core goals, non-goals, and Milestone 1
Done.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[post-M1 interview](../interviews/2026-12-12-post-m1-interview.md),
[agent tree unification interview](../interviews/2026-12-26-agent-tree-unification-interview.md),
cited as `[D#]`; [ADR index](../adr/README.md).

## Problem and purpose

`epsilon` is a personal coding harness built from scratch in Rust `[D2]` for
both interactive CLI/TUI coding and heavy autonomous multi-agent execution
`[D1]`. Existing agent CLIs often bundle bloated built-in tool sets, couple
their TUI tightly to local execution, dump raw MCP schemas into context, or
treat multi-agent swarms and remote SSH VMs as afterthoughts.

`epsilon` combines:
- Pi's minimal, high-craft session and steering ergonomics `[D9]` (ADR 0004),
- strictly two built-in LLM tools (`bash` + `view_image`) in always-yolo mode
  `[D10]` `[D17]` `[D20]` (ADR 0003),
- a single per-user persistent daemon bridged cleanly over `epsilon ssh <host>`
  `[D11]` `[D18]` `[D31]` `[D36]` (ADR 0005),
- one unified recursive `AgentNode` / `AgentTree` primitive with `epsilon send`
  path addressing, durable boards, reactive wake-ups, and `hyperrepo` mounted
  worktrees `[D12]` `[D21]` `[D33]` `[D86]` `[D87]` `[D88]` (ADR 0007,
  ADR 0008, ADR 0028),
- declarative skills and a daemon-managed persistent MCP CLI bridge `[D25]`
  `[D26]` `[D32]` (ADR 0006),
- maximum utilization of Gemini's native REST/SSE APIs directly from the host
  VM `[D5]` `[D19]` `[D29]` `[D34]` (ADR 0009),
- deterministic simulation and replay so agents can implement and verify code
  slices autonomously `[D3]` `[D6]`.

## Core goals

- **Interactive and autonomous (`[D1]`)**: thin `ratatui` TUI and headless CLI
  drive the exact same per-user daemon over sequenced JSON-RPC (ADR 0005,
  ADR 0010).
- **Two-tool Unix core (`[D10]`, `[D17]`, `[D20]`)**: strictly `bash` +
  `view_image` in all modes (plus optional `apply_patch` CLI helper), running
  in always-yolo mode (ADR 0003).
- **Zero-bloat extensibility (`[D25]`, `[D26]`, `[D32]`)**: declarative
  `AGENTS.md` / `SKILL.md` / prompt templates plus `epsilon mcp` CLI bridge
  backed by persistent daemon connections (ADR 0006).
- **Remote SSH VMs (`[D11]`, `[D18]`, `[D31]`)**: autonomous runs and swarms
  survive laptop sleep and Wi-Fi drops, with auto-reconnect event replay
  (ADR 0005).
- **Unified recursive `AgentTree` (`[D12]`, `[D21]`, `[D33]`, `[D86]`, `[D87]`,
  `[D88]`)**: every agent (root, project, coordinator, worker, solo) is one
  `AgentNode` addressed via `epsilon send`, `epsilon tree`, `epsilon spawn`,
  `epsilon digest`, and `epsilon wait`, backed by durable boards, `@mention`
  wake-ups, reactive timers, and `hyperrepo` worktrees with stock git fallback
  (ADR 0007, ADR 0008, ADR 0028).
- **Native Gemini first (`[D5]`, `[D29]`, `[D34]`)**: direct VM calls using
  Gemini's full native API surface without lowest-common-denominator shims
  (ADR 0009).

## Non-goals (Milestone 1)

- Multi-provider LLM adapters beyond Gemini (`[D5]`, historical Milestone 1
  scope; subsequently expanded to multi-provider routing including native
  OpenAI Responses API via `[D46]` (ADR 0013)).
- Local OS sandboxing or interactive confirmation prompts (`[D20]`, always yolo
  mode; isolation comes from VMs or owner-chosen environments).
- General plugin/hook runtime or embedded JS/Lua/Wasm VM (`[D25]` `[D26]`).
- Built-in sprawling tool catalog (search, git, read/write/edit tools live in
  `bash` and CLI helpers `[D13]` `[D17]`).
- Formal Lean 4 proof infrastructure (`[D6]`, `lean=off`).

## Milestone 1 (local Done)

Decided `[D7]`, refined by `[D5]` and `[D9]` through `[D36]`: Milestone 1 is
done when `epsilon` passes all enforced fast verification gates and delivers
end-to-end:

1. Per-user `epsilon daemon` (`~/.epsilon/daemon.sock`) with sequenced JSON-RPC
   and `epsilon ssh <host> [path]` auto-start and reconnect replay (ADR 0005).
2. Pi-style append-only JSONL tree sessions with `/tree`, lossless compaction
   nodes, and dual `steer` / `follow-up` queues (ADR 0004).
3. Strictly two built-in LLM tools (`bash` with live streaming, spilled logs,
   and async background wake-ups + `view_image`) plus `apply_patch` CLI helper
   in always-yolo mode (ADR 0003).
4. Declarative `AGENTS.md`, `SKILL.md`, and `.epsilon/prompts/*.md` discovery
   plus daemon-managed persistent `epsilon mcp` CLI pool (ADR 0006).
5. Native direct Gemini REST/SSE client (API key + Vertex AI ADC, thought
   signatures, thinking levels, retries, usage) behind `ModelClient` (ADR 0009).
6. Shared swarm board, `@mention` wake-ups, `epsilon schedule` timers, stall
   monitor, and `WorkspaceBackend` (`hyperrepo` + git fallback) (ADR 0007,
   ADR 0008).
7. Thin `ratatui` TUI client with Pi minimalism and toggleable Swarm view
   (ADR 0010), verified end-to-end by deterministic simulation and replay tests
   `[D6]`.
