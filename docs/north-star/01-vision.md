# Vision

Status: Draft v0 (2026-12-11). Decided items cite `[D#]`; remaining items are
Proposed awaiting owner-led detailed design `[D3]`.
Scope: what `epsilon` is, who uses it, design principles, non-goals, and
Milestone 1 Done.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## Problem and purpose

`epsilon` is a personal coding harness built from scratch in Rust `[D2]` for
both interactive CLI/TUI coding and heavy autonomous agent execution `[D1]`.
Existing agent CLIs often bundle bloated built-in tool sets, couple their TUI
tightly to local execution, or treat multi-agent swarms and remote VM execution
as afterthoughts.

`epsilon` aims to combine:
- Pi's minimal, extensible core philosophy `[D9]` `[D10]`,
- a clean RPC and SSH transport so harnesses run natively on remote SSHable VMs
  `[D11]`,
- first-class multi-agent swarms and autonomous loops `[D1]` `[D12]`,
- deterministic simulation and replay so agents can implement and verify the
  harness autonomously `[D3]` `[D6]`.

## Core goals

- **Interactive and autonomous (`[D1]`)**: support both interactive TUI
  sessions and headless scripted/autonomous runs over the same core runtime.
- **Rust from scratch using good libraries (`[D2]`)**: build cleanly in Rust,
  reusing mature crates where appropriate rather than reinventing primitives.
- **Pi-inspired narrow core with extensibility (`[D2]`, `[D9]`, `[D10]`)**:
  keep the built-in tool set extremely narrow `[Q-CORE-TOOLS]` and push
  domain-specific capabilities into a well-defined extension boundary
  `[Q-EXTENSIBILITY]`.
- **RPC and SSH for remote VMs (`[D11]`)**: decouple the runtime from the
  frontend via RPC so `epsilon` runs on SSH-accessible VMs `[Q-RPC-SSH]`.
- **First-class swarms (`[D12]`)**: coordinate multiple isolated worker agents
  (local or remote) with durable state and clear ownership `[Q-SWARM-DESIGN]`.
- **Gemini first (`[D5]`)**: target the Gemini API cleanly before adding other
  LLM providers `[Q-GEMINI-INTEGRATION]`.

## Non-goals (Milestone 1)

- Multi-provider adapters beyond Gemini `[D5]`.
- A sprawling catalog of built-in tools (search, git, task trackers, browser
  automation belong outside the narrow core `[D10]`).
- Cloud-hosted multi-tenant SaaS control planes; remote execution runs over
  owner-controlled SSHable VMs `[D11]`.
- Formal Lean 4 proof infrastructure in Milestone 1 (`[D6]`, `lean=off`).

## Milestone 1 (local Done)

Decided `[D7]`, refined by `[D5]` `[D9]` `[D10]` `[D11]` `[D12]`: Milestone 1
is done when `epsilon` passes all enforced fast verification gates and delivers
end-to-end:

1. Interactive TUI and headless/RPC execution modes over a shared core runtime
   `[D1]` `[D11]`.
2. Persistent, resumable sessions `[D7]` `[Q-SESSION-FORMAT]`.
3. The extremely narrow built-in core tool set behind a sandbox boundary
   `[D7]` `[D10]` `[Q-CORE-TOOLS]` `[Q-OS-SANDBOX]`.
4. Gemini API integration behind a mockable provider seam `[D5]`
   `[Q-GEMINI-INTEGRATION]`.
5. Subagent and swarm orchestration primitives `[D7]` `[D12]`
   `[Q-SWARM-DESIGN]`.
6. The extensibility hook/plugin seam `[D2]` `[D7]` `[Q-EXTENSIBILITY]`.
7. Deterministic simulation and replay tests covering the agent loop, tool
   dispatch, compaction, RPC/SSH protocol, and swarm state `[D6]`.
