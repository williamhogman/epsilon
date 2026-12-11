# Founding interview, 2026-12-11

This file is the primary source for every owner decision made before the first
line of code. Other docs cite entries here by ID, for example `[D1]`.

Rules for this file:

- Append-only. Never rewrite or delete an answer. If the owner changes their
  mind, add a new entry that names the entry it replaces.
- Record a selected option by its label and description as shown to the owner.
  Quote free-text answers verbatim, typos included.
- Interpretation lives in ADRs and north-star docs, not here. Any `Reading:`
  note is the interviewer's, not the owner's.

Owner: William Rudenmalm. Interviewer: Antigravity.

## Opening brief (verbatim)

> Import the autonomous development setup from /Users/whn/Downloads/autonomous-dev 
>
> the plan here is to build my own harness that will be a very good coding harness essentially but I wanna design in detail but implementation can be autonomous

## Decisions

### D1. Primary consumer and form factor

Question: Who uses epsilon, and what does it replace?

Options shown:
- (Recommended) Personal primary coding harness (CLI/TUI + headless mode) unifying interactive pair-coding and autonomous agent runs. Cost: must own both interactive ergonomics and strict headless automation.
- Headless autonomous execution & orchestration harness (engine + CLI) built primarily for autonomous loops, subagents, and verifiers; interactive TUI is secondary. Cost: less ergonomic for day-to-day interactive coding.
- Library/core runtime first (embeddable harness SDK + thin CLI), prioritizing composable primitives over an opinionated UX. Cost: slower to reach a daily-driver tool.
- Interactive TUI-first coding agent (like Claude Code / OpenCode), adding autonomous batch mode later. Cost: harder to retrofit deterministic isolation and headless orchestration later.

Answer (free-text, verbatim):

> I think I want both but with a lot of autonomous support

Reading (interviewer note, non-owner text): epsilon serves both interactive CLI/TUI coding and headless autonomous execution/orchestration, with strong first-class support for autonomous workflows.

### D2. Build vs. fork and target language

Question: How should epsilon be built?

Options shown:
- (Recommended) From scratch in Rust (workspace crates, Nix flake, cargo nextest, clippy.toml bans). Cost: more boilerplate for LLM SDKs/TUI, but matches the autonomous-dev determinism & confinement gates directly.
- From scratch in TypeScript / Bun (strict types, Nix flake). Cost: weaker compile-time determinism/confinement enforcement (needs custom lints), but fastest LLM/MCP/TUI ecosystem.
- From scratch in Go. Cost: simpler single binary and concurrency, but weaker type system for state/protocol invariants and custom lints needed.
- Hybrid: Rust core runtime + TypeScript/other extension or UI layer. Cost: two toolchains, IPC boundary complexity, heavier verification gates.

Answer (free-text, verbatim):

> From scratch in Rust with some kind of extensibility. use libraries

Reading (interviewer note, non-owner text): Build from scratch in Rust, using existing Rust crates/libraries where appropriate rather than reinventing standard building blocks, with a designed extensibility mechanism.

### D3. Autonomy and design split

Question: How should detailed design vs. autonomous implementation be governed?

Answer: **(Recommended) Owner-led design, autonomous implementation:** you drive north-star docs and architectural ADRs through detailed design interviews; once Decided/Accepted, agents implement, verify, review (1 maker + 1 checker + 1 correctness reviewer + 1 fix round), and land code slices autonomously. Cost: design requires your active sessions, while implementation runs hands-off.

Not chosen:
- Co-designed ADRs with quorum: you lock north-star specs and major boundaries; agents draft and self-accept lower-level ADRs via 3-lens 2/3 quorum. Cost: less direct control over detailed internal design.
- Strict owner gate on all ADRs & protected set, autonomous code slices: every ADR and gate change requires your explicit [D#] approval; agents never self-accept ADRs. Cost: highest design fidelity, but you are on the critical path whenever implementation hits a design gap.
- Standard autonomous-dev model: after founding interview, agents accept ADRs and protected-set changes via 3-lens 2/3 quorum; you handle deadlocks, spend, and rollout. Cost: agents make detailed design choices autonomously.

### D4. Top engineering values and conflict order

Question: What is the tie-break order when values conflict?

Answer: **(Recommended) Correctness > Verifiability > Simplicity (autonomous-dev default).** Nothing ships that agents cannot check mechanically; performance, features, and speed yield to all three. Cost: slows speculative features or UI polish without mechanical checks.

Not chosen:
- Correctness > Simplicity > Verifiability. Prefer fewest moving parts even when mechanical verification is partial; still gate core state. Cost: weaker mechanical guardrails for autonomous implementation.
- Correctness > Performance > Simplicity (with mechanical verifiability as a merge prerequisite). Cost: adds benchmark budgets and profiling gates early.

### D5. Target platforms and provider boundaries

Question: What OS targets, provider scope, and execution boundaries are in scope for Milestone 1?

Options shown:
- (Recommended) macOS (Apple Silicon) + Linux (x86_64/arm64) as first-class targets; provider-agnostic LLM adapter layer starting with Anthropic + OpenAI-compatible + Gemini APIs; local sandboxed tool execution. Cost: must keep OS-specific sandboxing/PTY code cleanly behind traits from day one.
- macOS-first for Milestone 1, Linux later; single LLM provider (Anthropic or OpenAI) first. Cost: fastest M1, but risks leaking macOS/single-provider assumptions into core traits.
- Linux-first (designed for containers/VMs and headless runners) with macOS local CLI support. Cost: requires Linux VM/container testing early on macOS host.

Answer (free-text, verbatim):

> Gemini only for now no worries on anything else

Reading (interviewer note, non-owner text): Milestone 1 targets the Gemini API only; do not build adapters for other LLM providers yet. OS targets and sandbox boundaries remain to be detailed in design (`[Q-OS-SANDBOX]`).

### D6. Verification pillars

Question: Which mechanical verification pillars should be built in from day one? (Multi-select)

Answer: **(Recommended) Deterministic simulation & replay harness** (recorded/scripted LLM + fake clock/FS/process seams + seeded property tests for agent loop, tool dispatch, compaction, and subagent state). Cost: requires strict I/O trait seams from day one.

Not chosen:
- (Recommended) Compile-time determinism & confinement gates (clippy.toml banning ambient time/random/HashMap/raw OS I/O in core crates + check_disallowed_allows.py + cargo nextest). Cost: extra trait plumbing around std::time/fs/process.
- (Recommended) Executable reference model / state-machine oracle + golden transcript/replay tests (verify session log, resumability, permissions, and tool protocols deterministically). Cost: maintaining a small pure reference model alongside runtime state.
- Lean 4 formal proofs (5-step lean/check.sh + AxiomAudit.lean) for core invariants (e.g., permission/sandbox confinement, session DAG/log soundness, orchestrator state machine). Cost: significant Nix + Lean toolchain weight and proof maintenance.
- Real-provider live smoke tests (opt-in manual/budget-capped harness running against real LLM APIs). Cost: requires API credentials and external spend (owner-gated).

### D7. Milestone 1 / local Done

Question: What counts as Milestone 1 / local Done?

Answer: **(Recommended) End-to-end local coding harness:** interactive TUI + headless single-shot/autonomous runner, session persistence/resume, core coding tools (read/edit/write/glob/grep/bash with sandbox boundary), subagent spawning, extensibility hook/plugin seam, and deterministic replay tests passing all enforced fast gates. Cost: substantial M1 scope, split into clean slices.

Not chosen:
- Headless-first engine M1: deterministic core loop, session log/resume, core coding tools, scripted autonomous workflow runner (maker/checker/reviewer loop), and full deterministic replay tests—interactive TUI comes in M2. Cost: cannot use interactively as a daily driver until M2, but gets the autonomous engine battle-tested faster.
- Minimal vertical slice M1: single-agent interactive CLI + headless mode with read/edit/bash tools, one provider, session persistence, and deterministic replay harness; subagents and extensibility come in M2. Cost: faster M1 green, defers core autonomous multi-agent seams to M2.

### D8. External dependencies and read-only research scope

Question: What may agents fetch or inspect autonomously?

Answer: **(Recommended) Autonomous crates.io + public docs/repos (read-only):** agents may fetch Rust crates via Nix/Cargo, read public GitHub repos/specs (e.g. MCP, OpenCode, Claude Code/Codex docs, pi), and inspect any local sibling repos strictly read-only (GIT_OPTIONAL_LOCKS=0); no paid APIs, external writes, or host software installs. Cost: minimal friction while preserving strict host/spend boundaries.

Not chosen:
- Curated crates only + public docs: agents may read public docs/repos, but adding any new Rust dependency requires owner sign-off. Cost: tighter supply-chain control, slower autonomous implementation.
- Offline/local-only after flake lock: agents only inspect local files and pre-pinned Nix inputs; no web fetches or new crates without owner approval. Cost: maximum determinism/isolation, frequent pauses for new dependencies.

### D9. Design inspiration

Owner directive (verbatim):

> Pi should be an inspiration

Reading (interviewer note, non-owner text): Pi (`pi-coding-agent`) is an explicit design reference for simplicity, extensibility, minimal core, session ergonomics, and interactive/headless modes. Detailed design decisions will decide which Pi ideas to adopt vs. adapt for Rust and autonomous execution.

### D10. Narrow core tool set

Owner directive (verbatim):

> also tool set extremly narrow

Reading (interviewer note, non-owner text): Overrides the broader built-in tool list mentioned in `[D7]` ("read/edit/write/glob/grep/bash"). The built-in core tool set must stay extremely narrow (exact set to be locked in detailed design, `[Q-CORE-TOOLS]`, with proposed default `read`, `write`, `edit`, `bash`).

### D11. RPC and SSH support for remote VMs

Owner directive (verbatim):

> need for RPC so I can put in on SSHable VMs SSH support important

Reading (interviewer note, non-owner text): epsilon needs a first-class RPC protocol and SSH transport support so harness instances can run on remote SSH-accessible VMs (and be driven from a local client/TUI or orchestrator). Detailed protocol and transport choices to be designed in `[Q-RPC-SSH]`.

### D12. First-class swarms

Owner directive (verbatim):

> swarms important

Reading (interviewer note, non-owner text): Multi-agent swarms are a first-class capability of epsilon, not an afterthought. Coordination primitives, workspace/VM isolation, and swarm protocol details to be designed in `[Q-SWARM-DESIGN]`.

## Not asked yet

Unasked questions are tracked, each with a proposed default, in
[../open-questions.md](../open-questions.md).
