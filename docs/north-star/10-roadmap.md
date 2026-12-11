# Roadmap

Status: Draft v0 (2026-12-11). Milestones and exit criteria are Proposed based
on `[D1]` through `[D12]` and will be refined during detailed design `[D3]`.
Scope: ordered milestones and checkable exit criteria (no dates or time
estimates).
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [01-vision.md](01-vision.md); [03-semantics.md](03-semantics.md);
[open questions](../open-questions.md).

## Phase A: Detailed owner-led design (current)

Goal: lock every architectural contract in recorded design interviews and
Accepted ADRs before autonomous Rust implementation starts `[D3]`.

Exit criteria:
- Owner design decisions recorded in `docs/interviews/` closing:
  `[Q-CORE-TOOLS]`, `[Q-EXTENSIBILITY]`, `[Q-RPC-SSH]`, `[Q-SWARM-DESIGN]`,
  `[Q-SESSION-FORMAT]`, `[Q-OS-SANDBOX]`, `[Q-GEMINI-INTEGRATION]`, and
  `[Q-TUI-DESIGN]`.
- Domain design docs (`05-tools-and-extensibility.md`, `06-rpc-and-ssh.md`,
  `07-swarms-and-autonomy.md`) and corresponding Accepted ADRs pass
  `python3 tools/check_docs.py .`.

## Phase B: Toolchain and workspace skeleton

Goal: establish the pinned Rust + Nix development shell and deterministic
simulation test harness foundation `[D2]` `[D6]`.

Exit criteria:
- `flake.nix`, `flake.lock`, and Cargo workspace crates compile inside
  `tools/dev`.
- `tools/gates.conf` flips `fmt`, `clippy`, and `test` from `observe` to
  `enforce` via standalone quorum-reviewed commit after false-positive review.
- Core I/O trait seams (`ModelClient`, clock, filesystem, process, RPC
  transport) and deterministic replay harness compile and run under `nextest`.

## Milestone 1: End-to-end local and SSH-capable coding harness

Goal: deliver the full M1 local Done contract `[D7]` refined by `[D5]` `[D9]`
`[D10]` `[D11]` `[D12]` through autonomous code slices `[D3]`.

Exit criteria (all checkable mechanically under `tools/verify fast`):
1. **Core loop and session durability (`PR-01`, `PR-02`)**: deterministic
   agent loop and persistent, resumable session store pass seeded replay and
   crash-recovery tests.
2. **Narrow core tools and sandbox (`PR-03`, `PR-08`)**: built-in core tools
   match the Accepted narrow set `[D10]` and enforce sandbox policy fail-closed.
3. **Gemini integration (`PR-07`)**: Gemini streaming, function calling, and
   error handling pass recorded fixture golden tests `[D5]`.
4. **Extensibility seam (`PR-04`)**: extensions load, register capabilities,
   and survive fault injection without corrupting core state `[D2]`.
5. **RPC and SSH transport (`PR-05`)**: local CLI/TUI and headless clients
   drive local or SSH-tunneled remote VM runtimes over the same RPC protocol
   `[D11]`.
6. **Subagents and swarms (`PR-06`)**: coordinator and isolated workers
   (worktree or SSH VM) execute coordinated tasks and pass seeded swarm
   simulation tests `[D12]`.
7. **Interactive TUI and headless CLI (`[D1]`, `[D7]`)**: both frontends run
   end-to-end against the runtime and pass deterministic harness tests.

## Post-M1 hardening

Exit criteria:
- Lock core seam/protocol crates and simulation harness into the protected
  verification set.
- Decide `[Q-CLIPPY-BANS]` and `[Q-GATE-ENFORCEMENT]` via ADR.
- Assemble the rollout evidence pack for owner review before live paid API
  usage or external release `[Q-ROLLOUT-SCOPE]`.
