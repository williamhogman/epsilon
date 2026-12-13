# epsilon

`epsilon` is a Rust coding harness built from scratch `[D2]` for both
interactive CLI/TUI coding and heavy autonomous multi-agent execution `[D1]`.
Inspired by Pi `[D9]`, it exposes strictly two LLM tools (`bash` and
`view_image`) `[D17]`, runs always in yolo mode `[D20]`, persists Pi-style
append-only JSONL tree sessions with lossless compaction and dual steering
`[D14]` `[D15]` `[D16]`, uses a single per-user persistent daemon bridged over
`epsilon ssh <host>` `[D18]` `[D31]` `[D36]`, supports first-class swarms with
`hyperrepo` mounted worktrees `[D21]` `[D33]`, extends via declarative skills
and a CLI-bridged MCP pool `[D25]` `[D32]`, and makes maximum use of Gemini's
native REST/SSE APIs directly from the VM `[D19]` `[D29]` `[D34]`.

## Current status

- **Phase**: Milestone 1 implemented across all 9 workspace crates (ADRs 0001
  through 0010 Accepted).
- **Implementation**: `epsilon-proto`, `epsilon-core`, `epsilon-gemini`,
  `epsilon-mcp`, `epsilon-workspace`, `epsilon-daemon`, `epsilon-tui`,
  `epsilon-cli` (binary `epsilon`), and `epsilon-sim` all build and pass tests.
- **Verification**: `docs`, `fmt`, `clippy`, and `test` gates are all in
  `enforce` mode in [tools/gates.conf](tools/gates.conf) (`lean=off` `[D6]`).

## Development model

`epsilon` uses owner-led design and autonomous implementation `[D3]` `[D64]`
(ADR 0015): the owner drives architectural ADRs in recorded interviews, and
autonomous makers (with a fresh-context correctness reviewer on high-risk or
protected-set slices) implement and land verified code slices using
deterministic simulation and replay `[D6]`.

## Where to start

- Agent rules: [AGENTS.md](AGENTS.md)
- Documentation map: [docs/README.md](docs/README.md)
- Architecture and seams: [docs/north-star/04-architecture.md](docs/north-star/04-architecture.md)
- Accepted ADRs: [docs/adr/README.md](docs/adr/README.md)
- Roadmap: [docs/north-star/10-roadmap.md](docs/north-star/10-roadmap.md)

## Commands

```bash
python3 tools/check_docs.py .
python3 tools/check_docs.py --selftest
tools/verify fast
```
