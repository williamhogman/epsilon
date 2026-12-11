# epsilon

`epsilon` is a Rust coding harness built from scratch `[D2]` for both interactive
CLI/TUI pair-coding and autonomous multi-agent execution `[D1]`. It draws design
inspiration from Pi `[D9]`, keeps an extremely narrow built-in tool set with
first-class extensibility `[D2]` `[D10]`, supports RPC over SSH for remote VMs
`[D11]`, treats multi-agent swarms as a core capability `[D12]`, and targets the
Gemini API first `[D5]`.

## Current status

- **Phase**: Founding bootstrap complete; detailed owner-led design phase next `[D3]`.
- **Implementation**: No Rust crates or product code yet.
- **Verification**: `docs` gate is enforced via [tools/check_docs.py](tools/check_docs.py);
  Rust `fmt`, `clippy`, and `test` gates start in `observe` in
  [tools/gates.conf](tools/gates.conf) until the Cargo workspace lands.

## Development model

`epsilon` uses an owner-led design, autonomous implementation model `[D3]`:

- The owner drives detailed architecture and contract design in recorded
  interviews ([docs/interviews/2026-12-11-founding-interview.md](docs/interviews/2026-12-11-founding-interview.md))
  and ADRs ([docs/adr/README.md](docs/adr/README.md)).
- Once a design is Decided or Accepted, agents implement, mechanically verify
  with deterministic simulation and replay `[D6]`, review (1 maker, 1 checker,
  1 correctness reviewer, at most 1 fix round), and land code slices
  autonomously `[D3]`.

## Where to start

- Agent rules: [AGENTS.md](AGENTS.md)
- Documentation map and reading order: [docs/README.md](docs/README.md)
- Vision and Milestone 1 Done: [docs/north-star/01-vision.md](docs/north-star/01-vision.md)
- Open design questions: [docs/open-questions.md](docs/open-questions.md)

## Commands

```bash
python3 tools/check_docs.py .
python3 tools/check_docs.py --selftest
tools/verify fast
```
