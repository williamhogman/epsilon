# Values

Status: Draft v0 (2026-12-11). Ranked order is Decided `[D4]`. Operational
implications are Proposed until refined by Accepted ADRs.
Scope: engineering values, conflict tie-break order, and epistemic rules.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
cited as `[D#]`; [open questions](../open-questions.md), cited as `[Q-...]`.

## Ranked engineering values

Decided `[D4]`: when engineering trade-offs conflict, resolve them strictly in
this order and name the value that decided in the ADR or change description:

1. **Correctness**: never silently corrupt user workspaces, git state, or
   session logs; enforce sandbox and approval boundaries; fail closed on
   invalid config or protocol errors; never lie about verification results.
2. **Verifiability**: nothing ships that agents cannot check mechanically.
   A design that cannot be tested deterministically through seams `[D6]` is
   rejected even if it looks simpler.
3. **Simplicity**: fewest moving parts, fewest states, and an extremely narrow
   core tool set `[D10]`. Prefer deleting a feature or pushing it into an
   extension `[D2]` `[D9]` over adding a core mode.

Performance, iteration speed, and feature breadth yield to all three `[D4]`.

## Practical tie-breaks (proposed)

- **Correctness vs. Verifiability**: never weaken a correctness invariant or
  sandbox boundary to make a test easier to write.
- **Verifiability vs. Simplicity**: introduce trait seams (clock, filesystem,
  process, network/LLM, SSH transport) even though direct OS calls would be
  fewer lines, because deterministic replay `[D6]` requires them.
- **Simplicity vs. Feature breadth**: keep built-in tools narrow `[D10]` and
  support Gemini only for now `[D5]` rather than building speculative provider
  or tool abstractions.
- **Libraries vs. custom code (`[D2]`)**: prefer well-maintained Rust crates
  for standard plumbing (async runtime, HTTP/SSE, serialization, TUI rendering,
  CLI parsing) while keeping core harness semantics and seams small and owned.

## Epistemic discipline (proposed)

- **No invented numbers**: every limit, timeout, token budget, or retry count
  cites an interview `[D#]` or `docs/research/` measurement, or states
  `"TBD, measure first"`.
- **Run, never read**: verification means running commands on the exact commit.
  Unrun checks are never reported as green.
- **Honest status**: report partial coverage, failing tests, and unenforced
  gates plainly.
