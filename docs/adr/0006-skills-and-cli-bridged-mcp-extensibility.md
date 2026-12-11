# ADR 0006: Declarative skills and CLI-bridged MCP extensibility

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D2], [D25], [D26], [D28], [D32]
- Related: [docs/north-star/06-rpc-ssh-and-mcp.md](../north-star/06-rpc-ssh-and-mcp.md), [ADR 0003](0003-narrow-core-tools-and-yolo-execution.md)

## Context

`epsilon` needs practical extensibility in Rust `[D2]` without bloating the
two-tool core (`bash` + `view_image`) `[D10]` `[D17]` or embedding a heavy
plugin runtime. Many harnesses inject dozens of MCP tool JSON schemas into
every turn prompt, wasting context tokens and degrading tool accuracy.

## Decision

Decided `[D25]` `[D26]` `[D28]` `[D32]`: `epsilon` implements no general
plugin/hook ABI or embedded scripting VM. Extensibility consists strictly of
two mechanisms:

1. **Declarative context and skills**: deterministic discovery of `AGENTS.md`
   (project root, ancestor directories, and `~/.config/epsilon/AGENTS.md`),
   `SKILL.md` directories (project and user global; only skill metadata is
   listed in the system prompt, and full instructions are read on demand), and
   Markdown prompt templates (`.epsilon/prompts/*.md` exposed as `/name` slash
   commands).
2. **Daemon-managed persistent MCP CLI bridge**: the daemon maintains
   persistent MCP client connections (stdio and Streamable HTTP/SSE configured
   in `epsilon.toml` or `.epsilon/mcp.json`). Only server names and short
   descriptions appear in context; agents inspect and invoke MCP tools on
   demand via `epsilon mcp servers`, `epsilon mcp tools <server>`, and
   `epsilon mcp call <server> <tool> [json]` inside `bash`.

## Consequences

- The LLM tool schema stays strictly at `bash` + `view_image` regardless of how
  many MCP servers are configured.
- Persistent daemon-side MCP connections avoid cold-start penalties and support
  stateful MCP servers (browsers, databases) while isolating server crashes
  from core session state (`PR-04`).
- No embedded JS/Lua/Wasm runtime or cross-process lifecycle hook choreography
  needs to be designed, secured, or verified.

## Alternatives considered

- Out-of-process JSON-RPC lifecycle hook plugins: richer interception, but
  unnecessary complexity rejected by `[D25]` `[D26]`.
- Embedded QuickJS/Lua or Wasmtime runtime: adds heavy dependencies and FFI
  surfaces without matching the owner's skills-plus-MCP preference.
- Stateless per-call MCP CLI spawning: simpler daemon, but slow cold starts
  and breaks stateful MCP servers.
