# ADR 0010: Thin ratatui TUI client with Pi minimalism and Swarm view

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D1], [D9], [D30], [D36]
- Related: [docs/north-star/06-rpc-ssh-and-mcp.md](../north-star/06-rpc-ssh-and-mcp.md), [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md)

## Context

`epsilon` serves both daily interactive pair-coding and heavy multi-agent
autonomous swarms `[D1]` `[D12]` over local sockets and remote SSH VMs `[D11]`.
The TUI must stay uncluttered during solo work (inspired by Pi `[D9]`) while
giving first-class visibility and control over active swarms and sessions on
the connected daemon `[D30]` `[D36]`.

## Decision

Decided `[D30]` `[D36]`: build the interactive frontend as a thin `ratatui` RPC
client that holds no authoritative session state of its own:

1. **Solo view**: clean single-column streaming transcript (assistant text,
   collapsible thought summaries, collapsible live `bash` output blocks, image
   attachments) above a minimal input composer supporting `steer` vs.
   `follow-up` submission `[D14]` and slash commands (`/tree`, `/compact`,
   `/model`, `/thinking`, `/swarm`, plus `.epsilon/prompts/*.md` templates).
2. **Minimal status bar**: displays active model, thinking level, context/token
   usage, local vs. SSH host target, background task count, and swarm badge.
3. **Tree and Swarm views**: inline `/tree` navigator for branching sessions
   `[D15]`, plus a toggleable Swarm view showing the worker roster and states,
   live durable message board, and one-key jump into any worker's live
   transcript or session switcher across workspaces on the daemon.

## Consequences

- Detaching, crashing, or reconnecting the TUI never interrupts an active agent
  turn or swarm on the daemon.
- TUI state transitions can be tested deterministically by driving the client
  view model against recorded RPC event streams (`PR-01`, `PR-05`).
- No custom TUI plugin/widget ABI is required `[D25]` `[D26]`.

## Alternatives considered

- Always-visible multi-pane IDE layout: crowds narrow terminals during solo
  coding.
- Scrollback-native custom terminal renderer without alternate screen: preserves
  native terminal scrollback, but makes interactive `/tree` overlays and
  toggleable Swarm board drawers significantly harder to build reliably in Rust.
