# ADR 0007: Shared swarm board, CLI orchestration, and reactive wake-ups

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D1], [D12], [D21], [D22], [D27], [D35]
- Related: [docs/north-star/07-swarms-and-gemini.md](../north-star/07-swarms-and-gemini.md), [ADR 0003](0003-narrow-core-tools-and-yolo-execution.md), [ADR 0008](0008-hyperrepo-worktree-backend.md)

## Context

First-class multi-agent swarms `[D12]` and long-running autonomous loops `[D1]`
must work smoothly without violating the strict two-tool core `[D17]` `[D22]`
or forcing agents into wasteful polling loops.

## Decision

Decided `[D21]` `[D22]` `[D27]` `[D35]`:

1. **Shared durable board and roster**: each swarm is managed by the daemon
   with a persistent JSONL message board and a named roster (`coordinator` plus
   workers with states `working`, `waiting`, `stopped`, `killed`). Coordinators
   and workers can spawn fresh or forked workers (single or sharded `-1..-n`),
   post messages, and wake sleeping peers via `@mention`.
2. **CLI-over-socket interface**: the daemon injects `$EPSILON_SOCK` and
   `$EPSILON_AGENT` into every `bash` invocation so agents run `epsilon swarm`,
   `epsilon board`, `epsilon task`, and `epsilon schedule` subcommands through
   `bash`, keeping LLM tool schemas strictly `bash` + `view_image`.
3. **Reactive wake-ups**: the core daemon owns three reactive wake-up sources
   that transition `waiting` agents back to `working`: background `bash` task
   completions `[D24]`, swarm `@mentions` `[D21]`, and one-shot or cron timers
   created via `epsilon schedule` (including an optional built-in swarm
   stall-monitor timer) `[D27]` `[D35]`.
4. **Higher-level workflows**: multi-stage autonomous pipelines (such as
   maker/checker/reviewer loops) are authored as skills or scripts driving the
   `epsilon` CLI/RPC rather than a bespoke core workflow DSL `[D27]`.

## Consequences

- Sleeping agents consume zero LLM turns until a real event arrives.
- All swarm state transitions, board ordering, and timer deliveries run behind
  virtual clock/transport seams so multi-agent scenarios are deterministically
  replayable (`PR-01`, `PR-06`).
- Agents use standard shell heredocs or files to pass multi-line briefs and
  board posts via `epsilon` CLI without JSON tool-schema bloat.

## Alternatives considered

- Mode-dependent built-in `swarm`/`post` LLM tools: avoids CLI flag formatting,
  but violates the invariant two-tool schema `[D22]`.
- Parent-child subagents without a shared board: simpler routing, but prevents
  peer visibility and direct worker-to-worker handoffs.
- Built-in YAML/DAG workflow engine in the daemon: duplicates what composable
  skills and scripts already express cleanly over CLI/RPC.
