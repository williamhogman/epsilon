# ADR 0004: Append-only JSONL tree sessions, compaction, and dual steering

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D9], [D14], [D15], [D16]
- Related: [docs/north-star/05-tools-and-sessions.md](../north-star/05-tools-and-sessions.md), [docs/north-star/03-semantics.md](../north-star/03-semantics.md)

## Context

Interactive pair-coding and long-running autonomous runs need durable,
resumable session logs that support exploratory branching, safe recovery from
context limits, and responsive mid-turn redirection without corrupting history.
Pi (`[D9]`) demonstrated that an append-only tree log with lossless compaction
nodes and dual steering queues handles both workflows cleanly.

## Decision

Decided `[D14]` `[D15]` `[D16]`:

1. **Session format**: persist every session as an append-only JSONL file where
   each entry carries a unique `id` and `parent_id`, forming a tree. Users and
   agents can fork from any entry, navigate branches via `/tree`, and record
   optional branch summaries without mutating prior lines.
2. **Compaction**: raw entries remain lossless on disk. Auto-compaction (near
   context limit) or manual `/compact [focus]` appends a `Compaction` node
   containing the summary and boundary pointer; active context projection reads
   from the latest compaction node along the active branch to the current leaf.
3. **Dual turn queues**: support two message queues while an agent turn is
   active: `steer` (injected immediately after the currently running tool call
   finishes, skipping remaining queued tool calls in that turn) and `follow-up`
   (queued until the agent completes its current turn cleanly).

## Consequences

- Session files are human-readable, append-only, crash-resilient (`PR-02`), and
  directly replayable in deterministic simulation (`PR-01`).
- Tree navigation and branch-forking work identically for solo users and swarm
  coordinators spawning forked workers `[D21]`.
- The agent loop state machine must explicitly model mid-turn tool skipping and
  cancellation entries in the JSONL log.

## Alternatives considered

- Linear JSONL log with copy-on-fork files: simpler projection, but fragments
  related exploration across separate files without unified `/tree` navigation.
- SQLite event store: richer query indexing, but less transparent on disk and
  heavier to inspect or diff than plain JSONL.
- Hard-abort-only interruption: simpler loop, but discards in-progress tool
  work instead of steering cleanly mid-turn.
