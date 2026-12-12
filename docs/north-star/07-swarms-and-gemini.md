# Swarms, worktrees, and Gemini engine

Status: Draft v1 (2026-12-12). Shared swarm board, CLI-over-socket control,
reactive wake-ups, direct `hyperrepo` backend with git fallback, native
direct Gemini client, default Gemini model, and local gcloud Vertex AI auth
are Decided `[D5]`, `[D12]`, `[D19]`, `[D21]`, `[D22]`, `[D23]`, `[D27]`,
`[D29]`, `[D33]`, `[D34]`, `[D35]`, `[D37]`, `[D38]` (ADR 0007, ADR 0008,
ADR 0009). Concrete CLI flags and request struct layouts are Proposed.
Scope: multi-agent swarm model, reactive wake-ups, `WorkspaceBackend` contract,
and native Gemini REST/SSE provider design.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[hyperrepo digest](../research/2026-12-11-hyperrepo-worktrees.md),
[ADR 0007](../adr/0007-swarm-board-cli-and-reactive-wakeups.md),
[ADR 0008](../adr/0008-hyperrepo-worktree-backend.md),
[ADR 0009](../adr/0009-native-gemini-full-api-client.md).

## Swarm state model (ADR 0007)

Each swarm has a unique ID, title, base repository path, durable JSONL message
board (`~/.epsilon/swarms/<swarm-id>/board.jsonl`), and persistent roster
metadata (`roster.json`):

- **Members**: one `coordinator` plus zero or more named workers (lowercase
  slugs; sharded spawns create `<name>-1` .. `<name>-<n>` `[D35]`). Workers may
  spawn helper workers and kill only helpers they added; the coordinator may
  manage any worker.
- **Lifecycle states**:
  - `working`: actively streaming a Gemini turn or executing a foreground tool.
  - `waiting`: asleep on the board consuming zero LLM calls until woken.
  - `stopped`: persisted on disk (for example after a daemon restart); an
    `@mention` revives it cleanly from its JSONL session log.
  - `killed`: permanently terminated; its isolated worktree is cleaned up.
- **Spawning modes**:
  - Fresh worker: starts a new session with the posted brief as its assignment.
  - Forked worker (`--fork <member>`): forks a branch of an existing member's
    JSONL session tree `[D15]` `[D21]` so the new worker inherits prior context.

## Durable message board and wake-ups (ADR 0007)

Agents interact with the swarm exclusively via `epsilon` CLI subcommands inside
`bash` using `$EPSILON_SOCK` and `$EPSILON_AGENT` `[D22]`:
- `epsilon swarm status`
- `epsilon swarm add <name> [--workspace inherit|worktree|fork] [--fork <member>] [--model <id>] [--shard <n>] --brief-file -`
- `epsilon swarm model <name> <model>`
- `epsilon swarm kill <name> [--force]`
- `epsilon board post [--to @name] --file -` (public post on shared board)
- `epsilon board tail [--since <seq>]`

Wake-up rules:
1. Posting `@<name>` (or `@all`) appends one durable board entry with a global
   sequence number and enqueues a `SystemNotice` wake-up for each addressed
   member.
2. If an addressed member is `waiting` or `stopped`, the daemon transitions it
   to `working` and delivers all unread board entries since its last cursor.
3. If an addressed member is already `working`, the message queues cleanly as a
   `follow-up` (or `steer` if explicitly flagged urgent).

## Reactive schedules and stall monitoring (ADR 0007)

The daemon owns a durable scheduler behind the `Clock` seam `[D27]`:
- `epsilon schedule once <duration> --prompt '...' [--cancel-on any|<sender>]`
- `epsilon schedule cron '<expr>' --prompt '...' [--max-runs <n>]`
- `epsilon schedule list` / `epsilon schedule cancel <id>`

Optional swarm stall monitor `[D35]`: when enabled on a swarm, if all members
remain `waiting` for a configured interval (`"TBD, measure first"`) while open
work exists, the daemon injects one stall-check wake-up to `coordinator`.

## Workspace backend seam and hyperrepo integration (ADR 0008)

Workers select a workspace mode:
- `inherit`: shares the parent's working directory (for readers, verifiers, and
  checkers).
- `worktree`: isolated working tree and branch for concurrent authors.
- `fork`: isolated copy/fork of an existing worker's dirty upper state (when
  supported by backend).

`WorkspaceBackend` trait operations: `detect`, `create`, `fork`, `is_dirty`,
`remove`, and `salvage`:
1. **`HyperrepoBackend` (`[D33]`)**: auto-selected when `hr` is on `PATH` and
   the repository is managed by `hyperrepo`. Delegates directly to `hr create`,
   `hr fork`, `hr status`, and `hr remove` without duplicating kernel FUSE or
   overlayfs code inside `epsilon`.
2. **`GitWorktreeBackend`**: portable fallback running stock
   `git worktree add` and `git worktree remove` on macOS and non-hyperrepo VMs.
3. **Uncommitted-work guard (`[D35]`)**: `epsilon swarm kill <name>` calls
   `is_dirty` before removing a worker's worktree. If uncommitted files or
   unmerged commits exist, removal fails closed unless `--force` is passed.

## Native Gemini engine (ADR 0009)

The daemon calls Gemini APIs directly from its host machine `[D19]` behind the
`ModelClient` trait `[D6]`:

- **Default model (`[D37]`)**: new sessions default to `gemini-4-neon` with
  default thinking level `high`. The `EPSILON_MODEL` environment variable
  (proposed) overrides the daemon default model, while explicit `--model`
  flags take highest precedence.
- **Auth (`[D34]`, `[D38]`)**: supports Gemini Developer API
  (`GEMINI_API_KEY` or `GOOGLE_API_KEY`) and Vertex AI with automatic local
  gcloud workspace discovery (native OAuth2 token refresh from ADC
  `authorized_user` credentials, active gcloud project or ADC
  `quota_project_id`, `x-goog-user-project` quota header, and default
  location `global`).
- **Streaming `generateContent` SSE**:
  - Preserves exact Gemini thought blocks and opaque `thoughtSignature` tokens
    verbatim in `AssistantTurn` JSONL entries and re-sends them faithfully on
    subsequent function-call turns `[D34]`.
  - Configurable thinking level (`off`, `minimal`, `low`, `medium`, `high`,
    `xhigh`) or explicit thinking budget per session or swarm worker, plus
    mid-session `/model` and `/thinking` switching `[D29]` `[D34]` `[D37]`.
  - Structured function calling strictly for `bash` and `view_image` `[D17]`.
  - Exponential backoff retries on `429` / `5xx` (parameters `"TBD, measure
    first"`) and exact per-turn usage accounting (prompt, cached, thought, and
    output tokens).
- **Full Gemini API headroom (`[D29]`)**: request/response types map directly
  to Gemini's native JSON schema (no lowest-common-denominator translation) so
  explicit `CachedContent` prefix caching (including shared read-only prefixes
  across swarm workers), File API multimodal uploads, toggleable server-side
  tools (Google Search grounding, URL context, Code Execution), and
  Interactions / Batch endpoints integrate cleanly without rewriting the client.
