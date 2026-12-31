# Swarms, worktrees, and Gemini engine

Status: Draft v2 (2026-12-30). Unified `AgentTree` / `epsilon send`, durable
boards, wake-ups, `hyperrepo`/git worktrees, and native Gemini engine are
Decided `[D5]`..`[D38]`, `[D86]`..`[D88]` (ADRs 0007..0009, 0028).
Scope: unified `AgentTree`, reactive wake-ups, `WorkspaceBackend`, and Gemini.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[agent tree unification interview](../interviews/2026-12-26-agent-tree-unification-interview.md),
[hyperrepo digest](../research/2026-12-11-hyperrepo-worktrees.md),
[ADR 0007](../adr/0007-swarm-board-cli-and-reactive-wakeups.md),
[ADR 0008](../adr/0008-hyperrepo-worktree-backend.md),
[ADR 0009](../adr/0009-native-gemini-full-api-client.md),
[ADR 0028](../adr/0028-unified-agent-tree-primitive.md).

## Unified AgentTree state model (ADR 0007, ADR 0028)

Decided `[D86]` (ADR 0028): all five legacy agent concepts (Root CoS, Project
CoS, Swarm Coordinator, Swarm Worker, and Solo Session) collapse onto one
recursive `AgentNode` / `AgentTree` primitive (`AgentId == ScopeId`). Each node
carries `parent_id`, `slug`, `session_id`, orthogonal `(project, privacy,
replication, single_voice, policy, workspace_mode, has_memory, boot_skills,
disposition, pinned_node, lease_epoch)`, and optional lazy `board:
Option<BoardBinding>`:

- **Monotonic narrowing and `Sealed` anti-oracle (`[D86]`, `PR-08`)**:
  `(project, privacy, replication, ScopePolicy)` narrow strictly downward down
  every subtree; `Sealed` nodes return uniform `NOT_FOUND` across local and
  mesh reads; private memory lives outside repos at
  `<home>/scopes/<id>/memory/MEMORY.md` (`[D59]` `[D80]` `[D85]`).
- **Dispositions and lifecycle**:
  - `Working`: actively streaming a model turn or executing a foreground tool.
  - `Waiting`: asleep consuming zero LLM calls until woken by a Board post,
    schedule, background task exit, or downward `agent.send`.
  - `Blocked` / `Faulted`: awaiting owner approval or surfacing a structured
    fault without silent swallowing.
  - `Stopped` / `Killed`: persisted or permanently terminated; dirty isolated
    worktrees remain protected unless `--force` is passed (`PR-09`).
- **Spawning modes (`[D15]` `[D21]` `[D35]` `[D86]`)**:
  - Tree child (`epsilon spawn --parent <TARGET> --name <SLUG>`): inherits
    parent boundary and optional shared Board, or attaches `--new-board`.
  - Sharded (`--shard <n>`) and forked (`--fork <member>`) workers fork a
    member's intra-session JSONL `branches` cleanly.

## Unified CLI, durable boards, and wake-ups (ADR 0007, ADR 0028)

Agents interact with the tree via canonical `epsilon` CLI verbs inside `bash`
using `$EPSILON_SOCK`, `$EPSILON_AGENT`, and `$EPSILON_SESSION` `[D22]` `[D87]`
`[D88]` (legacy `cos`, `swarm`, and `session` aliases and `session.promote` are
retired `[D88]`):
- `epsilon send <TARGET> [MESSAGE...] [--no-wait]` (path addressing `/`,
  `/<project>`, `..`, `./<child>`, `@<sibling>`, `id:<id>`; strictly downward
  direct `agent.send`, Board-routed upward/peer wake-ups forming an anti-loop
  causal DAG, `PR-06`)
- `epsilon tree [TARGET]` and `epsilon digest [TARGET]`
- `epsilon spawn [--parent <TARGET>] --name <SLUG> [--workspace none|isolated|inherit|worktree|fork] [--fork <member>] [--model <id>] [--shard <n>]`
- `epsilon wait [--swarm <id>] [--members <names>] [--any]` (reactive
  `events.subscribe`, zero busy-polling)
- `epsilon agent {list,get,open,tools,init,enable,disable,create,status,model,kill,archive,migrate,branches,switch-branch,compact}`
- `epsilon board post [--to @name] --file -` and `epsilon board tail [--since <seq>]`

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
3. **Uncommitted-work guard (`[D35]`, `PR-09`)**: `epsilon agent kill <target>`
   calls `is_dirty` before removing a worker's worktree. If uncommitted files
   or unmerged commits exist, removal fails closed unless `--force` is passed.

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
- **Native Gemini API alignment (`[D29]`, relaxed by `[D92]`)**: request and
  response types map directly to Gemini's native JSON schema (no
  lowest-common-denominator translation), preserving streaming thought
  signatures (`PR-07`), implicit prefix caching, `view_image`, and toggleable
  server-side tools via provider-neutral CLI `--tool <NAME>` flags while
  retiring explicit `epsilon cache` and `epsilon file` CLI/RPC plumbing.
