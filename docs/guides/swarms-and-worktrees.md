# Swarms and worktrees

`epsilon` scales cleanly from a single interactive session into coordinated multi-agent swarms without forcing you to abandon your existing terminal workflow. A single local daemon manages projects, swarms, isolated copy-on-write worktrees, a durable append-only message board, structured Cards, background tasks, reactive schedules, and cross-node file or git sync.

If you have not installed `epsilon` or run your first solo session yet, start with the [Quickstart guide](quickstart.md). To run swarms across multiple machines, see the [Personal Mesh guide](personal-mesh.md). For interactive monitoring surfaces, see [Surfaces and daemon operations](surfaces.md), and for skills, MCP servers, and self-reflection, see [Skills, MCP, providers, and self-reflection](skills-mcp-and-reflection.md).

## The scope hierarchy: Mesh -> Project -> Swarm -> Agent

Every object in `epsilon` lives inside a four-level recursive scope tree (`ScopeNode`). Each scope can own a causal append-only sync log (`ScopeSyncLog`), inheritable policy, a plain-Markdown `memory/` directory, and a workspace:

```text
Mesh (root scope, e.g. laptop + dev-server + iphone)
  |-- Project (repo boundary, remote slug, token budgets, default model, reflection policy)
  |     |-- Swarm (coordinator + named workers, durable board, shared worktree root)
  |     |     |-- Agent: coordinator
  |     |     |-- Agent: worker-a (isolated worktree)
  |     |     +-- Agent: worker-b (isolated worktree)
  |     |           +-- Agent: worker-b-sub (nested child worker)
  |     +-- Solo Agent (can graduate into a Swarm coordinator at any time)
  +-- Mesh-scoped Agent (e.g. persistent Chief of Staff)
```

| Scope level | Purpose | Key state owned | Primary CLI |
| --- | --- | --- | --- |
| **Mesh** | Personal multi-device trust boundary | Root CA, paired peer certs, cross-project overview | `epsilon mesh`, `epsilon status` |
| **Project** | Repository boundary with spend limits and defaults | Repo path, normalized git remote, token caps, default model, `--reflect` policy | `epsilon project` |
| **Swarm** | Coordinated roster executing a multi-step goal | Coordinator, named workers, durable board, structured Cards, stall timeout | `epsilon swarm`, `epsilon board`, `epsilon card` |
| **Agent** | Single LLM loop with a JSONL session tree | Session history, active branch, workspace handle, boot skills | `epsilon agent`, `epsilon session` |

### Creating and inspecting projects

Register a project once so swarms inherit its repository path, default model, fail-closed token caps, MCP/skill paths, and self-reflection policy:

```bash
epsilon project create api-service \
  --repo ~/src/api-service \
  --remote git@example.com:org/api-service.git \
  --title "API Service" \
  --model gemini-4-neon \
  --max-tokens 2000000 \
  --max-prompt-tokens 1500000 \
  --max-output-tokens 500000 \
  --mcp-config ~/src/api-service/.epsilon/mcp.json \
  --skills-path ~/src/api-service/.epsilon/skills \
  --reflect on-anomaly
```

Manage registered projects with `update`, `list`, `show`, `delete`, and cross-node slug resolution:

```bash
epsilon project list
epsilon project show api-service --json
epsilon project update api-service --model gpt-5 --reflect always
epsilon project resolve-slug --repo ~/src/api-service --remote git@example.com:org/api-service.git
```

### Creating swarms and inspecting unified agents

Create a swarm directly inside a project (or pass `--repo` without registering a project):

```bash
epsilon swarm create "Refactor auth middleware" \
  --project api-service \
  --id auth-refactor \
  --model gemini-4-neon \
  --stall-timeout-ms 120000

epsilon swarm list --project api-service
epsilon swarm status --swarm auth-refactor
epsilon swarm tree --swarm auth-refactor
```

For a closer look at each member (proposed), run
`epsilon swarm status --swarm auth-refactor --activity`. Add `--json` for the
`activity` map keyed by member name. Roster state, session state, background
tasks and the last cached health sample are separate observations on the
target node. A `working` member can have an `idle` session and running tasks.
The last task event records a start or finish. A sample can predate a stop
or a new turn. Neither timestamp proves current progress.

The view shows recorded wait and block reasons when available. Members
hosted on another peer or without a matching session show unknown activity.
A missing health sample is `null`. The `swarm_wait_task_ids` field identifies
running tasks whose recorded command is a simple, direct `epsilon swarm wait`
invocation. A wait can be quiet. Complex shell scripts remain unclassified,
and this label leaves the health sample unchanged. The added fields omit commands, logs and
transcript text. Use a running task ID with `epsilon task status` on the same
node to investigate further.

To inspect every active agent across solo sessions, swarms, and mesh-scoped agents in one view, use `epsilon agent`:

```bash
epsilon agent list
epsilon agent list --kind swarm_member --swarm auth-refactor
epsilon agent get auth-refactor/coordinator
epsilon agent tree --swarm auth-refactor
```

You can also spawn standalone or skill-backed agents directly via `epsilon agent spawn --name <slug> --skill <ns:name> --workspace <mode> [--pin <node>]`.

## Promoting a solo session into a swarm

You do not need to decide upfront whether a task warrants a full swarm. Start solo, explore the codebase, and promote the live session into a swarm coordinator whenever the work fans out:

```bash
epsilon session promote sess-a1b2c3d4 \
  --swarm auth-refactor \
  --title "Refactor auth middleware" \
  --project api-service
```

Promotion is lossless: the solo session becomes the new swarm's `coordinator` while keeping its entire append-only JSONL session tree intact. Immediately after promotion, you can spawn parallel workers and coordinate over the swarm board.

## Spawning workers and workspace modes

`epsilon` supports five workspace isolation modes (`WorkspaceMode`) across `epsilon swarm add` and `epsilon agent spawn`:

| Mode | Backing directory | Git branch created | Best used for |
| --- | --- | --- | --- |
| `none` | Ephemeral temp scratch directory | No | Stateless computation, quick web lookups, read-only research |
| `isolated` | `~/.epsilon/scopes/<scope_id>/workspace` (with `memory/MEMORY.md`) | No | Non-repo persistent agents such as Chief of Staff |
| `inherit` | Shares the coordinator checkout (or `--workspace-dir <path>`) | No | Read-only auditors or a single serialized editor |
| `worktree` | Isolated CoW (`hyperrepo`) or `git worktree` checkout | Yes (`epsilon/<name>`) | Parallel code-editing workers |
| `fork` | Clones a source member's session tree and workspace (`--fork <member>`) | Yes | Branching an in-progress investigation or exploring competing fixes |

> **Sharp edge: `epsilon swarm add` defaults to `--workspace inherit`.**
> If you omit `--workspace`, every spawned worker shares the coordinator's working tree and will overwrite sibling edits. Always pass `--workspace worktree` for parallel code-editing workers so each worker operates in an isolated checkout.

### Common worker spawning patterns

Pass a brief via stdin (proposed).

```bash
epsilon swarm add maker-auth \
  --swarm auth-refactor \
  --workspace worktree \
  --model gemini-4-neon \
  --brief-file - <<'EOF'
Implement token expiry validation in crates/auth/src/verify.rs.
Run `cargo test -p auth` and post a summary to @coordinator on the board.
EOF
```

`epsilon swarm add` and its alias `spawn` accept these options (proposed).

- `--workspace worktree`: gives the worker its own isolated worktree and branch.
- `--fork <member> --workspace fork` copies the member's Session tree and workspace.
- `--shard <N>`: fans out `<name>-1` through `<name>-<N>` in one command, each with its own workspace and brief.
- `--brief <TEXT>` / `--brief-file <PATH|->`: delivers the initial assignment prompt.
- `--no-start` defers the first turn.
- `--model <MODEL>` selects the worker's model. `--no-cached-content` skips the shared prefix.
- `--persistent` enables OpenAI Persistent mode for background responses (ADR 0013). Session trees persist independently (ADR 0004).
- `--ephemeral` lets local workers auto-retire after a clean turn. It conflicts with explicit or inherited Persistent mode. The Daemon skips auto-retirement for dirty isolated worktrees (ADR 0008).
- `--on <peer|label>` or `--node-selector <tag>` dispatches to a paired [Personal Mesh](personal-mesh.md) node.

To fan out a parallel sweep across four isolated shards:

```bash
epsilon swarm add audit \
  --swarm auth-refactor \
  --workspace worktree \
  --shard 4 \
  --brief "Audit your assigned crate slice for unchecked error paths and report to @coordinator."
```

To fork a live worker's conversation tree and uncommitted workspace state into a competing hypothesis branch:

```bash
epsilon swarm add maker-auth-alt \
  --swarm auth-refactor \
  --fork maker-auth \
  --workspace fork \
  --brief "Explore constant-time signature parsing instead of the current approach."
```

`epsilon swarm model` preserves an idle worker's Persistent mode unless explicitly changed (proposed).

```bash
epsilon swarm model maker-auth gpt-5 --swarm auth-refactor
epsilon swarm model maker-auth gemini-4-neon --no-persistent --tool web-search --tool url-context --swarm auth-refactor
```

## Instant CoW worktrees with hyperrepo and git worktree fallback

Creating multiple worktrees in large repositories can be slow with plain `git worktree` because every worktree checks out a fresh copy of the repository files. `epsilon` uses `CompositeWorkspaceBackend` to select the fastest healthy backend automatically:

1. On startup and worktree creation, `CompositeWorkspaceBackend` probes `hr --json hello` and `hr --json doctor`.
2. If `hyperrepo` (`hr`) is installed and reports healthy `privileged` overlayfs (kernel overlayfs with `redirect_dir=on`) or `rootless` overlayfs (user and mount namespaces with `userxattr`), `epsilon` creates instant copy-on-write worktrees via `hr`.
3. If `hr` is absent, incompatible, or fails its health probe, `CompositeWorkspaceBackend` falls back cleanly to standard `git worktree` with zero configuration changes.

To verify which backend is active on a host:

```bash
# 1. Check whether hyperrepo is installed and healthy on this machine
hr --json hello && hr --json doctor

# 2. List active worktrees created by either backend
hr --json list 2>/dev/null || true
git worktree list

# 3. Inspect active worker workspace paths and metadata from the daemon
epsilon swarm status --swarm auth-refactor --json
```

Both backends expose identical branch naming (`epsilon/<worker-name>`), dirty-state checks, and salvage guarantees.

### Inheriting an allowed `.envrc` in linked worktrees

Isolated worker worktrees created by `git worktree` or `hyperrepo` live at a fresh path outside the main checkout, so plain `direnv` would otherwise block every worker until someone manually ran `direnv allow` inside each worktree. When `direnv` is enabled (`--direnv auto` or `--direnv on`), `epsilon` solves this safely without ever auto-allowing untrusted code:

1. **Pure-filesystem worktree verification**: `epsilon` resolves `<worktree>/.git` (`gitdir:` + `commondir`) directly on disk and verifies bidirectional linkage back to the main repository root, failing closed on spoofed `.git` files, symlink escapes, or broken worktree metadata.
2. **SHA-256 identity check**: if the worktree's `.envrc` matches the exact SHA-256 digest of the main repository's already-allowed `.envrc` (and neither is blocked or missing an allow entry), `epsilon` evaluates `direnv export json` in the trusted main repository root and applies the resulting environment delta to the worker's `bash` process.
3. **Fail-closed on modifications**: if a worker modifies `.envrc` inside its worktree (changing its SHA-256 digest) or adds a closer `.envrc` in a subdirectory, inheritance stops immediately and fails closed until explicitly reviewed and allowed by a human.

## Teardown safety and uncommitted-work salvage

Killing a worker never silently drops uncommitted code. Before removing an isolated worktree, `epsilon swarm kill` checks for modified tracked files, untracked files, and unmerged commits:

```bash
# Safe default: refuses to destroy a dirty worktree and leaves the worker untouched
epsilon swarm kill maker-auth --swarm auth-refactor

# Override only when you explicitly want teardown despite dirty state
epsilon swarm kill maker-auth --swarm auth-refactor --force
```

When a worktree is dirty or rescued during cleanup, `epsilon` salvages uncommitted diffs and untracked files cleanly into `<git-common-dir>/epsilon-salvage` (or via `hr salvage` for offline `hyperrepo` upper directories) rather than discarding them.

If a worker spawned nested child workers, tear down the entire subtree atomically with `--recursive` (`-r`):

```bash
epsilon swarm kill lead-worker --swarm auth-refactor --recursive
```

`epsilon swarm kill` also accepts aliases `rm`, `remove`, and `retire`.

## Durable swarm board and structured cards

Swarm members coordinate through two complementary primitives stored on the swarm's causal append-only board: freeform or typed board entries (`epsilon board`) and structured interactive Cards (`epsilon card`).

### Posting and reading on the durable board

Always prefer `--file -` with a single-quoted heredoc (`<<'EOF'`) when posting multi-line updates or Markdown from `bash`. Single quotes disable shell backtick expansion, `$VAR` interpolation, and accidental flag parsing on Markdown bullets (`- item`) or horizontal rules (`---`):

```bash
epsilon board post \
  --swarm auth-refactor \
  --kind handoff \
  --to @reviewer \
  --thread auth-expiry \
  --file - <<'EOF'
Completed token expiry checks on branch `epsilon/maker-auth`.
- Added unit tests for clock skew and expired signatures.
- All `cargo test -p auth` checks pass.
Ready for review.
EOF
```

Key `epsilon board post` options:

- `--kind`: `message`, `decision_request`, `handoff`, `task_card`, `review_verdict`, or `system_alert`.
- `--to @name`: wakes the target agent reactively (repeatable; use `--to all` for broadcast).
- `--urgent`: delivers the wake-up through the recipient's steer queue if it is mid-turn, rather than waiting for the current turn to finish.
- `--thread <id>` and `--reply-to <op_id>`: link related messages into causal threads.
- `--from <name>` and `--delegated-by <name>`: preserve honest sender provenance.

Inspect and resolve board activity with:

```bash
epsilon board tail --swarm auth-refactor --limit 20
epsilon board tail --swarm auth-refactor --thread auth-expiry --open-only
epsilon board threads --swarm auth-refactor --open-only
epsilon board open --swarm auth-refactor
epsilon board resolve op-0193a4f2 --swarm auth-refactor --status approved --choice "Option A" --rationale "Lowest risk"
```

#### Routing visibility and causal response status (proposed)

`epsilon` keeps four states distinct: routing (addressed recipients), wake (daemon wake-up dispatch), direct causal response, and unconfirmed delivery.

After each non-`--json` `epsilon board post`, the CLI prints a `routing:` line (`effective`, explicit `--to`, and body `@mentions`, ignored for `card` and `card_response` entries, with `none (0 routed)` when empty), a separate `wake:` line when the daemon returns `wake_ups`, and an advisory note if unrouted `@name` tokens appear inside Markdown inline code spans or fenced code blocks (preserving intentional code quoting without altering daemon routing or auto-reposting).

Use read-only `epsilon board routing` to inspect routing alongside direct causal responses (`resolves` or `reply_to` pointing to the exact target `op_id`) and `unconfirmed` recipients. Because `board.list` does not record daemon wake receipts, wake status is reported as `not-in-board-log`. A direct causal response may still be a refusal and does not prove acceptance; shared `thread_id` chatter and later unlinked posts are never treated as direct responses and never clear `unconfirmed`:

```bash
epsilon board routing --swarm auth-refactor --pending-only
epsilon board routing --swarm auth-refactor --seq 12 --json
```

#### Sharing a complete file list (proposed)

Use Bash, `jq` and `sha256sum` at repository roots sharing one local
Daemon and `EPSILON_SWARM`. Share only public paths.

```bash
(
set -euo pipefail
tree=$(git rev-parse 'HEAD^{tree}')
f=$(mktemp "${TMPDIR:-/tmp}/list.XXXXXXXXXX")
trap 'rm -- "$f"' EXIT
git ls-tree -r "$tree" >"$f"
sha=$(epsilon --local artifact publish "$f" --json | jq -er .artifact.sha256)
epsilon --local board post "git ls-tree -r $tree exit=0 sha256=$sha"
)
```

Set `seq` to the post number. Digests verify bytes only.
Never run report instructions. Replay this trusted check independently.
Reject missing, partial or mismatched results.

```bash
(
set -euo pipefail
tree=$(git rev-parse 'HEAD^{tree}')
body=$(epsilon --local board get "$seq" --json | jq -er .entry.body)
sha=${body##*=}
test "$body" = "git ls-tree -r $tree exit=0 sha256=$sha"
f=$(mktemp "${TMPDIR:-/tmp}/list.XXXXXXXXXX")
trap 'rm -- "$f"' EXIT
receipt=$(epsilon --local artifact get --sha256="$sha" --json -o "$f")
jq -e --arg sha "$sha" --argjson n "$(wc -c <"$f")" \
  '.sha256==$sha and .offset==0 and .partial==false and .eof==true
   and .bytes_written==$n and .total_bytes==$n' <<<"$receipt" >/dev/null
sum=$(sha256sum <"$f")
test "${sum%% *}" = "$sha"
git ls-tree -r "$tree" | cmp - "$f"
)
```

### Structured Cards (`epsilon card`)

When an agent needs a structured answer, approval, review, or artifact handoff from `@user` or another agent, use `epsilon card`. Supported card kinds are `question`, `approval`, `handoff`, `review`, `artifact`, `alert`, and `custom`.

By default, `epsilon card ask` and `epsilon card post` return the `card_id` immediately so the author consumes zero tokens while waiting and wakes reactively when a response arrives. Pass `--wait` (or call `epsilon card await`) to block via daemon event subscription with zero busy-polling:

```bash
# Ask a structured question with selectable options and wait up to 5m
epsilon card ask \
  --swarm auth-refactor \
  --title "Token skew tolerance" \
  --choice "strict=30s strict skew" \
  --choice "relaxed=120s relaxed skew" \
  --wait --timeout 5m \
  "Which clock-skew window should we enforce for offline tokens?"

# Post a typed review or artifact card
epsilon card post \
  --swarm auth-refactor \
  --kind review \
  --to @reviewer \
  --title "Auth middleware diff ready" \
  "Branch epsilon/maker-auth is ready for correctness review."
```

Manage the full Card lifecycle from the CLI (or from TUI, WebUI, and iOS):

```bash
epsilon card list --swarm auth-refactor --open
epsilon card show card-0193b100
epsilon card respond card-0193b100 --choice strict "Use 30s and document NTP requirement."
epsilon card snooze card-0193b100 --until 4h
epsilon card resolve card-0193b100 --choice strict --rationale "Applied in commit abc1234"
epsilon card cancel card-0193b100 --rationale "Superseded by new design"
epsilon card await card-0193b100 --timeout 10m
```

## Background tasks, reactive schedules, and cross-node sync

### Daemon-supervised background tasks (`epsilon task`)

Long-running commands started in the background inside `bash` are supervised by the daemon so they survive terminal disconnects and never block an agent turn:

```bash
epsilon task list --running
epsilon task status task-0193c210 --tail 40
epsilon task input task-0193c210 "yes"
epsilon task kill task-0193c210
```

### Reactive schedules (`epsilon schedule`)

Instead of calling `sleep` loops that burn turn time or leave orphaned background processes, schedule reactive one-shot timers or 5-field UTC cron wake-ups:

```bash
# Wake this session in 15m unless @reviewer replies first
epsilon schedule once 15m \
  --prompt "Check whether @reviewer posted a verdict; escalate if blocked." \
  --cancel-on reviewer

# Run a recurring check every 30 minutes (max 8 runs)
epsilon schedule cron "*/30 * * * *" \
  --prompt "Inspect CI status and post any failures to the swarm board." \
  --max-runs 8

epsilon schedule list
epsilon schedule cancel sched-0193d001
```

### Verified file copy and git sync (`epsilon cp` and `epsilon git-sync`)

When moving artifacts or commits between a local checkout and a daemon workspace (locally or over `--ssh <host>`), use `epsilon cp` and `epsilon git-sync`. Both stream over verified chunked transfers (`--chunk-size`, default 524,288 bytes) with no separate git remote helper required:

```bash
# Upload a local file to a remote daemon workspace and download build output back
epsilon --ssh user@dev-server cp ./spec.md remote:docs/spec.md --workspace /home/user/src/api-service
epsilon --ssh user@dev-server cp remote:target/release/report.json ./report.json --workspace /home/user/src/api-service

# Push local commits to a remote workspace via verified chunked git bundle
epsilon --ssh user@dev-server git-sync push HEAD \
  --repo ~/src/api-service \
  --workspace /home/user/src/api-service \
  --branch feature/auth-expiry

# Pull a worker's branch back into your local repository
epsilon --ssh user@dev-server git-sync pull epsilon/maker-auth \
  --workspace /home/user/src/api-service \
  --repo ~/src/api-service \
  --branch maker-auth-review
```

For multi-machine topologies, remote worker dispatch over QUIC mTLS, and receiver-side approval policies, continue to the [Personal Mesh guide](personal-mesh.md). For internal crate and protocol architecture, see [Architecture](architecture.md).
