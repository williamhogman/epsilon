# Tools, agent loop, and sessions

Status: Draft v2 (2026-12-30). Core tool surface, execution mode, intra-session
JSONL `branches` format, compaction, and dual steering queues are Decided
`[D13]` through `[D17]`, `[D20]`, `[D24]`, refined by `[D86]` `[D87]` `[D88]`
(ADR 0003, ADR 0004, ADR 0028). Wire/entry schemas are Proposed details.
Scope: built-in core tools, bash task execution, agent loop steering, JSONL
session `branches`, compaction, and context/skill discovery.
Sources: [founding interview](../interviews/2026-12-11-founding-interview.md),
[design interview](../interviews/2026-12-11-design-interview.md),
[agent tree unification interview](../interviews/2026-12-26-agent-tree-unification-interview.md),
[03-semantics.md](03-semantics.md), [ADR 0003](../adr/0003-narrow-core-tools-and-yolo-execution.md),
[ADR 0004](../adr/0004-tree-jsonl-sessions-compaction-and-steering.md),
[ADR 0006](../adr/0006-skills-and-cli-bridged-mcp-extensibility.md),
[ADR 0028](../adr/0028-unified-agent-tree-primitive.md).

## Built-in core tools (ADR 0003)

`epsilon` exposes strictly two LLM tools in every session, solo or swarm
`[D17]` `[D22]`:

1. **`bash`**:
   - Parameters (proposed): `command` (required string), `cwd` (optional path
     relative to session workspace), `wait_ms` (optional wait threshold before
     backgrounding; default `"TBD, measure first"`), `background` (optional
     boolean for daemons/long builds).
   - Execution: runs a fresh non-interactive `bash` process starting in the
     session working directory `[D24]` in yolo mode with no local OS sandbox or
     confirmation prompt `[D20]`.
   - Injected environment: daemon sets `EPSILON_SOCK`, `EPSILON_AGENT`,
     `EPSILON_SESSION`, and (when in a swarm) `EPSILON_SWARM` so the model
     invokes `epsilon` CLI subcommands directly `[D22]`.
   - Output handling: stdout/stderr stream live over RPC; the model receives a
     bounded tail (cap `"TBD, measure first"`) plus the path to the complete
     spilled log file when truncated `[D24]`.
   - Async background tasks: commands exceeding the wait threshold or marked
     `background` return a task ID immediately and keep running under daemon
     supervision. On exit, the daemon injects a structured completion
     notification into the agent's wake-up queue so the agent never polls
     `[D24]` `[D27]`.
2. **`view_image`**:
   - Parameters (proposed): `path` (local path inside the machine).
   - Behavior: reads image bytes via `WorkspaceFs`, validates MIME type and
     size limit (`"TBD, measure first"`), and attaches multimodal content to
     the next model turn `[D17]`.

Optional CLI helper (Decided `[D17]`): ship a small `apply_patch` (or
`epsilon patch`) CLI helper on `PATH` so models can perform exact multi-line
edits from `bash` without shell-quoting bugs.

## Agent loop and dual steering queues (ADR 0004)

Each active session owns a deterministic state machine (`Idle`, `Streaming`,
`RunningTool`, `Compacting`, `Waiting`):

- **Normal turn**: project active session branch to Gemini request -> stream
  assistant text, thought blocks, and tool calls -> execute tool calls via
  `ProcessRunner`/`WorkspaceFs` -> append tool result entries -> repeat until
  the model emits a final response with no tool calls.
- **`steer` queue (`[D14]`)**: if a `steer` message arrives while `Streaming`
  or `RunningTool`, finish the currently executing tool call (or cancel stream
  if no tool is running), mark any remaining unstarted tool calls in that batch
  as skipped in the session log, append the steering user message, and start
  the next model turn immediately.
- **`follow-up` queue (`[D14]`)**: messages wait until the current turn finishes
  cleanly and the session returns to `Idle`. They start new turns in FIFO order.
- **Explicit abort**: user Esc/Ctrl-C or RPC `cancel` stops the in-flight
  Gemini stream and sends SIGTERM (then SIGKILL after grace period
  `"TBD, measure first"`) to the foreground `bash` process group, recording a
  `Cancelled` entry.

## Append-only JSONL tree sessions (ADR 0004)

Sessions live under `~/.epsilon/sessions/<project-key>/<session-id>.jsonl`
`[D36]`. Every line is one self-contained JSON entry with:
- `id`: monotonic or UUIDv7 entry ID (deterministic under seeded `Rng`/`Clock`
  in simulation `[D6]`),
- `parent_id`: previous entry ID on the branch (null for root header),
- `ts`: virtual/wall timestamp,
- `kind`: `SessionMeta`, `UserMessage`, `AssistantTurn` (preserving raw Gemini
  thought blocks and thought signatures `[D34]`), `ToolCall`, `ToolResult`,
  `SystemNotice` (background task exit, schedule trigger, swarm `@mention`),
  `Compaction`, `BranchSummary`, `ModelChange`, or `Cancelled`.

Intra-session `branches` navigation `[D15]` `[D86]` (ADR 0004, ADR 0028):
- To keep intra-session JSONL history distinct from the inter-agent
  `AgentTree`, CLI and UI surfaces name this history `branches`
  (`epsilon agent branches`, `epsilon agent switch-branch`, and `/branches`).
- Active branch head is a pointer (`head_id`) stored in session metadata.
- Switching branches updates `head_id` to any historical entry without mutating
  prior JSONL lines; optionally appends a `BranchSummary` entry summarizing the
  abandoned branch.
- Forking a session for a child `AgentNode` copies the active ancestor chain
  (or references the parent session snapshot) into the child's own JSONL file.

## Lossless compaction (ADR 0004)

- Raw entries are never deleted or rewritten `[D16]`.
- When context token count crosses the auto-compaction threshold
  (`"TBD, measure first"`) or the user invokes `/compact [focus]`, the daemon
  calls Gemini to produce a structured summary covering goals, decisions,
  touched files, open work, and verification state, then appends a
  `Compaction` entry referencing `replaces_through_id`.
- Context projection walks from `head_id` back to the nearest `Compaction`
  entry (or root) so every turn builds deterministically from the JSONL log
  (`PR-01`, `PR-02`).

## Context, skills, and prompt discovery (ADR 0006)

At session start (and on explicit reload), a deterministic discovery pass loads
`[D28]`:
1. `AGENTS.md` files in fixed order: `~/.config/epsilon/AGENTS.md`, ancestor
   directories from filesystem/repo root down to workspace root, and cwd.
2. `SKILL.md` directories from `~/.config/epsilon/skills/` and
   `<workspace>/.epsilon/skills/`: only skill name, description, and file path
   are injected into the system prompt; the agent reads the full `SKILL.md`
   via `bash` when relevant.
3. Prompt templates from `~/.config/epsilon/prompts/*.md` and
   `<workspace>/.epsilon/prompts/*.md`, exposed to clients as `/<name>` slash
   commands.
