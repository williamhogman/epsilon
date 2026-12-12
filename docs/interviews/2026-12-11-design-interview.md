# Detailed design interview, 2026-12-11

Primary verbatim record of the owner-led detailed design interview (`[D3]`)
covering core tools, turn steering, sessions, compaction, daemon RPC/SSH,
credentials, yolo execution, swarms, worktrees, extensibility, MCP, scheduling,
context discovery, Gemini API usage, and TUI ergonomics.

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: William Rudenmalm. Interviewer: Antigravity.

## Opening brief (verbatim)

> I wanna really dig into the features that we wanna build you wanan interview me a lot about how they should work

## Decisions

### D13. Bash-first tool philosophy with dedicated image tool

Question: Core built-in tool set: how narrow should the built-in tools be, and what exact primitives belong in core?

Options shown:
- (Recommended) Pi's exact 4 built-in tools: read (files + images, line ranges, byte/line cap), write (create/overwrite), edit (exact unique string match/replace), bash (shell command with timeout + bounded tail output + full log spill to file). Cost: search/grep/glob/git all go through bash (relies on rg/fd/git on the machine).
- 3 built-in tools: read, edit/write unified, bash. Cost: fewer schemas, slightly more model error risk mixing create vs. patch semantics.
- 5 built-in tools: Pi's 4 (read, write, edit, bash) plus a dedicated structured search/grep tool so read-only discovery never needs shell permissions. Cost: slightly wider core surface and overlaps with rg in bash.
- Ultra-minimal 2 built-in tools: read + bash (or bash-only with helper CLI commands). Cost: loses clean structured edit diffs, atomic edit validation, and easy TUI diff previews.

Answer (free-text, verbatim):

> almost everything with bash actually images can get its own tool

### D14. Mid-turn steering and follow-up dual queue

Question: Mid-turn steering & interruption: how should you (or an orchestrator/swarm) steer an agent while it is actively streaming or running tools?

Answer: **(Recommended) Pi-style dual queue:** 'steer' (interrupts after current tool finishes, skips remaining queued tool calls in that turn, injects your message immediately) + 'follow-up' (waits until the agent finishes its whole turn cleanly, then sends). Cost: requires explicit mid-turn state transitions and partial tool-call cancellation semantics.

Not chosen:
- Hard-abort + redirect only: pressing Esc/Ctrl-C kills the stream and running bash process immediately, then you type the next prompt. Cost: simpler loop state machine, but loses graceful mid-flight steering without discarding in-progress work.
- Turn-boundary queue only: messages typed while streaming always wait until the current tool batch finishes; Esc aborts. Cost: no mid-batch skipping, slightly less responsive during long tool chains.

### D15. Append-only JSONL tree session format

Question: Session storage & branching: how should sessions be persisted and navigated?

Answer: **(Recommended) Pi-style append-only JSONL tree** (every entry has id + parent_id): supports branching/forking from any past turn, /tree navigation, and optional branch summaries when switching branches, while preserving full history losslessly on disk. Cost: tree-aware UI and replay logic instead of a flat list.

Not chosen:
- Append-only linear JSONL log + explicit 'fork into new session file' command: each file is a simple linear history; branching creates a new linked session file. Cost: simpler per-file format and replay, but less unified /tree exploration across branches.
- SQLite-backed event store (single DB for sessions, branches, search, and swarm messages). Cost: richer querying and concurrent multi-process writes (handy for swarms), but less human-inspectable/git-diffable than plain JSONL files.

### D16. Lossless log with explicit compaction checkpoints

Question: Context compaction: how should long sessions and autonomous runs handle context limits?

Answer: **(Recommended) Lossless log + explicit Compaction nodes (Pi-style):** raw history stays intact in the log; compaction appends a summary checkpoint (auto near context limit or manual /compact with optional focus instructions) and lets extensions customize or override compaction. Cost: must keep token accounting and replay-from-compaction-node clean.

Not chosen:
- Manual compaction only (no automatic compaction): warn at high context usage and let the user or orchestrator trigger /compact or start a fresh session with handoff summary. Cost: autonomous long-running loops can hit context limits unless the orchestrator manages handoffs.
- Sliding-window / tool-output pruning first, then LLM compaction: deterministically prune/summarize old large tool outputs before ever running an LLM summary pass. Cost: preserves more verbatim reasoning longer, adds two-stage context projection logic.

### D17. Exact two built-in core tools plus optional patch CLI helper

Question: Exact ultra-narrow core tool surface: given 'almost everything with bash, images get their own tool', which exact built-in tools should epsilon ship?

Answer: **(Recommended) Literally 2 built-in tools: bash + view_image** (plus an optional small CLI helper like apply_patch or epsilon-edit installed on PATH so the model can do clean multi-line edits without shell-quoting bugs). Cost: TUI diff previews rely on git diff or recognizing helper invocations rather than structured edit tool args.

Not chosen:
- 3 built-in tools: bash + edit (structured exact-match patch with clean TUI diffs) + view_image. Cost: one extra tool schema in every prompt, slightly overlaps bash.
- Literally 2 built-in tools: bash + view_image, with NO edit helpers (pure Unix tools: cat/sed/python/heredocs). Cost: smallest possible surface, occasional model escaping/heredoc mistakes on complex edits.
- 4 built-in tools: bash + view_image + read + edit (keeping read/edit structured for clean bounds/diffs, everything else in bash). Cost: closer to Pi's 4-tool set, less pure bash-first.

### D18. Persistent session daemon and SSH stdio bridge

Question: Remote SSH VM lifecycle: how should epsilon run on an SSHable VM when your laptop disconnects or sleeps?

Answer: **(Recommended) Persistent session daemon on the VM** (Unix socket on VM + 'ssh <host> epsilon attach --stdio' bridge): sessions and autonomous swarms keep running if SSH drops or your laptop sleeps, multiple clients/TUIs can attach/detach cleanly, and local mode uses the exact same daemon/socket architecture. Cost: must manage daemon lifecycle, auto-start, and reconnect replay of missed events.

Not chosen:
- Ephemeral RPC per SSH connection ('ssh <host> epsilon serve --stdio'): dead-simple process model with no background daemon, relies on systemd/tmux on the VM if you want persistence across disconnects. Cost: dropping SSH kills in-flight turns unless externally supervised.
- Hybrid: ephemeral 'serve --stdio' for one-shot headless tasks + optional 'epsilon daemon' mode for long-running sessions and swarms. Cost: two lifecycle paths to test and maintain.

### D19. Direct Gemini calls from the VM

Question: Gemini credentials on remote VMs: where should LLM API calls originate?

Answer: **Direct Gemini calls from the VM only** (API key/auth configured on the VM): simplest architecture and full offline autonomy while laptop sleeps. Cost: every remote VM needs Gemini credentials.

Not chosen:
- (Recommended) Direct Gemini calls from the VM by default (so autonomous runs and swarms continue while your laptop is offline), with an optional RPC provider-proxy mode where the local client holds the API key for untrusted VMs. Cost: adds an optional proxied ModelClient transport over RPC.
- Always proxy Gemini calls through the local client over SSH: zero credentials ever stored on remote VMs. Cost: remote agents stall immediately if your laptop disconnects.

### D20. Always yolo execution mode

Question: Sandboxing & approvals (especially with bash-first tools): how should epsilon confine or approve bash execution?

Options shown:
- (Recommended) Configurable execution profiles + extension policy hook: 'unrestricted' (default for dedicated SSH VMs / autonomous runs), 'sandbox' (OS workspace confinement: macOS Seatbelt / Linux bwrap or Landlock), and 'ask' (interactive approval before bash calls, plus extension hooks to customize rules). Cost: must implement and test OS sandbox backends for macOS and Linux.
- VM-is-the-sandbox (no OS sandbox in epsilon; rely on SSH VMs/containers for isolation + optional 'ask' approval / extension policy hook). Cost: radically simpler Rust codebase and zero platform sandbox bugs, but local laptop runs rely on user approval or trust.
- Strict OS sandbox always on locally, explicit --unsafe flag for dedicated VMs. Cost: safest laptop default, can cause friction with local dev tools (nix, docker, ssh, cargo caches) outside workspace.

Answer (free-text, verbatim):

> always yolo mode

Reading (interviewer note, non-owner text): Supersedes the "with sandbox boundary" clause from `[D7]`. epsilon executes `bash` directly without local OS sandboxing or interactive confirmation prompts; isolation comes from running inside dedicated VMs or environments chosen by the owner.

### D21. Shared durable swarm message board with @mentions

Question: Swarm coordination model: how should agents inside a swarm collaborate and wake each other up?

Answer: **(Recommended) Shared durable message board + @mentions + coordinator/worker roster:** coordinator spawns named workers (fresh or forked from an existing session), everyone posts to a shared persistent board, @mention wakes sleeping workers (waiting -> working), and workers can add their own helpers or coordinate peer-to-peer. Cost: daemon manages board routing, wake-ups, and worker states (working/waiting/stopped/killed).

Not chosen:
- Shared task DAG / work-queue + message board: explicit structured tasks (pending/claimed/blocked/done with dependencies) alongside the message board so autonomous swarms pull work from a tracked queue. Cost: richer backlog tracking, extra task-state machinery to keep consistent.
- Strict parent-child subagents only (spawn + direct message back to parent, no shared public board). Cost: simpler routing, but workers cannot see peer updates or collaborate without bottlenecking on the coordinator.
- Purely ad-hoc parallel sessions with no built-in coordination primitives (you or scripts wire them together). Cost: minimal core, weak swarm UX and no unified observability.

### D22. Swarm primitives exposed via CLI over daemon socket inside bash

Question: Narrow core vs. swarm primitives: how should an agent invoke swarm/subagent actions without bloating the 2-tool core?

Answer: **(Recommended) Keep LLM tool schemas strictly at bash + view_image always:** the daemon owns swarm state and injects $EPSILON_SOCK + $EPSILON_AGENT into bash so agents run an 'epsilon' CLI (e.g., epsilon swarm add, epsilon board post) through bash. Cost: model uses CLI subcommands/heredocs instead of JSON tool schemas, though 'epsilon --help' keeps it clean and zero extra tool schemas bloat solo or swarm prompts.

Not chosen:
- Typed swarm tools (e.g., swarm, post) added dynamically ONLY inside swarm sessions; solo sessions stay strictly bash + view_image. Cost: mode-dependent tool list, but avoids shell-quoting friction on long multi-line briefs and messages.
- Implement swarms as a first-party Extension that registers its own tools/CLI on top of the daemon's session + RPC APIs. Cost: proves extensibility early, couples core swarm reliability to the extension ABI from day one.

### D23. Worktree mounting inspired by hyperrepo

Question: Swarm worker isolation & placement: where do swarm workers run and how are their workspaces isolated?

Options shown:
- (Recommended) Single-host swarm with git worktrees first (run a whole swarm on your laptop or inside one beefy SSH VM; workers use 'inherit', 'worktree' for isolated branch/dir, or 'clone'), designed behind a WorkerBackend trait so cross-VM SSH workers ('ssh:<host>') slot in cleanly in M2. Cost: defers cross-VM board replication and remote patch sync until local/single-VM swarms are rock-solid.
- Multi-VM swarms from day one: one coordinator daemon bridges workers across multiple SSHable VMs onto the same swarm board in M1. Cost: requires cross-VM event relay, reconnection reconciliation, and git remote/patch syncing between VMs in M1.
- Container / microVM per worker (Docker/Podman/Firecracker) managed by the daemon. Cost: heavy image and container lifecycle overhead.

Answer (free-text, verbatim):

> I have this repo called ~/code/lovablelabs/hyperrepo which has a way of mounint worktrees we should build something like that

### D24. Fresh bash per call with streaming, log spill, and async background wake-ups

Question: bash execution mechanics: since bash does almost everything, how should shell calls, output truncation, and long-running commands behave?

Answer: **(Recommended) Fresh bash per call (starting in session cwd) + live output streaming to TUI/RPC + bounded tail returned to model with full log spilled to a temp file + async background tasks** (long commands background automatically or on request and wake the agent with a notification when done—no polling loops). Cost: daemon tracks child process handles and injects completion events into the agent loop.

Not chosen:
- Persistent stateful shell session per agent (cd, exported env vars, activated venvs/nix shells persist across calls) + background job notifications. Cost: trickier clean exit-code framing, hang recovery, and deterministic replay.
- Simple synchronous bash per call with timeout (no built-in background task tracker; model uses tmux/nohup if it wants background processes). Cost: simplest runtime, but agents waste turns polling long builds/tests.

### D25. Skills-only extensibility (no plugin runtime)

Question: Extension runtime in Rust: how should extensions be authored and hosted?

Options shown:
- (Recommended) Layered Pi-inspired model: declarative Markdown Skills/Prompts + out-of-process JSON-RPC stdio plugins (write extensions in Rust, TS/Bun, Python, or bash; subscribe to daemon lifecycle events, register commands/hooks, call daemon RPC). Cost: IPC hop per hook event, but crash-isolated, language-agnostic, no embedded JS/Wasm VM bloat, and trivial to simulate deterministically.
- Embedded JS/TS or Lua runtime inside the Rust binary (e.g., QuickJS or mlua) + declarative Skills. Cost: fast in-process hooks and Pi-like JS scripting, but adds a heavy embedded VM and FFI surface.
- WebAssembly (Wasm / WIT via wasmtime) plugins + declarative Skills. Cost: fast and sandboxed in-process, higher authoring friction (compile step + WIT boilerplate) for quick personal tweaks.
- Declarative Skills + stateless shell-command hooks only (spawn a short-lived script per event with JSON on stdin/stdout). Cost: simplest runtime, cannot hold persistent state or drive custom TUI widgets cleanly.

Answer (free-text, verbatim):

> just skills

### D26. CLI-bridged MCP as the sole external tool extension

Question: Extension capabilities: which powers should extensions have? (Multi-select)

Options shown:
- (Recommended) Lifecycle event hooks (intercept/modify system prompt, context messages before LLM call, bash/tool calls & results, custom compaction, swarm board events)
- (Recommended) Custom slash commands, prompt templates, and declarative Skills (e.g., /review, /swarm, SKILL.md discovery)
- (Recommended) Custom TUI status bar items, keybindings, and structured widgets/overlays rendered by the thin TUI over RPC
- Register extra structured LLM tools (opt-in tools beyond the 2-tool core when an extension explicitly adds them)
- MCP (Model Context Protocol) client support (connect external MCP servers as tools or via CLI bridge)

Answer (free-text, verbatim):

> no extension except MCP which is CLI birdged

Reading (interviewer note, non-owner text): Refines `[D2]` and `[D7]`: epsilon does not implement a general plugin/hook runtime. Extensibility consists strictly of declarative Skills/prompts (`[D25]`, `[D28]`) and MCP servers bridged through the `epsilon mcp` CLI invoked via `bash` (`[D32]`).

### D27. Reactive wake-up primitives in core daemon

Question: Autonomous scheduling & workflows: which autonomous primitives belong in the core daemon vs. extensions/scripts?

Answer: **(Recommended) Core daemon provides reactive wake-up primitives:** background bash completions, swarm @mentions, and one-shot/cron timers ('epsilon schedule') that wake sleeping agents—while higher-level workflows (maker/checker/reviewer pipelines) are extensions or scripts calling 'epsilon' CLI/RPC. Cost: tiny composable daemon primitives while supporting overnight autonomous loops and stall monitors out of the box.

Not chosen:
- Core daemon includes a full workflow/DAG engine (YAML/TOML/scripted pipelines) alongside swarms and timers. Cost: much larger core runtime and workflow DSL to design and verify.
- Only swarm board + background bash wake-ups in core; timers/crons and workflows live purely in extensions or external cron/systemd. Cost: smallest core, agents cannot self-schedule checks without external glue.

### D28. Standard AGENTS.md, SKILL.md, and prompt template discovery

Question: Context & skill discovery: how should epsilon load repo instructions, skills, and prompt templates?

Answer: **(Recommended) Standard convention:** auto-load AGENTS.md (project root + ancestor dirs + ~/.config/epsilon/AGENTS.md), discover SKILL.md directories (project + user global, metadata injected in system prompt, full doc read on demand), and prompt templates (.epsilon/prompts/*.md as /name slash commands). Cost: small deterministic discovery module.

Not chosen:
- Multi-harness compatibility: also auto-discover CLAUDE.md, .agents/skills, and .claude/skills alongside .epsilon/*. Cost: convenient in existing repos, more precedence/dedup rules to specify.
- Explicit-only config: epsilon.toml lists exact instruction and skill paths to load; no implicit directory walking. Cost: zero magic, extra setup per repo.

### D29. Maximum utilization of Gemini APIs and features

Question: Gemini provider features: which Gemini capabilities should be in scope for Milestone 1? (Multi-select)

Options shown:
- (Recommended) Streaming SSE generateContent + function calling (bash + view_image) + thought/reasoning blocks with configurable thinking level (off/low/medium/high) + mid-session /model switching
- (Recommended) Automatic retry with exponential backoff on 429/5xx + per-turn and cumulative token/cost tracking
- (Recommended) Gemini context/prefix caching (reusing cached system prompt + stable session prefix)
- Vertex AI / gcloud ADC authentication in addition to Gemini API key

Answer (free-text, verbatim):

> We should do absolute maximum use of all of geminis apis and features

### D30. Pi-style ratatui TUI with toggleable Swarm view

Question: Interactive TUI UX: what terminal look-and-feel do you want for solo coding and swarms?

Answer: **(Recommended) Pi-style clean single-column streaming TUI (ratatui)** with a minimal status bar (model, thinking, tokens, host/VM, swarm badge), collapsible bash output blocks, '/tree' session navigator, and a toggleable Swarm view (roster + live message board + jump into any worker's transcript). Cost: stays clean for solo coding while making swarms first-class.

Not chosen:
- Scrollback-native inline terminal UI (renders into native terminal scrollback like Pi so native mouse scroll/copy always works, no alternate screen buffer). Cost: trickier layout for swarm drawers/overlays in Rust than full-screen ratatui, though ratatui inline viewports can approximate it.
- Multi-pane full-screen dashboard (always-visible sidebar of sessions & swarm workers + main transcript + live board pane). Cost: busier on smaller terminals, more layout state to maintain.

### D31. epsilon ssh workflow with auto-start and reconnect replay

Question: SSH remote VM workflow: how should connecting to SSHable VMs feel day-to-day?

Answer: **(Recommended) 'epsilon ssh <host> [path]' using your existing ~/.ssh/config** (ControlMaster, ProxyJump, agent): auto-starts the remote 'epsilon daemon' if not running, attaches your local TUI over an SSH stdio bridge, and auto-reconnects with missed-event replay after laptop sleep/Wi-Fi drops. Cost: expects 'epsilon' on the remote VM PATH (with an optional 'epsilon ssh --sync-bin' helper later).

Not chosen:
- Full auto-bootstrapper: 'epsilon ssh <host>' also automatically uploads a matching Linux 'epsilon' binary to the VM if missing before starting the daemon. Cost: adds cross-platform binary build/upload management to the CLI.
- Explicit/manual: you start 'epsilon daemon' on the VM yourself and connect via 'epsilon attach ssh://<host>/...'. Cost: simplest CLI, more manual friction when spinning up fresh VMs.

### D32. Daemon-managed persistent MCP CLI pool

Question: MCP CLI bridge lifecycle: how should 'epsilon mcp' manage MCP server processes?

Answer: **(Recommended) Daemon-managed persistent MCP pool** (stdio + Streamable HTTP/SSE configured in epsilon.toml / .epsilon/mcp.json): only server names/descriptions appear in context; agents inspect tools on demand ('epsilon mcp tools <server>') and call them ('epsilon mcp call <server> <tool> <json>') via bash with zero cold-start penalty and full stateful-server support. Cost: daemon owns MCP client connections and restarts.

Not chosen:
- Stateless per-call CLI bridge: 'epsilon mcp call' spawns the MCP server for one call and exits. Cost: zero daemon state, slow startup on every call and breaks stateful MCP servers (like browser/DB sessions).

### D33. Use hyperrepo directly for mounted worktrees

Question: Mounted worktrees (from hyperrepo): how should epsilon implement fast isolated worker worktrees?

Options shown:
- (Recommended) Built-in lightweight overlayfs worktree mounter behind a WorkspaceMounter seam (+ auto-delegate to 'hr' if present): on Linux VMs, mount kernel overlayfs (privileged or rootless user-ns) over a local read-only base checkout + linked git worktree gitdir (no FUSE/remote server needed; instant create, fork, and teardown; stock git works natively); on macOS, APFS CoW clonefile or plain 'git worktree add' fallback. Cost: small Linux mount module + Linux VM integration tests.
- Full lazy FUSE + overlayfs built directly into epsilon (like hyperrepo's snapfs reading directly from local git objects so any commit mounts instantly with zero base checkout). Cost: adds a FUSE server inside the coding harness.
- Delegate mounted worktrees to external 'hyperrepo' ('hr') when installed, and fall back to APFS clonefile (macOS) / plain 'git worktree add' (Linux) otherwise. Cost: zero mount syscalls in epsilon, requires installing hyperrepo on VMs separately.

Answer (free-text, verbatim):

> let's see if we can get hyperrepo good and use it directly

### D34. Native Gemini REST/SSE client foundation

Question: Going all-in on Gemini: which Gemini API capabilities should we design into epsilon's provider layer? (Multi-select)

Answer: **(Recommended) Native Gemini REST/SSE client (API key + Vertex AI ADC/OAuth)** preserving exact thought signatures, streaming thought summaries, configurable thinking levels/budgets, and structured function calling.

Not chosen (deferred or layered on top of the native client per `[D29]`):
- Explicit + implicit Context Caching (create/refresh CachedContent for shared system prompts, AGENTS.md/skills, and shared swarm read-only context prefixes so swarm workers share cached tokens)
- Gemini File API + full multimodal media support (rename/generalize view_image -> view_media supporting images, PDFs, audio, video via inline bytes or File API uploads)
- Gemini native server-side tools toggleable per session/turn (Google Search grounding, URL context, Code Execution) alongside local bash + view_media
- Gemini Interactions API (server-side stateful interactions / Deep Research) + Batch API ('epsilon batch' for cheap async bulk sweeps/evals)

Reading (interviewer note, non-owner text): Combine `[D29]` ("absolute maximum use of all of geminis apis and features") with `[D34]`: M1 delivers the native Gemini REST/SSE client (API key + Vertex AI ADC, thought signatures, thinking levels, streaming, function calling, retries/usage) while keeping the client layer cleanly structured to enable context caching, File API multimodal inputs, native server-side tools, and Interactions/Batch APIs without lowest-common-denominator abstractions.

### D35. Full swarm lifecycle and uncommitted-work protection in daemon

Question: Swarm lifecycle & safety: what swarm management behaviors should the daemon own directly?

Answer: **(Recommended) Full swarm lifecycle in daemon:** coordinator spawns/forks/kills workers (single or sharded '-1..-n'), optional built-in stall-monitor timer wakes coordinator if swarm stalls, and killing a worker unmounts/cleans its overlay worktree only after work is landed or explicitly force-killed (protecting uncommitted upper-dir work like hyperrepo). Cost: daemon tracks swarm roster, board log, and mounted worktree records across restarts.

Not chosen:
- Minimal swarm primitives in daemon: spawn, post, @mention wake-up, and kill only; stall monitoring and sharded spawns live in skills/scripts. Cost: slightly smaller daemon, less built-in safety around uncommitted worker mounts.

### D36. Single per-user daemon managing all workspaces and swarms

Question: Daemon topology per machine: should epsilon run one per-user daemon or one daemon per repository?

Answer: **(Recommended) One per-user daemon per machine (~/.epsilon/daemon.sock)** managing all workspaces, sessions, and swarms concurrently (JSONL sessions stored per-project under ~/.epsilon/sessions/<project>/, Pi-style), so one 'epsilon ssh <vm>' lets you inspect or jump between any session or swarm on that VM. Cost: daemon multiplexes per-project cwds, worktrees, and MCP pools.

Not chosen:
- One daemon per repository (.epsilon/daemon.sock inside each repo): complete per-repo process isolation, but you attach separately per directory.

### D37. Default Gemini model (2026-12-12)

Owner directive (verbatim):

> why does it default to ancient models
> rlook at the actual ones
> neon is good

Reading (interviewer note, non-owner text): Default model is `gemini-4-neon` (Gemini 4 Neon, default thinking level `high`, supporting `low`/`medium`/`high`/`xhigh` per `ai.google.dev/gemini-api/docs/models`), overriding the prior unratified `gemini-2.5-pro` implementation placeholder.

### D38. Default gcloud workspace Vertex AI authentication (2026-12-12)

Owner directive (verbatim):

> okay it is getting auth problems but we wanna auth it against or gcloud workspace

Reading (interviewer note, non-owner text): epsilon should authenticate directly against the local gcloud workspace (ADC `authorized_user` credentials and active gcloud project, defaulting Vertex AI location to `global`) without requiring `gcloud` on `PATH` or manual env exports.
