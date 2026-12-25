# Skills, MCP, providers, and self-reflection

`epsilon` keeps its built-in LLM tool surface deliberately tiny -- strictly two core tools (`bash` and `view_image`) -- while giving operators four composable extension mechanisms: declarative `SKILL.md` skills, a daemon-managed CLI-bridged MCP server pool, automatic multi-provider Gemini and OpenAI routing, and a continuous two-speed self-reflection flywheel.

For first-time setup, see [Quickstart](quickstart.md). For swarm workflows, see [Swarms and worktrees](swarms-and-worktrees.md). For surfaces and daemon lifecycle, see [Surfaces and daemon operations](surfaces.md), and for internal crate boundaries, see [Architecture](architecture.md) and [crates/README.md](../../crates/README.md).

## Declarative skills (`SKILL.md`)

A **Skill** is a directory containing a `SKILL.md` file whose validated metadata summary is injected into an agent's system prompt and whose full Markdown body is loaded on demand.

### Namespaces and precedence

Skills are strictly partitioned into three namespaces:

| Namespace | Location | Precedence | Trust level |
| --- | --- | --- | --- |
| `builtin:` | Compiled into the `epsilon` binary | Highest (cannot be shadowed) | Trusted built-in blueprints |
| `global:` | `~/.config/epsilon/skills/<name>/SKILL.md` | Overrides `repo:` on bare-name collision | Trusted user-local skills |
| `repo:` | `<repo>/.epsilon/skills/<name>/SKILL.md` | Lowest | Untrusted repository input (opt-in allowlist required) |

Four reserved built-in skill names can **never** be shadowed by repository-local `.epsilon/skills/` directories:

- `chief-of-staff`
- `self-reflect`
- `self-upgrade`
- `vm-bootstrap`

### Strict schema and size bounds

Every `SKILL.md` file is validated fail-closed before loading:

- **Frontmatter allowlist**: Only 8 keys are accepted in YAML frontmatter: `name`, `description`, `version`, `tags`, `author`, `license`, `triggers`, and `subscriptions`. Unknown keys fail validation.
- **Size caps**: Frontmatter is capped at **4 KiB** (`4096` bytes), the full Markdown body is capped at **32 KiB** (`32768` bytes), and the prompt-injected description summary is capped at **300** characters.

> **Security sharp edge: `repo:` skills require explicit local allowlisting.**
> Because cloning an unfamiliar repository should never silently execute arbitrary prompt or automation rules, `repo:` skills face three hard guards:
> 1. They are strictly **barred from `Mesh` scope** (for example, Chief of Staff will never load a `repo:` skill).
> 2. They are strictly **barred from reactive Board wake-up subscriptions**.
> 3. Executing a `repo:` skill inside a Project, Swarm, or Agent scope requires an explicit local mode-`0600` scope policy setting `allow_repo_skills: true` **and** naming the exact skill (`<name>` or `repo:<name>`) in `allowed_repo_skills`. Wildcards (`*`) are rejected fail-closed.

### Writing and attaching a global skill

Create `~/.config/epsilon/skills/release-audit/SKILL.md`:

```markdown
---
name: release-audit
description: Verify changelog entries, tag formatting, and cargo test pass status before cutting a release.
version: 1.0.0
tags: [release, verification]
author: user
license: MIT
---

# Release audit checklist

1. Run `git status --short` and verify the working tree is clean.
2. Run `cargo test --workspace` and capture the exact pass summary.
3. Confirm the version in `Cargo.toml` matches the proposed git tag.
4. Post a structured review card to `@coordinator` with command output evidence.
```

Attach one or more skills when spawning an agent via `epsilon agent spawn`:

```bash
epsilon agent spawn \
  --name release-auditor \
  --swarm release-v1 \
  --skill global:release-audit \
  --workspace worktree \
  --brief "Audit the release branch and post a review card to @coordinator."
```

## CLI-bridged MCP pool (`epsilon mcp`)

The MCP CLI bridge keeps the core tools limited to `bash` and `view_image` (ADR 0003). The daemon manages persistent connections to configured MCP servers.

The system prompt lists server names and descriptions even when no MCP tool runs. Inside `bash`, agents inspect schemas with `epsilon mcp tools SERVER --json` and invoke tools on demand with `epsilon mcp call` (ADR 0006).

### Configuration locations and strict schema

`epsilon` loads and merges two optional JSON files:

1. User-global config: `~/.config/epsilon/mcp.json`
2. Project-scoped config: `<workspace>/.epsilon/mcp.json` (overrides global entries on server name collisions; pass `--cwd <dir>` to resolve against a different workspace)

Both files are parsed fail-closed (`deny_unknown_fields`) under a top-level `"mcpServers"` object. Each server entry uses either `stdio` (`command`, optional `args` and `env`) or `streamable_http` (`url`, optional `headers`), plus optional `description`, `timeout_ms` (default `30000`, 30 seconds), and `initialize_timeout_ms` (defaults to `max(timeout_ms, 30000)` so short per-call timeouts do not starve cold server startup).

Example `~/.config/epsilon/mcp.json` configuring both transport types:

```json
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres", "postgres://127.0.0.1:5432/app"],
      "env": {
        "PGSSLMODE": "disable"
      },
      "description": "Read-only local PostgreSQL schema and query inspection",
      "timeout_ms": 30000,
      "initialize_timeout_ms": 45000
    },
    "docs-search": {
      "url": "https://mcp.example.com/v1",
      "headers": {
        "Authorization": "Bearer example-token"
      },
      "description": "Internal documentation search over Streamable HTTP",
      "timeout_ms": 15000
    }
  }
}
```

### Invoking MCP servers from the CLI

Inspect server health, search tool schemas with an optional substring filter, invoke tools with inline or stdin JSON arguments, and restart unhealthy servers:

```bash
# List configured servers and connection health
epsilon mcp servers --json

# List tools exposed by a server (optionally filtered by substring)
epsilon mcp tools postgres query --json

# Invoke a tool with inline JSON arguments
epsilon mcp call postgres query --json '{"sql": "SELECT count(*) FROM migrations"}'

# Or pipe complex JSON payloads cleanly via stdin
epsilon mcp call docs-search search --json - <<'EOF'
{
  "query": "inbound execution policy",
  "limit": 5
}
EOF

# Restart a crashed or hung persistent MCP server
epsilon mcp restart postgres --json
```

## Multi-provider routing and native Gemini API capabilities

`epsilon` ships native Rust HTTP/SSE clients for both Gemini and OpenAI and routes every request automatically based on the model identifier. A single swarm can assign Gemini models to some workers and OpenAI models to others with no extra gateway or proxy.

### Automatic model routing rules

| Model ID pattern | Routed provider | Required credentials / environment |
| --- | --- | --- |
| `gpt-*`, `o1`, `o1-*`, `o3`, `o3-*`, `o4`, `o4-*`, `chatgpt-*`, or `openai/*` | **OpenAI Responses API** (`POST /v1/responses`). With `--persistent`, `epsilon` polls and resumes background responses by response ID (ADR 0013). | `OPENAI_API_KEY` (optional `OPENAI_BASE_URL`) |
| All other IDs (default `gemini-4-neon`, `gemini-*`, `models/gemini-*`, Vertex AI `publishers/google/models/...`) | **Native Gemini REST/SSE** | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) for AI Studio, or Vertex AI ADC (`gcloud auth application-default login` / `GOOGLE_CLOUD_PROJECT`) |

When an explicit `openai/` prefix is supplied (case-insensitive), `epsilon` strips it before calling the OpenAI Responses API. Missing credentials for the selected provider fail closed with an error naming the exact missing environment variables.

Discover available Gemini models from your configured endpoint with:

```bash
epsilon models --json
```

### Native Gemini server-side tools

When targeting Gemini models, you can enable native server-side grounding and sandbox execution directly via flags supported on `tui`, `ssh`, `run`, `session tools`, `swarm create`, `swarm add`, and `swarm model`:

- `--google-search`: native Google Search grounding.
- `--url-context`: native URL Context retrieval.
- `--code-execution`: native Gemini server-side Code Execution.

```bash
# Run a grounded headless lookup
epsilon run "Compare the latest Rust 2024 edition lints." --google-search --url-context

# Toggle native Gemini tools on an existing session or swarm member
epsilon session tools --session sess-a1b2c3d4 --google-search --code-execution
epsilon session tools --session sess-a1b2c3d4 --no-code-execution
epsilon swarm model researcher --google-search --no-url-context --swarm auth-refactor
```

### Explicit prefix caching (`epsilon cache`) and Gemini File API (`epsilon file`)

For model IDs matching `gemini-4-*` or `models/gemini-4-*`, including the default `gemini-4-neon`, `epsilon` omits `cachedContent` from generation requests even when you pass `--cached-content`.

If your endpoint supports explicit caching for `gemini-2.5-pro`, you can request a `CachedContent` resource for a local API schema. Set `--file` to the path of your UTF-8 schema. The optional `--system-file` flag adds system instructions from a separate file.

```bash
epsilon cache create \
  --model gemini-2.5-pro \
  --ttl 3600s \
  --display-name "api-service-spec" \
  --file ./docs/api-schema.yaml \
  --json
```

To attach the cache, use the same model and replace `cachedContents/example123` with the full `name` from the JSON response. For `gemini-2.5-pro`, `epsilon` includes that name in the request's `cachedContent` field.

```bash
epsilon run "Summarize the API endpoints in the schema." \
  --model gemini-2.5-pro \
  --cached-content cachedContents/example123
```

The CLI also accepts `--cached-content` on `tui`, `ssh`, `session tools`, `swarm create`, `swarm add`, and `swarm model`. Use `swarm add --no-cached-content` to skip inheritance for a worker or `--clear-cached-content` on `session tools` or `swarm model` to detach a cache.

Find existing resources with `epsilon cache list`. Use the full resource name in `epsilon cache get NAME` to inspect a cache or `epsilon cache ttl NAME 7200s` to change its lifetime. Once no session or worker needs it, you can remove it with `epsilon cache delete NAME`.

For large multimodal inputs (PDFs, audio, video, or high-resolution screenshots), upload them through Gemini's resumable File API:

```bash
epsilon file upload ./architecture-diagram.png --display-name "arch-diagram" --json
epsilon file list
epsilon file get files/example456
epsilon file delete files/example456
```

## Continuous self-reflection flywheel (`epsilon telemetry`)

`epsilon` includes a built-in two-speed self-reflection loop that detects recurring harness or workflow defects without flooding your Attention Inbox or wasting tokens on healthy sessions.

### How the two-speed flywheel works

1. **Zero-token metrics capture (every session)**: When a session completes, the daemon computes deterministic `SessionMetrics` (turns, tool calls, tool errors, repeated failed commands, `sleep` calls, cache hit ratio, outcome) and appends them to `~/.epsilon/telemetry/sessions.jsonl` (strict `0700` directory, `0600` files).
2. **Gated post-session reflection**: Based on the project's reflection policy, the daemon optionally spawns a fresh-context reflector (`builtin:self-reflect`) that audits the transcript and appends a `ReflectionRecord` to `~/.epsilon/telemetry/reflections.jsonl`:
   - `nothing-notable`: recorded quietly with **zero** Attention Inbox Cards emitted.
   - `defects-found`: routes actionable structured Cards to the owning swarm or project.
3. **Anti-recursion and untrusted-repo safety**: Every reflector session is stamped with `is_reflector=true` and causal `no_recurse` provenance so reflection sessions can never spawn recursive child reflectors. Reflectors always run the compiled-in `builtin:self-reflect` skill and never load untrusted repo-local `self-reflect/SKILL.md`.

### Runtime and per-project controls

- **Daemon toggle (`EPSILON_AUTO_REFLECT`)**: Auto-reflection is **enabled by default** in `epsilon daemon`. To disable automatic reflector spawning globally on a host, start the daemon with `EPSILON_AUTO_REFLECT=0` (also accepts `false`, `off`, or `no`).
- **Per-project policy (`--reflect`)**: Defaults to `on-anomaly`. Configure per project with `off`, `on-anomaly`, or `always`:
  ```bash
  epsilon project create api-service --repo ~/src/api-service --reflect on-anomaly
  epsilon project update api-service --reflect always
  epsilon project update api-service --reflect off
  ```

### Full operational CLI loop

**1. Inspect flywheel health, session metrics, and reflection records:**

```bash
epsilon telemetry status --project api-service
epsilon telemetry sessions --project api-service --limit 25
epsilon telemetry reflections --project api-service --status defects-found
epsilon telemetry reflections --status nothing-notable --limit 10
```

**2. Record manual or agent reflections and run cross-session synthesis:**

```bash
# Record a clean reflection (emits zero Inbox Cards)
epsilon telemetry record \
  --session sess-a1b2c3d4 \
  --project api-service \
  --status nothing-notable \
  --summary "All tests passed on first run with healthy cache hit ratio."

# Compute a deterministic cross-session SynthesisDigest immediately
epsilon telemetry synthesize --project api-service --limit 100

# Schedule recurring zero-token-gated synthesis (default UTC cron: 0 */6 * * *)
epsilon telemetry schedule-synthesis \
  --expression "0 */6 * * *" \
  --project api-service

# Disable scheduled synthesis when no longer needed
epsilon telemetry schedule-synthesis --disable
```

**3. Record a resolution and check for later reports (proposed)**

`mark-resolved` has no `--project` filter. `--reflection-id` alone selects every finding in that reflection. `--defect-key` alone selects matching findings across Projects. Together they select only matches within that reflection. The command records the commit reference, sets the resolution time (defaulting to the Daemon's clock) and resets each selected finding's recurrence count.

```bash
# Inspect the findings and substitute the ID, key and fix commit below
epsilon telemetry reflections --project api-service --status defects-found --json
epsilon telemetry mark-resolved \
  --reflection-id refl-example \
  --defect-key repeated-cargo-lock-timeout \
  --commit a1b2c3d
```

`verify-outcomes` updates changed recurrence counts in `reflections.jsonl` by default. `--no-persist` leaves those counts untouched. `--json` exposes the full report.

```bash
epsilon telemetry verify-outcomes --project api-service --no-persist --json
```

`--project` filters both session metrics and reflections. Each entry in `report.outcomes` uses the latest resolution for a normalized defect key. Only records strictly after `resolved_at_ms` count.

| Status | Evidence |
| --- | --- |
| `recurred` | Another reflection reports the same key, even if there are no later session metrics. |
| `awaiting_post_fix_sessions` | No later session metrics or matching reflections. |
| `verified_non_recurring` | Later session metrics exist, but no matching reflection followed the resolution. |

`post_fix_sessions` counts only the latest cumulative snapshot per session ID. `post_fix_anomalous_sessions` counts those snapshots that meet the general `on-anomaly` criteria. An unrelated anomaly can coexist with `verified_non_recurring`. Each matching later reflection counts once toward `recurrence_count`.

The report cannot establish whether a session exercised the failing path. To test the fix, reproduce the original failure and rerun the same check with the same inputs on the fix commit (proposed).

```bash
# Compute zero-token quantile calibration tables once enough sessions exist (default min 10)
epsilon telemetry calibrate --project api-service --min-samples 10
```
