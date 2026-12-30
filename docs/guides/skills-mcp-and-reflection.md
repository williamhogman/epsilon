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
epsilon mcp call postgres query --args '{"sql": "SELECT count(*) FROM migrations"}'

# Or pipe complex JSON payloads cleanly via stdin
epsilon mcp call docs-search search --args - <<'EOF'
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

### Provider-neutral server-side tools (`--tool`)

Enable or disable provider server-side tools (`web-search` / `google-search`, `url-context`, `code-execution`) across `tui`, `ssh`, `run`, `session tools`, `swarm create`, `swarm add`, and `swarm model` using repeatable `--tool <NAME>` and `--no-tool <NAME>` flags:

```bash
# Run a grounded headless lookup
epsilon run "Compare the latest Rust 2024 edition lints." --tool web-search --tool url-context

# Toggle server-side tools on an existing session or swarm member
epsilon session tools --session sess-a1b2c3d4 --tool web-search --tool code-execution
epsilon session tools --session sess-a1b2c3d4 --no-tool code-execution
epsilon swarm model researcher --tool web-search --no-tool url-context --swarm auth-refactor
```

Implicit prefix caching and the built-in `view_image` tool cover context reuse and multimodal inputs without separate cache or file management commands.

## Continuous self-reflection flywheel (`epsilon telemetry`)

`epsilon` includes a built-in two-speed self-reflection loop that detects recurring harness or workflow defects without flooding your Attention Inbox or wasting tokens on healthy sessions.

### How the two-speed flywheel works

1. **Zero-token metrics capture (every session)**: When a session completes, the daemon computes deterministic `SessionMetrics` (turns, tool calls, tool errors, repeated failed commands, `sleep` calls, cache hit ratio, outcome) and appends them to a single private append-only log, `~/.epsilon/telemetry/sessions.jsonl` (strict `0700` directory, `0600` non-symlink file).
2. **Gated post-session reflection via `builtin:self-reflect`**: Based on the project's reflection policy, the daemon optionally spawns a fresh-context, strictly read-only session booted with the compiled-in `builtin:self-reflect` skill (`skills/self-reflect/SKILL.md`). The skill inspects `sessions.jsonl`, the session transcript, and open/recent Cards (`epsilon card list --json`) to handle deduplication, 24h post-fix cooldown, cross-session synthesis, and post-fix outcome verification:
   - Clean sessions exit quietly with `NothingNotable` and **zero** Cards emitted.
   - Evidence-backed defects emit structured Alert Cards to `@coordinator` or Question Cards to `@user`.
3. **Anti-recursion and untrusted-repo safety**: Every reflector session is stamped with `is_reflector=true` and sticky causal `no_recurse_inherited=true` provenance (`wake_depth <= 4`) so reflection sessions can never spawn recursive child reflectors. Reflectors always run the compiled-in `builtin:self-reflect` skill and never load untrusted repo-local `self-reflect/SKILL.md`.

### Runtime and per-project controls

- **Daemon toggle (`EPSILON_AUTO_REFLECT`)**: Auto-reflection is **enabled by default** in `epsilon daemon`. To disable automatic reflector spawning globally on a host, start the daemon with `EPSILON_AUTO_REFLECT=0` (also accepts `false`, `off`, or `no`).
- **Per-project policy (`--reflect`)**: Defaults to `on-anomaly`. Configure per project with `off`, `on-anomaly`, or `always`:
  ```bash
  epsilon project create api-service --repo ~/src/api-service --reflect on-anomaly
  epsilon project update api-service --reflect always
  epsilon project update api-service --reflect off
  ```

### CLI surface (`epsilon telemetry`)

```bash
# Inspect zero-token telemetry and reflection health (also shown in `epsilon status`)
epsilon telemetry status --project api-service

# List recent zero-token SessionMetrics (add `--anomalous` to filter anomalies)
epsilon telemetry sessions --project api-service --limit 25
epsilon telemetry sessions --project api-service --anomalous --json
```
