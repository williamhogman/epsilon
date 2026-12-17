# Quickstart

This guide takes you from a fresh checkout to running interactive TUI sessions, headless CLI turns, session compaction, background tasks, and atomic file edits with `epsilon`.

## Supported platforms and prerequisites

`epsilon` supports three target platforms:

- `aarch64-darwin` (Apple Silicon macOS)
- `aarch64-linux` (64-bit ARM Linux)
- `x86_64-linux` (64-bit x86 Linux)

To build from source, install either:

- **Nix** with flakes enabled (recommended: packages both the CLI binary and the WASM WebUI asset with pinned toolchains), or
- **Rust** supporting edition 2024 (`cargo` and `rustc`), plus `git` and `bash` on your `PATH`.

## Installation

### Option A: Nix flake (recommended)

Clone the repository and either run `epsilon` directly or install it into your profile:

```bash
git clone <repo-url> && cd epsilon

# Quick smoke check without installing
nix run . -- --version

# Install bin/epsilon and share/epsilon/epsilon_web_ui.wasm into your Nix profile
nix profile install .
```

The Nix package compiles both `crates/epsilon-cli` (`bin/epsilon`) and `crates/epsilon-web-ui` (`$out/share/epsilon/epsilon_web_ui.wasm`), so `epsilon web` works out of the box with no extra build step.

#### Running on NixOS with `services.epsilon`

The flake exports `nixosModules.default` (also aliased as `nixosModules.epsilon`) to run a hardened systemd daemon on a `dev-server` or `ephemeral-vm`. Secret files must live at canonical absolute runtime paths outside `/nix/store` so secrets never enter the Nix store:

```nix
{
  imports = [ inputs.epsilon.nixosModules.default ];

  services.epsilon = {
    enable = true;
    homeDir = "/var/lib/epsilon";
    model = "gemini-2.5-pro";
    # Runtime-only paths outside /nix/store (mode 0600 recommended):
    environmentFile = "/run/secrets/epsilon.env";
    joinCertFile = "/run/secrets/epsilon-join.cert";
  };
}
```

### Option B: Cargo

Install the `epsilon` binary directly from the workspace:

```bash
git clone <repo-url> && cd epsilon
cargo install --path crates/epsilon-cli
```

If you plan to use the browser WebUI (`epsilon web`), also compile the Rust/WASM frontend asset once:

```bash
rustup target add wasm32-unknown-unknown
cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release
```

Pass the compiled asset explicitly with `--wasm`, or copy it next to your `epsilon` binary (or into `../share/epsilon/epsilon_web_ui.wasm` relative to `bin/epsilon`) so `epsilon web` discovers it automatically:

```bash
epsilon web --wasm target/wasm32-unknown-unknown/release/epsilon_web_ui.wasm --open
```

## Provider and model setup

`epsilon` talks natively to Google Gemini (AI Studio or Vertex AI) and the OpenAI Responses API directly from your machine or dev VM. The daemon reads provider credentials from its process environment at startup.

### Gemini AI Studio

Set `GEMINI_API_KEY` (or the fallback `GOOGLE_API_KEY`):

```bash
export GEMINI_API_KEY="your-api-key"
# Optional custom endpoint override (defaults to https://generativelanguage.googleapis.com):
# export GEMINI_API_BASE_URL="https://generativelanguage.googleapis.com"
```

### Gemini on Vertex AI (Application Default Credentials)

Set your project ID and location (`GOOGLE_CLOUD_LOCATION` defaults to `global`). Authenticate via a pre-supplied OAuth bearer token, a credentials file, or your local `gcloud` ADC profile (`~/.config/gcloud` or `CLOUDSDK_CONFIG`):

```bash
export GOOGLE_CLOUD_PROJECT="your-project-id"
export GOOGLE_CLOUD_LOCATION="global"
# Provide one of:
# export GOOGLE_OAUTH_ACCESS_TOKEN="ya29...."
# export GOOGLE_APPLICATION_CREDENTIALS="/path/to/adc.json"
```

### OpenAI Responses API

Set `OPENAI_API_KEY` (and optionally `OPENAI_BASE_URL`, defaulting to `https://api.openai.com`):

```bash
export OPENAI_API_KEY="your-openai-key"
# export OPENAI_BASE_URL="https://api.openai.com"
```

Model routing is automatic based on the model identifier:

- Identifiers matching `gpt-*`, `o1`, `o1-*`, `o3`, `o3-*`, `o4`, `o4-*`, `chatgpt-*`, or prefixed with `openai/` route to the native OpenAI Responses API client (the leading `openai/` prefix is stripped before sending).
- All other identifiers (including `gemini-*`, `models/gemini-*`, and Vertex AI `publishers/google/models/...`) route to the native Gemini client.

### Checking models and overriding the default model

List models visible to your configured Gemini credentials:

```bash
epsilon models
epsilon models --json
```

**Important default model note:** Newly created sessions default to `gemini-4-neon`. If your API key or project uses a different Gemini or OpenAI model ID, set `EPSILON_MODEL` before starting the daemon (or pass `--model` on individual commands):

```bash
export EPSILON_MODEL="gemini-2.5-pro"

# Or override per session / turn:
epsilon run "List the crates in this workspace" --model gpt-5
```

If you change environment variables after the daemon is already running, restart it so the daemon picks up the new environment (`epsilon daemon stop`, then run any `epsilon` command to auto-start it).

## First session: TUI and headless CLI

### The per-user daemon

Every `epsilon` surface is a thin JSON-RPC client connected to a single per-user daemon listening on `~/.epsilon/daemon.sock`. By default, running any CLI or TUI command auto-starts the daemon in the background if the socket is absent.

Key global flags and daemon controls:

- `--home <DIR>` (or `EPSILON_HOME`): override `~/.epsilon` state directory.
- `--sock <PATH>` (alias `--socket`, or `EPSILON_SOCK`): override the Unix socket path.
- `--no-autostart`: fail closed instead of spawning a daemon when the socket is missing.
- `epsilon daemon status`: inspect running daemon info, active default model, and uptime.
- `epsilon daemon stop [--drain]`: stop the daemon cleanly (add `--drain` to wait for in-flight turns and tasks).
- `epsilon daemon upgrade [--binary <PATH>]`: gracefully drain, stop, and restart with a newly built binary.

### Launching the interactive TUI

Run bare `epsilon` (or `epsilon tui`) inside any repository:

```bash
cd /path/to/your/repo
epsilon

# Optional flags:
epsilon tui /path/to/your/repo --model gemini-2.5-pro
epsilon tui --session <session-id>
```

Inside the TUI, type prompts normally or use built-in slash commands to navigate overlays:

- `/tree`: open the session branch tree overlay and switch active branches without losing history.
- `/sessions`: browse and resume any session managed by the daemon.
- `/swarm`: inspect an active swarm's roster, agent hierarchy, and durable message board.
- `/compact`: append a lossless compaction node to trim context length while preserving the full JSONL log.

### Running headless turns and dual steering

Use `epsilon run` (alias `epsilon prompt`) for scripting, CI checks, or steering an already-running session from another terminal:

```bash
# Start a fresh headless session in the current directory
epsilon run "Explain the workspace layout in 5 bullets"

# Target a specific directory, model, or machine-readable JSON stream
epsilon run "Run cargo test and report failures" --cwd /path/to/repo --model gpt-5 --json

# Send another turn to an existing session
epsilon run "Now add a unit test for empty input" --session <session-id>
```

When a session is mid-turn, `epsilon run --mode` supports **dual steering**:

- `--mode normal` (default): submit a standard turn when the session is idle.
- `--mode steer`: deliver a steering prompt immediately after the current tool call finishes so the agent changes course without waiting for the entire turn to wind down.
- `--mode follow-up`: queue a prompt to start automatically right after the active turn completes.

```bash
# Redirect a running turn at the next tool boundary
epsilon run "Stop refactoring the parser; focus only on the failing auth test" \
  --session <session-id> --mode steer

# Queue a follow-up step for when the active turn finishes
epsilon run "Run git diff --stat and summarize the changes" \
  --session <session-id> --mode follow-up
```

## Session trees, compaction, background tasks, and atomic patching

### Inspecting sessions and lossless compaction

Every session is stored as an append-only JSONL branch tree under `~/.epsilon`. Branching and compaction append new nodes instead of mutating or deleting past entries.

```bash
# List all sessions on the local daemon
epsilon session list

# Inspect a session snapshot or its full branch tree
epsilon session open <session-id>
epsilon session tree <session-id>

# Append a lossless compaction node (keeps the last N active-branch entries verbatim)
epsilon session compact --session <session-id> --keep-recent 12 --focus "auth bug fix"
```

You can also toggle native Gemini server-side tools or an explicit `CachedContent` prefix on a session at any time:

```bash
epsilon session tools --session <session-id> --google-search --url-context
epsilon session tools --session <session-id> --code-execution
epsilon session tools --session <session-id> --cached-content cachedContents/abc123
```

### Supervising background bash tasks

Long-running commands (test suites, dev servers, watchers) run as daemon-supervised background tasks that survive TUI disconnects and terminal closes:

```bash
# List all tasks, or only currently running tasks
epsilon task list
epsilon task list --running

# Inspect status and tail the last 40 lines of task output
epsilon task status <task-id> --tail 40

# Write text to a running task's stdin, or terminate it
epsilon task input <task-id> "y"
epsilon task kill <task-id>
```

### Deterministic atomic edits with `epsilon patch`

Because agents have only two LLM tools (`bash` and `view_image`), `epsilon patch` gives both agents and humans a clean, fail-closed way to apply exact multi-line edits from `bash` without fragile `sed` escaping.

Recommended raw block mode via `--stdin` (handles multiple files and multi-line edits cleanly):

```bash
epsilon patch --stdin <<'PATCH'
FILE: src/lib.rs
<<<<<<< SEARCH
pub fn greet(name: &str) -> String {
    format!("hi {name}")
}
=======
pub fn greet(name: &str) -> String {
    format!("hello, {name}")
}
>>>>>>> REPLACE
PATCH
```

For quick single replacements, use flag mode (add `--replace-all` to opt in when a pattern appears more than once; otherwise `epsilon patch` fails closed on ambiguity):

```bash
epsilon patch --file src/lib.rs --old "hi " --new "hello, "
```

`epsilon patch --stdin` also auto-detects JSON payloads when stdin starts with `{` or `[`.

## Safety model

`epsilon` runs agent shell commands without interactive per-tool approval prompts. That keeps long autonomous coding turns from stalling on confirmation dialogs, while placing safety at concrete, enforceable boundaries:

- **VM and worktree isolation**: run autonomous sessions inside disposable dev VMs and isolate parallel swarm workers with `--workspace worktree`.
- **Uncommitted-work salvage**: tearing down a worker worktree checks for dirty files and salvages uncommitted changes instead of silently deleting them.
- **Fail-closed remote dispatch**: remote peers on your Personal Mesh cannot run tasks on your machine unless explicitly allowed in your local-only, mode `0600` policy file (`~/.epsilon/inbound-policy.json`) or approved through your Attention Inbox.
- **Loopback WebUI**: `epsilon web` binds exclusively to `127.0.0.1` and requires a per-launch bearer token.

## Next steps

When a solo session grows into parallel workstreams, promote it directly into a multi-agent swarm coordinator without losing its history:

```bash
epsilon session promote <session-id> --swarm feature-auth --title "Auth refactor"
```

Continue through the operator guides:

- [Swarms and worktrees](swarms-and-worktrees.md) -- spawn parallel workers, copy-on-write `hyperrepo` / `git worktree` isolation, threaded boards, Cards, and reactive schedules.
- [Personal Mesh](personal-mesh.md) -- link `laptop`, `dev-server`, `ephemeral-vm`, and `iphone` over `iroh` QUIC with an Ed25519 Mesh CA and receiver-side policies.
- [Surfaces](surfaces.md) -- TUI workflows, Rust/WASM WebUI, Attention Inbox, Chief of Staff, SSH bridge, and mobile pairing.
- [Skills, MCP, and reflection](skills-mcp-and-reflection.md) -- declarative skills, persistent daemon MCP pool, and the zero-token telemetry flywheel.
- [Architecture](architecture.md) -- five-layer primitives, daemon JSON-RPC contract, and deterministic simulation.
