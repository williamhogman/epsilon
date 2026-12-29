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

#### Overlay (`overlays.default`)

Apply `overlays.default` in your Nixpkgs configuration to expose `pkgs.epsilon`:

```nix
{
  nixpkgs.overlays = [ inputs.epsilon.overlays.default ];
  environment.systemPackages = [ pkgs.epsilon ];
}
```

#### NixOS (`nixosModules.default`)

Import `nixosModules.default` (alias `nixosModules.epsilon`) to run a hardened systemd daemon on a `dev-server` or `ephemeral-vm`. All runtime paths and secret files must live outside `/nix/store`:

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
    iroh = {
      relayMode = "public";
      port = 11204;
      openFirewall = true;
    };
    web.enable = true;
    hyperrepo.enable = true;
    direnv.enable = true;
    direnvMode = "auto";
  };
}
```

#### Native macOS `Epsilon.app` and `nix-darwin` (`darwinModules.default`)

On Apple Silicon macOS (`aarch64-darwin`), you can launch or install the native SwiftUI `Epsilon.app` client directly from the flake:

```bash
nix run .#epsilon-macos
nix profile install .#epsilon-macos
```

With `nix-darwin`, import `darwinModules.default` and set `installMacApp = true` alongside the `launchd` daemon (`launchdMode = "user-agent"` for interactive developer machines or `"daemon"` for headless hosts):

```nix
{
  imports = [ inputs.epsilon.darwinModules.default ];

  services.epsilon = {
    enable = true;
    installMacApp = true;
    launchdMode = "user-agent"; # or "daemon"
    model = "gemini-2.5-pro";
    # Mode 0600 runtime file outside /nix/store:
    environmentFile = "/Users/ops/.config/epsilon/daemon.env";
    direnvMode = "auto";
  };
}
```

#### Home Manager (`homeManagerModules.default`)

For cross-platform per-user service management (systemd user service on Linux, launchd user agent on macOS), import `homeManagerModules.default`:

```nix
{
  imports = [ inputs.epsilon.homeManagerModules.default ];

  services.epsilon = {
    enable = true;
    model = "gemini-2.5-pro";
    environmentFile = "${config.home.homeDirectory}/.epsilon/daemon.env";
    iroh.relayMode = "public";
    direnvMode = "auto";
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

## Guided onboarding (`epsilon setup`, `epsilon doctor`, `epsilon init`)

The fastest path from install to a working session is the built-in onboarding trio:

```bash
# 1. Detect or save provider auth into mode-0600 ~/.epsilon/daemon.env and hot-reload the daemon
#    (pass --init inside a git repo to scaffold epsilon.toml and register the repo in one command)
epsilon setup

# Non-interactive CI / script mode (uses GEMINI_API_KEY / GOOGLE_API_KEY / OPENAI_API_KEY / Vertex ADC + GOOGLE_CLOUD_PROJECT):
export GEMINI_API_KEY="your-api-key"
epsilon setup --non-interactive --model gemini-2.5-pro

# 2. Scaffold a canonical checked-in epsilon.toml and auto-register the repository (idempotent; --no-register for offline/CI)
cd /path/to/your/repo
epsilon init

# 3. Run strictly read-only diagnostics across daemon, env permissions, auth, git, mesh, and WebUI
epsilon doctor
```

`epsilon setup` stores credentials atomically in `~/.epsilon/daemon.env` (mode `0600`, never echoing secret values), invokes `daemon.reload_config` so a running daemon picks up changes with zero restart, and fails closed if credentials or live `models.list` verification fail (use `--skip-verify` when offline). Re-running `epsilon setup` interactively shows currently configured providers and lets you add or update a second provider.

### Checked-in `epsilon.toml`

`epsilon init` creates a canonical `epsilon.toml` (`schema_version = 1`, strict unknown-field rejection, zero secrets, backwards-compatible with `.epsilon/worktree.toml` and `.epsilon/mcp.json`):

```toml
schema_version = 1

[project]
slug = "my-repo"
name = "My Repo"
# default_model = "gemini-2.5-pro"

[workspace]
default_mode = "worktree"
# copy = [".env.example"]
# symlink = [".venv"]
# setup = []

[mcp]
# config_path = ".epsilon/mcp.json"

[skills]
# paths = ["skills"]
```

Token budgets remain unset (unlimited) by default unless you explicitly add `[budget]` or update a project via `epsilon project update <slug> --max-tokens <N> --mcp-config <PATH> --skills-path <PATH>`.

### Chief of Staff (`epsilon cos`)

Use `epsilon cos` (backwards-compatible alias: `epsilon user-agent`) to coordinate across projects, swarms, and your Attention Inbox:

```bash
epsilon cos status
epsilon cos ask "Which swarms have open questions in my inbox?"
epsilon inbox list
```

## Provider and model setup

`epsilon` talks natively to Google Gemini (AI Studio or Vertex AI) and the OpenAI Responses API directly from your machine or dev VM. The daemon loads `~/.epsilon/daemon.env` (mode `0600`) plus its process environment at startup and supports zero-restart hot reload via `epsilon setup`.

### Enterprise HTTPS on macOS (proposed)

The daemon's OpenAI and Gemini clients trust the bundled WebPKI roots plus roots from the macOS Keychain. If the daemon starts with `SSL_CERT_FILE` or `SSL_CERT_DIR` set, those paths replace the Keychain as the source of additional roots. Certificate and hostname checks remain enabled.

If your network inspects HTTPS and your administrator supplies a trusted PEM bundle, set `SSL_CERT_FILE` to its absolute path in the daemon's launch environment.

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
- `epsilon daemon install [--service user|system]`: install and start a persistent daemon service (`systemd` on Linux; `launchd` LaunchAgent `~/Library/LaunchAgents/io.epsilon.daemon.plist` or LaunchDaemon on macOS), cleanly draining and handing off any detached daemon holding `daemon.sock` before starting the OS service.
- `epsilon daemon uninstall [--purge-env]`: stop and remove the background service (preserving `~/.epsilon/daemon.env` unless `--purge-env`).
- `epsilon daemon status`: inspect running daemon info, active default model, provider auth status, and counts.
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
- `--mode follow-up` queues a prompt until the active turn finishes cleanly.

```bash
# Redirect a running turn at the next tool boundary
epsilon run "Stop refactoring the parser; focus only on the failing auth test" \
  --session <session-id> --mode steer

# Queue a follow-up using the active session ID from epsilon session list
epsilon run "Run git diff --stat and summarize the changes" \
  --session sess-a1b2c3d4 --mode follow-up
```

`epsilon run` waits for the follow-up result. If you cancel the preceding turn or it ends with an unrecoverable model error, the daemon skips the queued follow-up and the command exits with a nonzero status.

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

You can also toggle native Gemini server-side tools on an existing session.

```bash
epsilon session tools --session <session-id> --tool web-search --tool url-context
epsilon session tools --session <session-id> --code-execution
```

With the default `gemini-4-neon`, `epsilon` omits `cachedContent` from generation requests. For `--cached-content`, see [model selection and explicit prefix caching](skills-mcp-and-reflection.md).

### Automatic `direnv` environment loading

When a repository uses `direnv` (`.envrc` or `.env`), `epsilon` can automatically load its allowed environment into every `bash` tool invocation while remaining strictly fail-closed:

- **Modes (`--direnv auto|on|off`)**: default is `auto` (use `direnv` when present on `PATH` and an `.envrc` is already allowed; skip silently when `direnv` is absent). Set `--direnv on` to require `direnv` and fail closed if it is missing or unallowed, or `--direnv off` to bypass `direnv` entirely.
- **Precedence**: `session (--direnv on run|tui|ssh)` > `swarm (swarm create --direnv)` > `project (project create|update --direnv)` > `daemon (epsilon daemon --direnv / $EPSILON_DIRENV)`. Background reflection sessions always run with `direnv` disabled.
- **Zero auto-allow**: `epsilon` never runs `direnv allow`. You must trust a repository's `.envrc` explicitly once with `direnv allow` in your shell; unallowed or modified `.envrc` files fail closed with a clear one-time notice.
- **Linked worktree inheritance**: isolated swarm worktrees (`git worktree` and `hyperrepo`) automatically inherit an already-allowed main-repository `.envrc` after SHA-256 verification without needing a fresh `direnv allow` per worker (see [Swarms and worktrees](swarms-and-worktrees.md)).
- **`epsilon` repository `.envrc`**: this repository ships a minimal `.envrc` (`use flake`) so running `direnv allow` once in your checkout gives both your shell and agent `bash` calls the pinned Nix devShell automatically.

Inspect active `direnv` status on the running daemon with `epsilon daemon status` (prints `direnv_mode` and `direnv_available`).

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
