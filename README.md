# epsilon

**A native Rust coding-agent daemon for solo terminal coding, parallel copy-on-write git-worktree swarms, and multi-machine Personal Mesh across TUI, Rust/WASM WebUI, CLI, SSH, and iOS.**

Written from scratch in Rust (edition 2024, 15 crates, `MIT OR Apache-2.0`), `epsilon` runs a per-user persistent daemon that keeps sessions, background tasks, MCP servers, and multi-agent swarms alive as you switch between terminals, browsers, remote VMs, and mobile.

## Why `epsilon`?

1. **Strict 2-tool LLM core (`bash` + `view_image`) + CLI-bridged MCP pool.** Models receive only two tool schemas, keeping prompt overhead small and deterministic. MCP servers stay persistent in the daemon behind `epsilon mcp`.
2. **Autonomous multi-agent swarms + instant CoW worktrees.** Spawn isolated workers with copy-on-write workspaces (`hyperrepo` overlayfs auto-detected, with automatic `git worktree` fallback), durable threaded boards (`epsilon board`), structured Cards (`epsilon card`), and uncommitted-work salvage on teardown.
3. **Zero-trust Personal Mesh (`iroh` QUIC + SSH).** Link `laptop`, `dev-server`, `ephemeral-vm`, and `iphone` under a self-hosted Ed25519 Mesh CA with 1-command SSH pairing (`epsilon mesh pair`) and fail-closed receiver-side policy (`epsilon policy`).
4. **Calm 5-tier Attention Inbox + persistent Chief of Staff.** Triage decisions, approvals, and alerts from one unified inbox across TUI, loopback Rust/WASM WebUI (`epsilon web`), CLI (`epsilon inbox`), and the native SwiftUI iOS companion (`mobile/ios/`).
5. **Continuous self-reflection flywheel.** Zero-token session telemetry (`epsilon telemetry`) surfaces recurring failure patterns and verifies fixes without spending turn tokens on passive monitoring.
6. **Verifiable Rust internals.** A 15-crate downward-only workspace with lossless append-only JSONL tree sessions, lossless compaction, dual steering (`--mode steer|follow-up`), native Gemini REST/SSE and OpenAI Responses API clients, and deterministic seeded simulation (`epsilon-sim`).

## Architecture at a glance

```text
  Surfaces:   [ TUI ]  [ WASM WebUI ]  [ CLI ]  [ SSH ]  [ iOS ]
                 \           |            |        |       /
                  +----------+------------+--------+------+
                                     |  JSON-RPC (Unix socket / stdio)
                                     v
           +---------------------------------------------------+
           |     Per-User Daemon (~/.epsilon/daemon.sock)      |
           +---------------------------------------------------+
           | 2-Tool Loop | JSONL Trees | Swarms & Worktrees    |
           | Board & Cards | MCP Pool  | Inbox & Policy        |
           | Self-Reflection Telemetry & Reactive Schedules    |
           +-------------------------+-------------------------+
                      |                             |
                      v                             v
         [ Gemini & OpenAI APIs ]   [ Personal Mesh (iroh QUIC / Rendezvous) ]
```

## How `epsilon` compares

| Dimension | Typical CLI agent | `epsilon` |
| --- | --- | --- |
| Process model | Ephemeral per-terminal process | Persistent per-user daemon across TUI, WebUI, CLI, SSH, iOS |
| Tool surface | Dozens of bespoke JSON tools | Strictly `bash` + `view_image`; MCP bridged via `epsilon mcp` |
| Session history | Linear chat log lost on rewrite | Append-only JSONL tree with lossless compaction and steering |
| Parallelism | Manual tabs or ad-hoc shells | First-class swarms, CoW worktrees, board, Cards, salvage |
| Multi-machine | Copy-paste over raw SSH | Ed25519 Personal Mesh (`iroh` QUIC), SSH bridge, receiver policy |

## Install

Supported platforms: `aarch64-darwin`, `aarch64-linux`, `x86_64-linux`.

### Nix (recommended -- bundles CLI and WASM WebUI)

```bash
git clone <repo-url> && cd epsilon
nix profile install .
```

Installs both `bin/epsilon` and `$out/share/epsilon/epsilon_web_ui.wasm`. The flake also exports `overlays.default`, `nixosModules.default` (NixOS), `darwinModules.default` (macOS `nix-darwin`), and `homeManagerModules.default` (Linux systemd user service / macOS launchd agent), all enforcing runtime-only secret files outside `/nix/store`.

To provision a fresh Linux VM with Nix in one command, run `nix run <flake>#bootstrap -- --model <model> --env-file /path/to/0600.env` on the VM or push-bootstrap and pair from your workstation with `epsilon --ssh user@host mesh bootstrap --flake <flake> --label dev-vm --tier dev-server`.

### Cargo

```bash
git clone <repo-url> && cd epsilon
cargo install --path crates/epsilon-cli
```

For `epsilon web`, also build the WASM asset once: `cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release` (requires `rustup target add wasm32-unknown-unknown`; pass `--wasm target/wasm32-unknown-unknown/release/epsilon_web_ui.wasm`).

## 60-second quickstart

```bash
# 1. Configure a provider key (Gemini AI Studio, Vertex AI ADC, or OpenAI)
export GEMINI_API_KEY="your-key"        # or export OPENAI_API_KEY="your-key"

# 2. Check models (default is gemini-4-neon; override if your key uses another ID)
epsilon models
export EPSILON_MODEL="gemini-2.5-pro"   # or pass --model gpt-5 per command

# 3. Launch the interactive TUI (auto-starts ~/.epsilon/daemon.sock)
epsilon

# 4. Or drive headless runs, overview status, and loopback WebUI from any shell
epsilon run "Summarize this repository"
epsilon status
epsilon web --open
```

Ready to scale past one agent? Promote any solo session into a swarm coordinator or start a fresh swarm:

```bash
epsilon session promote <session-id> --swarm my-swarm
epsilon swarm create "Feature work"
```

## Safety model

`epsilon` executes agent shell commands without interactive per-tool confirmation prompts. Safety rests on mechanical isolation instead of click-through dialogs:

- **VM and worktree isolation**: run autonomous workloads inside dev VMs and isolate workers with `--workspace worktree`.
- **Uncommitted-work protection**: teardown checks dirty state and salvages uncommitted changes before removing a worktree.
- **Fail-closed remote execution**: inbound Personal Mesh dispatches obey local-only, mode `0600` policy (`~/.epsilon/inbound-policy.json`) and Attention Inbox approvals.
- **Loopback WebUI**: `epsilon web` binds strictly to `127.0.0.1` with a per-launch bearer token.

## CLI cheat sheet

| Area | Key commands |
| --- | --- |
| Solo coding | `epsilon`, `epsilon run`, `epsilon session list\|tree\|compact`, `epsilon task list\|status\|kill`, `epsilon patch --stdin` |
| Multi-agent swarms | `epsilon swarm create\|add\|status\|tree`, `epsilon board post\|tail`, `epsilon card ask\|respond\|await`, `epsilon session promote` |
| Remote & Personal Mesh | `epsilon ssh <host>`, `epsilon mesh init\|pair\|list\|revoke`, `epsilon policy show\|set`, `epsilon inbox list\|approve`, `epsilon cp`, `epsilon git-sync` |
| Extensions & ops | `epsilon status`, `epsilon web --open`, `epsilon mcp servers\|tools\|call`, `epsilon schedule once\|cron`, `epsilon telemetry status`, `epsilon daemon status\|upgrade` |

## Documentation & contributing

- **User & operator guides**:
  - [Quickstart](docs/guides/quickstart.md) -- install, providers, TUI/CLI sessions, steering, compaction, tasks, patching
  - [Swarms & worktrees](docs/guides/swarms-and-worktrees.md) -- parallel workers, `hyperrepo` / `git worktree`, boards, Cards, schedules
  - [Personal Mesh](docs/guides/personal-mesh.md) -- Ed25519 Mesh CA, `iroh` QUIC pairing, inbound policy, remote dispatch
  - [Surfaces](docs/guides/surfaces.md) -- TUI, Rust/WASM WebUI, Attention Inbox, Chief of Staff, SSH, and [iOS companion](mobile/ios/README.md)
  - [Skills, MCP & reflection](docs/guides/skills-mcp-and-reflection.md) -- skills, CLI-bridged MCP pool, zero-token telemetry flywheel
  - [Architecture guide](docs/guides/architecture.md) -- 5-layer primitives, daemon protocol, and [15-crate reference](crates/README.md)
- **Design authority & contributor rules**: [docs/README.md](docs/README.md) and [AGENTS.md](AGENTS.md).
- **Local checks**: `tools/verify fast` (Rust build/clippy/tests) and `python3 tools/check_docs.py .` (docs gate).

Dual-licensed under `MIT OR Apache-2.0`.
