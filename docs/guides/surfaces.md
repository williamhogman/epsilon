# Surfaces and daemon operations

Every `epsilon` interface is a stateless thin client attached to one persistent per-user daemon (`~/.epsilon/daemon.sock`). Because session trees, swarm boards, background tasks, and the canonical 5-tier Attention Inbox projection live inside the daemon and its replicated scope logs, you can start a task in the TUI on `laptop`, monitor workers in the local Rust/WASM WebUI, approve a remote dispatch from `iphone`, and script follow-up checks from the CLI without losing state.

For installation and first-run setup, see [Quickstart](quickstart.md). For swarm workflows, see [Swarms and worktrees](swarms-and-worktrees.md). For multi-node pairing and receiver policies, see [Personal Mesh](personal-mesh.md).

## Overview of the five surfaces

| Surface | Entry point | Transport | Best used for |
| --- | --- | --- | --- |
| **Interactive TUI** | `epsilon` / `epsilon tui` / `epsilon ssh <host>` | Local Unix socket or SSH stdio RPC with replay | Focused keyboard-driven coding, `/tree` branching, live swarm monitoring |
| **Local Rust/WASM WebUI** | `epsilon web` | Loopback HTTP/WebSocket (`127.0.0.1:8787`) | Visual 5-tier Attention Inbox triage, multi-node swarm overview, diff/card inspection |
| **Scriptable CLI** | `epsilon <cmd> --json` | Local Unix socket, `--ssh`, or Personal Mesh `--node` | CI pipelines, shell automation, agent self-invocation inside `bash` |
| **Native iOS Companion** | `mobile/ios/` (`EpsilonCompanion`) | HTTPS (or loopback HTTP for dev) via zero-knowledge Rendezvous | On-the-go Inbox approvals, Chief of Staff chat, glanceable mesh Pulse |
| **Persistent Chief of Staff** | `builtin:chief-of-staff` / `epsilon user-agent` | Replicated Mesh scope (`ScopeSyncLog`) | Cross-project coordination, delegation, and executive summaries |

## 1. Interactive TUI (`epsilon` and `epsilon ssh`)

Running `epsilon` (or `epsilon tui`) launches a minimalist `ratatui` terminal client designed to stay out of your way while streaming model thoughts, tool execution, and swarm activity:

```bash
# Attach to the current directory (creates or resumes a session)
epsilon

# Resume a saved session by ID
epsilon tui --session sess-a1b2c3d4
```

The Daemon saves each Session tree as append-only JSONL (ADR 0004).
In the TUI, `--session` resumes a session with its existing model.
`--model` applies only when creating a session (proposed).
`--persistent` enables OpenAI Persistent mode for polling and resuming
background responses by response ID (ADR 0013).

Core interactive TUI workflows:

- **Solo transcript**: Streams assistant output, reasoning blocks, and `bash` / `view_image` tool calls live. A steer message takes effect after the active tool finishes and skips the remaining unstarted calls in that batch. A follow-up waits for the turn to finish cleanly (ADR 0004).
- **Lossless `/tree` branching**: Type `/tree` inside the TUI to navigate the append-only JSONL session tree, jump to any earlier node, and explore an alternative branch without erasing prior history.
- **Session switching (`/sessions`)**: Type `/sessions` to jump between solo sessions, promoted coordinators, and worker sessions hosted by the daemon.
- **Live Swarm view**: Inspect worker states, active worktrees, and board messages in real time without leaving the terminal.

### Remote TUI over SSH (`epsilon ssh`)

To attach the local TUI directly to a daemon running on `dev-server` over SSH with automatic reconnect and sequenced RPC replay:

```bash
epsilon ssh user@dev-server /home/user/src/api-service
epsilon ssh user@dev-server --session sess-a1b2c3d4 --ssh-key ~/.ssh/id_ed25519
```

If your laptop sleeps or switches Wi-Fi networks, `epsilon ssh` reconnects and replays missed RPC events cleanly from the remote daemon's ring buffer.

## 2. Local Rust/WASM WebUI (`epsilon web`)

`epsilon web` serves a zero-JS-framework web dashboard compiled directly from Rust (`crates/epsilon-web-ui`) to `wasm32-unknown-unknown`. Because the UI renders strictly through typed Rust DOM APIs with no `innerHTML` string interpolation, untrusted agent output and board content are XSS-safe by construction.

### Security model

The local WebUI server fails closed on every network boundary:

- **Loopback only**: Binds strictly to `127.0.0.1:8787` (customizable via `--port <PORT>`, including `0` for an ephemeral OS port). Non-loopback binds are rejected.
- **Per-launch 256-bit capability token**: Each launch mints a fresh cryptographic random token (`?token=<hex>`) verified in constant time before upgrading WebSocket sessions.
- **Strict CSWSH `Origin` validation**: WebSocket upgrades accept only `http://127.0.0.1:<port>` or `http://localhost:<port>`, blocking Cross-Site WebSocket Hijacking from arbitrary browser tabs.
- **Bounded frames**: RPC frames in both directions are size-capped, and daemon Unix socket streams tear down cleanly on WebSocket disconnect.

Launch locally and open your default browser automatically:

```bash
epsilon web --open
epsilon web --port 8787 --json
```

> **Sharp edge: missing `epsilon_web_ui.wasm` returns HTTP `503 Service Unavailable`.**
> If the WebUI asset cannot be found next to the binary or under `share/epsilon/epsilon_web_ui.wasm`, `epsilon web` still starts the server but serves HTTP `503` with build instructions.
> - **Nix users**: The Nix flake package bundles the asset automatically at `$out/share/epsilon/epsilon_web_ui.wasm`.
> - **Cargo users**: Build the WASM bundle once or pass `--wasm <path>` explicitly:
>   ```bash
>   rustup target add wasm32-unknown-unknown
>   cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release
>   epsilon web --wasm target/wasm32-unknown-unknown/release/epsilon_web_ui.wasm --open
>   ```

> **Sharp edge: `epsilon web` explicitly rejects `--ssh`.**
> Running `epsilon --ssh user@dev-server web` fails closed because `epsilon web` is a strictly local loopback server. Use one of these two clean recipes to view remote `dev-server` swarms in your browser:
>
> **Recipe A (Preferred -- Personal Mesh):** Pair `laptop` and `dev-server` into your Personal Mesh (see [Personal Mesh](personal-mesh.md)), then run `epsilon web --open` locally on `laptop`. Your local daemon aggregates `dev-server`'s projects, swarms, and Attention Inbox items over mTLS QUIC with zero port forwarding.
>
> **Recipe B (Fallback without Personal Mesh):** Start `epsilon web --port 8787` on `dev-server`, note the printed `?token=<hex>` launch URL, and tunnel loopback port `8787` over SSH from `laptop`:
> ```bash
> # On dev-server:
> epsilon web --port 8787
>
> # On laptop:
> ssh -N -L 8787:127.0.0.1:8787 user@dev-server
> # Then open http://127.0.0.1:8787/?token=<hex> in your local browser.
> ```

## 3. Scriptable CLI (`epsilon ... --json`)

Every inspection and orchestration subcommand supports `--json` for predictable machine-readable output. Because `epsilon` agents themselves call the `epsilon` CLI inside their `bash` tool, every operational capability you use from your shell is equally scriptable in CI pipelines and autonomous workflows:

```bash
epsilon status --all-nodes --json
epsilon swarm status --swarm auth-refactor --json
epsilon card list --open --json
epsilon run "Summarize open test failures and exit." --cwd ~/src/api-service --json
epsilon run "Stop and focus on crates/auth first." --session sess-a1b2c3d4 --mode steer --json
```

## 4. Native iOS Companion App (`mobile/ios/`)

The native SwiftUI iOS Companion App (`dev.epsilon.companion`, iOS 17+) gives you calm, phone-sized supervision without raw hex logs or tiny terminal panes. All cryptography (Ed25519 signing, ChaCha20-Poly1305 AEAD, `#fragment` URI parsing) runs inside the shared Rust `epsilon-mobile-ffi` XCFramework rather than duplicated Swift crypto.

It focuses strictly on three tabs:

1. **Inbox**: The same 5-tier Attention Inbox (`NeedsApproval`, `Questions`, `AlertsAndUpdates`, `Snoozed`, `Resolved`) with on-device Ed25519 signing for remote dispatch approvals.
2. **CoS**: Outcome-first Chief of Staff chat that hides noisy execution traces behind an opt-in activity pill and supports 1-tap Card handoff.
3. **Pulse**: Glanceable mesh node status, active projects and swarms, and recent board highlights.

For macOS prerequisites, XcodeGen setup, and building the XCFramework via `./mobile/ios/scripts/build-ios.sh`, follow [mobile/ios/README.md](../../mobile/ios/README.md).

### End-to-end iOS pairing recipe

Pairing `iphone` requires three explicit steps so both transport privacy and cryptographic approval authority are satisfied:

**Step 1 -- Run or reach a zero-knowledge Rendezvous endpoint.**
The iOS Companion App communicates over **HTTPS** (or loopback HTTP for Simulator development) with a zero-knowledge Rendezvous endpoint (`epsilon bus serve-rendezvous`), **not** direct `iroh` QUIC. Expose `epsilon bus serve-rendezvous --bind 127.0.0.1:8080` behind your TLS reverse proxy (for example `https://rendezvous.example.com`) so the server only ever stores opaque ChaCha20-Poly1305 ciphertext envelopes.

**Step 2 -- Mint a `#fragment`-only pairing bundle and import it on iPhone.**
Generate an ephemeral or fresh 32-byte `SwarmKey` and write the `#fragment`-only `epsilon-pair://v1#...` URI atomically to a mode `0600` file (using `--out` ensures the secret is never echoed to terminal scrollback):

```bash
epsilon inbox pair-mobile \
  --url https://rendezvous.example.com \
  --swarm auth-refactor \
  --generate-key \
  --out ~/.epsilon/mobile-pair.uri
```

Open the pairing sheet in the iOS app and either scan a QR code generated from that URI or paste the URI into the masked `SecureField` (the field is scrubbed immediately on submission and stored exclusively in iOS Keychain).

**Step 3 -- Enroll the iPhone's Ed25519 public key as an `owner-device` (Mandatory for approvals).**

> **Sharp edge: mobile approvals fail closed unless the iPhone's key is enrolled as an `owner-device`.**
> The iOS app generates its own Ed25519 identity key inside the iOS Keychain. Pairing via `epsilon inbox pair-mobile` grants encrypted Rendezvous transport access, **not** Root CA approval authority. Copy the iPhone's public key (`PeerId`) shown in the app and enroll it in your Personal Mesh from `laptop`:
> ```bash
> epsilon mesh invite \
>   --peer <ios-ed25519-peer-id> \
>   --tier owner-device \
>   --label iphone \
>   --ttl 365d \
>   --out ./iphone-invite.json
>
> # Register the issued certificate with your local daemon peer store:
> epsilon mesh pair --cert-file ./iphone-cert.json
> ```
> Without `owner-device` enrollment, any approval signed on `iphone` is rejected fail-closed by receiving daemons.

## 5. Persistent Chief of Staff (`builtin:chief-of-staff` and `epsilon user-agent`)

The Persistent Chief of Staff is a mesh-scoped coordinator agent that tracks status across all your Projects and Swarms, answers executive questions, and delegates work on your behalf.

### Unified primitive (`epsilon agent spawn`)

Under the hood, Chief of Staff is simply an agent booted with the compiled-in `builtin:chief-of-staff` skill and an isolated non-repo workspace:

```bash
epsilon agent spawn \
  --name chief-of-staff \
  --skill builtin:chief-of-staff \
  --workspace isolated \
  --pin dev-server
```

Notice what `--pin` does and does not mean: `--pin <node>` sets **placement affinity** (which daemon executes the agent's turns). Durable conversation history and `memory/MEMORY.md` live in replicated scope logs (`ScopeSyncLog`), not trapped on a single host's disk.

### Backwards-compatible CLI shim (`epsilon user-agent`)

You can also initialize, inspect, migrate (with monotonic epoch fencing to prevent split-brain), and query Chief of Staff via `epsilon user-agent`:

```bash
epsilon user-agent init --server dev-server --model gemini-4-neon
epsilon user-agent status
epsilon user-agent ask "Which swarms have open blockers or pending approvals?"

# Migrate placement affinity to another server with an explicit epoch fence:
epsilon user-agent migrate --server laptop --expected-epoch 1
```

### Governance rules

Two strict invariants govern Chief of Staff across every surface:

1. **Never edits project repositories directly**: Chief of Staff operates in an isolated workspace (`~/.epsilon/scopes/<scope_id>/workspace`) and coordinates project work by posting on swarm boards or dispatching project-scoped workers.
2. **Never impersonates `@user`**: Every message or Card delegated by the owner through Chief of Staff carries explicit non-impersonating provenance: `--from chief-of-staff --delegated-by user`.

### Recover Project Chief of Staff follow-ups (proposed)

A Project Chief of Staff (`cos/<slug>`) has its own isolated home. The
[Daemon](../../crates/epsilon-daemon/src/state/driver.rs) refreshes memory
at turn start. Compaction can omit a later handoff from the active context
in that same turn. Even a current `## Status` digest can omit open work.

Confirm that the host and physical working directory match the pinned
node and isolated CoS home in trusted Project placement. Cross-check
`cos.home_dir` for the Project slug with
`epsilon cos status --project "${slug:?}" --json`. These steps assume
exclusive owner access throughout. They cannot protect against concurrent
changes, including those by another process running as the same user.

Use a trusted local reader in a private `bash` call.

1. Walk from a trusted root through the isolated home to the `memory`
   directory using `openat` with `O_DIRECTORY` and `O_NOFOLLOW` for each
   component. Match the home handle to the physical working directory.
   Reject untrusted ownership or permissions anywhere along the path.
2. Reject links and nonregular files. Open `MEMORY.md` once relative to
   the held directory with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`. Confirm
   with `fstat` that this is the same private regular file with one link.
   Buffer the entire file from that handle within a safe bound. Reject NUL
   or invalid UTF-8 anywhere. Before emitting any output, recheck all held
   handles and their directory entries for changes in identity or metadata.
3. Inspect `## Follow-ups` in bounded pieces from the validated buffer.
   Never reopen the pathname to count or filter bytes. Repeat validation
   for each new read. The [prompt](../../crates/epsilon-core/src/discovery.rs)
   includes up to 32 KiB of memory. A [Bash result](../../crates/epsilon-core/src/agent_loop.rs)
   can clip earlier, at 16 KiB by default.

If checks are unavailable, the path is unsafe or changing, or the read is
missing or incomplete, leave the path untouched. Skip updates and digest.
Use independent Project records to check the source, assignee and holds.
Defer affected actions. Reading a file grants no authority.

Only while safe, exclusive access continues, check `## Status` separately
with `epsilon cos digest --project "${slug:?}" --json`. This reads the path
again. Compare `memory_summary` with the full body and check `memory_stale`.
The [CoS store](../../crates/epsilon-core/src/user_agent.rs) caps each
Project summary at 512 bytes and snapshots `memory/MEMORY.md` for backup.
Keep open work and relevant owner preferences there, ahead of completed
history. Separate notes may be unavailable after migration.

The [Project CoS skill](../../skills/project-cos/SKILL.md) guides these
checks after resumption, compaction and handoff writes. The Daemon does
not enforce them.

## Zero-downtime daemon operations and self-upgrades

### Foreground, status, and graceful drain

Manage the local per-user daemon directly via `epsilon daemon`:

```bash
# Run in foreground (usually started automatically on first CLI/TUI call, or by systemd)
epsilon daemon --model gemini-4-neon

# Inspect running PID, socket, model, iroh relay mode, and active sessions
epsilon daemon status --json

# Gracefully drain in-flight turns and background tasks before stopping
epsilon daemon stop --drain --drain-timeout 30s

# Force stop if drain exceeds the timeout
epsilon daemon stop --drain --drain-timeout 30s --force
```

### Managed systemd service (`epsilon daemon install` and `uninstall`)

On any systemd-based Linux host (Debian, Ubuntu, Fedora, Arch, or NixOS), install and start a hardened `epsilon.service` directly from the CLI:

```bash
# Preview rendered unit and planned paths without modifying disk or calling systemctl
epsilon daemon install --service user --model gemini-4-neon --iroh-port 11204 --direnv auto --dry-run

# Install per-user systemd service (~/.config/systemd/user/epsilon.service),
# enable loginctl linger so the daemon survives SSH logout, and copy a 0600 env file
epsilon daemon install \
  --service user \
  --model gemini-4-neon \
  --iroh-relay public \
  --iroh-port 11204 \
  --direnv auto \
  --env-file ~/.config/epsilon/secrets.env

# Or install a system-wide unit (/etc/systemd/system/epsilon.service, requires root):
sudo epsilon daemon install --service system --user epsilon --group epsilon --env-file /etc/epsilon/secrets.env

# Stop, disable, and remove the unit (preserves ~/.epsilon state and daemon.env by default;
# pass --purge-env to remove the managed env file as well):
epsilon daemon uninstall --service user
```

Key guarantees of `epsilon daemon install`:

- **Private state and secrets**: creates `0700` state directories and a non-clobbering mode-`0600` `daemon.env` (use `--force-env` to rotate an existing file or `--env-stdin` to stream secrets over stdin). Rejects symlinks and any runtime path under `/nix/store`.
- **Survives logout**: enables `loginctl enable-linger` automatically in `--service user` mode (override with `--no-linger` or fail closed on error with `--strict-linger`).
- **Declarative Nix alternatives**: on NixOS, `nix-darwin`, or Home Manager, prefer the flake modules (`nixosModules.default`, `darwinModules.default`, `homeManagerModules.default`) documented in the [Quickstart guide](quickstart.md). On NixOS, `services.epsilon.web.enable = true` also runs the loopback Rust/WASM WebUI as a companion service alongside `services.epsilon` with all runtime paths (`homeDir`, `socketPath`, `environmentFile`, `joinCertFile`) validated strictly outside `/nix/store`.

### Upgrading a live daemon without drain deadlock

From an external shell outside any active agent session, `epsilon daemon upgrade --binary /path/to/new/epsilon` drains in-flight turns, stops the old daemon, starts the new binary, and verifies readiness.

> **Sharp edge: synchronous `epsilon daemon upgrade` inside an active session fails closed.**
> If an agent (or a shell running inside an agent's `bash` tool with `$EPSILON_SESSION` set) runs synchronous `epsilon daemon upgrade`, the daemon rejects it immediately. Otherwise, `daemon.drain` would wait forever for the active turn that is blocked waiting on the upgrade command.
>
> For in-session or autonomous upgrades, you **must** pass `--detached` and end the turn immediately afterward so the detached worker can drain, restart, and wake the session on the new daemon:
> ```bash
> epsilon daemon upgrade \
>   --detached \
>   --binary /path/to/new/epsilon \
>   --drain-timeout 30s \
>   --revive-session "$EPSILON_SESSION"
> ```
> Use `--no-revive` if you do not want the session woken automatically after restart, or `--revive-message "Verify daemon version"` to append a custom post-upgrade prompt.

Next, continue to [Skills, MCP, providers, and self-reflection](skills-mcp-and-reflection.md) to extend agents with declarative `SKILL.md` skills, persistent MCP servers, OpenAI/Gemini routing, and the continuous self-reflection flywheel.
