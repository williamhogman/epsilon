# Personal Mesh

`epsilon` connects your personal machines -- such as `laptop`, `dev-server`, `ephemeral-vm`, and `iphone` -- into a zero-trust **Personal Mesh**. Nodes authenticate mutually over `iroh` QUIC mTLS using certificates signed by an Ed25519 Root CA stored on your primary owner device (`~/.epsilon/mesh/ca.key`), while every receiving host enforces its own local, mesh-immutable execution policy (`~/.epsilon/inbound-policy.json`).

If you have not run a local swarm yet, start with [Swarms and worktrees](swarms-and-worktrees.md). For pairing the iOS Companion App, WebUI remote recipes, and daemon lifecycle, see [Surfaces and daemon operations](surfaces.md).

## Architecture overview

A Personal Mesh separates identity issuance, network transport, and execution authorization into explicit layers:

```text
                    +-------------------------------------+
                    | laptop (owner-device + Root CA)     |
                    | ~/.epsilon/mesh/ca.key              |
                    | ~/.epsilon/inbound-policy.json 0600 |
                    +---------+---------------+-----------+
                              |               |
           iroh QUIC mTLS     |               | HTTPS (ZK Rendezvous)
           (signed node cert) |               | + enrolled owner-device key
                              v               v
      +-----------------------------+   +---------------------------+
      | dev-server (dev-server)     |   | iphone (iOS Companion)    |
      | optional:                   |   | Keychain Ed25519 key      |
      | --can-enroll-ephemeral      |   | Inbox / CoS / Pulse       |
      +--------------+--------------+   +---------------------------+
                     |
                     | depth-2 delegated cert
                     | (project-scoped, short TTL)
                     v
      +-----------------------------+
      | ephemeral-vm (ephemeral-vm) |
      | scoped to --project <slug>  |
      | hard-blocked from auto      |
      +-----------------------------+
```

Three trust tiers exist in the Personal Mesh certificate hierarchy:

- **`owner-device`**: Your primary workstation (`laptop`) or enrolled mobile approver (`iphone`). Holds or is directly authorized by the Root CA.
- **`dev-server`**: Persistent build or development host (`dev-server`). Can optionally receive `--can-enroll-ephemeral` so it can mint short-lived depth-2 certificates for cloud or CI worker VMs without requiring `laptop` to be online.
- **`ephemeral-vm`**: Short-lived execution VM (`ephemeral-vm`). Always restricted to explicit `--project <slug>` boundaries, carries a short default TTL (`24h`), and can never be granted `auto` inbound execution on an owner device.

## Three remote-control planes

`epsilon` provides three distinct remote-control mechanisms. Mixing up `--ssh`, global `--node`, and subcommand `--node` is the most common source of remote-CLI errors. Use this matrix as your reference:

| Plane | Syntax | Transport | Capabilities | Fail-closed restrictions |
| --- | --- | --- | --- | --- |
| **SSH stdio tunnel** | `epsilon --ssh <host> <cmd>` (optional `--ssh-key <path>`) | SSH stdio NDJSON bridge to remote daemon | Full read/write RPC control over the remote daemon | Rejects local-only commands (`web`, `daemon`, `attach`, `ssh`, `patch`); requires explicit `--repo <path>` on `swarm create`; special-cases `epsilon --ssh <host> mesh pair` |
| **Global mesh read proxy** | `epsilon --node <label\|peer> <cmd>` | Personal Mesh `iroh` QUIC mTLS (`mesh.gateway.proxy`) | **Strictly read-only** inspection across paired peers | Fails closed on every mutation; cannot be combined with `--ssh`; blocks `task status --tail` on remote log paths |
| **Subcommand remote routing** | `epsilon swarm add ... --node <peer\|label>` (or `--node-selector <tag>`), `epsilon card respond <id> --node <peer\|label>`, `epsilon card snooze <id> --node <peer\|label>` | Personal Mesh `iroh` QUIC mTLS (`ALPN_DISPATCH` / `inbox.respond` / `inbox.triage`) | Explicit mutating remote dispatch and remote Card triage | Subject to receiver-side `~/.epsilon/inbound-policy.json` (`off`, `ask`, or `auto`) |

The exact set of commands permitted under global `epsilon --node <label|peer> <cmd>` is enforced at compile time (`ReadOnlyProxyMethod`):

- `status`
- `daemon status`
- `project list`, `project show`
- `swarm list`, `swarm status`, `swarm tree`
- `agent list`, `agent get`, `agent tree`
- `board tail`, `board threads`, `board open`
- `card list`, `card show`
- `session list`, `session open`, `session tree`, `session tools` (read-only inspection only; passing mutation flags fails closed)
- `task list`, `task status` (without `--tail`)
- `inbox list`
- `telemetry status`

Notice the flag position rule when dispatching or triaging over the mesh:

```bash
# Global --node BEFORE the subcommand -> read-only inspection
epsilon --node dev-server swarm status --swarm auth-refactor

# Subcommand --node AFTER the subcommand -> mutating remote dispatch or triage
epsilon swarm add worker-gpu --swarm auth-refactor --workspace worktree --node dev-server
epsilon swarm add worker-ci --swarm auth-refactor --workspace worktree --node-selector dev-server
epsilon card respond card-0193b100 --node dev-server --choice strict "Approved."
epsilon card snooze card-0193b100 --node dev-server --until 4h
```

## Step-by-step mesh setup

### 1. Initialize the Root CA on your primary owner device

Run `epsilon mesh init` once on `laptop`. This creates the Ed25519 Root CA at `~/.epsilon/mesh/ca.key` (`0600`) and issues a self-certificate for `laptop` (default validity `365d`):

```bash
epsilon mesh init --label laptop --ttl 365d
epsilon mesh status
```

### 2. Pair a server with one command over SSH (happy path)

If you already have SSH access to `dev-server` and `epsilon` is installed on both hosts, one command performs the entire mutual pairing handshake:

```bash
epsilon --ssh user@dev-server mesh pair \
  --label dev-server \
  --tier dev-server \
  --can-enroll-ephemeral \
  --project api-service \
  --ttl 30d
```

Under the hood, `epsilon --ssh <host> mesh pair` automates five steps:

1. Connects over SSH (supporting `--ssh-key`, `--ssh-port`, and `--ssh-user`) and reads the remote daemon's persistent `PeerId`.
2. Mints a signed invite token locally using your Root CA.
3. Calls `mesh.join` on `dev-server` so the remote daemon stores its signed node certificate and trusts your Root CA.
4. Registers both nodes' certificates and endpoint hints (`--direct-addr`, `--relay-url`) in each daemon's peer store.
5. Runs a live mutual mTLS QUIC verification check (`daemon.info` over `mesh.gateway.proxy`, skippable with `--no-verify` if the peer is temporarily firewalled).

### 2b. One-command remote host bootstrap (`epsilon bootstrap`)

To bootstrap a remote host and enroll it into your Personal Mesh in a single command from your primary workstation, run `epsilon bootstrap <user@host>`:

```bash
# Fast path when `epsilon` is already installed on the remote host (auto-initializes local Root CA if needed):
epsilon bootstrap user@dev-server

# Zero-Nix binary upload (streams local binary over SSH stdin with remote SHA-256 verification into ~/.local/bin/epsilon):
epsilon bootstrap user@fresh-vm --binary ./epsilon --label dev-vm --tier dev-server

# Nix flake install (also accepts $EPSILON_BOOTSTRAP_FLAKE):
epsilon bootstrap user@fresh-vm --flake <flake-ref> --label dev-vm --tier dev-server
```

`epsilon bootstrap <user@host>` runs four fail-closed steps with live progress on stderr (keeping stdout clean for `--json`):

1. **Probe remote host**: checks for an existing `epsilon` binary, Nix availability, remote OS/arch, and existing `~/.epsilon/daemon.env`.
2. **Install `epsilon`**: uses `--flake <ref>` / `$EPSILON_BOOTSTRAP_FLAKE`, uploads `--binary <path>` with SHA-256 verification (no Nix required), or reuses an already-installed remote binary.
3. **Install and start daemon service**: syncs your local mode-`0600` `~/.epsilon/daemon.env` over SSH stdin (never argv) if the remote host does not already have one, preserving any existing remote `daemon.env` unless `--force-env` is passed (override with `--env-file <path>` or skip with `--no-env`).
4. **Mutual Personal Mesh pairing and QUIC verification**: auto-initializes your local Root CA when uninitialized, pairs both nodes without copying `ca.key` off your owner device, and verifies live mutual mTLS QUIC connectivity (failing closed with non-zero exit and NAT/UDP/relay remediation if verification fails; pass `--no-verify` on restricted networks).

Unified SSH flags (`--user`, `--port`, `--key`, and opt-in first-contact `--accept-host-key`, which uses `StrictHostKeyChecking=accept-new` so changed keys still fail closed) work directly on `epsilon bootstrap`. You can also pass `--iroh-port <PORT>` (`1..=65535`) and `--direnv auto|on|off`. Legacy `epsilon --ssh user@fresh-vm mesh bootstrap ...` and on-host `epsilon bootstrap --local` (plus `nix --extra-experimental-features 'nix-command flakes' run <flake-ref>#bootstrap -- --env-file /path/to/0600.env`) remain supported.

Even after bootstrap and pairing succeed, `~/.epsilon/inbound-policy.json` on the remote host remains **fail-closed** (`off`) by default so no remote peer can execute work until you opt in explicitly on the receiving host:

```bash
# On the receiving VM (or over SSH), explicitly allow inbound dispatch from your owner device:
epsilon policy set --peer <laptop-peer-id> ask
```

### 3. Offline or air-gapped pairing fallback

When SSH is unavailable (or when enrolling a device such as an air-gapped build box or iPhone), pair using explicit token and certificate files:

```bash
# On the invitee (dev-server): print its persistent PeerId
epsilon mesh status

# On laptop (Root CA): mint a mode-0600 invite token file
epsilon mesh invite \
  --peer <dev-server-peer-id> \
  --label dev-server \
  --tier dev-server \
  --ttl 30d \
  --out ./dev-server-invite.json

# Transfer dev-server-invite.json out-of-band, then on dev-server:
epsilon mesh join --token-file ./dev-server-invite.json

# Register the signed node cert on laptop (from file or stdin):
epsilon mesh pair --cert-file ./dev-server-cert.json
```

When inviting an `ephemeral-vm` (from `laptop`, or offline from a `dev-server` granted `--can-enroll-ephemeral`), you must specify at least one `--project <slug>`:

```bash
epsilon mesh invite \
  --peer <ephemeral-vm-peer-id> \
  --label ephemeral-vm \
  --tier ephemeral-vm \
  --project api-service \
  --ttl 24h \
  --out ./ephemeral-invite.json
```

### 4. Verify mesh connectivity and cross-node project linking

Check local mesh health, inspect paired peers, and query a bird's-eye snapshot across all online nodes:

```bash
epsilon mesh status
epsilon mesh list
epsilon status --all-nodes
```

To ensure `laptop` and `dev-server` agree on the same `ProjectSlug` even when repositories live at different local paths, normalize the git remote URL with `resolve-slug`:

```bash
epsilon project resolve-slug \
  --repo ~/src/api-service \
  --remote git@example.com:org/api-service.git
```

> **Sharp edge: `--iroh-relay local` disables the live inbound iroh QUIC listener.**
> Passing `epsilon daemon --iroh-relay local` (or setting `EPSILON_IROH_RELAY=local`) puts the daemon in local-only offline testing mode and disables the inbound `iroh` QUIC listener. It does **not** enable LAN-only QUIC discovery between machines. For real multi-node Personal Mesh traffic, keep the default `--iroh-relay public` or point both nodes at a self-hosted relay URL (`--iroh-relay https://relay.example.com`).

### 5. Cascading revocation

If a host is lost, decommissioned, or suspected compromised, revoke it by `--peer` or `--cert-id`:

```bash
epsilon mesh revoke --peer <dev-server-peer-id>
# Or revoke a specific certificate ID:
epsilon mesh revoke --cert-id <cert-id>
```

Revocation cascades automatically: revoking a `dev-server` that held `--can-enroll-ephemeral` immediately invalidates every `ephemeral-vm` certificate minted under its delegated authority.

## Receiver-side execution policy

Authentication proves **who** sent a remote request; receiver-side policy decides **what** this machine allows them to execute. Each node reads its policy from `~/.epsilon/inbound-policy.json` (mode `0600`).

Crucially, `~/.epsilon/inbound-policy.json` is **local-only and mesh-immutable**. No remote peer, not even an `owner-device`, can modify a machine's inbound execution policy over the mesh.

### Default inbound policy

| Peer category | Default mode | Allowed modes | Notes |
| --- | --- | --- | --- |
| `default_unknown` | `off` | `off` | Unpaired or revoked peers are always rejected fail-closed |
| `default_dev_server` | `ask` | `off`, `ask`, `auto` | Remote dispatches queue in the local Attention Inbox unless set to `auto` or `off` |
| `default_ephemeral_vm` | `off` | `off`, `ask` | **`auto` is hard-blocked**: an ephemeral VM can never silently run code on your owner device |

Why is `ephemeral-vm` hard-blocked from `auto`? Short-lived build or cloud VMs routinely execute untrusted test suites, third-party dependencies, and external PR branches. Even if an `ephemeral-vm` is compromised during a build, it can at most submit an `ask` request that requires explicit owner approval on `laptop` or `iphone`, and by default (`off`) its inbound dispatches are rejected outright.

### Viewing and updating local policy

Run `epsilon policy` locally on the receiving machine (or over an explicit `--ssh` admin session):

```bash
epsilon policy show

# Allow automatic worker dispatch from dev-server on project api-service,
# require explicit approval from ephemeral-vm, and cap TTL and concurrency:
epsilon policy set \
  --dev-server ask \
  --ephemeral-vm ask \
  --project api-service auto \
  --peer <dev-server-peer-id> auto \
  --max-ttl 5m \
  --max-workers 4
```

## Attention Inbox versus Board Cards

Operators interact with two related CLI commands: `epsilon inbox` and `epsilon card`. Keeping their boundary clear makes triage fast:

- **`epsilon inbox`**: Manages **receiver-side remote dispatch approval requests** created when a remote peer hits an `ask` policy rule (plus mobile pairing URI generation):
  ```bash
  epsilon inbox list
  epsilon inbox list --all
  epsilon inbox approve appr-0193e100
  # Approve once and allow subsequent dispatches from this peer for the same swarm and project:
  epsilon inbox approve appr-0193e100 --for-swarm
  epsilon inbox deny appr-0193e100 --reason "Wait until release freeze ends"
  ```
- **`epsilon card`**: Manages **structured causal Board Cards** (`question`, `approval`, `handoff`, `review`, `artifact`, `alert`, `custom`) posted by agents inside swarms.

Across every user surface (CLI `epsilon status`, TUI, WebUI, and iOS Companion), `epsilon` projects both remote dispatch approvals and open Board Cards into one canonical **5-Tier Attention Inbox** (`InboxProjection`):

| Priority tier | What appears here | Typical operator action |
| --- | --- | --- |
| 1. **NeedsApproval** | Receiver-validated remote dispatch requests (`epsilon inbox`) and pending approval Cards | Approve (`--for-swarm` optional) or deny |
| 2. **Questions** | Open `question` Cards addressed to `@user` | Answer via `epsilon card respond` (or tap a choice in WebUI/iOS) |
| 3. **AlertsAndUpdates** | Open `alert`, `review`, `handoff`, and `artifact` Cards needing awareness | Inspect, resolve, or snooze |
| 4. **Snoozed** | Cards deferred via `epsilon card snooze <id> --until 1h\|4h\|1d` | Stays quiet until the timer expires or new causal activity wakes it automatically (opt out with `--no-wake-on-activity`, clear early with `--unsnooze`) |
| 5. **Resolved** | Completed, approved, denied, or cancelled items | Historical audit trail |

Because `CardTriage` snooze operations replicate through the causal `ScopeSyncLog`, snoozing a Card on `iphone` immediately moves it to **Snoozed** on `laptop`'s WebUI, TUI, and CLI, and any fresh reply from a worker wakes it cleanly across all surfaces.

## Low-level bus and self-hosted zero-knowledge rendezvous

Beneath Personal Mesh sits the Layer-1 `epsilon bus` primitive for peer identities, swarm-scoped join certificates, and self-hosted zero-knowledge rendezvous (used both for asynchronous store-and-forward diagnostics and as the transport bridge for the native iOS Companion App):

```bash
# Inspect this daemon's persistent Ed25519 peer ID
epsilon bus id

# Generate a 32-byte CSPRNG symmetric SwarmKey (written atomically 0600)
epsilon bus keygen --out ~/.epsilon/swarm.key

# Issue and verify a swarm-scoped Ed25519 join certificate
epsilon bus cert issue \
  --swarm auth-refactor \
  --peer <worker-peer-id> \
  --role worker \
  --project api-service \
  --ttl 4h \
  --out ./worker-join-cert.json

epsilon bus cert verify \
  --cert-file ./worker-join-cert.json \
  --transport-peer <worker-peer-id> \
  --swarm auth-refactor
```

### Running a self-hosted zero-knowledge rendezvous server

The rendezvous service stores only signed peer announcements and ChaCha20-Poly1305 AEAD ciphertext envelopes keyed by the `SwarmKey`. The server never sees plaintext messages, card bodies, or approval payloads:

```bash
# Bind on loopback for local development or reverse-proxy behind TLS for remote/iOS use
epsilon bus serve-rendezvous \
  --bind 127.0.0.1:8080 \
  --max-swarms 64 \
  --max-peers-per-swarm 32 \
  --max-envelopes-per-swarm 1024 \
  --max-concurrent-connections 128 \
  --json
```

Use the diagnostic rendezvous subcommands to verify reachability and end-to-end encryption against a running server:

```bash
epsilon bus rendezvous announce --url http://127.0.0.1:8080 --swarm auth-refactor
epsilon bus rendezvous discover --url http://127.0.0.1:8080 --swarm auth-refactor
epsilon bus rendezvous post --url http://127.0.0.1:8080 --swarm auth-refactor --key-file ~/.epsilon/swarm.key --text "ping"
epsilon bus rendezvous poll --url http://127.0.0.1:8080 --swarm auth-refactor --key-file ~/.epsilon/swarm.key
```

Next, read [Surfaces and daemon operations](surfaces.md) to connect the Rust/WASM WebUI, native iOS Companion App, and Persistent Chief of Staff to your Personal Mesh.
