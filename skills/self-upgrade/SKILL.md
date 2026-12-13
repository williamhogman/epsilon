---
name: self-upgrade
description: Autonomously build and deploy a replacement local epsilon daemon binary using detached drain-and-restart with automatic post-upgrade session wake-up.
---

# Autonomous Local Daemon Self-Upgrade (`epsilon`)

Use this skill when an agent running inside a local daemon-hosted session needs
to upgrade the running `epsilon` daemon binary cleanly without deadlocking
`daemon.drain` (`[D63]`, `[D59]`, ADR 0006).

> Never run synchronous `epsilon daemon upgrade` against your own active local
> daemon from inside a daemon-hosted session: `daemon.drain` waits for your
> active turn (`active_drivers`) and `bash` command (`running_tasks`) to reach
> `0`, which would deadlock. `epsilon` fails closed on synchronous self-calls
> and requires `--detached`.

## 1. Verify Repository Health and Idle Swarm State

Before building or restarting the daemon:

1. Confirm `main` is green:

```bash
tools/verify full
```

2. Confirm `0` other swarm workers are active so no worker turns or background
   tasks are interrupted:

```bash
epsilon swarm status
```

## 2. Build the Release Binary

Compile the replacement `epsilon` binary from the verified checkout:

```bash
tools/dev cargo build --release -p epsilon-cli --bin epsilon
```

The resulting executable is located at `<repo-root>/target/release/epsilon` (or
`$CARGO_TARGET_DIR/release/epsilon` if `CARGO_TARGET_DIR` is set).

## 3. Schedule Detached Self-Upgrade

Invoke `epsilon daemon upgrade --detached` with the verified release binary and
your current session ID so the detached `setsid` worker wakes your session once
the replacement daemon is healthy:

```bash
epsilon daemon upgrade \
  --detached \
  --binary <path-to-release-epsilon> \
  --revive-session "$EPSILON_SESSION"
```

Optional flags:

- `--drain-timeout <DURATION>`: maximum graceful drain wait (default `30s`).
- `--model <MODEL>`: override the restarted daemon's default model (otherwise
  the running daemon's `default_model` is preserved automatically).
- `--revive-message <TEXT>`: append extra context to the post-upgrade wake-up
  prompt.
- `--no-revive`: opt out of automatic session wake-up.
- `--json`: emit machine-readable `{ "scheduled": true, ... }` metadata.

Pre-flight checks (binary existence, regular file, execute permission, and
local-only `--ssh` rejection) run synchronously before spawning the detached
worker, so invalid invocations fail immediately without touching the running
daemon.

## 4. Immediately End Your Turn

After `epsilon daemon upgrade --detached` exits `0`, **immediately end your turn
without calling any further tools**.

Once your turn yields (`active_drivers == 0` and `running_tasks == 0`):

1. The detached worker's `daemon.drain` completes cleanly.
2. The old daemon stops via `SIGTERM` and releases its lockfile.
3. The replacement binary starts and passes `daemon.info` readiness verification
   (`new_pid != old_pid`).
4. Your session is automatically woken on the new daemon with a
   `[daemon self-upgrade complete]` notice.

## 5. Post-Upgrade Verification and Diagnosis

When your session wakes on the upgraded daemon (or if you need to diagnose a
failed drain or startup), inspect the private upgrade log (`0600` inside `0700`
`~/.epsilon/logs`):

```bash
tail -n 50 ~/.epsilon/logs/upgrade.log
```

Confirm `stage=ready`, `stage=revive_ok`, and `stage=complete` show the
expected `old_pid -> new_pid` transition and target binary path.
