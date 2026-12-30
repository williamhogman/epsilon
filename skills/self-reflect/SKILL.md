---
name: self-reflect
description: Read-only post-session harness self-reflection and cross-session synthesis using zero-token SessionMetrics and open Cards, with quiet NothingNotable exit and evidence-backed Card routing.
---

# Two-Speed Self-Reflection (`epsilon`)

Use this skill in a fresh-context, strictly read-only reflector session to audit
finished session transcripts for genuine harness, tool, test, prompt, or
workflow defects (`[D79]`, `[D82]`, ADR 0006, `PR-08`).

## Hard Rules (Read-Only & Zero Recursion)

1. **Strictly read-only**: NEVER modify source files, apply patches, create git
   commits, or mutate project workspaces.
2. **Hard zero-recursion invariant (`PR-08`)**: Reflector sessions carry
   persisted `SessionMeta.is_reflector = true` and sticky
   `no_recurse_inherited = true` (`wake_depth <= 4`). Never spawn another
   reflector or trigger recursive reflection.
3. **Prefer quiet `NothingNotable`**: A clean session is a success. If no
   genuine harness/tool/prompt/workflow defect occurred, finish quietly with a
   short `NothingNotable` summary and emit **zero Cards** and **zero Attention
   Inbox noise**.

## 1. Inspect Zero-Token Telemetry and Session Transcript

Read deterministic `SessionMetrics` from `<home>/telemetry/sessions.jsonl` and
the target session transcript:

```bash
epsilon telemetry status --json
epsilon telemetry sessions --session <session_id> --json
epsilon telemetry sessions --project <project_slug> --anomalous --limit 50 --json
cat <session_jsonl_path>
```

Look for concrete, reproducible signals:

- **Harness or daemon bugs**: protocol errors, lock/drain faults, lost wakeups,
  spurious failures.
- **Tool friction**: repeated failed `bash` commands caused by ambiguous CLI
  flags, missing exit-code clarity, or broken defaults.
- **Flaky tests or polling loops**: `sleep` polling workarounds where an
  event-driven wait should exist, or nondeterministic test failures.
- **Prompt, skill, or context gaps**: missing instructions causing wasted turns
  or low prefix cache hit ratios (thresholds are proposed defaults,
  `"TBD, measure first"`).

## 2. Deduplication, Cooldown, and Open-Card Check (Before Emitting Any Card)

Before posting any Card, inspect existing Cards in the target swarm or project:

```bash
epsilon card list --json
epsilon card list --open --json
```

Apply these anti-noise rules strictly:

1. **Open-Card dedup**: If an `open` or `responded` Card already covers the
   same root defect (`defect_key` or same normalized category + root cause), do
   **not** emit a duplicate Card.
2. **Post-fix cooldown (24h default, `"TBD, measure first"`)**: If a matching
   Card was `resolved` within the last 24 hours, suppress re-emission unless
   new post-fix `sessions.jsonl` records strictly after the resolution timestamp
   demonstrate concrete recurrence on a newer commit.

## 3. Quiet `NothingNotable` vs Evidence-Backed Card Emission

- **If no genuine defect exists** (or ordinary user-code edit/compile/test
  iteration explains the errors): state `NothingNotable: <concise reason>` and
  stop. Emit **zero Cards**.
- **If concrete transcript evidence** (exact command, exit code, and JSONL
  `entry_id`) demonstrates a real defect:
  - Route **mechanical harness, tool, or flaky-test bugs** to `@coordinator` as
    an Alert Card:
    ```bash
    epsilon card post \
      --swarm <swarm_id> \
      --kind alert \
      --to @coordinator \
      --title "Reflect: <short defect title>" \
      "defect_key=<category>:<slug> | evidence=<entry_id + cmd + exit> | proposed_fix=<concise fix>"
    ```
  - Route **prompt, skill, or design judgment calls** to `@user` as a Question
    Card (projected into the Attention Inbox):
    ```bash
    epsilon card ask \
      --swarm <swarm_id> \
      --to @user \
      --title "Reflect: <short question title>" \
      --choice "adopt=Adopt proposed change" \
      --choice "dismiss=Keep current behavior" \
      "defect_key=<category>:<slug> | evidence=<entry_id + summary> | proposed_fix=<concise fix>"
    ```

Recommended lowercase category slugs: `harness_bug`, `tool_error`, `flaky_test`,
`prompt_gap`, `workflow_friction`.

## 4. Cross-Session Synthesis, Outcome Verification, and Calibration

When invoked for periodic synthesis (e.g. via `epsilon schedule create`) or
ad-hoc health review:

1. **Aggregate recent sessions**: run
   `epsilon telemetry sessions --project <project_slug> --limit 200 --json` and
   `epsilon telemetry status --project <project_slug> --json`.
2. **Verify post-fix outcomes (`[D4]` Verifiability)**: compare resolved
   reflection Cards from `epsilon card list --json` against strictly newer
   `sessions.jsonl` rows (`recorded_at_ms > resolved_at_ms`):
   - **Verified non-recurring**: post-fix sessions exist and show no matching
     failure pattern.
   - **Recurred**: post-fix sessions repeat the same defect signature — post a
     single follow-up Card referencing the prior Card ID and fix commit.
   - **Awaiting sessions**: no post-fix sessions yet — do nothing.
3. **Threshold calibration**: once `>= 10` unique sessions exist for a project,
   inspect empirical `wall_ms`, `cache_hit_ratio`, and `tool_errors / tool_calls`
   distributions in `sessions.jsonl` before recommending any threshold changes
   (`"TBD, measure first"`).
4. If no systemic pattern or recurrence exists, exit quietly with
   `NothingNotable` and **zero Cards**.
