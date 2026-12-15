---
name: self-reflect
description: Read-only post-session harness self-reflection and scheduled cross-session synthesis with first-class NothingNotable outcome and evidence-backed Card routing.
---

# Two-Speed Self-Reflection (`epsilon`)

Use this skill in a fresh-context, strictly read-only reflector session to audit
a finished session transcript for real harness, tool, prompt, or workflow
defects (`[D79]`, ADR 0006, `PR-08`).

## Hard Rules (Read-Only & Zero Recursion)

1. **Strictly read-only**: NEVER modify source files, apply patches, create git
   commits, or mutate project workspaces.
2. **Hard zero-recursion invariant (`PR-08`)**: Reflector sessions carry
   persisted `SessionMeta.is_reflector = true`. Never spawn another reflector or
   trigger recursive reflection on a reflector session.
3. **Prefer `nothing_notable`**: A clean session is a success. Never invent
   nitpicks, speculative refactors, or style comments just to produce output.

## 1. Inspect Zero-Token Telemetry and Session Transcript

Review the target session's deterministic `SessionMetrics` and append-only JSONL
transcript:

```bash
epsilon telemetry sessions --session <session_id> --json
# Read the session JSONL directly (path provided in the reflector brief or under ~/.epsilon/sessions/)
cat <session_jsonl_path>
# Or query the daemon `session.open` RPC over stdio:
printf '{"id":1,"method":"session.open","params":{"session_id":"<session_id>"}}\n' | epsilon attach --stdio
```

Look for concrete, reproducible signals:

- **Harness or daemon bugs**: protocol errors, lock/drain faults, lost wakeups,
  spurious failures.
- **Tool friction**: repeated failed `bash` commands caused by ambiguous CLI
  flags, missing exit-code clarity, or broken defaults.
- **Flaky tests or polling loops**: `sleep` polling workarounds where an
  event-driven wait should exist, or nondeterministic test failures.
- **Prompt, skill, or context gaps**: missing instructions causing wasted turns
  or low prefix cache hit ratios (anomaly thresholds are proposed defaults,
  `"TBD, measure first"`).

## 2. Record `nothing_notable` When No Genuine Defect Exists (Preferred)

If the session executed normally, or any errors were ordinary user-code
compilation/test iterations rather than harness defects, record the first-class
`nothing_notable` outcome:

```bash
epsilon telemetry record \
  --session <session_id> \
  --status nothing_notable \
  --summary "Clean execution; no harness, tool, prompt, or workflow defects observed."
```

`nothing_notable` logs quietly to `<home>/telemetry/reflections.jsonl`, emits
**zero Cards**, and creates **zero board or Attention Inbox noise**.

## 3. Record `defects_found` Only for Evidence-Backed Defects

Only when concrete transcript evidence (exact command, exit code, and JSONL
`entry_id`) demonstrates a real harness, tool, test, prompt, or workflow defect,
record `defects_found` with 1..=16 structured findings:

- Route **mechanical harness, tool, or flaky-test bugs** to `"target": "coordinator"`
  (emits an actionable `[D78]` Alert Card to `@coordinator` on the swarm board).
- Route **prompt, skill, or design judgment calls** to `"target": "owner"`
  (emits a `[D78]` Question Card addressed to `@user`, projected into the
  Attention Inbox).

```bash
epsilon telemetry record \
  --session <session_id> \
  --swarm <swarm_id> \
  --project <project_slug> \
  --status defects_found \
  --summary "Repeated CLI flag error during patch invocation." \
  --finding-json '{
    "category": "tool_error",
    "defect_key": "tool_error:patch-positional-file-flag",
    "summary": "Agent passed positional path to epsilon patch instead of --file",
    "evidence": "ent-12: `epsilon patch foo.rs` exited 2 twice before `--help`",
    "target": "coordinator",
    "proposed_fix": "Document `epsilon patch --file <path>` concisely in system prompt."
  }'
```

Recommended lowercase category slugs: `harness_bug`, `tool_error`, `flaky_test`,
`prompt_gap`, `workflow_friction`. Supply a stable lowercase `defect_key`
(`^[a-z0-9][a-z0-9_.:-]*$`) when known (otherwise normalized deterministically
from `category` + `summary`): duplicate Cards are suppressed automatically while
an identical Card remains open or during the post-fix cooldown (proposed default
24h, `"TBD, measure first"`).

## 4. Flywheel Health, Post-Fix Outcome Verification, and Scheduled Synthesis

Inspect overall `[D82]` flywheel health and track whether landed fixes actually
eliminated recurrence (`[D4]` Verifiability):

```bash
epsilon telemetry status --project <project_slug> --json
epsilon telemetry mark-resolved --defect-key <key> --commit <commit_sha>
epsilon telemetry verify-outcomes --project <project_slug> --json
```

Configure or inspect recurring zero-token-gated cross-session synthesis
(proposed default cron `"0 */6 * * *"`, `"TBD, measure first"`):

```bash
epsilon telemetry schedule-synthesis --project <project_slug> --expression "0 */6 * * *"
epsilon telemetry synthesize --project <project_slug> --limit 200 --json
epsilon telemetry reflections --project <project_slug> --limit 100 --json
```

When scheduled synthesis fires, the daemon evaluates the zero-token gate first
over records strictly newer than the persisted synthesis watermark:

- If no new anomalous sessions or unresolved defects occurred, it logs
  `nothing_notable` quietly with **zero LLM tokens** and **zero Cards**.
- When a synthesis reflector does run, review `recurring_categories`,
  `anomalous_sessions`, `total_repeated_failed_cmds`, `total_sleep_calls`, and
  `avg_cache_hit_ratio`, and emit a single batched, non-duplicate set of `[D78]`
  Cards only for genuine systemic patterns.
