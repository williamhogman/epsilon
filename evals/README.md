# Epsilon Harness Evals

Self-contained, zero-external-dependency evaluation suite stored directly inside
the `epsilon` repository. Anyone with a fresh clone can list, run, and compare
harness evals with a single command (`./tools/eval`).

## Quickstart (Zero API Spend)

```bash
# 1. List all suites and cases (ID, layer, category, cost, description)
./tools/eval list

# 2. Run the full zero-cost deterministic suite (contract + visual + trajectory --mock)
./tools/eval run

# 3. Run one suite or a single case on demand
./tools/eval run --suite contract
./tools/eval run --suite visual
./tools/eval run --suite trajectory --mock
./tools/eval run contract-http-400-no-blind-retry

# 4. Compare two eval-report.json scorecards (Markdown or --json)
./tools/eval compare baseline.json candidate.json
./tools/eval compare baseline.json candidate.json --json --fail-on-regression
```

Reports default to `.epsilon-evals/eval-report-<epoch_ms>.json` (git-ignored) or
any explicit `--out <path>`.

## Comparing repeated trials (proposed)

Run the same selection with the same `--trials <K>` on each revision and save
the reports to separate paths. Each selected case produces one row per trial.
The default run and `--trials 1` omit `trial_index`. Repeated trials use
`trial_index` values from 1 through K.

`compare` pairs rows by case ID and optional `trial_index`. A single unindexed
run shares no pairs with a repeated run, even for the same cases. Those rows
appear as removed and added. For valid reports, `--fail-on-regression` exits 1
only when a paired baseline pass becomes a failure or error. If any baseline
pass lacks a match, stderr shows how many passes the check covered. Exit 0
can mean no rows were paired.

## Opt-In Live Model Runs (Trajectory Suite)

Live API calls NEVER run by default or in CI. To evaluate a real model on the
same isolated seed repositories and mechanical graders, pass `--live` along with
an explicit `--model` and hard `--max-tokens` cap:

```bash
./tools/eval run --suite trajectory --live --model gpt-5 --max-tokens 25000
./tools/eval run traj-01-multifile-bugfix --live --model gemini-4-neon --max-tokens 15000
```

Both `--model` and `--max-tokens` (> 0) are mandatory with `--live`; the driver
fails closed if either is omitted and configures a daemon-enforced project token
cap on the isolated sandbox.

## Suite Layers

| Layer | Directory | Cost | What It Verifies |
| --- | --- | --- | --- |
| L1 Contract | `evals/suites/contract/` | `zero-cost` | Real `epsilon` CLI + `epsilon-daemon` against a built-in loopback HTTP+SSE fault server (atomic patches, CAS durability, worktree guards, project caps across restart, steering, `fd 0` EOF, HTTP 400/503/Persistent retry rules, boot instructions, schedules, cross-swarm Board & `swarm wait`). |
| L2 Trajectory | `evals/suites/trajectory/` | `live-llm` (`--mock` default = 0 spend) | Real isolated git seed repos with strictly mechanical `grade.sh` checks covering tool ergonomics, compaction retention, mid-turn steering, background task hygiene, multi-agent Swarm + fresh-context review, and budget discipline. |
| L3 Visual | `evals/suites/visual/` | `zero-cost` | Real Ratatui `TestBackend` (`80x24` and `120x30`), `epsilon-web-ui` HTML/Markdown/Card DOM checks, and live `epsilon-web` HTTP CSP header assertions. |

## Adding a New Eval Case

See [SCHEMA.md](SCHEMA.md) for the exact `case.toml` and `eval-report.json` v1
contract.

1. For a **trajectory** case, create `evals/suites/trajectory/<case-id>/`:
   - `case.toml`: metadata, prompts, optional `retention_markers`, and deterministic `mock_replies` so `--mock` verifies all plumbing at zero cost.
   - `seed/`: minimal self-contained project files initialized into a fresh temp git repo per run.
   - `grade.sh`: executable bash script returning `0` on pass and non-zero on failure using only deterministic assertions (`EVAL_WORKSPACE`, `EVAL_HOME`, `EVAL_TRACE` env vars are provided).
2. For a **contract** or **visual** case, add `<case-id>.toml` in the matching suite directory and register its `scenario` handler in `crates/epsilon-cli/src/eval/contract_runner.rs` or `visual_runner.rs`.
3. Verify discovery and execution with `./tools/eval list` and `./tools/eval run <case-id>`.
