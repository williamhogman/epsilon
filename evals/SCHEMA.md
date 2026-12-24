# Epsilon Harness Eval Schema (v1)

This document defines the declarative `case.toml` specification and the
`epsilon-eval-report/v1` JSON scorecard schema.

## Declarative Case Format (`case.toml`)

Every eval case is discovered under `evals/suites/<suite>/` either as
`<case-id>.toml` or `<case-id>/case.toml`. Unknown fields are rejected
fail-closed (`deny_unknown_fields`).

### Common Top-Level Fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | string | yes | Globally unique kebab-case case identifier. |
| `suite` | `"contract" \| "visual" \| "trajectory"` | yes | Must match parent suite directory. |
| `category` | string | yes | Functional grouping (e.g. `durability`, `compaction`, `tui`, `swarm`). |
| `cost` | `"zero-cost" \| "live-llm"` | yes | Cost class (`trajectory` cases support `--mock` at zero cost). |
| `description` | string | yes | Concise single-line operator summary. |
| `scenario` | string | contract/visual | Scenario key dispatched by the Rust runner. |
| `timeout_secs` | integer | no | Optional per-case timeout hint. |

### Trajectory Section (`[trajectory]`)

Required when `suite = "trajectory"`.

| Field | Type | Description |
| --- | --- | --- |
| `workflow` | string | `"single"`, `"compaction"`, `"steer"`, `"background"`, `"swarm"`, or `"budget"`. |
| `project_max_tokens` | integer (optional) | Project-level token budget enforced by the isolated daemon. |
| `over_budget_followup_prompt` | string (optional) | Follow-up prompt expected to fail closed after budget exhaustion. |
| `retention_markers` | string[] (optional) | Exact substrings checked post-compaction for `compaction_retention`. |
| `retention_file` | string (optional) | Workspace-relative file inspected for `retention_markers`. |
| `grader` | string (optional) | Relative grader script path (default: `"grade.sh"`). |
| `[[trajectory.prompts]]` | table[] | Ordered turns: `text`, optional `mode` (`"normal" \| "steer"`), `compact_after` (bool), `steer_delay_ms` (u64). |
| `[[trajectory.swarm_workers]]` | table[] | Workers spawned in `swarm` workflow: `name`, `brief`, optional `workspace` (`"worktree" \| "inherit"`). |
| `swarm_reviewer_brief` | string (optional) | Brief for independent fresh-context `reviewer` worker (`--no-cached-content`). |
| `swarm_fix_worker` / `swarm_fix_prompt` | string (optional) | Targeted fix wake-up routed via `epsilon board post` after review. |
| `[[trajectory.mock_replies]]` | table[] | Deterministic loopback replies used only in `--mock` mode (`match_contains`, `bash_command`, `bash_background`, `text`, `delay_ms`, `prompt_tokens`, `output_tokens`). |

### Mechanical Grader Contract (`grade.sh`)

Graders run with `cwd = $EVAL_WORKSPACE` and receive:
- `EVAL_WORKSPACE`: isolated temp git repository after agent execution.
- `EVAL_HOME`: isolated temp `EPSILON_HOME`.
- `EVAL_TRACE`: JSON file containing `turns`, `total_tokens`, `tool_calls`, `tool_errors`, `tool_commands`, `session_ids`, `over_budget_rejected`, `compaction_retention`, and `swarm_overhead`.
- `EVAL_CASE_DIR`: source directory of the eval case.

Exit `0` means PASS; any non-zero exit fails the case with stdout/stderr attached to `failure_reason`.

## Scorecard Schema (`eval-report.json`, `epsilon-eval-report/v1`)

```json
{
  "schema_version": "epsilon-eval-report/v1",
  "generated_at_epoch_ms": 1735000000000,
  "git_commit": "dca166076698",
  "mode": "mock",
  "summary": {
    "total": 27,
    "passed": 27,
    "failed": 0,
    "errored": 0,
    "pass_at_1": 1.0,
    "harness_friction_rate": 0.0,
    "total_tokens": 4200,
    "median_tokens": 155.0,
    "p95_tokens": 620.0,
    "total_duration_ms": 9800,
    "median_duration_ms": 280.0,
    "p95_duration_ms": 1400.0,
    "compaction_retention": 1.0,
    "swarm_overhead": 0.2,
    "by_suite": {
      "contract": { "total": 12, "passed": 12, "failed": 0, "errored": 0, "pass_at_1": 1.0 }
    }
  },
  "cases": [
    {
      "id": "contract-http-400-no-blind-retry",
      "suite": "contract",
      "category": "retry-discipline",
      "status": "pass",
      "duration_ms": 320,
      "turns": 1,
      "prompt_tokens": 0,
      "output_tokens": 0,
      "total_tokens": 0,
      "tool_calls": 0,
      "tool_errors": 0,
      "harness_friction_rate": 0.0
    }
  ]
}
```

### Metric Definitions

- `pass_at_1`: `passed / total` across selected cases.
- `harness_friction_rate`: `sum(tool_errors) / sum(tool_calls)` (`0.0` when `tool_calls == 0`).
- `compaction_retention`: fraction of declared `retention_markers` retained verbatim after compaction (`0.0..=1.0`).
- `swarm_overhead`: coordinator token share of total swarm tokens (`coordinator_tokens / total_swarm_tokens`).
