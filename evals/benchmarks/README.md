# Offline benchmark evidence

**Status (proposed).** These opt-in checks implement the
[offline acceptance experiments](../../docs/research/2026-12-25-agensh-evaluation.md).
A rejected run has no score. External spend and real credentials remain
owner-only `[D8]`. From the repository root, the standard-library tests run with

```sh
python3 -B -m unittest discover -s evals/benchmarks -v
```

## Harbor (proposed)

Use Harbor 0.24.0 with a trusted, disposable Linux environment. Provide Bash,
coreutils, `/opt/epsilon/bin/epsilon`, a clean `/app` and a scripted Responses
server on guest loopback. Keep external networking, credentials, graders,
solutions, host sockets and other trials outside the guest. The few path
checks cannot enforce that isolation.

```python
from harbor.models.agent.context import AgentContext
from evals.benchmarks.epsilon_agent import EpsilonAgent

agent = EpsilonAgent(
    logs_dir=logs, model_name="gpt-5", mock_port=port, max_tokens=cap, agent_timeout_sec=timeout
)
context = AgentContext()
await agent.setup(environment)
await agent.run(instruction, environment, context)
telemetry = context.metadata["epsilon_telemetry"]
log_path = logs / telemetry["log"]
```

This fixture uses a fresh Daemon home and Project and a single normal prompt.
It compares the downloaded bytes with a digest of the attempt ID and CLI
stdout from the same command. This detects a stale transfer under trusted
execution. A compromised guest could forge both. Only a complete, explicitly
accepted [CLI stream](../../crates/epsilon-cli/src/commands/tui_web.rs)
with matching session, turns and tool results supplies telemetry.

Within each turn, text and thought deltas must reproduce the
[stored parts](../../crates/epsilon-core/src/agent_loop.rs) in order.
Adjacent fragments can combine within an unsigned part. A
[signed thought](../../crates/epsilon-openai/src/wire.rs) matches one
whole delta, even when empty. This checks consistency within the CLI log.
It cannot verify opaque signatures or the provider's final payload.
Retries, steering and other event sequences outside this probe are unsupported.
Missing usage stays unknown and cost stays unset. The [adapter](epsilon_agent.py)
records Agent telemetry. It does not commit edits, collect patches or
grade tasks.

### DeepSWE 1.1 patch collection (proposed)

For the [20 selected tasks](../../docs/research/2026-12-25-agensh-evaluation.md),
each pinned `task.toml` lists the patch in `artifacts`. The `command` in
`[[verifier.collect]]` runs this diff in `/app`, where `<base>` stands for
the literal commit matching `metadata.base_commit_hash`.

```text
git diff --binary <base> HEAD > /logs/artifacts/model.patch
```

Git compares the committed trees. If `HEAD` has the base tree, collection
can succeed with an empty patch even when files are staged, modified or
untracked. After a commit, later uncommitted edits stay out of the patch.

Run this opt-in check only in disposable offline guests. Preserve the
worktree without automatically committing or discarding changes.

1. **Agent output.** Keep the accepted CLI log and telemetry for the attempt.
2. **Collection.** Record the task ID, base, `HEAD`, Git status and
   collector exit status. Require successful collection and a fresh
   artifact. Compare its SHA-256 with the digest at the verifier input.
3. **Outcome.** In a separate verifier, check the completed test reports
   against the expected IDs and `reward.json`. Keep verified test failures
   in the results. Leave collection errors, transfer failures, digest
   mismatches and incomplete verification ungraded.

## ProgramBench (proposed)

Use a trusted local Git checkout at the selected [pin](../experiments/controls.py).
`prospective` selects `895f6591` and `replication` selects `27f02157`. Both
report version 1.2.5. Select IDs independently of the result manifest.

### Inspect a selection offline (proposed)

From the Epsilon root, list the catalog, then supply the chosen IDs in order.
Set `checkout` to the checkout path and `first` and `second` to catalog IDs.

```sh
python3 -B -m evals.benchmarks.programbench_catalog \
  --checkout "$checkout" --mode prospective --list
python3 -B -m evals.benchmarks.programbench_catalog \
  --checkout "$checkout" --mode prospective --instances "$first" "$second"
```

[Inspection](programbench_catalog.py) uses the Python standard library and
Git with `--no-lazy-fetch` support. It checks `HEAD` and reads committed
data with replacement objects and lazy fetching disabled. The catalog
includes direct task directories with `task.yaml` and excludes `testorg__`
fixtures. Inspection runs no checkout code, tasks or graders.

For each selected ID, JSON shows any issues and, when available, the SHA-256
of `tests.json` and counts per active branch. Each branch needs a listed
result. An empty list blocks the task. An `only_ignored` branch still needs
a result for a listed test, which may be skipped. At least one branch per
task must have a non-ignored listed test.

Any blocked task, unknown ID, fixture or duplicate makes
`selection_metadata_complete` false and the command exits 1. Keep the
original selection when reporting gaps. Exit 0 means the catalog was listed
or the selected metadata met these checks. Neither outcome establishes
coverage in a run or yields a score. Invocation and checkout errors exit 2.

### Score a run (proposed)

Use an interpreter with ProgramBench dependencies and package metadata.

```python
from pathlib import Path
from evals.benchmarks.programbench import score_run

scores = score_run(
    Path("run/manifest.json"),
    checkout=checkout,
    mode="prospective",
    instances=["universal-ctags__ctags.243595e"],
)
```

The JSON manifest has exactly `evaluator_commit` (full pin) and `instances`
(an array). Each entry has these fields.

| Field | Required value (proposed) |
| --- | --- |
| `instance_id` | Selected task directory name |
| `instance` | Object with the same `instance_id` and exact `branches` from `src/programbench/data/tasks/<id>/tests.json` |
| `active_branches` | Unique array of all non-ignored branch names |
| `eval_sha256` | Lowercase SHA-256 of `<id>/<id>.eval.json` beside the manifest |

Every active branch needs listed results. Every non-ignored listed test
needs one pass or failure. Only ignored tests may be skipped. Duplicate
identities, branch errors and incomplete results invalidate the run.
At both pins the FFmpeg task's `tests.json` lists no tests on active
branches `ac2ea32e87c1` and `41cceff0142d`, so this check leaves it unscored.

Supply an unsplit `EvaluationResult` with exactly one successful
`results_read` log entry per active branch. Each needs its `branch`,
integer `returncode` of zero and pytest JUnit XML in `output`. Split log
sidecars, ambiguous retries, worker crashes and malformed reports invalidate
the run. When present, `run_tests` immediately precedes its report and may
exit with one for a recorded failure. The pinned parser must reproduce every
row, including ignored and unlisted tests and their `extra` fields, in any
order. `validate_eval` alone checks row coverage and cannot admit a score.

The returned fractions come from unchanged upstream `score_instance` on
private copies of the admitted files. Git supplies scorer source and task
metadata directly from the selected commit. The scorer retains its own
ignored and unlisted test rules. This checks file consistency, without
establishing which images, archives or evaluator produced the files, or
authenticating a mutually consistent pair of forged rows and logs.
