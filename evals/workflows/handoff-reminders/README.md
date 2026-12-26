# Which completed changes lack a Handoff?

**Proposed offline experiment** from the [Agensh study](../../../docs/research/2026-12-25-agensh-evaluation.md).
Automatic reminders stay off. The script runs only by explicit invocation.
It creates disposable Git repositories and worktrees with fixed synthetic
histories. It reads no user repository, Board or Session and starts no Daemon
or model. It has no connection to the default eval suites or gates.

Run from the repository root with Git and Python supporting `zip(strict=True)`.

```sh
python3 -IBS evals/workflows/handoff-reminders/handoff.py
python3 -IBS -m unittest discover -s evals/workflows/handoff-reminders -v
```

## Comparison (proposed)

Each arm starts from the same immutable observations with separate scripted
replies. **Silence** never reminds. **No prior post** reminds if the worker has
said nothing. **Verified change** reminds only for a qualifying turn.

A qualifying turn ended as completed, changed the assigned file and lacks a
current Handoff. Both the assignment base and turn start are compared with
the worker revision. Each net change must touch only `math_ops.py`. The
worker must still be at the settled revision with a clean index and worktree,
including untracked files. A separate merge into the pinned target must
contribute that file alone. The fixture runs division and caller checks on
the worker and actual staged merge, including signed zero. An unrelated
target edit can pass while a clean merge that breaks the caller fails.

A current [Handoff Card](../../../crates/epsilon-proto/src/card.rs) here is
open, responded or resolved, from `arithmetic` to `coordinator`, with the
checked branch, commit, tree and observed worker results. Summary text
alone carries no credit. Posts are in-memory examples, with no Card parsing,
routing or acceptance checks.

## Reading the comparison

The tab-separated rows show the decision and the recheck just before a
scripted response. A changed target is tested again. A new matching Card,
dirty worker or superseding commit can prevent a reply. All responses use
the same rules, including a refusal and deliberate duplicate and stale
publication faults.

- `qualifying` counts usable changes missing a current Handoff at decision.
  `reminders` counts scripted requests, including `off_target` requests on
  other turns. `deferred` counts failed rechecks and `declined` counts refusals.
- `current` counts usable changes covered at the end. `recovered` counts
  newly covered changes attributable to a reply. A Card arriving independently
  during the interval adds no recovery. `repeats` counts extra current replies
  and `stale` counts replies citing the earlier revision.

The prior-post strategy misses usable changes after an unrelated note or
obsolete Card. Both active strategies can spend a reminder just before the
target changes. The histories are ordered examples with fixed replies and
net path comparisons. They measure neither real wakes, model behavior,
cost or benchmark performance, nor concurrent safety or every intermediate
edit. Coordinator verification remains independent (ADR 0015).
