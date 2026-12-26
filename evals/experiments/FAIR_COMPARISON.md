# How can the best visible attempt miss a fix?

**Offline EXP-4 example (proposed).** The [script](fair_comparison.py)
uses Python 3 with `str.removeprefix`. Run it and its tests from the
repository root.

```sh
python3 -B -m evals.experiments.fair_comparison
python3 -B -m unittest evals.experiments.tests.test_fair_comparison -v
```

Each task has a single submission (S1), independent attempts (S2) and
an integrated team submission (M). All submissions are scripted. The
per-task totals count every attempt, selection, the coordinator, both
workers and the reviewer. The budget size and worker count mirror the
[EXP-4 manifest](manifests/exp-4-fair-team-controls.json). All charges are
synthetic integer inputs. Missing usage, aggregate overspend and exceeding
the S2 per-attempt cap each block comparison in the negative controls.

The [selector](controls.py) sees visible test counts, equal diff hygiene
and synthetic charges in its spend field. Its required `task_passed` flag
is always `False` during selection. Only then does the script run the
hidden check. Passing requires both visible and hidden checks.

- On `trim-spaces`, the first attempt wins the visible tie on spend but
  removes a tab. The second preserves it. Only the S2 hindsight upper
  bound credits that fix.
- On `remove-one-prefix`, the second attempt wins on visible checks.
  The team submission removes both leading `v` characters.

The script takes no arguments and runs no Agent, Daemon or benchmark.
It illustrates the [proposed comparison](../../docs/research/2026-12-25-agensh-evaluation.md)
without estimating performance, real costs or adoption. Live budgets and
decision thresholds remain "TBD, measure first".
