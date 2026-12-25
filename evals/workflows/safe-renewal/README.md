# Evaluation-Only Safe Worker Renewal (`[D35]`)

Status: Proposed evaluation harness only. Nothing in this directory enables
automatic worker renewal in `epsilon` or changes daemon, CLI, or workspace
runtime behavior.

## Purpose

`policy.py` provides a pure, deterministic, strictly opt-in evaluator for
deciding whether an evaluation runner may start a fresh worker after verified
completion or an acknowledged `Handoff` Board card while preserving the prior
`Session` tree and old worktree (`[D35]`, see
[Agensh evaluation protocol](../../../docs/research/2026-12-25-agensh-evaluation.md)).

## Fail-Closed Contract (`[D35]`)

`evaluate_renewal(state, policy)` evaluates existing swarm, workspace
(`WorkspaceBackend` modes `inherit`, `worktree`, `fork`), and `Handoff` fields
and refuses renewal unless every precondition holds:

- Explicit opt-in is enabled (`policy.opt_in is True`).
- Worker state is non-live (`idle`, `waiting`, or `stopped`); live `working`
  turns are refused (`WORKER_LIVE`).
- Workspace has no uncommitted changes, untracked files, dirty flag, or
  unmerged commits unless an explicit verified preservation proof is supplied
  (`salvage_ref` or `worktree_snapshot` for dirty files; `clean_commit`,
  `salvage_ref`, or `worktree_snapshot` for unmerged commits).
- Either `verified_completion is True` or an acknowledged `Handoff` Board card
  (`card_kind == "Handoff"`, `acknowledged is True`, non-empty `artifact_id`
  and `acknowledged_by`) is present.
- Cooldown has elapsed (`seconds_since_last_renewal is None` or
  `>= policy.cooldown_secs`).
- Remaining budget ratio (`remaining / total`) is strictly above
  `policy.final_budget_ratio`.
- Every required field is present, well-typed, and finite (`bool` passed as
  `int` or `float` fails closed with `INVALID_NUMERIC_TYPE`).

All decisions return `preserve_session_tree=True` and `preserve_worktree=True`
so evaluation trials never destroy uncommitted worker state (`[D35]`).

## Proposed Evaluation Defaults

All defaults in `policy.py` are `(proposed)` evaluation-only settings (any
future production defaults remain `"TBD, measure first"`):

- `DEFAULT_OPT_IN = False` `(proposed)`: renewal is disabled unless explicitly
  opted in.
- `DEFAULT_COOLDOWN_SECS = 300.0` `(proposed)`: minimum elapsed seconds since
  the prior renewal.
- `DEFAULT_FINAL_BUDGET_RATIO = 0.15` `(proposed)`: refuse renewal when
  remaining budget is at or below 15% of total budget.

## Running the Offline Suite

```bash
python3 -m unittest discover -s evals/workflows/safe-renewal -v
```
