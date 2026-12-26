# Evaluation-Only Safe Worker Renewal (`[D35]`)

Status: Proposed evaluation harness only. Nothing in this directory enables
automatic worker renewal in `epsilon` or changes daemon, CLI, or workspace
runtime behavior.

## Purpose

- `policy.py`: deterministic, strictly opt-in evaluator deciding whether an
  evaluation runner may start a fresh worker after verified completion or an
  acknowledged `Handoff` Board card while preserving the prior `Session` tree
  and old worktree (`[D35]`, see
  [Agensh evaluation protocol](../../../docs/research/2026-12-25-agensh-evaluation.md)).
- `fixture.py`: `$0` offline paired compaction-vs-renewal workflow fixture
  exercising real git repositories, real git worktrees, real salvage refs, and
  JSONL `Session` tree preservation without daemons or credentials.

## Compaction control (proposed)

`project_compacted_context` follows
[`SessionTree::project_context`](../../../crates/epsilon-core/src/session_tree.rs)
(ADR 0004). Each append selects its entry as the head. A `branch_head` record
can select an earlier entry. The fixture checks IDs, parents and references
in append order, including on inactive branches. An invalid reference raises
`ValueError`. IDs must contain a character outside Unicode `White_Space`
and are compared verbatim. The fixture uses abbreviated entries and checks tree structure
only. It does not parse the full Rust payload schema.

Without a Compaction node the projection is the full active branch. Otherwise
it starts with the latest active Compaction node, then includes every other
active entry after its `replaces_through_id` in order. The seed projects
`ev-3` followed by `ev-2`. The metadata and replaced turn stay in the log
(`[D16]`).

## Fail-Closed Contract (proposed, `[D35]`)

`evaluate_renewal(state, policy)` enforces existing swarm (`MemberState`),
workspace (`WorkspaceBackend` modes `inherit`, `worktree`, `fork`), `Handoff`,
claim, cooldown, and budget guards, refusing renewal unless every condition
holds:

- Explicit opt-in is enabled (`policy.opt_in is True`) and the caller supplies
  both `policy.cooldown_secs` and `policy.final_budget_ratio` (missing or
  `None` thresholds when `opt_in=True` fail closed with `MALFORMED_POLICY`).
- Worker state uses live `MemberState` naming (`working`, `waiting`, `stopped`,
  `killed`): `working` fails closed with `WORKER_LIVE`, and unknown values such
  as `idle` fail closed with `MALFORMED_STATE`.
- Workspace has no uncommitted changes, untracked files, dirty flag, or
  unmerged commits unless an explicit preservation proof is mechanically
  verified against a real git repository at `workspace["repo_path"]` (ref
  exists via `git rev-parse --verify`, exact working tree matches for dirty
  salvage refs via a temporary `GIT_INDEX_FILE`, and `HEAD` is an ancestor of
  `ref` for unmerged commits). Unverified or missing refs fail closed with
  `PRESERVATION_PROOF_UNVERIFIED`.
- Either `verified_completion is True` (with `outstanding_work is False`) or a
  `Handoff` Board card acknowledged by a distinct successor
  (`acknowledged_by != worker["name"]`) is present. Self-acknowledged handoffs
  fail closed with `HANDOFF_SELF_ACKNOWLEDGED`; `outstanding_work is True`
  without a distinct acknowledged successor fails closed with
  `OUTSTANDING_WORK_WITHOUT_SUCCESSOR`; `duplicate_claim is True` fails
  closed with `DUPLICATE_CLAIM`.
- Cooldown and budget checks use exact `int` / `Fraction` / `Decimal`
  arithmetic (no lossy `float` casts and no uncaught `OverflowError`):
  `seconds_since_last_renewal` must be `None` or `>= policy.cooldown_secs`, and
  `remaining` must be strictly above `policy.final_budget_ratio * total`.
- The required state, worker, workspace (`mode`, `repo_path`,
  `uncommitted_changes`, `untracked_files`, `is_dirty`, `unmerged_commits`,
  `preservation_proof`), preservation proof, handoff, cooldown, and budget
  fields must be explicitly present. Omitting a required field fails closed
  with `MALFORMED_STATE`, and `bool` passed as an integer or float fails closed
  with `INVALID_NUMERIC_TYPE`.

All decisions return `preserve_session_tree=True` and `preserve_worktree=True`
so evaluation trials never destroy uncommitted worker state (`[D35]`).

### Git history in workspace snapshots (proposed)

`inspect_git_workspace` records the absolute, resolved checkout path in
`repo_path` and resolves `base_ref` once to the full `base_commit` ID.
Evaluation rejects a missing or noncanonical checkout path for snapshots
with a base. It checks the current `HEAD` against that commit, even if the
named ref has moved. Git reads commit parents without replacement refs,
grafts or the commit-graph cache for both the count and the ancestry proof.
Either a true `unmerged_commits`
flag or commits in `base_commit..HEAD` require proof covering the current
`HEAD`. A present base without a repository, an invalid commit ID or a failed
history check yields `MALFORMED_STATE`.

Legacy and synthetic snapshots can omit `base_commit`. They still rely on
`unmerged_commits` alone for history, so a clean commit after capture can go
undetected. Legacy relative paths depend on the caller's working directory.
Recapture a legacy snapshot against the intended checkout and base before
relying on it. The comparison assumes a trusted base and a quiescent checkout.
It cannot establish what previously occupied a moved branch or protect against
concurrent writes.

## Policy Defaults and Caller-Supplied Thresholds

- `DEFAULT_OPT_IN = False` `(proposed)`: renewal is disabled unless explicitly
  opted in.
- `cooldown_secs` and `final_budget_ratio`: caller-supplied required inputs
  when `opt_in=True` (`"TBD, measure first"`). This module defines no numeric
  threshold defaults.

## Running the Offline Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s evals/workflows/safe-renewal -v
PYTHONDONTWRITEBYTECODE=1 python3 evals/workflows/safe-renewal/fixture.py
```
