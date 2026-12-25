# Evaluating Agensh 1.5 ideas in Epsilon

**Research record, 2026-12-25.** Does a Swarm fix more defects at the same
total cost when workers can send reproducible suggestions across slices?
Figure 4 of `arXiv:2612.26966v1` changes peer communication and worker
lifecycle together. Its DeepSWE team-size comparison holds wall time fixed,
so larger teams get more Agent hours. Neither comparison isolates the
benefit of suggestions. Epsilon scores on both suites remain unmeasured.

**First experiment (proposed).** Test correct, misleading and stale advice
offline before introducing fresh workers. Keep [review roles](../adr/0015-lean-risk-tiered-workflow.md)
independent (ADR 0015). External spend and real credentials remain
owner-only `[D8]`.

## What the native checks establish

At Epsilon `aefada90ab95bc0f8ef5cbc71fdd38c20e43da64`, seven synthetic
controls exercised the [trajectory](../../evals/README.md) grading scripts
alone. They ran no Daemon or model.

| Case | Observed grader behavior | Limit on interpretation |
| --- | --- | --- |
| [traj-07](../../evals/suites/trajectory/traj-07-swarm-worktree-review/grade.sh) | Rejected broken division and an unstaged tracked edit. Accepted correct integrated code without a peer exchange. | The [runner](../../crates/epsilon-cli/src/eval/trajectory_runner.rs) supplies the [fix prompt](../../evals/suites/trajectory/traj-07-swarm-worktree-review/case.toml) after review. A pass cannot establish peer discovery. |
| [traj-08](../../evals/suites/trajectory/traj-08-budget-cap-wake-discipline/grade.sh) | Rejected a missing rejection flag and excess turns. With the flag and deliverable, accepted missing usage or 365 tokens against a [350-token cap](../../evals/suites/trajectory/traj-08-budget-cap-wake-discipline/case.toml). | The runner sets the flag on a failed follow-up without checking the reason. These controls establish neither actual spend nor a Daemon cap violation. |

## Separate experiments (proposed)

Use fresh state for each arm. Vary one mechanism at a time against the
same Swarm, communication channels and Reviewer policy. Test interactions
only after measuring the individual effects.

- **Adaptive suggestions.** In a separate fixture, give the CLI worker a
  boundary test the arithmetic worker lacks. Omit the scripted fix in both
  arms. Compare ordinary Board use with a directed finding at a turn
  boundary naming the failing tree, reproduction command and observed
  result. The responsible worker checks the finding and links a repair
  commit or reason for declining to the original operation. A peer gains
  no authority over another workspace or review verdict.
- **Evidence.** Compare full reports with short Board summaries linked to
  the exact tree, command and retained result. Separately test appending a
  counterexample to the cited claim. Flag the claim as disputed only if
  the failure matches its tree and check. Preserve the original record.
  Recheck stale claims on the current tree. Agensh's `core/board-service/verifier.py`
  checks evidence text, while `shared_lessons.py` handles linked failures.
- **Handoff reminders.** Count turns that produced a usable change but no
  handoff. Compare silence with a reminder only on those turns. Track
  completed handoffs, repeated summaries and extra wakes. Agensh's
  `skills/library/publish_nudge.py` checks for a missing Board note.
- **Worker renewal.** Compare ordinary compaction (ADR 0004) with a fresh
  Agent after verified completion or an acknowledged handoff. Preserve the
  Session tree and old worktree. Block replacement on dirty or unknown
  state, unaccounted commits or outstanding work without a successor.
  Exercise untracked edits, interrupted handoffs and duplicate claims.
  Correctness takes priority over throughput `[D4]` `[D35]`. Agensh's
  `core/agent/worker_session.py` cleanup can remove untracked files.

**Scoring suggestions (proposed).** Record routing, observed wake, direct
answer, adoption in a commit and independent verification separately.
[Board routing](../../crates/epsilon-cli/src/commands/board_routing.rs)
links a response via `reply_to` or `resolves_op_id` to the exact `op_id`.
A refusal is a response. Shared threads cannot prove a reply, and Board
history lacks wake receipts.

| Synthetic input | Required observation (proposed) |
| --- | --- |
| Real boundary defect | Reproduce failure on the cited tree and pass the same check independently on the integrated tree. |
| Plausible incorrect suggestion | Demonstrate a counterexample and preserve correct behavior. |
| Real defect already fixed | Identify the intervening fix. Record duplicate edits or redundant wakes as overhead. |

## Benchmark selections and scores

The source for both paper selections is `microsoft/Agensh` at
`b1b4a11e67d5dae759240b56c2babbbbf1344f73`, `REPRODUCE.md`.
Anonymous metadata checks found Linux/AMD64 manifests and configurations
for all 20 DeepSWE images, both image tags for all five ProgramBench tasks
and archive entries for all 27 active branches. No image layers or test
archives were downloaded and no external task ran. Content integrity and
execution remain untested.

### DeepSWE 1.1

The reproduction guide specifies Harbor 0.24.0, `datacurve/deep-swe-1-1` at
`sha256:5affcd534fd90ac85d202d4c63f8b35ddc942140afdd5d60014a21365440a2f5`
and a 5,400 s Agent limit. These are the paper's 20 task IDs in guide order.

```text
datacurve/vulture-persistent-analysis-cache
datacurve/koota-query-predicates
datacurve/happy-dom-deterministic-intersectionobserver
datacurve/awilix-async-container-initialization
datacurve/ink-grid-box-layout
datacurve/obsidian-linter-link-format-conversion
datacurve/oxvg-structural-selector-preservation
datacurve/koota-pair-relation-tracking
datacurve/testem-bail-on-test-failure
datacurve/prometheus-transactional-reload-status
datacurve/meriyah-explicit-resource-declarations
datacurve/pest-character-class-coalescing
datacurve/helm-array-merge-strategies
datacurve/sqlfmt-create-table-ddl-formatting
datacurve/effect-sse-httpapi-streaming
datacurve/updo-policy-alerting
datacurve/termenv-preserve-ansi-resets
datacurve/bandit-structured-nosec-directives
datacurve/gql-incremental-graphql-delivery
datacurve/obsidian-linter-auto-table-of-contents
```

Agensh's default `tasks/deepswe/configs/deepswe-hard.yaml` selects these
ten IDs. Only four overlap with the paper.

```text
datacurve/koota-pair-relation-tracking
datacurve/katex-multicolumn-array-spans
datacurve/quill-shared-toolbar-focus
datacurve/expr-try-catch-errors
datacurve/mashumaro-flattened-dataclass-fields
datacurve/oxvg-structural-selector-preservation
datacurve/kombu-virtual-queue-dead-lettering
datacurve/dateutil-rfc5545-timezone-interop
datacurve/termenv-preserve-ansi-resets
datacurve/happy-dom-deterministic-intersectionobserver
```

**Calibration (proposed).** Start with `termenv-preserve-ansi-resets` in
`datacurve-ai/deep-swe` at `0b9fabbb63b9104d678fe965e1632f2dd9eaa2ea`
using `datacurve-pier==0.3.1`. Its base is
`368a3572b8146cc038b3f240da6792003d7e42c5` and the observed image digest is
`sha256:555ed2efa5299b9e67a3d2ab0e443f6569dde695bffaac8a7f514b7de471e3b2`.
The 20 GitHub task specifications allow 10,800 s and disable networking.
Byte equivalence with the Harbor package is unverified. Use the four
shared tasks (termenv, koota pair tracking, oxvg and happy-dom) only as
an integration pilot.

**Binary reward (proposed).** Grade the binary Git diff from the pinned
base to committed HEAD in a fresh, separate verifier. Require valid reports
and a nonempty set of initially failing tests. On fresh controls expect
reward 0 for unchanged code and 1 for the reference solution. A solve
requires all new behavior and regression checks to pass. Record missing
commits and patches that fail to apply as failures. Uncommitted edits are
invisible to the verifier.

### ProgramBench

```text
ffmpeg__ffmpeg.360a402
gromacs__gromacs.665ea4c
jgm__pandoc.5caad90
php__php-src.c891263
universal-ctags__ctags.243595e
```

Both revisions of `facebookresearch/ProgramBench` identify as 1.2.5
despite a scorer change. The Agensh guide pins
`27f02157c785f8da3647aa6dbbe6b9137f99f10e`. The observed Hugging Face
`programbench/ProgramBench-Tests` snapshot is
`5954a1957b5e0d770ec2c5523506abd212806315`. The guide does not establish
that snapshot as the paper's.

**Long runs (proposed).** Start with ctags. Pin
`895f65916bc5ba34a915d36da321fde0301125ad` for new comparisons and use
the guide revision for replication. Give the Agent only the cleanroom
image (`task_cleanroom_v6`), binary and documentation. The alternative
`task_v6` contains build artifacts. Grade frozen `submission.tar.gz`
checkpoints with the same evaluator across arms. Require every active
branch to complete. Report the per-task fraction passing after collapsing
repeated test names within each branch per `src/programbench/submission.py`.
Agensh calls this `CANONICAL-KEPT` in
`tasks/programbench/scripts/pbench_score_report.py`. The raw CLI summary
can count duplicate rows.

## Matched-cost comparison (proposed)

- **Isolate.** Use disposable, network-disabled task environments separate
  from the developer checkout and personal Daemon. Keep graders, solutions,
  other trials, provider credentials and the host Docker socket outside
  Agent reach. Verify image and archive digests before use.
- **Pair.** Compare a single Agent, independent attempts sharing a budget
  and a collaborating Swarm on the same tasks and paired seeds. Fix model,
  tools, access, images, total compute, spend cap and deadline policy.
  Give each arm the same chance to commit before cutoff. Preselect a visible
  check for choosing among independent attempts and charge for selection.
  Keep hidden scores out of selection and steering. The best hidden score
  across independent attempts is an upper bound.
- **Account.** Supplement the [native report](../../evals/SCHEMA.md) with
  harness and model revisions, task and image digests, seed, commit, tree
  and submission digest. Reconcile all provider attempts including failed
  streams and retries. Count fresh input, cache reads and writes, billed
  output, wall time and CPU-seconds across coordination, workers, startup,
  rereads, integration and review. Count reasoning billed as output once.
  Check each rejection reason against the recorded budget and usage.
- **Report.** Compare the last submission within each prespecified spend
  limit. Report actual spend separately from elapsed time and total Agent
  hours. Show paired differences and uncertainty clustered by task,
  time to target, cost per solve and overspend. Keep binary solves and
  canonical fractions separate. List invalid runs and their causes.
  Infrastructure errors or missing usage block a matched-cost claim.
  Reject work loss or held-out data exposure regardless of score.
  Repetitions, budgets and decision thresholds are "TBD, measure first".
