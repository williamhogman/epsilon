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

**Metadata survey on 2026-12-25 UTC.** Anonymous checks found Linux/AMD64
manifests and configurations for all 20 DeepSWE images, both image tags
for all five ProgramBench tasks and archive entries for all 27 active
branches. This stage fetched no image layers or test archives and ran
no tasks.

**Offline checks on 2026-12-25 UTC.** Later checks used the four shared
DeepSWE task images, synthetic ProgramBench results and scripted responses
for a Harbor adapter probe. There were no live model calls or external
submissions. The ProgramBench and Harbor probes used the adapters from
Epsilon revision `26f12f6b072f08b6ffd94e7562894f5f62d9b42d`.

### DeepSWE 1.1

The reproduction guide pins Harbor 0.24.0 and `datacurve/deep-swe-1-1` at
`sha256:5affcd534fd90ac85d202d4c63f8b35ddc942140afdd5d60014a21365440a2f5`.
For `team-sizes-20`, the guide sets `deadline_seconds=5400` per task
attempt. All workers share this deadline. The clock runs while workers
wake in stages. These are the paper's 20 task IDs in guide order.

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

**Package comparison on 2026-12-26 UTC.** The GitHub codeload archive of
`datacurve-ai/deep-swe` at `0b9fabbb63b9104d678fe965e1632f2dd9eaa2ea`
and the pinned Harbor dataset listed the same 113 task names. For the
paper's 20 tasks only, matching files by task-relative path yielded 200
pairs. All 180 pairs other than `task.toml` matched in byte length and
SHA-256, including the reference patches and tests.

In all 20 `task.toml` pairs, only `agent.timeout_sec` differed (10,800 s
on GitHub and 5,400 s on Harbor). Every selected specification set
`verifier.timeout_sec` to 1,800 s and disabled networking.

All 20 `tests/test.sh` files had execute permission in the GitHub archive
and lacked it in the Harbor packages. The Harbor 0.24.0 verifier requests
`chmod +x` before running `.sh` tests (`harbor/verifier/verifier.py` and
`harbor/utils/scripts.py`). This comparison ran no tasks.

**Observed controls.** The GitHub repository specifies
`datacurve-pier==0.3.1`. The pilot ran the upstream collector and
verifier directly with loopback only. Patch collection used disposable
Linux guests under AMD64 emulation, as did verification for Happy DOM,
Koota and Termenv. Both Oxvg results below came from native Linux/AMD64
runs.

On all four shared tasks, the empty patch earned reward 0 and the
published solution earned 1. These controls cover four of the paper's
20 tasks. They provide no Epsilon Agent score. Each cell shows existing
and new test IDs passed, then the binary reward.

| Shared task | Unchanged base | Published solution |
| --- | --- | --- |
| Happy DOM | 9/9 and 0/14, reward 0 | 9/9 and 14/14, reward 1 |
| Koota pair tracking | 172/172 and 0/38, reward 0 | 172/172 and 38/38, reward 1 |
| Termenv | 87/87 and 0/35 recorded, reward 0 | 87/87 and 35/35, reward 1 |
| Oxvg | 62/62 and 0/6, reward 0 | 62/62 and 6/6, reward 1 |

Each task's `tests/config.json` pins the base commit. For Termenv, the
collected reference patch against `368a3572b8146cc038b3f240da6792003d7e42c5`
had SHA-256 `514ee3f7a8c6e0ed8049b195f1570537ea07c473f9fa73b3b9a02a0956016575`.

**Observed Linux/AMD64 image digests**

```text
Happy DOM  sha256:7133a09f0c5b4e9325b433e0fac31edc4946deff425dad755569dc21f41394f0
Koota      sha256:7a3afca50b7b8a2181ec2706f235ea85eebaa731500e9137c434a4190567ac27
Termenv    sha256:555ed2efa5299b9e67a3d2ab0e443f6569dde695bffaac8a7f514b7de471e3b2
Oxvg       sha256:fd0f7e9445802ca530dc3584278203424f7f0956626a653b70a7cb51082e47f9
```

**Native Oxvg pair.** Two fresh containers used the Oxvg image above,
clean base `1fd7fab851ecc975e008be0e3e279568ce4e2b51` and Rust 1.92.0.
Only `model.patch` differed among the verifier inputs. The reference
patch had SHA-256 `90cb591ba627b357411b384fad244d9994994ade202f5ca8dd0af09f89bbde47`.
In each run, JUnit XML, raw CTRF and the combined CTRF report agreed on
the status of all 68 unique IDs in `tests/config.json`. Only the six new
IDs changed from failed to passed.

Elapsed time for `tests/test.sh` alone was 125.819 s with the empty patch
and 266.604 s with the reference patch, both within the 1,800 s limit.
The host limited each container to two CPUs and 8 GiB of memory. The task
specified `storage_mb = 20480`, but the host enforced no disk quota. Both
final root filesystems were smaller than 4 GB. Peak disk use is unknown.

**Limits of the controls.** The earlier emulated Oxvg reference run
remains unscored. The verifier received the patch, then the host reached
its 1,800 s wall limit including guest startup. The log lacks a final
status or reward and cannot identify the command active at timeout.

- **Setup failures can yield a false zero.** Seven discarded runs,
  including three reference solutions, exited successfully with reward 0.
  All had missing results and zero passes on existing tests. Diagnostics
  included failed localhost resolution, an esbuild fault and a compiler
  startup fault.
- **Missing IDs count as failures.** A repeat of the unchanged Termenv
  control reproduced the score. The native log showed a build failure
  and `new-ctrf.json` was empty. The grader marked all 35 missing IDs
  failed. There is no evidence that 35 failing assertions ran.

**Offline acceptance checks (proposed).** Use the overlap only as an
integration pilot. Repeat both controls through the adapter before trials.
Admit a task for comparison only after its pair passes.

1. For each pinned task, leave a clean base unchanged in one guest and
   run `solution/solve.sh` in another. Collect `git diff --binary <base> HEAD`
   per `task.toml`. Match the collected patch hash at the input to
   `tests/test.sh` in a fresh verifier. Uncommitted edits are invisible.
2. Check completion, raw logs, native reports and `reward.json` against
   `p2p_node_ids` (existing) and `f2p_node_ids` (new) in `tests/config.json`.
   Require all existing IDs to pass on both controls and a nonempty new
   set with no passes on the base and all passes on the solution. Expect
   rewards 0 and 1 respectively. Record missing IDs separately from
   executed failures and retain diagnostics explaining any omissions.
3. Alter a valid control in separate copies. Drop the existing test
   report while retaining reward 0, replace the patch after hashing,
   or truncate the log before completion. Reject each copy. Leave
   infrastructure faults, unexplained gaps and incomplete pairs unscored.
   In a valid trial, count a missing commit or a submission that fails to
   apply as a failure. A solve requires every existing and new check to pass.

### ProgramBench

```text
ffmpeg__ffmpeg.360a402
gromacs__gromacs.665ea4c
jgm__pandoc.5caad90
php__php-src.c891263
universal-ctags__ctags.243595e
```

Both revisions of `facebookresearch/ProgramBench` identify as 1.2.5.
The Agensh guide pins `27f02157c785f8da3647aa6dbbe6b9137f99f10e`.
Revision `895f65916bc5ba34a915d36da321fde0301125ad` adds a filter for
expected tests. The observed Hugging Face `programbench/ProgramBench-Tests`
snapshot is `5954a1957b5e0d770ec2c5523506abd212806315`. The guide does
not establish that snapshot as the paper's.

**Observed scorer behavior.** Synthetic files exercised `score_instance`
in `src/programbench/submission.py` at both commits. A listed test passed
on the first active branch and another failed on the second. The first
branch also had an unlisted pass and an ignored failure. The adapter's
`CANONICAL-KEPT` scores matched direct calls to the scorer. The guide
revision scored 0.666667 and the later revision scored 0.5.

Each change below independently raised **both scores to 1**. The
manifest still claimed that both branches completed.

- The evaluation file omitted the second branch and its result.
- The instance metadata omitted the second branch.
- The evaluation file declared the second branch but omitted its result.
- A pass followed the failure under the same branch and test name.

**Offline acceptance checks (proposed).** Replay the control and each
mutation at both pins. Confirm the direct scores above. Before admitting
a score, reconcile unique instance IDs, active branches and expected
test identities across pinned task metadata, the manifest and actual
results. Reject all four mutations, duplicate instances, nonempty error
codes, empty results and mismatched evaluator commits. Keep complete
failed tests eligible. Retain the upstream scoring function unchanged.

**Long runs (proposed).** Start with ctags. Use the later revision for
new comparisons and the guide revision for replication. Give the Agent
only the cleanroom image (`task_cleanroom_v6`), binary and documentation.
The alternative `task_v6` contains build artifacts. Grade frozen
`submission.tar.gz` checkpoints with the same evaluator across arms.
Require every active branch to complete. Report the per-task fraction
passing after collapsing repeated test names within each branch.
Agensh calls this `CANONICAL-KEPT` in
`tasks/programbench/scripts/pbench_score_report.py`. The raw CLI summary
can count duplicate rows.

#### Universal Ctags cleanroom calibration

**Observed on 2026-12-26 UTC.** The offline check used the Linux/AMD64
image `programbench/universal-ctags_1776_ctags.243595e:task_cleanroom_v6`
at `sha256:a301e5f64fc31570a7c51c4fd62bd781fad3c6cdaf523b72a490ab112eadd27d`.
Both branch archives matched the SHA-256 values at the test snapshot
above. The image lacked `pytest-timeout`. With `PIP_NO_INDEX=1`, the
runner set `PIP_FIND_LINKS` to a directory containing the
`pytest-timeout` 2.4.0 wheel with SHA-256
`c42667e5cdadb151aeb5b26d114aff6bdf5a907f176a007a30b940d3d865b5c2`.

Each fresh guest checked the bundled executable with `--version`, saved
it, extracted one branch and installed either the saved executable or the
image's `/bin/false` as a stand-in. The runner requested one xdist worker
and replaced `--timeout-method=thread` with `--timeout-method=signal` in
`eval/run.sh` as both upstream revisions do. Testing the binaries directly
bypassed the submission build and container scheduler. No Epsilon Agent
ran and no solution was submitted.

Each pair of branches reported all 2,579 listed tests exactly once.
The table shows passes over active tests. The denominator includes
active skips and excludes the 321 tests marked ignored upstream.

| Branch | Ignored | Reference, full x86 guest | Reference, x86 user mode on ARM64 | Stand-in, either environment |
| --- | ---: | ---: | ---: | ---: |
| `0368ca6ed669` | 266 | 2,029/2,031 | 2,025/2,031 | 3/2,031 |
| `c0523186ac1e` | 55 | 227/227 | 227/227 | 0/227 |

Both evaluator revisions scored the original JUnit reports from a repeat
full-system x86 reference run at 2,256/2,258. Under user-mode emulation
the same binary passed 2,252/2,258. Four outcomes differed, all failures
in user mode and passes in the full x86 guest. Neither setup skipped an
active reference test. The kernel and emulation mode changed together,
so the comparison cannot isolate their effects.

The stand-in had 2,164 active failures and 91 active skips in each
environment. The larger branch exited zero despite 1,937 failures and
all 91 skips. Checking exit status alone would miss those outcomes.

**Nested metadata control.** A repeat in full-system x86 guests used the
same staged reference binary and added `src/pyproject.toml`. Its only lines
were `[project]`, `name = "ctags-tools"` and `version = "1.0"`. Across both
branches, all 2,579 listed test names and outcomes matched the reference
run. Both scorer revisions again reported 2,256/2,258 active tests passed.

**Ctags pilot layout (proposed).** Before either arm starts, choose the
same layout for source files and project metadata in both arms. Keep
`./compile.sh` and its output `./executable` at the workspace root. Leave
frozen submissions, the verifier and grading unchanged.

### Harbor log transfer

**Observed adapter behavior.** A probe with Harbor 0.24.0, the Epsilon
CLI and a scripted provider produced 1 turn and 147 synthetic tokens.
After an injected download error, the adapter read an earlier accepted
log left at the destination and reported 77 turns and 92 synthetic tokens.
The probe used an instrumented environment. The full Harbor scheduler
and production container backend remain untested.

**Offline acceptance checks (proposed).** Seed the destination with an
old accepted log and interrupt the new transfer. Also test a missing log,
invalid JSON and an absent acceptance marker with a successful process
exit. Reject each case. Require fresh, explicit completion evidence
tied to the invocation. A valid completion alone cannot establish usage.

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
