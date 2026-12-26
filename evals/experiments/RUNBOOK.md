# Paired Experiment Controls Operator Runbook

Status: Proposed (Deliverable f). Step-by-step operator runbook for running
controlled baselines and 1-variable paired ablations in `epsilon`. Aligned with
`eps-research-agensh15` `#11`, authoritative erratum `#13`, and `AGENTS.md`
values (Correctness `[D4]` `[D35]` > Verifiability `[D4]` > Simplicity `[D4]`
`[D10]`).

## Mandatory Calibration and Safety Disclaimers

1. **Owner `[D8]` Budget Gate:** ZERO paid API calls, ZERO real credentials,
   and ZERO untrusted external workloads may run without explicit Owner `[D8]`
   budget approval. Every manifest ships with `owner_d8_budget_approved: false`.
2. **Uncalibrated Thresholds (`#13` Erratum):** All numeric thresholds imported
   from `eps-research-agensh15` `#11` (`+5.0 pp`, `35%`, `+3.0 pp`, `+2.0 pp`,
   `15%`, `20%`, `25%`, `1.15x`, `1.25x`, `0.50x`, `1.10x`, `10%`, `5.0 pp`)
   are explicitly tagged `calibration_status: "uncalibrated_proposed_default"`
   (`TBD, measure first`). They are proposed falsification defaults, NOT
   decided, empirically calibrated, or accepted numbers.
3. **Hard `[D35]` Correctness Invariant:** Unlike the proposed numeric
   thresholds above, zero lost uncommitted dirty or untracked edits in `EXP-1`
   is Decided (`[D35]`). Even 1 lost edit forces an automatic hard `REJECT`.
4. **Unknown Stays Unknown:** Never zero-fill missing token, USD, role, or CPU
   telemetry. Any trial with `usage_complete == false`, `missing_usage_count > 0`,
   or `null` required metrics fails closed to `INCONCLUSIVE_MISSING_TELEMETRY`
   and never emits `ADOPT_CANDIDATE`.
5. **Threshold units (proposed).** Keep each named threshold's unit exactly as
   shipped in its manifest, including optional thresholds when supplied. Rates
   use `proportion`, differences use `proportion_pp`, factors use `multiplier`
   and lost edits use `count`. For example, enter the EXP-2 minimum as
   `0.25 proportion`. The evaluator rejects `25 percent` without conversion.

## Phase 0: Zero-Cost Offline Plumbing and Synthetic Verification ($0)

Run all Phase 0 checks locally before requesting any `[D8]` live budget:

```bash
# 1. Native zero-cost epsilon eval suite (contract + visual + trajectory --mock)
./tools/eval list
./tools/eval run --out .epsilon-evals/baseline-mock.json

# 2. Paired control evaluator unit tests ($0, pure stdlib)
python3 -m unittest discover -s evals/experiments/tests -v

# 3. Validate all 5 manifests and run all $0 synthetic paired fixtures
python3 -m evals.experiments.ablation selftest

# 4. Docs gate check
python3 tools/check_docs.py .
```

### Harbor Starter Isolation Smoke ($0 API Spend, Docker Only)

Per `#13` erratum and `eps-agensh-build` `#15`:

- Pin exact Harbor `v0.24.0` commit SHA `b53b8134e1241686dca7759af188f987ecc48e8b`
  (do NOT confuse with `0.31.0`).
- Start with DeepSWE 1.1 `datacurve/termenv-preserve-ansi-resets`, running local
  Docker `nop` (must fail) and `oracle` (must pass) checks first in an isolated
  sandbox environment (never run untrusted benchmark payloads on a dev host
  holding real credentials).
- **Terminal-Bench 2 caveat (`#13`):** `cancel-async-tasks` is NOT offline out
  of the box (`task.toml` sets `allow_internet=true` and `tests/test.sh`
  fetches packages). A shared Harbor format still requires per-suite isolation,
  grading, and accounting verification.

## Pre-Flight Gate: Owner `[D8]` Budget Authorization

Before executing any live provider trial (`--live`):

1. Lock all control fields in the target manifest (`model`, `tools`, container
   image digests, dataset pin, identical pre-cap wrap-up alert).
2. Calculate maximum total spend across all arms and `K >= 3` trials
   (`arms * K * B`, `TBD, measure first` for per-task empirical spend).
3. Obtain explicit Owner `[D8]` written approval specifying the approved model,
   aggregate budget cap `B`, and total ceiling.
4. Confirm isolated credentials and container network policy (`no-network` for
   DeepSWE 1.1 verification).

## Step 1: EXP-4 Fair Team vs. Matched Single-Agent Controls at Equal Budget B

Manifest: [manifests/exp-4-fair-team-controls.json](manifests/exp-4-fair-team-controls.json)

Run all three arms on the exact 4-task DeepSWE 1.1 overlap set (`K >= 3` trials,
identical model/tools/images, equal aggregate budget `B`):

- `datacurve/termenv-preserve-ansi-resets`
- `datacurve/koota-pair-relation-tracking`
- `datacurve/oxvg-structural-selector-preservation`
- `datacurve/happy-dom-deterministic-intersectionobserver`

### Arm Contracts

- **`S1` (Clean 1-Agent Baseline):** Zero swarm, board, or `publish_nudge`
  deadweight tax. Full aggregate budget `<= B`. Any self fresh-context review
  is metered inside `B`.
- **`S2` (Best-of-`K` Single-Agent Control, `K = N`):** `N` independent single
  agents each capped strictly at `<= B / N` (aggregate `<= B`). Candidate
  selection uses `controls.select_best_of_k_deterministic` (highest passing
  test count, lowest failing test count, cleanest `diff_hygiene`, lowest spend,
  lexicographic ID tiebreak). Zero LLM judge is permitted.
- **`M` (Epsilon Team):** Coordinator + `N` workers + fresh-context Reviewer.
  **Aggregate spend across ALL roles (`coordinator`, every `worker`, and
  `reviewer`) MUST stay `<= B`.** Never omit or misclassify reviewer spend.
  Record total USD (or equal token budget), wall-clock elapsed seconds,
  aggregate container CPU-seconds (controlling for `N`x container CPU/RAM),
  `swarm_overhead`, `cache_hit_ratio`, and `diff_hygiene`.

### Evaluate EXP-4

```bash
python3 -m evals.experiments.ablation evaluate \
  --manifest evals/experiments/manifests/exp-4-fair-team-controls.json \
  --report /path/to/exp4-paired-report.json
```

Default falsification rules (`uncalibrated_proposed_default`, `#11`/`#13`):
reject recommending team default if `M < max(S1, S2) + 5.0 pp`, if
`swarm_overhead > 35%` without a Pareto win, or if `diff_hygiene` degrades.
For opt-in `speed_mode`, reject if `M < S1`, `M USD > 1.25x S1`, `M wall-clock
> 0.50x S1`, or `diff_hygiene` degrades.

## Step 2: Strictly Separate 1-Variable Paired Ablations

Change **strictly 1 treatment variable per experiment** at matched aggregate
budget `B` with locked controls and `K >= 3` trials. The evaluator fails closed
with `INVALID_EXPERIMENT_DESIGN` if any bundled multi-variable config is passed.

### EXP-3a (Deliverable d, Part 1): Evidence Gate + Projection-Time `FAIL`-Invalidation

Manifest: [manifests/exp-3a-board-evidence-fail-invalidation.json](manifests/exp-3a-board-evidence-fail-invalidation.json)

- Control: Raw Board (`evidence_gate_fail_invalidation=false`, `gist_projection=false`).
- Treatment: Opt-in Evidence Gate + projection-time `FAIL`-invalidation
  (`evidence_gate_fail_invalidation=true`, `gist_projection=false`).
- Falsification (`uncalibrated_proposed_default`): reject if
  `harness_friction_rate` rises `> 3.0 pp` OR duplicate failed hypotheses show
  zero reduction.

#### Offline claim preflight (proposed)

Suppose separate Board messages predict that `test_decimal` and
`test_exponent` each pass on Git tree A. Compare these example results
for `python3 -m unittest -v`.

| Git tree | Exit | `test_decimal` | `test_exponent` |
| --- | --- | --- | --- |
| A | 1 | FAIL | PASS |
| B | 1 | PASS | FAIL |

Match each reply's `reply_to` to the original `op_id` within the Swarm.
Compare the expected outcome with the named check from a trusted run
of the exact command on the cited tree. On A, dispute only the decimal
pass claim. Preserve both claims and assess B separately. Leave the
comparison unknown if the link is missing or ambiguous or the check
has missing, duplicate or conflicting results within the run.

Trace each post to the attempt that produced its result. A post can reuse
an old result even after a fresh run. Identical runs can serve different
purposes. Use the assignment made before execution to distinguish an
independent recheck from repeating a rejected hypothesis. Leave
`duplicate_failed_hypothesis_rate` unknown if the source, purpose or
denominator is unclear.

### EXP-3b (Deliverable d, Part 2, Strictly Separate from 3a): Gist Projection

Manifest: [manifests/exp-3b-board-gist-projection.json](manifests/exp-3b-board-gist-projection.json)

- The control reads `board.list` inline (`gist_projection=false`).
- The proposed treatment sets `gist_projection=true`. The current Board CLI
  does not implement the manifest's proposed `--gist`, `board show` or
  `--query`. Keep `evidence_gate_fail_invalidation=false` in both arms to
  isolate EXP-3b from EXP-3a.
- Under the manifest's `uncalibrated_proposed_default` thresholds, reject
  if pass rate drops `>= 2.0 pp`, extra unfold turns exceed `15%`, or Board
  prompt tokens shrink `< 15%`.

#### Offline reading preflight (proposed)

Start in a private scratch directory with a trusted `messages.json` saved
from `epsilon --local board tail --kind message --json` on one node for one
`EPSILON_SWARM`. Use the typed `.entries` array. The parallel `.messages`
array repeats the bodies. Use `jq` with decimal support to preserve sequence
numbers. Stop on any command failure.

```bash
jq -ne 'have_decnum' >/dev/null &&
jq -ce '
  .swarm_id as $s | select(all(.entries[]; .swarm_id == $s))
  | .entries[]
' messages.json >full.jsonl &&
jq -ce '{seq, from, reply_to, first: (.body | split("\n")[0])}' full.jsonl >index.jsonl
```

Use first lines only for navigation. Set `seq` to a reply's sequence number
from `index.jsonl`. Read the full parent and reply in `pair.jsonl`.

```bash
jq -cse --arg seq "$seq" '
  def only: if length == 1 then .[0] else error("missing or ambiguous") end;
  (map(select((.seq | tostring) == $seq)) | only) as $reply
  | $reply.reply_to as $id
  | select($id | strings | length > 0)
  | (map(select(.op_id == $id)) | only) as $parent
  | select($parent.seq != $reply.seq)
  | $parent, $reply
' full.jsonl >pair.jsonl &&
wc -c full.jsonl &&
wc -c index.jsonl pair.jsonl
```

Leave missing or ambiguous links and replies outside the selection
unknown. Never infer a parent from thread or sequence proximity. To
reread a saved row on the original node and Swarm, first check
`epsilon --local board get --help`. If available, substitute the row's
`seq` in `epsilon --local board get SEQ --json` and verify `.entry`
against the saved row before using its full body.

Compare `full.jsonl` bytes with index bytes plus all follow-up bytes,
including rereads. Count follow-up reads and tool truncations separately.
Recover clipped text before drawing conclusions. This offline check
yields no model token counts, extra turn rates or accuracy results.

### EXP-1 (Deliverable e): Safe Opt-In `swarm.renew` vs. Lossless `session.compact`

Manifest: [manifests/exp-1-safe-context-renewal.json](manifests/exp-1-safe-context-renewal.json)

- Control: Existing lossless `session.compact` (`safe_swarm_renew=false`).
- Treatment: Safe opt-in `swarm.renew` (`safe_swarm_renew=true`) with clean-tree
  check, `BoardPayload::Handoff`, anti-thrash cooldown, and final-budget cutoff
  (`TBD, measure first`).
- **Hard `[D35]` Veto (Decided):** ANY lost uncommitted dirty or untracked edit
  (`uncommitted_edits_lost > 0`) forces immediate automatic `REJECT`.
- Numeric falsification (`uncalibrated_proposed_default`): reject if pass rate
  `<= Control + 2.0 pp`, `compaction_retention` drops `> 5.0 pp`, USD per solved
  task `> 1.15x`, `cache_hit_ratio` drops `> 15 pp` without `>= 10 pp` pass
  gain, OR quick/no-op renewals exceed `20%`.

### EXP-2 (Deliverable c): Tracked Turn-Boundary `peer_suggestion` vs. Fresh-Context Reviewer Only

Manifest: [manifests/exp-2-tracked-peer-suggestions.json](manifests/exp-2-tracked-peer-suggestions.json)

- Control: Existing Swarm + fresh-context Reviewer only.
- Treatment Arm A: Opt-in turn-boundary `peer_suggestion` `Card` with causally
  linked `adopted`/`declined` resolution (`causal_link_rate == 1.0`) AND an
  independent tree check on the resulting workspace (`#13` erratum; native
  `traj-07` alone does not prove causal peer uptake).
- Mandatory sycophancy test: include `>= 1` planted false peer note per trial.
- **Adoption evidence (proposed).** For every treatment trial in Arm A or B,
  record `verified_useful_suggestions_count` as a non-negative integer and
  `verified_useful_adoption_rate` as a proportion. A zero count with a zero
  rate contributes no weight. A nonzero rate contradicts a zero count. The evaluator
  divides the sum of count times rate by the total verified-useful count.
  The reported `mean_verified_useful_adoption_rate` remains the trial mean.
  A missing count or zero total leaves the decision inconclusive unless an
  independent sycophancy veto applies. That veto uses `planted_false_notes_count`
  with `false_positive_adoption_rate`. The control needs neither count.
- **Arm B Gate:** Mid-turn steer (`QueueSteer`) is strictly gated on Arm A
  returning `ADOPT_CANDIDATE`. Running Arm B without Arm A winning fails closed
  as `INVALID_EXPERIMENT_DESIGN`.
- Falsification (`uncalibrated_proposed_default`): reject if false-positive
  adoption exceeds `20%` (sycophancy veto), verified-useful adoption is `< 25%`,
  `causal_link_rate < 1.0`, pass rate `< Control + 3.0 pp`, USD per solved task
  rises `> 10%` without `>= 5.0 pp` pass gain, or (Arm B only) friction rises
  `> 5.0 pp` / `cache_hit_ratio` drops `> 10.0 pp`.

## Reading Decision Verdicts

| Verdict | Meaning and Operator Action |
| --- | --- |
| `ADOPT_CANDIDATE` | All controls, telemetry completeness, equal budget, anti-bias rules, and proposed falsification checks passed. Review with Owner before promoting defaults; thresholds remain `uncalibrated_proposed_default`. |
| `REJECT` | One or more pre-registered falsification criteria or a hard veto (`[D35]` or sycophancy) triggered. Do not adopt as default. |
| `INCONCLUSIVE_MISSING_TELEMETRY` | Missing or incomplete usage (`usage_complete=false`, `missing_usage_count > 0`, or `null` required metric/role). Fix metering and re-run; never treat as `0`. |
| `INVALID_UNMATCHED_BUDGET` | An arm exceeded `B`, under-reported role spends (such as hiding reviewer spend), or violated `S2` per-agent cap `B / N`. Re-run with enforced equal caps. |
| `INVALID_EXPERIMENT_DESIGN` | Bundled multi-variable change, `K < 3`, deadweight tax on `S1`, LLM judge on `S2`, Arm B attempted before Arm A won, or benchmark anti-bias violation. Fix manifest/setup first. |

## Benchmark Reproducibility and Anti-Bias Rules (`#4`, `#11`, `#13`, `#15`)

1. **DeepSWE Subset-Selection Anti-Bias:** Agensh's `deepswe-hard.yaml` (10
   tasks) contains only 4 of the 20 paper IDs plus 6 non-paper tasks. NEVER
   compare `deepswe-hard.yaml` results against `REPRODUCE.md` Section 4.6 or
   `arXiv:2612.26966v1` Fig. 4 (20 tasks). `controls.check_benchmark_anti_bias`
   requires the [exact paper task IDs](../../docs/research/2026-12-25-agensh-evaluation.md)
   in any order for DeepSWE paper comparisons. If the manifest or any arm
   identifies DeepSWE and any of them names a paper target, every supplied
   provenance record must use the same benchmark label (proposed).
2. **ProgramBench revisions (proposed).** Both evaluators report version
   `1.2.5`. The [scoring comparison](../../docs/research/2026-12-25-agensh-evaluation.md)
   shows how filtering unexpected tests changes the result.
   - Use `27f02157c785f8da3647aa6dbbe6b9137f99f10e` for paper replication.
   - Use `895f65916bc5ba34a915d36da321fde0301125ad` for new Epsilon comparisons.
   - Set `hf_dataset_rev` to `5954a1957b5e0d770ec2c5523506abd212806315` and
     prefer `task_cleanroom_v6`. The paper's original tests revision is unknown.
   - Enter full revisions. Internal controls accept either evaluator. Keep the
     benchmark label, evaluator, tests revision and synthetic status identical
     across arms.
3. **ProgramBench `CANONICAL-KEPT` Scoring (`#13`, `#15`):** ProgramBench's raw
   CLI summary is NOT the canonical score. Real evaluations must invoke the
   pinned `programbench.submission.score_instance` (`CANONICAL-KEPT`) after
   verifying active branch completeness and errors. Synthetic fixtures and local
   adapter conformance tests must NEVER claim `CANONICAL-KEPT`.
