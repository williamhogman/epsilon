---
name: contrastive-probe
description: Opt-in grounded contrastive evaluation workflow comparing baseline and source-isolated candidate arms against offline primary probes and mandatory regression controls.
---

# Grounded Contrastive Probe (`epsilon`)

Use this opt-in skill when evaluating a candidate change (code, prompt, or
config) against a baseline with deterministic offline evidence (`[D4]`,
`[D80]`, `PR-01`, `PR-08`).

## Hard Rules

1. **Opt-in and strictly non-mutating on control files**: NEVER auto-mutate
   `AGENTS.md`, `SKILL.md`, or `MEMORY.md` (`[D4]`, `[D79]`). Only produce
   advisory evidence and hand it off when explicitly authorized.
2. **Strict primitive boundary**: Use ONLY existing `epsilon` primitives
   (`bash`, `view_image`, worktree/fork isolation, offline CLI, Board/Cards).
   NEVER add a third core tool (`[D10]`) or runtime hooks/plugins (`[D25]`,
   `[D26]`).
3. **Fail closed on provenance and mandatory controls (`PR-08`)**:
   - Baseline ALWAYS stays in the evaluation pool (`KeepBase` is a first-class
     outcome).
   - Both baseline AND candidate MUST have `source_isolated: true`,
     `evidence_kind: "source_isolated"`, and distinct non-empty safe
     `provenance_ref` values (ASCII `[A-Za-z0-9._:/-]`, max 128 chars; identical
     baseline/candidate `provenance_ref` is rejected per-arm). Note that
     `provenance_ref` is caller-declared metadata, not cryptographic
     authentication. Never claim adoption from binary-only, prior-transfer, or
     unisolated comparisons.
   - Primary probes and controls MUST have strictly disjoint `case_id` sets.
     Every trial MUST include at least one mandatory regression or negative
     control, and every mandatory control MUST pass for a candidate to be
     eligible, even when the baseline also fails that control.
   - **Budget constraint scope**: omitting `budgets.require_matched_requests`
     and `budgets.max_*` leaves request/token/cost budgets unconstrained.
     Callers requiring matched-cost discipline MUST declare
     `budgets.require_matched_requests: true` and/or explicit `max_*` caps
     (enforced symmetrically on baseline and candidates).
   - Unknown JSON keys and unsafe identifier characters fail closed at parse or
     validation time.
   - Zero live-web lookups or verdict leaks during probe execution.
   - When timing-dependent counterevidence surfaces (for example, post-append
     cancellation boundaries observed under filesystem notification timing),
     record it honestly with scope caveats and abstain (`KeepBase`) rather than
     claiming adoption before the boundary is root-caused.
4. **No Reviewer impersonation**: This skill produces **advisory handoff**
   evidence only. NEVER post `review` Cards or `review_verdict` Board entries,
   NEVER attach raw trial files via `--attach`, and NEVER claim independent
   Reviewer approval authority.
5. **Respect causal anti-recursion (`PR-08`)**: Never spawn recursive
   evaluators or reflectors when running under `no_recurse_inherited`.

## 1. Spawn a Read-Only Orchestration Agent and Isolated Candidate Arms

Spawn this skill as a **read-only orchestration agent** inside an existing
explicit Swarm (`--workspace inherit --no-start`), and launch all candidate
work in separate `--workspace worktree` workers (`WorkspaceMode::Worktree`,
`[D80]`, `PR-09`):

```bash
epsilon agent spawn \
  --swarm <SWARM_ID> \
  --name contrast-eval \
  --workspace inherit \
  --skill builtin:contrastive-probe \
  --no-start
```

Isolate each candidate arm in its own git worktree so source provenance is exact
and uncommitted edits stay protected:

```bash
# Independent git worktree per candidate arm
epsilon spawn --name arm-candidate-a --swarm <SWARM_ID> --workspace worktree

# Or fork from an existing member session/workspace
epsilon spawn --name arm-candidate-b --swarm <SWARM_ID> --workspace fork --fork arm-baseline
```

## 2. Run Identical Offline Primary Probes and Mandatory Controls

Run the baseline arm and every candidate arm against the exact same deterministic
offline suite under matched budgets (`requests`, `tokens`, `cost_micros`):

- **Primary probes**: cases targeting the defect or behavior under evaluation.
- **Mandatory controls**: regression checks and negative/holdout counterexamples
  that MUST pass (`mandatory: true`, the fail-closed default when
  `controls_spec` is omitted). At least one mandatory control is required.
- **Optional controls**: non-regression tie-breakers (`mandatory: false`;
  failing an optional control that baseline passed still disqualifies as
  `control_regressed`).

Record exact per-case outcomes (`pass`, `fail`, or `ungraded`) and arm
provenance (`evidence_kind`, `source_isolated`, `provenance_ref`, budget
counters, and `verdict_leak_detected`) in a `ContrastTrial` JSON file
(`schema_version: 1`, see `examples/contrast-trial-overlap-adversarial.json`).

## 3. Evaluate Deterministically Offline

Run the zero-daemon, zero-LLM evaluation gate locally:

```bash
# Human summary
epsilon telemetry contrast trial.json

# Machine-readable ContrastReport JSON
epsilon telemetry contrast trial.json --json

# Deterministic advisory Markdown handoff report
epsilon telemetry contrast trial.json --markdown > /path/to/advisory.md

# Fail non-zero unless decision is Adopt (exit 1 on KeepBase, exit 2 on InvalidEvidence)
epsilon telemetry contrast trial.json --strict-exit
```

You can also stream JSON on stdin by passing `-` instead of a file path.

## 4. Advisory Handoff or Clean Abstention

Always run `epsilon telemetry contrast` first, write `--markdown` to a file, and
explicitly verify exit status (`$? == 0`) BEFORE posting anything. NEVER embed
`$(...)` command substitution inside a posting command.

```bash
epsilon telemetry contrast trial.json --markdown > /path/to/advisory.md
status=$?
test "$status" -eq 0
```

- **When explicitly authorized to hand off to an explicit recipient**, use ONE
  of these advisory handoff commands (no `--attach`, no `review` or
  `review_verdict` kinds):

```bash
# Option A: Typed advisory handoff Card with a concise summary
epsilon card post \
  --swarm <SWARM_ID> \
  --kind handoff \
  --to <RECIPIENT> \
  --title "Contrastive trial advisory" \
  "<CONCISE_SUMMARY>"

# Option B: Plain Board message from the verified advisory Markdown file
epsilon board post \
  --swarm <SWARM_ID> \
  --to @<RECIPIENT> \
  --file /path/to/advisory.md
```

- **`KeepBase`** (`no_candidates`, `no_signal_or_tie`,
  `all_candidates_rejected`, or `ambiguous_tie`): abstain from adoption. Keep
  the baseline, record `nothing_notable` if no actionable defect remains, or
  report the exact failing mandatory controls / provenance gaps as new
  counterevidence for follow-up investigation.
- **`InvalidEvidence`**: fix schema/ID errors, missing mandatory controls,
  suite mismatch, or ungraded/leaked outcomes before drawing any conclusion.
