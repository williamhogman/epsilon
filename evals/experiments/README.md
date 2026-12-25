# Paired Experiment Controls and Ablation Harness

Status: Proposed (Deliverable f). Self-contained, pure-stdlib Python control
and paired-ablation evaluator for `epsilon` grounded in primary-source research
(`eps-research-agensh15` `#11` synthesis and `#13` authoritative erratum) and
`AGENTS.md` values (`[D4]`, `[D8]`, `[D10]`, `[D35]`).

## Scope and Calibration Notice

- Zero external `pip` dependencies; zero paid API calls by default (`[D8]`).
- Every numeric threshold imported from `eps-research-agensh15` `#11` is tagged
  `calibration_status: "uncalibrated_proposed_default"` per `#13` erratum
  (`TBD, measure first`). Never present these thresholds as decided,
  empirically calibrated, or accepted.
- Only the `[D35]` zero-lost-uncommitted-edits veto in `EXP-1` is Decided.
- Unknown stays unknown: any missing usage (`usage_complete == false`,
  `missing_usage_count > 0`, or `null` cost/tokens/CPU) fails closed to
  `INCONCLUSIVE_MISSING_TELEMETRY` and never emits `ADOPT_CANDIDATE`.

## Quickstart ($0 Offline Verification)

```bash
# 1. Run the full offline unit test suite ($0)
python3 -m unittest discover -s evals/experiments/tests -v

# 2. Validate all declarative manifests and synthetic fixtures ($0)
python3 -m evals.experiments.ablation selftest

# 3. Evaluate any paired trial report against its manifest (Markdown or --json)
python3 -m evals.experiments.ablation evaluate \
  --manifest evals/experiments/manifests/exp-4-fair-team-controls.json \
  --report evals/experiments/fixtures/exp-4-adopt-candidate.json --json
```

## Directory Map

| Path | Purpose |
| --- | --- |
| `controls.py` | Schemas, equal-budget checks (`S1`/`S2`/`M`), deterministic `S2` test-count selector (zero LLM judge), unknown-stays-unknown accounting, subset anti-bias and ProgramBench pin checks. |
| `ablation.py` | Deterministic 1-variable paired ablation evaluator for `EXP-4`, `EXP-3a`, `EXP-3b`, `EXP-1`, and `EXP-2`, plus CLI. |
| `manifests/*.json` | Declarative experiment specifications with explicit `uncalibrated_proposed_default` threshold tags and `owner_d8_budget_approved: false`. |
| `fixtures/*.json` | Zero-cost synthetic paired trial reports verifying `ADOPT_CANDIDATE`, `REJECT`, `INCONCLUSIVE_MISSING_TELEMETRY`, and `INVALID_UNMATCHED_BUDGET`. |
| `tests/test_experiments.py` | Offline unit test suite exercising every control, veto, anti-bias check, and CLI path. |
| `RUNBOOK.md` | Full step-by-step operator guide from Phase 0 (`$0`) through `[D8]` authorization and paired execution. |

## Related Documents

- Operator guide: [RUNBOOK.md](RUNBOOK.md)
- Harness eval overview: [evals/README.md](../README.md)
- Eval scorecard schema: [evals/SCHEMA.md](../SCHEMA.md)
