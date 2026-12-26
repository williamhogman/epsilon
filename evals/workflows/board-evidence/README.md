# Which Board claim does a failure dispute?

Proposed offline [EXP-3a preflight](../../experiments/RUNBOOK.md).
This tests the [evidence proposal](../../../docs/research/2026-12-25-agensh-evaluation.md)
with fixed synthetic examples. From the repository root, run

```sh
python3 -IBS evals/workflows/board-evidence/study.py
python3 -IBS -m unittest discover -s evals/workflows/board-evidence -v
```

The script takes no arguments. It runs the current interpreter in isolation
on fresh temporary copies of a fixed unittest suite. A and B label the
complete one-file inputs in the script. No Git checkout or Board text
supplies executable code.

## Reading the comparison (proposed)

Each original [Board message](../../../crates/epsilon-proto/src/swarm.rs) predicts
a pass for one check. The suite exit would dispute both predictions on both
trees. The retained per-check results dispute only `test_decimal` on A and
`test_exponent` on B. The script appends separate claims for B, preserves
the originals and reads both from the final history.

A reply counts only with a unique `reply_to` target in the same Swarm,
matching message bodies, an earlier execution receipt and the exact tree,
command and named check. Missing, duplicate or contradictory results within
a report disqualify that report. Conflicting qualifying observations leave
the claim unknown.

The `same_board` examples hold message fields constant. The trusted local
controller records assignments before execution and retains the actual
receipt object used for each post. A fresh worker can check independently,
retry a rejected hypothesis, or check independently and post the old copy.
The `post` and `work` columns distinguish those cases. A missing purpose or
source leaves work unknown. No trial denominator is defined, so
`duplicate_failed_hypothesis_rate` stays `null`.

The controller uses one ordered in-memory history per example. Its records
are fixture data outside the Board. It infers no global order from local
`seq`. This study makes no Board writes, calls no Daemon or model, and
changes no schema, grader or runtime policy. It measures no live gains,
makes no adoption decision and leaves EXP-3b separate.
