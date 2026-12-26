# Reading linked Board messages offline

**Proposed EXP-3b preflight.** When does reading a first-line index and
opening a reply with its parent cost fewer bytes than reading every message?
This runs the [runbook](../../experiments/RUNBOOK.md) comparison on fixed
synthetic messages. Both sides leave EXP-3a evidence checks off.

Run from the repository root with Python 3.9 or later (proposed).

```sh
python3 -IBS evals/workflows/board-reading/reading.py
python3 -IBS -m unittest discover -s evals/workflows/board-reading -v
```

The script takes no arguments or external data. It uses only the standard
library and writes one JSON record. It runs no Daemon, model or Board CLI.

## What to look for

The `keep` and `drop` fixtures differ only after the reply's first LF.
Their indexes are byte-identical. Only the full pair reveals that the
`drop` reply contradicts its parent about keeping the CSV header. The script shows
the text without judging the claim.

- `full_bytes` counts all typed [Board entries](../../../crates/epsilon-proto/src/swarm.rs)
  in the selection once. Each row uses compact sorted-key UTF-8 JSON with
  a final LF. The parallel `messages` copy and response wrapper are excluded.
- `index_bytes` counts `seq`, `from`, `reply_to` and the first line of each body
  in the same encoding. Each follow-up adds the complete parent and reply
  rows again. `bytes_saved` is `full_bytes - indexed_bytes`. It turns negative
  on the reread. Each entry in `reads` is cumulative.
- Local `seq` selects the reply. Its `reply_to` identifies the parent by
  exact `op_id` within the Swarm, even when the parent arrived later.
  Missing, ambiguous or self links yield an unknown comparison (`null`).
  Invalid fixture fields, mixed Swarms and repeated local sequences stop the run.

The in-memory projection deliberately omits later lines. Tool truncation
is a separate, unmeasured quantity (`tool_truncations: null`). These bytes
yield no model token counts, turn rates or accuracy results and cannot
determine adoption under the [EXP-3b manifest](../../experiments/manifests/exp-3b-board-gist-projection.json).
