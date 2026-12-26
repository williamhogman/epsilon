# Can a peer finding be tied to a verified repair?

**Offline control (proposed).** A direct Board reply can decline a suggestion.
This [Agensh experiment](../../../docs/research/2026-12-25-agensh-evaluation.md)
checks whether the reply links to a repair that survives integration. The
worker and its edit are scripted. This measures neither the causal effect of
advice nor model quality, cost or savings.

## Run locally (proposed)

From the repository root with Python 3 and Git on an absolute PATH entry, run

```sh
python3 -IBS evals/workflows/peer-findings/peer_findings.py
python3 -IBS -m unittest discover -s evals/workflows/peer-findings -v
```

The first command prints JSON for every case. A successful exit means the
replay completed. The tests check the expected outcomes. Each snapshot uses
a disposable bare Git repository. The script reads back each blob and
compares it with fixed source before executing the fixture. It accepts no
arguments, supplied repositories, Board logs or commands.

## Read the results (proposed)

- `direct_reply` checks the authors, ordered operations, thread and exact
  `reply_to` in a synthetic pair of Board messages. This fixture uses the
  [reply link](../../../crates/epsilon-cli/src/commands/board_routing.rs)
  only. There is no Daemon, wake observation or authentication.
- `evidence` compares the cited Git tree, fixed `safe_div` call and claimed
  observation with the actual result. The arithmetic worker repeats the
  check on its current tree. Its initial string comparison misses signed zero.
- `worker_repair` requires a linked reply naming the changed arithmetic tree
  and the reproduced exception becoming `None` there. `useful` also requires
  the worker's arithmetic blob to survive integration, the same check to
  pass again and `cli_failures` to be empty. Independent CLI examples cover
  another spelling of signed zero, ordinary zero and valid quotients.

| Case | Expected observation |
| --- | --- |
| `repair` | Only this reply earns `useful`. |
| `reply-only` | The reply links correctly. Signed zero still raises. |
| `same-thread` | The final CLI works. The message lacks a direct reply link. |
| `false` | A valid negative quotient contradicts the request to reject the divisor. |
| `stale` | The earlier tree fails on ordinary zero. The current tree already handles it. |
| `unreproduced` | The claimed exception never occurs on the cited tree. |
| `coordinator-only` | The integrated CLI works without a worker edit. |
| `broken-integration` | The repair survives, but the CLI rejects a valid negative quotient. |

The controls leave the [trajectory suite](../../README.md), scorecards and
[paired experiments](../../experiments/README.md) unchanged. The Git trees
identify fixture contents only. They provide no commit history or evidence
about a live Swarm.
