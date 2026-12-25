# Open questions

Status: Draft v3 (2026-12-15). Tracks undecided operational questions with
proposed defaults, tensions, and closed design questions. Owner decisions live
in [2026-12-11-founding-interview.md](interviews/2026-12-11-founding-interview.md),
[2026-12-11-design-interview.md](interviews/2026-12-11-design-interview.md),
[2026-12-12-post-m1-interview.md](interviews/2026-12-12-post-m1-interview.md),
[2026-12-13-personal-mesh-interview.md](interviews/2026-12-13-personal-mesh-interview.md),
[2026-12-14-primitives-and-hyperrepo-interview.md](interviews/2026-12-14-primitives-and-hyperrepo-interview.md),
and
[2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md](interviews/2026-12-15-megacooking-primitives-mobile-flywheel-inbox-interview.md),
cited as `[D#]`.

## How an entry closes

- **By owner design interview**: a new interview entry records the owner's words
  verbatim (and any resulting ADR cites `[D#]`). Move the entry under
  `## Closed` with the `[D#]` ID and date.
- **By operational ADR review**: for operational or non-architectural
  questions delegated by `[D3]` `[D64]`, an Accepted ADR (ADR 0015) resolves
  the question. Move the entry under `## Closed` with the ADR number and date.
- Never delete an entry; closed entries preserve how questions resolved.

## Needs the owner

The escalations below await owner decisions under ADR 0015.

All Milestone 1 architectural design questions closed in the 2026-12-11
design interview (ADRs 0003 through 0010). `[Q-COMPUTE-PROVIDER]` closed
in `[D60]` `[D62]`. Accepted ADRs 0022 and 0023 closed `[Q-GATE-ENFORCEMENT]`
and `[Q-VERDICT-VALIDITY]`. Production rollout approval (`[Q-ROLLOUT-SCOPE]`, including
the `[D59]` pre-public-release scrub checklist and remote GitHub branch
protection `[D3]`) remains tracked under `## Open`.

### [Q-REFLECTION-EXIT1-PROVENANCE] Benign `exit 1` bash telemetry classification vs `PATH`-resolution provenance

- **Context / Root cause**: Conservative Layer-2 (`PR-01`) reflection heuristics over persisted `(raw_cmd, exit_code, merged_output)` cannot authenticate which executable actually ran for bare binary names (`grep`, `rg`, `fgrep`, `egrep`, `diff`, `cmp`, `test`, `[`). When Layer-3 `OsSeams` prepends `exe_dir` or `PATH` resolves a bare name to a shadowed wrapper that exits `1` silently, the persisted `ToolResult` (`exit_code=Some(1), is_error=true, output=""`) is bit-for-bit indistinguishable from a genuine system `grep` non-match.
- **Bounded-effort evidence & disposition (ADR 0015)**:
  - Unintegrated maker commit `295416798b7f5bb9ecace11cbdb09c310603a97d` (branch `epsilon/maker-reflection-exit1`, tree `b8f25804a4485d409536d5b624481950414b459d`, `crates/epsilon-core/src/reflection.rs` blob `728c20f3bb13b32cbc3559937c86bcad65933c44`) resolved prior `call_id`-reuse, command-executing flag, stderr, spilled-log, and length-cap findings (`tools/verify full` PASS, 1,737 tests).
  - Independent source-isolated real-daemon contrastive rerating (`trial_id: reflection-resolution-preserve`, 60 cases, 229 matched scripted requests/arm) returned `keep_base` (`EXIT_CODE=1`, 51/52 mandatory controls) solely on mandatory control `resolution-silent` (bare `grep -q fixture SAMPLE` resolved to a shadowed silent-exit-1 wrapper and counted `0` `tool_errors` despite `is_error=true`).
  - Independent fresh-context reviewer (`reviewer-reflection`) confirmed the Layer-2 (`PR-01`) information-theoretic boundary and gated promotion on independent rerating / owner `[D3]` decision.
  - Per ADR 0015 bounded effort (1 fix round spent; no second fix round), `29541679` remains preserved **unintegrated** on `epsilon/maker-reflection-exit1` and excluded from `epsilon/harness2-ready`.
- **Owner options (`[D3]` `[D4]`)**:
  1. Keep baseline `7516c7a` behavior (count all `exit=1` bash `ToolResult` entries as `tool_errors`).
  2. Add Layer-3 resolved-executable provenance in `OsSeams` / `ToolResult` under a dedicated architectural ADR before enabling benign-exit-1 telemetry classification.
  3. Explicitly accept the documented bare-command `PATH`-resolution boundary under an opt-in or verified-system-path-only policy.
- **Proposed default**: Option 1: keep baseline `7516c7a` behavior and leave `29541679` unintegrated until the owner decides (proposed).
- **Closes by**: owner design decision `[D3]` in a new interview entry.

### [Q-H12-SEALED-AUTHZ] Authorization for `CosBoundaryPolicy::Sealed`

**Open** (ADR 0015). All H12 code was unpushed at the time of the
original escalation (`d474bb1d4309e8828bc15c38ad823a1b55ca5e51`) and
remains out of integration. The single fix round addressed three of five
findings (Board `#127`). Independent re-review (Board `#145`, escalated
at `#146`) found two remaining gaps for `DevServer` callers. Agent lookups
can miss a sealed Project inferred from a session's workspace. Artifact
lookups can miss the Card's sealed Project, exposing Card metadata or
shared content.

**Owner options** (proposed)

- **A.** Authorize a targeted patch for both checks, synthetic regression
  tests and fresh-context review before integrating H12.
- **B.** Keep H12 out of this integration and defer the `Sealed` checks and
  Chief of Staff return path to a separate owner-scoped slice.

### [Q-P1-PROMPT-RESULTS] Replies to overlapping prompts and steers

**Open** (ADR 0015). P1 `d8ccdf969896403072057642e353071eb83f6f71`
remains off `main` after its single fix round. In a synthetic test with
the real daemon, cancellation during the append left prompt A's reply
in the Session tree while A's caller received an empty, cancelled result
(`epsilon-harness-delivery` Board `#53` through `#55`,
[offline evaluation](research/2026-12-23-harness2-evaluation.md)).
For overlapping turns, merge `282b31d` fixed only worker fault visibility.
If A fails, its caller can still receive the answer to a later overlapping
steer B.

Should P1 stay on hold, or should the owner authorize a separate slice
to match each caller's result to its turn across cancellation and steering?

### [Q-MF-LINUX-TEST-CLEANUP] Cleanup after interrupted Linux liveness tests

**Open** (ADR 0015). MF-3 `3cbbc2d8d8a5a05f5c7f7a69c36945ea34d1063a`
exhausted its single fix round. It and the dependent MF-2
`124d749feee9a285c06c8ff19eebc261be31a5b0` remain off `main`.

An independent read-only review of
`crates/epsilon-daemon/tests/liveness_os_integration.rs` in Git tree
`39db46237eef83910d483934eb62ed49300cefbb` identified two risks in the
test code. The MF-3 synthetic controller can outlive an interrupted outer
test, retaining inherited file descriptors above FD 3 and keeping the
helper's liveness sentinel open. The parked MF-2 child can retain an
inherited test runner lock if the parent's `Drop` never runs.

Should both tests stay on hold, or should the owner authorize a separate
slice to isolate inherited descriptors and clean up after interruption?

### [Q-COMPACTION-PINS] Pinned constraints across successive compactions

**Open** (ADR 0015). The compaction change remains on hold after the
single correction to `9b3a0977`. Fresh-context reviewer
`review_compact_integration` returned `REFUTED` (ADR 0023) for
`121e282401daa212c3e07bca468fc206b7cf3dbe` on merged tree
`a51a0710ca3f883b4b0d16d6d3d9766c62e5c26c`. The evidence comes from
source review and an in-memory Python trace only.

- Repeated headers can cause the next compaction to treat model-generated
  text as authoritative pinned constraints. Newlines in untrusted metadata
  can have the same effect.
- The candidate checks for an empty summary before sanitizing it. An empty
  checkpoint can then replace the earlier context shown to the model while
  the original history remains on disk.
- Formatting can drop the last pin when the selected pins exactly fill
  their byte budget. Adding genuine pins to an unbounded model response can
  also push the combined summary over its limit.

Should the change stay on hold, or should the owner authorize a separate
slice to address pin provenance, checkpoint validation and summary limits?

### [Q-OFFLINE-SIM] Offline Self-Improvement Memory evaluator

**Open** (ADR 0015). The implementation and its Proposed ADR remain off
`main`. After the single fix round, independent reviewer
`review_simopt_landing` returned `REFUTED` for private commit
`a090c4a6d54663e34ec3f7a076f9bb1626dcfa2d` on integration tree
`2c3fd7de22ffeef8b1b74ccc33354cbd2df77098` (artifact SHA-256
`a5b78542d89907f01122360c3dc34f116e2a03b669d4a982dda2ecdfc39890b9`).

The source review identified these blockers in `epsilon-harness-opt`.

- Merging interleaved histories `A,C,D` and `B` at `E` records `A,C,B,D,E`
  (`memory.rs:487-495,605-615,854-869`).
- If writing `sim.json` fails after the checkpoint commits, the engine
  retains stale state. A retry can overwrite the committed round
  (`engine.rs:994-1022`).
- Output can overwrite an input `transfer_bundle.json` in the work
  directory. Resume can follow a `harness/` symlink and overwrite unrelated
  files (`main.rs:321-325,367-369`, `engine.rs:509-521,615-668`).
- Resume can accept inconsistent scores for completed runs and changed
  policy requirements under the same name (`engine.rs:392-434,615-668,702-718`).

Should the owner authorize a separate slice to address these findings or
abandon the offline evaluator?

### [Q-ANTHROPIC-INTEGRATION] Native Anthropic integration

**Open** (ADR 0015). The private integration remains on hold after one
correction. Independent source review returned `REFUTED` for
`b5773e8e80fdb62f37e863a53d59152ee36402dc` (staged 31-path patch SHA-256
`6ed5672442cdd79847b01327c002f044d924ff308116ea0cc165e486a4083433`,
preview tree `598f8863a2c8b1947683a1761e8894f77c101b62`).

The review found gaps in stream completion checks before tool execution,
secret redaction, isolation of reasoning data between providers and
handling of keepalives split across reads. Setup could also report a
static configuration check as live verification.

Should the owner reopen the integration as a separate slice or abandon it?

### [Q-CORE-HEDGE-IMAGE] Request hedging and image validation

**Open** (ADR 0015). Both changes remain on hold after one correction.
Independent source review returned `REFUTED` for private commit
`ef0f50bb8df2108fc2634a96c93eb5426327c88e` (artifact SHA-256
`d5115e05a379ee8a3c38e57dcef6162a0c4fe2f3e4a2178bfff95ef5c2ce3524`).

- Pruning the budget window before the clock moves backward can undercount
  spending. Costs can exceed reservations and an oversized capacity can
  cause a panic (`hedge_policy.rs:264,332-387,473-531`).
- Image validation can accept truncated PNGs within size limits and
  malformed JPEG or WebP headers (`image_budget.rs:246-255,398-583`).

The review did not refute the per-ID credential pool, which remains
separate for evaluation. Should the owner reopen hedging and image
validation as separate slices or abandon either change?

### [Q-HARBOR-BRIDGE-ACCEPTANCE] Harbor bridge telemetry collection and acceptance fail-closed recovery

**Open** (ADR 0015). Candidate `26f12f6b` (tree `f2291bd4`, `evals/benchmarks/**`,
Round 2 fresh-context review `NO REFUTATION`) from `eps-agensh-build` `#62`
(`op-806cdf3d6046b3fe`) remains **HELD** awaiting explicit owner disposition
under the ADR 0015 single refutation-fix bound.

Verified root-cause evidence:

- `evals/benchmarks/harbor/epsilon_agent.py:841-853`: `_collect_log_from_env`
  swallows download errors without clearing a stale `dst_path`, allowing prior
  run telemetry reuse.
- `evals/benchmarks/harbor/epsilon_agent.py:1022-1037`: the `accepted is False`
  check silently returns normally when `accepted=None` due to missing or
  corrupt `epsilon-run.jsonl` or an omitted `accepted` field on exit `0`
  (explicitly distinct from legitimate `accepted=true` runs with missing usage
  or cost; primary-source `crates/epsilon-daemon/src/state/rpc_session.rs:958-971`
  and `crates/epsilon-cli/src/commands/tui_web.rs:621-635` confirm
  `epsilon run --json` emits `accepted: true|false` on normal exit).
- Confirmed real-VM stale-substitution negative control (`eps-agensh-build` `#69`):
  in a disposable networkless VM (`harbor==0.24.0` wheel `23b7ba616a3a`,
  installed Linux x86_64 `epsilon` `81563a2bfc97`, DeepSWE `termenv` image
  `555ed2ef`, local scripted model only), an injected transfer `OSError` with
  a pre-existing destination log caused the bridge to return normally and
  substitute the prior run's `77 turns / 92 tokens` for the actual
  `1 turn / 147 tokens` (`accepted`).

Proposed separate bounded recovery path (proposed): unlink or clear `dst_path`
before download and require `accepted is True` on normal exit while preserving
unknown usage as `None`, gated by a fresh ADR 0015 review. Should `26f12f6b`
stay held, or should the owner authorize this separate recovery slice?

### [Q-BOARD-PEER-HYGIENE-UTF8-PANIC] Board peer hygiene UTF-8 slice panic on target ref parsing

**Open** (ADR 0015). Held Slice 3 (`(c)+(d)`, branch `epsilon/agensh-board-peer`,
commit `9685a6a26fc9b878fabb97abf22b346b4c7fd840`, tree
`825ea76b97175548f5b5abac8d36ee80b9f3eb8d`, base `aefada90`) from
`eps-agensh-build` (`#86`, `#127`) remains **HELD** and strictly frozen pending
explicit owner decision after exhausting its single allowed ADR 0015 refutation
fix round (`#27` `REFUTE` -> Fix Round 1 `9685a6a2` resolved all 3 original
findings -> `#84` `reviewer-board-peer-r2` `REFUTE`).

Verified root-cause evidence:

- `crates/epsilon-core/src/board_events.rs:1317` (`parse_board_target_ref`):
  unguarded UTF-8 byte-slice indexing `trimmed[..4]` panics when byte index `4`
  lands inside a multi-byte UTF-8 character.
- Mechanical repro: `epsilon --no-autostart board show "abcé"` and
  `board post --reply-to "abcé"` panic with exit `101`
  (`end byte index 4 is not a char boundary; it is inside 'é'`).
- Independent confirmation (`#93`): Codex independently reproduced 5 UTF-8
  panics on exact commit `9685a6a2`.

Proposed separate bounded recovery path (proposed): authorize a fresh
single-line UTF-8 boundary fix
(`trimmed.as_bytes().get(..4).is_some_and(|b| b.eq_ignore_ascii_case(b"seq:"))`)
plus multi-byte UTF-8 regression tests and a fresh ADR 0015 review, or keep
`9685a6a2` parked or dropped. This entry is an escalation record only; candidate
`9685a6a2` remains strictly frozen pending explicit owner decision.

### [Q-WEB-PROJECT-01-UI-MODEL-REFUTATION] Web UI Project 01 gateway snapshot overwrite and sidebar workspace inference

**Open** (ADR 0015). Held local candidate on Mac (`eps-agensh-build` `#137`,
uncommitted, exact held staged tree
`f657afc46350014f868aba83deb25f665291cdc0`, parent
`e8cea5449ed581cd864f7657bc31c8e756a6e3b6`, patch SHA-256
`a6727dd6a7f9b56e657d07736831c13fa7815e0c580d357c89b76b5921e05ed0`) remains
**HELD** and strictly frozen (zero edits or publication) pending explicit owner
decision after exhausting its single allowed ADR 0015 fix round (6 initial
probes fixed, `243` tests passed -> fresh independent reviewer
`/root/review_web_correction` `REFUTED` with `7` failing counterexamples vs `1`
passing control on pinned native `WasmHostBridge` tests).

Verified root-cause evidence:

- Stale gateway snapshot overwrite (`ui-model` `state.rs:8752`): an older
  `mesh.gateway.snapshot` response can overwrite a later refresh, causing
  reopened `session.create` or `swarm.create` to use an obsolete local
  `repo_path`.
- Sidebar workspace inference ignoring `AgentRecord.project` (`ui-model`
  `model.rs:2494`): groups isolated Chats under the wrong Project when roots
  overlap or a second registration appears.

Owner decision needed (`@user`): authorize a separate bounded fix plus fresh
ADR 0015 review `(proposed)`, or park `WEB-PROJECT-01`. This entry is an
escalation record only; the held staged candidate remains strictly frozen
pending explicit owner decision.

### [Q-TOOLS-VERIFY-WORKTREE-SWAP-STAMP] Standalone `tools/verify` worktree swap stamp race

**Open** (ADR 0015). Held uncommitted standalone Codex protected-set candidate
(`eps-agensh-build` `#145`, exact tree
`ae2840758ac6651a3603b8867c5fa054501c61ba`, base
`460fa50f22f94d0e472738a45dce231195139411`, sole path `tools/verify`, blob
`a2b37b7eaf689fffdb09eac508365d9bddf2a815`) remains **HELD** and strictly
frozen (zero edits or publication) pending explicit owner decision after
exhausting its single allowed ADR 0015 fix round (first refutation caught
nested symlink and reused-worktree stale executables -> 1 allowed correction
fixed those with a fresh build dir -> fresh independent reviewer
`/root/review_verify_fresh` `REFUTED`).

Verified root-cause evidence:

- `tools/verify:43-66, 152-154` leave the checkout and re-resolve its physical
  path per gate and for `git write-tree`.
- On two clean real git worktrees while a FIFO-gated passing test ran in `A`,
  moving `A -> retired` and `B -> A` caused the new script to exit `0` after
  testing `A` and stamp `B`, whose own test failed.

Owner decision needed (`@user`): authorize a separate bounded correction plus
fresh ADR 0015 / ADR 0023 review `(proposed)`, or park this `tools/verify`
candidate. This entry is an escalation record only; the held `tools/verify`
candidate remains strictly frozen pending explicit owner decision.

### [Q-BOARD-TAIL-CAUSAL-FRAME] Unfiltered `board --json tail` causal fields and unary `ALPN_RPC_PROXY` frame cap

**Open** (ADR 0015). Held staged local candidate on Mac (`eps-agensh-build`
`#168`, `#25`, `op-6c3bc73175c5357d`, unfiltered `board --json tail` stripping
Board v2 causal fields; separate from Board Unicode `#42`, with `#38` landed at
`22966ce9`; exact held staged tree
`8079e77bccec13d6c17aa6cc4850fd14837d0dc2`, full-index SHA-256
`42ff13d5bf7306fdd0bce164048359b04944f9f34e7e399e7383cfbf5ec39b9e`, base
`88ae97f1618f861af82bcbd7effce12bc2342e42`) remains **HELD** and strictly frozen
(zero edits or CI publication) pending explicit owner decision after exhausting
its single allowed ADR 0015 fix round (`review_board_causal` refuted first tree
`081f6f9f0979e530b9a61d5773565a7c8ffe9125` for recording reads before known fit
-> 1 allowed correction used, with direct NDJSON framing passing -> fresh
independent reviewer `review_board_frame` returned `REFUTE`). The unfiltered
tail at that base omits the causal links; the held candidate adds exact stored
`reply_to`, `thread_id`, and `resolves_op_id` when present.

Verified root-cause evidence:

- Unary `ALPN_RPC_PROXY` frame mismatch: the unary `ALPN_RPC_PROXY` branch uses
  a `16,252,928`-byte result allowance, while `mesh_gateway.rs:74,798` and
  `mesh_rpc.rs:2209` drop frames exceeding `4,194,304` bytes.
- Offline serialized size witness replay (no live repro claimed): `256` messages
  x `16,100` ASCII body bytes + `128`-byte `thread_id` expands the frame from
  `4,178,619` bytes to `4,215,227` bytes, passes both candidate prechecks, and
  commits authenticated read cursor/inbox mutation at `rpc_swarm.rs:3297,3316`
  before the dropped reply.

Owner decision needed (`@user`): authorize a separate bounded correction plus
fresh ADR 0015 review `(proposed)`, or park. This entry is an escalation record
only; the held staged candidate `8079e77b` remains strictly frozen pending
explicit owner decision.

### [Q-SYNC-PENDING-RELEASE] Drain carryover `SyncPending` release on remote failure and cancellation

**Open** (ADR 0015). Unpublished drain carryover candidate (`carry_maker`,
distinct from PR #50) remains **HELD** and strictly frozen with Codex (zero
edits or publication) pending explicit owner decision after exhausting its
single allowed ADR 0015 bounded correction (base
`3dde06cd43be1d56fd0b1332f5cab92a1316f70b`, corrected staged tree
`9f77cd2207c008ef9c8c8f816f69791145f9ac3a`, patch SHA-256
`e03977db1640a54e7adeaf9e81ff302bdffff5dd34f25fe76662e5917e31ea0c`; 1 bounded
correction used, 24 targeted native tests passed). Fresh Correctness Reviewer
`review_carry_corrected` returned `REFUTE` on in-process public method tests
versus base.

Verified root-cause evidence:

- `new_failed_remote_then_stale_local`: failed durable remote epoch 2 discard
  followed by local epoch 1 ran one held entry on cancellation versus zero on
  base.
- `extra_disconnect_then_restart_then_retry_remote`: dropped release future can
  remove the manifest without clearing session and roster `SyncPending`; reboot
  and retry then discard zero and both remain blocked versus base recovering
  one.
- No production caller established.

Owner decision needed (`@user`): authorize a separate narrowly scoped
correction and fresh ADR 0015 review `(proposed)`, or keep the candidate on
continued hold. This entry is an escalation record only; the held staged
candidate `9f77cd22` remains strictly frozen pending explicit owner decision.

### [Q-WORKTREE-FAULT-R2] Phase 1 `#27`/`#28` worktree ownership and fault-halt candidate

**Open** (ADR 0015). Phase 1 `#27`/`#28` worktree ownership and fault-halt
candidate (`worktree-fault-r2`) remains **HELD** and strictly frozen (zero
edits or publication) pending explicit owner decision after exhausting its
single allowed ADR 0015 bounded fix round following
`reviewer-worktree-fault-r2` `REFUTE`. Fresh static Correctness Reviewer
`reviewer-worktree-fault-r3` passed all 4 production daemon fixes statically
(`driver.rs`, `drain.rs`, `rpc_swarm.rs`, `rpc_session.rs`, `mod.rs`) but
returned `REFUTE` on integration test harness failures.

Verified root-cause evidence from an independent offline Rust integration
rebuild at base `22966ce9` plus the exact 6 SHA-256 files (reconstructed tree
`7a28d64d91347782d6c237f4f0eef77198dbd5f5`; 8 tests total, 5 passed, 3
failed):

1. Line 1475: coordinator kill returned `-32010` (`rpc_swarm_kill` forbids
   killing the swarm coordinator).
2. Line 1906: assertion expected `agent_name`, while the actual error names
   the session ID.
3. Lines 421 to 435: condition timed out after 15s before collision assertions
   because `wt-stopped` (new worktree with `start=false` and no brief)
   initializes as `Waiting` per `crates/epsilon-core/src/swarm.rs:1936-1940`,
   whereas line 432 requires `Stopped`.

Owner decision needed (`@user`): authorize a separate narrowly scoped
test-harness remediation (which must preserve real stopped-owner coverage by
actually transitioning a non-killed member to `Stopped`, never merely
loosening expected state or raising timeout, with fresh ADR 0015 review and
full gates) `(proposed)`, or keep the candidate on continued hold. This entry
is an escalation record only; the held candidate `7a28d64d` remains strictly
frozen pending explicit owner decision.

### [Q-WIRE-USAGE-DUPLICATES] Recovered H1 `WIRE-01` and `WIRE-02` wire usage duplicate-key handling

**Open** (ADR 0015). Recovered H1 `WIRE-01` and `WIRE-02` wire usage
duplicate-key handling candidate remains **HELD** and strictly frozen with
Codex (zero edits or publication) pending explicit owner decision after using
its single allowed ADR 0015 bounded correction (42 Gemini and 27 OpenAI
regular client tests passed). Fresh Correctness Reviewer `review_wire_partial`
returned `REFUTE` on staged tree `4bf0fab8cb9506f33af9c1add11af87f73928669`
(base `93ed7e7e`, diff SHA-256
`d392c327aba11f8f6b522de042cc8f703be915ebe201699c8daa8969401f9219`),
independently confirmed via native Rust and mock HTTP (23 hashed probe
artifacts).

Verified root-cause evidence:

- Original OpenAI Persistent rejects raw positional usage arrays with
  duplicate `cached_tokens` or `reasoning_tokens`; the candidate folds
  duplicates through `serde_json::Value` and emits `ToolCall` and `Done`
  (named duplicates remain rejected).
- Gemini direct `GenerateContentResponse` newly accepts two duplicate named
  counters.
- Staged candidate regression only (no tool execution, no real provider, no
  credential).

Owner decision needed (`@user`): authorize a separate scoped repair with
raw-byte negative controls, fresh independent ADR 0015 review, and full gates
`(proposed)`, or keep the candidate on continued hold. This entry is an
escalation record only; the held staged candidate `4bf0fab8` remains strictly
frozen pending explicit owner decision.

### [Q-INBOX-ORDERED-WAKES] High-risk `CARD-07` and `CARD-08` ordered Attention Inbox wakes

**Open** (ADR 0015). High-risk `CARD-07` and `CARD-08` candidate at base
`24d58696` remains **HELD** and strictly frozen pending explicit owner decision
(Codex holds both candidates privately; PR #51 remains intact). After 1 allowed
ADR 0015 bounded correction, a fresh Correctness Reviewer returned `REFUTE` on
staged tree `ed2c9e41`.

Verified root-cause evidence from real private daemon tests (the 6 regressions
and PR #51 pass, yet independent same fixtures versus baseline show):

1. A qualified parent ID on a child Card leaves the parent `Snoozed` for both
   Board and Inbox-only snoozes.
2. An implicit-thread Board reply fails to wake the child despite recorded
   activity (explicit thread still wakes).
3. Original projection loses causal ordering at equal timestamps.

Owner decision needed (`@user`): authorize a separate bounded correction and
fresh ADR 0015 review `(proposed)`, or keep on continued hold. This entry is an
escalation record only; held candidates remain strictly frozen pending explicit
owner decision.

### [Q-TOOL-RESULT-RECOVERY] `eps-arch-reduce-wave1 #24` tool-result recovery

**Open** (ADR 0015). The `eps-arch-reduce-wave1 #24` tool-result recovery
candidate remains **HELD** and strictly frozen pending explicit owner decision;
its single allowed ADR 0015 correction round is used (Codex Maker correction on
base `92f73e6cc1c63d7d1d2aa9d2289efc0e2a5c20c3`, staged tree
`abd45c0aedf7dea4f402cbe0c5435e4b5f0f9765`, 4 files, diff SHA-256
`e66b68298fd236b84923bf53cc0fbb24e400053c83a69a595c0434e996eec292`, 14 of 14
selected native tests green).

Verified root-cause evidence from two independently reproduced regressions
(real in-memory Rust session driver with injected faults; neither was a live
production incident):

1. `session.cancel` while queued-steer recovery is blocked leaves cancellation
   armed after a failed rewrite, causing a new, later task completion to be
   dequeued with zero `TaskExited`, no durable notice, and no parked work (both
   controls delivered it).
2. After repairing a torn `A` result, failing the known skipped `B` append
   before any bytes causes `B` to be persisted on retry as `interrupted` rather
   than `skipped` (control retained `skipped`).

Owner decision needed (`@user`): authorize a separate scoped correction with
fresh independent ADR 0015 review `(proposed)`, or keep on continued hold. This
entry is an escalation record only; held candidates remain strictly frozen
pending explicit owner decision.

### [Q-INBOX-KEYBOARD-TARGET] Attention Inbox keyboard-target `TRIAGE13`/`KEY16` candidate

**Open** (ADR 0015). Strictly separate from `[Q-INBOX-ORDERED-WAKES]`. Origin:
frozen UI `TRIAGE13`/`KEY16` issue on base
`76175d89315a50f122049ff8ab9296084ef94a86`; its single allowed ADR 0015
correction round is used, and both private keyboard-target revisions remain
**HELD** and strictly frozen pending explicit owner decision.

Candidate provenance: proposed corrected tree
`1552b4d5d2b2dfca82f781d07e08acb6036b6d94` (3 `epsilon-ui-model` files), diff
SHA-256 `b0f0ea1f35e2f7ae476c8b6cad4bd9706ef82f8970534b9e45a7c6bcaff5690a`. The
original browser row refresh test had `68/102` changed targets or peers,
including `28` while the original highlight remained visible; the candidate
passed `13` supplied native tests and `102 + 168` synthetic browser cases.

Independent refutation (compiled and confirmed): fresh independent review
refuted two new direct host signing requests (base emits an unsigned RPC in
these two cases, not a signing request; zero signatures, zero real approvals,
zero claims of a live incident):

1. The candidate can request approval for a different operation than displayed.
2. The candidate can request approval after expiry when host time advances.

Owner decision needed (`@user`): authorize a separately scoped correction with
fresh independent ADR 0015 review `(proposed)`, or keep on continued hold. This
entry is an escalation record only; held revisions remain strictly frozen
pending explicit owner decision.

### [Q-SCHED-CANCEL-HANDOFF] Scheduler cancel handoff `SCHED-05` candidate

**Open** (ADR 0015). Separate from landed PR `#64` (`b9202fa9`). Unpublished
`SCHED-05` scheduler cancel candidate on base
`b9202fa9279de90fa622aaa1207c8bb6def53751`, tree
`d2ef3b1edd02e0b00adf5c3be8dcc5551ad43193`, diff SHA-256
`25383555852409828006e31cfaf5bc6818e3685801dab1362017890db182ff02` (`17/17`
targeted tests passed); remains **HELD** and strictly frozen pending explicit
owner decision.

Refutation and independent reproduction (isolated simulated orders, zero claim
of a live incident): a fresh Correctness Reviewer refuted on re-anchor, and the
Maker confirmed this cannot be solved within the approved per-entry scope.
Independently reproduced on the Rust state and save/load path with a controlled
file seam: a suspended old save containing an active schedule can publish after
a replacement daemon loads an inactive snapshot; retrying `schedule.cancel`
then succeeds with `already_inactive=true` and zero writes while the next
reload is active (before-load and no-publication controls both preserve
cancellation). There is no guarantee that old publications end before lock
release, especially dropped `spawn_blocking`.

Owner decision requested (`@user`, `[D3]`, proposals only): choose whether to
(a) drain prior scheduler publications before relinquishing ownership
`(proposed)`, (b) fence stale publications by generation `(proposed)`, or (c)
retain the hold. This entry is an escalation record only; the held candidate
remains strictly frozen pending explicit owner decision.

## Open

### [Q-OWNER-DECISION-OVERRIDE] Whether operational ADR review may override an owner decision

- Context: a single fresh-context reviewer accepts operational ADRs (ADR 0015,
  superseding ADR 0002), while interviews record owner `[D#]` decisions.
- Proposed default: agent review cannot override an owner `[D#]`. An ADR
  departing from `[D#]` cites it, undergoes review, and stays Proposed until
  the owner answers in a new interview entry.
- Closes by: owner decision if an override is ever proposed.

### [Q-ROLLOUT-SCOPE] Scope of owner-approved production rollout

- Context: production rollout or release is reserved for the owner `[D3]` `[D8]`.
  Per `[D59]`, public release also requires a pre-public-release repo hygiene
  scrub checklist: audit and scrub any private paths, personal emails, or
  company-specific names before publishing, keeping all code, defaults, and
  generic docs 100% generic (using a hosted rendezvous service URL and
  user-configured Nix/GCP template outside the repo).
- Proposed default: covers first real user/live-API deployment and each public
  release (gated on completing the `[D59]` pre-public-release scrub checklist);
  each approval names an exact commit in an interview entry.
- Closes by: owner decision before first rollout.

## Tensions

In 2 places, founding decisions pull against each other and require explicit
engineering trade-offs:

- **T1. Always yolo mode vs. local laptop blast radius** (`[D20]`, `[D4]`):
  running `bash` with zero local sandboxing or confirmation prompts maximizes
  autonomous speed and simplicity, but places full responsibility for
  environment isolation on the VM or host where `epsilon daemon` runs.
  Mitigation: dedicated SSHable VMs (`[D11]`, ADR 0005) and uncommitted-work
  guards on swarm worktree teardown (`[D35]`, ADR 0008).
- **T2. Lean throughput vs. independent correctness review** (`[D64]`, ADR 0015):
  retiring separate Checkers and 3-lens Quorum from superseded ADR 0002 cuts
  routine coordination overhead, trading multi-reviewer redundancy for
  Coordinator merge verification on routine slices and 1 fresh-context
  Correctness Reviewer on high-risk or protected-set slices. Mitigation:
  architectural ADRs remain owner-approved `[D3]`, protected-set edits land
  alone, and deterministic simulation gates enforce core invariants mechanically
  `[D6]`.

## Closed

### [Q-CORE-TOOLS] Exact narrow built-in core tool set

- Closed: 2026-12-11 by Owner `[D13]` `[D17]` `[D24]` (ADR 0003). Strictly two
  built-in LLM tools (`bash` + `view_image`) plus optional `apply_patch` CLI
  helper on `PATH`.

### [Q-EXTENSIBILITY] Extensibility mechanism in Rust

- Closed: 2026-12-11 by Owner `[D25]` `[D26]` `[D28]` `[D32]` (ADR 0006).
  Declarative `SKILL.md`, `AGENTS.md`, and `.epsilon/prompts/*.md` plus
  daemon-managed persistent MCP CLI bridge (`epsilon mcp ...`); no plugin ABI.

### [Q-RPC-SSH] RPC protocol and SSH transport for remote VMs

- Closed: 2026-12-11 by Owner `[D18]` `[D31]` `[D36]` (ADR 0005). Single
  per-user persistent daemon (`~/.epsilon/daemon.sock`) with sequenced JSON-RPC
  and `epsilon ssh <host> [path]` auto-start and reconnect event replay.

### [Q-SWARM-DESIGN] Multi-agent swarm architecture and coordination

- Closed: 2026-12-11 by Owner `[D21]` `[D22]` `[D23]` `[D27]` `[D33]` `[D35]`
  (ADR 0007, ADR 0008). Shared durable board with `@mentions`, CLI-over-socket
  via `$EPSILON_SOCK`/`$EPSILON_AGENT`, reactive timers/stall monitor, and
  `WorkspaceBackend` using `hyperrepo` directly with plain git fallback.

### [Q-SESSION-FORMAT] Session persistence, tree branching, and compaction

- Closed: 2026-12-11 by Owner `[D14]` `[D15]` `[D16]` (ADR 0004). Pi-style
  append-only JSONL tree (`id` + `parent_id`), lossless compaction nodes, and
  dual `steer` / `follow-up` queues.

### [Q-OS-SANDBOX] Target OS scope and local sandbox boundary

- Closed: 2026-12-11 by Owner `[D20]` (ADR 0003). Always yolo mode; no local OS
  sandbox or interactive confirmation prompts (supersedes sandbox clause of
  `[D7]`).

### [Q-GEMINI-INTEGRATION] Gemini API protocol, streaming, and auth details

- Closed: 2026-12-11 by Owner `[D19]` `[D29]` `[D34]` (ADR 0009). Direct VM
  Gemini calls via native REST/SSE client (API key + Vertex AI ADC/OAuth),
  preserving thought signatures and targeting maximum Gemini API utilization.

### [Q-TUI-DESIGN] Interactive TUI and client UX model

- Closed: 2026-12-11 by Owner `[D30]` `[D36]` (ADR 0010). Thin `ratatui` RPC
  client with Pi-style single-column streaming transcript, `/tree` navigator,
  and toggleable Swarm view.

### [Q-CLIPPY-BANS] Compile-time determinism lints in core crates

- Closed: 2026-12-12 by 2/3 Quorum (ADR 0011). Crate-local `clippy.toml` files
  ban `HashMap`, `HashSet`, `SystemTime::now`, `Instant::now`, `rand::thread_rng`,
  and `rand::rng` in `epsilon-proto`, `epsilon-core`, and `epsilon-sim` (later
  extended to `epsilon-crypto` and `epsilon-web-ui`).

### [Q-CONCIERGE-PLACEMENT] Distributed placement and role for the persistent User Agent

- Closed: 2026-12-12 by Owner `[D56]` `[D57]` (superseding initial deferral of
  a naive daemon-local `@epsilon` concierge in `[D47]`). Pinned home server
  (`Pinned(server_id)`) with replicated JSONL session tree, monotonic `epoch`
  fence, and 1-command migration; keeps the narrow `[D10]` 2-tool core (`bash`
  + `view_image`) in isolated `~/.epsilon/user-agent/` prompted to use the
  `epsilon` CLI.

### [Q-COMPUTE-PROVIDER] First real cloud ComputeProvider adapter and remote bootstrap

- Closed: 2026-12-12 by Owner `[D60]` `[D62]` (resolving `[D53]`). Export
  `epsilon` from `flake.nix` (`packages.<system>.default` plus optional NixOS
  module/app) with Nix-first bootstrapping and a GCP `ComputeProvider` adapter
  driven by a user-configured private Nix/GCP template, paired with CLI
  primitives and declarative `SKILL.md` (ADR 0006) for infrequent single-VM
  provisioning. Prioritize hard, fail-closed token and API spend budgets per
  Project/Swarm/Session (`[D8]`, `[D58]`, `[D62]`) ahead of VM autoscaling.

### [Q-GATE-ENFORCEMENT] External enforcement of gates, stamps, and protected set

- Closed: 2026-12-15 by Accepted [ADR 0022](adr/0022-external-ci-gate-enforcement.md)
  (ADR 0015 fresh-context NO REFUTATION on `f005a7d1`) and standalone
  `.github/workflows/ci.yml` (`docs-gate`, `verify-full`, `trailer-check`).
  Enabling GitHub branch protection rules on the remote repository remains
  owner-only `[D3]`.

### [Q-VERDICT-VALIDITY] What makes a reviewer no-refutation verdict valid

- Closed: 2026-12-15 by Accepted [ADR 0023](adr/0023-verdict-validity-and-freshness.md)
  (ADR 0015 fresh-context NO REFUTATION on `f005a7d1`). Mechanically binds
  commit trailer verdicts to `Tree == <commit>^{tree}`, required verification
  tier, and two-tier protected-set isolation, and binds fresh-context
  `NO REFUTATION` verdicts to exact commit/tree SHAs or reviewed path blobs.

### [Q-RELAY-DNS-DISCOVERY-MVP] Relay and DNS discovery MVP browser pairing and WebSocket handshake bounds

- Closed: 2026-12-24 by Owner (`"ys fully autohorized"`). Explicitly
  authorized the focused 3-fix remediation on
  `epsilon/relay-dns-discovery-mvp` (`c5c46a8b`, tree `a35e47fb`) covering
  `pushFreshEphemeralSeed()` before `wasm.spake2_begin_web_pair`, bounded
  `tokio::time::timeout` around `client_async_tls_with_config` at both
  WebSocket upgrade sites (`crates/epsilon-daemon/src/relay_tunnel.rs` and
  `crates/epsilon-coord/src/client.rs`), and stale-socket `close` handoff
  guarding during `[coordA, coordB]` failover in
  `crates/epsilon-web/assets/app.js`, with mandatory behavioral regression
  tests, fresh-context ADR 0015 review, and full `tools/verify full`.
