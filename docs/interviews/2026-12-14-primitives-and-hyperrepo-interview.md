# Primitives, architecture, Board v2, and hyperrepo design interview, 2026-12-14

Primary verbatim record of the owner-led design interview (`[D3]`) covering
unification of the `Agent` primitive, strict 5-layer orthogonal architecture
and logical namespace consolidation, structured and threaded Board v2
coordination, and open-source `hyperrepo` integration as a Layer-2
`WorkspaceBackend` (`[D59]` generic open-source framing).

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: Project owner. Source: Primitives and hyperrepo design interview (2026-12-14).

## Decisions

### D73. Unified Agent primitive

Owner answer (verbatim):

> 1. Unifuing agent yes I like it

Reading (interviewer note, non-owner text): Unify `Session`, `SwarmMember`, and `UserAgent` under one orthogonal `Agent` primitive (`(SessionTree, Model, Workspace, Node, parent?, epoch?)`) while preserving backwards-compatible JSONL/roster deserialization (`PR-02`) and CLI aliases.

### D74. Strict 5-layer orthogonal architecture and logical namespace consolidation

Owner answer (verbatim):

> 2. I agree with your assessment about the orthangonla thing also dispatch and agent for that with the same two layer structure
>
> 2. Yes everything should have a logical layer

Reading (interviewer note, non-owner text): Enforce strict downward-only 5-layer architecture (Layer 1: Mesh & Transport; Layer 2: Execution; Layer 3: Coordination; Layer 4: Governance; Layer 5: Stateless Views), consolidate overlapping `bus.*` into `mesh.*`, and internalize provider-specific `gemini.*` leaks behind model/session abstractions with backwards-compatible RPC shims during migration.

### D75. Richer first-class structured and threaded Board primitive (Board v2)

Owner answer (verbatim):

> also board is a bit too simple irhgt now I think

Reading (interviewer note, non-owner text): Evolve the Board into a structured, threaded, causally-synced (`OfflineSwarmSync`, `PR-06`) coordination primitive with typed entry kinds (`Message`, `DecisionRequest`, `Handoff`, `TaskCard`, `ReviewVerdict`, `SystemAlert`), threading (`thread_id` / `reply_to`), append-only causal resolution ops (`Resolve`), and backwards-compatible `board.jsonl` deserialization (`PR-02`).

### D76. Open-source hyperrepo integration as Layer-2 WorkspaceBackend

Owner answer (verbatim):

> also now that hyperrepo is opensource we can work on it and also make sure that it is good useful (we can install it via flake and then see how we best integrate it
>
> 3. I mean send out a agent to improve our hyperrepo setup taking this into account

Reading (interviewer note, non-owner text): Align `crates/epsilon-workspace/src/hyperrepo.rs` against the open-source `hyperrepo` `hr-cli` `--json` contract (`create`, `fork`, `status`, `salvage`, `hello`/`doctor`), preserving `PR-09` dirty-worktree guards and enabling Nix flake installation + live integration testing.

### D77. Hide raw agent execution trajectory by default in primary conversation view

Owner answer (verbatim):

> also tell UI director that like right now we are basically showing the trajectory and maybe that is a bit much and we should not show that

Reading (interviewer note, non-owner text): Keep the default primary WebUI conversation view calm and high-signal (user messages, clean assistant outcomes/summaries/decisions, visual artifacts/diffs, and a single subtle collapsed activity pill such as `Working...` or `Completed in N steps`). Move raw bash tool calls, stdout/stderr, verbose thinking blocks, and internal system wake-up notices strictly behind an opt-in `Show trace` toggle or the on-demand Diagnostics/Inspect view.

### D78. First-class extensible Card primitive on the causal Board and epsilon card CLI

Owner answer (verbatim):

> also we should look at how we can do asking questions maybe a cli in the harness but essentially I think there is this notion of cards which can be quite extensible but the base case of them is that they can ask the user somehting but then there is this hierarchy of things maybe this is something called a Card which represents any
>
> basically cards are these things that are submitted and then they might be responded to but maybe they can be part of the board or something I dunno
>
> right and it should be able to await cards if it really wants to

Reading (interviewer note, non-owner text): Make `Card` and `CardResponse` first-class structured entries on the causal Board (`OfflineSwarmSync`, `PR-06`, append-only lifecycle `Open -> Responded -> Resolved | Expired | Cancelled`, with optional `parent_card_id` / `thread_id` hierarchy). Support an extensible `CardKind` hierarchy (`Question` base case plus `Approval` enforcing `InboundPolicyEngine` signature/digest/TTL, `Handoff`, `Review`, `Artifact`, `Alert`, and bounded `Custom`). Expose `epsilon card {ask, post, respond, list, show, await}` inside the strict 2-tool core (`[D10]`) with reactive wakeups by default (zero tokens while waiting) and event-driven `events.subscribe` `await` with bounded timeout and zero busy-polling. Project all Open Cards addressed to `@user` across Projects and Nodes into the Attention Inbox and render them as calm interactive UI blocks.

### D79. Two-speed self-reflection with zero-token telemetry, gated post-session reflector, and NothingNotable outcome

Owner answer (verbatim):

> I think that makes sense another option would be something that reflects on the session after each session I guess as an agent is done
>
> Sounds great and as we are developing our harness this is obv a no brainer. Self reflection also needs a Nothing notable type response when there is no harness problems.

Reading (interviewer note, non-owner text): Implement two-speed self-reflection: (1) pure deterministic Layer-2 `SessionMetrics` extraction in `epsilon-core` (`PR-01`) appending zero-token records to `<home>/telemetry/sessions.jsonl` on non-reflector session completion; (2) per-project `ReflectionPolicy` (`off | on_anomaly | always`, default `on_anomaly`, anomaly thresholds `"TBD, measure first"`) with deterministic `should_reflect(metrics, policy)` launching a bounded read-only fresh-context reflector via `skills/self-reflect/SKILL.md` (ADR 0006) under a hard zero-recursion invariant (`PR-08`: never reflect on a reflector session); (3) a first-class `NothingNotable` outcome (`status: nothing_notable`) that logs quietly to `reflections.jsonl` with zero Cards and zero board/inbox notifications, emitting `[D78]` Cards only for real evidence-backed defects; and (4) periodic/post-milestone scheduled cross-session synthesis over `sessions.jsonl` and `reflections.jsonl`, dogfooded with `reflect=on_anomaly` on this repository.
