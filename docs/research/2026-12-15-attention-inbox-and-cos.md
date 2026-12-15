# Research survey: attention inboxes and chief-of-staff agents

- Date: 2026-12-15
- Status: Proposed (research survey for `[D83]`)
- Scope: Grounded survey of calm triage inboxes, interrupt budgeting, Chief-of-Staff (CoS) meta-agents, and UI surface retirement for `epsilon`.
- Related decisions: `[D4]`, `[D10]`, `[D59]`, `[D66]`, `[D68]`, `[D71]`, `[D72]`, `[D75]`, `[D77]`, `[D78]`, `[D79]`, `[D83]`.

## Executive summary

Autonomous coding agents have shifted the engineering bottleneck from code generation to human oversight. In its *2026 Agentic Coding Trends Report* (January 2026), Anthropic found that developers use AI in roughly 60% of work yet fully delegate only 0 to 20% of tasks, while roughly 27% of AI-assisted work is net-new output. Smartsheet's 2026 enterprise data showed automation intensity rising 55% year-over-year and total activity rising 46% (Stack Overflow Blog, May 2026). Supervising parallel agents across projects and machines through terminal grids, raw log streams, and static dashboards fails because human attention is the scarce resource.

Evidence across triage tools, interruption science, site reliability engineering (SRE), and agent orchestration converges on four patterns:

1. **Attention Inbox as universal triage surface**: replace ambient log watching with one keyboard-first decision queue backed by durable pause/resume checkpoints.
2. **Interrupt budgeting and calm periphery**: treat each human interruption as high-cost, suppress routine noise, and show background vitality calmly.
3. **Chief-of-Staff (CoS) meta-agent**: replace settings panels, filter builders, and cross-project status hunting with one conversational coordinator backed by plain-Markdown memory and explicit delegation provenance.
4. **Deliberate surface retirement**: collapse redundant UI chrome behind Attention Inbox + CoS while keeping diagnostics strictly on demand (`[D72]`, `[D77]`).

All `epsilon` patterns below are Proposed (`[D83]`) and generic open-source (`[D59]`). Unmeasured `epsilon` targets are marked `"TBD, measure first"`.

## 1. Attention inbox as universal triage surface

### Calm triage mechanics from production inboxes

Mature email and engineering triage tools converge on four primitives that eliminate backlog guilt:

- **Holding queues protecting committed work**: Linear Triage separates incoming requests and alerts from the active backlog (`https://linear.app/docs/triage`). Every item requires one explicit resolution: accept (`1`), decline (`2`), mark duplicate (`3`), or snooze (`H`). Noise never enters committed work unreviewed.
- **Zero-guilt keyboard triage**: Linear Inbox pairs global jump (`G` then `I`), list movement (`J`/`K`), read toggle (`U`), snooze (`H`), and clear (`Backspace`) at sub-50 ms shortcut latency (`https://linear.app/docs/inbox`). Superhuman Mail enforces a 100 ms interaction budget, isolates high-signal threads in Split Inboxes, auto-advances on archive (`E`), collapses Inbox Zero to three choices (clear, defer, to-do), and offers bulk "Get Me To Zero" recovery (`https://superhuman.com`, October 2026).
- **Self-returning snooze**: In Linear Triage, snoozing hides an item until a scheduled time or until new activity arrives on that item, whichever comes first (`https://linear.app/docs/triage`), so deferring never drops an active thread.
- **Structural lanes over manual filters**: HEY by 37signals replaces brittle filter rules with a consent-first Screener and three lanes: Imbox (important replies), The Feed (casual reads), and Paper Trail (records) (`https://hey.com`). Users choose once who may interrupt them.

### Agentic shift from terminal grids to asynchronous decision queues

By 2026, coding agents moved from synchronous sidebars to asynchronous background workers. Claude Code headless mode and Routines, OpenAI Codex Cloud, Cursor Cloud Agents (up to 10 parallel cloud VMs per user), Devin, GitHub Copilot Coding Agent, and Google Jules execute scoped tasks remotely and return diffs for outcome-first review (`https://amux.io`, December 2026).

This shift exposed the **Review Paradox** and **Review Fatigue** (UX Tigers, January 2026): auditing a 50-step agent trajectory is often harder than writing the code, pushing reviewers to rubber-stamp raw traces. Agent frameworks replace terminal watching with structured pause/resume queues:

- **Durable checkpoint interrupts**: LangGraph's `interrupt()`, checkpointer, and `Command(resume=...)` pause an agent at a decision gate, release compute while waiting, survive restarts across days, and resume cleanly on human input (`https://docs.langchain.com/oss/python/langgraph/interrupts`).
- **Typed per-card action contracts**: LangChain's open-source Agent Inbox (`https://github.com/langchain-ai/agent-inbox`) pairs each `ActionRequest` with `HumanInterruptConfig` flags (`allow_ignore`, `allow_respond`, `allow_edit`, `allow_accept`), letting one inbox render diverse agent gates uniformly.
- **Native-surface lesson**: HumanLayer (`https://github.com/humanlayer/humanlayer`, over 9.7k stars before its September 2025 pivot) introduced `@require_approval` and `human_as_tool` decorators, then pivoted because standalone approval SDKs stall when every team must build its own inbox and runtime loop. The review queue must be native to the harness.

### Proposed epsilon attention inbox mechanics

Building on `[D75]` (Board v2), `[D77]` (hidden-by-default traces), and `[D78]` (Card primitive), the Attention Inbox should be `epsilon`'s default landing view across all Projects and Nodes (`[D66]`, `[D71]`):

- **Priority grouping**: four ordered bands: `Approvals` (blocking writes, `[D68]` inbound dispatch gates) -> `Questions` (clarifications and design choices) -> `Alerts` (verified defects, budget caps) -> `Snoozed / Resolved` (collapsed by default).
- **Keyboard-first triage**: `j`/`k` move focus, `Enter` opens detail/reply, `a` approves or accepts, `d` declines or dismisses, `s` snoozes, auto-advancing to the next open Card.
- **Outcome-first Cards**: lead with the proposed decision, concise rationale, and structured actions; keep bash stdout and tool traces behind an opt-in trace toggle (`[D77]`).
- **Auto-resolve**: when a causal `Resolve` op lands on the Board, an external blocker clears, or a TTL expires (`[D78]`), the Card exits the active queue automatically.

## 2. Interrupt budgeting and attention protection

### Empirical cost of human interruptions

HCI fieldwork quantifies why frequent agent pings break deep engineering focus:

- **Context-switch recovery**: Mark, Gonzalez, and Harris (UC Irvine, ACM CHI 2005) measured 25 minutes 26 seconds on average to return to an interrupted working sphere, across 2.26 intervening tasks. Mark's 2006 Gallup Business Journal summary cites 23 minutes 15 seconds.
- **Notification diversions**: Iqbal and Horvitz (Microsoft Research, ACM CHI 2007) logged desktop users for two weeks and found nearly 10 minutes spent on alert-triggered diversions, plus 10 to 15 minutes to resume the original task.
- **Programming resumption**: Parnin and Rugaber (IEEE, 2011) found interrupted programmers needed 10 to 15 minutes to resume editing code; only 10% resumed within one minute.
- **Stress and attention residue**: Mark, Gudith, and Klocke (ACM CHI 2008) showed interrupted workers work faster at higher stress and frustration; Leroy (OBHDP, 2009) demonstrated "attention residue" degrading performance after returning.
- **Ping saturation**: Microsoft's *2025 Work Trend Index* measured 275 daily interruptions (roughly every 2 minutes during core hours) for the busiest 20% of Microsoft 365 users.

### SRE alerting discipline and calm technology

SRE and ubiquitous computing supply strict engineering bounds for protecting attention:

- **Three signal channels**: Google's *Site Reliability Engineering* (Beyer et al., 2016) and *The Site Reliability Workbook*, Ch. 5 (2018) separate **pages** (urgent intelligent human action), **tickets** (non-urgent action), and **logs** (forensic data). Mixing them causes alert fatigue.
- **Hard paging ceiling**: Google SRE targets at most 2 incidents per on-call shift, contrasting with noisy systems paging roughly 100 times in 24 hours. Industry studies report teams receiving over 2,000 alerts weekly with only about 3% actionable (`https://incident.io`, March 2026).
- **Symptom and burn-rate gating**: Alert on user-visible symptoms via multi-window burn rates so transient blips self-heal without waking a human.
- **Calm Technology**: Weiser and Brown (Xerox PARC, 1995) and Amber Case (*Calm Technology*, O'Reilly, 2015) design tools that remain in the periphery of attention and move to the center only when needed. Weiser's "Dangling String" conveyed live network traffic peripherally without demanding screen checks.

### Escalation thresholds, batching, snoozing, and calm empty states

Proposed `epsilon` attention-protection rules (`[D83]`):

1. **Reversibility-based escalation**: HITL systems split oversight into *assistant* (human drives), *reviewer* (pause before irreversible writes), and *arbiter* (autonomous execution, escalate ambiguity). Irreversible writes, `[D68]` security gates, and architectural choices emit mandatory `Approval` or `Question` Cards; reversible work runs under deterministic checks (`[D4]`). Confidence-based routing cut unnecessary human escalations by 60% in a 2026 multi-agent study (Turkay, cited in `https://niteagent.com`, June 2026).
2. **Batching and explicit silence**: Routine completions and healthy runs never page `@user`. `epsilon`'s `[D79]` `NothingNotable` outcome already enforces zero-Card silence when no defect exists. Low-urgency summaries batch into digests or on-demand CoS briefings. Concrete per-hour interrupt caps and batch windows for `epsilon` are `"TBD, measure first"`.
3. **Lossless snooze and defer**: Snoozing persists `snoozed_until` (plus wake-on-update) without cancelling paused worker checkpoints or dropping causal Board history (`[D75]`, `[D78]`).
4. **Calm empty state with peripheral vitality**: A blank inbox triggers silent-failure anxiety; live log tickers destroy calm. Applying Weiser's periphery rule, an empty Attention Inbox shows one quiet line such as `"All clear - N agents active"` (plus subtle snoozed count), proving vitality without urgency.

## 3. Chief-of-staff agent as universal replacement for chrome and configuration

### Why conversational meta-agents replace static dashboards and settings

Static dashboards and nested settings panels fail at multi-agent scale for three reasons:

1. **Anticipation lock-in**: Fixed panels answer only pre-predicted questions, missing ad-hoc cross-node or cross-repo anomalies.
2. **Interpretation tax**: Humans must manually correlate metrics across tabs and translate findings into follow-up commands.
3. **Chrome sprawl**: Every new capability adds another modal, tab, or filter taxonomy. Gartner (August 2025) forecasts 40% of enterprise apps integrating task-specific AI agents by late 2026, up from under 5% in 2025, shifting workflows from static menus to conversational interfaces.

In 2026, operators converged on a **Chief-of-Staff (CoS) meta-agent**: one persistent personal coordinator that inspects specialist swarms, synthesizes cross-project status, updates preferences, and routes work on demand (`https://theunwindai.com`, February 2026; `https://openclaw.com.au`, July 2026). Field reviews (such as Ryan Sarver's "Stella" CoS study on Substack, April 2026) find CoS agents excel at information management (memory, filtering, synthesis, tracking, drafting) while **never replacing human judgment under ambiguity**; most failures stem from over-broad write permissions or rules left in ephemeral chat rather than durable files.

### Operating patterns for a reliable chief-of-staff agent

Five practices should govern `epsilon`'s built-in `skills/chief-of-staff/SKILL.md` (proposed):

1. **Inspect first, synthesize concisely**: Read live structured state (`epsilon status --all-nodes`, open Cards, telemetry) via read-only CLI calls inside `epsilon`'s two-tool core (`[D10]`), then report an outcome-first synthesis rather than raw logs.
2. **Ideate and wait for owner confirmation**: Present proposed plans, dispatches, or config edits concisely and wait for explicit owner approval before mutating state or spawning workers.
3. **Never edit project repos directly**: Keep strict role boundaries. The CoS investigates, coordinates, configures, and dispatches; isolated specialist workers edit code in worktrees under project verification gates (`[D4]`).
4. **Durable plain-Markdown memory (`MEMORY.md`)**: Avoid opaque memory stores as sole truth. Claude Code's auto-memory convention (a concise `MEMORY.md` index capped at 200 lines / 25 KB pointing to topic files; `https://sentra.app`, August 2026) and OpenClaw CoS deployments (curated `MEMORY.md` distilled from daily logs; `https://theunwindai.com`, February 2026) keep memory auditable and plain-text. Enforce a **one-writer, many-readers** rule so only the CoS writes its own `MEMORY.md`, preventing conflicts and drift. `epsilon`-specific `MEMORY.md` limits are `"TBD, measure first"`.
5. **1-click Card-to-CoS handoff**: Every `@user` Card offers a direct "Discuss with Chief of Staff" action so nuanced decisions move directly into investigation without tab or node hunting.

### Honest non-impersonating delegation provenance

A recurring 2026 agent security defect is **identity borrowing**, running an agent under the owner's session identity (`https://startwithidentity.com`, October 2026). Borrowing turns prompt injection into full owner authority and corrupts audit logs (`https://safeguard.sh`, October 2026).

IETF **RFC 8693 (OAuth 2.0 Token Exchange)** (January 2020, Section 1.1) formalizes the boundary:

- **Impersonation**: principal A acts as principal B and is indistinguishable from B downstream.
- **Delegation**: principal A retains its own identity while acting on B's behalf, encoded via the **`act` (actor) claim** (Section 4.1) and authorized via **`may_act`** (Section 4.4), supporting nested chains.

For `epsilon` (`[D4]`, `[D83]`, proposed): the CoS always posts and dispatches as `@chief-of-staff` with explicit provenance (`delegated_by: user`, plus optional source Card ID). It **never forges `@user`**, and receiver-side `[D68]` policies evaluate both actor and delegator.

## 4. Surfaces to retire or collapse

Pairing a calm **Attention Inbox** with a **Chief-of-Staff agent** retires or collapses seven high-friction UI surfaces (proposed for `[D83]`):

| Legacy UI surface | Failure mode at multi-agent scale | Replacement in Attention Inbox + CoS |
| --- | --- | --- |
| Multi-pane terminal grids and tmux walls | Forces synchronous watching; fails past 2 to 3 parallel workers. | Default **Attention Inbox** of open `@user` Cards across Projects and Nodes, plus calm empty state (`"All clear - N agents active"`). |
| Always-visible log tails and tool traces | Drives Review Fatigue; buries decisions under stdout (`[D77]`). | Outcome-first Card summaries and collapsed activity pills; raw traces behind opt-in `Show trace` or Diagnostics (`[D72]`). |
| Nested settings modals and filter builders | Chrome sprawl; brittle rules that rot. | Conversational config via **Chief of Staff** (inspect -> propose diff -> confirm) over plain-file config. |
| Static cross-machine status dashboards | Answer only pre-built questions; stale across laptop, dev-server, and VMs (`[D66]`). | `epsilon status --all-nodes` overview plus on-demand **CoS** cross-node synthesis. |
| Noisy toast banners and unread badges | Induces SRE alert fatigue; breaks interrupt budgets. | Priority-grouped Inbox (`Approvals -> Questions -> Alerts`), `[D79]` `NothingNotable` silence, and Snooze/Defer (`s`). |
| Permanently visible retired/killed workers | Pushes active agents below the fold. | Quiet collapsed disclosure for retired workers so active work stays primary. |
| Manual cross-repo delegation and SSH hopping | High coordination overhead; unclear provenance. | 1-click **"Discuss with Chief of Staff"** on Cards, plus `@chief-of-staff` (`delegated_by: user`) dispatch after confirmation. |

## Sources

- Anthropic, *2026 Agentic Coding Trends Report* (January 21, 2026), https://www.anthropic.com
- Beyer, B., Jones, C., Petoff, J., and Murphy, N. R., *Site Reliability Engineering* (2016) and *The Site Reliability Workbook*, Ch. 5 (2018), https://sre.google
- Case, A., *Calm Technology* (O'Reilly, 2015), https://caseorganic.com
- Gartner, *Enterprise Application AI Agent Forecast* (August 2025, via Fuselab Creative, December 2026), https://fuselabcreative.com
- HEY (37signals), *Screener, Imbox, Feed, Paper Trail*, https://hey.com
- HumanLayer, *HumanLayer SDK* (pivoted September 2025), https://github.com/humanlayer/humanlayer
- IETF RFC 8693, *OAuth 2.0 Token Exchange* (January 2020, Sec. 1.1, 4.1, 4.4), https://www.rfc-editor.org/rfc/rfc8693
- Iqbal, S. T., and Horvitz, E., *ACM CHI* (2007); Leroy, S., *OBHDP* (2009); Parnin, C., and Rugaber, S., *IEEE / SQJ* (2011)
- LangChain, *LangGraph Interrupts* and *Agent Inbox*, https://docs.langchain.com/oss/python/langgraph/interrupts and https://github.com/langchain-ai/agent-inbox
- Linear, *Inbox and Triage Docs*, https://linear.app/docs/inbox and https://linear.app/docs/triage
- Mark, G., Gonzalez, V. M., and Harris, J., *ACM CHI* (2005); Mark, G., *Gallup* (2006); Mark, G., Gudith, D., and Klocke, U., *ACM CHI* (2008)
- Microsoft, *2025 Work Trend Index* (2025); Stack Overflow Blog (Smartsheet data, May 2026), https://stackoverflow.blog
- Superhuman Mail, *Inbox Zero and Split Inbox* (October 2026), https://superhuman.com
- UX Tigers, *The Review Paradox and Review Fatigue* (January 2026), https://www.uxtigers.com
- Weiser, M., and Brown, J. S., "Designing Calm Technology", Xerox PARC (1995)
- 2026 field reports: Claude Code `MEMORY.md` (`https://sentra.app`, Aug 2026), OpenClaw CoS (`https://theunwindai.com`, Feb 2026; `https://openclaw.com.au`, Jul 2026), Substack CoS review (`https://substack.com`, Apr 2026), agent delegation (`https://startwithidentity.com`, `https://safeguard.sh`, Oct 2026), alert fatigue (`https://incident.io`, Mar 2026), confidence routing (`https://niteagent.com`, Jun 2026).
